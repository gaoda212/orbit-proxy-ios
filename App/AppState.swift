import Foundation
import Combine
import WidgetKit

/// 一次流量速率采样（首页速率曲线用）。
struct TrafficSample: Identifiable, Equatable {
    let id: Date
    let uploadRate: Double    // 字节/秒
    let downloadRate: Double  // 字节/秒
}

/// 请求记录与累计流量（高频变化，独立成对象）：
/// 只让真正展示它们的页面（请求页/诊断/角标）重算，
/// 不再经 AppState 的粗粒度 @Published 拖全 Tab 重绘——
/// 这是滑动卡顿的主因之一。赋值前先比对，无变化不发布。
@MainActor
final class TrafficState: ObservableObject {
    /// 请求日志（最新在前，最多 500 条，Tunnel 写入）。
    @Published private(set) var records: [TrafficRecord] = []
    /// 累计上行 / 下行字节数。
    @Published private(set) var totals: (upload: Int64, download: Int64) = (0, 0)
    /// 失败记录数（写入时算一次，角标/页头 O(1) 读取，
    /// 不再每次 body 过滤 500 条）。
    @Published private(set) var failedCount = 0
    /// 记录版本号：records 每次真正变化 +1。请求页据此
    /// 备忘过滤结果，无关发布不再重过滤 500 条。
    private(set) var recordsVersion = 0
    /// 上次发布记录的廉价指纹（条数/首尾 id/上下行和/
    /// 失败数）：轮询每 2 秒比对，此前 capped != records
    /// 对未变化的 500 条做全字段深比较（含头/body 字符串）。
    /// 记录在 Tunnel 侧只追加/整表清空、已落盘条目不原地
    /// 修改，故指纹相同即可判定无变化；指纹不同才发布。
    private var recordsFingerprint: [Int64] = [0, 0, 0, 0, 0, 0]

    /// 记录指纹：单趟整数累加（饱和防溢出），不碰字符串
    /// 内容（id 只取哈希值）。供 apply 判变化与单测。
    nonisolated static func fingerprint(
        of records: [TrafficRecord]) -> [Int64] {
        var upload: Int64 = 0
        var download: Int64 = 0
        var failed: Int64 = 0
        for record in records {
            upload = upload.addingReportingOverflow(
                record.upload).partialValue
            download = download.addingReportingOverflow(
                record.download).partialValue
            if record.failed { failed += 1 }
        }
        return [Int64(records.count),
                Int64(bitPattern: UInt64(
                    records.first?.id.hashValue ?? 0)),
                Int64(bitPattern: UInt64(
                    records.last?.id.hashValue ?? 0)),
                upload, download, failed]
    }

    /// 内存警告释放记录表本体（500 条含 body 预览
    /// 是常驻大头）：保留 totals/failedCount 摘要供
    /// 首页/角标，指纹清零使下次 refreshTraffic
    /// 必重新发布整表（工具页出现时会刷新）。
    func releaseRecordsKeepingSummary() {
        guard !records.isEmpty else { return }
        records = []
        recordsFingerprint = [0, 0, 0, 0, 0, 0]
        recordsVersion += 1
    }

    /// 角标专用：只在失败数变化时发值。
    var failedCountPublisher: AnyPublisher<Int, Never> {
        $failedCount.removeDuplicates().eraseToAnyPublisher()
    }

    func apply(records newRecords: [TrafficRecord],
               totals newTotals: (upload: Int64, download: Int64)) {
        // 上限兜底：上游文件损坏/异常时不让记录表
        // 无限膨胀（正常 Tunnel 侧已限 500 条）。
        let capped = newRecords.count > 500
            ? Array(newRecords.prefix(500)) : newRecords
        let fingerprint = Self.fingerprint(of: capped)
        if fingerprint != recordsFingerprint {
            recordsFingerprint = fingerprint
            records = capped
            recordsVersion += 1
            failedCount = Int(fingerprint[5])
        }
        if newTotals.upload != totals.upload
            || newTotals.download != totals.download {
            totals = newTotals
        }
    }
}

/// 实时速率与波形采样（每 2 秒可能变化，独立成对象）：
/// 只有首页速率区与诊断流量卡观察它；速率归零后
/// 不再发布，静止页面零重绘。
@MainActor
final class LiveRateState: ObservableObject {
    @Published private(set) var uploadRate: Double = 0
    @Published private(set) var downloadRate: Double = 0
    /// 最近的速率采样（最多 40 个），首页迷你曲线用。
    @Published private(set) var history: [TrafficSample] = []

    func apply(upload: Double, download: Double,
               sample: TrafficSample?) {
        if upload != uploadRate { uploadRate = upload }
        if download != downloadRate { downloadRate = download }
        if let sample {
            history.append(sample)
            if history.count > 40 {
                history.removeFirst(history.count - 40)
            }
        }
    }

    func reset() {
        if uploadRate != 0 { uploadRate = 0 }
        if downloadRate != 0 { downloadRate = 0 }
        if !history.isEmpty { history = [] }
    }
}

/// App 全局状态：配置文本、解析结果、策略组选择、日志。
/// 高频的流量/速率已拆到 TrafficState / LiveRateState，
/// 本对象只承载低频状态（配置/选择/测速结果等）。
@MainActor
final class AppState: ObservableObject {
    /// 两段式启动：init 只给占位值（首帧骨架立刻
    /// 出），配置库解密/模块/全量解析在首帧后的
    /// bootstrapIfNeeded() 分批做。bootstrap 期间
    /// profileText/selections 的赋值是载入动作、
    /// 不是用户编辑，didSet 副作用（重解析/落盘/
    /// 小组件刷新）一律跳过，载入完成后显式
    /// reparse() 一次——与旧 init 内赋值不触发
    /// 观察者同口径，防占位/半载入状态写回磁盘。
    @Published var profileText: String = SampleProfile.starterText {
        didSet {
            // 同值赋值不重复解析/落盘（编辑器回写、切换同配置等）。
            guard profileText != oldValue,
                  !isBootstrapping else { return }
            reparse()
            // 数据密钥暂不可用时内存里是占位示例：
            // 编辑只在内存生效，绝不落盘覆盖完好密文。
            guard !storageTemporarilyUnavailable else { return }
            SharedConfig.saveProfileText(profileText)
            library.updateActiveText(profileText)
            profiles = library.profiles
            SharedConfig.saveProfileLibrary(library)
        }
    }
    /// 多配置库与当前激活配置 id（配置页切换）。
    @Published private(set) var profiles: [StoredProfile] = []
    @Published private(set) var activeProfileID: String = ""
    private var library = ProfileLibrary(singleName: "默认配置", text: "")
    /// 托管配置到期自动更新进行中标记（启动/回前台
    /// 双触发去重，同一轮只跑一次）。
    private var managedAutoUpdateRunning = false
    /// 单配置/模块导出文件缓存：ShareLink 在 body 里
    /// 取 URL，内容或文件名没变时不重复写临时文件。
    private var exportFileCache: [String: (hash: Int, count: Int, url: URL)] = [:]
    /// 共享存储因未首次解锁暂不可读：占位启动期间
    /// 禁止把占位内容写回覆盖原数据。
    private var storageTemporarilyUnavailable = false
    @Published private(set) var profile = Profile()
    @Published private(set) var issues: [ProfileIssue] = []
    /// 上次已记日志的校验错误签名：reparse 高频调用，
    /// 错误集不变不重复刷日志，变化/清除各记一条。
    private var lastLoggedValidationSignature = "" 
    @Published var selections: [String: String] = [:] {
        didSet {
            // 同值回写（重载/同步路径）不落盘、不刷小组件
            // 时间线（reloadAllTimelines 会唤醒小组件进程）。
            // bootstrap 载入赋值同理跳过（见 profileText）。
            guard selections != oldValue,
                  !isBootstrapping else { return }
            selectionsVersion += 1
            guard !storageTemporarilyUnavailable else { return }
            SharedConfig.saveSelections(selections)
            WidgetCenter.shared.reloadAllTimelines()
        }
    }
    /// 派生数据版本号（非 @Published，本身不触发重绘）：
    /// 策略页据此备忘过滤/排序/字典/出口解析结果，日志、
    /// 撤销提示等无关发布不再让整页重算派生数据。
    private(set) var profileVersion = 0
    private(set) var latenciesVersion = 0
    private(set) var selectionsVersion = 0
    /// App 内事件日志（内存环形缓冲）。无任何视图直接观察它
    /// （运行日志页读 OrbitLog 文件），故不做 @Published：
    /// 否则每次 log()（点选节点、编辑、测速完成）都会让
    /// 五个 Tab 页全部重算 body，是滑动卡顿的隐形来源。
    private(set) var logs: [String] = []
    /// 节点延迟（毫秒，节点名 -> 延迟），与 Tunnel 经 App Group 共享。
    @Published private(set) var latencies: [String: Int] = [:]
    /// 上次测速完成时间（共享存储时间戳），界面展示用。
    @Published private(set) var lastLatencyTestAt: Date?
    /// 正在测速的策略组名集合（界面据此禁用按钮、显示进度）。
    @Published private(set) var testingGroups: Set<String> = []
    /// 请求记录/累计流量与实时速率：独立 ObservableObject，
    /// 由根视图注入 environment，展示页按需观察（见文件头）。
    let traffic = TrafficState()
    let liveRate = LiveRateState()
    /// 兼容旧调用点的只读转发（非 @Published，本身不触发重绘；
    /// 需要随变化刷新的视图请观察 traffic / liveRate）。
    var totals: (upload: Int64, download: Int64) { traffic.totals }
    var uploadRate: Double { liveRate.uploadRate }
    var downloadRate: Double { liveRate.downloadRate }
    /// 是否正在测全部节点（与按组测速互斥展示）。
    @Published private(set) var isTestingAllNodes = false
    /// 远程资源（规则集/订阅）手动刷新状态。
    @Published private(set) var isRefreshingResources = false
    @Published private(set) var resourceRefreshErrors: [String] = []
    @Published private(set) var lastResourceRefreshAt: Date?
    private var lastTotalsSample: (upload: Int64, download: Int64, at: Date)?
    /// refreshTraffic 在途标记：轮询重叠时合并，避免并发读文件。
    private var trafficRefreshInFlight = false
    /// 流量代次：清空时 +1，清空前启动的刷新回来后丢弃，
    /// 不把已清空的记录又写回界面。
    private var trafficGeneration = 0
    /// refreshLatencies 在途标记（与流量刷新同理合并轮询）。
    private var latencyRefreshInFlight = false
    /// resolvedNodeName 备忘（策略名 -> 出口节点）：行渲染高频调用，
    /// 配置/选择/延迟变化时失效（见 reparse/select/延迟更新处）。
    private var resolvedCache: [String: String] = [:]
    /// 节点名 -> 协议备忘（首页当前节点卡每 2 秒读一次，
    /// 不再线性扫全部节点；配置变化时失效）。
    private var nodeKindCache: [String: ProxyNode.Kind] = [:]

    func nodeKind(named name: String) -> ProxyNode.Kind? {
        if let cached = nodeKindCache[name] { return cached }
        let kind = profile.proxy(named: name)?.kind
        if let kind {
            if nodeKindCache.count > 5_000 {
                nodeKindCache.removeAll()
            }
            nodeKindCache[name] = kind
        }
        return kind
    }
    /// 已安装模块（独立开关/订阅更新）。
    @Published private(set) var modules: [InstalledModule] = []
    /// 当前配置的版本快照（最新在前，最多 30 个）。
    @Published private(set) var snapshots: [ProfileSnapshot] = []
    /// 全部配置的快照（内存缓存）：编辑留快照时不再每次
    /// 从 UserDefaults 解码全部快照（30 份完整配置文本）。
    private var allSnapshots: [ProfileSnapshot] = []
    /// 快照是否已载入内存：正常启动不急着解码（快照库
    /// 可达数百份完整配置文本、MB 级解密+JSON 解码，
    /// 首帧用不上），init 后后台载入；任何读写快照的
    /// 入口先 ensureSnapshotsLoaded() 同步补齐，避免
    /// 后台结果覆盖先发生的编辑/删除。暂不可用（未
    /// 首次解锁）时保持 false，persist 不落盘覆盖密文。
    private var snapshotsLoaded = false
    /// 快照表已裁剪（record 后只留当前配置的
    /// 快照供界面列表，其余配置的整表已释放）：
    /// 下次 ensureSnapshotsLoaded 重新全量载入；
    /// 裁剪态下 persistSnapshots 不落盘，防拿
    /// 子集覆盖磁盘上的完整快照库。
    private var snapshotsTrimmed = false
    /// 快照落盘串行队列：JSON 编码（可达 MB 级）移出主线程，
    /// 串行保证多次编辑的写入顺序不乱。
    private let snapshotPersistQueue =
        DispatchQueue(label: "orbit.snapshots.persist", qos: .utility)
    /// 首页 Tailnet 行缓存（reparse 时算好）：首页 body 每
    /// 2 秒随流量重算，不再每次过滤全部节点找 tailscale。
    @Published private(set) var hasTailnet = false
    @Published private(set) var tailnetNames = ""
    /// 当前主策略组名缓存（第一个 select 组，reparse 时算好）。
    @Published private(set) var currentGroupName: String?
    /// profileText 是否占位配置（reparse 时算好）：首页
    /// body 此前每轮对整份配置文本 trimmingCharacters
    /// 拷贝+全串比较，大配置下每 2 秒白付一遍。
    private(set) var isPlaceholderProfile = true
    /// 上次发布的小组件组快照指纹：reparse 高频（每次
    /// 编辑/模块开关）时未变化不重复编码+读 defaults
    /// 比对。只存哈希不存整表副本（成员名数组与
    /// profile.groups 重复常驻）；进程内 Hasher 同值
    /// 同哈希，碰撞至多漏刷一次小组件。
    private var lastWidgetGroupsFingerprint: Int?
    /// 最近一次删除前的配置文本（Undo 用，Pipe 式多选删除撤销）。
    @Published private(set) var undoText: String?
    @Published private(set) var undoLabel: String?
    /// 待确认的深链导入链接（clash:// 等外部 App/
    /// 网页拉起）：深链可由任意 App/网页触发，旧版
    /// 打开即抓取并切换为当前配置，恶意链接能静默
    /// 把流量出口换成攻击者节点。现只登记待确认，
    /// ContentView 弹确认框（只显示主机、不显示
    /// 带 token 的完整链接），用户点导入才抓取。
    @Published private(set) var pendingDeepLinkImportURL: String?
    /// 用户明确点选过的 select 组：默认 DIRECT
    /// 修复不碰（见 OutboundModeDecider）。
    private(set) var explicitSelectionGroups: Set<String> = []
    /// 首帧前不 configure 脚本调度器（Timer/后台
    /// 任务提交/通知排期都不挡首帧）：init 期间
    /// reparse 只登记，首帧后任务统一 configure
    /// 最新配置。首次黑屏闪退的启动重活之一。
    private var deferSchedulerConfigure = true
    /// 两段式启动状态：isBootstrapped 为 false 时
    /// ContentView 只出骨架、不构建真实 Tab 页；
    /// isBootstrapping 期间 didSet 副作用关闭。
    @Published private(set) var isBootstrapped = false
    private var isBootstrapping = false
    /// 进行中的 bootstrap：骨架 .task、深链、分享
    /// 导入、cron 补跑并发触发时合并为同一轮，
    /// 后到者等它完成再继续，不半载入状态操作。
    private var bootstrapTask: Task<Void, Never>?
    /// cron / generic 脚本调度器（配置变化时同步）。
    let scriptScheduler = ScriptScheduler()

    /// 损坏配置恢复来源：优先同配置最新可用快照，
    /// 其次任意配置快照，最后空白起始配置。
    private static func recoveredProfileText(
        corruptText: String, snapshots: [ProfileSnapshot],
        profileID: String
    ) -> (text: String, source: String) {
        let usable = snapshots
            .filter {
                $0.text != corruptText
                    && SharedConfig.isUsableProfileText($0.text)
            }
            .sorted { $0.createdAt > $1.createdAt }
        if let snapshot = usable.first(
            where: { $0.profileID == profileID }) {
            return (snapshot.text,
                    "快照「\(snapshot.label)」")
        }
        if let snapshot = usable.first {
            return (snapshot.text,
                    "快照「\(snapshot.label)」")
        }
        return (SampleProfile.starterText, "空白起始配置")
    }

    /// 轻量 init：全部存储属性已有占位默认值，
    /// 这里不读盘、不解密、不解析——@StateObject
    /// 构造不再挡首帧（旧版 init 同步做完配置库
    /// 解密+模块载入+全量 reparse 才出第一帧，
    /// 大配置下即黑屏）。重活见 bootstrapIfNeeded。
    init() {}

    /// 首帧后分批载入（两段式启动第二段）：
    /// ①配置库解密/解码 ②损坏恢复判定与文本载入
    /// ③选择/模块/快照隔离 ④全量 reparse 后揭示
    /// 真实 UI ⑤流量/延迟/脚本调度/网络监控/完整
    /// 性再分批延后。每批之间 yield，骨架帧与
    /// 动画不被一整段同步重活堵死。幂等且并发
    /// 合并：深链/分享导入/cron 等入口先 await 它。
    func bootstrapIfNeeded() async {
        if isBootstrapped { return }
        if let bootstrapTask {
            await bootstrapTask.value
            return
        }
        // 显式标注 Success=Void：可选链
        // `await self?.performBootstrap()` 的类型是
        // Void?，无上下文时 Task 会推断为
        // Task<Void?, Never>，与 bootstrapTask 的
        // Task<Void, Never> 不匹配（356 行报错）。
        let task: Task<Void, Never> = Task { [weak self] in
            guard let self else { return }
            await self.performBootstrap()
        }
        bootstrapTask = task
        await task.value
    }

    private func performBootstrap() async {
        guard !isBootstrapped, !isBootstrapping else { return }
        isBootstrapping = true
        // 配置损坏恢复：区分暂不可用（未首次解锁，
        // 占位启动绝不覆盖）/损坏（隔离备份后用
        // 快照或示例恢复）/为空（首次启动用示例）/
        // 正常。任何路径都不因损坏 JSON/文本闪退。
        // 首次/恢复默认均为无节点起始配置，空状态引导
        // 才能触发（示例占位节点会冒充可用节点）。
        // init 重活（解密+JSON 解码整份配置库）
        // 在 autoreleasepool 内做：中间 Data/
        // 字符串副本不堆到首帧后才释放，压启动
        // 内存峰值（真机主 App 曾达 113MB）。
        let libraryResult = autoreleasepool {
            SharedConfig.loadProfileLibraryWithOutcome()
        }
        await Task.yield()
        // 快照懒载：只有损坏恢复路径才需要在 init 内
        // 同步读快照；正常启动跳过这份 MB 级解密+解码，
        // 用到时 ensureSnapshotsLoaded() 懒载。
        var snapshotsCache: (snapshots: [ProfileSnapshot],
                             outcome: SharedConfigLoadOutcome)?
        func loadSnapshotsOnce()
            -> (snapshots: [ProfileSnapshot],
                outcome: SharedConfigLoadOutcome) {
            if let snapshotsCache { return snapshotsCache }
            let result = autoreleasepool {
                SharedConfig.loadSnapshotsWithOutcome()
            }
            snapshotsCache = result
            return result
        }
        var recoveryNote: String?
        var corruptTextForSnapshot: String?
        if libraryResult.outcome == .temporarilyUnavailable {
            storageTemporarilyUnavailable = true
            library = ProfileLibrary(
                singleName: "默认配置", text: SampleProfile.starterText)
            profileText = SampleProfile.starterText
            recoveryNote = "数据密钥暂不可用"
                + "（设备未首次解锁？），已用空白起始配置占位"
                + "启动且未覆盖原配置；解锁后重启 App 恢复。"
        } else if let existing = libraryResult.library,
                  let active = existing.active {
            library = existing
            if SharedConfig.isUsableProfileText(active.text) {
                profileText = active.text
                if libraryResult.outcome == .corruptRecovered {
                    // 部分配置损坏已抢救：把抢救结果写回，
                    // 损坏原件已隔离备份。
                    SharedConfig.saveProfileLibrary(library)
                    recoveryNote = "配置库部分损坏，"
                        + "已隔离备份并抢救可用配置。"
                }
            } else {
                SharedConfig.quarantineCorruptProfileText(
                    active.text)
                corruptTextForSnapshot = active.text
                let recovered = Self.recoveredProfileText(
                    corruptText: active.text,
                    snapshots: loadSnapshotsOnce().snapshots,
                    profileID: existing.activeID)
                // profileText 尚未赋值，先改本地副本，
                // 不在 init 中途对 self 属性调 mutating 方法。
                var recoveredLibrary = existing
                recoveredLibrary.updateActiveText(recovered.text)
                library = recoveredLibrary
                profileText = recovered.text
                SharedConfig.saveProfileLibrary(library)
                SharedConfig.saveProfileText(recovered.text)
                recoveryNote = "激活配置损坏，已隔离备份"
                    + "并恢复\(recovered.source)；"
                    + "损坏原文可在版本快照中查看。"
            }
        } else {
            let textResult =
                SharedConfig.loadProfileTextWithOutcome()
            if textResult.outcome == .temporarilyUnavailable {
                storageTemporarilyUnavailable = true
                library = ProfileLibrary(
                    singleName: "默认配置",
                    text: SampleProfile.starterText)
                profileText = SampleProfile.starterText
                recoveryNote = "数据密钥暂不可用"
                    + "（设备未首次解锁？），已用空白起始配置"
                    + "占位启动且未覆盖原配置；"
                    + "解锁后重启 App 恢复。"
            } else if let saved = textResult.text,
                      SharedConfig.isUsableProfileText(saved) {
                // 旧单配置迁移入新库。
                library = ProfileLibrary(
                    singleName: "默认配置", text: saved)
                profileText = saved
                SharedConfig.saveProfileLibrary(library)
                SharedConfig.saveProfileText(saved)
                if libraryResult.outcome == .corruptRecovered {
                    recoveryNote = "配置库损坏已隔离备份，"
                        + "已用单配置文本恢复。"
                }
            } else {
                let corrupt = textResult.text ?? ""
                if !corrupt.isEmpty {
                    SharedConfig.quarantineCorruptProfileText(
                        corrupt)
                    corruptTextForSnapshot = corrupt
                }
                let recovered = Self.recoveredProfileText(
                    corruptText: corrupt,
                    snapshots: loadSnapshotsOnce().snapshots,
                    profileID: "")
                library = ProfileLibrary(
                    singleName: "默认配置", text: recovered.text)
                profileText = recovered.text
                SharedConfig.saveProfileLibrary(library)
                SharedConfig.saveProfileText(recovered.text)
                if libraryResult.outcome == .corruptRecovered
                    || textResult.outcome == .corruptRecovered
                    || !corrupt.isEmpty {
                    recoveryNote = "配置损坏，已隔离备份"
                        + "并恢复\(recovered.source)；"
                        + "损坏原文可在版本快照中查看。"
                }
            }
        }
        await Task.yield()
        profiles = library.profiles
        activeProfileID = library.activeID
        explicitSelectionGroups = SharedConfig
            .loadExplicitSelectionGroups()
        selections = SharedConfig.loadSelections()
        let modulesResult = autoreleasepool {
            SharedConfig.loadModulesWithOutcome()
        }
        modules = modulesResult.modules
        if modulesResult.outcome == .corruptRecovered {
            recoveryNote = (recoveryNote ?? "")
                + "模块数据损坏，已隔离备份并抢救可用模块。"
        }
        if let snapshotsCache,
           snapshotsCache.outcome != .temporarilyUnavailable {
            // 损坏恢复路径已在 init 内同步载入。
            allSnapshots = snapshotsCache.snapshots
            snapshotsLoaded = true
            snapshots = allSnapshots.filter {
                $0.profileID == activeProfileID
            }
        }
        // 损坏原文留一份快照，用户可在版本快照里
        // 查看/恢复（超大文本只留隔离备份键，不入快照）。
        if let corrupt = corruptTextForSnapshot,
           !corrupt.isEmpty, corrupt.count <= 2_000_000,
           !storageTemporarilyUnavailable {
            let isolation = ProfileSnapshot(
                profileID: activeProfileID,
                label: "损坏配置隔离备份", text: corrupt)
            snapshots = ProfileSnapshot.inserting(
                isolation, into: snapshots)
            allSnapshots.removeAll {
                $0.profileID == activeProfileID
            }
            allSnapshots += snapshots
            allSnapshots = SharedConfig.cappedSnapshots(
                allSnapshots)
            snapshots = allSnapshots.filter {
                $0.profileID == activeProfileID
            }
            persistSnapshots()
        }
        await Task.yield()
        // 载入赋值到此结束：关掉 bootstrap 抑制，
        // reparse 内默认选择修复的赋值恢复正常
        // 落盘/小组件刷新（与旧 init 口径一致）。
        isBootstrapping = false
        reparse()
        if let recoveryNote, !recoveryNote.isEmpty {
            log(recoveryNote)
        }
        // 真实 UI 揭示点：配置/解析已就绪，其余
        // （流量表/延迟表/脚本调度/SSID 监测/完整
        // 性校验）都不挡首屏，分批延后到揭示后。
        isBootstrapped = true
        bootstrapTask = nil
        Task { [weak self] in
            // 批⑤a：流量记录表（500 条解码在后台，
            // 但整表常驻）与延迟表，揭示后才载入。
            try? await Task.sleep(nanoseconds: 300_000_000)
            guard let self else { return }
            self.refreshTraffic()
            self.refreshLatencies()
            // 批⑤b：脚本调度 configure（cron Timer/
            // 后台刷新提交/网络监控，见
            // deferSchedulerConfigure）+ SSID 监测。
            try? await Task.sleep(nanoseconds: 300_000_000)
            self.deferSchedulerConfigure = false
            self.scriptScheduler.configure(
                profile: self.profile)
            NetworkInfoProvider.shared.startMonitoring()
            // 批⑤c：完整性校验（描述文件/代码签名
            // 解析+注入库扫描）放后台线程最后做。
            let integrity = await Task.detached(
                priority: .utility) {
                IntegrityGuard.checkpoint(.launch)
            }.value
            if integrity.verdict.restrictsSensitiveFeatures {
                self.log("完整性校验未通过："
                    + integrity.verdict.reasons
                        .joined(separator: "；")
                    + "。订阅/节点/托管配置导入已受限，"
                    + "见「设置 > 证书与自动化 > 完整性与防破解」")
            }
        }
        // 启动日志恒落盘：隧道没跑、什么都没点，
        // 日志本里也有版本/配置规模/校验结果可反馈。
        let errorCount = issues.filter {
            $0.level == .error }.count
        log("Orbit 已启动：配置「\(library.active?.name ?? "默认配置")」"
            + "，节点 \(profile.proxies.count)"
            + "，策略组 \(profile.groups.count)"
            + "，规则 \(profile.rules.count)"
            + "，校验错误 \(errorCount)"
            + "，警告 \(issues.count - errorCount)")
        // 快照不启动载入：数百份完整配置文本解密+
        // 解码后整表常驻是主 App 内存大头（真机
        // 113MB）。用到时 ensureSnapshotsLoaded()
        // 懒载（配置页出现/编辑留快照/删除时），
        // 内存警告时 releaseSnapshotCache() 释放。
    }

    /// 内存警告释放：快照整表、出口/节点备忘、
    /// 导出文件缓存、Undo 文本、订阅解析备忘、
    /// 日志读取缓存、流量记录缓存、国旗/图标
    /// 派生缓存、正则编译缓存、URLCache。
    /// 非当前 Tab 视图层级（含各页派生/过滤
    /// 缓存）由 ContentView 同通知释放。
    /// 全部可再生，下次用时重建。
    func handleMemoryWarning() {
        releaseSnapshotCache()
        resolvedCache.removeAll()
        nodeKindCache.removeAll()
        exportFileCache.removeAll()
        undoText = nil
        undoLabel = nil
        // 校验备忘的整份旧文本、流量记录表本体
        // 同为可再生常驻，一并释放（摘要保留）。
        lastValidatedText = nil
        lastValidatedErrors = []
        traffic.releaseRecordsKeepingSummary()
        RemoteResources.clearParsedCache()
        OrbitLog.trimMemory()
        TrafficStore.releaseMemory()
        NodeRegion.clearCache()
        OrbitPanelIcon.clearCache()
        RegexSafety.clearCache()
        URLCache.shared.removeAllCachedResponses()
        log("收到内存警告，已释放快照/缓存（内存 "
            + String(format: "%.1fMB）",
                     MemoryGuard.footprintMB()))
    }

    /// 释放快照常驻表（懒载语义恢复未载入态）：
    /// 落盘队列先排空保证不丢刚留的快照。
    func releaseSnapshotCache() {
        guard snapshotsLoaded else { return }
        snapshotPersistQueue.sync {}
        allSnapshots = []
        snapshots = []
        snapshotsLoaded = false
        snapshotsTrimmed = false
    }

    /// 快照读写入口的同步补齐：未载入时先
    /// 同步读完再操作，保证编辑留快照/删除/切换后
    /// 看到的都是完整快照库，后台结果不会回滚它们。
    /// 暂不可用时不标记已载入（persist 据此不落盘，
    /// 不覆盖未解锁的完好密文）。
    func ensureSnapshotsLoaded() {
        guard !snapshotsLoaded || snapshotsTrimmed
        else { return }
        // 先排空落盘队列：record 后裁剪态下立刻
        // 重载时，刚留的快照可能还没写完盘，
        // 读旧盘会把新快照读丢并在下次落盘覆盖。
        snapshotPersistQueue.sync {}
        let result = SharedConfig.loadSnapshotsWithOutcome()
        guard result.outcome != .temporarilyUnavailable
        else { return }
        allSnapshots = result.snapshots
        snapshotsLoaded = true
        snapshotsTrimmed = false
        reloadSnapshotsForActiveProfile()
    }

    /// 从共享存储重载全部状态（备份恢复后调用）：
    /// 配置库/激活配置/模块/策略组选择/快照与落盘
    /// 内容对齐并重新解析，无需重启 App。profileText
    /// 同值时 didSet 不触发，显式 reparse 兜底。
    func reloadFromSharedStorage() {
        let libraryResult =
            SharedConfig.loadProfileLibraryWithOutcome()
        // 暂不可用：保留当前内存状态，绝不覆盖。
        guard libraryResult.outcome
                != .temporarilyUnavailable else {
            log("共享存储暂不可用（设备未首次解锁？），"
                + "已保留当前配置，未重载")
            return
        }
        storageTemporarilyUnavailable = false
        let modulesResult = autoreleasepool {
            SharedConfig.loadModulesWithOutcome()
        }
        if modulesResult.outcome != .temporarilyUnavailable {
            modules = modulesResult.modules
        }
        explicitSelectionGroups = SharedConfig
            .loadExplicitSelectionGroups()
        selections = SharedConfig.loadSelections()
        let snapshotsResult =
            SharedConfig.loadSnapshotsWithOutcome()
        if snapshotsResult.outcome != .temporarilyUnavailable {
            allSnapshots = snapshotsResult.snapshots
            snapshotsLoaded = true
            snapshotsTrimmed = false
        }
        if let existing = libraryResult.library,
           let active = existing.active {
            library = existing
            profiles = existing.profiles
            activeProfileID = existing.activeID
            reloadSnapshotsForActiveProfile()
            if SharedConfig.isUsableProfileText(active.text) {
                if profileText != active.text {
                    profileText = active.text
                } else {
                    reparse()
                }
            } else {
                // 共享存储激活配置损坏：隔离后优先保留
                // 当前内存配置，其次快照/示例，不闪退。
                SharedConfig.quarantineCorruptProfileText(
                    active.text)
                let recoveredText: String
                let source: String
                if SharedConfig.isUsableProfileText(
                    profileText) {
                    recoveredText = profileText
                    source = "当前内存配置"
                } else {
                    let recovered = Self.recoveredProfileText(
                        corruptText: active.text,
                        snapshots: allSnapshots,
                        profileID: existing.activeID)
                    recoveredText = recovered.text
                    source = recovered.source
                }
                library.updateActiveText(recoveredText)
                profiles = library.profiles
                SharedConfig.saveProfileLibrary(library)
                if profileText != recoveredText {
                    profileText = recoveredText
                } else {
                    SharedConfig.saveProfileText(recoveredText)
                    reparse()
                }
                log("共享存储配置损坏，已隔离备份"
                    + "并恢复\(source)")
                return
            }
        } else {
            // 配置库损坏/为空：保留当前配置不覆盖，
            // 损坏原件已在加载时隔离备份。
            reloadSnapshotsForActiveProfile()
            reparse()
            log("共享存储配置库损坏或为空，已隔离备份"
                + "并保留当前配置，未覆盖")
            return
        }
        log("已从共享存储重载配置/模块/选择（备份恢复后）")
    }

    // MARK: - 多配置切换

    func switchProfile(id: String) {
        guard id != activeProfileID,
              let target = library.activate(id: id) else { return }
        activeProfileID = library.activeID
        profiles = library.profiles
        SharedConfig.saveProfileLibrary(library)
        // 裁剪态内存里只有旧配置快照：切过去前
        // 全量重载，新配置的版本快照不缺席。
        ensureSnapshotsLoaded()
        reloadSnapshotsForActiveProfile()
        profileText = target.text
        log("已切换配置：\(target.name)（将热下发到运行中的隧道）")
    }

    /// 配置/模块名净化：折叠换行与多余空白、剥零宽/
    /// 控制字符、限长。中文名原样保留；空名回退默认。
    nonisolated static func sanitizedProfileName(
        _ raw: String, fallback: String = "未命名配置"
    ) -> String {
        let stripped = NodeURI.strippedZeroWidth(raw)
        let collapsed = stripped
            .components(separatedBy: .whitespacesAndNewlines)
            .filter { !$0.isEmpty }
            .joined(separator: " ")
        let cleaned = String(collapsed.unicodeScalars.filter {
            $0.value >= 0x20 && $0.value != 0x7F
        }.map(Character.init))
            .trimmingCharacters(
                in: SurgeParser.importWhitespace)
        // 显示名不带扩展名：用户输入/导入 "家里.conf"
        // 存为「家里」，文件名展示时再派生 家里.conf，
        // 避免导出成 家里.conf.conf；.sgmodule 同理。
        let base = ProfileFileFormat.baseName(from: cleaned)
        if base.isEmpty { return fallback }
        return String(base.prefix(80))
    }

    /// 导入链接归一：全角 scheme/分隔符转半角，
    /// 中文/空格等非 ASCII 按 UTF-8 percent 编码
    /// （已编码的 %XX 保留），粘贴中文订阅链接
    /// 不再因 URL(string:) 为 nil 直接失败。
    nonisolated static func normalizedImportURLString(
        _ raw: String) -> String {
        var text = NodeURI.strippedZeroWidth(raw)
            .trimmingCharacters(
                in: SurgeParser.importWhitespace.union(.newlines))
        text = text
            .replacingOccurrences(of: "：／／", with: "://")
            .replacingOccurrences(of: "：//", with: "://")
            .replacingOccurrences(of: "＆", with: "&")
            .replacingOccurrences(of: "？", with: "?")
            .replacingOccurrences(of: "＝", with: "=")
        let allowed = Set(
            "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
            + "abcdefghijklmnopqrstuvwxyz0123456789"
            + "-._~:/?#[]@!$&'()*+,;=%")
        var out = ""
        out.reserveCapacity(text.count)
        for scalar in text.unicodeScalars {
            if scalar.isASCII,
               allowed.contains(Character(scalar)) {
                out.unicodeScalars.append(scalar)
            } else {
                for byte in String(scalar).utf8 {
                    out += String(format: "%%%02X", byte)
                }
            }
        }
        return out
    }

    func createProfile(name: String) {
        createProfile(name: name, text: SampleProfile.starterText)
    }

    /// 懒人模板一键生成：以模板文本新建配置并切换。
    /// 导入闸口：错误拦截不建配置，返回拦截文案；
    /// 成功返回 nil（警告记日志，不拦）。
    @discardableResult
    func createProfile(name: String, text: String) -> String? {
        let gate = ImportGate.check(text: text)
        if gate.isBlocked {
            let message = gate.blockedMessage(action: "新建配置")
            log(message)
            return message
        }
        if let note = gate.warningNote { log(note) }
        let created = library.add(
            name: Self.sanitizedProfileName(name),
            text: text)
        activeProfileID = library.activeID
        profiles = library.profiles
        SharedConfig.saveProfileLibrary(library)
        reloadSnapshotsForActiveProfile()
        profileText = created.text
        log("已新建配置：\(created.name)")
        return nil
    }

    func duplicateProfile(id: String) {
        guard let copy = library.duplicate(id: id) else { return }
        profiles = library.profiles
        SharedConfig.saveProfileLibrary(library)
        log("已复制配置：\(copy.name)")
    }

    func renameProfile(id: String, to name: String) {
        library.rename(
            id: id, to: Self.sanitizedProfileName(name))
        profiles = library.profiles
        SharedConfig.saveProfileLibrary(library)
    }

    func deleteProfile(id: String) {
        let wasActive = id == activeProfileID
        guard library.delete(id: id) else {
            log("至少保留一份配置，不能删除最后一份")
            return
        }
        activeProfileID = library.activeID
        profiles = library.profiles
        SharedConfig.saveProfileLibrary(library)
        // 被删配置的快照一并清理，避免快照库无限累积孤儿。
        ensureSnapshotsLoaded()
        allSnapshots.removeAll { $0.profileID == id }
        persistSnapshots()
        reloadSnapshotsForActiveProfile()
        if wasActive, let active = library.active {
            profileText = active.text
        }
        log("已删除配置")
    }

    // MARK: - 配置文件导入/导出（.conf 口径）

    enum ProfileFileImportMode {
        /// 文件选择器/分享：覆盖当前配置（导入前留快照）。
        case replaceCurrent
        /// 系统「用 Orbit 打开」：新建一份并切换，
        /// 不覆盖用户当前配置，命名取原文件名。
        case newProfile
    }

    /// 外来文本转原生段落文本：Clash YAML / sing-box JSON
    /// 只转节点生成 .conf 文本（规则/策略组不转换，
    /// 生成 Subscription/Auto 组 + FINAL）；整库备份
    /// JSON 明确拒绝并指路备份恢复，不误当 sing-box。
    /// 返回 (文本, 转换说明)；说明为 nil 表示原文即段落文本。
    nonisolated static func nativeProfileText(
        fromImportedText text: String, fileName: String?
    ) -> (text: String, note: String?)? {
        let ext = fileName.map(ProfileFileFormat.fileExtension(of:)) ?? ""
        let lower = text.lowercased()
        let isSectionProfile = lower.contains("[proxy]")
            || lower.contains("[general]") || lower.contains("[rule]")
        let looksForeign = ProfileFileFormat.convertibleExtensions
            .contains(ext)
            || ClashYAML.looksLikeClash(text)
            || text.trimmingCharacters(in: .whitespacesAndNewlines)
                .hasPrefix("{")
            // .txt 订阅/节点链接文本同样转换生成 .conf；
            // 段落配置不走此路，原样导入不丢规则。
            || (!isSectionProfile && text.contains("://"))
        guard looksForeign else { return (text, nil) }
        if ext == "json" || text.trimmingCharacters(
            in: .whitespacesAndNewlines).hasPrefix("{"),
           (try? OrbitBackupPackage.decode(Data(text.utf8))) != nil {
            return nil
        }
        let nodes = NodeURI.parseSubscription(text: text)
        guard !nodes.isEmpty else {
            // 扩展名是 yaml/json 但解析不出节点：不把
            // 外来格式原样塞进 .conf 校验里报一串行号。
            return ProfileFileFormat.convertibleExtensions.contains(ext)
                ? nil : (text, nil)
        }
        // 原文已是段落配置时 parseSubscription 也能抽
        // 节点，但整份配置应原样导入不丢规则。
        if !ProfileFileFormat.convertibleExtensions.contains(ext),
           isSectionProfile {
            return (text, nil)
        }
        let converted = SubscriptionImport.makeProfileText(
            nodes: nodes, subscriptionURL: "")
        return (converted,
                "已把外来格式转换 \(nodes.count) 个节点为 .conf "
                + "段落配置（原规则/策略组未转换，FINAL 走 "
                + "Subscription 组，请按需调整）。")
    }

    /// 文件导入统一入口（文件选择器/分享/open-in 共用）：
    /// .sgmodule 安装为模块；.conf/.txt 段落文本原样；
    /// .yaml/.yml/.json 转换节点后按 .conf 存。
    /// 返回给用户看的结果文案。
    func importProfileFile(text: String, fileName: String,
                           mode: ProfileFileImportMode) -> String {
        if ProfileFileFormat.isModuleFile(fileName) {
            return importModule(text: text)
        }
        if let block = IntegrityGuard.sensitiveBlockReason(
            action: "配置文件导入") { return block }
        guard let native = Self.nativeProfileText(
            fromImportedText: text, fileName: fileName) else {
            let message = "导入失败：\(fileName) 不是可转换的 "
                + "Clash YAML / sing-box JSON（整库备份 JSON "
                + "请到「设置 > 数据 > 备份与恢复」恢复；"
                + "单份配置请用 .conf）。"
            log(message)
            return message
        }
        let note = native.note.map { "\n" + $0 } ?? ""
        switch mode {
        case .replaceCurrent:
            let result = replaceProfileText(
                native.text, snapshotLabel: "文件导入前")
            if result.applied {
                log("已导入配置文件 \(fileName)")
            }
            return result.applied
                ? "已导入并保存：\(fileName)" + note
                    + (result.message.map { "\n" + $0 } ?? "")
                : (result.message ?? "导入失败。")
        case .newProfile:
            let name = Self.sanitizedProfileName(
                ProfileFileFormat.baseName(from: fileName),
                fallback: "导入配置")
            if let block = createProfile(name: name, text: native.text) {
                return block
            }
            let created = profiles.first { $0.id == activeProfileID }
            return "已导入配置「\(created?.fileName ?? name + ".conf")」"
                + "并切换为当前配置。" + note
        }
    }

    /// 单份配置导出文件：临时目录 `xxx.conf`（段落文本
    /// 原文），供 ShareLink 以文件名分享/存入「文件」。
    /// 内容或文件名变化才重写；写失败返回 nil。
    func profileExportURL(for profile: StoredProfile) -> URL? {
        // 当前配置以 profileText 为准（库中副本同步中）。
        let text = profile.id == activeProfileID
            ? profileText : profile.text
        return exportFileURL(cacheKey: "profile-" + profile.id,
                             fileName: profile.fileName, text: text)
    }

    /// 当前配置导出文件（导入导出页用）。
    var activeProfileExportURL: URL? {
        guard let active = profiles.first(
            where: { $0.id == activeProfileID }) else { return nil }
        return profileExportURL(for: active)
    }

    /// 模块导出文件：临时目录 `xxx.sgmodule`。
    func moduleExportURL(for module: InstalledModule) -> URL? {
        exportFileURL(cacheKey: "module-" + module.id,
                      fileName: module.fileName, text: module.text)
    }

    private func exportFileURL(cacheKey: String, fileName: String,
                               text: String) -> URL? {
        let hash = text.hashValue
        if let cached = exportFileCache[cacheKey],
           cached.hash == hash, cached.count == text.count,
           cached.url.lastPathComponent == fileName,
           FileManager.default.fileExists(atPath: cached.url.path) {
            return cached.url
        }
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("OrbitExports", isDirectory: true)
        let url = dir.appendingPathComponent(fileName)
        do {
            try FileManager.default.createDirectory(
                at: dir, withIntermediateDirectories: true)
            try Data(text.utf8).write(to: url, options: .atomic)
        } catch {
            log("导出文件写入失败：\(fileName)")
            return nil
        }
        exportFileCache[cacheKey] = (hash, text.count, url)
        return url
    }

    /// .sgmodule 模块安装：单独保存、独立开关，不写入基础配置文本；
    /// 生效配置 = 基础文本 + 启用模块合并（reparse/Tunnel 同口径）。
    func importModule(text: String, url: String? = nil,
                      arguments: [String: String] = [:]) -> String {
        if let block = IntegrityGuard.sensitiveBlockReason(
            action: "模块导入") { return block }
        let rawTrimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !rawTrimmed.isEmpty else { return "请先粘贴模块内容或拉取模块链接。" }
        // QX/Loon 模块先转换再安装（Surge 原样）。
        let trimmed = ForeignModuleConverter.convertToSurgeModule(
            text: rawTrimmed, fallbackName: "转换模块")
        // 导入闸口：模块文本（转换后）先校验，错误
        // 带行号拦截不安装，警告随结果文案提醒。
        let gate = ImportGate.check(text: trimmed)
        if gate.isBlocked {
            let message = gate.blockedMessage(action: "模块导入")
            log(message)
            return message
        }
        let metadata = ModuleImporter.parseMetadata(trimmed)
        let name = Self.sanitizedProfileName(
            metadata.name ?? "", fallback: "未命名模块")
        let module = InstalledModule(name: name, url: url, text: trimmed,
                                     arguments: arguments)
        modules = ModuleStore.upsert(module, into: modules)
        SharedConfig.saveModules(modules)
        reparse()
        let probe = ModuleImporter.importModule(
            trimmed, into: profileText, arguments: arguments)
        log("模块安装：\(name)，段落 \(probe.appliedSections.joined(separator: "/"))")
        var message = "已安装模块「\(name)」（默认启用，可在模块列表开关/更新/删除）"
        if !probe.appliedSections.isEmpty {
            message += "，应用段落：\(probe.appliedSections.joined(separator: "、"))"
        }
        if !probe.warnings.isEmpty {
            message += "\n提示：\n" + probe.warnings.joined(separator: "\n")
        }
        message += "\n将热下发到运行中的隧道。"
        return gate.appendingWarnings(to: message)
    }

    func importModule(urlString: String,
                      arguments: [String: String] = [:]) async -> String {
        let url = Self.normalizedImportURLString(urlString)
        do {
            let text = try await RemoteResources.downloadText(urlString: url)
            return importModule(text: text, url: url, arguments: arguments)
        } catch {
            return "模块拉取失败：\(error.localizedDescription)"
        }
    }

    func setModuleEnabled(id: String, enabled: Bool) {
        guard let index = modules.firstIndex(where: { $0.id == id }) else { return }
        modules[index].enabled = enabled
        SharedConfig.saveModules(modules)
        reparse()
        log("模块 \(modules[index].name) \(enabled ? "已启用" : "已关闭")（将热下发到运行中的隧道）")
    }

    func deleteModule(id: String) {
        modules.removeAll { $0.id == id }
        SharedConfig.saveModules(modules)
        reparse()
        log("模块已删除（将热下发到运行中的隧道）")
    }

    /// 订阅更新：重新拉取模块 URL 文本（保留开关与参数）。
    func updateModule(id: String) async -> String {
        if let block = IntegrityGuard.sensitiveBlockReason(
            action: "模块更新") { return block }
        guard let module = modules.first(where: { $0.id == id }),
              let storedURL = module.url else {
            return "该模块没有订阅 URL，无法更新。"
        }
        let url = Self.normalizedImportURLString(storedURL)
        do {
            let text = try await RemoteResources.downloadText(urlString: url)
            // await 期间列表可能被删改，按 id 重查下标。
            guard let index = modules.firstIndex(
                where: { $0.id == id }) else {
                return "模块已被删除，更新取消。"
            }
            // 与首次导入同口径：QX/Loon 先转换，
            // 再过导入闸口；错误拦截、保留旧模块。
            let converted = ForeignModuleConverter
                .convertToSurgeModule(
                    text: text.trimmingCharacters(
                        in: .whitespacesAndNewlines),
                    fallbackName: modules[index].name)
            let gate = ImportGate.check(text: converted)
            if gate.isBlocked {
                let message = gate.blockedMessage(
                    action: "模块更新")
                    + "\n已保留旧模块，未更新。"
                log(message)
                return message
            }
            modules[index].text = converted
            modules[index].updatedAt = Date()
            if let name = ModuleImporter.parseMetadata(converted).name {
                modules[index].name = Self.sanitizedProfileName(
                    name, fallback: modules[index].name)
            }
            SharedConfig.saveModules(modules)
            reparse()
            log("模块已更新：\(modules[index].name)")
            return gate.appendingWarnings(
                to: "模块「\(modules[index].name)」已更新（将热下发到运行中的隧道）。")
        } catch {
            return "模块更新失败：\(error.localizedDescription)"
        }
    }

    /// 登记待确认深链导入（见 pendingDeepLinkImportURL）。
    func requestDeepLinkImport(urlString: String) {
        pendingDeepLinkImportURL = urlString
    }

    func cancelDeepLinkImport() {
        if pendingDeepLinkImportURL != nil {
            OrbitLog.info(.system, "深链导入已被用户取消")
        }
        pendingDeepLinkImportURL = nil
    }

    /// 用户确认后才抓取深链配置（新建并切换，
    /// 与旧深链语义一致，只是多了确认一步）。
    func confirmDeepLinkImport() async {
        guard let target = pendingDeepLinkImportURL else { return }
        pendingDeepLinkImportURL = nil
        await bootstrapIfNeeded()
        let result = await importProfileURL(
            urlString: target, mode: .newProfile)
        OrbitLog.info(.system, "深链链接导入：\(result)")
        log(result)
    }

    /// 链接拉取配置统一入口（用户只需粘链接，不必分辨
    /// 托管/订阅/整份）：按链接后缀与内容自动分流——
    /// .sgmodule 装模块；带 #!MANAGED-CONFIG 头的 .conf
    /// 按托管配置新建并保留来源；Clash YAML / sing-box
    /// JSON / 订阅节点文本转换生成 .conf；整份段落配置
    /// 按 mode 新建（命名取链接文件名 xxx.conf）或覆盖当前。
    func importProfileURL(urlString: String,
                          mode: ProfileFileImportMode) async -> String {
        let url = Self.normalizedImportURLString(urlString)
        guard url.hasPrefix("http://") || url.hasPrefix("https://") else {
            return "请粘贴 http(s) 配置链接（如 https://…/xxx.conf）。"
        }
        let fileName = URL(string: url)?.lastPathComponent
            .removingPercentEncoding ?? "链接配置.conf"
        if ProfileFileFormat.isModuleFile(fileName) {
            return await importModule(urlString: url)
        }
        do {
            let text = try await RemoteResources.downloadText(
                urlString: url)
            if ManagedProfile.parseHeader(text: text) != nil {
                // 托管配置一律新建并保留来源可更新，
                // 不覆盖当前配置（mode 不适用，文案明示）。
                return await importManagedProfile(urlString: url)
            }
            let lower = text.lowercased()
            let isSectionProfile = lower.contains("[proxy]")
                || lower.contains("[general]") || lower.contains("[rule]")
            if !isSectionProfile,
               !NodeURI.parseSubscription(text: text).isEmpty {
                // 订阅/外来格式：转换节点生成 .conf。
                // 覆盖模式走订阅合并语义之外的整份生成，
                // 与文件转换同口径，不静默改现有规则。
                let name = ProfileFileFormat.baseName(from: fileName)
                let asFile = ProfileFileFormat.convertibleExtensions
                    .contains(ProfileFileFormat.fileExtension(of: fileName))
                    ? fileName : (name.isEmpty ? "订阅配置" : name) + ".yaml"
                return importProfileFile(text: text, fileName: asFile,
                                         mode: mode)
            }
            return importProfileFile(
                text: text,
                fileName: fileName.isEmpty ? "链接配置.conf" : fileName,
                mode: mode)
        } catch {
            return "链接拉取失败：\(error.localizedDescription)"
        }
    }

    /// Managed Profile：从 URL 拉取托管配置并保存为配置（带来源 URL，
    /// 可后续更新）。Surge 手册未定义签名规范，不冒充验签；
    /// 以头 URL 一致性 + SHA-256 指纹（可锁定）做完整性校验。
    func importManagedProfile(urlString: String) async -> String {
        if let block = IntegrityGuard.sensitiveBlockReason(
            action: "托管配置导入") { return block }
        let url = Self.normalizedImportURLString(urlString)
        do {
            let text = try await RemoteResources.downloadText(urlString: url)
            // 导入闸口：拉到的整份配置先校验，错误
            // 带行号拦截不建配置。
            let gate = ImportGate.check(text: text)
            if gate.isBlocked {
                let message = gate.blockedMessage(
                    action: "托管配置导入")
                log(message)
                return message
            }
            // 中文文件名 percent 解码后作配置名，
            // 去常见扩展名并净化换行/超长。
            var rawName = URL(string: url)?.lastPathComponent
                ?? "托管配置"
            rawName = rawName.removingPercentEncoding ?? rawName
            rawName = ProfileFileFormat.baseName(from: rawName)
            let name = Self.sanitizedProfileName(
                rawName, fallback: "托管配置")
            // 同一来源 URL 重复导入：更新已有托管配置
            // 而不是每次新增一份副本（指纹锁定保留，
            // 由 update 路径校验；此处直接导入视为
            // 用户显式重新拉取，更新文本与指纹）。
            if let existing = library.profiles.first(where: {
                $0.sourceURL.map {
                    ManagedProfile.urlsEquivalent($0, url)
                } ?? false
            }) {
                let message = await updateManagedProfile(
                    id: existing.id)
                return "该托管配置已存在（「\(existing.name)」），"
                    + message
            }
            let created = library.add(name: name, text: text)
            let header = ManagedProfile.parseHeader(text: text)
            if let index = library.profiles.firstIndex(where: {
                $0.id == created.id
            }) {
                library.profiles[index].sourceURL = url
                library.profiles[index].managedInterval = header?.interval
                library.profiles[index].managedStrict = header?.strict
                library.profiles[index].lastFingerprint =
                    ManagedProfile.fingerprint(text: text)
                library.profiles[index].managedLastAttemptAt = Date()
            }
            activeProfileID = library.activeID
            profiles = library.profiles
            SharedConfig.saveProfileLibrary(library)
            reloadSnapshotsForActiveProfile()
            profileText = text
            log("已导入托管配置：\(name)")
            var note = "已导入托管配置「\(name)」"
            if let header {
                note += "（更新间隔 \(Int(header.interval))s"
                    + (header.strict ? "，严格模式" : "") + "）"
                if header.url != url {
                    note += "。警告：配置头 URL 与拉取来源不一致，后续更新将被拒绝"
                }
            } else {
                note += "。注意：配置未带 #!MANAGED-CONFIG 头，按普通配置处理"
            }
            if !ManagedProfile.isHTTPS(url) {
                note += "。警告：来源非 HTTPS，传输可被篡改"
            }
            note += "。Surge 手册未定义签名规范，未做服务端签名校验，"
                + "已记录 SHA-256 指纹可在配置详情锁定；"
                + "将热下发到运行中的隧道。"
            return gate.appendingWarnings(to: note)
        } catch {
            return "托管配置拉取失败：\(error.localizedDescription)"
        }
    }

    func updateManagedProfile(id: String) async -> String {
        guard let profile = library.profiles.first(where: {
            $0.id == id
        }), let storedURL = profile.sourceURL else {
            return "该配置不是托管配置。"
        }
        let url = Self.normalizedImportURLString(storedURL)
        do {
            let text = try await RemoteResources.downloadText(urlString: url)
            // await 期间配置库可能被删改，按 id 重查下标。
            guard let index = library.profiles.firstIndex(where: {
                $0.id == id
            }) else {
                return "配置已被删除，更新取消。"
            }
            library.profiles[index].managedLastAttemptAt = Date()
            SharedConfig.saveProfileLibrary(library)
            let verdict = ManagedProfile.verifyUpdate(
                text: text, sourceURL: url,
                pinnedFingerprint:
                    library.profiles[index].pinnedFingerprint,
                previousFingerprint:
                    library.profiles[index].lastFingerprint)
            switch verdict {
            case .headerMissing:
                return "更新拒绝：远程配置未带 #!MANAGED-CONFIG 头，"
                    + "按手册退化为普通配置，不再托管更新。"
            case .urlMismatch(let headerURL):
                return "更新拒绝：配置头 URL（\(headerURL)）与来源不一致。"
            case .fingerprintMismatch(let expected, let actual):
                return "更新拒绝：SHA-256 指纹与锁定值不符"
                    + "（锁定 \(expected.prefix(12))…，实际 "
                    + "\(actual.prefix(12))…）。如确为正常更新，"
                    + "请先解除指纹锁定。"
            case .ok(let changed):
                // 导入闸口：远程新版先校验，错误拦截、
                // 保留旧配置（自动更新同样走这里）。
                let gate = ImportGate.check(text: text)
                if gate.isBlocked {
                    let message = gate.blockedMessage(
                        action: "托管配置更新")
                        + "\n更新被拒绝，已保留旧配置。"
                    log(message)
                    return message
                }
                let header = ManagedProfile.parseHeader(text: text)
                // 覆盖前留快照记在被更新配置名下：
                // 自动更新也走这里，远程新版有问题时
                // 用户能从版本快照退回旧版，不无痕
                // 覆盖。内容没变不留。
                let oldText = library.profiles[index].text
                let snapshotTaken = Self
                    .shouldRecordImportSnapshot(
                        current: oldText, newText: text)
                if snapshotTaken {
                    recordSnapshot(
                        profileID: id, text: oldText,
                        label: "托管配置更新前")
                }
                library.profiles[index].text = text
                library.profiles[index].updatedAt = Date()
                library.profiles[index].managedInterval = header?.interval
                library.profiles[index].managedStrict = header?.strict
                library.profiles[index].lastFingerprint =
                    ManagedProfile.fingerprint(text: text)
                profiles = library.profiles
                SharedConfig.saveProfileLibrary(library)
                if id == activeProfileID { profileText = text }
                log("托管配置已更新：\(library.profiles[index].name)")
                return gate.appendingWarnings(to: changed
                    ? "托管配置已更新（内容指纹已变化，将热下发到运行中的隧道）。"
                        + (snapshotTaken
                            ? "更新前已留快照，可在该配置的"
                                + "版本快照里恢复旧版。"
                            : "")
                    : "托管配置无变化（指纹相同）。")
            }
        } catch {
            return "托管配置更新失败：\(error.localizedDescription)"
        }
    }

    /// 锁定/解除托管配置指纹（锁定后更新指纹不符拒绝）。
    func setManagedFingerprintPin(id: String, pinned: Bool) {
        guard let index = library.profiles.firstIndex(where: {
            $0.id == id
        }) else { return }
        library.profiles[index].pinnedFingerprint = pinned
            ? (library.profiles[index].lastFingerprint
               ?? ManagedProfile.fingerprint(
                   text: library.profiles[index].text))
            : nil
        profiles = library.profiles
        SharedConfig.saveProfileLibrary(library)
    }

    /// 托管配置到期自动更新：启动/回前台调用，按
    /// #!MANAGED-CONFIG interval 判定到期逐个更新
    /// （旧实现 interval/strict 只存不用，永不自动
    /// 更新）。strict 到期更新失败时记日志并保留旧
    /// 配置（不静默禁用用户正在用的配置，失败原因
    /// 在日志与配置详情可见）。
    func checkManagedProfilesDue() async {
        guard !managedAutoUpdateRunning,
              !storageTemporarilyUnavailable else { return }
        let due = library.profiles.filter { profile in
            profile.sourceURL != nil
                && ManagedProfile.isDue(
                    lastUpdatedAt: profile.managedLastAttemptAt
                        ?? profile.updatedAt,
                    interval: profile.managedInterval)
        }
        guard !due.isEmpty else { return }
        managedAutoUpdateRunning = true
        defer { managedAutoUpdateRunning = false }
        for profile in due {
            let message = await updateManagedProfile(id: profile.id)
            log("托管配置自动更新「\(profile.name)」：\(message)")
            if profile.managedStrict == true,
               message.contains("拒绝") || message.contains("失败") {
                OrbitLog.warn(.profile,
                    "strict 托管配置「\(profile.name)」到期"
                    + "更新未成功，继续使用旧配置：\(message)")
            }
        }
    }

    /// 设置 [General] 键值（设置页 loglevel/拒绝错误页等）：
    /// 改写配置文本对应行，经校验后保存并热重载隧道。
    @discardableResult
    func setGeneralValue(key: String, value: String?) -> String? {
        var lines = profileText.components(separatedBy: "\n")
        var inGeneral = false
        var generalStart: Int?
        var replaced = false
        for index in lines.indices {
            let trimmed = lines[index]
                .trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") {
                inGeneral = trimmed.lowercased() == "[general]"
                if inGeneral { generalStart = index }
                continue
            }
            guard inGeneral else { continue }
            let parts = trimmed.split(separator: "=", maxSplits: 1)
            if parts.count == 2,
               parts[0].trimmingCharacters(in: .whitespaces)
                   .lowercased() == key.lowercased() {
                if let value {
                    lines[index] = "\(key) = \(value)"
                } else {
                    lines.remove(at: index)
                }
                replaced = true
                break
            }
        }
        if !replaced, let value {
            if let generalStart {
                lines.insert("\(key) = \(value)", at: generalStart + 1)
            } else {
                lines.insert(contentsOf: ["[General]",
                                          "\(key) = \(value)", ""],
                             at: 0)
            }
        }
        return applyEditedText(lines.joined(separator: "\n"),
                               action: "设置 \(key)")
    }

    /// 经跨进程 RPC 刷新运行中隧道的 DNS 缓存；
    /// 隧道未运行时如实报错（不假装已刷新）。
    func flushTunnelDNS() async -> String {
        do {
            let response = try await LocalAPIRPC.call(
                method: "POST", path: "/v1/dns/flush", timeout: 3)
            return response.status == 200
                ? "运行中隧道的 DNS 缓存已刷新。"
                : "刷新失败：\(response.json["error"] as? String ?? "HTTP \(response.status)")"
        } catch {
            return "刷新失败：\(error)（隧道未运行时无缓存可刷，"
                + "下次启动为新缓存）"
        }
    }

    /// 经跨进程 RPC 让运行中隧道重载配置。
    func reloadTunnelProfile() async -> String {
        do {
            let response = try await LocalAPIRPC.call(
                method: "POST", path: "/v1/profiles/reload",
                timeout: 3)
            return response.status == 200
                ? "运行中隧道已重载配置。"
                : "重载失败：\(response.json["error"] as? String ?? "HTTP \(response.status)")"
        } catch {
            return "重载失败：\(error)（配置已保存，隧道下次启动生效）"
        }
    }

    /// 生效配置预览的唯一合并路径：基础文本（内存）
    /// + 模块 + 订阅叠加修改层，经
    /// SharedConfig.effectiveProfileText 同一合并函数，
    /// 再叠 policy-path 订阅缓存节点（与 Tunnel
    /// applyCached 同一函数/同一缓存）。override 传
    /// 已保存层 = 当前生效预览；传草稿层 = 保存前预览，
    /// 保存后隧道跑的就是这份结果。
    func effectivePreview(override layer: OverrideLayer)
        -> (text: String, profile: Profile,
            issues: [ProfileIssue]) {
        let merged = SharedConfig.effectiveProfileText(
            base: profileText, library: library,
            modules: modules, override: layer)
        let parsed = SurgeParser.parse(merged.text)
        let profile = RemoteResources
            .mergedProfileWithCachedSubscriptions(
                profile: parsed.profile)
        return (merged.text, profile, parsed.issues)
    }

    /// 覆盖层保存/清除后刷新生效预览（此前只落盘，
    /// 策略页/首页仍是旧合并结果，要等重启才对齐）。
    func refreshEffectiveProfile() {
        reparse()
        log("订阅叠加修改层已保存，生效预览已刷新"
            + "（节点 \(profile.proxies.count)"
            + "，策略组 \(profile.groups.count)"
            + "，规则 \(profile.rules.count)"
            + "；将热下发到运行中的隧道）")
    }

    /// 占位判定带长度守卫：占位文本是百字节级起始/
    /// 示例配置，超长文本直接判否，免整串 trim 拷贝。
    nonisolated static func isPlaceholderProfileText(
        _ text: String) -> Bool {
        text.utf8.count <= 8_192
            && SampleProfile.isPlaceholder(text)
    }

    /// reparse 在 autoreleasepool 内执行：整份
    /// 配置解析/合并的中间副本（文本拼接、规则
    /// 集展开、订阅节点合并）即时释放，不等
    /// runloop 排空——编辑高频 reparse 时内存
    /// 峰值与碎片都压一截。结果赋值给属性后
    /// 由属性持有，不受 pool 影响。
    private func reparse() {
        autoreleasepool { reparseBody() }
    }

    private func reparseBody() {
        isPlaceholderProfile =
            Self.isPlaceholderProfileText(profileText)
        resolvedCache.removeAll()
        nodeKindCache.removeAll()
        profileVersion += 1
        // 与隧道同一合并：含订阅叠加修改层与订阅缓存
        // 节点（此前漏叠加层，预览与实际不一致）。
        let preview = effectivePreview(
            override: OverrideStore.load())
        profile = preview.profile
        issues = preview.issues
        logValidationIssuesIfChanged()
        // 发布小组件非敏感策略组快照（生效配置，含模块
        // 合并结果）；变化时刷新小组件时间线。
        let widgetGroups = profile.groups.map {
            WidgetGroupSnapshot(
                name: $0.name, kind: $0.kind.rawValue,
                members: $0.members,
                defaultPolicy: $0.conditions["default"])
        }
        var widgetHasher = Hasher()
        for group in widgetGroups {
            widgetHasher.combine(group.name)
            widgetHasher.combine(group.kind)
            widgetHasher.combine(group.members)
            widgetHasher.combine(group.defaultPolicy)
        }
        let widgetFingerprint = widgetHasher.finalize()
        if widgetFingerprint != lastWidgetGroupsFingerprint {
            lastWidgetGroupsFingerprint = widgetFingerprint
            if WidgetSnapshotStore.saveGroups(widgetGroups) {
                WidgetCenter.shared.reloadAllTimelines()
            }
        }
        OrbitLog.applyLoglevel(general: profile.general)
        if !deferSchedulerConfigure {
            scriptScheduler.configure(profile: profile)
        }
        // 首页/侧边栏缓存：只在真正变化时赋值发布。
        let tailnetNodes = profile.proxies.filter { $0.kind == .tailscale }
        let newHasTailnet = !tailnetNodes.isEmpty
            || !profile.tailscaleSections.isEmpty
        if newHasTailnet != hasTailnet { hasTailnet = newHasTailnet }
        let nodeNames = tailnetNodes.map(\.name)
        let newTailnetNames = (nodeNames + profile.tailscaleSections
            .map(\.name).filter { !nodeNames.contains($0) })
            .joined(separator: "、")
        if newTailnetNames != tailnetNames {
            tailnetNames = newTailnetNames
        }
        // 主策略组与隧道 global 口径一致：跳过解析
        // 为 DIRECT/REJECT 的 select 组（有备选时），
        // 首页预计出口不再显示 DIRECT 而隧道走节点
        // （或反之）。无 select 组时为 nil。
        let globalTarget = OutboundModeDecider.globalPolicy(
            profile: profile, selections: selections,
            explicitGroups: explicitSelectionGroups,
            explicitPolicy: SharedConfig.globalPolicy())
        let newGroupName = profile.group(named: globalTarget)
            .map(\.name)
            ?? profile.groups
                .first(where: { $0.kind == .select })?.name
        if newGroupName != currentGroupName {
            currentGroupName = newGroupName
        }
        // 默认选择补齐+修复一次赋值：无记录的组补
        // 生效成员，默认 DIRECT 且有非 DIRECT 成员
        // 的组自动改选首个非 DIRECT（显式点选不碰）。
        // 修复结果落盘，隧道装载看到同一份选择。
        let repaired = OutboundModeDecider
            .repairedSelections(
                profile: profile, selections: selections,
                explicitGroups: explicitSelectionGroups)
        if repaired != selections {
            selections = repaired
        }
    }

    func select(group: String, member: String) {
        // 点选已选中的成员不重复发布/落盘/记日志；
        // 但显式登记要补：当前值可能来自默认修复，
        // 用户点它即明确选择（含选 DIRECT），之后
        // 修复逻辑不再改动该组。
        if explicitSelectionGroups.insert(group).inserted {
            SharedConfig.saveExplicitSelectionGroups(
                explicitSelectionGroups)
        }
        guard selections[group] != member else { return }
        resolvedCache.removeAll()
        selections[group] = member
        log("策略组 \(group) 切换到 \(member)")
    }

    private static let logTimeFormatter: DateFormatter = {
        let f = DateFormatter(); f.dateFormat = "HH:mm:ss"; return f
    }()

    /// 日志限长：utf8 字节数 ≤1000 时字素数必然 ≤1000，
    /// 免对每条日志做 grapheme 全串扫描（msg.count）。
    nonisolated static func cappedLogMessage(_ msg: String) -> String {
        if msg.utf8.count <= 1_000 { return msg }
        return msg.count > 1_000
            ? String(msg.prefix(1_000)) + "…" : msg
    }

    func log(_ msg: String) {
        // 单条日志限长：超长节点名/错误串不撑爆
        // 内存环与日志文件。
        let capped = Self.cappedLogMessage(msg)
        logs.insert("[\(Self.logTimeFormatter.string(from: Date()))] \(capped)", at: 0)
        if logs.count > 200 { logs.removeLast(logs.count - 200) }
        // App 侧关键事件恒落盘（不受 loglevel 影响），
        // 用户导出日志反馈时不至于一片空白。
        OrbitLog.feedback(.profile, capped)
    }

    /// 配置校验错误记日志：错误集变化记一条（含首个
    /// 错误行号），从有错变无错记清除。只记条数与
    /// 首个错误，不把整份配置/凭据写进日志。
    private func logValidationIssuesIfChanged() {
        let errors = issues.filter { $0.level == .error }
        let signature = errors.map {
            "\($0.line):\($0.message)"
        }.joined(separator: "|")
        guard signature != lastLoggedValidationSignature
        else { return }
        let hadErrors = !lastLoggedValidationSignature.isEmpty
        lastLoggedValidationSignature = signature
        if let first = errors.first {
            let whereText = first.line > 0
                ? "第 \(first.line) 行：" : ""
            OrbitLog.error(.profile,
                "配置校验：\(errors.count) 个错误"
                + "，警告 \(issues.count - errors.count)"
                + "；首个错误 \(whereText)\(first.message)")
        } else if hadErrors {
            log("配置校验错误已清除")
        }
    }

    // MARK: - 流量统计与请求日志

    /// 从共享存储重读请求日志与累计流量（Tunnel 持续写入，
    /// 界面出现/下拉/轮询时调用）。文件读取 + JSON 解码
    /// （最多 500 条、带跨进程 flock）放后台线程，主线程只做
    /// 比对与赋值；无变化不发布，静止/未连接时零重绘。
    /// 在途时合并重复调用，轮询不会叠加读文件。
    func refreshTraffic() {
        guard !trafficRefreshInFlight else { return }
        trafficRefreshInFlight = true
        let generation = trafficGeneration
        Task { [weak self] in
            let loaded = await Task.detached(priority: .utility) {
                (records: Array(TrafficStore.loadRecords().reversed()),
                 totals: TrafficStore.totals())
            }.value
            guard let self else { return }
            self.trafficRefreshInFlight = false
            // 清空后才回来的旧刷新直接丢弃。
            guard generation == self.trafficGeneration else { return }
            self.applyTraffic(records: loaded.records,
                              totals: loaded.totals)
        }
    }

    private func applyTraffic(
        records: [TrafficRecord],
        totals newTotals: (upload: Int64, download: Int64)) {
        traffic.apply(records: records, totals: newTotals)
        let now = Date()
        guard let last = lastTotalsSample else {
            lastTotalsSample = (newTotals.upload, newTotals.download, now)
            return
        }
        let dt = now.timeIntervalSince(last.at)
        guard dt >= 0.5 else { return }
        let upDelta = max(0, newTotals.upload - last.upload)
        let downDelta = max(0, newTotals.download - last.download)
        lastTotalsSample = (newTotals.upload, newTotals.download, now)
        if upDelta == 0, downDelta == 0 {
            // 无流量：速率归零一次后不再发布、不再追加采样，
            // 波形静止、页面零重绘（旧实现每 2 秒全量发布）。
            let wasActive = liveRate.uploadRate > 0
                || liveRate.downloadRate > 0
            liveRate.apply(
                upload: 0, download: 0,
                sample: wasActive
                    ? TrafficSample(id: now, uploadRate: 0,
                                    downloadRate: 0)
                    : nil)
            return
        }
        let up = Double(upDelta) / dt
        let down = Double(downDelta) / dt
        liveRate.apply(upload: up, download: down,
                       sample: TrafficSample(id: now, uploadRate: up,
                                             downloadRate: down))
    }

    /// 清空请求日志与累计流量。删文件带跨进程 flock，
    /// 放后台线程，主线程只清界面状态。
    func clearTraffic() {
        trafficGeneration += 1
        liveRate.reset()
        traffic.apply(records: [], totals: (0, 0))
        lastTotalsSample = nil
        log("已清空请求日志与累计流量")
        Task { [weak self] in
            await Task.detached(priority: .utility) {
                TrafficStore.clear()
            }.value
            self?.refreshTraffic()
        }
    }

    // MARK: - 节点测速

    /// 从共享存储重读延迟表（Tunnel 周期测速会更新它）。
    /// 轮询高频调用：读 UserDefaults + JSON 解码放后台线程，
    /// 主线程只比对赋值；无变化不发布。启动时 synchronous
    /// 同步读一次，避免首帧延迟胶囊闪空。
    func refreshLatencies(synchronous: Bool = false) {
        if synchronous {
            applyLatencies(loaded: LatencyTester.loadLatencies(),
                           updatedAt: LatencyTester.lastUpdatedAt())
            return
        }
        guard !latencyRefreshInFlight else { return }
        latencyRefreshInFlight = true
        let versionAtStart = latenciesVersion
        Task { [weak self] in
            let loaded = await Task.detached(priority: .utility) {
                (latencies: LatencyTester.loadLatencies(),
                 updatedAt: LatencyTester.lastUpdatedAt())
            }.value
            guard let self else { return }
            self.latencyRefreshInFlight = false
            // 期间手动测速已写入更新结果时丢弃旧读数，
            // 下一轮轮询会再同步 Tunnel 的最新表。
            guard versionAtStart == self.latenciesVersion else { return }
            self.applyLatencies(loaded: loaded.latencies,
                                updatedAt: loaded.updatedAt)
        }
    }

    private func applyLatencies(loaded: [String: Int],
                                updatedAt: Date?) {
        // 延迟表上限兜底：损坏/陈旧共享表过大时只保留
        // 当前配置节点，避免内存与字典比对开销膨胀。
        var loaded = loaded
        if loaded.count > 20_000 {
            let known = Set(profile.proxies.map(\.name))
            loaded = loaded.filter { known.contains($0.key) }
        }
        if loaded != latencies {
            latencies = loaded
            latenciesVersion += 1
            resolvedCache.removeAll()
        }
        if updatedAt != lastLatencyTestAt {
            lastLatencyTestAt = updatedAt
        }
    }

    /// 是否有任意组正在测速（全页测速按钮禁用判断）。
    var isTestingLatencies: Bool { !testingGroups.isEmpty || isTestingAllNodes }

    /// 测全部 url-test / fallback 组：跨组去重后只测一遍，结果合并保存到共享存储。
    func testAllGroups() async {
        let groups = profile.groups.filter {
            [.urlTest, .fallback, .loadBalance, .smart].contains($0.kind)
        }
        guard !groups.isEmpty else { log("没有 url-test / fallback 组，无需测速"); return }
        guard testingGroups.isEmpty else { return }
        var seen = Set<String>()
        let nodes = groups.flatMap { LatencyTester.expandedNodes(of: $0, profile: profile) }
            .filter { seen.insert($0.name).inserted }
        // 多组超时不一致时取最大值，避免短超时误杀慢节点。
        let timeout = TimeInterval(groups.compactMap(\.timeout).max() ?? 5)
        testingGroups = Set(groups.map(\.name))
        await performTest(nodes: nodes, timeout: timeout, label: "全部自动组",
                          testURL: groups.first?.testURL
                              ?? profile.general["proxy-test-url"]
                              ?? profile.general["internet-test-url"])
        testingGroups = []
    }

    /// 测单个策略组的全部成员（select 组也可测，方便手动选优）。
    func testGroup(_ group: ProxyGroup) async {
        guard !testingGroups.contains(group.name) else { return }
        testingGroups.insert(group.name)
        let nodes = LatencyTester.expandedNodes(of: group, profile: profile)
        await performTest(nodes: nodes, timeout: TimeInterval(group.timeout ?? 5),
                          label: group.name,
                          testURL: group.testURL
                              ?? profile.general["proxy-test-url"]
                              ?? profile.general["internet-test-url"])
        testingGroups.remove(group.name)
    }

    /// 执行一轮测速并合并结果：成功写入新延迟，失败删除旧延迟（视为不可达）。
    /// 模式取设置（TCP/经代理 HTTP），testURL 取策略组 url=。
    private func performTest(nodes: [ProxyNode], timeout: TimeInterval,
                             label: String, testURL: String? = nil) async {
        guard !nodes.isEmpty else { log("\(label)：没有可测节点"); return }
        let results = await LatencyTester.testNodes(nodes, timeout: timeout,
                                                    testURL: testURL)
        let tested = Set(nodes.map(\.name))
        // 先改副本再一次赋值：逐个 removeValue/merge 会对
        // @Published 字典逐次发布，整页 body 跟着重算多次。
        var updated = latencies
        for name in tested where results[name] == nil {
            updated.removeValue(forKey: name)
        }
        updated.merge(results) { _, new in new }
        if updated != latencies {
            latencies = updated
            latenciesVersion += 1
        }
        resolvedCache.removeAll()
        LatencyTester.updateLatencies(results, testedNames: tested)
        lastLatencyTestAt = Date()
        log("测速完成（\(label)）：\(results.count)/\(nodes.count) 个节点可达")
    }

    /// 测配置里的全部节点（代理页「全部测速」）。
    func testAllNodes() async {
        guard !isTestingAllNodes, testingGroups.isEmpty else { return }
        let nodes = profile.proxies.filter { $0.kind != .direct && $0.kind != .reject }
        guard !nodes.isEmpty else { log("没有可测节点"); return }
        isTestingAllNodes = true
        await performTest(nodes: nodes, timeout: 5, label: "全部节点")
        isTestingAllNodes = false
    }

    /// 手动刷新远程资源缓存（规则集/订阅），结果写入
    /// resourceRefreshErrors；刷新后经 RPC 让运行中
    /// 隧道热重载重新应用缓存（此前只更新缓存、须
    /// 重启隧道才生效）。隧道未运行时 RPC 失败属
    /// 正常（下次启动应用新缓存），只记日志不报错。
    func refreshResources() async {
        guard !isRefreshingResources else { return }
        isRefreshingResources = true
        var errors = await SharedConfig.refreshRemoteResources()
        // 远程脚本同属远程资源：此前清单列了脚本、
        // 「刷新远程资源」却不拉脚本（SharedConfig
        // 只刷规则集/GeoIP/MapLocal），脚本只能等
        // 隧道启动预取或到期。强制刷新与其它资源
        // 同口径，错误合并进同一清单展示。
        errors += await ScriptStore.refresh(
            profile: profile, force: true)
        resourceRefreshErrors = errors
        lastResourceRefreshAt = Date()
        isRefreshingResources = false
        var reloaded = false
        if let response = try? await LocalAPIRPC.call(
            method: "POST", path: "/v1/profiles/reload",
            timeout: 3), response.status == 200 {
            reloaded = true
        }
        if resourceRefreshErrors.isEmpty {
            log(reloaded
                ? "远程资源刷新完成，运行中隧道已热重载应用"
                : "远程资源刷新完成（隧道未运行，下次启动应用）")
        } else {
            log("远程资源刷新有 \(resourceRefreshErrors.count) 个错误"
                + (reloaded ? "，运行中隧道已热重载应用" : ""))
        }
    }

    /// 订阅一键导入：拉取链接 -> 解析节点 -> 生成新配置或合并进
    /// 当前配置。返回给用户看的结果说明；链接不进日志。
    @Published private(set) var isImportingSubscription = false

    func importSubscription(urlString: String, merge: Bool) async -> String {
        let trimmed = Self.normalizedImportURLString(urlString)
        guard !trimmed.isEmpty else {
            log("订阅导入失败：链接为空")
            return "请先粘贴订阅链接。"
        }
        if let block = IntegrityGuard.sensitiveBlockReason(
            action: "订阅导入") {
            log("订阅导入被拦截：\(block)")
            return block
        }
        guard !isImportingSubscription else { return "正在导入，请稍候。" }
        // 只记动作不记链接本身（链接常带 token）。
        log("开始订阅导入（\(merge ? "合并" : "新配置")）")
        isImportingSubscription = true
        defer { isImportingSubscription = false }
        do {
            let text = try await RemoteResources.downloadText(
                urlString: trimmed)
            let nodes = NodeURI.parseSubscription(text: text)
            guard !nodes.isEmpty else {
                log("订阅导入失败：链接内容里没有解析出节点")
                return "导入失败：链接内容里没有解析出节点"
                    + "（支持 ss/trojan/vless 等 URI、base64 订阅、"
                    + "Surge 节点行与 Clash YAML proxies）。"
            }
            // 导入闸口：校验合并/生成后的整份配置
            // （订阅原文是 URI/base64，行号以生成后
            // 配置为准）；合并只拦新引入的错误，
            // 新配置全文校验。错误不写入。
            // 当前是占位配置（起始/示例）时即使选了
            // 合并也按新配置生成：合并只加节点与新组、
            // 不改规则，FINAL 仍指向只含 DIRECT 的
            // 起始组，导入完连上还是直连，新用户无从
            // 知道还要手动改 FINAL。
            if merge, !SampleProfile.isPlaceholder(profileText) {
                let result = SubscriptionImport.mergeProfileText(
                    existing: profileText, nodes: nodes,
                    subscriptionURL: trimmed)
                let gate = ImportGate.checkMerged(
                    before: profileText, after: result.text)
                if gate.isBlocked {
                    let message = gate.blockedMessage(
                        action: "订阅导入")
                    log(message)
                    return message
                }
                // 覆盖前留快照收在导入函数本身：配置页
                // 按钮、分享扩展、扫码、深链所有入口
                // 都覆盖得到，不能只靠某个按钮先留
                // （此前只有配置页按钮留，分享/扫码/
                // 深链导入直接覆盖无快照）。校验通过、
                // 确定要写时才留，失败不留垃圾快照。
                let snapshotTaken = Self
                    .shouldRecordImportSnapshot(
                        current: profileText,
                        newText: result.text)
                if snapshotTaken {
                    recordSnapshot(label: "订阅导入前")
                }
                profileText = result.text
                log("订阅导入（合并）：\(nodes.count) 个节点，组 \(result.groupName)")
                return gate.appendingWarnings(
                    to: "已合并 \(nodes.count) 个节点到当前配置，"
                    + "新策略组「\(result.groupName)」；规则未改动，"
                    + "需要时把 FINAL 指向该组。"
                    + (snapshotTaken
                        ? "导入前已留快照，可在「配置 > "
                            + "配置库 > 版本快照」恢复。"
                        : ""))
            } else {
                let newText = SubscriptionImport.makeProfileText(
                    nodes: nodes, subscriptionURL: trimmed)
                let gate = ImportGate.check(text: newText)
                if gate.isBlocked {
                    let message = gate.blockedMessage(
                        action: "订阅导入")
                    log(message)
                    return message
                }
                // 同合并分支：整份覆盖当前配置前留
                // 快照（占位起始配置不留）；所有入口
                // 共用，不靠调用方先留。
                let snapshotTaken = Self
                    .shouldRecordImportSnapshot(
                        current: profileText, newText: newText)
                if snapshotTaken {
                    recordSnapshot(label: "订阅导入前")
                }
                profileText = newText
                log("订阅导入（新配置）：\(nodes.count) 个节点")
                return gate.appendingWarnings(
                    to: "已生成新配置：\(nodes.count) 个节点，"
                    + "策略组 Subscription / Auto，FINAL 走 Subscription。"
                    + "回首页点电源即可连接。"
                    + (snapshotTaken
                        ? "覆盖前的配置已留快照，可在"
                            + "「配置 > 配置库 > 版本快照」恢复。"
                        : ""))
            }
        } catch {
            log("订阅导入失败：\(error.localizedDescription)")
            return "导入失败：\(error.localizedDescription)"
        }
    }

    // MARK: - 结构化编辑（节点/策略组/规则/脚本/重写/MITM）

    /// 提交一次结构化编辑：先解析校验新文本，出现**新增**错误
    /// 则拒绝提交并返回错误说明（原配置不丢）；通过则写回
    /// profileText（didSet 落盘 + 发热重载通知给 Tunnel）。
    /// 返回 nil 表示成功。
    /// 上次校验的原始文本错误备忘：连续结构化编辑时旧文本
    /// 不必每次重解析（新文本解析 + didSet 生效文本解析
    /// 已是两次，旧文本再解析是第三次）。
    private var lastValidatedText: String?
    private var lastValidatedErrors: [String] = []

    @discardableResult
    func applyEditedText(_ newText: String, action: String) -> String? {
        guard newText != profileText else { return nil }
        let oldErrors: [String]
        if lastValidatedText == profileText {
            oldErrors = lastValidatedErrors
        } else {
            oldErrors = SurgeParser.parse(profileText).issues
                .filter { $0.level == .error }.map(\.message)
        }
        var remaining = oldErrors
        var newErrors: [String] = []
        for issue in SurgeParser.parse(newText).issues
        where issue.level == .error {
            if let idx = remaining.firstIndex(of: issue.message) {
                remaining.remove(at: idx)
            } else {
                newErrors.append(issue.line > 0
                    ? "第 \(issue.line) 行：\(issue.message)"
                    : issue.message)
            }
        }
        guard newErrors.isEmpty else {
            let message = "保存失败，配置未改动：\n"
                + newErrors.prefix(5).joined(separator: "\n")
            log("\(action)被校验拦截：\(newErrors.first ?? "")")
            return message
        }
        // 导入闸口差分校验（与导入入口同一校验器）：
        // 结构化编辑/节点导入新引入的明显错误同样
        // 带行号拦截，旧错误不连带。
        let gate = ImportGate.checkMerged(
            before: profileText, after: newText)
        if gate.isBlocked {
            let message = gate.blockedMessage(action: action)
            log(message)
            return message
        }
        // 新文本的错误集 = 旧错误集减去已修复项，供下次编辑备忘。
        // 大配置不常驻整份备忘文本（编辑后旧文本
        // 会被备忘钉住不释放）：超限只留错误集，
        // 下次编辑重解析旧文本，功能不变。
        if newText.utf8.count <= 1_000_000 {
            lastValidatedText = newText
            lastValidatedErrors = remaining
        } else {
            lastValidatedText = nil
            lastValidatedErrors = []
        }
        recordSnapshot(label: action)
        profileText = newText
        log("\(action)（已保存，运行中的隧道热重载）")
        return nil
    }

    /// 从分享链接/剪贴板文本导入节点（多行 URI、base64 订阅、
    /// Surge 节点行均可）：合并进当前配置，重名自动加后缀，
    /// 并把新节点加入第一个 select 组（无则新建 Proxy 组）。
    /// 返回结果说明。
    func importNodes(fromText text: String) -> String {
        if let block = IntegrityGuard.sensitiveBlockReason(
            action: "节点导入") {
            log("节点导入被拦截：\(block)")
            return block
        }
        let nodes = NodeURI.parseSubscription(text: text)
        guard !nodes.isEmpty else {
            log("节点导入失败：没有解析出节点")
            return "没有解析出节点。支持 ss:// trojan:// vless:// "
                + "vmess:// hysteria2:// tuic:// snell:// 等分享链接，"
                + "也可粘贴整段订阅内容。"
        }
        let wasPlaceholderOrEmpty = profile.proxies.isEmpty
            || SampleProfile.isPlaceholder(profileText)
        var used = Set(profile.proxies.map(\.name)
                       + profile.groups.map(\.name)
                       + ["DIRECT", "REJECT"])
        var renamed: [ProxyNode] = []
        for node in nodes {
            // parseSubscription 已净化，此处再兜底：
            // 含逗号/等号中文名写进组员表不切段。
            var base = SurgeParser.sanitizedPolicyName(node.name)
            if base.isEmpty { base = "节点" }
            var name = base
            if used.contains(name) {
                var n = 2
                while used.contains("\(base) \(n)") { n += 1 }
                name = "\(base) \(n)"
            }
            used.insert(name)
            renamed.append(name == node.name ? node : ProxyNode(
                name: name, kind: node.kind, host: node.host,
                port: node.port, username: node.username,
                password: node.password, options: node.options))
        }
        var newText = profileText
        for node in renamed {
            newText = ProfileTextEditor.insert(
                line: SubscriptionImport.surgeLine(for: node),
                into: "Proxy", text: newText)
            if let section = SubscriptionImport
                .wireguardSectionText(for: node)
                ?? SubscriptionImport.tailscaleSectionText(for: node) {
                if !newText.hasSuffix("\n") { newText += "\n" }
                newText += "\n" + section + "\n"
            }
        }
        // 加入第一个 select 组，方便立刻选用；没有则新建。
        if let group = profile.groups.first(where: { $0.kind == .select }),
           let entry = ProfileTextEditor.entry(
               named: group.name, in: "Proxy Group", text: newText) {
            let line = ProfileTextEditor.groupLine(
                name: group.name, kind: group.kind,
                members: group.members + renamed.map(\.name),
                testURL: group.testURL, interval: group.interval,
                timeout: group.timeout, tolerance: group.tolerance,
                policyPath: group.policyPath,
                updateInterval: group.updateInterval,
                options: group.options, conditions: group.conditions)
            newText = ProfileTextEditor.replace(
                entry, with: line, text: newText) ?? newText
        } else {
            newText = ProfileTextEditor.insert(
                line: ProfileTextEditor.groupLine(
                    name: "Proxy", kind: .select,
                    members: renamed.map(\.name) + ["DIRECT"]),
                into: "Proxy Group", text: newText)
        }
        // 导入闸口：合并后差分校验，错误带行号
        // 拦截（applyEditedText 还会再差分复核）。
        let gate = ImportGate.checkMerged(
            before: profileText, after: newText)
        if gate.isBlocked {
            let message = gate.blockedMessage(action: "节点导入")
            log(message)
            return message
        }
        if let error = applyEditedText(newText, action: "导入节点") {
            return error
        }
        // 此前无真实节点（起始/占位配置）时自动选中
        // 首个导入节点：起始组默认选择是 DIRECT，
        // 不选的话导入完连上仍是直连。已有节点时
        // 不动用户当前选择。
        if wasPlaceholderOrEmpty, let first = renamed.first {
            let groupName = profile.groups.first(
                where: { $0.kind == .select })?.name ?? "Proxy"
            select(group: groupName, member: first.name)
        }
        // 结果文案限长：上千节点时不拼超长字符串。
        let preview = renamed.prefix(20).map(\.name)
            .joined(separator: "、")
        return gate.appendingWarnings(
            to: "已导入 \(renamed.count) 个节点：\(preview)"
            + (renamed.count > 20
               ? " 等 \(renamed.count) 个" : ""))
    }

    /// 单节点测速（节点行长按/左滑触发）。
    func testNode(_ node: ProxyNode) async {
        await performTest(nodes: [node], timeout: 5, label: node.name)
    }

    /// 编辑已安装模块的文本内容（保留开关/来源/参数）。
    @discardableResult
    func updateModuleText(id: String, text: String) -> String? {
        guard let index = modules.firstIndex(where: { $0.id == id })
        else { return "模块不存在。" }
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return "模块内容不能为空。" }
        // 导入闸口：编辑保存同样先校验，错误带
        // 行号拦截、保留旧模块文本。
        let gate = ImportGate.check(text: trimmed)
        if gate.isBlocked {
            let message = gate.blockedMessage(action: "模块编辑")
            log(message)
            return message
        }
        if let note = gate.warningNote { log(note) }
        modules[index].text = trimmed
        modules[index].updatedAt = Date()
        if let name = ModuleImporter.parseMetadata(trimmed).name {
            modules[index].name = name
        }
        SharedConfig.saveModules(modules)
        reparse()
        SharedConfig.postProfileChangedNotification()
        log("模块已编辑：\(modules[index].name)（隧道热重载）")
        return nil
    }

    // MARK: - 快照 / Undo / 导入审查 / 删除替代（参考 Pipe）

    /// 编辑前留快照（同文本不重复，每配置最多 30 个）。
    /// 只动内存缓存，落盘编码走串行后台队列。
    func recordSnapshot(label: String) {
        recordSnapshot(profileID: activeProfileID,
                       text: profileText, label: label)
    }

    /// 给指定配置留快照：覆盖的不是当前激活配置时
    /// （如托管配置后台更新了另一份配置）也记在被
    /// 覆盖配置名下，切过去能在版本快照里恢复，
    /// 不借当前配置的快照表。全局上限（每配置
    /// 30/总 300/约 32MB）在 recording 内裁剪，
    /// 多配置下快照不无限占内存与共享存储。
    func recordSnapshot(profileID: String, text: String,
                        label: String) {
        ensureSnapshotsLoaded()
        allSnapshots = ProfileSnapshot.recording(
            ProfileSnapshot(profileID: profileID,
                            label: label, text: text),
            into: allSnapshots)
        reloadSnapshotsForActiveProfile()
        persistSnapshots()
        // record 后释放：落盘已把完整快照库交给
        // 后台队列（persist 内捕获全量副本），
        // 内存只留当前配置的快照供界面列表，
        // 其余配置的数百份完整文本不再常驻；
        // 下次读写快照 ensure 全量重载。
        if snapshotsLoaded, !snapshotsTrimmed {
            allSnapshots = snapshots
            snapshotsTrimmed = true
        }
    }

    /// 导入覆盖前要不要留快照（纯判定，可单测）：
    /// 内容没变不留（留了也是重复）；占位起始/示例
    /// 配置无恢复价值不留（与此前订阅按钮处口径
    /// 一致）；其余一律留，用户误导入可恢复。
    nonisolated static func shouldRecordImportSnapshot(
        current: String, newText: String
    ) -> Bool {
        // 带长度守卫的占位判定：大配置不整串 trim。
        current != newText
            && !isPlaceholderProfileText(current)
    }

    private func reloadSnapshotsForActiveProfile() {
        snapshots = allSnapshots.filter { $0.profileID == activeProfileID }
    }

    private func persistSnapshots() {
        // 未载入（暂不可用）或已裁剪时内存里不是
        // 完整快照库，落盘会覆盖完好密文/完整库，
        // 直接跳过（裁剪前的全量已在 record 时
        // 交给落盘队列）。
        guard snapshotsLoaded, !snapshotsTrimmed
        else { return }
        let all = allSnapshots
        snapshotPersistQueue.async {
            SharedConfig.saveSnapshots(all)
        }
    }

    /// 整份替换当前配置文本（文件/剪贴板/URL/分享导入、
    /// 文本编辑器保存、恢复示例）：替换前先留快照，
    /// 误导入可在「配置 > 配置库 > 版本快照」恢复，
    /// 不再无痕覆盖。内容相同则不留快照不重复解析。
    ///
    /// 导入闸口：默认全文校验，错误带行号拦截
    /// （applied=false，配置不动），警告放行并在
    /// message 里提醒。allowErrors 只给已在界面上
    /// 明确确认过错误的保存（文本编辑器「仍要保存」）；
    /// onlyNewErrors 给往现有配置追加的路径
    /// （如 MITM 安全默认），旧错误不连带拦截。
    @discardableResult
    func replaceProfileText(
        _ text: String, snapshotLabel: String,
        allowErrors: Bool = false,
        onlyNewErrors: Bool = false
    ) -> (applied: Bool, message: String?) {
        guard text != profileText else {
            log("配置导入：内容与当前配置相同，未替换"
                + "（\(snapshotLabel)）")
            return (false, "内容与当前配置相同，未替换。")
        }
        let gate = onlyNewErrors
            ? ImportGate.checkMerged(before: profileText,
                                     after: text)
            : ImportGate.check(text: text)
        if gate.isBlocked, !allowErrors {
            let message = gate.blockedMessage(
                action: "配置导入")
            log(message)
            return (false, message)
        }
        recordSnapshot(label: snapshotLabel)
        profileText = text
        // 导入整份配置后记规模与校验结果（不记文本
        // 本身，里面可能有节点密码）。
        let errorCount = issues.filter {
            $0.level == .error }.count
        log("配置已导入/替换（\(snapshotLabel)）："
            + "节点 \(profile.proxies.count)"
            + "，策略组 \(profile.groups.count)"
            + "，规则 \(profile.rules.count)"
            + "，校验错误 \(errorCount)")
        if gate.isBlocked {
            // 用户已确认仍要保存：错误记日志可导出，
            // 不静默。
            log(gate.blockedMessage(action: "配置导入")
                + "\n（用户已确认仍要保存）")
        }
        return (true, gate.warningNote)
    }

    /// 快照恢复是内部已知状态的回滚（恢复前有确认、
    /// 且自动留新快照）：校验结果记日志并返回提醒，
    /// 不拦截——拦下会让用户连坏配置都退不回去。
    @discardableResult
    func restoreSnapshot(_ snapshot: ProfileSnapshot) -> String? {
        let gate = ImportGate.check(text: snapshot.text)
        recordSnapshot(label: "恢复快照前")
        profileText = snapshot.text
        log("已恢复快照：\(snapshot.label)")
        if gate.isBlocked {
            let note = "提醒：这份快照本身有 "
                + "\(gate.errors.count) 个错误（"
                + (gate.errors.first?.plainText ?? "")
                + "），已按你的确认恢复，可在编辑配置里改。"
            log(note)
            return note
        }
        if let note = gate.warningNote { log(note) }
        return gate.warningNote
    }

    func deleteSnapshot(_ snapshot: ProfileSnapshot) {
        ensureSnapshotsLoaded()
        snapshots.removeAll { $0.id == snapshot.id }
        allSnapshots.removeAll { $0.id == snapshot.id }
        persistSnapshots()
    }

    /// 删除类操作前登记 Undo 点。
    func markUndo(label: String) {
        undoText = profileText
        undoLabel = label
    }

    func performUndo() {
        guard let undoText else { return }
        profileText = undoText
        log("已撤销：\(undoLabel ?? "删除")")
        self.undoText = nil
        undoLabel = nil
    }

    func clearUndo() {
        undoText = nil
        undoLabel = nil
    }

    /// 导入审查：只解析不写入，返回将导入的节点与重名提示。
    func previewImport(fromText text: String)
        -> (nodes: [ProxyNode], renamed: [String]) {
        let nodes = NodeURI.parseSubscription(text: text)
        let used = Set(profile.proxies.map(\.name)
                       + profile.groups.map(\.name)
                       + ["DIRECT", "REJECT"])
        let renamed = nodes.filter { used.contains($0.name) }
            .map(\.name)
        return (nodes, renamed)
    }

    /// 删除节点/组并把引用替换为指定替代策略（Pipe Replace With）。
    @discardableResult
    func deletePolicy(name: String, isGroup: Bool,
                      replacement: String) -> String? {
        let section = isGroup ? "Proxy Group" : "Proxy"
        guard let entry = ProfileTextEditor.entry(
            named: name, in: section, text: profileText),
              var newText = ProfileTextEditor.delete(
                entry, text: profileText) else {
            return "「\(name)」不存在。"
        }
        if replacement == "DIRECT" {
            newText = ProfileTextEditor.removeReferences(
                to: name, text: newText)
        } else {
            // 组内成员直接换名；规则策略换名。renameReferences
            // 同时处理两者，正是替代语义。
            newText = ProfileTextEditor.renameReferences(
                from: name, to: replacement, text: newText)
        }
        markUndo(label: "删除\(name)")
        return applyEditedText(
            newText, action: isGroup ? "删除策略组" : "删除节点")
    }

    /// select 组一键用最快成员（Pipe Use Fastest）。
    func useFastest(group: ProxyGroup) {
        let nodes = LatencyTester.expandedNodes(
            of: group, profile: profile)
        guard let best = nodes
            .filter({ latencies[$0.name] != nil })
            .min(by: { (latencies[$0.name] ?? .max)
                       < (latencies[$1.name] ?? .max) }) else {
            log("\(group.name)：暂无测速数据，先测速")
            return
        }
        select(group: group.name, member: best.name)
    }

    /// 恢复内置示例配置（替换前留快照，可恢复）。
    func restoreSampleProfile() {
        let result = replaceProfileText(
            SampleProfile.text,
            snapshotLabel: "恢复示例配置前")
        if result.applied { log("已恢复示例配置") }
    }

    /// 清空共享延迟表。
    func clearLatencies() {
        LatencyTester.clearLatencies()
        resolvedCache.removeAll()
        if !latencies.isEmpty {
            latencies = [:]
            latenciesVersion += 1
        }
        lastLatencyTestAt = nil
        log("已清空延迟数据")
    }

    /// 把策略名递归解析到最终节点名（select 取选择，url-test 取最低延迟，
    /// fallback 取第一个可达；无测速数据时取第一个成员）。首页展示预计出口用。
    func resolvedNodeName(policy: String, visited: Set<String> = []) -> String {
        // 顶层调用走备忘：策略页每行/组头/组尾都会调，
        // 递归解析（含 expandedNodes）只算一次。
        if visited.isEmpty, let cached = resolvedCache[policy] {
            return cached
        }
        let resolved = resolveNodeName(policy: policy, visited: visited)
        if visited.isEmpty {
            if resolvedCache.count > 5_000 {
                resolvedCache.removeAll()
            }
            resolvedCache[policy] = resolved
        }
        return resolved
    }

    private func resolveNodeName(policy: String, visited: Set<String>) -> String {
        if profile.proxy(named: policy) != nil { return policy }
        guard let group = profile.group(named: policy), !visited.contains(group.name) else {
            return policy
        }
        var visited = visited; visited.insert(group.name)
        // 装配成员口径（include-all-proxies 等），
        // 与引擎选路/global 判定一致。
        let members = RuleEngine.assembledMembers(
            of: group, profile: profile)
        switch group.kind {
        case .select:
            let member = OutboundModeDecider
                .effectiveSelectMember(
                    group: group, profile: profile,
                    selections: selections,
                    explicitGroups: explicitSelectionGroups)
            return resolvedNodeName(policy: member, visited: visited)
        case .urlTest:
            let nodes = LatencyTester.expandedNodes(of: group, profile: profile)
            if let best = nodes.filter({ latencies[$0.name] != nil })
                .min(by: { (latencies[$0.name] ?? .max) < (latencies[$1.name] ?? .max) }) {
                return best.name
            }
            return members.first.map { resolvedNodeName(policy: $0, visited: visited) } ?? "DIRECT"
        case .fallback:
            let nodes = LatencyTester.expandedNodes(of: group, profile: profile)
            if let first = nodes.first(where: { latencies[$0.name] != nil }) { return first.name }
            return members.first.map { resolvedNodeName(policy: $0, visited: visited) } ?? "DIRECT"
        case .loadBalance:
            return members.first.map {
                resolvedNodeName(policy: $0, visited: visited)
            } ?? "DIRECT"
        case .smart:
            let nodes = LatencyTester.expandedNodes(of: group, profile: profile)
            if let best = nodes.filter({ latencies[$0.name] != nil })
                .min(by: { (latencies[$0.name] ?? .max) < (latencies[$1.name] ?? .max) }) {
                return best.name
            }
            return members.first.map { resolvedNodeName(policy: $0, visited: visited) } ?? "DIRECT"
        case .subnet:
            let member = group.conditions.first {
                $0.key.lowercased() == "default"
            }?.value ?? members.first ?? "DIRECT"
            return resolvedNodeName(policy: member, visited: visited)
        }
    }

    /// 当前预计出口节点名（主策略组解析结果）。
    var currentNodeName: String {
        guard let name = currentGroupName else { return "DIRECT" }
        return resolvedNodeName(policy: name)
    }

    /// 当前预计出口节点的延迟（毫秒），未测为 nil。
    var currentLatency: Int? { latencies[currentNodeName] }
}
