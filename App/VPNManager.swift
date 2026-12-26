import Foundation
import NetworkExtension
import Combine
import ActivityKit
import WidgetKit

/// 管理 Packet Tunnel 的安装与启停（NETunnelProviderManager）。
@MainActor
final class VPNManager: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published var lastError: String?
    /// 连接前自检的非拦截警告（配置校验错误、全局
    /// 出口 DIRECT 等）：与 lastError 分离，隧道真
    /// 正连上只清 lastError、不清警告——旧版警告写
    /// 进 lastError，连上瞬间被清掉，用户看不到
    /// 「连上了但配置有问题」。下次自检重算覆盖，
    /// 手动断开时清掉。
    @Published private(set) var lastWarning: String?
    /// 运行中的隧道与当前配置不一致、需断开重连
    /// 才生效：兜底模式下连接后改了配置（隧道读
    /// 不到新配置），或切节点/模式下发失败。首页
    /// 据此出横幅 + 一键重连（见 HomeView）。
    @Published private(set) var pendingReconnect = false
    /// 点连接后的启动流程进行中（等 load/安装保存
    /// 系统配置）：此间状态仍是未连接，发布给首页
    /// 驱动电源钮忙碌态，免得用户以为没点上连点。
    @Published private(set) var startInFlight = false
    /// 一键重连进行中（断开等待 + 重新启动）：
    /// 发布给首页禁用重连按钮，防连点把刚启动的
    /// 连接又断掉。
    @Published private(set) var reconnectInFlight = false
    /// 本次连接建立时间（状态变为 connected 时记录，断开清空）；首页显示连接时长。
    @Published private(set) var connectedSince: Date?
    /// 按需连接（On Demand）是否启用：系统在网络变化/应用请求时
    /// 按规则自动拉起隧道。期望值持久化在 App Group，实际规则
    /// 写入 NEVPNManager 并保存到系统偏好。
    @Published private(set) var onDemandEnabled: Bool =
        SharedConfig.onDemandEnabled()
    /// 是否处于无 App Group 兜底模式（主 App 侧共享
    /// 容器不可用，配置经 providerConfiguration
    /// 下发）：自检时更新，发布给界面提示受限项与
    /// 需重连横幅（见 SharedConfig.fallbackLimitations）。
    /// 注意容器可能不对称（主 App 可用、隧道扩展
    /// 不可用，或反之），本标志只代表主 App 侧；
    /// 回拉/清空/下发因此无条件尝试 provider
    /// message，不以本标志为门控。
    @Published private(set) var usingFallbackMode: Bool =
        !SharedConfig.isContainerAvailable

    /// Tunnel 扩展 Bundle ID：主 Bundle ID + .tunnel，
    /// 随 Config/Signing.xcconfig 的 ORBIT_BUNDLE_ID 自动变化。
    static var tunnelBundleID: String { "\(SharedConstants.mainBundleID).tunnel" }

    private var manager: NETunnelProviderManager?
    /// load() 是否已完成：toggle 前必须等它，否则与
    /// init 的异步 load 竞态——toggle 先新建 manager
    /// 保存，load 后完成又把 manager 换成旧配置，
    /// start 打在未保存/已禁用的配置上静默失败。
    private var loaded = false
    /// 上次 load 是否失败：失败时 toggle 先重试
    /// load，不直接新建 manager 保存（系统里可能
    /// 已有配置，新建会重复/覆盖）。
    private var loadFailed = false
    /// 手动断开临时暂停 On Demand：期望值
    /// onDemandEnabled 不变，只把系统配置里的
    /// isOnDemandEnabled 关掉，防手动断开后被
    /// 规则立刻拉起；下次手动连接恢复。
    private var onDemandSuspendedByManualStop = false
    /// 进行中的 load：init 与 toggle 可能同时触发，
    /// 合并为一次，避免两次 load 互相覆盖 manager。
    private var loadTask: Task<Void, Never>?
    /// 连接看门狗代次：每次点连接/断开递增，旧看门狗
    /// 发现代次变化即退出，不误报新一轮连接。
    private var connectGeneration = 0
    private var watchdogTask: Task<Void, Never>?
    /// 用户主动点断开标记：区分「自己断的」与
    /// 「连接中途失败掉线」，后者要报失败原因。
    private var userRequestedStop = false
    /// 本轮连接是否真正到达过 connected：区分
    /// 「连上后被系统断开」与「连接中途失败」，
    /// 两者报错文案不同（见 updateStatus）。
    private var reachedConnected = false
    /// 断开中途用户又点连接：旧会话随后到达的
    /// disconnected 是预期收尾，不报掉线错误
    /// （新一轮启动的成败另行判定）。
    private var expectedDisconnect = false
    private var observer: NSObjectProtocol?
    /// 兜底运行中变更通知观察者（见
    /// SharedConfig.runtimeUpdateRequestedNotification）。
    private var runtimeUpdateObserver: NSObjectProtocol?
    /// 下发去抖代次：连点切节点/切模式合并为
    /// 一次 provider message（400ms 窗口）。
    private var runtimeUpdateGeneration = 0
    /// pendingReconnect 的两个来源分开记，任一
    /// 成立即置位：兜底模式连接后配置文本已变
    /// （与启动时指纹不一致），或切节点/模式
    /// provider message 下发失败。下发成功只清
    /// 后者，不清配置变更那条（下发包不含配置
    /// 文本，推成功也不代表新配置已生效）。
    private var pendingForProfileChange = false
    private var pendingForPushFailure = false
    /// 启动隧道那一刻生效配置文本的指纹：兜底
    /// 模式连接后改配置靠与它比对判定需重连；
    /// 系统按需拉起、App 后打开时无基线，首次
    /// 检查以当前文本为基线（见
    /// refreshPendingReconnect）。
    private var connectedProfileFingerprint: Int?
    /// Live Activity 速率采样：上次累计流量与采样时刻，
    /// 差分得字节/秒（与首页 LiveRate 同口径的累计源）。
    private var lastTrafficSample: (upload: Int64, download: Int64,
                                    date: Date)?
    private var liveActivityTimer: Timer?
    /// 上次回拉隧道日志时刻（兜底模式节流用）。
    private var lastTunnelLogFetch: Date?

    init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let conn = note.object as? NEVPNConnection else { return }
            Task { @MainActor in
                guard let self else { return }
                // 只认自家隧道的连接：系统里其它 VPN App
                // 的状态变化也会发此通知，不滤会把别人的
                // 已连接/断开误报到 Orbit 首页。manager
                // 尚未加载时先接受（load 完成会校准）。
                if let manager = self.manager,
                   conn !== manager.connection { return }
                self.updateStatus(conn.status)
            }
        }
        // 兜底模式运行中变更：selections/模式变更
        // 经 provider message 下发隧道热生效；
        // 容器可用时 SharedConfig 不发此通知，
        // 容器不对称（主 App 可用、隧道不可用）时
        // 靠下面 Darwin 通知补触发，下发本身无
        // 条件尝试（见 scheduleRuntimeUpdatePush）。
        runtimeUpdateObserver = NotificationCenter.default
            .addObserver(
                forName: SharedConfig
                    .runtimeUpdateRequestedNotification,
                object: nil, queue: .main
            ) { [weak self] _ in
                Task { @MainActor in
                    self?.scheduleRuntimeUpdatePush()
                }
            }
        observeConfigChanges()
        Task { await load() }
    }

    deinit {
        // Darwin 观察者持有的是 passUnretained 指针，
        // 不注销会在本对象释放后悬空回调。
        CFNotificationCenterRemoveEveryObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque())
    }

    /// 监听配置/模式变更的 Darwin 通知（与隧道
    /// 同名通知）：SharedConfig 的进程内下发通知
    /// 只在主 App 容器不可用时发，容器不对称时
    /// 切节点不会触发下发、隧道读的又是隔离副本，
    /// 故这里无条件监听补触发。回调是 C 函数指针
    /// 不能捕获，靠 observer 指针找回 self，
    /// 再切回 MainActor 处理。
    private func observeConfigChanges() {
        let center = CFNotificationCenterGetDarwinNotifyCenter()
        let observer = Unmanaged.passUnretained(self).toOpaque()
        let callback: CFNotificationCallback = {
            _, observer, _, _, _ in
            guard let observer else { return }
            let manager = Unmanaged<VPNManager>
                .fromOpaque(observer).takeUnretainedValue()
            Task { @MainActor in
                manager.handleConfigChangeNotification()
            }
        }
        CFNotificationCenterAddObserver(
            center, observer, callback,
            SharedConfig.profileChangedNotification as CFString,
            nil, .deliverImmediately)
        CFNotificationCenterAddObserver(
            center, observer, callback,
            SharedConfig.outboundModeChangedNotification
                as CFString,
            nil, .deliverImmediately)
    }

    /// 配置/模式变更后：兜底模式只查配置指纹判
    /// 定需重连（切节点下发已由进程内通知触发，
    /// 且隧道内脚本改模式也会发此 Darwin 通知，
    /// 此时下发会拿主 App 的旧值把脚本的改动
    /// 顶回去）；非兜底模式无条件尝试下发，
    /// 覆盖容器不对称时隧道读不到新选择的情形
    /// （容器真共享时下发与热重载同值，无害）。
    private func handleConfigChangeNotification() {
        if usingFallbackMode {
            refreshPendingReconnect()
        } else {
            scheduleRuntimeUpdatePush()
        }
    }

    /// 兜底模式连接后配置是否已变：生效文本指纹
    /// 与启动时基线比对，不同即置 pendingReconnect
    /// （改回原样则清）。首页出现时也会调用，补
    /// Darwin 通知未送达本进程的情形。非兜底或
    /// 未连接直接返回（容器共享时隧道热重载，
    /// 不需要重连提示）。
    func refreshPendingReconnect() {
        guard usingFallbackMode, isOn else { return }
        let fingerprint = Self.profileFingerprint()
        guard let baseline = connectedProfileFingerprint
        else {
            // 无基线（按需连接被系统拉起、App 后
            // 打开）：以当前文本为基线，之后再改
            // 才提示，不误报启动前就有的差异。
            connectedProfileFingerprint = fingerprint
            return
        }
        let changed = fingerprint != baseline
        if changed, !pendingForProfileChange {
            OrbitLog.feedback(.connection,
                "兜底模式：连接后配置已变更，运行中的"
                + "隧道仍是旧配置，断开重连后生效")
        }
        pendingForProfileChange = changed
        syncPendingReconnect()
    }

    private func syncPendingReconnect() {
        pendingReconnect = pendingForProfileChange
            || pendingForPushFailure
    }

    /// 生效配置文本指纹（进程内比对用，Hasher
    /// 随机种子只影响跨进程，不影响同进程相等性）。
    private static func profileFingerprint() -> Int {
        var hasher = Hasher()
        hasher.combine(SharedConfig.effectiveProfileText())
        return hasher.finalize()
    }

    /// 去抖下发运行中变更（切策略组/模式）。
    /// 不以 usingFallbackMode 为门控：容器可能
    /// 不对称（主 App 可用、隧道不可用），此时
    /// 隧道读不到共享存储的新选择，只有
    /// provider message 送得到；容器真共享时
    /// 下发与热重载同值，无害。未连接时不下发：
    /// 下次连接的启动包已含最新选择，无需提示。
    private func scheduleRuntimeUpdatePush() {
        guard isOn else { return }
        runtimeUpdateGeneration += 1
        let generation = runtimeUpdateGeneration
        Task { [weak self] in
            try? await Task.sleep(
                nanoseconds: 400_000_000)
            guard let self,
                  generation
                    == self.runtimeUpdateGeneration
            else { return }
            await self.pushRuntimeUpdate()
        }
    }

    /// 经 provider message 把最新 selections/模式
    /// 下发运行中的隧道（无条件尝试，理由见
    /// scheduleRuntimeUpdatePush）；隧道回 ok 才算
    /// 热生效，无响应/回错置 pendingReconnect，
    /// 首页横幅提示断开重连（旧版切了不生效且
    /// 界面无任何提示）。
    private func pushRuntimeUpdate() async {
        guard isOn,
              let session = manager?.connection
                as? NETunnelProviderSession,
              let data = SharedConfig
                .currentRuntimeUpdate()
                .providerMessageData() else { return }
        let response = await providerMessage(
            session, data: data, label: "runtime-update",
            force: false)
        if response == Data("ok".utf8) {
            OrbitLog.feedback(.connection,
                "策略组选择/出站模式已下发隧道并热生效"
                + "（无需重连）")
            // 只清下发失败这一来源：配置文本变更的
            // pending 不因下发成功而清（下发包不含
            // 配置文本）。
            pendingForPushFailure = false
            syncPendingReconnect()
        } else {
            pendingForPushFailure = true
            syncPendingReconnect()
            OrbitLog.error(.connection,
                "刚才的切换未能下发到运行中的隧道，"
                + "请断开后重新连接才生效"
                + "（首页已提示一键重连）")
        }
    }

    private func updateStatus(_ newStatus: NEVPNStatus) {
        let oldStatus = status
        let changed = newStatus != status
        if newStatus == .connected, status != .connected {
            connectedSince = Date()
        } else if newStatus == .disconnected || newStatus == .invalid {
            connectedSince = nil
        }
        status = newStatus
        if newStatus == .connected {
            reachedConnected = true
            // 真正连上才清失败横幅：此前 toggle 在
            // startVPNTunnel 同步返回后就清 lastError，
            // 隧道随后死掉时界面一片空白、无原因。
            // 只清 lastError：自检警告 lastWarning
            // 保留，连上了也要让用户看到配置问题。
            lastError = nil
            watchdogTask?.cancel()
            watchdogTask = nil
        }
        if changed {
            OrbitLog.feedback(.connection,
                              "连接状态：\(statusText)")
            // 非用户主动掉回未连接：连接中途失败、
            // 已连接被系统断开（扩展被杀/内存超限/
            // 系统设置里关掉等）都要明确报错，首页
            // 横幅 + 日志都有原因，不让用户只看到
            // 电源钮自己灭了。disconnecting 是断开
            // 的中间态（已连接掉线常经它到
            // disconnected），一并算入。
            if (oldStatus == .connecting
                || oldStatus == .reasserting
                || oldStatus == .connected
                || oldStatus == .disconnecting),
               newStatus == .disconnected
                || newStatus == .invalid,
               !userRequestedStop, !expectedDisconnect {
                lastError = reachedConnected
                    ? "连接已断开：隧道被系统终止或网络"
                        + "中断（非手动断开）。请点"
                        + "「查看日志」导出日志反馈，"
                        + "或重新点按连接。"
                    : "连接失败：隧道未能建立（扩展可能"
                        + "被系统杀掉或签名不匹配）。请点"
                        + "「查看日志」导出日志反馈。"
                OrbitLog.error(.connection,
                    "\(reachedConnected ? "连接已断开" : "连接失败")"
                    + "（非用户主动，状态 "
                    + "\(oldStatus.rawValue)"
                    + " → \(newStatus.rawValue)）")
            }
            if newStatus == .disconnected
                || newStatus == .invalid {
                // 已断开：下次连接的启动包含最新
                // 配置/选择，需重连提示与指纹基线
                // 一并作废。
                reachedConnected = false
                expectedDisconnect = false
                pendingForProfileChange = false
                pendingForPushFailure = false
                syncPendingReconnect()
                connectedProfileFingerprint = nil
            }
            if newStatus == .connected
                || newStatus == .disconnected {
                userRequestedStop = false
            }
        }
        syncLiveActivity()
        if changed {
            WidgetCenter.shared.reloadAllTimelines()
        }
    }

    var isOn: Bool { status == .connected || status == .connecting || status == .reasserting }
    var statusText: String {
        switch status {
        case .invalid: return "未安装"
        case .disconnected: return "未连接"
        case .connecting: return "连接中…"
        case .connected: return "已连接"
        case .reasserting: return "重连中…"
        case .disconnecting: return "断开中…"
        @unknown default: return "未知"
        }
    }

    /// 加载已保存的 VPN 配置（没有则新建待保存的）。
    /// 并发调用合并为一次实际加载。
    func load() async {
        if let loadTask {
            await loadTask.value
            return
        }
        let task = Task { @MainActor in await self.loadOnce() }
        loadTask = task
        await task.value
        loadTask = nil
    }

    private func loadOnce() async {
        defer { loaded = true }
        do {
            loadFailed = false
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
            }) {
                manager = existing
                onDemandEnabled = existing.isOnDemandEnabled
                SharedConfig.saveOnDemandEnabled(onDemandEnabled)
                updateStatus(existing.connection.status)
                OrbitLog.feedback(.connection,
                    "已加载系统 VPN 配置：provider="
                    + "\(Self.tunnelBundleID) "
                    + "enabled=\(existing.isEnabled) "
                    + "状态=\(statusText)")
            } else {
                // 系统里有 VPN 配置但 provider 对不上，
                // 多半是自签时扩展 Bundle ID 被改了后缀：
                // 记下来，导出日志能直接定位。
                let providers = managers.compactMap {
                    ($0.protocolConfiguration
                        as? NETunnelProviderProtocol)?
                        .providerBundleIdentifier
                }
                OrbitLog.feedback(.connection,
                    "系统无匹配的 Orbit VPN 配置"
                    + "（期望 provider=\(Self.tunnelBundleID)，"
                    + "现有=\(providers.isEmpty ? "无" : providers.joined(separator: ","))），"
                    + "点连接时新建")
            }
        } catch {
            loadFailed = true
            lastError = "加载 VPN 配置失败：\(error.localizedDescription)"
            OrbitLog.error(.connection, lastError ?? "")
        }
    }

    /// 连接前自检：App Group 容器、配置非空、校验
    /// 错误、内存水位，逐项写运行日志；硬伤（配置
    /// 为空/占位/兜底启动包超限）直接抛错给首页
    /// 横幅，不把注定失败的启动交给系统后静默死掉。
    /// 容器不可用不再拦截：改走无 App Group 兜底
    /// （配置经 providerConfiguration 下发，见
    /// SharedConfig 兜底段），日志明示受限项。
    /// 校验 error 只记录不拦截：引擎对多数问题有
    /// 降级处理，拦截会误伤能跑的配置。
    private func preflight(checkProfile: Bool = true) throws {
        let container = SharedConfig.containerURL
        usingFallbackMode = container == nil
        OrbitLog.feedback(.connection,
            "连接自检：App Group=\(SharedConfig.appGroup) "
            + "容器=\(container != nil ? "可用" : "不可用") "
            + "provider=\(Self.tunnelBundleID) "
            + String(format: "App 内存=%.1fMB",
                     MemoryGuard.footprintMB()))
        if container == nil {
            OrbitLog.feedback(.connection,
                "无 App Group 兜底模式：共享容器不可用"
                + "（\(SharedConfig.appGroup)，自签证书"
                + "多半不含此 App Group），配置改经 "
                + "providerConfiguration 下发隧道；"
                + SharedConfig.fallbackLimitations)
        }
        guard checkProfile else { return }
        // 本轮自检重算警告：先清旧的，配置已修好
        // 时不留过期横幅（checkProfile=false 的
        // 按需开关路径不走到这里，不误清）。
        lastWarning = nil
        let text = SharedConfig.effectiveProfileText()
        guard !text.trimmingCharacters(
            in: .whitespacesAndNewlines).isEmpty else {
            throw NSError(domain: "OrbitVPN", code: 2,
                userInfo: [NSLocalizedDescriptionKey:
                    "还没有配置：先在「配置」页添加配置"
                    + "或导入订阅，再开启连接。"])
        }
        // 占位配置（无节点起始文本/未改动的示例配置）
        // 不启动隧道：示例节点全是 example.com 假地址，
        // 启动后只会静默走不通。首页引导态已藏电源钮，
        // 这里拦快捷指令/小组件等其它入口，原因如实
        // 回到首页横幅与日志。模块/叠加层合并后文本
        // 不再与占位原文相等，不误伤。
        guard !SampleProfile.isPlaceholder(text) else {
            throw NSError(domain: "OrbitVPN", code: 5,
                userInfo: [NSLocalizedDescriptionKey:
                    "还没有真实节点：先在首页点「添加配置」"
                    + "或「订阅导入」加一份配置，再开启连接。"])
        }
        let result = SurgeParser.parse(text)
        // 兜底模式下启动包是隧道唯一配置来源：超限
        // 时系统可能拒绝保存 VPN 配置，连接前明确
        // 报错，不等保存/启动静默失败。
        if usingFallbackMode {
            let payload = TunnelBootstrapPayload.current(
                profileText: text,
                parsedProfile: result.profile)
            let bytes = payload.encodedDataWithinLimit()
                .data.count
            OrbitLog.feedback(.connection,
                "兜底启动包：\(bytes) 字节"
                + "（上限 \(TunnelBootstrapPayload.maxEncodedBytes)），"
                + "策略组选择 \(payload.selections.count) 项")
            guard bytes <= TunnelBootstrapPayload
                    .maxEncodedBytes else {
                throw NSError(domain: "OrbitVPN", code: 6,
                    userInfo: [NSLocalizedDescriptionKey:
                        "无 App Group 兜底模式下配置过大"
                        + "（启动包 \(bytes) 字节，超过 "
                        + "\(TunnelBootstrapPayload.maxEncodedBytes) "
                        + "字节上限），无法经系统通道下发"
                        + "隧道：请精简配置（删减节点/规则）"
                        + "后重试。"])
            }
        }
        let errors = result.issues.filter { $0.level == .error }
        OrbitLog.feedback(.connection,
            "连接自检：配置 \(result.profile.proxies.count) 节点 "
            + "\(result.profile.groups.count) 组 "
            + "\(result.profile.rules.count) 规则，"
            + "校验错误 \(errors.count) 条")
        for issue in errors.prefix(5) {
            OrbitLog.error(.profile,
                "配置校验错误 第\(issue.line)行：\(issue.message)")
        }
        // 校验错误提前上首页警告横幅（不拦截启动）：
        // 此前只记日志，隧道随后起不来时看门狗只报
        // 笼统原因，用户不知道先去改配置哪一行。
        // 走 lastWarning 不走 lastError：连上后
        // updateStatus 只清 lastError，警告保留；
        // 连接失败时看门狗的 lastError 也不被
        // 警告占位挡住。
        if let first = errors.first {
            lastWarning = "配置有 \(errors.count) 个校验错误"
                + (first.line > 0
                    ? "（第 \(first.line) 行：\(first.message)）"
                    : "（\(first.message)）")
                + "，隧道可能无法建立；可在「配置 > 校验报告」定位修改。"
        }
        // 全局模式出口自检：与隧道同一口径算预计
        // 出口，仍是 DIRECT/REJECT 且有真实节点时
        // 明确警告上横幅+日志（真机曾 global-proxy
        // 预计出口 DIRECT、全网不通却无任何提示）。
        // 不拦截启动：修复逻辑已跳过 DIRECT 组，
        // 到这里说明配置本身无可用非 DIRECT 出口。
        if SharedConfig.outboundMode() == "global-proxy" {
            let selections = SharedConfig.loadSelections()
            let explicit = SharedConfig
                .loadExplicitSelectionGroups()
            let target = OutboundModeDecider.globalPolicy(
                profile: result.profile,
                selections: selections,
                explicitGroups: explicit,
                explicitPolicy: SharedConfig.globalPolicy())
            let leaf = OutboundModeDecider.resolvedLeafName(
                policy: target, profile: result.profile,
                selections: selections,
                explicitGroups: explicit)
            OrbitLog.feedback(.connection,
                "全局模式预计出口：\(target) → \(leaf)")
            if OutboundModeDecider.isDirectOrReject(leaf),
               !result.profile.proxies.isEmpty {
                // 同校验错误走 lastWarning：连上后
                // 不被清掉（这正是连上后才暴露的
                // 问题），且不挡连接失败的报错。
                // 两条警告并存时后者覆盖前者：出口
                // 不通比校验错误更直接，校验明细
                // 仍在日志与校验报告里。
                lastWarning = "全局代理预计出口是 \(leaf)："
                    + "配置里没有可用的非直连策略组/节点，"
                    + "连接后流量将直连或被拒绝。"
                    + "请在「策略」页给策略组选一个节点。"
                OrbitLog.error(.connection,
                    "全局代理预计出口 \(leaf)（目标 \(target)），"
                    + "有 \(result.profile.proxies.count) 个节点"
                    + "却无可用出口，连接后将不通")
            }
        }
        // 内置数据存在性：缺失不拦截（回退无库），
        // 但日志要能看出 GEOIP 类规则为何不生效。
        // 只报打包预期内资源的缺失：geoIPCity 未打包
        // 是预期状态，不误报（见 BundledData）。
        let missing = BundledData.missingExpectedResources()
        if !missing.isEmpty {
            OrbitLog.warn(.system,
                "内置数据缺失："
                + missing.map(\.fileName)
                    .joined(separator: ", "))
        }
    }

    /// 安装（保存）VPN 配置到系统，首次会弹系统授权框。
    func installIfNeeded(checkProfile: Bool = true) async throws {
        try preflight(checkProfile: checkProfile)
        if manager == nil {
            manager = NETunnelProviderManager()
        }
        guard let manager else {
            throw NSError(domain: "OrbitVPN", code: 3,
                userInfo: [NSLocalizedDescriptionKey:
                    "VPN 配置对象创建失败"])
        }
        // 每次都刷新协议配置并强制启用：旧实现只在
        // 新建时设 isEnabled/provider，用户在系统设置
        // 里关掉该 VPN、或自签换了 Bundle ID 后，
        // 已保存配置处于禁用/指向旧扩展，start 只会
        // 静默失败、界面无活动连接。
        let proto = (manager.protocolConfiguration
            as? NETunnelProviderProtocol)
            ?? NETunnelProviderProtocol()
        proto.providerBundleIdentifier = Self.tunnelBundleID
        proto.serverAddress = "Orbit"   // 展示用，非真实服务器
        manager.protocolConfiguration = proto
        manager.localizedDescription = "Orbit"
        manager.isEnabled = true
        // 生效配置只解析一次：effectiveProfileText 含读共享
        // 存储 + 模块合并，SurgeParser 全量解析大配置不便宜，
        // 且本类在主线程，旧实现下面两个 apply 各解析一遍。
        let effectiveText = SharedConfig.effectiveProfileText()
        let parsedProfile = SurgeParser.parse(
            effectiveText).profile
        let general = parsedProfile.general
        // 每次保存同步刷新兜底启动包（生效配置 + 选择
        // 等启动必需项）：容器可用时作共享配置为空的
        // 备份，容器不可用时是隧道唯一配置来源；
        // 按需连接被系统拉起时用的也是这份快照，故
        // 保存即刷新、不等点连接。超限时容器可用则
        // 移除旧包防过期备份复活，容器不可用已在
        // preflight 拦截（checkProfile=false 的按需
        // 开关路径除外：此处明确报错不静默存坏配置）。
        let payload = TunnelBootstrapPayload.current(
            profileText: effectiveText,
            parsedProfile: parsedProfile)
        var providerConfiguration =
            proto.providerConfiguration ?? [:]
        let encoded = payload.encodedDataWithinLimit()
        let payloadData = encoded.data
        if encoded.droppedSubscriptionNodes {
            OrbitLog.warn(.connection,
                "启动包超限，已去掉随包订阅缓存节点"
                + "（隧道将靠共享缓存或重新拉取订阅）")
        }
        if !payloadData.isEmpty,
           payloadData.count <= TunnelBootstrapPayload
                .maxEncodedBytes {
            providerConfiguration[
                TunnelBootstrapPayload
                    .providerConfigurationKey] = payloadData
            OrbitLog.feedback(.connection,
                "兜底启动包已写入 VPN 配置："
                + "\(payloadData.count) 字节")
        } else if usingFallbackMode {
            throw NSError(domain: "OrbitVPN", code: 6,
                userInfo: [NSLocalizedDescriptionKey:
                    "无 App Group 兜底模式下配置过大"
                    + "（启动包 \(payloadData.count) "
                    + "字节，超过 "
                    + "\(TunnelBootstrapPayload.maxEncodedBytes) "
                    + "字节上限），无法经系统通道下发隧道："
                    + "请精简配置后重试。"])
        } else {
            providerConfiguration.removeValue(
                forKey: TunnelBootstrapPayload
                    .providerConfigurationKey)
            OrbitLog.warn(.connection,
                "配置过大（启动包 "
                + "\(payloadData.count) 字节），"
                + "未写入兜底启动包；共享容器可用，"
                + "隧道仍走共享存储")
        }
        proto.providerConfiguration = providerConfiguration
        manager.protocolConfiguration = proto
        applyOnDemandRules(to: manager, general: general)
        applyGeneralNetworkOptions(to: manager, general: general)
        do {
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
        } catch {
            // 保存失败自愈：先 loadFromPreferences
            // 与系统重同步（配置可能已被系统改动/
            // 处于 stale），重写关键字段后重试一次；
            // 再失败才抛给调用方明示。
            OrbitLog.warn(.connection,
                "VPN 配置保存失败，重同步后重试一次："
                + error.localizedDescription)
            try? await manager.loadFromPreferences()
            manager.protocolConfiguration = proto
            manager.localizedDescription = "Orbit"
            manager.isEnabled = true
            applyOnDemandRules(to: manager,
                               general: general)
            applyGeneralNetworkOptions(to: manager,
                                       general: general)
            try await manager.saveToPreferences()
            try await manager.loadFromPreferences()
        }
        // 保存后回读核验：系统拒绝/配置被禁用时
        // 在这里明确报错，不等 start 静默失败。
        let savedProvider = (manager.protocolConfiguration
            as? NETunnelProviderProtocol)?
            .providerBundleIdentifier
        OrbitLog.feedback(.connection,
            "VPN 配置已保存：provider=\(savedProvider ?? "无") "
            + "enabled=\(manager.isEnabled) "
            + "状态=\(manager.connection.status.rawValue)")
        guard manager.isEnabled,
              savedProvider == Self.tunnelBundleID else {
            throw NSError(domain: "OrbitVPN", code: 4,
                userInfo: [NSLocalizedDescriptionKey:
                    "VPN 配置保存后未启用或 provider 不匹配"
                    + "（enabled=\(manager.isEnabled)，"
                    + "provider=\(savedProvider ?? "无")，"
                    + "期望 \(Self.tunnelBundleID)）："
                    + "请确认自签时 Tunnel 扩展 Bundle ID "
                    + "为 App Bundle ID + .tunnel。"])
        }
        updateStatus(manager.connection.status)
    }

    /// 把当前期望的 On Demand 状态写入 manager（不保存）。
    private func applyOnDemandRules(to manager: NETunnelProviderManager?,
                                    general: [String: String]) {
        guard let manager else { return }
        let effective = onDemandEnabled
            && !onDemandSuspendedByManualStop
        manager.isOnDemandEnabled = effective
        if effective {
            // 规则计划见 Core/OnDemandPlan（顺序：SSID
            // 连接 → 域名连接 → 其它 Wi-Fi 断开；键名
            // 大小写不敏感、无效域名过滤并记日志）。
            // 注意：开启后系统可能立即拉起隧道，手动
            // 断开后也可能被规则重新拉起，关开关停用。
            let plan = OnDemandPlan.plan(general: general)
            if !plan.invalidDomains.isEmpty {
                OrbitLog.warn(.system,
                    "On Demand 域名细则无效已忽略："
                    + plan.invalidDomains
                        .joined(separator: ", "))
            }
            manager.onDemandRules = plan.rules.map { rule in
                switch rule {
                case .connectAnyInterface:
                    let connect = NEOnDemandRuleConnect()
                    connect.interfaceTypeMatch = .any
                    return connect
                case .connectWiFiSSIDs(let ssids):
                    let connect = NEOnDemandRuleConnect()
                    connect.interfaceTypeMatch = .wiFi
                    connect.ssidMatch = ssids
                    return connect
                case .connectDNSSearchDomains(let domains):
                    let connect = NEOnDemandRuleConnect()
                    connect.interfaceTypeMatch = .any
                    connect.dnsSearchDomainMatch = domains
                    return connect
                case .disconnectWiFi:
                    let disconnect = NEOnDemandRuleDisconnect()
                    disconnect.interfaceTypeMatch = .wiFi
                    return disconnect
                }
            }
        } else {
            manager.onDemandRules = []
        }
    }

    /// [General] include-all-networks 等（iOS 14+ NETunnel-
    /// ProviderProtocol 属性；后四者须配合 include-all-networks）。
    private func applyGeneralNetworkOptions(
        to manager: NETunnelProviderManager?,
        general: [String: String]) {
        guard let manager,
              let proto = manager.protocolConfiguration
                as? NETunnelProviderProtocol else { return }
        func flag(_ key: String) -> Bool {
            (general[key] ?? "").trimmingCharacters(
                in: .whitespaces).lowercased() == "true"
        }
        if #available(iOS 14.0, *) {
            proto.includeAllNetworks = flag("include-all-networks")
            if proto.includeAllNetworks {
                proto.excludeLocalNetworks =
                    !flag("include-local-networks")
                if #available(iOS 16.4, *) {
                    proto.excludeAPNs = !flag("include-apns")
                    proto.excludeCellularServices =
                        !flag("include-cellular-services")
                }
                if #available(iOS 17.4, *) {
                    proto.excludeDeviceCommunication =
                        !flag("include-device-communication")
                }
            }
        }
        // auto-suspend：系统休眠时断开（disconnectOnSleep）。
        proto.disconnectOnSleep = flag("auto-suspend")
        manager.protocolConfiguration = proto
    }

    /// 设置按需连接开关：安装/更新系统 VPN 配置并保存。
    func setOnDemandEnabled(_ enabled: Bool) async {
        let previous = onDemandEnabled
        // 用户显式改开关：手动断开的临时暂停作废，
        // 以新期望值为准立即生效。
        onDemandSuspendedByManualStop = false
        onDemandEnabled = enabled
        SharedConfig.saveOnDemandEnabled(enabled)
        do {
            try await installIfNeeded(checkProfile: false)
            lastError = nil
            logOnDemand(enabled)
        } catch {
            // 保存失败回滚开关与持久化：旧实现失败后
            // 界面仍显示已启用、系统里却没生效，
            // 用户以为按需连接在工作。
            onDemandEnabled = previous
            SharedConfig.saveOnDemandEnabled(previous)
            lastError = "按需连接设置失败：\(error.localizedDescription)"
            OrbitLog.error(.connection, lastError ?? "")
        }
    }

    private func logOnDemand(_ enabled: Bool) {
        OrbitLog.info(.system, "On Demand \(enabled ? "已启用" : "已停用")")
    }

    func toggle() async {
        // 一键重连进行中不接受电源点按：重连内部
        // 顺序调 performToggle 断开+启动，外部点按
        // 插进来会把刚启动的连接又断掉。
        guard !reconnectInFlight else {
            OrbitLog.feedback(.connection,
                              "重连进行中，忽略电源点按")
            return
        }
        await performToggle()
    }

    /// 一键重连（首页需重连横幅）：断开后等系统
    /// 真正回到未连接再启动，新启动包带最新
    /// 配置/选择。断开等待上限 10 秒，超时明示
    /// 失败不硬启动（disconnecting 中 start 可能
    /// 被系统吞掉）。
    func reconnect() async {
        guard isOn, !startInFlight, !reconnectInFlight
        else { return }
        reconnectInFlight = true
        defer { reconnectInFlight = false }
        OrbitLog.feedback(.connection,
            "用户点按一键重连（状态：\(statusText)）")
        await performToggle()
        for _ in 0..<50 {
            if status == .disconnected
                || status == .invalid { break }
            try? await Task.sleep(
                nanoseconds: 200_000_000)
            // 以系统真实状态为准，不只等通知。
            if let live = manager?.connection.status {
                updateStatus(live)
            }
        }
        guard status == .disconnected
                || status == .invalid else {
            lastError = "重连失败：隧道未能断开"
                + "（状态：\(statusText)），请稍后再试"
                + "或到系统设置里断开 Orbit 后重连。"
            OrbitLog.error(.connection, lastError ?? "")
            return
        }
        await performToggle()
    }

    private func performToggle() async {
        // 点连接/断开恒记日志：反馈时能确认用户
        // 确实点过、当时状态是什么。
        OrbitLog.feedback(.connection,
            isOn ? "用户点按断开连接（状态：\(statusText)）"
                 : "用户点按开启连接（状态：\(statusText)）")
        // 启动进行中再点 = 忽略，不取消：1.0.7
        // 预拉最长等 10 秒、界面无反馈，用户连点
        // 被当成取消，连接永远打不开。启动本身只剩
        // load+install+start（秒级），连上/连接中后
        // 点按走 isOn 断开路径，不需要启动期取消。
        // 必须在代次递增前返回，否则会作废在途启动。
        if startInFlight, !isOn {
            OrbitLog.feedback(.connection,
                              "启动进行中，忽略重复点按")
            return
        }
        // 点连接即置忙碌态并发布：load/install 等待
        // 期状态仍是未连接，首页电源钮靠
        // startInFlight 显示忙碌，不让用户以为
        // 没点上而连点。断开路径不置（状态本身
        // 的 disconnecting 已是忙碌态）。
        let starting = !isOn
        if starting { startInFlight = true }
        defer { if starting { startInFlight = false } }
        // 等 init 的异步 load 完成再操作 manager，
        // 防竞态把 start 打在旧/未保存配置上。
        if !loaded { await load() }
        if loadFailed {
            // load 失败自愈：重试 load 一次，仍失败
            // 不直接新建配置（防重复/覆盖系统里
            // 已有配置），明示原因等用户再点。
            await load()
            if loadFailed {
                lastError = "加载 VPN 配置失败，"
                    + "已重试仍未成功，请再点一次连接；"
                    + "仍失败请导出日志反馈。"
                OrbitLog.error(.connection,
                               lastError ?? "")
                return
            }
        }
        connectGeneration += 1
        let generation = connectGeneration
        watchdogTask?.cancel()
        watchdogTask = nil
        do {
            if isOn {
                userRequestedStop = true
                // 断开前回拉（无条件尝试，容器不对称
                // 时共享文件里没有隧道记录）：隧道
                // 进程停后内存日志/流量/DNS 记录即
                // 丢失，先 force 回拉一轮再断；三条并发、
                // 总预算 2 秒封顶，不再串行最长
                // 15 秒阻塞断开。回拉失败不挡断开。
                await fetchTunnelSnapshot(
                    force: true, budgetSeconds: 2)
                // 代次校验：回拉等待期间用户又点了
                // 连接（新代次），旧 stop 作废，
                // 不杀新连接。
                guard generation == connectGeneration
                else {
                    OrbitLog.feedback(.connection,
                        "断开已被新的点按取代，取消本次断开")
                    return
                }
                // 手动断开临时暂停 On Demand：期望
                // 值不变，只关系统配置开关，防断开
                // 后被规则立刻拉起（手动断开不粘）；
                // 下次手动连接在 install 前恢复。
                // 保存失败不挡断开，但日志明示可能
                // 被按需规则重新拉起。
                if onDemandEnabled, let manager {
                    onDemandSuspendedByManualStop = true
                    manager.isOnDemandEnabled = false
                    do {
                        try await manager
                            .saveToPreferences()
                        OrbitLog.feedback(.connection,
                            "手动断开：按需连接已临时暂停，"
                            + "下次手动连接时恢复")
                    } catch {
                        OrbitLog.warn(.connection,
                            "临时暂停按需连接失败，断开后"
                            + "可能被规则重新拉起："
                            + error.localizedDescription)
                    }
                    guard generation
                            == connectGeneration else {
                        OrbitLog.feedback(.connection,
                            "断开已被新的点按取代，"
                            + "取消本次断开")
                        return
                    }
                }
                manager?.connection.stopVPNTunnel()
                OrbitLog.feedback(.connection,
                                  "已请求系统断开隧道")
                lastError = nil
                // 手动断开清自检警告：警告是针对本轮
                // 连接的，下次连接自检会重算。
                lastWarning = nil
            } else {
                userRequestedStop = false
                // 断开收尾中点连接：旧会话的
                // disconnected 是预期收尾，不报错。
                if status == .disconnecting {
                    expectedDisconnect = true
                }
                // 手动连接恢复被手动断开临时暂停的
                // On Demand（install 时写回系统）。
                onDemandSuspendedByManualStop = false
                lastError = nil
                // 预拉订阅/规则集放后台，不阻塞连接：
                // 1.0.7 在这里 await 最长 10 秒，缓存
                // 过期时点连接毫无反应、连点又被取消，
                // 真机表现为「打都打不开」。先按现有
                // 缓存把隧道拉起来，预拉在后台继续，
                // 隧道内刷新兜底；失败只记日志。
                Task {
                    let prefetchErrors = await SharedConfig
                        .prefetchRemoteResourcesBeforeConnect()
                    for error in prefetchErrors {
                        OrbitLog.warn(.profile,
                            "后台预拉：\(error)")
                    }
                }
                try await installIfNeeded()
                // 安装等待期间用户又点了断开（或连点
                // 电源）：代次已变，本次启动作废，
                // 不出现「点了断开却连上了」。
                guard generation == connectGeneration,
                      !userRequestedStop else {
                    OrbitLog.feedback(.connection,
                        "启动已被新的点按取代，取消本次启动")
                    return
                }
                guard let manager else {
                    throw NSError(domain: "OrbitVPN", code: 5,
                        userInfo: [NSLocalizedDescriptionKey:
                            "VPN 配置不存在，无法启动隧道"])
                }
                // 记启动时配置指纹基线：兜底模式连接
                // 后改配置靠它判定需重连（install 已
                // 把这份配置写进启动包，此刻文本与
                // 隧道将运行的一致）。
                connectedProfileFingerprint =
                    Self.profileFingerprint()
                try manager.connection.startVPNTunnel()
                OrbitLog.feedback(.connection,
                    "已请求系统启动隧道，等待连接…")
                OrbitLog.flush()
                startConnectWatchdog(generation: generation)
            }
        } catch {
            // 常见原因：无 NetworkExtension entitlement /
            // 用户拒绝授权 / App Group 不匹配（自检已拦截）。
            // 不再无条件清 lastError：失败原因必须留在
            // 首页横幅，直到真正连上（updateStatus 清）。
            lastError = "连接失败：\(Self.friendlyMessage(error))"
            OrbitLog.error(.connection, lastError ?? "")
            OrbitLog.flush()
        }
    }

    /// 经 provider message 回拉隧道内存日志并合并
    /// 进本进程日志环，日志页/导出据此带上隧道侧
    /// 记录。无条件尝试、不以 usingFallbackMode
    /// 门控：容器可能不对称（主 App 可用、隧道
    /// 不可用），此时共享文件里没有隧道记录，
    /// provider message 是唯一通道；容器真共享
    /// 时回拉与共享文件同源，合并按 id 去重、
    /// 流量快照整表替换，不会双计。force=false
    /// 时 10 秒内不重复拉（日志页 3 秒轮询不放大
    /// provider message）；导出前 force=true 保证
    /// 最新。隧道未连接/无响应时静默返回（导出
    /// 仍含 App 侧日志，不因回拉失败挡住导出）。
    func fetchTunnelLogs(force: Bool = false) async {
        await fetchTunnelSnapshot(force: force)
    }

    /// 经 provider message 回拉隧道日志+流量+DNS
    /// 记录快照（无条件尝试，理由见 fetchTunnelLogs）。
    /// 失败必须留痕（旧版全静默，导出只有 App
    /// 日志、请求恒 0 无从定位）：未连接跳过/
    /// 抛错/超时/空响应都记一行。
    func fetchTunnelSnapshot(
        force: Bool = false,
        budgetSeconds: Double = 5) async {
        guard isOn,
              let session = manager?.connection
                as? NETunnelProviderSession else {
            if force {
                OrbitLog.feedback(.connection,
                    "隧道日志/流量回拉跳过：隧道未连接"
                    + "（状态 \(statusText)），导出仅含"
                    + " App 侧记录；保持连接再导出可带"
                    + "隧道记录")
            }
            return
        }
        if !force, let last = lastTunnelLogFetch,
           Date().timeIntervalSince(last) < 10 { return }
        lastTunnelLogFetch = Date()
        // 三条回拉并发（旧串行每条超时 5 秒，
        // 断开路径最长阻塞 15 秒）；每条超时
        // = 总预算，断开时传 2 秒封顶。
        async let logsData = providerMessage(
            session, "logs", force: force,
            timeout: budgetSeconds)
        async let trafficData = providerMessage(
            session, "traffic", force: force,
            timeout: budgetSeconds)
        async let dnsData = providerMessage(
            session, "dns", force: force,
            timeout: budgetSeconds)
        let fetchedLogs = await logsData
        let fetchedTraffic = await trafficData
        let fetchedDNS = await dnsData
        if let data = fetchedLogs {
            let added = OrbitLog.ingestRemoteEntries(
                OrbitLog.decodeEntries(data))
            if added > 0 {
                OrbitLog.feedback(.connection,
                    "已回拉隧道日志 \(added) 条")
            } else if force {
                OrbitLog.feedback(.connection,
                    "隧道日志回拉完成：无新增条目")
            }
        }
        if let data = fetchedTraffic,
           let snap = TrafficStore.decodeSnapshot(data) {
            TrafficStore.ingestRemoteSnapshot(snap)
            if force {
                OrbitLog.feedback(.connection,
                    "已回拉隧道流量：请求 "
                    + "\(snap.records.count) 条，累计上行 "
                    + "\(snap.upload) B，下行 "
                    + "\(snap.download) B")
            }
        }
        if let data = fetchedDNS,
           let records = DNSResolutionLog
            .decodeSnapshot(data) {
            let added = DNSResolutionLog
                .ingestRemote(records)
            if force {
                OrbitLog.feedback(.connection,
                    "已回拉隧道 DNS 记录 \(records.count) 条"
                    + "（新增 \(added) 条）")
            }
        } else if force {
            OrbitLog.feedback(.connection,
                "隧道 DNS 记录回拉无数据（隧道可能为"
                + "旧版本或尚无解析记录）")
        }
    }

    /// 清空同步到隧道：只清主 App 本地记录，隧道
    /// 内存里还有一份，下次回拉全部复活。先经
    /// provider message 让隧道清空，成功才算
    /// 同步。无条件尝试、不以 usingFallbackMode
    /// 门控（容器不对称时隧道那份不在共享文件
    /// 里；容器真共享时清隧道内存与清共享文件
    /// 同效）。未连接时隧道无记录可清，返回 true。
    func clearTunnelTraffic() async -> Bool {
        await clearTunnel(kind: "clear-traffic",
                          label: "请求记录")
    }

    func clearTunnelLogs() async -> Bool {
        await clearTunnel(kind: "clear-logs",
                          label: "运行日志")
    }

    private func clearTunnel(kind: String,
                             label: String) async -> Bool {
        guard isOn,
              let session = manager?.connection
                as? NETunnelProviderSession else {
            return true
        }
        let response = await providerMessage(
            session, kind, force: true)
        if response == Data("ok".utf8) {
            OrbitLog.feedback(.connection,
                "已同步清空隧道\(label)")
            return true
        }
        OrbitLog.error(.connection,
            "同步清空隧道\(label)失败：隧道无响应，"
            + "下次回拉可能复活旧记录；"
            + "断开重连后再清空可彻底清除")
        return false
    }

    private func providerMessage(
        _ session: NETunnelProviderSession,
        _ message: String, force: Bool,
        timeout: Double = 5) async -> Data? {
        await providerMessage(
            session, data: Data(message.utf8),
            label: message, force: force,
            timeout: timeout)
    }

    private func providerMessage(
        _ session: NETunnelProviderSession,
        data messageData: Data, label message: String,
        force: Bool, timeout: Double = 5) async -> Data? {
        await withCheckedContinuation { continuation in
            let lock = NSLock()
            var resumed = false
            let resumeOnce: (Data?) -> Void = { value in
                lock.lock()
                let shouldResume = !resumed
                resumed = true
                lock.unlock()
                if shouldResume {
                    continuation.resume(returning: value)
                }
            }
            do {
                try session.sendProviderMessage(
                    messageData) { response in
                    if response == nil, force {
                        OrbitLog.feedback(.connection,
                            "隧道 \(message) 回拉无响应数据")
                    }
                    resumeOnce(response)
                }
            } catch {
                if force {
                    OrbitLog.error(.connection,
                        "隧道 \(message) 回拉发送失败："
                        + error.localizedDescription)
                }
                resumeOnce(nil)
                return
            }
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + timeout) {
                    lock.lock()
                    let alreadyResumed = resumed
                    lock.unlock()
                    guard !alreadyResumed else { return }
                    if force {
                        OrbitLog.error(.connection,
                            "隧道 \(message) 回拉超时"
                            + "（\(Int(timeout)) 秒），"
                            + "隧道进程可能卡死或内存过高")
                    }
                    resumeOnce(nil)
                }
        }
    }

    /// 系统 NEVPNError 转大白话：原始描述常为英文
    /// 通用句，新用户看不懂该做什么。只补引导，
    /// 原始信息保留在括号里便于反馈定位。
    private static func friendlyMessage(_ error: Error) -> String {
        let nsError = error as NSError
        guard nsError.domain == NEVPNErrorDomain else {
            return error.localizedDescription
        }
        let hint: String
        switch NEVPNError.Code(rawValue: nsError.code) {
        case .configurationInvalid:
            hint = "VPN 配置无效，多半是自签时 Tunnel 扩展"
                + " Bundle ID/App Group 与 App 不一致"
        case .configurationDisabled:
            hint = "VPN 配置被系统禁用，请到系统设置 > 通用"
                + " > VPN 与设备管理里启用 Orbit"
        case .configurationStale:
            hint = "VPN 配置已过期，请再点一次连接重新保存"
        case .configurationReadWriteFailed:
            hint = "VPN 配置保存失败，可能未允许添加 VPN"
                + " 配置，请再点一次连接并在系统弹窗里允许"
        default:
            hint = "系统拒绝启动隧道"
        }
        return "\(hint)（\(error.localizedDescription)）。"
            + "请点「查看日志」导出日志反馈。"
    }

    /// 连接看门狗：startVPNTunnel 同步成功不等于隧道
    /// 起来。扩展被 jetsam 杀、签名不匹配、startTunnel
    /// 回 error 时，状态可能从未进入 connecting 就回到
    /// disconnected/invalid，旧 updateStatus 只报
    /// connecting→disconnected 一种路径，用户只看到
    /// 「没有活动连接」且无原因。看门狗在 3/8/20 秒
    /// 复查真实状态并明确报错；连上由 updateStatus
    /// 清横幅并取消看门狗。
    private func startConnectWatchdog(generation: Int) {
        watchdogTask = Task { @MainActor [weak self] in
            let checkpoints: [UInt64] = [
                3_000_000_000, 5_000_000_000, 12_000_000_000]
            var elapsed = 0
            for delay in checkpoints {
                try? await Task.sleep(nanoseconds: delay)
                elapsed += Int(delay / 1_000_000_000)
                guard let self, !Task.isCancelled,
                      generation == self.connectGeneration,
                      !self.userRequestedStop else { return }
                // 以系统真实状态为准，不信本地缓存。
                if let live = self.manager?.connection.status {
                    self.updateStatus(live)
                }
                switch self.status {
                case .connected:
                    return
                case .connecting, .reasserting, .disconnecting:
                    // disconnecting 多为旧会话收尾，
                    // 可能随即转 connecting，不立即判失败，
                    // 与连接中同等到 20 秒超时再报。
                    if elapsed >= 20 {
                        self.lastError =
                            "连接超时：隧道 20 秒未建立，"
                            + "扩展可能启动即被系统杀掉"
                            + "（内存超限）或卡在启动。"
                            + "请点「查看日志」导出日志反馈。"
                        OrbitLog.error(.connection,
                            self.lastError ?? "")
                        OrbitLog.flush()
                        return
                    }
                case .disconnected, .invalid:
                    if self.lastError == nil {
                        self.lastError =
                            "连接失败：系统未建立活动连接"
                            + "（状态=\(self.statusText)）。"
                            + "常见原因：自签的 Tunnel 扩展"
                            + "Bundle ID/App Group 不匹配、"
                            + "扩展内存超限被杀、配置错误。"
                            + "请点「查看日志」导出日志反馈。"
                    }
                    OrbitLog.error(.connection,
                        "看门狗：启动后 \(elapsed) 秒仍无活动连接，"
                        + "状态=\(self.statusText)")
                    OrbitLog.flush()
                    return
                @unknown default:
                    return
                }
            }
        }
    }
}

// MARK: - Live Activity 接线（iOS 16.1+）
//
// 状态变化时启动/更新/结束活动；连接期间每 30 秒采样
// 累计流量差分刷新速率。App 被挂起后定时器停转，活动
// 按 staleDate 过期变灰，不假装实时（无 APNs 推送）。
// 活动实例不缓存 id：每次从系统 activities 列表取，
// App 重启后也能接管/清理遗留活动。

extension VPNManager {
    private func syncLiveActivity() {
        guard #available(iOS 16.1, *) else { return }
        if isOn {
            startLiveActivityTimerIfNeeded()
            Task { await upsertLiveActivity() }
        } else {
            liveActivityTimer?.invalidate()
            liveActivityTimer = nil
            lastTrafficSample = nil
            Task { await endLiveActivities() }
        }
    }

    private func startLiveActivityTimerIfNeeded() {
        guard liveActivityTimer == nil else { return }
        let timer = Timer(timeInterval: 30, repeats: true) {
            [weak self] _ in
            Task { @MainActor in
                guard let self, self.isOn else { return }
                if #available(iOS 16.1, *) {
                    await self.upsertLiveActivity()
                }
            }
        }
        // 速率刷新不要求准点：tolerance 让系统
        // 合并唤醒省电（30 秒周期容忍 ±5 秒）。
        timer.tolerance = 5
        RunLoop.main.add(timer, forMode: .common)
        liveActivityTimer = timer
    }

    @available(iOS 16.1, *)
    private func liveActivityState()
        -> OrbitActivityAttributes.ContentState {
        let totals = TrafficStore.totals()
        let now = Date()
        var uploadRate: Double = 0
        var downloadRate: Double = 0
        if let last = lastTrafficSample {
            let elapsed = now.timeIntervalSince(last.date)
            if elapsed > 0.5 {
                uploadRate = Double(max(0, totals.upload - last.upload))
                    / elapsed
                downloadRate = Double(
                    max(0, totals.download - last.download)) / elapsed
            }
        }
        lastTrafficSample = (totals.upload, totals.download, now)
        let profile = OrbitIntentSupport.currentProfile()
        let node = OrbitIntentSupport.currentNodeName(
            profile: profile,
            selections: SharedConfig.loadSelections(),
            latencies: LatencyTester.loadLatencies())
        return OrbitActivityAttributes.ContentState(
            connected: status == .connected,
            statusText: statusText,
            modeTitle: OrbitIntentSupport.modeTitle(
                SharedConfig.outboundMode()),
            nodeName: node,
            uploadRate: uploadRate,
            downloadRate: downloadRate,
            updatedAt: now)
    }

    @available(iOS 16.1, *)
    private func upsertLiveActivity() async {
        guard ActivityAuthorizationInfo().areActivitiesEnabled
        else { return }
        let state = liveActivityState()
        if let activity = Activity<OrbitActivityAttributes>
            .activities.first {
            await update(activity, with: state)
            return
        }
        let attributes = OrbitActivityAttributes(
            startedAt: connectedSince ?? Date())
        do {
            if #available(iOS 16.2, *) {
                _ = try Activity.request(
                    attributes: attributes,
                    content: ActivityContent(
                        state: state,
                        staleDate: Date().addingTimeInterval(120)),
                    pushType: nil)
            } else {
                _ = try Activity.request(
                    attributes: attributes,
                    contentState: state,
                    pushType: nil)
            }
        } catch {
            OrbitLog.warn(.system,
                          "Live Activity 启动失败：\(error.localizedDescription)")
        }
    }

    @available(iOS 16.1, *)
    private func update(
        _ activity: Activity<OrbitActivityAttributes>,
        with state: OrbitActivityAttributes.ContentState
    ) async {
        if #available(iOS 16.2, *) {
            await activity.update(ActivityContent(
                state: state,
                staleDate: Date().addingTimeInterval(120)))
        } else {
            await activity.update(using: state)
        }
    }

    @available(iOS 16.1, *)
    private func endLiveActivities() async {
        for activity in Activity<OrbitActivityAttributes>.activities {
            if #available(iOS 16.2, *) {
                await activity.end(nil, dismissalPolicy: .immediate)
            } else {
                await activity.end(
                    using: activity.contentState,
                    dismissalPolicy: .immediate)
            }
        }
    }
}
