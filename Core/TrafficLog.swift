import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// 跨进程共享常量（App / Tunnel / Widget 共用）。
/// 本文件自包含（不依赖其余 Core），供 Widget target 单独编入。
public enum SharedConstants {
    /// 主 App 的 Bundle ID，由当前进程的 bundle id 推导：
    /// App 本身即主 id，Tunnel/Widget 后缀 .tunnel/.widget 去掉即主 id。
    /// 签名时只改 Config/Signing.xcconfig 的 ORBIT_BUNDLE_ID，
    /// 代码无需同步修改。无 bundle id（单测宿主等）回退占位值。
    public static var mainBundleID: String {
        guard let id = Bundle.main.bundleIdentifier, !id.isEmpty else {
            return "com.example.orbit"
        }
        for suffix in [".tunnel", ".widget", ".share", ".tests"] where id.hasSuffix(suffix) {
            return String(id.dropLast(suffix.count))
        }
        return id
    }
    /// App Group：group.<主 Bundle ID>，与 Signing.xcconfig 的
    /// ORBIT_APP_GROUP 默认推导一致；若在 xcconfig 里单独改了
    /// ORBIT_APP_GROUP，须保证仍等于 group.<ORBIT_BUNDLE_ID>，
    /// 否则跨进程共享会静默失效（见 docs/device-testing.md）。
    public static var appGroup: String { "group.\(mainBundleID)" }
    /// Tunnel 扩展 Bundle ID。Widget/控件/Intent 从
    /// loadAllFromPreferences 里挑配置时必须按它过滤：
    /// 旧实现取 managers.first / 任一已连接，其它
    /// VPN App 的配置会被当成 Orbit 显示/开关。
    public static var tunnelBundleID: String {
        "\(mainBundleID).tunnel"
    }
}


/// 小组件策略组快照：只含组名/类型/成员名/subnet 默认
/// 策略，不含节点地址、密码、policy-path 订阅链接等
/// 敏感字段。配置文本已 AES-GCM 加密落盘，Widget target
/// 不编入解密层、也无共享 Keychain entitlement，直接读
/// profileText 只能读到密文 Data（string 为 nil），故由
/// 主 App 在每次解析生效配置后发布这份非敏感快照。
public struct WidgetGroupSnapshot: Codable, Equatable {
    public var name: String
    public var kind: String
    public var members: [String]
    public var defaultPolicy: String?
    public init(name: String, kind: String, members: [String],
                defaultPolicy: String? = nil) {
        self.name = name; self.kind = kind
        self.members = members; self.defaultPolicy = defaultPolicy
    }
}

public enum WidgetSnapshotStore {
    public static let groupsKey = "orbit.widget.groups"

    /// 写入快照；内容未变化不写，返回是否变化
    /// （调用方据此决定是否刷新小组件时间线）。
    @discardableResult
    public static func saveGroups(
        _ groups: [WidgetGroupSnapshot]) -> Bool {
        // 有界快照：组数/成员数/名字长度封顶，异常
        // 大配置不把小组件内存与 defaults 撑爆。
        let bounded = groups.prefix(64).map { group in
            WidgetGroupSnapshot(
                name: String(group.name.prefix(128)),
                kind: String(group.kind.prefix(32)),
                members: group.members.prefix(256).map {
                    String($0.prefix(128))
                },
                defaultPolicy: group.defaultPolicy.map {
                    String($0.prefix(128))
                })
        }
        guard let defaults = UserDefaults(
                suiteName: SharedConstants.appGroup),
              let data = try? JSONEncoder().encode(bounded)
        else { return false }
        if defaults.data(forKey: groupsKey) == data {
            return false
        }
        defaults.set(data, forKey: groupsKey)
        return true
    }

    public static func loadGroups() -> [WidgetGroupSnapshot] {
        guard let data = UserDefaults(
                suiteName: SharedConstants.appGroup)?
                .data(forKey: groupsKey),
              let groups = try? JSONDecoder().decode(
                [WidgetGroupSnapshot].self, from: data)
        else { return [] }
        return groups
    }
}

/// 一条连接的流量记录（Tunnel 写入，App 读取）。
public struct TrafficRecord: Codable, Identifiable, Equatable {
    /// 唯一 ID（旧记录无此字段时回退 time-host-port，Codable 兼容）。
    public var recordID: String? = UUID().uuidString
    public var id: String {
        recordID ?? "\(time.timeIntervalSince1970)-\(host)-\(port)"
    }
    public let time: Date
    public let host: String
    public let port: Int
    public let rule: String        // 命中的规则原文（或 FINAL 等）
    public let policy: String      // 最终节点名
    public var upload: Int64       // 客户端 -> 上游 字节
    public var download: Int64     // 上游 -> 客户端 字节
    public let failed: Bool
    /// HTTP 捕获 body 预览（UTF-8 截断 4KB，仅缓冲路径记录）。
    public var requestBodyPreview: String?
    public var responseBodyPreview: String?

    public init(time: Date = Date(), host: String, port: Int, rule: String,
                policy: String, upload: Int64 = 0, download: Int64 = 0,
                failed: Bool = false,
                requestBodyPreview: String? = nil,
                responseBodyPreview: String? = nil) {
        self.time = time; self.host = host; self.port = port; self.rule = rule
        self.policy = policy; self.upload = upload; self.download = download
        self.failed = failed
        self.requestBodyPreview = requestBodyPreview.map {
            String($0.prefix(4096))
        }
        self.responseBodyPreview = responseBodyPreview.map {
            String($0.prefix(4096))
        }
    }
}

/// 流量日志共享存储：App Group 容器内 JSON 文件（最多保留最近 500 条），
/// 另有累计上下行总量。Tunnel 与 App 共用；跨进程读写经
/// SharedFileCoordinator（flock + NSFileCoordinator + 原子写）协调，
/// 追加的「读-改-写」在同一把跨进程锁内完成，避免互相覆盖。
///
/// 写入合并（热路径优化）：append 只入内存待写批（每连接
/// 结束调用一次，此前同步全量读 500 条 JSON→改→双文件
/// 原子写+flock，压在 Relay 收尾线程上）。待写批满 32 条
/// 或 2 秒后在 utility 队列整批落盘；进程内缓存已落盘
/// 记录/总量，落盘时以文件大小+修改时间检测他进程
/// （App 清空/改写）变更，变更则重读后再合并待写批，
/// 不复活已清空记录。代价：进程被强杀时至多丢最近
/// 2 秒/32 条记录与对应总量增量（诊断数据可接受；
/// 隧道正常停止经 flush() 同步落盘不丢）。
/// loadRecords/totals 先 flush 待写批再读文件，
/// 保持读己之写与跨进程最新值。
public enum TrafficStore {
    private static let maxRecords = 500
    private static let flushBatchSize = 32
    private static let flushInterval: TimeInterval = 2

    private static let containerURL: URL? =
        FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier:
                SharedConstants.appGroup)
    private static var recordsURL: URL? { containerURL?.appendingPathComponent("traffic-records.json") }
    private static var totalsURL: URL? { containerURL?.appendingPathComponent("traffic-totals.json") }

    private struct Totals: Codable { var upload: Int64 = 0; var download: Int64 = 0 }

    /// 待写批与缓存只在 queue 上访问（append 经 lock
    /// 入批后异步投递，调用线程不等 IO）。
    private static let queue = DispatchQueue(
        label: "com.example.orbit.traffic-store", qos: .utility)
    private static let pendingLock = NSLock()
    private static var pending: [TrafficRecord] = []
    private static var flushScheduled = false
    // 以下只在 queue 上访问。
    private static var cachedRecords: [TrafficRecord]?
    private static var cachedTotals: Totals?
    private static var cachedStamp: String?
    /// capture 开关缓存（2 秒节流读 UserDefaults，
    /// 此前每条记录构造 suite 并查一次）。
    private static var captureEnabled = true
    private static var captureCheckedAt = Date.distantPast

    public static func append(_ record: TrafficRecord) {
        // LocalAPI /v1/features/capture 开关（默认开）：
        // 关闭时不记录请求明细与流量统计。
        pendingLock.lock()
        let now = Date()
        if now.timeIntervalSince(captureCheckedAt) >= 2 {
            captureCheckedAt = now
            captureEnabled = UserDefaults(
                suiteName: SharedConstants.appGroup)?
                .object(forKey: "orbit.feature.capture")
                as? Bool ?? true
        }
        guard captureEnabled else {
            pendingLock.unlock()
            return
        }
        pending.append(record)
        if pending.count > 1024 {
            // 落盘异常阻塞时丢最旧诊断记录，
            // 防待写批无界积压占扩展内存。
            pending.removeFirst(pending.count - 1024)
        }
        let shouldFlushNow = pending.count >= flushBatchSize
        let shouldSchedule = !flushScheduled && !shouldFlushNow
        if shouldSchedule { flushScheduled = true }
        pendingLock.unlock()
        if shouldFlushNow {
            queue.async { flushPendingLocked() }
        } else if shouldSchedule {
            queue.asyncAfter(deadline: .now() + flushInterval) {
                pendingLock.lock()
                flushScheduled = false
                pendingLock.unlock()
                flushPendingLocked()
            }
        }
    }

    /// 同步落盘待写批（隧道停止/读取前调用）。
    public static func flush() {
        queue.sync { flushPendingLocked() }
    }

    /// 在 queue 上整批落盘：跨进程锁内检测外部变更、
    /// 合并待写批、双文件原子写。
    private static func flushPendingLocked() {
        pendingLock.lock()
        let batch = pending
        pending.removeAll(keepingCapacity: true)
        pendingLock.unlock()
        guard !batch.isEmpty else { return }
        SharedFileCoordinator.withLock {
            let stamp = fileStamp()
            if cachedRecords == nil || stamp != cachedStamp {
                cachedRecords = loadRecordsLocked()
                cachedTotals = loadTotalsLocked()
            }
            var all = cachedRecords ?? []
            all.append(contentsOf: batch)
            if all.count > maxRecords {
                all.removeFirst(all.count - maxRecords)
            }
            var t = cachedTotals ?? Totals()
            for record in batch {
                // 饱和相加：累计文件损坏/极端值不让
                // Int64 溢出陷阱。
                t.upload = Self.saturatingAdd(
                    t.upload, record.upload)
                t.download = Self.saturatingAdd(
                    t.download, record.download)
            }
            saveLocked(all, to: recordsURL)
            saveLocked(t, to: totalsURL)
            cachedRecords = all
            cachedTotals = t
            cachedStamp = fileStamp()
        }
    }

    /// 两文件大小+修改时间指纹（外部变更检测；
    /// 缺失记 "-1"）。
    private static func fileStamp() -> String {
        func stamp(_ url: URL?) -> String {
            guard let url,
                  let attrs = try? FileManager.default
                      .attributesOfItem(atPath: url.path),
                  let size = attrs[.size] as? Int,
                  let modified = attrs[.modificationDate]
                      as? Date
            else { return "-1" }
            return "\(size)@\(modified.timeIntervalSince1970)"
        }
        return stamp(recordsURL) + "|" + stamp(totalsURL)
    }

    static func saturatingAdd(_ a: Int64, _ b: Int64) -> Int64 {
        let (value, overflow) = a.addingReportingOverflow(b)
        if overflow { return b >= 0 ? Int64.max : Int64.min }
        return value
    }

    public static func loadRecords() -> [TrafficRecord] {
        flush()
        return SharedFileCoordinator.withLock {
            loadRecordsLocked()
        }
    }

    public static func totals() -> (upload: Int64, download: Int64) {
        flush()
        return SharedFileCoordinator.withLock {
            let t = loadTotalsLocked()
            return (t.upload, t.download)
        }
    }

    public static func clear() {
        pendingLock.lock()
        pending.removeAll()
        pendingLock.unlock()
        queue.sync {
            cachedRecords = nil
            cachedTotals = nil
            cachedStamp = nil
            SharedFileCoordinator.withLock {
                if let u = recordsURL {
                    SharedFileCoordinator.remove(u)
                }
                if let u = totalsURL {
                    SharedFileCoordinator.remove(u)
                }
            }
        }
    }

    private static func loadRecordsLocked() -> [TrafficRecord] {
        guard let u = recordsURL, let data = SharedFileCoordinator.read(u),
              let v = try? JSONDecoder().decode([TrafficRecord].self, from: data) else { return [] }
        return v
    }
    private static func loadTotalsLocked() -> Totals {
        guard let u = totalsURL, let data = SharedFileCoordinator.read(u),
              let v = try? JSONDecoder().decode(Totals.self, from: data) else { return Totals() }
        return v
    }
    private static func saveLocked<T: Encodable>(_ v: T, to url: URL?) {
        guard let url, let data = try? JSONEncoder().encode(v) else { return }
        SharedFileCoordinator.write(data, to: url)
    }
}

/// App / Tunnel 跨进程共享文件协调。
///
/// 两层保护：
/// 1. App Group 容器内锁文件上的 POSIX flock——跨进程互斥，覆盖
///    「读-改-写」复合操作（流量日志追加、延迟表合并、订阅/规则集/
///    脚本/GeoIP 缓存写入），避免两进程同时写互相覆盖或读到半成品。
/// 2. NSFileCoordinator 协调读写 + 原子写（.atomic 先写临时文件再
///    rename），与系统文件协调机制（iCloud/文件提供者等）兼容。
///
/// 进程内用递归锁保证同一线程嵌套调用（withLock 内再 read/write）
/// 不自死锁；flock 只在最外层获取。锁文件取不到（无 App Group
/// entitlement 等）时退化为仅进程内锁 + 原子写，功能不中断。
public enum SharedFileCoordinator {
    private static let recursiveLock = NSRecursiveLock()
    private static var depth = 0
    private static var lockFD: Int32 = -1

    private static var lockFileURL: URL? {
        let base = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier:
                    SharedConstants.appGroup)
            ?? FileManager.default.urls(for: .cachesDirectory,
                                        in: .userDomainMask).first
        return base?.appendingPathComponent(".orbit-shared.lock")
    }

    /// 在跨进程互斥下执行 body（可嵌套）。
    public static func withLock<T>(_ body: () throws -> T) rethrows -> T {
        recursiveLock.lock()
        defer { recursiveLock.unlock() }
        if depth == 0 { acquireFlock() }
        depth += 1
        defer {
            depth -= 1
            if depth == 0 { releaseFlock() }
        }
        return try body()
    }

    private static func acquireFlock() {
        guard let url = lockFileURL else { return }
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true)
        let fd = open(url.path, O_CREAT | O_RDWR, 0o644)
        guard fd >= 0 else { return }
        if flock(fd, LOCK_EX) == 0 {
            lockFD = fd
        } else {
            close(fd)
        }
    }

    private static func releaseFlock() {
        guard lockFD >= 0 else { return }
        flock(lockFD, LOCK_UN)
        close(lockFD)
        lockFD = -1
    }

    /// 协调读；文件不存在/不可读返回 nil。
    public static func read(_ url: URL) -> Data? {
        withLock {
            var result: Data?
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                readingItemAt: url, options: .withoutChanges,
                error: &coordError) { actual in
                result = try? Data(contentsOf: actual)
            }
            if coordError != nil {
                // 协调失败（沙盒/容器异常）时退回直读，仍有 flock 保护。
                result = try? Data(contentsOf: url)
            }
            return result
        }
    }

    /// 协调写（原子写）；成功返回 true。
    @discardableResult
    public static func write(_ data: Data, to url: URL) -> Bool {
        withLock {
            try? FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(),
                withIntermediateDirectories: true)
            var ok = false
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                writingItemAt: url, options: .forReplacing,
                error: &coordError) { actual in
                ok = (try? data.write(to: actual, options: .atomic)) != nil
            }
            if coordError != nil || !ok {
                ok = (try? data.write(to: url, options: .atomic)) != nil
            }
            return ok
        }
    }

    /// 协调删除（不存在视为成功）。
    public static func remove(_ url: URL) {
        withLock {
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                writingItemAt: url, options: .forDeleting,
                error: &coordError) { actual in
                try? FileManager.default.removeItem(at: actual)
            }
            if coordError != nil {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }
}

