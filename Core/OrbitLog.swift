import Foundation
import CoreFoundation
#if canImport(Darwin)
import Darwin
#endif

/// Orbit 统一日志系统（App 与 Tunnel 双进程汇聚）。
///
/// - 分级 debug/info/warn/error，分类连接/DNS/规则/节点/脚本/
///   MITM/内存/系统。
/// - 写入 App Group 共享文件 orbit.log（JSON Lines），环形限大小：
///   超过 2MB 截断保留后半，防爆磁盘；内存环形缓冲 1000 条。
/// - 敏感信息脱敏：password/psk/uuid/token 等键值、订阅链接
///   query、分享链接凭据一律打码后才落盘。
/// - 崩溃/被杀前最后日志：每条同步 append 落盘（FileHandle
///   write + 定期 synchronize），不依赖进程正常退出。
public enum OrbitLog {

    public enum Level: String, Codable, Sendable, CaseIterable {
        case debug, info, warn, error
        public var severity: Int {
            switch self {
            case .debug: return 0
            case .info: return 1
            case .warn: return 2
            case .error: return 3
            }
        }
    }

    public enum Category: String, Codable, Sendable, CaseIterable {
        case connection = "连接"
        case dns = "DNS"
        case rule = "规则"
        case node = "节点"
        case script = "脚本"
        case mitm = "MITM"
        case memory = "内存"
        case system = "系统"
        case profile = "配置"
    }

    public struct Entry: Codable, Identifiable, Equatable, Sendable {
        public var id: String
        public var time: Date
        public var level: Level
        public var category: Category
        public var process: String
        public var message: String

        public init(time: Date = Date(), level: Level,
                    category: Category, process: String,
                    message: String) {
            self.id = UUID().uuidString
            self.time = time
            self.level = level
            self.category = category
            self.process = process
            self.message = message
        }
    }

    /// 最低记录级别（debug 默认只进内存环，不落盘，省 IO）。
    public static var minimumFileLevel: Level = .info

    /// 全局最低级别（[General] loglevel 映射）：低于此级别
    /// 的日志不进内存环、不 NSLog、不落盘。默认 info
    /// （Surge 默认 notify）。error 恒记录。
    public static var minimumLevel: Level = .info

    /// Surge loglevel 值 -> Orbit 级别：
    /// verbose/trace/debug -> debug，info/notify -> info，
    /// warning/warn -> warn，error -> error；未知返回 nil。
    public static func level(forLoglevel raw: String?) -> Level? {
        switch raw?.trimmingCharacters(in: .whitespaces)
            .lowercased() {
        case "verbose", "trace", "debug": return .debug
        case "info", "notify": return .info
        case "warning", "warn": return .warn
        case "error": return .error
        default: return nil
        }
    }

    /// 当前生效的 loglevel 原始名（LocalAPI/设置页展示）。
    public static var currentLoglevelName: String {
        switch minimumLevel {
        case .debug: return "verbose"
        case .info: return "notify"
        case .warn: return "warning"
        case .error: return "error"
        }
    }

    /// 应用 [General] loglevel；未配置保持默认 notify，
    /// 未知值保持现状（校验期已给警告）。
    public static func applyLoglevel(general: [String: String]) {
        let raw = general.first {
            $0.key.lowercased() == "loglevel"
        }?.value
        if raw == nil {
            minimumLevel = .info
            minimumFileLevel = .info
            return
        }
        guard let level = level(forLoglevel: raw) else { return }
        minimumLevel = level
        // verbose 时 debug 也落盘（诊断场景）；其余文件
        // 阈值与全局一致，避免 warn 配置下文件仍刷 info。
        minimumFileLevel = level
    }

    private static let maxFileBytes = 2 * 1024 * 1024
    private static let maxMemoryEntries = 1000
    private static let lock = NSLock()
    private static var memoryRing: [Entry] = []
    private static var writeCount = 0

    private static var processName: String {
        let bundleID = Bundle.main.bundleIdentifier ?? ""
        if bundleID.hasSuffix(".tunnel") { return "Tunnel" }
        if bundleID.hasSuffix(".widget") { return "Widget" }
        return "App"
    }

    private static var logURL: URL? {
        FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: SharedConstants.appGroup)?
            .appendingPathComponent("orbit.log")
    }

    // MARK: - 写入

    public static func log(_ level: Level, _ category: Category,
                           _ message: String) {
        guard level == .error
                || level.severity >= minimumLevel.severity
        else { return }
        let entry = Entry(level: level, category: category,
                          process: processName,
                          message: redact(message))
        lock.lock()
        memoryRing.append(entry)
        if memoryRing.count > maxMemoryEntries {
            memoryRing.removeFirst(memoryRing.count - maxMemoryEntries)
        }
        lock.unlock()
        NSLog("[Orbit][%@][%@] %@",
              level.rawValue, category.rawValue, entry.message)
        guard level.severity >= minimumFileLevel.severity else { return }
        appendToFile(entry)
    }

    public static func debug(_ category: Category, _ message: String) {
        log(.debug, category, message)
    }
    public static func info(_ category: Category, _ message: String) {
        log(.info, category, message)
    }
    public static func warn(_ category: Category, _ message: String) {
        log(.warn, category, message)
    }
    public static func error(_ category: Category, _ message: String) {
        log(.error, category, message)
    }

    private static var warnedOnceKeys: Set<String> = []

    /// 同 key 只记一次的 warn（热路径重复提示防刷屏/防落盘 IO
    /// 放大；key 表上限 256，满后新 key 不再记录）。
    public static func warnOnce(_ key: String,
                                _ category: Category,
                                _ message: String) {
        lock.lock()
        let first = !warnedOnceKeys.contains(key)
            && warnedOnceKeys.count < 256
        if first { warnedOnceKeys.insert(key) }
        lock.unlock()
        if first { warn(category, message) }
    }

    private static func appendToFile(_ entry: Entry) {
        guard let url = logURL,
              let data = try? JSONEncoder().encode(entry) else { return }
        SharedFileCoordinator.withLock {
            let line = data + Data("\n".utf8)
            if let handle = try? FileHandle(forWritingTo: url) {
                defer { try? handle.close() }
                _ = try? handle.seekToEnd()
                try? handle.write(contentsOf: line)
                writeCount += 1
                // 每 50 条 fsync 一次；error 立即 fsync，
                // 保证被杀/崩溃前最后日志在盘上。
                if entry.level == .error || writeCount % 50 == 0 {
                    try? handle.synchronize()
                }
            } else {
                try? line.write(to: url, options: .atomic)
            }
            rotateIfNeeded(url: url)
        }
    }

    /// 环形截断：超上限保留后一半（按行对齐）。
    private static func rotateIfNeeded(url: URL) {
        guard let attrs = try? FileManager.default
                .attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? Int,
              size > maxFileBytes,
              let data = try? Data(contentsOf: url) else { return }
        var tail = data.suffix(maxFileBytes / 2)
        if let newline = tail.firstIndex(of: 0x0A) {
            tail = tail.suffix(from: tail.index(after: newline))
        }
        try? Data(tail).write(to: url, options: .atomic)
    }

    // MARK: - 读取 / 清空 / 导出

    /// 读取共享日志（最新在前），最多 limit 条。
    public static func loadEntries(limit: Int = 2000) -> [Entry] {
        guard let url = logURL,
              let data = SharedFileCoordinator.withLock({
                  SharedFileCoordinator.read(url)
              }),
              let text = String(data: data, encoding: .utf8)
        else { return memoryEntries() }
        let decoder = JSONDecoder()
        var entries: [Entry] = []
        for line in text.split(separator: "\n").suffix(limit) {
            if let entry = try? decoder.decode(
                Entry.self, from: Data(line.utf8)) {
                entries.append(entry)
            }
        }
        return entries.reversed()
    }

    public static func memoryEntries() -> [Entry] {
        lock.lock()
        defer { lock.unlock() }
        return Array(memoryRing.reversed())
    }

    public static func clear() {
        lock.lock()
        memoryRing.removeAll()
        lock.unlock()
        if let url = logURL {
            SharedFileCoordinator.withLock {
                SharedFileCoordinator.remove(url)
            }
        }
    }

    /// 导出为纯文本（分享/存文件用，已脱敏）。
    public static func exportText() -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return loadEntries(limit: 5000).reversed().map { entry in
            "[\(formatter.string(from: entry.time))] "
                + "[\(entry.process)] [\(entry.level.rawValue)] "
                + "[\(entry.category.rawValue)] \(entry.message)"
        }.joined(separator: "\n")
    }

    // MARK: - 脱敏

    /// 密码/密钥/订阅链接打码。规则：
    /// - key=value 敏感键（password/psk/uuid/token/secret/key/
    ///   auth-key/private-key 等）值替换为 •••
    /// - URL query 串整体打码（订阅链接常带 token）
    /// - 分享链接 scheme://userinfo@ 打码
    public static func redact(_ message: String) -> String {
        var result = message
        let sensitiveKeys = [
            "password", "passwd", "psk", "uuid", "token", "secret",
            "auth-key", "private-key", "preshared-key", "ca-passphrase",
            "api-key", "access-token", "subscription-url",
        ]
        for key in sensitiveKeys {
            result = replacePattern(
                in: result,
                pattern: "(?i)(\(key)\\s*[=:]\\s*)[^,\\s\"']+",
                template: "$1•••")
        }
        // URL query 打码：https://host/path?token=xxx -> ?•••
        result = replacePattern(
            in: result,
            pattern: "(https?://[^\\s?]+)\\?[^\\s\"']+",
            template: "$1?•••")
        // 分享链接凭据：ss://base64@host -> ss://•••@host
        result = replacePattern(
            in: result,
            pattern: "([a-z][a-z0-9+.-]*://)[^@\\s/]+@",
            template: "$1•••@")
        return result
    }

    private static func replacePattern(in text: String, pattern: String,
                                       template: String) -> String {
        guard let regex = try? NSRegularExpression(pattern: pattern)
        else { return text }
        return regex.stringByReplacingMatches(
            in: text,
            range: NSRange(text.startIndex..., in: text),
            withTemplate: template)
    }
}

/// 内存自检与压力响应（Packet Tunnel 约 50MB 上限，目标常驻远低于）。
public enum MemoryGuard {

    /// 当前进程物理内存占用（phys_footprint，字节）。
    /// 系统按此口径判定扩展超限被杀。
    public static func physFootprintBytes() -> UInt64 {
        var info = task_vm_info_data_t()
        var count = mach_msg_type_number_t(
            MemoryLayout<task_vm_info_data_t>.size
                / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) { pointer in
            pointer.withMemoryRebound(to: integer_t.self,
                                      capacity: Int(count)) { rebound in
                task_info(mach_task_self_, task_flavor_t(TASK_VM_INFO),
                          rebound, &count)
            }
        }
        guard result == KERN_SUCCESS else { return 0 }
        return info.phys_footprint
    }

    public static func footprintMB() -> Double {
        Double(physFootprintBytes()) / 1_048_576
    }

    /// 内存占用自检日志（真机观察常驻水位）。
    public static func logFootprint(context: String) {
        let mb = footprintMB()
        let level: OrbitLog.Level = mb > 40 ? .error
            : mb > 30 ? .warn : .info
        OrbitLog.log(level, .memory,
                     String(format: "内存 %.1fMB（%@，扩展上限约 50MB）",
                            mb, context))
    }

    private static var pressureSource: DispatchSourceMemoryPressure?

    /// 监听系统内存压力：warning/critical 时回调释放缓存。
    public static func observePressure(
        handler: @escaping (DispatchSource.MemoryPressureEvent) -> Void
    ) {
        let source = DispatchSource.makeMemoryPressureSource(
            eventMask: [.warning, .critical],
            queue: .global(qos: .utility))
        source.setEventHandler {
            handler(source.data)
        }
        source.resume()
        pressureSource = source
    }
}
