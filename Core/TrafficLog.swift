import Foundation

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

    public init(time: Date = Date(), host: String, port: Int, rule: String,
                policy: String, upload: Int64 = 0, download: Int64 = 0, failed: Bool = false) {
        self.time = time; self.host = host; self.port = port; self.rule = rule
        self.policy = policy; self.upload = upload; self.download = download; self.failed = failed
    }
}

/// 流量日志共享存储：App Group 容器内 JSON 文件（最多保留最近 500 条），
/// 另有累计上下行总量。Tunnel 与 App 共用；读写用文件锁协调避免并发损坏。
public enum TrafficStore {
    private static let maxRecords = 500

    private static var containerURL: URL? {
        FileManager.default.containerURL(forSecurityApplicationGroupIdentifier: SharedConfig.appGroup)
    }
    private static var recordsURL: URL? { containerURL?.appendingPathComponent("traffic-records.json") }
    private static var totalsURL: URL? { containerURL?.appendingPathComponent("traffic-totals.json") }

    private struct Totals: Codable { var upload: Int64 = 0; var download: Int64 = 0 }

    private static let lock = NSLock()

    public static func append(_ record: TrafficRecord) {
        lock.lock(); defer { lock.unlock() }
        var all = loadRecordsLocked()
        all.append(record)
        if all.count > maxRecords { all.removeFirst(all.count - maxRecords) }
        saveLocked(all, to: recordsURL)
        var t = loadTotalsLocked()
        t.upload += record.upload; t.download += record.download
        saveLocked(t, to: totalsURL)
    }

    public static func loadRecords() -> [TrafficRecord] {
        lock.lock(); defer { lock.unlock() }
        return loadRecordsLocked()
    }

    public static func totals() -> (upload: Int64, download: Int64) {
        lock.lock(); defer { lock.unlock() }
        let t = loadTotalsLocked()
        return (t.upload, t.download)
    }

    public static func clear() {
        lock.lock(); defer { lock.unlock() }
        if let u = recordsURL { try? FileManager.default.removeItem(at: u) }
        if let u = totalsURL { try? FileManager.default.removeItem(at: u) }
    }

    private static func loadRecordsLocked() -> [TrafficRecord] {
        guard let u = recordsURL, let data = try? Data(contentsOf: u),
              let v = try? JSONDecoder().decode([TrafficRecord].self, from: data) else { return [] }
        return v
    }
    private static func loadTotalsLocked() -> Totals {
        guard let u = totalsURL, let data = try? Data(contentsOf: u),
              let v = try? JSONDecoder().decode(Totals.self, from: data) else { return Totals() }
        return v
    }
    private static func saveLocked<T: Encodable>(_ v: T, to url: URL?) {
        guard let url, let data = try? JSONEncoder().encode(v) else { return }
        try? data.write(to: url, options: .atomic)
    }
}
