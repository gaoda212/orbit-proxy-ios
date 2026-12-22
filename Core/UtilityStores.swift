import Foundation

// MARK: - 工具页记录面（学 Surge Utilities 分组，只学组织）
//
// Current Session 的实时数据来自既有数据面（请求记录、
// DNS 统计、逐包快照、事件、临时规则）；Saved Data 需要
// 落盘的记录面在此：Wi-Fi 时间线、HTTP 抓包会话、
// 数据包抓包会话。三者都存 App Group 共享容器，
// App/Tunnel 两进程可见；容量有上限，不无限膨胀。

/// Wi-Fi 时间线一条：网络身份变化时刻的快照。
/// 只记变化（SSID/BSSID/网络类型任一变），不记轮询。
public struct WifiTimelineEntry: Codable, Identifiable,
    Equatable, Sendable {
    public var id: String
    public var time: Date
    public var ssid: String?
    public var bssid: String?
    /// WIFI / CELLULAR / WIRED / nil（未知）。
    public var networkType: String?
    public var primaryRouter: String?

    public init(time: Date = Date(), ssid: String?,
                bssid: String?, networkType: String?,
                primaryRouter: String? = nil) {
        self.id = UUID().uuidString
        self.time = time
        self.ssid = ssid
        self.bssid = bssid
        self.networkType = networkType
        self.primaryRouter = primaryRouter
    }

    /// 网络身份键：与上一条相同则不重复记录。
    public var identityKey: String {
        "\(ssid ?? "")|\(bssid ?? "")|\(networkType ?? "")"
    }
}

public enum WifiTimelineStore {
    public static let capacity = 200
    private static let key = "orbit.wifiTimeline.v1"
    private static let lock = NSLock()
    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConstants.appGroup)
    }

    /// 最新在前。
    public static func load() -> [WifiTimelineEntry] {
        lock.lock(); defer { lock.unlock() }
        return loadLocked()
    }

    private static func loadLocked() -> [WifiTimelineEntry] {
        guard let data = defaults?.data(forKey: key) else {
            return []
        }
        return (try? JSONDecoder().decode(
            [WifiTimelineEntry].self, from: data)) ?? []
    }

    /// 记录一次快照：与最新一条身份相同则跳过
    /// （App/Tunnel 两进程都会调，去重靠此）。
    /// 全未知（无 SSID 且无类型）不记，避免噪音。
    @discardableResult
    public static func record(_ snapshot: NetworkSnapshot)
        -> Bool {
        guard snapshot.ssid != nil
            || snapshot.networkType != nil else { return false }
        let entry = WifiTimelineEntry(
            ssid: snapshot.ssid, bssid: snapshot.bssid,
            networkType: snapshot.networkType,
            primaryRouter: snapshot.primaryRouter)
        lock.lock(); defer { lock.unlock() }
        var entries = loadLocked()
        if entries.first?.identityKey == entry.identityKey {
            return false
        }
        entries.insert(entry, at: 0)
        if entries.count > capacity {
            entries.removeLast(entries.count - capacity)
        }
        if let data = try? JSONEncoder().encode(entries) {
            defaults?.set(data, forKey: key)
        }
        return true
    }

    public static func clear() {
        lock.lock(); defer { lock.unlock() }
        defaults?.removeObject(forKey: key)
    }
}

// MARK: - HTTP 抓包会话（Saved HTTP Capture Sessions）

/// 一次保存的请求记录快照：保存时刻的记录整表
/// （含 body 预览，与请求记录同口径），之后新请求
/// 不影响已保存会话。会话数与单会话记录数有上限。
public struct HTTPCaptureSession: Codable, Identifiable,
    Equatable {
    public var id: String
    public var createdAt: Date
    public var name: String
    public var records: [TrafficRecord]

    public init(createdAt: Date = Date(), name: String,
                records: [TrafficRecord]) {
        self.id = UUID().uuidString
        self.createdAt = createdAt
        self.name = name
        self.records = records
    }

    public var failedCount: Int {
        records.lazy.filter(\.failed).count
    }
    public var totalBytes: Int64 {
        records.reduce(Int64(0)) {
            TrafficStore.saturatingAdd(
                $0, TrafficStore.saturatingAdd(
                    $1.upload, $1.download))
        }
    }
}

public enum HTTPCaptureSessionStore {
    public static let maxSessions = 20
    public static let maxRecordsPerSession = 500
    private static let lock = NSLock()

    private static var fileURL: URL? {
        (SharedConfig.containerURL
            ?? FileManager.default.urls(
                for: .documentDirectory,
                in: .userDomainMask).first)?
            .appendingPathComponent(
                "http-capture-sessions.json")
    }

    /// 最新在前。
    public static func load() -> [HTTPCaptureSession] {
        lock.lock(); defer { lock.unlock() }
        return loadLocked()
    }

    private static func loadLocked() -> [HTTPCaptureSession] {
        guard let url = fileURL,
              let data = try? Data(contentsOf: url) else {
            return []
        }
        return (try? JSONDecoder().decode(
            [HTTPCaptureSession].self, from: data)) ?? []
    }

    private static func saveLocked(
        _ sessions: [HTTPCaptureSession]) {
        guard let url = fileURL,
              let data = try? JSONEncoder().encode(sessions)
        else { return }
        try? data.write(to: url, options: .atomic)
    }

    /// 保存当前记录为新会话；超上限淘汰最旧会话。
    @discardableResult
    public static func save(name: String,
                            records: [TrafficRecord])
        -> HTTPCaptureSession {
        let session = HTTPCaptureSession(
            name: name,
            records: Array(
                records.prefix(maxRecordsPerSession)))
        lock.lock(); defer { lock.unlock() }
        var sessions = loadLocked()
        sessions.insert(session, at: 0)
        if sessions.count > maxSessions {
            sessions.removeLast(sessions.count - maxSessions)
        }
        saveLocked(sessions)
        return session
    }

    public static func delete(id: String) {
        lock.lock(); defer { lock.unlock() }
        var sessions = loadLocked()
        sessions.removeAll { $0.id == id }
        saveLocked(sessions)
    }

    public static func clear() {
        lock.lock(); defer { lock.unlock() }
        saveLocked([])
    }
}

// MARK: - 数据包抓包会话（Saved Packet Capture Sessions）

/// 一次保存的 pcap 文件：元数据入索引，文件本体
/// 复制进会话目录（原导出文件被覆盖不影响会话）。
public struct PacketCaptureSession: Codable, Identifiable,
    Equatable, Sendable {
    public var id: String
    public var createdAt: Date
    public var name: String
    public var packets: Int
    public var bytes: Int64
    public var fileName: String

    public init(createdAt: Date = Date(), name: String,
                packets: Int, bytes: Int64,
                fileName: String) {
        self.id = UUID().uuidString
        self.createdAt = createdAt
        self.name = name
        self.packets = packets
        self.bytes = bytes
        self.fileName = fileName
    }
}

public enum PacketCaptureSessionStore {
    public static let maxSessions = 20
    private static let lock = NSLock()

    private static var directoryURL: URL? {
        (SharedConfig.containerURL
            ?? FileManager.default.urls(
                for: .documentDirectory,
                in: .userDomainMask).first)?
            .appendingPathComponent(
                "packet-capture-sessions", isDirectory: true)
    }

    private static var indexURL: URL? {
        directoryURL?.appendingPathComponent("index.json")
    }

    public static func fileURL(
        for session: PacketCaptureSession) -> URL? {
        directoryURL?.appendingPathComponent(session.fileName)
    }

    /// 最新在前。
    public static func load() -> [PacketCaptureSession] {
        lock.lock(); defer { lock.unlock() }
        return loadLocked()
    }

    private static func loadLocked()
        -> [PacketCaptureSession] {
        guard let url = indexURL,
              let data = try? Data(contentsOf: url) else {
            return []
        }
        return (try? JSONDecoder().decode(
            [PacketCaptureSession].self, from: data)) ?? []
    }

    private static func saveLocked(
        _ sessions: [PacketCaptureSession]) {
        guard let dir = directoryURL, let url = indexURL
        else { return }
        try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        if let data = try? JSONEncoder().encode(sessions) {
            try? data.write(to: url, options: .atomic)
        }
    }

    /// 把当前导出的 pcap 复制为新会话；源文件不存在
    /// 或复制失败返回 nil（不建空会话冒充）。
    @discardableResult
    public static func save(name: String, packets: Int,
                            sourceURL: URL)
        -> PacketCaptureSession? {
        lock.lock(); defer { lock.unlock() }
        guard let dir = directoryURL,
              FileManager.default.fileExists(
                atPath: sourceURL.path) else { return nil }
        try? FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        let fileName = UUID().uuidString + ".pcap"
        let destination = dir.appendingPathComponent(fileName)
        do {
            try FileManager.default.copyItem(
                at: sourceURL, to: destination)
        } catch {
            return nil
        }
        let bytes = (try? FileManager.default
            .attributesOfItem(atPath: destination.path))?[.size]
            as? NSNumber
        let session = PacketCaptureSession(
            name: name, packets: packets,
            bytes: bytes?.int64Value ?? 0,
            fileName: fileName)
        var sessions = loadLocked()
        sessions.insert(session, at: 0)
        // 超上限淘汰最旧会话并删其文件。
        while sessions.count > maxSessions {
            let evicted = sessions.removeLast()
            if let url = fileURL(for: evicted) {
                try? FileManager.default.removeItem(at: url)
            }
        }
        saveLocked(sessions)
        return session
    }

    public static func delete(id: String) {
        lock.lock(); defer { lock.unlock() }
        var sessions = loadLocked()
        if let session = sessions.first(where: { $0.id == id }),
           let url = fileURL(for: session) {
            try? FileManager.default.removeItem(at: url)
        }
        sessions.removeAll { $0.id == id }
        saveLocked(sessions)
    }
}
