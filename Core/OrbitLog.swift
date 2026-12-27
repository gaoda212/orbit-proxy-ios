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
/// - 落盘走专用串行队列异步批量 append（热路径不做文件
///   IO、不等 flock）；error 同步排空队列后落盘+fsync，
///   保证崩溃/被杀前最后日志在盘上。普通 info/warn 在
///   进程被 jetsam 强杀时至多丢队列中未写的一小批。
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

    private static let maxFileBytes = 1024 * 1024
    // 内存环 100 条（此前 200）：日志本读文件环，
    // 内存环只作无文件时兜底与最近事件速览，
    // 100 条足够，常驻减半。无 App Group 容器时
    // 没有共享日志文件，内存环是唯一日志载体
    // （隧道侧经 provider message 回拉、App 侧
    // 直接导出），扩到 500 条保住启动期关键日志；
    // 约百余 KB，隧道内存预算内。
    private static let maxMemoryEntries =
        logURL == nil ? 500 : 100
    private static let lock = NSLock()
    private static var memoryRing: [Entry] = []
    private static var memoryRingBytes = 0
    private static let maxMemoryRingBytes = 256 * 1024
    /// 落盘串行队列：文件句柄/字节计数/编码器只在此队列
    /// 访问（error 经 queue.sync 排空后同步写，保序）。
    private static let fileQueue = DispatchQueue(
        label: "com.example.orbit.log-file", qos: .utility)
    private static var fileHandle: FileHandle?
    private static var fileBytes = -1   // -1 = 尚未 stat
    private static var writeCount = 0
    private static let jsonEncoder = JSONEncoder()

    /// 进程名启动后不变，算一次（此前每条日志读 bundle id）。
    private static let processName: String = {
        let bundleID = Bundle.main.bundleIdentifier ?? ""
        if bundleID.hasSuffix(".tunnel") { return "Tunnel" }
        if bundleID.hasSuffix(".widget") { return "Widget" }
        return "App"
    }()

    /// 日志文件 URL 只解析一次（App Group 容器路径不变；
    /// 此前每条日志做一次 FileManager 容器查询）。
    private static let logURL: URL? = FileManager.default
        .containerURL(forSecurityApplicationGroupIdentifier:
            SharedConstants.appGroup)?
        .appendingPathComponent("orbit.log")

    // MARK: - 写入

    /// message 为 @autoclosure：低于 loglevel 时不构造
    /// 消息字符串（插值/拼接零开销），热路径可放心打
    /// debug。error 恒记录。
    public static func log(_ level: Level, _ category: Category,
                           _ message: @autoclosure () -> String) {
        // 级别过滤必须在求值 autoclosure 之前：此前先
        // message() 构造插值字符串再进私有 log 过滤，
        // 默认 loglevel=notify 下每条 debug（每 DNS
        // 查询/每 MITM 请求/每连接）都白拼一遍字符串。
        guard level == .error
                || level.severity >= minimumLevel.severity
        else { return }
        log(level, category, message(), force: false)
    }

    /// 反馈关键事件（启动/导入/切换配置/点连接/连接失败/
    /// 校验错误）：不受 [General] loglevel 影响恒落盘。
    /// 用户反馈问题时日志本不能因为 loglevel=error 而
    /// 一片空白；脱敏与限长口径与普通日志一致。
    public static func feedback(_ category: Category,
                                _ message: @autoclosure () -> String) {
        log(.info, category, message(), force: true)
    }

    private static func log(_ level: Level, _ category: Category,
                            _ message: String, force: Bool) {
        guard force || level == .error
                || level.severity >= minimumLevel.severity
        else { return }
        // 单条截断 2KB：超长错误串/节点名不撑爆
        // 内存环与待写批（脱敏后再截，不截出半个
        // 敏感值；按字符截不切碎 UTF-8）。
        var text = redact(message)
        if text.utf8.count > 2_048 {
            text = String(text.prefix(700)) + "…（截断）"
        }
        let entry = Entry(level: level, category: category,
                          process: processName,
                          message: text)
        lock.lock()
        memoryRing.append(entry)
        memoryRingBytes += entry.message.utf8.count + 64
        // 条数 + 字节双上限（256KB）：2KB 截断后
        // 500 条仍可达 1MB，字节上限先到先修剪。
        while memoryRing.count > maxMemoryEntries
            || memoryRingBytes > maxMemoryRingBytes {
            let drop = max(1, memoryRing.count / 4)
            for old in memoryRing.prefix(drop) {
                memoryRingBytes -= old.message.utf8.count + 64
            }
            memoryRing.removeFirst(
                min(drop, memoryRing.count))
            if memoryRing.isEmpty { break }
        }
        lock.unlock()
        guard force
                || level.severity >= minimumFileLevel.severity else {
            NSLog("[Orbit][%@][%@] %@",
                  level.rawValue, category.rawValue, entry.message)
            return
        }
        // 入待写批：突发日志合并为一次 flock+write
        // （此前每条 open/seek/write/stat 各一次）。
        lock.lock()
        pendingFileEntries.append(entry)
        pendingFileBytes += entry.message.utf8.count + 64
        // 待写批字节上限 256KB（落盘队列被锁阻塞
        // 时丢最旧，内存环仍保留最近条目）。
        while pendingFileBytes > 256 * 1024,
              pendingFileEntries.count > 1 {
            let old = pendingFileEntries.removeFirst()
            pendingFileBytes -= old.message.utf8.count + 64
        }
        if pendingFileEntries.count > 512 {
            // 落盘队列被跨进程锁长期阻塞时丢最旧，
            // 防待写批无界积压（内存环仍保留最近条目）。
            // 512 条突发已远超正常批大小（每批即时
            // 异步落盘），此前 1000 条只抬高突发峰值。
            let dropped = pendingFileEntries.prefix(
                pendingFileEntries.count - 512)
            pendingFileBytes -= dropped.reduce(0) {
                $0 + $1.message.utf8.count + 64
            }
            pendingFileEntries.removeFirst(
                pendingFileEntries.count - 512)
        }
        let shouldSchedule = pendingFileEntries.count == 1
        lock.unlock()
        if level == .error {
            // error 异步落盘（批内含 error 时 append
            // 路径立即 fsync）：此前 fileQueue.sync
            // 排空 + flock 等待压在调用线程，主线程
            // 打 error 可被跨进程锁拖到黑屏/看门狗。
            // 停止/启动关键点仍有显式 flush() 同步排空。
            NSLog("[Orbit][%@][%@] %@",
                  level.rawValue, category.rawValue, entry.message)
            fileQueue.async { flushPendingLocked() }
        } else if shouldSchedule {
            // 普通日志异步：NSLog + 文件 append 都移出
            // 调用线程（连接/包处理路径不再等 IO/flock）。
            fileQueue.async { flushPendingLocked() }
        }
    }

    private static var pendingFileEntries: [Entry] = []
    private static var pendingFileBytes = 0

    /// 在 fileQueue 上排空待写批（NSLog 后整批 append）。
    private static func flushPendingLocked() {
        lock.lock()
        let batch = pendingFileEntries
        // 突发批次的容量不常驻（曾达 1000 条量级）。
        pendingFileEntries.removeAll()
        pendingFileBytes = 0
        lock.unlock()
        guard !batch.isEmpty else { return }
        // 整批一次 NSLog：逐条 NSLog 每条都走系统日志
        // IPC，突发批次（连接风暴）时是落盘路径大头。
        // 行格式与逐条一致，只是多行合并一次提交。
        if let text = Self.nsLogText(for: batch) {
            NSLog("%@", text)
        }
        appendToFileLocked(batch)
    }

    /// 批次 NSLog 文本（error 已在调用线程单独打过，
    /// 此处跳过）；无可打条目返回 nil。供单测。
    static func nsLogText(for batch: [Entry]) -> String? {
        var lines: [String] = []
        lines.reserveCapacity(batch.count)
        for entry in batch where entry.level != .error {
            lines.append("[Orbit][\(entry.level.rawValue)]"
                + "[\(entry.category.rawValue)] "
                + entry.message)
        }
        return lines.isEmpty ? nil
            : lines.joined(separator: "\n")
    }

    public static func debug(_ category: Category,
                             _ message: @autoclosure () -> String) {
        log(.debug, category, message())
    }
    public static func info(_ category: Category,
                            _ message: @autoclosure () -> String) {
        log(.info, category, message())
    }
    public static func warn(_ category: Category,
                            _ message: @autoclosure () -> String) {
        log(.warn, category, message())
    }
    public static func error(_ category: Category,
                             _ message: @autoclosure () -> String) {
        log(.error, category, message())
    }

    /// 同步排空落盘队列（隧道停止时调用，确保停止前
    /// 日志已落盘；队列空时近乎零开销）。
    public static func flush() {
        fileQueue.sync { flushPendingLocked() }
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

    /// 整批 append（fileQueue 上调用）：句柄常驻复用、
    /// 文件大小靠字节计数（此前每条 open+seek+stat）。
    /// 跨进程仍经 SharedFileCoordinator flock 串行化，
    /// 避免 App/Tunnel 两进程 append 交错写坏行；
    /// 另一进程轮转/清空后本进程句柄可能指向旧 inode，
    /// 以「写前 stat 大小与计数不符则重开」兜底——stat
    /// 只在每批一次（批内多条合并），不再逐条。
    private static func appendToFileLocked(_ batch: [Entry]) {
        guard let url = logURL else { return }
        var payload = Data()
        payload.reserveCapacity(batch.count * 192)
        for entry in batch {
            if let data = try? jsonEncoder.encode(entry) {
                payload.append(data)
                payload.append(contentsOf: [0x0A] as [UInt8])
            }
        }
        guard !payload.isEmpty else { return }
        let hasError = batch.contains { $0.level == .error }
        SharedFileCoordinator.withLock {
            // 校验常驻句柄仍对应当前文件：大小与计数
            // 不符（他进程轮转/清空/追加）则重开并以
            // 实际大小为准（他进程追加时计数只作轮转
            // 参考，重开后 seekToEnd 不覆盖其内容）。
            let actualSize = (try? FileManager.default
                .attributesOfItem(atPath: url.path))?[.size]
                as? Int
            if fileHandle == nil || actualSize == nil
                || (fileBytes >= 0 && actualSize != fileBytes) {
                try? fileHandle?.close()
                fileHandle = nil
                if actualSize == nil {
                    // 文件不存在：先建空文件再开句柄
                    // （FileHandle(forWritingTo:) 不创建）。
                    FileManager.default.createFile(
                        atPath: url.path, contents: nil)
                }
                fileHandle = try? FileHandle(forWritingTo: url)
                fileBytes = actualSize ?? 0
                _ = try? fileHandle?.seekToEnd()
            }
            guard let handle = fileHandle else {
                // 句柄打不开（容器异常）：退回原子写整批，
                // 不静默丢日志。
                try? payload.write(to: url, options: .atomic)
                fileBytes = payload.count
                return
            }
            do {
                try handle.write(contentsOf: payload)
                fileBytes += payload.count
            } catch {
                try? handle.close()
                fileHandle = nil
                fileBytes = -1
                return
            }
            writeCount += batch.count
            // 每 50 条 fsync 一次；含 error 的批次立即
            // fsync，保证被杀/崩溃前最后日志在盘上。
            if hasError || writeCount % 50 < batch.count {
                try? handle.synchronize()
            }
            if fileBytes > maxFileBytes {
                rotateLocked(url: url)
            }
        }
    }

    /// 环形截断：超上限保留后一半（按行对齐）。
    /// 调用方持 SharedFileCoordinator 锁、在 fileQueue 上。
    private static func rotateLocked(url: URL) {
        try? fileHandle?.close()
        fileHandle = nil
        guard let data = try? Data(contentsOf: url) else {
            fileBytes = -1
            return
        }
        var tail = data.suffix(maxFileBytes / 2)
        if let newline = tail.firstIndex(of: 0x0A) {
            tail = tail.suffix(from: tail.index(after: newline))
        }
        let kept = Data(tail)
        try? kept.write(to: url, options: .atomic)
        fileBytes = kept.count
    }

    // MARK: - 读取 / 清空 / 导出

    /// loadEntries 文件戳缓存（limit -> (戳, 结果)）：
    /// 日志页 3 秒/工具页 5 秒/诊断页 10 秒轮询此前
    /// 每轮整文件读（≤1MB）+ 逐行 JSON 解码 500~2000
    /// 条，无新日志时纯浪费。文件大小+修改时间未变
    /// 直接回缓存，只剩一次 stat。flush 先落盘保证
    /// 本进程新日志反映在戳里；他进程在 stat 与返回
    /// 间追加的条目下一轮轮询可见（与读后追加同级
    /// 的既有竞态）。clear 时显式失效。
    private static var loadCache:
        [Int: (stamp: FileStamp, entries: [Entry])] = [:]

    /// 文件戳（大小+修改时间）：元组比较，免每轮轮询
    /// 拼字符串。size=-1 表示文件不存在/不可读。
    struct FileStamp: Equatable {
        var size: Int
        var modified: Double
    }

    private static func fileStamp(_ url: URL) -> FileStamp {
        guard let attrs = try? FileManager.default
                .attributesOfItem(atPath: url.path),
              let size = attrs[.size] as? Int,
              let modified = attrs[.modificationDate] as? Date
        else { return FileStamp(size: -1, modified: 0) }
        return FileStamp(
            size: size,
            modified: modified.timeIntervalSince1970)
    }

    /// 取数据尾部至多 maxLines 行的字节范围：从尾部
    /// 反向数换行，只解码需要的尾部。此前整文件转
    /// String + split 全部行（可达数千）再 suffix，
    /// limit=500 时大半是白工。供单测。
    static func tailRange(
        of data: Data, maxLines: Int) -> Range<Int> {
        let base = data.startIndex
        guard maxLines > 0, !data.isEmpty else {
            return data.endIndex..<data.endIndex
        }
        var newlines = 0
        var index = data.endIndex
        // 末尾换行不算新行起点：先跳过它再计数，
        // 保证恰好取最后 maxLines 个非空行段。
        if data[index - 1] == 0x0A { index -= 1 }
        while index > base {
            index -= 1
            if data[index] == 0x0A {
                newlines += 1
                if newlines == maxLines {
                    return (index + 1)..<data.endIndex
                }
            }
        }
        return base..<data.endIndex
    }

    /// 读取共享日志（最新在前），最多 limit 条。
    public static func loadEntries(limit: Int = 2000) -> [Entry] {
        flush()   // 读己之写：待写批先落盘
        guard let url = logURL else { return memoryEntries() }
        let stamp = fileStamp(url)
        if stamp.size >= 0 {
            lock.lock()
            let cached = loadCache[limit]
            lock.unlock()
            if let cached, cached.stamp == stamp {
                return cached.entries
            }
        }
        guard let data = SharedFileCoordinator.withLock({
                  SharedFileCoordinator.read(url)
              }) else { return memoryEntries() }
        let decoder = JSONDecoder()
        var entries: [Entry] = []
        entries.reserveCapacity(min(limit, 1024))
        // 只切尾部 limit 行逐行解码（见 tailRange）；
        // 单行损坏只跳过该行（与此前逐行 try? 一致，
        // 只是不再因头部非 UTF-8 整表回退内存环）。
        let tail = data.subdata(
            in: tailRange(of: data, maxLines: limit))
        for line in tail.split(separator: 0x0A) {
            if let entry = try? decoder.decode(
                Entry.self, from: Data(line)) {
                entries.append(entry)
            }
        }
        let result = Array(entries.reversed())
        if stamp.size >= 0 {
            lock.lock()
            // limit 种类很少（500/2000/5000），封顶防
            // 异常调用方以多 limit 撑大缓存。
            if loadCache.count >= 4,
               loadCache[limit] == nil {
                loadCache.removeAll()
            }
            loadCache[limit] = (stamp, result)
            lock.unlock()
        }
        return result
    }

    /// 释放 loadEntries 读取缓存（整表结果常驻，
    /// 至多 4 个 limit 各一份）：空闲回收/内存升档
    /// 时调用，下次读按文件戳重解码，语义不变。
    public static func releaseLoadCache() {
        lock.lock()
        loadCache.removeAll()
        lock.unlock()
    }

    /// 内存压力修剪：内存环只留最近 50 条、读取缓存
    /// 清空、待写批同步排空落盘后清空（日志不丢，
    /// 驻留释放）。
    public static func trimMemory() {
        lock.lock()
        if memoryRing.count > 50 {
            memoryRing.removeFirst(memoryRing.count - 50)
        }
        memoryRingBytes = memoryRing.reduce(0) {
            $0 + $1.message.utf8.count + 64
        }
        loadCache.removeAll()
        lock.unlock()
        flush()
    }

    public static func memoryEntries() -> [Entry] {
        lock.lock()
        defer { lock.unlock() }
        return Array(memoryRing.reversed())
    }

    /// 内存环编码（旧→新）：无 App Group 时隧道经
    /// provider message 把日志回传主 App 用。
    /// 条目写入时已脱敏，编码不引入新敏感内容。
    public static func encodedMemoryEntries(
        limit: Int = 300) -> Data? {
        lock.lock()
        // 只回传最近 limit 条：整环可达数百 KB，
        // provider message 响应过大可能静默失败。
        let entries = Array(memoryRing.suffix(limit))
        lock.unlock()
        return try? JSONEncoder().encode(entries)
    }

    /// 合并另一进程回传的日志条目进内存环（按 id
    /// 去重、按时间排序、封顶环大小）：主 App 无
    /// 共享日志文件时，导出/列表据此带上隧道日志。
    /// 返回实际新增条数。
    @discardableResult
    public static func ingestRemoteEntries(
        _ remote: [Entry]
    ) -> Int {
        guard !remote.isEmpty else { return 0 }
        lock.lock()
        defer { lock.unlock() }
        var known = Set(memoryRing.map(\.id))
        var added = 0
        for entry in remote where known.insert(entry.id).inserted {
            memoryRing.append(entry)
            added += 1
        }
        guard added > 0 else { return 0 }
        memoryRing.sort { $0.time < $1.time }
        if memoryRing.count > maxMemoryEntries {
            memoryRing.removeFirst(
                memoryRing.count - maxMemoryEntries)
        }
        memoryRingBytes = memoryRing.reduce(0) {
            $0 + $1.message.utf8.count + 64
        }
        return added
    }

    /// 解码 encodedMemoryEntries 的回传数据；
    /// 损坏返回空表不崩。
    public static func decodeEntries(_ data: Data) -> [Entry] {
        // 解码前字节门：回传上限 300 条正常远小于
        // 2MB，异常大包不整表解码。
        guard data.count <= 2_000_000 else { return [] }
        return (try? JSONDecoder().decode(
            [Entry].self, from: data)) ?? []
    }

    public static func clear() {
        lock.lock()
        memoryRing.removeAll()
        memoryRingBytes = 0
        pendingFileEntries.removeAll()
        pendingFileBytes = 0
        loadCache.removeAll()
        lock.unlock()
        // 关常驻句柄再删文件，否则后续 append 写进
        // 已 unlink 的旧 inode 静默丢失。
        fileQueue.sync {
            try? fileHandle?.close()
            fileHandle = nil
            fileBytes = -1
            if let url = logURL {
                SharedFileCoordinator.withLock {
                    SharedFileCoordinator.remove(url)
                }
            }
        }
    }

    /// 导出反馈报告：头部带版本/系统/导出时间与调用方
    /// 上下文（配置规模等，不含订阅链接/密码），正文为
    /// 脱敏日志。日志为空时也至少有头部，开发者能确认
    /// 版本与「确实没记录」而不是用户导错了文件。
    public static func exportReportText(
        context: String? = nil
    ) -> String {
        let version = Bundle.main.object(
            forInfoDictionaryKey: "CFBundleShortVersionString")
            as? String ?? "?"
        let build = Bundle.main.object(
            forInfoDictionaryKey: "CFBundleVersion")
            as? String ?? "?"
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss"
        var header = [
            "Orbit 运行日志（已脱敏，不含订阅链接/密码）",
            "版本：\(version) (\(build))",
            "系统：\(ProcessInfo.processInfo.operatingSystemVersionString)",
            "机型：\(deviceModel())",
            String(format: "导出进程内存：%.1fMB（App 进程；"
                   + "隧道占用见正文「内存」分类周期自检）",
                   MemoryGuard.footprintMB()),
            "导出时间：\(formatter.string(from: Date()))",
        ]
        if let context, !context.isEmpty {
            // 上下文同样过脱敏：调用方拼了什么都兜底。
            header.append(redact(context))
        }
        let body = exportText()
        header.append(body.isEmpty
            ? "（暂无日志记录）" : body)
        return header.joined(separator: "\n")
    }

    /// 机型标识（如 iPhone16,2；模拟器为宿主架构）。
    /// Core 不引 UIKit（Tunnel 也链接），走 uname。
    private static func deviceModel() -> String {
        var info = utsname()
        guard uname(&info) == 0 else { return "未知" }
        let machine = withUnsafePointer(to: &info.machine) {
            $0.withMemoryRebound(to: CChar.self, capacity: 1) {
                String(cString: $0)
            }
        }
        return machine.isEmpty ? "未知" : machine
    }

    /// 导出为纯文本（分享/存文件用，已脱敏）。导出时
    /// 再脱敏一遍：脱敏规则补强前落盘的旧日志也覆盖，
    /// 不靠写入时那一次。
    public static func exportText() -> String {
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyy-MM-dd HH:mm:ss.SSS"
        return loadEntries(limit: 5000).reversed().map { entry in
            "[\(formatter.string(from: entry.time))] "
                + "[\(entry.process)] [\(entry.level.rawValue)] "
                + "[\(entry.category.rawValue)] \(redact(entry.message))"
        }.joined(separator: "\n")
    }

    // MARK: - 脱敏

    /// 密码/密钥/订阅链接打码。规则：
    /// - key=value 敏感键（password/psk/uuid/token/secret/key/
    ///   auth-key/private-key 等）值替换为 •••
    /// - URL query 串整体打码（订阅链接常带 token）
    /// - 分享链接 scheme://userinfo@ 打码
    /// 预编译脱敏正则（此前每条日志现编译 15 条正则，
    /// 是日志热路径最大单项开销）。敏感键合并为一条
    /// 交替式一次扫描（长键在前，避免 token 先于
    /// access-token 命中留下前缀）。
    /// 敏感键：连字符/下划线/无分隔写法都覆盖（access_token、
    /// apikey、client_secret 此前漏网）；键后可选引号与值前
    /// 可选引号一并吃进捕获组，JSON 式 "password": "xxx"
    /// 与 password="xxx" 也能打码（此前值字符集排除引号，
    /// 带引号的值整体漏过）。长键在前，避免 token 先命中。
    private static let sensitiveKeyRegex = try? NSRegularExpression(
        pattern: "(?i)((?:subscription[-_]?url|preshared[-_]?key"
            + "|ca[-_]?passphrase|private[-_]?key|access[-_]?token"
            + "|refresh[-_]?token|client[-_]?secret|auth[-_]?key"
            + "|api[-_]?key|authorization|credentials?|passphrase"
            + "|password|passwd|secret|cookie|user[-_]?key"
            + "|token|uuid|psk|auth)"
            + "\"?\\s*[=:]\\s*\"?)[^,\\s\"']+")
    /// Cookie/Authorization 头整行打码：值含 ; 分隔多对，
    /// 按单值打码会漏后面的对。
    private static let headerRegex = try? NSRegularExpression(
        pattern: "(?i)\\b((?:cookie|authorization)\\s*:\\s*)[^\\n]+")
    private static let bearerRegex = try? NSRegularExpression(
        pattern: "(?i)\\b((?:bearer|basic)\\s+)[A-Za-z0-9._\\-+/=]+")
    private static let urlQueryRegex = try? NSRegularExpression(
        pattern: "(https?://[^\\s?]+)\\?[^\\s\"']+")
    private static let shareLinkRegex = try? NSRegularExpression(
        pattern: "([a-z][a-z0-9+.-]*://)[^@\\s/]+@")
    /// 无 @ 的整段 base64 分享链接（旧式 ss://<base64>、
    /// ssr://<base64>、vmess://<base64>）：整段即凭据
    /// （方法/密码/主机全在里面），shareLinkRegex 只
    /// 打码 userinfo@ 形式，此前整段漏进导出日志。
    private static let legacyShareLinkRegex = try? NSRegularExpression(
        pattern: "(?i)\\b((?:ss|ssr|vmess)://)"
            + "[A-Za-z0-9+/=_-]{16,}")

    /// 脱敏触发标记（单趟字节扫描收集）：此前每条日志
    /// 做 6+ 次 contains/range 全串扫描判守卫。供单测。
    struct RedactTriggers: Equatable {
        var hasEquals = false
        var hasColon = false
        var hasQuestion = false
        var hasSpace = false
        var hasBearerOrBasic = false
        var hasSchemeSeparator = false
        var any: Bool {
            hasEquals || hasColon || hasQuestion || hasSpace
        }
    }

    static func redactTriggers(
        of message: String) -> RedactTriggers {
        var triggers = RedactTriggers()
        // 最近 6 个小写 ASCII 字节环形窗，识别
        // bearer/basic（大小写不敏感）不另扫一遍。
        var window: [UInt8] = []
        window.reserveCapacity(6)
        let bearerBytes: [UInt8] = [98, 101, 97, 114, 101, 114]
        let basicBytes: [UInt8] = [98, 97, 115, 105, 99]
        var previous: UInt8 = 0
        var previous2: UInt8 = 0
        for byte in message.utf8 {
            switch byte {
            case 0x3D: triggers.hasEquals = true      // =
            case 0x3A: triggers.hasColon = true       // :
            case 0x3F: triggers.hasQuestion = true    // ?
            case 0x20: triggers.hasSpace = true       // 空格
            case 0x2F:                                // /
                if previous == 0x2F, previous2 == 0x3A {
                    triggers.hasSchemeSeparator = true
                }
            default: break
            }
            previous2 = previous
            previous = byte
            if !triggers.hasBearerOrBasic {
                let lowered = (byte >= 0x41 && byte <= 0x5A)
                    ? byte + 32 : byte
                window.append(lowered)
                if window.count > 6 { window.removeFirst() }
                if window == bearerBytes
                    || (window.count >= 5
                        && window.suffix(5)
                            .elementsEqual(basicBytes)) {
                    triggers.hasBearerOrBasic = true
                }
            }
        }
        return triggers
    }

    public static func redact(_ message: String) -> String {
        // 快速路径：各模式分别要求 =/:、?、:// 或空格
        // （Bearer/Basic），都不含时不可能命中，免正则扫描。
        // 守卫标记单趟扫描收集（见 redactTriggers）。
        let triggers = redactTriggers(of: message)
        guard triggers.any else { return message }
        var result = message
        // 逐模式守卫：stringByReplacingMatches 无命中
        // 也整串拷贝一遍，此前每条日志固定跑 3 条正则
        // + 3 次拷贝。各模式的必要条件不满足时不可能
        // 命中，直接跳过（语义不变）。注：前一模式替换
        // 只删值不删触发字符，后续守卫用原标记仍成立
        // （多跑一次无命中正则至多，不会漏打码）。
        if triggers.hasColon {
            result = replacePattern(
                in: result, regex: headerRegex,
                template: "$1•••")
        }
        if triggers.hasEquals || triggers.hasColon {
            result = replacePattern(
                in: result, regex: sensitiveKeyRegex,
                template: "$1•••")
        }
        if triggers.hasBearerOrBasic {
            result = replacePattern(
                in: result, regex: bearerRegex,
                template: "$1•••")
        }
        // URL query 打码：https://host/path?token=... -> ?•••
        if triggers.hasQuestion {
            result = replacePattern(
                in: result, regex: urlQueryRegex,
                template: "$1?•••")
        }
        // 分享链接凭据：ss://base64@host -> ss://•••@host；
        // 无 @ 整段 base64（ss/ssr/vmess 旧式）整段打码。
        if triggers.hasSchemeSeparator {
            result = replacePattern(
                in: result, regex: shareLinkRegex,
                template: "$1•••@")
            result = replacePattern(
                in: result, regex: legacyShareLinkRegex,
                template: "$1•••")
        }
        return result
    }

    private static func replacePattern(
        in text: String, regex: NSRegularExpression?,
        template: String) -> String {
        guard let regex else { return text }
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

    /// 内存监控采样间隔（秒）：有活跃连接或已升档时
    /// 15 秒紧盯；空闲且常态档放宽到 60 秒，减少
    /// 隧道空闲时的定时器唤醒（prune/自检日志由
    /// 调用方按实际流逝时间节流，节奏不变）。供单测。
    public static func monitorIntervalSeconds(
        activeConnections: Int,
        tierIsSteady: Bool) -> TimeInterval {
        (activeConnections > 0 || !tierIsSteady) ? 15 : 60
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
