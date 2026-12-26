import Foundation
import CryptoKit

/// [Script] 段 script-path 的取源与缓存：App 与 Tunnel 扩展共用。
///
/// script-path 两种形态：
/// - 远程 http(s) URL：下载后缓存到 App Group 容器 `Scripts/<SHA256(URL)>.js`
///   （同名 .json 存 fetchedAt），模式与 RemoteResources 一致：文件名只含哈希，
///   链接（含 token）不落盘到缓存目录，错误信息只带主机名。
///   过期判定用脚本选项 update-interval（秒），未写默认 86400。
/// - 本地路径：绝对路径原样读；相对路径依次在 App Group 容器、
///   App Group 的 `Scripts/` 子目录、本进程 Documents 下查找。
///   注意沙盒限制：Tunnel 扩展只能读 App Group 容器内的文件，
///   App 自己的 Documents 扩展读不到——本地脚本应放进 App Group。
///
/// 读取分两档：
/// - `source(for:)` 同步档：本地直读、远程只读缓存，绝不发网络请求，
///   供 http-request/http-response 热路径使用（不能为下脚本拖慢代理请求）；
/// - `ensureSource(for:)` 异步档：远程过期/缺失时先下载再返回，
///   下载失败回退旧缓存，供 cron/generic 与启动预取使用。
public enum ScriptStore {

    /// 未写 update-interval 时的默认刷新间隔（秒）。
    public static let defaultUpdateInterval = 86400
    /// 单个脚本大小上限：Tunnel 扩展内存有限，超限放弃并保留旧缓存。
    public static let maxScriptBytes = 4 * 1024 * 1024
    /// 单次下载超时（秒）。
    public static let downloadTimeout: TimeInterval = 15

    /// 缓存元数据（同名 .json）。旧版只有 fetchedAt，
    /// 新字段全部可选、旧文件可直接解码（向后兼容）；
    /// 不存完整 URL（含 token），lastError 只带主机名。
    private struct CacheMetadata: Codable {
        var fetchedAt: TimeInterval   // epoch 秒（内容拉取时刻）
        var etag: String?
        var lastModified: String?
        var sha256: String?           // 内容 SHA256 十六进制
        var byteCount: Int?
        var lastAttemptAt: TimeInterval?
        var lastError: String?
        var consecutiveFailures: Int?
    }

    /// 失败退避上限（秒）：连续失败时自动刷新间隔
    /// 60 -> 120 -> 240 ... 封顶 1 小时，手动 force 不受限。
    public static let maxFailureBackoff: TimeInterval = 3600

    /// 远程脚本下载内容校验结果（纯函数，UI/测试可直接用）。
    public enum ScriptValidation: Equatable, Sendable {
        case valid(sha256: String, byteCount: Int)
        case empty
        case tooLarge(byteCount: Int)
        case notUTF8
        case htmlPage
        case binaryContent
        case hashMismatch(expected: String, actual: String)

        public var isValid: Bool {
            if case .valid = self { return true }
            return false
        }
        /// 面向用户的失败原因（不含 URL）。
        public var failureReason: String? {
            switch self {
            case .valid: return nil
            case .empty: return "响应为空"
            case .tooLarge(let count):
                return "响应 \(count) 字节超过 "
                    + "\(ScriptStore.maxScriptBytes / 1024 / 1024)MB 上限"
            case .notUTF8: return "响应不是 UTF-8 文本"
            case .htmlPage: return "响应是 HTML 页面而非脚本"
            case .binaryContent: return "响应含 NUL 字节，不是文本脚本"
            case .hashMismatch(let expected, let actual):
                return "SHA256 校验不符（期望 \(expected.prefix(12))…，"
                    + "实际 \(actual.prefix(12))…）"
            }
        }
    }

    /// 校验一份待入缓存的脚本字节：大小上限、UTF-8、
    /// 非空、非 HTML 错误页、无 NUL、可选 SHA256 期望值
    /// （脚本选项 script-sha256，Orbit 扩展；大小写不敏感，
    /// 可带 sha256: 前缀）。校验不过绝不覆盖旧缓存。
    /// 注意：不做 JS 语法校验——顶层 return 等 Surge
    /// 脚本形态用 Function 构造校验会误杀，语法错误由
    /// 执行期如实上报（见 ScriptEngine errors）。
    public static func validate(
        data: Data, expectedSHA256: String? = nil
    ) -> ScriptValidation {
        if data.isEmpty { return .empty }
        if data.count > maxScriptBytes {
            return .tooLarge(byteCount: data.count)
        }
        if data.contains(0) { return .binaryContent }
        guard let text = String(data: data, encoding: .utf8) else {
            return .notUTF8
        }
        let head = text
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if head.hasPrefix("<!doctype") || head.hasPrefix("<html") {
            return .htmlPage
        }
        let digest = SHA256.hash(data: data)
            .map { String(format: "%02x", $0) }.joined()
        if let expected = normalizedSHA256(expectedSHA256),
           expected != digest {
            return .hashMismatch(expected: expected, actual: digest)
        }
        return .valid(sha256: digest, byteCount: data.count)
    }

    /// 归一 script-sha256 选项值：去空白/引号/sha256: 前缀
    /// 并小写；不是 64 位十六进制返回 nil（按未配置处理，
    /// 调用方应在校验报告里另行提示，见 expectedSHA256）。
    public static func normalizedSHA256(_ raw: String?) -> String? {
        guard var value = raw?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .trimmingCharacters(in: CharacterSet(charactersIn: "\"'"))
            .lowercased(), !value.isEmpty else { return nil }
        if value.hasPrefix("sha256:") {
            value = String(value.dropFirst("sha256:".count))
        }
        guard value.count == 64,
              value.allSatisfy({ $0.isHexDigit }) else { return nil }
        return value
    }

    /// 脚本声明的期望 SHA256（script-sha256 优先，其次
    /// sha256）；声明了但格式非法时返回 nil 且
    /// hasInvalidSHA256Option 为 true，刷新时明确报错
    /// 而不是静默跳过校验。
    public static func expectedSHA256(for rule: ScriptRule) -> String? {
        normalizedSHA256(rule.options["script-sha256"]
            ?? rule.options["sha256"])
    }

    public static func hasInvalidSHA256Option(_ rule: ScriptRule) -> Bool {
        let raw = rule.options["script-sha256"] ?? rule.options["sha256"]
        guard let raw,
              !raw.trimmingCharacters(in: .whitespaces).isEmpty
        else { return false }
        return normalizedSHA256(raw) == nil
    }

    /// 连续失败 n 次后的自动刷新退避秒数（n<=0 为 0）。
    public static func failureBackoff(failures: Int) -> TimeInterval {
        guard failures > 0 else { return 0 }
        let exponent = min(failures - 1, 6)
        return min(60 * pow(2.0, Double(exponent)),
                   maxFailureBackoff)
    }

    private static let lock = NSLock()

    // MARK: - 路径判定

    /// script-path 是否为远程地址（http/https 且有主机名）。
    public static func isRemote(_ scriptPath: String) -> Bool {
        guard let url = URL(string: scriptPath),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else { return false }
        return url.host != nil
    }

    /// 脚本的刷新间隔：script-update-interval 优先，其次
    /// update-interval；-1（负值）禁用自动更新（手册，
    /// 首次下载/手动刷新仍可），0/非法/未写用默认值。
    public static func updateInterval(for rule: ScriptRule) -> Int {
        for key in ["script-update-interval", "update-interval"] {
            if let raw = rule.options[key], let v = Int(raw) {
                if v < 0 { return v }
                if v > 0 { return v }
            }
        }
        return defaultUpdateInterval
    }

    // MARK: - 同步读取（热路径）

    /// 同步取脚本源码：本地直读文件，远程只读缓存（无缓存返回 nil，
    /// 调用方应放行请求并靠启动预取/后台刷新补缓存，不要在热路径等下载）。
    /// directory 仅供测试注入临时缓存目录，正常传 nil。
    public static func source(for rule: ScriptRule, directory: URL? = nil) -> String? {
        guard let path = rule.scriptPath, !path.isEmpty else { return nil }
        return source(forPath: path, directory: directory)
    }

    /// 同上，按 script-path 字符串取源。
    public static func source(forPath scriptPath: String,
                              directory: URL? = nil) -> String? {
        if isRemote(scriptPath) {
            return cachedSource(for: scriptPath, directory: directory)?.text
        }
        guard let fileURL = resolveLocalPath(scriptPath) else { return nil }
        // 本地脚本同样封顶：先看文件大小再读，
        // 超限不整份进隧道内存（下载路径已有上限）。
        if let size = (try? FileManager.default
            .attributesOfItem(atPath: fileURL.path))?[.size]
            as? NSNumber, size.intValue > maxScriptBytes {
            return nil
        }
        return try? String(contentsOf: fileURL, encoding: .utf8)
    }

    /// 本地路径解析：绝对路径（含 ~ 展开）原样；相对路径依次试
    /// App Group 容器根、App Group `Scripts/`、本进程 Documents。
    /// 只返回确实存在的文件 URL，都不存在返回 nil。
    public static func resolveLocalPath(_ scriptPath: String) -> URL? {
        let fm = FileManager.default
        let expanded = (scriptPath as NSString).expandingTildeInPath
        if expanded.hasPrefix("/") {
            let url = URL(fileURLWithPath: expanded)
            return fm.fileExists(atPath: url.path) ? url : nil
        }
        var candidates: [URL] = []
        if let group = fm.containerURL(
            forSecurityApplicationGroupIdentifier: SharedConfig.appGroup) {
            candidates.append(group.appendingPathComponent(expanded))
            candidates.append(group.appendingPathComponent("Scripts", isDirectory: true)
                .appendingPathComponent(expanded))
        }
        if let docs = fm.urls(for: .documentDirectory, in: .userDomainMask).first {
            candidates.append(docs.appendingPathComponent(expanded))
            candidates.append(docs.appendingPathComponent("Scripts", isDirectory: true)
                .appendingPathComponent(expanded))
        }
        return candidates.first { fm.fileExists(atPath: $0.path) }
    }

    // MARK: - 缓存读写（远程脚本）

    /// 一份缓存脚本：源码 + 拉取时间。
    public struct CachedScript {
        public let text: String
        public let fetchedAt: Date
        public init(text: String, fetchedAt: Date) {
            self.text = text; self.fetchedAt = fetchedAt
        }
    }

    /// 缓存文件名（不含扩展名）：URL 字符串 UTF-8 的 SHA256 十六进制。
    public static func cacheKey(for urlString: String) -> String {
        let digest = SHA256.hash(data: Data(urlString.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// 读远程脚本缓存；无缓存或源码损坏返回 nil。
    public static func cachedSource(for urlString: String,
                                    directory: URL? = nil) -> CachedScript? {
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return nil }
        let key = cacheKey(for: urlString)
        let textURL = dir.appendingPathComponent(key + ".js")
        // 先看文件大小再读：缓存文件被写坏/写大时不整份
        // 进隧道内存（与本地脚本同策略）。
        if let size = (try? FileManager.default
            .attributesOfItem(atPath: textURL.path))?[.size]
            as? NSNumber, size.intValue > maxScriptBytes {
            return nil
        }
        guard let data = SharedFileCoordinator.read(textURL),
              data.count <= maxScriptBytes,
              let text = String(data: data, encoding: .utf8) else {
            return nil
        }
        var fetchedAt: Date?
        let metaURL = dir.appendingPathComponent(key + ".json")
        if let data = SharedFileCoordinator.read(metaURL),
           let meta = try? JSONDecoder().decode(CacheMetadata.self, from: data) {
            fetchedAt = Date(timeIntervalSince1970: meta.fetchedAt)
        } else if let attrs = try? FileManager.default.attributesOfItem(atPath: textURL.path),
                  let mtime = attrs[.modificationDate] as? Date {
            fetchedAt = mtime
        }
        return CachedScript(text: text, fetchedAt: fetchedAt ?? .distantPast)
    
        }
    }

    /// 写远程脚本缓存（源码 + 元数据，均原子写）。成功返回 true。
    /// 入口同样做内容校验：超限/空/HTML/NUL 不入缓存，
    /// 防任何调用方把错误页冲掉可用旧脚本。
    @discardableResult
    public static func store(text: String, for urlString: String,
                             fetchedAt: Date = Date(), directory: URL? = nil) -> Bool {
        store(data: Data(text.utf8), for: urlString,
              fetchedAt: fetchedAt, directory: directory)
    }

    @discardableResult
    static func store(data: Data, for urlString: String,
                      fetchedAt: Date = Date(),
                      etag: String? = nil,
                      lastModified: String? = nil,
                      directory: URL? = nil) -> Bool {
        guard case .valid(let sha256, let byteCount)
                = validate(data: data) else { return false }
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return false }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let key = cacheKey(for: urlString)
            // 先写源码再写元数据：元数据写失败时还能靠文件 mtime 判断新鲜度。
            guard SharedFileCoordinator.write(data, to: dir.appendingPathComponent(key + ".js")) else { return false }
            let meta = CacheMetadata(
                fetchedAt: fetchedAt.timeIntervalSince1970,
                etag: etag, lastModified: lastModified,
                sha256: sha256, byteCount: byteCount,
                lastAttemptAt: fetchedAt.timeIntervalSince1970,
                lastError: nil, consecutiveFailures: 0)
            guard SharedFileCoordinator.write(try JSONEncoder().encode(meta), to: dir.appendingPathComponent(key + ".json")) else { return false }
            return true
        } catch {
            return false
        }

        }
    }

    /// 读元数据（无文件/损坏返回 nil）。调用方不得持 lock。
    private static func readMetadata(for urlString: String,
                                     directory: URL?) -> CacheMetadata? {
        SharedFileCoordinator.withLock {
            lock.lock(); defer { lock.unlock() }
            guard let dir = resolvedDirectory(directory) else {
                return nil
            }
            let metaURL = dir.appendingPathComponent(
                cacheKey(for: urlString) + ".json")
            guard let data = SharedFileCoordinator.read(metaURL),
                  data.count <= 64 * 1024 else { return nil }
            return try? JSONDecoder().decode(
                CacheMetadata.self, from: data)
        }
    }

    /// 只更新元数据（304 续期 / 失败记账），不动源码文件：
    /// 失败回退旧缓存且退避状态可跨进程保留。
    /// 无既有元数据时以 fetchedAt=0 建档（无缓存标记）。
    @discardableResult
    private static func updateMetadata(
        for urlString: String, directory: URL?,
        mutate: (inout CacheMetadata) -> Void
    ) -> Bool {
        SharedFileCoordinator.withLock {
            lock.lock(); defer { lock.unlock() }
            guard let dir = resolvedDirectory(directory) else {
                return false
            }
            let key = cacheKey(for: urlString)
            let metaURL = dir.appendingPathComponent(key + ".json")
            var meta = CacheMetadata(fetchedAt: 0)
            if let data = SharedFileCoordinator.read(metaURL),
               data.count <= 64 * 1024,
               let decoded = try? JSONDecoder().decode(
                   CacheMetadata.self, from: data) {
                meta = decoded
            }
            mutate(&meta)
            do {
                try FileManager.default.createDirectory(
                    at: dir, withIntermediateDirectories: true)
                return SharedFileCoordinator.write(
                    try JSONEncoder().encode(meta), to: metaURL)
            } catch {
                return false
            }
        }
    }

    /// 记录一次下载失败：保留旧内容/fetchedAt，累计
    /// 连续失败并记 lastError（只带主机名的描述）。
    private static func recordFailure(
        for urlString: String, message: String,
        now: Date = Date(), directory: URL?
    ) {
        updateMetadata(for: urlString, directory: directory) { meta in
            meta.lastAttemptAt = now.timeIntervalSince1970
            meta.lastError = message
            meta.consecutiveFailures =
                (meta.consecutiveFailures ?? 0) + 1
        }
    }

    /// 当前是否处于失败退避期（自动刷新应跳过）。
    public static func isInFailureBackoff(
        urlString: String, now: Date = Date(),
        directory: URL? = nil
    ) -> Bool {
        guard let meta = readMetadata(for: urlString,
                                      directory: directory),
              let failures = meta.consecutiveFailures,
              failures > 0,
              let attempt = meta.lastAttemptAt else { return false }
        let until = Date(timeIntervalSince1970: attempt)
            .addingTimeInterval(failureBackoff(failures: failures))
        return now < until
    }

    /// 删除某个远程脚本的缓存。
    public static func removeCached(for urlString: String, directory: URL? = nil) {
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return }
        let key = cacheKey(for: urlString)
        SharedFileCoordinator.remove(dir.appendingPathComponent(key + ".js"))
        SharedFileCoordinator.remove(dir.appendingPathComponent(key + ".json"))
    
        }
    }

    /// 清空全部脚本缓存。
    public static func clearCache(directory: URL? = nil) {
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return }
        SharedFileCoordinator.remove(dir)
    
        }
    }

    /// 远程脚本是否需要刷新：无缓存，或距上次拉取已超过 interval 秒。
    public static func isStale(urlString: String, interval: Int,
                               now: Date = Date(), directory: URL? = nil) -> Bool {
        guard let cached = cachedSource(for: urlString, directory: directory) else {
            return true
        }
        if interval < 0 { return false }
        let effective = interval > 0 ? interval : defaultUpdateInterval
        return now.timeIntervalSince(cached.fetchedAt) >= TimeInterval(effective)
    }

    private static func resolvedDirectory(_ override: URL?) -> URL? {
        if let override { return override }
        if let group = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: SharedConfig.appGroup) {
            return group.appendingPathComponent("Scripts", isDirectory: true)
        }
        // 无 App Group（未配 entitlement / 单元测试宿主）时退回本进程 Caches，
        // App 与 Tunnel 各自一份、互不共享，但功能不中断。
        return FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)
            .first?.appendingPathComponent("Scripts", isDirectory: true)
    }

    // MARK: - 异步刷新 / 取源

    /// 配置里引用的全部远程 script-path，去重保序。
    public static func remoteScriptPaths(profile: Profile) -> [String] {
        var seen: Set<String> = []
        var paths: [String] = []
        for rule in profile.scripts {
            guard let path = rule.scriptPath, isRemote(path),
                  seen.insert(path).inserted else { continue }
            paths.append(path)
        }
        return paths
    }

    // MARK: - UI 数据层（远程脚本状态）

    /// 同一远程 URL 被多条脚本引用时的合并视图：
    /// 名字去重保序、间隔取最小正值（全部 -1 才禁用）、
    /// 期望哈希多方不一致记为冲突（刷新明确报错）。
    private struct RemoteGroup {
        var path: String
        var names: [String] = []
        var interval: Int
        var expectedSHA256: String?
        var hashConflict = false
        var invalidHashOption = false
    }

    private static func remoteGroups(profile: Profile) -> [RemoteGroup] {
        var order: [String] = []
        var byPath: [String: RemoteGroup] = [:]
        for rule in profile.scripts {
            guard let path = rule.scriptPath, isRemote(path)
            else { continue }
            let interval = updateInterval(for: rule)
            if var group = byPath[path] {
                if !group.names.contains(rule.name) {
                    group.names.append(rule.name)
                }
                group.interval = (group.interval < 0 || interval < 0)
                    ? max(group.interval, interval)
                    : min(group.interval, interval)
                if let hash = expectedSHA256(for: rule) {
                    if let existing = group.expectedSHA256,
                       existing != hash {
                        group.hashConflict = true
                    } else {
                        group.expectedSHA256 = hash
                    }
                }
                if hasInvalidSHA256Option(rule) {
                    group.invalidHashOption = true
                }
                byPath[path] = group
            } else {
                order.append(path)
                byPath[path] = RemoteGroup(
                    path: path, names: [rule.name],
                    interval: interval,
                    expectedSHA256: expectedSHA256(for: rule),
                    hashConflict: false,
                    invalidHashOption: hasInvalidSHA256Option(rule))
            }
        }
        return order.compactMap { byPath[$0] }
    }

    /// 远程脚本状态（UI 列表行数据）：不含完整 URL，
    /// displayURL 只带 scheme://host/path（去 userinfo/
    /// query/fragment，token 不进 UI 日志/截图）。
    public struct RemoteScriptStatus: Identifiable, Equatable,
                                      Sendable {
        public var id: String          // cacheKey（URL 哈希）
        public var names: [String]
        public var host: String
        public var displayURL: String
        public var updateInterval: Int // 负值 = 禁用自动更新
        public var isCached: Bool
        public var byteCount: Int?
        public var sha256: String?
        public var fetchedAt: Date?
        public var nextUpdateAt: Date?
        public var isStale: Bool
        public var lastAttemptAt: Date?
        public var lastError: String?
        public var consecutiveFailures: Int
        public var hasExpectedSHA256: Bool
        public var hashConflict: Bool
    }

    /// 配置里全部远程脚本的状态（同 URL 合并一行，
    /// 顺序按首次引用）。纯读缓存/元数据，不发网络请求，
    /// UI 每次打开/刷新后调用即可。
    public static func statuses(
        profile: Profile, now: Date = Date(),
        directory: URL? = nil
    ) -> [RemoteScriptStatus] {
        remoteGroups(profile: profile).map { group in
            let url = URL(string: group.path)
            let host = url?.host ?? "未知主机"
            var display = host
            if let url {
                let scheme = url.scheme?.lowercased() ?? "https"
                let port = url.port.map { ":\($0)" } ?? ""
                display = "\(scheme)://\(host)\(port)\(url.path)"
            }
            let cached = cachedSource(for: group.path,
                                      directory: directory)
            let meta = readMetadata(for: group.path,
                                    directory: directory)
            let fetchedAt = cached?.fetchedAt
            var nextUpdate: Date?
            if group.interval > 0, let fetchedAt {
                nextUpdate = fetchedAt.addingTimeInterval(
                    TimeInterval(group.interval))
            }
            return RemoteScriptStatus(
                id: cacheKey(for: group.path),
                names: group.names,
                host: host,
                displayURL: display,
                updateInterval: group.interval,
                isCached: cached != nil,
                byteCount: meta?.byteCount
                    ?? cached.map { $0.text.utf8.count },
                sha256: meta?.sha256,
                fetchedAt: fetchedAt,
                nextUpdateAt: nextUpdate,
                isStale: isStale(urlString: group.path,
                                 interval: group.interval,
                                 now: now, directory: directory),
                lastAttemptAt: meta?.lastAttemptAt.map {
                    Date(timeIntervalSince1970: $0)
                },
                lastError: meta?.lastError,
                consecutiveFailures: meta?.consecutiveFailures ?? 0,
                hasExpectedSHA256: group.expectedSHA256 != nil,
                hashConflict: group.hashConflict
                    || group.invalidHashOption)
        }
    }

    /// 单次刷新结果（UI toast/日志用，结构化而非拼字符串）。
    public struct RefreshOutcome: Equatable, Sendable {
        public enum Kind: String, Equatable, Sendable {
            case updated        // 下载新内容入缓存
            case notModified    // 304，旧缓存续期
            case skippedFresh   // 未过期
            case skippedBackoff // 失败退避期
            case failed         // 失败，保留旧缓存（message 说明）
        }
        public var name: String
        public var host: String
        public var kind: Kind
        public var message: String?
    }

    /// 下载过期（按各脚本 update-interval，同 URL 合并）或
    /// 无缓存的远程脚本，成功写缓存；失败保留旧缓存并记
    /// 退避。force=true 无视间隔与退避全部重拉（手动刷新）。
    /// 逐个串行下载以控制 Tunnel 扩展内存。
    public static func refreshReport(
        profile: Profile, force: Bool = false,
        now: Date = Date(), directory: URL? = nil
    ) async -> [RefreshOutcome] {
        var outcomes: [RefreshOutcome] = []
        for group in remoteGroups(profile: profile) {
            let name = group.names.first ?? "脚本"
            let host = URL(string: group.path)?.host ?? "未知主机"
            func outcome(_ kind: RefreshOutcome.Kind,
                         _ message: String? = nil) -> RefreshOutcome {
                RefreshOutcome(name: name, host: host,
                               kind: kind, message: message)
            }
            guard let url = URL(string: group.path) else {
                outcomes.append(outcome(
                    .failed, "脚本 \(name) 地址无效（仅支持 http/https）"))
                continue
            }
            if group.hashConflict {
                let message = "脚本 \(name) 下载失败（\(host)）："
                    + "多条脚本对同一 URL 声明了不同的 "
                    + "script-sha256，保留旧缓存"
                recordFailure(for: group.path, message: message,
                              now: now, directory: directory)
                outcomes.append(outcome(.failed, message))
                continue
            }
            if group.invalidHashOption {
                let message = "脚本 \(name) 下载失败（\(host)）："
                    + "script-sha256 格式非法（须 64 位十六进制），"
                    + "保留旧缓存"
                recordFailure(for: group.path, message: message,
                              now: now, directory: directory)
                outcomes.append(outcome(.failed, message))
                continue
            }
            if !force {
                if !isStale(urlString: group.path,
                            interval: group.interval,
                            now: now, directory: directory) {
                    outcomes.append(outcome(.skippedFresh))
                    continue
                }
                if isInFailureBackoff(urlString: group.path,
                                      now: now,
                                      directory: directory) {
                    outcomes.append(outcome(.skippedBackoff))
                    continue
                }
            }
            let result = await downloadAndStore(
                url: url, path: group.path,
                expectedSHA256: group.expectedSHA256,
                now: now, directory: directory)
            switch result {
            case .updated:
                outcomes.append(outcome(.updated))
            case .notModified:
                outcomes.append(outcome(.notModified))
            case .failed(let error):
                outcomes.append(outcome(
                    .failed, "脚本 \(name) \(error)"))
            }
        }
        return outcomes
    }

    /// 兼容旧接口：只返回错误列表（空 = 全部成功/无需刷新），
    /// 错误信息不含完整 URL。
    public static func refresh(profile: Profile, force: Bool = false,
                               directory: URL? = nil) async -> [String] {
        await refreshReport(profile: profile, force: force,
                            directory: directory)
            .filter { $0.kind == .failed }
            .compactMap { $0.message }
    }

    /// UI 手动刷新单个远程脚本（无视间隔/退避）。
    /// 成功/304 返回 nil，失败返回只带主机名的错误描述，
    /// 旧缓存保留。expectedSHA256 由调用方从规则取
    /// （expectedSHA256(for:)）。
    public static func refreshOne(
        urlString: String, expectedSHA256: String? = nil,
        directory: URL? = nil
    ) async -> String? {
        guard isRemote(urlString), let url = URL(string: urlString)
        else { return "地址无效（仅支持 http/https）" }
        switch await downloadAndStore(
            url: url, path: urlString,
            expectedSHA256: normalizedSHA256(expectedSHA256),
            now: Date(), directory: directory) {
        case .updated, .notModified: return nil
        case .failed(let error): return error
        }
    }

    /// 异步取源：本地直读；远程在过期/缺失时先下载（失败回退旧缓存），
    /// 仍无源码返回 nil。cron/generic 执行前用这个，保证拿到最新脚本。
    /// 非 force 时同样受失败退避约束，避免每分钟 cron
    /// 对已挂的脚本源反复下载；无缓存且退避中返回 nil
    /// 并靠状态层 lastError 如实上报。
    public static func ensureSource(for rule: ScriptRule,
                                    forceDownload: Bool = false,
                                    directory: URL? = nil) async -> String? {
        guard let path = rule.scriptPath, !path.isEmpty else { return nil }
        guard isRemote(path) else {
            // 本地脚本每次直读文件（debug 重读语义天然满足）。
            return source(forPath: path, directory: directory)
        }
        let shouldDownload = forceDownload
            || (isStale(urlString: path,
                        interval: updateInterval(for: rule),
                        directory: directory)
                && !isInFailureBackoff(urlString: path,
                                       directory: directory))
        if shouldDownload, let url = URL(string: path) {
            if hasInvalidSHA256Option(rule) {
                recordFailure(
                    for: path,
                    message: "下载失败（\(url.host ?? "未知主机")）："
                        + "script-sha256 格式非法，保留旧缓存",
                    directory: directory)
            } else {
                _ = await downloadAndStore(
                    url: url, path: path,
                    expectedSHA256: expectedSHA256(for: rule),
                    now: Date(), directory: directory)
            }
        }
        return cachedSource(for: path, directory: directory)?.text
    }

    private enum DownloadOutcome {
        case updated
        case notModified
        case failed(String)
    }

    /// 下载单个脚本并写缓存：带 ETag/Last-Modified 条件
    /// 请求，304 只续期不重下；内容校验（含可选哈希）
    /// 通过才覆盖；任何失败保留旧缓存并记退避。
    private static func downloadAndStore(
        url: URL, path: String, expectedSHA256: String?,
        now: Date, directory: URL?
    ) async -> DownloadOutcome {
        let host = url.host ?? "未知主机"
        func fail(_ reason: String) -> DownloadOutcome {
            let message = "下载失败（\(host)）：\(reason)，保留旧缓存"
            recordFailure(for: path, message: message,
                          now: now, directory: directory)
            return .failed(message)
        }
        let meta = readMetadata(for: path, directory: directory)
        let hasCache = cachedSource(for: path,
                                    directory: directory) != nil
        do {
            let result = try await download(
                url: url,
                etag: hasCache ? meta?.etag : nil,
                lastModified: hasCache ? meta?.lastModified : nil)
            switch result {
            case .notModified:
                guard hasCache else {
                    return fail("服务端返回 304 但本地无缓存")
                }
                updateMetadata(for: path, directory: directory) {
                    $0.fetchedAt = now.timeIntervalSince1970
                    $0.lastAttemptAt = now.timeIntervalSince1970
                    $0.lastError = nil
                    $0.consecutiveFailures = 0
                }
                return .notModified
            case .data(let data, let etag, let lastModified):
                let validation = validate(
                    data: data, expectedSHA256: expectedSHA256)
                if let reason = validation.failureReason {
                    return fail(reason)
                }
                if !store(data: data, for: path, fetchedAt: now,
                          etag: etag, lastModified: lastModified,
                          directory: directory) {
                    return fail("缓存写入失败")
                }
                return .updated
            }
        } catch let error as DownloadError {
            return fail(error.description)
        } catch {
            return fail(error.localizedDescription)
        }
    }

    // MARK: - 下载（流式限长，与 RemoteResources 同模式）

    private enum DownloadError: Error, CustomStringConvertible {
        case httpStatus(Int)
        case tooLarge
        case redirectRejected(String)
        case transport(String)

        var description: String {
            switch self {
            case .httpStatus(let code): return "HTTP \(code)"
            case .tooLarge:
                return "响应超过 \(ScriptStore.maxScriptBytes / 1024 / 1024)MB 上限"
            case .redirectRejected(let reason):
                return "重定向被拒绝（\(reason)）"
            case .transport(let message): return message
            }
        }
    }

    private enum DownloadResult {
        case data(Data, etag: String?, lastModified: String?)
        case notModified
    }

    /// 重定向策略（纯函数可测）：最多 5 跳；只许
    /// http/https；https 不得降级 http（脚本是可执行
    /// 代码，降级等于明文注入）。返回拒绝原因或 nil。
    static func redirectRejection(
        from: URL, to: URL, hop: Int
    ) -> String? {
        if hop > 5 { return "超过 5 跳" }
        guard let scheme = to.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              to.host != nil else {
            return "目标不是 http/https 地址"
        }
        if from.scheme?.lowercased() == "https",
           scheme == "http" {
            return "https 降级到 http"
        }
        return nil
    }

    /// URLSessionDataDelegate 流式接收，累计超过上限立即取消，
    /// 避免大响应整包进内存（Tunnel 扩展内存配额小）。
    private final class DownloadDelegate: NSObject, URLSessionDataDelegate {
        private let limit: Int
        private var buffer = Data()
        private var failure: DownloadError?
        private var notModified = false
        private var responseETag: String?
        private var responseLastModified: String?
        private var redirectHops = 0
        private var continuation:
            CheckedContinuation<DownloadResult, Error>?
        private var task: URLSessionDataTask?
        private var cancelRequested = false
        private let stateLock = NSLock()

        init(limit: Int) { self.limit = limit }

        func start(session: URLSession, request: URLRequest,
                   continuation: CheckedContinuation<DownloadResult, Error>) {
            stateLock.lock()
            self.continuation = continuation
            let task = session.dataTask(with: request)
            self.task = task
            let cancelled = cancelRequested
            stateLock.unlock()
            if cancelled { task.cancel() } else { task.resume() }
        }

        func cancel() {
            stateLock.lock()
            cancelRequested = true
            let task = self.task
            stateLock.unlock()
            task?.cancel()
        }

        private func finish(
            with result: Result<DownloadResult, Error>
        ) {
            stateLock.lock()
            let continuation = self.continuation
            self.continuation = nil
            stateLock.unlock()
            continuation?.resume(with: result)
        }

        func urlSession(
            _ session: URLSession, task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            redirectHops += 1
            let from = response.url ?? task.currentRequest?.url
            if let from, let to = request.url,
               let reason = ScriptStore.redirectRejection(
                   from: from, to: to, hop: redirectHops) {
                failure = .redirectRejected(reason)
                completionHandler(nil)
                return
            }
            // 跨主机重定向剥掉条件头，避免把 ETag 泄给
            // 另一主机（内容校验仍兜底）。
            var request = request
            if request.url?.host != from?.host {
                request.setValue(nil,
                                 forHTTPHeaderField: "If-None-Match")
                request.setValue(
                    nil, forHTTPHeaderField: "If-Modified-Since")
            }
            completionHandler(request)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                        didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            if let http = response as? HTTPURLResponse {
                if http.statusCode == 304 {
                    notModified = true
                    completionHandler(.cancel)
                    return
                }
                guard (200...299).contains(http.statusCode) else {
                    failure = .httpStatus(http.statusCode)
                    completionHandler(.cancel)
                    return
                }
                responseETag = http.value(
                    forHTTPHeaderField: "ETag")
                responseLastModified = http.value(
                    forHTTPHeaderField: "Last-Modified")
            }
            if response.expectedContentLength > Int64(limit) {
                failure = .tooLarge
                completionHandler(.cancel)
                return
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                        didReceive data: Data) {
            buffer.append(data)
            if buffer.count > limit {
                failure = .tooLarge
                buffer = Data()   // 及时释放已收数据
                dataTask.cancel()
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask,
                        didCompleteWithError error: Error?) {
            if let failure {
                finish(with: .failure(failure))
            } else if notModified {
                finish(with: .success(.notModified))
            } else if let error {
                finish(with: .failure(DownloadError.transport(error.localizedDescription)))
            } else {
                finish(with: .success(.data(
                    buffer, etag: responseETag,
                    lastModified: responseLastModified)))
            }
        }
    }

    private static func download(
        url: URL, etag: String?, lastModified: String?
    ) async throws -> DownloadResult {
        var request = URLRequest(url: url, timeoutInterval: downloadTimeout)
        request.setValue(RemoteResources.subscriptionUserAgents[0],
                         forHTTPHeaderField: "User-Agent")
        request.setValue("text/javascript, text/plain, */*",
                         forHTTPHeaderField: "Accept")
        if let etag, !etag.isEmpty {
            request.setValue(etag,
                             forHTTPHeaderField: "If-None-Match")
        }
        if let lastModified, !lastModified.isEmpty {
            request.setValue(lastModified,
                             forHTTPHeaderField: "If-Modified-Since")
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = downloadTimeout
        config.timeoutIntervalForResource = downloadTimeout
        config.waitsForConnectivity = false
        // 条件请求靠我们自己的元数据，禁用 URLCache
        // 避免系统缓存与退避/哈希校验语义打架。
        config.requestCachePolicy = .reloadIgnoringLocalCacheData
        config.urlCache = nil
        // 清系统代理直连：VPN 开时系统代理指向自己
        // 隧道，脚本下载绕回隧道自依赖（同订阅）。
        config.connectionProxyDictionary = [:]
        let delegate = DownloadDelegate(limit: maxScriptBytes)
        let session = URLSession(configuration: config, delegate: delegate,
                                 delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(session: session, request: request,
                               continuation: continuation)
            }
        } onCancel: {
            delegate.cancel()
        }
    }
}
