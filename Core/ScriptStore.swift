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

    private struct CacheMetadata: Codable {
        var fetchedAt: TimeInterval   // epoch 秒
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
    @discardableResult
    public static func store(text: String, for urlString: String,
                             fetchedAt: Date = Date(), directory: URL? = nil) -> Bool {
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return false }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let key = cacheKey(for: urlString)
            // 先写源码再写元数据：元数据写失败时还能靠文件 mtime 判断新鲜度。
            guard SharedFileCoordinator.write(Data(text.utf8), to: dir.appendingPathComponent(key + ".js")) else { return false }
            let meta = CacheMetadata(fetchedAt: fetchedAt.timeIntervalSince1970)
            guard SharedFileCoordinator.write(try JSONEncoder().encode(meta), to: dir.appendingPathComponent(key + ".json")) else { return false }
            return true
        } catch {
            return false
        }
    
        }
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

    /// 下载过期（按各脚本 update-interval，同 URL 取最小）或无缓存的远程脚本，
    /// 成功写缓存；失败保留旧缓存。force=true 时无视间隔全部重拉。
    /// 逐个串行下载以控制 Tunnel 扩展内存。
    /// 返回错误列表（空数组表示全部成功/无需刷新），错误信息不含完整 URL。
    public static func refresh(profile: Profile, force: Bool = false,
                               directory: URL? = nil) async -> [String] {
        // 同一 URL 被多个脚本引用时合并，间隔取最小、名字取第一个。
        var order: [String] = []
        var intervalByPath: [String: Int] = [:]
        var nameByPath: [String: String] = [:]
        for rule in profile.scripts {
            guard let path = rule.scriptPath, isRemote(path) else { continue }
            let interval = updateInterval(for: rule)
            if let existing = intervalByPath[path] {
                // 同 URL 多脚本：任一要求自动更新则按最小正
                // 间隔刷新；全部 -1 才禁用。
                intervalByPath[path] = (existing < 0 || interval < 0)
                    ? max(existing, interval)
                    : min(existing, interval)
            } else {
                order.append(path)
                intervalByPath[path] = interval
                nameByPath[path] = rule.name
            }
        }

        var errors: [String] = []
        for path in order {
            let name = nameByPath[path] ?? "脚本"
            guard let url = URL(string: path) else {
                errors.append("脚本 \(name) 地址无效（仅支持 http/https）")
                continue
            }
            if !force, !isStale(urlString: path,
                                interval: intervalByPath[path] ?? defaultUpdateInterval,
                                directory: directory) {
                continue
            }
            if let error = await downloadAndStore(url: url, path: path,
                                                  directory: directory) {
                errors.append("脚本 \(name) \(error)")
            }
        }
        return errors
    }

    /// 异步取源：本地直读；远程在过期/缺失时先下载（失败回退旧缓存），
    /// 仍无源码返回 nil。cron/generic 执行前用这个，保证拿到最新脚本。
    public static func ensureSource(for rule: ScriptRule,
                                    forceDownload: Bool = false,
                                    directory: URL? = nil) async -> String? {
        guard let path = rule.scriptPath, !path.isEmpty else { return nil }
        guard isRemote(path) else {
            // 本地脚本每次直读文件（debug 重读语义天然满足）。
            return source(forPath: path, directory: directory)
        }
        if (forceDownload
            || isStale(urlString: path,
                       interval: updateInterval(for: rule),
                       directory: directory)),
           let url = URL(string: path) {
            _ = await downloadAndStore(url: url, path: path, directory: directory)
        }
        return cachedSource(for: path, directory: directory)?.text
    }

    /// 下载单个脚本并写缓存；成功返回 nil，失败返回错误描述（只带主机名）。
    private static func downloadAndStore(url: URL, path: String,
                                         directory: URL?) async -> String? {
        let host = url.host ?? "未知主机"
        do {
            let data = try await download(url: url)
            guard !data.isEmpty else {
                return "下载失败（\(host)）：响应为空，保留旧缓存"
            }
            guard let text = String(data: data, encoding: .utf8) else {
                return "下载失败（\(host)）：响应不是 UTF-8 文本，保留旧缓存"
            }
            // 内容校验：200 的 HTML 错误页不得冲掉可用旧脚本。
            let head = text.trimmingCharacters(in: .whitespacesAndNewlines)
                .lowercased()
            if head.hasPrefix("<!doctype") || head.hasPrefix("<html") {
                return "下载失败（\(host)）：响应是 HTML 页面而非脚本，保留旧缓存"
            }
            // 内容校验通过才覆盖缓存，避免错误页冲掉可用旧脚本。
            if !store(text: text, for: path, directory: directory) {
                return "缓存写入失败（\(host)）"
            }
            return nil
        } catch let error as DownloadError {
            return "下载失败（\(host)）：\(error.description)，保留旧缓存"
        } catch {
            return "下载失败（\(host)）：\(error.localizedDescription)，保留旧缓存"
        }
    }

    // MARK: - 下载（流式限长，与 RemoteResources 同模式）

    private enum DownloadError: Error, CustomStringConvertible {
        case httpStatus(Int)
        case tooLarge
        case transport(String)

        var description: String {
            switch self {
            case .httpStatus(let code): return "HTTP \(code)"
            case .tooLarge:
                return "响应超过 \(ScriptStore.maxScriptBytes / 1024 / 1024)MB 上限"
            case .transport(let message): return message
            }
        }
    }

    /// URLSessionDataDelegate 流式接收，累计超过上限立即取消，
    /// 避免大响应整包进内存（Tunnel 扩展内存配额小）。
    private final class DownloadDelegate: NSObject, URLSessionDataDelegate {
        private let limit: Int
        private var buffer = Data()
        private var failure: DownloadError?
        private var continuation: CheckedContinuation<Data, Error>?
        private var task: URLSessionDataTask?
        private var cancelRequested = false
        private let stateLock = NSLock()

        init(limit: Int) { self.limit = limit }

        func start(session: URLSession, request: URLRequest,
                   continuation: CheckedContinuation<Data, Error>) {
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

        private func finish(with result: Result<Data, Error>) {
            stateLock.lock()
            let continuation = self.continuation
            self.continuation = nil
            stateLock.unlock()
            continuation?.resume(with: result)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                        didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            if let http = response as? HTTPURLResponse,
               !(200...299).contains(http.statusCode) {
                failure = .httpStatus(http.statusCode)
                completionHandler(.cancel)
                return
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
            } else if let error {
                finish(with: .failure(DownloadError.transport(error.localizedDescription)))
            } else {
                finish(with: .success(buffer))
            }
        }
    }

    private static func download(url: URL) async throws -> Data {
        var request = URLRequest(url: url, timeoutInterval: downloadTimeout)
        request.setValue("Orbit/0.1", forHTTPHeaderField: "User-Agent")
        request.setValue("text/javascript, text/plain, */*",
                         forHTTPHeaderField: "Accept")
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = downloadTimeout
        config.timeoutIntervalForResource = downloadTimeout
        config.waitsForConnectivity = false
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
