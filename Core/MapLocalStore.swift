import Foundation
import CryptoKit

/// [Map Local] data-type=file 且 data 为 http(s) URL 时的
/// 远程文件缓存（Surge 手册：下载并缓存，update-interval
/// 控制重拉，默认 86400 秒，0 同默认，负值禁用自动更新
/// ——首次下载与手动刷新仍可；同 URL 多行共享一份缓存，
/// 间隔取首个定义该 URL 的行）。
///
/// 缓存布局：<App Group>/MapLocal/<SHA256(URL)>.bin + 同名
/// .json 元数据（fetchedAt）；文件名只含哈希，URL（含
/// token）不落盘，错误信息只带主机名。热路径 decide()
/// 只同步读缓存，绝不在请求路径发网络请求；刷新由
/// SharedConfig.makeEngine 后台与手动刷新远程资源触发。
public enum MapLocalStore {

    /// 未写/写 0 时的默认刷新间隔（秒）。
    public static let defaultUpdateInterval = 86400
    /// 单文件上限（手册 iOS 15 MB）。
    public static let maxFileBytes = 15 * 1024 * 1024
    public static let downloadTimeout: TimeInterval = 30

    private struct CacheMetadata: Codable {
        var fetchedAt: TimeInterval
    }

    private static let lock = NSLock()

    /// data 是否为远程文件 URL（http/https 且有主机名）。
    public static func isRemote(_ data: String?) -> Bool {
        guard let data, let url = URL(string: data),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            return false
        }
        return url.host != nil
    }

    /// 一条规则的有效刷新间隔：nil/0 -> 默认，负值原样
    /// 返回（禁用自动更新的标记），正值原样。
    public static func effectiveInterval(_ rule: MapLocalRule) -> Int {
        guard let raw = rule.updateInterval, raw != 0 else {
            return defaultUpdateInterval
        }
        return raw
    }

    /// 配置中远程 Map Local 的去重清单（保序；同 URL 只取
    /// 首行及其间隔，手册语义）。
    public static func remoteRules(profile: Profile)
        -> [(url: String, interval: Int)] {
        var seen: Set<String> = []
        var result: [(url: String, interval: Int)] = []
        for rule in profile.mapLocals
        where rule.dataType == "file" && isRemote(rule.data) {
            guard let url = rule.data,
                  seen.insert(url).inserted else { continue }
            result.append((url, effectiveInterval(rule)))
        }
        return result
    }

    public static func cacheKey(for urlString: String) -> String {
        SHA256.hash(data: Data(urlString.utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    private static func resolvedDirectory(_ override: URL?) -> URL? {
        if let override { return override }
        if let group = FileManager.default
            .containerURL(
                forSecurityApplicationGroupIdentifier:
                    SharedConfig.appGroup) {
            return group.appendingPathComponent(
                "MapLocal", isDirectory: true)
        }
        return FileManager.default
            .urls(for: .cachesDirectory, in: .userDomainMask).first?
            .appendingPathComponent("MapLocal", isDirectory: true)
    }

    /// 同步读缓存字节（热路径）；无缓存/超限返回 nil。
    public static func cachedData(for urlString: String,
                                  directory: URL? = nil) -> Data? {
        SharedFileCoordinator.withLock {
            lock.lock(); defer { lock.unlock() }
            guard let dir = resolvedDirectory(directory) else {
                return nil
            }
            let file = dir.appendingPathComponent(
                cacheKey(for: urlString) + ".bin")
            guard let attrs = try? FileManager.default
                    .attributesOfItem(atPath: file.path),
                  let size = attrs[.size] as? NSNumber,
                  size.intValue > 0,
                  size.intValue <= maxFileBytes else { return nil }
            return SharedFileCoordinator.read(file)
        }
    }

    static func cachedFetchedAt(for urlString: String,
                                directory: URL? = nil) -> Date? {
        SharedFileCoordinator.withLock {
            lock.lock(); defer { lock.unlock() }
            guard let dir = resolvedDirectory(directory) else {
                return nil
            }
            let key = cacheKey(for: urlString)
            let file = dir.appendingPathComponent(key + ".bin")
            guard FileManager.default
                .fileExists(atPath: file.path) else { return nil }
            let meta = dir.appendingPathComponent(key + ".json")
            if let data = SharedFileCoordinator.read(meta),
               let decoded = try? JSONDecoder().decode(
                CacheMetadata.self, from: data) {
                return Date(timeIntervalSince1970: decoded.fetchedAt)
            }
            if let attrs = try? FileManager.default
                .attributesOfItem(atPath: file.path),
               let mtime = attrs[.modificationDate] as? Date {
                return mtime
            }
            return .distantPast
        }
    }

    /// 是否需要（自动）刷新：无缓存恒需首次下载；间隔负值
    /// 有缓存时永不自动刷新；否则按间隔判过期。
    public static func isStale(urlString: String, interval: Int,
                               now: Date = Date(),
                               directory: URL? = nil) -> Bool {
        guard let fetchedAt = cachedFetchedAt(
            for: urlString, directory: directory) else {
            return true
        }
        if interval < 0 { return false }
        let effective = interval > 0
            ? interval : defaultUpdateInterval
        return now.timeIntervalSince(fetchedAt)
            >= TimeInterval(effective)
    }

    @discardableResult
    public static func store(data: Data, for urlString: String,
                             fetchedAt: Date = Date(),
                             directory: URL? = nil) -> Bool {
        guard !data.isEmpty, data.count <= maxFileBytes else {
            return false
        }
        return SharedFileCoordinator.withLock {
            lock.lock(); defer { lock.unlock() }
            guard let dir = resolvedDirectory(directory) else {
                return false
            }
            do {
                try FileManager.default.createDirectory(
                    at: dir, withIntermediateDirectories: true)
            } catch { return false }
            let key = cacheKey(for: urlString)
            guard SharedFileCoordinator.write(
                data, to: dir.appendingPathComponent(key + ".bin"))
            else { return false }
            let meta = CacheMetadata(
                fetchedAt: fetchedAt.timeIntervalSince1970)
            if let encoded = try? JSONEncoder().encode(meta) {
                _ = SharedFileCoordinator.write(
                    encoded,
                    to: dir.appendingPathComponent(key + ".json"))
            }
            return true
        }
    }

    /// 刷新配置中全部远程 Map Local（串行，守扩展内存）；
    /// force 时无视间隔（含负值禁用项，手动刷新语义）。
    /// 失败保留旧缓存，错误只带主机名。返回错误列表。
    @discardableResult
    public static func refresh(profile: Profile,
                               force: Bool = false,
                               directory: URL? = nil) async -> [String] {
        var errors: [String] = []
        for item in remoteRules(profile: profile) {
            if !force, !isStale(urlString: item.url,
                                 interval: item.interval,
                                 directory: directory) {
                continue
            }
            guard let url = URL(string: item.url) else {
                errors.append("Map Local 远程文件地址无效")
                continue
            }
            let host = url.host ?? "未知主机"
            do {
                let data = try await download(url: url)
                guard !data.isEmpty else {
                    errors.append(
                        "Map Local 远程文件下载失败（\(host)）："
                        + "响应为空，保留旧缓存")
                    continue
                }
                guard data.count <= maxFileBytes else {
                    errors.append(
                        "Map Local 远程文件超过 15 MB 上限"
                        + "（\(host)），保留旧缓存")
                    continue
                }
                if !store(data: data, for: item.url,
                          directory: directory) {
                    errors.append(
                        "Map Local 远程文件缓存写入失败（\(host)）")
                }
            } catch {
                errors.append(
                    "Map Local 远程文件下载失败（\(host)）："
                    + "\(error.localizedDescription)，保留旧缓存")
            }
        }
        return errors
    }

    /// 流式下载并封顶：此前 download task 先整份
    /// 落盘、完成后才查 15MB，坏服务端可无限写盘
    /// 填满存储；现累计超限立即取消。数据最终仍
    /// 整份进内存返回（与本地 file 语义一致，上限
    /// 15MB），但不再有无界落盘阶段。
    private final class DownloadDelegate: NSObject,
        URLSessionDataDelegate {
        private var buffer = Data()
        private var failure: Error?
        private var continuation:
            CheckedContinuation<Data, Error>?
        private var task: URLSessionDataTask?
        private var cancelRequested = false
        private var redirectHops = 0
        private let stateLock = NSLock()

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

        private func finish(
            with result: Result<Data, Error>) {
            stateLock.lock()
            let continuation = self.continuation
            self.continuation = nil
            stateLock.unlock()
            continuation?.resume(with: result)
        }

        private func tooLargeError() -> NSError {
            NSError(domain: "Orbit.MapLocal", code: -2,
                    userInfo: [NSLocalizedDescriptionKey:
                        "响应超过 15 MB 上限"])
        }

        func urlSession(
            _ session: URLSession, task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            // https 不得降级 http（Map Local 内容
            // 直接喂给 App，明文注入即内容劫持），
            // 最多 5 跳，与脚本/订阅下载同口径。
            redirectHops += 1
            let from = response.url ?? task.currentRequest?.url
            if let from, let to = request.url,
               let reason = ScriptStore.redirectRejection(
                   from: from, to: to, hop: redirectHops) {
                failure = NSError(
                    domain: "Orbit.MapLocal", code: -3,
                    userInfo: [NSLocalizedDescriptionKey:
                        "重定向被拒绝（\(reason)）"])
                completionHandler(nil)
                return
            }
            completionHandler(request)
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping
                (URLSession.ResponseDisposition) -> Void) {
            if let http = response as? HTTPURLResponse,
               !(200...299).contains(http.statusCode) {
                failure = NSError(
                    domain: "Orbit.MapLocal",
                    code: http.statusCode,
                    userInfo: [NSLocalizedDescriptionKey:
                        "HTTP \(http.statusCode)"])
                completionHandler(.cancel)
                return
            }
            if response.expectedContentLength
                > Int64(MapLocalStore.maxFileBytes) {
                failure = tooLargeError()
                completionHandler(.cancel)
                return
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession,
                        dataTask: URLSessionDataTask,
                        didReceive data: Data) {
            buffer.append(data)
            if buffer.count > MapLocalStore.maxFileBytes {
                failure = tooLargeError()
                buffer = Data()
                dataTask.cancel()
            }
        }

        func urlSession(_ session: URLSession,
                        task: URLSessionTask,
                        didCompleteWithError error: Error?) {
            if let failure {
                finish(with: .failure(failure))
            } else if let error {
                finish(with: .failure(error))
            } else {
                finish(with: .success(buffer))
            }
        }
    }

    private static func download(url: URL) async throws -> Data {
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = downloadTimeout
        config.timeoutIntervalForResource = downloadTimeout
        config.waitsForConnectivity = false
        // 清系统代理直连：VPN 开时系统代理指向自己
        // 隧道，远程文件下载绕回隧道自依赖（同订阅）。
        config.connectionProxyDictionary = [:]
        let delegate = DownloadDelegate()
        let session = URLSession(configuration: config,
                                 delegate: delegate,
                                 delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation {
                continuation in
                delegate.start(
                    session: session,
                    request: URLRequest(url: url),
                    continuation: continuation)
            }
        } onCancel: {
            delegate.cancel()
        }
    }

    /// 文件扩展名 -> MIME（手册：file 按扩展名推断，
    /// 推断不出用 application/octet-stream）。
    public static func mimeType(forPath path: String) -> String {
        let ext = (path as NSString).pathExtension.lowercased()
        switch ext {
        case "json": return "application/json"
        case "html", "htm": return "text/html; charset=utf-8"
        case "txt", "text": return "text/plain; charset=utf-8"
        case "xml": return "application/xml"
        case "js", "mjs": return "text/javascript; charset=utf-8"
        case "css": return "text/css; charset=utf-8"
        case "csv": return "text/csv; charset=utf-8"
        case "png": return "image/png"
        case "jpg", "jpeg": return "image/jpeg"
        case "gif": return "image/gif"
        case "svg": return "image/svg+xml"
        case "webp": return "image/webp"
        case "ico": return "image/x-icon"
        case "pdf": return "application/pdf"
        case "zip": return "application/zip"
        case "gz": return "application/gzip"
        case "mp3": return "audio/mpeg"
        case "mp4": return "video/mp4"
        case "wasm": return "application/wasm"
        case "plist": return "application/x-plist"
        case "yaml", "yml": return "application/yaml"
        case "md": return "text/markdown; charset=utf-8"
        default: return "application/octet-stream"
        }
    }
}
