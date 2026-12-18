import Foundation
import CoreFoundation

/// App ↔ Tunnel 跨进程 LocalAPI RPC。
///
/// 通道：App Group 共享文件（请求/响应 JSON）+ Darwin
/// 通知唤醒。Darwin 通知不带 payload，故请求体落共享
/// 文件、通知只作门铃；响应同理。Tunnel 侧监听通知后
/// 在进程内执行 LocalAPI.dispatch（DNS flush 真正清
/// Tunnel 的 DNSService 缓存、策略选择即时作用于运行中
/// RuleEngine、模块开关热重载配置），把结果写回响应
/// 文件并回敲通知；App 侧等待响应（超时如实报错，不
/// 假装成功）。
///
/// 并发：单槽邮箱（同一时刻一条在途请求），App 侧串行
/// 化；请求带 UUID，响应必须匹配才认领，过期响应丢弃。
/// 文件经 SharedFileCoordinator 协调 + 原子写。
public enum LocalAPIRPC {
    public static let requestNotification =
        "com.example.orbit.localapi.request"
    public static let responseNotification =
        "com.example.orbit.localapi.response"

    public struct Request: Codable, Equatable, Sendable {
        public var id: String
        public var method: String
        public var path: String
        /// JSON 文本（body 对象序列化），避免 Any 不可 Codable。
        public var bodyJSON: String
        public var createdAt: Date

        public init(id: String = UUID().uuidString,
                    method: String, path: String,
                    body: [String: Any] = [:],
                    createdAt: Date = Date()) {
            self.id = id
            self.method = method
            self.path = path
            self.bodyJSON = (try? JSONSerialization.data(
                withJSONObject: body))
                .flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
            self.createdAt = createdAt
        }

        public var body: [String: Any] {
            guard let data = bodyJSON.data(using: .utf8),
                  let object = try? JSONSerialization.jsonObject(
                      with: data) as? [String: Any] else { return [:] }
            return object
        }
    }

    public struct Response: Codable, Equatable, Sendable {
        public var id: String
        public var status: Int
        public var jsonText: String
        public var completedAt: Date

        public init(id: String, status: Int,
                    json: [String: Any],
                    completedAt: Date = Date()) {
            self.id = id
            self.status = status
            self.jsonText = (try? JSONSerialization.data(
                withJSONObject: json))
                .flatMap { String(data: $0, encoding: .utf8) } ?? "{}"
            self.completedAt = completedAt
        }

        public var json: [String: Any] {
            guard let data = jsonText.data(using: .utf8),
                  let object = try? JSONSerialization.jsonObject(
                      with: data) as? [String: Any] else { return [:] }
            return object
        }
    }

    // MARK: - 邮箱文件（目录可注入，测试用临时目录）

    static func requestURL(directory: URL?) -> URL? {
        (directory ?? SharedConfig.containerURL)?
            .appendingPathComponent("localapi-request.json")
    }
    static func responseURL(directory: URL?) -> URL? {
        (directory ?? SharedConfig.containerURL)?
            .appendingPathComponent("localapi-response.json")
    }

    @discardableResult
    public static func writeRequest(_ request: Request,
                                    directory: URL? = nil) -> Bool {
        guard let url = requestURL(directory: directory),
              let data = try? JSONEncoder().encode(request)
        else { return false }
        return SharedFileCoordinator.withLock {
            SharedFileCoordinator.write(data, to: url)
        }
    }

    public static func readRequest(directory: URL? = nil) -> Request? {
        guard let url = requestURL(directory: directory),
              let data = SharedFileCoordinator.withLock({
                  SharedFileCoordinator.read(url)
              }) else { return nil }
        return try? JSONDecoder().decode(Request.self, from: data)
    }

    @discardableResult
    public static func writeResponse(_ response: Response,
                                     directory: URL? = nil) -> Bool {
        guard let url = responseURL(directory: directory),
              let data = try? JSONEncoder().encode(response)
        else { return false }
        return SharedFileCoordinator.withLock {
            SharedFileCoordinator.write(data, to: url)
        }
    }

    public static func readResponse(directory: URL? = nil) -> Response? {
        guard let url = responseURL(directory: directory),
              let data = SharedFileCoordinator.withLock({
                  SharedFileCoordinator.read(url)
              }) else { return nil }
        return try? JSONDecoder().decode(Response.self, from: data)
    }

    public static func clearMailbox(directory: URL? = nil) {
        for url in [requestURL(directory: directory),
                    responseURL(directory: directory)] {
            if let url {
                SharedFileCoordinator.withLock {
                    SharedFileCoordinator.remove(url)
                }
            }
        }
    }

    // MARK: - Darwin 通知门铃

    public static func postRequestNotification() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(rawValue: requestNotification as CFString),
            nil, nil, true)
    }

    public static func postResponseNotification() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(rawValue: responseNotification as CFString),
            nil, nil, true)
    }

    // MARK: - App 侧调用

    private static let callLock = NSLock()
    private static var callInFlight = false

    public enum RPCError: Error, Equatable, CustomStringConvertible {
        case mailboxUnavailable
        case busy
        case timeout(seconds: Int)
        public var description: String {
            switch self {
            case .mailboxUnavailable:
                return "App Group 共享容器不可用（entitlement 未配置）"
            case .busy:
                return "已有 LocalAPI 跨进程请求在途"
            case .timeout(let seconds):
                return "Tunnel 未在 \(seconds)s 内响应（隧道未运行？）"
            }
        }
    }

    /// App 侧：写请求 -> 敲门铃 -> 等响应文件出现且 id 匹配。
    /// 轮询间隔 50ms（Darwin 通知在 App 侧同样可监听，
    /// 但轮询实现简单且对通知丢失免疫；等待上限默认 3s）。
    public static func call(method: String, path: String,
                            body: [String: Any] = [:],
                            timeout: TimeInterval = 3,
                            directory: URL? = nil)
        async throws -> Response {
        callLock.lock()
        guard !callInFlight else {
            callLock.unlock()
            throw RPCError.busy
        }
        callInFlight = true
        callLock.unlock()
        defer {
            callLock.lock()
            callInFlight = false
            callLock.unlock()
        }
        let request = Request(method: method, path: path, body: body)
        guard writeRequest(request, directory: directory) else {
            throw RPCError.mailboxUnavailable
        }
        if directory == nil { postRequestNotification() }
        let deadline = Date().addingTimeInterval(timeout)
        while Date() < deadline {
            if let response = readResponse(directory: directory),
               response.id == request.id {
                return response
            }
            try await Task.sleep(nanoseconds: 50_000_000)
        }
        throw RPCError.timeout(seconds: Int(timeout.rounded()))
    }
}

/// Tunnel 侧 RPC 服务：监听请求门铃，在 Tunnel 进程内
/// 执行 LocalAPI.dispatch 并回写响应。handler 由
/// PacketTunnelProvider 注入（持有 engine/dnsService），
/// 本类只管通道与去重（同一请求 id 只执行一次，防
/// Darwin 通知重复投递导致写操作重放）。
public final class LocalAPIRPCServer: @unchecked Sendable {
    public typealias Handler = (LocalAPIRPC.Request)
        -> LocalAPIRPC.Response

    private let handler: Handler
    private let directory: URL?
    private let lock = NSLock()
    private var lastHandledID: String?
    private var observing = false

    public init(directory: URL? = nil, handler: @escaping Handler) {
        self.directory = directory
        self.handler = handler
    }

    public func start() {
        lock.lock()
        guard !observing else { lock.unlock(); return }
        observing = true
        lock.unlock()
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, observer, _, _, _ in
                guard let observer else { return }
                let server = Unmanaged<LocalAPIRPCServer>
                    .fromOpaque(observer).takeUnretainedValue()
                server.processPendingRequest()
            },
            LocalAPIRPC.requestNotification as CFString,
            nil, .deliverImmediately)
        // 启动时处理可能已躺在邮箱里的请求（App 先敲门、
        // Tunnel 后启动的竞态）。
        processPendingRequest()
    }

    public func stop() {
        lock.lock()
        observing = false
        lock.unlock()
        CFNotificationCenterRemoveEveryObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque())
    }

    /// 处理邮箱中的待处理请求（通知回调与测试共用）。
    /// 返回是否执行了请求。过期请求（>30s）丢弃不执行，
    /// 避免隧道重启后重放陈旧写操作。
    @discardableResult
    public func processPendingRequest(now: Date = Date()) -> Bool {
        guard let request = LocalAPIRPC.readRequest(
            directory: directory) else { return false }
        lock.lock()
        if lastHandledID == request.id {
            lock.unlock()
            return false
        }
        lastHandledID = request.id
        lock.unlock()
        guard now.timeIntervalSince(request.createdAt) <= 30 else {
            OrbitLog.warn(.system,
                          "LocalAPI 跨进程请求已过期，丢弃："
                          + "\(request.method) \(request.path)")
            return false
        }
        let response = handler(request)
        LocalAPIRPC.writeResponse(response, directory: directory)
        if directory == nil {
            LocalAPIRPC.postResponseNotification()
        }
        return true
    }
}
