import Foundation
import Network

/// 回环本地 HTTP API 服务（[General] http-api）。
/// 配置格式：http-api = <key>@<host>:<port> 或 <host>:<port>；
/// 仅监听回环地址，带 key 时要求 X-Key 头匹配。
/// 端点分发与脚本 $httpAPI 共用 LocalAPI。
final class LocalAPIServer {
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "orbit.localapi",
                                      attributes: .concurrent)
    private let profile: Profile
    private weak var ruleEngine: RuleEngine?
    private let key: String?

    init(profile: Profile, ruleEngine: RuleEngine?, key: String?) {
        self.profile = profile
        self.ruleEngine = ruleEngine
        self.key = key
    }

    /// 解析 http-api 配置值；nil 表示未配置/无效（调用方记日志）。
    static func parse(_ value: String?) -> (key: String?, port: UInt16)? {
        guard var text = value?.trimmingCharacters(in: .whitespaces),
              !text.isEmpty else { return nil }
        var key: String?
        if let at = text.lastIndex(of: "@") {
            key = String(text[..<at])
            text = String(text[text.index(after: at)...])
        }
        let hostPort = text.split(separator: ":")
        guard hostPort.count == 2,
              ["127.0.0.1", "localhost", "0.0.0.0"]
                .contains(String(hostPort[0]).lowercased()),
              let port = UInt16(hostPort[1]), port > 0
        else { return nil }
        return (key, port)
    }

    func start(port: UInt16) throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(
            host: "127.0.0.1", port: NWEndpoint.Port(rawValue: port)!)
        let listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] conn in
            self?.handle(conn)
        }
        listener.start(queue: queue)
        self.listener = listener
    }

    func stop() {
        listener?.cancel()
        listener = nil
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        Task {
            defer { conn.cancel() }
            var buffer = Data()
            let separator = Data("\r\n\r\n".utf8)
            while buffer.range(of: separator) == nil, buffer.count < 64 * 1024 {
                guard let chunk = try? await Self.receive(conn) else { return }
                buffer += chunk
            }
            guard let headEnd = buffer.range(of: separator)?.upperBound,
                  let head = HTTPHead.parse(Data(buffer[..<headEnd]))
            else { return }
            let parts = head.startLine.split(separator: " ")
            guard parts.count >= 2 else { return }
            let method = String(parts[0])
            let path = String(parts[1])
            if let key, !key.isEmpty {
                let provided = head.headers.first {
                    $0.name.lowercased() == "x-key"
                }?.value
                guard provided == key else {
                    await Self.respond(conn, status: 401,
                                       json: ["error": "X-Key 无效"])
                    return
                }
            }
            var bodyData = Data(buffer[headEnd...])
            // 负数/超大 Content-Length 不得让 prefix 崩溃或无界读入。
            let rawLength = head.headers.first {
                $0.name.lowercased() == "content-length"
            }.flatMap { Int($0.value) } ?? 0
            let contentLength = min(max(rawLength, 0), 1024 * 1024)
            while bodyData.count < contentLength {
                guard let chunk = try? await Self.receive(conn) else { break }
                bodyData += chunk
            }
            let body = (try? JSONSerialization.jsonObject(
                with: Data(bodyData.prefix(contentLength))))
                as? [String: Any] ?? [:]
            let response = LocalAPI.dispatch(
                method: method, path: path, body: body,
                profile: profile, ruleEngine: ruleEngine)
            await Self.respond(conn, status: response.status,
                               json: response.json)
        }
    }

    private static func receive(_ conn: NWConnection) async throws -> Data {
        try await withCheckedThrowingContinuation { cont in
            conn.receive(minimumIncompleteLength: 1,
                         maximumLength: 16 * 1024) { data, _, _, error in
                if let error { cont.resume(throwing: error) }
                else if let data, !data.isEmpty {
                    cont.resume(returning: data)
                } else {
                    cont.resume(throwing: Upstream.UpstreamError
                        .handshakeFailed("客户端关闭"))
                }
            }
        }
    }

    private static func respond(_ conn: NWConnection, status: Int,
                                json: [String: Any]) async {
        let body = (try? JSONSerialization.data(withJSONObject: json))
            ?? Data("{}".utf8)
        let reasons = [200: "OK", 400: "Bad Request",
                       401: "Unauthorized", 404: "Not Found",
                       500: "Internal Server Error"]
        var head = HTTPHead(
            startLine: "HTTP/1.1 \(status) \(reasons[status] ?? "")",
            headers: [
            (name: "Content-Type", value: "application/json"),
        ])
        head.set("Content-Length", String(body.count))
        head.set("Connection", "close")
        try? await Upstream.send(conn, head.serialized() + body)
    }
}
