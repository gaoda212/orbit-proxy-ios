import Foundation
import Network
import Security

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
    /// http-api-tls 的服务端 identity（MITM CA 为
    /// 127.0.0.1 签发的叶子）；nil 为明文 HTTP。
    private let tlsIdentity: sec_identity_t?

    init(profile: Profile, ruleEngine: RuleEngine?, key: String?,
         tlsIdentity: sec_identity_t? = nil) {
        self.profile = profile
        self.ruleEngine = ruleEngine
        self.key = key
        self.tlsIdentity = tlsIdentity
    }

    var usesTLS: Bool { tlsIdentity != nil }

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
              // 只监听回环：0.0.0.0 不接受，避免用户以为
              // 已对局域网开放、实际却只绑 127.0.0.1。
              ["127.0.0.1", "localhost"]
                .contains(String(hostPort[0]).lowercased()),
              let port = UInt16(hostPort[1]), port > 0
        else { return nil }
        return (key, port)
    }

    func start(port: UInt16) throws {
        let params: NWParameters
        if let tlsIdentity {
            // http-api-tls：TLS 监听回环，证书为本地 CA
            // 签发叶子（客户端须信任 Orbit MITM CA，
            // 与 MITM 同一信任链）；ALPN http/1.1。
            let tlsOptions = NWProtocolTLS.Options()
            let secOptions = tlsOptions.securityProtocolOptions
            sec_protocol_options_set_min_tls_protocol_version(
                secOptions, .TLSv12)
            sec_protocol_options_set_local_identity(
                secOptions, tlsIdentity)
            sec_protocol_options_set_peer_authentication_required(
                secOptions, false)
            sec_protocol_options_add_tls_application_protocol(
                secOptions, "http/1.1")
            params = NWParameters(
                tls: tlsOptions, tcp: NWProtocolTCP.Options())
        } else {
            params = NWParameters.tcp
        }
        params.allowLocalEndpointReuse = true
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw Upstream.UpstreamError.badNode(
                "http-api 端口无效：\(port)")
        }
        params.requiredLocalEndpoint = .hostPort(
            host: "127.0.0.1", port: nwPort)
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
                // 鉴权：X-Key 头 / ?x-key= / Bearer。
                // headers 是元组数组，first 尾随闭包与可选链
                // 有歧义，用显式循环取值。
                var headerKey: String?
                var bearer: String?
                for header in head.headers {
                    let name = header.name.lowercased()
                    if name == "x-key", headerKey == nil {
                        headerKey = header.value
                    } else if name == "authorization", bearer == nil,
                              header.value.lowercased()
                                .hasPrefix("bearer ") {
                        bearer = String(header.value.dropFirst(7))
                    }
                }
                let queryKey: String? = URLComponents(string: path)?
                    .queryItems?
                    .first(where: { $0.name == "x-key" })?
                    .value
                guard [headerKey, bearer, queryKey]
                    .contains(key) else {
                    await Self.respond(conn, status: 401,
                                       json: ["error": "X-Key 无效"])
                    return
                }
            }
            // http-api-web-dashboard：根路径返回简单仪表盘。
            if method == "GET", path == "/"
                || path.hasPrefix("/?") {
                if profile.generalBool("http-api-web-dashboard") {
                    await Self.respondRaw(
                        conn, status: 200,
                        data: Data(Self.dashboardHTML.utf8),
                        contentType: "text/html; charset=utf-8")
                } else {
                    await Self.respond(conn, status: 404,
                                       json: ["error": "dashboard 未启用"])
                }
                return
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
            if let raw = response.rawData {
                await Self.respondRaw(
                    conn, status: response.status, data: raw,
                    contentType: response.contentType)
            } else {
                await Self.respond(conn, status: response.status,
                                   json: response.json)
            }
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

    static let dashboardHTML = """
    <!doctype html><html><head><meta charset="utf-8">
    <title>Orbit Dashboard</title></head><body>
    <h1>Orbit</h1><pre id="out">loading</pre>
    <script>
    fetch('/v1/traffic').then(r=>r.json()).then(j=>{
      document.getElementById('out').textContent =
        JSON.stringify(j,null,2);});
    </script></body></html>
    """

    private static func respondRaw(_ conn: NWConnection,
                                   status: Int, data: Data,
                                   contentType: String) async {
        var head = HTTPHead(
            startLine: "HTTP/1.1 \(status) OK",
            headers: [(name: "Content-Type", value: contentType)])
        head.set("Content-Length", String(data.count))
        head.set("Connection", "close")
        try? await Upstream.send(conn, head.serialized() + data)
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
