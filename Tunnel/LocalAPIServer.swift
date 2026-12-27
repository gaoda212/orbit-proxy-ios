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
    /// http-api-tls 的服务端 identity（MITM CA 为
    /// 127.0.0.1 签发的叶子）；nil 为明文 HTTP。
    private let tlsIdentity: sec_identity_t?
    /// 并发连接上限（此前无界：本机进程洪泛即可
    /// 在扩展内堆积 Task/缓冲）。API 是低频管理面，
    /// 16 路足够，超限直接拒绝。
    static let maxConcurrentConnections = 16
    /// 单连接总时限（读头+读体+分发+回写）：旧版
    /// 无读超时，本机任意进程开 16 条慢速连接
    /// （slowloris）即可永久占满管理面名额，正常
    /// API 调用全被拒。脚本求值分发上限 15 秒，
    /// 30 秒总时限不误伤合法请求。
    static let connectionTimeout: TimeInterval = 30
    private let connLock = NSLock()
    private var activeConnections = 0
    private var countedConns: Set<ObjectIdentifier> = []
    /// stop 后准入关闭：迟到连接不得在隧道停止
    /// 后继续分发（脚本求值/改选择等写操作）。
    private var stopped = false
    /// 活跃连接表（stop 时统一取消）：旧版 stop
    /// 只关监听，已接入连接继续分发（脚本求值/
    /// 改选择等写操作在隧道停止后仍执行）。
    private var liveConns: [ObjectIdentifier: NWConnection] = [:]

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
            // "@127.0.0.1:6171" 空 key 旧实现被当无鉴权
            // 静默放行；写了 @ 就必须有非空 key。
            guard key?.isEmpty == false else { return nil }
        }
        text = text.trimmingCharacters(in: .whitespaces)
        // [::1]:port / ::1 形式归一到回环监听。
        var host = text
        var portText: Substring?
        if text.hasPrefix("[") {
            guard let close = text.firstIndex(of: "]"),
                  text[text.index(after: close)...]
                      .hasPrefix(":") else { return nil }
            host = String(text[text.index(after: text.startIndex)..<close])
            portText = text[text.index(close, offsetBy: 2)...]
        } else if let colon = text.lastIndex(of: ":") {
            host = String(text[..<colon])
            portText = text[text.index(after: colon)...]
        }
        guard let portText,
              // 只监听回环：0.0.0.0 不接受，避免用户以为
              // 已对局域网开放、实际却只绑 127.0.0.1。
              ["127.0.0.1", "localhost", "::1"]
                .contains(host.lowercased()),
              let port = UInt16(portText
                  .trimmingCharacters(in: .whitespaces)),
              port > 0
        else { return nil }
        return (key, port)
    }

    /// 等监听 ready 才返回（端口被占时 waiting/
    /// failed 不再假报「已启动」）；失败抛错由
    /// 调用方记日志，辅助服务不拖垮隧道。
    func start(port: UInt16) async throws {
        connLock.lock(); stopped = false; connLock.unlock()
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
            guard let self else { conn.cancel(); return }
            self.connLock.lock()
            let over = self.stopped
                || self.activeConnections
                    >= Self.maxConcurrentConnections
            if !over {
                self.activeConnections += 1
                self.countedConns.insert(ObjectIdentifier(conn))
                self.liveConns[ObjectIdentifier(conn)] = conn
            }
            self.connLock.unlock()
            if over { conn.cancel(); return }
            conn.stateUpdateHandler = { [weak self] state in
                if case .cancelled = state {
                    self?.connectionEnded(conn)
                } else if case .failed = state {
                    self?.connectionEnded(conn)
                }
            }
            self.handle(conn)
        }
        self.listener = listener
        do {
            try await ListenerReadyGate.startAndWaitReady(
                listener, queue: queue,
                label: "本地 HTTP API 127.0.0.1:\(port) "
            ) { state in
                switch state {
                case .waiting(let e):
                    OrbitLog.error(.system,
                        "本地 HTTP API 监听等待（端口可能被占用）：\(e)")
                case .failed(let e):
                    OrbitLog.error(.system,
                        "本地 HTTP API 监听失败：\(e)")
                default:
                    break
                }
            }
        } catch {
            listener.cancel()
            self.listener = nil
            throw error
        }
    }

    func stop() {
        listener?.cancel()
        listener = nil
        connLock.lock()
        stopped = true
        let live = Array(liveConns.values)
        liveConns.removeAll()
        connLock.unlock()
        live.forEach { $0.cancel() }
    }

    private func connectionEnded(_ conn: NWConnection) {
        connLock.lock()
        liveConns.removeValue(forKey: ObjectIdentifier(conn))
        if countedConns.remove(ObjectIdentifier(conn)) != nil {
            activeConnections = max(0, activeConnections - 1)
        }
        connLock.unlock()
    }

    private func handle(_ conn: NWConnection) {
        conn.start(queue: queue)
        // 总时限看门狗：到期取消连接，receive/send
        // 随即报错退出，名额释放（见 connectionTimeout）。
        let watchdog = DispatchWorkItem { conn.cancel() }
        queue.asyncAfter(
            deadline: .now() + Self.connectionTimeout,
            execute: watchdog)
        Task {
            defer {
                watchdog.cancel()
                conn.cancel()
            }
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
                let candidates = [headerKey,
                                  bearer?.trimmingCharacters(
                                      in: .whitespaces),
                                  queryKey]
                guard candidates.contains(where: {
                    $0.map { Self.constantTimeEqual($0, key) }
                        ?? false
                }) else {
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
            // 分块传输不支持：明确 411，不把空 body
            // 当无参数请求执行（旧实现静默丢弃 body）。
            if head.headers.contains(where: {
                $0.name.lowercased() == "transfer-encoding"
                    && $0.value.lowercased().contains("chunked")
            }) {
                await Self.respond(conn, status: 411, json: [
                    "error": "不支持 chunked 传输，请带 Content-Length",
                ])
                return
            }
            var bodyData = Data(buffer[headEnd...])
            let rawLength = head.headers.first {
                $0.name.lowercased() == "content-length"
            }.flatMap { Int($0.value) } ?? 0
            guard rawLength >= 0 else {
                await Self.respond(conn, status: 400, json: [
                    "error": "Content-Length 无效",
                ])
                return
            }
            guard rawLength <= 1024 * 1024 else {
                await Self.respond(conn, status: 413, json: [
                    "error": "请求体超过 1MB 上限",
                ])
                return
            }
            let contentLength = rawLength
            while bodyData.count < contentLength {
                guard let chunk = try? await Self.receive(conn) else { break }
                bodyData += chunk
            }
            let body: [String: Any]
            if contentLength > 0 {
                guard let parsed = (try? JSONSerialization
                        .jsonObject(with: Data(
                            bodyData.prefix(contentLength))))
                        as? [String: Any] else {
                    await Self.respond(conn, status: 400, json: [
                        "error": "请求体不是 JSON 对象",
                    ])
                    return
                }
                body = parsed
            } else {
                body = [:]
            }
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
    const k=new URLSearchParams(location.search).get('x-key');
    fetch('/v1/traffic',{headers:k?{'X-Key':k}:{}})
      .then(r=>r.json()).then(j=>{
      document.getElementById('out').textContent =
        JSON.stringify(j,null,2);});
    </script></body></html>
    """

    private static func respondRaw(_ conn: NWConnection,
                                   status: Int, data: Data,
                                   contentType: String) async {
        var head = HTTPHead(
            startLine: "HTTP/1.1 \(status) "
                + Self.reasonPhrase(status),
            headers: [(name: "Content-Type", value: contentType)])
        head.set("Content-Length", String(data.count))
        head.set("Connection", "close")
        try? await Upstream.send(conn, head.serialized() + data)
    }

    private static func respond(_ conn: NWConnection, status: Int,
                                json: [String: Any]) async {
        let body = (try? JSONSerialization.data(withJSONObject: json))
            ?? Data("{}".utf8)
        var head = HTTPHead(
            startLine: "HTTP/1.1 \(status) "
                + Self.reasonPhrase(status),
            headers: [
            (name: "Content-Type", value: "application/json"),
        ])
        head.set("Content-Length", String(body.count))
        head.set("Connection", "close")
        try? await Upstream.send(conn, head.serialized() + body)
    }

    static func reasonPhrase(_ status: Int) -> String {
        [200: "OK", 202: "Accepted", 400: "Bad Request",
         401: "Unauthorized", 403: "Forbidden",
         404: "Not Found", 405: "Method Not Allowed",
         409: "Conflict", 411: "Length Required",
         413: "Payload Too Large",
         500: "Internal Server Error",
         501: "Not Implemented",
         503: "Service Unavailable"][status] ?? "Status"
    }

    /// 鉴权 key 恒定时间比较（长度不同也走完整循环，
    /// 不以首个不同字节位置泄漏时序）。
    static func constantTimeEqual(_ a: String,
                                  _ b: String) -> Bool {
        let x = [UInt8](a.utf8), y = [UInt8](b.utf8)
        var diff = UInt8(x.count == y.count ? 0 : 1)
        for index in 0..<max(x.count, y.count) {
            let xv = index < x.count ? x[index] : 0
            let yv = index < y.count ? y[index] : 0
            diff |= xv ^ yv
        }
        return diff == 0
    }
}
