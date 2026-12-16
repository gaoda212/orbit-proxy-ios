import Foundation
import Network

/// 扩展内本地 HTTP 代理：系统通过 NEProxySettings 把 HTTP/HTTPS 流量送到这里。
/// - HTTPS / 任意 TCP：客户端发 CONNECT host:port，按规则选节点建连后双向转发。
/// - 普通 HTTP：请求行是 absolute-form（http://host/path）；http/https 上游
///   原样转发，其余节点（direct/socks5/ss/trojan/vless）改写为 origin-form。
/// - 每条连接结束（或失败）时向 TrafficStore 记一条流量记录。
/// 限制：仅 TCP；UDP/QUIC 不经系统 HTTP 代理，不处理（见 README）。
final class LocalProxyServer {
    private let engine: RuleEngine
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "surgeclone.localproxy", attributes: .concurrent)
    private var relays: [UUID: Relay] = [:]
    private let lock = NSLock()

    init(engine: RuleEngine) { self.engine = engine }

    func start(port: UInt16) throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        // 只监听本机回环，配合 NEProxySettings 的 127.0.0.1。
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1",
                                                 port: NWEndpoint.Port(rawValue: port)!)
        let listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] conn in
            self?.handle(client: conn)
        }
        listener.stateUpdateHandler = { state in
            if case .failed(let e) = state { NSLog("[SurgeClone] 本地代理监听失败：\(e)") }
        }
        listener.start(queue: queue)
        self.listener = listener
    }

    func stop() {
        listener?.cancel(); listener = nil
        lock.lock(); let all = Array(relays.values); relays.removeAll(); lock.unlock()
        all.forEach { $0.close() }
    }

    // MARK: - 单连接处理

    private func handle(client: NWConnection) {
        client.start(queue: queue)
        Task {
            let startTime = Date()
            // 流量记录上下文：解析出目标并决策后才有；此前失败（400/客户端
            // 断开）无 host/rule 可记，不写记录。
            var recordContext: (host: String, port: Int, rule: String, policy: String)?
            var initialUpload: Int64 = 0     // Relay 启动前已发往上游的字节
            var upstreamRef: (any ByteStream)?
            var sentConnectOK = false
            do {
                let (head, rest) = try await readHead(client)
                guard let request = HTTPProxyRequest.parse(head) else {
                    try? await Upstream.send(client, Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8))
                    client.cancel(); return
                }
                let decision = engine.decision(host: request.host)
                let node = decision.node
                recordContext = (request.host, request.port, decision.rule, node.name)
                NSLog("[SurgeClone] \(request.method) \(request.host):\(request.port) -> \(node.name) [\(decision.rule)]")

                let clientStream = NWConnectionStream(client)
                if node.kind == .reject {
                    try? await clientStream.send(Data("HTTP/1.1 403 Forbidden\r\n\r\n".utf8))
                    TrafficStore.append(TrafficRecord(time: startTime, host: request.host,
                                                      port: request.port, rule: decision.rule,
                                                      policy: node.name, failed: true))
                    client.cancel(); return
                }

                let upstream: any ByteStream
                if request.isConnect {
                    upstream = try await Upstream.connect(node: node,
                                                          targetHost: request.host,
                                                          targetPort: request.port)
                    upstreamRef = upstream
                    try await clientStream.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                    sentConnectOK = true
                    if !rest.isEmpty {
                        try await upstream.send(rest)
                        initialUpload += Int64(rest.count)
                    }
                } else if node.kind == .http || node.kind == .https {
                    // HTTP 上游：原样转发 absolute-form 请求（不走 CONNECT）。
                    guard let h = node.host, let p = node.port else {
                        throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
                    }
                    let conn = try await Upstream.tcpConnect(host: h, port: p,
                                                             useTLS: node.kind == .https,
                                                             tlsServerName: node.option("sni"),
                                                             skipCertVerify: node.boolOption("skip-cert-verify"))
                    upstream = NWConnectionStream(conn)
                    upstreamRef = upstream
                    var raw = head
                    if let u = node.username, !head.lowercased().contains("proxy-authorization:") {
                        let cred = Data("\(u):\(node.password ?? "")".utf8).base64EncodedString()
                        raw = head.replacingOccurrences(of: "\r\n\r\n",
                                                        with: "\r\nProxy-Authorization: Basic \(cred)\r\n\r\n")
                    }
                    let payload = Data(raw.utf8) + rest
                    try await upstream.send(payload)
                    initialUpload += Int64(payload.count)
                } else {
                    // direct/socks5/ss/trojan/vless：建连后发送改写过的 origin-form 请求。
                    upstream = try await Upstream.connect(node: node,
                                                          targetHost: request.host,
                                                          targetPort: request.port)
                    upstreamRef = upstream
                    let payload = Data(request.rewrittenHead().utf8) + rest
                    try await upstream.send(payload)
                    initialUpload += Int64(payload.count)
                }

                let relayKey = UUID()
                let relay = Relay(client: clientStream, upstream: upstream,
                                  initialUpload: initialUpload) { [weak self] upload, download, failed in
                    if let self {
                        self.lock.lock(); self.relays.removeValue(forKey: relayKey); self.lock.unlock()
                    }
                    TrafficStore.append(TrafficRecord(time: startTime, host: request.host,
                                                      port: request.port, rule: decision.rule,
                                                      policy: node.name,
                                                      upload: upload, download: download,
                                                      failed: failed))
                }
                lock.lock(); relays[relayKey] = relay; lock.unlock()
                relay.start()
            } catch {
                NSLog("[SurgeClone] 代理连接失败：\(error)")
                if let ctx = recordContext {
                    TrafficStore.append(TrafficRecord(time: startTime, host: ctx.host,
                                                      port: ctx.port, rule: ctx.rule,
                                                      policy: ctx.policy,
                                                      upload: initialUpload, failed: true))
                }
                upstreamRef?.cancel()
                if !sentConnectOK {
                    try? await Upstream.send(client, Data("HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8))
                }
                client.cancel()
            }
        }
    }

    /// 读到请求头结束（\r\n\r\n），返回头文本与同包多余字节。
    private func readHead(_ conn: NWConnection) async throws -> (String, Data) {
        var buf = Data()
        let sep = Data("\r\n\r\n".utf8)
        while buf.range(of: sep) == nil {
            if buf.count > 64 * 1024 { throw Upstream.UpstreamError.handshakeFailed("请求头过大") }
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                conn.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, _, error in
                    if let error { cont.resume(throwing: error) }
                    else if let data, !data.isEmpty { cont.resume(returning: data) }
                    else { cont.resume(throwing: Upstream.UpstreamError.handshakeFailed("客户端关闭")) }
                }
            }
            buf += chunk
        }
        let idx = buf.range(of: sep)!.upperBound
        return (String(decoding: buf[..<idx], as: UTF8.self), Data(buf[idx...]))
    }
}

// MARK: - 请求解析

struct HTTPProxyRequest {
    let method: String
    let target: String        // CONNECT 时为 host:port；普通请求为 absolute URI
    let host: String
    let port: Int
    let head: String
    var isConnect: Bool { method.uppercased() == "CONNECT" }

    static func parse(_ head: String) -> HTTPProxyRequest? {
        guard let firstLine = head.components(separatedBy: "\r\n").first else { return nil }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]), target = String(parts[1])
        if method.uppercased() == "CONNECT" {
            guard let (h, p) = splitHostPort(target, defaultPort: 443) else { return nil }
            return .init(method: method, target: target, host: h, port: p, head: head)
        }
        guard let url = URL(string: target), let h = url.host else { return nil }
        return .init(method: method, target: target, host: h,
                     port: url.port ?? (url.scheme == "https" ? 443 : 80), head: head)
    }

    /// absolute-form → origin-form，并去掉 Proxy-* 头。
    func rewrittenHead() -> String {
        let url = URL(string: target)
        var path = url?.path ?? "/"
        if path.isEmpty { path = "/" }
        if let q = url?.query { path += "?" + q }
        var lines = head.components(separatedBy: "\r\n")
        guard !lines.isEmpty else { return head }
        let version = lines[0].split(separator: " ").last.map(String.init) ?? "HTTP/1.1"
        lines[0] = "\(method) \(path) \(version)"
        lines = lines.filter { !$0.lowercased().hasPrefix("proxy-") }
        return lines.joined(separator: "\r\n")
    }

    static func splitHostPort(_ s: String, defaultPort: Int) -> (String, Int)? {
        if s.hasPrefix("[") {   // IPv6 字面量 [::1]:443
            guard let close = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            if rest.hasPrefix(":"), let p = Int(rest.dropFirst()) { return (host, p) }
            return (host, defaultPort)
        }
        let seg = s.split(separator: ":")
        if seg.count == 2, let p = Int(seg[1]) { return (String(seg[0]), p) }
        if seg.count == 1 { return (String(seg[0]), defaultPort) }
        return nil
    }
}

// MARK: - 双向转发（ByteStream 泵 + 流量统计）

/// 客户端 <-> 上游双向 async 泵，统计上下行字节。
/// 任一方向结束（EOF 或出错）即取消两端；两个泵都退出后回调 onFinish 一次。
/// failed 以先结束的那个泵为准：正常 EOF 不算失败，之后因 cancel 引起的
/// 另一方向报错不改变结论。限制：不支持半关闭（一端 EOF 后另一方向的
/// 剩余数据会被截断，与第一期行为一致）。
final class Relay: @unchecked Sendable {
    private let client: any ByteStream
    private let upstream: any ByteStream
    private let onFinish: (Int64, Int64, Bool) -> Void
    private let lock = NSLock()
    private var upload: Int64
    private var download: Int64 = 0
    private var firstOutcomeFailed: Bool?
    private var finishedPumps = 0
    private var started = false

    init(client: any ByteStream, upstream: any ByteStream, initialUpload: Int64 = 0,
         onFinish: @escaping (Int64, Int64, Bool) -> Void) {
        self.client = client
        self.upstream = upstream
        self.upload = initialUpload
        self.onFinish = onFinish
    }

    func start() {
        lock.lock()
        guard !started else { lock.unlock(); return }
        started = true
        lock.unlock()
        Task { await pump(from: client, to: upstream, isUpload: true) }
        Task { await pump(from: upstream, to: client, isUpload: false) }
    }

    /// 服务端主动关闭（如 stop()）：不记为失败，泵退出后照常回调 onFinish。
    func close() {
        lock.lock()
        if firstOutcomeFailed == nil { firstOutcomeFailed = false }
        lock.unlock()
        client.cancel()
        upstream.cancel()
    }

    private func pump(from src: any ByteStream, to dst: any ByteStream, isUpload: Bool) async {
        do {
            while let data = try await src.receive() {
                if data.isEmpty { continue }   // 各 ByteStream 实现保证非空，此为兜底
                try await dst.send(data)
                lock.lock()
                if isUpload { upload += Int64(data.count) } else { download += Int64(data.count) }
                lock.unlock()
            }
            pumpFinished(failed: false)
        } catch {
            pumpFinished(failed: true)
        }
    }

    private func pumpFinished(failed: Bool) {
        lock.lock()
        if firstOutcomeFailed == nil { firstOutcomeFailed = failed }
        finishedPumps += 1
        let bothDone = finishedPumps == 2
        let up = upload, down = download
        let outcomeFailed = firstOutcomeFailed ?? failed
        lock.unlock()
        // 先结束的一方负责拆掉两端，另一泵随即退出。
        client.cancel()
        upstream.cancel()
        if bothDone { onFinish(up, down, outcomeFailed) }
    }
}
