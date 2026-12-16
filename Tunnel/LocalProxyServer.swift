import Foundation
import Network

/// 扩展内本地 HTTP 代理：系统通过 NEProxySettings 把 HTTP/HTTPS 流量送到这里。
/// - HTTPS / 任意 TCP：客户端发 CONNECT host:port，按规则选节点建连后双向转发。
/// - 普通 HTTP：请求行是 absolute-form（http://host/path），改写为 origin-form 转发。
/// 限制：仅 TCP；UDP/QUIC 不经系统 HTTP 代理，MVP 不处理（见 README）。
final class LocalProxyServer {
    private let engine: RuleEngine
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "surgeclone.localproxy", attributes: .concurrent)
    private var relays: [ObjectIdentifier: Relay] = [:]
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
            do {
                let (head, rest) = try await readHead(client)
                guard let request = HTTPProxyRequest.parse(head) else {
                    try? await Upstream.send(client, Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8))
                    client.cancel(); return
                }
                let node = engine.decide(host: request.host)
                NSLog("[SurgeClone] \(request.method) \(request.host):\(request.port) -> \(node.name)")
                if node.kind == .reject {
                    try? await Upstream.send(client, Data("HTTP/1.1 403 Forbidden\r\n\r\n".utf8))
                    client.cancel(); return
                }

                let upstream: NWConnection
                if request.isConnect {
                    upstream = try await Upstream.connect(node: node,
                                                          targetHost: request.host,
                                                          targetPort: request.port)
                    try await Upstream.send(client, Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                    if !rest.isEmpty { try await Upstream.send(upstream, rest) }
                } else if node.kind == .http || node.kind == .https {
                    // HTTP 上游：原样转发 absolute-form 请求（不走 CONNECT）。
                    guard let h = node.host, let p = node.port else { throw Upstream.UpstreamError.badNode(node.name) }
                    upstream = try await Upstream.tcpConnect(host: h, port: p, useTLS: node.kind == .https)
                    var raw = head
                    if let u = node.username, !head.lowercased().contains("proxy-authorization:") {
                        let cred = Data("\(u):\(node.password ?? "")".utf8).base64EncodedString()
                        raw = head.replacingOccurrences(of: "\r\n\r\n",
                                                        with: "\r\nProxy-Authorization: Basic \(cred)\r\n\r\n")
                    }
                    try await Upstream.send(upstream, Data(raw.utf8) + rest)
                } else {
                    // 直连 / SOCKS5：建连后发送改写过的 origin-form 请求。
                    upstream = try await Upstream.connect(node: node,
                                                          targetHost: request.host,
                                                          targetPort: request.port)
                    try await Upstream.send(upstream, Data(request.rewrittenHead().utf8) + rest)
                }

                let relay = Relay(a: client, b: upstream) { [weak self] r in
                    guard let self else { return }
                    self.lock.lock(); self.relays.removeValue(forKey: ObjectIdentifier(r)); self.lock.unlock()
                }
                lock.lock(); relays[ObjectIdentifier(relay)] = relay; lock.unlock()
                relay.start()
            } catch {
                NSLog("[SurgeClone] 代理连接失败：\(error)")
                try? await Upstream.send(client, Data("HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8))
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

// MARK: - 双向转发

final class Relay {
    private let a: NWConnection
    private let b: NWConnection
    private let onClose: (Relay) -> Void
    private var closed = false
    private let lock = NSLock()

    init(a: NWConnection, b: NWConnection, onClose: @escaping (Relay) -> Void) {
        self.a = a; self.b = b; self.onClose = onClose
    }

    func start() { pump(from: a, to: b); pump(from: b, to: a) }

    private func pump(from src: NWConnection, to dst: NWConnection) {
        src.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { [weak self] data, _, isComplete, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                dst.send(content: data, completion: .contentProcessed { [weak self] sendError in
                    guard let self else { return }
                    if sendError != nil { self.close() } else { self.pump(from: src, to: dst) }
                })
            }
            if isComplete || error != nil { self.close() }
        }
    }

    func close() {
        lock.lock(); defer { lock.unlock() }
        guard !closed else { return }
        closed = true
        a.cancel(); b.cancel()
        onClose(self)
    }
}
