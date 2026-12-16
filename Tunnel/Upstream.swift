import Foundation
import Network

/// 上游连接建立：直连 TCP / HTTP(S) 代理 CONNECT / SOCKS5 握手。
/// 全部基于 Network.framework 的 NWConnection。
enum Upstream {

    enum UpstreamError: Error, CustomStringConvertible {
        case badNode(String)
        case connectFailed(String)
        case handshakeFailed(String)
        var description: String {
            switch self {
            case .badNode(let m), .connectFailed(let m), .handshakeFailed(let m): return m
            }
        }
    }

    // MARK: - 基础 TCP 连接

    static func tcpConnect(host: String, port: Int, useTLS: Bool = false) async throws -> NWConnection {
        guard let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            throw UpstreamError.badNode("端口无效：\(port)")
        }
        let params: NWParameters = useTLS ? .tls : .tcp
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let box = ResumeOnce(cont)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: box.resume(.success(()))
                case .failed(let e): box.resume(.failure(UpstreamError.connectFailed(e.localizedDescription)))
                case .cancelled: box.resume(.failure(UpstreamError.connectFailed("连接被取消")))
                default: break
                }
            }
            conn.start(queue: .global(qos: .userInitiated))
        }
        conn.stateUpdateHandler = nil
        return conn
    }

    static func send(_ conn: NWConnection, _ data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { error in
                if let error { cont.resume(throwing: error) } else { cont.resume() }
            })
        }
    }

    /// 精确读取 n 字节（对端关闭则抛错）。
    static func receiveExact(_ conn: NWConnection, _ n: Int) async throws -> Data {
        var buf = Data()
        while buf.count < n {
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                conn.receive(minimumIncompleteLength: 1, maximumLength: n - buf.count) { data, _, isComplete, error in
                    if let error { cont.resume(throwing: error) }
                    else if let data, !data.isEmpty { cont.resume(returning: data) }
                    else { cont.resume(throwing: UpstreamError.handshakeFailed("对端关闭（complete=\(isComplete)）")) }
                }
            }
            buf += chunk
        }
        return buf
    }

    // MARK: - 按节点建立到目标的连接

    /// 返回已连通到 targetHost:targetPort 的连接。
    /// - plainHTTPRequest: 普通 HTTP 请求（非 CONNECT）时传入原始请求头+已读 body 前缀；
    ///   直连/SOCKS5 需改写为 origin-form 后发送，HTTP 上游则原样转发。本函数只负责建连，
    ///   请求转发由调用方处理（见 LocalProxyServer）。
    static func connect(node: ProxyNode, targetHost: String, targetPort: Int) async throws -> NWConnection {
        switch node.kind {
        case .direct:
            return try await tcpConnect(host: targetHost, port: targetPort)
        case .reject:
            throw UpstreamError.badNode("REJECT")
        case .http, .https:
            guard let host = node.host, let port = node.port else {
                throw UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
            }
            let conn = try await tcpConnect(host: host, port: port, useTLS: node.kind == .https)
            var req = "CONNECT \(targetHost):\(targetPort) HTTP/1.1\r\nHost: \(targetHost):\(targetPort)\r\n"
            if let u = node.username {
                let cred = "\(u):\(node.password ?? "")"
                req += "Proxy-Authorization: Basic \(Data(cred.utf8).base64EncodedString())\r\n"
            }
            req += "\r\n"
            try await send(conn, Data(req.utf8))
            let head = try await readHTTPHead(conn)
            guard head.contains(" 200") else {
                conn.cancel()
                throw UpstreamError.handshakeFailed("上游 HTTP 代理 CONNECT 失败：\(head.prefix(80))")
            }
            return conn
        case .socks5:
            guard let host = node.host, let port = node.port else {
                throw UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
            }
            let conn = try await tcpConnect(host: host, port: port)
            do {
                try await socks5Handshake(conn, node: node, targetHost: targetHost, targetPort: targetPort)
            } catch {
                conn.cancel(); throw error
            }
            return conn
        }
    }

    /// 读取 HTTP 响应头（到 \r\n\r\n）。注意：MVP 假设代理不在同一包里附带隧道数据，
    /// CONNECT 成功后对端通常等待客户端先发数据，实践中成立。
    static func readHTTPHead(_ conn: NWConnection) async throws -> String {
        var buf = Data()
        while buf.range(of: Data("\r\n\r\n".utf8)) == nil {
            if buf.count > 64 * 1024 { throw UpstreamError.handshakeFailed("响应头过大") }
            buf += try await receiveExact(conn, 1)
        }
        return String(decoding: buf, as: UTF8.self)
    }

    // MARK: - SOCKS5（RFC 1928 / 1929）

    static func socks5Handshake(_ conn: NWConnection, node: ProxyNode,
                                targetHost: String, targetPort: Int) async throws {
        // 1) 方法协商：无认证(0x00) + 用户名密码(0x02，如有凭据)
        let methods: [UInt8] = node.username == nil ? [0x00] : [0x00, 0x02]
        try await send(conn, Data([0x05, UInt8(methods.count)] + methods))
        let sel = [UInt8](try await receiveExact(conn, 2))
        guard sel[0] == 0x05 else { throw UpstreamError.handshakeFailed("SOCKS5 版本不符") }
        switch sel[1] {
        case 0x00:
            break
        case 0x02:
            guard let u = node.username else { throw UpstreamError.handshakeFailed("上游要求认证但未配置用户名") }
            let ub = [UInt8](u.utf8), pb = [UInt8]((node.password ?? "").utf8)
            guard ub.count <= 255, pb.count <= 255 else { throw UpstreamError.badNode("用户名/密码过长") }
            try await send(conn, Data([0x01, UInt8(ub.count)] + ub + [UInt8(pb.count)] + pb))
            let auth = [UInt8](try await receiveExact(conn, 2))
            guard auth[1] == 0x00 else { throw UpstreamError.handshakeFailed("SOCKS5 用户名密码认证失败") }
        default:
            throw UpstreamError.handshakeFailed("SOCKS5 无可接受的认证方法：\(sel[1])")
        }

        // 2) CONNECT 请求：域名形式（ATYP=0x03）让上游做 DNS，避免本地泄漏；
        //    目标是 IPv4 字面量时用 ATYP=0x01。
        var req: [UInt8] = [0x05, 0x01, 0x00]
        if let ip = RuleEngine.ipv4(targetHost) {
            req += [0x01, UInt8(ip >> 24), UInt8((ip >> 16) & 0xFF), UInt8((ip >> 8) & 0xFF), UInt8(ip & 0xFF)]
        } else {
            let hb = [UInt8](targetHost.utf8)
            guard hb.count <= 255 else { throw UpstreamError.badNode("目标主机名过长") }
            req += [0x03, UInt8(hb.count)] + hb
        }
        req += [UInt8(targetPort >> 8), UInt8(targetPort & 0xFF)]
        try await send(conn, Data(req))

        // 3) 响应：VER REP RSV ATYP BND.ADDR BND.PORT
        let head = [UInt8](try await receiveExact(conn, 4))
        guard head[0] == 0x05 else { throw UpstreamError.handshakeFailed("SOCKS5 响应版本不符") }
        guard head[1] == 0x00 else { throw UpstreamError.handshakeFailed("SOCKS5 CONNECT 失败，REP=\(head[1])") }
        let addrLen: Int
        switch head[3] {
        case 0x01: addrLen = 4
        case 0x04: addrLen = 16
        case 0x03: addrLen = Int([UInt8](try await receiveExact(conn, 1))[0])
        default: throw UpstreamError.handshakeFailed("SOCKS5 响应 ATYP 未知：\(head[3])")
        }
        _ = try await receiveExact(conn, addrLen + 2)
    }
}

/// 保证 continuation 只 resume 一次。
final class ResumeOnce {
    private var cont: CheckedContinuation<Void, Error>?
    private let lock = NSLock()
    init(_ cont: CheckedContinuation<Void, Error>) { self.cont = cont }
    func resume(_ result: Result<Void, Error>) {
        lock.lock(); defer { lock.unlock() }
        guard let c = cont else { return }
        cont = nil
        switch result {
        case .success: c.resume()
        case .failure(let e): c.resume(throwing: e)
        }
    }
}
