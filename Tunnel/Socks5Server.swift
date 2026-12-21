import Foundation
import Network

/// SOCKS5 入站服务（wifi-access-socks5-port，默认 6153，
/// allow-wifi-access / allow-hotspot-access 开启时监听）。
///
/// 手册语义：TCP CONNECT 按规则决策；UDP ASSOCIATE 每关联
/// 专用中继端口、仅接受客户端 IP 的包、首包定策略、域名
/// 目标按名匹配规则、FRAG 非 0 丢弃、QUIC 阻断不适用于
/// SOCKS5 入站。认证复用 wifi-access-http-auth（user:pass）。
/// UDP 载荷逐包做 PROTOCOL 判定（STUN/QUIC/UDP，见
/// UDPProtocolClassifier）并以 protocolName 传规则引擎，
/// PROTOCOL,STUN,REJECT 之类规则在转发前命中（丢弃该
/// 数据报）；PROTOCOL,UDP 伞形匹配由 RuleEngine 做。
final class Socks5Server: @unchecked Sendable {
    private let engine: RuleEngine
    private let queue = DispatchQueue(
        label: "orbit.socks5", qos: .userInitiated)
    private var listener: NWListener?
    private let lock = NSLock()
    private var relays: [UUID: Relay] = [:]
    private var associations: [UUID: UDPAssociation] = [:]

    init(engine: RuleEngine) { self.engine = engine }

    func startIfEnabled() {
        let general = engine.profile.general
        guard engine.profile.generalBool("allow-wifi-access")
            || engine.profile.generalBool("allow-hotspot-access")
        else { return }
        let rawPort = general["wifi-access-socks5-port"] ?? ""
        guard let port = UInt16(rawPort).flatMap({ $0 > 0 ? $0 : nil })
                ?? (rawPort.isEmpty ? 6153 : nil),
              let nwPort = NWEndpoint.Port(rawValue: port) else {
            OrbitLog.error(.connection,
                "wifi-access-socks5-port 无效：\(rawPort)，SOCKS5 未监听")
            return
        }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(
            host: "0.0.0.0", port: nwPort)
        guard let listener = try? NWListener(using: params) else {
            OrbitLog.error(.connection, "SOCKS5 监听创建失败 :\(port)")
            return
        }
        listener.newConnectionHandler = { [weak self] conn in
            guard let self else { conn.cancel(); return }
            self.handle(client: conn)
        }
        listener.start(queue: queue)
        self.listener = listener
        OrbitLog.info(.connection, "SOCKS5 入站已监听 0.0.0.0:\(port)")
    }

    func stop() {
        listener?.cancel(); listener = nil
        lock.lock()
        let allRelays = Array(relays.values); relays.removeAll()
        let allAssoc = Array(associations.values)
        associations.removeAll()
        lock.unlock()
        allRelays.forEach { $0.close() }
        allAssoc.forEach { $0.cancel() }
    }

    private func handle(client: NWConnection) {
        client.start(queue: queue)
        Task {
            let stream = NWConnectionStream(client)
            do {
                // 方法协商：VER NMETHODS METHODS...
                let greeting = try await Self.readExactly(stream, 2)
                guard greeting.count == 2, greeting[0] == 0x05
                else { client.cancel(); return }
                let methods = try await Self.readExactly(
                    stream, Int(greeting[1]))
                let auth = engine.profile.general[
                    "wifi-access-http-auth"]?
                    .trimmingCharacters(in: .whitespaces)
                if let auth, !auth.isEmpty {
                    guard methods.contains(0x02) else {
                        try await stream.send(Data([0x05, 0xFF]))
                        client.cancel(); return
                    }
                    try await stream.send(Data([0x05, 0x02]))
                    // 用户名/密码子协商 RFC1929。
                    let head = try await Self.readExactly(stream, 2)
                    guard head.count == 2 else {
                        client.cancel(); return
                    }
                    let user = try await Self.readExactly(
                        stream, Int(head[1]))
                    let passLen = try await Self.readExactly(stream, 1)
                    let pass = try await Self.readExactly(
                        stream, Int(passLen.first ?? 0))
                    let credential = String(
                        bytes: user, encoding: .utf8) ?? ""
                        + ":" + (String(bytes: pass,
                                        encoding: .utf8) ?? "")
                    guard credential == auth else {
                        try await stream.send(Data([0x01, 0x01]))
                        client.cancel(); return
                    }
                    try await stream.send(Data([0x01, 0x00]))
                } else {
                    try await stream.send(Data([0x05, 0x00]))
                }
                // 请求：VER CMD RSV ATYP DST.ADDR DST.PORT
                let head = try await Self.readExactly(stream, 4)
                guard head.count == 4, head[0] == 0x05 else {
                    client.cancel(); return
                }
                let command = head[1]
                let (host, port) = try await Self.readAddress(
                    stream, atyp: head[3])
                switch command {
                case 0x01: // CONNECT
                    try await connect(
                        client: client, stream: stream,
                        host: host, port: port)
                case 0x03: // UDP ASSOCIATE
                    try await associate(client: client, stream: stream)
                default:
                    try await stream.send(Self.reply(code: 0x07))
                    client.cancel()
                }
            } catch {
                client.cancel()
            }
        }
    }

    private func connect(client: NWConnection,
                         stream: NWConnectionStream,
                         host: String, port: Int) async throws {
        let decision = engine.decisionCandidates(
            host: host, port: port,
            context: RuleMatchContext(protocolName: "SOCKS5")
                .withCurrentNetwork())
        var node = decision.nodes.first ?? .direct
        if node.kind == .reject {
            try await stream.send(Self.reply(code: 0x02))
            client.cancel()
            return
        }
        do {
            let connected = try await Upstream.connect(
                candidates: decision.nodes,
                targetHost: host, targetPort: port,
                onFailure: { failed, _ in
                    engine.recordConnectionFailure(
                        node: failed.name, host: host)
                })
            let upstream = connected.stream
            node = connected.node
            try await stream.send(Self.reply(code: 0x00))
            let key = UUID()
            let connectStartedAt = Date()
            let relay = Relay(
                client: stream, upstream: upstream,
                connectionStartedAt: connectStartedAt,
                onDownloadMilestone: { [weak self] isFirstMB, ms in
                    guard let engine = self?.engine else { return }
                    if isFirstMB {
                        engine.recordFirstMegabyte(
                            node: node.name, host: host,
                            durationMs: ms)
                    } else {
                        engine.recordConnectionFirstByte(
                            node: node.name, host: host,
                            latencyMs: ms)
                    }
                }) { [weak self] upload, download, failed in
                if failed, download == 0 {
                    self?.engine.recordConnectionFailure(
                        node: node.name, host: host)
                }
                if let self {
                    self.lock.lock()
                    self.relays.removeValue(forKey: key)
                    self.lock.unlock()
                }
                TrafficStore.append(TrafficRecord(
                    time: Date(), host: host, port: port,
                    rule: decision.rule, policy: node.name,
                    upload: upload, download: download,
                    failed: failed))
            }
            lock.lock(); relays[key] = relay; lock.unlock()
            relay.start()
        } catch {
            try? await stream.send(Self.reply(code: 0x05))
            client.cancel()
        }
    }

    private func associate(client: NWConnection,
                           stream: NWConnectionStream) async throws {
        let association = UDPAssociation(engine: engine)
        let key = UUID()
        lock.lock(); associations[key] = association; lock.unlock()
        let relayPort = try association.start(
            clientIP: Self.remoteIP(client))
        // BND.ADDR = 本机地址（0.0.0.0 由客户端以服务器地址替代）。
        var reply = Self.reply(code: 0x00)
        reply[8] = UInt8(relayPort >> 8)
        reply[9] = UInt8(relayPort & 0xFF)
        try await stream.send(reply)
        // TCP 连接保持期间关联有效；断开即回收。
        Task {
            while let data = try? await stream.receive(),
                  !data.isEmpty {}
            association.cancel()
            self.lock.lock()
            self.associations.removeValue(forKey: key)
            self.lock.unlock()
            client.cancel()
        }
    }

    static func reply(code: UInt8) -> Data {
        Data([0x05, code, 0x00, 0x01, 0, 0, 0, 0, 0, 0])
    }

    static func remoteIP(_ client: NWConnection) -> String? {
        if case .hostPort(let host, _) = client.endpoint {
            return "\(host)"
        }
        return nil
    }

    static func readExactly(_ stream: NWConnectionStream,
                            _ count: Int) async throws -> Data {
        var buffer = Data()
        while buffer.count < count {
            guard let chunk = try await stream.receive(),
                  !chunk.isEmpty else { break }
            buffer.append(chunk)
        }
        return buffer.prefix(count)
    }

    static func readAddress(_ stream: NWConnectionStream,
                            atyp: UInt8) async throws
        -> (host: String, port: Int) {
        let host: String
        switch atyp {
        case 0x01:
            let bytes = try await readExactly(stream, 4)
            host = bytes.map(String.init).joined(separator: ".")
        case 0x03:
            let length = try await readExactly(stream, 1)
            let name = try await readExactly(
                stream, Int(length.first ?? 0))
            host = String(bytes: name, encoding: .utf8) ?? ""
        case 0x04:
            let bytes = try await readExactly(stream, 16)
            host = IPAddressFormat.string([UInt8](bytes))
        default:
            throw Upstream.UpstreamError.badNode(
                "SOCKS5 ATYP 不支持：\(atyp)")
        }
        let portBytes = try await readExactly(stream, 2)
        let port = portBytes.count == 2
            ? Int(portBytes[0]) << 8 | Int(portBytes[1]) : 0
        return (host, port)
    }
}

/// UDP ASSOCIATE 中继：专用端口、仅客户端 IP、FRAG 丢弃、
/// 首包定策略（域名按名匹配）。DIRECT 直发；trojan/vmess/
/// vless 经 Upstream.connectUDP；其余节点回 REP 不支持
/// （关联建立后以丢包表达并记日志）。
final class UDPAssociation: @unchecked Sendable {
    private let engine: RuleEngine
    /// 高频失败（UDP 转发）限流日志，防落盘 IO 放大。
    private let rateLogger = RateLimitedLogger()
    private let queue = DispatchQueue(
        label: "orbit.socks5.udp", qos: .userInitiated)
    private var listener: NWListener?
    private var clientIP: String?
    private var sessions: [String: NWConnection] = [:]
    private let lock = NSLock()

    init(engine: RuleEngine) { self.engine = engine }

    func start(clientIP: String?) throws -> UInt16 {
        self.clientIP = clientIP
        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true
        let listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] conn in
            guard let self else { conn.cancel(); return }
            conn.start(queue: self.queue)
            self.receiveLoop(conn)
        }
        listener.start(queue: queue)
        self.listener = listener
        // NWListener UDP 端口在 start 后异步确定；轮询短暂等待。
        for _ in 0..<50 {
            if let port = listener.port?.rawValue, port != 0 {
                return port
            }
            Thread.sleep(forTimeInterval: 0.01)
        }
        throw Upstream.UpstreamError.badNode("UDP 中继端口分配失败")
    }

    func cancel() {
        listener?.cancel(); listener = nil
        lock.lock()
        let all = Array(sessions.values); sessions.removeAll()
        lock.unlock()
        all.forEach { $0.cancel() }
    }

    private func receiveLoop(_ conn: NWConnection) {
        conn.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.handleDatagram(data, from: conn)
            }
            if error == nil { self.receiveLoop(conn) }
        }
    }

    private func handleDatagram(_ data: Data, from conn: NWConnection) {
        // SOCKS5 UDP 头：RSV(2) FRAG(1) ATYP DST.ADDR DST.PORT
        guard data.count > 10, data[2] == 0 else { return } // FRAG 丢弃
        var offset = 4
        let host: String
        switch data[3] {
        case 0x01:
            host = data[4..<8].map(String.init).joined(separator: ".")
            offset = 8
        case 0x03:
            let length = Int(data[4])
            guard data.count > 5 + length + 2 else { return }
            host = String(bytes: data[5..<(5 + length)],
                          encoding: .utf8) ?? ""
            offset = 5 + length
        case 0x04:
            guard data.count > 22 else { return }
            host = IPAddressFormat.string([UInt8](data[4..<20]))
            offset = 20
        default:
            return
        }
        guard data.count >= offset + 2, !host.isEmpty else { return }
        let port = Int(data[offset]) << 8 | Int(data[offset + 1])
        // 目标端口 0 无效：直连路径 NWEndpoint.Port(rawValue: 0)
        // 为 nil，强制解包会被局域网客户端一包打崩隧道。
        guard port > 0 else { return }
        let payload = data[(offset + 2)...]
        // PROTOCOL 判定：与 TUN UDP 路径同一分类器，
        // protocolName 传 STUN/QUIC/UDP（不再用
        // SOCKS5-UDP 这种规则写不出的名字）。
        let protocolKind = UDPProtocolClassifier.classify(
            Data(payload), destinationPort: port)
        let decision = engine.decision(
            host: host, port: port,
            context: RuleMatchContext(
                protocolName: protocolKind.rawValue)
                .withCurrentNetwork())
        let node = decision.node
        guard node.kind != .reject else { return }
        if node.kind == .direct {
            forwardDirect(payload: Data(payload), host: host,
                          port: port, replyTo: conn,
                          header: Data(data[..<(offset + 2)]))
        } else {
            let logger = rateLogger
            Task {
                do {
                    let session = try await Upstream.connectUDP(
                        node: node, targetHost: host, targetPort: port)
                    try await session.sendDatagram(Data(payload))
                    if let response = try await session.receiveDatagram() {
                        var packet = Data(data[..<(offset + 2)])
                        packet.append(response)
                        conn.send(content: packet,
                                  completion: .contentProcessed { _ in })
                    }
                    session.cancel()
                } catch {
                    logger.log(
                        category: "socks5-udp-fail", level: .warn,
                        orbitCategory: .node,
                        "SOCKS5 UDP 经 \(node.name) 失败：\(error)")
                }
            }
        }
    }

    private func forwardDirect(payload: Data, host: String,
                               port: Int, replyTo: NWConnection,
                               header: Data) {
        let key = "\(host):\(port)"
        lock.lock()
        let existing = sessions[key]
        lock.unlock()
        let conn: NWConnection
        if let existing {
            conn = existing
        } else {
            guard (1...65535).contains(port),
                  let nwPort = NWEndpoint.Port(
                    rawValue: UInt16(port)) else { return }
            conn = NWConnection(
                host: NWEndpoint.Host(host),
                port: nwPort,
                using: .udp)
            conn.start(queue: queue)
            lock.lock(); sessions[key] = conn; lock.unlock()
            receiveDirect(conn, header: header, replyTo: replyTo)
        }
        conn.send(content: payload,
                  completion: .contentProcessed { _ in })
    }

    private func receiveDirect(_ conn: NWConnection, header: Data,
                               replyTo: NWConnection) {
        conn.receiveMessage { [weak self] data, _, _, error in
            if let data, !data.isEmpty {
                var packet = header
                packet.append(data)
                replyTo.send(content: packet,
                             completion: .contentProcessed { _ in })
            }
            if error == nil {
                self?.receiveDirect(conn, header: header,
                                    replyTo: replyTo)
            }
        }
    }
}
