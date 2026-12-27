import Foundation
import Network

/// SOCKS5 入站服务（wifi-access-socks5-port，默认 6153，
/// allow-wifi-access / allow-hotspot-access 开启时监听）。
///
/// 手册语义：TCP CONNECT 按规则决策；UDP ASSOCIATE 每关联
/// 专用中继端口、仅接受客户端 IP 的包、首包定策略（会话
/// 复用，后续包不再决策）、域名目标按名匹配规则、FRAG
/// 非 0 丢弃、QUIC 首包受 block-quic 约束。认证复用
/// wifi-access-http-auth（user:pass）。
/// UDP 首包做 PROTOCOL 判定（STUN/QUIC/UDP，见
/// UDPProtocolClassifier）并以 protocolName 传规则引擎，
/// PROTOCOL,STUN,REJECT 之类规则在转发前命中（丢弃该
/// 数据报）；PROTOCOL,UDP 伞形匹配由 RuleEngine 做。
final class Socks5Server: @unchecked Sendable {
    private let engine: RuleEngine
    private let queue = DispatchQueue(
        label: "orbit.socks5", qos: .userInitiated)
    private var listener: NWListener?
    private let lock = NSLock()
    private var activeConnections = 0
    private var budgetTokens: [ObjectIdentifier: UUID] = [:]
    /// stop 后准入关闭（迟到监听回调不转发）。
    private var stopped = false
    static let maxConcurrentConnections = 64
    private var relays: [UUID: Relay] = [:]
    private var associations: [UUID: UDPAssociation] = [:]
    /// 活跃客户端表（stop 时统一取消）：旧版 stop
    /// 只关监听/Relay/关联，握手阶段的连接不在
    /// 两表内，隧道停止后仍可完成握手建连转发。
    private var liveClients: [ObjectIdentifier: NWConnection] = [:]
    /// 握手+建连总时限：Wi-Fi 入站对局域网开放，
    /// 无超时时 64 条慢速连接即可占满名额。
    static let handshakeTimeout: TimeInterval = 15

    init(engine: RuleEngine) { self.engine = engine }

    /// 启用时等监听 ready 才返回；端口无效/创建
    /// 失败/未就绪抛错，Provider 据此 finish(error)
    /// （旧实现静默不监听却报隧道已连接）。
    func startIfEnabled() async throws {
        lock.lock(); stopped = false; lock.unlock()
        let general = engine.profile.general
        guard engine.profile.generalBool("allow-wifi-access")
            || engine.profile.generalBool("allow-hotspot-access")
        else { return }
        let rawPort = general["wifi-access-socks5-port"] ?? ""
        guard let port = UInt16(rawPort).flatMap({ $0 > 0 ? $0 : nil })
                ?? (rawPort.isEmpty ? 6153 : nil),
              let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw Upstream.UpstreamError.badNode(
                "wifi-access-socks5-port 无效：\(rawPort)，"
                + "SOCKS5 无法监听（已启用 allow-wifi-access，"
                + "请修正端口或关闭该选项）")
        }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(
            host: "0.0.0.0", port: nwPort)
        let listener: NWListener
        do {
            listener = try NWListener(using: params)
        } catch {
            throw Upstream.UpstreamError.connectFailed(
                "SOCKS5 监听创建失败 :\(port)：\(error)")
        }
        listener.newConnectionHandler = { [weak self] conn in
            guard let self else { conn.cancel(); return }
            // 名额锁内预留（同 LocalProxy 口径）：
            // 查上限与计数之间不放锁给并发回调。
            self.lock.lock()
            if self.stopped {
                self.lock.unlock()
                conn.cancel(); return
            }
            let overLimit = self.activeConnections
                >= Self.maxConcurrentConnections
            if !overLimit { self.activeConnections += 1 }
            self.lock.unlock()
            if overLimit { conn.cancel(); return }
            let (token, reason) = MemoryBudget
                .acquireConnection(ingress: "SOCKS5")
            guard let token else {
                self.lock.lock()
                self.activeConnections = max(
                    0, self.activeConnections - 1)
                self.lock.unlock()
                OrbitLog.warn(.memory,
                    reason ?? "内存预算拒绝新连接")
                conn.cancel(); return
            }
            self.lock.lock()
            if self.stopped {
                self.lock.unlock()
                MemoryBudget.releaseConnection(token)
                conn.cancel(); return
            }
            self.budgetTokens[ObjectIdentifier(conn)] = token
            self.liveClients[ObjectIdentifier(conn)] = conn
            self.lock.unlock()
            conn.stateUpdateHandler = { [weak self] state in
                if case .cancelled = state {
                    self?.connectionEnded(conn)
                } else if case .failed = state {
                    self?.connectionEnded(conn)
                }
            }
            self.handle(client: conn)
        }
        self.listener = listener
        do {
            try await ListenerReadyGate.startAndWaitReady(
                listener, queue: queue,
                label: "SOCKS5 入站 0.0.0.0:\(port) "
            ) { state in
                switch state {
                case .waiting(let e):
                    OrbitLog.error(.connection,
                        "SOCKS5 监听等待（端口可能被占用）：\(e)")
                case .failed(let e):
                    OrbitLog.error(.connection,
                        "SOCKS5 监听失败：\(e)")
                default:
                    break
                }
            }
        } catch {
            listener.cancel()
            self.listener = nil
            throw error
        }
        OrbitLog.info(.connection, "SOCKS5 入站已监听 0.0.0.0:\(port)")
    }

    private func connectionEnded(_ conn: NWConnection) {
        lock.lock()
        liveClients.removeValue(forKey: ObjectIdentifier(conn))
        let token = budgetTokens
            .removeValue(forKey: ObjectIdentifier(conn))
        if token != nil {
            activeConnections = max(0, activeConnections - 1)
        }
        lock.unlock()
        MemoryBudget.releaseConnection(token)
    }

    func stop() {
        listener?.cancel(); listener = nil
        lock.lock()
        stopped = true
        let allRelays = Array(relays.values); relays.removeAll()
        let allAssoc = Array(associations.values)
        associations.removeAll()
        let tokens = Array(budgetTokens.values)
        budgetTokens.removeAll()
        let clients = Array(liveClients.values)
        liveClients.removeAll()
        activeConnections = 0
        lock.unlock()
        clients.forEach { $0.cancel() }
        tokens.forEach { MemoryBudget.releaseConnection($0) }
        allRelays.forEach { $0.close() }
        allAssoc.forEach { $0.cancel() }
    }

    private func handle(client: NWConnection) {
        client.start(queue: queue)
        // 握手看门狗：协商/认证/请求/上游建连任一
        // 阶段卡住，15 秒取消释放名额；Relay/关联
        // 建立后取消看门狗，长连接不受影响。
        let watchdog = DispatchWorkItem { client.cancel() }
        queue.asyncAfter(
            deadline: .now() + Self.handshakeTimeout,
            execute: watchdog)
        Task {
            defer { watchdog.cancel() }
            let stream = NWConnectionStream(client)
            // 缓冲读：握手各段可能与后续请求/载荷粘包在同一
            // TCP 段到达，readExactly 多读的字节必须保留并
            // 交给 Relay（旧实现 prefix 截断即丢数据）。
            let reader = Socks5BufferedReader(stream: stream)
            do {
                // 方法协商：VER NMETHODS METHODS...
                let greeting = try await reader.readExactly(2)
                guard greeting.count == 2, greeting[0] == 0x05
                else { client.cancel(); return }
                let methods = try await reader.readExactly(
                    Int(greeting[1]))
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
                    let head = try await reader.readExactly(2)
                    guard head.count == 2, head[0] == 0x01 else {
                        client.cancel(); return
                    }
                    let user = try await reader.readExactly(
                        Int(head[1]))
                    let passLen = try await reader.readExactly(1)
                    let pass = try await reader.readExactly(
                        Int(passLen.first ?? 0))
                    // 括号不可省：?? 与 + 混写会先拼
                    // "" + ":" + pass 再与用户名二选一，
                    // 密码被丢弃、认证恒失败（或恒等空密码）。
                    let credential = (String(
                        bytes: user, encoding: .utf8) ?? "")
                        + ":" + (String(bytes: pass,
                                        encoding: .utf8) ?? "")
                    guard LocalAPIServer.constantTimeEqual(
                        credential, auth) else {
                        try await stream.send(Data([0x01, 0x01]))
                        client.cancel(); return
                    }
                    try await stream.send(Data([0x01, 0x00]))
                } else {
                    try await stream.send(Data([0x05, 0x00]))
                }
                // 请求：VER CMD RSV ATYP DST.ADDR DST.PORT
                let head = try await reader.readExactly(4)
                guard head.count == 4, head[0] == 0x05 else {
                    client.cancel(); return
                }
                let command = head[1]
                let (host, port) = try await Self.readAddress(
                    reader, atyp: head[3])
                switch command {
                case 0x01: // CONNECT
                    try await connect(
                        client: client, stream: stream,
                        initial: reader.takeBuffered(),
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
                         initial: Data,
                         host: String, port: Int) async throws {
        let decision = engine.decisionCandidatesDetailed(
            host: host, port: port,
            context: RuleMatchContext(protocolName: "SOCKS5")
                .withCurrentNetwork())
        var node = decision.nodes.first ?? .direct
        let startTime = Date()
        if node.kind == .reject {
            TrafficStore.append(decision.detail.makeRecord(
                time: startTime, host: host, port: port,
                policy: node.name,
                outboundKind: node.kind.rawValue, failed: true,
                failureReason: "规则 REJECT 拦截"))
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
            let connectStartedAt = startTime
            // 粘包剩余字节（握手同包到达的载荷）经
            // BufferedByteStream 先交付 Relay，不丢弃。
            let relay = Relay(
                client: BufferedByteStream(
                    base: stream, initial: initial),
                upstream: upstream,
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
                TrafficStore.append(decision.detail.makeRecord(
                    time: startTime, host: host, port: port,
                    policy: node.name,
                    outboundKind: node.kind.rawValue,
                    upload: upload, download: download,
                    failed: failed))
            }
            lock.lock(); relays[key] = relay; lock.unlock()
            relay.start()
        } catch {
            TrafficStore.append(decision.detail.makeRecord(
                time: startTime, host: host, port: port,
                policy: node.name,
                outboundKind: node.kind.rawValue, failed: true,
                failureReason: "上游建连失败：\(error)"))
            try? await stream.send(Self.reply(code: 0x05))
            client.cancel()
        }
    }

    private func associate(client: NWConnection,
                           stream: NWConnectionStream) async throws {
        let association = UDPAssociation(engine: engine)
        let key = UUID()
        lock.lock(); associations[key] = association; lock.unlock()
        let relayPort = try await association.start(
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

    static func readAddress(_ reader: Socks5BufferedReader,
                            atyp: UInt8) async throws
        -> (host: String, port: Int) {
        let host: String
        switch atyp {
        case 0x01:
            let bytes = try await reader.readExactly(4)
            guard bytes.count == 4 else {
                throw Upstream.UpstreamError.badNode(
                    "SOCKS5 地址截断")
            }
            host = bytes.map(String.init).joined(separator: ".")
        case 0x03:
            let length = try await reader.readExactly(1)
            let name = try await reader.readExactly(
                Int(length.first ?? 0))
            host = String(bytes: name, encoding: .utf8) ?? ""
        case 0x04:
            let bytes = try await reader.readExactly(16)
            guard bytes.count == 16 else {
                throw Upstream.UpstreamError.badNode(
                    "SOCKS5 地址截断")
            }
            host = IPAddressFormat.string([UInt8](bytes))
        default:
            throw Upstream.UpstreamError.badNode(
                "SOCKS5 ATYP 不支持：\(atyp)")
        }
        let portBytes = try await reader.readExactly(2)
        let port = portBytes.count == 2
            ? Int(portBytes[0]) << 8 | Int(portBytes[1]) : 0
        return (host, port)
    }
}

/// SOCKS5 握手缓冲读：receive 可能一次拿到多于当前段的
/// 字节（粘包），剩余字节保留在 buffer，握手完成后经
/// takeBuffered 交给 Relay 作为首批载荷。
final class Socks5BufferedReader: @unchecked Sendable {
    private let stream: NWConnectionStream
    private var buffer = Data()

    init(stream: NWConnectionStream) { self.stream = stream }

    func readExactly(_ count: Int) async throws -> Data {
        while buffer.count < count {
            guard let chunk = try await stream.receive(),
                  !chunk.isEmpty else { break }
            buffer.append(chunk)
        }
        let out = Data(buffer.prefix(count))
        buffer = Data(buffer.dropFirst(out.count))
        return out
    }

    func takeBuffered() -> Data {
        defer { buffer = Data() }
        return buffer
    }
}

/// UDP ASSOCIATE 中继：专用端口、仅客户端 IP、FRAG 丢弃、
/// 首包定策略（域名按名匹配）。会话按
/// 客户端端点+目标 host:port 复用：DIRECT 会话 key 含
/// 客户端（多客户端同目标不串话），代理会话建连后持续
/// 收包（旧实现每包新建 connectUDP、只收一个响应即
/// cancel，后续响应全丢）。空闲 120 秒清理，关联取消
/// 时全部回收；会话数上限 256，满时淘汰最久未活跃。
/// DIRECT 直发；trojan/vmess/vless/h2-connect 经
/// Upstream.connectUDP；其余节点首包即丢弃并限流日志
/// （不为每包反复尝试建连）。
final class UDPAssociation: @unchecked Sendable {
    private let engine: RuleEngine
    /// 高频失败（UDP 转发）限流日志，防落盘 IO 放大。
    private let rateLogger = RateLimitedLogger()
    private let queue = DispatchQueue(
        label: "orbit.socks5.udp", qos: .userInitiated)
    private var listener: NWListener?
    private var clientIP: String?
    private let lock = NSLock()

    private static let idleTimeout: TimeInterval = 120
    private static let maxSessions = 128
    private static let maxPendingDatagrams = 32

    /// 一条复用会话：direct 与 proxy 二选一；proxy 建连
    /// 完成前载荷排队 pending，完成后按序发出并启动
    /// 持续收包循环。字段均由 association.lock 保护。
    private final class Session {
        let flowKey: String
        let header: Data
        let replyTo: NWConnection
        var lastActivity = Date()
        var direct: NWConnection?
        var proxy: (any ProxyUDPSession)?
        var pending: [Data] = []
        var sendTask: Task<Void, Never>?
        var receiveTask: Task<Void, Never>?
        var cancelled = false
        /// 本流 explain 记录状态（lock 保护，
        /// teardown 时 finish 落盘一条）。
        let tracker: UDPFlowExplainTracker
        /// teardown 失败原因（lock 保护，拆除前
        /// 由失败路径写入）。
        var failureReason: String?
        init(flowKey: String, header: Data,
             replyTo: NWConnection,
             tracker: UDPFlowExplainTracker) {
            self.flowKey = flowKey
            self.header = header
            self.replyTo = replyTo
            self.tracker = tracker
        }
    }
    private var sessions: [String: Session] = [:]
    /// 已接入的客户端 UDP 连接表（lock 保护）：
    /// 此前不跟踪、无上限——局域网第三方对中继
    /// 端口开大量 UDP 流即可在扩展内堆积连接，
    /// 且关联 cancel 后既有连接的 receiveLoop
    /// 仍继续收包建会话转发。现封顶并在 cancel
    /// 时统一取消，cancelled 后不再处理数据报。
    private var liveConns: [ObjectIdentifier: NWConnection] = [:]
    private var associationCancelled = false
    private static let maxLiveConns = 256
    /// REJECT/block-quic/不支持等即时失败记录
    /// 去重表（flowKey -> 上次记录时刻，lock
    /// 保护）：不建会话的流逐包重试不逐包落盘。
    /// 有界 1024、30 秒窗口，与 TUN UDP 同口径。
    private var immediateRecordFlows: [String: Date] = [:]
    /// 空闲扫描节流时刻（lock 保护）：此前每数据报
    /// 全表扫描+filter 分配，会话多时压在收包路径。
    private var lastSweepAt = Date.distantPast

    init(engine: RuleEngine) { self.engine = engine }

    func start(clientIP: String?) async throws -> UInt16 {
        self.clientIP = clientIP.map(Self.normalizedIP)
        let params = NWParameters.udp
        params.allowLocalEndpointReuse = true
        let listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] conn in
            guard let self else { conn.cancel(); return }
            self.lock.lock()
            let admitted = !self.associationCancelled
                && self.liveConns.count < Self.maxLiveConns
            if admitted {
                self.liveConns[ObjectIdentifier(conn)] = conn
            }
            self.lock.unlock()
            guard admitted else { conn.cancel(); return }
            conn.start(queue: self.queue)
            self.receiveLoop(conn)
        }
        self.listener = listener
        // 等 ready 再读端口（旧实现轮询+Thread.sleep
        // 阻塞调用线程，且 waiting/failed 与未分配
        // 端口无从区分）。
        do {
            try await ListenerReadyGate.startAndWaitReady(
                listener, queue: queue,
                label: "SOCKS5 UDP 中继 ")
        } catch {
            listener.cancel()
            self.listener = nil
            throw error
        }
        guard let port = listener.port?.rawValue, port != 0
        else {
            listener.cancel()
            self.listener = nil
            throw Upstream.UpstreamError.badNode(
                "UDP 中继端口分配失败")
        }
        return port
    }

    func cancel() {
        listener?.cancel(); listener = nil
        lock.lock()
        associationCancelled = true
        let all = Array(sessions.values); sessions.removeAll()
        let conns = Array(liveConns.values)
        liveConns.removeAll()
        lock.unlock()
        conns.forEach { $0.cancel() }
        all.forEach { teardown($0) }
    }

    /// 标记取消并拆除底层连接/任务（幂等，锁外执行拆除）。
    /// 流结束在此统一落盘 explain 记录：有失败
    /// 原因或无响应记失败（原因如实），有响应
    /// 且无失败原因记成功；finish 幂等只记一条。
    private func teardown(_ session: Session) {
        lock.lock()
        if session.cancelled { lock.unlock(); return }
        session.cancelled = true
        let tracker = session.tracker
        let record = tracker.finish(
            failed: session.failureReason != nil
                || tracker.download == 0,
            failureReason: session.failureReason
                ?? (tracker.download == 0
                    ? "UDP 流结束前未收到响应" : nil))
        lock.unlock()
        if let record { TrafficStore.append(record) }
        lock.lock()
        let direct = session.direct; session.direct = nil
        let proxy = session.proxy; session.proxy = nil
        let receiveTask = session.receiveTask
        session.receiveTask = nil
        session.sendTask?.cancel(); session.sendTask = nil
        session.pending.removeAll()
        lock.unlock()
        direct?.cancel()
        proxy?.cancel()
        receiveTask?.cancel()
    }

    /// 从会话表移除（身份校验，防误删同 key 新会话）并拆除。
    private func removeSession(_ session: Session) {
        lock.lock()
        if sessions[session.flowKey] === session {
            sessions.removeValue(forKey: session.flowKey)
        }
        lock.unlock()
        teardown(session)
    }

    private func receiveLoop(_ conn: NWConnection) {
        conn.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.handleDatagram(data, from: conn)
            }
            if error == nil {
                self.receiveLoop(conn)
            } else {
                self.lock.lock()
                self.liveConns.removeValue(
                    forKey: ObjectIdentifier(conn))
                self.lock.unlock()
            }
        }
    }

    private static func normalizedIP(_ ip: String) -> String {
        let lower = ip.lowercased()
        return lower.hasPrefix("::ffff:")
            ? String(lower.dropFirst("::ffff:".count)) : lower
    }

    private static func endpointKey(_ conn: NWConnection) -> String {
        if case .hostPort(let host, let port) = conn.endpoint {
            return "\(normalizedIP("\(host)")):\(port.rawValue)"
        }
        return "\(conn.endpoint)"
    }

    private func handleDatagram(_ data: Data, from conn: NWConnection) {
        lock.lock()
        let cancelled = associationCancelled
        lock.unlock()
        guard !cancelled else { return }
        // 来源校验：只接受关联 TCP 客户端 IP 的数据报，
        // 防局域网第三方借中继端口转发/注入响应。
        if let clientIP {
            guard case .hostPort(let host, _) = conn.endpoint,
                  Self.normalizedIP("\(host)") == clientIP
            else {
                rateLogger.log(
                    category: "socks5-udp-source", level: .warn,
                    orbitCategory: .connection,
                    "SOCKS5 UDP 来源 IP 与关联客户端不一致，丢弃")
                return
            }
        }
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
        let payload = Data(data[(offset + 2)...])
        let header = Data(data[..<(offset + 2)])
        // 会话 key 含客户端端点：多客户端访问同一目标
        // 各自独立会话，响应不串话。
        let flowKey = "\(Self.endpointKey(conn))|\(host)|\(port)"

        sweepIdleSessions(except: flowKey)
        // 已有会话命中直转：首包已定策略，后续包不重新
        // 决策（不消费 load-balance/smart 选择、不拆流）。
        lock.lock()
        if let session = sessions[flowKey], !session.cancelled {
            session.lastActivity = Date()
            lock.unlock()
            send(payload, via: session)
            return
        }
        lock.unlock()

        // PROTOCOL 判定：与 TUN UDP 路径同一分类器，
        // protocolName 传 STUN/QUIC/UDP（不再用
        // SOCKS5-UDP 这种规则写不出的名字）。
        let protocolKind = UDPProtocolClassifier.classify(
            payload, destinationPort: port)
        let flowStartedAt = Date()
        // 精确版决策（仅首包）：DecisionDetail
        // 落盘 explain 三字段，dnsResult 为决策
        // 时缓存摘要，不额外解析 DNS。
        let decision = engine.decisionDetailed(
            host: host, port: port,
            context: RuleMatchContext(
                protocolName: protocolKind.rawValue,
                sourceIP: clientIP)
                .withCurrentNetwork())
        let node = decision.node
        // 即时失败记录（不建会话的流）：去重有界，
        // 三字段齐全、原因如实。
        func recordImmediateFailure(_ reason: String) {
            lock.lock()
            let now = Date()
            let shouldRecord = immediateRecordFlows[flowKey]
                .map { now.timeIntervalSince($0) >= 30 }
                ?? true
            if shouldRecord {
                if immediateRecordFlows.count > 1024 {
                    immediateRecordFlows = immediateRecordFlows
                        .filter {
                            now.timeIntervalSince($0.value) < 30
                        }
                    if immediateRecordFlows.count > 1024 {
                        immediateRecordFlows.removeAll()
                    }
                }
                immediateRecordFlows[flowKey] = now
            }
            lock.unlock()
            guard shouldRecord else { return }
            TrafficStore.append(decision.detail.makeRecord(
                time: flowStartedAt, host: host, port: port,
                policy: node.name,
                outboundKind: node.kind.rawValue,
                upload: Int64(payload.count),
                failed: true, failureReason: reason))
        }
        guard node.kind != .reject else {
            recordImmediateFailure("规则 REJECT 拦截 UDP")
            return
        }
        // block-quic：与 TUN 路径一致，首包 QUIC/443 按
        // 全局/每策略设置阻断（规则已 REJECT 时上方已返回）。
        if protocolKind == .quic, port == 443,
           BlockQUICDecider.shared.shouldBlock(
            host: host, node: node,
            general: engine.profile.general) {
            rateLogger.log(
                category: "block-quic", level: .debug,
                orbitCategory: .rule,
                "SOCKS5 UDP 丢弃 QUIC \(host):443")
            recordImmediateFailure("block-quic 阻断 QUIC/443")
            return
        }
        if node.kind != .direct {
            // connectUDP 本入口仅支持 trojan/vmess/vless/
            // h2-connect；其余类型首包即明确丢弃，不建
            // 会话、不每包重试建连。
            guard [.trojan, .vmess, .vless, .h2Connect]
                .contains(node.kind) else {
                rateLogger.log(
                    category: "socks5-udp-unsupported",
                    level: .warn, orbitCategory: .node,
                    "SOCKS5 UDP 不支持经 \(node.kind.rawValue) "
                    + "节点 \(node.name) 转发，丢弃")
                recordImmediateFailure(
                    "SOCKS5 UDP 不支持经 \(node.kind.rawValue) 节点 \(node.name) 转发")
                return
            }
            do {
                guard try Upstream.udpRelayEnabled(node: node)
                else {
                    rateLogger.log(
                        category: "socks5-udp-relay-off",
                        level: .warn, orbitCategory: .node,
                        "节点 \(node.name) 配置 udp-relay=false，"
                        + "SOCKS5 UDP 丢弃")
                    recordImmediateFailure(
                        "节点 \(node.name) 配置 udp-relay=false，SOCKS5 UDP 丢弃")
                    return
                }
            } catch {
                rateLogger.log(
                    category: "socks5-udp-relay-invalid",
                    level: .warn, orbitCategory: .node,
                    "SOCKS5 UDP 丢弃：\(error)")
                recordImmediateFailure(
                    "SOCKS5 UDP 丢弃：\(error)")
                return
            }
        }

        let tracker = UDPFlowExplainTracker(
            detail: decision.detail, host: host,
            port: port, policy: node.name,
            outboundKind: node.kind.rawValue,
            startedAt: flowStartedAt)
        let session = Session(flowKey: flowKey, header: header,
                              replyTo: conn, tracker: tracker)
        lock.lock()
        // 并发首包竞态：已有会话则复用，不重复建连。
        if let existing = sessions[flowKey],
           !existing.cancelled {
            existing.lastActivity = Date()
            lock.unlock()
            send(payload, via: existing)
            return
        }
        // 满时淘汰最久未活跃会话，而非丢弃新流。
        if sessions.count >= Self.maxSessions,
           let lru = sessions.values.min(by: {
               $0.lastActivity < $1.lastActivity
           }) {
            sessions.removeValue(forKey: lru.flowKey)
            lock.unlock()
            teardown(lru)
            lock.lock()
        }
        sessions[flowKey] = session
        lock.unlock()

        if node.kind == .direct {
            guard let nwPort = NWEndpoint.Port(
                rawValue: UInt16(port)) else {
                lock.lock()
                session.failureReason =
                    "SOCKS5 UDP 目标端口无效：\(port)"
                lock.unlock()
                removeSession(session)
                return
            }
            let direct = NWConnection(
                host: NWEndpoint.Host(host),
                port: nwPort, using: .udp)
            lock.lock()
            if session.cancelled {
                lock.unlock()
                direct.cancel()
                return
            }
            session.direct = direct
            // 建连窗口内排队的后续包一并发出。
            let queued = session.pending
            session.pending.removeAll()
            lock.unlock()
            direct.start(queue: queue)
            receiveDirect(session, conn: direct)
            send(payload, via: session)
            for datagram in queued {
                // 排队时已计数， flush 不重复计上行。
                send(datagram, via: session,
                     countUpload: false)
            }
        } else {
            // 代理会话异步建连；期间后续包排队 pending，
            // 建连成功后按序发出并持续收包，失败移除会话
            // （下一包可重新尝试）。
            lock.lock()
            session.pending.append(payload)
            session.tracker.noteSent(bytes: payload.count)
            lock.unlock()
            Task { [weak self] in
                guard let self else { return }
                do {
                    let proxy = try await Upstream.connectUDP(
                        node: node, targetHost: host,
                        targetPort: port)
                    self.lock.lock()
                    guard !session.cancelled,
                          self.sessions[flowKey] === session
                    else {
                        self.lock.unlock()
                        proxy.cancel()
                        return
                    }
                    session.proxy = proxy
                    session.lastActivity = Date()
                    let queued = session.pending
                    session.pending.removeAll()
                    session.receiveTask = Task { [weak self] in
                        await self?.proxyReceiveLoop(
                            session: session, proxy: proxy)
                    }
                    self.lock.unlock()
                    for datagram in queued {
                        // 入队时已计数，flush 不重复计。
                        self.send(datagram, via: session,
                                  countUpload: false)
                    }
                } catch {
                    self.rateLogger.log(
                        category: "socks5-udp-fail", level: .warn,
                        orbitCategory: .node,
                        "SOCKS5 UDP 经 \(node.name) 失败：\(error)")
                    self.lock.lock()
                    session.failureReason =
                        "SOCKS5 UDP 经 \(node.name) 建连失败：\(error)"
                    self.lock.unlock()
                    self.removeSession(session)
                }
            }
        }
    }

    /// 经会话发送一个数据报；proxy 未就绪时排队（有界）。
    /// countUpload=false 用于排队数据报 flush
    /// （入队时已计数，不重复计）。
    private func send(_ payload: Data, via session: Session,
                      countUpload: Bool = true) {
        lock.lock()
        guard !session.cancelled else { lock.unlock(); return }
        session.lastActivity = Date()
        if countUpload {
            session.tracker.noteSent(bytes: payload.count)
        }
        if let direct = session.direct {
            lock.unlock()
            direct.send(content: payload,
                        completion: .contentProcessed { _ in })
            return
        }
        guard let proxy = session.proxy else {
            if session.pending.count
                < Self.maxPendingDatagrams {
                session.pending.append(payload)
            }
            lock.unlock()
            return
        }
        // 串行化发送任务保序（数据报顺序对 QUIC 等敏感）。
        let previous = session.sendTask
        session.sendTask = Task {
            await previous?.value
            try? await proxy.sendDatagram(payload)
        }
        lock.unlock()
    }

    /// 代理会话持续收包：每个响应封装 SOCKS5 UDP 头回
    /// 客户端；会话结束/失败移除会话表项。
    private func proxyReceiveLoop(
        session: Session,
        proxy: any ProxyUDPSession) async {
        do {
            while let response = try await proxy
                .receiveDatagram() {
                if Task.isCancelled { return }
                lock.lock()
                let cancelled = session.cancelled
                if !cancelled {
                    session.lastActivity = Date()
                    session.tracker.noteReceived(
                        bytes: response.count)
                }
                lock.unlock()
                if cancelled { return }
                var packet = session.header
                packet.append(response)
                session.replyTo.send(
                    content: packet,
                    completion: .contentProcessed { _ in })
            }
        } catch {
            lock.lock()
            if session.failureReason == nil {
                session.failureReason =
                    "SOCKS5 UDP 代理会话结束：\(error)"
            }
            lock.unlock()
        }
        removeSession(session)
    }

    private func receiveDirect(_ session: Session,
                               conn: NWConnection) {
        conn.receiveMessage { [weak self] data, _, _, error in
            guard let self else { return }
            if let data, !data.isEmpty {
                self.lock.lock()
                let cancelled = session.cancelled
                if !cancelled {
                    session.lastActivity = Date()
                    session.tracker.noteReceived(
                        bytes: data.count)
                }
                self.lock.unlock()
                if !cancelled {
                    var packet = session.header
                    packet.append(data)
                    session.replyTo.send(
                        content: packet,
                        completion: .contentProcessed { _ in })
                }
            }
            if error == nil {
                self.receiveDirect(session, conn: conn)
            } else {
                self.lock.lock()
                if session.failureReason == nil {
                    session.failureReason =
                        "SOCKS5 UDP 直连接收失败：\(error!.localizedDescription)"
                }
                self.lock.unlock()
                self.removeSession(session)
            }
        }
    }

    /// 机会式清理空闲会话（5 秒至多扫一遍全表；
    /// 空闲超时 120 秒，节流不影响回收时效量级）。
    private func sweepIdleSessions(except flowKey: String) {
        let now = Date()
        lock.lock()
        guard now.timeIntervalSince(lastSweepAt) >= 5 else {
            lock.unlock()
            return
        }
        lastSweepAt = now
        let deadline = now.addingTimeInterval(
            -Self.idleTimeout)
        let idle = sessions.values.filter {
            $0.flowKey != flowKey
                && $0.lastActivity < deadline
        }
        for session in idle {
            sessions.removeValue(forKey: session.flowKey)
        }
        lock.unlock()
        idle.forEach { teardown($0) }
    }
}
