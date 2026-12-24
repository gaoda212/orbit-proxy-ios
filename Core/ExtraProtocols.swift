import Foundation
import CryptoKit

/// 手册补齐协议（Swift 回退实现）：AnyTLS v2、h2-connect
/// （HTTP/2 CONNECT + CONNECT-UDP）。主实现已迁 Rust
/// （extra.rs，与真实服务端互通验证见
/// docs/interop-testing.md）；Swift 路径仅在未编入 Rust
/// 库或节点带 Swift 独有参数时使用。Naive 的 Swift 旧
/// 实现（HTTP/1.1 CONNECT 裸流）与真实 Naive 服务端
/// 线格式不兼容，已改为明确报错，不冒充。
enum ExtraProtocols {

    // MARK: - AnyTLS v2

    /// AnyTLS：TLS 内先发 sha256(password) + padding0 长度，
    /// 再 cmdSettings(v=2) + cmdSYN + cmdPSH(SOCKS 地址)；
    /// 帧头 cmd(1) streamId(4 BE) length(2 BE)。
    /// reuse=true 时同节点多连接复用一条 TLS 会话多路
    /// 复用（streamId 递增、帧分发、空闲 60s 回收、单
    /// 会话上限 64 流，满则新建会话）；reuse 未写/false
    /// 每连接独立会话，流结束即关会话。
    static func connectAnyTLS(node: ProxyNode, targetHost: String,
                              targetPort: Int,
                              timeout: TimeInterval,
                              initialPayload: Data? = nil)
        async throws -> any ByteStream {
        guard let host = node.host, let port = node.port,
              let password = node.password, !password.isEmpty
        else {
            throw Upstream.UpstreamError.badNode(
                "anytls 节点 \(node.name) 缺少 host/port/password")
        }
        let reuse = node.boolOption("reuse")
        if reuse, let pooled = AnyTLSSessionPool.shared
            .acquire(node: node, password: password) {
            do {
                return try await pooled.openStream(
                    password: password, targetHost: targetHost,
                    targetPort: targetPort, timeout: timeout,
                    initialPayload: initialPayload)
            } catch {
                // 池中会话已死（服务端关/网络断）：摘除后
                // 落到新建会话重试一次，不把死会话错误
                // 直接抛给用户。
                AnyTLSSessionPool.shared.remove(pooled, node: node,
                                                password: password)
                if pooled.isClosed {
                    return try await connectAnyTLSFresh(
                        node: node, host: host, port: port,
                        password: password, targetHost: targetHost,
                        targetPort: targetPort, timeout: timeout,
                        reuse: true,
                        initialPayload: initialPayload)
                }
                throw error
            }
        }
        return try await connectAnyTLSFresh(
            node: node, host: host, port: port,
            password: password, targetHost: targetHost,
            targetPort: targetPort, timeout: timeout, reuse: reuse,
            initialPayload: initialPayload)
    }

    private static func connectAnyTLSFresh(
        node: ProxyNode, host: String, port: Int,
        password: String, targetHost: String, targetPort: Int,
        timeout: TimeInterval, reuse: Bool,
        initialPayload: Data? = nil)
        async throws -> any ByteStream {
        let base = try await Upstream.dial(
            node: node, host: host, port: port, useTLS: true,
            tlsServerName: node.option("sni"),
            skipCertVerify: node.boolOption("skip-cert-verify"),
            tlsALPN: try TLSFingerprint.tcpALPN(node: node),
            timeout: timeout)
        let session = AnyTLSSession(base: base, pooled: reuse)
        if reuse {
            AnyTLSSessionPool.shared.store(
                session, node: node, password: password)
        }
        do {
            return try await session.openStream(
                password: password, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout,
                initialPayload: initialPayload)
        } catch {
            session.close()
            if reuse {
                AnyTLSSessionPool.shared.remove(
                    session, node: node, password: password)
            }
            throw error
        }
    }

    // MARK: - h2-connect

    /// HTTP/2 CONNECT（RFC 8441 扩展 CONNECT 亦支持
    /// CONNECT-UDP 语义的 datagram 封装见 UDP 路径说明）。
    /// ALPN h2；:method CONNECT + :authority 目标。
    static func connectH2(node: ProxyNode, targetHost: String,
                          targetPort: Int,
                          timeout: TimeInterval)
        async throws -> any ByteStream {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode(
                "h2-connect 节点 \(node.name) 缺少 host/port")
        }
        let base = try await Upstream.dial(
            node: node, host: host, port: port, useTLS: true,
            tlsServerName: node.option("sni"),
            skipCertVerify: node.boolOption("skip-cert-verify"),
            tlsALPN: try TLSFingerprint.tcpALPN(
                node: node, required: "h2"), timeout: timeout)
        let stream = H2ConnectStream(base: base)
        do {
            try await Upstream.withHandshakeDeadline(
                timeout, onTimeout: { base.cancel() }) {
                try await stream.open(
                    authority: Self.authority(targetHost, targetPort),
                    username: node.username,
                    password: node.password)
            }
        } catch {
            base.cancel()
            throw error
        }
        return stream
    }

    /// h2-connect 的 UDP：CONNECT-UDP（RFC 9298，扩展
    /// CONNECT :protocol=connect-udp + capsule 协议
    /// RFC 9297 数据报封装，context ID 0）。需节点
    /// udp-relay=true（手册默认 false，上层把关）。
    static func connectH2UDP(node: ProxyNode, targetHost: String,
                             targetPort: Int,
                             timeout: TimeInterval)
        async throws -> any ProxyUDPSession {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode(
                "h2-connect 节点 \(node.name) 缺少 host/port")
        }
        let base = try await Upstream.dial(
            node: node, host: host, port: port, useTLS: true,
            tlsServerName: node.option("sni"),
            skipCertVerify: node.boolOption("skip-cert-verify"),
            tlsALPN: try TLSFingerprint.tcpALPN(
                node: node, required: "h2"), timeout: timeout)
        let session = H2ConnectUDPSession(base: base)
        do {
            try await Upstream.withHandshakeDeadline(
                timeout, onTimeout: { base.cancel() }) {
                try await session.open(
                    authority: Self.authority(host, port),
                    targetHost: targetHost, targetPort: targetPort,
                    username: node.username,
                    password: node.password)
            }
        } catch {
            base.cancel()
            throw error
        }
        return session
    }

    // MARK: - Naive

    /// naive+https：HTTPS CONNECT + NaiveProxy Padding 头
    /// （首请求随机填充长度，服务端据此识别）。naive+quic
    /// 需 HTTP/3 CONNECT，明确报错不静默降级。
    static func connectNaive(node: ProxyNode, targetHost: String,
                             targetPort: Int,
                             timeout: TimeInterval)
        async throws -> any ByteStream {
        // Naive 是 HTTP/2（naive+https）或 HTTP/3
        // （naive+quic）CONNECT + padding 头 + 前 8 次读写
        // PaddedData 填充帧（sing-box naive 入站实测）；
        // Swift 旧实现发 HTTP/1.1 CONNECT 裸流，与真实
        // 服务端不互通。主实现在 Rust extra.rs，此回退
        // 路径明确报错，不静默发错线格式。
        throw Upstream.UpstreamError.badNode(
            "naive 节点 \(node.name) 需 Rust 协议库"
            + "（RUST_PROTOCOLS_ENABLED=1 构建）；Swift 回退"
            + "未实现 Naive 的 HTTP/2/3 CONNECT + padding")
    }

    static func authority(_ host: String, _ port: Int) -> String {
        host.contains(":") && !host.hasPrefix("[")
            ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// SOCKS5 地址编码（ATYP + addr + port BE）。
    static func socksAddress(host: String, port: Int) -> Data {
        var out = Data()
        if let v4 = RuleEngine.ipv4(host) {
            out.append(0x01)
            out.append(contentsOf: [24, 16, 8, 0].map {
                UInt8((v4 >> $0) & 0xFF)
            })
        } else if host.contains(":"),
                  let bytes = IPAddressFormat.bytes(host),
                  bytes.count == 16 {
            out.append(0x04)
            out.append(contentsOf: bytes)
        } else {
            let name = [UInt8](host.utf8.prefix(255))
            out.append(0x03)
            out.append(UInt8(name.count))
            out.append(contentsOf: name)
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xFF))
        return out
    }
}

// MARK: - AnyTLS 会话（多路复用）

/// AnyTLS 会话池：reuse=true 的同节点会话按
/// name|host|port|sni|skip|sha256(password) 索引，
/// 每 key 可多条（单会话 64 流上限满时新建）。
final class AnyTLSSessionPool: @unchecked Sendable {
    static let shared = AnyTLSSessionPool()
    private let lock = NSLock()
    private var sessions: [String: [AnyTLSSession]] = [:]

    static func key(node: ProxyNode, password: String) -> String {
        let digest = SHA256.hash(data: Data(password.utf8))
            .map { String(format: "%02x", $0) }.joined()
        // 池键含全部 TLS 参数，避免复用不同
        // SNI/校验名/指纹/ALPN/pin 的会话。
        return [node.name, node.host ?? "",
                String(node.port ?? 0), node.option("sni") ?? "",
                node.option("server-cert-verify-name") ?? "",
                node.option("client-fingerprint") ?? "",
                node.option("alpn") ?? "",
                node.option("server-cert-fingerprint-sha256") ?? "",
                node.boolOption("skip-cert-verify") ? "1" : "0",
                digest].joined(separator: "|")
    }

    func acquire(node: ProxyNode,
                 password: String) -> AnyTLSSession? {
        lock.lock(); defer { lock.unlock() }
        let key = Self.key(node: node, password: password)
        sessions[key] = (sessions[key] ?? []).filter {
            !$0.isClosed
        }
        return sessions[key]?.first {
            $0.streamCount < AnyTLSSession.maxStreams
        }
    }

    func store(_ session: AnyTLSSession, node: ProxyNode,
               password: String) {
        lock.lock(); defer { lock.unlock() }
        sessions[Self.key(node: node, password: password),
                 default: []].append(session)
    }

    func remove(_ session: AnyTLSSession, node: ProxyNode,
                password: String) {
        lock.lock(); defer { lock.unlock() }
        let key = Self.key(node: node, password: password)
        sessions[key]?.removeAll { $0 === session }
        if sessions[key]?.isEmpty == true {
            sessions.removeValue(forKey: key)
        }
    }
}

/// 一条 AnyTLS TLS 会话：帧读泵按 streamId 分发到各
/// AnyTLSStream；alert/读错误关整会话并唤醒全部流。
final class AnyTLSSession: @unchecked Sendable {
    static let maxStreams = 64
    static let idleTimeout: TimeInterval = 60

    private let base: any ByteStream
    private let reader: StreamReader
    private let pooled: Bool
    private let lock = NSLock()
    private var streams: [UInt32: AnyTLSStream] = [:]
    private var nextStreamID: UInt32 = 1
    private var authenticated = false
    private var closed = false
    private var readerTask: Task<Void, Never>?

    init(base: any ByteStream, pooled: Bool) {
        self.base = base
        self.reader = StreamReader(base)
        self.pooled = pooled
        readerTask = Task { [weak self] in
            await self?.readLoop()
        }
    }

    var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed
    }

    var streamCount: Int {
        lock.lock(); defer { lock.unlock() }
        return streams.count
    }

    static func frame(cmd: UInt8, streamID: UInt32,
                      payload: Data) -> Data {
        var out = Data([cmd])
        out.append(contentsOf: [24, 16, 8, 0].map {
            UInt8((streamID >> $0) & 0xFF)
        })
        out.append(UInt8(payload.count >> 8))
        out.append(UInt8(payload.count & 0xFF))
        out.append(payload)
        return out
    }

    func openStream(password: String, targetHost: String,
                    targetPort: Int,
                    timeout: TimeInterval,
                    initialPayload: Data? = nil) async throws
        -> AnyTLSStream {
        lock.lock()
        if closed {
            lock.unlock()
            throw Upstream.UpstreamError.handshakeFailed(
                "anytls 会话已关闭")
        }
        guard streams.count < Self.maxStreams else {
            lock.unlock()
            throw Upstream.UpstreamError.handshakeFailed(
                "anytls 会话流数达上限 \(Self.maxStreams)")
        }
        let streamID = nextStreamID
        nextStreamID += 1
        let stream = AnyTLSStream(session: self, streamID: streamID)
        streams[streamID] = stream
        let needsAuth = !authenticated
        authenticated = true
        lock.unlock()

        var packet = Data()
        if needsAuth {
            packet.append(Data(SHA256.hash(
                data: Data(password.utf8))))
            packet.append(contentsOf: [0, 0]) // padding0 length
            // 默认 padding scheme 的 MD5（与 Rust extra.rs
            // 一致）；服务端据此决定是否下发新 scheme。
            // Swift 回退不做 scheme 整形、忽略下发更新，
            // 线格式仍合法（padding 为可选整形）。
            let scheme = "stop=8\n0=30-30\n1=100-400\n"
                + "2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n"
                + "3=9-9,500-1000\n4=500-1000\n5=500-1000\n"
                + "6=500-1000\n7=500-1000"
            let md5 = Insecure.MD5.hash(data: Data(scheme.utf8))
                .map { String(format: "%02x", $0) }.joined()
            let settings = Data(
                "v=2\nclient=Orbit\npadding-md5=\(md5)\n".utf8)
            packet.append(Self.frame(cmd: 4, streamID: 0,
                                     payload: settings))
        }
        packet.append(Self.frame(cmd: 1, streamID: streamID,
                                 payload: Data())) // SYN
        packet.append(Self.frame(
            cmd: 2, streamID: streamID,
            payload: ExtraProtocols.socksAddress(
                host: targetHost, port: targetPort)))
        if let initialPayload {
            packet.append(Self.frame(
                cmd: 2, streamID: streamID,
                payload: initialPayload))
        }
        do {
            try await base.send(packet)
            // UoT v2：sing-box 读到 UoT 请求头后才 SYNACK，
            // 带 initialPayload 时不能等 SYNACK（死锁，
            // Rust 路径实测）；打开错误经后续 receive 暴露。
            if initialPayload == nil {
                try await stream.waitOpen(timeout: timeout)
            } else {
                stream.markOpen()
            }
        } catch {
            unregister(streamID: streamID)
            throw error
        }
        return stream
    }

    func sendFrame(cmd: UInt8, streamID: UInt32,
                   payload: Data) async throws {
        if isClosed {
            throw Upstream.UpstreamError.handshakeFailed(
                "anytls 会话已关闭")
        }
        try await base.send(Self.frame(
            cmd: cmd, streamID: streamID, payload: payload))
    }

    func unregister(streamID: UInt32) {
        lock.lock()
        streams.removeValue(forKey: streamID)
        let empty = streams.isEmpty
        lock.unlock()
        if empty {
            if pooled {
                scheduleIdleClose()
            } else {
                close()
            }
        }
    }

    private func scheduleIdleClose() {
        Task { [weak self] in
            try? await Task.sleep(
                nanoseconds: UInt64(Self.idleTimeout * 1e9))
            guard let self, self.streamCount == 0 else { return }
            self.close()
        }
    }

    func close() {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let current = Array(streams.values)
        streams.removeAll()
        lock.unlock()
        for stream in current { stream.finish(error: nil) }
        base.cancel()
    }

    private func failAll(_ error: Error) {
        lock.lock()
        if closed { lock.unlock(); return }
        closed = true
        let current = Array(streams.values)
        streams.removeAll()
        lock.unlock()
        for stream in current { stream.finish(error: error) }
        base.cancel()
    }

    private func readLoop() async {
        do {
            while true {
                let head = [UInt8](try await reader.readExact(7))
                let cmd = head[0]
                let sid = UInt32(head[1]) << 24
                    | UInt32(head[2]) << 16
                    | UInt32(head[3]) << 8 | UInt32(head[4])
                let length = Int(head[5]) << 8 | Int(head[6])
                let payload = length > 0
                    ? try await reader.readExact(length) : Data()
                lock.lock()
                let stream = streams[sid]
                lock.unlock()
                switch cmd {
                case 7: // SYNACK（带 data = 打开失败原因）
                    if payload.isEmpty {
                        stream?.markOpen()
                    } else if let stream {
                        stream.finish(error:
                            Upstream.UpstreamError.handshakeFailed(
                                "anytls 打开流失败："
                                + String(decoding: payload,
                                         as: UTF8.self)))
                        unregister(streamID: sid)
                    }
                case 2: // PSH
                    if let stream {
                        stream.markOpen()
                        if !payload.isEmpty {
                            stream.deliver(payload)
                        }
                    }
                case 3: // FIN
                    if let stream {
                        stream.finish(error: nil)
                        unregister(streamID: sid)
                    }
                case 8: // heartRequest -> heartResponse(9)
                    try? await base.send(Self.frame(
                        cmd: 9, streamID: sid, payload: payload))
                case 5: // alert
                    throw Upstream.UpstreamError.handshakeFailed(
                        "anytls alert："
                        + String(decoding: payload, as: UTF8.self))
                default:
                    continue // waste/settings/padding scheme
                }
            }
        } catch {
            // 主动 close() 取消 base 也会走到这里；
            // failAll 对已关闭会话是 no-op。
            failAll(error)
        }
    }
}

/// AnyTLS 单流句柄（ByteStream）：数据队列 + 打开等待。
final class AnyTLSStream: ByteStream, @unchecked Sendable {
    // 强引用会话（非池化时靠流句柄保活；FIN/cancel/
    // alert 时会话摘除流登记，环随之断开）。
    private let session: AnyTLSSession?
    private let streamID: UInt32
    private let lock = NSLock()
    private var queue: [Data] = []
    private var queuedBytes = 0
    /// 接收队列字节上限（与 RustQUICBridge 同口径）：
    /// 此前无界，本地消费慢于对端发送时会话读泵持续
    /// 入队可撑爆隧道约 50MB；超限断开该流（已排队
    /// 数据仍可排空）而非拖垮整个扩展。
    private static let maxQueuedBytes = 512 * 1024
    private var finished = false
    private var failure: Error?
    private var opened = false
    private var openWaiter: CheckedContinuation<Void, Error>?
    private var receiveWaiter:
        CheckedContinuation<Data?, Error>?

    init(session: AnyTLSSession, streamID: UInt32) {
        self.session = session
        self.streamID = streamID
    }

    func waitOpen(timeout: TimeInterval) async throws {
        // 超时竞速：到期以错误唤醒（流随后被注销）。
        let timer = Task { [weak self] in
            try? await Task.sleep(
                nanoseconds: UInt64(max(0.1, timeout) * 1e9))
            self?.finish(error: Upstream.UpstreamError
                .handshakeFailed("anytls 打开流超时"))
        }
        defer { timer.cancel() }
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if opened {
                lock.unlock()
                cont.resume()
            } else if let failure {
                lock.unlock()
                cont.resume(throwing: failure)
            } else if finished {
                lock.unlock()
                cont.resume(throwing: Upstream.UpstreamError
                    .handshakeFailed(
                        "anytls 服务端关闭流（认证或目标失败）"))
            } else {
                openWaiter = cont
                lock.unlock()
            }
        }
    }

    func markOpen() {
        lock.lock()
        opened = true
        let waiter = openWaiter
        openWaiter = nil
        lock.unlock()
        waiter?.resume()
    }

    func deliver(_ data: Data) {
        lock.lock()
        if finished {
            lock.unlock()
            return
        }
        if let waiter = receiveWaiter {
            receiveWaiter = nil
            lock.unlock()
            waiter.resume(returning: data)
            return
        }
        if queuedBytes + data.count > Self.maxQueuedBytes {
            lock.unlock()
            OrbitLog.warn(.memory,
                "anytls 流接收队列超 \(Self.maxQueuedBytes) 字节，断开该流防扩展内存溢出")
            finish(error: Upstream.UpstreamError
                .handshakeFailed(
                    "anytls 接收缓冲溢出（本地消费过慢），流已断开"))
            return
        }
        queue.append(data)
        queuedBytes += data.count
        lock.unlock()
    }

    func finish(error: Error?) {
        lock.lock()
        if finished { lock.unlock(); return }
        finished = true
        if let error { failure = error }
        let open = openWaiter
        openWaiter = nil
        let receive = receiveWaiter
        receiveWaiter = nil
        let queued = queue
        lock.unlock()
        if let open {
            if let error {
                open.resume(throwing: error)
            } else {
                open.resume(throwing: Upstream.UpstreamError
                    .handshakeFailed(
                        "anytls 服务端关闭流（认证或目标失败）"))
            }
        }
        if let receive {
            if !queued.isEmpty {
                receive.resume(returning: queued[0])
                lock.lock()
                queue = Array(queued.dropFirst())
                queuedBytes = queue.reduce(0) {
                    $0 + $1.count
                }
                lock.unlock()
            } else if let error {
                receive.resume(throwing: error)
            } else {
                receive.resume(returning: nil)
            }
        }
    }

    func send(_ data: Data) async throws {
        guard let session else {
            throw Upstream.UpstreamError.handshakeFailed(
                "anytls 会话已释放")
        }
        var offset = 0
        while offset < data.count {
            let chunk = data[offset..<min(offset + 16384,
                                           data.count)]
            try await session.sendFrame(
                cmd: 2, streamID: streamID, payload: Data(chunk))
            offset += chunk.count
        }
    }

    func receive() async throws -> Data? {
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if !queue.isEmpty {
                let out = queue.removeFirst()
                queuedBytes -= out.count
                lock.unlock()
                cont.resume(returning: out)
            } else if finished {
                let error = failure
                lock.unlock()
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume(returning: nil)
                }
            } else {
                receiveWaiter = cont
                lock.unlock()
            }
        }
    }

    func cancel() {
        finish(error: nil)
        session?.unregister(streamID: streamID)
    }

    func closeWrite() async {
        try? await session?.sendFrame(
            cmd: 3, streamID: streamID, payload: Data())
    }
}

// MARK: - HTTP/2 CONNECT stream

/// 最小 HTTP/2 客户端：client preface + SETTINGS +
/// HEADERS(:method CONNECT) 单流，DATA 帧双向转发，
/// 处理 SETTINGS/PING/WINDOW_UPDATE/GOAWAY/RST_STREAM。
final class H2ConnectStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let reader: StreamReader
    private let streamID: UInt32 = 1
    private var pending = Data()
    private var finished = false
    private var sendWindow = 65535
    private let lock = NSLock()

    init(base: any ByteStream) {
        self.base = base
        self.reader = StreamReader(base)
    }

    private func frame(type: UInt8, flags: UInt8,
                       streamID: UInt32, payload: Data) -> Data {
        var out = Data([
            UInt8(payload.count >> 16), UInt8(payload.count >> 8),
            UInt8(payload.count & 0xFF), type, flags,
        ])
        out.append(contentsOf: [24, 16, 8, 0].map {
            UInt8((streamID >> $0) & 0xFF)
        })
        out.append(payload)
        return out
    }

    func open(authority: String, username: String?,
              password: String?) async throws {
        var packet = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        packet.append(frame(type: 0x04, flags: 0, streamID: 0,
                            payload: Data())) // SETTINGS
        // WINDOW_UPDATE 连接级 +1MB，避免大流量停顿。
        var increment = Data([0, 0x0F, 0x42, 0x40])
        packet.append(frame(type: 0x08, flags: 0, streamID: 0,
                            payload: increment))
        increment = Data([0, 0x0F, 0x42, 0x40])
        packet.append(frame(type: 0x08, flags: 0,
                            streamID: streamID, payload: increment))
        var headers = Data()
        headers.append(0x82) // :method GET 占位，下方 literal 覆盖
        headers = Data()
        headers += Self.literal(nameIndex: 2, value: "CONNECT")
        headers += Self.literal(nameIndex: 1, value: authority)
        if let username {
            let cred = "\(username):\(password ?? "")"
            headers += Self.literal(
                name: "proxy-authorization",
                value: "Basic "
                    + Data(cred.utf8).base64EncodedString())
        }
        packet.append(frame(type: 0x01, flags: 0x04, // END_HEADERS
                            streamID: streamID, payload: headers))
        try await base.send(packet)
        // 等待响应 HEADERS 并校验 :status 200。
        while true {
            let (type, flags, sid, payload) = try await readFrame()
            switch type {
            case 0x04 where flags & 0x01 == 0: // SETTINGS
                try await base.send(frame(
                    type: 0x04, flags: 0x01, streamID: 0,
                    payload: Data()))
            case 0x06 where flags & 0x01 == 0: // PING
                try await base.send(frame(
                    type: 0x06, flags: 0x01, streamID: 0,
                    payload: payload))
            case 0x01 where sid == streamID: // HEADERS
                let status = Self.parseStatus(payload)
                guard status == 200 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "h2-connect 状态 \(status ?? -1)")
                }
                if flags & 0x01 != 0 { finished = true }
                return
            case 0x07: // GOAWAY
                throw Upstream.UpstreamError.handshakeFailed(
                    "h2-connect GOAWAY")
            case 0x03 where sid == streamID: // RST_STREAM
                throw Upstream.UpstreamError.handshakeFailed(
                    "h2-connect RST_STREAM")
            default:
                continue
            }
        }
    }

    private func readFrame() async throws
        -> (type: UInt8, flags: UInt8, streamID: UInt32,
            payload: Data) {
        let head = [UInt8](try await reader.readExact(9))
        let length = Int(head[0]) << 16 | Int(head[1]) << 8
            | Int(head[2])
        let sid = (UInt32(head[5]) << 24 | UInt32(head[6]) << 16
            | UInt32(head[7]) << 8 | UInt32(head[8]))
            & 0x7FFF_FFFF
        var payload = length > 0
            ? try await reader.readExact(length) : Data()
        // DATA/HEADERS padding 处理。
        if (head[3] == 0x00 || head[3] == 0x01), head[4] & 0x08 != 0,
           let padLength = payload.first {
            payload = payload.dropFirst()
                .dropLast(min(Int(padLength), max(0, payload.count - 1)))
        }
        if head[3] == 0x01, head[4] & 0x20 != 0 {
            payload = payload.dropFirst(5) // priority 字段
        }
        return (head[3], head[4], sid, Data(payload))
    }

    func send(_ data: Data) async throws {
        var offset = 0
        // 窗口耗尽时等待 WINDOW_UPDATE（receive 路径
        // 处理时更新），绝不越窗发送：此前 max(1,window)
        // 以 1 字节/10ms 越窗滴漏（流控违规，对端可
        // GOAWAY，且吞吐被钉在 100B/s）。等待退避
        // 5ms→50ms 封顶省电，总等待超 30s 判失败，
        // 避免对端永不补窗时任务悬挂。
        var backoffMs: UInt64 = 5
        var waitedMs: UInt64 = 0
        while offset < data.count {
            lock.lock()
            let window = sendWindow
            lock.unlock()
            // 不以 finished 判发送关闭：那是对端
            // END_STREAM 半关闭，本地仍可继续发送。
            if window <= 0 {
                if waitedMs >= 30_000 {
                    throw Upstream.UpstreamError
                        .handshakeFailed(
                            "h2-connect 等待发送窗口超时")
                }
                try await Task.sleep(
                    nanoseconds: backoffMs * 1_000_000)
                waitedMs += backoffMs
                backoffMs = min(backoffMs * 2, 50)
                continue
            }
            backoffMs = 5
            waitedMs = 0
            let size = min(16384, data.count - offset, window)
            let chunk = Data(data[offset..<(offset + size)])
            try await base.send(frame(
                type: 0x00, flags: 0, streamID: streamID,
                payload: chunk))
            lock.lock(); sendWindow -= size; lock.unlock()
            offset += size
        }
    }

    func receive() async throws -> Data? {
        lock.lock()
        if !pending.isEmpty {
            let out = pending
            pending = Data()
            lock.unlock()
            return out
        }
        if finished { lock.unlock(); return nil }
        lock.unlock()
        while true {
            let (type, flags, sid, payload) = try await readFrame()
            switch type {
            case 0x00 where sid == streamID: // DATA
                if flags & 0x01 != 0 {
                    lock.lock(); finished = true; lock.unlock()
                }
                if payload.isEmpty {
                    if finished { return nil }
                    continue
                }
                return payload
            case 0x01 where sid == streamID: // trailers
                if flags & 0x01 != 0 {
                    lock.lock(); finished = true; lock.unlock()
                    return nil
                }
            case 0x04 where flags & 0x01 == 0:
                try? await base.send(frame(
                    type: 0x04, flags: 0x01, streamID: 0,
                    payload: Data()))
            case 0x06 where flags & 0x01 == 0:
                try? await base.send(frame(
                    type: 0x06, flags: 0x01, streamID: 0,
                    payload: payload))
            case 0x08: // WINDOW_UPDATE
                if payload.count == 4 {
                    let bytes = [UInt8](payload)
                    let increment = Int(bytes[0] & 0x7F) << 24
                        | Int(bytes[1]) << 16 | Int(bytes[2]) << 8
                        | Int(bytes[3])
                    lock.lock()
                    sendWindow += increment
                    lock.unlock()
                }
            case 0x03 where sid == streamID, 0x07:
                lock.lock(); finished = true; lock.unlock()
                return nil
            default:
                continue
            }
        }
    }

    func cancel() { base.cancel() }

    func closeWrite() async {
        try? await base.send(frame(
            type: 0x00, flags: 0x01, streamID: streamID,
            payload: Data()))
    }

    // HPACK literal without indexing 编码 + :status 解析。
    static func literal(nameIndex: Int, value: String) -> Data {
        var out = integer(nameIndex, prefixBits: 4)
        out += string(value)
        return out
    }
    static func literal(name: String, value: String) -> Data {
        var out = Data([0])
        out += string(name)
        out += string(value)
        return out
    }
    private static func string(_ value: String) -> Data {
        let bytes = [UInt8](value.utf8)
        var out = integer(bytes.count, prefixBits: 7)
        out += Data(bytes)
        return out
    }
    private static func integer(_ value: Int,
                                prefixBits: Int) -> Data {
        let mask = (1 << prefixBits) - 1
        if value < mask { return Data([UInt8(value)]) }
        var out = Data([UInt8(mask)])
        var remaining = value - mask
        while remaining >= 128 {
            out.append(UInt8(remaining % 128) + 128)
            remaining /= 128
        }
        out.append(UInt8(remaining))
        return out
    }
    /// 解析响应头块中的 :status（静态表 8-14 与 literal）。
    static func parseStatus(_ block: Data) -> Int? {
        let bytes = [UInt8](block)
        var i = 0
        func readInteger(prefixBits: Int) -> Int? {
            guard i < bytes.count else { return nil }
            let mask = (1 << prefixBits) - 1
            var value = Int(bytes[i]) & mask
            i += 1
            if value < mask { return value }
            var shift = 0
            while i < bytes.count {
                let byte = bytes[i]; i += 1
                value += Int(byte & 0x7F) << shift
                shift += 7
                if byte & 0x80 == 0 { break }
            }
            return value
        }
        func readString() -> String? {
            guard i < bytes.count else { return nil }
            let huffman = bytes[i] & 0x80 != 0
            guard let length = readInteger(prefixBits: 7),
                  i + length <= bytes.count else { return nil }
            let raw = Data(bytes[i..<(i + length)])
            i += length
            if huffman {
                guard let decoded = try? HPACKHuffman.decode(
                    [UInt8](raw)) else { return nil }
                return String(decoding: decoded, as: UTF8.self)
            }
            return String(decoding: raw, as: UTF8.self)
        }
        while i < bytes.count {
            let byte = bytes[i]
            if byte & 0x80 != 0 { // indexed
                guard let index = readInteger(prefixBits: 7)
                else { return nil }
                switch index {
                case 8: return 200
                case 9: return 204
                case 10: return 206
                case 11: return 304
                case 12: return 400
                case 13: return 404
                case 14: return 500
                default: continue
                }
            } else if byte & 0x40 != 0 { // literal incremental
                guard let nameIndex = readInteger(prefixBits: 6)
                else { return nil }
                let name = nameIndex == 0 ? readString() : nil
                guard let value = readString() else { return nil }
                if nameIndex == 8 || name == ":status" {
                    return Int(value)
                }
            } else { // literal without/never indexed
                guard let nameIndex = readInteger(prefixBits: 4)
                else { return nil }
                let name = nameIndex == 0 ? readString() : nil
                guard let value = readString() else { return nil }
                if nameIndex == 8 || name == ":status" {
                    return Int(value)
                }
            }
        }
        return nil
    }
}

// MARK: - CONNECT-UDP 会话（RFC 9298/9297）

/// HTTP/2 CONNECT-UDP：扩展 CONNECT 建立后，UDP 数据报
/// 以 Datagram Capsule（type 0x00 + length + context ID
/// varint 0 + 载荷）装在 DATA 帧里双向传输；capsule 可
/// 跨 DATA 帧拆分/合并，接收侧缓冲解析。未知 capsule
/// 类型/非 0 context 按 length 跳过。
final class H2ConnectUDPSession: ProxyUDPSession, @unchecked Sendable {
    private let base: any ByteStream
    private let reader: StreamReader
    private let streamID: UInt32 = 1
    private let lock = NSLock()
    private var capsuleBuffer = Data()
    private var queue: [Data] = []
    private var queuedBytes = 0
    /// 待收数据报队列字节上限：此前无界（capsule
    /// 缓冲有 1MiB 上限但解析后的队列没有），消费
    /// 慢时读泵持续入队撑内存。超限丢最旧数据报
    /// （UDP 语义本就允许丢包，保最新）。
    private static let maxQueuedBytes = 1024 * 1024
    private var finished = false
    private var failure: Error?
    private var waiter: CheckedContinuation<Data?, Error>?
    private var sendWindow = 65535
    private var readerTask: Task<Void, Never>?

    init(base: any ByteStream) {
        self.base = base
        self.reader = StreamReader(base)
    }

    // MARK: capsule / varint 编解码（可测纯函数）

    static func encodeVarint(_ value: UInt64) -> Data {
        if value < 64 {
            return Data([UInt8(value)])
        } else if value < 16384 {
            let v = UInt16(value) | 0x4000
            return Data([UInt8(v >> 8), UInt8(v & 0xFF)])
        } else if value < 1_073_741_824 {
            let v = UInt32(value) | 0x8000_0000
            return Data([24, 16, 8, 0].map {
                UInt8((v >> $0) & 0xFF)
            })
        } else {
            let v = value | 0xC000_0000_0000_0000
            return Data([56, 48, 40, 32, 24, 16, 8, 0].map {
                UInt8((v >> $0) & 0xFF)
            })
        }
    }

    /// 解码 varint；数据不足返回 nil（等下一块）。
    static func decodeVarint(_ bytes: [UInt8], at offset: Int)
        -> (value: UInt64, length: Int)? {
        guard offset < bytes.count else { return nil }
        let length = 1 << (bytes[offset] >> 6)
        guard offset + length <= bytes.count else { return nil }
        var value = UInt64(bytes[offset] & 0x3F)
        for i in 1..<length {
            value = (value << 8) | UInt64(bytes[offset + i])
        }
        return (value, length)
    }

    static func encodeDatagramCapsule(_ payload: Data) -> Data {
        var body = encodeVarint(0) // context ID 0
        body.append(payload)
        var out = encodeVarint(0) // capsule type DATAGRAM
        out.append(encodeVarint(UInt64(body.count)))
        out.append(body)
        return out
    }

    /// 从缓冲解析全部完整 capsule，返回 (context 0 数据报
    /// 列表, 剩余未完整字节)。
    static func parseCapsules(_ buffer: Data)
        -> (datagrams: [Data], rest: Data) {
        let bytes = [UInt8](buffer)
        var offset = 0
        var datagrams: [Data] = []
        while let type = decodeVarint(bytes, at: offset),
              let length = decodeVarint(
                bytes, at: offset + type.length) {
            let headerLength = type.length + length.length
            let total = headerLength + Int(length.value)
            guard offset + total <= bytes.count else { break }
            let bodyStart = offset + headerLength
            let bodyEnd = offset + total
            if type.value == 0,
               let context = decodeVarint(bytes, at: bodyStart),
               bodyStart + context.length <= bodyEnd,
               context.value == 0 {
                datagrams.append(Data(
                    bytes[(bodyStart + context.length)..<bodyEnd]))
            }
            offset += total
        }
        return (datagrams, Data(bytes[offset...]))
    }

    static func connectUDPPath(targetHost: String,
                               targetPort: Int) -> String {
        let host = targetHost
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        let encoded = host.addingPercentEncoding(
            withAllowedCharacters: .alphanumerics
                .union(CharacterSet(charactersIn: "-._~")))
            ?? host
        return "/.well-known/masque/udp/\(encoded)/\(targetPort)/"
    }

    // MARK: 打开与收发

    private func frame(type: UInt8, flags: UInt8,
                       streamID: UInt32, payload: Data) -> Data {
        var out = Data([
            UInt8(payload.count >> 16), UInt8(payload.count >> 8),
            UInt8(payload.count & 0xFF), type, flags,
        ])
        out.append(contentsOf: [24, 16, 8, 0].map {
            UInt8((streamID >> $0) & 0xFF)
        })
        out.append(payload)
        return out
    }

    func open(authority: String, targetHost: String,
              targetPort: Int, username: String?,
              password: String?) async throws {
        var packet = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        // SETTINGS_ENABLE_CONNECT_PROTOCOL(0x08)=1 宣告
        // 本端接受扩展 CONNECT。
        packet.append(frame(
            type: 0x04, flags: 0, streamID: 0,
            payload: Data([0, 0x08, 0, 0, 0, 1])))
        let increment = Data([0, 0x0F, 0x42, 0x40])
        packet.append(frame(type: 0x08, flags: 0, streamID: 0,
                            payload: increment))
        packet.append(frame(type: 0x08, flags: 0,
                            streamID: streamID, payload: increment))
        var headers = Data()
        headers += H2ConnectStream.literal(
            nameIndex: 2, value: "CONNECT")
        headers += H2ConnectStream.literal(
            name: ":protocol", value: "connect-udp")
        headers += H2ConnectStream.literal(
            nameIndex: 6, value: "https") // :scheme
        headers += H2ConnectStream.literal(
            nameIndex: 1, value: authority) // :authority
        headers += H2ConnectStream.literal(
            nameIndex: 4,
            value: Self.connectUDPPath(targetHost: targetHost,
                                       targetPort: targetPort))
        headers += H2ConnectStream.literal(
            name: "capsule-protocol", value: "?1")
        if let username {
            let cred = "\(username):\(password ?? "")"
            headers += H2ConnectStream.literal(
                name: "proxy-authorization",
                value: "Basic "
                    + Data(cred.utf8).base64EncodedString())
        }
        packet.append(frame(type: 0x01, flags: 0x04,
                            streamID: streamID, payload: headers))
        try await base.send(packet)
        // 等响应头（期间处理 SETTINGS/PING），2xx 后起读泵。
        while true {
            let (type, flags, sid, payload) = try await readFrame()
            switch type {
            case 0x04 where flags & 0x01 == 0:
                try await base.send(frame(
                    type: 0x04, flags: 0x01, streamID: 0,
                    payload: Data()))
            case 0x06 where flags & 0x01 == 0:
                try await base.send(frame(
                    type: 0x06, flags: 0x01, streamID: 0,
                    payload: payload))
            case 0x01 where sid == streamID:
                let status = H2ConnectStream.parseStatus(payload)
                guard let status, (200...299).contains(status)
                else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "h2 CONNECT-UDP 状态 \(status ?? -1)"
                        + "（服务端可能未启用扩展 CONNECT）")
                }
                if flags & 0x01 != 0 {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "h2 CONNECT-UDP 响应即结束流")
                }
                readerTask = Task { [weak self] in
                    await self?.readLoop()
                }
                return
            case 0x07:
                throw Upstream.UpstreamError.handshakeFailed(
                    "h2 CONNECT-UDP GOAWAY")
            case 0x03 where sid == streamID:
                throw Upstream.UpstreamError.handshakeFailed(
                    "h2 CONNECT-UDP RST_STREAM")
            default:
                continue
            }
        }
    }

    private func readFrame() async throws
        -> (type: UInt8, flags: UInt8, streamID: UInt32,
            payload: Data) {
        let head = [UInt8](try await reader.readExact(9))
        let length = Int(head[0]) << 16 | Int(head[1]) << 8
            | Int(head[2])
        guard length <= 1_048_576 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "h2 帧过大 \(length)")
        }
        let sid = (UInt32(head[5]) << 24 | UInt32(head[6]) << 16
            | UInt32(head[7]) << 8 | UInt32(head[8]))
            & 0x7FFF_FFFF
        var payload = length > 0
            ? try await reader.readExact(length) : Data()
        if (head[3] == 0x00 || head[3] == 0x01),
           head[4] & 0x08 != 0, let padLength = payload.first {
            payload = payload.dropFirst()
                .dropLast(min(Int(padLength),
                              max(0, payload.count - 1)))
        }
        if head[3] == 0x01, head[4] & 0x20 != 0 {
            payload = payload.dropFirst(5)
        }
        return (head[3], head[4], sid, Data(payload))
    }

    private func readLoop() async {
        do {
            while true {
                let (type, flags, sid, payload) =
                    try await readFrame()
                switch type {
                case 0x00 where sid == streamID: // DATA
                    // 补回接收窗口（连接+流），长会话不枯竭。
                    if !payload.isEmpty {
                        let increment = Data([
                            UInt8(payload.count >> 24),
                            UInt8(payload.count >> 16),
                            UInt8(payload.count >> 8),
                            UInt8(payload.count & 0xFF)])
                        try? await base.send(frame(
                            type: 0x08, flags: 0, streamID: 0,
                            payload: increment))
                        try? await base.send(frame(
                            type: 0x08, flags: 0,
                            streamID: streamID, payload: increment))
                    }
                    lock.lock()
                    capsuleBuffer.append(payload)
                    let parsed = Self.parseCapsules(capsuleBuffer)
                    capsuleBuffer = parsed.rest
                    if capsuleBuffer.count > 1_048_576 {
                        lock.unlock()
                        throw Upstream.UpstreamError
                            .handshakeFailed(
                                "CONNECT-UDP capsule 缓冲溢出")
                    }
                    queue.append(contentsOf: parsed.datagrams)
                    queuedBytes += parsed.datagrams
                        .reduce(0) { $0 + $1.count }
                    while queuedBytes > Self.maxQueuedBytes,
                          queue.count > 1 {
                        queuedBytes -= queue.removeFirst().count
                    }
                    let pending = waiter
                    waiter = nil
                    let first = queue.isEmpty
                        ? nil : queue.removeFirst()
                    if let first {
                        queuedBytes -= first.count
                    }
                    lock.unlock()
                    if let pending, let first {
                        pending.resume(returning: first)
                    } else if let pending {
                        lock.lock(); waiter = pending; lock.unlock()
                    }
                    if flags & 0x01 != 0 {
                        finish(error: nil)
                        return
                    }
                case 0x01 where sid == streamID:
                    if flags & 0x01 != 0 {
                        finish(error: nil)
                        return
                    }
                case 0x04 where flags & 0x01 == 0:
                    try? await base.send(frame(
                        type: 0x04, flags: 0x01, streamID: 0,
                        payload: Data()))
                case 0x06 where flags & 0x01 == 0:
                    try? await base.send(frame(
                        type: 0x06, flags: 0x01, streamID: 0,
                        payload: payload))
                case 0x08:
                    if payload.count == 4 {
                        let bytes = [UInt8](payload)
                        let increment = Int(bytes[0] & 0x7F) << 24
                            | Int(bytes[1]) << 16
                            | Int(bytes[2]) << 8 | Int(bytes[3])
                        lock.lock()
                        sendWindow += increment
                        lock.unlock()
                    }
                case 0x03 where sid == streamID, 0x07:
                    finish(error: nil)
                    return
                default:
                    continue
                }
            }
        } catch {
            finish(error: error)
        }
    }

    private func finish(error: Error?) {
        lock.lock()
        if finished { lock.unlock(); return }
        finished = true
        if let error { failure = error }
        let pending = waiter
        waiter = nil
        let first = queue.isEmpty ? nil : queue.removeFirst()
        if let first { queuedBytes -= first.count }
        lock.unlock()
        if let pending {
            if let first {
                pending.resume(returning: first)
            } else if let error {
                pending.resume(throwing: error)
            } else {
                pending.resume(returning: nil)
            }
        }
    }

    func sendDatagram(_ payload: Data) async throws {
        let capsule = Self.encodeDatagramCapsule(payload)
        var offset = 0
        // 窗口耗尽等待退避同 H2ConnectStream.send：
        // 不越窗滴漏（此前 1 字节/10ms），5ms→50ms
        // 退避、总等待超 30s 判失败。
        var backoffMs: UInt64 = 5
        var waitedMs: UInt64 = 0
        while offset < capsule.count {
            lock.lock()
            let window = sendWindow
            let closed = finished
            lock.unlock()
            if closed {
                throw Upstream.UpstreamError.handshakeFailed(
                    "CONNECT-UDP 会话已关闭")
            }
            if window <= 0 {
                if waitedMs >= 30_000 {
                    throw Upstream.UpstreamError
                        .handshakeFailed(
                            "CONNECT-UDP 等待发送窗口超时")
                }
                try await Task.sleep(
                    nanoseconds: backoffMs * 1_000_000)
                waitedMs += backoffMs
                backoffMs = min(backoffMs * 2, 50)
                continue
            }
            backoffMs = 5
            waitedMs = 0
            let size = min(16384, capsule.count - offset,
                           window)
            try await base.send(frame(
                type: 0x00, flags: 0, streamID: streamID,
                payload: Data(capsule[offset..<(offset + size)])))
            lock.lock(); sendWindow -= size; lock.unlock()
            offset += size
        }
    }

    func receiveDatagram() async throws -> Data? {
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if !queue.isEmpty {
                let out = queue.removeFirst()
                queuedBytes -= out.count
                lock.unlock()
                cont.resume(returning: out)
            } else if finished {
                let error = failure
                lock.unlock()
                if let error {
                    cont.resume(throwing: error)
                } else {
                    cont.resume(returning: nil)
                }
            } else {
                waiter = cont
                lock.unlock()
            }
        }
    }

    func cancel() {
        finish(error: nil)
        base.cancel()
    }
}
