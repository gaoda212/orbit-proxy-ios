import Foundation

// MARK: - Rust QUIC/Vision FFI 桥接实现（仅 RUST_PROTOCOLS_ENABLED）
//
// 符号声明与 rust/ffi/include/orbit_rust.h 对应，以
// @_silgen_name 直接声明（与 Tun2SocksBridge 同模式，不依赖
// bridging header）。事件回调在 Rust runtime 线程触发：只拷贝
// 数据并投递到会话状态，绝不重入 FFI。

#if RUST_PROTOCOLS_ENABLED

struct ScBuffer {
    var ptr: UnsafeMutablePointer<UInt8>?
    var len: Int
    var cap: Int
}

@_silgen_name("sc_proto_create")
private func sc_proto_create(
    _ ctx: UnsafeMutableRawPointer?,
    _ onEvent: @convention(c) (UnsafeMutableRawPointer?, UInt64, Int32,
                                UnsafePointer<UInt8>?, Int) -> Void
) -> UnsafeMutableRawPointer?

@_silgen_name("sc_proto_connect_tcp")
private func sc_proto_connect_tcp(
    _ handle: UnsafeMutableRawPointer?, _ connID: UInt64,
    _ cfgJSON: UnsafePointer<CChar>, _ targetHost: UnsafePointer<CChar>,
    _ targetPort: UInt16) -> Int32

@_silgen_name("sc_proto_probe_handshake")
private func sc_proto_probe_handshake(
    _ handle: UnsafeMutableRawPointer?, _ connID: UInt64,
    _ cfgJSON: UnsafePointer<CChar>) -> Int32

@_silgen_name("sc_proto_open_udp")
private func sc_proto_open_udp(
    _ handle: UnsafeMutableRawPointer?, _ connID: UInt64,
    _ cfgJSON: UnsafePointer<CChar>, _ targetHost: UnsafePointer<CChar>,
    _ targetPort: UInt16) -> Int32

@_silgen_name("sc_proto_send")
private func sc_proto_send(
    _ handle: UnsafeMutableRawPointer?, _ connID: UInt64,
    _ data: UnsafePointer<UInt8>?, _ len: Int) -> Int32

@_silgen_name("sc_proto_send_udp")
private func sc_proto_send_udp(
    _ handle: UnsafeMutableRawPointer?, _ connID: UInt64,
    _ data: UnsafePointer<UInt8>?, _ len: Int) -> Int32

@_silgen_name("sc_proto_close_write")
private func sc_proto_close_write(
    _ handle: UnsafeMutableRawPointer?, _ connID: UInt64)

@_silgen_name("sc_proto_cancel")
private func sc_proto_cancel(
    _ handle: UnsafeMutableRawPointer?, _ connID: UInt64)

@_silgen_name("sc_proto_last_error")
private func sc_proto_last_error() -> UnsafePointer<CChar>?

@_silgen_name("sc_buffer_free")
private func sc_buffer_free(_ buf: ScBuffer)

@_silgen_name("sc_vision_create")
private func sc_vision_create(
    _ uuid: UnsafePointer<UInt8>) -> UnsafeMutableRawPointer?

@_silgen_name("sc_vision_destroy")
private func sc_vision_destroy(_ handle: UnsafeMutableRawPointer?)

@_silgen_name("sc_vision_encode")
private func sc_vision_encode(
    _ handle: UnsafeMutableRawPointer?, _ data: UnsafePointer<UInt8>?,
    _ len: Int) -> ScBuffer

@_silgen_name("sc_vision_finish")
private func sc_vision_finish(
    _ handle: UnsafeMutableRawPointer?) -> ScBuffer

@_silgen_name("sc_vision_decode")
private func sc_vision_decode(
    _ handle: UnsafeMutableRawPointer?, _ data: UnsafePointer<UInt8>?,
    _ len: Int, _ ok: UnsafeMutablePointer<Int32>) -> ScBuffer

private func rustLastError() -> String {
    guard let ptr = sc_proto_last_error() else { return "未知 Rust 错误" }
    return String(cString: ptr)
}

private func dataFromBuffer(_ buf: ScBuffer) -> Data {
    defer { sc_buffer_free(buf) }
    guard let ptr = buf.ptr, buf.len > 0 else { return Data() }
    return Data(bytes: ptr, count: buf.len)
}

// MARK: - Manager（单例，持有 Rust Manager 与会话表）

final class RustQUICManager: @unchecked Sendable {
    static let shared = RustQUICManager()

    private var handle: UnsafeMutableRawPointer?
    private let lock = NSLock()
    private var nextID: UInt64 = 1
    private var tcpSessions: [UInt64: RustTCPStream] = [:]
    private var udpSessions: [UInt64: RustUDPSessionState] = [:]

    private init() {
        let ctx = Unmanaged.passUnretained(self).toOpaque()
        handle = sc_proto_create(ctx) { ctx, connID, eventType, data, len in
            guard let ctx else { return }
            let manager = Unmanaged<RustQUICManager>
                .fromOpaque(ctx).takeUnretainedValue()
            let payload: Data
            if let data, len > 0 {
                payload = Data(bytes: data, count: len)
            } else {
                payload = Data()
            }
            manager.handleEvent(connID: connID, type: eventType,
                                payload: payload)
        }
        if handle == nil {
            OrbitLog.error(.node,
                "Rust 协议 Manager 创建失败：\(rustLastError())")
        }
    }

    private func allocateID() -> UInt64 {
        lock.lock(); defer { lock.unlock() }
        let id = nextID
        nextID += 1
        return id
    }

    private func handleEvent(connID: UInt64, type: Int32, payload: Data) {
        lock.lock()
        let tcp = tcpSessions[connID]
        let udp = udpSessions[connID]
        lock.unlock()
        // 事件类型与 Rust ffi.rs 常量一致。
        switch type {
        case 1: // Connected
            tcp?.markConnected()
            udp?.markConnected()
        case 2: // Data
            tcp?.deliver(payload)
        case 3: // UdpData
            udp?.deliver(payload)
        case 4: // Closed
            tcp?.markClosed()
            removeTCP(connID)
        case 5: // Error
            let message = String(decoding: payload, as: UTF8.self)
            if connID == 0 {
                // 引擎级事件（如 listen-port 绑定失败）：
                // 无对应会话，记日志不静默。
                OrbitLog.error(.node, message)
                return
            }
            tcp?.markError(message)
            udp?.markError(message)
            removeTCP(connID)
            removeUDP(connID)
        case 6: // Writable
            tcp?.markWritable()
        case 7: // Inbound（accept-incoming 入站）
            handleInbound(connID: connID, payload: payload)
        case 8: // Notice（引擎状态 JSON，conn_id=0）
            SharedConfig.handleTailscaleNotice(payload)
        default:
            break
        }
    }

    // internal：RustTCPStream.cancel() 也要移除，否则字典
    // 永久持有已取消的流（每连接泄漏一份，隧道长驻无界增长）。
    func removeTCP(_ connID: UInt64) {
        lock.lock(); tcpSessions.removeValue(forKey: connID); lock.unlock()
    }

    private func removeUDP(_ connID: UInt64) {
        lock.lock(); udpSessions.removeValue(forKey: connID); lock.unlock()
    }

    /// accept-incoming 入站：登记流后交 Tunnel 注册的
    /// 规则处理器决策建连，双向中继；无处理器（隧道
    /// 未运行）直接取消，不直连绕过规则。
    private func handleInbound(connID: UInt64, payload: Data) {
        guard let handle else { return }
        let text = String(decoding: payload, as: UTF8.self)
        let host: String
        let port: Int
        if text.hasPrefix("["),
           let close = text.firstIndex(of: "]"),
           text.index(after: close) < text.endIndex {
            host = String(text[text.index(after: text.startIndex)..<close])
            let rest = text[text.index(close, offsetBy: 2)...]
            guard let parsed = Int(rest) else { return }
            port = parsed
        } else if let colon = text.lastIndex(of: ":"),
                  let parsed = Int(text[text.index(after: colon)...]) {
            host = String(text[..<colon])
            port = parsed
        } else {
            OrbitLog.error(.node, "入站事件目的解析失败：\(text)")
            sc_proto_cancel(handle, connID)
            return
        }
        let stream = RustTCPStream(manager: self, handle: handle,
                                   connID: connID)
        stream.markConnected()
        lock.lock(); tcpSessions[connID] = stream; lock.unlock()
        guard let handler = Upstream.currentInboundRuleHandler() else {
            OrbitLog.error(.node,
                "accept-incoming 入站 \(host):\(port) 无规则处理器（隧道未运行），已关闭")
            stream.cancel()
            return
        }
        Task {
            do {
                let upstream = try await handler(host, port)
                await Self.relayInbound(stream, upstream)
            } catch {
                OrbitLog.error(.node,
                    "accept-incoming 入站 \(host):\(port) 规则处理失败：\(error)")
                stream.cancel()
            }
        }
    }

    private static func relayInbound(_ inbound: RustTCPStream,
                                     _ upstream: any ByteStream) async {
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                while let data = try? await inbound.receive() {
                    do { try await upstream.send(data) }
                    catch { break }
                }
                await upstream.closeWrite()
            }
            group.addTask {
                while let data = try? await upstream.receive() {
                    do { try await inbound.send(data) }
                    catch { break }
                }
                await inbound.closeWrite()
            }
        }
        inbound.cancel()
        upstream.cancel()
    }

    /// WireGuard 握手探活延迟（毫秒）。
    func probeHandshake(configJSON: String,
                        timeout: TimeInterval) async throws -> Int {
        guard let handle else {
            throw Upstream.UpstreamError.connectFailed(
                "Rust 协议 Manager 不可用：\(rustLastError())")
        }
        let connID = allocateID()
        let stream = RustTCPStream(manager: self, handle: handle,
                                   connID: connID)
        lock.lock(); tcpSessions[connID] = stream; lock.unlock()
        let start = Date()
        let result = configJSON.withCString { cfg in
            sc_proto_probe_handshake(handle, connID, cfg)
        }
        guard result == 0 else {
            removeTCP(connID)
            throw Upstream.UpstreamError.badNode(rustLastError())
        }
        do {
            try await stream.waitConnected(timeout: timeout)
        } catch {
            sc_proto_cancel(handle, connID)
            removeTCP(connID)
            throw error
        }
        let elapsed = Int(Date().timeIntervalSince(start) * 1000)
        sc_proto_cancel(handle, connID)
        removeTCP(connID)
        return max(elapsed, 1)
    }

    func connectTCP(configJSON: String, targetHost: String,
                    targetPort: Int,
                    timeout: TimeInterval) async throws -> any ByteStream {
        guard let handle else {
            throw Upstream.UpstreamError.connectFailed(
                "Rust 协议 Manager 不可用：\(rustLastError())")
        }
        let connID = allocateID()
        let stream = RustTCPStream(manager: self, handle: handle,
                                   connID: connID)
        lock.lock(); tcpSessions[connID] = stream; lock.unlock()
        let result = configJSON.withCString { cfg in
            targetHost.withCString { host in
                sc_proto_connect_tcp(handle, connID, cfg, host,
                                     UInt16(targetPort))
            }
        }
        guard result == 0 else {
            removeTCP(connID)
            throw Upstream.UpstreamError.badNode(rustLastError())
        }
        do {
            try await stream.waitConnected(timeout: timeout)
        } catch {
            sc_proto_cancel(handle, connID)
            removeTCP(connID)
            throw error
        }
        return stream
    }

    func openUDP(configJSON: String, targetHost: String, targetPort: Int,
                 onPayload: @escaping (Data) -> Void,
                 onFailure: @escaping (String) -> Void) -> RustUDPSession {
        let connID = allocateID()
        let state = RustUDPSessionState(onPayload: onPayload,
                                        onFailure: onFailure)
        lock.lock(); udpSessions[connID] = state; lock.unlock()
        guard let handle else {
            onFailure("Rust 协议 Manager 不可用")
            return RustUDPSession(send: { _ in }, cancel: {})
        }
        let result = configJSON.withCString { cfg in
            targetHost.withCString { host in
                sc_proto_open_udp(handle, connID, cfg, host,
                                  UInt16(targetPort))
            }
        }
        if result != 0 {
            removeUDP(connID)
            onFailure(rustLastError())
        }
        return RustUDPSession(
            send: { [weak self, weak state] payload in
                guard let self, let state else { return }
                state.enqueue(payload) { data in
                    let dataCount = data.count
                    _ = data.withUnsafeBytes { raw in
                        sc_proto_send_udp(
                            handle, connID,
                            raw.baseAddress?.assumingMemoryBound(
                                to: UInt8.self),
                            dataCount)
                    }
                }
            },
            cancel: { [weak self] in
                sc_proto_cancel(handle, connID)
                self?.removeUDP(connID)
            })
    }
}

// MARK: - TCP 字节流

final class RustTCPStream: ByteStream, @unchecked Sendable {
    private weak var manager: RustQUICManager?
    private let handle: UnsafeMutableRawPointer?
    private let connID: UInt64
    private let sendMutex = AsyncMutex()
    private let lock = NSLock()
    private var connectWaiter: ((Result<Void, Error>) -> Void)?
    private var connectResult: Result<Void, Error>?
    private var receiveQueue: [Data] = []
    private var receiveHead = 0
    private var receiveBytes = 0
    /// 接收队列字节上限：Rust 侧持续投递 Data 事件，Swift
    /// 消费者（本地客户端慢）跟不上时旧实现无界堆积，守
    /// Tunnel 约 50MB 须封顶；超限断开该连接并如实报错，
    /// 好过扩展被系统因内存杀掉连带全部连接。
    private static let maxReceiveBytes = 512 * 1024
    private var receiveWaiter: CheckedContinuation<Data?, Error>?
    private var writableWaiter: CheckedContinuation<Void, Never>?
    private var closed = false
    private var failure: String?

    init(manager: RustQUICManager, handle: UnsafeMutableRawPointer?,
         connID: UInt64) {
        self.manager = manager
        self.handle = handle
        self.connID = connID
    }

    func waitConnected(timeout: TimeInterval) async throws {
        // 不用 task group 竞速：CheckedContinuation 不随任务取消
        // 恢复，超时后任务组会等连接任务自然结束而挂死。
        // 改为 OnceContinuation + 定时器先到先得。
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let once = OnceContinuation(cont)
            lock.lock()
            if let result = connectResult {
                lock.unlock()
                switch result {
                case .success:
                    once.resume(returning: ())
                case .failure(let error):
                    once.resume(throwing: error)
                }
                return
            }
            connectWaiter = { result in
                switch result {
                case .success:
                    once.resume(returning: ())
                case .failure(let error):
                    once.resume(throwing: error)
                }
            }
            lock.unlock()
            DispatchQueue.global(qos: .utility).asyncAfter(
                deadline: .now() + timeout) { [weak self] in
                guard let self else { return }
                self.lock.lock()
                let pending = self.connectResult == nil
                if pending { self.connectWaiter = nil }
                self.lock.unlock()
                if pending {
                    once.resume(throwing:
                        Upstream.UpstreamError.connectFailed(
                            "QUIC 连接超时（\(Int(timeout))s）"))
                }
            }
        }
    }

    func markConnected() {
        lock.lock()
        connectResult = .success(())
        let waiter = connectWaiter
        connectWaiter = nil
        lock.unlock()
        waiter?(.success(()))
    }

    func markError(_ message: String) {
        lock.lock()
        if connectResult == nil {
            connectResult = .failure(
                Upstream.UpstreamError.connectFailed(message))
        }
        failure = message
        closed = true
        let connectWaiter = self.connectWaiter
        self.connectWaiter = nil
        let receiveWaiter = self.receiveWaiter
        self.receiveWaiter = nil
        let writableWaiter = self.writableWaiter
        self.writableWaiter = nil
        lock.unlock()
        connectWaiter?(.failure(
            Upstream.UpstreamError.connectFailed(message)))
        receiveWaiter?.resume(
            throwing: Upstream.UpstreamError.handshakeFailed(message))
        writableWaiter?.resume()
    }

    func deliver(_ data: Data) {
        lock.lock()
        if closed || failure != nil {
            lock.unlock()
            return
        }
        if let waiter = receiveWaiter {
            receiveWaiter = nil
            lock.unlock()
            waiter.resume(returning: data)
            return
        }
        if receiveBytes + data.count > Self.maxReceiveBytes {
            lock.unlock()
            OrbitLog.warn(.memory,
                "Rust 协议流接收队列超 \(Self.maxReceiveBytes) 字节，断开该连接防扩展内存溢出")
            sc_proto_cancel(handle, connID)
            manager?.removeTCP(connID)
            markError("接收缓冲溢出（本地消费过慢），连接已断开")
            return
        }
        receiveQueue.append(data)
        receiveBytes += data.count
        lock.unlock()
    }

    func markClosed() {
        lock.lock()
        closed = true
        let waiter = receiveWaiter
        receiveWaiter = nil
        let writableWaiter = self.writableWaiter
        self.writableWaiter = nil
        lock.unlock()
        waiter?.resume(returning: nil)
        writableWaiter?.resume()
    }

    func markWritable() {
        lock.lock()
        let waiter = writableWaiter
        writableWaiter = nil
        lock.unlock()
        waiter?.resume()
    }

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        try await sendMutex.withLock { [self] in
            while true {
                lock.lock()
                let failure = self.failure
                let closed = self.closed
                lock.unlock()
                if let failure {
                    throw Upstream.UpstreamError.handshakeFailed(failure)
                }
                if closed {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "QUIC 流已关闭")
                }
                let dataCount = data.count
                let result = data.withUnsafeBytes { raw in
                    sc_proto_send(
                        handle, connID,
                        raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        dataCount)
                }
                switch result {
                case 0:
                    return
                case -2:
                    // 背压：等 Writable 事件。
                    await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
                        lock.lock()
                        writableWaiter = cont
                        lock.unlock()
                    }
                default:
                    throw Upstream.UpstreamError.handshakeFailed(
                        rustLastError())
                }
            }
        }
    }

    /// receive 合并交付上限（与 TunConnection 同口径）：
    /// Rust 侧按 QUIC/TLS 记录粒度投递小块，队列里
    /// 已积压多块时合并为一次交付，Relay 泵与下游
    /// send（tun2socks queue 跳转 + FFI）次数随之
    /// 减少；单块时零拷贝原样交付，不等待凑满。
    private static let coalesceLimit = 32 * 1024

    /// 锁内：取出队首一块（更新字节数并摊销压实）。
    private func popHeadLocked() -> Data? {
        guard receiveHead < receiveQueue.count else { return nil }
        let data = receiveQueue[receiveHead]
        receiveHead += 1
        receiveBytes -= data.count
        if receiveHead >= receiveQueue.count {
            receiveQueue.removeAll(keepingCapacity: true)
            receiveHead = 0
        } else if receiveHead >= 64,
                  receiveHead * 2 >= receiveQueue.count {
            receiveQueue.removeFirst(receiveHead)
            receiveHead = 0
        }
        return data
    }

    /// 锁内：合并取出至多 coalesceLimit 字节
    /// （多块才拷贝合并，单块零拷贝）。
    private func popCoalescedLocked() -> Data? {
        guard let first = popHeadLocked() else { return nil }
        if receiveHead >= receiveQueue.count
            || first.count >= Self.coalesceLimit {
            return first
        }
        var merged = Data(capacity: min(
            Self.coalesceLimit, first.count + receiveBytes))
        merged.append(first)
        while merged.count < Self.coalesceLimit,
              let next = popHeadLocked() {
            merged.append(next)
        }
        return merged
    }

    func receive() async throws -> Data? {
        // 快路径：队列已有数据直接返回，不分配
        // continuation（批量下载时每块一次）。
        lock.lock()
        if let data = popCoalescedLocked() {
            lock.unlock()
            return data
        }
        lock.unlock()
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            lock.lock()
            if let data = popCoalescedLocked() {
                lock.unlock()
                cont.resume(returning: data)
            } else if let failure {
                lock.unlock()
                cont.resume(throwing:
                    Upstream.UpstreamError.handshakeFailed(failure))
            } else if closed {
                lock.unlock()
                cont.resume(returning: nil)
            } else {
                receiveWaiter = cont
                lock.unlock()
            }
        }
    }

    func cancel() {
        sc_proto_cancel(handle, connID)
        manager?.removeTCP(connID)
        markClosed()
    }

    func closeWrite() async {
        sc_proto_close_write(handle, connID)
    }
}

// MARK: - UDP 会话状态

final class RustUDPSessionState: @unchecked Sendable {
    private let onPayload: (Data) -> Void
    private let onFailure: (String) -> Void
    private let lock = NSLock()
    private var connected = false
    private var failed = false
    private var pending: [Data] = []

    init(onPayload: @escaping (Data) -> Void,
         onFailure: @escaping (String) -> Void) {
        self.onPayload = onPayload
        self.onFailure = onFailure
    }

    func markConnected() {
        lock.lock()
        connected = true
        let queued = pending
        pending = []
        lock.unlock()
        // 排队数据报由 send 闭包在下次 enqueue 时无法补发，
        // 故 Connected 时经 flush 回调补发（见 enqueue 的 sender
        // 暂存）。
        lock.lock()
        let sender = flushSender
        lock.unlock()
        if let sender {
            for data in queued { sender(data) }
        }
    }

    private var flushSender: ((Data) -> Void)?

    func enqueue(_ payload: Data, sender: @escaping (Data) -> Void) {
        lock.lock()
        flushSender = sender
        if failed {
            lock.unlock()
            return
        }
        if !connected {
            if pending.count < 128 { pending.append(payload) }
            lock.unlock()
            return
        }
        lock.unlock()
        sender(payload)
    }

    func deliver(_ data: Data) { onPayload(data) }

    func markError(_ message: String) {
        lock.lock()
        if failed { lock.unlock(); return }
        failed = true
        lock.unlock()
        onFailure(message)
    }
}

// MARK: - Vision 流（Swift VLESS 之上的同步变换包装）

/// payload 经 Rust Vision 编解码；VLESS 头由内层 VLESSStream
/// 明文处理（addon 带 flow）。发送串行化保证帧顺序。
final class VisionStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private var visionHandle: UnsafeMutableRawPointer?
    private let sendMutex = AsyncMutex()
    private let lock = NSLock()
    private var plainQueue: [Data] = []
    private var eof = false

    init(base: any ByteStream, uuid: Data) throws {
        self.base = base
        visionHandle = uuid.withUnsafeBytes { raw in
            sc_vision_create(
                raw.baseAddress!.assumingMemoryBound(to: UInt8.self))
        }
        guard visionHandle != nil else {
            throw Upstream.UpstreamError.badNode(
                "Vision 编解码器创建失败：\(rustLastError())")
        }
    }

    deinit {
        if let visionHandle { sc_vision_destroy(visionHandle) }
    }

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        try await sendMutex.withLock { [self] in
            let dataCount = data.count
            let encoded = data.withUnsafeBytes { raw in
                dataFromBuffer(sc_vision_encode(
                    visionHandle,
                    raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    dataCount))
            }
            if !encoded.isEmpty {
                try await base.send(encoded)
            }
        }
    }

    func receive() async throws -> Data? {
        while true {
            lock.lock()
            if !plainQueue.isEmpty {
                let data = plainQueue.removeFirst()
                lock.unlock()
                return data
            }
            let isEOF = eof
            lock.unlock()
            if isEOF { return nil }
            guard let chunk = try await base.receive() else {
                lock.lock(); eof = true; lock.unlock()
                return nil
            }
            var ok: Int32 = 0
            let chunkCount = chunk.count
            let decoded = chunk.withUnsafeBytes { raw in
                dataFromBuffer(sc_vision_decode(
                    visionHandle,
                    raw.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    chunkCount, &ok))
            }
            guard ok == 1 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    rustLastError())
            }
            if !decoded.isEmpty {
                return decoded
            }
            // 纯 padding 帧，继续读。
        }
    }

    func cancel() { base.cancel() }

    func closeWrite() async {
        // 先发 Vision end 收尾帧，再半关闭底层。
        let tail = dataFromBuffer(sc_vision_finish(visionHandle))
        if !tail.isEmpty {
            try? await base.send(tail)
        }
        await base.closeWrite()
    }
}

#endif
