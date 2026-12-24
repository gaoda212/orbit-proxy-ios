import Foundation

/// MITM 上游 HTTP/2 客户端（单连接单 stream）。
///
/// 客户端侧 h2 终止后，上游 TLS ALPN 协商出 h2 时
/// 用本客户端原生转发（gRPC 等要求原生 h2 的
/// 服务端可用）；协商 http/1.1/无 ALPN 时仍走
/// 既有 HTTP/1.1 转译路径。帧/HPACK/发送流控
/// 复用 MITM.swift 的 HTTP2* 类型与 Core 的
/// HPACKDecoder，不另起一套。
///
/// 有界（守 Tunnel 约 50MB 扩展内存）：接收事件
/// 队列数据上限 512 KiB，满时帧循环停读 socket
/// （背压）；WINDOW_UPDATE 只在消费端取走 DATA
/// 后补发；单帧上限 64 KiB（SETTINGS 声明）。
/// 无 server push（ENABLE_PUSH=0，收到
/// PUSH_PROMISE 按协议错误）；PRIORITY 忽略。
final class HTTP2UpstreamClient: @unchecked Sendable {

    enum Event {
        /// 响应头（含 1xx；status 为 :status）。
        case headers(status: Int,
                     fields: [(name: String, value: String)],
                     endStream: Bool)
        case data(Data)
        case trailers([(name: String, value: String)])
        case end
        case failure(String)
    }

    private static let streamID: UInt32 = 1
    private static let maxFrameSize = 65536
    private static let initialWindow = 128 * 1024
    private static let connectionWindow = 512 * 1024
    private static let maxQueuedDataBytes = 256 * 1024
    private static let maxHeaderBlockBytes = 128 * 1024

    private let stream: any ByteStream
    private let reader: StreamReader
    private let sendMutex = AsyncMutex()
    private let flow = HTTP2FlowControl()
    private var readerTask: Task<Void, Never>?
    private var requestEnded = false

    private let lock = NSLock()
    private var events: [Event] = []
    private var queuedDataBytes = 0
    private var consumerWaiter:
        CheckedContinuation<Event?, Never>?
    private var spaceWaiters:
        [CheckedContinuation<Void, Never>] = []
    private var finished = false
    private var cancelled = false

    init(stream: any ByteStream) {
        self.stream = stream
        self.reader = StreamReader(stream)
    }

    /// 发送客户端前言 + SETTINGS + 连接窗口补额，
    /// 启动帧循环。须在 sendHead 前调用一次。
    func start() async throws {
        flow.openStream(Self.streamID)
        var settings = HTTP2Settings()
        settings.headerTableSize = 4096
        settings.enablePush = false
        settings.maxConcurrentStreams = 1
        settings.initialWindowSize = Self.initialWindow
        settings.maxFrameSize = Self.maxFrameSize
        let increment = UInt32(
            Self.connectionWindow - 65535)
        var wire = Data(
            "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        wire += HTTP2Frame(
            type: HTTP2FrameType.settings, flags: 0,
            streamID: 0,
            payload: settings.serializedPayload()
        ).serialized()
        wire += HTTP2Frame(
            type: HTTP2FrameType.windowUpdate, flags: 0,
            streamID: 0,
            payload: Data([
                UInt8((increment >> 24) & 0x7F),
                UInt8((increment >> 16) & 0xFF),
                UInt8((increment >> 8) & 0xFF),
                UInt8(increment & 0xFF),
            ])).serialized()
        try await sendRaw(wire)
        readerTask = Task { [weak self] in
            await self?.readLoop()
        }
    }

    func sendHead(
        fields: [(name: String, value: String)],
        endStream: Bool) async throws {
        if endStream { requestEnded = true }
        try await sendHeaderBlock(
            fields: fields, endStream: endStream)
    }

    /// 头块按对端 MAX_FRAME_SIZE 分片为 HEADERS +
    /// CONTINUATION 并在发送互斥内整组发出：大 metadata
    /// （gRPC 常见）单帧超限会被服务端按帧长错误断连，
    /// 此前 sendHead/sendTrailers 未分片（客户端侧
    /// h2SendHeaders 已分片，两侧不一致）。
    private func sendHeaderBlock(
        fields: [(name: String, value: String)],
        endStream: Bool
    ) async throws {
        let block = HTTP2HPACKEncoder.encode(fields)
        let chunks = HTTP2MITMCore.headerBlockFrames(
            block: block, endStream: endStream,
            maxFrameSize: flow.maxFrameSize)
        try await sendMutex.withLock { [self] in
            for chunk in chunks {
                try await stream.send(HTTP2Frame(
                    type: chunk.type, flags: chunk.flags,
                    streamID: Self.streamID,
                    payload: chunk.payload).serialized())
            }
        }
    }

    /// 请求体 DATA（流控分片；窗口不足挂起等待
    /// WINDOW_UPDATE，连接关闭时抛错）。
    func sendData(_ data: Data) async throws {
        var offset = 0
        let data = Data(data)
        while offset < data.count {
            let allowed = try await flow.reserve(
                streamID: Self.streamID,
                maxCount: data.count - offset)
            let chunk = Data(
                data[offset..<(offset + allowed)])
            try await sendFrame(HTTP2Frame(
                type: HTTP2FrameType.data, flags: 0,
                streamID: Self.streamID, payload: chunk))
            offset += allowed
        }
    }

    func sendTrailers(
        fields: [(name: String, value: String)]
    ) async throws {
        guard !requestEnded else { return }
        requestEnded = true
        try await sendHeaderBlock(
            fields: fields, endStream: true)
    }

    /// 无 trailers 时以空 DATA END_STREAM 收尾。
    func finishRequest() async throws {
        guard !requestEnded else { return }
        requestEnded = true
        try await sendFrame(HTTP2Frame(
            type: HTTP2FrameType.data, flags: 0x1,
            streamID: Self.streamID, payload: Data()))
    }

    /// 取下一个响应事件；.end/.failure 后返回 nil。
    /// DATA 取走后补发 WINDOW_UPDATE（连接+stream）。
    func nextEvent() async -> Event? {
        let event: Event? = await withCheckedContinuation {
            continuation in
            lock.lock()
            if !events.isEmpty {
                let next = events.removeFirst()
                if case .data(let data) = next {
                    queuedDataBytes -= data.count
                }
                let waiters = spaceWaiters
                spaceWaiters.removeAll()
                lock.unlock()
                waiters.forEach { $0.resume() }
                continuation.resume(returning: next)
            } else if finished || cancelled {
                lock.unlock()
                continuation.resume(returning: nil)
            } else {
                consumerWaiter = continuation
                lock.unlock()
            }
        }
        if case .data(let data) = event, !data.isEmpty {
            await replenishWindow(count: data.count)
        }
        if case .end = event { markFinished() }
        if case .failure = event { markFinished() }
        return event
    }

    func cancel() {
        lock.lock()
        cancelled = true
        let consumer = consumerWaiter
        consumerWaiter = nil
        let waiters = spaceWaiters
        spaceWaiters.removeAll()
        lock.unlock()
        consumer?.resume(returning: nil)
        waiters.forEach { $0.resume() }
        flow.shutdown()
        readerTask?.cancel()
        stream.cancel()
    }

    // MARK: - 发送

    private func sendFrame(_ frame: HTTP2Frame) async throws {
        try await sendRaw(frame.serialized())
    }

    private func sendRaw(_ data: Data) async throws {
        try await sendMutex.withLock { [self] in
            try await stream.send(data)
        }
    }

    private func replenishWindow(count: Int) async {
        let increment = UInt32(count)
        let payload = Data([
            UInt8((increment >> 24) & 0x7F),
            UInt8((increment >> 16) & 0xFF),
            UInt8((increment >> 8) & 0xFF),
            UInt8(increment & 0xFF),
        ])
        try? await sendRaw(
            HTTP2Frame(type: HTTP2FrameType.windowUpdate,
                       flags: 0, streamID: 0,
                       payload: payload).serialized()
            + HTTP2Frame(
                type: HTTP2FrameType.windowUpdate,
                flags: 0, streamID: Self.streamID,
                payload: payload).serialized())
    }

    // MARK: - 事件队列

    private func markFinished() {
        lock.lock()
        finished = true
        lock.unlock()
    }

    private func enqueue(_ event: Event) async {
        // DATA 背压：队列数据超上限时等消费端取走。
        if case .data(let data) = event, !data.isEmpty {
            while true {
                lock.lock()
                if cancelled || finished
                    || queuedDataBytes + data.count
                        <= Self.maxQueuedDataBytes
                    || queuedDataBytes == 0 {
                    lock.unlock()
                    break
                }
                await withCheckedContinuation {
                    continuation in
                    spaceWaiters.append(continuation)
                    lock.unlock()
                }
            }
        }
        lock.lock()
        if cancelled {
            lock.unlock()
            return
        }
        if case .data(let data) = event {
            queuedDataBytes += data.count
        }
        if let consumer = consumerWaiter {
            consumerWaiter = nil
            // 直接交付时不计入队列字节（消费端
            // nextEvent 已按出队扣减，须对称）。
            if case .data(let data) = event {
                queuedDataBytes -= data.count
            }
            lock.unlock()
            consumer.resume(returning: event)
        } else {
            events.append(event)
            lock.unlock()
        }
    }

    // MARK: - 帧循环

    private func readLoop() async {
        let decoder = HPACKDecoder()
        var headerBlock = Data()
        var headerEndStream = false
        var expectingContinuation = false
        var sawFinalHeaders = false
        var sawTrailers = false
        var responseEnded = false
        do {
            while !responseEnded {
                let headerData = try await reader
                    .readExact(9)
                guard let header = HTTP2Frame
                        .parseHeader(headerData) else {
                    throw MITMError.http(
                        "上游 h2 帧头无效")
                }
                guard header.length <= Self.maxFrameSize
                else {
                    throw MITMError.http(
                        "上游 h2 帧长 \(header.length) "
                        + "超过 MAX_FRAME_SIZE")
                }
                let payload = header.length > 0
                    ? try await reader.readExact(
                        header.length)
                    : Data()
                let frame = HTTP2Frame(
                    type: header.type,
                    flags: header.flags,
                    streamID: header.streamID,
                    payload: payload)
                if expectingContinuation,
                   frame.type != HTTP2FrameType.continuation {
                    throw MITMError.http(
                        "上游 h2 头块未结束时插入其它帧")
                }
                switch frame.type {
                case HTTP2FrameType.settings:
                    guard frame.streamID == 0 else {
                        throw MITMError.http(
                            "上游 h2 SETTINGS stream 非 0")
                    }
                    if frame.ack {
                        guard frame.payload.isEmpty else {
                            throw MITMError.http(
                                "上游 h2 SETTINGS ACK "
                                + "载荷非空")
                        }
                    } else {
                        let settings = try HTTP2Settings
                            .parse(payload: frame.payload)
                        flow.applySettings(settings)
                        try await sendFrame(HTTP2Frame(
                            type: HTTP2FrameType.settings,
                            flags: 0x1, streamID: 0,
                            payload: Data()))
                    }
                case HTTP2FrameType.ping:
                    guard frame.streamID == 0,
                          frame.payload.count == 8 else {
                        throw MITMError.http(
                            "上游 h2 PING 格式非法")
                    }
                    if !frame.ack {
                        try await sendFrame(HTTP2Frame(
                            type: HTTP2FrameType.ping,
                            flags: 0x1, streamID: 0,
                            payload: frame.payload))
                    }
                case HTTP2FrameType.windowUpdate:
                    guard frame.payload.count == 4 else {
                        throw MITMError.http(
                            "上游 h2 WINDOW_UPDATE "
                            + "格式非法")
                    }
                    let increment = frame.payload
                        .reduce(UInt32(0)) {
                            ($0 << 8) | UInt32($1)
                        } & 0x7FFF_FFFF
                    guard increment > 0 else {
                        throw MITMError.http(
                            "上游 h2 WINDOW_UPDATE "
                            + "增量为 0")
                    }
                    try flow.windowUpdate(
                        streamID: frame.streamID,
                        increment: Int(increment))
                case HTTP2FrameType.headers,
                     HTTP2FrameType.continuation:
                    guard frame.streamID == Self.streamID
                    else {
                        throw MITMError.http(
                            "上游 h2 HEADERS stream "
                            + "\(frame.streamID) 非预期")
                    }
                    if frame.type
                        == HTTP2FrameType.headers {
                        guard !expectingContinuation else {
                            throw MITMError.http(
                                "上游 h2 头块未结束")
                        }
                        var block = try frame
                            .unpaddedPayload()
                        if frame.priorityFlag {
                            guard block.count >= 5 else {
                                throw MITMError.http(
                                    "上游 h2 HEADERS "
                                    + "priority 截断")
                            }
                            block = Data(block.dropFirst(5))
                        }
                        headerBlock = block
                        headerEndStream = frame.endStream
                    } else {
                        guard expectingContinuation else {
                            throw MITMError.http(
                                "上游 h2 CONTINUATION "
                                + "无对应 HEADERS")
                        }
                        headerBlock += frame.payload
                    }
                    expectingContinuation = !frame.endHeaders
                    guard headerBlock.count
                            <= Self.maxHeaderBlockBytes
                    else {
                        throw MITMError.http(
                            "上游 h2 头块过大")
                    }
                    guard frame.endHeaders else { continue }
                    let fields = try decoder.decode(
                        headerBlock)
                    headerBlock = Data()
                    if !sawFinalHeaders {
                        guard let statusText = fields
                                .first(where: {
                                    $0.name == ":status"
                                })?.value,
                              let status = Int(statusText)
                        else {
                            throw MITMError.http(
                                "上游 h2 响应缺 :status")
                        }
                        if status < 200, headerEndStream {
                            throw MITMError.http(
                                "上游 h2 1xx 响应带 END_STREAM")
                        }
                        if status >= 200 {
                            sawFinalHeaders = true
                        }
                        await enqueue(.headers(
                            status: status,
                            fields: fields.filter {
                                !$0.name.hasPrefix(":")
                            },
                            endStream: headerEndStream))
                    } else {
                        // trailers 必须带 END_STREAM 且只许
                        // 一次：否则其后 DATA 转发到客户端
                        // 会变成 END_STREAM 后 DATA 的协议
                        // 错误，整条客户端连接被断。
                        guard headerEndStream, !sawTrailers
                        else {
                            throw MITMError.http(
                                "上游 h2 trailers 未带 "
                                + "END_STREAM 或重复")
                        }
                        sawTrailers = true
                        await enqueue(.trailers(
                            HTTP2MITMCore.sanitizedTrailers(
                                fields)))
                    }
                    if headerEndStream {
                        responseEnded = true
                    }
                case HTTP2FrameType.data:
                    guard frame.streamID == Self.streamID
                    else {
                        throw MITMError.http(
                            "上游 h2 DATA stream "
                            + "\(frame.streamID) 非预期")
                    }
                    guard sawFinalHeaders, !sawTrailers else {
                        throw MITMError.http(
                            "上游 h2 DATA 先于响应头"
                            + "或在 trailers 之后")
                    }
                    let payload = try frame
                        .unpaddedPayload()
                    // padding 字节计入流控但不进事件队列：
                    // 立即补回窗口，否则 padding 密集的
                    // 服务端会把接收窗口耗尽后停滞（此前
                    // 只按 DATA 载荷补窗，padding 泄漏）。
                    let padding = frame.payload.count
                        - payload.count
                    if padding > 0 {
                        await replenishWindow(count: padding)
                    }
                    if !payload.isEmpty {
                        await enqueue(.data(payload))
                    }
                    if frame.endStream {
                        responseEnded = true
                    }
                case HTTP2FrameType.rstStream:
                    guard frame.streamID == Self.streamID,
                          frame.payload.count == 4 else {
                        throw MITMError.http(
                            "上游 h2 RST_STREAM 格式非法")
                    }
                    let code = frame.payload
                        .reduce(UInt32(0)) {
                            ($0 << 8) | UInt32($1)
                        }
                    throw MITMError.http(
                        "上游 h2 stream 被重置"
                        + "（错误码 \(code)）")
                case HTTP2FrameType.goAway:
                    guard frame.streamID == 0,
                          frame.payload.count >= 8 else {
                        throw MITMError.http(
                            "上游 h2 GOAWAY 格式非法")
                    }
                    // 单 stream 请求已发出：GOAWAY
                    // 后响应未完整即失败，不重放。
                    throw MITMError.http(
                        "上游 h2 GOAWAY，响应未完整")
                case HTTP2FrameType.pushPromise:
                    throw MITMError.http(
                        "上游 h2 PUSH_PROMISE"
                        + "（已声明 ENABLE_PUSH=0）")
                case HTTP2FrameType.priority:
                    break   // 优先级提示忽略
                default:
                    break   // 未知帧类型按 RFC 忽略
                }
            }
            await enqueue(.end)
        } catch {
            if Task.isCancelled {
                markFinished()
                lock.lock()
                let consumer = consumerWaiter
                consumerWaiter = nil
                lock.unlock()
                consumer?.resume(returning: nil)
                return
            }
            await enqueue(.failure("\(error)"))
        }
        flow.shutdown()
    }
}
