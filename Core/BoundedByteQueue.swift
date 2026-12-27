import Foundation

/// 有界字节队列：h2 MITM 流式转发的背压核心。
///
/// 生产者（h2 帧循环）enqueue 时若已缓冲字节达到上限则挂起，
/// 直到消费者（上游泵）取走数据；帧循环被挂起意味着不再读
/// 客户端 socket，TCP 窗口自然收紧——这是端到端背压，而不是
/// 把数据无界堆进内存。配合 h2 流控（WINDOW_UPDATE 只在数据
/// 被消费后补发），单 stream 在途缓冲 <= 上限 + 一帧，
/// 全局再由 MITM 会话的 stream 数上限封顶，守 Tunnel 约
/// 50MB 扩展内存预算。
///
/// 语义：
/// - enqueue 保持顺序；单块大于上限时仍可入队（等队列清空后
///   整块放入），避免大帧死锁。
/// - finish 后 dequeue 排空存量再返回 nil；fail 后 dequeue
///   排空存量再抛错（已收到的数据不丢）。
/// - 取消等待中的 enqueue/dequeue 任务会以 CancellationError
///   结束且不消费/不入队。
public final class BoundedByteQueue: @unchecked Sendable {
    public enum QueueError: Error, Equatable {
        case finished
        case failed(String)
    }

    public let capacityBytes: Int
    private let lock = NSLock()
    private var chunks: [Data] = []
    /// 队首下标：出队只推进下标（摊销压实），免
    /// removeFirst 每帧 O(n) 搬移 Data 结构体
    /// （小帧多块时队列可达数百块）。
    private var chunkHead = 0
    private var hasChunks: Bool { chunkHead < chunks.count }
    private var buffered = 0
    private var finished = false
    private var failure: String?
    private var producers: [(id: UUID, data: Data,
                             cont: CheckedContinuation<Void, Error>)] = []
    private var consumers: [(id: UUID,
                             cont: CheckedContinuation<Data?, Error>)] = []
    private var peak = 0
    private var totalEnqueued = 0

    public init(capacityBytes: Int) {
        self.capacityBytes = max(1, capacityBytes)
    }

    public var bufferedBytes: Int {
        lock.lock(); defer { lock.unlock() }; return buffered
    }
    /// 历史峰值缓冲（测试/内存自检用）。
    public var peakBufferedBytes: Int {
        lock.lock(); defer { lock.unlock() }; return peak
    }
    public var totalEnqueuedBytes: Int {
        lock.lock(); defer { lock.unlock() }; return totalEnqueued
    }
    public var isFinished: Bool {
        lock.lock(); defer { lock.unlock() }; return finished
    }

    /// 入队一块数据；缓冲达到上限时挂起（背压）。
    /// finish/fail 后入队抛错。
    public func enqueue(_ data: Data) async throws {
        if data.isEmpty { return }
        let id = UUID()
        try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation {
                (cont: CheckedContinuation<Void, Error>) in
                lock.lock()
                if let failure {
                    lock.unlock()
                    cont.resume(throwing: QueueError.failed(failure))
                    return
                }
                if finished {
                    lock.unlock()
                    cont.resume(throwing: QueueError.finished)
                    return
                }
                if producers.isEmpty, canAcceptLocked(data.count) {
                    acceptLocked(data)
                    let wakes = drainConsumersLocked()
                    lock.unlock()
                    wakes.forEach { $0.cont.resume(returning: $0.data) }
                    cont.resume()
                    return
                }
                producers.append((id, data, cont))
                lock.unlock()
            }
        } onCancel: {
            lock.lock()
            if let index = producers.firstIndex(where: { $0.id == id }) {
                let waiter = producers.remove(at: index)
                lock.unlock()
                waiter.cont.resume(throwing: CancellationError())
            } else {
                lock.unlock()
            }
        }
    }

    /// 取下一块；无数据时挂起。finish 且排空返回 nil，
    /// fail 且排空抛 QueueError.failed。
    public func dequeue() async throws -> Data? {
        let id = UUID()
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation {
                (cont: CheckedContinuation<Data?, Error>) in
                lock.lock()
                if hasChunks {
                    let data = popLocked()
                    let wakes = admitProducersLocked()
                    lock.unlock()
                    wakes.forEach { $0.resume() }
                    cont.resume(returning: data)
                    return
                }
                if let failure {
                    lock.unlock()
                    cont.resume(throwing: QueueError.failed(failure))
                    return
                }
                if finished {
                    lock.unlock()
                    cont.resume(returning: nil)
                    return
                }
                consumers.append((id, cont))
                lock.unlock()
            }
        } onCancel: {
            lock.lock()
            if let index = consumers.firstIndex(where: { $0.id == id }) {
                let waiter = consumers.remove(at: index)
                lock.unlock()
                waiter.cont.resume(throwing: CancellationError())
            } else {
                lock.unlock()
            }
        }
    }

    /// 正常结束：消费者排空存量后得 nil；等待中的生产者抛错。
    public func finish() {
        lock.lock()
        guard !finished, failure == nil else { lock.unlock(); return }
        finished = true
        let waitingProducers = producers
        producers.removeAll()
        var wakes: [(cont: CheckedContinuation<Data?, Error>,
                     data: Data?)] = []
        if !hasChunks {
            wakes = consumers.map { ($0.cont, nil) }
            consumers.removeAll()
        }
        lock.unlock()
        waitingProducers.forEach {
            $0.cont.resume(throwing: QueueError.finished)
        }
        wakes.forEach { $0.cont.resume(returning: $0.data) }
    }

    /// 异常结束：消费者排空存量后抛错；等待中的生产者抛错。
    public func fail(_ message: String) {
        lock.lock()
        guard failure == nil, !finished else { lock.unlock(); return }
        failure = message
        let waitingProducers = producers
        producers.removeAll()
        var consumerWakes: [CheckedContinuation<Data?, Error>] = []
        if !hasChunks {
            consumerWakes = consumers.map(\.cont)
            consumers.removeAll()
        }
        lock.unlock()
        waitingProducers.forEach {
            $0.cont.resume(throwing: QueueError.failed(message))
        }
        consumerWakes.forEach {
            $0.resume(throwing: QueueError.failed(message))
        }
    }

    // MARK: - 内部（调用方持锁）

    private func canAcceptLocked(_ count: Int) -> Bool {
        // 空队列时整块放入（哪怕超上限），否则大帧永远等不到
        // 足够空间而死锁；非空时要求放入后不超上限。
        !hasChunks || buffered + count <= capacityBytes
    }

    private func acceptLocked(_ data: Data) {
        chunks.append(data)
        buffered += data.count
        totalEnqueued += data.count
        peak = max(peak, buffered)
    }

    private func popLocked() -> Data {
        let data = chunks[chunkHead]
        // 清槽位释放队列对已消费帧的引用（否则压实前
        // 整批帧数据滞留，违背有界缓冲的内存口径）。
        chunks[chunkHead] = Data()
        chunkHead += 1
        buffered -= data.count
        if chunkHead >= chunks.count {
            chunks.removeAll(keepingCapacity: true)
            chunkHead = 0
        } else if chunkHead >= 64,
                  chunkHead * 2 >= chunks.count {
            chunks.removeFirst(chunkHead)
            chunkHead = 0
        }
        return data
    }

    /// 有数据时唤醒等待的消费者（每人一块）。
    private func drainConsumersLocked()
        -> [(cont: CheckedContinuation<Data?, Error>, data: Data?)] {
        var wakes: [(CheckedContinuation<Data?, Error>, Data?)] = []
        while !consumers.isEmpty, hasChunks {
            let consumer = consumers.removeFirst()
            wakes.append((consumer.cont, popLocked()))
        }
        // 消费者取走后可能腾出空间给生产者。
        let producerWakes = admitProducersLocked()
        if !producerWakes.isEmpty {
            // 生产者已在 admit 时入队；其 continuation 在锁外
            // resume 之前数据已可见，顺序无碍。用 detached
            // 方式延后 resume 避免在锁内回调。
            let conts = producerWakes
            DispatchQueue.global(qos: .userInitiated).async {
                conts.forEach { $0.resume() }
            }
        }
        return wakes
    }

    /// 空间允许时按序放行等待的生产者，返回待 resume 的
    /// continuation（调用方在锁外 resume）。
    private func admitProducersLocked()
        -> [CheckedContinuation<Void, Error>] {
        var wakes: [CheckedContinuation<Void, Error>] = []
        while let first = producers.first,
              canAcceptLocked(first.data.count) {
            producers.removeFirst()
            acceptLocked(first.data)
            wakes.append(first.cont)
        }
        return wakes
    }
}

/// HTTP/1.1 chunked 组帧（h2 -> 上游 1.1 流式请求体用）。
public enum HTTPChunkedFraming {
    public static func chunk(_ data: Data) -> Data {
        guard !data.isEmpty else { return Data() }
        var out = Data(String(data.count, radix: 16).utf8)
        out += Data("\r\n".utf8)
        out += data
        out += Data("\r\n".utf8)
        return out
    }

    /// 结束块，可带 trailers（gRPC 的 grpc-status 等经
    /// HTTP/1.1 trailers 传递；不支持 trailers 的上游会忽略）。
    public static func finalChunk(
        trailers: [(name: String, value: String)] = []
    ) -> Data {
        var out = Data("0\r\n".utf8)
        for trailer in trailers {
            out += Data("\(trailer.name): \(trailer.value)\r\n".utf8)
        }
        out += Data("\r\n".utf8)
        return out
    }
}
