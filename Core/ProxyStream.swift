// 本文件位于 Core/：App 与 Tunnel 共享协议实现（经代理 HTTP 测速
// 需要在 App 进程内也能经 ss/trojan/vless 等节点建连）。
// 修改协议实现只改 Core/ 这一份。
import Foundation
import Network

// MARK: - 字节流抽象
//
// 第一期所有上游都是裸 NWConnection；第二期 ss/trojan/vless 需要在连接之上
// 做加解密 / 帧封装 / 响应头剥离，因此统一抽象成 ByteStream：
// Relay 只面对 ByteStream，不关心底层协议。
//
// 约定：
// - receive() 返回一块非空数据；返回 nil 表示对端正常关闭（EOF）；
//   出错（连接重置、解密校验失败等）抛错。
// - 单生产者/单消费者：同一方向同时只应有一个 receive 在途、send 顺序调用
//   （Relay 的双向泵天然满足；各协议实现内部另有锁/互斥做兜底）。
// - cancel() 幂等，可从任意线程调用；cancel 后在途的 receive/send 应尽快
//   以抛错或 nil 结束。
protocol ByteStream: AnyObject, Sendable {
    func send(_ data: Data) async throws
    func receive() async throws -> Data?
    func cancel()
    /// 半关闭写方向：告知对端不再发送，但仍可接收（TCP FIN 语义）。
    /// Relay 在一端 EOF 时调用，让另一方向把剩余数据发完。
    func closeWrite() async
}

extension ByteStream {
    /// 默认实现：无半关闭语义的流直接取消（保守兜底）。
    func closeWrite() async { cancel() }
}

/// 保证 CheckedContinuation 只 resume 一次（NWConnection 回调与 cancel 竞态兜底）。
final class OnceContinuation<T>: @unchecked Sendable {
    private var cont: CheckedContinuation<T, Error>?
    private let lock = NSLock()

    init(_ cont: CheckedContinuation<T, Error>) { self.cont = cont }

    func resume(returning value: T) {
        lock.lock(); let c = cont; cont = nil; lock.unlock()
        c?.resume(returning: value)
    }

    func resume(throwing error: Error) {
        lock.lock(); let c = cont; cont = nil; lock.unlock()
        c?.resume(throwing: error)
    }

    /// 是否已 resume（定时重发/兜底任务据此跳过）。
    var isResumed: Bool {
        lock.lock(); defer { lock.unlock() }
        return cont == nil
    }
}

/// 异步互斥锁：串行化 send（保证 ss nonce / WS 帧顺序），不阻塞线程。
/// 注意：body 内不得再次 acquire 同一把锁（不支持重入）。
actor AsyncMutex {
    private var locked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []
    /// 队首下标（免 removeFirst 的 O(n) 搬移，摊销压实）。
    private var waiterHead = 0

    func acquire() async {
        if !locked { locked = true; return }
        await withCheckedContinuation { waiters.append($0) }
        // 被 release 唤醒时锁的所有权已直接转移给我们，locked 保持 true。
    }

    func release() {
        if waiterHead >= waiters.count {
            locked = false
        } else {
            let waiter = waiters[waiterHead]
            waiterHead += 1
            if waiterHead >= waiters.count {
                waiters.removeAll(keepingCapacity: true)
                waiterHead = 0
            } else if waiterHead >= 64,
                      waiterHead * 2 >= waiters.count {
                waiters.removeFirst(waiterHead)
                waiterHead = 0
            }
            waiter.resume()
        }
    }

    func withLock<T>(_ body: @Sendable () async throws -> T) async throws -> T {
        await acquire()
        do {
            let result = try await body()
            release()
            return result
        } catch {
            release()
            throw error
        }
    }
}

// MARK: - NWConnection 适配

/// 把 NWConnection 包成 ByteStream（direct/http/https/socks5/trojan 直接用，
/// ss/vless 在其上再包一层）。
final class NWConnectionStream: ByteStream, @unchecked Sendable {
    let connection: NWConnection
    private var cancelled = false
    private let lock = NSLock()

    init(_ connection: NWConnection) { self.connection = connection }

    func send(_ data: Data) async throws {
        if data.isEmpty { return }   // 空发送是 no-op，避免触发 NWConnection 的半关闭语义
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            let once = OnceContinuation(cont)
            connection.send(content: data, completion: .contentProcessed { error in
                if let error { once.resume(throwing: error) } else { once.resume(returning: ()) }
            })
        }
    }

    func receive() async throws -> Data? {
        // minimumIncompleteLength=1：有数据就返回一块，不等凑满。
        // maximumLength 16KB：批量下载时每块都要走
        // continuation + Relay 泵 + 下游 send
        // （tun2socks 还要 queue 跳转 + FFI），16KB 块
        // 在 100Mbps 下约 750 块/秒/方向，开销可忽略；
        // 此前 32KB 让常态 Relay 在途块与连接峰值
        // 缓冲翻倍（估算见 scripts/memory_peak_estimate.py），
        // 减半不伤吞吐。与 TunConnection/Rust 桥接
        // 合并上限同口径。内存：Relay 串行泵每方向
        // 至多一块在途，块大小按实际到达数据分配，
        // 空闲/小流量连接不受影响。
        while true {
            let chunk: Data? = try await withCheckedThrowingContinuation { cont in
                let once = OnceContinuation(cont)
                connection.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, isComplete, error in
                    if let data, !data.isEmpty {
                        // 即使同时 isComplete，也先把这块数据交付，下一次 receive 再返回 nil。
                        once.resume(returning: data)
                    } else if let error {
                        once.resume(throwing: error)
                    } else if isComplete {
                        once.resume(returning: nil)
                    } else {
                        // 无数据、未关闭、无错误（理论上不应发生）：返回空块由外层重试。
                        once.resume(returning: Data())
                    }
                }
            }
            guard let chunk else { return nil }
            if !chunk.isEmpty { return chunk }
            if isCancelled { return nil }
        }
    }

    func cancel() {
        lock.lock()
        let first = !cancelled
        cancelled = true
        lock.unlock()
        if first { connection.cancel() }
    }

    /// TCP 半关闭：发空的 finalMessage（FIN），接收方向保持打开。
    /// 已 cancel 时 no-op；重复调用由 NWConnection 自身容忍。
    func closeWrite() async {
        if isCancelled { return }
        connection.send(content: nil, contentContext: .finalMessage,
                        isComplete: true, completion: .idempotent)
    }

    private var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }
}

// MARK: - 带缓冲的读取器（握手阶段用）

/// 在 ByteStream 之上做精确读 / 按分隔符读，多读的字节留在 buffer 里，
/// 握手结束后用 takeBuffered() 交给上层流，避免吞掉同包的隧道数据。
final class StreamReader: @unchecked Sendable {
    private let stream: any ByteStream
    /// 底层缓冲 + 队首偏移：消费只推进偏移（摊销压实），
    /// 此前每次 readExact/readUntil 都 Data(dropFirst)
    /// 拷贝剩余缓冲（组帧转发 64KB 分片时每片拷贝尾部）。
    private var storage = Data()
    private var head = 0
    /// 已缓冲未消费字节数。
    var bufferedCount: Int { storage.count - head }
    /// 兼容旧访问点：未消费部分的切片（共享存储）。
    var buffer: Data {
        storage[(storage.startIndex + head)...]
    }

    init(_ stream: any ByteStream) { self.stream = stream }

    private func compactIfNeeded() {
        if head == storage.count {
            // 大缓冲用后即清容量：握手/组帧曾涨到
            // 64KB+ 的 storage 若保留容量，每连接
            // 常驻一份空缓冲；小缓冲保留复用免重分配。
            if storage.count > 64 * 1024 {
                storage = Data()
            } else {
                storage.removeAll(keepingCapacity: true)
            }
            head = 0
        } else if head >= 64 * 1024 {
            storage = Data(storage[(storage.startIndex + head)...])
            head = 0
        }
    }

    private func consume(_ count: Int) -> Data {
        let start = storage.startIndex + head
        let out = Data(storage[start..<(start + count)])
        head += count
        compactIfNeeded()
        return out
    }

    /// 精确读 n 字节（对端关闭则抛错）。
    func readExact(_ n: Int) async throws -> Data {
        while bufferedCount < n {
            guard let chunk = try await stream.receive() else {
                throw Upstream.UpstreamError.handshakeFailed("对端关闭（还差 \(n - bufferedCount) 字节）")
            }
            storage += chunk
        }
        return consume(n)
    }

    /// 读到分隔符为止（含分隔符），超过 limit 抛错。
    /// 分隔符搜索从上次未命中位置续扫，不每块重扫全缓冲。
    func readUntil(_ separator: Data, limit: Int) async throws -> Data {
        var searchFrom = 0   // 相对未消费区起点的偏移
        while true {
            let view = buffer
            let searchStart = view.startIndex
                + min(searchFrom, view.count)
            if let range = view.range(
                of: separator,
                in: searchStart..<view.endIndex) {
                return consume(
                    view.distance(from: view.startIndex,
                                  to: range.upperBound))
            }
            if view.count > limit {
                throw Upstream.UpstreamError.handshakeFailed("响应头过大（超过 \(limit) 字节）")
            }
            // 下轮只需从尾部 separator.count-1 处续扫
            // （分隔符可能跨块边界）。
            searchFrom = max(0, view.count
                             - max(0, separator.count - 1))
            guard let chunk = try await stream.receive() else {
                throw Upstream.UpstreamError.handshakeFailed("对端关闭（响应头未读完）")
            }
            storage += chunk
        }
    }

    /// 取走全部已缓冲字节（握手后剩余的隧道数据）。
    func takeBuffered() -> Data {
        let out = Data(buffer)
        storage.removeAll(keepingCapacity: false)
        head = 0
        return out
    }
}

// MARK: - 目标地址编码（ss / trojan / vless 共用）

enum ProxyAddress {
    /// ATYP 编号风格：ss/trojan 用 SOCKS 风格（域名=0x03、IPv6=0x04），
    /// VLESS 不同（域名=0x02、IPv6=0x03），勿混。
    enum Style {
        case socks
        case vless
    }

    /// 编码为 ATYP + 地址 + 端口（大端）。
    static func encode(host: String, port: Int, style: Style) throws -> Data {
        guard (0...65535).contains(port) else {
            throw Upstream.UpstreamError.badNode("目标端口无效：\(port)")
        }
        var h = host
        if h.hasPrefix("["), h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }

        var out = Data()
        var v4 = in_addr()
        var v6 = in6_addr()
        if inet_pton(AF_INET, h, &v4) == 1 {
            out.append(0x01)
            out += withUnsafeBytes(of: &v4) { Data($0) }
        } else if inet_pton(AF_INET6, h, &v6) == 1 {
            out.append(style == .vless ? 0x03 : 0x04)
            out += withUnsafeBytes(of: &v6) { Data($0) }
        } else {
            let hb = [UInt8](h.utf8)
            guard !hb.isEmpty, hb.count <= 255 else {
                throw Upstream.UpstreamError.badNode("目标主机名无效：\(host)")
            }
            out.append(style == .vless ? 0x02 : 0x03)
            out.append(UInt8(hb.count))
            out += Data(hb)
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xFF))
        return out
    }

    /// SOCKS 风格地址头（ATYP+地址+端口）在 data 开头的字节数。
    /// 数据不足或 ATYP 未知抛错（SS2022 UDP 响应解析用）。
    static func encodedLength(_ data: Data) throws -> Int {
        let bytes = [UInt8](data)
        guard let atyp = bytes.first else {
            throw Upstream.UpstreamError.handshakeFailed("地址头为空")
        }
        switch atyp {
        case 0x01: return 1 + 4 + 2
        case 0x04: return 1 + 16 + 2
        case 0x03:
            guard bytes.count >= 2 else {
                throw Upstream.UpstreamError.handshakeFailed("地址头截断")
            }
            return 1 + 1 + Int(bytes[1]) + 2
        default:
            throw Upstream.UpstreamError.handshakeFailed(
                "地址头 ATYP 未知：\(atyp)")
        }
    }

    /// 是否为 IP 字面量（决定 SNI 是否该发：SNI 不应填 IP）。
    static func isIPLiteral(_ host: String) -> Bool {
        var h = host
        if h.hasPrefix("["), h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        // 快路径：含字母/连字符等必然是域名，不必两次
        // inet_pton（C 串桥接 + 解析，每连接多次调用）。
        // IPv4 只含数字与点、IPv6 必含冒号；其余形态
        // 一律非 IP 字面量。候选形态仍走 inet_pton
        // 严格校验，语义不变。
        var hasColon = false
        var hasHexLetter = false
        for scalar in h.unicodeScalars {
            switch scalar {
            case "0"..."9", ".":
                continue
            case ":":
                hasColon = true
            case "a"..."f", "A"..."F":
                // 十六进制字母只可能出现在 IPv6，
                // 无冒号时仍可能是域名，继续扫描
                // 由 hasColon 决定是否校验。
                hasHexLetter = true
            default:
                return false
            }
        }
        var v4 = in_addr()
        var v6 = in6_addr()
        if hasColon {
            return inet_pton(AF_INET6, h, &v6) == 1
        }
        // 无冒号且含 a-f 字母的是域名（如 "abc.def"、
        // "deadbeef"），inet_pton v4 亦会拒绝；
        // 直接判否免一次调用。
        if hasHexLetter { return false }
        return inet_pton(AF_INET, h, &v4) == 1
    }
}

// MARK: - 随机字节

enum ProxyRandom {
    /// 系统 CSPRNG（salt / WS mask / Sec-WebSocket-Key 用）。
    /// 按 UInt64 批量取随机数（此前逐字节
    /// UInt8.random，SS UDP 每包 salt 16-32 次调用）。
    static func bytes(_ count: Int) -> Data {
        guard count > 0 else { return Data() }
        var rng = SystemRandomNumberGenerator()
        var data = Data(count: count)
        data.withUnsafeMutableBytes { raw in
            let buffer = raw.bindMemory(to: UInt8.self)
            var offset = 0
            while offset < count {
                var value = rng.next()
                let take = min(8, count - offset)
                for _ in 0..<take {
                    buffer[offset] = UInt8(value & 0xFF)
                    value >>= 8
                    offset += 1
                }
            }
        }
        return data
    }
}
