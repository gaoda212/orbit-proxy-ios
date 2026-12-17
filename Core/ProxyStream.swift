// 本文件位于 Core/：App 与 Tunnel 共享协议实现（经代理 HTTP 测速
// 需要在 App 进程内也能经 ss/trojan/vless 等节点建连）。
// Tunnel/ 下的同名旧文件已在 project.yml 中排除编译，待手动删除，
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
}

/// 异步互斥锁：串行化 send（保证 ss nonce / WS 帧顺序），不阻塞线程。
/// 注意：body 内不得再次 acquire 同一把锁（不支持重入）。
actor AsyncMutex {
    private var locked = false
    private var waiters: [CheckedContinuation<Void, Never>] = []

    func acquire() async {
        if !locked { locked = true; return }
        await withCheckedContinuation { waiters.append($0) }
        // 被 release 唤醒时锁的所有权已直接转移给我们，locked 保持 true。
    }

    func release() {
        if waiters.isEmpty {
            locked = false
        } else {
            waiters.removeFirst().resume()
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
        while true {
            let chunk: Data? = try await withCheckedThrowingContinuation { cont in
                let once = OnceContinuation(cont)
                connection.receive(minimumIncompleteLength: 1, maximumLength: 64 * 1024) { data, _, isComplete, error in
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
    private(set) var buffer = Data()

    init(_ stream: any ByteStream) { self.stream = stream }

    /// 精确读 n 字节（对端关闭则抛错）。
    func readExact(_ n: Int) async throws -> Data {
        while buffer.count < n {
            guard let chunk = try await stream.receive() else {
                throw Upstream.UpstreamError.handshakeFailed("对端关闭（还差 \(n - buffer.count) 字节）")
            }
            buffer += chunk
        }
        let out = Data(buffer.prefix(n))
        buffer = Data(buffer.dropFirst(n))
        return out
    }

    /// 读到分隔符为止（含分隔符），超过 limit 抛错。
    func readUntil(_ separator: Data, limit: Int) async throws -> Data {
        while buffer.range(of: separator) == nil {
            if buffer.count > limit {
                throw Upstream.UpstreamError.handshakeFailed("响应头过大（超过 \(limit) 字节）")
            }
            guard let chunk = try await stream.receive() else {
                throw Upstream.UpstreamError.handshakeFailed("对端关闭（响应头未读完）")
            }
            buffer += chunk
        }
        let end = buffer.range(of: separator)!.upperBound
        let out = Data(buffer[..<end])
        buffer = Data(buffer[end...])
        return out
    }

    /// 取走全部已缓冲字节（握手后剩余的隧道数据）。
    func takeBuffered() -> Data {
        defer { buffer = Data() }
        return buffer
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
        var v4 = in_addr()
        var v6 = in6_addr()
        return inet_pton(AF_INET, h, &v4) == 1 || inet_pton(AF_INET6, h, &v6) == 1
    }
}

// MARK: - 随机字节

enum ProxyRandom {
    /// 系统 CSPRNG（salt / WS mask / Sec-WebSocket-Key 用）。
    static func bytes(_ count: Int) -> Data {
        var rng = SystemRandomNumberGenerator()
        return Data((0..<count).map { _ in UInt8.random(in: UInt8.min...UInt8.max, using: &rng) })
    }
}
