import Foundation
import Security
import CryptoKit

/// 在任意 ByteStream 之上套 TLS 客户端（SecureTransport 自定义 IO）。
///
/// 用途：MITM 解密后经代理节点（ss/trojan/vless/…）重新加密转发——
/// Network.framework 无法把已有连接升级为 TLS，SecureTransport 的
/// SSLSetIOFuncs 可以。API 已被系统标记 deprecated 但仍可用；若未来
/// 系统移除，替代方案是 Rust rustls over FFI 字节流。
/// 证书校验：默认系统信任链 + 主机名校验（SecPolicyCreateSSL）；
/// skipCertVerify 时跳过（[MITM] skip-server-cert-verify）。
final class TLSClientStream: ByteStream, @unchecked Sendable {
    enum TLSError: Error, CustomStringConvertible {
        case context(String)
        case handshake(OSStatus)
        case trust(String)
        case io(OSStatus)
        var description: String {
            switch self {
            case .context(let m): return "TLS context 失败：\(m)"
            case .handshake(let s): return "TLS 握手失败 OSStatus \(s)"
            case .trust(let m): return "TLS 证书校验失败：\(m)"
            case .io(let s): return "TLS IO 失败 OSStatus \(s)"
            }
        }
    }

    private let inner: any ByteStream
    /// SNI；nil = 不发送 SNI 扩展（sni=off）。
    private let serverName: String?
    /// 证书校验名（server-cert-verify-name）；nil = 按
    /// serverName 校验。sni=off 时调用方传服务器地址。
    private let verifyName: String?
    /// 叶子证书 SHA-256 pin（hex 小写无冒号）；非 nil 时
    /// 以 pin 为准，不做链/名称校验。
    private let pinSHA256: String?
    private let skipCertVerify: Bool
    private let alpn: [String]
    private let clientIdentity: SecIdentity?
    /// 握手上限秒：对端黑洞（无握手确认协议首字节
    /// 前死亡）时不无限挂起，MITM smart 候选 retry
    /// 靠它换下一个候选。
    private let handshakeTimeout: TimeInterval
    private var context: SSLContext?
    /// 握手协商出的 ALPN（handshake 成功后有效；
    /// 无协商为 nil）。MITM 上游据此决定走 h2
    /// 客户端还是 HTTP/1.1 转译。
    private(set) var negotiatedALPN: String?
    private let sslQueue = DispatchQueue(label: "orbit.tlsclient")
    // 内层字节泵：后台 Task 把 inner 数据灌入缓冲，SSL 读回调阻塞取用。
    private let lock = NSLock()
    private var inbound = Data()
    /// 已消费偏移：sslRead 逐块 removeFirst 是
    /// O(积压) memmove，积压 512KB/块 16KB 时
    /// 拷贝放大 32 倍。偏移推进、攒够 64KB 或
    /// 消费完才压实一次，摊销 O(1)。
    private var inboundOffset = 0
    private var inboundEOF = false
    private var inboundError: Error?
    private let inboundReady = DispatchSemaphore(value: 0)
    private var cancelled = false

    init(inner: any ByteStream, serverName: String?,
         skipCertVerify: Bool = false, alpn: [String] = ["http/1.1"],
         clientIdentity: SecIdentity? = nil,
         verifyName: String? = nil, pinSHA256: String? = nil,
         handshakeTimeout: TimeInterval = 15) {
        self.inner = inner
        self.serverName = serverName
        self.verifyName = verifyName
        self.pinSHA256 = pinSHA256
        self.skipCertVerify = skipCertVerify
        self.alpn = alpn
        self.clientIdentity = clientIdentity
        self.handshakeTimeout = handshakeTimeout
    }

    /// 建立 TLS（握手含证书校验）。失败抛错并取消内层连接。
    func handshake() async throws {
        startPump()
        do {
            try await withCheckedThrowingContinuation {
                (cont: CheckedContinuation<Void, Error>) in
                sslQueue.async {
                    do {
                        try self.performHandshake()
                        cont.resume()
                    } catch {
                        cont.resume(throwing: error)
                    }
                }
            }
        } catch {
            cancel()
            throw error
        }
    }

    private func startPump() {
        let inner = self.inner
        Task { [weak self] in
            do {
                while let chunk = try await inner.receive() {
                    guard let self else { return }
                    self.lock.lock()
                    self.inbound += chunk
                    let overCap = self.inbound.count
                        - self.inboundOffset > 512 * 1024
                    self.lock.unlock()
                    if overCap {
                        // 下游慢消费者：入站队列有界，
                        // 超限断开该流防无界增长 jetsam。
                        self.cancel()
                        return
                    }
                    self.inboundReady.signal()
                }
                self?.markEOF(error: nil)
            } catch {
                self?.markEOF(error: error)
            }
        }
    }

    private func markEOF(error: Error?) {
        lock.lock()
        inboundEOF = true
        if inboundError == nil { inboundError = error }
        lock.unlock()
        inboundReady.signal()
    }

    // MARK: SSL IO 回调（在 sslQueue 上阻塞调用）

    fileprivate func sslRead(into buffer: UnsafeMutableRawPointer,
                             length: UnsafeMutablePointer<Int>) -> OSStatus {
        let wanted = length.pointee
        // 有界等待：无数据时返回 errSSLWouldBlock 而非永久阻塞。
        // receive() 据此释放 sslQueue 重试，send/closeWrite 不被
        // 长时间阻塞的 receive 饿死（对端等我方先发数据时死锁）。
        // 握手循环同样靠 WouldBlock 重试（等待在此节流）。
        let deadline = Date().addingTimeInterval(0.1)
        while true {
            lock.lock()
            let available = inbound.count - inboundOffset
            if available > 0 {
                let take = min(wanted, available)
                inbound.copyBytes(
                    to: buffer.assumingMemoryBound(
                        to: UInt8.self),
                    from: inboundOffset..<(inboundOffset + take))
                inboundOffset += take
                if inboundOffset == inbound.count {
                    inbound = Data()
                    inboundOffset = 0
                } else if inboundOffset >= 64 * 1024 {
                    inbound = Data(
                        inbound[inboundOffset...])
                    inboundOffset = 0
                }
                lock.unlock()
                length.pointee = take
                return noErr
            }
            let eof = inboundEOF
            let cancelledNow = cancelled
            lock.unlock()
            if eof || cancelledNow {
                length.pointee = 0
                return OSStatus(-9805)  // errSSLClosedGraceful
            }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 {
                length.pointee = 0
                return OSStatus(-9803)  // errSSLWouldBlock
            }
            _ = inboundReady.wait(timeout: .now() + remaining)
        }
    }

    fileprivate var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    fileprivate func sslWrite(from buffer: UnsafeRawPointer,
                              length: UnsafeMutablePointer<Int>) -> OSStatus {
        let count = length.pointee
        let data = Data(bytes: buffer, count: count)
        let sem = DispatchSemaphore(value: 0)
        final class ErrorBox: @unchecked Sendable {
            var error: Error?
        }
        let box = ErrorBox()
        let inner = self.inner
        Task {
            do { try await inner.send(data) } catch { box.error = error }
            sem.signal()
        }
        sem.wait()
        if box.error != nil {
            length.pointee = 0
            return OSStatus(-9806)  // errSSLClosedAbort
        }
        return noErr
    }

    private func performHandshake() throws {
        guard let ctx = SSLCreateContext(nil, .clientSide, .streamType) else {
            throw TLSError.context("SSLCreateContext nil")
        }
        context = ctx
        var status = SSLSetIOFuncs(ctx, tlsClientReadFunc, tlsClientWriteFunc)
        guard status == noErr else { throw TLSError.context("SetIOFuncs \(status)") }
        status = SSLSetConnection(ctx, Unmanaged.passUnretained(self).toOpaque())
        guard status == noErr else { throw TLSError.context("SetConnection \(status)") }
        // IP 字面量不发 SNI（证书校验仍按 serverName 做 IP SAN 匹配）。
        if let serverName, !serverName.isEmpty,
           !ProxyAddress.isIPLiteral(serverName) {
            _ = SSLSetPeerDomainName(ctx, serverName, serverName.utf8.count)
        }
        if !alpn.isEmpty {
            _ = SSLSetALPNProtocols(ctx, alpn as CFArray)
        }
        if let clientIdentity {
            // mTLS：呈现 Keystore 客户端证书（服务端请求时
            // SecureTransport 自动发送 Certificate/CertificateVerify）。
            let status = SSLSetCertificate(
                ctx, [clientIdentity] as CFArray)
            guard status == noErr else {
                throw TLSError.context(
                    "SSLSetCertificate \(status)")
            }
        }
        _ = SSLSetSessionOption(ctx, .breakOnServerAuth, true)
        let deadline = Date().addingTimeInterval(
            max(1, handshakeTimeout))
        while true {
            if Date() > deadline {
                throw TLSError.context(
                    "TLS 握手超时（\(Int(handshakeTimeout))s）")
            }
            status = SSLHandshake(ctx)
            if status == noErr {
                var protocols: Unmanaged<CFArray>?
                if SSLCopyALPNProtocols(
                    ctx, &protocols) == noErr,
                   let list = protocols?.takeRetainedValue()
                    as? [String],
                   list.count == 1 {
                    negotiatedALPN = list.first
                }
                return
            }
            if status == OSStatus(-9803) { continue }  // errSSLWouldBlock
            if status == OSStatus(-9841) {  // errSSLPeerAuthCompleted
                if pinSHA256 != nil {
                    try evaluatePin(ctx)
                } else if !skipCertVerify {
                    try evaluateTrust(ctx)
                }
                continue
            }
            throw TLSError.handshake(status)
        }
    }

    private func evaluateTrust(_ ctx: SSLContext) throws {
        var trust: SecTrust?
        let status = SSLCopyPeerTrust(ctx, &trust)
        guard status == noErr, let trust else {
            throw TLSError.trust("SSLCopyPeerTrust \(status)")
        }
        let policy = SecPolicyCreateSSL(
            true, (verifyName ?? serverName) as CFString?)
        SecTrustSetPolicies(trust, policy)
        var error: CFError?
        if !SecTrustEvaluateWithError(trust, &error) {
            throw TLSError.trust(error.map { CFErrorCopyDescription($0) as String }
                                 ?? "untrusted")
        }
    }

    private func evaluatePin(_ ctx: SSLContext) throws {
        var trust: SecTrust?
        let status = SSLCopyPeerTrust(ctx, &trust)
        guard status == noErr, let trust,
              let chain = SecTrustCopyCertificateChain(trust)
                as? [SecCertificate],
              let leaf = chain.first else {
            throw TLSError.trust("pin 校验取证书链失败")
        }
        let der = SecCertificateCopyData(leaf) as Data
        let digest = SHA256.hash(data: der)
            .map { String(format: "%02x", $0) }.joined()
        guard digest == pinSHA256 else {
            throw TLSError.trust(
                "server-cert-fingerprint-sha256 与服务端证书不符")
        }
    }

    // MARK: ByteStream

    func send(_ data: Data) async throws {
        guard !data.isEmpty else { return }
        try await withCheckedThrowingContinuation {
            (cont: CheckedContinuation<Void, Error>) in
            sslQueue.async {
                guard let ctx = self.context else {
                    cont.resume(throwing: TLSError.context("未握手")); return
                }
                var offset = 0
                while offset < data.count {
                    var processed = 0
                    let status = data.withUnsafeBytes { raw -> OSStatus in
                        SSLWrite(ctx, raw.baseAddress!.advanced(by: offset),
                                 data.count - offset, &processed)
                    }
                    offset += processed
                    if status == noErr { continue }
                    if status == OSStatus(-9803) {
                        // 重协商等场景需读入数据；节流避免忙转，
                        // 泵在后台持续灌入 inbound。
                        if processed == 0 {
                            Thread.sleep(forTimeInterval: 0.01)
                        }
                        continue
                    }
                    cont.resume(throwing: TLSError.io(status)); return
                }
                cont.resume()
            }
        }
    }

    func receive() async throws -> Data? {
        // 每轮 SSLRead 只在 sslQueue 上短暂执行；WouldBlock 时
        // 释放队列等待，避免阻塞并发 send/closeWrite。
        while true {
            if isCancelled { return nil }
            let outcome: (data: Data?, retry: Bool,
                              throttle: Bool) =
                try await withCheckedThrowingContinuation { cont in
                    sslQueue.async {
                        guard let ctx = self.context else {
                            cont.resume(throwing:
                                TLSError.context("未握手"))
                            return
                        }
                        var buffer = Data(count: 16 * 1024)
                        var processed = 0
                        let status = buffer.withUnsafeMutableBytes {
                            raw -> OSStatus in
                            SSLRead(ctx, raw.baseAddress!, raw.count,
                                    &processed)
                        }
                        if processed > 0 {
                            cont.resume(returning: (
                                Data(buffer.prefix(processed)),
                                false, false))
                            return
                        }
                        switch status {
                        case OSStatus(-9803):  // WouldBlock：等数据重试
                            cont.resume(returning: (nil, true, false))
                        case noErr:
                            // 0 字节 noErr 非正常 EOF 信号（正常关闭
                            // 为 -9805）；按 WouldBlock 重试，取消/
                            // EOF 由 sslRead 的 -9805 收尾。
                            // 此路未必在 sslRead 等过，
                            // 短节流防忙转。
                            cont.resume(returning: (nil, true, true))
                        case OSStatus(-9805), OSStatus(-9806):
                            cont.resume(returning: (nil, false, false))
                        default:
                            cont.resume(throwing: TLSError.io(status))
                        }
                    }
                }
            if let data = outcome.data { return data }
            if !outcome.retry { return nil }
            // 不再额外 sleep 20ms：sslRead 在无数据时
            // 已在 inboundReady 信号量上等满 0.1 秒才
            // 回 WouldBlock，立即重试不会忙转；旧
            // sleep 只给数据到达平添至多 20ms 延迟
            // 与每空闲流约 8 次/秒的无谓唤醒。
            if outcome.throttle {
                try? await Task.sleep(
                    nanoseconds: 5_000_000)
            }
        }
    }

    func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
        inboundReady.signal()
        inner.cancel()
    }

    func closeWrite() async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            sslQueue.async {
                if let ctx = self.context { _ = SSLClose(ctx) }
                cont.resume()
            }
        }
        await inner.closeWrite()
    }
}

private func tlsClientReadFunc(_ connection: SSLConnectionRef,
                               _ data: UnsafeMutableRawPointer,
                               _ dataLength: UnsafeMutablePointer<Int>) -> OSStatus {
    let stream = Unmanaged<TLSClientStream>.fromOpaque(
        UnsafeMutableRawPointer(mutating: connection)).takeUnretainedValue()
    return stream.sslRead(into: data, length: dataLength)
}

private func tlsClientWriteFunc(_ connection: SSLConnectionRef,
                                _ data: UnsafeRawPointer,
                                _ dataLength: UnsafeMutablePointer<Int>) -> OSStatus {
    let stream = Unmanaged<TLSClientStream>.fromOpaque(
        UnsafeMutableRawPointer(mutating: connection)).takeUnretainedValue()
    return stream.sslWrite(from: data, length: dataLength)
}
