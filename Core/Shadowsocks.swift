// 本文件位于 Core/：App 与 Tunnel 共享协议实现（经代理 HTTP 测速
// 需要在 App 进程内也能经 ss/trojan/vless 等节点建连）。
// Tunnel/ 下的同名旧文件已在 project.yml 中排除编译，待手动删除，
// 修改协议实现只改 Core/ 这一份。
import Foundation
import CryptoKit

// MARK: - Shadowsocks AEAD（TCP）
//
// 实现 SIP004 AEAD 模式：
// - 支持 aes-128-gcm / aes-192-gcm / aes-256-gcm / chacha20-ietf-poly1305
//   （CryptoKit AES.GCM / ChaChaPoly），不支持旧流加密。
// - 2022 版方法（2022-blake3-*，SIP022）见 Shadowsocks2022.swift，
//   本文件 Method.parse 一并识别、connect 按 is2022 分派。
// - simple-obfs plugin（http/tls）在传输层包装，见 Shadowsocks2022.swift
//   的 ShadowsocksPlugin；其余插件明确报错。
// - 主密钥由密码经 EVP_BytesToKey(MD5) 派生；每方向随机 salt（长度=密钥长度），
//   子密钥 = HKDF-SHA1(主密钥, salt, info="ss-subkey")。
// - 线格式：[salt][AEAD(len)][AEAD(payload)]...，len 为 2 字节大端、
//   上限 0x3FFF；nonce 为 12 字节小端计数器，每次加密（len 与 payload 各一次）递增。
// - 首个 payload 以目标地址头（ATYP+地址+端口，SOCKS 风格）开头。
// - 本文件仅 TCP；UDP relay 在 Tunnel/UDPRelay.swift（Rust 优先）。

enum Shadowsocks {

    /// AEAD 方法参数。
    struct Method {
        let name: String
        let keyLength: Int
        let isChaCha: Bool
        let is2022: Bool
        var saltLength: Int { keyLength }   // SIP004/SIP022：salt 长度 = 密钥长度

        init(name: String, keyLength: Int, isChaCha: Bool, is2022: Bool = false) {
            self.name = name
            self.keyLength = keyLength
            self.isChaCha = isChaCha
            self.is2022 = is2022
        }

        static func parse(_ raw: String) throws -> Method {
            switch raw.lowercased().trimmingCharacters(in: .whitespaces) {
            case "aes-128-gcm": return Method(name: "aes-128-gcm", keyLength: 16, isChaCha: false)
            case "aes-192-gcm": return Method(name: "aes-192-gcm", keyLength: 24, isChaCha: false)
            case "aes-256-gcm": return Method(name: "aes-256-gcm", keyLength: 32, isChaCha: false)
            case "chacha20-ietf-poly1305", "chacha20-poly1305":
                return Method(name: "chacha20-ietf-poly1305", keyLength: 32, isChaCha: true)
            case "2022-blake3-aes-128-gcm":
                return Method(name: "2022-blake3-aes-128-gcm", keyLength: 16,
                              isChaCha: false, is2022: true)
            case "2022-blake3-aes-256-gcm":
                return Method(name: "2022-blake3-aes-256-gcm", keyLength: 32,
                              isChaCha: false, is2022: true)
            case "2022-blake3-chacha20-poly1305",
                 "2022-blake3-chacha20-ietf-poly1305":
                return Method(name: "2022-blake3-chacha20-poly1305", keyLength: 32,
                              isChaCha: true, is2022: true)
            default:
                throw Upstream.UpstreamError.badNode(
                    "ss encrypt-method 不支持：\(raw)（支持 aes-128/192/256-gcm、"
                    + "chacha20-ietf-poly1305、2022-blake3-aes-128/256-gcm、"
                    + "2022-blake3-chacha20-poly1305）")
            }
        }
    }

    /// 建立到 targetHost:targetPort 的 ss 隧道。
    /// 注意 ss 无握手确认：连接建立即返回，密码/方法错误要到首包解密失败
    /// （或服务端断开）时才暴露。
    static func connect(node: ProxyNode, targetHost: String, targetPort: Int,
                        timeout: TimeInterval = Upstream.connectTimeout) async throws -> any ByteStream {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        guard let methodRaw = node.option("encrypt-method") else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 encrypt-method")
        }
        guard let password = node.password ?? node.option("password"), !password.isEmpty else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 password")
        }
        // 旧流加密（aes-*-cfb/ctr、chacha20、salsa20、rc4-md5）。
        if let legacy = ShadowsocksLegacy.spec(methodRaw) {
            let addressHeader = try ProxyAddress.encode(
                host: targetHost, port: targetPort, style: .socks)
            let plugin = try ShadowsocksPlugin.parse(node: node)
            var transport: any ByteStream = try await Upstream.dial(
                node: node, host: host, port: port,
                useTLS: plugin?.requiresTLS ?? false,
                tlsServerName: plugin?.tlsServerName,
                timeout: timeout)
            if let plugin {
                transport = try await plugin.wrap(transport)
            }
            let key = evpBytesToKey(password: password,
                                    keyLength: legacy.keyLength)
            let stream = ShadowsocksLegacyStream(
                connection: transport, spec: legacy, key: key)
            do {
                try await stream.sendInitial(addressHeader: addressHeader)
            } catch {
                stream.cancel()
                throw error
            }
            return stream
        }
        let method = try Method.parse(methodRaw)
        let addressHeader = try ProxyAddress.encode(host: targetHost, port: targetPort, style: .socks)
        // plugin 与 2022 PSK 先解析校验，配置错误在建连前明确报错。
        let plugin = try ShadowsocksPlugin.parse(node: node)
        let pskChain = method.is2022
            ? try Shadowsocks2022.parsePSKChain(
                password, keyLength: method.keyLength)
            : nil
        if let pskChain, pskChain.count > 1, method.isChaCha {
            throw Upstream.UpstreamError.badNode(
                "ss 2022 ChaCha 方法不支持多用户 iPSK（SIP023 "
                + "identity header 为 AES 块，节点 \(node.name)）")
        }

        var transport: any ByteStream = try await Upstream.dial(
            node: node, host: host, port: port,
            useTLS: plugin?.requiresTLS ?? false,
            tlsServerName: plugin?.tlsServerName,
            timeout: timeout)
        if let plugin {
            transport = try await plugin.wrap(transport)
        }

        if method.is2022, let pskChain, let psk = pskChain.last {
            let stream = Shadowsocks2022Stream(
                base: transport, method: method, psk: psk,
                pskChain: pskChain)
            do {
                try await stream.sendInitial(addressHeader: addressHeader)
            } catch {
                stream.cancel()
                throw error
            }
            return stream
        }

        let masterKey = evpBytesToKey(password: password, keyLength: method.keyLength)
        let stream = ShadowsocksStream(connection: transport,
                                       method: method, masterKey: masterKey)
        do {
            // 首包：salt + 加密的地址头（作为第一个 payload 块）。
            try await stream.sendInitial(addressHeader: addressHeader)
        } catch {
            stream.cancel()
            throw error
        }
        return stream
    }

    // MARK: - 密钥派生

    /// EVP_BytesToKey（无 salt、迭代 1 次）：D_i = MD5(D_{i-1} || password)，
    /// 拼接截断到 keyLength。CryptoKit 无 MD5 正式 API，用 Insecure.MD5。
    static func evpBytesToKey(password: String, keyLength: Int) -> Data {
        let pw = Data(password.utf8)
        var derived = Data()
        var previous = Data()
        while derived.count < keyLength {
            previous = Insecure.MD5.hash(data: previous + pw).withUnsafeBytes { Data($0) }
            derived += previous
        }
        return Data(derived.prefix(keyLength))
    }

    /// 子密钥 = HKDF-SHA1(主密钥, salt, info="ss-subkey", 输出=密钥长度)。
    /// CryptoKit 没有顶层 SHA1 类型（只有 Insecure.SHA1），HKDF<SHA1>
    /// 无法编译，故按 RFC 5869 手工实现 HKDF，HMAC-SHA1 基于
    /// Insecure.SHA1.hash 构造。
    static func subkey(masterKey: Data, salt: Data, keyLength: Int) -> Data {
        let info = Data("ss-subkey".utf8)
        // Extract：PRK = HMAC-SHA1(salt, 主密钥)
        let prk = hmacSHA1(key: salt, message: masterKey)
        // Expand：T(i) = HMAC-SHA1(PRK, T(i-1) || info || i)
        var output = Data()
        var previous = Data()
        var counter: UInt8 = 1
        while output.count < keyLength {
            previous = hmacSHA1(key: prk, message: previous + info + Data([counter]))
            output += previous
            counter += 1
        }
        return Data(output.prefix(keyLength))
    }

    /// HMAC-SHA1（RFC 2104，SHA1 分组长度 64 字节）。
    private static func hmacSHA1(key: Data, message: Data) -> Data {
        var keyBlock = key.count > 64 ? Data(Insecure.SHA1.hash(data: key)) : key
        if keyBlock.count < 64 {
            keyBlock += Data(count: 64 - keyBlock.count)
        }
        let innerPad = Data(keyBlock.map { $0 ^ 0x36 })
        let outerPad = Data(keyBlock.map { $0 ^ 0x5c })
        let innerHash = Data(Insecure.SHA1.hash(data: innerPad + message))
        return Data(Insecure.SHA1.hash(data: outerPad + innerHash))
    }
}

// MARK: - ss 字节流

/// 在 NWConnection 之上做 AEAD 分块加解密的 ByteStream。
/// 发送侧按 0x3FFF 分块；接收侧流式解密，容忍任意 TCP 分片。
final class ShadowsocksStream: ByteStream, @unchecked Sendable {
    private static let maxChunk = 0x3FFF
    private static let tagLength = 16

    private let connection: any ByteStream
    private let method: Shadowsocks.Method
    private let masterKey: Data

    // 发送状态（sendMutex 串行化，保证 nonce 与线序一致）
    private let sendMutex = AsyncMutex()
    private var sendKey: Data?
    private var sendNonce: UInt64 = 0
    private var sentSalt = false

    // 接收状态（单消费者，lock 只护字段本身，await 在锁外）
    private let lock = NSLock()
    private var recvKey: Data?
    private var recvNonce: UInt64 = 0
    private var wireBuffer: [UInt8] = []      // 已收到的密文字节
    private var plainBuffer = Data()          // 已解密待交付的明文
    private var pendingPayloadLength: Int?    // 已解出 len、等待 payload 块
    private var sawEOF = false

    init(connection: any ByteStream, method: Shadowsocks.Method, masterKey: Data) {
        self.connection = connection
        self.method = method
        self.masterKey = masterKey
    }

    // MARK: 发送

    /// 首包：生成 salt 派生发送子密钥，地址头作为第一个 payload 块发出。
    func sendInitial(addressHeader: Data) async throws {
        try await sendMutex.withLock { [self] in
            let salt = ProxyRandom.bytes(method.saltLength)
            sendKey = Shadowsocks.subkey(masterKey: masterKey, salt: salt,
                                         keyLength: method.keyLength)
            var wire = salt
            wire += try encryptChunk(addressHeader)
            sentSalt = true
            try await connection.send(wire)
        }
    }

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        let data = Data(data)   // 归一化切片的 startIndex，下方按 0 起下标分块
        try await sendMutex.withLock { [self] in
            guard sentSalt, sendKey != nil else {
                throw Upstream.UpstreamError.handshakeFailed("ss 首包尚未发送")
            }
            var wire = Data()
            var offset = 0
            while offset < data.count {
                let n = min(Self.maxChunk, data.count - offset)
                wire += try encryptChunk(Data(data[offset..<(offset + n)]))
                offset += n
            }
            try await connection.send(wire)
        }
    }

    /// 加密一个 payload 块：AEAD(2 字节大端长度) + AEAD(payload)，
    /// 两次加密各消耗一个 nonce。调用方须持有 sendMutex。
    private func encryptChunk(_ payload: Data) throws -> Data {
        guard payload.count <= Self.maxChunk, let key = sendKey else {
            throw Upstream.UpstreamError.handshakeFailed("ss 分块长度非法：\(payload.count)")
        }
        let lengthBytes = Data([UInt8(payload.count >> 8), UInt8(payload.count & 0xFF)])
        var out = try aeadSeal(lengthBytes, key: key, nonce: nextSendNonce())
        out += try aeadSeal(payload, key: key, nonce: nextSendNonce())
        return out
    }

    private func nextSendNonce() -> Data {
        defer { sendNonce &+= 1 }
        return Self.nonceData(sendNonce)
    }

    /// nonce：12 字节小端计数器（低 8 字节为计数器，其余为 0）。
    private static func nonceData(_ counter: UInt64) -> Data {
        var bytes = [UInt8](repeating: 0, count: 12)
        for i in 0..<8 { bytes[i] = UInt8((counter >> (8 * i)) & 0xFF) }
        return Data(bytes)
    }

    // MARK: 接收

    /// 同步临界区 helper：NSLock.lock() 在 async 上下文不可用（Swift 6
    /// 警告），把加锁收进同步函数，receive 只调用它。
    private func withStateLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    func receive() async throws -> Data? {
        while true {
            // 1) 有已解密明文先交付；2) 尝试从 wireBuffer 解出下一块。
            let step = try withStateLock { () -> (plain: Data?, progressed: Bool,
                                                  hasPlain: Bool, eof: Bool,
                                                  buffered: Int,
                                                  awaitingPayload: Bool,
                                                  awaitingSalt: Bool) in
                if !plainBuffer.isEmpty {
                    let out = plainBuffer
                    plainBuffer = Data()
                    return (out, false, false, sawEOF, wireBuffer.count,
                            pendingPayloadLength != nil, recvKey == nil)
                }
                let progressed = try decryptStepLocked()
                return (nil, progressed, !plainBuffer.isEmpty, sawEOF,
                        wireBuffer.count, pendingPayloadLength != nil,
                        recvKey == nil)
            }
            if let plain = step.plain { return plain }
            let progressed = step.progressed
            let hasPlain = step.hasPlain
            let eof = step.eof
            let buffered = step.buffered
            let awaitingPayload = step.awaitingPayload
            let awaitingSalt = step.awaitingSalt

            if hasPlain { continue }
            if progressed { continue }   // 解出了 len，继续尝试解 payload
            if eof {
                // 对端关闭：恰好停在块边界（无残留密文）才算正常 EOF，
                // 否则是截断（服务端异常断开 / 密码错误被踢）。
                if buffered == 0 && !awaitingPayload {
                    // awaitingSalt 且 0 字节 = 服务端未发任何数据就关闭，
                    // 按正常关闭处理（上层会结束连接）。
                    _ = awaitingSalt
                    return nil
                }
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss 连接被截断（残留 \(buffered) 字节密文）")
            }

            // 3) 需要更多密文。
            if let chunk = try await connection.receive() {
                withStateLock { wireBuffer += [UInt8](chunk) }
            } else {
                withStateLock { sawEOF = true }
            }
        }
    }

    /// 从 wireBuffer 推进一格解密状态机。返回是否消耗了字节。
    /// 调用方须持有 lock。tag 校验失败抛错（密码/方法错误或数据损坏）。
    private func decryptStepLocked() throws -> Bool {
        // 阶段一：等 salt，派生接收子密钥。
        if recvKey == nil {
            guard wireBuffer.count >= method.saltLength else { return false }
            let salt = Data(wireBuffer.prefix(method.saltLength))
            wireBuffer.removeFirst(method.saltLength)
            recvKey = Shadowsocks.subkey(masterKey: masterKey, salt: salt,
                                         keyLength: method.keyLength)
            return true
        }
        guard let key = recvKey else { return false }

        // 阶段二：等长度块（2 字节明文 + 16 字节 tag）。
        if pendingPayloadLength == nil {
            let need = 2 + Self.tagLength
            guard wireBuffer.count >= need else { return false }
            let sealed = Data(wireBuffer.prefix(need))
            wireBuffer.removeFirst(need)
            let plain = try aeadOpen(sealed, key: key, nonce: nextRecvNonce(),
                                     what: "长度块")
            guard plain.count == 2 else {
                throw Upstream.UpstreamError.handshakeFailed("ss 长度块解密异常")
            }
            let length = (Int(plain[plain.startIndex]) << 8)
                | Int(plain[plain.startIndex + 1])
            guard length <= Self.maxChunk else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss payload 长度超限：\(length)（密码或方法可能不正确）")
            }
            pendingPayloadLength = length
            return true
        }

        // 阶段三：等 payload 块（length 字节明文 + 16 字节 tag）。
        guard let length = pendingPayloadLength else {
            return false
        }
        let need = length + Self.tagLength
        guard wireBuffer.count >= need else { return false }
        let sealed = Data(wireBuffer.prefix(need))
        wireBuffer.removeFirst(need)
        pendingPayloadLength = nil
        let plain = try aeadOpen(sealed, key: key, nonce: nextRecvNonce(),
                                 what: "payload 块")
        guard plain.count == length else {
            throw Upstream.UpstreamError.handshakeFailed("ss payload 解密长度不符")
        }
        if !plain.isEmpty { plainBuffer += plain }
        return true
    }

    private func nextRecvNonce() -> Data {
        defer { recvNonce &+= 1 }
        return Self.nonceData(recvNonce)
    }

    func cancel() { connection.cancel() }

    /// 半关闭：等在途加密发送完成（sendMutex 串行）后对底层 TCP 发 FIN；
    /// ss 协议本身无结束帧，服务端凭 TCP EOF 知道请求发完，仍可回数据。
    func closeWrite() async {
        try? await sendMutex.withLock { [self] in
            await connection.closeWrite()
        }
    }

    // MARK: AEAD 原语

    /// 加密并返回 ciphertext || tag（nonce 由计数器推导，不上线）。
    private func aeadSeal(_ plaintext: Data, key: Data, nonce: Data) throws -> Data {
        do {
            if method.isChaCha {
                let box = try ChaChaPoly.seal(plaintext,
                                              using: SymmetricKey(data: key),
                                              nonce: ChaChaPoly.Nonce(data: nonce))
                return box.ciphertext + box.tag
            } else {
                let box = try AES.GCM.seal(plaintext,
                                           using: SymmetricKey(data: key),
                                           nonce: AES.GCM.Nonce(data: nonce))
                return box.ciphertext + box.tag
            }
        } catch {
            throw Upstream.UpstreamError.handshakeFailed("ss 加密失败：\(error)")
        }
    }

    /// 解密 ciphertext || tag，tag 校验失败抛错。
    private func aeadOpen(_ sealed: Data, key: Data, nonce: Data, what: String) throws -> Data {
        guard sealed.count >= Self.tagLength else {
            throw Upstream.UpstreamError.handshakeFailed("ss \(what)过短")
        }
        let ciphertext = Data(sealed.prefix(sealed.count - Self.tagLength))
        let tag = Data(sealed.suffix(Self.tagLength))
        do {
            if method.isChaCha {
                let box = try ChaChaPoly.SealedBox(nonce: ChaChaPoly.Nonce(data: nonce),
                                                   ciphertext: ciphertext, tag: tag)
                return try ChaChaPoly.open(box, using: SymmetricKey(data: key))
            } else {
                let box = try AES.GCM.SealedBox(nonce: AES.GCM.Nonce(data: nonce),
                                                ciphertext: ciphertext, tag: tag)
                return try AES.GCM.open(box, using: SymmetricKey(data: key))
            }
        } catch {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss \(what)解密校验失败（密码或 encrypt-method 可能不正确）")
        }
    }
}
