// 本文件位于 Core/：App 与 Tunnel 共享协议实现。
import Foundation
import CryptoKit

// MARK: - Shadowsocks 2022（SIP022）
//
// 方法：2022-blake3-aes-128-gcm / 2022-blake3-aes-256-gcm /
//       2022-blake3-chacha20-poly1305（TCP 三者一致，仅 AEAD 不同；
//       UDP 的 ChaCha 变体用 XChaCha20-Poly1305 特殊构造）。
// PSK 为 base64 编码的固定长度原始密钥（16/32 字节），禁止
// EVP_BytesToKey 派生。会话子密钥 =
// BLAKE3 derive_key("shadowsocks 2022 session subkey", PSK || salt)。
// TCP：salt + AEAD(固定头 type/timestamp/变量头长度) +
//      AEAD(变量头 地址+padding长度+padding) + 长度/载荷 chunk 对
//      （载荷上限 0xFFFF）；响应 salt + AEAD(固定头 type/timestamp/
//      请求 salt 回显/首个载荷长度) + 载荷 chunk + 长度/载荷对。
//      nonce 为 12 字节小端计数器，每次 seal/open 递增。
//      响应时间戳 ±30 秒校验 + 请求 salt 回显校验（防重放）。
// UDP：会话化。AES 方法 separate header（sessionID||packetID）
//      以 PSK 做 AES-ECB 加密，body 以派生子密钥 AEAD 加密，
//      nonce = separate header 明文 [4..<16]；ChaCha 方法随机
//      24 字节 nonce 前缀 + XChaCha20-Poly1305(PSK) 加密整个 body
//      （sessionID/packetID 在 body 内）。接收侧滑动窗口防重放、
//      时间戳 ±30 秒校验、client session ID 回显校验。
// 多用户 iPSK（SIP023，password 形如
// "iPSK0:iPSK1:...:uPSK"）：TCP salt 后逐层 identity header；
// UDP separate header 以首个 iPSK 加密、其后 identity
// headers、body 以 uPSK 派生。ChaCha 方法 identity header
// 为 AES 块、规范不支持，配置出现明确报错。

enum Shadowsocks2022 {

    /// 解析 PSK 链（SIP023）：冒号分隔
    /// "iPSK0:...:uPSK"，每段 base64 且恰 keyLength 字节；
    /// 返回全链（末段为 uPSK）。单段即普通 PSK。
    static func parsePSKChain(_ raw: String,
                              keyLength: Int) throws -> [Data] {
        let parts = raw.split(separator: ":",
                              omittingEmptySubsequences: false)
        guard !parts.isEmpty, parts.count <= 8 else {
            throw Upstream.UpstreamError.badNode(
                "ss 2022 PSK 链段数非法（SIP023 最多 8 段）")
        }
        return try parts.map {
            try parseSinglePSK(String($0), keyLength: keyLength)
        }
    }

    /// 解析 PSK 并返回 uPSK（链末段，兼容旧调用）。
    static func parsePSK(_ raw: String, keyLength: Int) throws -> Data {
        guard let last = try parsePSKChain(
            raw, keyLength: keyLength).last else {
            throw Upstream.UpstreamError.badNode(
                "ss 2022 PSK 为空")
        }
        return last
    }

    private static func parseSinglePSK(_ raw: String,
                                       keyLength: Int) throws -> Data {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        var normalized = trimmed
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = normalized.count % 4
        if remainder == 1 {
            throw Upstream.UpstreamError.badNode("ss 2022 PSK 不是合法 base64")
        }
        if remainder > 0 {
            normalized += String(repeating: "=", count: 4 - remainder)
        }
        guard let decoded = Data(base64Encoded: normalized) else {
            throw Upstream.UpstreamError.badNode(
                "ss 2022 PSK 不是合法 base64（须为 \(keyLength) 字节密钥的 base64 编码）")
        }
        guard decoded.count == keyLength else {
            throw Upstream.UpstreamError.badNode(
                "ss 2022 PSK 长度应为 \(keyLength) 字节，实际解码 \(decoded.count) 字节")
        }
        return decoded
    }

    /// 会话子密钥：BLAKE3 derive_key，输出截取 keyLength 字节。
    static func sessionSubkey(psk: Data, salt: Data, keyLength: Int) -> Data {
        Blake3.deriveKey(context: "shadowsocks 2022 session subkey",
                         keyMaterial: psk + salt,
                         outputLength: keyLength)
    }

    /// SIP023 TCP identity headers：每 iPSK 一层 16B，
    /// subkey=BLAKE3-derive("shadowsocks 2022 identity subkey",
    /// iPSK||salt)，明文=BLAKE3(nextPSK)[:16]，AES 块加密。
    static func tcpIdentityHeaders(chain: [Data], salt: Data) -> Data {
        var out = Data()
        guard chain.count > 1 else { return out }
        for i in 0..<(chain.count - 1) {
            let subkey = Blake3.deriveKey(
                context: "shadowsocks 2022 identity subkey",
                keyMaterial: chain[i] + salt,
                outputLength: chain[i].count)
            let plain = Data(Blake3.hash(chain[i + 1]).prefix(16))
            out += AESBlock.encrypt(key: subkey, block: plain)
        }
        return out
    }

    /// SIP023 UDP identity headers：明文 =
    /// BLAKE3(nextPSK)[:16] XOR (sessionID||packetID)，
    /// 以 iPSK 本身 AES 块加密。
    static func udpIdentityHeaders(chain: [Data],
                                   separatePlain: Data) -> Data {
        var out = Data()
        guard chain.count > 1 else { return out }
        let mask = [UInt8](separatePlain)
        for i in 0..<(chain.count - 1) {
            let hash = [UInt8](Blake3.hash(chain[i + 1]).prefix(16))
            var plain = Data(count: 16)
            for j in 0..<16 { plain[j] = hash[j] ^ mask[j] }
            out += AESBlock.encrypt(key: chain[i], block: plain)
        }
        return out
    }

    /// AEAD seal，返回 ciphertext || tag。method 决定 AES-GCM / ChaCha。
    static func aeadSeal(_ plaintext: Data, method: Shadowsocks.Method,
                         key: Data, nonce: Data) throws -> Data {
        do {
            if method.isChaCha {
                let box = try ChaChaPoly.seal(plaintext,
                                              using: SymmetricKey(data: key),
                                              nonce: ChaChaPoly.Nonce(data: nonce))
                return box.ciphertext + box.tag
            }
            let box = try AES.GCM.seal(plaintext,
                                       using: SymmetricKey(data: key),
                                       nonce: AES.GCM.Nonce(data: nonce))
            return box.ciphertext + box.tag
        } catch {
            throw Upstream.UpstreamError.handshakeFailed("ss 2022 加密失败：\(error)")
        }
    }

    /// AEAD open（ciphertext || tag），校验失败抛错。
    static func aeadOpen(_ sealed: Data, method: Shadowsocks.Method,
                         key: Data, nonce: Data, what: String) throws -> Data {
        guard sealed.count >= 16 else {
            throw Upstream.UpstreamError.handshakeFailed("ss 2022 \(what)过短")
        }
        let ciphertext = Data(sealed.prefix(sealed.count - 16))
        let tag = Data(sealed.suffix(16))
        do {
            if method.isChaCha {
                let box = try ChaChaPoly.SealedBox(
                    nonce: ChaChaPoly.Nonce(data: nonce),
                    ciphertext: ciphertext, tag: tag)
                return try ChaChaPoly.open(box, using: SymmetricKey(data: key))
            }
            let box = try AES.GCM.SealedBox(
                nonce: AES.GCM.Nonce(data: nonce),
                ciphertext: ciphertext, tag: tag)
            return try AES.GCM.open(box, using: SymmetricKey(data: key))
        } catch {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss 2022 \(what)解密校验失败（PSK 或 encrypt-method 可能不正确）")
        }
    }

    /// nonce：12 字节小端计数器。
    static func nonceData(_ counter: UInt64) -> Data {
        var bytes = [UInt8](repeating: 0, count: 12)
        for i in 0..<8 { bytes[i] = UInt8((counter >> (8 * i)) & 0xFF) }
        return Data(bytes)
    }

    static func timestampBytes(_ date: Date = Date()) -> Data {
        let seconds = UInt64(max(0, date.timeIntervalSince1970))
        return Data((0..<8).reversed().map { UInt8((seconds >> (8 * $0)) & 0xFF) })
    }

    /// 时间戳须在 ±30 秒内（SIP022 防重放要求）。
    static func validateTimestamp(_ bytes: Data, now: Date = Date()) throws {
        guard bytes.count == 8 else {
            throw Upstream.UpstreamError.handshakeFailed("ss 2022 时间戳长度异常")
        }
        var seconds: UInt64 = 0
        for byte in bytes { seconds = (seconds << 8) | UInt64(byte) }
        let diff = abs(now.timeIntervalSince1970 - Double(seconds))
        guard diff <= 30 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss 2022 时间戳偏差 \(Int(diff)) 秒超过 30 秒（疑似重放或时钟不同步）")
        }
    }
}

// MARK: - SS2022 TCP 流

/// 在任意 ByteStream（裸 TCP 或 obfs 包装）之上做 SIP022 TCP 分帧。
final class Shadowsocks2022Stream: ByteStream, @unchecked Sendable {
    private static let maxChunk = 0xFFFF
    private static let tagLength = 16

    private let base: any ByteStream
    private let method: Shadowsocks.Method
    private let psk: Data
    private let pskChain: [Data]
    private let requestSalt: Data

    private let sendMutex = AsyncMutex()
    private var sendKey: Data?
    private var sendNonce: UInt64 = 0
    private var sentHeader = false

    private let lock = NSLock()
    private var recvKey: Data?
    private var recvNonce: UInt64 = 0
    private var wireBuffer: [UInt8] = []
    private var plainBuffer = Data()
    /// 接收状态机阶段：等 salt / 等固定头 / 等载荷（长度已知）/ 等长度块。
    private enum ReceiveStage {
        case salt
        case fixedHeader
        case payload(length: Int)
        case length
    }
    private var stage: ReceiveStage = .salt
    private var sawEOF = false

    init(base: any ByteStream, method: Shadowsocks.Method, psk: Data,
         pskChain: [Data] = [],
         requestSalt: Data = ProxyRandom.bytes(32)) {
        self.base = base
        self.method = method
        self.psk = psk
        self.pskChain = pskChain.isEmpty ? [psk] : pskChain
        // salt 长度须等于密钥长度；调用方传的随机数按需截断/补齐。
        self.requestSalt = requestSalt.count >= method.keyLength
            ? Data(requestSalt.prefix(method.keyLength))
            : requestSalt + ProxyRandom.bytes(method.keyLength - requestSalt.count)
    }

    // MARK: 发送

    /// 首包：salt + 固定头 + 变量头一次写出（SIP022 探测防护要求
    /// 合并为一次 write）。无初始载荷时 padding 必须非零。
    func sendInitial(addressHeader: Data, paddingLength: Int? = nil,
                     timestamp: Date = Date()) async throws {
        try await sendMutex.withLock { [self] in
            let key = Shadowsocks2022.sessionSubkey(
                psk: psk, salt: requestSalt, keyLength: method.keyLength)
            sendKey = key
            let padding = paddingLength
                ?? (1 + Int(ProxyRandom.bytes(1)[0]) % 64)
            precondition((0...900).contains(padding))
            var variable = addressHeader
            variable.append(UInt8(padding >> 8))
            variable.append(UInt8(padding & 0xFF))
            if padding > 0 { variable += ProxyRandom.bytes(padding) }

            var fixed = Data([0])   // type = client stream
            fixed += Shadowsocks2022.timestampBytes(timestamp)
            fixed.append(UInt8(variable.count >> 8))
            fixed.append(UInt8(variable.count & 0xFF))

            var wire = requestSalt
            wire += Shadowsocks2022.tcpIdentityHeaders(
                chain: pskChain, salt: requestSalt)
            wire += try Shadowsocks2022.aeadSeal(
                fixed, method: method, key: key,
                nonce: Shadowsocks2022.nonceData(nextSendNonce()))
            wire += try Shadowsocks2022.aeadSeal(
                variable, method: method, key: key,
                nonce: Shadowsocks2022.nonceData(nextSendNonce()))
            sentHeader = true
            try await base.send(wire)
        }
    }

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        let data = Data(data)
        try await sendMutex.withLock { [self] in
            guard sentHeader, let key = sendKey else {
                throw Upstream.UpstreamError.handshakeFailed("ss 2022 首包尚未发送")
            }
            var wire = Data()
            var offset = 0
            while offset < data.count {
                let n = min(Self.maxChunk, data.count - offset)
                let lengthBytes = Data([UInt8(n >> 8), UInt8(n & 0xFF)])
                wire += try Shadowsocks2022.aeadSeal(
                    lengthBytes, method: method, key: key,
                    nonce: Shadowsocks2022.nonceData(nextSendNonce()))
                wire += try Shadowsocks2022.aeadSeal(
                    Data(data[offset..<(offset + n)]), method: method, key: key,
                    nonce: Shadowsocks2022.nonceData(nextSendNonce()))
                offset += n
            }
            try await base.send(wire)
        }
    }

    private func nextSendNonce() -> UInt64 {
        defer { sendNonce &+= 1 }
        return sendNonce
    }

    // MARK: 接收

    private func withStateLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    func receive() async throws -> Data? {
        while true {
            let step = try withStateLock { () -> (plain: Data?, progressed: Bool,
                                                  eof: Bool, buffered: Int,
                                                  atBoundary: Bool) in
                if !plainBuffer.isEmpty {
                    let out = plainBuffer
                    plainBuffer = Data()
                    return (out, false, sawEOF, wireBuffer.count, false)
                }
                let progressed = try decryptStepLocked()
                let boundary: Bool
                switch stage {
                case .length: boundary = true
                case .salt: boundary = recvKey == nil
                default: boundary = false
                }
                return (nil, progressed, sawEOF, wireBuffer.count, boundary)
            }
            if let plain = step.plain { return plain }
            if step.progressed { continue }
            if step.eof {
                if step.buffered == 0 && step.atBoundary { return nil }
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss 2022 连接被截断（残留 \(step.buffered) 字节密文）")
            }
            if let chunk = try await base.receive() {
                withStateLock { wireBuffer += [UInt8](chunk) }
            } else {
                withStateLock { sawEOF = true }
            }
        }
    }

    /// 推进一格解密状态机，返回是否消耗了字节。调用方须持有 lock。
    private func decryptStepLocked() throws -> Bool {
        switch stage {
        case .salt:
            guard wireBuffer.count >= method.keyLength else { return false }
            let salt = Data(wireBuffer.prefix(method.keyLength))
            wireBuffer.removeFirst(method.keyLength)
            recvKey = Shadowsocks2022.sessionSubkey(
                psk: psk, salt: salt, keyLength: method.keyLength)
            stage = .fixedHeader
            return true

        case .fixedHeader:
            // type(1) + timestamp(8) + request salt(keyLength) + length(2)
            let plainLength = 1 + 8 + method.keyLength + 2
            let need = plainLength + Self.tagLength
            guard wireBuffer.count >= need, let key = recvKey else { return false }
            let sealed = Data(wireBuffer.prefix(need))
            wireBuffer.removeFirst(need)
            let plain = try Shadowsocks2022.aeadOpen(
                sealed, method: method, key: key,
                nonce: Shadowsocks2022.nonceData(nextRecvNonce()),
                what: "响应固定头")
            guard plain.count == plainLength, plain[plain.startIndex] == 1 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss 2022 响应头 type 不符")
            }
            try Shadowsocks2022.validateTimestamp(
                Data(plain.dropFirst(1).prefix(8)))
            let echoedSalt = Data(plain.dropFirst(9).prefix(method.keyLength))
            guard echoedSalt == requestSalt else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss 2022 响应头请求 salt 回显不符（疑似重放）")
            }
            let lengthBytes = [UInt8](plain.suffix(2))
            let length = (Int(lengthBytes[0]) << 8) | Int(lengthBytes[1])
            stage = .payload(length: length)
            return true

        case .length:
            let need = 2 + Self.tagLength
            guard wireBuffer.count >= need, let key = recvKey else { return false }
            let sealed = Data(wireBuffer.prefix(need))
            wireBuffer.removeFirst(need)
            let plain = try Shadowsocks2022.aeadOpen(
                sealed, method: method, key: key,
                nonce: Shadowsocks2022.nonceData(nextRecvNonce()),
                what: "长度块")
            guard plain.count == 2 else {
                throw Upstream.UpstreamError.handshakeFailed("ss 2022 长度块异常")
            }
            let bytes = [UInt8](plain)
            stage = .payload(length: (Int(bytes[0]) << 8) | Int(bytes[1]))
            return true

        case .payload(let length):
            let need = length + Self.tagLength
            guard wireBuffer.count >= need, let key = recvKey else { return false }
            let sealed = Data(wireBuffer.prefix(need))
            wireBuffer.removeFirst(need)
            let plain = try Shadowsocks2022.aeadOpen(
                sealed, method: method, key: key,
                nonce: Shadowsocks2022.nonceData(nextRecvNonce()),
                what: "payload 块")
            guard plain.count == length else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss 2022 payload 解密长度不符")
            }
            if !plain.isEmpty { plainBuffer += plain }
            stage = .length
            return true
        }
    }

    private func nextRecvNonce() -> UInt64 {
        defer { recvNonce &+= 1 }
        return recvNonce
    }

    func cancel() { base.cancel() }

    func closeWrite() async {
        try? await sendMutex.withLock { [self] in
            await base.closeWrite()
        }
    }
}

// MARK: - SS2022 UDP 编解码

/// 一个客户端 UDP 会话的编解码器（每会话一个实例）。
/// 线程安全：packetID 分配与重放窗口用锁保护。
final class Shadowsocks2022UDPCodec: @unchecked Sendable {
    private let method: Shadowsocks.Method
    private let psk: Data
    private let pskChain: [Data]
    let clientSessionID: Data   // 8 字节
    private let lock = NSLock()
    private var nextPacketID: UInt64 = 0
    /// 服务端会话重放窗口：sessionID -> 窗口。
    private var serverWindows: [Data: ReplayWindow] = [:]

    init(method: Shadowsocks.Method, psk: Data,
         pskChain: [Data] = [],
         clientSessionID: Data = ProxyRandom.bytes(8)) {
        self.method = method
        self.psk = psk
        self.pskChain = pskChain.isEmpty ? [psk] : pskChain
        self.clientSessionID = Data(clientSessionID.prefix(8))
    }

    /// 编码一个客户端数据报：addressHeader 为 SOCKS 风格地址头。
    func encode(addressHeader: Data, payload: Data,
                timestamp: Date = Date()) throws -> Data {
        lock.lock()
        let packetID = nextPacketID
        nextPacketID &+= 1
        lock.unlock()

        var mainHeader = Data([0])   // type = client packet
        mainHeader += Shadowsocks2022.timestampBytes(timestamp)
        mainHeader += Data([0, 0])   // padding length = 0
        mainHeader += addressHeader

        if method.isChaCha {
            var body = clientSessionID
            body += Self.uint64BE(packetID)
            body += mainHeader
            body += payload
            let nonce = ProxyRandom.bytes(24)
            return nonce + (try XChaChaPoly.seal(body, key: psk, nonce24: nonce))
        }
        let separatePlain = clientSessionID + Self.uint64BE(packetID)
        // SIP023：separate header 以首个 iPSK 加密（无 iPSK
        // 时即 uPSK），identity headers 位于其与 body 之间。
        let separateEncrypted = AESBlock.encrypt(
            key: pskChain[0], block: separatePlain)
        let subkey = Shadowsocks2022.sessionSubkey(
            psk: psk, salt: clientSessionID, keyLength: method.keyLength)
        let nonce = Data(separatePlain.dropFirst(4))   // [4..<16]
        let sealed = try Shadowsocks2022.aeadSeal(
            mainHeader + payload, method: method, key: subkey, nonce: nonce)
        return separateEncrypted
            + Shadowsocks2022.udpIdentityHeaders(
                chain: pskChain, separatePlain: separatePlain)
            + sealed
    }

    /// 解码一个服务端数据报，返回 (源地址头字节数, 载荷)。
    /// 调用方用地址头长度切出载荷（地址本身由会话目标决定）。
    func decode(_ datagram: Data, now: Date = Date()) throws
        -> (addressHeader: Data, payload: Data) {
        let serverSessionID: Data
        let packetID: UInt64
        let mainHeader: Data

        if method.isChaCha {
            guard datagram.count > 24 + 16 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss 2022 UDP 响应过短：\(datagram.count) 字节")
            }
            let nonce = Data(datagram.prefix(24))
            let body = try XChaChaPoly.open(Data(datagram.dropFirst(24)),
                                            key: psk, nonce24: nonce)
            guard body.count >= 16 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss 2022 UDP 响应 body 过短")
            }
            serverSessionID = Data(body.prefix(8))
            packetID = Self.readUInt64BE(Data(body.dropFirst(8).prefix(8)))
            mainHeader = Data(body.dropFirst(16))
        } else {
            guard datagram.count > 16 + 16 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss 2022 UDP 响应过短：\(datagram.count) 字节")
            }
            let separatePlain = AESBlock.decrypt(
                key: psk, block: Data(datagram.prefix(16)))
            serverSessionID = Data(separatePlain.prefix(8))
            packetID = Self.readUInt64BE(Data(separatePlain.dropFirst(8)))
            let subkey = Shadowsocks2022.sessionSubkey(
                psk: psk, salt: serverSessionID, keyLength: method.keyLength)
            let nonce = Data(separatePlain.dropFirst(4))
            mainHeader = try Shadowsocks2022.aeadOpen(
                Data(datagram.dropFirst(16)), method: method, key: subkey,
                nonce: nonce, what: "UDP 响应")
        }

        // 主头：type(1) + timestamp(8) + client session ID(8) +
        // padding length(2) + padding + 地址头 + 载荷。
        guard mainHeader.count >= 1 + 8 + 8 + 2 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss 2022 UDP 响应主头过短")
        }
        let bytes = [UInt8](mainHeader)
        guard bytes[0] == 1 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss 2022 UDP 响应 type 不符：\(bytes[0])")
        }
        try Shadowsocks2022.validateTimestamp(
            Data(mainHeader.dropFirst(1).prefix(8)), now: now)
        let echoedClientSession = Data(mainHeader.dropFirst(9).prefix(8))
        guard echoedClientSession == clientSessionID else {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss 2022 UDP 响应 client session ID 回显不符")
        }
        let paddingLength = (Int(bytes[17]) << 8) | Int(bytes[18])
        guard paddingLength <= 900,
              mainHeader.count >= 19 + paddingLength else {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss 2022 UDP 响应 padding 长度非法：\(paddingLength)")
        }
        let rest = Data(mainHeader.dropFirst(19 + paddingLength))
        let addressLength = try ProxyAddress.encodedLength(rest)
        guard rest.count >= addressLength else {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss 2022 UDP 响应地址头截断")
        }

        // 全部校验通过后才更新重放窗口（规范要求）。
        lock.lock()
        var window = serverWindows[serverSessionID] ?? ReplayWindow()
        let accepted = window.checkAndRecord(packetID)
        if accepted { serverWindows[serverSessionID] = window }
        lock.unlock()
        guard accepted else {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss 2022 UDP 响应 packet ID 重放或超出窗口：\(packetID)")
        }
        return (Data(rest.prefix(addressLength)),
                Data(rest.dropFirst(addressLength)))
    }

    private static func uint64BE(_ value: UInt64) -> Data {
        Data((0..<8).reversed().map { UInt8((value >> (8 * $0)) & 0xFF) })
    }

    private static func readUInt64BE(_ data: Data) -> UInt64 {
        var value: UInt64 = 0
        for byte in data { value = (value << 8) | UInt64(byte) }
        return value
    }
}

/// 滑动窗口重放过滤（WireGuard 风格，窗口 1024 个 packet ID）。
struct ReplayWindow {
    private var highest: UInt64?
    private var seen: Set<UInt64> = []
    private static let windowSize: UInt64 = 1024

    /// 返回是否接受（未见过且在窗口内）；接受时记录。
    mutating func checkAndRecord(_ packetID: UInt64) -> Bool {
        guard let currentHighest = highest else {
            highest = packetID
            seen = [packetID]
            return true
        }
        if packetID > currentHighest {
            highest = packetID
            seen.insert(packetID)
            // 清理滑出窗口的旧 ID，防集合无限增长。
            if packetID >= Self.windowSize {
                let floor = packetID - Self.windowSize
                seen = seen.filter { $0 > floor }
            }
            return true
        }
        if currentHighest - packetID >= Self.windowSize { return false }
        if seen.contains(packetID) { return false }
        seen.insert(packetID)
        return true
    }
}

// MARK: - simple-obfs plugin（http / tls 模式）

/// ss plugin 解析结果：simple-obfs http/tls、v2ray-plugin
/// websocket（tls/host/path/mux）；其余插件/模式
/// 明确报错，不静默忽略。v2ray-plugin 服务端恒按
/// Mux.Cool 解帧（真实服务端实测，见
/// docs/interop-testing.md），故 Swift 回退路径同样
/// 恒封装 Mux.Cool 单会话，mux 取值不影响线格式
/// （mux>1 的多连接共享池仅 Rust 路径有，Swift 每
/// 连接一条 WS，语义等价、只是不共享）。SIP003
/// 插件为 TCP 隧道，UDP 按 tcp_only 直连节点端口
/// （Rust 路径已实测；Swift UDP 路径明确报错，
/// 见 UDPRelay）。
enum ShadowsocksPlugin {
    case obfs(mode: String, host: String)
    case v2rayWebSocket(tls: Bool, host: String, path: String)

    /// 从节点 options 解析插件。无插件返回 nil。
    /// 支持两种写法：
    /// - Surge 风格：obfs=http|tls, obfs-host=example.com
    /// - SIP003 URI 风格：plugin=obfs-local / obfs / simple-obfs，
    ///   plugin-opts=obfs=http;obfs-host=example.com
    static func parse(node: ProxyNode) throws -> ShadowsocksPlugin? {
        if let mode = node.option("obfs"), !mode.isEmpty {
            return try makeObfs(mode: mode, host: node.option("obfs-host"),
                                node: node)
        }
        guard let plugin = node.option("plugin"), !plugin.isEmpty else {
            return nil
        }
        // plugin 值本身可能带参数：obfs-local;obfs=http;obfs-host=x
        // SIP003 选项以分号分隔，特殊字符反斜杠转义。
        var parts = splitPluginOpts(plugin)
        let name = parts.removeFirst().lowercased()
        var opts: [String: String] = [:]
        var flags: Set<String> = []
        func absorb(_ list: [String]) {
            for part in list {
                if let eq = part.firstIndex(of: "=") {
                    opts[String(part[..<eq]).lowercased()] =
                        String(part[part.index(after: eq)...])
                } else if !part.isEmpty {
                    flags.insert(part.lowercased())
                }
            }
        }
        absorb(parts)
        if let pluginOpts = node.option("plugin-opts") {
            absorb(splitPluginOpts(pluginOpts))
        }
        switch name {
        case "obfs-local", "obfs", "simple-obfs":
            return try makeObfs(mode: opts["obfs"] ?? "http",
                                host: opts["obfs-host"] ?? opts["host"],
                                node: node)
        case "v2ray-plugin", "v2ray":
            return try makeV2ray(opts: opts, flags: flags, node: node)
        default:
            throw Upstream.UpstreamError.badNode(
                "ss plugin \(name) 未实现（节点 \(node.name)，"
                + "支持 simple-obfs http/tls、v2ray-plugin websocket）")
        }
    }

    /// SIP003 选项切分：分号分隔，\; \= \\ 转义。
    static func splitPluginOpts(_ raw: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var escaped = false
        for character in raw {
            if escaped {
                current.append(character)
                escaped = false
            } else if character == "\\" {
                escaped = true
            } else if character == ";" {
                parts.append(current)
                current = ""
            } else {
                current.append(character)
            }
        }
        if escaped { current.append("\\") }
        parts.append(current)
        return parts
    }

    private static func makeV2ray(opts: [String: String],
                                  flags: Set<String>,
                                  node: ProxyNode) throws
        -> ShadowsocksPlugin {
        let mode = (opts["mode"] ?? "websocket").lowercased()
        guard mode == "websocket" || mode == "ws" else {
            throw Upstream.UpstreamError.badNode(
                "v2ray-plugin mode=\(mode) 未实现（节点 \(node.name)，"
                + "仅 websocket）")
        }
        if let mux = opts["mux"] {
            guard let value = Int(mux), value >= 0,
                  value <= 256 else {
                throw Upstream.UpstreamError.badNode(
                    "v2ray-plugin mux=\(mux) 无效（节点 "
                    + "\(node.name)，须为 0...256）")
            }
        }
        let tls = flags.contains("tls")
            || ["true", "1", "yes"].contains(
                (opts["tls"] ?? "").lowercased())
        let host = opts["host"] ?? node.host ?? ""
        guard !host.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) v2ray-plugin 缺少 host")
        }
        var path = opts["path"] ?? "/"
        if !path.hasPrefix("/") { path = "/" + path }
        return .v2rayWebSocket(tls: tls, host: host, path: path)
    }

    /// v2ray-plugin 是否需要 TLS 传输（dial 时决定）。
    var requiresTLS: Bool {
        if case .v2rayWebSocket(let tls, _, _) = self { return tls }
        return false
    }

    var tlsServerName: String? {
        if case .v2rayWebSocket(true, let host, _) = self {
            return host
        }
        return nil
    }

    private static func makeObfs(mode: String, host: String?,
                                 node: ProxyNode) throws -> ShadowsocksPlugin {
        let normalized = mode.lowercased()
        guard normalized == "http" || normalized == "tls" else {
            throw Upstream.UpstreamError.badNode(
                "ss obfs 模式 \(mode) 未实现（节点 \(node.name)，支持 http/tls）")
        }
        let effectiveHost = host.flatMap {
            $0.isEmpty ? nil : $0
        } ?? (node.host ?? "")
        guard !effectiveHost.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) obfs 缺少 obfs-host")
        }
        return .obfs(mode: normalized, host: effectiveHost)
    }

    /// 把插件包装到传输流上（v2ray 需 WS 握手，异步）。
    func wrap(_ base: any ByteStream) async throws -> any ByteStream {
        switch self {
        case .obfs(let mode, let host):
            return ObfsStream(base: base, mode: mode, host: host)
        case .v2rayWebSocket(_, let host, let path):
            let ws = try await WebSocketStream.handshake(
                over: base, path: path,
                headers: [("Host", host)], defaultHost: host)
            return V2rayMuxStream(base: ws)
        }
    }
}

/// simple-obfs 客户端流：
/// - http：首包前加 HTTP Upgrade 请求头，首个响应剥离到 \r\n\r\n，
///   之后裸字节流。
/// - tls：首包数据装进伪造 ClientHello 的 session ticket 扩展
///   （SNI = obfs-host），之后数据装 TLS application data 记录；
///   接收侧剥离服务端伪造 ServerHello 等握手/CCS 记录，
///   application data 记录载荷即数据。
/// Rust 路径已与真实 obfs-server/v2ray-plugin 服务端
/// 互通实测（docs/interop-testing.md）；Swift 回退路径
/// 按同一线格式实现并有单元测试覆盖编解码，Swift
/// 本身未在真机/真实服务端验证。
final class ObfsStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let mode: String
    private let host: String
    private let sendMutex = AsyncMutex()
    private var sentFirst = false

    private let lock = NSLock()
    private var wireBuffer: [UInt8] = []
    private var plainBuffer = Data()
    private var strippedResponseHeader = false
    private var sawEOF = false

    init(base: any ByteStream, mode: String, host: String) {
        self.base = base
        self.mode = mode
        self.host = host
    }

    // MARK: 发送

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        let data = Data(data)
        try await sendMutex.withLock { [self] in
            if mode == "http" {
                if !sentFirst {
                    sentFirst = true
                    try await base.send(Self.httpRequestHeader(host: host) + data)
                } else {
                    try await base.send(data)
                }
                return
            }
            // tls 模式
            if !sentFirst {
                sentFirst = true
                // session ticket 扩展承载首包（上限取 16 KiB，
                // 超出部分紧随 ClientHello 以 appdata 记录发出）。
                let ticketCapacity = 16 * 1024
                let ticketPayload = Data(data.prefix(ticketCapacity))
                var wire = Self.clientHello(host: host, ticket: ticketPayload)
                if data.count > ticketCapacity {
                    wire += Self.appDataRecords(Data(data.dropFirst(ticketCapacity)))
                }
                try await base.send(wire)
            } else {
                try await base.send(Self.appDataRecords(data))
            }
        }
    }

    static func httpRequestHeader(host: String) -> Data {
        let key = ProxyRandom.bytes(16).base64EncodedString()
        let header = "GET / HTTP/1.1\r\n"
            + "Host: \(host)\r\n"
            + "User-Agent: Mozilla/5.0 (iPhone; CPU iPhone OS 17_0 like Mac OS X) "
            + "AppleWebKit/605.1.15 (KHTML, like Gecko) Version/17.0 Mobile/15E148 Safari/604.1\r\n"
            + "Upgrade: websocket\r\n"
            + "Connection: Upgrade\r\n"
            + "Sec-WebSocket-Key: \(key)\r\n"
            + "Sec-WebSocket-Version: 13\r\n"
            + "\r\n"
        return Data(header.utf8)
    }

    /// 伪造 ClientHello：标准结构，SNI 扩展 + session ticket 扩展
    /// （ticket 内容即首包数据，服务端从中取出）。
    static func clientHello(host: String, ticket: Data) -> Data {
        var body = Data([0x03, 0x03])                 // client version
        body += ProxyRandom.bytes(32)                  // random
        body.append(32)                                // session id 长度
        body += ProxyRandom.bytes(32)
        let cipherSuites: [UInt16] = [
            0xC02C, 0xC030, 0xC02B, 0xC02F, 0xCCA9, 0xCCA8,
            0xC013, 0xC014, 0x009C, 0x009D, 0x002F, 0x0035,
        ]
        body.append(UInt8((cipherSuites.count * 2) >> 8))
        body.append(UInt8((cipherSuites.count * 2) & 0xFF))
        for suite in cipherSuites {
            body.append(UInt8(suite >> 8))
            body.append(UInt8(suite & 0xFF))
        }
        body.append(1)                                 // compression 方法数
        body.append(0)                                 // null compression

        var extensions = Data()
        // SNI 扩展（0x0000）
        let hostBytes = [UInt8](host.utf8)
        var sni = Data()
        let listLength = hostBytes.count + 3
        sni.append(UInt8(listLength >> 8)); sni.append(UInt8(listLength & 0xFF))
        sni.append(0)                                  // host_name 类型
        sni.append(UInt8(hostBytes.count >> 8))
        sni.append(UInt8(hostBytes.count & 0xFF))
        sni += Data(hostBytes)
        extensions += tlsExtension(type: 0x0000, data: sni)
        // session ticket 扩展（0x0023）：承载首包数据
        extensions += tlsExtension(type: 0x0023, data: ticket)
        // supported groups / ec point formats（拟真，可选）
        extensions += tlsExtension(type: 0x000A,
                                data: Data([0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18]))
        extensions += tlsExtension(type: 0x000B, data: Data([0x01, 0x00]))

        body.append(UInt8(extensions.count >> 8))
        body.append(UInt8(extensions.count & 0xFF))
        body += extensions

        var handshake = Data([0x01])                   // ClientHello
        handshake.append(UInt8((body.count >> 16) & 0xFF))
        handshake.append(UInt8((body.count >> 8) & 0xFF))
        handshake.append(UInt8(body.count & 0xFF))
        handshake += body

        var record = Data([0x16, 0x03, 0x01])
        record.append(UInt8(handshake.count >> 8))
        record.append(UInt8(handshake.count & 0xFF))
        record += handshake
        return record
    }

    private static func tlsExtension(type: UInt16, data: Data) -> Data {
        var out = Data([UInt8(type >> 8), UInt8(type & 0xFF),
                        UInt8(data.count >> 8), UInt8(data.count & 0xFF)])
        out += data
        return out
    }

    /// TLS application data 记录封装（单记录上限 16384）。
    static func appDataRecords(_ data: Data) -> Data {
        var out = Data()
        var offset = 0
        let data = Data(data)
        while offset < data.count {
            let n = min(16384, data.count - offset)
            out += Data([0x17, 0x03, 0x03, UInt8(n >> 8), UInt8(n & 0xFF)])
            out += Data(data[offset..<(offset + n)])
            offset += n
        }
        return out
    }

    // MARK: 接收

    func receive() async throws -> Data? {
        while true {
            let step = try withStateLock { () -> (plain: Data?, progressed: Bool,
                                                  eof: Bool, buffered: Int) in
                if !plainBuffer.isEmpty {
                    let out = plainBuffer
                    plainBuffer = Data()
                    return (out, false, sawEOF, wireBuffer.count)
                }
                let progressed = try decryptStepLocked()
                return (nil, progressed, sawEOF, wireBuffer.count)
            }
            if let plain = step.plain { return plain }
            if step.progressed { continue }
            if step.eof {
                if step.buffered == 0 { return nil }
                throw Upstream.UpstreamError.handshakeFailed(
                    "obfs 连接被截断（残留 \(step.buffered) 字节）")
            }
            if let chunk = try await base.receive() {
                withStateLock { wireBuffer += [UInt8](chunk) }
            } else {
                withStateLock { sawEOF = true }
            }
        }
    }

    private func withStateLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// 推进接收解帧。调用方须持有 lock。
    private func decryptStepLocked() throws -> Bool {
        if mode == "http" {
            if strippedResponseHeader {
                guard !wireBuffer.isEmpty else { return false }
                plainBuffer = Data(wireBuffer)
                wireBuffer = []
                return true
            }
            // 等响应头结束；同包多余字节是数据。
            let separator: [UInt8] = [0x0D, 0x0A, 0x0D, 0x0A]
            guard let end = Self.find(separator, in: wireBuffer) else {
                if wireBuffer.count > 64 * 1024 {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "obfs http 响应头过大")
                }
                return false
            }
            let head = String(decoding: wireBuffer[..<end], as: UTF8.self)
            guard head.hasPrefix("HTTP/") else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "obfs http 响应头不符：\(head.prefix(40))")
            }
            wireBuffer.removeFirst(end + separator.count)
            strippedResponseHeader = true
            return true
        }

        // tls 模式：按 TLS 记录解帧，握手/CCS 记录剥离，
        // application data 载荷交付，alert 视为关闭/错误。
        guard wireBuffer.count >= 5 else { return false }
        let type = wireBuffer[0]
        let length = (Int(wireBuffer[3]) << 8) | Int(wireBuffer[4])
        guard length <= 18432 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "obfs tls 记录过大：\(length)")
        }
        guard wireBuffer.count >= 5 + length else { return false }
        let payload = Array(wireBuffer[5..<(5 + length)])
        wireBuffer.removeFirst(5 + length)
        switch type {
        case 0x17:   // application data
            if !payload.isEmpty { plainBuffer += Data(payload) }
            return true
        case 0x16, 0x14:   // handshake / change cipher spec：伪造握手，剥离
            return true
        case 0x15:   // alert
            throw Upstream.UpstreamError.handshakeFailed(
                "obfs tls 收到 alert 记录")
        default:
            throw Upstream.UpstreamError.handshakeFailed(
                "obfs tls 未知记录类型：\(type)")
        }
    }

    private static func find(_ needle: [UInt8], in haystack: [UInt8]) -> Int? {
        guard haystack.count >= needle.count else { return nil }
        for i in 0...(haystack.count - needle.count) {
            if Array(haystack[i..<(i + needle.count)]) == needle { return i }
        }
        return nil
    }

    func cancel() { base.cancel() }

    func closeWrite() async {
        try? await sendMutex.withLock { [self] in
            await base.closeWrite()
        }
    }
}

/// v2ray-plugin Mux.Cool 单会话封装（session id=1）：
/// 首帧 New（目标 127.0.0.1:0，服务端转发到 ss
/// 后端不看目标），后续 Keep，closeWrite 发 End。
/// 帧格式：[2B meta len][meta][2B data len][data]
/// （option bit0 置位时带数据段）。与 Rust
/// shadowsocks.rs MuxState 同线格式（真实
/// v2ray-plugin 服务端实测互通的是 Rust 路径）。
final class V2rayMuxStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let sendMutex = AsyncMutex()
    private var sentNew = false
    private var sentEnd = false

    private let lock = NSLock()
    private var wireBuffer: [UInt8] = []
    private var plainBuffer = Data()
    private var ended = false
    private var sawEOF = false

    init(base: any ByteStream) {
        self.base = base
    }

    /// 一帧 Mux.Cool（status 1=New/2=Keep/3=End）。
    static func frame(status: UInt8, data: Data?) -> Data {
        var meta: [UInt8] = [0, 1, status,
                             data == nil ? 0 : 1]
        if status == 1 {
            // network=TCP(1)、port=0、addrType=IPv4(1)、
            // 127.0.0.1（服务端不看目标）。
            meta += [0x01, 0x00, 0x00, 0x01, 127, 0, 0, 1]
        }
        var out = Data([UInt8(meta.count >> 8),
                        UInt8(meta.count & 0xFF)])
        out += Data(meta)
        if let data {
            out += Data([UInt8(data.count >> 8),
                         UInt8(data.count & 0xFF)])
            out += data
        }
        return out
    }

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        let data = Data(data)
        try await sendMutex.withLock { [self] in
            guard !sentEnd else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "v2ray mux 会话已结束")
            }
            // 数据段长度 u16，分片封顶 16 KiB 守内存。
            var offset = 0
            var wire = Data()
            while offset < data.count {
                let n = min(16 * 1024, data.count - offset)
                let chunk = Data(
                    data[offset..<(offset + n)])
                wire += Self.frame(
                    status: sentNew ? 2 : 1, data: chunk)
                sentNew = true
                offset += n
            }
            try await base.send(wire)
        }
    }

    func receive() async throws -> Data? {
        while true {
            let step = try withStateLock {
                () -> (plain: Data?, progressed: Bool,
                       done: Bool, buffered: Int) in
                if !plainBuffer.isEmpty {
                    let out = plainBuffer
                    plainBuffer = Data()
                    return (out, false, false,
                            wireBuffer.count)
                }
                if ended {
                    return (nil, false, true,
                            wireBuffer.count)
                }
                let progressed = try decodeStepLocked()
                return (nil, progressed,
                        ended && plainBuffer.isEmpty,
                        wireBuffer.count)
            }
            if let plain = step.plain { return plain }
            if step.progressed { continue }
            if step.done { return nil }
            let eof = withStateLock { sawEOF }
            if eof {
                if step.buffered == 0 { return nil }
                throw Upstream.UpstreamError.handshakeFailed(
                    "v2ray mux 连接被截断（残留 "
                    + "\(step.buffered) 字节）")
            }
            if let chunk = try await base.receive() {
                withStateLock {
                    wireBuffer += [UInt8](chunk)
                }
            } else {
                withStateLock { sawEOF = true }
            }
        }
    }

    private func withStateLock<T>(
        _ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// 推进一帧解码。调用方须持有 lock。
    private func decodeStepLocked() throws -> Bool {
        guard wireBuffer.count >= 2 else { return false }
        let metaLength = (Int(wireBuffer[0]) << 8)
            | Int(wireBuffer[1])
        guard metaLength >= 4, metaLength <= 1024 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "v2ray mux meta 长度非法：\(metaLength)")
        }
        guard wireBuffer.count >= 2 + metaLength else {
            return false
        }
        let status = wireBuffer[2 + 2]
        let option = wireBuffer[2 + 3]
        var pos = 2 + metaLength
        var dataLength = 0
        if option & 0x01 != 0 {
            guard wireBuffer.count >= pos + 2 else {
                return false
            }
            dataLength = (Int(wireBuffer[pos]) << 8)
                | Int(wireBuffer[pos + 1])
            pos += 2
            guard wireBuffer.count >= pos + dataLength
            else { return false }
        }
        let payload = Data(
            wireBuffer[pos..<(pos + dataLength)])
        wireBuffer.removeFirst(pos + dataLength)
        switch status {
        case 1, 2:   // New / Keep：数据交付
            if !payload.isEmpty {
                plainBuffer += payload
            }
        case 3:      // End
            ended = true
            wireBuffer = []
        case 4:      // KeepAlive：忽略
            break
        default:
            throw Upstream.UpstreamError.handshakeFailed(
                "v2ray mux status 未知：\(status)")
        }
        return true
    }

    func cancel() { base.cancel() }

    func closeWrite() async {
        try? await sendMutex.withLock { [self] in
            if sentNew, !sentEnd {
                sentEnd = true
                try? await base.send(
                    Self.frame(status: 3, data: nil))
            }
            await base.closeWrite()
        }
    }
}
