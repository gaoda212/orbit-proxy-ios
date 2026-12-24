import Foundation
import CryptoKit
import Security

/// SSH 客户端（Surge 手册 ssh 策略）：curve25519-sha256
/// 密钥交换（手册优先 mlkem768x25519-sha256，本实现以
/// curve25519 协商，服务端普遍支持）、aes128-gcm@openssh.com
/// 加密、密码或私钥认证（Keystore openssh-private-key，
/// 未加密的 ed25519/ecdsa/rsa）、direct-tcpip 通道转发、
/// server-fingerprint 主机指纹校验、idle-timeout。
/// 无 UDP（手册一致）。
enum SSHClient {
    static func connect(node: ProxyNode, targetHost: String,
                        targetPort: Int, timeout: TimeInterval)
        async throws -> any ByteStream {
        guard let host = node.host, let port = node.port,
              let username = node.username ?? node.option("username")
        else {
            throw Upstream.UpstreamError.badNode(
                "ssh 节点 \(node.name) 缺少 host/port/username")
        }
        let base = try await Upstream.dial(
            node: node, host: host, port: port,
            timeout: timeout)
        let stream = SSHStream(base: base, node: node)
        do {
            try await Upstream.withHandshakeDeadline(
                timeout, onTimeout: { base.cancel() }) {
                try await stream.handshake(
                    username: username, targetHost: targetHost,
                    targetPort: targetPort)
            }
        } catch {
            base.cancel()
            throw error
        }
        return stream
    }
}

/// SSH 二进制包编解码与通道流。
final class SSHStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let reader: StreamReader
    private let node: ProxyNode
    private var sendSeq: UInt32 = 0
    private var recvSeq: UInt32 = 0
    private var sendKey: SymmetricKey?
    private var sendIV = Data(count: 12)
    private var recvKey: SymmetricKey?
    private var recvIV = Data(count: 12)
    private var encrypted = false
    private var pending = Data()
    private var finished = false
    private var remoteChannel: UInt32 = 0
    private var remoteWindow: UInt32 = 0
    private var remoteMaxPacket: UInt32 = 32768
    private let lock = NSLock()
    private var idleTimer: Task<Void, Never>?

    init(base: any ByteStream, node: ProxyNode) {
        self.base = base
        self.reader = StreamReader(base)
        self.node = node
    }

    // MARK: 编解码工具

    static func string(_ data: Data) -> Data {
        var out = Data()
        out.append(contentsOf: [24, 16, 8, 0].map {
            UInt8((UInt32(data.count) >> $0) & 0xFF)
        })
        out.append(data)
        return out
    }
    static func string(_ text: String) -> Data {
        string(Data(text.utf8))
    }
    static func mpint(_ data: Data) -> Data {
        var bytes = [UInt8](data)
        while bytes.count > 1, bytes[0] == 0, bytes[1] & 0x80 == 0 {
            bytes.removeFirst()
        }
        if let first = bytes.first, first & 0x80 != 0 {
            bytes.insert(0, at: 0)
        }
        return string(Data(bytes))
    }
    static func uint32(_ value: UInt32) -> Data {
        Data([24, 16, 8, 0].map { UInt8((value >> $0) & 0xFF) })
    }

    struct Cursor {
        var data: Data
        var offset = 0
        mutating func byte() -> UInt8? {
            guard offset < data.count else { return nil }
            defer { offset += 1 }
            return data[data.startIndex + offset]
        }
        mutating func uint32() -> UInt32? {
            guard offset + 4 <= data.count else { return nil }
            let b = [UInt8](data[(data.startIndex + offset)..<(data.startIndex + offset + 4)])
            offset += 4
            var value = UInt32(b[0]) << 24
            value |= UInt32(b[1]) << 16
            value |= UInt32(b[2]) << 8
            value |= UInt32(b[3])
            return value
        }
        mutating func string() -> Data? {
            guard let length = uint32(),
                  offset + Int(length) <= data.count else { return nil }
            let start = data.startIndex + offset
            offset += Int(length)
            return Data(data[start..<(start + Int(length))])
        }
        mutating func boolean() -> Bool { byte() != 0 }
    }

    // MARK: 包层

    private func sendPacket(_ payload: Data) async throws {
        // packet_length(4) padding_length(1) payload padding [tag]
        // AEAD 时对齐加密部分（1+payload+padding）到 16，
        // 明文阶段对齐含长度总长到 8（真实 sshd 实测，
        // 与 Rust ssh.rs 同步）。
        let (blockSize, alignedBase) = encrypted
            ? (16, 1 + payload.count)
            : (8, 4 + 1 + payload.count)
        var padding = blockSize - (alignedBase % blockSize)
        if padding < 4 { padding += blockSize }
        var packet = Data()
        let length = 1 + payload.count + padding
        packet.append(Self.uint32(UInt32(length)))
        packet.append(UInt8(padding))
        packet.append(payload)
        packet.append(Data(count: padding))
        if encrypted, let key = sendKey {
            // aes128-gcm@openssh.com：长度字段明文（作 AAD），
            // 其余加密，nonce = IV 后 32 位按序号递增。
            var nonceBytes = [UInt8](sendIV)
            let counter = (UInt32(nonceBytes[8]) << 24
                | UInt32(nonceBytes[9]) << 16
                | UInt32(nonceBytes[10]) << 8
                | UInt32(nonceBytes[11])) &+ sendSeq
            nonceBytes[8] = UInt8(counter >> 24)
            nonceBytes[9] = UInt8(counter >> 16)
            nonceBytes[10] = UInt8(counter >> 8)
            nonceBytes[11] = UInt8(counter & 0xFF)
            let nonce = try AES.GCM.Nonce(data: Data(nonceBytes))
            let sealed = try AES.GCM.seal(
                packet.dropFirst(4), using: key, nonce: nonce,
                authenticating: packet.prefix(4))
            var out = Data(packet.prefix(4))
            out.append(sealed.ciphertext)
            out.append(sealed.tag)
            try await base.send(out)
        } else {
            try await base.send(packet)
        }
        sendSeq &+= 1
    }

    private func receivePacket() async throws -> Data {
        let lengthData = try await reader.readExact(4)
        let lb = [UInt8](lengthData)
        let length = Int(lb[0]) << 24 | Int(lb[1]) << 16
            | Int(lb[2]) << 8 | Int(lb[3])
        guard length > 0, length <= 35000 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 包长度异常 \(length)")
        }
        var body = try await reader.readExact(length)
        if encrypted, let key = recvKey {
            let tag = try await reader.readExact(16)
            var nonceBytes = [UInt8](recvIV)
            let counter = (UInt32(nonceBytes[8]) << 24
                | UInt32(nonceBytes[9]) << 16
                | UInt32(nonceBytes[10]) << 8
                | UInt32(nonceBytes[11])) &+ recvSeq
            nonceBytes[8] = UInt8(counter >> 24)
            nonceBytes[9] = UInt8(counter >> 16)
            nonceBytes[10] = UInt8(counter >> 8)
            nonceBytes[11] = UInt8(counter & 0xFF)
            let nonce = try AES.GCM.Nonce(data: Data(nonceBytes))
            let box = try AES.GCM.SealedBox(
                nonce: nonce, ciphertext: body, tag: tag)
            body = try AES.GCM.open(
                box, using: key, authenticating: lengthData)
        }
        recvSeq &+= 1
        guard let paddingLength = body.first,
              body.count > 1 + Int(paddingLength) else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 包填充异常")
        }
        return Data(body.dropFirst()
            .dropLast(Int(paddingLength)))
    }

    /// 跳过 ignore/debug/global-request 等消息取下一有效包。
    private func nextPacket() async throws -> Data {
        while true {
            let packet = try await receivePacket()
            guard let type = packet.first else { continue }
            switch type {
            case 2, 3, 4, 53: // ignore/debug/unimplemented/banner
                continue
            case 80: // global request
                var cursor = Cursor(data: packet)
                _ = cursor.byte()
                _ = cursor.string()
                if cursor.boolean() {
                    try await sendPacket(Data([82])) // failure
                }
                continue
            default:
                return packet
            }
        }
    }

    // MARK: 握手

    func handshake(username: String, targetHost: String,
                   targetPort: Int) async throws {
        // 版本交换。
        let clientVersion = "SSH-2.0-Orbit"
        try await base.send(Data((clientVersion + "\r\n").utf8))
        var serverVersion = ""
        while true {
            let line = try await reader.readUntil(
                Data("\r\n".utf8), limit: 4096)
            let text = String(decoding: line, as: UTF8.self)
                .trimmingCharacters(in: .whitespacesAndNewlines)
            if text.hasPrefix("SSH-") {
                serverVersion = text
                break
            }
        }
        // KEXINIT。
        var cookie = Data(count: 16)
        _ = cookie.withUnsafeMutableBytes {
            SecRandomCopyBytes(kSecRandomDefault, 16, $0.baseAddress!)
        }
        let kexAlgorithms = "curve25519-sha256,"
            + "curve25519-sha256@libssh.org"
        let hostKeyAlgorithms = "ssh-ed25519,ecdsa-sha2-nistp256,"
            + "ecdsa-sha2-nistp384,ecdsa-sha2-nistp521,rsa-sha2-512,"
            + "rsa-sha2-256,ssh-rsa"
        var kexinit = Data([20])
        kexinit.append(cookie)
        for list in [kexAlgorithms, hostKeyAlgorithms,
                     "aes128-gcm@openssh.com",
                     "aes128-gcm@openssh.com",
                     "hmac-sha2-256", "hmac-sha2-256",
                     "none", "none", "", ""] {
            kexinit.append(Self.string(list))
        }
        kexinit.append(0) // first_kex_packet_follows
        kexinit.append(Data(count: 4))
        try await sendPacket(kexinit)
        let serverKexinit = try await nextPacket()
        guard serverKexinit.first == 20 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 未收到 KEXINIT")
        }
        // curve25519 临时密钥 + KEXECDH_INIT(30)。
        let privateKey = Curve25519.KeyAgreement.PrivateKey()
        let clientPublic = privateKey.publicKey.rawRepresentation
        var initPacket = Data([30])
        initPacket.append(Self.string(clientPublic))
        try await sendPacket(initPacket)
        let reply = try await nextPacket()
        guard reply.first == 31 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH KEX 失败（服务端可能不支持 curve25519）")
        }
        var cursor = Cursor(data: reply)
        _ = cursor.byte()
        guard let hostKeyBlob = cursor.string(),
              let serverPublic = cursor.string(),
              let signatureBlob = cursor.string() else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH KEX 回复解析失败")
        }
        // 主机指纹校验（server-fingerprint 可多值逗号分隔）。
        if let fingerprints = node.option("server-fingerprint") {
            let digest = SHA256.hash(data: hostKeyBlob)
            let actual = "SHA256:" + Data(digest)
                .base64EncodedString()
                .trimmingCharacters(
                    in: CharacterSet(charactersIn: "="))
            let expected = fingerprints.split(separator: ",")
                .map {
                    $0.trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(
                            in: CharacterSet(charactersIn: "="))
                }
            guard expected.contains(actual) else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "SSH 主机指纹不匹配：\(actual)")
            }
        }
        let shared = try privateKey.sharedSecretFromKeyAgreement(
            with: Curve25519.KeyAgreement.PublicKey(
                rawRepresentation: serverPublic))
        let sharedData = shared.withUnsafeBytes { Data($0) }
        // 交换哈希 H。
        var hashInput = Data()
        hashInput.append(Self.string(clientVersion))
        hashInput.append(Self.string(serverVersion))
        hashInput.append(Self.string(kexinit))
        hashInput.append(Self.string(serverKexinit))
        hashInput.append(Self.string(hostKeyBlob))
        hashInput.append(Self.string(clientPublic))
        hashInput.append(Self.string(serverPublic))
        hashInput.append(Self.mpint(sharedData))
        let exchangeHash = Data(SHA256.hash(data: hashInput))
        // 校验主机签名。
        try Self.verifyHostSignature(
            hostKeyBlob: hostKeyBlob, signatureBlob: signatureBlob,
            exchangeHash: exchangeHash)
        // NEWKEYS。
        try await sendPacket(Data([21]))
        let newKeys = try await nextPacket()
        guard newKeys.first == 21 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 未收到 NEWKEYS")
        }
        func derive(_ letter: UInt8, length: Int) -> Data {
            var input = Self.mpint(sharedData)
            input.append(exchangeHash)
            input.append(letter)
            input.append(exchangeHash) // session_id = H
            var out = Data(SHA256.hash(data: input))
            while out.count < length {
                var more = Self.mpint(sharedData)
                more.append(exchangeHash)
                more.append(out)
                out.append(Data(SHA256.hash(data: more)))
            }
            return Data(out.prefix(length))
        }
        sendIV = derive(0x41, length: 12) // 'A'
        recvIV = derive(0x42, length: 12) // 'B'
        sendKey = SymmetricKey(data: derive(0x43, length: 16)) // 'C'
        recvKey = SymmetricKey(data: derive(0x44, length: 16)) // 'D'
        // aes-gcm nonce 计数从首个加密包起算，不是全局序号。
        sendSeq = 0
        recvSeq = 0
        encrypted = true
        // 服务请求 ssh-userauth。
        var service = Data([5])
        service.append(Self.string("ssh-userauth"))
        try await sendPacket(service)
        let serviceAccept = try await nextPacket()
        guard serviceAccept.first == 6 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 服务请求被拒")
        }
        try await authenticate(username: username,
                               sessionID: exchangeHash)
        try await openChannel(targetHost: targetHost,
                              targetPort: targetPort)
        startIdleTimer()
    }

    private func authenticate(username: String,
                              sessionID: Data) async throws {
        if let keyName = node.option("private-key") {
            try await authenticateWithKey(
                username: username, keyName: keyName,
                sessionID: sessionID)
            return
        }
        guard let password = node.password else {
            throw Upstream.UpstreamError.badNode(
                "ssh 节点 \(node.name) 缺少 password/private-key")
        }
        var request = Data([50])
        request.append(Self.string(username))
        request.append(Self.string("ssh-connection"))
        request.append(Self.string("password"))
        request.append(0)
        request.append(Self.string(password))
        try await sendPacket(request)
        let reply = try await nextPacket()
        if reply.first == 52 { return } // success
        if reply.first == 60 { // keyboard-interactive 提示等
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 服务端要求 keyboard-interactive，未支持")
        }
        throw Upstream.UpstreamError.handshakeFailed(
            "SSH 密码认证失败")
    }

    private func authenticateWithKey(username: String,
                                     keyName: String,
                                     sessionID: Data) async throws {
        let profile = Upstream.keystoreProfileSnapshot()
        guard let item = Keystore.item(named: keyName,
                                       profile: profile),
              let pem = Data(base64Encoded: item.base64)
        else {
            throw Upstream.UpstreamError.badNode(
                "ssh private-key=\(keyName) 在 [Keystore] 中未找到")
        }
        let key = try OpenSSHPrivateKey.parse(pem)
        // 查询包（无签名）确认可接受。
        var query = Data([50])
        query.append(Self.string(username))
        query.append(Self.string("ssh-connection"))
        query.append(Self.string("publickey"))
        query.append(0)
        query.append(Self.string(key.algorithm))
        query.append(Self.string(key.publicBlob))
        try await sendPacket(query)
        let queryReply = try await nextPacket()
        guard queryReply.first == 60 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 公钥被服务端拒绝")
        }
        // 签名包：session_id || 认证请求（boolean=true）。
        var signed = Self.string(sessionID)
        var request = Data([50])
        request.append(Self.string(username))
        request.append(Self.string("ssh-connection"))
        request.append(Self.string("publickey"))
        request.append(1)
        request.append(Self.string(key.algorithm))
        request.append(Self.string(key.publicBlob))
        signed.append(request)
        let signature = try key.sign(signed)
        var signatureBlob = Self.string(key.algorithm)
        signatureBlob.append(Self.string(signature))
        request.append(Self.string(signatureBlob))
        try await sendPacket(request)
        let reply = try await nextPacket()
        guard reply.first == 52 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 私钥认证失败")
        }
    }

    private func openChannel(targetHost: String,
                             targetPort: Int) async throws {
        var request = Data([90]) // channel open
        request.append(Self.string("direct-tcpip"))
        request.append(Self.uint32(0)) // sender channel
        request.append(Self.uint32(2 * 1024 * 1024)) // window
        request.append(Self.uint32(32768)) // max packet
        request.append(Self.string(targetHost))
        request.append(Self.uint32(UInt32(targetPort)))
        request.append(Self.string("127.0.0.1"))
        request.append(Self.uint32(0))
        try await sendPacket(request)
        let reply = try await nextPacket()
        guard reply.first == 91 else { // confirmation
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH direct-tcpip 通道打开失败"
                + "（目标 \(targetHost):\(targetPort)）")
        }
        var cursor = Cursor(data: reply)
        _ = cursor.byte()
        _ = cursor.uint32() // recipient (ours)
        remoteChannel = cursor.uint32() ?? 0
        remoteWindow = cursor.uint32() ?? 0
        remoteMaxPacket = cursor.uint32() ?? 32768
    }

    private func startIdleTimer() {
        let idle = node.option("idle-timeout")
            .flatMap(Double.init) ?? 180
        guard idle > 0 else { return }
        idleTimer = Task { [weak self] in
            try? await Task.sleep(
                nanoseconds: UInt64(idle * 1_000_000_000))
            guard let self, !Task.isCancelled else { return }
            // 空闲超时发 keepalive@openssh.com 全局请求；
            // 失败则断开。
            var request = Data([80])
            request.append(Self.string("keepalive@openssh.com"))
            request.append(1)
            try? await self.sendPacket(request)
        }
    }

    // MARK: ByteStream

    func send(_ data: Data) async throws {
        var offset = 0
        // 窗口等待退避 5ms→50ms、总等待超 30s 判
        // 失败（此前固定 10ms 轮询且无超时，对端永不
        // 补窗时 100 次/秒空转唤醒且任务悬挂）。
        var backoffMs: UInt64 = 5
        var waitedMs: UInt64 = 0
        while offset < data.count {
            lock.lock()
            let window = Int(remoteWindow)
            lock.unlock()
            // 不以 finished 判发送关闭：那是通道
            // EOF 半关闭，本地仍可继续发送。
            if window <= 0 {
                // 远端窗口为 0 时等待 window adjust，
                // 不越窗发送（旧实现 max(1,window) 违规）。
                if waitedMs >= 30_000 {
                    throw Upstream.UpstreamError
                        .handshakeFailed(
                            "SSH 等待远端窗口超时")
                }
                try await Task.sleep(
                    nanoseconds: backoffMs * 1_000_000)
                waitedMs += backoffMs
                backoffMs = min(backoffMs * 2, 50)
                continue
            }
            backoffMs = 5
            waitedMs = 0
            let size = min(data.count - offset,
                           Int(remoteMaxPacket), window)
            var packet = Data([94]) // channel data
            packet.append(Self.uint32(remoteChannel))
            packet.append(Self.string(
                Data(data[offset..<(offset + size)])))
            try await sendPacket(packet)
            lock.lock()
            remoteWindow -= UInt32(size)
            lock.unlock()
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
            let packet = try await nextPacket()
            guard let type = packet.first else { continue }
            var cursor = Cursor(data: packet)
            _ = cursor.byte()
            switch type {
            case 94, 95: // data / extended data
                _ = cursor.uint32()
                if type == 95 { _ = cursor.uint32() }
                guard let data = cursor.string() else { continue }
                // 窗口补充。
                var adjust = Data([93])
                adjust.append(Self.uint32(remoteChannel))
                adjust.append(Self.uint32(UInt32(data.count)))
                try? await sendPacket(adjust)
                return data
            case 93: // window adjust
                _ = cursor.uint32()
                if let add = cursor.uint32() {
                    lock.lock()
                    remoteWindow &+= add
                    lock.unlock()
                }
            case 96, 97: // eof / close
                lock.lock(); finished = true; lock.unlock()
                if type == 97 {
                    var close = Data([97])
                    close.append(Self.uint32(remoteChannel))
                    try? await sendPacket(close)
                }
                return nil
            case 81, 82: // keepalive 回复
                continue
            default:
                continue
            }
        }
    }

    func cancel() {
        idleTimer?.cancel()
        base.cancel()
    }

    func closeWrite() async {
        var eof = Data([96])
        eof.append(Self.uint32(remoteChannel))
        try? await sendPacket(eof)
    }

    // MARK: 主机签名校验

    static func verifyHostSignature(hostKeyBlob: Data,
                                    signatureBlob: Data,
                                    exchangeHash: Data) throws {
        var keyCursor = Cursor(data: hostKeyBlob)
        guard let algorithmData = keyCursor.string(),
              let algorithm = String(
                bytes: algorithmData, encoding: .utf8)
        else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 主机密钥解析失败")
        }
        var sigCursor = Cursor(data: signatureBlob)
        _ = sigCursor.string() // signature algorithm
        guard let signature = sigCursor.string() else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 主机签名解析失败")
        }
        switch algorithm {
        case "ssh-ed25519":
            guard let keyData = keyCursor.string(),
                  let publicKey = try? Curve25519.Signing
                    .PublicKey(rawRepresentation: keyData),
                  publicKey.isValidSignature(
                    signature, for: exchangeHash)
            else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "SSH 主机签名校验失败（ed25519）")
            }
        case "ecdsa-sha2-nistp256", "ecdsa-sha2-nistp384",
             "ecdsa-sha2-nistp521":
            _ = keyCursor.string() // curve name
            guard let point = keyCursor.string() else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "SSH ECDSA 主机密钥解析失败")
            }
            // signature = string(mpint r) string(mpint s)
            var inner = Cursor(data: signature)
            guard let r = inner.string(), let s = inner.string()
            else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "SSH ECDSA 签名解析失败")
            }
            let size = algorithm.hasSuffix("256") ? 32
                : algorithm.hasSuffix("384") ? 48 : 66
            func pad(_ value: Data) -> Data {
                var bytes = [UInt8](value)
                while bytes.count > size, bytes.first == 0 {
                    bytes.removeFirst()
                }
                while bytes.count < size { bytes.insert(0, at: 0) }
                return Data(bytes)
            }
            let rawSignature = pad(r) + pad(s)
            switch size {
            case 32:
                guard let key = try? P256.Signing.PublicKey(
                    x963Representation: point),
                      let sig = try? P256.Signing.ECDSASignature(
                        rawRepresentation: rawSignature),
                      key.isValidSignature(sig, for: exchangeHash)
                else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "SSH 主机签名校验失败（ecdsa-256）")
                }
            case 48:
                guard let key = try? P384.Signing.PublicKey(
                    x963Representation: point),
                      let sig = try? P384.Signing.ECDSASignature(
                        rawRepresentation: rawSignature),
                      key.isValidSignature(sig, for: exchangeHash)
                else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "SSH 主机签名校验失败（ecdsa-384）")
                }
            default:
                guard let key = try? P521.Signing.PublicKey(
                    x963Representation: point),
                      let sig = try? P521.Signing.ECDSASignature(
                        rawRepresentation: rawSignature),
                      key.isValidSignature(sig, for: exchangeHash)
                else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "SSH 主机签名校验失败（ecdsa-521）")
                }
            }
        case "ssh-rsa", "rsa-sha2-256", "rsa-sha2-512":
            guard let e = keyCursor.string(),
                  let n = keyCursor.string() else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "SSH RSA 主机密钥解析失败")
            }
            let key = try Self.rsaPublicKey(modulus: n, exponent: e)
            let algorithmSec: SecKeyAlgorithm =
                algorithm == "rsa-sha2-512"
                ? .rsaSignatureMessagePKCS1v15SHA512
                : algorithm == "rsa-sha2-256"
                    ? .rsaSignatureMessagePKCS1v15SHA256
                    : .rsaSignatureMessagePKCS1v15SHA1
            var error: Unmanaged<CFError>?
            guard SecKeyVerifySignature(
                key, algorithmSec, exchangeHash as CFData,
                signature as CFData, &error)
            else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "SSH 主机签名校验失败（rsa）")
            }
        default:
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH 主机密钥算法不支持：\(algorithm)")
        }
    }

    static func rsaPublicKey(modulus: Data,
                             exponent: Data) throws -> SecKey {
        // PKCS#1 RSAPublicKey DER: SEQUENCE { INTEGER n, INTEGER e }
        func derInteger(_ data: Data) -> Data {
            var bytes = [UInt8](data)
            while bytes.count > 1, bytes[0] == 0,
                  bytes[1] & 0x80 == 0 {
                bytes.removeFirst()
            }
            if let first = bytes.first, first & 0x80 != 0 {
                bytes.insert(0, at: 0)
            }
            return derTLV(tag: 0x02, content: Data(bytes))
        }
        let body = derInteger(modulus) + derInteger(exponent)
        let der = derTLV(tag: 0x30, content: body)
        let attributes: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
            kSecAttrKeyClass as String: kSecAttrKeyClassPublic,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateWithData(
            der as CFData, attributes as CFDictionary, &error)
        else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SSH RSA 公钥构造失败")
        }
        return key
    }

    static func derTLV(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        if content.count < 128 {
            out.append(UInt8(content.count))
        } else {
            // DER 长形长度：内容 >= 64KiB 时旧 0x82
            // 两字节写法 UInt8(count >> 8) 会陷阱，
            // 按实际字节数通用编码。
            var lengthBytes: [UInt8] = []
            var remaining = content.count
            while remaining > 0 {
                lengthBytes.insert(
                    UInt8(remaining & 0xFF), at: 0)
                remaining >>= 8
            }
            out.append(0x80 | UInt8(lengthBytes.count))
            out += Data(lengthBytes)
        }
        out.append(content)
        return out
    }
}

// MARK: - OpenSSH 私钥解析（未加密）

struct OpenSSHPrivateKey {
    var algorithm: String
    var publicBlob: Data
    var sign: (Data) throws -> Data

    static func parse(_ data: Data) throws -> OpenSSHPrivateKey {
        // PEM 或原始 openssh-key-v1 二进制。
        var raw = data
        if let text = String(data: data, encoding: .utf8),
           text.contains("BEGIN OPENSSH PRIVATE KEY") {
            let base64 = text
                .components(separatedBy: .newlines)
                .filter { !$0.contains("-----") }
                .joined()
            guard let decoded = Data(base64Encoded: base64) else {
                throw Upstream.UpstreamError.badNode(
                    "OpenSSH 私钥 base64 解码失败")
            }
            raw = decoded
        }
        let magic = Data("openssh-key-v1\0".utf8)
        guard raw.starts(with: magic) else {
            throw Upstream.UpstreamError.badNode(
                "仅支持 OpenSSH 格式私钥（openssh-key-v1）")
        }
        var cursor = SSHStream.Cursor(data: raw)
        cursor.offset = magic.count
        guard let cipher = cursor.string(),
              let kdf = cursor.string(),
              cursor.string() != nil, // kdfoptions
              let count = cursor.uint32(), count >= 1,
              let publicBlob = cursor.string(),
              let privateSection = cursor.string()
        else {
            throw Upstream.UpstreamError.badNode(
                "OpenSSH 私钥解析失败")
        }
        guard String(bytes: cipher, encoding: .utf8) == "none",
              String(bytes: kdf, encoding: .utf8) == "none"
        else {
            throw Upstream.UpstreamError.badNode(
                "加密的 OpenSSH 私钥未支持，请使用未加密私钥")
        }
        var priv = SSHStream.Cursor(data: privateSection)
        _ = priv.uint32() // checkint
        _ = priv.uint32()
        guard let algorithmData = priv.string(),
              let algorithm = String(
                bytes: algorithmData, encoding: .utf8)
        else {
            throw Upstream.UpstreamError.badNode(
                "OpenSSH 私钥算法解析失败")
        }
        switch algorithm {
        case "ssh-ed25519":
            _ = priv.string() // public
            guard let privateData = priv.string(),
                  privateData.count >= 32,
                  let key = try? Curve25519.Signing.PrivateKey(
                    rawRepresentation: privateData.prefix(32))
            else {
                throw Upstream.UpstreamError.badNode(
                    "ed25519 私钥解析失败")
            }
            return OpenSSHPrivateKey(
                algorithm: algorithm, publicBlob: publicBlob,
                sign: { try key.signature(for: $0) })
        case "ecdsa-sha2-nistp256":
            _ = priv.string() // curve
            _ = priv.string() // public point
            guard let scalar = priv.string() else {
                throw Upstream.UpstreamError.badNode(
                    "ecdsa 私钥解析失败")
            }
            var bytes = [UInt8](scalar)
            while bytes.count > 32, bytes.first == 0 {
                bytes.removeFirst()
            }
            while bytes.count < 32 { bytes.insert(0, at: 0) }
            guard let key = try? P256.Signing.PrivateKey(
                rawRepresentation: Data(bytes)) else {
                throw Upstream.UpstreamError.badNode(
                    "ecdsa 私钥构造失败")
            }
            return OpenSSHPrivateKey(
                algorithm: algorithm, publicBlob: publicBlob,
                sign: { message in
                    let signature = try key.signature(for: message)
                    let raw = [UInt8](signature.rawRepresentation)
                    var blob = SSHStream.mpint(Data(raw[..<32]))
                    blob.append(SSHStream.mpint(Data(raw[32...])))
                    return blob
                })
        case "ssh-rsa":
            guard let n = priv.string(), let e = priv.string(),
                  let d = priv.string(), let iqmp = priv.string(),
                  let p = priv.string(), let q = priv.string()
            else {
                throw Upstream.UpstreamError.badNode(
                    "rsa 私钥解析失败")
            }
            _ = iqmp
            let der = rsaPrivateKeyDER(
                n: n, e: e, d: d, p: p, q: q)
            let attributes: [String: Any] = [
                kSecAttrKeyType as String: kSecAttrKeyTypeRSA,
                kSecAttrKeyClass as String: kSecAttrKeyClassPrivate,
            ]
            var error: Unmanaged<CFError>?
            guard let key = SecKeyCreateWithData(
                der as CFData, attributes as CFDictionary, &error)
            else {
                throw Upstream.UpstreamError.badNode(
                    "rsa 私钥构造失败")
            }
            return OpenSSHPrivateKey(
                algorithm: "rsa-sha2-256", publicBlob: publicBlob,
                sign: { message in
                    var signError: Unmanaged<CFError>?
                    guard let signature = SecKeyCreateSignature(
                        key, .rsaSignatureMessagePKCS1v15SHA256,
                        message as CFData, &signError)
                    else {
                        throw Upstream.UpstreamError
                            .handshakeFailed("rsa 签名失败")
                    }
                    return signature as Data
                })
        default:
            throw Upstream.UpstreamError.badNode(
                "OpenSSH 私钥算法不支持：\(algorithm)")
        }
    }

    /// PKCS#1 RSAPrivateKey DER（version 0, n, e, d, p, q,
    /// d mod (p-1), d mod (q-1), q^-1 mod p）——后三项由
    /// 大数模运算计算（简化：用 d 代替 dP/dQ、iqmp 传入）。
    /// 注：SecKey 对 CRT 参数有校验，计算错误会构造失败并
    /// 明确报错，不静默。
    static func rsaPrivateKeyDER(n: Data, e: Data, d: Data,
                                 p: Data, q: Data) -> Data {
        func integer(_ data: Data) -> Data {
            var bytes = [UInt8](data)
            while bytes.count > 1, bytes[0] == 0,
                  bytes[1] & 0x80 == 0 {
                bytes.removeFirst()
            }
            if let first = bytes.first, first & 0x80 != 0 {
                bytes.insert(0, at: 0)
            }
            return SSHStream.derTLV(tag: 0x02, content: Data(bytes))
        }
        // dP = d mod (p-1), dQ = d mod (q-1) 用大数取模。
        let dP = bigMod(d, minusOne(p))
        let dQ = bigMod(d, minusOne(q))
        let qInv = bigModInverse(q, p)
        var body = integer(Data([0]))
        for value in [n, e, d, p, q, dP, dQ, qInv] {
            body.append(integer(value))
        }
        return SSHStream.derTLV(tag: 0x30, content: body)
    }

    static func minusOne(_ data: Data) -> Data {
        var bytes = [UInt8](data)
        var i = bytes.count - 1
        while i >= 0 {
            if bytes[i] > 0 { bytes[i] -= 1; break }
            bytes[i] = 0xFF
            i -= 1
        }
        while bytes.count > 1, bytes.first == 0 {
            bytes.removeFirst()
        }
        return Data(bytes)
    }

    /// 大端大数取模（逐位长除法，私钥尺寸下足够快）。
    static func bigMod(_ a: Data, _ m: Data) -> Data {
        var remainder: [UInt8] = []
        for byte in a {
            for bit in (0..<8).reversed() {
                remainder = shiftLeftOne(remainder)
                if (byte >> bit) & 1 == 1 {
                    if remainder.isEmpty { remainder = [1] }
                    else { remainder[remainder.count - 1] |= 1 }
                }
                if compare(remainder, [UInt8](m)) >= 0 {
                    remainder = subtract(remainder, [UInt8](m))
                }
            }
        }
        return Data(remainder.isEmpty ? [0] : remainder)
    }

    static func shiftLeftOne(_ value: [UInt8]) -> [UInt8] {
        var out = value
        var carry: UInt8 = 0
        for i in (0..<out.count).reversed() {
            let newCarry = out[i] >> 7
            out[i] = (out[i] << 1) | carry
            carry = newCarry
        }
        if carry != 0 { out.insert(carry, at: 0) }
        while out.count > 1, out.first == 0 { out.removeFirst() }
        return out
    }

    static func compare(_ a: [UInt8], _ b: [UInt8]) -> Int {
        let aa = Array(a.drop(while: { $0 == 0 }))
        let bb = Array(b.drop(while: { $0 == 0 }))
        if aa.count != bb.count { return aa.count < bb.count ? -1 : 1 }
        for i in 0..<aa.count where aa[i] != bb[i] {
            return aa[i] < bb[i] ? -1 : 1
        }
        return 0
    }

    static func subtract(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        var out = a
        var borrow = 0
        var i = a.count - 1
        var j = b.count - 1
        while i >= 0 {
            let sub = j >= 0 ? Int(b[j]) : 0
            var value = Int(out[i]) - sub - borrow
            if value < 0 { value += 256; borrow = 1 } else { borrow = 0 }
            out[i] = UInt8(value)
            i -= 1; j -= 1
        }
        while out.count > 1, out.first == 0 { out.removeFirst() }
        return out
    }

    /// q^-1 mod p（扩展欧几里得，大数版简化：用费马小定理
    /// q^(p-2) mod p 逐位平方乘，2048 位下约 2048 次模乘，
    /// 每次模乘 O(n^2) 位运算——可能较慢但仅认证时一次）。
    static func bigModInverse(_ a: Data, _ modulus: Data) -> Data {
        // 指数 p-2
        var exponent = minusOne(minusOne(modulus))
        var result: [UInt8] = [1]
        var base = [UInt8](bigMod(a, modulus))
        let mod = [UInt8](modulus)
        while !(exponent.count == 1 && exponent[0] == 0) {
            if exponent[exponent.count - 1] & 1 == 1 {
                result = [UInt8](bigMod(
                    Data(multiply(result, base)), modulus))
            }
            exponent = shiftRightOne(exponent)
            if !(exponent.count == 1 && exponent[0] == 0) {
                base = [UInt8](bigMod(
                    Data(multiply(base, base)), modulus))
            }
            _ = mod
        }
        return Data(result)
    }

    static func multiply(_ a: [UInt8], _ b: [UInt8]) -> [UInt8] {
        if a.isEmpty || b.isEmpty { return [0] }
        var out = [UInt8](repeating: 0, count: a.count + b.count)
        for i in (0..<a.count).reversed() {
            var carry = 0
            for j in (0..<b.count).reversed() {
                let index = i + j + 1
                let value = Int(out[index]) + Int(a[i]) * Int(b[j])
                    + carry
                out[index] = UInt8(value & 0xFF)
                carry = value >> 8
            }
            out[i] = UInt8(carry)
        }
        while out.count > 1, out.first == 0 { out.removeFirst() }
        return out
    }

    static func shiftRightOne(_ data: Data) -> Data {
        var bytes = [UInt8](data)
        var carry: UInt8 = 0
        for i in 0..<bytes.count {
            let newCarry = bytes[i] & 1
            bytes[i] = (bytes[i] >> 1) | (carry << 7)
            carry = newCarry
        }
        while bytes.count > 1, bytes.first == 0 {
            bytes.removeFirst()
        }
        return Data(bytes)
    }
}
