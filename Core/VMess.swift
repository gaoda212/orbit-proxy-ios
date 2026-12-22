// 本文件位于 Core/：App 与 Tunnel 共享协议实现。
import Foundation
import CryptoKit

// MARK: - VMess AEAD（alterId = 0）
//
// 按 V2Fly 公开协议文档实现 AEAD 认证模式：
// - CmdKey = MD5(UUID || "c48619fe-8f02-49e0-b9e9-edf763e17e21")
// - EAuID = AES-128-ECB(KDF(CmdKey, "AES Auth ID Encryption")[:16],
//           timestamp BE || random4 || CRC32(前 12 字节) BE)
// - 请求头：EAuID(16) || AEAD-GCM(指令段长度)(18) ||
//           connectionNonce(8) || AEAD-GCM(指令段)，
//           密钥/nonce 由 KDF(CmdKey, 标签, EAuID, connectionNonce)
//           派生，AAD = EAuID。KDF 为 HMAC-SHA256 链（见 kdf）。
// - 指令段：version=1 || bodyIV(16) || bodyKey(16) || 响应校验字节 ||
//           options(0x01 标准分块) || (padding长度<<4 | security) ||
//           reserved || cmd(1=TCP / 2=UDP) || port BE || 地址（VMess ATYP：
//           IPv4=1/域名=2/IPv6=3）|| padding || FNV1a32 校验 BE。
// - 数据段标准分块：2 字节大端长度 L（含 tag）+ 加密块；
//   AES-128-GCM 直接用 bodyKey，ChaCha20-Poly1305 用
//   MD5(bodyKey)||MD5(MD5(bodyKey))；nonce = count(2 字节 BE) ||
//   bodyIV[2..<12]，count 从 0 递增（16 位回绕为协议固有行为）。
//   结束以空块标记（AEAD 时 L=16 仅 tag，none 时 L=0）。
// - 响应：响应 key/IV = SHA256(请求 key/IV)[:16]；响应头以
//   AES-128-GCM 分长度/内容两段加密（KDF 标签见代码），
//   内容首字节须回显请求中的响应校验字节；之后数据段分块同上
//   （用响应 key/IV）。
// - security：aes-128-gcm / chacha20-poly1305 / none（none 无加密，
//   配置校验警告；仅建议在 TLS 传输内使用）。auto 映射 aes-128-gcm。
//   legacy aes-128-cfb / zero 明确报错。alterId != 0 走旧版
//   MD5 认证（V2Fly 公开文档）：随机选 alter UUID、
//   auth=HMAC-MD5(alterUUID, timestamp BE64)、指令段
//   AES-128-CFB（key=CmdKey、IV=MD5(timestamp 重复 4 次)），
//   响应 key/IV=MD5(请求 bodyKey/bodyIV)、响应头 AES-128-CFB；
//   数据段分块与 AEAD 模式相同。
// - 传输：TCP / TLS / WebSocket / gRPC（见 TrojanVLESS 的
//   ProxyTransport）。
// - UDP（cmd=2）：指令段 cmd 改 2、目标固定为指令段地址；
//   数据段仍标准分块，且一个数据块恰好承载一个 UDP 数据报
//   （不拆分、不合并，sing-vmess/Xray 同语义），响应同理。
//   因此数据报上限为单块上限（AEAD 16368 / none 16384 字节），
//   超限明确报错不拆包；零长数据报与结束块无法区分，
//   发送时明确报错。非 XUDP/mux，无每包地址。

enum VMess {

    enum Security: UInt8 {
        case aes128GCM = 0x03
        case chacha20Poly1305 = 0x04
        case none = 0x05

        static func parse(_ raw: String?) throws -> Security {
            switch (raw ?? "aes-128-gcm").lowercased()
                .trimmingCharacters(in: .whitespaces) {
            case "aes-128-gcm", "auto", "":
                return .aes128GCM
            case "chacha20-poly1305", "chacha20-ietf-poly1305":
                return .chacha20Poly1305
            case "none":
                return .none
            default:
                throw Upstream.UpstreamError.badNode(
                    "vmess encrypt-method \(raw ?? "") 未实现"
                    + "（支持 aes-128-gcm/chacha20-poly1305/none/auto）")
            }
        }
    }

    /// alterId 解析：0=AEAD；>0=旧版 MD5 认证。
    static func alterID(node: ProxyNode) throws -> Int {
        for key in ["alter-id", "alterid", "aid"] {
            if let raw = node.option(key), !raw.isEmpty {
                let trimmed = raw.trimmingCharacters(
                    in: .whitespaces)
                guard let value = Int(trimmed),
                      (0...65535).contains(value) else {
                    throw Upstream.UpstreamError.badNode(
                        "vmess alterId=\(raw) 非法（节点 \(node.name)）")
                }
                return value
            }
        }
        return 0
    }

    static func validateAlterID(node: ProxyNode) throws {
        _ = try alterID(node: node)
    }

    /// alter ID 链：next = MD5(prev || 固定串)，与 prev 相同
    /// 时追加第二固定串再哈希（V2Fly 公开文档）。
    static func alterUUID(uuid: Data, index: Int) -> Data {
        var current = uuid
        for _ in 0..<index {
            var next = Data(Insecure.MD5.hash(
                data: current
                    + Data("16167dc8-16b6-4e6d-b8bb-65dd68113a81".utf8)))
            if next == current {
                next = Data(Insecure.MD5.hash(
                    data: next
                        + Data("533eff8a-4113-4b10-b5ce-0f5d76b98cd2"
                            .utf8)))
            }
            current = next
        }
        return current
    }

    /// AES-128-CFB128 流（加解密同构，feedback 为密文）。
    static func aesCFB(key: Data, iv: Data, data: Data,
                       encrypt: Bool) -> Data {
        precondition(key.count == 16 && iv.count == 16)
        var feedback = [UInt8](iv)
        var out = Data()
        let bytes = [UInt8](data)
        var offset = 0
        while offset < bytes.count {
            let keystream = [UInt8](
                AESBlock.encrypt(key: key, block: Data(feedback)))
            let n = min(16, bytes.count - offset)
            var cipherBlock: [UInt8] = []
            for i in 0..<n {
                let input = bytes[offset + i]
                let output = input ^ keystream[i]
                out.append(output)
                cipherBlock.append(encrypt ? output : input)
            }
            if n == 16 { feedback = cipherBlock }
            offset += n
        }
        return out
    }

    /// 旧版请求头：HMAC-MD5 认证(16) || AES-CFB(指令段)。
    static func sealLegacyRequestHeader(uuid: Data, alterId: Int,
                                        instruction: Data,
                                        timestamp: Date) -> Data {
        let seconds = UInt64(
            max(0, timestamp.timeIntervalSince1970))
        let tsBE = Data((0..<8).reversed().map {
            UInt8((seconds >> (8 * $0)) & 0xFF)
        })
        // 随机选 alter 索引 0...alterId（0 为主 UUID）。
        let random2 = [UInt8](ProxyRandom.bytes(2))
        let index = alterId > 0
            ? (Int(random2[0]) << 8 | Int(random2[1])) % (alterId + 1)
            : 0
        let alter = alterUUID(uuid: uuid, index: index)
        let auth = Data(HMAC<Insecure.MD5>.authenticationCode(
            for: tsBE, using: SymmetricKey(data: alter)))
        let iv = Data(Insecure.MD5.hash(
            data: tsBE + tsBE + tsBE + tsBE))
        let sealed = aesCFB(key: cmdKey(uuid: uuid), iv: iv,
                            data: instruction, encrypt: true)
        return auth + sealed
    }

    /// 旧版响应 key/IV：MD5(请求 bodyKey) / MD5(请求 bodyIV)。
    static func legacyResponseKeyIV(requestBodyKey: Data,
                                    requestBodyIV: Data)
        -> (key: Data, iv: Data) {
        (Data(Insecure.MD5.hash(data: requestBodyKey)),
         Data(Insecure.MD5.hash(data: requestBodyIV)))
    }

    // MARK: 建连

    static func connect(node: ProxyNode, targetHost: String, targetPort: Int,
                        timeout: TimeInterval = Upstream.connectTimeout)
        async throws -> any ByteStream {
        try await connect(node: node, targetHost: targetHost,
                          targetPort: targetPort, command: 0x01,
                          timeout: timeout)
    }

    /// VMess UDP 会话（cmd=2）。数据报与数据块一一对应，
    /// 见文件头与 VMessStream.sendDatagram。
    static func connectUDP(node: ProxyNode, targetHost: String,
                           targetPort: Int,
                           timeout: TimeInterval = Upstream.connectTimeout)
        async throws -> any ProxyUDPSession {
        let stream = try await connect(node: node, targetHost: targetHost,
                                       targetPort: targetPort,
                                       command: 0x02, timeout: timeout)
        guard let vmessStream = stream as? VMessStream else {
            stream.cancel()
            throw Upstream.UpstreamError.handshakeFailed(
                "vmess UDP 内部流类型异常")
        }
        return VMessUDPSession(stream: vmessStream)
    }

    private static func connect(node: ProxyNode, targetHost: String,
                                targetPort: Int, command: UInt8,
                                timeout: TimeInterval)
        async throws -> any ByteStream {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        let alterId = try alterID(node: node)
        guard let uuidRaw = node.option("uuid") ?? node.username,
              let uuid = TrojanVLESS.parseUUID(uuidRaw) else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少有效 uuid")
        }
        if let headerType = node.option("header-type")?.lowercased(),
           !headerType.isEmpty, headerType != "none" {
            throw Upstream.UpstreamError.badNode(
                "vmess header type=\(headerType) 伪装未实现（节点 \(node.name)）")
        }
        let security = try Security.parse(
            node.option("encrypt-method") ?? node.option("security-cipher")
                ?? node.option("cipher"))

        let bodyIV = ProxyRandom.bytes(16)
        let bodyKey = ProxyRandom.bytes(16)
        let responseAuth = ProxyRandom.bytes(1)[0]
        let instruction = try buildInstruction(
            bodyIV: bodyIV, bodyKey: bodyKey, responseAuth: responseAuth,
            security: security, command: command,
            targetHost: targetHost, targetPort: targetPort,
            paddingLength: Int(ProxyRandom.bytes(1)[0]) % 16)
        let wireHeader = alterId > 0
            ? sealLegacyRequestHeader(
                uuid: uuid, alterId: alterId,
                instruction: instruction, timestamp: Date())
            : sealRequestHeader(
                cmdKey: cmdKey(uuid: uuid), instruction: instruction,
                timestamp: Date(), authRandom: ProxyRandom.bytes(4),
                connectionNonce: ProxyRandom.bytes(8))

        let base = try await ProxyTransport.connectBase(
            node: node, host: host, port: port, defaultTLS: false,
            timeout: timeout)
        let stream = VMessStream(base: base, security: security,
                                 requestBodyIV: bodyIV, requestBodyKey: bodyKey,
                                 responseAuth: responseAuth,
                                 legacy: alterId > 0)
        do {
            try await base.send(wireHeader)
        } catch {
            base.cancel()
            throw error
        }
        return stream
    }

    // MARK: 密钥派生与请求头编解码（纯函数，单元测试覆盖）

    static func cmdKey(uuid: Data) -> Data {
        let suffix = Data("c48619fe-8f02-49e0-b9e9-edf763e17e21".utf8)
        return Data(Insecure.MD5.hash(data: uuid + suffix))
    }

    /// VMess AEAD KDF（递归 HMAC，真实服务端互通验证）：
    /// F0(m) = HMAC-SHA256(key="VMess AEAD KDF", msg=m)；
    /// F(i+1)(m) = HMAC_{F(i)}(key=path[i], msg=m)，其中
    /// HMAC_F 是以 F 为哈希函数的 HMAC 构造（块长 64）。
    /// 结果 = F_last(key)。不是简单 HMAC 链——旧实现与
    /// 真实 Xray/sing-box 不互通（invalid user）。
    static func kdf(key: Data, path: [Data]) -> Data {
        func eval(levels: ArraySlice<Data>, msg: Data) -> Data {
            guard let last = levels.last else {
                return Data(HMAC<SHA256>.authenticationCode(
                    for: msg,
                    using: SymmetricKey(
                        data: Data("VMess AEAD KDF".utf8))))
            }
            var keyBlock = [UInt8](repeating: 0, count: 64)
            if last.count > 64 {
                let digest = [UInt8](SHA256.hash(data: last))
                keyBlock.replaceSubrange(0..<32, with: digest)
            } else {
                keyBlock.replaceSubrange(
                    0..<last.count, with: [UInt8](last))
            }
            var inner = Data(keyBlock.map { $0 ^ 0x36 })
            inner += msg
            let innerHash = eval(levels: levels.dropLast(),
                                 msg: inner)
            var outer = Data(keyBlock.map { $0 ^ 0x5c })
            outer += innerHash
            return eval(levels: levels.dropLast(), msg: outer)
        }
        return eval(levels: path[...], msg: key)
    }

    /// EAuID：16 字节 AES-128-ECB 加密的 AuthID 明文。
    static func authID(cmdKey: Data, timestamp: Date, random: Data) -> Data {
        var plain = Data()
        let seconds = UInt64(max(0, timestamp.timeIntervalSince1970))
        plain += Data((0..<8).reversed().map { UInt8((seconds >> (8 * $0)) & 0xFF) })
        plain += Data(random.prefix(4))
        let crc = CRC32.checksum(plain)
        plain += Data((0..<4).reversed().map { UInt8((crc >> (8 * $0)) & 0xFF) })
        let key = Data(kdf(key: cmdKey,
                           path: [Data("AES Auth ID Encryption".utf8)]).prefix(16))
        return AESBlock.encrypt(key: key, block: plain)
    }

    /// 指令段明文。command：0x01=TCP / 0x02=UDP。
    static func buildInstruction(bodyIV: Data, bodyKey: Data,
                                 responseAuth: UInt8, security: Security,
                                 command: UInt8 = 0x01,
                                 targetHost: String, targetPort: Int,
                                 paddingLength: Int) throws -> Data {
        precondition(bodyIV.count == 16 && bodyKey.count == 16)
        precondition((0...15).contains(paddingLength))
        var out = Data([1])                    // version
        out += bodyIV
        out += bodyKey
        out.append(responseAuth)
        out.append(0x01)                       // options：标准分块
        out.append(UInt8(paddingLength << 4) | security.rawValue)
        out.append(0)                          // reserved
        out.append(command)                    // cmd：TCP=1 / UDP=2
        guard (0...65535).contains(targetPort) else {
            throw Upstream.UpstreamError.badNode("目标端口无效：\(targetPort)")
        }
        out.append(UInt8(targetPort >> 8))
        out.append(UInt8(targetPort & 0xFF))
        // 地址：VMess ATYP 与 VLESS 相同（域名=2、IPv6=3），
        // ProxyAddress.encode 自带端口，这里只取 ATYP+地址部分。
        let addressWithPort = try ProxyAddress.encode(
            host: targetHost, port: targetPort, style: .vless)
        out += Data(addressWithPort.dropLast(2))
        if paddingLength > 0 { out += ProxyRandom.bytes(paddingLength) }
        let checksum = fnv1a32(out)
        out += Data((0..<4).reversed().map {
            UInt8((checksum >> (8 * $0)) & 0xFF)
        })
        return out
    }

    /// 请求头线格式：EAuID || AEAD(长度) || connectionNonce || AEAD(指令段)。
    static func sealRequestHeader(cmdKey: Data, instruction: Data,
                                  timestamp: Date, authRandom: Data,
                                  connectionNonce: Data) -> Data {
        let eauid = authID(cmdKey: cmdKey, timestamp: timestamp,
                           random: authRandom)
        let lengthKey = Data(kdf(
            key: cmdKey,
            path: [Data("VMess Header AEAD Key_Length".utf8),
                   eauid, connectionNonce]).prefix(16))
        let lengthNonce = Data(kdf(
            key: cmdKey,
            path: [Data("VMess Header AEAD Nonce_Length".utf8),
                   eauid, connectionNonce]).prefix(12))
        let headerKey = Data(kdf(
            key: cmdKey,
            path: [Data("VMess Header AEAD Key".utf8),
                   eauid, connectionNonce]).prefix(16))
        let headerNonce = Data(kdf(
            key: cmdKey,
            path: [Data("VMess Header AEAD Nonce".utf8),
                   eauid, connectionNonce]).prefix(12))
        let lengthPlain = Data([UInt8(instruction.count >> 8),
                                UInt8(instruction.count & 0xFF)])
        // AES-GCM seal 在参数合法时不会失败（key 16 字节、nonce 12 字节）。
        let sealedLength = try! aesGCMSeal(lengthPlain, key: lengthKey,
                                           nonce: lengthNonce, aad: eauid)
        let sealedHeader = try! aesGCMSeal(instruction, key: headerKey,
                                           nonce: headerNonce, aad: eauid)
        return eauid + sealedLength + connectionNonce + sealedHeader
    }

    /// 解开请求头（服务端视角，供单元测试假服务器验证客户端编码）。
    /// 返回指令段明文与消费字节数；数据不足返回 nil。
    static func openRequestHeader(cmdKey: Data, wire: Data) throws
        -> (instruction: Data, consumed: Int)? {
        guard wire.count >= 16 + 18 + 8 else { return nil }
        let eauid = Data(wire.prefix(16))
        let sealedLength = Data(wire.dropFirst(16).prefix(18))
        let connectionNonce = Data(wire.dropFirst(34).prefix(8))
        let lengthKey = Data(kdf(
            key: cmdKey,
            path: [Data("VMess Header AEAD Key_Length".utf8),
                   eauid, connectionNonce]).prefix(16))
        let lengthNonce = Data(kdf(
            key: cmdKey,
            path: [Data("VMess Header AEAD Nonce_Length".utf8),
                   eauid, connectionNonce]).prefix(12))
        let lengthPlain = try aesGCMOpen(sealedLength, key: lengthKey,
                                         nonce: lengthNonce, aad: eauid)
        guard lengthPlain.count == 2 else {
            throw Upstream.UpstreamError.handshakeFailed("vmess 头长度异常")
        }
        let lengthBytes = [UInt8](lengthPlain)
        let length = (Int(lengthBytes[0]) << 8) | Int(lengthBytes[1])
        guard wire.count >= 42 + length + 16 else { return nil }
        let headerKey = Data(kdf(
            key: cmdKey,
            path: [Data("VMess Header AEAD Key".utf8),
                   eauid, connectionNonce]).prefix(16))
        let headerNonce = Data(kdf(
            key: cmdKey,
            path: [Data("VMess Header AEAD Nonce".utf8),
                   eauid, connectionNonce]).prefix(12))
        let instruction = try aesGCMOpen(
            Data(wire.dropFirst(42).prefix(length + 16)),
            key: headerKey, nonce: headerNonce, aad: eauid)
        return (instruction, 42 + length + 16)
    }

    // MARK: 响应头

    static func responseKeyIV(requestBodyKey: Data, requestBodyIV: Data)
        -> (key: Data, iv: Data) {
        (Data(SHA256.hash(data: requestBodyKey).prefix(16)),
         Data(SHA256.hash(data: requestBodyIV).prefix(16)))
    }

    /// 响应头线格式：AEAD(长度)(18) || AEAD(内容)。
    /// 内容：responseAuth || options || cmd || cmdLength || cmdData。
    static func sealResponseHeader(responseKey: Data, responseIV: Data,
                                   content: Data) -> Data {
        let lengthKey = Data(kdf(key: responseKey,
                                 path: [Data("AEAD Resp Header Len Key".utf8)])
            .prefix(16))
        let lengthNonce = Data(kdf(key: responseIV,
                                   path: [Data("AEAD Resp Header Len IV".utf8)])
            .prefix(12))
        let contentKey = Data(kdf(key: responseKey,
                                  path: [Data("AEAD Resp Header Key".utf8)])
            .prefix(16))
        let contentNonce = Data(kdf(key: responseIV,
                                    path: [Data("AEAD Resp Header IV".utf8)])
            .prefix(12))
        let lengthPlain = Data([UInt8(content.count >> 8),
                                UInt8(content.count & 0xFF)])
        // 同请求头：key/nonce 为 KDF 定长派生，
        // AES-GCM seal 参数合法时不会失败。
        let sealedLength = try! aesGCMSeal(lengthPlain, key: lengthKey,
                                           nonce: lengthNonce, aad: nil)
        let sealedContent = try! aesGCMSeal(content, key: contentKey,
                                            nonce: contentNonce, aad: nil)
        return sealedLength + sealedContent
    }

    /// 解开响应头；数据不足返回 nil。
    static func openResponseHeader(responseKey: Data, responseIV: Data,
                                   wire: Data) throws
        -> (content: Data, consumed: Int)? {
        guard wire.count >= 18 else { return nil }
        let lengthKey = Data(kdf(key: responseKey,
                                 path: [Data("AEAD Resp Header Len Key".utf8)])
            .prefix(16))
        let lengthNonce = Data(kdf(key: responseIV,
                                   path: [Data("AEAD Resp Header Len IV".utf8)])
            .prefix(12))
        let lengthPlain = try aesGCMOpen(Data(wire.prefix(18)),
                                         key: lengthKey, nonce: lengthNonce,
                                         aad: nil)
        guard lengthPlain.count == 2 else {
            throw Upstream.UpstreamError.handshakeFailed("vmess 响应头长度异常")
        }
        let lengthBytes = [UInt8](lengthPlain)
        let length = (Int(lengthBytes[0]) << 8) | Int(lengthBytes[1])
        guard length <= 4096 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "vmess 响应头过大：\(length)")
        }
        guard wire.count >= 18 + length + 16 else { return nil }
        let contentKey = Data(kdf(key: responseKey,
                                  path: [Data("AEAD Resp Header Key".utf8)])
            .prefix(16))
        let contentNonce = Data(kdf(key: responseIV,
                                    path: [Data("AEAD Resp Header IV".utf8)])
            .prefix(12))
        let content = try aesGCMOpen(
            Data(wire.dropFirst(18).prefix(length + 16)),
            key: contentKey, nonce: contentNonce, aad: nil)
        return (content, 18 + length + 16)
    }

    // MARK: 数据段分块原语

    /// 数据段 AEAD 密钥：AES 直接用 bodyKey；ChaCha 用
    /// MD5(bodyKey) || MD5(MD5(bodyKey)) 扩展到 32 字节。
    static func bodyAEADKey(security: Security, bodyKey: Data) -> Data {
        switch security {
        case .aes128GCM, .none:
            return bodyKey
        case .chacha20Poly1305:
            let first = Data(Insecure.MD5.hash(data: bodyKey))
            let second = Data(Insecure.MD5.hash(data: first))
            return first + second
        }
    }

    /// 分块 nonce：count(2 字节 BE) || bodyIV[2..<12]。
    static func chunkNonce(count: UInt16, bodyIV: Data) -> Data {
        Data([UInt8(count >> 8), UInt8(count & 0xFF)])
            + Data(bodyIV.dropFirst(2).prefix(10))
    }

    static func fnv1a32(_ data: Data) -> UInt32 {
        var hash: UInt32 = 2166136261
        for byte in data {
            hash ^= UInt32(byte)
            hash = hash &* 16777619
        }
        return hash
    }

    // MARK: AES-GCM 小工具（ciphertext || tag）

    static func aesGCMSeal(_ plaintext: Data, key: Data, nonce: Data,
                           aad: Data?) throws -> Data {
        let box: AES.GCM.SealedBox
        if let aad {
            box = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key),
                                   nonce: AES.GCM.Nonce(data: nonce),
                                   authenticating: aad)
        } else {
            box = try AES.GCM.seal(plaintext, using: SymmetricKey(data: key),
                                   nonce: AES.GCM.Nonce(data: nonce))
        }
        return box.ciphertext + box.tag
    }

    static func aesGCMOpen(_ sealed: Data, key: Data, nonce: Data,
                           aad: Data?) throws -> Data {
        guard sealed.count >= 16 else {
            throw Upstream.UpstreamError.handshakeFailed("vmess AEAD 密文过短")
        }
        let box = try AES.GCM.SealedBox(
            nonce: AES.GCM.Nonce(data: nonce),
            ciphertext: Data(sealed.prefix(sealed.count - 16)),
            tag: Data(sealed.suffix(16)))
        do {
            if let aad {
                return try AES.GCM.open(box, using: SymmetricKey(data: key),
                                        authenticating: aad)
            }
            return try AES.GCM.open(box, using: SymmetricKey(data: key))
        } catch {
            throw Upstream.UpstreamError.handshakeFailed(
                "vmess AEAD 解密校验失败（uuid 可能不正确）")
        }
    }
}

// MARK: - VMess 数据流

/// 数据段分块编解码。接收侧先惰性剥离响应头（服务端通常要等
/// 客户端先发数据才回响应头，connect 阶段不等待，避免死锁）。
final class VMessStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let security: VMess.Security
    private let sendKey: Data
    private let sendIV: Data
    private let responseKey: Data
    private let responseIV: Data
    /// 响应方向数据段 AEAD 密钥（ChaCha 时 MD5 扩展，建连时算一次）。
    private let recvKey: Data
    private let responseAuth: UInt8
    private let legacy: Bool

    private let sendMutex = AsyncMutex()
    private var sendCount: UInt16 = 0
    private var sentTermination = false

    private let lock = NSLock()
    private var wireBuffer: [UInt8] = []
    private var plainBuffer = Data()
    private var responseHeaderStripped = false
    private var recvCount: UInt16 = 0
    private var pendingChunkLength: Int?
    private var sawTermination = false
    private var sawEOF = false

    init(base: any ByteStream, security: VMess.Security,
         requestBodyIV: Data, requestBodyKey: Data, responseAuth: UInt8,
         legacy: Bool = false) {
        self.base = base
        self.security = security
        self.legacy = legacy
        self.sendIV = requestBodyIV
        self.sendKey = VMess.bodyAEADKey(security: security, bodyKey: requestBodyKey)
        let response = legacy
            ? VMess.legacyResponseKeyIV(requestBodyKey: requestBodyKey,
                                        requestBodyIV: requestBodyIV)
            : VMess.responseKeyIV(requestBodyKey: requestBodyKey,
                                  requestBodyIV: requestBodyIV)
        self.responseIV = response.iv
        self.responseKey = response.key
        self.recvKey = VMess.bodyAEADKey(security: security,
                                         bodyKey: response.key)
        self.responseAuth = responseAuth
    }

    private var tagLength: Int { security == .none ? 0 : 16 }
    private var maxPlainChunk: Int { 16384 - tagLength }

    // MARK: 发送

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        let data = Data(data)
        try await sendMutex.withLock { [self] in
            guard !sentTermination else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "vmess 已发送结束块，不能再发送")
            }
            var wire = Data()
            var offset = 0
            while offset < data.count {
                let n = min(maxPlainChunk, data.count - offset)
                wire += try encodeChunk(Data(data[offset..<(offset + n)]))
                offset += n
            }
            try await base.send(wire)
        }
    }

    /// UDP 单数据报上限（一个数据块承载一个数据报）。
    var maxDatagramPayload: Int { maxPlainChunk }

    /// 发送一个 UDP 数据报：恰好一个数据块，不拆分。
    /// 零长数据报与结束块同形、无法区分，明确报错；
    /// 超过单块上限同样报错（TUN MTU 下不会触发）。
    func sendDatagram(_ payload: Data) async throws {
        guard !payload.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "vmess UDP 不支持零长数据报（与结束块无法区分）")
        }
        guard payload.count <= maxPlainChunk else {
            throw Upstream.UpstreamError.badNode(
                "vmess UDP 数据报过长：\(payload.count) 字节"
                + "（单块上限 \(maxPlainChunk)，不拆包）")
        }
        let payload = Data(payload)
        try await sendMutex.withLock { [self] in
            guard !sentTermination else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "vmess 已发送结束块，不能再发送")
            }
            try await base.send(try encodeChunk(payload))
        }
    }

    /// 接收一个 UDP 数据报：receive() 每次至多交付一个数据块
    /// 的明文（plainBuffer 只装一块即返回，不跨块合并），
    /// 故块边界即数据报边界；结束块/EOF 返回 nil。
    func receiveDatagram() async throws -> Data? {
        try await receive()
    }

    /// 编码一个数据块（含 2 字节长度前缀）。调用方须持有 sendMutex。
    private func encodeChunk(_ payload: Data) throws -> Data {
        let sealed: Data
        switch security {
        case .none:
            sealed = payload
        case .aes128GCM:
            sealed = try VMess.aesGCMSeal(
                payload, key: sendKey,
                nonce: VMess.chunkNonce(count: sendCount, bodyIV: sendIV),
                aad: nil)
            sendCount &+= 1
        case .chacha20Poly1305:
            let box = try ChaChaPoly.seal(
                payload, using: SymmetricKey(data: sendKey),
                nonce: ChaChaPoly.Nonce(
                    data: VMess.chunkNonce(count: sendCount, bodyIV: sendIV)))
            sealed = box.ciphertext + box.tag
            sendCount &+= 1
        }
        return Data([UInt8(sealed.count >> 8), UInt8(sealed.count & 0xFF)])
            + sealed
    }

    func closeWrite() async {
        try? await sendMutex.withLock { [self] in
            if !sentTermination {
                sentTermination = true
                // 结束块：空载荷（AEAD 时仅 tag，none 时长度 0）。
                if let termination = try? encodeChunk(Data()) {
                    try? await base.send(termination)
                }
            }
            await base.closeWrite()
        }
    }

    // MARK: 接收

    func receive() async throws -> Data? {
        while true {
            let step = try withStateLock { () -> (plain: Data?, progressed: Bool,
                                                  eof: Bool, buffered: Int,
                                                  terminated: Bool) in
                if !plainBuffer.isEmpty {
                    let out = plainBuffer
                    plainBuffer = Data()
                    return (out, false, sawEOF, wireBuffer.count, sawTermination)
                }
                let progressed = try decryptStepLocked()
                return (nil, progressed, sawEOF, wireBuffer.count, sawTermination)
            }
            if let plain = step.plain { return plain }
            if step.progressed { continue }
            if step.terminated { return nil }
            if step.eof {
                // 响应头未剥离且无任何字节 = 服务端直接关闭；
                // 已剥离且停在块边界 = 正常关闭；其余为截断。
                if step.buffered == 0 { return nil }
                throw Upstream.UpstreamError.handshakeFailed(
                    "vmess 连接被截断（残留 \(step.buffered) 字节）")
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

    /// 推进一格接收状态机。调用方须持有 lock。
    private func decryptStepLocked() throws -> Bool {
        if !responseHeaderStripped {
            if legacy {
                // 旧版响应头：AES-CFB 流，内容 =
                // responseAuth||options||cmd||cmdLen||cmdData。
                guard wireBuffer.count >= 4 else { return false }
                let head = VMess.aesCFB(
                    key: responseKey, iv: responseIV,
                    data: Data(wireBuffer.prefix(4)), encrypt: false)
                let commandLength = Int([UInt8](head)[3])
                let total = 4 + commandLength
                guard wireBuffer.count >= total else { return false }
                let content = VMess.aesCFB(
                    key: responseKey, iv: responseIV,
                    data: Data(wireBuffer.prefix(total)),
                    encrypt: false)
                guard [UInt8](content)[0] == responseAuth else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "vmess 响应校验字节不符（uuid 可能不正确）")
                }
                wireBuffer.removeFirst(total)
                responseHeaderStripped = true
                return true
            }
            guard let result = try VMess.openResponseHeader(
                responseKey: responseKey, responseIV: responseIV,
                wire: Data(wireBuffer)) else { return false }
            wireBuffer.removeFirst(result.consumed)
            let content = [UInt8](result.content)
            guard content.count >= 4 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "vmess 响应头内容过短")
            }
            guard content[0] == responseAuth else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "vmess 响应校验字节不符（uuid 可能不正确）")
            }
            // content[1] options、content[2] cmd、content[3] cmd 长度；
            // cmd=1 为动态端口指令，本实现不复用连接，忽略其内容。
            let commandLength = Int(content[3])
            guard content.count >= 4 + commandLength else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "vmess 响应头指令截断")
            }
            responseHeaderStripped = true
            return true
        }

        if pendingChunkLength == nil {
            guard wireBuffer.count >= 2 else { return false }
            let length = (Int(wireBuffer[0]) << 8) | Int(wireBuffer[1])
            guard length <= 16384 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "vmess 数据块长度超限：\(length)")
            }
            wireBuffer.removeFirst(2)
            pendingChunkLength = length
            return true
        }

        guard let length = pendingChunkLength else {
            return false
        }
        guard wireBuffer.count >= length else { return false }
        let sealed = Data(wireBuffer.prefix(length))
        wireBuffer.removeFirst(length)
        pendingChunkLength = nil

        if length == tagLength {
            // 空块 = 结束标记（AEAD 时仍须校验 tag）。
            if security != .none {
                _ = try decodeChunk(sealed)
            }
            sawTermination = true
            return true
        }
        guard length > tagLength else {
            throw Upstream.UpstreamError.handshakeFailed(
                "vmess 数据块长度非法：\(length)")
        }
        let plain = try decodeChunk(sealed)
        if !plain.isEmpty { plainBuffer += plain }
        return true
    }

    private func decodeChunk(_ sealed: Data) throws -> Data {
        switch security {
        case .none:
            return sealed
        case .aes128GCM:
            defer { recvCount &+= 1 }
            return try VMess.aesGCMOpen(
                sealed, key: recvKey,
                nonce: VMess.chunkNonce(count: recvCount, bodyIV: responseIV),
                aad: nil)
        case .chacha20Poly1305:
            defer { recvCount &+= 1 }
            guard sealed.count >= 16 else {
                throw Upstream.UpstreamError.handshakeFailed("vmess 数据块过短")
            }
            do {
                let box = try ChaChaPoly.SealedBox(
                    nonce: ChaChaPoly.Nonce(data: VMess.chunkNonce(
                        count: recvCount, bodyIV: responseIV)),
                    ciphertext: Data(sealed.prefix(sealed.count - 16)),
                    tag: Data(sealed.suffix(16)))
                return try ChaChaPoly.open(box, using: SymmetricKey(data: recvKey))
            } catch {
                throw Upstream.UpstreamError.handshakeFailed(
                    "vmess 数据块解密校验失败")
            }
        }
    }

    func cancel() { base.cancel() }
}

// MARK: - VMess UDP 会话

/// ProxyUDPSession 适配：数据报 ↔ VMess 数据块一一对应。
final class VMessUDPSession: ProxyUDPSession, @unchecked Sendable {
    private let stream: VMessStream

    init(stream: VMessStream) { self.stream = stream }

    func sendDatagram(_ payload: Data) async throws {
        try await stream.sendDatagram(payload)
    }

    func receiveDatagram() async throws -> Data? {
        try await stream.receiveDatagram()
    }

    func cancel() { stream.cancel() }
}
