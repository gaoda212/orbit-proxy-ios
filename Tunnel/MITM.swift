import Foundation
import Network
import Security
import CryptoKit

// MARK: - MITM（TLS 终止 + HTTP/1.1 重写转发）
//
// 架构说明（为什么是「回环 TLS listener + 字节拼接」）：
// 客户端的 CONNECT 到达 LocalProxyServer 时，连接已经是一条明文 TCP
// NWConnection；Network.framework 没有把已有 NWConnection 原地升级为
// TLS 服务端的 API（NWParameters 在创建时固定，无 STARTTLS 式升级）。
// 因此每个 MITM 连接单独起一个 127.0.0.1 回环 NWListener（TLS 参数 +
// 该 host 的叶子证书 identity），再把客户端连接与一条到该 listener 的
// 明文 TCP 连接做原始字节拼接：客户端的 TLS 握手字节穿过拼接到达
// listener，由系统 TLS 栈终止，listener 交出的即解密后的 HTTP 字节流。
// 非 MITM 的 CONNECT 不走这里，保持原透传路径（见 LocalProxyServer）。
//
// 平台限制（如实标注，不假装）：
// 1. iOS 无证书签发 API（SecCertificateCreateWithData 只能导入），
//    本文件自写 ASN.1 DER 编码器构造 TBSCertificate，用
//    SecKeyCreateSignature 以 CA 私钥签名，完整实现自签 CA 与按 host
//    签发叶子证书（EC P-256、SAN、EKU serverAuth、有效期 397 天）。
// 2. SecIdentityCreateWithCertificate 仅 macOS 可用，iOS 无公开 API
//    把「证书 + 私钥」直接拼成 SecIdentity。本文件走 iOS 可用路径：
//    自写 PKCS#12（PFX）编码（未加密 keyBag + certBag + SHA-256 MAC，
//    随机口令仅存内存）后 SecPKCS12Import 导入得到 SecIdentity，
//    再 sec_identity_create_with_certificates 附上 CA 证书链。
//    该路径未经真机验证：若系统拒绝未加密 keyBag，leafIdentity 会抛
//    MITMError.identity，LocalProxyServer 据此回退透传并记日志；
//    届时替代设计是给 keyBag 加 PBES2 加密（编码器已预留结构）或
//    引入 BoringSSL 等自带 TLS 栈（同时解决下面第 3 点）。
// 3. 解密后向真实服务器重新加密：DIRECT 走 NWConnection TLS；
//    代理节点（http/socks5/ss/trojan/vless/…）之上用 SecureTransport
//    自定义 IO（Core/TLSClientStream.swift）在 ByteStream 上套 TLS
//    客户端，证书默认系统校验。SecureTransport 已 deprecated 但仍
//    可用，未经真机验证。
// 4. 客户端侧 ALPN 提供 h2 与 http/1.1：协商 h2 时走 HTTP/2
//    终止（帧解析/伪头/流控，每 stream 转译上游 HTTP/1.1，
//    见 HTTP2* 类型与 MITMSession.serveHTTP2）；协商
//    http/1.1 或无 ALPN 时按 HTTP/1.1 解析。WebSocket
//    Upgrade 在 101 后转原始双向转发（仅 HTTP/1.1 路径）。
//    QUIC 不解密。
// 5. CA 私钥存 Keychain（kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly，
//    扩展在后台需在首次解锁后可读）。与 App 共享需 keychain-access-groups
//    entitlement 包含 App Group ID；当前 project.yml 未声明（协调者需补），
//    缺失时自动回退到扩展自身 access group 并置 usedSharedAccessGroup=false，
//    此时 App 读不到 CA（导出接口在本文件、属 Tunnel target，App 无法
//    直接链接；协调者如需在 App 内展示/导出 CA，应把 MITMCAStore 迁到
//    Core 或经 App Group 共享 DER——证书是公开信息，可安全共享）。
// 6. CA 证书必须由用户手动安装并在「设置 > 通用 > 关于本机 > 证书信任
//    设置」中开启完全信任后，客户端才会接受叶子证书；App 无法代劳。
//    证书固定（pinning）的 App 仍会拒绝，属预期行为。

// MARK: - 脚本钩子预留接口（协调者接脚本引擎）

/// 交给脚本钩子的 HTTP 消息。body 仅在钩子声明 wantsBody 时填充；
/// 钩子在 proceed 中改动 method/url/headers/body 即生效
/// （url 改到其它 host 时会话会重连上游；body 改动后按 Content-Length 重组帧）。
public struct MITMHTTPMessage {
    public var method: String?       // 请求时有值
    public var url: String           // 完整 URL（https://host/path）
    public var statusCode: Int?      // 响应时有值
    public var headers: [(name: String, value: String)]
    public var body: Data?
    public init(method: String? = nil, url: String, statusCode: Int? = nil,
                headers: [(name: String, value: String)] = [], body: Data? = nil) {
        self.method = method
        self.url = url
        self.statusCode = statusCode
        self.headers = headers
        self.body = body
    }
}

public enum MITMScriptAction {
    /// 继续转发（可携带修改后的消息）。
    case proceed(MITMHTTPMessage)
    /// 请求阶段：直接以该消息作响应（statusCode/headers/body），不转发；
    /// 响应阶段：以该消息替换上游响应。
    case respond(MITMHTTPMessage)
    /// 中断连接。
    case abort(String)
}

/// 脚本引擎钩子。默认实现为不读 body、原样放行；
/// 协调者实现此协议并赋给 LocalProxyServer.scriptHook 即可接入，
/// 无需改 MITM 会话逻辑。实现须线程安全（多连接并发调用）。
public protocol MITMScriptHook: AnyObject, Sendable {
    /// 该 URL 是否有命中的 http-request / http-response 脚本。
    /// 无命中时调用方跳过钩子，避免头字典往返重排/合并重复头、
    /// 普通 HTTP 被无谓缓冲。默认 true（未知实现保守全量调用）。
    func mitmHasRequestScripts(url: String) -> Bool
    func mitmHasResponseScripts(url: String) -> Bool
    func mitmWantsRequestBody(url: String) -> Bool
    func mitmProcessRequest(_ message: MITMHTTPMessage) async throws -> MITMScriptAction
    func mitmWantsResponseBody(url: String, statusCode: Int) -> Bool
    func mitmProcessResponse(_ message: MITMHTTPMessage) async throws -> MITMScriptAction
}

public extension MITMScriptHook {
    func mitmHasRequestScripts(url: String) -> Bool { true }
    func mitmHasResponseScripts(url: String) -> Bool { true }
    func mitmWantsRequestBody(url: String) -> Bool { false }
    func mitmProcessRequest(_ message: MITMHTTPMessage) async throws -> MITMScriptAction {
        .proceed(message)
    }
    func mitmWantsResponseBody(url: String, statusCode: Int) -> Bool { false }
    func mitmProcessResponse(_ message: MITMHTTPMessage) async throws -> MITMScriptAction {
        .proceed(message)
    }
}

/// MITM 高频失败限流日志（会话/脚本/上游失败随请求出现，
/// 防 OrbitLog 落盘 IO 放大；文件级单例供各 MITM 类共用）。
private let mitmRateLogger = RateLimitedLogger()

/// 一次 MITM 会话的上下文（CONNECT 时刻的配置快照）。
struct MITMContext {
    var host: String
    var port: Int
    let profile: Profile
    let scriptHook: (any MITMScriptHook)?
    /// 已编译的重写引擎（LocalProxyServer 缓存传入，避免每会话重编译正则）。
    let urlEngine: URLRewriteEngine
    let headerEngine: HeaderRewriteEngine
    let mapLocalEngine: MapLocalEngine
    let bodyEngine: BodyRewriteEngine
    /// 规则决策节点：DIRECT 直连，其余经节点建连。
    var node: ProxyNode? = nil
    /// smart 组有序候选（决策时刻快照）：MITM 上行
    /// 建连/TLS 握手失败依次换下一个（最多 4 个，
    /// 与普通 CONNECT 路径同口径）；空 = 只用 node。
    var candidates: [ProxyNode] = []
    /// 候选失败回报（smart 降分），调用方注入。
    var onCandidateFailure: ((ProxyNode, Error) -> Void)? = nil
    /// 实际选中的上行节点回报（流量记录校正链尾）。
    var onUpstreamSelected: ((ProxyNode) -> Void)? = nil
    /// 上游是否套 TLS：CONNECT 目标默认 true；URL Rewrite
    /// header/脚本把 URL 改为 http/ws 时 false（明文上游，
    /// 与 Surge 一致），改回 https/wss 时 true。
    var upstreamUseTLS = true
}

struct MITMResult {
    let upload: Int64
    let download: Int64
    let failed: Bool
}

enum MITMError: Error, CustomStringConvertible {
    case keyGeneration(String)
    case keychain(status: OSStatus, message: String)
    case certificate(String)
    case identity(String)
    case http(String)
    case listener(String)

    var description: String {
        switch self {
        case .keyGeneration(let m): return "密钥生成失败：\(m)"
        case .keychain(let s, let m): return "Keychain 错误 \(s)：\(m)"
        case .certificate(let m): return "证书构造失败：\(m)"
        case .identity(let m): return "TLS identity 构造失败：\(m)"
        case .http(let m): return "HTTP 解析失败：\(m)"
        case .listener(let m): return "MITM listener 失败：\(m)"
        }
    }
}

// MARK: - ASN.1 DER 编码器（X.509 / PKCS#12 共用）

enum DER {
    static func tlv(tag: UInt8, content: Data) -> Data {
        var out = Data([tag])
        out += encodeLength(content.count)
        out += content
        return out
    }

    static func encodeLength(_ n: Int) -> Data {
        if n < 0x80 { return Data([UInt8(n)]) }
        var bytes: [UInt8] = []
        var v = n
        while v > 0 {
            bytes.insert(UInt8(v & 0xFF), at: 0)
            v >>= 8
        }
        return Data([0x80 | UInt8(bytes.count)] + bytes)
    }

    static func sequence(_ elements: [Data]) -> Data {
        tlv(tag: 0x30, content: elements.reduce(Data(), +))
    }

    /// SET OF：DER 要求按编码字节序排序。
    static func set(_ elements: [Data]) -> Data {
        let sorted = elements.sorted { [UInt8]($0).lexicographicallyPrecedes([UInt8]($1)) }
        return tlv(tag: 0x31, content: sorted.reduce(Data(), +))
    }

    /// 非负整数（大端字节，自动去多余前导零、必要时补 0x00 防符号位）。
    static func integer(unsignedBytes bytes: [UInt8]) -> Data {
        var b = bytes
        while b.count > 1, b.first == 0 { b.removeFirst() }
        if b.isEmpty { b = [0] }
        if let first = b.first, first & 0x80 != 0 { b.insert(0, at: 0) }
        return tlv(tag: 0x02, content: Data(b))
    }

    static func integer(_ value: Int) -> Data {
        precondition(value >= 0, "DER.integer 仅支持非负数")
        if value == 0 { return integer(unsignedBytes: [0]) }
        var bytes: [UInt8] = []
        var v = value
        while v > 0 {
            bytes.insert(UInt8(v & 0xFF), at: 0)
            v >>= 8
        }
        return integer(unsignedBytes: bytes)
    }

    static func oid(_ arcs: [UInt]) -> Data {
        precondition(arcs.count >= 2)
        var content = Data([UInt8(arcs[0] * 40 + arcs[1])])
        for arc in arcs.dropFirst(2) {
            var encoded: [UInt8] = [UInt8(arc & 0x7F)]
            var v = arc >> 7
            while v > 0 {
                encoded.insert(UInt8(v & 0x7F) | 0x80, at: 0)
                v >>= 7
            }
            content += Data(encoded)
        }
        return tlv(tag: 0x06, content: content)
    }

    static func utf8String(_ s: String) -> Data { tlv(tag: 0x0C, content: Data(s.utf8)) }
    static func ia5String(_ s: String) -> Data { tlv(tag: 0x16, content: Data(s.utf8)) }
    static func bmpString(_ s: String) -> Data {
        var bytes = Data()
        for unit in s.utf16 {
            bytes.append(UInt8(unit >> 8))
            bytes.append(UInt8(unit & 0xFF))
        }
        return tlv(tag: 0x1E, content: bytes)
    }
    static func boolean(_ b: Bool) -> Data { tlv(tag: 0x01, content: Data([b ? 0xFF : 0x00])) }
    static let null = Data([0x05, 0x00])
    static func octetString(_ d: Data) -> Data { tlv(tag: 0x04, content: d) }
    static func bitString(_ d: Data, unusedBits: Int = 0) -> Data {
        tlv(tag: 0x03, content: Data([UInt8(unusedBits)]) + d)
    }
    /// [n] EXPLICIT（构造型，内含完整 TLV）。
    static func explicit(_ tag: Int, _ content: Data) -> Data {
        tlv(tag: UInt8(0xA0 | tag), content: content)
    }
    /// [n] IMPLICIT 原始型（内容即值字节，如 SAN dNSName / AKI keyIdentifier）。
    static func implicitPrimitive(_ tag: Int, _ content: Data) -> Data {
        tlv(tag: UInt8(0x80 | tag), content: content)
    }

    /// 2050 年前用 UTCTime，否则 GeneralizedTime（RFC 5280）。
    static func time(_ date: Date) -> Data {
        let year = Calendar(identifier: .gregorian)
            .dateComponents(in: TimeZone(secondsFromGMT: 0)!, from: date).year ?? 1970
        let fmt = DateFormatter()
        fmt.locale = Locale(identifier: "en_US_POSIX")
        fmt.timeZone = TimeZone(secondsFromGMT: 0)
        if year < 2050 {
            fmt.dateFormat = "yyMMddHHmmss'Z'"
            return tlv(tag: 0x17, content: Data(fmt.string(from: date).utf8))
        }
        fmt.dateFormat = "yyyyMMddHHmmss'Z'"
        return tlv(tag: 0x18, content: Data(fmt.string(from: date).utf8))
    }
}

// MARK: - X.509 证书构造（EC P-256，ecdsa-with-SHA256）

enum X509Builder {
    static let oidECPublicKey: [UInt] = [1, 2, 840, 10045, 2, 1]
    static let oidPrime256v1: [UInt] = [1, 2, 840, 10045, 3, 1, 7]
    static let oidECDSAWithSHA256: [UInt] = [1, 2, 840, 10045, 4, 3, 2]
    static let oidRSAPublicKey: [UInt] = [1, 2, 840, 113549, 1, 1, 1]
    static let oidSHA256WithRSA: [UInt] = [1, 2, 840, 113549, 1, 1, 11]

    /// 公钥的 SubjectPublicKeyInfo 与原始公钥字节（SKI 计算用）。
    /// EC：外部表示即 X9.63 非压缩点；RSA：外部表示即 PKCS#1 RSAPublicKey DER。
    static func subjectPublicKeyInfo(_ publicKey: SecKey) throws -> (spki: Data, raw: Data) {
        let raw = try externalRepresentation(publicKey)
        let algId: Data
        switch keyType(publicKey) {
        case .ec:
            algId = DER.sequence([DER.oid(oidECPublicKey), DER.oid(oidPrime256v1)])
        case .rsa:
            algId = DER.sequence([DER.oid(oidRSAPublicKey), DER.null])
        }
        return (DER.sequence([algId, DER.bitString(raw)]), raw)
    }

    enum KeyKind { case ec, rsa }

    static func keyType(_ key: SecKey) -> KeyKind {
        let attrs = SecKeyCopyAttributes(key) as NSDictionary?
        let type = attrs?[kSecAttrKeyType] as? String
        return type == (kSecAttrKeyTypeRSA as String) ? .rsa : .ec
    }

    static func externalRepresentation(_ key: SecKey) throws -> Data {
        var error: Unmanaged<CFError>?
        guard let data = SecKeyCopyExternalRepresentation(key, &error) as Data? else {
            throw MITMError.certificate(
                "公钥导出失败：\(error?.takeRetainedValue().localizedDescription ?? "未知")")
        }
        return data
    }

    /// SubjectKeyIdentifier = SHA-1(公钥 BIT STRING 内容)，RFC 5280 推荐法 (1)。
    static func subjectKeyID(publicKeyRaw: Data) -> Data {
        Data(Insecure.SHA1.hash(data: publicKeyRaw))
    }

    private static func name(commonName: String?) -> Data {
        var rdns: [Data] = []
        // CN 上限 64 字符；超长 host 省略 CN（SAN 才是校验依据）。
        if let cn = commonName, !cn.isEmpty, cn.utf8.count <= 64 {
            rdns.append(DER.set([DER.sequence([DER.oid([2, 5, 4, 3]),
                                               DER.utf8String(cn)])]))
        }
        rdns.append(DER.set([DER.sequence([DER.oid([2, 5, 4, 10]),
                                           DER.utf8String("Orbit")])]))
        return DER.sequence(rdns)
    }

    private static func extensionOID(_ arcs: [UInt], critical: Bool, value: Data) -> Data {
        var parts = [DER.oid(arcs)]
        if critical { parts.append(DER.boolean(true)) }
        parts.append(DER.octetString(value))
        return DER.sequence(parts)
    }

    /// 从证书 DER 提取 subject Name 的完整 TLV（导入 CA 签叶子时
    /// 作 issuer 用，保证与 CA subject 逐字节一致）。
    /// Certificate ::= SEQ { tbs SEQ { [0] version?, serial, signature,
    /// issuer, validity, subject, ... }, ... }
    static func subjectNameDER(certDER: Data) -> Data? {
        let bytes = [UInt8](certDER)
        func readTLV(at offset: Int) -> (tag: UInt8, contentStart: Int,
                                          end: Int)? {
            guard offset + 2 <= bytes.count else { return nil }
            let tag = bytes[offset]
            var i = offset + 1
            // 多字节 tag 不出现在证书顶层结构，遇到即放弃。
            guard tag & 0x1F != 0x1F else { return nil }
            let firstLength = bytes[i]
            i += 1
            let length: Int
            if firstLength & 0x80 == 0 {
                length = Int(firstLength)
            } else {
                let count = Int(firstLength & 0x7F)
                guard count >= 1, count <= 4, i + count <= bytes.count
                else { return nil }
                var value = 0
                for _ in 0..<count {
                    value = value << 8 | Int(bytes[i])
                    i += 1
                }
                length = value
            }
            guard i + length <= bytes.count else { return nil }
            return (tag, i, i + length)
        }
        guard let outer = readTLV(at: 0), outer.tag == 0x30,
              let tbs = readTLV(at: outer.contentStart), tbs.tag == 0x30
        else { return nil }
        var offset = tbs.contentStart
        var fields: [(start: Int, end: Int)] = []
        while offset < tbs.end, fields.count < 8 {
            guard let field = readTLV(at: offset) else { return nil }
            fields.append((offset, field.end))
            offset = field.end
        }
        // 有 [0] version 时 subject 是第 6 个字段（下标 5），否则第 5 个。
        let hasVersion = fields.first.map { bytes[$0.start] == 0xA0 } ?? false
        let subjectIndex = hasVersion ? 5 : 4
        guard fields.count > subjectIndex else { return nil }
        let subject = fields[subjectIndex]
        return Data(bytes[subject.start..<subject.end])
    }

    /// 构造并签发证书，返回 DER。
    /// - issuerPrivateKey: 签名私钥（CA 自签时即自身私钥；叶子为 CA 私钥）。
    /// - dnsNames / ipAddresses: SAN（叶子必填其一；CA 传空）。
    static func buildCertificate(subjectCN: String?, issuerCN: String,
                                 subjectPublicKey: SecKey, issuerPrivateKey: SecKey,
                                 isCA: Bool, dnsNames: [String],
                                 ipAddresses: [Data], authorityKeyID: Data?,
                                 notBefore: Date, notAfter: Date,
                                 issuerNameDER: Data? = nil) throws -> Data {
        let (spki, rawPublic) = try subjectPublicKeyInfo(subjectPublicKey)
        let ski = subjectKeyID(publicKeyRaw: rawPublic)
        let issuerKind = keyType(issuerPrivateKey)
        let sigAlgId = DER.sequence([DER.oid(issuerKind == .ec
                                             ? oidECDSAWithSHA256 : oidSHA256WithRSA)]
                                    + (issuerKind == .rsa ? [DER.null] : []))

        var extensions: [Data] = []
        // basicConstraints (2.5.29.19)
        let bcValue = isCA
            ? DER.sequence([DER.boolean(true), DER.integer(0)])   // CA:true, pathLen 0
            : DER.sequence([])                                     // CA:false（空序列）
        extensions.append(extensionOID([2, 5, 29, 19], critical: true, value: bcValue))
        // keyUsage (2.5.29.15)：CA = keyCertSign|cRLSign（bit5|bit6）；
        // 叶子 = digitalSignature（bit0，TLS 1.2/1.3 服务端签名所需）。
        if isCA {
            extensions.append(extensionOID([2, 5, 29, 15], critical: true,
                                           value: DER.bitString(Data([0x06]), unusedBits: 1)))
        } else {
            extensions.append(extensionOID([2, 5, 29, 15], critical: true,
                                           value: DER.bitString(Data([0x80]), unusedBits: 7)))
        }
        // subjectKeyIdentifier (2.5.29.14)
        extensions.append(extensionOID([2, 5, 29, 14], critical: false,
                                       value: DER.octetString(ski)))
        if let aki = authorityKeyID {
            // authorityKeyIdentifier (2.5.29.35)：SEQ { [0] keyIdentifier }
            extensions.append(extensionOID(
                [2, 5, 29, 35], critical: false,
                value: DER.sequence([DER.implicitPrimitive(0, aki)])))
        }
        if !isCA {
            // extKeyUsage (2.5.29.37)：serverAuth (1.3.6.1.5.5.7.3.1)
            extensions.append(extensionOID(
                [2, 5, 29, 37], critical: false,
                value: DER.sequence([DER.oid([1, 3, 6, 1, 5, 5, 7, 3, 1])])))
            // subjectAltName (2.5.29.17)：dNSName [2] IA5 / iPAddress [7] OCTET
            var names: [Data] = dnsNames.map { DER.implicitPrimitive(2, Data($0.utf8)) }
            names += ipAddresses.map { DER.implicitPrimitive(7, $0) }
            guard !names.isEmpty else {
                throw MITMError.certificate("叶子证书缺少 SAN")
            }
            extensions.append(extensionOID([2, 5, 29, 17], critical: false,
                                           value: DER.sequence(names)))
        }

        var serial = [UInt8](ProxyRandom.bytes(16))
        serial[0] &= 0x7F
        if serial.allSatisfy({ $0 == 0 }) { serial[15] = 1 }

        let tbs = DER.sequence([
            DER.explicit(0, DER.integer(2)),                    // version v3
            DER.integer(unsignedBytes: serial),
            sigAlgId,
            // 导入 CA 时 issuer 必须与 CA 证书 subject 逐字节一致，
            // 否则链校验失败；自签 CA 用 name(CN) 构造。
            issuerNameDER ?? name(commonName: issuerCN),
            DER.sequence([DER.time(notBefore), DER.time(notAfter)]),
            name(commonName: subjectCN),
            spki,
            DER.explicit(3, DER.sequence(extensions)),
        ])

        let algorithm: SecKeyAlgorithm = issuerKind == .ec
            ? .ecdsaSignatureMessageX962SHA256
            : .rsaSignatureMessagePKCS1v15SHA256
        guard SecKeyIsAlgorithmSupported(issuerPrivateKey, .sign, algorithm) else {
            throw MITMError.certificate("CA 私钥不支持签名算法 \(algorithm)")
        }
        var error: Unmanaged<CFError>?
        guard let signature = SecKeyCreateSignature(
            issuerPrivateKey, algorithm, tbs as CFData, &error) as Data? else {
            throw MITMError.certificate(
                "证书签名失败：\(error?.takeRetainedValue().localizedDescription ?? "未知")")
        }
        // EC 签名外部表示即 DER ECDSA-Sig-Value，正是 X.509 所需格式。
        return DER.sequence([tbs, sigAlgId, DER.bitString(signature)])
    }
}

// MARK: - PKCS#12 编码（iOS 拼 SecIdentity 的唯一公开路径）
//
// PFX ::= SEQ { version 3, authSafe ContentInfo(data), macData }
// SafeContents 内含：keyBag（未加密 PrivateKeyInfo）+ 叶子 certBag
// + CA certBag（供证书链）；keyBag 与叶子 certBag 带相同 localKeyId
// 属性以便导入时配对。口令随机生成、仅存内存、用完即弃；MAC 用
// PKCS#12 KDF（SHA-256，ID=3）+ HMAC-SHA256（RFC 7292）。
// 已知风险（文件头限制 2）：系统是否接受未加密 keyBag 未经真机验证。

enum PKCS12Builder {
    private static let oidData: [UInt] = [1, 2, 840, 113549, 1, 7, 1]
    private static let oidKeyBag: [UInt] = [1, 2, 840, 113549, 1, 12, 10, 1, 1]
    private static let oidCertBag: [UInt] = [1, 2, 840, 113549, 1, 12, 10, 1, 3]
    private static let oidX509Cert: [UInt] = [1, 2, 840, 113549, 1, 9, 22, 1]
    private static let oidFriendlyName: [UInt] = [1, 2, 840, 113549, 1, 9, 20]
    private static let oidLocalKeyID: [UInt] = [1, 2, 840, 113549, 1, 9, 21]
    private static let oidSHA256: [UInt] = [2, 16, 840, 1, 101, 3, 4, 2, 1]

    static func build(leafCertDER: Data, leafPrivateKey: SecKey,
                      caCertDER: Data?, friendlyName: String,
                      localKeyID: Data, passphrase: String) throws -> Data {
        let attributes = DER.set([
            DER.sequence([DER.oid(oidFriendlyName),
                          DER.set([DER.bmpString(friendlyName)])]),
            DER.sequence([DER.oid(oidLocalKeyID),
                          DER.set([DER.octetString(localKeyID)])]),
        ])
        let keyBag = DER.sequence([
            DER.oid(oidKeyBag),
            DER.explicit(0, try privateKeyInfo(leafPrivateKey)),
            attributes,
        ])
        func certBag(_ der: Data, withAttributes: Bool) -> Data {
            var parts = [
                DER.oid(oidCertBag),
                DER.explicit(0, DER.sequence([
                    DER.oid(oidX509Cert),
                    DER.explicit(0, DER.octetString(der)),
                ])),
            ]
            if withAttributes { parts.append(attributes) }
            return DER.sequence(parts)
        }
        var bags = [keyBag, certBag(leafCertDER, withAttributes: true)]
        if let caCertDER { bags.append(certBag(caCertDER, withAttributes: false)) }
        let safeContents = DER.sequence(bags)
        let authSafe = DER.sequence([contentInfo(data: safeContents)])
        let salt = ProxyRandom.bytes(16)
        let iterations = 2048
        let macKey = kdf(password: passphrase, salt: salt,
                         iterations: iterations, id: 3, keyLength: 32)
        let mac = Data(HMAC<SHA256>.authenticationCode(
            for: authSafe, using: SymmetricKey(data: macKey)))
        let macData = DER.sequence([
            DER.sequence([
                DER.sequence([DER.oid(oidSHA256), DER.null]),
                DER.octetString(mac),
            ]),
            DER.octetString(salt),
            DER.integer(iterations),
        ])
        return DER.sequence([DER.integer(3), contentInfo(data: authSafe), macData])
    }

    private static func contentInfo(data: Data) -> Data {
        DER.sequence([DER.oid(oidData),
                      DER.explicit(0, DER.octetString(data))])
    }

    /// PrivateKeyInfo（PKCS#8）。
    /// EC 私钥外部表示为 X9.63：04 || X || Y || K（P-256 共 97 字节）；
    /// RSA 私钥外部表示即 PKCS#1 DER。
    private static func privateKeyInfo(_ key: SecKey) throws -> Data {
        let raw = try X509Builder.externalRepresentation(key)
        switch X509Builder.keyType(key) {
        case .ec:
            guard raw.count == 97, raw.first == 0x04 else {
                throw MITMError.identity("EC 私钥外部表示异常（\(raw.count) 字节）")
            }
            let publicPoint = Data(raw.prefix(65))
            let scalar = Data(raw.suffix(32))
            let ecPrivateKey = DER.sequence([
                DER.integer(1),
                DER.octetString(scalar),
                DER.explicit(1, DER.bitString(publicPoint)),
            ])
            return DER.sequence([
                DER.integer(0),
                DER.sequence([DER.oid(X509Builder.oidECPublicKey),
                              DER.oid(X509Builder.oidPrime256v1)]),
                DER.octetString(ecPrivateKey),
            ])
        case .rsa:
            return DER.sequence([
                DER.integer(0),
                DER.sequence([DER.oid(X509Builder.oidRSAPublicKey), DER.null]),
                DER.octetString(raw),
            ])
        }
    }

    /// PKCS#12 KDF（RFC 7292 附录 B），SHA-256：u=32（输出），v=64（分组）。
    static func kdf(password: String, salt: Data, iterations: Int,
                    id: UInt8, keyLength: Int) -> Data {
        let u = 32, v = 64
        let diversifier = Data(repeating: id, count: v)
        func expanded(_ input: Data) -> Data {
            // 重复 input 填满 ceil(len/v)*v 字节（RFC 7292 附录 B 的 S / P）。
            guard !input.isEmpty else { return Data() }
            let target = ((input.count + v - 1) / v) * v
            var out = Data()
            while out.count < target { out += input }
            return Data(out.prefix(target))
        }
        // 口令编码为 BMPString（UTF-16BE + 00 00 终止）；空口令按 RFC 不参与。
        var passwordBytes = Data()
        if !password.isEmpty {
            for unit in password.utf16 {
                passwordBytes.append(UInt8(unit >> 8))
                passwordBytes.append(UInt8(unit & 0xFF))
            }
            passwordBytes += Data([0, 0])
        }
        var material = expanded(salt) + expanded(passwordBytes)
        var output = Data()
        while output.count < keyLength {
            var block = Data(SHA256.hash(data: diversifier + material))
            for _ in 1..<max(iterations, 1) {
                block = Data(SHA256.hash(data: block))
            }
            output += block
            if output.count >= keyLength { break }
            // B = block 重复至 v 字节；material 每 v 字节分组加 B+1（大端）。
            let b = Data((0..<(v / u)).flatMap { _ in [UInt8](block) })
            var updated = Data()
            var offset = 0
            while offset < material.count {
                var group = [UInt8](material[offset..<min(offset + v, material.count)])
                var carry = 1
                for i in stride(from: group.count - 1, through: 0, by: -1) {
                    let sum = Int(group[i]) + Int(b[i % v]) + carry
                    group[i] = UInt8(sum & 0xFF)
                    carry = sum >> 8
                }
                updated += Data(group)
                offset += v
            }
            material = updated
        }
        return Data(output.prefix(keyLength))
    }
}

// MARK: - 本地 CA 管理

/// 本地 CA：EC P-256 密钥对存 Keychain，自签 CA 证书存 Keychain，
/// 按 host 签发叶子证书并缓存 identity。线程安全（内部锁）。
final class MITMCAStore: @unchecked Sendable {
    static let caCommonName = "Orbit MITM CA"
    private static let keyTag = Data("com.example.orbit.mitm.ca.key".utf8)
    private static let certLabel = "com.example.orbit.mitm.ca.cert"

    /// 用户手动信任 CA 的说明（App 展示用；证书 DER/PEM 见导出接口）。
    static let installationInstructions = """
        1. 将 CA 证书（DER/PEM）保存到设备并安装描述文件：\
        设置 > 通用 > VPN 与设备管理。
        2. 开启完全信任：设置 > 通用 > 关于本机 > 证书信任设置，\
        打开 Orbit MITM CA 的开关。
        3. 未完成第 2 步前，MITM 域名的 HTTPS 连接会被客户端拒绝；\
        证书固定的 App 即使信任 CA 也会拒绝，属预期行为。
        """

    private let lock = NSLock()
    private var effectiveAccessGroup: String?
    /// 是否成功使用共享 access group（false 表示 entitlement 缺失已回退，
    /// App 与 Tunnel 读不到同一把 CA 密钥，协调者需补 entitlement）。
    private(set) var usedSharedAccessGroup: Bool
    private var cachedCA: (key: SecKey, cert: SecCertificate, der: Data, ski: Data)?
    /// cachedCA 的 issuer Name DER（导入 CA 为其 subject 原文；
    /// 本地自签 CA 为 nil，签发时按 CN 构造）。
    private var cachedIssuerNameDER: Data?
    /// cachedCA 来源标识：local，或导入 p12 的内容哈希（配置变更检测）。
    private var cachedCASource = ""
    /// [MITM] ca-p12 / ca-passphrase 配置（configure 注入）。
    private var configuredP12: String?
    private var configuredPassphrase: String?
    /// [MITM] ca-keystore-name / server-certificates 引用的
    /// [Keystore] 所在 profile（configure 注入）。
    private var configuredProfile: Profile?
    private var configuredCAKeystoreName: String?
    private var serverCertificates: [(pattern: String, name: String)] = []
    /// 已失败过的导入来源哈希，避免每连接重试+刷日志。
    private var failedImportSource: String?
    private var leafCache: [String: (identity: sec_identity_t, expiry: Date)] = [:]

    /// 注入 [MITM] 配置（LocalProxyServer 在预生成/首个连接前调用）。
    /// ca-p12 变化时清缓存，下次 ensureCA 重新导入；ca-p12 为空
    /// 表示用本地自签 CA。口令不落日志。
    func configure(mitm: MITMConfig) {
        configure(profile: nil, mitm: mitm)
    }

    /// 注入完整 profile：ca-keystore-name 优先于 ca-p12
    /// （Surge 手册语义）；server-certificates 为
    /// `host:keystore名, *.example.com:keystore名` 列表，
    /// 命中 host 直接呈现自有证书而非 CA 签发叶子。
    func configure(profile: Profile?, mitm: MITMConfig) {
        var p12 = mitm.options["ca-p12"]?.trimmingCharacters(
            in: .whitespacesAndNewlines)
        var passphrase = mitm.options["ca-passphrase"]
        let caKeystoreName = mitm.options["ca-keystore-name"]?
            .trimmingCharacters(in: .whitespaces)
        if let caKeystoreName, !caKeystoreName.isEmpty,
           let profile,
           let item = Keystore.item(named: caKeystoreName,
                                    profile: profile),
           item.type == "p12" {
            p12 = item.base64
            passphrase = item.password
        } else if let caKeystoreName, !caKeystoreName.isEmpty {
            // configure 随连接调用：同名只记一次防刷屏。
            OrbitLog.warnOnce(
                "mitm-ca-keystore-\(caKeystoreName)", .mitm,
                "MITM ca-keystore-name=\(caKeystoreName) "
                + "在 [Keystore] 中不存在或非 p12，回退 ca-p12/本地 CA")
        }
        let serverCerts = Self.parseServerCertificates(
            mitm.options["server-certificates"])
        lock.lock()
        defer { lock.unlock() }
        let profileChanged = configuredProfile != profile
        if configuredP12 != p12 || configuredPassphrase != passphrase
            || configuredCAKeystoreName != caKeystoreName
            || profileChanged {
            configuredP12 = (p12?.isEmpty == true) ? nil : p12
            configuredPassphrase = passphrase
            configuredCAKeystoreName = caKeystoreName
            configuredProfile = profile
            serverCertificates = serverCerts
            cachedCA = nil
            cachedIssuerNameDER = nil
            cachedCASource = ""
            failedImportSource = nil
            leafCache.removeAll()
        } else {
            serverCertificates = serverCerts
        }
    }

    static func parseServerCertificates(_ raw: String?)
        -> [(pattern: String, name: String)] {
        guard let raw else { return [] }
        return raw.split(separator: ",").compactMap { part in
            let piece = part.trimmingCharacters(in: .whitespaces)
            guard let colon = piece.lastIndex(of: ":") else {
                return nil
            }
            let pattern = String(piece[..<colon])
                .trimmingCharacters(in: .whitespaces).lowercased()
            let name = String(piece[piece.index(after: colon)...])
                .trimmingCharacters(in: .whitespaces)
            guard !pattern.isEmpty, !name.isEmpty else { return nil }
            return (pattern, name)
        }
    }

    /// 是否配置了导入 CA（设置页/日志展示用，不含口令）。
    var usesImportedCA: Bool {
        lock.lock(); defer { lock.unlock() }
        return configuredP12 != nil
    }

    /// - Parameter accessGroup: 默认 App Group ID（需 keychain-access-groups
    ///   entitlement 包含该 ID 才能与 App 共享；缺失时自动回退并记录）。
    init(accessGroup: String? = SharedConfig.appGroup) {
        effectiveAccessGroup = accessGroup
        usedSharedAccessGroup = accessGroup != nil
    }

    // MARK: CA 生命周期

    /// 确保 CA 存在（不存在则生成密钥 + 自签证书并存 Keychain）。
    /// 密钥在而证书不在时以同一密钥重签（用户已信任的旧证书将失效，
    /// 需重新安装信任）；证书在而密钥不在时整套重建。
    @discardableResult
    func ensureCA() throws -> (cert: SecCertificate, der: Data, ski: Data) {
        lock.lock()
        defer { lock.unlock() }
        let result: (cert: SecCertificate, der: Data, ski: Data)
        if let cachedCA {
            result = (cachedCA.cert, cachedCA.der, cachedCA.ski)
        } else if let imported = tryImportConfiguredCA() {
            result = imported
        } else {
            do {
                result = try ensureCALocked()
            } catch let MITMError.keychain(status, _) where status == errSecMissingEntitlement
                        && effectiveAccessGroup != nil {
                // keychain-access-groups entitlement 未声明：回退自身 group 重试一次。
                OrbitLog.warn(.mitm,
                    "MITM CA 共享 access group 不可用（entitlement 缺失），回退扩展自身 Keychain")
                effectiveAccessGroup = nil
                usedSharedAccessGroup = false
                result = try ensureCALocked()
            }
        }
        // 发布公开 CA 证书到 App Group，供 App 设置页导出安装。
        // 仅在变化时写，避免每次连接都写 UserDefaults。
        if SharedConfig.loadMITMCACertificateDER() != result.der {
            SharedConfig.saveMITMCACertificateDER(result.der)
        }
        return result
    }

    private func ensureCALocked() throws -> (cert: SecCertificate, der: Data, ski: Data) {
        let existingKey = try loadCAKey()
        let existingCert = try loadCACert()
        if let key = existingKey, let (cert, der) = existingCert {
            let ski = try ski(of: key)
            cachedCA = (key, cert, der, ski)
            cachedIssuerNameDER = nil
            cachedCASource = "local"
            return (cert, der, ski)
        }
        let key: SecKey
        if let existingKey {
            key = existingKey
            OrbitLog.warn(.mitm,
                "MITM CA 证书缺失，以已有密钥重签（需重新安装信任）")
        } else {
            if existingCert != nil {
                OrbitLog.warn(.mitm,
                    "MITM CA 私钥缺失，整套重建（需重新安装信任）")
                try deleteCACert()
            }
            key = try generateCAKey()
        }
        guard let publicKey = SecKeyCopyPublicKey(key) else {
            throw MITMError.certificate("无法取得 CA 公钥")
        }
        let now = Date()
        let der = try X509Builder.buildCertificate(
            subjectCN: Self.caCommonName, issuerCN: Self.caCommonName,
            subjectPublicKey: publicKey, issuerPrivateKey: key,
            isCA: true, dnsNames: [], ipAddresses: [], authorityKeyID: nil,
            notBefore: now.addingTimeInterval(-86_400),
            notAfter: now.addingTimeInterval(10 * 365.25 * 86_400))
        guard let cert = SecCertificateCreateWithData(nil, der as CFData) else {
            throw MITMError.certificate("自签 CA 证书 DER 不被系统接受")
        }
        try storeCACert(cert)
        let ski = try ski(of: key)
        cachedCA = (key, cert, der, ski)
        cachedIssuerNameDER = nil
        cachedCASource = "local"
        return (cert, der, ski)
    }

    /// 尝试导入 [MITM] ca-p12 作为 CA identity。成功返回 CA 三元组
    /// 并缓存（私钥只在内存，不写 Keychain——配置本身已含私钥材料，
    /// 避免再复制一份）；未配置返回 nil；导入失败明确日志后返回 nil，
    /// 调用方回退本地自签 CA（同一来源只失败一次，不反复重试刷屏）。
    /// ca-p12 形态：base64 文本（Surge 写法，可含换行），或本地
    /// 绝对路径 / file://（App Group 容器内文件）。
    /// 须在 lock 内调用（ensureCA 已持锁）。
    private func tryImportConfiguredCA()
        -> (cert: SecCertificate, der: Data, ski: Data)? {
        guard let p12Text = configuredP12, !p12Text.isEmpty else {
            return nil
        }
        let sourceID = SHA256.hash(data: Data(p12Text.utf8))
            .map { String(format: "%02x", $0) }.joined()
        if failedImportSource == sourceID { return nil }
        do {
            let p12Data = try Self.decodeP12(p12Text)
            let identity = try Self.importP12Identity(
                data: p12Data, passphrase: configuredPassphrase)
            var certRef: SecCertificate?
            guard SecIdentityCopyCertificate(identity, &certRef)
                    == errSecSuccess, let cert = certRef else {
                throw MITMError.identity("ca-p12 中无证书")
            }
            var keyRef: SecKey?
            guard SecIdentityCopyPrivateKey(identity, &keyRef)
                    == errSecSuccess, let key = keyRef else {
                throw MITMError.identity("ca-p12 中无私钥")
            }
            // 签名能力预检：EC/RSA 且支持 SHA256 签名才可用作 CA。
            let algorithm: SecKeyAlgorithm =
                X509Builder.keyType(key) == .rsa
                ? .rsaSignatureMessagePKCS1v15SHA256
                : .ecdsaSignatureMessageX962SHA256
            guard SecKeyIsAlgorithmSupported(key, .sign, algorithm) else {
                throw MITMError.identity(
                    "ca-p12 私钥不支持 SHA256 签名（仅 EC/RSA CA 可用）")
            }
            let der = SecCertificateCopyData(cert) as Data
            let ski = try ski(of: key)
            cachedCA = (key, cert, der, ski)
            cachedIssuerNameDER = X509Builder.subjectNameDER(certDER: der)
            cachedCASource = sourceID
            leafCache.removeAll()
            OrbitLog.info(.mitm,
                "MITM 已导入配置 CA（ca-p12），"
                + "叶子证书将由该 CA 签发；请确保设备已信任该 CA")
            return (cert, der, ski)
        } catch {
            failedImportSource = sourceID
            OrbitLog.warn(.mitm,
                "MITM ca-p12 导入失败，回退本地自签 CA：\(error)")
            return nil
        }
    }

    /// ca-p12 文本 -> PKCS#12 字节：base64（去空白）或本地文件。
    private static func decodeP12(_ text: String) throws -> Data {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        if trimmed.hasPrefix("/") || trimmed.hasPrefix("file://") {
            let url = trimmed.hasPrefix("file://")
                ? URL(string: trimmed) : URL(fileURLWithPath: trimmed)
            guard let url, let data = try? Data(contentsOf: url),
                  !data.isEmpty else {
                throw MITMError.identity("ca-p12 文件不可读：\(trimmed)")
            }
            return data
        }
        let compact = trimmed.filter { !$0.isWhitespace }
        guard let data = Data(base64Encoded: compact), !data.isEmpty else {
            throw MITMError.identity("ca-p12 不是合法 base64")
        }
        return data
    }

    /// SecPKCS12Import 导入 identity：依次尝试配置口令、空口令、
    /// 无口令参数（不同工具导出的 p12 对空口令处理不一致）。
    private static func importP12Identity(data: Data,
                                          passphrase: String?) throws
        -> SecIdentity {
        var attempts: [String?] = []
        if let passphrase { attempts.append(passphrase) }
        attempts.append("")
        attempts.append(nil)
        var lastStatus: OSStatus = errSecParam
        for attempt in attempts {
            var items: CFArray?
            let options: CFDictionary
            if let attempt {
                options = [kSecImportExportPassphrase as String: attempt]
                    as CFDictionary
            } else {
                options = [:] as CFDictionary
            }
            let status = SecPKCS12Import(data as CFData, options, &items)
            lastStatus = status
            guard status == errSecSuccess,
                  let dicts = items as? [[String: Any]] else { continue }
            for dict in dicts {
                if let identity = dict[kSecImportItemIdentity as String] {
                    return identity as! SecIdentity
                }
            }
        }
        throw MITMError.identity(
            "SecPKCS12Import 失败（status=\(lastStatus)），"
            + "请核对 ca-p12 内容与 ca-passphrase")
    }

    /// 删除 CA 密钥与证书并清缓存（下次 ensureCA 生成全新 CA，
    /// 用户须重新安装信任；已签发叶子随之失效）。
    func resetCA() throws {
        lock.lock()
        defer { lock.unlock() }
        cachedCA = nil
        cachedIssuerNameDER = nil
        cachedCASource = ""
        failedImportSource = nil
        leafCache.removeAll()
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.keyTag,
        ]
        if let g = effectiveAccessGroup { query[kSecAttrAccessGroup as String] = g }
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw MITMError.keychain(status: status, message: "删除 CA 私钥")
        }
        try deleteCACert()
    }

    // MARK: CA 导出（供用户安装信任；证书为公开信息）

    func caCertificateDER() throws -> Data { try ensureCA().der }

    func caCertificatePEM() throws -> String {
        let base64 = try caCertificateDER().base64EncodedString()
        var lines: [String] = []
        var idx = base64.startIndex
        while idx < base64.endIndex {
            let end = base64.index(idx, offsetBy: 64, limitedBy: base64.endIndex)
                ?? base64.endIndex
            lines.append(String(base64[idx..<end]))
            idx = end
        }
        return "-----BEGIN CERTIFICATE-----\n"
            + lines.joined(separator: "\n")
            + "\n-----END CERTIFICATE-----\n"
    }

    /// SHA-256 指纹（冒号分隔大写十六进制），供用户核对安装的是本机 CA。
    func caFingerprintSHA256() throws -> String {
        SHA256.hash(data: try caCertificateDER())
            .map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    // MARK: 叶子证书 identity

    /// 按 host 签发（或取缓存）叶子证书 identity，供 TLS listener 使用。
    /// 叶子私钥为临时密钥、不落盘；缓存上限 128 个 host，过期自动重签。
    func leafIdentity(forHost host: String) throws -> sec_identity_t {
        let normalized = host.lowercased()
        // server-certificates：命中 host 呈现自有证书
        // （Keystore p12 + 证书链），不经 CA 签发。
        lock.lock()
        let serverCertName = serverCertificates.first {
            MITMHostnameMatcher.matches(host: normalized,
                                        patterns: [$0.pattern])
        }?.name
        let profileForCert = configuredProfile
        lock.unlock()
        if let serverCertName, let profileForCert {
            if let identity = Keystore.identity(
                named: serverCertName, profile: profileForCert) {
                let chain = Keystore.certificateChain(
                    named: serverCertName, profile: profileForCert)
                if let withChain = sec_identity_create_with_certificates(
                    identity, chain as CFArray) {
                    return withChain
                }
                if let base = sec_identity_create(identity) {
                    return base
                }
            }
            OrbitLog.warnOnce(
                "mitm-server-cert-\(normalized):\(serverCertName)",
                .mitm,
                "MITM server-certificates "
                + "\(normalized):\(serverCertName) 导入失败，"
                + "回退 CA 签发叶子")
        }
        lock.lock()
        if let hit = leafCache[normalized], hit.expiry > Date() {
            lock.unlock()
            return hit.identity
        }
        lock.unlock()

        let ca = try ensureCA()
        lock.lock()
        let caKey = cachedCA?.key
        let issuerNameDER = cachedIssuerNameDER
        lock.unlock()
        guard let caKey else { throw MITMError.certificate("CA 私钥不可用") }

        let leafKey = try generateEphemeralKey()
        guard let leafPublic = SecKeyCopyPublicKey(leafKey) else {
            throw MITMError.certificate("无法取得叶子公钥")
        }
        // SAN：IP 字面量用 iPAddress，其余用 dNSName。
        var dnsNames: [String] = []
        var ipAddresses: [Data] = []
        if let ip = Self.ipAddressBytes(normalized) {
            ipAddresses = [ip]
        } else {
            dnsNames = [normalized]
        }
        let now = Date()
        let expiry = now.addingTimeInterval(396 * 86_400)
        let leafDER = try X509Builder.buildCertificate(
            subjectCN: normalized,
            issuerCN: (SecCertificateCopySubjectSummary(ca.cert)
                       as String?) ?? Self.caCommonName,
            subjectPublicKey: leafPublic, issuerPrivateKey: caKey,
            isCA: false, dnsNames: dnsNames, ipAddresses: ipAddresses,
            authorityKeyID: ca.ski,
            notBefore: now.addingTimeInterval(-86_400), notAfter: expiry,
            issuerNameDER: issuerNameDER)
        guard SecCertificateCreateWithData(nil, leafDER as CFData) != nil else {
            throw MITMError.certificate("叶子证书 DER 不被系统接受（\(normalized)）")
        }
        let (_, leafRawPublic) = try X509Builder.subjectPublicKeyInfo(leafPublic)
        let passphrase = UUID().uuidString
        let p12 = try PKCS12Builder.build(
            leafCertDER: leafDER, leafPrivateKey: leafKey, caCertDER: ca.der,
            friendlyName: normalized,
            localKeyID: X509Builder.subjectKeyID(publicKeyRaw: leafRawPublic),
            passphrase: passphrase)
        let identity = try importIdentity(p12: p12, passphrase: passphrase, caCert: ca.cert)

        lock.lock()
        if leafCache.count >= 128 { leafCache.removeAll() }
        leafCache[normalized] = (identity, expiry)
        lock.unlock()
        return identity
    }

    private func importIdentity(p12: Data, passphrase: String,
                                caCert: SecCertificate) throws -> sec_identity_t {
        var items: CFArray?
        let status = SecPKCS12Import(
            p12 as CFData,
            [kSecImportExportPassphrase as String: passphrase] as CFDictionary,
            &items)
        guard status == errSecSuccess,
              let dicts = items as? [[String: Any]],
              let first = dicts.first,
              first[kSecImportItemIdentity as String] != nil else {
            throw MITMError.identity(
                "SecPKCS12Import 失败（status=\(status)）；系统可能不接受未加密 keyBag，"
                + "见 MITM.swift 文件头限制 2 的替代设计")
        }
        let secIdentity = first[kSecImportItemIdentity as String] as! SecIdentity
        guard let base = sec_identity_create(secIdentity) else {
            throw MITMError.identity("sec_identity_create 返回 nil")
        }
        // 附上 CA 证书链；失败则退回仅叶子（根已由用户信任时足够）。
        // 注意：该 API 首参是 SecIdentity，不是 sec_identity_t。
        return sec_identity_create_with_certificates(secIdentity, [caCert] as CFArray) ?? base
    }

    // MARK: Keychain 细节

    private func ski(of privateKey: SecKey) throws -> Data {
        guard let publicKey = SecKeyCopyPublicKey(privateKey) else {
            throw MITMError.certificate("无法取得公钥计算 SKI")
        }
        let (_, raw) = try X509Builder.subjectPublicKeyInfo(publicKey)
        return X509Builder.subjectKeyID(publicKeyRaw: raw)
    }

    private func generateCAKey() throws -> SecKey {
        var privateAttrs: [String: Any] = [
            kSecAttrIsPermanent as String: true,
            kSecAttrApplicationTag as String: Self.keyTag,
            // 扩展在后台运行、设备已首次解锁后需可读；ThisDeviceOnly 防备份迁移。
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        if let g = effectiveAccessGroup { privateAttrs[kSecAttrAccessGroup as String] = g }
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
            kSecPrivateKeyAttrs as String: privateAttrs,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            let cfError = error?.takeRetainedValue()
            if let cfError, CFErrorGetCode(cfError) == Int(errSecMissingEntitlement) {
                throw MITMError.keychain(status: errSecMissingEntitlement,
                                         message: "生成 CA 私钥")
            }
            throw MITMError.keyGeneration(cfError?.localizedDescription ?? "未知")
        }
        return key
    }

    private func generateEphemeralKey() throws -> SecKey {
        let attrs: [String: Any] = [
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecAttrKeySizeInBits as String: 256,
        ]
        var error: Unmanaged<CFError>?
        guard let key = SecKeyCreateRandomKey(attrs as CFDictionary, &error) else {
            throw MITMError.keyGeneration(
                error?.takeRetainedValue().localizedDescription ?? "未知")
        }
        return key
    }

    private func loadCAKey() throws -> SecKey? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassKey,
            kSecAttrApplicationTag as String: Self.keyTag,
            kSecAttrKeyType as String: kSecAttrKeyTypeECSECPrimeRandom,
            kSecReturnRef as String: true,
        ]
        if let g = effectiveAccessGroup { query[kSecAttrAccessGroup as String] = g }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let item, CFGetTypeID(item) == SecKeyGetTypeID() else { return nil }
            return (item as! SecKey)
        case errSecItemNotFound:
            return nil
        default:
            throw MITMError.keychain(status: status, message: "读取 CA 私钥")
        }
    }

    private func loadCACert() throws -> (SecCertificate, Data)? {
        var query: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: Self.certLabel,
            kSecReturnRef as String: true,
        ]
        if let g = effectiveAccessGroup { query[kSecAttrAccessGroup as String] = g }
        var item: CFTypeRef?
        let status = SecItemCopyMatching(query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let item, CFGetTypeID(item) == SecCertificateGetTypeID() else { return nil }
            let cert = item as! SecCertificate
            return (cert, SecCertificateCopyData(cert) as Data)
        case errSecItemNotFound:
            return nil
        default:
            throw MITMError.keychain(status: status, message: "读取 CA 证书")
        }
    }

    private func storeCACert(_ cert: SecCertificate) throws {
        try deleteCACert()
        var attrs: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecValueRef as String: cert,
            kSecAttrLabel as String: Self.certLabel,
            kSecAttrAccessible as String: kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        if let g = effectiveAccessGroup { attrs[kSecAttrAccessGroup as String] = g }
        let status = SecItemAdd(attrs as CFDictionary, nil)
        guard status == errSecSuccess else {
            throw MITMError.keychain(status: status, message: "存储 CA 证书")
        }
    }

    private func deleteCACert() throws {
        var query: [String: Any] = [
            kSecClass as String: kSecClassCertificate,
            kSecAttrLabel as String: Self.certLabel,
        ]
        if let g = effectiveAccessGroup { query[kSecAttrAccessGroup as String] = g }
        let status = SecItemDelete(query as CFDictionary)
        if status != errSecSuccess && status != errSecItemNotFound {
            throw MITMError.keychain(status: status, message: "删除 CA 证书")
        }
    }

    static func ipAddressBytes(_ host: String) -> Data? {
        var h = host
        if h.hasPrefix("["), h.hasSuffix("]") { h = String(h.dropFirst().dropLast()) }
        var v4 = in_addr()
        if inet_pton(AF_INET, h, &v4) == 1 {
            return withUnsafeBytes(of: &v4) { Data($0) }
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, h, &v6) == 1 {
            return withUnsafeBytes(of: &v6) { Data($0) }
        }
        return nil
    }
}

// MARK: - HTTP/1.1 头解析与 body 组帧（MITM 会话与 LocalProxyServer 共用）
//
// 限制：仅 HTTP/1.1（请求行版本 1.0/1.1）；头折行（obs-fold）按 RFC 7230
// 建议合并为空格连接；单个头块上限 64 KiB；Content-Length 重复且不一致
// 时拒绝（防请求走私）；Transfer-Encoding 非 chunked 的组合按 chunked
// 末端处理外一律拒绝转发（无法可靠组帧）。

struct HTTPHead {
    var startLine: String
    var headers: [(name: String, value: String)]

    static func parse(_ data: Data) -> HTTPHead? {
        let text = String(decoding: data, as: UTF8.self)
        var lines = text.components(separatedBy: "\r\n")
        // 末尾 \r\n\r\n 产生两个空串，去掉。
        while lines.last == "" { lines.removeLast() }
        guard let first = lines.first, !first.isEmpty else { return nil }
        var headers: [(name: String, value: String)] = []
        for line in lines.dropFirst() {
            if line.hasPrefix(" ") || line.hasPrefix("\t") {
                guard !headers.isEmpty else { return nil }
                let last = headers.removeLast()
                headers.append((name: last.name,
                                value: last.value + " "
                                    + line.trimmingCharacters(in: .whitespaces)))
                continue
            }
            guard let colon = line.firstIndex(of: ":") else { return nil }
            let name = String(line[..<colon]).trimmingCharacters(in: .whitespaces)
            let value = String(line[line.index(after: colon)...])
                .trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty else { return nil }
            headers.append((name: name, value: value))
        }
        return HTTPHead(startLine: first, headers: headers)
    }

    func value(_ name: String) -> String? {
        headers.first { $0.name.lowercased() == name.lowercased() }?.value
    }

    func values(_ name: String) -> [String] {
        headers.filter { $0.name.lowercased() == name.lowercased() }.map(\.value)
    }

    mutating func remove(_ name: String) {
        headers.removeAll { $0.name.lowercased() == name.lowercased() }
    }

    /// 替换第一个同名头并删除其余同名头；不存在则追加。
    mutating func set(_ name: String, _ value: String) {
        if let idx = headers.firstIndex(where: { $0.name.lowercased() == name.lowercased() }) {
            headers[idx] = (name: headers[idx].name, value: value)
            var seen = false
            headers = headers.filter { h in
                guard h.name.lowercased() == name.lowercased() else { return true }
                if seen { return false }
                seen = true
                return true
            }
        } else {
            headers.append((name: name, value: value))
        }
    }

    func serialized() -> Data {
        var text = startLine + "\r\n"
        for h in headers { text += "\(h.name): \(h.value)\r\n" }
        text += "\r\n"
        return Data(text.utf8)
    }

    /// Connection 头声明的 hop-by-hop 头名（小写）。
    var connectionTokens: [String] {
        values("Connection")
            .flatMap { $0.split(separator: ",") }
            .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
    }

    var wantsClose: Bool { connectionTokens.contains("close") }
    var wantsKeepAlive: Bool { connectionTokens.contains("keep-alive") }
}

enum HTTPBodyFraming: Equatable {
    case none
    case length(Int)
    case chunked
    case untilClose
}

enum HTTPFraming {
    static func requestFraming(_ head: HTTPHead) throws -> HTTPBodyFraming {
        if let te = head.value("Transfer-Encoding") {
            let codings = te.lowercased().split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard codings.last == "chunked" else {
                throw MITMError.http("不支持的 Transfer-Encoding：\(te)")
            }
            return .chunked
        }
        if let length = try contentLength(head) { return .length(length) }
        return .none
    }

    static func responseFraming(_ head: HTTPHead, requestMethod: String,
                                statusCode: Int) throws -> HTTPBodyFraming {
        // 无 body 的情形（RFC 7230 §3.3.2）：HEAD 响应、1xx、204、304。
        if requestMethod.uppercased() == "HEAD"
            || (100..<200).contains(statusCode)
            || statusCode == 204 || statusCode == 304 {
            return .none
        }
        if let te = head.value("Transfer-Encoding") {
            let codings = te.lowercased().split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard codings.last == "chunked" else {
                throw MITMError.http("不支持的 Transfer-Encoding：\(te)")
            }
            return .chunked
        }
        if let length = try contentLength(head) { return .length(length) }
        return .untilClose
    }

    private static func contentLength(_ head: HTTPHead) throws -> Int? {
        let raw = head.values("Content-Length")
            .flatMap { $0.split(separator: ",") }
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard !raw.isEmpty else { return nil }
        let parsed = raw.map { Int($0) }
        guard parsed.allSatisfy({ ($0 ?? -1) >= 0 }),
              Set(parsed.compactMap { $0 }).count == 1 else {
            throw MITMError.http("Content-Length 无效或不一致：\(raw)")
        }
        return parsed[0]
    }
}

/// 在 ByteStream 上计数（MITM 流量记录用）：receive 记 upload，
/// send 记 download（从客户端视角）。
final class CountingStream: ByteStream, @unchecked Sendable {
    private let inner: any ByteStream
    private let lock = NSLock()
    private var uploadBytes: Int64 = 0
    private var downloadBytes: Int64 = 0

    init(_ inner: any ByteStream) { self.inner = inner }

    var upload: Int64 { lock.lock(); defer { lock.unlock() }; return uploadBytes }
    var download: Int64 { lock.lock(); defer { lock.unlock() }; return downloadBytes }

    func send(_ data: Data) async throws {
        try await inner.send(data)
        lock.lock(); downloadBytes += Int64(data.count); lock.unlock()
    }

    func receive() async throws -> Data? {
        let data = try await inner.receive()
        if let data {
            lock.lock(); uploadBytes += Int64(data.count); lock.unlock()
        }
        return data
    }

    func cancel() { inner.cancel() }

    func closeWrite() async { await inner.closeWrite() }
}

/// CheckedContinuation 只恢复一次（非抛错版）。
final class OnceValue<T>: @unchecked Sendable {
    private var cont: CheckedContinuation<T, Never>?
    private let lock = NSLock()

    init(_ cont: CheckedContinuation<T, Never>) { self.cont = cont }

    func resume(returning value: T) {
        lock.lock(); let c = cont; cont = nil; lock.unlock()
        c?.resume(returning: value)
    }
}

// MARK: - TLS 终止器（每连接一个回环 listener）

/// 见文件头架构说明。start() 返回拼接端点：LocalProxyServer 把客户端
/// 连接与之原始拼接，客户端 TLS 字节即流入 listener 被终止；
/// 解密会话在内部运行，结束时 onFinish 回调一次（成功/失败/超时）。
final class MITMTerminator: @unchecked Sendable {
    private let context: MITMContext
    private let caStore: MITMCAStore
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var listener: NWListener?
    private var spliceEndpoint: NWConnection?
    private var decryptedConnection: NWConnection?
    private var onFinish: ((MITMResult) -> Void)?
    private var finished = false
    private var accepted = false

    init(context: MITMContext, caStore: MITMCAStore, queue: DispatchQueue) {
        self.context = context
        self.caStore = caStore
        self.queue = queue
    }

    /// 抛错时 onFinish 不会被回调（调用方回退透传并自行记录流量）。
    func start(onFinish: @escaping (MITMResult) -> Void) async throws -> NWConnection {
        // 先签发 identity：失败时抛错，调用方可在回 200 之前回退透传。
        let identity = try caStore.leafIdentity(forHost: context.host)

        let tlsOptions = NWProtocolTLS.Options()
        let secOptions = tlsOptions.securityProtocolOptions
        sec_protocol_options_set_min_tls_protocol_version(secOptions, .TLSv12)
        sec_protocol_options_set_local_identity(secOptions, identity)
        sec_protocol_options_set_peer_authentication_required(secOptions, false)
        sec_protocol_options_add_tls_application_protocol(secOptions, "h2")
        sec_protocol_options_add_tls_application_protocol(secOptions, "http/1.1")
        // SNI 与 CONNECT host 不一致时（少见），按 SNI 现签叶子证书，
        // 前提是 SNI 同样命中 MITM hostname；否则用 CONNECT host 的证书。
        let caStore = self.caStore
        let profile = context.profile
        let connectHost = context.host.lowercased()
        sec_protocol_options_set_challenge_block(secOptions, { metadata, complete in
            var chosen = identity
            if let namePtr = sec_protocol_metadata_get_server_name(metadata) {
                let sni = String(cString: namePtr).lowercased()
                if !sni.isEmpty, sni != connectHost,
                   MITMHostnameMatcher.shouldIntercept(host: sni, config: profile.mitm),
                   let sniIdentity = try? caStore.leafIdentity(forHost: sni) {
                    chosen = sniIdentity
                }
            }
            complete(chosen)
        }, queue)

        let params = NWParameters(tls: tlsOptions, tcp: NWProtocolTCP.Options())
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1", port: .any)
        let listener = try NWListener(using: params)
        lock.lock()
        self.listener = listener
        self.onFinish = onFinish
        lock.unlock()

        listener.newConnectionHandler = { [weak self] conn in
            self?.accept(conn)
        }
        do {
            let port = try await waitReady(listener)
            let splice = NWConnection(host: "127.0.0.1", port: port, using: .tcp)
            lock.lock(); spliceEndpoint = splice; lock.unlock()
            splice.start(queue: queue)
            // 客户端迟迟不发起 TLS 握手则回收，避免 listener 泄漏。
            Task { [weak self] in
                try? await Task.sleep(nanoseconds: 30 * 1_000_000_000)
                guard let self else { return }
                self.lock.lock()
                let wasAccepted = self.accepted
                self.lock.unlock()
                if !wasAccepted {
                    mitmRateLogger.log(
                        category: "mitm-handshake-timeout",
                        level: .warn, orbitCategory: .mitm,
                        "MITM \(self.context.host) 等待 TLS 握手超时，回收")
                    self.finish(MITMResult(upload: 0, download: 0, failed: true))
                    self.cancel()
                }
            }
            return splice
        } catch {
            listener.cancel()
            lock.lock(); self.listener = nil; lock.unlock()
            throw error
        }
    }

    func cancel() {
        lock.lock()
        let listener = self.listener
        let splice = spliceEndpoint
        let decrypted = decryptedConnection
        self.listener = nil
        lock.unlock()
        listener?.cancel()
        splice?.cancel()
        decrypted?.cancel()
    }

    private func waitReady(_ listener: NWListener) async throws -> NWEndpoint.Port {
        try await withCheckedThrowingContinuation { cont in
            let once = OnceContinuation(cont)
            listener.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    if let port = listener.port {
                        once.resume(returning: port)
                    } else {
                        once.resume(throwing: MITMError.listener("listener 无端口"))
                    }
                case .failed(let error):
                    once.resume(throwing: MITMError.listener(error.localizedDescription))
                case .cancelled:
                    once.resume(throwing: MITMError.listener("listener 已取消"))
                default:
                    break
                }
            }
            listener.start(queue: queue)
            Task {
                try? await Task.sleep(nanoseconds: 5 * 1_000_000_000)
                once.resume(throwing: MITMError.listener("listener 启动超时"))
            }
        }
    }

    private func accept(_ conn: NWConnection) {
        lock.lock()
        if accepted {
            lock.unlock()
            conn.cancel()   // 只接受自己的拼接连接，其余一律拒绝
            return
        }
        accepted = true
        decryptedConnection = conn
        let listener = self.listener
        self.listener = nil
        lock.unlock()
        listener?.cancel()
        Task { [weak self] in
            guard let self else { return }
            // 等 TLS 握手完成再读 ALPN 协商结果决定 h2/1.1
            // 路径；握手失败/超时按会话失败回收。
            let alpn = await Self.waitTLSReady(conn, queue: queue)
            guard let alpn else {
                mitmRateLogger.log(
                    category: "mitm-handshake-fail", level: .warn,
                    orbitCategory: .mitm,
                    "MITM \(self.context.host) TLS 握手失败或超时")
                conn.cancel()
                self.finish(MITMResult(upload: 0, download: 0,
                                       failed: true))
                self.cancel()
                return
            }
            if let alpnValue = alpn {
                OrbitLog.debug(.mitm, "MITM \(self.context.host) ALPN=\(alpnValue)")
            }
            let session = MITMSession(
                context: self.context,
                clientStream: NWConnectionStream(conn),
                negotiatedALPN: alpn)
            let result = await session.run()
            self.finish(result)
            self.cancel()
        }
    }

    /// 等连接 ready（TLS 握手完成）并返回协商 ALPN：
    /// 外层 nil = 握手失败/超时；内层 nil = 无 ALPN（按
    /// HTTP/1.1 处理）。30 秒超时防 listener/连接泄漏。
    private static func waitTLSReady(
        _ conn: NWConnection, queue: DispatchQueue
    ) async -> String?? {
        await withCheckedContinuation { continuation in
            let once = OnceValue<String??>(continuation)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    conn.stateUpdateHandler = nil
                    var alpn: String?
                    if let metadata = conn.metadata(
                        definition: NWProtocolTLS.definition)
                        as? NWProtocolTLS.Metadata,
                       let namePtr = sec_protocol_metadata_get_negotiated_protocol(
                           metadata.securityProtocolMetadata) {
                        alpn = String(cString: namePtr)
                    }
                    once.resume(returning: .some(alpn))
                case .failed, .cancelled:
                    conn.stateUpdateHandler = nil
                    once.resume(returning: nil)
                default:
                    break
                }
            }
            conn.start(queue: queue)
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + 30) {
                    once.resume(returning: nil)
                }
        }
    }

    private func finish(_ result: MITMResult) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true
        let callback = onFinish
        onFinish = nil
        lock.unlock()
        callback?(result)
    }
}

// MARK: - HTTP/2 MITM（帧解析 / 伪头处理 / 流控）
//
// 架构：客户端侧 h2 终止（ALPN 协商 "h2"），每条 stream
// 一条独立上游连接：上游 ALPN 协商 h2 时原生 h2 转发
// （HTTP2UpstreamClient），否则转译为上游 HTTP/1.1
// 请求、响应再转译回 h2 HEADERS/DATA/trailers。两条
// 路径共用重写/脚本引擎；上游只支持 1.1 时转译同样
// 工作。
// HPACK 解码复用 Core/GRPCStream.swift 的 HPACKDecoder
// （静态/动态表 + Huffman）；编码侧 GRPCStream 的
// HPACKEncoder 仅有 gRPC 请求头专用入口且 literal 助手为
// private，故此处自备通用 literal-without-indexing 编码
// （不做 Huffman、不进动态表，合法且足够）。
//
// 流式转发：请求头完整即启动处理，DATA 经有界队列
// （128 KiB/stream）泵入上游 HTTP/1.1 chunked 请求体，
// 与响应流并发，支持边发边收（gRPC 客户端双向流经转译
// 通道）；背压：队列满时帧循环停读客户端 socket，且
// WINDOW_UPDATE 只在消费端取走数据后补发。仅 Body
// Rewrite / 声明 wantsBody 的请求脚本走收集路径
// （上限 16 MiB，语义上必须整段）。
// 上游原生 h2：TLS ALPN 协商 h2 时经
// HTTP2UpstreamClient 原生转发（HEADERS/DATA/
// trailers 双向流，gRPC 服务端可用），协商
// http/1.1/无 ALPN/明文上游仍转译 HTTP/1.1
// chunked。Expect: 100-continue 先回 1xx。
// 限制（如实标注）：
// - 上游 h2 每 stream 一条连接单 stream，不做
//   上游连接复用/多路复用；h2c 明文上游不做
//   prior-knowledge 探测（明文走 HTTP/1.1）。
// - 无 server push（SETTINGS ENABLE_PUSH=0，收到
//   PUSH_PROMISE 按协议错误处理）；PRIORITY 忽略。
// - 每 stream 一条上游连接，不做上游连接复用。
// - gRPC（content-type application/grpc*）上游未协商
//   出 h2 时明确失败回 502，不转译 HTTP/1.1；
//   Trailers-Only 响应原样 HEADERS END_STREAM 回送，
//   不注入 content-length。请求/响应 trailers 双向
//   透传（含 Body Rewrite/脚本收集路径）；头块按对端
//   MAX_FRAME_SIZE 分片 CONTINUATION（两侧一致，
//   纯逻辑见 Core/HTTP2MITMCore.swift 并有单测）。
// - 未真机验证：ALPN 协商结果读取、流控与多路复用行为
//   需真机/真实 h2 客户端实测；本地已用自搭原始帧
//   h2/gRPC 服务端验证帧序列语义（分片/填充窗/
//   trailers/Trailers-Only/流式回显），但未跑 Swift
//   MITM 本体（无 iOS 工具链环境）。

enum HTTP2FrameType {
    static let data: UInt8 = 0x0
    static let headers: UInt8 = 0x1
    static let priority: UInt8 = 0x2
    static let rstStream: UInt8 = 0x3
    static let settings: UInt8 = 0x4
    static let pushPromise: UInt8 = 0x5
    static let ping: UInt8 = 0x6
    static let goAway: UInt8 = 0x7
    static let windowUpdate: UInt8 = 0x8
    static let continuation: UInt8 = 0x9
}

enum HTTP2ErrorCode {
    static let noError: UInt32 = 0x0
    static let protocolError: UInt32 = 0x1
    static let internalError: UInt32 = 0x2
    static let flowControlError: UInt32 = 0x3
    static let settingsTimeout: UInt32 = 0x4
    static let streamClosed: UInt32 = 0x5
    static let frameSizeError: UInt32 = 0x6
    static let refusedStream: UInt32 = 0x7
    static let cancel: UInt32 = 0x8
}

enum HTTP2ProtocolError: Error, CustomStringConvertible {
    case connection(code: UInt32, message: String)
    case stream(id: UInt32, code: UInt32, message: String)

    var description: String {
        switch self {
        case .connection(let code, let message):
            return "HTTP/2 连接错误（\(code)）：\(message)"
        case .stream(let id, let code, let message):
            return "HTTP/2 stream \(id) 错误（\(code)）：\(message)"
        }
    }
}

struct HTTP2Frame {
    var type: UInt8
    var flags: UInt8
    var streamID: UInt32
    var payload: Data

    var endStream: Bool { flags & 0x1 != 0 }
    var endHeaders: Bool { flags & 0x4 != 0 }
    var padded: Bool { flags & 0x8 != 0 }
    var priorityFlag: Bool { flags & 0x20 != 0 }
    var ack: Bool { flags & 0x1 != 0 }

    static func parseHeader(_ header: Data)
        -> (length: Int, type: UInt8, flags: UInt8, streamID: UInt32)? {
        let bytes = [UInt8](header)
        guard bytes.count == 9 else { return nil }
        let length = (Int(bytes[0]) << 16) | (Int(bytes[1]) << 8)
            | Int(bytes[2])
        let streamID = (UInt32(bytes[5] & 0x7F) << 24)
            | (UInt32(bytes[6]) << 16) | (UInt32(bytes[7]) << 8)
            | UInt32(bytes[8])
        return (length, bytes[3], bytes[4], streamID)
    }

    func serialized() -> Data {
        var out = Data([
            UInt8((payload.count >> 16) & 0xFF),
            UInt8((payload.count >> 8) & 0xFF),
            UInt8(payload.count & 0xFF),
            type, flags,
            UInt8((streamID >> 24) & 0x7F),
            UInt8((streamID >> 16) & 0xFF),
            UInt8((streamID >> 8) & 0xFF),
            UInt8(streamID & 0xFF),
        ])
        out += payload
        return out
    }

    /// 去掉 DATA/HEADERS 的 padding（flags PADDED 时首字节为
    /// pad length）；HEADERS 的 PRIORITY 5 字节由调用方再剥。
    func unpaddedPayload() throws -> Data {
        guard padded else { return payload }
        guard let padLength = payload.first,
              payload.count >= 1 + Int(padLength) else {
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.protocolError,
                message: "帧 padding 非法（type=\(type) stream=\(streamID)）")
        }
        return Data(payload.dropFirst(1).dropLast(Int(padLength)))
    }
}

/// SETTINGS 帧解析/校验（RFC 7540 §6.5）。
struct HTTP2Settings {
    var headerTableSize: Int?
    var enablePush: Bool?
    var maxConcurrentStreams: Int?
    var initialWindowSize: Int?
    var maxFrameSize: Int?
    var maxHeaderListSize: Int?

    static func parse(payload: Data) throws -> HTTP2Settings {
        guard payload.count % 6 == 0 else {
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.frameSizeError,
                message: "SETTINGS 长度不是 6 的倍数")
        }
        var settings = HTTP2Settings()
        let bytes = [UInt8](payload)
        for offset in stride(from: 0, to: bytes.count, by: 6) {
            let id = (UInt16(bytes[offset]) << 8) | UInt16(bytes[offset + 1])
            let value = (UInt32(bytes[offset + 2]) << 24)
                | (UInt32(bytes[offset + 3]) << 16)
                | (UInt32(bytes[offset + 4]) << 8)
                | UInt32(bytes[offset + 5])
            switch id {
            case 0x1:
                settings.headerTableSize = Int(value)
            case 0x2:
                guard value == 0 || value == 1 else {
                    throw HTTP2ProtocolError.connection(
                        code: HTTP2ErrorCode.protocolError,
                        message: "SETTINGS ENABLE_PUSH 非法：\(value)")
                }
                settings.enablePush = value == 1
            case 0x3:
                settings.maxConcurrentStreams = Int(value)
            case 0x4:
                guard value <= 0x7FFF_FFFF else {
                    throw HTTP2ProtocolError.connection(
                        code: HTTP2ErrorCode.flowControlError,
                        message: "SETTINGS INITIAL_WINDOW_SIZE 超限：\(value)")
                }
                settings.initialWindowSize = Int(value)
            case 0x5:
                guard (16384...16777215).contains(Int(value)) else {
                    throw HTTP2ProtocolError.connection(
                        code: HTTP2ErrorCode.protocolError,
                        message: "SETTINGS MAX_FRAME_SIZE 非法：\(value)")
                }
                settings.maxFrameSize = Int(value)
            case 0x6:
                settings.maxHeaderListSize = Int(value)
            default:
                break   // 未知 SETTINGS 按 RFC 忽略
            }
        }
        return settings
    }

    func serializedPayload() -> Data {
        var out = Data()
        func entry(_ id: UInt16, _ value: UInt32) {
            out += Data([UInt8(id >> 8), UInt8(id & 0xFF),
                         UInt8((value >> 24) & 0xFF),
                         UInt8((value >> 16) & 0xFF),
                         UInt8((value >> 8) & 0xFF),
                         UInt8(value & 0xFF)])
        }
        if let headerTableSize { entry(0x1, UInt32(headerTableSize)) }
        if let enablePush { entry(0x2, enablePush ? 1 : 0) }
        if let maxConcurrentStreams {
            entry(0x3, UInt32(maxConcurrentStreams))
        }
        if let initialWindowSize { entry(0x4, UInt32(initialWindowSize)) }
        if let maxFrameSize { entry(0x5, UInt32(maxFrameSize)) }
        if let maxHeaderListSize { entry(0x6, UInt32(maxHeaderListSize)) }
        return out
    }
}

/// HPACK 通用编码：literal without indexing（0000 前缀），
/// 字符串不做 Huffman。字段顺序原样保留（:status 在前由
/// 调用方保证）。
enum HTTP2HPACKEncoder {
    static func encode(_ fields: [(name: String, value: String)]) -> Data {
        var out = Data()
        for field in fields {
            out.append(0)
            out += string(field.name)
            out += string(field.value)
        }
        return out
    }

    private static func string(_ value: String) -> Data {
        let bytes = [UInt8](value.utf8)
        var out = integer(bytes.count, prefixBits: 7)
        out += Data(bytes)
        return out
    }

    private static func integer(_ value: Int, prefixBits: Int) -> Data {
        let mask = (1 << prefixBits) - 1
        if value < mask { return Data([UInt8(value)]) }
        var out = Data([UInt8(mask)])
        var remaining = value - mask
        while remaining >= 128 {
            out.append(UInt8(remaining % 128) + 128)
            remaining /= 128
        }
        out.append(UInt8(remaining))
        return out
    }
}

/// 校验后的 h2 请求头（伪头已剥离，常规头保留顺序）。
struct HTTP2RequestHead {
    var method: String
    var scheme: String
    var authority: String
    var path: String
    var headers: [(name: String, value: String)]
    var contentLength: Int?

    var url: String {
        let pathPart = path == "*" ? "/" : path
        return "\(scheme)://\(authority)\(pathPart)"
    }
}

enum HTTP2HeaderValidation {
    private static func streamError(_ id: UInt32, _ message: String)
        -> HTTP2ProtocolError {
        .stream(id: id, code: HTTP2ErrorCode.protocolError,
                message: message)
    }

    /// 请求 HEADERS 字段校验（RFC 7540 §8.1.2）：伪头须在
    /// 常规头之前、不重复；:method/:scheme/:path 必填
    /// （CONNECT 例外，本实现明确拒绝）；常规头名须小写；
    /// 连接专属头禁止（te 仅允许 trailers）；host 与
    /// :authority 不一致拒绝；多 cookie 按 "; " 合并。
    static func requestHead(
        fields: [(name: String, value: String)], streamID: UInt32
    ) throws -> HTTP2RequestHead {
        var method: String?
        var scheme: String?
        var authority: String?
        var path: String?
        var headers: [(name: String, value: String)] = []
        var cookies: [String] = []
        var seenRegular = false
        for field in fields {
            let name = field.name
            if name.hasPrefix(":") {
                guard !seenRegular else {
                    throw streamError(streamID, "伪头 \(name) 出现在常规头之后")
                }
                switch name {
                case ":method":
                    guard method == nil else {
                        throw streamError(streamID, ":method 重复")
                    }
                    method = field.value
                case ":scheme":
                    guard scheme == nil else {
                        throw streamError(streamID, ":scheme 重复")
                    }
                    scheme = field.value
                case ":authority":
                    guard authority == nil else {
                        throw streamError(streamID, ":authority 重复")
                    }
                    authority = field.value
                case ":path":
                    guard path == nil else {
                        throw streamError(streamID, ":path 重复")
                    }
                    path = field.value
                default:
                    throw streamError(streamID, "未知伪头 \(name)")
                }
                continue
            }
            seenRegular = true
            guard name == name.lowercased(), !name.isEmpty,
                  !name.contains(" "), !name.contains(":") else {
                throw streamError(streamID, "头名非法（须小写 token）：\(name)")
            }
            switch name {
            case "connection", "keep-alive", "proxy-connection",
                 "transfer-encoding", "upgrade":
                throw streamError(streamID, "h2 禁止连接专属头 \(name)")
            case "te":
                guard field.value.lowercased() == "trailers" else {
                    throw streamError(streamID, "te 仅允许 trailers")
                }
                headers.append(field)
            case "cookie":
                cookies.append(field.value)
            default:
                headers.append(field)
            }
        }
        guard let method, !method.isEmpty, !method.contains(" ") else {
            throw streamError(streamID, "缺 :method")
        }
        if method.uppercased() == "CONNECT" {
            throw HTTP2ProtocolError.stream(
                id: streamID, code: HTTP2ErrorCode.refusedStream,
                message: "h2 CONNECT 不支持（MITM 已终止 TLS）")
        }
        guard let scheme, scheme == "http" || scheme == "https" else {
            throw streamError(streamID, ":scheme 缺失或非法")
        }
        guard var path, !path.isEmpty else {
            throw streamError(streamID, "缺 :path")
        }
        // absolute-form :path 容忍：剥 scheme://authority。
        if path.lowercased().hasPrefix("http://")
            || path.lowercased().hasPrefix("https://"),
           let components = URLComponents(string: path) {
            var extracted = components.percentEncodedPath
            if extracted.isEmpty { extracted = "/" }
            if let query = components.percentEncodedQuery {
                extracted += "?" + query
            }
            path = extracted
            if authority == nil, let host = components.host {
                authority = components.port.map { "\(host):\($0)" } ?? host
            }
        }
        guard path == "*" || path.hasPrefix("/") else {
            throw streamError(streamID, ":path 须以 / 开头或为 *")
        }
        let hostHeader = headers.first { $0.name == "host" }?.value
        if let authority, let hostHeader,
           authority.lowercased() != hostHeader.lowercased() {
            throw streamError(streamID, ":authority 与 host 不一致")
        }
        guard let authority = authority ?? hostHeader, !authority.isEmpty
        else {
            throw streamError(streamID, "缺 :authority/host")
        }
        if !cookies.isEmpty {
            headers.append((name: "cookie",
                            value: cookies.joined(separator: "; ")))
        }
        // Content-Length 多值须一致（防走私，同 HTTP/1.1 路径）。
        let lengths = headers.filter { $0.name == "content-length" }
            .flatMap { $0.value.split(separator: ",") }
            .map { $0.trimmingCharacters(in: .whitespaces) }
        var contentLength: Int?
        if !lengths.isEmpty {
            let parsed = lengths.map { Int($0) }
            guard parsed.allSatisfy({ ($0 ?? -1) >= 0 }),
                  Set(parsed.compactMap { $0 }).count == 1 else {
                throw streamError(streamID, "Content-Length 无效或不一致")
            }
            contentLength = parsed[0]
        }
        return HTTP2RequestHead(method: method, scheme: scheme,
                                authority: authority, path: path,
                                headers: headers,
                                contentLength: contentLength)
    }

    /// trailers 校验：不得含伪头，头名小写，连接专属头禁止。
    static func trailers(
        fields: [(name: String, value: String)], streamID: UInt32
    ) throws -> [(name: String, value: String)] {
        for field in fields {
            guard !field.name.hasPrefix(":") else {
                throw streamError(streamID, "trailers 含伪头 \(field.name)")
            }
            guard field.name == field.name.lowercased(),
                  !field.name.isEmpty else {
                throw streamError(streamID, "trailer 头名非法：\(field.name)")
            }
            if ["connection", "keep-alive", "proxy-connection",
                "transfer-encoding", "upgrade", "te", "trailer",
                "content-length"].contains(field.name) {
                throw streamError(
                    streamID, "trailers 禁止头 \(field.name)")
            }
        }
        return fields
    }

    /// 上游 HTTP/1.1 响应头 -> h2 字段：:status 在前，
    /// 连接专属头剥离，头名小写，多值头（set-cookie）保留。
    /// contentLength 非 nil 时以其为准（替换上游值）。
    static func responseFields(
        statusCode: Int,
        headers: [(name: String, value: String)],
        contentLength: Int?
    ) -> [(name: String, value: String)] {
        var fields: [(name: String, value: String)] = [
            (name: ":status", value: String(statusCode))
        ]
        for header in headers {
            let name = header.name.lowercased()
            switch name {
            case "connection", "keep-alive", "proxy-connection",
                 "transfer-encoding", "upgrade", "te", "trailer",
                 "proxy-authenticate":
                continue
            case "content-length":
                if contentLength != nil { continue }
                fields.append((name: name, value: header.value))
            default:
                fields.append((name: name, value: header.value))
            }
        }
        if let contentLength {
            fields.append((name: "content-length",
                           value: String(contentLength)))
        }
        return fields
    }
}

/// 发送侧流控（连接窗 + 每 stream 窗 + 对端 MAX_FRAME_SIZE）。
/// reserve 挂起等待 WINDOW_UPDATE/SETTINGS 变更；stream
/// 关闭或连接 shutdown 时唤醒并抛错，避免任务泄漏。
final class HTTP2FlowControl: @unchecked Sendable {
    private let lock = NSLock()
    private var connectionWindow = 65535
    private var peerInitialWindow = 65535
    private(set) var peerMaxFrameSize = 16384
    private var streamWindows: [UInt32: Int] = [:]
    private var waiters: [CheckedContinuation<Void, Never>] = []
    private var closed = false

    func openStream(_ id: UInt32) {
        lock.lock()
        streamWindows[id] = peerInitialWindow
        lock.unlock()
    }

    func closeStream(_ id: UInt32) {
        lock.lock()
        streamWindows.removeValue(forKey: id)
        let pending = waiters
        waiters.removeAll()
        lock.unlock()
        pending.forEach { $0.resume() }
    }

    func shutdown() {
        lock.lock()
        closed = true
        let pending = waiters
        waiters.removeAll()
        lock.unlock()
        pending.forEach { $0.resume() }
    }

    func applySettings(_ settings: HTTP2Settings) {
        lock.lock()
        if let initial = settings.initialWindowSize {
            let delta = initial - peerInitialWindow
            peerInitialWindow = initial
            for id in streamWindows.keys {
                streamWindows[id, default: 0] += delta
            }
        }
        if let maxFrame = settings.maxFrameSize {
            peerMaxFrameSize = maxFrame
        }
        let pending = waiters
        waiters.removeAll()
        lock.unlock()
        pending.forEach { $0.resume() }
    }

    func windowUpdate(streamID: UInt32, increment: Int) throws {
        lock.lock()
        if streamID == 0 {
            connectionWindow += increment
            guard connectionWindow <= 0x7FFF_FFFF else {
                lock.unlock()
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.flowControlError,
                    message: "连接发送窗口溢出")
            }
        } else if streamWindows[streamID] != nil {
            streamWindows[streamID, default: 0] += increment
            guard streamWindows[streamID, default: 0] <= 0x7FFF_FFFF
            else {
                lock.unlock()
                throw HTTP2ProtocolError.stream(
                    id: streamID, code: HTTP2ErrorCode.flowControlError,
                    message: "stream 发送窗口溢出")
            }
        }
        // 已关闭 stream 的 WINDOW_UPDATE 按 RFC 容忍忽略。
        let pending = waiters
        waiters.removeAll()
        lock.unlock()
        pending.forEach { $0.resume() }
    }

    var maxFrameSize: Int {
        lock.lock(); defer { lock.unlock() }
        return peerMaxFrameSize
    }

    /// 预留至多 maxCount 字节发送额度（同时受连接窗、stream
    /// 窗、MAX_FRAME_SIZE 约束），窗口不足时挂起等待。
    func reserve(streamID: UInt32, maxCount: Int) async throws -> Int {
        while true {
            lock.lock()
            if closed {
                lock.unlock()
                throw MITMError.http("HTTP/2 连接已关闭")
            }
            guard let streamWindow = streamWindows[streamID] else {
                lock.unlock()
                throw MITMError.http("HTTP/2 stream \(streamID) 已关闭")
            }
            let allowed = min(connectionWindow, streamWindow,
                              peerMaxFrameSize, maxCount)
            if allowed > 0 {
                connectionWindow -= allowed
                streamWindows[streamID] = streamWindow - allowed
                lock.unlock()
                return allowed
            }
            await withCheckedContinuation { continuation in
                waiters.append(continuation)
                lock.unlock()
            }
        }
    }
}

/// 单条 h2 stream 的帧层状态（帧循环与处理任务共享，
/// 可变字段经 MITMSession.h2Lock 访问）。
final class HTTP2StreamContext: @unchecked Sendable {
    let id: UInt32
    var head: HTTP2RequestHead?
    /// 请求体有界队列：帧循环生产、处理任务消费
    /// （流式泵/收集/丢弃三选一），128 KiB 背压上限。
    let bodyQueue = BoundedByteQueue(capacityBytes: 64 * 1024)
    var receivedBodyBytes = 0
    var trailers: [(name: String, value: String)] = []
    var processingStarted = false
    var headerBlock = Data()
    var headerBlockEndStream = false
    var remoteEnded = false
    var reset = false
    var responseStarted = false
    var task: Task<Void, Never>?

    init(id: UInt32) { self.id = id }
}


// MARK: - MITM 会话（解密后 HTTP/1.1 请求/响应泵）
//
// 每条客户端 TLS 连接一个会话：循环处理 keep-alive 请求，逐请求应用
// URL Rewrite（合成响应即关连接）、Header Rewrite（请求/响应两阶段）、
// 脚本钩子，再经 DIRECT 上游 TLS 连接转发（非 DIRECT 已在
// LocalProxyServer 回退透传，见文件头限制 3）。
// body 默认流式转发（Content-Length / chunked 原样组帧，不落内存）；
// 仅脚本钩子声明 wantsBody 时才整段收集（请求上限 16 MiB、响应 32 MiB，
// 超限回 413/502 并关连接）。Expect: 100-continue 由本会话直接应答并
// 摘除该头，避免客户端等 100、上游等 body 的死锁。
// 限制：无空闲超时（连接由客户端/上游关闭驱动）；上游 keep-alive 连接
// 被服务端闲置关闭时，仅对无 body 或 body 已收集的 GET/HEAD 自动重连
// 重发一次，其余方法直接回 502（避免重复提交）。

final class MITMSession: @unchecked Sendable {
    private var context: MITMContext
    private let client: CountingStream
    private let clientReader: StreamReader
    private let urlEngine: URLRewriteEngine
    private let headerEngine: HeaderRewriteEngine
    private let mapLocalEngine: MapLocalEngine
    private let bodyEngine: BodyRewriteEngine
    private let skipServerCertVerify: Bool
    private var upstreamStream: (any ByteStream)?
    private var upstreamReader: StreamReader?
    private var sessionFailed = false
    /// ALPN 协商结果："h2" 走 HTTP/2 路径，其余 HTTP/1.1。
    private let negotiatedALPN: String?
    // HTTP/2 状态（帧循环与 stream 任务共享，h2Lock 保护）。
    private let h2Lock = NSLock()
    private var h2Streams: [UInt32: HTTP2StreamContext] = [:]
    private var h2ResetStreamIDs: Set<UInt32> = []
    private var h2LastStreamID: UInt32 = 0
    private var h2Draining = false
    /// 头块分片中等待 CONTINUATION 的 stream（仅帧循环访问）。
    private var h2ExpectingContinuation: UInt32?
    private let h2Flow = HTTP2FlowControl()
    private let h2SendMutex = AsyncMutex()

    private static let headLimit = 64 * 1024
    // 隧道扩展约 50MB 上限（叠加估算见
    // scripts/memory_peak_estimate.py）：请求收集 2MiB、
    // 响应 1MiB（与 Core BodyRewriteEngine 的
    // maxResponseBodyBytes 同口径，此前 MITM 侧 4MiB
    // 不一致）；超限走流式/报错而非整段吃内存。
    // 并发收集另封顶 4 路（见 collectBody 的全局计数）：
    // 单路上限 × 连接数（192）此前无全局约束，理论峰值
    // 远超扩展上限，是全开场景最大单项。
    private static let requestBodyCap = 1 * 1024 * 1024
    private static let responseBodyCap = 1 * 1024 * 1024
    private static let maxConcurrentBodyCollects = 2
    private static let bodyCollectLock = NSLock()
    private static var activeBodyCollects = 0

    /// 非阻塞占收集名额：满则返回 false，调用方按
    /// 超限报错（413）而非排队等待——排队会堵住 h2
    /// 同连接帧泵、可能与名额持有者互等死锁；拒绝
    /// 单请求好过扩展被 jetsam 整杀。
    private static func tryAcquireBodyCollect() -> Bool {
        bodyCollectLock.lock()
        defer { bodyCollectLock.unlock() }
        // 静态上限 2 路再按内存档位收紧（临界档 0 路：
        // 拒绝收集保隧道，调用方按超限报错）。
        let limit = min(maxConcurrentBodyCollects,
                        MemoryBudget.currentTier()
                            .maxBodyCollects)
        guard activeBodyCollects < limit
        else { return false }
        activeBodyCollects += 1
        return true
    }

    private static func releaseBodyCollect() {
        bodyCollectLock.lock()
        activeBodyCollects = max(0, activeBodyCollects - 1)
        bodyCollectLock.unlock()
    }
    private static let crlf = Data("\r\n".utf8)
    private static let headSeparator = Data("\r\n\r\n".utf8)

    init(context: MITMContext, clientStream: NWConnectionStream,
         negotiatedALPN: String? = nil) {
        self.context = context
        self.negotiatedALPN = negotiatedALPN
        let counting = CountingStream(clientStream)
        self.client = counting
        self.clientReader = StreamReader(counting)
        self.urlEngine = context.urlEngine
        self.headerEngine = context.headerEngine
        self.mapLocalEngine = context.mapLocalEngine
        self.bodyEngine = context.bodyEngine
        let opt = context.profile.mitm.options["skip-server-cert-verify"] ?? ""
        self.skipServerCertVerify = ["true", "1", "yes"].contains(opt.lowercased())
    }

    func run() async -> MITMResult {
        var failed = false
        do {
            if negotiatedALPN == "h2" {
                try await serveHTTP2()
            } else {
                try await serve()
            }
        } catch {
            failed = true
            mitmRateLogger.log(
                category: "mitm-session-fail", level: .warn,
                orbitCategory: .mitm,
                "MITM \(context.host):\(context.port) 会话失败：\(error)")
        }
        closeUpstream()
        client.cancel()
        return MITMResult(upload: client.upload, download: client.download,
                          failed: failed || sessionFailed)
    }

    // MARK: 请求循环

    private func serve() async throws {
        var requestCount = 0
        while true {
            let headData: Data
            do {
                headData = try await clientReader.readUntil(
                    Self.headSeparator, limit: Self.headLimit)
            } catch {
                // 请求之间（或首个请求前）客户端正常关闭：buffer 为空即干净 EOF。
                if clientReader.buffer.isEmpty { return }
                throw error
            }
            guard var head = HTTPHead.parse(headData) else {
                throw MITMError.http("请求头无法解析")
            }
            let parts = head.startLine.split(separator: " ", maxSplits: 2)
                .map(String.init)
            guard parts.count == 3, !parts[0].isEmpty, !parts[1].isEmpty else {
                throw MITMError.http("请求行无效：\(head.startLine)")
            }
            var method = parts[0]
            let target = parts[1]
            let version = parts[2]
            guard version == "HTTP/1.1" || version == "HTTP/1.0" else {
                try await client.send(SyntheticHTTPResponse(
                    statusCode: 505, reason: "HTTP Version Not Supported").serialized())
                sessionFailed = true
                return
            }
            requestCount += 1
            let clientKeepAlive = version == "HTTP/1.1"
                ? !head.wantsClose
                : head.wantsKeepAlive
            var url = buildURL(target: target)
            OrbitLog.debug(.mitm, "MITM \(method) \(url)")

            // 手册管线：Header -> URL -> Map Local -> Body
            // -> Script。header 透明重写改 url/上游目标/Host
            // 后继续；reject/302/307 合成响应关连接。
            head.headers = headerEngine.apply(phase: .request, url: url,
                                              headers: head.headers)
            let decision = urlEngine.decide(url: url)
            if case .transparent(let newURL, let rule) = decision {
                OrbitLog.debug(.rule,
                    "MITM URL Rewrite header \(url) -> \(newURL)：\(rule)")
                url = newURL
                try retarget(to: url)
                head.set("Host", hostHeader)
            } else if let synthetic = decision.syntheticResponse() {
                OrbitLog.debug(.rule,
                    "MITM URL Rewrite 命中：\(decision.matchedRule ?? "")")
                try await client.send(synthetic.serialized())
                return
            }

            // Map Local：命中直接合成响应并关连接，不发上游。
            if let mapped = mapLocalEngine.decide(url: url) {
                OrbitLog.debug(.rule, "MITM Map Local 命中：\(mapped.rule)")
                try await client.send(mapped.response.serialized())
                return
            }

            let framing: HTTPBodyFraming
            do {
                framing = try HTTPFraming.requestFraming(head)
            } catch {
                try await sendError(statusCode: 400, reason: "Bad Request")
                return
            }

            // 脚本钩子（请求阶段）与 Body Rewrite 共用 body 收集：
            // 任一需要即整段收集；Body Rewrite 先于脚本应用。
            var collectedBody: Data?
            var bodyConsumed = false
            // Content-Encoding 解码状态：Body Rewrite/
            // 脚本看明文，发送前回写（gzip/deflate 按
            // 原编码，br/zstd 未改原样、改了按原编码重压
            // （失败回退 identity 剥头）；
            // 解不了透传并提示一次）。
            var requestDecoded: HTTPContentCoding.Decoded?
            let bodyRewriteRequest = bodyEngine.matches(
                phase: "http-request", url: url)
            var hostRetargeted = false
            let requestHookActive = context.scriptHook?
                .mitmHasRequestScripts(url: url) ?? false
            if bodyRewriteRequest, !requestHookActive {
                do {
                    let collected = try await collectBody(
                        reader: clientReader, stream: client,
                        framing: framing, cap: Self.requestBodyCap)
                    var plain = collected
                    if let decoded = HTTPContentCoding.decode(
                        body: collected, headers: head.headers,
                        maxDecodedBytes: Self.requestBodyCap) {
                        requestDecoded = decoded
                        plain = decoded.body
                    } else if HTTPContentCoding
                        .hasDeclaredCoding(
                            headers: head.headers) {
                        OrbitLog.warnOnce(
                            "mitm-unsupported-coding-req",
                            .mitm,
                            "请求 Content-Encoding 未能解码"
                            + "（多重/未知编码、窗口超限、带字典、"
                            + "损坏或超上限），改写/脚本"
                            + "按压缩原文处理")
                    }
                    collectedBody = bodyEngine.apply(
                        phase: "http-request", url: url, body: plain)
                    bodyConsumed = true
                } catch {
                    try await sendError(statusCode: 413,
                                        reason: "Payload Too Large")
                    return
                }
            }
            if let hook = context.scriptHook, requestHookActive {
                let wantsBody = hook.mitmWantsRequestBody(url: url)
                    || bodyRewriteRequest
                if wantsBody {
                    do {
                        collectedBody = try await collectBody(
                            reader: clientReader, stream: client,
                            framing: framing, cap: Self.requestBodyCap)
                    } catch {
                        try await sendError(statusCode: 413, reason: "Payload Too Large")
                        return
                    }
                    bodyConsumed = true
                    if let collected = collectedBody,
                       let decoded = HTTPContentCoding.decode(
                           body: collected,
                           headers: head.headers,
                           maxDecodedBytes:
                               Self.requestBodyCap) {
                        requestDecoded = decoded
                        collectedBody = decoded.body
                    } else if HTTPContentCoding
                        .hasDeclaredCoding(
                            headers: head.headers) {
                        OrbitLog.warnOnce(
                            "mitm-unsupported-coding-req",
                            .mitm,
                            "请求 Content-Encoding 未能解码"
                            + "（多重/未知编码、窗口超限、带字典、"
                            + "损坏或超上限），改写/脚本"
                            + "按压缩原文处理")
                    }
                    if bodyRewriteRequest, let collected = collectedBody {
                        collectedBody = bodyEngine.apply(
                            phase: "http-request", url: url, body: collected)
                    }
                }
                let message = MITMHTTPMessage(method: method, url: url,
                                              headers: head.headers, body: collectedBody)
                let action: MITMScriptAction
                do {
                    action = try await hook.mitmProcessRequest(message)
                } catch {
                    mitmRateLogger.log(
                        category: "mitm-request-script-fail",
                        level: .warn, orbitCategory: .script,
                        "MITM 请求脚本失败 \(url)：\(error)")
                    try await sendError(statusCode: 502, reason: "Bad Gateway")
                    return
                }
                switch action {
                case .abort(let why):
                    throw MITMError.http("脚本中断请求：\(why)")
                case .respond(let response):
                    try await client.send(syntheticData(from: response, defaultStatus: 200))
                    return
                case .proceed(let modified):
                    method = modified.method ?? method
                    head.headers = modified.headers
                    if modified.url != url {
                        url = modified.url
                        let oldHost = context.host
                        let oldPort = context.port
                        try retarget(to: url)
                        hostRetargeted = context.host != oldHost
                            || context.port != oldPort
                    }
                    if let body = modified.body {
                        if !bodyConsumed {
                            try await discardBody(reader: clientReader, stream: client,
                                                  framing: framing)
                            bodyConsumed = true
                        }
                        collectedBody = body
                    } else if wantsBody {
                        collectedBody = Data()   // 脚本显式清空 body
                    }
                }
            }

            // 脚本改 URL 到其它 host 后 Host 头须同步（retarget
            // 只换上游连接目标，头里仍是旧 Host 会打错虚拟主机）。
            if hostRetargeted {
                head.set("Host", hostHeader)
            }
            if head.value("Expect")?.lowercased() == "100-continue" {
                try await client.send(Data("HTTP/1.1 100 Continue\r\n\r\n".utf8))
                head.remove("Expect")
            }
            if let body = collectedBody,
               let decoded = requestDecoded {
                var headers = head.headers
                collectedBody = HTTPContentCoding.reencode(
                    body: body, decoded: decoded,
                    headers: &headers)
                head.headers = headers
            }
            let isUpgrade = head.value("Upgrade") != nil
            sanitize(&head, keepChunked: collectedBody == nil && framing == .chunked,
                     keepUpgrade: isUpgrade)
            if let collectedBody {
                head.remove("Transfer-Encoding")
                head.set("Content-Length", String(collectedBody.count))
            }
            if head.value("Host") == nil {
                head.headers.insert((name: "Host", value: hostHeader), at: 0)
            }
            head.set("Connection", isUpgrade ? "Upgrade" : "keep-alive")
            head.startLine = "\(method) \(originForm(target: target, url: url)) HTTP/1.1"

            // 转发并读响应头（1xx 在内部处理；101 转原始转发后结束会话）。
            let outcome: ResponseOutcome
            do {
                outcome = try await sendRequestAndReadResponse(
                    head: head, framing: framing, collectedBody: collectedBody,
                    bodyConsumed: bodyConsumed, method: method,
                    isFirstRequest: requestCount == 1)
            } catch {
                mitmRateLogger.log(
                    category: "mitm-upstream-fail", level: .warn,
                    orbitCategory: .mitm,
                    "MITM 上游转发失败 \(url)：\(error)")
                try? await sendError(statusCode: 502, reason: "Bad Gateway")
                return
            }
            switch outcome {
            case .upgraded:
                return   // rawRelay 已在内部跑完
            case .response(var responseHead, let statusCode):
                let keepAlive = try await handleResponse(
                    head: &responseHead, statusCode: statusCode, method: method,
                    url: url, clientKeepAlive: clientKeepAlive)
                if !keepAlive { return }
            }
        }
    }

    private enum ResponseOutcome {
        case response(HTTPHead, Int)
        case upgraded
    }

    /// 发送请求（头 + body）并读取最终响应头。
    /// 上游复用连接已失效且请求可安全重发时，自动重连重试一次。
    private func sendRequestAndReadResponse(
        head: HTTPHead, framing: HTTPBodyFraming, collectedBody: Data?,
        bodyConsumed: Bool, method: String, isFirstRequest: Bool
    ) async throws -> ResponseOutcome {
        let reusedUpstream = upstreamStream != nil
        let canRetry = reusedUpstream && !isFirstRequest
            && ["GET", "HEAD"].contains(method.uppercased())
            && (collectedBody != nil || framing == .none)
        var attempt = 0
        while true {
            attempt += 1
            do {
                let (upstream, reader) = try await ensureUpstream()
                try await upstream.send(head.serialized())
                if let collectedBody {
                    if !collectedBody.isEmpty { try await upstream.send(collectedBody) }
                } else if !bodyConsumed {
                    try await forwardBody(reader: clientReader, stream: client,
                                          framing: framing, to: upstream)
                }
                // 读响应头，跳过 1xx（101 除外）。
                while true {
                    let data = try await reader.readUntil(
                        Self.headSeparator, limit: Self.headLimit)
                    guard var responseHead = HTTPHead.parse(data) else {
                        throw MITMError.http("响应头无法解析")
                    }
                    let statusParts = responseHead.startLine
                        .split(separator: " ", maxSplits: 2).map(String.init)
                    guard statusParts.count >= 2,
                          let statusCode = Int(statusParts[1]) else {
                        throw MITMError.http("状态行无效：\(responseHead.startLine)")
                    }
                    if statusCode == 101 {
                        sanitize(&responseHead, keepChunked: false, keepUpgrade: true)
                        responseHead.set("Connection", "Upgrade")
                        try await client.send(responseHead.serialized())
                        try await rawRelay(upstream: upstream, upstreamReader: reader)
                        return .upgraded
                    }
                    if (100..<200).contains(statusCode) {
                        sanitize(&responseHead, keepChunked: false)
                        responseHead.remove("Connection")
                        try await client.send(responseHead.serialized())
                        continue
                    }
                    return .response(responseHead, statusCode)
                }
            } catch {
                closeUpstream()
                if canRetry && attempt == 1 {
                    OrbitLog.debug(.mitm,
                        "MITM 上游复用连接失效，重连重发 \(method) \(context.host)")
                    continue
                }
                throw error
            }
        }
    }

    /// 处理最终响应：重写、脚本、组帧、转发 body。返回是否 keep-alive。
    private func handleResponse(head: inout HTTPHead, statusCode: Int,
                                method: String, url: String,
                                clientKeepAlive: Bool) async throws -> Bool {
        guard let upstream = upstreamStream, let reader = upstreamReader else {
            throw MITMError.http("上游连接已丢失")
        }
        let framing = try HTTPFraming.responseFraming(
            head, requestMethod: method, statusCode: statusCode)
        let upstreamWantsClose = head.wantsClose
        head.headers = headerEngine.apply(phase: .response, url: url,
                                          headers: head.headers)

        var collectedBody: Data?
        var bodyConsumed = false
        var responseDecoded: HTTPContentCoding.Decoded?
        let bodyRewriteResponse = bodyEngine.matches(
            phase: "http-response", url: url)
        let responseHookActive = context.scriptHook?
            .mitmHasResponseScripts(url: url) ?? false
        if bodyRewriteResponse, !responseHookActive {
            do {
                let collected = try await collectBody(
                    reader: reader, stream: upstream,
                    framing: framing, cap: Self.responseBodyCap)
                var plain = collected
                if let decoded = HTTPContentCoding.decode(
                    body: collected, headers: head.headers,
                    maxDecodedBytes: Self.responseBodyCap) {
                    responseDecoded = decoded
                    plain = decoded.body
                } else if HTTPContentCoding
                    .hasDeclaredCoding(
                        headers: head.headers) {
                    OrbitLog.warnOnce(
                        "mitm-unsupported-coding-resp", .mitm,
                        "响应 Content-Encoding 未能解码"
                        + "（多重/未知编码、窗口超限、带字典、"
                        + "损坏或超上限），改写/脚本"
                        + "按压缩原文处理")
                }
                collectedBody = bodyEngine.apply(
                    phase: "http-response", url: url, body: plain)
                bodyConsumed = true
            } catch {
                try await sendError(statusCode: 502, reason: "Bad Gateway")
                return false
            }
        }
        if let hook = context.scriptHook, responseHookActive {
            let wantsBody = hook.mitmWantsResponseBody(url: url, statusCode: statusCode)
                || bodyRewriteResponse
            if wantsBody {
                do {
                    collectedBody = try await collectBody(
                        reader: reader, stream: upstream,
                        framing: framing, cap: Self.responseBodyCap)
                } catch {
                    try await sendError(statusCode: 502, reason: "Bad Gateway")
                    return false
                }
                bodyConsumed = true
                if let collected = collectedBody,
                   let decoded = HTTPContentCoding.decode(
                       body: collected, headers: head.headers,
                       maxDecodedBytes: Self.responseBodyCap) {
                    responseDecoded = decoded
                    collectedBody = decoded.body
                } else if HTTPContentCoding
                    .hasDeclaredCoding(
                        headers: head.headers) {
                    OrbitLog.warnOnce(
                        "mitm-unsupported-coding-resp", .mitm,
                        "响应 Content-Encoding 未能解码"
                        + "（多重/未知编码、窗口超限、带字典、"
                        + "损坏或超上限），改写/脚本"
                        + "按压缩原文处理")
                }
                if bodyRewriteResponse, let collected = collectedBody {
                    collectedBody = bodyEngine.apply(
                        phase: "http-response", url: url, body: collected)
                }
            }
            let message = MITMHTTPMessage(url: url, statusCode: statusCode,
                                          headers: head.headers, body: collectedBody)
            let action: MITMScriptAction
            do {
                action = try await hook.mitmProcessResponse(message)
            } catch {
                mitmRateLogger.log(
                category: "mitm-response-script-fail",
                level: .warn, orbitCategory: .script,
                "MITM 响应脚本失败 \(url)：\(error)")
                try await sendError(statusCode: 502, reason: "Bad Gateway")
                return false
            }
            switch action {
            case .abort(let why):
                throw MITMError.http("脚本中断响应：\(why)")
            case .respond(let replacement):
                if !bodyConsumed {
                    try await discardBody(reader: reader, stream: upstream,
                                          framing: framing)
                }
                try await client.send(syntheticData(
                    from: replacement, defaultStatus: statusCode))
                return false
            case .proceed(let modified):
                head.headers = modified.headers
                if let body = modified.body {
                    if !bodyConsumed {
                        try await discardBody(reader: reader, stream: upstream,
                                              framing: framing)
                        bodyConsumed = true
                    }
                    // HEAD 响应不发 body（Content-Length 保留脚本给的值语义）。
                    collectedBody = method.uppercased() == "HEAD" ? Data() : body
                } else if wantsBody {
                    collectedBody = Data()
                }
            }
        }

        if let body = collectedBody,
           let decoded = responseDecoded {
            var headers = head.headers
            collectedBody = HTTPContentCoding.reencode(
                body: body, decoded: decoded,
                headers: &headers)
            head.headers = headers
        }
        sanitize(&head, keepChunked: collectedBody == nil && framing == .chunked)
        if let collectedBody {
            head.remove("Transfer-Encoding")
            head.set("Content-Length", String(collectedBody.count))
        } else if framing == .untilClose {
            head.remove("Content-Length")
            head.remove("Transfer-Encoding")
        }
        let keepAlive = clientKeepAlive && !upstreamWantsClose
            && framing != .untilClose
        head.set("Connection", keepAlive ? "keep-alive" : "close")
        // 状态行统一 HTTP/1.1（上游可能回 1.0）。
        let reason = head.startLine.split(separator: " ", maxSplits: 2)
            .dropFirst(2).first.map(String.init) ?? ""
        head.startLine = "HTTP/1.1 \(statusCode)\(reason.isEmpty ? "" : " " + reason)"
        try await client.send(head.serialized())
        if let collectedBody {
            if !collectedBody.isEmpty { try await client.send(collectedBody) }
        } else if !bodyConsumed {
            try await forwardBody(reader: reader, stream: upstream,
                                  framing: framing, to: client)
        }
        if framing == .untilClose { closeUpstream() }
        return keepAlive
    }

    // MARK: 上游连接

    private func ensureUpstream() async throws -> (any ByteStream, StreamReader) {
        if let upstreamStream, let upstreamReader {
            return (upstreamStream, upstreamReader)
        }
        let (stream, reader, _) = try await connectUpstream(
            host: context.host, port: context.port)
        upstreamStream = stream
        upstreamReader = reader
        return (stream, reader)
    }

    /// 新建一条上游 TLS 连接（HTTP/1.1 路径复用一条；
    /// h2 路径每 stream 一条，目标可为 :authority/脚本改写
    /// 后的 host）。SNI/校验名用目标 host。ALPN 由
    /// 调用方给：HTTP/1.1 路径只给 http/1.1，h2 路径
    /// 给 [h2, http/1.1] 并按协商结果决定原生 h2
    /// 转发还是转译；第三个返回值即协商 ALPN
    /// （无协商/明文为 nil）。
    private func connectUpstream(
        host: String, port: Int, useTLS: Bool? = nil,
        alpn: [String] = ["http/1.1"]
    ) async throws
        -> (any ByteStream, StreamReader, String?) {
        let useTLS = useTLS ?? context.upstreamUseTLS
        // [MITM] client-cert=<Keystore名>：上行 mTLS，
        // 向真实服务器呈现客户端证书。配置了却导入失败
        // 明确抛错，不静默无证书连接。
        var clientIdentity: SecIdentity?
        if let name = context.profile.mitm.options["client-cert"]?
            .trimmingCharacters(in: .whitespaces), !name.isEmpty {
            guard let identity = Keystore.identity(
                named: name, profile: context.profile) else {
                throw MITMError.identity(
                    "[MITM] client-cert=\(name) 在 [Keystore] "
                    + "中不存在或 PKCS#12 导入失败")
            }
            clientIdentity = identity
        }
        let stream: any ByteStream
        var negotiatedALPN: String?
        let attempts = Array(
            (context.candidates.isEmpty
                ? [context.node].compactMap { $0 }
                : context.candidates)
            .filter { $0.kind != .reject }
            .prefix(4))
        if attempts.contains(where: { $0.kind != .direct }) {
            // 代理节点：先经节点建连到目标，https 再套
            // TLS；smart 候选依次尝试，建连或 TLS 握手
            // 失败回报降分后换下一个（请求尚未发出，
            // 无数据重放问题）。多候选单次超时收紧
            // 6 秒，与 Upstream.connect(candidates:) 一致。
            let attemptTimeout: TimeInterval =
                attempts.count > 1
                ? 6 : Upstream.connectTimeout
            var lastError: Error?
            var connected: (any ByteStream)?
            for node in attempts {
                if Task.isCancelled {
                    throw CancellationError()
                }
                do {
                    let candidateStream: any ByteStream
                    var candidateALPN: String?
                    if node.kind == .direct {
                        let conn = try await Upstream
                            .tcpConnect(
                                host: host, port: port,
                                useTLS: useTLS,
                                tlsServerName: host,
                                skipCertVerify:
                                    skipServerCertVerify,
                                tlsALPN: alpn,
                                clientIdentity:
                                    clientIdentity)
                        candidateALPN = useTLS
                            ? Self.negotiatedALPN(conn)
                            : nil
                        candidateStream =
                            NWConnectionStream(conn)
                    } else {
                        let raw = try await Upstream.connect(
                            node: node, targetHost: host,
                            targetPort: port,
                            timeout: attemptTimeout)
                        if useTLS {
                            let tls = TLSClientStream(
                                inner: raw, serverName: host,
                                skipCertVerify:
                                    skipServerCertVerify,
                                alpn: alpn,
                                clientIdentity:
                                    clientIdentity,
                                handshakeTimeout:
                                    attemptTimeout)
                            try await tls.handshake()
                            candidateALPN =
                                tls.negotiatedALPN
                            candidateStream = tls
                        } else {
                            candidateStream = raw
                        }
                    }
                    connected = candidateStream
                    negotiatedALPN = candidateALPN
                    context.node = node
                    context.onUpstreamSelected?(node)
                    break
                } catch {
                    if Task.isCancelled {
                        throw CancellationError()
                    }
                    lastError = error
                    context.onCandidateFailure?(node, error)
                }
            }
            guard let connected else {
                throw lastError ?? MITMError.http(
                    "MITM 上行候选节点全部建连失败")
            }
            stream = connected
        } else {
            let conn = try await Upstream.tcpConnect(
                host: host, port: port, useTLS: useTLS,
                tlsServerName: host,
                skipCertVerify: skipServerCertVerify,
                tlsALPN: alpn,
                clientIdentity: clientIdentity)
            negotiatedALPN = useTLS
                ? Self.negotiatedALPN(conn) : nil
            stream = NWConnectionStream(conn)
        }
        return (stream, StreamReader(stream),
                negotiatedALPN)
    }

    /// NWConnection TLS 协商 ALPN（握手已完成时读
    /// metadata；无协商返回 nil）。
    private static func negotiatedALPN(
        _ conn: NWConnection) -> String? {
        guard let metadata = conn.metadata(
                definition: NWProtocolTLS.definition)
                as? NWProtocolTLS.Metadata,
              let namePtr =
                sec_protocol_metadata_get_negotiated_protocol(
                    metadata.securityProtocolMetadata)
        else { return nil }
        return String(cString: namePtr)
    }

    private func closeUpstream() {
        upstreamStream?.cancel()
        upstreamStream = nil
        upstreamReader = nil
    }

    /// 脚本/URL Rewrite 改 URL 时切换上游目标与 TLS 形态
    /// （http/ws 明文上游、https/wss TLS 上游）。
    private func retarget(to urlString: String) throws {
        guard let url = URL(string: urlString), let host = url.host else {
            throw MITMError.http("脚本返回的 URL 无效：\(urlString)")
        }
        let port = url.port
            ?? ((url.scheme == "https" || url.scheme == "wss")
                ? 443 : 80)
        let useTLS = url.scheme == "https" || url.scheme == "wss"
            || url.scheme == nil
        if host.lowercased() != context.host.lowercased()
            || port != context.port
            || useTLS != context.upstreamUseTLS {
            context.host = host
            context.port = port
            context.upstreamUseTLS = useTLS
            closeUpstream()
        }
    }

    // MARK: URL 工具

    private var hostHeader: String {
        let host = context.host.contains(":") && !context.host.hasPrefix("[")
            ? "[\(context.host)]" : context.host
        return context.port == 443 ? host : "\(host):\(context.port)"
    }

    private func buildURL(target: String) -> String {
        if target.lowercased().hasPrefix("https://")
            || target.lowercased().hasPrefix("http://") {
            return target
        }
        if target == "*" { return "https://\(hostHeader)/" }
        return "https://\(hostHeader)\(target.hasPrefix("/") ? target : "/" + target)"
    }

    private func originForm(target: String, url: String) -> String {
        if target == "*" { return "*" }
        // target 本就是 origin-form 且 URL 未被脚本改动时原样保留
        // （避免 URL 解析对路径编码的二次处理）。
        if target.hasPrefix("/"), url == buildURL(target: target) { return target }
        guard let components = URLComponents(string: url) else { return "/" }
        var path = components.percentEncodedPath
        if path.isEmpty { path = "/" }
        if let query = components.percentEncodedQuery { path += "?" + query }
        return path
    }

    // MARK: 头清理与合成响应

    /// 去掉 hop-by-hop 头（Connection 声明的 + 固定清单）。
    /// Transfer-Encoding 仅在 chunked 原样转发时保留；
    /// Upgrade 仅在确为协议升级请求/101 响应时保留（WebSocket）。
    private func sanitize(_ head: inout HTTPHead, keepChunked: Bool,
                          keepUpgrade: Bool = false) {
        let tokens = head.connectionTokens
        head.headers.removeAll { h in
            let name = h.name.lowercased()
            if name == "upgrade" { return !keepUpgrade }
            if tokens.contains(name) { return true }
            switch name {
            case "connection", "proxy-connection", "proxy-authorization",
                 "keep-alive", "te", "trailer":
                return true
            case "transfer-encoding":
                return !keepChunked
            default:
                return false
            }
        }
    }

    private func sendError(statusCode: Int, reason: String) async throws {
        sessionFailed = true
        try await client.send(SyntheticHTTPResponse(
            statusCode: statusCode, reason: reason).serialized())
    }

    private func syntheticData(from message: MITMHTTPMessage,
                               defaultStatus: Int) -> Data {
        let status = message.statusCode ?? defaultStatus
        let reasons = [200: "OK", 201: "Created", 204: "No Content",
                       301: "Moved Permanently", 302: "Found",
                       307: "Temporary Redirect", 400: "Bad Request",
                       401: "Unauthorized", 403: "Forbidden",
                       404: "Not Found", 500: "Internal Server Error",
                       502: "Bad Gateway"]
        var head = HTTPHead(startLine: "HTTP/1.1 \(status) \(reasons[status] ?? "")",
                            headers: message.headers)
        head.remove("Content-Length")
        head.remove("Transfer-Encoding")
        head.remove("Connection")
        let body = message.body ?? Data()
        head.set("Content-Length", String(body.count))
        head.set("Connection", "close")
        return head.serialized() + body
    }

    // MARK: body 转发 / 收集 / 丢弃

    private func forwardBody(reader: StreamReader, stream: any ByteStream,
                             framing: HTTPBodyFraming,
                             to destination: any ByteStream) async throws {
        switch framing {
        case .none:
            return
        case .length(let count):
            try await forwardExact(reader: reader, count: count, to: destination)
        case .chunked:
            try await forwardChunked(reader: reader, to: destination)
        case .untilClose:
            let buffered = reader.takeBuffered()
            if !buffered.isEmpty { try await destination.send(buffered) }
            while let chunk = try await stream.receive() {
                try await destination.send(chunk)
            }
        }
    }

    private func collectBody(reader: StreamReader, stream: any ByteStream,
                             framing: HTTPBodyFraming, cap: Int) async throws -> Data {
        if case .none = framing { return Data() }
        // 全局字节预算（合计 1MiB，见 MemoryBudget）：
        // 定长按实际长度预留，未知长度按 cap 预留。
        let reserveBytes: Int
        if case .length(let count) = framing {
            reserveBytes = min(count, cap)
        } else {
            reserveBytes = cap
        }
        guard MemoryBudget.tryReserveBodyBytes(reserveBytes)
        else {
            OrbitLog.warnOnce(
                "body-budget-full", .mitm,
                "body 收集全局预算已满（1MiB），"
                + "本请求按超限拒绝，保护隧道内存")
            throw MITMError.http("body 收集全局预算已满")
        }
        defer { MemoryBudget.releaseBodyBytes(reserveBytes) }
        guard Self.tryAcquireBodyCollect() else {
            OrbitLog.warnOnce(
                "mitm-body-collect-full", .mitm,
                "MITM body 并发收集已达上限"
                + "（\(Self.maxConcurrentBodyCollects) 路），"
                + "本请求按超限拒绝，保护隧道内存")
            throw MITMError.http("body 并发收集已达上限")
        }
        defer { Self.releaseBodyCollect() }
        switch framing {
        case .none:
            return Data()
        case .length(let count):
            guard count <= cap else {
                throw MITMError.http("body \(count) 字节超过收集上限 \(cap)")
            }
            return try await reader.readExact(count)
        case .chunked:
            var body = Data()
            while true {
                let size = try await readChunkSize(reader: reader)
                if size == 0 {
                    try await consumeTrailers(reader: reader)
                    return body
                }
                // 减法比较防 body.count + size 溢出陷阱
                // （size 已由 parseChunkSize 钳制上限）。
                guard body.count <= cap,
                      size <= cap - body.count else {
                    throw MITMError.http("chunked body 超过收集上限 \(cap)")
                }
                body += try await reader.readExact(size)
                try await expectCRLF(reader: reader)
            }
        case .untilClose:
            var body = reader.takeBuffered()
            while let chunk = try await stream.receive() {
                body += chunk
                guard body.count <= cap else {
                    throw MITMError.http("body 超过收集上限 \(cap)")
                }
            }
            return body
        }
    }

    private func discardBody(reader: StreamReader, stream: any ByteStream,
                             framing: HTTPBodyFraming) async throws {
        switch framing {
        case .none:
            return
        case .length(let count):
            try await forwardExact(reader: reader, count: count, to: nil)
        case .chunked:
            while true {
                let size = try await readChunkSize(reader: reader)
                if size == 0 {
                    try await consumeTrailers(reader: reader)
                    return
                }
                try await forwardExact(reader: reader, count: size, to: nil)
                try await expectCRLF(reader: reader)
            }
        case .untilClose:
            _ = reader.takeBuffered()
            while try await stream.receive() != nil {}
        }
    }

    /// 精确转发/丢弃 count 字节（分片，避免整段驻留内存）。
    private func forwardExact(reader: StreamReader, count: Int,
                              to destination: (any ByteStream)?) async throws {
        var remaining = count
        while remaining > 0 {
            let piece = try await reader.readExact(min(remaining, 64 * 1024))
            if let destination { try await destination.send(piece) }
            remaining -= piece.count
        }
    }

    /// chunked 原样转发（含 chunk 扩展与 trailers 逐字保留）。
    private func forwardChunked(reader: StreamReader,
                                to destination: any ByteStream) async throws {
        while true {
            let line = try await reader.readUntil(Self.crlf, limit: 8 * 1024)
            try await destination.send(line)
            let size = try parseChunkSize(line)
            if size == 0 {
                while true {
                    let trailer = try await reader.readUntil(Self.crlf, limit: 8 * 1024)
                    try await destination.send(trailer)
                    if trailer == Self.crlf { return }
                }
            }
            try await forwardExact(reader: reader, count: size + 2, to: destination)
        }
    }

    private func readChunkSize(reader: StreamReader) async throws -> Int {
        let line = try await reader.readUntil(Self.crlf, limit: 8 * 1024)
        return try parseChunkSize(line)
    }

    /// 单 chunk 上限：收集路径另有更小的 cap；流式转发/
    /// 丢弃路径靠此上限防 size + 2 溢出陷阱与伪造巨型
    /// chunk 无限等待。64MiB 远超正常 chunk 大小。
    private static let maxChunkSize = 64 * 1024 * 1024

    private func parseChunkSize(_ line: Data) throws -> Int {
        let text = String(decoding: line, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let hex = text.split(separator: ";").first.map(String.init) ?? ""
        guard let size = Int(hex, radix: 16),
              size >= 0, size <= Self.maxChunkSize else {
            throw MITMError.http("chunk 大小无效：\(text)")
        }
        return size
    }

    private func consumeTrailers(reader: StreamReader) async throws {
        while true {
            let line = try await reader.readUntil(Self.crlf, limit: 8 * 1024)
            if line == Self.crlf { return }
        }
    }

    private func expectCRLF(reader: StreamReader) async throws {
        let crlf = try await reader.readExact(2)
        guard crlf == Self.crlf else {
            throw MITMError.http("chunk 数据后缺少 CRLF")
        }
    }

    // MARK: HTTP/2 会话（ALPN 协商 h2 时）

    private static let h2Preface = Data(
        "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
    // 内存预算（Tunnel 约 50MB）：16 stream ×（队列
    // 128KiB + 帧 64KiB）≈ 3MB，连接窗 512KiB 约束
    // 在途 DATA 总量，响应分片 64KiB/块。
    private static let h2MaxConcurrentStreams = 8
    private static let h2InitialWindow = 128 * 1024
    private static let h2ConnectionWindow = 512 * 1024
    private static let h2MaxFrameSize = 65536
    private static let h2HeaderBlockCap = 64 * 1024

    private func h2SendFrame(_ frame: HTTP2Frame) async throws {
        try await h2SendMutex.withLock { [self] in
            try await client.send(frame.serialized())
        }
    }

    /// HEADERS（含 CONTINUATION 分片）：整块在发送互斥内
    /// 发出，避免与其它 stream 帧交错破坏头块连续性。
    private func h2SendHeaders(
        streamID: UInt32,
        fields: [(name: String, value: String)],
        endStream: Bool, markFinal: Bool = true
    ) async throws {
        let block = HTTP2HPACKEncoder.encode(fields)
        let chunks = HTTP2MITMCore.headerBlockFrames(
            block: block, endStream: endStream,
            maxFrameSize: h2Flow.maxFrameSize)
        try await h2SendMutex.withLock { [self] in
            for chunk in chunks {
                try await client.send(HTTP2Frame(
                    type: chunk.type, flags: chunk.flags,
                    streamID: streamID,
                    payload: chunk.payload).serialized())
            }
        }
        if markFinal { h2MarkResponseStarted(streamID) }
    }

    private func h2MarkResponseStarted(_ streamID: UInt32) {
        h2Lock.lock()
        h2Streams[streamID]?.responseStarted = true
        h2Lock.unlock()
    }

    /// DATA 发送：按流控窗口与 MAX_FRAME_SIZE 分片；
    /// endStream 且 data 为空时发空 DATA END_STREAM。
    private func h2SendData(streamID: UInt32, data: Data,
                            endStream: Bool) async throws {
        if data.isEmpty {
            if endStream {
                try await h2SendFrame(HTTP2Frame(
                    type: HTTP2FrameType.data, flags: 0x1,
                    streamID: streamID, payload: Data()))
            }
            return
        }
        var offset = 0
        while offset < data.count {
            let allowed = try await h2Flow.reserve(
                streamID: streamID, maxCount: data.count - offset)
            let chunk = Data(data[offset..<(offset + allowed)])
            offset += allowed
            let isLast = offset >= data.count
            try await h2SendFrame(HTTP2Frame(
                type: HTTP2FrameType.data,
                flags: (isLast && endStream) ? 0x1 : 0,
                streamID: streamID, payload: chunk))
        }
    }

    private func h2SendRST(streamID: UInt32, code: UInt32) async {
        var payload = Data()
        payload += Data([UInt8((code >> 24) & 0xFF),
                         UInt8((code >> 16) & 0xFF),
                         UInt8((code >> 8) & 0xFF),
                         UInt8(code & 0xFF)])
        try? await h2SendFrame(HTTP2Frame(
            type: HTTP2FrameType.rstStream, flags: 0,
            streamID: streamID, payload: payload))
    }

    private func h2SendGoAway(code: UInt32) async {
        h2Lock.lock()
        let last = h2LastStreamID
        h2Lock.unlock()
        var payload = Data()
        payload += Data([UInt8((last >> 24) & 0x7F),
                         UInt8((last >> 16) & 0xFF),
                         UInt8((last >> 8) & 0xFF),
                         UInt8(last & 0xFF),
                         UInt8((code >> 24) & 0xFF),
                         UInt8((code >> 16) & 0xFF),
                         UInt8((code >> 8) & 0xFF),
                         UInt8(code & 0xFF)])
        try? await h2SendFrame(HTTP2Frame(
            type: HTTP2FrameType.goAway, flags: 0,
            streamID: 0, payload: payload))
    }

    /// 合成响应（URL Rewrite/Map Local/错误/脚本短路共用）。
    private func h2SendSynthetic(
        streamID: UInt32, method: String, statusCode: Int,
        headers: [(name: String, value: String)], body: Data,
        contentLength: Int? = nil
    ) async throws {
        let noBody = method.uppercased() == "HEAD"
            || statusCode == 204 || statusCode == 304
            || (100..<200).contains(statusCode)
        let fields = HTTP2HeaderValidation.responseFields(
            statusCode: statusCode, headers: headers,
            contentLength: statusCode == 204
                ? nil : (contentLength ?? body.count))
        let sendBody = noBody ? Data() : body
        try await h2SendHeaders(streamID: streamID, fields: fields,
                                endStream: sendBody.isEmpty)
        if !sendBody.isEmpty {
            try await h2SendData(streamID: streamID, data: sendBody,
                                 endStream: true)
        }
    }

    /// h2 帧循环：读前言 -> 发 SETTINGS -> 逐帧分派。
    /// stream 处理任务与帧循环并发（流控 WINDOW_UPDATE
    /// 必须在响应发送等待时仍能被读到）。
    private func serveHTTP2() async throws {
        let preface = try await clientReader.readExact(Self.h2Preface.count)
        guard preface == Self.h2Preface else {
            await h2SendGoAway(code: HTTP2ErrorCode.protocolError)
            throw MITMError.http("HTTP/2 客户端前言无效")
        }
        var ourSettings = HTTP2Settings()
        ourSettings.headerTableSize = 4096
        ourSettings.enablePush = false
        ourSettings.maxConcurrentStreams = Self.h2MaxConcurrentStreams
        ourSettings.initialWindowSize = Self.h2InitialWindow
        ourSettings.maxFrameSize = Self.h2MaxFrameSize
        try await h2SendFrame(HTTP2Frame(
            type: HTTP2FrameType.settings, flags: 0, streamID: 0,
            payload: ourSettings.serializedPayload()))
        // 连接级接收窗口补到 h2ConnectionWindow（约束
        // 全部 stream 在途 DATA 总量，防多 stream 叠加爆内存）。
        let increment = UInt32(Self.h2ConnectionWindow - 65535)
        try await h2SendFrame(HTTP2Frame(
            type: HTTP2FrameType.windowUpdate, flags: 0, streamID: 0,
            payload: Data([UInt8((increment >> 24) & 0x7F),
                           UInt8((increment >> 16) & 0xFF),
                           UInt8((increment >> 8) & 0xFF),
                           UInt8(increment & 0xFF)])))

        let decoder = HPACKDecoder()
        var firstFrame = true
        do {
            while true {
                let headerData = try await clientReader.readExact(9)
                guard let header = HTTP2Frame.parseHeader(headerData)
                else { throw MITMError.http("HTTP/2 帧头无效") }
                guard header.length <= Self.h2MaxFrameSize else {
                    throw HTTP2ProtocolError.connection(
                        code: HTTP2ErrorCode.frameSizeError,
                        message: "帧长 \(header.length) 超过 MAX_FRAME_SIZE")
                }
                let payload = header.length > 0
                    ? try await clientReader.readExact(header.length)
                    : Data()
                let frame = HTTP2Frame(type: header.type,
                                       flags: header.flags,
                                       streamID: header.streamID,
                                       payload: payload)
                if firstFrame {
                    firstFrame = false
                    guard frame.type == HTTP2FrameType.settings,
                          frame.streamID == 0 else {
                        throw HTTP2ProtocolError.connection(
                            code: HTTP2ErrorCode.protocolError,
                            message: "首帧必须是 SETTINGS")
                    }
                }
                if let expecting = h2ExpectingContinuation {
                    guard frame.type == HTTP2FrameType.continuation,
                          frame.streamID == expecting else {
                        throw HTTP2ProtocolError.connection(
                            code: HTTP2ErrorCode.protocolError,
                            message: "头块未结束时插入其它帧")
                    }
                }
                try await h2HandleFrame(frame, decoder: decoder)
                h2Lock.lock()
                let draining = h2Draining
                let active = h2Streams.count
                h2Lock.unlock()
                if draining, active == 0 { break }
            }
        } catch let error as HTTP2ProtocolError {
            if case .connection(let code, _) = error {
                await h2SendGoAway(code: code)
            }
            h2ShutdownStreams()
            throw error
        } catch {
            // 客户端正常关闭（EOF）或 GOAWAY 排空后主动断开：
            // 有未完成 stream 时按失败计。
            h2Lock.lock()
            let draining = h2Draining
            let active = h2Streams.count
            h2Lock.unlock()
            h2ShutdownStreams()
            if draining || active == 0 { return }
            throw error
        }
        h2ShutdownStreams()
    }

    private func h2ShutdownStreams() {
        h2Flow.shutdown()
        h2Lock.lock()
        let tasks = h2Streams.values.compactMap(\.task)
        h2Streams.removeAll()
        h2Lock.unlock()
        tasks.forEach { $0.cancel() }
    }

    private func h2HandleFrame(
        _ frame: HTTP2Frame, decoder: HPACKDecoder
    ) async throws {
        switch frame.type {
        case HTTP2FrameType.settings:
            guard frame.streamID == 0 else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.protocolError,
                    message: "SETTINGS stream 必须为 0")
            }
            if frame.ack {
                guard frame.payload.isEmpty else {
                    throw HTTP2ProtocolError.connection(
                        code: HTTP2ErrorCode.frameSizeError,
                        message: "SETTINGS ACK 载荷必须为空")
                }
                return
            }
            let settings = try HTTP2Settings.parse(payload: frame.payload)
            h2Flow.applySettings(settings)
            try await h2SendFrame(HTTP2Frame(
                type: HTTP2FrameType.settings, flags: 0x1,
                streamID: 0, payload: Data()))

        case HTTP2FrameType.ping:
            guard frame.streamID == 0 else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.protocolError,
                    message: "PING stream 必须为 0")
            }
            guard frame.payload.count == 8 else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.frameSizeError,
                    message: "PING 载荷必须为 8 字节")
            }
            if !frame.ack {
                try await h2SendFrame(HTTP2Frame(
                    type: HTTP2FrameType.ping, flags: 0x1,
                    streamID: 0, payload: frame.payload))
            }

        case HTTP2FrameType.windowUpdate:
            guard frame.payload.count == 4 else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.frameSizeError,
                    message: "WINDOW_UPDATE 载荷必须为 4 字节")
            }
            let increment = frame.payload.reduce(UInt32(0)) {
                ($0 << 8) | UInt32($1)
            } & 0x7FFF_FFFF
            guard increment > 0 else {
                if frame.streamID == 0 {
                    throw HTTP2ProtocolError.connection(
                        code: HTTP2ErrorCode.protocolError,
                        message: "WINDOW_UPDATE 增量为 0")
                }
                await h2SendRST(streamID: frame.streamID,
                                code: HTTP2ErrorCode.protocolError)
                return
            }
            do {
                try h2Flow.windowUpdate(streamID: frame.streamID,
                                        increment: Int(increment))
            } catch let error as HTTP2ProtocolError {
                if case .stream(let id, let code, _) = error {
                    await h2SendRST(streamID: id, code: code)
                    h2RemoveStream(id)
                } else {
                    throw error
                }
            }

        case HTTP2FrameType.goAway:
            guard frame.streamID == 0 else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.protocolError,
                    message: "GOAWAY stream 必须为 0")
            }
            h2Lock.lock()
            h2Draining = true
            let active = h2Streams.count
            h2Lock.unlock()
            OrbitLog.debug(.mitm,
                "MITM h2 收到 GOAWAY，排空 \(active) 条 stream")

        case HTTP2FrameType.rstStream:
            guard frame.streamID != 0, frame.payload.count == 4 else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.protocolError,
                    message: "RST_STREAM 格式非法")
            }
            h2Lock.lock()
            h2Streams[frame.streamID]?.reset = true
            let task = h2Streams[frame.streamID]?.task
            h2Lock.unlock()
            h2Flow.closeStream(frame.streamID)
            task?.cancel()
            h2RemoveStream(frame.streamID)

        case HTTP2FrameType.priority:
            guard frame.payload.count == 5 else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.frameSizeError,
                    message: "PRIORITY 载荷必须为 5 字节")
            }
            // 优先级提示忽略（转译路径按到达顺序处理）。

        case HTTP2FrameType.pushPromise:
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.protocolError,
                message: "客户端不得发送 PUSH_PROMISE")

        case HTTP2FrameType.headers, HTTP2FrameType.continuation:
            try await h2HandleHeaderFrame(frame, decoder: decoder)

        case HTTP2FrameType.data:
            try await h2HandleDataFrame(frame)

        default:
            break   // 未知帧类型按 RFC 忽略
        }
    }

    private func h2RemoveStream(_ id: UInt32) {
        h2Lock.lock()
        h2Streams.removeValue(forKey: id)
        // 墓碑：RST 后在途 DATA/trailers 容忍忽略，
        // 不因竞态帧杀掉整条连接（RFC 7540 §5.1）。
        if h2ResetStreamIDs.count > 4096 { h2ResetStreamIDs.removeAll() }
        h2ResetStreamIDs.insert(id)
        let draining = h2Draining
        let active = h2Streams.count
        h2Lock.unlock()
        h2Flow.closeStream(id)
        if draining, active == 0 {
            // 唤醒帧循环的阻塞读，结束会话。
            client.cancel()
        }
    }

    private func h2HandleHeaderFrame(
        _ frame: HTTP2Frame, decoder: HPACKDecoder
    ) async throws {
        guard frame.streamID != 0 else {
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.protocolError,
                message: "HEADERS stream 不得为 0")
        }
        var block = try frame.unpaddedPayload()
        if frame.type == HTTP2FrameType.headers, frame.priorityFlag {
            guard block.count >= 5 else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.protocolError,
                    message: "HEADERS priority 截断")
            }
            block = Data(block.dropFirst(5))
        }

        h2Lock.lock()
        let existing = h2Streams[frame.streamID]
        h2Lock.unlock()

        if frame.type == HTTP2FrameType.continuation {
            guard let stream = existing else {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.protocolError,
                    message: "CONTINUATION 无对应 HEADERS")
            }
            h2Lock.lock()
            stream.headerBlock += block
            let oversized = stream.headerBlock.count
                > Self.h2HeaderBlockCap
            h2Lock.unlock()
            if oversized {
                throw HTTP2ProtocolError.connection(
                    code: HTTP2ErrorCode.protocolError,
                    message: "头块超过 \(Self.h2HeaderBlockCap) 字节")
            }
            if frame.endHeaders {
                h2ExpectingContinuation = nil
                try await h2CompleteHeaderBlock(stream, decoder: decoder)
            }
            return
        }

        // HEADERS：新 stream 或 trailers。
        if let stream = existing {
            // trailers（已有请求头）或重复 HEADERS。
            h2Lock.lock()
            stream.headerBlock = block
            stream.headerBlockEndStream = frame.endStream
            let alreadyEnded = stream.remoteEnded
            h2Lock.unlock()
            if alreadyEnded {
                await h2SendRST(streamID: frame.streamID,
                                code: HTTP2ErrorCode.streamClosed)
                h2Lock.lock()
                let task = stream.task
                h2Lock.unlock()
                task?.cancel()
                h2RemoveStream(frame.streamID)
                return
            }
            if !frame.endHeaders {
                h2ExpectingContinuation = frame.streamID
                return
            }
            try await h2CompleteHeaderBlock(stream, decoder: decoder)
            return
        }

        // 新 stream：ID 须为奇数且递增。
        guard frame.streamID % 2 == 1 else {
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.protocolError,
                message: "客户端 stream ID 须为奇数")
        }
        h2Lock.lock()
        let tombstoned = h2ResetStreamIDs.contains(frame.streamID)
        let isNew = frame.streamID > h2LastStreamID
        if isNew { h2LastStreamID = frame.streamID }
        let active = h2Streams.count
        let draining = h2Draining
        h2Lock.unlock()
        guard isNew || tombstoned else {
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.protocolError,
                message: "stream ID 未递增：\(frame.streamID)")
        }
        let stream = HTTP2StreamContext(id: frame.streamID)
        stream.headerBlock = block
        stream.headerBlockEndStream = frame.endStream
        h2Lock.lock()
        h2Streams[frame.streamID] = stream
        h2Lock.unlock()
        h2Flow.openStream(frame.streamID)
        if draining || tombstoned || active >= Self.h2MaxConcurrentStreams {
            // 仍须走完头块解码以保持 HPACK 动态表同步，
            // 在 h2CompleteHeaderBlock 里拒绝（标记 reset）。
            h2Lock.lock()
            stream.reset = true
            h2Lock.unlock()
        }
        if !frame.endHeaders {
            h2ExpectingContinuation = frame.streamID
            return
        }
        try await h2CompleteHeaderBlock(stream, decoder: decoder)
    }

    /// 头块完整后 HPACK 解码并分派：请求头 / trailers。
    /// 被拒绝（超并发/排空）的 stream 也先解码再 RST，
    /// 保证 HPACK 动态表与客户端一致。
    private func h2CompleteHeaderBlock(
        _ stream: HTTP2StreamContext, decoder: HPACKDecoder
    ) async throws {
        h2Lock.lock()
        let block = stream.headerBlock
        let endStream = stream.headerBlockEndStream
        let isTrailers = stream.head != nil
        let refused = stream.reset && stream.head == nil
        stream.headerBlock = Data()
        h2Lock.unlock()
        let fields: [(name: String, value: String)]
        do {
            fields = try decoder.decode(block)
        } catch {
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.protocolError,
                message: "HPACK 解码失败：\(error)")
        }
        guard fields.count <= 256,
              fields.reduce(0, { $0 + $1.name.utf8.count
                  + $1.value.utf8.count }) <= 256 * 1024 else {
            await h2SendRST(streamID: stream.id,
                            code: HTTP2ErrorCode.protocolError)
            h2RemoveStream(stream.id)
            return
        }
        if refused {
            await h2SendRST(streamID: stream.id,
                            code: HTTP2ErrorCode.refusedStream)
            h2RemoveStream(stream.id)
            return
        }
        if isTrailers {
            guard endStream else {
                await h2SendRST(streamID: stream.id,
                                code: HTTP2ErrorCode.protocolError)
                h2RemoveStream(stream.id)
                return
            }
            do {
                let trailers = try HTTP2HeaderValidation.trailers(
                    fields: fields, streamID: stream.id)
                h2Lock.lock()
                stream.trailers = trailers
                h2Lock.unlock()
            } catch let error as HTTP2ProtocolError {
                if case .stream(let id, let code, _) = error {
                    await h2SendRST(streamID: id, code: code)
                }
                stream.bodyQueue.fail("trailers 非法")
                h2RemoveStream(stream.id)
                return
            }
            // trailers 经 chunked 尾部转发上游（gRPC
            // grpc-status 等尾部元数据不丢失）。
            h2FinishRequest(stream)
            return
        }
        let head: HTTP2RequestHead
        do {
            head = try HTTP2HeaderValidation.requestHead(
                fields: fields, streamID: stream.id)
        } catch let error as HTTP2ProtocolError {
            if case .stream(let id, let code, let message) = error {
                mitmRateLogger.log(
                    category: "mitm-h2-bad-head", level: .warn,
                    orbitCategory: .mitm,
                    "MITM h2 stream \(id) 请求头非法：\(message)")
                await h2SendRST(streamID: id, code: code)
            }
            h2RemoveStream(stream.id)
            return
        }
        h2Lock.lock()
        stream.head = head
        h2Lock.unlock()
        OrbitLog.debug(.mitm, "MITM h2 \(head.method) \(head.url)")
        if head.headers.contains(where: {
            $0.name == "expect"
                && $0.value.lowercased() == "100-continue"
        }), !endStream {
            try? await h2SendHeaders(
                streamID: stream.id,
                fields: [(name: ":status", value: "100")],
                endStream: false, markFinal: false)
        }
        // 请求头完整即启动处理（流式）：不等 END_STREAM，
        // DATA 随后经队列泵入上游，双向流边发边收。
        h2StartProcessing(stream)
        if endStream {
            h2FinishRequest(stream)
        }
    }

    private func h2HandleDataFrame(_ frame: HTTP2Frame) async throws {
        guard frame.streamID != 0 else {
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.protocolError,
                message: "DATA stream 不得为 0")
        }
        h2Lock.lock()
        let stream = h2Streams[frame.streamID]
        h2Lock.unlock()
        guard let stream, stream.head != nil else {
            h2Lock.lock()
            let tombstoned = h2ResetStreamIDs.contains(frame.streamID)
            h2Lock.unlock()
            if tombstoned {
                // RST 后在途 DATA：补连接窗后丢弃。
                if frame.payload.count > 0 {
                    let increment = UInt32(frame.payload.count)
                    try? await h2SendFrame(HTTP2Frame(
                        type: HTTP2FrameType.windowUpdate, flags: 0,
                        streamID: 0,
                        payload: Data([UInt8((increment >> 24) & 0x7F),
                                       UInt8((increment >> 16) & 0xFF),
                                       UInt8((increment >> 8) & 0xFF),
                                       UInt8(increment & 0xFF)])))
                }
                return
            }
            // idle stream 的 DATA 是连接错误（RFC §5.1）。
            throw HTTP2ProtocolError.connection(
                code: HTTP2ErrorCode.streamClosed,
                message: "DATA 指向未知 stream \(frame.streamID)")
        }
        let data = try frame.unpaddedPayload()
        h2Lock.lock()
        let alreadyEnded = stream.remoteEnded
        let declared = stream.head?.contentLength
        if !alreadyEnded {
            stream.receivedBodyBytes += data.count
        }
        let received = stream.receivedBodyBytes
        h2Lock.unlock()
        if alreadyEnded {
            await h2SendRST(streamID: frame.streamID,
                            code: HTTP2ErrorCode.streamClosed)
            stream.bodyQueue.fail("END_STREAM 后收到 DATA")
            h2Lock.lock()
            let task = stream.task
            h2Lock.unlock()
            task?.cancel()
            h2RemoveStream(frame.streamID)
            return
        }
        if let declared, received > declared {
            mitmRateLogger.log(
                category: "mitm-h2-body-overflow", level: .warn,
                orbitCategory: .mitm,
                "MITM h2 stream \(frame.streamID) "
                + "请求体超过 Content-Length")
            await h2SendRST(streamID: frame.streamID,
                            code: HTTP2ErrorCode.protocolError)
            stream.bodyQueue.fail("超过 Content-Length")
            h2RemoveStream(frame.streamID)
            return
        }
        // padding 字节不进队列，立即补回流控窗口；
        // 数据字节等消费端取走后再补（见 h2ReplenishWindow
        // 调用方），形成端到端背压。
        let padding = frame.payload.count - data.count
        if padding > 0 {
            await h2ReplenishWindow(streamID: frame.streamID,
                                    count: padding)
        }
        if !data.isEmpty {
            do {
                // 队列满时在此挂起：帧循环停读客户端 socket，
                // TCP 背压传导到发送端（同连接其它 stream
                // 暂时让路，属有界内存的明确取舍）。
                try await stream.bodyQueue.enqueue(data)
            } catch {
                // 队列已失败/关闭（处理端提前结束）：丢弃
                // 并补连接窗，避免饿死整条连接。
                await h2ReplenishWindow(streamID: 0,
                                        count: data.count)
                if frame.endStream { h2FinishRequest(stream) }
                return
            }
        }
        if frame.endStream {
            h2FinishRequest(stream)
        }
    }

    /// 补发流控窗口（连接 + stream；streamID=0 只补连接）。
    private func h2ReplenishWindow(streamID: UInt32, count: Int) async {
        guard count > 0 else { return }
        let increment = UInt32(count)
        let payload = Data([UInt8((increment >> 24) & 0x7F),
                            UInt8((increment >> 16) & 0xFF),
                            UInt8((increment >> 8) & 0xFF),
                            UInt8(increment & 0xFF)])
        try? await h2SendFrame(HTTP2Frame(
            type: HTTP2FrameType.windowUpdate, flags: 0,
            streamID: 0, payload: payload))
        if streamID != 0 {
            try? await h2SendFrame(HTTP2Frame(
                type: HTTP2FrameType.windowUpdate, flags: 0,
                streamID: streamID, payload: payload))
        }
    }

    /// 客户端半关闭：校验 Content-Length 后关闭队列，
    /// 消费端（流式泵/收集）读到 nil 收尾。
    private func h2FinishRequest(_ stream: HTTP2StreamContext) {
        h2Lock.lock()
        if stream.remoteEnded {
            h2Lock.unlock()
            return
        }
        stream.remoteEnded = true
        let declared = stream.head?.contentLength
        let actual = stream.receivedBodyBytes
        h2Lock.unlock()
        if let declared, declared != actual {
            stream.bodyQueue.fail(
                "Content-Length 不符（声明 \(declared)，实际 \(actual)）")
            Task { [weak self] in
                await self?.h2SendRST(
                    streamID: stream.id,
                    code: HTTP2ErrorCode.protocolError)
                self?.h2RemoveStream(stream.id)
            }
            return
        }
        stream.bodyQueue.finish()
    }

    /// 启动 stream 处理任务（请求头完整时调用一次）。
    private func h2StartProcessing(_ stream: HTTP2StreamContext) {
        h2Lock.lock()
        guard !stream.processingStarted else {
            h2Lock.unlock()
            return
        }
        stream.processingStarted = true
        h2Lock.unlock()
        let task = Task { [weak self] in
            guard let self else { return }
            await self.h2ProcessStream(stream)
            self.h2RemoveStream(stream.id)
        }
        h2Lock.lock()
        stream.task = task
        h2Lock.unlock()
    }

    /// 丢弃剩余请求体（合成响应/脚本短路/上游提前响应时）：
    /// 后台消费队列并补窗口，让客户端发完或断开，
    /// 不阻塞帧循环、不占内存。
    private func h2DiscardRemainingBody(_ stream: HTTP2StreamContext) {
        Task { [weak self] in
            guard let self else { return }
            while let chunk = try? await stream.bodyQueue.dequeue() {
                await self.h2ReplenishWindow(streamID: stream.id,
                                             count: chunk.count)
            }
        }
    }

    /// 收集请求体（Body Rewrite / wantsBody 脚本路径）：
    /// 边收边补窗口，总量上限 requestBodyCap。
    private func h2CollectBody(_ stream: HTTP2StreamContext)
        async throws -> Data {
        // 全局 body 预算 + 并发名额（同 h1
        // collectBody）：h2 此前绕过预算，多路
        // stream 各收集 1MiB 可叠加爆内存。
        // 未知实际长度，按 cap 预留。
        guard MemoryBudget.tryReserveBodyBytes(
            Self.requestBodyCap) else {
            OrbitLog.warnOnce(
                "body-budget-full", .mitm,
                "body 收集全局预算已满（1MiB），"
                + "本请求按超限拒绝，保护隧道内存")
            throw MITMError.http("body 收集全局预算已满")
        }
        defer {
            MemoryBudget.releaseBodyBytes(
                Self.requestBodyCap)
        }
        guard Self.tryAcquireBodyCollect() else {
            OrbitLog.warnOnce(
                "mitm-body-collect-full", .mitm,
                "MITM body 并发收集已达上限"
                + "（\(Self.maxConcurrentBodyCollects) 路），"
                + "本请求按超限拒绝，保护隧道内存")
            throw MITMError.http("body 并发收集已达上限")
        }
        defer { Self.releaseBodyCollect() }
        var collected = Data()
        while let chunk = try await stream.bodyQueue.dequeue() {
            await h2ReplenishWindow(streamID: stream.id,
                                    count: chunk.count)
            collected += chunk
            if collected.count > Self.requestBodyCap {
                stream.bodyQueue.fail("请求体超过收集上限")
                throw MITMError.http(
                    "h2 请求体超过收集上限 \(Self.requestBodyCap)")
            }
        }
        return collected
    }


    /// 单条 stream 处理：重写/脚本 -> 上游 HTTP/1.1 -> h2 响应。
    /// 与 HTTP/1.1 路径共用 URL/Header/Body Rewrite、Map Local
    /// 与脚本钩子；差异仅在组帧（伪头/DATA/trailers）。
    private func h2ProcessStream(_ stream: HTTP2StreamContext) async {
        h2Lock.lock()
        guard let head = stream.head else {
            h2Lock.unlock()
            return
        }
        h2Lock.unlock()
        var method = head.method
        var url = head.url
        var headers = head.headers
        if !headers.contains(where: { $0.name == "host" }) {
            headers.insert((name: "host", value: head.authority), at: 0)
        }
        var targetHost = context.host
        var targetPort = context.port
        if let parsed = Self.parseAuthority(head.authority) {
            targetHost = parsed.host
            targetPort = parsed.port ?? (head.scheme == "http" ? 80 : 443)
        }
        // nil = 流式（队列泵入上游）；非 nil = 已收集整段。
        var collectedBody: Data?

        do {
            // 手册管线 Header -> URL -> Map Local；
            // header 透明重写改 url/目标/Host 后继续，
            // 合成响应不发上游、请求体后台丢弃。
            headers = headerEngine.apply(phase: .request, url: url,
                                         headers: headers)
            let decision = urlEngine.decide(url: url)
            if case .transparent(let newURL, let rule) = decision {
                OrbitLog.debug(.rule,
                    "MITM h2 URL Rewrite header \(url) -> \(newURL)：\(rule)")
                url = newURL
                if let components = URLComponents(string: url),
                   let host = components.host {
                    targetHost = host
                    targetPort = components.port
                        ?? ((components.scheme == "https"
                             || components.scheme == "wss")
                            ? 443 : 80)
                    let hostValue = host.contains(":")
                        && !host.hasPrefix("[") ? "[\(host)]" : host
                    let isDefault = targetPort == 443
                        || targetPort == 80
                    if let idx = headers.firstIndex(where: {
                        $0.name.lowercased() == "host"
                    }) {
                        headers[idx] = (name: headers[idx].name,
                                        value: isDefault
                                            ? hostValue
                                            : "\(hostValue):\(targetPort)")
                    } else {
                        headers.insert((name: "host",
                                        value: hostValue), at: 0)
                    }
                }
            } else if let synthetic = decision.syntheticResponse() {
                OrbitLog.debug(.rule,
                    "MITM h2 URL Rewrite 命中："
                    + "\(decision.matchedRule ?? "")")
                h2DiscardRemainingBody(stream)
                try await h2SendSyntheticData(
                    streamID: stream.id, method: method,
                    data: synthetic.serialized())
                return
            }
            if let mapped = mapLocalEngine.decide(url: url) {
                OrbitLog.debug(.rule, "MITM h2 Map Local 命中：\(mapped.rule)")
                h2DiscardRemainingBody(stream)
                try await h2SendSyntheticData(
                    streamID: stream.id, method: method,
                    data: mapped.response.serialized())
                return
            }

            let bodyRewriteRequest = bodyEngine.matches(
                phase: "http-request", url: url)
            let hook = context.scriptHook
            let hasRequestScripts = hook?.mitmHasRequestScripts(
                url: url) ?? false
            let scriptWantsBody = hasRequestScripts
                && (hook?.mitmWantsRequestBody(url: url) ?? false)
            // 仅 Body Rewrite / wantsBody 脚本收集整段
            // （语义必须）；其余流式，双向流边发边收。
            var requestDecoded: HTTPContentCoding.Decoded?
            if bodyRewriteRequest || scriptWantsBody {
                var collected = try await h2CollectBody(stream)
                if let decoded = HTTPContentCoding.decode(
                    body: collected, headers: headers,
                    maxDecodedBytes: Self.requestBodyCap) {
                    requestDecoded = decoded
                    collected = decoded.body
                } else if HTTPContentCoding
                    .hasDeclaredCoding(headers: headers) {
                    OrbitLog.warnOnce(
                        "mitm-unsupported-coding-req", .mitm,
                        "请求 Content-Encoding 未能解码"
                        + "（多重/未知编码、窗口超限、带字典、"
                        + "损坏或超上限），改写/脚本"
                        + "按压缩原文处理")
                }
                if bodyRewriteRequest {
                    collected = bodyEngine.apply(
                        phase: "http-request", url: url, body: collected)
                }
                collectedBody = collected
            }
            if let hook, hasRequestScripts {
                let wantsBody = scriptWantsBody || bodyRewriteRequest
                let message = MITMHTTPMessage(
                    method: method, url: url, headers: headers,
                    body: wantsBody ? collectedBody : nil)
                switch try await hook.mitmProcessRequest(message) {
                case .abort(let why):
                    throw MITMError.http("脚本中断请求：\(why)")
                case .respond(let response):
                    if collectedBody == nil {
                        h2DiscardRemainingBody(stream)
                    }
                    try await h2SendSynthetic(
                        streamID: stream.id, method: method,
                        statusCode: response.statusCode ?? 200,
                        headers: response.headers,
                        body: response.body ?? Data())
                    return
                case .proceed(let modified):
                    method = modified.method ?? method
                    headers = modified.headers
                    if let body = modified.body {
                        if collectedBody == nil {
                            h2DiscardRemainingBody(stream)
                        }
                        collectedBody = body
                    } else if wantsBody {
                        collectedBody = Data()
                    }
                    if modified.url != url {
                        url = modified.url
                        if let components = URLComponents(string: url),
                           let host = components.host {
                            targetHost = host
                            targetPort = components.port ?? 443
                        }
                    }
                }
            }

            if let body = collectedBody,
               let decoded = requestDecoded {
                collectedBody = HTTPContentCoding.reencode(
                    body: body, decoded: decoded,
                    headers: &headers)
            }
            // 上游 HTTP/1.1 请求组帧：流式用 chunked
            // （长度未知/未结束），收集用 Content-Length。
            h2Lock.lock()
            let remoteEnded = stream.remoteEnded
            let receivedBytes = stream.receivedBodyBytes
            h2Lock.unlock()
            let streaming = collectedBody == nil
            // 上游先建连：TLS 时 ALPN 给 [h2, http/1.1]，
            // 协商 h2 走原生 h2 客户端转发（gRPC 等
            // 要求原生 h2 的服务端），协商 1.1/无
            // ALPN/明文走下方 HTTP/1.1 转译。
            let upstreamUseTLS =
                !(url.lowercased().hasPrefix("http://")
                  || url.lowercased().hasPrefix("ws://"))
            let (upstream, reader, negotiatedALPN) =
                try await connectUpstream(
                    host: targetHost, port: targetPort,
                    useTLS: upstreamUseTLS,
                    alpn: upstreamUseTLS
                        ? ["h2", "http/1.1"]
                        : ["http/1.1"])
            defer { upstream.cancel() }
            if negotiatedALPN != "h2",
               HTTP2MITMCore.isGRPC(headers: headers) {
                // gRPC 必须原生 h2（trailers 语义 1.1
                // chunked 承载不了，服务端也会拒）：明确
                // 失败回 502，不把 gRPC 帧字节塞给 1.1
                // 上游冒充转发成功。
                throw MITMError.http(
                    "gRPC 请求需上游 HTTP/2，上游仅协商出 "
                    + (negotiatedALPN ?? "http/1.1"))
            }
            if negotiatedALPN == "h2" {
                try await h2RelayUpstreamH2(
                    stream: stream, upstream: upstream,
                    method: method, url: url,
                    headers: headers, head: head,
                    targetHost: targetHost,
                    targetPort: targetPort,
                    collectedBody: collectedBody,
                    remoteEnded: remoteEnded,
                    receivedBytes: receivedBytes)
                return
            }
            h2Lock.lock()
            let requestTrailers = HTTP2MITMCore
                .sanitizedTrailers(stream.trailers)
            h2Lock.unlock()
            // 收集路径（Body Rewrite/脚本）此前丢请求
            // trailers：有 trailers 时改 chunked 组帧
            // 把尾部元数据带上（收集已完成，trailers
            // 已随 END_STREAM 到达）。
            let useChunked = (streaming
                && (!remoteEnded || receivedBytes > 0
                    || ["POST", "PUT", "PATCH"]
                        .contains(method.uppercased())))
                || (collectedBody != nil
                    && !requestTrailers.isEmpty)
            var upstreamHead = HTTPHead(
                startLine: "\(method) \(Self.h2OriginForm(url: url, path: head.path)) HTTP/1.1",
                headers: headers)
            sanitize(&upstreamHead, keepChunked: false)
            upstreamHead.remove("Expect")
            upstreamHead.remove("Content-Length")
            upstreamHead.remove("Transfer-Encoding")
            if useChunked {
                upstreamHead.set("Transfer-Encoding", "chunked")
                // 声明 trailers 透传：收集路径已知实际
                // 名字就如实声明；流式路径名字未到，
                // 先声明常见 gRPC 尾部名。
                upstreamHead.set(
                    "Trailer",
                    requestTrailers.isEmpty
                        ? "grpc-status, grpc-message"
                        : requestTrailers.map { $0.name }
                            .joined(separator: ", "))
            } else if let collectedBody,
                      !collectedBody.isEmpty
                        || ["POST", "PUT", "PATCH"]
                            .contains(method.uppercased()) {
                upstreamHead.set("Content-Length",
                                 String(collectedBody.count))
            } else if streaming,
                      ["POST", "PUT", "PATCH"]
                        .contains(method.uppercased()) {
                upstreamHead.set("Content-Length", "0")
            }
            if upstreamHead.value("Host") == nil {
                upstreamHead.headers.insert(
                    (name: "Host", value: Self.authorityHeader(
                        host: targetHost, port: targetPort)), at: 0)
            }
            upstreamHead.set("Connection", "close")

            try await upstream.send(upstreamHead.serialized())
            var pumpTask: Task<Void, Never>?
            if let collectedBody {
                if useChunked {
                    if !collectedBody.isEmpty {
                        try await upstream.send(
                            HTTPChunkedFraming.chunk(collectedBody))
                    }
                    try await upstream.send(
                        HTTPChunkedFraming.finalChunk(
                            trailers: requestTrailers))
                } else if !collectedBody.isEmpty {
                    try await upstream.send(collectedBody)
                }
            } else if useChunked {
                // 请求泵与下方响应读取并发：双向流核心。
                // 泵失败（队列失败/上游断开）取消上游，
                // 响应读取随之报错收尾。
                pumpTask = Task { [weak self] in
                    guard let self else { return }
                    do {
                        while let chunk = try await stream.bodyQueue
                            .dequeue() {
                            await self.h2ReplenishWindow(
                                streamID: stream.id,
                                count: chunk.count)
                            try await upstream.send(
                                HTTPChunkedFraming.chunk(chunk))
                        }
                        self.h2Lock.lock()
                        let trailers = stream.trailers
                        self.h2Lock.unlock()
                        try await upstream.send(
                            HTTPChunkedFraming.finalChunk(
                                trailers: trailers))
                    } catch {
                        if !Task.isCancelled {
                            OrbitLog.debug(.mitm,
                                "MITM h2 stream "
                                + "\(stream.id) 请求泵结束：\(error)")
                            upstream.cancel()
                        }
                    }
                }
            } else {
                // 无 body 流式（GET 等已结束）：队列应为空，
                // 后台排空防异常 DATA 阻塞帧循环。
                h2DiscardRemainingBody(stream)
            }
            defer {
                pumpTask?.cancel()
                if streaming {
                    h2DiscardRemainingBody(stream)
                }
            }

            // 响应头（1xx 转发为 h2 1xx HEADERS，101 不支持）。
            var responseHead = HTTPHead(startLine: "", headers: [])
            var statusCode = 0
            while true {
                let data = try await reader.readUntil(
                    Self.headSeparator, limit: Self.headLimit)
                guard let parsed = HTTPHead.parse(data) else {
                    throw MITMError.http("上游响应头无法解析")
                }
                let parts = parsed.startLine
                    .split(separator: " ", maxSplits: 2).map(String.init)
                guard parts.count >= 2, let code = Int(parts[1]) else {
                    throw MITMError.http("上游状态行无效：\(parsed.startLine)")
                }
                if code == 101 {
                    throw MITMError.http("h2 路径不支持 101 Upgrade")
                }
                if (100..<200).contains(code) {
                    let fields = HTTP2HeaderValidation.responseFields(
                        statusCode: code, headers: parsed.headers,
                        contentLength: nil)
                    try await h2SendHeaders(streamID: stream.id,
                                            fields: fields,
                                            endStream: false,
                                            markFinal: false)
                    continue
                }
                responseHead = parsed
                statusCode = code
                break
            }

            let framing = try HTTPFraming.responseFraming(
                responseHead, requestMethod: method,
                statusCode: statusCode)
            responseHead.headers = headerEngine.apply(
                phase: .response, url: url, headers: responseHead.headers)
            let bodyRewriteResponse = bodyEngine.matches(
                phase: "http-response", url: url)
            let responseHookActive = context.scriptHook?
                .mitmHasResponseScripts(url: url) ?? false

            if bodyRewriteResponse || responseHookActive {
                // 收集路径：Body Rewrite 先于脚本（同 HTTP/1.1）。
                var collected = try await collectBody(
                    reader: reader, stream: upstream,
                    framing: framing, cap: Self.responseBodyCap)
                var responseDecoded:
                    HTTPContentCoding.Decoded?
                if let decoded = HTTPContentCoding.decode(
                    body: collected,
                    headers: responseHead.headers,
                    maxDecodedBytes: Self.responseBodyCap) {
                    responseDecoded = decoded
                    collected = decoded.body
                } else if HTTPContentCoding
                    .hasDeclaredCoding(
                        headers: responseHead.headers) {
                    OrbitLog.warnOnce(
                        "mitm-unsupported-coding-resp", .mitm,
                        "响应 Content-Encoding 未能解码"
                        + "（多重/未知编码、窗口超限、带字典、"
                        + "损坏或超上限），改写/脚本"
                        + "按压缩原文处理")
                }
                if bodyRewriteResponse {
                    collected = bodyEngine.apply(
                        phase: "http-response", url: url, body: collected)
                }
                var responseHeaders = responseHead.headers
                if let hook = context.scriptHook, responseHookActive {
                    let wantsBody = hook.mitmWantsResponseBody(
                        url: url, statusCode: statusCode)
                        || bodyRewriteResponse
                    let message = MITMHTTPMessage(
                        url: url, statusCode: statusCode,
                        headers: responseHeaders,
                        body: wantsBody ? collected : nil)
                    switch try await hook.mitmProcessResponse(message) {
                    case .abort(let why):
                        throw MITMError.http("脚本中断响应：\(why)")
                    case .respond(let replacement):
                        try await h2SendSynthetic(
                            streamID: stream.id, method: method,
                            statusCode: replacement.statusCode
                                ?? statusCode,
                            headers: replacement.headers,
                            body: replacement.body ?? Data())
                        return
                    case .proceed(let modified):
                        responseHeaders = modified.headers
                        if let body = modified.body {
                            collected = method.uppercased() == "HEAD"
                                ? Data() : body
                        } else if wantsBody {
                            collected = Data()
                        }
                        if let modifiedStatus = modified.statusCode {
                            statusCode = modifiedStatus
                        }
                    }
                }
                if let decoded = responseDecoded {
                    collected = HTTPContentCoding.reencode(
                        body: collected, decoded: decoded,
                        headers: &responseHeaders)
                }
                // HEAD/304 保留上游 Content-Length 语义
                // （body 本身为空，长度指若为 GET 的长度）。
                let preservedLength = (method.uppercased() == "HEAD"
                    || statusCode == 304)
                    ? responseHeaders.first {
                        $0.name.lowercased() == "content-length"
                    }.flatMap { Int($0.value) }
                    : nil
                try await h2SendSynthetic(
                    streamID: stream.id, method: method,
                    statusCode: statusCode, headers: responseHeaders,
                    body: collected, contentLength: preservedLength)
                return
            }

            // 流式路径：HEADERS -> DATA 分片 -> trailers。
            let noBody = framing == .none
            let declaredLength = responseHead.value("Content-Length")
                .flatMap { Int($0) }
            let fields = HTTP2HeaderValidation.responseFields(
                statusCode: statusCode, headers: responseHead.headers,
                contentLength: noBody && method.uppercased() != "HEAD"
                    ? nil : declaredLength)
            try await h2SendHeaders(streamID: stream.id, fields: fields,
                                    endStream: noBody)
            if noBody { return }
            let trailers = try await h2ForwardResponseBody(
                streamID: stream.id, reader: reader, stream: upstream,
                framing: framing)
            if let trailers, !trailers.isEmpty {
                let trailerFields = HTTP2MITMCore
                    .sanitizedTrailers(trailers)
                if trailerFields.isEmpty {
                    try await h2SendData(streamID: stream.id,
                                         data: Data(), endStream: true)
                } else {
                    try await h2SendHeaders(streamID: stream.id,
                                            fields: trailerFields,
                                            endStream: true)
                }
            } else {
                try await h2SendData(streamID: stream.id, data: Data(),
                                     endStream: true)
            }
        } catch {
            h2DiscardRemainingBody(stream)
            if Task.isCancelled { return }
            mitmRateLogger.log(
                category: "mitm-h2-stream-fail", level: .warn,
                orbitCategory: .mitm,
                "MITM h2 stream \(stream.id) 处理失败：\(error)")
            sessionFailed = true
            h2Lock.lock()
            let started = stream.responseStarted
            h2Lock.unlock()
            if started {
                await h2SendRST(streamID: stream.id,
                                code: HTTP2ErrorCode.internalError)
            } else {
                try? await h2SendSynthetic(
                    streamID: stream.id, method: method,
                    statusCode: 502,
                    headers: [(name: "content-type",
                               value: "text/plain")],
                    body: Data("Bad Gateway".utf8))
            }
        }
    }

    /// 上游原生 h2 转发（ALPN 协商 h2 时）：请求头/
    /// DATA/trailers 原生组帧，响应 HEADERS/DATA/
    /// trailers 回客户端 stream。重写/脚本语义与
    /// HTTP/1.1 转译路径一致：请求侧决策已在
    /// h2ProcessStream 完成，响应侧 Header/Body
    /// Rewrite 与响应脚本在此同样应用（收集路径
    /// 上限 responseBodyCap，流式路径边收边发）。
    private func h2RelayUpstreamH2(
        stream: HTTP2StreamContext,
        upstream: any ByteStream,
        method: String, url: String,
        headers: [(name: String, value: String)],
        head: HTTP2RequestHead,
        targetHost: String, targetPort: Int,
        collectedBody: Data?,
        remoteEnded: Bool, receivedBytes: Int
    ) async throws {
        let client = HTTP2UpstreamClient(stream: upstream)
        defer {
            client.cancel()
            if collectedBody == nil {
                h2DiscardRemainingBody(stream)
            }
        }
        try await client.start()

        let streaming = collectedBody == nil
        h2Lock.lock()
        let collectedTrailers = HTTP2MITMCore
            .sanitizedTrailers(stream.trailers)
        h2Lock.unlock()
        // 收集路径有 trailers 时即使 body 为空也不能在
        // HEADERS 就 END_STREAM，否则 trailers 无处发。
        let hasBody = collectedBody.map {
                !$0.isEmpty || !collectedTrailers.isEmpty
            }
            ?? (!remoteEnded || receivedBytes > 0
                || ["POST", "PUT", "PATCH"]
                    .contains(method.uppercased()))
        var fields: [(name: String, value: String)] = [
            (name: ":method", value: method),
            (name: ":scheme", value: "https"),
            (name: ":authority",
             value: Self.authorityHeader(
                host: targetHost, port: targetPort)),
            (name: ":path",
             value: Self.h2OriginForm(
                url: url, path: head.path)),
        ]
        for header in headers {
            let name = header.name.lowercased()
            switch name {
            case "connection", "keep-alive",
                 "proxy-connection", "transfer-encoding",
                 "upgrade", "host", "expect",
                 "content-length":
                continue
            case "te":
                if header.value.lowercased()
                    == "trailers" {
                    fields.append(
                        (name: name, value: header.value))
                }
            default:
                fields.append(
                    (name: name, value: header.value))
            }
        }
        if let collectedBody {
            fields.append((
                name: "content-length",
                value: String(collectedBody.count)))
        }
        try await client.sendHead(
            fields: fields, endStream: !hasBody)

        var pumpTask: Task<Void, Never>?
        if let collectedBody {
            if !collectedBody.isEmpty {
                try await client.sendData(collectedBody)
            }
            if collectedTrailers.isEmpty {
                if !collectedBody.isEmpty {
                    try await client.finishRequest()
                }
            } else {
                try await client.sendTrailers(
                    fields: collectedTrailers)
            }
        } else if hasBody {
            // 请求泵与下方响应读取并发（双向流）；
            // 泵失败取消上游，响应读取随之报错。
            pumpTask = Task { [weak self] in
                guard let self else { return }
                do {
                    while let chunk = try await stream
                        .bodyQueue.dequeue() {
                        await self.h2ReplenishWindow(
                            streamID: stream.id,
                            count: chunk.count)
                        try await client.sendData(chunk)
                    }
                    self.h2Lock.lock()
                    let trailers = stream.trailers
                    self.h2Lock.unlock()
                    let trailerFields = HTTP2MITMCore
                    .sanitizedTrailers(trailers)
                    if trailerFields.isEmpty {
                        try await client.finishRequest()
                    } else {
                        try await client.sendTrailers(
                            fields: trailerFields)
                    }
                } catch {
                    if !Task.isCancelled {
                        OrbitLog.debug(.mitm,
                            "MITM h2 stream \(stream.id) "
                            + "上游 h2 请求泵结束：\(error)")
                        client.cancel()
                    }
                }
            }
        } else {
            h2DiscardRemainingBody(stream)
        }
        defer { pumpTask?.cancel() }

        // 响应：1xx 转发，final 后按收集/流式分流。
        var statusCode = 0
        var responseHeaders:
            [(name: String, value: String)] = []
        var responseEndStream = false
        while statusCode == 0 {
            guard let event = await client.nextEvent()
            else {
                throw MITMError.http(
                    "上游 h2 响应头未到达即关闭")
            }
            switch event {
            case .headers(let status, let fields,
                          let endStream):
                if (100..<200).contains(status) {
                    let interimFields =
                        HTTP2HeaderValidation
                        .responseFields(
                            statusCode: status,
                            headers: fields,
                            contentLength: nil)
                    try await h2SendHeaders(
                        streamID: stream.id,
                        fields: interimFields,
                        endStream: false,
                        markFinal: false)
                    continue
                }
                statusCode = status
                responseHeaders = fields
                responseEndStream = endStream
            case .failure(let message):
                throw MITMError.http(message)
            default:
                throw MITMError.http(
                    "上游 h2 响应事件顺序非法")
            }
        }
        responseHeaders = headerEngine.apply(
            phase: .response, url: url,
            headers: responseHeaders)
        let bodyRewriteResponse = bodyEngine.matches(
            phase: "http-response", url: url)
        let responseHookActive = context.scriptHook?
            .mitmHasResponseScripts(url: url) ?? false

        if bodyRewriteResponse || responseHookActive {
            // 全局 body 预算 + 并发名额（同 h1/h2
            // 请求侧）：上游 h2 响应收集此前绕过
            // 预算，多路叠加可爆隧道内存。
            guard MemoryBudget.tryReserveBodyBytes(
                Self.responseBodyCap) else {
                OrbitLog.warnOnce(
                    "body-budget-full", .mitm,
                    "body 收集全局预算已满（1MiB），"
                    + "本请求按超限拒绝，保护隧道内存")
                throw MITMError.http(
                    "body 收集全局预算已满")
            }
            defer {
                MemoryBudget.releaseBodyBytes(
                    Self.responseBodyCap)
            }
            guard Self.tryAcquireBodyCollect() else {
                OrbitLog.warnOnce(
                    "mitm-body-collect-full", .mitm,
                    "MITM body 并发收集已达上限"
                    + "（\(Self.maxConcurrentBodyCollects) 路），"
                    + "本请求按超限拒绝，保护隧道内存")
                throw MITMError.http(
                    "body 并发收集已达上限")
            }
            defer { Self.releaseBodyCollect() }
            var collected = Data()
            var trailers:
                [(name: String, value: String)] = []
            if !responseEndStream {
                collectLoop: while let event =
                    await client.nextEvent() {
                    switch event {
                    case .data(let data):
                        collected += data
                        guard collected.count
                                <= Self.responseBodyCap
                        else {
                            throw MITMError.http(
                                "上游 h2 响应体超过收集"
                                + "上限 "
                                + "\(Self.responseBodyCap)")
                        }
                    case .trailers(let fields):
                        trailers = fields
                    case .end:
                        break collectLoop
                    case .failure(let message):
                        throw MITMError.http(message)
                    case .headers:
                        throw MITMError.http(
                            "上游 h2 响应头重复")
                    }
                }
            }
            var responseDecoded: HTTPContentCoding.Decoded?
            if let decoded = HTTPContentCoding.decode(
                body: collected,
                headers: responseHeaders,
                maxDecodedBytes: Self.responseBodyCap) {
                responseDecoded = decoded
                collected = decoded.body
            } else if HTTPContentCoding
                .hasDeclaredCoding(
                    headers: responseHeaders) {
                OrbitLog.warnOnce(
                    "mitm-unsupported-coding-resp", .mitm,
                    "响应 Content-Encoding 未能解码"
                    + "（多重/未知编码、窗口超限、带字典、"
                    + "损坏或超上限），改写/脚本"
                    + "按压缩原文处理")
            }
            if bodyRewriteResponse {
                collected = bodyEngine.apply(
                    phase: "http-response", url: url,
                    body: collected)
            }
            if let hook = context.scriptHook,
               responseHookActive {
                let wantsBody = hook
                    .mitmWantsResponseBody(
                        url: url, statusCode: statusCode)
                    || bodyRewriteResponse
                let message = MITMHTTPMessage(
                    url: url, statusCode: statusCode,
                    headers: responseHeaders,
                    body: wantsBody ? collected : nil)
                switch try await hook
                    .mitmProcessResponse(message) {
                case .abort(let why):
                    throw MITMError.http(
                        "脚本中断响应：\(why)")
                case .respond(let replacement):
                    try await h2SendSynthetic(
                        streamID: stream.id,
                        method: method,
                        statusCode:
                            replacement.statusCode
                            ?? statusCode,
                        headers: replacement.headers,
                        body: replacement.body ?? Data())
                    return
                case .proceed(let modified):
                    responseHeaders = modified.headers
                    if let body = modified.body {
                        collected =
                            method.uppercased() == "HEAD"
                            ? Data() : body
                    } else if wantsBody {
                        collected = Data()
                    }
                    if let modifiedStatus =
                        modified.statusCode {
                        statusCode = modifiedStatus
                    }
                }
            }
            if let decoded = responseDecoded {
                collected = HTTPContentCoding.reencode(
                    body: collected, decoded: decoded,
                    headers: &responseHeaders)
            }
            let preservedLength =
                (method.uppercased() == "HEAD"
                 || statusCode == 304)
                ? responseHeaders.first {
                    $0.name.lowercased()
                        == "content-length"
                }.flatMap { Int($0.value) }
                : nil
            // trailers 透传：合成响应不带 trailers
            // 时 gRPC 状态会丢，收集路径同样回送。
            let trailerFields = HTTP2MITMCore
                    .sanitizedTrailers(trailers)
            if trailerFields.isEmpty,
               HTTP2MITMCore.isGRPCTrailersOnly(
                   headers: responseHeaders,
                   endStream: responseEndStream) {
                // Trailers-Only（gRPC 错误响应）：原样
                // HEADERS END_STREAM 回送，不注入
                // content-length、不补 DATA。
                let fields = HTTP2HeaderValidation
                    .responseFields(
                        statusCode: statusCode,
                        headers: responseHeaders.filter {
                            $0.name.lowercased()
                                != "content-length"
                        },
                        contentLength: nil)
                try await h2SendHeaders(
                    streamID: stream.id, fields: fields,
                    endStream: true)
            } else if trailerFields.isEmpty {
                try await h2SendSynthetic(
                    streamID: stream.id, method: method,
                    statusCode: statusCode,
                    headers: responseHeaders,
                    body: collected,
                    contentLength: preservedLength)
            } else {
                let noBody =
                    method.uppercased() == "HEAD"
                    || statusCode == 204
                    || statusCode == 304
                let fields = HTTP2HeaderValidation
                    .responseFields(
                        statusCode: statusCode,
                        headers: responseHeaders,
                        contentLength: statusCode == 204
                            ? nil
                            : (preservedLength
                               ?? collected.count))
                try await h2SendHeaders(
                    streamID: stream.id, fields: fields,
                    endStream: false)
                if !noBody, !collected.isEmpty {
                    try await h2SendData(
                        streamID: stream.id,
                        data: collected, endStream: false)
                }
                try await h2SendHeaders(
                    streamID: stream.id,
                    fields: trailerFields,
                    endStream: true)
            }
            return
        }

        // 流式路径：HEADERS -> DATA -> trailers。
        let noBody = responseEndStream
            || method.uppercased() == "HEAD"
            || statusCode == 204 || statusCode == 304
        let declaredLength = responseHeaders.first {
            $0.name.lowercased() == "content-length"
        }.flatMap { Int($0.value) }
        let trailersOnly = HTTP2MITMCore
            .isGRPCTrailersOnly(
                headers: responseHeaders,
                endStream: responseEndStream)
        let streamFields = HTTP2HeaderValidation
            .responseFields(
                statusCode: statusCode,
                headers: trailersOnly
                    ? responseHeaders.filter {
                        $0.name.lowercased()
                            != "content-length"
                    }
                    : responseHeaders,
                contentLength:
                    trailersOnly
                    || (noBody
                        && method.uppercased() != "HEAD"
                        && statusCode != 304)
                    ? nil : declaredLength)
        try await h2SendHeaders(
            streamID: stream.id, fields: streamFields,
            endStream: responseEndStream)
        if responseEndStream { return }
        var sentTrailers = false
        eventLoop: while let event =
            await client.nextEvent() {
            switch event {
            case .data(let data):
                if !noBody {
                    try await h2SendData(
                        streamID: stream.id, data: data,
                        endStream: false)
                }
            case .trailers(let trailers):
                let trailerFields = HTTP2MITMCore
                    .sanitizedTrailers(trailers)
                if !trailerFields.isEmpty {
                    try await h2SendHeaders(
                        streamID: stream.id,
                        fields: trailerFields,
                        endStream: true)
                    sentTrailers = true
                }
            case .end:
                break eventLoop
            case .failure(let message):
                throw MITMError.http(message)
            case .headers:
                throw MITMError.http(
                    "上游 h2 响应头重复")
            }
        }
        if !sentTrailers {
            try await h2SendData(
                streamID: stream.id, data: Data(),
                endStream: true)
        }
    }

    /// SyntheticHTTPResponse 序列化字节 -> h2 响应
    /// （URL Rewrite/Map Local 合成响应复用）。
    private func h2SendSyntheticData(streamID: UInt32, method: String,
                                     data: Data) async throws {
        guard let separator = data.range(of: Self.headSeparator),
              let head = HTTPHead.parse(Data(data[..<separator.upperBound]))
        else {
            throw MITMError.http("合成响应无法解析")
        }
        let parts = head.startLine.split(separator: " ", maxSplits: 2)
            .map(String.init)
        let statusCode = parts.count >= 2 ? (Int(parts[1]) ?? 200) : 200
        let body = Data(data[separator.upperBound...])
        try await h2SendSynthetic(streamID: streamID, method: method,
                                  statusCode: statusCode,
                                  headers: head.headers, body: body)
    }

    /// 上游响应体流式转发为 DATA 帧；chunked 时返回 trailers。
    private func h2ForwardResponseBody(
        streamID: UInt32, reader: StreamReader,
        stream upstream: any ByteStream, framing: HTTPBodyFraming
    ) async throws -> [(name: String, value: String)]? {
        switch framing {
        case .none:
            return nil
        case .length(let count):
            var remaining = count
            while remaining > 0 {
                let piece = try await reader.readExact(
                    min(remaining, 64 * 1024))
                try await h2SendData(streamID: streamID, data: piece,
                                     endStream: false)
                remaining -= piece.count
            }
            return nil
        case .chunked:
            while true {
                let size = try await readChunkSize(reader: reader)
                if size == 0 {
                    var trailers: [(name: String, value: String)] = []
                    while true {
                        let line = try await reader.readUntil(
                            Self.crlf, limit: 8 * 1024)
                        if line == Self.crlf { break }
                        let text = String(decoding: line, as: UTF8.self)
                            .trimmingCharacters(
                                in: .whitespacesAndNewlines)
                        if let colon = text.firstIndex(of: ":") {
                            trailers.append((
                                name: String(text[..<colon])
                                    .trimmingCharacters(
                                        in: .whitespaces),
                                value: String(text[text.index(
                                    after: colon)...])
                                    .trimmingCharacters(
                                        in: .whitespaces)))
                        }
                    }
                    return trailers
                }
                var remaining = size
                while remaining > 0 {
                    let piece = try await reader.readExact(
                        min(remaining, 64 * 1024))
                    try await h2SendData(streamID: streamID,
                                         data: piece,
                                         endStream: false)
                    remaining -= piece.count
                }
                try await expectCRLF(reader: reader)
            }
        case .untilClose:
            let buffered = reader.takeBuffered()
            if !buffered.isEmpty {
                try await h2SendData(streamID: streamID, data: buffered,
                                     endStream: false)
            }
            while let chunk = try await upstream.receive() {
                try await h2SendData(streamID: streamID, data: chunk,
                                     endStream: false)
            }
            return nil
        }
    }

    /// :authority 解析 host/port（IPv6 方括号、缺省端口 nil）。
    private static func parseAuthority(_ authority: String)
        -> (host: String, port: Int?)? {
        guard let components = URLComponents(
            string: "//\(authority)"),
              let host = components.host, !host.isEmpty else {
            return nil
        }
        return (host, components.port)
    }

    private static func authorityHeader(host: String, port: Int) -> String {
        let bracketed = host.contains(":") && !host.hasPrefix("[")
            ? "[\(host)]" : host
        return port == 443 ? bracketed : "\(bracketed):\(port)"
    }

    private static func h2OriginForm(url: String, path: String) -> String {
        if path == "*" { return "*" }
        guard let components = URLComponents(string: url) else {
            return path.isEmpty ? "/" : path
        }
        var result = components.percentEncodedPath
        if result.isEmpty { result = "/" }
        if let query = components.percentEncodedQuery {
            result += "?" + query
        }
        return result
    }


    // MARK: WebSocket 等 Upgrade 后的原始双向转发

    private func rawRelay(upstream: any ByteStream,
                          upstreamReader: StreamReader) async throws {
        let clientBuffered = clientReader.takeBuffered()
        if !clientBuffered.isEmpty { try await upstream.send(clientBuffered) }
        let upstreamBuffered = upstreamReader.takeBuffered()
        if !upstreamBuffered.isEmpty { try await client.send(upstreamBuffered) }
        let clientStream = client
        await withTaskGroup(of: Void.self) { group in
            group.addTask {
                do {
                    while let data = try await clientStream.receive() {
                        try await upstream.send(data)
                    }
                } catch {}
                upstream.cancel()
                clientStream.cancel()
            }
            group.addTask {
                do {
                    while let data = try await upstream.receive() {
                        try await clientStream.send(data)
                    }
                } catch {}
                upstream.cancel()
                clientStream.cancel()
            }
        }
    }
}
