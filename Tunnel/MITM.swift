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
// 4. 只处理 HTTP/1.1：双侧 ALPN 只提供 http/1.1，客户端通常回退
//    HTTP/1.1；强制 h2 的客户端握手失败或无 ALPN 时按 HTTP/1.1 解析。
//    WebSocket Upgrade 在 101 后转原始双向转发。HTTP/2、QUIC 不解密。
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
    /// 规则决策节点：DIRECT 直连 TLS，其余经节点建连后套 TLS 客户端。
    var node: ProxyNode? = nil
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
    /// 已失败过的导入来源哈希，避免每连接重试+刷日志。
    private var failedImportSource: String?
    private var leafCache: [String: (identity: sec_identity_t, expiry: Date)] = [:]

    /// 注入 [MITM] 配置（LocalProxyServer 在预生成/首个连接前调用）。
    /// ca-p12 变化时清缓存，下次 ensureCA 重新导入；ca-p12 为空
    /// 表示用本地自签 CA。口令不落日志。
    func configure(mitm: MITMConfig) {
        let p12 = mitm.options["ca-p12"]?.trimmingCharacters(
            in: .whitespacesAndNewlines)
        let passphrase = mitm.options["ca-passphrase"]
        lock.lock()
        defer { lock.unlock() }
        if configuredP12 != p12 || configuredPassphrase != passphrase {
            configuredP12 = (p12?.isEmpty == true) ? nil : p12
            configuredPassphrase = passphrase
            cachedCA = nil
            cachedIssuerNameDER = nil
            cachedCASource = ""
            failedImportSource = nil
            leafCache.removeAll()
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
                NSLog("[Orbit] MITM CA 共享 access group 不可用（entitlement 缺失），回退扩展自身 Keychain")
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
            NSLog("[Orbit] MITM CA 证书缺失，以已有密钥重签（需重新安装信任）")
        } else {
            if existingCert != nil {
                NSLog("[Orbit] MITM CA 私钥缺失，整套重建（需重新安装信任）")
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
            NSLog("[Orbit] MITM 已导入配置 CA（ca-p12），"
                  + "叶子证书将由该 CA 签发；请确保设备已信任该 CA")
            return (cert, der, ski)
        } catch {
            failedImportSource = sourceID
            NSLog("[Orbit] MITM ca-p12 导入失败，回退本地自签 CA：\(error)")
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
        guard parsed.allSatisfy({ $0 != nil && $0! >= 0 }),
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
                    NSLog("[Orbit] MITM \(self.context.host) 等待 TLS 握手超时，回收")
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
        conn.start(queue: queue)
        let session = MITMSession(context: context,
                                  clientStream: NWConnectionStream(conn))
        Task { [weak self] in
            let result = await session.run()
            self?.finish(result)
            self?.cancel()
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

    private static let headLimit = 64 * 1024
    private static let requestBodyCap = 16 * 1024 * 1024
    private static let responseBodyCap = 32 * 1024 * 1024
    private static let crlf = Data("\r\n".utf8)
    private static let headSeparator = Data("\r\n\r\n".utf8)

    init(context: MITMContext, clientStream: NWConnectionStream) {
        self.context = context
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
            try await serve()
        } catch {
            failed = true
            NSLog("[Orbit] MITM \(context.host):\(context.port) 会话失败：\(error)")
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
            NSLog("[Orbit] MITM \(method) \(url)")

            // URL Rewrite：命中即合成响应并关连接（请求 body 未读，不保活）。
            let decision = urlEngine.decide(url: url)
            if let synthetic = decision.syntheticResponse() {
                NSLog("[Orbit] MITM URL Rewrite 命中：\(decision.matchedRule ?? "")")
                try await client.send(synthetic.serialized())
                return
            }

            // Map Local：命中直接合成响应并关连接，不发上游。
            if let mapped = mapLocalEngine.decide(url: url) {
                NSLog("[Orbit] MITM Map Local 命中：\(mapped.rule)")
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
            head.headers = headerEngine.apply(phase: .request, url: url,
                                              headers: head.headers)

            // 脚本钩子（请求阶段）与 Body Rewrite 共用 body 收集：
            // 任一需要即整段收集；Body Rewrite 先于脚本应用。
            var collectedBody: Data?
            var bodyConsumed = false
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
                    collectedBody = bodyEngine.apply(
                        phase: "http-request", url: url, body: collected)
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
                    NSLog("[Orbit] MITM 请求脚本失败 \(url)：\(error)")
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
                NSLog("[Orbit] MITM 上游转发失败 \(url)：\(error)")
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
                    NSLog("[Orbit] MITM 上游复用连接失效，重连重发 \(method) \(context.host)")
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
        let bodyRewriteResponse = bodyEngine.matches(
            phase: "http-response", url: url)
        let responseHookActive = context.scriptHook?
            .mitmHasResponseScripts(url: url) ?? false
        if bodyRewriteResponse, !responseHookActive {
            do {
                let collected = try await collectBody(
                    reader: reader, stream: upstream,
                    framing: framing, cap: Self.responseBodyCap)
                collectedBody = bodyEngine.apply(
                    phase: "http-response", url: url, body: collected)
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
                NSLog("[Orbit] MITM 响应脚本失败 \(url)：\(error)")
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
        // SNI/校验名用 CONNECT host；ALPN 只给 http/1.1 与客户端侧一致。
        let stream: any ByteStream
        if let node = context.node, node.kind != .direct {
            // 代理节点：先经节点建连到目标，再在 ByteStream 上套 TLS。
            let raw = try await Upstream.connect(
                node: node, targetHost: context.host,
                targetPort: context.port)
            let tls = TLSClientStream(
                inner: raw, serverName: context.host,
                skipCertVerify: skipServerCertVerify, alpn: ["http/1.1"])
            try await tls.handshake()
            stream = tls
        } else {
            let conn = try await Upstream.tcpConnect(
                host: context.host, port: context.port, useTLS: true,
                tlsServerName: context.host,
                skipCertVerify: skipServerCertVerify, tlsALPN: ["http/1.1"])
            stream = NWConnectionStream(conn)
        }
        let reader = StreamReader(stream)
        upstreamStream = stream
        upstreamReader = reader
        return (stream, reader)
    }

    private func closeUpstream() {
        upstreamStream?.cancel()
        upstreamStream = nil
        upstreamReader = nil
    }

    /// 脚本改 URL 到其它 host/port 时切换上游目标（scheme 忽略：
    /// 客户端侧已是 TLS，上游始终 TLS，不降级明文）。
    private func retarget(to urlString: String) throws {
        guard let url = URL(string: urlString), let host = url.host else {
            throw MITMError.http("脚本返回的 URL 无效：\(urlString)")
        }
        let port = url.port ?? 443
        if host.lowercased() != context.host.lowercased() || port != context.port {
            context.host = host
            context.port = port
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
                guard body.count + size <= cap else {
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

    private func parseChunkSize(_ line: Data) throws -> Int {
        let text = String(decoding: line, as: UTF8.self)
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let hex = text.split(separator: ";").first.map(String.init) ?? ""
        guard let size = Int(hex, radix: 16), size >= 0 else {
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
