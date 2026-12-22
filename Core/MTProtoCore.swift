import Foundation
import CryptoKit
#if canImport(Darwin)
import Darwin
#endif

// MARK: - [MTProto] 内置服务端核心（纯逻辑层）
//
// 本文件只含可单测的纯逻辑：[MTProto] 段参数解析、secret 解析、
// Obfuscated2 握手（64 字节 init 的校验与双向 AES-256-CTR 派生）、
// Telegram DC endpoint 配置（内置快照 + dc-config-url 的
// version=1 JSON）解析与选择/失败轮换。监听与转发在
// Tunnel/MTProtoServer.swift。
//
// 协议要点（Telegram MTProxy / Obfuscated2 公开规范）：
// - 客户端先发 64 字节 init：[8..<40] 为 key seed、[40..<56] 为
//   IV；key = SHA256(seed + secret)；AES-256-CTR 解密整段 init 后
//   [56..<60] 是 transport tag、[60..<62] 是 signed Int16 LE 的
//   DC ID（负数 = media DC，绝对值 +10000 = test DC）。
//   解密器状态在处理完 64 字节后继续用于后续客户端->服务端流。
// - 服务端->客户端方向把 init 整体反转后同样取 seed/IV 派生
//   反向 key/IV，计数器从 0 开始（服务端不回送 init）。
// - AES-256-CTR 复用 ShadowsocksLegacy.Cipher：其语义是 IV 作
//   128 位大端计数器初值、逐块大端 +1，与 OpenSSL EVP
//   aes-256-ctr（MTProto 规范所指实现）一致；keystream 偏移
//   跨 process 调用连续，满足 init 后流式续加解密。
// - secret 为 16 字节（32 hex）；"dd" 前缀（17 字节）表示
//   padded intermediate；"ee" 前缀 + 32 hex + hex 编码的伪装
//   域名是 FakeTLS（见 MTProtoFakeTLS）。注意恰好 32 hex 且
//   以 ee/dd 开头的是普通 secret，不是前缀形式（按长度区分）。
// - 错误 secret / tag / DC 一律直接断开、不回任何字节（不给
//   探测者可区分的回显），日志也不记录 secret 与 init 内容。

/// MTProto 配置/握手/DC 配置错误。所有消息都不回显 secret。
public enum MTProtoError: Error, Equatable, CustomStringConvertible {
    /// 配置参数无效（消息说明哪一项、期望什么，不含 secret 值）。
    case invalidConfig(String)
    /// secret 格式无效（不回显 secret 本身）。
    case invalidSecret(String)
    /// 旧版 ee FakeTLS 不支持错误（保留 case 兼容既有引用；
    /// 现已实现 FakeTLS，parse 不再抛此错）。
    case fakeTLSUnsupported
    /// init 长度/前缀不合 Obfuscated2 规范。
    case invalidHandshake(String)
    /// 解密后 transport tag 不是已知值（多为 secret 错误）。
    case unknownTransportTag
    /// test DC（|dc| >= 10000）：明确拒绝，不连生产 DC 冒充。
    case testDCUnsupported(Int)
    /// DC ID 为 0 等无效值。
    case invalidDC(Int)
    /// 该 DC 无可用 endpoint（过滤后为空）。
    case noEndpoint(dc: Int, media: Bool)
    /// dc-config-url 返回的 JSON 无效/版本不支持。
    case invalidDCConfig(String)

    public var description: String {
        switch self {
        case .invalidConfig(let m): return "[MTProto] 配置无效：\(m)"
        case .invalidSecret(let m): return "[MTProto] secret 无效：\(m)"
        case .fakeTLSUnsupported:
            return "[MTProto] ee 前缀 FakeTLS secret 不支持"
        case .invalidHandshake(let m):
            return "MTProto 握手无效：\(m)"
        case .unknownTransportTag:
            return "MTProto transport tag 未知（secret 可能错误）"
        case .testDCUnsupported(let dc):
            return "MTProto test DC（\(dc)）不支持，已拒绝"
        case .invalidDC(let dc):
            return "MTProto DC ID 无效：\(dc)"
        case .noEndpoint(let dc, let media):
            return "MTProto DC\(dc)\(media ? "（media）" : "")"
                + " 无可用 endpoint"
        case .invalidDCConfig(let m):
            return "MTProto DC 配置无效：\(m)"
        }
    }
}

// MARK: - Secret

/// MTProto proxy secret：16 字节本体 + 模式。
/// plain = 32 hex；paddedIntermediate = "dd" + 32 hex（客户端
/// 据此用 padded intermediate transport）。模式只作记录与展示，
/// 握手接受任一已知 transport tag（兼容性优先，不因 tag 与
/// secret 前缀不一致而断开已通过 secret 校验的连接）。
public struct MTProtoSecret: Equatable, Sendable {
    public enum Mode: String, Equatable, Sendable {
        case plain
        case paddedIntermediate
        case fakeTLS
    }

    /// 16 字节 secret 本体。仅供握手派生，禁止写入日志。
    let bytes: Data
    public let mode: Mode
    /// FakeTLS 伪装域名（ee secret 尾部 hex 解码，小写）；
    /// 非 fakeTLS 模式为 nil。客户端 ClientHello 的 SNI
    /// 必须与之相等才接受。
    public let fakeTLSDomain: String?

    init(bytes: Data, mode: Mode, fakeTLSDomain: String? = nil) {
        self.bytes = bytes
        self.mode = mode
        self.fakeTLSDomain = fakeTLSDomain
    }

    /// 解析配置里的 secret 字符串（大小写不敏感、容忍首尾空白）。
    /// - 32 hex：plain（即使以 ee/dd 开头也是普通 secret）。
    /// - "dd" + 32 hex：padded intermediate。
    /// - "ee" + 32 hex + hex(伪装域名)：FakeTLS；域名须为
    ///   合法主机名（非 IP、标签合规），否则 invalidSecret。
    /// - 其余：invalidSecret，不回显输入。
    public static func parse(_ raw: String) throws -> MTProtoSecret {
        let value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if value.count == 32, let bytes = decodeHex(value) {
            return MTProtoSecret(bytes: bytes, mode: .plain)
        }
        if value.hasPrefix("dd"), value.count == 34,
           let bytes = decodeHex(String(value.dropFirst(2))) {
            return MTProtoSecret(bytes: bytes,
                                 mode: .paddedIntermediate)
        }
        if value.hasPrefix("ee"), value.count > 34,
           let decoded = decodeHex(value) {
            let bytes = Data(decoded[1..<17])
            let domainData = Data(decoded[17...])
            guard let domain = String(data: domainData,
                                      encoding: .utf8),
                  isValidFakeTLSDomain(domain) else {
                throw MTProtoError.invalidSecret(
                    "ee FakeTLS secret 尾部不是合法伪装域名")
            }
            return MTProtoSecret(bytes: bytes, mode: .fakeTLS,
                                 fakeTLSDomain: domain.lowercased())
        }
        throw MTProtoError.invalidSecret(
            "应为 32 位 hex（dd 前缀 + 32 位 hex，或 ee 前缀"
            + " + 32 位 hex + hex 伪装域名），"
            + "实际长度 \(value.count)")
    }

    /// 严格 hex 解码：偶数长度、全 hex 字符，否则 nil。
    static func decodeHex(_ text: String) -> Data? {
        let chars = [UInt8](text.utf8)
        guard chars.count % 2 == 0 else { return nil }
        func nibble(_ c: UInt8) -> UInt8? {
            switch c {
            case 48...57: return c - 48          // 0-9
            case 97...102: return c - 97 + 10    // a-f
            case 65...70: return c - 65 + 10     // A-F
            default: return nil
            }
        }
        var out = Data()
        out.reserveCapacity(chars.count / 2)
        var index = 0
        while index < chars.count {
            guard let hi = nibble(chars[index]),
                  let lo = nibble(chars[index + 1]) else { return nil }
            out.append(hi << 4 | lo)
            index += 2
        }
        return out
    }

    /// FakeTLS 伪装域名校验：合法主机名（标签 1-63、字母数字
    /// 与连字符、首尾非连字符、总长 <=253、至少一个点、末段
    /// 非全数字以排除 IP 形态）。域名只作 SNI 比对，不解析。
    static func isValidFakeTLSDomain(_ domain: String) -> Bool {
        let host = domain.lowercased()
        guard host.count >= 4, host.count <= 253,
              host.contains("."),
              !host.hasPrefix("."), !host.hasSuffix("."),
              !host.hasPrefix("-"), !host.hasSuffix("-")
        else { return false }
        let labels = host.split(separator: ".",
                                omittingEmptySubsequences: false)
        guard labels.count >= 2 else { return false }
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                  !label.hasPrefix("-"), !label.hasSuffix("-"),
                  label.allSatisfy({ $0.isASCII
                      && ($0.isLetter || $0.isNumber || $0 == "-") })
            else { return false }
        }
        // 末段全数字视为 IP 形态，拒绝（SNI 不应填 IP）。
        if labels.last?.allSatisfy({ $0.isNumber }) == true {
            return false
        }
        return true
    }
}

// MARK: - [MTProto] 段配置

/// [MTProto] 段解析结果。段缺失/为空或 enabled=false 时
/// parse 返回 nil（不启动）；段存在但参数无效时抛错，
/// 调用方应记录错误且不启动（不拿半份配置凑合运行）。
public struct MTProtoServerConfig: Equatable, Sendable {
    /// 配置里写的 interface 原值（未写为 nil）。
    public let interface: String?
    /// iOS 上实际绑定的地址：通配地址（0.0.0.0 / :: / 未写）
    /// 改绑 127.0.0.1——Packet Tunnel 扩展监听局域网既受本地
    /// 网络权限限制、也超出本机 Telegram 客户端的使用场景；
    /// 显式写的具体 IP 原样使用（监听失败由服务端日志说明）。
    public let bindHost: String
    /// interface 是否为通配（或未写），即 bindHost 被改绑回环。
    public let interfaceWasWildcard: Bool
    public let port: Int
    public let secret: MTProtoSecret
    /// 出站地址族（手册）：false 只用 IPv4 endpoint，
    /// true 只用 IPv6 endpoint。
    public let ipv6Enabled: Bool
    /// DC 配置 JSON 的更新地址；未配置时用手册默认源
    /// （surge-networks/MTProtoDCConfigGenerator），
    /// dc-config-url=off/none 时为 nil 只用内置快照。
    public let dcConfigURL: URL?
    /// 非致命提示（通配改绑、未知参数等），服务端启动时记日志。
    public let warnings: [String]

    /// 从 Profile.serverSections["mtproto"] 解析。
    public static func parse(profile: Profile) throws
        -> MTProtoServerConfig? {
        guard let section = profile.serverSections["mtproto"]
        else { return nil }
        return try parse(section: section)
    }

    /// 从段键值字典解析（键大小写不敏感）。
    /// 识别键：interface / port / secret / ipv6 / dc-config-url /
    /// enabled；未知键记入 warnings 不报错（手册未知参数宽容）。
    public static func parse(section rawSection: [String: String])
        throws -> MTProtoServerConfig? {
        var section: [String: String] = [:]
        for (key, value) in rawSection {
            section[key.trimmingCharacters(in: .whitespaces)
                .lowercased()] =
                value.trimmingCharacters(in: .whitespaces)
        }
        guard !section.isEmpty else { return nil }

        if let enabledRaw = section["enabled"], !enabledRaw.isEmpty {
            guard let enabled = parseBool(enabledRaw) else {
                throw MTProtoError.invalidConfig(
                    "enabled=\(enabledRaw) 不是布尔值")
            }
            // 显式禁用时不再校验其余参数：允许先关掉一份
            // 暂时写坏的配置，而不是报错刷屏。
            if !enabled { return nil }
        }

        var warnings: [String] = []
        let knownKeys: Set<String> = [
            "interface", "port", "secret", "ipv6",
            "dc-config-url", "enabled",
        ]
        for key in section.keys.sorted() where !knownKeys.contains(key) {
            warnings.append("未知参数 \(key) 已忽略")
        }

        guard let portRaw = section["port"], !portRaw.isEmpty else {
            throw MTProtoError.invalidConfig(
                "缺少 port（Telegram 客户端要连的本地端口）")
        }
        guard let port = Int(portRaw), (1...65535).contains(port)
        else {
            throw MTProtoError.invalidConfig(
                "port=\(portRaw) 无效（应为 1-65535）")
        }

        guard let secretRaw = section["secret"], !secretRaw.isEmpty
        else {
            throw MTProtoError.invalidConfig(
                "缺少 secret（32 位 hex 或 dd 前缀）")
        }
        let secret = try MTProtoSecret.parse(secretRaw)

        var ipv6Enabled = false
        if let ipv6Raw = section["ipv6"], !ipv6Raw.isEmpty {
            guard let parsed = parseBool(ipv6Raw) else {
                throw MTProtoError.invalidConfig(
                    "ipv6=\(ipv6Raw) 不是布尔值")
            }
            ipv6Enabled = parsed
        }

        var dcConfigURL: URL? = Self.defaultDCConfigURL
        if let urlRaw = section["dc-config-url"], !urlRaw.isEmpty {
            if ["off", "none"].contains(urlRaw.lowercased()) {
                dcConfigURL = nil
            } else {
                guard let url = URL(string: urlRaw),
                      let scheme = url.scheme?.lowercased(),
                      scheme == "http" || scheme == "https",
                      url.host != nil else {
                    throw MTProtoError.invalidConfig(
                        "dc-config-url 不是有效的 http(s) URL")
                }
                dcConfigURL = url
            }
        }

        let interface = section["interface"]
            .flatMap { $0.isEmpty ? nil : $0 }
        let bindHost: String
        let wasWildcard: Bool
        switch interface?.lowercased() {
        case nil, "", "0.0.0.0", "::", "*", "[::]":
            bindHost = "127.0.0.1"
            wasWildcard = true
            if interface == nil {
                warnings.append(
                    "未写 interface（手册必填），按 127.0.0.1 监听")
            }
            if let interface {
                warnings.append(
                    "interface=\(interface) 在 iOS 上改绑 "
                    + "127.0.0.1（扩展不监听局域网，"
                    + "本机 Telegram 客户端连 127.0.0.1:\(port)）")
            }
        case "localhost":
            bindHost = "127.0.0.1"
            wasWildcard = false
        case .some(let value):
            var host = value
            if host.hasPrefix("["), host.hasSuffix("]") {
                host = String(host.dropFirst().dropLast())
            }
            guard isIPLiteral(host) else {
                throw MTProtoError.invalidConfig(
                    "interface=\(value) 不是 IP 地址"
                    + "（应为 0.0.0.0、127.0.0.1 或具体 IP）")
            }
            bindHost = host
            wasWildcard = false
            if !isLoopback(host) {
                warnings.append(
                    "interface=\(host) 为非回环地址，iOS 扩展"
                    + "监听可能受本地网络权限限制，失败见日志")
            }
        }

        return MTProtoServerConfig(
            interface: interface,
            bindHost: bindHost,
            interfaceWasWildcard: wasWildcard,
            port: port,
            secret: secret,
            ipv6Enabled: ipv6Enabled,
            dcConfigURL: dcConfigURL,
            warnings: warnings)
    }

    /// 手册默认 DC 配置源。
    public static let defaultDCConfigURL = URL(string:
        "https://raw.githubusercontent.com/surge-networks/"
        + "MTProtoDCConfigGenerator/refs/heads/main/"
        + "mtproto-dc-config.json")

    static func parseBool(_ raw: String) -> Bool? {
        switch raw.trimmingCharacters(in: .whitespaces).lowercased() {
        case "true", "1", "yes", "on": return true
        case "false", "0", "no", "off": return false
        default: return nil
        }
    }

    static func isIPLiteral(_ text: String) -> Bool {
        var v4 = in_addr()
        if inet_pton(AF_INET, text, &v4) == 1 { return true }
        var v6 = in6_addr()
        return inet_pton(AF_INET6, text, &v6) == 1
    }

    static func isLoopback(_ host: String) -> Bool {
        host == "::1" || host.hasPrefix("127.")
    }
}

// MARK: - Transport tag

/// init 解密后 [56..<60] 的 transport tag。已知值只有三个；
/// 其余一律视为 secret 错误/探测，直接断开。
enum MTProtoTransport: String, Equatable, Sendable {
    case abridged
    case intermediate
    case paddedIntermediate

    /// init 内的 4 字节 tag（abridged 的 0xef 按规范重复填满）。
    var tagBytes: Data {
        switch self {
        case .abridged: return Data([0xEF, 0xEF, 0xEF, 0xEF])
        case .intermediate: return Data([0xEE, 0xEE, 0xEE, 0xEE])
        case .paddedIntermediate: return Data([0xDD, 0xDD, 0xDD, 0xDD])
        }
    }

    /// 直连 DC 时须先发的 transport 标识：init 里的 tag 不随
    /// 后续流发送，DC 靠这组字节识别 framing——abridged 为
    /// 单字节 0xef，intermediate / padded intermediate 为
    /// 4 字节 tag。不发或发错，DC 会把首帧长度当 framing 解析。
    var upstreamPrefix: Data {
        switch self {
        case .abridged: return Data([0xEF])
        case .intermediate, .paddedIntermediate: return tagBytes
        }
    }

    static func fromTagBytes(_ bytes: Data) -> MTProtoTransport? {
        switch [UInt8](bytes) {
        case [0xEF, 0xEF, 0xEF, 0xEF]: return .abridged
        case [0xEE, 0xEE, 0xEE, 0xEE]: return .intermediate
        case [0xDD, 0xDD, 0xDD, 0xDD]: return .paddedIntermediate
        default: return nil
        }
    }
}

// MARK: - Obfuscated2 握手

/// 服务端接受 init 后的会话状态：transport、目标 DC 与双向
/// AES-256-CTR。decryptor 已处理完 64 字节 init，后续直接
/// 解密客户端流；encryptor 从计数器 0 加密服务端->客户端流。
struct MTProtoHandshake {
    let transport: MTProtoTransport
    /// init 内的原始 signed DC ID（负数 = media）。
    let rawDCID: Int
    /// DC 编号（rawDCID 的绝对值）。
    var dcID: Int { abs(rawDCID) }
    var isMedia: Bool { rawDCID < 0 }

    private let decryptor: ShadowsocksLegacy.Cipher
    private let encryptor: ShadowsocksLegacy.Cipher

    init(transport: MTProtoTransport, rawDCID: Int,
         decryptor: ShadowsocksLegacy.Cipher,
         encryptor: ShadowsocksLegacy.Cipher) {
        self.transport = transport
        self.rawDCID = rawDCID
        self.decryptor = decryptor
        self.encryptor = encryptor
    }

    /// 解密客户端->上游的一块数据（流式，顺序调用）。
    func decryptFromClient(_ data: Data) -> Data {
        decryptor.process(data, encrypting: false)
    }

    /// 加密上游->客户端的一块数据（流式，顺序调用）。
    func encryptToClient(_ data: Data) -> Data {
        encryptor.process(data, encrypting: true)
    }
}

/// 客户端侧 init 构造结果（单测往返与自检用；生产路径是服务端）。
struct MTProtoClientInit {
    /// 要发给服务端的 64 字节 init。
    let wire: Data
    private let encryptor: ShadowsocksLegacy.Cipher
    private let decryptor: ShadowsocksLegacy.Cipher

    init(wire: Data, encryptor: ShadowsocksLegacy.Cipher,
         decryptor: ShadowsocksLegacy.Cipher) {
        self.wire = wire
        self.encryptor = encryptor
        self.decryptor = decryptor
    }

    func encryptToServer(_ data: Data) -> Data {
        encryptor.process(data, encrypting: true)
    }

    func decryptFromServer(_ data: Data) -> Data {
        decryptor.process(data, encrypting: false)
    }
}

enum MTProtoObfuscated2 {
    static let initLength = 64

    /// 校验 DC ID：0 无效；|dc| >= 10000 为 test DC 明确拒绝
    /// （不把 test 流量送生产 DC，也不冒充已支持）。
    static func validateDCID(_ rawDCID: Int) throws {
        if rawDCID == 0 {
            throw MTProtoError.invalidDC(rawDCID)
        }
        if abs(rawDCID) >= 10000 {
            throw MTProtoError.testDCUnsupported(rawDCID)
        }
    }

    /// 由 seed/IV + secret 派生 AES-256-CTR：
    /// key = SHA256(seed + secret)，IV 原样作计数器初值。
    private static func deriveCipher(seed: Data, iv: Data,
                                     secret: MTProtoSecret)
        -> ShadowsocksLegacy.Cipher {
        // spec 为静态已知值，spec() 必非 nil。
        let spec = ShadowsocksLegacy.spec("aes-256-ctr")!
        let key = Data(SHA256.hash(data: seed + secret.bytes))
        return ShadowsocksLegacy.Cipher(spec: spec, key: key, iv: iv)
    }

    /// init 前缀约束（客户端生成时必须避开，服务端据此拒绝
    /// 明文 transport / HTTP / TLS 探测）：首字节不得为 0xef；
    /// 前 4 字节不得为 HEAD/POST/GET /OPTI/eeeeeeee/dddddddd/
    /// TLS ClientHello 头（16 03 01 02）；[4..<8] 不得全零。
    static func hasValidInitPrefix(_ initData: Data) -> Bool {
        let bytes = [UInt8](initData)
        guard bytes.count >= 8 else { return false }
        if bytes[0] == 0xEF { return false }
        let forbidden: [[UInt8]] = [
            [0x48, 0x45, 0x41, 0x44], // HEAD
            [0x50, 0x4F, 0x53, 0x54], // POST
            [0x47, 0x45, 0x54, 0x20], // GET␣
            [0x4F, 0x50, 0x54, 0x49], // OPTI
            [0xEE, 0xEE, 0xEE, 0xEE],
            [0xDD, 0xDD, 0xDD, 0xDD],
            [0x16, 0x03, 0x01, 0x02], // TLS ClientHello
        ]
        if forbidden.contains(Array(bytes[0..<4])) { return false }
        if bytes[4..<8].allSatisfy({ $0 == 0 }) { return false }
        return true
    }

    /// 服务端接受 64 字节 init：派生双向 cipher、解密校验
    /// tag 与 DC ID。任一失败抛错，调用方直接断开不回显。
    /// [62..<64] 为随机填充，忽略。
    static func accept(initData: Data, secret: MTProtoSecret)
        throws -> MTProtoHandshake {
        guard initData.count == initLength else {
            throw MTProtoError.invalidHandshake(
                "init 应为 64 字节，实际 \(initData.count)")
        }
        guard hasValidInitPrefix(initData) else {
            throw MTProtoError.invalidHandshake(
                "init 前缀不合 Obfuscated2 规范")
        }
        let wire = Data(initData)
        let decryptor = deriveCipher(
            seed: Data(wire[8..<40]), iv: Data(wire[40..<56]),
            secret: secret)
        // 整段解密：既读尾部 tag/DC，也把 keystream 推进到
        // offset 64，后续客户端流从此处续解密。
        let plain = decryptor.process(wire, encrypting: false)
        guard let transport = MTProtoTransport.fromTagBytes(
            Data(plain[56..<60])) else {
            throw MTProtoError.unknownTransportTag
        }
        let rawDCID = Int(Int16(bitPattern:
            UInt16(plain[60]) | UInt16(plain[61]) << 8))
        try validateDCID(rawDCID)
        // 反向：init 整体反转后取 seed/IV 派生服务端->客户端
        // cipher，计数器从 0 开始。
        let reversed = Data(wire.reversed())
        let encryptor = deriveCipher(
            seed: Data(reversed[8..<40]),
            iv: Data(reversed[40..<56]),
            secret: secret)
        return MTProtoHandshake(
            transport: transport, rawDCID: rawDCID,
            decryptor: decryptor, encryptor: encryptor)
    }

    /// 构造客户端 init（单测往返用）。random 为 64 字节随机
    /// 材料（注入以便确定性测试）；nil 时用系统 CSPRNG 并
    /// 重掷到前缀合规。wire 前 56 字节为明文随机材料，
    /// 尾 8 字节（tag + DC ID + 填充）为 AES-CTR 密文，
    /// 客户端 encryptor 状态停在 offset 64 续加密载荷。
    static func makeClientInit(secret: MTProtoSecret,
                               transport: MTProtoTransport,
                               rawDCID: Int,
                               random: Data? = nil)
        throws -> MTProtoClientInit {
        try validateDCID(rawDCID)
        var material: Data
        if let random {
            guard random.count == initLength else {
                throw MTProtoError.invalidHandshake(
                    "random 应为 64 字节，实际 \(random.count)")
            }
            guard hasValidInitPrefix(random) else {
                throw MTProtoError.invalidHandshake(
                    "random 前缀不合 Obfuscated2 规范")
            }
            material = Data(random)
        } else {
            repeat {
                material = ProxyRandom.bytes(initLength)
            } while !hasValidInitPrefix(material)
        }
        material.replaceSubrange(56..<60, with: transport.tagBytes)
        let dcBits = UInt16(bitPattern: Int16(rawDCID))
        material[60] = UInt8(dcBits & 0xFF)
        material[61] = UInt8(dcBits >> 8)
        let encryptor = deriveCipher(
            seed: Data(material[8..<40]),
            iv: Data(material[40..<56]),
            secret: secret)
        let encrypted = encryptor.process(material, encrypting: true)
        let wire = Data(material[0..<56]) + Data(encrypted[56..<64])
        let reversed = Data(wire.reversed())
        let decryptor = deriveCipher(
            seed: Data(reversed[8..<40]),
            iv: Data(reversed[40..<56]),
            secret: secret)
        return MTProtoClientInit(wire: wire, encryptor: encryptor,
                                 decryptor: decryptor)
    }
}

// MARK: - FakeTLS（ee secret）
//
// 协议要点（Telegram FakeTLS / MTProxy 公开规范，mtg、
// tdlib TlsInit 同口径；只参考协议事实自研实现）：
// - 客户端发 TLS 1.3 形态 ClientHello（可分片在多个
//   handshake 记录里），SNI = ee secret 里的伪装域名；
//   ClientRandom 字段 = HMAC-SHA256(secret, 整条重构记录
//   且 random 置零)，末 4 字节再 XOR 小端 Unix 时间戳。
//   服务端重算 HMAC、XOR 回 random：前 28 字节须为零、
//   末 4 字节解出时间戳须在容忍窗内（抗重放的一环；
//   另一环是服务端对 session ID 的重放缓存，见 Tunnel）。
// - 服务端回 ServerHello（random 置零、回显 session ID 与
//   客户端首个非 GREASE cipher suite、supported_versions
//   =TLS1.3、x25519 key_share 随机 32 字节）+ CCS 记录 +
//   一条随机噪声 appdata 记录（模拟加密的证书 flight，
//   必须恰好一条）；整段 flight 的 ServerHello random =
//   HMAC-SHA256(secret, clientRandom || flight(random 置零))，
//   客户端据此确认服务端持有 secret。
// - 之后 Obfuscated2 流（首 64 字节 init 在内）封在
//   appdata 记录（17 03 03）里；客户端首发 appdata 前
//   先发一条 CCS 记录，解码端须跳过 CCS。
// - 本地回环场景无主动探测回落：校验失败直接断开、不回
//   任何字节（与 plain/dd 握手失败同口径），不把探测流量
//   转发到真实伪装域名——回落需要对外监听与域名转发配置，
//   超出 [MTProto] 本机服务端定位，明确不做。

enum MTProtoFakeTLS {
    /// ClientRandom 在重构记录中的偏移：
    /// 记录头 5 + handshake 头 4 + client_version 2。
    static let randomOffset = 11
    static let randomLength = 32
    /// ClientHello handshake 载荷上限（真实客户端约
    /// 0.5-2KB；封顶防内存堆积，守隧道内存预算）。
    static let maxClientHelloLength = 16 * 1024
    /// appdata 记录载荷上限（客户端分片通常 <=16KB，
    /// 放宽到 64KB-5 兼容大记录实现；单连接缓冲有界）。
    static let maxRecordPayload = 64 * 1024 - 5
    /// 时间戳容忍窗（秒）。mtg 默认 3 秒、teleproxy
    /// 120 秒；本机客户端与隧道同时钟，取 120 秒兼容
    /// 客户端时钟微偏，重放另有 session ID 缓存兜底。
    static let timestampTolerance: TimeInterval = 120

    struct ClientHelloInfo: Equatable {
        let random: Data
        let sessionID: Data
        let cipherSuite: UInt16
        let serverNames: [String]
    }

    /// 校验一条 ClientHello 的 handshake 载荷（已把分片
    /// 记录拼回：01 + uint24 长度 + body）。依次查结构、
    /// SNI 与伪装域名相等、HMAC、时间戳；任一失败抛
    /// invalidHandshake（消息不含 secret/random 内容）。
    static func validateClientHello(handshake: Data,
                                    secret: MTProtoSecret,
                                    now: Date = Date())
        throws -> ClientHelloInfo {
        guard secret.mode == .fakeTLS,
              let domain = secret.fakeTLSDomain else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS 校验需要 ee secret")
        }
        let bytes = [UInt8](handshake)
        guard bytes.count >= 4, bytes[0] == 0x01 else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS 首记录不是 ClientHello")
        }
        let bodyLength = Int(bytes[1]) << 16
            | Int(bytes[2]) << 8 | Int(bytes[3])
        guard bodyLength == bytes.count - 4,
              bodyLength <= maxClientHelloLength else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS ClientHello 长度不符")
        }
        var cursor = 4
        func take(_ count: Int) throws -> [UInt8] {
            guard count >= 0, cursor + count <= bytes.count
            else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS ClientHello 截断")
            }
            defer { cursor += count }
            return Array(bytes[cursor..<(cursor + count)])
        }
        func takeU8() throws -> Int { Int(try take(1)[0]) }
        func takeU16() throws -> Int {
            let pair = try take(2)
            return Int(pair[0]) << 8 | Int(pair[1])
        }
        let version = try take(2)
        guard version[0] == 0x03 else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS ClientHello 版本不符")
        }
        let random = Data(try take(randomLength))
        let sessionID = Data(try take(try takeU8()))
        guard sessionID.count <= 32 else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS session ID 过长")
        }
        let cipherLength = try takeU16()
        guard cipherLength >= 2, cipherLength % 2 == 0 else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS cipher suites 不符")
        }
        let ciphers = try take(cipherLength)
        var cipherSuite: UInt16?
        for index in stride(from: 0, to: ciphers.count, by: 2) {
            let suite = UInt16(ciphers[index]) << 8
                | UInt16(ciphers[index + 1])
            // 跳过 GREASE（0x?a?a），真实服务端不会选它。
            if suite & 0x0F0F != 0x0A0A {
                cipherSuite = suite
                break
            }
        }
        guard let cipherSuite else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS 无可用 cipher suite")
        }
        _ = try take(try takeU8())  // compression methods
        var serverNames: [String] = []
        if cursor < bytes.count {
            let extensionsLength = try takeU16()
            guard cursor + extensionsLength == bytes.count
            else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS extensions 长度不符")
            }
            while cursor < bytes.count {
                let extType = try takeU16()
                let extLength = try takeU16()
                let extData = try take(extLength)
                if extType == 0 {
                    serverNames = try parseServerNames(extData)
                }
            }
        }
        let expected = domain.lowercased()
        guard serverNames.contains(where: {
            $0.lowercased().trimmingCharacters(
                in: CharacterSet(charactersIn: ".")) == expected
        }) else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS SNI 与伪装域名不符")
        }
        // HMAC over 重构单记录（random 置零）：分片与否
        // 口径一致，与客户端计算方式相同。
        var record = Data([0x16, 0x03, 0x01])
        let recordLength = handshake.count
        record.append(UInt8(recordLength >> 8))
        record.append(UInt8(recordLength & 0xFF))
        record += handshake
        record.replaceSubrange(
            randomOffset..<(randomOffset + randomLength),
            with: Data(count: randomLength))
        let mac = hmacSHA256(key: secret.bytes, data: record)
        var diff = [UInt8](repeating: 0, count: randomLength)
        for index in 0..<randomLength {
            diff[index] = mac[index] ^ random[index]
        }
        guard diff[..<(randomLength - 4)]
            .allSatisfy({ $0 == 0 }) else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS HMAC 校验失败（secret 可能错误）")
        }
        let timestamp = UInt32(diff[28])
            | UInt32(diff[29]) << 8
            | UInt32(diff[30]) << 16
            | UInt32(diff[31]) << 24
        let skew = abs(now.timeIntervalSince1970
                       - TimeInterval(timestamp))
        guard skew <= timestampTolerance else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS 时间戳超出容忍窗（客户端时钟偏差过大）")
        }
        return ClientHelloInfo(random: random,
                               sessionID: sessionID,
                               cipherSuite: cipherSuite,
                               serverNames: serverNames)
    }

    /// 解析 SNI extension：list 长度 + 条目（类型 0 +
    /// 长度 + 主机名）。结构不符抛错，不猜测修复。
    private static func parseServerNames(_ data: [UInt8])
        throws -> [String] {
        var cursor = 0
        func take(_ count: Int) throws -> [UInt8] {
            guard count >= 0, cursor + count <= data.count
            else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS SNI 截断")
            }
            defer { cursor += count }
            return Array(data[cursor..<(cursor + count)])
        }
        func takeU16() throws -> Int {
            let pair = try take(2)
            return Int(pair[0]) << 8 | Int(pair[1])
        }
        let listLength = try takeU16()
        guard cursor + listLength == data.count else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS SNI 长度不符")
        }
        var names: [String] = []
        while cursor < data.count {
            let nameType = try take(1)[0]
            let nameLength = try takeU16()
            let nameBytes = try take(nameLength)
            if nameType == 0 {
                guard let name = String(bytes: nameBytes,
                                        encoding: .utf8),
                      !name.isEmpty else {
                    throw MTProtoError.invalidHandshake(
                        "FakeTLS SNI 主机名无效")
                }
                names.append(name)
            }
        }
        return names
    }

    /// 构造服务端 flight：ServerHello + CCS + 一条噪声
    /// appdata 记录，ServerHello random 填 HMAC。
    /// keyShare/noise 由调用方注入随机材料（便于单测
    /// 确定性）；noise 长度建议 2500-4700 模拟证书
    /// flight 大小。sessionID 过长时截到 32（客户端
    /// 校验已保证 <=32，此处防御）。
    static func makeServerFlight(secret: MTProtoSecret,
                                 hello: ClientHelloInfo,
                                 keyShare: Data,
                                 noise: Data) -> Data {
        let sessionID = Data(hello.sessionID.prefix(32))
        var body = Data([0x03, 0x03])
        body += Data(count: randomLength)
        body.append(UInt8(sessionID.count))
        body += sessionID
        body.append(UInt8(hello.cipherSuite >> 8))
        body.append(UInt8(hello.cipherSuite & 0xFF))
        // compression=0；extensions：supported_versions
        // (TLS1.3) + key_share(x25519, 32 字节)。
        body += Data([
            0x00,
            0x00, 0x2E,
            0x00, 0x2B, 0x00, 0x02, 0x03, 0x04,
            0x00, 0x33, 0x00, 0x24, 0x00, 0x1D, 0x00, 0x20,
        ])
        var share = Data(keyShare.prefix(32))
        if share.count < 32 {
            share += Data(count: 32 - share.count)
        }
        body += share
        var flight = Data([0x16, 0x03, 0x03])
        let handshakeLength = body.count + 4
        flight.append(UInt8(handshakeLength >> 8))
        flight.append(UInt8(handshakeLength & 0xFF))
        flight.append(0x02)
        flight.append(UInt8(body.count >> 16))
        flight.append(UInt8(body.count >> 8))
        flight.append(UInt8(body.count & 0xFF))
        flight += body
        flight += Data([0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
        flight += appDataRecord(noise)
        let mac = hmacSHA256(key: secret.bytes,
                             data: hello.random + flight)
        flight.replaceSubrange(
            randomOffset..<(randomOffset + randomLength),
            with: mac)
        return flight
    }

    /// 一条 appdata 记录（调用方保证 payload 不超上限；
    /// 超限时截断防御，正常路径由分片保证不触发）。
    static func appDataRecord(_ payload: Data) -> Data {
        let body = Data(payload.prefix(maxRecordPayload))
        var record = Data([0x17, 0x03, 0x03,
                           UInt8(body.count >> 8),
                           UInt8(body.count & 0xFF)])
        record += body
        return record
    }

    /// 把载荷按记录上限分片成 appdata 记录串。
    static func appDataRecords(_ payload: Data) -> Data {
        var out = Data()
        var offset = 0
        let chunkSize = 16 * 1024 - 5
        while offset < payload.count {
            let end = min(offset + chunkSize, payload.count)
            out += appDataRecord(Data(payload[offset..<end]))
            offset = end
        }
        return out
    }

    static func hmacSHA256(key: Data, data: Data) -> Data {
        let mac = HMAC<SHA256>.authenticationCode(
            for: data, using: SymmetricKey(data: key))
        return Data(mac)
    }

    /// 构造客户端 ClientHello（单测/自检用，形态与
    /// Telegram 客户端同口径：SNI + supported_versions
    /// + key_share，random 填 HMAC^时间戳）。返回整条
    /// 记录字节。
    static func makeClientHello(secret: MTProtoSecret,
                                sessionID: Data,
                                keyShare: Data,
                                timestamp: UInt32) -> Data {
        let domain = secret.fakeTLSDomain ?? ""
        var body = Data([0x03, 0x03])
        body += Data(count: randomLength)
        let sid = Data(sessionID.prefix(32))
        body.append(UInt8(sid.count))
        body += sid
        // cipher suites: TLS_AES_128_GCM_SHA256 + ECDHE
        body += Data([0x00, 0x04, 0x13, 0x01, 0xC0, 0x2F])
        body += Data([0x01, 0x00])  // compression: null
        var extensions = Data()
        let name = [UInt8](domain.utf8)
        var sni = Data([0x00])
        sni.append(UInt8(name.count >> 8))
        sni.append(UInt8(name.count & 0xFF))
        sni += Data(name)
        extensions += Data([0x00, 0x00])
        let sniExtLength = sni.count + 2
        extensions.append(UInt8(sniExtLength >> 8))
        extensions.append(UInt8(sniExtLength & 0xFF))
        extensions.append(UInt8(sni.count >> 8))
        extensions.append(UInt8(sni.count & 0xFF))
        extensions += sni
        // supported_versions: TLS1.3
        extensions += Data([0x00, 0x2B, 0x00, 0x03,
                            0x02, 0x03, 0x04])
        // key_share: x25519
        var share = Data(keyShare.prefix(32))
        if share.count < 32 {
            share += Data(count: 32 - share.count)
        }
        extensions += Data([0x00, 0x33, 0x00, 0x26,
                            0x00, 0x24, 0x00, 0x1D, 0x00, 0x20])
        extensions += share
        body.append(UInt8(extensions.count >> 8))
        body.append(UInt8(extensions.count & 0xFF))
        body += extensions
        var record = Data([0x16, 0x03, 0x01])
        let handshakeLength = body.count + 4
        record.append(UInt8(handshakeLength >> 8))
        record.append(UInt8(handshakeLength & 0xFF))
        record.append(0x01)
        record.append(UInt8(body.count >> 16))
        record.append(UInt8(body.count >> 8))
        record.append(UInt8(body.count & 0xFF))
        record += body
        var mac = [UInt8](hmacSHA256(key: secret.bytes,
                                     data: record))
        for index in 0..<4 {
            mac[randomLength - 4 + index] ^=
                UInt8(timestamp >> (8 * index) & 0xFF)
        }
        record.replaceSubrange(
            randomOffset..<(randomOffset + randomLength),
            with: Data(mac))
        return record
    }
}

/// FakeTLS appdata 记录解码器（纯状态机）：喂入原始字节，
/// 吐出完整 appdata 载荷；跳过 CCS 记录；其余记录类型/
/// 版本/超长一律抛错。缓冲有界（一条最大记录 + 头）。
struct MTProtoFakeTLSRecordDecoder {
    private var buffer = Data()
    /// 已缓冲未消费字节数（EOF 时非零表示记录截断）。
    var bufferedCount: Int { buffer.count }

    mutating func append(_ chunk: Data) throws -> [Data] {
        buffer += chunk
        var payloads: [Data] = []
        while buffer.count >= 5 {
            let header = [UInt8](buffer.prefix(5))
            let length = Int(header[3]) << 8 | Int(header[4])
            guard length <= MTProtoFakeTLS.maxRecordPayload
            else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS appdata 记录过长")
            }
            guard buffer.count >= 5 + length else { break }
            let payload = Data(buffer[5..<(5 + length)])
            buffer = Data(buffer.dropFirst(5 + length))
            switch header[0] {
            case 0x17:  // application_data
                guard header[1] == 0x03, header[2] == 0x03
                else {
                    throw MTProtoError.invalidHandshake(
                        "FakeTLS appdata 版本不符")
                }
                if !payload.isEmpty { payloads.append(payload) }
            case 0x14:  // change_cipher_spec（客户端首发）
                guard payload == Data([0x01]) else {
                    throw MTProtoError.invalidHandshake(
                        "FakeTLS CCS 记录不符")
                }
            default:
                throw MTProtoError.invalidHandshake(
                    "FakeTLS 记录类型不符")
            }
        }
        if buffer.count > MTProtoFakeTLS.maxRecordPayload + 5 {
            throw MTProtoError.invalidHandshake(
                "FakeTLS 记录缓冲超限")
        }
        return payloads
    }
}

// MARK: - DC endpoint 配置

/// 一个 Telegram DC endpoint。flags 为 dcOption 标志位：
/// ipv6=1、media_only=2、tcpo_only=4、cdn=8、static=16、
/// this_port_only=32。hasSecret 表示配置里带了 secret
/// （tcpo 专用 endpoint），本实现一律排除这类 endpoint。
public struct MTProtoDCEndpoint: Equatable, Hashable, Sendable {
    public let dcID: Int
    public let ip: String
    public let port: Int
    public let flags: Int
    public let hasSecret: Bool

    public init(dcID: Int, ip: String, port: Int,
                flags: Int = 0, hasSecret: Bool = false) {
        self.dcID = dcID
        self.ip = ip
        self.port = port
        self.flags = flags
        self.hasSecret = hasSecret
    }

    /// 以 IP 字面量本身判定（不信 flags 的 ipv6 位）。
    public var isIPv6: Bool { ip.contains(":") }
    public var isMediaOnly: Bool { flags & 2 != 0 }
    public var isTCPObfuscatedOnly: Bool { flags & 4 != 0 }
    public var isCDN: Bool { flags & 8 != 0 }
    public var isStatic: Bool { flags & 16 != 0 }

    /// 失败轮换状态的键。
    var rotationKey: String { "\(dcID)|\(ip)|\(port)" }
}

/// 一份 DC 配置：内置快照，或 dc-config-url 拉取的
/// version=1 JSON（options 数组，元素含 id/ip/port/flags/
/// secret）。解析时跳过无效条目并计数，整份无可用条目或
/// version 不是 1 时抛错，调用方保留旧配置/内置快照。
public struct MTProtoDCConfig: Equatable, Sendable {
    public let version: Int
    public let endpoints: [MTProtoDCEndpoint]
    /// 解析时跳过的无效条目数（内置快照为 0）。
    public let skippedCount: Int

    public init(version: Int, endpoints: [MTProtoDCEndpoint],
                skippedCount: Int = 0) {
        self.version = version
        self.endpoints = endpoints
        self.skippedCount = skippedCount
    }

    /// 内置生产 DC 快照（DC1-5 常用 IPv4/IPv6，static 标志，
    /// 端口 443）。地址可能随 Telegram 调度变化，配置
    /// dc-config-url 后以拉取的配置为准并定期更新；
    /// media 请求无 media-only 条目时回退到同 DC 普通条目。
    public static let builtin = MTProtoDCConfig(
        version: 1,
        endpoints: [
            .init(dcID: 1, ip: "149.154.175.50", port: 443,
                  flags: 16),
            .init(dcID: 1, ip: "2001:b28:f23d:f001::a", port: 443,
                  flags: 17),
            .init(dcID: 2, ip: "149.154.167.51", port: 443,
                  flags: 16),
            .init(dcID: 2, ip: "2001:67c:4e8:f002::a", port: 443,
                  flags: 17),
            .init(dcID: 3, ip: "149.154.175.100", port: 443,
                  flags: 16),
            .init(dcID: 3, ip: "2001:b28:f23d:f003::a", port: 443,
                  flags: 17),
            .init(dcID: 4, ip: "149.154.167.91", port: 443,
                  flags: 16),
            .init(dcID: 4, ip: "2001:67c:4e8:f004::a", port: 443,
                  flags: 17),
            .init(dcID: 5, ip: "149.154.171.5", port: 443,
                  flags: 16),
            .init(dcID: 5, ip: "2001:b28:f23f:f005::a", port: 443,
                  flags: 17),
        ])

    /// 解析 dc-config-url 的 JSON。容忍字段缺省（flags 缺省 0、
    /// secret 缺省无），但 version 必须为 1、options 必须为
    /// 数组；条目 id/ip/port 无效则跳过计数。secret 只要存在
    /// 且非空即标记 hasSecret（不解析其内容，后续排除）。
    public static func parse(jsonData: Data) throws -> MTProtoDCConfig {
        guard jsonData.count <= 256 * 1024 else {
            throw MTProtoError.invalidDCConfig(
                "JSON 超过 256KiB 上限（\(jsonData.count) 字节）")
        }
        let object: Any
        do {
            object = try JSONSerialization.jsonObject(with: jsonData)
        } catch {
            throw MTProtoError.invalidDCConfig("JSON 解析失败")
        }
        guard let root = object as? [String: Any] else {
            throw MTProtoError.invalidDCConfig("根节点不是对象")
        }
        guard let version = intValue(root["version"]) else {
            throw MTProtoError.invalidDCConfig("缺少 version")
        }
        guard version == 1 else {
            throw MTProtoError.invalidDCConfig(
                "version=\(version) 不支持（仅支持 1）")
        }
        guard let options = root["options"] as? [Any] else {
            throw MTProtoError.invalidDCConfig("缺少 options 数组")
        }
        guard options.count <= 1024 else {
            throw MTProtoError.invalidDCConfig(
                "options 条目过多（\(options.count) > 1024）")
        }
        var endpoints: [MTProtoDCEndpoint] = []
        var seen = Set<MTProtoDCEndpoint>()
        var skipped = 0
        for entry in options {
            guard let dict = entry as? [String: Any],
                  let dcID = intValue(dict["id"]),
                  dcID != 0, abs(dcID) < 10000,
                  let ip = (dict["ip"] as? String)
                      ?? (dict["ip_address"] as? String),
                  MTProtoServerConfig.isIPLiteral(
                      ip.trimmingCharacters(in: .whitespaces)),
                  let port = intValue(dict["port"]),
                  (1...65535).contains(port) else {
                skipped += 1
                continue
            }
            let flags = intValue(dict["flags"]) ?? 0
            let hasSecret: Bool
            switch dict["secret"] {
            case nil, is NSNull:
                hasSecret = false
            case let text as String:
                hasSecret = !text.trimmingCharacters(
                    in: .whitespaces).isEmpty
            default:
                hasSecret = true
            }
            let endpoint = MTProtoDCEndpoint(
                dcID: dcID,
                ip: ip.trimmingCharacters(in: .whitespaces),
                port: port, flags: flags, hasSecret: hasSecret)
            if seen.insert(endpoint).inserted {
                endpoints.append(endpoint)
            }
        }
        guard !endpoints.isEmpty else {
            throw MTProtoError.invalidDCConfig(
                "options 无有效条目（跳过 \(skipped) 条）")
        }
        return MTProtoDCConfig(version: version,
                               endpoints: endpoints,
                               skippedCount: skipped)
    }

    private static func intValue(_ value: Any?) -> Int? {
        switch value {
        case let number as NSNumber:
            // 拒绝 1.5 之类非整数，避免静默截断成错误 DC/端口。
            let double = number.doubleValue
            guard double == double.rounded(),
                  abs(double) < 1_000_000_000 else { return nil }
            return number.intValue
        case let text as String:
            return Int(text.trimmingCharacters(in: .whitespaces))
        default:
            return nil
        }
    }

    /// 某 DC 的候选 endpoint（已过滤、已排序）：
    /// - 排除 tcpo_only 与带 secret 的 endpoint（本实现直连
    ///   DC 用普通 transport，不做 tcpo 混淆连接）；
    /// - ipv6Enabled=false 只留 IPv4、true 只留 IPv6（手册）；
    /// - 非 media 请求排除 media_only；media 请求优先
    ///   media_only、无则回退普通条目；
    /// - 同层内 static 优先，其余保持配置原顺序。
    public func candidates(dcID: Int, isMedia: Bool,
                           ipv6Enabled: Bool)
        -> [MTProtoDCEndpoint] {
        let filtered = endpoints.enumerated().filter { _, endpoint in
            endpoint.dcID == dcID
                && !endpoint.isTCPObfuscatedOnly
                && !endpoint.hasSecret
                && endpoint.isIPv6 == ipv6Enabled
                && (isMedia || !endpoint.isMediaOnly)
        }
        return filtered.sorted { lhs, rhs in
            let lMedia = isMedia && lhs.element.isMediaOnly ? 0 : 1
            let rMedia = isMedia && rhs.element.isMediaOnly ? 0 : 1
            if lMedia != rMedia { return lMedia < rMedia }
            let lStatic = lhs.element.isStatic ? 0 : 1
            let rStatic = rhs.element.isStatic ? 0 : 1
            if lStatic != rStatic { return lStatic < rStatic }
            return lhs.offset < rhs.offset
        }.map { $0.element }
    }

    /// 是否至少有一个 DC 有可用候选（拉取校验用，防空配置
    /// 覆盖掉能用的旧配置）。
    func hasUsableCandidate(ipv6Enabled: Bool) -> Bool {
        endpoints.contains {
            !$0.isTCPObfuscatedOnly && !$0.hasSecret
                && $0.isIPv6 == ipv6Enabled
        }
    }
}

// MARK: - DC 选择与失败轮换

/// 在 MTProtoDCConfig.candidates 之上叠加失败轮换状态：
/// 连接失败的 endpoint 在冷却期内排到候选末尾（全部冷却时
/// 仍按原序尝试，不因状态把 DC 判死），成功即清除记录。
/// 线程安全；时钟可注入以便单测。
final class MTProtoDCSelector: @unchecked Sendable {
    private let lock = NSLock()
    private var config: MTProtoDCConfig
    private var failures: [String: (count: Int, lastFailure: Date)] =
        [:]
    private let failureCooldown: TimeInterval
    private let now: () -> Date

    init(config: MTProtoDCConfig = .builtin,
         failureCooldown: TimeInterval = 60,
         now: @escaping () -> Date = Date.init) {
        self.config = config
        self.failureCooldown = failureCooldown
        self.now = now
    }

    var currentConfig: MTProtoDCConfig {
        lock.lock(); defer { lock.unlock() }
        return config
    }

    /// 换入新配置（拉取/缓存加载后）；失败状态保留，
    /// 键含 ip:port，旧地址记录自然过期。
    func update(config: MTProtoDCConfig) {
        lock.lock()
        self.config = config
        lock.unlock()
    }

    func orderedCandidates(dcID: Int, isMedia: Bool,
                           ipv6Enabled: Bool)
        -> [MTProtoDCEndpoint] {
        lock.lock()
        let base = config.candidates(dcID: dcID, isMedia: isMedia,
                                     ipv6Enabled: ipv6Enabled)
        let current = now()
        // 顺手清理过期失败记录，状态表有界。
        failures = failures.filter {
            current.timeIntervalSince($0.value.lastFailure)
                < failureCooldown
        }
        let cooling = Set(failures.keys)
        lock.unlock()
        let ready = base.filter { !cooling.contains($0.rotationKey) }
        let cooled = base.filter { cooling.contains($0.rotationKey) }
        return ready + cooled
    }

    func recordFailure(_ endpoint: MTProtoDCEndpoint) {
        lock.lock()
        if failures.count > 256 { failures.removeAll() }
        let key = endpoint.rotationKey
        failures[key] = (count: (failures[key]?.count ?? 0) + 1,
                         lastFailure: now())
        lock.unlock()
    }

    func recordSuccess(_ endpoint: MTProtoDCEndpoint) {
        lock.lock()
        failures.removeValue(forKey: endpoint.rotationKey)
        lock.unlock()
    }

    func failureCount(_ endpoint: MTProtoDCEndpoint) -> Int {
        lock.lock(); defer { lock.unlock() }
        return failures[endpoint.rotationKey]?.count ?? 0
    }
}

// MARK: - DC 配置持久缓存（信封格式）

/// dc-config-url 拉取结果的持久缓存信封：来源 URL + 拉取
/// 时间 + 原始 JSON 文本。文件读写在服务端（App Group
/// 容器），此处只做编解码与过期判定（默认 30 天）。
struct MTProtoDCConfigCache: Codable, Equatable {
    let url: String
    let fetchedAt: Date
    let json: String

    static let maxAge: TimeInterval = 30 * 24 * 3600

    func isStale(now: Date = Date(),
                 maxAge: TimeInterval = MTProtoDCConfigCache.maxAge)
        -> Bool {
        now.timeIntervalSince(fetchedAt) >= maxAge
    }

    /// 缓存是否可用于该 URL 且未过期。
    func isUsable(for url: URL, now: Date = Date()) -> Bool {
        self.url == url.absoluteString && !isStale(now: now)
    }

    func decodedConfig() throws -> MTProtoDCConfig {
        try MTProtoDCConfig.parse(jsonData: Data(json.utf8))
    }

    func encoded() throws -> Data {
        try JSONEncoder().encode(self)
    }

    static func decode(_ data: Data) -> MTProtoDCConfigCache? {
        try? JSONDecoder().decode(MTProtoDCConfigCache.self,
                                  from: data)
    }
}
