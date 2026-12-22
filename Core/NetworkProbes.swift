import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// 主动网络探测：STUN NAT 探测 + DNS 泄漏探测。
///
/// 探测路径：两者都从 App 进程发出、走当前网络路径——
/// VPN 开启时经隧道按规则分流（STUN 服务器域名/IP 命中
/// DIRECT 规则时测到的是直连出口，命中代理规则时测到的
/// 是代理出口；DNS 触发查询经系统解析器进入隧道的 DNS
/// 处理或直达系统 DNS）。结果文案如实标注服务器与观测
/// 值，不把「未测/失败/服务器不支持」冒充结论。
///
/// 隐私：STUN 只向公共 STUN 服务器发 Binding 请求（对方
/// 能看到出口 IP，本就是 STUN 的用途）；DNS 泄漏探测会把
/// 随机唯一子域名交给泄漏测试服务（默认 bash.ws，其权威
/// 服务器记录来查询的解析器），因此只在用户点「一键
/// 诊断」时运行，绝不后台自动跑。日志里 IP 打码、探测
/// id 与自定义结果 URL 不落日志。
///
/// 资源上限：STUN 单 socket 顺序探测、响应包 ≤2KB、总
/// 时限封顶；DNS 触发并发 ≤5、结果响应 ≤64KB、解析器
/// 条目 ≤64。同类探测同时只跑一个（ProbeGate），支持
/// 取消（socket 等待分片检查取消标记）。

// MARK: - 并发闸门与日志脱敏

/// 同类探测互斥：已有探测在跑时新请求直接返回 busy，
/// 避免连点堆积 socket / 查询。
actor ProbeGate {
    static let shared = ProbeGate()
    private var running: Set<String> = []

    func tryAcquire(_ kind: String) -> Bool {
        guard !running.contains(kind) else { return false }
        running.insert(kind)
        return true
    }

    func release(_ kind: String) {
        running.remove(kind)
    }
}

enum ProbeLog {
    /// IP 打码：IPv4 保留前两段，IPv6 保留首组，
    /// 其余 •••。完整值只在界面上给用户本人看。
    static func maskedIP(_ ip: String) -> String {
        if ip.contains(":") {
            let head = ip.split(separator: ":").first
                .map(String.init) ?? ""
            return head + ":•••"
        }
        let parts = ip.split(separator: ".")
        guard parts.count == 4 else { return "•••" }
        return "\(parts[0]).\(parts[1]).•••.•••"
    }
}

/// 与超时竞速：getaddrinfo 等阻塞调用无超时参数，
/// 超时后不再等待（已发出的系统调用在后台自行结束，
/// 数量有界）。不用 TaskGroup——其作用域会等全部子
/// 任务，竞速无效。
enum ProbeRace {
    private final class Once<T>: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation:
            CheckedContinuation<T?, Never>?
        init(_ continuation: CheckedContinuation<T?, Never>) {
            self.continuation = continuation
        }
        func resume(_ value: T?) {
            lock.lock()
            let pending = continuation
            continuation = nil
            lock.unlock()
            pending?.resume(returning: value)
        }
    }

    static func withTimeout<T: Sendable>(
        seconds: TimeInterval,
        operation: @escaping @Sendable () async -> T)
        async -> T? {
        await withCheckedContinuation { continuation in
            let once = Once<T>(continuation)
            Task.detached(priority: .userInitiated) {
                once.resume(await operation())
            }
            Task.detached(priority: .userInitiated) {
                try? await Task.sleep(nanoseconds:
                    UInt64(seconds * 1_000_000_000))
                once.resume(nil)
            }
        }
    }
}

// MARK: - STUN 编解码（RFC 5389，纯逻辑可单测）

public struct STUNMappedAddress: Equatable, Sendable {
    public var ip: String
    public var port: Int
    public var isIPv6: Bool
    public init(ip: String, port: Int, isIPv6: Bool = false) {
        self.ip = ip
        self.port = port
        self.isIPv6 = isIPv6
    }
    public var display: String {
        isIPv6 ? "[\(ip)]:\(port)" : "\(ip):\(port)"
    }
}

public struct STUNBindingResponse: Equatable, Sendable {
    public var mapped: STUNMappedAddress?
    /// RFC 5780 OTHER-ADDRESS：服务器的另一 IP:端口，
    /// 存在即说明服务器支持行为发现（含 CHANGE-REQUEST）。
    public var otherAddress: STUNMappedAddress?
    /// RFC 3489 CHANGED-ADDRESS（旧服务器）。
    public var changedAddress: STUNMappedAddress?
    /// RFC 5780 RESPONSE-ORIGIN：响应实际发出地址。
    public var responseOrigin: STUNMappedAddress?
    /// 实际收到包的来源（recvfrom），过滤测试以此为准。
    public var sourceIP: String?
    public var sourcePort: Int?
    /// Binding Error Response 的错误码（成功响应为 nil）。
    public var errorCode: Int?
}

public enum STUNCodec {
    public static let magicCookie: UInt32 = 0x2112_A442
    static let bindingRequest: UInt16 = 0x0001
    static let bindingSuccess: UInt16 = 0x0101
    static let bindingError: UInt16 = 0x0111

    /// 12 字节随机事务 ID。
    public static func makeTransactionID() -> [UInt8] {
        var rng = SystemRandomNumberGenerator()
        return (0..<12).map { _ in
            UInt8.random(in: 0...255, using: &rng)
        }
    }

    /// Binding 请求；changeIP/changePort 置 CHANGE-REQUEST
    /// （RFC 3489/5780，属性 0x0003，标志位 0x04/0x02）。
    /// 末尾附 FINGERPRINT（RFC 5389 §15.5）。
    public static func makeBindingRequest(
        transactionID: [UInt8],
        changeIP: Bool = false,
        changePort: Bool = false) -> Data {
        precondition(transactionID.count == 12)
        var attrs: [UInt8] = []
        if changeIP || changePort {
            var flags: UInt32 = 0
            if changeIP { flags |= 0x04 }
            if changePort { flags |= 0x02 }
            attrs += u16(0x0003) + u16(4) + u32(flags)
        }
        var message = header(type: bindingRequest,
                             length: attrs.count + 8,
                             transactionID: transactionID)
        message += attrs
        let crc = crc32(message) ^ 0x5354_554e
        message += u16(0x8028) + u16(4) + u32(crc)
        return Data(message)
    }

    /// 解析 Binding 响应。事务 ID 不符、长度越界、
    /// FINGERPRINT 校验失败均返回 nil（视为无关包）。
    public static func parse(
        _ data: Data, expectedTransactionID: [UInt8],
        sourceIP: String? = nil, sourcePort: Int? = nil)
        -> STUNBindingResponse? {
        let bytes = [UInt8](data)
        guard bytes.count >= 20,
              bytes[0] & 0xC0 == 0,  // STUN 前两 bit 为 0
              readU32(bytes, 4) == magicCookie,
              Array(bytes[8..<20]) == expectedTransactionID
        else { return nil }
        let type = readU16(bytes, 0)
        guard type == bindingSuccess || type == bindingError
        else { return nil }
        let length = Int(readU16(bytes, 2))
        guard length % 4 == 0, 20 + length <= bytes.count
        else { return nil }
        var response = STUNBindingResponse(
            sourceIP: sourceIP, sourcePort: sourcePort)
        var offset = 20
        let end = 20 + length
        while offset + 4 <= end {
            let attrType = readU16(bytes, offset)
            let attrLength = Int(readU16(bytes, offset + 2))
            let valueStart = offset + 4
            guard valueStart + attrLength <= end else {
                return nil
            }
            let value = Array(
                bytes[valueStart..<(valueStart + attrLength)])
            switch attrType {
            case 0x0020:  // XOR-MAPPED-ADDRESS
                response.mapped = parseAddress(
                    value, xor: true,
                    transactionID: expectedTransactionID)
            case 0x0001:  // MAPPED-ADDRESS
                if response.mapped == nil {
                    response.mapped = parseAddress(
                        value, xor: false,
                        transactionID: expectedTransactionID)
                }
            case 0x802c:  // OTHER-ADDRESS
                response.otherAddress = parseAddress(
                    value, xor: false,
                    transactionID: expectedTransactionID)
            case 0x0005:  // CHANGED-ADDRESS
                response.changedAddress = parseAddress(
                    value, xor: false,
                    transactionID: expectedTransactionID)
            case 0x802b:  // RESPONSE-ORIGIN
                response.responseOrigin = parseAddress(
                    value, xor: false,
                    transactionID: expectedTransactionID)
            case 0x0009:  // ERROR-CODE
                if value.count >= 4 {
                    response.errorCode =
                        Int(value[2] & 0x07) * 100
                        + Int(value[3])
                }
            case 0x8028:  // FINGERPRINT（须为最后一属性）
                guard value.count == 4 else { return nil }
                let expected = crc32(
                    Array(bytes[..<offset])) ^ 0x5354_554e
                guard readU32(value, 0) == expected else {
                    return nil
                }
            default:
                break  // 未知属性跳过（comprehension-optional）
            }
            offset = valueStart
                + ((attrLength + 3) / 4) * 4
        }
        return response
    }

    // MARK: 地址属性

    private static func parseAddress(
        _ value: [UInt8], xor: Bool,
        transactionID: [UInt8]) -> STUNMappedAddress? {
        guard value.count >= 4 else { return nil }
        let family = value[1]
        var port = Int(readU16(value, 2))
        if xor { port ^= Int(magicCookie >> 16) }
        switch family {
        case 0x01:  // IPv4
            guard value.count >= 8 else { return nil }
            var octets = Array(value[4..<8])
            if xor {
                let cookie = u32(magicCookie)
                for i in 0..<4 { octets[i] ^= cookie[i] }
            }
            return STUNMappedAddress(
                ip: octets.map(String.init)
                    .joined(separator: "."),
                port: port)
        case 0x02:  // IPv6
            guard value.count >= 20 else { return nil }
            var octets = Array(value[4..<20])
            if xor {
                let mask = u32(magicCookie) + transactionID
                for i in 0..<16 { octets[i] ^= mask[i] }
            }
            return STUNMappedAddress(
                ip: formatIPv6(octets), port: port,
                isIPv6: true)
        default:
            return nil
        }
    }

    static func formatIPv6(_ octets: [UInt8]) -> String {
        guard octets.count == 16 else { return "" }
        let groups = (0..<8).map {
            UInt16(octets[$0 * 2]) << 8
                | UInt16(octets[$0 * 2 + 1])
        }
        // 最长零组压缩为 ::（长度 ≥2 才压缩）。
        var bestStart = -1, bestLength = 0
        var runStart = -1, runLength = 0
        for (index, group) in groups.enumerated() {
            if group == 0 {
                if runStart < 0 { runStart = index }
                runLength += 1
                if runLength > bestLength {
                    bestStart = runStart
                    bestLength = runLength
                }
            } else {
                runStart = -1
                runLength = 0
            }
        }
        func hex(_ group: UInt16) -> String {
            String(group, radix: 16)
        }
        guard bestLength >= 2 else {
            return groups.map(hex).joined(separator: ":")
        }
        let head = groups[..<bestStart].map(hex)
            .joined(separator: ":")
        let tail = groups[(bestStart + bestLength)...]
            .map(hex).joined(separator: ":")
        return head + "::" + tail
    }

    // MARK: 字节工具

    static func header(type: UInt16, length: Int,
                       transactionID: [UInt8]) -> [UInt8] {
        u16(type) + u16(UInt16(length))
            + u32(magicCookie) + transactionID
    }

    static func u16(_ value: UInt16) -> [UInt8] {
        [UInt8(value >> 8), UInt8(value & 0xFF)]
    }

    static func u32(_ value: UInt32) -> [UInt8] {
        [UInt8(value >> 24), UInt8((value >> 16) & 0xFF),
         UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
    }

    static func readU16(_ bytes: [UInt8], _ offset: Int)
        -> UInt16 {
        UInt16(bytes[offset]) << 8 | UInt16(bytes[offset + 1])
    }

    static func readU32(_ bytes: [UInt8], _ offset: Int)
        -> UInt32 {
        UInt32(bytes[offset]) << 24
            | UInt32(bytes[offset + 1]) << 16
            | UInt32(bytes[offset + 2]) << 8
            | UInt32(bytes[offset + 3])
    }

    /// CRC-32（IEEE，FINGERPRINT 用；报文很小，逐位算）。
    static func crc32(_ bytes: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in bytes {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                crc = (crc & 1) != 0
                    ? (crc >> 1) ^ 0xEDB8_8320 : crc >> 1
            }
        }
        return crc ^ 0xFFFF_FFFF
    }
}

// MARK: - UDP 载荷协议判定（PROTOCOL,STUN/QUIC，纯逻辑可单测）

/// UDP 载荷的协议分类结果，rawValue 直接作
/// RuleMatchContext.protocolName 传给规则引擎
/// （PROTOCOL,STUN / PROTOCOL,QUIC / PROTOCOL,UDP）。
/// PROTOCOL,UDP 的伞形匹配（STUN/QUIC 也算 UDP）由
/// RuleEngine 负责，本分类只给最具体的协议名。
public enum UDPProtocolKind: String, Equatable, Sendable {
    case stun = "STUN"
    case quic = "QUIC"
    case udp = "UDP"
}

/// 纯逻辑 UDP 载荷分类：只看首包字节（+目的端口），
/// 不做任何网络 IO。判定原则宁缺毋滥——误判会让
/// PROTOCOL,STUN,REJECT 之类规则误杀普通 UDP：
/// - STUN（RFC 5389）：前两 bit 为 0、magic cookie
///   命中、message type 的 class/method 合理、length
///   为 4 的倍数且不超包、属性 TLV 精确遍历到 length
///   末尾且已知属性形状合理。旧式 RFC 3489 无 cookie，
///   更严：类型须为旧式已知集合、length 须与包长
///   精确相等、属性须全部为旧式已知类型（成功/错误
///   响应还须带映射地址/错误码属性）。
/// - QUIC long header（RFC 9000/9369）：前两 bit 为 11、
///   version 为已知版本（v1/v2/草案 ff0000xx）或
///   Version Negotiation（version=0 且版本列表合理），
///   DCID/SCID 长度 ≤20 且不超包；Initial 还验 token
///   与 length varint、Handshake/0-RTT 验 length
///   varint 不超包、Retry 验 token+16 字节完整性标签
///   的最小长度。未知 version 不判 QUIC（未来版本
///   首包会漏判，落回 UDP，不误杀）。
/// - QUIC short header（1-RTT）：无 version、无 CID
///   长度，单看字节与任意 01xxxxxx 开头的 UDP 无法
///   区分，因此只在目的端口 443 时启发式判定（与
///   block-quic 以 UDP/443 识别 QUIC 的既有假设
///   一致），且包长 ≥20（首字节+CID+包号+16 字节
///   AEAD 标签的下限量级），并排除形态精确的 TURN
///   ChannelData（长度字段与包长精确吻合）与能完整
///   解析为 DNS 报文的载荷。非 443 端口的 short
///   header 一律落回 UDP——PROTOCOL,QUIC 主要靠
///   连接首包的 long header（Initial）命中，后续
///   short header 包在同一流上通常已由首包决策建
///   会话；但本分类逐包调用，443 上 short header
///   仍判 QUIC，保证 REJECT 规则对已建流的后续包
///   也生效。代价：UDP/443 上 01 开头、≥20 字节的
///   非 QUIC 流量会被当 QUIC，这是端口启发式的
///   固有取舍，如实标注于此。
/// - TURN ChannelData（01 开头、channel 号
///   0x4000–0x7FFF）不判 STUN：其数据面载荷不是
///   STUN 消息，且与 QUIC short header 形态重叠，
///   判 STUN 会误杀；落回 UDP。
public enum UDPProtocolClassifier {

    public static func classify(
        _ payload: Data, destinationPort: Int? = nil)
        -> UDPProtocolKind {
        // 快路径：10 开头（RTP 等）与非 443 的 01 开头
        // （short header 不判）直接落 UDP，不拷贝载荷。
        guard let first = payload.first else { return .udp }
        switch first & 0xC0 {
        case 0x80:
            return .udp
        case 0x40 where destinationPort != 443:
            return .udp
        default:
            break
        }
        let bytes = [UInt8](payload)
        if isSTUN(bytes) { return .stun }
        if isQUIC(bytes, destinationPort: destinationPort) {
            return .quic
        }
        return .udp
    }

    public static func protocolName(
        _ payload: Data, destinationPort: Int? = nil)
        -> String {
        classify(payload, destinationPort: destinationPort)
            .rawValue
    }

    public static func isSTUN(_ payload: Data) -> Bool {
        isSTUN([UInt8](payload))
    }

    public static func isQUIC(
        _ payload: Data, destinationPort: Int? = nil)
        -> Bool {
        isQUIC([UInt8](payload),
               destinationPort: destinationPort)
    }

    // MARK: STUN

    static func isSTUN(_ bytes: [UInt8]) -> Bool {
        guard bytes.count >= 20, bytes[0] & 0xC0 == 0
        else { return false }
        let type = STUNCodec.readU16(bytes, 0)
        let length = Int(STUNCodec.readU16(bytes, 2))
        guard length % 4 == 0, 20 + length <= bytes.count
        else { return false }
        // class/method 解码（RFC 5389 §6 类型位交错）：
        // C1 在 bit8、C0 在 bit4，method 其余位拼接。
        // 例外：TURN Data indication 类型值 0x0007
        // （method 7、indication），按交错公式会解成
        // class 0，单独认。
        let messageClass: Int
        let method: Int
        if type == 0x0007 {
            messageClass = 1
            method = 0x007
        } else {
            messageClass = Int((type >> 4) & 0x1)
                | Int((type >> 7) & 0x2)
            method = Int(type & 0x000F)
                | Int((type >> 1) & 0x0070)
                | Int((type >> 2) & 0x0F80)
        }
        // 已知 method：Binding 001、SharedSecret 002
        // （旧式）、Allocate 003、Refresh 004、Send 006、
        // Data 007、CreatePermission 008、ChannelBind
        // 009、Connect 00A、ConnectionBind 00B、
        // ConnectionAttempt 00C（TURN-TCP）。
        let knownMethods: Set<Int> = [
            0x001, 0x002, 0x003, 0x004, 0x006, 0x007,
            0x008, 0x009, 0x00A, 0x00B, 0x00C,
        ]
        guard knownMethods.contains(method) else {
            return false
        }
        // indication 只出现在 Binding（keepalive）、
        // Send/Data、ConnectionAttempt；其余 method 的
        // indication 及 indication 类 method 的成功/
        // 错误响应都不合理。
        let indicationMethods: Set<Int> = [
            0x001, 0x006, 0x007, 0x00C,
        ]
        if messageClass == 1 {
            guard indicationMethods.contains(method)
            else { return false }
        } else if method == 0x006 || method == 0x007
            || method == 0x00C {
            return false
        }

        let end = 20 + length
        if STUNCodec.readU32(bytes, 4)
            == STUNCodec.magicCookie {
            return attributesValid(
                bytes, from: 20, to: end, legacy: false)
                != nil
        }
        // 旧式 RFC 3489：无 cookie，事务 ID 16 字节。
        // 无强标识，故要求更严（见类型注释）。
        let legacyTypes: Set<UInt16> = [
            0x0001, 0x0101, 0x0111,  // Binding
            0x0002, 0x0102, 0x0112,  // Shared Secret
        ]
        guard legacyTypes.contains(type), end == bytes.count,
              let attrTypes = attributesValid(
                bytes, from: 20, to: end, legacy: true)
        else { return false }
        switch type {
        case 0x0101:  // Binding 成功须带 MAPPED-ADDRESS
            return attrTypes.contains(0x0001)
        case 0x0102:  // Shared Secret 成功须带用户名/密码
            return attrTypes.contains(0x0006)
                || attrTypes.contains(0x0007)
        case 0x0111, 0x0112:  // 错误响应须带 ERROR-CODE
            return attrTypes.contains(0x0009)
        default:  // 请求可无属性
            return true
        }
    }

    /// 属性 TLV 精确遍历：每个属性头 4 字节、值按
    /// 4 字节对齐填充，须恰好走完 [from, to)；已知
    /// 属性验形状。legacy 时未知属性直接判否（旧式
    /// 无 cookie 兜底）；现代式未知属性放行（扩展
    /// 属性不改变「这是 STUN」的事实）。返回出现过
    /// 的属性类型集合，非法返回 nil。
    private static func attributesValid(
        _ bytes: [UInt8], from: Int, to: Int,
        legacy: Bool) -> Set<UInt16>? {
        // 旧式已知属性（RFC 3489 §11）。
        let legacyKnown: Set<UInt16> = [
            0x0001, 0x0002, 0x0003, 0x0004, 0x0005,
            0x0006, 0x0007, 0x0008, 0x0009, 0x000A,
            0x000B,
        ]
        var seen: Set<UInt16> = []
        var offset = from
        while offset < to {
            guard offset + 4 <= to else { return nil }
            let attrType = STUNCodec.readU16(bytes, offset)
            // 属性类型 0 未分配（全零填充不是 STUN 属性）。
            guard attrType != 0 else { return nil }
            let attrLength = Int(
                STUNCodec.readU16(bytes, offset + 2))
            let valueStart = offset + 4
            let padded = ((attrLength + 3) / 4) * 4
            guard valueStart + padded <= to else {
                return nil
            }
            if legacy, !legacyKnown.contains(attrType) {
                return nil
            }
            guard attributeShapeValid(
                bytes, type: attrType,
                valueStart: valueStart, length: attrLength,
                isLast: valueStart + padded == to)
            else { return nil }
            seen.insert(attrType)
            offset = valueStart + padded
        }
        guard offset == to else { return nil }
        return seen
    }

    /// 已知属性的值形状；未知属性不验（现代式）。
    private static func attributeShapeValid(
        _ bytes: [UInt8], type: UInt16, valueStart: Int,
        length: Int, isLast: Bool) -> Bool {
        // 地址类：保留字节 0、family 1→8 字节、
        // family 2→20 字节（MAPPED / RESPONSE /
        // SOURCE / CHANGED / REFLECTED-FROM /
        // XOR-PEER 0012 / XOR-RELAYED 0016 /
        // XOR-MAPPED 0020 / ALTERNATE-SERVER 8023 /
        // RESPONSE-ORIGIN 802B / OTHER-ADDRESS 802C）。
        let addressTypes: Set<UInt16> = [
            0x0001, 0x0002, 0x0004, 0x0005, 0x000B,
            0x0012, 0x0016, 0x0020, 0x8023, 0x802B,
            0x802C,
        ]
        if addressTypes.contains(type) {
            guard length == 8 || length == 20,
                  bytes[valueStart] == 0 else { return false }
            switch bytes[valueStart + 1] {
            case 0x01: return length == 8
            case 0x02: return length == 20
            default: return false
            }
        }
        switch type {
        case 0x0003:  // CHANGE-REQUEST：仅低两位标志
            return length == 4
                && STUNCodec.readU32(bytes, valueStart)
                    & ~UInt32(0x06) == 0
        case 0x0006:  // USERNAME
            return (1...513).contains(length)
        case 0x0008:  // MESSAGE-INTEGRITY（HMAC-SHA1）
            return length == 20
        case 0x001C:  // MESSAGE-INTEGRITY-SHA256
            return length == 32
        case 0x0009:  // ERROR-CODE：类 3–6、号 <100
            return length >= 4
                && (3...6).contains(
                    Int(bytes[valueStart + 2] & 0x07))
                && bytes[valueStart + 3] < 100
        case 0x000A:  // UNKNOWN-ATTRIBUTES：u16 列表
            return length % 2 == 0
        case 0x000D, 0x0024, 0x8029, 0x802A:
            // LIFETIME / PRIORITY 为 4；ICE-CONTROLLED /
            // ICE-CONTROLLING 为 8，分别处理见下。
            if type == 0x000D || type == 0x0024 {
                return length == 4
            }
            return length == 8
        case 0x0017:  // REQUESTED-ADDRESS-FAMILY
            return length == 4
                && (bytes[valueStart] == 0x01
                    || bytes[valueStart] == 0x02)
        case 0x0018:  // EVEN-PORT
            return length == 1
        case 0x0019:  // REQUESTED-TRANSPORT：17=UDP
            return length == 4
                && bytes[valueStart] == 17
        case 0x001A, 0x0025:  // DONT-FRAGMENT / USE-CANDIDATE
            return length == 0
        case 0x0022:  // RESERVATION-TOKEN
            return length == 8
        case 0x8028:  // FINGERPRINT：4 字节且须为最后
            // 不验 CRC：CRC 错的仍是 STUN 报文（畸形
            // 也应被 PROTOCOL,STUN 规则管住），cookie
            // + TLV 遍历已足够防误判。
            return length == 4 && isLast
        default:
            return true
        }
    }

    // MARK: QUIC

    static func isQUIC(
        _ bytes: [UInt8], destinationPort: Int?) -> Bool {
        guard let first = bytes.first else { return false }
        if first & 0xC0 == 0xC0 {
            return isQUICLongHeader(bytes)
        }
        if first & 0xC0 == 0x40 {
            return isQUICShortHeader(
                bytes, destinationPort: destinationPort)
        }
        return false
    }

    private static func isQUICLongHeader(
        _ bytes: [UInt8]) -> Bool {
        // 首字节 + version(4) + DCID 长度(1) 起码。
        guard bytes.count >= 6 else { return false }
        let version = STUNCodec.readU32(bytes, 1)
        let dcidLength = Int(bytes[5])
        guard dcidLength <= 20,
              6 + dcidLength < bytes.count else {
            return false
        }
        let scidLengthOffset = 6 + dcidLength
        let scidLength = Int(bytes[scidLengthOffset])
        guard scidLength <= 20,
              scidLengthOffset + 1 + scidLength
                <= bytes.count else { return false }
        var offset = scidLengthOffset + 1 + scidLength

        if version == 0 {
            // Version Negotiation：其后为 4 字节版本
            // 列表，至少一个、且都非 0（0 只出现在
            // VN 包自身的 version 字段）。
            let remaining = bytes.count - offset
            guard remaining >= 4, remaining % 4 == 0
            else { return false }
            var cursor = offset
            while cursor < bytes.count {
                guard STUNCodec.readU32(bytes, cursor) != 0
                else { return false }
                cursor += 4
            }
            return true
        }

        let isV2 = version == 0x6B33_43CF
        let isV1 = version == 0x0000_0001
        // IETF 草案版本 ff0000xx（xx 为草案号）。
        let isDraft = version >> 8 == 0xFF00_00
            && (version & 0xFF) >= 1
            && (version & 0xFF) <= 0x40
        guard isV1 || isV2 || isDraft else { return false }

        // 包类型位（bit5–4）：v1 Initial/0-RTT/
        // Handshake/Retry = 00/01/10/11；v2 重排为
        // 01/10/11/00（RFC 9369）。草案按 v1。
        // 首字节低 4 位（保留位+包号长度）被 header
        // protection 掩盖，不可验、不验。
        let typeBits = (bytes[0] >> 4) & 0x3
        enum PacketKind { case initial, zeroRTT, handshake, retry }
        let kind: PacketKind
        if isV2 {
            switch typeBits {
            case 0x1: kind = .initial
            case 0x2: kind = .zeroRTT
            case 0x3: kind = .handshake
            default: kind = .retry
            }
        } else {
            switch typeBits {
            case 0x0: kind = .initial
            case 0x1: kind = .zeroRTT
            case 0x2: kind = .handshake
            default: kind = .retry
            }
        }

        switch kind {
        case .retry:
            // Retry：token（≥1）+ 16 字节完整性标签。
            return bytes.count - offset >= 17
        case .initial:
            // 客户端 Initial 的 DCID 至少 8 字节
            // （RFC 9000 §7.2）；token 长度 varint +
            // token + length varint 逐段验不超包。
            guard dcidLength >= 8,
                  let token = readVarint(bytes, at: offset)
            else { return false }
            offset = token.next
            guard token.value <= bytes.count - offset
            else { return false }
            offset += token.value
            return lengthFieldValid(bytes, at: offset)
        case .zeroRTT, .handshake:
            return lengthFieldValid(bytes, at: offset)
        }
    }

    /// length varint（包号+载荷+标签的总长）须合理
    /// 且不超包；允许小于剩余（coalesced 多包同
    /// 数据报）。下限 17 = 包号至少 1 + AEAD 标签 16。
    private static func lengthFieldValid(
        _ bytes: [UInt8], at offset: Int) -> Bool {
        guard let length = readVarint(bytes, at: offset)
        else { return false }
        return length.value >= 17
            && length.value <= bytes.count - length.next
    }

    /// QUIC varint（RFC 9000 §16）：首两 bit 定长度
    /// 1/2/4/8 字节。值封顶到 Int 安全范围。
    private static func readVarint(
        _ bytes: [UInt8], at offset: Int)
        -> (value: Int, next: Int)? {
        guard offset < bytes.count else { return nil }
        let prefix = bytes[offset] >> 6
        let width = 1 << Int(prefix)
        guard offset + width <= bytes.count else {
            return nil
        }
        var value = Int(bytes[offset] & 0x3F)
        for index in 1..<width {
            value = (value << 8) | Int(bytes[offset + index])
        }
        return (value, offset + width)
    }

    private static func isQUICShortHeader(
        _ bytes: [UInt8], destinationPort: Int?) -> Bool {
        // 启发式（见类型注释）：只认 UDP/443。
        guard destinationPort == 443, bytes.count >= 20
        else { return false }
        // TURN ChannelData 精确形态排除：channel 号
        // 0x4000–0x7FFF 且长度字段与包长精确吻合
        // （含可选填充时长度可略小于包长，差 <4）。
        let channel = STUNCodec.readU16(bytes, 0)
        if (0x4000...0x7FFF).contains(channel) {
            let dataLength = Int(
                STUNCodec.readU16(bytes, 2))
            let trailing = bytes.count - 4 - dataLength
            if (0...3).contains(trailing) {
                return false
            }
        }
        // 能完整解析为 DNS 报文的载荷不是 QUIC
        // （DNS 误发到 443 或 ID 高位恰为 01 时）。
        if isLikelyDNS(bytes) { return false }
        return true
    }

    /// DNS 报文形态判定（仅用于 QUIC short header
    /// 的误判排除）：头部标志合理、question 段标签
    /// 可完整解析。只要求形态像，不做完整 DNS 校验。
    static func isLikelyDNS(_ bytes: [UInt8]) -> Bool {
        guard bytes.count >= 12 else { return false }
        let flags = STUNCodec.readU16(bytes, 2)
        let opcode = (flags >> 11) & 0xF
        guard opcode <= 5, flags & 0x0040 == 0  // Z 位为 0
        else { return false }
        let questionCount = Int(STUNCodec.readU16(bytes, 4))
        let answerCount = Int(STUNCodec.readU16(bytes, 6))
        let authorityCount = Int(STUNCodec.readU16(bytes, 8))
        let additionalCount = Int(
            STUNCodec.readU16(bytes, 10))
        guard (1...4).contains(questionCount),
              answerCount <= 64, authorityCount <= 64,
              additionalCount <= 64 else { return false }
        let isResponse = flags & 0x8000 != 0
        if !isResponse {
            // 查询：无 answer/authority，additional
            // 至多 EDNS OPT 一条。
            guard answerCount == 0, authorityCount == 0,
                  additionalCount <= 1 else { return false }
        }
        var offset = 12
        for _ in 0..<questionCount {
            var nameLength = 0
            while true {
                guard offset < bytes.count else {
                    return false
                }
                let labelLength = Int(bytes[offset])
                offset += 1
                if labelLength == 0 { break }
                // question 段不用压缩指针；标签 ≤63、
                // 全名 ≤255、字符为域名常见集。
                guard labelLength <= 63,
                      offset + labelLength <= bytes.count
                else { return false }
                for index in offset..<(offset + labelLength) {
                    let byte = bytes[index]
                    let isAlphanumeric = (0x30...0x39)
                        .contains(byte)
                        || (0x41...0x5A).contains(byte)
                        || (0x61...0x7A).contains(byte)
                    guard isAlphanumeric || byte == 0x2D
                        || byte == 0x5F || byte == 0x2A
                    else { return false }
                }
                nameLength += labelLength + 1
                guard nameLength <= 255 else { return false }
                offset += labelLength
            }
            // QTYPE + QCLASS，QCLASS 为 IN/CH/HS。
            guard offset + 4 <= bytes.count else {
                return false
            }
            let qtype = STUNCodec.readU16(bytes, offset)
            let qclass = STUNCodec.readU16(bytes, offset + 2)
            guard qtype != 0,
                  qclass == 1 || qclass == 3 || qclass == 4
            else { return false }
            offset += 4
        }
        if isResponse {
            return offset <= bytes.count
        }
        // 查询：question 后至多一条 EDNS OPT
        // （根名 + TYPE41 + CLASS + TTL + RDLEN 起码
        // 11 字节），或恰好结束。
        if offset == bytes.count { return true }
        return additionalCount == 1
            && bytes.count - offset >= 11
            && bytes[offset] == 0
            && STUNCodec.readU16(bytes, offset + 1) == 41
    }
}

// MARK: - STUN 主动探测

public struct STUNServerEndpoint: Equatable, Sendable {
    public var host: String
    public var port: Int
    public init(host: String, port: Int) {
        self.host = host
        self.port = port
    }
    public var display: String { "\(host):\(port)" }
}

public enum ProbeStatus: String, Equatable, Sendable {
    case measured   // 测到观测值（结论可能仍为未知）
    case failed     // 探测失败，failureReason 说明
    case cancelled
    case busy       // 已有同类探测在跑
}

public struct STUNProbeResult: Equatable, Sendable {
    public var status: ProbeStatus
    /// NATClassifier 分类（failed/cancelled/busy 为 nil；
    /// 全部服务器无响应时为 .blocked）。
    public var natType: NATType?
    public var observations: NATProbeObservations?
    /// 服务器看到的映射（出口）地址。
    public var mapped: STUNMappedAddress?
    /// 本地主 IPv4（与映射比对判无 NAT；取不到为 nil）。
    public var localAddress: String?
    public var serverUsed: String?
    public var serversTried: [String] = []
    /// 映射行为一句人话（同/异目的地映射是否变化）。
    public var mappingDetail: String?
    /// 过滤行为一句人话（CHANGE-REQUEST 结果/不支持）。
    public var filteringDetail: String?
    public var failureReason: String?
    public var elapsedMs: Int = 0
    public var finishedAt: Date = Date()

    public init(status: ProbeStatus) {
        self.status = status
    }

    /// 喂一键诊断的详情行（结论 + 证据，不夸大）。
    public var detailLine: String {
        switch status {
        case .busy:
            return "已有 STUN 探测在进行"
        case .cancelled:
            return "探测已取消"
        case .failed:
            return failureReason ?? "探测失败"
        case .measured:
            var parts: [String] = []
            if let mapped {
                parts.append("映射 \(mapped.display)")
            }
            if let serverUsed {
                parts.append("服务器 \(serverUsed)")
            }
            if let mappingDetail { parts.append(mappingDetail) }
            if let filteringDetail {
                parts.append(filteringDetail)
            }
            return parts.joined(separator: "；")
        }
    }
}

public enum STUNProbe {
    /// 公共 STUN 服务器（顺序尝试，首个成功者做主测，
    /// 第二个不同 IP 的做映射比对）。
    public static let defaultServers: [STUNServerEndpoint] = [
        .init(host: "stun.l.google.com", port: 19302),
        .init(host: "stun1.l.google.com", port: 19302),
        .init(host: "stun.cloudflare.com", port: 3478),
        .init(host: "stun.nextcloud.com", port: 443),
    ]

    public struct Config: Sendable {
        /// 单次请求等待（秒），重试时逐步放宽。
        public var attemptTimeout: TimeInterval = 0.8
        /// 每步最多发送次数（含首次）。
        public var maxAttempts: Int = 3
        /// 整体时限（秒），到时以已得观测收尾。
        public var overallTimeout: TimeInterval = 20
        public init() {}
    }

    /// 执行完整探测：主测（映射地址）→ 异目的地映射
    /// 比对 → CHANGE-REQUEST 过滤测试（服务器支持时）。
    /// 全程复用同一 UDP socket（同一本地端口），映射
    /// 比对才有意义。结果喂 NATClassifier。
    public static func run(
        servers: [STUNServerEndpoint] = defaultServers,
        config: Config = Config(),
        localAddress: String? = nil) async -> STUNProbeResult {
        guard await ProbeGate.shared.tryAcquire("stun") else {
            return STUNProbeResult(status: .busy)
        }
        // 先并发解析全部服务器（getaddrinfo 无超时，
        // 6 秒竞速封顶），同步探测阶段不再阻塞解析。
        let resolvedIPs = await resolveServers(servers)
        // socket 同步等待放 detached 线程；取消经句柄
        // 传到 detached 任务，runBlocking 分片检查
        // Task.isCancelled 后收尾并关 socket。
        let worker = Task.detached(priority: .userInitiated) {
            runBlocking(servers: servers, config: config,
                        localAddress: localAddress,
                        resolvedIPs: resolvedIPs)
        }
        let result = await withTaskCancellationHandler {
            await worker.value
        } onCancel: {
            worker.cancel()
        }
        await ProbeGate.shared.release("stun")
        if Task.isCancelled, result.status == .measured {
            var cancelled = result
            cancelled.status = .cancelled
            return cancelled
        }
        return result
    }

    // MARK: 同步实现（后台线程，socket 分片等待）

    /// 并发解析服务器 IPv4（display -> IP），整体
    /// 6 秒封顶；解析不到的服务器不在表中，探测时
    /// 如实记解析失败并试下一台。
    private static func resolveServers(
        _ servers: [STUNServerEndpoint]) async
        -> [String: String] {
        #if canImport(Darwin)
        let resolved = await ProbeRace.withTimeout(
            seconds: 6) {
            await withTaskGroup(
                of: (String, String?).self) { group in
                for server in servers {
                    group.addTask {
                        let ip = await Task.detached(
                            priority: .utility) {
                            ProbeUDPSocket.resolveIPv4(
                                host: server.host)
                        }.value
                        return (server.display, ip)
                    }
                }
                var table: [String: String] = [:]
                for await (display, ip) in group {
                    if let ip { table[display] = ip }
                }
                return table
            }
        }
        return resolved ?? [:]
        #else
        return [:]
        #endif
    }

    private static func runBlocking(
        servers: [STUNServerEndpoint], config: Config,
        localAddress: String?,
        resolvedIPs: [String: String]) -> STUNProbeResult {
        let started = Date()
        var result = STUNProbeResult(status: .failed)
        func finish(_ status: ProbeStatus) -> STUNProbeResult {
            result.status = status
            result.elapsedMs = Int(
                Date().timeIntervalSince(started) * 1000)
            result.finishedAt = Date()
            return result
        }
        #if !canImport(Darwin)
        result.failureReason = "本平台不支持 UDP 探测"
        return finish(.failed)
        #else
        let deadline = started.addingTimeInterval(
            config.overallTimeout)
        guard let socket = ProbeUDPSocket() else {
            result.failureReason = "无法创建 UDP socket"
            return finish(.failed)
        }
        defer { socket.close() }
        let localIP = localAddress
            ?? NetworkInfoProvider.primaryIPv4()?.address
        result.localAddress = localIP

        // 1) 主测：逐个服务器直到拿到映射地址。
        var primary: (server: STUNServerEndpoint,
                      ip: String,
                      response: STUNBindingResponse)?
        var lastError: String?
        for server in servers {
            if Task.isCancelled { return finish(.cancelled) }
            if Date() >= deadline { break }
            result.serversTried.append(server.display)
            switch exchange(socket: socket, server: server,
                            resolvedIP: resolvedIPs[
                                server.display],
                            changeIP: false, changePort: false,
                            config: config, deadline: deadline) {
            case .response(let ip, let response):
                if let code = response.errorCode {
                    lastError = "\(server.display) 返回错误 \(code)"
                    continue
                }
                guard response.mapped != nil else {
                    lastError = "\(server.display) 响应无映射地址"
                    continue
                }
                primary = (server, ip, response)
            case .timeout:
                lastError = "\(server.display) 无响应"
            case .failure(let message):
                lastError = message
            case .cancelled:
                return finish(.cancelled)
            }
            if primary != nil { break }
        }
        guard let primary, let mapped = primary.response.mapped
        else {
            // 全部无响应：UDP 可能被阻断，也可能服务器
            // 域名解析/路由失败——分类给 blocked，详情
            // 如实列尝试过的服务器，不单凭此断言防火墙。
            if Task.isCancelled { return finish(.cancelled) }
            result.observations = NATProbeObservations(
                stunReachable: false)
            result.natType = NATClassifier.classify(
                result.observations
                    ?? NATProbeObservations(
                        stunReachable: false))
            result.failureReason =
                "全部 STUN 服务器无响应（已试 "
                + result.serversTried.joined(separator: "、")
                + "）" + (lastError.map { "；\($0)" } ?? "")
            OrbitLog.warn(.connection,
                          "STUN 探测无响应：已试 "
                          + "\(result.serversTried.count) 台服务器")
            return finish(.failed)
        }
        result.mapped = mapped
        result.serverUsed = primary.server.display
        var observations = NATProbeObservations(
            stunReachable: true)
        if let localIP, !mapped.isIPv6 {
            observations.mappedEqualsLocal =
                mapped.ip == localIP
                && (socket.localPort.map {
                    $0 == mapped.port } ?? false)
        }

        // 2) 映射比对：同 socket 向另一 IP 的服务器发
        //    请求，映射 IP:端口是否变化（对称型特征）。
        for server in servers
        where server.display != primary.server.display {
            if Task.isCancelled || Date() >= deadline { break }
            result.serversTried.append(server.display)
            switch exchange(socket: socket, server: server,
                            resolvedIP: resolvedIPs[
                                server.display],
                            changeIP: false, changePort: false,
                            config: config, deadline: deadline) {
            case .response(let ip, let response)
                where ip != primary.ip:
                if let other = response.mapped {
                    observations
                        .mappingChangesWithDestination =
                        other.ip != mapped.ip
                        || other.port != mapped.port
                    result.mappingDetail = observations
                        .mappingChangesWithDestination == true
                        ? "换目的地后映射变化（对称型映射）"
                        : "换目的地后映射不变（锥型映射）"
                }
            case .cancelled:
                return finish(.cancelled)
            default:
                continue
            }
            if observations.mappingChangesWithDestination
                != nil { break }
        }
        if observations.mappingChangesWithDestination == nil {
            result.mappingDetail =
                "无第二台可达服务器，映射行为未测"
        }

        // 3) 过滤测试：CHANGE-REQUEST。服务器忽略该
        //    属性时会从原地址回包——以实际来源判定，
        //    原地址回包 = 不支持，记未测，绝不冒充全锥。
        let filtering = filteringTest(
            socket: socket, primary: primary,
            resolvedIP: resolvedIPs[primary.server.display],
            config: config, deadline: deadline)
        if filtering.cancelled { return finish(.cancelled) }
        observations.receivesFromDifferentIP =
            filtering.differentIP
        observations.receivesFromDifferentPort =
            filtering.differentPort
        result.filteringDetail = filtering.detail

        result.observations = observations
        result.natType = NATClassifier.classify(observations)
        OrbitLog.info(
            .connection,
            "STUN 探测完成：映射 "
            + ProbeLog.maskedIP(mapped.ip)
            + ":\(mapped.port)，NAT "
            + (result.natType?.rawValue ?? "未知"))
        return finish(.measured)
        #endif
    }

    #if canImport(Darwin)
    private enum ExchangeOutcome {
        case response(ip: String, STUNBindingResponse)
        case timeout
        case failure(String)
        case cancelled
    }

    /// 向一台服务器发 Binding 请求（含重试/退避），
    /// 等事务 ID 匹配的响应。
    private static func exchange(
        socket: ProbeUDPSocket, server: STUNServerEndpoint,
        resolvedIP: String?,
        changeIP: Bool, changePort: Bool,
        config: Config, deadline: Date) -> ExchangeOutcome {
        guard let resolvedIP,
              let destination = ProbeUDPSocket.destination(
                ip: resolvedIP, port: server.port) else {
            return .failure("\(server.host) 解析失败或超时")
        }
        let transactionID = STUNCodec.makeTransactionID()
        let request = STUNCodec.makeBindingRequest(
            transactionID: transactionID,
            changeIP: changeIP, changePort: changePort)
        var timeout = config.attemptTimeout
        for _ in 0..<max(1, config.maxAttempts) {
            if Task.isCancelled { return .cancelled }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { return .timeout }
            guard socket.send(request, to: destination) else {
                return .failure(
                    "向 \(server.display) 发送失败")
            }
            let waitUntil = Date().addingTimeInterval(
                min(timeout, remaining))
            // 无关包（事务 ID 不符等）忽略并继续等，
            // 上限防洪泛把等待拖满。
            var ignored = 0
            while Date() < waitUntil, ignored < 16 {
                if Task.isCancelled { return .cancelled }
                guard let packet = socket.receive(
                    until: waitUntil) else { break }
                if let response = STUNCodec.parse(
                    packet.data,
                    expectedTransactionID: transactionID,
                    sourceIP: packet.sourceIP,
                    sourcePort: packet.sourcePort) {
                    return .response(
                        ip: resolvedIP, response)
                }
                ignored += 1
            }
            timeout *= 1.6  // RFC 5389 式退避
        }
        return .timeout
    }

    private struct FilteringOutcome {
        var differentIP: Bool?
        var differentPort: Bool?
        var detail: String
        var cancelled = false
    }

    /// RFC 3489/5780 过滤测试：
    /// - change IP+port 有异源回包 → 全锥过滤；
    /// - 无回包但普通请求仍通 → 异源被过滤，再测
    ///   change port 区分受限/端口受限；
    /// - 原地址回包 → 服务器不支持，记未测。
    private static func filteringTest(
        socket: ProbeUDPSocket,
        primary: (server: STUNServerEndpoint, ip: String,
                  response: STUNBindingResponse),
        resolvedIP: String?,
        config: Config, deadline: Date) -> FilteringOutcome {
        let server = primary.server
        switch exchange(socket: socket, server: server,
                        resolvedIP: resolvedIP,
                        changeIP: true, changePort: true,
                        config: config, deadline: deadline) {
        case .cancelled:
            return FilteringOutcome(
                detail: "过滤测试已取消", cancelled: true)
        case .response(_, let response):
            if let source = response.sourceIP,
               source != primary.ip {
                return FilteringOutcome(
                    differentIP: true, differentPort: true,
                    detail: "可收到异 IP 回包（全锥过滤）")
            }
            return FilteringOutcome(
                detail: "服务器不支持 CHANGE-REQUEST，"
                    + "过滤类型未测")
        case .timeout, .failure:
            break
        }
        // 无回包：先确认普通请求仍通，排除服务器故障。
        guard plainRecheck(socket: socket, server: server,
                           resolvedIP: resolvedIP,
                           config: config, deadline: deadline)
        else {
            return FilteringOutcome(
                detail: "过滤测试无回包且普通请求亦失败，"
                    + "过滤类型未测")
        }
        switch exchange(socket: socket, server: server,
                        resolvedIP: resolvedIP,
                        changeIP: false, changePort: true,
                        config: config, deadline: deadline) {
        case .cancelled:
            return FilteringOutcome(
                detail: "过滤测试已取消", cancelled: true)
        case .response(_, let response):
            if let sourcePort = response.sourcePort,
               response.sourceIP == primary.ip,
               sourcePort != server.port {
                return FilteringOutcome(
                    differentIP: false, differentPort: true,
                    detail: "异 IP 被过滤、同 IP 异端口可达"
                        + "（受限锥过滤）")
            }
            return FilteringOutcome(
                detail: "服务器不支持 CHANGE-REQUEST，"
                    + "过滤类型未测")
        case .timeout, .failure:
            guard plainRecheck(socket: socket,
                               server: server,
                               resolvedIP: resolvedIP,
                               config: config,
                               deadline: deadline) else {
                return FilteringOutcome(
                    detail: "过滤测试中途服务器无响应，"
                        + "过滤类型未测")
            }
            return FilteringOutcome(
                differentIP: false, differentPort: false,
                detail: "异 IP 与异端口回包均被过滤"
                    + "（端口受限过滤）")
        }
    }

    private static func plainRecheck(
        socket: ProbeUDPSocket, server: STUNServerEndpoint,
        resolvedIP: String?,
        config: Config, deadline: Date) -> Bool {
        if case .response = exchange(
            socket: socket, server: server,
            resolvedIP: resolvedIP,
            changeIP: false, changePort: false,
            config: config, deadline: deadline) {
            return true
        }
        return false
    }
    #endif
}

// MARK: - UDP socket（Darwin，非连接式）

#if canImport(Darwin)
/// 非连接式 UDP socket：同一本地端口向多台服务器发包、
/// recvfrom 看实际来源——CHANGE-REQUEST 过滤测试的前提。
/// NWConnection 的 UDP 是连接式的，异源回包会被系统
/// 过滤，测不了过滤类型，故用 BSD socket。流量仍走
/// 当前路由（VPN 开时进隧道），与普通 App 流量一致。
final class ProbeUDPSocket {
    struct Destination {
        var ip: String
        var address: sockaddr_in
    }

    private var fd: Int32
    private(set) var localPort: Int?

    init?() {
        fd = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP)
        guard fd >= 0 else { return nil }
        let flags = fcntl(fd, F_GETFL, 0)
        _ = fcntl(fd, F_SETFL, flags | O_NONBLOCK)
        var bindAddress = sockaddr_in()
        bindAddress.sin_len = UInt8(
            MemoryLayout<sockaddr_in>.size)
        bindAddress.sin_family = sa_family_t(AF_INET)
        bindAddress.sin_port = 0
        bindAddress.sin_addr = in_addr(s_addr: 0)
        let bound = withUnsafePointer(to: &bindAddress) {
            $0.withMemoryRebound(
                to: sockaddr.self, capacity: 1) {
                bind(fd, $0,
                     socklen_t(MemoryLayout<sockaddr_in>.size))
            }
        }
        guard bound == 0 else {
            Darwin.close(fd)
            return nil
        }
        var actual = sockaddr_in()
        var length = socklen_t(
            MemoryLayout<sockaddr_in>.size)
        let named = withUnsafeMutablePointer(to: &actual) {
            $0.withMemoryRebound(
                to: sockaddr.self, capacity: 1) {
                getsockname(fd, $0, &length)
            }
        }
        if named == 0 {
            localPort = Int(UInt16(bigEndian: actual.sin_port))
        }
    }

    func close() {
        if fd >= 0 {
            Darwin.close(fd)
            fd = -1
        }
    }

    /// 由 IPv4 字面量构造目的地。
    static func destination(ip: String, port: Int)
        -> Destination? {
        var address = sockaddr_in()
        address.sin_len = UInt8(
            MemoryLayout<sockaddr_in>.size)
        address.sin_family = sa_family_t(AF_INET)
        address.sin_port = UInt16(port).bigEndian
        guard inet_pton(AF_INET, ip, &address.sin_addr) == 1
        else { return nil }
        return Destination(ip: ip, address: address)
    }

    /// 解析服务器 IPv4（NAT 探测以 IPv4 为准；解析走
    /// 系统解析器，即当前网络路径）。阻塞调用，调用方
    /// 负责并发与超时竞速。
    static func resolveIPv4(host: String) -> String? {
        var hints = addrinfo()
        hints.ai_family = AF_INET
        hints.ai_socktype = SOCK_DGRAM
        hints.ai_protocol = IPPROTO_UDP
        var info: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &info)
                == 0, let first = info else { return nil }
        defer { freeaddrinfo(info) }
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ai_next }
            guard current.pointee.ai_family == AF_INET,
                  let raw = current.pointee.ai_addr else {
                continue
            }
            let address = raw.withMemoryRebound(
                to: sockaddr_in.self, capacity: 1) {
                $0.pointee
            }
            var ipBytes = address.sin_addr.s_addr
            var buffer = [CChar](repeating: 0, count: 64)
            let text = inet_ntop(
                AF_INET, &ipBytes, &buffer,
                socklen_t(buffer.count))
            guard text != nil else { continue }
            return String(cString: buffer)
        }
        return nil
    }

    func send(_ data: Data, to destination: Destination)
        -> Bool {
        var address = destination.address
        let sent = data.withUnsafeBytes { raw in
            withUnsafePointer(to: &address) {
                $0.withMemoryRebound(
                    to: sockaddr.self, capacity: 1) {
                    sendto(fd, raw.baseAddress, data.count, 0,
                           $0, socklen_t(
                               MemoryLayout<sockaddr_in>.size))
                }
            }
        }
        return sent == data.count
    }

    /// 等一个包（≤2KB）到截止时间；分片 poll 检查取消。
    /// 超时/取消返回 nil，调用方以 Task.isCancelled 区分。
    func receive(until deadline: Date)
        -> (data: Data, sourceIP: String, sourcePort: Int)? {
        while true {
            if Task.isCancelled { return nil }
            let remaining = deadline.timeIntervalSinceNow
            if remaining <= 0 { return nil }
            var pollFD = pollfd(
                fd: fd, events: Int16(POLLIN), revents: 0)
            let sliceMs = Int32(
                min(100, max(1, remaining * 1000)))
            let ready = poll(&pollFD, 1, sliceMs)
            if ready < 0 {
                if errno == EINTR { continue }
                return nil
            }
            if ready == 0 { continue }
            var buffer = [UInt8](repeating: 0, count: 2048)
            var source = sockaddr_in()
            var sourceLength = socklen_t(
                MemoryLayout<sockaddr_in>.size)
            let received = withUnsafeMutablePointer(
                to: &source) { sourcePointer in
                sourcePointer.withMemoryRebound(
                    to: sockaddr.self, capacity: 1) {
                    recvfrom(fd, &buffer, buffer.count, 0,
                             $0, &sourceLength)
                }
            }
            if received < 0 {
                if errno == EAGAIN || errno == EWOULDBLOCK
                    || errno == EINTR {
                    continue
                }
                return nil
            }
            var ipBytes = source.sin_addr.s_addr
            var text = [CChar](repeating: 0, count: 64)
            _ = inet_ntop(AF_INET, &ipBytes, &text,
                          socklen_t(text.count))
            return (Data(buffer[..<received]),
                    String(cString: text),
                    Int(UInt16(bigEndian: source.sin_port)))
        }
    }
}
#endif

// MARK: - DNS 泄漏主动探测

/// 泄漏探测配置。默认用公开服务 bash.ws（2026-12-20
/// 实测 https://bash.ws/id 可用，返回 16 位 hex id；
/// 结果接口 /dnsleak/test/<id>?json）。无自有域名时
/// 这是唯一能观测「谁来查询权威服务器」的办法；有
/// 自有权威域名时可填 customTriggerDomain +
/// customResultURLTemplate（模板含 {id} 占位，结果须
/// 为同格式 JSON 数组：[{"type":"dns","ip":"…",
/// "country_name":"…","asn":"…"}]），此时 id 本地生成、
/// 不联系 bash.ws。
public struct DNSLeakProbeConfig: Sendable {
    public var customTriggerDomain: String?
    public var customResultURLTemplate: String?
    /// 唯一子域名个数（越多越能暴露多解析器轮换）。
    public var probeCount: Int = 10
    /// 配置的上游解析器 IP（精确比对用）。
    public var expectedResolvers: [String] = []
    /// 上游所属服务商关键词（与观测 ASN 匹配，
    /// 如 cloudflare/google；anycast 出口 IP 与配置
    /// IP 不同时靠它判定）。
    public var expectedProviderKeywords: [String] = []
    public var knownLocalResolvers: [String] = []
    /// 代理出口国家名（英文，如 "Japan"；与观测解析器
    /// 国家比对，取不到为 nil）。
    public var expectedCountryName: String?
    /// 预期解析器是否须精确匹配（自建解析器场景）；
    /// 公共 anycast 上游应为 false。
    public var expectedExactMatch: Bool = false
    public init() {}

    public var usesCustomService: Bool {
        !(customTriggerDomain ?? "")
            .trimmingCharacters(in: .whitespaces).isEmpty
            && !(customResultURLTemplate ?? "")
                .trimmingCharacters(in: .whitespaces).isEmpty
    }
}

public struct DNSLeakProbeResult: Equatable, Sendable {
    public var status: ProbeStatus
    public var assessment: DNSLeakAssessment?
    public var observed: [ObservedResolver] = []
    public var triggerCount: Int = 0
    /// 探测服务描述（bash.ws / 自定义域名，不含 id/URL）。
    public var serviceDescription: String = "bash.ws"
    public var failureReason: String?
    public var elapsedMs: Int = 0
    public var finishedAt: Date = Date()

    public init(status: ProbeStatus) {
        self.status = status
    }

    public var detailLine: String {
        switch status {
        case .busy:
            return "已有 DNS 泄漏探测在进行"
        case .cancelled:
            return "探测已取消"
        case .failed:
            return failureReason ?? "探测失败"
        case .measured:
            if observed.isEmpty {
                return "未观测到解析器（触发查询可能被 "
                    + "Fake-IP 合成、拦截或未达权威服务器）"
            }
            let list = observed.map { resolver in
                resolver.ip
                    + (resolver.countryName.map {
                        "（\($0)）" } ?? "")
            }.joined(separator: ", ")
            return "观测解析器：\(list)"
        }
    }
}

public enum DNSLeakProbe {
    static let maxResponseBytes = 64 * 1024
    static let maxObserved = 64
    static let triggerConcurrency = 5

    /// 完整流程：取 id → 并发触发唯一子域名解析
    /// （系统解析器，走当前路径）→ 等权威记录 →
    /// 拉结果 → DNSLeakChecker 判定。
    public static func run(
        config: DNSLeakProbeConfig = DNSLeakProbeConfig())
        async -> DNSLeakProbeResult {
        guard await ProbeGate.shared.tryAcquire("dnsleak")
        else {
            return DNSLeakProbeResult(status: .busy)
        }
        let result = await runInternal(config: config)
        await ProbeGate.shared.release("dnsleak")
        return result
    }

    private static func runInternal(
        config: DNSLeakProbeConfig) async
        -> DNSLeakProbeResult {
        let started = Date()
        var result = DNSLeakProbeResult(status: .failed)
        result.serviceDescription = config.usesCustomService
            ? "自定义探测域名" : "bash.ws"
        func finish(_ status: ProbeStatus)
            -> DNSLeakProbeResult {
            result.status = status
            result.elapsedMs = Int(
                Date().timeIntervalSince(started) * 1000)
            result.finishedAt = Date()
            return result
        }
        #if !canImport(Darwin)
        result.failureReason = "本平台不支持 DNS 泄漏探测"
        return finish(.failed)
        #else
        // 1) id：自定义服务本地生成；bash.ws 先向服务
        //    取，取不到则本地生成（该服务接受任意 id，
        //    多个开源客户端即如此），详情不冒充来源。
        let probeID: String
        let triggerDomain: String
        if config.usesCustomService {
            probeID = randomHexID()
            triggerDomain = (config.customTriggerDomain ?? "")
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
        } else {
            triggerDomain = "bash.ws"
            if let fetched = await fetchText(
                url: URL(string: "https://bash.ws/id")!),
               isValidProbeID(fetched) {
                probeID = fetched
            } else if Task.isCancelled {
                return finish(.cancelled)
            } else {
                probeID = randomHexID()
            }
        }

        // 2) 触发：<i>.<id>.<domain> 经系统解析器查询。
        //    结果（成功/NXDOMAIN）不重要，查询到达权威
        //    服务器才是观测点。并发封顶，取消后不再等
        //    （已发出的 getaddrinfo 线程自行结束）。
        let count = min(max(config.probeCount, 1), 20)
        result.triggerCount = count
        // 触发等待 12 秒封顶：DNS 黑洞时 getaddrinfo
        // 可能久等，超时后直接去拉结果（无观测即如实
        // 无法判定），不把一键诊断拖死。
        let names = (0..<count).map {
            "\($0).\(probeID).\(triggerDomain)"
        }
        _ = await ProbeRace.withTimeout(seconds: 12) {
            await triggerLookups(names: names)
            return true
        }
        if Task.isCancelled { return finish(.cancelled) }

        // 3) 拉结果：权威记录有延迟，最多拉 3 次。
        let resultURL: URL?
        if config.usesCustomService {
            let template = (config.customResultURLTemplate
                ?? "").trimmingCharacters(in: .whitespaces)
            resultURL = URL(string: template.replacingOccurrences(
                of: "{id}", with: probeID))
        } else {
            resultURL = URL(string:
                "https://bash.ws/dnsleak/test/\(probeID)?json")
        }
        guard let resultURL,
              resultURL.scheme == "https"
                || resultURL.scheme == "http" else {
            result.failureReason = "结果 URL 模板不合法"
            return finish(.failed)
        }
        var observed: [ObservedResolver] = []
        var fetchedAny = false
        for attempt in 0..<3 {
            if Task.isCancelled { return finish(.cancelled) }
            if attempt > 0 {
                try? await Task.sleep(
                    nanoseconds: 2_000_000_000)
            } else {
                // 给解析链路留出到达权威的时间。
                try? await Task.sleep(
                    nanoseconds: 1_500_000_000)
            }
            if Task.isCancelled { return finish(.cancelled) }
            guard let data = await fetchData(url: resultURL)
            else { continue }
            fetchedAny = true
            observed = parseResult(data)
            if !observed.isEmpty { break }
        }
        if Task.isCancelled { return finish(.cancelled) }
        guard fetchedAny else {
            result.failureReason =
                "无法获取泄漏测试结果（\(result.serviceDescription)"
                + " 结果接口无响应）"
            OrbitLog.warn(.dns, "DNS 泄漏探测：结果接口无响应")
            return finish(.failed)
        }
        result.observed = observed
        result.assessment = DNSLeakChecker.assess(
            observed: observed,
            expectedResolvers: config.expectedResolvers,
            expectedProviderKeywords:
                config.expectedProviderKeywords,
            knownLocalResolvers: config.knownLocalResolvers,
            expectedCountryName: config.expectedCountryName,
            expectedExactMatch: config.expectedExactMatch)
        OrbitLog.info(
            .dns,
            "DNS 泄漏探测完成：观测解析器 "
            + "\(observed.count) 个（"
            + observed.map { ProbeLog.maskedIP($0.ip) }
                .joined(separator: ", ")
            + "），判定 "
            + (result.assessment?.verdict.rawValue ?? "未知"))
        return finish(.measured)
        #endif
    }

    // MARK: 纯逻辑

    /// 解析 bash.ws 格式结果 JSON（自定义服务同格式）。
    /// 只取 type=dns 条目，去重、封顶；字段缺失容忍。
    public static func parseResult(_ data: Data)
        -> [ObservedResolver] {
        guard let raw = try? JSONSerialization
                .jsonObject(with: data),
              let entries = raw as? [[String: Any]]
        else { return [] }
        var seen: Set<String> = []
        var observed: [ObservedResolver] = []
        for entry in entries {
            guard (entry["type"] as? String) == "dns",
                  let ip = entry["ip"] as? String,
                  !ip.isEmpty, !seen.contains(ip)
            else { continue }
            seen.insert(ip)
            observed.append(ObservedResolver(
                ip: ip,
                countryName: (entry["country_name"]
                    as? String)
                    ?? (entry["country"] as? String),
                asn: entry["asn"] as? String))
            if observed.count >= maxObserved { break }
        }
        return observed
    }

    public static func isValidProbeID(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(
            in: .whitespacesAndNewlines)
        return (8...64).contains(trimmed.count)
            && trimmed.allSatisfy {
                $0.isLetter || $0.isNumber || $0 == "-"
            }
    }

    static func randomHexID() -> String {
        var rng = SystemRandomNumberGenerator()
        let digits: [Character] = Array("0123456789abcdef")
        return (0..<16).map { _ in
            let byte = UInt8.random(in: 0...255, using: &rng)
            return String([digits[Int(byte >> 4)],
                           digits[Int(byte & 0x0F)]])
        }.joined()
    }

    /// 已知公共 DNS 服务商：上游 IP/主机 → ASN 关键词。
    /// anycast 上游的出口解析器 IP 与配置 IP 不同，
    /// 靠 ASN 归属判定是否走了预期服务商。
    static let knownProviders: [(match: [String],
                                 keyword: String)] = [
        (["1.1.1.1", "1.0.0.1", "cloudflare"], "cloudflare"),
        (["8.8.8.8", "8.8.4.4", "dns.google"], "google"),
        (["9.9.9.9", "149.112.112.112", "quad9"], "quad9"),
        (["223.5.5.5", "223.6.6.6", "alidns", "alibaba"],
         "alibaba"),
        (["119.29.29.29", "doh.pub", "tencent"], "tencent"),
        (["114.114.114.114"], "114dns"),
        (["94.140.14.14", "94.140.15.15", "adguard"],
         "adguard"),
        (["208.67.222.222", "208.67.220.220", "opendns"],
         "opendns"),
        (["dns.nextdns.io", "nextdns"], "nextdns"),
    ]

    /// 从上游描述（IP 或主机名）提取预期解析器 IP 与
    /// 服务商关键词，喂 DNSLeakProbeConfig。
    public static func expectations(
        upstreamDescriptions: [String])
        -> (resolverIPs: [String], providerKeywords: [String])
    {
        var ips: [String] = []
        var keywords: [String] = []
        for description in upstreamDescriptions {
            let lowered = description.lowercased()
            if isIPLiteral(lowered), !ips.contains(lowered) {
                ips.append(lowered)
            }
            for provider in knownProviders
            where provider.match.contains(where: {
                lowered.contains($0)
            }) {
                if !keywords.contains(provider.keyword) {
                    keywords.append(provider.keyword)
                }
            }
        }
        return (ips, keywords)
    }

    static func isIPLiteral(_ text: String) -> Bool {
        if text.contains(":") { return true }  // IPv6 粗判
        let parts = text.split(separator: ".")
        return parts.count == 4 && parts.allSatisfy {
            UInt8($0) != nil
        }
    }

    /// ISO 国家码 → 英文国家名（与 bash.ws 的
    /// country_name 比对用；映射不到返回 nil）。
    public static func countryName(forCode code: String)
        -> String? {
        Locale(identifier: "en_US")
            .localizedString(forRegionCode: code.uppercased())
    }

    // MARK: 网络动作（Darwin）

    #if canImport(Darwin)
    /// 并发触发系统解析（getaddrinfo）。阻塞调用放
    /// detached 线程，信号量封顶并发；调用方以
    /// ProbeRace 封顶总等待，超时未返回的线程自行
    /// 结束不阻塞判定。
    private static func triggerLookups(names: [String]) async {
        let semaphore = DispatchSemaphore(
            value: triggerConcurrency)
        await withTaskGroup(of: Void.self) { group in
            for name in names {
                group.addTask {
                    await Task.detached(priority: .utility) {
                        semaphore.wait()
                        defer { semaphore.signal() }
                        var hints = addrinfo()
                        hints.ai_family = AF_UNSPEC
                        hints.ai_socktype = SOCK_STREAM
                        var info: UnsafeMutablePointer<
                            addrinfo>?
                        _ = getaddrinfo(name, nil, &hints,
                                        &info)
                        if let info { freeaddrinfo(info) }
                    }.value
                }
            }
            // 等全部触发完成（调用方竞速封顶）；已发
            // 查询不回收，系统超时后自行结束（无害）。
        }
    }

    /// 拉取小响应（≤64KB 流式封顶），失败返回 nil。
    private static func fetchData(url: URL) async -> Data? {
        var request = URLRequest(url: url)
        request.timeoutInterval = 10
        request.setValue("Orbit diagnostics",
                         forHTTPHeaderField: "User-Agent")
        let session = URLSession(configuration: .ephemeral)
        defer { session.finishTasksAndInvalidate() }
        do {
            let (bytes, response) = try await session.bytes(
                for: request)
            guard let http = response as? HTTPURLResponse,
                  (200..<300).contains(http.statusCode)
            else { return nil }
            var data = Data()
            for try await byte in bytes {
                data.append(byte)
                if data.count > maxResponseBytes {
                    return nil
                }
            }
            return data
        } catch {
            return nil
        }
    }

    private static func fetchText(url: URL) async -> String? {
        guard let data = await fetchData(url: url),
              data.count <= 256 else { return nil }
        return String(data: data, encoding: .utf8)?
            .trimmingCharacters(in: .whitespacesAndNewlines)
    }
    #endif
}
