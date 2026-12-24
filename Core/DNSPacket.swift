import Foundation

// MARK: - DNS 报文 / 配置 / Fake-IP 映射（纯逻辑，App / Tunnel / Tests 共享）
//
// 第三期 DNS 的可测部分：报文解析与构造、[General] DNS 相关键的解析、
// Fake-IP 域名↔假 IP 双向映射。真正的网络转发（UDP 上游 / DoH）在
// Tunnel/DNSService.swift；此处不做任何 I/O。

// MARK: DNS 常量

public enum DNSRecordType {
    public static let a: UInt16 = 1
    public static let ns: UInt16 = 2
    public static let cname: UInt16 = 5
    public static let soa: UInt16 = 6
    public static let ptr: UInt16 = 12
    public static let mx: UInt16 = 15
    public static let txt: UInt16 = 16
    public static let aaaa: UInt16 = 28
    public static let srv: UInt16 = 33
    public static let svcb: UInt16 = 64
    public static let https: UInt16 = 65
    public static let any: UInt16 = 255
}

/// 明文 DNS 上游 UDP 重发策略（Tunnel/DNSService 执行，
/// 常量放 Core 供 Tests 锁定）：无应答时首发后 1/2/4 秒
/// 各重发一次同一查询（同 ID），抗单包丢失/上游限速；
/// 到总截止仍无匹配应答判该上游超时，换列表下一个。
public enum DNSUpstreamPolicy {
    /// 无应答重发时刻（秒，相对首发）。
    public static let udpResendOffsets: [TimeInterval] = [1, 2, 4]
    /// 单个上游 UDP 查询总截止（秒，末次重发后留 2 秒）。
    public static let udpResponseDeadline: TimeInterval = 6
}

public enum DNSResponseCode {
    public static let noError: UInt8 = 0
    public static let formatError: UInt8 = 1
    public static let serverFailure: UInt8 = 2
    public static let nameError: UInt8 = 3      // NXDOMAIN
    public static let notImplemented: UInt8 = 4
    public static let refused: UInt8 = 5
}

public enum DNSPacketError: Error, CustomStringConvertible, Equatable {
    case tooShort(String)
    case badLabel(String)
    case badCompressionPointer(String)
    case truncated(String)

    public var description: String {
        switch self {
        case .tooShort(let m): return "DNS 报文过短：\(m)"
        case .badLabel(let m): return "DNS 标签非法：\(m)"
        case .badCompressionPointer(let m): return "DNS 压缩指针非法：\(m)"
        case .truncated(let m): return "DNS 报文截断：\(m)"
        }
    }
}

public struct DNSQuestion: Equatable {
    public let name: String        // 无尾点，如 "www.example.com"；根为 ""
    public let type: UInt16
    public let queryClass: UInt16  // 通常 1 (IN)
    public init(name: String, type: UInt16, queryClass: UInt16 = 1) {
        self.name = name; self.type = type; self.queryClass = queryClass
    }
}

public struct DNSRecord: Equatable {
    public let name: String
    public let type: UInt16
    public let recordClass: UInt16
    public let ttl: UInt32
    public let rdata: Data
    /// A 记录的 IPv4 字符串 / AAAA 记录的 IPv6 字符串，其它类型为 nil。
    public var ipString: String? {
        if type == DNSRecordType.a, rdata.count == 4 {
            return IPAddressFormat.string([UInt8](rdata))
        }
        if type == DNSRecordType.aaaa, rdata.count == 16 {
            return IPAddressFormat.string([UInt8](rdata))
        }
        return nil
    }
}

/// 解析后的 DNS 报文（头 + 问题段 + 应答段；权威/附加段只计数不解析，
/// 转发路径原样透传上游报文，不需要理解它们）。
public struct DNSMessage: Equatable {
    public let id: UInt16
    public let isResponse: Bool
    public let opcode: UInt8
    public let authoritativeAnswer: Bool
    public let truncated: Bool
    public let recursionDesired: Bool
    public let recursionAvailable: Bool
    public let responseCode: UInt8
    public let questions: [DNSQuestion]
    public let answers: [DNSRecord]
    public let authorityCount: Int
    public let additionalCount: Int
}

public enum DNSPacket {

    // MARK: 解析

    public static func parse(_ data: Data) throws -> DNSMessage {
        let b = [UInt8](data)
        guard b.count >= 12 else { throw DNSPacketError.tooShort("\(b.count) 字节") }
        func u16(_ offset: Int) -> UInt16 { UInt16(b[offset]) << 8 | UInt16(b[offset + 1]) }
        let flags = u16(2)
        let qdCount = Int(u16(4)), anCount = Int(u16(6))
        let nsCount = Int(u16(8)), arCount = Int(u16(10))

        var offset = 12
        var questions: [DNSQuestion] = []
        for _ in 0..<qdCount {
            let (name, next) = try decodeName(b, at: offset)
            offset = next
            guard offset + 4 <= b.count else {
                throw DNSPacketError.truncated("问题段 type/class")
            }
            questions.append(DNSQuestion(name: name,
                                         type: u16(offset),
                                         queryClass: u16(offset + 2)))
            offset += 4
        }
        var answers: [DNSRecord] = []
        for _ in 0..<anCount {
            let (name, next) = try decodeName(b, at: offset)
            offset = next
            guard offset + 10 <= b.count else {
                throw DNSPacketError.truncated("应答段固定字段")
            }
            let type = u16(offset)
            let recordClass = u16(offset + 2)
            let ttl = UInt32(u16(offset + 4)) << 16 | UInt32(u16(offset + 6))
            let rdLength = Int(u16(offset + 8))
            offset += 10
            guard offset + rdLength <= b.count else {
                throw DNSPacketError.truncated("应答段 rdata")
            }
            answers.append(DNSRecord(name: name, type: type,
                                     recordClass: recordClass, ttl: ttl,
                                     rdata: Data(b[offset..<(offset + rdLength)])))
            offset += rdLength
        }
        return DNSMessage(
            id: u16(0),
            isResponse: flags & 0x8000 != 0,
            opcode: UInt8((flags >> 11) & 0x0F),
            authoritativeAnswer: flags & 0x0400 != 0,
            truncated: flags & 0x0200 != 0,
            recursionDesired: flags & 0x0100 != 0,
            recursionAvailable: flags & 0x0080 != 0,
            responseCode: UInt8(flags & 0x000F),
            questions: questions,
            answers: answers,
            authorityCount: nsCount,
            additionalCount: arCount)
    }

    /// 解码域名（支持压缩指针）。返回域名与「紧随其后」的偏移：
    /// 出现指针时，后续偏移是第一个指针之后的位置（RFC 1035 §4.1.4）。
    /// 防指针环：跳转次数上限 + 指针必须指向更靠前的位置。
    static func decodeName(_ b: [UInt8], at start: Int) throws -> (name: String, next: Int) {
        var labels: [String] = []
        var offset = start
        var nextAfterName: Int?
        var jumps = 0
        while true {
            guard offset < b.count else {
                throw DNSPacketError.truncated("域名标签越界")
            }
            let length = b[offset]
            if length == 0 {
                if nextAfterName == nil { nextAfterName = offset + 1 }
                break
            }
            if length & 0xC0 == 0xC0 {
                guard offset + 1 < b.count else {
                    throw DNSPacketError.truncated("压缩指针截断")
                }
                let pointer = Int(length & 0x3F) << 8 | Int(b[offset + 1])
                if nextAfterName == nil { nextAfterName = offset + 2 }
                // 指针必须回指（严格小于当前偏移）以杜绝环路。
                guard pointer < offset else {
                    throw DNSPacketError.badCompressionPointer(
                        "指针 \(pointer) 未回指（当前 \(offset)）")
                }
                jumps += 1
                guard jumps <= 16 else {
                    throw DNSPacketError.badCompressionPointer("指针跳转过多")
                }
                offset = pointer
                continue
            }
            guard length & 0xC0 == 0 else {
                throw DNSPacketError.badLabel("保留标签类型 \(length >> 6)")
            }
            let labelStart = offset + 1
            let labelEnd = labelStart + Int(length)
            guard labelEnd <= b.count else {
                throw DNSPacketError.truncated("标签内容越界")
            }
            labels.append(String(decoding: b[labelStart..<labelEnd], as: UTF8.self))
            offset = labelEnd
        }
        return (labels.joined(separator: "."), nextAfterName ?? offset)
    }

    /// 编码域名为标签序列（不压缩）。空名/根编码为单个 0。
    public static func encodeName(_ name: String) throws -> Data {
        var trimmed = name
        if trimmed.hasSuffix(".") { trimmed = String(trimmed.dropLast()) }
        if trimmed.isEmpty { return Data([0]) }
        var out = Data()
        for label in trimmed.split(separator: ".", omittingEmptySubsequences: false) {
            let bytes = [UInt8](label.utf8)
            guard !bytes.isEmpty, bytes.count <= 63 else {
                throw DNSPacketError.badLabel("标签长度非法：\(label)")
            }
            out.append(UInt8(bytes.count))
            out += Data(bytes)
        }
        out.append(0)
        guard out.count <= 255 else {
            throw DNSPacketError.badLabel("域名总长超限：\(name)")
        }
        return out
    }

    // MARK: 构造

    /// 构造一个标准递归查询（测试与工具用；转发路径透传原始报文）。
    public static func makeQuery(id: UInt16, name: String, type: UInt16,
                                 recursionDesired: Bool = true) throws -> Data {
        var out = Data()
        out += u16Bytes(id)
        out += u16Bytes(recursionDesired ? 0x0100 : 0)
        out += u16Bytes(1)   // QDCOUNT
        out += u16Bytes(0)   // ANCOUNT
        out += u16Bytes(0)   // NSCOUNT
        out += u16Bytes(0)   // ARCOUNT
        out += try encodeName(name)
        out += u16Bytes(type)
        out += u16Bytes(1)   // CLASS IN
        return out
    }

    /// 依据查询报文构造错误响应（NXDOMAIN / REFUSED / SERVFAIL…）：
    /// 保留 ID、opcode、RD 与问题段，QR=1、RA=1，无应答记录。
    /// 查询报文无法解析时抛错（调用方应直接丢弃该包）。
    public static func makeErrorResponse(query: Data, responseCode: UInt8) throws -> Data {
        let message = try parse(query)
        return try makeResponse(query: query, message: message,
                                responseCode: responseCode, answers: [])
    }

    /// 依据查询构造 NOERROR 空应答（NODATA）：
    /// Fake-IP 模式下对 AAAA / HTTPS / SVCB 查询用，迫使客户端走 IPv4
    /// 假 IP，避免真实 IPv6 / IP hint 绕过规则分流。
    public static func makeEmptyResponse(query: Data) throws -> Data {
        let message = try parse(query)
        return try makeResponse(query: query, message: message,
                                responseCode: DNSResponseCode.noError, answers: [])
    }

    /// 依据查询构造 Fake-IP A 记录应答：一条 A 记录指向假 IP。
    /// TTL 取较小值（默认 60s）：映射在池中长期保留，但客户端缓存过期后
    /// 重新查询仍会拿到同一假 IP（池内稳定分配），不会漂移。
    public static func makeFakeIPResponse(query: Data, fakeIPv4: [UInt8],
                                          ttl: UInt32 = 60) throws -> Data {
        guard fakeIPv4.count == 4 else {
            throw DNSPacketError.badLabel("Fake-IP 必须是 IPv4 地址")
        }
        let message = try parse(query)
        guard let question = message.questions.first else {
            throw DNSPacketError.tooShort("查询无问题段")
        }
        let answer = DNSRecord(name: question.name, type: DNSRecordType.a,
                               recordClass: question.queryClass, ttl: ttl,
                               rdata: Data(fakeIPv4))
        return try makeResponse(query: query, message: message,
                                responseCode: DNSResponseCode.noError,
                                answers: [answer])
    }

    /// 通用响应构造：问题段从原查询逐字复制（保留大小写与 EDNS 前的
    /// 原始编码；附加段不复制——我们不处理 EDNS，响应不带 OPT 是合法的，
    /// 客户端会按普通 DNS 处理）。应答名用压缩指针指回问题名（偏移 12）。
    private static func makeResponse(query: Data, message: DNSMessage,
                                     responseCode: UInt8,
                                     answers: [DNSRecord]) throws -> Data {
        // 定位问题段在原报文中的字节范围：从 12 起逐个跳过问题。
        let b = [UInt8](query)
        var offset = 12
        for _ in message.questions {
            let (_, next) = try decodeName(b, at: offset)
            offset = next + 4   // type + class
            guard offset <= b.count else {
                throw DNSPacketError.truncated("问题段越界")
            }
        }
        let questionBytes = Data(b[12..<offset])

        var flags: UInt16 = 0x8000                    // QR=1
        flags |= UInt16(message.opcode) << 11
        if message.recursionDesired { flags |= 0x0100 }
        flags |= 0x0080                               // RA=1（我们提供递归服务）
        flags |= UInt16(responseCode & 0x0F)

        var out = Data()
        out += u16Bytes(message.id)
        out += u16Bytes(flags)
        // 计数为 u16：异常多问题/应答（脚本或上游
        // 构造）不得让 UInt16(count) 陷阱崩隧道。
        guard message.questions.count <= 0xFFFF,
              answers.count <= 0xFFFF else {
            throw DNSPacketError.truncated(
                "问题/应答数超过 u16 上限")
        }
        out += u16Bytes(UInt16(message.questions.count))
        out += u16Bytes(UInt16(answers.count))
        out += u16Bytes(0)   // NSCOUNT
        out += u16Bytes(0)   // ARCOUNT
        out += questionBytes
        for answer in answers {
            // 应答名与问题名相同（本项目构造的应答恒如此）时用指针，
            // 否则完整编码，避免错误压缩。
            if answer.name == message.questions.first?.name {
                out += Data([0xC0, 0x0C])
            } else {
                out += try encodeName(answer.name)
            }
            out += u16Bytes(answer.type)
            out += u16Bytes(answer.recordClass)
            out += u16Bytes(UInt16(answer.ttl >> 16))
            out += u16Bytes(UInt16(answer.ttl & 0xFFFF))
            guard answer.rdata.count <= 0xFFFF else {
                throw DNSPacketError.truncated(
                    "应答 rdata 超过 u16 上限")
            }
            out += u16Bytes(UInt16(answer.rdata.count))
            out += answer.rdata
        }
        return out
    }

    /// [Host] 固定 IP 应答：A 查询配 IPv4、AAAA 配 IPv6 时返回一条
    /// 地址记录；类型不匹配返回 NODATA（NOERROR 空应答）。
    public static func makeAddressResponse(query: Data, ip: String,
                                           ttl: UInt32 = 60) throws -> Data {
        try makeAddressResponse(query: query, ips: [ip], ttl: ttl)
    }

    /// [Host] 多地址应答：按查询类型过滤 v4/v6，匹配的全部
    /// 作为应答记录（手册多地址语义）；无一匹配返回 NODATA；
    /// 任一地址无效整体抛错（配置错误不静默丢弃）。
    public static func makeAddressResponse(query: Data, ips: [String],
                                           ttl: UInt32 = 60) throws -> Data {
        let message = try parse(query)
        guard let question = message.questions.first else {
            throw DNSPacketError.tooShort("查询无问题段")
        }
        var answers: [DNSRecord] = []
        for ip in ips {
            guard let bytes = IPAddressFormat.bytes(ip) else {
                throw DNSPacketError.badLabel("固定 IP 无效：\(ip)")
            }
            let matches = (question.type == DNSRecordType.a
                           && bytes.count == 4)
                || (question.type == DNSRecordType.aaaa
                    && bytes.count == 16)
            if matches {
                answers.append(DNSRecord(
                    name: question.name, type: question.type,
                    recordClass: question.queryClass, ttl: ttl,
                    rdata: Data(bytes)))
            }
        }
        return try makeResponse(query: query, message: message,
                                responseCode: DNSResponseCode.noError,
                                answers: answers)
    }

    /// 以原查询为模板换问题名（[Host] 别名解析用）：保留 ID、flags、
    /// 问题类型/类与附加段（EDNS），只替换第一个问题名。
    public static func makeQueryLike(_ query: Data, name: String) throws -> Data {
        let message = try parse(query)
        guard let question = message.questions.first else {
            throw DNSPacketError.tooShort("查询无问题段")
        }
        let b = [UInt8](query)
        let (_, afterName) = try decodeName(b, at: 12)
        let tailStart = afterName + 4
        guard tailStart <= b.count else {
            throw DNSPacketError.truncated("问题段越界")
        }
        var out = Data(b[0..<12])
        out += try encodeName(name)
        out += u16Bytes(question.type)
        out += u16Bytes(question.queryClass)
        out += Data(b[tailStart...])
        return out
    }

    /// 问题段字节范围（12..<end）：轻量跳名扫描，
    /// 不解码域名/不整包拷贝（缓存命中与判别串热路径；
    /// 此前 replacingQuestion 双 parse + 两次整包
    /// [UInt8] 拷贝）。校验口径与 parse 的问题段一致：
    /// QDCOUNT>0、标签/指针不越界、指针回指。
    static func questionSectionRange(
        _ data: Data) throws -> Range<Int> {
        try data.withUnsafeBytes { raw in
            let b = raw.bindMemory(to: UInt8.self)
            guard b.count >= 12 else {
                throw DNSPacketError.tooShort(
                    "\(b.count) 字节")
            }
            let qdCount = Int(b[4]) << 8 | Int(b[5])
            guard qdCount > 0 else {
                throw DNSPacketError.tooShort("报文无问题段")
            }
            var offset = 12
            for _ in 0..<qdCount {
                // 跳过一个域名（标签链或压缩指针）。
                while true {
                    guard offset < b.count else {
                        throw DNSPacketError.truncated(
                            "域名标签越界")
                    }
                    let length = b[offset]
                    if length == 0 {
                        offset += 1
                        break
                    }
                    if length & 0xC0 == 0xC0 {
                        guard offset + 1 < b.count else {
                            throw DNSPacketError.truncated(
                                "压缩指针截断")
                        }
                        let pointer = Int(length & 0x3F) << 8
                            | Int(b[offset + 1])
                        guard pointer < offset else {
                            throw DNSPacketError
                                .badCompressionPointer(
                                    "指针 \(pointer) 未回指")
                        }
                        offset += 2
                        break
                    }
                    guard length & 0xC0 == 0 else {
                        throw DNSPacketError.badLabel(
                            "保留标签类型 \(length >> 6)")
                    }
                    offset += 1 + Int(length)
                    guard offset <= b.count else {
                        throw DNSPacketError.truncated(
                            "标签内容越界")
                    }
                }
                offset += 4   // type + class
                guard offset <= b.count else {
                    throw DNSPacketError.truncated("问题段越界")
                }
            }
            return 12..<offset
        }
    }

    /// 把上游响应（别名查询结果）的问题段换回原查询问题段，
    /// 使客户端看到的问题名与自己发出的一致。应答名压缩指针仍指
    /// 偏移 12（问题名位置不变），RDATA 不受影响。
    /// 问题段逐字相同（常见：同名同类型同 class）时
    /// 原样返回响应，零拷贝。
    public static func replacingQuestion(in response: Data,
                                         withQuery query: Data) throws -> Data {
        let responseRange = try questionSectionRange(response)
        let queryRange = try questionSectionRange(query)
        let rBase = response.startIndex
        let qBase = query.startIndex
        let responseSlice = (rBase + responseRange.lowerBound)..<(rBase + responseRange.upperBound)
        let querySlice = (qBase + queryRange.lowerBound)..<(qBase + queryRange.upperBound)
        let responseQuestion = response[responseSlice]
        let queryQuestion = query[querySlice]
        if responseQuestion == queryQuestion,
           response[rBase + 4] == query[qBase + 4],
           response[rBase + 5] == query[qBase + 5] {
            return response
        }
        var out = Data()
        out.reserveCapacity(
            12 + queryRange.count
                + (response.count - responseRange.upperBound))
        out.append(response[rBase..<(rBase + 12)])
        // QDCOUNT 以原查询为准（通常同为 1）。
        out[out.startIndex + 4] = query[qBase + 4]
        out[out.startIndex + 5] = query[qBase + 5]
        out.append(queryQuestion)
        out.append(response[
            (rBase + responseRange.upperBound)...])
        return out
    }

    // MARK: TCP 传输（TC 截断回退，RFC 1035 §4.2.2）

    /// 报文 TC（truncated）位是否为 1：UDP 响应被截断，需 TCP 重查。
    public static func isTruncated(_ data: Data) -> Bool {
        let b = [UInt8](data.prefix(4))
        guard b.count >= 4 else { return false }
        return b[2] & 0x02 != 0
    }

    /// DNS over TCP 帧：2 字节大端长度前缀 + 报文。
    public static func tcpFramed(_ message: Data) -> Data {
        var out = u16Bytes(UInt16(min(message.count, 0xFFFF)))
        out += message.prefix(0xFFFF)
        return out
    }

    /// 从 TCP 字节流缓冲中提取一条完整报文；不足返回 nil（继续收），
    /// 长度字段为 0 视为畸形返回空 Data（调用方应断开）。
    public static func extractTCPMessage(
        from buffer: Data) -> (message: Data, consumed: Int)? {
        guard buffer.count >= 2 else { return nil }
        let b = [UInt8](buffer.prefix(2))
        let length = Int(b[0]) << 8 | Int(b[1])
        if length == 0 { return (Data(), 2) }
        guard buffer.count >= 2 + length else { return nil }
        let start = buffer.startIndex
        let lower = buffer.index(start, offsetBy: 2)
        let upper = buffer.index(start, offsetBy: 2 + length)
        let message = Data(buffer[lower..<upper])
        return (message, 2 + length)
    }

    private static func u16Bytes(_ value: UInt16) -> Data {
        Data([UInt8(value >> 8), UInt8(value & 0xFF)])
    }
}

// MARK: - [General] DNS 配置解析

/// 一个上游 DNS 服务器端点（dns-server 列表的一项）。
public struct DNSServerEndpoint: Equatable {
    public let host: String   // IP 字面量或域名（域名需系统解析，见 DNSService 注释）
    public let port: UInt16
    public init(host: String, port: UInt16 = 53) {
        self.host = host; self.port = port
    }
}

/// 从 Profile.general 解析出的 DNS 配置。
///
/// 识别的键（键名大小写不敏感，Surge 风格）：
/// - dns-server：逗号分隔的上游列表，支持 `8.8.8.8`、`8.8.8.8:5353`、
///   `[2001:4860:4860::8888]`、`[2001:db8::1]:5353`；`system` 表示用系统
///   DNS——扩展内无法直接查询「系统解析器」且 NEDNSSettings 已被我们接管，
///   故忽略该项并在注释/日志中说明（见 DNSService）。
/// - encrypted-dns-server：DoH URL（https://…/dns-query），RFC 8484。
/// - fake-ip：true/false 开关（默认关）。开启后才启用 Fake-IP，
///   避免与现有「系统代理 + 真实解析」路径冲突（见 PacketTunnelProvider）。
/// - fake-ip-range：假 IP 网段，如 198.18.0.1/16（默认即此值）。
extension DNSPacket {
    /// 缓存键判别串：qclass + CD 位 + EDNS DO 位。
    /// 同域名同 qtype 但 DO=1（要 DNSSEC 记录）/
    /// CD=1 / 非 IN class 的应答内容不同，旧缓存键
    /// 只含域名+qtype 会串答。畸形报文回退 "malformed"
    /// （不与正常查询共享缓存条目）。
    public static func cacheDiscriminator(query: Data) -> String {
        // 轻量扫描：问题段范围 + 头字节 + OPT 标志，
        // 不整包拷贝/不完整 parse（每查询调用）。
        guard query.count >= 12,
              let range = try? questionSectionRange(query)
        else { return "malformed" }
        let base = query.startIndex
        // 单问题时 class 在问题段尾部；多问题（极
        // 罕见）回退完整 parse 取首问题 class。
        let qdCount = Int(query[base + 4]) << 8
            | Int(query[base + 5])
        let queryClass: Int
        if qdCount == 1 {
            queryClass = Int(
                query[base + range.upperBound - 2]) << 8
                | Int(query[base + range.upperBound - 1])
        } else if let first = (try? parse(query))?
            .questions.first {
            queryClass = Int(first.queryClass)
        } else {
            return "malformed"
        }
        let cd = query[base + 3] & 0x10 != 0
        var dnssecOK = false
        if let records = recordRanges(query) {
            let arCount = Int(query[base + 10]) << 8
                | Int(query[base + 11])
            for record in records.suffix(max(0, arCount))
            where record.type == 41 {
                // OPT TTL 低 16 位为扩展标志，DO 是 0x8000。
                let flags = Int(
                    query[base + record.ttlOffset + 2]) << 8
                    | Int(query[base + record.ttlOffset + 3])
                dnssecOK = flags & 0x8000 != 0
            }
        }
        return "class\(queryClass)"
            + (cd ? "|cd" : "") + (dnssecOK ? "|do" : "")
    }

    /// 响应答案段最小 TTL（秒）；无答案/解析失败 nil。
    public static func minTTL(_ data: Data) -> Int? {
        let bytes = [UInt8](data)
        guard bytes.count >= 12 else { return nil }
        let qd = Int(bytes[4]) << 8 | Int(bytes[5])
        let an = Int(bytes[6]) << 8 | Int(bytes[7])
        guard an > 0 else { return nil }
        var offset = 12
        func skipName() -> Bool {
            while offset < bytes.count {
                let len = Int(bytes[offset])
                if len == 0 { offset += 1; return true }
                if len & 0xC0 == 0xC0 { offset += 2; return true }
                offset += 1 + len
            }
            return false
        }
        for _ in 0..<qd {
            guard skipName(), offset + 4 <= bytes.count else { return nil }
            offset += 4
        }
        var result: Int?
        for _ in 0..<an {
            guard skipName(), offset + 10 <= bytes.count else { break }
            let ttl = Int(bytes[offset + 4]) << 24
                | Int(bytes[offset + 5]) << 16
                | Int(bytes[offset + 6]) << 8 | Int(bytes[offset + 7])
            let rdlen = Int(bytes[offset + 8]) << 8 | Int(bytes[offset + 9])
            result = min(result ?? ttl, ttl)
            offset += 10 + rdlen
        }
        return result
    }
}

extension DNSPacket {
    /// 记录段遍历：返回每条资源记录的
    /// (起始偏移, type, ttl偏移, rdata范围, 结束偏移)。
    /// 畸形/越界返回 nil。计数有界（报文 ≤64KiB
    /// 由调用方保证，此处再钳制记录数）。
    static func recordRanges(_ bytes: [UInt8])
        -> [(start: Int, type: UInt16, ttlOffset: Int,
             rdata: Range<Int>, end: Int)]? {
        bytes.withUnsafeBufferPointer { recordRanges($0) }
    }

    /// Data 版（零拷贝，缓存命中 TTL 递减等热路径用）。
    static func recordRanges(_ data: Data)
        -> [(start: Int, type: UInt16, ttlOffset: Int,
             rdata: Range<Int>, end: Int)]? {
        data.withUnsafeBytes {
            recordRanges($0.bindMemory(to: UInt8.self))
        }
    }

    private static func recordRanges(
        _ bytes: UnsafeBufferPointer<UInt8>)
        -> [(start: Int, type: UInt16, ttlOffset: Int,
             rdata: Range<Int>, end: Int)]? {
        guard bytes.count >= 12, bytes.count <= 65535
        else { return nil }
        func u16(_ offset: Int) -> Int {
            Int(bytes[offset]) << 8 | Int(bytes[offset + 1])
        }
        let qd = u16(4), total = u16(6) + u16(8) + u16(10)
        guard qd <= 16, total <= 1024 else { return nil }
        var offset = 12
        func skipName() -> Bool {
            var hops = 0
            while offset < bytes.count {
                let len = Int(bytes[offset])
                if len == 0 { offset += 1; return true }
                if len & 0xC0 == 0xC0 {
                    guard offset + 1 < bytes.count
                    else { return false }
                    offset += 2
                    return true
                }
                guard len & 0xC0 == 0 else { return false }
                offset += 1 + len
                hops += 1
                guard hops <= 128 else { return false }
            }
            return false
        }
        for _ in 0..<qd {
            guard skipName(), offset + 4 <= bytes.count
            else { return nil }
            offset += 4
        }
        var records: [(start: Int, type: UInt16,
                       ttlOffset: Int, rdata: Range<Int>,
                       end: Int)] = []
        for _ in 0..<total {
            let start = offset
            guard skipName(), offset + 10 <= bytes.count
            else { return nil }
            let type = UInt16(u16(offset))
            let rdlen = u16(offset + 8)
            let rdataStart = offset + 10
            guard rdataStart + rdlen <= bytes.count
            else { return nil }
            records.append((
                start: start, type: type,
                ttlOffset: offset + 4,
                rdata: rdataStart..<(rdataStart + rdlen),
                end: rdataStart + rdlen))
            offset = rdataStart + rdlen
        }
        return records
    }

    /// rewrite-ttl：把应答/权威/附加段所有资源
    /// 记录 TTL 改为指定值（OPT 的 TTL 是 EDNS
    /// 标志位，不改）。畸形报文返回 nil。
    public static func rewritingTTL(_ data: Data,
                                    ttl: UInt32) -> Data? {
        var bytes = [UInt8](data)
        guard let records = recordRanges(bytes)
        else { return nil }
        for record in records where record.type != 41 {
            bytes[record.ttlOffset] = UInt8(ttl >> 24)
            bytes[record.ttlOffset + 1] =
                UInt8((ttl >> 16) & 0xFF)
            bytes[record.ttlOffset + 2] =
                UInt8((ttl >> 8) & 0xFF)
            bytes[record.ttlOffset + 3] =
                UInt8(ttl & 0xFF)
        }
        return Data(bytes)
    }

    /// client-subnet / remove-client-subnet：
    /// subnet 非 nil 时在查询 EDNS OPT 中写入
    /// ECS 选项（RFC 7871，替换已有 ECS）；
    /// subnet 为 nil 时仅删除已有 ECS（保留 OPT
    /// 及其它选项）。无 OPT 且需写入时追加
    /// OPT（UDP 1232）。子网非法/报文畸形返回 nil。
    public static func applyingClientSubnet(
        _ query: Data, subnet: String?) -> Data? {
        let bytes = [UInt8](query)
        guard let records = recordRanges(bytes)
        else { return nil }
        // 构造 ECS 选项字节（删除模式为 nil）。
        var ecsOption: [UInt8]?
        if let subnet {
            let parts = subnet.split(
                separator: "/", maxSplits: 1).map(String.init)
            guard let address = IPAddressFormat
                    .bytes(parts[0]),
                  address.count == 4 || address.count == 16
            else { return nil }
            let maxPrefix = address.count * 8
            let prefix = parts.count == 2
                ? Int(parts[1]) : maxPrefix
            guard let prefix, prefix >= 0,
                  prefix <= maxPrefix else { return nil }
            let keptBytes = (prefix + 7) / 8
            var truncated = Array(address.prefix(keptBytes))
            // 前缀尾字节的非前缀位清零（RFC 7871）。
            if prefix % 8 != 0, !truncated.isEmpty {
                let mask = UInt8(0xFF << (8 - prefix % 8))
                truncated[truncated.count - 1] &= mask
            }
            let family: UInt16 = address.count == 4 ? 1 : 2
            let optionData: [UInt8] = [
                UInt8(family >> 8), UInt8(family & 0xFF),
                UInt8(prefix), 0,
            ] + truncated
            ecsOption = [0, 8,
                         UInt8(optionData.count >> 8),
                         UInt8(optionData.count & 0xFF)]
                + optionData
        }
        let arCount = Int(bytes[10]) << 8 | Int(bytes[11])
        // OPT 在附加段：记录表尾部 arCount 条中找。
        let additionalStart = records.count - arCount
        var optIndex: Int?
        if arCount > 0, additionalStart >= 0 {
            for index in additionalStart..<records.count
            where records[index].type == 41 {
                optIndex = index
                break
            }
        }
        guard let optIndex else {
            // 无 OPT：删除模式原样返回；写入模式追加。
            guard let ecsOption else { return query }
            var out = bytes
            out[10] = UInt8((arCount + 1) >> 8)
            out[11] = UInt8((arCount + 1) & 0xFF)
            out += [0, 0, 41, 0x04, 0xD0, 0, 0, 0, 0,
                    UInt8(ecsOption.count >> 8),
                    UInt8(ecsOption.count & 0xFF)]
            out += ecsOption
            guard out.count <= 4096 else { return nil }
            return Data(out)
        }
        let opt = records[optIndex]
        // 过滤 OPT rdata 中已有 ECS（code 8）选项。
        var keptOptions: [UInt8] = []
        var cursor = opt.rdata.lowerBound
        while cursor + 4 <= opt.rdata.upperBound {
            let code = Int(bytes[cursor]) << 8
                | Int(bytes[cursor + 1])
            let length = Int(bytes[cursor + 2]) << 8
                | Int(bytes[cursor + 3])
            guard cursor + 4 + length <= opt.rdata.upperBound
            else { return nil }
            if code != 8 {
                keptOptions += bytes[
                    cursor..<(cursor + 4 + length)]
            }
            cursor += 4 + length
        }
        if let ecsOption { keptOptions += ecsOption }
        // 重组：OPT 前段 + 新 OPT 头（保留原 class/
        // ttl 即 UDP 大小与 EDNS 标志）+ 选项 + OPT
        // 后段。OPT 名通常为根（1 字节），原样保留
        // 其名+type+class+ttl 共 (rdata-2-...) 前缀。
        let optHeader = bytes[opt.start..<(opt.rdata.lowerBound - 2)]
        var out: [UInt8] = []
        out += bytes[0..<opt.start]
        out += optHeader
        out += [UInt8(keptOptions.count >> 8),
                UInt8(keptOptions.count & 0xFF)]
        out += keptOptions
        out += bytes[opt.end...]
        guard out.count <= 4096 else { return nil }
        return Data(out)
    }
}

public struct DNSConfig {
    public var servers: [DNSServerEndpoint] = []
    public var dohURL: URL?
    /// encrypted-dns-server 可写多个 https DoH（逗号分隔），逐个尝试；
    /// dohURL 为第一个（兼容旧调用方）。quic/tls 形式暂不支持并记 issue。
    public var dohURLs: [URL] = []
    /// DoT 端点（tls://host[:853]）；DoQ（quic://）见 Rust DNS-over-QUIC。
    public var dotEndpoints: [(host: String, port: Int)] = []
    public var doqEndpoints: [(host: String, port: Int)] = []
    /// DoH3 端点（h3://host[:443]/path，经 Rust h3 核心，
    /// 真 HTTP/3 不降级 DoH/明文）。
    public var doh3Endpoints: [(host: String, port: Int, path: String)] = []
    /// tcp:// 明文 DNS-over-TCP 端点（encrypted-dns-server
    /// 里的 tcp:// 形式，手册语义为明文 TCP）。
    public var tcpServers: [DNSServerEndpoint] = []
    /// encrypted-dns-server=off（[SSID Setting] 覆盖常用）：
    /// 显式关闭加密 DNS，回落 dns-server 明文。
    public var encryptedDisabled: Bool = false
    /// always-real-ip 域名模式：Fake-IP 开启时这些域名仍真实解析。
    public var alwaysRealIPPatterns: [String] = []
    /// hijack-dns：true 或服务器列表；本实现 UDP/53 恒拦截，
    /// 该键仅作显式声明与 NEDNSSettings 触发，不改变拦截范围。
    public var hijackDNS: Bool = false
    public var fakeIPEnabled: Bool = false
    public var fakeIPRange: String = "198.18.0.1/16"
    /// 配置里是否显式出现了任一 DNS 相关键（决定 NEDNSSettings 是否
    /// 指向虚拟 DNS 地址，见 PacketTunnelProvider 的设计说明）。
    public var hasExplicitDNSSettings: Bool = false
    /// 是否显式配置了上游（dns-server / encrypted-dns-server 任一出现）。
    /// 显式配置却无可用上游时应 SERVFAIL，不静默降级到明文 8.8.8.8。
    public var upstreamConfigured: Bool = false
    /// dns-server 含 system：使用网络下发的解析器（隧道内由
    /// PacketTunnelProvider 捕获的系统 DNS 填充）。
    public var useSystemServers: Bool = false
    /// encrypted-dns-follow-outbound-mode：加密 DNS 跟随出站模式。
    public var encryptedFollowOutboundMode: Bool = false
    /// encrypted-dns-skip-cert-verification。
    public var encryptedSkipCertVerification: Bool = false
    /// allow-dns-svcb：默认 false 时 SVCB/HTTPS 查询不返回
    /// ECH 等提示（手册默认行为）。
    public var allowSVCB: Bool = false
    /// use-local-host-item-for-proxy：代理服务器域名优先用
    /// [Host] 映射（多地址随机选一）。
    public var useLocalHostItemForProxy: Bool = false
    /// hijack-dns 目标列表（ip[:port] 或 *[:port]）。
    public var hijackTargets: [String] = []
    /// 解析中遇到的问题（不中断，调用方记日志）。
    public var issues: [String] = []

    public init() {}

    public static func parse(general: [String: String]) -> DNSConfig {
        // general 的键大小写由配置作者决定，统一小写后查找。
        var lowered: [String: String] = [:]
        for (key, value) in general { lowered[key.lowercased()] = value }

        var config = DNSConfig()
        if let raw = lowered["dns-server"] {
            config.hasExplicitDNSSettings = true
            config.upstreamConfigured = true
            for item in raw.split(separator: ",") {
                let token = item.trimmingCharacters(in: .whitespaces)
                if token.isEmpty { continue }
                if token.lowercased() == "system"
                    || token.lowercased() == "local" {
                    config.useSystemServers = true
                    continue
                }
                if let endpoint = parseEndpoint(token) {
                    // 重复上游只留一份：逐个尝试时重复
                    // 项只会把超时翻倍。
                    if !config.servers.contains(where: {
                        $0.host.lowercased()
                            == endpoint.host.lowercased()
                            && $0.port == endpoint.port
                    }) {
                        config.servers.append(endpoint)
                    }
                } else {
                    config.issues.append("dns-server 项无法解析：\(token)")
                }
            }
        }
        if let raw = lowered["encrypted-dns-server"]?
            .trimmingCharacters(in: .whitespaces), !raw.isEmpty {
            config.hasExplicitDNSSettings = true
            if raw.lowercased() == "off" {
                config.encryptedDisabled = true
            } else {
                config.upstreamConfigured = true
                for item in raw.split(separator: ",") {
                    let token = item.trimmingCharacters(in: .whitespaces)
                    if token.isEmpty { continue }
                    let url = URL(string: token)
                    // URL.port 可为 0 或 >65535（如 tcp://h:99999）：
                    // 直接 UInt16(port) 转换会陷阱崩溃，逐项校验。
                    func validPort(_ fallback: Int) -> Int? {
                        let port = url?.port ?? fallback
                        return (1...65535).contains(port) ? port : nil
                    }
                    switch url?.scheme?.lowercased() {
                    case "https" where url?.host != nil
                            && validPort(443) != nil:
                        guard let url else { break }
                        // URL 内嵌凭据/fragment 不进配置：
                        // dohURLs 会经 LocalAPI /v1/dns 与
                        // 日志暴露，凭据须剥离并提示。
                        if url.user != nil
                            || url.password != nil
                            || url.fragment != nil {
                            config.issues.append(
                                "encrypted-dns-server DoH URL 含凭据/fragment，已剥离")
                            var components = URLComponents(
                                url: url,
                                resolvingAgainstBaseURL: false)
                            components?.user = nil
                            components?.password = nil
                            components?.fragment = nil
                            if let cleaned = components?.url {
                                config.dohURLs.append(cleaned)
                            }
                        } else {
                            config.dohURLs.append(url)
                        }
                    case "h3":
                        if let host = url?.host,
                           let port = validPort(443) {
                            let path = url.flatMap {
                                $0.path.isEmpty ? nil : $0.path
                            } ?? "/dns-query"
                            config.doh3Endpoints.append(
                                (host, port, path))
                        } else {
                            config.issues.append(
                                "encrypted-dns-server h3 项主机/端口无效：\(token)（已忽略）")
                        }
                    case "tls":
                        if let host = url?.host,
                           let port = validPort(853) {
                            config.dotEndpoints.append((host, port))
                        } else {
                            config.issues.append(
                                "encrypted-dns-server tls 项主机/端口无效：\(token)（已忽略）")
                        }
                    case "quic":
                        if let host = url?.host,
                           let port = validPort(853) {
                            config.doqEndpoints.append((host, port))
                        } else {
                            config.issues.append(
                                "encrypted-dns-server quic 项主机/端口无效：\(token)（已忽略）")
                        }
                    case "tcp":
                        if let host = url?.host,
                           let port = validPort(53) {
                            config.tcpServers.append(DNSServerEndpoint(
                                host: host, port: UInt16(port)))
                        } else {
                            config.issues.append(
                                "encrypted-dns-server tcp 项主机/端口无效：\(token)（已忽略）")
                        }
                    default:
                        config.issues.append(
                            "encrypted-dns-server 项无法解析（支持 https DoH / h3 DoH3 / tls DoT / quic DoQ / tcp 明文TCP / off）：\(token)（已忽略）")
                    }
                }
                config.dohURL = config.dohURLs.first
            }
        }
        if let raw = lowered["always-real-ip"] {
            config.hasExplicitDNSSettings = true
            config.alwaysRealIPPatterns = raw.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces).lowercased() }
                .filter { !$0.isEmpty }
        }
        if let raw = lowered["hijack-dns"]?
            .trimmingCharacters(in: .whitespaces), !raw.isEmpty {
            config.hasExplicitDNSSettings = true
            config.hijackDNS = !["false", "0", "no"]
                .contains(raw.lowercased())
            // 列表形：ip[:port] 或 *[:port] 逗号分隔。
            if config.hijackDNS,
               !["true", "1", "yes"].contains(raw.lowercased()) {
                config.hijackTargets = raw.split(separator: ",")
                    .map {
                        $0.trimmingCharacters(in: .whitespaces)
                    }
                    .filter { !$0.isEmpty }
            }
        }
        func boolValue(_ keys: [String]) -> Bool? {
            for key in keys {
                if let raw = lowered[key]?
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased() {
                    return ["true", "1", "yes"].contains(raw)
                }
            }
            return nil
        }
        if let v = boolValue(["encrypted-dns-follow-outbound-mode",
                              "doh-follow-outbound-mode"]) {
            config.encryptedFollowOutboundMode = v
            config.hasExplicitDNSSettings = true
        }
        if let v = boolValue(
            ["encrypted-dns-skip-cert-verification",
             "doh-skip-cert-verification"]) {
            config.encryptedSkipCertVerification = v
            config.hasExplicitDNSSettings = true
        }
        if let v = boolValue(["allow-dns-svcb"]) {
            config.allowSVCB = v
            config.hasExplicitDNSSettings = true
        }
        if let v = boolValue(["use-local-host-item-for-proxy"]) {
            config.useLocalHostItemForProxy = v
            config.hasExplicitDNSSettings = true
        }
        if let raw = lowered["fake-ip"] {
            config.hasExplicitDNSSettings = true
            let value = raw.trimmingCharacters(
                in: .whitespaces).lowercased()
            if ["true", "1", "yes"].contains(value) {
                config.fakeIPEnabled = true
            } else if !["false", "0", "no", ""].contains(value) {
                config.issues.append(
                    "fake-ip 值无法识别：\(raw)（按关闭处理）")
            }
        }
        if let raw = lowered["fake-ip-range"]?
            .trimmingCharacters(in: .whitespaces), !raw.isEmpty {
            config.hasExplicitDNSSettings = true
            config.fakeIPRange = raw
            if FakeIPPool(cidr: raw) == nil {
                config.issues.append(
                    "fake-ip-range 非法：\(raw)"
                    + "（须 IPv4 CIDR，前缀 8...30）")
            }
        }
        return config
    }

    /// 解析 `host` / `host:port` / `[ipv6]` / `[ipv6]:port`。
    public static func parseEndpoint(_ token: String) -> DNSServerEndpoint? {
        if token.hasPrefix("[") {
            guard let close = token.firstIndex(of: "]") else { return nil }
            let host = String(token[token.index(after: token.startIndex)..<close])
            let rest = token[token.index(after: close)...]
            if rest.isEmpty {
                return IPAddressFormat.bytes(host)?.count == 16
                    ? DNSServerEndpoint(host: host) : nil
            }
            guard rest.hasPrefix(":"), let port = UInt16(rest.dropFirst()), port > 0,
                  IPAddressFormat.bytes(host)?.count == 16 else { return nil }
            return DNSServerEndpoint(host: host, port: port)
        }
        // 裸 IPv6（多个冒号且整体是合法 IPv6）按无端口处理。
        if IPAddressFormat.bytes(token)?.count == 16 {
            return DNSServerEndpoint(host: token)
        }
        if let colon = token.lastIndex(of: ":") {
            let host = String(token[..<colon])
            let portText = token[token.index(after: colon)...]
            if let port = UInt16(portText), port > 0, !host.isEmpty,
               !host.contains(":") {
                return DNSServerEndpoint(host: host, port: port)
            }
            return nil
        }
        guard !token.contains(" "), !token.isEmpty else { return nil }
        return DNSServerEndpoint(host: token)
    }
}

// MARK: - Fake-IP 映射池

/// 域名 ↔ 假 IPv4 地址双向映射（Fake-IP / 增强模式的核心状态）。
///
/// - 地址从 fake-ip-range 网段内顺序分配（跳过网络/广播地址），
///   同一域名在映射存活期间恒得同一假 IP；连接到达时凭假 IP 还原域名，
///   再按域名规则分流、由代理端做真实解析（域名不经本地 DNS 泄漏）。
/// - 容量上限 + LRU 淘汰：池满时淘汰最久未用的映射，其假 IP 可被复用。
///   被淘汰域名的旧假 IP 若仍被客户端缓存使用，还原会失败——上层
///   （UDPRelay）对此丢弃并日志；客户端重新查询即可拿到新映射。
/// - 线程安全：内部 NSLock，DNS 查询与包转发可并发调用。
public final class FakeIPPool: @unchecked Sendable {
    public let networkAddress: [UInt8]   // 网段网络地址（4 字节）
    public let prefixLength: Int
    public let capacity: Int

    private let lock = NSLock()
    /// 域名 -> (假 IP, LRU 最近使用计数)：计数并入值，
    /// 不再单独一张 lastUsed 表（每映射少一份字典
    /// 桶常驻）。命中只更新计数 O(1)；池满淘汰时
    /// 才线性扫描最小计数。
    private var domainToIP: [String: (ip: UInt32,
                                     lastUsed: UInt64)] = [:]
    private var ipToDomain: [UInt32: String] = [:]
    private var useCounter: UInt64 = 0
    private var nextOffset: UInt32

    private var networkValue: UInt32 { Self.value(of: networkAddress) }
    private var hostMask: UInt32 {
        prefixLength >= 32 ? 0 : (UInt32(1) << (32 - prefixLength)) - 1
    }
    /// 可用地址数（排除网络与广播；/31、/32 无可用地址，init 拒绝）。
    public var usableCount: Int { Int(hostMask) - 1 }

    /// - Parameter cidr: 如 "198.18.0.1/16"。基址可为网段内任意地址
    ///   （Surge 习惯写 .1），分配从基址（或网络+1，取大者）开始。
    /// - Parameter capacity: 映射上限，超出网段可用数时按可用数封顶。
    public init?(cidr: String, capacity: Int = 1024) {
        // 默认容量 1024（此前 2048）：双向映射表常驻
        // 与容量成正比，1024 条已覆盖日常域名工作集；
        // 超出按 LRU 淘汰最久未用，客户端重查恢复。
        let parts = cidr.split(separator: "/")
        guard parts.count == 2,
              let baseBytes = IPAddressFormat.bytes(String(parts[0])),
              baseBytes.count == 4,
              let prefix = Int(parts[1]), (8...30).contains(prefix) else {
            return nil
        }
        self.prefixLength = prefix
        let mask: UInt32 = prefix == 0 ? 0 : (~UInt32(0) << (32 - prefix))
        let network = Self.value(of: baseBytes) & mask
        self.networkAddress = Self.bytes(of: network)
        let usable = Int((UInt32(1) << (32 - prefix)) - 1) - 1
        guard usable > 0 else { return nil }
        self.capacity = max(1, min(capacity, usable))
        // 起始偏移：基址在网段内的偏移与 1 取大者（跳过网络地址）。
        let baseOffset = Self.value(of: baseBytes) & ~mask
        self.nextOffset = max(1, baseOffset)
        if nextOffset > UInt32(usable) { nextOffset = 1 }
    }

    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return domainToIP.count
    }

    /// 为域名分配（或取回已有）假 IP，返回 4 字节地址。
    public func fakeIP(forDomain domain: String) -> [UInt8] {
        let key = Self.normalize(domain)
        lock.lock(); defer { lock.unlock() }
        if let existing = domainToIP[key] {
            touchLocked(key)
            return Self.bytes(of: existing.ip)
        }
        // 池满先淘汰最久未用的映射，腾出名额。
        while domainToIP.count >= capacity,
              let victim = domainToIP.min(by: {
                  $0.value.lastUsed < $1.value.lastUsed
              })?.key {
            removeLocked(domain: victim)
        }
        // 顺序寻找空闲偏移（此时必有空闲：映射数 < capacity ≤ 可用数）。
        let maxOffset = UInt32(usableCount)   // 偏移 1...usableCount
        var offset = nextOffset
        while ipToDomain[networkValue | offset] != nil {
            offset = offset >= maxOffset ? 1 : offset + 1
        }
        let ip = networkValue | offset
        useCounter &+= 1
        domainToIP[key] = (ip, useCounter)
        ipToDomain[ip] = key
        nextOffset = offset >= maxOffset ? 1 : offset + 1
        return Self.bytes(of: ip)
    }

    /// 凭假 IP 还原域名（连接还原接口）；不在池中返回 nil。
    public func domain(forFakeIP ip: [UInt8]) -> String? {
        guard ip.count == 4 else { return nil }
        lock.lock(); defer { lock.unlock() }
        guard let domain = ipToDomain[Self.value(of: ip)] else { return nil }
        touchLocked(domain)
        return domain
    }

    public func domain(forFakeIP ipString: String) -> String? {
        guard let bytes = IPAddressFormat.bytes(ipString) else { return nil }
        return domain(forFakeIP: bytes)
    }

    /// 该 IP 是否落在假 IP 网段内（不论当前是否有映射）。
    public func contains(_ ip: [UInt8]) -> Bool {
        guard ip.count == 4 else { return false }
        let mask: UInt32 = ~UInt32(0) << (32 - prefixLength)
        return (Self.value(of: ip) & mask) == networkValue
    }

    public func contains(_ ipString: String) -> Bool {
        guard let bytes = IPAddressFormat.bytes(ipString) else { return false }
        return contains(bytes)
    }

    /// 网段的网络地址字符串与点分掩码（PacketTunnelProvider 加路由用）。
    public var networkString: String { IPAddressFormat.string(networkAddress) }
    public var subnetMaskString: String {
        IPAddressFormat.string(Self.bytes(of: ~UInt32(0) << (32 - prefixLength)))
    }

    // MARK: 内部

    private func touchLocked(_ domain: String) {
        useCounter &+= 1
        domainToIP[domain]?.lastUsed = useCounter
    }

    private func removeLocked(domain: String) {
        if let entry = domainToIP.removeValue(forKey: domain) {
            ipToDomain.removeValue(forKey: entry.ip)
        }
    }

    /// 清空全部映射（DNS flush/诊断用；已发出的假 IP
    /// 之后无法还原，调用方须知）。
    public func clear() {
        lock.lock(); defer { lock.unlock() }
        domainToIP.removeAll()
        ipToDomain.removeAll()
    }

    static func normalize(_ domain: String) -> String {
        var d = domain.lowercased().trimmingCharacters(in: .whitespaces)
        while d.hasSuffix(".") { d = String(d.dropLast()) }
        return d
    }

    static func value(of bytes: [UInt8]) -> UInt32 {
        bytes.reduce(0) { ($0 << 8) | UInt32($1) }
    }

    static func bytes(of value: UInt32) -> [UInt8] {
        [UInt8(value >> 24), UInt8((value >> 16) & 0xFF),
         UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
    }
}

/// DNS 预取（近过期刷新）策略：缓存命中且剩余 TTL 进入
/// 刷新窗口时，后台提前重查更新缓存，客户端先拿到旧应答
/// 不等待；失败保留旧条目至过期。窗口 = min(30s, TTL 的
/// 20%)，且 TTL 至少 20s 才预取（短 TTL 刷新收益低、
/// 易放大上游查询）。并发/频率上限在 DNSService 执行。
public enum DNSPrefetchPlanner {
    public static let maxConcurrent = 8
    public static let minIntervalPerKey: TimeInterval = 10

    public static func shouldRefresh(remainingTTL: TimeInterval,
                                     originalTTL: TimeInterval)
        -> Bool {
        guard originalTTL >= 20, remainingTTL > 0 else { return false }
        let window = min(30, originalTTL * 0.2)
        return remainingTTL <= window
    }
}
