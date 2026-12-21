import Foundation

// MARK: - IP / UDP 包解析与封装（纯逻辑，App / Tunnel / Tests 共享）
//
// 第三期 UDP 中继的包层基础：不依赖 NetworkExtension / Network，
// 只做字节级解析、校验与构造，因而可在 Tests target 里直接单测
// （Tests 只依赖 App target，Tunnel 代码不在其中，故纯逻辑放 Core）。
//
// 支持范围与取舍：
// - IPv4：校验版本、IHL、总长度、头校验和；分片包（MF 或片偏移非 0）
//   直接拒绝——本实现不做重组，UDP 分片在隧道 MTU 1500 下极少见，
//   丢弃并由上层计数/日志，好过错误转发半个包。
// - IPv6：校验版本与 payload length，沿扩展头链（逐跳/路由/目的选项）
//   找到上层协议；Fragment 头同样拒绝（不重组），AH/ESP 不支持。
// - UDP：校验长度；校验和可选校验（verifyChecksum）。IPv4 校验和为 0
//   表示发送方未计算（RFC 768 允许），视为通过；IPv6 校验和为 0 非法
//   （RFC 8200 §8.1，隧道场景例外不适用），判为无效。
// - 构造：IPv4 头校验和与 UDP 校验和（含伪首部）都正确计算；UDP 校验和
//   算得 0 时按 RFC 768 写 0xFFFF（与「未计算」的 0 区分）。

/// IP 协议号（只列本项目关心的）。
public enum IPProtocolNumber {
    public static let icmp: UInt8 = 1
    public static let tcp: UInt8 = 6
    public static let udp: UInt8 = 17
    public static let icmpv6: UInt8 = 58
}

public enum IPPacketError: Error, CustomStringConvertible, Equatable {
    case tooShort(String)
    case badVersion(UInt8)
    case badHeaderLength(String)
    case badTotalLength(String)
    case badHeaderChecksum
    case fragmented
    case unsupportedExtensionHeader(UInt8)
    case badUDPLength(String)
    case badUDPChecksum
    case badAddress(String)

    public var description: String {
        switch self {
        case .tooShort(let m): return "包过短：\(m)"
        case .badVersion(let v): return "IP 版本无效：\(v)"
        case .badHeaderLength(let m): return "IP 头长度无效：\(m)"
        case .badTotalLength(let m): return "IP 总长度无效：\(m)"
        case .badHeaderChecksum: return "IPv4 头校验和不符"
        case .fragmented: return "IP 分片包（不支持重组）"
        case .unsupportedExtensionHeader(let n): return "不支持的 IPv6 扩展头：\(n)"
        case .badUDPLength(let m): return "UDP 长度无效：\(m)"
        case .badUDPChecksum: return "UDP 校验和不符"
        case .badAddress(let m): return "地址无效：\(m)"
        }
    }
}

/// 解析后的 IP 包。地址保留原始字节（4 或 16），字符串形式按需生成。
public struct ParsedIPPacket: Equatable {
    public let version: Int                 // 4 或 6
    public let protocolNumber: UInt8        // 上层协议（TCP=6 / UDP=17 / …）
    public let sourceAddress: [UInt8]
    public let destinationAddress: [UInt8]
    public let ttl: UInt8                   // IPv4 TTL / IPv6 Hop Limit
    /// 上层协议载荷（已按 IP 长度字段截断，尾部填充不包含在内）。
    public let payload: Data

    public var sourceString: String { IPAddressFormat.string(sourceAddress) }
    public var destinationString: String { IPAddressFormat.string(destinationAddress) }
    public var isUDP: Bool { protocolNumber == IPProtocolNumber.udp }
    public var isTCP: Bool { protocolNumber == IPProtocolNumber.tcp }
}

/// 解析后的 UDP 段。
public struct UDPSegment: Equatable {
    public let sourcePort: UInt16
    public let destinationPort: UInt16
    public let payload: Data
    /// 包内校验和字段原值（0 = IPv4 未计算）。
    public let checksumField: UInt16
}

public enum IPPacket {

    // MARK: 解析

    /// 解析一个完整的 IP 包（TUN 读到的单个包）。
    /// - Parameter verifyHeaderChecksum: 是否校验 IPv4 头校验和（默认校验）。
    /// 解析不拷贝整包：头字段经 unsafe buffer 读取，
    /// payload 为原 Data 切片（共享存储）。此前每包
    /// [UInt8](data) 全拷贝 + payload 再拷贝，UDP
    /// 热路径每包两次整包拷贝。
    public static func parse(_ data: Data,
                             verifyHeaderChecksum: Bool = true) throws -> ParsedIPPacket {
        guard let first = data.first else {
            throw IPPacketError.tooShort("空包")
        }
        switch first >> 4 {
        case 4:
            return try parseIPv4(data,
                                 verifyHeaderChecksum:
                                    verifyHeaderChecksum)
        case 6:
            return try parseIPv6(data)
        default:
            throw IPPacketError.badVersion(first >> 4)
        }
    }

    private static func parseIPv4(_ data: Data,
                                  verifyHeaderChecksum: Bool) throws -> ParsedIPPacket {
        let base = data.startIndex
        return try data.withUnsafeBytes { raw in
            let b = raw.bindMemory(to: UInt8.self)
            guard b.count >= 20 else {
                throw IPPacketError.tooShort(
                    "IPv4 头 \(b.count) 字节")
            }
            let ihl = Int(b[0] & 0x0F) * 4
            guard ihl >= 20, ihl <= b.count else {
                throw IPPacketError.badHeaderLength(
                    "IHL=\(ihl)，包长 \(b.count)")
            }
            let totalLength = Int(b[2]) << 8 | Int(b[3])
            // totalLength 为 0 出现在某些 TSO 场景，
            // TUN 包不应出现，按无效处理。
            guard totalLength >= ihl, totalLength <= b.count else {
                throw IPPacketError.badTotalLength(
                    "totalLength=\(totalLength)，包长 \(b.count)")
            }
            // 分片：MF 标志（flags 低位）或片偏移非 0。
            let flagsOffset = Int(b[6]) << 8 | Int(b[7])
            if flagsOffset & 0x2000 != 0
                || flagsOffset & 0x1FFF != 0 {
                throw IPPacketError.fragmented
            }
            if verifyHeaderChecksum,
               internetChecksum(
                   UnsafeBufferPointer(
                       start: b.baseAddress, count: ihl)) != 0 {
                throw IPPacketError.badHeaderChecksum
            }
            return ParsedIPPacket(
                version: 4,
                protocolNumber: b[9],
                sourceAddress: Array(b[12..<16]),
                destinationAddress: Array(b[16..<20]),
                ttl: b[8],
                payload: data[(base + ihl)..<(base + totalLength)])
        }
    }

    private static func parseIPv6(_ data: Data) throws -> ParsedIPPacket {
        let base = data.startIndex
        return try data.withUnsafeBytes { raw in
            let b = raw.bindMemory(to: UInt8.self)
            guard b.count >= 40 else {
                throw IPPacketError.tooShort(
                    "IPv6 头 \(b.count) 字节")
            }
            let payloadLength = Int(b[4]) << 8 | Int(b[5])
            // payloadLength=0 为巨型包（jumbogram）
            // 标记，TUN 场景不支持。
            guard payloadLength > 0,
                  40 + payloadLength <= b.count else {
                throw IPPacketError.badTotalLength(
                    "payloadLength=\(payloadLength)，包长 \(b.count)")
            }
            let end = 40 + payloadLength
            var nextHeader = b[6]
            var offset = 40
            // 沿扩展头链前进：Hop-by-Hop(0) / Routing(43)
            // / Destination Options(60) 均为「下一头
            // 1 字节 + 长度 1 字节（以 8 字节为单位，
            // 不含首 8 字节）」。
            while nextHeader == 0 || nextHeader == 43
                    || nextHeader == 60 {
                guard offset + 2 <= end else {
                    throw IPPacketError.tooShort(
                        "IPv6 扩展头截断")
                }
                let extLength = (Int(b[offset + 1]) + 1) * 8
                guard offset + extLength <= end else {
                    throw IPPacketError.badTotalLength(
                        "IPv6 扩展头越界")
                }
                nextHeader = b[offset]
                offset += extLength
            }
            if nextHeader == 44 {
                throw IPPacketError.fragmented
            }  // Fragment 头
            // AH(51) / ESP(50) / No Next Header(59)
            // 等无明文上层载荷可转发。
            if nextHeader == 50 || nextHeader == 51
                || nextHeader == 59 {
                throw IPPacketError
                    .unsupportedExtensionHeader(nextHeader)
            }
            return ParsedIPPacket(
                version: 6,
                protocolNumber: nextHeader,
                sourceAddress: Array(b[8..<24]),
                destinationAddress: Array(b[24..<40]),
                ttl: b[7],
                payload: data[(base + offset)..<(base + end)])
        }
    }

    /// 从已解析的 IP 包中解析 UDP 段（调用方应先确认 isUDP）。
    /// - Parameter verifyChecksum: 校验 UDP 校验和（含伪首部）。
    public static func parseUDP(_ packet: ParsedIPPacket,
                                verifyChecksum: Bool = true) throws -> UDPSegment {
        let payload = packet.payload
        let base = payload.startIndex
        return try payload.withUnsafeBytes { raw in
            let b = raw.bindMemory(to: UInt8.self)
            guard b.count >= 8 else {
                throw IPPacketError.tooShort(
                    "UDP 头 \(b.count) 字节")
            }
            let length = Int(b[4]) << 8 | Int(b[5])
            guard length >= 8, length <= b.count else {
                throw IPPacketError.badUDPLength(
                    "length=\(length)，可用 \(b.count)")
            }
            let checksumField = UInt16(b[6]) << 8 | UInt16(b[7])
            if verifyChecksum {
                if checksumField == 0 {
                    // IPv4 允许未计算；IPv6 不允许。
                    if packet.version == 6 {
                        throw IPPacketError.badUDPChecksum
                    }
                } else {
                    let sum = udpChecksum(
                        source: packet.sourceAddress,
                        destination: packet.destinationAddress,
                        segment: UnsafeBufferPointer(
                            start: b.baseAddress, count: length))
                    if sum != 0 {
                        throw IPPacketError.badUDPChecksum
                    }
                }
            }
            return UDPSegment(
                sourcePort: UInt16(b[0]) << 8 | UInt16(b[1]),
                destinationPort: UInt16(b[2]) << 8 | UInt16(b[3]),
                payload: payload[(base + 8)..<(base + length)],
                checksumField: checksumField)
        }
    }

    // MARK: 构造

    /// 构造一个完整的 IP+UDP 包（回写 TUN 用）。
    /// 地址长度决定版本（4→IPv4，16→IPv6），两者必须一致。
    /// - Parameter identification: IPv4 标识字段（回包建议递增或随机）。
    public static func buildUDP(sourceAddress: [UInt8], sourcePort: UInt16,
                                destinationAddress: [UInt8], destinationPort: UInt16,
                                payload: Data, ttl: UInt8 = 64,
                                identification: UInt16 = 0) throws -> Data {
        guard sourceAddress.count == destinationAddress.count,
              [4, 16].contains(sourceAddress.count) else {
            throw IPPacketError.badAddress(
                "源/目的地址长度不一致或非法：\(sourceAddress.count)/\(destinationAddress.count)")
        }
        let udpLength = 8 + payload.count
        guard udpLength <= 0xFFFF else {
            throw IPPacketError.badUDPLength("UDP 载荷过大：\(payload.count)")
        }
        // 单次分配构造：预留整包容量，写头后 append
        // 载荷（唯一一次载荷拷贝），校验和就地计算回填。
        // 此前 segment 数组拷贝 + pseudo 拼接拷贝 +
        // header+segment 拼接拷贝共三次整包拷贝。
        let ipHeaderLength = sourceAddress.count == 4 ? 20 : 40
        if sourceAddress.count == 4 {
            let totalLength = 20 + udpLength
            guard totalLength <= 0xFFFF else {
                throw IPPacketError.badTotalLength(
                    "IPv4 包过大：\(totalLength)")
            }
        }
        var packet = Data()
        packet.reserveCapacity(ipHeaderLength + udpLength)
        if sourceAddress.count == 4 {
            let totalLength = 20 + udpLength
            packet.append(contentsOf: [
                0x45, 0,    // 版本/IHL、TOS
                UInt8(totalLength >> 8),
                UInt8(totalLength & 0xFF),
                UInt8(identification >> 8),
                UInt8(identification & 0xFF),
                0x40, 0,    // DF=1，不分片
                ttl, IPProtocolNumber.udp,
                0, 0,       // 头校验和占位
            ] as [UInt8])
        } else {
            packet.append(contentsOf: [
                0x60, 0, 0, 0,   // 版本 6，流量类/流标签 0
                UInt8(udpLength >> 8), UInt8(udpLength & 0xFF),
                IPProtocolNumber.udp, ttl,
            ] as [UInt8])
        }
        packet.append(contentsOf: sourceAddress)
        packet.append(contentsOf: destinationAddress)
        packet.append(contentsOf: [
            UInt8(sourcePort >> 8), UInt8(sourcePort & 0xFF),
            UInt8(destinationPort >> 8),
            UInt8(destinationPort & 0xFF),
            UInt8(udpLength >> 8), UInt8(udpLength & 0xFF),
            0, 0,   // 校验和占位，下方回填
        ] as [UInt8])
        packet.append(payload)
        // 就地算校验和并回填（packet 为新鲜 Data，
        // startIndex=0）。
        packet.withUnsafeMutableBytes { raw in
            let b = raw.bindMemory(to: UInt8.self)
            let segment = UnsafeBufferPointer(
                start: b.baseAddress?.advanced(
                    by: ipHeaderLength),
                count: udpLength)
            var checksum = udpChecksum(
                source: sourceAddress,
                destination: destinationAddress,
                segment: segment)
            if checksum == 0 { checksum = 0xFFFF }
            // RFC 768：算得 0 写全 1，与未计算的 0 区分。
            b[ipHeaderLength + 6] = UInt8(checksum >> 8)
            b[ipHeaderLength + 7] = UInt8(checksum & 0xFF)
            if ipHeaderLength == 20 {
                let headerChecksum = internetChecksum(
                    UnsafeBufferPointer(
                        start: b.baseAddress, count: 20))
                b[10] = UInt8(headerChecksum >> 8)
                b[11] = UInt8(headerChecksum & 0xFF)
            }
        }
        return packet
    }

    // MARK: 校验和

    /// RFC 1071 Internet 校验和：对数据按 16 位大端字求反码和后取反。
    /// 校验已有头时把含校验和字段的数据传入，结果应为 0。
    public static func internetChecksum(_ bytes: [UInt8]) -> UInt16 {
        bytes.withUnsafeBufferPointer { internetChecksum($0) }
    }

    /// Buffer 版校验和（零拷贝）：64 位累加器免逐字
    /// 进位折叠（段长 ≤64KiB，和远不溢出）。
    static func internetChecksum(
        _ bytes: UnsafeBufferPointer<UInt8>) -> UInt16 {
        foldChecksum(wordSum(bytes))
    }

    /// 16 位大端字求和（奇数尾字节补 0）。
    private static func wordSum(
        _ bytes: UnsafeBufferPointer<UInt8>) -> UInt64 {
        var sum: UInt64 = 0
        var i = 0
        while i + 1 < bytes.count {
            sum += UInt64(bytes[i]) << 8 | UInt64(bytes[i + 1])
            i += 2
        }
        if i < bytes.count {
            sum += UInt64(bytes[i]) << 8
        }
        return sum
    }

    private static func foldChecksum(_ sum: UInt64) -> UInt16 {
        var folded = sum
        while folded >> 16 != 0 {
            folded = (folded & 0xFFFF) + (folded >> 16)
        }
        return UInt16(~folded & 0xFFFF)
    }

    /// UDP 校验和：伪首部 + UDP 段。segment 的校验和字段在计算时
    /// 应为 0（构造）或原值（校验，结果应为 0）。
    /// 伪首部增量求和，不拼接分配（此前 pseudo+segment
    /// 整段拷贝）。伪首部长为偶数，段字对齐不变。
    static func udpChecksum(
        source: [UInt8], destination: [UInt8],
        segment: UnsafeBufferPointer<UInt8>) -> UInt16 {
        var sum: UInt64 = 0
        sum += source.withUnsafeBufferPointer { wordSum($0) }
        sum += destination.withUnsafeBufferPointer { wordSum($0) }
        if source.count == 4 {
            sum += UInt64(IPProtocolNumber.udp)
            sum += UInt64(segment.count)
        } else {
            let length = UInt64(segment.count)
            sum += (length >> 16) + (length & 0xFFFF)
            sum += UInt64(IPProtocolNumber.udp)
        }
        sum += wordSum(segment)
        return foldChecksum(sum)
    }

    static func udpChecksum(source: [UInt8], destination: [UInt8],
                            segment: [UInt8]) -> UInt16 {
        segment.withUnsafeBufferPointer {
            udpChecksum(source: source,
                        destination: destination, segment: $0)
        }
    }
}

// MARK: - IP 地址字符串 ↔ 字节

public enum IPAddressFormat {
    /// 地址字节 → 字符串（IPv4 点分 / IPv6 压缩形式，inet_ntop）。
    public static func string(_ bytes: [UInt8]) -> String {
        if bytes.count == 4 {
            return bytes.map { String($0) }.joined(separator: ".")
        }
        guard bytes.count == 16 else { return "" }
        var addr = in6_addr()
        withUnsafeMutableBytes(of: &addr) { $0.copyBytes(from: bytes) }
        var buf = [CChar](repeating: 0, count: Int(INET6_ADDRSTRLEN))
        guard inet_ntop(AF_INET6, &addr, &buf, socklen_t(INET6_ADDRSTRLEN)) != nil else {
            return bytes.map { String(format: "%02x", $0) }.joined(separator: ":")
        }
        return String(cString: buf)
    }

    /// IP 字面量字符串 → 地址字节；域名返回 nil。
    /// 容忍 IPv6 的 [方括号] 包裹。
    public static func bytes(_ string: String) -> [UInt8]? {
        var s = string.trimmingCharacters(in: .whitespaces)
        if s.hasPrefix("["), s.hasSuffix("]") { s = String(s.dropFirst().dropLast()) }
        var v4 = in_addr()
        if inet_pton(AF_INET, s, &v4) == 1 {
            return withUnsafeBytes(of: &v4) { Array($0) }
        }
        var v6 = in6_addr()
        if inet_pton(AF_INET6, s, &v6) == 1 {
            return withUnsafeBytes(of: &v6) { Array($0) }
        }
        return nil
    }

    public static func isIPLiteral(_ string: String) -> Bool { bytes(string) != nil }
}

// MARK: - SOCKS 风格地址头（SOCKS5 UDP / Shadowsocks UDP 共用）
//
// 线格式：ATYP(1) + 地址 + 端口(2，大端)。
// ATYP：0x01=IPv4(4) / 0x03=域名(长度 1 字节 + 域名) / 0x04=IPv6(16)。
// 与 Tunnel/ProxyStream.swift 的 ProxyAddress.encode 相同编码，但那份在
// Tunnel target 内、Tests 够不着；此处为 Core 版纯逻辑，UDP 路径用这份。

public struct SocksAddress: Equatable {
    /// 域名形式时为域名；IP 形式时为 IP 字符串。
    public let host: String
    public let port: UInt16
    /// IP 形式时的原始地址字节；域名形式为 nil。
    public let ipBytes: [UInt8]?

    public init(host: String, port: UInt16, ipBytes: [UInt8]? = nil) {
        self.host = host; self.port = port; self.ipBytes = ipBytes
    }

    /// 编码 host（域名或 IP 字面量）+ port。
    public static func encode(host: String, port: UInt16) throws -> Data {
        var out = Data()
        if let ip = IPAddressFormat.bytes(host) {
            out.append(ip.count == 4 ? 0x01 : 0x04)
            out += Data(ip)
        } else {
            let hb = [UInt8](host.utf8)
            guard !hb.isEmpty, hb.count <= 255 else {
                throw IPPacketError.badAddress("域名长度非法：\(host)")
            }
            out.append(0x03)
            out.append(UInt8(hb.count))
            out += Data(hb)
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xFF))
        return out
    }

    /// 从 data 头部解码一个地址头，返回地址与消耗的字节数。
    /// 零拷贝读头（此前 [UInt8](data) 整包拷贝，SOCKS5
    /// UDP 响应每包一次）。
    public static func decode(_ data: Data) throws -> (address: SocksAddress, consumed: Int) {
        try data.withUnsafeBytes { raw in
            let b = raw.bindMemory(to: UInt8.self)
            guard let atyp = b.first else {
                throw IPPacketError.tooShort("地址头为空")
            }
            switch atyp {
            case 0x01:
                guard b.count >= 1 + 4 + 2 else {
                    throw IPPacketError.tooShort("IPv4 地址头截断")
                }
                let ip = Array(b[1..<5])
                return (SocksAddress(
                    host: IPAddressFormat.string(ip),
                    port: UInt16(b[5]) << 8 | UInt16(b[6]),
                    ipBytes: ip), 7)
            case 0x04:
                guard b.count >= 1 + 16 + 2 else {
                    throw IPPacketError.tooShort("IPv6 地址头截断")
                }
                let ip = Array(b[1..<17])
                return (SocksAddress(
                    host: IPAddressFormat.string(ip),
                    port: UInt16(b[17]) << 8 | UInt16(b[18]),
                    ipBytes: ip), 19)
            case 0x03:
                guard b.count >= 2 else {
                    throw IPPacketError.tooShort("域名地址头截断")
                }
                let length = Int(b[1])
                guard length > 0,
                      b.count >= 2 + length + 2 else {
                    throw IPPacketError.tooShort(
                        "域名地址头截断（长度 \(length)）")
                }
                let host = String(
                    decoding: b[2..<(2 + length)], as: UTF8.self)
                let portOffset = 2 + length
                return (SocksAddress(
                    host: host,
                    port: UInt16(b[portOffset]) << 8
                        | UInt16(b[portOffset + 1])),
                        portOffset + 2)
            default:
                throw IPPacketError.badAddress("未知 ATYP：\(atyp)")
            }
        }
    }
}

// MARK: - SOCKS5 UDP 中继封装（RFC 1928 §7）
//
// 线格式：RSV(2 字节，须为 0) + FRAG(1) + 地址头 + 数据。
// FRAG 非 0 表示分片，本实现不支持重组，解码时拒绝（上层丢弃）。

public enum Socks5UDPDatagram {
    public static func encode(host: String, port: UInt16, payload: Data) throws -> Data {
        let header = try SocksAddress.encode(host: host, port: port)
        var out = Data()
        out.reserveCapacity(3 + header.count + payload.count)
        out.append(contentsOf: [0, 0, 0] as [UInt8])  // RSV+FRAG
        out.append(header)
        out.append(payload)
        return out
    }

    public static func decode(_ data: Data) throws -> (address: SocksAddress, payload: Data) {
        let base = data.startIndex
        guard data.count >= 3 else {
            throw IPPacketError.tooShort("SOCKS5 UDP 头截断")
        }
        guard data[base] == 0, data[base + 1] == 0 else {
            throw IPPacketError.badAddress("SOCKS5 UDP RSV 非 0")
        }
        guard data[base + 2] == 0 else {
            throw IPPacketError.fragmented   // FRAG 非 0：不支持重组
        }
        // 切片共享存储，不再整包拷贝两次。
        let (address, consumed) = try SocksAddress.decode(
            data[(base + 3)...])
        return (address, data[(base + 3 + consumed)...])
    }
}
