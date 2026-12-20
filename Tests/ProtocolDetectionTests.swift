import XCTest
@testable import Orbit

// PROTOCOL,STUN/QUIC 判定（Core/NetworkProbes.swift 的
// UDPProtocolClassifier）：纯逻辑分类，报文按 RFC 5389/
// 3489（STUN）、RFC 9000/9369（QUIC）线格式手工构造。
// 重点：真 STUN/QUIC 命中，普通 UDP/DNS/随机字节不误判。

final class ProtocolDetectionTests: XCTestCase {

    // MARK: 构造工具

    private func u16(_ value: Int) -> [UInt8] {
        [UInt8(value >> 8), UInt8(value & 0xFF)]
    }

    private func u32(_ value: UInt32) -> [UInt8] {
        [UInt8(value >> 24), UInt8((value >> 16) & 0xFF),
         UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)]
    }

    /// STUN 属性 TLV（值自动 4 字节对齐填充）。
    private func attr(_ type: Int, _ value: [UInt8]) -> [UInt8] {
        var bytes: [UInt8] = u16(type)
        bytes += u16(value.count)
        bytes += value
        while bytes.count % 4 != 0 { bytes.append(0) }
        return bytes
    }

    /// 现代 STUN 消息（magic cookie + 12 字节事务 ID）。
    private func stunMessage(
        type: Int, attributes: [UInt8] = []) -> Data {
        var bytes: [UInt8] = u16(type)
        bytes += u16(attributes.count)
        bytes += u32(STUNCodec.magicCookie)
        bytes += [UInt8](repeating: 0xAB, count: 12)
        bytes += attributes
        return Data(bytes)
    }

    /// 旧式 RFC 3489 消息（无 cookie，16 字节事务 ID）。
    private func legacySTUNMessage(
        type: Int, attributes: [UInt8] = []) -> Data {
        var bytes: [UInt8] = u16(type)
        bytes += u16(attributes.count)
        bytes += [UInt8](repeating: 0xCD, count: 16)
        bytes += attributes
        return Data(bytes)
    }

    private func classify(
        _ data: Data, port: Int? = nil) -> UDPProtocolKind {
        UDPProtocolClassifier.classify(
            data, destinationPort: port)
    }

    // MARK: STUN 真阳性

    func testSTUNBindingRequest() {
        let request = STUNCodec.makeBindingRequest(
            transactionID: [UInt8](repeating: 0x11, count: 12))
        XCTAssertEqual(classify(request, port: 3478), .stun)
        // 端口无关：53/443 上的 STUN 也判 STUN
        // （UDPRelay 据此绕开 DNS 拦截 / block-quic）。
        XCTAssertEqual(classify(request, port: 53), .stun)
        XCTAssertEqual(classify(request, port: 443), .stun)
        XCTAssertEqual(
            UDPProtocolClassifier.protocolName(
                request, destinationPort: 3478),
            "STUN")
    }

    func testSTUNBindingSuccessResponse() {
        // XOR-MAPPED-ADDRESS + SOFTWARE + FINGERPRINT。
        var attributes = attr(
            0x0020,
            [UInt8]([0x00, 0x01]) + u16(0x2112 ^ 54321)
                + [UInt8(203 ^ 0x21), UInt8(0 ^ 0x12),
                   UInt8(113 ^ 0xA4), UInt8(7 ^ 0x42)])
        attributes += attr(0x8022, [UInt8]("test".utf8))
        var head: [UInt8] = u16(0x0101)
        head += u16(attributes.count + 8)
        head += u32(STUNCodec.magicCookie)
        head += [UInt8](repeating: 0x22, count: 12)
        let crc = STUNCodec.crc32(head + attributes)
            ^ 0x5354_554E
        let response = Data(
            head + attributes + attr(0x8028, u32(crc)))
        XCTAssertEqual(classify(response, port: 3478), .stun)
    }

    func testSTUNErrorResponseAndTURNMethods() {
        // Binding Error Response + ERROR-CODE(401)。
        let error = stunMessage(
            type: 0x0111,
            attributes: attr(
                0x0009,
                [0, 0, 4, 1] + [UInt8]("Unauthorized".utf8)))
        XCTAssertEqual(classify(error, port: 3478), .stun)
        // TURN Allocate 请求 + REQUESTED-TRANSPORT(UDP)
        // + LIFETIME。
        let allocate = stunMessage(
            type: 0x0003,
            attributes: attr(0x0019, [17, 0, 0, 0])
                + attr(0x000D, u32(600)))
        XCTAssertEqual(classify(allocate, port: 3478), .stun)
        // Send indication（0x0016）+ XOR-PEER-ADDRESS
        // + DATA；Data indication 类型值 0x0007。
        let peer = attr(
            0x0012, [UInt8]([0x00, 0x01]) + u16(0x1234)
                + [UInt8]([10, 0, 0, 1]))
        let send = stunMessage(
            type: 0x0016,
            attributes: peer + attr(0x0013, [1, 2, 3]))
        XCTAssertEqual(classify(send, port: 3478), .stun)
        let data = stunMessage(
            type: 0x0007,
            attributes: peer + attr(0x0013, [4, 5, 6, 7]))
        XCTAssertEqual(classify(data, port: 3478), .stun)
        // Binding indication（keepalive，0x0011）无属性。
        XCTAssertEqual(
            classify(stunMessage(type: 0x0011), port: 3478),
            .stun)
    }

    func testLegacySTUN() {
        // 旧式 Binding 请求 + CHANGE-REQUEST。
        let request = legacySTUNMessage(
            type: 0x0001,
            attributes: attr(0x0003, u32(0x06)))
        XCTAssertEqual(classify(request, port: 3478), .stun)
        // 旧式无属性 Binding 请求（恰 20 字节）。
        XCTAssertEqual(
            classify(legacySTUNMessage(type: 0x0001),
                     port: 3478),
            .stun)
        // 旧式 Binding 成功 + MAPPED-ADDRESS。
        let success = legacySTUNMessage(
            type: 0x0101,
            attributes: attr(
                0x0001,
                [UInt8]([0x00, 0x01]) + u16(54321) + [UInt8]([203, 0, 113, 7])))
        XCTAssertEqual(classify(success, port: 3478), .stun)
        // 旧式错误响应 + ERROR-CODE(400)。
        let error = legacySTUNMessage(
            type: 0x0111,
            attributes: attr(
                0x0009, [0, 0, 4, 0] + [UInt8]("Bad".utf8)))
        XCTAssertEqual(classify(error, port: 3478), .stun)
    }

    // MARK: STUN 假阳性防线

    func testSTUNTruncatedAndMalformed() {
        let request = STUNCodec.makeBindingRequest(
            transactionID: [UInt8](repeating: 0x11, count: 12))
        // 截断到不足 20 字节头部。
        XCTAssertEqual(
            classify(request.prefix(10), port: 3478), .udp)
        XCTAssertEqual(
            classify(request.prefix(19), port: 3478), .udp)
        // length 超出包长。
        var overlong = [UInt8](request)
        overlong[2] = 0x01
        overlong[3] = 0x00  // length=256
        XCTAssertEqual(
            classify(Data(overlong), port: 3478), .udp)
        // length 非 4 的倍数。
        var unaligned = [UInt8](request)
        unaligned[3] = 0x06
        XCTAssertEqual(
            classify(Data(unaligned), port: 3478), .udp)
        // 属性 TLV 越界：length=8 但属性值声明 100。
        let badAttr = stunMessage(
            type: 0x0001,
            attributes: u16(0x0006) + u16(100)
                + [0x41, 0x42, 0x43, 0x44])
        XCTAssertEqual(classify(badAttr, port: 3478), .udp)
        // 属性后全零填充（类型 0）不算 STUN。
        let zeroPadded = stunMessage(
            type: 0x0001,
            attributes: [UInt8](repeating: 0, count: 8))
        XCTAssertEqual(
            classify(zeroPadded, port: 3478), .udp)
        // FINGERPRINT 不在最后。
        let fingerprintNotLast = stunMessage(
            type: 0x0001,
            attributes: attr(0x8028, u32(0xDEAD_BEEF))
                + attr(0x8022, [UInt8]("test".utf8)))
        XCTAssertEqual(
            classify(fingerprintNotLast, port: 3478), .udp)
        // 已知属性形状非法：地址 family 未知。
        let badFamily = stunMessage(
            type: 0x0101,
            attributes: attr(
                0x0020,
                [UInt8]([0x00, 0x03]) + u16(1234) + [UInt8]([1, 2, 3, 4])))
        XCTAssertEqual(classify(badFamily, port: 3478), .udp)
    }

    func testSTUNUnknownMethodAndClass() {
        // cookie 命中但 method 未知（0x000F）。
        XCTAssertEqual(
            classify(stunMessage(type: 0x000F), port: 3478),
            .udp)
        // Allocate 的 indication 不合理（0x0013）。
        XCTAssertEqual(
            classify(stunMessage(type: 0x0013), port: 3478),
            .udp)
        // Send 的成功响应不合理（method 6、class 2
        // 编码为 0x0106）。
        XCTAssertEqual(
            classify(stunMessage(type: 0x0106), port: 3478),
            .udp)
        // 前两 bit 非 0 不是 STUN 消息。
        var notSTUN = [UInt8](stunMessage(type: 0x0001))
        notSTUN[0] |= 0x40
        XCTAssertEqual(
            classify(Data(notSTUN), port: 3478), .udp)
    }

    func testLegacySTUNStrictness() {
        // 旧式成功响应无 MAPPED-ADDRESS：不判。
        XCTAssertEqual(
            classify(legacySTUNMessage(type: 0x0101),
                     port: 3478),
            .udp)
        // 旧式属性含未知类型：不判（无 cookie 兜底）。
        let unknownAttr = legacySTUNMessage(
            type: 0x0001,
            attributes: attr(0x1234, [1, 2, 3, 4]))
        XCTAssertEqual(
            classify(unknownAttr, port: 3478), .udp)
        // 旧式 length 与包长不精确相等（尾部多余字节）。
        var trailing = [UInt8](
            legacySTUNMessage(type: 0x0001))
        trailing += [0, 0, 0, 0]
        XCTAssertEqual(
            classify(Data(trailing), port: 3478), .udp)
        // TURN ChannelData（0x4001 + 长度精确）不判
        // STUN，也不判 QUIC（443 上亦然）。
        let channelData = Data(
            u16(0x4001) + u16(20)
                + [UInt8](repeating: 0x55, count: 20))
        XCTAssertEqual(classify(channelData, port: 3478), .udp)
        XCTAssertEqual(classify(channelData, port: 443), .udp)
    }

    // MARK: QUIC long header

    /// QUIC long header 包构造：首字节 + version +
    /// DCID/SCID + 剩余（token/length/载荷由调用方给）。
    private func quicLong(
        first: UInt8, version: UInt32,
        dcid: [UInt8], scid: [UInt8],
        rest: [UInt8]) -> Data {
        var bytes: [UInt8] = [first]
        bytes += u32(version)
        bytes.append(UInt8(dcid.count))
        bytes += dcid
        bytes.append(UInt8(scid.count))
        bytes += scid
        bytes += rest
        return Data(bytes)
    }

    func testQUICInitialV1() {
        // Initial：token 长度 0 + length varint(32) +
        // 32 字节（包号+加密载荷+标签）。
        let initial = quicLong(
            first: 0xC0, version: 0x0000_0001,
            dcid: [UInt8](repeating: 0x11, count: 8),
            scid: [],
            rest: [0x00, 0x20]
                + [UInt8](repeating: 0x77, count: 32))
        XCTAssertEqual(classify(initial, port: 443), .quic)
        // long header 端口无关（非 443 的 QUIC 也命中）。
        XCTAssertEqual(classify(initial, port: 8443), .quic)
        XCTAssertEqual(
            UDPProtocolClassifier.protocolName(
                initial, destinationPort: 443),
            "QUIC")
        // 带 token（Retry 后）+ 两字节 length varint。
        let withToken = quicLong(
            first: 0xC3, version: 0x0000_0001,
            dcid: [UInt8](repeating: 0x22, count: 16),
            scid: [UInt8](repeating: 0x33, count: 8),
            rest: [0x04, 0xAA, 0xBB, 0xCC, 0xDD,
                   0x40, 0x20]
                + [UInt8](repeating: 0x77, count: 32))
        XCTAssertEqual(classify(withToken, port: 443), .quic)
    }

    func testQUICHandshakeZeroRTTRetryVersionNegotiation() {
        let dcid = [UInt8](repeating: 0x11, count: 8)
        // Handshake（1110）/ 0-RTT（1101）：length varint。
        for first: UInt8 in [0xE0, 0xD0] {
            let packet = quicLong(
                first: first, version: 0x0000_0001,
                dcid: dcid, scid: dcid,
                rest: [0x20]
                    + [UInt8](repeating: 0x77, count: 32))
            XCTAssertEqual(classify(packet, port: 443), .quic)
        }
        // Retry（1111）：token + 16 字节完整性标签。
        let retry = quicLong(
            first: 0xF0, version: 0x0000_0001,
            dcid: dcid, scid: [],
            rest: [UInt8](repeating: 0x99, count: 24))
        XCTAssertEqual(classify(retry, port: 443), .quic)
        // Version Negotiation：version=0 + 版本列表。
        let negotiation = quicLong(
            first: 0xC0, version: 0,
            dcid: dcid, scid: dcid,
            rest: u32(0x0000_0001) + u32(0x6B33_43CF))
        XCTAssertEqual(
            classify(negotiation, port: 443), .quic)
        // QUIC v2 Initial 类型位为 01（1101）。
        let v2Initial = quicLong(
            first: 0xD0, version: 0x6B33_43CF,
            dcid: dcid, scid: [],
            rest: [0x00, 0x20]
                + [UInt8](repeating: 0x77, count: 32))
        XCTAssertEqual(classify(v2Initial, port: 443), .quic)
        // 草案版本 ff00001d Initial。
        let draft = quicLong(
            first: 0xC0, version: 0xFF00_001D,
            dcid: dcid, scid: [],
            rest: [0x00, 0x20]
                + [UInt8](repeating: 0x77, count: 32))
        XCTAssertEqual(classify(draft, port: 443), .quic)
    }

    func testQUICLongHeaderRejects() {
        let dcid = [UInt8](repeating: 0x11, count: 8)
        let payload = [UInt8](repeating: 0x77, count: 32)
        // 未知 version。
        XCTAssertEqual(
            classify(quicLong(
                first: 0xC0, version: 0x1234_5678,
                dcid: dcid, scid: [],
                rest: [0x00, 0x20] + payload), port: 443),
            .udp)
        // DCID 长度超上限（21）。
        XCTAssertEqual(
            classify(quicLong(
                first: 0xC0, version: 0x0000_0001,
                dcid: [UInt8](repeating: 0x11, count: 21),
                scid: [], rest: [0x00, 0x20] + payload),
                port: 443),
            .udp)
        // Initial 的 DCID 短于 8 字节。
        XCTAssertEqual(
            classify(quicLong(
                first: 0xC0, version: 0x0000_0001,
                dcid: [1, 2, 3, 4], scid: [],
                rest: [0x00, 0x20] + payload), port: 443),
            .udp)
        // length varint 超出包长（声明 60、只有 32）。
        XCTAssertEqual(
            classify(quicLong(
                first: 0xC0, version: 0x0000_0001,
                dcid: dcid, scid: [],
                rest: [0x00, 0x3C] + payload), port: 443),
            .udp)
        // token 长度超出包长。
        XCTAssertEqual(
            classify(quicLong(
                first: 0xC0, version: 0x0000_0001,
                dcid: dcid, scid: [],
                rest: [0x3F] + payload), port: 443),
            .udp)
        // 截断：只有首字节+version。
        XCTAssertEqual(
            classify(Data([0xC0, 0, 0, 0, 1]), port: 443),
            .udp)
        // Version Negotiation 版本列表含 0 / 非 4 倍数。
        XCTAssertEqual(
            classify(quicLong(
                first: 0xC0, version: 0,
                dcid: dcid, scid: [],
                rest: u32(0)), port: 443),
            .udp)
        XCTAssertEqual(
            classify(quicLong(
                first: 0xC0, version: 0,
                dcid: dcid, scid: [],
                rest: [0, 0, 0, 1, 0, 0]), port: 443),
            .udp)
        // Retry 过短（不足 token+16 字节标签）。
        XCTAssertEqual(
            classify(quicLong(
                first: 0xF0, version: 0x0000_0001,
                dcid: dcid, scid: [],
                rest: [UInt8](repeating: 0x99, count: 10)),
                port: 443),
            .udp)
    }

    // MARK: QUIC short header（443 启发式）

    func testQUICShortHeaderHeuristic() {
        let packet = Data(
            [0x40] + [UInt8](repeating: 0x42, count: 39))
        XCTAssertEqual(classify(packet, port: 443), .quic)
        // 非 443 不判（无 version/CID 长度可验）。
        XCTAssertEqual(classify(packet, port: 8443), .udp)
        XCTAssertEqual(classify(packet), .udp)
        // 过短（不足 AEAD 标签量级）不判。
        let short = Data(
            [0x40] + [UInt8](repeating: 0x42, count: 10))
        XCTAssertEqual(classify(short, port: 443), .udp)
    }

    // MARK: DNS / 普通 UDP / 随机不误判

    /// DNS 查询 example.com A（可换 ID/标志）。
    private func dnsQuery(id: Int, flags: Int) -> Data {
        var bytes: [UInt8] = u16(id)
        bytes += u16(flags)
        bytes += u16(1)
        bytes += u16(0)
        bytes += u16(0)
        bytes += u16(0)
        for label in ["example", "com"] {
            bytes.append(UInt8(label.count))
            bytes += [UInt8](label.utf8)
        }
        bytes.append(0)
        bytes += u16(1)  // QTYPE=A
        bytes += u16(1)  // QCLASS=IN
        return Data(bytes)
    }

    func testDNSNotMisclassified() {
        let query = dnsQuery(id: 0x1234, flags: 0x0100)
        XCTAssertEqual(classify(query, port: 53), .udp)
        XCTAssertEqual(classify(query, port: 443), .udp)
        // ID 高位恰为 01（short header 形态）发到 443：
        // DNS 形态排除，不误判 QUIC。
        let tricky = dnsQuery(id: 0x5A5A, flags: 0x0100)
        XCTAssertEqual(classify(tricky, port: 443), .udp)
        XCTAssertEqual(classify(tricky, port: 53), .udp)
        // DNS 响应（QR=1）同样不误判。
        var response = [UInt8](
            dnsQuery(id: 0x5A5A, flags: 0x8180))
        response[6] = 0
        response[7] = 1  // ANCOUNT=1
        response += [UInt8]([0xC0, 0x0C])
        response += u16(1)
        response += u16(1)
        response += u32(300)
        response += u16(4)
        response += [UInt8]([93, 184, 216, 34])
        XCTAssertEqual(
            classify(Data(response), port: 443), .udp)
    }

    func testOrdinaryUDPNotMisclassified() {
        // WireGuard 握手发起（类型 1 + 保留 3 字节 0）。
        let wireGuard = Data(
            [0x01, 0, 0, 0]
                + [UInt8](repeating: 0x66, count: 144))
        XCTAssertEqual(classify(wireGuard, port: 443), .udp)
        XCTAssertEqual(classify(wireGuard, port: 51820), .udp)
        // DTLS 记录（0x16 0xFE 0xFD…）。
        let dtls = Data(
            [0x16, 0xFE, 0xFD, 0x00, 0x01]
                + [UInt8](repeating: 0x33, count: 60))
        XCTAssertEqual(classify(dtls, port: 443), .udp)
        // RTP（10 开头）。
        let rtp = Data(
            [0x80, 0x60] + [UInt8](repeating: 0x44, count: 60))
        XCTAssertEqual(classify(rtp, port: 443), .udp)
        // 空包 / 极短包。
        XCTAssertEqual(classify(Data(), port: 443), .udp)
        XCTAssertEqual(
            classify(Data([0x00, 0x01]), port: 3478), .udp)
        XCTAssertEqual(
            classify(Data([0xC0]), port: 443), .udp)
    }

    func testRandomBytesNotMisclassified() {
        // 确定性伪随机（LCG）：非 443 端口上随机字节
        // 不应命中 STUN（cookie/旧式严格校验）或 QUIC
        // long header（已知 version 校验）。
        var state: UInt32 = 0x1234_5678
        func nextByte() -> UInt8 {
            state = state &* 1_664_525 &+ 1_013_904_223
            return UInt8(state >> 24)
        }
        for _ in 0..<200 {
            let length = 20 + Int(nextByte()) % 200
            let packet = Data(
                (0..<length).map { _ in nextByte() })
            XCTAssertEqual(
                classify(packet, port: 3478), .udp,
                "随机包误判：\([UInt8](packet).prefix(8))")
        }
        // 首字节强制 00 开头的随机包也不误判 STUN。
        for _ in 0..<200 {
            var bytes = (0..<64).map { _ in nextByte() }
            bytes[0] &= 0x3F
            XCTAssertEqual(
                classify(Data(bytes), port: 3478), .udp)
        }
    }
}
