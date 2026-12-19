import XCTest
@testable import Orbit

// 第三期 UDP+DNS 纯逻辑测试：IP/UDP 包解析与封装、校验和、
// SOCKS5 UDP 封装、DNS 报文构造/解析、DNS 配置解析、Fake-IP 映射。
// 被测逻辑在 Core/IPPacket.swift 与 Core/DNSPacket.swift
// （Tests target 只依赖 App target，Tunnel 代码不在其中）。

final class IPPacketTests: XCTestCase {

    func testInternetChecksumRFC1071Vector() {
        // RFC 1071 示例：00 01 f2 03 f4 f5 f6 f7 → 校验和 0x220d。
        let bytes: [UInt8] = [0x00, 0x01, 0xf2, 0x03, 0xf4, 0xf5, 0xf6, 0xf7]
        XCTAssertEqual(IPPacket.internetChecksum(bytes), 0x220d)
        // 含校验和字段再算一遍应为 0。
        XCTAssertEqual(IPPacket.internetChecksum(bytes + [0x22, 0x0d]), 0)
    }

    func testIPv4UDPBuildParseRoundTrip() throws {
        let payload = Data("hello udp".utf8)
        let packet = try IPPacket.buildUDP(
            sourceAddress: [8, 8, 8, 8], sourcePort: 53,
            destinationAddress: [10, 0, 0, 2], destinationPort: 53535,
            payload: payload, identification: 0x1234)
        let parsed = try IPPacket.parse(packet)
        XCTAssertEqual(parsed.version, 4)
        XCTAssertTrue(parsed.isUDP)
        XCTAssertEqual(parsed.sourceString, "8.8.8.8")
        XCTAssertEqual(parsed.destinationString, "10.0.0.2")
        let segment = try IPPacket.parseUDP(parsed)
        XCTAssertEqual(segment.sourcePort, 53)
        XCTAssertEqual(segment.destinationPort, 53535)
        XCTAssertEqual(segment.payload, payload)
        XCTAssertNotEqual(segment.checksumField, 0)
    }

    func testIPv6UDPBuildParseRoundTrip() throws {
        let source = try XCTUnwrap(IPAddressFormat.bytes("2001:4860:4860::8888"))
        let destination = try XCTUnwrap(IPAddressFormat.bytes("fd00::2"))
        let packet = try IPPacket.buildUDP(
            sourceAddress: source, sourcePort: 53,
            destinationAddress: destination, destinationPort: 12345,
            payload: Data([1, 2, 3, 4, 5]))
        let parsed = try IPPacket.parse(packet)
        XCTAssertEqual(parsed.version, 6)
        XCTAssertEqual(parsed.sourceString, "2001:4860:4860::8888")
        XCTAssertEqual(parsed.destinationString, "fd00::2")
        let segment = try IPPacket.parseUDP(parsed)
        XCTAssertEqual(segment.payload, Data([1, 2, 3, 4, 5]))
    }

    func testTamperedPayloadFailsUDPChecksum() throws {
        var packet = [UInt8](try IPPacket.buildUDP(
            sourceAddress: [1, 2, 3, 4], sourcePort: 1000,
            destinationAddress: [5, 6, 7, 8], destinationPort: 2000,
            payload: Data("payload".utf8)))
        packet[packet.count - 1] ^= 0xFF
        let parsed = try IPPacket.parse(Data(packet))
        XCTAssertThrowsError(try IPPacket.parseUDP(parsed)) { error in
            XCTAssertEqual(error as? IPPacketError, .badUDPChecksum)
        }
        // 关掉校验时可解析（校验和可选语义）。
        XCTAssertNoThrow(try IPPacket.parseUDP(parsed, verifyChecksum: false))
    }

    func testTamperedHeaderFailsHeaderChecksum() throws {
        var packet = [UInt8](try IPPacket.buildUDP(
            sourceAddress: [1, 2, 3, 4], sourcePort: 1000,
            destinationAddress: [5, 6, 7, 8], destinationPort: 2000,
            payload: Data()))
        packet[8] = 63   // 改 TTL，不修正头校验和
        XCTAssertThrowsError(try IPPacket.parse(Data(packet))) { error in
            XCTAssertEqual(error as? IPPacketError, .badHeaderChecksum)
        }
        XCTAssertNoThrow(try IPPacket.parse(Data(packet),
                                            verifyHeaderChecksum: false))
    }

    func testFragmentedPacketRejected() throws {
        var packet = [UInt8](try IPPacket.buildUDP(
            sourceAddress: [1, 2, 3, 4], sourcePort: 1000,
            destinationAddress: [5, 6, 7, 8], destinationPort: 2000,
            payload: Data("x".utf8)))
        packet[6] |= 0x20   // MF 标志
        XCTAssertThrowsError(try IPPacket.parse(Data(packet))) { error in
            XCTAssertEqual(error as? IPPacketError, .fragmented)
        }
    }

    func testMalformedPacketsRejected() {
        XCTAssertThrowsError(try IPPacket.parse(Data()))
        XCTAssertThrowsError(try IPPacket.parse(Data([0x45, 0x00, 0x00])))  // 截断
        XCTAssertThrowsError(try IPPacket.parse(
            Data([0x50] + [UInt8](repeating: 0, count: 39))))               // 版本 5
    }

    func testTCPPacketIdentified() throws {
        // 以 UDP 包为骨架改协议号为 TCP 并修正头校验和，
        // 验证 UDPRelay 依赖的 isTCP 判定。
        var packet = [UInt8](try IPPacket.buildUDP(
            sourceAddress: [10, 0, 0, 2], sourcePort: 40000,
            destinationAddress: [93, 184, 216, 34], destinationPort: 443,
            payload: Data(repeating: 0, count: 20)))
        packet[9] = IPProtocolNumber.tcp
        packet[10] = 0; packet[11] = 0
        let checksum = IPPacket.internetChecksum(Array(packet[0..<20]))
        packet[10] = UInt8(checksum >> 8)
        packet[11] = UInt8(checksum & 0xFF)
        let parsed = try IPPacket.parse(Data(packet))
        XCTAssertTrue(parsed.isTCP)
        XCTAssertFalse(parsed.isUDP)
    }

    func testBuildUDPRejectsMismatchedAddressFamilies() {
        XCTAssertThrowsError(try IPPacket.buildUDP(
            sourceAddress: [1, 2, 3, 4], sourcePort: 1,
            destinationAddress: [UInt8](repeating: 0, count: 16),
            destinationPort: 2, payload: Data()))
    }
}

final class SocksAddressTests: XCTestCase {

    func testEncodeDecodeDomain() throws {
        let data = try SocksAddress.encode(host: "example.com", port: 443)
        let (address, consumed) = try SocksAddress.decode(data + Data("rest".utf8))
        XCTAssertEqual(address.host, "example.com")
        XCTAssertEqual(address.port, 443)
        XCTAssertNil(address.ipBytes)
        XCTAssertEqual(consumed, data.count)
    }

    func testEncodeDecodeIPv4AndIPv6() throws {
        let v4 = try SocksAddress.encode(host: "93.184.216.34", port: 53)
        let (a4, _) = try SocksAddress.decode(v4)
        XCTAssertEqual(a4.host, "93.184.216.34")
        XCTAssertEqual(a4.ipBytes, [93, 184, 216, 34])

        let v6 = try SocksAddress.encode(host: "2001:db8::1", port: 853)
        let (a6, consumed6) = try SocksAddress.decode(v6)
        XCTAssertEqual(a6.host, "2001:db8::1")
        XCTAssertEqual(a6.port, 853)
        XCTAssertEqual(consumed6, 19)
    }

    func testSocks5UDPDatagramRoundTripAndFragRejected() throws {
        let datagram = try Socks5UDPDatagram.encode(
            host: "example.com", port: 1234, payload: Data("ping".utf8))
        let (address, payload) = try Socks5UDPDatagram.decode(datagram)
        XCTAssertEqual(address.host, "example.com")
        XCTAssertEqual(payload, Data("ping".utf8))

        var fragmented = [UInt8](datagram)
        fragmented[2] = 1   // FRAG 非 0：不支持重组
        XCTAssertThrowsError(try Socks5UDPDatagram.decode(Data(fragmented))) { error in
            XCTAssertEqual(error as? IPPacketError, .fragmented)
        }
    }
}

final class DNSPacketTests: XCTestCase {

    func testMakeQueryAndParse() throws {
        let query = try DNSPacket.makeQuery(id: 0xABCD, name: "www.example.com",
                                            type: DNSRecordType.a)
        let message = try DNSPacket.parse(query)
        XCTAssertEqual(message.id, 0xABCD)
        XCTAssertFalse(message.isResponse)
        XCTAssertTrue(message.recursionDesired)
        XCTAssertEqual(message.questions.count, 1)
        XCTAssertEqual(message.questions[0].name, "www.example.com")
        XCTAssertEqual(message.questions[0].type, DNSRecordType.a)
        XCTAssertTrue(message.answers.isEmpty)
    }

    func testErrorResponseNXDOMAIN() throws {
        let query = try DNSPacket.makeQuery(id: 42, name: "ads.example.com",
                                            type: DNSRecordType.a)
        let response = try DNSPacket.makeErrorResponse(
            query: query, responseCode: DNSResponseCode.nameError)
        let message = try DNSPacket.parse(response)
        XCTAssertEqual(message.id, 42)
        XCTAssertTrue(message.isResponse)
        XCTAssertTrue(message.recursionAvailable)
        XCTAssertEqual(message.responseCode, DNSResponseCode.nameError)
        XCTAssertEqual(message.questions.first?.name, "ads.example.com")
        XCTAssertTrue(message.answers.isEmpty)
    }

    func testFakeIPResponse() throws {
        let query = try DNSPacket.makeQuery(id: 7, name: "video.example.com",
                                            type: DNSRecordType.a)
        let response = try DNSPacket.makeFakeIPResponse(
            query: query, fakeIPv4: [198, 18, 0, 9], ttl: 60)
        let message = try DNSPacket.parse(response)
        XCTAssertEqual(message.responseCode, DNSResponseCode.noError)
        XCTAssertEqual(message.answers.count, 1)
        // 应答名经压缩指针解码应还原为问题域名。
        XCTAssertEqual(message.answers[0].name, "video.example.com")
        XCTAssertEqual(message.answers[0].ipString, "198.18.0.9")
        XCTAssertEqual(message.answers[0].ttl, 60)
    }

    func testEmptyResponseForAAAA() throws {
        let query = try DNSPacket.makeQuery(id: 9, name: "example.com",
                                            type: DNSRecordType.aaaa)
        let message = try DNSPacket.parse(
            try DNSPacket.makeEmptyResponse(query: query))
        XCTAssertEqual(message.responseCode, DNSResponseCode.noError)
        XCTAssertTrue(message.answers.isEmpty)
    }

    func testCompressionPointerLoopRejected() {
        // 问题名是指向自身（偏移 12）的压缩指针，须拒绝而非死循环。
        var bytes: [UInt8] = [0, 1, 0x01, 0x00, 0, 1, 0, 0, 0, 0, 0, 0]
        bytes += [0xC0, 0x0C, 0, 1, 0, 1]
        XCTAssertThrowsError(try DNSPacket.parse(Data(bytes)))
    }

    func testTruncatedMessageRejected() {
        XCTAssertThrowsError(try DNSPacket.parse(Data([0, 1, 2, 3])))
        XCTAssertThrowsError(try DNSPacket.makeErrorResponse(
            query: Data([0, 1]), responseCode: DNSResponseCode.refused))
    }
}

final class DNSConfigTests: XCTestCase {

    func testParseGeneral() {
        let config = DNSConfig.parse(general: [
            "dns-server": "223.5.5.5, 8.8.8.8:5353, [2001:4860:4860::8888]:53",
            "encrypted-dns-server": "https://dns.example.com/dns-query",
            "fake-ip": "true",
            "fake-ip-range": "198.18.0.1/16",
        ])
        XCTAssertTrue(config.hasExplicitDNSSettings)
        XCTAssertEqual(config.servers, [
            DNSServerEndpoint(host: "223.5.5.5", port: 53),
            DNSServerEndpoint(host: "8.8.8.8", port: 5353),
            DNSServerEndpoint(host: "2001:4860:4860::8888", port: 53),
        ])
        XCTAssertEqual(config.dohURL?.absoluteString,
                       "https://dns.example.com/dns-query")
        XCTAssertTrue(config.fakeIPEnabled)
        XCTAssertEqual(config.fakeIPRange, "198.18.0.1/16")
        XCTAssertTrue(config.issues.isEmpty)
    }

    func testDefaultsAndCaseInsensitiveKeys() {
        let empty = DNSConfig.parse(general: [:])
        XCTAssertFalse(empty.hasExplicitDNSSettings)
        XCTAssertFalse(empty.fakeIPEnabled)   // Fake-IP 默认关
        XCTAssertTrue(empty.servers.isEmpty)
        XCTAssertNil(empty.dohURL)

        let mixed = DNSConfig.parse(general: ["DNS-Server": "1.1.1.1",
                                              "Fake-IP": "yes"])
        XCTAssertEqual(mixed.servers, [DNSServerEndpoint(host: "1.1.1.1")])
        XCTAssertTrue(mixed.fakeIPEnabled)
    }

    func testSystemAndInvalidEntriesReported() {
        let config = DNSConfig.parse(general: [
            "dns-server": "system, 8.8.8.8",
            "encrypted-dns-server": "http://insecure.example.com/dns-query",
        ])
        XCTAssertEqual(config.servers, [DNSServerEndpoint(host: "8.8.8.8")])
        // system 是合法条目（用网络下发的解析器），不报 issue；
        // 只有非 https 的 DoH 被拒绝并报 1 条 issue。
        XCTAssertTrue(config.useSystemServers)
        XCTAssertNil(config.dohURL)   // 非 https 的 DoH 被拒绝
        XCTAssertEqual(config.issues.count, 1)
        XCTAssertTrue(config.issues.first?.contains("insecure.example.com")
                      ?? false)
    }
}

final class FakeIPPoolTests: XCTestCase {

    func testAllocationStableAndRestorable() throws {
        let pool = try XCTUnwrap(FakeIPPool(cidr: "198.18.0.1/16"))
        let first = pool.fakeIP(forDomain: "a.example.com")
        let second = pool.fakeIP(forDomain: "b.example.com")
        XCTAssertEqual(IPAddressFormat.string(first), "198.18.0.1")
        XCTAssertEqual(IPAddressFormat.string(second), "198.18.0.2")
        // 同域名（含大小写/尾点差异）恒得同一假 IP。
        XCTAssertEqual(pool.fakeIP(forDomain: "A.Example.COM."), first)
        XCTAssertEqual(pool.domain(forFakeIP: first), "a.example.com")
        XCTAssertEqual(pool.domain(forFakeIP: "198.18.0.2"), "b.example.com")
        XCTAssertEqual(pool.count, 2)
    }

    func testContainsAndRouteStrings() throws {
        let pool = try XCTUnwrap(FakeIPPool(cidr: "198.18.0.1/16"))
        XCTAssertTrue(pool.contains("198.18.5.5"))
        XCTAssertFalse(pool.contains("198.19.0.1"))
        XCTAssertFalse(pool.contains("example.com"))
        XCTAssertEqual(pool.networkString, "198.18.0.0")
        XCTAssertEqual(pool.subnetMaskString, "255.255.0.0")
        XCTAssertNil(pool.domain(forFakeIP: "198.18.9.9"))   // 网段内但无映射
    }

    func testLRUEviction() throws {
        // /30 可用地址 2 个（.1/.2），容量 2。
        let pool = try XCTUnwrap(FakeIPPool(cidr: "198.18.0.1/30", capacity: 2))
        let ipA = pool.fakeIP(forDomain: "a.example.com")
        let ipB = pool.fakeIP(forDomain: "b.example.com")
        // 触碰 A 使其成为最近使用，B 成为 LRU。
        XCTAssertEqual(pool.domain(forFakeIP: ipA), "a.example.com")
        let ipC = pool.fakeIP(forDomain: "c.example.com")
        XCTAssertEqual(pool.count, 2)
        XCTAssertEqual(pool.domain(forFakeIP: ipA), "a.example.com")
        XCTAssertEqual(pool.domain(forFakeIP: ipC), "c.example.com")
        XCTAssertEqual(ipC, ipB)   // 复用被淘汰 B 的地址
    }

    func testInvalidCIDRRejected() {
        XCTAssertNil(FakeIPPool(cidr: "198.18.0.1/33"))
        XCTAssertNil(FakeIPPool(cidr: "198.18.0.1/32"))
        XCTAssertNil(FakeIPPool(cidr: "example.com/16"))
        XCTAssertNil(FakeIPPool(cidr: "198.18.0.1"))
    }
}
