import XCTest
@testable import Orbit

// Trojan UDP ASSOCIATE / VLESS cmd=2 / VMess cmd=2 的帧格式、
// 会话与配置接线测试。假字节流复用 ProtocolBatchATests 的
// FakeStream；线格式向量按各协议公开规范构造。

// MARK: - Trojan UDP

final class TrojanUDPTests: XCTestCase {

    func testRequestHeaderUDPAssociate() throws {
        // SHA224("password") 的 hex + CRLF + 0x03 + IPv4 地址头 + CRLF
        let header = try TrojanVLESS.trojanRequestHeader(
            password: "password", command: 0x03,
            targetHost: "1.2.3.4", targetPort: 53)
        let expected = "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
            + "\r\n"
        XCTAssertEqual(String(decoding: header.prefix(58), as: UTF8.self),
                       expected)
        XCTAssertEqual([UInt8](header.dropFirst(58)),
                       [0x03, 0x01, 1, 2, 3, 4, 0x00, 0x35, 0x0D, 0x0A])
    }

    func testFrameEncodeDecodeSplitAndCoalesced() throws {
        let addressHeader = try ProxyAddress.encode(
            host: "example.com", port: 443, style: .socks)
        let frame1 = try TrojanUDPFrameDecoder.encode(
            addressHeader: addressHeader, payload: Data("hello".utf8))
        // 地址头 + 长度(2) + CRLF + payload
        XCTAssertEqual([UInt8](frame1.prefix(2)), [0x03, 11])
        let lengthOffset = addressHeader.count
        XCTAssertEqual([UInt8](frame1[lengthOffset..<(lengthOffset + 4)]),
                       [0x00, 0x05, 0x0D, 0x0A])

        let v6Header = try ProxyAddress.encode(
            host: "2001:db8::1", port: 853, style: .socks)
        let frame2 = try TrojanUDPFrameDecoder.encode(
            addressHeader: v6Header, payload: Data())
        var decoder = TrojanUDPFrameDecoder()
        var frames: [(address: SocksAddress, payload: Data)] = []
        // 逐字节喂入，容忍任意分片；两帧粘包同理。
        for byte in frame1 + frame2 {
            frames += try decoder.feed(Data([byte]))
        }
        XCTAssertEqual(frames.count, 2)
        XCTAssertEqual(frames[0].address.host, "example.com")
        XCTAssertEqual(frames[0].address.port, 443)
        XCTAssertEqual(frames[0].payload, Data("hello".utf8))
        XCTAssertEqual(frames[1].address.host, "2001:db8::1")
        XCTAssertEqual(frames[1].address.port, 853)
        XCTAssertEqual(frames[1].payload, Data())
        try decoder.finish()
    }

    func testFrameDecoderRejectsBadInput() throws {
        var badATYP = TrojanUDPFrameDecoder()
        XCTAssertThrowsError(try badATYP.feed(Data([0x02, 1, 2, 3])))

        let addressHeader = try ProxyAddress.encode(
            host: "1.2.3.4", port: 53, style: .socks)
        var badCRLF = TrojanUDPFrameDecoder()
        var frame = try TrojanUDPFrameDecoder.encode(
            addressHeader: addressHeader, payload: Data("x".utf8))
        frame[addressHeader.count + 2] = 0x00
        XCTAssertThrowsError(try badCRLF.feed(frame))

        var truncated = TrojanUDPFrameDecoder()
        _ = try truncated.feed(Data(frame.prefix(5)))
        XCTAssertThrowsError(try truncated.finish())

        XCTAssertThrowsError(try TrojanUDPFrameDecoder.encode(
            addressHeader: addressHeader,
            payload: Data(repeating: 0, count: 65536)))
    }

    func testSessionHeaderWithFirstDatagram() async throws {
        let fake = FakeStream()
        let header = try TrojanVLESS.trojanRequestHeader(
            password: "password", command: 0x03,
            targetHost: "8.8.8.8", targetPort: 53)
        let addressHeader = try ProxyAddress.encode(
            host: "8.8.8.8", port: 53, style: .socks)
        let session = TrojanUDPSession(
            base: fake, requestHeader: header,
            addressHeader: addressHeader)
        try await session.sendDatagram(Data("query".utf8))
        // 首包 = 请求头 + 帧，同一次发送。
        XCTAssertEqual(fake.sentChunks.count, 1)
        XCTAssertTrue(fake.sent.starts(with: header))
        try await session.sendDatagram(Data("query2".utf8))
        XCTAssertEqual(fake.sentChunks.count, 2)
        XCTAssertEqual(
            fake.sentChunks[1],
            try TrojanUDPFrameDecoder.encode(
                addressHeader: addressHeader,
                payload: Data("query2".utf8)))

        // 响应帧分两块到达，逐个交付；EOF 后 nil。
        let response = try TrojanUDPFrameDecoder.encode(
            addressHeader: addressHeader, payload: Data("answer".utf8))
        fake.feed(Data(response.prefix(4)))
        fake.feed(Data(response.dropFirst(4)))
        let received = try await session.receiveDatagram()
        XCTAssertEqual(received, Data("answer".utf8))
        fake.feedEOF()
        let eof = try await session.receiveDatagram()
        XCTAssertNil(eof)
    }
}

// MARK: - VLESS UDP

final class VLESSUDPTests: XCTestCase {
    private let uuid = Data((0..<16).map(UInt8.init))

    func testRequestHeaderUDP() throws {
        let header = try TrojanVLESS.vlessRequestHeader(
            uuid: uuid, flow: "", command: 0x02,
            targetHost: "example.com", targetPort: 53)
        var expected = Data([0x00])
        expected += uuid
        expected += Data([0x00, 0x02, 0x00, 0x35, 0x02, 11])
        expected += Data("example.com".utf8)
        XCTAssertEqual(header, expected)

        // Vision：addon 带 flow，cmd 仍为 2（UDP 不走 padding）。
        let vision = try TrojanVLESS.vlessRequestHeader(
            uuid: uuid, flow: "xtls-rprx-vision", command: 0x02,
            targetHost: "1.2.3.4", targetPort: 443)
        let bytes = [UInt8](vision)
        XCTAssertEqual(bytes[17], 18)              // addonLen
        XCTAssertEqual(Array(bytes[18..<20]), [0x0A, 0x10])
        XCTAssertEqual(String(decoding: bytes[20..<36], as: UTF8.self),
                       "xtls-rprx-vision")
        XCTAssertEqual(bytes[36], 0x02)            // cmd UDP
        XCTAssertEqual(Array(bytes[37..<39]), [0x01, 0xBB])
        XCTAssertEqual(Array(bytes[39..<44]), [0x01, 1, 2, 3, 4])
    }

    func testFrameDecoderResponseHeaderAndSplit() throws {
        var decoder = VLESSUDPFrameDecoder()
        // 响应头 version=0 + addonLen=2 + addon，随后两帧
        // （含零长帧）逐字节喂入。
        var wire = Data([0x00, 0x02, 0x0A, 0x00])
        wire += try VLESSUDPFrameDecoder.encode(payload: Data("one".utf8))
        wire += try VLESSUDPFrameDecoder.encode(payload: Data())
        wire += try VLESSUDPFrameDecoder.encode(payload: Data("three".utf8))
        var frames: [Data] = []
        for byte in wire {
            frames += try decoder.feed(Data([byte]))
        }
        XCTAssertEqual(frames, [Data("one".utf8), Data(),
                                Data("three".utf8)])
        try decoder.finish()

        var badVersion = VLESSUDPFrameDecoder()
        XCTAssertThrowsError(try badVersion.feed(Data([0x01, 0x00])))

        var truncated = VLESSUDPFrameDecoder()
        _ = try truncated.feed(Data([0x00, 0x00, 0x00, 0x05, 0x78]))
        XCTAssertThrowsError(try truncated.finish())

        XCTAssertThrowsError(try VLESSUDPFrameDecoder.encode(
            payload: Data(repeating: 0, count: 65536)))
    }

    func testSessionSendReceive() async throws {
        let fake = FakeStream()
        let header = try TrojanVLESS.vlessRequestHeader(
            uuid: uuid, flow: "", command: 0x02,
            targetHost: "8.8.4.4", targetPort: 53)
        let session = VLESSUDPSession(base: fake, requestHeader: header)
        try await session.sendDatagram(Data("ping".utf8))
        XCTAssertEqual(fake.sentChunks.count, 1)
        XCTAssertEqual(fake.sent,
                       header + Data([0x00, 0x04]) + Data("ping".utf8))

        fake.feed(Data([0x00, 0x00, 0x00, 0x04]) + Data("pong".utf8))
        let received = try await session.receiveDatagram()
        XCTAssertEqual(received, Data("pong".utf8))
        fake.feedEOF()
        let eof = try await session.receiveDatagram()
        XCTAssertNil(eof)
    }

    private func vlessNode(options: [String: String]) -> ProxyNode {
        ProxyNode(name: "VL", kind: .vless, host: "vl.example.com",
                  port: 443, options: options)
    }

    func testVisionUDPFlowPolicy() throws {
        let uuidOption = "11111111-2222-3333-4444-555555555555"
        // plain vision 拦截 UDP/443，其它端口放行。
        let vision = vlessNode(options: [
            "uuid": uuidOption, "security": "tls",
            "flow": "xtls-rprx-vision"])
        XCTAssertThrowsError(
            try TrojanVLESS.validateVLESSUDP(node: vision,
                                             targetPort: 443))
        let info = try TrojanVLESS.validateVLESSUDP(
            node: vision, targetPort: 53)
        XCTAssertEqual(info.wireFlow, "xtls-rprx-vision")
        XCTAssertFalse(info.allowUDP443)

        // -udp443 变体放行 UDP/443，线格式 flow 规范化。
        let udp443 = vlessNode(options: [
            "uuid": uuidOption, "security": "tls",
            "flow": "xtls-rprx-vision-udp443"])
        let info443 = try TrojanVLESS.validateVLESSUDP(
            node: udp443, targetPort: 443)
        XCTAssertEqual(info443.wireFlow, "xtls-rprx-vision")
        XCTAssertTrue(info443.allowUDP443)
        XCTAssertEqual(
            TrojanVLESS.normalizedNodeForTCP(udp443).option("flow"),
            "xtls-rprx-vision")

        // 未知 flow、Vision+WS、Vision 无 TLS 明确报错。
        XCTAssertThrowsError(try TrojanVLESS.validateVLESSUDP(
            node: vlessNode(options: ["uuid": uuidOption,
                                      "flow": "xtls-rprx-direct"]),
            targetPort: 53))
        XCTAssertThrowsError(try TrojanVLESS.validateVLESSUDP(
            node: vlessNode(options: [
                "uuid": uuidOption, "security": "tls",
                "transport": "ws", "flow": "xtls-rprx-vision"]),
            targetPort: 53))
        XCTAssertThrowsError(try TrojanVLESS.validateVLESSUDP(
            node: vlessNode(options: [
                "uuid": uuidOption, "security": "none",
                "flow": "xtls-rprx-vision"]),
            targetPort: 53))
        // 无 flow 的 WS UDP 允许（长度前缀帧在 WS 之上）。
        _ = try TrojanVLESS.validateVLESSUDP(
            node: vlessNode(options: ["uuid": uuidOption,
                                      "transport": "ws"]),
            targetPort: 443)
    }
}

// MARK: - VMess UDP

final class VMessUDPTests: XCTestCase {

    func testInstructionCommandUDP() throws {
        let instruction = try VMess.buildInstruction(
            bodyIV: Data(repeating: 1, count: 16),
            bodyKey: Data(repeating: 2, count: 16),
            responseAuth: 0x5A, security: .aes128GCM, command: 0x02,
            targetHost: "example.com", targetPort: 53,
            paddingLength: 0)
        let bytes = [UInt8](instruction)
        XCTAssertEqual(bytes[37], 0x02)            // cmd UDP
        XCTAssertEqual((Int(bytes[38]) << 8) | Int(bytes[39]), 53)
        let checksum = [UInt8](instruction.suffix(4)).reduce(UInt32(0)) {
            ($0 << 8) | UInt32($1)
        }
        XCTAssertEqual(checksum,
                       VMess.fnv1a32(Data(instruction.dropLast(4))))
    }

    private func encodeChunk(_ payload: Data, key: Data, iv: Data,
                             count: UInt16) throws -> Data {
        let sealed = try VMess.aesGCMSeal(
            payload, key: key,
            nonce: VMess.chunkNonce(count: count, bodyIV: iv), aad: nil)
        return Data([UInt8(sealed.count >> 8),
                     UInt8(sealed.count & 0xFF)]) + sealed
    }

    func testDatagramChunkBoundary() async throws {
        let fake = FakeStream()
        let bodyIV = Data(repeating: 1, count: 16)
        let bodyKey = Data(repeating: 2, count: 16)
        let stream = VMessStream(
            base: fake, security: .aes128GCM, requestBodyIV: bodyIV,
            requestBodyKey: bodyKey, responseAuth: 0x5A)
        XCTAssertEqual(stream.maxDatagramPayload, 16368)

        // 发送：一个数据报恰好一个数据块。
        try await stream.sendDatagram(Data("query".utf8))
        let wire = [UInt8](fake.sent)
        let length = (Int(wire[0]) << 8) | Int(wire[1])
        XCTAssertEqual(wire.count, 2 + length)
        let plain = try VMess.aesGCMOpen(
            Data(wire[2..<(2 + length)]), key: bodyKey,
            nonce: VMess.chunkNonce(count: 0, bodyIV: bodyIV), aad: nil)
        XCTAssertEqual(plain, Data("query".utf8))

        // 零长与超限明确报错，不拆包。
        do {
            try await stream.sendDatagram(Data())
            XCTFail("零长数据报应报错")
        } catch {}
        do {
            try await stream.sendDatagram(
                Data(repeating: 0, count: 16369))
            XCTFail("超限数据报应报错")
        } catch {}

        // 接收：响应头 + 两块 + 结束块一次喂入，逐块交付不合并。
        let response = VMess.responseKeyIV(requestBodyKey: bodyKey,
                                           requestBodyIV: bodyIV)
        var inbound = VMess.sealResponseHeader(
            responseKey: response.key, responseIV: response.iv,
            content: Data([0x5A, 0, 0, 0]))
        inbound += try encodeChunk(Data("first".utf8),
                                   key: response.key, iv: response.iv,
                                   count: 0)
        inbound += try encodeChunk(Data("second".utf8),
                                   key: response.key, iv: response.iv,
                                   count: 1)
        inbound += try encodeChunk(Data(), key: response.key,
                                   iv: response.iv, count: 2)
        fake.feed(inbound)
        let first = try await stream.receiveDatagram()
        XCTAssertEqual(first, Data("first".utf8))
        let second = try await stream.receiveDatagram()
        XCTAssertEqual(second, Data("second".utf8))
        let eof = try await stream.receiveDatagram()
        XCTAssertNil(eof)
    }
}

// MARK: - 配置 / URI 接线

final class UDPWiringTests: XCTestCase {

    func testUDPRelaySwitchParsing() throws {
        func node(_ options: [String: String]) -> ProxyNode {
            ProxyNode(name: "N", kind: .trojan, host: "h.example.com",
                      port: 443, password: "x", options: options)
        }
        XCTAssertTrue(try Upstream.udpRelayEnabled(node: node([:])))
        XCTAssertTrue(try Upstream.udpRelayEnabled(
            node: node(["udp-relay": "true"])))
        XCTAssertFalse(try Upstream.udpRelayEnabled(
            node: node(["udp": "false"])))
        XCTAssertFalse(try Upstream.udpRelayEnabled(
            node: node(["udp-relay": "0"])))
        XCTAssertThrowsError(try Upstream.udpRelayEnabled(
            node: node(["udp": "true", "udp-relay": "false"])))
        XCTAssertThrowsError(try Upstream.udpRelayEnabled(
            node: node(["udp-relay": "maybe"])))
    }

    func testUnknownOptionsRejected() throws {
        let trojan = ProxyNode(
            name: "TJ", kind: .trojan, host: "tj.example.com",
            port: 443, password: "x",
            options: ["sni": "tj.example.com", "udp-relay": "true"])
        try Upstream.validateStreamNodeOptions(node: trojan)
        XCTAssertThrowsError(try Upstream.validateStreamNodeOptions(
            node: ProxyNode(name: "TJ", kind: .trojan,
                            host: "tj.example.com", port: 443,
                            password: "x", options: ["ech": "abc"])))
        // 非 REALITY 的 fp（uTLS 指纹）未实现，明确报错；
        // REALITY 节点带 fp 合法。
        XCTAssertThrowsError(try Upstream.validateStreamNodeOptions(
            node: ProxyNode(name: "VL", kind: .vless,
                            host: "vl.example.com", port: 443,
                            options: ["uuid": "u", "security": "tls",
                                      "fp": "chrome"])))
        try Upstream.validateStreamNodeOptions(
            node: ProxyNode(name: "VL", kind: .vless,
                            host: "vl.example.com", port: 443,
                            options: ["uuid": "u",
                                      "security": "reality",
                                      "fp": "chrome", "pbk": "k"]))
        // underlying-proxy 链式对 Swift 协议（trojan/vless/vmess
        // 等经 Upstream.dial）已实现，校验须放行；未实现的
        // interface 仍明确报错，不静默忽略。
        try Upstream.validateStreamNodeOptions(
            node: ProxyNode(name: "VM", kind: .vmess,
                            host: "vm.example.com", port: 443,
                            options: ["uuid": "u",
                                      "underlying-proxy": "P"]))
        XCTAssertThrowsError(try Upstream.validateStreamNodeOptions(
            node: ProxyNode(name: "VM", kind: .vmess,
                            host: "vm.example.com", port: 443,
                            options: ["uuid": "u",
                                      "interface": "en0"])))
    }

    func testURIUDPSwitchCanonicalization() throws {
        let trojan = try XCTUnwrap(NodeURI.parse(
            "trojan://secret@tj.example.com:443?udp=false&sni=tj.example.com#TJ"))
        XCTAssertEqual(trojan.option("udp-relay"), "false")
        XCTAssertFalse(try Upstream.udpRelayEnabled(node: trojan))

        let vless = try XCTUnwrap(NodeURI.parse(
            "vless://11111111-2222-3333-4444-555555555555@vl.example.com:443"
            + "?security=tls&flow=xtls-rprx-vision-udp443&udp_relay=1#VL"))
        XCTAssertEqual(vless.option("flow"), "xtls-rprx-vision-udp443")
        XCTAssertEqual(vless.option("udp-relay"), "1")
        XCTAssertTrue(try Upstream.udpRelayEnabled(node: vless))
    }

    func testVMessJSONUDPAndUnknownField() throws {
        let json = """
        {"v":"2","ps":"VM","add":"vm.example.com","port":"443",\
        "id":"11111111-2222-3333-4444-555555555555","aid":"0",\
        "scy":"aes-128-gcm","net":"tcp","type":"none","tls":"tls",\
        "sni":"vm.example.com","udp":"false","fp":"chrome"}
        """
        let uri = "vmess://" + Data(json.utf8).base64EncodedString()
        let node = try XCTUnwrap(NodeURI.parse(uri))
        XCTAssertEqual(node.option("udp-relay"), "false")
        // 未知字段 fp 保留，连接校验明确报错。
        XCTAssertEqual(node.option("fp"), "chrome")
        XCTAssertThrowsError(
            try Upstream.validateStreamNodeOptions(node: node))
    }

    func testConnectUDPRejectsDisabledAndReality() async {
        let disabled = ProxyNode(
            name: "TJ", kind: .trojan, host: "tj.example.com",
            port: 443, password: "x", options: ["udp-relay": "false"])
        do {
            _ = try await Upstream.connectUDP(
                node: disabled, targetHost: "8.8.8.8", targetPort: 53)
            XCTFail("udp-relay=false 应报错")
        } catch {}

        let reality = ProxyNode(
            name: "VL", kind: .vless, host: "vl.example.com",
            port: 443,
            options: ["uuid": "11111111-2222-3333-4444-555555555555",
                      "security": "reality", "pbk": "k",
                      "sni": "www.example.com"])
        do {
            _ = try await Upstream.connectUDP(
                node: reality, targetHost: "8.8.8.8", targetPort: 53)
            XCTFail("REALITY UDP 应走 Rust 分派并在此报错")
        } catch {}
    }
}
