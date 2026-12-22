import XCTest
import CryptoKit
@testable import Orbit

// 阶段二协议批次 A 测试：SS2022（BLAKE3/AEAD 帧/UDP/obfs）、
// VMess AEAD、Trojan WS/gRPC 配置、VLESS gRPC（HPACK/HTTP2/gun）。
// 假服务器均在本文件内以公开规范原语脚本化，不依赖真实服务端。

// MARK: - 假字节流

final class FakeStream: ByteStream, @unchecked Sendable {
    private let lock = NSLock()
    private(set) var sentChunks: [Data] = []
    private var inbound: [Data] = []
    private var waiters: [CheckedContinuation<Data?, Error>] = []
    private var eof = false
    private(set) var closedWrite = false

    var sent: Data { sentChunks.reduce(Data(), +) }

    func send(_ data: Data) async throws {
        lock.lock()
        sentChunks.append(data)
        lock.unlock()
    }

    func receive() async throws -> Data? {
        try await withCheckedThrowingContinuation { cont in
            lock.lock()
            if !inbound.isEmpty {
                let out = inbound.removeFirst()
                lock.unlock()
                cont.resume(returning: out)
            } else if eof {
                lock.unlock()
                cont.resume(returning: nil)
            } else {
                waiters.append(cont)
                lock.unlock()
            }
        }
    }

    func feed(_ data: Data) {
        lock.lock()
        if waiters.isEmpty {
            inbound.append(data)
            lock.unlock()
        } else {
            let waiter = waiters.removeFirst()
            lock.unlock()
            waiter.resume(returning: data)
        }
    }

    func feedEOF() {
        lock.lock()
        eof = true
        let pending = waiters
        waiters = []
        lock.unlock()
        for waiter in pending { waiter.resume(returning: nil) }
    }

    func cancel() { feedEOF() }

    func closeWrite() async {
        lock.lock()
        closedWrite = true
        lock.unlock()
    }
}

private func hexData(_ hex: String) -> Data {
    var out = Data()
    var index = hex.startIndex
    while index < hex.endIndex {
        let next = hex.index(index, offsetBy: 2)
        out.append(UInt8(hex[index..<next], radix: 16)!)
        index = next
    }
    return out
}

private func hexString(_ data: Data) -> String {
    data.map { String(format: "%02x", $0) }.joined()
}

// MARK: - 密码原语向量

final class CryptoPrimitiveTests: XCTestCase {
    func testBlake3Vectors() {
        XCTAssertEqual(hexString(Blake3.hash(Data())),
                       "af1349b9f5f9a1a6a0404dea36dcc9499bcb25c9adc112b7cc9a93cae41f3262")
        XCTAssertEqual(hexString(Blake3.hash(Data("abc".utf8))),
                       "6437b3ac38465133ffb63b75273a8db548c558465d79db03fd359c6cd5bd9d85")
        XCTAssertEqual(hexString(Blake3.hash(Data([0, 1, 2]))),
                       "e1be4d7a8ab5560aa4199eea339849ba8e293d55ca0a81006726d184519e647f")
        // 多 chunk 树形合并（官方向量输入模式 i % 251）
        let pattern2049 = Data((0..<2049).map { UInt8($0 % 251) })
        XCTAssertEqual(hexString(Blake3.hash(pattern2049)),
                       "5f4d72f40d7a5f82b15ca2b2e44b1de3c2ef86c426c95c1af0b6879522563030")
        let pattern1025 = Data((0..<1025).map { UInt8($0 % 251) })
        XCTAssertEqual(hexString(Blake3.hash(pattern1025)),
                       "d00278ae47eb27b34faecf67b4fe263f82d5412916c1ffd97c8cb7fb814b8444")
    }

    func testBlake3DeriveKey() {
        XCTAssertEqual(
            hexString(Blake3.deriveKey(context: "hashandcipher 2026 demo",
                                       keyMaterial: Data("abc".utf8))),
            "45cb405836ce1e1dbbf591b1fec1dceedfe9993494575140b0a5a9eac6cb47c5")
        // SS2022 会话子密钥：PSK=0..<16、salt=16..<32
        let subkey = Shadowsocks2022.sessionSubkey(
            psk: Data((0..<16).map(UInt8.init)),
            salt: Data((16..<32).map(UInt8.init)), keyLength: 32)
        XCTAssertEqual(hexString(subkey),
                       "bc32fb8d5205f7b84f9691dfb9f04ff344ce477c416be1d79c419b9e2c04c3e9")
    }

    func testAESBlockVectors() {
        let plain = hexData("00112233445566778899aabbccddeeff")
        XCTAssertEqual(
            hexString(AESBlock.encrypt(key: Data((0..<16).map(UInt8.init)),
                                       block: plain)),
            "69c4e0d86a7b0430d8cdb78070b4c55a")
        XCTAssertEqual(
            hexString(AESBlock.encrypt(key: Data((0..<32).map(UInt8.init)),
                                       block: plain)),
            "8ea2b7ca516745bfeafc49904b496089")
        let key = Data((0..<32).map(UInt8.init))
        XCTAssertEqual(AESBlock.decrypt(
            key: key, block: AESBlock.encrypt(key: key, block: plain)), plain)
    }

    // 以下三项原为单个 testHChaChaAndXChaCha，CI x86_64 模拟器上
    // 该测试曾两次 unexpected exit 后重启判失败（断言本身全过）。
    // 拆开并加阶段打印，崩溃时可从日志定位段落；AEAD 本体已改
    // 纯 Swift 实现（ChaChaPoly1305），不再走 CryptoKit ChaChaPoly。
    func testHChaCha20Vector() {
        print("[CryptoPrimitiveTests] hChaCha20 vector start")
        // draft-irtf-cfrg-xchacha HChaCha20 向量
        let subkey = XChaChaPoly.hChaCha20(
            key: Data((0..<32).map(UInt8.init)),
            nonce16: hexData("000000090000004a0000000031415927"))
        XCTAssertEqual(hexString(subkey),
                       "82413b4227b27bfed30e42508a877d73a0f9e4d58a74a853c12ec41326d3ecdc")
        print("[CryptoPrimitiveTests] hChaCha20 vector done")
    }

    func testChaChaPoly1305RFC8439Vector() {
        print("[CryptoPrimitiveTests] RFC8439 AEAD vector start")
        // RFC 8439 A.5 ChaCha20-Poly1305 AEAD 向量（含 AAD）
        let key = hexData("808182838485868788898a8b8c8d8e8f"
                          + "909192939495969798999a9b9c9d9e9f")
        let nonce = hexData("070000004041424344454647")
        let aad = hexData("50515253c0c1c2c3c4c5c6c7")
        let plaintext = Data(("Ladies and Gentlemen of the class of '99: "
            + "If I could offer you only one tip for the future, "
            + "sunscreen would be it.").utf8)
        let sealed = ChaChaPoly1305.seal(plaintext, key: key,
                                         nonce12: nonce, aad: aad)
        XCTAssertEqual(hexString(Data(sealed.suffix(16))),
                       "1ae10b594f09e26a7e902ecbd0600691")
        XCTAssertEqual(hexString(Data(sealed.prefix(16))),
                       "d31a8d34648e60db7b86afbc53ef7ec2")
        XCTAssertEqual(ChaChaPoly1305.open(sealed, key: key,
                                           nonce12: nonce, aad: aad),
                       plaintext)
        print("[CryptoPrimitiveTests] RFC8439 AEAD vector done")
    }

    func testXChaChaSealOpen() throws {
        print("[CryptoPrimitiveTests] XChaCha seal/open start")
        let key = Data(repeating: 7, count: 32)
        let nonce = Data(repeating: 3, count: 24)
        let sealed = try XChaChaPoly.seal(Data("hello".utf8), key: key,
                                          nonce24: nonce)
        // 精确密文+tag 向量（独立实现交叉验证），防回归
        XCTAssertEqual(hexString(sealed),
                       "ec6327771a73462fdee636aaf289c305ac6521b35b")
        print("[CryptoPrimitiveTests] XChaCha seal done")
        XCTAssertEqual(try XChaChaPoly.open(sealed, key: key, nonce24: nonce),
                       Data("hello".utf8))
        print("[CryptoPrimitiveTests] XChaCha open done")
    }

    func testXChaChaTamperRejected() throws {
        print("[CryptoPrimitiveTests] XChaCha tamper start")
        let key = Data(repeating: 7, count: 32)
        let nonce = Data(repeating: 3, count: 24)
        let sealed = try XChaChaPoly.seal(Data("hello".utf8), key: key,
                                          nonce24: nonce)
        var tamperedCiphertext = sealed
        tamperedCiphertext[tamperedCiphertext.startIndex] ^= 1
        XCTAssertThrowsError(try XChaChaPoly.open(
            tamperedCiphertext, key: key, nonce24: nonce))
        var tamperedTag = sealed
        tamperedTag[tamperedTag.endIndex - 1] ^= 1
        XCTAssertThrowsError(try XChaChaPoly.open(
            tamperedTag, key: key, nonce24: nonce))
        XCTAssertThrowsError(try XChaChaPoly.open(
            Data(sealed.prefix(8)), key: key, nonce24: nonce))
        print("[CryptoPrimitiveTests] XChaCha tamper done")
    }

    func testCRC32() {
        XCTAssertEqual(CRC32.checksum(Data("123456789".utf8)), 0xCBF43926)
    }
}

// MARK: - Shadowsocks 2022

final class Shadowsocks2022Tests: XCTestCase {
    private let psk16 = Data((0..<16).map(UInt8.init))

    func testPSKParsing() throws {
        let encoded = psk16.base64EncodedString()
        XCTAssertEqual(try Shadowsocks2022.parsePSK(encoded, keyLength: 16),
                       psk16)
        // 缺填充 / URL-safe 也接受
        XCTAssertEqual(
            try Shadowsocks2022.parsePSK(
                String(encoded.dropLast(2)), keyLength: 16), psk16)
        XCTAssertThrowsError(try Shadowsocks2022.parsePSK(
            encoded, keyLength: 32))
        XCTAssertThrowsError(try Shadowsocks2022.parsePSK(
            "not!base64!", keyLength: 16))
        // 多用户 iPSK 链（SIP023）：parsePSK 返回末段 uPSK
        XCTAssertEqual(try Shadowsocks2022.parsePSK(
            encoded + ":" + encoded, keyLength: 16), psk16)
        XCTAssertEqual(try Shadowsocks2022.parsePSKChain(
            encoded + ":" + encoded, keyLength: 16).count, 2)
    }

    func testMethodParsing() throws {
        XCTAssertTrue(try Shadowsocks.Method
            .parse("2022-blake3-aes-128-gcm").is2022)
        XCTAssertEqual(try Shadowsocks.Method
            .parse("2022-blake3-aes-256-gcm").keyLength, 32)
        XCTAssertTrue(try Shadowsocks.Method
            .parse("2022-blake3-chacha20-poly1305").isChaCha)
        XCTAssertThrowsError(try Shadowsocks.Method
            .parse("2022-blake3-chacha8-poly1305"))
    }

    /// TCP 假服务器：解客户端请求头、回响应头+载荷、解客户端数据块。
    func testTCPStreamAgainstFakeServer() async throws {
        let method = try Shadowsocks.Method.parse("2022-blake3-aes-128-gcm")
        let fake = FakeStream()
        let requestSalt = Data(repeating: 0xA1, count: 16)
        let stream = Shadowsocks2022Stream(base: fake, method: method,
                                           psk: psk16,
                                           requestSalt: requestSalt)
        let address = try ProxyAddress.encode(host: "example.com", port: 443,
                                              style: .socks)
        let now = Date()
        try await stream.sendInitial(addressHeader: address,
                                     paddingLength: 10, timestamp: now)

        // 服务端解请求：salt + 固定头 + 变量头
        var wire = fake.sent
        XCTAssertEqual(Data(wire.prefix(16)), requestSalt)
        wire = Data(wire.dropFirst(16))
        let requestKey = Shadowsocks2022.sessionSubkey(
            psk: psk16, salt: requestSalt, keyLength: 16)
        let fixed = try Shadowsocks2022.aeadOpen(
            Data(wire.prefix(11 + 16)), method: method, key: requestKey,
            nonce: Shadowsocks2022.nonceData(0), what: "fixed")
        XCTAssertEqual(fixed[fixed.startIndex], 0)   // type client
        let variableLength = (Int(fixed[fixed.startIndex + 9]) << 8)
            | Int(fixed[fixed.startIndex + 10])
        wire = Data(wire.dropFirst(27))
        let variable = try Shadowsocks2022.aeadOpen(
            Data(wire.prefix(variableLength + 16)), method: method,
            key: requestKey, nonce: Shadowsocks2022.nonceData(1),
            what: "variable")
        XCTAssertEqual(Data(variable.prefix(address.count)), address)
        let paddingLength = (Int(variable[variable.startIndex + address.count]) << 8)
            | Int(variable[variable.startIndex + address.count + 1])
        XCTAssertEqual(paddingLength, 10)
        XCTAssertEqual(variable.count, address.count + 2 + 10)

        // 服务端回响应：salt + 固定头（回显请求 salt）+ 首载荷 + 长度/载荷
        let responseSalt = Data(repeating: 0xB2, count: 16)
        let responseKey = Shadowsocks2022.sessionSubkey(
            psk: psk16, salt: responseSalt, keyLength: 16)
        let firstPayload = Data("hello ".utf8)
        var responseFixed = Data([1])
        responseFixed += Shadowsocks2022.timestampBytes(now)
        responseFixed += requestSalt
        responseFixed += Data([0, UInt8(firstPayload.count)])
        var response = responseSalt
        response += try Shadowsocks2022.aeadSeal(
            responseFixed, method: method, key: responseKey,
            nonce: Shadowsocks2022.nonceData(0))
        response += try Shadowsocks2022.aeadSeal(
            firstPayload, method: method, key: responseKey,
            nonce: Shadowsocks2022.nonceData(1))
        let secondPayload = Data("world".utf8)
        response += try Shadowsocks2022.aeadSeal(
            Data([0, UInt8(secondPayload.count)]), method: method,
            key: responseKey, nonce: Shadowsocks2022.nonceData(2))
        response += try Shadowsocks2022.aeadSeal(
            secondPayload, method: method, key: responseKey,
            nonce: Shadowsocks2022.nonceData(3))
        // 分片喂入，验证流式解帧容忍任意 TCP 分片
        fake.feed(Data(response.prefix(20)))
        fake.feed(Data(response.dropFirst(20)))
        var received = Data()
        while received.count < 11 {
            let chunk = try await stream.receive()
            received += try XCTUnwrap(chunk)
        }
        XCTAssertEqual(received, Data("hello world".utf8))

        // 客户端数据块：nonce 从 2 继续（固定头 0、变量头 1）
        let sentBefore = fake.sent.count
        try await stream.send(Data("ping".utf8))
        let dataWire = Data(fake.sent.dropFirst(sentBefore))
        let lengthPlain = try Shadowsocks2022.aeadOpen(
            Data(dataWire.prefix(18)), method: method, key: requestKey,
            nonce: Shadowsocks2022.nonceData(2), what: "len")
        XCTAssertEqual(lengthPlain, Data([0, 4]))
        let payloadPlain = try Shadowsocks2022.aeadOpen(
            Data(dataWire.dropFirst(18)), method: method, key: requestKey,
            nonce: Shadowsocks2022.nonceData(3), what: "payload")
        XCTAssertEqual(payloadPlain, Data("ping".utf8))
    }

    /// 响应时间戳偏差过大须拒绝（防重放）。
    func testTCPResponseTimestampRejected() async throws {
        let method = try Shadowsocks.Method.parse("2022-blake3-aes-128-gcm")
        let fake = FakeStream()
        let requestSalt = Data(repeating: 1, count: 16)
        let stream = Shadowsocks2022Stream(base: fake, method: method,
                                           psk: psk16,
                                           requestSalt: requestSalt)
        try await stream.sendInitial(
            addressHeader: try ProxyAddress.encode(
                host: "example.com", port: 80, style: .socks),
            paddingLength: 1)
        let responseSalt = Data(repeating: 2, count: 16)
        let responseKey = Shadowsocks2022.sessionSubkey(
            psk: psk16, salt: responseSalt, keyLength: 16)
        var fixed = Data([1])
        fixed += Shadowsocks2022.timestampBytes(
            Date().addingTimeInterval(-3600))
        fixed += requestSalt
        fixed += Data([0, 1])
        var response = responseSalt
        response += try Shadowsocks2022.aeadSeal(
            fixed, method: method, key: responseKey,
            nonce: Shadowsocks2022.nonceData(0))
        fake.feed(response)
        do {
            _ = try await stream.receive()
            XCTFail("旧时间戳应被拒绝")
        } catch {
            XCTAssertTrue("\(error)".contains("时间戳"))
        }
    }

    /// UDP AES 方法：客户端编码结构校验 + 服务端包解码 + 重放拒绝。
    func testUDPAESCodec() throws {
        let method = try Shadowsocks.Method.parse("2022-blake3-aes-128-gcm")
        let codec = Shadowsocks2022UDPCodec(
            method: method, psk: psk16,
            clientSessionID: Data(repeating: 0x11, count: 8))
        let address = try ProxyAddress.encode(host: "8.8.8.8", port: 53,
                                              style: .socks)
        let packet = try codec.encode(addressHeader: address,
                                      payload: Data("query".utf8))
        // separate header 解密应为 sessionID || packetID(0)
        let separate = AESBlock.decrypt(key: psk16,
                                        block: Data(packet.prefix(16)))
        XCTAssertEqual(Data(separate.prefix(8)), Data(repeating: 0x11, count: 8))
        XCTAssertEqual(Data(separate.suffix(8)), Data(repeating: 0, count: 8))

        // 构造服务端响应包
        let serverPacket = try makeServerUDPPacket(
            method: method, psk: psk16,
            clientSessionID: Data(repeating: 0x11, count: 8),
            serverSessionID: Data(repeating: 0x22, count: 8),
            packetID: 0, address: address, payload: Data("answer".utf8),
            timestamp: Date())
        let decoded = try codec.decode(serverPacket)
        XCTAssertEqual(decoded.payload, Data("answer".utf8))
        XCTAssertEqual(decoded.addressHeader, address)
        // 重放同一 packet ID 须拒绝
        XCTAssertThrowsError(try codec.decode(serverPacket))
    }

    /// UDP ChaCha 方法（XChaCha 构造）服务端包解码。
    func testUDPChaChaCodec() throws {
        let method = try Shadowsocks.Method
            .parse("2022-blake3-chacha20-poly1305")
        let psk = Data((0..<32).map(UInt8.init))
        let codec = Shadowsocks2022UDPCodec(
            method: method, psk: psk,
            clientSessionID: Data(repeating: 0x33, count: 8))
        let address = try ProxyAddress.encode(host: "example.com", port: 53,
                                              style: .socks)
        let clientPacket = try codec.encode(addressHeader: address,
                                            payload: Data("q".utf8))
        XCTAssertGreaterThan(clientPacket.count, 24 + 16)

        let serverPacket = try makeServerUDPPacket(
            method: method, psk: psk,
            clientSessionID: Data(repeating: 0x33, count: 8),
            serverSessionID: Data(repeating: 0x44, count: 8),
            packetID: 5, address: address, payload: Data("a".utf8),
            timestamp: Date())
        XCTAssertEqual(try codec.decode(serverPacket).payload,
                       Data("a".utf8))
        // 旧时间戳拒绝
        let stale = try makeServerUDPPacket(
            method: method, psk: psk,
            clientSessionID: Data(repeating: 0x33, count: 8),
            serverSessionID: Data(repeating: 0x44, count: 8),
            packetID: 6, address: address, payload: Data("a".utf8),
            timestamp: Date().addingTimeInterval(-3600))
        XCTAssertThrowsError(try codec.decode(stale))
    }

    private func makeServerUDPPacket(method: Shadowsocks.Method, psk: Data,
                                     clientSessionID: Data,
                                     serverSessionID: Data,
                                     packetID: UInt64, address: Data,
                                     payload: Data,
                                     timestamp: Date) throws -> Data {
        var mainHeader = Data([1])
        mainHeader += Shadowsocks2022.timestampBytes(timestamp)
        mainHeader += clientSessionID
        mainHeader += Data([0, 0])
        mainHeader += address
        mainHeader += payload
        let packetIDBytes = Data((0..<8).reversed().map {
            UInt8((packetID >> (8 * $0)) & 0xFF)
        })
        if method.isChaCha {
            let body = serverSessionID + packetIDBytes + mainHeader
            let nonce = Data(repeating: 9, count: 24)
            return nonce + (try XChaChaPoly.seal(body, key: psk,
                                                 nonce24: nonce))
        }
        let separatePlain = serverSessionID + packetIDBytes
        let separate = AESBlock.encrypt(key: psk, block: separatePlain)
        let subkey = Shadowsocks2022.sessionSubkey(
            psk: psk, salt: serverSessionID, keyLength: method.keyLength)
        let sealed = try Shadowsocks2022.aeadSeal(
            mainHeader, method: method, key: subkey,
            nonce: Data(separatePlain.dropFirst(4)))
        return separate + sealed
    }

    func testReplayWindow() {
        var window = ReplayWindow()
        XCTAssertTrue(window.checkAndRecord(10))
        XCTAssertFalse(window.checkAndRecord(10))   // 重复
        XCTAssertTrue(window.checkAndRecord(9))     // 窗口内乱序
        XCTAssertFalse(window.checkAndRecord(9))
        XCTAssertTrue(window.checkAndRecord(2000))
        XCTAssertFalse(window.checkAndRecord(10))   // 滑出窗口
    }
}

// MARK: - obfs plugin

final class ObfsPluginTests: XCTestCase {
    func testPluginParsing() throws {
        let surgeStyle = ProxyNode(name: "A", kind: .ss, host: "h", port: 1,
                                   options: ["obfs": "http",
                                             "obfs-host": "cdn.example.com"])
        XCTAssertNotNil(try ShadowsocksPlugin.parse(node: surgeStyle))

        let uriStyle = ProxyNode(
            name: "B", kind: .ss, host: "h", port: 1,
            options: ["plugin": "obfs-local",
                      "plugin-opts": "obfs=tls;obfs-host=cdn.example.com"])
        XCTAssertNotNil(try ShadowsocksPlugin.parse(node: uriStyle))

        let v2ray = ProxyNode(
            name: "C", kind: .ss, host: "h", port: 1,
            options: ["plugin": "v2ray-plugin",
                      "plugin-opts": "mode=websocket;host=cdn.example.com"])
        XCTAssertNotNil(try ShadowsocksPlugin.parse(node: v2ray))

        let none = ProxyNode(name: "D", kind: .ss, host: "h", port: 1)
        XCTAssertNil(try ShadowsocksPlugin.parse(node: none))

        // mux 任意合法值均可解析（服务端恒 Mux.Cool
        // 解帧，mux 不影响线格式）；非法值明确报错。
        for mux in ["0", "1", "8"] {
            let node = ProxyNode(
                name: "M", kind: .ss, host: "h", port: 1,
                options: ["plugin": "v2ray-plugin",
                          "plugin-opts":
                            "host=cdn.example.com;mux=" + mux])
            XCTAssertNotNil(
                try ShadowsocksPlugin.parse(node: node))
        }
        let badMux = ProxyNode(
            name: "M", kind: .ss, host: "h", port: 1,
            options: ["plugin": "v2ray-plugin",
                      "plugin-opts":
                        "host=cdn.example.com;mux=abc"])
        XCTAssertThrowsError(
            try ShadowsocksPlugin.parse(node: badMux))
    }

    func testV2rayMuxStream() async throws {
        let fake = FakeStream()
        let stream = V2rayMuxStream(base: fake)
        try await stream.send(Data("hello".utf8))
        // 首帧 New：meta 12B（sid=1/status=1/option=1/
        // TCP/127.0.0.1:0）+ data len + payload。
        XCTAssertEqual(
            [UInt8](fake.sent),
            [0, 12, 0, 1, 1, 1, 1, 0, 0, 1, 127, 0, 0, 1,
             0, 5] + [UInt8]("hello".utf8))
        try await stream.send(Data("world".utf8))
        // 后续 Keep：meta 4B。
        XCTAssertTrue(fake.sent.hasSuffix(
            Data([0, 4, 0, 1, 2, 1, 0, 5])
                + Data("world".utf8)))

        // 接收：Keep 帧分片到达 + KeepAlive 忽略 +
        // End 后 EOF。
        let reply = V2rayMuxStream.frame(
            status: 2, data: Data("resp".utf8))
        fake.feed(Data(reply.prefix(3)))
        fake.feed(Data(reply.dropFirst(3))
            + V2rayMuxStream.frame(status: 4, data: nil)
            + V2rayMuxStream.frame(status: 3, data: nil))
        let received = try await stream.receive()
        XCTAssertEqual(received, Data("resp".utf8))
        let eof = try await stream.receive()
        XCTAssertNil(eof)

        // closeWrite 发 End 帧。
        await stream.closeWrite()
        XCTAssertTrue(fake.sent.hasSuffix(
            Data([0, 4, 0, 1, 3, 0])))
    }

    func testObfsHTTPStream() async throws {
        let fake = FakeStream()
        let stream = ObfsStream(base: fake, mode: "http",
                                host: "cdn.example.com")
        try await stream.send(Data("payload".utf8))
        let sent = String(decoding: fake.sent, as: UTF8.self)
        XCTAssertTrue(sent.hasPrefix("GET / HTTP/1.1\r\n"))
        XCTAssertTrue(sent.contains("Host: cdn.example.com"))
        XCTAssertTrue(sent.hasSuffix("payload"))
        // 后续发送裸字节
        try await stream.send(Data("more".utf8))
        XCTAssertTrue(String(decoding: fake.sent, as: UTF8.self)
            .hasSuffix("payloadmore"))

        fake.feed(Data("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\n\r\nresp".utf8))
        let received = try await stream.receive()
        XCTAssertEqual(received, Data("resp".utf8))
    }

    func testObfsTLSStream() async throws {
        let fake = FakeStream()
        let stream = ObfsStream(base: fake, mode: "tls",
                                host: "cdn.example.com")
        try await stream.send(Data("secret-payload".utf8))
        let sent = [UInt8](fake.sent)
        // TLS handshake 记录 + ClientHello
        XCTAssertEqual(Array(sent.prefix(3)), [0x16, 0x03, 0x01])
        XCTAssertEqual(sent[5], 0x01)
        // session ticket 扩展承载首包数据
        XCTAssertNotNil(fake.sent.range(of: Data("secret-payload".utf8)))
        XCTAssertNotNil(fake.sent.range(of: Data("cdn.example.com".utf8)))

        // 服务端伪造 ServerHello 记录 + appdata
        var serverFlight = Data([0x16, 0x03, 0x03, 0x00, 0x04,
                                 0x02, 0x00, 0x00, 0x00])
        serverFlight += ObfsStream.appDataRecords(Data("response".utf8))
        fake.feed(serverFlight)
        let received = try await stream.receive()
        XCTAssertEqual(received, Data("response".utf8))

        // 后续发送为 appdata 记录
        let before = fake.sent.count
        try await stream.send(Data("next".utf8))
        let record = Data(fake.sent.dropFirst(before))
        XCTAssertEqual(Array([UInt8](record).prefix(5)),
                       [0x17, 0x03, 0x03, 0x00, 0x04])
    }
}

// MARK: - VMess

final class VMessTests: XCTestCase {
    private let uuid = hexData("123e4567e89b12d3a456426614174000")

    func testCmdKeyAndKDF() {
        XCTAssertEqual(hexString(VMess.cmdKey(uuid: uuid)),
                       "fa09521b5a1b073b0bd3bce473e01bdc")
        XCTAssertEqual(
            hexString(VMess.kdf(key: VMess.cmdKey(uuid: uuid),
                                path: [Data("AES Auth ID Encryption".utf8)])),
            "dc12105ad83e8d0f2b07e1e8ad02a66d87d21397b754f93269e7ffb435e2ec94")
        XCTAssertEqual(VMess.fnv1a32(Data("hello".utf8)), 0x4F9F2CAB)
    }

    func testAuthIDStructure() {
        let cmdKey = VMess.cmdKey(uuid: uuid)
        let timestamp = Date(timeIntervalSince1970: 1_700_000_000)
        let eauid = VMess.authID(cmdKey: cmdKey, timestamp: timestamp,
                                 random: Data([1, 2, 3, 4]))
        let key = Data(VMess.kdf(
            key: cmdKey,
            path: [Data("AES Auth ID Encryption".utf8)]).prefix(16))
        let plain = AESBlock.decrypt(key: key, block: eauid)
        let seconds = [UInt8](plain.prefix(8)).reduce(UInt64(0)) {
            ($0 << 8) | UInt64($1)
        }
        XCTAssertEqual(seconds, 1_700_000_000)
        XCTAssertEqual(Data(plain.dropFirst(8).prefix(4)), Data([1, 2, 3, 4]))
        let crc = [UInt8](plain.suffix(4)).reduce(UInt32(0)) {
            ($0 << 8) | UInt32($1)
        }
        XCTAssertEqual(crc, CRC32.checksum(Data(plain.prefix(12))))
    }

    func testRequestHeaderSealOpen() throws {
        let cmdKey = VMess.cmdKey(uuid: uuid)
        let instruction = try VMess.buildInstruction(
            bodyIV: Data(repeating: 1, count: 16),
            bodyKey: Data(repeating: 2, count: 16),
            responseAuth: 0x5A, security: .aes128GCM,
            targetHost: "example.com", targetPort: 443, paddingLength: 5)
        // 指令段字段校验
        let bytes = [UInt8](instruction)
        XCTAssertEqual(bytes[0], 1)                    // version
        XCTAssertEqual(bytes[33], 0x5A)                // response auth
        XCTAssertEqual(bytes[34], 0x01)                // options
        XCTAssertEqual(bytes[35], (5 << 4) | 0x03)     // padding | security
        XCTAssertEqual(bytes[37], 0x01)                // cmd TCP
        XCTAssertEqual((Int(bytes[38]) << 8) | Int(bytes[39]), 443)
        XCTAssertEqual(bytes[40], 0x02)                // ATYP domain
        // FNV 校验
        let checksum = [UInt8](instruction.suffix(4)).reduce(UInt32(0)) {
            ($0 << 8) | UInt32($1)
        }
        XCTAssertEqual(checksum,
                       VMess.fnv1a32(Data(instruction.dropLast(4))))

        let wire = VMess.sealRequestHeader(
            cmdKey: cmdKey, instruction: instruction, timestamp: Date(),
            authRandom: Data([9, 9, 9, 9]),
            connectionNonce: Data(repeating: 7, count: 8))
        let opened = try XCTUnwrap(VMess.openRequestHeader(
            cmdKey: cmdKey, wire: wire))
        XCTAssertEqual(opened.instruction, instruction)
        XCTAssertEqual(opened.consumed, wire.count)
        // 错误 uuid 解不开
        let wrongKey = VMess.cmdKey(uuid: Data(repeating: 0, count: 16))
        XCTAssertThrowsError(try VMess.openRequestHeader(
            cmdKey: wrongKey, wire: wire))
    }

    func testResponseHeaderSealOpen() throws {
        let response = VMess.responseKeyIV(
            requestBodyKey: Data(repeating: 2, count: 16),
            requestBodyIV: Data(repeating: 1, count: 16))
        let content = Data([0x5A, 0, 0, 0])
        let wire = VMess.sealResponseHeader(responseKey: response.key,
                                            responseIV: response.iv,
                                            content: content)
        let opened = try XCTUnwrap(VMess.openResponseHeader(
            responseKey: response.key, responseIV: response.iv, wire: wire))
        XCTAssertEqual(opened.content, content)
        XCTAssertEqual(opened.consumed, wire.count)
        XCTAssertNil(try VMess.openResponseHeader(
            responseKey: response.key, responseIV: response.iv,
            wire: Data(wire.prefix(10))))
    }

    /// 数据流假服务器：解客户端块、回响应头+响应块、校验结束块。
    func testStreamAgainstFakeServer() async throws {
        for security in [VMess.Security.aes128GCM, .chacha20Poly1305, .none] {
            let fake = FakeStream()
            let bodyIV = Data(repeating: 1, count: 16)
            let bodyKey = Data(repeating: 2, count: 16)
            let stream = VMessStream(base: fake, security: security,
                                     requestBodyIV: bodyIV,
                                     requestBodyKey: bodyKey,
                                     responseAuth: 0x5A)
            try await stream.send(Data("request-data".utf8))
            // 服务端解首块
            let wire = [UInt8](fake.sent)
            let length = (Int(wire[0]) << 8) | Int(wire[1])
            let sealed = Data(wire[2..<(2 + length)])
            let plain = try decodeVMessChunk(
                sealed, security: security,
                key: VMess.bodyAEADKey(security: security, bodyKey: bodyKey),
                iv: bodyIV, count: 0)
            XCTAssertEqual(plain, Data("request-data".utf8),
                           "security=\(security)")

            // 服务端回响应头 + 响应块 + 结束块
            let response = VMess.responseKeyIV(requestBodyKey: bodyKey,
                                               requestBodyIV: bodyIV)
            var inbound = VMess.sealResponseHeader(
                responseKey: response.key, responseIV: response.iv,
                content: Data([0x5A, 0, 0, 0]))
            inbound += try encodeVMessChunk(
                Data("response-data".utf8), security: security,
                key: VMess.bodyAEADKey(security: security,
                                       bodyKey: response.key),
                iv: response.iv, count: 0)
            inbound += try encodeVMessChunk(
                Data(), security: security,
                key: VMess.bodyAEADKey(security: security,
                                       bodyKey: response.key),
                iv: response.iv, count: 1)
            fake.feed(inbound)
            let received = try await stream.receive()
            XCTAssertEqual(received, Data("response-data".utf8),
                           "security=\(security)")
            let eof = try await stream.receive()
            XCTAssertNil(eof, "结束块后应 EOF，security=\(security)")

            // closeWrite 发结束块
            let before = fake.sent.count
            await stream.closeWrite()
            let termination = Data(fake.sent.dropFirst(before))
            let expectedLength = security == .none ? 2 : 2 + 16
            XCTAssertEqual(termination.count, expectedLength,
                           "security=\(security)")
            XCTAssertTrue(fake.closedWrite)
        }
    }

    private func encodeVMessChunk(_ payload: Data, security: VMess.Security,
                                  key: Data, iv: Data,
                                  count: UInt16) throws -> Data {
        let sealed: Data
        switch security {
        case .none:
            sealed = payload
        case .aes128GCM:
            sealed = try VMess.aesGCMSeal(
                payload, key: key,
                nonce: VMess.chunkNonce(count: count, bodyIV: iv), aad: nil)
        case .chacha20Poly1305:
            let box = try ChaChaPoly.seal(
                payload, using: SymmetricKey(data: key),
                nonce: ChaChaPoly.Nonce(
                    data: VMess.chunkNonce(count: count, bodyIV: iv)))
            sealed = box.ciphertext + box.tag
        }
        return Data([UInt8(sealed.count >> 8), UInt8(sealed.count & 0xFF)])
            + sealed
    }

    private func decodeVMessChunk(_ sealed: Data, security: VMess.Security,
                                  key: Data, iv: Data,
                                  count: UInt16) throws -> Data {
        switch security {
        case .none:
            return sealed
        case .aes128GCM:
            return try VMess.aesGCMOpen(
                sealed, key: key,
                nonce: VMess.chunkNonce(count: count, bodyIV: iv), aad: nil)
        case .chacha20Poly1305:
            let box = try ChaChaPoly.SealedBox(
                nonce: ChaChaPoly.Nonce(
                    data: VMess.chunkNonce(count: count, bodyIV: iv)),
                ciphertext: Data(sealed.prefix(sealed.count - 16)),
                tag: Data(sealed.suffix(16)))
            return try ChaChaPoly.open(box, using: SymmetricKey(data: key))
        }
    }

    func testAlterIDAndSecurityValidation() {
        let node = ProxyNode(name: "V", kind: .vmess, host: "h", port: 443,
                             options: ["alter-id": "64"])
        XCTAssertNoThrow(try VMess.validateAlterID(node: node))
        XCTAssertEqual(try VMess.alterID(node: node), 64)
        XCTAssertThrowsError(try VMess.Security.parse("aes-128-cfb"))
        XCTAssertEqual(try VMess.Security.parse("auto"), .aes128GCM)
        XCTAssertEqual(try VMess.Security.parse("none"), .none)
    }
}

// MARK: - HPACK / gRPC

final class GRPCTests: XCTestCase {
    func testHPACKRFCExamples() throws {
        // RFC 7541 C.3.1（无 Huffman）
        let decoder = HPACKDecoder()
        let fields = try decoder.decode(
            hexData("828684410f7777772e6578616d706c652e636f6d"))
        XCTAssertEqual(fields.map { "\($0.name)=\($0.value)" },
                       [":method=GET", ":scheme=http", ":path=/",
                        ":authority=www.example.com"])
        // C.3.2（动态表引用）
        let fields2 = try decoder.decode(hexData("828684be5886a8eb10649cbf"))
        XCTAssertEqual(fields2.map { "\($0.name)=\($0.value)" },
                       [":method=GET", ":scheme=http", ":path=/",
                        ":authority=www.example.com",
                        "cache-control=no-cache"])

        // C.4.1（Huffman）
        let decoder2 = HPACKDecoder()
        let fields3 = try decoder2.decode(
            hexData("828684418cf1e3c2e5f23a6ba0ab90f4ff"))
        XCTAssertEqual(fields3.last?.value, "www.example.com")
    }

    func testHuffmanDecode() throws {
        XCTAssertEqual(
            String(decoding: try HPACKHuffman.decode(
                [UInt8](hexData("f1e3c2e5f23a6ba0ab90f4ff"))), as: UTF8.self),
            "www.example.com")
        XCTAssertEqual(
            String(decoding: try HPACKHuffman.decode(
                [UInt8](hexData("a8eb10649cbf"))), as: UTF8.self),
            "no-cache")
        XCTAssertEqual(
            String(decoding: try HPACKHuffman.decode(
                [UInt8](hexData("25a849e95ba97d7f"))), as: UTF8.self),
            "custom-key")
        // 非法填充（全 0 尾巴不是 EOS 前缀）
        XCTAssertThrowsError(try HPACKHuffman.decode([0x00]))
    }

    func testHunkRoundTrip() throws {
        let payload = Data("hello grpc".utf8)
        let framed = GRPCStream.encodeHunk(payload)
        XCTAssertEqual(framed[framed.startIndex], 0)
        let message = Data(framed.dropFirst(5))
        XCTAssertEqual(try GRPCStream.decodeHunk(message), payload)
        // 大载荷 varint 长度
        let big = Data(repeating: 0xAB, count: 5000)
        let bigFramed = GRPCStream.encodeHunk(big)
        XCTAssertEqual(try GRPCStream.decodeHunk(Data(bigFramed.dropFirst(5))),
                       big)
    }

    /// gRPC 假服务器：SETTINGS + :status 200 头 + DATA Hunk +
    /// trailers(grpc-status=0, END_STREAM)；校验客户端前言/HEADERS/DATA。
    func testGRPCStreamAgainstFakeServer() async throws {
        let fake = FakeStream()
        let stream = try await GRPCStream.connect(
            base: fake, authority: "grpc.example.com",
            serviceName: "GunService", useTLS: true)
        let preface = String(decoding: fake.sent.prefix(24), as: UTF8.self)
        XCTAssertEqual(preface, "PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n")
        XCTAssertNotNil(fake.sent.range(of: Data("/GunService/Tun".utf8)))
        XCTAssertNotNil(fake.sent.range(of: Data("application/grpc".utf8)))

        // 服务端帧：SETTINGS(空) + HEADERS(:status 200) +
        // DATA(Hunk "hello") + HEADERS(trailers, END_STREAM)
        var inbound = Data()
        inbound += GRPCStream.frame(type: 0x4, flags: 0, streamID: 0,
                                    payload: Data())
        inbound += GRPCStream.frame(type: 0x1, flags: 0x4, streamID: 1,
                                    payload: Data([0x88]))   // :status 200
        inbound += GRPCStream.frame(
            type: 0x0, flags: 0, streamID: 1,
            payload: GRPCStream.encodeHunk(Data("hello".utf8)))
        var trailers = Data([0x00])
        trailers += Data([11]) + Data("grpc-status".utf8)
        trailers += Data([1]) + Data("0".utf8)
        inbound += GRPCStream.frame(type: 0x1, flags: 0x4 | 0x1,
                                    streamID: 1, payload: trailers)
        fake.feed(inbound)

        let received = try await stream.receive()
        XCTAssertEqual(received, Data("hello".utf8))
        let eof = try await stream.receive()
        XCTAssertNil(eof)

        // 客户端发送应产生 DATA 帧，载荷为 Hunk
        let before = fake.sent.count
        try await stream.send(Data("world".utf8))
        // 跳过 reader 可能发出的 SETTINGS ACK / WINDOW_UPDATE 帧，
        // 找 DATA 帧（type 0）
        var rest = Data(fake.sent.dropFirst(before))
        var foundPayload: Data?
        while rest.count >= 9 {
            let length = (Int(rest[rest.startIndex]) << 16)
                | (Int(rest[rest.startIndex + 1]) << 8)
                | Int(rest[rest.startIndex + 2])
            let type = rest[rest.startIndex + 3]
            guard rest.count >= 9 + length else { break }
            if type == 0x0 {
                foundPayload = Data(rest.dropFirst(9).prefix(length))
            }
            rest = Data(rest.dropFirst(9 + length))
        }
        let hunk = try XCTUnwrap(foundPayload)
        XCTAssertEqual(try GRPCStream.decodeHunk(Data(hunk.dropFirst(5))),
                       Data("world".utf8))
        stream.cancel()
    }

    func testGRPCConfigValidation() throws {
        // mode=multi 已实现（TunMulti / MultiHunk），不再抛错：
        // parse 应标 multiMode 且路径末段为 TunMulti，
        // serviceName 兼容入口仍只返回服务名本身。
        let multi = ProxyNode(name: "G", kind: .vless, host: "h", port: 443,
                              options: ["mode": "multi"])
        let multiParsed = try GRPCConfig.parse(node: multi)
        XCTAssertTrue(multiParsed.multiMode)
        XCTAssertEqual(multiParsed.path, "/GunService/TunMulti")
        XCTAssertEqual(try GRPCConfig.serviceName(node: multi),
                       "GunService")
        let customMulti = ProxyNode(
            name: "G", kind: .vless, host: "h", port: 443,
            options: ["grpc-service-name": "my-service",
                      "mode": "multi"])
        XCTAssertEqual(try GRPCConfig.parse(node: customMulti).path,
                       "/my-service/TunMulti")
        XCTAssertEqual(try GRPCConfig.serviceName(node: customMulti),
                       "my-service")
        // 未知 mode 仍是配置错误，必须抛错而非静默按 gun 处理。
        let bogus = ProxyNode(name: "G", kind: .vless, host: "h", port: 443,
                              options: ["mode": "bogus"])
        XCTAssertThrowsError(try GRPCConfig.parse(node: bogus))
        XCTAssertThrowsError(try GRPCConfig.serviceName(node: bogus))
        let custom = ProxyNode(
            name: "G", kind: .vless, host: "h", port: 443,
            options: ["grpc-service-name": "my-service"])
        XCTAssertEqual(try GRPCConfig.serviceName(node: custom), "my-service")
        let plain = ProxyNode(name: "G", kind: .vless, host: "h", port: 443)
        XCTAssertFalse(try GRPCConfig.parse(node: plain).multiMode)
        XCTAssertEqual(try GRPCConfig.parse(node: plain).path,
                       "/GunService/Tun")
        XCTAssertEqual(try GRPCConfig.serviceName(node: plain), "GunService")
    }
}

// MARK: - 配置 / URI 解析

final class ProtocolParsingTests: XCTestCase {
    func testSurgeParserVMessAndSS2022() {
        let psk = Data((0..<16).map(UInt8.init)).base64EncodedString()
        let text = """
        [Proxy]
        VM = vmess, vm.example.com, 443, username=123e4567-e89b-12d3-a456-426614174000, encrypt-method=aes-128-gcm, ws=true, ws-path=/vm, tls=true, sni=sni.example.com
        SS22 = ss, ss.example.com, 8388, encrypt-method=2022-blake3-aes-128-gcm, password=\(psk)
        TJ = trojan, tj.example.com, 443, password=secret, ws=true, ws-path=/tj, sni=sni.example.com
        VL = vless, vl.example.com, 443, uuid=123e4567-e89b-12d3-a456-426614174000, transport=grpc, grpc-service-name=my-service, tls=true, sni=sni.example.com
        [Rule]
        FINAL,VM
        """
        let result = SurgeParser.parse(text)
        XCTAssertFalse(result.hasErrors, "\(result.issues)")
        XCTAssertEqual(result.profile.proxy(named: "VM")?.kind, .vmess)
        XCTAssertEqual(result.profile.proxy(named: "SS22")?.kind, .ss)
        XCTAssertEqual(try ProxyTransport.kind(
            node: XCTUnwrap(result.profile.proxy(named: "TJ"))), .ws)
        XCTAssertEqual(try ProxyTransport.kind(
            node: XCTUnwrap(result.profile.proxy(named: "VL"))), .grpc)
    }

    func testSurgeParserWarnings() {
        let text = """
        [Proxy]
        VM = vmess, vm.example.com, 443, username=123e4567-e89b-12d3-a456-426614174000, encrypt-method=none, alter-id=64
        BAD = vless, vl.example.com, 443, uuid=123e4567-e89b-12d3-a456-426614174000, transport=quic
        [Rule]
        FINAL,VM
        """
        let result = SurgeParser.parse(text)
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("encrypt-method=none")
        })
        XCTAssertFalse(result.issues.contains {
            $0.message.contains("alterId=64")
        })
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("传输 type=quic")
        })
    }

    func testVMessURIJSON() throws {
        let uri = "vmess://eyJ2IjogIjIiLCAicHMiOiAiVk1lc3NOb2RlIiwgImFkZCI6ICJ2bS5leGFtcGxlLmNvbSIsICJwb3J0IjogIjQ0MyIsICJpZCI6ICIxMjNlNDU2Ny1lODliLTEyZDMtYTQ1Ni00MjY2MTQxNzQwMDAiLCAiYWlkIjogIjAiLCAic2N5IjogImFlcy0xMjgtZ2NtIiwgIm5ldCI6ICJ3cyIsICJ0eXBlIjogIm5vbmUiLCAiaG9zdCI6ICJjZG4uZXhhbXBsZS5jb20iLCAicGF0aCI6ICIvdm0iLCAidGxzIjogInRscyIsICJzbmkiOiAic25pLmV4YW1wbGUuY29tIn0="
        let node = try XCTUnwrap(NodeURI.parse(uri))
        XCTAssertEqual(node.kind, .vmess)
        XCTAssertEqual(node.name, "VMessNode")
        XCTAssertEqual(node.host, "vm.example.com")
        XCTAssertEqual(node.port, 443)
        XCTAssertEqual(node.option("encrypt-method"), "aes-128-gcm")
        XCTAssertEqual(node.option("ws-path"), "/vm")
        XCTAssertEqual(node.option("sni"), "sni.example.com")
        XCTAssertTrue(node.boolOption("tls"))
        XCTAssertEqual(try ProxyTransport.kind(node: node), .ws)
    }

    func testTrojanAndVLESSGRPCURI() throws {
        let trojan = try XCTUnwrap(NodeURI.parse(
            "trojan://secret@tj.example.com:443?type=grpc&serviceName=svc&sni=sni.example.com#TJ"))
        XCTAssertEqual(trojan.kind, .trojan)
        XCTAssertEqual(try ProxyTransport.kind(node: trojan), .grpc)
        XCTAssertEqual(try GRPCConfig.serviceName(node: trojan), "svc")

        let trojanWS = try XCTUnwrap(NodeURI.parse(
            "trojan://secret@tj.example.com:443?type=ws&path=%2Ftj&host=cdn.example.com&sni=sni.example.com#TJWS"))
        XCTAssertEqual(try ProxyTransport.kind(node: trojanWS), .ws)
        XCTAssertEqual(trojanWS.option("ws-path"), "/tj")

        let vless = try XCTUnwrap(NodeURI.parse(
            "vless://123e4567-e89b-12d3-a456-426614174000@vl.example.com:443?encryption=none&security=tls&type=grpc&serviceName=svc&sni=sni.example.com#VL"))
        XCTAssertEqual(try ProxyTransport.kind(node: vless), .grpc)
        XCTAssertEqual(try GRPCConfig.serviceName(node: vless), "svc")
    }

    func testSS2022URIAndSubscription() throws {
        let psk = Data((0..<16).map(UInt8.init)).base64EncodedString()
        let userinfo = Data("2022-blake3-aes-128-gcm:\(psk)".utf8)
            .base64EncodedString()
        let node = try XCTUnwrap(NodeURI.parse(
            "ss://\(userinfo)@ss.example.com:8388#SS22"))
        XCTAssertEqual(node.option("encrypt-method"),
                       "2022-blake3-aes-128-gcm")
        XCTAssertEqual(node.password, psk)

        // 订阅合并：vmess 节点序列化回 Surge 行可再解析
        let vmess = try XCTUnwrap(NodeURI.parse(
            "vmess://123e4567-e89b-12d3-a456-426614174000@vm.example.com:443?encryption=aes-128-gcm&security=tls&type=ws&path=%2Fvm&host=cdn.example.com&sni=sni.example.com#VM"))
        let line = SubscriptionImport.surgeLine(for: vmess)
        let reparsed = SurgeParser.parse("[Proxy]\n" + line)
        XCTAssertEqual(reparsed.profile.proxies.first?.kind, .vmess,
                       line)
        XCTAssertFalse(reparsed.hasErrors, "\(reparsed.issues) \(line)")
    }
}
