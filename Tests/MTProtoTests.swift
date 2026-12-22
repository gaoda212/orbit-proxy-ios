import XCTest
import CryptoKit
@testable import Orbit

/// [MTProto] 内置服务端核心单测：secret/config 解析（含 ee
/// FakeTLS）、DC 配置解析与选择/轮换、Obfuscated2 握手往返
/// （构造客户端 init）、FakeTLS ClientHello 校验往返。
/// 服务端监听/转发在 Tunnel target，不在此测；真实 Telegram
/// 客户端未测（见 docs/feature-matrix.md）。
final class MTProtoSecretTests: XCTestCase {
    func testPlainSecret() throws {
        let secret = try MTProtoSecret.parse(
            "00112233445566778899aabbccddeeff")
        XCTAssertEqual(secret.mode, .plain)
        XCTAssertEqual(secret.bytes.count, 16)
        XCTAssertEqual(secret.bytes.first, 0x00)
        XCTAssertEqual(secret.bytes.last, 0xFF)
    }

    func testPlainSecretUppercaseAndWhitespace() throws {
        let secret = try MTProtoSecret.parse(
            "  00112233445566778899AABBCCDDEEFF \n")
        XCTAssertEqual(secret.mode, .plain)
        XCTAssertEqual(secret.bytes.last, 0xFF)
    }

    /// 恰好 32 hex 且以 ee/dd 开头是普通 secret，不是前缀形式。
    func testPlainSecretStartingWithEEOrDD() throws {
        let ee = try MTProtoSecret.parse(
            "ee112233445566778899aabbccddeeff")
        XCTAssertEqual(ee.mode, .plain)
        XCTAssertEqual(ee.bytes.first, 0xEE)
        let dd = try MTProtoSecret.parse(
            "dd112233445566778899aabbccddeeff")
        XCTAssertEqual(dd.mode, .plain)
        XCTAssertEqual(dd.bytes.first, 0xDD)
    }

    func testDDSecret() throws {
        let secret = try MTProtoSecret.parse(
            "dd00112233445566778899aabbccddeeff")
        XCTAssertEqual(secret.mode, .paddedIntermediate)
        XCTAssertEqual(secret.bytes.count, 16)
        XCTAssertEqual(secret.bytes.first, 0x00)
    }

    func testEESecretFakeTLS() throws {
        // ee + 32 hex + hex(伪装域名)：FakeTLS 模式，
        // secret 本体与域名分别解出（域名小写归一）。
        let secret = try MTProtoSecret.parse(
            "ee00112233445566778899aabbccddeeff"
                + "7777772e6578616d706c652e636f6d")
        XCTAssertEqual(secret.mode, .fakeTLS)
        XCTAssertEqual(secret.bytes.count, 16)
        XCTAssertEqual(secret.bytes.first, 0x00)
        XCTAssertEqual(secret.bytes.last, 0xFF)
        XCTAssertEqual(secret.fakeTLSDomain, "www.example.com")
        // 大写 hex 与大写域名同样接受。
        let upper = try MTProtoSecret.parse(
            "EE00112233445566778899AABBCCDDEEFF"
                + "5757572E4558414D504C452E434F4D")
        XCTAssertEqual(upper.mode, .fakeTLS)
        XCTAssertEqual(upper.fakeTLSDomain, "www.example.com")
        // plain/dd 模式无伪装域名。
        XCTAssertNil(try MTProtoSecret.parse(
            "00112233445566778899aabbccddeeff").fakeTLSDomain)
        XCTAssertNil(try MTProtoSecret.parse(
            "dd00112233445566778899aabbccddeeff").fakeTLSDomain)
    }

    func testEESecretInvalid() {
        // ee 无域名、域名为 IP/无点/含下划线/标签连字符
        // 边缘/非 UTF-8：均为 invalidSecret，不回显输入。
        func ee(_ domain: String) -> String {
            "ee00112233445566778899aabbccddeeff"
                + domain.utf8.map {
                    String(format: "%02x", $0)
                }.joined()
        }
        for raw in [
            "ee00112233445566778899aabbccddeeff",
            ee("203.0.113.7"),
            ee("localhost"),
            ee("www_ex.example.com"),
            ee("-www.example.com"),
            ee("www-.example.com"),
            ee("www..example.com"),
            "ee00112233445566778899aabbccddeeff" + "fffe",
            "ee00112233445566778899aabbccddeeff" + "777",
        ] {
            XCTAssertThrowsError(
                try MTProtoSecret.parse(raw), raw) {
                guard case .invalidSecret =
                        $0 as? MTProtoError else {
                    return XCTFail(
                        "应为 invalidSecret：\($0)")
                }
            }
        }
    }

    func testInvalidSecrets() {
        for raw in ["", "abcd",
                    "00112233445566778899aabbccddeefg",
                    "dd00112233",
                    "00112233445566778899aabbccddeeff00"] {
            XCTAssertThrowsError(try MTProtoSecret.parse(raw), raw) {
                guard case .invalidSecret = $0 as? MTProtoError
                else {
                    return XCTFail("应为 invalidSecret：\($0)")
                }
            }
        }
    }
}

final class MTProtoConfigTests: XCTestCase {
    private let secretHex = "00112233445566778899aabbccddeeff"

    func testWildcardInterfaceRemappedToLoopback() throws {
        let config = try XCTUnwrap(MTProtoServerConfig.parse(
            section: ["interface": "0.0.0.0", "port": "8443",
                      "secret": secretHex]))
        XCTAssertEqual(config.bindHost, "127.0.0.1")
        XCTAssertTrue(config.interfaceWasWildcard)
        XCTAssertEqual(config.port, 8443)
        XCTAssertFalse(config.ipv6Enabled)
        XCTAssertEqual(config.dcConfigURL,
                       MTProtoServerConfig.defaultDCConfigURL)
        XCTAssertTrue(config.warnings.contains {
            $0.contains("改绑")
        })
    }

    func testMissingInterfaceDefaultsToLoopback() throws {
        let config = try XCTUnwrap(MTProtoServerConfig.parse(
            section: ["port": "1080", "secret": "dd" + secretHex]))
        XCTAssertEqual(config.bindHost, "127.0.0.1")
        XCTAssertTrue(config.interfaceWasWildcard)
        XCTAssertEqual(config.secret.mode, .paddedIntermediate)
    }

    func testExplicitLoopbackAndIPv6Interface() throws {
        let v4 = try XCTUnwrap(MTProtoServerConfig.parse(
            section: ["interface": "127.0.0.1", "port": "8443",
                      "secret": secretHex]))
        XCTAssertEqual(v4.bindHost, "127.0.0.1")
        XCTAssertFalse(v4.interfaceWasWildcard)
        let v6 = try XCTUnwrap(MTProtoServerConfig.parse(
            section: ["interface": "[::1]", "port": "8443",
                      "secret": secretHex]))
        XCTAssertEqual(v6.bindHost, "::1")
    }

    func testNonLoopbackInterfaceWarnsButKept() throws {
        let config = try XCTUnwrap(MTProtoServerConfig.parse(
            section: ["interface": "192.168.1.20", "port": "8443",
                      "secret": secretHex]))
        XCTAssertEqual(config.bindHost, "192.168.1.20")
        XCTAssertTrue(config.warnings.contains {
            $0.contains("非回环")
        })
    }

    func testIPv6AndDCConfigURLAndUnknownKey() throws {
        let config = try XCTUnwrap(MTProtoServerConfig.parse(
            section: [
                "port": "8443", "secret": secretHex,
                "ipv6": "true",
                "dc-config-url":
                    "https://example.com/getProxyConfig",
                "future-key": "x",
            ]))
        XCTAssertTrue(config.ipv6Enabled)
        XCTAssertEqual(config.dcConfigURL?.absoluteString,
                       "https://example.com/getProxyConfig")
        XCTAssertTrue(config.warnings.contains {
            $0.contains("future-key")
        })
    }

    func testAbsentEmptyAndDisabledReturnNil() throws {
        XCTAssertNil(try MTProtoServerConfig.parse(section: [:]))
        XCTAssertNil(try MTProtoServerConfig.parse(
            section: ["enabled": "false", "port": "bad"]))
        var profile = Profile()
        XCTAssertNil(try MTProtoServerConfig.parse(profile: profile))
        profile.serverSections["mtproto"] = [
            "port": "8443", "secret": secretHex,
        ]
        XCTAssertNotNil(try MTProtoServerConfig.parse(
            profile: profile))
    }

    func testInvalidConfigsThrow() {
        let cases: [[String: String]] = [
            ["secret": secretHex],                       // 缺 port
            ["port": "8443"],                            // 缺 secret
            ["port": "0", "secret": secretHex],
            ["port": "65536", "secret": secretHex],
            ["port": "abc", "secret": secretHex],
            ["port": "8443", "secret": secretHex,
             "interface": "example.com"],
            ["port": "8443", "secret": secretHex,
             "ipv6": "maybe"],
            ["port": "8443", "secret": secretHex,
             "dc-config-url": "ftp://example.com/x"],
            ["port": "8443", "secret": secretHex,
             "enabled": "maybe"],
        ]
        for section in cases {
            XCTAssertThrowsError(
                try MTProtoServerConfig.parse(section: section),
                "\(section)")
        }
        // ee secret 无伪装域名经配置解析明确报 invalidSecret。
        XCTAssertThrowsError(try MTProtoServerConfig.parse(
            section: ["port": "8443",
                      "secret": "ee" + secretHex])) {
            guard case .invalidSecret = $0 as? MTProtoError
            else {
                return XCTFail("应为 invalidSecret：\($0)")
            }
        }
    }

    func testEESecretConfigAccepted() throws {
        let config = try XCTUnwrap(MTProtoServerConfig.parse(
            section: [
                "port": "8443",
                "secret": "ee" + secretHex
                    + "7777772e6578616d706c652e636f6d",
            ]))
        XCTAssertEqual(config.secret.mode, .fakeTLS)
        XCTAssertEqual(config.secret.fakeTLSDomain,
                       "www.example.com")
    }

    /// 与 SurgeParser 的段解析对接：[MTProto] 原文进
    /// serverSections 后能解析成配置。
    func testParseFromProfileText() throws {
        let text = """
        [General]
        loglevel = notify

        [MTProto]
        interface = 0.0.0.0
        port = 8443
        secret = dd\(secretHex)
        ipv6 = true

        [Rule]
        FINAL,DIRECT
        """
        let profile = SurgeParser.parse(text).profile
        let config = try XCTUnwrap(
            MTProtoServerConfig.parse(profile: profile))
        XCTAssertEqual(config.bindHost, "127.0.0.1")
        XCTAssertEqual(config.port, 8443)
        XCTAssertEqual(config.secret.mode, .paddedIntermediate)
        XCTAssertTrue(config.ipv6Enabled)
    }
}

final class MTProtoDCConfigTests: XCTestCase {
    func testBuiltinCandidates() {
        let config = MTProtoDCConfig.builtin
        let v4Only = config.candidates(dcID: 2, isMedia: false,
                                       ipv6Enabled: false)
        XCTAssertEqual(v4Only.map { $0.ip }, ["149.154.167.51"])
        // 手册 ipv6=true 只用 IPv6 endpoint。
        let both = config.candidates(dcID: 2, isMedia: false,
                                     ipv6Enabled: true)
        XCTAssertEqual(both.map { $0.ip },
                       ["2001:67c:4e8:f002::a"])
        // media 无 media-only 条目时回退普通条目。
        let media = config.candidates(dcID: 5, isMedia: true,
                                      ipv6Enabled: false)
        XCTAssertEqual(media.map { $0.ip }, ["149.154.171.5"])
        XCTAssertTrue(config.candidates(
            dcID: 99, isMedia: false, ipv6Enabled: true).isEmpty)
    }

    func testParseJSONAndSelectionRules() throws {
        let json = """
        {"version": 1, "options": [
          {"id": 2, "ip": "149.154.167.51", "port": 443,
           "flags": 16},
          {"id": 2, "ip": "149.154.167.52", "port": 443,
           "flags": 0},
          {"id": 2, "ip": "149.154.167.53", "port": 443,
           "flags": 2},
          {"id": 2, "ip": "149.154.167.54", "port": 443,
           "flags": 4},
          {"id": 2, "ip": "149.154.167.55", "port": 443,
           "flags": 16, "secret": "abcd"},
          {"id": 2, "ip": "2001:67c:4e8:f002::a", "port": 443,
           "flags": 17},
          {"id": 2, "ip": "not-an-ip", "port": 443, "flags": 16},
          {"id": 0, "ip": "149.154.167.56", "port": 443},
          {"id": 2, "ip": "149.154.167.57", "port": 70000}
        ]}
        """
        let config = try MTProtoDCConfig.parse(
            jsonData: Data(json.utf8))
        XCTAssertEqual(config.version, 1)
        XCTAssertEqual(config.skippedCount, 3)

        // 非 media：排除 media_only(2)/tcpo_only(4)/secret，
        // ipv6 关时排除 v6；static 优先于普通条目。
        let normal = config.candidates(dcID: 2, isMedia: false,
                                       ipv6Enabled: false)
        XCTAssertEqual(normal.map { $0.ip },
                       ["149.154.167.51", "149.154.167.52"])
        // media：media_only 优先，其后 static 普通条目。
        let media = config.candidates(dcID: 2, isMedia: true,
                                      ipv6Enabled: false)
        XCTAssertEqual(media.map { $0.ip },
                       ["149.154.167.53", "149.154.167.51",
                        "149.154.167.52"])
        // ipv6=true：只留 v6 条目（手册）。
        let withV6 = config.candidates(dcID: 2, isMedia: false,
                                       ipv6Enabled: true)
        XCTAssertEqual(withV6.map { $0.ip },
                       ["2001:67c:4e8:f002::a"])
    }

    func testParseJSONRejectsBadVersionAndShape() {
        for json in [
            #"{"version": 2, "options": []}"#,
            #"{"options": []}"#,
            #"{"version": 1}"#,
            #"{"version": 1, "options": []}"#,
            #"not json"#,
            #"[]"#,
        ] {
            XCTAssertThrowsError(try MTProtoDCConfig.parse(
                jsonData: Data(json.utf8)), json)
        }
    }

    func testSelectorFailureRotationAndCooldown() {
        let first = MTProtoDCEndpoint(dcID: 2, ip: "149.154.167.51",
                                      port: 443, flags: 16)
        let second = MTProtoDCEndpoint(dcID: 2, ip: "149.154.167.52",
                                       port: 443, flags: 16)
        let config = MTProtoDCConfig(version: 1,
                                     endpoints: [first, second])
        var clock = Date(timeIntervalSince1970: 1_000_000)
        let selector = MTProtoDCSelector(
            config: config, failureCooldown: 60, now: { clock })
        XCTAssertEqual(selector.orderedCandidates(
            dcID: 2, isMedia: false, ipv6Enabled: false),
            [first, second])
        selector.recordFailure(first)
        XCTAssertEqual(selector.failureCount(first), 1)
        XCTAssertEqual(selector.orderedCandidates(
            dcID: 2, isMedia: false, ipv6Enabled: false),
            [second, first])
        // 冷却到期后恢复原序。
        clock = clock.addingTimeInterval(61)
        XCTAssertEqual(selector.orderedCandidates(
            dcID: 2, isMedia: false, ipv6Enabled: false),
            [first, second])
        // 成功清除失败记录。
        selector.recordFailure(first)
        selector.recordSuccess(first)
        XCTAssertEqual(selector.failureCount(first), 0)
        XCTAssertEqual(selector.orderedCandidates(
            dcID: 2, isMedia: false, ipv6Enabled: false),
            [first, second])
    }

    func testCacheEnvelopeStaleness() throws {
        let url = try XCTUnwrap(URL(
            string: "https://example.com/getProxyConfig"))
        let fetchedAt = Date(timeIntervalSince1970: 1_000_000)
        let cache = MTProtoDCConfigCache(
            url: url.absoluteString, fetchedAt: fetchedAt,
            json: #"{"version":1,"options":[{"id":2,"#
                + #""ip":"149.154.167.51","port":443,"flags":16}]}"#)
        let decoded = try XCTUnwrap(
            MTProtoDCConfigCache.decode(try cache.encoded()))
        XCTAssertEqual(decoded, cache)
        XCTAssertEqual(try decoded.decodedConfig().endpoints.count, 1)
        XCTAssertTrue(cache.isUsable(
            for: url, now: fetchedAt.addingTimeInterval(3600)))
        XCTAssertFalse(cache.isUsable(
            for: url,
            now: fetchedAt.addingTimeInterval(
                MTProtoDCConfigCache.maxAge + 1)))
        let other = try XCTUnwrap(URL(
            string: "https://example.com/other"))
        XCTAssertFalse(cache.isUsable(for: other, now: fetchedAt))
    }
}

final class MTProtoObfuscated2Tests: XCTestCase {
    private let secretHex = "00112233445566778899aabbccddeeff"
    /// 确定性随机材料（前缀合规：首字节非 0xef、前 4 字节
    /// 非保留值、[4..<8] 非全零）。
    private var material: Data {
        Data((0..<64).map { UInt8(($0 * 37 + 11) % 256) })
    }

    func testRoundtripPaddedMediaDC() throws {
        let secret = try MTProtoSecret.parse("dd" + secretHex)
        let client = try MTProtoObfuscated2.makeClientInit(
            secret: secret, transport: .paddedIntermediate,
            rawDCID: -2, random: material)
        XCTAssertEqual(client.wire.count, 64)
        // 前 56 字节为明文随机材料，尾 8 字节已加密。
        XCTAssertEqual(Data(client.wire[0..<56]),
                       Data(material[0..<56]))
        XCTAssertNotEqual(Data(client.wire[56..<64]),
                          Data([0xDD, 0xDD, 0xDD, 0xDD,
                                0xFE, 0xFF]) + Data(material[62..<64]))

        let server = try MTProtoObfuscated2.accept(
            initData: client.wire, secret: secret)
        XCTAssertEqual(server.transport, .paddedIntermediate)
        XCTAssertEqual(server.rawDCID, -2)
        XCTAssertEqual(server.dcID, 2)
        XCTAssertTrue(server.isMedia)

        // 客户端->服务端：分片加密（跨 CTR 块边界）后
        // 服务端流式解密应还原，验证 init 后 keystream 连续。
        let payload = Data(
            "hello mtproto payload crossing blocks 1234567890".utf8)
        var cipher = Data()
        var offset = 0
        for size in [1, 15, 16, 7] {
            let chunk = Data(payload[offset..<(offset + size)])
            cipher += client.encryptToServer(chunk)
            offset += size
        }
        cipher += client.encryptToServer(Data(payload[offset...]))
        var plain = Data()
        plain += server.decryptFromClient(Data(cipher[0..<20]))
        plain += server.decryptFromClient(Data(cipher[20...]))
        XCTAssertEqual(plain, payload)

        // 服务端->客户端：反转派生的反向 cipher 往返。
        let reply = Data("server reply bytes crossing a block!!".utf8)
        let replyCipher = server.encryptToClient(reply)
        XCTAssertNotEqual(replyCipher, reply)
        XCTAssertEqual(client.decryptFromServer(replyCipher), reply)
    }

    func testRoundtripTransportsAndUpstreamPrefix() throws {
        let secret = try MTProtoSecret.parse(secretHex)
        let cases: [(MTProtoTransport, Int, Data)] = [
            (.abridged, 1, Data([0xEF])),
            (.intermediate, 4,
             Data([0xEE, 0xEE, 0xEE, 0xEE])),
            (.paddedIntermediate, 5,
             Data([0xDD, 0xDD, 0xDD, 0xDD])),
        ]
        for (transport, dc, prefix) in cases {
            let client = try MTProtoObfuscated2.makeClientInit(
                secret: secret, transport: transport,
                rawDCID: dc, random: material)
            let server = try MTProtoObfuscated2.accept(
                initData: client.wire, secret: secret)
            XCTAssertEqual(server.transport, transport)
            XCTAssertEqual(server.rawDCID, dc)
            XCTAssertFalse(server.isMedia)
            XCTAssertEqual(transport.upstreamPrefix, prefix)
        }
    }

    func testWrongSecretRejected() throws {
        let secret = try MTProtoSecret.parse(secretHex)
        let wrong = try MTProtoSecret.parse(
            "ffeeddccbbaa99887766554433221100")
        let client = try MTProtoObfuscated2.makeClientInit(
            secret: secret, transport: .paddedIntermediate,
            rawDCID: 2, random: material)
        XCTAssertThrowsError(try MTProtoObfuscated2.accept(
            initData: client.wire, secret: wrong)) {
            XCTAssertEqual($0 as? MTProtoError, .unknownTransportTag)
        }
    }

    func testTestAndInvalidDCRejected() throws {
        let secret = try MTProtoSecret.parse(secretHex)
        // 构造侧直接拒绝 test DC / 0。
        for dc in [10002, -10002, 0] {
            XCTAssertThrowsError(try MTProtoObfuscated2
                .makeClientInit(secret: secret,
                                transport: .intermediate,
                                rawDCID: dc, random: material))
        }
        // 接受侧：手工构造带 test DC 的 wire（绕过构造侧
        // 校验，模拟真实 test 客户端）也必须明确拒绝。
        for dc in [10002, -10001] {
            let wire = craftWire(secret: secret,
                                 transport: .intermediate,
                                 rawDCID: dc)
            XCTAssertThrowsError(try MTProtoObfuscated2.accept(
                initData: wire, secret: secret)) {
                XCTAssertEqual($0 as? MTProtoError,
                               .testDCUnsupported(dc))
            }
        }
        let zeroWire = craftWire(secret: secret,
                                 transport: .intermediate,
                                 rawDCID: 0)
        XCTAssertThrowsError(try MTProtoObfuscated2.accept(
            initData: zeroWire, secret: secret)) {
            XCTAssertEqual($0 as? MTProtoError, .invalidDC(0))
        }
    }

    func testMalformedInitRejected() throws {
        let secret = try MTProtoSecret.parse(secretHex)
        XCTAssertThrowsError(try MTProtoObfuscated2.accept(
            initData: Data(count: 63), secret: secret))
        XCTAssertThrowsError(try MTProtoObfuscated2.accept(
            initData: Data(count: 65), secret: secret))
        // 明文 transport / HTTP 探测前缀直接拒绝。
        for prefix in [[0xEF, 0x01, 0x02, 0x03],
                       [0x48, 0x45, 0x41, 0x44],   // HEAD
                       [0xEE, 0xEE, 0xEE, 0xEE],
                       [0x16, 0x03, 0x01, 0x02]] as [[UInt8]] {
            var wire = material
            wire.replaceSubrange(0..<4, with: Data(prefix))
            XCTAssertThrowsError(try MTProtoObfuscated2.accept(
                initData: wire, secret: secret), "\(prefix)")
        }
    }

    /// 独立按规范手工构造 wire（不经 makeClientInit），
    /// 交叉验证 accept 的派生/解密与规范一致。
    private func craftWire(secret: MTProtoSecret,
                           transport: MTProtoTransport,
                           rawDCID: Int) -> Data {
        var plain = material
        plain.replaceSubrange(56..<60, with: transport.tagBytes)
        let bits = UInt16(bitPattern: Int16(rawDCID))
        plain[60] = UInt8(bits & 0xFF)
        plain[61] = UInt8(bits >> 8)
        let spec = ShadowsocksLegacy.spec("aes-256-ctr")!
        let key = Data(SHA256.hash(
            data: Data(plain[8..<40]) + secret.bytes))
        let cipher = ShadowsocksLegacy.Cipher(
            spec: spec, key: key, iv: Data(plain[40..<56]))
        let encrypted = cipher.process(plain, encrypting: true)
        return Data(plain[0..<56]) + Data(encrypted[56..<64])
    }

    func testCraftedWireAccepted() throws {
        let secret = try MTProtoSecret.parse(secretHex)
        let wire = craftWire(secret: secret,
                             transport: .intermediate, rawDCID: -4)
        let server = try MTProtoObfuscated2.accept(
            initData: wire, secret: secret)
        XCTAssertEqual(server.transport, .intermediate)
        XCTAssertEqual(server.dcID, 4)
        XCTAssertTrue(server.isMedia)
    }
}

final class MTProtoFakeTLSTests: XCTestCase {
    private let eeSecretHex =
        "ee00112233445566778899aabbccddeeff"
        + "7777772e6578616d706c652e636f6d"
    private let now = Date(timeIntervalSince1970: 1_700_000_000)

    private func clientHello(
        secret: MTProtoSecret, timestamp: UInt32
    ) -> Data {
        // makeClientHello 返回整条 TLS 记录；校验入口吃
        // handshake 载荷（去掉 5 字节记录头）。
        let record = MTProtoFakeTLS.makeClientHello(
            secret: secret,
            sessionID: Data((0..<32).map { UInt8($0) }),
            keyShare: Data(count: 32),
            timestamp: timestamp)
        return Data(record.dropFirst(5))
    }

    func testClientHelloAccepted() throws {
        let secret = try MTProtoSecret.parse(eeSecretHex)
        let hello = clientHello(
            secret: secret,
            timestamp: UInt32(now.timeIntervalSince1970))
        let info = try MTProtoFakeTLS.validateClientHello(
            handshake: hello, secret: secret, now: now)
        XCTAssertEqual(info.serverNames, ["www.example.com"])
        XCTAssertEqual(info.sessionID.count, 32)
        XCTAssertEqual(info.cipherSuite, 0x1301)
        XCTAssertEqual(info.random.count, 32)
    }

    func testClientHelloRejected() throws {
        let secret = try MTProtoSecret.parse(eeSecretHex)
        let timestamp = UInt32(now.timeIntervalSince1970)
        // 时间戳超出容忍窗（重放/时钟偏差过大）。
        XCTAssertThrowsError(try MTProtoFakeTLS
            .validateClientHello(
                handshake: clientHello(
                    secret: secret,
                    timestamp: timestamp - 3600),
                secret: secret, now: now))
        // 错 secret：HMAC 不符。
        let wrong = try MTProtoSecret.parse(
            "eeffeeddccbbaa99887766554433221100"
                + "7777772e6578616d706c652e636f6d")
        XCTAssertThrowsError(try MTProtoFakeTLS
            .validateClientHello(
                handshake: clientHello(
                    secret: secret, timestamp: timestamp),
                secret: wrong, now: now))
        // SNI 与伪装域名不一致（同 secret 本体、异域名）。
        let otherDomain = try MTProtoSecret.parse(
            "ee00112233445566778899aabbccddeeff"
                + "63646e2e6578616d706c652e636f6d")
        XCTAssertThrowsError(try MTProtoFakeTLS
            .validateClientHello(
                handshake: clientHello(
                    secret: otherDomain,
                    timestamp: timestamp),
                secret: secret, now: now))
        // 非 ee secret 不能做 FakeTLS 校验。
        let plain = try MTProtoSecret.parse(
            "00112233445566778899aabbccddeeff")
        XCTAssertThrowsError(try MTProtoFakeTLS
            .validateClientHello(
                handshake: clientHello(
                    secret: secret, timestamp: timestamp),
                secret: plain, now: now))
        // 截断的 ClientHello。
        XCTAssertThrowsError(try MTProtoFakeTLS
            .validateClientHello(
                handshake: Data(clientHello(
                    secret: secret,
                    timestamp: timestamp).dropLast(10)),
                secret: secret, now: now))
    }

    func testServerFlightAndRecordDecoder() throws {
        let secret = try MTProtoSecret.parse(eeSecretHex)
        let info = try MTProtoFakeTLS.validateClientHello(
            handshake: clientHello(
                secret: secret,
                timestamp: UInt32(now.timeIntervalSince1970)),
            secret: secret, now: now)
        let flight = MTProtoFakeTLS.makeServerFlight(
            secret: secret, hello: info,
            keyShare: Data(count: 32),
            noise: Data(count: 1024))
        // ServerHello 记录 + CCS + 噪声 appdata 记录。
        XCTAssertEqual(flight.first, 0x16)
        XCTAssertNotNil(flight.range(
            of: Data([0x14, 0x03, 0x03, 0x00, 0x01, 0x01])))
        // appdata 记录解码：跳过 CCS、拼回载荷、支持分片喂入。
        var decoder = MTProtoFakeTLSRecordDecoder()
        let payload = Data("obfuscated2-bytes".utf8)
        let wire = Data([0x14, 0x03, 0x03, 0x00, 0x01, 0x01])
            + MTProtoFakeTLS.appDataRecord(payload)
        var decoded: [Data] = []
        for chunk in [Data(wire.prefix(3)),
                      Data(wire.dropFirst(3))] {
            decoded += try decoder.append(chunk)
        }
        XCTAssertEqual(decoded, [payload])
        XCTAssertEqual(decoder.bufferedCount, 0)
    }
}
