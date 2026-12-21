import XCTest
@testable import Orbit

// 任务 B：MASQUE / TLS 客户端指纹 / REALITY ML-DSA-65 /
// Hysteria2 Gecko / SNI=off 的 Swift 配置面测试。
// 线格式（ClientHello 不带 SNI、Gecko 分片、ML-DSA 验签）
// 在 Rust 侧 cargo test 覆盖。

final class TaskBFingerprintTests: XCTestCase {
    func testShareLinkFPMapping() {
        XCTAssertEqual(TLSFingerprint.mapShareLinkFP("chrome"),
                       "chromium-155")
        XCTAssertEqual(TLSFingerprint.mapShareLinkFP("safari"),
                       "apple-26")
        XCTAssertEqual(TLSFingerprint.mapShareLinkFP("ios"),
                       "apple-26")
        XCTAssertEqual(TLSFingerprint.mapShareLinkFP("firefox"),
                       "auto")
        XCTAssertEqual(
            TLSFingerprint.mapShareLinkFP("hellochrome_120"),
            "chromium-155")
        XCTAssertEqual(
            TLSFingerprint.mapShareLinkFP("hellosafari_17"),
            "apple-26")
        XCTAssertNil(TLSFingerprint.mapShareLinkFP("netscape"))
    }

    func testTrojanLinkFPAndVCN() {
        let node = NodeURI.parse(
            "trojan://pw@h.example.com:443?sni=cdn.example.com"
            + "&fp=chrome&vcn=real.example.com&alpn=h2#T")
        XCTAssertEqual(node?.option("client-fingerprint"),
                       "chromium-155")
        XCTAssertNil(node?.option("fp"))
        XCTAssertEqual(node?.option("server-cert-verify-name"),
                       "real.example.com")
        XCTAssertEqual(node?.option("alpn"), "h2")
        // 未知 fp 拒绝导入，不静默忽略。
        XCTAssertNil(NodeURI.parse(
            "trojan://pw@h.example.com:443?fp=netscape#T"))
    }

    func testVLESSRealityKeepsFPAndPQV() {
        let key = Data(repeating: 7, count: 1952)
            .base64EncodedString()
        let node = NodeURI.parse(
            "vless://11111111-2222-3333-4444-555555555555"
            + "@h.example.com:443?security=reality"
            + "&sni=www.example.com&fp=chrome&pbk=abc&sid=01"
            + "&pqv=\(key)#V")
        XCTAssertEqual(node?.option("fp"), "chrome")
        XCTAssertEqual(node?.option("reality-mldsa65-verify"),
                       key)
        // pqv 无 REALITY 拒绝。
        XCTAssertNil(NodeURI.parse(
            "vless://11111111-2222-3333-4444-555555555555"
            + "@h.example.com:443?security=tls&pqv=\(key)#V"))
    }

    func testALPNDefaults() throws {
        let trojan = ProxyNode(
            name: "T", kind: .trojan, host: "h.example.com",
            port: 443, password: "pw")
        XCTAssertEqual(try TLSFingerprint.tcpALPN(node: trojan),
                       ["h2", "http/1.1"])
        let none = ProxyNode(
            name: "T", kind: .trojan, host: "h.example.com",
            port: 443, password: "pw",
            options: ["client-fingerprint": "none"])
        XCTAssertEqual(try TLSFingerprint.tcpALPN(node: none), [])
        XCTAssertEqual(
            try TLSFingerprint.tcpALPN(node: none, required: "h2"),
            ["h2"])
        let explicit = ProxyNode(
            name: "T", kind: .trojan, host: "h.example.com",
            port: 443, password: "pw",
            options: ["alpn": "http/1.1"])
        XCTAssertThrowsError(try TLSFingerprint.tcpALPN(
            node: explicit, required: "h2"))
    }

    func testSNIOffHelpers() {
        let node = ProxyNode(
            name: "T", kind: .trojan, host: "203.0.113.9",
            port: 443, password: "pw", options: ["sni": "off"])
        XCTAssertTrue(TLSFingerprint.sniIsOff(node: node))
        XCTAssertNil(TLSFingerprint.sniName(node: node))
        XCTAssertEqual(TLSFingerprint.verifyName(node: node),
                       "203.0.113.9")
        XCTAssertEqual(TLSFingerprint.hostHeaderName(node: node),
                       "203.0.113.9")
        let named = ProxyNode(
            name: "T", kind: .trojan, host: "203.0.113.9",
            port: 443, password: "pw",
            options: ["sni": "off",
                      "server-cert-verify-name": "real.example.com"])
        XCTAssertEqual(TLSFingerprint.verifyName(node: named),
                       "real.example.com")
    }

    func testFingerprintRouting() {
        let apple = ProxyNode(
            name: "T", kind: .trojan, host: "h.example.com",
            port: 443, password: "pw",
            options: ["client-fingerprint": "apple-26"])
        XCTAssertFalse(RustProtocols.shouldUseRust(node: apple))
        let chromium = ProxyNode(
            name: "T", kind: .trojan, host: "h.example.com",
            port: 443, password: "pw",
            options: ["client-fingerprint": "chromium-155"])
        XCTAssertTrue(RustProtocols.shouldUseRust(node: chromium))
        let httpsNone = ProxyNode(
            name: "H", kind: .https, host: "h.example.com",
            port: 443,
            options: ["client-fingerprint": "none"])
        XCTAssertTrue(RustProtocols.shouldUseRust(node: httpsNone))
    }

    func testClashFingerprintAndALPN() {
        let yaml = """
        proxies:
          - name: T1
            type: trojan
            server: h.example.com
            port: 443
            password: pw
            sni: cdn.example.com
            client-fingerprint: chrome
            alpn: [h2, http/1.1]
          - name: V1
            type: vless
            server: v.example.com
            port: 443
            uuid: 11111111-2222-3333-4444-555555555555
            tls: true
            reality-opts:
              public-key: abc
              short-id: "01"
              mldsa65-verify: xyz
        """
        let nodes = ClashYAML.parseProxies(yaml)
        XCTAssertEqual(nodes.count, 2)
        XCTAssertEqual(nodes[0].option("client-fingerprint"),
                       "chromium-155")
        XCTAssertEqual(nodes[0].option("alpn"), "h2,http/1.1")
        XCTAssertEqual(nodes[1].option("pbk"), "abc")
        XCTAssertEqual(nodes[1].option("reality-mldsa65-verify"),
                       "xyz")
    }
}

final class TaskBMasqueGeckoTests: XCTestCase {
    func testMasqueConfigJSON() throws {
        let node = ProxyNode(
            name: "M", kind: .masque, host: "m.example.com",
            port: 443, username: "user", password: "pass",
            options: ["sni": "off",
                      "server-cert-verify-name": "real.example.com",
                      "alpn": "h3",
                      "port-hopping": "5000;5001-5003;6000",
                      "port-hopping-interval": "30"])
        let json = try RustProtocols.configJSON(node: node)
        let object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(json.utf8))
                as? [String: Any])
        XCTAssertEqual(object["username"] as? String, "user")
        XCTAssertEqual(object["sni"] as? String, "off")
        XCTAssertEqual(object["cert_verify_name"] as? String,
                       "real.example.com")
        XCTAssertEqual(object["port_hopping"] as? [Int],
                       [5000, 5001, 5002, 5003, 6000])
        XCTAssertEqual(object["port_hopping_interval"] as? Int, 30)
    }

    func testMasqueInvalidHoppingRejected() {
        for bad in ["5000;abc", "0", "70000", "5000;5000",
                    "6000-5000"] {
            let node = ProxyNode(
                name: "M", kind: .masque, host: "m.example.com",
                port: 443,
                options: ["port-hopping": bad])
            XCTAssertThrowsError(
                try RustProtocols.configJSON(node: node),
                "port-hopping=\(bad) 应报错")
        }
        let colonUser = ProxyNode(
            name: "M", kind: .masque, host: "m.example.com",
            port: 443, username: "a:b", password: "pass")
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: colonUser))
    }

    func testGeckoSurgeFields() throws {
        let node = ProxyNode(
            name: "H", kind: .hysteria2, host: "h.example.com",
            port: 443, password: "pw",
            options: ["gecko-password": "secret1",
                      "gecko-min-packet-size": "600",
                      "gecko-max-packet-size": "1000"])
        let json = try RustProtocols.configJSON(node: node)
        let object = try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(json.utf8))
                as? [String: Any])
        XCTAssertEqual(object["obfs"] as? String, "gecko")
        XCTAssertEqual(object["obfs_password"] as? String, "secret1")
        XCTAssertEqual(object["gecko_min_packet_size"] as? Int, 600)
        XCTAssertEqual(object["gecko_max_packet_size"] as? Int, 1000)
        // gecko 与 salamander 互斥。
        let both = ProxyNode(
            name: "H", kind: .hysteria2, host: "h.example.com",
            port: 443, password: "pw",
            options: ["gecko-password": "secret1",
                      "salamander-password": "secret2"])
        XCTAssertThrowsError(try RustProtocols.configJSON(node: both))
        // 包长越界报错。
        let badSize = ProxyNode(
            name: "H", kind: .hysteria2, host: "h.example.com",
            port: 443, password: "pw",
            options: ["gecko-password": "secret1",
                      "gecko-min-packet-size": "2000",
                      "gecko-max-packet-size": "1000"])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: badSize))
    }

    func testTUICDisableSNIMapsOff() throws {
        let node = ProxyNode(
            name: "U", kind: .tuic, host: "203.0.113.9",
            port: 443, username: "uuid", password: "pw",
            options: ["uuid": "11111111-2222-3333-4444-555555555555",
                      "disable-sni": "true"])
        let json = try RustProtocols.configJSON(node: node)
        XCTAssertTrue(json.contains("\"sni\":\"off\""))
    }

    func testRealityMLDSAValidation() {
        let uuid = "11111111-2222-3333-4444-555555555555"
        let good = Data(repeating: 3, count: 1952)
            .base64EncodedString()
        let node = ProxyNode(
            name: "V", kind: .vless, host: "v.example.com",
            port: 443,
            options: ["uuid": uuid, "security": "reality",
                      "sni": "www.example.com", "pbk": "abc",
                      "reality-mldsa65-verify": good])
        XCTAssertNoThrow(
            try RustProtocols.validateRealityParams(node: node))
        var badOptions = node.options
        badOptions["reality-mldsa65-verify"] = "AAAA"
        let bad = ProxyNode(
            name: "V", kind: .vless, host: "v.example.com",
            port: 443, options: badOptions)
        XCTAssertThrowsError(
            try RustProtocols.validateRealityParams(node: bad))
        // REALITY 不接受 sni=off。
        var offOptions = node.options
        offOptions["sni"] = "off"
        let off = ProxyNode(
            name: "V", kind: .vless, host: "v.example.com",
            port: 443, options: offOptions)
        XCTAssertThrowsError(
            try RustProtocols.validateRealityParams(node: off))
    }
}
