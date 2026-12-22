import XCTest
@testable import Orbit

// 阶段二协议批次 B 测试：VLESS Vision 配置/addon、REALITY 参数
// 校验与明确报错、Hysteria2/TUIC 配置行与 URI 与订阅合并、
// 未知参数明确报错。协议线格式与回环假服务器在 Rust 侧
// cargo test（rust/protocol/tests），此处测 Swift 配置面。

final class VisionConfigTests: XCTestCase {
    private func vlessNode(options: [String: String]) -> ProxyNode {
        ProxyNode(name: "VL", kind: .vless, host: "vl.example.com",
                  port: 443, options: options)
    }

    func testAddonEncoding() {
        let addon = RustProtocols.vlessAddon(flow: "xtls-rprx-vision")
        XCTAssertEqual(addon.count, 18)
        XCTAssertEqual(addon[0], 0x0A)
        XCTAssertEqual(addon[1], 16)
        XCTAssertEqual(String(decoding: addon.dropFirst(2), as: UTF8.self),
                       "xtls-rprx-vision")
        XCTAssertTrue(RustProtocols.vlessAddon(flow: "").isEmpty)
        // 异常超长 flow：长度按 protobuf varint 编码，
        // 不得 UInt8(count) 陷阱（300 = 0xAC 0x02）。
        let long = RustProtocols.vlessAddon(
            flow: String(repeating: "x", count: 300))
        XCTAssertEqual(long.count, 303)
        XCTAssertEqual([UInt8](long.prefix(3)),
                       [0x0A, 0xAC, 0x02])
    }

    func testVisionRequiresTLSAndTCP() {
        let noTLS = vlessNode(options: [
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision",
        ])
        XCTAssertThrowsError(try RustProtocols.validateVLESS(node: noTLS)) {
            XCTAssertTrue("\($0)".contains("必须配合 TLS"))
        }
        let ws = vlessNode(options: [
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-vision", "security": "tls",
            "transport": "ws",
        ])
        XCTAssertThrowsError(try RustProtocols.validateVLESS(node: ws)) {
            XCTAssertTrue("\($0)".contains("仅支持 TCP"))
        }
    }

    func testUnknownFlowRejected() {
        let node = vlessNode(options: [
            "uuid": "11111111-2222-3333-4444-555555555555",
            "flow": "xtls-rprx-direct", "security": "tls",
        ])
        XCTAssertThrowsError(try RustProtocols.validateVLESS(node: node)) {
            XCTAssertTrue("\($0)".contains("未实现"))
        }
    }

    func testVisionConfigLineAndURI() {
        let profile = """
        [Proxy]
        VL = vless, vl.example.com, 443, uuid=11111111-2222-3333-4444-555555555555, security=tls, sni=vl.example.com, flow=xtls-rprx-vision
        [Rule]
        FINAL,VL
        """
        let result = SurgeParser.parse(profile)
        let node = result.profile.proxy(named: "VL")
        XCTAssertEqual(node?.option("flow"), "xtls-rprx-vision")
        // 本构建未编入 Rust 库时校验给出警告（非静默）；
        // 默认构建编入（isBundled，App 校验进程不链接 FFI
        // 也不误报）。
        if !RustProtocols.isBundled {
            XCTAssertTrue(result.issues.contains {
                $0.message.contains("RUST_PROTOCOLS_ENABLED")
            })
        }

        let uri = "vless://11111111-2222-3333-4444-555555555555"
            + "@vl.example.com:443?security=tls&sni=vl.example.com"
            + "&flow=xtls-rprx-vision#VL"
        let parsed = NodeURI.parse(uri)
        XCTAssertEqual(parsed?.option("flow"), "xtls-rprx-vision")
        XCTAssertEqual(parsed?.option("security"), "tls")
    }

    func testRealityParamsValidatedAndConfigJSON() {
        // pbk 为 32 字节全零的 base64url（43 个 A）。
        let node = vlessNode(options: [
            "uuid": "11111111-2222-3333-4444-555555555555",
            "security": "reality", "sni": "www.example.com",
            "pbk": String(repeating: "A", count: 43),
            "sid": "a1b2", "fp": "chrome",
            "flow": "xtls-rprx-vision",
        ])
        // 参数合法：当前进程链接 FFI 时校验通过并返回 flow；
        // 未链接时明确报未编译（不静默降级）。配置校验走
        // requireFFI=false，只看本构建是否编入。
        if RustProtocols.isBundled {
            XCTAssertEqual(
                try! RustProtocols.validateVLESS(
                    node: node, requireFFI: false),
                "xtls-rprx-vision")
        } else {
            XCTAssertThrowsError(
                try RustProtocols.validateVLESS(node: node)) {
                XCTAssertTrue("\($0)".contains("RUST_PROTOCOLS_ENABLED"))
            }
        }
        let json = try! RustProtocols.configJSON(node: node)
        XCTAssertTrue(json.contains("\"protocol\":\"vless\""))
        XCTAssertTrue(json.contains("\"reality_pbk\""))
        XCTAssertTrue(json.contains("\"reality_fp\":\"chrome\""))
        XCTAssertTrue(RustProtocols.isReality(node: node))
        // pbk 无效先报参数错误。
        let badPBK = vlessNode(options: [
            "uuid": "11111111-2222-3333-4444-555555555555",
            "security": "reality", "sni": "www.example.com",
            "pbk": "short",
        ])
        XCTAssertThrowsError(
            try RustProtocols.validateVLESS(node: badPBK)) {
            XCTAssertTrue("\($0)".contains("pbk"))
        }
        // sid 奇数长度报错。
        let badSID = vlessNode(options: [
            "uuid": "11111111-2222-3333-4444-555555555555",
            "security": "reality", "sni": "www.example.com",
            "pbk": String(repeating: "A", count: 43), "sid": "abc",
        ])
        XCTAssertThrowsError(
            try RustProtocols.validateVLESS(node: badSID)) {
            XCTAssertTrue("\($0)".contains("sid"))
        }
        // URI 形态参数保留。
        let uri = "vless://11111111-2222-3333-4444-555555555555"
            + "@vl.example.com:443?security=reality&sni=www.example.com"
            + "&pbk=" + String(repeating: "A", count: 43)
            + "&sid=a1b2&fp=chrome&flow=xtls-rprx-vision#VL"
        let parsed = NodeURI.parse(uri)
        XCTAssertEqual(parsed?.option("pbk"),
                       String(repeating: "A", count: 43))
        XCTAssertEqual(parsed?.option("sid"), "a1b2")
        XCTAssertEqual(parsed?.option("reality"), "true")
    }
}

final class Hysteria2ConfigTests: XCTestCase {
    func testConfigLine() {
        let profile = """
        [Proxy]
        HY = hysteria2, hy.example.com, 443, password=secret, sni=hy.example.com, download-bandwidth=100, obfs=salamander, obfs-password=obfs-secret
        [Rule]
        FINAL,HY
        """
        let result = SurgeParser.parse(profile)
        let node = result.profile.proxy(named: "HY")
        XCTAssertEqual(node?.kind, .hysteria2)
        XCTAssertEqual(node?.password, "secret")
        let json = try! RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"protocol\":\"hysteria2\""))
        XCTAssertTrue(json.contains("\"obfs\":\"salamander\""))
        // 100 Mbps -> 12_500_000 bytes/s
        XCTAssertTrue(json.contains("12500000"))
    }

    func testURIAndPortHopping() {
        let uri = "hysteria2://secret@hy.example.com:20000-50000/"
            + "?obfs=salamander&obfs-password=obfs-secret"
            + "&sni=hy.example.com&insecure=1#HY"
        let node = NodeURI.parse(uri)
        XCTAssertEqual(node?.kind, .hysteria2)
        XCTAssertEqual(node?.port, 20000)
        XCTAssertEqual(node?.option("port-range"), "20000-50000")
        XCTAssertEqual(node?.option("skip-cert-verify"), "true")
        let json = try! RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"port_range\":[20000,50000]"))

        let alias = NodeURI.parse("hy2://secret@hy.example.com:443#HY2")
        XCTAssertEqual(alias?.kind, .hysteria2)
    }

    func testUnknownParamRejected() {
        // ech 已支持（布尔）；未知参数仍明确报错，ech 非布尔也报错。
        let node = ProxyNode(
            name: "HY", kind: .hysteria2, host: "hy.example.com",
            port: 443, password: "secret",
            options: ["unknown-param": "AAAA"])
        XCTAssertThrowsError(try RustProtocols.configJSON(node: node)) {
            XCTAssertTrue("\($0)".contains("unknown-param"))
            XCTAssertTrue("\($0)".contains("未实现"))
        }
        let badECH = ProxyNode(
            name: "HY", kind: .hysteria2, host: "hy.example.com",
            port: 443, password: "secret",
            options: ["ech": "AAAA"])
        XCTAssertThrowsError(try RustProtocols.configJSON(node: badECH)) {
            XCTAssertTrue("\($0)".contains("ech"))
        }
        let goodECH = ProxyNode(
            name: "HY", kind: .hysteria2, host: "hy.example.com",
            port: 443, password: "secret",
            options: ["ech": "true"])
        XCTAssertTrue(try! RustProtocols.configJSON(node: goodECH)
            .contains("\"ech\":true"))
    }

    func testSubscriptionMerge() {
        let text = """
        hysteria2://secret@hy.example.com:443?sni=hy.example.com#HY
        tuic://11111111-2222-3333-4444-555555555555:secret@tu.example.com:443?sni=tu.example.com#TU
        """
        let nodes = NodeURI.parseSubscription(text: text)
        XCTAssertEqual(nodes.count, 2)
        XCTAssertEqual(nodes[0].kind, .hysteria2)
        XCTAssertEqual(nodes[1].kind, .tuic)
        // 序列化回 Surge 行再解析，协议与凭据不丢。
        for node in nodes {
            let line = SubscriptionImport.surgeLine(for: node)
            let reparsed = SurgeParser.parse("[Proxy]\n" + line)
            XCTAssertEqual(reparsed.profile.proxies.first?.kind, node.kind)
            XCTAssertEqual(reparsed.profile.proxies.first?.password,
                           "secret")
        }
    }
}

final class TUICConfigTests: XCTestCase {
    func testConfigLine() {
        let profile = """
        [Proxy]
        TU = tuic, tu.example.com, 443, uuid=11111111-2222-3333-4444-555555555555, password=secret, sni=tu.example.com, udp-relay-mode=quic, congestion-controller=bbr
        [Rule]
        FINAL,TU
        """
        let result = SurgeParser.parse(profile)
        let node = result.profile.proxy(named: "TU")
        XCTAssertEqual(node?.kind, .tuic)
        let json = try! RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"protocol\":\"tuic\""))
        XCTAssertTrue(json.contains("\"udp_relay_mode\":\"quic\""))
        XCTAssertTrue(json.contains("\"cc\":\"bbr\""))
    }

    func testURI() {
        let uri = "tuic://11111111-2222-3333-4444-555555555555:secret"
            + "@tu.example.com:443?congestion_control=bbr"
            + "&udp_relay_mode=native&alpn=h3&sni=tu.example.com"
            + "&allow_insecure=1#TU"
        let node = NodeURI.parse(uri)
        XCTAssertEqual(node?.kind, .tuic)
        XCTAssertEqual(node?.username,
                       "11111111-2222-3333-4444-555555555555")
        XCTAssertEqual(node?.password, "secret")
        XCTAssertEqual(node?.option("cc"), "bbr")
        XCTAssertEqual(node?.option("udp-relay-mode"), "native")
        XCTAssertEqual(node?.option("skip-cert-verify"), "true")
    }

    func testReduceRTTEnabled() {
        // reduce-rtt 已放行：configJSON 输出 zero_rtt=true，
        // Rust 侧有票据 0-RTT、无票据回退 1-RTT。
        let node = NodeURI.parse(
            "tuic://11111111-2222-3333-4444-555555555555:secret"
            + "@tu.example.com:443?reduce_rtt=1#TU")!
        let json = try! RustProtocols.configJSON(node: node)
        XCTAssertTrue(json.contains("\"zero_rtt\":true"))
    }

    func testMissingPasswordRejected() {
        let profile = """
        [Proxy]
        TU = tuic, tu.example.com, 443, uuid=11111111-2222-3333-4444-555555555555
        [Rule]
        FINAL,TU
        """
        let result = SurgeParser.parse(profile)
        XCTAssertNil(result.profile.proxy(named: "TU"))
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("tuic 缺少 password")
        })
    }
}

final class ShadowQUICConfigTests: XCTestCase {
    private func node(host: String = "sq.example.com",
                      username: String? = "user",
                      password: String? = "secret",
                      options: [String: String] = [:]) -> ProxyNode {
        ProxyNode(name: "SQ", kind: .shadowquic, host: host,
                  port: 443, username: username,
                  password: password, options: options)
    }

    func testConfigLineAndJSON() throws {
        let profile = """
        [Proxy]
        SQ = shadowquic, 203.0.113.7, 443, username=user, password=<redacted>, sni=www.example.com, udp-over-stream=true, congestion-control=new_reno
        [Rule]
        FINAL,SQ
        """
        let result = SurgeParser.parse(profile)
        let parsed = try XCTUnwrap(result.profile.proxy(named: "SQ"))
        XCTAssertEqual(parsed.kind, .shadowquic)
        XCTAssertEqual(parsed.username, "user")
        let json = try RustProtocols.configJSON(node: parsed)
        XCTAssertTrue(json.contains("\"protocol\":\"shadowquic\""))
        XCTAssertTrue(json.contains("\"username\":\"user\""))
        XCTAssertTrue(json.contains("\"sni\":\"www.example.com\""))
        XCTAssertTrue(json.contains("\"udp_over_stream\":true"))
        // new_reno 归一为 Rust cc 值集的 reno。
        XCTAssertTrue(json.contains("\"cc\":\"reno\""))
        XCTAssertTrue(json.contains("\"zero_rtt\":false"))
        XCTAssertTrue(
            RustProtocols.validationIssues(node: parsed)
                .filter { !$0.contains("RUST_PROTOCOLS") }
                .isEmpty)
    }

    func testSNIDefaultsToServerDomain() throws {
        let json = try RustProtocols.configJSON(node: node())
        XCTAssertTrue(json.contains("\"sni\":\"sq.example.com\""))
        XCTAssertTrue(json.contains("\"udp_over_stream\":false"))
        // zero-rtt 已实现（PSK/0-RTT），放行并透传。
        let zeroRtt = try RustProtocols.configJSON(
            node: node(options: ["zero-rtt": "true"]))
        XCTAssertTrue(zeroRtt.contains("\"zero_rtt\":true"))
    }

    func testValidationRejections() {
        let cases: [(ProxyNode, String)] = [
            (node(username: nil), "缺少 username"),
            (node(username: "  "), "缺少 username"),
            (node(password: nil), "缺少 password"),
            (node(options: ["sni": "off"]), "sni=off"),
            (node(host: "203.0.113.7"), "不是伪装域名"),
            (node(options: ["sni": "203.0.113.7"]),
             "不是伪装域名"),
            (node(options: ["congestion-control": "brutal"]),
             "congestion-control"),
            (node(options: ["pinsha256": String(
                repeating: "ab", count: 32)]), "不适用"),
            (node(options: ["ech": "true"]), "不适用"),
            (node(options: ["quic-versions": "v2"]), "未实现"),
            (node(options: ["udp-over-stream": "true",
                            "over_stream": "false"]), "冲突"),
        ]
        for (candidate, fragment) in cases {
            XCTAssertThrowsError(
                try RustProtocols.configJSON(node: candidate),
                fragment) {
                XCTAssertTrue("\($0)".contains(fragment),
                              "\($0) 应含 \(fragment)")
            }
        }
        // 配置行缺凭据在解析期明确报错并丢弃该行。
        let result = SurgeParser.parse("""
        [Proxy]
        SQ = shadowquic, sq.example.com, 443, password=<redacted>
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertNil(result.profile.proxy(named: "SQ"))
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("shadowquic 缺少 username")
        })
    }

    func testShareLinkClashAndSingBoxImport() throws {
        let link = NodeURI.parse(
            "shadowquic://user:secret@203.0.113.7:443"
            + "?sni=www.example.com&alpn=h3"
            + "&udp_over_stream=true&congestion_control=bbr#SQ")
        let fromLink = try XCTUnwrap(link)
        XCTAssertEqual(fromLink.kind, .shadowquic)
        XCTAssertEqual(fromLink.username, "user")
        XCTAssertEqual(fromLink.option("udp-over-stream"), "true")
        XCTAssertEqual(fromLink.option("congestion-control"),
                       "bbr")
        _ = try RustProtocols.configJSON(node: fromLink)
        // 缺凭据的链接不导入。
        XCTAssertNil(NodeURI.parse(
            "shadowquic://203.0.113.7:443?sni=www.example.com#SQ"))

        let clash = ClashYAML.parseProxies("""
        proxies:
          - name: SQ
            type: shadowquic
            server: 203.0.113.7
            port: 443
            username: user
            password: secret
            sni: www.example.com
            alpn: [h3]
            udp-over-stream: true
            congestion-controller: new_reno
        """)
        XCTAssertEqual(clash.count, 1)
        XCTAssertEqual(clash.first?.kind, .shadowquic)
        let clashJSON = try RustProtocols.configJSON(
            node: XCTUnwrap(clash.first))
        XCTAssertTrue(clashJSON.contains("\"cc\":\"reno\""))
        XCTAssertTrue(
            clashJSON.contains("\"udp_over_stream\":true"))

        let singBox = SingBoxImport.parseProxies("""
        {"outbounds": [{
          "type": "shadowquic", "tag": "SQ",
          "server": "203.0.113.7", "server_port": 443,
          "username": "user", "password": "secret",
          "udp_over_stream": true,
          "congestion_control": "bbr",
          "tls": {"enabled": true,
                  "server_name": "www.example.com",
                  "alpn": ["h3"]}
        }]}
        """)
        XCTAssertEqual(singBox.count, 1)
        XCTAssertEqual(singBox.first?.kind, .shadowquic)
        XCTAssertEqual(singBox.first?.option("sni"),
                       "www.example.com")
        _ = try RustProtocols.configJSON(
            node: XCTUnwrap(singBox.first))
    }
}
