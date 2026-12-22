import XCTest
@testable import Orbit

// 阶段二协议批次 C 测试：Snell v5/v6 与 WireGuard 配置行、
// [WireGuard] 段、URI 与订阅合并、未知参数明确报错。
// 协议线格式与回环假服务器在 Rust 侧 cargo test
// （rust/protocol/tests/batch_c_tests.rs），此处测 Swift 配置面。
// 密钥均为占位假值。

final class SnellConfigTests: XCTestCase {
    func testSnellConfigLineAndJSON() throws {
        let profile = """
        [Proxy]
        SN = snell, sn.example.com, 8443, psk=placeholder-psk, version=5, obfs=http, obfs-host=cdn.example.com, reuse=true
        [Rule]
        FINAL,SN
        """
        let result = SurgeParser.parse(profile)
        let node = result.profile.proxies.first
        XCTAssertEqual(node?.kind, .snell)
        XCTAssertEqual(node?.option("psk"), "placeholder-psk")
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"protocol\":\"snell\""))
        XCTAssertTrue(json.contains("\"snell_version\":5"))
        XCTAssertTrue(json.contains("\"obfs\":\"http\""))
    }

    func testSnellMissingVersionWarnsAndJSONThrows() {
        let profile = """
        [Proxy]
        SN = snell, sn.example.com, 8443, psk=placeholder-psk
        [Rule]
        FINAL,SN
        """
        let result = SurgeParser.parse(profile)
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("未声明 version")
        })
        let node = result.profile.proxies.first!
        XCTAssertThrowsError(try RustProtocols.configJSON(node: node)) {
            XCTAssertTrue("\($0)".contains("version"))
        }
    }

    func testSnellV6DefaultDegradesUsable() {
        // v6 default 不再校验阻塞：configJSON 成功下发。
        let node = ProxyNode(
            name: "SN6", kind: .snell, host: "sn.example.com",
            port: 8443,
            options: ["psk": "placeholder-psk-16", "version": "6",
                      "mode": "default", "tfo": "true"])
        XCTAssertNoThrow(try RustProtocols.configJSON(node: node))
        let issues = RustProtocols.validationIssues(node: node)
        XCTAssertFalse(issues.contains { $0.contains("未实现") })
    }

    func testSnellUnknownOptionRejected() {
        let node = ProxyNode(
            name: "SN", kind: .snell, host: "sn.example.com",
            port: 8443,
            options: ["psk": "placeholder", "version": "5",
                      "sni": "sn.example.com"])
        XCTAssertThrowsError(try RustProtocols.configJSON(node: node)) {
            XCTAssertTrue("\($0)".contains("sni"))
        }
    }

    func testSnellUserkeyConfigLineAndJSON() throws {
        // userkey（多用户用户密钥，作 ClientID）：
        // Surge 风格行、别名 user-key 归一、JSON 下发。
        let profile = """
        [Proxy]
        SN6 = snell, sn.example.com, 8443, psk=placeholder-psk-16, version=6, userkey=user-key-placeholder, reuse=true
        SN6B = snell, sn.example.com, 8443, psk=placeholder-psk-16, version=6, user-key=alias-placeholder
        [Rule]
        FINAL,SN6
        """
        let result = SurgeParser.parse(profile)
        XCTAssertFalse(result.hasErrors, "\(result.issues)")
        let node = result.profile.proxies.first
        XCTAssertEqual(node?.option("userkey"),
                       "user-key-placeholder")
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(
            json.contains("\"userkey\":\"user-key-placeholder\""),
            json)
        let aliasNode = result.profile.proxies.dropFirst().first
        XCTAssertEqual(aliasNode?.option("userkey"),
                       "alias-placeholder")
        XCTAssertNil(aliasNode?.option("user-key"))
    }

    func testSnellUserkeyTooLongRejected() {
        // 超 255B：解析期报错、configJSON 亦拒绝（不截断）。
        let longKey = String(repeating: "k", count: 256)
        let profile = """
        [Proxy]
        SN6 = snell, sn.example.com, 8443, psk=placeholder-psk-16, version=6, userkey=\(longKey)
        [Rule]
        FINAL,SN6
        """
        let result = SurgeParser.parse(profile)
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("userkey")
        }, "\(result.issues)")
        let node = ProxyNode(
            name: "SN6", kind: .snell, host: "sn.example.com",
            port: 8443,
            options: ["psk": "placeholder-psk-16", "version": "6",
                      "userkey": longKey])
        XCTAssertThrowsError(try RustProtocols.configJSON(node: node)) {
            XCTAssertTrue("\($0)".contains("userkey"))
        }
        // 恰好 255B 放行。
        let okNode = ProxyNode(
            name: "SN6", kind: .snell, host: "sn.example.com",
            port: 8443,
            options: ["psk": "placeholder-psk-16", "version": "6",
                      "userkey": String(repeating: "k", count: 255)])
        XCTAssertNoThrow(try RustProtocols.configJSON(node: okNode))
    }

    func testSnellUserkeyURIAndClash() throws {
        let uri = "snell://placeholder-psk-16@sn.example.com:8443"
            + "?version=6&userkey=user-key-placeholder#SN6"
        let node = NodeURI.parse(uri)
        XCTAssertEqual(node?.option("userkey"),
                       "user-key-placeholder")
        let clash = """
        proxies:
          - name: SN6
            type: snell
            server: sn.example.com
            port: 8443
            psk: placeholder-psk-16
            version: 6
            userkey: user-key-placeholder
            mode: unshaped
            reuse: true
        """
        let clashNode = ClashYAML.parseProxies(clash).first
        XCTAssertEqual(clashNode?.option("userkey"),
                       "user-key-placeholder")
        XCTAssertEqual(clashNode?.option("mode"), "unshaped")
        XCTAssertEqual(clashNode?.option("reuse"), "true")
        let json = try RustProtocols.configJSON(node: clashNode!)
        XCTAssertTrue(
            json.contains("\"userkey\":\"user-key-placeholder\""),
            json)
        // sing-box JSON outbound（userkey 原生字段形态）。
        let singBox = """
        {"outbounds":[{"type":"snell","tag":"SN6",
          "server":"sn.example.com","server_port":8443,
          "version":6,"psk":"placeholder-psk-16",
          "userkey":"user-key-placeholder",
          "mode":"default","reuse":true}]}
        """
        let sbNode = SingBoxImport.parseProxies(singBox).first
        XCTAssertEqual(sbNode?.kind, .snell)
        XCTAssertEqual(sbNode?.option("userkey"),
                       "user-key-placeholder")
        XCTAssertEqual(sbNode?.option("version"), "6")
        XCTAssertEqual(sbNode?.option("reuse"), "true")
    }

    func testSnellURIAndSubscription() {
        let uri = "snell://placeholder-psk@sn.example.com:8443"
            + "?version=5&obfs=http&obfs-host=cdn.example.com#SN"
        let node = NodeURI.parse(uri)
        XCTAssertEqual(node?.kind, .snell)
        XCTAssertEqual(node?.name, "SN")
        XCTAssertEqual(node?.option("psk"), "placeholder-psk")
        XCTAssertEqual(node?.option("version"), "5")

        let subscription = """
        \(uri)
        snell://placeholder@sn2.example.com:443#SN2
        """
        let nodes = NodeURI.parseSubscription(text: subscription)
        XCTAssertEqual(nodes.count, 2)
        XCTAssertEqual(nodes[1].option("version"), "5")
    }
}

final class WireGuardConfigTests: XCTestCase {
    // 占位假密钥（32 字节 base64 形态，非真实凭据）。
    private let privateKey =
        "ERERERERERERERERERERERERERERERERERERERERERE="
    private let publicKey =
        "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI="

    func testWireGuardSectionConfig() throws {
        let profile = """
        [Proxy]
        WG = wireguard, section-name=office
        [WireGuard office]
        private-key = \(privateKey)
        self-ip = 10.20.0.2
        dns-server = 10.20.0.1
        mtu = 1280
        peer = (public-key = \(publicKey), allowed-ips = "10.20.0.0/24, 192.168.50.0/24", endpoint = vpn.example.com:51820, keepalive = 25)
        [Rule]
        FINAL,WG
        """
        let result = SurgeParser.parse(profile)
        XCTAssertFalse(result.hasErrors, "\(result.issues)")
        let node = result.profile.proxies.first
        XCTAssertEqual(node?.kind, .wireguard)
        XCTAssertEqual(node?.option("wg-self-ip"), "10.20.0.2")
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"protocol\":\"wireguard\""))
        XCTAssertTrue(json.contains("192.168.50.0/24"))
        XCTAssertTrue(json.contains("\"keepalive\":25"))
    }

    func testWireGuardInlineConfig() throws {
        let profile = """
        [Proxy]
        WG = wireguard, private-key=\(privateKey), public-key=\(publicKey), allowed-ips="0.0.0.0/0, ::/0", endpoint=vpn.example.com:51820, self-ip=10.0.0.2, persistent-keepalive=25
        [Rule]
        FINAL,WG
        """
        let result = SurgeParser.parse(profile)
        let node = result.profile.proxies.first
        XCTAssertEqual(node?.kind, .wireguard)
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("::/0"))
        XCTAssertTrue(json.contains("\"keepalive\":25"))
    }

    func testWireGuardMissingSectionError() {
        let profile = """
        [Proxy]
        WG = wireguard, section-name=missing
        [Rule]
        FINAL,WG
        """
        let result = SurgeParser.parse(profile)
        XCTAssertTrue(result.issues.contains {
            $0.level == .error && $0.message.contains("段不存在")
        })
    }

    func testWireGuardListenPortAndPreferIPv6Wired() throws {
        // listen-port 已接线（wg_listen_port 传 Rust，服务端
        // 模式未完整见 README）：放行并原样传递。
        let profile = """
        [Proxy]
        WG = wireguard, section-name=home
        [WireGuard home]
        private-key = \(privateKey)
        self-ip = 10.8.0.1
        listen-port = 51820
        peer = (public-key = \(publicKey), allowed-ips = 10.8.0.2/32)
        [Rule]
        FINAL,WG
        """
        let result = SurgeParser.parse(profile)
        let node = result.profile.proxies.first!
        let json = try RustProtocols.configJSON(node: node)
        XCTAssertTrue(json.contains("\"wg_listen_port\":51820"))
        // prefer-ipv6 已接线：段键传 Rust prefer_ipv6，
        // endpoint 解析优先 IPv6（无 v6 结果回退 v4）。
        let preferV6 = """
        [Proxy]
        WG = wireguard, section-name=home
        [WireGuard home]
        private-key = \(privateKey)
        self-ip = 10.8.0.1
        prefer-ipv6 = true
        peer = (public-key = \(publicKey), allowed-ips = 10.8.0.2/32)
        [Rule]
        FINAL,WG
        """
        let preferNode = SurgeParser.parse(preferV6)
            .profile.proxies.first!
        let preferJSON = try RustProtocols.configJSON(
            node: preferNode)
        XCTAssertTrue(
            preferJSON.contains("\"prefer_ipv6\":true"),
            preferJSON)
    }

    func testWireGuardURIAndSubscriptionRoundtrip() throws {
        let encodedPrivate = privateKey
            .replacingOccurrences(of: "=", with: "%3D")
        let encodedPublic = publicKey
            .replacingOccurrences(of: "=", with: "%3D")
        let uri = "wireguard://\(encodedPrivate)@vpn.example.com:51820"
            + "?publickey=\(encodedPublic)&address=10.0.0.2/32"
            + "&allowedips=0.0.0.0/0&keepalive=25&dns=10.0.0.1#WG"
        let node = NodeURI.parse(uri)
        XCTAssertEqual(node?.kind, .wireguard)
        XCTAssertEqual(node?.option("wg-self-ip"), "10.0.0.2")
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("vpn.example.com:51820"))

        // 订阅生成配置后可回读（section-name + [WireGuard] 段）。
        let text = SubscriptionImport.makeProfileText(
            nodes: [node!], subscriptionURL: "https://example.com/sub")
        XCTAssertTrue(text.contains("[WireGuard"))
        let reparsed = SurgeParser.parse(text)
        let roundtrip = reparsed.profile.proxies.first {
            $0.kind == .wireguard
        }
        XCTAssertNotNil(roundtrip)
        XCTAssertEqual(roundtrip?.option("wg-self-ip"), "10.0.0.2")
        _ = try RustProtocols.configJSON(node: roundtrip!)
    }

    func testWireGuardUnknownPeerFieldRejected() {
        let peers = SurgeParser.encodePeersJSON([[
            "public-key": publicKey,
            "allowed-ips": "0.0.0.0/0",
            "endpoint": "vpn.example.com:51820",
            "bogus-field": "x",
        ]])
        let node = ProxyNode(
            name: "WG", kind: .wireguard,
            options: ["wg-private-key": privateKey,
                      "wg-self-ip": "10.0.0.2",
                      "wg-peers": peers])
        XCTAssertThrowsError(try RustProtocols.configJSON(node: node)) {
            XCTAssertTrue("\($0)".contains("bogus-field"))
        }
    }
}
