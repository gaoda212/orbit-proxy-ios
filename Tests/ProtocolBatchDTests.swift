import XCTest
@testable import Orbit

// 阶段二协议批次 D 测试：Tailscale 客户端子集与 TrustTunnel
// 配置行、[Tailscale] 段、tt:// / trusttunnel:// /
// tailscale:// URI 与订阅合并、未知参数明确报错。
// 协议线格式与回环假服务器在 Rust 侧 cargo test
// （rust/protocol/tests/batch_d_tests.rs），此处测 Swift 配置面。
// 凭据均为占位假值。

final class TailscaleConfigTests: XCTestCase {
    func testSectionFormAndJSON() throws {
        let profile = """
        [Proxy]
        TS = tailscale, section-name=my-tailnet
        [Tailscale my-tailnet]
        auth-key = tskey-auth-example
        control-url = https://headscale.example.com
        hostname = surge-ios
        accept-routes = true
        exit-node = auto
        [Rule]
        FINAL,TS
        """
        let result = SurgeParser.parse(profile)
        XCTAssertFalse(result.hasErrors, "\(result.issues)")
        let node = result.profile.proxies.first
        XCTAssertEqual(node?.kind, .tailscale)
        XCTAssertEqual(node?.option("ts-auth-key"),
                       "tskey-auth-example")
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"protocol\":\"tailscale\""))
        XCTAssertTrue(json.contains(
            "\"control_url\":\"https:\\/\\/headscale.example.com\"")
            || json.contains(
                "\"control_url\":\"https://headscale.example.com\""))
        XCTAssertTrue(json.contains("\"accept_routes\":true"))
        XCTAssertTrue(json.contains("\"exit_node\":\"auto\""))
    }

    func testInlineForm() throws {
        let profile = """
        [Proxy]
        TS = tailscale, auth-key=tskey-auth-example, hostname=ios, derp-only=true, mtu=1280
        [Rule]
        FINAL,TS
        """
        let result = SurgeParser.parse(profile)
        let node = result.profile.proxies.first
        XCTAssertEqual(node?.kind, .tailscale)
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"derp_only\":true"))
        XCTAssertTrue(json.contains("\"mtu\":1280"))
    }

    func testMissingSectionError() {
        let profile = """
        [Proxy]
        TS = tailscale, section-name=nope
        [Rule]
        FINAL,TS
        """
        let result = SurgeParser.parse(profile)
        XCTAssertTrue(result.issues.contains {
            $0.level == .error && $0.message.contains("[Tailscale nope]")
        })
    }

    func testUnknownAndUnimplementedRejected() throws {
        let unknown = ProxyNode(
            name: "TS", kind: .tailscale,
            options: ["ts-auth-key": "tskey-auth-example",
                      "ts-bogus-key": "1"])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: unknown)) {
            XCTAssertTrue("\($0)".contains("ts-bogus-key"))
        }
        // interactive-login 已接线（AuthURL 经日志呈现、轮询
        // 注册）：无 auth-key 时放行并把开关传给 Rust。用独立
        // 节点名，避免生成的持久化身份污染下方 noAuth 断言。
        let interactive = ProxyNode(
            name: "TS-Interactive-\(UUID().uuidString)",
            kind: .tailscale,
            options: ["ts-interactive-login": "true"])
        let interactiveJSON = try RustProtocols.configJSON(
            node: interactive)
        XCTAssertTrue(interactiveJSON.contains(
            "\"interactive_login\":true"))
        let advertise = ProxyNode(
            name: "TS", kind: .tailscale,
            options: ["ts-auth-key": "tskey-auth-example",
                      "ts-advertise-routes": "192.168.1.0/24"])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: advertise)) {
            XCTAssertTrue("\($0)".contains("advertise-routes"))
        }
        // 无 auth-key、无交互登录、无已保存身份时明确报错。
        // 节点名带 UUID：身份按节点名持久化，固定名会被其它
        // 用例（或上次运行）生成的身份污染而误放行。
        let noAuth = ProxyNode(
            name: "TS-NoAuth-\(UUID().uuidString)", kind: .tailscale)
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: noAuth)) {
            XCTAssertTrue("\($0)".contains("auth-key"))
        }
    }

    func testTailscaleURIAndSubscription() throws {
        let uri = "tailscale://?auth-key=tskey-auth-example"
            + "&control-url=https%3A%2F%2Fheadscale.example.com"
            + "&hostname=ios&accept-routes=true#My%20Tailnet"
        let node = NodeURI.parse(uri)
        XCTAssertEqual(node?.kind, .tailscale)
        XCTAssertEqual(node?.name, "My Tailnet")
        XCTAssertEqual(node?.option("ts-control-url"),
                       "https://headscale.example.com")
        let nodes = NodeURI.parseSubscription(text: uri)
        XCTAssertEqual(nodes.count, 1)
        // 订阅文本含 [Tailscale] 段按完整配置解析。
        let text = """
        [Proxy]
        TS = tailscale, section-name=x
        [Tailscale x]
        auth-key = tskey-auth-example
        """
        let fromConfig = NodeURI.parseSubscription(text: text)
        XCTAssertEqual(fromConfig.count, 1)
        XCTAssertEqual(fromConfig.first?.kind, .tailscale)
    }

    func testGeneratedSectionRoundtrip() {
        let node = ProxyNode(
            name: "TS", kind: .tailscale,
            options: ["ts-auth-key": "tskey-auth-example",
                      "ts-hostname": "ios",
                      "ts-accept-routes": "true"])
        let text = SubscriptionImport.makeProfileText(
            nodes: [node],
            subscriptionURL: "https://example.com/sub")
        XCTAssertTrue(text.contains("[Tailscale TS-ts]"))
        let reparsed = SurgeParser.parse(text)
        XCTAssertFalse(reparsed.hasErrors, "\(reparsed.issues)")
        XCTAssertEqual(
            reparsed.profile.proxies.first?.option("ts-auth-key"),
            "tskey-auth-example")
    }
}

final class TrustTunnelConfigTests: XCTestCase {
    func testConfigLineAliasAndJSON() throws {
        let profile = """
        [Proxy]
        TT = trust-tunnel, vpn.example.com, 443, username=user, password=pass, protocol=http3, sni=vpn.example.com
        [Rule]
        FINAL,TT
        """
        let result = SurgeParser.parse(profile)
        XCTAssertFalse(result.hasErrors, "\(result.issues)")
        let node = result.profile.proxies.first
        XCTAssertEqual(node?.kind, .trusttunnel)
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"protocol\":\"trusttunnel\""))
        XCTAssertTrue(json.contains("\"tt_protocol\":\"http3\""))
        XCTAssertTrue(json.contains("\"username\":\"user\""))
    }

    func testMissingCredentialsAndUnknownOption() throws {
        let profile = """
        [Proxy]
        TT = trusttunnel, vpn.example.com, 443, username=user
        [Rule]
        FINAL,TT
        """
        let result = SurgeParser.parse(profile)
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("缺少 password")
        })
        let unknown = ProxyNode(
            name: "TT", kind: .trusttunnel,
            host: "vpn.example.com", port: 443,
            username: "user", password: "pass",
            options: ["bogus": "1"])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: unknown)) {
            XCTAssertTrue("\($0)".contains("bogus"))
        }
        // anti-dpi 已接线（填充头近似，见 README）：放行并把
        // 开关传给 Rust，不再按未实现报错。
        let antiDPI = ProxyNode(
            name: "TT", kind: .trusttunnel,
            host: "vpn.example.com", port: 443,
            username: "user", password: "pass",
            options: ["anti-dpi": "true"])
        let antiDPIJSON = try RustProtocols.configJSON(node: antiDPI)
        XCTAssertTrue(antiDPIJSON.contains("\"tt_anti_dpi\":true"))
    }

    func testAuthorityURI() throws {
        let node = NodeURI.parse(
            "trusttunnel://user:pass@vpn.example.com"
                + "?protocol=http3&sni=vpn.example.com#TT")
        XCTAssertEqual(node?.kind, .trusttunnel)
        XCTAssertEqual(node?.port, 443)
        XCTAssertEqual(node?.username, "user")
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"tt_protocol\":\"http3\""))
    }

    // tt:// TLV 构造（QUIC varint tag/length）。
    private func ttLink(fields: [(UInt64, [UInt8])]) -> String {
        func varint(_ value: UInt64) -> [UInt8] {
            if value < 64 { return [UInt8(value)] }
            if value < 16384 {
                return [UInt8(0x40 | (value >> 8)),
                        UInt8(value & 0xFF)]
            }
            return [UInt8(0x80 | (value >> 24)),
                    UInt8((value >> 16) & 0xFF),
                    UInt8((value >> 8) & 0xFF),
                    UInt8(value & 0xFF)]
        }
        var bytes: [UInt8] = []
        for (tag, value) in fields {
            bytes += varint(tag)
            bytes += varint(UInt64(value.count))
            bytes += value
        }
        return "tt://?" + Data(bytes).base64EncodedString()
            .replacingOccurrences(of: "+", with: "-")
            .replacingOccurrences(of: "/", with: "_")
            .replacingOccurrences(of: "=", with: "")
    }

    func testTTDeepLink() throws {
        let link = ttLink(fields: [
            (0x00, [2]),
            (0x01, Array("vpn.example.com".utf8)),
            (0x02, Array("203.0.113.7:443".utf8)),
            (0x05, Array("user".utf8)),
            (0x06, Array("pass".utf8)),
            (0x09, [2]),
            (0x0C, Array("My TT".utf8)),
            (0x7F, [1, 2, 3]), // 未知 tag 按规范忽略
        ])
        let node = NodeURI.parse(link)
        XCTAssertEqual(node?.kind, .trusttunnel)
        XCTAssertEqual(node?.name, "My TT")
        XCTAssertEqual(node?.host, "203.0.113.7")
        XCTAssertEqual(node?.port, 443)
        XCTAssertEqual(node?.option("sni"), "vpn.example.com")
        XCTAssertEqual(node?.option("protocol"), "http3")
        let json = try RustProtocols.configJSON(node: node!)
        XCTAssertTrue(json.contains("\"tt_protocol\":\"http3\""))
        // 订阅逐行解析同样识别。
        XCTAssertEqual(
            NodeURI.parseSubscription(text: link).count, 1)
    }

    func testTTDeepLinkVersionAndSubscriptionOnly() {
        let future = ttLink(fields: [
            (0x00, [3]),
            (0x01, Array("vpn.example.com".utf8)),
            (0x02, Array("203.0.113.7:443".utf8)),
            (0x05, Array("user".utf8)),
            (0x06, Array("pass".utf8)),
        ])
        XCTAssertNil(NodeURI.parse(future))
        let subscriptionOnly = ttLink(fields: [
            (0x00, [2]),
            (0x0E, Array("https://example.com/sub".utf8)),
            (0x0C, Array("Sub TT".utf8)),
        ])
        let node = NodeURI.parse(subscriptionOnly)
        XCTAssertEqual(node?.kind, .trusttunnel)
        XCTAssertEqual(node?.name, "Sub TT")
        // 拉取未实现：校验明确报错，不静默。
        let issues = RustProtocols.validationIssues(node: node!)
        XCTAssertTrue(issues.contains {
            $0.contains("subscription-url")
        })
    }

    func testGeneratedLineRoundtrip() {
        let node = ProxyNode(
            name: "TT", kind: .trusttunnel,
            host: "vpn.example.com", port: 443,
            username: "user", password: "pass",
            options: ["protocol": "http2",
                      "addresses": "vpn.example.com:443,203.0.113.7:443"])
        let line = SubscriptionImport.surgeLine(for: node)
        let reparsed = SurgeParser.parse("[Proxy]\n" + line)
        XCTAssertEqual(
            reparsed.profile.proxies.first?.option("addresses"),
            "vpn.example.com:443,203.0.113.7:443")
    }
}
