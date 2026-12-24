import XCTest
@testable import Orbit

// Cloudflare WARP MASQUE（mode=warp）Swift 侧：
// usque config.json 导入解析、Rust NodeConfig 映射
// 与校验。全部假数据（重复字节的 base64），
// 不含任何真实私钥/令牌。
final class WarpMasqueTests: XCTestCase {
    /// 假私钥：121 字节重复字节的 base64（形似
    /// EC 私钥 DER 长度，但不是真密钥）。
    private var fakePrivateKey: String {
        Data(repeating: 0x11, count: 121)
            .base64EncodedString()
    }
    /// 假 endpoint 公钥：91 字节重复字节的 base64
    /// （形似 P-256 SPKI 长度，但不是真公钥）。
    private var fakeEndpointPublicKey: String {
        Data(repeating: 0x22, count: 91)
            .base64EncodedString()
    }

    private func warpNode(
        host: String? = "162.159.198.2", port: Int? = 443,
        username: String? = nil, password: String? = nil,
        extraOptions: [String: String] = [:]
    ) -> ProxyNode {
        var options: [String: String] = [
            "mode": "warp",
            "private-key": fakePrivateKey,
            "endpoint-public-key": fakeEndpointPublicKey,
            "self-ip": "172.16.0.2",
            "self-ip-v6": "2606:4700:110:8a36::2",
        ]
        for (key, value) in extraOptions {
            options[key] = value
        }
        return ProxyNode(
            name: "WARP", kind: .masque, host: host,
            port: port, username: username,
            password: password, options: options)
    }

    private func configObject(
        _ node: ProxyNode) throws -> [String: Any] {
        let json = try RustProtocols.configJSON(node: node)
        return try XCTUnwrap(
            JSONSerialization.jsonObject(with: Data(json.utf8))
                as? [String: Any])
    }

    // MARK: - usque config.json 导入解析

    func testParseUsqueConfigFillsFieldsAndDropsSecrets()
        throws {
        let json = """
        {
          "private_key": "\(fakePrivateKey)",
          "endpoint_v4": "162.159.198.2",
          "endpoint_v6": "2606:4700:103::2",
          "endpoint_h2_v4": "162.159.198.3",
          "endpoint_h2_v6": "2606:4700:103::3",
          "endpoint_pub_key": "\(fakeEndpointPublicKey)",
          "id": "fake-device-id",
          "access_token": "fake-access-token",
          "ipv4": "172.16.0.2",
          "ipv6": "2606:4700:110:8a36::2"
        }
        """
        let imported = try WarpMasque.parseUsqueConfig(
            jsonText: json)
        XCTAssertEqual(imported.host, "162.159.198.2")
        XCTAssertEqual(imported.port, 443)
        XCTAssertEqual(imported.privateKey, fakePrivateKey)
        XCTAssertEqual(imported.endpointPublicKey,
                       fakeEndpointPublicKey)
        XCTAssertEqual(imported.selfIPv4, "172.16.0.2")
        XCTAssertEqual(imported.selfIPv6,
                       "2606:4700:110:8a36::2")
        XCTAssertEqual(imported.sni,
                       "consumer-masque.cloudflareclient.com")
        // id/access_token 不进填充参数。
        XCTAssertEqual(imported.options["mode"], "warp")
        XCTAssertNil(imported.options["id"])
        XCTAssertNil(imported.options["access_token"])
        XCTAssertNil(imported.options["access-token"])
        XCTAssertFalse(imported.options.values.contains(
            "fake-access-token"))
        XCTAssertFalse(imported.options.values.contains(
            "fake-device-id"))
    }

    func testParseUsqueConfigOptionalIPv6AndCIDR() throws {
        let json = """
        {"private_key": "\(fakePrivateKey)",
         "endpoint_v4": "162.159.198.2:8443",
         "endpoint_pub_key": "\(fakeEndpointPublicKey)",
         "ipv4": "172.16.0.2/32"}
        """
        let imported = try WarpMasque.parseUsqueConfig(
            jsonText: json)
        XCTAssertEqual(imported.host, "162.159.198.2")
        XCTAssertEqual(imported.port, 8443)
        XCTAssertEqual(imported.selfIPv4, "172.16.0.2")
        XCTAssertEqual(imported.selfIPv6, "")
        XCTAssertNil(imported.options["self-ip-v6"])
    }

    func testParseUsqueConfigErrorsNameFieldOnly() {
        // 缺 private_key：报错指出字段名，不回显令牌值。
        let missing = """
        {"endpoint_v4": "162.159.198.2",
         "endpoint_pub_key": "\(fakeEndpointPublicKey)",
         "access_token": "fake-access-token",
         "ipv4": "172.16.0.2"}
        """
        XCTAssertThrowsError(
            try WarpMasque.parseUsqueConfig(
                jsonText: missing)) { error in
            let message = "\(error)"
            XCTAssertTrue(message.contains("private_key"),
                          message)
            XCTAssertFalse(message.contains(
                "fake-access-token"), message)
        }
        // 私钥格式不对：指出 private_key，不回显原值。
        let badKey = """
        {"private_key": "!!!not-base64!!!",
         "endpoint_v4": "162.159.198.2",
         "endpoint_pub_key": "\(fakeEndpointPublicKey)",
         "ipv4": "172.16.0.2"}
        """
        XCTAssertThrowsError(
            try WarpMasque.parseUsqueConfig(
                jsonText: badKey)) { error in
            let message = "\(error)"
            XCTAssertTrue(message.contains("private_key"),
                          message)
            XCTAssertFalse(message.contains("not-base64"),
                           message)
        }
        // 不是 JSON / 空文本。
        XCTAssertThrowsError(
            try WarpMasque.parseUsqueConfig(
                jsonText: "not json"))
        XCTAssertThrowsError(
            try WarpMasque.parseUsqueConfig(jsonText: "  "))
        // ipv4 格式不对。
        let badIP = """
        {"private_key": "\(fakePrivateKey)",
         "endpoint_v4": "162.159.198.2",
         "endpoint_pub_key": "\(fakeEndpointPublicKey)",
         "ipv4": "999.1.1.1"}
        """
        XCTAssertThrowsError(
            try WarpMasque.parseUsqueConfig(
                jsonText: badIP)) { error in
            XCTAssertTrue("\(error)".contains("ipv4"))
        }
    }

    // MARK: - Rust NodeConfig 映射

    func testWarpConfigJSONMappingAndDefaults() throws {
        // host/port/sni 未写：按 WARP 官方默认下发，
        // 不要求 username/password。
        let node = warpNode(host: nil, port: nil)
        let object = try configObject(node)
        XCTAssertEqual(object["protocol"] as? String,
                       "masque")
        XCTAssertEqual(object["masque_mode"] as? String,
                       "warp")
        XCTAssertEqual(object["host"] as? String,
                       "162.159.198.2")
        XCTAssertEqual(object["port"] as? Int, 443)
        XCTAssertEqual(object["sni"] as? String,
                       "consumer-masque.cloudflareclient.com")
        XCTAssertEqual(object["private_key"] as? String,
                       fakePrivateKey)
        XCTAssertEqual(object["endpoint_pub_key"] as? String,
                       fakeEndpointPublicKey)
        XCTAssertEqual(object["self_ip"] as? String,
                       "172.16.0.2")
        XCTAssertEqual(object["self_ip_v6"] as? String,
                       "2606:4700:110:8a36::2")
        XCTAssertEqual(object["username"] as? String, "")
        XCTAssertEqual(object["password"] as? String, "")
    }

    func testWarpConfigJSONExplicitValuesAndMTU() throws {
        let node = warpNode(
            host: "162.159.198.1", port: 8443,
            extraOptions: ["sni": "example.com",
                           "mtu": "1280",
                           "self-ip-v6": ""])
        let object = try configObject(node)
        XCTAssertEqual(object["host"] as? String,
                       "162.159.198.1")
        XCTAssertEqual(object["port"] as? Int, 8443)
        XCTAssertEqual(object["sni"] as? String,
                       "example.com")
        XCTAssertEqual(object["mtu"] as? Int, 1280)
        XCTAssertEqual(object["self_ip_v6"] as? String, "")
    }

    func testWarpValidationErrors() {
        // 缺必填逐项指出字段名，错误不含私钥值。
        for (key, field) in [
            ("private-key", "private-key"),
            ("endpoint-public-key", "endpoint-public-key"),
            ("self-ip", "self-ip"),
        ] {
            let node = warpNode(extraOptions: [key: ""])
            XCTAssertThrowsError(
                try RustProtocols.configJSON(node: node),
                "缺 \(key) 应报错") { error in
                let message = "\(error)"
                XCTAssertTrue(message.contains(field),
                              message)
                XCTAssertFalse(message.contains(
                    fakePrivateKey), message)
            }
        }
        // 格式不对。
        for extra in [
            ["private-key": "!!!not-base64!!!"],
            ["endpoint-public-key": "aGVsbG8="],
            ["self-ip": "999.1.1.1"],
            ["self-ip-v6": "not-an-ipv6"],
            ["sni": "off"],
            ["mtu": "100"],
            ["port-hopping": "5000;5001"],
            ["ech-config": "aGVsbG8="],
            ["skip-cert-verify": "true"],
            ["alpn": "h2"],
        ] {
            XCTAssertThrowsError(
                try RustProtocols.configJSON(
                    node: warpNode(extraOptions: extra)),
                "\(extra.keys) 应报错")
        }
        // WARP 不用账号密码。
        XCTAssertThrowsError(
            try RustProtocols.configJSON(
                node: warpNode(username: "user",
                               password: "pass")))
        // 未知参数仍明确报错（白名单没放宽过头）。
        XCTAssertThrowsError(
            try RustProtocols.configJSON(
                node: warpNode(extraOptions: [
                    "warp-typo-param": "1"])))
    }

    func testGenericModeUnchangedAndRejectsWarpKeys()
        throws {
        let generic = ProxyNode(
            name: "M", kind: .masque, host: "m.example.com",
            port: 443, username: "user", password: "pass",
            options: ["port-hopping": "5000;5001"])
        let object = try configObject(generic)
        XCTAssertNil(object["masque_mode"])
        XCTAssertNil(object["private_key"])
        XCTAssertEqual(object["username"] as? String,
                       "user")
        // mode=generic 显式写法同样按通用模式。
        let explicit = ProxyNode(
            name: "M", kind: .masque, host: "m.example.com",
            port: 443, username: "user", password: "pass",
            options: ["mode": "generic"])
        XCTAssertNil(try configObject(explicit)["masque_mode"])
        // 通用模式带 WARP 参数：提示加 mode=warp。
        let stray = ProxyNode(
            name: "M", kind: .masque, host: "m.example.com",
            port: 443,
            options: ["private-key": fakePrivateKey])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: stray)) {
            error in
            XCTAssertTrue("\(error)".contains("mode=warp"))
            XCTAssertFalse("\(error)".contains(
                fakePrivateKey))
        }
        // 未知 mode 明确报错。
        let unknownMode = ProxyNode(
            name: "M", kind: .masque, host: "m.example.com",
            port: 443, options: ["mode": "turbo"])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: unknownMode))
    }

    func testWarpValidationIssuesClean() {
        // 配置校验期不误报新参数为未知/未实现
        // （未编入 Rust 库的提示与模式无关，不在此断言）。
        let issues = RustProtocols.validationIssues(
            node: warpNode())
        for issue in issues {
            XCTAssertFalse(issue.contains("private-key"),
                           issue)
            XCTAssertFalse(issue.contains(
                "endpoint-public-key"), issue)
            XCTAssertFalse(issue.contains("self-ip"), issue)
            XCTAssertFalse(issue.contains("未实现"), issue)
        }
    }

    func testWarpNodeSurgeTextRoundTrip() throws {
        let text = """
        [Proxy]
        WARP = masque, 162.159.198.2, 443, mode=warp, \
        private-key=\(fakePrivateKey), \
        endpoint-public-key=\(fakeEndpointPublicKey), \
        self-ip=172.16.0.2, self-ip-v6=2606:4700:110:8a36::2, \
        sni=consumer-masque.cloudflareclient.com
        [Rule]
        FINAL,WARP
        """
        let result = SurgeParser.parse(text)
        let node = try XCTUnwrap(result.profile.proxies.first)
        XCTAssertEqual(node.kind, .masque)
        XCTAssertTrue(WarpMasque.isWarp(node: node))
        XCTAssertEqual(node.option("self-ip"), "172.16.0.2")
        let object = try configObject(node)
        XCTAssertEqual(object["masque_mode"] as? String,
                       "warp")
        XCTAssertEqual(object["endpoint_pub_key"] as? String,
                       fakeEndpointPublicKey)
        for issue in result.issues {
            XCTAssertFalse(issue.message.contains("未实现"),
                           issue.message)
            XCTAssertFalse(issue.message.contains(
                fakePrivateKey), issue.message)
        }
    }

    // MARK: - WARP 作 underlying-proxy 前置

    func testWarpAsUnderlyingProxySerialization() throws {
        let warp = warpNode()
        let generic = ProxyNode(
            name: "M", kind: .masque, host: "m.example.com",
            port: 443, username: "user", password: "pass",
            options: [:])
        Upstream.registerNodes([warp, generic])
        Upstream.registerGroups([
            ProxyGroup(name: "Front", kind: .select,
                       members: ["WARP", "M"], selected: "WARP"),
        ])
        defer {
            Upstream.registerNodes([])
            Upstream.registerGroups([])
        }
        // TCP 主节点 US02 underlying-proxy=WARP：嵌套
        // masque warp 配置（含私钥只进 dict）。
        let us02 = ProxyNode(
            name: "US02", kind: .ss, host: "us.example.com",
            port: 8388, password: "secret",
            options: ["encrypt-method": "aes-128-gcm",
                      "underlying-proxy": "WARP"])
        let object = try configObject(us02)
        let underlying = try XCTUnwrap(
            object["underlying"] as? [String: Any])
        XCTAssertEqual(underlying["protocol"] as? String,
                       "masque")
        XCTAssertEqual(underlying["masque_mode"] as? String,
                       "warp")
        XCTAssertEqual(underlying["private_key"] as? String,
                       fakePrivateKey)
        XCTAssertEqual(
            underlying["endpoint_pub_key"] as? String,
            fakeEndpointPublicKey)
        XCTAssertEqual(underlying["self_ip"] as? String,
                       "172.16.0.2")
        // 组名作前置：首候选（选中成员）序列化。
        let viaGroup = ProxyNode(
            name: "US03", kind: .ss, host: "us.example.com",
            port: 8388, password: "secret",
            options: ["encrypt-method": "aes-128-gcm",
                      "underlying-proxy": "Front"])
        let groupObject = try configObject(viaGroup)
        let groupUnderlying = try XCTUnwrap(
            groupObject["underlying"] as? [String: Any])
        XCTAssertEqual(groupUnderlying["masque_mode"] as? String,
                       "warp")
        // 通用 masque 作 TCP 前置放行（classic CONNECT）。
        let viaGeneric = ProxyNode(
            name: "US04", kind: .ss, host: "us.example.com",
            port: 8388, password: "secret",
            options: ["encrypt-method": "aes-128-gcm",
                      "underlying-proxy": "M"])
        let genericUnderlying = try XCTUnwrap(
            try configObject(viaGeneric)["underlying"]
                as? [String: Any])
        XCTAssertEqual(genericUnderlying["protocol"] as? String,
                       "masque")
        XCTAssertNil(genericUnderlying["masque_mode"])
    }

    func testWarpAndGenericAsUDPUnderlying() throws {
        let warp = warpNode()
        let generic = ProxyNode(
            name: "M", kind: .masque, host: "m.example.com",
            port: 443, username: "user", password: "pass",
            options: [:])
        Upstream.registerNodes([warp, generic])
        Upstream.registerGroups([])
        defer {
            Upstream.registerNodes([])
            Upstream.registerGroups([])
        }
        // QUIC 主节点 underlying=WARP 放行（UDP 中继）。
        let hy2 = ProxyNode(
            name: "H", kind: .hysteria2, host: "h.example.com",
            port: 443, password: "secret",
            options: ["underlying-proxy": "WARP"])
        let underlying = try XCTUnwrap(
            try configObject(hy2)["underlying"]
                as? [String: Any])
        XCTAssertEqual(underlying["masque_mode"] as? String,
                       "warp")
        // 通用 masque 作 QUIC 主节点 UDP 前置：CONNECT-UDP
        // 中继已接通，放行且不带 masque_mode。
        let hy2Generic = ProxyNode(
            name: "H2", kind: .hysteria2, host: "h.example.com",
            port: 443, password: "secret",
            options: ["underlying-proxy": "M"])
        let genericUnderlying = try XCTUnwrap(
            try configObject(hy2Generic)["underlying"]
                as? [String: Any])
        XCTAssertEqual(genericUnderlying["protocol"] as? String,
                       "masque")
        XCTAssertNil(genericUnderlying["masque_mode"])
        // Tailscale 主节点 underlying 仍明确拒绝。
        let ts = ProxyNode(
            name: "TS", kind: .tailscale, host: nil, port: nil,
            options: ["section-name": "home",
                      "underlying-proxy": "WARP"])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: ts))
    }

    func testNewFrontsWhitelistAndRejections() throws {
        // hy2/tuic/WireGuard/Tailscale/shadowquic 作前置
        // （TCP 主节点与 UDP 主节点）与 Rust 口径一致放行；
        // WG listen-port 前置、TS 前置自身 underlying
        // 明确拒绝且带「前置」。
        let peers = SurgeParser.encodePeersJSON([[
            "public-key":
                "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=",
            "allowed-ips": "0.0.0.0/0",
            "endpoint": "vpn.example.com:51820",
        ]])
        let fronts: [ProxyNode] = [
            ProxyNode(name: "FH", kind: .hysteria2,
                      host: "h.example.com", port: 443,
                      password: "secret", options: [:]),
            ProxyNode(name: "FT", kind: .tuic,
                      host: "203.0.113.9", port: 443,
                      username: "uuid", password: "pw",
                      options: ["uuid":
                        "11111111-2222-3333-4444-555555555555"]),
            ProxyNode(name: "FW", kind: .wireguard,
                      options: [
                        "wg-private-key":
                          "ERERERERERERERERERERERERERERERERERERERERERE=",
                        "wg-self-ip": "10.0.0.2",
                        "wg-peers": peers]),
            ProxyNode(name: "FS", kind: .tailscale,
                      options: ["ts-auth-key":
                                  "tskey-auth-example"]),
            ProxyNode(name: "FQ", kind: .shadowquic,
                      host: "sq.example.com", port: 443,
                      username: "user", password: "pass",
                      options: ["sni": "www.example.com"]),
        ]
        let sq = ProxyNode(
            name: "SQ", kind: .shadowquic,
            host: "sq.example.com", port: 443,
            username: "user", password: "pass",
            options: ["sni": "www.example.com"])
        let wgListen = ProxyNode(
            name: "WL", kind: .wireguard,
            options: [
                "wg-private-key":
                  "ERERERERERERERERERERERERERERERERERERERERERE=",
                "wg-self-ip": "10.0.0.2",
                "wg-peers": peers,
                "wg-listen-port": "51820"])
        let tsNested = ProxyNode(
            name: "TN", kind: .tailscale,
            options: ["ts-auth-key": "tskey-auth-example",
                      "underlying-proxy": "FH"])
        Upstream.registerNodes(fronts + [sq, wgListen, tsNested])
        Upstream.registerGroups([])
        defer {
            Upstream.registerNodes([])
            Upstream.registerGroups([])
        }
        for front in fronts {
            // TCP 主节点（ss）经新前置。
            let tcpMain = ProxyNode(
                name: "M-\(front.name)", kind: .ss,
                host: "us.example.com", port: 8388,
                password: "secret",
                options: ["encrypt-method": "aes-128-gcm",
                          "underlying-proxy": front.name])
            let tcpUnderlying = try XCTUnwrap(
                try configObject(tcpMain)["underlying"]
                    as? [String: Any], front.name)
            XCTAssertEqual(
                tcpUnderlying["protocol"] as? String,
                front.kind.rawValue, front.name)
            // UDP 主节点（hy2）经新前置 UDP 中继。
            let udpMain = ProxyNode(
                name: "U-\(front.name)", kind: .hysteria2,
                host: "h.example.com", port: 443,
                password: "secret",
                options: ["underlying-proxy": front.name])
            XCTAssertNotNil(
                try configObject(udpMain)["underlying"],
                front.name)
        }
        for bad in ["WL", "TN"] {
            let main = ProxyNode(
                name: "B-\(bad)", kind: .ss,
                host: "us.example.com", port: 8388,
                password: "secret",
                options: ["encrypt-method": "aes-128-gcm",
                          "underlying-proxy": bad])
            XCTAssertThrowsError(
                try RustProtocols.configJSON(node: main),
                bad) { error in
                XCTAssertTrue("\(error)".contains("前置"),
                              "\(bad): \(error)")
            }
        }
    }

    func testUnderlyingHopFailureClassification() {
        // Rust 前置失败（带「前置」）触发组换成员重试；
        // 主节点自身失败不误判。
        XCTAssertTrue(RustProtocols.isUnderlyingHopFailure(
            Upstream.UpstreamError.handshakeFailed(
                "underlying-proxy 前置 WARP 建连失败：pin 不符")))
        XCTAssertTrue(RustProtocols.isUnderlyingHopFailure(
            Upstream.UpstreamError.connectFailed(
                "underlying-proxy 前置 masque CONNECT 被拒")))
        XCTAssertFalse(RustProtocols.isUnderlyingHopFailure(
            Upstream.UpstreamError.handshakeFailed(
                "ss 服务端关闭连接")))
        XCTAssertFalse(RustProtocols.isUnderlyingHopFailure(
            Upstream.UpstreamError.badNode(
                "underlying-proxy 前置 WARP 缺少 private-key")))
    }
}
