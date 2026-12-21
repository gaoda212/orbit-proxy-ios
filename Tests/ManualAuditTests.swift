import XCTest
@testable import Orbit

/// 手册审计补实现测试：需求表达式、注释/引号、Ruleset/
/// SYSTEM/LAN、General 归一、MITM 默认启用、脚本旧式声明、
/// 组装配、规则新类型、HostList、临时规则、DNS 规则、
/// IP Rewrite、分享链接、API 形状、block-quic。
final class ManualAuditTests: XCTestCase {

    func testRequirementExpression() {
        XCTAssertTrue(RequirementExpression.evaluate(
            "CORE_VERSION >= 6000000"))
        XCTAssertTrue(RequirementExpression.evaluate(
            "SYSTEM == iOS"))
        XCTAssertFalse(RequirementExpression.evaluate(
            "SYSTEM == macOS"))
        XCTAssertTrue(RequirementExpression.evaluate(
            "SYSTEM == iOS AND CORE_VERSION > 5000000"))
        let lines = RequirementExpression.applying(to: [
            "#!IOS-ONLY",
            "a = 1",
            "b = 2 #!MACOS-ONLY",
            "c = 3",
        ])
        XCTAssertEqual(lines, ["a = 1", "c = 3"])
    }

    func testCommentsAndQuotes() {
        let result = SurgeParser.parse("""
        [General]
        dns-server = 8.8.8.8 ; comment
        proxy-test-url = "http://example.com/a#b"
        [Rule]
        FINAL,DIRECT // trailing
        """)
        XCTAssertEqual(result.profile.general["dns-server"],
                       "8.8.8.8")
        XCTAssertEqual(result.profile.general["proxy-test-url"],
                       "http://example.com/a#b")
        XCTAssertEqual(result.profile.rules.count, 1)
    }

    func testBuiltinRulesets() {
        let lan = BuiltinRulesets.rules(named: "LAN")
        XCTAssertNotNil(lan)
        XCTAssertTrue(lan!.contains {
            $0.type == "IP-CIDR" && $0.value == "0.0.0.0/8"
        })
        let system = BuiltinRulesets.rules(named: "SYSTEM")
        XCTAssertNotNil(system)
        XCTAssertTrue(system!.contains {
            $0.type == "PROCESS-NAME" && $0.value == "trustd"
        })
    }

    func testInlineRulesetAndNested() {
        let result = SurgeParser.parse("""
        [Ruleset Ads]
        DOMAIN-SUFFIX,ads.example.com
        [Rule]
        RULE-SET,Ads,REJECT
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: result.profile)
        let decision = engine.decision(
            host: "x.ads.example.com", port: 443)
        XCTAssertEqual(decision.node.kind, .reject)
    }

    func testGeneralNormalization() {
        let result = SurgeParser.parse("""
        [General]
        dns-server = system, https://dns.example/dns-query, 8.8.8.8
        doh-server = https://doh.example/dns-query
        [Rule]
        FINAL,DIRECT
        """)
        let general = result.profile.general
        XCTAssertTrue(
            general["encrypted-dns-server"]?
                .contains("dns.example") ?? false)
        let config = DNSConfig.parse(general: general)
        XCTAssertTrue(config.useSystemServers)
    }

    func testMITMDefaultEnabled() {
        let result = SurgeParser.parse("""
        [MITM]
        hostname = *.example.com, -excluded.example.com
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(result.profile.mitm.enabled)
        XCTAssertTrue(MITMHostnameMatcher.matches(
            host: "a.example.com", port: 443,
            patterns: result.profile.mitm.hostnames))
        XCTAssertFalse(MITMHostnameMatcher.matches(
            host: "a.example.com", port: 8443,
            patterns: result.profile.mitm.hostnames))
    }

    func testLegacyScriptDeclaration() {
        let result = SurgeParser.parse("""
        [Script]
        http-request https://example.com script-path=req.js
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(result.profile.scripts.count, 1)
        XCTAssertEqual(result.profile.scripts.first?.type,
                       "http-request")
    }

    func testGroupAssembly() {
        let result = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        G = select, include-all-proxies=true
        [Rule]
        FINAL,G
        """)
        let engine = RuleEngine(profile: result.profile)
        let members = engine.assembledMembers(
            of: result.profile.groups[0])
        XCTAssertEqual(Set(members), ["A", "B"])
    }

    func testNewRuleTypes() {
        let result = SurgeParser.parse("""
        [Rule]
        HOSTNAME-TYPE,IPv4,REJECT
        DOMAIN-REGEX,^ads\\..*,REJECT
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: result.profile)
        XCTAssertEqual(engine.decision(
            host: "1.2.3.4", port: 443).node.kind, .reject)
        XCTAssertEqual(engine.decision(
            host: "ads.example.com", port: 443).node.kind,
            .reject)
        XCTAssertEqual(engine.decision(
            host: "www.example.com", port: 443).node.kind,
            .direct)
    }

    func testExtendedMatching() {
        let result = SurgeParser.parse("""
        [Rule]
        DOMAIN-SUFFIX,example.com,REJECT,extended-matching
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: result.profile)
        let decision = engine.decision(
            host: "1.2.3.4", port: 443,
            context: RuleMatchContext(sni: "a.example.com"))
        XCTAssertEqual(decision.node.kind, .reject)
    }

    func testTemporaryRulePriority() {
        let result = SurgeParser.parse("""
        [Rule]
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: result.profile)
        engine.temporaryRules = [Rule(
            type: "DOMAIN", value: "example.com",
            policy: "REJECT", raw: "DOMAIN,example.com,REJECT")]
        XCTAssertEqual(engine.decision(
            host: "example.com", port: 443).node.kind, .reject)
    }

    /// 回归：新建引擎默认规则模式，即使配置里有名为 Proxy
    /// 的 select 组，也必须尊重规则（FINAL,DIRECT 直连、
    /// REJECT 拒绝），不能被全局代理模式覆盖；只有显式
    /// 切到 global-proxy 才全走主策略组。内置策略名大小写
    /// 不敏感（小写 reject/direct 等价）。
    func testRuleModeRespectsFinalDirect() {
        let result = SurgeParser.parse("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Proxy Group]
        Proxy = select, HK, DIRECT
        [Rule]
        DOMAIN,ads.example.com,reject
        FINAL,direct
        """)
        let engine = RuleEngine(profile: result.profile)
        XCTAssertEqual(engine.outboundMode, "rule")
        XCTAssertEqual(engine.decision(
            host: "www.example.com", port: 443).node.kind,
            .direct)
        XCTAssertEqual(engine.decision(
            host: "ads.example.com", port: 443).node.kind,
            .reject)
        engine.outboundMode = "global-proxy"
        XCTAssertEqual(engine.decision(
            host: "www.example.com", port: 443).node.name,
            "HK")
        engine.outboundMode = "rule"
        XCTAssertEqual(engine.decision(
            host: "www.example.com", port: 443).node.kind,
            .direct)
    }

    func testHostList() {
        XCTAssertTrue(HostList.matches(
            "*.example.com:0", host: "a.example.com", port: 8443))
        XCTAssertFalse(HostList.matches(
            "-a.example.com, *.example.com",
            host: "a.example.com", port: 443))
        XCTAssertTrue(HostList.matches(
            "<ip-address>", host: "1.2.3.4"))
    }

    func testIPRewriteSemantics() {
        let result = SurgeParser.parse("""
        [IP Rewrite]
        203.0.113.0/24 = reject
        198.51.100.0/24 = reflect
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(IPRewriteRule.decision(
            rules: result.profile.ipRewrites, ip: "203.0.113.9"),
            .reject)
        XCTAssertNil(IPRewriteRule.decision(
            rules: result.profile.ipRewrites, ip: "198.51.100.9"))
    }

    func testDNSRules() {
        let result = SurgeParser.parse("""
        [General]
        dns-final = backup
        [DNS Server]
        secure = https://dns.example/dns-query
        backup = 1.1.1.1
        [DNS Rule]
        DOMAIN-SUFFIX,ads.example,REJECT
        DOMAIN,missing.example,PREDEFINED,rcode=NXDOMAIN
        [Rule]
        FINAL,DIRECT
        """)
        let engine = DNSRuleEngine(profile: result.profile)
        XCTAssertEqual(engine.evaluate(question: DNSRuleQuestion(
            name: "x.ads.example", qtype: 1)),
            .reject(drop: false, noDrop: false))
        XCTAssertEqual(engine.evaluate(question: DNSRuleQuestion(
            name: "missing.example", qtype: 1)),
            .predefined(rcode: "NXDOMAIN", answers: []))
        if case .route(let server, _) = engine.evaluate(
            question: DNSRuleQuestion(name: "www.example.com",
                                  qtype: 1)) {
            XCTAssertEqual(server, "backup")
        } else {
            XCTFail("应走 dns-final")
        }
    }

    func testShareLinks() {
        XCTAssertEqual(NodeURI.parse(
            "anytls://secret@a.example.com:443#Node")?.kind,
            .anytls)
        XCTAssertEqual(NodeURI.parse(
            "ssh://user:pass@a.example.com:22#Node")?.kind, .ssh)
        XCTAssertEqual(NodeURI.parse(
            "socks5+tls://user:pass@a.example.com:1080#Node")?.kind,
            .socks5TLS)
        XCTAssertEqual(NodeURI.parse(
            "https://user:pass@a.example.com:8443#Node")?.kind,
            .https)
        XCTAssertNil(NodeURI.parse(
            "https://a.example.com/path"))
        XCTAssertEqual(NodeURI.parse(
            "naive+https://user:pass@a.example.com:443#Node")?.kind,
            .naive)
    }

    func testBlockQUIC() {
        let decider = BlockQUICDecider()
        let proxy = ProxyNode(name: "P", kind: .socks5,
                              host: "a.example.com", port: 1080)
        XCTAssertTrue(decider.shouldBlock(
            host: "example.com", node: proxy, general: [:]))
        XCTAssertFalse(decider.shouldBlock(
            host: "example.com", node: .direct, general: [:]))
        XCTAssertFalse(decider.shouldBlock(
            host: "example.com", node: proxy,
            general: ["block-quic": "always-allow"]))
        XCTAssertTrue(decider.shouldBlock(
            host: "mask.icloud.com", node: .direct,
            general: ["block-quic": "always-allow"]))
    }

    func testLocalAPIShapes() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Proxy Group]
        G = select, A
        [Rule]
        FINAL,G
        """).profile
        let policies = LocalAPI.dispatch(
            method: "GET", path: "/v1/policies", body: [:],
            profile: profile, ruleEngine: nil)
        XCTAssertEqual(policies.json["proxies"] as? [String],
                       ["A"])
        XCTAssertEqual(
            policies.json["policy-groups"] as? [String], ["G"])
        // POST /v1/outbound 会把 global-proxy 持久化到共享
        // 存储（SharedConfig），后续经 makeEngine 构建的引擎
        // 会绕过规则全走主策略组（Proxy），FINAL,DIRECT
        // 失效。测完必须恢复原模式，不污染其它测试。
        let previousMode = SharedConfig.outboundMode()
        defer { SharedConfig.saveOutboundMode(previousMode) }
        let outbound = LocalAPI.dispatch(
            method: "POST", path: "/v1/outbound",
            body: ["mode": "proxy"],
            profile: profile, ruleEngine: nil)
        XCTAssertEqual(outbound.status, 200)
        let masked = LocalAPIExtra.maskedProfileText("""
        [Proxy]
        A = ss, secret.example.com, 8388, password=hunter2
        """)
        XCTAssertFalse(masked.contains("hunter2"))
        XCTAssertFalse(masked.contains("secret.example.com"))
    }

    func testSingBoxImport() {
        let nodes = NodeURI.parseSubscription(text: """
        {"outbounds":[{"type":"trojan","tag":"T",
        "server":"a.example.com","server_port":443,
        "password":"secret","tls":{"enabled":true,
        "server_name":"a.example.com"}}]}
        """)
        XCTAssertEqual(nodes.first?.kind, .trojan)
        XCTAssertEqual(nodes.first?.option("sni"),
                       "a.example.com")
    }

    func testOverrideLayer() {
        var layer = OverrideLayer()
        layer.rules = ["DOMAIN,ads.example.com,REJECT"]
        let text = OverrideStore.apply(layer, to: """
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(text.contains("ads.example.com"))
        XCTAssertLessThan(
            text.range(of: "ads.example.com")!.lowerBound,
            text.range(of: "FINAL")!.lowerBound)
    }
}
