import XCTest
@testable import Orbit

final class ParserTests: XCTestCase {
    func testParseSample() {
        let r = SurgeParser.parse(SampleProfile.text)
        XCTAssertFalse(r.hasErrors, "示例配置不应有错误：\(r.issues)")
        XCTAssertEqual(r.profile.proxies.count, 3)
        XCTAssertEqual(r.profile.groups.count, 2)
        XCTAssertEqual(r.profile.proxy(named: "HK")?.kind, .socks5)
        XCTAssertEqual(r.profile.proxy(named: "HK")?.username, "user")
        XCTAssertEqual(r.profile.group(named: "Auto")?.kind, .urlTest)
        XCTAssertEqual(r.profile.general["loglevel"], "notify")
    }

    func testUnsupportedProtocolReported() {
        let r = SurgeParser.parse("[Proxy]\nX = ss, example.com, 8388\n[Rule]\nFINAL,DIRECT\n")
        XCTAssertTrue(r.hasErrors)
        XCTAssertTrue(r.profile.proxies.isEmpty)
    }

    func testDanglingReferenceReported() {
        let r = SurgeParser.parse("[Rule]\nDOMAIN-SUFFIX,google.com,Nope\nFINAL,DIRECT\n")
        XCTAssertTrue(r.issues.contains { $0.message.contains("Nope") })
    }
}

final class RuleEngineTests: XCTestCase {
    private func engine() -> RuleEngine {
        RuleEngine(profile: SurgeParser.parse(SampleProfile.text).profile)
    }

    func testDomainSuffixAndGroupResolution() {
        // google.com → Proxy 组 → 默认选第一个 HK
        XCTAssertEqual(engine().decide(host: "www.google.com").name, "HK")
        XCTAssertEqual(engine().decide(host: "google.com").name, "HK")
        // 不应误命中 google.com.evil.com
        XCTAssertEqual(engine().matchPolicy(host: "google.com.evil.com"), "Proxy") // 落到 FINAL
    }

    func testSelectGroupSwitch() {
        let e = engine()
        e.selections["Proxy"] = "JP"
        XCTAssertEqual(e.decide(host: "www.google.com").name, "JP")
    }

    func testRejectAndDirect() {
        XCTAssertEqual(engine().decide(host: "ads.example.org").kind, .reject)
        XCTAssertEqual(engine().decide(host: "192.168.1.10").kind, .direct)
        XCTAssertEqual(engine().decide(host: "printer.local").kind, .direct)
    }

    func testOrderMatters() {
        let text = """
        [Proxy]
        A = http, a.example.com, 8080
        [Rule]
        DOMAIN-KEYWORD,google,DIRECT
        DOMAIN-SUFFIX,google.com,A
        FINAL,A
        """
        let e = RuleEngine(profile: SurgeParser.parse(text).profile)
        XCTAssertEqual(e.decide(host: "www.google.com").kind, .direct)
    }

    func testDualStackDomainIPRules() {
        // 双栈域名 A/AAAA 并存缓存：IP-CIDR 与
        // IP-CIDR6 都能命中（此前单值缓存互相覆盖）。
        let text = """
        [Rule]
        IP-CIDR6,2001:db8::/32,REJECT
        IP-CIDR,192.0.2.0/24,REJECT
        FINAL,DIRECT
        """
        let e = RuleEngine(profile: SurgeParser.parse(text).profile)
        XCTAssertEqual(e.decide(host: "dual.example.com").kind,
                       .direct)
        e.recordResolvedIP(domain: "dual.example.com",
                           ip: "192.0.2.9")
        e.recordResolvedIP(domain: "dual.example.com",
                           ip: "2001:db8::9")
        XCTAssertEqual(e.decide(host: "dual.example.com").kind,
                       .reject)
        // 只记录 A 的域名不误命中 IP-CIDR6，但命中 IP-CIDR。
        let v4Only = RuleEngine(
            profile: SurgeParser.parse(text).profile)
        v4Only.recordResolvedIP(domain: "v4.example.com",
                                ip: "192.0.2.9")
        XCTAssertEqual(v4Only.decide(host: "v4.example.com").kind,
                       .reject)
        let v6Miss = RuleEngine(
            profile: SurgeParser.parse(
                "[Rule]\nIP-CIDR6,2001:db8::/32,REJECT\n"
                    + "FINAL,DIRECT\n").profile)
        v6Miss.recordResolvedIP(domain: "v4.example.com",
                                ip: "192.0.2.9")
        XCTAssertEqual(v6Miss.decide(host: "v4.example.com").kind,
                       .direct)
    }

    func testIPv6CIDR() {
        let text = "[Rule]\nIP-CIDR6,fd00::/8,REJECT\nFINAL,DIRECT\n"
        let e = RuleEngine(profile: SurgeParser.parse(text).profile)
        XCTAssertEqual(e.decide(host: "fd12::1").kind, .reject)
        XCTAssertEqual(e.decide(host: "2001:db8::1").kind, .direct)
        // 展开/大写写法与压缩写法等价；方括号与 zone id 不
        // 影响网段归属（fe80::1%en0 仍在 fe80::/10 内）。
        XCTAssertEqual(
            e.decide(host: "FD12:0000:0000:0000:0000:0000:0000:0001").kind,
            .reject)
        XCTAssertTrue(RuleEngine.ipv6CIDRContains(
            network: "::1/128", host: "::1"))
        XCTAssertTrue(RuleEngine.ipv6CIDRContains(
            network: "::1/128",
            host: "0:0:0:0:0:0:0:1"))
        XCTAssertTrue(RuleEngine.ipv6CIDRContains(
            network: "::1/128", host: "[::1]"))
        XCTAssertFalse(RuleEngine.ipv6CIDRContains(
            network: "::1/128", host: "::2"))
        // fe80::/10 覆盖 fe80–febf，fec0 起不再是链路本地。
        XCTAssertTrue(RuleEngine.ipv6CIDRContains(
            network: "fe80::/10", host: "fe80::1%en0"))
        XCTAssertTrue(RuleEngine.ipv6CIDRContains(
            network: "fe80::/10", host: "febf::1"))
        XCTAssertFalse(RuleEngine.ipv6CIDRContains(
            network: "fe80::/10", host: "fec0::1"))
        XCTAssertFalse(RuleEngine.ipv6CIDRContains(
            network: "fe80::/10", host: "2001:db8::1"))
        // /0 命中全部 v6；非法前缀/地址/空段一律不命中。
        XCTAssertTrue(RuleEngine.ipv6CIDRContains(
            network: "::/0", host: "2001:db8::1"))
        XCTAssertFalse(RuleEngine.ipv6CIDRContains(
            network: "fd00::/129", host: "fd12::1"))
        XCTAssertFalse(RuleEngine.ipv6CIDRContains(
            network: "fd00:://8", host: "fd12::1"))
        XCTAssertFalse(RuleEngine.ipv6CIDRContains(
            network: "fd00::/8", host: "192.168.1.1"))
        XCTAssertFalse(RuleEngine.isValidIPOrCIDR("fd00::/129"))
        XCTAssertTrue(RuleEngine.isValidIPOrCIDR("fe80::/10"))
        // 单地址精确匹配按字节比较，不做字符串相等。
        XCTAssertTrue(RuleEngine.ipOrCIDRContains(
            network: "::1", ip: "[0:0:0:0:0:0:0:1]"))
        XCTAssertFalse(RuleEngine.ipOrCIDRContains(
            network: "::1", ip: "::2"))
        // 公网 IPv6 不是本地目的地（裸 v6 无 "."，曾被误判
        // 为单标签主机名）；本地 v6 与单标签名仍为本地。
        XCTAssertFalse(RuleEngine.isLocalDestination("2001:db8::1"))
        XCTAssertFalse(RuleEngine.isLocalDestination("2606:4700::1111"))
        XCTAssertTrue(RuleEngine.isLocalDestination("::1"))
        XCTAssertTrue(RuleEngine.isLocalDestination("fe80::1%en0"))
        XCTAssertTrue(RuleEngine.isLocalDestination("fd12::1"))
        XCTAssertTrue(RuleEngine.isLocalDestination("printer"))
        XCTAssertFalse(RuleEngine.isLocalDestination("example.com"))
    }

    func testDestPortRule() {
        let text = """
        [Proxy]
        A = http, a.example.com, 8080
        [Rule]
        DEST-PORT,853,REJECT
        DEST-PORT,8000-9000,DIRECT
        FINAL,A
        """
        let e = RuleEngine(profile: SurgeParser.parse(text).profile)
        XCTAssertEqual(e.decide(host: "dns.example.com", port: 853).kind, .reject)
        XCTAssertEqual(e.decide(host: "example.com", port: 8443).kind, .direct)
        XCTAssertEqual(e.decide(host: "example.com", port: 443).name, "A")
        // 无端口上下文时 DEST-PORT 不命中，落 FINAL。
        XCTAssertEqual(e.decide(host: "example.com").name, "A")
    }

    func testMergeLatencies() {
        let e = engine()
        e.latencies = ["HK": 100, "JP": 200]
        e.mergeLatencies(results: ["HK": 50], testedNames: ["HK", "JP"])
        XCTAssertEqual(e.latencies, ["HK": 50])   // JP 失败被删除
    }

    func testGeoIPPlaceholderNeverMatches() {
        // MVP 无 GeoIP 数据库，GEOIP 规则不命中，落到 FINAL。
        XCTAssertEqual(engine().matchPolicy(host: "www.baidu.com"), "Proxy")
    }
}

final class ProtocolParserTests: XCTestCase {
    func testParseSSAndTrojanAndVLESS() {
        let text = """
        [Proxy]
        SS1 = ss, ss.example.com, 8388, encrypt-method=aes-256-gcm, password=placeholder
        TJ1 = trojan, tj.example.com, 443, password=placeholder, sni=tj.example.com
        VL1 = vless, vl.example.com, 443, uuid=11111111-2222-3333-4444-555555555555, tls=true, ws=true, ws-path=/ws
        [Rule]
        FINAL,SS1
        """
        let r = SurgeParser.parse(text)
        XCTAssertFalse(r.hasErrors, "\(r.issues)")
        XCTAssertEqual(r.profile.proxy(named: "SS1")?.kind, .ss)
        XCTAssertEqual(r.profile.proxy(named: "SS1")?.option("encrypt-method"), "aes-256-gcm")
        XCTAssertEqual(r.profile.proxy(named: "TJ1")?.kind, .trojan)
        XCTAssertEqual(r.profile.proxy(named: "VL1")?.option("ws-path"), "/ws")
    }

    func testSSMissingMethodReported() {
        let r = SurgeParser.parse("[Proxy]\nX = ss, example.com, 8388, password=placeholder\n[Rule]\nFINAL,DIRECT\n")
        XCTAssertTrue(r.hasErrors)
        XCTAssertTrue(r.profile.proxies.isEmpty)
    }

    func testNodeURIs() {
        let ss = NodeURI.parse("ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@ss.example.com:8388#HK%20SS")
        XCTAssertEqual(ss?.kind, .ss)
        XCTAssertEqual(ss?.name, "HK SS")
        XCTAssertEqual(ss?.option("encrypt-method"), "aes-256-gcm")
        let tj = NodeURI.parse("trojan://placeholder@tj.example.com:443?sni=tj.example.com#TJ")
        XCTAssertEqual(tj?.kind, .trojan)
        XCTAssertEqual(tj?.option("sni"), "tj.example.com")
        let vl = NodeURI.parse("vless://11111111-2222-3333-4444-555555555555@vl.example.com:443?security=tls&type=ws&path=%2Fws&host=vl.example.com#VL")
        XCTAssertEqual(vl?.kind, .vless)
        XCTAssertEqual(vl?.option("ws"), "true")
        XCTAssertEqual(vl?.option("ws-path"), "/ws")
    }

    func testSubscriptionBase64() {
        let plain = "trojan://placeholder@a.example.com:443#A\ntrojan://placeholder@b.example.com:443#B\n"
        let nodes = NodeURI.parseSubscription(text: Data(plain.utf8).base64EncodedString())
        XCTAssertEqual(nodes.map(\.name), ["A", "B"])
    }
}

final class RemoteResourceTests: XCTestCase {
    func testParseRuleSet() {
        let rules = RemoteResources.parseRuleSet(text: """
        # comment
        DOMAIN-SUFFIX,google.com
        .youtube.com
        example.org
        IP-CIDR,10.0.0.0/8,no-resolve
        192.168.1.1
        """, isDomainSet: false)
        XCTAssertEqual(rules.count, 5)
        XCTAssertEqual(rules[0].type, "DOMAIN-SUFFIX")
        XCTAssertEqual(rules[1].value, "youtube.com")
        XCTAssertEqual(rules[4].type, "IP-CIDR")
        XCTAssertEqual(rules[4].value, "192.168.1.1/32")
    }

    func testRuleSetExpansionInEngine() {
        let text = """
        [Proxy]
        A = http, a.example.com, 8080
        [Rule]
        RULE-SET,https://example.com/rules.txt,A,update-interval=3600
        FINAL,DIRECT
        """
        let r = SurgeParser.parse(text)
        XCTAssertFalse(r.hasErrors, "\(r.issues)")
        XCTAssertEqual(r.profile.rules.first?.options["update-interval"], "3600")
        let e = RuleEngine(profile: r.profile)
        e.ruleSets["https://example.com/rules.txt"] =
            RemoteResources.parseRuleSet(text: "DOMAIN-SUFFIX,google.com\n", isDomainSet: false)
        XCTAssertEqual(e.decide(host: "www.google.com").name, "A")
        XCTAssertEqual(e.decide(host: "www.example.org").kind, .direct)
    }

    func testPolicyPathMerge() {
        let text = """
        [Proxy Group]
        Sub = select, policy-path=https://example.com/sub.txt, update-interval=3600
        [Rule]
        FINAL,Sub
        """
        let profile = SurgeParser.parse(text).profile
        let node = ProxyNode(name: "N1", kind: .trojan, host: "n.example.com", port: 443, password: "x")
        let merged = RemoteResources.merge(profile: profile,
                                           withCachedNodes: ["https://example.com/sub.txt": [node]])
        XCTAssertEqual(merged.group(named: "Sub")?.members, ["N1"])
        XCTAssertEqual(merged.proxy(named: "N1")?.kind, .trojan)
    }
}

final class LatencySelectionTests: XCTestCase {
    func testURLTestPicksLowestLatency() {
        let e = RuleEngine(profile: SurgeParser.parse(SampleProfile.text).profile)
        e.latencies = ["HK": 300, "JP": 80, "US": 150]
        XCTAssertEqual(e.decide(host: "www.youtube.com").name, "JP") // Auto 组
    }

    func testFallbackPicksFirstAlive() {
        let text = """
        [Proxy]
        A = http, a.example.com, 8080
        B = http, b.example.com, 8080
        [Proxy Group]
        F = fallback, A, B, url=http://www.gstatic.com/generate_204, interval=600
        [Rule]
        FINAL,F
        """
        let e = RuleEngine(profile: SurgeParser.parse(text).profile)
        e.latencies = ["B": 120] // A 探活失败（无延迟数据）
        XCTAssertEqual(e.decide(host: "example.com").name, "B")
    }
}
