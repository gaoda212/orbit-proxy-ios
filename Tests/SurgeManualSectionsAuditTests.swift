import XCTest
@testable import Orbit

/// Surge 手册五段审计（[General]/[Proxy]/[Proxy Group]/
/// [Rule]/[Host]，2026-12-22）：行为不一致修复的回归测试。
final class SurgeManualSectionsAuditTests: XCTestCase {

    private func profile(_ text: String) -> Profile {
        SurgeParser.parse(text).profile
    }

    // MARK: [Proxy] 内置策略

    func testBuiltinCellularHybridPolicies() {
        let p = profile("""
        [Rule]
        DOMAIN,a.com,CELLULAR-ONLY
        DOMAIN,b.com,HYBRID
        DOMAIN,c.com,NO-HYBRID
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        let cellularOnly = engine.decide(host: "a.com")
        XCTAssertEqual(cellularOnly.name, "CELLULAR-ONLY")
        XCTAssertEqual(cellularOnly.option("interface"), "cellular")
        XCTAssertEqual(
            cellularOnly.option("allow-other-interface"), "false")
        XCTAssertEqual(engine.decide(host: "b.com").option("hybrid"),
                       "on")
        XCTAssertEqual(engine.decide(host: "c.com").option("hybrid"),
                       "off")
        XCTAssertFalse(SurgeParser.parse("""
        [Rule]
        FINAL,HYBRID
        """).hasErrors)
    }

    func testRedefiningBuiltinNames() {
        // DIRECT 重定义静默忽略；其它内置名报错且行被跳过。
        let direct = SurgeParser.parse("""
        [Proxy]
        DIRECT = http, a.example.com, 8080
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(direct.profile.proxies.isEmpty)
        XCTAssertFalse(direct.hasErrors, "\(direct.issues)")
        let reject = SurgeParser.parse("""
        [Proxy]
        REJECT = http, a.example.com, 8080
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(reject.profile.proxies.isEmpty)
        XCTAssertTrue(reject.hasErrors)
    }

    // MARK: [Proxy Group]

    func testSelectStaleSelectionFallsBackToFirst() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        G = select, A, B
        [Rule]
        FINAL,G
        """)
        let engine = RuleEngine(profile: p)
        engine.selections = ["G": "RemovedNode"]
        XCTAssertEqual(engine.decide(host: "x.com").name, "A")
        engine.selections = ["G": "B"]
        XCTAssertEqual(engine.decide(host: "x.com").name, "B")
    }

    func testURLTestToleranceDefaultAndTimeoutStrict() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        Auto = url-test, A, B, timeout=1
        [Rule]
        FINAL,Auto
        """)
        let engine = RuleEngine(profile: p)
        // 默认 tolerance=100：B 快 50ms 不切换。
        engine.latencies = ["A": 200, "B": 150]
        XCTAssertEqual(engine.decide(host: "x.com").name, "A")
        XCTAssertEqual(engine.decide(host: "x.com").name, "A")
        engine.latencies = ["A": 200, "B": 90]
        XCTAssertEqual(engine.decide(host: "x.com").name, "B")
        // timeout=1：延迟须严格小于 1000ms，=1000 不合格。
        engine.latencies = ["A": 1000, "B": 999]
        XCTAssertEqual(engine.decide(host: "x.com").name, "B")
    }

    func testFallbackNoQualifierUsesFirstMember() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        FB = fallback, REJECT, A, B
        [Rule]
        FINAL,FB
        """)
        let engine = RuleEngine(profile: p)
        engine.latencies = [:]
        XCTAssertEqual(engine.decide(host: "x.com").kind, .reject)
        engine.latencies = ["B": 100]
        XCTAssertEqual(engine.decide(host: "x.com").name, "B")
    }

    func testSubnetGroupOrderCellularAndExpressions() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        C = socks5, c.example.com, 1080
        [Proxy Group]
        Net = subnet, TYPE:WIFI=B, SSID:Home*=C, cellular=A, default=A
        [Rule]
        FINAL,Net
        """)
        let engine = RuleEngine(profile: p)
        // 声明序首命中：TYPE:WIFI 在 SSID 之前。
        XCTAssertEqual(engine.resolve(
            policy: "Net", depth: 0,
            context: RuleMatchContext(networkType: "WIFI",
                                      ssid: "Home5G")).name, "B")
        // cellular 旧参数蜂窝时优先于条件表。
        XCTAssertEqual(engine.resolve(
            policy: "Net", depth: 0,
            context: RuleMatchContext(networkType: "CELLULAR")).name,
            "A")
        // SSID 通配大小写敏感。
        let snapshot = NetworkSnapshot(ssid: "Home5G")
        XCTAssertTrue(RuleEngine.subnetExpressionMatches(
            "SSID:Home*", snapshot: snapshot))
        XCTAssertFalse(RuleEngine.subnetExpressionMatches(
            "SSID:home*", snapshot: snapshot))
        XCTAssertTrue(RuleEngine.subnetExpressionMatches(
            "BSSID:aa:bb:*",
            snapshot: NetworkSnapshot(bssid: "AA:BB:CC:DD:EE:FF")))
        XCTAssertTrue(RuleEngine.subnetExpressionMatches(
            "ROUTER:192.168.1.1",
            snapshot: NetworkSnapshot(
                primaryRouter: "192.168.1.1")))
        XCTAssertTrue(RuleEngine.subnetExpressionMatches(
            "MCCMNC:310260",
            snapshot: NetworkSnapshot(
                networkType: "CELLULAR",
                cellularCarrier: "310260")))
        XCTAssertFalse(RuleEngine.subnetExpressionMatches(
            "MCCMNC:310260",
            snapshot: NetworkSnapshot(
                networkType: "WIFI",
                cellularCarrier: "310260")))
        // 裸值 legacy：SSID 精确 / BSSID / 路由器。
        XCTAssertTrue(RuleEngine.subnetExpressionMatches(
            "Home5G", snapshot: snapshot))
        XCTAssertTrue(RuleEngine.subnetExpressionMatches(
            "192.168.1.1",
            snapshot: NetworkSnapshot(
                primaryRouter: "192.168.1.1")))
    }

    func testIncludeOtherGroupRecursive() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        Inner = select, B
        Mid = select, include-other-group=Inner
        Outer = select, A, include-other-group=Mid
        [Rule]
        FINAL,Outer
        """)
        let outer = p.group(named: "Outer")!
        XCTAssertEqual(
            RuleEngine.assembledMembers(of: outer, profile: p),
            ["A", "B"])
    }

    func testPolicyPriorityNonPositiveRejected() {
        let result = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Proxy Group]
        S = smart, A, policy-priority="A:0"
        [Rule]
        FINAL,S
        """)
        XCTAssertTrue(result.hasErrors, "\(result.issues)")
    }

    // MARK: [Rule]

    func testFinalTerminatesAndLastFinalWins() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        FINAL,DIRECT
        DOMAIN-SUFFIX,example.com,A
        FINAL,A
        """)
        let engine = RuleEngine(profile: p)
        // FINAL 后的规则永不求值；多条 FINAL 最后一条生效。
        XCTAssertEqual(engine.decide(host: "www.example.com").name,
                       "A")
        XCTAssertEqual(engine.decide(host: "other.com").name, "A")
    }

    func testHostnameTypeExactKeywords() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        HOSTNAME-TYPE,SIMPLE,A
        HOSTNAME-TYPE,IPv4,REJECT
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(host: "printer").name, "A")
        XCTAssertEqual(engine.decide(host: "1.2.3.4").kind, .reject)
        XCTAssertEqual(engine.decide(host: "www.example.com").kind,
                       .direct)
        // 小写关键字按手册失效。
        let lower = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        HOSTNAME-TYPE,ipv4,A
        FINAL,DIRECT
        """)
        XCTAssertEqual(
            RuleEngine(profile: lower).decide(host: "1.2.3.4").kind,
            .direct)
    }

    func testCellularRulesExactAndNonWifi() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        CELLULAR-CARRIER,310260,A
        CELLULAR-RADIO,LTE,REJECT
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(
            host: "x.com",
            context: RuleMatchContext(
                networkType: "CELLULAR",
                cellularCarrier: "310260")).name, "A")
        XCTAssertEqual(engine.decide(
            host: "x.com",
            context: RuleMatchContext(
                networkType: "WIFI",
                cellularCarrier: "310260")).kind, .direct)
        XCTAssertEqual(engine.decide(
            host: "x.com",
            context: RuleMatchContext(
                networkType: "CELLULAR",
                cellularRadio: "lte")).kind, .direct)
    }

    func testGeoIPUnknownRequiresResolvedIP() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        GEOIP,UNKNOWN,A,no-resolve
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        // 未解析域名不是 UNKNOWN。
        XCTAssertEqual(engine.decide(host: "x.example.com").kind,
                       .direct)
        // IP 字面量查库无结果（无库注入）命中 UNKNOWN。
        XCTAssertEqual(engine.decide(host: "203.0.113.9").name, "A")
    }

    func testUserAgentCaseSensitiveAndURLRegexExtended() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        USER-AGENT,Instagram*,A
        URL-REGEX,^https://example\\.com/,REJECT,extended-matching
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(
            host: "x.com",
            context: RuleMatchContext(
                userAgent: "Instagram 300")).name, "A")
        XCTAssertEqual(engine.decide(
            host: "x.com",
            context: RuleMatchContext(
                userAgent: "instagram 300")).kind, .direct)
        XCTAssertEqual(engine.decide(
            host: "203.0.113.9",
            context: RuleMatchContext(
                url: "https://203.0.113.9/path",
                sni: "example.com")).kind, .reject)
    }

    func testDeviceNameAndMACContext() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        DEVICE-NAME,Kids-*,A
        MAC-ADDRESS,A4:83:E7:11:22:33,REJECT
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(
            host: "x.com",
            context: RuleMatchContext(
                deviceName: "Kids-iPad")).name, "A")
        XCTAssertEqual(engine.decide(
            host: "x.com",
            context: RuleMatchContext(
                deviceName: "kids-iPad")).kind, .direct)
        XCTAssertEqual(engine.decide(
            host: "x.com",
            context: RuleMatchContext(
                macAddress: "a4-83-e7-11-22-33")).kind, .reject)
        XCTAssertEqual(engine.decide(host: "x.com").kind, .direct)
    }

    func testDomainSetPlainExactLeadingDotSuffix() {
        let rules = RemoteResources.parseRuleSet(text: """
        example.com
        .ads.example.org
        """, isDomainSet: true)
        XCTAssertEqual(rules.map(\.type), ["DOMAIN", "DOMAIN-SUFFIX"])
        XCTAssertEqual(rules.map(\.value),
                       ["example.com", "ads.example.org"])
    }

    // MARK: [General] / [Host]

    func testGeneralValueValidation() {
        let result = SurgeParser.parse("""
        [General]
        ipv6-vif = sometimes
        udp-policy-not-supported-behaviour = MAYBE
        compatibility-mode = 9
        wifi-access-http-port = 70000
        proxy-test-udp = apple.com
        http-listen = 0.0.0.0:6152
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(result.hasErrors, "\(result.issues)")
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("http-listen")
        })
    }

    func testHostNestedSetAndAliasTrailingDot() {
        let mappings = [
            HostMapping(
                pattern: "RULE-SET:https://example.com/a.txt",
                value: "10.0.0.10", raw: "x"),
            HostMapping(pattern: "foo.com", value: "bar.com.",
                        raw: "y"),
        ]
        let matcher = HostMatcher(
            mappings: mappings,
            ruleSets: [
                "https://example.com/a.txt": [
                    Rule(type: "RULE-SET",
                         value: "https://example.com/b.txt",
                         policy: "", raw: "nested"),
                ],
                "https://example.com/b.txt": [
                    Rule(type: "DOMAIN-SUFFIX",
                         value: "example.com",
                         policy: "", raw: "sub"),
                ],
            ])
        XCTAssertEqual(matcher.resolve(host: "www.example.com"),
                       .fixedIPs(["10.0.0.10"]))
        XCTAssertEqual(matcher.resolve(host: "foo.com"),
                       .alias("bar.com", servers: []))
    }

    func testDefaultTestURLIsManualDefault() {
        XCTAssertEqual(LatencyTester.defaultTestURL,
                       "http://bing.com/")
    }
}
