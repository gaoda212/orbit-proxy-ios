import XCTest
@testable import Orbit

/// 规则匹配速度轮：保序域名索引（顶层 + RULE-SET/
/// DOMAIN-SET）、预解析载荷、DNS 规则预解析。
/// 核心断言是顺序优先与副作用求值集合不变：
/// 索引只跳过已知未命中的纯域名规则与命中点
/// 之后的规则，其余规则按原序求值。
final class RuleMatchPerfTests: XCTestCase {

    private func engine(rules: [String]) -> RuleEngine {
        let text = (["[Proxy]",
                     "HK = socks5, hk.example.com, 1080",
                     "[Rule]"] + rules)
            .joined(separator: "\n")
        return RuleEngine(
            profile: SurgeParser.parse(text).profile)
    }

    private func fillers(_ count: Int) -> [String] {
        (0..<count).map {
            "DOMAIN-SUFFIX,filler\($0).example,DIRECT"
        }
    }

    // MARK: 顶层索引顺序

    /// keyword 在前、suffix 在 exact 前、端口在
    /// suffix 后：命中结果与逐条扫描一致。
    /// GEOIP 规则使结果缓存失效，强制走索引路径。
    func testIndexedTopLevelOrderPreserved() {
        let engine = engine(rules:
            ["DOMAIN-KEYWORD,tracker,REJECT"]
            + fillers(100)
            + ["DOMAIN-SUFFIX,target.example,HK",
               "DOMAIN,www.target.example,REJECT",
               "DEST-PORT,8443,REJECT",
               "GEOIP,CN,DIRECT",
               "FINAL,DIRECT"])
        XCTAssertEqual(engine.matchPolicy(
            host: "www.target.example", port: 443), "HK")
        XCTAssertEqual(engine.matchPolicy(
            host: "www.target.example", port: 8443), "HK")
        XCTAssertEqual(engine.matchPolicy(
            host: "x.tracker.example", port: 443), "REJECT")
        XCTAssertEqual(engine.matchPolicy(
            host: "www.filler42.example", port: 443),
            "DIRECT")
        XCTAssertEqual(engine.matchPolicy(
            host: "nomatch.invalid", port: 8443), "REJECT")
        XCTAssertEqual(engine.matchPolicy(
            host: "nomatch.invalid", port: 443), "DIRECT")
        // exact 规则在 suffix 之后，序号应记 suffix 条。
        let detailed = engine.decisionCandidatesDetailed(
            host: "www.target.example", port: 443,
            countHit: false)
        XCTAssertEqual(detailed.detail.ruleIndex, 102)
    }

    /// 非索引规则（DEST-PORT）在域名命中之前时
    /// 必须先求值并可截获；之后则不求值。
    func testIndexedOtherRuleBeforeDomainMatch() {
        let engine = engine(rules:
            ["DEST-PORT,8443,REJECT"]
            + fillers(100)
            + ["DOMAIN-SUFFIX,target.example,HK",
               "GEOIP,CN,DIRECT",
               "FINAL,DIRECT"])
        XCTAssertEqual(engine.matchPolicy(
            host: "www.target.example", port: 8443),
            "REJECT")
        XCTAssertEqual(engine.matchPolicy(
            host: "www.target.example", port: 443), "HK")
    }

    /// SCRIPT 副作用求值集合：只求值命中点之前
    /// 的脚本，按原序；命中点之后的脚本不跑。
    func testScriptEvaluationSetWithIndex() {
        let engine = engine(rules:
            ["SCRIPT,First,REJECT"]
            + fillers(200)
            + ["SCRIPT,Second,REJECT",
               "DOMAIN-SUFFIX,target.example,HK",
               "FINAL,DIRECT"])
        var evaluated: [String] = []
        engine.scriptEvaluator = { request in
            evaluated.append(request.scriptName)
            return false
        }
        XCTAssertEqual(engine.matchPolicy(
            host: "www.target.example", port: 443), "HK")
        XCTAssertEqual(evaluated, ["First", "Second"])
        evaluated = []
        XCTAssertEqual(engine.matchPolicy(
            host: "www.filler3.example", port: 443),
            "DIRECT")
        XCTAssertEqual(evaluated, ["First"])
    }

    /// DNS 失败中止与索引的交互：临时 IP 规则
    /// 触发解析失败后，首条未命中规则即中止；
    /// 首条即命中则照常返回；FINAL dns-failed
    /// 时用 FINAL 策略。
    func testDNSFailureAbortWithIndex() {
        let late = engine(rules: fillers(100)
            + ["DOMAIN-SUFFIX,target.example,HK",
               "FINAL,DIRECT"])
        late.dnsResolver = { _ in nil }
        late.temporaryRules = [Rule(
            type: "IP-CIDR", value: "10.0.0.0/8",
            policy: "HK", raw: "IP-CIDR,10.0.0.0/8,HK")]
        XCTAssertEqual(late.matchPolicy(
            host: "www.target.example", port: 443),
            "REJECT")

        let early = engine(rules:
            ["DOMAIN-SUFFIX,target.example,HK"]
            + fillers(100) + ["FINAL,DIRECT"])
        early.dnsResolver = { _ in nil }
        early.temporaryRules = [Rule(
            type: "IP-CIDR", value: "10.0.0.0/8",
            policy: "DIRECT", raw: "IP-CIDR,10.0.0.0/8,DIRECT")]
        XCTAssertEqual(early.matchPolicy(
            host: "www.target.example", port: 443), "HK")

        let dnsFailed = engine(rules: fillers(100)
            + ["DOMAIN-SUFFIX,target.example,DIRECT",
               "FINAL,HK,dns-failed"])
        dnsFailed.dnsResolver = { _ in nil }
        dnsFailed.temporaryRules = [Rule(
            type: "IP-CIDR", value: "10.0.0.0/8",
            policy: "DIRECT", raw: "IP-CIDR,10.0.0.0/8,DIRECT")]
        XCTAssertEqual(dnsFailed.matchPolicy(
            host: "www.target.example", port: 443), "HK")
    }

    // MARK: 规则集索引

    private func sub(_ type: String, _ value: String,
                     options: [String: String] = [:]) -> Rule {
        Rule(type: type, value: value, policy: "",
             raw: "\(type),\(value)", options: options)
    }

    /// 万级 DOMAIN-SET 首/中/尾/未命中 + 嵌套集。
    func testIndexedRuleSetHitsAndNested() {
        let engine = engine(rules: [
            "RULE-SET,big,HK", "FINAL,DIRECT"])
        var subs = (0..<5000).map {
            sub("DOMAIN-SUFFIX", "site\($0).example")
        }
        subs.insert(sub("RULE-SET", "inner"), at: 2500)
        engine.ruleSets = [
            "big": subs,
            "inner": [sub("DOMAIN-SUFFIX", "inner.example")],
        ]
        XCTAssertEqual(engine.matchPolicy(
            host: "www.site0.example", port: 443), "HK")
        XCTAssertEqual(engine.matchPolicy(
            host: "www.site4999.example", port: 443), "HK")
        XCTAssertEqual(engine.matchPolicy(
            host: "www.inner.example", port: 443), "HK")
        XCTAssertEqual(engine.matchPolicy(
            host: "www.nomatch.invalid", port: 443),
            "DIRECT")
        XCTAssertTrue(engine.ruleSetContains(
            set: "big", host: "WWW.SITE4999.EXAMPLE."))
        XCTAssertFalse(engine.ruleSetContains(
            set: "big", host: "nomatch.invalid"))
    }

    /// 整集 extended-matching 传播：集内任一子
    /// 规则带 extended 时，索引类后缀子规则也
    /// 匹配 SNI/Host 候选。
    func testRuleSetExtendedPropagationIndexed() {
        let engine = engine(rules: [
            "RULE-SET,big,REJECT", "FINAL,DIRECT"])
        var subs = (0..<200).map {
            sub("DOMAIN-SUFFIX", "site\($0).example")
        }
        subs.append(sub("DOMAIN", "other.example",
                        options: ["extended-matching": "true"]))
        engine.ruleSets = ["big": subs]
        XCTAssertEqual(engine.matchPolicy(
            host: "nomatch.invalid", port: 443,
            context: RuleMatchContext(
                sni: "www.site150.example")), "REJECT")
        XCTAssertEqual(engine.matchPolicy(
            host: "nomatch.invalid", port: 443,
            context: RuleMatchContext(
                hostHeader: "site3.example")), "REJECT")
        XCTAssertEqual(engine.matchPolicy(
            host: "nomatch.invalid", port: 443), "DIRECT")
    }

    /// IP-CIDR 集预解析：尾命中/未命中；非法网段
    /// 永不命中但仍先触发 DNS 解析（副作用顺序），
    /// 解析只触发一次（地址缓存）。
    func testIPCIDRSetPreparsed() {
        let engine = engine(rules: [
            "RULE-SET,ips,HK", "FINAL,DIRECT"])
        var subs = [sub("IP-CIDR", "bad/99")]
        subs += (0..<2000).map {
            sub("IP-CIDR", "10.\($0 / 256).\($0 % 256).0/24")
        }
        subs.append(sub("IP-CIDR", "203.0.113.0/24"))
        engine.ruleSets = ["ips": subs]
        XCTAssertEqual(engine.matchPolicy(
            host: "203.0.113.7", port: 443), "HK")
        XCTAssertEqual(engine.matchPolicy(
            host: "198.51.100.7", port: 443), "DIRECT")
        var resolveCount = 0
        engine.dnsResolver = { _ in
            resolveCount += 1
            return "203.0.113.7"
        }
        XCTAssertEqual(engine.matchPolicy(
            host: "domain.example", port: 443), "HK")
        XCTAssertEqual(resolveCount, 1)
    }

    /// 预解析载荷：端口范围/比较、PROTOCOL 伞形、
    /// DOMAIN-WILDCARD token、IP-CIDR6 前缀。
    func testPreparedPayloadSemantics() {
        let engine = engine(rules: fillers(100) + [
            "DEST-PORT,8000-9000,REJECT",
            "PROTOCOL,UDP,HK",
            "DOMAIN-WILDCARD,*.wild.example,REJECT",
            "IP-CIDR6,fd00::/8,HK",
            "GEOIP,CN,DIRECT",
            "FINAL,DIRECT",
        ])
        XCTAssertEqual(engine.matchPolicy(
            host: "nomatch.invalid", port: 8500), "REJECT")
        XCTAssertEqual(engine.matchPolicy(
            host: "nomatch.invalid", port: 443,
            context: RuleMatchContext(
                protocolName: "QUIC")), "HK")
        XCTAssertEqual(engine.matchPolicy(
            host: "a.b.wild.example", port: 443), "REJECT")
        XCTAssertEqual(engine.matchPolicy(
            host: "fd12::1", port: 443), "HK")
        XCTAssertEqual(engine.matchPolicy(
            host: "fe80::1", port: 443), "DIRECT")
    }

    // MARK: DNS 规则预解析

    func testDNSRulePreparsedSemantics() {
        let profile = SurgeParser.parse("""
        [DNS Server]
        secure = https://dns.example/dns-query
        backup = 1.1.1.1
        [DNS Rule]
        DOMAIN-SUFFIX,.sub.example,secure
        DOMAIN-KEYWORD,tracker,REJECT,invert=true
        QUERY-TYPE,AAAA,backup
        AND,((DOMAIN-SUFFIX,example.com),(QUERY-TYPE,A)),secure
        FINAL,backup
        [Rule]
        FINAL,DIRECT
        """).profile
        let engine = DNSRuleEngine(profile: profile)
        func action(_ name: String, _ qtype: UInt16)
            -> DNSRuleAction {
            engine.evaluate(question: DNSRuleQuestion(
                name: name, qtype: qtype))
        }
        // 前导点后缀只匹配子域，不匹配裸域。
        guard case .route(let server, _) =
            action("www.sub.example", 1) else {
            return XCTFail("子域应走 secure")
        }
        XCTAssertEqual(server, "secure")
        // invert：不含 tracker 时第二行命中 REJECT，
        // 裸 sub.example 先过第一行（不命中）再被拒。
        guard case .reject(_, _) = action("sub.example", 1) else {
            return XCTFail("invert keyword 应 REJECT")
        }
        // 含 tracker 且 AAAA：第二行不命中，落 QUERY-TYPE。
        guard case .route(let server2, _) =
            action("tracker.example.com", 28) else {
            return XCTFail("AAAA 应走 backup")
        }
        XCTAssertEqual(server2, "backup")
        // 无响应时响应条件恒假且不经 invert。
        XCTAssertFalse(engine.conditionMatches(
            "IP-CIDR,10.0.0.0/8,invert=true",
            question: DNSRuleQuestion(
                name: "a.example", qtype: 1),
            response: nil, ruleSetContains: { _, _ in false }))
    }

    // MARK: 基准（真机/模拟器 measure，不依赖真机）

    /// 5 万条 DOMAIN-SET 未命中+尾命中：索引后
    /// 与表长无关（此前每连接全表扫描+逐条小写）。
    func testBenchmarkRuleSetMissAndTail() {
        let engine = engine(rules: [
            "RULE-SET,big,HK", "FINAL,DIRECT"])
        engine.ruleSets = ["big": (0..<50_000).map {
            sub("DOMAIN-SUFFIX", "site\($0).example")
        }]
        // 预热预备表构建，不计入 measure。
        _ = engine.matchPolicy(
            host: "www.site49999.example", port: 443)
        let options = XCTMeasureOptions()
        options.iterationCount = 3
        measure(options: options) {
            for i in 0..<200 {
                _ = engine.matchPolicy(
                    host: i % 2 == 0
                        ? "www.nomatch.invalid"
                        : "www.site49999.example",
                    port: 443)
            }
        }
    }

    /// 顶层万级后缀规则未命中（GEOIP 使结果缓存
    /// 失效，测索引路径本身）。
    func testBenchmarkTopLevelIndexedMiss() {
        let engine = engine(rules: fillers(10_000)
            + ["GEOIP,CN,DIRECT", "FINAL,DIRECT"])
        _ = engine.matchPolicy(
            host: "nomatch.invalid", port: 443)
        let options = XCTMeasureOptions()
        options.iterationCount = 3
        measure(options: options) {
            for _ in 0..<200 {
                _ = engine.matchPolicy(
                    host: "nomatch.invalid", port: 443)
            }
        }
    }
}
