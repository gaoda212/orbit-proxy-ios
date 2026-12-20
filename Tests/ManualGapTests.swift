import XCTest
@testable import Orbit

/// 手册差距补齐第一批：[Host]、逻辑规则、PROTOCOL/IN-PORT/SRC-IP/
/// SRC-PORT、DOMAIN-WILDCARD、load-balance/smart/subnet、
/// [Map Local]、[Body Rewrite]、脚本 API 补全。
final class ManualGapTests: XCTestCase {

    private func profile(_ text: String) -> Profile {
        SurgeParser.parse(text).profile
    }

    // MARK: 逻辑规则

    func testLogicalAndOrNot() {
        let p = profile("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Rule]
        AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),HK
        OR,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT
        NOT,((DOMAIN-SUFFIX,internal.com)),HK
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(host: "www.example.com", port: 443).name, "HK")
        // www.example.com:80 不满足 AND，但满足 NOT（非 internal.com），故仍走 HK；
        // 用 a.com 验证 OR 命中优先于 NOT。
        XCTAssertEqual(engine.decide(host: "www.example.com", port: 80).name, "HK")
        XCTAssertEqual(engine.decide(host: "a.com", port: 80).name, "DIRECT")
        XCTAssertEqual(engine.decide(host: "b.com", port: 80).name, "DIRECT")
        XCTAssertEqual(engine.decide(host: "other.com", port: 80).name, "HK")
        XCTAssertEqual(engine.decide(host: "x.internal.com", port: 80).name, "DIRECT")
    }

    func testLogicalNestedAndRuleSetSubrule() {
        let p = profile("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Rule]
        AND,((OR,((DOMAIN,a.com),(DOMAIN,b.com))),(PROTOCOL,HTTPS)),HK
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        let https = RuleMatchContext(protocolName: "HTTPS")
        XCTAssertEqual(engine.decide(host: "a.com", port: 443, context: https).name, "HK")
        XCTAssertEqual(engine.decide(host: "a.com", port: 80).name, "DIRECT")
    }

    func testLogicalParseErrors() {
        let result = SurgeParser.parse("""
        [Rule]
        AND,((DOMAIN,a.com),DIRECT
        NOT,((DOMAIN,a.com),(DOMAIN,b.com)),DIRECT
        FINAL,DIRECT
        """)
        XCTAssertTrue(result.hasErrors)
    }

    // MARK: 新规则类型

    func testProtocolInPortSrcIPSrcPort() {
        let p = profile("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Rule]
        PROTOCOL,UDP,HK
        IN-PORT,6152,HK
        SRC-IP,192.168.0.0/16,HK
        SRC-PORT,>=50000,HK
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(host: "x.com", context: .init(protocolName: "UDP")).name, "HK")
        XCTAssertEqual(engine.decide(host: "x.com", context: .init(inboundPort: 6152)).name, "HK")
        XCTAssertEqual(engine.decide(host: "x.com", context: .init(sourceIP: "192.168.1.5")).name, "HK")
        XCTAssertEqual(engine.decide(host: "x.com", context: .init(sourcePort: 51000)).name, "HK")
        XCTAssertEqual(engine.decide(host: "x.com").name, "DIRECT")
    }

    func testPortExpressions() {
        XCTAssertTrue(RuleEngine.portExpressionMatches("443", port: 443))
        XCTAssertTrue(RuleEngine.portExpressionMatches("8000-9000", port: 8500))
        XCTAssertTrue(RuleEngine.portExpressionMatches(">1024", port: 2048))
        XCTAssertTrue(RuleEngine.portExpressionMatches("<=1024", port: 80))
        XCTAssertFalse(RuleEngine.portExpressionMatches("443", port: 80))
        XCTAssertTrue(RuleEngine.isValidPortExpression(">=50000"))
        XCTAssertFalse(RuleEngine.isValidPortExpression("abc"))
        XCTAssertFalse(RuleEngine.isValidPortExpression("70000"))
    }

    func testDomainWildcard() {
        XCTAssertTrue(RuleEngine.domainWildcardMatch(
            pattern: "*.example.com", host: "a.b.example.com"))
        XCTAssertTrue(RuleEngine.domainWildcardMatch(
            pattern: "www?.example.com", host: "www1.example.com"))
        XCTAssertTrue(RuleEngine.domainWildcardMatch(
            pattern: "[a-c]dn.example.com", host: "bdn.example.com"))
        XCTAssertFalse(RuleEngine.domainWildcardMatch(
            pattern: "[!a-c]dn.example.com", host: "bdn.example.com"))
        XCTAssertFalse(RuleEngine.domainWildcardMatch(
            pattern: "*.example.com", host: "example.com"))
    }

    func testGeoIPUnknownAndIPASNNoDatabase() {
        let p = profile("""
        [Rule]
        GEOIP,UNKNOWN,DIRECT
        FINAL,REJECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(host: "1.2.3.4").name, "DIRECT")
        let result = SurgeParser.parse("""
        [Rule]
        IP-ASN,13335,DIRECT
        FINAL,DIRECT
        """)
        XCTAssertTrue(result.issues.contains { $0.message.contains("asn-db-url") })
    }

    // MARK: 策略组

    func testLoadBalanceRoundRobinAndPersistent() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        Balance = load-balance, A, B
        Sticky = load-balance, A, B, persistent=true
        [Rule]
        FINAL,Balance
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(host: "x.com").name, "A")
        XCTAssertEqual(engine.decide(host: "x.com").name, "B")
        XCTAssertEqual(engine.decide(host: "x.com").name, "A")
        let first = engine.resolve(policy: "Sticky", depth: 0,
                                   targetHost: "same.com").name
        let second = engine.resolve(policy: "Sticky", depth: 0,
                                    targetHost: "same.com").name
        XCTAssertEqual(first, second)
    }

    func testSmartAndSubnetGroups() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        Smart = smart, A, B
        Net = subnet, default=A, TYPE:CELLULAR=B
        [Rule]
        FINAL,Smart
        """)
        let engine = RuleEngine(profile: p)
        engine.latencies = ["A": 300, "B": 50]
        XCTAssertEqual(engine.decide(host: "x.com").name, "B")
        XCTAssertEqual(engine.resolve(policy: "Net", depth: 0).name, "A")
        XCTAssertEqual(engine.resolve(
            policy: "Net", depth: 0,
            context: RuleMatchContext(networkType: "CELLULAR")).name, "B")
    }

    func testSSIDAliasParsesAsSubnet() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Proxy Group]
        Net = ssid, default=A
        [Rule]
        FINAL,Net
        """)
        XCTAssertEqual(p.groups.first?.kind, .subnet)
    }

    // MARK: [Host]

    func testHostMatcher() {
        let p = profile("""
        [Host]
        example.com = 1.2.3.4
        *.dev = 6.7.8.9
        foo.com = bar.com
        api.com = server:8.8.8.8, 1.1.1.1
        scripted.com = script:MyDNS
        [Rule]
        FINAL,DIRECT
        """)
        let matcher = HostMatcher(mappings: p.hosts)
        XCTAssertEqual(matcher.resolve(host: "example.com"), .fixedIPs(["1.2.3.4"]))
        XCTAssertEqual(matcher.resolve(host: "a.dev"), .fixedIPs(["6.7.8.9"]))
        XCTAssertNil(matcher.resolve(host: "dev"))
        XCTAssertEqual(matcher.resolve(host: "foo.com"),
                       .alias("bar.com", servers: []))
        XCTAssertEqual(matcher.resolve(host: "api.com"),
                       .servers(["8.8.8.8", "1.1.1.1"]))
        XCTAssertEqual(matcher.resolve(host: "scripted.com"),
                       .script("MyDNS"))
    }

    func testDNSAddressResponseAndAliasQuery() throws {
        let query = try DNSPacket.makeQuery(id: 7, name: "example.com",
                                            type: DNSRecordType.a)
        let response = try DNSPacket.makeAddressResponse(query: query,
                                                         ip: "1.2.3.4")
        let parsed = try DNSPacket.parse(response)
        XCTAssertEqual(parsed.answers.first?.ipString, "1.2.3.4")
        let aliasQuery = try DNSPacket.makeQueryLike(query, name: "bar.com")
        XCTAssertEqual(try DNSPacket.parse(aliasQuery).questions.first?.name,
                       "bar.com")
        let replaced = try DNSPacket.replacingQuestion(in: response,
                                                       withQuery: aliasQuery)
        XCTAssertEqual(try DNSPacket.parse(replaced).questions.first?.name,
                       "bar.com")
    }

    // MARK: Map Local / Body Rewrite

    func testMapLocal() {
        let p = profile("""
        [Map Local]
        ^http://example\\.com/json data-type=text data="{\\"ok\\":true}" status-code=201
        ^http://example\\.com/ad data-type=tiny-gif
        ^http://example\\.com/b64 data-type=base64 data="aGVsbG8="
        [Rule]
        FINAL,DIRECT
        """)
        let engine = MapLocalEngine(rules: p.mapLocals)
        let json = engine.decide(url: "http://example.com/json")
        XCTAssertEqual(json?.response.statusCode, 201)
        XCTAssertEqual(String(decoding: json?.response.body ?? Data(),
                              as: UTF8.self), "{\"ok\":true}")
        XCTAssertEqual(engine.decide(url: "http://example.com/ad")?
            .response.body.count, 42)
        XCTAssertEqual(String(decoding: engine.decide(
            url: "http://example.com/b64")?.response.body ?? Data(),
            as: UTF8.self), "hello")
        XCTAssertNil(engine.decide(url: "http://other.com/json"))
    }

    func testBodyRewriteRegexAndJQ() {
        let p = profile("""
        [Body Rewrite]
        http-response ^https://example\\.com value abc
        http-response-jq ^https://api\\.example\\.com .data.enabled = true
        [Rule]
        FINAL,DIRECT
        """)
        let engine = BodyRewriteEngine(rules: p.bodyRewrites)
        let out = engine.apply(phase: "http-response",
                               url: "https://example.com/x",
                               body: Data("value value".utf8))
        XCTAssertEqual(String(decoding: out, as: UTF8.self), "abc abc")
        let jq = engine.apply(phase: "http-response",
                              url: "https://api.example.com/x",
                              body: Data("{\"data\":{\"enabled\":false}}".utf8))
        XCTAssertTrue(String(decoding: jq, as: UTF8.self)
            .contains("\"enabled\":true"))
    }

    func testJQDeleteAndAssign() {
        let deleted = JQSubset.apply(expression: "del(.ads)",
                                     toJSONText: "{\"ads\":1,\"keep\":2}")
        XCTAssertEqual(deleted, "{\"keep\":2}")
        XCTAssertNil(JQSubset.apply(expression: ".a | .b",
                                    toJSONText: "{\"a\":1}"))
    }

    // MARK: 脚本 API

    func testScriptEnvironmentNetworkUtilsSurge() async throws {
        let source = """
        const ok = typeof $environment.system === 'string'
          && typeof $network === 'object'
          && $utils.geoip('999.999.999.999') === null
          && typeof $surge.setSelectGroupPolicy === 'function'
          && typeof $surge.setOutboundMode === 'function'
          && $trigger === 'button'
          && $input.panelName === 'P';
        $done({title: ok ? 'OK' : 'BAD', content: $environment.system,
               style: 'info'});
        """
        let file = FileManager.default.temporaryDirectory
            .appendingPathComponent("gap-script-\(UUID().uuidString).js")
        try source.write(to: file, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: file) }
        let rule = ScriptRule(name: "PanelScript", type: "generic",
                              pattern: nil, scriptPath: file.path,
                              requiresBody: false, cronExpression: nil,
                              options: ["timeout": "3"], raw: "")
        var prof = Profile()
        prof.scripts = [rule]
        let engine = ScriptEngine(profile: prof)
        engine.logHandler = { _ in }
        let result = await engine.runPanel(rule: rule, panelName: "P")
        XCTAssertNil(result.error)
        XCTAssertEqual(result.panelTitle, "OK")
        XCTAssertNil(ScriptEngine.gunzip(Data("not gzip".utf8)))
    }

    func testRuleAndDNSScripts() async throws {
        func makeRule(name: String, type: String, source: String) throws
            -> ScriptRule {
            let file = FileManager.default.temporaryDirectory
                .appendingPathComponent("gap-\(name)-\(UUID().uuidString).js")
            try source.write(to: file, atomically: true, encoding: .utf8)
            return ScriptRule(name: name, type: type, pattern: nil,
                              scriptPath: file.path, requiresBody: false,
                              cronExpression: nil,
                              options: ["timeout": "3"], raw: "")
        }
        let ruleScript = try makeRule(
            name: "R", type: "rule",
            source: "$done({matched: $request.host === 'a.com'});")
        let dnsScript = try makeRule(
            name: "D", type: "dns",
            source: "$done({addresses: ['1.2.3.4']});")
        var prof = Profile()
        prof.scripts = [ruleScript, dnsScript]
        let engine = ScriptEngine(profile: prof)
        engine.logHandler = { _ in }
        let matched = await engine.runRuleScript(
            name: "R",
            request: RuleScriptRequest(scriptName: "R", host: "a.com",
                                       port: 443, context: .none))
        XCTAssertTrue(matched)
        let dns = await engine.runDNSScript(name: "D", domain: "a.com")
        XCTAssertEqual(dns.addresses, ["1.2.3.4"])
    }

    func testPanelParse() {
        let p = profile("""
        [Panel]
        PanelA = title="My Panel", content="Line1\\nLine2", style=info, script-name=panel, update-interval=60
        [Script]
        panel = type=generic, script-path=panel.js
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(p.panels.first?.title, "My Panel")
        XCTAssertEqual(p.panels.first?.content, "Line1\nLine2")
        XCTAssertEqual(p.panels.first?.scriptName, "panel")
        XCTAssertEqual(p.panels.first?.updateInterval, 60)
    }
}
