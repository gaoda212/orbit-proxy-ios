import XCTest
@testable import Orbit

/// 剩余差距补齐：GATEWAY_ADDRESS 展开/快照合并、
/// 脚本 pattern 首个匹配与 engine 并行上限、
/// DNS Rule EVALUATE 真查询闭包（异步状态机）、
/// jq 剩余内置函数、WebView App 侧宿主。
final class RemainingGapTests: XCTestCase {

    // MARK: GATEWAY_ADDRESS

    func testGatewayIPv6BracketedAndInvalidKept() {
        XCTAssertEqual(
            URLRewriteEngine.expandGatewayPlaceholder(
                "http://{{{GATEWAY_ADDRESS}}}/admin",
                gatewayAddress: "fe80::1"),
            "http://[fe80::1]/admin")
        XCTAssertEqual(
            URLRewriteEngine.expandGatewayPlaceholder(
                "http://{{{GATEWAY_ADDRESS}}}/",
                gatewayAddress: "[fe80::1]"),
            "http://[fe80::1]/")
        // 非法网关（注入字符/未指定地址）占位保留。
        for bad in ["192.168.1.1/evil", "0.0.0.0", "::",
                    "a b", ""] {
            XCTAssertEqual(
                URLRewriteEngine.expandGatewayPlaceholder(
                    "http://{{{GATEWAY_ADDRESS}}}/",
                    gatewayAddress: bad),
                "http://{{{GATEWAY_ADDRESS}}}/", bad)
        }
    }

    func testNetworkSnapshotMergeKeepsNewestGateway() {
        let old = NetworkSnapshot(
            primaryRouter: "192.168.1.1",
            gatewayUpdatedAt: Date(timeIntervalSince1970: 100),
            fetchedAt: Date(timeIntervalSince1970: 100))
        // 较新刷新但网关为空：不得抹掉已取得网关。
        let newerNoGateway = NetworkSnapshot(
            ssid: "Home",
            fetchedAt: Date(timeIntervalSince1970: 200))
        let merged = NetworkInfoProvider.merged(
            local: newerNoGateway, shared: old)
        XCTAssertEqual(merged.primaryRouter, "192.168.1.1")
        XCTAssertEqual(merged.ssid, "Home")
        // 换网新网关（gatewayUpdatedAt 较新）胜过旧值，
        // 即使 fetchedAt 较旧。
        let newGateway = NetworkSnapshot(
            primaryRouter: "10.0.0.1",
            gatewayUpdatedAt: Date(timeIntervalSince1970: 300),
            fetchedAt: Date(timeIntervalSince1970: 50))
        XCTAssertEqual(
            NetworkInfoProvider.merged(
                local: old, shared: newGateway).primaryRouter,
            "10.0.0.1")
    }

    // MARK: 脚本 pattern 首个匹配 / 并行上限

    private func scriptRule(
        _ name: String, type: String = "http-request",
        pattern: String?, path: String? = nil,
        options: [String: String] = [:]
    ) -> ScriptRule {
        ScriptRule(name: name, type: type, pattern: pattern,
                   scriptPath: path, requiresBody: false,
                   cronExpression: nil, options: options,
                   raw: name)
    }

    func testFirstMatchingScriptSkipsInvalidPattern() {
        var profile = Profile()
        profile.scripts = [
            scriptRule("Bad", pattern: "(["),
            scriptRule("First", pattern: #"api\.example\.com"#),
            scriptRule("Second", pattern: #"example\.com"#),
        ]
        let engine = ScriptEngine(profile: profile)
        XCTAssertEqual(
            engine.matchingScripts(
                type: "HTTP-REQUEST",
                url: "https://api.example.com/v1").map(\.name),
            ["First"])
    }

    /// JSC 并行上限 2（进程全局）：4 个各等 400ms
    /// 的脚本分两批，总耗时显著大于单批。
    func testJSCParallelLimitTwo() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "orbit-parallel-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("s.js").path
        try "setTimeout(function(){ $done({}); }, 400);"
            .write(toFile: path, atomically: true,
                   encoding: .utf8)
        var profile = Profile()
        profile.scripts = (0..<4).map {
            scriptRule("S\($0)", type: "generic",
                       pattern: nil, path: path,
                       options: ["timeout": "10"])
        }
        // 两个引擎实例共享全局门（各持一门会 4 并行）。
        let engines = [ScriptEngine(profile: profile),
                       ScriptEngine(profile: profile)]
        let started = Date()
        await withTaskGroup(of: Void.self) { group in
            for (index, rule) in profile.scripts.enumerated() {
                let engine = engines[index % 2]
                group.addTask {
                    _ = await engine.runStandalone(rule: rule)
                }
            }
        }
        let elapsed = Date().timeIntervalSince(started)
        XCTAssertGreaterThan(elapsed, 0.65,
                             "4×400ms 应分两批（上限 2）")
        XCTAssertLessThan(elapsed, 5)
    }

    // MARK: DNS Rule EVALUATE

    private func dnsProfile(_ rules: String) -> Profile {
        SurgeParser.parse("""
        [DNS Server]
        secure = https://dns.example/dns-query
        backup = 1.1.1.1
        [DNS Rule]
        \(rules)
        [Rule]
        FINAL,DIRECT
        """).profile
    }

    func testDNSEvaluateAsyncRespondAndResponseCondition()
        async throws {
        let engine = DNSRuleEngine(profile: dnsProfile("""
        DOMAIN-SUFFIX,example.com,EVALUATE,server=secure,tag=main,timeout=3s,client-subnet=203.0.113.0/24
        IP-CIDR,203.0.113.0/24,RESPOND,response-tag=main
        FINAL,backup
        """))
        var calls: [(String, DNSExchangeOptions)] = []
        let query = try DNSPacket.makeQuery(
            id: 7, name: "www.example.com", type: 1)
        let payload = try DNSPacket.makeAddressResponse(
            query: query, ips: ["203.0.113.9"])
        let action = await engine.evaluateAsync(
            question: DNSRuleQuestion(
                name: "www.example.com", qtype: 1)
        ) { server, options in
            calls.append((server.name, options))
            return DNSEvaluatedResponse.summarize(
                payload: payload, upstream: "dns.example")
        }
        XCTAssertEqual(calls.count, 1)
        XCTAssertEqual(calls.first?.0, "secure")
        XCTAssertEqual(calls.first?.1.timeout, 3)
        XCTAssertEqual(calls.first?.1.clientSubnet,
                       "203.0.113.0/24")
        guard case .respond(let tag, let response) = action
        else {
            return XCTFail("应 RESPOND，实际 \(action)")
        }
        XCTAssertEqual(tag, "main")
        XCTAssertEqual(response?.payload, payload)
        XCTAssertEqual(response?.addresses, ["203.0.113.9"])
    }

    func testDNSRespondWithoutSavedContinuesAndEvaluateCap()
        async {
        // EVALUATE 失败（闭包 nil）-> RESPOND 无保存
        // 响应跳过，落 FINAL 服务器。
        let engine = DNSRuleEngine(profile: dnsProfile("""
        FINAL,EVALUATE,server=secure
        FINAL,RESPOND
        FINAL,backup
        """))
        let action = await engine.evaluateAsync(
            question: DNSRuleQuestion(
                name: "www.example.com", qtype: 1)
        ) { _, _ in nil }
        guard case .route(let server, _) = action else {
            return XCTFail("应落 backup，实际 \(action)")
        }
        XCTAssertEqual(server, "backup")

        // EVALUATE 次数有界：20 行只真查 16 次。
        let many = (0..<20).map { _ in
            "FINAL,EVALUATE,server=secure"
        }.joined(separator: "\n") + "\nFINAL,backup"
        let capped = DNSRuleEngine(profile: dnsProfile(many))
        var count = 0
        _ = await capped.evaluateAsync(
            question: DNSRuleQuestion(
                name: "www.example.com", qtype: 1)
        ) { _, _ in
            count += 1
            return DNSEvaluatedResponse(
                rcode: 0, addresses: [])
        }
        XCTAssertEqual(count,
                       DNSRuleEngine.maxEvaluatesPerQuery)
    }

    func testDNSPacketECSAndRewriteTTL() throws {
        let query = try DNSPacket.makeQuery(
            id: 1, name: "www.example.com", type: 1)
        let withECS = try XCTUnwrap(
            DNSPacket.applyingClientSubnet(
                query, subnet: "203.0.113.99/24"))
        // 解析不崩且含 ECS 选项码 8 与截断地址。
        XCTAssertNotNil(try? DNSPacket.parse(withECS))
        XCTAssertTrue(withECS.contains(203))
        // 替换 ECS 不叠加第二个 OPT。
        let replaced = try XCTUnwrap(
            DNSPacket.applyingClientSubnet(
                withECS, subnet: "198.51.100.0/24"))
        XCTAssertEqual(replaced.count, withECS.count)
        // 删除 ECS 后仍可解析。
        let stripped = try XCTUnwrap(
            DNSPacket.applyingClientSubnet(
                replaced, subnet: nil))
        XCTAssertNotNil(try? DNSPacket.parse(stripped))
        XCTAssertNil(DNSPacket.applyingClientSubnet(
            query, subnet: "not-an-ip/24"))
        XCTAssertNil(DNSPacket.applyingClientSubnet(
            query, subnet: "203.0.113.0/33"))

        let response = try DNSPacket.makeAddressResponse(
            query: query, ips: ["203.0.113.9"], ttl: 60)
        let rewritten = try XCTUnwrap(
            DNSPacket.rewritingTTL(response, ttl: 5))
        XCTAssertEqual(DNSPacket.minTTL(rewritten), 5)
    }

    // MARK: jq 剩余内置

    func testJQRemainingBuiltins() throws {
        func eval(_ program: String, _ json: String = "null")
            throws -> [String] {
            try JQEngine.evaluate(program: program,
                                  jsonText: json)
        }
        XCTAssertEqual(try eval("pow(2;3)"), ["8"])
        XCTAssertEqual(try eval("(8|log2)"), ["3"])
        XCTAssertEqual(try eval("hypot(3;4)"), ["5"])
        XCTAssertEqual(try eval("(3.7|trunc)"), ["3"])
        XCTAssertEqual(try eval("[1,3]|bsearch(2)"), ["-2"])
        XCTAssertEqual(try eval("[1,3]|bsearch(3)"), ["1"])
        XCTAssertEqual(
            try eval("{a:{b:1},c:2}|pick(.a.b,.d)"),
            [#"{"a":{"b":1},"d":null}"#])
        XCTAssertEqual(try eval("[1,2]|pick(.[0])"), ["[1]"])
        XCTAssertEqual(
            try eval("[[1,2],[3]]|combinations"),
            ["[1,3]", "[2,3]"])
        XCTAssertEqual(try eval("[1,2]|combinations(0)"),
                       ["[]"])
        XCTAssertEqual(try eval("[limit(3;repeat(9))]"),
                       ["[9,9,9]"])
        XCTAssertEqual(try eval("[while(.<3;.+1)]", "1"),
                       ["[1,2]"])
        XCTAssertEqual(try eval("until(.>3;.+1)", "1"),
                       ["4"])
        XCTAssertEqual(try eval("tojson", #""x""#),
                       [#""\"x\"""#])
        XCTAssertEqual(try eval("fromjson", #""[1,2]""#),
                       ["[1,2]"])
        XCTAssertEqual(try eval("$__loc__.file"),
                       [#""<top-level>""#])
        XCTAssertEqual(try eval("$ENV|type"), [#""object""#])
        XCTAssertEqual(try eval("try input catch ."),
                       [#""break""#])
        XCTAssertEqual(try eval("[inputs]"), ["[]"])
        XCTAssertEqual(try eval("input_filename"),
                       [#""<stdin>""#])
        XCTAssertEqual(try eval("(infinite|isinfinite)"),
                       ["true"])
        XCTAssertEqual(try eval("(nan|isnan)"), ["true"])
        XCTAssertEqual(try eval("nan"), ["null"])
        XCTAssertEqual(try eval("(1|frexp)"), ["[0.5,1]"])
        XCTAssertEqual(try eval("(1.5|modf)"), ["[0.5,1]"])
        XCTAssertEqual(try eval("fma(1;2;3)"), ["5"])
        XCTAssertEqual(try eval("ldexp(1;2)"), ["4"])
        // match 无 g 只首个、g 全部。
        XCTAssertEqual(
            try eval(#"[match("[0-9]")] "#, #""a1b2""#)
                .first?.contains(#""string":"1""#), true)
        XCTAssertEqual(
            try eval(#"[match("[0-9]";"g")]|length"#,
                     #""a1b2""#), ["2"])
        // split 标志 null；ascii 只动 ASCII。
        XCTAssertEqual(
            try eval(#"split("[0-9]";null)"#, #""a1b""#),
            [#"["a","b"]"#])
        XCTAssertEqual(
            try eval("ascii_downcase", #""AbC""#),
            [#""abc""#])
        // try/catch 消息不带前缀。
        XCTAssertEqual(try eval(#"try error("boom") catch ."#),
                       [#""boom""#])
    }

    // MARK: WebView 宿主（App 进程）

    func testWebViewHostRunsScript() async throws {
        try XCTSkipUnless(WebViewScriptHost.isAvailable,
                          "当前进程无 WKWebView")
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "orbit-webview-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let path = dir.appendingPathComponent("w.js").path
        try """
        console.log("hello-webview");
        $persistentStore.write("v1", "orbit-test-key");
        var readBack = $persistentStore.read("orbit-test-key");
        setTimeout(function() {
          $done({matched: readBack === "v1",
                 title: document.title || "panel"});
        }, 50);
        """.write(toFile: path, atomically: true,
                  encoding: .utf8)
        var profile = Profile()
        let rule = scriptRule(
            "WV", type: "generic", pattern: nil, path: path,
            options: ["engine": "webview", "timeout": "10"])
        profile.scripts = [rule]
        let engine = ScriptEngine(profile: profile)
        let result = await engine.runStandalone(rule: rule)
        XCTAssertNil(result.error)
        XCTAssertEqual(result.matched, true)
        XCTAssertTrue(result.logs.contains {
            $0.contains("hello-webview")
        })
        // 写回已落 App Group 存储。
        let defaults = UserDefaults(
            suiteName: SharedConfig.appGroup)
        XCTAssertEqual(
            defaults?.string(
                forKey: "scriptStore.orbit-test-key"), "v1")
        defaults?.removeObject(
            forKey: "scriptStore.orbit-test-key")
    }
}
