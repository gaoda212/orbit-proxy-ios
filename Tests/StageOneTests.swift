import XCTest
@testable import Orbit

// 阶段一：健壮性缺口 / 占位规则 / ca-p12 配置校验 / 脚本 pattern /
// 经代理 HTTP 测速模式逻辑 / 订阅导入生成合并 的纯逻辑测试。
// 网络路径（DNS TCP 重查、HTTP 测速建连、p12 真导入）需真机/外网，
// 不在此测；可测的帧编解码、模式选择、状态码解析在此覆盖。

final class ConfigValidationStageOneTests: XCTestCase {
    func testCrossNameConflictReported() {
        let r = SurgeParser.parse("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Proxy Group]
        HK = select, HK, DIRECT
        [Rule]
        FINAL,HK
        """)
        XCTAssertTrue(r.issues.contains {
            $0.level == .error && $0.message.contains("冲突")
        })
    }

    func testReservedNameReported() {
        let r = SurgeParser.parse("""
        [Proxy]
        DIRECT = socks5, hk.example.com, 1080
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(r.issues.contains {
            $0.level == .error && $0.message.contains("保留")
        })
    }

    func testGroupCycleReported() {
        let r = SurgeParser.parse("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Proxy Group]
        A = select, B, HK
        B = select, A, HK
        [Rule]
        FINAL,A
        """)
        XCTAssertTrue(r.issues.contains {
            $0.level == .error && $0.message.contains("环引用")
                && $0.message.contains("A -> B -> A")
        }, "\(r.issues)")
    }

    func testGroupSelfCycleReported() {
        let r = SurgeParser.parse("""
        [Proxy Group]
        A = select, A, DIRECT
        [Rule]
        FINAL,A
        """)
        XCTAssertTrue(r.issues.contains { $0.message.contains("环引用") })
    }

    func testDuplicateScriptNameReported() {
        let r = SurgeParser.parse("""
        [Script]
        S = type=generic, script-path=https://example.com/a.js
        S = type=generic, script-path=https://example.com/b.js
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(r.issues.contains {
            $0.level == .error && $0.message.contains("脚本名重复")
        })
    }

    func testProcessNameWarnedNeverMatches() {
        let r = SurgeParser.parse("""
        [Rule]
        PROCESS-NAME,WeChat,DIRECT
        FINAL,DIRECT
        """)
        XCTAssertTrue(r.issues.contains {
            $0.level == .warning && $0.message.contains("PROCESS-NAME")
                && $0.message.contains("永不命中")
        })
        let engine = RuleEngine(profile: r.profile)
        XCTAssertEqual(engine.matchPolicy(host: "example.com"), "DIRECT")
        XCTAssertEqual(engine.matchedRule(host: "example.com")?.type, "FINAL")
    }

    func testMITMPassphraseWithoutP12Warned() {
        let r = SurgeParser.parse("""
        [MITM]
        enable = true
        hostname = *.example.com
        ca-passphrase = secret
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(r.issues.contains {
            $0.message.contains("ca-passphrase") && $0.message.contains("ca-p12")
        })
    }
}

final class UserAgentURLRegexRuleTests: XCTestCase {
    private func engine() -> RuleEngine {
        let r = SurgeParser.parse("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Rule]
        USER-AGENT,*MicroMessenger*,HK
        URL-REGEX,"^https?://example\\.com/a{1,3}$",HK
        FINAL,DIRECT
        """)
        XCTAssertFalse(r.hasErrors, "\(r.issues)")
        return RuleEngine(profile: r.profile)
    }

    func testUserAgentWildcardMatch() {
        let e = engine()
        let ctx = RuleMatchContext(
            userAgent: "Mozilla/5.0 MicroMessenger/8.0")
        XCTAssertEqual(e.matchPolicy(host: "example.com", context: ctx), "HK")
        let other = RuleMatchContext(userAgent: "Mozilla/5.0 Safari")
        XCTAssertEqual(e.matchPolicy(host: "example.com", context: other),
                       "DIRECT")
        // 无 UA 上下文（UDP/DNS/TUN 路径）不命中。
        XCTAssertEqual(e.matchPolicy(host: "example.com"), "DIRECT")
    }

    func testURLRegexQuotedCommaPattern() {
        let e = engine()
        let ctx = RuleMatchContext(url: "http://example.com/aa")
        XCTAssertEqual(e.matchPolicy(host: "example.com", context: ctx), "HK")
        let miss = RuleMatchContext(url: "http://example.com/bbbb")
        XCTAssertEqual(e.matchPolicy(host: "example.com", context: miss),
                       "DIRECT")
        // CONNECT 无 URL 不命中。
        XCTAssertEqual(e.matchPolicy(host: "example.com"), "DIRECT")
    }

    func testWildcardMatch() {
        XCTAssertTrue(RuleEngine.wildcardMatch(pattern: "*a?c*",
                                               value: "xabcY"))
        XCTAssertFalse(RuleEngine.wildcardMatch(pattern: "a?c",
                                                value: "xabc"))
        XCTAssertTrue(RuleEngine.wildcardMatch(pattern: "abc", value: "ABC"))
    }
}

final class RegexSafetyTests: XCTestCase {
    func testNestedQuantifierRejected() {
        XCTAssertFalse(RegexSafety.isSafe(pattern: "(a+)+$"))
        XCTAssertFalse(RegexSafety.isSafe(pattern: "(.*)*"))
        XCTAssertFalse(RegexSafety.isSafe(pattern: "([a-z]+)*$"))
        XCTAssertFalse(RegexSafety.isSafe(pattern: "((a)+)+"))
    }

    func testNormalPatternsAccepted() {
        XCTAssertTrue(RegexSafety.isSafe(pattern: "^https?://example\\.com/.*$"))
        XCTAssertTrue(RegexSafety.isSafe(pattern: "(ab|cd)+"))
        XCTAssertTrue(RegexSafety.isSafe(pattern: "^https://x/{1,3}$"))
        XCTAssertTrue(RegexSafety.isSafe(pattern: "(?:foo|bar)"))
    }

    func testTooLongRejected() {
        let long = String(repeating: "a", count: 600)
        XCTAssertFalse(RegexSafety.isSafe(pattern: long))
    }

    func testRewriteEngineSkipsUnsafe() {
        let engine = URLRewriteEngine(rules: [
            URLRewriteRule(pattern: "(a+)+$", replacement: "-",
                           action: "reject", raw: "bad"),
        ])
        XCTAssertEqual(engine.invalidRules, ["bad"])
        XCTAssertEqual(engine.decide(url: "http://example.com/aaa"),
                       .noMatch)
    }
}

final class ScriptPatternCommaTests: XCTestCase {
    func testQuotedPatternWithComma() {
        let r = SurgeParser.parse("""
        [Script]
        S = type=http-request, pattern="^https://example.com/a{1,3}$", script-path=https://example.com/a.js
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(r.profile.scripts.first?.pattern,
                       "^https://example.com/a{1,3}$")
        XCTAssertEqual(r.profile.scripts.first?.scriptPath,
                       "https://example.com/a.js")
    }

    func testUnquotedPatternWithCommaMerged() {
        let r = SurgeParser.parse("""
        [Script]
        S = type=http-request, pattern=^https://example.com/?a=1,b=2, script-path=https://example.com/a.js, requires-body=true
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(r.profile.scripts.first?.pattern,
                       "^https://example.com/?a=1,b=2")
        XCTAssertEqual(r.profile.scripts.first?.scriptPath,
                       "https://example.com/a.js")
        XCTAssertEqual(r.profile.scripts.first?.requiresBody, true)
    }

    func testCronQuotedStillWorks() {
        let r = SurgeParser.parse("""
        [Script]
        D = type=cron, cronexp="0 8 * * *", script-path=https://example.com/b.js
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(r.profile.scripts.first?.cronExpression, "0 8 * * *")
    }
}

final class DNSTCPFramingTests: XCTestCase {
    func testTruncatedDetection() throws {
        let query = try DNSPacket.makeQuery(id: 0x1234,
                                            name: "example.com",
                                            type: DNSRecordType.a)
        XCTAssertFalse(DNSPacket.isTruncated(query))
        var truncated = query
        truncated[truncated.startIndex + 2] |= 0x02
        XCTAssertTrue(DNSPacket.isTruncated(truncated))
    }

    func testTCPFramingRoundTrip() throws {
        let query = try DNSPacket.makeQuery(id: 1, name: "a.example.com",
                                            type: DNSRecordType.txt)
        let framed = DNSPacket.tcpFramed(query)
        XCTAssertEqual(framed.count, query.count + 2)
        // 不足一帧返回 nil。
        XCTAssertNil(DNSPacket.extractTCPMessage(
            from: Data(framed.prefix(framed.count - 1))))
        let extracted = DNSPacket.extractTCPMessage(from: framed)
        XCTAssertEqual(extracted?.message, query)
        XCTAssertEqual(extracted?.consumed, framed.count)
    }
}

final class LatencyModeLogicTests: XCTestCase {
    func testResolveTestURL() {
        XCTAssertEqual(LatencyTester.resolveTestURL(groupURL: nil),
                       LatencyTester.defaultTestURL)
        XCTAssertEqual(LatencyTester.resolveTestURL(groupURL: "  "),
                       LatencyTester.defaultTestURL)
        XCTAssertEqual(
            LatencyTester.resolveTestURL(
                groupURL: "http://example.com/generate_204"),
            "http://example.com/generate_204")
        XCTAssertEqual(LatencyTester.resolveTestURL(groupURL: "not a url"),
                       LatencyTester.defaultTestURL)
    }

    func testBatchSizeByMode() {
        XCTAssertEqual(LatencyTester.batchSize(mode: .tcp), 16)
        XCTAssertEqual(LatencyTester.batchSize(mode: .http), 8)
    }

    func testParseHTTPStatus() {
        XCTAssertEqual(LatencyTester.parseHTTPStatus(
            head: Data("HTTP/1.1 204 No Content\r\n\r\n".utf8)), 204)
        XCTAssertEqual(LatencyTester.parseHTTPStatus(
            head: Data("HTTP/1.0 302 Found\r\nLocation: x\r\n\r\n".utf8)),
            302)
        XCTAssertNil(LatencyTester.parseHTTPStatus(
            head: Data("garbage\r\n\r\n".utf8)))
    }

    func testHTTPModeRejectNodeFails() async {
        let ms = await LatencyTester.test(node: .reject, timeout: 1,
                                          mode: .http)
        XCTAssertNil(ms)
    }

    func testHTTPModeHTTPSViaProxyFailsFast() async {
        // https 测试地址经代理无法再套 TLS：明确失败而非假装。
        let node = ProxyNode(name: "HK", kind: .socks5,
                             host: "hk.example.com", port: 1080)
        let ms = await LatencyTester.test(
            node: node, timeout: 1, mode: .http,
            testURL: "https://example.com/generate_204")
        XCTAssertNil(ms)
    }
}

final class SubscriptionImportTests: XCTestCase {
    private var nodes: [ProxyNode] {
        [
            ProxyNode(name: "HK", kind: .ss, host: "hk.example.com",
                      port: 8388, password: "pw",
                      options: ["encrypt-method": "aes-256-gcm"]),
            ProxyNode(name: "JP", kind: .trojan, host: "jp.example.com",
                      port: 443, password: "pw2",
                      options: ["sni": "jp.example.com"]),
        ]
    }

    func testSurgeLineRoundTrip() {
        for node in nodes {
            let line = SubscriptionImport.surgeLine(for: node)
            let parsed = SurgeParser.parse("[Proxy]\n" + line)
            XCTAssertEqual(parsed.profile.proxies.first, node, line)
        }
    }

    func testMakeProfileTextParses() {
        let text = SubscriptionImport.makeProfileText(
            nodes: nodes, subscriptionURL: "https://example.com/sub")
        let r = SurgeParser.parse(text)
        XCTAssertFalse(r.hasErrors, "\(r.issues)")
        XCTAssertEqual(r.profile.proxies.count, 2)
        XCTAssertEqual(r.profile.group(named: "Subscription")?.policyPath,
                       "https://example.com/sub")
        XCTAssertEqual(r.profile.group(named: "Auto")?.kind, .urlTest)
    }

    func testMergeProfileTextRenamesAndInserts() {
        let existing = """
        [Proxy]
        HK = socks5, old.example.com, 1080

        [Proxy Group]
        Proxy = select, HK, DIRECT

        [Rule]
        FINAL,Proxy
        """
        let result = SubscriptionImport.mergeProfileText(
            existing: existing, nodes: nodes,
            subscriptionURL: "https://example.com/sub")
        let r = SurgeParser.parse(result.text)
        XCTAssertFalse(r.hasErrors, "\(r.issues)")
        // 同名 HK 自动改名，旧节点保留。
        XCTAssertNotNil(r.profile.proxy(named: "HK"))
        XCTAssertNotNil(r.profile.proxy(named: "HK 2"))
        XCTAssertNotNil(r.profile.proxy(named: "JP"))
        XCTAssertEqual(r.profile.group(named: result.groupName)?.members,
                       ["HK 2", "JP", "DIRECT"])
        // 现有规则未被改动。
        XCTAssertEqual(r.profile.rules.first?.policy, "Proxy")
    }
}

final class ScriptWatchdogQueueTests: XCTestCase {
    /// 看门狗不含排队时间：慢脚本占队列 600ms，后排脚本 timeout
    /// 只有 200ms，但开始执行后立即完成，应成功而非超时。
    func testWatchdogExcludesQueueTime() async throws {
        let dir = FileManager.default.temporaryDirectory
        let slowFile = dir.appendingPathComponent(
            "slow-\(UUID().uuidString).js")
        let fastFile = dir.appendingPathComponent(
            "fast-\(UUID().uuidString).js")
        try "var end = Date.now() + 600; while (Date.now() < end) {} $done({});"
            .write(to: slowFile, atomically: true, encoding: .utf8)
        try "$done({headers: {\"X-Fast\": \"1\"}});"
            .write(to: fastFile, atomically: true, encoding: .utf8)
        var profile = Profile()
        profile.scripts = [
            ScriptRule(name: "Slow", type: "http-request",
                       pattern: "slow.example.com",
                       scriptPath: slowFile.path, requiresBody: false,
                       cronExpression: nil,
                       options: ["timeout": "5"], raw: "Slow"),
            ScriptRule(name: "Fast", type: "http-request",
                       pattern: "fast.example.com",
                       scriptPath: fastFile.path, requiresBody: false,
                       cronExpression: nil,
                       options: ["timeout": "0.2"], raw: "Fast"),
        ]
        let engine = ScriptEngine(profile: profile)
        engine.logHandler = { _ in }
        async let slow = engine.processRequest(
            ScriptHTTPRequest(url: "https://slow.example.com/"))
        // 确保慢脚本先入队占住串行队列。
        try await Task.sleep(nanoseconds: 100_000_000)
        let fast = await engine.processRequest(
            ScriptHTTPRequest(url: "https://fast.example.com/"))
        _ = await slow
        XCTAssertTrue(fast.errors.isEmpty, "\(fast.errors)")
        XCTAssertEqual(fast.request.headers["X-Fast"], "1")
    }
}

final class GeoIPStatusStageOneTests: XCTestCase {
    func testLoadCachedNoCacheRecordsStatus() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("geoip-test-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        var profile = Profile()
        profile.general["geoip-db-url"] =
            "https://example.com/country.mmdb"
        // 关内置库：CI 打包了内置数据时默认会回退内置库，
        // 本测试只验证无缓存状态记录。
        let store = GeoIPStore(useBundledDatabase: false)
        XCTAssertNil(store.loadCached(profile: profile, directory: dir))
        // 无缓存不静默：状态明确记录，且不含完整 URL。
        XCTAssertNotNil(store.lastStatus)
        XCTAssertTrue(store.lastStatus?.contains("example.com") == true)
        XCTAssertFalse(store.lastStatus?.contains("country.mmdb") == true)
    }
}
