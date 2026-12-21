import XCTest
@testable import Orbit

// 第四期：URL Rewrite / Header Rewrite / MITM hostname 匹配（Core 纯逻辑）。
// MITM 证书与 TLS 终止在 Tunnel target，不在此测（需真机验证，见 MITM.swift）。

final class URLRewriteTests: XCTestCase {
    private func rule(_ pattern: String, _ replacement: String,
                      _ action: String) -> URLRewriteRule {
        URLRewriteRule(pattern: pattern, replacement: replacement, action: action,
                       raw: "\(pattern) \(replacement) \(action)")
    }

    func testRedirect302WithCapture() {
        let engine = URLRewriteEngine(rules: [
            rule(#"^https://example\.com/old/(.*)$"#, "https://example.com/new/$1", "302"),
        ])
        XCTAssertEqual(
            engine.decide(url: "https://example.com/old/a/b?x=1"),
            .redirect(statusCode: 302,
                      location: "https://example.com/new/a/b?x=1",
                      rule: #"^https://example\.com/old/(.*)$ https://example.com/new/$1 302"#))
    }

    func testRedirect307KeepsUnmatchedSuffix() {
        // 只替换命中段，未命中的路径后缀保留（Surge 语义）。
        let engine = URLRewriteEngine(rules: [
            rule(#"^http://example\.com"#, "https://example.com", "307"),
        ])
        let decision = engine.decide(url: "http://example.com/path?q=1")
        XCTAssertEqual(decision,
                       .redirect(statusCode: 307,
                                 location: "https://example.com/path?q=1",
                                 rule: #"^http://example\.com https://example.com 307"#))
        let response = decision.syntheticResponse()
        XCTAssertEqual(response?.statusCode, 307)
        XCTAssertEqual(response?.headers.first?.name, "Location")
        XCTAssertEqual(response?.headers.first?.value, "https://example.com/path?q=1")
    }

    func testMultipleCapturesAndDollarEscapes() {
        let engine = URLRewriteEngine(rules: [
            rule(#"^https://(\w+)\.example\.com/(\d+)$"#,
                 "https://example.com/$2/${1}/$$/$9", "302"),
        ])
        // $9 不存在展开为空串，$$ 为字面 $。
        XCTAssertEqual(
            engine.decide(url: "https://api.example.com/42"),
            .redirect(statusCode: 302,
                      location: "https://example.com/42/api/$/",
                      rule: #"^https://(\w+)\.example\.com/(\d+)$ https://example.com/$2/${1}/$$/$9 302"#))
    }

    func testRejectFamily() {
        let engine = URLRewriteEngine(rules: [
            rule(#"^https://ads\.example\.com/"#, "-", "reject"),
            rule(#"^https://track\.example\.com/"#, "-", "reject-200"),
            rule(#"^https://img\.example\.com/"#, "-", "reject-img"),
            rule(#"^https://api\.example\.com/ads"#, "-", "reject-dict"),
        ])
        let reject = engine.decide(url: "https://ads.example.com/banner.js")
        XCTAssertEqual(reject.syntheticResponse()?.statusCode, 404)
        XCTAssertEqual(reject.syntheticResponse()?.body.count, 0)

        let reject200 = engine.decide(url: "https://track.example.com/pixel")
        XCTAssertEqual(reject200.syntheticResponse()?.statusCode, 200)
        XCTAssertEqual(reject200.syntheticResponse()?.body.count, 0)

        let rejectImg = engine.decide(url: "https://img.example.com/ad.png")
        XCTAssertEqual(rejectImg.syntheticResponse()?.statusCode, 200)
        XCTAssertEqual(rejectImg.syntheticResponse()?.headers.first?.value, "image/gif")
        XCTAssertEqual(rejectImg.syntheticResponse()?.body.count, 42)   // 1×1 GIF

        let rejectDict = engine.decide(url: "https://api.example.com/ads/list")
        XCTAssertEqual(rejectDict.syntheticResponse()?.statusCode, 200)
        XCTAssertEqual(rejectDict.syntheticResponse()?.headers.first?.value,
                       "application/json")
        XCTAssertEqual(rejectDict.syntheticResponse()?.body, Data("{}".utf8))
    }

    func testFirstMatchWinsAndNoMatch() {
        let engine = URLRewriteEngine(rules: [
            rule(#"^https://example\.com/"#, "-", "reject"),
            rule(#"^https://example\.com/"#, "https://other.example.com/", "302"),
        ])
        XCTAssertEqual(engine.decide(url: "https://example.com/x"),
                       .reject(rule: #"^https://example\.com/ - reject"#))
        XCTAssertEqual(engine.decide(url: "https://unrelated.example.org/"), .noMatch)
        XCTAssertNil(URLRewriteDecision.noMatch.syntheticResponse())
    }

    func testInvalidRegexAndUnknownActionSkipped() {
        let engine = URLRewriteEngine(rules: [
            rule("([invalid", "-", "reject"),
            rule(#"^https://example\.com/"#, "-", "transparent"),   // 未知动作忽略
            rule(#"^https://example\.com/"#, "-", "reject-200"),
        ])
        XCTAssertEqual(engine.invalidRules.count, 1)
        XCTAssertEqual(engine.decide(url: "https://example.com/"),
                       .reject200(rule: #"^https://example\.com/ - reject-200"#))
    }

    func testSyntheticResponseSerialization() {
        let data = URLRewriteDecision
            .redirect(statusCode: 302, location: "https://example.com/", rule: "r")
            .syntheticResponse()!.serialized()
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertTrue(text.hasPrefix("HTTP/1.1 302 Found\r\n"))
        XCTAssertTrue(text.contains("Location: https://example.com/\r\n"))
        XCTAssertTrue(text.contains("Content-Length: 0\r\n"))
        XCTAssertTrue(text.hasSuffix("Connection: close\r\n\r\n"))
    }

    func testParserIntegration() {
        // 与 SurgeParser 契约对齐：[URL Rewrite] 行解析后可直接喂引擎。
        let text = """
        [URL Rewrite]
        ^https?://example\\.com/old https://example.com/new 302
        ^https?://ads\\.example\\.com/ - reject
        [Rule]
        FINAL,DIRECT
        """
        let profile = SurgeParser.parse(text).profile
        XCTAssertEqual(profile.urlRewrites.count, 2)
        let engine = URLRewriteEngine(rules: profile.urlRewrites)
        XCTAssertTrue(engine.decide(url: "http://example.com/old").isMatch)
        XCTAssertTrue(engine.decide(url: "https://ads.example.com/x").isMatch)
    }
}

final class HeaderRewriteTests: XCTestCase {
    private func rule(_ phase: String, _ pattern: String, _ operation: String,
                      _ name: String, _ value: String? = nil) -> HeaderRewriteRule {
        HeaderRewriteRule(phase: phase, pattern: pattern, operation: operation,
                          headerName: name, headerValue: value,
                          raw: "\(phase) \(pattern) \(operation) \(name) \(value ?? "")")
    }

    private func pairs(_ headers: [(name: String, value: String)]) -> [String] {
        headers.map { "\($0.name): \($0.value)" }
    }

    func testAddDelReplaceCaseInsensitive() {
        let engine = HeaderRewriteEngine(rules: [
            rule("http-request", #"^https://example\.com"#, "header-add", "X-Test", "1"),
            rule("http-request", #"^https://example\.com"#, "header-del", "cookie"),
            rule("http-request", #"^https://example\.com"#, "header-replace",
                 "user-agent", "Orbit"),
        ])
        let result = engine.apply(
            phase: .request, url: "https://example.com/",
            headers: [(name: "Host", value: "example.com"),
                      (name: "Cookie", value: "a=b"),
                      (name: "User-Agent", value: "Original"),
                      (name: "user-agent", value: "Duplicate")])
        // Cookie 被删；User-Agent 保留首个写法、值被替换、重复头被删；X-Test 追加。
        XCTAssertEqual(pairs(result),
                       ["Host: example.com", "User-Agent: Orbit", "X-Test: 1"])
    }

    func testReplaceNoopWhenAbsentAndAddAllowsDuplicate() {
        let engine = HeaderRewriteEngine(rules: [
            rule("http-response", #"."#, "header-replace", "X-Frame-Options", "DENY"),
            rule("http-response", #"."#, "header-add", "Set-Cookie", "a=1"),
        ])
        let result = engine.apply(
            phase: .response, url: "https://example.com/",
            headers: [(name: "Set-Cookie", value: "b=2")])
        // 手册：header-replace 不存在时不做任何事。
        XCTAssertEqual(pairs(result),
                       ["Set-Cookie: b=2", "Set-Cookie: a=1"])
    }

    func testPhaseAndURLFiltering() {
        let engine = HeaderRewriteEngine(rules: [
            rule("http-request", #"^https://api\.example\.com"#, "header-add", "X-A", "1"),
            rule("http-response", #"^https://api\.example\.com"#, "header-add", "X-B", "2"),
        ])
        XCTAssertTrue(engine.hasRules(phase: .request))
        XCTAssertTrue(engine.hasRules(phase: .response))
        // 阶段不符不应用。
        XCTAssertEqual(pairs(engine.apply(phase: .request,
                                          url: "https://api.example.com/",
                                          headers: [])),
                       ["X-A: 1"])
        // URL 不命中不应用。
        XCTAssertEqual(pairs(engine.apply(phase: .request,
                                          url: "https://other.example.com/",
                                          headers: [])),
                       [])
    }

    func testParserIntegration() {
        let text = """
        [Header Rewrite]
        http-request ^https?://example\\.com header-add X-Test hello world
        http-response ^https?://example\\.com header-del Set-Cookie
        [Rule]
        FINAL,DIRECT
        """
        let profile = SurgeParser.parse(text).profile
        XCTAssertEqual(profile.headerRewrites.count, 2)
        let engine = HeaderRewriteEngine(rules: profile.headerRewrites)
        let result = engine.apply(phase: .request, url: "https://example.com/",
                                  headers: [])
        XCTAssertEqual(pairs(result), ["X-Test: hello world"])
    }
}

final class MITMHostnameTests: XCTestCase {
    func testWildcardAndExact() {
        let patterns = ["*.example.com", "api.other.org"]
        XCTAssertTrue(MITMHostnameMatcher.matches(host: "www.example.com",
                                                  patterns: patterns))
        XCTAssertTrue(MITMHostnameMatcher.matches(host: "a.b.example.com",
                                                  patterns: patterns))
        XCTAssertFalse(MITMHostnameMatcher.matches(host: "example.com",
                                                   patterns: patterns))
        XCTAssertFalse(MITMHostnameMatcher.matches(host: "evil-example.com",
                                                   patterns: patterns))
        XCTAssertFalse(MITMHostnameMatcher.matches(host: "example.com.evil.org",
                                                   patterns: patterns))
        XCTAssertTrue(MITMHostnameMatcher.matches(host: "api.other.org",
                                                  patterns: patterns))
        XCTAssertFalse(MITMHostnameMatcher.matches(host: "www.other.org",
                                                   patterns: patterns))
    }

    func testExclusionFirstMatchOrder() {
        // 手册 Host List 按序首命中：排除项须写在包含项之前。
        XCTAssertTrue(MITMHostnameMatcher.matches(
            host: "api.example.com",
            patterns: ["*.example.com", "-api.example.com"]))
        XCTAssertFalse(MITMHostnameMatcher.matches(
            host: "api.example.com",
            patterns: ["-api.example.com", "*.example.com"]))
        XCTAssertFalse(MITMHostnameMatcher.matches(
            host: "a.internal.example.com",
            patterns: ["-*.internal.example.com", "*.example.com"]))
        XCTAssertTrue(MITMHostnameMatcher.matches(
            host: "www.example.com",
            patterns: ["*.example.com", "-api.example.com"]))
    }

    func testStarNormalizationAndPlaceholders() {
        XCTAssertTrue(MITMHostnameMatcher.matches(host: "anything.example.net",
                                                  patterns: ["*"]))
        XCTAssertFalse(MITMHostnameMatcher.matches(
            host: "bank.example.net", patterns: ["-bank.example.net", "*"]))
        // 大小写、端口、尾随点归一化；%APPEND% 占位符忽略。
        XCTAssertTrue(MITMHostnameMatcher.matches(
            host: "WWW.Example.COM:443", patterns: ["%APPEND%", "*.example.com"]))
        XCTAssertTrue(MITMHostnameMatcher.matches(
            host: "www.example.com.", patterns: ["*.example.com"]))
        XCTAssertFalse(MITMHostnameMatcher.matches(host: "www.example.com",
                                                   patterns: []))
        XCTAssertFalse(MITMHostnameMatcher.matches(host: "", patterns: ["*"]))
    }

    func testShouldInterceptRespectsEnabled() {
        var config = MITMConfig()
        config.hostnames = ["*.example.com"]
        XCTAssertFalse(MITMHostnameMatcher.shouldIntercept(
            host: "www.example.com", config: config))
        config.enabled = true
        XCTAssertTrue(MITMHostnameMatcher.shouldIntercept(
            host: "www.example.com", config: config))
    }

    func testParserIntegration() {
        let text = """
        [MITM]
        enable = true
        hostname = -api.example.com, *.example.com
        [Rule]
        FINAL,DIRECT
        """
        let profile = SurgeParser.parse(text).profile
        XCTAssertTrue(MITMHostnameMatcher.shouldIntercept(
            host: "www.example.com", config: profile.mitm))
        XCTAssertFalse(MITMHostnameMatcher.shouldIntercept(
            host: "api.example.com", config: profile.mitm))
    }
}

/// URL Rewrite {{{GATEWAY_ADDRESS}}} 占位（手册）。
final class GatewayPlaceholderTests: XCTestCase {
    func testGatewayPlaceholderExpanded() {
        let engine = URLRewriteEngine(rules: [
            URLRewriteRule(
                pattern: #"^http://router\.local/(.*)$"#,
                replacement: "http://{{{GATEWAY_ADDRESS}}}/$1",
                action: "302", raw: "gw"),
        ])
        XCTAssertEqual(
            engine.decide(url: "http://router.local/admin",
                          gatewayAddress: "192.168.1.1"),
            .redirect(statusCode: 302,
                      location: "http://192.168.1.1/admin",
                      rule: "gw"))
    }

    func testGatewayPlaceholderKeptWhenUnknown() {
        XCTAssertEqual(
            URLRewriteEngine.expandGatewayPlaceholder(
                "http://{{{GATEWAY_ADDRESS}}}/",
                gatewayAddress: nil),
            "http://{{{GATEWAY_ADDRESS}}}/")
        XCTAssertEqual(
            URLRewriteEngine.expandGatewayPlaceholder(
                "http://example.com/",
                gatewayAddress: "192.168.1.1"),
            "http://example.com/")
    }
}
