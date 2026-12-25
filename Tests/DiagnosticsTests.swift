import XCTest
@testable import Orbit

// 诊断子任务 A：出站三模式 / 规则行号 / 订阅用量 / 图表窗口 /
// 连接聚合的纯函数测试（对应 Core/OutboundMode.swift、
// Core/SubscriptionUsage.swift、App/DiagnosticsViews.swift 的
// TrafficChartSeries 与 ConnectionStats）。

final class OutboundModeTests: XCTestCase {

    func testRawValuesMatchLegacyStrings() {
        // 与 SharedConfig / RuleEngine / 脚本既有字符串逐字一致，
        // 已存数据无需迁移。
        XCTAssertEqual(OutboundMode.rule.rawValue, "rule")
        XCTAssertEqual(OutboundMode.direct.rawValue, "direct")
        XCTAssertEqual(OutboundMode.globalProxy.rawValue, "global-proxy")
        XCTAssertEqual(OutboundMode.allCases.count, 3)
    }

    func testParsingAliasesAndCase() {
        XCTAssertEqual(OutboundMode(parsing: "rule"), .rule)
        XCTAssertEqual(OutboundMode(parsing: " RULES "), .rule)
        XCTAssertEqual(OutboundMode(parsing: "rule-based"), .rule)
        XCTAssertEqual(OutboundMode(parsing: "Direct"), .direct)
        XCTAssertEqual(OutboundMode(parsing: "global-proxy"), .globalProxy)
        XCTAssertEqual(OutboundMode(parsing: "global_proxy"), .globalProxy)
        XCTAssertEqual(OutboundMode(parsing: "global"), .globalProxy)
        XCTAssertNil(OutboundMode(parsing: "banana"))
        XCTAssertNil(OutboundMode(parsing: ""))
    }

    func testNormalizedFallsBackToRule() {
        XCTAssertEqual(OutboundMode.normalized(nil), .rule)
        XCTAssertEqual(OutboundMode.normalized(""), .rule)
        XCTAssertEqual(OutboundMode.normalized("unknown"), .rule)
        XCTAssertEqual(OutboundMode.normalized("direct"), .direct)
    }

    func testDisplayNamesAndBypass() {
        XCTAssertEqual(OutboundMode.rule.displayName, "按规则")
        XCTAssertEqual(OutboundMode.direct.displayName, "全部直连")
        XCTAssertEqual(OutboundMode.globalProxy.displayName, "全局代理")
        XCTAssertFalse(OutboundMode.rule.bypassesRules)
        XCTAssertTrue(OutboundMode.direct.bypassesRules)
        XCTAssertTrue(OutboundMode.globalProxy.bypassesRules)
    }
}

final class OutboundModeDeciderTests: XCTestCase {

    private func profile() -> Profile {
        var profile = Profile()
        profile.proxies = [ProxyNode(name: "HK", kind: .socks5,
                                     host: "hk.example.com", port: 1080)]
        profile.groups = [
            ProxyGroup(name: "Proxy", kind: .select, members: ["HK"]),
            ProxyGroup(name: "Auto", kind: .urlTest, members: ["HK"]),
        ]
        profile.rules = [
            Rule(type: "DOMAIN-SUFFIX", value: "google.com",
                 policy: "Proxy", raw: "DOMAIN-SUFFIX,google.com,Proxy"),
            Rule(type: "DOMAIN-SUFFIX", value: "ads.example.org",
                 policy: "REJECT",
                 raw: "DOMAIN-SUFFIX,ads.example.org,REJECT"),
            Rule(type: "FINAL", value: "", policy: "Proxy",
                 raw: "FINAL,Proxy"),
        ]
        return profile
    }

    func testRuleModeUsesMatchedRule() {
        let decision = OutboundModeDecider.decide(
            mode: .rule, profile: profile(), matchedRuleIndex: 1)
        XCTAssertEqual(decision.policy, "REJECT")
        XCTAssertEqual(decision.ruleLabel,
                       "DOMAIN-SUFFIX,ads.example.org,REJECT")
        XCTAssertEqual(decision.ruleIndex, 1)
        XCTAssertEqual(decision.ruleNumber, 2)
        XCTAssertFalse(decision.isForcedByMode)
    }

    func testRuleModeNoMatchFallsBackDirect() {
        let decision = OutboundModeDecider.decide(
            mode: .rule, profile: profile(), matchedRuleIndex: nil)
        XCTAssertEqual(decision.policy, "DIRECT")
        XCTAssertEqual(decision.ruleLabel, "FINAL,DIRECT")
        XCTAssertNil(decision.ruleIndex)
    }

    func testRuleModeOutOfBoundsIndexFallsBackDirect() {
        let decision = OutboundModeDecider.decide(
            mode: .rule, profile: profile(), matchedRuleIndex: 99)
        XCTAssertEqual(decision.policy, "DIRECT")
        XCTAssertNil(decision.ruleIndex)
    }

    func testDirectModeIgnoresRules() {
        // 即使命中 REJECT 规则，直连模式也全部直连。
        let decision = OutboundModeDecider.decide(
            mode: .direct, profile: profile(), matchedRuleIndex: 1)
        XCTAssertEqual(decision.policy, "DIRECT")
        XCTAssertEqual(decision.ruleLabel, "OUTBOUND-DIRECT")
        XCTAssertNil(decision.ruleIndex)
        XCTAssertTrue(decision.isForcedByMode)
    }

    func testGlobalModeUsesFirstSelectGroup() {
        let decision = OutboundModeDecider.decide(
            mode: .globalProxy, profile: profile(), matchedRuleIndex: 1)
        XCTAssertEqual(decision.policy, "Proxy")
        XCTAssertEqual(decision.ruleLabel, "OUTBOUND-GLOBAL-PROXY")
        XCTAssertTrue(decision.isForcedByMode)
    }

    func testGlobalPolicyFallbacks() {
        // 无 select 组：退到最后一条 FINAL 的策略。
        var noSelect = Profile()
        noSelect.groups = [ProxyGroup(name: "Auto", kind: .urlTest,
                                      members: ["HK"])]
        noSelect.rules = [
            Rule(type: "FINAL", value: "", policy: "HK",
                 raw: "FINAL,HK"),
        ]
        XCTAssertEqual(OutboundModeDecider.globalPolicy(profile: noSelect),
                       "HK")
        // 无 select、无 FINAL：DIRECT。
        XCTAssertEqual(
            OutboundModeDecider.globalPolicy(profile: Profile()),
            "DIRECT")
    }

    func testGlobalSkipsDirectSelectGroup() {
        // 首组默认 DIRECT、次组有节点：全局目标跳过
        // 首组，不再预计出口 DIRECT。
        var profile = Profile()
        profile.proxies = [ProxyNode(name: "HK", kind: .socks5,
                                     host: "hk.example.com",
                                     port: 1080)]
        profile.groups = [
            ProxyGroup(name: "DirectFirst", kind: .select,
                       members: ["DIRECT", "HK"],
                       selected: "DIRECT"),
            ProxyGroup(name: "Proxy", kind: .select,
                       members: ["HK", "DIRECT"],
                       selected: "HK"),
        ]
        // DirectFirst 组内有 HK，默认 DIRECT 被修复
        // 为 HK，故它本身即为可用全局目标。
        XCTAssertEqual(
            OutboundModeDecider.globalPolicy(profile: profile),
            "DirectFirst")
        XCTAssertEqual(
            OutboundModeDecider.resolvedLeafName(
                policy: "DirectFirst", profile: profile),
            "HK")
        // 显式点选 DIRECT 时该组叶子为 DIRECT，
        // 全局目标跳到 Proxy 组。
        XCTAssertEqual(
            OutboundModeDecider.globalPolicy(
                profile: profile,
                selections: ["DirectFirst": "DIRECT"],
                explicitGroups: ["DirectFirst"]),
            "Proxy")
    }

    func testRepairedSelectionsFixesDefaultDirect() {
        var profile = Profile()
        profile.proxies = [ProxyNode(name: "HK", kind: .socks5,
                                     host: "hk.example.com",
                                     port: 1080)]
        profile.groups = [
            ProxyGroup(name: "Proxy", kind: .select,
                       members: ["DIRECT", "HK"],
                       selected: "DIRECT"),
        ]
        // 无记录（默认）与记录=默认都修复为 HK。
        XCTAssertEqual(
            OutboundModeDecider.repairedSelections(
                profile: profile, selections: [:])["Proxy"],
            "HK")
        XCTAssertEqual(
            OutboundModeDecider.repairedSelections(
                profile: profile,
                selections: ["Proxy": "DIRECT"])["Proxy"],
            "HK")
        // 显式点选 DIRECT 不修复。
        XCTAssertEqual(
            OutboundModeDecider.repairedSelections(
                profile: profile,
                selections: ["Proxy": "DIRECT"],
                explicitGroups: ["Proxy"])["Proxy"],
            "DIRECT")
    }

    func testDecideByMatchedRule() {
        let profile = profile()
        let decision = OutboundModeDecider.decide(
            mode: .rule, profile: profile,
            matchedRule: profile.rules[0])
        XCTAssertEqual(decision.policy, "Proxy")
        XCTAssertEqual(decision.ruleIndex, 0)
        let none = OutboundModeDecider.decide(
            mode: .rule, profile: profile, matchedRule: nil)
        XCTAssertEqual(none.policy, "DIRECT")
    }

    func testEffectivePolicy() {
        let profile = profile()
        XCTAssertEqual(OutboundModeDecider.effectivePolicy(
            mode: .rule, rulePolicy: "REJECT", profile: profile),
            "REJECT")
        XCTAssertEqual(OutboundModeDecider.effectivePolicy(
            mode: .direct, rulePolicy: "REJECT", profile: profile),
            "DIRECT")
        XCTAssertEqual(OutboundModeDecider.effectivePolicy(
            mode: .globalProxy, rulePolicy: "REJECT", profile: profile),
            "Proxy")
    }
}

final class RuleHitLocatorTests: XCTestCase {

    // 行号：1 [General] / 2 loglevel / 3 [Proxy] / 4 HK /
    // 5 [Rule] / 6 注释 / 7 google / 8 ads / 9 google(重复) /
    // 10 FINAL / 11 [MITM] / 12 hostname
    private let text = """
    [General]
    loglevel = notify
    [Proxy]
    HK = socks5, hk.example.com, 1080
    [Rule]
    # 注释行不算规则
    DOMAIN-SUFFIX,google.com,Proxy
    DOMAIN-SUFFIX,ads.example.org,REJECT
    DOMAIN-SUFFIX,google.com,Proxy
    FINAL,Proxy
    [MITM]
    hostname = *.example.com
    """

    private var rules: [Rule] {
        [
            Rule(type: "DOMAIN-SUFFIX", value: "google.com",
                 policy: "Proxy", raw: "DOMAIN-SUFFIX,google.com,Proxy"),
            Rule(type: "DOMAIN-SUFFIX", value: "ads.example.org",
                 policy: "REJECT",
                 raw: "DOMAIN-SUFFIX,ads.example.org,REJECT"),
            Rule(type: "DOMAIN-SUFFIX", value: "google.com",
                 policy: "Proxy", raw: "DOMAIN-SUFFIX,google.com,Proxy"),
            Rule(type: "FINAL", value: "", policy: "Proxy",
                 raw: "FINAL,Proxy"),
        ]
    }

    func testExactLineNumbers() {
        XCTAssertEqual(RuleHitLocator.lineNumber(
            ruleRaw: "DOMAIN-SUFFIX,ads.example.org,REJECT",
            inProfileText: text), 8)
        XCTAssertEqual(RuleHitLocator.lineNumber(
            ruleRaw: "FINAL,Proxy", inProfileText: text), 10)
    }

    func testDuplicateRulesUseOccurrence() {
        XCTAssertEqual(RuleHitLocator.lineNumber(
            forRuleAt: 0, rules: rules, profileText: text), 7)
        XCTAssertEqual(RuleHitLocator.lineNumber(
            forRuleAt: 2, rules: rules, profileText: text), 9)
        XCTAssertNil(RuleHitLocator.lineNumber(
            ruleRaw: "DOMAIN-SUFFIX,google.com,Proxy", occurrence: 2,
            inProfileText: text))
    }

    func testOnlyRuleSectionSearched() {
        // [Proxy] 段的同名行不算规则行。
        XCTAssertNil(RuleHitLocator.lineNumber(
            ruleRaw: "HK = socks5, hk.example.com, 1080",
            inProfileText: text))
        XCTAssertNil(RuleHitLocator.lineNumber(
            ruleRaw: "hostname = *.example.com", inProfileText: text))
    }

    func testFoldedMatchWhenWhitespaceDiffers() {
        XCTAssertEqual(RuleHitLocator.lineNumber(
            ruleRaw: "DOMAIN-SUFFIX, google.com, Proxy",
            inProfileText: text), 7)
    }

    func testModeLabelsAndUnknownRulesHaveNoLine() {
        XCTAssertNil(RuleHitLocator.lineNumber(
            ruleLabel: "OUTBOUND-DIRECT", rules: rules,
            profileText: text))
        XCTAssertNil(RuleHitLocator.lineNumber(
            ruleLabel: "OUTBOUND-GLOBAL-PROXY", rules: rules,
            profileText: text))
        // 规则集展开的规则不在 rules 里：行号未知，不编造。
        XCTAssertNil(RuleHitLocator.lineNumber(
            ruleLabel: "RULE-SET,https://example.com/list,Proxy",
            rules: rules, profileText: text))
        XCTAssertEqual(RuleHitLocator.lineNumber(
            ruleLabel: "FINAL,Proxy", rules: rules, profileText: text),
            10)
    }

    func testOutOfBoundsAndEmpty() {
        XCTAssertNil(RuleHitLocator.lineNumber(
            forRuleAt: 99, rules: rules, profileText: text))
        XCTAssertNil(RuleHitLocator.lineNumber(
            ruleRaw: "  ", inProfileText: text))
        XCTAssertNil(RuleHitLocator.lineNumber(
            ruleRaw: "FINAL,Proxy", inProfileText: ""))
    }
}

final class SubscriptionUsageTests: XCTestCase {

    func testParseStandardHeader() {
        let usage = SubscriptionUsage.parse(
            headerValue: "upload=123456; download=789012; "
                + "total=107374182400; expire=1735689600")
        XCTAssertEqual(usage?.upload, 123456)
        XCTAssertEqual(usage?.download, 789012)
        XCTAssertEqual(usage?.total, 107374182400)
        XCTAssertEqual(usage?.expire,
                       Date(timeIntervalSince1970: 1735689600))
        XCTAssertEqual(usage?.usedBytes, 123456 + 789012)
    }

    func testParseToleratesCommasQuotesAndCase() {
        let usage = SubscriptionUsage.parse(
            headerValue: "Upload=\"100\", DOWNLOAD=200, "
                + "Total=1000, Expire=1735689600, plan=pro")
        XCTAssertEqual(usage?.upload, 100)
        XCTAssertEqual(usage?.download, 200)
        XCTAssertEqual(usage?.total, 1000)
        XCTAssertNotNil(usage?.expire)
    }

    func testParseInvalidFieldsDroppedNotWholeHeader() {
        let usage = SubscriptionUsage.parse(
            headerValue: "upload=abc; download=-5; total=1000")
        XCTAssertNil(usage?.upload)
        XCTAssertNil(usage?.download)
        XCTAssertEqual(usage?.total, 1000)
    }

    func testParseTotalZeroMeansUnlimited() {
        let usage = SubscriptionUsage.parse(
            headerValue: "upload=10; download=20; total=0")
        XCTAssertNotNil(usage)
        XCTAssertNil(usage?.total)
        XCTAssertNil(usage?.usedFraction)
        XCTAssertNil(usage?.remainingBytes)
        XCTAssertEqual(usage?.usageLevel, .unknown)
        XCTAssertFalse(usage?.isExhausted ?? true)
    }

    func testParseExpireMillisecondsAndISO() {
        let ms = SubscriptionUsage.parse(
            headerValue: "expire=1735689600000")
        XCTAssertEqual(ms?.expire,
                       Date(timeIntervalSince1970: 1735689600))
        let iso = SubscriptionUsage.parse(
            headerValue: "expire=2025-01-01T00:00:00Z")
        XCTAssertEqual(iso?.expire,
                       Date(timeIntervalSince1970: 1735689600))
        // expire=0 视为未提供；无其它字段时整头为 nil。
        XCTAssertNil(SubscriptionUsage.parse(headerValue: "expire=0"))
    }

    func testParseGarbageReturnsNil() {
        XCTAssertNil(SubscriptionUsage.parse(headerValue: nil))
        XCTAssertNil(SubscriptionUsage.parse(headerValue: ""))
        XCTAssertNil(SubscriptionUsage.parse(headerValue: "hello world"))
        XCTAssertNil(SubscriptionUsage.parse(
            headerValue: "foo=1; bar=2"))
    }

    func testParseHeadersCaseInsensitive() {
        let usage = SubscriptionUsage.parse(headers: [
            "Content-Type": "text/plain",
            "Subscription-Userinfo": "upload=1; download=2; total=3",
        ])
        XCTAssertEqual(usage?.usedBytes, 3)
        XCTAssertNil(SubscriptionUsage.parse(headers: [:]))
    }

    func testDerivedQuantities() {
        let usage = SubscriptionUsage(upload: 100, download: 300,
                                      total: 1000)
        XCTAssertEqual(usage.usedBytes, 400)
        XCTAssertEqual(usage.remainingBytes, 600)
        XCTAssertEqual(usage.usedFraction ?? -1, 0.4, accuracy: 0.0001)
        XCTAssertEqual(usage.usageLevel, .normal)
        XCTAssertFalse(usage.isExhausted)
    }

    func testOveruseClampsFractionAndRemaining() {
        let usage = SubscriptionUsage(upload: 600, download: 600,
                                      total: 1000)
        XCTAssertEqual(usage.usedFraction, 1)
        XCTAssertEqual(usage.remainingBytes, 0)
        XCTAssertEqual(usage.usageLevel, .exhausted)
        XCTAssertTrue(usage.isExhausted)
        let high = SubscriptionUsage(upload: 0, download: 850,
                                     total: 1000)
        XCTAssertEqual(high.usageLevel, .high)
    }

    func testPartialUsage() {
        // 只给 download：已用按 download 计；都不给：未知。
        XCTAssertEqual(SubscriptionUsage(download: 42).usedBytes, 42)
        XCTAssertNil(SubscriptionUsage(total: 1000).usedBytes)
        XCTAssertNil(SubscriptionUsage(total: 1000).usedFraction)
    }

    func testRemainingDaysAndExpiryState() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let inOneHour = SubscriptionUsage(
            expire: now.addingTimeInterval(3600))
        XCTAssertEqual(inOneHour.remainingDays(now: now), 1)
        XCTAssertEqual(inOneHour.expiryState(now: now), .expiringSoon)
        XCTAssertFalse(inOneHour.isExpired(now: now))

        let inSevenDays = SubscriptionUsage(
            expire: now.addingTimeInterval(7 * 86_400))
        XCTAssertEqual(inSevenDays.remainingDays(now: now), 7)
        XCTAssertEqual(inSevenDays.expiryState(now: now), .expiringSoon)

        let inThirtyDays = SubscriptionUsage(
            expire: now.addingTimeInterval(30 * 86_400))
        XCTAssertEqual(inThirtyDays.remainingDays(now: now), 30)
        XCTAssertEqual(inThirtyDays.expiryState(now: now), .active)

        let expired = SubscriptionUsage(
            expire: now.addingTimeInterval(-3600))
        XCTAssertTrue(expired.isExpired(now: now))
        XCTAssertEqual(expired.expiryState(now: now), .expired)
        XCTAssertEqual(expired.remainingDays(now: now), -1)

        let unknown = SubscriptionUsage()
        XCTAssertNil(unknown.remainingDays(now: now))
        XCTAssertEqual(unknown.expiryState(now: now), .unknown)
        XCTAssertFalse(unknown.isExpired(now: now))
    }

    func testFormatBytes() {
        XCTAssertEqual(SubscriptionUsage.formatBytes(0), "0 B")
        XCTAssertEqual(SubscriptionUsage.formatBytes(512), "512 B")
        XCTAssertEqual(SubscriptionUsage.formatBytes(1024), "1.0 KB")
        XCTAssertEqual(SubscriptionUsage.formatBytes(1536), "1.5 KB")
        XCTAssertEqual(
            SubscriptionUsage.formatBytes(107374182400), "100.0 GB")
        XCTAssertEqual(SubscriptionUsage.formatBytes(-5), "0 B")
    }

    func testCodableRoundTrip() throws {
        let usage = SubscriptionUsage(
            upload: 1, download: 2, total: 3,
            expire: Date(timeIntervalSince1970: 1735689600),
            fetchedAt: Date(timeIntervalSince1970: 1735600000))
        let data = try JSONEncoder().encode(usage)
        XCTAssertEqual(try JSONDecoder().decode(
            SubscriptionUsage.self, from: data), usage)
    }
}

final class TrafficChartSeriesTests: XCTestCase {

    private func sample(_ offset: TimeInterval, up: Double = 0,
                        down: Double = 0,
                        base: Date) -> TrafficSample {
        TrafficSample(id: base.addingTimeInterval(offset),
                      uploadRate: up, downloadRate: down)
    }

    func testWindowKeepsLast60SecondsSorted() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let samples = [
            sample(-10, base: now),
            sample(-120, base: now),   // 窗口外
            sample(-60, base: now),    // 边界含
            sample(5, base: now),      // 未来剔除
            sample(0, base: now),
        ]
        let windowed = TrafficChartSeries.window(samples: samples,
                                                 now: now)
        XCTAssertEqual(windowed.map(\.id), [
            now.addingTimeInterval(-60),
            now.addingTimeInterval(-10),
            now,
        ])
    }

    func testPeakRate() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(TrafficChartSeries.peakRate(samples: []), 0)
        let samples = [sample(-2, up: 100, down: 300, base: now),
                       sample(-1, up: 500, down: 50, base: now)]
        XCTAssertEqual(TrafficChartSeries.peakRate(samples: samples),
                       500)
    }
}

final class ConnectionStatsTests: XCTestCase {

    func testAggregationAndOrdering() {
        let records = [
            TrafficRecord(host: "a.com", port: 443, rule: "FINAL,Proxy",
                          policy: "Proxy", upload: 100, download: 900),
            TrafficRecord(host: "b.com", port: 443, rule: "FINAL,Proxy",
                          policy: "Proxy", upload: 50, download: 50,
                          failed: true),
            TrafficRecord(host: "c.com", port: 80,
                          rule: "DOMAIN,c.com,DIRECT",
                          policy: "DIRECT", upload: 10, download: 20),
        ]
        let stats = ConnectionStats.make(records: records)
        XCTAssertEqual(stats.map(\.policy), ["Proxy", "DIRECT"])
        XCTAssertEqual(stats.first?.count, 2)
        XCTAssertEqual(stats.first?.upload, 150)
        XCTAssertEqual(stats.first?.download, 950)
        XCTAssertEqual(stats.first?.failed, 1)
        XCTAssertEqual(stats.first?.totalBytes, 1100)
        XCTAssertTrue(ConnectionStats.make(records: []).isEmpty)
    }
}

// MARK: - Explain Route / 临时规则 / 命中计数 / DNS 来源 / 一键诊断
// （App/ExplainRouteViews.swift 纯逻辑 + Core 诊断 API 对接）

final class ExplainRouteInputTests: XCTestCase {

    func testPlainHostDefaultPort() {
        XCTAssertEqual(
            ExplainRouteInput.parse(host: "Example.COM", port: ""),
            .init(host: "example.com", port: 443))
        XCTAssertEqual(
            ExplainRouteInput.parse(host: " example.com. ",
                                    port: "8443"),
            .init(host: "example.com", port: 8443))
    }

    func testPastedURLAndHostPort() {
        XCTAssertEqual(
            ExplainRouteInput.parse(
                host: "https://user@example.com:8080/path?q=1",
                port: ""),
            .init(host: "example.com", port: 8080))
        XCTAssertEqual(
            ExplainRouteInput.parse(host: "example.com:53",
                                    port: ""),
            .init(host: "example.com", port: 53))
        // 端口框显式填写时优先于内嵌端口。
        XCTAssertEqual(
            ExplainRouteInput.parse(host: "example.com:53",
                                    port: "443"),
            .init(host: "example.com", port: 443))
    }

    func testIPLiteralAndBracketIPv6() {
        XCTAssertEqual(
            ExplainRouteInput.parse(host: "192.168.1.1",
                                    port: "80"),
            .init(host: "192.168.1.1", port: 80))
        XCTAssertEqual(
            ExplainRouteInput.parse(host: "[::1]:8080", port: ""),
            .init(host: "::1", port: 8080))
        XCTAssertEqual(
            ExplainRouteInput.parse(host: "::1", port: ""),
            .init(host: "::1", port: 443))
    }

    func testInvalidInputs() {
        XCTAssertNil(ExplainRouteInput.parse(host: "", port: ""))
        XCTAssertNil(ExplainRouteInput.parse(host: "a b.com",
                                             port: ""))
        XCTAssertNil(ExplainRouteInput.parse(host: "example.com",
                                             port: "0"))
        XCTAssertNil(ExplainRouteInput.parse(host: "example.com",
                                             port: "65536"))
        XCTAssertNil(ExplainRouteInput.parse(host: "example.com",
                                             port: "https"))
        XCTAssertNil(ExplainRouteInput.parse(
            host: "example.com:notaport", port: ""))
        XCTAssertNotNil(ExplainRouteInput.validationMessage(
            host: "", port: ""))
        XCTAssertNotNil(ExplainRouteInput.validationMessage(
            host: "example.com", port: "99999"))
        XCTAssertNil(ExplainRouteInput.validationMessage(
            host: "example.com", port: "443"))
    }
}

final class ExplainRoutePresentationTests: XCTestCase {

    private func explanation(
        isIP: Bool = false, needsDNS: Bool = false,
        cacheHit: Bool = false, resolvedIP: String? = nil,
        dnsFailed: Bool = false) -> RouteExplanation {
        RouteExplanation(
            host: "example.com", port: 443, transport: "TCP",
            outboundMode: "rule",
            matchedRuleRaw: "DOMAIN-SUFFIX,example.com,Proxy",
            matchedRuleType: "DOMAIN-SUFFIX",
            matchedPolicy: "Proxy", viaTemporaryRule: false,
            policyPath: ["Proxy（select）→ HK"],
            outboundNode: "HK", outboundKind: "socks5",
            isIPLiteral: isIP, needsDNSResolution: needsDNS,
            dnsCacheHit: cacheHit, resolvedIP: resolvedIP,
            dnsFailed: dnsFailed)
    }

    func testDNSSummaryVariants() {
        XCTAssertTrue(ExplainRoutePresentation
            .dnsSummary(explanation(isIP: true))
            .contains("IP 字面量"))
        XCTAssertTrue(ExplainRoutePresentation
            .dnsSummary(explanation(cacheHit: true,
                                    resolvedIP: "1.2.3.4"))
            .contains("1.2.3.4"))
        XCTAssertTrue(ExplainRoutePresentation
            .dnsSummary(explanation(needsDNS: true))
            .contains("需要先解析"))
        XCTAssertTrue(ExplainRoutePresentation
            .dnsSummary(explanation(dnsFailed: true))
            .contains("解析失败"))
        XCTAssertTrue(ExplainRoutePresentation
            .dnsSummary(explanation())
            .contains("无需"))
    }

    func testOutboundModeLabel() {
        XCTAssertEqual(
            ExplainRoutePresentation.outboundModeLabel("rule"),
            "按规则")
        XCTAssertEqual(
            ExplainRoutePresentation
                .outboundModeLabel("global-proxy"),
            "全局代理")
        XCTAssertEqual(
            ExplainRoutePresentation.outboundModeLabel("weird"),
            "weird")
    }
}

final class TemporaryRuleDurationTests: XCTestCase {

    func testPresetLabelsCoverOneMinuteToDay() {
        let presets = TemporaryRuleStore.durationPresets
        XCTAssertEqual(presets.first, 60)
        XCTAssertEqual(presets.last, 24 * 3600)
        XCTAssertEqual(presets.map {
            TemporaryRuleDuration.label(seconds: $0)
        }, ["1 分钟", "5 分钟", "15 分钟", "1 小时",
            "4 小时", "12 小时", "24 小时"])
    }

    func testRemainingText() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        XCTAssertEqual(
            TemporaryRuleDuration.remainingText(
                expiresAt: nil, now: now),
            "长期有效（手动删除）")
        XCTAssertEqual(
            TemporaryRuleDuration.remainingText(
                expiresAt: now.addingTimeInterval(-1), now: now),
            "已到期")
        XCTAssertEqual(
            TemporaryRuleDuration.remainingText(
                expiresAt: now.addingTimeInterval(30), now: now),
            "剩不到 1 分钟")
        XCTAssertEqual(
            TemporaryRuleDuration.remainingText(
                expiresAt: now.addingTimeInterval(10 * 60),
                now: now),
            "剩 10 分钟")
        XCTAssertEqual(
            TemporaryRuleDuration.remainingText(
                expiresAt: now.addingTimeInterval(90 * 60),
                now: now),
            "剩 1 小时 30 分")
        XCTAssertEqual(
            TemporaryRuleDuration.remainingText(
                expiresAt: now.addingTimeInterval(3600),
                now: now),
            "剩 1 小时")
    }
}

final class RuleHitCountSummaryTests: XCTestCase {

    func testSortingShareAndLimit() {
        let counts = ["FINAL,Proxy": 30,
                      "DOMAIN,a.com,DIRECT": 10,
                      "DOMAIN,b.com,DIRECT": 10,
                      "DOMAIN,c.com,REJECT": 0]
        XCTAssertEqual(RuleHitCountSummary.total(counts), 50)
        let rows = RuleHitCountSummary.rows(counts)
        XCTAssertEqual(rows.map(\.raw), [
            "FINAL,Proxy", "DOMAIN,a.com,DIRECT",
            "DOMAIN,b.com,DIRECT",
        ])
        XCTAssertEqual(rows.first?.share ?? -1, 0.6,
                       accuracy: 0.0001)
        XCTAssertEqual(
            RuleHitCountSummary.rows(counts, limit: 1).count, 1)
        XCTAssertTrue(RuleHitCountSummary.rows([:]).isEmpty)
        XCTAssertEqual(RuleHitCountSummary.total([:]), 0)
    }
}

final class DNSSourceSummaryTests: XCTestCase {

    func testRowsFromRecords() {
        let now = Date(timeIntervalSince1970: 1_800_000_000)
        let records = [
            DNSResolutionRecord(domain: "a.com", queryType: "A",
                                source: .cache, elapsedMs: 2,
                                timestamp: now),
            DNSResolutionRecord(domain: "b.com", queryType: "A",
                                source: .cache, elapsedMs: 4,
                                timestamp: now),
            DNSResolutionRecord(domain: "c.com",
                                queryType: "AAAA",
                                source: .upstreamDoH,
                                upstream: "dns.example.com",
                                elapsedMs: 90, timestamp: now),
        ]
        let rows = DNSSourceSummary.rows(records)
        XCTAssertEqual(rows.map(\.source), [.cache, .upstreamDoH])
        XCTAssertEqual(rows.first?.count, 2)
        XCTAssertEqual(rows.first?.averageMs ?? -1, 3,
                       accuracy: 0.0001)
        XCTAssertEqual(rows.first?.share ?? -1, 2.0 / 3.0,
                       accuracy: 0.0001)
        XCTAssertTrue(DNSSourceSummary.rows([]).isEmpty)
    }

    func testTitlesCoverAllSources() {
        let all: [DNSResolutionSource] = [
            .cache, .hosts, .fakeIP, .upstreamPlain,
            .upstreamDoH, .upstreamDoT, .upstreamDoQ,
            .script, .rejected,
        ]
        for source in all {
            XCTAssertFalse(
                DNSSourceSummary.title(for: source).isEmpty)
            XCTAssertFalse(
                DNSSourceSummary.systemImage(for: source)
                    .isEmpty)
        }
        XCTAssertEqual(DNSSourceSummary.title(for: .fakeIP),
                       "Fake-IP")
        XCTAssertEqual(DNSSourceSummary.title(for: .rejected),
                       "规则拒绝")
    }
}

final class OneTapDiagnosticsTests: XCTestCase {

    private let now = Date(timeIntervalSince1970: 1_800_000_000)

    func testConnectedWithFreshDNS() {
        let record = DNSResolutionRecord(
            domain: "a.com", queryType: "A", source: .cache,
            elapsedMs: 12, timestamp: now)
        let report = OneTapDiagnostics.report(
            vpnConnected: true, outboundNode: "HK",
            nodeLatencyMs: 120, latestDNS: record, now: now)
        let byName = Dictionary(
            uniqueKeysWithValues: report.checks.map {
                ($0.name, $0.status)
            })
        XCTAssertEqual(byName["VPN 连接"], .pass)
        XCTAssertEqual(byName["节点延迟"], .pass)
        XCTAssertEqual(byName["DNS 解析"], .pass)
        // 无数据源的项如实未测，不冒充通过。
        XCTAssertEqual(byName["DNS 泄漏"], .unknown)
        XCTAssertEqual(byName["NAT 类型"], .unknown)
        XCTAssertEqual(report.measuredCount, 3)
        XCTAssertEqual(report.passedCount, 3)
    }

    func testDisconnectedIgnoresStaleLatencyAndDNS() {
        let stale = DNSResolutionRecord(
            domain: "a.com", queryType: "A",
            source: .upstreamPlain, elapsedMs: 30,
            timestamp: now.addingTimeInterval(-3600))
        let report = OneTapDiagnostics.report(
            vpnConnected: false, outboundNode: "HK",
            nodeLatencyMs: 120, latestDNS: stale, now: now)
        let byName = Dictionary(
            uniqueKeysWithValues: report.checks.map {
                ($0.name, $0.status)
            })
        XCTAssertEqual(byName["VPN 连接"], .fail)
        XCTAssertEqual(byName["节点延迟"], .unknown)
        XCTAssertEqual(byName["DNS 解析"], .unknown)
    }

    func testSlowDNSWarns() {
        let record = DNSResolutionRecord(
            domain: "a.com", queryType: "A",
            source: .upstreamDoH, elapsedMs: 500, timestamp: now)
        let report = OneTapDiagnostics.report(
            vpnConnected: true, outboundNode: nil,
            nodeLatencyMs: nil, latestDNS: record, now: now)
        XCTAssertEqual(
            report.checks.first { $0.name == "DNS 解析" }?
                .status,
            .warn)
    }
}

/// 订阅用量缓存往返：RemoteResources 下载捕获的
/// subscription-userinfo 随缓存元数据保存，诊断页按
/// policy-path 读出；无用量时不出现（不编造）。
final class SubscriptionUsageCacheTests: XCTestCase {
    func testUsageStoredWithCacheAndReadByGroup() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = "https://example.com/sub?token=secret"
        let usage = SubscriptionUsage(
            upload: 100, download: 200, total: 1000,
            expire: Date(timeIntervalSince1970: 1_800_000_000),
            fetchedAt: Date(timeIntervalSince1970: 1_700_000_000))
        XCTAssertTrue(RemoteResources.store(
            text: "A = socks5, a.example.com, 1080",
            for: url, usage: usage, directory: dir))
        let cached = RemoteResources.cachedResource(
            for: url, directory: dir)
        XCTAssertEqual(cached?.usage, usage)

        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Proxy Group]
        Sub = select, policy-path=\(url)
        [Rule]
        FINAL,Sub
        """).profile
        let usages = RemoteResources.subscriptionUsages(
            profile: profile, directory: dir)
        XCTAssertEqual(usages.count, 1)
        XCTAssertEqual(usages.first?.group, "Sub")
        XCTAssertEqual(usages.first?.usage, usage)
    }

    func testNoUsageNoEntry() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = "https://example.com/sub2"
        XCTAssertTrue(RemoteResources.store(
            text: "A = socks5, a.example.com, 1080",
            for: url, directory: dir))
        XCTAssertNil(RemoteResources.cachedResource(
            for: url, directory: dir)?.usage)
    }
}
