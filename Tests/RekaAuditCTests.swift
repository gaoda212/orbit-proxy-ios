import XCTest
@testable import Orbit

// Reka 审计任务 C：请求详情命中规则还原
// （App/LogViews.swift TrafficRuleDetail）、诊断粘贴 URL
// （App/ExplainRouteViews.swift ExplainRouteInput
// .pasteCandidate / scheme 默认端口）、内存相关 UI
// 分页上限（OrbitRenderCaps + OrbitListPaging 钳制）。

final class TrafficRuleDetailTests: XCTestCase {

    private func profile() -> Profile {
        var profile = Profile()
        profile.proxies = [
            ProxyNode(name: "HK", kind: .trojan,
                      host: "hk.example.com", port: 443),
            ProxyNode(name: "JP", kind: .ss,
                      host: "jp.example.com", port: 8388),
        ]
        profile.groups = [
            ProxyGroup(name: "Proxy", kind: .select,
                       members: ["Auto", "HK"], selected: "Auto"),
            ProxyGroup(name: "Auto", kind: .urlTest,
                       members: ["HK", "JP"]),
        ]
        profile.rules = [
            Rule(type: "DOMAIN-SUFFIX", value: "lan",
                 policy: "DIRECT",
                 raw: "DOMAIN-SUFFIX,lan,DIRECT"),
            Rule(type: "DOMAIN-SUFFIX", value: "example.com",
                 policy: "Proxy",
                 raw: "DOMAIN-SUFFIX,example.com,Proxy"),
            Rule(type: "FINAL", value: "", policy: "Proxy",
                 raw: "FINAL,Proxy"),
        ]
        return profile
    }

    func testDerivesIndexTypeChainAndOutboundKind() {
        let record = TrafficRecord(
            host: "www.example.com", port: 443,
            rule: "DOMAIN-SUFFIX,example.com,Proxy",
            policy: "JP")
        let detail = TrafficRuleDetail.derive(
            record: record, profile: profile())
        XCTAssertEqual(detail.ruleIndex, 2)
        XCTAssertEqual(detail.ruleTotal, 3)
        XCTAssertEqual(detail.duplicateCount, 1)
        XCTAssertEqual(detail.ruleType, "DOMAIN-SUFFIX")
        XCTAssertEqual(detail.ruleValue, "example.com")
        XCTAssertEqual(detail.rulePolicy, "Proxy")
        // Proxy(selected=Auto) → Auto → JP，完整还原。
        XCTAssertEqual(detail.policyChain,
                       ["Proxy", "Auto", "JP"])
        XCTAssertTrue(detail.chainComplete)
        XCTAssertEqual(detail.outbound, "JP")
        XCTAssertEqual(detail.outboundKind, "ss")
        XCTAssertFalse(detail.viaTemporaryRule)
        XCTAssertFalse(detail.isSpecialMarker)
    }

    func testFinalAndDirectOutbound() {
        let record = TrafficRecord(
            host: "x.test", port: 80,
            rule: "DOMAIN-SUFFIX,lan,DIRECT", policy: "DIRECT")
        let detail = TrafficRuleDetail.derive(
            record: record, profile: profile())
        XCTAssertEqual(detail.ruleIndex, 1)
        XCTAssertEqual(detail.policyChain, ["DIRECT"])
        XCTAssertTrue(detail.chainComplete)
        XCTAssertEqual(detail.outboundKind, "direct")
    }

    func testRuleNotInCurrentProfileFallsBackToRawParsing() {
        // 配置已改：原文不在当前 [Rule]，序号为空，
        // 类型/值/策略从原文兜底，链找不到通路标不完整。
        let record = TrafficRecord(
            host: "a.com", port: 443,
            rule: "DOMAIN-KEYWORD,ads,GoneGroup",
            policy: "HK")
        let detail = TrafficRuleDetail.derive(
            record: record, profile: profile())
        XCTAssertNil(detail.ruleIndex)
        XCTAssertEqual(detail.ruleType, "DOMAIN-KEYWORD")
        XCTAssertEqual(detail.ruleValue, "ads")
        XCTAssertEqual(detail.rulePolicy, "GoneGroup")
        XCTAssertEqual(detail.policyChain, ["GoneGroup", "HK"])
        XCTAssertFalse(detail.chainComplete)
        XCTAssertEqual(detail.outboundKind, "trojan")
    }

    func testSpecialMarkersHaveNoIndex() {
        let direct = TrafficRuleDetail.derive(
            record: TrafficRecord(host: "a.com", port: 443,
                                  rule: "OUTBOUND-DIRECT",
                                  policy: "DIRECT"),
            profile: profile())
        XCTAssertTrue(direct.isSpecialMarker)
        XCTAssertNil(direct.ruleIndex)
        XCTAssertEqual(direct.ruleType, "OUTBOUND")
        XCTAssertEqual(direct.policyChain, ["DIRECT"])

        let rewrite = TrafficRuleDetail.derive(
            record: TrafficRecord(host: "a.com", port: 80,
                                  rule: "URL Rewrite",
                                  policy: "REWRITE"),
            profile: profile())
        XCTAssertTrue(rewrite.isSpecialMarker)
        XCTAssertEqual(rewrite.policyChain, ["REWRITE"])
        XCTAssertEqual(rewrite.outboundKind, "本地处理（未出站）")
    }

    func testTemporaryRuleAndDuplicateRaw() {
        var profile = profile()
        profile.rules.append(profile.rules[1])
        let record = TrafficRecord(
            host: "www.example.com", port: 443,
            rule: "DOMAIN-SUFFIX,example.com,Proxy",
            policy: "HK")
        let detail = TrafficRuleDetail.derive(
            record: record, profile: profile,
            temporaryRuleRaws: [
                "DOMAIN-SUFFIX,example.com,Proxy"])
        XCTAssertTrue(detail.viaTemporaryRule)
        XCTAssertEqual(detail.duplicateCount, 2)
        XCTAssertEqual(detail.ruleIndex, 2)  // 取首条
        XCTAssertEqual(detail.policyChain,
                       ["Proxy", "Auto", "HK"])
    }

    func testGroupCycleDoesNotHangOrComplete() {
        var profile = profile()
        profile.groups = [
            ProxyGroup(name: "A", kind: .select, members: ["B"]),
            ProxyGroup(name: "B", kind: .select, members: ["A"]),
        ]
        profile.rules = [
            Rule(type: "FINAL", value: "", policy: "A",
                 raw: "FINAL,A"),
        ]
        let detail = TrafficRuleDetail.derive(
            record: TrafficRecord(host: "a.com", port: 443,
                                  rule: "FINAL,A", policy: "HK"),
            profile: profile)
        XCTAssertEqual(detail.policyChain, ["A", "HK"])
        XCTAssertFalse(detail.chainComplete)
        XCTAssertNil(detail.ruleValue)
    }
}

final class ExplainPasteCandidateTests: XCTestCase {

    func testPlainURLWithPathAndUserinfo() {
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(
                from: "https://user:pw@Example.COM/a/b?x=1#y"),
            .init(host: "example.com", port: 443))
    }

    func testSchemeDefaultPorts() {
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(
                from: "http://example.com/page"),
            .init(host: "example.com", port: 80))
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(
                from: "ws://example.com/socket"),
            .init(host: "example.com", port: 80))
        XCTAssertEqual(
            ExplainRouteInput.parse(host: "https://example.com",
                                    port: ""),
            .init(host: "example.com", port: 443))
        // 显式端口优先于 scheme 默认。
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(
                from: "http://example.com:8080/"),
            .init(host: "example.com", port: 8080))
    }

    func testURLEmbeddedInShareText() {
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(
                from: "看这个链接 https://example.com:8443/x 好用"),
            .init(host: "example.com", port: 8443))
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(
                from: "（https://example.com/a）"),
            .init(host: "example.com", port: 443))
    }

    func testBareHostTokens() {
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(
                from: "example.com:53"),
            .init(host: "example.com", port: 53))
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(from: "localhost"),
            .init(host: "localhost", port: 443))
        XCTAssertEqual(
            ExplainRouteInput.pasteCandidate(
                from: "目标是 example.com, 试试"),
            .init(host: "example.com", port: 443))
    }

    func testRejectsNonHostText() {
        XCTAssertNil(ExplainRouteInput.pasteCandidate(from: nil))
        XCTAssertNil(ExplainRouteInput.pasteCandidate(from: ""))
        XCTAssertNil(ExplainRouteInput.pasteCandidate(
            from: "   \n  "))
        // 单个英文词不能冒充域名。
        XCTAssertNil(ExplainRouteInput.pasteCandidate(
            from: "hello"))
        XCTAssertNil(ExplainRouteInput.pasteCandidate(
            from: "这是一段没有链接的文字"))
    }
}

final class RenderCapAuditTests: XCTestCase {

    func testRenderCapsAreBoundedAndShared() {
        XCTAssertEqual(OrbitRenderCaps.subscriptionCards, 20)
        XCTAssertEqual(OrbitRenderCaps.dnsConfigIssues, 20)
        XCTAssertEqual(OrbitRenderCaps.temporaryRulesPage,
                       OrbitListPaging.nodePageSize)
        XCTAssertLessThanOrEqual(OrbitListPaging.nodePageSize, 60)
    }

    func testExpandedLimitNeverExceedsTotal() {
        // 请求/日志展开上限钳制到总数，不出现
        // 「已显示 540 / 500」。
        XCTAssertEqual(
            OrbitListPaging.expandedLimit(current: 480,
                                          total: 500),
            500)
        XCTAssertEqual(
            OrbitListPaging.visibleCount(limit: 540, total: 500),
            500)
        XCTAssertEqual(
            OrbitListPaging.expandedLimit(current: 1980,
                                          total: 2000),
            2000)
    }
}
