import XCTest
@testable import Orbit

/// Smart 组算法：真实连接首字节与 URL test 同评分、
/// 丢包/失败/UDP/首 MB 惩罚、policy-priority 乘数、
/// preferred 集与 retry 顺序、per-site 记忆与亲和、
/// 固定 5 分钟复测子集。
final class SmartGroupTests: XCTestCase {

    private func engine(_ groupLine: String = "Smart = smart, A, B",
                        nodes: [String] = ["A", "B"]) -> RuleEngine {
        let proxies = nodes.map {
            "\($0) = socks5, \($0.lowercased()).example.com, 1080"
        }.joined(separator: "\n")
        let profile = SurgeParser.parse("""
        [Proxy]
        \(proxies)
        [Proxy Group]
        \(groupLine)
        [Rule]
        FINAL,Smart
        """).profile
        return RuleEngine(profile: profile)
    }

    // MARK: 评分通道

    func testFirstByteAndURLTestShareScore() {
        let e = engine()
        e.recordURLTestResult(node: "A", latencyMs: 100)
        e.recordConnectionFirstByte(node: "B", latencyMs: 300)
        var candidates = e.smartCandidates(group: "Smart")!
        XCTAssertEqual(candidates.map(\.member), ["A", "B"])
        XCTAssertEqual(candidates[0].score, 100, accuracy: 0.01)
        XCTAssertEqual(candidates[1].score, 300, accuracy: 0.01)
        // 真实连接变慢后同一评分立即反映，B 成为优选。
        e.recordConnectionFirstByte(node: "A", latencyMs: 900)
        candidates = e.smartCandidates(group: "Smart")!
        XCTAssertEqual(candidates.first?.member, "B")
        XCTAssertEqual(e.latencyStats["A"]?.realSamples, 1)
        XCTAssertEqual(e.latencyStats["A"]?.samples, 2)
    }

    func testTimeWeightedAverageDiscountsStaleHistory() {
        let e = engine()
        let t0 = Date()
        e.recordConnectionFirstByte(node: "A", latencyMs: 100, at: t0)
        // 一小时后的新样本权重应远高于高频 EWMA 的 0.35：
        // ewma 接近 190 而非 135。
        e.recordConnectionFirstByte(
            node: "A", latencyMs: 200,
            at: t0.addingTimeInterval(3600))
        let ewma = e.latencyStats["A"]!.ewmaMs
        XCTAssertGreaterThan(ewma, 180)
        XCTAssertLessThanOrEqual(ewma, 200)
    }

    func testPacketLossPenaltyAbout50MsPerPercent() {
        let e = engine()
        e.latencies = ["A": 100, "B": 100]
        e.recordPacketLoss(node: "A", ratio: 0.02)   // 2% -> +100ms
        let candidates = e.smartCandidates(group: "Smart")!
        XCTAssertEqual(candidates.first?.member, "B")
        let a = candidates.first { $0.member == "A" }!
        XCTAssertEqual(a.score, 200, accuracy: 0.01)
        XCTAssertEqual(a.tier, .healthy)
    }

    func testUDPSilentFailureAndResponseScoring() {
        let e = engine()
        e.latencies = ["A": 100, "B": 300]
        e.recordUDPSilentFailure(node: "A")
        var candidates = e.smartCandidates(group: "Smart")!
        XCTAssertEqual(candidates.first?.member, "B")
        // UDP 响应恢复：静默计数清零，响应延迟混入评分。
        e.recordUDPResponse(node: "A", latencyMs: 40)
        candidates = e.smartCandidates(group: "Smart")!
        XCTAssertEqual(candidates.first?.member, "A")
        XCTAssertEqual(e.latencyStats["A"]?.udpSilentFailures, 0)
        XCTAssertLessThan(candidates[0].score, 100)
    }

    func testUnknownMemberGetsExplorationScore() {
        let e = engine()
        e.latencies = ["A": 100]   // B 无任何数据
        let candidates = e.smartCandidates(group: "Smart")!
        let b = candidates.first { $0.member == "B" }!
        XCTAssertEqual(b.score, 150, accuracy: 0.01)
        XCTAssertEqual(b.tier, .preferred)
    }

    // MARK: 失败与恢复 / retry 顺序

    func testFailureWorsensScoreAndRetryOrder() {
        let e = engine("Smart = smart, A, B, C",
                       nodes: ["A", "B", "C"])
        e.latencies = ["A": 100, "B": 150, "C": 200]
        e.recordConnectionFailure(node: "A")
        let candidates = e.smartCandidates(group: "Smart")!
        // 选中 B，preferred 其余 C，失败受罚的 A 最后 retry。
        XCTAssertEqual(candidates.map(\.member), ["B", "C", "A"])
        XCTAssertGreaterThan(candidates[2].score, 1000)
        XCTAssertEqual(candidates[2].tier, .healthy)
    }

    func testPreferredHealthyFailedTiers() {
        let e = engine("Smart = smart, A, B, C, D",
                       nodes: ["A", "B", "C", "D"])
        e.latencies = ["A": 100, "B": 130, "C": 500, "D": 90]
        for _ in 0..<3 { e.recordConnectionFailure(node: "D") }
        let candidates = e.smartCandidates(group: "Smart")!
        XCTAssertEqual(candidates.map(\.member),
                       ["A", "B", "C", "D"])
        XCTAssertEqual(candidates.map(\.tier),
                       [.preferred, .preferred, .healthy, .failed])
        XCTAssertTrue(candidates[0].isPicked)
        // resolveCandidates 同为 retry 顺序（preferred 内
        // 平滑加权，首二为 A/B，failed 的 D 恒最后）。
        let retry = e.resolveCandidates(policy: "Smart")
            .map(\.name)
        XCTAssertEqual(Set(retry.prefix(2)), ["A", "B"])
        XCTAssertEqual(Array(retry.suffix(2)), ["C", "D"])
    }

    func testFailedMarkingAndRecovery() {
        let e = engine()
        // 平均延迟过大标记 failed。
        e.recordURLTestResult(node: "A", latencyMs: 5000)
        XCTAssertTrue(e.latencyStats["A"]!.isMarkedFailed)
        // 成功样本逐步恢复：解除标记并回到优选。
        for _ in 0..<12 {
            e.recordConnectionFirstByte(node: "A", latencyMs: 80)
        }
        XCTAssertFalse(e.latencyStats["A"]!.isMarkedFailed)
        e.recordURLTestResult(node: "B", latencyMs: 300)
        XCTAssertEqual(e.smartCandidates(group: "Smart")?
            .first?.member, "A")
    }

    func testConsecutiveFailuresMarkFailedThenRecover() {
        let e = engine()
        e.latencies = ["A": 100, "B": 150]
        for _ in 0..<3 { e.recordConnectionFailure(node: "A") }
        var candidates = e.smartCandidates(group: "Smart")!
        XCTAssertEqual(candidates.last?.member, "A")
        XCTAssertEqual(candidates.last?.tier, .failed)
        for _ in 0..<10 {
            e.recordConnectionFirstByte(node: "A", latencyMs: 80)
        }
        candidates = e.smartCandidates(group: "Smart")!
        XCTAssertEqual(candidates.first?.member, "A")
        XCTAssertNotEqual(candidates.first?.tier, .failed)
    }

    func testResolveCandidatesNonSmartFallsBackToResolve() {
        let e = engine("Smart = select, A, B")
        XCTAssertEqual(e.resolveCandidates(policy: "Smart")
            .map(\.name), ["A"])
        XCTAssertNil(e.smartCandidates(group: "Smart"))
    }

    // MARK: policy-priority

    func testPolicyPriorityParsing() {
        let parsed = RuleEngine.parsePolicyPriority(
            "Premium:0.9;Backup:1.3")
        XCTAssertEqual(parsed.count, 2)
        XCTAssertEqual(parsed[0].pattern, "Premium")
        XCTAssertEqual(parsed[0].factor, 0.9, accuracy: 0.001)
        XCTAssertEqual(parsed[1].factor, 1.3, accuracy: 0.001)
        // 正则含冒号/竖线时取最后一个冒号后的 factor。
        XCTAssertEqual(RuleEngine.policyPriorityFactor(
            member: "SG-1", option: "HK|SG:0.5"), 0.5,
            accuracy: 0.001)
        // 首个命中生效；未命中默认 1。
        XCTAssertEqual(RuleEngine.policyPriorityFactor(
            member: "PremiumBackup",
            option: "Premium:0.9;Backup:1.3"), 0.9,
            accuracy: 0.001)
        XCTAssertEqual(RuleEngine.policyPriorityFactor(
            member: "Plain", option: "Premium:0.9"), 1,
            accuracy: 0.001)
        // 零/负/非数字 factor 拒绝（忽略条目）。
        XCTAssertTrue(RuleEngine.parsePolicyPriority(
            "X:0;Y:-1;Z:abc;W").isEmpty)
    }

    func testPolicyPriorityMultiplierAffectsSelection() {
        let e = engine(
            "Smart = smart, PlainB, PremiumA, "
                + "policy-priority=\"Premium:0.5\"",
            nodes: ["PlainB", "PremiumA"])
        e.latencies = ["PlainB": 200, "PremiumA": 120]
        let candidates = e.smartCandidates(group: "Smart")!
        // 120 * 0.5 = 60，明显优于 200；装配不重排成员。
        XCTAssertEqual(candidates.map(\.member),
                       ["PremiumA", "PlainB"])
        XCTAssertEqual(candidates[0].score, 60, accuracy: 0.01)
        XCTAssertEqual(candidates[0].baseScore, 120, accuracy: 0.01)
    }

    // MARK: 注册域 / per-site

    func testRegisteredDomainAndSiteKey() {
        XCTAssertEqual(RuleEngine.registeredDomain(
            forHost: "www.example.com"), "example.com")
        XCTAssertEqual(RuleEngine.registeredDomain(
            forHost: "a.b.example.co.uk"), "example.co.uk")
        XCTAssertEqual(RuleEngine.registeredDomain(
            forHost: "x.example.com.cn"), "example.com.cn")
        XCTAssertEqual(RuleEngine.registeredDomain(
            forHost: "user.github.io"), "user.github.io")
        XCTAssertEqual(RuleEngine.registeredDomain(
            forHost: "WWW.Example.COM:443"), "example.com")
        XCTAssertEqual(RuleEngine.registeredDomain(
            forHost: "192.168.1.1"), "192.168.1.1")
        // 跨域服务合并为同一站点；托管平台各自独立。
        XCTAssertEqual(RuleEngine.smartSiteKey(
            forHost: "www.youtube.com"),
            RuleEngine.smartSiteKey(forHost: "mail.google.com"))
        XCTAssertEqual(RuleEngine.smartSiteKey(
            forHost: "www.google.co.uk"), "service:google")
        XCTAssertEqual(RuleEngine.smartSiteKey(
            forHost: "chatgpt.com"),
            RuleEngine.smartSiteKey(forHost: "auth.openai.com"))
        XCTAssertEqual(RuleEngine.smartSiteKey(
            forHost: "foo.appspot.com"), "foo.appspot.com")
    }

    func testSiteAffinityUnlessClearlyFaster() {
        let e = engine()
        e.latencies = ["A": 100, "B": 130]
        // B 对 example.com 成功过：同站子域保留 B，
        // 即使 A 全局更快（未达明显更快门槛）。
        e.recordConnectionFirstByte(
            node: "B", host: "api.example.com", latencyMs: 130)
        XCTAssertEqual(e.resolve(policy: "Smart", depth: 0,
                                 targetHost: "www.example.com")
            .name, "B")
        // B 明显变慢后本站改走 A。
        e.recordConnectionFirstByte(node: "B", latencyMs: 900)
        XCTAssertEqual(e.resolve(policy: "Smart", depth: 0,
                                 targetHost: "www.example.com")
            .name, "A")
    }

    func testSiteAffinityExpiresAfterTTL() {
        let e = engine()
        e.latencies = ["A": 100, "B": 200]
        // 2 小时前的亲和已过期（约 1 小时 TTL），
        // 不再保留慢一档的 B。
        e.recordConnectionFirstByte(
            node: "B", host: "www.example.com", latencyMs: 200,
            at: Date().addingTimeInterval(-7200))
        XCTAssertEqual(e.resolve(policy: "Smart", depth: 0,
                                 targetHost: "www.example.com")
            .name, "A")
    }

    func testSiteFailureDemotionIsPerSite() {
        let e = engine()
        e.latencies = ["A": 100, "B": 120]
        e.recordConnectionFailure(node: "A",
                                  host: "www.example.com")
        let onSite = e.smartCandidates(
            group: "Smart", targetHost: "api.example.com")!
        let elsewhere = e.smartCandidates(
            group: "Smart", targetHost: "other.org")!
        let aOnSite = onSite.first { $0.member == "A" }!
        let aElsewhere = elsewhere.first { $0.member == "A" }!
        XCTAssertEqual(aOnSite.score - aElsewhere.score, 800,
                       accuracy: 0.01)
        XCTAssertEqual(onSite.first?.member, "B")
    }

    func testNewSiteSameMomentUsesSamePolicy() {
        let e = engine()
        e.latencies = ["A": 100, "B": 120]
        let first = e.resolve(policy: "Smart", depth: 0,
                              targetHost: "one.example.com").name
        // 紧接着的新站连接复用同一策略（平滑加权本会
        // 轮到 B，同刻复用使其保持 A）。
        let second = e.resolve(policy: "Smart", depth: 0,
                               targetHost: "two.other.org").name
        XCTAssertEqual(first, "A")
        XCTAssertEqual(second, first)
    }

    func testSlowFirstMegabyteDemotesPerSite() {
        let e = engine()
        e.latencies = ["A": 100, "B": 120]
        // 本站基线 1s，A 连续两次 4s（>=3 倍）后降级。
        e.recordFirstMegabyte(node: "A", host: "www.example.com",
                              durationMs: 1000)
        e.recordFirstMegabyte(node: "A", host: "www.example.com",
                              durationMs: 4000)
        e.recordFirstMegabyte(node: "A", host: "api.example.com",
                              durationMs: 4000)
        var candidates = e.smartCandidates(
            group: "Smart", targetHost: "www.example.com")!
        XCTAssertEqual(candidates.first?.member, "B")
        XCTAssertEqual(candidates.first { $0.member == "A" }!
            .score, 900, accuracy: 0.01)
        // 换 B 同样慢：站点本身慢，解除 A 的降级。
        e.recordFirstMegabyte(node: "B", host: "www.example.com",
                              durationMs: 4200)
        candidates = e.smartCandidates(
            group: "Smart", targetHost: "www.example.com")!
        XCTAssertEqual(candidates.first { $0.member == "A" }!
            .score, 100, accuracy: 0.01)
    }

    // MARK: 复测 / 当前选择 / Codable 兼容

    func testFixedRetestScheduleAndSubset() {
        XCTAssertEqual(SmartGroupPolicy.retestInterval, 300)
        XCTAssertEqual(SmartGroupPolicy.udpSilentTimeout, 3)
        let nodes = (0..<15).map { "N\($0)" }
        let e = engine(
            "Smart = smart, " + nodes.joined(separator: ", "),
            nodes: nodes)
        let now = Date()
        XCTAssertTrue(e.smartRetestDue(group: "Smart", now: now))
        e.markSmartRetestRound(group: "Smart", at: now)
        XCTAssertFalse(e.smartRetestDue(
            group: "Smart", now: now.addingTimeInterval(299)))
        XCTAssertTrue(e.smartRetestDue(
            group: "Smart", now: now.addingTimeInterval(300)))
        // 手动测全部；常规轮上限 12 且含最久未测者。
        XCTAssertEqual(e.smartRetestMembers(
            group: "Smart", manual: true, now: now).count, 15)
        for node in nodes.dropLast() {
            e.recordURLTestResult(node: node, latencyMs: 100,
                                  at: now)
        }
        let subset = e.smartRetestMembers(group: "Smart", now: now)
        XCTAssertEqual(subset.count, 12)
        XCTAssertTrue(subset.contains("N14"))
    }

    func testCurrentSelectionIsMostUsed() {
        let e = engine()
        e.latencies = ["A": 100, "B": 400]
        _ = e.resolve(policy: "Smart", depth: 0,
                      targetHost: "www.example.com")
        XCTAssertEqual(e.smartCurrentSelection(group: "Smart"),
                       "A")
    }

    func testLatencyStatsDecodesLegacyJSON() throws {
        let legacy = """
        {"ewmaMs":120,"jitterMs":10,"lastMs":120,"samples":3,
         "consecutiveFailures":0,"updatedAt":0}
        """
        let stats = try JSONDecoder().decode(
            NodeLatencyStats.self, from: Data(legacy.utf8))
        XCTAssertEqual(stats.ewmaMs, 120)
        XCTAssertEqual(stats.packetLossRatio, 0)
        XCTAssertFalse(stats.isFailed)
        XCTAssertEqual(stats.score, 125, accuracy: 0.01)
        // 新字段往返不丢。
        var updated = stats
        updated.packetLossRatio = 0.01
        updated.isFailed = true
        let data = try JSONEncoder().encode(updated)
        let roundTrip = try JSONDecoder().decode(
            NodeLatencyStats.self, from: data)
        XCTAssertEqual(roundTrip, updated)
    }

    // MARK: decisionCandidates（数据路径 retry 接线）

    func testDecisionCandidatesSmartOrdered() {
        let e = engine()
        e.latencies = ["A": 300, "B": 100]
        let decision = e.decisionCandidates(
            host: "www.example.com", port: 443)
        XCTAssertEqual(decision.rule, "FINAL,Smart")
        XCTAssertEqual(decision.nodes.map(\.name), ["B", "A"])
    }

    func testDecisionCandidatesThroughSelectGroup() {
        // select 组选中 smart 组时同样给有序候选。
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        Smart = smart, A, B
        Main = select, Smart, A
        [Rule]
        FINAL,Main
        """).profile
        let e = RuleEngine(profile: profile)
        e.latencies = ["A": 100, "B": 200]
        e.selections = ["Main": "Smart"]
        let decision = e.decisionCandidates(
            host: "www.example.com", port: 443)
        XCTAssertEqual(decision.nodes.map(\.name), ["A", "B"])
    }

    func testDecisionCandidatesNonSmartSingle() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        FINAL,A
        """).profile
        let e = RuleEngine(profile: profile)
        let decision = e.decisionCandidates(
            host: "www.example.com", port: 443)
        XCTAssertEqual(decision.nodes.map(\.name), ["A"])
        // 与 decision 同一节点（非 smart 不消费选择）。
        XCTAssertEqual(
            e.decision(host: "www.example.com", port: 443)
                .node.name, "A")
    }
}
