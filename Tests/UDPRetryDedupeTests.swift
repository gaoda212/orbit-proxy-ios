import XCTest
@testable import Orbit

/// UDP smart 候选 retry 状态机（UDPRetryState，
/// Tunnel/UDPRelay 接线）与远程订阅合并去重
/// （SubscriptionTransform.nodeIdentity +
/// RemoteResources.merge / mergeProfileText）。
final class UDPRetryStateTests: XCTestCase {

    private func node(_ name: String) -> ProxyNode {
        ProxyNode(name: name, kind: .socks5,
                  host: "\(name.lowercased()).example.com",
                  port: 1080)
    }

    func testCandidatesCappedDedupedRejectExcluded() {
        let state = UDPRetryState(candidates: [
            node("A"), node("A"), .reject,
            node("B"), node("C"), node("D"), node("E"),
        ])
        XCTAssertEqual(state.candidates.map(\.name),
                       ["A", "B", "C", "D"])
        XCTAssertEqual(state.current?.name, "A")
        XCTAssertTrue(state.hasNext)
        XCTAssertFalse(state.exhausted)
    }

    func testSilentAdvanceReplaysUnconfirmed() {
        var state = UDPRetryState(
            candidates: [node("A"), node("B")])
        state.noteSent(Data([1]))
        state.noteSent(Data([2]))
        let step = state.advanceAfterFailure()
        XCTAssertEqual(step?.failed.name, "A")
        XCTAssertEqual(step?.next?.name, "B")
        XCTAssertEqual(step?.replay,
                       [Data([1]), Data([2])])
        XCTAssertEqual(state.current?.name, "B")
        // 换候选后新数据继续进缓冲。
        state.noteSent(Data([3]))
        let last = state.advanceAfterFailure()
        XCTAssertEqual(last?.failed.name, "B")
        XCTAssertNil(last?.next)
        XCTAssertEqual(last?.replay,
                       [Data([1]), Data([2]), Data([3])])
        XCTAssertTrue(state.exhausted)
        XCTAssertNil(state.current)
        // 耗尽后不再回报/重放。
        XCTAssertNil(state.advanceAfterFailure())
        XCTAssertTrue(state.buffered.isEmpty)
    }

    func testConfirmedNeverRetriesOrReplays() {
        var state = UDPRetryState(
            candidates: [node("A"), node("B")])
        state.noteSent(Data([1]))
        state.noteResponse()
        XCTAssertTrue(state.confirmed)
        XCTAssertTrue(state.buffered.isEmpty)
        XCTAssertFalse(state.hasNext)
        state.noteSent(Data([2]))
        XCTAssertTrue(state.buffered.isEmpty)
        XCTAssertNil(state.advanceAfterFailure())
        XCTAssertEqual(state.current?.name, "A")
    }

    func testBufferCapsPacketsAndBytes() {
        var state = UDPRetryState(
            candidates: [node("A"), node("B")])
        for i in 0..<(UDPRetryState.maxBufferedPackets + 4) {
            state.noteSent(Data([UInt8(i)]))
        }
        XCTAssertEqual(state.buffered.count,
                       UDPRetryState.maxBufferedPackets)

        var big = UDPRetryState(
            candidates: [node("A"), node("B")])
        big.noteSent(Data(
            count: UDPRetryState.maxBufferedBytes))
        big.noteSent(Data([1]))
        XCTAssertEqual(big.buffered.count, 1)
        // 单包超上限不进缓冲（实时发送不受影响，
        // 由数据路径保证）。
        var huge = UDPRetryState(
            candidates: [node("A"), node("B")])
        huge.noteSent(Data(
            count: UDPRetryState.maxBufferedBytes + 1))
        XCTAssertTrue(huge.buffered.isEmpty)
    }

    func testSingleCandidateExhaustsWithoutNext() {
        var state = UDPRetryState(candidates: [node("A")])
        XCTAssertFalse(state.hasNext)
        state.noteSent(Data([1]))
        let step = state.advanceAfterFailure()
        XCTAssertEqual(step?.failed.name, "A")
        XCTAssertNil(step?.next)
        XCTAssertTrue(state.exhausted)
    }

    func testEmptyCandidatesExhausted() {
        var state = UDPRetryState(candidates: [])
        XCTAssertTrue(state.exhausted)
        XCTAssertNil(state.current)
        XCTAssertNil(state.advanceAfterFailure())
    }
}

final class SubscriptionDedupeTests: XCTestCase {

    private func trojan(_ name: String,
                        host: String = "hk.example.com",
                        password: String = "secret",
                        options: [String: String] = [:])
        -> ProxyNode {
        ProxyNode(name: name, kind: .trojan, host: host,
                  port: 443, password: password,
                  options: options)
    }

    func testNodeIdentityNormalizationAndSensitivity() {
        let a = trojan("A", host: "HK.Example.COM.")
        let b = trojan("B", host: "hk.example.com")
        XCTAssertEqual(
            SubscriptionTransform.nodeIdentity(a),
            SubscriptionTransform.nodeIdentity(b))
        // 凭据不同不是重复。
        XCTAssertNotEqual(
            SubscriptionTransform.nodeIdentity(a),
            SubscriptionTransform.nodeIdentity(
                trojan("C", password: "other")))
        // 传输参数不同（sni）不是重复。
        XCTAssertNotEqual(
            SubscriptionTransform.nodeIdentity(a),
            SubscriptionTransform.nodeIdentity(
                trojan("D", options: ["sni": "x.com"])))
        // DIRECT/无地址不参与去重。
        XCTAssertNil(SubscriptionTransform
            .nodeIdentity(.direct))
        XCTAssertNil(SubscriptionTransform.nodeIdentity(
            ProxyNode(name: "X", kind: .trojan)))
    }

    func testDedupeOptionParsingAndValidation() {
        XCTAssertTrue(SubscriptionTransform(
            options: [:]).dedupe)
        XCTAssertFalse(SubscriptionTransform(
            options: ["sub-dedupe": "false"]).dedupe)
        let bad = SubscriptionTransform(
            options: ["sub-dedupe": "maybe"])
        XCTAssertTrue(bad.dedupe)
        XCTAssertTrue(bad.validate().contains {
            $0.contains("sub-dedupe")
        })
        // 只关去重也算非空转换（校验要跑）。
        XCTAssertFalse(SubscriptionTransform(
            options: ["sub-dedupe": "false"]).isEmpty)
    }

    func testMergeDedupesAcrossSubscriptions() {
        let profile = SurgeParser.parse("""
        [Proxy Group]
        SubA = select, policy-path=https://a.example.com/sub
        SubB = select, policy-path=https://b.example.com/sub
        [Rule]
        FINAL,SubA
        """).profile
        let merged = RemoteResources.merge(
            profile: profile,
            withCachedNodes: [
                "https://a.example.com/sub": [
                    trojan("HK-1"),
                    trojan("JP-1", host: "jp.example.com"),
                ],
                "https://b.example.com/sub": [
                    // 异名同身份：去重，成员指向 HK-1。
                    trojan("HongKong"),
                    trojan("SG-1", host: "sg.example.com"),
                ],
            ])
        XCTAssertEqual(merged.proxies.map(\.name),
                       ["HK-1", "JP-1", "SG-1"])
        XCTAssertEqual(merged.group(named: "SubA")?.members,
                       ["HK-1", "JP-1"])
        XCTAssertEqual(merged.group(named: "SubB")?.members,
                       ["HK-1", "SG-1"])
    }

    func testMergeDedupesAgainstExistingProxy() {
        let profile = SurgeParser.parse("""
        [Proxy]
        Manual = trojan, hk.example.com, 443, password=secret
        [Proxy Group]
        Sub = select, policy-path=https://a.example.com/sub
        [Rule]
        FINAL,Sub
        """).profile
        let merged = RemoteResources.merge(
            profile: profile,
            withCachedNodes: [
                "https://a.example.com/sub": [trojan("HK-1")],
            ])
        // 配置已有节点优先，订阅副本不重复入表。
        XCTAssertEqual(merged.proxies.map(\.name),
                       ["Manual"])
        XCTAssertEqual(merged.group(named: "Sub")?.members,
                       ["Manual"])
    }

    func testMergeDedupeOptOutKeepsDuplicates() {
        let profile = SurgeParser.parse("""
        [Proxy Group]
        SubA = select, policy-path=https://a.example.com/sub
        SubB = select, policy-path=https://b.example.com/sub, sub-dedupe=false
        [Rule]
        FINAL,SubA
        """).profile
        let merged = RemoteResources.merge(
            profile: profile,
            withCachedNodes: [
                "https://a.example.com/sub": [trojan("HK-1")],
                "https://b.example.com/sub": [
                    trojan("HongKong")],
            ])
        XCTAssertEqual(merged.proxies.map(\.name),
                       ["HK-1", "HongKong"])
        XCTAssertEqual(merged.group(named: "SubB")?.members,
                       ["HongKong"])
    }

    func testMergeSameNameDifferentIdentityRenamed() {
        let profile = SurgeParser.parse("""
        [Proxy Group]
        Sub = select, policy-path=https://a.example.com/sub
        [Rule]
        FINAL,Sub
        """).profile
        let merged = RemoteResources.merge(
            profile: profile,
            withCachedNodes: [
                "https://a.example.com/sub": [
                    trojan("HK"),
                    trojan("HK", host: "hk2.example.com"),
                ],
            ])
        // 同名不同身份沿用 " 2" 改名口径，
        // 不被去重/映射吞掉。
        XCTAssertEqual(merged.proxies.map(\.name),
                       ["HK", "HK 2"])
        XCTAssertEqual(merged.group(named: "Sub")?.members,
                       ["HK", "HK 2"])
    }

    func testMergeProfileTextDedupesIdentity() {
        let existing = """
        [Proxy]
        HK = socks5, old.example.com, 1080

        [Proxy Group]
        Proxy = select, HK, DIRECT

        [Rule]
        FINAL,Proxy
        """
        let dup = ProxyNode(name: "HK-copy", kind: .socks5,
                            host: "old.example.com",
                            port: 1080)
        let fresh = ProxyNode(name: "JP", kind: .socks5,
                              host: "jp.example.com",
                              port: 1080)
        let freshDup = ProxyNode(name: "JP-copy",
                                 kind: .socks5,
                                 host: "jp.example.com",
                                 port: 1080)
        let result = SubscriptionImport.mergeProfileText(
            existing: existing,
            nodes: [dup, fresh, freshDup],
            subscriptionURL: "https://example.com/sub")
        let parsed = SurgeParser.parse(result.text)
        XCTAssertFalse(parsed.hasErrors, "\(parsed.issues)")
        XCTAssertNil(parsed.profile.proxy(named: "HK-copy"))
        XCTAssertNotNil(parsed.profile.proxy(named: "JP"))
        XCTAssertNil(parsed.profile.proxy(named: "JP-copy"))
        XCTAssertEqual(
            parsed.profile.group(named: result.groupName)?
                .members,
            ["JP", "DIRECT"])
    }
}
