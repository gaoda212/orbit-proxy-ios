import XCTest
@testable import Orbit

/// 1.0.5 全面修回归：global 装配成员口径、
/// 路由归一化/保护地址、DNS 记录回拉合并、
/// 快照解码字节门。
final class Audit105Tests: XCTestCase {

    // MARK: global assembledMembers 口径

    func testGlobalUsesAssembledMembers() {
        // 组只有 include-all-proxies 装配成员、
        // 原始 members 为空：global 不得判 DIRECT。
        let text = """
        [Proxy]
        HK = socks5, hk.example.com, 1080
        JP = socks5, jp.example.com, 1080
        [Proxy Group]
        Proxy = select, include-all-proxies=true
        [Rule]
        FINAL,Proxy
        """
        let profile = SurgeParser.parse(text).profile
        XCTAssertEqual(
            OutboundModeDecider.globalPolicy(
                profile: profile),
            "Proxy")
        XCTAssertEqual(
            OutboundModeDecider.resolvedLeafName(
                policy: "Proxy", profile: profile),
            "HK")
    }

    func testGlobalSelectRegexFilteredMembers() {
        // policy-regex-filter 过滤后只剩 JP：
        // 叶子必须是 JP 而非原始首成员 HK。
        let text = """
        [Proxy]
        HK = socks5, hk.example.com, 1080
        JP = socks5, jp.example.com, 1080
        [Proxy Group]
        Proxy = select, include-all-proxies=true, policy-regex-filter=^JP
        [Rule]
        FINAL,Proxy
        """
        let profile = SurgeParser.parse(text).profile
        XCTAssertEqual(
            OutboundModeDecider.resolvedLeafName(
                policy: "Proxy", profile: profile),
            "JP")
    }

    func testEffectiveSelectIgnoresStaleSelection() {
        // 存储选择已不在装配成员中：回退首成员，
        // 不把失效名字当出口。
        var profile = Profile()
        profile.proxies = [ProxyNode(
            name: "HK", kind: .socks5,
            host: "hk.example.com", port: 1080)]
        profile.groups = [ProxyGroup(
            name: "Proxy", kind: .select,
            members: ["HK"], selected: "HK")]
        XCTAssertEqual(
            OutboundModeDecider.effectiveSelectMember(
                group: profile.groups[0], profile: profile,
                selections: ["Proxy": "GONE"]),
            "HK")
    }

    // MARK: 路由归一化与保护地址

    func testRouteParseNormalization() {
        let specs = IPv4RouteSpec.parseList(
            "192.168.1.5/24, 10.0.0.9 ,192.168.1.200/24,"
            + "bad,1.2.3.4/33, 172.16.5.4 / 12")
        XCTAssertEqual(specs.map(\.networkString),
                       ["192.168.1.0", "10.0.0.9",
                        "172.16.0.0"])
        XCTAssertEqual(specs.map(\.prefix), [24, 32, 12])
        XCTAssertEqual(specs[0].maskString, "255.255.255.0")
        XCTAssertEqual(specs[2].maskString, "255.240.0.0")
    }

    func testRouteCoversVirtualDNS() {
        for raw in ["198.20.0.0/24", "198.0.0.0/8",
                    "0.0.0.0/0", "198.20.0.1"] {
            let spec = IPv4RouteSpec.parseList(raw).first
            XCTAssertTrue(
                spec?.covers(address: "198.20.0.1") ?? false,
                "\(raw) 应覆盖虚拟 DNS")
        }
        let lan = IPv4RouteSpec.parseList(
            "192.168.0.0/16").first
        XCTAssertFalse(
            lan?.covers(address: "198.20.0.1") ?? true)
    }

    // MARK: DNS 记录回拉合并

    func testDNSLogIngestDedupes() {
        DNSResolutionLog.clear()
        defer { DNSResolutionLog.clear() }
        let record = DNSResolutionRecord(
            domain: "example.com", queryType: "A",
            source: .upstreamDoH, upstream: "dns.example",
            answers: ["1.2.3.4"], elapsedMs: 12,
            timestamp: Date(timeIntervalSince1970: 1000))
        XCTAssertEqual(
            DNSResolutionLog.ingestRemote([record]), 1)
        // 同一份快照重复回拉不重复计数。
        XCTAssertEqual(
            DNSResolutionLog.ingestRemote([record]), 0)
        XCTAssertEqual(DNSResolutionLog.load().count, 1)
        // 快照编解码往返 + 字节门。
        let data = DNSResolutionLog.encodedSnapshot()
        XCTAssertEqual(
            data.flatMap {
                DNSResolutionLog.decodeSnapshot($0)
            }?.count, 1)
        XCTAssertNil(DNSResolutionLog.decodeSnapshot(
            Data(count: DNSResolutionLog
                .maxEncodedBytes + 1)))
    }

    // MARK: 快照解码字节门

    func testSnapshotDecodeByteGate() {
        let oversized = Data(
            count: SharedConfig.maxSnapshotBytes + 1)
        let salvaged = SharedConfig.salvageDecodeArray(
            ProfileSnapshot.self, from: oversized,
            limit: 5_000,
            maxBytes: SharedConfig.maxSnapshotBytes)
        XCTAssertTrue(salvaged.values.isEmpty)
        XCTAssertTrue(salvaged.topLevelCorrupt)
    }

    func testTrafficSnapshotByteGate() {
        XCTAssertNil(TrafficStore.decodeSnapshot(
            Data(count: 4_000_001)))
    }
}
