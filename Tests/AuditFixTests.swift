import XCTest
@testable import Orbit

/// 2026-12-21 全面审计修复回归：大数不崩、端口校验、
/// 空名称/空主机、待导入合并、小组件快照、流量饱和相加。
final class AuditFixTests: XCTestCase {

    // MARK: - jq 大数/非有限不陷阱

    func testJQ_HugeIndexReturnsNull() throws {
        XCTAssertEqual(
            try JQEngine.evaluate(program: ".[1e100]",
                                  jsonText: "[1,2,3]"),
            ["null"])
        XCTAssertEqual(
            try JQEngine.evaluate(program: ".[-1e100]",
                                  jsonText: "[1,2,3]"),
            ["null"])
        XCTAssertEqual(
            try JQEngine.evaluate(program: "getpath([1e100])",
                                  jsonText: "[1]"),
            ["null"])
        XCTAssertEqual(
            try JQEngine.evaluate(program: "has(1e100)",
                                  jsonText: "[1]"),
            ["false"])
    }

    func testJQ_HugeSliceClamps() throws {
        XCTAssertEqual(
            try JQEngine.evaluate(program: ".[:1e100]",
                                  jsonText: "[1,2,3]"),
            ["[1,2,3]"])
        XCTAssertEqual(
            try JQEngine.evaluate(program: ".[1e100:]",
                                  jsonText: "[1,2,3]"),
            ["[]"])
        XCTAssertEqual(
            try JQEngine.evaluate(program: "limit(1e100; .[])",
                                  jsonText: "[1,2]"),
            ["1", "2"])
    }

    func testJQ_HugeArithmeticThrowsNotCrashes() {
        XCTAssertThrowsError(
            try JQEngine.evaluate(program: "1e100 % 3",
                                  jsonText: "null"))
        XCTAssertThrowsError(
            try JQEngine.evaluate(program: "\"ab\" * 1e100",
                                  jsonText: "null"))
        XCTAssertThrowsError(
            try JQEngine.evaluate(
                program: "setpath([100000000]; 1)",
                jsonText: "[]"))
        XCTAssertThrowsError(
            try JQEngine.evaluate(program: "[1114112] | implode",
                                  jsonText: "null"))
        XCTAssertThrowsError(
            try JQEngine.evaluate(program: "[-1] | implode",
                                  jsonText: "null"))
    }

    func testJQ_NormalSemanticsUnchanged() throws {
        XCTAssertEqual(
            try JQEngine.evaluate(program: ".[-1]",
                                  jsonText: "[10,20]"),
            ["20"])
        XCTAssertEqual(
            try JQEngine.evaluate(program: "7 % 3",
                                  jsonText: "null"),
            ["1"])
        XCTAssertEqual(
            try JQEngine.evaluate(program: "setpath([2]; 9)",
                                  jsonText: "[1]"),
            ["[1,null,9]"])
    }

    // MARK: - encrypted-dns-server 端口校验

    func testDNSConfig_InvalidPortsIgnoredWithIssue() {
        let config = DNSConfig.parse(general: [
            "encrypted-dns-server":
                "tcp://1.1.1.1:99999, tcp://1.1.1.1:0, "
                + "tls://dns.example.com:65536, "
                + "quic://dns.example.com:99999, "
                + "h3://dns.example.com:99999/dns-query, "
                + "tcp://9.9.9.9:5353",
        ])
        XCTAssertEqual(config.tcpServers.count, 1)
        XCTAssertEqual(config.tcpServers.first?.host, "9.9.9.9")
        XCTAssertEqual(config.tcpServers.first?.port, 5353)
        XCTAssertTrue(config.dotEndpoints.isEmpty)
        XCTAssertTrue(config.doqEndpoints.isEmpty)
        XCTAssertTrue(config.doh3Endpoints.isEmpty)
        XCTAssertEqual(config.issues.count, 5)
    }

    // MARK: - 解析器空名称/空主机

    func testParser_EmptyProxyNameAndHostRejected() {
        let result = SurgeParser.parse("""
        [Proxy]
        = ss, ss.example.com, 8388, encrypt-method=aes-256-gcm, password=x
        NoHost = ss, , 8388, encrypt-method=aes-256-gcm, password=x
        Good = ss, ss.example.com, 8388, encrypt-method=aes-256-gcm, password=x
        [Proxy Group]
        = select, Good
        Proxy = select, Good
        [Rule]
        FINAL,Proxy
        """)
        XCTAssertEqual(result.profile.proxies.map(\.name), ["Good"])
        XCTAssertEqual(result.profile.groups.map(\.name), ["Proxy"])
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("缺少名称")
        })
    }

    // MARK: - 待导入合并（分享收件箱不覆盖加密主队列）

    func testPendingImportMergeDedupAndOrder() {
        let main = [
            PendingImport(id: "a", kind: .nodeLinks,
                          payload: "ss://a", createdAt: 2),
        ]
        let inbox = [
            PendingImport(id: "b", kind: .subscriptionURL,
                          payload: "https://example.com/sub",
                          createdAt: 1),
            // 与主队列同 kind+payload 的重复分享应去重。
            PendingImport(id: "c", kind: .nodeLinks,
                          payload: "ss://a", createdAt: 3),
        ]
        let merged = SharedConfig.mergePendingImports(main, inbox)
        XCTAssertEqual(merged.map(\.id), ["b", "a"])
    }

    // MARK: - 小组件快照与流量饱和相加

    func testWidgetGroupSnapshotRoundTrip() throws {
        let groups = [
            WidgetGroupSnapshot(
                name: "Proxy", kind: "select",
                members: ["HK", "DIRECT"]),
            WidgetGroupSnapshot(
                name: "Net", kind: "subnet",
                members: ["Proxy"], defaultPolicy: "Proxy"),
        ]
        let data = try JSONEncoder().encode(groups)
        let decoded = try JSONDecoder().decode(
            [WidgetGroupSnapshot].self, from: data)
        XCTAssertEqual(decoded, groups)
        // 快照不得含敏感字段名。
        let text = String(decoding: data, as: UTF8.self)
        XCTAssertFalse(text.contains("password"))
        XCTAssertFalse(text.contains("policy-path"))
    }

    func testTrafficSaturatingAdd() {
        XCTAssertEqual(
            TrafficStore.saturatingAdd(Int64.max, 1), Int64.max)
        XCTAssertEqual(
            TrafficStore.saturatingAdd(Int64.min, -1), Int64.min)
        XCTAssertEqual(TrafficStore.saturatingAdd(3, 4), 7)
    }
}
