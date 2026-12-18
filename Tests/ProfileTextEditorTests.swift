import XCTest
@testable import Orbit

/// 结构化编辑层：行级增删改移、开关、引用维护、序列化回读。
final class ProfileTextEditorTests: XCTestCase {

    private let sample = """
    # 注释保留
    [General]
    loglevel = notify

    [Proxy]
    HK = socks5, hk.example.com, 1080
    JP = http, jp.example.com, 8080

    [Proxy Group]
    Proxy = select, HK, JP, DIRECT
    Auto = url-test, HK, JP, url=http://www.gstatic.com/generate_204, interval=600

    [Rule]
    DOMAIN-SUFFIX,local,DIRECT
    DOMAIN-SUFFIX,google.com,Proxy
    FINAL,Auto
    """

    func testEntriesSkipCommentsAndHeaders() {
        let proxies = ProfileTextEditor.entries(in: "Proxy", text: sample)
        XCTAssertEqual(proxies.map(\.name), ["HK", "JP"])
        XCTAssertTrue(proxies.allSatisfy(\.enabled))
        let rules = ProfileTextEditor.entries(in: "Rule", text: sample)
        XCTAssertEqual(rules.count, 3)
    }

    func testInsertIntoExistingAndNewSection() {
        var text = ProfileTextEditor.insert(
            line: "US = https, us.example.com, 8443",
            into: "Proxy", text: sample)
        XCTAssertEqual(
            ProfileTextEditor.entries(in: "Proxy", text: text)
                .map(\.name), ["HK", "JP", "US"])
        text = ProfileTextEditor.insert(
            line: "enable = true", into: "MITM", text: text)
        XCTAssertEqual(
            ProfileTextEditor.entries(in: "MITM", text: text).count, 1)
        XCTAssertTrue(text.contains("# 注释保留"))
    }

    func testUpsertReplaceAndRenameReferences() {
        var text = ProfileTextEditor.upsertNamed(
            section: "Proxy",
            line: "HK2 = socks5, hk2.example.com, 1081",
            replacingName: "HK", text: sample)
        text = ProfileTextEditor.renameReferences(
            from: "HK", to: "HK2", text: text)
        let profile = SurgeParser.parse(text).profile
        XCTAssertEqual(profile.proxies.map(\.name), ["HK2", "JP"])
        XCTAssertEqual(profile.group(named: "Proxy")?.members,
                       ["HK2", "JP", "DIRECT"])
        XCTAssertEqual(profile.group(named: "Auto")?.members,
                       ["HK2", "JP"])
        XCTAssertFalse(SurgeParser.parse(text).hasErrors)
    }

    func testDeleteAndRemoveReferences() {
        let entry = ProfileTextEditor.entry(
            named: "Proxy", in: "Proxy Group", text: sample)!
        var text = ProfileTextEditor.delete(entry, text: sample)!
        text = ProfileTextEditor.removeReferences(to: "Proxy", text: text)
        let result = SurgeParser.parse(text)
        XCTAssertNil(result.profile.group(named: "Proxy"))
        // 指向 Proxy 的规则改 DIRECT，不产生校验错误。
        XCTAssertTrue(result.profile.rules.contains {
            $0.value == "google.com" && $0.policy == "DIRECT"
        })
        XCTAssertFalse(result.hasErrors)
    }

    func testReferenceCount() {
        let refs = ProfileTextEditor.referenceCount(
            of: "HK", text: sample)
        XCTAssertEqual(refs.groups, 2)
        XCTAssertEqual(refs.rules, 0)
        let proxyRefs = ProfileTextEditor.referenceCount(
            of: "Proxy", text: sample)
        XCTAssertEqual(proxyRefs.rules, 1)
    }

    func testToggleRuleKeepsContentAndSkipsParse() {
        let rule = ProfileTextEditor.entries(in: "Rule", text: sample)[1]
        let disabled = ProfileTextEditor.setEnabled(
            rule, enabled: false, text: sample)!
        XCTAssertEqual(
            SurgeParser.parse(disabled).profile.rules.count, 2)
        let entries = ProfileTextEditor.entries(in: "Rule", text: disabled)
        XCTAssertEqual(entries.count, 3)
        XCTAssertFalse(entries[1].enabled)
        let restored = ProfileTextEditor.setEnabled(
            entries[1], enabled: true, text: disabled)!
        XCTAssertEqual(
            SurgeParser.parse(restored).profile.rules.count, 3)
    }

    func testMoveRulesReordersMatchOrder() {
        let moved = ProfileTextEditor.moveEntries(
            in: "Rule", fromOffsets: IndexSet(integer: 2),
            toOffset: 0, text: sample)
        let rules = SurgeParser.parse(moved).profile.rules
        XCTAssertEqual(rules.first?.type, "FINAL")
        XCTAssertEqual(rules.count, 3)
    }

    func testGroupLineRoundTrip() {
        let line = ProfileTextEditor.groupLine(
            name: "Auto", kind: .urlTest, members: ["HK", "JP"],
            testURL: "http://www.gstatic.com/generate_204",
            interval: 300, timeout: 5, tolerance: 50)
        let text = ProfileTextEditor.upsertNamed(
            section: "Proxy Group", line: line, text: sample)
        let group = SurgeParser.parse(text).profile.group(named: "Auto")
        XCTAssertEqual(group?.kind, .urlTest)
        XCTAssertEqual(group?.members, ["HK", "JP"])
        XCTAssertEqual(group?.interval, 300)
        XCTAssertEqual(group?.timeout, 5)
        XCTAssertEqual(group?.tolerance, 50)
    }

    func testSubnetGroupLineRoundTrip() {
        let line = ProfileTextEditor.groupLine(
            name: "Net", kind: .subnet, members: [],
            conditions: ["default": "Proxy",
                         "TYPE:CELLULAR": "DIRECT"])
        let text = ProfileTextEditor.insert(
            line: line, into: "Proxy Group", text: sample)
        let group = SurgeParser.parse(text).profile.group(named: "Net")
        XCTAssertEqual(group?.kind, .subnet)
        XCTAssertEqual(group?.conditions["default"], "Proxy")
        XCTAssertEqual(group?.conditions["TYPE:CELLULAR"], "DIRECT")
    }

    func testRuleLineAndPolicyParsing() {
        XCTAssertEqual(
            ProfileTextEditor.ruleLine(
                type: "DOMAIN-SUFFIX", value: "example.com",
                policy: "Proxy"),
            "DOMAIN-SUFFIX,example.com,Proxy")
        XCTAssertEqual(
            ProfileTextEditor.ruleLine(
                type: "FINAL", value: "", policy: "Auto"),
            "FINAL,Auto")
        XCTAssertEqual(
            ProfileTextEditor.rulePolicy(
                of: "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve"), "DIRECT")
        XCTAssertEqual(
            ProfileTextEditor.rulePolicy(
                of: "AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),Proxy"),
            "Proxy")
    }

    func testDuplicateEntriesOccurrence() {
        let text = sample + "\n[Rule]\nDOMAIN,example.com,DIRECT\nDOMAIN,example.com,DIRECT\n"
        let entries = ProfileTextEditor.entries(in: "Rule", text: text)
        let dupes = entries.filter {
            $0.content == "DOMAIN,example.com,DIRECT"
        }
        XCTAssertEqual(dupes.map(\.occurrence), [0, 1])
        let deleted = ProfileTextEditor.delete(dupes[1], text: text)!
        XCTAssertEqual(
            ProfileTextEditor.entries(in: "Rule", text: deleted)
                .filter { $0.content == "DOMAIN,example.com,DIRECT" }
                .count, 1)
    }

    func testNodeLineFromEditorRoundTrip() {
        let node = ProxyNode(
            name: "VL", kind: .vless, host: "vl.example.com",
            port: 443, options: ["uuid": "11111111-2222-3333-4444-555555555555",
                                 "tls": "true", "ws": "true",
                                 "ws-path": "/ws", "sni": "vl.example.com"])
        let text = ProfileTextEditor.insert(
            line: SubscriptionImport.surgeLine(for: node),
            into: "Proxy", text: sample)
        let parsed = SurgeParser.parse(text)
        XCTAssertFalse(parsed.hasErrors)
        XCTAssertEqual(parsed.profile.proxy(named: "VL")?.kind, .vless)
        XCTAssertEqual(
            parsed.profile.proxy(named: "VL")?.option("ws-path"), "/ws")
    }
}

extension ProfileTextEditorTests {
    func testSnapshotInsertingLimitAndDedupe() {
        var list: [ProfileSnapshot] = []
        for i in 0..<35 {
            list = ProfileSnapshot.inserting(
                ProfileSnapshot(profileID: "p", label: "编辑\(i)",
                                text: "text\(i)"),
                into: list)
        }
        XCTAssertEqual(list.count, 30)
        XCTAssertEqual(list.first?.text, "text34")
        let deduped = ProfileSnapshot.inserting(
            ProfileSnapshot(profileID: "p", label: "重复",
                            text: "text34"),
            into: list)
        XCTAssertEqual(deduped.count, 30)
    }
}

extension ProfileTextEditorTests {
    func testLogRedaction() {
        XCTAssertFalse(OrbitLog.redact(
            "HK = ss, example.com, 8388, password=hunter2")
            .contains("hunter2"))
        XCTAssertFalse(OrbitLog.redact(
            "订阅 https://example.com/sub?token=abc123 拉取失败")
            .contains("abc123"))
        XCTAssertFalse(OrbitLog.redact(
            "导入 ss://YWVzLTI1Ni1nY206cGFzcw@example.com:8388#HK")
            .contains("YWVz"))
        XCTAssertTrue(OrbitLog.redact(
            "规则 DOMAIN-SUFFIX,google.com,Proxy 命中")
            .contains("google.com"))
    }

    func testMemoryFootprintReadable() {
        // 测试宿主进程应能读到非零 phys_footprint。
        XCTAssertGreaterThan(MemoryGuard.physFootprintBytes(), 0)
    }
}
