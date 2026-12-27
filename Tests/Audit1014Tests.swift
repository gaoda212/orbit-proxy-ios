import XCTest
@testable import Orbit

/// 1.0.14 全盘检查回归：订阅合并索引化后语义
/// 不变（同名改名/异名同身份去重/成员去重）、
/// 正则嵌套量词防护覆盖 jq 与捕获 pattern、
/// 下载重定向 https 降级拒绝（订阅/GeoIP/
/// Map Local/WebDAV/DC 配置共用同一策略函数）。
final class Audit1014Tests: XCTestCase {

    // MARK: 订阅合并语义（索引化后与旧线性扫描一致）

    func testMergeRenameDedupeAndMembers() {
        var profile = Profile()
        profile.proxies = [
            ProxyNode(name: "HK", kind: .trojan,
                      host: "hk.example.com", port: 443,
                      password: "a"),
        ]
        profile.groups = [
            ProxyGroup(
                name: "Sub", kind: .select, members: ["HK"],
                policyPath: "https://example.com/sub.txt"),
        ]
        let nodes = [
            // 同名不同内容 -> 改名 HK 2
            ProxyNode(name: "HK", kind: .trojan,
                      host: "hk2.example.com", port: 443,
                      password: "b"),
            // 再来一个同名不同内容 -> HK 3（不与 HK 2 撞）
            ProxyNode(name: "HK", kind: .trojan,
                      host: "hk3.example.com", port: 443,
                      password: "c"),
            // 与配置 HK 同身份异名 -> 去重复用 HK
            ProxyNode(name: "HK-copy", kind: .trojan,
                      host: "hk.example.com", port: 443,
                      password: "a"),
            // 普通新节点
            ProxyNode(name: "JP", kind: .trojan,
                      host: "jp.example.com", port: 443,
                      password: "d"),
            // 与组名冲突 -> 改名
            ProxyNode(name: "Sub", kind: .trojan,
                      host: "sub.example.com", port: 443,
                      password: "e"),
        ]
        let merged = RemoteResources.merge(
            profile: profile,
            withCachedNodes: [
                "https://example.com/sub.txt": nodes,
            ])
        XCTAssertEqual(
            merged.proxies.map(\.name),
            ["HK", "HK 2", "HK 3", "JP", "Sub 2"])
        // 成员：原有 HK + 改名/新节点，HK-copy
        // 去重指向 HK 不重复追加。
        XCTAssertEqual(
            merged.group(named: "Sub")?.members,
            ["HK", "HK 2", "HK 3", "JP", "Sub 2"])
    }

    func testMergeLargeSubscription() {
        var profile = Profile()
        profile.groups = [
            ProxyGroup(
                name: "Sub", kind: .select, members: [],
                policyPath: "https://example.com/sub.txt"),
        ]
        let nodes = (0..<5000).map { i in
            ProxyNode(name: "N\(i)", kind: .trojan,
                      host: "n\(i).example.com", port: 443,
                      password: "p\(i)")
        }
        let merged = RemoteResources.merge(
            profile: profile,
            withCachedNodes: [
                "https://example.com/sub.txt": nodes,
            ])
        XCTAssertEqual(merged.proxies.count, 5000)
        XCTAssertEqual(
            merged.group(named: "Sub")?.members.count, 5000)
        XCTAssertEqual(
            merged.group(named: "Sub")?.selected, "N0")
    }

    // MARK: 正则嵌套量词防护

    func testNestedQuantifierDetection() {
        XCTAssertTrue(orbitHasNestedQuantifier("(a+)+$"))
        XCTAssertTrue(orbitHasNestedQuantifier("(.*)*"))
        XCTAssertTrue(
            orbitHasNestedQuantifier("([a-z]+){2,}"))
        XCTAssertFalse(orbitHasNestedQuantifier("a+b*"))
        XCTAssertFalse(
            orbitHasNestedQuantifier("(ab|cd)+"))
        XCTAssertFalse(
            orbitHasNestedQuantifier("\\(a\\+\\)\\+"))
        // 与 Rewrite 口径一致
        XCTAssertEqual(
            orbitHasNestedQuantifier("(a+)+$"),
            RegexSafety.hasNestedQuantifier("(a+)+$"))
        XCTAssertEqual(
            orbitHasNestedQuantifier("(ab|cd)+"),
            RegexSafety.hasNestedQuantifier("(ab|cd)+"))
    }

    func testJQRejectsNestedQuantifierRegex() {
        XCTAssertThrowsError(
            try JQEngine.evaluate(
                program: "\"aaaa\" | test(\"(a+)+$\")",
                jsonText: "null"))
        // 正常正则不受影响
        XCTAssertEqual(
            try? JQEngine.evaluate(
                program: "\"abc123\" | test(\"[0-9]+$\")",
                jsonText: "null"),
            ["true"])
    }

    // MARK: 下载重定向策略（各下载器共用）

    func testRedirectDowngradeRejected() {
        XCTAssertNotNil(ScriptStore.redirectRejection(
            from: URL(string: "https://a.example/sub")!,
            to: URL(string: "http://a.example/sub")!,
            hop: 1))
        XCTAssertNil(ScriptStore.redirectRejection(
            from: URL(string: "http://a.example/sub")!,
            to: URL(string: "https://a.example/sub")!,
            hop: 1))
        XCTAssertNil(ScriptStore.redirectRejection(
            from: URL(string: "https://a.example/sub")!,
            to: URL(string: "https://b.example/sub")!,
            hop: 5))
        XCTAssertNotNil(ScriptStore.redirectRejection(
            from: URL(string: "https://a.example/sub")!,
            to: URL(string: "https://b.example/sub")!,
            hop: 6))
    }
}
