import XCTest
@testable import SurgeClone

final class ParserTests: XCTestCase {
    func testParseSample() {
        let r = SurgeParser.parse(SampleProfile.text)
        XCTAssertFalse(r.hasErrors, "示例配置不应有错误：\(r.issues)")
        XCTAssertEqual(r.profile.proxies.count, 3)
        XCTAssertEqual(r.profile.groups.count, 2)
        XCTAssertEqual(r.profile.proxy(named: "HK")?.kind, .socks5)
        XCTAssertEqual(r.profile.proxy(named: "HK")?.username, "user")
        XCTAssertEqual(r.profile.group(named: "Auto")?.kind, .urlTest)
        XCTAssertEqual(r.profile.general["loglevel"], "notify")
    }

    func testUnsupportedProtocolReported() {
        let r = SurgeParser.parse("[Proxy]\nX = ss, example.com, 8388\n[Rule]\nFINAL,DIRECT\n")
        XCTAssertTrue(r.hasErrors)
        XCTAssertTrue(r.profile.proxies.isEmpty)
    }

    func testDanglingReferenceReported() {
        let r = SurgeParser.parse("[Rule]\nDOMAIN-SUFFIX,google.com,Nope\nFINAL,DIRECT\n")
        XCTAssertTrue(r.issues.contains { $0.message.contains("Nope") })
    }
}

final class RuleEngineTests: XCTestCase {
    private func engine() -> RuleEngine {
        RuleEngine(profile: SurgeParser.parse(SampleProfile.text).profile)
    }

    func testDomainSuffixAndGroupResolution() {
        // google.com → Proxy 组 → 默认选第一个 HK
        XCTAssertEqual(engine().decide(host: "www.google.com").name, "HK")
        XCTAssertEqual(engine().decide(host: "google.com").name, "HK")
        // 不应误命中 google.com.evil.com
        XCTAssertEqual(engine().matchPolicy(host: "google.com.evil.com"), "Proxy") // 落到 FINAL
    }

    func testSelectGroupSwitch() {
        let e = engine()
        e.selections["Proxy"] = "JP"
        XCTAssertEqual(e.decide(host: "www.google.com").name, "JP")
    }

    func testRejectAndDirect() {
        XCTAssertEqual(engine().decide(host: "ads.example.org").kind, .reject)
        XCTAssertEqual(engine().decide(host: "192.168.1.10").kind, .direct)
        XCTAssertEqual(engine().decide(host: "printer.local").kind, .direct)
    }

    func testOrderMatters() {
        let text = """
        [Proxy]
        A = http, a.example.com, 8080
        [Rule]
        DOMAIN-KEYWORD,google,DIRECT
        DOMAIN-SUFFIX,google.com,A
        FINAL,A
        """
        let e = RuleEngine(profile: SurgeParser.parse(text).profile)
        XCTAssertEqual(e.decide(host: "www.google.com").kind, .direct)
    }

    func testIPv6CIDR() {
        let text = "[Rule]\nIP-CIDR6,fd00::/8,REJECT\nFINAL,DIRECT\n"
        let e = RuleEngine(profile: SurgeParser.parse(text).profile)
        XCTAssertEqual(e.decide(host: "fd12::1").kind, .reject)
        XCTAssertEqual(e.decide(host: "2001:db8::1").kind, .direct)
    }

    func testGeoIPPlaceholderNeverMatches() {
        // MVP 无 GeoIP 数据库，GEOIP 规则不命中，落到 FINAL。
        XCTAssertEqual(engine().matchPolicy(host: "www.baidu.com"), "Proxy")
    }
}
