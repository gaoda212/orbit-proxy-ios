import XCTest
@testable import Orbit

final class RekaLogicTests: XCTestCase {
    func testTemplatesNonEmpty() {
        XCTAssertEqual(ProfileTemplates.all.count, 3)
        for t in ProfileTemplates.all {
            XCTAssertTrue(t.text.contains("[Rule]"))
        }
    }
    func testImportValidatorLineNumbers() {
        let issues = ImportValidator.validate(text: """
        [Proxy]
        节点1 trojan, example.com, 443
        [Rule]
        DOMAIN-SUFFIX,example.com
        """)
        XCTAssertTrue(issues.contains { $0.line == 2 })
        XCTAssertTrue(issues.contains { $0.line == 4 })
    }
    func testImportValidatorClean() {
        let issues = ImportValidator.validate(
            text: ProfileTemplates.all[0].text)
        XCTAssertFalse(issues.contains { $0.severity == "error" })
    }
    func testMITMSafetyExcludesSensitive() {
        let text = MITMSafety.safeSectionText(
            whitelist: ["*.example.com", "pay.bank.com"])
        XCTAssertTrue(text.contains("*.example.com"))
        XCTAssertFalse(text.contains("pay.bank.com"))
        XCTAssertTrue(text.contains("capture-body = false"))
    }
    func testQXConversion() {
        let qx = """
        [rewrite_local]
        ^https://ads\\.example\\.com url reject-200
        [mitm]
        hostname = *.example.com
        """
        XCTAssertEqual(ForeignModuleConverter.detect(qx),
                       .quantumultX)
        let converted = ForeignModuleConverter
            .convertToSurgeModule(text: qx, fallbackName: "去广告")
        XCTAssertTrue(converted.contains("[URL Rewrite]"))
        XCTAssertTrue(converted.contains("reject-200"))
        XCTAssertTrue(converted.contains("[MITM]"))
    }
    func testTroubleshootCatalog() {
        XCTAssertFalse(TroubleshootCatalog.all.isEmpty)
        XCTAssertNotNil(TroubleshootCatalog.entry(id: "dns"))
    }
    func testRuleEvalStats() {
        let records = [
            TrafficRecord(host: "a.com", port: 443,
                          rule: "FINAL,DIRECT", policy: "DIRECT"),
            TrafficRecord(host: "b.com", port: 443,
                          rule: "FINAL,DIRECT", policy: "DIRECT",
                          failed: true),
        ]
        let stats = RuleEvalStats.aggregate(records: records)
        XCTAssertEqual(stats.first?.hits, 2)
        XCTAssertEqual(stats.first?.failures, 1)
    }
    func testWhoisServer() {
        XCTAssertEqual(
            ZeroConfigProbe.whoisServer(for: "example.cn"),
            "whois.cnnic.cn")
    }
    func testRecordExplainFieldsWritten() {
        let detail = DecisionDetail(
            rule: "FINAL,DIRECT", ruleIndex: 1, ruleTotal: 1,
            ruleType: "FINAL", ruleValue: nil,
            rulePolicy: "DIRECT", policyChain: ["DIRECT"],
            outboundKind: "direct", alwaysCapture: false,
            dnsResult: "93.184.216.34")
        let ok = detail.makeRecord(
            time: Date().addingTimeInterval(-2),
            host: "example.com", port: 443, policy: "DIRECT",
            download: 100)
        XCTAssertEqual(ok.dnsResult, "93.184.216.34")
        XCTAssertNil(ok.failureReason)
        XCTAssertGreaterThanOrEqual(ok.durationMs ?? 0, 2000)
        let bad = detail.makeRecord(
            host: "example.com", port: 443, policy: "DIRECT",
            failed: true)
        XCTAssertNotNil(bad.failureReason)
        XCTAssertNotNil(bad.durationMs)
        let explicit = detail.makeRecord(
            host: "example.com", port: 443, policy: "REJECT",
            failed: true, failureReason: "规则 REJECT 拦截")
        XCTAssertEqual(explicit.failureReason, "规则 REJECT 拦截")
    }
}
