import XCTest
@testable import Orbit

/// 真机前自检（任务 A）：日志脱敏补漏与导出报告完整性。
/// 内存峰值叠加估算在 scripts/memory_peak_estimate.py
/// （本地可跑，读源码 caps）；此处只测纯函数口径。
final class PreflightAuditTests: XCTestCase {

    // MARK: - 脱敏补漏

    func testRedactQuotedJSONPassword() {
        let out = OrbitLog.redact(
            #"{"password": "hunter2", "user": "alice"}"#)
        XCTAssertFalse(out.contains("hunter2"))
        XCTAssertTrue(out.contains("alice"))
    }

    func testRedactQuotedConfigPassword() {
        let out = OrbitLog.redact(
            #"HK = ss, example.com, 8388, password="hunter2""#)
        XCTAssertFalse(out.contains("hunter2"))
    }

    func testRedactUnderscoreAndCompactKeys() {
        XCTAssertFalse(OrbitLog.redact("access_token=abc123")
            .contains("abc123"))
        XCTAssertFalse(OrbitLog.redact("apikey: abc123")
            .contains("abc123"))
        XCTAssertFalse(OrbitLog.redact("client_secret=abc123")
            .contains("abc123"))
    }

    func testRedactBearerAndCookieHeader() {
        XCTAssertFalse(OrbitLog.redact(
            "Authorization: Bearer abc.def-123")
            .contains("abc.def"))
        let cookie = OrbitLog.redact(
            "Cookie: session=abc123; other=def456")
        XCTAssertFalse(cookie.contains("abc123"))
        XCTAssertFalse(cookie.contains("def456"))
    }

    func testRedactKeepsOrdinaryText() {
        // auth 不得误伤 author；普通规则/节点名原样保留，
        // 否则日志没法排查。
        let out = OrbitLog.redact(
            "author=someone, 规则 DOMAIN-SUFFIX,google.com,Proxy")
        XCTAssertTrue(out.contains("someone"))
        XCTAssertTrue(out.contains("google.com"))
    }

    // MARK: - 导出报告

    func testExportReportHeaderAndContextRedaction() {
        let report = OrbitLog.exportReportText(
            context: "当前配置：节点 3，password=hunter2")
        XCTAssertTrue(report.contains("版本："))
        XCTAssertTrue(report.contains("机型："))
        XCTAssertTrue(report.contains("导出进程内存："))
        XCTAssertTrue(report.contains("当前配置：节点 3"))
        XCTAssertFalse(report.contains("hunter2"))
    }
}
