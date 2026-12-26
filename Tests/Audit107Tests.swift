import XCTest
@testable import Orbit

/// 1.0.7 回归：MemoryBudget critical 保底名额、
/// 订阅缓存内容校验防污染、Fake-IP 地址判定。
final class Audit107Tests: XCTestCase {

    func testCriticalKeepsReserveSlots() {
        // critical 保底名额非 0：全拒会让用户感知
        // 整个网络不通；仍须严于 high 档。
        XCTAssertGreaterThan(
            MemoryBudget.Tier.critical.maxConnections, 0)
        XCTAssertLessThan(
            MemoryBudget.Tier.critical.maxConnections,
            MemoryBudget.Tier.high.maxConnections)
    }

    func testCachedContentValidation() {
        // HTML 错误页/空内容不算有效缓存（防污染）。
        XCTAssertFalse(RemoteResources.isValidCachedContent(
            "<!DOCTYPE html><html><body>login</body></html>",
            isRuleSet: false, isPolicyPath: true))
        XCTAssertFalse(RemoteResources.isValidCachedContent(
            "  \n ", isRuleSet: false, isPolicyPath: true))
        // policy-path 解析不出节点无效。
        XCTAssertFalse(RemoteResources.isValidCachedContent(
            "not a subscription",
            isRuleSet: false, isPolicyPath: true))
        // 规则集解析不出规则无效。
        XCTAssertFalse(RemoteResources.isValidCachedContent(
            "# only a comment",
            isRuleSet: true, isPolicyPath: false))
        // 有效规则集通过。
        XCTAssertTrue(RemoteResources.isValidCachedContent(
            "DOMAIN-SUFFIX,example.com",
            isRuleSet: true, isPolicyPath: false))
    }

    func testFakeIPAddressDetection() {
        XCTAssertTrue(Upstream.isFakeIPAddress("198.18.0.1"))
        XCTAssertTrue(Upstream.isFakeIPAddress("198.19.255.254"))
        XCTAssertFalse(Upstream.isFakeIPAddress("198.20.0.1"))
        XCTAssertFalse(Upstream.isFakeIPAddress("8.8.8.8"))
        XCTAssertFalse(Upstream.isFakeIPAddress("example.com"))
        XCTAssertFalse(Upstream.isFakeIPAddress("2001:db8::1"))
    }
}
