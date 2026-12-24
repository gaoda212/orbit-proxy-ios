import XCTest
@testable import Orbit

/// 内存/性能/健壮性审计轮：无界输入封顶回归。
final class MemoryPerfAuditTests: XCTestCase {

    func testImportGateRejectsOversizeConfig() {
        let huge = String(
            repeating: "#", count: ImportGate.maxConfigBytes + 1)
        let outcome = ImportGate.check(text: huge)
        XCTAssertTrue(outcome.isBlocked)
        XCTAssertTrue(outcome.blockedMessage(action: "配置导入")
            .contains("上限"))
        let merged = ImportGate.checkMerged(
            before: "[Rule]\nFINAL,DIRECT", after: huge)
        XCTAssertTrue(merged.isBlocked)
    }

    func testImportGateAcceptsNormalConfig() {
        let outcome = ImportGate.check(
            text: "[Rule]\nFINAL,DIRECT")
        XCTAssertFalse(outcome.isBlocked)
    }

    func testActiveRequestRegistryCapped() {
        let registry = ActiveRequestRegistry()
        for i in 0..<(ActiveRequestRegistry.maxEntries + 10) {
            registry.register(
                id: "r\(i)", host: "example.com", port: 443,
                policy: "DIRECT") {}
        }
        XCTAssertEqual(registry.count,
                       ActiveRequestRegistry.maxEntries)
        // 已登记条目仍可更新/注销。
        registry.register(
            id: "r0", host: "example.org", port: 80,
            policy: "DIRECT") {}
        XCTAssertEqual(registry.count,
                       ActiveRequestRegistry.maxEntries)
        registry.unregister(id: "r0")
        XCTAssertEqual(registry.count,
                       ActiveRequestRegistry.maxEntries - 1)
    }
}
