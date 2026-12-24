import XCTest
@testable import Orbit

/// 全局内存预算（常态 ≤20MB / 峰值 ≤50MB）分级与准入。
final class MemoryBudgetTests: XCTestCase {

    func testTierBoundaries() {
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 0),
                       .normal)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 19.9),
                       .normal)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 20),
                       .elevated)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 29.9),
                       .elevated)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 30),
                       .high)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 39.9),
                       .high)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 40),
                       .critical)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 50),
                       .critical)
    }

    func testTierLimitsTightenMonotonically() {
        let tiers: [MemoryBudget.Tier] =
            [.normal, .elevated, .high, .critical]
        for i in 1..<tiers.count {
            XCTAssertLessThan(tiers[i].maxConnections,
                              tiers[i - 1].maxConnections)
            XCTAssertLessThanOrEqual(tiers[i].maxBodyCollects,
                                     tiers[i - 1].maxBodyCollects)
        }
        // 临界档拒新连接、停 body 收集、关抓包：
        // 给 50MB 硬上限留刹车距离。
        XCTAssertEqual(MemoryBudget.Tier.critical
            .maxConnections, 0)
        XCTAssertEqual(MemoryBudget.Tier.critical
            .maxBodyCollects, 0)
        XCTAssertFalse(MemoryBudget.Tier.high.captureAllowed)
        XCTAssertTrue(MemoryBudget.Tier.elevated.captureAllowed)
        XCTAssertTrue(MemoryBudget.Tier.normal.captureAllowed)
    }

    func testAcquireReleaseIdempotent() {
        MemoryBudget.resetForTesting()
        defer { MemoryBudget.resetForTesting() }
        let (token, reason) = MemoryBudget
            .acquireConnection(ingress: "测试")
        // 测试进程 footprint 未知：非临界档应准入；
        // 若恰在临界档，拒绝必须带原因。
        if let token {
            XCTAssertNil(reason)
            XCTAssertEqual(
                MemoryBudget.activeConnectionCount, 1)
            MemoryBudget.releaseConnection(token)
            MemoryBudget.releaseConnection(token)
            XCTAssertEqual(
                MemoryBudget.activeConnectionCount, 0)
        } else {
            XCTAssertNotNil(reason)
            XCTAssertEqual(
                MemoryBudget.activeConnectionCount, 0)
        }
    }

    /// mmap 逐行流式解析与整文本解析等价
    /// （geosite/CN 启动不整载的回归守卫）。
    func testMappedLinesParseEquivalence() throws {
        let geosite = """
        - name: google
          - "domain:google.com"
          - "full:www.google.com"
          - "keyword:google"
        - name: cn
          - "domain:example.cn"
        """
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("dlc.yml")
        try geosite.write(to: url, atomically: true,
                          encoding: .utf8)
        let lines = try XCTUnwrap(
            RemoteResources.MappedLines(url: url))
        let streamed = RemoteResources.parseGeosite(
            lines: lines, listName: "google")
        let whole = RemoteResources.parseGeosite(
            text: geosite, listName: "google")
        XCTAssertEqual(streamed, whole)
        XCTAssertEqual(streamed?.count, 3)

        let china = "server=/example.com/114.114.114.114\n"
            + "server=/test.cn/223.5.5.5"
        let chinaURL = dir.appendingPathComponent("cn.conf")
        try china.write(to: chinaURL, atomically: true,
                        encoding: .utf8)
        let chinaLines = try XCTUnwrap(
            RemoteResources.MappedLines(url: chinaURL))
        XCTAssertEqual(
            RemoteResources.parseChinaDomains(
                lines: chinaLines),
            RemoteResources.parseChinaDomains(text: china))
    }
}
