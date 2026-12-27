import XCTest
@testable import Orbit

/// 1.0.13 全盘检查回归：深链重复 query 键不崩且
/// 只提取目标（确认后才导入）、日志脱敏覆盖无 @
/// 整段 base64 分享链接、文件导入有界读取。
final class Audit1013Tests: XCTestCase {

    // MARK: 深链目标提取

    func testDeepLinkDuplicateQueryKeysDoNotCrash() {
        let url = URL(string:
            "clash://install-config?url=https://a.example/x.conf"
            + "&url=https://b.example/y.conf")!
        XCTAssertEqual(
            OrbitApp.deepLinkImportTarget(url),
            "https://a.example/x.conf")
    }

    func testDeepLinkRejectsNonHTTPAndOversize() {
        XCTAssertNil(OrbitApp.deepLinkImportTarget(
            URL(string: "orbit://add?url=file:///etc/passwd")!))
        XCTAssertNil(OrbitApp.deepLinkImportTarget(
            URL(string: "orbit://add?other=https://a.example")!))
        let long = "https://a.example/"
            + String(repeating: "x", count: 2100)
        XCTAssertNil(OrbitApp.deepLinkImportTarget(
            URL(string: "orbit://add?url=\(long)")!))
    }

    func testDeepLinkSubscriptionParam() {
        let url = URL(string:
            "pipe://add?subscription=https://a.example/sub")!
        XCTAssertEqual(
            OrbitApp.deepLinkImportTarget(url),
            "https://a.example/sub")
    }

    // MARK: 日志脱敏（无 @ 整段 base64 分享链接）

    func testRedactLegacyShareLinks() {
        let ss = OrbitLog.redact(
            "导入 ss://YWVzLTI1Ni1nY206cGFzc3dvcmRAMTAuMC4wLjE6ODM4OA== 失败")
        XCTAssertFalse(ss.contains("YWVzLTI1Ni1nY206"))
        XCTAssertTrue(ss.contains("ss://•••"))
        let vmess = OrbitLog.redact(
            "vmess://eyJ2IjoiMiIsInBzIjoiSFsiLCJhZGQiOiIxMC4wLjAuMSJ9")
        XCTAssertFalse(vmess.contains("eyJ2IjoiMiI"))
        XCTAssertTrue(vmess.contains("vmess://•••"))
        let ssr = OrbitLog.redact(
            "ssr://MTAuMC4wLjE6ODM4ODpvcmlnaW46YWVzLTI1Ni1nY206cGxhaW46")
        XCTAssertFalse(ssr.contains("MTAuMC4wLjE6"))
    }

    func testRedactKeepsOrdinaryText() {
        XCTAssertEqual(
            OrbitLog.redact("TCP 新连接 example.com 经 HK"),
            "TCP 新连接 example.com 经 HK")
    }

    // MARK: 有界文件读取

    func testBoundedFileReadRejectsOversize() throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "orbit-audit1013-\(UUID().uuidString).txt")
        try Data(repeating: 0x61, count: 4096).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        XCTAssertNil(OrbitBoundedFileRead.data(
            url: url, maxBytes: 1024))
        XCTAssertEqual(
            OrbitBoundedFileRead.data(url: url, maxBytes: 4096)?
                .count,
            4096)
        XCTAssertNil(OrbitBoundedFileRead.text(
            url: url, maxBytes: 1024))
    }

    func testBoundedFileReadText() throws {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "orbit-audit1013-\(UUID().uuidString).conf")
        try Data("[Proxy]\n".utf8).write(to: url)
        defer { try? FileManager.default.removeItem(at: url) }
        XCTAssertEqual(
            OrbitBoundedFileRead.text(url: url), "[Proxy]\n")
    }
}
