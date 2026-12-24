import XCTest
@testable import Orbit

/// 导入覆盖前留快照：订阅导入（分享扩展/扫码/深链/
/// 配置页共用 importSubscription）与托管配置更新
/// 覆盖前必须留快照，用户误导入能从版本快照恢复；
/// 内容没变、占位起始配置不留垃圾快照。
final class ImportSnapshotTests: XCTestCase {

    private let realProfile = """
    [Proxy]
    HK = socks5, hk.example.com, 1080

    [Proxy Group]
    Proxy = select, HK, DIRECT

    [Rule]
    FINAL,Proxy
    """

    func testShouldRecordImportSnapshot() {
        // 真实配置被新内容覆盖：留。
        XCTAssertTrue(AppState.shouldRecordImportSnapshot(
            current: realProfile,
            newText: realProfile + "\n# 新订阅\n"))
        // 内容没变：不留。
        XCTAssertFalse(AppState.shouldRecordImportSnapshot(
            current: realProfile, newText: realProfile))
        // 占位起始/示例配置无恢复价值：不留。
        XCTAssertFalse(AppState.shouldRecordImportSnapshot(
            current: SampleProfile.starterText,
            newText: realProfile))
        XCTAssertFalse(AppState.shouldRecordImportSnapshot(
            current: SampleProfile.text,
            newText: realProfile))
        // 改过一行的起始配置不再是占位：留。
        XCTAssertTrue(AppState.shouldRecordImportSnapshot(
            current: SampleProfile.starterText + "\n# 我的\n",
            newText: realProfile))
    }

    /// recording 只动被覆盖配置的快照表：托管配置
    /// 更新另一份（非激活）配置时，其它配置的快照
    /// 不丢、不串。
    func testRecordingKeepsOtherProfiles() {
        let other = ProfileSnapshot(
            profileID: "other", label: "编辑",
            text: "other-text")
        let before = ProfileSnapshot(
            profileID: "mine",
            createdAt: Date(timeIntervalSince1970: 100),
            label: "编辑", text: "mine-old")
        let recorded = ProfileSnapshot.recording(
            ProfileSnapshot(
                profileID: "mine",
                createdAt: Date(timeIntervalSince1970: 200),
                label: "托管配置更新前", text: "mine-before"),
            into: [other, before])
        XCTAssertEqual(recorded.count, 3)
        XCTAssertEqual(
            recorded.first { $0.profileID == "other" }?.text,
            "other-text")
        let mine = recorded
            .filter { $0.profileID == "mine" }
            .sorted { $0.createdAt > $1.createdAt }
        XCTAssertEqual(mine.map(\.text),
                       ["mine-before", "mine-old"])
        XCTAssertEqual(mine.first?.label, "托管配置更新前")
    }

    /// 同配置最新快照文本相同：整表不变，不重复留
    /// （重复导入同一订阅不刷爆快照表）。
    func testRecordingDedupesSameText() {
        let existing = ProfileSnapshot(
            profileID: "mine",
            createdAt: Date(timeIntervalSince1970: 200),
            label: "订阅导入前", text: "same")
        let recorded = ProfileSnapshot.recording(
            ProfileSnapshot(
                profileID: "mine",
                createdAt: Date(timeIntervalSince1970: 300),
                label: "订阅导入前", text: "same"),
            into: [existing])
        XCTAssertEqual(recorded, [existing])
    }

    /// 每配置上限 30：记满后丢最旧，其它配置不受
    /// 影响。
    func testRecordingCapsPerProfile() {
        var all: [ProfileSnapshot] = []
        for i in 0..<35 {
            all = ProfileSnapshot.recording(
                ProfileSnapshot(
                    profileID: "mine",
                    createdAt: Date(
                        timeIntervalSince1970: Double(i)),
                    label: "编辑\(i)", text: "text\(i)"),
                into: all)
        }
        let mine = all.filter { $0.profileID == "mine" }
        XCTAssertEqual(mine.count, 30)
        XCTAssertEqual(
            mine.max { $0.createdAt < $1.createdAt }?.text,
            "text34")
        XCTAssertFalse(mine.contains { $0.text == "text0" })
    }
}
