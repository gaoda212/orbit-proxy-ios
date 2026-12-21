import XCTest
@testable import Orbit

/// 首页仪表盘卡片布局、Panel icon/icon-color 解析与
/// 按钮尺寸档位的纯函数单测（UI 本身靠真机验收）。
final class HomePanelUITests: XCTestCase {

    // MARK: - 首页卡片顺序

    func testHomeCardDefaultOrderCoversAllCards() {
        XCTAssertEqual(Set(OrbitHomeCardLayout.defaultOrder),
                       Set(OrbitHomeCard.allCases))
        XCTAssertEqual(OrbitHomeCardLayout.defaultOrder.count,
                       OrbitHomeCard.allCases.count)
    }

    func testHomeCardDecodeEmptyGivesDefault() {
        XCTAssertEqual(OrbitHomeCardLayout.decode(""),
                       OrbitHomeCardLayout.defaultOrder)
    }

    func testHomeCardDecodeKeepsStoredOrderAndAppendsMissing() {
        XCTAssertEqual(
            OrbitHomeCardLayout.decode("diagnostics,rate"),
            [.diagnostics, .rate, .tailnet, .waveform])
    }

    func testHomeCardDecodeDropsUnknownAndDuplicates() {
        XCTAssertEqual(
            OrbitHomeCardLayout.decode("rate,rate,bogus,waveform"),
            [.rate, .waveform, .tailnet, .diagnostics])
    }

    func testHomeCardEncodeDecodeRoundTrip() {
        let order: [OrbitHomeCard] = [.waveform, .diagnostics,
                                      .tailnet, .rate]
        XCTAssertEqual(
            OrbitHomeCardLayout.decode(
                OrbitHomeCardLayout.encode(order)), order)
    }

    func testHomeCardReorderMoveDownAndUp() {
        let order = OrbitHomeCardLayout.defaultOrder
        // 首项拖到末尾（onMove 语义：toOffset 为原数组下标）。
        XCTAssertEqual(
            OrbitHomeCardLayout.reorder(order, fromOffsets: [0],
                                        toOffset: order.count),
            [.rate, .waveform, .diagnostics, .tailnet])
        // 末项拖到首位。
        XCTAssertEqual(
            OrbitHomeCardLayout.reorder(order,
                                        fromOffsets: [order.count - 1],
                                        toOffset: 0),
            [.diagnostics, .tailnet, .rate, .waveform])
        // 原地不动。
        XCTAssertEqual(
            OrbitHomeCardLayout.reorder(order, fromOffsets: [1],
                                        toOffset: 1), order)
    }

    // MARK: - Panel icon / icon-color

    func testPanelResolvedRawScriptEmptyFallsBackToStatic() {
        XCTAssertEqual(
            OrbitPanelIcon.resolvedRaw(script: "  ",
                                       staticValue: "bolt.fill"),
            "bolt.fill")
        XCTAssertEqual(
            OrbitPanelIcon.resolvedRaw(script: "wifi",
                                       staticValue: "bolt.fill"),
            "wifi")
        XCTAssertNil(OrbitPanelIcon.resolvedRaw(script: nil,
                                                staticValue: ""))
    }

    func testPanelSystemImageValidAndFallback() {
        XCTAssertEqual(OrbitPanelIcon.systemImage("bolt.fill"),
                       "bolt.fill")
        XCTAssertEqual(OrbitPanelIcon.systemImage(" \"bolt.fill\" "),
                       "bolt.fill")
        XCTAssertEqual(OrbitPanelIcon.systemImage("not.a.symbol.xyz"),
                       OrbitPanelIcon.fallbackImage)
        XCTAssertEqual(OrbitPanelIcon.systemImage(nil),
                       OrbitPanelIcon.fallbackImage)
        XCTAssertEqual(OrbitPanelIcon.systemImage(""),
                       OrbitPanelIcon.fallbackImage)
    }

    func testPanelColorHexForms() {
        var rgba = OrbitPanelIcon.rgbaComponents("#FF9500")
        XCTAssertEqual(rgba?.red ?? -1, 1, accuracy: 0.001)
        XCTAssertEqual(rgba?.green ?? -1, 149.0 / 255, accuracy: 0.001)
        XCTAssertEqual(rgba?.blue ?? -1, 0, accuracy: 0.001)
        XCTAssertEqual(rgba?.alpha ?? -1, 1, accuracy: 0.001)

        // #RGB 简写展开。
        rgba = OrbitPanelIcon.rgbaComponents("#f80")
        XCTAssertEqual(rgba?.red ?? -1, 1, accuracy: 0.001)
        XCTAssertEqual(rgba?.green ?? -1, 136.0 / 255, accuracy: 0.001)

        // 0x 前缀。
        rgba = OrbitPanelIcon.rgbaComponents("0x007AFF")
        XCTAssertEqual(rgba?.blue ?? -1, 1, accuracy: 0.001)

        // #RRGGBBAA：alpha 在末位（旧实现按 AARRGGBB 错位）。
        rgba = OrbitPanelIcon.rgbaComponents("#FF000080")
        XCTAssertEqual(rgba?.red ?? -1, 1, accuracy: 0.001)
        XCTAssertEqual(rgba?.green ?? -1, 0, accuracy: 0.001)
        XCTAssertEqual(rgba?.alpha ?? -1, 128.0 / 255, accuracy: 0.001)
    }

    func testPanelColorNamedAndRGBFunction() {
        XCTAssertNotNil(OrbitPanelIcon.rgbaComponents("teal"))
        XCTAssertNotNil(OrbitPanelIcon.rgbaComponents("grey"))
        let rgba = OrbitPanelIcon.rgbaComponents("rgb(10, 20, 30)")
        XCTAssertEqual(rgba?.red ?? -1, 10.0 / 255, accuracy: 0.001)
        XCTAssertEqual(rgba?.blue ?? -1, 30.0 / 255, accuracy: 0.001)
        let withAlpha = OrbitPanelIcon.rgbaComponents(
            "rgba(10,20,30,0.5)")
        XCTAssertEqual(withAlpha?.alpha ?? -1, 0.5, accuracy: 0.001)
    }

    func testPanelColorInvalidIsNil() {
        XCTAssertNil(OrbitPanelIcon.rgbaComponents(nil))
        XCTAssertNil(OrbitPanelIcon.rgbaComponents(""))
        XCTAssertNil(OrbitPanelIcon.rgbaComponents("#12"))
        XCTAssertNil(OrbitPanelIcon.rgbaComponents("not-a-color"))
        XCTAssertNil(OrbitPanelIcon.rgbaComponents("rgb(1,2)"))
    }

    // MARK: - 按钮尺寸档位（五档口径不漂移）

    // MARK: - 长列表分页（策略页/节点管理）

    func testListPagingVisibleCountClamps() {
        XCTAssertEqual(OrbitListPaging.visibleCount(
            limit: 60, total: 500), 60)
        XCTAssertEqual(OrbitListPaging.visibleCount(
            limit: 600, total: 500), 500)
        XCTAssertEqual(OrbitListPaging.visibleCount(
            limit: -1, total: 500), 0)
        XCTAssertEqual(OrbitListPaging.visibleCount(
            limit: 60, total: 0), 0)
        // 搜索时全量显示匹配项，不藏正在找的行。
        XCTAssertEqual(OrbitListPaging.visibleCount(
            limit: 60, total: 500, bypass: true), 500)
    }

    func testListPagingExpandedLimit() {
        XCTAssertEqual(OrbitListPaging.expandedLimit(
            current: 60, total: 500), 120)
        XCTAssertEqual(OrbitListPaging.expandedLimit(
            current: 480, total: 500), 500)
        XCTAssertEqual(OrbitListPaging.expandedLimit(
            current: 500, total: 500), 500)
    }

    func testListPagingLimitCoveringFocus() {
        // 选中/预计出口在第一页内：上限不变。
        XCTAssertEqual(OrbitListPaging.limitCovering(
            index: 3, limit: 60, total: 500), 60)
        // 排在分页之外：扩到它为止，对勾行不被藏住。
        XCTAssertEqual(OrbitListPaging.limitCovering(
            index: 199, limit: 60, total: 500), 200)
        // 无焦点/越界：回退普通钳制。
        XCTAssertEqual(OrbitListPaging.limitCovering(
            index: nil, limit: 60, total: 500), 60)
        XCTAssertEqual(OrbitListPaging.limitCovering(
            index: 500, limit: 60, total: 500), 60)
    }

    // MARK: - 敏感条目遮罩（Keystore/MTProto 列表）

    func testSensitiveMaskedEntry() {
        XCTAssertEqual(
            OrbitSensitiveText.maskedEntry(
                "secret = dd0123456789abcdef0123456789abcdef"),
            "secret = ••••••••")
        XCTAssertEqual(
            OrbitSensitiveText.maskedEntry("my-cert=<base64>"),
            "my-cert = ••••••••")
        // 值里带 =（base64 padding）也只遮罩、不漏尾巴。
        XCTAssertEqual(
            OrbitSensitiveText.maskedEntry("k = abc=="),
            "k = ••••••••")
        XCTAssertEqual(
            OrbitSensitiveText.maskedEntry("port ="),
            "port =")
        // 无 = 的裸值整行遮罩。
        XCTAssertEqual(
            OrbitSensitiveText.maskedEntry("bare-secret"),
            "••••••••")
    }

    func testButtonMetricsTiers() {
        XCTAssertEqual(OrbitButtonMetrics.primaryHeight, 50)
        XCTAssertEqual(OrbitButtonMetrics.secondaryHeight, 44)
        XCTAssertEqual(OrbitButtonMetrics.segmentedHeight, 44)
        XCTAssertEqual(OrbitButtonMetrics.capsuleHeight, 32)
        XCTAssertEqual(OrbitButtonMetrics.iconSize, 36)
        XCTAssertEqual(OrbitButtonMetrics.iconHitSize, 44)
        XCTAssertEqual(OrbitButtonMetrics.rowBadgeSize, 28)
    }

    // MARK: - 面板式设计 token 与格式化（学 Surge Panel Pro）

    func testPanelDesignTokens() {
        XCTAssertEqual(OrbitTheme.cardRadius, 16)
        XCTAssertEqual(OrbitTheme.pageMargin, 16)
        XCTAssertEqual(OrbitTheme.pageSpacing, 16)
        XCTAssertEqual(OrbitTheme.cardPadding, 14)
        XCTAssertEqual(OrbitTheme.cardSpacing, 10)
        XCTAssertEqual(OrbitTheme.statGridSpacing, 12)
        XCTAssertEqual(OrbitButtonMetrics.cornerRadius, 12)
    }

    func testRateAndBytesPartsSplit() {
        XCTAssertEqual(formatRateParts(0).value, "0")
        XCTAssertEqual(formatRateParts(0).unit, "B/s")
        let rate = formatRateParts(1536)
        XCTAssertEqual(rate.value, "1.5")
        XCTAssertEqual(rate.unit, "KB/s")
        let bytes = formatBytesParts(2 * 1024 * 1024)
        XCTAssertEqual(bytes.value, "2.0")
        XCTAssertEqual(bytes.unit, "MB")
    }

    func testGradientBarRatioClamp() {
        XCTAssertEqual(OrbitGradientBar.clampedRatio(0), 0.02,
                       accuracy: 0.0001)
        XCTAssertEqual(OrbitGradientBar.clampedRatio(0.5), 0.5,
                       accuracy: 0.0001)
        XCTAssertEqual(OrbitGradientBar.clampedRatio(2), 1,
                       accuracy: 0.0001)
        XCTAssertEqual(OrbitGradientBar.clampedRatio(.nan), 0.02,
                       accuracy: 0.0001)
        XCTAssertEqual(OrbitGradientBar.clampedRatio(.infinity),
                       0.02, accuracy: 0.0001)
    }
}
