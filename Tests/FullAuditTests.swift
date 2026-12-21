import XCTest
@testable import Orbit

/// 2026-12-22 全盘检查（UI/功能/协议/菜单）修复回归：
/// REJECT 变体回写不丢、引号参数回读、平台不支持键警告。
final class FullAuditTests: XCTestCase {

    func testSurgeLineRejectVariantRoundTrips() {
        for variant in RejectVariant.allCases {
            let node = variant.node(name: "Block")
            let line = SubscriptionImport.surgeLine(for: node)
            let parsed = SurgeParser.parse(
                "[Proxy]\n\(line)\n[Rule]\nFINAL,DIRECT\n")
            let back = parsed.profile.proxies.first
            XCTAssertEqual(back?.kind, .reject, line)
            XCTAssertEqual(back?.rejectVariant, variant, line)
        }
    }

    func testParseProxyLegacyRejectVariantOption() {
        let parsed = SurgeParser.parse(
            "[Proxy]\nBlock = reject, reject-variant=reject-drop\n"
            + "[Rule]\nFINAL,DIRECT\n")
        XCTAssertEqual(parsed.profile.proxies.first?.rejectVariant,
                       .drop)
    }

    func testParseProxyQuotedCommaOptionRoundTrips() {
        let node = ProxyNode(
            name: "WS", kind: .vless, host: "example.com",
            port: 443,
            options: ["uuid": "123e4567-e89b-12d3-a456-426614174000",
                      "ws": "true",
                      "ws-headers": "Host:cdn.example.com,"
                          + "User-Agent:Orbit"])
        let line = SubscriptionImport.surgeLine(for: node)
        let parsed = SurgeParser.parse(
            "[Proxy]\n\(line)\n[Rule]\nFINAL,DIRECT\n")
        XCTAssertEqual(
            parsed.profile.proxies.first?.option("ws-headers"),
            "Host:cdn.example.com,User-Agent:Orbit", line)
    }

    func testSurgeLineSkipsSectionMergedOptions() {
        let node = ProxyNode(
            name: "SS", kind: .ss, host: "example.com", port: 8388,
            password: "secret",
            options: ["encrypt-method": "aes-256-gcm",
                      "wg-private-key": "should-not-leak",
                      "ts-auth-key": "should-not-leak"])
        let line = SubscriptionImport.surgeLine(for: node)
        XCTAssertFalse(line.contains("should-not-leak"), line)
    }

    func testUnsupportedGeneralKeysWarn() {
        let parsed = SurgeParser.parse(
            "[General]\nicmp-forwarding = true\n"
            + "hide-vpn-icon = true\n"
            + "[Proxy]\nDIRECT-NODE = direct\n"
            + "[Rule]\nFINAL,DIRECT\n")
        let warnings = parsed.issues.filter {
            $0.level == .warning && $0.message.contains("iOS 上不支持")
        }
        XCTAssertEqual(warnings.count, 2, "\(parsed.issues)")
    }

    func testOutboundModeNotificationNameStable() {
        XCTAssertEqual(
            SharedConfig.outboundModeChangedNotification,
            "com.example.orbit.outboundModeChanged")
        XCTAssertNotEqual(
            SharedConfig.outboundModeChangedNotification,
            SharedConfig.profileChangedNotification)
    }
}
