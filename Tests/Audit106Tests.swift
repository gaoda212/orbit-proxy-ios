import XCTest
@testable import Orbit

/// 1.0.6 回归：订阅 UA 重试链与错误页判定、
/// 兜底运行中变更包编解码/净化。
final class Audit106Tests: XCTestCase {

    // MARK: 订阅 UA

    func testSubscriptionUserAgentsSurgeFirst() {
        let agents = RemoteResources.subscriptionUserAgents
        XCTAssertFalse(agents.isEmpty)
        // 首选必须是面板白名单内的 Surge 兼容标识，
        // 不再是写死的 Orbit/0.1。
        XCTAssertTrue(agents[0].hasPrefix("Surge"))
        XCTAssertFalse(agents.contains { $0.contains("Orbit/0.1") })
        XCTAssertEqual(Set(agents).count, agents.count)
    }

    func testRetryableHTTPStatus() {
        for code in [401, 403, 404, 406] {
            XCTAssertTrue(
                RemoteResources.isRetryableHTTPStatus(code),
                "\(code) 应换 UA 重试")
        }
        for code in [200, 400, 429, 500, 503] {
            XCTAssertFalse(
                RemoteResources.isRetryableHTTPStatus(code),
                "\(code) 不应换 UA 重试")
        }
    }

    func testHTMLErrorPageDetection() {
        XCTAssertTrue(RemoteResources.looksLikeHTMLErrorPage(
            "<!DOCTYPE html><html><body>login</body></html>"))
        XCTAssertTrue(RemoteResources.looksLikeHTMLErrorPage(
            "<html><head><title>403</title></head></html>"))
        // Surge 配置文本与节点链接不是错误页。
        XCTAssertFalse(RemoteResources.looksLikeHTMLErrorPage(
            "[General]\nloglevel = notify\n[Proxy]\n"
            + "HK = socks5, hk.example.com, 1080\n"))
        XCTAssertFalse(RemoteResources.looksLikeHTMLErrorPage(
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ@"
            + "hk.example.com:8388#HK"))
        XCTAssertFalse(RemoteResources.looksLikeHTMLErrorPage(""))
    }

    // MARK: 兜底运行中变更包

    func testRuntimeUpdateRoundtrip() {
        let update = TunnelRuntimeUpdate(
            selections: ["Proxy": "HK"],
            explicitSelections: ["Proxy"],
            outboundMode: "global-proxy",
            globalPolicy: "Proxy")
        let data = update.providerMessageData()
        XCTAssertNotNil(data)
        XCTAssertEqual(
            data.flatMap {
                TunnelRuntimeUpdate.parse(messageData: $0)
            },
            update)
        // 纯文本消息与损坏包不误解析。
        XCTAssertNil(TunnelRuntimeUpdate.parse(
            messageData: Data("logs".utf8)))
        XCTAssertNil(TunnelRuntimeUpdate.parse(
            messageData: Data("runtime-update:{bad".utf8)))
        XCTAssertNil(TunnelRuntimeUpdate.parse(
            messageData: Data()))
    }

    func testRuntimeUpdateSanitized() {
        let dirty = TunnelRuntimeUpdate(
            selections: [
                " Proxy ": " HK ",
                "": "X",
                "Empty": "  ",
                String(repeating: "G", count: 600): "HK",
            ],
            explicitSelections: ["Proxy", "", "  "],
            outboundMode: "bogus",
            globalPolicy: "  ")
        let clean = dirty.sanitized()
        XCTAssertEqual(clean.selections, ["Proxy": "HK"])
        XCTAssertEqual(clean.explicitSelections, ["Proxy"])
        XCTAssertEqual(clean.outboundMode, "rule")
        XCTAssertNil(clean.globalPolicy)

        for mode in ["rule", "direct", "global-proxy"] {
            let update = TunnelRuntimeUpdate(
                selections: [:], explicitSelections: [],
                outboundMode: mode, globalPolicy: "Proxy")
            XCTAssertEqual(update.sanitized().outboundMode, mode)
            XCTAssertEqual(update.sanitized().globalPolicy, "Proxy")
        }
    }
}
