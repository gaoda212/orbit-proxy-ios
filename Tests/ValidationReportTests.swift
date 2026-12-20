import XCTest
@testable import Orbit

/// 用户截图校验报告 13 条回归：snell/tailscale 的
/// block-quic 参数、Rust 协议库未编入误报、PROTOCOL,STUN、
/// [MTProto] 内置服务端、smart 组逐组警告。
final class ValidationReportTests: XCTestCase {
    func testScreenshotProfileHasNoFalseIssues() {
        let result = SurgeParser.parse("""
        [General]
        block-quic = per-policy
        [Proxy]
        SN5 = snell, sn.example.com, 8443, psk=placeholder-psk, version=5, block-quic=on
        TS = tailscale, auth-key=tskey-auth-example, hostname=ios, block-quic=adaptive
        [Proxy Group]
        Home = smart, SN5, TS
        United States = smart, SN5
        US = smart, SN5, TS
        SG = smart, TS
        EMBY = smart, SN5
        [Rule]
        PROTOCOL,STUN,REJECT
        PROTOCOL,QUIC,REJECT
        FINAL,Home
        [MTProto]
        interface = 127.0.0.1
        port = 8444
        secret = 0123456789abcdef0123456789abcdef
        """)
        let messages = result.issues.map(\.message)
        XCTAssertFalse(messages.contains { $0.contains("block-quic") },
                       "\(messages)")
        XCTAssertFalse(messages.contains {
            $0.contains("RUST_PROTOCOLS_ENABLED")
        }, "\(messages)")
        XCTAssertFalse(messages.contains { $0.contains("PROTOCOL,STUN") },
                       "\(messages)")
        XCTAssertFalse(messages.contains { $0.contains("smart 组") },
                       "\(messages)")
        XCTAssertFalse(messages.contains {
            $0.contains("[MTProto]") && $0.contains("未运行")
        }, "\(messages)")
    }

    func testInvalidBlockQUICValueIsError() {
        let result = SurgeParser.parse("""
        [Proxy]
        SN5 = snell, sn.example.com, 8443, psk=placeholder-psk, version=5, block-quic=maybe
        [Rule]
        FINAL,SN5
        """)
        XCTAssertTrue(result.issues.contains {
            $0.level == .error && $0.message.contains("block-quic=maybe")
        }, "\(result.issues.map(\.message))")
    }

    func testInvalidProtocolValueStillWarns() {
        let result = SurgeParser.parse("""
        [Rule]
        PROTOCOL,BOGUS,REJECT
        FINAL,DIRECT
        """)
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("PROTOCOL,BOGUS")
        })
    }

    func testBlockQUICPolicySemantics() {
        let decider = BlockQUICDecider()
        let snell = ProxyNode(
            name: "SN", kind: .snell, host: "sn.example.com",
            port: 8443, options: ["block-quic": "off"])
        XCTAssertFalse(decider.shouldBlock(
            host: "example.com", node: snell, general: [:]))
        let tailscale = ProxyNode(
            name: "TS", kind: .tailscale,
            options: ["block-quic": "on"])
        XCTAssertTrue(decider.shouldBlock(
            host: "example.com", node: tailscale, general: [:]))
    }
}
