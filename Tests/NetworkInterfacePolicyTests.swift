import XCTest
@testable import Orbit

/// 任务A网络接口：Wi-Fi/蜂窝并用、CELLULAR 语义、
/// underlying 上一跳、WG/TS 入站与直通端口的回归测试。
final class NetworkInterfacePolicyTests: XCTestCase {

    private let privateKey =
        "ERERERERERERERERERERERERERERERERERERERERERE="
    private let publicKey =
        "IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI="

    // MARK: Hybrid 优先级与两种模式

    func testHybridPrecedence() {
        // 节点 hybrid 覆盖 SSID/全局。
        XCTAssertEqual(
            NetworkInterfacePolicy.hybridMode(
                nodeOptions: ["hybrid": "off"],
                effectiveGeneral: ["cellular-fallback": "hybrid",
                                   "all-hybrid": "true"]),
            .off)
        XCTAssertEqual(
            NetworkInterfacePolicy.hybridMode(
                nodeOptions: ["hybrid": "wifi-assist"],
                effectiveGeneral: ["all-hybrid": "true"]),
            .wifiAssist)
        // SSID cellular-fallback 覆盖全局开关。
        XCTAssertEqual(
            NetworkInterfacePolicy.hybridMode(
                nodeOptions: [:],
                effectiveGeneral: ["cellular-fallback": "off",
                                   "wifi-assist": "true"]),
            .off)
        XCTAssertEqual(
            NetworkInterfacePolicy.hybridMode(
                nodeOptions: [:],
                effectiveGeneral: ["cellular-fallback": "hybrid"]),
            .always)
        // 全局：all-hybrid=始终并用，wifi-assist=不佳时辅助。
        XCTAssertEqual(
            NetworkInterfacePolicy.hybridMode(
                nodeOptions: [:],
                effectiveGeneral: ["all-hybrid": "true",
                                   "wifi-assist": "true"]),
            .always)
        XCTAssertEqual(
            NetworkInterfacePolicy.hybridMode(
                nodeOptions: [:],
                effectiveGeneral: ["wifi-assist": "true"]),
            .wifiAssist)
        XCTAssertEqual(
            NetworkInterfacePolicy.hybridMode(
                nodeOptions: ["hybrid": "auto"],
                effectiveGeneral: [:]),
            .off)
    }

    func testLocalTargetExemption() {
        for host in ["localhost", "printer.local", "127.0.0.1",
                     "192.168.1.1", "10.0.0.5", "172.16.0.1",
                     "169.254.1.1", "100.64.0.1", "::1",
                     "fe80::1", "fd00::1"] {
            XCTAssertTrue(
                NetworkInterfacePolicy.isLocalTarget(host), host)
        }
        for host in ["example.com", "8.8.8.8", "1.1.1.1",
                     "2606:4700:4700::1111"] {
            XCTAssertFalse(
                NetworkInterfacePolicy.isLocalTarget(host), host)
        }
    }

    // MARK: CELLULAR / CELLULAR-ONLY 语义

    func testCellularPreferredVsOnlyRequired() {
        XCTAssertEqual(
            NetworkInterfacePolicy.interfacePreference(
                nodeOptions: ProxyNode.cellular.options),
            .preferred("cellular"))
        XCTAssertEqual(
            NetworkInterfacePolicy.interfacePreference(
                nodeOptions: ProxyNode.cellularOnly.options),
            .required("cellular"))
        XCTAssertEqual(
            NetworkInterfacePolicy.interfacePreference(
                nodeOptions: ["interface": "wifi"]),
            .required("wifi"))
        XCTAssertEqual(
            NetworkInterfacePolicy.interfacePreference(
                nodeOptions: [:]),
            .any)
    }

    // MARK: 配置校验

    func testHybridAndSSIDValidation() {
        XCTAssertFalse(SurgeParser.parse("""
        [General]
        wifi-assist = true
        [SSID Setting]
        SSID:HomeWiFi cellular-fallback=wifi-assist
        [Rule]
        FINAL,DIRECT
        """).hasErrors)
        XCTAssertTrue(SurgeParser.parse("""
        [SSID Setting]
        SSID:HomeWiFi cellular-fallback=bogus
        [Rule]
        FINAL,DIRECT
        """).hasErrors)
        XCTAssertTrue(SurgeParser.parse("""
        [General]
        all-hybrid = maybe
        [Rule]
        FINAL,DIRECT
        """).hasErrors)
        XCTAssertTrue(SurgeParser.parse("""
        [Proxy]
        N = ss, example.com, 8388, encrypt-method=aes-128-gcm, password=x, hybrid=bogus
        [Rule]
        FINAL,N
        """).hasErrors)
        XCTAssertTrue(SurgeParser.parse("""
        [Proxy]
        N = ss, example.com, 8388, encrypt-method=aes-128-gcm, password=x, interface=bogus!!
        [Rule]
        FINAL,N
        """).hasErrors)
    }

    func testUnderlyingBuiltinValidation() {
        for name in ["CELLULAR", "CELLULAR-ONLY", "HYBRID",
                     "NO-HYBRID", "DIRECT"] {
            XCTAssertFalse(SurgeParser.parse("""
            [Proxy]
            N = ss, example.com, 8388, encrypt-method=aes-128-gcm, password=x, underlying-proxy=\(name)
            [Rule]
            FINAL,N
            """).hasErrors, name)
        }
        XCTAssertTrue(SurgeParser.parse("""
        [Proxy]
        N = ss, example.com, 8388, encrypt-method=aes-128-gcm, password=x, underlying-proxy=REJECT
        [Rule]
        FINAL,N
        """).hasErrors)
        XCTAssertTrue(SurgeParser.parse("""
        [Proxy]
        N = ss, example.com, 8388, encrypt-method=aes-128-gcm, password=x, underlying-proxy=NOPE
        [Rule]
        FINAL,N
        """).hasErrors)
    }

    // MARK: WireGuard 入站/直通/监听与握手探活判定

    func testWireGuardInlineInboundKeys() throws {
        let result = SurgeParser.parse("""
        [Proxy]
        WG = wireguard, private-key=\(privateKey), public-key=\(publicKey), allowed-ips="0.0.0.0/0", endpoint=vpn.example.com:51820, self-ip=10.0.0.2, listen-port=51821, allow-peer-access=true, accept-incoming=true, peer-passthrough-ports="22, 443"
        [Rule]
        FINAL,WG
        """)
        let node = try XCTUnwrap(result.profile.proxies.first)
        XCTAssertEqual(node.option("wg-listen-port"), "51821")
        XCTAssertEqual(node.option("wg-allow-peer-access"), "true")
        XCTAssertEqual(node.option("wg-accept-incoming"), "true")
        let json = try RustProtocols.configJSON(node: node)
        XCTAssertTrue(json.contains("\"wg_listen_port\":51821"), json)
        XCTAssertTrue(json.contains("\"wg_allow_peer_access\":true"), json)
        XCTAssertTrue(json.contains("\"wg_accept_incoming\":true"), json)
        XCTAssertTrue(json.contains("\"wg_peer_ports\":[22,443]"), json)
    }

    func testWireGuardSectionCommonKeysUnprefixed() throws {
        let result = SurgeParser.parse("""
        [Proxy]
        WG = wireguard, section-name=home, underlying-proxy=CELLULAR-ONLY
        [WireGuard home]
        private-key = \(privateKey)
        self-ip = 10.8.0.1
        listen-port = 51820
        allow-peer-access = true
        accept-incoming = false
        peer-passthrough-ports = 22, 8080
        peer = (public-key = \(publicKey), allowed-ips = 10.8.0.2/32)
        [Rule]
        FINAL,WG
        """)
        XCTAssertFalse(result.hasErrors, "\(result.issues)")
        let node = try XCTUnwrap(result.profile.proxies.first)
        let json = try RustProtocols.configJSON(node: node)
        // CELLULAR-ONLY 上一跳：必需绑定语义写入 bind_*。
        XCTAssertTrue(json.contains("\"bind_required\":true"), json)
        XCTAssertTrue(json.contains("\"bind_fallback\":false"), json)
        XCTAssertTrue(json.contains("\"wg_accept_incoming\":false"), json)
        XCTAssertTrue(json.contains("\"wg_peer_ports\":[22,8080]"), json)
    }

    func testWireGuardHandshakeProbeDecision() {
        let bare = ProxyNode(name: "WG", kind: .wireguard)
        XCTAssertTrue(
            LatencyTester.wireGuardUsesHandshakeProbe(node: bare))
        let withURL = ProxyNode(
            name: "WG", kind: .wireguard,
            options: ["test-url": "https://example.com"])
        XCTAssertFalse(
            LatencyTester.wireGuardUsesHandshakeProbe(node: withURL))
        let withDNS = ProxyNode(
            name: "WG", kind: .wireguard,
            options: ["wg-dns-server": "10.0.0.1"])
        XCTAssertFalse(
            LatencyTester.wireGuardUsesHandshakeProbe(node: withDNS))
        let other = ProxyNode(name: "SS", kind: .ss)
        XCTAssertFalse(
            LatencyTester.wireGuardUsesHandshakeProbe(node: other))
    }

    // MARK: Tailscale 直通端口与 accept 分离

    func testTailscalePassthroughAndAccept() throws {
        let result = SurgeParser.parse("""
        [Proxy]
        TS = tailscale, section-name=home, underlying-proxy=CELLULAR
        [Tailscale home]
        auth-key = tskey-auth-example
        listen-port = 41641
        allow-peer-access = true
        accept-incoming = true
        peer-passthrough-ports = 22, 443
        [Rule]
        FINAL,TS
        """)
        let node = try XCTUnwrap(result.profile.proxies.first)
        let json = try RustProtocols.configJSON(node: node)
        XCTAssertTrue(json.contains("\"listen_port\":41641"), json)
        XCTAssertTrue(json.contains("\"allow_peer_access\":true"), json)
        XCTAssertTrue(json.contains("\"accept_incoming\":true"), json)
        XCTAssertTrue(json.contains("\"peer_ports\":[22,443]"), json)
        // CELLULAR 上一跳：偏好绑定语义（失败回退）。
        XCTAssertTrue(json.contains("\"bind_fallback\":true"), json)
        XCTAssertTrue(json.contains("\"bind_required\":false"), json)
    }
}
