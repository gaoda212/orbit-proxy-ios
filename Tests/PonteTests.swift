import XCTest
@testable import Orbit

/// Ponte 经 Tailscale 实现：DEVICE:<name> 策略解析、
/// <name>.sgponte 隐式路由、[Ponte] 段校验。
final class PonteTests: XCTestCase {

    private func parse(_ text: String) -> SurgeParser.Result {
        SurgeParser.parse(text)
    }

    func testDevicePolicyResolvesToDerivedTailscaleNode() {
        let result = parse("""
        [Proxy]
        TS = tailscale, auth-key=tskey-auth-example, hostname=ios
        [Ponte]
        tailscale = TS
        device-homemac = homemac.tail1234.ts.net
        [Rule]
        IP-CIDR,192.168.30.0/24,DEVICE:HomeMac
        FINAL,DIRECT
        """)
        XCTAssertFalse(result.issues.contains {
            $0.level == .error
        }, "\(result.issues.map(\.message))")
        let engine = RuleEngine(profile: result.profile)
        let decision = engine.decision(host: "192.168.30.10")
        XCTAssertEqual(decision.node.kind, .tailscale)
        XCTAssertEqual(decision.node.name, "DEVICE:HomeMac")
        XCTAssertEqual(
            decision.node.option("ponte-device"),
            "homemac.tail1234.ts.net")
        XCTAssertEqual(
            decision.node.option("ponte-carrier"), "TS")
        XCTAssertEqual(
            decision.node.option("ts-accept-routes"), "true")
        // 派生节点 configJSON 下发 ponte_device 且不报
        // 未知参数（身份按承载节点查，不另注册）。
        let json = try? RustProtocols.configJSON(
            node: decision.node)
        XCTAssertTrue(
            json?.contains("\"ponte_device\"") ?? false,
            json ?? "nil")
    }

    func testSgponteHostImplicitlyRoutesViaDevice() {
        let result = parse("""
        [Proxy]
        TS = tailscale, auth-key=tskey-auth-example, hostname=ios
        [Rule]
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: result.profile)
        // 无 [Ponte] 段、恰好一个 tailscale 节点：自动承载。
        let decision = engine.decision(host: "homemac.sgponte")
        XCTAssertEqual(decision.rule, "PONTE-SGPONTE")
        XCTAssertEqual(decision.node.kind, .tailscale)
        XCTAssertEqual(
            decision.node.option("ponte-device"), "homemac")
        let candidates = engine.decisionCandidates(
            host: "nas.sgponte")
        XCTAssertEqual(candidates.nodes.first?.kind, .tailscale)
        XCTAssertEqual(
            candidates.nodes.first?.option("ponte-device"),
            "nas")
    }

    func testDevicePolicyWithoutCarrierRejectsAndErrors() {
        let result = parse("""
        [Proxy]
        SK = socks5, sk.example.com, 1080
        [Rule]
        IP-CIDR,192.168.30.0/24,DEVICE:HomeMac
        FINAL,DIRECT
        """)
        XCTAssertTrue(result.issues.contains {
            $0.level == .error
                && $0.message.contains("[Ponte]")
        }, "\(result.issues.map(\.message))")
        // 不静默直连到本机同网段。
        let engine = RuleEngine(profile: result.profile)
        XCTAssertEqual(
            engine.decision(host: "192.168.30.10").node.kind,
            .reject)
    }

    func testMultipleTailscaleNodesRequireExplicitCarrier() {
        let result = parse("""
        [Proxy]
        TS1 = tailscale, auth-key=tskey-auth-example, hostname=ios
        TS2 = tailscale, auth-key=tskey-auth-example, hostname=ios2
        [Rule]
        IP-CIDR,192.168.30.0/24,DEVICE:HomeMac
        FINAL,DIRECT
        """)
        XCTAssertTrue(result.issues.contains {
            $0.level == .error
                && $0.message.contains("tailscale=")
        }, "\(result.issues.map(\.message))")

        let named = parse("""
        [Proxy]
        TS1 = tailscale, section-name=home-net
        TS2 = tailscale, auth-key=tskey-auth-example, hostname=ios2
        [Tailscale home-net]
        auth-key = tskey-auth-example
        hostname = ios
        [Ponte]
        tailscale = home-net
        [Rule]
        IP-CIDR,192.168.30.0/24,DEVICE:HomeMac
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: named.profile)
        let node = engine.decision(host: "192.168.30.10").node
        XCTAssertEqual(node.option("ponte-carrier"), "TS1")
    }

    func testDisabledPonteRejects() {
        let result = parse("""
        [Proxy]
        TS = tailscale, auth-key=tskey-auth-example, hostname=ios
        [Ponte]
        enabled = false
        [Rule]
        IP-CIDR,192.168.30.0/24,DEVICE:HomeMac
        FINAL,DIRECT
        """)
        XCTAssertTrue(result.issues.contains {
            $0.level == .error
                && $0.message.contains("enabled=false")
        }, "\(result.issues.map(\.message))")
        let engine = RuleEngine(profile: result.profile)
        XCTAssertEqual(
            engine.decision(host: "192.168.30.10").node.kind,
            .reject)
    }

    func testSurgeRelayKeysValidatedNotSilentlyApplied() {
        let result = parse("""
        [Proxy]
        TS = tailscale, auth-key=tskey-auth-example, hostname=ios
        Relay = socks5, relay.example.com, 1080
        [Ponte]
        client-proxy-name = Relay
        server-proxy-name = Nope
        bogus-key = 1
        [Rule]
        FINAL,DIRECT
        """)
        let messages = result.issues.map(\.message)
        XCTAssertTrue(messages.contains {
            $0.contains("client-proxy-name=Relay")
                && $0.contains("不生效")
        }, "\(messages)")
        XCTAssertTrue(result.issues.contains {
            $0.level == .error
                && $0.message.contains("server-proxy-name=Nope")
        }, "\(messages)")
        XCTAssertTrue(messages.contains {
            $0.contains("未知参数 bogus-key")
        }, "\(messages)")
    }

    func testDevicePolicyInGroupMember() {
        let result = parse("""
        [Proxy]
        TS = tailscale, auth-key=tskey-auth-example, hostname=ios
        [Proxy Group]
        Home = select, DEVICE:HomeMac, DIRECT
        [Rule]
        FINAL,Home
        """)
        XCTAssertFalse(result.issues.contains {
            $0.level == .error
        }, "\(result.issues.map(\.message))")
        let engine = RuleEngine(profile: result.profile)
        XCTAssertEqual(
            engine.resolve(policy: "Home", depth: 0).kind,
            .tailscale)
    }

    func testSgponteAndDeviceNameParsing() {
        XCTAssertEqual(
            Ponte.sgponteDevice(host: "HomeMac.sgponte."),
            "homemac")
        XCTAssertNil(Ponte.sgponteDevice(host: "a.b.sgponte"))
        XCTAssertNil(Ponte.sgponteDevice(host: "sgponte"))
        XCTAssertNil(Ponte.sgponteDevice(host: "example.com"))
        XCTAssertEqual(
            Ponte.deviceName(policy: "device:HomeMac"),
            "HomeMac")
        XCTAssertNil(Ponte.deviceName(policy: "DEVICE:"))
        XCTAssertNil(Ponte.deviceName(policy: "DIRECT"))
    }
}
