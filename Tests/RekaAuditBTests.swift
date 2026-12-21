import XCTest
@testable import Orbit

// Reka 审计 B：Tailscale 多实例身份隔离（节点名/段名
// + 控制面）与网络场景 WiFi（SSID Setting / subnet /
// On Demand 细则预览与解析）。凭据均为占位假值；
// 涉及持久化身份的用例用 UUID 作用域名避免污染。

final class RekaAuditBTailscaleIdentityTests: XCTestCase {

    // MARK: 存储键隔离

    func testStorageKeyIsolatesControlPlanes() {
        let official = SharedConfig.tailscaleIdentityStorageKey(
            nodeName: "TS")
        let headscale = SharedConfig.tailscaleIdentityStorageKey(
            nodeName: "TS",
            controlURL: "https://headscale.example.com")
        let other = SharedConfig.tailscaleIdentityStorageKey(
            nodeName: "TS",
            controlURL: "https://headscale2.example.com")
        XCTAssertNotEqual(official, headscale)
        XCTAssertNotEqual(headscale, other)
        // 不同节点名同控制面也隔离。
        XCTAssertNotEqual(
            official,
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS2"))
    }

    func testStorageKeyNormalizesEquivalentControlURLs() {
        // 空 = 显式官方地址。
        XCTAssertEqual(
            SharedConfig.tailscaleIdentityStorageKey(nodeName: "TS"),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: "https://controlplane.tailscale.com"))
        // 大小写 / 默认端口 / 尾斜杠等价。
        XCTAssertEqual(
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: "https://Headscale.Example.com:443/"),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: "https://headscale.example.com"))
        XCTAssertEqual(
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: " http://headscale.example.com:80 "),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: "http://headscale.example.com"))
        // 非默认端口是不同控制面。
        XCTAssertNotEqual(
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: "https://headscale.example.com:8443"),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: "https://headscale.example.com"))
        // http 与 https 是不同控制面。
        XCTAssertNotEqual(
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: "http://headscale.example.com"),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "TS",
                controlURL: "https://headscale.example.com"))
    }

    func testStorageKeySectionScopeAndSeparatorSafety() {
        // 同段别名节点共享身份作用域（改节点名不丢身份）。
        XCTAssertEqual(
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "AliasA", sectionName: "my-tailnet"),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "AliasB", sectionName: "my-tailnet"))
        // 同段不同控制面仍隔离。
        XCTAssertNotEqual(
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "AliasA", sectionName: "my-tailnet"),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "AliasA",
                controlURL: "https://headscale.example.com",
                sectionName: "my-tailnet"))
        // 段名与节点名同字面量不撞键（作用域带类型前缀）。
        XCTAssertNotEqual(
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "x", sectionName: "x"),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "x"))
        // 节点名含分隔符不与另一实例撞键。
        XCTAssertNotEqual(
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "a.b",
                controlURL: "https://headscale.example.com"),
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: "a",
                controlURL: "https://headscale.example.com"))
    }

    // MARK: 身份生成隔离（持久化）

    func testGeneratedIdentitiesIsolatedByControlPlane() {
        let name = "TS-AuditB-\(UUID().uuidString)"
        let official = SharedConfig.tailscaleIdentity(
            nodeName: name)
        let headscale = SharedConfig.tailscaleIdentity(
            nodeName: name,
            controlURL: "https://headscale.example.com")
        XCTAssertNotEqual(official.machine, headscale.machine)
        XCTAssertNotEqual(official.node, headscale.node)
        XCTAssertNotEqual(official.disco, headscale.disco)
        // 同作用域重复取同一身份（重启复用）。
        XCTAssertEqual(
            SharedConfig.tailscaleIdentity(nodeName: name).machine,
            official.machine)
        XCTAssertEqual(
            SharedConfig.storedTailscaleIdentity(
                nodeName: name,
                controlURL: "https://headscale.example.com")?
                .machine,
            headscale.machine)
        // 从未生成的异控制面无已保存身份（不借用）。
        XCTAssertNil(SharedConfig.storedTailscaleIdentity(
            nodeName: name,
            controlURL: "https://other.example.com"))
    }

    func testSectionAliasesShareIdentity() {
        let section = "auditb-\(UUID().uuidString)"
        let a = SharedConfig.tailscaleIdentity(
            nodeName: "AliasA-\(section)", sectionName: section)
        let b = SharedConfig.tailscaleIdentity(
            nodeName: "AliasB-\(section)", sectionName: section)
        XCTAssertEqual(a.machine, b.machine)
        XCTAssertEqual(a.node, b.node)
    }

    // MARK: 旧数据兼容（只按节点名一份）

    func testLegacyIdentityClaimedOnceByFirstScope() throws {
        guard let defaults = UserDefaults(
            suiteName: SharedConfig.appGroup) else {
            throw XCTSkip("App Group 不可用，跳过旧数据迁移用例")
        }
        let name = "TS-Legacy-\(UUID().uuidString)"
        let legacyKey = "tailscaleIdentity.\(name)"
        let legacy = ["machine": "legacy-machine",
                      "node": "legacy-node",
                      "disco": "legacy-disco"]
        defaults.set(legacy, forKey: legacyKey)
        defer {
            defaults.removeObject(forKey: legacyKey)
            for control in ["https://headscale.example.com", ""] {
                defaults.removeObject(
                    forKey: SharedConfig
                        .tailscaleIdentityStorageKey(
                            nodeName: name, controlURL: control))
            }
        }
        // 首次按某控制面读取：认领旧身份并删除旧键。
        let claimed = SharedConfig.storedTailscaleIdentity(
            nodeName: name,
            controlURL: "https://headscale.example.com")
        XCTAssertEqual(claimed?.machine, "legacy-machine")
        XCTAssertEqual(claimed?.node, "legacy-node")
        XCTAssertNil(defaults.object(forKey: legacyKey))
        // 同作用域之后仍是这份身份。
        XCTAssertEqual(
            SharedConfig.storedTailscaleIdentity(
                nodeName: name,
                controlURL: "https://headscale.example.com")?
                .machine,
            "legacy-machine")
        // 异控制面同名节点拿不到旧身份（各自生成/报错）。
        XCTAssertNil(SharedConfig.storedTailscaleIdentity(
            nodeName: name))
    }

    // MARK: 节点配置面（configJSON）

    private func machineKey(of node: ProxyNode) throws -> String {
        let json = try RustProtocols.configJSON(node: node)
        let object = try JSONSerialization.jsonObject(
            with: Data(json.utf8)) as? [String: Any]
        return try XCTUnwrap(object?["machine_key"] as? String)
    }

    func testConfigJSONSameNameDifferentControlDifferentKeys()
        throws {
        let name = "TS-AuditB-\(UUID().uuidString)"
        let official = ProxyNode(
            name: name, kind: .tailscale,
            options: ["ts-auth-key": "tskey-auth-example"])
        let headscale = ProxyNode(
            name: name, kind: .tailscale,
            options: ["ts-auth-key": "tskey-auth-example",
                      "ts-control-url":
                        "https://headscale.example.com"])
        XCTAssertNotEqual(try machineKey(of: official),
                          try machineKey(of: headscale))
        // 同作用域重复构建身份稳定。
        XCTAssertEqual(try machineKey(of: official),
                       try machineKey(of: official))
    }

    func testConfigJSONHalfExplicitKeyMismatchRejected() throws {
        let name = "TS-AuditB-\(UUID().uuidString)"
        let base = ProxyNode(
            name: name, kind: .tailscale,
            options: ["ts-auth-key": "tskey-auth-example"])
        _ = try machineKey(of: base)  // 生成并保存本作用域身份
        // 只给 machine-key 且与已保存身份不一致：拒绝拼接
        // 混合身份，而不是借已保存 node-key 凑一对。
        let mismatched = ProxyNode(
            name: name, kind: .tailscale,
            options: ["ts-auth-key": "tskey-auth-example",
                      "ts-machine-key":
                        "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA="])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: mismatched)) {
            XCTAssertTrue("\($0)".contains("不匹配"), "\($0)")
        }
    }
}

final class RekaAuditBNetworkScenarioTests: XCTestCase {

    private func subnetGroup() -> ProxyGroup {
        ProxyGroup(
            name: "Net", kind: .subnet,
            members: ["HK", "JP", "DIRECT"],
            conditions: [
                "default": "HK",
                "TYPE:CELLULAR": "JP",
                "SSID:Home": "DIRECT",
                "BSSID:aa:bb:cc:dd:ee:ff": "JP",
            ])
    }

    func testSubnetChoicePrecedence() {
        let group = subnetGroup()
        // SSID 优先于 BSSID/TYPE/default（大小写不敏感）。
        var choice = NetworkScenarioView.subnetChoice(
            group: group, ssid: "home",
            bssid: "AA-BB-CC-DD-EE-FF", networkType: "CELLULAR")
        XCTAssertEqual(choice.member, "DIRECT")
        // 无 SSID 命中时 BSSID（分隔符/大小写规范化）。
        choice = NetworkScenarioView.subnetChoice(
            group: group, ssid: "Office",
            bssid: "aabb.ccdd.eeff", networkType: "CELLULAR")
        XCTAssertEqual(choice.member, "JP")
        XCTAssertTrue(choice.condition.hasPrefix("BSSID:"))
        // 再 TYPE。
        choice = NetworkScenarioView.subnetChoice(
            group: group, ssid: nil, bssid: nil,
            networkType: "cellular")
        XCTAssertEqual(choice.member, "JP")
        XCTAssertEqual(choice.condition, "TYPE:CELLULAR")
        // 最后 default；SSID 未取得不误命中。
        choice = NetworkScenarioView.subnetChoice(
            group: group, ssid: nil, bssid: nil,
            networkType: "WIFI")
        XCTAssertEqual(choice.member, "HK")
        XCTAssertEqual(choice.condition, "default")
    }

    func testSubnetChoiceWithoutDefaultFallsToFirstMember() {
        let group = ProxyGroup(
            name: "Net", kind: .subnet, members: ["HK", "JP"],
            conditions: ["SSID:Home": "JP"])
        let choice = NetworkScenarioView.subnetChoice(
            group: group, ssid: "Office", bssid: nil,
            networkType: "WIFI")
        XCTAssertEqual(choice.member, "HK")
    }

    func testOnDemandListParsingAndDomainValidation() {
        XCTAssertEqual(
            NetworkScenarioView.parseOnDemandList(
                " HomeWiFi, Office ,, "),
            ["HomeWiFi", "Office"])
        XCTAssertEqual(
            NetworkScenarioView.parseOnDemandList(""), [])
        XCTAssertTrue(NetworkScenarioView
            .isValidOnDemandDomain("example.com"))
        XCTAssertFalse(NetworkScenarioView
            .isValidOnDemandDomain("https://example.com"))
        XCTAssertFalse(NetworkScenarioView
            .isValidOnDemandDomain("example.com/path"))
        XCTAssertFalse(NetworkScenarioView
            .isValidOnDemandDomain(".example.com"))
        XCTAssertFalse(NetworkScenarioView
            .isValidOnDemandDomain("exa mple.com"))
    }

    func testSSIDSettingAndSubnetFromParsedProfile() {
        let result = SurgeParser.parse("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Proxy Group]
        Net = subnet, default=HK, SSID:Home=DIRECT
        [SSID Setting]
        SSID:Home suspend=true
        SSID:Office dns-server=1.1.1.1
        [Rule]
        FINAL,Net
        """)
        XCTAssertFalse(result.hasErrors, "\(result.issues)")
        let profile = result.profile
        XCTAssertTrue(profile.isSuspended(
            ssid: "Home", bssid: nil, networkType: "WIFI"))
        XCTAssertEqual(
            profile.ssidSettingParameters(
                ssid: "Office", bssid: nil,
                networkType: "WIFI")["dns-server"],
            "1.1.1.1")
        let group = profile.groups.first { $0.kind == .subnet }
        XCTAssertNotNil(group)
        XCTAssertEqual(
            NetworkScenarioView.subnetChoice(
                group: group!, ssid: "Home", bssid: nil,
                networkType: "WIFI").member,
            "DIRECT")
    }
}
