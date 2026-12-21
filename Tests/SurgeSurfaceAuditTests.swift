import XCTest
@testable import Orbit

/// Surge 手册面审计（HTTP API/MCP/模块/托管/DNS/
/// FakeIP/OnDemand/Widget/通知/备份/诊断）补齐测试。
/// 只测纯逻辑与 dispatch 形状，不碰规则/协议/重写。
final class SurgeSurfaceAuditTests: XCTestCase {

    private func profile(_ text: String) -> Profile {
        SurgeParser.parse(text).profile
    }

    // MARK: HTTP API

    func testCapturePaginationClampsNegative() {
        let p = profile("[Rule]\nFINAL,DIRECT")
        let response = LocalAPI.dispatch(
            method: "GET",
            path: "/v1/capture/sessions/requests?offset=-5&limit=-1",
            body: [:], profile: p, ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertEqual(response.status, 200)
    }

    func testExternalResourcesUpdateWithoutTunnelIs503() {
        let p = profile("""
        [Rule]
        RULE-SET,https://example.com/rules.txt,DIRECT
        FINAL,DIRECT
        """)
        let response = LocalAPI.dispatch(
            method: "POST", path: "/v1/external_resources/update",
            body: ["key": "all"], profile: p, ruleEngine: nil,
            context: LocalAPI.Context())
        // 无隧道上下文不得假报 success。
        XCTAssertEqual(response.status, 503)
    }

    func testExternalResourcesUpdateWithContextAccepted() {
        let p = profile("""
        [Rule]
        RULE-SET,https://example.com/rules.txt,DIRECT
        FINAL,DIRECT
        """)
        var context = LocalAPI.Context()
        var refreshedKey: String?
        context.refreshExternalResources = { key, _ in
            refreshedKey = key
            return true
        }
        let response = LocalAPI.dispatch(
            method: "POST", path: "/v1/external_resources/update",
            body: ["key": "all"], profile: p, ruleEngine: nil,
            context: context)
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(refreshedKey, "all")
        XCTAssertTrue(response.json.values.allSatisfy {
            ($0 as? String) == "updating"
        })
    }

    func testPolicyGroupSelectRequiresMember() {
        let p = profile("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        G = select, A
        [Rule]
        FINAL,G
        """)
        let response = LocalAPI.dispatch(
            method: "POST", path: "/v1/policy_groups/select",
            body: ["group_name": "G", "policy": "B"],
            profile: p, ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertEqual(response.status, 400)
    }

    func testPoliciesTestUnknownNameRejected() {
        let p = profile("[Rule]\nFINAL,DIRECT")
        let response = LocalAPI.dispatch(
            method: "POST", path: "/v1/policies/test",
            body: ["policy_names": ["Nope"]],
            profile: p, ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertEqual(response.status, 400)
    }

    func testCaptureFiltersValidation() {
        XCTAssertNotNil(LocalAPIExtra.saveCaptureFilters(
            ["pattern": "["]))
        XCTAssertNotNil(LocalAPIExtra.saveCaptureFilters(
            ["keywords": "not-a-list"]))
        XCTAssertNil(LocalAPIExtra.saveCaptureFilters(
            ["pattern": "example\\.com"]))
    }

    func testPrometheusLabelEscaping() {
        XCTAssertEqual(
            LocalAPIExtra.prometheusLabel("a\"b\\c\nd"),
            "a\\\"b\\\\c\\nd")
        let metrics = LocalAPIExtra.metricsText(
            profile: Profile(), ruleEngine: nil)
        XCTAssertFalse(metrics.contains("surge_dns_cache_entries"))
        let withDNS = LocalAPIExtra.metricsText(
            profile: Profile(), ruleEngine: nil,
            dnsCacheEntries: 7)
        XCTAssertTrue(withDNS.contains(
            "surge_dns_cache_entries 7"))
    }

    func testDNSStatusIncludesFakeIP() {
        let p = profile("""
        [General]
        dns-server = 8.8.8.8, 8.8.8.8
        fake-ip = true
        fake-ip-range = 198.18.0.1/16
        [Rule]
        FINAL,DIRECT
        """)
        let response = LocalAPI.dispatch(
            method: "GET", path: "/v1/dns", body: [:],
            profile: p, ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertEqual(response.status, 200)
        // 重复上游去重。
        XCTAssertEqual(
            (response.json["servers"] as? [String])?.count, 1)
        let fakeIP = response.json["fakeIP"] as? [String: Any]
        XCTAssertEqual(fakeIP?["enabled"] as? Bool, true)
        XCTAssertEqual(fakeIP?["range"] as? String,
                       "198.18.0.1/16")
    }

    // MARK: MCP

    private func mcpProfile() -> Profile {
        profile("""
        [General]
        http-api-mcp = true
        [Rule]
        FINAL,DIRECT
        """)
    }

    func testMCPInitializeNegotiatesVersion() {
        let response = LocalAPI.dispatch(
            method: "POST", path: "/v1/mcp",
            body: ["jsonrpc": "2.0", "id": 1,
                   "method": "initialize",
                   "params": ["protocolVersion": "2025-03-26"]],
            profile: mcpProfile(), ruleEngine: nil,
            context: LocalAPI.Context())
        let result = response.json["result"] as? [String: Any]
        XCTAssertEqual(result?["protocolVersion"] as? String,
                       "2025-03-26")
    }

    func testMCPNotificationGets202() {
        let response = LocalAPI.dispatch(
            method: "POST", path: "/v1/mcp",
            body: ["jsonrpc": "2.0",
                   "method": "notifications/initialized"],
            profile: mcpProfile(), ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertEqual(response.status, 202)
        XCTAssertEqual(response.rawData?.count, 0)
    }

    func testMCPUnknownToolAndErrorFlag() {
        let unknown = LocalAPI.dispatch(
            method: "POST", path: "/v1/mcp",
            body: ["jsonrpc": "2.0", "id": 2,
                   "method": "tools/call",
                   "params": ["name": "nope", "arguments": [:]]],
            profile: mcpProfile(), ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertNotNil(unknown.json["error"])

        // dns_flush 无隧道上下文 -> isError true。
        let failed = LocalAPI.dispatch(
            method: "POST", path: "/v1/mcp",
            body: ["jsonrpc": "2.0", "id": 3,
                   "method": "tools/call",
                   "params": ["name": "dns_flush",
                              "arguments": [:]]],
            profile: mcpProfile(), ruleEngine: nil,
            context: LocalAPI.Context())
        let result = failed.json["result"] as? [String: Any]
        XCTAssertEqual(result?["isError"] as? Bool, true)
    }

    func testMCPGetIs405() {
        let response = LocalAPI.dispatch(
            method: "GET", path: "/v1/mcp", body: [:],
            profile: mcpProfile(), ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertEqual(response.status, 405)
    }

    // MARK: 模块

    func testModuleMetadataHeaderOnly() {
        let meta = ModuleImporter.parseMetadata("""
        #!name=Real
        [Script]
        x = type=generic, script-path=a.js
        #!name=Forged
        """)
        XCTAssertEqual(meta.name, "Real")
    }

    func testModuleSystemMismatchNotApplied() {
        let result = ModuleImporter.importModule("""
        #!name=MacOnly
        #!system=macOS
        [Rule]
        DOMAIN,example.com,REJECT
        """, into: "[Rule]\nFINAL,DIRECT")
        XCTAssertTrue(result.appliedSections.isEmpty)
        XCTAssertFalse(result.profileText.contains("REJECT"))
    }

    func testModuleSectionNameCasePreserved() {
        let result = ModuleImporter.importModule("""
        #!name=M
        [WireGuard MyWG]
        private-key = abc
        [Ruleset MySet]
        DOMAIN,example.com
        """, into: "[Rule]\nFINAL,DIRECT")
        XCTAssertTrue(result.profileText.contains(
            "[WireGuard MyWG]"))
        XCTAssertTrue(result.profileText.contains(
            "[Ruleset MySet]"))
    }

    func testModuleArgumentSubstitutionSinglePass() {
        // 参数值含 {{{policy}}} 不得被二次替换。
        let result = ModuleImporter.importModule("""
        #!name=M
        #!arguments=host:{{{policy}}},policy:REJECT
        [Rule]
        DOMAIN,{{{host}}},DIRECT
        DOMAIN,unknown.example.com,{{{missing}}}
        """, into: "[Rule]\nFINAL,DIRECT")
        XCTAssertTrue(result.profileText.contains(
            "DOMAIN,{{{policy}}},DIRECT"))
        XCTAssertTrue(result.warnings.contains {
            $0.contains("missing")
        })
    }

    func testModuleUpsertPreservesUserArguments() {
        let installed = InstalledModule(
            name: "M", url: "https://example.com/m.sgmodule",
            text: "#!name=M", enabled: false,
            arguments: ["policy": "DIRECT"])
        let updated = InstalledModule(
            name: "M", url: "https://example.com/m.sgmodule",
            text: "#!name=M\n[Rule]\nFINAL,REJECT",
            enabled: true, arguments: ["policy": "REJECT"])
        let merged = ModuleStore.upsert(updated, into: [installed])
        XCTAssertEqual(merged.count, 1)
        XCTAssertEqual(merged[0].arguments["policy"], "DIRECT")
        XCTAssertFalse(merged[0].enabled)
    }

    func testModuleSectionLineCounts() {
        let counts = ModuleImporter.sectionLineCounts("""
        #!name=M
        [Rule]
        DOMAIN,a.com,REJECT

        DOMAIN,b.com,REJECT
        [General]
        ipv6 = true
        """)
        XCTAssertEqual(counts["rule"], 2)
        XCTAssertEqual(counts["general"], 1)
    }

    // MARK: 托管配置

    func testManagedHeaderParsing() {
        let header = ManagedProfile.parseHeader(text: """
        #!MANAGED-CONFIG\thttps://EXAMPLE.com:443/a.conf\tinterval=1 strict=yes
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(header?.interval, 60)
        XCTAssertEqual(header?.strict, true)
        XCTAssertNil(ManagedProfile.parseHeader(text:
            "#!MANAGED-CONFIG https://user:pw@example.com/a.conf"))
    }

    func testManagedURLEquivalence() {
        XCTAssertTrue(ManagedProfile.urlsEquivalent(
            "https://EXAMPLE.com:443/a.conf/",
            "https://example.com/a.conf"))
        XCTAssertFalse(ManagedProfile.urlsEquivalent(
            "https://example.com/a.conf",
            "https://example.com/b.conf"))
        XCTAssertFalse(ManagedProfile.urlsEquivalent(
            "https://example.com/a.conf?x=1",
            "https://example.com/a.conf?x=2"))
    }

    func testManagedDue() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertTrue(ManagedProfile.isDue(
            lastUpdatedAt: nil, interval: 3600, now: now))
        XCTAssertFalse(ManagedProfile.isDue(
            lastUpdatedAt: now.addingTimeInterval(-100),
            interval: 3600, now: now))
        XCTAssertTrue(ManagedProfile.isDue(
            lastUpdatedAt: now.addingTimeInterval(-7200),
            interval: 3600, now: now))
    }

    // MARK: DNS / FakeIP

    func testDNSConfigValidationIssues() {
        let config = DNSConfig.parse(general: [
            "fake-ip": "banana",
            "fake-ip-range": "999.0.0.1/16",
            "encrypted-dns-server":
                "https://user:pw@dns.example.com/dns-query#frag",
        ])
        XCTAssertFalse(config.fakeIPEnabled)
        XCTAssertTrue(config.issues.contains {
            $0.contains("fake-ip 值")
        })
        XCTAssertTrue(config.issues.contains {
            $0.contains("fake-ip-range 非法")
        })
        XCTAssertEqual(config.dohURLs.first?.user, nil)
        XCTAssertEqual(config.dohURLs.first?.fragment, nil)
    }

    func testDNSCacheDiscriminator() throws {
        let plain = try DNSPacket.makeQuery(
            id: 1, name: "example.com", type: 1)
        var cd = plain
        cd[3] |= 0x10
        XCTAssertNotEqual(
            DNSPacket.cacheDiscriminator(query: plain),
            DNSPacket.cacheDiscriminator(query: cd))
        XCTAssertEqual(
            DNSPacket.cacheDiscriminator(query: Data([0, 1])),
            "malformed")
    }

    func testFakeIPPoolNormalizeAndClear() throws {
        let pool = try XCTUnwrap(FakeIPPool(cidr: "198.18.0.1/16"))
        let ip = pool.fakeIP(forDomain: "Example.COM...")
        XCTAssertEqual(pool.domain(forFakeIP: ip), "example.com")
        XCTAssertEqual(pool.count, 1)
        pool.clear()
        XCTAssertEqual(pool.count, 0)
        XCTAssertNil(pool.domain(forFakeIP: ip))
    }

    // MARK: OnDemand

    func testOnDemandPlanOrder() {
        let plan = OnDemandPlan.plan(general: [
            "On-Demand-SSID": "Home, Home, Office",
            "on-demand-domain": "example.com, https://bad.com",
        ])
        XCTAssertEqual(plan.rules, [
            .connectWiFiSSIDs(["Home", "Office"]),
            .connectDNSSearchDomains(["example.com"]),
            .disconnectWiFi,
        ])
        XCTAssertEqual(plan.invalidDomains, ["https://bad.com"])
        XCTAssertEqual(OnDemandPlan.plan(general: [:]).rules,
                       [.connectAnyInterface])
        XCTAssertFalse(OnDemandPlan.isValidDomain("-bad.com"))
        XCTAssertFalse(OnDemandPlan.isValidDomain("*.example.com"))
        XCTAssertTrue(OnDemandPlan.isValidDomain("a-b.example.com"))
    }

    // MARK: Widget / 通知

    func testWidgetTunnelBundleID() {
        // Widget/控件/Intent 按此过滤系统 VPN 配置，
        // 不得误认其它 VPN App 的配置。
        XCTAssertEqual(SharedConstants.tunnelBundleID,
                       SharedConstants.mainBundleID + ".tunnel")
    }

    func testNotificationOpenURLValidation() {
        XCTAssertEqual(
            OrbitNotificationDelegate.openURL(
                from: ["url": "https://example.com/x"])?.host,
            "example.com")
        XCTAssertNil(OrbitNotificationDelegate.openURL(
            from: ["url": "orbit://add?module=https://e.com"]))
        XCTAssertNil(OrbitNotificationDelegate.openURL(
            from: ["url": "javascript:alert(1)"]))
        XCTAssertEqual(
            OrbitNotificationDelegate.openURL(
                from: ["media-url": "https://example.com/i.png"])?
                .host,
            "example.com")
    }

    // MARK: 备份

    func testBackupValidateRejectsDuplicatesAndBadMode() {
        var library = ProfileLibrary(
            singleName: "A", text: "[Rule]\nFINAL,DIRECT")
        _ = library.add(name: "B", text: "[Rule]\nFINAL,REJECT",
                        activate: false)
        library.profiles[1].name = "A"
        let dup = OrbitBackupPackage(
            profileLibrary: library,
            activeProfileText: "[Rule]\nFINAL,DIRECT",
            modules: [], selections: [:], outboundMode: "rule")
        XCTAssertThrowsError(try dup.validate())

        let badMode = OrbitBackupPackage(
            profileLibrary: nil,
            activeProfileText: "[Rule]\nFINAL,DIRECT",
            modules: [], selections: [:],
            outboundMode: "banana")
        XCTAssertThrowsError(try badMode.validate())
    }

    func testBackupMergeModuleArgumentDifference() {
        let current = OrbitBackupPackage(
            profileLibrary: nil,
            activeProfileText: "[Rule]\nFINAL,DIRECT",
            modules: [InstalledModule(
                name: "M", text: "#!name=M",
                arguments: ["policy": "DIRECT"])],
            selections: [:], outboundMode: "rule")
        let incoming = OrbitBackupPackage(
            profileLibrary: nil,
            activeProfileText: "[Rule]\nFINAL,DIRECT",
            modules: [InstalledModule(
                name: "M", text: "#!name=M",
                arguments: ["policy": "REJECT"])],
            selections: [:], outboundMode: "rule")
        let (merged, detail) = incoming.merging(into: current)
        XCTAssertEqual(merged.modules.count, 2)
        XCTAssertEqual(detail.renamedModules.count, 1)
    }

    func testBackupFilenameTraversalAndPropfind() {
        XCTAssertEqual(
            WebDAVConfig(fileName: "..").sanitizedFileName,
            OrbitBackupPackage.defaultFileName)
        XCTAssertThrowsError(try WebDAVClient.resolveURL(
            config: WebDAVConfig(
                baseURLString: "https://dav.example.com/"),
            fileName: ".."))
        XCTAssertThrowsError(
            try WebDAVClient.parsePROPFINDChecked(
                Data("not xml".utf8)))
        XCTAssertEqual(
            WebDAVConfig(
                baseURLString: "https://dav.example.com:8443/",
                username: "u").credentialAccount,
            "u@dav.example.com:8443")
    }

    // MARK: 诊断

    func testDiagnosticsBoundsAndNegative() {
        let record = DNSResolutionRecord(
            domain: "Example.COM..", queryType: "a",
            source: .cache, answers: ["1.2.3.4"],
            elapsedMs: -5)
        XCTAssertEqual(record.domain, "example.com")
        XCTAssertEqual(record.elapsedMs, 0)
        XCTAssertEqual(DNSResolutionLog.load(limit: -1).count, 0)

        var input = NetworkDiagnosticInput()
        input.nodeLatencyMs = -1
        input.dnsElapsedMs = -1
        let report = NetworkDiagnostics.report(input)
        XCTAssertEqual(report.measuredCount, 0)
    }

    func testNATContradictionUnknown() {
        XCTAssertEqual(NATClassifier.classify(
            NATProbeObservations(
                stunReachable: true, mappedEqualsLocal: true,
                mappingChangesWithDestination: true)),
            .unknown)
    }

    func testDNSLeakDedupesObserved() {
        let assessment = DNSLeakChecker.assess(
            observed: [
                ObservedResolver(ip: "203.0.113.1"),
                ObservedResolver(ip: "203.0.113.1"),
                ObservedResolver(ip: ""),
            ],
            expectedResolvers: ["203.0.113.1"])
        XCTAssertEqual(assessment.verdict, .noLeak)
    }
}
