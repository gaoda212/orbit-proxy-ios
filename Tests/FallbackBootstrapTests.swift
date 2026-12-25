import XCTest
@testable import Orbit

/// 无 App Group 兜底：启动包经 providerConfiguration
/// 往返、超限判定、隧道日志回拉合并去重。
final class FallbackBootstrapTests: XCTestCase {

    private func makePayload(
        profileText: String = "[Proxy]\nHK = direct\n"
    ) -> TunnelBootstrapPayload {
        TunnelBootstrapPayload(
            profileText: profileText,
            selections: ["Proxy": "HK"],
            outboundMode: "global-proxy",
            globalPolicy: "HK",
            latencyModeRaw: LatencyMode.http.rawValue,
            featureFlags: ["mitm": false, "capture": true],
            temporaryRules: [
                TemporaryRule(raw: "DOMAIN,example.com,DIRECT")
            ],
            savedAt: 1_700_000_000)
    }

    func testBootstrapRoundTripsProviderConfiguration() {
        let payload = makePayload()
        let configuration: [String: Any] = [
            TunnelBootstrapPayload
                .providerConfigurationKey: payload.encodedData()
        ]
        let decoded = TunnelBootstrapPayload
            .fromProviderConfiguration(configuration)
        XCTAssertEqual(decoded?.profileText, payload.profileText)
        XCTAssertEqual(decoded?.selections, ["Proxy": "HK"])
        XCTAssertEqual(decoded?.outboundMode, "global-proxy")
        XCTAssertEqual(decoded?.globalPolicy, "HK")
        XCTAssertEqual(decoded?.latencyModeRaw,
                       LatencyMode.http.rawValue)
        XCTAssertEqual(decoded?.featureFlags["mitm"], false)
        XCTAssertEqual(decoded?.temporaryRules.count, 1)
        XCTAssertEqual(decoded?.savedAt, 1_700_000_000)
    }

    func testBootstrapNewFieldsRoundTripAndLegacyDecode() {
        var payload = makePayload()
        payload.explicitSelections = ["Proxy"]
        payload.subscriptionNodesByPath = [
            "https://example.com/sub": [
                ProxyNode(name: "HK", kind: .socks5,
                          host: "hk.example.com", port: 1080)
            ]
        ]
        let decoded = TunnelBootstrapPayload
            .fromProviderConfiguration([
                TunnelBootstrapPayload
                    .providerConfigurationKey:
                    payload.encodedData()
            ])
        XCTAssertEqual(decoded?.explicitSelections, ["Proxy"])
        XCTAssertEqual(
            decoded?.subscriptionNodesByPath?.values.first?
                .first?.name, "HK")
        // 旧版启动包（无新字段）仍可解码。
        let legacy = """
        {"version":1,"profileText":"[Proxy]\\n",        "selections":{},"outboundMode":"rule",        "latencyModeRaw":"tcp","featureFlags":{},        "temporaryRules":[],"savedAt":1700000000}
        """
        let legacyDecoded = TunnelBootstrapPayload
            .fromProviderConfiguration([
                TunnelBootstrapPayload
                    .providerConfigurationKey:
                    Data(legacy.utf8)
            ])
        XCTAssertNotNil(legacyDecoded)
        XCTAssertNil(legacyDecoded?.explicitSelections)
        XCTAssertNil(legacyDecoded?.subscriptionNodesByPath)
    }

    func testBootstrapMissingOrCorruptReturnsNil() {
        XCTAssertNil(TunnelBootstrapPayload
            .fromProviderConfiguration(nil))
        XCTAssertNil(TunnelBootstrapPayload
            .fromProviderConfiguration([:]))
        XCTAssertNil(TunnelBootstrapPayload
            .fromProviderConfiguration([
                TunnelBootstrapPayload
                    .providerConfigurationKey: Data([0xFF, 0x00])
            ]))
    }

    func testOversizedBootstrapExceedsCap() {
        let payload = makePayload(
            profileText: String(
                repeating: "x",
                count: TunnelBootstrapPayload
                    .maxEncodedBytes + 1))
        XCTAssertGreaterThan(payload.encodedData().count,
                             TunnelBootstrapPayload
                                .maxEncodedBytes)
    }

    func testIngestRemoteLogEntriesDedupes() {
        let marker = "fallback-test-\(UUID().uuidString)"
        let entry = OrbitLog.Entry(
            level: .info, category: .system,
            process: "Tunnel", message: marker)
        let data = try? JSONEncoder().encode([entry])
        let decoded = OrbitLog.decodeEntries(data ?? Data())
        XCTAssertEqual(decoded.count, 1)
        XCTAssertEqual(
            OrbitLog.ingestRemoteEntries(decoded), 1)
        // 同 id 重复回拉不重复入环。
        XCTAssertEqual(
            OrbitLog.ingestRemoteEntries(decoded), 0)
        XCTAssertTrue(OrbitLog.memoryEntries()
            .contains { $0.message == marker })
        XCTAssertTrue(OrbitLog.decodeEntries(
            Data([0xFF])).isEmpty)
    }
}
