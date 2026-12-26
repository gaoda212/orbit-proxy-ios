import XCTest
@testable import Orbit

/// 全局内存预算（常态 ≤20MB / 峰值 ≤50MB）分级与准入。
final class MemoryBudgetTests: XCTestCase {

    func testTierBoundaries() {
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 0),
                       .normal)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 19.9),
                       .normal)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 20),
                       .elevated)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 29.9),
                       .elevated)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 30),
                       .high)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 39.9),
                       .high)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 40),
                       .critical)
        XCTAssertEqual(MemoryBudget.tier(forFootprintMB: 50),
                       .critical)
    }

    func testBodyByteBudgetCapAndRelease() {
        MemoryBudget.releaseAllBudgetTokens()
        defer { MemoryBudget.releaseAllBudgetTokens() }
        let cap = MemoryBudget.maxReservedBodyBytes
        XCTAssertTrue(MemoryBudget.tryReserveBodyBytes(cap))
        // 已满：再预留 1 字节也拒绝。
        XCTAssertFalse(MemoryBudget.tryReserveBodyBytes(1))
        MemoryBudget.releaseBodyBytes(cap / 2)
        XCTAssertTrue(
            MemoryBudget.tryReserveBodyBytes(cap / 2))
        // stop 兜底清零后可重新预留满额。
        MemoryBudget.releaseAllBudgetTokens()
        XCTAssertEqual(
            MemoryBudget.currentReservedBodyBytes, 0)
        XCTAssertTrue(MemoryBudget.tryReserveBodyBytes(cap))
    }

    func testTierLimitsTightenMonotonically() {
        let tiers: [MemoryBudget.Tier] =
            [.normal, .elevated, .high, .critical]
        for i in 1..<tiers.count {
            XCTAssertLessThan(tiers[i].maxConnections,
                              tiers[i - 1].maxConnections)
            XCTAssertLessThanOrEqual(tiers[i].maxBodyCollects,
                                     tiers[i - 1].maxBodyCollects)
        }
        // 临界档保留保底名额（非 0，1.0.7）：全拒会
        // 让用户感知整个网络不通；停 body 收集、
        // 关抓包，给 50MB 硬上限留刹车距离。
        XCTAssertEqual(MemoryBudget.Tier.critical
            .maxConnections, 8)
        XCTAssertGreaterThan(MemoryBudget.Tier.critical
            .maxConnections, 0)
        XCTAssertEqual(MemoryBudget.Tier.critical
            .maxBodyCollects, 0)
        XCTAssertFalse(MemoryBudget.Tier.high.captureAllowed)
        XCTAssertTrue(MemoryBudget.Tier.elevated.captureAllowed)
        XCTAssertTrue(MemoryBudget.Tier.normal.captureAllowed)
    }

    func testAcquireReleaseIdempotent() {
        MemoryBudget.resetForTesting()
        defer { MemoryBudget.resetForTesting() }
        let (token, reason) = MemoryBudget
            .acquireConnection(ingress: "测试")
        // 测试进程 footprint 未知：非临界档应准入；
        // 若恰在临界档，拒绝必须带原因。
        if let token {
            XCTAssertNil(reason)
            XCTAssertEqual(
                MemoryBudget.activeConnectionCount, 1)
            MemoryBudget.releaseConnection(token)
            MemoryBudget.releaseConnection(token)
            XCTAssertEqual(
                MemoryBudget.activeConnectionCount, 0)
        } else {
            XCTAssertNotNil(reason)
            XCTAssertEqual(
                MemoryBudget.activeConnectionCount, 0)
        }
    }

    /// geoIPCity 未打包是预期状态：启动自检的
    /// 缺失清单不得包含它（此前每次启动误报
    /// 「内置数据缺失：dbip-city-lite.mmdb」）。
    func testMissingBundledExcludesOptionalCity() {
        XCTAssertFalse(
            BundledData.Resource.geoIPCity.isExpectedBundled)
        for resource in BundledData.Resource.allCases
        where resource != .geoIPCity {
            XCTAssertTrue(resource.isExpectedBundled)
        }
        XCTAssertFalse(
            BundledData.missingExpectedResources()
                .contains(.geoIPCity))
    }

    /// 常态再压 caps：DNS 缓存/Fake-IP 容量减半后
    /// 的档位值（估算脚本同口径实读）。
    func testSteadyCapsHalved() {
        XCTAssertEqual(
            MemoryBudget.Tier.normal.dnsCacheMaxEntries, 192)
        XCTAssertEqual(
            MemoryBudget.Tier.elevated.dnsCacheMaxEntries, 128)
        XCTAssertEqual(
            MemoryBudget.Tier.high.dnsCacheMaxEntries, 64)
        XCTAssertEqual(
            MemoryBudget.Tier.critical.dnsCacheMaxEntries, 32)
        XCTAssertEqual(
            FakeIPPool(cidr: "198.18.0.1/16")?.capacity, 1024)
        XCTAssertEqual(LiveTrafficMeter.maxFlows, 256)
    }

    /// 内置集别名共享展开：CN-DOMAINS 与
    /// CHINA-DOMAINS 同表；LAN 与 SYSTEM 是不同
    /// 集不得合并。
    func testBuiltinAliasSharing() {
        var profile = Profile()
        profile.rules = [
            Rule(type: "RULE-SET", value: "CN-DOMAINS",
                 policy: "DIRECT", raw: ""),
            Rule(type: "RULE-SET", value: "CHINA-DOMAINS",
                 policy: "DIRECT", raw: ""),
            Rule(type: "RULE-SET", value: "LAN",
                 policy: "DIRECT", raw: ""),
            Rule(type: "RULE-SET", value: "SYSTEM",
                 policy: "DIRECT", raw: ""),
        ]
        let sets = RemoteResources.cachedRuleSets(
            profile: profile)
        XCTAssertEqual(sets["CN-DOMAINS"],
                       sets["CHINA-DOMAINS"])
        XCTAssertNotEqual(sets["LAN"], sets["SYSTEM"])
        XCTAssertFalse(sets["LAN"]?.isEmpty ?? true)
        XCTAssertFalse(sets["SYSTEM"]?.isEmpty ?? true)
    }

    /// keystore 注册表只留 general/ssid/keystore
    /// 三段，不再静态钉住整份 Profile 的节点/规则表。
    func testKeystoreRegistrySlimmed() {
        var profile = Profile()
        profile.general = ["loglevel": "info"]
        profile.keystore = ["cert": "type=p12,base64=AA=="]
        profile.proxies = [
            ProxyNode(name: "n1", kind: .direct)]
        profile.rules = [
            Rule(type: "FINAL", value: "",
                 policy: "DIRECT", raw: "FINAL,DIRECT")]
        Upstream.registerKeystore(profile: profile)
        let snapshot = Upstream.keystoreProfileSnapshot()
        XCTAssertEqual(snapshot.keystore, profile.keystore)
        XCTAssertEqual(snapshot.general, profile.general)
        XCTAssertTrue(snapshot.proxies.isEmpty)
        XCTAssertTrue(snapshot.rules.isEmpty)
    }

    /// mmap 逐行流式解析与整文本解析等价
    /// （geosite/CN 启动不整载的回归守卫）。
    func testMappedLinesParseEquivalence() throws {
        let geosite = """
        - name: google
          - "domain:google.com"
          - "full:www.google.com"
          - "keyword:google"
        - name: cn
          - "domain:example.cn"
        """
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(
            at: dir, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = dir.appendingPathComponent("dlc.yml")
        try geosite.write(to: url, atomically: true,
                          encoding: .utf8)
        let lines = try XCTUnwrap(
            RemoteResources.MappedLines(url: url))
        let streamed = RemoteResources.parseGeosite(
            lines: lines, listName: "google")
        let whole = RemoteResources.parseGeosite(
            text: geosite, listName: "google")
        XCTAssertEqual(streamed, whole)
        XCTAssertEqual(streamed?.count, 3)

        let china = "server=/example.com/114.114.114.114\n"
            + "server=/test.cn/223.5.5.5"
        let chinaURL = dir.appendingPathComponent("cn.conf")
        try china.write(to: chinaURL, atomically: true,
                        encoding: .utf8)
        let chinaLines = try XCTUnwrap(
            RemoteResources.MappedLines(url: chinaURL))
        XCTAssertEqual(
            RemoteResources.parseChinaDomains(
                lines: chinaLines),
            RemoteResources.parseChinaDomains(text: china))
    }
}
