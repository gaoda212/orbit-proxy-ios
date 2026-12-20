import XCTest
import CryptoKit
@testable import Orbit

/// 功能差距轮测试：[Host] 多地址/server:system、Map Local
/// 远程 file + update-interval、脚本 max-size/debug/
/// wake-system、备份合并、GeoIP 禁自动更新、AnyTLS
/// reuse 多路复用、h2 CONNECT-UDP capsule。
final class FeatureGapTests: XCTestCase {

    private func profile(_ text: String) -> Profile {
        SurgeParser.parse(text).profile
    }

    // MARK: [Host] 多地址 / server:system

    func testHostMultiAddressAndSystem() throws {
        let p = profile("""
        [Host]
        abc.com = 1.2.3.4, 5.6.7.8, ::1
        Macbook = server:system
        printer = server:syslib
        nas = server:force-syslib
        [Rule]
        FINAL,DIRECT
        """)
        let matcher = HostMatcher(mappings: p.hosts)
        XCTAssertEqual(matcher.resolve(host: "abc.com"),
                       .fixedIPs(["1.2.3.4", "5.6.7.8", "::1"]))
        XCTAssertEqual(matcher.resolve(host: "macbook"), .system)
        XCTAssertEqual(matcher.resolve(host: "printer"), .system)
        XCTAssertEqual(matcher.resolve(host: "nas"), .system)
        XCTAssertTrue(HostMatcher.isSystemServer("SYSTEM"))
        XCTAssertFalse(HostMatcher.isSystemServer("8.8.8.8"))

        // 多地址应答按查询类型过滤并全部给出。
        let queryA = try DNSPacket.makeQuery(
            id: 1, name: "abc.com", type: DNSRecordType.a)
        let respA = try DNSPacket.makeAddressResponse(
            query: queryA, ips: ["1.2.3.4", "5.6.7.8", "::1"])
        XCTAssertEqual(
            try DNSPacket.parse(respA).answers.map(\.ipString),
            ["1.2.3.4", "5.6.7.8"])
        let queryAAAA = try DNSPacket.makeQuery(
            id: 2, name: "abc.com", type: DNSRecordType.aaaa)
        let respAAAA = try DNSPacket.makeAddressResponse(
            query: queryAAAA, ips: ["1.2.3.4", "::1"])
        XCTAssertEqual(
            try DNSPacket.parse(respAAAA).answers.count, 1)
        XCTAssertThrowsError(try DNSPacket.makeAddressResponse(
            query: queryA, ips: ["not-an-ip"]))
    }

    // MARK: Map Local 远程 file / update-interval

    func testMapLocalRemoteParsingAndStore() throws {
        let p = profile("""
        [Map Local]
        ^http://a\\.com/x data-type=file data="https://example.com/mock.json" update-interval=3600
        ^http://b\\.com/y data-type=file data="https://example.com/mock.json" update-interval=60
        ^http://c\\.com/z data-type=file data="https://example.com/never.json" update-interval=-1
        ^http://d\\.com/w data-type=text data="hi" update-interval=10
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(p.mapLocals[0].updateInterval, 3600)
        XCTAssertEqual(p.mapLocals[2].updateInterval, -1)
        // 同 URL 共享一份、间隔取首行；text 行不参与。
        let remote = MapLocalStore.remoteRules(profile: p)
        XCTAssertEqual(remote.count, 2)
        XCTAssertEqual(remote[0].interval, 3600)
        XCTAssertEqual(remote[1].interval, -1)
        XCTAssertEqual(MapLocalStore.effectiveInterval(
            MapLocalRule(pattern: "x", dataType: "file",
                         data: "https://e.com/a", statusCode: 200,
                         headers: [:], updateInterval: 0, raw: "")),
            86400)

        // 缓存读写 + 过期判定（临时目录注入）。
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = "https://example.com/mock.json"
        XCTAssertTrue(MapLocalStore.isStale(
            urlString: url, interval: -1, directory: dir))
        XCTAssertTrue(MapLocalStore.store(
            data: Data("{\"ok\":1}".utf8), for: url,
            fetchedAt: Date(timeIntervalSince1970: 1_000_000),
            directory: dir))
        XCTAssertEqual(
            MapLocalStore.cachedData(for: url, directory: dir),
            Data("{\"ok\":1}".utf8))
        let later = Date(timeIntervalSince1970: 1_000_000 + 7200)
        XCTAssertTrue(MapLocalStore.isStale(
            urlString: url, interval: 3600, now: later,
            directory: dir))
        XCTAssertFalse(MapLocalStore.isStale(
            urlString: url, interval: -1, now: later,
            directory: dir))
        XCTAssertEqual(MapLocalStore.mimeType(forPath: "/a/b.json"),
                       "application/json")
        XCTAssertEqual(MapLocalStore.mimeType(forPath: "/a/b.unknownext"),
                       "application/octet-stream")
        XCTAssertEqual(MapLocalEngine.maxFileBytes, 15 * 1024 * 1024)
    }

    func testMapLocalRemoteDecideUsesCache() throws {
        // decide 只读缓存：无缓存不命中（不发网络请求）。
        let rule = MapLocalRule(
            pattern: "^http://a\\.com/x", dataType: "file",
            data: "https://example.com/no-cache-\(UUID()).json",
            statusCode: 200, headers: [:], raw: "raw")
        let engine = MapLocalEngine(rules: [rule])
        XCTAssertNil(engine.decide(url: "http://a.com/x"))
    }

    // MARK: 脚本 max-size / debug / wake-system

    private func scriptRule(options: [String: String]) -> ScriptRule {
        ScriptRule(name: "s", type: "http-response", pattern: nil,
                   scriptPath: "s.js", requiresBody: true,
                   cronExpression: nil, options: options, raw: "")
    }

    func testScriptBodyLimit() {
        XCTAssertEqual(ScriptEngine.bodyLimit(for: scriptRule(
            options: [:])), 1024 * 1024)
        XCTAssertEqual(ScriptEngine.bodyLimit(for: scriptRule(
            options: ["max-size": "16384"])), 16384)
        XCTAssertEqual(ScriptEngine.bodyLimit(for: scriptRule(
            options: ["max-size": "-1"])),
            ScriptEngine.hardMaxBodyBytes)
        XCTAssertEqual(ScriptEngine.bodyLimit(for: scriptRule(
            options: ["max-size": "0"])), 0)
        // max-size 优先于旧键 max-body-size。
        XCTAssertEqual(ScriptEngine.bodyLimit(for: scriptRule(
            options: ["max-size": "10",
                      "max-body-size": "20"])), 10)
        XCTAssertTrue(ScriptEngine.isDebug(scriptRule(
            options: ["debug": "true"])))
        XCTAssertTrue(ScriptEngine.wantsWakeSystem(scriptRule(
            options: ["wake-system": "1"])))
    }

    func testScriptUpdateIntervalDisable() {
        XCTAssertEqual(ScriptStore.updateInterval(for: scriptRule(
            options: ["script-update-interval": "-1"])), -1)
        XCTAssertEqual(ScriptStore.updateInterval(for: scriptRule(
            options: ["update-interval": "600"])), 600)
        XCTAssertEqual(ScriptStore.updateInterval(for: scriptRule(
            options: [:])), ScriptStore.defaultUpdateInterval)
    }

    func testCronScheduleAndWakePlans() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let after = calendar.date(from: DateComponents(
            year: 2026, month: 12, day: 20, hour: 10,
            minute: 30))!
        let daily = try XCTUnwrap(CronSchedule(
            expression: "0 9 * * *"))
        let next = try XCTUnwrap(daily.nextDate(
            after: after, calendar: calendar))
        XCTAssertEqual(calendar.component(.day, from: next), 21)
        XCTAssertEqual(calendar.component(.hour, from: next), 9)
        let every15 = try XCTUnwrap(CronSchedule(
            expression: "*/15 * * * *"))
        let next15 = try XCTUnwrap(every15.nextDate(
            after: after, calendar: calendar))
        XCTAssertEqual(calendar.component(.minute, from: next15), 45)
        let withSeconds = try XCTUnwrap(CronSchedule(
            expression: "30 * * * * *"))
        let nextSec = try XCTUnwrap(withSeconds.nextDate(
            after: after, calendar: calendar))
        XCTAssertEqual(calendar.component(.second, from: nextSec), 30)
        XCTAssertNil(CronSchedule(expression: "bad cron"))
        XCTAssertNil(CronSchedule(expression: "61 * * * *"))

        let p = profile("""
        [Script]
        wake = type=cron, cronexp="0 9 * * *", script-path=w.js, wake-system=true
        plain = type=cron, cronexp="0 9 * * *", script-path=p.js
        [Rule]
        FINAL,DIRECT
        """)
        let plans = WakeSystemScheduler.plans(
            profile: p, after: after, calendar: calendar)
        XCTAssertEqual(plans.map(\.scriptName), ["wake"])
    }

    // MARK: 备份合并

    func testBackupMerge() {
        var currentLibrary = ProfileLibrary(
            singleName: "主配置", text: "current-main")
        _ = currentLibrary.add(name: "同名", text: "same",
                               activate: false)
        let current = OrbitBackupPackage(
            profileLibrary: currentLibrary,
            activeProfileText: "current-main",
            modules: [InstalledModule(name: "模块A", text: "v1")],
            selections: ["G": "HK"],
            outboundMode: "rule")
        var backupLibrary = ProfileLibrary(
            singleName: "主配置", text: "backup-main")
        _ = backupLibrary.add(name: "同名", text: "same",
                              activate: false)
        _ = backupLibrary.add(name: "新配置", text: "new",
                              activate: false)
        let backup = OrbitBackupPackage(
            profileLibrary: backupLibrary,
            activeProfileText: "backup-main",
            modules: [InstalledModule(name: "模块A", text: "v2"),
                      InstalledModule(name: "模块B", text: "b")],
            selections: ["G": "JP", "H": "SG"],
            outboundMode: "direct")

        let (merged, detail) = backup.merging(into: current)
        // 激活配置/出站模式保留 current。
        XCTAssertEqual(merged.activeProfileText, "current-main")
        XCTAssertEqual(merged.outboundMode, "rule")
        XCTAssertEqual(detail.addedProfiles, ["新配置"])
        XCTAssertEqual(detail.skippedProfiles, ["同名"])
        XCTAssertEqual(detail.renamedProfiles, ["主配置（备份）"])
        XCTAssertEqual(detail.addedModules, ["模块B"])
        XCTAssertEqual(detail.renamedModules, ["模块A（备份）"])
        XCTAssertEqual(detail.addedSelections, 1)
        XCTAssertEqual(merged.selections, ["G": "HK", "H": "SG"])
        XCTAssertEqual(merged.profileLibrary?.profiles.count, 4)
        XCTAssertEqual(merged.modules.count, 3)
    }

    // MARK: GeoIP 禁自动更新

    func testGeoIPAutoUpdateDisabled() {
        var p = Profile()
        XCTAssertFalse(GeoIPStore.autoUpdateDisabled(
            profile: p, configKey: "geoip-db-url"))
        p.general["disable-geoip-db-auto-update"] = "true"
        XCTAssertTrue(GeoIPStore.autoUpdateDisabled(
            profile: p, configKey: "geoip-db-url"))
        XCTAssertFalse(GeoIPStore.autoUpdateDisabled(
            profile: p, configKey: "asn-db-url"))
    }

    // MARK: AnyTLS reuse 多路复用

    func testAnyTLSSessionMultiplex() async throws {
        let fake = FakeStream()
        let session = AnyTLSSession(base: fake, pooled: true)
        // 两条流并发打开：服务端回 SYNACK(7) 各一。
        async let first = session.openStream(
            password: "pw", targetHost: "a.com", targetPort: 443,
            timeout: 5)
        // 等首包发出后喂 SYNACK。
        try await Task.sleep(nanoseconds: 50_000_000)
        fake.feed(AnyTLSSession.frame(cmd: 7, streamID: 1,
                                      payload: Data()))
        let stream1 = try await first
        async let second = session.openStream(
            password: "pw", targetHost: "b.com", targetPort: 80,
            timeout: 5)
        try await Task.sleep(nanoseconds: 50_000_000)
        fake.feed(AnyTLSSession.frame(cmd: 7, streamID: 2,
                                      payload: Data()))
        let stream2 = try await second
        XCTAssertEqual(session.streamCount, 2)
        // 认证包只发一次（sha256 前缀出现一次）。
        let auth = Data(SHA256.hash(data: Data("pw".utf8)))
        XCTAssertEqual(fake.sent.range(of: auth)?.lowerBound, 0)
        XCTAssertNil(fake.sent.range(
            of: auth, in: auth.count..<fake.sent.count))
        // PSH 按 streamId 分发不串流。
        fake.feed(AnyTLSSession.frame(
            cmd: 2, streamID: 2, payload: Data("for-two".utf8)))
        fake.feed(AnyTLSSession.frame(
            cmd: 2, streamID: 1, payload: Data("for-one".utf8)))
        let got1 = try await stream1.receive()
        let got2 = try await stream2.receive()
        XCTAssertEqual(got1, Data("for-one".utf8))
        XCTAssertEqual(got2, Data("for-two".utf8))
        // 发送帧带各自 streamId。
        try await stream1.send(Data("ping".utf8))
        XCTAssertTrue(fake.sent.range(of: AnyTLSSession.frame(
            cmd: 2, streamID: 1, payload: Data("ping".utf8))) != nil)
        stream1.cancel()
        stream2.cancel()
        session.close()
    }

    // MARK: CONNECT-UDP capsule

    func testConnectUDPCapsuleCodec() {
        let capsule = H2ConnectUDPSession
            .encodeDatagramCapsule(Data("hello".utf8))
        // type=0, length=6 (context 0 + 5), context=0。
        XCTAssertEqual([UInt8](capsule),
                       [0, 6, 0] + [UInt8]("hello".utf8))
        // 跨块拆分 + 两 capsule 合并 + 未知类型跳过。
        var unknown = H2ConnectUDPSession.encodeVarint(0x17)
        unknown.append(H2ConnectUDPSession.encodeVarint(3))
        unknown.append(Data([1, 2, 3]))
        let joined = capsule + unknown + capsule
        let half = joined.count / 2
        var parsed = H2ConnectUDPSession.parseCapsules(
            Data(joined[..<half]))
        let rest = parsed.rest
        parsed = H2ConnectUDPSession.parseCapsules(
            rest + Data(joined[half...]))
        XCTAssertEqual(parsed.datagrams,
                       [Data("hello".utf8), Data("hello".utf8)])
        XCTAssertTrue(parsed.rest.isEmpty)
        // 大载荷 varint 长度（2 字节长度前缀）。
        let big = Data(repeating: 0xAB, count: 300)
        let bigCapsule = H2ConnectUDPSession
            .encodeDatagramCapsule(big)
        let reparsed = H2ConnectUDPSession.parseCapsules(bigCapsule)
        XCTAssertEqual(reparsed.datagrams, [big])
        XCTAssertEqual(
            H2ConnectUDPSession.connectUDPPath(
                targetHost: "example.com", targetPort: 53),
            "/.well-known/masque/udp/example.com/53/")
        XCTAssertEqual(
            H2ConnectUDPSession.connectUDPPath(
                targetHost: "[::1]", targetPort: 53),
            "/.well-known/masque/udp/%3A%3A1/53/")
    }

    // MARK: force-http-engine-hosts Host List 语义

    func testForceHTTPEngineHostList() {
        XCTAssertTrue(HostList.matches(
            "-*.apple.com, *.example.com",
            host: "a.example.com", port: 443))
        XCTAssertFalse(HostList.matches(
            "-*.apple.com, *",
            host: "a.apple.com", port: 443))
        XCTAssertTrue(HostList.matches(
            "example.com:8443", host: "example.com", port: 8443))
        XCTAssertFalse(HostList.matches(
            "example.com:8443", host: "example.com", port: 443))
    }
}

/// wake-system App 补跑计划/排程去重 + 备份合并明细文案。
final class WakeCatchUpAuditTests: XCTestCase {

    private func profile(_ text: String) -> Profile {
        SurgeParser.parse(text).profile
    }

    func testMissedRunsCatchUpPlan() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let now = calendar.date(from: DateComponents(
            year: 2026, month: 12, day: 20, hour: 10,
            minute: 30))!
        let p = profile("""
        [Script]
        wake = type=cron, cronexp="0 9 * * *", script-path=w.js, wake-system=true
        plain = type=cron, cronexp="0 9 * * *", script-path=p.js
        future = type=cron, cronexp="0 23 * * *", script-path=f.js
        [Rule]
        FINAL,DIRECT
        """)
        // wake 上次运行在昨天 9 点后：今天 9 点错过，应补跑；
        // plain 无记录以 now-1h 为界，9 点在界外不补；
        // future 今天未到点不补。
        let yesterday = calendar.date(byAdding: .day, value: -1,
                                      to: now)!
        let missed = WakeSystemScheduler.missedRuns(
            profile: p,
            lastRun: { $0 == "wake" ? yesterday : nil },
            now: now, calendar: calendar)
        XCTAssertEqual(missed.map(\.scriptName), ["wake"])
        XCTAssertTrue(missed[0].wakeSystem)
        XCTAssertEqual(
            calendar.component(.hour, from: missed[0].dueDate), 9)
        // 刚运行过：无错过。
        XCTAssertTrue(WakeSystemScheduler.missedRuns(
            profile: p, lastRun: { _ in now },
            now: now, calendar: calendar).isEmpty)
    }

    func testWakePlansDedupAndLease() throws {
        var calendar = Calendar(identifier: .gregorian)
        calendar.timeZone = TimeZone(secondsFromGMT: 0)!
        let after = calendar.date(from: DateComponents(
            year: 2026, month: 12, day: 20, hour: 10,
            minute: 30))!
        let p = profile("""
        [Script]
        wake = type=cron, cronexp="0 9 * * *", script-path=w.js, wake-system=true
        wake = type=cron, cronexp="0 10 * * *", script-path=w2.js, wake-system=true
        [Rule]
        FINAL,DIRECT
        """)
        // 同名只保留首条计划（identifier 相同）。
        let plans = WakeSystemScheduler.plans(
            profile: p, after: after, calendar: calendar)
        XCTAssertEqual(plans.count, 1)
        XCTAssertEqual(plans[0].identifier,
                       "orbit.wake-system.wake")

        // 排程签名租约：同签名短时间内第二次领取失败
        // （Tunnel/App 去重），签名变化或租约过期可领取。
        let suite = "orbit.test.wake.\(UUID().uuidString)"
        let defaults = try XCTUnwrap(
            UserDefaults(suiteName: suite))
        defer { defaults.removePersistentDomain(forName: suite) }
        let signature = WakeSystemScheduler
            .scheduleSignature(plans: plans)
        XCTAssertTrue(WakeSystemScheduler.claimScheduleLease(
            signature: signature, now: after,
            defaults: defaults))
        XCTAssertFalse(WakeSystemScheduler.claimScheduleLease(
            signature: signature,
            now: after.addingTimeInterval(10),
            defaults: defaults))
        XCTAssertTrue(WakeSystemScheduler.claimScheduleLease(
            signature: signature + ";other",
            now: after.addingTimeInterval(10),
            defaults: defaults))
        XCTAssertTrue(WakeSystemScheduler.claimScheduleLease(
            signature: signature + ";other",
            now: after.addingTimeInterval(
                WakeSystemScheduler.scheduleLeaseInterval + 10),
            defaults: defaults))
    }

    func testBackupMergeSummaryDetail() {
        var detail = OrbitBackupMergeDetail()
        detail.addedProfiles = ["新配置"]
        detail.renamedProfiles = ["主配置（备份）"]
        detail.addedSelections = 2
        var report = OrbitBackupRestoreReport(
            profileCount: 3, activeProfileName: "主配置",
            moduleCount: 1, selectionCount: 2,
            outboundMode: "rule")
        report.mergeDetail = detail
        XCTAssertTrue(report.summary.contains("新增配置：新配置"))
        XCTAssertTrue(report.summary.contains("改名保留"))
        XCTAssertTrue(report.summary.contains("补入 2 个"))
    }
}
