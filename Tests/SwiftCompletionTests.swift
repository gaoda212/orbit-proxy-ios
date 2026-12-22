import XCTest
@testable import Orbit

/// Swift 侧未实现/限制补齐：h2 流式队列背压、Keystore
/// 客户端证书、SSID/subnet/$network、LocalAPI 跨进程、
/// jq 扩展、loglevel、DoH3 解析、DNS 预取、Host 集合
/// 前缀、Managed Profile 完整性、reject 语义。
final class SwiftCompletionTests: XCTestCase {

    private func profile(_ text: String) -> Profile {
        SurgeParser.parse(text).profile
    }

    // MARK: 1. h2 流式队列背压与 chunked 组帧

    func testBoundedQueueBackpressureAndFinish() async throws {
        let queue = BoundedByteQueue(capacityBytes: 10)
        try await queue.enqueue(Data(count: 10))
        let producer = Task {
            try await queue.enqueue(Data(count: 5))
        }
        // 队列满：生产者应挂起（背压），缓冲不超上限。
        try await Task.sleep(nanoseconds: 100_000_000)
        XCTAssertEqual(queue.bufferedBytes, 10)
        let first = try await queue.dequeue()
        XCTAssertEqual(first?.count, 10)
        try await producer.value
        queue.finish()
        let second = try await queue.dequeue()
        XCTAssertEqual(second?.count, 5)
        let end = try await queue.dequeue()
        XCTAssertNil(end)
        XCTAssertLessThanOrEqual(queue.peakBufferedBytes, 15)
    }

    func testBoundedQueueFailDrainsThenThrows() async throws {
        let queue = BoundedByteQueue(capacityBytes: 100)
        try await queue.enqueue(Data("abc".utf8))
        queue.fail("上游断开")
        let chunk = try await queue.dequeue()
        XCTAssertEqual(chunk, Data("abc".utf8))
        do {
            _ = try await queue.dequeue()
            XCTFail("应抛错")
        } catch {
            // 期望：排空后抛失败
        }
    }

    func testChunkedFramingWithTrailers() {
        let chunk = HTTPChunkedFraming.chunk(Data("hello".utf8))
        XCTAssertEqual(String(decoding: chunk, as: UTF8.self),
                       "5\r\nhello\r\n")
        let final = HTTPChunkedFraming.finalChunk(trailers: [
            (name: "grpc-status", value: "0"),
        ])
        XCTAssertEqual(String(decoding: final, as: UTF8.self),
                       "0\r\ngrpc-status: 0\r\n\r\n")
    }

    // MARK: 2. Keystore 解析

    func testKeystoreItemFormats() {
        let documented = Keystore.parseItem(
            "type=p12, base64=QUJD, password=123456")
        XCTAssertEqual(documented?.type, "p12")
        XCTAssertEqual(documented?.base64, "QUJD")
        XCTAssertEqual(documented?.password, "123456")

        let legacy = Keystore.parseItem("QUJD, password=p,w=d")
        XCTAssertEqual(legacy?.base64, "QUJD")
        XCTAssertEqual(legacy?.password, "p,w=d")

        let bare = Keystore.parseItem("QUJD")
        // 手册默认：无 password 时为 openssh-private-key
        XCTAssertEqual(bare?.type, "openssh-private-key")
        XCTAssertNil(Keystore.parseItem(""))
    }

    func testKeystoreWireGuardAndMissingIdentity() {
        var p = Profile()
        // 32 字节 WG 私钥的 base64
        let wgKey = Data(count: 32).base64EncodedString()
        p.keystore["wg1"] =
            "type=wireguard-private-key, base64=\(wgKey)"
        XCTAssertEqual(Keystore.wireGuardPrivateKey(
            named: "wg1", profile: p), wgKey)
        XCTAssertNil(Keystore.identity(named: "不存在", profile: p))
        XCTAssertNil(Keystore.identity(named: "wg1", profile: p))
    }

    func testClientCertOptionAccepted() {
        let result = SurgeParser.parse("""
        [Proxy]
        Secure = https, example.com, 443, client-cert=cert1
        [Keystore]
        cert1 = type=p12, base64=QUJD, password=123456
        [Rule]
        FINAL,Secure
        """)
        XCTAssertEqual(result.profile.proxies.first?
            .option("client-cert"), "cert1")
        XCTAssertNotNil(Keystore.item(named: "cert1",
                                      profile: result.profile))
    }

    // MARK: 3. SSID / subnet / SSID Setting

    func testSubnetGroupSSIDBSSIDType() {
        let p = profile("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Proxy Group]
        Net = subnet, default=DIRECT, TYPE:CELLULAR=HK, SSID:HomeWiFi=DIRECT, BSSID:aa:bb:cc:dd:ee:ff=HK
        [Rule]
        FINAL,Net
        """)
        let engine = RuleEngine(profile: p)
        let home = RuleMatchContext(networkType: "WIFI",
                                    ssid: "homewifi")
        XCTAssertEqual(engine.decide(host: "a.com",
                                     context: home).name, "DIRECT")
        let bssid = RuleMatchContext(
            networkType: "WIFI", ssid: "Other",
            bssid: "AA-BB-CC-DD-EE-FF")
        XCTAssertEqual(engine.decide(host: "a.com",
                                     context: bssid).name, "HK")
        let cellular = RuleMatchContext(networkType: "CELLULAR")
        XCTAssertEqual(engine.decide(host: "a.com",
                                     context: cellular).name, "HK")
        // SSID 未取得（未授权降级）：走 default
        let unknown = RuleMatchContext(networkType: "WIFI")
        XCTAssertEqual(engine.decide(host: "a.com",
                                     context: unknown).name, "DIRECT")
    }

    func testSubnetRule() {
        let p = profile("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Rule]
        SUBNET,SSID:Office,HK
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(
            host: "a.com",
            context: RuleMatchContext(ssid: "Office")).name, "HK")
        XCTAssertEqual(engine.decide(
            host: "a.com",
            context: RuleMatchContext(ssid: "Home")).name, "DIRECT")
    }

    func testSSIDSettingParseAndEffectiveGeneral() {
        let p = profile("""
        [General]
        dns-server = 8.8.8.8
        encrypted-dns-server = https://dns.example/dns-query
        [SSID Setting]
        SSID:MyHome suspend=true
        SSID:Office dns-server=1.1.1.1,9.9.9.9,encrypted-dns-server=off
        Legacy = suspend=true
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(p.isSuspended(ssid: "MyHome", bssid: nil,
                                    networkType: "WIFI"))
        XCTAssertTrue(p.isSuspended(ssid: "Legacy", bssid: nil,
                                    networkType: nil))
        let office = p.effectiveGeneral(ssid: "Office",
                                        bssid: nil,
                                        networkType: "WIFI")
        XCTAssertEqual(office["dns-server"], "1.1.1.1,9.9.9.9")
        XCTAssertEqual(office["encrypted-dns-server"], "off")
        // suspend 命中时决策直连
        let engine = RuleEngine(profile: p)
        let decision = engine.decision(
            host: "a.com",
            context: RuleMatchContext(ssid: "MyHome"))
        XCTAssertEqual(decision.node.kind, .direct)
        XCTAssertEqual(decision.rule, "SSID-SETTING-SUSPEND")
    }

    func testNetworkSnapshotContextFill() {
        let snapshot = NetworkSnapshot(ssid: "Home", bssid: "aa:bb",
                                       networkType: "WIFI")
        let context = RuleMatchContext().withCurrentNetwork(snapshot)
        XCTAssertEqual(context.ssid, "Home")
        XCTAssertEqual(context.bssid, "aa:bb")
        XCTAssertEqual(context.networkType, "WIFI")
    }

    // MARK: 4. LocalAPI 跨进程与端点

    func testLocalAPIRPCMailboxRoundTrip() async throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        var handled = 0
        let server = LocalAPIRPCServer(directory: directory) { request in
            handled += 1
            return LocalAPIRPC.Response(
                id: request.id, status: 200,
                json: ["ok": true, "path": request.path])
        }
        let request = LocalAPIRPC.Request(
            method: "POST", path: "/v1/dns/flush")
        XCTAssertTrue(LocalAPIRPC.writeRequest(
            request, directory: directory))
        XCTAssertTrue(server.processPendingRequest())
        // 去重：同一请求不重放
        XCTAssertFalse(server.processPendingRequest())
        XCTAssertEqual(handled, 1)
        let response = LocalAPIRPC.readResponse(directory: directory)
        XCTAssertEqual(response?.id, request.id)
        XCTAssertEqual(response?.json["ok"] as? Bool, true)
    }

    func testLocalAPIRPCStaleRequestDropped() throws {
        let directory = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        try FileManager.default.createDirectory(
            at: directory, withIntermediateDirectories: true)
        defer { try? FileManager.default.removeItem(at: directory) }
        let server = LocalAPIRPCServer(directory: directory) { request in
            LocalAPIRPC.Response(id: request.id, status: 200,
                                 json: [:])
        }
        let stale = LocalAPIRPC.Request(
            method: "POST", path: "/v1/dns/flush",
            createdAt: Date().addingTimeInterval(-120))
        XCTAssertTrue(LocalAPIRPC.writeRequest(
            stale, directory: directory))
        XCTAssertFalse(server.processPendingRequest())
    }

    func testLocalAPIEndpointsAndDNSFlushContext() {
        let p = profile("""
        [General]
        encrypted-dns-server = h3://dns.example/dns-query
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Rule]
        FINAL,HK
        """)
        var flushed = false
        var context = LocalAPI.Context()
        context.dnsFlush = { flushed = true }
        let flush = LocalAPI.dispatch(
            method: "POST", path: "/v1/dns/flush", body: [:],
            profile: p, ruleEngine: nil, context: context)
        XCTAssertEqual(flush.status, 200)
        XCTAssertTrue(flushed)

        // 无隧道上下文：明确 503 不假装成功
        let noTunnel = LocalAPI.dispatch(
            method: "POST", path: "/v1/dns/flush", body: [:],
            profile: p, ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertEqual(noTunnel.status, 503)

        let dns = LocalAPI.dispatch(
            method: "GET", path: "/v1/dns", body: [:],
            profile: p, ruleEngine: nil, context: context)
        XCTAssertEqual((dns.json["doh3"] as? [String])?.count, 1)

        let macOnly = LocalAPI.dispatch(
            method: "GET", path: "/v1/features/system_proxy",
            body: [:], profile: p, ruleEngine: nil, context: context)
        XCTAssertEqual(macOnly.status, 501)

        let feature = LocalAPI.dispatch(
            method: "GET", path: "/v1/features/mitm", body: [:],
            profile: p, ruleEngine: nil, context: context)
        XCTAssertEqual(feature.status, 200)

        // profiles/list|check 不再误标 Mac 专属 501；
        // check 对给定文本只报告不切换。
        let list = LocalAPI.dispatch(
            method: "GET", path: "/v1/profiles/list", body: [:],
            profile: p, ruleEngine: nil, context: context)
        XCTAssertEqual(list.status, 200)
        XCTAssertNotNil(list.json["profiles"])
        let check = LocalAPI.dispatch(
            method: "POST", path: "/v1/profiles/check",
            body: ["profile": "[Proxy]\nA = direct\n"
                + "[Rule]\nFINAL,A\n"],
            profile: p, ruleEngine: nil, context: context)
        XCTAssertEqual(check.status, 200)
        XCTAssertEqual(check.json["ok"] as? Bool, true)
        let missing = LocalAPI.dispatch(
            method: "POST", path: "/v1/profiles/switch",
            body: ["name": "不存在的配置-xyz"],
            profile: p, ruleEngine: nil, context: context)
        XCTAssertEqual(missing.status, 404)
        // 纯函数：多配置库列表与激活标记。
        var library = ProfileLibrary(
            singleName: "甲", text: "[Rule]\nFINAL,DIRECT\n")
        library.add(name: "乙",
                    text: "[Rule]\nFINAL,DIRECT\n",
                    activate: false)
        let listed = LocalAPI.profileListJSON(
            library: library, fallbackName: "默认配置")
        XCTAssertEqual(listed["profiles"] as? [String],
                       ["甲", "乙"])
        XCTAssertEqual(listed["active"] as? String, "甲")
    }

    // MARK: 5. jq 扩展

    func testJQManualExample() throws {
        let result = try XCTUnwrap(JQSubset.apply(
            expression: ".headers |= with_entries(select(.key | test(\"^X-\") | not))",
            toJSONText: "{\"headers\":{\"X-A\":\"1\",\"Content-Type\":\"text/html\"}}"))
        XCTAssertTrue(result.contains("Content-Type"))
        XCTAssertFalse(result.contains("X-A"))
    }

    func testJQCoreExpressions() throws {
        func eval(_ program: String, _ json: String) throws -> [String] {
            try JQEngine.evaluate(program: program, jsonText: json)
        }
        XCTAssertEqual(try eval(".a.b", "{\"a\":{\"b\":1}}"), ["1"])
        XCTAssertEqual(try eval(".[] | .+1", "[1,2]"), ["2", "3"])
        XCTAssertEqual(try eval("1,2 | .+1", "null"), ["2", "3"])
        XCTAssertEqual(try eval(".a = 1, .b = 2", "{}"),
                       ["{\"a\":1}", "{\"b\":2}"])
        XCTAssertEqual(try eval("{x: .a | .b}", "{\"a\":{\"b\":3}}"),
                       ["{\"x\":3}"])
        XCTAssertEqual(try eval("map(. * 2)", "[1,2,3]"),
                       ["[2,4,6]"])
        XCTAssertEqual(try eval("sort_by(.n) | .[0].n",
                                "[{\"n\":2},{\"n\":1}]"), ["1"])
        XCTAssertEqual(try eval(".a // \"def\"", "{}"), ["\"def\""])
        XCTAssertEqual(try eval("if . > 1 then \"big\" else \"small\" end",
                                "2"), ["\"big\""])
        XCTAssertEqual(try eval(". as $x | [$x, $x]", "5"),
                       ["[5,5]"])
        XCTAssertEqual(try eval(". as [$a, [$b]] | $a + $b", "[1,[2]]"),
                       ["3"])
        XCTAssertEqual(try eval(". as {$a, k: [$c]} | [$a, $c]",
                                "{\"a\":1,\"k\":[3]}"), ["[1,3]"])
        XCTAssertEqual(try eval(". as {$x} ?// [$x] | $x", "[9]"), ["9"])
        XCTAssertEqual(try eval(
            "reduce .[] as [$a, $b] (0; . + $a * $b)",
            "[[2,3],[4,5]]"), ["26"])
        XCTAssertThrowsError(try eval(". as [$a] | $a", "5"))
        XCTAssertEqual(try eval("del(.ads)", "{\"ads\":1,\"keep\":2}"),
                       ["{\"keep\":2}"])
        XCTAssertEqual(try eval("[.. | numbers]", "{\"a\":[1,{\"b\":2}]}"),
                       ["[1,2]"])
        XCTAssertEqual(try eval("\"hi \\(.name)\"",
                                "{\"name\":\"bob\"}"), ["\"hi bob\""])
        XCTAssertEqual(try eval(".s | split(\",\") | join(\"-\")",
                                "{\"s\":\"a,b\"}"), ["\"a-b\""])
        XCTAssertEqual(try eval("try .a.b catch \"err\"", "1"),
                       ["\"err\""])
        // 无输出/出错保留原文（Body Rewrite 语义）
        XCTAssertNil(JQSubset.apply(expression: "empty",
                                    toJSONText: "{}"))
        XCTAssertNil(JQSubset.apply(expression: ".[",
                                    toJSONText: "{}"))
        XCTAssertNil(JQSubset.apply(expression: ".a",
                                    toJSONText: "not json"))
    }

    // MARK: 6. loglevel / DoH3 / 预取 / Host 集合 / Managed / reject

    func testLoglevelMappingAndFiltering() {
        XCTAssertEqual(OrbitLog.level(forLoglevel: "verbose"), .debug)
        XCTAssertEqual(OrbitLog.level(forLoglevel: "notify"), .info)
        XCTAssertEqual(OrbitLog.level(forLoglevel: "warning"), .warn)
        XCTAssertEqual(OrbitLog.level(forLoglevel: "error"), .error)
        XCTAssertNil(OrbitLog.level(forLoglevel: "bogus"))
        let saved = OrbitLog.minimumLevel
        defer { OrbitLog.minimumLevel = saved }
        OrbitLog.applyLoglevel(general: ["loglevel": "warning"])
        XCTAssertEqual(OrbitLog.minimumLevel, .warn)
        XCTAssertEqual(OrbitLog.currentLoglevelName, "warning")
        OrbitLog.applyLoglevel(general: [:])
        XCTAssertEqual(OrbitLog.minimumLevel, .info)
    }

    func testDNSConfigDoH3OffAndTCP() {
        let config = DNSConfig.parse(general: [
            "encrypted-dns-server":
                "h3://dns.example/dns-query, tls://dns.example, "
                + "quic://dns.example, tcp://1.1.1.1",
        ])
        XCTAssertEqual(config.doh3Endpoints.count, 1)
        XCTAssertEqual(config.doh3Endpoints.first?.port, 443)
        XCTAssertEqual(config.doh3Endpoints.first?.path, "/dns-query")
        XCTAssertEqual(config.dotEndpoints.count, 1)
        XCTAssertEqual(config.doqEndpoints.count, 1)
        XCTAssertEqual(config.tcpServers.count, 1)

        let off = DNSConfig.parse(general: [
            "dns-server": "8.8.8.8",
            "encrypted-dns-server": "off",
        ])
        XCTAssertTrue(off.encryptedDisabled)
        XCTAssertTrue(off.dohURLs.isEmpty)
        XCTAssertEqual(off.servers.count, 1)
    }

    func testDNSPrefetchPlanner() {
        XCTAssertTrue(DNSPrefetchPlanner.shouldRefresh(
            remainingTTL: 10, originalTTL: 300))
        XCTAssertFalse(DNSPrefetchPlanner.shouldRefresh(
            remainingTTL: 200, originalTTL: 300))
        XCTAssertFalse(DNSPrefetchPlanner.shouldRefresh(
            remainingTTL: 2, originalTTL: 10))
        XCTAssertFalse(DNSPrefetchPlanner.shouldRefresh(
            remainingTTL: 0, originalTTL: 300))
    }

    func testHostSetPrefixes() {
        let mappings = [
            HostMapping(pattern: "DOMAIN-SET:https://example.com/domains.txt",
                        value: "server:https://doh.example/dns-query",
                        raw: ""),
            HostMapping(pattern: "RULE-SET:https://example.com/rules.txt",
                        value: "10.0.0.10", raw: ""),
            HostMapping(pattern: "plain.example.com",
                        value: "10.0.0.11", raw: ""),
        ]
        let sets: [String: [Rule]] = [
            "https://example.com/domains.txt": [
                Rule(type: "DOMAIN-SUFFIX", value: "ads.example.com",
                     policy: "", raw: ""),
            ],
            "https://example.com/rules.txt": [
                Rule(type: "DOMAIN", value: "tracker.example.net",
                     policy: "", raw: ""),
                Rule(type: "IP-CIDR", value: "10.0.0.0/8",
                     policy: "", raw: ""),
            ],
        ]
        let matcher = HostMatcher(mappings: mappings, ruleSets: sets)
        XCTAssertEqual(matcher.resolve(host: "x.ads.example.com"),
                       .servers(["https://doh.example/dns-query"]))
        XCTAssertEqual(matcher.resolve(host: "tracker.example.net"),
                       .fixedIPs(["10.0.0.10"]))
        XCTAssertEqual(matcher.resolve(host: "plain.example.com"),
                       .fixedIPs(["10.0.0.11"]))
        XCTAssertNil(matcher.resolve(host: "other.example.org"))

        // RemoteResources 收集 Host 集合 URL
        var p = Profile()
        p.hosts = mappings
        let urls = RemoteResources.remoteResourceURLs(profile: p)
        XCTAssertTrue(urls.contains("https://example.com/domains.txt"))
        XCTAssertTrue(urls.contains("https://example.com/rules.txt"))
    }

    func testManagedProfileHeaderAndVerify() {
        let text = """
        #!MANAGED-CONFIG https://example.com/surge.conf interval=3600 strict=true
        [Rule]
        FINAL,DIRECT
        """
        let header = ManagedProfile.parseHeader(text: text)
        XCTAssertEqual(header?.url, "https://example.com/surge.conf")
        XCTAssertEqual(header?.interval, 3600)
        XCTAssertEqual(header?.strict, true)

        let fingerprint = ManagedProfile.fingerprint(text: text)
        XCTAssertEqual(fingerprint.count, 64)
        XCTAssertEqual(ManagedProfile.verifyUpdate(
            text: text, sourceURL: "https://example.com/surge.conf",
            pinnedFingerprint: fingerprint,
            previousFingerprint: fingerprint),
            .ok(changed: false))
        XCTAssertEqual(ManagedProfile.verifyUpdate(
            text: text, sourceURL: "https://evil.example/x.conf",
            pinnedFingerprint: nil, previousFingerprint: nil),
            .urlMismatch(headerURL: "https://example.com/surge.conf"))
        if case .fingerprintMismatch = ManagedProfile.verifyUpdate(
            text: text, sourceURL: "https://example.com/surge.conf",
            pinnedFingerprint: String(repeating: "0", count: 64),
            previousFingerprint: nil) {
            // 期望
        } else {
            XCTFail("指纹锁定不符应拒绝")
        }
        XCTAssertEqual(ManagedProfile.verifyUpdate(
            text: "[Rule]\nFINAL,DIRECT",
            sourceURL: "https://example.com/surge.conf",
            pinnedFingerprint: nil, previousFingerprint: nil),
            .headerMissing)
    }

    func testRejectVariantsAndUpgrade() {
        let p = profile("""
        [Proxy]
        Block = reject-drop
        [Rule]
        DOMAIN,a.com,REJECT-TINYGIF
        DOMAIN,b.com,Block
        DOMAIN,c.com,REJECT-NO-DROP
        FINAL,DIRECT
        """)
        let engine = RuleEngine(profile: p)
        XCTAssertEqual(engine.decide(host: "a.com").rejectVariant,
                       .tinyGIF)
        XCTAssertEqual(engine.decide(host: "b.com").rejectVariant,
                       .drop)
        XCTAssertEqual(engine.decide(host: "c.com").rejectVariant,
                       .noDrop)

        // 合成响应语义
        let gif = RejectVariant.tinyGIF.httpResponse(
            host: "a.com", showErrorPage: true)
        XCTAssertNotNil(gif)
        XCTAssertTrue(String(decoding: gif!, as: UTF8.self)
            .contains("image/gif"))
        XCTAssertNil(RejectVariant.drop.httpResponse(
            host: "a.com", showErrorPage: true))
        XCTAssertNil(RejectVariant.reject.httpResponse(
            host: "a.com", showErrorPage: false))
        let page = RejectVariant.reject.httpResponse(
            host: "a.com", showErrorPage: true)
        XCTAssertTrue(String(decoding: page!, as: UTF8.self)
            .contains("403"))
        let dict = RejectVariant.dict.httpResponse(
            host: "a.com", showErrorPage: true)
        XCTAssertTrue(String(decoding: dict!, as: UTF8.self)
            .hasSuffix("{}"))

        // 自动升级：阈值内不升级，达到阈值升级，NO-DROP 永不
        let tracker = RejectUpgradeTracker()
        let now = Date()
        var variant = RejectVariant.reject
        for _ in 0..<RejectUpgradeTracker.threshold {
            variant = tracker.effectiveVariant(
                .reject, host: "ads.example.com", now: now)
        }
        XCTAssertEqual(variant, .drop)
        XCTAssertEqual(tracker.effectiveVariant(
            .noDrop, host: "ads.example.com", now: now), .noDrop)
        // 窗口外命中不累计
        let later = now.addingTimeInterval(
            RejectUpgradeTracker.window + 1)
        XCTAssertEqual(tracker.effectiveVariant(
            .reject, host: "ads.example.com", now: later), .reject)
    }
}
