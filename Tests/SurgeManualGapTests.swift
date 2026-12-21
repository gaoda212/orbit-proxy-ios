import XCTest
@testable import Orbit

// Surge 手册审计补缺（MITM/URL/Header/Body Rewrite/Map Local/
// IP Rewrite/Script API/Panel/Keystore/SSID/MTProto）：
// header 透明重写、header-replace(-regex) 语义、Map Local
// base64 头、IP Rewrite VIF 包决策、脚本 API 形状、
// Panel 到期、Keystore 键序、SSID 通配、MTProto 默认源。

final class SurgeManualGapTests: XCTestCase {
    private func profile(_ text: String) -> Profile {
        SurgeParser.parse(text).profile
    }

    // MARK: URL Rewrite header（透明重写）

    func testURLRewriteHeaderTransparent() {
        let p = profile("""
        [URL Rewrite]
        ^http://www\\.google\\.cn http://www.google.com header
        ^http://old\\.example\\.com/(.*) https://new.example.com/$1
        ^https://ads\\.example\\.com/ reject
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(p.urlRewrites.map(\.action),
                       ["header", "header", "reject"])
        let engine = URLRewriteEngine(rules: p.urlRewrites)
        guard case .transparent(let url, _) = engine.decide(
            url: "http://www.google.cn/search?q=1") else {
            return XCTFail("应为 transparent")
        }
        XCTAssertEqual(url, "http://www.google.com/search?q=1")
        guard case .transparent(let url2, _) = engine.decide(
            url: "http://old.example.com/a/b") else {
            return XCTFail("省略 type 应为 header")
        }
        XCTAssertEqual(url2, "https://new.example.com/a/b")
        XCTAssertEqual(engine.decide(
            url: "https://ads.example.com/x").syntheticResponse()?
            .statusCode, 404)
        XCTAssertNil(URLRewriteDecision
            .transparent(url: "https://x.example.com", rule: "r")
            .syntheticResponse())
    }

    func testURLRewriteHeaderInvalidDiscarded() {
        let engine = URLRewriteEngine(rules: [
            URLRewriteRule(pattern: #"^https://a\.example\.com/"#,
                           replacement: "ftp://a.example.com/",
                           action: "header", raw: "bad"),
            URLRewriteRule(pattern: #"^https://a\.example\.com/"#,
                           replacement: "-",
                           action: "reject-200", raw: "ok"),
        ])
        XCTAssertEqual(engine.decide(url: "https://a.example.com/")
            .syntheticResponse()?.statusCode, 200)
        XCTAssertFalse(URLRewriteEngine
            .isValidTransparentURL("https://exa mple.com/"))
        XCTAssertTrue(URLRewriteEngine
            .isValidTransparentURL("ws://a.example.com/socket"))
    }

    // MARK: Header Rewrite

    func testHeaderRewriteManualSemantics() {
        let p = profile("""
        [Header Rewrite]
        ^http://example\\.com header-add DNT 1
        http-request ^http://example\\.com header-replace X-Missing v
        http-response ^http://example\\.com header-replace-regex Date 2022 2023
        http-request ^http://example\\.com header-del Content-Length
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(p.headerRewrites.count, 4)
        XCTAssertEqual(p.headerRewrites[0].phase, "http-request")
        XCTAssertEqual(p.headerRewrites[2].operation,
                       "header-replace-regex")
        XCTAssertEqual(p.headerRewrites[2].headerValue, "2022")
        XCTAssertEqual(p.headerRewrites[2].replaceTemplate, "2023")
        let engine = HeaderRewriteEngine(rules: p.headerRewrites)
        let req = engine.apply(
            phase: .request, url: "http://example.com/",
            headers: [("Content-Length", "5"), ("Host", "example.com")])
        // 省略阶段 = request；replace 不存在不新增；
        // Content-Length 改动被拒绝（组帧保护）。
        XCTAssertEqual(req.map { "\($0.name): \($0.value)" },
                       ["Content-Length: 5", "Host: example.com",
                        "DNT: 1"])
        let resp = engine.apply(
            phase: .response, url: "http://example.com/",
            headers: [("Date", "Mon, 2022"), ("Date", "Tue, 2022")])
        XCTAssertEqual(resp.map(\.value), ["Mon, 2023", "Tue, 2023"])
    }

    // MARK: Map Local base64 header / Body 响应上限

    func testMapLocalBase64Header() {
        let headerB64 = Data("Content-Type: application/json\nX-A: 1"
            .utf8).base64EncodedString()
        let p = profile("""
        [Map Local]
        ^http://example\\.com/json data-type=text data="{}" header="\(headerB64)"
        [Rule]
        FINAL,DIRECT
        """)
        let mapped = MapLocalEngine(rules: p.mapLocals)
            .decide(url: "http://example.com/json")
        XCTAssertEqual(mapped?.response.headers
            .first { $0.name == "Content-Type" }?.value,
            "application/json")
        XCTAssertEqual(mapped?.response.headers
            .first { $0.name == "X-A" }?.value, "1")
    }

    func testBodyRewriteResponseCap() {
        let engine = BodyRewriteEngine(rules: [
            BodyRewriteRule(
                phase: "http-response",
                pattern: #"^https://example\.com/"#,
                replacements: [BodyReplacement(find: "a",
                                               replace: "b")],
                raw: "r"),
        ])
        let big = Data(repeating: 0x61,
                       count: BodyRewriteEngine
                           .maxResponseBodyBytes + 1)
        XCTAssertEqual(engine.apply(
            phase: "http-response",
            url: "https://example.com/", body: big), big)
    }

    // MARK: MITM hostname-disabled 顺序无关

    func testMITMHostnameDisabledBeforeHostname() {
        let p = profile("""
        [MITM]
        hostname-disabled = api.example.com
        hostname = api.example.com, www.example.com
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(p.mitm.hostnames, ["www.example.com"])
        XCTAssertTrue(p.mitm.enabled)
    }

    // MARK: IP Rewrite VIF 包

    private func ipv4Packet(proto: UInt8, src: [UInt8],
                            dst: [UInt8],
                            payload: [UInt8]) -> Data {
        let total = 20 + payload.count
        var header: [UInt8] = [0x45, 0, UInt8(total >> 8),
                               UInt8(total & 0xFF), 0, 0, 0x40, 0,
                               64, proto, 0, 0] + src + dst
        let sum = IPPacket.internetChecksum(header)
        header[10] = UInt8(sum >> 8)
        header[11] = UInt8(sum & 0xFF)
        return Data(header + payload)
    }

    func testIPRewritePacketDecisionAndReject() {
        let rules = [
            IPRewriteRule(from: "203.0.113.0/24", to: "reflect",
                          action: .reflect),
            IPRewriteRule(from: "203.0.113.0/24", to: "reject",
                          action: .reject),
            IPRewriteRule(from: "198.51.100.0/24", to: "drop",
                          action: .drop),
        ]
        // TCP SYN 到 203.0.113.9：reflect 跳过、reject 命中。
        var tcp: [UInt8] = [0xC0, 0x00, 0x01, 0xBB,
                            0, 0, 0, 1, 0, 0, 0, 0,
                            0x50, 0x02, 0xFF, 0xFF, 0, 0, 0, 0]
        let packet = ipv4Packet(proto: 6, src: [10, 0, 0, 2],
                                dst: [203, 0, 113, 9],
                                payload: tcp)
        XCTAssertEqual(IPRewritePacket.destinationIP(packet),
                       "203.0.113.9")
        XCTAssertEqual(IPRewritePacket.decision(rules: rules,
                                                packet: packet),
                       .reject)
        let rst = IPRewritePacket.rejectResponse(for: packet)
        let rstBytes = [UInt8](rst ?? Data())
        XCTAssertEqual(rstBytes.count, 40)
        XCTAssertEqual(Array(rstBytes[12..<16]),
                       [203, 0, 113, 9])   // 源=原目的
        XCTAssertEqual(Array(rstBytes[16..<20]), [10, 0, 0, 2])
        XCTAssertEqual(rstBytes[33] & 0x04, 0x04)  // RST 标志
        XCTAssertEqual(IPPacket.internetChecksum(
            Array(rstBytes[0..<20])), 0)
        tcp[13] = 0x10
        // UDP 到 drop 网段；无关地址不命中。
        let udp = ipv4Packet(proto: 17, src: [10, 0, 0, 2],
                             dst: [198, 51, 100, 7],
                             payload: [0, 53, 0, 53, 0, 8, 0, 0])
        XCTAssertEqual(IPRewritePacket.decision(rules: rules,
                                                packet: udp), .drop)
        let icmp = IPRewritePacket.rejectResponse(for: udp)
        XCTAssertEqual([UInt8](icmp ?? Data())[20], 3)
        let other = ipv4Packet(proto: 17, src: [10, 0, 0, 2],
                               dst: [192, 0, 2, 1],
                               payload: [0, 53, 0, 53, 0, 8, 0, 0])
        XCTAssertNil(IPRewritePacket.decision(rules: rules,
                                              packet: other))
    }

    // MARK: Keystore

    func testKeystoreKeyOrderAndQuoting() {
        let item = Keystore.parseItem(
            #"password="a,b", base64=QUJD, type=p12"#)
        XCTAssertEqual(item?.type, "p12")
        XCTAssertEqual(item?.base64, "QUJD")
        XCTAssertEqual(item?.password, "a,b")
        let legacy = Keystore.parseItem("QUJD, password=x,y")
        XCTAssertEqual(legacy?.type, "p12")
        XCTAssertEqual(legacy?.password, "x,y")
        XCTAssertNil(Keystore.parseItem(
            "type=unknown, base64=QUJD"))
        let wg = Keystore.parseItem(
            "type=wireguard-private-key, base64="
            + Data(repeating: 1, count: 32).base64EncodedString())
        XCTAssertEqual(wg?.type, "wireguard-private-key")
    }

    // MARK: SSID Setting

    func testSSIDSettingWildcardCaseAndRouter() {
        var p = Profile()
        p.ssidSettings = [
            "SSID:Office-*": "suspend=true",
            "ROUTER:192.168.1.1": "dns-server=8.8.8.8",
            "BSSID:aa:bb:cc:*": "encrypted-dns-server=off",
        ]
        XCTAssertTrue(p.isSuspended(ssid: "Office-5G", bssid: nil,
                                    networkType: "WIFI"))
        // SSID 大小写敏感（手册）。
        XCTAssertFalse(p.isSuspended(ssid: "office-5G", bssid: nil,
                                     networkType: "WIFI"))
        let params = p.ssidSettingParameters(
            ssid: nil, bssid: "AA:BB:CC:DD:EE:FF",
            networkType: "WIFI", router: "192.168.1.1")
        XCTAssertEqual(params["dns-server"], "8.8.8.8")
        XCTAssertEqual(params["encrypted-dns-server"], "off")
        // 裸值通配旧形。
        XCTAssertTrue(Profile.subnetSettingMatches(
            "Home-*", ssid: "Home-5G", bssid: nil,
            networkType: "WIFI"))
    }

    // MARK: Panel 到期

    func testPanelUpdateDue() {
        let now = Date(timeIntervalSince1970: 1_000_000)
        XCTAssertFalse(ScriptEngine.panelUpdateDue(
            updateInterval: nil, lastRun: nil, now: now))
        XCTAssertTrue(ScriptEngine.panelUpdateDue(
            updateInterval: 60, lastRun: nil, now: now))
        XCTAssertFalse(ScriptEngine.panelUpdateDue(
            updateInterval: 60,
            lastRun: now.addingTimeInterval(-30), now: now))
        XCTAssertTrue(ScriptEngine.panelUpdateDue(
            updateInterval: 1,
            lastRun: now.addingTimeInterval(-2), now: now))
    }

    // MARK: MTProto 默认源 / off

    func testMTProtoDefaultDCConfigURL() throws {
        let secret = "00112233445566778899aabbccddeeff"
        let config = try XCTUnwrap(MTProtoServerConfig.parse(
            section: ["interface": "127.0.0.1", "port": "5753",
                      "secret": secret]))
        XCTAssertEqual(config.dcConfigURL?.absoluteString,
            "https://raw.githubusercontent.com/surge-networks/"
            + "MTProtoDCConfigGenerator/refs/heads/main/"
            + "mtproto-dc-config.json")
        let off = try XCTUnwrap(MTProtoServerConfig.parse(
            section: ["interface": "127.0.0.1", "port": "5753",
                      "secret": secret, "dc-config-url": "off"]))
        XCTAssertNil(off.dcConfigURL)
        XCTAssertThrowsError(try MTProtoDCConfig.parse(
            jsonData: Data(repeating: 0x20,
                           count: 256 * 1024 + 1)))
    }

    // MARK: Script API 形状

    func testScriptAPIShapesAndAbort() async throws {
        let source = """
        const gz = $utils.ungzip(new Uint8Array(
          atob('H4sIAAAAAAACA8tIzcnJV8gvSsosAQDVBU+DCwAAAA==')
            .split('').map(c => c.charCodeAt(0))));
        const text = new TextDecoder().decode(gz);
        const ok = $environment.system === 'iOS'
          && typeof $environment['device-model'] === 'string'
          && typeof $script.startTime === 'number'
          && typeof $script.sessionID === 'string'
          && $script.binaryBodyMode === false
          && typeof $argument === 'undefined'
          && typeof $trigger === 'undefined'
          && typeof $input === 'undefined'
          && typeof $intent === 'undefined'
          && $surge.logbook('hello') === true
          && $surge.setEnhancedModeEnabled(true) === false
          && Object.keys($surge.selectGroupDetails().groups)
               .length === 0
          && Object.keys($surge.selectGroupDetails().decisions)
               .length === 0
          && text === 'hello orbit';
        $done({title: ok ? 'OK' : 'BAD:' + text});
        """
        let engine = ScriptEngine(profile: Profile())
        engine.logHandler = { _ in }
        let result = await engine.evaluate(code: source)
        XCTAssertNil(result.error)
        XCTAssertEqual(result.panelTitle, "OK")
    }

    func testScriptDoneAbort() async throws {
        let file = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "abort-\(UUID().uuidString).js")
        try "$done({abort: true});".write(
            to: file, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: file) }
        let rule = ScriptRule(
            name: "Aborter", type: "http-request",
            pattern: #"^https://example\.com/"#,
            scriptPath: file.path, requiresBody: false,
            cronExpression: nil, options: ["timeout": "3"],
            raw: "")
        var prof = Profile()
        prof.scripts = [rule]
        let engine = ScriptEngine(profile: prof)
        engine.logHandler = { _ in }
        let result = await engine.processRequest(
            ScriptHTTPRequest(url: "https://example.com/"))
        XCTAssertTrue(result.terminate)
        XCTAssertNil(result.shortCircuitResponse)
    }
}
