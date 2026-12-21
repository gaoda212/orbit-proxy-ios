import XCTest
@testable import Orbit

final class FrameworkCompletionTests: XCTestCase {
    func testModuleStoreToggle() {
        let base = "[Rule]\nFINAL,DIRECT\n"
        let module = InstalledModule(
            name: "M", url: "https://example.com/m.sgmodule",
            text: "#!name=M\n[Rule]\nDOMAIN-SUFFIX,example.com,REJECT\n")
        let enabled = ModuleStore.effectiveProfileText(
            base: base, modules: [module])
        XCTAssertTrue(enabled.text.contains("example.com"))
        var disabled = module
        disabled.enabled = false
        let off = ModuleStore.effectiveProfileText(
            base: base, modules: [disabled])
        XCTAssertFalse(off.text.contains("example.com"))
        let updated = ModuleStore.upsert(
            InstalledModule(name: "M2", url: module.url,
                            text: module.text, enabled: true),
            into: [disabled])
        XCTAssertEqual(updated.count, 1)
        XCTAssertFalse(updated[0].enabled)
    }

    func testClashYAML() {
        let yaml = """
        proxies:
          - name: HK-SS
            type: ss
            server: hk.example.com
            port: 8388
            cipher: aes-256-gcm
            password: secret
          - {name: JP-Trojan, type: trojan, server: jp.example.com, port: 443, password: pw, sni: jp.example.com}
        proxy-groups:
          - name: Auto
            type: url-test
        """
        let nodes = NodeURI.parseSubscription(text: yaml)
        XCTAssertEqual(nodes.count, 2)
        XCTAssertEqual(nodes[0].kind, .ss)
        XCTAssertEqual(nodes[0].option("encrypt-method"), "aes-256-gcm")
        XCTAssertEqual(nodes[1].kind, .trojan)
        XCTAssertEqual(nodes[1].option("sni"), "jp.example.com")
    }

    func testProfileInclude() {
        var library = ProfileLibrary(singleName: "Main", text: "")
        _ = library.add(name: "Rules",
                        text: "[Rule]\nDOMAIN-SUFFIX,a.com,DIRECT\n")
        let expanded = ProfileInclude.expand(
            "#!include Rules [Rule]\n[General]\nloglevel = notify\n",
            library: library)
        XCTAssertTrue(expanded.contains("a.com"))
        XCTAssertTrue(expanded.contains("loglevel"))
    }

    func testIPRewriteAndKeystoreParse() {
        let result = SurgeParser.parse("""
        [IP Rewrite]
        1.2.3.4 = 5.6.7.8
        [Keystore]
        mycert = aGVsbG8=
        [SSID Setting]
        HomeWiFi = DIRECT
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertEqual(result.profile.ipRewrites.first?.to, "5.6.7.8")
        XCTAssertEqual(result.profile.keystore["mycert"], "aGVsbG8=")
        XCTAssertEqual(result.profile.ssidSettings["HomeWiFi"], "DIRECT")
    }

    func testLegacyShadowsocksRoundTrip() {
        for method in ["aes-256-cfb", "aes-128-ctr", "chacha20",
                       "chacha20-ietf", "salsa20", "rc4-md5"] {
            let spec = ShadowsocksLegacy.spec(method)
            XCTAssertNotNil(spec, method)
            guard let spec else { continue }
            let key = Data(repeating: 7, count: spec.keyLength)
            let iv = Data(repeating: 3, count: spec.ivLength)
            let plain = Data("hello legacy shadowsocks world!!".utf8)
            let enc = ShadowsocksLegacy.Cipher(spec: spec, key: key, iv: iv)
            let cipher = enc.process(plain, encrypting: true)
            let dec = ShadowsocksLegacy.Cipher(spec: spec, key: key, iv: iv)
            XCTAssertEqual(dec.process(cipher, encrypting: false), plain,
                           method)
        }
    }

    func testLegacyCFBChunkedBoundaries() {
        // CFB 跨调用分片（非 16 倍数边界）不得失步：
        // 加密/解密都按 5/11/1/17 字节分片喂入。
        let spec = ShadowsocksLegacy.spec(" aes-256-cfb ")!
        let key = Data(repeating: 7, count: spec.keyLength)
        let iv = Data(repeating: 3, count: spec.ivLength)
        let plain = Data((0..<100).map { UInt8($0) })
        let enc = ShadowsocksLegacy.Cipher(spec: spec, key: key, iv: iv)
        var cipher = Data()
        var offset = 0
        for size in [5, 11, 1, 17, 16, 50] {
            cipher += enc.process(
                Data(plain[offset..<(offset + size)]),
                encrypting: true)
            offset += size
        }
        let dec = ShadowsocksLegacy.Cipher(spec: spec, key: key, iv: iv)
        var recovered = Data()
        offset = 0
        for size in [3, 29, 16, 2, 50] {
            recovered += dec.process(
                Data(cipher[offset..<(offset + size)]),
                encrypting: false)
            offset += size
        }
        XCTAssertEqual(recovered, plain)
    }

    func testLocalAPI() {
        let profile = SurgeParser.parse(SampleProfile.text).profile
        let groups = LocalAPI.dispatch(
            method: "GET", path: "/v1/policy_groups", body: [:],
            profile: profile, ruleEngine: nil)
        XCTAssertEqual(groups.status, 200)
        let missing = LocalAPI.dispatch(
            method: "GET", path: "/v1/nope", body: [:],
            profile: profile, ruleEngine: nil)
        XCTAssertEqual(missing.status, 404)
    }

    func testLANRuleSetAndPolicyRegexFilter() {
        let profile = SurgeParser.parse("""
        [Proxy]
        HK-1 = socks5, hk.example.com, 1080
        JP-1 = socks5, jp.example.com, 1080
        [Proxy Group]
        Auto = url-test, HK-1, JP-1, policy-regex-filter=^HK
        [Rule]
        RULE-SET,LAN,DIRECT
        FINAL,Auto
        """).profile
        let engine = RuleEngine(profile: profile)
        engine.ruleSets = RemoteResources.cachedRuleSets(profile: profile)
        XCTAssertEqual(engine.decision(host: "192.168.1.5").node.kind,
                       .direct)
        XCTAssertEqual(engine.resolve(policy: "Auto", depth: 0).name,
                       "HK-1")
    }

    func testEncryptedDNSParsing() {
        let config = DNSConfig.parse(general: [
            "encrypted-dns-server":
                "https://dns.example/dns-query, tls://dns.example, quic://dns.example",
        ])
        XCTAssertEqual(config.dohURLs.count, 1)
        XCTAssertEqual(config.dotEndpoints.first?.port, 853)
        XCTAssertEqual(config.doqEndpoints.first?.host, "dns.example")
    }

    func testPreMatchingRule() {
        // pre-matching 仅 REJECT 家族优先：DIRECT 的
        // pre-matching 不提前，按普通顺序命中先写的 REJECT。
        let profile = SurgeParser.parse("""
        [Rule]
        DOMAIN-SUFFIX,example.com,REJECT
        DOMAIN,www.example.com,DIRECT,pre-matching
        FINAL,DIRECT
        """).profile
        let engine = RuleEngine(profile: profile)
        XCTAssertEqual(engine.decision(host: "www.example.com").node.kind,
                       .reject)
        // REJECT 家族 pre-matching 则优先于先写的普通规则。
        let rejectProfile = SurgeParser.parse("""
        [Rule]
        DOMAIN-SUFFIX,example.com,DIRECT
        DOMAIN,www.example.com,REJECT-DROP,pre-matching
        FINAL,DIRECT
        """).profile
        XCTAssertEqual(
            RuleEngine(profile: rejectProfile)
                .decision(host: "www.example.com").node.kind,
            .reject)
    }
}
