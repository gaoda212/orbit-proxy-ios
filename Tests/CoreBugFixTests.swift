import XCTest
@testable import Orbit

/// Core 功能 bug 修复回归：Tailscale 通用键前缀、UDP 协议
/// 测速误判、未知策略/空组回退、url-test tolerance 与
/// fallback/load-balance timeout、测速成员展开、远程
/// RULE-SET 子规则保留、校验小项、Snell 校验镜像、
/// DNS issues 纳入 validate。
final class CoreBugFixTests: XCTestCase {

    // MARK: 1. Tailscale 通用键不加 ts- 前缀

    func testTailscaleInlineCommonKeysUnprefixed() {
        let result = SurgeParser.parse("""
        [Proxy]
        TS = tailscale, auth-key=tskey-auth-example, hostname=ios, block-quic=adaptive, ip-version=prefer-ipv6, test-url=http://example.com/generate_204, test-timeout=3
        [Rule]
        FINAL,TS
        """)
        let node = result.profile.proxy(named: "TS")
        XCTAssertEqual(node?.option("block-quic"), "adaptive")
        XCTAssertEqual(node?.option("ip-version"), "prefer-ipv6")
        XCTAssertEqual(node?.option("test-url"),
                       "http://example.com/generate_204")
        XCTAssertEqual(node?.option("test-timeout"), "3")
        XCTAssertEqual(node?.option("ts-auth-key"),
                       "tskey-auth-example")
        XCTAssertNil(node?.option("ts-block-quic"))
        XCTAssertNil(node?.option("ts-ip-version"))
        XCTAssertFalse(result.issues.contains {
            $0.message.contains("block-quic")
                || $0.message.contains("ip-version")
        }, "\(result.issues.map(\.message))")
    }

    func testTailscaleSectionCommonKeysUnprefixed() {
        let result = SurgeParser.parse("""
        [Proxy]
        TS = tailscale, section-name=my-tailnet
        [Tailscale my-tailnet]
        auth-key = tskey-auth-example
        block-quic = on
        ip-version = v6-only
        [Rule]
        FINAL,TS
        """)
        let node = result.profile.proxy(named: "TS")
        XCTAssertEqual(node?.option("block-quic"), "on")
        XCTAssertEqual(node?.option("ip-version"), "v6-only")
        XCTAssertEqual(node?.option("ts-auth-key"),
                       "tskey-auth-example")
        XCTAssertNil(node?.option("ts-block-quic"))
        XCTAssertNil(node?.option("ts-ip-version"))
    }

    // MARK: 2. UDP/overlay 协议测速失败不记惩罚

    func testUDPProtocolTestFailureNoSmartPenalty() {
        let profile = SurgeParser.parse("""
        [Proxy]
        HY = hysteria2, hy.example.com, 443, password=placeholder
        SK = socks5, sk.example.com, 1080
        [Proxy Group]
        Smart = smart, HY, SK
        [Rule]
        FINAL,Smart
        """).profile
        let engine = RuleEngine(profile: profile)
        for _ in 0..<3 {
            engine.mergeLatencies(results: [:],
                                  testedNames: ["HY", "SK"])
        }
        // Hy2：TCP 探活不适用，失败不惩罚、不标 failed。
        XCTAssertEqual(
            engine.latencyStats["HY"]?.consecutiveFailures ?? 0, 0)
        XCTAssertFalse(
            engine.latencyStats["HY"]?.isMarkedFailed ?? false)
        // 普通 TCP 节点连续失败仍标记 failed。
        XCTAssertTrue(
            engine.latencyStats["SK"]?.isMarkedFailed ?? false)
        XCTAssertFalse(LatencyTester.tcpProbeApplicable(
            kind: .tailscale))
        XCTAssertFalse(LatencyTester.tcpProbeApplicable(
            kind: .wireguard))
        XCTAssertFalse(LatencyTester.tcpProbeApplicable(
            kind: .tuic))
        XCTAssertFalse(LatencyTester.tcpProbeApplicable(
            kind: .masque))
        XCTAssertTrue(LatencyTester.tcpProbeApplicable(
            kind: .socks5))
    }

    // MARK: 3. 未知策略 / 空自动组 REJECT，smart 未定义成员不参与

    func testUnknownPolicyAndEmptyGroupReject() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Rule]
        FINAL,A
        """).profile
        let engine = RuleEngine(profile: profile)
        XCTAssertEqual(engine.resolve(policy: "Nope", depth: 0).kind,
                       .reject)

        var empty = Profile()
        empty.proxies = profile.proxies
        empty.groups = [
            ProxyGroup(name: "Auto", kind: .urlTest, members: []),
            ProxyGroup(name: "FB", kind: .fallback, members: []),
            ProxyGroup(name: "LB", kind: .loadBalance,
                       members: []),
            ProxyGroup(name: "SM", kind: .smart, members: []),
        ]
        let emptyEngine = RuleEngine(profile: empty)
        for name in ["Auto", "FB", "LB", "SM"] {
            XCTAssertEqual(
                emptyEngine.resolve(policy: name, depth: 0).kind,
                .reject, name)
        }
    }

    func testSmartUndefinedMemberExcluded() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Proxy Group]
        Smart = smart, A, Ghost
        OnlyGhost = smart, Ghost
        [Rule]
        FINAL,Smart
        """).profile
        let engine = RuleEngine(profile: profile)
        XCTAssertEqual(
            engine.smartCandidates(group: "Smart")?.map(\.member),
            ["A"])
        XCTAssertEqual(engine.resolve(policy: "Smart", depth: 0).name,
                       "A")
        XCTAssertEqual(
            engine.resolve(policy: "OnlyGhost", depth: 0).kind,
            .reject)
    }

    // MARK: 4. tolerance / timeout 存活判定

    func testURLTestToleranceKeepsCurrentWithinMargin() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        Auto = url-test, A, B, tolerance=50, timeout=5
        [Rule]
        FINAL,Auto
        """).profile
        let engine = RuleEngine(profile: profile)
        engine.latencies = ["A": 100, "B": 120]
        XCTAssertEqual(engine.resolve(policy: "Auto", depth: 0).name,
                       "A")
        // B 变为最佳但 A 只慢 10ms（容差内）：保持 A。
        engine.latencies = ["A": 130, "B": 120]
        XCTAssertEqual(engine.resolve(policy: "Auto", depth: 0).name,
                       "A")
        // A 慢出容差：切换 B。
        engine.latencies = ["A": 200, "B": 120]
        XCTAssertEqual(engine.resolve(policy: "Auto", depth: 0).name,
                       "B")
    }

    func testFallbackAndLoadBalanceTimeoutAlive() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        FB = fallback, A, B, timeout=1
        LB = load-balance, A, B, timeout=1
        [Rule]
        FINAL,FB
        """).profile
        let engine = RuleEngine(profile: profile)
        // A 延迟 2000ms 超 timeout=1s：不算存活。
        engine.latencies = ["A": 2000, "B": 500]
        XCTAssertEqual(engine.resolve(policy: "FB", depth: 0).name,
                       "B")
        for _ in 0..<4 {
            XCTAssertEqual(
                engine.resolve(policy: "LB", depth: 0).name, "B")
        }
        engine.latencies = ["A": 500, "B": 600]
        XCTAssertEqual(engine.resolve(policy: "FB", depth: 0).name,
                       "A")
    }

    // MARK: 5. 测速展开 include-* / regex-filter

    func testExpandedNodesUsesAssembledMembers() {
        let profile = SurgeParser.parse("""
        [Proxy]
        HK-1 = socks5, hk.example.com, 1080
        JP-1 = socks5, jp.example.com, 1080
        A = socks5, a.example.com, 1080
        [Proxy Group]
        Other = select, A
        All = url-test, include-all-proxies=true
        FromOther = url-test, include-other-group=Other
        Filtered = url-test, include-all-proxies=true, policy-regex-filter=^HK
        [Rule]
        FINAL,All
        """).profile
        func names(_ group: String) -> [String] {
            LatencyTester.expandedNodes(
                of: profile.group(named: group)!,
                profile: profile).map(\.name)
        }
        XCTAssertEqual(Set(names("All")), ["HK-1", "JP-1", "A"])
        XCTAssertEqual(names("FromOther"), ["A"])
        XCTAssertEqual(names("Filtered"), ["HK-1"])
    }

    // MARK: 6. 远程 RULE-SET 保留全部子规则类型

    func testRemoteRuleSetKeepsSubruleTypes() {
        let rules = RemoteResources.parseRuleSet(text: """
        GEOIP,CN,DIRECT,no-resolve
        DEST-PORT,443,REJECT
        PROTOCOL,QUIC,REJECT
        DOMAIN-WILDCARD,*.example.com,DIRECT
        DOMAIN-SUFFIX,.google.com,DIRECT
        AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),DIRECT
        OR,((DOMAIN,a.example.com),(DOMAIN,b.example.com))
        NOT,((DOMAIN,ads.example.com)),REJECT
        FINAL,DIRECT
        """, isDomainSet: false)
        let byType = Dictionary(
            rules.map { ($0.type, $0) },
            uniquingKeysWith: { first, _ in first })
        XCTAssertEqual(byType["GEOIP"]?.value, "CN")
        XCTAssertEqual(byType["GEOIP"]?.options["no-resolve"],
                       "true")
        XCTAssertEqual(byType["DEST-PORT"]?.value, "443")
        XCTAssertEqual(byType["PROTOCOL"]?.value, "QUIC")
        XCTAssertEqual(byType["DOMAIN-WILDCARD"]?.value,
                       "*.example.com")
        XCTAssertEqual(byType["DOMAIN-SUFFIX"]?.value, "google.com")
        XCTAssertEqual(byType["AND"]?.subrules.count, 2)
        XCTAssertEqual(byType["OR"]?.subrules.count, 2)
        XCTAssertEqual(byType["NOT"]?.subrules.count, 1)
        XCTAssertNil(byType["FINAL"])
        XCTAssertTrue(rules.allSatisfy { $0.policy.isEmpty })
    }

    func testRemoteRuleSetLogicalMatchesInEngine() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = http, a.example.com, 8080
        [Rule]
        RULE-SET,https://example.com/rules.txt,A
        FINAL,DIRECT
        """).profile
        let engine = RuleEngine(profile: profile)
        engine.ruleSets["https://example.com/rules.txt"] =
            RemoteResources.parseRuleSet(text: """
            AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),DIRECT
            """, isDomainSet: false)
        XCTAssertEqual(
            engine.decide(host: "www.example.com", port: 443).name,
            "A")
        XCTAssertEqual(
            engine.decide(host: "www.example.com", port: 80).kind,
            .direct)
    }

    // MARK: 7. 小项

    func testLowercaseBuiltinPolicyNotFalseError() {
        let result = SurgeParser.parse("""
        [Proxy Group]
        G = select, direct, reject-drop, cellular
        [Rule]
        DOMAIN,ads.example.com,reject
        DOMAIN-SUFFIX,example.com,G
        FINAL,direct
        """)
        XCTAssertFalse(result.issues.contains {
            $0.message.contains("不存在")
        }, "\(result.issues.map(\.message))")
        let engine = RuleEngine(profile: result.profile)
        XCTAssertEqual(engine.decide(host: "ads.example.com").kind,
                       .reject)
    }

    func testGroupNumericParameterValidation() {
        let result = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Proxy Group]
        Auto = url-test, A, interval=abc, timeout=0, tolerance=-5, update-interval=xyz
        [Rule]
        FINAL,Auto
        """)
        for key in ["interval", "timeout", "tolerance",
                    "update-interval"] {
            XCTAssertTrue(result.issues.contains {
                $0.level == .error && $0.message.contains(key)
            }, "\(key): \(result.issues.map(\.message))")
        }
        let group = result.profile.group(named: "Auto")
        XCTAssertNil(group?.interval)
        XCTAssertNil(group?.timeout)
        XCTAssertNil(group?.tolerance)
        XCTAssertNil(group?.updateInterval)
    }

    func testBoolOptionOnOff() {
        let node = ProxyNode(name: "A", kind: .socks5,
                             options: ["udp-relay": "on",
                                       "tfo": "off"])
        XCTAssertTrue(node.boolOption("udp-relay"))
        XCTAssertFalse(node.boolOption("tfo"))
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        [Proxy Group]
        All = url-test, include-all-proxies=on
        [Rule]
        FINAL,All
        """).profile
        XCTAssertEqual(
            LatencyTester.expandedNodes(
                of: profile.group(named: "All")!,
                profile: profile).map(\.name), ["A"])
    }

    func testDomainSuffixLeadingDotAndHostTrailingDot() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = http, a.example.com, 8080
        [Rule]
        DOMAIN-SUFFIX,.example.com,A
        FINAL,DIRECT
        """).profile
        XCTAssertEqual(profile.rules.first?.value, "example.com")
        let engine = RuleEngine(profile: profile)
        XCTAssertEqual(engine.decide(host: "www.example.com.").name,
                       "A")
        XCTAssertEqual(engine.decide(host: "example.com.").name, "A")
        XCTAssertEqual(engine.decide(host: "www.example.com").name,
                       "A")
    }

    func testNodeTestURLAndTimeoutPreferred() {
        let node = ProxyNode(
            name: "A", kind: .socks5,
            options: ["test-url": "http://node.example/generate_204",
                      "test-timeout": "2"])
        XCTAssertEqual(
            LatencyTester.effectiveTestURL(
                node: node,
                groupURL: "http://group.example/generate_204"),
            "http://node.example/generate_204")
        XCTAssertEqual(
            LatencyTester.effectiveTimeout(node: node, fallback: 5),
            2)
        let invalid = ProxyNode(
            name: "B", kind: .socks5,
            options: ["test-url": "not a url",
                      "test-timeout": "abc"])
        XCTAssertEqual(
            LatencyTester.effectiveTestURL(
                node: invalid,
                groupURL: "http://group.example/generate_204"),
            "http://group.example/generate_204")
        XCTAssertEqual(
            LatencyTester.effectiveTimeout(
                node: invalid, fallback: 5), 5)
    }

    // MARK: 8. Snell 校验镜像 Rust

    func testSnellValidationMirrorsRust() {
        func issues(_ line: String) -> [ProfileIssue] {
            SurgeParser.parse("""
            [Proxy]
            SN = \(line)
            [Rule]
            FINAL,SN
            """).issues
        }
        // v5 写 mode：配置错误。
        XCTAssertTrue(issues(
            "snell, sn.example.com, 8443, psk=placeholder-psk, version=5, mode=default"
        ).contains {
            $0.level == .error && $0.message.contains("mode")
        })
        // v5 obfs 非法（tls / 未知）。
        XCTAssertTrue(issues(
            "snell, sn.example.com, 8443, psk=placeholder-psk, version=5, obfs=tls"
        ).contains {
            $0.level == .error && $0.message.contains("obfs")
        })
        XCTAssertTrue(issues(
            "snell, sn.example.com, 8443, psk=placeholder-psk, version=5, obfs=bogus"
        ).contains {
            $0.level == .error && $0.message.contains("obfs")
        })
        // v6 psk < 12 字节：error（不被降级为 warning）。
        XCTAssertTrue(issues(
            "snell, sn.example.com, 8443, psk=short, version=6"
        ).contains {
            $0.level == .error && $0.message.contains("12-255")
        })
        // v6 obfs：error。
        XCTAssertTrue(issues(
            "snell, sn.example.com, 8443, psk=placeholder-psk-16, version=6, obfs=http"
        ).contains {
            $0.level == .error && $0.message.contains("obfs")
        })
        // v6 default 合法配置：实验性未实测 warning。
        let v6 = issues(
            "snell, sn.example.com, 8443, psk=placeholder-psk-16, version=6")
        XCTAssertTrue(v6.contains {
            $0.level == .warning
                && $0.message.contains("实验性")
                && $0.message.contains("未实测")
        }, "\(v6.map(\.message))")
    }

    // MARK: 9. PROTOCOL 伞形含 DNS/DOQ 与 DOH/DOT/SOCKS5

    func testProtocolUmbrellaIncludesDNS() {
        let profile = SurgeParser.parse("""
        [Rule]
        PROTOCOL,UDP,REJECT
        PROTOCOL,TCP,REJECT-DROP
        FINAL,DIRECT
        """).profile
        let engine = RuleEngine(profile: profile)
        // DNSService 以 protocolName=DNS 决策：UDP 伞形须命中。
        for name in ["DNS", "QUIC", "STUN", "DOQ", "DOH3"] {
            XCTAssertEqual(
                engine.decision(
                    host: "example.com", port: 53,
                    context: RuleMatchContext(
                        protocolName: name)).node.kind,
                .reject, name)
        }
        for name in ["HTTP", "HTTPS", "MTProto", "DOH",
                     "DOT", "SOCKS5"] {
            XCTAssertEqual(
                engine.decision(
                    host: "example.com", port: 443,
                    context: RuleMatchContext(
                        protocolName: name)).node.kind,
                .reject, name)
        }
        XCTAssertEqual(
            engine.decision(
                host: "example.com", port: 443,
                context: RuleMatchContext(
                    protocolName: "SSH")).node.kind,
            .direct)
    }

    // MARK: 10. DNS issues 纳入 validate

    func testDNSIssuesInValidation() {
        let result = SurgeParser.parse("""
        [General]
        dns-server = 1.2.3.4:99999
        encrypted-dns-server = ftp://dns.example
        dns-final = Missing
        [DNS Server]
        badline-without-equals
        [Rule]
        FINAL,DIRECT
        """)
        let messages = result.issues.map(\.message)
        XCTAssertTrue(messages.contains {
            $0.contains("dns-server")
        }, "\(messages)")
        XCTAssertTrue(messages.contains {
            $0.contains("encrypted-dns-server")
        }, "\(messages)")
        XCTAssertTrue(messages.contains {
            $0.contains("dns-final")
        }, "\(messages)")
        XCTAssertTrue(messages.contains {
            $0.contains("[DNS Server]")
        }, "\(messages)")
    }
}
