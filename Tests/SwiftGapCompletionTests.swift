import XCTest
@testable import Orbit

/// Swift 侧功能缺口补齐（capture/always-capture、
/// 记录精确字段、MITM 压缩 body、订阅转换、
/// 重脚本隔离）的单元测试。DNSService 热重载在
/// Tunnel target 内，OrbitTests 只编 App+Core，
/// 无法在此直测，靠代码审查与真机/CI 覆盖。
final class SwiftGapCompletionTests: XCTestCase {

    // MARK: Capture 过滤 / always-capture

    func testCaptureFilterSemantics() {
        let all = CaptureFilterSettings()
        XCTAssertTrue(all.decision(
            host: "a.com", rule: "FINAL,DIRECT",
            policy: "DIRECT", alwaysCapture: false).record)

        let keywords = CaptureFilterSettings(
            type: "keywords", keywords: ["video"])
        XCTAssertTrue(keywords.decision(
            host: "video.example.com", rule: "FINAL,Proxy",
            policy: "Proxy", alwaysCapture: false).record)
        XCTAssertFalse(keywords.decision(
            host: "api.example.com", rule: "FINAL,Proxy",
            policy: "Proxy", alwaysCapture: false).record)

        let metadata = CaptureFilterSettings(type: "metadata")
        let verdict = metadata.decision(
            host: "a.com", rule: "FINAL,DIRECT",
            policy: "DIRECT", alwaysCapture: false)
        XCTAssertTrue(verdict.record)
        XCTAssertFalse(verdict.includeBody)

        let excluded = CaptureFilterSettings(
            type: "off", disabledKeywords: ["bank"])
        XCTAssertFalse(excluded.decision(
            host: "bank.example.com", rule: "FINAL,DIRECT",
            policy: "DIRECT", alwaysCapture: false).record)

        let pattern = CaptureFilterSettings(
            type: "pattern", pattern: "^cdn\\.")
        XCTAssertTrue(pattern.decision(
            host: "cdn.example.com", rule: "FINAL,DIRECT",
            policy: "DIRECT", alwaysCapture: false).record)
        XCTAssertFalse(pattern.decision(
            host: "www.example.com", rule: "FINAL,DIRECT",
            policy: "DIRECT", alwaysCapture: false).record)

        // always-capture 覆盖全部过滤与总开关。
        let none = CaptureFilterSettings(
            scope: "off", type: "none",
            disabledKeywords: ["a.com"])
        let forced = none.decision(
            host: "a.com", rule: "DOMAIN,a.com,DIRECT",
            policy: "DIRECT", alwaysCapture: true,
            featureEnabled: false)
        XCTAssertTrue(forced.record)
        XCTAssertTrue(forced.includeBody)
        XCTAssertFalse(none.decision(
            host: "a.com", rule: "DOMAIN,a.com,DIRECT",
            policy: "DIRECT", alwaysCapture: false).record)
    }

    // MARK: 决策精确字段 + 记录兼容

    private func detailedEngine() -> RuleEngine {
        let text = """
        [Proxy]
        HK = socks5, 1.2.3.4, 1080
        JP = trojan, 5.6.7.8, 443, password=x
        [Proxy Group]
        Inner = select, JP, HK
        Outer = select, Inner, DIRECT
        [Rule]
        DOMAIN-SUFFIX,example.com,Outer,always-capture
        FINAL,DIRECT
        """
        return RuleEngine(
            profile: SurgeParser.parse(text).profile)
    }

    func testDecisionDetailPreciseFields() {
        let result = detailedEngine().decisionCandidatesDetailed(
            host: "www.example.com", port: 443,
            countHit: false)
        XCTAssertEqual(result.nodes.first?.name, "JP")
        let detail = result.detail
        XCTAssertEqual(detail.ruleIndex, 1)
        XCTAssertEqual(detail.ruleTotal, 2)
        XCTAssertEqual(detail.ruleType, "DOMAIN-SUFFIX")
        XCTAssertEqual(detail.ruleValue, "example.com")
        XCTAssertEqual(detail.rulePolicy, "Outer")
        XCTAssertEqual(detail.policyChain,
                       ["Outer", "Inner", "JP"])
        XCTAssertEqual(detail.outboundKind, "trojan")
        XCTAssertTrue(detail.alwaysCapture)

        // retry 换节点时链尾校正为实际出站。
        let record = detail.makeRecord(
            host: "www.example.com", port: 443,
            policy: "HK", outboundKind: "socks5")
        XCTAssertEqual(record.policyChain,
                       ["Outer", "Inner", "HK"])
        XCTAssertEqual(record.outboundKind, "socks5")
        XCTAssertEqual(record.alwaysCapture, true)
        XCTAssertTrue(record.hasPreciseRuleDetail)
    }

    func testTrafficRecordLegacyDecode() throws {
        // 旧记录 JSON 无精确字段键，兼容解码为 nil。
        let legacy = """
        [{"time":0,"host":"a.com","port":443,
          "rule":"FINAL,DIRECT","policy":"DIRECT",
          "upload":1,"download":2,"failed":false}]
        """
        let records = try JSONDecoder().decode(
            [TrafficRecord].self, from: Data(legacy.utf8))
        XCTAssertEqual(records.count, 1)
        XCTAssertNil(records[0].ruleIndex)
        XCTAssertNil(records[0].policyChain)
        XCTAssertFalse(records[0].hasPreciseRuleDetail)
    }

    func testTrafficRuleDetailPrefersPrecise() {
        // 记录时链与当前配置不一致也以记录为准。
        let record = TrafficRecord(
            host: "www.example.com", port: 443,
            rule: "DOMAIN-SUFFIX,example.com,Outer",
            policy: "JP", ruleIndex: 3, ruleTotal: 9,
            ruleType: "DOMAIN-SUFFIX",
            ruleValue: "example.com", rulePolicy: "Outer",
            policyChain: ["Outer", "Inner", "JP"],
            outboundKind: "trojan", alwaysCapture: true)
        let detail = TrafficRuleDetail.derive(
            record: record, profile: Profile())
        XCTAssertTrue(detail.isPrecise)
        XCTAssertEqual(detail.ruleIndex, 3)
        XCTAssertEqual(detail.ruleTotal, 9)
        XCTAssertEqual(detail.policyChain,
                       ["Outer", "Inner", "JP"])
        XCTAssertEqual(detail.outboundKind, "trojan")
        XCTAssertTrue(detail.chainComplete)
    }

    // MARK: MITM 压缩 body

    func testGzipRoundTripAndReencode() throws {
        let plain = Data(
            String(repeating: "hello orbit ", count: 200)
                .utf8)
        let zipped = try XCTUnwrap(
            HTTPContentCoding.gzip(plain))
        XCTAssertLessThan(zipped.count, plain.count)
        let headers = [(name: "Content-Encoding",
                        value: "gzip"),
                       (name: "ETag", value: "\"abc\"")]
        let decoded = try XCTUnwrap(HTTPContentCoding.decode(
            body: zipped, headers: headers,
            maxDecodedBytes: 1 << 20))
        XCTAssertEqual(decoded.body, plain)
        XCTAssertEqual(decoded.coding, .gzip)

        // 未改 body：回写仍可解回原文，ETag 保留。
        var outHeaders = headers
        let reencoded = HTTPContentCoding.reencode(
            body: plain, decoded: decoded,
            headers: &outHeaders)
        XCTAssertEqual(
            HTTPContentCoding.gunzip(
                reencoded, maxBytes: 1 << 20), plain)
        XCTAssertTrue(outHeaders.contains {
            $0.name == "ETag"
        })

        // 改了 body：ETag 移除；脚本删 CE 头则
        // 按 identity 原样发送。
        var changedHeaders = headers
        _ = HTTPContentCoding.reencode(
            body: Data("changed".utf8), decoded: decoded,
            headers: &changedHeaders)
        XCTAssertFalse(changedHeaders.contains {
            $0.name == "ETag"
        })
        var identityHeaders: [(name: String, value: String)]
            = []
        XCTAssertEqual(
            HTTPContentCoding.reencode(
                body: plain, decoded: decoded,
                headers: &identityHeaders), plain)
    }

    func testDeflateRoundTripAndUnsupported() throws {
        let plain = Data(
            String(repeating: "deflate-body ", count: 100)
                .utf8)
        let deflated = try XCTUnwrap(
            HTTPContentCoding.deflate(plain))
        XCTAssertEqual(
            HTTPContentCoding.inflate(
                deflated, maxBytes: 1 << 20), plain)
        // raw DEFLATE（无 zlib 包装）也能解。
        let decoded = HTTPContentCoding.decode(
            body: deflated,
            headers: [(name: "content-encoding",
                       value: "deflate")],
            maxDecodedBytes: 1 << 20)
        XCTAssertEqual(decoded?.body, plain)

        // br 明文不是合法 brotli 流：解码失败；
        // 是否标记不支持取决于本进程是否编入
        // Rust 解码器（App 进程未编入，Tunnel 编入）。
        let brHeaders = [(name: "Content-Encoding",
                          value: "br")]
        XCTAssertNil(HTTPContentCoding.decode(
            body: plain, headers: brHeaders,
            maxDecodedBytes: 1 << 20))
        XCTAssertEqual(
            HTTPContentCoding.hasUnsupportedCoding(
                headers: brHeaders),
            !HTTPContentCoding.isRustDecoderCompiledIn)
        XCTAssertTrue(HTTPContentCoding.hasDeclaredCoding(
            headers: brHeaders))
        // 多重/未知编码始终不支持；gzip 始终支持。
        XCTAssertTrue(HTTPContentCoding.hasUnsupportedCoding(
            headers: [(name: "Content-Encoding",
                       value: "gzip, br")]))
        XCTAssertTrue(HTTPContentCoding.hasUnsupportedCoding(
            headers: [(name: "Content-Encoding",
                       value: "compress")]))
        XCTAssertFalse(HTTPContentCoding.hasUnsupportedCoding(
            headers: [(name: "Content-Encoding",
                       value: "gzip")]))
        XCTAssertFalse(HTTPContentCoding.hasDeclaredCoding(
            headers: [(name: "Content-Encoding",
                       value: "identity")]))
        // 解码超上限不解（zip bomb 防护）。
        let zipped = try XCTUnwrap(
            HTTPContentCoding.gzip(plain))
        XCTAssertNil(HTTPContentCoding.decode(
            body: zipped,
            headers: [(name: "Content-Encoding",
                       value: "gzip")],
            maxDecodedBytes: 16))
    }

    func testBrZstdReencodeAndContentLength() throws {
        // br/zstd 编解码在 Rust（Tunnel 链接静态库）；
        // 回写逻辑在 Swift，App 进程亦可直测：
        // 未改原样回写原始字节；改了按原编码重压
        // （编入 Rust 时 CE 不变且可解回），未编入
        // 编码器时回退 identity 剥 CE；两种情形
        // Content-Length 都按最终 body 修正。
        let plain = Data(
            String(repeating: "hello orbit ", count: 100)
                .utf8)
        let original = Data([0x1B, 0x8B, 0x0A, 0xF8])
        for coding in [HTTPContentCoding.Coding.br, .zstd] {
            let decoded = HTTPContentCoding.Decoded(
                body: plain, coding: coding,
                originalEncoded: original)
            var headers = [
                (name: "Content-Encoding",
                 value: coding.rawValue),
                (name: "Content-Length", value: "9999"),
                (name: "ETag", value: "\"abc\""),
            ]
            // 未改：原样回写，CE 不变，CL 修正，ETag 保留。
            let unchanged = HTTPContentCoding.reencode(
                body: plain, decoded: decoded,
                headers: &headers)
            XCTAssertEqual(unchanged, original)
            XCTAssertTrue(headers.contains {
                $0.name == "Content-Encoding"
                    && $0.value == coding.rawValue
            })
            XCTAssertTrue(headers.contains {
                $0.name == "Content-Length"
                    && $0.value == String(original.count)
            })
            XCTAssertTrue(headers.contains { $0.name == "ETag" })

            // 改了：按原编码重压或回退 identity，
            // CL 修正，ETag 移除。
            let changed = Data(
                String(repeating: "changed body ", count: 50)
                    .utf8)
            var changedHeaders = headers
            let reencoded = HTTPContentCoding.reencode(
                body: changed, decoded: decoded,
                headers: &changedHeaders)
            if HTTPContentCoding.isRustDecoderCompiledIn {
                XCTAssertTrue(changedHeaders.contains {
                    $0.name == "Content-Encoding"
                        && $0.value == coding.rawValue
                })
                XCTAssertEqual(
                    HTTPContentCoding.decode(
                        body: reencoded,
                        headers: changedHeaders,
                        maxDecodedBytes: 1 << 20)?.body,
                    changed)
            } else {
                XCTAssertEqual(reencoded, changed)
                XCTAssertFalse(changedHeaders.contains {
                    $0.name == "Content-Encoding"
                })
            }
            XCTAssertTrue(changedHeaders.contains {
                $0.name == "Content-Length"
                    && $0.value == String(reencoded.count)
            })
            XCTAssertFalse(changedHeaders.contains {
                $0.name == "ETag"
            })

            // 脚本删 CE 头：尊重脚本，identity 原样发送。
            var identityHeaders: [(name: String, value: String)]
                = [(name: "Content-Length", value: "1")]
            XCTAssertEqual(
                HTTPContentCoding.reencode(
                    body: changed, decoded: decoded,
                    headers: &identityHeaders), changed)
            XCTAssertTrue(identityHeaders.contains {
                $0.name == "Content-Length"
                    && $0.value == String(changed.count)
            })
        }
    }

    func testBrZstdDecodeWhenRustCompiledIn() {
        // 真实向量（明文 "hello orbit content-coding "
        // ×100，Node zlib 生成，与 Rust 单测同向量）。
        // 仅编入 Rust 解码器的进程（Tunnel）能解；
        // App/测试进程透传返回 nil。Rust 侧解码
        // 正确性由 cargo test 覆盖。
        func unhex(_ hex: String) -> Data {
            var data = Data()
            var index = hex.startIndex
            while index < hex.endIndex {
                let next = hex.index(index, offsetBy: 2)
                data.append(UInt8(hex[index..<next], radix: 16)!)
                index = next
            }
            return data
        }
        let plain = Data(
            String(repeating: "hello orbit content-coding ",
                   count: 100).utf8)
        let vectors: [(String, String)] = [
            ("br", "1b8b0af88d54b5bf1e7b93a3932d62693d8826ae1ca65500e69b73b093f58630f315010000"),
            ("zstd", "28b52ffd648c091d0100d868656c6c6f206f7262697420636f6e74656e742d636f64696e67200100bbc9fd39062875a7f6"),
        ]
        for (coding, hex) in vectors {
            let decoded = HTTPContentCoding.decode(
                body: unhex(hex),
                headers: [(name: "Content-Encoding",
                           value: coding)],
                maxDecodedBytes: 1 << 20)
            if HTTPContentCoding.isRustDecoderCompiledIn {
                XCTAssertEqual(decoded?.body, plain)
                XCTAssertEqual(decoded?.coding.rawValue, coding)
                // 未改回写原样字节。
                var headers = [(name: "Content-Encoding",
                                value: coding)]
                XCTAssertEqual(
                    HTTPContentCoding.reencode(
                        body: plain, decoded: decoded!,
                        headers: &headers), unhex(hex))
            } else {
                XCTAssertNil(decoded)
            }
        }
    }

    // MARK: 订阅转换

    func testSubscriptionTransform() {
        let nodes = [
            ProxyNode(name: "香港 01", kind: .ss,
                      host: "a.com", port: 8388),
            ProxyNode(name: "香港 02", kind: .trojan,
                      host: "b.com", port: 443),
            ProxyNode(name: "日本 01", kind: .ss,
                      host: "c.com", port: 8388),
            ProxyNode(name: "剩余流量 100G", kind: .ss,
                      host: "d.com", port: 8388),
        ]
        let transform = SubscriptionTransform(options: [
            "sub-protocols": "ss",
            "sub-exclude-filter": "剩余|到期",
            "sub-rename-pattern": "^(香港|日本) (\\d+)$",
            "sub-rename-template": "$1-$2 [{protocol}]",
        ])
        XCTAssertTrue(transform.validate().isEmpty)
        let result = transform.apply(nodes: nodes)
        XCTAssertEqual(result.map(\.name),
                       ["香港-01 [ss]", "日本-01 [ss]"])

        let includeOnly = SubscriptionTransform(options: [
            "sub-filter": "香港",
        ])
        XCTAssertEqual(
            includeOnly.apply(nodes: nodes).count, 2)

        // 非法正则 validate 报告、apply 该项不生效
        // （不把节点全过滤没）。
        let bad = SubscriptionTransform(options: [
            "sub-filter": "([",
        ])
        XCTAssertFalse(bad.validate().isEmpty)
        XCTAssertEqual(bad.apply(nodes: nodes).count, 4)
    }

    func testGroupLineQuotesCommaOptions() {
        let line = ProfileTextEditor.groupLine(
            name: "Sub", kind: .select, members: ["DIRECT"],
            policyPath: "https://example.com/sub?x=1,y=2",
            options: ["sub-protocols": "ss,trojan"])
        let profile = SurgeParser.parse(
            "[Proxy Group]\n" + line + "\n[Rule]\nFINAL,Sub\n")
            .profile
        let group = profile.group(named: "Sub")
        XCTAssertEqual(group?.options["sub-protocols"],
                       "ss,trojan")
        XCTAssertEqual(group?.policyPath,
                       "https://example.com/sub?x=1,y=2")
    }

    // MARK: 订阅 JS 脚本转换

    private var scriptSampleNodes: [ProxyNode] {
        [
            ProxyNode(name: "香港 01", kind: .ss,
                      host: "a.com", port: 8388,
                      password: "secret",
                      options: ["udp": "true"]),
            ProxyNode(name: "日本 01", kind: .trojan,
                      host: "b.com", port: 443),
            ProxyNode(name: "剩余流量 100G", kind: .ss,
                      host: "c.com", port: 8388),
        ]
    }

    func testSubscriptionScriptTransformForms() {
        let nodes = scriptSampleNodes
        // transform 函数：过滤 + 改名，字段往返。
        let byFunction = SubscriptionScriptTransform.run(
            source: """
                function transform(nodes) {
                  console.log("in", nodes.length, $group);
                  return nodes
                    .filter(n => !/剩余/.test(n.name))
                    .map(n => ({ ...n,
                                 name: n.name + " [" + n.type + "]" }));
                }
                """,
            nodes: nodes, groupName: "Sub")
        XCTAssertNil(byFunction.error)
        XCTAssertEqual(byFunction.nodes.map(\.name),
                       ["香港 01 [ss]", "日本 01 [trojan]"])
        XCTAssertEqual(byFunction.nodes.first?.host, "a.com")
        XCTAssertEqual(byFunction.nodes.first?.port, 8388)
        XCTAssertEqual(byFunction.nodes.first?.password,
                       "secret")
        XCTAssertEqual(byFunction.nodes.first?.options["udp"],
                       "true")
        XCTAssertTrue(byFunction.logs.contains {
            $0.contains("in 3 Sub")
        })

        // Sub-Store 式 operator（const 声明）。
        let byOperator = SubscriptionScriptTransform.run(
            source: "const operator = (proxies) => "
                + "proxies.slice(0, 1);",
            nodes: nodes, groupName: "Sub")
        XCTAssertNil(byOperator.error)
        XCTAssertEqual(byOperator.nodes.map(\.name), ["香港 01"])

        // $result 赋值与原地改 $nodes。
        let byResult = SubscriptionScriptTransform.run(
            source: "$result = $nodes.filter("
                + "n => n.type === 'trojan');",
            nodes: nodes, groupName: "Sub")
        XCTAssertEqual(byResult.nodes.map(\.name), ["日本 01"])
        let byMutation = SubscriptionScriptTransform.run(
            source: "$nodes.splice(1);",
            nodes: nodes, groupName: "Sub")
        XCTAssertEqual(byMutation.nodes.map(\.name), ["香港 01"])

        // 空数组是合法的全部过滤，不是失败。
        let empty = SubscriptionScriptTransform.run(
            source: "function transform() { return []; }",
            nodes: nodes, groupName: "Sub")
        XCTAssertNil(empty.error)
        XCTAssertTrue(empty.nodes.isEmpty)
    }

    func testSubscriptionScriptFailureKeepsNodes() {
        let nodes = scriptSampleNodes
        for source in [
            "function transform() { throw new Error('boom'); }",
            "function transform( {",
            "function transform() { return 42; }",
            // async/Promise 已支持（见异步专项测试），
            // reject 仍按失败保留节点。
            "async function transform() {"
                + " throw new Error('async boom'); }",
            "function transform() {"
                + " return [{ name: 'x', type: 'nope' }]; }",
        ] {
            let result = SubscriptionScriptTransform.run(
                source: source, nodes: nodes, groupName: "Sub")
            XCTAssertNotNil(result.error, source)
            XCTAssertEqual(result.nodes, nodes, source)
        }
        // 源码超限不运行。
        let huge = SubscriptionScriptTransform.run(
            source: String(
                repeating: "x",
                count: SubscriptionScriptTransform
                    .maxSourceBytes + 1),
            nodes: nodes, groupName: "Sub")
        XCTAssertNotNil(huge.error)
        XCTAssertEqual(huge.nodes, nodes)
    }

    func testSubscriptionScriptOutputSanitization() {
        let result = SubscriptionScriptTransform.run(
            source: """
                function transform() {
                  return [
                    { name: "同名", type: "hy2",
                      server: "h.com", port: "443",
                      options: { sni: "h.com", bad: { x: 1 } } },
                    { name: "同名", kind: "ss", host: "i.com",
                      port: 8388 },
                    { name: "坏端口", type: "ss", port: 70000 },
                    { name: "直连", type: "direct" },
                  ];
                }
                """,
            nodes: scriptSampleNodes, groupName: "Sub")
        XCTAssertNil(result.error)
        XCTAssertEqual(result.nodes.map(\.name),
                       ["同名", "同名 2"])
        XCTAssertEqual(result.nodes.first?.kind, .hysteria2)
        XCTAssertEqual(result.nodes.first?.port, 443)
        XCTAssertEqual(result.nodes.first?.options["sni"],
                       "h.com")
        XCTAssertNil(result.nodes.first?.options["bad"])
        XCTAssertTrue(result.logs.contains {
            $0.contains("跳过 2 个")
        })
    }

    func testSubscriptionScriptPipelineAndRoundTrip() {
        let script = """
            // 注释,含逗号与 "引号"
            function transform(nodes) {
              return nodes.map(n => ({ ...n, name: "JS-" + n.name }));
            }
            """
        // 声明式先行（只留 ss 且排除剩余），JS 后行改名。
        let transform = SubscriptionTransform(options: [
            "sub-protocols": "ss",
            "sub-exclude-filter": "剩余",
            "sub-script-b64":
                SubscriptionTransform.encodeScript(script),
            "sub-script-timeout": "3",
        ])
        XCTAssertTrue(transform.validate().isEmpty)
        XCTAssertEqual(transform.scriptSource, script)
        XCTAssertEqual(transform.scriptTimeout, 3)
        let result = transform.applyWithScript(
            nodes: scriptSampleNodes, groupName: "Sub")
        XCTAssertNil(result.error)
        XCTAssertEqual(result.nodes.map(\.name), ["JS-香港 01"])

        // 脚本失败保留声明式结果，不丢订阅。
        let failing = SubscriptionTransform(options: [
            "sub-protocols": "ss",
            "sub-script-b64": SubscriptionTransform
                .encodeScript("throw new Error('x');"),
        ])
        let failed = failing.applyWithScript(
            nodes: scriptSampleNodes, groupName: "Sub")
        XCTAssertNotNil(failed.error)
        XCTAssertEqual(failed.nodes.map(\.name),
                       ["香港 01", "剩余流量 100G"])

        // 组行往返：base64 无逗号/换行，解析不切错段。
        let line = ProfileTextEditor.groupLine(
            name: "Sub", kind: .select, members: ["DIRECT"],
            policyPath: "https://example.com/sub",
            options: [
                "sub-script-b64":
                    SubscriptionTransform.encodeScript(script),
                "sub-script-timeout": "3",
            ])
        let profile = SurgeParser.parse(
            "[Proxy Group]\n" + line + "\n[Rule]\nFINAL,Sub\n")
            .profile
        let group = profile.group(named: "Sub")
        XCTAssertEqual(
            SubscriptionTransform(options: group?.options ?? [:])
                .scriptSource, script)

        // subnet 组的 sub-* 是组参数，不是条件。
        let subnet = SurgeParser.parse("""
            [Proxy Group]
            Net = subnet, default=DIRECT, \
            policy-path=https://example.com/sub, \
            sub-protocols=ss
            [Rule]
            FINAL,Net
            """).profile.group(named: "Net")
        XCTAssertEqual(subnet?.options["sub-protocols"], "ss")
        XCTAssertNil(subnet?.conditions["sub-protocols"])

        // validate 报告损坏 base64 与非法超时。
        XCTAssertFalse(SubscriptionTransform(options: [
            "sub-script-b64": "!!!not-base64!!!",
        ]).validate().isEmpty)
        XCTAssertFalse(SubscriptionTransform(options: [
            "sub-script-b64":
                SubscriptionTransform.encodeScript("1;"),
            "sub-script-timeout": "99",
        ]).validate().isEmpty)
    }

    /// 超时：死循环脚本按失败回退、保留节点。
    /// 命名 ZZ 使其在本类最后跑：超时后 JS 队列
    /// 仍占一个会话名额（JSC 无硬中断），不影响
    /// 其余脚本测试（并行上限 2）。
    func testZZSubscriptionScriptTimeoutKeepsNodes() {
        let nodes = scriptSampleNodes
        let result = SubscriptionScriptTransform.run(
            source: "while (true) {}",
            nodes: nodes, groupName: "Sub", timeout: 0.2)
        XCTAssertNotNil(result.error)
        XCTAssertTrue(result.error?.contains("超时") == true)
        XCTAssertEqual(result.nodes, nodes)
    }

    // MARK: 重脚本隔离

    func testScriptResultSanitization() {
        var payload = ScriptEngine.DonePayload()
        payload.panelContent = String(
            repeating: "x", count: 20000)
        payload.addresses = (0..<100).map { "10.0.0.\($0)" }
        let outcome = ScriptEngine.sanitizedPayload(payload)
        XCTAssertEqual(
            outcome.payload?.panelContent?.count, 16384)
        XCTAssertEqual(outcome.payload?.addresses.count, 64)
        XCTAssertNil(outcome.error)

        var big = ScriptEngine.DonePayload()
        big.bodyData = Data(
            count: ScriptEngine.hardMaxBodyBytes + 1)
        let rejected = ScriptEngine.sanitizedPayload(big)
        XCTAssertNil(rejected.payload)
        XCTAssertNotNil(rejected.error)
    }
}
