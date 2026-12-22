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

        // br 无公开 API：不解码且标记不支持。
        let brHeaders = [(name: "Content-Encoding",
                          value: "br")]
        XCTAssertNil(HTTPContentCoding.decode(
            body: plain, headers: brHeaders,
            maxDecodedBytes: 1 << 20))
        XCTAssertTrue(HTTPContentCoding.hasUnsupportedCoding(
            headers: brHeaders))
        // 解码超上限不解（zip bomb 防护）。
        let zipped = try XCTUnwrap(
            HTTPContentCoding.gzip(plain))
        XCTAssertNil(HTTPContentCoding.decode(
            body: zipped,
            headers: [(name: "Content-Encoding",
                       value: "gzip")],
            maxDecodedBytes: 16))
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
