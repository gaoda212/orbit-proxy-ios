import XCTest
@testable import Orbit

/// HAR 导出 / DNS 缓存明细 / 症状动态诊断 /
/// Sub-Store JS 异步 四项专项测试。
final class HARDNSDiagnoseAsyncTests: XCTestCase {

    // MARK: - HAR 导出

    private func harEntries(_ data: Data?) throws
        -> [[String: Any]] {
        let unwrapped = try XCTUnwrap(data)
        let root = try XCTUnwrap(
            JSONSerialization.jsonObject(with: unwrapped)
                as? [String: Any])
        let log = try XCTUnwrap(root["log"] as? [String: Any])
        XCTAssertEqual(log["version"] as? String, "1.2")
        return try XCTUnwrap(
            log["entries"] as? [[String: Any]])
    }

    func testHARExportRedactsSensitiveHeadersAndURL() throws {
        let record = TrafficRecord(
            host: "api.example.com", port: 443,
            rule: "FINAL,Proxy", policy: "Proxy",
            upload: 100, download: 200, failed: false,
            requestBodyPreview: "{\"a\":1}",
            responseBodyPreview: "ok",
            durationMs: 120,
            httpMethod: "POST",
            httpURL: "https://user:p4ss@api.example.com"
                + "/v1/x?token=sekret&page=2",
            httpStatusCode: 201,
            httpRequestHeaders: [
                TrafficHTTPHeader(
                    name: "Authorization",
                    value: "Bearer sekret"),
                TrafficHTTPHeader(
                    name: "Content-Type",
                    value: "application/json"),
                TrafficHTTPHeader(
                    name: "X-Custom-Token", value: "sekret"),
            ],
            httpResponseHeaders: [
                TrafficHTTPHeader(
                    name: "Set-Cookie", value: "sid=sekret"),
                TrafficHTTPHeader(
                    name: "Content-Type",
                    value: "text/plain; charset=utf-8"),
            ])
        // 落盘层已脱敏：记录本身不带明文凭据。
        XCTAssertEqual(
            record.httpRequestHeaders?.first?.value,
            TrafficHTTPHeader.redactedPlaceholder)

        let session = HTTPCaptureSession(
            name: "测试会话", records: [record])
        let entries = try harEntries(
            HARExporter.harData(session: session))
        XCTAssertEqual(entries.count, 1)
        let entry = entries[0]
        XCTAssertEqual(entry["time"] as? Int, 120)
        let request = try XCTUnwrap(
            entry["request"] as? [String: Any])
        XCTAssertEqual(request["method"] as? String, "POST")
        let url = try XCTUnwrap(request["url"] as? String)
        XCTAssertFalse(url.contains("sekret"), url)
        XCTAssertFalse(url.contains("p4ss"), url)
        XCTAssertTrue(url.contains("page=2"), url)
        let headers = try XCTUnwrap(
            request["headers"] as? [[String: Any]])
        XCTAssertEqual(
            headers.first {
                $0["name"] as? String == "Authorization"
            }?["value"] as? String,
            TrafficHTTPHeader.redactedPlaceholder)
        XCTAssertEqual(
            headers.first {
                $0["name"] as? String == "Content-Type"
            }?["value"] as? String, "application/json")
        let postData = try XCTUnwrap(
            request["postData"] as? [String: Any])
        XCTAssertEqual(postData["text"] as? String,
                       "{\"a\":1}")
        let response = try XCTUnwrap(
            entry["response"] as? [String: Any])
        XCTAssertEqual(response["status"] as? Int, 201)
        XCTAssertEqual(response["statusText"] as? String,
                       "Created")
        let content = try XCTUnwrap(
            response["content"] as? [String: Any])
        XCTAssertEqual(content["text"] as? String, "ok")
        XCTAssertEqual(content["mimeType"] as? String,
                       "text/plain")
        let orbit = try XCTUnwrap(
            entry["_orbit"] as? [String: Any])
        XCTAssertEqual(orbit["policy"] as? String, "Proxy")
        XCTAssertEqual(
            orbit["synthesizedRequestLine"] as? Bool, false)
    }

    func testHARExportSynthesizedEntryForTunnelRecord()
        throws {
        // 无 HTTP 字段的隧道记录：合成占位并标注，
        // 不冒充真实请求行。
        let record = TrafficRecord(
            host: "example.com", port: 443,
            rule: "FINAL,DIRECT", policy: "DIRECT",
            failed: true, failureReason: "建连失败")
        let entries = try harEntries(HARExporter.harData(
            records: [record], title: "t",
            startedAt: Date()))
        let entry = entries[0]
        let request = try XCTUnwrap(
            entry["request"] as? [String: Any])
        XCTAssertEqual(request["method"] as? String,
                       "CONNECT")
        XCTAssertEqual(request["url"] as? String,
                       "https://example.com/")
        let response = try XCTUnwrap(
            entry["response"] as? [String: Any])
        XCTAssertEqual(response["status"] as? Int, 0)
        XCTAssertNotNil(entry["comment"])
        let orbit = try XCTUnwrap(
            entry["_orbit"] as? [String: Any])
        XCTAssertEqual(
            orbit["synthesizedRequestLine"] as? Bool, true)
        XCTAssertEqual(orbit["failureReason"] as? String,
                       "建连失败")
    }

    func testTrafficRecordHeaderBounds() {
        let many = (0..<100).map {
            TrafficHTTPHeader(name: "X-H-\($0)",
                              value: String(
                                repeating: "v", count: 2000))
        }
        let record = TrafficRecord(
            host: "a.com", port: 80, rule: "FINAL",
            policy: "DIRECT", httpRequestHeaders: many)
        XCTAssertEqual(record.httpRequestHeaders?.count, 64)
        XCTAssertEqual(
            record.httpRequestHeaders?.first?.value.count,
            1024)
        // 非法状态码归一为 nil。
        let bad = TrafficRecord(
            host: "a.com", port: 80, rule: "FINAL",
            policy: "DIRECT", httpStatusCode: 999)
        XCTAssertNil(bad.httpStatusCode)
    }

    // MARK: - DNS 缓存明细

    func testDNSCacheEntryJSONRoundTrip() {
        let entry = DNSCacheEntryInfo(
            domain: "www.example.com", queryType: "A",
            records: ["A 93.184.216.34"],
            remainingTTL: 120, originalTTL: 300,
            source: DNSResolutionSource.upstreamDoH.rawValue,
            upstream: "dns.example",
            storedAt: Date(timeIntervalSince1970: 1000))
        let restored = DNSCacheEntryInfo(
            json: entry.jsonObject)
        XCTAssertEqual(restored?.domain, entry.domain)
        XCTAssertEqual(restored?.records, entry.records)
        XCTAssertEqual(restored?.remainingTTL, 120)
        XCTAssertEqual(restored?.source, "upstreamDoH")
        XCTAssertEqual(restored?.upstream, "dns.example")
        // 字段缺失不编造。
        XCTAssertNil(DNSCacheEntryInfo(json: [:]))
    }

    func testLocalAPIDNSCacheEntriesEndpoint() {
        let entry = DNSCacheEntryInfo(
            domain: "a.example.com", queryType: "AAAA",
            records: ["AAAA ::1"], remainingTTL: 30,
            originalTTL: 60, source: "upstreamPlain",
            upstream: "8.8.8.8", storedAt: Date())
        var context = LocalAPI.Context()
        var seenLimit = 0
        context.dnsCacheEntries = { limit in
            seenLimit = limit
            return [entry]
        }
        let response = LocalAPI.dispatch(
            method: "GET", path: "/v1/dns/cache?limit=50",
            body: [:], profile: Profile(), ruleEngine: nil,
            context: context)
        XCTAssertEqual(response.status, 200)
        XCTAssertEqual(seenLimit, 50)
        let entries = response.json["entries"]
            as? [[String: Any]]
        XCTAssertEqual(entries?.first?["domain"] as? String,
                       "a.example.com")
        XCTAssertEqual(
            entries?.first?["remainingTTL"] as? Int, 30)
        // 无隧道上下文：503 不假装空缓存。
        let noTunnel = LocalAPI.dispatch(
            method: "GET", path: "/v1/dns/cache", body: [:],
            profile: Profile(), ruleEngine: nil,
            context: LocalAPI.Context())
        XCTAssertEqual(noTunnel.status, 503)
    }

    // MARK: - 症状动态诊断

    private func record(host: String = "a.com",
                        port: Int = 443,
                        policy: String = "Proxy",
                        failed: Bool = false,
                        ago: TimeInterval = 60,
                        now: Date) -> TrafficRecord {
        TrafficRecord(
            time: now.addingTimeInterval(-ago),
            host: host, port: port, rule: "FINAL",
            policy: policy, failed: failed,
            failureReason: failed ? "超时" : nil)
    }

    func testDiagnoseVPNOffWithErrorIsCritical() {
        let findings = TroubleshootDiagnoser.diagnose(
            TroubleshootSnapshot(
                vpnOn: false, vpnStatusText: "未连接",
                vpnLastError: "连接失败：隧道未能建立",
                activeConnections: 0,
                profileNodeCount: 3))
        XCTAssertEqual(findings.first?.id, "vpn-failed")
        XCTAssertEqual(findings.first?.severity, .critical)
        XCTAssertTrue(
            TroubleshootDiagnoser
                .relevantEntryIDs(findings)
                .contains("no-connect"))
    }

    func testDiagnoseHealthyAndFailureRate() {
        let now = Date()
        let healthy = TroubleshootDiagnoser.diagnose(
            TroubleshootSnapshot(
                vpnOn: true, vpnStatusText: "已连接",
                activeConnections: 2,
                recentRecords: [record(now: now)],
                profileNodeCount: 3),
            now: now)
        XCTAssertTrue(healthy.contains {
            $0.id == "vpn-active" && $0.severity == .ok
        })
        XCTAssertTrue(healthy.contains {
            $0.id == "all-clear"
        })

        let failing = (0..<6).map { _ in
            record(failed: true, now: now)
        } + [record(now: now)]
        let findings = TroubleshootDiagnoser.diagnose(
            TroubleshootSnapshot(
                vpnOn: true, vpnStatusText: "已连接",
                activeConnections: 1,
                recentRecords: failing,
                profileNodeCount: 3),
            now: now)
        let rate = findings.first { $0.id == "failure-rate" }
        XCTAssertNotNil(rate)
        XCTAssertTrue(rate?.detail.contains("Proxy") ?? false)
        // 旧失败（超近窗）不污染结论。
        let stale = (0..<6).map { _ in
            record(failed: true, ago: 3600, now: now)
        }
        let staleFindings = TroubleshootDiagnoser.diagnose(
            TroubleshootSnapshot(
                vpnOn: true, vpnStatusText: "已连接",
                activeConnections: 1,
                recentRecords: stale,
                profileNodeCount: 3),
            now: now)
        XCTAssertFalse(staleFindings.contains {
            $0.id == "failure-rate"
        })
    }

    func testDiagnoseDNSFailuresAndNoNodes() {
        let now = Date()
        let dns = (0..<4).map { _ in
            record(host: "x.com", port: 53,
                   policy: "8.8.8.8", failed: true, now: now)
        }
        let findings = TroubleshootDiagnoser.diagnose(
            TroubleshootSnapshot(
                vpnOn: true, vpnStatusText: "已连接",
                activeConnections: 0,
                recentRecords: dns,
                recentLogErrors: ["DNS 上游超时"],
                appMemoryMB: 55,
                profileNodeCount: 0),
            now: now)
        XCTAssertEqual(findings.first?.id, "no-nodes")
        XCTAssertTrue(findings.contains {
            $0.id == "dns-failures"
        })
        XCTAssertTrue(findings.contains {
            $0.id == "log-errors"
        })
        XCTAssertTrue(findings.contains {
            $0.id == "memory-high"
        })
    }

    // MARK: - Sub-Store JS 异步

    private var asyncNodes: [ProxyNode] {
        [
            ProxyNode(name: "香港 01", kind: .ss,
                      host: "a.com", port: 8388),
            ProxyNode(name: "日本 01", kind: .trojan,
                      host: "b.com", port: 443),
            ProxyNode(name: "剩余流量", kind: .ss,
                      host: "c.com", port: 8388),
        ]
    }

    func testSubscriptionScriptAsyncTransform() {
        let result = SubscriptionScriptTransform.run(
            source: """
                async function transform(nodes) {
                  const kept = await Promise.resolve(
                    nodes.filter(
                      n => !/剩余/.test(n.name)));
                  return kept;
                }
                """,
            nodes: asyncNodes, groupName: "AsyncA")
        XCTAssertNil(result.error)
        XCTAssertEqual(result.nodes.map(\.name),
                       ["香港 01", "日本 01"])
    }

    func testSubscriptionScriptAsyncOperatorWithTimer() {
        let result = SubscriptionScriptTransform.run(
            source: """
                async function operator(proxies) {
                  await new Promise(
                    r => setTimeout(r, 30));
                  return proxies.slice(0, 1);
                }
                """,
            nodes: asyncNodes, groupName: "AsyncB")
        XCTAssertNil(result.error)
        XCTAssertEqual(result.nodes.map(\.name), ["香港 01"])
    }

    func testSubscriptionScriptPromiseResultAndClear() {
        let result = SubscriptionScriptTransform.run(
            source: """
                const id = setTimeout(
                  () => { $nodes = []; }, 10);
                clearTimeout(id);
                $result = Promise.all([
                  Promise.resolve($nodes[1])]);
                """,
            nodes: asyncNodes, groupName: "AsyncC")
        XCTAssertNil(result.error)
        XCTAssertEqual(result.nodes.map(\.name), ["日本 01"])
    }

    func testSubscriptionScriptAsyncRejectKeepsNodes() {
        let result = SubscriptionScriptTransform.run(
            source: """
                async function transform() {
                  await Promise.resolve();
                  throw new Error("async boom");
                }
                """,
            nodes: asyncNodes, groupName: "AsyncD")
        XCTAssertNotNil(result.error)
        XCTAssertTrue(
            result.error?.contains("async boom") ?? false)
        XCTAssertEqual(result.nodes, asyncNodes)
    }

    func testSubscriptionScriptAsyncTimeoutKeepsNodes() {
        let start = Date()
        let result = SubscriptionScriptTransform.run(
            source: """
                async function transform(nodes) {
                  await new Promise(() => {});
                  return nodes;
                }
                """,
            nodes: asyncNodes, groupName: "AsyncE",
            timeout: 0.3)
        XCTAssertNotNil(result.error)
        XCTAssertTrue(
            result.error?.contains("超时") ?? false)
        XCTAssertEqual(result.nodes, asyncNodes)
        // 有界：不显著超过时限。
        XCTAssertLessThan(
            Date().timeIntervalSince(start), 2)
    }
}
