import XCTest
@testable import Orbit

final class RekaLogicTests: XCTestCase {
    func testTemplatesNonEmpty() {
        XCTAssertEqual(ProfileTemplates.all.count, 3)
        for t in ProfileTemplates.all {
            XCTAssertTrue(t.text.contains("[Rule]"))
        }
    }
    func testImportValidatorLineNumbers() {
        let issues = ImportValidator.validate(text: """
        [Proxy]
        节点1 trojan, example.com, 443
        [Rule]
        DOMAIN-SUFFIX,example.com
        """)
        XCTAssertTrue(issues.contains { $0.line == 2 })
        XCTAssertTrue(issues.contains { $0.line == 4 })
    }
    func testImportValidatorClean() {
        let issues = ImportValidator.validate(
            text: ProfileTemplates.all[0].text)
        XCTAssertFalse(issues.contains { $0.severity == "error" })
    }
    func testMITMSafetyExcludesSensitive() {
        let text = MITMSafety.safeSectionText(
            whitelist: ["*.example.com", "pay.bank.com"])
        XCTAssertTrue(text.contains("*.example.com"))
        XCTAssertFalse(text.contains("pay.bank.com"))
        XCTAssertTrue(text.contains("capture-body = false"))
    }
    func testStarterProfileHasNoPlaceholderNodes() {
        // 首次启动/新建配置默认无节点，空状态引导
        // 才能触发；示例占位节点不得冒充可用节点。
        let parsed = SurgeParser.parse(
            SampleProfile.starterText)
        XCTAssertTrue(parsed.profile.proxies.isEmpty)
        XCTAssertFalse(parsed.issues.contains {
            $0.level == .error
        })
        XCTAssertTrue(SampleProfile.isPlaceholder(
            SampleProfile.starterText))
        // 旧版本写入的未改动示例配置同样算占位；
        // 用户改过一行即不再判定。
        XCTAssertTrue(SampleProfile.isPlaceholder(
            SampleProfile.text))
        XCTAssertFalse(SampleProfile.isPlaceholder(
            SampleProfile.text + "\n# 我的改动"))
        XCTAssertTrue(SharedConfig.isUsableProfileText(
            SampleProfile.starterText))
    }
    func testMITMSafetyMergesIntoExistingSection() {
        let existing = """
        [General]
        loglevel = notify

        [MITM]
        hostname = *.old.example.com
        ca-p12 = QUJD
        skip-server-cert-verify = true

        [Rule]
        FINAL,DIRECT

        [MITM]
        hostname = *.second.example.com
        ca-passphrase = secret
        """
        let merged = MITMSafety.applySafeDefaults(
            to: existing,
            whitelist: ["*.example.com", "pay.bank.com"])
        // 只保留首段四键新值，证书等其它键不丢，
        // 后段 hostname 不再覆盖，敏感主机被排除。
        XCTAssertTrue(merged.contains(
            "hostname = *.example.com"))
        XCTAssertFalse(merged.contains("old.example.com"))
        XCTAssertFalse(merged.contains("second.example.com"))
        XCTAssertFalse(merged.contains("pay.bank.com"))
        XCTAssertTrue(merged.contains("ca-p12 = QUJD"))
        XCTAssertTrue(merged.contains(
            "ca-passphrase = secret"))
        XCTAssertTrue(merged.contains("enable = true"))
        XCTAssertTrue(merged.contains("capture-body = false"))
        XCTAssertTrue(merged.contains(
            "skip-server-cert-verify = false"))
        XCTAssertEqual(
            merged.components(
                separatedBy: "hostname =").count - 1, 1)
        let parsed = SurgeParser.parse(merged)
        XCTAssertEqual(parsed.profile.mitm.hostnames,
                       ["*.example.com"])
        XCTAssertTrue(parsed.profile.mitm.enabled)
    }
    func testMITMSafetyAppendsWhenNoSection() {
        let merged = MITMSafety.applySafeDefaults(
            to: "[Rule]\nFINAL,DIRECT\n",
            whitelist: ["*.example.com"])
        XCTAssertTrue(merged.contains("[MITM]"))
        XCTAssertTrue(merged.contains(
            "hostname = *.example.com"))
        XCTAssertTrue(merged.hasPrefix("[Rule]"))
    }
    func testQXConversion() {
        let qx = """
        [rewrite_local]
        ^https://ads\\.example\\.com url reject-200
        [mitm]
        hostname = *.example.com
        """
        XCTAssertEqual(ForeignModuleConverter.detect(qx),
                       .quantumultX)
        let converted = ForeignModuleConverter
            .convertToSurgeModule(text: qx, fallbackName: "去广告")
        XCTAssertTrue(converted.contains("[URL Rewrite]"))
        XCTAssertTrue(converted.contains("reject-200"))
        XCTAssertTrue(converted.contains("[MITM]"))
    }
    func testTroubleshootCatalog() {
        XCTAssertFalse(TroubleshootCatalog.all.isEmpty)
        XCTAssertNotNil(TroubleshootCatalog.entry(id: "dns"))
    }
    func testRuleEvalStats() {
        let records = [
            TrafficRecord(host: "a.com", port: 443,
                          rule: "FINAL,DIRECT", policy: "DIRECT"),
            TrafficRecord(host: "b.com", port: 443,
                          rule: "FINAL,DIRECT", policy: "DIRECT",
                          failed: true),
        ]
        let stats = RuleEvalStats.aggregate(records: records)
        XCTAssertEqual(stats.first?.hits, 2)
        XCTAssertEqual(stats.first?.failures, 1)
    }
    func testWhoisServer() {
        XCTAssertEqual(
            ZeroConfigProbe.whoisServer(for: "example.cn"),
            "whois.cnnic.cn")
    }
    func testRecordExplainFieldsWritten() {
        let detail = DecisionDetail(
            rule: "FINAL,DIRECT", ruleIndex: 1, ruleTotal: 1,
            ruleType: "FINAL", ruleValue: nil,
            rulePolicy: "DIRECT", policyChain: ["DIRECT"],
            outboundKind: "direct", alwaysCapture: false,
            dnsResult: "93.184.216.34")
        let ok = detail.makeRecord(
            time: Date().addingTimeInterval(-2),
            host: "example.com", port: 443, policy: "DIRECT",
            download: 100)
        XCTAssertEqual(ok.dnsResult, "93.184.216.34")
        XCTAssertNil(ok.failureReason)
        XCTAssertGreaterThanOrEqual(ok.durationMs ?? 0, 2000)
        let bad = detail.makeRecord(
            host: "example.com", port: 443, policy: "DIRECT",
            failed: true)
        XCTAssertNotNil(bad.failureReason)
        XCTAssertNotNil(bad.durationMs)
        let explicit = detail.makeRecord(
            host: "example.com", port: 443, policy: "REJECT",
            failed: true, failureReason: "规则 REJECT 拦截")
        XCTAssertEqual(explicit.failureReason, "规则 REJECT 拦截")
    }
}

/// 导入闸口与订阅 overlay 预览一致性（2026-12-24）：
/// 错误带行号拦截、警告放行、合并只拦新错误；
/// App 预览与隧道共用同一合并函数/同一订阅缓存。
final class ImportGateOverlayTests: XCTestCase {
    func testGateBlocksErrorWithLineNumber() {
        let outcome = ImportGate.check(text: """
        [Proxy]
        节点1 trojan, example.com, 443
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertTrue(outcome.isBlocked)
        let message = outcome.blockedMessage(action: "文件导入")
        XCTAssertTrue(message.contains("第 2 行"))
        XCTAssertTrue(message.contains("没有改动"))
    }

    func testGateWarningOnlyPassesWithNote() {
        let outcome = ImportGate.check(text: """
        [Proxy]
        A = direct
        [Proxy Group]
        G = select, A, 不存在的节点
        [Rule]
        FINAL,G
        """)
        XCTAssertFalse(outcome.isBlocked)
        XCTAssertNotNil(outcome.warningNote)
        XCTAssertTrue(outcome.warningNote?
            .contains("不存在的节点") ?? false)
        XCTAssertTrue(outcome.appendingWarnings(to: "已导入")
            .hasPrefix("已导入\n提醒"))
    }

    func testGateMergedOnlyBlocksNewErrors() {
        let before = """
        [Proxy]
        旧节点 trojan, example.com, 443
        [Rule]
        FINAL,DIRECT
        """
        // 合并后旧错误还在、没新增：不连带拦截。
        let mergedOK = before + "\n"
        XCTAssertFalse(ImportGate.checkMerged(
            before: before, after: mergedOK).isBlocked)
        // 合并引入新错误：拦截且行号指向新行。
        let mergedBad = """
        [Proxy]
        旧节点 trojan, example.com, 443
        [Rule]
        DOMAIN-SUFFIX,example.com
        FINAL,DIRECT
        """
        let outcome = ImportGate.checkMerged(
            before: before, after: mergedBad)
        XCTAssertTrue(outcome.isBlocked)
        XCTAssertEqual(outcome.errors.first?.line, 4)
    }

    func testValidatorKnownSectionsAndCap() {
        // 合法段落不误报未知（接闸后不误拦）。
        let issues = ImportValidator.validate(text: """
        [General]
        loglevel = notify
        [WireGuard home]
        private-key = abc
        [DNS Server]
        223.5.5.5
        [Argument]
        x = 1
        [Rule]
        FINAL,DIRECT
        """)
        XCTAssertFalse(issues.contains {
            $0.message.contains("未知段落") })
        // 问题条数有界。
        let many = (1...500).map { "坏行\($0)" }
            .joined(separator: "\n")
        let capped = ImportValidator.validate(
            text: "[Proxy]\n" + many)
        XCTAssertLessThanOrEqual(
            capped.count, ImportValidator.maxIssues + 1)
    }

    func testGateFullwidthAndBOMNotBlocked() {
        // 中文渠道配置：BOM + 全角段头/等号/逗号，
        // 解析器能读，闸口不能误拦。
        let outcome = ImportGate.check(text: "\u{FEFF}【Proxy】\n"
            + "节点1 ＝ trojan，example.com，443\n"
            + "【Rule】\nFINAL，DIRECT")
        XCTAssertFalse(outcome.isBlocked,
                       "\(outcome.errors)")
    }

    func testEffectiveMergeIncludesOverlayAndModules() {
        var layer = OverrideLayer()
        layer.rules = ["DOMAIN,ads.example.com,REJECT"]
        layer.proxies = ["叠加节点 = socks5, b.example.com, 1080"]
        layer.groups = ["叠加组 = select, 叠加节点, DIRECT"]
        let module = InstalledModule(
            name: "m", text: """
            #!name=m
            [Rule]
            DOMAIN,module.example.com,DIRECT
            """)
        let base = """
        [Proxy]
        A = direct
        [Proxy Group]
        G = select, A
        [Rule]
        FINAL,G
        """
        // App 预览入口与隧道入口同一合并函数：
        // 给定相同数据源结果逐字一致，且含叠加层。
        let preview = SharedConfig.effectiveProfileText(
            base: base, library: nil,
            modules: [module], override: layer)
        let tunnelSide = SharedConfig.effectiveProfileText(
            base: base, library: nil,
            modules: [module], override: layer)
        XCTAssertEqual(preview.text, tunnelSide.text)
        let profile = SurgeParser.parse(preview.text).profile
        XCTAssertNotNil(profile.proxy(named: "叠加节点"))
        XCTAssertNotNil(profile.group(named: "叠加组"))
        XCTAssertEqual(profile.rules.first?.value,
                       "ads.example.com")
        XCTAssertTrue(profile.rules.contains {
            $0.value == "module.example.com" })
        // 关闭叠加层后预览随之消失（与隧道同口径）。
        layer.enabled = false
        let off = SharedConfig.effectiveProfileText(
            base: base, library: nil,
            modules: [module], override: layer)
        XCTAssertNil(SurgeParser.parse(off.text).profile
            .proxy(named: "叠加节点"))
    }

    func testSubscriptionCacheMergeSharedWithTunnel() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent(UUID().uuidString)
        defer { try? FileManager.default.removeItem(at: dir) }
        let url = "https://example.com/sub-overlay"
        XCTAssertTrue(RemoteResources.store(
            text: "订阅节点 = socks5, c.example.com, 1080",
            for: url, directory: dir))
        let profile = SurgeParser.parse("""
        [Proxy]
        A = direct
        [Proxy Group]
        Sub = select, A, policy-path=\(url)
        [Rule]
        FINAL,Sub
        """).profile
        // App 预览合并 = 隧道 applyCached 的合并函数。
        let merged = RemoteResources
            .mergedProfileWithCachedSubscriptions(
                profile: profile, directory: dir)
        XCTAssertNotNil(merged.proxy(named: "订阅节点"))
        XCTAssertTrue(merged.group(named: "Sub")?
            .members.contains("订阅节点") ?? false)
        // 缓存清掉后备忘失效，不返回旧节点。
        RemoteResources.removeCached(for: url, directory: dir)
        let cleared = RemoteResources
            .mergedProfileWithCachedSubscriptions(
                profile: profile, directory: dir)
        XCTAssertNil(cleared.proxy(named: "订阅节点"))
    }

    // MARK: QX/Loon 转换补齐

    func testQXFullConversionParses() {
        let qx = """
        #!name=QX去广告
        [rewrite_local]
        ^https://ads\\.example\\.com url reject-200
        ^https://old\\.example\\.com url 302 https://new.example.com/
        ^https://api\\.example\\.com url response-body "old" response-body "new"
        ^https://api\\.example\\.com url request-header (\\r\\n)User-Agent:.+(\\r\\n) request-header $1User-Agent: Orbit$2
        ^https://api\\.example\\.com url script-response-body https://example.com/a.js
        ^https://api\\.example\\.com url jsonjq-response-body '.data.ad = null'
        ^https://unknown\\.example\\.com url frobnicate xyz
        [task_local]
        0 8 * * * https://example.com/daily.js, tag=每日签到, img-url=https://example.com/i.png, enabled=true
        event-interaction https://example.com/manual.js, tag=手动
        [filter_local]
        host-suffix, ads.example.com, reject
        ip-cidr, 192.168.0.0/16, direct
        geoip, cn, direct
        final, proxy
        [mitm]
        hostname = *.example.com, -api.example.com
        skip_validating_cert = true
        """
        XCTAssertEqual(ForeignModuleConverter.detect(qx),
                       .quantumultX)
        let converted = ForeignModuleConverter
            .convertToSurgeModule(text: qx, fallbackName: "x")
        XCTAssertTrue(converted.contains("#!name=QX去广告"))
        XCTAssertTrue(converted.contains(
            "^https://ads\\.example\\.com - reject-200"))
        XCTAssertTrue(converted.contains(
            "https://new.example.com/ 302"))
        XCTAssertTrue(converted.contains(
            "http-response ^https://api\\.example\\.com old new"))
        XCTAssertTrue(converted.contains(
            "header-replace User-Agent Orbit"))
        XCTAssertTrue(converted.contains("type=http-response"))
        XCTAssertTrue(converted.contains("requires-body=true"))
        XCTAssertTrue(converted.contains(
            "http-response-jq ^https://api\\.example\\.com .data.ad = null"))
        // 未知动作注释保留不丢行。
        XCTAssertTrue(converted.contains("frobnicate xyz"))
        XCTAssertTrue(converted.components(separatedBy: "\n").contains {
            $0.hasPrefix("#") && $0.contains("frobnicate")
        })
        XCTAssertTrue(converted.contains("每日签到 = type=cron"))
        XCTAssertTrue(converted.contains("cronexp=\"0 8 * * *\""))
        XCTAssertTrue(converted.contains("img-url"))
        XCTAssertTrue(converted.contains("手动 = type=generic"))
        XCTAssertTrue(converted.contains(
            "DOMAIN-SUFFIX,ads.example.com,REJECT"))
        XCTAssertTrue(converted.contains(
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve"))
        XCTAssertTrue(converted.contains(
            "GEOIP,CN,DIRECT,no-resolve"))
        XCTAssertTrue(converted.contains("FINAL,PROXY"))
        XCTAssertTrue(converted.contains(
            "hostname = %APPEND% *.example.com"))
        XCTAssertTrue(converted.contains(
            "skip-server-cert-verify = true"))

        let parsed = SurgeParser.parse(converted)
        XCTAssertFalse(parsed.hasErrors,
                       "\(parsed.issues)")
        XCTAssertEqual(parsed.profile.urlRewrites.count, 2)
        XCTAssertEqual(parsed.profile.bodyRewrites.count, 2)
        XCTAssertEqual(parsed.profile.headerRewrites.count, 1)
        XCTAssertEqual(parsed.profile.scripts.count, 3)
        XCTAssertEqual(parsed.profile.rules.count, 4)

        // 经模块合并后 hostname 追加而非覆盖。
        let base = """
        [MITM]
        hostname = existing.example.com
        [Rule]
        FINAL,DIRECT
        """
        let merged = ModuleImporter.importModule(
            converted, into: base)
        let mergedProfile = SurgeParser.parse(
            merged.profileText).profile
        XCTAssertTrue(mergedProfile.mitm.hostnames
            .contains("existing.example.com"))
        XCTAssertTrue(mergedProfile.mitm.hostnames
            .contains("*.example.com"))
        XCTAssertEqual(mergedProfile.scripts.count, 3)
    }

    func testLoonFullConversionParses() {
        let loon = """
        #!name=Loon插件
        #!desc=测试插件
        #!icon=https://example.com/icon.png
        [Argument]
        token = input,"abc",tag=令牌,desc=填写令牌
        mode = select,"a","b",tag=模式
        [Rule]
        DOMAIN-SUFFIX,example.com,PROXY
        SRC-IP-CIDR,192.168.1.0/24,DIRECT
        URL-REGEX,^https://ads\\.example\\.com,REJECT
        FINAL,DIRECT
        [Rewrite]
        ^https://ads\\.example\\.com reject-img
        ^https://api\\.example\\.com response-body old new
        ^https://api\\.example\\.com mock-response-body data-type=text data="{}" status-code=200
        ^https://api\\.example\\.com script-request-body https://example.com/b.js
        [Script]
        http-request ^https://api\\.example\\.com script-path=https://example.com/c.js, requires-body=true, tag=请求脚本, argument={token}, timeout=10
        http-response ^https://api\\.example\\.com script-path=https://example.com/d.js, enabled=false, tag=禁用脚本
        cron "0 9 * * *" script-path=https://example.com/e.js, tag=定时
        network-changed script-path=https://example.com/f.js, tag=网络变化
        [MITM]
        hostname = %APPEND% *.example.com
        [UnknownSection]
        foo = bar
        """
        // 带 #!name 的 Loon 插件不得误判为 Surge。
        XCTAssertEqual(ForeignModuleConverter.detect(loon),
                       .loon)
        let converted = ForeignModuleConverter
            .convertToSurgeModule(text: loon, fallbackName: "x")
        XCTAssertTrue(converted.contains("#!name=Loon插件"))
        XCTAssertTrue(converted.contains(
            "#!arguments=token:abc,mode:a"))
        XCTAssertTrue(converted.contains(
            "argument={{{token}}}"))
        XCTAssertTrue(converted.contains(
            "SRC-IP,192.168.1.0/24,DIRECT"))
        XCTAssertTrue(converted.contains("- reject-img"))
        XCTAssertTrue(converted.contains("[Map Local]"))
        XCTAssertTrue(converted.contains("data-type=text"))
        XCTAssertTrue(converted.contains("请求脚本 = type=http-request"))
        XCTAssertTrue(converted.contains("定时 = type=cron"))
        XCTAssertTrue(converted.contains(
            "event-name=network-changed"))
        // 禁用脚本与未知段落注释保留。
        XCTAssertTrue(converted.components(separatedBy: "\n").contains {
            $0.hasPrefix("#") && $0.contains("禁用脚本")
        })
        XCTAssertTrue(converted.components(separatedBy: "\n").contains {
            $0.hasPrefix("#") && $0.contains("foo = bar")
        })
        XCTAssertTrue(converted.contains(
            "hostname = %APPEND% *.example.com"))

        let parsed = SurgeParser.parse(converted)
        XCTAssertFalse(parsed.hasErrors,
                       "\(parsed.issues)")
        XCTAssertEqual(parsed.profile.scripts.count, 4)
        XCTAssertEqual(parsed.profile.mapLocals.count, 1)
        XCTAssertEqual(parsed.profile.rules.count, 4)
        XCTAssertEqual(parsed.profile.urlRewrites.count, 1)
        XCTAssertEqual(parsed.profile.bodyRewrites.count, 1)
        let request = parsed.profile.scripts.first {
            $0.name == "请求脚本"
        }
        XCTAssertEqual(request?.type, "http-request")
        XCTAssertEqual(request?.requiresBody, true)
        XCTAssertEqual(request?.options["argument"],
                       "{{{token}}}")
    }

    // MARK: UDP/DNS explain

    private func explainDetail() -> DecisionDetail {
        DecisionDetail(
            rule: "FINAL,Proxy", ruleIndex: 1, ruleTotal: 1,
            ruleType: "FINAL", ruleValue: nil,
            rulePolicy: "Proxy", policyChain: ["Proxy"],
            outboundKind: "trojan", alwaysCapture: false,
            dnsResult: "93.184.216.34")
    }

    func testUDPFlowTrackerSuccess() {
        let start = Date()
        let tracker = UDPFlowExplainTracker(
            detail: explainDetail(), host: "example.com",
            port: 443, policy: "Proxy",
            outboundKind: "trojan", startedAt: start)
        tracker.noteSent(bytes: 100,
                         at: start.addingTimeInterval(0.1))
        tracker.noteReceived(
            bytes: 500, at: start.addingTimeInterval(0.35))
        let record = tracker.finish()
        XCTAssertEqual(record?.dnsResult, "93.184.216.34")
        XCTAssertNil(record?.failureReason)
        XCTAssertEqual(record?.failed, false)
        XCTAssertEqual(record?.upload, 100)
        XCTAssertEqual(record?.download, 500)
        // duration 到末次活跃，不含空闲清理等待。
        XCTAssertTrue((349...350).contains(record?.durationMs ?? -1))
        XCTAssertNil(tracker.finish())
    }

    func testUDPFlowTrackerRetryThenSuccess() {
        let tracker = UDPFlowExplainTracker(
            detail: explainDetail(), host: "example.com",
            port: 53, policy: "A", outboundKind: "trojan")
        tracker.noteSent(bytes: 60)
        tracker.noteFailure("UDP 首响应静默超时（A）")
        tracker.noteCandidate(policy: "B",
                              outboundKind: "vless")
        tracker.noteReceived(bytes: 120)
        let record = tracker.finish()
        XCTAssertEqual(record?.failed, false)
        XCTAssertNil(record?.failureReason)
        XCTAssertEqual(record?.policy, "B")
        XCTAssertEqual(record?.outboundKind, "vless")
        XCTAssertNotNil(record?.dnsResult)
        XCTAssertNotNil(record?.durationMs)
    }

    func testUDPFlowTrackerSilentFailure() {
        let tracker = UDPFlowExplainTracker(
            detail: explainDetail(), host: "example.com",
            port: 443, policy: "Proxy",
            outboundKind: "trojan")
        tracker.noteSent(bytes: 100)
        tracker.noteFailure("UDP 首响应静默超时（Proxy）")
        let record = tracker.finish()
        XCTAssertEqual(record?.failed, true)
        XCTAssertEqual(record?.failureReason,
                       "UDP 首响应静默超时（Proxy）")
        XCTAssertNotNil(record?.dnsResult)
        XCTAssertNotNil(record?.durationMs)
    }

    func testDNSExplainSummaries() throws {
        let query = try DNSPacket.makeQuery(
            id: 1, name: "example.com", type: DNSRecordType.a)
        let ok = try DNSPacket.makeAddressResponse(
            query: query, ip: "93.184.216.34")
        let okSummary = DNSExplain.summarize(
            response: ok, source: .upstreamPlain,
            upstream: "8.8.8.8")
        XCTAssertEqual(okSummary.dnsResult, "93.184.216.34")
        XCTAssertFalse(okSummary.failed)
        XCTAssertNil(okSummary.failureReason)

        let nx = try DNSPacket.makeErrorResponse(
            query: query,
            responseCode: DNSResponseCode.nameError)
        let rejected = DNSExplain.summarize(
            response: nx, source: .rejected)
        XCTAssertTrue(rejected.failed)
        XCTAssertTrue(rejected.failureReason?
            .contains("REJECT") == true)
        let upstreamNX = DNSExplain.summarize(
            response: nx, source: .upstreamPlain,
            upstream: "8.8.8.8")
        XCTAssertTrue(upstreamNX.failureReason?
            .contains("NXDOMAIN") == true)

        let servfail = try DNSPacket.makeErrorResponse(
            query: query,
            responseCode: DNSResponseCode.serverFailure)
        let failed = DNSExplain.summarize(
            response: servfail, source: nil,
            explicitFailure: "DNS 上游全部失败：超时")
        XCTAssertTrue(failed.failed)
        XCTAssertEqual(failed.failureReason,
                       "DNS 上游全部失败：超时")

        let dropped = DNSExplain.summarize(
            response: nil, source: .rejected)
        XCTAssertTrue(dropped.failed)
        XCTAssertNotNil(dropped.failureReason)

        let nodata = try DNSPacket.makeEmptyResponse(
            query: query)
        let empty = DNSExplain.summarize(
            response: nodata, source: .fakeIP)
        XCTAssertFalse(empty.failed)
        XCTAssertTrue(empty.dnsResult.contains("NODATA"))
    }

    func testDNSResolutionRecordExplainFieldsCodable()
        throws {
        let record = DNSResolutionRecord(
            domain: "example.com", queryType: "A",
            source: .upstreamPlain, upstream: "8.8.8.8",
            answers: ["93.184.216.34"], elapsedMs: 12,
            dnsResult: "93.184.216.34",
            failureReason: nil, durationMs: 12)
        let data = try JSONEncoder().encode(record)
        let decoded = try JSONDecoder().decode(
            DNSResolutionRecord.self, from: data)
        XCTAssertEqual(decoded.dnsResult, "93.184.216.34")
        XCTAssertEqual(decoded.durationMs, 12)
        // 旧记录无三字段仍可解码。
        let legacy = """
        {"domain":"example.com","queryType":"A",\
        "source":"cache","answers":[],"elapsedMs":3,\
        "timestamp":0}
        """
        let old = try JSONDecoder().decode(
            DNSResolutionRecord.self,
            from: Data(legacy.utf8))
        XCTAssertNil(old.dnsResult)
        XCTAssertNil(old.failureReason)
        XCTAssertNil(old.durationMs)
    }

}

// MARK: - 配置库健壮性（真机前审计）

extension RekaLogicTests {
    /// 重复/空 id 在 normalize 时修复，activeID 失效回退。
    func testProfileLibraryNormalizeFixesDuplicateIDs() {
        var library = ProfileLibrary(
            profiles: [
                StoredProfile(id: "same", name: "甲", text: "[Proxy]"),
                StoredProfile(id: "same", name: "乙", text: "[Proxy]"),
                StoredProfile(id: "", name: "丙", text: "[Proxy]"),
            ],
            activeID: "missing")
        library.normalize()
        XCTAssertEqual(Set(library.profiles.map(\.id)).count, 3)
        XCTAssertFalse(library.profiles.contains { $0.id.isEmpty })
        XCTAssertEqual(library.activeID, library.profiles[0].id)
    }

    /// activeID 失效时 updateActiveText 不静默丢编辑。
    func testProfileLibraryUpdateActiveTextRecovers() {
        var library = ProfileLibrary(
            profiles: [
                StoredProfile(id: "a", name: "甲", text: "old"),
            ],
            activeID: "gone")
        library.updateActiveText("new")
        XCTAssertEqual(library.active?.text, "new")
    }

    /// 旧 JSON 缺 id/updatedAt 仍可解码，不整份丢失。
    func testStoredProfileTolerantDecoding() throws {
        let json = #"{"name":"旧配置","text":"[Proxy]\n"}"#
        let profile = try JSONDecoder().decode(
            StoredProfile.self, from: Data(json.utf8))
        XCTAssertEqual(profile.name, "旧配置")
        XCTAssertFalse(profile.id.isEmpty)
    }

    /// 配置库 JSON 缺 activeID 时解码即归一可用。
    func testProfileLibraryTolerantDecoding() throws {
        let json = #"{"profiles":[{"id":"x","name":"甲","text":"[Proxy]"}]}"#
        let library = try JSONDecoder().decode(
            ProfileLibrary.self, from: Data(json.utf8))
        XCTAssertEqual(library.active?.name, "甲")
        XCTAssertEqual(library.activeID, "x")
    }

    /// 快照缺 label/createdAt 仍可解码。
    func testProfileSnapshotTolerantDecoding() throws {
        let json = #"{"profileID":"p","text":"[Rule]"}"#
        let snapshot = try JSONDecoder().decode(
            ProfileSnapshot.self, from: Data(json.utf8))
        XCTAssertEqual(snapshot.profileID, "p")
        XCTAssertFalse(snapshot.label.isEmpty)
    }
}
