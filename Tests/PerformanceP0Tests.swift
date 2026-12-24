import XCTest
@testable import Orbit

/// 性能 P0：SCRIPT 求值不占引擎锁、load-balance
/// persistent 不在锁内全表 IO、命中计数落盘节流。
final class PerformanceP0Tests: XCTestCase {

    private func scriptEngine() -> RuleEngine {
        let profile = SurgeParser.parse("""
        [Proxy]
        HK = socks5, hk.example.com, 1080
        [Rule]
        SCRIPT,MyRule,HK
        DOMAIN-SUFFIX,example.com,DIRECT
        FINAL,REJECT
        """).profile
        return RuleEngine(profile: profile)
    }

    // MARK: SCRIPT 锁外求值

    /// 慢脚本求值期间，其他线程的决策不被阻塞；
    /// 脚本回调引擎 API（读 profile/改 outboundMode）
    /// 也不与决策线程互等。
    func testScriptEvaluationDoesNotHoldEngineLock() {
        let engine = scriptEngine()
        let entered = DispatchSemaphore(value: 0)
        let release = DispatchSemaphore(value: 0)
        engine.scriptEvaluator = { [weak engine] _ in
            // 模拟脚本回调引擎：锁被占时此处会死等。
            _ = engine?.profile
            entered.signal()
            _ = release.wait(timeout: .now() + 10)
            return true
        }
        let scriptDone = expectation(description: "script decision")
        DispatchQueue.global().async {
            XCTAssertEqual(
                engine.decide(host: "a.test").name, "HK")
            scriptDone.fulfill()
        }
        XCTAssertEqual(
            entered.wait(timeout: .now() + 5), .success)
        // 脚本仍在求值：另一条决策应立即完成
        // （SCRIPT 缓存未命中也会进求值器，故用
        // 只读 API + 决策的锁竞争面验证：profile
        // 读取与 outboundMode 写入都不应等待脚本）。
        let otherDone = expectation(description: "other work")
        DispatchQueue.global().async {
            _ = engine.profile
            engine.outboundMode = "rule"
            otherDone.fulfill()
        }
        wait(for: [otherDone], timeout: 2)
        release.signal()
        wait(for: [scriptDone], timeout: 5)
    }

    /// 同请求 5 秒内只跑一次 JS；换 host 重新求值；
    /// 更换求值器后缓存失效。
    func testScriptResultCache() {
        let engine = scriptEngine()
        var calls = 0
        let callsLock = NSLock()
        engine.scriptEvaluator = { request in
            callsLock.lock(); calls += 1; callsLock.unlock()
            return request.host.hasSuffix(".test")
        }
        XCTAssertEqual(engine.decide(host: "a.test").name, "HK")
        XCTAssertEqual(engine.decide(host: "a.test").name, "HK")
        XCTAssertEqual(calls, 1)
        XCTAssertEqual(engine.decide(host: "b.test").name, "HK")
        XCTAssertEqual(calls, 2)
        // 不命中结果同样缓存（落到后续规则）。
        XCTAssertEqual(
            engine.decide(host: "www.example.com").name, "DIRECT")
        XCTAssertEqual(
            engine.decide(host: "www.example.com").name, "DIRECT")
        XCTAssertEqual(calls, 3)
        engine.scriptEvaluator = { _ in
            callsLock.lock(); calls += 1; callsLock.unlock()
            return false
        }
        XCTAssertEqual(engine.decide(host: "a.test").name, "REJECT")
        XCTAssertEqual(calls, 4)
    }

    /// 可整层释放的递归锁：嵌套深度恢复正确，
    /// 解锁期间其他线程可取得锁。
    func testEngineRecursiveLockUnlockAll() {
        let lock = EngineRecursiveLock()
        lock.lock(); lock.lock(); lock.lock()
        let depth = lock.unlockAll()
        XCTAssertEqual(depth, 3)
        let acquired = DispatchSemaphore(value: 0)
        DispatchQueue.global().async {
            lock.lock()
            acquired.signal()
            lock.unlock()
        }
        XCTAssertEqual(
            acquired.wait(timeout: .now() + 2), .success)
        lock.relock(depth: depth)
        lock.unlock(); lock.unlock(); lock.unlock()
    }

    // MARK: 命中计数节流

    func testHitSaveDelayThrottle() {
        let now = Date()
        // 刚写过：等满 5 秒。
        XCTAssertEqual(
            RuleEngine.hitSaveDelay(
                now: now, lastSave: now, minInterval: 5),
            5, accuracy: 0.001)
        // 写过 2 秒：再等 3 秒。
        XCTAssertEqual(
            RuleEngine.hitSaveDelay(
                now: now,
                lastSave: now.addingTimeInterval(-2),
                minInterval: 5),
            3, accuracy: 0.001)
        // 超过间隔/从未写过：立即写。
        XCTAssertEqual(
            RuleEngine.hitSaveDelay(
                now: now,
                lastSave: now.addingTimeInterval(-60),
                minInterval: 5),
            0, accuracy: 0.001)
        XCTAssertEqual(
            RuleEngine.hitSaveDelay(
                now: now, lastSave: .distantPast,
                minInterval: 5),
            0, accuracy: 0.001)
    }

    /// flush 幂等且不受节流影响（无待写为空操作，
    /// 有计数时同步落盘不崩溃）。
    func testFlushRuleHitCountsIdempotent() {
        let engine = scriptEngine()
        engine.flushRuleHitCounts()
        _ = engine.decision(host: "www.example.com")
        engine.flushRuleHitCounts()
        engine.flushRuleHitCounts()
        XCTAssertGreaterThan(
            engine.ruleHitCounts.values.reduce(0, +), 0)
    }

    // MARK: load-balance persistent

    /// persistent 同目标固定成员（内存命中，不依赖
    /// 持久化 IO 时序）；flush 幂等。
    func testLoadBalancePersistentStableAndFlush() {
        let profile = SurgeParser.parse("""
        [Proxy]
        A = socks5, a.example.com, 1080
        B = socks5, b.example.com, 1080
        [Proxy Group]
        Sticky = load-balance, A, B, persistent=true
        [Rule]
        FINAL,Sticky
        """).profile
        let engine = RuleEngine(profile: profile)
        let first = engine.resolve(
            policy: "Sticky", depth: 0,
            targetHost: "same.example.com").name
        for _ in 0..<5 {
            XCTAssertEqual(
                engine.resolve(
                    policy: "Sticky", depth: 0,
                    targetHost: "same.example.com").name,
                first)
        }
        engine.flushLoadBalanceSticky()
        engine.flushLoadBalanceSticky()
    }

    /// 批量递交粘性记录后 flush 同步排空（不崩溃、
    /// 不阻塞决策锁语义）；saveBatch 空批为空操作。
    func testStickyBatchSaveAndFlush() {
        LoadBalanceStickyStore.saveBatch([:])
        let engine = scriptEngine()
        for i in 0..<40 {
            engine.scheduleStickySave(
                key: "G|host\(i).example.com", member: "A")
        }
        engine.flushLoadBalanceSticky()
    }

    // MARK: 性能/耗电轮（日志懒求值/轮询缓存/逐连接分配）

    /// 低于 loglevel 的日志不构造消息字符串：
    /// autoclosure 副作用计数为 0（此前先拼串
    /// 再过滤，每条 debug 都白拼）。
    func testOrbitLogFilteredMessageNotBuilt() {
        let savedLevel = OrbitLog.minimumLevel
        let savedFileLevel = OrbitLog.minimumFileLevel
        defer {
            OrbitLog.minimumLevel = savedLevel
            OrbitLog.minimumFileLevel = savedFileLevel
        }
        OrbitLog.minimumLevel = .warn
        OrbitLog.minimumFileLevel = .warn
        var built = 0
        func probe() -> String {
            built += 1
            return "probe"
        }
        OrbitLog.debug(.connection, probe())
        OrbitLog.info(.connection, probe())
        XCTAssertEqual(built, 0)
        OrbitLog.warn(.connection, probe())
        XCTAssertEqual(built, 1)
        // error 恒记录：loglevel=error 时也构造。
        OrbitLog.minimumLevel = .error
        OrbitLog.warn(.connection, probe())
        XCTAssertEqual(built, 1)
        OrbitLog.error(.connection, probe())
        XCTAssertEqual(built, 2)
    }

    /// 脱敏逐模式守卫不改变语义：无冒号/等号的
    /// Bearer 仍打码，普通行原样返回。
    func testOrbitLogRedactGuardsKeepSemantics() {
        XCTAssertEqual(
            OrbitLog.redact("Authorization Bearer abc.def-123"),
            "Authorization Bearer •••")
        XCTAssertEqual(
            OrbitLog.redact("cookie: session=xyz; theme=dark"),
            "cookie: •••")
        XCTAssertEqual(
            OrbitLog.redact("TCP 新连接 example.com 经 HK"),
            "TCP 新连接 example.com 经 HK")
    }

    /// loadEntries 文件戳缓存：新日志落盘后
    /// 下一轮可见（戳变化失效），无变化两轮一致。
    func testOrbitLogLoadEntriesCacheInvalidates() {
        let savedLevel = OrbitLog.minimumLevel
        let savedFileLevel = OrbitLog.minimumFileLevel
        defer {
            OrbitLog.minimumLevel = savedLevel
            OrbitLog.minimumFileLevel = savedFileLevel
        }
        OrbitLog.minimumLevel = .info
        OrbitLog.minimumFileLevel = .info
        let marker = "perf-cache-\(UUID().uuidString)"
        _ = OrbitLog.loadEntries(limit: 500)
        OrbitLog.info(.system, marker)
        OrbitLog.flush()
        let first = OrbitLog.loadEntries(limit: 500)
        XCTAssertTrue(first.contains { $0.message == marker })
        let second = OrbitLog.loadEntries(limit: 500)
        XCTAssertEqual(first, second)
    }

    /// PacketTap tick：活跃 1 秒、空闲 3 秒。
    func testPacketTapTickInterval() {
        XCTAssertEqual(
            PacketTap.tickInterval(active: true), 1)
        XCTAssertEqual(
            PacketTap.tickInterval(active: false), 3)
        XCTAssertFalse(PacketTap.shared.isActive)
    }

    /// 精确决策序号来自预备表：靠后规则与 FINAL
    /// 序号正确（不再逐连接线性扫描找序号）。
    func testDecisionRuleIndexFromPreparedTable() {
        var lines = ["[Proxy]",
                     "HK = socks5, hk.example.com, 1080",
                     "[Rule]"]
        for i in 0..<200 {
            lines.append(
                "DOMAIN-SUFFIX,site\(i).example,DIRECT")
        }
        lines.append("DOMAIN-SUFFIX,target.example,HK")
        lines.append("FINAL,DIRECT")
        let engine = RuleEngine(profile: SurgeParser.parse(
            lines.joined(separator: "\n")).profile)
        let hit = engine.decisionCandidatesDetailed(
            host: "www.target.example", port: 443,
            countHit: false)
        XCTAssertEqual(hit.detail.ruleIndex, 201)
        XCTAssertEqual(hit.detail.ruleTotal, 202)
        let final = engine.decisionCandidatesDetailed(
            host: "unmatched.invalid", port: 443,
            countHit: false)
        XCTAssertEqual(final.detail.ruleIndex, 202)
        // 结果缓存命中路径序号一致。
        let again = engine.decisionCandidatesDetailed(
            host: "www.target.example", port: 443,
            countHit: false)
        XCTAssertEqual(again.detail.ruleIndex, 201)
    }

    /// 成员装配缓存随 Profile 变更失效：
    /// include-all-proxies 组新增节点后可见。
    func testAssembledMembersCacheInvalidation() {
        func profile(extra: Bool) -> Profile {
            SurgeParser.parse("""
            [Proxy]
            A = socks5, a.example.com, 1080
            \(extra ? "B = socks5, b.example.com, 1080" : "")
            [Proxy Group]
            All = select, include-all-proxies=true
            [Rule]
            FINAL,All
            """).profile
        }
        let engine = RuleEngine(profile: profile(extra: false))
        let group = engine.profile.groups[0]
        XCTAssertEqual(
            engine.assembledMembers(of: group), ["A"])
        engine.update(profile: profile(extra: true))
        let newGroup = engine.profile.groups[0]
        XCTAssertEqual(
            Set(engine.assembledMembers(of: newGroup)),
            ["A", "B"])
    }

    // MARK: 性能/耗电轮 B（轮询/重绘/日志/测速并发）

    /// 记录指纹：同内容同指纹，流量/失败/首尾变化
    /// 都改变指纹（apply 据此跳过 500 条深比较）。
    @MainActor
    func testTrafficFingerprintAndApplyDedup() {
        func record(_ host: String, up: Int64,
                    failed: Bool = false) -> TrafficRecord {
            TrafficRecord(host: host, port: 443,
                          rule: "FINAL", policy: "DIRECT",
                          upload: up, download: up * 2,
                          failed: failed)
        }
        let a = record("a.example", up: 10)
        let b = record("b.example", up: 20, failed: true)
        let base = TrafficState.fingerprint(of: [b, a])
        XCTAssertEqual(
            base, TrafficState.fingerprint(of: [b, a]))
        var b2 = b; b2.upload = 21
        XCTAssertNotEqual(
            base, TrafficState.fingerprint(of: [b2, a]))
        XCTAssertNotEqual(
            base, TrafficState.fingerprint(of: [a, b]))
        XCTAssertNotEqual(
            base, TrafficState.fingerprint(of: [b]))
        let state = TrafficState()
        state.apply(records: [b, a], totals: (30, 60))
        XCTAssertEqual(state.recordsVersion, 1)
        XCTAssertEqual(state.failedCount, 1)
        // 同指纹重apply 不再发布（版本号不变）。
        state.apply(records: [b, a], totals: (30, 60))
        XCTAssertEqual(state.recordsVersion, 1)
        state.apply(records: [b2, a], totals: (31, 60))
        XCTAssertEqual(state.recordsVersion, 2)
    }

    /// 占位判定长度守卫与日志限长语义不变。
    func testPlaceholderGuardAndCappedLog() {
        XCTAssertTrue(AppState.isPlaceholderProfileText(
            SampleProfile.starterText))
        XCTAssertFalse(AppState.isPlaceholderProfileText(
            String(repeating: "x", count: 9_000)))
        XCTAssertFalse(AppState.isPlaceholderProfileText(
            "[Proxy]\nHK = socks5, h.example, 1080"))
        XCTAssertEqual(
            AppState.cappedLogMessage("短日志"), "短日志")
        let long = String(repeating: "a", count: 1_500)
        XCTAssertEqual(
            AppState.cappedLogMessage(long).count, 1_001)
        // 多字节：utf8 超限但字素未超限不截断。
        let cjk = String(repeating: "猫", count: 400)
        XCTAssertEqual(AppState.cappedLogMessage(cjk), cjk)
    }

    /// 脱敏单趟触发标记：各触发字符与 bearer/basic
    /// 大小写不敏感识别，普通行无触发。
    func testRedactTriggersSinglePass() {
        let plain = OrbitLog.redactTriggers(
            of: "TCP新连接example.com经HK")
        XCTAssertFalse(plain.any)
        let url = OrbitLog.redactTriggers(
            of: "GET https://h.example/x?token=abc")
        XCTAssertTrue(url.hasQuestion)
        XCTAssertTrue(url.hasEquals)
        XCTAssertTrue(url.hasColon)
        XCTAssertTrue(url.hasSchemeSeparator)
        XCTAssertTrue(OrbitLog.redactTriggers(
            of: "Authorization: BEARER xyz")
            .hasBearerOrBasic)
        XCTAssertTrue(OrbitLog.redactTriggers(
            of: "basic auth").hasBearerOrBasic)
        // 守卫可过近似（basicx 含 basic 子串），
        // 正则 \b+空白仍决定最终是否打码。
        XCTAssertTrue(OrbitLog.redactTriggers(
            of: "basicx auth").hasBearerOrBasic)
        XCTAssertEqual(
            OrbitLog.redact("basicx auth"), "basicx auth")
        // 脱敏语义回归（守卫改单趟后）。
        XCTAssertEqual(
            OrbitLog.redact("ss://secret@h.example:8388"),
            "ss://•••@h.example:8388")
        XCTAssertEqual(
            OrbitLog.redact("https://h.example/x?k=v"),
            "https://h.example/x?•••")
    }

    /// loadEntries 尾部范围：恰取最后 N 行，
    /// 末尾换行/无换行/超量都正确。
    func testOrbitLogTailRange() {
        let data = Data("a\nbb\nccc\ndddd\n".utf8)
        XCTAssertEqual(
            String(decoding: data.subdata(
                in: OrbitLog.tailRange(of: data, maxLines: 2)),
                as: UTF8.self),
            "ccc\ndddd\n")
        XCTAssertEqual(
            OrbitLog.tailRange(of: data, maxLines: 99),
            0..<data.count)
        let noTrail = Data("a\nbb".utf8)
        XCTAssertEqual(
            String(decoding: noTrail.subdata(
                in: OrbitLog.tailRange(
                    of: noTrail, maxLines: 1)),
                as: UTF8.self),
            "bb")
        XCTAssertTrue(OrbitLog.tailRange(
            of: Data(), maxLines: 5).isEmpty)
    }

    /// 批次 NSLog 文本：跳过 error、行格式不变。
    func testOrbitLogBatchNSLogText() {
        let info = OrbitLog.Entry(
            level: .info, category: .system,
            process: "App", message: "启动")
        let error = OrbitLog.Entry(
            level: .error, category: .system,
            process: "App", message: "失败")
        XCTAssertEqual(
            OrbitLog.nsLogText(for: [info, error]),
            "[Orbit][info][系统] 启动")
        XCTAssertNil(OrbitLog.nsLogText(for: [error]))
        XCTAssertNil(OrbitLog.nsLogText(for: []))
    }

    /// 内存监控间隔：活跃/升档 15 秒，空闲常态 60 秒。
    func testMemoryMonitorInterval() {
        XCTAssertEqual(MemoryGuard.monitorIntervalSeconds(
            activeConnections: 0, tierIsSteady: true), 60)
        XCTAssertEqual(MemoryGuard.monitorIntervalSeconds(
            activeConnections: 1, tierIsSteady: true), 15)
        XCTAssertEqual(MemoryGuard.monitorIntervalSeconds(
            activeConnections: 0, tierIsSteady: false), 15)
    }

    /// 限长截断与敏感头判定语义不变。
    func testBoundedStringAndSensitiveName() {
        XCTAssertEqual(
            orbitBoundedString("abc", limit: 8), "abc")
        XCTAssertEqual(
            orbitBoundedString("abcdefghij", limit: 4),
            "abcd")
        let emoji = String(repeating: "🐱", count: 10)
        XCTAssertEqual(
            orbitBoundedString(emoji, limit: 3).count, 3)
        XCTAssertTrue(TrafficHTTPHeader.isSensitiveName(
            "Authorization"))
        XCTAssertTrue(TrafficHTTPHeader.isSensitiveName(
            "X-Custom-Token"))
        XCTAssertFalse(TrafficHTTPHeader.isSensitiveName(
            "Content-Type"))
    }

    /// Capture 判定快速路径与缓存路径语义一致：
    /// 默认全记录、metadata 剥 body、禁用词优先、
    /// keywords/pattern 命中口径不变。
    func testCaptureDecisionFastPaths() {
        func decide(_ settings: CaptureFilterSettings,
                    host: String = "www.example.com")
            -> (Bool, Bool) {
            let d = settings.decision(
                host: host, rule: "FINAL,DIRECT",
                policy: "DIRECT", alwaysCapture: false)
            return (d.record, d.includeBody)
        }
        XCTAssertEqual(decide(CaptureFilterSettings()).0, true)
        XCTAssertEqual(decide(CaptureFilterSettings()).1, true)
        XCTAssertEqual(
            decide(CaptureFilterSettings(
                type: "metadata")).1, false)
        XCTAssertEqual(
            decide(CaptureFilterSettings(type: "none")).0,
            false)
        XCTAssertEqual(
            decide(CaptureFilterSettings(
                type: "unknown-type")).0, true)
        XCTAssertEqual(
            decide(CaptureFilterSettings(
                disabledKeywords: [" EXAMPLE "])).0, false)
        XCTAssertEqual(
            decide(CaptureFilterSettings(
                type: "keywords",
                keywords: ["other", "example"])).0, true)
        XCTAssertEqual(
            decide(CaptureFilterSettings(
                type: "keywords",
                keywords: ["other"])).0, false)
        // pattern 编译缓存：同 pattern 两次判定一致，
        // 非法 pattern 不记录。
        let pattern = CaptureFilterSettings(
            type: "pattern", pattern: "example\\.com$")
        XCTAssertEqual(decide(pattern).0, true)
        XCTAssertEqual(decide(pattern).0, true)
        XCTAssertEqual(
            decide(CaptureFilterSettings(
                type: "pattern", pattern: "[")).0, false)
        XCTAssertEqual(
            CaptureFilterSettings.normalizedKeywords(
                [" A ", "", "b"]), ["a", "b"])
    }

    /// 滑动窗口：慢项不阻塞后续项补位，并发不超上限，
    /// 全部结果齐全。
    func testSlidingWindowNoBatchBarrier() async {
        let gate = DispatchSemaphore(value: 0)
        let startedLock = NSLock()
        var started: [Int] = []
        var inFlight = 0
        var maxInFlight = 0
        let task = Task {
            await LatencyTester.slidingWindow(
                items: [0, 1, 2, 3], limit: 2
            ) { item -> Int in
                startedLock.lock()
                started.append(item)
                inFlight += 1
                maxInFlight = max(maxInFlight, inFlight)
                startedLock.unlock()
                if item == 0 {
                    // 慢项：等测试放行（分批屏障下
                    // 2/3 永远不会先启动）。
                    _ = gate.wait(timeout: .now() + 10)
                }
                startedLock.lock()
                inFlight -= 1
                startedLock.unlock()
                return item
            }
        }
        // 等 1 完成、2 补位启动（0 仍被 gate 卡住）。
        var sawThird = false
        for _ in 0..<100 {
            startedLock.lock()
            sawThird = started.contains(2)
            startedLock.unlock()
            if sawThird { break }
            try? await Task.sleep(nanoseconds: 20_000_000)
        }
        XCTAssertTrue(sawThird)
        gate.signal()
        let results = await task.value
        XCTAssertEqual(Set(results), [0, 1, 2, 3])
        XCTAssertLessThanOrEqual(maxInFlight, 2)
    }

    /// 状态行字节解析与响应头分隔符增量查找。
    func testParseHTTPStatusBytes() {
        XCTAssertEqual(LatencyTester.parseHTTPStatus(
            head: Data("HTTP/1.1 204 No Content\r\n\r\n".utf8)),
            204)
        XCTAssertEqual(LatencyTester.parseHTTPStatus(
            head: Data("HTTP/2  301\r\n".utf8)), 301)
        XCTAssertNil(LatencyTester.parseHTTPStatus(
            head: Data("HTTP/1.1 \r\n".utf8)))
        XCTAssertNil(LatencyTester.parseHTTPStatus(
            head: Data("garbage 200\r\n".utf8)))
        let head = Data("HTTP/1.1 200 OK\r\nA: b\r\n\r\n".utf8)
        XCTAssertTrue(LatencyTester.containsHeaderEnd(
            head, from: 0))
        XCTAssertTrue(LatencyTester.containsHeaderEnd(
            head, from: head.count - 4))
        XCTAssertFalse(LatencyTester.containsHeaderEnd(
            Data("HTTP/1.1 200 OK\r\n".utf8), from: 0))
    }
}
