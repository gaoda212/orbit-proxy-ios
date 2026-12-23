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
}
