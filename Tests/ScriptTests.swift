import XCTest
@testable import Orbit

// 脚本引擎测试：cron 解析/下次触发、pattern 匹配、ScriptStore 缓存为纯逻辑；
// JS 执行用例依赖 JavaScriptCore——iOS 模拟器与真机均内置，测试宿主为 App
// target（Core 随 App 编译），只要 App/Tunnel 链接 JavaScriptCore.framework
// 即可跑。无网络用例（$httpClient 不测真实请求，避免 CI 依赖外网）。

// MARK: - Cron 解析

final class CronExpressionTests: XCTestCase {

    func testParseWildcardAndSingleValues() throws {
        let expr = try CronExpression(parsing: "30 8 * * *")
        XCTAssertEqual(expr.minutes, [30])
        XCTAssertEqual(expr.hours, [8])
        XCTAssertEqual(expr.daysOfMonth.count, 31)
        XCTAssertEqual(expr.months.count, 12)
        XCTAssertEqual(expr.daysOfWeek, Set(0...6))
        XCTAssertFalse(expr.dayOfMonthRestricted)
        XCTAssertFalse(expr.dayOfWeekRestricted)
    }

    func testParseStepRangeAndList() throws {
        let expr = try CronExpression(parsing: "*/15 9-17/2 1,15 * 1-5")
        XCTAssertEqual(expr.minutes, [0, 15, 30, 45])
        XCTAssertEqual(expr.hours, [9, 11, 13, 15, 17])
        XCTAssertEqual(expr.daysOfMonth, [1, 15])
        XCTAssertEqual(expr.daysOfWeek, [1, 2, 3, 4, 5])
        XCTAssertTrue(expr.dayOfMonthRestricted)
        XCTAssertTrue(expr.dayOfWeekRestricted)
    }

    func testParseNamesAndSundaySeven() throws {
        let expr = try CronExpression(parsing: "0 0 * JAN-MAR SUN")
        XCTAssertEqual(expr.months, [1, 2, 3])
        XCTAssertEqual(expr.daysOfWeek, [0])
        let seven = try CronExpression(parsing: "0 0 * * 7")
        XCTAssertEqual(seven.daysOfWeek, [0])
        let lower = try CronExpression(parsing: "0 0 * jan mon-fri")
        XCTAssertEqual(lower.months, [1])
        XCTAssertEqual(lower.daysOfWeek, [1, 2, 3, 4, 5])
    }

    func testParseSingleValueWithStep() throws {
        // a/n 按 a-max/n 理解
        let expr = try CronExpression(parsing: "5/20 * * * *")
        XCTAssertEqual(expr.minutes, [5, 25, 45])
    }

    func testParseSixFieldsWithSeconds() throws {
        // 手册 cronexp 支持 6 段（秒 分 时 日 月 周），首段为秒。
        let expr = try CronExpression(parsing: "30 */5 8 * * 1-5")
        XCTAssertEqual(expr.seconds, [30])
        XCTAssertEqual(expr.minutes, Set(stride(from: 0, through: 55, by: 5)))
        XCTAssertEqual(expr.hours, [8])
        XCTAssertEqual(expr.daysOfWeek, [1, 2, 3, 4, 5])
        // 5 段时秒固定为 0。
        let five = try CronExpression(parsing: "30 8 * * *")
        XCTAssertEqual(five.seconds, [0])
        // 下次触发落在指定秒；同分钟内未到秒数不跳到下一分钟。
        let everyMinute = try CronExpression(parsing: "30 * * * * *")
        XCTAssertEqual(everyMinute.nextDate(after: date(2026, 12, 16, 10, 0, 10),
                                            calendar: calendar),
                       date(2026, 12, 16, 10, 0, 30))
        XCTAssertEqual(everyMinute.nextDate(after: date(2026, 12, 16, 10, 0, 30),
                                            calendar: calendar),
                       date(2026, 12, 16, 10, 1, 30))
        XCTAssertTrue(everyMinute.matches(date: date(2026, 12, 16, 10, 0, 30),
                                          calendar: calendar))
        XCTAssertFalse(everyMinute.matches(date: date(2026, 12, 16, 10, 0, 0),
                                           calendar: calendar))
    }

    func testParseInvalid() {
        XCTAssertNil(CronExpression.parse("* * * *"))            // 四段
        XCTAssertNil(CronExpression.parse("* * * * * * *"))      // 七段
        XCTAssertNil(CronExpression.parse("60 * * * * *"))       // 六段秒超界
        XCTAssertNil(CronExpression.parse("60 * * * *"))         // 分超界
        XCTAssertNil(CronExpression.parse("* 24 * * *"))         // 时超界
        XCTAssertNil(CronExpression.parse("* * 0 * *"))          // 日超界
        XCTAssertNil(CronExpression.parse("* * * 13 *"))         // 月超界
        XCTAssertNil(CronExpression.parse("* * * * 8"))          // 周超界
        XCTAssertNil(CronExpression.parse("*/0 * * * *"))        // 步长 0
        XCTAssertNil(CronExpression.parse("10-5 * * * *"))       // 范围颠倒
        XCTAssertNil(CronExpression.parse("abc * * * *"))        // 非数字
        XCTAssertNil(CronExpression.parse("1,,2 * * * *"))       // 空列表项
        XCTAssertNil(CronExpression.parse(""))
    }

    // MARK: 下次触发

    private var calendar: Calendar {
        var cal = Calendar(identifier: .gregorian)
        cal.timeZone = TimeZone(identifier: "Asia/Shanghai")!
        return cal
    }

    private func date(_ y: Int, _ mo: Int, _ d: Int,
                      _ h: Int = 0, _ mi: Int = 0, _ s: Int = 0) -> Date {
        calendar.date(from: DateComponents(year: y, month: mo, day: d,
                                           hour: h, minute: mi, second: s))!
    }

    func testNextDaily() throws {
        let expr = try CronExpression(parsing: "30 8 * * *")
        XCTAssertEqual(expr.nextDate(after: date(2026, 12, 16, 8, 0),
                                     calendar: calendar),
                       date(2026, 12, 16, 8, 30))
        // 已过今天的点 -> 明天；恰在触发分钟内也算已过（严格大于）
        XCTAssertEqual(expr.nextDate(after: date(2026, 12, 16, 8, 30, 20),
                                     calendar: calendar),
                       date(2026, 12, 17, 8, 30))
    }

    func testNextEveryFifteenMinutes() throws {
        let expr = try CronExpression(parsing: "*/15 * * * *")
        XCTAssertEqual(expr.nextDate(after: date(2026, 12, 16, 10, 7),
                                     calendar: calendar),
                       date(2026, 12, 16, 10, 15))
        XCTAssertEqual(expr.nextDate(after: date(2026, 12, 16, 10, 45),
                                     calendar: calendar),
                       date(2026, 12, 16, 11, 0))
    }

    func testNextWeekdayOnly() throws {
        // 2026-12-16 是周三；周一至周五 9:00
        let expr = try CronExpression(parsing: "0 9 * * 1-5")
        XCTAssertEqual(expr.nextDate(after: date(2026, 12, 16, 10, 0),
                                     calendar: calendar),
                       date(2026, 12, 17, 9, 0))
        // 周五 10:00 之后 -> 下周一
        XCTAssertEqual(expr.nextDate(after: date(2026, 12, 18, 10, 0),
                                     calendar: calendar),
                       date(2026, 12, 21, 9, 0))
    }

    func testNextDayOfMonthOrDayOfWeek() throws {
        // 日与周都受限取「或」：每月 1 号或每周一 0:00。
        // 2026-12-16（周三）之后：下周一 12-21 先于 1 月 1 号。
        let expr = try CronExpression(parsing: "0 0 1 * 1")
        XCTAssertEqual(expr.nextDate(after: date(2026, 12, 16, 12, 0),
                                     calendar: calendar),
                       date(2026, 12, 21, 0, 0))
        // 只受限日：每月 1 号
        let monthly = try CronExpression(parsing: "0 0 1 * *")
        XCTAssertEqual(monthly.nextDate(after: date(2026, 12, 16, 12, 0),
                                        calendar: calendar),
                       date(2027, 1, 1, 0, 0))
    }

    func testNextLeapDay() throws {
        let expr = try CronExpression(parsing: "0 0 29 2 *")
        XCTAssertEqual(expr.nextDate(after: date(2026, 3, 1), calendar: calendar),
                       date(2028, 2, 29, 0, 0))
    }

    func testNextImpossibleReturnsNil() throws {
        let expr = try CronExpression(parsing: "0 0 30 2 *")   // 2 月 30 日不存在
        XCTAssertNil(expr.nextDate(after: date(2026, 1, 1), calendar: calendar))
    }

    func testMatches() throws {
        let expr = try CronExpression(parsing: "30 8 * * 1-5")
        XCTAssertTrue(expr.matches(date: date(2026, 12, 16, 8, 30),
                                   calendar: calendar))    // 周三
        XCTAssertFalse(expr.matches(date: date(2026, 12, 19, 8, 30),
                                    calendar: calendar))   // 周六
        XCTAssertFalse(expr.matches(date: date(2026, 12, 16, 8, 31),
                                    calendar: calendar))
    }
}

// MARK: - Pattern 匹配与脚本筛选

final class ScriptPatternTests: XCTestCase {

    func testPatternMatches() {
        XCTAssertTrue(ScriptEngine.patternMatches(
            pattern: #"^https://api\.example\.com/"#,
            url: "https://api.example.com/v1/user"))
        XCTAssertFalse(ScriptEngine.patternMatches(
            pattern: #"^https://api\.example\.com/"#,
            url: "https://other.example.com/v1/user"))
        // 不要求全串匹配：子串命中即可
        XCTAssertTrue(ScriptEngine.patternMatches(pattern: "example",
                                                  url: "https://example.com/"))
        // 非法正则不命中、不崩溃
        XCTAssertFalse(ScriptEngine.patternMatches(pattern: "([",
                                                   url: "https://example.com/"))
    }

    private func rule(name: String, type: String, pattern: String?,
                      requiresBody: Bool = false) -> ScriptRule {
        ScriptRule(name: name, type: type, pattern: pattern,
                   scriptPath: "x.js", requiresBody: requiresBody,
                   cronExpression: nil, options: [:], raw: name)
    }

    func testMatchingScriptsAndBodyNeeds() {
        var profile = Profile()
        profile.scripts = [
            rule(name: "A", type: "http-request",
                 pattern: #"api\.example\.com"#, requiresBody: true),
            rule(name: "B", type: "http-request", pattern: #"other\.com"#),
            rule(name: "C", type: "http-response",
                 pattern: #"api\.example\.com"#),
            rule(name: "D", type: "cron", pattern: nil),
            rule(name: "E", type: "http-request", pattern: "(["),
        ]
        let engine = ScriptEngine(profile: profile)
        let url = "https://api.example.com/v1"
        XCTAssertEqual(engine.matchingScripts(type: "http-request", url: url)
            .map(\.name), ["A"])
        XCTAssertEqual(engine.matchingScripts(type: "http-response", url: url)
            .map(\.name), ["C"])
        XCTAssertTrue(engine.needsRequestBody(url: url))
        XCTAssertFalse(engine.needsResponseBody(url: url))
        XCTAssertFalse(engine.needsRequestBody(url: "https://unrelated.org/"))
    }
}

// MARK: - ScriptStore

final class ScriptStoreTests: XCTestCase {

    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent("ScriptStoreTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(at: tempDir,
                                                withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    func testIsRemote() {
        XCTAssertTrue(ScriptStore.isRemote("https://example.com/a.js"))
        XCTAssertTrue(ScriptStore.isRemote("http://example.com/a.js"))
        XCTAssertFalse(ScriptStore.isRemote("scripts/a.js"))
        XCTAssertFalse(ScriptStore.isRemote("/tmp/a.js"))
        XCTAssertFalse(ScriptStore.isRemote("ftp://example.com/a.js"))
    }

    func testCacheRoundTripAndStale() {
        let url = "https://example.com/a.js"
        XCTAssertNil(ScriptStore.cachedSource(for: url, directory: tempDir))
        XCTAssertTrue(ScriptStore.isStale(urlString: url, interval: 3600,
                                          directory: tempDir))

        let fetchedAt = Date(timeIntervalSince1970: 1_700_000_000)
        XCTAssertTrue(ScriptStore.store(text: "$done({});", for: url,
                                        fetchedAt: fetchedAt, directory: tempDir))
        let cached = ScriptStore.cachedSource(for: url, directory: tempDir)
        XCTAssertEqual(cached?.text, "$done({});")
        XCTAssertEqual(cached?.fetchedAt, fetchedAt)

        XCTAssertFalse(ScriptStore.isStale(
            urlString: url, interval: 3600,
            now: fetchedAt.addingTimeInterval(1800), directory: tempDir))
        XCTAssertTrue(ScriptStore.isStale(
            urlString: url, interval: 3600,
            now: fetchedAt.addingTimeInterval(3600), directory: tempDir))
        // interval 非法时用默认 86400
        XCTAssertFalse(ScriptStore.isStale(
            urlString: url, interval: 0,
            now: fetchedAt.addingTimeInterval(3600), directory: tempDir))

        ScriptStore.removeCached(for: url, directory: tempDir)
        XCTAssertNil(ScriptStore.cachedSource(for: url, directory: tempDir))
    }

    func testLocalFileSource() throws {
        let file = tempDir.appendingPathComponent("local.js")
        try "$done({});".write(to: file, atomically: true, encoding: .utf8)
        XCTAssertEqual(ScriptStore.source(forPath: file.path), "$done({});")
        XCTAssertNil(ScriptStore.source(forPath: tempDir.appendingPathComponent("nope.js").path))
    }

    func testUpdateIntervalOption() {
        func rule(options: [String: String]) -> ScriptRule {
            ScriptRule(name: "S", type: "cron", pattern: nil,
                       scriptPath: "https://example.com/a.js",
                       requiresBody: false, cronExpression: "* * * * *",
                       options: options, raw: "S")
        }
        XCTAssertEqual(ScriptStore.updateInterval(for: rule(options: [:])),
                       ScriptStore.defaultUpdateInterval)
        XCTAssertEqual(ScriptStore.updateInterval(
            for: rule(options: ["update-interval": "600"])), 600)
        XCTAssertEqual(ScriptStore.updateInterval(
            for: rule(options: ["update-interval": "abc"])),
            ScriptStore.defaultUpdateInterval)
    }
}

// MARK: - JS 执行

final class ScriptEngineExecutionTests: XCTestCase {

    /// 把源码写到临时文件，用本地 script-path 构造规则并建引擎。
    private func makeEngine(source: String, type: String = "http-request",
                            pattern: String? = "example",
                            requiresBody: Bool = false,
                            options: [String: String] = [:]) throws
        -> (ScriptEngine, ScriptRule) {
        let file = FileManager.default.temporaryDirectory
            .appendingPathComponent("script-test-\(UUID().uuidString).js")
        try source.write(to: file, atomically: true, encoding: .utf8)
        var opts = options
        opts["timeout"] = opts["timeout"] ?? "3"
        let rule = ScriptRule(name: "Test", type: type, pattern: pattern,
                              scriptPath: file.path, requiresBody: requiresBody,
                              cronExpression: nil, options: opts, raw: "Test")
        var profile = Profile()
        profile.scripts = [rule]
        let engine = ScriptEngine(profile: profile)
        engine.logHandler = { _ in }
        return (engine, rule)
    }

    func testRequestPassThrough() async throws {
        let (engine, _) = try makeEngine(source: "$done({});")
        let request = ScriptHTTPRequest(url: "https://example.com/a",
                                        headers: ["A": "1"])
        let result = await engine.processRequest(request)
        XCTAssertEqual(result.request, request)
        XCTAssertNil(result.shortCircuitResponse)
        XCTAssertEqual(result.matchedScripts, ["Test"])
        XCTAssertTrue(result.errors.isEmpty)
    }

    func testRequestModifyHeadersBodyURL() async throws {
        let source = """
        let h = $request.headers; h["X-Test"] = "yes";
        $done({url: "https://example.com/b", headers: h, body: "new"});
        """
        let (engine, _) = try makeEngine(source: source, requiresBody: true)
        let result = await engine.processRequest(
            ScriptHTTPRequest(url: "https://example.com/a", method: "POST",
                              headers: ["A": "1"], body: Data("old".utf8)))
        XCTAssertEqual(result.request.url, "https://example.com/b")
        XCTAssertEqual(result.request.headers["X-Test"], "yes")
        XCTAssertEqual(result.request.headers["A"], "1")
        XCTAssertEqual(result.request.body, Data("new".utf8))
        XCTAssertTrue(result.errors.isEmpty)
    }

    func testRequestBodyOmittedWithoutRequiresBody() async throws {
        let source = """
        $done({headers: {"X-Body": typeof $request.body}});
        """
        let (engine, _) = try makeEngine(source: source, requiresBody: false)
        let result = await engine.processRequest(
            ScriptHTTPRequest(url: "https://example.com/a",
                              body: Data("secret".utf8)))
        XCTAssertEqual(result.request.headers["X-Body"], "undefined")
    }

    func testRequestShortCircuitResponse() async throws {
        let source = """
        $done({response: {status: 403, headers: {"Content-Type": "text/plain"}, body: "blocked"}});
        """
        let (engine, _) = try makeEngine(source: source)
        let result = await engine.processRequest(
            ScriptHTTPRequest(url: "https://example.com/a"))
        XCTAssertEqual(result.shortCircuitResponse?.status, 403)
        XCTAssertEqual(result.shortCircuitResponse?.body, Data("blocked".utf8))
        XCTAssertEqual(result.shortCircuitResponse?.headers["Content-Type"],
                       "text/plain")
    }

    func testResponseModify() async throws {
        let source = """
        let obj = JSON.parse($response.body); obj.vip = true;
        $done({body: JSON.stringify(obj)});
        """
        let (engine, _) = try makeEngine(source: source, type: "http-response",
                                         requiresBody: true)
        let result = await engine.processResponse(
            ScriptHTTPResponse(status: 200, body: Data(#"{"vip":false}"#.utf8)),
            request: ScriptHTTPRequest(url: "https://example.com/a"))
        XCTAssertEqual(result.response.body, Data(#"{"vip":true}"#.utf8))
        XCTAssertTrue(result.errors.isEmpty)
    }

    func testArgumentAndConsoleLog() async throws {
        let source = """
        console.log("arg=" + $argument);
        $done({headers: {"X-Arg": $argument}});
        """
        let (engine, rule) = try makeEngine(
            source: source, type: "generic", pattern: nil,
            options: ["argument": "hello"])
        let result = await engine.runStandalone(rule: rule)
        XCTAssertNil(result.error)
        XCTAssertTrue(result.logs.contains("arg=hello"))
    }

    func testPersistentStoreRoundTrip() async throws {
        let key = "test-\(UUID().uuidString)"
        let source = """
        $persistentStore.write("v1", "\(key)");
        let v = $persistentStore.read("\(key)");
        $persistentStore.write(null, "\(key)");
        console.log("read=" + v + " after=" + $persistentStore.read("\(key)"));
        $done({});
        """
        let (engine, rule) = try makeEngine(source: source, type: "generic",
                                            pattern: nil)
        let result = await engine.runStandalone(rule: rule)
        XCTAssertNil(result.error)
        XCTAssertTrue(result.logs.contains("read=v1 after=null"))
    }

    func testCronExecutionWritesStoreAndNotification() async throws {
        // cron 脚本典型用法：无 key 写 $persistentStore（缺省 key
        // = script-path，含「/」，不得被显式 key 的无斜杠校验
        // 挡掉）+ $notification.post。规则按配置解析后的形态
        // 构造（options 含 script-path），复现 CI 失败形态。
        let marker = "cron-\(UUID().uuidString)"
        let file = FileManager.default.temporaryDirectory
            .appendingPathComponent("script-test-\(UUID().uuidString).js")
        let source = """
        if ($persistentStore.read() === null) {
          const ok = $persistentStore.write("\(marker)");
          console.log("write=" + ok);
          $notification.post("CronTitle", "CronSub", "CronBody");
        } else {
          console.log("readback=" + $persistentStore.read());
          $persistentStore.write(null);
        }
        $done({});
        """
        try source.write(to: file, atomically: true, encoding: .utf8)
        defer { try? FileManager.default.removeItem(at: file) }
        let rule = ScriptRule(
            name: "CronStore", type: "cron", pattern: nil,
            scriptPath: file.path, requiresBody: false,
            cronExpression: "*/5 * * * *",
            options: ["type": "cron", "cronexp": "*/5 * * * *",
                      "script-path": file.path, "timeout": "3"],
            raw: "CronStore")
        var profile = Profile()
        profile.scripts = [rule]
        let engine = ScriptEngine(profile: profile)
        engine.logHandler = { _ in }

        let first = await engine.runStandalone(rule: rule)
        XCTAssertNil(first.error)
        XCTAssertTrue(first.logs.contains("write=true"),
                      "缺省 key 写入应成功，logs=\(first.logs)")
        XCTAssertTrue(first.logs.contains { $0.contains("CronTitle") },
                      "通知应记入运行日志，logs=\(first.logs)")

        // 第二次运行读回上次写入（跨运行持久化），并清理。
        let second = await engine.runStandalone(rule: rule)
        XCTAssertNil(second.error)
        XCTAssertTrue(second.logs.contains("readback=\(marker)"),
                      "应读回上次 cron 写入，logs=\(second.logs)")
    }

    func testSetTimeoutDone() async throws {
        let source = "setTimeout(function() { $done({}); }, 50);"
        let (engine, rule) = try makeEngine(source: source, type: "generic",
                                            pattern: nil)
        let result = await engine.runStandalone(rule: rule)
        XCTAssertNil(result.error)
        XCTAssertFalse(result.timedOut)
    }

    func testExceptionPassesThrough() async throws {
        let (engine, _) = try makeEngine(source: "throw new Error('boom');")
        let request = ScriptHTTPRequest(url: "https://example.com/a")
        let result = await engine.processRequest(request)
        XCTAssertEqual(result.request, request)
        XCTAssertEqual(result.errors.count, 1)
        XCTAssertTrue(result.errors[0].contains("boom"))
    }

    func testMissingDonePassesThrough() async throws {
        let (engine, _) = try makeEngine(source: "console.log('hi');")
        let request = ScriptHTTPRequest(url: "https://example.com/a")
        let result = await engine.processRequest(request)
        XCTAssertEqual(result.request, request)
        XCTAssertEqual(result.errors.count, 1)
    }

    func testTimeoutPassesThrough() async throws {
        // 永不 $done（挂一个远期定时器）：看门狗超时后放行。
        // 注意不要用 while(true) 测超时——JS 死循环杀不掉，会占满测试进程 CPU。
        let source = "setTimeout(function() { $done({}); }, 60000);"
        let (engine, _) = try makeEngine(source: source,
                                         options: ["timeout": "0.3"])
        let request = ScriptHTTPRequest(url: "https://example.com/a")
        let start = Date()
        let result = await engine.processRequest(request)
        XCTAssertEqual(result.request, request)
        XCTAssertEqual(result.errors.count, 1)
        XCTAssertTrue(result.errors[0].contains("超时"))
        XCTAssertLessThan(Date().timeIntervalSince(start), 3)
    }

    func testUnmatchedPatternSkipsScript() async throws {
        let (engine, _) = try makeEngine(source: "$done({url: 'https://x/'});",
                                         pattern: "nomatch")
        let request = ScriptHTTPRequest(url: "https://example.com/a")
        let result = await engine.processRequest(request)
        XCTAssertEqual(result.request, request)
        XCTAssertTrue(result.matchedScripts.isEmpty)
        XCTAssertTrue(result.errors.isEmpty)
    }
}

/// pattern 首个匹配（手册）+ engine 并行上限门。
final class ScriptFirstMatchParallelTests: XCTestCase {

    private func rule(name: String, type: String,
                      pattern: String?,
                      requiresBody: Bool = false) -> ScriptRule {
        ScriptRule(name: name, type: type, pattern: pattern,
                   scriptPath: "x.js", requiresBody: requiresBody,
                   cronExpression: nil, options: [:], raw: name)
    }

    func testOnlyFirstMatchingScriptRuns() {
        var profile = Profile()
        profile.scripts = [
            rule(name: "First", type: "http-request",
                 pattern: #"api\.example\.com"#),
            rule(name: "Second", type: "http-request",
                 pattern: #"api\.example\.com"#,
                 requiresBody: true),
            rule(name: "RespFirst", type: "http-response",
                 pattern: #"api\.example\.com"#),
            rule(name: "RespSecond", type: "http-response",
                 pattern: #"example\.com"#),
        ]
        let engine = ScriptEngine(profile: profile)
        let url = "https://api.example.com/v1"
        XCTAssertEqual(
            engine.matchingScripts(type: "http-request", url: url)
                .map(\.name), ["First"])
        XCTAssertEqual(
            engine.matchingScripts(type: "http-response", url: url)
                .map(\.name), ["RespFirst"])
        // requires-body 只看首个命中脚本。
        XCTAssertFalse(engine.needsRequestBody(url: url))
    }

    func testSessionGateParallelLimitAndQueueTimeout() async {
        XCTAssertEqual(ScriptEngine.maxParallelJSCSessions, 2)
        let gate = ScriptEngine.SessionGate(
            limit: ScriptEngine.maxParallelJSCSessions)
        let first = await gate.acquire(timeout: 1)
        let second = await gate.acquire(timeout: 1)
        XCTAssertTrue(first)
        XCTAssertTrue(second)
        // 第三个会话排队超过 timeout 未开始 -> 超时完成。
        let third = await gate.acquire(timeout: 0.2)
        XCTAssertFalse(third)
        // 释放一个名额后可再进入。
        gate.release()
        let fourth = await gate.acquire(timeout: 1)
        XCTAssertTrue(fourth)
        gate.release()
        gate.release()
    }
}
