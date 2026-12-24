import XCTest
@testable import Orbit

/// 子任务 B：远程脚本 URL（校验/退避/UI 数据层）、
/// [JQ Library] 多模块合并语义、h2 MITM gRPC 纯逻辑
/// （头块分片/trailers 过滤/Trailers-Only 判定）。
/// Tunnel 本体不在测试 target，帧序列另经本地自搭
/// h2/gRPC 服务端验证（见汇报），此处锁纯逻辑契约。
final class ScriptJQMITMTaskBTests: XCTestCase {

    private var tempDir: URL!

    override func setUpWithError() throws {
        tempDir = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "TaskBTests-\(UUID().uuidString)")
        try FileManager.default.createDirectory(
            at: tempDir, withIntermediateDirectories: true)
    }

    override func tearDownWithError() throws {
        try? FileManager.default.removeItem(at: tempDir)
    }

    private func rule(
        name: String, path: String,
        options: [String: String] = [:]
    ) -> ScriptRule {
        ScriptRule(name: name, type: "cron", pattern: nil,
                   scriptPath: path, requiresBody: false,
                   cronExpression: "0 8 * * *",
                   options: options, raw: name)
    }

    // MARK: 远程脚本校验

    func testScriptValidation() {
        XCTAssertEqual(
            ScriptStore.validate(data: Data()),
            .empty)
        XCTAssertEqual(
            ScriptStore.validate(
                data: Data("<html>404</html>".utf8)),
            .htmlPage)
        XCTAssertEqual(
            ScriptStore.validate(
                data: Data([0x24, 0x00, 0x3B])),
            .binaryContent)
        XCTAssertEqual(
            ScriptStore.validate(data: Data([0xFF, 0xFE, 0x41])),
            .notUTF8)
        let big = Data(
            count: ScriptStore.maxScriptBytes + 1)
        XCTAssertEqual(
            ScriptStore.validate(data: big),
            .tooLarge(byteCount: big.count))
        let good = Data("$done({});".utf8)
        guard case .valid(let sha, let count)
                = ScriptStore.validate(data: good) else {
            return XCTFail("合法脚本应校验通过")
        }
        XCTAssertEqual(count, good.count)
        XCTAssertEqual(sha.count, 64)
        // 期望哈希：正确通过、错误拒绝、前缀/大小写容忍。
        XCTAssertTrue(ScriptStore.validate(
            data: good, expectedSHA256: sha).isValid)
        XCTAssertTrue(ScriptStore.validate(
            data: good,
            expectedSHA256: "sha256:" + sha.uppercased())
            .isValid)
        XCTAssertFalse(ScriptStore.validate(
            data: good,
            expectedSHA256: String(repeating: "0", count: 64))
            .isValid)
    }

    func testStoreRejectsInvalidContent() {
        let url = "https://example.com/a.js?token=secret"
        XCTAssertTrue(ScriptStore.store(
            text: "$done({});", for: url, directory: tempDir))
        // HTML 错误页不得冲掉旧缓存。
        XCTAssertFalse(ScriptStore.store(
            text: "<!DOCTYPE html><html></html>",
            for: url, directory: tempDir))
        XCTAssertEqual(
            ScriptStore.cachedSource(for: url,
                                     directory: tempDir)?.text,
            "$done({});")
    }

    func testFailureBackoffSchedule() {
        XCTAssertEqual(ScriptStore.failureBackoff(failures: 0), 0)
        XCTAssertEqual(ScriptStore.failureBackoff(failures: 1), 60)
        XCTAssertEqual(ScriptStore.failureBackoff(failures: 2), 120)
        XCTAssertEqual(ScriptStore.failureBackoff(failures: 3), 240)
        XCTAssertEqual(
            ScriptStore.failureBackoff(failures: 100),
            ScriptStore.maxFailureBackoff)
    }

    func testRedirectPolicy() {
        let https = URL(string: "https://a.example/x.js")!
        XCTAssertNil(ScriptStore.redirectRejection(
            from: https,
            to: URL(string: "https://b.example/y.js")!,
            hop: 1))
        XCTAssertNotNil(ScriptStore.redirectRejection(
            from: https,
            to: URL(string: "http://b.example/y.js")!,
            hop: 1))
        XCTAssertNotNil(ScriptStore.redirectRejection(
            from: https,
            to: URL(string: "https://b.example/y.js")!,
            hop: 6))
        XCTAssertNotNil(ScriptStore.redirectRejection(
            from: https,
            to: URL(string: "file:///etc/passwd")!,
            hop: 1))
    }

    // MARK: UI 数据层

    func testStatusesMergeSameURLAndMaskQuery() throws {
        var profile = Profile()
        let url = "https://user:pw@example.com:8443/s/a.js"
            + "?token=topsecret"
        profile.scripts = [
            rule(name: "A", path: url,
                 options: ["update-interval": "3600"]),
            rule(name: "B", path: url,
                 options: ["update-interval": "-1"]),
            rule(name: "Local", path: "scripts/local.js"),
        ]
        let fetchedAt = Date(timeIntervalSince1970: 1_700_000_000)
        XCTAssertTrue(ScriptStore.store(
            text: "$done({});", for: url,
            fetchedAt: fetchedAt, directory: tempDir))
        let statuses = ScriptStore.statuses(
            profile: profile,
            now: fetchedAt.addingTimeInterval(60),
            directory: tempDir)
        XCTAssertEqual(statuses.count, 1)
        let status = try XCTUnwrap(statuses.first)
        XCTAssertEqual(status.names, ["A", "B"])
        // 任一要求自动更新取最小正间隔。
        XCTAssertEqual(status.updateInterval, 3600)
        XCTAssertTrue(status.isCached)
        XCTAssertFalse(status.isStale)
        XCTAssertEqual(status.fetchedAt, fetchedAt)
        XCTAssertEqual(
            status.nextUpdateAt,
            fetchedAt.addingTimeInterval(3600))
        XCTAssertEqual(status.byteCount,
                       "$done({});".utf8.count)
        XCTAssertEqual(status.sha256?.count, 64)
        // displayURL 不泄 userinfo/query token。
        XCTAssertEqual(status.displayURL,
                       "https://example.com:8443/s/a.js")
        XCTAssertFalse(status.displayURL.contains("topsecret"))
        XCTAssertEqual(status.consecutiveFailures, 0)
        XCTAssertNil(status.lastError)
    }

    func testStatusesUncachedAndHashConflict() {
        var profile = Profile()
        let url = "https://example.com/a.js"
        profile.scripts = [
            rule(name: "A", path: url, options: [
                "script-sha256": String(
                    repeating: "a", count: 64)]),
            rule(name: "B", path: url, options: [
                "script-sha256": String(
                    repeating: "b", count: 64)]),
        ]
        let status = ScriptStore.statuses(
            profile: profile, directory: tempDir).first
        XCTAssertEqual(status?.isCached, false)
        XCTAssertEqual(status?.isStale, true)
        XCTAssertEqual(status?.hashConflict, true)
        XCTAssertEqual(status?.hasExpectedSHA256, true)
    }

    func testRefreshReportHashConflictFailsWithoutNetwork() async {
        var profile = Profile()
        let url = "https://example.com/a.js"
        profile.scripts = [
            rule(name: "A", path: url, options: [
                "script-sha256": String(
                    repeating: "a", count: 64)]),
            rule(name: "B", path: url, options: [
                "script-sha256": String(
                    repeating: "b", count: 64)]),
        ]
        let outcomes = await ScriptStore.refreshReport(
            profile: profile, force: true, directory: tempDir)
        XCTAssertEqual(outcomes.count, 1)
        XCTAssertEqual(outcomes.first?.kind, .failed)
        XCTAssertTrue(
            outcomes.first?.message?.contains("script-sha256")
                ?? false)
        // 失败记账进状态层（退避/lastError 可见）。
        let status = ScriptStore.statuses(
            profile: profile, directory: tempDir).first
        XCTAssertEqual(status?.consecutiveFailures, 1)
        XCTAssertNotNil(status?.lastError)
        XCTAssertTrue(ScriptStore.isInFailureBackoff(
            urlString: url, directory: tempDir))
    }

    func testRefreshReportSkipsFresh() async {
        var profile = Profile()
        let url = "https://example.com/a.js"
        profile.scripts = [rule(name: "A", path: url)]
        XCTAssertTrue(ScriptStore.store(
            text: "$done({});", for: url, directory: tempDir))
        let outcomes = await ScriptStore.refreshReport(
            profile: profile, directory: tempDir)
        XCTAssertEqual(outcomes.first?.kind, .skippedFresh)
    }

    // MARK: JQ 多模块合并

    private func eval(
        _ program: String, _ json: String = "null",
        modules: [String: String]
    ) throws -> [String] {
        try JQEngine.evaluate(program: program,
                              jsonText: json, modules: modules)
    }

    func testJQIncludeLaterWinsButLexicalBinding() throws {
        // 与 jq 1.7 实测一致：后 include 同名胜出（直接
        // 调用），库内调用仍绑定自己库的定义。
        let modules = [
            "a": "def f: 1; def g: f + 10;",
            "b": "def f: 2;",
        ]
        XCTAssertEqual(
            try eval("include \"a\"; include \"b\"; [f, g]",
                     modules: modules),
            ["[2,11]"])
        XCTAssertEqual(
            try eval("include \"b\"; include \"a\"; [f, g]",
                     modules: modules),
            ["[1,11]"])
    }

    func testJQIncludeInModuleNotReexported() throws {
        // jq 实测：库内 include 只供本库 def，不再导出。
        let modules = [
            "a": "def f: 1; def g: f + 10;",
            "c": "include \"a\"; def h: f + 100; "
                + "def k: g + 1000;",
        ]
        XCTAssertEqual(
            try eval("include \"c\"; [h, k]", modules: modules),
            ["[101,1011]"])
        XCTAssertThrowsError(
            try eval("include \"c\"; f", modules: modules))
        XCTAssertThrowsError(
            try eval("import \"c\" as $c; $c::f",
                     modules: modules))
        // 程序直接 include 两库则都可见。
        XCTAssertEqual(
            try eval("include \"a\"; include \"c\"; [f, h]",
                     modules: modules),
            ["[1,101]"])
    }

    func testJQImportAliasConflictAndArity() throws {
        let modules = [
            "a": "def f: 1; def f($x): $x + 1;",
            "b": "def f: 2;",
        ]
        // 同别名重复 import 后者覆盖；元数不同并存。
        XCTAssertEqual(
            try eval(
                "import \"a\" as $x; import \"b\" as $x; $x::f",
                modules: modules),
            ["2"])
        XCTAssertEqual(
            try eval("include \"a\"; [f, f(1)]",
                     modules: modules),
            ["[1,2]"])
        // 不同别名隔离互不污染。
        XCTAssertEqual(
            try eval(
                "import \"a\" as $a; import \"b\" as $b; "
                + "[$a::f, $b::f]",
                modules: modules),
            ["[1,2]"])
    }

    func testJQLibraryMergeReportConflicts() {
        let report = JQEngine.libraryModulesWithReport(
            fromSections: [
                "JQ Library ads": ["def f: 1;"],
                "jq library ads": ["def f: 2;"],
                "JQ Library big": [
                    String(repeating: "x",
                           count: JQEngine.maxModuleLength + 1)],
                "General": ["loglevel = notify"],
            ])
        // 规范段名胜出，变体与超限库进报告不静默。
        XCTAssertEqual(report.modules["ads"], "def f: 1;")
        XCTAssertNil(report.modules["big"])
        XCTAssertEqual(report.issues.count, 2)
        XCTAssertTrue(report.issues.contains {
            $0.contains("冲突")
        })
        XCTAssertTrue(report.issues.contains {
            $0.contains("超过上限")
        })
    }

    func testJQDuplicateLibrarySectionsMergedWithWarning() {
        let text = """
        [JQ Library ads]
        def f: 1;
        def g: f + 10;

        [JQ Library ads]
        def f: 2;

        [Body Rewrite]
        http-response-jq ^https://api\\.example\\.com 'include "ads"; .x = [f, g]'

        [Rule]
        FINAL,DIRECT
        """
        let result = SurgeParser.parse(text)
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("段重复")
        }, "\(result.issues.map(\.message))")
        let modules = JQEngine.libraryModules(
            fromSections: result.profile.unknownSections)
        // 拼接为一个库：后定义胜出，库内调用绑最终
        // 定义（前向引用超集，与 jq 单文件 [2,11]
        // 不同，见 JQEngine 合并语义说明）。
        XCTAssertEqual(
            try? eval("include \"ads\"; [f, g]",
                      modules: modules),
            ["[2,12]"])
    }

    // MARK: h2 MITM 纯逻辑

    func testHeaderBlockFramingSplits() {
        let block = Data(count: 40_000)
        let frames = HTTP2MITMCore.headerBlockFrames(
            block: block, endStream: true,
            maxFrameSize: 16_384)
        XCTAssertEqual(frames.count, 3)
        XCTAssertEqual(frames[0].type,
                       HTTP2MITMCore.frameHeaders)
        XCTAssertEqual(frames[1].type,
                       HTTP2MITMCore.frameContinuation)
        XCTAssertEqual(frames[2].type,
                       HTTP2MITMCore.frameContinuation)
        // END_STREAM 只首帧、END_HEADERS 只末帧。
        XCTAssertEqual(
            frames[0].flags, HTTP2MITMCore.flagEndStream)
        XCTAssertEqual(frames[1].flags, 0)
        XCTAssertEqual(
            frames[2].flags, HTTP2MITMCore.flagEndHeaders)
        XCTAssertEqual(
            frames.reduce(0) { $0 + $1.payload.count },
            40_000)
        // 小块单帧双 flag；maxFrameSize 非法不死循环。
        let small = HTTP2MITMCore.headerBlockFrames(
            block: Data([1, 2]), endStream: false,
            maxFrameSize: 0)
        XCTAssertEqual(small.count, 1)
        XCTAssertEqual(
            small[0].flags, HTTP2MITMCore.flagEndHeaders)
    }

    func testSanitizedTrailers() {
        let fields: [(name: String, value: String)] = [
            (name: "Grpc-Status", value: "0"),
            (name: "grpc-message", value: "ok%20done"),
            (name: ":status", value: "200"),
            (name: "content-length", value: "5"),
            (name: "Connection", value: "close"),
            (name: "x-meta", value: "1"),
            (name: "x-meta", value: "2"),
            (name: "x-evil", value: "a\r\nInjected: 1"),
        ]
        let out = HTTP2MITMCore.sanitizedTrailers(fields)
        XCTAssertEqual(out.map { $0.name },
                       ["grpc-status", "grpc-message",
                        "x-meta", "x-meta"])
        XCTAssertEqual(out[1].value, "ok%20done")
    }

    func testGRPCDetection() {
        XCTAssertTrue(HTTP2MITMCore.isGRPC(headers: [
            (name: "content-type",
             value: "application/grpc")]))
        XCTAssertTrue(HTTP2MITMCore.isGRPC(headers: [
            (name: "Content-Type",
             value: "application/grpc+proto; charset=utf-8")]))
        XCTAssertFalse(HTTP2MITMCore.isGRPC(headers: [
            (name: "content-type",
             value: "application/grpc-web+proto")]))
        XCTAssertFalse(HTTP2MITMCore.isGRPC(headers: [
            (name: "content-type", value: "application/json")]))
        XCTAssertTrue(HTTP2MITMCore.isGRPCTrailersOnly(
            headers: [(name: "grpc-status", value: "14")],
            endStream: true))
        XCTAssertFalse(HTTP2MITMCore.isGRPCTrailersOnly(
            headers: [(name: "grpc-status", value: "14")],
            endStream: false))
    }
}
