import XCTest
import JavaScriptCore
@testable import Orbit

// 任务 D：模块预览重写详情、$persistentStore 非字符串
// JSON 化/失败 false/null 删键、body 二进制视图范围、
// console 分级与 Error 展示、模块 header-replace-regex、
// 正文重写一行多组查找替换。

final class ScriptModuleTaskDTests: XCTestCase {

    private func makeEngine(source: String,
                            type: String = "generic",
                            pattern: String? = nil,
                            requiresBody: Bool = false) throws
        -> (ScriptEngine, ScriptRule) {
        let file = FileManager.default.temporaryDirectory
            .appendingPathComponent(
                "script-taskd-\(UUID().uuidString).js")
        try source.write(to: file, atomically: true,
                         encoding: .utf8)
        let rule = ScriptRule(
            name: "TaskD", type: type, pattern: pattern,
            scriptPath: file.path, requiresBody: requiresBody,
            cronExpression: nil, options: ["timeout": "3"],
            raw: "TaskD")
        var profile = Profile()
        profile.scripts = [rule]
        let engine = ScriptEngine(profile: profile)
        engine.logHandler = { _ in }
        return (engine, rule)
    }

    // MARK: $persistentStore

    func testPersistentStoreNonStringJSONAndFailure()
        async throws {
        let key = "taskd-\(UUID().uuidString)"
        let source = """
        var out = [];
        out.push($persistentStore.write({a: 1, b: [2, 3]}, "\(key)"));
        out.push($persistentStore.read("\(key)"));
        out.push($persistentStore.write(42, "\(key)"));
        out.push($persistentStore.read("\(key)"));
        out.push($persistentStore.write(true, "\(key)"));
        out.push($persistentStore.read("\(key)"));
        var circular = {}; circular.self = circular;
        out.push($persistentStore.write(circular, "\(key)"));
        out.push($persistentStore.read("\(key)"));
        out.push($persistentStore.write(function() {}, "\(key)"));
        out.push($persistentStore.read("\(key)"));
        out.push($persistentStore.write(null, "\(key)"));
        out.push($persistentStore.read("\(key)"));
        console.log(out.join("|"));
        $done({});
        """
        let (engine, rule) = try makeEngine(source: source)
        let result = await engine.runStandalone(rule: rule)
        XCTAssertNil(result.error)
        // 非字符串 JSON 化；循环/函数失败 false 且不改
        // 原值（仍为 true 的 JSON）；null 删键读回 null。
        XCTAssertTrue(result.logs.contains(
            "true|{\"a\":1,\"b\":[2,3]}|true|42|true|true"
            + "|false|true|false|true|true|null"),
            "logs=\(result.logs)")
    }

    // MARK: console 分级 + Error

    func testConsoleLevelsAndErrorFormatting() async throws {
        let source = """
        console.log("plain");
        console.info("info-line");
        console.warn("careful", new TypeError("bad type"));
        console.error(new Error("boom"));
        console.debug({err: new RangeError("out"), n: 1});
        $done({});
        """
        let (engine, rule) = try makeEngine(source: source)
        var levelled: [(OrbitLog.Level, String)] = []
        engine.levelledLogHandler = { level, message in
            levelled.append((level, message))
        }
        let result = await engine.runStandalone(rule: rule)
        XCTAssertNil(result.error)
        XCTAssertTrue(result.logs.contains("plain"))
        XCTAssertTrue(result.logs.contains(
            "[warn] careful TypeError: bad type"),
            "logs=\(result.logs)")
        XCTAssertTrue(result.logs.contains("[error] Error: boom"),
                      "logs=\(result.logs)")
        XCTAssertTrue(result.logs.contains {
            $0.hasPrefix("[debug] ")
                && $0.contains("RangeError: out")
        }, "logs=\(result.logs)")
        XCTAssertEqual(levelled.map(\.0),
                       [.info, .info, .warn, .error, .debug])
        XCTAssertTrue(levelled[2].1.contains("[TaskD] [warn]"))
        XCTAssertTrue(levelled[3].1.contains("[error] Error: boom"))
    }

    // MARK: body 二进制视图范围

    func testBytesValueViewRanges() throws {
        let context = try XCTUnwrap(JSContext())
        func bytes(_ script: String) -> Data? {
            ScriptEngine.bytesValue(
                context.evaluateScript(script))
        }
        // subarray 只发视图范围，不带前后字节。
        XCTAssertEqual(
            bytes("new Uint8Array([9, 1, 2, 3, 9]).subarray(1, 4)"),
            Data([1, 2, 3]))
        // DataView 偏移视图。
        XCTAssertEqual(
            bytes("new DataView(new Uint8Array([9, 4, 5, 9]).buffer, 1, 2)"),
            Data([4, 5]))
        // 多字节 TypedArray 按内存字节发（偏移构造）。
        XCTAssertEqual(
            bytes("new Uint16Array(new Uint8Array([9, 9, 1, 2, 3, 4, 9, 9]).buffer, 2, 2)"),
            Data([1, 2, 3, 4]))
        // ArrayBuffer 全量。
        XCTAssertEqual(
            bytes("new Uint8Array([7, 8]).buffer"),
            Data([7, 8]))
        // 普通数字数组按字节；普通对象不是字节体。
        XCTAssertEqual(bytes("[65, 66]"), Data([65, 66]))
        XCTAssertNil(bytes("({length: 2, 0: 65, 1: 66})"))
        XCTAssertNil(bytes("({a: 1})"))
    }

    func testDoneBodyAndResponseBodyBinaryViews() async throws {
        let source = """
        var buf = new Uint8Array([9, 65, 66, 9]);
        $done({response: {status: 200, headers: {},
          body: new DataView(buf.buffer, 1, 2)}});
        """
        let (engine, _) = try makeEngine(
            source: source, type: "http-request",
            pattern: "example")
        let result = await engine.processRequest(
            ScriptHTTPRequest(url: "https://example.com/a"))
        XCTAssertEqual(result.shortCircuitResponse?.body,
                       Data([65, 66]))

        let source2 = """
        $done({body: new Uint8Array([9, 67, 68, 9]).subarray(1, 3)});
        """
        let (engine2, _) = try makeEngine(
            source: source2, type: "http-response",
            pattern: "example", requiresBody: true)
        let result2 = await engine2.processResponse(
            ScriptHTTPResponse(status: 200,
                               body: Data("old".utf8)),
            request: ScriptHTTPRequest(
                url: "https://example.com/a"))
        XCTAssertEqual(result2.response.body, Data([67, 68]))
    }

    func testWebViewDoneJSONBinaryMarker() {
        // WebView shim 把视图字节编码为 base64 标记，
        // 原生 parseDoneJSON 还原（body 与 response.body）。
        let marker = Data([1, 2, 3]).base64EncodedString()
        let payload = ScriptEngine.parseDoneJSON(
            "{\"body\":{\"__orbitBytesBase64\":\"\(marker)\"},"
            + "\"response\":{\"status\":201,\"body\":"
            + "{\"__orbitBytesBase64\":\"\(marker)\"}}}")
        XCTAssertEqual(payload.bodyData, Data([1, 2, 3]))
        XCTAssertEqual(payload.response?.status, 201)
        XCTAssertEqual(payload.response?.body, Data([1, 2, 3]))
        // 数字数组形亦还原，超界值整段拒绝不截断。
        XCTAssertEqual(
            ScriptEngine.bytesFromJSON([65, 66] as [Any]),
            Data([65, 66]))
        XCTAssertNil(ScriptEngine.bytesFromJSON([65, 300] as [Any]))
    }

    // MARK: 模块 header-replace-regex + 正文多组 + 预览

    private var moduleText: String {
        """
        #!name=TaskD Module
        #!arguments=host:example.com

        [URL Rewrite]
        ^https://{{{host}}}/old https://{{{host}}}/new 302

        [Header Rewrite]
        http-response ^https://{{{host}}}/ header-replace-regex Date "2022 (.*)" "2023 $1"
        http-request ^https://{{{host}}}/ header-add X-Task "a b"

        [Body Rewrite]
        http-response ^https://{{{host}}}/ "vip":false "vip":true "level":1 "level":9
        """
    }

    func testModuleHeaderReplaceRegexQuoted() {
        let merged = ModuleImporter.importModule(
            moduleText, into: "[General]\n")
        let profile = SurgeParser.parse(merged.profileText).profile
        XCTAssertEqual(profile.headerRewrites.count, 2)
        let regexRule = profile.headerRewrites[0]
        XCTAssertEqual(regexRule.operation, "header-replace-regex")
        XCTAssertEqual(regexRule.headerName, "Date")
        XCTAssertEqual(regexRule.headerValue, "2022 (.*)")
        XCTAssertEqual(regexRule.replaceTemplate, "2023 $1")
        XCTAssertEqual(profile.headerRewrites[1].headerValue, "a b")

        let engine = HeaderRewriteEngine(
            rules: profile.headerRewrites)
        let out = engine.apply(
            phase: .response, url: "https://example.com/x",
            headers: [(name: "Date", value: "2022 Mon"),
                      (name: "X-Other", value: "keep")])
        XCTAssertEqual(out.first { $0.name == "Date" }?.value,
                       "2023 Mon")
        XCTAssertEqual(out.first { $0.name == "X-Other" }?.value,
                       "keep")
    }

    func testBodyRewriteOneLineMultiplePairs() {
        let merged = ModuleImporter.importModule(
            moduleText, into: "[General]\n")
        let profile = SurgeParser.parse(merged.profileText).profile
        XCTAssertEqual(profile.bodyRewrites.count, 1)
        XCTAssertEqual(profile.bodyRewrites[0].replacements.count, 2)
        let engine = BodyRewriteEngine(rules: profile.bodyRewrites)
        let out = engine.apply(
            phase: "http-response",
            url: "https://example.com/x",
            body: Data("{\"vip\":false,\"level\":1}".utf8))
        XCTAssertEqual(String(data: out, encoding: .utf8),
                       "{\"vip\":true,\"level\":9}")

        // 后一组看到前一组的输出（依次应用）。
        let chained = SurgeParser.parse("""
        [Body Rewrite]
        http-response ^https://example\\.com/ a b b c
        """).profile
        let chainedOut = BodyRewriteEngine(
            rules: chained.bodyRewrites).apply(
                phase: "http-response",
                url: "https://example.com/",
                body: Data("a".utf8))
        XCTAssertEqual(String(data: chainedOut, encoding: .utf8),
                       "c")
    }

    func testModuleRewritePreviewFields() {
        let preview = ModuleImporter.rewritePreview(moduleText)
        XCTAssertTrue(preview.issues.isEmpty,
                      "issues=\(preview.issues)")
        XCTAssertEqual(preview.previews.count, 4)

        let url = preview.previews[0]
        XCTAssertEqual(url.section, "URL Rewrite")
        XCTAssertEqual(url.matchFields.map(\.label),
                       ["URL 匹配正则"])
        XCTAssertEqual(url.matchFields[0].value,
                       "^https://example.com/old")
        XCTAssertEqual(url.operationFields.map(\.label),
                       ["动作", "替换地址/占位"])
        XCTAssertEqual(url.operationFields[0].value, "302")
        XCTAssertEqual(url.operationFields[1].value,
                       "https://example.com/new")

        let header = preview.previews[1]
        XCTAssertEqual(header.matchFields.map(\.label),
                       ["阶段", "URL 匹配正则"])
        XCTAssertEqual(header.matchFields[0].value, "http-response")
        XCTAssertEqual(header.operationFields.map(\.label),
                       ["操作", "头名", "查找正则", "替换模板"])
        XCTAssertEqual(header.operationFields[2].value, "2022 (.*)")
        XCTAssertEqual(header.operationFields[3].value, "2023 $1")

        let body = preview.previews[3]
        XCTAssertEqual(body.operationFields.map(\.label),
                       ["查找正则 1", "替换文本 1",
                        "查找正则 2", "替换文本 2"])
        XCTAssertEqual(body.operationFields[0].value, "\"vip\":false")
        XCTAssertEqual(body.operationFields[3].value, "\"level\":9")
        XCTAssertFalse(body.raw.isEmpty)
    }

    func testModuleRewritePreviewIssuesSurfaced() {
        let preview = ModuleImporter.rewritePreview("""
        [Header Rewrite]
        http-response ^https://example\\.com/ header-replace-regex Date only-find
        """)
        XCTAssertTrue(preview.previews.isEmpty)
        XCTAssertEqual(preview.issues.count, 1)
        XCTAssertTrue(preview.issues[0].contains(
            "header-replace-regex"))
    }
}
