import Foundation

/// MITM 脚本钩子适配层：把 Core 的 ScriptEngine 接到 MITMScriptHook。
/// 头字段在 [(name,value)]（MITM，保留顺序/重复）与 [String:String]
/// （脚本 API）之间转换；同名头在脚本侧只保留最后一个（Surge 脚本
/// $request.headers 本就是字典语义），回写时以脚本字典为准整体替换。
final class ScriptHookAdapter: MITMScriptHook, @unchecked Sendable {
    let engine: ScriptEngine
    /// 脚本错误随请求高频出现时限流，防日志落盘放大。
    private let rateLogger = RateLimitedLogger()

    /// ruleEngine 必须注入：脚本 $surge.setOutboundMode /
    /// setSelectGroupPolicy / 临时规则等经它作用到运行中
    /// 引擎，旧实现未注入时这些 API 静默无效。
    init(profile: Profile, ruleEngine: RuleEngine? = nil) {
        engine = ScriptEngine(profile: profile)
        engine.ruleEngine = ruleEngine
    }

    func mitmHasRequestScripts(url: String) -> Bool {
        !engine.matchingScripts(type: "http-request", url: url).isEmpty
    }

    func mitmHasResponseScripts(url: String) -> Bool {
        !engine.matchingScripts(type: "http-response", url: url).isEmpty
    }

    func mitmWantsRequestBody(url: String) -> Bool {
        engine.needsRequestBody(url: url)
    }

    func mitmWantsResponseBody(url: String, statusCode: Int) -> Bool {
        engine.needsResponseBody(url: url)
    }

    func mitmProcessRequest(_ message: MITMHTTPMessage) async throws -> MITMScriptAction {
        let request = ScriptHTTPRequest(url: message.url,
                                        method: message.method ?? "GET",
                                        headers: Self.dict(message.headers),
                                        body: message.body)
        let result = await engine.processRequest(request)
        for e in result.errors {
            rateLogger.log(category: "script-error", level: .warn,
                           orbitCategory: .script, "脚本：\(e)")
        }
        for note in result.notes {
            OrbitLog.info(.script, "debug notes：\(note)")
        }
        if result.terminate {
            return .abort("$done({abort:true}) 或请求体超过 max-size")
        }
        if let short = result.shortCircuitResponse {
            return .respond(MITMHTTPMessage(url: message.url,
                                            statusCode: short.status,
                                            headers: Self.list(short.headers),
                                            body: short.body))
        }
        var out = message
        out.url = result.request.url
        out.method = result.request.method
        out.headers = Self.list(result.request.headers)
        out.body = result.request.body
        return .proceed(out)
    }

    func mitmProcessResponse(_ message: MITMHTTPMessage) async throws -> MITMScriptAction {
        // http-response 脚本需要原始请求上下文；MITM 消息只带 URL，
        // 以 GET 占位（脚本读 $request.method 时可能不准，已知限制）。
        let request = ScriptHTTPRequest(url: message.url, method: "GET")
        let response = ScriptHTTPResponse(status: message.statusCode ?? 200,
                                          headers: Self.dict(message.headers),
                                          body: message.body)
        let result = await engine.processResponse(response, request: request)
        for e in result.errors {
            rateLogger.log(category: "script-error", level: .warn,
                           orbitCategory: .script, "脚本：\(e)")
        }
        for note in result.notes {
            OrbitLog.info(.script, "debug notes：\(note)")
        }
        if result.terminate {
            return .abort("$done({abort:true})")
        }
        var out = message
        out.statusCode = result.response.status
        out.headers = Self.list(result.response.headers)
        out.body = result.response.body
        return .proceed(out)
    }

    private static func dict(_ headers: [(name: String, value: String)]) -> [String: String] {
        var d: [String: String] = [:]
        for h in headers { d[h.name] = h.value }
        return d
    }

    private static func list(_ headers: [String: String]) -> [(name: String, value: String)] {
        headers.sorted { $0.key < $1.key }.map { (name: $0.key, value: $0.value) }
    }
}
