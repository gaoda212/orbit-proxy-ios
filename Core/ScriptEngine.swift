import Foundation
import JavaScriptCore
import UserNotifications

// MARK: - 与 LocalProxyServer / MITM 对接的数据结构
//
// 接线方式（协调者负责，本文件只定义接口）：
// - MITM 解密出明文 HTTP 请求后，构造 ScriptHTTPRequest 调
//   `engine.processRequest(_:)`；result.shortCircuitResponse 非空时直接用它
//   回客户端、不再发上游；否则用 result.request（可能已被脚本改写）发上游。
// - 拿到上游响应后构造 ScriptHTTPResponse 调
//   `engine.processResponse(_:request:)`，用 result.response 回客户端。
// - 是否需要缓冲 body：先问 `needsRequestBody(url:)` / `needsResponseBody(url:)`，
//   只有命中的脚本声明 requires-body=true 时才需要把 body 读全再传进来；
//   不传 body 时脚本里 $request.body / $response.body 为 undefined。
// - Tunnel 启动时调 `prefetchScripts()` 把远程脚本下到 App Group 缓存，
//   热路径只读缓存（见 ScriptStore.source），无缓存的脚本跳过并记入 errors。

/// 传给 http-request / http-response 脚本的请求快照。
public struct ScriptHTTPRequest: Equatable, Sendable {
    public var url: String
    public var method: String
    public var headers: [String: String]
    /// 请求体。仅当命中脚本 requires-body=true 且接线方已缓冲时才有值。
    public var body: Data?

    public init(url: String, method: String = "GET",
                headers: [String: String] = [:], body: Data? = nil) {
        self.url = url; self.method = method
        self.headers = headers; self.body = body
    }
}

/// 传给 http-response 脚本（或脚本短路返回）的响应快照。
public struct ScriptHTTPResponse: Equatable, Sendable {
    public var status: Int
    public var headers: [String: String]
    public var body: Data?

    public init(status: Int, headers: [String: String] = [:], body: Data? = nil) {
        self.status = status; self.headers = headers; self.body = body
    }
}

/// processRequest 的结果：改写后的请求，或脚本短路的响应。
public struct ScriptRequestResult: Sendable {
    /// 改写后的请求（无脚本命中/全部放行时与入参相同）。
    public var request: ScriptHTTPRequest
    /// 非空表示某脚本 $done({response:{...}}) 短路：直接回此响应，不发上游。
    public var shortCircuitResponse: ScriptHTTPResponse?
    /// 实际执行过的脚本名（按配置顺序）。
    public var matchedScripts: [String]
    /// 跳过/失败原因（无缓存、超时、JS 异常等）；失败一律放行原请求。
    public var errors: [String]

    public init(request: ScriptHTTPRequest,
                shortCircuitResponse: ScriptHTTPResponse? = nil,
                matchedScripts: [String] = [], errors: [String] = []) {
        self.request = request
        self.shortCircuitResponse = shortCircuitResponse
        self.matchedScripts = matchedScripts
        self.errors = errors
    }
}

/// processResponse 的结果：改写后的响应。
public struct ScriptResponseResult: Sendable {
    public var response: ScriptHTTPResponse
    public var matchedScripts: [String]
    public var errors: [String]

    public init(response: ScriptHTTPResponse,
                matchedScripts: [String] = [], errors: [String] = []) {
        self.response = response
        self.matchedScripts = matchedScripts
        self.errors = errors
    }
}

/// cron / generic 脚本单次运行结果。
public struct ScriptRunResult: Sendable {
    public var scriptName: String
    /// console.log 等收集到的日志行。
    public var logs: [String]
    /// $done(...) 参数的字符串描述（无参数时为 nil）。
    public var doneValue: String?
    /// 失败原因（无源码、JS 异常、未调用 $done 等）；成功为 nil。
    public var error: String?
    public var timedOut: Bool

    public init(scriptName: String, logs: [String] = [],
                doneValue: String? = nil, error: String? = nil,
                timedOut: Bool = false) {
        self.scriptName = scriptName; self.logs = logs
        self.doneValue = doneValue; self.error = error; self.timedOut = timedOut
    }
}

// MARK: - 脚本引擎

/// JavaScriptCore 脚本引擎，兼容 Surge 脚本 API 的常用子集：
/// $request / $response / $done / $httpClient.get|post|put|delete|head /
/// $notification.post / $persistentStore.read|write / console.log /
/// $argument / $script / setTimeout / clearTimeout。
///
/// 执行模型与限制（重要）：
/// - 所有脚本在一条串行队列上执行（JSContext 非线程安全，且保证
///   $persistentStore 等共享状态不并发）；每次运行新建 JSContext，互不污染。
/// - 超时保护是「看门狗 + 回调超时」：超过时限（脚本选项 timeout 秒，
///   默认 defaultTimeout）调用方立即拿到放行结果。但 JavaScriptCore 公开
///   API 没有硬中断：若脚本陷入死循环（while(true){}），evaluateScript
///   无法被强制杀死，会一直占用串行队列与 CPU，后续脚本只能逐个超时放行，
///   直至扩展被系统因资源超限杀掉。脚本来源需可信。
/// - body 只支持 UTF-8 文本：非 UTF-8 的 body 不注入（$request.body 为
///   undefined 并记日志），$done 回写的 body 按 UTF-8 编码。二进制改写不支持。
/// - $notification.post 在 Tunnel 扩展内只能发本地通知，且需用户已在主 App
///   授权通知权限（扩展内无法弹授权框）；未授权时仅记日志。
/// - $httpClient 走 URLSession 直连（不经本 App 代理规则），响应体按
///   UTF-8 文本回传，上限 maxHTTPClientBytes。
public final class ScriptEngine: @unchecked Sendable {

    /// 未写 timeout 选项时的默认脚本时限（秒）。含 $httpClient 的脚本
    /// 需要等网络往返，故默认给 10 秒；纯改写脚本建议在配置里写小 timeout。
    public static let defaultTimeout: TimeInterval = 10
    /// $httpClient 响应体上限（字节），超限回调 error。
    public static let maxHTTPClientBytes = 8 * 1024 * 1024

    /// 脚本日志出口（console.log / 引擎警告）。在脚本队列或任意线程调用，
    /// 实现方需自行保证线程安全。默认走 NSLog。
    public var logHandler: (String) -> Void = { NSLog("[SurgeClone][Script] \($0)") }

    private let queue = DispatchQueue(label: "surgeclone.scriptengine")
    private let lock = NSLock()
    private var profile: Profile
    private var regexCache: [String: NSRegularExpression?] = [:]

    public init(profile: Profile) {
        self.profile = profile
    }

    /// 配置变更时更新（正在执行的脚本不受影响，下一个请求起生效）。
    public func update(profile: Profile) {
        lock.lock(); defer { lock.unlock() }
        self.profile = profile
    }

    private func currentProfile() -> Profile {
        lock.lock(); defer { lock.unlock() }
        return profile
    }

    /// 启动预取：下载过期/缺失的远程脚本到缓存。返回错误列表。
    @discardableResult
    public func prefetchScripts(force: Bool = false) async -> [String] {
        await ScriptStore.refresh(profile: currentProfile(), force: force)
    }

    // MARK: pattern 匹配

    /// pattern 是否命中 URL：pattern 为正则，在完整 URL 字符串上搜索
    /// （与 Surge 一致，不要求全串匹配）。正则非法返回 false。
    public static func patternMatches(pattern: String, url: String) -> Bool {
        guard let regex = try? NSRegularExpression(pattern: pattern) else {
            return false
        }
        let range = NSRange(url.startIndex..., in: url)
        return regex.firstMatch(in: url, range: range) != nil
    }

    private func compiledRegex(_ pattern: String) -> NSRegularExpression? {
        lock.lock(); defer { lock.unlock() }
        if let cached = regexCache[pattern] { return cached }
        let compiled = try? NSRegularExpression(pattern: pattern)
        regexCache[pattern] = compiled
        return compiled
    }

    /// 指定类型（http-request / http-response）且 pattern 命中 URL 的脚本，
    /// 按配置顺序。pattern 缺失或正则非法的脚本不命中。
    public func matchingScripts(type: String, url: String) -> [ScriptRule] {
        currentProfile().scripts.filter { rule in
            guard rule.type.lowercased() == type else { return false }
            guard let pattern = rule.pattern, !pattern.isEmpty,
                  let regex = compiledRegex(pattern) else { return false }
            return regex.firstMatch(in: url,
                                    range: NSRange(url.startIndex..., in: url)) != nil
        }
    }

    /// 是否有命中的 http-request 脚本需要请求体（接线方据此决定是否缓冲 body）。
    public func needsRequestBody(url: String) -> Bool {
        matchingScripts(type: "http-request", url: url).contains { $0.requiresBody }
    }

    /// 是否有命中的 http-response 脚本需要响应体。
    public func needsResponseBody(url: String) -> Bool {
        matchingScripts(type: "http-response", url: url).contains { $0.requiresBody }
    }

    // MARK: http-request / http-response 链

    /// 依次执行命中的 http-request 脚本：$done({}) 放行，
    /// $done({url,method,headers,body}) 改写后继续下一脚本，
    /// $done({response:{status,headers,body}}) 短路并停止链。
    /// 任一脚本失败/超时：记入 errors 并以当前请求继续（放行语义）。
    public func processRequest(_ request: ScriptHTTPRequest) async -> ScriptRequestResult {
        var current = request
        var matched: [String] = []
        var errors: [String] = []
        for rule in matchingScripts(type: "http-request", url: current.url) {
            guard let source = ScriptStore.source(for: rule) else {
                errors.append("脚本 \(rule.name) 无可用源码（远程未缓存或本地文件不存在），已跳过")
                continue
            }
            matched.append(rule.name)
            let outcome = await run(rule: rule, source: source,
                                    request: current, response: nil)
            if let error = outcome.error {
                errors.append("脚本 \(rule.name)：\(error)")
                continue
            }
            guard let payload = outcome.payload else { continue }
            if let shortCircuit = payload.response {
                return ScriptRequestResult(request: current,
                                           shortCircuitResponse: shortCircuit,
                                           matchedScripts: matched, errors: errors)
            }
            if let url = payload.url { current.url = url }
            if let method = payload.method { current.method = method }
            if let headers = payload.headers { current.headers = headers }
            if let body = payload.body { current.body = Data(body.utf8) }
        }
        return ScriptRequestResult(request: current, matchedScripts: matched,
                                   errors: errors)
    }

    /// 依次执行命中的 http-response 脚本：$done({}) 放行，
    /// $done({status,headers,body}) 或 $done({response:{...}}) 改写响应。
    /// request 为对应请求的快照（脚本里 $request 可用，body 按 requires-body 注入）。
    public func processResponse(_ response: ScriptHTTPResponse,
                                request: ScriptHTTPRequest) async -> ScriptResponseResult {
        var current = response
        var matched: [String] = []
        var errors: [String] = []
        for rule in matchingScripts(type: "http-response", url: request.url) {
            guard let source = ScriptStore.source(for: rule) else {
                errors.append("脚本 \(rule.name) 无可用源码（远程未缓存或本地文件不存在），已跳过")
                continue
            }
            matched.append(rule.name)
            let outcome = await run(rule: rule, source: source,
                                    request: request, response: current)
            if let error = outcome.error {
                errors.append("脚本 \(rule.name)：\(error)")
                continue
            }
            guard let payload = outcome.payload else { continue }
            if let replacement = payload.response {
                current = replacement
                continue
            }
            if let status = payload.status { current.status = status }
            if let headers = payload.headers { current.headers = headers }
            if let body = payload.body { current.body = Data(body.utf8) }
        }
        return ScriptResponseResult(response: current, matchedScripts: matched,
                                    errors: errors)
    }

    // MARK: cron / generic

    /// 运行一个 cron 或 generic 脚本：先 ensureSource（远程过期则下载），
    /// 无 $request/$response 注入。手动运行 generic 与定时 cron 共用此入口。
    public func runStandalone(rule: ScriptRule) async -> ScriptRunResult {
        guard let source = await ScriptStore.ensureSource(for: rule) else {
            return ScriptRunResult(
                scriptName: rule.name,
                error: "无可用源码（远程下载失败且无缓存，或本地文件不存在）")
        }
        let outcome = await run(rule: rule, source: source,
                                request: nil, response: nil)
        return ScriptRunResult(scriptName: rule.name, logs: outcome.logs,
                               doneValue: outcome.payload?.rawDescription,
                               error: outcome.error, timedOut: outcome.timedOut)
    }

    // MARK: - 单次运行

    /// $done 参数解析结果（在 JS 队列上从 JSValue 转成 Swift 值）。
    private struct DonePayload {
        var url: String?
        var method: String?
        var headers: [String: String]?
        var body: String?
        var status: Int?
        var response: ScriptHTTPResponse?
        var rawDescription: String?
    }

    private struct RunOutcome {
        var payload: DonePayload?
        var logs: [String] = []
        var error: String?
        var timedOut = false
    }

    /// 单次运行状态：跨 JS 队列 / 看门狗 / 网络回调共享，全部经锁访问。
    private final class RunState: @unchecked Sendable {
        let lock = NSLock()
        var continuation: CheckedContinuation<RunOutcome, Never>?
        var finished = false
        var jsExecuting = false          // evaluateScript 或回调执行中
        var pendingAsync = 0             // 未完成的 $httpClient / setTimeout
        var pendingFinish: RunOutcome?   // JS 执行中 $done/异常，待执行完再恢复
        var logs: [String] = []
        var context: JSContext?          // 持有至运行结束，防回调 JSValue 被回收
        var pendingCallbacks: [Int: JSValue] = [:]
        var nextCallbackID = 0
        var watchdog: DispatchWorkItem?

        /// 结束运行并恢复调用方。JS 尚在执行且非强制时先挂起，
        /// 等 evaluateScript/回调返回后由 finishAfterJSExecution 落地，
        /// 避免 $done 之后的代码与调用方并发。重复调用忽略（只认第一次）。
        func finish(_ outcome: RunOutcome, force: Bool = false) {
            lock.lock()
            if finished { lock.unlock(); return }
            if jsExecuting && !force {
                if pendingFinish == nil { pendingFinish = outcome }
                lock.unlock()
                return
            }
            finished = true
            let continuation = self.continuation
            self.continuation = nil
            let watchdog = self.watchdog
            var outcome = outcome
            outcome.logs = logs
            lock.unlock()
            watchdog?.cancel()
            continuation?.resume(returning: outcome)
        }

        /// JS 执行段结束时调用：落地挂起的结束，或在无待办异步时
        /// 以「未调用 $done」结束（避免干等满超时拖慢代理）。
        func finishAfterJSExecution() {
            lock.lock()
            jsExecuting = false
            let pending = pendingFinish
            let idle = pendingAsync == 0 && !finished
            lock.unlock()
            if let pending {
                finish(pending)
            } else if idle {
                finish(RunOutcome(error: "脚本结束但未调用 $done，已放行"))
            }
        }

        func appendLog(_ line: String) {
            lock.lock(); logs.append(line); lock.unlock()
        }

        var isFinished: Bool {
            lock.lock(); defer { lock.unlock() }
            return finished
        }
    }

    private func timeout(for rule: ScriptRule) -> TimeInterval {
        if let raw = rule.options["timeout"], let v = TimeInterval(raw), v > 0 {
            return min(max(v, 0.1), 120)
        }
        return Self.defaultTimeout
    }

    private func run(rule: ScriptRule, source: String,
                     request: ScriptHTTPRequest?,
                     response: ScriptHTTPResponse?) async -> RunOutcome {
        let state = RunState()
        let limit = timeout(for: rule)
        return await withCheckedContinuation { continuation in
            state.lock.lock()
            state.continuation = continuation
            state.lock.unlock()
            // 看门狗在独立队列：JS 死循环占住串行队列时也能按时放行调用方。
            // 但它杀不掉 JS 本身（见类注释限制）。
            let watchdog = DispatchWorkItem { [weak state] in
                state?.finish(RunOutcome(error: "脚本超时（\(limit)s），已放行",
                                         timedOut: true), force: true)
            }
            state.lock.lock()
            state.watchdog = watchdog
            state.lock.unlock()
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + limit, execute: watchdog)
            queue.async { [weak self] in
                guard let self else {
                    state.finish(RunOutcome(error: "引擎已释放，已放行"), force: true)
                    return
                }
                self.execute(rule: rule, source: source, request: request,
                             response: response, state: state)
            }
        }
    }

    /// 在串行队列上建 JSContext、注入 API、执行源码。
    private func execute(rule: ScriptRule, source: String,
                         request: ScriptHTTPRequest?,
                         response: ScriptHTTPResponse?,
                         state: RunState) {
        guard !state.isFinished else { return }
        guard let context = JSContext() else {
            state.finish(RunOutcome(error: "JSContext 创建失败，已放行"), force: true)
            return
        }
        state.lock.lock()
        state.context = context
        state.jsExecuting = true
        state.lock.unlock()

        context.name = "SurgeClone-\(rule.name)"
        context.exceptionHandler = { [weak state] _, exception in
            let message = exception?.toString() ?? "未知 JS 异常"
            state?.finish(RunOutcome(error: "JS 异常：\(message)，已放行"))
        }
        injectAPI(into: context, rule: rule, request: request,
                  response: response, state: state)
        context.evaluateScript(source, withSourceURL: URL(string: "script://\(rule.name)"))
        state.finishAfterJSExecution()
    }

    // MARK: API 注入

    private func injectAPI(into context: JSContext, rule: ScriptRule,
                           request: ScriptHTTPRequest?,
                           response: ScriptHTTPResponse?,
                           state: RunState) {
        // $argument：配置 argument=... 原样字符串，未写为空串（与 Surge 一致）。
        context.setObject(rule.options["argument"] ?? "",
                          forKeyedSubscript: "$argument" as NSString)
        // $script：脚本元信息（Surge 有同名对象，字段取常用子集）。
        context.setObject(["name": rule.name, "type": rule.type],
                          forKeyedSubscript: "$script" as NSString)

        if let request {
            context.setObject(requestDictionary(request, rule: rule, state: state),
                              forKeyedSubscript: "$request" as NSString)
        }
        if let response {
            context.setObject(responseDictionary(response, rule: rule, state: state),
                              forKeyedSubscript: "$response" as NSString)
        }

        // $done(result)
        let doneBlock: @convention(block) (JSValue?) -> Void = { [weak state] value in
            state?.finish(RunOutcome(payload: Self.parseDone(value)))
        }
        context.setObject(doneBlock, forKeyedSubscript: "$done" as NSString)

        // console.log / error / warn
        if let console = JSValue(newObjectIn: context) {
            for level in ["log", "error", "warn", "info"] {
                let block: @convention(block) () -> Void = { [weak self, weak state] in
                    let args = (JSContext.currentArguments() as? [JSValue]) ?? []
                    let line = args.map { $0.toString() ?? "undefined" }
                        .joined(separator: " ")
                    state?.appendLog(line)
                    self?.logHandler("[\(rule.name)] \(line)")
                }
                console.setObject(block, forKeyedSubscript: level as NSString)
            }
            context.setObject(console, forKeyedSubscript: "console" as NSString)
        }

        injectHTTPClient(into: context, rule: rule, state: state)
        injectNotification(into: context, rule: rule, state: state)
        injectPersistentStore(into: context, rule: rule)
        injectTimers(into: context, state: state)
    }

    /// $request 字典。requires-body=false 或超 max-body-size 时不带 body 键
    /// （JS 里为 undefined，与 Surge 一致）；body 非 UTF-8 亦不带并记日志。
    private func requestDictionary(_ request: ScriptHTTPRequest,
                                   rule: ScriptRule,
                                   state: RunState) -> [String: Any] {
        var dict: [String: Any] = ["url": request.url, "method": request.method,
                                   "headers": request.headers]
        if let body = injectableBody(request.body, rule: rule, state: state,
                                     label: "请求") {
            dict["body"] = body
        }
        return dict
    }

    private func responseDictionary(_ response: ScriptHTTPResponse,
                                    rule: ScriptRule,
                                    state: RunState) -> [String: Any] {
        var dict: [String: Any] = ["status": response.status,
                                   "headers": response.headers]
        if let body = injectableBody(response.body, rule: rule, state: state,
                                     label: "响应") {
            dict["body"] = body
        }
        return dict
    }

    private func injectableBody(_ body: Data?, rule: ScriptRule,
                                state: RunState, label: String) -> String? {
        guard rule.requiresBody, let body else { return nil }
        if let raw = rule.options["max-body-size"], let limit = Int(raw),
           limit > 0, body.count > limit {
            let line = "\(label)体 \(body.count) 字节超过 max-body-size=\(limit)，未注入 body"
            state.appendLog(line)
            logHandler("[\(rule.name)] \(line)")
            return nil
        }
        guard let text = String(data: body, encoding: .utf8) else {
            let line = "\(label)体不是 UTF-8 文本，未注入 body（二进制改写不支持）"
            state.appendLog(line)
            logHandler("[\(rule.name)] \(line)")
            return nil
        }
        return text
    }

    /// 解析 $done 参数：undefined/null/{} 放行；{response:{...}} 短路；
    /// {url,method,headers,body,status} 改写。headers 整体替换（Surge 语义）。
    private static func parseDone(_ value: JSValue?) -> DonePayload {
        var payload = DonePayload()
        guard let value, !value.isUndefined, !value.isNull else { return payload }
        payload.rawDescription = value.toString()
        guard value.isObject,
              let dict = value.toDictionary() as? [String: Any] else {
            return payload
        }
        if let resp = dict["response"] as? [String: Any] {
            payload.response = ScriptHTTPResponse(
                status: intValue(resp["status"]) ?? 200,
                headers: stringDictionary(resp["headers"]),
                body: (resp["body"] as? String).map { Data($0.utf8) })
        }
        payload.url = dict["url"] as? String
        payload.method = dict["method"] as? String
        if dict["headers"] != nil {
            payload.headers = stringDictionary(dict["headers"])
        }
        payload.body = dict["body"] as? String
        payload.status = intValue(dict["status"])
        return payload
    }

    private static func intValue(_ value: Any?) -> Int? {
        if let n = value as? NSNumber { return n.intValue }
        if let s = value as? String { return Int(s) }
        return nil
    }

    private static func stringDictionary(_ value: Any?) -> [String: String] {
        guard let dict = value as? [String: Any] else { return [:] }
        var out: [String: String] = [:]
        for (key, v) in dict {
            if let s = v as? String { out[key] = s }
            else if let n = v as? NSNumber { out[key] = n.stringValue }
        }
        return out
    }

    // MARK: $httpClient

    /// $httpClient.get/post/put/delete/head(options, callback)
    /// options：URL 字符串，或 {url, headers, body, timeout}；
    /// callback(error, response, data)：成功 error=null，
    /// response={status, headers}，data 为 UTF-8 文本。
    /// 直连网络、不经代理规则；回调回到脚本串行队列执行。
    private func injectHTTPClient(into context: JSContext, rule: ScriptRule,
                                  state: RunState) {
        guard let client = JSValue(newObjectIn: context) else { return }
        for method in ["get", "post", "put", "delete", "head"] {
            let block: @convention(block) (JSValue?, JSValue?) -> Void = {
                [weak self, weak state] options, callback in
                guard let self, let state, let callback, callback.isObject else {
                    return
                }
                self.performHTTP(method: method.uppercased(), options: options,
                                 callback: callback, state: state)
            }
            client.setObject(block, forKeyedSubscript: method as NSString)
        }
        context.setObject(client, forKeyedSubscript: "$httpClient" as NSString)
    }

    /// 在脚本队列上调用（由 $httpClient block 触发）。
    private func performHTTP(method: String, options: JSValue?,
                             callback: JSValue, state: RunState) {
        var urlString: String?
        var headers: [String: String] = [:]
        var body: String?
        var timeout: TimeInterval = 30
        if let options, options.isString {
            urlString = options.toString()
        } else if let dict = options?.toDictionary() as? [String: Any] {
            urlString = dict["url"] as? String
            headers = Self.stringDictionary(dict["headers"])
            body = dict["body"] as? String
            if let t = (dict["timeout"] as? NSNumber)?.doubleValue, t > 0 {
                timeout = min(t, 120)
            }
        }

        state.lock.lock()
        state.pendingAsync += 1
        state.nextCallbackID += 1
        let callbackID = state.nextCallbackID
        state.pendingCallbacks[callbackID] = callback   // 防 JSValue 被回收
        state.lock.unlock()

        // 回调统一回到串行队列执行 JS，并做待办计数收尾。
        let deliver: (String?, [String: Any]?, String?) -> Void = {
            [weak self, weak state] error, response, data in
            guard let self, let state else { return }
            self.queue.async {
                state.lock.lock()
                let cb = state.pendingCallbacks.removeValue(forKey: callbackID)
                state.pendingAsync -= 1
                state.jsExecuting = true
                state.lock.unlock()
                if !state.isFinished, let cb {
                    cb.call(withArguments: [error ?? NSNull(),
                                            response ?? NSNull(),
                                            data ?? NSNull()])
                }
                state.finishAfterJSExecution()
            }
        }

        guard let urlString, let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            deliver("无效的 URL（仅支持 http/https）", nil, nil)
            return
        }
        var request = URLRequest(url: url, timeoutInterval: timeout)
        request.httpMethod = method
        for (key, value) in headers { request.setValue(value, forHTTPHeaderField: key) }
        if let body, method != "GET", method != "HEAD" {
            request.httpBody = Data(body.utf8)
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        let session = URLSession(configuration: config)
        let task = session.dataTask(with: request) { data, response, error in
            defer { session.finishTasksAndInvalidate() }
            if let error {
                deliver(error.localizedDescription, nil, nil)
                return
            }
            guard let http = response as? HTTPURLResponse else {
                deliver("无 HTTP 响应", nil, nil)
                return
            }
            let data = data ?? Data()
            guard data.count <= Self.maxHTTPClientBytes else {
                deliver("响应超过 \(Self.maxHTTPClientBytes / 1024 / 1024)MB 上限",
                        nil, nil)
                return
            }
            var responseHeaders: [String: String] = [:]
            for (key, value) in http.allHeaderFields {
                responseHeaders[String(describing: key)] = String(describing: value)
            }
            deliver(nil,
                    ["status": http.statusCode, "headers": responseHeaders],
                    String(decoding: data, as: UTF8.self))
        }
        task.resume()
    }

    // MARK: $notification

    /// $notification.post(title, subtitle, body)，亦接受单对象
    /// {title, subtitle, body}。发本地通知；限制：需用户已在主 App 授权，
    /// Tunnel 扩展内无法请求授权，未授权时通知被系统丢弃、仅留日志。
    private func injectNotification(into context: JSContext, rule: ScriptRule,
                                    state: RunState) {
        guard let notification = JSValue(newObjectIn: context) else { return }
        let block: @convention(block) () -> Void = { [weak self, weak state] in
            let args = (JSContext.currentArguments() as? [JSValue]) ?? []
            var title = "", subtitle = "", body = ""
            if let first = args.first, first.isObject,
               let dict = first.toDictionary() as? [String: Any] {
                title = dict["title"] as? String ?? ""
                subtitle = dict["subtitle"] as? String ?? ""
                body = dict["body"] as? String ?? ""
            } else {
                title = args.indices.contains(0) ? (args[0].toString() ?? "") : ""
                subtitle = args.indices.contains(1) ? (args[1].toString() ?? "") : ""
                body = args.indices.contains(2) ? (args[2].toString() ?? "") : ""
            }
            let line = "通知：\(title) \(subtitle) \(body)"
                .trimmingCharacters(in: .whitespaces)
            state?.appendLog(line)
            self?.logHandler("[\(rule.name)] \(line)")
            let content = UNMutableNotificationContent()
            content.title = title.isEmpty ? rule.name : title
            content.subtitle = subtitle
            content.body = body
            content.sound = .default
            let request = UNNotificationRequest(
                identifier: "surgeclone.script.\(UUID().uuidString)",
                content: content, trigger: nil)
            UNUserNotificationCenter.current().add(request) { [weak self] error in
                if let error {
                    self?.logHandler("[\(rule.name)] 通知发送失败：\(error.localizedDescription)"
                                     + "（可能未在主 App 授权通知权限）")
                }
            }
        }
        notification.setObject(block, forKeyedSubscript: "post" as NSString)
        context.setObject(notification, forKeyedSubscript: "$notification" as NSString)
    }

    // MARK: $persistentStore

    /// $persistentStore.read(key) / write(value, key) / write(null, key) 删除。
    /// 存 App Group UserDefaults（键加前缀隔离），App 与 Tunnel 共享。
    /// 只有字符串能原样往返；数字/布尔存其字符串形式，对象存 toString 结果，
    /// 脚本惯例是自己 JSON.stringify 后存字符串。read() 无参返回全部键值。
    private func injectPersistentStore(into context: JSContext, rule: ScriptRule) {
        guard let store = JSValue(newObjectIn: context) else { return }
        let prefix = "scriptStore."
        let readBlock: @convention(block) (String?) -> Any? = { key in
            let defaults = UserDefaults(suiteName: SharedConfig.appGroup)
            guard let key, !key.isEmpty else {
                var all: [String: String] = [:]
                for (k, v) in defaults?.dictionaryRepresentation() ?? [:]
                where k.hasPrefix(prefix) {
                    if let s = v as? String {
                        all[String(k.dropFirst(prefix.count))] = s
                    }
                }
                return all
            }
            return defaults?.string(forKey: prefix + key) ?? NSNull()
        }
        let writeBlock: @convention(block) (JSValue?, String?) -> Bool = { value, key in
            guard let key, !key.isEmpty else { return false }
            let defaults = UserDefaults(suiteName: SharedConfig.appGroup)
            guard let defaults else { return false }
            if let value, !value.isNull, !value.isUndefined {
                defaults.set(value.toString() ?? "", forKey: prefix + key)
            } else {
                defaults.removeObject(forKey: prefix + key)
            }
            return true
        }
        store.setObject(readBlock, forKeyedSubscript: "read" as NSString)
        store.setObject(writeBlock, forKeyedSubscript: "write" as NSString)
        context.setObject(store, forKeyedSubscript: "$persistentStore" as NSString)
    }

    // MARK: setTimeout / clearTimeout

    /// Surge 脚本常用 setTimeout 做延迟 $done。回调回到串行队列执行；
    /// 脚本已超时结束时回调直接丢弃。只支持函数形式，不支持字符串代码。
    private func injectTimers(into context: JSContext, state: RunState) {
        let setBlock: @convention(block) (JSValue?, JSValue?) -> Int = {
            [weak self, weak state] callback, delayValue in
            guard let self, let state, let callback, callback.isObject else {
                return 0
            }
            let rawDelay = delayValue?.toDouble() ?? 0
            let delayMS = rawDelay.isFinite ? rawDelay : 0
            let delay = min(max(delayMS, 0), 3_600_000) / 1000
            state.lock.lock()
            state.pendingAsync += 1
            state.nextCallbackID += 1
            let callbackID = state.nextCallbackID
            state.pendingCallbacks[callbackID] = callback
            state.lock.unlock()
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + delay) { [weak state] in
                    guard let state else { return }
                    self.queue.async {
                        state.lock.lock()
                        let cb = state.pendingCallbacks.removeValue(forKey: callbackID)
                        if cb != nil { state.pendingAsync -= 1 }
                        state.jsExecuting = true
                        state.lock.unlock()
                        // cb 为 nil 表示已被 clearTimeout 取消，计数已在那边扣过。
                        if let cb, !state.isFinished {
                            cb.call(withArguments: [])
                        }
                        state.finishAfterJSExecution()
                    }
                }
            return callbackID
        }
        let clearBlock: @convention(block) (Int) -> Void = { [weak state] id in
            guard let state else { return }
            state.lock.lock()
            if state.pendingCallbacks.removeValue(forKey: id) != nil {
                state.pendingAsync -= 1
            }
            state.lock.unlock()
        }
        context.setObject(setBlock, forKeyedSubscript: "setTimeout" as NSString)
        context.setObject(clearBlock, forKeyedSubscript: "clearTimeout" as NSString)
    }
}
