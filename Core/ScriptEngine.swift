import Foundation
import JavaScriptCore
import UserNotifications
#if canImport(Darwin)
import Darwin
#endif
#if canImport(Compression)
import Compression
#endif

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
    /// type=rule 脚本 $done({matched: true/false}) 的结果。
    public var matched: Bool?
    /// type=dns 脚本 $done({addresses: [...]}) 的结果。
    public var addresses: [String] = []
    /// type=dns 脚本 $done({servers: [...]}) 的结果。
    public var servers: [String] = []
    /// Panel 脚本 $done({title, content, style, icon, icon-color})。
    public var panelTitle: String?
    public var panelContent: String?
    public var panelStyle: String?
    public var panelIcon: String?
    public var panelIconColor: String?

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
/// - 超时保护是「看门狗 + 回调超时」：时限（脚本选项 timeout 秒，
///   默认 defaultTimeout）从脚本真正开始执行时起算，不含在串行队列
///   里的排队时间——排在慢脚本后面不该被误杀。代价：若前一个脚本
///   死循环占住队列，后续脚本会一直排队等待（调用方不超时放行），
///   这是「不含排队」的明确取舍，脚本来源需可信。超过时限调用方
///   立即拿到放行结果。但 JavaScriptCore 公开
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
    public var logHandler: (String) -> Void = { NSLog("[Orbit][Script] \($0)") }

    /// 关联的规则引擎（$surge.setOutboundMode / setSelectGroupPolicy
    /// 即时生效用；SharedConfig 创建引擎时注入，弱引用防循环）。
    public weak var ruleEngine: RuleEngine?

    private let queue = DispatchQueue(label: "orbit.scriptengine")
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
        // RegexSafety：长度上限 + 嵌套量词拒绝 + 输入长度上限，
        // 防灾难回溯卡死脚本队列（NSRegularExpression 无超时 API）。
        guard let regex = RegexSafety.compile(pattern) else {
            return false
        }
        return RegexSafety.matches(regex, in: url) != nil
    }

    private func compiledRegex(_ pattern: String) -> NSRegularExpression? {
        lock.lock(); defer { lock.unlock() }
        if let cached = regexCache[pattern] { return cached }
        let compiled = RegexSafety.compile(pattern)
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
            return RegexSafety.matches(regex, in: url) != nil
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
            if let body = payload.bodyData { current.body = body }
            else if let body = payload.body { current.body = Data(body.utf8) }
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
            if let body = payload.bodyData { current.body = body }
            else if let body = payload.body { current.body = Data(body.utf8) }
        }
        return ScriptResponseResult(response: current, matchedScripts: matched,
                                    errors: errors)
    }

    // MARK: cron / generic

    /// 运行一个 cron 或 generic 脚本：先 ensureSource（远程过期则下载），
    /// 无 $request/$response 注入。手动运行 generic 与定时 cron 共用此入口。
    public func runStandalone(rule: ScriptRule) async -> ScriptRunResult {
        await runStandalone(rule: rule, trigger: nil, input: nil)
    }

    /// 带 $trigger / $input 的独立运行（Panel、event、手动触发）。
    public func runStandalone(rule: ScriptRule, trigger: String?,
                              input: [String: Any]?) async -> ScriptRunResult {
        guard let source = await ScriptStore.ensureSource(for: rule) else {
            return ScriptRunResult(
                scriptName: rule.name,
                error: "无可用源码（远程下载失败且无缓存，或本地文件不存在）")
        }
        var globals: [String: Any] = [:]
        if let trigger { globals["$trigger"] = trigger }
        if let input { globals["$input"] = input }
        if rule.type.lowercased() == "cron",
           let cron = rule.cronExpression {
            globals["$cronexp"] = cron
        }
        if rule.type.lowercased() == "event" {
            globals["$event"] = [
                "name": rule.options["event-name"] ?? rule.name,
            ]
        }
        let outcome = await run(rule: rule, source: source,
                                request: nil, response: nil,
                                globals: globals)
        return makeRunResult(rule: rule, outcome: outcome)
    }

    /// Panel 脚本运行：$input = {purpose: "panel", panelName}，
    /// $done({title, content, style, icon, icon-color})。
    public func runPanel(rule: ScriptRule, panelName: String,
                         trigger: String = "button") async -> ScriptRunResult {
        await runStandalone(
            rule: rule, trigger: trigger,
            input: ["purpose": "panel", "panelName": panelName])
    }

    /// type=rule 脚本求值：$request 含 host/port/protocol/source 等，
    /// $done({matched: true/false})；也兼容 $done(true/false)。
    /// 失败/超时/无源码一律不命中（放行到下一条规则）。
    public func runRuleScript(name: String,
                              request: RuleScriptRequest) async -> Bool {
        guard let rule = currentProfile().scripts.first(where: {
            $0.name == name && $0.type.lowercased() == "rule"
        }), let source = ScriptStore.source(for: rule) else {
            return false
        }
        var dict: [String: Any] = [
            "host": request.host,
            "hostname": request.host,
            "url": request.context.url ?? "",
            "userAgent": request.context.userAgent ?? "",
            "protocol": request.context.protocolName ?? "",
            "sourceIP": request.context.sourceIP ?? "",
        ]
        if let port = request.port { dict["port"] = port }
        if let sourcePort = request.context.sourcePort {
            dict["sourcePort"] = sourcePort
        }
        if let inboundPort = request.context.inboundPort {
            dict["inPort"] = inboundPort
        }
        let outcome = await run(rule: rule, source: source,
                                request: nil, response: nil,
                                globals: ["$request": dict])
        if outcome.error != nil { return false }
        return outcome.payload?.matched ?? false
    }

    /// SCRIPT 规则同步求值（RuleEngine 同步接口用）：阻塞调用线程
    /// 等脚本完成，上限取脚本 timeout 与 5 秒较小者。脚本在串行
    /// 队列执行；调用方不得是脚本队列本身（规则路径不是）。
    public func evaluateRuleScriptSync(name: String,
                                       request: RuleScriptRequest) -> Bool {
        let semaphore = DispatchSemaphore(value: 0)
        let box = BoolBox()
        Task {
            box.value = await runRuleScript(name: name, request: request)
            semaphore.signal()
        }
        let rule = currentProfile().scripts.first { $0.name == name }
        let limit = min(rule.map { timeout(for: $0) } ?? 5, 5) + 1
        if semaphore.wait(timeout: .now() + limit) == .timedOut {
            logHandler("[\(name)] rule 脚本同步求值超时，按不命中处理")
            return false
        }
        return box.value
    }

    private final class BoolBox: @unchecked Sendable {
        private let lock = NSLock()
        private var stored = false
        var value: Bool {
            get { lock.lock(); defer { lock.unlock() }; return stored }
            set { lock.lock(); defer { lock.unlock() }; stored = newValue }
        }
    }

    /// type=dns 脚本求值：$domain 为待解析域名，
    /// $done({addresses: ["1.2.3.4"]}) 直接给地址，或
    /// $done({servers: ["8.8.8.8"]}) 指定上游。失败返回空结果。
    public func runDNSScript(name: String, domain: String) async
        -> (addresses: [String], servers: [String]) {
        guard let rule = currentProfile().scripts.first(where: {
            $0.name == name && $0.type.lowercased() == "dns"
        }), let source = await ScriptStore.ensureSource(for: rule) else {
            return ([], [])
        }
        let outcome = await run(rule: rule, source: source,
                                request: nil, response: nil,
                                globals: ["$domain": domain])
        guard outcome.error == nil, let payload = outcome.payload else {
            return ([], [])
        }
        return (payload.addresses, payload.servers)
    }

    private func makeRunResult(rule: ScriptRule,
                               outcome: RunOutcome) -> ScriptRunResult {
        var result = ScriptRunResult(
            scriptName: rule.name, logs: outcome.logs,
            doneValue: outcome.payload?.rawDescription,
            error: outcome.error, timedOut: outcome.timedOut)
        result.matched = outcome.payload?.matched
        result.addresses = outcome.payload?.addresses ?? []
        result.servers = outcome.payload?.servers ?? []
        result.panelTitle = outcome.payload?.panelTitle
        result.panelContent = outcome.payload?.panelContent
        result.panelStyle = outcome.payload?.panelStyle
        result.panelIcon = outcome.payload?.panelIcon
        result.panelIconColor = outcome.payload?.panelIconColor
        return result
    }

    // MARK: - 单次运行

    /// $done 参数解析结果（在 JS 队列上从 JSValue 转成 Swift 值）。
    private struct DonePayload {
        var url: String?
        var method: String?
        var headers: [String: String]?
        var body: String?
        var bodyData: Data?
        var status: Int?
        var response: ScriptHTTPResponse?
        var rawDescription: String?
        var matched: Bool?
        var addresses: [String] = []
        var servers: [String] = []
        var panelTitle: String?
        var panelContent: String?
        var panelStyle: String?
        var panelIcon: String?
        var panelIconColor: String?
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
        var timeoutLimit: TimeInterval = ScriptEngine.defaultTimeout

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
                     response: ScriptHTTPResponse?,
                     globals: [String: Any] = [:]) async -> RunOutcome {
        let state = RunState()
        state.timeoutLimit = timeout(for: rule)
        return await withCheckedContinuation { continuation in
            state.lock.lock()
            state.continuation = continuation
            state.lock.unlock()
            // 看门狗不在入队时启动：排队时间不计入 timeout，
            // execute 真正开始执行时才计时（见类注释取舍）。
            queue.async { [weak self] in
                guard let self else {
                    state.finish(RunOutcome(error: "引擎已释放，已放行"), force: true)
                    return
                }
                self.execute(rule: rule, source: source, request: request,
                             response: response, globals: globals,
                             state: state)
            }
        }
    }

    /// 在串行队列上建 JSContext、注入 API、执行源码。
    private func execute(rule: ScriptRule, source: String,
                         request: ScriptHTTPRequest?,
                         response: ScriptHTTPResponse?,
                         globals: [String: Any] = [:],
                         state: RunState) {
        guard !state.isFinished else { return }
        // 执行开始才启动看门狗（独立队列：JS 死循环占住串行队列时
        // 也能按时放行调用方；但杀不掉 JS 本身，见类注释限制）。
        let limit = state.timeoutLimit
        let watchdog = DispatchWorkItem { [weak state] in
            state?.finish(RunOutcome(error: "脚本超时（\(limit)s），已放行",
                                     timedOut: true), force: true)
        }
        state.lock.lock()
        state.watchdog = watchdog
        state.lock.unlock()
        DispatchQueue.global(qos: .utility)
            .asyncAfter(deadline: .now() + limit, execute: watchdog)
        guard let context = JSContext() else {
            state.finish(RunOutcome(error: "JSContext 创建失败，已放行"), force: true)
            return
        }
        state.lock.lock()
        state.context = context
        state.jsExecuting = true
        state.lock.unlock()

        context.name = "Orbit-\(rule.name)"
        context.exceptionHandler = { [weak state] _, exception in
            let message = exception?.toString() ?? "未知 JS 异常"
            state?.finish(RunOutcome(error: "JS 异常：\(message)，已放行"))
        }
        injectAPI(into: context, rule: rule, request: request,
                  response: response, globals: globals, state: state)
        context.evaluateScript(source, withSourceURL: URL(string: "script://\(rule.name)"))
        state.finishAfterJSExecution()
    }

    // MARK: API 注入

    private func injectAPI(into context: JSContext, rule: ScriptRule,
                           request: ScriptHTTPRequest?,
                           response: ScriptHTTPResponse?,
                           globals: [String: Any] = [:],
                           state: RunState) {
        // $argument：配置 argument=... 原样字符串，未写为空串（与 Surge 一致）。
        context.setObject(rule.options["argument"] ?? "",
                          forKeyedSubscript: "$argument" as NSString)
        // $script：脚本元信息（Surge 有同名对象，字段取常用子集）。
        context.setObject(["name": rule.name, "type": rule.type],
                          forKeyedSubscript: "$script" as NSString)
        // $trigger / $input / $cronexp / $event / $domain / rule 的
        // $request 等由调用方经 globals 注入；未提供时 $trigger/$input
        // 为 null（脚本可判空），$intent 本实现无快捷指令入口，恒 null。
        for (key, value) in globals {
            context.setObject(value, forKeyedSubscript: key as NSString)
        }
        if globals["$trigger"] == nil {
            context.setObject(NSNull(), forKeyedSubscript: "$trigger" as NSString)
        }
        if globals["$input"] == nil {
            context.setObject(NSNull(), forKeyedSubscript: "$input" as NSString)
        }
        context.setObject(NSNull(), forKeyedSubscript: "$intent" as NSString)
        injectEnvironment(into: context)
        injectNetwork(into: context)
        injectUtils(into: context)
        injectSurge(into: context, rule: rule, state: state)

        if let request {
            context.setObject(requestDictionary(request, rule: rule, state: state),
                              forKeyedSubscript: "$request" as NSString)
            injectBinaryBody(into: context, object: "$request",
                             body: request.body, rule: rule)
        }
        if let response {
            context.setObject(responseDictionary(response, rule: rule, state: state),
                              forKeyedSubscript: "$response" as NSString)
            injectBinaryBody(into: context, object: "$response",
                             body: response.body, rule: rule)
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

    /// binary-body-mode=true：body 以 Uint8Array 注入（Surge 语义）。
    private func injectBinaryBody(into context: JSContext, object: String,
                                  body: Data?, rule: ScriptRule) {
        guard rule.requiresBody,
              rule.options["binary-body-mode"] == "true",
              let body else { return }
        if let raw = rule.options["max-body-size"],
           let limit = Int(raw), limit > 0, body.count > limit { return }
        let base64 = body.base64EncodedString()
        context.evaluateScript(
            "(function(){var b=atob('\\(base64)');"
            + "var a=new Uint8Array(b.length);"
            + "for(var i=0;i<b.length;i++)a[i]=b.charCodeAt(i);"
            + "\\(object).body=a;})()")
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
        if rule.options["binary-body-mode"] == "true" {
            return ""  // 占位，injectBinaryBody 替换为 Uint8Array
        }
        guard let text = String(data: body, encoding: .utf8) else {
            let line = "\(label)体不是 UTF-8 文本，未注入 body（binary-body-mode=true 可二进制注入）"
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
        if value.isBoolean {
            payload.matched = value.toBool()
            return payload
        }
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
        if payload.body == nil, let bodyValue = value.forProperty("body"),
           bodyValue.isObject,
           let length = bodyValue.forProperty("length")?.toInt32(),
           length > 0, length <= 16 * 1024 * 1024 {
            var bytes = Data(count: Int(length))
            for index in 0..<Int(length) {
                bytes[index] = UInt8(
                    bodyValue.atIndex(index)?.toInt32() ?? 0)
            }
            payload.bodyData = bytes
        }
        payload.status = intValue(dict["status"])
        if let matched = dict["matched"] as? Bool {
            payload.matched = matched
        } else if let matched = dict["matched"] as? NSNumber {
            payload.matched = matched.boolValue
        }
        payload.addresses = (dict["addresses"] as? [Any])?
            .compactMap { $0 as? String } ?? []
        payload.servers = (dict["servers"] as? [Any])?
            .compactMap { $0 as? String } ?? []
        payload.panelTitle = dict["title"] as? String
        payload.panelContent = dict["content"] as? String
        payload.panelStyle = dict["style"] as? String
        payload.panelIcon = dict["icon"] as? String
        payload.panelIconColor = (dict["icon-color"] as? String)
            ?? (dict["iconColor"] as? String)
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
        for method in ["get", "post", "put", "delete", "head", "patch", "options"] {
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
        var insecure = false
        var autoRedirect = true
        var binaryMode = false
        if let options, options.isString {
            urlString = options.toString()
        } else if let dict = options?.toDictionary() as? [String: Any] {
            urlString = dict["url"] as? String
            headers = Self.stringDictionary(dict["headers"])
            body = dict["body"] as? String
            if let t = (dict["timeout"] as? NSNumber)?.doubleValue, t > 0 {
                timeout = min(t, 120)
            }
            insecure = (dict["insecure"] as? Bool) ?? false
            if let redirect = dict["auto-redirect"] as? Bool {
                autoRedirect = redirect
            }
            binaryMode = (dict["binary-mode"] as? Bool) ?? false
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
        // 流式接收 + 累计限长：超限立即取消，不把大响应全量进内存
        // （旧实现 dataTask completion 先整包下载再判大小）。
        let delegate = HTTPClientDelegate(
            limit: Self.maxHTTPClientBytes, insecure: insecure,
            autoRedirect: autoRedirect, binaryMode: binaryMode) {
            error, response, data in
            deliver(error, response, data)
        }
        let session = URLSession(configuration: config, delegate: delegate,
                                 delegateQueue: nil)
        delegate.session = session
        session.dataTask(with: request).resume()
    }

    /// $httpClient 流式下载代理：累计字节超上限即取消并回调 error。
    private final class HTTPClientDelegate: NSObject, URLSessionDataDelegate {
        private let limit: Int
        private let completion: (String?, [String: Any]?, String?) -> Void
        private var buffer = Data()
        private var httpResponse: HTTPURLResponse?
        private var finished = false
        private let lock = NSLock()
        private let insecure: Bool
        private let autoRedirect: Bool
        private let binaryMode: Bool
        weak var session: URLSession?

        init(limit: Int, insecure: Bool = false,
             autoRedirect: Bool = true, binaryMode: Bool = false,
             completion: @escaping (String?, [String: Any]?, String?) -> Void) {
            self.limit = limit
            self.insecure = insecure
            self.autoRedirect = autoRedirect
            self.binaryMode = binaryMode
            self.completion = completion
        }

        func urlSession(_ session: URLSession, task: URLSessionTask,
                        willPerformHTTPRedirection response: HTTPURLResponse,
                        newRequest request: URLRequest,
                        completionHandler: @escaping (URLRequest?) -> Void) {
            completionHandler(autoRedirect ? request : nil)
        }

        func urlSession(_ session: URLSession,
                        didReceive challenge: URLAuthenticationChallenge,
                        completionHandler: @escaping (
                            URLSession.AuthChallengeDisposition,
                            URLCredential?) -> Void) {
            if insecure,
               challenge.protectionSpace.authenticationMethod
                   == NSURLAuthenticationMethodServerTrust,
               let trust = challenge.protectionSpace.serverTrust {
                completionHandler(.useCredential,
                                  URLCredential(trust: trust))
            } else {
                completionHandler(.performDefaultHandling, nil)
            }
        }

        private func finish(error: String?,
                            response: [String: Any]?,
                            data: String?) {
            lock.lock()
            guard !finished else { lock.unlock(); return }
            finished = true
            lock.unlock()
            session?.finishTasksAndInvalidate()
            completion(error, response, data)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                        didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            httpResponse = response as? HTTPURLResponse
            if response.expectedContentLength > Int64(limit) {
                completionHandler(.cancel)
                finish(error: "响应超过 \(limit / 1024 / 1024)MB 上限",
                       response: nil, data: nil)
                return
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                        didReceive data: Data) {
            buffer.append(data)
            if buffer.count > limit {
                buffer = Data()   // 及时释放
                dataTask.cancel()
                finish(error: "响应超过 \(limit / 1024 / 1024)MB 上限",
                       response: nil, data: nil)
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask,
                        didCompleteWithError error: Error?) {
            if let error {
                // 超限取消时 finish 已回调，这里被 finished 挡住。
                finish(error: error.localizedDescription,
                       response: nil, data: nil)
                return
            }
            guard let http = httpResponse else {
                finish(error: "无 HTTP 响应", response: nil, data: nil)
                return
            }
            var responseHeaders: [String: String] = [:]
            for (key, value) in http.allHeaderFields {
                responseHeaders[String(describing: key)] =
                    String(describing: value)
            }
            finish(error: nil,
                   response: ["status": http.statusCode,
                              "headers": responseHeaders],
                   data: binaryMode
                       ? buffer.base64EncodedString()
                       : String(decoding: buffer, as: UTF8.self))
        }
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
                identifier: "orbit.script.\(UUID().uuidString)",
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

    // MARK: $environment / $network / $utils / $surge / $httpAPI

    /// $environment：system / language / device-model 等。
    /// surge-version/build 如实标本实现，不冒充 Surge 版本。
    private func injectEnvironment(into context: JSContext) {
        let version = ProcessInfo.processInfo.operatingSystemVersion
        var machine = "unknown"
        #if canImport(Darwin)
        var uts = utsname()
        if uname(&uts) == 0 {
            machine = withUnsafePointer(to: &uts.machine) { pointer in
                pointer.withMemoryRebound(to: CChar.self, capacity: 1) {
                    String(cString: $0)
                }
            }
        }
        #endif
        context.setObject([
            "system": "iOS \(version.majorVersion).\(version.minorVersion).\(version.patchVersion)",
            "surge-version": "Orbit 0.1.0",
            "surge-build": "1",
            "language": Locale.current.identifier,
            "device-model": machine,
        ], forKeyedSubscript: "$environment" as NSString)
    }

    /// $network：接口地址经 getifaddrs 取得；SSID/BSSID/运营商在
    /// iOS 无公开 API（需定位权限与 entitlement），如实给 null。
    private func injectNetwork(into context: JSContext) {
        var wifiAddress: String?
        var cellularAddress: String?
        var primaryAddress: String?
        var primaryInterface: String?
        var v6Address: String?
        var v6Interface: String?
        #if canImport(Darwin)
        var interfaces: UnsafeMutablePointer<ifaddrs>?
        if getifaddrs(&interfaces) == 0, let first = interfaces {
            defer { freeifaddrs(interfaces) }
            var cursor: UnsafeMutablePointer<ifaddrs>? = first
            while let current = cursor {
                defer { cursor = current.pointee.ifa_next }
                guard let addr = current.pointee.ifa_addr else { continue }
                let name = String(cString: current.pointee.ifa_name)
                if name == "lo0" { continue }
                let family = addr.pointee.sa_family
                if family == sa_family_t(AF_INET) {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(addr, socklen_t(addr.pointee.sa_len),
                                   &host, socklen_t(host.count),
                                   nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: host)
                        if name.hasPrefix("en") { wifiAddress = ip }
                        if name.hasPrefix("pdp_ip") { cellularAddress = ip }
                        if primaryAddress == nil {
                            primaryAddress = ip
                            primaryInterface = name
                        }
                    }
                } else if family == sa_family_t(AF_INET6), v6Address == nil {
                    var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
                    if getnameinfo(addr, socklen_t(addr.pointee.sa_len),
                                   &host, socklen_t(host.count),
                                   nil, 0, NI_NUMERICHOST) == 0 {
                        let ip = String(cString: host)
                        if !ip.hasPrefix("fe80") {
                            v6Address = ip
                            v6Interface = name
                        }
                    }
                }
            }
        }
        #endif
        let dnsServers = (currentProfile().general["dns-server"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && $0.lowercased() != "system" }
        let network: [String: Any] = [
            "wifi": [
                "ssid": NSNull(),
                "bssid": NSNull(),
                "primaryAddress": wifiAddress ?? NSNull(),
            ] as [String: Any],
            "v4": [
                "primaryAddress": primaryAddress ?? NSNull(),
                "primaryInterface": primaryInterface ?? NSNull(),
                "primaryRouter": NSNull(),
            ] as [String: Any],
            "v6": [
                "primaryAddress": v6Address ?? NSNull(),
                "primaryInterface": v6Interface ?? NSNull(),
            ] as [String: Any],
            "dns": dnsServers,
            "cellular-data": [
                "carrier": NSNull(),
                "radio": NSNull(),
                "primaryAddress": cellularAddress ?? NSNull(),
            ] as [String: Any],
        ]
        context.setObject(network, forKeyedSubscript: "$network" as NSString)
    }

    /// $utils.geoip / ipasn / ipaso / ungzip。
    /// geoip 需 geoip-db-url 库、ipasn/ipaso 需 asn-db-url 库，
    /// 无库返回 null（不假装内置）；ungzip 输入 base64 gzip 文本，
    /// 返回解压后的 UTF-8 文本，失败 null。
    private func injectUtils(into context: JSContext) {
        guard let utils = JSValue(newObjectIn: context) else { return }
        let geoipBlock: @convention(block) (String?) -> Any? = { ip in
            guard let ip,
                  let code = GeoIPStore.shared.current?
                    .countryCode(forIP: ip) else { return NSNull() }
            return code
        }
        let ipasnBlock: @convention(block) (String?) -> Any? = { ip in
            guard let ip,
                  let info = GeoIPStore.asnShared.current?
                    .asnInfo(forIP: ip) else { return NSNull() }
            return NSNumber(value: info.number)
        }
        let ipasoBlock: @convention(block) (String?) -> Any? = { ip in
            guard let ip,
                  let info = GeoIPStore.asnShared.current?
                    .asnInfo(forIP: ip),
                  let org = info.organization else { return NSNull() }
            return org
        }
        let ungzipBlock: @convention(block) (String?) -> Any? = { text in
            guard let text, let data = Data(base64Encoded: text),
                  let out = Self.gunzip(data),
                  let string = String(data: out, encoding: .utf8)
            else { return NSNull() }
            return string
        }
        utils.setObject(geoipBlock, forKeyedSubscript: "geoip" as NSString)
        utils.setObject(ipasnBlock, forKeyedSubscript: "ipasn" as NSString)
        utils.setObject(ipasoBlock, forKeyedSubscript: "ipaso" as NSString)
        utils.setObject(ungzipBlock, forKeyedSubscript: "ungzip" as NSString)
        context.setObject(utils, forKeyedSubscript: "$utils" as NSString)
    }

    /// gzip 解压：剥 gzip 头/尾后用 Compression 框架解 raw deflate。
    static func gunzip(_ data: Data) -> Data? {
        let bytes = [UInt8](data)
        guard bytes.count > 18, bytes[0] == 0x1F, bytes[1] == 0x8B,
              bytes[2] == 8 else { return nil }
        let flags = bytes[3]
        var offset = 10
        if flags & 0x04 != 0 {          // FEXTRA
            guard offset + 2 <= bytes.count else { return nil }
            let xlen = Int(bytes[offset]) | Int(bytes[offset + 1]) << 8
            offset += 2 + xlen
        }
        if flags & 0x08 != 0 {          // FNAME
            while offset < bytes.count, bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        if flags & 0x10 != 0 {          // FCOMMENT
            while offset < bytes.count, bytes[offset] != 0 { offset += 1 }
            offset += 1
        }
        if flags & 0x02 != 0 { offset += 2 }   // FHCRC
        guard offset < bytes.count - 8 else { return nil }
        let deflate = Data(bytes[offset..<(bytes.count - 8)])
        let isize = Int(bytes[bytes.count - 4])
            | Int(bytes[bytes.count - 3]) << 8
            | Int(bytes[bytes.count - 2]) << 16
            | Int(bytes[bytes.count - 1]) << 24
        guard isize > 0, isize <= 64 * 1024 * 1024 else { return nil }
        #if canImport(Compression)
        var output = Data(count: isize)
        let decoded = output.withUnsafeMutableBytes { dst -> Int in
            guard let dstBase = dst.baseAddress else { return 0 }
            return deflate.withUnsafeBytes { src -> Int in
                guard let srcBase = src.baseAddress else { return 0 }
                return compression_decode_buffer(
                    dstBase.assumingMemoryBound(to: UInt8.self), isize,
                    srcBase.assumingMemoryBound(to: UInt8.self),
                    deflate.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard decoded == isize else { return nil }
        return output
        #else
        return nil
        #endif
    }

    /// $surge.setSelectGroupPolicy / setOutboundMode / logbook；
    /// $httpAPI 进程内分发 LocalAPI（与回环 HTTP API 同端点子集）。
    private func injectSurge(into context: JSContext, rule: ScriptRule,
                             state: RunState) {
        guard let surge = JSValue(newObjectIn: context) else { return }
        let setPolicy: @convention(block) (String?, String?) -> Bool = {
            [weak self] groupName, policyName in
            guard let self, let groupName, let policyName,
                  let group = self.currentProfile().group(named: groupName),
                  group.members.contains(policyName)
                    || self.currentProfile().proxy(named: policyName) != nil
            else { return false }
            var selections = SharedConfig.loadSelections()
            selections[groupName] = policyName
            SharedConfig.saveSelections(selections)
            self.ruleEngine?.selections = selections
            self.logHandler("[\(rule.name)] 策略组 \(groupName) -> \(policyName)")
            return true
        }
        let setMode: @convention(block) (String?) -> Bool = { [weak self] mode in
            guard let self, let mode,
                  ["rule", "direct", "global-proxy"]
                    .contains(mode.lowercased()) else { return false }
            SharedConfig.saveOutboundMode(mode.lowercased())
            self.ruleEngine?.outboundMode = mode.lowercased()
            self.logHandler("[\(rule.name)] 出站模式 -> \(mode.lowercased())")
            return true
        }
        let logbook: @convention(block) () -> [[String: Any]] = {
            TrafficStore.loadRecords().suffix(100).map { record in
                [
                    "host": record.host,
                    "port": record.port,
                    "rule": record.rule,
                    "policy": record.policy,
                    "upload": NSNumber(value: record.upload),
                    "download": NSNumber(value: record.download),
                    "failed": record.failed,
                ]
            }
        }
        surge.setObject(setPolicy,
                        forKeyedSubscript: "setSelectGroupPolicy" as NSString)
        surge.setObject(setMode,
                        forKeyedSubscript: "setOutboundMode" as NSString)
        surge.setObject(logbook, forKeyedSubscript: "logbook" as NSString)
        context.setObject(surge, forKeyedSubscript: "$surge" as NSString)

        let httpAPI: @convention(block) () -> Void = { [weak self, weak state] in
            // $httpAPI(method, path, body, callback)
            // callback(error, response, data)：data 为解析后 JSON 对象。
            let args = (JSContext.currentArguments() as? [JSValue]) ?? []
            let callback = args.last.flatMap { $0.isObject ? $0 : nil }
            guard let self, args.count >= 3,
                  let method = args[0].toString(),
                  let path = args[1].toString() else {
                callback?.call(withArguments: [
                    "$httpAPI 参数无效：需 (method, path, body, callback)",
                    NSNull(), NSNull()])
                return
            }
            let body = (args[2].toObject() as? [String: Any]) ?? [:]
            let response = LocalAPI.dispatch(
                method: method, path: path, body: body,
                profile: self.currentProfile(),
                ruleEngine: self.ruleEngine)
            state?.appendLog(
                "$httpAPI \(method) \(path) -> \(response.status)")
            let error: Any = response.status >= 400
                ? (response.json["error"] as? String
                    ?? "HTTP \(response.status)")
                : NSNull()
            callback?.call(withArguments: [
                error,
                ["status": response.status] as [String: Any],
                response.json,
            ])
        }
        context.setObject(httpAPI, forKeyedSubscript: "$httpAPI" as NSString)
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
