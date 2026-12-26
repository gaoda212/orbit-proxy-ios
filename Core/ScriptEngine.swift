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
    /// debug=true 脚本的 console.log 镜像（请求 notes 语义）。
    public var notes: [String]
    /// 请求体超过 max-size：手册语义为终止连接（接线方 abort）。
    public var terminate: Bool

    public init(request: ScriptHTTPRequest,
                shortCircuitResponse: ScriptHTTPResponse? = nil,
                matchedScripts: [String] = [], errors: [String] = [],
                notes: [String] = [], terminate: Bool = false) {
        self.request = request
        self.shortCircuitResponse = shortCircuitResponse
        self.matchedScripts = matchedScripts
        self.errors = errors
        self.notes = notes
        self.terminate = terminate
    }
}

/// processResponse 的结果：改写后的响应。
public struct ScriptResponseResult: Sendable {
    public var response: ScriptHTTPResponse
    public var matchedScripts: [String]
    public var errors: [String]
    /// debug=true 脚本的 console.log 镜像（请求 notes 语义）。
    public var notes: [String]
    /// $done({abort:true})：终止连接（手册）。
    public var terminate: Bool

    public init(response: ScriptHTTPResponse,
                matchedScripts: [String] = [], errors: [String] = [],
                notes: [String] = [], terminate: Bool = false) {
        self.response = response
        self.matchedScripts = matchedScripts
        self.errors = errors
        self.notes = notes
        self.terminate = terminate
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
/// $argument / $script / setTimeout / setInterval / atob / btoa /
/// TextEncoder / TextDecoder。
///
/// 执行模型与限制（重要）：
/// - engine 并行上限（手册）：JSC 至多 2 个会话并行、
///   WebView 至多 3 个，超出排队；排队等待超过脚本
///   timeout 仍未开始的会话按超时完成。本实现每个
///   会话一条自己的串行队列（JSContext 非线程安全，
///   同会话的初始执行与 $httpClient/定时器回调串行），
///   全局 SessionGate 限 2 个 JSC 会话并行（进程
///   全局，多引擎实例共享）。engine=webview 在
///   主 App 走 WebViewScriptHost 真宿主（独立门
///   限 3 并行），扩展进程无 WebKit 回退 JSC
///   并占 JSC 名额、记日志（见 run()）。
/// - 超时保护是「排队超时 + 看门狗」：排队等待上限
///   与执行时限同为脚本 timeout（手册口径）；执行
///   看门狗从真正开始执行时起算。JavaScriptCore 公开
///   API 没有硬中断：脚本死循环（while(true){}）时
///   调用方按超时放行，但该会话名额不释放（JS 仍在
///   占用 CPU/内存，释放会突破并行上限），后续会话
///   排队至各自超时放行，直至扩展被系统因资源超限
///   杀掉。脚本来源需可信。
/// - body 默认 UTF-8 文本：非 UTF-8 的 body 不注入（$request.body 为
///   undefined 并记日志）；binary-body-mode=true 时以 Uint8Array
///   注入，$done 回写 body 可为字符串或 Uint8Array。
/// - $notification.post 在 Tunnel 扩展内只能发本地通知，且需用户已在主 App
///   授权通知权限（扩展内无法弹授权框）；未授权时仅记日志。
/// - $httpClient 走 URLSession 直连（不经本 App 代理规则），响应体
///   默认 UTF-8 文本、binary-mode 时 Uint8Array，上限
///   maxHTTPClientBytes；请求超时钳制到脚本剩余时限，脚本结束
///   时取消在途请求。
public final class ScriptEngine: @unchecked Sendable {

    /// 未写 timeout 选项时的默认脚本时限（秒）。含 $httpClient 的脚本
    /// 需要等网络往返，故默认给 10 秒；纯改写脚本建议在配置里写小 timeout。
    public static let defaultTimeout: TimeInterval = 10
    /// 是否在扩展进程（Tunnel 约 50MB 内存上限）：
    /// 重脚本隔离的上限按进程收紧。JSC 公开 API
    /// 无堆内存上限/硬中断（见类注释），隔离靠
    /// 并行门 + 超时看门狗 + 输入/输出/在途上限
    /// 组合，无法做到进程级硬隔离。
    public static var isExtensionProcess: Bool {
        Bundle.main.bundleURL.pathExtension == "appex"
    }
    /// $httpClient 响应体上限：手册 iOS 32 MB；
    /// 隧道扩展内收紧到 1 MB（2 会话×(body+2 在途)
    /// 峰值约 6MB；此前 8MB×4 在途×2 会话理论
    /// 64MB+ 是全开峰值最大单项），超限回调 error。
    public static var maxHTTPClientBytes: Int {
        isExtensionProcess ? 1 * 1024 * 1024
            : 32 * 1024 * 1024
    }
    /// max-size 未写时的默认 body 上限（手册 iOS 1 MB）。
    public static let defaultMaxBodyBytes = 1024 * 1024
    /// max-size=-1（不限）时的硬上限：App 16 MB，
    /// 隧道扩展 1 MB（同上峰值口径）。
    public static var hardMaxBodyBytes: Int {
        isExtensionProcess ? 1 * 1024 * 1024
            : 16 * 1024 * 1024
    }
    /// 单脚本源码上限（与 ScriptStore 下载上限
    /// 一致）：超限不运行、放行，不占并行名额。
    public static let maxScriptSourceBytes =
        ScriptStore.maxScriptBytes
    /// 单会话 $httpClient 在途上限：防一个脚本
    /// 并发拉满响应体上限 × N 撑爆扩展内存。
    public static let maxInFlightHTTPPerScript = 2
    /// $done 结果头上限（个数/总字节）：超限整份
    /// 结果作废放行，不把异常头写进转发路径。
    public static let maxResultHeaders = 256
    public static let maxResultHeaderBytes = 64 * 1024
    /// engine 并行上限（手册）：JSC 至多 2 会话并行。
    public static let maxParallelJSCSessions = 2
    /// 手册 WebView 上限 3：App 进程 WebView 宿主
    /// 的独立并行门上限（扩展回退 JSC 时占 JSC 门）。
    public static let maxParallelWebViewSessions = 3

    /// 脚本 body 上限：max-size 优先，其次 max-body-size
    /// （旧键）；-1/负值 -> 硬上限，0 -> 0，未写/非法 ->
    /// 默认 1 MB。
    public static func bodyLimit(for rule: ScriptRule) -> Int {
        for key in ["max-size", "max-body-size"] {
            if let raw = rule.options[key], let value = Int(raw) {
                if value < 0 { return hardMaxBodyBytes }
                return min(value, hardMaxBodyBytes)
            }
        }
        return defaultMaxBodyBytes
    }

    public static func isDebug(_ rule: ScriptRule) -> Bool {
        ["true", "1", "yes"].contains(
            (rule.options["debug"] ?? "").lowercased())
    }

    public static func wantsWakeSystem(_ rule: ScriptRule) -> Bool {
        ["true", "1", "yes"].contains(
            (rule.options["wake-system"] ?? "").lowercased())
    }

    /// 脚本日志出口（console.log / 引擎警告）。在脚本队列或任意线程调用，
    /// 实现方需自行保证线程安全。默认走 OrbitLog（受 loglevel 过滤）。
    /// 外部赋值后 console.warn/error/debug 也经此出口，
    /// 行首带 [warn]/[error]/[debug] 级别标记（见 emitScriptLog）。
    public var logHandler: (String) -> Void = {
        OrbitLog.info(.script, $0)
    } {
        didSet { hasCustomLogHandler = true }
    }
    private var hasCustomLogHandler = false

    /// 分级脚本日志出口：设置后 console.* 按级别经此出口
    /// （log/info -> .info、warn -> .warn、error -> .error、
    /// debug -> .debug），不再走 logHandler。未设置且
    /// logHandler 未被外部赋值时，console.* 直接按级别写
    /// OrbitLog 脚本分类（受 loglevel 过滤，error 恒记录）。
    public var levelledLogHandler: ((OrbitLog.Level, String) -> Void)?

    /// console.* 分级落日志：message 已含 [脚本名] 与级别标记。
    func emitScriptLog(level: OrbitLog.Level, message: String) {
        if let levelledLogHandler {
            levelledLogHandler(level, message)
        } else if hasCustomLogHandler {
            logHandler(message)
        } else {
            OrbitLog.log(level, .script, message)
        }
    }

    /// 关联的规则引擎（$surge.setOutboundMode / setSelectGroupPolicy
    /// 即时生效用；SharedConfig 创建引擎时注入，弱引用防循环）。
    public weak var ruleEngine: RuleEngine?

    /// JSC 会话并行门（上限 maxParallelJSCSessions，
    /// 超出 FIFO 排队，排队超时按脚本 timeout）。
    /// 进程全局而非每引擎一份：App/Tunnel 内多个
    /// ScriptEngine 实例（MITM/DNS/LocalAPI/调度）
    /// 若各持一门，总并行会成倍突破手册上限。
    private static let sharedJSCGate = SessionGate(
        limit: ScriptEngine.maxParallelJSCSessions)
    /// WebView 会话并行门（手册上限 3，App 进程
    /// 宿主用；与 JSC 门独立计数）。
    private static let sharedWebViewGate = SessionGate(
        limit: ScriptEngine.maxParallelWebViewSessions)
    private var sessionGate: SessionGate { Self.sharedJSCGate }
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
        // 正则缓存只保留新配置仍引用的 pattern，
        // 防配置反复变更时缓存无界增长（扩展内存）。
        let live = Set(profile.scripts.compactMap(\.pattern))
        regexCache = regexCache.filter { live.contains($0.key) }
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

    /// pattern 正则缓存上限（条）：超限整表清空
    /// 重建（pattern 总数受配置大小约束，清空
    /// 成本低），防异常配置/反复注入撑爆内存。
    // 正则编译缓存 128 条（此前 256）：脚本 pattern
    // 集合有限，满时整表清后按需重编译，常驻减半。
    static let maxRegexCacheEntries = 128

    private func compiledRegex(_ pattern: String) -> NSRegularExpression? {
        lock.lock(); defer { lock.unlock() }
        if let cached = regexCache[pattern] { return cached }
        if regexCache.count >= Self.maxRegexCacheEntries {
            regexCache.removeAll()
        }
        let compiled = RegexSafety.compile(pattern)
        regexCache[pattern] = compiled
        return compiled
    }

    /// 指定类型（http-request / http-response）且 pattern
    /// 命中 URL 的首个脚本（手册：每请求至多一个
    /// http-request 与一个 http-response 脚本运行，
    /// 按配置顺序首个启用的命中者胜；被注释禁用的
    /// 脚本不在 profile.scripts 中）。返回至多一条，
    /// 数组形态保留给既有调用方（isEmpty/contains）。
    /// pattern 缺失或正则非法的脚本不命中、跳过看下一条。
    public func matchingScripts(type: String, url: String) -> [ScriptRule] {
        let wanted = type.lowercased()
        for rule in currentProfile().scripts {
            guard rule.type.lowercased() == wanted,
                  let pattern = rule.pattern, !pattern.isEmpty,
                  let regex = compiledRegex(pattern),
                  RegexSafety.matches(regex, in: url) != nil
            else { continue }
            return [rule]
        }
        return []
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

    /// 执行首个命中的 http-request 脚本（手册首个匹配）：$done({}) 放行，
    /// $done({url,method,headers,body}) 改写后继续下一脚本，
    /// $done({response:{status,headers,body}}) 短路并停止链。
    /// 任一脚本失败/超时：记入 errors 并以当前请求继续（放行语义）。
    public func processRequest(_ request: ScriptHTTPRequest) async -> ScriptRequestResult {
        var current = request
        var matched: [String] = []
        var errors: [String] = []
        var notes: [String] = []
        for rule in matchingScripts(type: "http-request", url: current.url) {
            // max-size：请求体超限终止连接（手册），不跑脚本。
            if rule.requiresBody, let body = current.body,
               body.count > Self.bodyLimit(for: rule) {
                errors.append("脚本 \(rule.name) 请求体 \(body.count) 字节超过 max-size=\(Self.bodyLimit(for: rule))，终止连接")
                return ScriptRequestResult(
                    request: current, matchedScripts: matched,
                    errors: errors, notes: notes, terminate: true)
            }
            guard let source = ScriptStore.source(for: rule) else {
                errors.append("脚本 \(rule.name) 无可用源码（远程未缓存或本地文件不存在），已跳过")
                continue
            }
            kickDebugRefresh(rule)
            matched.append(rule.name)
            let outcome = await run(rule: rule, source: source,
                                    request: current, response: nil)
            if Self.isDebug(rule) {
                notes.append(contentsOf: outcome.logs.map {
                    "[\(rule.name)] \($0)"
                })
            }
            if let error = outcome.error {
                errors.append("脚本 \(rule.name)：\(error)")
                continue
            }
            guard let payload = outcome.payload else { continue }
            if payload.abort {
                return ScriptRequestResult(
                    request: current, matchedScripts: matched,
                    errors: errors, notes: notes, terminate: true)
            }
            if let shortCircuit = payload.response {
                return ScriptRequestResult(request: current,
                                           shortCircuitResponse: shortCircuit,
                                           matchedScripts: matched, errors: errors,
                                           notes: notes)
            }
            if let url = payload.url { current.url = url }
            if let method = payload.method { current.method = method }
            if let headers = payload.headers { current.headers = headers }
            if let body = payload.bodyData { current.body = body }
            else if let body = payload.body { current.body = Data(body.utf8) }
        }
        return ScriptRequestResult(request: current, matchedScripts: matched,
                                   errors: errors, notes: notes)
    }

    /// 执行首个命中的 http-response 脚本（手册首个匹配）：$done({}) 放行，
    /// $done({status,headers,body}) 或 $done({response:{...}}) 改写响应。
    /// request 为对应请求的快照（脚本里 $request 可用，body 按 requires-body 注入）。
    public func processResponse(_ response: ScriptHTTPResponse,
                                request: ScriptHTTPRequest) async -> ScriptResponseResult {
        var current = response
        var matched: [String] = []
        var errors: [String] = []
        var notes: [String] = []
        for rule in matchingScripts(type: "http-response", url: request.url) {
            // max-size：响应体超限跳过脚本、透传原响应（手册）。
            if rule.requiresBody, let body = current.body,
               body.count > Self.bodyLimit(for: rule) {
                errors.append("脚本 \(rule.name) 响应体 \(body.count) 字节超过 max-size=\(Self.bodyLimit(for: rule))，已跳过透传")
                continue
            }
            guard let source = ScriptStore.source(for: rule) else {
                errors.append("脚本 \(rule.name) 无可用源码（远程未缓存或本地文件不存在），已跳过")
                continue
            }
            kickDebugRefresh(rule)
            matched.append(rule.name)
            let outcome = await run(rule: rule, source: source,
                                    request: request, response: current)
            if Self.isDebug(rule) {
                notes.append(contentsOf: outcome.logs.map {
                    "[\(rule.name)] \($0)"
                })
            }
            if let error = outcome.error {
                errors.append("脚本 \(rule.name)：\(error)")
                continue
            }
            guard let payload = outcome.payload else { continue }
            if payload.abort {
                return ScriptResponseResult(
                    response: current, matchedScripts: matched,
                    errors: errors, notes: notes, terminate: true)
            }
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
                                    errors: errors, notes: notes)
    }

    /// debug=true 且远程脚本：热路径不阻塞下载，后台强制
    /// 重拉，下次运行即新源码（本地脚本每次直读文件，
    /// 天然重读）。手册 debug 重读仅本地，此为远程的
    /// 等价近似并如实标注。
    private func kickDebugRefresh(_ rule: ScriptRule) {
        guard Self.isDebug(rule),
              let path = rule.scriptPath,
              ScriptStore.isRemote(path) else { return }
        Task { _ = await ScriptStore.ensureSource(
            for: rule, forceDownload: true) }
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
        guard let source = await ScriptStore.ensureSource(
            for: rule, forceDownload: Self.isDebug(rule)) else {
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

    /// 直接求值一段脚本代码（LocalAPI scripting/evaluate）。
    public func evaluate(code: String,
                         name: String = "evaluate") async
        -> ScriptRunResult {
        let rule = ScriptRule(name: name, type: "generic",
                              pattern: nil, scriptPath: nil,
                              requiresBody: false,
                              cronExpression: nil, options: [:],
                              raw: "")
        let outcome = await run(rule: rule, source: code,
                                request: nil, response: nil)
        return makeRunResult(rule: rule, outcome: outcome)
    }

    /// Panel 脚本运行：$input = {purpose: "panel", position,
    /// panelName}（手册），$done({title, content, style,
    /// icon, icon-color})。position 为面板在 [Panel] 中序号。
    public func runPanel(rule: ScriptRule, panelName: String,
                         position: Int = 0,
                         trigger: String = "button") async -> ScriptRunResult {
        await runStandalone(
            rule: rule, trigger: trigger,
            input: ["purpose": "panel", "position": position,
                    "panelName": panelName])
    }

    /// Panel update-interval 是否到期（手册：切到面板页时
    /// 检查，interval=1 近似每次都更新；无 interval 不自动
    /// 更新，从未运行过视为到期）。
    public static func panelUpdateDue(updateInterval: Int?,
                                      lastRun: Date?,
                                      now: Date = Date()) -> Bool {
        guard let updateInterval, updateInterval > 0 else {
            return false
        }
        guard let lastRun else { return true }
        return now.timeIntervalSince(lastRun)
            >= TimeInterval(updateInterval)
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
        }), let source = await ScriptStore.ensureSource(
            for: rule, forceDownload: Self.isDebug(rule)) else {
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

    /// JSC 会话并行门：至多 limit 个会话并行，超出
    /// FIFO 排队；等待超过 timeout 返回 false（手册：
    /// 无法在 timeout 窗口内开始的会话按超时完成）。
    /// release 把名额直接转交队首等待者（active 不变）。
    final class SessionGate: @unchecked Sendable {
        private let limit: Int
        private let lock = NSLock()
        private var active = 0
        private var waiters: [(id: UUID,
                               continuation:
                                   CheckedContinuation<Bool, Never>)]
            = []

        /// 等待队列上限：超限立即拒绝（按排队超时
        /// 放行语义），防请求洪泛时等待者无界堆积
        /// 占内存。64 远超正常并发（并行上限 2/3）。
        static let maxWaiters = 64

        init(limit: Int) { self.limit = max(1, limit) }

        func acquire(timeout: TimeInterval) async -> Bool {
            let id = UUID()
            return await withCheckedContinuation { continuation in
                lock.lock()
                if active < limit, waiters.isEmpty {
                    active += 1
                    lock.unlock()
                    continuation.resume(returning: true)
                    return
                }
                guard waiters.count < Self.maxWaiters else {
                    lock.unlock()
                    continuation.resume(returning: false)
                    return
                }
                waiters.append((id, continuation))
                lock.unlock()
                DispatchQueue.global(qos: .utility)
                    .asyncAfter(deadline: .now() + timeout) {
                        [weak self] in
                        self?.expire(id: id)
                    }
            }
        }

        private func expire(id: UUID) {
            lock.lock()
            guard let index = waiters.firstIndex(
                where: { $0.id == id }) else {
                lock.unlock()
                return
            }
            let waiter = waiters.remove(at: index)
            lock.unlock()
            waiter.continuation.resume(returning: false)
        }

        func release() {
            lock.lock()
            if waiters.isEmpty {
                active = max(0, active - 1)
                lock.unlock()
            } else {
                let waiter = waiters.removeFirst()
                lock.unlock()
                waiter.continuation.resume(returning: true)
            }
        }
    }

    // MARK: - 单次运行

    /// $done 参数解析结果（在 JS 队列上从 JSValue 转成 Swift 值）。
    struct DonePayload {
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
        var abort = false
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
        // $httpClient 与定时器回调分开登记：clearTimeout 误传
        // http 回调 id 时不得扣掉其待办计数（曾可致计数为负、
        // 脚本干等看门狗）。
        var httpCallbacks: [Int: JSValue] = [:]
        var timerCallbacks: [Int: (callback: JSValue, args: [JSValue])] = [:]
        var httpSessions: [Int: URLSession] = [:]
        var nextCallbackID = 0
        var watchdog: DispatchWorkItem?
        var timeoutLimit: TimeInterval = ScriptEngine.defaultTimeout
        var deadline: Date?
        var doneCount = 0
        var idleGraceScheduled = false
        weak var idleQueue: DispatchQueue?
        /// 本会话串行队列：初始执行与全部回调在此串行，
        /// 保证同一 JSContext 不被并发触碰。
        let queue = DispatchQueue(label: "orbit.script.session")
        /// 会话真正结束（已 finish 且 JS 不在执行）时
        /// 调用一次，释放并行名额。死循环超时 finish
        /// 时 JS 仍在执行，不释放（见类注释）。
        var onSessionEnd: (() -> Void)?
        var slotReleased = false

        func releaseSlotIfEnded() {
            lock.lock()
            guard finished, !jsExecuting, !slotReleased else {
                lock.unlock()
                return
            }
            slotReleased = true
            let callback = onSessionEnd
            onSessionEnd = nil
            lock.unlock()
            callback?()
        }

        /// 距脚本看门狗截止的剩余秒数（$httpClient 超时钳制用）。
        func remainingTime() -> TimeInterval {
            lock.lock(); defer { lock.unlock() }
            guard let deadline else { return timeoutLimit }
            return max(0, deadline.timeIntervalSinceNow)
        }

        var hasPendingFinish: Bool {
            lock.lock(); defer { lock.unlock() }
            return pendingFinish != nil || finished
        }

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
            let sessions = Array(httpSessions.values)
            httpSessions.removeAll()
            var outcome = outcome
            outcome.logs = logs
            lock.unlock()
            watchdog?.cancel()
            // 脚本已结束（$done/异常/超时）：取消在途 $httpClient，
            // 不再白下载至 8 MiB 上限；其回调随后被 isFinished 挡住。
            sessions.forEach { $0.invalidateAndCancel() }
            continuation?.resume(returning: outcome)
            releaseSlotIfEnded()
        }

        /// JS 执行段结束时调用：落地挂起的结束，或在无待办异步时
        /// 以「未调用 $done」结束（避免干等满超时拖慢代理）。
        func finishAfterJSExecution() {
            lock.lock()
            jsExecuting = false
            let pending = pendingFinish
            let idle = pendingAsync == 0 && !finished && pending == nil
            if idle {
                if idleGraceScheduled {
                    lock.unlock()
                    return
                }
                idleGraceScheduled = true
            }
            let queue = idleQueue
            lock.unlock()
            if let pending {
                finish(pending)
            } else if idle {
                // Promise 微任务（async/await、.then 里的 $done）
                // 可能在 evaluateScript 返回后才跑：给 5ms 宽限再
                // 判「未调用 $done」，避免误杀。同步 $done 不走
                // 此路径（pendingFinish 已挂起），不受影响。
                if let queue {
                    queue.asyncAfter(deadline: .now() + 0.005) { [weak self] in
                        self?.finishIfStillIdle()
                    }
                } else {
                    finishIfStillIdle()
                }
            }
            // 超时 force finish 后 JS 终于返回的情形：
            // 在此释放并行名额。
            releaseSlotIfEnded()
        }

        private func finishIfStillIdle() {
            lock.lock()
            idleGraceScheduled = false
            let idle = !jsExecuting && pendingAsync == 0
                && !finished && pendingFinish == nil
            lock.unlock()
            if idle {
                finish(RunOutcome(error: "脚本结束但未调用 $done，已放行"))
            }
        }

        func appendLog(_ line: String) {
            // 日志有界：至多 500 行、单行截断 2KB，
            // 防脚本 console.log 洪泛撑爆扩展内存。
            lock.lock()
            if logs.count < 500 {
                logs.append(String(line.prefix(2048)))
            } else if logs.count == 500 {
                logs.append("（日志过多，后续已截断）")
            }
            lock.unlock()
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
        // engine=webview：主 App 进程走 Core 的
        // WebViewScriptHost（动态 WKWebView，至多
        // 3 并行）；Packet Tunnel 扩展进程无 WebKit，
        // 明确回退 JavaScriptCore 并记日志，不冒充
        // WebView 已运行。binary-body-mode 的
        // Uint8Array body 桥未做，同样回退 JSC。
        // LocalAPI /v1/features/scripting 开关（默认开）。
        guard SharedConfig.featureEnabled("scripting") else {
            return RunOutcome(error: "脚本功能已被开关关闭，已放行")
        }
        guard source.utf8.count
                <= Self.maxScriptSourceBytes else {
            return RunOutcome(
                error: "脚本源码 \(source.utf8.count) 字节"
                    + "超过 \(Self.maxScriptSourceBytes / 1024 / 1024) MB"
                    + "上限，未运行已放行")
        }
        if rule.options["engine"]?.lowercased() == "webview" {
            if WebViewScriptHost.isAvailable,
               rule.options["binary-body-mode"] != "true" {
                return Self.sanitizedOutcome(
                    await runWebView(
                    rule: rule, source: source,
                    request: request, response: response,
                    globals: globals))
            }
            logHandler("[\(rule.name)] engine=webview 在当前进程"
                + "不可用（扩展进程无 WebKit 或 binary-body-mode），"
                + "回退 JavaScriptCore")
        }
        let state = RunState()
        state.timeoutLimit = timeout(for: rule)
        state.idleQueue = state.queue
        // engine 并行上限：至多 2 个 JSC 会话并行，超出
        // FIFO 排队；排队超过 timeout 仍未开始按超时
        // 完成（手册）。名额在会话真正结束时释放
        // （RunState.releaseSlotIfEnded）。
        let gate = sessionGate
        guard await gate.acquire(timeout: state.timeoutLimit)
        else {
            return RunOutcome(
                error: "脚本排队超过 timeout"
                    + "（\(state.timeoutLimit)s）未开始"
                    + "（并行上限 \(Self.maxParallelJSCSessions)），已放行",
                timedOut: true)
        }
        state.onSessionEnd = { gate.release() }
        let outcome = await withCheckedContinuation { continuation in
            state.lock.lock()
            state.continuation = continuation
            state.lock.unlock()
            // 执行看门狗在 execute 真正开始时才计时；
            // 排队等待已由上面的 acquire 超时单独约束。
            state.queue.async { [weak self] in
                guard let self else {
                    state.finish(RunOutcome(error: "引擎已释放，已放行"), force: true)
                    return
                }
                self.execute(rule: rule, source: source, request: request,
                             response: response, globals: globals,
                             state: state)
            }
        }
        return Self.sanitizedOutcome(outcome)
    }

    /// $done 结果隔离校验/截断：body 超硬上限或
    /// 头异常庞大时整份结果作废（error 放行原文，
    /// 不截断 HTTP body 造坏报文）；Panel 内容/
    /// rawDescription/地址列表截断到有界大小。
    static func sanitizedPayload(
        _ payload: DonePayload)
        -> (payload: DonePayload?, error: String?) {
        var payload = payload
        func headersTooBig(
            _ headers: [String: String]?) -> Bool {
            guard let headers else { return false }
            if headers.count > maxResultHeaders {
                return true
            }
            return headers.reduce(0) {
                $0 + $1.key.utf8.count + $1.value.utf8.count
            } > maxResultHeaderBytes
        }
        let bodyBytes = max(
            payload.body?.utf8.count ?? 0,
            payload.bodyData?.count ?? 0,
            payload.response?.body?.count ?? 0)
        if bodyBytes > hardMaxBodyBytes
            || headersTooBig(payload.headers)
            || headersTooBig(payload.response?.headers) {
            return (nil,
                    "脚本结果超过隔离上限"
                    + "（body \(bodyBytes) 字节/头过大），"
                    + "已作废放行原文")
        }
        payload.addresses = Array(
            payload.addresses.prefix(64))
        payload.servers = Array(payload.servers.prefix(64))
        if let content = payload.panelContent,
           content.count > 16384 {
            payload.panelContent =
                String(content.prefix(16384))
        }
        if let raw = payload.rawDescription,
           raw.count > 4096 {
            payload.rawDescription =
                String(raw.prefix(4096))
        }
        return (payload, nil)
    }

    private static func sanitizedOutcome(
        _ outcome: RunOutcome) -> RunOutcome {
        guard let payload = outcome.payload else {
            return outcome
        }
        let checked = sanitizedPayload(payload)
        if let error = checked.error {
            return RunOutcome(
                logs: outcome.logs, error: error,
                timedOut: outcome.timedOut)
        }
        var result = outcome
        result.payload = checked.payload
        result.logs = Array(outcome.logs.prefix(501))
        return result
    }

    // MARK: - WebView 宿主（App 进程）

    /// engine=webview 在主 App 的真运行：WebView
    /// 门（至多 3 并行，排队超时按脚本 timeout）
    /// + WebViewScriptHost；$done/$httpClient/
    /// $httpAPI/$persistentStore/$notification/$surge 动作
    /// 经收集式桥回原生应用（见宿主文件头）。
    private func runWebView(
        rule: ScriptRule, source: String,
        request: ScriptHTTPRequest?,
        response: ScriptHTTPResponse?,
        globals: [String: Any]
    ) async -> RunOutcome {
        let limit = timeout(for: rule)
        let gate = Self.sharedWebViewGate
        guard await gate.acquire(timeout: limit) else {
            return RunOutcome(
                error: "脚本排队超过 timeout（\(limit)s）未开始"
                    + "（WebView 并行上限 "
                    + "\(Self.maxParallelWebViewSessions)），已放行",
                timedOut: true)
        }
        defer { gate.release() }

        // bootstrap 全局：与 JSC 注入同名同形。
        var bootstrap: [String: Any] = [
            "$script": Self.scriptDictionary(rule: rule),
            "$environment": Self.environmentDictionary(),
            "$network": networkDictionary(),
            // $surge.selectGroupDetails 的数据面：
            // shim 同步返回此快照（与 JSC 同形）。
            "__orbitSelectGroups":
                selectGroupDetailsDictionary(),
        ]
        if let argument = rule.options["argument"] {
            bootstrap["$argument"] = argument
        }
        for (key, value) in globals
        where JSONSerialization.isValidJSONObject(
            [key: value]) {
            bootstrap[key] = value
        }
        // $request/$response：body 文本注入规则与
        // JSC 一致（requires-body/max-size/UTF-8）。
        let probeState = RunState()
        if let request {
            bootstrap["$request"] = requestDictionary(
                request, rule: rule, state: probeState)
        }
        if let response {
            bootstrap["$response"] = responseDictionary(
                response, rule: rule, state: probeState)
        }
        guard let bootstrapData = try? JSONSerialization
                .data(withJSONObject: bootstrap),
              let bootstrapJSON = String(
                  data: bootstrapData, encoding: .utf8)
        else {
            return RunOutcome(
                error: "WebView bootstrap 序列化失败，已放行")
        }
        let defaultKey = rule.scriptPath
            ?? rule.options["script-path"] ?? rule.name
        let result = await WebViewScriptHost.run(
            source: source, timeout: limit,
            bootstrapJSON: bootstrapJSON,
            storeSnapshot: Self.storeSnapshot(),
            defaultStoreKey: defaultKey,
            httpAPIHandler: { [weak self] method, path,
                bodyJSON in
                guard let self else {
                    return (status: 503,
                            json: "{\"error\":\"$httpAPI "
                                + "引擎已释放\"}")
                }
                let body = (try? JSONSerialization
                    .jsonObject(
                        with: Data(bodyJSON.utf8)))
                    as? [String: Any] ?? [:]
                let response = await self.httpAPIDispatch(
                    method: method, path: path, body: body)
                let data = (try? JSONSerialization.data(
                    withJSONObject: response.json))
                    ?? Data("{}".utf8)
                return (status: response.status,
                        json: String(
                            decoding: data, as: UTF8.self))
            })
        for line in result.logs {
            // WebView shim 给 warn/error/debug 行加级别
            // 标记前缀，据此按级别写脚本日志（与 JSC 一致）。
            let level: OrbitLog.Level =
                line.hasPrefix("[warn] ") ? .warn
                : line.hasPrefix("[error] ") ? .error
                : line.hasPrefix("[debug] ") ? .debug
                : .info
            emitScriptLog(level: level,
                          message: "[\(rule.name)] \(line)")
        }
        applyStoreWrites(result.storeWrites,
                         defaultKey: defaultKey, rule: rule)
        postNotifications(result.notifications, rule: rule)
        applySurgeActions(result.surgeActions, rule: rule)
        if let error = result.error {
            return RunOutcome(
                logs: result.logs, error: error,
                timedOut: result.timedOut)
        }
        guard let doneJSON = result.doneJSON else {
            return RunOutcome(
                logs: result.logs,
                error: "脚本结束但未调用 $done，已放行")
        }
        return RunOutcome(
            payload: Self.parseDoneJSON(doneJSON),
            logs: result.logs)
    }

    private static func environmentDictionary()
        -> [String: Any] {
        // 手册：system 为 OS 名（iOS/macOS），版本在
        // surge-version/build（本实现如实标 Orbit）。
        [
            "system": "iOS",
            "surge-version": "Orbit 1.0.10",
            "surge-build": "1",
            "language": Locale.current.identifier,
            "device-model": deviceModel(),
        ]
    }

    private static func deviceModel() -> String {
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
        return machine
    }

    /// $script 手册字段：name/type/startTime（epoch 秒）/
    /// sessionID（短随机）/binaryBodyMode。
    private static func scriptDictionary(rule: ScriptRule)
        -> [String: Any] {
        [
            "name": rule.name,
            "type": rule.type,
            "startTime": Date().timeIntervalSince1970,
            "sessionID": String(UUID().uuidString.prefix(8))
                .lowercased(),
            "binaryBodyMode":
                rule.options["binary-body-mode"] == "true",
        ]
    }

    private func networkDictionary() -> [String: Any] {
        let snapshot = NetworkInfoProvider.shared.current()
        let dnsServers = (currentProfile()
            .general["dns-server"] ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && $0.lowercased() != "system" }
        return [
            "wifi": [
                "ssid": snapshot.ssid ?? NSNull(),
                "bssid": snapshot.bssid ?? NSNull(),
                "primaryAddress": NSNull(),
            ] as [String: Any],
            "v4": [
                "primaryAddress": snapshot.primaryAddress
                    ?? NSNull(),
                "primaryInterface": snapshot.primaryInterface
                    ?? NSNull(),
                "primaryRouter": snapshot.primaryRouter
                    ?? NSNull(),
            ] as [String: Any],
            "v6": [
                "primaryAddress": NSNull(),
                "primaryInterface": NSNull(),
            ] as [String: Any],
            "dns": dnsServers,
            "cellular-data": [
                "carrier": snapshot.cellularCarrier ?? NSNull(),
                "radio": snapshot.cellularRadio ?? NSNull(),
                "primaryAddress": NSNull(),
            ] as [String: Any],
        ]
    }

    /// $persistentStore 启动快照（App Group，
    /// 前缀 scriptStore.）：总量 ≤4 MiB、≤256 键，
    /// 超限键跳过并记日志（不把大存储全量注入页面）。
    private static func storeSnapshot() -> [String: String] {
        guard let defaults = UserDefaults(
            suiteName: SharedConfig.appGroup) else { return [:] }
        var snapshot: [String: String] = [:]
        var totalBytes = 0
        for (key, value) in defaults.dictionaryRepresentation()
        where key.hasPrefix("scriptStore.") {
            guard snapshot.count < 256,
                  let text = value as? String,
                  totalBytes + text.utf8.count
                      <= 4 * 1024 * 1024
            else { continue }
            totalBytes += text.utf8.count
            snapshot[String(key.dropFirst(
                "scriptStore.".count))] = text
        }
        return snapshot
    }

    /// WebView $persistentStore 写回：校验与 JSC
    /// 一致（显式 key 无「/」、单值 ≤4 MiB）。
    private func applyStoreWrites(
        _ writes: [String: String?],
        defaultKey: String, rule: ScriptRule) {
        guard !writes.isEmpty,
              let defaults = UserDefaults(
                  suiteName: SharedConfig.appGroup)
        else { return }
        for (key, value) in writes.prefix(256) {
            let effective = key.isEmpty ? defaultKey : key
            guard effective == defaultKey
                    || !effective.contains("/")
            else {
                logHandler("[\(rule.name)] $persistentStore "
                    + "key 非法，未写入：\(key)")
                continue
            }
            if let value {
                guard value.utf8.count <= 4 * 1024 * 1024
                else {
                    logHandler("[\(rule.name)] $persistentStore "
                        + "值超过上限，未写入 key=\(effective)")
                    continue
                }
                defaults.set(value,
                             forKey: "scriptStore." + effective)
            } else {
                defaults.removeObject(
                    forKey: "scriptStore." + effective)
            }
        }
        _ = defaults.synchronize()
    }

    private func postNotifications(
        _ notifications: [[String: String]],
        rule: ScriptRule) {
        for item in notifications.prefix(32) {
            let content = UNMutableNotificationContent()
            content.title = item["title"].flatMap {
                $0.isEmpty ? nil : $0
            } ?? rule.name
            content.subtitle = item["subtitle"] ?? ""
            content.body = item["body"] ?? ""
            content.sound = .default
            var userInfo: [String: Any] = ["script": rule.name]
            if let url = item["url"], !url.isEmpty {
                userInfo["url"] = url
            }
            content.userInfo = userInfo
            let request = UNNotificationRequest(
                identifier: "orbit.script.\(UUID().uuidString)",
                content: content, trigger: nil)
            UNUserNotificationCenter.current().add(request) {
                [weak self] error in
                if let error {
                    self?.logHandler(
                        "[\(rule.name)] 通知发送失败："
                        + error.localizedDescription)
                }
            }
        }
    }

    private func applySurgeActions(
        _ actions: [[String: String]], rule: ScriptRule) {
        for action in actions.prefix(32) {
            switch action["type"] {
            case "setSelectGroupPolicy":
                guard let groupName = action["group"],
                      let policyName = action["policy"],
                      let group = currentProfile()
                          .group(named: groupName),
                      RuleEngine.assembledMembers(
                          of: group,
                          profile: currentProfile())
                          .contains(policyName)
                else { continue }
                var selections = SharedConfig.loadSelections()
                selections[groupName] = policyName
                SharedConfig.saveSelections(selections)
                ruleEngine?.selections = selections
                logHandler("[\(rule.name)] 策略组 "
                    + "\(groupName) -> \(policyName)")
            case "setOutboundMode":
                guard let mode = action["mode"]?.lowercased(),
                      ["rule", "direct", "global-proxy"]
                          .contains(mode)
                else { continue }
                SharedConfig.saveOutboundMode(mode)
                ruleEngine?.outboundMode = mode
                logHandler("[\(rule.name)] 出站模式 -> \(mode)")
            case "setCapture":
                SharedConfig.saveFeature(
                    "capture",
                    enabled: action["enabled"] == "true")
            case "setRewrite":
                SharedConfig.saveFeature(
                    "rewrite",
                    enabled: action["enabled"] == "true")
            default:
                continue
            }
        }
    }

    /// WebView $done JSON -> DonePayload（字段语义
    /// 与 JSC parseDone 一致；Uint8Array 经 JSON
    /// 变成数字键对象时按字节还原，上限 16 MiB）。
    static func parseDoneJSON(_ text: String)
        -> DonePayload {
        var payload = DonePayload()
        payload.rawDescription = text
        guard let data = text.data(using: .utf8),
              let value = try? JSONSerialization.jsonObject(
                  with: data, options: [.fragmentsAllowed])
        else { return payload }
        // JSON 布尔经 JSONSerialization 为 objCType
        // "c" 的 NSNumber（与数字 0/1 区分）。
        if let number = value as? NSNumber,
           String(cString: number.objCType) == "c" {
            payload.matched = number.boolValue
            return payload
        }
        guard let dict = value as? [String: Any] else {
            return payload
        }
        if let resp = dict["response"] as? [String: Any] {
            var respBody = (resp["body"] as? String)
                .map { Data($0.utf8) }
            if respBody == nil {
                respBody = bytesFromJSON(resp["body"])
            }
            payload.response = ScriptHTTPResponse(
                status: intValue(resp["status"])
                    ?? intValue(resp["statusCode"]) ?? 200,
                headers: stringDictionary(resp["headers"]),
                body: respBody)
        }
        payload.url = dict["url"] as? String
        payload.method = dict["method"] as? String
        if dict["headers"] != nil {
            payload.headers = stringDictionary(dict["headers"])
        }
        payload.body = dict["body"] as? String
        if payload.body == nil {
            payload.bodyData = bytesFromJSON(dict["body"])
        }
        payload.status = intValue(dict["status"])
            ?? intValue(dict["statusCode"])
        if let matched = dict["matched"] as? NSNumber {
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
        payload.abort = (dict["abort"] as? NSNumber)?.boolValue
            ?? (dict["abort"] as? Bool) ?? false
        return payload
    }

    /// WebView $done body 的字节还原：shim 把
    /// ArrayBuffer/TypedArray/DataView（只取视图范围）
    /// 与数字数组编码为 {__orbitBytesBase64} 标记；
    /// 旧形数字键对象（Uint8Array 经 JSON）与数字数组
    /// 亦接受，值须为 0...255 整数，否则整段拒绝
    /// （不截断冒充）。上限 16 MiB。
    static func bytesFromJSON(_ value: Any?)
        -> Data? {
        if let dict = value as? [String: Any],
           let base64 = dict["__orbitBytesBase64"] as? String {
            guard let data = Data(base64Encoded: base64),
                  data.count <= 16 * 1024 * 1024
            else { return nil }
            return data
        }
        func byte(_ item: Any) -> UInt8? {
            guard let number = item as? NSNumber,
                  String(cString: number.objCType) != "c",
                  number.doubleValue == number.doubleValue.rounded(),
                  (0...255).contains(number.intValue)
            else { return nil }
            return UInt8(number.intValue)
        }
        if let array = value as? [Any] {
            guard array.count <= 16 * 1024 * 1024 else {
                return nil
            }
            var bytes = Data(count: array.count)
            for (index, item) in array.enumerated() {
                guard let value = byte(item) else { return nil }
                bytes[index] = value
            }
            return bytes
        }
        guard let dict = value as? [String: Any],
              !dict.isEmpty, dict.count <= 16 * 1024 * 1024
        else { return nil }
        var bytes = Data(count: dict.count)
        for (key, item) in dict {
            guard let index = Int(key),
                  index >= 0, index < dict.count,
                  let value = byte(item)
            else { return nil }
            bytes[index] = value
        }
        return bytes
    }

    /// 在本会话串行队列上建 JSContext、注入 API、执行源码。
    private func execute(rule: ScriptRule, source: String,
                         request: ScriptHTTPRequest?,
                         response: ScriptHTTPResponse?,
                         globals: [String: Any] = [:],
                         state: RunState) {
        guard !state.isFinished else { return }
        // 执行开始才启动看门狗（独立队列：JS 死循环占住会话队列时
        // 也能按时放行调用方；但杀不掉 JS 本身，见类注释限制）。
        let limit = state.timeoutLimit
        let watchdog = DispatchWorkItem { [weak state] in
            state?.finish(RunOutcome(error: "脚本超时（\(limit)s），已放行",
                                     timedOut: true), force: true)
        }
        state.lock.lock()
        state.watchdog = watchdog
        state.deadline = Date().addingTimeInterval(limit)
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
        // $argument：仅配置了 argument= 时存在（手册）。
        if let argument = rule.options["argument"] {
            context.setObject(argument,
                              forKeyedSubscript: "$argument" as NSString)
        }
        context.setObject(Self.scriptDictionary(rule: rule),
                          forKeyedSubscript: "$script" as NSString)
        // $trigger/$input/$intent 仅对应启动路径存在
        // （手册），未提供时为 undefined，不注入 null。
        for (key, value) in globals {
            context.setObject(value, forKeyedSubscript: key as NSString)
        }
        injectBase64AndText(into: context)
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

        // $done(result)：只认第一次，重复调用记日志忽略
        // （常见于回调与兜底定时器双路 $done）。
        let doneBlock: @convention(block) (JSValue?) -> Void = { [weak self, weak state] value in
            guard let state else { return }
            state.lock.lock()
            state.doneCount += 1
            let count = state.doneCount
            state.lock.unlock()
            if count > 1 {
                let line = "重复 $done 已忽略（只认第一次）"
                state.appendLog(line)
                self?.logHandler("[\(rule.name)] \(line)")
                return
            }
            state.finish(RunOutcome(payload: Self.parseDone(value)))
        }
        context.setObject(doneBlock, forKeyedSubscript: "$done" as NSString)

        // console.log / info / warn / error / debug：
        // 按级别写脚本日志（warn/error/debug 行首带级别
        // 标记，运行结果 logs 同样可见级别）；参数格式化
        // 在 JS 侧做：Error 显示「名称: 消息」（含嵌套在
        // 对象/数组里的 Error）、对象 JSON 化、循环引用/
        // BigInt 不抛错丢行。
        if let console = JSValue(newObjectIn: context) {
            let formatter: JSValue? = context.evaluateScript("""
                (function(v) {
                  if (typeof v === 'string') return v;
                  if (v instanceof Error) {
                    return (v.name || 'Error') + ': '
                      + (v.message || '');
                  }
                  if (v === undefined) return 'undefined';
                  if (typeof v === 'function') {
                    return String(v);
                  }
                  if (typeof v === 'symbol'
                      || typeof v === 'bigint') {
                    return String(v);
                  }
                  try {
                    var seen = (typeof WeakSet !== 'undefined')
                      ? new WeakSet() : null;
                    var text = JSON.stringify(v, function(k, val) {
                      if (val instanceof Error) {
                        return (val.name || 'Error') + ': '
                          + (val.message || '');
                      }
                      if (typeof val === 'bigint') {
                        return String(val);
                      }
                      if (val && typeof val === 'object') {
                        if (seen) {
                          if (seen.has(val)) return '[Circular]';
                          seen.add(val);
                        }
                      }
                      return val;
                    });
                    return text === undefined ? String(v) : text;
                  } catch (e) {
                    return String(v);
                  }
                })
                """)
            for level in ["log", "error", "warn", "info", "debug"] {
                let block: @convention(block) () -> Void = { [weak self, weak state] in
                    let args = (JSContext.currentArguments() as? [JSValue]) ?? []
                    // 手册：对象 JSON.stringify，单行截断 512 KB。
                    let text = String(args.map { arg -> String in
                        if arg.isString {
                            return arg.toString() ?? ""
                        }
                        if let formatter, !formatter.isUndefined,
                           let rendered = formatter
                               .call(withArguments: [arg])?
                               .toString() {
                            return rendered
                        }
                        return arg.toString() ?? "undefined"
                    }.joined(separator: " ").prefix(512 * 1024))
                    let orbitLevel: OrbitLog.Level
                    let line: String
                    switch level {
                    case "warn":
                        orbitLevel = .warn
                        line = "[warn] " + text
                    case "error":
                        orbitLevel = .error
                        line = "[error] " + text
                    case "debug":
                        orbitLevel = .debug
                        line = "[debug] " + text
                    default:
                        orbitLevel = .info
                        line = text
                    }
                    state?.appendLog(line)
                    self?.emitScriptLog(
                        level: orbitLevel,
                        message: "[\(rule.name)] \(line)")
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
        if body.count > Self.bodyLimit(for: rule) { return }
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
        let limit = Self.bodyLimit(for: rule)
        if body.count > limit {
            let line = "\(label)体 \(body.count) 字节超过 max-size=\(limit)，未注入 body"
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
            // body 可为字符串或 Uint8Array（binary-body-mode 短路）。
            var respBody = (resp["body"] as? String).map { Data($0.utf8) }
            if respBody == nil {
                respBody = bytesValue(
                    value.forProperty("response")?.forProperty("body"))
            }
            payload.response = ScriptHTTPResponse(
                status: intValue(resp["status"])
                    ?? intValue(resp["statusCode"]) ?? 200,
                headers: stringDictionary(resp["headers"]),
                body: respBody)
        }
        payload.url = dict["url"] as? String
        payload.method = dict["method"] as? String
        if dict["headers"] != nil {
            payload.headers = stringDictionary(dict["headers"])
        }
        payload.body = dict["body"] as? String
        if payload.body == nil {
            payload.bodyData = bytesValue(value.forProperty("body"))
        }
        payload.status = intValue(dict["status"])
            ?? intValue(dict["statusCode"])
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
        payload.abort = (dict["abort"] as? Bool)
            ?? (dict["abort"] as? NSNumber)?.boolValue ?? false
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
            else if let array = v as? [Any] {
                // 多值头（如 set-cookie 数组）合并保留，不丢弃。
                let parts = array.compactMap { item -> String? in
                    if let s = item as? String { return s }
                    if let n = item as? NSNumber { return n.stringValue }
                    return nil
                }
                if !parts.isEmpty { out[key] = parts.joined(separator: ", ") }
            }
        }
        return out
    }

    /// JS 字节体 -> Data（上限 16 MiB）：ArrayBuffer、
    /// 任意 TypedArray、DataView 与普通数字数组。
    /// TypedArray/DataView 只取视图范围
    /// （buffer+byteOffset+byteLength），子视图
    /// （subarray/偏移构造）绝不把整个底层 buffer
    /// 发出去；多字节元素按内存字节序发送，不按
    /// 元素值截断。普通对象（含 {length:...} 的
    /// array-like）返回 nil，$httpClient 据此走
    /// JSON body 路径，不误判为字节数组。
    /// $done 的 body/response.body、$httpClient 的
    /// body、$utils.ungzip 共用此入口。
    static func bytesValue(_ value: JSValue?) -> Data? {
        guard let value, value.isObject,
              let context = value.context,
              let view = context.evaluateScript("""
                (function(v) {
                  if (typeof ArrayBuffer !== 'undefined'
                      && ArrayBuffer.isView
                      && ArrayBuffer.isView(v)) {
                    return new Uint8Array(
                      v.buffer, v.byteOffset, v.byteLength);
                  }
                  if (v instanceof ArrayBuffer) {
                    return new Uint8Array(v);
                  }
                  if (Array.isArray(v)) {
                    for (var i = 0; i < v.length; i++) {
                      if (typeof v[i] !== 'number'
                          || !isFinite(v[i])) return null;
                    }
                    return Uint8Array.from(v);
                  }
                  return null;
                })
                """)?.call(withArguments: [value]),
              view.isObject,
              let length = view.forProperty("length")?.toInt32(),
              length >= 0, length <= 16 * 1024 * 1024
        else { return nil }
        var bytes = Data(count: Int(length))
        for index in 0..<Int(length) {
            bytes[index] = UInt8(
                truncatingIfNeeded: view.atIndex(index)?.toInt32() ?? 0)
        }
        return bytes
    }

    /// atob/btoa 与 TextEncoder/TextDecoder：JavaScriptCore
    /// 裸 JSContext 无这些 Web API，而脚本与 binary-body-mode
    /// 注入（injectBinaryBody 用 atob）都依赖它们。
    /// atob/btoa 按 Web 语义走 Latin-1 字节串，非法输入抛
    /// JS 异常（不静默返回空串掩盖错误）。
    private func injectBase64AndText(into context: JSContext) {
        let btoaBlock: @convention(block) (JSValue?) -> String = { value in
            let text = (value?.isNull == true || value?.isUndefined == true)
                ? "" : (value?.toString() ?? "")
            var bytes: [UInt8] = []
            for scalar in text.unicodeScalars {
                guard scalar.value <= 0xFF else {
                    if let ctx = JSContext.current() {
                        ctx.exception = JSValue(
                            newErrorFromMessage:
                                "btoa: 字符串含 Latin-1 之外字符",
                            in: ctx)
                    }
                    return ""
                }
                bytes.append(UInt8(scalar.value))
            }
            return Data(bytes).base64EncodedString()
        }
        let atobBlock: @convention(block) (JSValue?) -> String = { value in
            let text = (value?.isNull == true || value?.isUndefined == true)
                ? "" : (value?.toString() ?? "")
            let compact = text.filter { !$0.isWhitespace }
            guard let data = Data(base64Encoded: compact) else {
                if let ctx = JSContext.current() {
                    ctx.exception = JSValue(
                        newErrorFromMessage: "atob: 非法 base64",
                        in: ctx)
                }
                return ""
            }
            return String(bytes: [UInt8](data), encoding: .isoLatin1) ?? ""
        }
        context.setObject(btoaBlock, forKeyedSubscript: "btoa" as NSString)
        context.setObject(atobBlock, forKeyedSubscript: "atob" as NSString)
        // TextEncoder/TextDecoder 以 JS 多填充实现（UTF-8）。
        context.evaluateScript("""
            if (typeof TextEncoder === 'undefined') {
              globalThis.TextEncoder = function() {};
              TextEncoder.prototype.encode = function(s) {
                var u = unescape(encodeURIComponent(String(s)));
                var a = new Uint8Array(u.length);
                for (var i = 0; i < u.length; i++) a[i] = u.charCodeAt(i);
                return a;
              };
            }
            if (typeof TextDecoder === 'undefined') {
              globalThis.TextDecoder = function() {};
              TextDecoder.prototype.decode = function(input) {
                if (!input) return '';
                var a = (input instanceof ArrayBuffer)
                  ? new Uint8Array(input)
                  : (ArrayBuffer.isView(input)
                     ? new Uint8Array(input.buffer,
                         input.byteOffset, input.byteLength)
                     : input);
                var s = '';
                for (var i = 0; i < a.length; i += 8192) {
                  s += String.fromCharCode.apply(null,
                    Array.prototype.slice.call(a, i, i + 8192));
                }
                try { return decodeURIComponent(escape(s)); }
                catch (e) { return s; }
              };
            }
            """)
    }

    // MARK: $httpClient

    /// $httpClient 回调 data：文本模式为 UTF-8 字符串，
    /// binary-mode=true 为 Uint8Array（与 Surge 语义一致；
    /// 旧实现回 base64 字符串，脚本需 atob 的写法请改直接用
    /// 字节数组，或 btoa(String.fromCharCode(...data))）。
    private enum HTTPClientData {
        case text(String)
        case binary(Data)
    }

    /// $httpClient.get/post/put/delete/head/patch/options
    /// (options, callback)
    /// options：URL 字符串，或 {url, headers, body, timeout,
    /// insecure, auto-redirect, binary-mode}；body 可为字符串、
    /// Uint8Array/ArrayBuffer/数字数组（按字节发送），或
    /// 普通对象（按 JSON 发送并在
    /// 未设 Content-Type 时补 application/json）。
    /// callback(error, response, data)：成功 error=null，
    /// response={status, statusCode, headers}。
    /// timeout 单位秒，钳制到脚本剩余时限（看门狗先到则取消
    /// 在途请求，回调不再执行）。policy/policy-descriptor
    /// 指定出站策略本实现未支持，明确回调 error，不静默直连。
    /// 直连网络、不经代理规则；回调回到本会话串行队列执行。
    private func injectHTTPClient(into context: JSContext, rule: ScriptRule,
                                  state: RunState) {
        guard let client = JSValue(newObjectIn: context) else { return }
        for method in ["get", "post", "put", "delete", "head", "patch", "options"] {
            let block: @convention(block) (JSValue?, JSValue?) -> Void = {
                [weak self, weak state] options, callback in
                guard let self, let state else { return }
                guard let callback, callback.isObject else {
                    let line = "$httpClient.\(method.lowercased()) 缺少 callback，已忽略"
                    state.appendLog(line)
                    self.logHandler("[\(rule.name)] \(line)")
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
        guard !state.hasPendingFinish else { return }
        var urlString: String?
        var headers: [String: String] = [:]
        var bodyData: Data?
        var bodyIsJSON = false
        var timeout: TimeInterval = 5
        var insecure = false
        var autoRedirect = true
        var binaryMode = false
        var autoCookie = true
        var fullHeaderMode = false
        var policyName: String?
        var policyDescriptor: String?
        if let options, options.isString {
            urlString = options.toString()
        } else if let options, options.isObject,
                  let dict = options.toDictionary() as? [String: Any] {
            urlString = (dict["url"] as? String) ?? (dict["URL"] as? String)
            headers = Self.stringDictionary(dict["headers"])
            if let bodyValue = options.forProperty("body"),
               !bodyValue.isUndefined, !bodyValue.isNull {
                if bodyValue.isString {
                    bodyData = Data((bodyValue.toString() ?? "").utf8)
                } else if let bytes = Self.bytesValue(bodyValue) {
                    bodyData = bytes
                } else if bodyValue.isObject,
                          let object = bodyValue.toObject(),
                          JSONSerialization.isValidJSONObject(object),
                          let json = try? JSONSerialization.data(
                              withJSONObject: object) {
                    bodyData = json
                    bodyIsJSON = true
                } else {
                    bodyData = Data((bodyValue.toString() ?? "").utf8)
                }
            }
            if let t = (dict["timeout"] as? NSNumber)?.doubleValue, t > 0 {
                timeout = min(t, 120)
            }
            insecure = (dict["insecure"] as? Bool) ?? false
            if let redirect = dict["auto-redirect"] as? Bool {
                autoRedirect = redirect
            }
            binaryMode = (dict["binary-mode"] as? Bool) ?? false
            autoCookie = (dict["auto-cookie"] as? Bool) ?? true
            fullHeaderMode =
                (dict["full-header-mode"] as? Bool) ?? false
            // policy / policy-descriptor（后者优先）：指定
            // 出站策略。经本地代理（隧道运行中）转发，
            // DIRECT 则直连。
            // 手册 policy-descriptor 为完整策略描述字符串
            // （如 "https, example.com, 443, ..."）；本实现
            // 只能按名锁定已有策略，描述串无法解析为已有
            // 策略名时明确回调 error，不静默直连（见下）。
            if let descriptor = dict["policy-descriptor"]
                as? String {
                policyDescriptor = descriptor
                let first = descriptor
                    .split(separator: ",").first
                    .map { $0.trimmingCharacters(
                        in: .whitespaces) } ?? ""
                if currentProfile().proxy(named: first) != nil
                    || currentProfile().group(named: first) != nil {
                    policyName = first
                }
            } else if let descriptor = dict["policy-descriptor"]
                as? [String: Any] {
                policyName = descriptor["name"] as? String
            }
            if policyName == nil, policyDescriptor == nil {
                policyName = dict["policy"] as? String
            }
        }
        // 请求超时不得超过脚本剩余时限：否则回调永远等不到
        // （看门狗先放行），且连接白占资源。
        let remaining = state.remainingTime()
        timeout = min(timeout, max(remaining, 0.1))

        state.lock.lock()
        // 手册：每脚本至多 64 并发 $httpClient。
        if state.httpCallbacks.count >= 64 {
            state.lock.unlock()
            callback.call(withArguments: [
                "$httpClient 并发超过上限 64", NSNull(), NSNull()])
            return
        }
        state.pendingAsync += 1
        state.nextCallbackID += 1
        let callbackID = state.nextCallbackID
        state.httpCallbacks[callbackID] = callback   // 防 JSValue 被回收
        state.lock.unlock()

        // 回调统一回到本会话串行队列执行 JS，并做待办计数收尾。
        let deliver: (String?, [String: Any]?, HTTPClientData?) -> Void = {
            [weak state] error, response, data in
            guard let state else { return }
            state.queue.async {
                state.lock.lock()
                let cb = state.httpCallbacks.removeValue(forKey: callbackID)
                state.httpSessions.removeValue(forKey: callbackID)
                state.pendingAsync -= 1
                state.jsExecuting = true
                state.lock.unlock()
                if !state.isFinished, let cb {
                    let dataArgument: Any
                    switch data {
                    case .text(let text):
                        dataArgument = text
                    case .binary(let bytes):
                        // 在回调所属 context 里构造 Uint8Array。
                        let base64 = bytes.base64EncodedString()
                        dataArgument = cb.context?.evaluateScript(
                            "(function(b){var s=atob(b);"
                            + "var a=new Uint8Array(s.length);"
                            + "for(var i=0;i<s.length;i++)"
                            + "a[i]=s.charCodeAt(i);return a;})('\(base64)')")
                            ?? NSNull()
                    case nil:
                        dataArgument = NSNull()
                    }
                    cb.call(withArguments: [error ?? NSNull(),
                                            response ?? NSNull(),
                                            dataArgument])
                }
                state.finishAfterJSExecution()
            }
        }

        guard remaining > 0 else {
            deliver("脚本剩余时限不足，$httpClient 未发出", nil, nil)
            return
        }
        if let policyDescriptor, policyName == nil {
            deliver("policy-descriptor 无法映射到已有策略："
                    + policyDescriptor, nil, nil)
            return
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
        if let bodyData, method != "GET", method != "HEAD" {
            request.httpBody = bodyData
            if bodyIsJSON,
               headers.keys.contains(where: {
                   $0.lowercased() == "content-type"
               }) == false {
                request.setValue("application/json",
                                 forHTTPHeaderField: "Content-Type")
            }
        }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = timeout
        config.timeoutIntervalForResource = timeout
        config.httpShouldSetCookies = autoCookie
        config.httpCookieAcceptPolicy = autoCookie
            ? .always : .never
        if let policyName,
           policyName.uppercased() != "DIRECT" {
            // 经本地代理转发（规则引擎按目标决策；指定
            // policy 时以临时规则锁定该目标到该策略）。
            if let host = url.host {
                var rules = ruleEngine?.temporaryRules ?? []
                rules.insert(Rule(
                    type: "DOMAIN", value: host,
                    policy: policyName,
                    raw: "DOMAIN,\(host),\(policyName)"), at: 0)
                ruleEngine?.temporaryRules = rules
            }
            config.connectionProxyDictionary = [
                kCFNetworkProxiesHTTPEnable as String: true,
                kCFNetworkProxiesHTTPProxy as String: "127.0.0.1",
                kCFNetworkProxiesHTTPPort as String: 6152,
                "HTTPSEnable": true,
                "HTTPSProxy": "127.0.0.1",
                "HTTPSPort": 6152,
            ]
        }
        state.lock.lock()
        let inFlight = state.httpSessions.count
        state.lock.unlock()
        guard inFlight < Self.maxInFlightHTTPPerScript else {
            deliver("$httpClient 在途请求超过 "
                    + "\(Self.maxInFlightHTTPPerScript) 个上限",
                    nil, nil)
            return
        }
        // 流式接收 + 累计限长：超限立即取消，不把大响应全量进内存。
        let delegate = HTTPClientDelegate(
            limit: Self.maxHTTPClientBytes, insecure: insecure,
            autoRedirect: autoRedirect, binaryMode: binaryMode,
            fullHeaderMode: fullHeaderMode) {
            error, response, data in
            deliver(error, response, data)
        }
        let session = URLSession(configuration: config, delegate: delegate,
                                 delegateQueue: nil)
        delegate.session = session
        // 登记在途会话：脚本 $done/超时结束时由 RunState 取消。
        state.lock.lock()
        state.httpSessions[callbackID] = session
        let alreadyFinished = state.finished || state.pendingFinish != nil
        state.lock.unlock()
        if alreadyFinished {
            session.invalidateAndCancel()
            deliver("脚本已结束，$httpClient 已取消", nil, nil)
            return
        }
        session.dataTask(with: request).resume()
    }

    /// $httpClient 流式下载代理：累计字节超上限即取消并回调 error。
    private final class HTTPClientDelegate: NSObject, URLSessionDataDelegate {
        private let limit: Int
        private let completion: (String?, [String: Any]?,
                                 HTTPClientData?) -> Void
        private var buffer = Data()
        private var httpResponse: HTTPURLResponse?
        private var finished = false
        private let lock = NSLock()
        private let insecure: Bool
        private let autoRedirect: Bool
        private let binaryMode: Bool
        private let fullHeaderMode: Bool
        weak var session: URLSession?

        init(limit: Int, insecure: Bool = false,
             autoRedirect: Bool = true, binaryMode: Bool = false,
             fullHeaderMode: Bool = false,
             completion: @escaping (String?, [String: Any]?,
                                    HTTPClientData?) -> Void) {
            self.limit = limit
            self.insecure = insecure
            self.autoRedirect = autoRedirect
            self.binaryMode = binaryMode
            self.fullHeaderMode = fullHeaderMode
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
                            data: HTTPClientData?) {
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
                // 超限/取消时 finish 已回调，这里被 finished 挡住；
                // 脚本结束取消时 deliver 侧以 isFinished 挡回调。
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
            let headersValue: Any = fullHeaderMode
                ? responseHeaders.map {
                    ["field": $0.key, "value": $0.value]
                }
                : responseHeaders
            // 手册：无 trailer 段时 response 无 trailers 键。
            finish(error: nil,
                   response: ["status": http.statusCode,
                              "statusCode": http.statusCode,
                              "headers": headersValue],
                   data: binaryMode
                       ? .binary(buffer)
                       : .text(String(decoding: buffer, as: UTF8.self)))
        }
    }

    // MARK: $notification

    /// $notification.post(title, subtitle, body[, options])，
    /// 亦接受单对象 {title, subtitle, body, url}。options 可为
    /// URL 字符串或 {url, media-url}：url/media-url 存入通知
    /// userInfo（点击跳转需主 App 通知代理处理，本文件只负责
    /// 携带，不假装已实现跳转）。null/undefined 参数按空串
    /// 处理（不显示字面 "null"）。
    /// 发本地通知；限制：需用户已在主 App 授权，Tunnel 扩展内
    /// 无法请求授权，未授权时通知被系统丢弃、仅留日志。
    private func injectNotification(into context: JSContext, rule: ScriptRule,
                                    state: RunState) {
        guard let notification = JSValue(newObjectIn: context) else { return }
        let block: @convention(block) () -> Void = { [weak self, weak state] in
            // 手册：notification 事件脚本不得 post，防通知环。
            if rule.type.lowercased() == "event",
               rule.options["event-name"] == "notification" {
                state?.appendLog(
                    "$notification.post 在 notification 事件中被拒绝")
                return
            }
            let args = (JSContext.currentArguments() as? [JSValue]) ?? []
            func stringArg(_ index: Int) -> String {
                guard args.indices.contains(index) else { return "" }
                let value = args[index]
                if value.isNull || value.isUndefined { return "" }
                return value.toString() ?? ""
            }
            var title = "", subtitle = "", body = ""
            var url: String?
            var mediaURL: String?
            var action: String?
            var actionText: String?
            var soundName: String?
            var soundEnabled: Bool?
            var mediaBase64: String?
            var mediaBase64Mime: String?
            var autoDismiss: Double?
            if let first = args.first, first.isObject,
               let dict = first.toDictionary() as? [String: Any] {
                title = dict["title"] as? String ?? ""
                subtitle = dict["subtitle"] as? String ?? ""
                body = dict["body"] as? String ?? ""
                url = dict["url"] as? String
                mediaURL = (dict["media-url"] as? String)
                    ?? (dict["mediaUrl"] as? String)
            } else {
                title = stringArg(0)
                subtitle = stringArg(1)
                body = stringArg(2)
                if args.indices.contains(3) {
                    let options = args[3]
                    if options.isString {
                        url = options.toString()
                    } else if options.isObject,
                              let dict = options.toDictionary()
                                  as? [String: Any] {
                        url = dict["url"] as? String
                        mediaURL = (dict["media-url"] as? String)
                            ?? (dict["mediaUrl"] as? String)
                        action = dict["action"] as? String
                        actionText = dict["text"] as? String
                        // 手册 sound 为 Boolean（是否播默认声）；
                        // 字符串形为旧兼容（自定义声名）。
                        soundName = dict["sound"] as? String
                        soundEnabled = (dict["sound"] as? NSNumber)
                            .map { String(cString: $0.objCType) == "c"
                                ? $0.boolValue : true }
                        mediaBase64 = dict["media-base64"] as? String
                        mediaBase64Mime =
                            dict["media-base64-mime"] as? String
                        autoDismiss = (dict["auto-dismiss"]
                            as? NSNumber)?.doubleValue
                    }
                }
            }
            var line = "通知：\(title) \(subtitle) \(body)"
                .trimmingCharacters(in: .whitespaces)
            if let url, !url.isEmpty { line += " url=\(url)" }
            state?.appendLog(line)
            self?.logHandler("[\(rule.name)] \(line)")
            let content = UNMutableNotificationContent()
            content.title = title.isEmpty ? rule.name : title
            content.subtitle = subtitle
            content.body = body
            if soundEnabled == false {
                content.sound = nil
            } else {
                content.sound = soundName.map {
                    UNNotificationSound(named:
                        UNNotificationSoundName($0))
                } ?? .default
            }
            var userInfo: [String: Any] = ["script": rule.name]
            if let url, !url.isEmpty { userInfo["url"] = url }
            if let mediaURL, !mediaURL.isEmpty {
                userInfo["media-url"] = mediaURL
            }
            // 手册：只给 url 不给 action 时隐含 open-url。
            if let action { userInfo["action"] = action }
            else if let url, !url.isEmpty {
                userInfo["action"] = "open-url"
            }
            if let mediaBase64, !mediaBase64.isEmpty {
                userInfo["media-base64"] = mediaBase64
                if let mediaBase64Mime {
                    userInfo["media-base64-mime"] = mediaBase64Mime
                }
            }
            if let actionText { userInfo["text"] = actionText }
            if let autoDismiss {
                userInfo["auto-dismiss"] = autoDismiss
            }
            content.userInfo = userInfo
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

    /// $persistentStore.read(key) / write(value, key) /
    /// write(null, key) 删除 / remove(key)（删除别名）。
    /// 存 App Group UserDefaults（键加前缀隔离），App 与 Tunnel
    /// 共享。字符串原样往返；非字符串（数字/布尔/对象/
    /// 数组/Date/TypedArray 等）一律 JSON.stringify 后存
    /// JSON 文本（read 返回该文本，脚本 JSON.parse 还原；
    /// 旧实现存 "[object Object]" 丢失数据）。不可 JSON 化
    /// （循环引用/BigInt/函数/Symbol，stringify 抛错或
    /// 返回 undefined）write 返回 false 且不改原值；
    /// write(null, key) 删除该键并返回 true。单值上限
    /// 4 MiB，超限 write 返回 false。read/write/remove
    /// 省略 key 时用缺省 key（script-path）。
    private func injectPersistentStore(into context: JSContext, rule: ScriptRule) {
        guard let store = JSValue(newObjectIn: context) else { return }
        let prefix = "scriptStore."
        // 手册：iOS 上限 4MB；缺省 key 按 script-path 共享；
        // 显式 key 不得含路径分隔符。注意缺省 key 本身就是
        // script-path（URL/本地路径必然含「/」），不能套用显式
        // key 的校验，否则无 key 的 read/write 恒失败；本实现
        // 存 UserDefaults 前缀键，缺省 key 含「/」无路径穿越问题。
        let maxValueBytes = 4 * 1024 * 1024
        let defaultKey = rule.scriptPath
            ?? rule.options["script-path"] ?? rule.name
        // 解析有效 key：显式 key 校验无「/」，缺省/空 key 用
        // defaultKey；显式 key 非法返回 nil。
        let resolveKey: (String?) -> String? = { key in
            guard let key, !key.isEmpty else { return defaultKey }
            return key.contains("/") ? nil : key
        }
        let readBlock: @convention(block) (String?) -> Any? = { key in
            let defaults = UserDefaults(suiteName: SharedConfig.appGroup)
            guard let effective = resolveKey(key) else { return NSNull() }
            return defaults?.string(forKey: prefix + effective)
                ?? NSNull()
        }
        let writeBlock: @convention(block) (JSValue?, String?) -> Bool = {
            [weak self] value, key in
            guard let key = resolveKey(key) else { return false }
            let defaults = UserDefaults(suiteName: SharedConfig.appGroup)
            guard let defaults else { return false }
            if let value, !value.isNull, !value.isUndefined {
                let text: String
                if value.isString {
                    text = value.toString() ?? ""
                } else {
                    // 非字符串走 JS 侧 JSON.stringify：
                    // toJSON/Date/TypedArray 语义与脚本
                    // 自行 stringify 一致；抛错（循环/
                    // BigInt）或结果 undefined（函数/
                    // Symbol）一律失败返回 false，不落盘。
                    guard let context = value.context,
                          let rendered = context.evaluateScript("""
                            (function(v) {
                              try {
                                var t = JSON.stringify(v);
                                return t === undefined ? null : t;
                              } catch (e) { return null; }
                            })
                            """)?.call(withArguments: [value]),
                          rendered.isString,
                          let string = rendered.toString()
                    else { return false }
                    text = string
                }
                guard text.utf8.count <= maxValueBytes else {
                    self?.logHandler(
                        "[\(rule.name)] $persistentStore 值超过 "
                        + "\(maxValueBytes / 1024) KiB 上限，未写入 key=\(key)")
                    return false
                }
                defaults.set(text, forKey: prefix + key)
            } else {
                defaults.removeObject(forKey: prefix + key)
            }
            // App/Tunnel 跨进程可见：显式同步到 App Group 容器。
            _ = defaults.synchronize()
            return true
        }
        let removeBlock: @convention(block) (String?) -> Bool = { key in
            // remove() 无参删缺省 key，与 read/write 缺省语义一致。
            guard let key = resolveKey(key),
                  let defaults = UserDefaults(
                      suiteName: SharedConfig.appGroup) else { return false }
            defaults.removeObject(forKey: prefix + key)
            _ = defaults.synchronize()
            return true
        }
        store.setObject(readBlock, forKeyedSubscript: "read" as NSString)
        store.setObject(writeBlock, forKeyedSubscript: "write" as NSString)
        store.setObject(removeBlock, forKeyedSubscript: "remove" as NSString)
        context.setObject(store, forKeyedSubscript: "$persistentStore" as NSString)
    }

    // MARK: $environment / $network / $utils / $surge / $httpAPI

    /// $environment：system / language / device-model 等。
    /// surge-version/build 如实标本实现，不冒充 Surge 版本。
    private func injectEnvironment(into context: JSContext) {
        context.setObject(Self.environmentDictionary(),
                          forKeyedSubscript: "$environment" as NSString)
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
        // SSID/BSSID：NEHotspotNetwork 后台刷新缓存
        // （wifi-info entitlement + 位置/VPN 条件，取不到
        // 为 null 优雅降级，见 NetworkInfoProvider 说明）。
        let snapshot = NetworkInfoProvider.shared.current()
        let network: [String: Any] = [
            "wifi": [
                "ssid": snapshot.ssid ?? NSNull(),
                "bssid": snapshot.bssid ?? NSNull(),
                "primaryAddress": wifiAddress ?? NSNull(),
            ] as [String: Any],
            "v4": [
                "primaryAddress": primaryAddress ?? NSNull(),
                "primaryInterface": primaryInterface ?? NSNull(),
                "primaryRouter": snapshot.primaryRouter ?? NSNull(),
            ] as [String: Any],
            "v6": [
                "primaryAddress": v6Address ?? NSNull(),
                "primaryInterface": v6Interface ?? NSNull(),
            ] as [String: Any],
            "dns": dnsServers,
            "cellular-data": [
                "carrier": snapshot.cellularCarrier ?? NSNull(),
                "radio": snapshot.cellularRadio ?? NSNull(),
                "primaryAddress": cellularAddress ?? NSNull(),
            ] as [String: Any],
        ]
        context.setObject(network, forKeyedSubscript: "$network" as NSString)
    }

    /// $utils.geoip / ipasn / ipaso / ungzip。
    /// geoip 需 geoip-db-url 库、ipasn/ipaso 需 asn-db-url 库，
    /// 默认内置 DB-IP Lite 库，无库（未打包/=none）返回 null；
    /// ungzip 手册形：Uint8Array 入、Uint8Array 出
    /// （输出上限 16 MB iOS）；兼容旧 base64 文本入、
    /// UTF-8 文本出。失败 null。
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
        let ungzipBlock: @convention(block) (JSValue?) -> Any? = {
            value in
            guard let value, !value.isNull, !value.isUndefined
            else { return NSNull() }
            if value.isString {
                guard let text = value.toString(),
                      let data = Data(base64Encoded: text),
                      let out = Self.gunzip(data),
                      out.count <= 16 * 1024 * 1024,
                      let string = String(data: out,
                                          encoding: .utf8)
                else { return NSNull() }
                return string
            }
            guard let data = Self.bytesValue(value),
                  let out = Self.gunzip(data),
                  out.count <= 16 * 1024 * 1024,
                  let context = JSContext.current()
            else { return NSNull() }
            let base64 = out.base64EncodedString()
            return context.evaluateScript(
                "(function(b){var s=atob(b);"
                + "var a=new Uint8Array(s.length);"
                + "for(var i=0;i<s.length;i++)"
                + "a[i]=s.charCodeAt(i);return a;})('\(base64)')")
                ?? NSNull()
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
        guard isize > 0, isize <= 16 * 1024 * 1024 else { return nil }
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

    /// $surge.selectGroupDetails 数据面（JSC 同步
    /// 返回与 WebView bootstrap 快照共用）：手册形
    /// {groups:{组名:[子策略]},decisions:{组名:选中}}
    /// （仅 select 组）。
    private func selectGroupDetailsDictionary()
        -> [String: Any] {
        let profile = currentProfile()
        let selections = SharedConfig.loadSelections()
        var groups: [String: [String]] = [:]
        var decisions: [String: Any] = [:]
        for group in profile.groups
        where group.kind == .select {
            let members = RuleEngine.assembledMembers(
                of: group, profile: profile)
            groups[group.name] = members
            decisions[group.name] = selections[group.name]
                ?? group.selected ?? members.first
                ?? NSNull()
        }
        return ["groups": groups, "decisions": decisions]
    }

    /// $httpAPI 分发（JSC 与 WebView 共用）：隧道
    /// 进程内（已注册上下文）直接 dispatch；App
    /// 进程经 RPC 到运行中的隧道执行（DNS flush
    /// 等真正跨进程生效），RPC 不通时回退进程内
    /// dispatch（写操作落共享存储，实时动作返回
    /// 503 如实报错，不假装成功）。
    private func httpAPIDispatch(
        method: String, path: String,
        body: [String: Any]
    ) async -> (status: Int, json: [String: Any]) {
        if LocalAPI.tunnelContext().0 != nil {
            let response = LocalAPI.dispatch(
                method: method, path: path, body: body,
                profile: currentProfile(),
                ruleEngine: ruleEngine)
            return (response.status, response.json)
        }
        do {
            let rpc = try await LocalAPIRPC.call(
                method: method, path: path, body: body,
                timeout: 2)
            return (rpc.status, rpc.json)
        } catch {
            let response = LocalAPI.dispatch(
                method: method, path: path, body: body,
                profile: currentProfile(),
                ruleEngine: ruleEngine)
            return (response.status, response.json)
        }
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
                  RuleEngine.assembledMembers(
                      of: group,
                      profile: self.currentProfile())
                      .contains(policyName)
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
        // 手册 $surge.logbook(content)：写一条 Logbook
        // （Recent Events）记录，挂脚本名下。
        let logbook: @convention(block) (String?) -> Bool = {
            [weak self] content in
            guard let content, !content.isEmpty else { return false }
            OrbitLog.info(.script, "[\(rule.name)] logbook：\(content)")
            self?.logHandler("[\(rule.name)] logbook：\(content)")
            return true
        }
        // selectGroupDetails：{groups, decisions}
        let selectGroupDetails: @convention(block) () -> [String: Any] = {
            [weak self] in
            self?.selectGroupDetailsDictionary() ?? [:]
        }
        // retestGroup(groupName, callback)：触发组测速，
        // 回调 availablePolicyNames。
        let retestGroup: @convention(block) () -> Void = {
            [weak self, weak state] in
            let args = (JSContext.currentArguments() as? [JSValue])
                ?? []
            let callback = args.last.flatMap {
                $0.isObject ? $0 : nil
            }
            guard let self, let groupName = args.first?.toString(),
                  let group = self.currentProfile()
                    .group(named: groupName) else {
                callback?.call(withArguments: [
                    ["availablePolicyNames": [] as [String]]
                        as [String: Any]])
                return
            }
            let profile = self.currentProfile()
            let members = RuleEngine.assembledMembers(
                of: group, profile: profile).compactMap {
                profile.proxy(named: $0)
            }
            Task { [weak self] in
                let results = await LatencyTester.testGroup(
                    group, profile: profile)
                let available = members.map(\.name).filter {
                    results[$0] != nil
                }
                _ = members
                state?.queue.async {
                    callback?.call(withArguments: [
                        ["availablePolicyNames": available]
                            as [String: Any]])
                }
            }
        }
        let setCapture: @convention(block) (Bool) -> Bool = {
            enabled in
            SharedConfig.saveFeature("capture", enabled: enabled)
            return true
        }
        let setRewrite: @convention(block) (Bool) -> Bool = {
            enabled in
            SharedConfig.saveFeature("rewrite", enabled: enabled)
            return true
        }
        surge.setObject(selectGroupDetails,
                        forKeyedSubscript: "selectGroupDetails" as NSString)
        surge.setObject(retestGroup,
                        forKeyedSubscript: "retestGroup" as NSString)
        surge.setObject(setCapture,
                        forKeyedSubscript: "setHTTPCaptureEnabled" as NSString)
        surge.setObject(setRewrite,
                        forKeyedSubscript: "setRewriteEnabled" as NSString)
        surge.setObject(setPolicy,
                        forKeyedSubscript: "setSelectGroupPolicy" as NSString)
        surge.setObject(setMode,
                        forKeyedSubscript: "setOutboundMode" as NSString)
        surge.setObject(logbook, forKeyedSubscript: "logbook" as NSString)
        // Mac 专属 setter：iOS 上存在但返回 false（手册标注
        // Mac Only，脚本可判返回值，不抛未定义函数）。
        let macOnly: @convention(block) (Bool) -> Bool = { _ in false }
        surge.setObject(macOnly,
                        forKeyedSubscript: "setEnhancedModeEnabled" as NSString)
        surge.setObject(macOnly,
                        forKeyedSubscript: "setCellularModeEnabled" as NSString)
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
            let deliver: (Int, [String: Any]) -> Void = {
                [weak state] status, json in
                state?.appendLog(
                    "$httpAPI \(method) \(path) -> \(status)")
                let error: Any = status >= 400
                    ? (json["error"] as? String ?? "HTTP \(status)")
                    : NSNull()
                // 兼容两种回调形态：既有 (error, {status}, data)
                // 与手册 result 对象（第 4 参 {status,data,error}）。
                callback?.call(withArguments: [
                    error,
                    ["status": status] as [String: Any],
                    json,
                    ["status": status, "data": json,
                     "error": error] as [String: Any],
                ])
            }
            if LocalAPI.tunnelContext().0 != nil {
                // 隧道内同步 dispatch，回调仍在
                // 脚本队列语义内（与旧行为一致）。
                let response = LocalAPI.dispatch(
                    method: method, path: path, body: body,
                    profile: self.currentProfile(),
                    ruleEngine: self.ruleEngine)
                deliver(response.status, response.json)
            } else {
                Task { [weak self, weak state] in
                    guard let self else { return }
                    let response = await self.httpAPIDispatch(
                        method: method, path: path, body: body)
                    state?.queue.async {
                        deliver(response.status, response.json)
                    }
                }
            }
        }
        context.setObject(httpAPI, forKeyedSubscript: "$httpAPI" as NSString)
    }

    // MARK: setTimeout / setInterval

    /// setTimeout(callback, delayMs, ...args) /
    /// setInterval(callback, delayMs, ...args)，clearTimeout /
    /// clearInterval 互通取消。回调回到会话队列执行并收到
    /// 额外参数；脚本已 $done/超时结束时回调丢弃，interval
    /// 自动停止。只支持函数形式，不支持字符串代码。
    /// interval 计为一个待办：脚本只挂 interval 不 $done 时
    /// 运行至脚本超时（与浏览器语义一致），interval 最小
    /// 间隔钳制 10ms 防忙循环占满脚本队列。
    private func injectTimers(into context: JSContext, state: RunState) {
        // 递归调度需自引用闭包：用盒子持有。
        final class Scheduler {
            var schedule: ((Int, TimeInterval, Bool) -> Void)?
        }
        let scheduler = Scheduler()
        scheduler.schedule = { [weak state, weak scheduler] id, delay, repeats in
            guard let state else { return }
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + delay) { [weak state] in
                    guard let state else { return }
                    state.queue.async {
                        state.lock.lock()
                        let entry = state.timerCallbacks[id]
                        if !repeats, entry != nil {
                            state.timerCallbacks.removeValue(forKey: id)
                            state.pendingAsync -= 1
                        }
                        state.jsExecuting = true
                        state.lock.unlock()
                        // entry 为 nil 表示已被 clear 取消，计数已扣过。
                        if let entry, !state.isFinished {
                            entry.callback.call(withArguments: entry.args)
                        }
                        if repeats {
                            // $done/异常/被 clear 后停止续期并扣计数。
                            state.lock.lock()
                            let stillRegistered =
                                state.timerCallbacks[id] != nil
                            let shouldStop = !stillRegistered
                                || state.pendingFinish != nil
                                || state.finished
                            if shouldStop, stillRegistered {
                                state.timerCallbacks.removeValue(forKey: id)
                                state.pendingAsync -= 1
                            }
                            state.lock.unlock()
                            if !shouldStop {
                                scheduler?.schedule?(id, delay, true)
                            }
                        }
                        state.finishAfterJSExecution()
                    }
                }
        }

        func registerTimer(repeats: Bool, state: RunState) -> Int {
            let args = (JSContext.currentArguments() as? [JSValue]) ?? []
            guard let callback = args.first,
                  callback.isObject, !state.hasPendingFinish else {
                return 0
            }
            let rawDelay = args.indices.contains(1)
                ? args[1].toDouble() : 0
            let delayMS = rawDelay.isFinite ? rawDelay : 0
            // 手册：最大延迟 24 小时、至多 64 个待办定时器。
            var delay = min(max(delayMS, 0), 86_400_000) / 1000
            if repeats { delay = max(delay, 0.01) }
            let extraArgs = args.count > 2 ? Array(args.dropFirst(2)) : []
            state.lock.lock()
            guard state.timerCallbacks.count < 64 else {
                state.lock.unlock()
                return 0
            }
            state.pendingAsync += 1
            state.nextCallbackID += 1
            let id = state.nextCallbackID
            state.timerCallbacks[id] = (callback, extraArgs)
            state.lock.unlock()
            scheduler.schedule?(id, delay, repeats)
            return id
        }
        let setTimeoutBlock: @convention(block) () -> Int = { [weak state] in
            guard let state else { return 0 }
            return registerTimer(repeats: false, state: state)
        }
        let setIntervalBlock: @convention(block) () -> Int = { [weak state] in
            guard let state else { return 0 }
            return registerTimer(repeats: true, state: state)
        }
        let clearBlock: @convention(block) (Int) -> Void = { [weak state] id in
            guard let state else { return }
            state.lock.lock()
            if state.timerCallbacks.removeValue(forKey: id) != nil {
                state.pendingAsync -= 1
            }
            state.lock.unlock()
        }
        context.setObject(setTimeoutBlock,
                          forKeyedSubscript: "setTimeout" as NSString)
        context.setObject(setIntervalBlock,
                          forKeyedSubscript: "setInterval" as NSString)
        context.setObject(clearBlock,
                          forKeyedSubscript: "clearTimeout" as NSString)
        context.setObject(clearBlock,
                          forKeyedSubscript: "clearInterval" as NSString)
    }
}
