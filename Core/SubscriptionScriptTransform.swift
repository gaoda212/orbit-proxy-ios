import CryptoKit
import Foundation
import JavaScriptCore

/// Sub-Store 式 JS 脚本转换的结果。失败时 nodes 为
/// 传入的转换前节点（不丢订阅），error 说明原因；
/// 成功时 error 为 nil。logs 为脚本 console 输出与
/// 跳过无效节点的提示（已封顶）。
public struct SubscriptionScriptResult: Sendable {
    public var nodes: [ProxyNode]
    public var error: String?
    public var logs: [String]

    public init(nodes: [ProxyNode], error: String? = nil,
                logs: [String] = []) {
        self.nodes = nodes
        self.error = error
        self.logs = logs
    }
}

/// 订阅 JS 脚本转换（Sub-Store operator 式），与
/// SubscriptionTransform 的声明式过滤/重命名并存：
/// 声明式先行，JS 拿到过滤后的节点列表做最后一道
/// 转换。脚本契约（同步与异步/Promise 均可）：
/// - 输入：全局 $nodes 为节点对象数组，字段
///   name/type/server/port/username/password/options
///   （type 为 ProxyNode.Kind rawValue，如 ss/trojan；
///   无值的字段不出现）；$group 为策略组名。
///   注意脚本能看到节点密码，只应粘贴可信脚本。
/// - 输出三选一：定义 function transform(nodes) 或
///   Sub-Store 式 function operator(proxies) 并 return
///   节点数组（return undefined 则取改动后的 $nodes）；
///   或给 $result 赋节点数组；或直接原地改 $nodes。
///   输出字段同输入，type 也认 kind、server 也认
///   host，hy2 等协议别名与声明式子集同口径。
/// - 异步：transform/operator 可为 async 函数或
///   返回 Promise，$result 也可赋 Promise；执行器在
///   JSC 内等待 Promise 落定（微任务泵 + 定时器回调
///   串行进 JS），落定值按同步输出同样校验。
///   Promise reject/抛错/超时未落定都按失败保留
///   转换前节点。setTimeout/clearTimeout 可用
///   （await new Promise(r => setTimeout(r, ms))
///   式等待），延迟钳到剩余时限、待触发数封顶。
/// - console.log/warn/error 可用，输出进运行日志。
///
/// 沙箱与上限（参考 ScriptEngine 的 JSC 口径）：
/// - 每次运行新建裸 JSContext，只注入 $nodes/$group/
///   console/setTimeout/clearTimeout：无网络、无
///   文件、无 $httpClient/$persistentStore 等
///   Surge API（Sub-Store 的网络类 operator 仍
///   不可用，异步只解决本地计算/等待）。
/// - 源码上限 maxSourceBytes；输入/输出 JSON 上限
///   maxJSONBytes（隧道扩展收紧，守约 50MB 内存）；
///   节点数上限 maxNodes；console 行数/行长封顶；
///   输出逐项校验（协议已知、端口合法、名称净化、
///   options 键值封顶），无效项跳过并记日志，
///   全部无效视为失败。返回空数组是合法的
///   「全部过滤」，不算失败。
/// - 超时：evaluateScript 在专用队列跑，异步等待
///   与同步执行共用同一时限（默认 2 秒、最高 5 秒）；
///   Promise 未在时限内落定按失败返回转换前节点，
///   待触发定时器一并取消。JSC 公开 API 无硬中断/
///   堆内存上限
///   （与 ScriptEngine 同限制）：死循环脚本的队列
///   会继续占 CPU/内存，故并行上限与 ScriptEngine
///   一致为 2 个会话，名额占满时新转换直接失败
///   回退、不再新建 JSContext 堆内存；重启连接
///   （隧道进程）可回收。脚本来源需可信。
/// - 结果按（源码+组名+输入节点）哈希缓存最近
///   8 份：applyCached 在刷新/重载/解释路由时
///   反复调用，同一输入不重复跑 JS、不重复记
///   console 日志；源码或订阅节点变化自动失效。
///   失败结果同样缓存，避免超时脚本每次重载都
///   再等一遍超时。
public enum SubscriptionScriptTransform {

    /// 脚本源码上限：内嵌 base64 存配置行
    /// （sub-script-b64），64KB 已远超常规转换
    /// 脚本，也封住配置行膨胀。
    public static let maxSourceBytes = 64 * 1024
    /// 未写 sub-script-timeout 时的默认时限（秒）：
    /// applyCached 同步阻塞隧道启动/重载，须短。
    public static let defaultTimeout: TimeInterval = 2
    /// sub-script-timeout 上限（秒）。
    public static let maxTimeout: TimeInterval = 5
    /// 输入/输出节点数上限（与声明式子集一致）。
    public static let maxNodes = 4096
    /// console 日志行数/单行字符上限（防洪泛）。
    static let maxLogLines = 50
    static let maxLogLineCharacters = 512
    /// 输入/输出 JSON 字节上限：隧道扩展收紧
    /// （同 ScriptEngine 按进程收紧的口径）。
    static var maxJSONBytes: Int {
        ScriptEngine.isExtensionProcess
            ? 2 * 1024 * 1024 : 4 * 1024 * 1024
    }

    private static let queue = DispatchQueue(
        label: "orbit.subscription-script",
        qos: .userInitiated)
    private static let stateLock = NSLock()
    /// 在跑（含超时后仍占队列的死循环）会话数。
    private static var activeSessions = 0
    private static var cache: [String: SubscriptionScriptResult] = [:]
    private static var cacheOrder: [String] = []
    private static let maxCachedResults = 8

    /// 释放转换结果备忘（结果含整份节点表，隧道侧
    /// 合并完成后不常驻；下次重载按需重跑脚本）。
    public static func clearCache() {
        stateLock.lock()
        cache.removeAll()
        cacheOrder.removeAll()
        stateLock.unlock()
    }

    /// 同步运行脚本转换。任何失败（源码超限、JS
    /// 异常、超时、输出非法、名额占满）都返回
    /// 传入节点原样 + error，不丢订阅。
    public static func run(source: String,
                           nodes: [ProxyNode],
                           groupName: String,
                           timeout: TimeInterval = defaultTimeout)
        -> SubscriptionScriptResult {
        let trimmed = source.trimmingCharacters(
            in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            return SubscriptionScriptResult(
                nodes: nodes, error: "JS 脚本为空")
        }
        guard source.utf8.count <= maxSourceBytes else {
            return SubscriptionScriptResult(
                nodes: nodes,
                error: "JS 脚本超过 \(maxSourceBytes / 1024)KB 上限")
        }
        guard nodes.count <= maxNodes else {
            return SubscriptionScriptResult(
                nodes: nodes,
                error: "订阅节点数超过 \(maxNodes) 上限")
        }
        let inputJSON: String
        do {
            inputJSON = try serializeInput(nodes)
        } catch {
            return SubscriptionScriptResult(
                nodes: nodes,
                error: "节点列表序列化失败：\(error.localizedDescription)")
        }
        guard inputJSON.utf8.count <= maxJSONBytes else {
            return SubscriptionScriptResult(
                nodes: nodes, error: "节点列表 JSON 超过大小上限")
        }
        let limit = min(max(timeout, 0.1), maxTimeout)
        let cacheKey = Self.cacheKey(
            source: source, groupName: groupName,
            timeout: limit, inputJSON: inputJSON)
        stateLock.lock()
        if let cached = cache[cacheKey] {
            stateLock.unlock()
            return cached
        }
        guard activeSessions
                < ScriptEngine.maxParallelJSCSessions else {
            stateLock.unlock()
            return SubscriptionScriptResult(
                nodes: nodes,
                error: "已有 JS 转换脚本未结束（可能死循环），"
                    + "本次跳过；重启连接后重试")
        }
        activeSessions += 1
        stateLock.unlock()

        let box = ResultBox()
        let semaphore = DispatchSemaphore(value: 0)
        queue.async {
            let result = SubscriptionScriptTransform.execute(
                source: source, inputJSON: inputJSON,
                groupName: groupName, fallback: nodes,
                timeout: limit)
            box.store(result)
            SubscriptionScriptTransform.stateLock.lock()
            SubscriptionScriptTransform.activeSessions -= 1
            SubscriptionScriptTransform.stateLock.unlock()
            semaphore.signal()
        }
        if semaphore.wait(timeout: .now() + limit) == .timedOut {
            // JS 仍在队列上跑（JSC 无硬中断），名额
            // 不释放，见类注释。失败结果入缓存，
            // 同一输入重载时不再重复等超时。
            let result = SubscriptionScriptResult(
                nodes: nodes,
                error: "JS 脚本超时（\(trimmedSeconds(limit)) 秒），"
                    + "已保留转换前节点")
            storeInCache(result, forKey: cacheKey)
            return result
        }
        let result = box.load()
            ?? SubscriptionScriptResult(
                nodes: nodes, error: "JS 脚本运行无结果")
        storeInCache(result, forKey: cacheKey)
        // console 与跳过提示只在真正执行时记一次
        // 日志（缓存命中不重记）；失败由调用方
        // 带组名报错，此处不重复。
        for line in result.logs {
            OrbitLog.info(
                .script,
                "[订阅转换 \(groupName)] \(line)")
        }
        return result
    }

    private static func trimmedSeconds(
        _ value: TimeInterval) -> String {
        value == value.rounded()
            ? String(Int(value)) : String(value)
    }

    private static func cacheKey(source: String,
                                 groupName: String,
                                 timeout: TimeInterval,
                                 inputJSON: String) -> String {
        var hasher = SHA256()
        hasher.update(data: Data(source.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(groupName.utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(String(timeout).utf8))
        hasher.update(data: Data([0]))
        hasher.update(data: Data(inputJSON.utf8))
        return hasher.finalize()
            .map { String(format: "%02x", $0) }.joined()
    }

    private static func storeInCache(
        _ result: SubscriptionScriptResult, forKey key: String) {
        stateLock.lock()
        if cache[key] == nil {
            cacheOrder.append(key)
            while cacheOrder.count > maxCachedResults {
                cache.removeValue(
                    forKey: cacheOrder.removeFirst())
            }
        }
        cache[key] = result
        stateLock.unlock()
    }

    /// 跨队列结果盒（超时后 JS 线程仍会写，调用方
    /// 已返回，写无害）。
    private final class ResultBox: @unchecked Sendable {
        private let lock = NSLock()
        private var result: SubscriptionScriptResult?
        func store(_ value: SubscriptionScriptResult) {
            lock.lock(); result = value; lock.unlock()
        }
        func load() -> SubscriptionScriptResult? {
            lock.lock(); defer { lock.unlock() }
            return result
        }
    }

    private final class LogBox: @unchecked Sendable {
        private let lock = NSLock()
        private var lines: [String] = []
        func append(_ line: String) {
            lock.lock()
            if lines.count
                < SubscriptionScriptTransform.maxLogLines {
                lines.append(String(line.prefix(
                    SubscriptionScriptTransform
                        .maxLogLineCharacters)))
            } else if lines.count
                == SubscriptionScriptTransform.maxLogLines {
                lines.append("（console 输出过多，已截断）")
            }
            lock.unlock()
        }
        func snapshot() -> [String] {
            lock.lock(); defer { lock.unlock() }
            return lines
        }
    }

    // MARK: - 输入序列化

    private static func serializeInput(
        _ nodes: [ProxyNode]) throws -> String {
        let objects: [[String: Any]] = nodes.map { node in
            var object: [String: Any] = [
                "name": node.name,
                "type": node.kind.rawValue,
                "options": node.options,
            ]
            if let host = node.host { object["server"] = host }
            if let port = node.port { object["port"] = port }
            if let username = node.username {
                object["username"] = username
            }
            if let password = node.password {
                object["password"] = password
            }
            return object
        }
        let data = try JSONSerialization.data(
            withJSONObject: objects, options: [.sortedKeys])
        return String(decoding: data, as: UTF8.self)
    }

    // MARK: - JSC 执行（专用队列上）

    /// 待触发 setTimeout 上限（防脚本刷定时器
    /// 占内存；超限的新定时器直接丢弃并记日志）。
    static let maxPendingTimers = 64

    /// JS 串行门：evaluateScript、微任务泵、定时器
    /// 回调、读结果全部经此锁进 JSContext——JSC
    /// 上下文非线程安全，定时器在别的队列触发时
    /// 也必须串行。console/LogBox 自带锁，不经此门
    /// （否则 JS 内 console 与持锁求值自死锁）。
    private final class JSExecutionGate:
        @unchecked Sendable {
        let lock = NSLock()
        private let stateLock = NSLock()
        private var exception: String?
        private var finished = false

        func recordException(_ message: String) {
            stateLock.lock()
            if exception == nil { exception = message }
            stateLock.unlock()
        }
        var exceptionMessage: String? {
            stateLock.lock(); defer { stateLock.unlock() }
            return exception
        }
        /// 标记执行结束：之后触发的定时器回调直接
        /// 返回，不再触碰已释放的 JSContext。
        func markFinished() {
            stateLock.lock(); finished = true
            stateLock.unlock()
        }
        var isFinished: Bool {
            stateLock.lock(); defer { stateLock.unlock() }
            return finished
        }
    }

    /// setTimeout/clearTimeout 宿主：回调经 gate
    /// 串行进 JS；延迟钳到 [0, 剩余时限]，待触发
    /// 数封顶。execute 结束时 cancelAll。
    private final class TimerHost: @unchecked Sendable {
        private let lock = NSLock()
        private var nextID = 1
        private var workItems: [Int: DispatchWorkItem] = [:]
        private let queue = DispatchQueue(
            label: "orbit.subscription-script.timer",
            qos: .userInitiated)

        func schedule(delayMs: Double, deadline: Date,
                      gate: JSExecutionGate,
                      context: JSContext,
                      callback: JSValue,
                      arguments: [JSValue],
                      logs: LogBox) -> Int {
            lock.lock()
            guard workItems.count
                    < SubscriptionScriptTransform
                        .maxPendingTimers else {
                lock.unlock()
                logs.append("setTimeout 待触发数超过上限，"
                            + "已丢弃")
                return 0
            }
            let id = nextID
            nextID += 1
            let remaining = max(
                0, deadline.timeIntervalSinceNow)
            let delay = min(max(delayMs, 0) / 1000,
                            remaining)
            let item = DispatchWorkItem { [weak self] in
                self?.lock.lock()
                self?.workItems.removeValue(forKey: id)
                self?.lock.unlock()
                guard !gate.isFinished else { return }
                gate.lock.lock()
                if !gate.isFinished {
                    callback.call(withArguments: arguments)
                }
                gate.lock.unlock()
                _ = context  // 回调执行期间保活上下文
            }
            workItems[id] = item
            lock.unlock()
            queue.asyncAfter(
                deadline: .now() + delay, execute: item)
            return id
        }

        func cancel(id: Int) {
            lock.lock()
            let item = workItems.removeValue(forKey: id)
            lock.unlock()
            item?.cancel()
        }

        func cancelAll() {
            lock.lock()
            let items = Array(workItems.values)
            workItems.removeAll()
            lock.unlock()
            items.forEach { $0.cancel() }
        }
    }

    private static func execute(source: String,
                                inputJSON: String,
                                groupName: String,
                                fallback: [ProxyNode],
                                timeout: TimeInterval)
        -> SubscriptionScriptResult {
        let logs = LogBox()
        func failure(_ message: String)
            -> SubscriptionScriptResult {
            SubscriptionScriptResult(
                nodes: fallback, error: message,
                logs: logs.snapshot())
        }
        guard let context = JSContext() else {
            return failure("JSContext 创建失败，已保留转换前节点")
        }
        // 内部截止略早于调用方等待时限，超时结论
        // 由本函数给出（带原因），而非调用方笼统超时。
        let deadline = Date().addingTimeInterval(
            max(0.05, timeout - 0.05))
        let gate = JSExecutionGate()
        let timers = TimerHost()
        defer {
            gate.markFinished()
            timers.cancelAll()
        }
        context.name = "Orbit-SubscriptionTransform"
        context.exceptionHandler = { _, exception in
            gate.recordException(
                exception?.toString() ?? "未知 JS 异常")
        }
        context.setObject(inputJSON,
                          forKeyedSubscript: "__orbitInputJSON" as NSString)
        context.setObject(groupName,
                          forKeyedSubscript: "__orbitGroup" as NSString)
        injectConsole(into: context, logs: logs)
        injectTimers(into: context, timers: timers,
                     gate: gate, deadline: deadline,
                     logs: logs)
        gate.lock.lock()
        context.evaluateScript("""
            var $nodes = JSON.parse(__orbitInputJSON);
            var $result;
            var $group = __orbitGroup;
            var __orbitFinishJSON;
            var __orbitError;
            var __orbitSettled = false;
            var __orbitPump = function () { return 0; };
            """)
        gate.lock.unlock()
        if let exceptionMessage = gate.exceptionMessage {
            return failure("JS 沙箱初始化失败：\(exceptionMessage)")
        }
        // 用户源码与收尾同脚本求值：const/let 声明的
        // transform/operator 在收尾段 typeof 可见。
        // __orbit* 已在引导段 var 声明，用户脚本
        // "use strict" 时赋值也不报错。收尾段把输出
        // 包进 Promise.resolve().then：同步值、async
        // 函数、$result Promise 统一在落定时写
        // __orbitFinishJSON/__orbitError 并置 settled。
        gate.lock.lock()
        context.evaluateScript(
            source + finishSuffix,
            withSourceURL: URL(
                string: "subscription-transform://\(groupName)"))
        gate.lock.unlock()
        if let exceptionMessage = gate.exceptionMessage {
            return failure(
                "JS 异常：\(String(exceptionMessage.prefix(512)))")
        }
        // 等待落定：每轮经 gate 调一次空函数泵微任务
        // （宿主→JS 调用返回时 JSC 排空 Promise 微
        // 任务队列）；setTimeout 回调在定时器队列经
        // 同一 gate 进 JS。同步脚本首轮即 settled，
        // 不额外等待。轮询间隔 2ms，截止有界。
        var settled = false
        while true {
            gate.lock.lock()
            settled = context
                .objectForKeyedSubscript("__orbitSettled")?
                .toBool() ?? false
            if !settled {
                context.objectForKeyedSubscript(
                    "__orbitPump")?.call(withArguments: [])
                settled = context
                    .objectForKeyedSubscript(
                        "__orbitSettled")?.toBool() ?? false
            }
            gate.lock.unlock()
            if settled { break }
            if Date() >= deadline { break }
            Thread.sleep(forTimeInterval: 0.002)
        }
        if let exceptionMessage = gate.exceptionMessage {
            return failure(
                "JS 异常：\(String(exceptionMessage.prefix(512)))")
        }
        guard settled else {
            return failure(
                "JS 异步脚本超时（\(trimmedSeconds(timeout)) 秒）"
                + "未落定，已保留转换前节点")
        }
        gate.lock.lock()
        let scriptError = context
            .objectForKeyedSubscript("__orbitError")
        let errorText = (scriptError?.isUndefined == false
            && scriptError?.isNull == false)
            ? scriptError?.toString() : nil
        let outputJSON = context
            .objectForKeyedSubscript("__orbitFinishJSON")?
            .toString()
        gate.lock.unlock()
        if let errorText, !errorText.isEmpty {
            return failure(
                "JS 异常：\(String(errorText.prefix(512)))")
        }
        guard let outputJSON, !outputJSON.isEmpty else {
            return failure("JS 脚本无输出，已保留转换前节点")
        }
        guard outputJSON.utf8.count <= maxJSONBytes else {
            return failure("JS 脚本输出 JSON 超过大小上限")
        }
        return parseOutput(outputJSON, fallback: fallback,
                           logs: logs)
    }

    /// 收尾段：取输出（函数返回值/$result/$nodes），
    /// Promise.resolve 包裹后等落定再校验序列化。
    /// 同步抛错与 Promise reject 统一写 __orbitError。
    private static let finishSuffix = """

        ;(function () {
          function fail(e) {
            __orbitError = String(
              (e && e.message) ? e.message : e);
            __orbitSettled = true;
          }
          var out;
          try {
            var fn = (typeof transform !== "undefined")
              ? transform
              : ((typeof operator !== "undefined")
                 ? operator : undefined);
            if (fn !== undefined) {
              if (typeof fn !== "function") {
                throw new Error(
                  "transform/operator 不是函数");
              }
              out = fn($nodes);
            } else if ($result !== undefined) {
              out = $result;
            } else {
              out = $nodes;
            }
          } catch (e) { fail(e); return; }
          Promise.resolve(out).then(function (value) {
            try {
              if (value === undefined) { value = $nodes; }
              if (!Array.isArray(value)) {
                throw new Error("脚本输出不是节点数组");
              }
              if (value.length > \(maxNodes)) {
                throw new Error(
                  "脚本输出节点数超过 \(maxNodes)");
              }
              __orbitFinishJSON = JSON.stringify(value);
            } catch (e) { fail(e); return; }
            __orbitSettled = true;
          }, fail);
        })();
        """

    private static func injectTimers(
        into context: JSContext, timers: TimerHost,
        gate: JSExecutionGate, deadline: Date,
        logs: LogBox) {
        // 与 ScriptEngine 同口径：无参块 + currentArguments
        // 取变参（回调/延迟/额外参数），不靠形参绑定。
        let setTimeoutBlock: @convention(block) () -> Int = {
            let args = (JSContext.currentArguments()
                as? [JSValue]) ?? []
            guard let callback = args.first,
                  callback.isObject else { return 0 }
            let rawDelay = args.indices.contains(1)
                && args[1].isNumber
                ? args[1].toDouble() : 0
            let extra = args.count > 2
                ? Array(args.dropFirst(2)) : []
            return timers.schedule(
                delayMs: rawDelay.isFinite ? rawDelay : 0,
                deadline: deadline, gate: gate,
                context: context, callback: callback,
                arguments: extra, logs: logs)
        }
        context.setObject(setTimeoutBlock,
                          forKeyedSubscript: "setTimeout" as NSString)
        let clearTimeoutBlock:
            @convention(block) (Int) -> Void = { id in
            timers.cancel(id: id)
        }
        context.setObject(clearTimeoutBlock,
                          forKeyedSubscript: "clearTimeout" as NSString)
    }

    private static func injectConsole(into context: JSContext,
                                      logs: LogBox) {
        guard let console = JSValue(newObjectIn: context)
        else { return }
        for level in ["log", "info", "warn", "error", "debug"] {
            let block: @convention(block) () -> Void = {
                let args = (JSContext.currentArguments()
                    as? [JSValue]) ?? []
                let text = args.map { arg -> String in
                    if arg.isString {
                        return arg.toString() ?? ""
                    }
                    if arg.isUndefined { return "undefined" }
                    if arg.isNull { return "null" }
                    return arg.toString() ?? "undefined"
                }.joined(separator: " ")
                logs.append(level == "log" || level == "info"
                    ? text : "[\(level)] \(text)")
            }
            console.setObject(block,
                              forKeyedSubscript: level as NSString)
        }
        context.setObject(console,
                          forKeyedSubscript: "console" as NSString)
    }

    // MARK: - 输出校验

    private static func parseOutput(_ outputJSON: String,
                                    fallback: [ProxyNode],
                                    logs: LogBox)
        -> SubscriptionScriptResult {
        func failure(_ message: String)
            -> SubscriptionScriptResult {
            SubscriptionScriptResult(
                nodes: fallback, error: message,
                logs: logs.snapshot())
        }
        guard let data = outputJSON.data(using: .utf8),
              let raw = try? JSONSerialization.jsonObject(
                with: data),
              let items = raw as? [Any] else {
            return failure("JS 脚本输出不是合法 JSON 数组")
        }
        var result: [ProxyNode] = []
        result.reserveCapacity(min(items.count, maxNodes))
        var usedNames: Set<String> = []
        var invalid = 0
        for item in items {
            guard let node = parseNode(item) else {
                invalid += 1
                continue
            }
            var name = node.name
            if usedNames.contains(name) {
                var n = 2
                while usedNames.contains("\(name) \(n)") {
                    n += 1
                }
                name = "\(name) \(n)"
            }
            usedNames.insert(name)
            result.append(name == node.name ? node
                : ProxyNode(
                    name: name, kind: node.kind,
                    host: node.host, port: node.port,
                    username: node.username,
                    password: node.password,
                    options: node.options))
        }
        if invalid > 0 {
            logs.append(
                "跳过 \(invalid) 个无效输出节点"
                + "（协议未知/字段非法）")
        }
        if result.isEmpty, invalid > 0 {
            return failure(
                "JS 脚本输出的 \(invalid) 个节点全部无效，"
                + "已保留转换前节点")
        }
        return SubscriptionScriptResult(
            nodes: result, logs: logs.snapshot())
    }

    private static func parseNode(_ item: Any) -> ProxyNode? {
        guard let object = item as? [String: Any],
              let rawName = object["name"] as? String
        else { return nil }
        var name = SurgeParser.sanitizedPolicyName(
            rawName.trimmingCharacters(
                in: .whitespacesAndNewlines))
        guard !name.isEmpty else { return nil }
        if name.count > 256 { name = String(name.prefix(256)) }

        guard let rawType = (object["type"] ?? object["kind"])
                as? String else { return nil }
        let type = SubscriptionTransform
            .normalizedProtocol(rawType)
        guard type != "direct", type != "reject",
              let kind = ProxyNode.Kind(rawValue: type)
        else { return nil }

        var host: String?
        if let rawHost = object["server"] ?? object["host"] {
            guard let text = rawHost as? String else {
                return nil
            }
            let trimmed = text.trimmingCharacters(
                in: .whitespaces)
            if !trimmed.isEmpty {
                guard trimmed.count <= 512,
                      !trimmed.unicodeScalars.contains(where: {
                          CharacterSet.whitespacesAndNewlines
                              .contains($0) || $0.value < 0x20
                      }) else { return nil }
                host = trimmed
            }
        }

        var port: Int?
        if let rawPort = object["port"] {
            if let text = rawPort as? String {
                guard let parsed = Int(text.trimmingCharacters(
                    in: .whitespaces)) else { return nil }
                port = parsed
            } else if let number = rawPort as? NSNumber,
                      !isBoolean(number) {
                guard number.doubleValue
                        == number.doubleValue.rounded()
                else { return nil }
                port = number.intValue
            } else {
                return nil
            }
            guard let port, (1...65535).contains(port)
            else { return nil }
        }

        func credential(_ key: String) -> String?? {
            guard let raw = object[key] else { return .some(nil) }
            guard let text = raw as? String,
                  text.count <= 1024 else { return nil }
            return .some(text.isEmpty ? nil : text)
        }
        guard let username = credential("username"),
              let password = credential("password")
        else { return nil }

        var options: [String: String] = [:]
        if let rawOptions = object["options"] {
            guard let dict = rawOptions as? [String: Any]
            else { return nil }
            for key in dict.keys.sorted() {
                if options.count >= 64 { break }
                let normalizedKey = key
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                guard !normalizedKey.isEmpty,
                      normalizedKey.count <= 128,
                      normalizedKey.unicodeScalars.allSatisfy({
                          CharacterSet.alphanumerics
                              .contains($0)
                              || $0 == "-" || $0 == "_"
                              || $0 == "."
                      }),
                      let value = optionValue(dict[key])
                else { continue }
                options[normalizedKey] = value
            }
        }
        return ProxyNode(
            name: name, kind: kind, host: host, port: port,
            username: username, password: password,
            options: options)
    }

    private static func optionValue(_ raw: Any?) -> String? {
        switch raw {
        case let text as String:
            return text.count <= 4096 ? text : nil
        case let number as NSNumber:
            if isBoolean(number) {
                return number.boolValue ? "true" : "false"
            }
            return number.doubleValue
                == number.doubleValue.rounded()
                ? String(number.intValue)
                : String(number.doubleValue)
        default:
            return nil
        }
    }

    /// JSONSerialization 的布尔也是 NSNumber，
    /// 用 CF 类型区分，避免 port=true 被当 1。
    private static func isBoolean(_ number: NSNumber) -> Bool {
        CFGetTypeID(number as CFTypeRef)
            == CFBooleanGetTypeID()
    }
}
