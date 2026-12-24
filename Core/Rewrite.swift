import Foundation

// MARK: - 重写引擎（Core 纯逻辑，App / Tunnel / Tests 共用）
//
// 对应 Surge 的 [URL Rewrite]、[Header Rewrite] 与 [MITM] hostname 匹配。
// 本文件只做决策与头列表变换，不碰网络与证书；执行（合成响应、TLS 终止、
// 转发）在 Tunnel/MITM.swift 与 Tunnel/LocalProxyServer.swift。
//
// 语义约定（与 Surge 对齐处已标注，Surge 未公开细节处为本实现的选择）：
// - URL Rewrite 按配置顺序逐条匹配，首个命中即生效；正则无效或动作未知的
//   规则在构造时跳过（Parser 已对未知动作给出 warning）。
// - 302/307 的 replacement 支持 $1…$9（及 $0、${n}、$$）捕获引用，
//   及手册占位 {{{GATEWAY_ADDRESS}}}（当前出口默认网关，
//   经 NetworkInfoProvider 的 NWPath.gateways 取得；
//   取不到时占位原样保留并记日志，不假装已替换）；
//   只替换正则命中的那一段 URL，未命中的前后缀保留（与 Surge 一致，
//   因此想整段替换的 pattern 通常以 .* 结尾）。
// - header（透明重写，手册默认类型）：改写请求 URL 本身、
//   Host 头同步新 URL，客户端无感知；改写后须为合法
//   http/https/ws/wss URL，否则该行丢弃继续看下一条。
// - reject 系的 replacement 是占位符（如 - 或 _），忽略不用：
//   reject = 404 空 body；reject-200 = 200 空 body；
//   reject-img = 200 + 1×1 透明 GIF；reject-dict = 200 + {}（JSON）。
// - Header Rewrite 按顺序逐条应用（不是首个命中即停）；头名大小写不敏感；
//   header-add 追加（允许与已有同名头并存）；header-del 删除全部同名头；
//   header-replace 把第一个同名头改为新值并删除其余同名头，
//   不存在时不做任何事（手册；要新增用 header-add）；
//   header-replace-regex 对每个同名头值做正则替换（模板支持
//   $1），不存在时不做任何事。Content-Length/Transfer-Encoding
//   的改动一律拒绝（手册：不得改变组帧），其余规则照常。
// - MITM hostname：*.example.com 匹配任意层级子域名（不含 example.com
//   本身）；裸 example.com 只精确匹配；* 匹配全部；- 前缀为排除项，
//   任一排除命中即不拦截（与顺序无关）。%APPEND% 等模块占位符忽略。

/// HTTP 头字段（可 Equatable 的版本；引擎接口按契约使用 [(name, value)] 元组）。
public struct HTTPHeaderField: Equatable {
    public var name: String
    public var value: String
    public init(name: String, value: String) { self.name = name; self.value = value }
}

/// 由重写规则直接生成的合成响应（重定向 / reject 系）。
public struct SyntheticHTTPResponse: Equatable {
    public let statusCode: Int
    public let reason: String
    public let headers: [HTTPHeaderField]   // 不含 Content-Length / Connection，序列化时补
    public let body: Data

    public init(statusCode: Int, reason: String,
                headers: [HTTPHeaderField] = [], body: Data = Data()) {
        self.statusCode = statusCode
        self.reason = reason
        self.headers = headers
        self.body = body
    }

    /// 序列化为完整 HTTP/1.1 响应。合成响应后连接一律关闭
    /// （请求 body 可能未读完，keep-alive 不安全），故带 Connection: close。
    public func serialized() -> Data {
        var head = "HTTP/1.1 \(statusCode) \(reason)\r\n"
        for h in headers { head += "\(h.name): \(h.value)\r\n" }
        head += "Content-Length: \(body.count)\r\n"
        head += "Connection: close\r\n"
        head += "\r\n"
        return Data(head.utf8) + body
    }
}


// MARK: - 正则安全（防灾难回溯）
//
// NSRegularExpression（ICU）无匹配超时 API，恶意/误写 pattern 如
// (a+)+$ 对长输入可指数级回溯、卡死代理线程。无超时可用时用三层
// 静态防护（重写、脚本 pattern、URL-REGEX 规则共用）：
// 1. pattern 长度上限；2. 被匹配文本（URL）长度上限，超限跳过匹配；
// 3. 静态检查拒绝「嵌套量词」——组内已有量词、组外再加量词
//    （(a+)+、(.*)*、([a-z]+)* 等经典灾难形态）。
// 这不是完备证明（(a|aa)+ 等仍可能慢），但配合输入长度上限，
// 单次匹配的最坏耗时被约束在可接受范围；被拒 pattern 记入
// invalidRules / 校验警告，不静默。

public enum RegexSafety {
    /// pattern 长度上限（字符）。
    public static let maxPatternLength = 512
    /// 被匹配文本长度上限（字符）；超限不做正则匹配。
    public static let maxInputLength = 8192

    /// pattern 是否安全可用：长度合规、无嵌套量词、能编译。
    public static func isSafe(pattern: String) -> Bool {
        rejectionReason(pattern: pattern) == nil
    }

    /// 不安全原因（供校验报告/日志）；安全返回 nil。
    public static func rejectionReason(pattern: String) -> String? {
        if pattern.count > maxPatternLength {
            return "正则过长（\(pattern.count) > \(maxPatternLength) 字符）"
        }
        if hasNestedQuantifier(pattern) {
            return "正则含嵌套量词（如 (a+)+），有灾难回溯风险"
        }
        if compile(pattern) == nil {
            return "正则语法无效"
        }
        return nil
    }

    /// 编译缓存（有界 256 条、满则整体清空，与
    /// RuleEngine/ScriptEngine 自有缓存同口径）：
    /// URL/Header/Body Rewrite 每请求逐规则调用
    /// compile，此前每次现编译（且 isSafe 内先编译
    /// 一次校验、compile 再编译一次，共两遍 ICU
    /// 编译），是 MITM 热路径的重复解析热点。
    /// 无效 pattern 的 nil 结果同样缓存，避免坏规则
    /// 每请求重复失败编译。NSRegularExpression 匹配
    /// 可跨线程共享，缓存只护字典本身。
    private static let cacheLock = NSLock()
    private static var cache: [String: NSRegularExpression?] = [:]
    // 编译缓存 128 条（此前 256）：重写 pattern
    // 集合通常远小于此，满时整表清后按需重编译。
    private static let cacheLimit = 128

    /// 内存压力时释放编译缓存（可再生）。
    public static func clearCache() {
        cacheLock.lock()
        cache.removeAll()
        cacheLock.unlock()
    }

    /// 编译安全 pattern；不安全/无效返回 nil。
    public static func compile(_ pattern: String) -> NSRegularExpression? {
        cacheLock.lock()
        if let cached = cache[pattern] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()
        let compiled: NSRegularExpression?
        if pattern.count > maxPatternLength
            || hasNestedQuantifier(pattern) {
            compiled = nil
        } else {
            compiled = try? NSRegularExpression(pattern: pattern)
        }
        cacheLock.lock()
        if cache.count >= cacheLimit {
            cache.removeAll()
        }
        cache[pattern] = compiled
        cacheLock.unlock()
        return compiled
    }

    /// 在文本中搜索；文本超长直接不匹配（防长 URL 放大回溯）。
    public static func matches(_ regex: NSRegularExpression, in text: String) -> NSTextCheckingResult? {
        guard text.count <= maxInputLength else { return nil }
        return regex.firstMatch(in: text,
                                range: NSRange(text.startIndex..., in: text))
    }

    /// 嵌套量词检测：扫描 pattern，维护组栈；组内出现量词（+ * {m,n}，
    /// 非贪婪 ? 修饰不算）且该组闭合后紧跟量词，即判定嵌套。
    /// 转义与字符类 [] 内的字符不参与判断；(?: (?= (?! (?< 等组前缀
    /// 的 ? 不算量词。
    static func hasNestedQuantifier(_ pattern: String) -> Bool {
        let chars = Array(pattern)
        var stack: [Bool] = []          // 每层组内是否已出现量词
        var i = 0
        var inClass = false
        func markQuantifier() {
            if !stack.isEmpty { stack[stack.count - 1] = true }
        }
        while i < chars.count {
            let c = chars[i]
            if c == "\\" { i += 2; continue }
            if inClass {
                if c == "]" { inClass = false }
                i += 1
                continue
            }
            switch c {
            case "[":
                inClass = true
                i += 1
                // []...] 首字符 ] 是字面量，跳过避免误判类结束。
                if i < chars.count, chars[i] == "^" { i += 1 }
                if i < chars.count, chars[i] == "]" { i += 1 }
            case "(":
                stack.append(false)
                i += 1
                // 组前缀 ?: ?= ?! ?<= ?<! ?<name> ?P<name> 等：跳过 ? 与其后标记，
                // 其中的 ? 不是量词。
                if i < chars.count, chars[i] == "?" {
                    i += 1
                    while i < chars.count,
                          ":!<>PabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
                            .contains(chars[i]) {
                        if chars[i] == ">" { i += 1; break }
                        i += 1
                    }
                }
            case ")":
                let innerHadQuantifier = stack.popLast() ?? false
                i += 1
                if i < chars.count,
                   chars[i] == "+" || chars[i] == "*"
                    || (chars[i] == "{" && isQuantifierBrace(chars, at: i)) {
                    if innerHadQuantifier { return true }
                    markQuantifier()   // 本组带量词，对外层组而言是内层量词
                    i += 1
                    if i < chars.count, chars[i] == "?" { i += 1 }  // 非贪婪
                }
            case "+", "*":
                markQuantifier()
                i += 1
                if i < chars.count, chars[i] == "?" { i += 1 }
            case "{":
                if isQuantifierBrace(chars, at: i) {
                    markQuantifier()
                    while i < chars.count, chars[i] != "}" { i += 1 }
                    i += 1
                    if i < chars.count, chars[i] == "?" { i += 1 }
                } else {
                    i += 1
                }
            default:
                i += 1
            }
        }
        return false
    }

    /// {m} / {m,} / {m,n} 形态才是量词，{abc} 是字面量。
    private static func isQuantifierBrace(_ chars: [Character], at start: Int) -> Bool {
        var i = start + 1
        var sawDigit = false
        while i < chars.count, chars[i].isNumber { sawDigit = true; i += 1 }
        guard sawDigit else { return false }
        if i < chars.count, chars[i] == "," {
            i += 1
            while i < chars.count, chars[i].isNumber { i += 1 }
        }
        return i < chars.count && chars[i] == "}"
    }
}

// MARK: - URL Rewrite

/// URL 重写决策。rule 为命中规则原文，供日志 / 流量记录。
public enum URLRewriteDecision: Equatable {
    case noMatch
    /// header 透明重写：以新 URL 继续转发（非合成响应）。
    case transparent(url: String, rule: String)
    case redirect(statusCode: Int, location: String, rule: String)
    case reject(rule: String)
    case reject200(rule: String)
    case rejectImage(rule: String)
    case rejectDictionary(rule: String)
    case rejectArray(rule: String)

    /// 是否命中（transparent 为改 URL 后继续转发，
    /// 其余命中直接生成合成响应、不再转发上游）。
    public var isMatch: Bool { self != .noMatch }

    /// 命中规则原文；noMatch 时为 nil。
    public var matchedRule: String? {
        switch self {
        case .noMatch: return nil
        case .transparent(_, let r),
             .redirect(_, _, let r), .reject(let r), .reject200(let r),
             .rejectImage(let r), .rejectDictionary(let r),
             .rejectArray(let r):
            return r
        }
    }

    /// 合成响应；noMatch 时为 nil。
    public func syntheticResponse() -> SyntheticHTTPResponse? {
        switch self {
        case .noMatch, .transparent:
            return nil
        case .redirect(let code, let location, _):
            return SyntheticHTTPResponse(
                statusCode: code,
                reason: code == 307 ? "Temporary Redirect" : "Found",
                headers: [HTTPHeaderField(name: "Location", value: location)])
        case .reject:
            return SyntheticHTTPResponse(statusCode: 404, reason: "Not Found")
        case .reject200:
            return SyntheticHTTPResponse(statusCode: 200, reason: "OK")
        case .rejectImage:
            return SyntheticHTTPResponse(
                statusCode: 200, reason: "OK",
                headers: [HTTPHeaderField(name: "Content-Type", value: "image/gif")],
                body: Self.transparentGIF)
        case .rejectDictionary:
            return SyntheticHTTPResponse(
                statusCode: 200, reason: "OK",
                headers: [HTTPHeaderField(name: "Content-Type", value: "application/json")],
                body: Data("{}".utf8))
        case .rejectArray:
            return SyntheticHTTPResponse(
                statusCode: 200, reason: "OK",
                headers: [HTTPHeaderField(name: "Content-Type", value: "application/json")],
                body: Data("[]".utf8))
        }
    }

    /// 1×1 透明 GIF（42 字节，reject-img 用）。
    static let transparentGIF = Data(base64Encoded:
        "R0lGODlhAQABAIAAAAAAAP///yH5BAEAAAAALAAAAAABAAEAAAIBRAA7") ?? Data()
}

public struct URLRewriteEngine {
    private struct Compiled {
        let rule: URLRewriteRule
        let regex: NSRegularExpression
    }
    private let compiled: [Compiled]
    /// 正则编译失败而被跳过的规则原文（供上层记日志；不中断其余规则）。
    public let invalidRules: [String]

    public init(rules: [URLRewriteRule]) {
        var ok: [Compiled] = []
        var bad: [String] = []
        let knownActions = ["header", "302", "307", "reject", "reject-200",
                            "reject-img", "reject-dict",
                            "reject-tinygif", "reject-array"]
        for rule in rules {
            guard knownActions.contains(rule.action.lowercased()) else { continue }
            if let regex = RegexSafety.compile(rule.pattern) {
                ok.append(Compiled(rule: rule, regex: regex))
            } else {
                bad.append(rule.raw)
            }
        }
        compiled = ok
        invalidRules = bad
    }

    /// 对完整 URL（如 https://example.com/path?q=1）做决策，首个命中生效。
    /// gatewayAddress 注入点（测试/调用方已知网关时）；
    /// nil 时读 NetworkInfoProvider 当前快照的
    /// primaryRouter（NWPath.gateways，App/Tunnel
    /// startMonitoring 后填充，App 快照经 App Group 共享）。
    public func decide(url: String,
                       gatewayAddress: String? = nil)
        -> URLRewriteDecision {
        // LocalAPI /v1/features/rewrite 开关（默认开）。
        guard SharedConfig.featureEnabled("rewrite") else {
            return .noMatch
        }
        guard url.count <= RegexSafety.maxInputLength else { return .noMatch }
        let nsURL = url as NSString
        let full = NSRange(location: 0, length: nsURL.length)
        for c in compiled {
            guard let m = c.regex.firstMatch(in: url, range: full) else { continue }
            switch c.rule.action.lowercased() {
            case "header":
                let gateway = gatewayAddress
                    ?? (c.rule.replacement
                            .contains(Self.gatewayPlaceholder)
                        ? NetworkInfoProvider.shared
                            .current().primaryRouter
                        : nil)
                let rewritten = Self.expand(
                    replacement: c.rule.replacement,
                    match: m, in: nsURL,
                    gatewayAddress: gateway)
                // 手册：改写后须为合法 http/https/ws URL，
                // 否则丢弃该行（继续看下一条，不误转发）。
                guard Self.isValidTransparentURL(rewritten) else {
                    OrbitLog.warnOnce(
                        "url-rewrite-header-invalid", .mitm,
                        "URL Rewrite header 改写结果不是合法 "
                        + "http/https/ws URL，已丢弃：\(c.rule.raw)")
                    continue
                }
                return .transparent(url: rewritten, rule: c.rule.raw)
            case "302", "307":
                // 仅 replacement 含占位时才读网络快照：
                // current() 会合并 App Group 共享快照
                // （文件 IO），普通重定向热路径不得为
                // 用不上的网关付这个代价。
                let gateway = gatewayAddress
                    ?? (c.rule.replacement
                            .contains(Self.gatewayPlaceholder)
                        ? NetworkInfoProvider.shared
                            .current().primaryRouter
                        : nil)
                let location = Self.expand(
                    replacement: c.rule.replacement,
                    match: m, in: nsURL,
                    gatewayAddress: gateway)
                return .redirect(statusCode: c.rule.action == "307" ? 307 : 302,
                                 location: location, rule: c.rule.raw)
            case "reject": return .reject(rule: c.rule.raw)
            case "reject-200": return .reject200(rule: c.rule.raw)
            case "reject-img", "reject-tinygif":
                return .rejectImage(rule: c.rule.raw)
            case "reject-dict": return .rejectDictionary(rule: c.rule.raw)
            case "reject-array": return .rejectArray(rule: c.rule.raw)
            default: continue   // 构造时已过滤，理论不可达
            }
        }
        return .noMatch
    }

    /// 一次性便捷入口（每次重新编译正则；热路径请持有引擎实例复用）。
    public static func decide(url: String, rules: [URLRewriteRule],
                              gatewayAddress: String? = nil)
        -> URLRewriteDecision {
        URLRewriteEngine(rules: rules).decide(
            url: url, gatewayAddress: gatewayAddress)
    }

    /// 手册占位符原文。
    public static let gatewayPlaceholder = "{{{GATEWAY_ADDRESS}}}"

    /// header 透明重写目标校验：scheme 为 http/https/ws/wss、
    /// 有 host、无空白/控制字符（防请求行注入）。
    public static func isValidTransparentURL(_ text: String) -> Bool {
        guard text.count <= RegexSafety.maxInputLength,
              text.rangeOfCharacter(
                from: .whitespacesAndNewlines
                    .union(.controlCharacters)) == nil,
              let url = URL(string: text),
              let scheme = url.scheme?.lowercased(),
              ["http", "https", "ws", "wss"].contains(scheme),
              let host = url.host, !host.isEmpty
        else { return false }
        if let port = url.port, !(1...65535).contains(port) {
            return false
        }
        return true
    }

    /// 展开 {{{GATEWAY_ADDRESS}}}：有网关地址则替换
    /// 全部出现；无地址/地址非法原样保留（日志可见，
    /// 不静默生成错误 Location）。IPv6 网关自动加
    /// 方括号（占位用于 URL host 位，裸 IPv6 不是
    /// 合法 URL）；已带方括号的不重复加。网关值来自
    /// NWPath（可能是主机名形态），含空白/斜杠等
    /// 会破坏 Location 结构的字符时拒绝展开，防
    /// 异常路径信息注入重定向头。未知日志 warnOnce，
    /// 不随每请求刷屏落盘。
    public static func expandGatewayPlaceholder(
        _ text: String, gatewayAddress: String?) -> String {
        guard text.contains(gatewayPlaceholder) else {
            return text
        }
        guard let raw = gatewayAddress?
            .trimmingCharacters(in: .whitespaces),
              !raw.isEmpty,
              raw.count <= 255,
              raw.rangeOfCharacter(
                from: CharacterSet.whitespacesAndNewlines
                    .union(CharacterSet(charactersIn: "/\\?#@\"'<>`")))
                == nil,
              raw != "0.0.0.0", raw != "::", raw != "[::]"
        else {
            OrbitLog.warnOnce(
                "gateway-placeholder-unknown", .mitm,
                "URL Rewrite 含 {{{GATEWAY_ADDRESS}}} 但当前"
                + "默认网关未知或非法（NWPath.gateways 为空），占位保留")
            return text
        }
        // 含冒号且未加括号 = 裸 IPv6，URL host 位须 [..]。
        let value = raw.contains(":") && !raw.hasPrefix("[")
            ? "[\(raw)]" : raw
        return text.replacingOccurrences(
            of: gatewayPlaceholder, with: value)
    }

    /// 展开 replacement 中的 $ 引用，并拼回未命中的 URL 前后缀。
    /// 支持 $0（整段命中）、$1…$9、${n}、$$（字面 $）；引用不存在的组
    /// 或未参与匹配的组展开为空串；孤立的 $（后跟非数字/非 {/非 $）原样保留。
    static func expand(replacement: String, match: NSTextCheckingResult,
                       in nsURL: NSString,
                       gatewayAddress: String? = nil) -> String {
        // 先展开网关占位（其文本不含 $，与捕获引用互不干扰）。
        let replacement = expandGatewayPlaceholder(
            replacement, gatewayAddress: gatewayAddress)
        var expanded = ""
        var i = replacement.startIndex
        while i < replacement.endIndex {
            let ch = replacement[i]
            guard ch == "$" else {
                expanded.append(ch)
                i = replacement.index(after: i)
                continue
            }
            let next = replacement.index(after: i)
            guard next < replacement.endIndex else {
                expanded.append("$")
                break
            }
            let n = replacement[next]
            if n == "$" {
                expanded.append("$")
                i = replacement.index(after: next)
            } else if n == "{" {
                // ${n} 形式；找不到 } 或内容非数字时按字面处理。
                if let close = replacement[next...].firstIndex(of: "}"),
                   let group = Int(replacement[replacement.index(after: next)..<close]) {
                    expanded += capture(group, match: match, in: nsURL)
                    i = replacement.index(after: close)
                } else {
                    expanded.append("$")
                    i = next
                }
            } else if n.isNumber, let group = Int(String(n)) {
                expanded += capture(group, match: match, in: nsURL)
                i = replacement.index(after: next)
            } else {
                expanded.append("$")
                i = next
            }
        }
        let prefix = nsURL.substring(to: match.range.location)
        let suffixStart = match.range.location + match.range.length
        let suffix = suffixStart <= nsURL.length ? nsURL.substring(from: suffixStart) : ""
        return prefix + expanded + suffix
    }

    private static func capture(_ group: Int, match: NSTextCheckingResult,
                                in nsURL: NSString) -> String {
        guard group >= 0, group < match.numberOfRanges else { return "" }
        let r = match.range(at: group)
        guard r.location != NSNotFound else { return "" }
        return nsURL.substring(with: r)
    }
}

// MARK: - Header Rewrite

public enum HeaderRewritePhase: String, Equatable {
    case request = "http-request"
    case response = "http-response"
}

public struct HeaderRewriteEngine {
    private struct Compiled {
        let rule: HeaderRewriteRule
        let phase: HeaderRewritePhase
        let regex: NSRegularExpression
        /// header-replace-regex 的查找正则（编译失败整行跳过）。
        let valueRegex: NSRegularExpression?
    }
    private let compiled: [Compiled]
    /// 正则编译失败而被跳过的规则原文。
    public let invalidRules: [String]

    public init(rules: [HeaderRewriteRule]) {
        var ok: [Compiled] = []
        var bad: [String] = []
        for rule in rules {
            guard let phase = HeaderRewritePhase(rawValue: rule.phase.lowercased()),
                  ["header-add", "header-del", "header-replace",
                   "header-replace-regex"]
                    .contains(rule.operation.lowercased()) else { continue }
            guard let regex = RegexSafety.compile(rule.pattern) else {
                bad.append(rule.raw)
                continue
            }
            var valueRegex: NSRegularExpression?
            if rule.operation.lowercased() == "header-replace-regex" {
                guard let find = rule.headerValue,
                      let compiled = RegexSafety.compile(find) else {
                    bad.append(rule.raw)
                    continue
                }
                valueRegex = compiled
            }
            ok.append(Compiled(rule: rule, phase: phase, regex: regex,
                               valueRegex: valueRegex))
        }
        compiled = ok
        invalidRules = bad
    }

    /// 是否有指定阶段的规则（上层据此决定是否需要解析响应头等）。
    public func hasRules(phase: HeaderRewritePhase) -> Bool {
        compiled.contains { $0.phase == phase }
    }

    /// 指定阶段是否有规则命中该 URL。普通 HTTP 响应阶段
    /// 上层应以此判断是否走缓冲组帧路径，避免「配了任意
    /// 响应头规则、所有响应都被缓冲关连接」。
    public func hasRules(phase: HeaderRewritePhase,
                         url: String) -> Bool {
        guard url.count <= RegexSafety.maxInputLength else {
            return false
        }
        let full = NSRange(location: 0,
                           length: (url as NSString).length)
        return compiled.contains {
            $0.phase == phase
                && $0.regex.firstMatch(in: url, range: full) != nil
        }
    }

    /// 对头列表应用指定阶段、URL 命中的全部规则（按配置顺序）。
    /// 头名比较大小写不敏感；原有头的顺序与大小写写法保留
    /// （replace 改值时保留原头名写法，新增时用规则里的写法）。
    public func apply(phase: HeaderRewritePhase, url: String,
                      headers: [(name: String, value: String)])
        -> [(name: String, value: String)] {
        var result = headers
        guard url.count <= RegexSafety.maxInputLength else { return result }
        let full = NSRange(location: 0, length: (url as NSString).length)
        for c in compiled where c.phase == phase {
            guard c.regex.firstMatch(in: url, range: full) != nil else { continue }
            let name = c.rule.headerName
            // 手册：Header Rewrite 不得改变组帧。涉及
            // Content-Length/Transfer-Encoding 的行拒绝
            // 执行（不改头），避免与实际 body 长度不一致
            // 造成请求走私/挂死。
            if ["content-length", "transfer-encoding"]
                .contains(name.lowercased()) {
                continue
            }
            switch c.rule.operation.lowercased() {
            case "header-add":
                result.append((name: name, value: c.rule.headerValue ?? ""))
            case "header-del":
                result.removeAll { $0.name.lowercased() == name.lowercased() }
            case "header-replace":
                let value = c.rule.headerValue ?? ""
                if let idx = result.firstIndex(where: {
                    $0.name.lowercased() == name.lowercased()
                }) {
                    result[idx] = (name: result[idx].name, value: value)
                    // 删除其余同名头，避免重复头让上游行为不一致。
                    var seen = false
                    result = result.filter { h in
                        guard h.name.lowercased() == name.lowercased() else { return true }
                        if seen { return false }
                        seen = true
                        return true
                    }
                }
                // 不存在时不做任何事（手册；新增用 header-add，
                // 或 header-del + header-add 组合）。
            case "header-replace-regex":
                guard let find = c.valueRegex else { continue }
                let template = c.rule.replaceTemplate ?? ""
                result = result.map { h in
                    guard h.name.lowercased() == name.lowercased(),
                          h.value.count <= RegexSafety.maxInputLength
                    else { return h }
                    let range = NSRange(
                        location: 0,
                        length: (h.value as NSString).length)
                    return (name: h.name,
                            value: find.stringByReplacingMatches(
                                in: h.value, range: range,
                                withTemplate: template))
                }
            default:
                continue   // 构造时已过滤，理论不可达
            }
        }
        return result
    }

    /// 一次性便捷入口（每次重新编译正则；热路径请持有引擎实例复用）。
    public static func apply(phase: HeaderRewritePhase, url: String,
                             headers: [(name: String, value: String)],
                             rules: [HeaderRewriteRule])
        -> [(name: String, value: String)] {
        HeaderRewriteEngine(rules: rules).apply(phase: phase, url: url, headers: headers)
    }
}

// MARK: - MITM hostname 匹配

public enum MITMHostnameMatcher {
    /// host 是否应被 MITM 解密。host 可带端口 / IPv6 方括号 / 尾随点，
    /// 内部先归一化；patterns 为 [MITM] hostname 列表（支持 *. 与 - 排除）。
    public static func matches(host: String, patterns: [String]) -> Bool {
        matches(host: host, port: 443, patterns: patterns)
    }

    /// 手册 Host List 语义：按序首命中决定（含/排除），
    /// 裸名仅 443、:port 指定、:0 全端口、*? 通配、
    /// <ip-address>/<simple-hostname> 特殊项。
    public static func matches(host: String, port: Int,
                               patterns: [String]) -> Bool {
        let h = normalizeHost(host)
        guard !h.isEmpty else { return false }
        let raw = patterns.filter {
            !$0.trimmingCharacters(in: .whitespaces)
                .hasPrefix("%")
        }.joined(separator: ",")
        return HostList.matches(raw, host: h, port: port,
                                defaultPort: 443)
    }

    /// 结合 [MITM] 开关的完整判断（hostname+CA 即启用，
    /// enable 键为兼容形）。
    public static func shouldIntercept(host: String, config: MITMConfig) -> Bool {
        shouldIntercept(host: host, port: 443, config: config)
    }

    public static func shouldIntercept(host: String, port: Int,
                                       config: MITMConfig) -> Bool {
        // 安全默认运行时强制：银行/支付/账号类主机
        // 默认不解密，即使被手动/模块加入白名单；
        // 明确写 allow-sensitive = true 才放行。
        if MITMSafety.isSensitive(host: host),
           !ProxyNode.isTruthyOption(
               config.options["allow-sensitive"]) {
            return false
        }
        return config.enabled
            && matches(host: host, port: port,
                       patterns: config.hostnames)
    }

    /// client-source-address：来源 IP/CIDR 列表（-排除，
    /// 首命中）；未设置等价全放行。
    public static func sourceAllowed(
        _ sourceIP: String, config: MITMConfig) -> Bool {
        guard let raw = config.options["client-source-address"],
              !raw.isEmpty else { return true }
        for item in raw.split(separator: ",") {
            var pattern = item.trimmingCharacters(
                in: .whitespaces)
            var excluded = false
            if pattern.hasPrefix("-") {
                excluded = true
                pattern = String(pattern.dropFirst())
            }
            // CIDR 或单 IP（v4/v6，单 IP 按字节比较，
            // IPv6 压缩/展开/zone id 写法等价）。
            let matched = RuleEngine.ipOrCIDRContains(
                network: pattern, ip: sourceIP)
            if matched { return !excluded }
        }
        return false
    }

    private static func patternMatches(_ pattern: String, host: String) -> Bool {
        if pattern == "*" { return true }
        if pattern.hasPrefix("*.") {
            let suffix = String(pattern.dropFirst(2))
            // 任意层级子域名，但不含裸域本身；同时防止 evil-example.com 误命中。
            return host.hasSuffix("." + suffix)
        }
        return host == pattern
    }

    private static func normalizeHost(_ host: String) -> String {
        var h = host.trimmingCharacters(in: .whitespaces).lowercased()
        if h.hasPrefix("["), let close = h.firstIndex(of: "]") {
            h = String(h[h.index(after: h.startIndex)..<close])
        } else if h.filter({ $0 == ":" }).count == 1,
                  let colon = h.firstIndex(of: ":"),
                  Int(h[h.index(after: colon)...]) != nil {
            h = String(h[..<colon])   // 去掉 :port（IPv6 裸地址含多个冒号，不动）
        }
        if h.hasSuffix(".") { h = String(h.dropLast()) }
        return h
    }
}

// MARK: - Map Local

/// [Map Local] 引擎：URL 正则首个命中即合成响应，不发上游。
/// data-type：text（UTF-8 文本）、tiny-gif（1x1 透明 GIF）、
/// base64（解码字节）、file（本地文件或 http(s) 远程文件
/// 缓存，上限 15 MB 手册值；远程只读 MapLocalStore 缓存，
/// 刷新在后台/手动路径，热路径不发网络请求；无缓存/文件
/// 不存在/过大时该行不命中）。
/// 默认 Content-Type：text -> text/plain，tiny-gif ->
/// image/gif，file 按扩展名推断，base64 ->
/// application/octet-stream；headers 可覆盖。
public struct MapLocalEngine {
    private struct Compiled {
        let rule: MapLocalRule
        let regex: NSRegularExpression
    }
    private let compiled: [Compiled]
    public let invalidRules: [String]
    public static let maxFileBytes = MapLocalStore.maxFileBytes

    public init(rules: [MapLocalRule]) {
        var ok: [Compiled] = []
        var bad: [String] = []
        for rule in rules {
            if let regex = RegexSafety.compile(rule.pattern) {
                ok.append(Compiled(rule: rule, regex: regex))
            } else {
                bad.append(rule.raw)
            }
        }
        compiled = ok
        invalidRules = bad
    }

    public var isEmpty: Bool { compiled.isEmpty }

    /// 命中返回 (合成响应, 规则原文)，未命中 nil。
    public func decide(url: String)
        -> (response: SyntheticHTTPResponse, rule: String)? {
        guard url.count <= RegexSafety.maxInputLength else { return nil }
        let full = NSRange(location: 0, length: (url as NSString).length)
        for c in compiled {
            guard c.regex.firstMatch(in: url, range: full) != nil else {
                continue
            }
            guard let body = Self.body(for: c.rule) else { continue }
            var headers: [HTTPHeaderField] = []
            var hasContentType = false
            for (name, value) in c.rule.headers.sorted(by: { $0.key < $1.key }) {
                if name.lowercased() == "content-type" { hasContentType = true }
                if name.lowercased() == "content-length"
                    || name.lowercased() == "connection" { continue }
                headers.append(HTTPHeaderField(name: name, value: value))
            }
            if !hasContentType {
                let type: String
                switch c.rule.dataType {
                case "text": type = "text/plain; charset=utf-8"
                case "tiny-gif": type = "image/gif"
                case "file":
                    type = MapLocalStore.mimeType(
                        forPath: URL(string: c.rule.data ?? "")?.path
                            ?? (c.rule.data ?? ""))
                default: type = "application/octet-stream"
                }
                headers.insert(HTTPHeaderField(name: "Content-Type",
                                               value: type), at: 0)
            }
            let reasons = [200: "OK", 201: "Created", 204: "No Content",
                           301: "Moved Permanently", 302: "Found",
                           400: "Bad Request", 401: "Unauthorized",
                           403: "Forbidden", 404: "Not Found",
                           500: "Internal Server Error",
                           502: "Bad Gateway", 503: "Service Unavailable"]
            return (SyntheticHTTPResponse(
                statusCode: c.rule.statusCode,
                reason: reasons[c.rule.statusCode] ?? "Map Local",
                headers: headers, body: body), c.rule.raw)
        }
        return nil
    }

    static func body(for rule: MapLocalRule) -> Data? {
        switch rule.dataType {
        case "tiny-gif":
            return URLRewriteDecision.transparentGIF
        case "text":
            return Data((rule.data ?? "").utf8)
        case "base64":
            guard let data = rule.data else { return nil }
            return Data(base64Encoded: data)
        case "file":
            guard let path = rule.data, !path.isEmpty else { return nil }
            if MapLocalStore.isRemote(path) {
                return MapLocalStore.cachedData(for: path)
            }
            let url = path.hasPrefix("file://")
                ? URL(string: path) : URL(fileURLWithPath: path)
            guard let url,
                  let attrs = try? FileManager.default
                    .attributesOfItem(atPath: url.path),
                  let size = attrs[.size] as? NSNumber,
                  size.intValue <= maxFileBytes else { return nil }
            return try? Data(contentsOf: url)
        default:
            return nil
        }
    }
}

// MARK: - Body Rewrite

/// [Body Rewrite] 引擎：对已缓冲的 UTF-8 body 做正则替换
/// （替换支持 $1 捕获引用，全部命中处替换），按配置顺序逐条应用。
/// jq 阶段由 Core/JQEngine.swift 求值（管道/赋值/内置函数
/// 常用子集）；无输出或出错保留原文，未支持语法明确不生效。
/// body 上限 4 MiB、非 UTF-8 不改写（原样返回）。
public struct BodyRewriteEngine {
    private struct Compiled {
        let rule: BodyRewriteRule
        let regex: NSRegularExpression
        let finds: [NSRegularExpression?]
    }
    private let compiled: [Compiled]
    /// 内嵌 jq 库（[JQ Library <path>] 段提取），
    /// jq 规则的 import/include 从中解析。
    private let jqModules: [String: String]
    public let invalidRules: [String]
    public static let maxBodyBytes = 2 * 1024 * 1024
    /// 手册 iOS 响应体改写上限 1 MB（请求 32 MB，本实现
    /// 受隧道内存约束请求上限取 maxBodyBytes 4 MiB，
    /// 超限不改写原样透传/由接线方决定终止）。
    public static let maxResponseBodyBytes = 1024 * 1024

    public init(rules: [BodyRewriteRule],
                jqModules: [String: String] = [:]) {
        self.jqModules = jqModules
        var ok: [Compiled] = []
        var bad: [String] = []
        for rule in rules {
            guard let regex = RegexSafety.compile(rule.pattern) else {
                bad.append(rule.raw)
                continue
            }
            var finds: [NSRegularExpression?] = []
            if rule.phase.hasSuffix("-jq") {
                finds = rule.replacements.map { _ in nil }
                // jq 程序构建期校验（含 import/include
                // 缺库）：无效进 invalidRules 由接线方
                // 日志明确报出，不静默。
                for replacement in rule.replacements {
                    do {
                        try JQEngine.validate(
                            program: JQSubset
                                .normalizedExpression(
                                    replacement.find),
                            modules: jqModules)
                    } catch {
                        bad.append("\(rule.raw)（jq：\(error)）")
                    }
                }
            } else {
                for replacement in rule.replacements {
                    let compiledFind = RegexSafety.compile(replacement.find)
                    if compiledFind == nil { bad.append(rule.raw) }
                    finds.append(compiledFind)
                }
            }
            ok.append(Compiled(rule: rule, regex: regex, finds: finds))
        }
        compiled = ok
        invalidRules = bad
    }

    public func hasRules(phase: String) -> Bool {
        compiled.contains {
            $0.rule.phase == phase || $0.rule.phase == phase + "-jq"
        }
    }

    /// 指定阶段是否有 URL 命中的规则（上层据此决定是否缓冲 body）。
    public func matches(phase: String, url: String) -> Bool {
        guard url.count <= RegexSafety.maxInputLength else { return false }
        let full = NSRange(location: 0, length: (url as NSString).length)
        return compiled.contains {
            ($0.rule.phase == phase || $0.rule.phase == phase + "-jq")
                && $0.regex.firstMatch(in: url, range: full) != nil
        }
    }

    /// 对 body 应用指定阶段（http-request/http-response，含其 jq
    /// 变体）、URL 命中的全部规则。返回改写后 body（未命中原样）。
    public func apply(phase: String, url: String, body: Data) -> Data {
        let cap = phase == "http-response"
            ? Self.maxResponseBodyBytes : Self.maxBodyBytes
        guard body.count <= cap,
              url.count <= RegexSafety.maxInputLength,
              var text = String(data: body, encoding: .utf8) else {
            return body
        }
        let full = NSRange(location: 0, length: (url as NSString).length)
        var changed = false
        for c in compiled
        where c.rule.phase == phase || c.rule.phase == phase + "-jq" {
            guard c.regex.firstMatch(in: url, range: full) != nil else {
                continue
            }
            if c.rule.phase.hasSuffix("-jq") {
                for replacement in c.rule.replacements {
                    if let result = JQSubset.apply(
                        expression: replacement.find,
                        toJSONText: text,
                        modules: jqModules) {
                        text = result
                        changed = true
                    }
                }
            } else {
                for (index, replacement) in c.rule.replacements.enumerated() {
                    guard index < c.finds.count,
                          let find = c.finds[index],
                          text.count <= RegexSafety.maxInputLength * 64
                    else { continue }
                    let range = NSRange(location: 0,
                                        length: (text as NSString).length)
                    let replaced = find.stringByReplacingMatches(
                        in: text, range: range,
                        withTemplate: replacement.replace)
                    if replaced != text {
                        text = replaced
                        changed = true
                    }
                }
            }
        }
        return changed ? Data(text.utf8) : body
    }
}

/// jq 入口（兼容旧名）：完整子集引擎见 Core/JQEngine.swift。
/// 表达式无输出/出错时返回 nil，调用方保留原文（Surge 语义）。
public enum JQSubset {
    /// 配置里表达式常带单引号包裹
    /// （'del(.x) | .y = []'），剥离后为 jq 程序。
    public static func normalizedExpression(
        _ expression: String) -> String {
        var expr = expression
            .trimmingCharacters(in: .whitespaces)
        if expr.count >= 2, expr.hasPrefix("'"),
           expr.hasSuffix("'") {
            expr = String(expr.dropFirst().dropLast())
        }
        return expr
    }

    public static func apply(
        expression: String, toJSONText text: String,
        modules: [String: String] = [:]) -> String? {
        JQEngine.applyFirst(
            program: normalizedExpression(expression),
            toJSONText: text, modules: modules)
    }
}

// MARK: - IP Rewrite（VIF 入口）

/// [IP Rewrite] 在 VIF 入口的包级决策（手册：按目的地址
/// 首命中，reject 回 TCP RST/ICMP 不可达，drop 静默丢弃，
/// reflect 已移除无效果继续匹配）。纯逻辑：接线方
/// （PacketFlowPump）在包进 TCP/UDP 栈之前调用，
/// reject 时把 rejectResponse 写回 TUN。
public enum IPRewritePacket {
    /// 包的目的 IP 文本（IPv4 偏移 16、IPv6 偏移 24）；
    /// 非 IP/截断包返回 nil（不拦截，交原路径判畸形）。
    public static func destinationIP(_ packet: Data) -> String? {
        let b = [UInt8](packet.prefix(40))
        guard let first = b.first else { return nil }
        switch first >> 4 {
        case 4:
            guard b.count >= 20 else { return nil }
            return b[16..<20].map(String.init).joined(separator: ".")
        case 6:
            guard b.count >= 40 else { return nil }
            return IPAddressFormat.string(Array(b[24..<40]))
        default:
            return nil
        }
    }

    public static func decision(rules: [IPRewriteRule],
                                packet: Data)
        -> IPRewriteRule.Action? {
        guard !rules.isEmpty,
              let ip = destinationIP(packet) else { return nil }
        return IPRewriteRule.decision(rules: rules, ip: ip)
    }

    /// reject 回包：TCP 包回 RST（seq 取对端 ack 或 0，
    /// 带 ACK 时 seq=ack 否则 seq=0+ACK 标志置位按 RFC 9293
    /// 简化），其余回 ICMP/ICMPv6 目的不可达（引用原包
    /// 头+前 8 字节）。构造失败返回 nil（退化为 drop）。
    public static func rejectResponse(for packet: Data) -> Data? {
        let b = [UInt8](packet)
        guard let first = b.first else { return nil }
        switch first >> 4 {
        case 4: return rejectIPv4(b)
        case 6: return rejectIPv6(b)
        default: return nil
        }
    }

    private static func rejectIPv4(_ b: [UInt8]) -> Data? {
        guard b.count >= 20 else { return nil }
        let ihl = Int(b[0] & 0x0F) * 4
        guard ihl >= 20, b.count >= ihl else { return nil }
        let proto = b[9]
        let src = Array(b[12..<16]), dst = Array(b[16..<20])
        if proto == 6, b.count >= ihl + 20 {
            // TCP RST：源/目的端口与地址互换。
            let sport = Array(b[ihl..<(ihl + 2)])
            let dport = Array(b[(ihl + 2)..<(ihl + 4)])
            let ack = Array(b[(ihl + 8)..<(ihl + 12)])
            let flags = b[ihl + 13]
            var tcp: [UInt8] = []
            tcp += dport + sport
            tcp += (flags & 0x10) != 0 ? ack : [0, 0, 0, 0]
            tcp += [0, 0, 0, 0]                 // ack 号
            tcp += [0x50, 0x14, 0, 0, 0, 0, 0, 0] // 偏移/ RST+ACK/窗/校验/urg
            let checksum = transportChecksum(source: dst, destination: src,
                              proto: 6, segment: tcp)
            tcp[16] = UInt8(checksum >> 8)
            tcp[17] = UInt8(checksum & 0xFF)
            return ipv4Packet(src: dst, dst: src, proto: 6,
                              payload: tcp)
        }
        // ICMP 目的不可达（type 3 code 1 主机不可达），
        // 引用原 IP 头 + 前 8 字节载荷。
        let quoted = Array(b.prefix(min(b.count, ihl + 8)))
        var icmp: [UInt8] = [3, 1, 0, 0, 0, 0, 0, 0] + quoted
        let checksum = IPPacket.internetChecksum(icmp)
        icmp[2] = UInt8(checksum >> 8)
        icmp[3] = UInt8(checksum & 0xFF)
        return ipv4Packet(src: dst, dst: src, proto: 1,
                          payload: icmp)
    }

    private static func ipv4Packet(src: [UInt8], dst: [UInt8],
                                   proto: UInt8,
                                   payload: [UInt8]) -> Data {
        let total = 20 + payload.count
        var header: [UInt8] = [
            0x45, 0, UInt8(total >> 8), UInt8(total & 0xFF),
            0, 0, 0x40, 0, 64, proto, 0, 0,
        ] + src + dst
        let checksum = IPPacket.internetChecksum(header)
        header[10] = UInt8(checksum >> 8)
        header[11] = UInt8(checksum & 0xFF)
        return Data(header + payload)
    }

    private static func rejectIPv6(_ b: [UInt8]) -> Data? {
        guard b.count >= 40 else { return nil }
        let nextHeader = b[6]
        let src = Array(b[8..<24]), dst = Array(b[24..<40])
        if nextHeader == 6, b.count >= 60 {
            let sport = Array(b[40..<42])
            let dport = Array(b[42..<44])
            let ack = Array(b[48..<52])
            let flags = b[53]
            var tcp: [UInt8] = []
            tcp += dport + sport
            tcp += (flags & 0x10) != 0 ? ack : [0, 0, 0, 0]
            tcp += [0, 0, 0, 0]
            tcp += [0x50, 0x14, 0, 0, 0, 0, 0, 0]
            let checksum = transportChecksum(source: dst, destination: src,
                              proto: 6, segment: tcp)
            tcp[16] = UInt8(checksum >> 8)
            tcp[17] = UInt8(checksum & 0xFF)
            return ipv6Packet(src: dst, dst: src, next: 6,
                              payload: tcp)
        }
        // ICMPv6 目的不可达（type 1 code 3 地址不可达），
        // 引用原包（总长钳制 1280 最小 MTU 内）。
        let quoted = Array(b.prefix(min(b.count, 1232)))
        var icmp: [UInt8] = [1, 3, 0, 0, 0, 0, 0, 0] + quoted
        let checksum = transportChecksum(source: dst, destination: src,
                          proto: 58, segment: icmp)
        icmp[2] = UInt8(checksum >> 8)
        icmp[3] = UInt8(checksum & 0xFF)
        return ipv6Packet(src: dst, dst: src, next: 58,
                          payload: icmp)
    }

    /// TCP/ICMPv6 伪首部校验和（v4/v6 按地址长度区分）。
    private static func transportChecksum(
        source: [UInt8], destination: [UInt8],
        proto: UInt8, segment: [UInt8]) -> UInt16 {
        var pseudo: [UInt8] = source + destination
        if source.count == 4 {
            pseudo += [0, proto, UInt8(segment.count >> 8),
                       UInt8(segment.count & 0xFF)]
        } else {
            let length = UInt32(segment.count)
            pseudo += [UInt8(length >> 24),
                       UInt8((length >> 16) & 0xFF),
                       UInt8((length >> 8) & 0xFF),
                       UInt8(length & 0xFF), 0, 0, 0, proto]
        }
        return IPPacket.internetChecksum(pseudo + segment)
    }

    private static func ipv6Packet(src: [UInt8], dst: [UInt8],
                                   next: UInt8,
                                   payload: [UInt8]) -> Data {
        var header: [UInt8] = [0x60, 0, 0, 0,
                               UInt8(payload.count >> 8),
                               UInt8(payload.count & 0xFF),
                               next, 64] + src + dst
        header.reserveCapacity(40 + payload.count)
        return Data(header + payload)
    }
}
