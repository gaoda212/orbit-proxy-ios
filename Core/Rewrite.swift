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
// - 302/307 的 replacement 支持 $1…$9（及 $0、${n}、$$）捕获引用；
//   只替换正则命中的那一段 URL，未命中的前后缀保留（与 Surge 一致，
//   因此想整段替换的 pattern 通常以 .* 结尾）。
// - reject 系的 replacement 是占位符（如 - 或 _），忽略不用：
//   reject = 404 空 body；reject-200 = 200 空 body；
//   reject-img = 200 + 1×1 透明 GIF；reject-dict = 200 + {}（JSON）。
// - Header Rewrite 按顺序逐条应用（不是首个命中即停）；头名大小写不敏感；
//   header-add 追加（允许与已有同名头并存）；header-del 删除全部同名头；
//   header-replace 把第一个同名头改为新值并删除其余同名头，不存在时新增。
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
        if (try? NSRegularExpression(pattern: pattern)) == nil {
            return "正则语法无效"
        }
        return nil
    }

    /// 编译安全 pattern；不安全/无效返回 nil。
    public static func compile(_ pattern: String) -> NSRegularExpression? {
        guard isSafe(pattern: pattern) else { return nil }
        return try? NSRegularExpression(pattern: pattern)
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
    case redirect(statusCode: Int, location: String, rule: String)
    case reject(rule: String)
    case reject200(rule: String)
    case rejectImage(rule: String)
    case rejectDictionary(rule: String)

    /// 是否命中（noMatch 之外都直接生成合成响应、不再转发上游）。
    public var isMatch: Bool { self != .noMatch }

    /// 命中规则原文；noMatch 时为 nil。
    public var matchedRule: String? {
        switch self {
        case .noMatch: return nil
        case .redirect(_, _, let r), .reject(let r), .reject200(let r),
             .rejectImage(let r), .rejectDictionary(let r):
            return r
        }
    }

    /// 合成响应；noMatch 时为 nil。
    public func syntheticResponse() -> SyntheticHTTPResponse? {
        switch self {
        case .noMatch:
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
        let knownActions = ["302", "307", "reject", "reject-200", "reject-img", "reject-dict"]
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
    public func decide(url: String) -> URLRewriteDecision {
        guard url.count <= RegexSafety.maxInputLength else { return .noMatch }
        let nsURL = url as NSString
        let full = NSRange(location: 0, length: nsURL.length)
        for c in compiled {
            guard let m = c.regex.firstMatch(in: url, range: full) else { continue }
            switch c.rule.action.lowercased() {
            case "302", "307":
                let location = Self.expand(replacement: c.rule.replacement,
                                           match: m, in: nsURL)
                return .redirect(statusCode: c.rule.action == "307" ? 307 : 302,
                                 location: location, rule: c.rule.raw)
            case "reject": return .reject(rule: c.rule.raw)
            case "reject-200": return .reject200(rule: c.rule.raw)
            case "reject-img": return .rejectImage(rule: c.rule.raw)
            case "reject-dict": return .rejectDictionary(rule: c.rule.raw)
            default: continue   // 构造时已过滤，理论不可达
            }
        }
        return .noMatch
    }

    /// 一次性便捷入口（每次重新编译正则；热路径请持有引擎实例复用）。
    public static func decide(url: String, rules: [URLRewriteRule]) -> URLRewriteDecision {
        URLRewriteEngine(rules: rules).decide(url: url)
    }

    /// 展开 replacement 中的 $ 引用，并拼回未命中的 URL 前后缀。
    /// 支持 $0（整段命中）、$1…$9、${n}、$$（字面 $）；引用不存在的组
    /// 或未参与匹配的组展开为空串；孤立的 $（后跟非数字/非 {/非 $）原样保留。
    static func expand(replacement: String, match: NSTextCheckingResult,
                       in nsURL: NSString) -> String {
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
    }
    private let compiled: [Compiled]
    /// 正则编译失败而被跳过的规则原文。
    public let invalidRules: [String]

    public init(rules: [HeaderRewriteRule]) {
        var ok: [Compiled] = []
        var bad: [String] = []
        for rule in rules {
            guard let phase = HeaderRewritePhase(rawValue: rule.phase.lowercased()),
                  ["header-add", "header-del", "header-replace"]
                    .contains(rule.operation.lowercased()) else { continue }
            if let regex = RegexSafety.compile(rule.pattern) {
                ok.append(Compiled(rule: rule, phase: phase, regex: regex))
            } else {
                bad.append(rule.raw)
            }
        }
        compiled = ok
        invalidRules = bad
    }

    /// 是否有指定阶段的规则（上层据此决定是否需要解析响应头等）。
    public func hasRules(phase: HeaderRewritePhase) -> Bool {
        compiled.contains { $0.phase == phase }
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
                } else {
                    result.append((name: name, value: value))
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
        let h = normalizeHost(host)
        guard !h.isEmpty else { return false }
        var included = false
        for raw in patterns {
            var p = raw.trimmingCharacters(in: .whitespaces).lowercased()
            if p.isEmpty || p.hasPrefix("%") { continue }   // %APPEND% 等占位符
            var excluded = false
            if p.hasPrefix("-") {
                excluded = true
                p = String(p.dropFirst()).trimmingCharacters(in: .whitespaces)
            }
            if p.hasSuffix(".") { p = String(p.dropLast()) }
            guard !p.isEmpty, patternMatches(p, host: h) else { continue }
            if excluded { return false }   // 排除优先，与顺序无关
            included = true
        }
        return included
    }

    /// 结合 [MITM] enable 开关的完整判断。
    public static func shouldIntercept(host: String, config: MITMConfig) -> Bool {
        config.enabled && matches(host: host, patterns: config.hostnames)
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
/// base64（解码字节）、file（读本地文件，上限 8 MiB；文件不存在
/// 或过大时该行不命中并记入 invalidRules 供上层日志）。
/// 默认 Content-Type：text -> text/plain，base64/file ->
/// application/octet-stream，tiny-gif -> image/gif；headers 可覆盖。
public struct MapLocalEngine {
    private struct Compiled {
        let rule: MapLocalRule
        let regex: NSRegularExpression
    }
    private let compiled: [Compiled]
    public let invalidRules: [String]
    public static let maxFileBytes = 8 * 1024 * 1024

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
/// jq 阶段实现常用子集：`.path.to.field = <JSON字面量>`、
/// `del(.path.to.field)`、`.path |= <字面量>`；超出子集的表达式
/// 不生效并记入 invalidRules，不假装完整 jq。
/// body 上限 4 MiB、非 UTF-8 不改写（原样返回）。
public struct BodyRewriteEngine {
    private struct Compiled {
        let rule: BodyRewriteRule
        let regex: NSRegularExpression
        let finds: [NSRegularExpression?]
    }
    private let compiled: [Compiled]
    public let invalidRules: [String]
    public static let maxBodyBytes = 4 * 1024 * 1024

    public init(rules: [BodyRewriteRule]) {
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
        guard body.count <= Self.maxBodyBytes,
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
                        expression: replacement.find, toJSONText: text) {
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

/// jq 常用子集：路径赋值 / 删除。路径形如 .a.b[0].c；
/// 值是 JSON 字面量（true/false/null/数字/"字符串"/对象/数组）。
public enum JQSubset {
    public static func apply(expression: String,
                             toJSONText text: String) -> String? {
        let expr = expression.trimmingCharacters(in: .whitespaces)
        guard let data = text.data(using: .utf8),
              var root = try? JSONSerialization.jsonObject(with: data)
        else { return nil }
        if expr.hasPrefix("del("), expr.hasSuffix(")") {
            let pathText = String(expr.dropFirst(4).dropLast())
            guard let path = parsePath(pathText),
                  delete(path: path, in: &root) else { return nil }
        } else if let range = expr.range(of: "|=") {
            let pathText = String(expr[..<range.lowerBound])
            let valueText = String(expr[range.upperBound...])
                .trimmingCharacters(in: .whitespaces)
            guard let path = parsePath(pathText),
                  let value = parseJSONLiteral(valueText),
                  assign(path: path, value: value, in: &root) else {
                return nil
            }
        } else if let eq = topLevelEquals(in: expr) {
            let pathText = String(expr[..<eq])
            let valueText = String(expr[expr.index(after: eq)...])
                .trimmingCharacters(in: .whitespaces)
            guard let path = parsePath(pathText),
                  let value = parseJSONLiteral(valueText),
                  assign(path: path, value: value, in: &root) else {
                return nil
            }
        } else {
            return nil
        }
        guard let out = try? JSONSerialization.data(
            withJSONObject: root, options: [.sortedKeys]) else { return nil }
        return String(data: out, encoding: .utf8)
    }

    enum PathComponent: Equatable {
        case key(String)
        case index(Int)
    }

    static func parsePath(_ text: String) -> [PathComponent]? {
        var rest = text.trimmingCharacters(in: .whitespaces)
        guard rest.hasPrefix(".") else { return nil }
        var components: [PathComponent] = []
        while !rest.isEmpty {
            if rest.hasPrefix(".") {
                rest = String(rest.dropFirst())
                if rest.isEmpty { break }
                if rest.hasPrefix("[") { continue }
                var name = ""
                while let ch = rest.first,
                      ch.isLetter || ch.isNumber || ch == "_" || ch == "-" {
                    name.append(ch)
                    rest = String(rest.dropFirst())
                }
                guard !name.isEmpty else { return nil }
                components.append(.key(name))
            } else if rest.hasPrefix("[") {
                guard let close = rest.firstIndex(of: "]") else { return nil }
                let inside = String(rest[rest.index(after: rest.startIndex)..<close])
                    .trimmingCharacters(in: .whitespaces)
                if let index = Int(inside) {
                    components.append(.index(index))
                } else if inside.hasPrefix("\""), inside.hasSuffix("\""),
                          inside.count >= 2 {
                    components.append(.key(String(inside.dropFirst().dropLast())))
                } else {
                    return nil
                }
                rest = String(rest[rest.index(after: close)...])
            } else {
                return nil
            }
        }
        return components
    }

    private static func topLevelEquals(in expr: String) -> String.Index? {
        var depth = 0
        var inString = false
        var escaped = false
        var index = expr.startIndex
        while index < expr.endIndex {
            let ch = expr[index]
            if escaped {
                escaped = false
            } else if ch == "\\", inString {
                escaped = true
            } else if ch == "\"" {
                inString.toggle()
            } else if !inString {
                if ch == "{" || ch == "[" || ch == "(" { depth += 1 }
                if ch == "}" || ch == "]" || ch == ")" { depth -= 1 }
                if ch == "=", depth == 0 {
                    let next = expr.index(after: index)
                    if next < expr.endIndex, expr[next] == "=" {
                        return nil   // == 比较不支持
                    }
                    return index
                }
            }
            index = expr.index(after: index)
        }
        return nil
    }

    private static func parseJSONLiteral(_ text: String) -> Any? {
        if text == "null" { return NSNull() }
        if let data = text.data(using: .utf8),
           let value = try? JSONSerialization.jsonObject(
               with: data, options: [.allowFragments]) {
            return value
        }
        return nil
    }

    private static func assign(path: [PathComponent], value: Any,
                               in root: inout Any) -> Bool {
        guard let first = path.first else {
            root = value
            return true
        }
        switch first {
        case .key(let key):
            var dict = (root as? [String: Any]) ?? [:]
            if path.count == 1 {
                dict[key] = value
            } else {
                var child: Any = dict[key] ?? [String: Any]()
                guard assign(path: Array(path.dropFirst()), value: value,
                             in: &child) else { return false }
                dict[key] = child
            }
            root = dict
            return true
        case .index(let index):
            guard var array = root as? [Any],
                  index >= 0, index < array.count else { return false }
            if path.count == 1 {
                array[index] = value
            } else {
                var child = array[index]
                guard assign(path: Array(path.dropFirst()), value: value,
                             in: &child) else { return false }
                array[index] = child
            }
            root = array
            return true
        }
    }

    private static func delete(path: [PathComponent],
                               in root: inout Any) -> Bool {
        guard let first = path.first else { return false }
        switch first {
        case .key(let key):
            guard var dict = root as? [String: Any] else { return false }
            if path.count == 1 {
                dict.removeValue(forKey: key)
            } else {
                guard var child = dict[key],
                      delete(path: Array(path.dropFirst()), in: &child)
                else { return false }
                dict[key] = child
            }
            root = dict
            return true
        case .index(let index):
            guard var array = root as? [Any],
                  index >= 0, index < array.count else { return false }
            if path.count == 1 {
                array.remove(at: index)
            } else {
                var child = array[index]
                guard delete(path: Array(path.dropFirst()), in: &child)
                else { return false }
                array[index] = child
            }
            root = array
            return true
        }
    }
}
