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
            do {
                ok.append(Compiled(rule: rule,
                                   regex: try NSRegularExpression(pattern: rule.pattern)))
            } catch {
                bad.append(rule.raw)
            }
        }
        compiled = ok
        invalidRules = bad
    }

    /// 对完整 URL（如 https://example.com/path?q=1）做决策，首个命中生效。
    public func decide(url: String) -> URLRewriteDecision {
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
            do {
                ok.append(Compiled(rule: rule, phase: phase,
                                   regex: try NSRegularExpression(pattern: rule.pattern)))
            } catch {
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
