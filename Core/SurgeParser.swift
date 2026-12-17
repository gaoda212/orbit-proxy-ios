import Foundation

/// Surge 风格配置解析器。
/// 支持段落：[General]、[Proxy]、[Proxy Group]、[Rule]、[MITM]、[URL Rewrite]、
/// [Header Rewrite]、[Script]（其它段落忽略并警告）。
/// 注释以 # 或 // 开头。解析不抛错，问题汇总到 issues。
public enum SurgeParser {

    public struct Result {
        public let profile: Profile
        public let issues: [ProfileIssue]
        public var hasErrors: Bool { issues.contains { $0.level == .error } }
    }

    public static func parse(_ text: String) -> Result {
        var profile = Profile()
        var issues: [ProfileIssue] = []
        var section = ""

        // 剥 UTF-8 BOM，否则首行段头不被识别、整段丢失。
        let text = text.hasPrefix("\u{FEFF}") ? String(text.dropFirst()) : text
        let lines = text.components(separatedBy: .newlines)
        for (idx, rawLine) in lines.enumerated() {
            let lineNo = idx + 1
            let line = stripComment(rawLine).trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }

            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces).lowercased()
                if !["general", "proxy", "proxy group", "rule", "mitm", "url rewrite",
                         "header rewrite", "script"].contains(section) {
                    issues.append(.init(level: .warning, line: lineNo,
                                        message: "暂不支持的段落 [\(section)]，已忽略"))
                }
                continue
            }

            switch section {
            case "general":
                if let eq = line.firstIndex(of: "=") {
                    let k = line[..<eq].trimmingCharacters(in: .whitespaces)
                    let v = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
                    profile.general[k] = v
                } else {
                    issues.append(.init(level: .warning, line: lineNo, message: "General 行缺少 = ：\(line)"))
                }
            case "proxy":
                if let node = parseProxy(line, lineNo: lineNo, issues: &issues) {
                    if profile.proxies.contains(where: { $0.name == node.name }) {
                        issues.append(.init(level: .error, line: lineNo, message: "代理名重复：\(node.name)"))
                    } else { profile.proxies.append(node) }
                }
            case "proxy group":
                if let g = parseGroup(line, lineNo: lineNo, issues: &issues) {
                    if profile.groups.contains(where: { $0.name == g.name }) {
                        issues.append(.init(level: .error, line: lineNo, message: "策略组名重复：\(g.name)"))
                    } else { profile.groups.append(g) }
                }
            case "rule":
                if let r = parseRule(line, lineNo: lineNo, issues: &issues) {
                    profile.rules.append(r)
                }
            case "mitm":
                parseMITM(line, lineNo: lineNo, profile: &profile, issues: &issues)
            case "url rewrite":
                if let r = parseURLRewrite(line, lineNo: lineNo, issues: &issues) {
                    profile.urlRewrites.append(r)
                }
            case "header rewrite":
                if let r = parseHeaderRewrite(line, lineNo: lineNo, issues: &issues) {
                    profile.headerRewrites.append(r)
                }
            case "script":
                if let r = parseScript(line, lineNo: lineNo, issues: &issues) {
                    profile.scripts.append(r)
                }
            default:
                issues.append(.init(level: .warning, line: lineNo, message: "段落外或未知段落的行已忽略：\(line)"))
            }
        }
        issues += validate(profile)
        return Result(profile: profile, issues: issues)
    }

    // MARK: - 各段解析

    /// 例：HK = socks5, example.com, 1080, username=u, password=p
    ///     JP = http, example.com, 8080
    ///     DIRECT2 = direct
    static func parseProxy(_ line: String, lineNo: Int, issues: inout [ProfileIssue]) -> ProxyNode? {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo, message: "Proxy 行缺少 = ：\(line)")); return nil
        }
        let name = line[..<eq].trimmingCharacters(in: .whitespaces)
        let parts = splitCSV(String(line[line.index(after: eq)...]))
        guard let typeStr = parts.first?.lowercased() else {
            issues.append(.init(level: .error, line: lineNo, message: "Proxy 缺少类型：\(line)")); return nil
        }
        switch typeStr {
        case "direct": return ProxyNode(name: name, kind: .direct)
        case "reject": return ProxyNode(name: name, kind: .reject)
        case "http", "https", "socks5", "ss", "trojan", "vless":
            guard parts.count >= 3, let port = Int(parts[2]), (1...65535).contains(port) else {
                issues.append(.init(level: .error, line: lineNo, message: "\(name) 需要 host, port：\(line)")); return nil
            }
            var user: String?, pass: String?
            var options: [String: String] = [:]
            for p in parts.dropFirst(3) {
                if p.hasPrefix("username=") { user = String(p.dropFirst("username=".count)) }
                else if p.hasPrefix("password=") { pass = String(p.dropFirst("password=".count)) }
                else if let eq = p.firstIndex(of: "=") {
                    // 协议专有参数原样保留：encrypt-method / sni / uuid / ws-path / ws-headers /
                    // tls / skip-cert-verify / flow / udp-relay 等，键名统一小写。
                    let k = p[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
                    options[k] = String(p[p.index(after: eq)...])
                } else {
                    options[p.lowercased()] = "true"
                }
            }
            // 各协议必填校验
            if typeStr == "ss" {
                if options["encrypt-method"] == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) ss 缺少 encrypt-method")); return nil
                }
                if pass == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) ss 缺少 password")); return nil
                }
            }
            if typeStr == "trojan", pass == nil {
                issues.append(.init(level: .error, line: lineNo, message: "\(name) trojan 缺少 password")); return nil
            }
            if typeStr == "vless" {
                // Surge 写法 uuid=...；也兼容 username= 放 UUID
                if options["uuid"] == nil { options["uuid"] = user }
                if options["uuid"] == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) vless 缺少 uuid")); return nil
                }
            }
            return ProxyNode(name: name, kind: ProxyNode.Kind(rawValue: typeStr)!,
                             host: parts[1], port: port, username: user, password: pass,
                             options: options)
        default:
            issues.append(.init(level: .error, line: lineNo,
                                message: "\(name) 协议 \(typeStr) 暂不支持（支持 direct/reject/http/https/socks5/ss/trojan/vless）"))
            return nil
        }
    }

    /// 例：Proxy = select, HK, JP, DIRECT
    ///     Auto = url-test, HK, JP, url=http://www.gstatic.com/generate_204, interval=600
    static func parseGroup(_ line: String, lineNo: Int, issues: inout [ProfileIssue]) -> ProxyGroup? {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo, message: "Proxy Group 行缺少 = ：\(line)")); return nil
        }
        let name = line[..<eq].trimmingCharacters(in: .whitespaces)
        let parts = splitCSV(String(line[line.index(after: eq)...]))
        guard let typeStr = parts.first?.lowercased(),
              let kind = ProxyGroup.Kind(rawValue: typeStr) else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "\(name) 策略组类型暂不支持（仅 select/url-test/fallback）")); return nil
        }
        var members: [String] = [], testURL: String?, interval: Int?
        var policyPath: String?, timeout: Int?, tolerance: Int?, updateInterval: Int?
        for p in parts.dropFirst() {
            if p.hasPrefix("url=") { testURL = String(p.dropFirst(4)) }
            else if p.hasPrefix("interval=") { interval = Int(p.dropFirst("interval=".count)) }
            else if p.hasPrefix("policy-path=") { policyPath = String(p.dropFirst("policy-path=".count)) }
            else if p.hasPrefix("update-interval=") { updateInterval = Int(p.dropFirst("update-interval=".count)) }
            else if p.hasPrefix("timeout=") { timeout = Int(p.dropFirst("timeout=".count)) }
            else if p.hasPrefix("tolerance=") { tolerance = Int(p.dropFirst("tolerance=".count)) }
            else if p.contains("=") { issues.append(.init(level: .warning, line: lineNo, message: "\(name) 未知参数已忽略：\(p)")) }
            else { members.append(p) }
        }
        if members.isEmpty && policyPath == nil {
            issues.append(.init(level: .error, line: lineNo, message: "策略组 \(name) 没有成员")); return nil
        }
        return ProxyGroup(name: name, kind: kind, members: members,
                          selected: kind == .select ? members.first : nil,
                          testURL: testURL, interval: interval, policyPath: policyPath,
                          timeout: timeout, tolerance: tolerance,
                          updateInterval: updateInterval)
    }

    /// 例：DOMAIN-SUFFIX,google.com,Proxy / IP-CIDR,192.168.0.0/16,DIRECT,no-resolve / FINAL,Proxy
    static func parseRule(_ line: String, lineNo: Int, issues: inout [ProfileIssue]) -> Rule? {
        let parts = splitCSV(line)
        guard let type = parts.first?.uppercased() else { return nil }
        let known = ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "IP-CIDR", "IP-CIDR6",
                     "GEOIP", "FINAL", "PROCESS-NAME", "USER-AGENT", "URL-REGEX", "DEST-PORT",
                     "RULE-SET", "DOMAIN-SET"]
        if !known.contains(type) {
            issues.append(.init(level: .warning, line: lineNo, message: "未知规则类型 \(type)，运行时将跳过"))
        }
        if type == "FINAL" {
            guard parts.count >= 2 else {
                issues.append(.init(level: .error, line: lineNo, message: "FINAL 缺少策略：\(line)")); return nil
            }
            return Rule(type: type, value: "", policy: parts[1], raw: line)
        }
        guard parts.count >= 3 else {
            issues.append(.init(level: .error, line: lineNo, message: "规则格式应为 类型,值,策略：\(line)")); return nil
        }
        var options: [String: String] = [:]
        for p in parts.dropFirst(3) {
            if let eq = p.firstIndex(of: "=") {
                options[p[..<eq].lowercased()] = String(p[p.index(after: eq)...])
            } else { options[p.lowercased()] = "true" }
        }
        return Rule(type: type, value: parts[1], policy: parts[2], raw: line, options: options)
    }


    /// [MITM] 例：
    ///   enable = true
    ///   hostname = *.example.com, -api.example.com
    ///   ca-passphrase = xxx（占位存储，不在此校验）
    static func parseMITM(_ line: String, lineNo: Int,
                          profile: inout Profile, issues: inout [ProfileIssue]) {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .warning, line: lineNo, message: "MITM 行缺少 = ：\(line)")); return
        }
        let k = line[..<eq].trimmingCharacters(in: .whitespaces).lowercased()
        let v = line[line.index(after: eq)...].trimmingCharacters(in: .whitespaces)
        switch k {
        case "enable":
            profile.mitm.enabled = ["true", "1", "yes"].contains(v.lowercased())
        case "hostname":
            profile.mitm.hostnames = splitCSV(v)
        default:
            profile.mitm.options[k] = v
        }
    }

    /// [URL Rewrite] 例：^https?://example\.com/old https://example.com/new 302
    ///                 ^https?://ads\.example\.com/ - reject
    static func parseURLRewrite(_ line: String, lineNo: Int,
                                issues: inout [ProfileIssue]) -> URLRewriteRule? {
        let parts = line.split(separator: " ").map(String.init)
        guard parts.count >= 3 else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "URL Rewrite 格式应为 正则 替换 动作：\(line)")); return nil
        }
        let action = parts[2].lowercased()
        if !["302", "307", "reject", "reject-200", "reject-img", "reject-dict"].contains(action) {
            issues.append(.init(level: .warning, line: lineNo,
                                message: "URL Rewrite 未知动作 \(action)，运行时将忽略该行"))
        }
        return URLRewriteRule(pattern: parts[0], replacement: parts[1],
                              action: action, raw: line)
    }

    /// [Header Rewrite] 例：
    ///   http-request ^https?://example\.com header-add X-Test value
    ///   http-response ^https?://example\.com header-del Set-Cookie
    /// 值可含空格（取 header 名之后全部）。
    static func parseHeaderRewrite(_ line: String, lineNo: Int,
                                   issues: inout [ProfileIssue]) -> HeaderRewriteRule? {
        let parts = line.split(separator: " ", maxSplits: 4).map(String.init)
        guard parts.count >= 4 else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Header Rewrite 格式应为 阶段 URL正则 操作 头名 [值]：\(line)"))
            return nil
        }
        let phase = parts[0].lowercased(), op = parts[2].lowercased()
        if !["http-request", "http-response"].contains(phase) {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Header Rewrite 阶段应为 http-request/http-response：\(line)")); return nil
        }
        if !["header-add", "header-del", "header-replace"].contains(op) {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Header Rewrite 操作不支持：\(op)")); return nil
        }
        if op != "header-del", parts.count < 5 {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Header Rewrite \(op) 需要值：\(line)")); return nil
        }
        return HeaderRewriteRule(phase: phase, pattern: parts[1], operation: op,
                                 headerName: parts[3],
                                 headerValue: parts.count >= 5 ? parts[4] : nil, raw: line)
    }

    /// [Script] 例：
    ///   AdBlock = type=http-request, pattern=^https?://ads\.example\.com, script-path=https://example.com/a.js, requires-body=false
    ///   Daily = type=cron, cronexp="0 8 * * *", script-path=https://example.com/b.js
    /// 注意：pattern/cronexp 含逗号或空格时需加引号，splitCSV 不处理引号内逗号，
    /// 此处先按 ", " 切分再逐项找第一个 =，引号内的逗号仍会误切——已知限制，
    /// 建议 pattern 中用 \\, 转义或避免字面逗号（README 标注）。
    static func parseScript(_ line: String, lineNo: Int,
                            issues: inout [ProfileIssue]) -> ScriptRule? {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo, message: "Script 行缺少 = ：\(line)")); return nil
        }
        let name = line[..<eq].trimmingCharacters(in: .whitespaces)
        var options: [String: String] = [:]
        for p in splitCSV(String(line[line.index(after: eq)...])) {
            if let e = p.firstIndex(of: "=") {
                let k = p[..<e].trimmingCharacters(in: .whitespaces).lowercased()
                var v = String(p[p.index(after: e)...]).trimmingCharacters(in: .whitespaces)
                if v.hasPrefix("\"") && v.hasSuffix("\"") && v.count >= 2 {
                    v = String(v.dropFirst().dropLast())
                }
                options[k] = v
            } else {
                options[p.lowercased()] = "true"
            }
        }
        guard let type = options["type"]?.lowercased() else {
            issues.append(.init(level: .error, line: lineNo, message: "Script \(name) 缺少 type")); return nil
        }
        if !["http-request", "http-response", "cron", "generic"].contains(type) {
            issues.append(.init(level: .warning, line: lineNo,
                                message: "Script \(name) 类型 \(type) 未知，运行时将跳过"))
        }
        return ScriptRule(name: name, type: type, pattern: options["pattern"],
                          scriptPath: options["script-path"],
                          requiresBody: ["true", "1", "yes"].contains((options["requires-body"] ?? "").lowercased()),
                          cronExpression: options["cronexp"],
                          options: options, raw: line)
    }

    // MARK: - 校验

    static func validate(_ p: Profile) -> [ProfileIssue] {
        var issues: [ProfileIssue] = []
        let names = Set(p.proxies.map(\.name) + p.groups.map(\.name) + ["DIRECT", "REJECT"])
        for g in p.groups {
            for m in g.members where !names.contains(m) {
                issues.append(.init(level: .error, line: 0, message: "策略组 \(g.name) 引用了不存在的成员 \(m)"))
            }
        }
        for r in p.rules where !names.contains(r.policy) {
            issues.append(.init(level: .error, line: 0, message: "规则引用了不存在的策略 \(r.policy)：\(r.raw)"))
        }
        if !p.rules.contains(where: { $0.type == "FINAL" }) {
            issues.append(.init(level: .warning, line: 0, message: "没有 FINAL 规则，未命中流量将默认 DIRECT"))
        }
        return issues
    }

    // MARK: - 工具

    static func stripComment(_ s: String) -> String {
        // 注意：URL 里可能含 //，仅当行首（去空格后）为 # 或 // 时视为整行注释；
        // 行内 # 注释仅在前面有空格时剥离，避免误伤密码等。
        let t = s.trimmingCharacters(in: .whitespaces)
        if t.hasPrefix("#") || t.hasPrefix("//") { return "" }
        if let r = s.range(of: " #") { return String(s[..<r.lowerBound]) }
        return s
    }

    static func splitCSV(_ s: String) -> [String] {
        s.split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }.filter { !$0.isEmpty }
    }
}
