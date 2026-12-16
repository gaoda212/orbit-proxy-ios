import Foundation

/// Surge 风格配置解析器。
/// 支持段落：[General]、[Proxy]、[Proxy Group]、[Rule]（其它段落忽略并警告）。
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

        let lines = text.components(separatedBy: .newlines)
        for (idx, rawLine) in lines.enumerated() {
            let lineNo = idx + 1
            let line = stripComment(rawLine).trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }

            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces).lowercased()
                if !["general", "proxy", "proxy group", "rule"].contains(section) {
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
        var policyPath: String?, timeout: Int?, tolerance: Int?
        for p in parts.dropFirst() {
            if p.hasPrefix("url=") { testURL = String(p.dropFirst(4)) }
            else if p.hasPrefix("interval=") { interval = Int(p.dropFirst("interval=".count)) }
            else if p.hasPrefix("policy-path=") { policyPath = String(p.dropFirst("policy-path=".count)) }
            else if p.hasPrefix("update-interval=") { interval = Int(p.dropFirst("update-interval=".count)) }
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
                          timeout: timeout, tolerance: tolerance)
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
