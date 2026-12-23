import Foundation

/// Reka 文档逻辑补齐（只借功能逻辑，不借界面）：
/// 懒人模板、导入前校验定位、MITM 安全默认、
/// QX/Loon 模块转换、故障排查目录、规则评估统计。
/// 纯逻辑可单测，不依赖 UI / 隧道进程。

// MARK: - 懒人模板

public struct ProfileTemplate: Identifiable, Equatable, Sendable {
    public let id: String
    public let name: String
    public let subtitle: String
    public let text: String
}

public enum ProfileTemplates {
    public static let all: [ProfileTemplate] = [
        ProfileTemplate(
            id: "direct-capture", name: "全直连抓包",
            subtitle: "不用节点，先看请求都去了哪",
            text: """
            [General]
            log-level = notify
            ipv6 = false
            dns-server = 223.5.5.5, 119.29.29.29
            encrypted-dns-server = https://dns.alidns.com/dns-query

            [Proxy]
            DIRECT = direct

            [Proxy Group]
            默认 = select, DIRECT

            [Rule]
            FINAL,默认
            """),
        ProfileTemplate(
            id: "rule-split", name: "规则分流",
            subtitle: "国内直连、其余走节点，填节点即可用",
            text: """
            [General]
            log-level = notify
            ipv6 = false
            dns-server = 223.5.5.5, 119.29.29.29
            encrypted-dns-server = https://dns.alidns.com/dns-query
            skip-proxy = 192.168.0.0/16, 10.0.0.0/8, 172.16.0.0/12, localhost

            [Proxy]
            # 在这里填你的节点，例如：
            # 节点1 = trojan, example.com, 443, password=改我

            [Proxy Group]
            节点选择 = select, DIRECT

            [Rule]
            GEOIP,CN,DIRECT
            FINAL,节点选择
            """),
        ProfileTemplate(
            id: "home-return", name: "回内网",
            subtitle: "内网网段走 Tailscale，其余直连",
            text: """
            [General]
            log-level = notify
            ipv6 = false
            dns-server = 223.5.5.5, 119.29.29.29

            [Proxy]
            家里 = tailscale, section-name=home

            [Tailscale home]
            # 在节点编辑页按官方方式加入：账号登录 / Auth Key / Headscale

            [Proxy Group]
            内网 = select, 家里, DIRECT

            [Rule]
            IP-CIDR,192.168.0.0/16,内网,no-resolve
            IP-CIDR,10.0.0.0/8,内网,no-resolve
            FINAL,DIRECT
            """),
    ]
}

// MARK: - 导入前校验（带行号定位）

public struct ImportIssue: Identifiable, Equatable, Sendable {
    public let line: Int          // 1 起；0 = 全文级
    public let severity: String   // error / warning
    public let message: String
    public var id: String { "\(line)-\(message)" }
}

public enum ImportValidator {
    /// 导入前校验：逐行定位明显错误，返回行号+原因，
    /// 不改文本。覆盖：未知段落、规则字段不足、
    /// 节点行缺类型、策略组引用不存在的策略、
    /// FINAL 缺失、重复节点名。
    public static func validate(text: String) -> [ImportIssue] {
        var issues: [ImportIssue] = []
        let knownSections: Set<String> = [
            "general", "proxy", "proxy group", "rule", "host",
            "mitm", "url rewrite", "header rewrite", "body rewrite",
            "map local", "script", "panel", "keystore",
            "ssid setting", "mtproto", "ponte", "ip rewrite",
            "dns", "rule set", "domain set"]
        var section = ""
        var proxyNames: Set<String> = ["DIRECT", "REJECT",
            "REJECT-DROP", "REJECT-TINYGIF"]
        var groupNames: Set<String> = []
        var groupRefs: [(line: Int, refs: [String])] = []
        var hasFinal = false
        let lines = text.components(separatedBy: "\n")
        for (idx, rawLine) in lines.enumerated() {
            let lineNo = idx + 1
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#")
                || line.hasPrefix("//") || line.hasPrefix(";") {
                continue
            }
            if line.hasPrefix("[") {
                guard line.hasSuffix("]") else {
                    issues.append(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "段落头缺少右括号 ]"))
                    continue
                }
                let name = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                section = name.lowercased()
                let base = section.split(separator: " ").first
                    .map(String.init) ?? section
                if !knownSections.contains(section)
                    && !knownSections.contains(base)
                    && !section.hasPrefix("tailscale")
                    && !section.hasPrefix("jq library") {
                    issues.append(ImportIssue(
                        line: lineNo, severity: "warning",
                        message: "未知段落 [\(name)]，导入后会被忽略"))
                }
                continue
            }
            switch section {
            case "proxy":
                guard let eq = line.firstIndex(of: "=") else {
                    issues.append(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "节点行缺少 =，格式应为 名称 = 类型, 地址, 端口"))
                    continue
                }
                let name = String(line[..<eq])
                    .trimmingCharacters(in: .whitespaces)
                let rest = String(line[line.index(after: eq)...])
                let type = rest.split(separator: ",").first?
                    .trimmingCharacters(in: .whitespaces) ?? ""
                if type.isEmpty {
                    issues.append(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "节点「\(name)」缺少协议类型"))
                }
                if proxyNames.contains(name) {
                    issues.append(ImportIssue(
                        line: lineNo, severity: "warning",
                        message: "节点名「\(name)」重复，后面的会覆盖前面的"))
                }
                proxyNames.insert(name)
            case "proxy group":
                guard let eq = line.firstIndex(of: "=") else {
                    issues.append(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "策略组行缺少 ="))
                    continue
                }
                let name = String(line[..<eq])
                    .trimmingCharacters(in: .whitespaces)
                groupNames.insert(name)
                let rest = String(line[line.index(after: eq)...])
                let parts = rest.split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                // parts[0] 是组类型，其余为成员（去掉 key=value 参数）
                let refs = parts.dropFirst().filter {
                    !$0.contains("=") && !$0.isEmpty
                }
                groupRefs.append((lineNo, refs))
            case "rule":
                let parts = line.split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard let type = parts.first?.uppercased() else { continue }
                if type == "FINAL" || type == "MATCH" {
                    hasFinal = true
                    if parts.count < 2 {
                        issues.append(ImportIssue(
                            line: lineNo, severity: "error",
                            message: "FINAL 缺少目标策略"))
                    }
                } else if ["AND", "OR", "NOT"].contains(type) {
                    if parts.count < 2 {
                        issues.append(ImportIssue(
                            line: lineNo, severity: "error",
                            message: "逻辑规则 \(type) 缺少子规则"))
                    }
                } else if parts.count < 3 {
                    issues.append(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "规则字段不足，应为 类型,匹配值,策略"))
                }
            default:
                break
            }
        }
        let known = proxyNames.union(groupNames)
        for ref in groupRefs {
            for name in ref.refs where !known.contains(name) {
                issues.append(ImportIssue(
                    line: ref.line, severity: "warning",
                    message: "策略组引用了不存在的策略「\(name)」"))
            }
        }
        if !hasFinal && text.contains("[Rule]") {
            issues.append(ImportIssue(
                line: 0, severity: "warning",
                message: "缺少 FINAL 兜底规则，未命中流量将直连"))
        }
        return issues.sorted { $0.line < $1.line }
    }
}

// MARK: - MITM 安全默认

public enum MITMSafety {
    /// 敏感类主机关键词：默认排除解密（银行/支付/账号）。
    public static let sensitiveKeywords = [
        "bank", "pay", "alipay", "wechatpay", "unionpay",
        "appleid", "icloud", "password", "login", "auth",
        "wallet", "crypto", "binance", "okx"]
    public static func isSensitive(host: String) -> Bool {
        let h = host.lowercased()
        return sensitiveKeywords.contains { h.contains($0) }
    }
    /// 安全默认的 [MITM] 段文本：仅白名单、敏感排除、
    /// 正文默认不录制（capture-body=false）。
    public static func safeSectionText(whitelist: [String]) -> String {
        var lines = ["[MITM]", "enable = true"]
        let hosts = whitelist.filter { !isSensitive(host: $0) }
        lines.append("hostname = " + hosts.joined(separator: ", "))
        lines.append("capture-body = false")
        lines.append("skip-server-cert-verify = false")
        return lines.joined(separator: "\n")
    }
}

// MARK: - QX / Loon 模块转换

public enum ForeignModuleConverter {
    public enum Format: String, Sendable {
        case surge = "Surge .sgmodule"
        case quantumultX = "Quantumult X"
        case loon = "Loon"
        case unknown = "未知格式"
    }
    public static func detect(_ text: String) -> Format {
        if text.contains("#!name") || text.contains("[Script]")
            && text.contains("type=http") { return .surge }
        if text.contains("[rewrite_local]")
            || text.contains("[task_local]")
            || text.contains("hostname =") && text.contains("[mitm]") {
            return .quantumultX
        }
        if text.contains("[Argument]") || text.contains("[Script]")
            && text.contains("script-path") { return .loon }
        if text.contains("#!name") { return .surge }
        return .unknown
    }
    /// 把 QX/Loon 模块文本转成 Surge .sgmodule 文本：
    /// 段名映射 + QX rewrite 行转 URL Rewrite，
    /// 其余行原样保留并标注来源。转换不丢行：
    /// 无法映射的段落以注释保留。
    public static func convertToSurgeModule(
        text: String, fallbackName: String) -> String {
        let format = detect(text)
        if format == .surge { return text }
        var out: [String] = [
            "#!name=\(fallbackName)",
            "#!desc=由 \(format.rawValue) 模块转换（Orbit）"]
        var section = ""
        for raw in text.components(separatedBy: "\n") {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = String(line.dropFirst().dropLast())
                    .lowercased()
                switch section {
                case "rewrite_local", "rewrite":
                    out.append("[URL Rewrite]")
                case "mitm":
                    out.append("[MITM]")
                case "task_local", "script":
                    out.append("[Script]")
                case "rule":
                    out.append("[Rule]")
                case "argument":
                    out.append("# [Argument] 参数见模块设置页")
                default:
                    out.append("# [\(section)] 原样保留")
                }
                continue
            }
            if section == "rewrite_local" || section == "rewrite" {
                // QX: pattern url reject-200 / 302 location
                if let converted = convertQXRewrite(line) {
                    out.append(converted)
                    continue
                }
            }
            out.append(raw)
        }
        return out.joined(separator: "\n")
    }
    static func convertQXRewrite(_ line: String) -> String? {
        // 形如 ^https://x url reject-200
        let marker = " url "
        guard let r = line.range(of: marker) else { return nil }
        let pattern = String(line[..<r.lowerBound])
        let action = String(line[r.upperBound...])
            .trimmingCharacters(in: .whitespaces)
        if action.hasPrefix("reject") {
            return "\(pattern) - \(action)"
        }
        if action.hasPrefix("302") || action.hasPrefix("307") {
            let parts = action.split(separator: " ", maxSplits: 1)
            if parts.count == 2 {
                return "\(pattern) \(parts[1]) \(parts[0])"
            }
        }
        return nil
    }
}

// MARK: - 故障排查目录（按症状）

public struct TroubleshootEntry: Identifiable, Equatable, Sendable {
    public let id: String
    public let symptom: String
    public let checks: [String]
    public let toolHint: String
}

public enum TroubleshootCatalog {
    public static let all: [TroubleshootEntry] = [
        .init(id: "no-connect", symptom: "开开关连不上 / 没有活动连接",
              checks: ["看运行日志第一行隧道是否启动",
                       "配置是否已选中且有可用节点",
                       "证书是否包含 packet-tunnel 与 App Group",
                       "内存是否爆掉被系统杀掉"],
              toolHint: "工具 → 网络诊断 / 日志本"),
        .init(id: "one-app", symptom: "某个 App 不通、其他正常",
              checks: ["最近请求里看它命中了哪条规则、走哪个节点",
                       "是否被广告规则 REJECT",
                       "换节点或加临时规则验证"],
              toolHint: "工具 → 最近请求"),
        .init(id: "dns", symptom: "DNS 解析异常 / 打开网页很慢",
              checks: ["DNS 查询工具测解析器响应时间",
                       "泄漏检测看解析出口",
                       "清 DNS 缓存后重试"],
              toolHint: "工具 → 零配置工具箱 → DNS 查询"),
        .init(id: "cert", symptom: "HTTPS 解密证书不信任",
              checks: ["证书是否已安装并在系统设置里开启完全信任",
                       "只解密白名单主机，敏感类默认排除",
                       "证书检查工具看目标站证书链"],
              toolHint: "设置 → MITM 证书"),
        .init(id: "battery", symptom: "耗电 / 发热",
              checks: ["关掉抓包与正文录制",
                       "减少脚本与模块数量",
                       "看实时统计连接数是否异常"],
              toolHint: "工具 → 实时统计"),
        .init(id: "node-slow", symptom: "节点慢 / 测速高",
              checks: ["策略页并发测速换节点",
                       "零配置测速确认本地带宽",
                       "Ping 工具看基础延迟"],
              toolHint: "工具 → 零配置工具箱 → 测速"),
    ]
    public static func entry(id: String) -> TroubleshootEntry? {
        all.first { $0.id == id }
    }
}

// MARK: - 规则评估统计

public struct RuleEvalStat: Identifiable, Equatable, Sendable {
    public let rule: String
    public let hits: Int
    public let failures: Int
    public var id: String { rule }
}

public enum RuleEvalStats {
    /// 按命中规则聚合请求记录（命中数/失败数），
    /// 供请求可解释性页展示评估面。
    public static func aggregate(
        records: [TrafficRecord], limit: Int = 50) -> [RuleEvalStat] {
        var hits: [String: Int] = [:]
        var fails: [String: Int] = [:]
        for r in records {
            hits[r.rule, default: 0] += 1
            if r.failed { fails[r.rule, default: 0] += 1 }
        }
        return hits.map {
            RuleEvalStat(rule: $0.key, hits: $0.value,
                         failures: fails[$0.key] ?? 0)
        }.sorted { $0.hits > $1.hits }.prefix(limit).map { $0 }
    }
}
