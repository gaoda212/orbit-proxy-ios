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
    public var isError: Bool { severity == "error" }
    /// 大白话一行：带行号，用户照着就能找到出错行。
    public var plainText: String {
        line > 0 ? "第 \(line) 行：\(message)" : message
    }
}

public enum ImportValidator {
    /// 导入前校验：逐行定位明显错误，返回行号+原因，
    /// 不改文本。覆盖：未知段落、规则字段不足、
    /// 节点行缺类型、策略组引用不存在的策略、
    /// FINAL 缺失、重复节点名。
    ///
    /// 问题条数上限：坏文件可达数万行错误，只留前
    /// 200 条（够定位），不让校验结果本身撑爆内存。
    public static let maxIssues = 200

    public static func validate(text: String) -> [ImportIssue] {
        var issues: [ImportIssue] = []
        var truncated = false
        func add(_ issue: ImportIssue) {
            if issues.count < maxIssues {
                issues.append(issue)
            } else {
                truncated = true
            }
        }
        // 与 SurgeParser 实际识别的段落同集（含模块
        // [Argument] 与具名段基名），避免合法配置被
        // 误报未知段落、接进导入闸后误拦。
        let knownSections: Set<String> = [
            "general", "proxy", "proxy group", "rule", "host",
            "mitm", "url rewrite", "header rewrite", "body rewrite",
            "map local", "script", "panel", "keystore",
            "ssid setting", "mtproto", "ponte", "ip rewrite",
            "dns", "dns server", "dns rule",
            "rule set", "domain set", "argument", "testing",
            "port forwarding", "dhcp", "snell server",
            "wireguard", "tailscale", "ruleset"]
        var section = ""
        var proxyNames: Set<String> = ["DIRECT", "REJECT",
            "REJECT-DROP", "REJECT-TINYGIF"]
        var groupNames: Set<String> = []
        var groupRefs: [(line: Int, refs: [String])] = []
        var hasFinal = false
        let lines = text.components(separatedBy: "\n")
        for (idx, rawLine) in lines.enumerated() {
            let lineNo = idx + 1
            // 与解析器同口径归一：剥 BOM/零宽、全角
            // 段头转半角，避免合法中文渠道配置被闸口
            // 误拦（解析器本来能读）。
            var line = rawLine.trimmingCharacters(in: .whitespaces)
            while let first = line.unicodeScalars.first,
                  [0xFEFF, 0x200B, 0x200C, 0x200D, 0x2060]
                    .contains(first.value) {
                line.removeFirst()
            }
            if (line.hasPrefix("【") || line.hasPrefix("［"))
                && (line.hasSuffix("】") || line.hasSuffix("］")) {
                line = "[" + String(line.dropFirst().dropLast()) + "]"
            }
            if line.isEmpty || line.hasPrefix("#")
                || line.hasPrefix("//") || line.hasPrefix(";") {
                continue
            }
            if line.hasPrefix("[") {
                guard line.hasSuffix("]") else {
                    add(ImportIssue(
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
                    add(ImportIssue(
                        line: lineNo, severity: "warning",
                        message: "未知段落 [\(name)]，导入后会被忽略"))
                }
                continue
            }
            // 全角 ＝/，/、 按解析器口径视为结构符，
            // 只影响结构判定，不改原文。
            let structural = ["proxy", "proxy group", "rule"]
                .contains(section)
                ? line.replacingOccurrences(of: "＝", with: "=")
                    .replacingOccurrences(of: "，", with: ",")
                    .replacingOccurrences(of: "、", with: ",")
                : line
            switch section {
            case "proxy":
                guard let eq = structural.firstIndex(of: "=") else {
                    add(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "节点行缺少 =，格式应为 名称 = 类型, 地址, 端口"))
                    continue
                }
                let name = String(structural[..<eq])
                    .trimmingCharacters(in: .whitespaces)
                let rest = String(structural[structural.index(after: eq)...])
                let type = rest.split(separator: ",").first?
                    .trimmingCharacters(in: .whitespaces) ?? ""
                if name.isEmpty {
                    add(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "节点行缺少名称，格式应为 名称 = 类型, 地址, 端口"))
                }
                if type.isEmpty {
                    add(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "节点「\(name)」缺少协议类型"))
                }
                if proxyNames.contains(name) {
                    add(ImportIssue(
                        line: lineNo, severity: "warning",
                        message: "节点名「\(name)」重复，后面的会覆盖前面的"))
                }
                proxyNames.insert(name)
            case "proxy group":
                guard let eq = structural.firstIndex(of: "=") else {
                    add(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "策略组行缺少 ="))
                    continue
                }
                let name = String(structural[..<eq])
                    .trimmingCharacters(in: .whitespaces)
                if name.isEmpty {
                    add(ImportIssue(
                        line: lineNo, severity: "error",
                        message: "策略组行缺少名称"))
                }
                groupNames.insert(name)
                let rest = String(structural[structural.index(after: eq)...])
                let parts = rest.split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                // parts[0] 是组类型，其余为成员（去掉 key=value 参数）
                let refs = parts.dropFirst().filter {
                    !$0.contains("=") && !$0.isEmpty
                }
                groupRefs.append((lineNo, refs))
            case "rule":
                let parts = structural.split(separator: ",")
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                guard let type = parts.first?.uppercased() else { continue }
                if type == "FINAL" || type == "MATCH" {
                    hasFinal = true
                    if parts.count < 2 {
                        add(ImportIssue(
                            line: lineNo, severity: "error",
                            message: "FINAL 缺少目标策略"))
                    }
                } else if ["AND", "OR", "NOT"].contains(type) {
                    if parts.count < 2 {
                        add(ImportIssue(
                            line: lineNo, severity: "error",
                            message: "逻辑规则 \(type) 缺少子规则"))
                    }
                } else if parts.count < 3 {
                    add(ImportIssue(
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
                add(ImportIssue(
                    line: ref.line, severity: "warning",
                    message: "策略组引用了不存在的策略「\(name)」"))
            }
        }
        if !hasFinal && text.contains("[Rule]") {
            add(ImportIssue(
                line: 0, severity: "warning",
                message: "缺少 FINAL 兜底规则，未命中流量将直连"))
        }
        if truncated {
            issues.append(ImportIssue(
                line: 0, severity: "warning",
                message: "问题太多，只列前 \(maxIssues) 条，先改这些再重新导入"))
        }
        return issues.sorted { $0.line < $1.line }
    }
}


// MARK: - 导入闸口（所有导入入口共用）

/// 导入前校验的统一判定：错误拦截（不写入、原配置
/// 不动）、警告放行并把提醒拼进结果文案。文件 /
/// 剪贴板 / URL / 订阅 / 扫码 / 分享 / 模块 / 托管
/// 配置等入口都经此判定，不再各写一套。
public enum ImportGate {
    /// 配置文本上限（字节）：隧道扩展峰值 ≤50MB，
    /// 解析中间量约为文本数倍；4MiB 已远超常规
    /// 配置（上千节点约 0.5MiB），超限在解析前
    /// 拦下，避免误导入大文件把扩展内存打爆。
    public static let maxConfigBytes = 4 * 1024 * 1024

    private static func oversizeOutcome(
        byteCount: Int) -> Outcome? {
        guard byteCount > maxConfigBytes else { return nil }
        return Outcome(errors: [ImportIssue(
            line: 0, severity: "error",
            message: "配置太大了（约 \(byteCount / 1024 / 1024) MB，"
                + "上限 \(maxConfigBytes / 1024 / 1024) MB），"
                + "请确认选的是配置文件；规则集请用远程规则集引用，"
                + "不要整份贴进配置")], warnings: [])
    }

    public struct Outcome: Equatable, Sendable {
        public let errors: [ImportIssue]
        public let warnings: [ImportIssue]
        public var isBlocked: Bool { !errors.isEmpty }

        /// 拦截文案（大白话 + 行号，只列前 5 条）。
        public func blockedMessage(action: String) -> String {
            var lines = ["\(action)已拦下，配置没有改动。先改好下面这"
                + (errors.count == 1 ? "一处" : "几处") + "再导入："]
            lines += errors.prefix(5).map(\.plainText)
            if errors.count > 5 {
                lines.append("…还有 \(errors.count - 5) 个错误没列出来")
            }
            return lines.joined(separator: "\n")
        }

        /// 警告提醒（不拦导入，只列前 3 条）；无警告 nil。
        public var warningNote: String? {
            guard !warnings.isEmpty else { return nil }
            var lines = ["提醒（不影响导入）："]
            lines += warnings.prefix(3).map(\.plainText)
            if warnings.count > 3 {
                lines.append("…还有 \(warnings.count - 3) 条提醒")
            }
            return lines.joined(separator: "\n")
        }

        /// 成功文案 + 警告提醒（有才拼）。
        public func appendingWarnings(to message: String) -> String {
            guard let warningNote else { return message }
            return message + "\n" + warningNote
        }
    }

    /// 整份文本导入（文件/剪贴板/URL/托管/模块等）：
    /// 全文校验，任一错误即拦截。
    public static func check(text: String) -> Outcome {
        if let oversize = oversizeOutcome(
            byteCount: text.utf8.count) { return oversize }
        let issues = ImportValidator.validate(text: text)
        return Outcome(
            errors: issues.filter(\.isError),
            warnings: issues.filter { !$0.isError })
    }

    /// 合并型导入（订阅合并/节点导入/往现有配置追加）：
    /// 只拦这次合并新引入的错误——现有配置本来就有的
    /// 错误不连带拦掉无关导入（与结构化编辑
    /// applyEditedText 的差分口径一致）。按消息多重集
    /// 差分：合并后行号会漂移，不能按行号比。
    public static func checkMerged(before: String,
                                   after: String) -> Outcome {
        if let oversize = oversizeOutcome(
            byteCount: after.utf8.count) { return oversize }
        let beforeIssues = ImportValidator.validate(text: before)
        let afterIssues = ImportValidator.validate(text: after)
        func newIssues(severity: String) -> [ImportIssue] {
            var remaining = beforeIssues
                .filter { $0.severity == severity }
                .map(\.message)
            var fresh: [ImportIssue] = []
            for issue in afterIssues
            where issue.severity == severity {
                if let index = remaining.firstIndex(
                    of: issue.message) {
                    remaining.remove(at: index)
                } else {
                    fresh.append(issue)
                }
            }
            return fresh
        }
        return Outcome(errors: newIssues(severity: "error"),
                       warnings: newIssues(severity: "warning"))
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

    /// 把安全默认合并进现有配置文本：已有 [MITM] 段
    /// 时就地更新 enable/hostname/capture-body/
    /// skip-server-cert-verify 四键，保留 ca-p12、
    /// hostname-disabled 等其它键与注释，不再文末
    /// 追加第二个 [MITM] 段让用户手动合并（双段时
    /// 后段 hostname 覆盖前段、证书键散落两处，
    /// 极易改错）。重复 [MITM] 段中的四键一并清掉
    /// 防后段覆盖，其余键原样保留。无 [MITM] 段
    /// 时文末追加整段。纯函数，单测覆盖。
    public static func applySafeDefaults(
        to text: String, whitelist: [String]) -> String {
        let hosts = whitelist.filter { !isSensitive(host: $0) }
        let safeEntries: [(key: String, line: String)] = [
            ("enable", "enable = true"),
            ("hostname",
             "hostname = " + hosts.joined(separator: ", ")),
            ("capture-body", "capture-body = false"),
            ("skip-server-cert-verify",
             "skip-server-cert-verify = false"),
        ]
        let safeKeys = Set(safeEntries.map(\.key))
        var lines = text.components(separatedBy: "\n")
        func sectionName(of line: String) -> String? {
            let trimmed = line.trimmingCharacters(
                in: .whitespaces)
            guard trimmed.hasPrefix("["),
                  let close = trimmed.firstIndex(of: "]")
            else { return nil }
            let inner = trimmed[trimmed.index(after: trimmed.startIndex)..<close]
            return inner
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
        }
        func activeKey(of line: String) -> String? {
            let trimmed = line.trimmingCharacters(
                in: .whitespaces)
            guard !trimmed.hasPrefix("#"),
                  !trimmed.hasPrefix(";"),
                  let eq = trimmed.firstIndex(of: "=")
            else { return nil }
            return trimmed[..<eq]
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
        }
        // 找全部 [MITM] 段头下标。
        let mitmHeaders = lines.indices.filter {
            sectionName(of: lines[$0]) == "mitm"
        }
        guard !mitmHeaders.isEmpty else {
            let base = text.trimmingCharacters(
                in: .whitespacesAndNewlines)
            let section = safeSectionText(whitelist: whitelist)
            return base.isEmpty ? section + "\n"
                : base + "\n\n" + section + "\n"
        }
        // 逐行重建：首个 MITM 段内四键首现替换、余者
        // 删除；后续 MITM 段四键全删；其它行原样。
        var result: [String] = []
        var currentSection: String?
        var mitmSeen = 0
        var replaced: Set<String> = []
        for line in lines {
            if let name = sectionName(of: line) {
                currentSection = name
                if name == "mitm" { mitmSeen += 1 }
                result.append(line)
                continue
            }
            if currentSection == "mitm",
               let key = activeKey(of: line),
               safeKeys.contains(key) {
                if mitmSeen == 1, !replaced.contains(key),
                   let entry = safeEntries.first(
                       where: { $0.key == key }) {
                    result.append(entry.line)
                    replaced.insert(key)
                }
                continue
            }
            result.append(line)
        }
        lines = result
        // 首个 MITM 段缺失的键紧跟段头插入（保序）。
        let missing = safeEntries.filter {
            !replaced.contains($0.key)
        }
        if !missing.isEmpty,
           let headerIndex = lines.indices.first(where: {
               sectionName(of: lines[$0]) == "mitm"
           }) {
            lines.insert(contentsOf: missing.map(\.line),
                         at: headerIndex + 1)
        }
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
        let lower = text.lowercased()
        // QX 专属段名（小写下划线）。
        for marker in ["[rewrite_local]", "[task_local]",
                       "[filter_local]", "[rewrite_remote]",
                       "[filter_remote]", "[server_remote]"]
        where lower.contains(marker) {
            return .quantumultX
        }
        // QX 的 [mitm] 为全小写（Loon/Surge 为
        // [MITM]）；无 #!name 的纯 mitm 片段按 QX。
        if (text.contains("\n[mitm]") || text.hasPrefix("[mitm]")),
           !lower.contains("#!name") {
            return .quantumultX
        }
        // Loon 专属：[Argument] 声明、[Rewrite] 段、
        // #!icon/#!homepage 元数据、[Script] 行用
        // http-request/cron 开头 + script-path=
        // （Surge 用 名称 = type=... 形式）。
        if lower.contains("[argument]")
            || lower.contains("[rewrite]")
            || lower.contains("#!icon")
            || lower.contains("#!homepage")
            || lower.contains("#!openurl") {
            return .loon
        }
        if lower.contains("[script]"),
           lower.contains("script-path"),
           !lower.contains("type=http")
           && !lower.contains("type=cron")
           && !lower.contains("type=generic") {
            return .loon
        }
        // Surge 专属段名/参数形式。
        for marker in ["[url rewrite]", "[header rewrite]",
                       "[body rewrite]", "[map local]",
                       "[panel]", "#!arguments"]
        where lower.contains(marker) {
            return .surge
        }
        if lower.contains("[script]")
            && lower.contains("type=") {
            return .surge
        }
        if lower.contains("#!name") { return .surge }
        return .unknown
    }

    /// 把 QX/Loon 模块文本转成 Surge .sgmodule 文本。
    ///
    /// 语义映射（可映射项）：
    /// - rewrite：reject*/302/307/header → [URL Rewrite]；
    ///   request/response-body → [Body Rewrite]；
    ///   jq-*-body → [Body Rewrite] *-jq；
    ///   script-request/response-header/body →
    ///   [Script]（requires-body 按 header/body）；
    ///   mock-response-body / echo-response →
    ///   [Map Local]；request/response-header 的
    ///   单头改写 → [Header Rewrite] header-replace。
    /// - 脚本行：QX [task_local] cron/event-interaction、
    ///   Loon [Script] http-request/http-response/
    ///   cron/generic/network-changed/notification
    ///   → [Script] 名称 = type=..., script-path=...
    ///   （tag 作名称，enabled=false 的行注释保留，
    ///   不假装生效）。
    /// - [mitm]/[MITM] hostname → [MITM]
    ///   hostname = %APPEND% ...（模块合并时追加
    ///   而非覆盖）；skip_validating_cert →
    ///   skip-server-cert-verify。
    /// - 规则：QX [filter_local] host/host-suffix/
    ///   host-keyword/host-wildcard/ip-cidr/ip6-cidr/
    ///   geoip/user-agent/final 与 Loon [Rule] 各
    ///   类型 → [Rule]（IP/GEOIP 类补 no-resolve，
    ///   不为匹配额外解析 DNS；proxy 策略写 PROXY，
    ///   需配置里有同名策略组）。
    /// - Loon [Argument] → #!arguments 声明，
    ///   {name} 占位 → {{{name}}}，原声明注释保留。
    /// 未知段落/行/动作一律注释保留原文，不丢行；
    /// 转换结果可被 SurgeParser 解析、经
    /// ModuleImporter 合并（%APPEND% 在合并时处理）。
    public static func convertToSurgeModule(
        text: String, fallbackName: String) -> String {
        let format = detect(text)
        if format == .surge { return text }
        let lines = text.components(separatedBy: "\n")

        // 第一遍：元数据与 [Argument] 声明（占位
        // 替换与 #!arguments 发射要用，声明可能
        // 在引用之后）。
        var metaName: String?
        var metaDesc: String?
        var metaAuthor: String?
        var extraMetaLines: [String] = []
        var arguments: [(name: String, fallback: String)] = []
        var scanSection = ""
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("["), line.hasSuffix("]") {
                scanSection = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                continue
            }
            if scanSection.isEmpty, line.hasPrefix("#!"),
               let eq = line.firstIndex(of: "=") {
                let key = String(line[line.index(
                    line.startIndex, offsetBy: 2)..<eq])
                    .lowercased()
                let value = String(line[line.index(after: eq)...])
                    .trimmingCharacters(in: .whitespaces)
                switch key {
                case "name": metaName = value
                case "desc", "description": metaDesc = value
                case "author": metaAuthor = value
                case "arguments", "arguments-desc":
                    break
                default:
                    extraMetaLines.append(line)
                }
                continue
            }
            if scanSection == "argument",
               let decl = parseArgumentDeclaration(line),
               !arguments.contains(where: {
                   $0.name == decl.name
               }) {
                arguments.append(decl)
            }
        }

        var out: [String] = []
        let name = (metaName?.isEmpty == false
            ? metaName! : fallbackName)
            .replacingOccurrences(of: "\n", with: " ")
        out.append("#!name=\(name)")
        out.append("#!desc=" + (metaDesc?.isEmpty == false
            ? metaDesc!
            : "由 \(format.rawValue) 模块转换（Orbit）"))
        if let metaAuthor, !metaAuthor.isEmpty {
            out.append("#!author=\(metaAuthor)")
        }
        if !arguments.isEmpty {
            let decl = arguments.map { arg in
                // 默认值含逗号/冒号时 #!arguments
                // 语法承载不了，留空并靠下方注释
                // 保留原声明。
                let safe = arg.fallback.contains(",")
                    || arg.fallback.contains(":")
                    ? "" : arg.fallback
                return "\(arg.name):\(safe)"
            }.joined(separator: ",")
            out.append("#!arguments=\(decl)")
        }
        out.append(contentsOf: extraMetaLines)

        var currentSection: String?
        var usedScriptNames: Set<String> = []
        func applyArguments(_ line: String) -> String {
            var result = line
            for arg in arguments {
                let sentinel = "\u{1}\(arg.name)\u{2}"
                result = result.replacingOccurrences(
                    of: "{{{\(arg.name)}}}",
                    with: sentinel)
                result = result.replacingOccurrences(
                    of: "{\(arg.name)}",
                    with: "{{{\(arg.name)}}}")
                result = result.replacingOccurrences(
                    of: sentinel,
                    with: "{{{\(arg.name)}}}")
            }
            return result
        }
        func emit(_ section: String, _ line: String) {
            if currentSection != section {
                out.append("[\(section)]")
                currentSection = section
            }
            out.append(applyArguments(line))
        }
        func comment(_ line: String, note: String? = nil) {
            if line.hasPrefix("#") || line.hasPrefix(";")
                || line.hasPrefix("//") {
                out.append(line)
            } else if let note {
                out.append("# \(note)：\(line)")
            } else {
                out.append("# \(line)")
            }
        }

        var section = ""
        for raw in lines {
            let line = raw.trimmingCharacters(in: .whitespaces)
            if line.isEmpty { continue }
            if line.hasPrefix("[") && line.hasSuffix("]") {
                section = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                continue
            }
            // 头部元数据已在上方发射，正文里的
            // #! 行按注释保留。
            if section.isEmpty {
                if line.hasPrefix("#!") { continue }
                comment(line, note: "未转换保留")
                continue
            }
            if line.hasPrefix("#") || line.hasPrefix(";")
                || line.hasPrefix("//") {
                comment(line)
                continue
            }
            switch section {
            case "rewrite_local", "rewrite":
                convertRewrite(
                    line, emit: emit,
                    comment: { comment($0, note: $1) },
                    usedNames: &usedScriptNames)
            case "task_local", "script":
                convertScriptLine(
                    line, emit: emit,
                    comment: { comment($0, note: $1) },
                    usedNames: &usedScriptNames)
            case "filter_local", "rule":
                switch convertRule(line) {
                case .line(let converted):
                    emit("Rule", converted)
                case .comment(let note):
                    comment(line, note: note)
                }
            case "mitm":
                convertMITM(line, emit: emit,
                            comment: { comment($0, note: $1) })
            case "host":
                if line.contains("=") {
                    emit("Host", line)
                } else {
                    comment(line, note: "未转换保留")
                }
            case "argument":
                comment(line, note: "Loon 参数声明（已转 #!arguments）")
            case "url rewrite", "header rewrite",
                 "body rewrite", "map local", "panel":
                // 异格式模块里混写的 Surge 段落原样保留。
                emit(section.split(separator: " ")
                    .map { $0.capitalized }
                    .joined(separator: " "), line)
            case "rewrite_remote", "filter_remote",
                 "server_remote":
                comment(line,
                        note: "远程模块引用未自动拉取，请手动导入该链接")
            default:
                comment(line,
                        note: "[\(section)] 未转换保留")
                currentSection = nil
            }
        }
        return out.joined(separator: "\n")
    }

    // MARK: 转换结果

    private enum Converted {
        case line(String)
        case comment(String)
    }

    // MARK: rewrite

    private static func convertRewrite(
        _ line: String,
        emit: (String, String) -> Void,
        comment: (String, String?) -> Void,
        usedNames: inout Set<String>
    ) {
        let tokens = SurgeParser
            .splitWhitespaceRespectingQuotes(line)
        guard tokens.count >= 2 else {
            comment(line, "未转换保留")
            return
        }
        let pattern = SurgeParser.unquote(tokens[0])
        var index = 1
        // QX 形：pattern url action ...；Loon 形
        // 省略 url 关键字。
        if tokens[index].lowercased() == "url" {
            index += 1
        }
        guard index < tokens.count else {
            comment(line, "未转换保留")
            return
        }
        let action = tokens[index].lowercased()
        index += 1
        let rest = Array(tokens.dropFirst(index))
        let restText = rest.joined(separator: " ")
        let quotedPattern = quoteToken(pattern)

        switch action {
        case "reject", "reject-200", "reject-img",
             "reject-dict", "reject-array",
             "reject-tinygif", "reject-tiny-gif":
            let normalized = action == "reject-tiny-gif"
                ? "reject-tinygif" : action
            emit("URL Rewrite",
                 "\(quotedPattern) - \(normalized)")
        case "302", "307", "header":
            guard let location = rest.first else {
                comment(line, "未转换保留")
                return
            }
            emit("URL Rewrite",
                 "\(quotedPattern) \(location) \(action)")
        case "request-body", "response-body":
            guard rest.count >= 2 else {
                comment(line, "未转换保留")
                return
            }
            let phase = action == "request-body"
                ? "http-request" : "http-response"
            let find = SurgeParser.unquote(rest[0])
            // QX 形在替换前重复动作关键字：
            // response-body <find> response-body <replace>
            let replaceTokens = rest.count >= 3
                && rest[1].lowercased() == action
                ? Array(rest.dropFirst(2))
                : Array(rest.dropFirst())
            let replace = SurgeParser.unquote(
                replaceTokens.joined(separator: " "))
            emit("Body Rewrite",
                 "\(phase) \(quotedPattern) "
                 + "\(quoteToken(find)) \(quoteToken(replace))")
        case "jq-response-body", "jsonjq-response-body",
             "jq-request-body", "jsonjq-request-body":
            guard !restText.isEmpty else {
                comment(line, "未转换保留")
                return
            }
            let phase = action.contains("request")
                ? "http-request-jq" : "http-response-jq"
            emit("Body Rewrite",
                 "\(phase) \(quotedPattern) "
                 + SurgeParser.unquote(restText))
        case "request-header", "response-header":
            // QX/Loon 对整个头块做正则替换；仅单头
            // 改写可等价映射到 header-replace，
            // 其余注释保留不假装。
            guard rest.count >= 2,
                  let converted = convertHeaderBlockRewrite(
                      phase: action == "request-header"
                          ? "http-request" : "http-response",
                      pattern: quotedPattern,
                      find: SurgeParser.unquote(rest[0]),
                      replace: SurgeParser.unquote(
                          (rest.count >= 3
                              && rest[1].lowercased() == action
                              ? Array(rest.dropFirst(2))
                              : Array(rest.dropFirst()))
                              .joined(separator: " ")))
            else {
                comment(line,
                        "整头块正则无等价映射，未转换保留")
                return
            }
            emit("Header Rewrite", converted)
        case "header-add", "header-del", "header-replace",
             "request-header-add", "request-header-del",
             "request-header-replace",
             "response-header-add", "response-header-del",
             "response-header-replace":
            let phase = action.hasPrefix("response")
                ? "http-response" : "http-request"
            let operation = action
                .replacingOccurrences(of: "request-", with: "")
                .replacingOccurrences(of: "response-", with: "")
            guard let headerName = rest.first,
                  operation == "header-del" || rest.count >= 2
            else {
                comment(line, "未转换保留")
                return
            }
            let value = rest.dropFirst()
                .joined(separator: " ")
            emit("Header Rewrite",
                 "\(phase) \(quotedPattern) \(operation) "
                 + headerName
                 + (value.isEmpty ? "" : " \(value)"))
        case "script-request-header", "script-request-body",
             "script-response-header", "script-response-body":
            guard let pathToken = rest.first else {
                comment(line, "未转换保留")
                return
            }
            let params = parseParams(
                rest.dropFirst().joined(separator: " "))
            if params.values["enabled"]?.lowercased()
                == "false" {
                comment(line, "已禁用（enabled=false），未转换")
                return
            }
            let type = action.contains("request")
                ? "http-request" : "http-response"
            let requiresBody = action.hasSuffix("body")
            let path = SurgeParser.unquote(pathToken)
            let name = scriptName(
                tag: params.values["tag"], path: path,
                usedNames: &usedNames)
            var parts = ["type=\(type)",
                         "pattern=\(pattern)",
                         "script-path=\(path)",
                         "requires-body=\(requiresBody)"]
            appendScriptParams(params, to: &parts,
                               comment: comment, line: line)
            emit("Script",
                 "\(name) = \(parts.joined(separator: ", "))")
        case "echo-response":
            // QX：pattern url echo-response <类型>
            // echo-response <正文>
            guard rest.count >= 3,
                  rest[1].lowercased() == "echo-response"
            else {
                comment(line, "未转换保留")
                return
            }
            let contentType = SurgeParser.unquote(rest[0])
            let body = SurgeParser.unquote(
                rest.dropFirst(2).joined(separator: " "))
            emit("Map Local",
                 "\(quotedPattern) data-type=text "
                 + "data=\(quoteToken(body)) status-code=200 "
                 + "headers=\(quoteToken("Content-Type: \(contentType)"))")
        case "mock-response-body", "mock-request-body":
            guard !rest.isEmpty else {
                comment(line, "未转换保留")
                return
            }
            let knownKeys: Set<String> = [
                "data-type", "data", "status-code",
                "headers", "header", "update-interval"]
            let isParams = rest.allSatisfy { token in
                guard let eq = token.firstIndex(of: "=")
                else { return false }
                return knownKeys.contains(
                    String(token[..<eq]).lowercased())
            }
            if isParams {
                emit("Map Local",
                     "\(quotedPattern) \(restText)")
            } else {
                let body = SurgeParser.unquote(restText)
                emit("Map Local",
                     "\(quotedPattern) data-type=text "
                     + "data=\(quoteToken(body)) status-code=200")
            }
        default:
            comment(line, "未知 rewrite 动作 \(action)，未转换保留")
        }
    }

    /// 单头改写提取：find 含 `Name:`、replace 含
    /// `Name: value` 时映射 header-replace；
    /// value 里的 $n 捕获引用与 \r\n 字面量剥掉
    /// （头块定位用，单头值不需要）。
    private static func convertHeaderBlockRewrite(
        phase: String, pattern: String,
        find: String, replace: String) -> String? {
        guard let regex = try? NSRegularExpression(
                pattern: "([A-Za-z][A-Za-z0-9-]*):"),
              let match = regex.firstMatch(
                in: find,
                range: NSRange(find.startIndex..., in: find)),
              let nameRange = Range(match.range(at: 1),
                                    in: find)
        else { return nil }
        let name = String(find[nameRange])
        guard let colon = replace.range(of: "\(name):")
        else { return nil }
        var value = String(replace[colon.upperBound...])
            .trimmingCharacters(in: .whitespaces)
        value = value.replacingOccurrences(
            of: "\\r", with: "")
            .replacingOccurrences(of: "\\n", with: "")
        if let capture = try? NSRegularExpression(
            pattern: "\\$[0-9]+") {
            value = capture.stringByReplacingMatches(
                in: value,
                range: NSRange(value.startIndex...,
                               in: value),
                withTemplate: "")
                .trimmingCharacters(in: .whitespaces)
        }
        guard !value.isEmpty else { return nil }
        return "\(phase) \(pattern) header-replace "
            + "\(name) \(value)"
    }

    // MARK: 脚本行

    private static func convertScriptLine(
        _ line: String,
        emit: (String, String) -> Void,
        comment: (String, String?) -> Void,
        usedNames: inout Set<String>
    ) {
        // 已是 Surge 形（名称 = type=..., script-path=）
        // 原样保留；enabled=false 的注释掉不假装生效。
        let lower = line.lowercased()
        if lower.contains("type="),
           lower.contains("script-path="),
           line.contains("=") {
            if lower.contains("enabled=false")
                || lower.contains("enable=false") {
                comment(line, "已禁用，未转换")
            } else {
                emit("Script", line)
            }
            return
        }
        let tokens = SurgeParser
            .splitWhitespaceRespectingQuotes(line)
        guard let first = tokens.first else { return }
        let head = first.lowercased()

        switch head {
        case "http-request", "http-response":
            guard tokens.count >= 2 else {
                comment(line, "未转换保留")
                return
            }
            let params = parseParams(
                tokens.dropFirst(2).joined(separator: " "))
            guard let path = params.values["script-path"]
            else {
                comment(line, "脚本行缺少 script-path，未转换保留")
                return
            }
            emitConvertedScript(
                type: head,
                pattern: SurgeParser.unquote(tokens[1]),
                cronexp: nil, eventName: nil,
                params: params, path: path, line: line, emit: emit,
                    comment: comment, usedNames: &usedNames)
        case "cron":
            // Loon：cron "0 8 * * *" script-path=...
            // 或 cron 0 8 * * * script-path=...
            var cronexp: String?
            var restTokens: [String] = []
            if tokens.count >= 2,
               tokens[1].hasPrefix("\"")
                || tokens[1].hasPrefix("'") {
                cronexp = SurgeParser.unquote(tokens[1])
                restTokens = Array(tokens.dropFirst(2))
            } else if tokens.count >= 7 {
                cronexp = tokens[1...5]
                    .joined(separator: " ")
                restTokens = Array(tokens.dropFirst(6))
            }
            guard let cronexp else {
                comment(line, "未转换保留")
                return
            }
            let params = parseParams(
                restTokens.joined(separator: " "))
            guard let path = params.values["script-path"]
            else {
                comment(line, "脚本行缺少 script-path，未转换保留")
                return
            }
            emitConvertedScript(type: "cron", pattern: nil,
                       cronexp: cronexp, eventName: nil,
                       params: params, path: path, line: line, emit: emit,
                    comment: comment, usedNames: &usedNames)
        case "generic", "network-changed", "notification",
             "event-interaction", "event-network":
            let params = parseParams(
                tokens.dropFirst().joined(separator: " "))
            let path = params.values["script-path"]
                ?? tokens.dropFirst().first.map {
                    SurgeParser.unquote(
                        $0.trimmingCharacters(
                            in: CharacterSet(
                                charactersIn: ",")))
                }
            guard let path, path.contains("://")
                    || path.hasSuffix(".js")
            else {
                comment(line, "未转换保留")
                return
            }
            let type = head == "generic"
                || head == "event-interaction"
                ? "generic" : "event"
            var eventName: String?
            switch head {
            case "network-changed", "event-network":
                eventName = "network-changed"
            case "notification":
                eventName = "notification"
            default:
                eventName = nil
            }
            emitConvertedScript(type: type, pattern: nil,
                       cronexp: nil, eventName: eventName,
                       params: params, path: path, line: line, emit: emit,
                    comment: comment, usedNames: &usedNames)
        default:
            // QX [task_local]：cron 五段 + 脚本 URL
            // + , tag=... 参数；或裸 URL（手动触发）。
            if tokens.count >= 6,
               isCronField(tokens[0]),
               tokens[5].contains("://")
                || tokens[5].hasSuffix(".js,")
                || tokens[5].hasSuffix(".js") {
                let cronexp = tokens[0...4]
                    .joined(separator: " ")
                let path = SurgeParser.unquote(
                    tokens[5].trimmingCharacters(
                        in: CharacterSet(charactersIn: ",")))
                let params = parseParams(
                    tokens.dropFirst(6)
                        .joined(separator: " "))
                emitConvertedScript(type: "cron", pattern: nil,
                           cronexp: cronexp, eventName: nil,
                           params: params, path: path, line: line, emit: emit,
                    comment: comment, usedNames: &usedNames)
                return
            }
            if first.contains("://") || first.hasSuffix(".js")
                || first.hasSuffix(".js,") {
                let path = SurgeParser.unquote(
                    first.trimmingCharacters(
                        in: CharacterSet(charactersIn: ",")))
                let params = parseParams(
                    tokens.dropFirst().joined(separator: " "))
                emitConvertedScript(type: "generic", pattern: nil,
                           cronexp: nil, eventName: nil,
                           params: params, path: path, line: line, emit: emit,
                    comment: comment, usedNames: &usedNames)
                return
            }
            comment(line, "未转换保留")
        }
    }

    /// 发射一条转换后的 [Script] 行（名称唯一化、
    /// requires-body 显式、未知参数注释保留；
    /// enabled=false 注释不假装生效）。
    private static func emitConvertedScript(
        type: String, pattern: String?,
        cronexp: String?, eventName: String?,
        params: ParsedParams, path: String,
        line: String,
        emit: (String, String) -> Void,
        comment: (String, String?) -> Void,
        usedNames: inout Set<String>
    ) {
        if params.values["enabled"]?.lowercased()
            == "false" {
            comment(line, "已禁用（enabled=false），未转换")
            return
        }
        let name = scriptName(
            tag: params.values["tag"], path: path,
            usedNames: &usedNames)
        var parts = ["type=\(type)"]
        if let pattern {
            parts.append("pattern=\(pattern)")
        }
        if let cronexp {
            parts.append("cronexp=\"\(cronexp)\"")
        }
        if let eventName {
            parts.append("event-name=\(eventName)")
        }
        parts.append("script-path=\(path)")
        if type == "http-request"
            || type == "http-response" {
            let requires = params.values["requires-body"]
                ?? "false"
            parts.append("requires-body=\(requires)")
        }
        appendScriptParams(params, to: &parts,
                           comment: comment, line: line)
        emit("Script",
             "\(name) = \(parts.joined(separator: ", "))")
    }

    private static func isCronField(_ token: String) -> Bool {
        token.allSatisfy {
            $0.isNumber || $0 == "*" || $0 == "/"
                || $0 == "," || $0 == "-"
        }
    }

    // MARK: 规则

    private static func convertRule(_ line: String)
        -> Converted {
        let upper = line.uppercased()
        // 逻辑规则 Loon/Surge 同形，原样保留。
        for logic in ["AND", "OR", "NOT"]
        where upper.hasPrefix("\(logic),") {
            if upper.contains("ENABLED=FALSE") {
                return .comment("已禁用，未转换")
            }
            return .line(line)
        }
        let parts = SurgeParser
            .splitCSVRespectingQuotes(line)
        guard let rawType = parts.first else {
            return .comment("未转换保留")
        }
        let qxTypes: [String: String] = [
            "HOST": "DOMAIN",
            "HOST-SUFFIX": "DOMAIN-SUFFIX",
            "HOST-KEYWORD": "DOMAIN-KEYWORD",
            "HOST-WILDCARD": "DOMAIN-WILDCARD",
            "IP-CIDR": "IP-CIDR",
            "IP6-CIDR": "IP-CIDR6",
            "GEOIP": "GEOIP",
            "USER-AGENT": "USER-AGENT",
            "FINAL": "FINAL",
        ]
        let knownTypes: Set<String> = [
            "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
            "DOMAIN-WILDCARD", "DOMAIN-REGEX", "IP-CIDR",
            "IP-CIDR6", "GEOIP", "IP-ASN", "FINAL",
            "PROCESS-NAME", "USER-AGENT", "URL-REGEX",
            "DEST-PORT", "SRC-PORT", "IN-PORT", "SRC-IP",
            "PROTOCOL", "DEVICE-NAME", "MAC-ADDRESS",
            "SCRIPT", "RULE-SET", "DOMAIN-SET", "SUBNET",
            "HOSTNAME-TYPE", "CELLULAR-RADIO",
            "CELLULAR-CARRIER",
        ]
        var type = rawType.uppercased()
        if let mapped = qxTypes[type] {
            type = mapped
        } else if type == "MATCH" {
            type = "FINAL"
        } else if type == "SRC-IP-CIDR" {
            type = "SRC-IP"
        } else if !knownTypes.contains(type) {
            return .comment("未知规则类型 \(type)，未转换保留")
        }
        func policy(_ raw: String) -> String {
            switch raw.lowercased() {
            case "direct": return "DIRECT"
            case "proxy": return "PROXY"
            case "reject", "reject-drop",
                 "reject-tinygif":
                return raw.uppercased()
            default: return raw
            }
        }
        if type == "FINAL" {
            guard parts.count >= 2 else {
                return .comment("FINAL 缺少策略，未转换保留")
            }
            let options = Array(parts.dropFirst(2))
            if options.contains(where: {
                $0.lowercased() == "enabled=false"
            }) {
                return .comment("已禁用，未转换")
            }
            return .line(
                (["FINAL", policy(parts[1])] + options)
                    .joined(separator: ","))
        }
        guard parts.count >= 3 else {
            return .comment("规则字段不足，未转换保留")
        }
        var value = SurgeParser.unquote(parts[1])
        if type == "DOMAIN", value.contains("*") {
            type = "DOMAIN-WILDCARD"
        }
        if type == "GEOIP" {
            value = value.uppercased()
        }
        var options = Array(parts.dropFirst(3))
        if options.contains(where: {
            $0.lowercased() == "enabled=false"
        }) {
            return .comment("已禁用，未转换")
        }
        // IP/GEOIP 类补 no-resolve：QX/Loon 中这类
        // 规则只匹配已解析 IP，不为匹配域名额外
        // 触发 DNS 解析。
        if ["IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"]
            .contains(type),
           !options.contains(where: {
               $0.lowercased() == "no-resolve"
           }) {
            options.append("no-resolve")
        }
        let valueText = value.contains(",")
            ? "\"\(value)\"" : value
        return .line(
            ([type, valueText, policy(parts[2])] + options)
                .joined(separator: ","))
    }

    // MARK: MITM

    private static func convertMITM(
        _ line: String,
        emit: (String, String) -> Void,
        comment: (String, String?) -> Void
    ) {
        guard let eq = line.firstIndex(of: "=") else {
            comment(line, "未转换保留")
            return
        }
        let key = String(line[..<eq])
            .trimmingCharacters(in: .whitespaces)
            .lowercased()
        var value = String(line[line.index(after: eq)...])
            .trimmingCharacters(in: .whitespaces)
        switch key {
        case "hostname":
            for prefix in ["%APPEND%", "%INSERT%"]
            where value.uppercased().hasPrefix(prefix) {
                value = String(value.dropFirst(prefix.count))
                    .trimmingCharacters(in: .whitespaces)
            }
            guard !value.isEmpty else {
                comment(line, "未转换保留")
                return
            }
            // %APPEND%：模块合并时追加到基础配置
            // hostname，不覆盖用户已有列表。
            emit("MITM", "hostname = %APPEND% \(value)")
        case "skip_validating_cert",
             "skip-server-cert-verify":
            emit("MITM",
                 "skip-server-cert-verify = \(value)")
        case "tcp-connection", "h2", "enable",
             "client-source-address":
            emit("MITM", "\(key) = \(value)")
        default:
            // ca-* 等模块无权调整，其余未知键注释
            // 保留，不丢行也不假装生效。
            comment(line, "[MITM] \(key) 未转换保留")
        }
    }

    // MARK: 参数/名称工具

    private struct ParsedParams {
        var values: [String: String] = [:]
        var unknown: [String] = []
    }

    /// 解析 `k=v, k2=v2` 参数串（引号感知）；
    /// 无 = 的片段并回上一个值（argument 含
    /// 逗号未加引号时），无上文则记 unknown。
    private static func parseParams(
        _ text: String) -> ParsedParams {
        var params = ParsedParams()
        var lastKey: String?
        for part in SurgeParser
            .splitCSVRespectingQuotes(text) {
            if let eq = part.firstIndex(of: "=") {
                let key = String(part[..<eq])
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                let value = SurgeParser.unquote(
                    String(part[part.index(after: eq)...]))
                params.values[key] = value
                lastKey = key
            } else if let lastKey {
                params.values[lastKey] =
                    (params.values[lastKey] ?? "") + "," + part
            } else {
                params.unknown.append(part)
            }
        }
        return params
    }

    /// 把可映射的脚本参数追加到 parts；未知参数
    /// （img-url 等）注释保留，不塞进脚本行
    /// （未知 k=v 紧跟 script-path 会被解析器
    /// 并回路径值，污染脚本地址）。
    private static func appendScriptParams(
        _ params: ParsedParams,
        to parts: inout [String],
        comment: (String, String?) -> Void,
        line: String
    ) {
        let known = ["timeout", "argument",
                     "binary-body-mode", "max-body-size",
                     "max-size", "update-interval",
                     "script-update-interval", "debug",
                     "engine", "wake-system",
                     "full-header-mode"]
        for key in known {
            guard let value = params.values[key]
            else { continue }
            let rendered = value.contains(" ")
                ? "\"\(value)\"" : value
            parts.append("\(key)=\(rendered)")
        }
        let handled: Set<String> = Set(known).union([
            "tag", "enabled", "script-path",
            "requires-body"])
        let unknown = params.values.keys
            .filter { !handled.contains($0) }
            .sorted()
            + params.unknown
        if !unknown.isEmpty {
            comment(line,
                    "脚本参数 \(unknown.joined(separator: "/")) 未转换保留")
        }
    }

    /// 脚本名称：tag 优先，否则脚本文件名；
    /// 结构字符与空格换成 -（名称含空格/逗号
    /// 会让解析器误判旧式声明），重名加序号。
    private static func scriptName(
        tag: String?, path: String,
        usedNames: inout Set<String>) -> String {
        var base = tag?.trimmingCharacters(
            in: .whitespaces) ?? ""
        if base.isEmpty {
            let file = path.split(separator: "/")
                .last.map(String.init) ?? "Script"
            base = file.replacingOccurrences(
                of: ".js", with: "")
        }
        var sanitized = ""
        for ch in base {
            if ch == "," || ch == "=" || ch == "["
                || ch == "]" || ch == " " || ch == "\t" {
                sanitized.append("-")
            } else {
                sanitized.append(ch)
            }
        }
        while sanitized.hasPrefix("-") {
            sanitized.removeFirst()
        }
        if sanitized.isEmpty { sanitized = "Script" }
        var name = sanitized
        var suffix = 2
        while usedNames.contains(name) {
            name = "\(sanitized)-\(suffix)"
            suffix += 1
        }
        usedNames.insert(name)
        return name
    }

    /// Loon [Argument] 声明：
    /// name = input,"默认",tag=...,desc=...
    /// name = select,"a","b",tag=...
    /// name = switch,true,tag=...
    private static func parseArgumentDeclaration(
        _ line: String
    ) -> (name: String, fallback: String)? {
        guard let eq = line.firstIndex(of: "=") else {
            return nil
        }
        let name = String(line[..<eq])
            .trimmingCharacters(in: .whitespaces)
        guard !name.isEmpty,
              !name.contains(" "), !name.contains(",")
        else { return nil }
        let rest = String(line[line.index(after: eq)...])
        let parts = SurgeParser
            .splitCSVRespectingQuotes(rest)
        guard let first = parts.first else {
            return (name, "")
        }
        let kind = first.lowercased()
        if ["input", "select", "switch"].contains(kind) {
            if parts.count >= 2,
               !parts[1].lowercased().hasPrefix("tag="),
               !parts[1].lowercased().hasPrefix("desc=") {
                return (name, SurgeParser.unquote(parts[1]))
            }
            return (name, kind == "switch" ? "true" : "")
        }
        return (name, SurgeParser.unquote(first))
    }

    /// 含空格/引号的 token 双引号包裹（解析器
    /// 引号感知切分 + unquote 还原）。
    private static func quoteToken(_ value: String)
        -> String {
        guard value.contains(" ") || value.contains("\t")
            || value.contains("\"") || value.isEmpty
        else { return value }
        let escaped = value.replacingOccurrences(
            of: "\"", with: "\\\"")
        return "\"\(escaped)\""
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

// MARK: - 症状排查动态诊断
//
// 在静态目录之上结合当前状态给针对性结论：VPN 开关/
// 状态/最近错误、活动连接数、最近请求失败（按策略/
// DNS/REJECT 聚合）、运行日志错误、App 内存、配置
// 节点与问题数。纯函数（快照入、结论出），UI 只负责
// 采集快照；取不到的数据用 nil 表示「未知」，诊断
// 不把未知当异常、也不编造。

/// 当前状态快照（UI 采集；records/logErrors 已由
/// 调用方封顶，诊断内部再钳一层防大输入）。
public struct TroubleshootSnapshot: Equatable, Sendable {
    public var vpnOn: Bool
    public var vpnStatusText: String
    public var vpnLastError: String?
    /// 活动连接数；nil = 隧道无响应/未查询（未知）。
    public var activeConnections: Int?
    /// 最近请求记录（任意顺序，内部按时间取近窗）。
    public var recentRecords: [TrafficRecord]
    /// 最近运行日志错误/警告消息（最新在前）。
    public var recentLogErrors: [String]
    /// App 进程 phys_footprint（MB）；隧道占用未知
    /// 时只标注 App 口径，不冒充隧道内存。
    public var appMemoryMB: Double
    public var profileNodeCount: Int
    public var profileIssueCount: Int

    public init(vpnOn: Bool, vpnStatusText: String,
                vpnLastError: String? = nil,
                activeConnections: Int? = nil,
                recentRecords: [TrafficRecord] = [],
                recentLogErrors: [String] = [],
                appMemoryMB: Double = 0,
                profileNodeCount: Int = 0,
                profileIssueCount: Int = 0) {
        self.vpnOn = vpnOn
        self.vpnStatusText = vpnStatusText
        self.vpnLastError = vpnLastError
        self.activeConnections = activeConnections
        self.recentRecords = Array(
            recentRecords.prefix(200))
        self.recentLogErrors = Array(
            recentLogErrors.prefix(20).map {
                String($0.prefix(256))
            })
        self.appMemoryMB = appMemoryMB
        self.profileNodeCount = profileNodeCount
        self.profileIssueCount = profileIssueCount
    }
}

public struct TroubleshootFinding: Identifiable,
    Equatable, Sendable {
    public enum Severity: String, Sendable {
        case ok, info, warning, critical
    }
    public let id: String
    public let severity: Severity
    public let title: String
    public let detail: String
    /// 下一步去哪查（工具页内路径）。
    public let actionHint: String
    /// 关联的静态目录条目 id（排序/徽标用）。
    public let entryID: String?

    public init(id: String, severity: Severity,
                title: String, detail: String,
                actionHint: String,
                entryID: String? = nil) {
        self.id = id
        self.severity = severity
        self.title = title
        self.detail = detail
        self.actionHint = actionHint
        self.entryID = entryID
    }
}

public enum TroubleshootDiagnoser {
    /// 近窗：只看最近 15 分钟的请求记录判失败率，
    /// 旧失败不污染当前结论。
    public static let recentWindow: TimeInterval = 15 * 60

    public static func diagnose(
        _ snapshot: TroubleshootSnapshot,
        now: Date = Date()) -> [TroubleshootFinding] {
        var findings: [TroubleshootFinding] = []
        let recent = snapshot.recentRecords.filter {
            now.timeIntervalSince($0.time) <= recentWindow
                && $0.time <= now.addingTimeInterval(60)
        }
        let failures = recent.filter(\.failed)

        // 配置面：没节点开什么都连不上，先说清。
        if snapshot.profileNodeCount == 0 {
            findings.append(.init(
                id: "no-nodes", severity: .critical,
                title: "当前配置没有可用节点",
                detail: "配置里节点数为 0，开启 VPN 也"
                    + "没有出站可用。先导入订阅或添加节点。",
                actionHint: "配置页添加/导入节点",
                entryID: "no-connect"))
        } else if snapshot.profileIssueCount > 0 {
            findings.append(.init(
                id: "profile-issues", severity: .warning,
                title: "配置有 \(snapshot.profileIssueCount) 个问题",
                detail: "配置校验未通过的问题可能让部分"
                    + "规则/节点不生效，先修配置再排查网络。",
                actionHint: "配置页查看问题列表",
                entryID: "no-connect"))
        }

        // VPN 开关与连接状态。
        if !snapshot.vpnOn {
            if let error = snapshot.vpnLastError,
               !error.isEmpty {
                findings.append(.init(
                    id: "vpn-failed", severity: .critical,
                    title: "VPN 未连接，最近一次启动失败",
                    detail: error,
                    actionHint: "工具 → 日志本导出运行日志；"
                        + "工具 → 网络诊断",
                    entryID: "no-connect"))
            } else {
                findings.append(.init(
                    id: "vpn-off", severity: .info,
                    title: "VPN 当前未开启（\(snapshot.vpnStatusText)）",
                    detail: "先打开首页开关再排查；若开了"
                        + "立刻断开，回来这里看失败原因。",
                    actionHint: "首页打开连接开关",
                    entryID: "no-connect"))
            }
        } else if let active = snapshot.activeConnections {
            if active > 0 {
                findings.append(.init(
                    id: "vpn-active", severity: .ok,
                    title: "隧道在工作：\(active) 条活动连接",
                    detail: "VPN 已连接且有真实连接在跑，"
                        + "问题更可能在单个 App/节点/DNS。",
                    actionHint: "工具 → 最近请求看单条走向",
                    entryID: "one-app"))
            } else if recent.isEmpty {
                findings.append(.init(
                    id: "vpn-idle", severity: .warning,
                    title: "已连接但没有活动连接、最近也无请求",
                    detail: "打开一个网页/App 产生流量后"
                        + "再看；仍无请求说明流量没进隧道"
                        + "（系统代理/按需连接/配置未生效）。",
                    actionHint: "工具 → 实时统计看逐包速率；"
                        + "工具 → 网络诊断",
                    entryID: "no-connect"))
            } else {
                findings.append(.init(
                    id: "vpn-no-active", severity: .info,
                    title: "已连接，当前无活动连接",
                    detail: "最近 \(recent.count) 条请求已"
                        + "结束，空闲时无活动连接正常。",
                    actionHint: "工具 → 最近请求",
                    entryID: nil))
            }
        } else {
            findings.append(.init(
                id: "vpn-unknown-active", severity: .warning,
                title: "VPN 显示已开启，但隧道无响应",
                detail: "活动连接查询未得到隧道回复，"
                    + "扩展可能已停止或被系统回收。"
                    + "关开一次开关，仍无响应导出日志。",
                actionHint: "工具 → 日志本；关开连接开关",
                entryID: "no-connect"))
        }

        // 最近失败聚合：整体失败率 + 单策略集中。
        if failures.count >= 3, !recent.isEmpty {
            let rate = Double(failures.count)
                / Double(recent.count)
            if rate >= 0.5 {
                let topPolicy = mostCommon(
                    failures.map(\.policy))
                findings.append(.init(
                    id: "failure-rate",
                    severity: rate >= 0.8
                        ? .critical : .warning,
                    title: "最近请求失败率 "
                        + "\(Int(rate * 100))%"
                        + "（\(failures.count)/\(recent.count)）",
                    detail: topPolicy.map { policy in
                        "失败最集中在策略「\(policy)」"
                            + "（\(failures.filter { $0.policy == policy }.count) 条）"
                            + "，先换该组节点测速验证。"
                    } ?? "失败分散在多条策略，"
                        + "先查本地网络与 DNS。",
                    actionHint: "策略页测速换节点；"
                        + "工具 → 最近请求看失败原因",
                    entryID: "node-slow"))
            }
        } else if let latest = failures.max(by: {
            $0.time < $1.time
        }), snapshot.vpnOn {
            findings.append(.init(
                id: "latest-failure", severity: .info,
                title: "最近一次失败：\(latest.host)",
                detail: latest.failureReason
                    ?? "走 \(latest.policy) 失败"
                        + "（\(latest.rule)）",
                actionHint: "工具 → 最近请求点开该条",
                entryID: "one-app"))
        }

        // DNS 失败单独成条（端口 53 记录）。
        let dnsRecords = recent.filter { $0.port == 53 }
        let dnsFailures = dnsRecords.filter(\.failed)
        if dnsFailures.count >= 3 {
            findings.append(.init(
                id: "dns-failures", severity: .warning,
                title: "DNS 解析失败 \(dnsFailures.count) 次",
                detail: "最近 \(dnsRecords.count) 次解析"
                    + "里 \(dnsFailures.count) 次失败，"
                    + "网页打开慢/打不开多半在此。"
                    + "清缓存后仍失败换 DNS 服务器。",
                actionHint: "工具 → DNS 缓存清空；"
                    + "工具 → 零配置工具箱测 DNS",
                entryID: "dns"))
        }

        // REJECT 命中：某 App 不通常见原因。
        let rejects = recent.filter {
            $0.policy.uppercased().contains("REJECT")
                || ($0.outboundKind ?? "") == "reject"
        }
        if rejects.count >= 3 {
            findings.append(.init(
                id: "reject-hits", severity: .info,
                title: "最近 \(rejects.count) 条请求被规则拦截",
                detail: "如某个 App 不通而其他正常，"
                    + "多半命中广告/拦截规则；"
                    + "在最近请求里确认后加临时规则放行。",
                actionHint: "工具 → 最近请求；工具 → 临时规则",
                entryID: "one-app"))
        }

        // 日志错误：只报条数与最新一条，不堆全文。
        if let first = snapshot.recentLogErrors.first {
            findings.append(.init(
                id: "log-errors",
                severity: snapshot.recentLogErrors.count >= 5
                    ? .warning : .info,
                title: "运行日志最近有 "
                    + "\(snapshot.recentLogErrors.count) 条"
                    + "警告/错误",
                detail: "最新：\(first)",
                actionHint: "工具 → 日志本导出发给开发者",
                entryID: "no-connect"))
        }

        // 内存（App 口径，如实标注）。
        if snapshot.appMemoryMB > 40 {
            findings.append(.init(
                id: "memory-high", severity: .warning,
                title: String(
                    format: "App 内存 %.0fMB 偏高",
                    snapshot.appMemoryMB),
                detail: "这是 App 进程占用（非隧道）；"
                    + "隧道扩展上限约 50MB，"
                    + "若连接频繁被杀，关抓包/脚本后观察。",
                actionHint: "工具 → 实时统计关抓包；"
                    + "工具 → 日志本看内存日志",
                entryID: "battery"))
        }

        if findings.allSatisfy({ $0.severity == .ok
            || $0.severity == .info }) {
            findings.append(.init(
                id: "all-clear", severity: .ok,
                title: "未发现明显异常",
                detail: "当前状态面（开关/活动连接/最近"
                    + "失败/日志/内存）无针对性问题；"
                    + "按下方症状目录逐项查。",
                actionHint: "下方按症状查",
                entryID: nil))
        }

        // 严重在前；同级保持产生顺序（稳定排序）。
        let rank: [TroubleshootFinding.Severity: Int] = [
            .critical: 0, .warning: 1, .info: 2, .ok: 3,
        ]
        return findings.enumerated().sorted {
            let left = rank[$0.element.severity] ?? 9
            let right = rank[$1.element.severity] ?? 9
            return left != right
                ? left < right
                : $0.offset < $1.offset
        }.map(\.element)
    }

    /// 与当前状态最相关的目录条目 id（结论引用顺序，
    /// 去重），UI 据此把相关症状排前面并加徽标。
    public static func relevantEntryIDs(
        _ findings: [TroubleshootFinding]) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        for finding in findings {
            guard let id = finding.entryID,
                  !seen.contains(id) else { continue }
            seen.insert(id)
            result.append(id)
        }
        return result
    }

    private static func mostCommon(
        _ values: [String]) -> String? {
        var counts: [String: Int] = [:]
        for value in values where !value.isEmpty {
            counts[value, default: 0] += 1
        }
        return counts.max {
            $0.value != $1.value
                ? $0.value < $1.value
                : $0.key > $1.key
        }?.key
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
