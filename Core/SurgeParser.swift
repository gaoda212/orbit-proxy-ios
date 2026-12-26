import Foundation

/// Surge 风格配置解析器。
/// 支持段落：[General]、[Proxy]、[Proxy Group]、[Rule]、[Host]、[MITM]、
/// [URL Rewrite]、[Header Rewrite]、[Body Rewrite]、[Map Local]、
/// [Script]、[Panel]、[WireGuard <name>]、[Tailscale <name>]
/// （其它段落忽略并警告，
/// 见 docs/feature-matrix.md）。
/// 注释以 #、; 或 // 开头。解析不抛错，问题汇总到 issues。
public enum SurgeParser {

    public struct Result {
        public let profile: Profile
        public let issues: [ProfileIssue]
        public var hasErrors: Bool { issues.contains { $0.level == .error } }
    }

    /// 导入文本空白集：含全角空格/NBSP/BOM/零宽空格。
    /// 中文输入法粘贴的配置常带这些字符，普通 .whitespaces
    /// 在个别系统版本上不含零宽字符，段头/名称会识别失败。
    static let importWhitespace = CharacterSet.whitespaces
        .union(CharacterSet(charactersIn:
            "\u{3000}\u{00A0}\u{FEFF}\u{200B}"))

    /// 全角 ASCII 字母/数字/连字符/下划线与中文句号折叠为
    /// 半角（逐字 1:1，长度不变）：ｓｓ、８３８８、
    /// example。com 这类中文输入法产物可被结构解析识别。
    /// 只用于类型/主机/端口/参数名等结构 token，不动
    /// 密码与节点名正文。
    static func asciiFolded(_ text: String) -> String {
        var out = ""
        out.reserveCapacity(text.count)
        for scalar in text.unicodeScalars {
            let v = scalar.value
            let folded: UInt32?
            switch v {
            case 0xFF21...0xFF3A: folded = v - 0xFF21 + 0x41
            case 0xFF41...0xFF5A: folded = v - 0xFF41 + 0x61
            case 0xFF10...0xFF19: folded = v - 0xFF10 + 0x30
            case 0xFF0D: folded = 0x2D   // －
            case 0xFF3F: folded = 0x5F   // ＿
            case 0xFF0E, 0x3002: folded = 0x2E  // ．。
            default: folded = nil
            }
            if let folded, let scalar = UnicodeScalar(folded) {
                out.unicodeScalars.append(scalar)
            } else {
                out.unicodeScalars.append(scalar)
            }
        }
        return out
    }

    /// 策略名（节点/组）净化：导入的中文名常带半角逗号/
    /// 等号（如「香港,01」「香港=01」），原样写进配置后
    /// 在 [Proxy Group] 成员表与规则策略列会被切成两段，
    /// 引用全部失效。把结构字符换成视觉等价的全角形
    /// （，＝【】），剥零宽/控制字符与行首注释符，限长。
    /// 普通中文名原样保留。
    static func sanitizedPolicyName(_ raw: String) -> String {
        let unquoted = unquote(raw.trimmingCharacters(
            in: importWhitespace.union(.newlines)))
        var out = ""
        out.reserveCapacity(unquoted.count)
        for scalar in unquoted.unicodeScalars {
            let v = scalar.value
            if v == 0x200B || v == 0x200C || v == 0x200D
                || v == 0x2060 || v == 0xFEFF || v == 0x7F
                || (v < 0x20 && v != 0x09) {
                continue
            }
            switch scalar {
            case ",": out.append("，")
            case "=": out.append("＝")
            case "[": out.append("【")
            case "]": out.append("】")
            case "\n", "\r", "\t": out.append(" ")
            default: out.unicodeScalars.append(scalar)
            }
        }
        out = out.trimmingCharacters(
            in: importWhitespace.union(.newlines))
        // 行首 #/;// 会被当注释，行内「 #」「 ;」「 //」
        // 会被 stripComment 截断，换全角形保名。
        if out.hasPrefix("//") {
            out = "／／" + String(out.dropFirst(2))
        } else if out.hasPrefix("#") {
            out = "＃" + String(out.dropFirst())
        } else if out.hasPrefix(";") {
            out = "；" + String(out.dropFirst())
        }
        out = out.replacingOccurrences(of: " //", with: " ／／")
            .replacingOccurrences(of: " #", with: " ＃")
            .replacingOccurrences(of: " ;", with: " ；")
        if out.count > 128 {
            out = String(out.prefix(128)).trimmingCharacters(
                in: importWhitespace)
        }
        return out
    }

    /// 中文输入法结构标点归一（引号外）：，、＝：。
    /// 保守原则：整行没有半角逗号时全角逗号必是分隔符，
    /// 全转；混排时只转结构位置（已知类型之后、参数
    /// key= 之前、端口数字前后、规则策略列之前），
    /// 避免误伤密码/正则/已净化节点名里的全角逗号。
    /// 未知段与正则类段（URL/Header/Body Rewrite、
    /// Map Local）原文保留、不归一。
    static func normalizeFullwidthStructural(
        _ line: String, section: String) -> String {
        // 逗号归一只限结构列表段；Script/Panel/Host 的
        // 值内全角逗号是正文，不动。General/MITM 仅
        // 列表型键（dns-server/hostname 等）才归一，
        // 避免改掉 ca-passphrase 等单值里的全角逗号。
        let commaSections: Set<String> = [
            "proxy", "proxy group", "rule",
        ]
        let listKeys: Set<String> = [
            "dns-server", "encrypted-dns-server", "skip-proxy",
            "tun-excluded-routes", "tun-included-routes",
            "always-real-ip", "hostname", "hostname-disabled",
        ]
        let lineKey = line.split(separator: "=").first
            .map { asciiFolded(String($0))
                .trimmingCharacters(in: importWhitespace)
                .lowercased() } ?? ""
        let commaAllowed = commaSections.contains(section)
            || section.hasPrefix("ruleset ")
            || (["general", "mitm"].contains(section)
                && listKeys.contains(lineKey))
        let equalsSections: Set<String> = [
            "proxy", "proxy group", "general", "mitm", "host",
            "script", "panel", "keystore", "testing",
            "port forwarding", "ponte", "dhcp", "snell server",
            "mtproto",
        ]
        let isNamedSection = section.hasPrefix("wireguard ")
            || section.hasPrefix("tailscale ")
            || section.hasPrefix("ruleset ")
        guard commaSections.contains(section)
            || equalsSections.contains(section)
            || isNamedSection else { return line }
        let chars = Array(line)
        // 引号外掩码（与 splitCSV 同口径：仅值开头引号
        // 进入引号态，撇号不误吞）。
        var outside = [Bool](repeating: true, count: chars.count)
        var quote: Character?
        var escaped = false
        var lastNonSpace: Character?
        for i in chars.indices {
            let ch = chars[i]
            if escaped {
                outside[i] = false
                escaped = false
            } else if ch == "\\", quote != nil {
                outside[i] = false
                escaped = true
            } else if let q = quote {
                outside[i] = false
                if ch == q { quote = nil }
            } else if ch == "\"" || ch == "'" {
                if lastNonSpace == nil || lastNonSpace == "="
                    || lastNonSpace == "," || lastNonSpace == "(" {
                    quote = ch
                    outside[i] = false
                }
            }
            if ch != " " && ch != "\t" && ch != "\u{3000}" {
                lastNonSpace = ch
            }
        }
        func segment(before index: Int) -> String {
            var start = index
            while start > 0 {
                let prev = chars[start - 1]
                if outside[start - 1],
                   prev == "," || prev == "，" || prev == "、" {
                    break
                }
                start -= 1
            }
            return String(chars[start..<index])
                .trimmingCharacters(in: importWhitespace)
        }
        func segment(after index: Int) -> String {
            var end = index + 1
            while end < chars.count {
                let ch = chars[end]
                if outside[end],
                   ch == "," || ch == "，" || ch == "、" {
                    break
                }
                end += 1
            }
            return String(chars[(index + 1)..<end])
                .trimmingCharacters(in: importWhitespace)
        }
        func isKeyToken(_ text: String) -> Bool {
            let folded = asciiFolded(text)
            guard let first = folded.first,
                  first.isLetter || first == "_" else {
                return false
            }
            return folded.allSatisfy {
                $0.isLetter || $0.isNumber || $0 == "-"
                    || $0 == "_"
            } && folded.allSatisfy { $0.isASCII }
        }
        func isDigits(_ text: String) -> Bool {
            let folded = asciiFolded(text)
            return !folded.isEmpty
                && folded.allSatisfy { $0.isNumber && $0.isASCII }
        }
        let knownTypes: Set<String> = [
            "direct", "cellular", "reject", "reject-tinygif",
            "reject-dict", "reject-200", "reject-drop",
            "reject-no-drop", "http", "https", "socks5",
            "socks5-tls", "h2-connect", "ss", "ssr", "trojan",
            "vless", "vmess", "hysteria2", "hy2", "tuic",
            "tuic-v5", "snell", "anytls", "ssh", "masque",
            "naive", "shadowquic", "wireguard", "tailscale",
            "trusttunnel", "trust-tunnel", "select", "url-test",
            "fallback", "load-balance", "smart", "subnet",
            "ssid", "domain", "domain-suffix", "domain-keyword",
            "domain-wildcard", "domain-regex", "ip-cidr",
            "ip-cidr6", "geoip", "ip-asn", "final",
            "process-name", "user-agent", "url-regex",
            "dest-port", "src-port", "in-port", "src-ip",
            "protocol", "device-name", "mac-address", "script",
            "rule-set", "domain-set", "and", "or", "not",
        ]
        var result = chars
        let hasAsciiComma = chars.indices.contains {
            outside[$0] && chars[$0] == ","
        }
        let hasAsciiEquals = chars.indices.contains {
            outside[$0] && chars[$0] == "="
        }
        var convertedFirstEquals = false
        for i in chars.indices where outside[i] {
            switch chars[i] {
            case "＝" where equalsSections.contains(section)
                || isNamedSection:
                // 参数名后的 ＝ 必是结构符；整行无半角 =
                // 时第一个 ＝ 是名称/键分隔符。
                let before = segment(before: i)
                let keyPart = before.split(separator: "=")
                    .last.map(String.init) ?? before
                // 单值段（General/MITM/Host 等）已有半角
                // = 时，值内的 ＝ 是正文不动；多参数段
                // （Proxy/Group/Script/Panel）参数名后的
                // ＝ 才是结构符。
                let multiParamSection = [
                    "proxy", "proxy group", "script", "panel",
                ].contains(section) || isNamedSection
                if (isKeyToken(keyPart.trimmingCharacters(
                        in: importWhitespace))
                    && (multiParamSection || !hasAsciiEquals))
                    || (!hasAsciiEquals && !convertedFirstEquals) {
                    result[i] = "="
                    convertedFirstEquals = true
                }
            case "，", "、" where commaAllowed:
                if !hasAsciiComma {
                    result[i] = ","
                    break
                }
                let before = segment(before: i)
                let after = segment(after: i)
                let beforeFolded = asciiFolded(before)
                    .lowercased()
                // 名称 = 类型，…：before 含 = 时取其后部分。
                let beforeTail = beforeFolded
                    .split(separator: "=").last
                    .map(String.init)?
                    .trimmingCharacters(in: importWhitespace)
                    ?? beforeFolded
                let afterKey = after.split(
                    whereSeparator: { $0 == "=" || $0 == "＝" })
                    .first.map(String.init)?
                    .trimmingCharacters(in: importWhitespace)
                    ?? after
                let afterHasEquals = after.contains("=")
                    || after.contains("＝")
                let asciiCommasBefore = chars[..<i].indices
                    .filter { outside[$0] && chars[$0] == "," }
                    .count
                if knownTypes.contains(beforeTail)
                    || (afterHasEquals && isKeyToken(afterKey))
                    || isDigits(after)
                    || isDigits(beforeTail)
                    || ["direct", "reject", "cellular"]
                        .contains(asciiFolded(after).lowercased())
                    || (section == "rule"
                        && asciiCommasBefore == 1) {
                    result[i] = ","
                }
            case "：" where section == "proxy":
                // host：端口（全角冒号后紧跟数字）才转，
                // ws-headers=Host：x 等值内冒号不动。
                let after = segment(after: i)
                let portPart = after.split(separator: "=")
                    .first.map(String.init) ?? after
                if isDigits(portPart.trimmingCharacters(
                    in: importWhitespace)) {
                    result[i] = ":"
                }
            default:
                break
            }
        }
        return String(result)
    }

    public static func parse(_ text: String) -> Result {
        var profile = Profile()
        var issues: [ProfileIssue] = []
        var section = ""

        // 剥 UTF-8 BOM/零宽字符，否则首行段头不被识别、
        // 整段丢失（中文渠道转发的配置常带这些字符）。
        var text = text
        while let first = text.unicodeScalars.first,
              [0xFEFF, 0x200B, 0x200C, 0x200D, 0x2060]
                .contains(first.value) {
            text.removeFirst()
        }
        // 重名检查用 Set：大订阅（上万节点）时逐行线性
        // contains 是 O(n^2)，导入会长时间卡死/发热。
        var seenProxyNames = Set<String>()
        var seenGroupNames = Set<String>()
        let lines = text.components(separatedBy: .newlines)
        for (idx, rawLine) in lines.enumerated() {
            let lineNo = idx + 1
            guard let applicable = RequirementExpression
                .applying(to: rawLine) else { continue }
            var line = stripComment(applicable)
                .trimmingCharacters(in: importWhitespace)
            // [JQ Library <path>] 段内为 jq 源码原文：
            // 不剥注释/不归一（jq 的 // 替代、; 分隔、
            // # 注释都会被配置注释规则截断），整行
            // 原样存入 unknownSections 供 JQEngine
            // import/include 解析。仅段头行（[...] 独占
            // 一行）仍按段头处理——库源码避免独占一行
            // 的 [...] 表达式。
            if section.hasPrefix("jq library:") {
                let isHeader = (line.hasPrefix("[")
                    && line.hasSuffix("]"))
                    || ((line.hasPrefix("【")
                            || line.hasPrefix("［"))
                        && (line.hasSuffix("】")
                            || line.hasSuffix("］")))
                if !isHeader {
                    let key = String(section.dropFirst(
                        "jq library:".count))
                    profile.unknownSections[key, default: []]
                        .append(rawLine)
                    continue
                }
            }
            if line.isEmpty { continue }
            // 全角段头【Proxy】/［Proxy］（中文输入法）。
            if (line.hasPrefix("【") || line.hasPrefix("［"))
                && (line.hasSuffix("】") || line.hasSuffix("］")) {
                line = "[" + String(line.dropFirst().dropLast()) + "]"
            }

            if line.hasPrefix("[") && line.hasSuffix("]") {
                var rawSection = String(line.dropFirst().dropLast())
                    .replacingOccurrences(of: "\u{3000}", with: " ")
                    .trimmingCharacters(in: importWhitespace)
                // 全角段名［Ｐｒｏｘｙ］折叠；具名段只折叠
                // 关键字、保留段名原文（与 section-name
                // 引用保持一致）。
                let foldedSection = asciiFolded(rawSection)
                let foldedLower = foldedSection.lowercased()
                let knownSections: Set<String> = [
                    "general", "proxy", "proxy group", "rule",
                    "mitm", "url rewrite", "header rewrite",
                    "script", "host", "map local", "body rewrite",
                    "panel", "ip rewrite", "keystore",
                    "ssid setting", "testing", "port forwarding",
                    "ponte", "dhcp", "snell server", "mtproto",
                    "dns server", "dns rule",
                ]
                if knownSections.contains(foldedLower) {
                    rawSection = foldedSection
                } else {
                    for keyword in ["WireGuard", "Tailscale",
                                    "Ruleset", "JQ Library"]
                    where foldedLower.hasPrefix(
                        keyword.lowercased() + " ") {
                        rawSection = keyword + " " + String(
                            rawSection.dropFirst(
                                keyword.count + 1))
                            .trimmingCharacters(
                                in: importWhitespace)
                        break
                    }
                }
                section = rawSection.lowercased()
                if section.hasPrefix("wireguard ")
                    || section.hasPrefix("tailscale ") {
                    // [WireGuard <name>] / [Tailscale <name>]：
                    // 段名大小写敏感保留。
                    let isTailscale = section.hasPrefix("tailscale ")
                    let prefix = isTailscale
                        ? "tailscale " : "wireguard "
                    let label = isTailscale
                        ? "Tailscale" : "WireGuard"
                    let name = String(
                        rawSection.dropFirst(prefix.count))
                        .trimmingCharacters(in: .whitespaces)
                    let duplicate = isTailscale
                        ? profile.tailscaleSections.contains(
                            where: { $0.name == name })
                        : profile.wireguardSections.contains(
                            where: { $0.name == name })
                    if name.isEmpty {
                        issues.append(.init(level: .error, line: lineNo,
                                            message: "[\(label)] 段缺少名称"))
                        section = ""
                    } else if duplicate {
                        issues.append(.init(level: .error, line: lineNo,
                                            message: "\(label) 段重复：\(name)"))
                        section = prefix + name
                    } else {
                        if isTailscale {
                            profile.tailscaleSections.append(
                                TailscaleSection(name: name))
                        } else {
                            profile.wireguardSections.append(
                                WireGuardSection(name: name))
                        }
                        section = prefix + name
                    }
                } else if section.hasPrefix("ruleset ") {
                    let name = String(rawSection.dropFirst(
                        "ruleset ".count))
                        .trimmingCharacters(in: .whitespaces)
                    if name.isEmpty {
                        issues.append(.init(level: .error, line: lineNo,
                                            message: "[Ruleset] 段缺少名称"))
                        section = ""
                    } else {
                        if profile.rulesetSections[name] == nil {
                            profile.rulesetSections[name] = []
                        }
                        section = "ruleset " + name
                    }
                } else if section.hasPrefix("jq library ") {
                    // [JQ Library <path>]：内嵌 jq 库段，
                    // 原文行存 unknownSections（见上方
                    // 行处理），JQEngine.libraryModules
                    // 按段名提取。path 大小写保留。
                    let name = String(rawSection.dropFirst(
                        "jq library ".count))
                        .trimmingCharacters(in: .whitespaces)
                    if name.isEmpty {
                        issues.append(.init(level: .error, line: lineNo,
                                            message: "[JQ Library] 段缺少路径名"))
                        section = ""
                    } else {
                        let key = "JQ Library " + name
                        if profile.unknownSections[key] == nil {
                            profile.unknownSections[key] = []
                        } else {
                            // 同名库段按出现顺序拼接为一个
                            // 库（等价单文件，后定义胜出）：
                            // 明确警告，避免模块合并时同名
                            // 函数被静默覆盖。
                            issues.append(.init(
                                level: .warning, line: lineNo,
                                message: "[JQ Library \(name)] "
                                    + "段重复，已按出现顺序合并"
                                    + "（同名同元数后定义胜出）"))
                        }
                        section = "jq library:" + key
                    }
                } else if !["general", "proxy", "proxy group", "rule", "mitm", "url rewrite",
                         "header rewrite", "script", "host", "map local",
                         "body rewrite", "panel", "ip rewrite", "keystore",
                         "ssid setting", "testing", "port forwarding",
                         "ponte", "dhcp", "snell server", "mtproto",
                         "dns server", "dns rule"].contains(section) {
                    if profile.unknownSections[rawSection] == nil {
                        profile.unknownSections[rawSection] = []
                    }
                    section = "unknown:" + rawSection
                }
                continue
            }
            // 中文输入法全角结构标点归一（保守，见函数注释）。
            line = normalizeFullwidthStructural(line, section: section)

            switch section {
            case "general":
                if let eq = line.firstIndex(of: "=") {
                    let k = asciiFolded(line[..<eq]
                        .trimmingCharacters(in: importWhitespace))
                        .lowercased()
                    profile.general[k] = unquote(String(
                        line[line.index(after: eq)...]))
                } else {
                    issues.append(.init(level: .warning, line: lineNo, message: "General 行缺少 = ：\(line)"))
                }
            case "proxy":
                if let node = parseProxy(line, lineNo: lineNo, issues: &issues) {
                    // 手册：重定义 DIRECT 静默忽略；重定义
                    // 其它内置策略名是配置错误，跳过该行。
                    let upperName = node.name.uppercased()
                    if upperName == "DIRECT" {
                        // silently ignored
                    } else if ["CELLULAR", "CELLULAR-ONLY",
                               "HYBRID", "NO-HYBRID", "REJECT",
                               "REJECT-DROP", "REJECT-NO-DROP",
                               "REJECT-TINYGIF"].contains(upperName) {
                        issues.append(.init(
                            level: .error, line: lineNo,
                            message: "节点名 \(node.name) 是内置策略名，不能重定义"))
                    } else if !seenProxyNames.insert(node.name).inserted {
                        issues.append(.init(level: .error, line: lineNo, message: "代理名重复：\(node.name)"))
                    } else { profile.proxies.append(node) }
                }
            case "proxy group":
                if let g = parseGroup(line, lineNo: lineNo, issues: &issues) {
                    if !seenGroupNames.insert(g.name).inserted {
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
            case "host":
                if let r = parseHost(line, lineNo: lineNo, issues: &issues) {
                    profile.hosts.append(r)
                }
            case "map local":
                if let r = parseMapLocal(line, lineNo: lineNo, issues: &issues) {
                    profile.mapLocals.append(r)
                }
            case "body rewrite":
                if let r = parseBodyRewrite(line, lineNo: lineNo, issues: &issues) {
                    profile.bodyRewrites.append(r)
                }
            case "panel":
                if let r = parsePanel(line, lineNo: lineNo, issues: &issues) {
                    profile.panels.append(r)
                }
            case "ip rewrite":
                // 形如 1.2.3.4 = 5.6.7.8 或 1.2.3.4 -> 5.6.7.8
                let parts = line.contains("->")
                    ? line.components(separatedBy: "->")
                    : line.components(separatedBy: "=")
                if parts.count == 2 {
                    let lhs = parts[0].trimmingCharacters(
                        in: .whitespaces)
                    let rhs = parts[1].trimmingCharacters(
                        in: .whitespaces)
                    let action = IPRewriteRule.Action(
                        rawValue: rhs.lowercased()) ?? .rewrite
                    profile.ipRewrites.append(IPRewriteRule(
                        from: lhs, to: rhs, action: action))
                } else {
                    issues.append(.init(level: .warning, line: lineNo,
                        message: "IP Rewrite 行无法解析：\(line)"))
                }
            case "keystore":
                if let eq = line.firstIndex(of: "=") {
                    let k = line[..<eq].trimmingCharacters(in: .whitespaces)
                    let v = line[line.index(after: eq)...]
                        .trimmingCharacters(in: .whitespaces)
                    profile.keystore[k] = v
                }
            case "ssid setting":
                // 手册形：SSID:MyHome suspend=true /
                // SSID:MyHome dns-server=8.8.8.8,encrypted-dns-server=off
                // （表达式与参数以空白分隔，SSID 名可含空格时
                // 以最后一个空白后的参数串为准需引号——此处按
                // 首个「空白+已知参数名=」切分）。
                // 旧形：MyHome = suspend=true / MyHome = DIRECT。
                if let parsed = Self.parseSSIDSettingLine(line) {
                    profile.ssidSettings[parsed.key] = parsed.value
                } else {
                    issues.append(.init(
                        level: .warning, line: lineNo,
                        message: "SSID Setting 行无法解析：\(line)"))
                }
            case let sec where sec.hasPrefix("wireguard "):
                parseWireGuardSectionLine(
                    line, sectionName: String(sec.dropFirst("wireguard ".count)),
                    lineNo: lineNo, profile: &profile, issues: &issues)
            case let sec where sec.hasPrefix("tailscale "):
                parseTailscaleSectionLine(
                    line, sectionName: String(sec.dropFirst("tailscale ".count)),
                    lineNo: lineNo, profile: &profile, issues: &issues)
            case let sec where sec.hasPrefix("ruleset "):
                let name = String(sec.dropFirst("ruleset ".count))
                if let r = parseSubruleLine(line, lineNo: lineNo,
                                           issues: &issues) {
                    profile.rulesetSections[name, default: []].append(r)
                }
            case "testing":
                if let eq = line.firstIndex(of: "=") {
                    let k = line[..<eq]
                        .trimmingCharacters(in: .whitespaces).lowercased()
                    profile.testing[k] = unquote(String(
                        line[line.index(after: eq)...]))
                }
            case "port forwarding":
                if let rule = parsePortForwarding(line) {
                    profile.portForwardings.append(rule)
                } else {
                    issues.append(.init(level: .warning, line: lineNo,
                        message: "Port Forwarding 行无法解析：\(line)"))
                }
            case "ponte", "dhcp", "snell server", "mtproto":
                if let eq = line.firstIndex(of: "=") {
                    let k = line[..<eq]
                        .trimmingCharacters(in: .whitespaces).lowercased()
                    profile.serverSections[section, default: [:]][k] =
                        unquote(String(line[line.index(after: eq)...]))
                } else {
                    profile.serverSections[section, default: [:]][line] = ""
                }
            case "dns server", "dns rule":
                profile.unknownSections[
                    section == "dns server" ? "DNS Server" : "DNS Rule",
                    default: []].append(line)
            case let sec where sec.hasPrefix("unknown:"):
                profile.unknownSections[
                    String(sec.dropFirst("unknown:".count)),
                    default: []].append(line)
            default:
                issues.append(.init(level: .warning, line: lineNo, message: "段落外或未知段落的行已忽略：\(line)"))
            }
        }
        normalizeGeneral(profile: &profile, issues: &issues)
        mergeWireGuardSections(profile: &profile, issues: &issues)
        mergeTailscaleSections(profile: &profile, issues: &issues)
        repairStructuralNames(profile: &profile, issues: &issues)
        issues += validate(profile)
        // 问题列表上限：整份损坏/超大配置逐行报错可达
        // 数万条，界面渲染与内存都会爆；保留前 500 条
        // 并汇总省略数（省略中含错误时汇总仍为错误，
        // 不让 hasErrors 被截断掩盖）。
        if issues.count > 500 {
            let omitted = Array(issues.dropFirst(500))
            issues = Array(issues.prefix(500))
            issues.append(.init(
                level: omitted.contains { $0.level == .error }
                    ? .error : .warning,
                line: 0,
                message: "其余 \(omitted.count) 条解析问题已省略"
                    + "（配置行数过多或损坏范围过大）"))
        }
        return Result(profile: profile, issues: issues)
    }

    // MARK: - 各段解析

    /// 例：HK = socks5, example.com, 1080, username=u, password=p
    ///     JP = http, example.com, 8080
    ///     DIRECT2 = direct
    /// [General] 旧键归一（手册 legacy 语义）：
    /// doh-server -> encrypted-dns-server、doh-follow-outbound-mode
    /// -> encrypted-dns-follow-outbound-mode、doh-skip-cert-
    /// verification -> encrypted-dns-skip-cert-verification、
    /// geoip-maxmind-url -> geoip-db-url；dns-server 里的加密
    /// DNS URL 自动移入 encrypted-dns-server。
    static func normalizeGeneral(profile: inout Profile,
                                 issues: inout [ProfileIssue]) {
        let legacy = [
            "doh-server": "encrypted-dns-server",
            "doh-follow-outbound-mode":
                "encrypted-dns-follow-outbound-mode",
            "doh-skip-cert-verification":
                "encrypted-dns-skip-cert-verification",
            "geoip-maxmind-url": "geoip-db-url",
        ]
        for (old, new) in legacy {
            if let value = profile.general[old] {
                if profile.general[new] == nil {
                    profile.general[new] = value
                }
                profile.general.removeValue(forKey: old)
            }
        }
        // udp-priority（手册：布尔，默认 true，游戏模式）：
        // 归一为 true/false；非法值警告并删除，回到默认开，
        // 不让拼写错误静默改变调度行为。缺省不写键。
        if let raw = profile.general["udp-priority"] {
            switch raw.trimmingCharacters(in: .whitespaces)
                .lowercased() {
            case "true", "1", "yes", "on":
                profile.general["udp-priority"] = "true"
            case "false", "0", "no", "off":
                profile.general["udp-priority"] = "false"
            default:
                profile.general.removeValue(forKey: "udp-priority")
                issues.append(.init(
                    level: .warning, line: 0,
                    message: "udp-priority 值非法「\(raw)」，已忽略"
                        + "（默认 true，高负载时优先处理 UDP）"))
            }
        }
        if let raw = profile.general["dns-server"] {
            var plain: [String] = []
            var encrypted: [String] = []
            for item in raw.split(separator: ",") {
                let token = item.trimmingCharacters(in: .whitespaces)
                if token.isEmpty { continue }
                let lower = token.lowercased()
                if lower.hasPrefix("https://") || lower.hasPrefix("h3://")
                    || lower.hasPrefix("tls://")
                    || lower.hasPrefix("quic://")
                    || lower.hasPrefix("tcp://") {
                    encrypted.append(token)
                } else {
                    plain.append(token)
                }
            }
            if !encrypted.isEmpty {
                if plain.isEmpty {
                    profile.general.removeValue(forKey: "dns-server")
                } else {
                    profile.general["dns-server"] =
                        plain.joined(separator: ", ")
                }
                let existing = profile.general["encrypted-dns-server"]
                profile.general["encrypted-dns-server"] =
                    ([existing].compactMap { $0 } + encrypted)
                    .joined(separator: ", ")
            }
        }
    }

    /// [SSID Setting] 行：手册形 `SSID:MyHome suspend=true` /
    /// `TYPE:CELLULAR dns-server=1.1.1.1`，旧形 `MyHome = suspend=true`。
    /// 返回 (匹配键, 参数串)；参数串原样保存供 ssidSettingParameters 解析。
    static func parseSSIDSettingLine(_ line: String)
        -> (key: String, value: String)? {
        let knownParams = ["suspend", "dns-server",
                           "encrypted-dns-server", "policy",
                           "hijack-dns", "always-real-ip"]
        // 旧形：key = value（等号前无空白参数串特征时优先）
        if let eq = line.firstIndex(of: "=") {
            let lhs = line[..<eq].trimmingCharacters(in: .whitespaces)
            let lhsLower = lhs.lowercased()
            let isParam = knownParams.contains {
                lhsLower == $0 || lhsLower.hasSuffix(" " + $0)
            }
            if !isParam, !lhs.isEmpty {
                let value = line[line.index(after: eq)...]
                    .trimmingCharacters(in: .whitespaces)
                return (lhs, value)
            }
        }
        // 手册形：以首个「空白+已知参数名=」切分键与参数串。
        var searchStart = line.startIndex
        while let space = line[searchStart...].firstIndex(of: " ") {
            let rest = line[line.index(after: space)...]
            let restLower = rest.lowercased()
            if knownParams.contains(where: { restLower.hasPrefix($0 + "=") }) {
                let key = line[..<space]
                    .trimmingCharacters(in: .whitespaces)
                guard !key.isEmpty else { return nil }
                return (key, String(rest)
                    .trimmingCharacters(in: .whitespaces))
            }
            searchStart = line.index(after: space)
        }
        return nil
    }

    /// DOMAIN / DOMAIN-SUFFIX 值归一：小写、去尾点；
    /// DOMAIN-SUFFIX 另去前导点与 +. / *. 前缀
    /// （.example.com 与 example.com 同义，否则后缀
    /// 匹配要求 "..example.com" 永不命中）。
    static func normalizedDomainRuleValue(
        type: String, value: String) -> String {
        guard type == "DOMAIN" || type == "DOMAIN-SUFFIX"
        else { return value }
        var v = value.trimmingCharacters(in: .whitespaces)
            .lowercased()
        if type == "DOMAIN-SUFFIX" {
            for prefix in ["+.", "*.", "."] where v.hasPrefix(prefix) {
                v = String(v.dropFirst(prefix.count))
                break
            }
        }
        while v.hasSuffix(".") { v.removeLast() }
        return v
    }

    /// 规则集子规则行（[Ruleset] 段语义）：TYPE,value[,params]，
    /// 无 policy。FINAL / pre-matching 不允许（手册）。
    static func parseSubruleLine(_ line: String, lineNo: Int,
                                 issues: inout [ProfileIssue]) -> Rule? {
        let parts = splitCSVRespectingQuotes(line)
        guard let first = parts.first else { return nil }
        let type = first.uppercased()
        if type == "FINAL" {
            issues.append(.init(level: .warning, line: lineNo,
                message: "规则集内不允许 FINAL，已跳过"))
            return nil
        }
        if ["AND", "OR", "NOT"].contains(type) {
            // 远程规则集逻辑行可能带策略列
            // （AND,((...)),Proxy）：先按原行解析并剥离
            // 策略；无策略列时补 DIRECT 占位再剥离。
            // 两次尝试只保留成功一次的 issues，避免误报。
            var attemptIssues: [ProfileIssue] = []
            let parsed = parseLogicalRule(
                line, type: type, lineNo: lineNo,
                issues: &attemptIssues)
                ?? parseLogicalRule(
                    line + ",DIRECT", type: type,
                    lineNo: lineNo, issues: &attemptIssues)
            if let rule = parsed {
                return Rule(type: rule.type, value: rule.value,
                            policy: "", raw: line,
                            options: rule.options,
                            subrules: rule.subrules)
            }
            issues += attemptIssues
            return nil
        }
        guard parts.count >= 2 else {
            issues.append(.init(level: .warning, line: lineNo,
                message: "规则集行格式应为 类型,值：\(line)"))
            return nil
        }
        var options: [String: String] = [:]
        for p in parts.dropFirst(2) {
            if let eq = p.firstIndex(of: "=") {
                options[p[..<eq].lowercased()] =
                    String(p[p.index(after: eq)...])
            } else if p.lowercased() == "pre-matching" {
                issues.append(.init(level: .warning, line: lineNo,
                    message: "规则集内不允许 pre-matching，已忽略该参数"))
            } else {
                options[p.lowercased()] = "true"
            }
        }
        return Rule(type: type,
                    value: normalizedDomainRuleValue(
                        type: type, value: unquote(parts[1])),
                    policy: "", raw: line, options: options)
    }

    /// [Port Forwarding] 行：`name = listen:port, target:port`
    /// 或 `listen:port = target:port`，可带 policy。
    static func parsePortForwarding(_ line: String)
        -> PortForwardingRule? {
        func hostPort(_ text: String) -> (String, Int)? {
            let t = text.trimmingCharacters(in: .whitespaces)
            guard let colon = t.lastIndex(of: ":"),
                  let port = Int(t[t.index(after: colon)...]),
                  (1...65535).contains(port) else { return nil }
            let host = String(t[..<colon])
            return (host.isEmpty ? "0.0.0.0" : host, port)
        }
        guard let eq = line.firstIndex(of: "=") else { return nil }
        let lhs = String(line[..<eq])
            .trimmingCharacters(in: .whitespaces)
        let rhs = String(line[line.index(after: eq)...])
        let parts = splitCSVRespectingQuotes(rhs)
        if parts.count >= 2, let listen = hostPort(parts[0]),
           let target = hostPort(parts[1]) {
            var policy: String?
            for part in parts.dropFirst(2) {
                if part.lowercased().hasPrefix("policy=") {
                    policy = String(part.dropFirst(7))
                } else if !part.contains("=") {
                    policy = part
                }
            }
            return PortForwardingRule(
                raw: line, listenHost: listen.0,
                listenPort: listen.1, targetHost: target.0,
                targetPort: target.1, policy: policy)
        }
        if let listen = hostPort(lhs), let target = hostPort(rhs) {
            return PortForwardingRule(
                raw: line, listenHost: listen.0,
                listenPort: listen.1, targetHost: target.0,
                targetPort: target.1)
        }
        return nil
    }

    static func parseProxy(_ line: String, lineNo: Int, issues: inout [ProfileIssue]) -> ProxyNode? {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo, message: "Proxy 行缺少 = ：\(line)")); return nil
        }
        // 名称可带引号（部分导出器）与全角空格；逗号/等号
        // 名先原样保留，引用修复在 repairStructuralNames。
        let name = unquote(line[..<eq]
            .trimmingCharacters(in: importWhitespace))
        guard !name.isEmpty else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Proxy 缺少名称：\(line)"))
            return nil
        }
        // 参数值可含逗号（trusttunnel addresses、ws-headers
        // 等引号包裹，surgeLine 回写亦加引号），统一引号
        // 感知切分；无引号行与原切分等价。
        let parts = splitCSVRespectingQuotes(
            String(line[line.index(after: eq)...]))
        let isTrustTunnel = ["trusttunnel", "trust-tunnel"]
            .contains(asciiFolded(parts.first ?? "").lowercased())
        guard let typeStr = parts.first.map({
            asciiFolded($0).lowercased()
        }) else {
            issues.append(.init(level: .error, line: lineNo, message: "Proxy 缺少类型：\(line)")); return nil
        }
        switch typeStr {
        case "direct", "cellular":
            var options: [String: String] = [:]
            for part in parts.dropFirst() {
                if let eq = part.firstIndex(of: "=") {
                    options[part[..<eq].lowercased()] =
                        unquote(String(part[part.index(after: eq)...]))
                }
            }
            if typeStr == "cellular", options["interface"] == nil {
                options["interface"] = "cellular"
            }
            return ProxyNode(name: name, kind: .direct,
                             options: options)
        case "reject", "reject-tinygif", "reject-dict", "reject-200",
             "reject-drop", "reject-no-drop":
            // 兼容旧回写形 reject, reject-variant=reject-drop。
            var variant = typeStr
            for part in parts.dropFirst() {
                let piece = part.trimmingCharacters(in: .whitespaces)
                if piece.lowercased().hasPrefix("reject-variant=") {
                    let raw = unquote(String(
                        piece.dropFirst("reject-variant=".count)))
                        .lowercased()
                    if RejectVariant(rawValue: raw) != nil {
                        variant = raw
                    }
                }
            }
            return ProxyNode(name: name, kind: .reject,
                             options: ["reject-variant": variant])
        case "wireguard":
            return parseWireGuardProxy(name: name, line: line,
                                       lineNo: lineNo, issues: &issues)
        case "tailscale":
            return parseTailscaleProxy(name: name, line: line,
                                       lineNo: lineNo, issues: &issues)
        case "http", "https", "socks5", "socks5-tls", "h2-connect",
             "ss", "ssr", "trojan", "vless", "vmess",
             "hysteria2", "hy2", "tuic", "tuic-v5", "snell",
             "anytls", "ssh", "masque", "naive", "shadowquic",
             "trusttunnel", "trust-tunnel":
            // host/端口容忍全角（example。com、８３８８）与
            // host:port 合并写法（中文渠道常见
            // ss，example.com：8388，…，全角冒号已归一）。
            var hostPortParts = parts
            if parts.count >= 2,
               parts.count < 3
                || Int(asciiFolded(parts[2])) == nil {
                let combined = asciiFolded(unquote(parts[1]))
                if let colon = combined.lastIndex(of: ":"),
                   !combined[..<colon].contains(":")
                    || combined.hasPrefix("["),
                   let combinedPort = Int(
                       combined[combined.index(after: colon)...]),
                   (1...65535).contains(combinedPort) {
                    var hostPart = String(combined[..<colon])
                    if hostPart.hasPrefix("["),
                       hostPart.hasSuffix("]") {
                        hostPart = String(
                            hostPart.dropFirst().dropLast())
                    }
                    hostPortParts = [parts[0], hostPart,
                                     String(combinedPort)]
                        + Array(parts.dropFirst(2))
                }
            }
            guard hostPortParts.count >= 3,
                  !hostPortParts[1].trimmingCharacters(
                      in: importWhitespace).isEmpty,
                  let port = Int(asciiFolded(
                      hostPortParts[2].trimmingCharacters(
                          in: importWhitespace))),
                  (1...65535).contains(port) else {
                issues.append(.init(level: .error, line: lineNo, message: "\(name) 需要 host, port：\(line)")); return nil
            }
            let host = asciiFolded(unquote(hostPortParts[1]
                .trimmingCharacters(in: importWhitespace)))
            var user: String?, pass: String?
            var options: [String: String] = [:]
            var rest = Array(hostPortParts.dropFirst(3))
            if ["http", "https", "socks5", "socks5-tls"]
                .contains(typeStr) {
                if let first = rest.first, !first.contains("=") {
                    user = unquote(first); rest.removeFirst()
                    if let second = rest.first, !second.contains("=") {
                        pass = unquote(second); rest.removeFirst()
                    }
                }
            }
            for p in rest {
                // 参数名容忍全角字母（ｕｓｅｒｎａｍｅ=）：
                // 折叠与原文逐字等长，dropFirst 计数不变。
                let foldedLower = asciiFolded(p).lowercased()
                if foldedLower.hasPrefix("username=") { user = unquote(String(p.dropFirst("username=".count))) }
                else if foldedLower.hasPrefix("password=") { pass = unquote(String(p.dropFirst("password=".count))) }
                else if let eq = p.firstIndex(of: "=") {
                    // 协议专有参数原样保留：encrypt-method / sni / uuid / ws-path / ws-headers /
                    // tls / skip-cert-verify / flow / udp-relay 等，键名统一小写。
                    let k = asciiFolded(p[..<eq]
                        .trimmingCharacters(in: importWhitespace))
                        .lowercased()
                    let v = String(p[p.index(after: eq)...])
                    options[k] = unquote(v)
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
            if typeStr == "hysteria2" || typeStr == "hy2" {
                if pass == nil { pass = options["password"] }
                if pass == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) hysteria2 缺少 password")); return nil
                }
            }
            if typeStr == "tuic" || typeStr == "tuic-v5" {
                if options["uuid"] == nil { options["uuid"] = user }
                if options["uuid"] == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) tuic 缺少 uuid")); return nil
                }
                if pass == nil { pass = options["password"] }
                if pass == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) tuic 缺少 password")); return nil
                }
            }
            if typeStr == "vless" || typeStr == "vmess" {
                // Surge 写法 uuid=...；也兼容 username= 放 UUID
                // （vmess 的 Surge 写法即 username=<uuid>）。
                if options["uuid"] == nil { options["uuid"] = user }
                if options["uuid"] == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) \(typeStr) 缺少 uuid")); return nil
                }
            }
            if typeStr == "snell" {
                // psk 可为 psk= 或第 4 位置参数（旧式）；存 options。
                if options["psk"] == nil {
                    // 位置参数形态在 parts 里表现为无 = 的裸值，
                    // 上面已存为 options[<值>]="true"，此处不猜测：
                    // 明确要求 psk= 写法。
                }
                if (options["psk"] ?? "").isEmpty {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) snell 缺少 psk")); return nil
                }
                if options["version"] == nil {
                    issues.append(.init(level: .warning, line: lineNo,
                        message: "\(name) snell 未声明 version（Surge 缺省 v1，本实现需显式 version=4/5/6）"))
                }
                // userkey（多用户用户密钥，作 ClientID 发送；
                // Surge 手册无此参数，mihomo/sing-box 同名，
                // Clash 写 user-key）：别名归一为 userkey，
                // 超 255B 明确报错不截断。
                if options["userkey"] == nil {
                    options["userkey"] = options["user-key"]
                        ?? options["user_key"]
                }
                options["user-key"] = nil
                options["user_key"] = nil
                if let userkey = options["userkey"],
                   userkey.utf8.count > 255 {
                    issues.append(.init(level: .error, line: lineNo,
                        message: "\(name) snell userkey 须为至多 255 字节（实际 \(userkey.utf8.count) 字节）"))
                    return nil
                }
            }
            if typeStr == "trusttunnel" || typeStr == "trust-tunnel" {
                if (user ?? "").isEmpty {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) trusttunnel 缺少 username")); return nil
                }
                if (pass ?? "").isEmpty {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) trusttunnel 缺少 password")); return nil
                }
            }
            if typeStr == "shadowquic" {
                if (user ?? "").isEmpty {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) shadowquic 缺少 username（JLS user_iv）")); return nil
                }
                if (pass ?? "").isEmpty {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) shadowquic 缺少 password（JLS user_pwd）")); return nil
                }
            }
            if typeStr == "anytls", pass == nil {
                issues.append(.init(level: .error, line: lineNo, message: "\(name) anytls 缺少 password")); return nil
            }
            if typeStr == "ssh" {
                if (user ?? options["username"] ?? "").isEmpty {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) ssh 缺少 username")); return nil
                }
                if pass == nil, options["private-key"] == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) ssh 需要 password 或 private-key")); return nil
                }
                if user == nil { user = options["username"] }
            }
            if typeStr == "ssr" {
                if options["encrypt-method"] == nil || pass == nil {
                    issues.append(.init(level: .error, line: lineNo, message: "\(name) ssr 需要 encrypt-method 与 password")); return nil
                }
            }
            // 不强解包：类型表与 Kind 枚举将来漂移时
            // 报错跳过该行，绝不因导入一行配置闪退。
            guard let kind = ProxyNode.Kind(
                rawValue: typeStr == "hy2" ? "hysteria2"
                    : typeStr == "trust-tunnel" ? "trusttunnel"
                    : typeStr == "tuic-v5" ? "tuic"
                    : typeStr) else {
                issues.append(.init(level: .error, line: lineNo,
                    message: "\(name) 协议 \(typeStr) 暂不支持"))
                return nil
            }
            return ProxyNode(name: name, kind: kind,
                             host: host, port: port, username: user, password: pass,
                             options: options)
        default:
            issues.append(.init(level: .error, line: lineNo,
                                message: "\(name) 协议 \(typeStr) 暂不支持（支持 direct/reject/http/https/h2-connect/socks5/socks5-tls/ss/ssr/trojan/vless/vmess/hysteria2/tuic/snell/anytls/ssh/masque/naive/shadowquic/wireguard/tailscale/trusttunnel）"))
            return nil
        }
    }


    // MARK: - WireGuard（[Proxy] 行 + [WireGuard <name>] 段）

    /// 例：WG = wireguard, section-name=office
    ///     WG2 = wireguard, private-key=..., public-key=...,
    ///           allowed-ips="0.0.0.0/0, ::/0",
    ///           endpoint=vpn.example.com:51820, self-ip=10.0.0.2
    /// 内联形态直接把段内容并入节点 options（wg-* 前缀）；
    /// section-name 形态在解析结束后由 mergeWireGuardSections
    /// 并入。allowed-ips 含逗号须加引号（引号感知切分）。
    static func parseWireGuardProxy(name: String, line: String,
                                    lineNo: Int,
                                    issues: inout [ProfileIssue]) -> ProxyNode? {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Proxy 行缺少 = ：\(line)"))
            return nil
        }
        let parts = splitCSVRespectingQuotes(
            String(line[line.index(after: eq)...]))
        var options: [String: String] = [:]
        var positional: [String] = []
        for part in parts.dropFirst() {
            let p = unquote(part)
            if let e = p.firstIndex(of: "=") {
                let k = p[..<e].trimmingCharacters(in: .whitespaces)
                    .lowercased()
                options[k] = unquote(String(p[p.index(after: e)...])
                    .trimmingCharacters(in: .whitespaces))
            } else if !p.isEmpty {
                positional.append(p)
            }
        }
        // 容忍 wireguard, host, port, private-key=... 形态：
        // host:port 作为单 peer endpoint（未显式给 endpoint 时）。
        if positional.count >= 2, options["endpoint"] == nil,
           Int(positional[1]) != nil {
            options["endpoint"] = "\(positional[0]):\(positional[1])"
        } else if !positional.isEmpty {
            issues.append(.init(level: .error, line: lineNo,
                message: "\(name) wireguard 位置参数无法识别：\(positional.joined(separator: ", "))"))
            return nil
        }
        if options["section-name"] != nil {
            // 段引用形态：只保留 section-name 与通用参数，
            // 段内容稍后并入；同时出现内联密钥视为配置错误，
            // 避免两处来源冲突静默取一。
            let inlineKeys = ["private-key", "public-key", "self-ip",
                              "allowed-ips", "endpoint"]
            if inlineKeys.contains(where: { options[$0] != nil }) {
                issues.append(.init(level: .error, line: lineNo,
                    message: "\(name) wireguard 同时使用 section-name 与内联参数，请只用一种"))
                return nil
            }
            return ProxyNode(name: name, kind: .wireguard, options: options)
        }
        // 内联形态 -> wg-* options（与段合并结果同形）。
        // 段专有键含 listen-port/allow-peer-access/
        // accept-incoming/peer-passthrough-ports 等，
        // 内联与段内写法等价；通用键（interface/hybrid/
        // underlying-proxy 等）不加前缀原样保留。
        var nodeOptions: [String: String] = [:]
        let sectionKeys = ["private-key", "self-ip", "self-ip-v6",
                           "dns-server", "mtu", "listen-port",
                           "allow-peer-access", "accept-incoming",
                           "peer-passthrough-ports",
                           "prefer-ipv6",
                           "private-key-keystore-name"]
        for key in sectionKeys {
            if let value = options.removeValue(forKey: key) {
                nodeOptions["wg-" + key] = value
            }
        }
        var peer: [String: String] = [:]
        for key in ["public-key", "preshared-key", "allowed-ips",
                    "endpoint", "keepalive", "persistent-keepalive",
                    "client-id"] {
            if let value = options.removeValue(forKey: key) {
                peer[key == "persistent-keepalive" ? "keepalive" : key]
                    = value
            }
        }
        if !peer.isEmpty {
            nodeOptions["wg-peers"] = encodePeersJSON([peer])
        }
        // 其余参数（test-url/underlying-proxy 等）原样保留，
        // 未知参数由 RustProtocols 校验明确报错。
        for (k, v) in options { nodeOptions[k] = v }
        return ProxyNode(name: name, kind: .wireguard, options: nodeOptions)
    }

    /// [WireGuard <name>] 段一行：key = value；peer = (...), (...)
    static func parseWireGuardSectionLine(
        _ line: String, sectionName: String, lineNo: Int,
        profile: inout Profile, issues: inout [ProfileIssue]) {
        guard let idx = profile.wireguardSections.firstIndex(
            where: { $0.name == sectionName }) else { return }
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .warning, line: lineNo,
                message: "WireGuard 段行缺少 = ：\(line)"))
            return
        }
        let key = line[..<eq].trimmingCharacters(in: .whitespaces)
            .lowercased()
        let value = line[line.index(after: eq)...]
            .trimmingCharacters(in: .whitespaces)
        if key == "peer" {
            let peers = parsePeerGroups(value)
            if peers.isEmpty {
                issues.append(.init(level: .error, line: lineNo,
                    message: "WireGuard peer 格式无效（应为 peer = (public-key = ..., allowed-ips = ..., endpoint = ...)）：\(line)"))
                return
            }
            profile.wireguardSections[idx].peers.append(
                contentsOf: peers)
        } else {
            profile.wireguardSections[idx].options[key] = unquote(value)
        }
    }

    /// peer=(k=v, k="a, b"), (k=v) -> [[k: v]]（括号/引号感知）。
    static func parsePeerGroups(_ value: String) -> [[String: String]] {
        var groups: [[String: String]] = []
        var depth = 0
        var current = ""
        var inQuote = false
        var bodies: [String] = []
        for ch in value {
            if ch == "\"" { inQuote.toggle() }
            if !inQuote {
                if ch == "(" {
                    depth += 1
                    if depth == 1 { current = ""; continue }
                } else if ch == ")" {
                    depth -= 1
                    if depth == 0 {
                        bodies.append(current)
                        current = ""
                        continue
                    }
                }
            }
            if depth >= 1 { current.append(ch) }
        }
        for body in bodies {
            var peer: [String: String] = [:]
            for part in splitCSVRespectingQuotes(body) {
                let p = unquote(part)
                if let e = p.firstIndex(of: "=") {
                    let k = p[..<e].trimmingCharacters(in: .whitespaces)
                        .lowercased()
                    peer[k] = unquote(String(p[p.index(after: e)...])
                        .trimmingCharacters(in: .whitespaces))
                }
            }
            if !peer.isEmpty { groups.append(peer) }
        }
        return groups
    }

    static func encodePeersJSON(_ peers: [[String: String]]) -> String {
        guard let data = try? JSONSerialization.data(
            withJSONObject: peers) else { return "[]" }
        return String(decoding: data, as: UTF8.self)
    }

    /// 把 [WireGuard] 段并入引用它的节点 options（wg-* 前缀）；
    /// 段缺失明确报错。段内未知键保留在 wg-section-* 供校验报错。
    static func mergeWireGuardSections(profile: inout Profile,
                                       issues: inout [ProfileIssue]) {
        for i in profile.proxies.indices
        where profile.proxies[i].kind == .wireguard {
            let node = profile.proxies[i]
            guard let sectionName = node.option("section-name") else {
                continue
            }
            guard let section = profile.wireguardSections.first(
                where: { $0.name == sectionName }) else {
                issues.append(.init(level: .error, line: 0,
                    message: "wireguard 节点 \(node.name) 引用的 [WireGuard \(sectionName)] 段不存在"))
                continue
            }
            var options = node.options
            for (k, v) in section.options {
                // 通用策略键不加 wg- 前缀（与 Tailscale
                // 段合并同口径），段专有键加前缀。
                options[Self.tailscaleCommonKeys.contains(k)
                        ? k : "wg-" + k] = v
            }
            options["wg-peers"] = encodePeersJSON(section.peers)
            profile.proxies[i] = ProxyNode(
                name: node.name, kind: .wireguard, host: node.host,
                port: node.port, username: node.username,
                password: node.password, options: options)
        }
    }

// MARK: - Tailscale（[Proxy] 行 + [Tailscale <name>] 段）

    /// Tailscale 节点通用策略参数（手册每策略通用键）：
    /// 内联与 [Tailscale] 段合并时都不加 ts- 前缀，
    /// 否则 block-quic/ip-version 等会被当成未知 ts-* 参数
    /// 误报且不生效。TS 专有键才加 ts- 前缀。
    static let tailscaleCommonKeys: Set<String> = [
        "test-url", "test-timeout", "underlying-proxy",
        "interface", "udp-relay", "block-quic", "ip-version",
        "allow-other-interface", "dns-follow-interface",
        "no-error-alert", "hybrid", "tfo", "tos", "ecn",
        "test-udp", "section-name",
    ]

    /// 例：TS = tailscale, section-name=my-tailnet
    ///     TS2 = tailscale, auth-key=tskey-auth-example,
    ///           control-url=https://headscale.example.com,
    ///           hostname=surge-ios, accept-routes=true,
    ///           exit-node=auto
    /// 内联形态直接并入节点 options（ts-* 前缀）；段形态在
    /// 解析结束后由 mergeTailscaleSections 并入。未知参数保留
    /// ts-* 前缀，由 RustProtocols 校验明确报错，不静默丢弃。
    static func parseTailscaleProxy(name: String, line: String,
                                    lineNo: Int,
                                    issues: inout [ProfileIssue]) -> ProxyNode? {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Proxy 行缺少 = ：\(line)"))
            return nil
        }
        let parts = splitCSVRespectingQuotes(
            String(line[line.index(after: eq)...]))
        var options: [String: String] = [:]
        for part in parts.dropFirst() {
            let p = unquote(part)
            if let e = p.firstIndex(of: "=") {
                let k = p[..<e].trimmingCharacters(in: .whitespaces)
                    .lowercased()
                options[k] = unquote(String(p[p.index(after: e)...])
                    .trimmingCharacters(in: .whitespaces))
            } else if !p.isEmpty {
                issues.append(.init(level: .error, line: lineNo,
                    message: "\(name) tailscale 位置参数无法识别：\(p)"))
                return nil
            }
        }
        if options["section-name"] != nil {
            let inlineKeys = ["auth-key", "control-url", "hostname",
                              "accept-routes", "accept-dns",
                              "exit-node", "interactive-login",
                              "advertise-routes",
                              "advertise-exit-node", "tags",
                              "ephemeral"]
            if inlineKeys.contains(where: { options[$0] != nil }) {
                issues.append(.init(level: .error, line: lineNo,
                    message: "\(name) tailscale 同时使用 section-name 与内联参数，请只用一种"))
                return nil
            }
            return ProxyNode(name: name, kind: .tailscale,
                             options: options)
        }
        var nodeOptions: [String: String] = [:]
        for (k, v) in options {
            nodeOptions[Self.tailscaleCommonKeys.contains(k)
                        ? k : "ts-" + k] = v
        }
        return ProxyNode(name: name, kind: .tailscale,
                         options: nodeOptions)
    }

    /// [Tailscale <name>] 段一行：key = value。
    static func parseTailscaleSectionLine(
        _ line: String, sectionName: String, lineNo: Int,
        profile: inout Profile, issues: inout [ProfileIssue]) {
        guard let idx = profile.tailscaleSections.firstIndex(
            where: { $0.name == sectionName }) else { return }
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .warning, line: lineNo,
                message: "Tailscale 段行缺少 = ：\(line)"))
            return
        }
        let key = line[..<eq].trimmingCharacters(in: .whitespaces)
            .lowercased()
        let value = line[line.index(after: eq)...]
            .trimmingCharacters(in: .whitespaces)
        profile.tailscaleSections[idx].options[key] = unquote(value)
    }

    /// 把 [Tailscale] 段并入引用它的节点 options（ts-* 前缀）；
    /// 段缺失明确报错。段内未知键保留 ts-* 供校验报错。
    static func mergeTailscaleSections(profile: inout Profile,
                                       issues: inout [ProfileIssue]) {
        for i in profile.proxies.indices
        where profile.proxies[i].kind == .tailscale {
            let node = profile.proxies[i]
            guard let sectionName = node.option("section-name") else {
                continue
            }
            guard let section = profile.tailscaleSections.first(
                where: { $0.name == sectionName }) else {
                issues.append(.init(level: .error, line: 0,
                    message: "tailscale 节点 \(node.name) 引用的 [Tailscale \(sectionName)] 段不存在"))
                continue
            }
            var options = node.options
            for (k, v) in section.options {
                // 段内通用键同样不加前缀（与内联一致）。
                options[Self.tailscaleCommonKeys.contains(k)
                        ? k : "ts-" + k] = v
            }
            profile.proxies[i] = ProxyNode(
                name: node.name, kind: .tailscale, host: node.host,
                port: node.port, username: node.username,
                password: node.password, options: options)
        }
    }

    /// 例：Proxy = select, HK, JP, DIRECT
    ///     Auto = url-test, HK, JP, url=http://www.gstatic.com/generate_204, interval=600
    ///     Balance = load-balance, HK, JP, persistent=true
    ///     Net = subnet, default=Proxy, TYPE:CELLULAR=DIRECT, SSID:Home=DIRECT
    /// ssid 为 subnet 的旧别名。含 = 的片段先查已知
    /// 参数键：命中才按参数解析，未命中按成员名
    /// 原样保留（成员名可含 =，如「香港=01」，不
    /// 再被当未知参数吞进 options）；subnet 组未
    /// 命中参数键的 k=v 是条件表（见下）。
    /// policy-path 空值归一为 nil（视为未配置）；
    /// update-interval=-1 为禁用自动更新（语义见
    /// RemoteResources.isStale）。
    static func parseGroup(_ line: String, lineNo: Int, issues: inout [ProfileIssue]) -> ProxyGroup? {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo, message: "Proxy Group 行缺少 = ：\(line)")); return nil
        }
        let name = unquote(line[..<eq]
            .trimmingCharacters(in: importWhitespace))
        guard !name.isEmpty else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Proxy Group 缺少名称：\(line)"))
            return nil
        }
        let parts = splitCSVRespectingQuotes(String(line[line.index(after: eq)...]))
        guard var typeStr = parts.first.map({
            asciiFolded($0).lowercased()
        }) else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "\(name) 策略组缺少类型")); return nil
        }
        if typeStr == "ssid" { typeStr = "subnet" }
        guard let kind = ProxyGroup.Kind(rawValue: typeStr) else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "\(name) 策略组类型暂不支持：\(typeStr)")); return nil
        }
        var members: [String] = [], testURL: String?, interval: Int?
        var policyPath: String?, timeout: Int?, tolerance: Int?, updateInterval: Int?
        var options: [String: String] = [:]
        var conditions: [String: String] = [:]
        var conditionOrder: [String] = []
        var parameterKeys: Set<String> = [
            "url", "test-url", "interval", "policy-path", "update-interval",
            "timeout", "tolerance", "persistent", "policy-regex-filter",
            "policy-regex-exclude-filter", "external-policy-regex-filter",
            "external-policy-regex-exclude-filter", "policy-priority",
            "evaluate-before-use", "hidden", "icon-url", "no-alert",
            "category", "underlying-proxy", "include-all-proxies",
            "include-other-group", "external-policy-modifier",
            "external-policy-name-prefix",
        ]
        // 订阅转换 sub-* 是组参数而非 subnet 条件，
        // 否则 subnet 组带 policy-path 时会被误当
        // 条件=策略名吞掉。
        parameterKeys.formUnion(
            SubscriptionTransform.optionKeys)
        for part in parts.dropFirst() {
            let p = unquote(part)
            if p.isEmpty { continue }
            if let e = p.firstIndex(of: "=") {
                let rawKey = p[..<e]
                    .trimmingCharacters(in: importWhitespace)
                // subnet 条件键全角冒号归一（TYPE：WIFI），
                // default 大小写不敏感；SSID 名原文保留。
                let key = rawKey.replacingOccurrences(
                    of: "：", with: ":")
                let lowerKey = asciiFolded(key).lowercased()
                let value = unquote(String(p[p.index(after: e)...])
                    .trimmingCharacters(in: .whitespaces))
                if kind == .subnet, !parameterKeys.contains(lowerKey) {
                    // subnet 条件：default / cellular（旧）/
                    // TYPE:WIFI / SSID:x / BSSID:x / ROUTER:x /
                    // MCCMNC:x / 裸值，值是策略名。声明序
                    // 另存（手册首命中），重复键后写覆盖。
                    let conditionKey = ["default", "cellular"]
                        .contains(lowerKey) ? lowerKey : key
                    if conditions[conditionKey] == nil {
                        conditionOrder.append(conditionKey)
                    }
                    conditions[conditionKey] = value
                    if !members.contains(value) { members.append(value) }
                    continue
                }
                if !parameterKeys.contains(lowerKey) {
                    // 不是已知参数键：整段是含 = 的成员名
                    // （如「香港=01」），原样作组员，
                    // 不吞进 options。后续
                    // repairStructuralNames 会把节点名与
                    // 引用一并净化为全角形保持一致。
                    members.append(p)
                    continue
                }
                switch lowerKey {
                case "url", "test-url": testURL = value
                case "interval", "update-interval",
                     "timeout", "tolerance":
                    // 数值参数严格校验：非数字/越界明确报错
                    // 并置空回退默认，不静默当未配置。
                    let range: ClosedRange<Int>
                    switch lowerKey {
                    case "timeout": range = 1...300
                    case "tolerance": range = 0...60000
                    case "update-interval": range = -1...604800
                    default: range = 0...604800
                    }
                    if let parsed = Int(value),
                       range.contains(parsed) {
                        switch lowerKey {
                        case "interval": interval = parsed
                        case "update-interval":
                            updateInterval = parsed
                        case "timeout": timeout = parsed
                        default: tolerance = parsed
                        }
                    } else {
                        issues.append(.init(
                            level: .error, line: lineNo,
                            message: "策略组 \(name) 参数 "
                                + "\(lowerKey)=\(value) 无效"
                                + "（应为 \(range.lowerBound)..."
                                + "\(range.upperBound) 的整数秒/毫秒）"))
                    }
                case "policy-path":
                    // 空值归一 nil：policy-path=（或纯
                    // 空白/空引号）视为未配置，不让空串
                    // 冒充订阅地址进下载目标与缓存键，
                    // 也不靠它绕过「没有成员」校验。
                    let trimmed = value.trimmingCharacters(
                        in: .whitespacesAndNewlines)
                    policyPath = trimmed.isEmpty
                        ? nil : trimmed
                default: options[lowerKey] = value
                }
            } else if kind == .subnet {
                // 无条件成员视为 default。
                if conditions["default"] == nil {
                    conditionOrder.append("default")
                }
                conditions["default"] = p
                if !members.contains(p) { members.append(p) }
            } else {
                members.append(p)
            }
        }
        let includesMembers = ProxyNode.isTruthyOption(
                options["include-all-proxies"])
            || options["include-other-group"] != nil
        if members.isEmpty && policyPath == nil && !includesMembers {
            issues.append(.init(level: .error, line: lineNo, message: "策略组 \(name) 没有成员")); return nil
        }
        if kind == .subnet, conditions["default"] == nil, policyPath == nil {
            issues.append(.init(level: .warning, line: lineNo,
                                message: "subnet 组 \(name) 没有 default 条件，未命中时取第一个成员"))
        }
        return ProxyGroup(name: name, kind: kind, members: members,
                          selected: kind == .select ? members.first : nil,
                          testURL: testURL, interval: interval, policyPath: policyPath,
                          timeout: timeout, tolerance: tolerance,
                          updateInterval: updateInterval,
                          options: options, conditions: conditions,
                          conditionOrder: conditionOrder)
    }

    /// 例：DOMAIN-SUFFIX,google.com,Proxy / IP-CIDR,192.168.0.0/16,DIRECT,no-resolve / FINAL,Proxy
    /// 逻辑规则：AND,((DOMAIN-SUFFIX,example.com),(DEST-PORT,443)),Proxy
    /// 子规则不写策略，可嵌套 AND/OR/NOT 与 RULE-SET（深度上限 10）。
    static func parseRule(_ line: String, lineNo: Int, issues: inout [ProfileIssue]) -> Rule? {
        let firstComma = line.firstIndex(of: ",")
        let type = asciiFolded(
            (firstComma.map { String(line[..<$0]) } ?? line)
                .trimmingCharacters(in: importWhitespace))
            .uppercased()
        if ["AND", "OR", "NOT"].contains(type) {
            return parseLogicalRule(line, type: type, lineNo: lineNo,
                                    issues: &issues)
        }
        // 引号感知切分：URL-REGEX 的 pattern 含逗号（如 {1,3}）时
        // 可写 URL-REGEX,"^https://x/{1,3}",Proxy。
        let parts = splitCSVRespectingQuotes(line)
        guard parts.first != nil else { return nil }
        let known = ["DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
                     "DOMAIN-WILDCARD", "IP-CIDR", "IP-CIDR6",
                     "GEOIP", "IP-ASN", "FINAL", "PROCESS-NAME",
                     "USER-AGENT", "URL-REGEX", "DEST-PORT", "SRC-PORT",
                     "IN-PORT", "SRC-IP", "PROTOCOL", "DEVICE-NAME",
                     "MAC-ADDRESS", "SCRIPT", "RULE-SET", "DOMAIN-SET",
                     "SUBNET", "HOSTNAME-TYPE", "CELLULAR-RADIO",
                     "CELLULAR-CARRIER", "DOMAIN-REGEX",
                     "AND", "OR", "NOT"]
        if !known.contains(type) {
            issues.append(.init(level: .warning, line: lineNo, message: "未知规则类型 \(type)，运行时将跳过"))
        }
        if type == "FINAL" {
            guard parts.count >= 2 else {
                issues.append(.init(level: .error, line: lineNo, message: "FINAL 缺少策略：\(line)")); return nil
            }
            var options: [String: String] = [:]
            for p in parts.dropFirst(2) {
                if let eq = p.firstIndex(of: "=") {
                    options[p[..<eq].lowercased()] = String(p[p.index(after: eq)...])
                } else { options[p.lowercased()] = "true" }
            }
            return Rule(type: type, value: "", policy: unquote(parts[1]),
                        raw: line, options: options)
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
        return Rule(type: type,
                    value: normalizedDomainRuleValue(
                        type: type, value: unquote(parts[1])),
                    policy: unquote(parts[2]), raw: line,
                    options: options)
    }

    /// 解析顶层逻辑规则。表达式以平衡括号界定，括号后是策略与参数，
    /// 因此子规则里的逗号不会被误切成策略。
    static func parseLogicalRule(_ line: String, type: String, lineNo: Int,
                                 issues: inout [ProfileIssue]) -> Rule? {
        guard let firstComma = line.firstIndex(of: ",") else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "逻辑规则格式应为 \(type),((子规则)),策略：\(line)"))
            return nil
        }
        let rest = String(line[line.index(after: firstComma)...])
            .trimmingCharacters(in: .whitespaces)
        guard rest.hasPrefix("("),
              let close = matchingParenthesis(in: rest, from: rest.startIndex)
        else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "逻辑规则表达式括号不平衡：\(line)"))
            return nil
        }
        let expression = String(rest[...close])
        let tail = String(rest[rest.index(after: close)...])
            .trimmingCharacters(in: .whitespaces)
        guard tail.hasPrefix(",") else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "逻辑规则缺少策略：\(line)"))
            return nil
        }
        let tailParts = splitCSVRespectingQuotes(String(tail.dropFirst()))
        guard let policy = tailParts.first, !policy.isEmpty else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "逻辑规则缺少策略：\(line)"))
            return nil
        }
        guard let subrules = parseLogicalExpression(
            expression, depth: 1, lineNo: lineNo, issues: &issues) else {
            return nil
        }
        if type == "NOT", subrules.count != 1 {
            issues.append(.init(level: .error, line: lineNo,
                                message: "NOT 逻辑规则只能包含一个子规则：\(line)"))
            return nil
        }
        var options: [String: String] = [:]
        for p in tailParts.dropFirst() {
            if let eq = p.firstIndex(of: "=") {
                options[p[..<eq].lowercased()] = String(p[p.index(after: eq)...])
            } else { options[p.lowercased()] = "true" }
        }
        return Rule(type: type, value: expression, policy: unquote(policy),
                    raw: line, options: options, subrules: subrules)
    }

    /// 解析 ((子规则),(子规则)) 形式的表达式，返回子规则数组。
    static func parseLogicalExpression(_ expression: String, depth: Int,
                                       lineNo: Int,
                                       issues: inout [ProfileIssue]) -> [Rule]? {
        guard depth <= 10 else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "逻辑规则嵌套超过 10 层"))
            return nil
        }
        let trimmed = expression.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("("), trimmed.hasSuffix(")"),
              matchingParenthesis(in: trimmed, from: trimmed.startIndex)
                == trimmed.index(before: trimmed.endIndex) else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "逻辑规则表达式无效：\(expression)"))
            return nil
        }
        let inner = String(trimmed.dropFirst().dropLast())
            .trimmingCharacters(in: .whitespaces)
        var contents: [String] = []
        var index = inner.startIndex
        while index < inner.endIndex {
            while index < inner.endIndex,
                  inner[index] == " " || inner[index] == "\t" {
                index = inner.index(after: index)
            }
            guard index < inner.endIndex else { break }
            guard inner[index] == "(",
                  let close = matchingParenthesis(in: inner, from: index) else {
                issues.append(.init(level: .error, line: lineNo,
                                    message: "逻辑子规则必须用括号包裹：\(expression)"))
                return nil
            }
            contents.append(String(inner[inner.index(after: index)..<close]))
            index = inner.index(after: close)
            while index < inner.endIndex,
                  inner[index] == " " || inner[index] == "\t" {
                index = inner.index(after: index)
            }
            if index < inner.endIndex {
                guard inner[index] == "," else {
                    issues.append(.init(level: .error, line: lineNo,
                                        message: "逻辑子规则之间缺少逗号：\(expression)"))
                    return nil
                }
                index = inner.index(after: index)
            }
        }
        guard !contents.isEmpty else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "逻辑规则没有子规则：\(expression)"))
            return nil
        }
        var rules: [Rule] = []
        for content in contents {
            guard let rule = parseSubrule(content, depth: depth,
                                          lineNo: lineNo, issues: &issues)
            else { return nil }
            rules.append(rule)
        }
        return rules
    }

    /// 解析单个逻辑子规则：普通 TYPE,value[,参数] 或嵌套
    /// AND,((...),(...))。子规则不带策略。
    static func parseSubrule(_ content: String, depth: Int, lineNo: Int,
                             issues: inout [ProfileIssue]) -> Rule? {
        let text = content.trimmingCharacters(in: .whitespaces)
        let firstComma = text.firstIndex(of: ",")
        let type = (firstComma.map { String(text[..<$0]) } ?? text)
            .trimmingCharacters(in: .whitespaces).uppercased()
        if ["AND", "OR", "NOT"].contains(type) {
            guard let firstComma else {
                issues.append(.init(level: .error, line: lineNo,
                                    message: "嵌套逻辑子规则无效：\(content)"))
                return nil
            }
            let expression = String(text[text.index(after: firstComma)...])
                .trimmingCharacters(in: .whitespaces)
            guard let subrules = parseLogicalExpression(
                expression, depth: depth + 1, lineNo: lineNo,
                issues: &issues) else { return nil }
            if type == "NOT", subrules.count != 1 {
                issues.append(.init(level: .error, line: lineNo,
                                    message: "NOT 子规则只能包含一个子规则：\(content)"))
                return nil
            }
            return Rule(type: type, value: expression, policy: "",
                        raw: text, subrules: subrules)
        }
        if type == "FINAL" {
            issues.append(.init(level: .error, line: lineNo,
                                message: "FINAL 不能作为逻辑子规则：\(content)"))
            return nil
        }
        let parts = splitCSVRespectingQuotes(text)
        guard parts.count >= 2 else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "逻辑子规则格式应为 类型,值：\(content)"))
            return nil
        }
        var options: [String: String] = [:]
        for p in parts.dropFirst(2) {
            if let eq = p.firstIndex(of: "=") {
                options[p[..<eq].lowercased()] = String(p[p.index(after: eq)...])
            } else { options[p.lowercased()] = "true" }
        }
        return Rule(type: type,
                    value: normalizedDomainRuleValue(
                        type: type, value: unquote(parts[1])),
                    policy: "", raw: text, options: options)
    }

    /// 找与 from 处左括号匹配的右括号（引号内括号不计）。
    static func matchingParenthesis(in text: String,
                                    from start: String.Index) -> String.Index? {
        var depth = 0
        var quote: Character?
        var escaped = false
        var index = start
        while index < text.endIndex {
            let ch = text[index]
            if escaped {
                escaped = false
            } else if ch == "\\", quote != nil {
                escaped = true
            } else if let q = quote {
                if ch == q { quote = nil }
            } else if ch == "\"" || ch == "'" {
                quote = ch
            } else if ch == "(" {
                depth += 1
            } else if ch == ")" {
                depth -= 1
                if depth == 0 { return index }
                if depth < 0 { return nil }
            }
            index = text.index(after: index)
        }
        return nil
    }

    static func unquote(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(
            in: importWhitespace)
        guard trimmed.count >= 2,
              (trimmed.hasPrefix("\"") && trimmed.hasSuffix("\""))
                || (trimmed.hasPrefix("'") && trimmed.hasSuffix("'"))
        else { return trimmed }
        let inner = String(trimmed.dropFirst().dropLast())
        // 双引号内 \" 是转义的引号（如 Map Local data="{\"ok\":true}"），
        // 还原为字面引号；其余反斜杠序列（如正则 \.）保持原样。
        if trimmed.hasPrefix("\"") {
            // 手册引号转义：\" 为字面引号、\\ 为字面反斜杠；
            // 其余反斜杠序列（如正则 \.）保持原样。
            var out = ""
            var i = inner.startIndex
            while i < inner.endIndex {
                let ch = inner[i]
                let next = inner.index(after: i)
                if ch == "\\", next < inner.endIndex,
                   inner[next] == "\"" || inner[next] == "\\" {
                    out.append(inner[next])
                    i = inner.index(after: next)
                } else {
                    out.append(ch)
                    i = next
                }
            }
            return out
        }
        return inner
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
            // Orbit 扩展键（Surge 手册无此键，靠 hostname+CA
            // 启用）；显式写出时以它为准。
            profile.mitm.enabled = ["true", "1", "yes"].contains(v.lowercased())
            profile.mitm.options["enable"] = v.lowercased()
        case "hostname":
            profile.mitm.hostnames = splitCSV(v)
            // hostname-disabled 可能写在 hostname 之前：
            // 两键任一顺序都须生效（手册：disabled 条目
            // 从生效 hostname 列表移除）。
            if let disabledRaw = profile.mitm
                .options["hostname-disabled"] {
                let disabled = Set(splitCSV(disabledRaw)
                    .map { $0.lowercased() })
                profile.mitm.hostnames.removeAll {
                    disabled.contains($0.lowercased())
                }
            }
            if profile.mitm.options["enable"] == nil {
                profile.mitm.enabled = true
            }
        case "hostname-disabled":
            profile.mitm.options[k] = v
            let disabled = Set(splitCSV(v).map { $0.lowercased() })
            profile.mitm.hostnames.removeAll {
                disabled.contains($0.lowercased())
            }
        default:
            profile.mitm.options[k] = v
        }
    }

    /// [URL Rewrite] 例：^https?://example\.com/old https://example.com/new 302
    ///                 ^https?://ads\.example\.com/ - reject
    static func parseURLRewrite(_ line: String, lineNo: Int,
                                issues: inout [ProfileIssue]) -> URLRewriteRule? {
        // 手册三段形 pattern replacement type；type 省略
        // 时为 header（透明重写）；两段形 pattern reject*
        // 亦接受（replacement 为占位）。pattern/replacement
        // 可双引号包裹（含空格时）。
        let parts = splitWhitespaceRespectingQuotes(line)
            .map { unquote($0) }
        let rejectActions = ["reject", "reject-200", "reject-img",
                             "reject-dict", "reject-tinygif",
                             "reject-array"]
        let known = ["header", "302", "307"] + rejectActions
        guard parts.count >= 2 else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "URL Rewrite 格式应为 正则 替换 [动作]：\(line)")); return nil
        }
        if parts.count == 2 {
            if rejectActions.contains(parts[1].lowercased()) {
                return URLRewriteRule(pattern: parts[0],
                                      replacement: "-",
                                      action: parts[1].lowercased(),
                                      raw: line)
            }
            return URLRewriteRule(pattern: parts[0],
                                  replacement: parts[1],
                                  action: "header", raw: line)
        }
        let action = parts[2].lowercased()
        if !known.contains(action) {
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
        // 手册：阶段可省略（= http-request，旧版兼容）；
        // 操作 header-add/header-del/header-replace/
        // header-replace-regex（后者多一个替换模板参数）。
        // 按引号感知切分：URL 正则/查找正则/替换模板/
        // 值含空格时可双引号包裹（如模块里常见的
        // header-replace-regex "a b" "c $1"）；未加引号
        // 时值与模板取剩余全部 token 以空格拼回，
        // 与旧语义一致。
        let tokens = splitWhitespaceRespectingQuotes(line)
        var phase = "http-request"
        var offset = 0
        if let first = tokens.first,
           ["http-request", "http-response"]
               .contains(first.lowercased()) {
            phase = first.lowercased()
            offset = 1
        }
        guard tokens.count >= offset + 3 else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Header Rewrite 格式应为 [阶段] URL正则 操作 头名 [值]：\(line)"))
            return nil
        }
        let op = tokens[offset + 1].lowercased()
        if !["header-add", "header-del", "header-replace",
             "header-replace-regex"].contains(op) {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Header Rewrite 操作不支持：\(op)")); return nil
        }
        let rest = Array(tokens.dropFirst(offset + 3))
        if op != "header-del", rest.isEmpty {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Header Rewrite \(op) 需要值：\(line)")); return nil
        }
        var value: String?
        var template: String?
        if op == "header-replace-regex" {
            guard rest.count >= 2 else {
                issues.append(.init(level: .error, line: lineNo,
                                    message: "Header Rewrite header-replace-regex 需要查找正则与替换模板：\(line)"))
                return nil
            }
            value = unquote(rest[0])
            template = unquote(rest.dropFirst()
                .joined(separator: " "))
        } else if op != "header-del" {
            value = unquote(rest.joined(separator: " "))
        }
        return HeaderRewriteRule(phase: phase,
                                 pattern: unquote(tokens[offset]),
                                 operation: op,
                                 headerName: tokens[offset + 2],
                                 headerValue: value,
                                 replaceTemplate: template, raw: line)
    }

    /// [Script] 例：
    ///   AdBlock = type=http-request, pattern=^https?://ads\\.example\\.com, script-path=https://example.com/a.js, requires-body=false
    ///   Daily = type=cron, cronexp="0 8 * * *", script-path=https://example.com/b.js
    /// pattern/cronexp/script-path/argument 含逗号时两种写法都支持：
    /// 1. 引号包裹：pattern="^https://x/{1,3}"（推荐）；
    /// 2. 不加引号：后续不像已知 key= 的片段自动并回前一个值
    ///    （如 pattern=^https://x?a=1,b=2 中 b=2 不是已知键，并回 pattern）。
    /// 已知键之外的自定义选项若紧跟上述四键且形如 k=v，可能被并入——
    /// 自定义选项请写在其它位置或给 pattern 加引号。
    static func parseScript(_ line: String, lineNo: Int,
                            issues: inout [ProfileIssue]) -> ScriptRule? {
        // 旧式声明：<type> <value> <params>（手册兼容形）。
        let legacyTypes = ["http-request", "http-response", "cron",
                           "generic", "rule", "dns", "event"]
        let firstWord = line.split(separator: " ").first
            .map { $0.lowercased() } ?? ""
        let modernHead = line.range(
            of: "^[A-Za-z0-9_.-]+\\s*=",
            options: .regularExpression) != nil
        if legacyTypes.contains(firstWord), !modernHead {
            let rest = String(line.dropFirst(firstWord.count))
                .trimmingCharacters(in: .whitespaces)
            // value 为第一个空白前 token，余下为 k=v 参数串；
            // 无参数串时整段为 value。
            var value = rest
            var params = ""
            if let space = rest.firstIndex(of: " ") {
                let tail = String(rest[rest.index(after: space)...])
                if tail.contains("=") {
                    value = String(rest[..<space])
                    params = tail
                }
            }
            var options: [String: String] = ["type": firstWord]
            for part in splitCSVRespectingQuotes(params) {
                if let e = part.firstIndex(of: "=") {
                    options[part[..<e].lowercased()] =
                        unquote(String(part[part.index(after: e)...]))
                }
            }
            switch firstWord {
            case "http-request", "http-response":
                options["pattern"] = value
            case "cron": options["cronexp"] = value
            case "event": options["event-name"] = value
            default: break
            }
            let name = ["rule", "dns", "generic"].contains(firstWord)
                ? value
                : (options["script-path"]?
                    .split(separator: "/").last.map(String.init)
                    ?? firstWord)
            guard options["script-path"] != nil else {
                issues.append(.init(level: .error, line: lineNo,
                    message: "Script \(name) 缺少 script-path"))
                return nil
            }
            return ScriptRule(
                name: name, type: firstWord,
                pattern: options["pattern"],
                scriptPath: options["script-path"],
                requiresBody: ["true", "1", "yes"].contains(
                    (options["requires-body"] ?? "").lowercased()),
                cronExpression: options["cronexp"],
                options: options, raw: line)
        }
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo, message: "Script 行缺少 = ：\(line)")); return nil
        }
        let name = line[..<eq].trimmingCharacters(in: .whitespaces)
        let knownKeys: Set<String> = [
            "type", "pattern", "script-path", "requires-body", "cronexp",
            "timeout", "argument", "max-body-size", "max-size",
            "update-interval", "script-update-interval", "event-name",
            "binary-body-mode", "enable", "debug", "engine",
            "wake-system", "full-header-mode",
        ]
        let commaProneKeys: Set<String> = [
            "pattern", "cronexp", "script-path", "argument",
        ]
        var options: [String: String] = [:]
        var lastKey: String?
        for p in splitCSVRespectingQuotes(String(line[line.index(after: eq)...])) {
            if let e = p.firstIndex(of: "=") {
                let k = p[..<e].trimmingCharacters(in: .whitespaces).lowercased()
                if !knownKeys.contains(k), let last = lastKey,
                   commaProneKeys.contains(last) {
                    // 不是已知键：视为前一个值里被逗号切开的片段，并回。
                    options[last] = (options[last] ?? "") + "," + p
                    continue
                }
                var v = String(p[p.index(after: e)...]).trimmingCharacters(in: .whitespaces)
                if v.count >= 2,
                   (v.hasPrefix("\"") && v.hasSuffix("\""))
                    || (v.hasPrefix("'") && v.hasSuffix("'")) {
                    v = String(v.dropFirst().dropLast())
                }
                options[k] = v
                lastKey = k
            } else if let last = lastKey, commaProneKeys.contains(last) {
                options[last] = (options[last] ?? "") + "," + p
            } else {
                options[p.lowercased()] = "true"
                lastKey = p.lowercased()
            }
        }
        // 手册：type 缺省 generic；未知 type 拒绝该行；
        // script-path 必填。
        let type = options["type"]?.lowercased() ?? "generic"
        if !["http-request", "http-response", "cron", "generic",
             "rule", "dns", "event"].contains(type) {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Script \(name) 类型 \(type) 未知，已拒绝"))
            return nil
        }
        if options["script-path"] == nil {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Script \(name) 缺少 script-path，已拒绝"))
            return nil
        }
        return ScriptRule(name: name, type: type, pattern: options["pattern"],
                          scriptPath: options["script-path"],
                          requiresBody: ["true", "1", "yes"].contains((options["requires-body"] ?? "").lowercased()),
                          cronExpression: options["cronexp"],
                          options: options, raw: line)
    }

    /// [Host] 例：
    ///   example.com = 1.2.3.4
    ///   *.dev = 6.7.8.9
    ///   foo.com = bar.com
    ///   example.com = server:8.8.8.8
    ///   example.com = script:MyDNS
    static func parseHost(_ line: String, lineNo: Int,
                          issues: inout [ProfileIssue]) -> HostMapping? {
        // 集合前缀 pattern 含 URL（查询串可有 =）：以
        // 「空格=空格」为分隔；普通行取首个 =。
        let upper = line.uppercased()
        let separator: Range<String.Index>?
        if upper.hasPrefix("DOMAIN-SET:")
            || upper.hasPrefix("RULE-SET:") {
            separator = line.range(of: " = ")
                ?? line.firstIndex(of: "=").map { $0..<$0 }
        } else {
            separator = line.firstIndex(of: "=").map { $0..<$0 }
        }
        guard let separator else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Host 行缺少 = ：\(line)"))
            return nil
        }
        let pattern = unquote(String(line[..<separator.lowerBound]))
        let value = unquote(String(line[separator.upperBound...])
            .trimmingCharacters(in: CharacterSet(charactersIn: " =")))
        guard !pattern.isEmpty, !value.isEmpty else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Host 行 pattern/value 不能为空：\(line)"))
            return nil
        }
        return HostMapping(pattern: pattern, value: value, raw: line)
    }

    /// [Map Local] 例：
    ///   ^http://example\.com/json data-type=text data="{}" status-code=500
    ///   ^https://example\.com/ad data-type=tiny-gif
    ///   ^http://example\.com/file data-type=file data="/path/to/file"
    /// headers 写 headers="X-A: 1|X-B: 2"（竖线分隔多个头）。
    static func parseMapLocal(_ line: String, lineNo: Int,
                              issues: inout [ProfileIssue]) -> MapLocalRule? {
        let tokens = splitWhitespaceRespectingQuotes(line)
        guard let pattern = tokens.first else { return nil }
        var dataType = "file"
        var data: String?
        var statusCode = 200
        var headers: [String: String] = [:]
        var updateInterval: Int?
        for token in tokens.dropFirst() {
            guard let eq = token.firstIndex(of: "=") else {
                issues.append(.init(level: .warning, line: lineNo,
                                    message: "Map Local 未知参数已忽略：\(token)"))
                continue
            }
            let key = token[..<eq].lowercased()
            let value = unquote(String(token[token.index(after: eq)...]))
            switch key {
            case "data-type": dataType = value.lowercased()
            case "data": data = value
            case "status-code":
                if let code = Int(value), (200...999).contains(code) {
                    statusCode = code
                } else {
                    issues.append(.init(level: .error, line: lineNo,
                                        message: "Map Local status-code 应为 200...999：\(line)"))
                    return nil
                }
            case "update-interval":
                if let value = Int(value) {
                    updateInterval = value
                } else {
                    issues.append(.init(level: .warning, line: lineNo,
                                        message: "Map Local update-interval 应为整数秒：\(line)"))
                }
            case "headers", "header":
                // 手册：值无冒号时为 base64 编码的逐行头
                // （每行 Name: Value）；有冒号为竖线分隔形。
                var headerText = value
                if !value.contains(":"),
                   let decoded = Data(base64Encoded: value),
                   let text = String(data: decoded,
                                     encoding: .utf8) {
                    headerText = text
                        .components(separatedBy: .newlines)
                        .filter { !$0.isEmpty }
                        .joined(separator: "|")
                }
                for item in headerText.split(separator: "|") {
                    let pair = item.split(separator: ":", maxSplits: 1)
                    if pair.count == 2 {
                        headers[String(pair[0]).trimmingCharacters(in: .whitespaces)] =
                            String(pair[1]).trimmingCharacters(in: .whitespaces)
                    }
                }
            default:
                issues.append(.init(level: .warning, line: lineNo,
                                    message: "Map Local 未知参数 \(key) 已忽略"))
            }
        }
        if !["text", "tiny-gif", "base64", "file"].contains(dataType) {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Map Local data-type 不支持：\(dataType)"))
            return nil
        }
        if dataType != "tiny-gif", data == nil {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Map Local data-type=\(dataType) 需要 data=：\(line)"))
            return nil
        }
        return MapLocalRule(pattern: pattern, dataType: dataType, data: data,
                            statusCode: statusCode, headers: headers,
                            updateInterval: updateInterval, raw: line)
    }

    /// [Body Rewrite] 例：
    ///   http-response ^https://example\.com value abc
    ///   http-request ^https://example\.com "a b" "c d"
    ///   http-response-jq ^https://example\.com .data.enabled = true
    /// 普通阶段后跟一组或多组「查找正则 替换文本」；jq 阶段其余
    /// 全部文本视为一个 jq 表达式（引擎实现常用子集）。
    static func parseBodyRewrite(_ line: String, lineNo: Int,
                                 issues: inout [ProfileIssue]) -> BodyRewriteRule? {
        let tokens = splitWhitespaceRespectingQuotes(line)
        guard tokens.count >= 3 else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Body Rewrite 格式应为 阶段 URL正则 查找 替换：\(line)"))
            return nil
        }
        let phase = tokens[0].lowercased()
        let phases = ["http-request", "http-response",
                      "http-request-jq", "http-response-jq"]
        guard phases.contains(phase) else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Body Rewrite 阶段不支持：\(phase)"))
            return nil
        }
        let pattern = unquote(tokens[1])
        var replacements: [BodyReplacement] = []
        if phase.hasSuffix("-jq") {
            // jq 表达式可含空格：从原文中截取 pattern 之后全部。
            // tokens 已足够定位：拼回剩余 token 并去首尾引号。
            let expression = unquote(tokens.dropFirst(2).joined(separator: " "))
            replacements.append(BodyReplacement(find: expression, replace: ""))
        } else {
            let rest = Array(tokens.dropFirst(2))
            guard rest.count % 2 == 0 else {
                issues.append(.init(level: .error, line: lineNo,
                                    message: "Body Rewrite 查找/替换必须成对出现：\(line)"))
                return nil
            }
            for index in stride(from: 0, to: rest.count, by: 2) {
                replacements.append(BodyReplacement(
                    find: unquote(rest[index]),
                    replace: unquote(rest[index + 1])))
            }
        }
        return BodyRewriteRule(phase: phase, pattern: pattern,
                               replacements: replacements, raw: line)
    }

    /// [Panel] 例：
    ///   PanelA = title="Panel Title", content="Line1\nLine2", style=info
    ///   PanelB = title="T", script-name=panel, update-interval=60
    static func parsePanel(_ line: String, lineNo: Int,
                           issues: inout [ProfileIssue]) -> PanelRule? {
        guard let eq = line.firstIndex(of: "=") else {
            issues.append(.init(level: .error, line: lineNo,
                                message: "Panel 行缺少 = ：\(line)"))
            return nil
        }
        let name = String(line[..<eq]).trimmingCharacters(in: .whitespaces)
        var options: [String: String] = [:]
        for part in splitCSVRespectingQuotes(String(line[line.index(after: eq)...])) {
            guard let e = part.firstIndex(of: "=") else {
                options[part.lowercased()] = "true"
                continue
            }
            let key = part[..<e].trimmingCharacters(in: .whitespaces).lowercased()
            var value = unquote(String(part[part.index(after: e)...]))
            value = value.replacingOccurrences(of: "\\n", with: "\n")
            options[key] = value
        }
        return PanelRule(name: name, title: options["title"],
                         content: options["content"], style: options["style"],
                         scriptName: options["script-name"],
                         updateInterval: options["update-interval"].flatMap(Int.init),
                         options: options, raw: line)
    }

    /// 按空白切分，引号内空白不切（引号保留，调用方 unquote）。
    static func splitWhitespaceRespectingQuotes(_ line: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var quote: Character?
        var escaped = false
        for ch in line {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if ch == "\\", quote != nil {
                current.append(ch)
                escaped = true
                continue
            }
            if let q = quote {
                current.append(ch)
                if ch == q { quote = nil }
                continue
            }
            if ch == "\"" || ch == "'" {
                quote = ch
                current.append(ch)
                continue
            }
            if ch == " " || ch == "\t" {
                if !current.isEmpty {
                    tokens.append(current)
                    current = ""
                }
                continue
            }
            current.append(ch)
        }
        if !current.isEmpty { tokens.append(current) }
        return tokens
    }

    /// 含结构字符的策略名修复：节点名带半角逗号/等号时，
    /// 定义行能解析（名称在首个 = 之前），但组员表/规则
    /// 策略列引用会被逗号切开、等号会被当参数。先按已知
    /// 名称把被切开的引用重组，再把名称净化为全角形并
    /// 同步全部引用，导入后立即可用且回写不再错位。
    static func repairStructuralNames(
        profile: inout Profile, issues: inout [ProfileIssue]) {
        let knownNames = Set(profile.proxies.map(\.name)
                             + profile.groups.map(\.name))
        guard !knownNames.isEmpty else { return }
        func rejoined(_ members: [String]) -> [String] {
            var out: [String] = []
            var i = 0
            while i < members.count {
                var matched: (end: Int, name: String)?
                // 只重组未知成员、最多向后拼 3 段：大组
                // （上万成员）全量两两拼接是 O(n^2) 卡死源。
                if i + 1 < members.count,
                   !knownNames.contains(members[i]) {
                    let maxEnd = min(members.count - 1, i + 3)
                    // 最长匹配优先，避免短名抢先拼接。
                    for end in stride(
                        from: maxEnd, through: i + 1, by: -1) {
                        for separator in [",", "，", "=", "＝"] {
                            let candidate = members[i...end]
                                .joined(separator: separator)
                            if knownNames.contains(candidate) {
                                matched = (end, candidate)
                                break
                            }
                        }
                        if matched != nil { break }
                    }
                }
                if let matched {
                    out.append(matched.name)
                    i = matched.end + 1
                } else {
                    out.append(members[i])
                    i += 1
                }
            }
            return out
        }
        // 含 = 成员名现由 parseGroup 原样保留；定义
        // 名多为全角＝、引用写半角 = 时对齐到已知
        // 定义名（反之亦然），只在变体确为已知
        // 名称时动，不猜。
        func knownVariant(_ name: String) -> String {
            if knownNames.contains(name) { return name }
            for variant in [
                name.replacingOccurrences(of: "=", with: "＝"),
                name.replacingOccurrences(of: "＝", with: "="),
            ] where knownNames.contains(variant) {
                return variant
            }
            return name
        }
        // 组员重组 + 被当参数吞掉的「名=值」成员找回。
        for index in profile.groups.indices {
            let group = profile.groups[index]
            var members = rejoined(group.members)
                .map(knownVariant)
            var options = group.options
            for (key, value) in group.options {
                // 成员名含等号时定义行多为全角＝，
                // 引用行半角 = 被当参数，两种拼法都试。
                for candidate in ["\(key)=\(value)",
                                  "\(key)＝\(value)"]
                where knownNames.contains(candidate)
                    && !members.contains(candidate) {
                    members.append(candidate)
                    options.removeValue(forKey: key)
                    break
                }
            }
            // subnet 条件表同理：非条件形态的键
            // （非 default/cellular/TYPE:/SSID:/
            // BSSID:/ROUTER:/MCCMNC:）拼回已知名称
            // 时，它是被当条件吞掉的含 = 成员名，
            // 找回为 default 成员（无 default 时）。
            var conditions = group.conditions
            var conditionOrder = group.conditionOrder
            if group.kind == .subnet {
                let conditionPrefixes = [
                    "type:", "ssid:", "bssid:",
                    "router:", "mccmnc:",
                ]
                for (key, value) in group.conditions {
                    let lowerKey = asciiFolded(key)
                        .lowercased()
                    guard lowerKey != "default",
                          lowerKey != "cellular",
                          !conditionPrefixes.contains(
                              where: { lowerKey.hasPrefix($0) })
                    else { continue }
                    for candidate in ["\(key)=\(value)",
                                      "\(key)＝\(value)"]
                    where knownNames.contains(candidate) {
                        conditions.removeValue(forKey: key)
                        conditionOrder.removeAll { $0 == key }
                        if !members.contains(candidate) {
                            members.append(candidate)
                        }
                        if conditions["default"] == nil {
                            conditions["default"] = candidate
                            conditionOrder.append("default")
                        }
                        break
                    }
                }
            }
            conditions = conditions.mapValues(knownVariant)
            let selected = group.selected.map(knownVariant)
            if members != group.members
                || options != group.options
                || conditions != group.conditions
                || selected != group.selected {
                profile.groups[index] = ProxyGroup(
                    name: group.name, kind: group.kind,
                    members: members, selected: selected,
                    testURL: group.testURL, interval: group.interval,
                    policyPath: group.policyPath,
                    timeout: group.timeout,
                    tolerance: group.tolerance,
                    updateInterval: group.updateInterval,
                    options: options, conditions: conditions,
                    conditionOrder: conditionOrder)
            }
        }
        // 规则策略重组：FINAL,香港,01 的后段被存成
        // options["01"]="true"，拼回已知名称才动。
        for index in profile.rules.indices {
            let rule = profile.rules[index]
            guard !knownNames.contains(rule.policy) else { continue }
            // 策略名含 = 且半/全角与定义名不一致时对齐。
            let variant = knownVariant(rule.policy)
            if variant != rule.policy {
                profile.rules[index] = Rule(
                    type: rule.type, value: rule.value,
                    policy: variant, raw: rule.raw,
                    options: rule.options,
                    subrules: rule.subrules)
                continue
            }
            var matches: [(key: String, name: String)] = []
            for (key, value) in rule.options where value == "true" {
                for separator in [",", "，", "=", "＝"] {
                    let candidate = rule.policy + separator + key
                    if knownNames.contains(candidate) {
                        matches.append((key, candidate))
                    }
                }
            }
            guard matches.count == 1, let match = matches.first
            else { continue }
            var options = rule.options
            options.removeValue(forKey: match.key)
            profile.rules[index] = Rule(
                type: rule.type, value: rule.value,
                policy: match.name, raw: rule.raw,
                options: options, subrules: rule.subrules)
        }
        // 名称净化映射（冲突时加后缀），同步全部引用。
        var rename: [String: String] = [:]
        var used = Set(knownNames)
        for name in profile.proxies.map(\.name)
            + profile.groups.map(\.name) {
            let sanitized = sanitizedPolicyName(name)
            guard !sanitized.isEmpty, sanitized != name,
                  rename[name] == nil else { continue }
            var target = sanitized
            if used.contains(target) {
                var suffix = 2
                while used.contains("\(sanitized) \(suffix)") {
                    suffix += 1
                }
                target = "\(sanitized) \(suffix)"
            }
            used.insert(target)
            rename[name] = target
            issues.append(.init(
                level: .warning, line: 0,
                message: "策略名「\(name)」含逗号/等号等结构字符，"
                    + "已改名为「\(target)」以免引用错位"))
        }
        guard !rename.isEmpty else { return }
        profile.proxies = profile.proxies.map { node in
            guard let target = rename[node.name] else { return node }
            return ProxyNode(
                name: target, kind: node.kind, host: node.host,
                port: node.port, username: node.username,
                password: node.password, options: node.options)
        }
        profile.groups = profile.groups.map { group in
            ProxyGroup(
                name: rename[group.name] ?? group.name,
                kind: group.kind,
                members: group.members.map { rename[$0] ?? $0 },
                selected: group.selected.map { rename[$0] ?? $0 },
                testURL: group.testURL, interval: group.interval,
                policyPath: group.policyPath,
                timeout: group.timeout, tolerance: group.tolerance,
                updateInterval: group.updateInterval,
                options: group.options,
                conditions: group.conditions.mapValues {
                    rename[$0] ?? $0
                },
                conditionOrder: group.conditionOrder)
        }
        profile.rules = profile.rules.map { rule in
            guard let target = rename[rule.policy] else {
                return rule
            }
            return Rule(
                type: rule.type, value: rule.value, policy: target,
                raw: rule.raw, options: rule.options,
                subrules: rule.subrules)
        }
    }

    // MARK: - 校验

    static func validate(_ p: Profile) -> [ProfileIssue] {
        var issues: [ProfileIssue] = []
        let builtinNames: Set<String> = [
            "DIRECT", "CELLULAR", "CELLULAR-ONLY", "HYBRID",
            "NO-HYBRID", "REJECT", "REJECT-TINYGIF",
            "REJECT-DICT", "REJECT-200", "REJECT-DROP",
            "REJECT-NO-DROP", "REJECT-IMG",
        ]
        let names = Set(p.proxies.map(\.name) + p.groups.map(\.name)
                        + Array(builtinNames))
        // 内置策略名大小写不敏感（direct/reject 与大写等价，
        // 见 Profile.proxy(named:)）：校验不得误报不存在。
        func isKnownPolicy(_ name: String) -> Bool {
            names.contains(name)
                || builtinNames.contains(name.uppercased())
                // Ponte DEVICE:<name>（手册）：承载校验见
                // Ponte.validationIssues，此处不误报不存在。
                || Ponte.isDevicePolicy(name)
        }

        // 重名：节点/组各自重复已在解析时报错并丢弃后者；此处补
        // 跨类冲突（节点名=组名，解析顺序决定谁生效、极易误配）与
        // 保留名占用（DIRECT/REJECT 被重定义会被内置策略遮蔽）。
        let proxyNames = Set(p.proxies.map(\.name))
        for g in p.groups where proxyNames.contains(g.name) {
            issues.append(.init(level: .error, line: 0,
                                message: "策略组名与节点名冲突：\(g.name)（请改名其一）"))
        }
        // DIRECT 重定义手册为静默忽略（解析期已丢弃），
        // 程序化构造的同名节点同样不报错、被内置遮蔽。
        for node in p.proxies
        where node.name.uppercased() != "DIRECT"
            && builtinNames.contains(node.name.uppercased()) {
            issues.append(.init(level: .error, line: 0,
                                message: "节点名 \(node.name) 是保留策略名，不能重定义"))
        }
        for g in p.groups
        where builtinNames.contains(g.name.uppercased()) {
            issues.append(.init(level: .error, line: 0,
                                message: "策略组名 \(g.name) 是保留策略名，不能重定义"))
        }
        var scriptNames = Set<String>()
        for script in p.scripts where !scriptNames.insert(script.name).inserted {
            issues.append(.init(level: .error, line: 0,
                                message: "脚本名重复：\(script.name)"))
        }
        for g in p.groups {
            var seen = Set<String>()
            for m in g.members where !seen.insert(m).inserted {
                issues.append(.init(level: .warning, line: 0,
                                    message: "策略组 \(g.name) 成员重复：\(m)"))
            }
        }

        for g in p.groups {
            for m in g.members where !isKnownPolicy(m) {
                issues.append(.init(level: .error, line: 0, message: "策略组 \(g.name) 引用了不存在的成员 \(m)"))
            }
            // 组数值参数范围（编辑器等程序化构造同样校验；
            // 文本解析期已报错并置空的不会重复报）。
            let numericChecks: [(String, Int?, ClosedRange<Int>)] = [
                ("interval", g.interval, 0...604800),
                ("timeout", g.timeout, 1...300),
                ("tolerance", g.tolerance, 0...60000),
                ("update-interval", g.updateInterval, -1...604800),
            ]
            for (key, value, range) in numericChecks {
                if let value, !range.contains(value) {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "策略组 \(g.name) 参数 "
                            + "\(key)=\(value) 无效（应为 "
                            + "\(range.lowerBound)..."
                            + "\(range.upperBound)）"))
                }
            }
            // policy-priority 乘数须为正（手册：0/负值拒绝）。
            if let priority = g.options["policy-priority"] {
                for entry in priority.split(separator: ";") {
                    let text = entry.trimmingCharacters(
                        in: .whitespaces)
                    guard let colon = text.lastIndex(of: ":"),
                          let factor = Double(text[
                              text.index(after: colon)...]
                              .trimmingCharacters(
                                  in: .whitespaces))
                    else { continue }
                    if factor <= 0 || !factor.isFinite {
                        issues.append(.init(
                            level: .error, line: 0,
                            message: "策略组 \(g.name) "
                                + "policy-priority 乘数须为正数："
                                + "\(text)"))
                    }
                }
            }
            // policy-path 空值（程序化构造/旧存档）：
            // 运行时归一为未配置，校验明示不静默。
            if let path = g.policyPath,
               path.trimmingCharacters(
                   in: .whitespacesAndNewlines).isEmpty {
                issues.append(.init(
                    level: .warning, line: 0,
                    message: "策略组 \(g.name) policy-path "
                        + "为空，已按未配置忽略"))
            }
            // subnet 组仅支持 hidden/icon-url/category 与
            // 条件表（手册），其余通用组参数不生效。
            if g.kind == .subnet {
                if let path = g.policyPath,
                   !path.trimmingCharacters(
                       in: .whitespacesAndNewlines).isEmpty {
                    issues.append(.init(
                        level: .warning, line: 0,
                        message: "subnet 组 \(g.name) 不支持 "
                            + "policy-path，已忽略"))
                }
                for key in ["include-all-proxies",
                            "include-other-group",
                            "policy-regex-filter",
                            "policy-regex-exclude-filter",
                            "no-alert", "underlying-proxy",
                            "external-policy-modifier",
                            "external-policy-name-prefix"]
                where g.options[key] != nil {
                    issues.append(.init(
                        level: .warning, line: 0,
                        message: "subnet 组 \(g.name) 不支持 "
                            + "\(key)，已忽略"))
                }
            }
        }

        // 策略组环引用：A -> B -> A（含自引用）。运行时 resolve 有
        // 深度上限兜底（超限 REJECT），但配置期就应明确报错。
        let groupByName = Dictionary(p.groups.map { ($0.name, $0) },
                                     uniquingKeysWith: { first, _ in first })
        var reportedCycles = Set<String>()
        // 迭代 DFS：组链可达上万级（订阅生成），递归
        // 实现会栈溢出闪退；显式栈与递归语义等价。
        for g in p.groups {
            var path: [String] = [g.name]
            var onPath: Set<String> = [g.name]
            var stack: [(name: String, nextChild: Int)] =
                [(g.name, 0)]
            while let top = stack.last {
                guard let group = groupByName[top.name] else {
                    stack.removeLast()
                    path.removeLast()
                    onPath.remove(top.name)
                    continue
                }
                if top.nextChild >= group.members.count {
                    stack.removeLast()
                    path.removeLast()
                    onPath.remove(top.name)
                    continue
                }
                stack[stack.count - 1].nextChild += 1
                let member = group.members[top.nextChild]
                guard groupByName[member] != nil else { continue }
                if onPath.contains(member) {
                    let cycle = (path.drop(
                        while: { $0 != member }) + [member])
                        .joined(separator: " -> ")
                    if reportedCycles.insert(cycle).inserted {
                        issues.append(.init(
                            level: .error, line: 0,
                            message: "策略组环引用：\(cycle)"))
                    }
                    continue
                }
                path.append(member)
                onPath.insert(member)
                stack.append((member, 0))
            }
        }

        // iOS 平台不支持的 [General] 键：写了 true 也明确
        // 警告不生效，不静默假装（网关/ICMP 转发需系统级
        // 权限，hide-vpn-icon 无公开 API）。
        for key in ["icmp-forwarding", "gateway-restricted-to-lan",
                    "hide-vpn-icon"]
        where ProxyNode.isTruthyOption(p.general[key]) {
            issues.append(.init(
                level: .warning, line: 0,
                message: "[General] \(key)=true 在 iOS 上"
                    + "不支持，运行时忽略"))
        }
        // [General] 枚举/数值键校验（手册值域）：非法值
        // 明确报错，不静默回退默认。
        if let raw = p.general["ipv6-vif"], !raw.isEmpty,
           !["disabled", "auto", "always", "off"].contains(
               raw.trimmingCharacters(in: .whitespaces)
                   .lowercased()) {
            issues.append(.init(
                level: .error, line: 0,
                message: "[General] ipv6-vif=\(raw) 无效"
                    + "（应为 disabled/auto/always）"))
        }
        if let raw = p.general[
            "udp-policy-not-supported-behaviour"],
           !raw.isEmpty,
           !["REJECT", "DIRECT"].contains(
               raw.trimmingCharacters(in: .whitespaces)
                   .uppercased()) {
            issues.append(.init(
                level: .error, line: 0,
                message: "[General] "
                    + "udp-policy-not-supported-behaviour=\(raw) "
                    + "无效（应为 REJECT/DIRECT）"))
        }
        if let raw = p.general["compatibility-mode"],
           !raw.isEmpty,
           Int(raw.trimmingCharacters(in: .whitespaces))
               .map({ !(0...5).contains($0) }) ?? true {
            issues.append(.init(
                level: .error, line: 0,
                message: "[General] compatibility-mode=\(raw) "
                    + "无效（应为 0-5 整数）"))
        }
        for key in ["wifi-access-http-port",
                    "wifi-access-socks5-port"] {
            if let raw = p.general[key], !raw.isEmpty,
               Int(raw.trimmingCharacters(in: .whitespaces))
                   .map({ !(1...65535).contains($0) }) ?? true {
                issues.append(.init(
                    level: .error, line: 0,
                    message: "[General] \(key)=\(raw) 无效"
                        + "（应为 1-65535 端口）"))
            }
        }
        if let raw = p.general["test-timeout"], !raw.isEmpty,
           Double(raw.trimmingCharacters(in: .whitespaces))
               .map({ $0 <= 0 || $0 > 300 }) ?? true {
            issues.append(.init(
                level: .error, line: 0,
                message: "[General] test-timeout=\(raw) 无效"
                    + "（应为 0-300 秒的数字）"))
        }
        if let raw = p.general["proxy-test-udp"], !raw.isEmpty {
            let parts = raw.split(separator: "@")
            if parts.count != 2
                || !GeoIPDatabase.isIPAddress(
                    String(parts[1]).trimmingCharacters(
                        in: .whitespaces)) {
                issues.append(.init(
                    level: .error, line: 0,
                    message: "[General] proxy-test-udp=\(raw) "
                        + "无效（应为 hostname@ipv4）"))
            }
        }
        // Mac 专属 [General] 键：iOS 运行时忽略，明确警告。
        for key in ["http-listen", "socks5-listen",
                    "set-system-socks-proxy", "read-etc-hosts",
                    "always-raw-tcp-keywords", "show-error-page",
                    "subnet-exp-wifi-always-match",
                    "vif-lockdown"]
        where p.general[key] != nil {
            issues.append(.init(
                level: .warning, line: 0,
                message: "[General] \(key) 为 Surge Mac 专属，"
                    + "iOS 运行时忽略"))
        }
        // Wi-Fi/蜂窝并用设置值域：wifi-assist/all-hybrid
        // 为布尔，cellular-fallback 为 wifi-assist/
        // hybrid/off；[SSID Setting] 行内同键同校验。
        // 非法值明确报错，不静默当关闭。
        for key in ["wifi-assist", "all-hybrid"] {
            if let raw = p.general[key], !raw.isEmpty,
               !["true", "false", "1", "0", "yes", "no",
                 "on", "off"].contains(
                    raw.trimmingCharacters(in: .whitespaces)
                        .lowercased()) {
                issues.append(.init(
                    level: .error, line: 0,
                    message: "[General] \(key)=\(raw) 无效"
                        + "（应为 true/false）"))
            }
        }
        if let raw = p.general["cellular-fallback"],
           !raw.isEmpty,
           !NetworkInterfacePolicy
               .isValidCellularFallbackValue(raw) {
            issues.append(.init(
                level: .error, line: 0,
                message: "[General] cellular-fallback=\(raw) "
                    + "无效（应为 wifi-assist/hybrid/off）"))
        }
        for (network, value) in p.ssidSettings {
            // 行形如 cellular-fallback=wifi-assist,
            // dns-server=...：逐参数查 cellular-fallback。
            for part in value.split(separator: ",") {
                let piece = part.trimmingCharacters(
                    in: .whitespaces)
                guard let eq = piece.firstIndex(of: "=")
                else { continue }
                let key = piece[..<eq]
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                let paramValue = String(
                    piece[piece.index(after: eq)...])
                    .trimmingCharacters(in: .whitespaces)
                if key == "cellular-fallback",
                   !NetworkInterfacePolicy
                       .isValidCellularFallbackValue(paramValue) {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "[SSID Setting] \(network) "
                            + "cellular-fallback=\(paramValue) "
                            + "无效（应为 wifi-assist/hybrid/off）"))
                }
                if ["wifi-assist", "all-hybrid"].contains(key),
                   !["true", "false", "1", "0", "yes", "no",
                     "on", "off"].contains(
                        paramValue.lowercased()) {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "[SSID Setting] \(network) "
                            + "\(key)=\(paramValue) 无效"
                            + "（应为 true/false）"))
                }
            }
        }
        // block-quic 值校验（[General] 与每策略）：非法值
        // 明确报错，不静默当 auto/per-policy。执行语义在
        // BlockQUICDecider + UDPRelay（UDP/443 阻断）。
        if let raw = p.general["block-quic"], !raw.isEmpty,
           !BlockQUICDecider.isValidGeneralValue(raw) {
            issues.append(.init(level: .error, line: 0,
                message: "[General] block-quic=\(raw) 无效"
                    + "（应为 per-policy/all-proxy/all/always-allow）"))
        }
        // 协议选项校验：未实现/不安全组合明确警告，不静默。
        for node in p.proxies {
            // 每节点 hybrid/interface 值域（按节点单独
            // 设置并用/接口）：非法明确报错。
            do {
                try Upstream.validateNetworkOptions(node: node)
            } catch {
                issues.append(.init(
                    level: .error, line: 0, message: "\(error)"))
            }
            // underlying-proxy 上一跳存在性：节点/组/
            // 内置 CELLULAR/CELLULAR-ONLY/HYBRID/
            // NO-HYBRID/DIRECT 均合法；REJECT 不可作
            // 上一跳；不存在明确报错（此前只在建连时报）。
            if let underlying = node.option("underlying-proxy")?
                .trimmingCharacters(in: .whitespaces),
               !underlying.isEmpty {
                if underlying.uppercased() == "REJECT" {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "节点 \(node.name) "
                            + "underlying-proxy 不能为 REJECT"))
                } else if !isKnownPolicy(underlying) {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "节点 \(node.name) "
                            + "underlying-proxy=\(underlying) "
                            + "节点/组不存在"))
                }
            }
            if let raw = node.option("block-quic"), !raw.isEmpty,
               !BlockQUICDecider.isValidPolicyValue(raw),
               ![.vless, .hysteria2, .tuic, .snell, .wireguard,
                 .tailscale, .trusttunnel, .masque,
                 .shadowquic].contains(node.kind) {
                issues.append(.init(level: .error, line: 0,
                    message: "节点 \(node.name) block-quic=\(raw) "
                        + "无效（应为 auto/on/off/adaptive）"))
            }
            if let raw = node.option("test-timeout"),
               !raw.isEmpty,
               Double(raw.trimmingCharacters(in: .whitespaces))
                   .map({ $0 <= 0 || $0 > 300 }) ?? true {
                issues.append(.init(
                    level: .error, line: 0,
                    message: "节点 \(node.name) test-timeout=\(raw) "
                        + "无效（应为 0-300 秒的数字）"))
            }
            if let raw = node.option("test-url"), !raw.isEmpty,
               LatencyTester.resolveTestURL(groupURL: raw) != raw {
                issues.append(.init(
                    level: .warning, line: 0,
                    message: "节点 \(node.name) test-url=\(raw) "
                        + "无效，测速将回退默认测试地址"))
            }
            if node.kind == .vmess {
                let method = (node.option("encrypt-method") ?? "").lowercased()
                if method == "none" {
                    issues.append(.init(level: .warning, line: 0,
                        message: "vmess 节点 \(node.name) encrypt-method=none 无加密，仅建议在 TLS 传输内使用"))
                }
                for key in ["alter-id", "alterid", "aid"] {
                    if let raw = node.option(key), !raw.isEmpty,
                       Int(raw.trimmingCharacters(
                           in: .whitespaces)) == nil {
                        issues.append(.init(level: .error, line: 0,
                            message: "vmess 节点 \(node.name) alterId=\(raw) 非法"))
                    }
                }
            }
            if node.kind == .ss,
               let method = node.option("encrypt-method")?.lowercased(),
               method.hasPrefix("2022-"),
               let password = node.password {
                let keyLength = method.contains("aes-128") ? 16 : 32
                if (try? Shadowsocks2022.parsePSK(password, keyLength: keyLength)) == nil {
                    issues.append(.init(level: .error, line: 0,
                        message: "ss 节点 \(node.name) 2022 PSK 应为 \(keyLength) 字节密钥的 base64 编码"))
                }
            }
            if [.trojan, .vless, .vmess].contains(node.kind) {
                let transport = (node.option("transport")
                                 ?? node.option("type") ?? "").lowercased()
                if !transport.isEmpty,
                   !["tcp", "ws", "websocket", "grpc", "gun"].contains(transport) {
                    issues.append(.init(level: .error, line: 0,
                        message: "节点 \(node.name) 传输 type=\(transport) 未实现（支持 tcp/ws/grpc）"))
                }
            }
            // Vision/REALITY/Hysteria2/TUIC/Snell/WireGuard/
            // Tailscale/TrustTunnel/MASQUE/ShadowQUIC 参数
            // 校验（未知参数、未编译 Rust 库均明确提示
            // 不静默）。
            if [.vless, .hysteria2, .tuic, .snell, .wireguard,
                .tailscale, .trusttunnel, .masque,
                .shadowquic].contains(node.kind) {
                for message in RustProtocols.validationIssues(node: node) {
                    // 仅实验性/未实测与未编入降为警告；
                    // snell v6 的硬错误（psk 长度/obfs/mode）
                    // 保持 error，不因含 "snell v6" 被误降级。
                    let isExperimental =
                        message.contains("实验性")
                        || message.contains("未实测")
                    let isNotCompiled = message.contains("未编译进本构建")
                        || message.contains("需 RUST_PROTOCOLS_ENABLED")
                    issues.append(.init(
                        level: (isExperimental || isNotCompiled)
                            ? .warning : .error,
                        line: 0, message: message))
                }
            }
        }

        for r in p.rules where !isKnownPolicy(r.policy) {
            issues.append(.init(level: .error, line: 0, message: "规则引用了不存在的策略 \(r.policy)：\(r.raw)"))
        }
        if !p.rules.contains(where: { $0.type == "FINAL" }) {
            issues.append(.init(level: .warning, line: 0, message: "没有 FINAL 规则，未命中流量将默认 DIRECT"))
        }
        if let finalIndex = p.rules.firstIndex(where: { $0.type == "FINAL" }),
           finalIndex != p.rules.count - 1 {
            issues.append(.init(level: .warning, line: 0,
                                message: "FINAL 规则不在最后，其后的规则永远不会命中"))
        }

        // 占位/受限规则与正则安全：明确警告，不静默。
        // 逻辑规则递归校验子规则（SCRIPT 引用、端口表达式等）。
        func validateRule(_ r: Rule, depth: Int = 0) {
            // 子规则深度解析期已限 10，程序化构造的
            // 深嵌套在此兜底，防递归栈溢出。
            guard depth <= 32 else { return }
            // pre-matching 仅 REJECT 家族优先求值（手册）；
            // 其它策略写了也不提前，按普通顺序并警告。
            if r.options["pre-matching"] == "true",
               !r.policy.isEmpty,
               RejectVariant(policyName: r.policy) == nil {
                issues.append(.init(
                    level: .warning, line: 0,
                    message: "pre-matching 仅 REJECT 家族生效，"
                        + "该规则按普通顺序求值：\(r.raw)"))
            }
            switch r.type {
            case "AND", "OR", "NOT":
                for sub in r.subrules {
                validateRule(sub, depth: depth + 1)
            }
            case "PROCESS-NAME":
                issues.append(.init(
                    level: .warning, line: 0,
                    message: "PROCESS-NAME 在 iOS 无系统 API 取得进程名，永不命中：\(r.raw)"))
            case "DEVICE-NAME", "MAC-ADDRESS":
                issues.append(.init(
                    level: .warning, line: 0,
                    message: "\(r.type) 仅当入站上下文提供设备标识时命中，iOS 本机流量取不到、不命中：\(r.raw)"))
            case "USER-AGENT":
                issues.append(.init(
                    level: .warning, line: 0,
                    message: "USER-AGENT 仅在 HTTP 代理路径（客户端带 UA 头时）生效，UDP/DNS/TUN 路径不命中：\(r.raw)"))
            case "URL-REGEX":
                if let reason = RegexSafety.rejectionReason(pattern: r.value) {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "URL-REGEX \(reason)，该规则永不命中：\(r.raw)"))
                } else {
                    issues.append(.init(
                        level: .warning, line: 0,
                        message: "URL-REGEX 仅普通 HTTP 请求有完整 URL，CONNECT/UDP/DNS/TUN 路径不命中：\(r.raw)"))
                }
            case "PROTOCOL":
                // 手册 PROTOCOL 值集：TCP 伞形含 HTTP/HTTPS/
                // MTProto/DOH/DOT/SOCKS5，UDP 伞形含 QUIC/
                // STUN/DNS/DOQ/DOH3（RuleEngine 伞形匹配）；
                // STUN/QUIC 由 UDP 载荷分类判定
                // （Core/NetworkProbes UDPProtocolClassifier）。
                let supported = ["HTTP", "HTTPS", "TCP", "UDP",
                                 "QUIC", "STUN", "MTPROTO", "DOH",
                                 "DOH3", "DOQ", "DOT", "DNS"]
                if !supported.contains(r.value.uppercased()) {
                    issues.append(.init(
                        level: .warning, line: 0,
                        message: "PROTOCOL,\(r.value) 不是手册 PROTOCOL 值（支持 HTTP/HTTPS/TCP/UDP/QUIC/STUN/MTProto/DOH/DOH3/DOQ/DOT/DNS），永不命中：\(r.raw)"))
                }
            case "DEST-PORT", "SRC-PORT", "IN-PORT":
                if !RuleEngine.isValidPortExpression(r.value) {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "\(r.type) 端口表达式无效（单端口/范围/>/</>=/<=）：\(r.raw)"))
                }
            case "SRC-IP":
                if !RuleEngine.isValidIPOrCIDR(r.value) {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "SRC-IP 值不是合法 IP/CIDR：\(r.raw)"))
                }
            case "IP-ASN":
                issues.append(.init(
                    level: .warning, line: 0,
                    message: "IP-ASN 需要 [General] asn-db-url 提供 ASN MMDB，未配置时永不命中：\(r.raw)"))
            case "SCRIPT":
                if let script = p.scripts.first(where: { $0.name == r.value }) {
                    if script.type.lowercased() != "rule" {
                        issues.append(.init(
                            level: .error, line: 0,
                            message: "SCRIPT 规则引用的脚本 \(r.value) 类型应为 rule，实际为 \(script.type)"))
                    }
                } else {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "SCRIPT 规则引用的脚本不存在：\(r.value)"))
                }
            default:
                break
            }
        }
        for r in p.rules { validateRule(r) }
        for (_, subs) in p.rulesetSections {
            for r in subs { validateRule(r) }
        }
        // 服务端/网关段落：[MTProto] 内置服务端已实现
        // （Tunnel/MTProtoServer，Obfuscated2 + DC 选择 +
        // 规则决策转发），配置有效不再警告、无效给具体
        // 错误；其余段落平台说明（原文保留，不冒充已运行）。
        for (section, _) in p.serverSections {
            if section == "mtproto" {
                do {
                    if let config = try MTProtoServerConfig.parse(
                        profile: p) {
                        for warning in config.warnings {
                            issues.append(.init(
                                level: .warning, line: 0,
                                message: "[MTProto] \(warning)"))
                        }
                    }
                } catch {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "\(error)"))
                }
                continue
            }
            if section == "ponte" {
                // Ponte 经 Tailscale 实现（Core/Ponte.swift）：
                // 承载节点/别名/中继键校验在此统一报告。
                for issue in Ponte.validationIssues(profile: p) {
                    issues.append(.init(
                        level: issue.isError ? .error : .warning,
                        line: 0, message: issue.message))
                }
                continue
            }
            let note: String
            switch section {
            case "dhcp":
                note = "[DHCP] 为 Mac 网关模式功能，iOS 扩展无法提供 DHCP 服务，已保留原文不生效"
            case "snell server":
                note = "[Snell Server] 内置服务端未运行（iOS 扩展监听局域网受限），已保留原文"
            default:
                note = "[\(section)] 已保留原文"
            }
            issues.append(.init(level: .warning, line: 0, message: note))
        }
        // 无 [Ponte] 段但规则/组用了 DEVICE:：同样校验
        // 承载 tailscale 节点（有段时已在上方报告）。
        if p.serverSections["ponte"] == nil {
            for issue in Ponte.validationIssues(profile: p) {
                issues.append(.init(
                    level: issue.isError ? .error : .warning,
                    line: 0, message: issue.message))
            }
        }

        for rule in p.urlRewrites {
            if let reason = RegexSafety.rejectionReason(pattern: rule.pattern) {
                issues.append(.init(level: .error, line: 0,
                                    message: "URL Rewrite \(reason)，该行将被跳过：\(rule.raw)"))
            }
        }
        for rule in p.headerRewrites {
            if let reason = RegexSafety.rejectionReason(pattern: rule.pattern) {
                issues.append(.init(level: .error, line: 0,
                                    message: "Header Rewrite \(reason)，该行将被跳过：\(rule.raw)"))
            }
            if rule.operation.lowercased() == "header-replace-regex",
               let find = rule.headerValue,
               let reason = RegexSafety.rejectionReason(pattern: find) {
                issues.append(.init(level: .error, line: 0,
                                    message: "Header Rewrite 查找正则 \(reason)，该行将被跳过：\(rule.raw)"))
            }
        }
        for script in p.scripts {
            if let pattern = script.pattern,
               let reason = RegexSafety.rejectionReason(pattern: pattern) {
                issues.append(.init(level: .error, line: 0,
                                    message: "脚本 \(script.name) pattern \(reason)，永不命中"))
            }
        }

        // MITM ca-p12 / ca-passphrase 配对检查（值本身不在此校验/展示）。
        let hasP12 = !(p.mitm.options["ca-p12"] ?? "").isEmpty
        let hasPassphrase = p.mitm.options["ca-passphrase"] != nil
        if hasPassphrase, !hasP12 {
            issues.append(.init(level: .warning, line: 0,
                                message: "[MITM] 写了 ca-passphrase 但没有 ca-p12，口令不会生效"))
        }
        if hasP12, !hasPassphrase {
            issues.append(.init(level: .warning, line: 0,
                                message: "[MITM] ca-p12 未写 ca-passphrase，将按空口令尝试导入"))
        }

        // 组行 url=/test-url= 为旧参数，手册明确无效果：
        // 测试 URL 按节点 test-url > [General]
        // proxy-test-url/internet-test-url 解析
        // （LatencyTester.testGroup），此处不警告。
        // 新组类型与段落的校验提示。
        for g in p.groups {
            switch g.kind {
            case .smart:
                // Smart 算法已按手册语义实现（真实连接首字节
                // 时间加权评分/失败惩罚/per-site 记忆/retry
                // 顺序，见 RuleEngine），不再逐组刷警告。
                break
            case .subnet:
                for condition in g.conditions.keys {
                    let upper = condition.uppercased()
                    if upper.hasPrefix("ROUTER:")
                        || upper.hasPrefix("MCCMNC:") {
                        issues.append(.init(
                            level: .warning, line: 0,
                            message: "subnet 组 \(g.name) 条件 \(condition) 依赖网关/运营商快照，取不到时不命中（ROUTER 取 NWPath 网关、MCCMNC 取 CoreTelephony）"))
                    }
                }
            case .loadBalance:
                if g.boolOption("persistent") {
                    issues.append(.init(
                        level: .warning, line: 0,
                        message: "load-balance 组 \(g.name) persistent=true：同目标主机固定同一成员（跨进程持久化，24 小时过期）"))
                }
            default:
                break
            }
        }
        var panelNames = Set<String>()
        for panel in p.panels {
            if !panelNames.insert(panel.name).inserted {
                issues.append(.init(level: .error, line: 0,
                                    message: "Panel 名重复：\(panel.name)"))
            }
            if let style = panel.style,
               !["good", "info", "alert", "error"].contains(style.lowercased()) {
                issues.append(.init(level: .warning, line: 0,
                                    message: "Panel \(panel.name) style 应为 good/info/alert/error，实际为 \(style)"))
            }
            if let scriptName = panel.scriptName {
                if let script = p.scripts.first(where: { $0.name == scriptName }) {
                    if script.type.lowercased() != "generic" {
                        issues.append(.init(
                            level: .error, line: 0,
                            message: "Panel \(panel.name) 引用的脚本 \(scriptName) 类型应为 generic，实际为 \(script.type)"))
                    }
                } else {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "Panel \(panel.name) 引用的脚本不存在：\(scriptName)"))
                }
            }
        }
        for host in p.hosts {
            let value = host.value
            if value.lowercased().hasPrefix("script:") {
                let name = String(value.dropFirst("script:".count))
                if let script = p.scripts.first(where: { $0.name == name }) {
                    if script.type.lowercased() != "dns" {
                        issues.append(.init(
                            level: .error, line: 0,
                            message: "[Host] \(host.pattern) 引用的脚本 \(name) 类型应为 dns，实际为 \(script.type)"))
                    }
                } else {
                    issues.append(.init(
                        level: .error, line: 0,
                        message: "[Host] \(host.pattern) 引用的 DNS 脚本不存在：\(name)"))
                }
            }
        }
        for rule in p.mapLocals {
            if let reason = RegexSafety.rejectionReason(pattern: rule.pattern) {
                issues.append(.init(level: .error, line: 0,
                                    message: "Map Local \(reason)，该行将被跳过：\(rule.raw)"))
            }
            if rule.dataType == "base64", let data = rule.data,
               Data(base64Encoded: data) == nil {
                issues.append(.init(level: .error, line: 0,
                                    message: "Map Local base64 data 无效，该行将被跳过：\(rule.raw)"))
            }
        }
        let jqReport = JQEngine.libraryModulesWithReport(
            fromSections: p.unknownSections)
        let jqModules = jqReport.modules
        for message in jqReport.issues {
            issues.append(.init(level: .warning, line: 0,
                                message: message))
        }
        for rule in p.bodyRewrites {
            if let reason = RegexSafety.rejectionReason(pattern: rule.pattern) {
                issues.append(.init(level: .error, line: 0,
                                    message: "Body Rewrite \(reason)，该行将被跳过：\(rule.raw)"))
            }
            if !rule.phase.hasSuffix("-jq") {
                for replacement in rule.replacements {
                    if let reason = RegexSafety.rejectionReason(
                        pattern: replacement.find) {
                        issues.append(.init(
                            level: .error, line: 0,
                            message: "Body Rewrite 查找正则 \(reason)，该组替换将被跳过：\(rule.raw)"))
                    }
                }
            } else {
                // jq 程序加载期校验（含 import/include
                // 内嵌库解析）：缺库/语法错误明确报出，
                // 不等请求命中才静默不生效。
                for replacement in rule.replacements {
                    do {
                        try JQEngine.validate(
                            program: JQSubset
                                .normalizedExpression(
                                    replacement.find),
                            modules: jqModules)
                    } catch {
                        issues.append(.init(
                            level: .error, line: 0,
                            message: "Body Rewrite jq 无效"
                                + "（\(error)），该组替换将"
                                + "被跳过：\(rule.raw)"))
                    }
                }
            }
        }

        // DNS 配置问题纳入校验报告：[General] dns-server /
        // encrypted-dns-server 解析问题与 [DNS Server] /
        // [DNS Rule] 段问题（此前只在运行时记日志，校验
        // 报告看不到）。均为警告：无效项已被忽略/回退。
        for message in DNSConfig.parse(general: p.general).issues {
            issues.append(.init(level: .warning, line: 0,
                                message: message))
        }
        for message in DNSRuleEngine(profile: p).issues {
            issues.append(.init(level: .warning, line: 0,
                                message: message))
        }

        return issues
    }

    // MARK: - 工具

    static func stripComment(_ s: String) -> String {
        // 手册：注释以 #、;、// 开头；行内注释须在分隔符前有
        // 至少一个空格。引号内的分隔符不算注释（密码/正则保护），
        // URL 里的 // 前无空格，不误伤。
        let t = s.trimmingCharacters(in: importWhitespace)
        if t.hasPrefix("#") || t.hasPrefix("//")
            || t.hasPrefix(";") || t.hasPrefix("；") {
            return ""
        }
        var quote: Character?
        var escaped = false
        var prev: Character?
        // 上一个非空白字符：判断引号是否在值开头。
        // 旧实现对每个引号都截取并 trim 前缀，长行
        // 多引号时 O(n^2)，导入大配置会卡死。
        var lastNonSpace: Character?
        var idx = s.startIndex
        while idx < s.endIndex {
            let ch = s[idx]
            if escaped { escaped = false; prev = ch
                if ch != " " && ch != "\t" { lastNonSpace = ch }
                idx = s.index(after: idx); continue }
            if ch == "\\", quote != nil {
                escaped = true; prev = ch; lastNonSpace = ch
                idx = s.index(after: idx); continue
            }
            if let q = quote {
                if ch == q { quote = nil }
                prev = ch
                if ch != " " && ch != "\t" { lastNonSpace = ch }
                idx = s.index(after: idx); continue
            }
            if ch == "\"" || ch == "'" {
                // 仅值开头的引号进入引号态（与 splitCSV 一致）。
                if lastNonSpace == nil || lastNonSpace == "="
                    || lastNonSpace == "," { quote = ch }
                prev = ch; lastNonSpace = ch
                idx = s.index(after: idx); continue
            }
            if prev == " " || prev == "\t" || prev == "\u{3000}" {
                if ch == "#" || ch == ";" || ch == "；" {
                    return String(s[..<s.index(before: idx)])
                }
                if ch == "/" {
                    let next = s.index(after: idx)
                    if next < s.endIndex, s[next] == "/" {
                        return String(s[..<s.index(before: idx)])
                    }
                }
            }
            prev = ch
            if ch != " " && ch != "\t" && ch != "\u{3000}" {
                lastNonSpace = ch
            }
            idx = s.index(after: idx)
        }
        return s
    }

    /// 顶层逗号切分（引号与括号感知），供 DNS 规则等复用。
    static func splitTopLevel(_ s: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var depth = 0
        var quote: Character?
        var escaped = false
        var lastNonSpace: Character?
        for ch in s {
            if escaped {
                current.append(ch)
                escaped = false
                if ch != " " && ch != "\t" { lastNonSpace = ch }
                continue
            }
            if ch == "\\", quote != nil {
                current.append(ch)
                escaped = true
                lastNonSpace = ch
                continue
            }
            if let q = quote {
                current.append(ch)
                if ch == q { quote = nil }
                if ch != " " && ch != "\t" { lastNonSpace = ch }
                continue
            }
            switch ch {
            case "\"", "'":
                if lastNonSpace == nil || lastNonSpace == "="
                    || lastNonSpace == "(" || lastNonSpace == "," {
                    quote = ch
                }
                current.append(ch)
            case "(":
                depth += 1
                current.append(ch)
            case ")":
                depth = max(0, depth - 1)
                current.append(ch)
            case "," where depth == 0:
                parts.append(current.trimmingCharacters(
                    in: importWhitespace))
                current = ""
                lastNonSpace = nil
                continue
            default:
                current.append(ch)
            }
            if ch != " " && ch != "\t" && ch != "\u{3000}" {
                lastNonSpace = ch
            }
        }
        parts.append(current.trimmingCharacters(
            in: importWhitespace))
        return parts.filter { !$0.isEmpty }
    }

    static func parseBool(_ raw: String) -> Bool? {
        switch raw.lowercased() {
        case "true", "yes", "on", "1": return true
        case "false", "no", "off", "0": return false
        default: return nil
        }
    }

    /// 逻辑表达式子项：((A),(B)) -> ["A", "B"]。
    static func logicalChildren(_ expression: String) -> [String] {
        let trimmed = expression.trimmingCharacters(in: .whitespaces)
        guard trimmed.hasPrefix("("), trimmed.hasSuffix(")") else {
            return [trimmed]
        }
        let inner = String(trimmed.dropFirst().dropLast())
        return splitTopLevel(inner).map { part in
            let t = part.trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("("), t.hasSuffix(")") {
                return String(t.dropFirst().dropLast())
            }
            return t
        }
    }

    static func splitCSV(_ s: String) -> [String] {
        // 无半角逗号时全角逗号作分隔（MITM hostname 等
        // 中文输入法列表）；混排时全角逗号保留在值内。
        let text = s.contains(",") ? s
            : s.replacingOccurrences(of: "，", with: ",")
                .replacingOccurrences(of: "、", with: ",")
        return text.split(separator: ",")
            .map { $0.trimmingCharacters(in: importWhitespace) }
            .filter { !$0.isEmpty }
    }

    /// 引号感知切分：双引号/单引号内的逗号不切分，引号本身保留
    /// （由调用方按需剥离）。引号内 \" / \' 转义不结束引号。
    /// 用于 [Script] 与 URL-REGEX 规则（pattern 可含逗号）。
    static func splitCSVRespectingQuotes(_ s: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var quote: Character?
        var escaped = false
        // 上一个非空白字符判引号位置，避免逐引号 trim
        // 前缀的 O(n^2)（长行多引号导入卡死）。
        var lastNonSpace: Character?
        for ch in s {
            if escaped {
                current.append(ch)
                escaped = false
                if ch != " " && ch != "\t" { lastNonSpace = ch }
                continue
            }
            if ch == "\\", quote != nil {
                current.append(ch)
                escaped = true
                lastNonSpace = ch
                continue
            }
            if let q = quote {
                current.append(ch)
                if ch == q { quote = nil }
                if ch != " " && ch != "\t" { lastNonSpace = ch }
                continue
            }
            if ch == "\"" || ch == "'" {
                // 仅当引号出现在值开头（= 之后或片段开头）才进入引号态，
                // 避免 pattern 里的撇号（如 don't）误吞后续逗号。
                if lastNonSpace == nil || lastNonSpace == "=" {
                    quote = ch
                }
                current.append(ch)
                lastNonSpace = ch
                continue
            }
            if ch == "," {
                parts.append(current.trimmingCharacters(
                    in: importWhitespace))
                current = ""
                lastNonSpace = nil
                continue
            }
            current.append(ch)
            if ch != " " && ch != "\t" && ch != "\u{3000}" {
                lastNonSpace = ch
            }
        }
        parts.append(current.trimmingCharacters(
            in: importWhitespace))
        return parts.filter { !$0.isEmpty }
    }
}
