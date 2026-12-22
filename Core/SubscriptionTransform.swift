import Foundation

/// Sub-Store 式订阅转换：policy-path 订阅节点
/// 并入策略组前，按组参数过滤/重命名，并可选跑
/// JS 脚本转换。参数写在 [Proxy Group] 行上
/// （Surge 风格段落文本，非 YAML），组编辑器
/// 有对应 UI 入口：
/// - sub-protocols=ss,trojan,vless：只保留这些
///   协议（ProxyNode.Kind rawValue，逗号分隔；
///   hy2 别名认 hysteria2）；
/// - sub-filter=<正则>：节点名命中才保留；
/// - sub-exclude-filter=<正则>：节点名命中剔除
///   （优先级高于 sub-filter）；
/// - sub-rename-pattern=<正则> +
///   sub-rename-template=<模板>：正则替换改名，
///   模板支持 $1..$9 捕获引用与 {name}/{index}/
///   {protocol} 占位；只给 template 无 pattern
///   时按模板格式化（{name} 为原名）。
/// - sub-script-b64=<base64>：JS 脚本转换源码
///   （base64 内嵌随配置走，App/隧道同源、无需
///   另同步脚本文件；组编辑器「JS 脚本转换」页
///   编辑原文、保存时编码）。脚本契约与沙箱
///   上限见 SubscriptionScriptTransform；
/// - sub-script-timeout=<秒>：脚本时限，默认
///   2 秒、最高 5 秒。
/// 顺序：声明式过滤/重命名先行，JS 拿到结果做
/// 最后一道转换，两者并存。正则非法时该项不
/// 生效并由 validate() 报告（不静默把整组节点
/// 过滤没）；JS 失败（异常/超时/输出非法）保留
/// 声明式转换后的节点并报错，不丢订阅。改名后
/// 重名自动加 " 2"/" 3" 后缀；改名为空回退原名。
/// 未做的 Sub-Store 能力：远程订阅合并/去重
/// 策略、流量信息改名、异步脚本等。
public struct SubscriptionTransform: Equatable, Sendable {
    public var protocols: [String]
    public var includePattern: String?
    public var excludePattern: String?
    public var renamePattern: String?
    public var renameTemplate: String?
    /// JS 脚本源码的 base64（sub-script-b64 原文，
    /// 解码失败也保留原文供 validate 报告）。
    public var scriptBase64: String?
    /// sub-script-timeout 原文（validate 报告
    /// 非法值；scriptTimeout 给钳制后的时限）。
    public var scriptTimeoutRaw: String?

    public static let optionKeys = [
        "sub-protocols", "sub-filter",
        "sub-exclude-filter", "sub-rename-pattern",
        "sub-rename-template", "sub-script-b64",
        "sub-script-timeout",
    ]

    public init(protocols: [String] = [],
                includePattern: String? = nil,
                excludePattern: String? = nil,
                renamePattern: String? = nil,
                renameTemplate: String? = nil,
                scriptSource: String? = nil,
                scriptTimeout: TimeInterval? = nil) {
        self.protocols = protocols
        self.includePattern = includePattern
        self.excludePattern = excludePattern
        self.renamePattern = renamePattern
        self.renameTemplate = renameTemplate
        self.scriptBase64 = scriptSource.map(
            Self.encodeScript)
        self.scriptTimeoutRaw = scriptTimeout.map {
            $0 == $0.rounded() ? String(Int($0)) : String($0)
        }
    }

    /// JS 脚本源码编码为配置行安全的 base64
    /// （无逗号/换行，组行解析不切错段）。
    public static func encodeScript(_ source: String) -> String {
        Data(source.utf8).base64EncodedString()
    }

    /// 解码后的 JS 脚本源码；未配置或 base64/
    /// UTF-8 非法时 nil（区分靠 scriptBase64）。
    public var scriptSource: String? {
        guard let scriptBase64,
              let data = Data(base64Encoded: scriptBase64)
        else { return nil }
        return String(data: data, encoding: .utf8)
    }

    /// 脚本时限：未写/非法回退默认，钳制到
    /// (0, maxTimeout]。
    public var scriptTimeout: TimeInterval {
        guard let raw = scriptTimeoutRaw,
              let value = TimeInterval(raw), value > 0
        else {
            return SubscriptionScriptTransform.defaultTimeout
        }
        return min(value,
                   SubscriptionScriptTransform.maxTimeout)
    }

    public init(options: [String: String]) {
        func value(_ key: String) -> String? {
            let raw = options[key]?.trimmingCharacters(
                in: .whitespaces)
            return (raw?.isEmpty == false) ? raw : nil
        }
        protocols = (value("sub-protocols") ?? "")
            .split(separator: ",")
            .map {
                Self.normalizedProtocol(
                    $0.trimmingCharacters(in: .whitespaces))
            }
            .filter { !$0.isEmpty }
        includePattern = value("sub-filter")
        excludePattern = value("sub-exclude-filter")
        renamePattern = value("sub-rename-pattern")
        renameTemplate = value("sub-rename-template")
        scriptBase64 = value("sub-script-b64")
        scriptTimeoutRaw = value("sub-script-timeout")
    }

    /// 是否有声明式过滤/重命名（JS 脚本不算）。
    public var hasDeclarative: Bool {
        !protocols.isEmpty || includePattern != nil
            || excludePattern != nil
            || renameTemplate != nil
    }

    public var isEmpty: Bool {
        !hasDeclarative && scriptBase64 == nil
    }

    static func normalizedProtocol(_ raw: String) -> String {
        let value = raw.trimmingCharacters(
            in: .whitespaces).lowercased()
        switch value {
        case "hy2", "hysteria": return "hysteria2"
        case "ss2022", "shadowsocks": return "ss"
        case "socks": return "socks5"
        default: return value
        }
    }

    /// 参数问题清单（UI 保存校验/配置校验用）。
    public func validate() -> [String] {
        var issues: [String] = []
        for (label, pattern) in [
            ("sub-filter", includePattern),
            ("sub-exclude-filter", excludePattern),
            ("sub-rename-pattern", renamePattern),
        ] {
            if let pattern,
               RegexSafety.compile(pattern) == nil {
                issues.append(
                    "\(label) 不是合法正则：\(pattern)")
            }
        }
        let known = Set(ProxyNode.Kind.allCasesForTransform)
        for proto in protocols where !known.contains(proto) {
            issues.append("sub-protocols 未知协议：\(proto)")
        }
        if renamePattern != nil, renameTemplate == nil {
            issues.append(
                "sub-rename-pattern 需配合 sub-rename-template")
        }
        if scriptBase64 != nil {
            if let source = scriptSource {
                if source.trimmingCharacters(
                    in: .whitespacesAndNewlines).isEmpty {
                    issues.append("JS 脚本转换脚本为空")
                } else if source.utf8.count
                    > SubscriptionScriptTransform
                        .maxSourceBytes {
                    issues.append(
                        "JS 脚本超过 "
                        + "\(SubscriptionScriptTransform.maxSourceBytes / 1024)"
                        + "KB 上限")
                }
            } else {
                issues.append(
                    "sub-script-b64 不是合法的 Base64/UTF-8 脚本")
            }
        }
        if let raw = scriptTimeoutRaw {
            if scriptBase64 == nil {
                issues.append(
                    "sub-script-timeout 需配合 JS 脚本转换")
            } else if let value = TimeInterval(raw) {
                if value <= 0
                    || value > SubscriptionScriptTransform
                        .maxTimeout {
                    issues.append(
                        "sub-script-timeout 应在 0 到 "
                        + "\(Int(SubscriptionScriptTransform.maxTimeout))"
                        + " 秒之间")
                }
            } else {
                issues.append(
                    "sub-script-timeout 不是合法秒数：\(raw)")
            }
        }
        return issues
    }

    /// 完整转换：声明式 apply 先行，JS 脚本
    /// （若配置）对结果做最后一道转换。JS 失败
    /// 时 result.nodes 为声明式转换后的节点
    /// （不丢订阅），error 说明原因，调用方记
    /// 日志/展示。无脚本时 error 为 nil。
    public func applyWithScript(nodes: [ProxyNode],
                                groupName: String)
        -> SubscriptionScriptResult {
        let declarative = apply(nodes: nodes)
        guard scriptBase64 != nil else {
            return SubscriptionScriptResult(
                nodes: declarative)
        }
        guard let source = scriptSource else {
            return SubscriptionScriptResult(
                nodes: declarative,
                error: "sub-script-b64 不是合法的 "
                    + "Base64/UTF-8 脚本，已保留转换前节点")
        }
        return SubscriptionScriptTransform.run(
            source: source, nodes: declarative,
            groupName: groupName, timeout: scriptTimeout)
    }

    /// 应用声明式转换：协议过滤 → 排除正则 →
    /// 保留正则 → 重命名 → 重名去重。节点数封顶
    /// 4096（订阅异常膨胀时守内存，与组装配口径
    /// 一致地截断而非整表丢弃）。仅配置 JS 脚本
    /// 时原样返回，脚本在 applyWithScript 里跑。
    public func apply(nodes: [ProxyNode]) -> [ProxyNode] {
        guard hasDeclarative else { return nodes }
        let include = includePattern.flatMap(
            RegexSafety.compile)
        let exclude = excludePattern.flatMap(
            RegexSafety.compile)
        let rename = renamePattern.flatMap(
            RegexSafety.compile)
        var result: [ProxyNode] = []
        result.reserveCapacity(min(nodes.count, 4096))
        var usedNames: Set<String> = []
        for node in nodes {
            if result.count >= 4096 { break }
            if !protocols.isEmpty,
               !protocols.contains(node.kind.rawValue) {
                continue
            }
            let nameRange = NSRange(
                node.name.startIndex..., in: node.name)
            if let exclude,
               exclude.firstMatch(in: node.name,
                                  range: nameRange) != nil {
                continue
            }
            if let include,
               include.firstMatch(in: node.name,
                                  range: nameRange) == nil {
                continue
            }
            var newName = node.name
            if let template = renameTemplate {
                if let rename {
                    newName = rename.stringByReplacingMatches(
                        in: node.name, range: nameRange,
                        withTemplate: template)
                } else if renamePattern == nil {
                    newName = template
                }
                newName = newName
                    .replacingOccurrences(
                        of: "{name}", with: node.name)
                    .replacingOccurrences(
                        of: "{index}",
                        with: String(result.count + 1))
                    .replacingOccurrences(
                        of: "{protocol}",
                        with: node.kind.rawValue)
                    .trimmingCharacters(in: .whitespaces)
                if newName.isEmpty { newName = node.name }
                // 配置行安全：逗号/等号会切错段。
                newName = SurgeParser.sanitizedPolicyName(
                    newName)
                if newName.isEmpty { newName = node.name }
            }
            if usedNames.contains(newName) {
                var n = 2
                while usedNames.contains("\(newName) \(n)") {
                    n += 1
                }
                newName = "\(newName) \(n)"
            }
            usedNames.insert(newName)
            result.append(newName == node.name ? node
                : ProxyNode(
                    name: newName, kind: node.kind,
                    host: node.host, port: node.port,
                    username: node.username,
                    password: node.password,
                    options: node.options))
        }
        return result
    }
}

extension ProxyNode.Kind {
    /// 转换协议过滤的已知协议名（Kind 无
    /// CaseIterable，手工列全与 Models 同步）。
    static var allCasesForTransform: [String] {
        ["direct", "reject", "http", "https", "socks5",
         "ss", "trojan", "vless", "vmess", "hysteria2",
         "tuic", "snell", "wireguard", "tailscale",
         "trusttunnel", "socks5-tls", "h2-connect",
         "anytls", "ssh", "masque", "ssr", "naive",
         "shadowquic"]
    }
}
