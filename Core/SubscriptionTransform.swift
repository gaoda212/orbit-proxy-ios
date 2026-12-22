import Foundation

/// Sub-Store 式订阅转换的实用子集（本地纯函数，
/// 不跑 JS 脚本）：policy-path 订阅节点并入策略组
/// 前，按组参数过滤/重命名。参数写在 [Proxy Group]
/// 行上（Surge 风格段落文本，非 YAML），组编辑器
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
/// 正则非法时该项不生效并由 validate() 报告
/// （不静默把整组节点过滤没）。改名后重名自动
/// 加 " 2"/" 3" 后缀；改名为空回退原名。
/// 未做的 Sub-Store 能力：JS 脚本转换、远程
/// 订阅合并/去重策略、流量信息改名等——脚本
/// 转换涉及在隧道进程跑任意 JS，内存/隔离
/// 成本高，本子集只做声明式过滤重命名。
public struct SubscriptionTransform: Equatable, Sendable {
    public var protocols: [String]
    public var includePattern: String?
    public var excludePattern: String?
    public var renamePattern: String?
    public var renameTemplate: String?

    public static let optionKeys = [
        "sub-protocols", "sub-filter",
        "sub-exclude-filter", "sub-rename-pattern",
        "sub-rename-template",
    ]

    public init(protocols: [String] = [],
                includePattern: String? = nil,
                excludePattern: String? = nil,
                renamePattern: String? = nil,
                renameTemplate: String? = nil) {
        self.protocols = protocols
        self.includePattern = includePattern
        self.excludePattern = excludePattern
        self.renamePattern = renamePattern
        self.renameTemplate = renameTemplate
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
    }

    public var isEmpty: Bool {
        protocols.isEmpty && includePattern == nil
            && excludePattern == nil
            && renameTemplate == nil
    }

    static func normalizedProtocol(_ raw: String) -> String {
        switch raw.lowercased() {
        case "hy2", "hysteria": return "hysteria2"
        case "ss2022", "shadowsocks": return "ss"
        case "socks": return "socks5"
        default: return raw.lowercased()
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
        return issues
    }

    /// 应用转换：协议过滤 → 排除正则 → 保留正则
    /// → 重命名 → 重名去重。节点数封顶 4096
    /// （订阅异常膨胀时守内存，与组装配口径一致
    /// 地截断而非整表丢弃）。
    public func apply(nodes: [ProxyNode]) -> [ProxyNode] {
        guard !isEmpty else { return nodes }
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
