import Foundation

/// [Host] 本地 DNS 映射的解析结果。
public enum HostResolution: Equatable, Sendable {
    /// 固定 IP 列表（v4/v6 字面量可混写，逗号分隔；
    /// 应答时按查询类型过滤，全部给出）。
    case fixedIPs([String])
    /// server:system / server:syslib / server:force-syslib：
    /// 交系统解析器（mDNS/.local/特殊主机名）。
    case system
    /// 别名域名（可带指定 DNS 服务器列表，server: 追加形式）。
    case alias(String, servers: [String])
    /// 指定上游 DNS 服务器（IP、IP:port 或 https DoH URL）列表。
    case servers([String])
    /// DNS 脚本名（type=dns）。
    case script(String)
}

/// [Host] 匹配器：按配置顺序首个命中生效；pattern 支持 * / ?
/// 通配全串匹配（*.google.com 不匹配 google.com，*google.com 匹配）。
/// value 形式：
/// - 固定 IP：1.2.3.4 / ::1 / 多地址 1.2.3.4, 5.6.7.8, ::1
/// - 系统解析：server:system（别名 syslib / force-syslib）
/// - 别名：bar.com（可写 bar.com server:8.8.8.8 追加指定服务器，
///   也兼容 bar.com, server:8.8.8.8）
/// - 指定服务器：server:8.8.8.8 / server:https://dns.example/dns-query
///   （多个以逗号分隔）
/// - DNS 脚本：script:Name
/// pattern 集合前缀（Surge 手册）：
/// - `DOMAIN-SET:https://example.com/domains.txt = server:...`
/// - `RULE-SET:https://example.com/rules.txt = 10.0.0.10`
/// 集合中仅域名类条目参与匹配（DNS 解析前无 IP 可判，
/// IP-CIDR/GEOIP 等忽略）；集合内容经 RemoteResources
/// 下载/缓存，与 [Rule] 同 URL 共享。
public struct HostMatcher: Sendable {
    public let mappings: [HostMapping]
    private let ruleSetsProvider: @Sendable () -> [String: [Rule]]

    public init(mappings: [HostMapping],
                ruleSets: [String: [Rule]] = [:]) {
        self.mappings = mappings
        self.ruleSetsProvider = { ruleSets }
    }

    public init(mappings: [HostMapping],
                ruleSetsProvider: @escaping @Sendable ()
                    -> [String: [Rule]]) {
        self.mappings = mappings
        self.ruleSetsProvider = ruleSetsProvider
    }

    public var isEmpty: Bool { mappings.isEmpty }

    /// pattern 的集合引用：(集合 key, 是否 DOMAIN-SET)。
    public static func setReference(pattern: String)
        -> (key: String, isDomainSet: Bool)? {
        let text = pattern.trimmingCharacters(in: .whitespaces)
        let upper = text.uppercased()
        if upper.hasPrefix("DOMAIN-SET:") {
            let key = String(text.dropFirst("DOMAIN-SET:".count))
                .trimmingCharacters(in: .whitespaces)
            return key.isEmpty ? nil : (key, true)
        }
        if upper.hasPrefix("RULE-SET:") {
            let key = String(text.dropFirst("RULE-SET:".count))
                .trimmingCharacters(in: .whitespaces)
            return key.isEmpty ? nil : (key, false)
        }
        return nil
    }

    public func resolve(host: String) -> HostResolution? {
        var h = host.lowercased().trimmingCharacters(in: .whitespaces)
        if h.hasSuffix(".") { h = String(h.dropLast()) }
        guard !h.isEmpty else { return nil }
        var ruleSets: [String: [Rule]]?
        for mapping in mappings {
            if let reference = Self.setReference(
                pattern: mapping.pattern) {
                if ruleSets == nil { ruleSets = ruleSetsProvider() }
                guard let subrules = ruleSets?[reference.key],
                      Self.domainSetMatches(
                          host: h, subrules: subrules,
                          ruleSets: ruleSets ?? [:],
                          visiting: [reference.key])
                else { continue }
                return Self.parseValue(mapping.value)
            }
            var pattern = mapping.pattern.lowercased()
                .trimmingCharacters(in: .whitespaces)
            if pattern.hasSuffix(".") { pattern = String(pattern.dropLast()) }
            guard RuleEngine.wildcardMatch(pattern: pattern, value: h)
            else { continue }
            return Self.parseValue(mapping.value)
        }
        return nil
    }

    /// 集合内域名类子规则匹配（IP 类忽略，见文件头）；
    /// 嵌套 RULE-SET/DOMAIN-SET 递归（深度/环保护）。
    static func domainSetMatches(
        host: String, subrules: [Rule],
        ruleSets: [String: [Rule]] = [:],
        visiting: Set<String> = []) -> Bool {
        guard visiting.count <= 8 else { return false }
        for rule in subrules {
            let value = rule.value.lowercased()
            switch rule.type {
            case "RULE-SET", "DOMAIN-SET":
                guard !visiting.contains(rule.value),
                      let nested = ruleSets[rule.value]
                else { continue }
                if domainSetMatches(
                    host: host, subrules: nested,
                    ruleSets: ruleSets,
                    visiting: visiting.union([rule.value])) {
                    return true
                }
            case "DOMAIN":
                if host == value { return true }
            case "DOMAIN-SUFFIX":
                if host == value || host.hasSuffix("." + value) {
                    return true
                }
            case "DOMAIN-KEYWORD":
                if host.contains(value) { return true }
            case "DOMAIN-WILDCARD":
                if RuleEngine.wildcardMatch(pattern: value,
                                            value: host) {
                    return true
                }
            default:
                continue
            }
        }
        return false
    }

    static func parseValue(_ rawValue: String) -> HostResolution? {
        let value = rawValue.trimmingCharacters(in: .whitespaces)
        guard !value.isEmpty else { return nil }
        let lower = value.lowercased()
        if lower.hasPrefix("script:") {
            let name = String(value.dropFirst("script:".count))
                .trimmingCharacters(in: .whitespaces)
            return name.isEmpty ? nil : .script(name)
        }
        if lower.hasPrefix("server:") {
            let servers = splitServers(
                String(value.dropFirst("server:".count)))
            if servers.count == 1,
               Self.isSystemServer(servers[0]) {
                return .system
            }
            return servers.isEmpty ? nil : .servers(servers)
        }
        // 多地址固定 IP：逗号分隔且每项都是 IP 字面量。
        let addresses = splitServers(value)
        if !addresses.isEmpty,
           addresses.allSatisfy({ GeoIPDatabase.isIPAddress($0) }) {
            return .fixedIPs(addresses)
        }
        // 别名，可带 server: 追加（空格或逗号分隔）。
        var alias = value
        var servers: [String] = []
        if let range = lower.range(of: "server:") {
            alias = String(value[..<range.lowerBound])
                .trimmingCharacters(in: CharacterSet(charactersIn: " ,"))
            servers = splitServers(String(value[range.upperBound...]))
        } else {
            alias = value.trimmingCharacters(
                in: CharacterSet(charactersIn: " ,"))
        }
        while alias.hasSuffix(".") { alias.removeLast() }
        guard !alias.isEmpty else { return nil }
        return .alias(alias.lowercased(), servers: servers)
    }

    /// server: 的系统解析别名（手册：system/syslib 同义，
    /// force-syslib 强制系统解析库；本实现三者都走系统
    /// 解析器，扩展内无「OS 配置 DNS」与解析库之分）。
    public static func isSystemServer(_ server: String) -> Bool {
        ["system", "syslib", "force-syslib"].contains(
            server.trimmingCharacters(in: .whitespaces).lowercased())
    }

    private static func splitServers(_ text: String) -> [String] {
        text.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
}
