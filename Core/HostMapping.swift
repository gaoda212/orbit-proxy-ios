import Foundation

/// [Host] 本地 DNS 映射的解析结果。
public enum HostResolution: Equatable, Sendable {
    /// 固定 IP（v4/v6 字面量）。
    case fixedIP(String)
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
/// - 固定 IP：1.2.3.4 / ::1
/// - 别名：bar.com（可写 bar.com server:8.8.8.8 追加指定服务器，
///   也兼容 bar.com, server:8.8.8.8）
/// - 指定服务器：server:8.8.8.8 / server:https://dns.example/dns-query
///   （多个以逗号分隔）
/// - DNS 脚本：script:Name
public struct HostMatcher: Sendable {
    public let mappings: [HostMapping]

    public init(mappings: [HostMapping]) {
        self.mappings = mappings
    }

    public var isEmpty: Bool { mappings.isEmpty }

    public func resolve(host: String) -> HostResolution? {
        var h = host.lowercased().trimmingCharacters(in: .whitespaces)
        if h.hasSuffix(".") { h = String(h.dropLast()) }
        guard !h.isEmpty else { return nil }
        for mapping in mappings {
            var pattern = mapping.pattern.lowercased()
                .trimmingCharacters(in: .whitespaces)
            if pattern.hasSuffix(".") { pattern = String(pattern.dropLast()) }
            guard RuleEngine.wildcardMatch(pattern: pattern, value: h)
            else { continue }
            return Self.parseValue(mapping.value)
        }
        return nil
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
            return servers.isEmpty ? nil : .servers(servers)
        }
        if GeoIPDatabase.isIPAddress(value) {
            return .fixedIP(value)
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
        guard !alias.isEmpty else { return nil }
        return .alias(alias.lowercased(), servers: servers)
    }

    private static func splitServers(_ text: String) -> [String] {
        text.split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }
}
