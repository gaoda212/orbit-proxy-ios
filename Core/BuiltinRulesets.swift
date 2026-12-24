import Foundation

/// 内置规则集（Surge 手册 Rule Sets：SYSTEM / LAN）。
/// 内容按手册当前版本抄录为数据（功能互操作），
/// PROCESS-NAME 条目在 iOS 永不命中（无进程 API）。
public enum BuiltinRulesets {
    public static let system: [Rule] = [
        "DOMAIN,api.smoot.apple.com",
        "DOMAIN,captive.apple.com",
        "DOMAIN,xp.apple.com",
        "DOMAIN,configuration.apple.com",
        "DOMAIN,guzzoni.apple.com",
        "DOMAIN,smp-device-content.apple.com",
        "DOMAIN,aod.itunes.apple.com",
        "DOMAIN,mesu.apple.com",
        "DOMAIN,api.smoot.apple.cn",
        "DOMAIN,gs-loc.apple.com",
        "DOMAIN,mvod.itunes.apple.com",
        "DOMAIN,streamingaudio.itunes.apple.com",
        "DOMAIN-SUFFIX,ess.apple.com",
        "DOMAIN-SUFFIX,push-apple.com.akadns.net",
        "DOMAIN-SUFFIX,push.apple.com",
        "DOMAIN-SUFFIX,lcdn-locator.apple.com",
        "DOMAIN-SUFFIX,lcdn-registration.apple.com",
        "DOMAIN-SUFFIX,ls.apple.com",
        "PROCESS-NAME,trustd",
        "PROCESS-NAME,netbiosd",
    ].map { line in
        let parts = line.split(separator: ",", maxSplits: 1)
        return Rule(type: String(parts[0]), value: String(parts[1]),
                    policy: "", raw: line)
    }

    public static let lan: [Rule] = [
        "DOMAIN-SUFFIX,local",
        "IP-CIDR,0.0.0.0/8",
        "IP-CIDR,10.0.0.0/8",
        "IP-CIDR,100.64.0.0/10",
        "IP-CIDR,127.0.0.0/8",
        "IP-CIDR,169.254.0.0/16",
        "IP-CIDR,172.16.0.0/12",
        "IP-CIDR,192.0.0.0/24",
        "IP-CIDR,192.0.2.0/24",
        "IP-CIDR,192.168.0.0/16",
        "IP-CIDR,224.0.0.0/4",
        "IP-CIDR6,::1/128",
        "IP-CIDR6,fc00::/7",
        "IP-CIDR6,fe80::/10",
    ].map { line in
        let parts = line.split(separator: ",", maxSplits: 1)
        return Rule(type: String(parts[0]), value: String(parts[1]),
                    policy: "", raw: line)
    }

    public static func rules(named name: String) -> [Rule]? {
        switch name.uppercased() {
        case "SYSTEM": return system
        case "LAN": return lan
        default: return nil
        }
    }
}

/// Host List 参数类型（Surge 手册）：逗号分隔、`*`/`?` 通配、
/// `-` 前缀排除（按顺序首命中）、`:port` / `:0` 全端口、
/// `<ip-address>` / `<simple-hostname>` 特殊标记。
/// 用于 always-real-ip、skip-proxy、force-http-engine-hosts、
/// always-raw-tcp-hosts、MITM hostname 等。
public enum HostList {
    public struct Entry: Equatable, Sendable {
        public var pattern: String
        public var port: Int?
        public var excluded: Bool
    }

    public static func parse(_ raw: String) -> [Entry] {
        raw.split(separator: ",").compactMap { item in
            var token = item.trimmingCharacters(in: .whitespaces)
                .lowercased()
            guard !token.isEmpty else { return nil }
            var excluded = false
            if token.hasPrefix("-") {
                excluded = true
                token = String(token.dropFirst())
            }
            var port: Int?
            if let colon = token.lastIndex(of: ":"),
               !token.hasPrefix("["),
               let value = Int(token[token.index(after: colon)...]),
               (0...65535).contains(value) {
                port = value
                token = String(token[..<colon])
            }
            return Entry(pattern: token, port: port,
                         excluded: excluded)
        }
    }

    /// 顺序首命中：排除项命中返回 false，普通项命中 true，
    /// 全不命中 false。port 为 nil 时带端口条目不匹配
    /// （:0 全端口除外）；defaultPort 非 nil 时裸条目只匹配
    /// 该端口（MITM hostname 语义 default 443）。
    public static func matches(_ entries: [Entry], host: String,
                               port: Int? = nil,
                               defaultPort: Int? = nil) -> Bool {
        let h = host.lowercased()
        for entry in entries {
            if let entryPort = entry.port {
                if entryPort != 0, entryPort != port { continue }
            } else if let defaultPort, let port, port != defaultPort {
                continue
            }
            let hit: Bool
            switch entry.pattern {
            case "<ip-address>":
                hit = GeoIPDatabase.isIPAddress(h)
            case "<simple-hostname>":
                // 裸 IPv6 无 "."，但它是 IP 字面量不是简单主机名。
                hit = !h.contains(".") && !h.contains(":")
                    && !GeoIPDatabase.isIPAddress(h)
            default:
                hit = RuleEngine.wildcardMatch(pattern: entry.pattern,
                                               value: h)
            }
            if hit { return !entry.excluded }
        }
        return false
    }

    /// 原文 -> 解析结果缓存（有界 64 条，满则
    /// 整体清空）：MITM hostname / force-http-
    /// engine-hosts 每请求以同一原文调用，此前
    /// 逐请求 split/trim/lowercased 重解析。
    /// parse 为纯函数，缓存语义不变。
    private static let parseCacheLock = NSLock()
    private static var parseCache: [String: [Entry]] = [:]

    public static func matches(_ raw: String, host: String,
                               port: Int? = nil,
                               defaultPort: Int? = nil) -> Bool {
        parseCacheLock.lock()
        let entries: [Entry]
        if let cached = parseCache[raw] {
            entries = cached
            parseCacheLock.unlock()
        } else {
            parseCacheLock.unlock()
            entries = parse(raw)
            parseCacheLock.lock()
            if parseCache.count >= 64 {
                parseCache.removeAll()
            }
            parseCache[raw] = entries
            parseCacheLock.unlock()
        }
        return matches(entries, host: host, port: port,
                       defaultPort: defaultPort)
    }
}
