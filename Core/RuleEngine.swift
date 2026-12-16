import Foundation

/// 规则引擎：按配置顺序逐条匹配，返回策略名，再把策略组解析到具体节点。
public final class RuleEngine {
    public private(set) var profile: Profile
    /// select 组的当前选择（App 修改后同步到共享配置；Tunnel 启动时读入）。
    public var selections: [String: String] = [:]
    /// RULE-SET / DOMAIN-SET 展开后的子规则，key 为规则集 URL（RemoteResources 填充）。
    public var ruleSets: [String: [Rule]] = [:]
    /// 节点延迟（毫秒），key 为节点名；url-test / fallback 据此选优（LatencyTester 填充）。
    public var latencies: [String: Int] = [:]
    /// GeoIP 数据库，GEOIP 规则据此查国家码（GeoIPStore 加载后注入）。
    /// 为 nil 时 GEOIP 永不命中（域名目标同样不命中，不做 DNS 解析）。
    public var geoIP: GeoIPDatabase? {
        didSet { didLogMissingGeoIP = false }
    }
    /// 无库提示是否已打过：只提示一次，注入/更换库后重置，避免刷屏。
    private var didLogMissingGeoIP = false

    public init(profile: Profile) {
        self.profile = profile
        for g in profile.groups where g.kind == .select {
            if let s = g.selected { selections[g.name] = s }
        }
    }

    public func update(profile: Profile) { self.profile = profile }

    /// 对一个目标主机（域名或 IP 字面量）做决策，返回最终节点。
    /// - Parameter host: 目标主机名或 IP 字符串（不含端口）。
    public func decide(host: String) -> ProxyNode {
        let policy = matchPolicy(host: host.lowercased())
        return resolve(policy: policy, depth: 0)
    }

    /// 返回命中的策略名（未命中且无 FINAL 时返回 DIRECT）。
    public func matchPolicy(host: String) -> String {
        matchedRule(host: host)?.policy ?? "DIRECT"
    }

    /// 返回命中的规则（RULE-SET/DOMAIN-SET 命中时返回该条本身）；无命中返回 nil。
    public func matchedRule(host: String) -> Rule? {
        let h = host.lowercased()
        for rule in profile.rules {
            if rule.type == "RULE-SET" || rule.type == "DOMAIN-SET" {
                if let subs = ruleSets[rule.value],
                   subs.contains(where: { matches($0, host: h) }) { return rule }
            } else if matches(rule, host: h) { return rule }
        }
        return nil
    }

    /// 完整决策：节点 + 命中规则原文（供日志）。
    public func decision(host: String) -> (node: ProxyNode, rule: String) {
        let rule = matchedRule(host: host)
        return (resolve(policy: rule?.policy ?? "DIRECT", depth: 0), rule?.raw ?? "FINAL,DIRECT")
    }

    func matches(_ rule: Rule, host: String) -> Bool {
        let v = rule.value.lowercased()
        switch rule.type {
        case "DOMAIN": return host == v
        case "DOMAIN-SUFFIX": return host == v || host.hasSuffix("." + v)
        case "DOMAIN-KEYWORD": return host.contains(v)
        case "IP-CIDR": return Self.ipv4(host).map { Self.cidrContains(network: v, ip: $0) } ?? false
        case "IP-CIDR6": return Self.ipv6CIDRContains(network: v, host: host)
        case "FINAL": return true
        case "GEOIP":
            // 仅 IP 字面量查库比对国家码（大小写不敏感）；域名不解析、不命中。
            guard GeoIPDatabase.isIPAddress(host) else { return false }
            guard let geoIP else {
                if !didLogMissingGeoIP {
                    didLogMissingGeoIP = true
                    NSLog("[SurgeClone] GEOIP 规则需要 GeoIP 数据库"
                          + "（[General] 配置 geoip-db-url），当前无库，GEOIP 不命中")
                }
                return false
            }
            guard let code = geoIP.countryCode(forIP: host) else { return false }
            return code.caseInsensitiveCompare(rule.value) == .orderedSame
        // 以下为占位：无进程信息 / URL 路径，永不命中。
        case "PROCESS-NAME", "USER-AGENT", "URL-REGEX", "DEST-PORT":
            return false
        default:
            return false
        }
    }

    /// 把策略名解析成具体节点：策略组递归展开（防环，深度上限 8）。
    /// url-test：选延迟最低的成员（无延迟数据时取第一个可解析成员）；
    /// fallback：选第一个有延迟数据（探活成功）的成员，全无数据时取第一个。
    public func resolve(policy: String, depth: Int) -> ProxyNode {
        guard depth < 8 else { return .reject }
        if let node = profile.proxy(named: policy) { return node }
        guard let group = profile.group(named: policy) else { return .direct }
        switch group.kind {
        case .select:
            let chosen = selections[group.name] ?? group.selected ?? group.members.first ?? "DIRECT"
            return resolve(policy: chosen, depth: depth + 1)
        case .urlTest:
            var best: (node: ProxyNode, latency: Int)?
            var firstUsable: ProxyNode?
            for m in group.members {
                let n = resolve(policy: m, depth: depth + 1)
                guard n.kind != .reject else { continue }
                if firstUsable == nil { firstUsable = n }
                if let l = latencies[n.name], best == nil || l < best!.latency {
                    best = (n, l)
                }
            }
            return best?.node ?? firstUsable ?? .reject
        case .fallback:
            var firstUsable: ProxyNode?
            for m in group.members {
                let n = resolve(policy: m, depth: depth + 1)
                guard n.kind != .reject else { continue }
                if firstUsable == nil { firstUsable = n }
                if latencies[n.name] != nil { return n }
            }
            return firstUsable ?? .reject
        }
    }

    // MARK: - IP 工具

    static func ipv4(_ s: String) -> UInt32? {
        let parts = s.split(separator: ".")
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard let n = UInt32(p), n <= 255 else { return nil }
            v = (v << 8) | n
        }
        return v
    }

    static func cidrContains(network: String, ip: UInt32) -> Bool {
        let seg = network.split(separator: "/")
        guard seg.count == 2, let base = ipv4(String(seg[0])),
              let bits = Int(seg[1]), (0...32).contains(bits) else { return false }
        if bits == 0 { return true }
        let mask: UInt32 = bits == 32 ? 0xFFFF_FFFF : (~UInt32(0) << (32 - bits))
        return (base & mask) == (ip & mask)
    }

    /// IPv6 CIDR：用 inet_pton 解析后逐字节比较前缀。
    static func ipv6CIDRContains(network: String, host: String) -> Bool {
        let seg = network.split(separator: "/")
        guard seg.count == 2, let bits = Int(seg[1]), (0...128).contains(bits),
              let base = ipv6Bytes(String(seg[0])), let ip = ipv6Bytes(host) else { return false }
        let full = bits / 8, rem = bits % 8
        for i in 0..<full where base[i] != ip[i] { return false }
        if rem > 0 {
            let mask: UInt8 = UInt8(0xFF) << (8 - rem)
            if (base[full] & mask) != (ip[full] & mask) { return false }
        }
        return true
    }

    static func ipv6Bytes(_ s: String) -> [UInt8]? {
        var addr = in6_addr()
        guard inet_pton(AF_INET6, s, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }
}
