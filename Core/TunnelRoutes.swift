import Foundation

/// TUN IPv4 路由规格（纯逻辑，Tunnel 映射为
/// NEIPv4Route）：CIDR 解析归一化与覆盖判定。
/// 放 Core 是为可单测——路由写错的后果是
/// DNS 黑洞/局域网误入 TUN，真机才发现太晚。
public struct IPv4RouteSpec: Equatable, Sendable {
    public var network: UInt32
    public var prefix: Int

    public var mask: UInt32 {
        prefix == 0 ? 0 : UInt32.max << (32 - prefix)
    }
    public var networkString: String {
        Self.dotted(network)
    }
    public var maskString: String {
        Self.dotted(mask)
    }

    public init(network: UInt32, prefix: Int) {
        self.prefix = min(max(0, prefix), 32)
        self.network = network & (self.prefix == 0
            ? 0 : UInt32.max << (32 - self.prefix))
    }

    public static func dotted(_ value: UInt32) -> String {
        [24, 16, 8, 0].map {
            String((value >> $0) & 0xFF)
        }.joined(separator: ".")
    }

    /// CIDR 列表解析归一化：主机位掩掉
    /// （192.168.1.5/24 -> 192.168.1.0/24，系统
    /// 对非网络地址的路由行为不一）、裸 IP 按
    /// /32、斜杠两侧空格容忍、归一后重复去重
    /// 保序、非法项跳过。
    public static func parseList(
        _ raw: String?) -> [IPv4RouteSpec] {
        guard let raw else { return [] }
        var seen: Set<String> = []
        return raw.split(separator: ",").compactMap { item in
            let token = item.trimmingCharacters(
                in: .whitespaces)
            guard !token.isEmpty else { return nil }
            let parts = token.split(
                separator: "/",
                omittingEmptySubsequences: false)
            guard parts.count == 1 || parts.count == 2,
                  let address = RuleEngine.ipv4(
                    String(parts[0]).trimmingCharacters(
                        in: .whitespaces))
            else { return nil }
            let prefix: Int
            if parts.count == 2 {
                guard let parsed = Int(String(parts[1])
                        .trimmingCharacters(
                            in: .whitespaces)),
                      (0...32).contains(parsed)
                else { return nil }
                prefix = parsed
            } else {
                prefix = 32
            }
            let spec = IPv4RouteSpec(
                network: address, prefix: prefix)
            let key = "\(spec.network)/\(prefix)"
            guard seen.insert(key).inserted else {
                return nil
            }
            return spec
        }
    }

    /// 本路由是否覆盖某地址（防用户 excluded
    /// 路由把虚拟 DNS 排除出 TUN）。
    public func covers(address: String) -> Bool {
        guard let target = RuleEngine.ipv4(address)
        else { return false }
        return target & mask == network
    }
}
