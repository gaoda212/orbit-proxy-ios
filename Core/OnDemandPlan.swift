import Foundation

/// On Demand 规则计划（纯逻辑，App 写系统规则与
/// 设置页校验共用同一口径，可单测）。
///
/// [General] on-demand-ssid / on-demand-domain 细则：
/// - 两者都空：任意接口自动连接；
/// - 有 SSID：命中 SSID 的 Wi-Fi 连接，其它 Wi-Fi
///   断开（蜂窝不受 SSID 规则影响）；
/// - 有域名：DNS 搜索域命中时任意接口连接。
/// 顺序关键：NEOnDemandRule 按序首命中。域名连接
/// 规则必须排在「其它 Wi-Fi 断开」之前，否则在
/// 非命中 SSID 的 Wi-Fi 上域名规则永远轮不到
/// （旧顺序 SSID 连接 → Wi-Fi 断开 → 域名连接，
/// 域名细则在 Wi-Fi 上实际失效）。
public enum OnDemandPlan {
    public enum Rule: Equatable, Sendable {
        case connectAnyInterface
        case connectWiFiSSIDs([String])
        case connectDNSSearchDomains([String])
        case disconnectWiFi
    }

    /// 逗号列表解析：去空白、去空、保序去重。
    public static func parseList(_ text: String) -> [String] {
        var seen: Set<String> = []
        var result: [String] = []
        for item in text.split(separator: ",") {
            let value = item.trimmingCharacters(in: .whitespaces)
            if !value.isEmpty, seen.insert(value).inserted {
                result.append(value)
            }
        }
        return result
    }

    /// 域名细则校验：裸域名（标签字母数字/连字符，
    /// 不以连字符或点开头结尾），带 scheme/路径/
    /// 空格/通配的写法系统 dnsSearchDomainMatch
    /// 不会命中，保存前拦下。
    public static func isValidDomain(_ domain: String) -> Bool {
        guard !domain.isEmpty, domain.count <= 253,
              !domain.contains("://"), !domain.contains("/"),
              !domain.contains(" "), !domain.contains("*"),
              !domain.hasPrefix("."), !domain.hasSuffix("."),
              !domain.hasPrefix("-"), !domain.hasSuffix("-")
        else { return false }
        return domain.split(separator: ".",
                            omittingEmptySubsequences: false)
            .allSatisfy { label in
                !label.isEmpty && label.count <= 63
                    && !label.hasPrefix("-")
                    && !label.hasSuffix("-")
                    && label.allSatisfy {
                        $0.isLetter || $0.isNumber || $0 == "-"
                    }
            }
    }

    /// 从 [General] 字典（键大小写不敏感）生成计划；
    /// 无效域名细则被过滤并经 invalidDomains 回报，
    /// 不静默写进系统规则。
    public static func plan(
        general: [String: String]
    ) -> (rules: [Rule], invalidDomains: [String]) {
        var lowered: [String: String] = [:]
        for (key, value) in general {
            lowered[key.lowercased()] = value
        }
        let ssids = parseList(lowered["on-demand-ssid"] ?? "")
        let domains = parseList(lowered["on-demand-domain"] ?? "")
        let validDomains = domains.filter(isValidDomain)
        let invalid = domains.filter { !isValidDomain($0) }
        var rules: [Rule] = []
        if !ssids.isEmpty {
            rules.append(.connectWiFiSSIDs(ssids))
        }
        if !validDomains.isEmpty {
            rules.append(.connectDNSSearchDomains(validDomains))
        }
        if !ssids.isEmpty {
            rules.append(.disconnectWiFi)
        }
        if rules.isEmpty {
            rules.append(.connectAnyInterface)
        }
        return (rules, invalid)
    }
}
