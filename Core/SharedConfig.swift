import Foundation

/// App 与 Tunnel 扩展通过 App Group 共享配置文本与策略组选择。
public enum SharedConfig {
    /// TODO: 改成你自己的 App Group（需与 entitlements、Apple Developer 后台一致）。
    public static let appGroup = "group.com.example.surgeclone"

    private static var defaults: UserDefaults? { UserDefaults(suiteName: appGroup) }

    private static let profileKey = "profileText"
    private static let selectionsKey = "groupSelections"

    public static func saveProfileText(_ text: String) {
        defaults?.set(text, forKey: profileKey)
    }
    public static func loadProfileText() -> String? {
        defaults?.string(forKey: profileKey)
    }
    public static func saveSelections(_ selections: [String: String]) {
        defaults?.set(selections, forKey: selectionsKey)
    }
    public static func loadSelections() -> [String: String] {
        defaults?.dictionary(forKey: selectionsKey) as? [String: String] ?? [:]
    }

    /// Tunnel 侧：读配置并构建规则引擎。无配置时返回仅 DIRECT 的空引擎。
    public static func makeEngine() -> RuleEngine {
        let text = loadProfileText() ?? ""
        let result = SurgeParser.parse(text)
        let engine = RuleEngine(profile: result.profile)
        engine.selections.merge(loadSelections()) { _, new in new }
        return engine
    }
}

/// 内置示例配置（与 example.conf 一致；节点均为占位地址，不含真实凭据）。
public enum SampleProfile {
    public static let text = """
    [General]
    loglevel = notify
    dns-server = 223.5.5.5, 8.8.8.8

    [Proxy]
    HK = socks5, hk.example.com, 1080, username=user, password=pass
    JP = http, jp.example.com, 8080
    US = https, us.example.com, 8443

    [Proxy Group]
    Proxy = select, HK, JP, US, DIRECT
    Auto = url-test, HK, JP, US, url=http://www.gstatic.com/generate_204, interval=600

    [Rule]
    DOMAIN-SUFFIX,local,DIRECT
    IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
    IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
    DOMAIN-KEYWORD,ads,REJECT
    DOMAIN-SUFFIX,google.com,Proxy
    DOMAIN-SUFFIX,youtube.com,Auto
    GEOIP,CN,DIRECT
    FINAL,Proxy
    """
}
