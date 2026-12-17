import Foundation

/// App 与 Tunnel 扩展通过 App Group 共享配置文本与策略组选择。
public enum SharedConfig {
    /// TODO: 改成你自己的 App Group（需与 entitlements、Apple Developer 后台一致）。
    public static let appGroup = "group.com.example.surgeclone"

    private static var defaults: UserDefaults? { UserDefaults(suiteName: appGroup) }

    private static let profileKey = "profileText"
    private static let selectionsKey = "groupSelections"
    private static let mitmCAKey = "mitmCACertificateDER"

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

    // MARK: - MITM CA 证书共享（Tunnel 生成 → App 导出）
    // CA 证书是公开信息（私钥仍只在 Keychain），经 App Group 共享 DER，
    // App 设置页据此提供导出/安装引导。CA 重建后 Tunnel 会覆盖更新，
    // 用户需重新安装信任（指纹变化可核对）。

    public static func saveMITMCACertificateDER(_ der: Data) {
        defaults?.set(der, forKey: mitmCAKey)
    }
    public static func loadMITMCACertificateDER() -> Data? {
        defaults?.data(forKey: mitmCAKey)
    }

    /// Tunnel 侧：读配置并构建规则引擎。无配置时返回仅 DIRECT 的空引擎。
    /// 远程资源（RULE-SET / DOMAIN-SET / policy-path）：先同步应用缓存让引擎
    /// 立即可用，再后台异步刷新过期/缺失项，刷新后重新应用到同一引擎
    /// （selections / latencies 保留）。下载失败保留旧缓存，仅记日志。
    public static func makeEngine() -> RuleEngine {
        let text = loadProfileText() ?? ""
        let result = SurgeParser.parse(text)
        let engine = RuleEngine(profile: result.profile)
        engine.selections.merge(loadSelections()) { _, new in new }
        RemoteResources.applyCached(profile: result.profile, engine: engine)
        // GEOIP 数据库：同步应用缓存，后台按间隔刷新（无 geoip-db-url 时为空操作）。
        GeoIPStore.shared.applyCached(profile: result.profile, engine: engine)
        Task {
            await GeoIPStore.shared.refresh(profile: result.profile, engine: engine)
        }
        if !RemoteResources.remoteResourceURLs(profile: result.profile).isEmpty {
            let profile = result.profile
            Task {
                let errors = await RemoteResources.refresh(profile: profile,
                                                           engine: engine)
                for error in errors {
                    NSLog("[SurgeClone] 远程资源刷新：\(error)")
                }
            }
        }
        return engine
    }

    /// App 侧手动刷新远程资源：读当前保存的配置文本，无视 update-interval
    /// 全部重拉并写缓存，返回错误列表（空数组表示全部成功）。
    /// 注：只更新缓存；正在运行的 Tunnel 引擎需重启或等其下次启动刷新才生效。
    public static func refreshRemoteResources() async -> [String] {
        guard let text = loadProfileText() else {
            return ["没有已保存的配置，无法刷新远程资源"]
        }
        let profile = SurgeParser.parse(text).profile
        return await RemoteResources.refresh(profile: profile, force: true)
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
