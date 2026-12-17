import Foundation
#if canImport(Darwin)
import Darwin
#endif


/// App / Tunnel 跨进程共享文件协调。
///
/// 两层保护：
/// 1. App Group 容器内锁文件上的 POSIX flock——跨进程互斥，覆盖
///    「读-改-写」复合操作（流量日志追加、延迟表合并、订阅/规则集/
///    脚本/GeoIP 缓存写入），避免两进程同时写互相覆盖或读到半成品。
/// 2. NSFileCoordinator 协调读写 + 原子写（.atomic 先写临时文件再
///    rename），与系统文件协调机制（iCloud/文件提供者等）兼容。
///
/// 进程内用递归锁保证同一线程嵌套调用（withLock 内再 read/write）
/// 不自死锁；flock 只在最外层获取。锁文件取不到（无 App Group
/// entitlement 等）时退化为仅进程内锁 + 原子写，功能不中断。
public enum SharedFileCoordinator {
    private static let recursiveLock = NSRecursiveLock()
    private static var depth = 0
    private static var lockFD: Int32 = -1

    private static var lockFileURL: URL? {
        let base = SharedConfig.containerURL
            ?? FileManager.default.urls(for: .cachesDirectory,
                                        in: .userDomainMask).first
        return base?.appendingPathComponent(".surgeclone-shared.lock")
    }

    /// 在跨进程互斥下执行 body（可嵌套）。
    public static func withLock<T>(_ body: () throws -> T) rethrows -> T {
        recursiveLock.lock()
        defer { recursiveLock.unlock() }
        if depth == 0 { acquireFlock() }
        depth += 1
        defer {
            depth -= 1
            if depth == 0 { releaseFlock() }
        }
        return try body()
    }

    private static func acquireFlock() {
        guard let url = lockFileURL else { return }
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true)
        let fd = open(url.path, O_CREAT | O_RDWR, 0o644)
        guard fd >= 0 else { return }
        if flock(fd, LOCK_EX) == 0 {
            lockFD = fd
        } else {
            close(fd)
        }
    }

    private static func releaseFlock() {
        guard lockFD >= 0 else { return }
        flock(lockFD, LOCK_UN)
        close(lockFD)
        lockFD = -1
    }

    /// 协调读；文件不存在/不可读返回 nil。
    public static func read(_ url: URL) -> Data? {
        withLock {
            var result: Data?
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                readingItemAt: url, options: .withoutChanges,
                error: &coordError) { actual in
                result = try? Data(contentsOf: actual)
            }
            if coordError != nil {
                // 协调失败（沙盒/容器异常）时退回直读，仍有 flock 保护。
                result = try? Data(contentsOf: url)
            }
            return result
        }
    }

    /// 协调写（原子写）；成功返回 true。
    @discardableResult
    public static func write(_ data: Data, to url: URL) -> Bool {
        withLock {
            try? FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(),
                withIntermediateDirectories: true)
            var ok = false
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                writingItemAt: url, options: .forReplacing,
                error: &coordError) { actual in
                ok = (try? data.write(to: actual, options: .atomic)) != nil
            }
            if coordError != nil || !ok {
                ok = (try? data.write(to: url, options: .atomic)) != nil
            }
            return ok
        }
    }

    /// 协调删除（不存在视为成功）。
    public static func remove(_ url: URL) {
        withLock {
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                writingItemAt: url, options: .forDeleting,
                error: &coordError) { actual in
                try? FileManager.default.removeItem(at: actual)
            }
            if coordError != nil {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }
}

/// App 与 Tunnel 扩展通过 App Group 共享配置文本与策略组选择。
public enum SharedConfig {
    /// TODO: 改成你自己的 App Group（需与 entitlements、Apple Developer 后台一致）。
    public static let appGroup = "group.com.example.surgeclone"

    private static var defaults: UserDefaults? { UserDefaults(suiteName: appGroup) }

    /// App Group 容器目录（共享文件根）；无 entitlement 时为 nil。
    public static var containerURL: URL? {
        FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier: appGroup)
    }

    private static let profileKey = "profileText"
    private static let selectionsKey = "groupSelections"
    private static let mitmCAKey = "mitmCACertificateDER"
    private static let latencyModeKey = "latencyTestMode"
    private static let onDemandKey = "onDemandEnabled"
    private static let geoIPStatusKey = "geoIPStatus"
    private static let outboundModeKey = "outboundMode"
    private static let profileLibraryKey = "profileLibrary"

    public static func saveProfileText(_ text: String) {
        defaults?.set(text, forKey: profileKey)
    }
    public static func loadProfileText() -> String? {
        defaults?.string(forKey: profileKey)
    }
    /// 多配置库（JSON）；激活配置文本同时经 saveProfileText 同步。
    public static func saveProfileLibrary(_ library: ProfileLibrary) {
        if let data = try? JSONEncoder().encode(library) {
            defaults?.set(data, forKey: profileLibraryKey)
        }
    }
    public static func loadProfileLibrary() -> ProfileLibrary? {
        guard let data = defaults?.data(forKey: profileLibraryKey),
              var library = try? JSONDecoder().decode(
                  ProfileLibrary.self, from: data) else { return nil }
        library.normalize()
        return library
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

    // MARK: - 测速模式 / 按需连接 / GeoIP 状态（App 设置，Tunnel 读取）

    /// 测速模式：tcp（节点握手延迟，默认）/ http（经代理 generate_204）。
    public static func latencyMode() -> LatencyMode {
        LatencyMode(rawValue: defaults?.string(forKey: latencyModeKey) ?? "")
            ?? .tcp
    }
    public static func saveLatencyMode(_ mode: LatencyMode) {
        defaults?.set(mode.rawValue, forKey: latencyModeKey)
    }

    /// 按需连接（On Demand）期望开关；实际规则由 VPNManager 写入系统。
    public static func onDemandEnabled() -> Bool {
        defaults?.bool(forKey: onDemandKey) ?? false
    }
    public static func saveOnDemandEnabled(_ enabled: Bool) {
        defaults?.set(enabled, forKey: onDemandKey)
    }

    /// GeoIP 最近状态（换源失败保留旧库等），Tunnel/App 写入、设置页展示。
    public static func geoIPStatus() -> String? {
        defaults?.string(forKey: geoIPStatusKey)
    }
    public static func saveGeoIPStatus(_ status: String?) {
        if let status {
            defaults?.set(status, forKey: geoIPStatusKey)
        } else {
            defaults?.removeObject(forKey: geoIPStatusKey)
        }
    }

    /// 出站模式（rule/direct/global-proxy），脚本 $surge 设置。
    public static func outboundMode() -> String {
        defaults?.string(forKey: outboundModeKey) ?? "rule"
    }
    public static func saveOutboundMode(_ mode: String) {
        defaults?.set(mode, forKey: outboundModeKey)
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
        engine.outboundMode = outboundMode()
        // SCRIPT 规则求值器：脚本引擎随闭包被引擎持有；
        // $surge.setOutboundMode 等经弱引用即时作用到本引擎。
        if result.profile.scripts.contains(where: {
            $0.type.lowercased() == "rule" || $0.type.lowercased() == "dns"
        }) {
            let scriptEngine = ScriptEngine(profile: result.profile)
            scriptEngine.ruleEngine = engine
            engine.scriptEvaluator = { [scriptEngine] request in
                scriptEngine.evaluateRuleScriptSync(
                    name: request.scriptName, request: request)
            }
            Task { _ = await scriptEngine.prefetchScripts() }
        }
        RemoteResources.applyCached(profile: result.profile, engine: engine)
        // GEOIP 数据库：同步应用缓存，后台按间隔刷新（无 geoip-db-url 时为空操作）。
        GeoIPStore.shared.applyCached(profile: result.profile, engine: engine)
        GeoIPStore.asnShared.applyCached(profile: result.profile, engine: engine)
        Task {
            let errors = await GeoIPStore.shared.refresh(
                profile: result.profile, engine: engine)
            for error in errors {
                NSLog("[SurgeClone] GeoIP 刷新：\(error)")
            }
            let asnErrors = await GeoIPStore.asnShared.refresh(
                profile: result.profile, engine: engine)
            for error in asnErrors {
                NSLog("[SurgeClone] ASN 刷新：\(error)")
            }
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
        var errors = await RemoteResources.refresh(profile: profile, force: true)
        // GeoIP 一并强制刷新：失败保留旧库并写入状态（设置页可见）。
        errors += await GeoIPStore.shared.refresh(profile: profile, force: true)
        errors += await GeoIPStore.asnShared.refresh(profile: profile, force: true)
        return errors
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
