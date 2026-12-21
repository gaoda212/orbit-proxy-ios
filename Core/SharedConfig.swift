import Foundation
import CoreFoundation
#if canImport(Darwin)
import Darwin
#endif


/// App 与 Tunnel 扩展通过 App Group 共享配置文本与策略组选择。
///
/// 敏感字段（配置文本、配置库、模块、快照、待导入队列、
/// 覆盖层、Tailscale 身份私钥）经 OrbitSecureStore 做 AES-GCM
/// 加密后落盘（密钥存共享 Keychain，见 IntegrityGuard.swift）；
/// 旧明文在读取时自动迁移为密文。共享 Keychain 组不可用
/// 时回退旧明文格式保功能；密文解不开时保留备份副本
/// （<key>.undecryptableBackup）并返回空，绝不静默覆盖。
/// 策略组选择、MITM CA 公开证书等非敏感项仍明文。
public enum SharedConfig {
    /// App Group 由主 Bundle ID 推导（group.<主 id>），
    /// 与 entitlements 的 $(ORBIT_APP_GROUP) 默认推导一致；
    /// 改签名只改 Config/Signing.xcconfig。
    public static let appGroup = SharedConstants.appGroup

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
    private static let modulesKey = "installedModules"
    private static let snapshotsKey = "profileSnapshots"
    private static let pendingImportsKey = "orbit.pendingImports"
    /// 分享扩展专用明文收件箱键：扩展不编入 Core、无解密
    /// 层，若与主队列同键，App 加密保存后扩展解码失败会
    /// 把队列当空表覆盖，丢失未处理导入。故扩展只写此键，
    /// 主 App 读取时合并两键，保存/清空时一并清收件箱。
    static let pendingImportsShareInboxKey =
        "orbit.pendingImports.shareInbox"

    // MARK: - 敏感数据加密落盘（见文件头说明）

    /// 加密写入；密钥永久不可用时执行 plaintextFallback
    /// 按旧格式存；暂不可用（未首次解锁）时本次不写、
    /// 保留原数据并记日志。返回是否已落盘。
    @discardableResult
    static func writeSensitive(
        _ plain: Data, forKey key: String,
        plaintextFallback: () -> Void
    ) -> Bool {
        switch OrbitSecureStore.seal(plain) {
        case .sealed(let sealed):
            defaults?.set(sealed, forKey: key)
            return true
        case .plaintextFallback:
            plaintextFallback()
            return true
        case .deferWrite:
            OrbitLog.warnOnce(
                "secure-defer-\(key)", .system,
                "数据密钥暂不可用（设备未首次解锁？），"
                + "本次未写入 \(key)，保留原数据")
            return false
        }
    }

    /// 读取敏感 Data：密文解密；旧明文原样返回并
    /// （migrateLegacy 时）顺手迁移为密文；密文解不开
    /// 时保留备份副本并返回 nil。
    static func readSensitiveData(
        forKey key: String, migrateLegacy: Bool = true
    ) -> Data? {
        guard let stored = defaults?.data(forKey: key)
        else { return nil }
        switch OrbitSecureStore.open(stored) {
        case .plain(let plain):
            return plain
        case .notSealed:
            if migrateLegacy {
                // 已是明文存量：能加密则迁移，不能则原样保留。
                writeSensitive(stored, forKey: key) {}
            }
            return stored
        case .failed:
            preserveUndecryptable(stored, key: key)
            return nil
        case .temporarilyUnavailable:
            // 设备未首次解锁：原密文完好，本次按空处理，
            // 不备份、不覆盖，解锁后自然恢复。
            OrbitLog.warnOnce(
                "secure-read-defer-\(key)", .system,
                "数据密钥暂不可用（设备未首次解锁？），"
                + "本次未读取 \(key)，原密文保留")
            return nil
        }
    }

    private static var preservedKeys = Set<String>()
    private static let preserveLock = NSLock()

    /// 密文解不开（密钥丢失/损坏）时把原密文另存备份键，
    /// 避免上层把空结果当新配置覆盖掉唯一副本；每键
    /// 每进程只记一次 error。
    private static func preserveUndecryptable(
        _ stored: Data, key: String
    ) {
        let backupKey = key + ".undecryptableBackup"
        if defaults?.data(forKey: backupKey) != stored {
            defaults?.set(stored, forKey: backupKey)
        }
        preserveLock.lock()
        let first = preservedKeys.insert(key).inserted
        preserveLock.unlock()
        if first {
            OrbitLog.error(
                .system,
                "敏感数据 \(key) 解密失败（数据密钥缺失或损坏），"
                + "原密文已保留在 \(backupKey)，本次按空数据处理")
        }
    }

    /// 跨进程热重载通知名（Darwin notification，App -> Tunnel）。
    public static let profileChangedNotification =
        "com.example.orbit.profileChanged"

    /// 通知运行中的 Tunnel 重读配置（节点/规则/策略组热生效；
    /// DNS/MITM CA 等启动期组件仍需重启连接）。
    public static func postProfileChangedNotification() {
        CFNotificationCenterPostNotification(
            CFNotificationCenterGetDarwinNotifyCenter(),
            CFNotificationName(rawValue: profileChangedNotification as CFString),
            nil, nil, true)
    }

    public static func saveProfileText(_ text: String) {
        // 配置文本含节点密码与订阅链接，加密落盘；
        // 旧明文格式为 String，加密后为 Data。
        writeSensitive(Data(text.utf8), forKey: profileKey) {
            defaults?.set(text, forKey: profileKey)
        }
        postProfileChangedNotification()
    }
    public static func loadProfileText() -> String? {
        if defaults?.data(forKey: profileKey) != nil {
            guard let data = readSensitiveData(
                forKey: profileKey) else { return nil }
            return String(data: data, encoding: .utf8)
        }
        guard let legacy = defaults?.string(forKey: profileKey)
        else { return nil }
        // 旧明文迁移为密文（密钥不可用时原样保留）。
        writeSensitive(Data(legacy.utf8), forKey: profileKey) {}
        return legacy
    }
    /// 多配置库（JSON，含各配置文本与订阅来源 URL，加密落盘）；
    /// 激活配置文本同时经 saveProfileText 同步。
    public static func saveProfileLibrary(_ library: ProfileLibrary) {
        if let data = try? JSONEncoder().encode(library) {
            writeSensitive(data, forKey: profileLibraryKey) {
                defaults?.set(data, forKey: profileLibraryKey)
            }
        }
    }
    public static func loadProfileLibrary() -> ProfileLibrary? {
        guard let data = readSensitiveData(
                forKey: profileLibraryKey),
              var library = try? JSONDecoder().decode(
                  ProfileLibrary.self, from: data) else { return nil }
        library.normalize()
        return library
    }

    /// 已安装模块（独立开关/订阅更新，含模块订阅 URL 与
    /// 脚本内容，加密落盘）；生效配置由 ModuleStore 合并。
    public static func saveModules(_ modules: [InstalledModule]) {
        if let data = try? JSONEncoder().encode(modules) {
            writeSensitive(data, forKey: modulesKey) {
                defaults?.set(data, forKey: modulesKey)
            }
        }
    }
    public static func loadModules() -> [InstalledModule] {
        guard let data = readSensitiveData(forKey: modulesKey)
        else { return [] }
        return (try? JSONDecoder().decode(
            [InstalledModule].self, from: data)) ?? []
    }
    /// 配置版本快照（全部配置共用一表，按 profileID 过滤；
    /// 含完整配置文本，加密落盘）。
    public static func loadSnapshots() -> [ProfileSnapshot] {
        guard let data = readSensitiveData(forKey: snapshotsKey)
        else { return [] }
        return (try? JSONDecoder().decode(
            [ProfileSnapshot].self, from: data)) ?? []
    }
    public static func saveSnapshots(_ snapshots: [ProfileSnapshot]) {
        if let data = try? JSONEncoder().encode(snapshots) {
            writeSensitive(data, forKey: snapshotsKey) {
                defaults?.set(data, forKey: snapshotsKey)
            }
        }
    }

    /// 基础配置 + 启用模块的生效文本（Tunnel/App 共用）。
    public static func effectiveProfileText() -> String {
        let expanded = ProfileInclude.expand(
            loadProfileText() ?? "", library: loadProfileLibrary())
        let withModules = ModuleStore.effectiveProfileText(
            base: expanded, modules: loadModules()).text
        return OverrideStore.apply(OverrideStore.load(),
                                   to: withModules)
    }

    /// Tailscale 身份持久化：按节点名生成并保存 machine/node/disco
    /// 私钥（base64 32 字节），重启后同一身份重新注册。
    /// 已保存的 Tailscale 身份（只读，不生成）；无则 nil。
    /// 区分「已注册身份可复用」与「从未生成」：无 auth-key 且
    /// 无已保存身份时应明确报错，而不是生成新身份冒充已注册。
    public static func storedTailscaleIdentity(
        nodeName: String
    ) -> (machine: String, node: String, disco: String)? {
        let key = "tailscaleIdentity.\(nodeName)"
        // 身份含私钥，加密落盘（JSON Data）；旧明文为字典。
        if defaults?.data(forKey: key) != nil {
            guard let data = readSensitiveData(forKey: key),
                  let stored = try? JSONDecoder().decode(
                      [String: String].self, from: data),
                  let machine = stored["machine"],
                  let node = stored["node"],
                  let disco = stored["disco"] else { return nil }
            return (machine, node, disco)
        }
        guard let stored = defaults?.dictionary(forKey: key)
                as? [String: String],
              let machine = stored["machine"],
              let node = stored["node"],
              let disco = stored["disco"] else { return nil }
        // 旧明文字典迁移为密文（密钥不可用时原样保留）。
        if let data = try? JSONEncoder().encode(stored) {
            writeSensitive(data, forKey: key) {}
        }
        return (machine, node, disco)
    }

    public static func tailscaleIdentity(
        nodeName: String
    ) -> (machine: String, node: String, disco: String) {
        let key = "tailscaleIdentity.\(nodeName)"
        if let stored = storedTailscaleIdentity(nodeName: nodeName) {
            return stored
        }
        func randomKey() -> String {
            var rng = SystemRandomNumberGenerator()
            return Data((0..<32).map { _ in
                UInt8.random(in: UInt8.min...UInt8.max, using: &rng)
            }).base64EncodedString()
        }
        let identity = (machine: randomKey(), node: randomKey(),
                        disco: randomKey())
        let stored = ["machine": identity.machine,
                      "node": identity.node,
                      "disco": identity.disco]
        if let data = try? JSONEncoder().encode(stored) {
            writeSensitive(data, forKey: key) {
                defaults?.set(stored, forKey: key)
            }
        }
        return identity
    }

    public static func saveSelections(_ selections: [String: String]) {
        defaults?.set(selections, forKey: selectionsKey)
        postProfileChangedNotification()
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

    /// 出站模式变更通知（Darwin，App/快捷指令 -> Tunnel）：
    /// 与配置热重载分开，隧道只更新引擎模式、不整表重载，
    /// 首页切规则/全局/直连立即生效，无需重启连接。
    public static let outboundModeChangedNotification =
        "com.example.orbit.outboundModeChanged"

    /// 出站模式（rule/direct/global-proxy），脚本 $surge 设置。
    public static func outboundMode() -> String {
        defaults?.string(forKey: outboundModeKey) ?? "rule"
    }
    public static func saveOutboundMode(_ mode: String) {
        let changed = outboundMode() != mode
        defaults?.set(mode, forKey: outboundModeKey)
        if changed {
            CFNotificationCenterPostNotification(
                CFNotificationCenterGetDarwinNotifyCenter(),
                CFNotificationName(
                    rawValue: outboundModeChangedNotification
                        as CFString),
                nil, nil, true)
        }
    }

    // MARK: 网络快照（App/Tunnel 写，另一进程读）

    private static let networkSnapshotKey = "orbit.networkSnapshot"

    /// 当前 SSID/BSSID/网络类型快照经 App Group 共享：
    /// App 取得后 Tunnel 可直接用（扩展内 fetchCurrent
    /// 受签名/entitlement 影响更不可靠）。
    public static func saveNetworkSnapshot(
        _ snapshot: NetworkSnapshot) {
        guard let data = try? JSONEncoder().encode(snapshot)
        else { return }
        defaults?.set(data, forKey: networkSnapshotKey)
    }

    public static func loadNetworkSnapshot() -> NetworkSnapshot? {
        guard let data = defaults?.data(
            forKey: networkSnapshotKey) else { return nil }
        return try? JSONDecoder().decode(NetworkSnapshot.self,
                                         from: data)
    }

    // MARK: 功能开关（LocalAPI /v1/features/*）

    /// mitm/capture/rewrite/scripting 开关，默认开；
    /// 隧道热路径直接读共享存储，切换即时生效不需重启。
    public static func featureEnabled(_ feature: String) -> Bool {
        defaults?.object(forKey: "orbit.feature.\(feature)")
            as? Bool ?? true
    }

    public static func saveFeature(_ feature: String,
                                   enabled: Bool) {
        defaults?.set(enabled, forKey: "orbit.feature.\(feature)")
    }

    // MARK: - 待导入队列（ShareExtension 写，主 App 打开时消费）

    /// 队列上限：分享扩展内存与 App Group UserDefaults
    /// 都不适合囤大文本，超限拒绝入队并由扩展提示用户。
    public static let maxPendingImports = 10
    public static let maxPendingImportPayloadBytes = 2_000_000

    /// 全部待导入项（按入队顺序，旧→新）。
    /// 主队列含订阅链接/节点链接，App 侧写入时加密；
    /// 分享扩展写明文收件箱键（见上），读取时合并两键
    /// 并按 id 与 kind+payload 去重。
    public static func loadPendingImports() -> [PendingImport] {
        var queue: [PendingImport] = []
        if let data = readSensitiveData(
                forKey: pendingImportsKey,
                migrateLegacy: false),
           let decoded = try? JSONDecoder().decode(
                [PendingImport].self, from: data) {
            queue = decoded
        }
        if let data = defaults?.data(
                forKey: pendingImportsShareInboxKey),
           let inbox = try? JSONDecoder().decode(
                [PendingImport].self, from: data) {
            queue = mergePendingImports(queue, inbox)
        }
        return queue
    }

    /// 合并主队列与分享收件箱：按 id、kind+payload 去重，
    /// 按 createdAt 升序（同刻保持入队先后）。
    static func mergePendingImports(
        _ main: [PendingImport],
        _ inbox: [PendingImport]) -> [PendingImport] {
        var seenIDs = Set<String>()
        var seenPayloads = Set<String>()
        var merged: [PendingImport] = []
        for item in main + inbox {
            let payloadKey = item.kind.rawValue + "\u{1}"
                + item.payload
            guard seenIDs.insert(item.id).inserted,
                  seenPayloads.insert(payloadKey).inserted
            else { continue }
            merged.append(item)
        }
        return merged.enumerated().sorted {
            if $0.element.createdAt != $1.element.createdAt {
                return $0.element.createdAt
                    < $1.element.createdAt
            }
            return $0.offset < $1.offset
        }.map(\.element)
    }

    /// 入队一条待导入项。同 kind+payload 已在队列中时
    /// 视为成功（重复分享不重复导入）；队列满或 payload
    /// 超限返回 false，调用方应提示用户先打开 Orbit 处理。
    @discardableResult
    public static func enqueuePendingImport(
        _ item: PendingImport) -> Bool {
        guard item.payload.utf8.count
                <= maxPendingImportPayloadBytes else { return false }
        var queue = loadPendingImports()
        if queue.contains(where: {
            $0.kind == item.kind && $0.payload == item.payload
        }) {
            return true
        }
        guard queue.count < maxPendingImports else { return false }
        queue.append(item)
        return savePendingImports(queue)
    }

    /// 取出并清空队列（主 App 前台时消费）。
    /// 先清空再处理：导入失败不自动重试，避免坏数据
    /// 每次打开 App 都重复报错；结果经日志/界面反馈。
    public static func drainPendingImports() -> [PendingImport] {
        let queue = loadPendingImports()
        if !queue.isEmpty {
            defaults?.removeObject(forKey: pendingImportsKey)
            defaults?.removeObject(
                forKey: pendingImportsShareInboxKey)
        }
        return queue
    }

    public static func removePendingImport(id: String) {
        let queue = loadPendingImports().filter { $0.id != id }
        _ = savePendingImports(queue)
    }

    private static func savePendingImports(
        _ queue: [PendingImport]) -> Bool {
        guard let data = try? JSONEncoder().encode(queue)
        else { return false }
        // 传入的是合并后全表：保存成功后清分享收件箱，
        // 避免已合并/已删除项下次读取时复活。密钥暂不可用
        // 时不落盘也不清收件箱，队列未保存须如实返回 false。
        let saved = writeSensitive(data, forKey: pendingImportsKey) {
            defaults?.set(data, forKey: pendingImportsKey)
        }
        if saved {
            defaults?.removeObject(
                forKey: pendingImportsShareInboxKey)
        }
        return saved
    }

    /// Tunnel 侧：读配置并构建规则引擎。无配置时返回仅 DIRECT 的空引擎。
    /// 远程资源（RULE-SET / DOMAIN-SET / policy-path）：先同步应用缓存让引擎
    /// 立即可用，再后台异步刷新过期/缺失项，刷新后重新应用到同一引擎
    /// （selections / latencies 保留）。下载失败保留旧缓存，仅记日志。
    public static func makeEngine() -> RuleEngine {
        let text = effectiveProfileText()
        let result = SurgeParser.parse(text)
        OrbitLog.applyLoglevel(general: result.profile.general)
        let engine = RuleEngine(profile: result.profile)
        engine.selections.merge(loadSelections()) { _, new in new }
        engine.outboundMode = outboundMode()
        engine.applyTemporaryRules(TemporaryRuleStore.load())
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
        // GEOIP/ASN 数据库：同步加载（用户库缓存或内置 DB-IP Lite，
        // mmap），后台按间隔刷新用户库（未配置时用内置库不下载）。
        GeoIPStore.shared.applyCached(profile: result.profile, engine: engine)
        GeoIPStore.asnShared.applyCached(profile: result.profile, engine: engine)
        Task {
            let errors = await GeoIPStore.shared.refresh(
                profile: result.profile, engine: engine)
            for error in errors {
                OrbitLog.warn(.system, "GeoIP 刷新：\(error)")
            }
            let asnErrors = await GeoIPStore.asnShared.refresh(
                profile: result.profile, engine: engine)
            for error in asnErrors {
                OrbitLog.warn(.system, "ASN 刷新：\(error)")
            }
        }
        if !MapLocalStore.remoteRules(profile: result.profile).isEmpty {
            let profile = result.profile
            Task {
                let errors = await MapLocalStore.refresh(
                    profile: profile)
                for error in errors {
                    OrbitLog.warn(.profile, "Map Local 刷新：\(error)")
                }
            }
        }
        if !RemoteResources.remoteResourceURLs(profile: result.profile).isEmpty {
            let profile = result.profile
            Task {
                let errors = await RemoteResources.refresh(profile: profile,
                                                           engine: engine)
                for error in errors {
                    OrbitLog.warn(.profile, "远程资源刷新：\(error)")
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
        errors += await MapLocalStore.refresh(profile: profile, force: true)
        return errors
    }
}

/// 一条待导入项（分享扩展写入 App Group，主 App 消费）。
///
/// 存储格式是跨进程契约：ShareExtension 不编入 Core，
/// 其 ShareViewController 内有一份字段完全一致的镜像结构，
/// 改字段时两处必须同步。createdAt 用 Unix 秒（Double）
/// 而非 Date，避免两边 JSON 日期策略不一致。
/// 主队列键 "orbit.pendingImports" 由 App 整表 AES-GCM
/// 加密；扩展只写明文收件箱键
/// "orbit.pendingImports.shareInbox"，主 App 读取合并。
public struct PendingImport: Codable, Identifiable, Equatable {
    public enum Kind: String, Codable {
        /// http(s) 订阅链接：主 App 拉取后合并导入。
        case subscriptionURL
        /// 节点分享链接或整段订阅文本：合并进当前配置。
        case nodeLinks
        /// 完整配置文件文本：替换当前配置。
        case profileText
    }

    public var id: String
    public var kind: Kind
    public var payload: String
    public var createdAt: Double

    public init(id: String = UUID().uuidString,
                kind: Kind,
                payload: String,
                createdAt: Double = Date().timeIntervalSince1970) {
        self.id = id
        self.kind = kind
        self.payload = payload
        self.createdAt = createdAt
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
