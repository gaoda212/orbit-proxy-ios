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
/// 敏感数据加载结果：区分「暂不可用（设备未首次解锁，
/// 原密文完好，绝不能覆盖）」「损坏已隔离（可恢复）」
/// 「本来为空」「正常加载」。AppState 据此决定是否
/// 用示例/快照恢复，避免把完好数据误覆盖。
public enum SharedConfigLoadOutcome {
    case loaded
    case empty
    case corruptRecovered
    case temporarilyUnavailable
}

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

    /// 容器是否可用（进程内缓存：entitlement 运行期不变，
    /// 兜底判定热路径不反复查 FileManager）。
    public static let isContainerAvailable: Bool =
        containerURL != nil

    // MARK: - 无 App Group 兜底（providerConfiguration 通道）
    //
    // 自签证书的 provisioning profile 不含
    // group.<主 Bundle ID> 时，App 与 Tunnel 各自的
    // suite UserDefaults 互不可见、共享容器为 nil，
    // 隧道读不到配置。此前两处自检直接拦截连接，
    // 用户也无法靠手动导入 entitlements 解决。
    // 兜底：主 App 保存 VPN 配置时把隧道启动必需项
    // （生效配置文本 + 策略组选择等小项）写入
    // NETunnelProviderProtocol.providerConfiguration
    // （系统通道，不需 App Group），Tunnel 启动时
    // 读出并装为进程内覆盖层。容器可用时仍走原
    // 共享存储路径（更新鲜、支持热重载），覆盖层
    // 只在容器不可用时生效，或共享配置为空时作备份。
    // 受限项见 fallbackLimitations，日志须明示，
    // 不假装与正常模式等价。

    /// 兜底模式受限项（App/Tunnel 两侧日志共用同一份
    /// 说法，避免各写一份互相矛盾）。
    public static let fallbackLimitations =
        "运行中改配置文本/切策略组/切出站模式经 "
        + "provider message 下发完整启动包热生效"
        + "（隧道回 ack 确认，失败或启动期组件变更"
        + "时首页提示需重连）；受限项：隧道日志与"
        + "流量记录仅内存缓冲、经 provider message "
        + "回拉，隧道进程被杀后未回拉的部分丢失；"
        + "小组件/Live Activity 流量、分享扩展导入、"
        + "MITM CA 证书导出、Tailscale 身份与状态、"
        + "测速结果、抓包记录、远程资源/脚本缓存均"
        + "无法跨进程共享（各自进程内或默认状态）；"
        + "按需连接（On Demand）由系统拉起时用的是"
        + "上次保存 VPN 配置时的配置快照"

    private static let bootstrapLock = NSLock()
    private static var bootstrapOverride:
        TunnelBootstrapPayload?
    /// 隧道已应用的配置 revision（启动包/热下发包
    /// 携带，见 configRevision）：旧包（revision 更
    /// 小）一律拒绝，防迟到/重发的旧快照覆盖新快照。
    private static var appliedRevision: Int64 = 0
    /// 已应用包的内容指纹（同 revision 不同内容 =
    /// revision 计数被重置/回滚，判冲突让 App 跳号
    /// 重发，不静默当重复包吞掉）。
    private static var appliedFingerprint: Int?
    /// 上次 App 下发包的字段基线（未合并隧道本地
    /// 改动前）：隧道内脚本/LocalAPI 改选择/模式后
    /// 与基线比对得出本地改动，App 下一包未改同一
    /// 字段时保留隧道改动、改了同一字段时以 App
    /// 为准（三方合并，见 claimHotBootstrapPayload）。
    private struct BootstrapBase {
        var selections: [String: String]
        var explicitSelections: Set<String>
        var outboundMode: String
        var globalPolicy: String?
        var featureFlags: [String: Bool]
    }
    private static var bootstrapBase: BootstrapBase?

    private static func baseSnapshot(
        of payload: TunnelBootstrapPayload
    ) -> BootstrapBase {
        BootstrapBase(
            selections: payload.selections,
            explicitSelections: Set(
                payload.explicitSelections ?? []),
            outboundMode: payload.outboundMode,
            globalPolicy: payload.globalPolicy,
            featureFlags: payload.featureFlags)
    }

    /// Tunnel 已应用的配置 revision（App 进程恒 0，
    /// 只在隧道进程有意义）。
    public static var appliedBootstrapRevision: Int64 {
        bootstrapLock.lock()
        defer { bootstrapLock.unlock() }
        return appliedRevision
    }

    /// Tunnel 启动时装入 providerConfiguration 里的
    /// 启动包（App 进程一般不调用）。
    public static func installBootstrapOverride(
        _ payload: TunnelBootstrapPayload?) {
        bootstrapLock.lock()
        bootstrapOverride = payload
        bootstrapBackupInUse = false
        appliedRevision = payload?.revision ?? 0
        appliedFingerprint = payload.map {
            fingerprint(of: $0)
        }
        bootstrapBase = payload.map { baseSnapshot(of: $0) }
        bootstrapLock.unlock()
    }

    /// 已装入的启动包（不论容器是否可用）。
    public static var installedBootstrap:
        TunnelBootstrapPayload? {
        bootstrapLock.lock()
        defer { bootstrapLock.unlock() }
        return bootstrapOverride
    }

    /// 当前生效的兜底启动包：仅容器不可用时非 nil。
    /// 容器可用时返回 nil，各读取路径保持原行为。
    public static var fallbackPayload:
        TunnelBootstrapPayload? {
        isContainerAvailable ? nil : installedBootstrap
    }

    /// 是否正处于无 App Group 兜底模式。
    public static var isFallbackModeActive: Bool {
        fallbackPayload != nil
    }

    /// 容器可用但共享配置为空、已改用启动包备份
    /// （effectiveProfileText 判定后置位）。此状态下
    /// selections/模式/开关/临时规则必须与配置文本
    /// 同源走启动包——此前只有 profileText 走备份，
    /// 其余读空共享存储：模式回 rule、选择为空、
    /// 临时规则丢失，隧道跑的与 App 显示的不是一份。
    private static var bootstrapBackupInUse = false

    /// 当前应生效的启动包：容器不可用恒用；容器
    /// 可用但共享配置为空（profileText 与配置库键
    /// 都缺失，或 effectiveProfileText 已判定改用
    /// 备份）时用。共享配置非空时返回 nil，恒以
    /// 共享存储为准（更新鲜、支持热重载）。
    public static var activeBootstrapPayload:
        TunnelBootstrapPayload? {
        guard let payload = installedBootstrap else {
            return nil
        }
        if !isContainerAvailable { return payload }
        bootstrapLock.lock()
        let backupInUse = bootstrapBackupInUse
        bootstrapLock.unlock()
        if backupInUse { return payload }
        let sharedEmpty =
            defaults?.object(forKey: profileKey) == nil
            && defaults?.object(forKey: profileLibraryKey) == nil
        return sharedEmpty ? payload : nil
    }

    /// 隧道引擎已建好后释放启动包里的配置文本
    /// （可达 MB 级，与解析后的 Profile 双份驻留）：
    /// 其余小项与已应用 revision/指纹保留。运行中
    /// 改配置靠 provider message 全量热下发新包
    /// （见 claimHotBootstrapPayload），不依赖这份
    /// 已释放的文本；容器可用但共享为空时
    /// reloadProfile 见空文本保留当前引擎不重载。
    public static func releaseBootstrapProfileText() {
        bootstrapLock.lock()
        if var payload = bootstrapOverride,
           !payload.profileText.isEmpty {
            payload.profileText = ""
            bootstrapOverride = payload
        }
        bootstrapLock.unlock()
    }

    /// 运行中变更通知（进程内 NotificationCenter，
    /// 主 App 内）：配置文本/模块/覆盖层/selections/
    /// 出站模式/global/功能开关等任一启动包字段
    /// 变更时发出，VPNManager 据此经 provider
    /// message 下发完整启动包给运行中的隧道并等
    /// ack。无条件发（不只兜底）：容器可能不对称
    /// （主 App 可用、隧道不可用），此时共享存储与
    /// Darwin 通知都送不到新值；容器真共享时下发
    /// 与热重载同值，revision 对齐后隧道判重复包
    /// 不重复应用。
    public static let runtimeUpdateRequestedNotification =
        Notification.Name(
            "com.example.orbit.runtimeUpdateRequested")

    /// 当前进程是否为扩展（Tunnel/Widget/Share）：
    /// 配置 revision 只由主 App 进程递增——隧道内
    /// 脚本/LocalAPI 的改动走本地改动合并（见
    /// noteTunnelLocalChange），不进 App 的 revision
    /// 计数，否则两进程各数各的、旧包判定失效。
    static var isExtensionProcess: Bool {
        Bundle.main.bundleURL.pathExtension == "appex"
    }

    // MARK: - 配置 revision（三份快照对齐）
    //
    // App 内存（AppState）→ SharedConfig 存储 →
    // 隧道（启动包覆盖层 + 引擎）三份快照靠同一
    // revision 对齐：主 App 每次改启动包字段时
    // revision+1 并持久化在本进程 suite（App 重启
    // 不回退）；启动包（providerConfiguration）与
    // 热下发包都携带 revision；隧道只应用更大
    // revision，同 revision 同内容判重复、同
    // revision 不同内容判冲突、更小判过期，App
    // 据 ack 跳号重发。按需连接被系统拉起时隧道
    // 用的是上次保存的旧 revision 快照，App 打开/
    // 连上后对账发现 revision 不一致即全量下发。

    private static let configRevisionKey =
        "orbit.configRevision"
    private static let revisionLock = NSLock()

    /// 主 App 当前配置 revision（隧道进程读到的是
    /// 自己 suite 的隔离副本，无意义，勿用）。
    public static func currentConfigRevision() -> Int64 {
        revisionLock.lock()
        defer { revisionLock.unlock() }
        return (defaults?.object(
            forKey: configRevisionKey) as? NSNumber)?
            .int64Value ?? 0
    }

    /// 配置已变更：revision+1 持久化并通知
    /// VPNManager 下发。扩展进程不递增不通知
    /// （隧道本地改动另走合并路径）。
    @discardableResult
    static func noteConfigChanged() -> Int64 {
        guard !isExtensionProcess else {
            return currentConfigRevision()
        }
        revisionLock.lock()
        let next = ((defaults?.object(
            forKey: configRevisionKey) as? NSNumber)?
            .int64Value ?? 0) + 1
        defaults?.set(NSNumber(value: next),
                      forKey: configRevisionKey)
        revisionLock.unlock()
        NotificationCenter.default.post(
            name: runtimeUpdateRequestedNotification,
            object: nil)
        return next
    }

    /// 把 revision 跳到至少 target（隧道 ack 报告
    /// 已应用更高 revision、或同 revision 内容冲突
    /// 时，App 跳号后重发当前配置自愈；不发通知，
    /// 调用方直接重推）。
    @discardableResult
    public static func advanceConfigRevision(
        toAtLeast target: Int64
    ) -> Int64 {
        revisionLock.lock()
        defer { revisionLock.unlock() }
        let current = (defaults?.object(
            forKey: configRevisionKey) as? NSNumber)?
            .int64Value ?? 0
        guard target > current else { return current }
        defaults?.set(NSNumber(value: target),
                      forKey: configRevisionKey)
        return target
    }

    /// 启动包字段内容指纹（不含 revision/savedAt/
    /// 订阅节点）：App 侧判「与上次 ack 是否同
    /// 内容」、隧道侧判同 revision 是否同内容。
    /// Hasher 种子每进程随机，只在同进程内比对，
    /// 绝不跨进程传指纹比对。
    public static func fingerprint(
        of payload: TunnelBootstrapPayload
    ) -> Int {
        var hasher = Hasher()
        hasher.combine(payload.profileText)
        for group in payload.selections.keys.sorted() {
            hasher.combine(group)
            hasher.combine(payload.selections[group])
        }
        for group in (payload.explicitSelections ?? [])
            .sorted() {
            hasher.combine(group)
        }
        hasher.combine(payload.outboundMode)
        hasher.combine(normalizedGlobalPolicy(
            payload.globalPolicy))
        hasher.combine(payload.latencyModeRaw)
        for name in TunnelBootstrapPayload.featureNames {
            hasher.combine(name)
            hasher.combine(payload.featureFlags[name] ?? true)
        }
        for rule in payload.temporaryRules {
            hasher.combine(rule.raw)
            hasher.combine(
                rule.expiresAt?.timeIntervalSince1970)
            hasher.combine(rule.clearOnDisconnect)
        }
        return hasher.finalize()
    }

    /// 主 App 当前生效配置指纹（轻量版，不组装
    /// 订阅节点）：字段口径与 fingerprint(of:) 一致，
    /// 同进程内可直接比对。
    public static func currentConfigFingerprint() -> Int {
        var flags: [String: Bool] = [:]
        for name in TunnelBootstrapPayload.featureNames {
            flags[name] = featureEnabled(name)
        }
        return fingerprint(of: TunnelBootstrapPayload(
            profileText: effectiveProfileText(),
            selections: loadSelections(),
            outboundMode: outboundMode(),
            globalPolicy: globalPolicy(),
            latencyModeRaw: latencyMode().rawValue,
            featureFlags: flags,
            temporaryRules: TemporaryRuleStore.load(),
            explicitSelections: Array(
                loadExplicitSelectionGroups()).sorted(),
            savedAt: 0))
    }

    static func normalizedGlobalPolicy(
        _ policy: String?
    ) -> String? {
        let trimmed = policy?.trimmingCharacters(
            in: .whitespaces)
        return (trimmed?.isEmpty == false) ? trimmed : nil
    }

    /// 组装当前运行中变更小包（旧通道兼容：新版
    /// App 改下发完整启动包，此包只供旧版隧道/
    /// 单测；携带 revision 供隧道判过期）。
    public static func currentRuntimeUpdate()
        -> TunnelRuntimeUpdate {
        TunnelRuntimeUpdate(
            selections: loadSelections(),
            explicitSelections: Array(
                loadExplicitSelectionGroups()).sorted(),
            outboundMode: outboundMode(),
            globalPolicy: globalPolicy(),
            revision: currentConfigRevision())
    }

    /// Tunnel 侧应用运行中变更小包到启动包覆盖层
    /// （后续 loadSelections/outboundMode 等读取
    /// 与引擎同源）；revision 过期时拒绝（accepted
    /// =false，引擎不要应用）。返回净化后的包。
    @discardableResult
    public static func applyRuntimeUpdate(
        _ update: TunnelRuntimeUpdate
    ) -> (update: TunnelRuntimeUpdate, accepted: Bool) {
        let clean = update.sanitized()
        bootstrapLock.lock()
        defer { bootstrapLock.unlock() }
        if let revision = clean.revision,
           revision < appliedRevision {
            return (clean, false)
        }
        if var payload = bootstrapOverride {
            payload.selections = clean.selections
            payload.explicitSelections =
                clean.explicitSelections
            payload.outboundMode = clean.outboundMode
            payload.globalPolicy = clean.globalPolicy
            if let revision = clean.revision {
                payload.revision = revision
                appliedRevision = max(
                    appliedRevision, revision)
            }
            bootstrapOverride = payload
            // 小包字段即新基线（隧道本地改动已被
            // App 权威值覆盖，见三方合并注释）。
            if var base = bootstrapBase {
                base.selections = clean.selections
                base.explicitSelections = Set(
                    clean.explicitSelections)
                base.outboundMode = clean.outboundMode
                base.globalPolicy = clean.globalPolicy
                bootstrapBase = base
            }
        }
        return (clean, true)
    }

    /// 热下发完整启动包的判定结果（隧道侧）。
    public enum HotBootstrapOutcome {
        /// 已装为覆盖层并推进 appliedRevision，
        /// 关联值是合并隧道本地改动后的生效包，
        /// 调用方据此热应用引擎。
        case applied(TunnelBootstrapPayload)
        /// 同 revision 同内容（重试/重复下发）：
        /// 引擎已是这份配置，直接 ack 不重复应用。
        case duplicate(revision: Int64)
        /// 旧包迟到：已应用更新的 revision，拒绝。
        case stale(appliedRevision: Int64)
        /// 同 revision 不同内容（App revision 计数
        /// 被重置/回滚）：拒绝，App 跳号重发。
        case conflict(appliedRevision: Int64)
    }

    /// 隧道侧认领一份热下发完整启动包：净化 →
    /// revision 判定 → 与隧道本地改动三方合并 →
    /// 装为覆盖层并推进已应用 revision/指纹/基线。
    /// 只做状态认领，不碰引擎（引擎热应用由
    /// PacketTunnelProvider 在串行队列里随后做；
    /// 认领后引擎应用失败由 ack 的 needsReconnect
    /// 明示，不回滚 revision，避免重试被判重复）。
    public static func claimHotBootstrapPayload(
        _ incomingRaw: TunnelBootstrapPayload
    ) -> HotBootstrapOutcome {
        let incoming = incomingRaw.sanitizedForHotApply()
        let incomingFingerprint = fingerprint(of: incoming)
        // 容器可用但共享为空（不对称）时覆盖层须
        // 继续作数据源；先在锁外读 defaults。
        let sharedEmpty =
            defaults?.object(forKey: profileKey) == nil
            && defaults?.object(forKey: profileLibraryKey)
                == nil
        bootstrapLock.lock()
        defer { bootstrapLock.unlock() }
        let revision = incoming.revision
            ?? (appliedRevision + 1)
        if revision < appliedRevision {
            return .stale(appliedRevision: appliedRevision)
        }
        if revision == appliedRevision,
           bootstrapOverride != nil {
            return incomingFingerprint == appliedFingerprint
                ? .duplicate(revision: revision)
                : .conflict(appliedRevision: appliedRevision)
        }
        var effective = incoming
        effective.revision = revision
        // 三方合并：base=上次 App 包，effective 现值
        // =隧道当前生效（含脚本/LocalAPI 本地改动），
        // incoming=App 新包。App 未改的字段保留隧道
        // 本地改动，App 改了的字段以 App 为准。
        if let base = bootstrapBase,
           let current = bootstrapOverride {
            var selections = incoming.selections
            for group in Set(base.selections.keys)
                .union(current.selections.keys)
            where current.selections[group]
                != base.selections[group]
                && incoming.selections[group]
                    == base.selections[group] {
                selections[group] =
                    current.selections[group]
            }
            effective.selections = selections
            var explicit = Set(
                incoming.explicitSelections ?? [])
            let baseExplicit = base.explicitSelections
            let currentExplicit = Set(
                current.explicitSelections ?? [])
            for group in currentExplicit
                .subtracting(baseExplicit)
            where !explicit.contains(group) {
                explicit.insert(group)
            }
            for group in baseExplicit
                .subtracting(currentExplicit)
            where explicit.contains(group) {
                explicit.remove(group)
            }
            effective.explicitSelections =
                Array(explicit).sorted()
            if current.outboundMode != base.outboundMode,
               incoming.outboundMode == base.outboundMode {
                effective.outboundMode = current.outboundMode
            }
            if normalizedGlobalPolicy(current.globalPolicy)
                != normalizedGlobalPolicy(base.globalPolicy),
               normalizedGlobalPolicy(incoming.globalPolicy)
                == normalizedGlobalPolicy(base.globalPolicy) {
                effective.globalPolicy = current.globalPolicy
            }
            var flags = incoming.featureFlags
            for name in TunnelBootstrapPayload.featureNames {
                let baseValue = base.featureFlags[name] ?? true
                let currentValue =
                    current.featureFlags[name] ?? true
                let incomingValue =
                    incoming.featureFlags[name] ?? true
                if currentValue != baseValue,
                   incomingValue == baseValue {
                    flags[name] = currentValue
                }
            }
            effective.featureFlags = flags
        }
        bootstrapOverride = effective
        if sharedEmpty || !isContainerAvailable {
            bootstrapBackupInUse = true
        }
        appliedRevision = revision
        // 指纹记 App 原包（未合并本地改动）：同包
        // 重发判重复，本地改动不影响判定。
        appliedFingerprint = incomingFingerprint
        bootstrapBase = baseSnapshot(of: incoming)
        return .applied(effective)
    }

    /// 隧道内本地改动（脚本 $surge.setSelectGroup-
    /// Policy/setOutboundMode、LocalAPI 选择/模式/
    /// 开关）：同步进启动包覆盖层，使 load* 读取、
    /// 引擎与覆盖层三处同源；基线不动，App 下一包
    /// 三方合并时据此保留未被 App 改动的字段。
    /// 主 App 进程不走此路（改动走 revision 下发）。
    static func noteTunnelLocalChange(
        _ mutate: (inout TunnelBootstrapPayload) -> Void
    ) {
        guard isExtensionProcess else { return }
        bootstrapLock.lock()
        if var payload = bootstrapOverride {
            mutate(&payload)
            bootstrapOverride = payload
        }
        bootstrapLock.unlock()
    }

    private static let profileKey = "profileText"
    private static let selectionsKey = "groupSelections"
    private static let mitmCAKey = "mitmCACertificateDER"
    private static let latencyModeKey = "latencyTestMode"
    private static let onDemandKey = "onDemandEnabled"
    private static let onDemandSuspendedKey =
        "onDemandSuspendedByManualStop"
    private static let geoIPStatusKey = "geoIPStatus"
    private static let outboundModeKey = "outboundMode"
    private static let globalPolicyKey = "globalPolicy"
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

    /// 同内容保存守卫：App 启动载入会把读到的配置
    /// 原样写回（profileText didSet 等），同内容不
    /// 递增 revision、不触发全量下发。FNV-1a 哈希
    /// + 长度存 defaults 比对（跨进程稳定）；哈希
    /// 碰撞漏判的极小概率由 VPNManager 指纹对账
    /// 兜底（指纹不一致会跳号下发）。
    private static func savedDataHash(_ data: Data) -> String {
        var hash: UInt64 = 0xcbf2_9ce4_8422_2325
        for byte in data {
            hash ^= UInt64(byte)
            hash &*= 0x0000_0100_0000_01b3
        }
        return "\(hash):\(data.count)"
    }

    static func isUnchangedSavedData(
        _ data: Data, forKey key: String
    ) -> Bool {
        guard !isExtensionProcess,
              defaults?.object(forKey: key) != nil
        else { return false }
        return defaults?.string(
            forKey: "orbit.savedHash.\(key)")
            == savedDataHash(data)
    }

    static func recordSavedDataHash(
        _ data: Data, forKey key: String
    ) {
        guard !isExtensionProcess else { return }
        defaults?.set(savedDataHash(data),
                      forKey: "orbit.savedHash.\(key)")
    }

    /// 加密写入；密钥永久不可用时执行 plaintextFallback
    /// 按旧格式存；暂不可用（未首次解锁）时本次不写、
    /// 保留原数据并记日志。返回是否已落盘。
    /// 覆盖层（orbit.overrideLayer）在此挂 revision
    /// 递增：OverrideStore 在本文件外、保存入口只
    /// 有这一条写路径，覆盖层是生效配置的一部分，
    /// 改了必须下发隧道（此前改覆盖层隧道无感知）。
    @discardableResult
    static func writeSensitive(
        _ plain: Data, forKey key: String,
        plaintextFallback: () -> Void
    ) -> Bool {
        let isOverrideLayer = key == "orbit.overrideLayer"
        if isOverrideLayer,
           isUnchangedSavedData(plain, forKey: key) {
            return true
        }
        let written: Bool
        switch OrbitSecureStore.seal(plain) {
        case .sealed(let sealed):
            defaults?.set(sealed, forKey: key)
            written = true
        case .plaintextFallback:
            plaintextFallback()
            written = true
        case .deferWrite:
            OrbitLog.warnOnce(
                "secure-defer-\(key)", .system,
                "数据密钥暂不可用（设备未首次解锁？），"
                + "本次未写入 \(key)，保留原数据")
            written = false
        }
        if written, isOverrideLayer {
            recordSavedDataHash(plain, forKey: key)
            noteConfigChanged()
        }
        return written
    }

    /// 读取敏感 Data 并报告结果（见
    /// SharedConfigLoadOutcome）：密文解密；旧明文
    /// 原样返回并（migrateLegacy 时）迁移为密文；
    /// 密文解不开时保留备份副本。
    static func readSensitiveDataWithOutcome(
        forKey key: String, migrateLegacy: Bool = true
    ) -> (data: Data?, outcome: SharedConfigLoadOutcome) {
        guard let stored = defaults?.data(forKey: key)
        else { return (nil, .empty) }
        switch OrbitSecureStore.open(stored) {
        case .plain(let plain):
            return (plain, .loaded)
        case .notSealed:
            if migrateLegacy {
                // 已是明文存量：能加密则迁移，不能则原样保留。
                writeSensitive(stored, forKey: key) {}
            }
            return (stored, .loaded)
        case .failed:
            preserveUndecryptable(stored, key: key)
            return (nil, .corruptRecovered)
        case .temporarilyUnavailable:
            // 设备未首次解锁：原密文完好，本次按空处理，
            // 不备份、不覆盖，解锁后自然恢复。调用方
            // 必须据 outcome 避免把恢复示例写回去覆盖。
            OrbitLog.warnOnce(
                "secure-read-defer-\(key)", .system,
                "数据密钥暂不可用（设备未首次解锁？），"
                + "本次未读取 \(key)，原密文保留")
            return (nil, .temporarilyUnavailable)
        }
    }

    static func readSensitiveData(
        forKey key: String, migrateLegacy: Bool = true
    ) -> Data? {
        readSensitiveDataWithOutcome(
            forKey: key, migrateLegacy: migrateLegacy).data
    }

    /// 损坏数据隔离：原样另存 <key>.corruptBackup
    /// （已有不同备份时另存 .latest，最多两份防膨胀），
    /// 上层随后可用示例/快照恢复而不丢唯一副本。
    static func quarantineCorruptData(_ data: Data, forKey key: String) {
        let backupKey = key + ".corruptBackup"
        let existing = defaults?.data(forKey: backupKey)
        if existing == data { return }
        if existing == nil {
            defaults?.set(data, forKey: backupKey)
        } else if defaults?.data(forKey: backupKey + ".latest")
            != data {
            defaults?.set(data, forKey: backupKey + ".latest")
        } else {
            return
        }
        OrbitLog.error(
            .system,
            "数据 \(key) 损坏，已隔离备份到 \(backupKey)，"
            + "将用可恢复内容继续启动")
    }

    /// 损坏的非 Data 对象（类型被写坏）隔离，同上。
    static func quarantineCorruptObject(
        _ object: Any, forKey key: String) {
        let backupKey = key + ".corruptBackup"
        func isSame(_ stored: Any?) -> Bool {
            guard let stored else { return false }
            return (stored as? NSObject)?.isEqual(
                object as? NSObject) ?? false
        }
        if isSame(defaults?.object(forKey: backupKey)) { return }
        if defaults?.object(forKey: backupKey) == nil {
            defaults?.set(object, forKey: backupKey)
        } else if !isSame(
            defaults?.object(forKey: backupKey + ".latest")) {
            defaults?.set(object, forKey: backupKey + ".latest")
        } else {
            return
        }
        OrbitLog.error(
            .system,
            "数据 \(key) 类型损坏，已隔离备份到 \(backupKey)")
    }

    /// 解码前字节门上限（各存储正常规模的数倍
    /// 余量）：快照保存侧 cappedSnapshots 总文本
    /// ≤8MB，16MB 门不误伤合法数据；配置库多份
    /// 大配置给 32MB；模块 200 份上限给 16MB。
    /// 超限视为损坏/异常膨胀，隔离备份后按损坏
    /// 恢复，不整表 JSON 解码打爆内存（旧实现
    /// 只限条数，单条文本无限大时条数门无效）。
    static let maxSnapshotBytes = 16_000_000
    static let maxProfileLibraryBytes = 32_000_000
    static let maxModulesBytes = 16_000_000

    /// 数组逐元素抢救解码：整表解码失败时逐个元素
    /// 解码，保留完好项、丢弃损坏项，避免一份配置/
    /// 一个模块损坏导致整库丢失。limit 防损坏超大
    /// 数组打爆内存，maxBytes 在解码前先挡字节数。
    static func salvageDecodeArray<T: Decodable>(
        _ type: T.Type, from data: Data, limit: Int = 10_000,
        maxBytes: Int = 32_000_000
    ) -> (values: [T], dropped: Int, topLevelCorrupt: Bool) {
        guard data.count <= maxBytes else {
            OrbitLog.error(.system,
                "数据 \(data.count) 字节超过解码门 "
                + "\(maxBytes)，拒绝整表解码")
            return ([], 0, true)
        }
        if let decoded = try? JSONDecoder().decode(
            [T].self, from: data) {
            return (Array(decoded.prefix(limit)),
                    max(0, decoded.count - limit), false)
        }
        guard let raw = try? JSONSerialization.jsonObject(
            with: data) as? [Any] else {
            return ([], 0, true)
        }
        var values: [T] = []
        var dropped = max(0, raw.count - limit)
        for element in raw.prefix(limit) {
            if let elementData = try? JSONSerialization.data(
                withJSONObject: [element]),
               let decoded = try? JSONDecoder().decode(
                   [T].self, from: elementData),
               let value = decoded.first {
                values.append(value)
            } else {
                dropped += 1
            }
        }
        return (values, dropped, false)
    }

    /// 配置库抢救解码：整库失败时逐份配置抢救，
    /// 重复 id 重新生成（Identifiable 重复会让
    /// 列表渲染错乱），activeID 失效回退第一份。
    static func decodeProfileLibrarySalvaging(
        data: Data
    ) -> (library: ProfileLibrary?, dropped: Int,
          corrupt: Bool) {
        guard data.count <= maxProfileLibraryBytes else {
            OrbitLog.error(.system,
                "配置库 \(data.count) 字节超过解码门 "
                + "\(maxProfileLibraryBytes)，拒绝整表解码")
            return (nil, 0, true)
        }
        if var library = try? JSONDecoder().decode(
            ProfileLibrary.self, from: data) {
            library.normalize()
            return (library, 0, false)
        }
        guard let dict = try? JSONSerialization.jsonObject(
                with: data) as? [String: Any],
              let rawProfiles = dict["profiles"] as? [Any]
        else { return (nil, 0, true) }
        var profiles: [StoredProfile] = []
        var dropped = max(0, rawProfiles.count - 1_000)
        var seenIDs = Set<String>()
        for element in rawProfiles.prefix(1_000) {
            guard let elementData = try? JSONSerialization.data(
                    withJSONObject: [element]),
                  var profile = (try? JSONDecoder().decode(
                      [StoredProfile].self,
                      from: elementData))?.first else {
                dropped += 1
                continue
            }
            if profile.id.isEmpty
                || !seenIDs.insert(profile.id).inserted {
                profile.id = UUID().uuidString
                seenIDs.insert(profile.id)
            }
            profiles.append(profile)
        }
        guard !profiles.isEmpty else {
            return (nil, dropped, true)
        }
        let activeID = dict["activeID"] as? String
            ?? profiles[0].id
        return (ProfileLibrary(
            profiles: profiles, activeID: activeID),
            dropped, false)
    }

    /// 配置文本是否可用：非空、无 NUL/大量替换字符、
    /// 含已知段头。损坏文本（截断/二进制/空）据此
    /// 触发快照/示例恢复，而不是带着空引擎启动。
    public static func isUsableProfileText(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(
            in: SurgeParser.importWhitespace.union(.newlines))
        guard !trimmed.isEmpty, !text.contains("\0") else {
            return false
        }
        let replacementCount = text.filter {
            $0 == "\u{FFFD}"
        }.count
        if replacementCount > 0,
           Double(replacementCount) > Double(text.count) * 0.01 {
            return false
        }
        let known: Set<String> = [
            "general", "proxy", "proxy group", "rule", "host",
            "mitm", "script", "panel", "url rewrite",
            "header rewrite", "body rewrite", "map local",
            "keystore", "ssid setting", "testing",
            "port forwarding", "ponte", "dhcp",
            "snell server", "mtproto", "dns server",
            "dns rule", "ip rewrite",
        ]
        for line in text.components(
            separatedBy: .newlines).prefix(5_000) {
            var t = SurgeParser.asciiFolded(line)
                .replacingOccurrences(of: "\u{3000}", with: " ")
                .trimmingCharacters(
                    in: SurgeParser.importWhitespace)
                .lowercased()
            if (t.hasPrefix("【") || t.hasPrefix("［"))
                && (t.hasSuffix("】") || t.hasSuffix("］")) {
                t = "[" + String(t.dropFirst().dropLast()) + "]"
            }
            guard t.hasPrefix("["), t.hasSuffix("]") else {
                continue
            }
            let section = String(t.dropFirst().dropLast())
                .trimmingCharacters(
                    in: SurgeParser.importWhitespace)
            if known.contains(section)
                || section.hasPrefix("wireguard ")
                || section.hasPrefix("tailscale ")
                || section.hasPrefix("ruleset ") {
                return true
            }
        }
        return false
    }

    /// 损坏配置文本隔离（加密落盘，恢复前调用）。
    public static func quarantineCorruptProfileText(
        _ text: String) {
        guard !text.isEmpty else { return }
        writeSensitive(
            Data(text.utf8),
            forKey: profileKey + ".corruptTextBackup") {
            defaults?.set(
                text, forKey: profileKey + ".corruptTextBackup")
        }
    }

    /// 快照文本总字节上限（保存侧口径，解码门
    /// maxSnapshotBytes 为其两倍留 JSON 开销余量）。
    static let maxSnapshotTextBytes = 8_000_000

    /// 快照上限：每配置最新 30 个、总计 300 个、
    /// 文本总计 ≤8MB。快照是历史记录，超限丢最旧，
    /// 防止多配置下内存与 UserDefaults 无限膨胀。
    /// 单份文本本身超 8MB 的快照一律不保留——旧
    /// 实现给首份开了例外（out 为空时不判超限），
    /// 一份 >8MB（甚至 >16MB 解码门）的快照能
    /// 整表写进去、下次加载整表被判损坏，自砖。
    /// 跳过超大份后继续保留其后较小的旧快照，
    /// 不因一份超大清空全部历史。
    public static func cappedSnapshots(
        _ snapshots: [ProfileSnapshot]) -> [ProfileSnapshot] {
        let sorted = snapshots.sorted {
            $0.createdAt > $1.createdAt
        }
        var perProfile: [String: Int] = [:]
        var totalBytes = 0
        var out: [ProfileSnapshot] = []
        for snapshot in sorted {
            let count = perProfile[snapshot.profileID] ?? 0
            guard count < 30, out.count < 300 else { continue }
            let bytes = snapshot.text.utf8.count
            if bytes > maxSnapshotTextBytes {
                OrbitLog.warnOnce(
                    "snapshot-oversized", .system,
                    "一份配置快照文本 \(bytes) 字节超过 "
                    + "\(maxSnapshotTextBytes) 上限，"
                    + "未保留该快照（其余快照不受影响）")
                continue
            }
            if totalBytes + bytes > maxSnapshotTextBytes {
                continue
            }
            perProfile[snapshot.profileID] = count + 1
            totalBytes += bytes
            out.append(snapshot)
        }
        return out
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
        let data = Data(text.utf8)
        if isUnchangedSavedData(data, forKey: profileKey) {
            return
        }
        let written = writeSensitive(
            data, forKey: profileKey) {
            defaults?.set(text, forKey: profileKey)
        }
        if written {
            recordSavedDataHash(data, forKey: profileKey)
            // 主 App 改配置：revision+1 并通知
            // VPNManager 全量热下发（扩展进程内
            // noteConfigChanged 自动跳过）。
            noteConfigChanged()
        }
        postProfileChangedNotification()
    }
    public static func loadProfileTextWithOutcome()
        -> (text: String?, outcome: SharedConfigLoadOutcome) {
        if defaults?.data(forKey: profileKey) != nil {
            let result = readSensitiveDataWithOutcome(
                forKey: profileKey)
            guard let data = result.data else {
                return (nil, result.outcome)
            }
            guard let text = String(
                data: data, encoding: .utf8) else {
                // 非 UTF-8 损坏：隔离原字节后报告损坏，
                // 上层用快照/示例恢复，不崩不覆盖唯一副本。
                quarantineCorruptData(data, forKey: profileKey)
                return (nil, .corruptRecovered)
            }
            return (text, .loaded)
        }
        if let legacy = defaults?.string(forKey: profileKey) {
            // 旧明文迁移为密文（密钥不可用时原样保留）。
            writeSensitive(Data(legacy.utf8), forKey: profileKey) {}
            return (legacy, .loaded)
        }
        if let object = defaults?.object(forKey: profileKey) {
            quarantineCorruptObject(object, forKey: profileKey)
            return (nil, .corruptRecovered)
        }
        return (nil, .empty)
    }
    public static func loadProfileText() -> String? {
        loadProfileTextWithOutcome().text
    }
    /// 数组编码字节封顶：按序保留能装进 maxBytes
    /// 的最长前缀（逐项编码估算 + 整表编码复核），
    /// 返回编码数据与保留条数。写入侧与读取侧
    /// 解码门共用同一上限，防「写得进、读不出」
    /// 自砖：旧实现写入不限字节，整表超过解码门
    /// 后下次加载被判损坏隔离。
    static func encodedPrefix<T: Encodable>(
        _ items: [T], maxBytes: Int
    ) -> (data: Data, kept: Int)? {
        let encoder = JSONEncoder()
        var kept = 0
        var total = 2   // "[]"
        for item in items {
            guard let size = try? encoder.encode(item).count
            else { break }
            let addition = size + (kept > 0 ? 1 : 0)
            if total + addition > maxBytes { break }
            total += addition
            kept += 1
        }
        var prefix = Array(items.prefix(kept))
        while true {
            guard let data = try? encoder.encode(prefix)
            else { return nil }
            if data.count <= maxBytes {
                return (data, prefix.count)
            }
            // 估算与整表编码不一致时逐个丢尾复核，
            // 保证落盘字节恒不超门。
            guard !prefix.isEmpty else { return nil }
            prefix.removeLast()
        }
    }

    /// 多配置库（JSON，含各配置文本与订阅来源 URL，加密落盘）；
    /// 激活配置文本同时经 saveProfileText 同步。
    /// 编码超过解码门（maxProfileLibraryBytes）时
    /// 拒绝本次写入、保留已存的完好库并记 error，
    /// 不把读不回来的整表写进去自砖；配置是用户
    /// 数据，不擅自删份凑字节。返回是否已落盘。
    @discardableResult
    public static func saveProfileLibrary(
        _ library: ProfileLibrary) -> Bool {
        guard let data = try? JSONEncoder().encode(library)
        else {
            OrbitLog.error(.system,
                "配置库编码失败，本次未写入，保留已存配置库")
            return false
        }
        guard data.count <= maxProfileLibraryBytes else {
            OrbitLog.error(.system,
                "配置库 \(data.count) 字节超过上限 "
                + "\(maxProfileLibraryBytes)，本次未写入，"
                + "保留已存配置库；请删减配置或精简"
                + "大配置文本后重试")
            return false
        }
        if isUnchangedSavedData(
            data, forKey: profileLibraryKey) {
            return true
        }
        let written = writeSensitive(
            data, forKey: profileLibraryKey) {
            defaults?.set(data, forKey: profileLibraryKey)
        }
        if written {
            recordSavedDataHash(
                data, forKey: profileLibraryKey)
            noteConfigChanged()
        }
        return written
    }
    public static func loadProfileLibraryWithOutcome()
        -> (library: ProfileLibrary?,
            outcome: SharedConfigLoadOutcome) {
        let result = readSensitiveDataWithOutcome(
            forKey: profileLibraryKey)
        guard let data = result.data else {
            if result.outcome == .empty,
               let object = defaults?.object(
                   forKey: profileLibraryKey) {
                quarantineCorruptObject(
                    object, forKey: profileLibraryKey)
                return (nil, .corruptRecovered)
            }
            return (nil, result.outcome)
        }
        let salvaged = decodeProfileLibrarySalvaging(data: data)
        if salvaged.corrupt || salvaged.dropped > 0 {
            quarantineCorruptData(data, forKey: profileLibraryKey)
            return (salvaged.library, .corruptRecovered)
        }
        return (salvaged.library, .loaded)
    }
    public static func loadProfileLibrary() -> ProfileLibrary? {
        loadProfileLibraryWithOutcome().library
    }

    /// 已安装模块（独立开关/订阅更新，含模块订阅 URL 与
    /// 脚本内容，加密落盘）；生效配置由 ModuleStore 合并。
    /// 条数（200）与编码字节（maxModulesBytes，与
    /// 读取解码门同上限）双封顶：超字节按序裁尾
    /// 并记日志，不写读不回来的整表自砖；首个
    /// 模块本身就超上限时拒绝写入、保留已存模块，
    /// 不以空表覆盖。返回是否已落盘。
    @discardableResult
    public static func saveModules(
        _ modules: [InstalledModule]) -> Bool {
        // 模块数上限防损坏/误操作膨胀（正常远小于此）。
        let capped = Array(modules.prefix(200))
        guard let encoded = encodedPrefix(
            capped, maxBytes: maxModulesBytes) else {
            OrbitLog.error(.system,
                "模块表编码失败，本次未写入，保留已存模块")
            return false
        }
        if encoded.kept == 0, !capped.isEmpty {
            OrbitLog.error(.system,
                "首个模块本身超过 \(maxModulesBytes) 字节"
                + "上限，本次未写入，保留已存模块")
            return false
        }
        if encoded.kept < capped.count {
            OrbitLog.error(.system,
                "模块表超过 \(maxModulesBytes) 字节上限，"
                + "只保存前 \(encoded.kept) 个模块，"
                + "其余 \(capped.count - encoded.kept) 个"
                + "未保存；请删减大模块后重试")
        }
        if isUnchangedSavedData(
            encoded.data, forKey: modulesKey) {
            return true
        }
        let written = writeSensitive(
            encoded.data, forKey: modulesKey) {
            defaults?.set(encoded.data, forKey: modulesKey)
        }
        if written {
            recordSavedDataHash(
                encoded.data, forKey: modulesKey)
            noteConfigChanged()
        }
        return written
    }
    public static func loadModulesWithOutcome()
        -> (modules: [InstalledModule],
            outcome: SharedConfigLoadOutcome) {
        let result = readSensitiveDataWithOutcome(
            forKey: modulesKey)
        guard let data = result.data else {
            if result.outcome == .empty,
               let object = defaults?.object(forKey: modulesKey) {
                quarantineCorruptObject(object, forKey: modulesKey)
                return ([], .corruptRecovered)
            }
            return ([], result.outcome)
        }
        let salvaged = salvageDecodeArray(
            InstalledModule.self, from: data, limit: 1_000,
            maxBytes: maxModulesBytes)
        var modules = Array(salvaged.values.prefix(200))
        var seenIDs = Set<String>()
        for index in modules.indices {
            if modules[index].id.isEmpty
                || !seenIDs.insert(modules[index].id).inserted {
                modules[index].id = UUID().uuidString
                seenIDs.insert(modules[index].id)
            }
        }
        if salvaged.topLevelCorrupt || salvaged.dropped > 0 {
            quarantineCorruptData(data, forKey: modulesKey)
            return (modules, .corruptRecovered)
        }
        return (modules, .loaded)
    }
    public static func loadModules() -> [InstalledModule] {
        loadModulesWithOutcome().modules
    }
    /// 配置版本快照（全部配置共用一表，按 profileID 过滤；
    /// 含完整配置文本，加密落盘）。
    public static func loadSnapshotsWithOutcome()
        -> (snapshots: [ProfileSnapshot],
            outcome: SharedConfigLoadOutcome) {
        let result = readSensitiveDataWithOutcome(
            forKey: snapshotsKey)
        guard let data = result.data else {
            if result.outcome == .empty,
               let object = defaults?.object(forKey: snapshotsKey) {
                quarantineCorruptObject(
                    object, forKey: snapshotsKey)
                return ([], .corruptRecovered)
            }
            return ([], result.outcome)
        }
        let salvaged = salvageDecodeArray(
            ProfileSnapshot.self, from: data, limit: 5_000,
            maxBytes: maxSnapshotBytes)
        var snapshots = salvaged.values
        var seenIDs = Set<String>()
        for index in snapshots.indices {
            if snapshots[index].id.isEmpty
                || !seenIDs.insert(snapshots[index].id).inserted {
                snapshots[index].id = UUID().uuidString
                seenIDs.insert(snapshots[index].id)
            }
        }
        snapshots = cappedSnapshots(snapshots)
        if salvaged.topLevelCorrupt || salvaged.dropped > 0 {
            quarantineCorruptData(data, forKey: snapshotsKey)
            return (snapshots, .corruptRecovered)
        }
        return (snapshots, .loaded)
    }
    public static func loadSnapshots() -> [ProfileSnapshot] {
        loadSnapshotsWithOutcome().snapshots
    }
    /// 保存快照：cappedSnapshots 限文本总量后，
    /// 编码字节再封顶 maxSnapshotBytes（与读取
    /// 解码门同上限）：JSON 转义膨胀时按序保留
    /// 最新、裁最旧；一份都装不下时拒绝写入、
    /// 保留已存快照，不以空表覆盖。返回是否落盘。
    @discardableResult
    public static func saveSnapshots(
        _ snapshots: [ProfileSnapshot]) -> Bool {
        let capped = cappedSnapshots(snapshots)
        guard let encoded = encodedPrefix(
            capped, maxBytes: maxSnapshotBytes) else {
            OrbitLog.error(.system,
                "快照表编码失败，本次未写入，保留已存快照")
            return false
        }
        if encoded.kept == 0, !capped.isEmpty {
            OrbitLog.error(.system,
                "最新快照编码后超过 \(maxSnapshotBytes) "
                + "字节上限，本次未写入，保留已存快照")
            return false
        }
        if encoded.kept < capped.count {
            OrbitLog.warn(.system,
                "快照表编码超过 \(maxSnapshotBytes) 字节"
                + "上限，只保留最新 \(encoded.kept) 个，"
                + "裁掉最旧 \(capped.count - encoded.kept) 个")
        }
        return writeSensitive(
            encoded.data, forKey: snapshotsKey) {
            defaults?.set(encoded.data, forKey: snapshotsKey)
        }
    }

    /// 生效配置合并的唯一实现：基础文本展开
    /// #!include → 启用模块依次合并 → 订阅叠加修改层
    /// （OverrideLayer）叠加。Tunnel 实际运行、App
    /// 预览（AppState.reparse / 覆盖层预览）都走这里，
    /// 只差数据源（存储现读 vs 内存/草稿），合并顺序
    /// 与函数不再各写一份——此前 App 预览漏叠加层，
    /// 看到的节点/规则与隧道实际跑的不一致。
    public static func effectiveProfileText(
        base: String, library: ProfileLibrary?,
        modules: [InstalledModule], override: OverrideLayer
    ) -> (text: String, warnings: [String]) {
        let expanded = ProfileInclude.expand(
            base, library: library)
        let withModules = ModuleStore.effectiveProfileText(
            base: expanded, modules: modules)
        return (OverrideStore.apply(override,
                                    to: withModules.text),
                withModules.warnings)
    }

    /// 基础配置 + 启用模块 + 叠加层的生效文本
    /// （Tunnel/App 共用，数据源为共享存储现读）。
    public static func effectiveProfileText() -> String {
        // 无 App Group 兜底：共享存储读不到主 App 的
        // 数据，直接用启动包里的生效文本（已合并
        // 模块/叠加层，不再二次合并）。
        if let payload = fallbackPayload {
            return payload.profileText
        }
        // Tunnel 侧损坏恢复：profileText 损坏/不可用但
        // 配置库激活配置完好时用后者，不带着空引擎启动，
        // 也不在此覆盖任何存储（恢复写回由 App 做）。
        let library = loadProfileLibrary()
        let stored = loadProfileText()
        let base: String
        if let stored, isUsableProfileText(stored) {
            base = stored
        } else if let active = library?.active,
                  isUsableProfileText(active.text) {
            base = active.text
        } else {
            base = stored ?? ""
        }
        let merged = effectiveProfileText(
            base: base, library: library,
            modules: loadModules(),
            override: OverrideStore.load()).text
        // 容器可用但共享配置为空（损坏/被清）且有
        // 启动包备份时用备份，不带着空引擎启动；
        // 共享配置非空时恒以共享存储为准（更新鲜）。
        if merged.trimmingCharacters(
                in: .whitespacesAndNewlines).isEmpty,
           let backup = installedBootstrap,
           !backup.profileText.trimmingCharacters(
                in: .whitespacesAndNewlines).isEmpty {
            // 配置文本走备份 => 其余启动项同源走
            // 启动包（见 activeBootstrapPayload）。
            bootstrapLock.lock()
            bootstrapBackupInUse = true
            bootstrapLock.unlock()
            return backup.profileText
        }
        return merged
    }

    /// Tailscale 身份持久化（多实例隔离）：身份按
    /// 「实例作用域 + 控制面」隔离保存 machine/node/disco
    /// 私钥（base64 32 字节），重启后同一身份重新注册。
    /// 作用域：引用 [Tailscale <name>] 段的节点以段名为
    /// 实例（同段别名节点共享同一台机器身份，改代理节点
    /// 名不丢身份）；内联节点以节点名为实例。同名节点
    /// 指向不同控制面（如官方与自建 Headscale）各存一份，
    /// 不再共用同一 machine/node 私钥跨控制面注册。
    /// auth-key 不进作用域：注册后删掉 auth-key、或轮换
    /// auth-key，身份都应保持不变。
    ///
    /// 存储键 v2：tailscaleIdentity.v2.<b64url(作用域)>.
    /// <b64url(规范化控制面)>，分段编码避免节点名含
    /// 分隔符时与另一实例撞键。旧键
    /// tailscaleIdentity.<节点名>（只按节点名一份）兼容：
    /// 首次按新作用域读取时把旧身份迁到新键并删除旧键
    /// （一次性认领），之后其它控制面/作用域的同名节点
    /// 不会再拿到这份旧身份，而是各自生成。旧数据本身
    /// 不记录它属于哪个控制面：同名多控制面并存时，
    /// 最先被解析/连接的那个实例认领旧身份，其余生成
    /// 新身份（需各自 auth-key 重新注册）。

    /// 控制面 URL 规范化（与 Rust parse_control_url 同
    /// 口径：空 = 官方默认、仅 http/https、无路径前缀）：
    /// scheme/host 小写、去默认端口、去尾部斜杠，使
    /// `https://Headscale.Example.com:443/` 与
    /// `https://headscale.example.com` 落同一作用域；
    /// 空与显式官方地址也落同一作用域。无法解析的原样
    /// trim 后参与隔离（Rust 侧随后会明确报错）。
    static func normalizedTailscaleControlURL(
        _ raw: String
    ) -> String {
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.isEmpty {
            return "https://controlplane.tailscale.com"
        }
        guard let components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "https" || scheme == "http",
              let host = components.host, !host.isEmpty,
              components.user == nil, components.password == nil,
              components.query == nil, components.fragment == nil,
              components.path.isEmpty || components.path == "/"
        else { return trimmed }
        var authority = host.lowercased()
        if authority.contains(":") { authority = "[\(authority)]" }
        if let port = components.port,
           !(scheme == "https" && port == 443),
           !(scheme == "http" && port == 80) {
            authority += ":\(port)"
        }
        return "\(scheme)://\(authority)"
    }

    /// 身份存储键（v2 隔离键）。sectionName 非空时以段
    /// 为实例作用域，否则以节点名；controlURL 传节点
    /// ts-control-url 原值（空 = 官方控制面）。
    static func tailscaleIdentityStorageKey(
        nodeName: String, controlURL: String = "",
        sectionName: String? = nil
    ) -> String {
        func encode(_ text: String) -> String {
            Data(text.utf8).base64EncodedString()
                .replacingOccurrences(of: "+", with: "-")
                .replacingOccurrences(of: "/", with: "_")
                .replacingOccurrences(of: "=", with: "")
        }
        let section = sectionName?
            .trimmingCharacters(in: .whitespaces) ?? ""
        let scope = section.isEmpty
            ? "node:\(nodeName)" : "section:\(section)"
        let control = normalizedTailscaleControlURL(controlURL)
        return "tailscaleIdentity.v2.\(encode(scope))"
            + ".\(encode(control))"
    }

    /// 按存储键读一份身份（密文 JSON / 旧明文字典两形）；
    /// 无或损坏返回 nil。旧明文字典顺手迁移为密文。
    private static func readTailscaleIdentity(
        forKey key: String
    ) -> (machine: String, node: String, disco: String)? {
        // 身份含私钥，加密落盘（JSON Data）；旧明文为字典。
        if defaults?.data(forKey: key) != nil {
            let result = readSensitiveDataWithOutcome(
                forKey: key)
            guard let data = result.data else { return nil }
            guard let stored = try? JSONDecoder().decode(
                      [String: String].self, from: data),
                  let machine = stored["machine"],
                  let node = stored["node"],
                  let disco = stored["disco"],
                  !machine.isEmpty, !node.isEmpty,
                  !disco.isEmpty else {
                // 身份 JSON 损坏：隔离原件再返回 nil，
                // 上层生成新身份时不覆盖唯一副本。
                quarantineCorruptData(data, forKey: key)
                return nil
            }
            return (machine, node, disco)
        }
        if let object = defaults?.object(forKey: key),
           !(object is [String: String]) {
            quarantineCorruptObject(object, forKey: key)
            return nil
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

    /// 把一份身份写入指定存储键；返回是否已落盘
    /// （密钥暂不可用 deferWrite 时为 false，调用方
    /// 据此决定能否删除被迁移的旧键）。
    @discardableResult
    private static func writeTailscaleIdentity(
        _ identity: (machine: String, node: String, disco: String),
        forKey key: String
    ) -> Bool {
        let stored = ["machine": identity.machine,
                      "node": identity.node,
                      "disco": identity.disco]
        guard let data = try? JSONEncoder().encode(stored)
        else { return false }
        return writeSensitive(data, forKey: key) {
            defaults?.set(stored, forKey: key)
        }
    }

    /// 已保存的 Tailscale 身份（不生成新身份）；无则 nil。
    /// 区分「已注册身份可复用」与「从未生成」：无 auth-key 且
    /// 无已保存身份时应明确报错，而不是生成新身份冒充已注册。
    /// 旧键身份在此一次性认领迁移到 v2 隔离键（见上）。
    public static func storedTailscaleIdentity(
        nodeName: String, controlURL: String = "",
        sectionName: String? = nil
    ) -> (machine: String, node: String, disco: String)? {
        let key = tailscaleIdentityStorageKey(
            nodeName: nodeName, controlURL: controlURL,
            sectionName: sectionName)
        if let stored = readTailscaleIdentity(forKey: key) {
            return stored
        }
        // 旧数据兼容：只按节点名存的一份旧身份迁入本
        // 作用域并删除旧键，防止之后同名异控制面节点
        // 再共用同一私钥。落盘被推迟（未首次解锁）时
        // 保留旧键下次再迁，本次仍返回旧身份保功能。
        let legacyKey = "tailscaleIdentity.\(nodeName)"
        guard legacyKey != key,
              let legacy = readTailscaleIdentity(
                  forKey: legacyKey) else { return nil }
        if writeTailscaleIdentity(legacy, forKey: key) {
            defaults?.removeObject(forKey: legacyKey)
        }
        return legacy
    }

    /// 取本作用域身份：已保存则复用（含旧键认领迁移），
    /// 否则生成一份新的并按 v2 隔离键保存。
    public static func tailscaleIdentity(
        nodeName: String, controlURL: String = "",
        sectionName: String? = nil
    ) -> (machine: String, node: String, disco: String) {
        if let stored = storedTailscaleIdentity(
            nodeName: nodeName, controlURL: controlURL,
            sectionName: sectionName) {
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
        writeTailscaleIdentity(
            identity,
            forKey: tailscaleIdentityStorageKey(
                nodeName: nodeName, controlURL: controlURL,
                sectionName: sectionName))
        return identity
    }

    // MARK: - Tailscale 加入状态（隧道上报 -> App 显示）

    /// 隧道内 Rust 引擎经 Event::Notice 上报的加入状态。
    /// authURL 含一次性授权凭据：整份状态加密落盘
    /// （writeSensitive），不进日志。scope 为身份存储键，
    /// 与 tailscaleIdentityStorageKey 同口径归属节点。
    public struct TailscaleStatus: Codable, Equatable, Sendable {
        public var state: String        // waiting-auth/joined/error
        public var authURL: String?
        public var tailnet: String?
        public var selfName: String?
        public var addresses: [String] = []
        public var peerCount: Int?
        public var onlinePeerCount: Int?
        public var message: String?
        public var updatedAt: Date = Date()
        public init(state: String) { self.state = state }
    }

    private static func tailscaleStatusKey(scope: String) -> String {
        "tailscaleStatus." + scope
    }

    /// 处理 Rust Notice JSON（kind=tailscale-status）：
    /// 解析后按 scope 加密保存；格式不符忽略不崩。
    public static func handleTailscaleNotice(_ data: Data) {
        guard let obj = try? JSONSerialization.jsonObject(
                with: data) as? [String: Any],
              obj["kind"] as? String == "tailscale-status",
              let scope = obj["scope"] as? String, !scope.isEmpty,
              let state = obj["state"] as? String else { return }
        var status = TailscaleStatus(state: state)
        status.authURL = obj["auth_url"] as? String
        status.tailnet = obj["tailnet"] as? String
        status.selfName = obj["self_name"] as? String
        status.addresses = obj["addresses"] as? [String] ?? []
        status.peerCount = obj["peer_count"] as? Int
        status.onlinePeerCount = obj["online_peer_count"] as? Int
        status.message = obj["message"] as? String
        status.updatedAt = Date()
        guard let encoded = try? JSONEncoder().encode(status)
        else { return }
        let key = tailscaleStatusKey(scope: scope)
        writeSensitive(encoded, forKey: key) {
            defaults?.set(encoded, forKey: key)
        }
        // 日志只记状态变化，不记 authURL/地址明细。
        OrbitLog.feedback(.node,
            "Tailscale 状态更新：\(state)")
    }

    public static func tailscaleStatus(
        nodeName: String, controlURL: String = "",
        sectionName: String? = nil
    ) -> TailscaleStatus? {
        let scope = tailscaleIdentityStorageKey(
            nodeName: nodeName, controlURL: controlURL,
            sectionName: sectionName)
        let key = tailscaleStatusKey(scope: scope)
        let data = readSensitiveData(forKey: key)
            ?? defaults?.data(forKey: key)
        guard let data else { return nil }
        return try? JSONDecoder().decode(
            TailscaleStatus.self, from: data)
    }

    /// 登出：删除本作用域身份私钥与加入状态，下次连接
    /// 以新身份重新注册（需重新登录/auth key）。
    /// 不通知控制面注销设备（官方登出会失效节点密钥；
    /// 本地删身份后旧设备在管理后台仍可见，可手动删除）。
    public static func deleteTailscaleIdentity(
        nodeName: String, controlURL: String = "",
        sectionName: String? = nil
    ) {
        let scope = tailscaleIdentityStorageKey(
            nodeName: nodeName, controlURL: controlURL,
            sectionName: sectionName)
        defaults?.removeObject(forKey: scope)
        defaults?.removeObject(
            forKey: tailscaleStatusKey(scope: scope))
        OrbitLog.feedback(.node,
            "Tailscale 已登出（本地身份已删除）：\(nodeName)")
    }

    public static func saveSelections(_ selections: [String: String]) {
        let changed = loadSelections() != selections
        defaults?.set(selections, forKey: selectionsKey)
        // 隧道内脚本/LocalAPI 改选择：同步覆盖层
        // （三方合并保留，见 noteTunnelLocalChange）；
        // 主 App 改选择：revision+1 全量热下发。
        noteTunnelLocalChange { $0.selections = selections }
        postProfileChangedNotification()
        if changed { noteConfigChanged() }
    }
    public static func loadSelections() -> [String: String] {
        if let payload = activeBootstrapPayload {
            return payload.selections
        }
        guard let object = defaults?.object(
            forKey: selectionsKey) else { return [:] }
        if let selections = object as? [String: String] {
            return selections
        }
        // 类型损坏：隔离原件，抢救字符串值项，
        // 不整表丢失策略组选择。
        quarantineCorruptObject(object, forKey: selectionsKey)
        if let dict = object as? [String: Any] {
            return dict.compactMapValues { $0 as? String }
        }
        return [:]
    }

    private static let explicitSelectionsKey =
        "groupSelectionsExplicit"

    /// 用户明确点选过的 select 组名集合：默认
    /// DIRECT 修复不碰这些组（见 OutboundModeDecider）。
    /// App 点选时登记，隧道装载/热重载同步。
    public static func loadExplicitSelectionGroups()
        -> Set<String> {
        if let payload = activeBootstrapPayload {
            return Set(payload.explicitSelections ?? [])
        }
        let names = defaults?.stringArray(
            forKey: explicitSelectionsKey) ?? []
        return Set(names)
    }

    public static func saveExplicitSelectionGroups(
        _ groups: Set<String>
    ) {
        let changed = loadExplicitSelectionGroups() != groups
        defaults?.set(Array(groups).sorted(),
                      forKey: explicitSelectionsKey)
        noteTunnelLocalChange {
            $0.explicitSelections = Array(groups).sorted()
        }
        if changed { noteConfigChanged() }
    }

    public static func markSelectionExplicit(group: String) {
        var groups = loadExplicitSelectionGroups()
        if groups.insert(group).inserted {
            saveExplicitSelectionGroups(groups)
        }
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
        if let payload = activeBootstrapPayload {
            return LatencyMode(
                rawValue: payload.latencyModeRaw) ?? .tcp
        }
        return LatencyMode(rawValue: defaults?.string(forKey: latencyModeKey) ?? "")
            ?? .tcp
    }
    public static func saveLatencyMode(_ mode: LatencyMode) {
        let changed = latencyMode() != mode
        defaults?.set(mode.rawValue, forKey: latencyModeKey)
        noteTunnelLocalChange {
            $0.latencyModeRaw = mode.rawValue
        }
        if changed { noteConfigChanged() }
    }

    /// 按需连接（On Demand）期望开关；实际规则由 VPNManager 写入系统。
    public static func onDemandEnabled() -> Bool {
        defaults?.bool(forKey: onDemandKey) ?? false
    }
    public static func saveOnDemandEnabled(_ enabled: Bool) {
        defaults?.set(enabled, forKey: onDemandKey)
    }

    /// 手动断开临时暂停 On Demand 的持久标记：
    /// 暂停只关系统配置开关、期望值不变。旧版只记
    /// 进程内变量，手动断开后 App 被杀/重启，
    /// load 时把系统侧的 false 当用户期望写回，
    /// 按需连接被静默永久关掉。持久标记让重启后
    /// 能区分「手动暂停」与「用户在系统设置关掉」。
    public static func onDemandSuspendedByManualStop() -> Bool {
        defaults?.bool(forKey: onDemandSuspendedKey) ?? false
    }
    public static func saveOnDemandSuspendedByManualStop(
        _ suspended: Bool) {
        defaults?.set(suspended, forKey: onDemandSuspendedKey)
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
        if let payload = activeBootstrapPayload {
            return payload.outboundMode
        }
        return defaults?.string(forKey: outboundModeKey) ?? "rule"
    }
    /// 全局模式目标策略（HTTP API /v1/outbound/global
    /// 设置）：持久化到 App Group，隧道重启/热重载后
    /// 恢复（旧实现只写引擎内存，重启即丢且 GET 回 null）。
    public static func globalPolicy() -> String? {
        if let payload = activeBootstrapPayload {
            let value = payload.globalPolicy?
                .trimmingCharacters(in: .whitespaces)
            return (value?.isEmpty == false) ? value : nil
        }
        let value = defaults?.string(forKey: globalPolicyKey)?
            .trimmingCharacters(in: .whitespaces)
        return (value?.isEmpty == false) ? value : nil
    }
    public static func saveGlobalPolicy(_ policy: String?) {
        let normalized = normalizedGlobalPolicy(policy)
        let changed = globalPolicy() != normalized
        if let normalized {
            defaults?.set(normalized, forKey: globalPolicyKey)
        } else {
            defaults?.removeObject(forKey: globalPolicyKey)
        }
        noteTunnelLocalChange { $0.globalPolicy = normalized }
        if changed { noteConfigChanged() }
    }

    public static func saveOutboundMode(_ mode: String) {
        let changed = outboundMode() != mode
        defaults?.set(mode, forKey: outboundModeKey)
        noteTunnelLocalChange { $0.outboundMode = mode }
        if changed {
            noteConfigChanged()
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
        if let payload = activeBootstrapPayload,
           let enabled = payload.featureFlags[feature] {
            return enabled
        }
        return defaults?.object(forKey: "orbit.feature.\(feature)")
            as? Bool ?? true
    }

    public static func saveFeature(_ feature: String,
                                   enabled: Bool) {
        let changed = featureEnabled(feature) != enabled
        defaults?.set(enabled, forKey: "orbit.feature.\(feature)")
        noteTunnelLocalChange {
            $0.featureFlags[feature] = enabled
        }
        if changed { noteConfigChanged() }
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
        // 逐项抢救 + 损坏隔离 + 上限过滤：坏队列不再
        // 被当空表后由下一次入队静默覆盖。
        var queue: [PendingImport] = []
        let main = readSensitiveDataWithOutcome(
            forKey: pendingImportsKey, migrateLegacy: false)
        if let data = main.data {
            let salvaged = salvageDecodeArray(
                PendingImport.self, from: data, limit: 100)
            queue = salvaged.values
            if salvaged.topLevelCorrupt || salvaged.dropped > 0 {
                quarantineCorruptData(
                    data, forKey: pendingImportsKey)
            }
        } else if main.outcome == .empty,
                  let object = defaults?.object(
                      forKey: pendingImportsKey) {
            quarantineCorruptObject(
                object, forKey: pendingImportsKey)
        }
        if let data = defaults?.data(
            forKey: pendingImportsShareInboxKey) {
            let salvaged = salvageDecodeArray(
                PendingImport.self, from: data, limit: 100)
            if salvaged.topLevelCorrupt || salvaged.dropped > 0 {
                quarantineCorruptData(
                    data, forKey: pendingImportsShareInboxKey)
            }
            queue = mergePendingImports(queue, salvaged.values)
        } else if let object = defaults?.object(
            forKey: pendingImportsShareInboxKey) {
            quarantineCorruptObject(
                object, forKey: pendingImportsShareInboxKey)
        }
        return Array(queue.filter {
            $0.payload.utf8.count
                <= maxPendingImportPayloadBytes
        }.prefix(maxPendingImports))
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
    /// parsed：调用方（隧道启动自检）已解析过的生效
    /// 配置直接复用，避免启动期整份文本+解析树双份
    /// 驻留的瞬时峰值（此前自检 parse 一遍、这里
    /// 再 effectiveProfileText+parse 一遍）。
    public static func makeEngine(
        parsed: SurgeParser.Result? = nil
    ) -> RuleEngine {
        let result = parsed
            ?? SurgeParser.parse(effectiveProfileText())
        OrbitLog.applyLoglevel(general: result.profile.general)
        let engine = RuleEngine(profile: result.profile)
        // 显式点选集合先注入，选择合并/修复才知道
        // 哪些组选 DIRECT 是用户本意、不修复。
        engine.explicitSelectionGroups =
            loadExplicitSelectionGroups()
        engine.selections.merge(loadSelections()) { _, new in new }
        engine.selections = OutboundModeDecider
            .repairedSelections(
                profile: result.profile,
                selections: engine.selections,
                explicitGroups: engine.explicitSelectionGroups)
        engine.outboundMode = outboundMode()
        engine.globalPolicy = globalPolicy()
        // 临时规则：兜底模式读启动包快照（共享存储
        // 里是隧道自己的隔离副本，读不到主 App 的）。
        engine.applyTemporaryRules(
            activeBootstrapPayload?.temporaryRules.filter {
                $0.isActive()
            } ?? TemporaryRuleStore.load())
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
        // 兜底/备份模式下隧道读不到 App 的订阅缓存
        // 目录（policy-path 节点只在 App 侧缓存里）：
        // 启动包随包带了缓存节点，在此合并进引擎，
        // 否则组里只有 DIRECT、订阅节点全丢。容器
        // 正常且共享配置非空时 activeBootstrapPayload
        // 为 nil，仍走共享缓存原路径不重复合并。
        if let nodesByPath = activeBootstrapPayload?
                .subscriptionNodesByPath,
           !nodesByPath.isEmpty {
            let merged = RemoteResources.merge(
                profile: engine.profile,
                withCachedNodes: nodesByPath)
            engine.update(profile: merged)
            OrbitLog.feedback(.profile,
                "启动包订阅缓存节点已合并："
                + "\(nodesByPath.values.reduce(0) { $0 + $1.count }) 个"
                + "（\(nodesByPath.count) 条订阅），"
                + "引擎现 \(merged.proxies.count) 节点 "
                + "\(merged.groups.count) 组")
        }
        OrbitLog.feedback(.profile,
            "引擎装载：\(engine.profile.proxies.count) 节点 "
            + "\(engine.profile.groups.count) 策略组 "
            + "\(engine.profile.rules.count) 规则，"
            + "模式 \(engine.outboundMode)，全局目标 "
            + OutboundModeDecider.globalPolicy(
                profile: engine.profile,
                selections: engine.selections,
                explicitGroups: engine.explicitSelectionGroups,
                explicitPolicy: engine.globalPolicy))
        // GEOIP/ASN 数据库按需加载：配置（含规则集子规则）
        // 没有 GEOIP / IP-ASN 规则就不打开两份 mmap 库
        // （8.4+9.7MB，查询触页计入 phys_footprint），
        // 隧道启动只载必要数据，守 50MB 扩展上限。
        func ruleTreeContains(_ rules: [Rule], _ type: String) -> Bool {
            rules.contains {
                $0.type == type
                    || ruleTreeContains($0.subrules, type)
            }
        }
        // 逐集扫描不拼大数组：此前 rules + 全部展开
        // 子规则 + 内联集拼成一份数万条的临时数组
        // （Rule 80B/条，启动瞬时数 MB 且抬高堆碎片），
        // 现逐集查、两项都命中即提前结束。
        var needsGeoIP = false
        var needsASN = false
        func scan(_ rules: [Rule]) {
            if !needsGeoIP {
                needsGeoIP = ruleTreeContains(rules, "GEOIP")
            }
            if !needsASN {
                needsASN = ruleTreeContains(rules, "IP-ASN")
            }
        }
        scan(result.profile.rules)
        for rules in engine.ruleSets.values
        where !(needsGeoIP && needsASN) {
            scan(rules)
        }
        for rules in result.profile.rulesetSections.values
        where !(needsGeoIP && needsASN) {
            scan(rules)
        }
        if needsGeoIP {
            GeoIPStore.shared.applyCached(
                profile: result.profile, engine: engine)
        }
        if needsASN {
            GeoIPStore.asnShared.applyCached(
                profile: result.profile, engine: engine)
        }
        if needsGeoIP || needsASN {
            Task {
                if needsGeoIP {
                    let errors = await GeoIPStore.shared.refresh(
                        profile: result.profile, engine: engine)
                    for error in errors {
                        OrbitLog.warn(.system, "GeoIP 刷新：\(error)")
                    }
                }
                if needsASN {
                    let asnErrors = await GeoIPStore.asnShared.refresh(
                        profile: result.profile, engine: engine)
                    for error in asnErrors {
                        OrbitLog.warn(.system, "ASN 刷新：\(error)")
                    }
                }
            }
        }
        MemoryGuard.logFootprint(context: "引擎加载后")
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
    /// 注：只更新缓存；App 调用方刷新后经 RPC 热重载
    /// 运行中 Tunnel 重新应用（AppState.refreshResources），
    /// 隧道未运行时下次启动应用。
    public static func refreshRemoteResources() async -> [String] {
        // 用生效配置（基础 + 模块 + 叠加层）而非基础
        // 文本：模块/叠加层引用的 RULE-SET、远程脚本
        // 此前手动刷新永远刷不到，只能等隧道自动刷新。
        let text = effectiveProfileText()
        guard !text.trimmingCharacters(
            in: .whitespacesAndNewlines).isEmpty else {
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

    /// 连接前预拉订阅/规则集（主 App 在隧道启动
    /// 前调用）：缓存缺失/过期/内容无效时先在
    /// 隧道外拉好再连——隧道起来后再拉，下载
    /// 本身可能经未就绪的节点组回环/失败，组里
    /// 无节点表现为连上但不通。无需拉取时零
    /// 网络零等待；总超时封顶，超时/失败不挡
    /// 连接（旧缓存/隧道内刷新兜底），错误返回
    /// 调用方记日志明示。
    public static func prefetchRemoteResourcesBeforeConnect(
        timeout: TimeInterval = 10
    ) async -> [String] {
        let text = effectiveProfileText()
        guard !text.trimmingCharacters(
            in: .whitespacesAndNewlines).isEmpty
        else { return [] }
        let profile = SurgeParser.parse(text).profile
        guard RemoteResources.needsRefresh(
            profile: profile) else { return [] }
        OrbitLog.feedback(.profile,
            "连接前预拉订阅/规则集（缓存缺失/过期/无效）…")
        return await withTaskGroup(
            of: [String].self
        ) { group in
            group.addTask {
                await RemoteResources.refresh(
                    profile: profile)
            }
            group.addTask {
                try? await Task.sleep(
                    nanoseconds: UInt64(
                        timeout * 1_000_000_000))
                return ["连接前预拉超时（\(Int(timeout))s），"
                    + "先按现有缓存连接，隧道内继续刷新"]
            }
            let first = await group.next() ?? []
            group.cancelAll()
            return first
        }
    }
}

/// 隧道启动包：经 NETunnelProviderProtocol
/// .providerConfiguration 由主 App 下发给 Tunnel 的
/// 启动必需项（无 App Group 兜底通道，见
/// SharedConfig 兜底段注释）。只放文本与选择类
/// 小项：不塞 GeoIP/远程资源/脚本缓存等大文件，
/// 那些在兜底模式下由隧道进程内按需下载/回退。
/// profileText 是已合并模块与叠加层的生效文本，
/// Tunnel 侧直接用、不再二次合并。
/// 注意：providerConfiguration 由系统保存在 VPN
/// 偏好中（设备加密保护），配置文本含节点凭据，
/// 与共享存储的加密落盘不同，此为兜底通道的
/// 已知取舍；日志只记字节数、绝不记内容。

/// 运行中变更小包（旧通道兼容）：新版 App 改经
/// provider message 下发完整启动包
/// （TunnelBootstrapPayload.hotMessagePrefix），
/// 配置文本/切节点/切模式一并热生效免重连；此
/// 小包只供旧版隧道与单测，隧道侧仍接受但按
/// revision 判过期。sanitized() 净化后才应用，
/// 防异常包撑爆扩展内存。
public struct TunnelRuntimeUpdate: Codable, Sendable,
    Equatable {
    public var selections: [String: String]
    public var explicitSelections: [String]
    public var outboundMode: String
    public var globalPolicy: String?
    /// 配置 revision（旧包无此字段，解码为 nil，
    /// 隧道不判过期直接应用）。
    public var revision: Int64? = nil

    public init(selections: [String: String],
                explicitSelections: [String],
                outboundMode: String,
                globalPolicy: String?,
                revision: Int64? = nil) {
        self.selections = selections
        self.explicitSelections = explicitSelections
        self.outboundMode = outboundMode
        self.globalPolicy = globalPolicy
        self.revision = revision
    }

    /// provider message 前缀（与 logs/traffic/
    /// dns/reload 等纯文本消息区分）。
    public static let messagePrefix = "runtime-update:"

    public func providerMessageData() -> Data? {
        guard let json = try? JSONEncoder().encode(self)
        else { return nil }
        return Data(Self.messagePrefix.utf8) + json
    }

    public static func parse(
        messageData: Data
    ) -> TunnelRuntimeUpdate? {
        let prefix = Data(messagePrefix.utf8)
        guard messageData.count > prefix.count,
              messageData.count <= 1_048_576,
              messageData.prefix(prefix.count) == prefix
        else { return nil }
        return try? JSONDecoder().decode(
            TunnelRuntimeUpdate.self,
            from: messageData.dropFirst(prefix.count))
    }

    /// 净化：模式只认三档、条数与单项长度有界、
    /// 空键值丢弃。纯函数，可单测。
    public func sanitized() -> TunnelRuntimeUpdate {
        func clean(_ value: String) -> String? {
            let trimmed = value.trimmingCharacters(
                in: .whitespacesAndNewlines)
            return trimmed.isEmpty || trimmed.count > 512
                ? nil : trimmed
        }
        var selections: [String: String] = [:]
        for (group, member) in self.selections
            .sorted(by: { $0.key < $1.key })
            .prefix(2_000) {
            if let group = clean(group),
               let member = clean(member) {
                selections[group] = member
            }
        }
        let explicit = explicitSelections
            .prefix(2_000).compactMap(clean)
        let mode = ["rule", "direct", "global-proxy"]
            .contains(outboundMode) ? outboundMode : "rule"
        return TunnelRuntimeUpdate(
            selections: selections,
            explicitSelections: explicit,
            outboundMode: mode,
            globalPolicy: globalPolicy.flatMap(clean),
            revision: revision)
    }
}

/// 热下发 ack：隧道应用完整启动包后经 provider
/// message 回执，主 App 据此清 pendingReconnect
/// （或明示仍需重连/跳号重发）。status：
/// applied 已热应用 / duplicate 同包重复 /
/// stale 旧包被拒 / conflict 同 revision 内容
/// 冲突 / rejected 包无效被拒。
public struct TunnelConfigAck: Codable, Sendable,
    Equatable {
    public var revision: Int64
    public var appliedRevision: Int64
    public var status: String
    /// 引擎已应用但启动期组件（网络设置/监听）
    /// 未能热应用，仍需断开重连才完全生效。
    public var needsReconnect: Bool
    public var message: String?

    public init(revision: Int64, appliedRevision: Int64,
                status: String, needsReconnect: Bool,
                message: String? = nil) {
        self.revision = revision
        self.appliedRevision = appliedRevision
        self.status = status
        self.needsReconnect = needsReconnect
        self.message = message
    }

    public static let messagePrefix = "config-ack:"

    public func encodedData() -> Data? {
        guard let json = try? JSONEncoder().encode(self)
        else { return nil }
        return Data(Self.messagePrefix.utf8) + json
    }

    public static func parse(
        messageData: Data?
    ) -> TunnelConfigAck? {
        guard let messageData else { return nil }
        let prefix = Data(messagePrefix.utf8)
        guard messageData.count > prefix.count,
              messageData.count <= 65_536,
              messageData.prefix(prefix.count) == prefix
        else { return nil }
        return try? JSONDecoder().decode(
            TunnelConfigAck.self,
            from: messageData.dropFirst(prefix.count))
    }
}

public struct TunnelBootstrapPayload: Codable, Sendable {
    public var version: Int = 1
    public var profileText: String
    public var selections: [String: String]
    public var outboundMode: String
    public var globalPolicy: String?
    public var latencyModeRaw: String
    public var featureFlags: [String: Bool]
    public var temporaryRules: [TemporaryRule]
    /// 用户明确点选过的 select 组（默认 DIRECT
    /// 修复不碰）。旧版启动包无此字段，解码为 nil。
    public var explicitSelections: [String]? = nil
    /// policy-path 订阅缓存节点（key 为订阅 URL）：
    /// 兜底模式隧道读不到 App 侧缓存目录，随包
    /// 下发合并（见 makeEngine）。旧包无此字段。
    public var subscriptionNodesByPath:
        [String: [ProxyNode]]? = nil
    /// 保存时刻（Unix 秒）：日志核对快照新旧用。
    public var savedAt: Double
    /// 配置 revision（主 App 递增，见 SharedConfig
    /// revision 段）：启动包与热下发包同口径，隧道
    /// 据此拒旧包。旧版启动包无此字段，解码为 nil
    /// （隧道按 0 处理，首个热下发包即覆盖）。
    public var revision: Int64? = nil

    /// provider message 热下发前缀（与 logs/traffic/
    /// dns/reload 纯文本及 runtime-update 小包区分）。
    public static let hotMessagePrefix = "config-push:"

    /// 组装热下发消息：编码超上限时先部分裁剪订阅
    /// 节点（encodedDataWithinLimit），仍超限返回
    /// nil 由调用方明示需重连/精简配置，不发半包。
    public func hotProviderMessageData()
        -> (data: Data, droppedSubscriptionNodes: Bool)? {
        let encoded = encodedDataWithinLimit()
        guard !encoded.data.isEmpty,
              encoded.data.count <= Self.maxEncodedBytes
        else { return nil }
        return (Data(Self.hotMessagePrefix.utf8)
            + encoded.data,
            encoded.droppedSubscriptionNodes)
    }

    /// 解析热下发消息；前缀不符/超限/版本不识/
    /// 损坏返回 nil（隧道回 rejected ack）。
    public static func parseHotMessage(
        _ messageData: Data
    ) -> TunnelBootstrapPayload? {
        let prefix = Data(hotMessagePrefix.utf8)
        guard messageData.count > prefix.count,
              messageData.count
                <= maxEncodedBytes + prefix.count,
              messageData.prefix(prefix.count) == prefix,
              let payload = try? JSONDecoder().decode(
                  TunnelBootstrapPayload.self,
                  from: messageData.dropFirst(prefix.count)),
              payload.version == 1
        else { return nil }
        return payload
    }

    /// 热应用前净化：选择/模式/global 复用小包
    /// 净化口径；功能开关只认已知四项；测速模式
    /// 只认 tcp/http；临时规则条数与单条长度有界；
    /// 订阅节点总数公平截断。配置文本不裁（裁了
    /// 隧道无从运行，超限已在消息层拦截）。
    public func sanitizedForHotApply()
        -> TunnelBootstrapPayload {
        let small = TunnelRuntimeUpdate(
            selections: selections,
            explicitSelections: explicitSelections ?? [],
            outboundMode: outboundMode,
            globalPolicy: globalPolicy,
            revision: revision).sanitized()
        var clean = self
        clean.selections = small.selections
        clean.explicitSelections = small.explicitSelections
        clean.outboundMode = small.outboundMode
        clean.globalPolicy = small.globalPolicy
        clean.latencyModeRaw = ["tcp", "http"]
            .contains(latencyModeRaw)
            ? latencyModeRaw : "tcp"
        var flags: [String: Bool] = [:]
        for name in Self.featureNames {
            if let enabled = featureFlags[name] {
                flags[name] = enabled
            }
        }
        clean.featureFlags = flags
        clean.temporaryRules = Array(
            temporaryRules.prefix(500).filter {
                !$0.raw.trimmingCharacters(
                    in: .whitespacesAndNewlines).isEmpty
                    && $0.raw.count <= 1_024
            })
        if let nodesByPath = subscriptionNodesByPath {
            let capped = Self.fairlyCappedNodes(
                nodesByPath, limit: Self.maxSubscriptionNodes)
            clean.subscriptionNodesByPath =
                capped.isEmpty ? nil : capped
        }
        if !clean.savedAt.isFinite {
            clean.savedAt = 0
        }
        return clean
    }

    /// providerConfiguration 字典键。
    public static let providerConfigurationKey =
        "orbit.bootstrap.v1"
    /// 启动包字节上限：providerConfiguration 随 VPN
    /// 偏好持久化，过大可能被系统拒绝保存。正常
    /// 配置远小于此；超限时容器可用则跳过下发，
    /// 容器不可用则连接前明确报错（见 VPNManager）。
    public static let maxEncodedBytes = 4 * 1024 * 1024
    /// 随包订阅缓存节点总数上限（字节上限另见
    /// encodedDataWithinLimit 的部分裁剪）。
    public static let maxSubscriptionNodes = 5_000
    /// 随启动包下发的功能开关（与 LocalAPI
    /// /v1/features/* 同集合）。
    public static let featureNames = [
        "mitm", "capture", "rewrite", "scripting",
    ]

    /// 订阅节点公平截断：多条 policy-path 轮询
    /// 取节点（每轮每条取 1 个，条内保序），未
    /// 取尽的各条保留数至多差 1。旧实现按 URL
    /// 排序顺序吃预算，排前面的订阅占满 5000、
    /// 后面的整条归零（组里无节点）。空条目不
    /// 保留。limit<=0 返回空表。
    static func fairlyCappedNodes(
        _ nodesByPath: [String: [ProxyNode]], limit: Int
    ) -> [String: [ProxyNode]] {
        guard limit > 0 else { return [:] }
        let keys = nodesByPath.keys.sorted().filter {
            !(nodesByPath[$0]?.isEmpty ?? true)
        }
        let total = keys.reduce(0) {
            $0 + (nodesByPath[$1]?.count ?? 0)
        }
        if total <= limit {
            return Dictionary(uniqueKeysWithValues:
                keys.map { ($0, nodesByPath[$0] ?? []) })
        }
        var keptCounts: [String: Int] = [:]
        var remaining = limit
        var round = 0
        while remaining > 0 {
            var progressed = false
            for key in keys where remaining > 0 {
                if round < (nodesByPath[key]?.count ?? 0) {
                    keptCounts[key, default: 0] += 1
                    remaining -= 1
                    progressed = true
                }
            }
            if !progressed { break }
            round += 1
        }
        var result: [String: [ProxyNode]] = [:]
        for key in keys {
            let kept = keptCounts[key] ?? 0
            if kept > 0 {
                result[key] = Array(
                    (nodesByPath[key] ?? []).prefix(kept))
            }
        }
        return result
    }

    /// 从当前共享存储组装启动包。profileText 由
    /// 调用方传入已算好的生效文本，避免重复合并；
    /// 传 nil 时现读 effectiveProfileText()。
    public static func current(
        profileText: String? = nil,
        parsedProfile: Profile? = nil
    ) -> TunnelBootstrapPayload {
        var flags: [String: Bool] = [:]
        for name in featureNames {
            flags[name] = SharedConfig.featureEnabled(name)
        }
        let text = profileText
            ?? SharedConfig.effectiveProfileText()
        // 订阅缓存节点随包：只带配置实际引用的
        // policy-path（上限 5000 个，超限编码裁剪
        // 见 encodedDataWithinLimit）。
        let profile = parsedProfile
            ?? SurgeParser.parse(text).profile
        var nodesByPath = RemoteResources
            .cachedNodesByPolicyPath(profile: profile)
        let totalNodes = nodesByPath.values
            .reduce(0) { $0 + $1.count }
        // 公平截断（各订阅轮询保留），不让排序
        // 靠前的订阅占满、后面的整条归零；
        // 未超限时仅去掉空条目。
        nodesByPath = fairlyCappedNodes(
            nodesByPath, limit: maxSubscriptionNodes)
        if totalNodes > maxSubscriptionNodes {
            OrbitLog.warn(.profile,
                "启动包订阅缓存节点共 \(totalNodes) 个"
                + "（\(nodesByPath.count) 条订阅），超过 "
                + "\(maxSubscriptionNodes) 上限，已按各"
                + "订阅公平截断保留 "
                + "\(nodesByPath.values.reduce(0) { $0 + $1.count }) 个，"
                + "其余节点隧道启动后靠重新拉取补齐")
        }
        return TunnelBootstrapPayload(
            profileText: text,
            selections: SharedConfig.loadSelections(),
            outboundMode: SharedConfig.outboundMode(),
            globalPolicy: SharedConfig.globalPolicy(),
            latencyModeRaw: SharedConfig.latencyMode()
                .rawValue,
            featureFlags: flags,
            temporaryRules: TemporaryRuleStore.load(),
            explicitSelections: Array(
                SharedConfig.loadExplicitSelectionGroups())
                .sorted(),
            subscriptionNodesByPath: nodesByPath.isEmpty
                ? nil : nodesByPath,
            savedAt: Date().timeIntervalSince1970,
            // revision 只由主 App 计数；扩展进程组装
            // 时不带（避免隧道 suite 的隔离计数冒充）。
            revision: SharedConfig.isExtensionProcess
                ? nil : SharedConfig.currentConfigRevision())
    }

    /// 编码且不超上限：带订阅节点超限时部分裁剪
    /// 订阅节点（二分找能装进上限的最多节点数，
    /// 各订阅公平保留），而不是整批去掉——旧
    /// 实现一超限订阅节点全裁，兜底模式组里只
    /// 剩 DIRECT。配置文本本身不裁（裁了隧道
    /// 无从运行）；去掉全部节点仍超限时返回去
    /// 节点版数据，由调用方按超限报错/跳过。
    /// 返回 (数据, 是否裁掉了部分或全部订阅节点)。
    public func encodedDataWithinLimit()
        -> (data: Data, droppedSubscriptionNodes: Bool) {
        let data = encodedData()
        guard data.count > Self.maxEncodedBytes,
              let nodesByPath = subscriptionNodesByPath
        else { return (data, false) }
        let totalNodes = nodesByPath.values
            .reduce(0) { $0 + $1.count }
        guard totalNodes > 0 else { return (data, false) }
        var base = self
        base.subscriptionNodesByPath = nil
        let baseData = base.encodedData()
        if baseData.count > Self.maxEncodedBytes {
            OrbitLog.warn(.profile,
                "启动包去掉全部 \(totalNodes) 个订阅"
                + "缓存节点后仍 \(baseData.count) 字节，"
                + "超过 \(Self.maxEncodedBytes) 上限"
                + "（配置文本本身过大）")
            return (baseData, true)
        }
        // 二分最大可保留节点数：fairlyCappedNodes
        // 对 limit 单调（保留集随 limit 嵌套增长），
        // 编码字节随之单调不减。
        var low = 0
        var high = totalNodes
        var bestData = baseData
        while low < high {
            let mid = (low + high + 1) / 2
            var candidate = self
            candidate.subscriptionNodesByPath =
                Self.fairlyCappedNodes(
                    nodesByPath, limit: mid)
            let candidateData = candidate.encodedData()
            if !candidateData.isEmpty,
               candidateData.count <= Self.maxEncodedBytes {
                low = mid
                bestData = candidateData
            } else {
                high = mid - 1
            }
        }
        OrbitLog.warn(.profile,
            "启动包超限（\(data.count) 字节，上限 "
            + "\(Self.maxEncodedBytes)），订阅缓存节点"
            + "部分裁剪：保留 \(low)/\(totalNodes) 个"
            + "（各订阅公平保留），编码后 "
            + "\(bestData.count) 字节；被裁节点隧道"
            + "启动后靠重新拉取补齐")
        return (bestData, low < totalNodes)
    }

    /// 编码为 providerConfiguration 的 Data 值
    /// （调用方按 maxEncodedBytes 判定超限后跳过
    /// 还是报错；编码失败返回空 Data）。
    public func encodedData() -> Data {
        (try? JSONEncoder().encode(self)) ?? Data()
    }

    /// 从 providerConfiguration 字典读启动包；
    /// 缺失/损坏/版本不识返回 nil。
    public static func fromProviderConfiguration(
        _ configuration: [String: Any]?
    ) -> TunnelBootstrapPayload? {
        guard let data = configuration?[
                providerConfigurationKey] as? Data,
              let payload = try? JSONDecoder().decode(
                  TunnelBootstrapPayload.self, from: data),
              payload.version == 1
        else { return nil }
        return payload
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
        /// .sgmodule 模块文本：安装为模块（独立开关）。
        case moduleText
        /// .sgmodule 模块链接：拉取后安装为模块。
        case moduleURL
        /// .conf 托管配置链接：按托管配置导入。
        case managedProfileURL
    }

    public var id: String
    public var kind: Kind
    public var payload: String
    public var createdAt: Double
    /// 分享来的原文件名（如 xxx.conf / xxx.sgmodule /
    /// xxx.yaml）：主 App 据此分流与转换命名；
    /// 旧队列无此字段，解码为 nil 走原路径。
    public var fileName: String?

    public init(id: String = UUID().uuidString,
                kind: Kind,
                payload: String,
                createdAt: Double = Date().timeIntervalSince1970,
                fileName: String? = nil) {
        self.id = id
        self.kind = kind
        self.payload = payload
        self.createdAt = createdAt
        self.fileName = fileName
    }
}

/// 内置示例配置（与 example.conf 一致；节点均为占位地址，不含真实凭据）。
public enum SampleProfile {
    /// 首次启动/新建配置的起始文本：故意不含任何节点。
    /// 此前默认塞示例占位节点（hk.example.com 等），
    /// 首页/配置/策略三处空状态引导永远不触发，新用户
    /// 第一眼看到的是可点连接的假节点、连上也走不通。
    /// 无节点时三处空状态一级给出添加/导入入口；示例
    /// 配置只在用户明确「恢复示例配置」时才写入。
    public static let starterText = """
    [General]
    loglevel = notify
    dns-server = 223.5.5.5, 8.8.8.8

    [Proxy]
    # 还没有节点：在首页或「配置」页点「添加配置」
    # 导入订阅/配置文件，或在「策略」页手动新增节点。

    [Proxy Group]
    Proxy = select, DIRECT

    [Rule]
    DOMAIN-SUFFIX,local,DIRECT
    IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
    IP-CIDR,10.0.0.0/8,DIRECT,no-resolve
    FINAL,Proxy
    """

    /// 是否为占位配置（起始文本或未改动的示例配置）：
    /// 旧版本首次启动写入的示例配置也算占位——其中
    /// 节点全是 example.com 假地址，连接前应拦下并
    /// 引导添加真实配置，而不是启动隧道后静默走不通。
    /// 用户只要改过任一行即不再判定为占位。
    public static func isPlaceholder(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(
            in: .whitespacesAndNewlines)
        return trimmed == starterText
            .trimmingCharacters(in: .whitespacesAndNewlines)
            || trimmed == Self.text
                .trimmingCharacters(in: .whitespacesAndNewlines)
    }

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
