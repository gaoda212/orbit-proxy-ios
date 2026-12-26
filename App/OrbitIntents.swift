import AppIntents
import Foundation
import NetworkExtension

/// 快捷指令 App Intents：开关 VPN、查询状态、切换出站模式、
/// 切换策略组选择、节点测速。全部经 App Group 共享存储
/// （SharedConfig）与运行中的 Tunnel 互通，改动后发热重载通知；
/// 脚本 $intent 在隧道进程内无快捷指令上下文，仍为 null
/// （如实标注），用户侧自动化经此完成。

// MARK: - 共享读取（配置/选择/当前节点解析）

@available(iOS 16.0, *)
enum OrbitIntentSupport {
    /// 解析缓存（生效文本 -> Profile）：Live
    /// Activity 每 30 秒刷新只为取当前节点名，
    /// 此前每轮整份配置重新解析（订阅配置节点/
    /// 规则上千时是周期性主线程尖峰）。文本未变
    /// 回缓存（字符串等值比较是 memcmp 量级，
    /// 远便宜于解析）；配置变更文本即变，自动
    /// 失效。快捷指令调用同样受益。
    private static let profileCacheLock = NSLock()
    private static var profileCache:
        (text: String, profile: Profile)?

    /// 当前生效配置（基础配置 + 启用模块，与 Tunnel 同口径）。
    static func currentProfile() -> Profile {
        let text = SharedConfig.effectiveProfileText()
        profileCacheLock.lock()
        let cached = profileCache
        profileCacheLock.unlock()
        if let cached, cached.text == text {
            return cached.profile
        }
        let profile = SurgeParser.parse(text).profile
        profileCacheLock.lock()
        profileCache = (text, profile)
        profileCacheLock.unlock()
        return profile
    }

    static func modeTitle(_ mode: String) -> String {
        switch mode {
        case "direct": return "全部直连"
        case "global-proxy": return "全局代理"
        default: return "按规则"
        }
    }

    /// 主策略组（第一个 select 组）当前预计出口节点名，
    /// 解析口径与 AppState.resolvedNodeName 一致：
    /// select 取选择、url-test/smart 取最低延迟、
    /// fallback 取第一个可达、无数据取第一个成员。
    static func currentNodeName(profile: Profile,
                                selections: [String: String],
                                latencies: [String: Int]) -> String {
        // 与隧道/App 首页同一口径：全局目标跳过
        // DIRECT 组，默认 DIRECT 选择已修复。
        let explicit = SharedConfig
            .loadExplicitSelectionGroups()
        let target = OutboundModeDecider.globalPolicy(
            profile: profile, selections: selections,
            explicitGroups: explicit,
            explicitPolicy: SharedConfig.globalPolicy())
        return resolve(policy: target, profile: profile,
                       selections: selections, latencies: latencies,
                       visited: [])
    }

    private static func resolve(policy: String, profile: Profile,
                                selections: [String: String],
                                latencies: [String: Int],
                                visited: Set<String>) -> String {
        if profile.proxy(named: policy) != nil { return policy }
        guard let group = profile.group(named: policy),
              !visited.contains(group.name) else { return policy }
        var visited = visited
        visited.insert(group.name)
        let members = RuleEngine.assembledMembers(
            of: group, profile: profile)
        func firstMember() -> String {
            members.first.map {
                resolve(policy: $0, profile: profile,
                        selections: selections, latencies: latencies,
                        visited: visited)
            } ?? "DIRECT"
        }
        switch group.kind {
        case .select:
            let member = OutboundModeDecider
                .effectiveSelectMember(
                    group: group, profile: profile,
                    selections: selections,
                    explicitGroups: SharedConfig
                        .loadExplicitSelectionGroups())
            return resolve(policy: member, profile: profile,
                           selections: selections, latencies: latencies,
                           visited: visited)
        case .urlTest, .smart:
            let nodes = LatencyTester.expandedNodes(of: group,
                                                    profile: profile)
            if let best = nodes
                .filter({ latencies[$0.name] != nil })
                .min(by: { (latencies[$0.name] ?? .max)
                           < (latencies[$1.name] ?? .max) }) {
                return best.name
            }
            return firstMember()
        case .fallback:
            let nodes = LatencyTester.expandedNodes(of: group,
                                                    profile: profile)
            if let first = nodes.first(where: {
                latencies[$0.name] != nil
            }) {
                return first.name
            }
            return firstMember()
        case .loadBalance:
            return firstMember()
        case .subnet:
            let member = group.conditions.first {
                $0.key.lowercased() == "default"
            }?.value ?? members.first ?? "DIRECT"
            return resolve(policy: member, profile: profile,
                           selections: selections, latencies: latencies,
                           visited: visited)
        }
    }
}

// MARK: - 开关 VPN / 状态

@available(iOS 16.0, *)
struct ToggleOrbitIntent: AppIntent {
    static var title: LocalizedStringResource = "开关 Orbit"
    static var description = IntentDescription("连接或断开 Orbit VPN")
    static var openAppWhenRun: Bool = false

    @Parameter(title: "连接")
    var connect: Bool

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let managers = try await NETunnelProviderManager
            .loadAllFromPreferences()
        guard let manager = managers.first(where: {
            ($0.protocolConfiguration
                as? NETunnelProviderProtocol)?
                .providerBundleIdentifier
                == SharedConstants.tunnelBundleID
        }) else {
            return .result(dialog: "Orbit VPN 配置不存在，请先在 App 内连接一次。")
        }
        if connect {
            try manager.connection.startVPNTunnel()
            return .result(dialog: "Orbit 正在连接。")
        } else {
            manager.connection.stopVPNTunnel()
            return .result(dialog: "Orbit 已断开。")
        }
    }
}

@available(iOS 16.0, *)
struct OrbitStatusIntent: AppIntent {
    static var title: LocalizedStringResource = "Orbit 状态"
    static var description = IntentDescription(
        "查询 Orbit 连接状态、当前节点、出站模式与流量")
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let managers = try await NETunnelProviderManager
            .loadAllFromPreferences()
        let connected = managers.contains {
            ($0.protocolConfiguration
                as? NETunnelProviderProtocol)?
                .providerBundleIdentifier
                == SharedConstants.tunnelBundleID
                && $0.connection.status == .connected
        }
        let profile = OrbitIntentSupport.currentProfile()
        let node = OrbitIntentSupport.currentNodeName(
            profile: profile,
            selections: SharedConfig.loadSelections(),
            latencies: LatencyTester.loadLatencies())
        let mode = OrbitIntentSupport.modeTitle(
            SharedConfig.outboundMode())
        let totals = TrafficStore.totals()
        let up = ByteCountFormatter.string(
            fromByteCount: totals.upload, countStyle: .file)
        let down = ByteCountFormatter.string(
            fromByteCount: totals.download, countStyle: .file)
        let message = (connected ? "Orbit 已连接" : "Orbit 未连接")
            + "，当前节点 \(node)，出站模式 \(mode)，"
            + "累计上行 \(up)，下行 \(down)。"
        return .result(dialog: orbitDialog(message))
    }
}

// MARK: - 切换出站模式

@available(iOS 16.0, *)
enum OrbitOutboundMode: String, AppEnum {
    case rule
    case direct
    case globalProxy = "global-proxy"

    static var typeDisplayRepresentation: TypeDisplayRepresentation =
        "出站模式"

    static var caseDisplayRepresentations:
        [OrbitOutboundMode: DisplayRepresentation] = [
            .rule: "按规则",
            .direct: "全部直连",
            .globalProxy: "全局代理",
        ]
}

@available(iOS 16.0, *)
struct SetOutboundModeIntent: AppIntent {
    static var title: LocalizedStringResource = "切换出站模式"
    static var description = IntentDescription(
        "在按规则 / 全部直连 / 全局代理之间切换 Orbit 出站模式")
    static var openAppWhenRun: Bool = false

    @Parameter(title: "出站模式")
    var mode: OrbitOutboundMode

    static var parameterSummary: some ParameterSummary {
        Summary("切换出站模式到 \(\.$mode)")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        SharedConfig.saveOutboundMode(mode.rawValue)
        // 通知运行中的 Tunnel 重读（引擎重建时应用新模式）。
        SharedConfig.postProfileChangedNotification()
        let title = OrbitIntentSupport.modeTitle(mode.rawValue)
        return .result(dialog: orbitDialog("Orbit 出站模式已切换为\(title)。"))
    }
}

// MARK: - 切换策略组

/// select 策略组实体，选项来自当前配置（快捷指令中可点选）。
@available(iOS 16.0, *)
struct PolicyGroupEntity: AppEntity {
    var id: String { name }
    var name: String
    var members: [String]

    static var typeDisplayRepresentation: TypeDisplayRepresentation =
        "策略组"
    static var defaultQuery = PolicyGroupQuery()

    var displayRepresentation: DisplayRepresentation {
        DisplayRepresentation(
            title: "\(name)",
            subtitle: "\(members.joined(separator: ", "))")
    }
}

@available(iOS 16.0, *)
struct PolicyGroupQuery: EntityQuery {
    func entities(for identifiers: [String]) async throws
        -> [PolicyGroupEntity] {
        Self.allGroups().filter { identifiers.contains($0.name) }
    }

    func suggestedEntities() async throws -> [PolicyGroupEntity] {
        Self.allGroups()
    }

    static func allGroups() -> [PolicyGroupEntity] {
        OrbitIntentSupport.currentProfile().groups
            .filter { $0.kind == .select }
            .map { PolicyGroupEntity(name: $0.name,
                                     members: $0.members) }
    }
}

@available(iOS 16.0, *)
struct SwitchPolicyGroupIntent: AppIntent {
    static var title: LocalizedStringResource = "切换策略组"
    static var description = IntentDescription(
        "把某个 select 策略组切换到指定成员（节点或 DIRECT）")
    static var openAppWhenRun: Bool = false

    @Parameter(title: "策略组")
    var group: PolicyGroupEntity

    @Parameter(title: "成员")
    var member: String

    static var parameterSummary: some ParameterSummary {
        Summary("将 \(\.$group) 切换到 \(\.$member)")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        // 执行时以最新配置为准校验（实体可能来自旧配置快照）。
        let profile = OrbitIntentSupport.currentProfile()
        guard let current = profile.group(named: group.name),
              current.kind == .select else {
            let names = profile.groups
                .filter { $0.kind == .select }
                .map(\.name).joined(separator: "、")
            return .result(dialog: orbitDialog(names.isEmpty
                ? "当前配置没有可切换的 select 策略组。"
                : "策略组「\(group.name)」不存在或不是 select 组。"
                  + "可选：\(names)。"))
        }
        let target = member.trimmingCharacters(in: .whitespaces)
        guard current.members.contains(target)
                || target == "DIRECT" || target == "REJECT" else {
            return .result(dialog: orbitDialog("「\(target)」不是策略组"
                + "「\(current.name)」的成员。可选："
                + current.members.joined(separator: "、") + "。"))
        }
        var selections = SharedConfig.loadSelections()
        selections[current.name] = target
        // 快捷指令点选同样是显式选择，默认 DIRECT
        // 修复不回滚（含明确选 DIRECT）。
        SharedConfig.markSelectionExplicit(group: current.name)
        // saveSelections 内部发热重载通知，运行中的隧道即时生效。
        SharedConfig.saveSelections(selections)
        return .result(dialog: orbitDialog("策略组「\(current.name)」已切换到"
            + "「\(target)」。"))
    }
}

// MARK: - 节点测速

@available(iOS 16.0, *)
struct LatencyTestIntent: AppIntent {
    static var title: LocalizedStringResource = "节点测速"
    static var description = IntentDescription(
        "测速指定策略组（不选则测全部节点），结果写入共享延迟表")
    static var openAppWhenRun: Bool = false

    @Parameter(title: "策略组（可选）")
    var group: PolicyGroupEntity?

    static var parameterSummary: some ParameterSummary {
        Summary("测速 \(\.$group)")
    }

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let profile = OrbitIntentSupport.currentProfile()
        let results: [String: Int]
        let testedNames: Set<String>
        let label: String
        if let group {
            guard let target = profile.group(named: group.name) else {
                return .result(dialog: orbitDialog("策略组「\(group.name)」不存在。"))
            }
            let nodes = LatencyTester.expandedNodes(of: target,
                                                    profile: profile)
            guard !nodes.isEmpty else {
                return .result(dialog: orbitDialog("策略组「\(target.name)」"
                    + "没有可测节点。"))
            }
            results = await LatencyTester.testGroup(target,
                                                    profile: profile)
            testedNames = Set(nodes.map(\.name))
            label = target.name
        } else {
            let nodes = profile.proxies.filter {
                $0.kind != .direct && $0.kind != .reject
            }
            guard !nodes.isEmpty else {
                return .result(dialog: "当前配置没有可测节点。")
            }
            results = await LatencyTester.testNodes(nodes, timeout: 5)
            testedNames = Set(nodes.map(\.name))
            label = "全部节点"
        }
        LatencyTester.updateLatencies(results, testedNames: testedNames)
        guard let fastest = results.min(by: { $0.value < $1.value })
        else {
            return .result(dialog: orbitDialog("测速完成（\(label)）："
                + "\(testedNames.count) 个节点均不可达。"))
        }
        return .result(dialog: orbitDialog("测速完成（\(label)）："
            + "\(results.count)/\(testedNames.count) 个节点可达，"
            + "最快 \(fastest.key) \(fastest.value) ms。"))
    }
}

/// 动态字符串构造 IntentDialog（字面量可直接用，拼接/插值需此转换）。
func orbitDialog(_ text: String) -> IntentDialog {
    IntentDialog(LocalizedStringResource(stringLiteral: text))
}

// MARK: - 快捷指令短语

@available(iOS 16.0, *)
struct OrbitShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: ToggleOrbitIntent(),
                    phrases: ["开关 \(.applicationName)"],
                    shortTitle: "开关 Orbit",
                    systemImageName: "shield.fill")
        AppShortcut(intent: OrbitStatusIntent(),
                    phrases: ["\(.applicationName) 状态"],
                    shortTitle: "Orbit 状态",
                    systemImageName: "chart.bar.fill")
        AppShortcut(intent: SetOutboundModeIntent(),
                    phrases: ["切换 \(.applicationName) 出站模式"],
                    shortTitle: "切换出站模式",
                    systemImageName: "arrow.triangle.branch")
        AppShortcut(intent: SwitchPolicyGroupIntent(),
                    phrases: ["切换 \(.applicationName) 策略组"],
                    shortTitle: "切换策略组",
                    systemImageName: "arrow.triangle.swap")
        AppShortcut(intent: LatencyTestIntent(),
                    phrases: ["\(.applicationName) 节点测速"],
                    shortTitle: "节点测速",
                    systemImageName: "speedometer")
    }
}
