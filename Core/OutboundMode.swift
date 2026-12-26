import Foundation

// MARK: - 出站模式（规则 / 全局 / 直连）
//
// 现状：模式以裸字符串 "rule" / "direct" / "global-proxy" 流转于
// SharedConfig（App Group 持久化）、RuleEngine.outboundMode、
// ScriptEngine 的 $surge.setOutboundMode、LocalAPI 与设置页 Picker。
// 本文件把这套字符串收敛为强类型模型 + 纯判定函数，rawValue 与
// 既有字符串逐字一致，因此可直接替换各处的字面量而不迁移已存数据：
//   SharedConfig.saveOutboundMode(mode.rawValue)
//   OutboundMode.normalized(SharedConfig.outboundMode())
//
// 判定语义与 RuleEngine.decision 现有实现保持一致（见
// OutboundModeDecider），接线时可用本文件的纯函数替换引擎内分支，
// 行为不变、且可单测。Core 同时编入 App 与 Tunnel，本文件只依赖
// Foundation，不引入 SwiftUI。

/// 出站模式：按规则分流（默认）/ 全部直连 / 全局代理。
public enum OutboundMode: String, CaseIterable, Codable, Sendable {
    /// 按 [Rule] 顺序逐条匹配，未命中走 FINAL / DIRECT。
    case rule
    /// 全部直连，规则不参与判定（REJECT 规则同样不生效）。
    case direct
    /// 全部走主策略组（第一个 select 组，见 OutboundModeDecider）。
    case globalProxy = "global-proxy"

    /// 界面短名（与设置页现有文案一致）。
    public var displayName: String {
        switch self {
        case .rule: return "按规则"
        case .direct: return "全部直连"
        case .globalProxy: return "全局代理"
        }
    }

    /// 玻璃胶囊分段控件用的两字短名（规则 / 全局 / 直连）。
    public var shortName: String {
        switch self {
        case .rule: return "规则"
        case .direct: return "直连"
        case .globalProxy: return "全局"
        }
    }

    /// 一句话说明，模式卡片 / 设置页副标题共用。
    public var subtitle: String {
        switch self {
        case .rule:
            return "按配置规则逐条分流，未命中走 FINAL。"
        case .direct:
            return "所有连接直连，规则与策略组不参与判定。"
        case .globalProxy:
            return "所有连接走主策略组，规则不参与判定。"
        }
    }

    /// SF Symbols 名称（Core 不依赖 SwiftUI，仅提供字符串）。
    public var systemImage: String {
        switch self {
        case .rule: return "arrow.triangle.branch"
        case .direct: return "arrow.right.circle"
        case .globalProxy: return "globe"
        }
    }

    /// 是否绕过规则引擎的逐条匹配（direct / globalProxy 为 true）。
    public var bypassesRules: Bool { self != .rule }

    /// 宽容解析：大小写、首尾空白、下划线与常见别名都接受，
    /// 无法识别返回 nil（调用方决定回退策略）。
    /// 别名覆盖脚本 / 本地 API 可能传入的写法：
    /// rules、rule-based、global、proxy。
    public init?(parsing raw: String) {
        let key = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
            .replacingOccurrences(of: "_", with: "-")
        switch key {
        case "rule", "rules", "rule-based":
            self = .rule
        case "direct":
            self = .direct
        case "global-proxy", "global", "proxy":
            self = .globalProxy
        default:
            return nil
        }
    }

    /// 归一化：无法识别一律回退 .rule，与 RuleEngine.outboundMode
    /// setter 的现有兜底行为一致（坏值不至于把流量全直连/全代理）。
    public static func normalized(_ raw: String?) -> OutboundMode {
        guard let raw, let mode = OutboundMode(parsing: raw) else {
            return .rule
        }
        return mode
    }
}

// MARK: - 模式判定（纯函数）

/// 一次出站判定的结果（策略层，未展开策略组到具体节点）。
/// 节点展开仍由 RuleEngine.resolve 负责；本结构供日志与诊断展示：
/// 命中的是哪条规则、在配置第几行、是否被模式强制改道。
public struct OutboundDecision: Equatable, Sendable {
    public let mode: OutboundMode
    /// 判定出的策略名：DIRECT / REJECT / 节点名 / 策略组名。
    public let policy: String
    /// 规则标签：命中规则原文；模式强制时为
    /// OUTBOUND-DIRECT / OUTBOUND-GLOBAL-PROXY；
    /// 规则模式无命中时为 FINAL,DIRECT（与引擎日志口径一致）。
    public let ruleLabel: String
    /// 命中规则在 Profile.rules 中的下标（0 起）；模式强制或
    /// 无命中时为 nil。
    public let ruleIndex: Int?
    /// true 表示本次判定由出站模式强制，规则未参与。
    public var isForcedByMode: Bool { mode.bypassesRules }
    /// 命中规则序号（1 起，供界面「第 N 条规则」展示）。
    public var ruleNumber: Int? { ruleIndex.map { $0 + 1 } }

    public init(mode: OutboundMode, policy: String, ruleLabel: String,
                ruleIndex: Int?) {
        self.mode = mode
        self.policy = policy
        self.ruleLabel = ruleLabel
        self.ruleIndex = ruleIndex
    }
}

/// 出站模式判定：输入模式 + 配置 + 规则引擎的匹配结果，
/// 输出最终策略。纯函数、无状态、无副作用，可直接单测。
public enum OutboundModeDecider {

    /// 内置直连/拒绝策略名（大小写不敏感）。
    public static func isDirectOrReject(_ name: String) -> Bool {
        // CELLULAR/HYBRID 等内置策略本质也是直连，
        // 全局代理口径下一并视为 DIRECT 类跳过。
        ["DIRECT", "REJECT", "CELLULAR", "CELLULAR-ONLY",
         "HYBRID", "NO-HYBRID"].contains(name.uppercased())
    }

    /// 装配成员备忘（一次判定内多组递归共用，
    /// 避免每组重复装配/编译 policy-regex-filter）。
    /// 成员口径必须与引擎选路一致走
    /// RuleEngine.assembledMembers（include-all-
    /// proxies / include-other-group / regex
    /// 过滤）：旧实现读 group.members 原始成员，
    /// 只靠 include 装配的组在 global 判定里是
    /// 空组/DIRECT，global 出口与实际选路不一致。
    final class MembersCache {
        var map: [String: [String]] = [:]
    }

    static func assembledMembers(
        of group: ProxyGroup, profile: Profile,
        cache: MembersCache) -> [String] {
        if let cached = cache.map[group.name] {
            return cached
        }
        let members = RuleEngine.assembledMembers(
            of: group, profile: profile)
        cache.map[group.name] = members
        return members
    }

    /// select 组当前生效成员：显式选择 > 配置默认
    /// （selected/首成员）。默认选择解析为 DIRECT/REJECT
    /// 且组内有非 DIRECT/REJECT 成员时，自动改选首个
    /// 非 DIRECT/REJECT 成员——解析器把首成员写成
    /// selected，首成员是 DIRECT 的组（订阅配置常见
    /// `Proxy = select, DIRECT, 节点…`）此前默认全网
    /// 直连，用户没选过却「已连接但全网不通/出口
    /// DIRECT」。explicitGroups 里的组是用户明确点选
    /// 过的，选 DIRECT 也尊重、不修复。
    public static func effectiveSelectMember(
        group: ProxyGroup, profile: Profile,
        selections: [String: String],
        explicitGroups: Set<String> = []
    ) -> String {
        effectiveSelectMember(
            group: group, profile: profile,
            selections: selections,
            explicitGroups: explicitGroups,
            proxyNames: Set(profile.proxies.map(\.name)))
    }

    static func effectiveSelectMember(
        group: ProxyGroup, profile: Profile,
        selections: [String: String],
        explicitGroups: Set<String>,
        proxyNames: Set<String>,
        cache: MembersCache = MembersCache()
    ) -> String {
        let members = assembledMembers(
            of: group, profile: profile, cache: cache)
        let stored = selections[group.name]
        // 存储选择/配置默认已不在装配成员中
        // （节点被删、regex 过滤掉）时与引擎
        // resolveGroup 同口径回退首成员，
        // 不把失效名字当出口。
        let choice = [stored, group.selected]
            .compactMap { $0 }
            .first { members.contains($0) }
            ?? members.first ?? "REJECT"
        let fromDefault = !explicitGroups.contains(group.name)
            && (stored == nil || choice == group.selected
                || choice == members.first)
        guard fromDefault,
              isDirectOrReject(resolvedLeafName(
                  policy: choice, profile: profile,
                  selections: selections,
                  explicitGroups: explicitGroups,
                  visited: [group.name],
                  proxyNames: proxyNames, cache: cache)),
              let better = members.first(where: {
                  !isDirectOrReject(resolvedLeafName(
                      policy: $0, profile: profile,
                      selections: selections,
                      explicitGroups: explicitGroups,
                      visited: [group.name],
                      proxyNames: proxyNames, cache: cache))
              }) else { return choice }
        return better
    }

    /// 策略名递归解析到的叶子节点名（预计出口口径，
    /// App 展示与隧道判定共用）：select 取生效成员
    /// （含默认 DIRECT 修复），自动组取首个非 REJECT
    /// 成员（无测速数据时与引擎一致），subnet 取
    /// default 条件，未知策略按引擎语义记 REJECT。
    public static func resolvedLeafName(
        policy: String, profile: Profile,
        selections: [String: String] = [:],
        explicitGroups: Set<String> = [],
        visited: Set<String> = []
    ) -> String {
        resolvedLeafName(
            policy: policy, profile: profile,
            selections: selections,
            explicitGroups: explicitGroups,
            visited: visited,
            proxyNames: Set(profile.proxies.map(\.name)))
    }

    static func resolvedLeafName(
        policy: String, profile: Profile,
        selections: [String: String],
        explicitGroups: Set<String>,
        visited: Set<String>,
        proxyNames: Set<String>,
        cache: MembersCache = MembersCache()
    ) -> String {
        let upper = policy.uppercased()
        if ["DIRECT", "REJECT", "CELLULAR",
            "CELLULAR-ONLY", "HYBRID", "NO-HYBRID"]
            .contains(upper) { return upper }
        if proxyNames.contains(policy) {
            return policy
        }
        guard let group = profile.group(named: policy),
              !visited.contains(group.name),
              visited.count < 8 else { return "REJECT" }
        var visited = visited
        visited.insert(group.name)
        func leaf(_ member: String) -> String {
            resolvedLeafName(policy: member, profile: profile,
                             selections: selections,
                             explicitGroups: explicitGroups,
                             visited: visited,
                             proxyNames: proxyNames,
                             cache: cache)
        }
        let members = assembledMembers(
            of: group, profile: profile, cache: cache)
        switch group.kind {
        case .select:
            return leaf(effectiveSelectMember(
                group: group, profile: profile,
                selections: selections,
                explicitGroups: explicitGroups,
                proxyNames: proxyNames, cache: cache))
        case .subnet:
            let member = group.conditions.first {
                $0.key.lowercased() == "default"
            }?.value ?? members.first ?? "REJECT"
            return leaf(member)
        case .urlTest, .fallback, .loadBalance, .smart:
            for member in members {
                let name = leaf(member)
                if name != "REJECT" { return name }
            }
            return "REJECT"
        }
    }

    /// 修复默认 DIRECT/REJECT 选择：返回修复后的
    /// selections（只改默认来源且有更好成员的组，
    /// 显式点选不碰）。App 落盘与隧道装载共用，
    /// 保证两边看到的选择一致。
    public static func repairedSelections(
        profile: Profile, selections: [String: String],
        explicitGroups: Set<String> = []
    ) -> [String: String] {
        var result = selections
        let proxyNames = Set(profile.proxies.map(\.name))
        let cache = MembersCache()
        for group in profile.groups where group.kind == .select {
            let member = effectiveSelectMember(
                group: group, profile: profile,
                selections: selections,
                explicitGroups: explicitGroups,
                proxyNames: proxyNames, cache: cache)
            if result[group.name] != member {
                result[group.name] = member
            }
        }
        return result
    }

    /// 全局模式的目标策略（App 预计出口与隧道判定
    /// 唯一口径）：显式指定（/v1/outbound/global）>
    /// select 组 > 其它组 > FINAL 策略 > 首个节点；
    /// 解析为 DIRECT/REJECT 的候选在有非 DIRECT/REJECT
    /// 备选时一律跳过——全局代理却走 DIRECT 是真机
    /// 「global-proxy 预计出口 DIRECT、全网不通」的
    /// 直接原因。全部候选都是 DIRECT/REJECT 时才
    /// 回退第一个候选（无节点配置不编造出口）。
    public static func globalPolicy(
        profile: Profile,
        selections: [String: String] = [:],
        explicitGroups: Set<String> = [],
        explicitPolicy: String? = nil
    ) -> String {
        var candidates: [String] = []
        if let explicitPolicy,
           !explicitPolicy.trimmingCharacters(
               in: .whitespaces).isEmpty {
            candidates.append(explicitPolicy)
        }
        candidates += profile.groups
            .filter { $0.kind == .select }.map(\.name)
        candidates += profile.groups
            .filter { $0.kind != .select }.map(\.name)
        if let final = profile.rules.last(
            where: { $0.type == "FINAL" })?.policy {
            candidates.append(final)
        }
        candidates += profile.proxies.map(\.name)
        var seen: Set<String> = []
        let unique = candidates.filter {
            seen.insert($0).inserted
        }
        let proxyNames = Set(profile.proxies.map(\.name))
        let cache = MembersCache()
        for candidate in unique
        where !isDirectOrReject(resolvedLeafName(
            policy: candidate, profile: profile,
            selections: selections,
            explicitGroups: explicitGroups,
            visited: [], proxyNames: proxyNames,
            cache: cache)) {
            return candidate
        }
        return unique.first ?? "DIRECT"
    }

    /// 主判定入口。
    /// - Parameter matchedRuleIndex: 规则模式下 RuleEngine 命中的
    ///   规则在 profile.rules 中的下标；无命中传 nil。
    ///   direct / globalProxy 模式忽略此参数（规则不参与）。
    public static func decide(mode: OutboundMode, profile: Profile,
                              matchedRuleIndex: Int?,
                              selections: [String: String] = [:],
                              explicitGroups: Set<String> = [],
                              explicitPolicy: String? = nil)
        -> OutboundDecision {
        switch mode {
        case .direct:
            return OutboundDecision(mode: mode, policy: "DIRECT",
                                    ruleLabel: "OUTBOUND-DIRECT",
                                    ruleIndex: nil)
        case .globalProxy:
            return OutboundDecision(
                mode: mode,
                policy: globalPolicy(
                    profile: profile, selections: selections,
                    explicitGroups: explicitGroups,
                    explicitPolicy: explicitPolicy),
                ruleLabel: "OUTBOUND-GLOBAL-PROXY",
                                    ruleIndex: nil)
        case .rule:
            guard let index = matchedRuleIndex,
                  profile.rules.indices.contains(index) else {
                // 无命中（含下标越界的防御）：与引擎一致走 DIRECT。
                return OutboundDecision(mode: mode, policy: "DIRECT",
                                        ruleLabel: "FINAL,DIRECT",
                                        ruleIndex: nil)
            }
            let rule = profile.rules[index]
            return OutboundDecision(mode: mode, policy: rule.policy,
                                    ruleLabel: rule.raw,
                                    ruleIndex: index)
        }
    }

    /// 便捷重载：直接传命中规则（下标按 raw 在 rules 中首个匹配定位；
    /// 存在完全相同的重复规则时下标可能指向靠前一条，诊断展示可接受，
    /// 精确场景请用 matchedRuleIndex 版本）。
    public static func decide(mode: OutboundMode, profile: Profile,
                              matchedRule: Rule?) -> OutboundDecision {
        let index = matchedRule.flatMap { matched in
            profile.rules.firstIndex { $0.raw == matched.raw }
        }
        return decide(mode: mode, profile: profile,
                      matchedRuleIndex: index)
    }

    /// 仅策略名的简化判定：已知规则模式下的策略时，
    /// 按模式改道（设置页预览、脚本返回值等场景）。
    public static func effectivePolicy(
        mode: OutboundMode, rulePolicy: String,
        profile: Profile,
        selections: [String: String] = [:],
        explicitGroups: Set<String> = [],
        explicitPolicy: String? = nil
    ) -> String {
        switch mode {
        case .rule: return rulePolicy
        case .direct: return "DIRECT"
        case .globalProxy:
            return globalPolicy(
                profile: profile, selections: selections,
                explicitGroups: explicitGroups,
                explicitPolicy: explicitPolicy)
        }
    }
}

// MARK: - 规则命中行号定位（纯函数）

/// 把命中的规则映射回配置文本中的行号，供诊断页展示
/// 「第 N 行：DOMAIN-SUFFIX,…」。
///
/// Profile.rules 只存 raw 原文、不存行号，故需回扫配置文本的
/// [Rule] 段。匹配分两级：先精确匹配（trim 后逐字相等），
/// 找不到再做去空白 + 不分大小写的宽容匹配（配置被格式化过、
/// 规则来自模块合并时 raw 与文本可能有空白差异）。
/// 完全相同的重复规则用 occurrence 区分（第几条同名规则，0 起）。
/// 规则来自 RULE-SET 展开或模块注入、文本中不存在时返回 nil，
/// 界面应显示「行号未知」而不是编造。
public enum RuleHitLocator {

    /// 在配置文本 [Rule] 段中定位某条规则原文的行号（1 起）。
    /// - Parameter occurrence: 同一原文的第几次出现（0 起），
    ///   超出实际出现次数时返回 nil。
    public static func lineNumber(ruleRaw: String, occurrence: Int = 0,
                                  inProfileText text: String) -> Int? {
        let target = ruleRaw.trimmingCharacters(in: .whitespaces)
        guard !target.isEmpty, occurrence >= 0 else { return nil }
        let lines = ruleSectionLines(in: text)
        let exact = lines.filter { $0.content == target }
        if occurrence < exact.count {
            return exact[occurrence].lineNumber
        }
        if !exact.isEmpty {
            // 精确匹配有命中但 occurrence 超界：不退到宽容匹配，
            // 避免把重复规则错位到另一行。
            return nil
        }
        let foldedTarget = fold(target)
        let folded = lines.filter { fold($0.content) == foldedTarget }
        guard occurrence < folded.count else { return nil }
        return folded[occurrence].lineNumber
    }

    /// 定位 Profile.rules 中第 index 条规则的行号：
    /// occurrence 由该规则之前同原文规则的条数推导，
    /// 重复规则也能对上各自的行。
    public static func lineNumber(forRuleAt index: Int, rules: [Rule],
                                  profileText: String) -> Int? {
        guard rules.indices.contains(index) else { return nil }
        let raw = rules[index].raw
        let occurrence = rules[..<index].filter { $0.raw == raw }.count
        return lineNumber(ruleRaw: raw, occurrence: occurrence,
                          inProfileText: profileText)
    }

    /// 仅凭规则原文（流量记录里存的 rule 字段）定位：
    /// 先在 rules 中找首个同原文规则的下标，再按上法定位；
    /// 模式强制标签（OUTBOUND-*）与合成 FINAL,DIRECT 不是
    /// 配置行，直接返回 nil。
    public static func lineNumber(ruleLabel: String, rules: [Rule],
                                  profileText: String) -> Int? {
        if ruleLabel.hasPrefix("OUTBOUND-") { return nil }
        guard let index = rules.firstIndex(where: { $0.raw == ruleLabel })
        else { return nil }
        return lineNumber(forRuleAt: index, rules: rules,
                          profileText: profileText)
    }

    // MARK: 私有

    /// [Rule] 段内的有效行（去注释/空行），带原始行号。
    /// 段名大小写不敏感；注释行以 #、//、; 开头（与解析器口径一致
    /// 的子集，足够定位用途）。
    private static func ruleSectionLines(
        in text: String
    ) -> [(lineNumber: Int, content: String)] {
        var result: [(Int, String)] = []
        var inRuleSection = false
        let rawLines = text.components(separatedBy: "\n")
        for (offset, rawLine) in rawLines.enumerated() {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("["), line.hasSuffix("]") {
                let section = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                inRuleSection = (section == "rule")
                continue
            }
            guard inRuleSection, !line.isEmpty,
                  !line.hasPrefix("#"), !line.hasPrefix("//"),
                  !line.hasPrefix(";") else { continue }
            result.append((offset + 1, line))
        }
        return result
    }

    /// 宽容匹配的折叠：去全部空白 + 小写。
    private static func fold(_ s: String) -> String {
        s.lowercased().filter { !$0.isWhitespace }
    }
}
