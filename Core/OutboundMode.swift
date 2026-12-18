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

    /// 全局模式的目标策略：第一个 select 策略组；
    /// 无 select 组时退到最后一条 FINAL 的策略；
    /// 再无则 DIRECT。与 RuleEngine.decision 现有逻辑逐字一致。
    public static func globalPolicy(profile: Profile) -> String {
        profile.groups.first { $0.kind == .select }?.name
            ?? profile.rules.last { $0.type == "FINAL" }?.policy
            ?? "DIRECT"
    }

    /// 主判定入口。
    /// - Parameter matchedRuleIndex: 规则模式下 RuleEngine 命中的
    ///   规则在 profile.rules 中的下标；无命中传 nil。
    ///   direct / globalProxy 模式忽略此参数（规则不参与）。
    public static func decide(mode: OutboundMode, profile: Profile,
                              matchedRuleIndex: Int?) -> OutboundDecision {
        switch mode {
        case .direct:
            return OutboundDecision(mode: mode, policy: "DIRECT",
                                    ruleLabel: "OUTBOUND-DIRECT",
                                    ruleIndex: nil)
        case .globalProxy:
            return OutboundDecision(mode: mode,
                                    policy: globalPolicy(profile: profile),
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
    public static func effectivePolicy(mode: OutboundMode,
                                       rulePolicy: String,
                                       profile: Profile) -> String {
        switch mode {
        case .rule: return rulePolicy
        case .direct: return "DIRECT"
        case .globalProxy: return globalPolicy(profile: profile)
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
