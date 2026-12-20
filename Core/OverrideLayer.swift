import Foundation
import JavaScriptCore

/// FlClash 式覆盖层：自定义规则/节点/策略组独立存储，
/// 订阅更新不丢失本地修改；override script 为 JS 变换
/// 配置的等价物（脚本接收配置文本、返回新文本）。
/// 生效配置 = 基础配置 + 模块 + 覆盖层（规则插顶部、
/// 节点/组追加），见 SharedConfig.effectiveProfileText。
public struct OverrideLayer: Codable, Equatable, Sendable {
    public var rules: [String] = []
    public var proxies: [String] = []
    public var groups: [String] = []
    public var script: String = ""
    public var enabled: Bool = true
    public init() {}
}

public enum OverrideStore {
    private static let key = "orbit.overrideLayer"
    public static func load() -> OverrideLayer {
        // 覆盖层含节点行（密码）与 override script，
        // 与配置文本同级敏感：AES-GCM 加密落盘，
        // 旧明文 JSON 读取时自动迁移（见 SharedConfig）。
        guard let data = SharedConfig.readSensitiveData(
                forKey: key),
              let layer = try? JSONDecoder().decode(
                OverrideLayer.self, from: data)
        else { return OverrideLayer() }
        return layer
    }
    public static func save(_ layer: OverrideLayer) {
        guard let data = try? JSONEncoder().encode(layer)
        else { return }
        SharedConfig.writeSensitive(data, forKey: key) {
            UserDefaults(suiteName: SharedConfig.appGroup)?
                .set(data, forKey: key)
        }
    }

    /// 把覆盖层合并进配置文本（规则顶部、节点/组追加）。
    public static func apply(_ layer: OverrideLayer,
                             to text: String) -> String {
        guard layer.enabled else { return text }
        var result = text
        if !layer.rules.isEmpty {
            result = ModuleImporter.insertLines(
                layer.rules, intoSection: "Rule",
                profileText: result)
        }
        if !layer.proxies.isEmpty {
            result = appendLines(layer.proxies, section: "Proxy",
                                 text: result)
        }
        if !layer.groups.isEmpty {
            result = appendLines(layer.groups,
                                 section: "Proxy Group",
                                 text: result)
        }
        // override script：JS 接收 profileText 变量，
        // 返回变换后的配置文本（FlClash override script
        // 的 Orbit 等价物）；失败保留原文本并记日志。
        if !layer.script.trimmingCharacters(
            in: .whitespacesAndNewlines).isEmpty,
           let context = JSContext() {
            context.setObject(result,
                              forKeyedSubscript: "profileText"
                                as NSString)
            if let value = context.evaluateScript(layer.script),
               value.isString,
               let transformed = value.toString(),
               !transformed.isEmpty {
                result = transformed
            } else {
                OrbitLog.warn(.system,
                              "override script 未返回文本，已忽略")
            }
        }
        return result
    }

    private static func appendLines(_ lines: [String],
                                    section: String,
                                    text: String) -> String {
        var all = text.components(separatedBy: .newlines)
        var sectionEnd: Int?
        var inSection = false
        for (index, line) in all.enumerated() {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
                if inSection {
                    sectionEnd = index
                    break
                }
                inSection = trimmed.lowercased()
                    == "[\(section.lowercased())]"
            }
        }
        if let sectionEnd {
            all.insert(contentsOf: lines, at: sectionEnd)
            return all.joined(separator: "\n")
        }
        if inSection {
            all.append(contentsOf: lines)
            return all.joined(separator: "\n")
        }
        return ModuleImporter.insertLines(
            lines, intoSection: section, profileText: text)
    }
}

/// 临时规则存储（Pipe Temporary Rules）：独立于配置，
/// 优先于 [Rule]，可设过期；经共享存储供隧道读取。
public enum TemporaryRuleStore {
    private static let key = "orbit.temporaryRules"
    public static func load() -> [TemporaryRule] {
        guard let data = UserDefaults(
            suiteName: SharedConfig.appGroup)?.data(forKey: key),
              let rules = try? JSONDecoder().decode(
                [TemporaryRule].self, from: data)
        else { return [] }
        return rules.filter { $0.isActive() }
    }
    public static func save(_ rules: [TemporaryRule]) {
        guard let data = try? JSONEncoder().encode(rules)
        else { return }
        UserDefaults(suiteName: SharedConfig.appGroup)?
            .set(data, forKey: key)
    }
    /// 有效期预设（借鉴 Reka：1 分钟–24 小时）。
    public static let durationPresets: [TimeInterval] = [
        60, 5 * 60, 15 * 60, 3600, 4 * 3600, 12 * 3600,
        24 * 3600,
    ]
    public static let minDuration: TimeInterval = 60
    public static let maxDuration: TimeInterval = 24 * 3600

    /// 新增一条临时规则：duration 钳制到 1 分钟–24 小时；
    /// 规则原文先经解析校验，非法返回 nil 不入库。
    @discardableResult
    public static func add(raw: String, duration: TimeInterval,
                           clearOnDisconnect: Bool = false)
        -> TemporaryRule? {
        let trimmed = raw.trimmingCharacters(
            in: .whitespacesAndNewlines)
        guard SurgeParser.parse(
            "[Rule]\n\(trimmed)\nFINAL,DIRECT")
            .profile.rules.first != nil else { return nil }
        let clamped = min(max(duration, minDuration),
                          maxDuration)
        let rule = TemporaryRule(
            raw: trimmed,
            expiresAt: Date().addingTimeInterval(clamped),
            clearOnDisconnect: clearOnDisconnect)
        save(load() + [rule])
        return rule
    }

    /// 断开 VPN 时清除标记规则并落盘，返回清除条数。
    /// 引擎侧同步清除见
    /// RuleEngine.clearTemporaryRulesOnDisconnect()。
    @discardableResult
    public static func clearOnDisconnectRules() -> Int {
        let rules = load()
        let kept = rules.filter { !$0.clearOnDisconnect }
        if kept.count != rules.count { save(kept) }
        return rules.count - kept.count
    }

    /// 解析为引擎 Rule 列表。
    public static func engineRules() -> [Rule] {
        load().compactMap { temporary in
            SurgeParser.parse(
                "[Rule]\n\(temporary.raw)\nFINAL,DIRECT")
                .profile.rules.first
        }
    }
}
