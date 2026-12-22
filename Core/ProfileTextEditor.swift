import Foundation

/// 配置文本结构化编辑层（纯函数，App UI 与单测共用）。
///
/// 设计：配置文本是唯一真源（与 sing-box/Hiddify 的 profile 模型不同，
/// Orbit 沿用 Surge 风格文本）。结构化编辑 = 对指定段落做行级
/// 增删改移，保留注释、空行与未知段落原样不动；改完由调用方
/// 重新解析校验，校验不过不提交（不丢数据）。
///
/// 启用开关：禁用行写成 `# orbit-disabled: <原行>`，解析器按注释
/// 跳过，UI 据标记列出并可恢复；用户手写注释不会被误认。
public enum ProfileTextEditor {

    public static let disabledMarker = "# orbit-disabled: "

    /// 段落内一行可编辑条目（非空、非普通注释）。
    public struct Entry: Identifiable, Equatable, Sendable {
        /// 在全文中的行号（0 起），仅作定位提示；操作时以
        /// section + content + occurrence 复核，避免文本已变时改错行。
        public let lineIndex: Int
        public let section: String
        /// 去掉禁用标记后的行内容（trim 后）。
        public let content: String
        public let enabled: Bool
        /// 同段内相同 content 的第几次出现（0 起）。
        public let occurrence: Int
        public var id: String {
            "\(section)|\(occurrence)|\(content)|\(enabled)"
        }
        public init(lineIndex: Int, section: String, content: String,
                    enabled: Bool, occurrence: Int) {
            self.lineIndex = lineIndex
            self.section = section
            self.content = content
            self.enabled = enabled
            self.occurrence = occurrence
        }
        /// `name = ...` 形态条目的名称；无 = 时为 nil。
        public var name: String? {
            guard let eq = content.firstIndex(of: "=") else { return nil }
            let n = content[..<eq].trimmingCharacters(in: .whitespaces)
            return n.isEmpty ? nil : n
        }
    }

    // MARK: - 读取

    /// 指定段落（可重复出现，合并列出）的全部可编辑条目。
    public static func entries(in section: String, text: String) -> [Entry] {
        let lines = splitLines(text)
        var result: [Entry] = []
        var counts: [String: Int] = [:]
        var currentSection: String?
        for (index, raw) in lines.enumerated() {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            if isSectionHeader(trimmed) {
                currentSection = String(trimmed.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces).lowercased()
                continue
            }
            guard currentSection == section.lowercased() else { continue }
            if trimmed.isEmpty { continue }
            if trimmed.hasPrefix(disabledMarker) {
                let content = String(trimmed.dropFirst(disabledMarker.count))
                    .trimmingCharacters(in: .whitespaces)
                guard !content.isEmpty else { continue }
                let occ = counts[content, default: 0]
                counts[content] = occ + 1
                result.append(Entry(lineIndex: index, section: section,
                                    content: content, enabled: false,
                                    occurrence: occ))
            } else if isComment(trimmed) {
                continue
            } else {
                let occ = counts[trimmed, default: 0]
                counts[trimmed] = occ + 1
                result.append(Entry(lineIndex: index, section: section,
                                    content: trimmed, enabled: true,
                                    occurrence: occ))
            }
        }
        return result
    }

    /// 按名称找条目（`name = ...`），含禁用行。
    public static func entry(named name: String, in section: String,
                             text: String) -> Entry? {
        entries(in: section, text: text).first { $0.name == name }
    }

    // MARK: - 行级增删改

    /// 在段落末尾插入一行；段落不存在则在文末新建。
    public static func insert(line: String, into section: String,
                              text: String, atStart: Bool = false) -> String {
        var lines = splitLines(text)
        let clean = line.trimmingCharacters(in: .whitespaces)
        guard !clean.isEmpty else { return text }
        if let range = firstSectionBodyRange(section, in: lines) {
            if atStart {
                lines.insert(clean, at: range.lowerBound)
            } else {
                var insertAt = range.upperBound
                while insertAt > range.lowerBound,
                      lines[insertAt - 1]
                        .trimmingCharacters(in: .whitespaces).isEmpty {
                    insertAt -= 1
                }
                lines.insert(clean, at: insertAt)
            }
        } else {
            if let last = lines.last, !last.isEmpty { lines.append("") }
            lines.append("[\(section)]")
            lines.append(clean)
            lines.append("")
        }
        return lines.joined(separator: "\n")
    }

    /// 替换条目内容（保留启用状态）。
    public static func replace(_ entry: Entry, with newLine: String,
                               text: String) -> String? {
        guard let index = locate(entry, in: text) else { return nil }
        var lines = splitLines(text)
        let clean = newLine.trimmingCharacters(in: .whitespaces)
        guard !clean.isEmpty else { return nil }
        lines[index] = entry.enabled ? clean : disabledMarker + clean
        return lines.joined(separator: "\n")
    }

    public static func delete(_ entry: Entry, text: String) -> String? {
        guard let index = locate(entry, in: text) else { return nil }
        var lines = splitLines(text)
        lines.remove(at: index)
        return lines.joined(separator: "\n")
    }

    /// 启用/禁用条目（禁用即加标记注释，内容不丢）。
    public static func setEnabled(_ entry: Entry, enabled: Bool,
                                  text: String) -> String? {
        guard entry.enabled != enabled,
              let index = locate(entry, in: text) else { return text }
        var lines = splitLines(text)
        lines[index] = enabled ? entry.content
                               : disabledMarker + entry.content
        return lines.joined(separator: "\n")
    }

    /// 段内拖拽排序：把条目内容在原有行位置间重排，
    /// 注释与空行位置不动（规则顺序即匹配顺序，必须精确）。
    public static func moveEntries(in section: String,
                                   fromOffsets: IndexSet,
                                   toOffset: Int,
                                   text: String) -> String {
        let current = entries(in: section, text: text)
        guard !current.isEmpty else { return text }
        var reordered = current
        // Array.move(fromOffsets:toOffset:) 是 SwiftUI 扩展，Core 手工实现同等语义
        let validOffsets = fromOffsets.filter { reordered.indices.contains($0) }
        guard !validOffsets.isEmpty else { return text }
        let moving = validOffsets.map { reordered[$0] }
        for index in validOffsets.sorted(by: >) {
            reordered.remove(at: index)
        }
        var destination = toOffset - validOffsets.filter { $0 < toOffset }.count
        destination = min(max(destination, 0), reordered.count)
        reordered.insert(contentsOf: moving, at: destination)
        var lines = splitLines(text)
        for (slot, entry) in zip(current, reordered) {
            lines[slot.lineIndex] = entry.enabled
                ? entry.content : disabledMarker + entry.content
        }
        return lines.joined(separator: "\n")
    }

    /// 按名称 upsert：同名条目存在则替换（保留启用状态），
    /// 否则插入段末。改名场景传 replacingName=旧名。
    public static func upsertNamed(section: String, line: String,
                                   replacingName: String? = nil,
                                   text: String) -> String {
        let probe = Entry(lineIndex: 0, section: section,
                          content: line, enabled: true, occurrence: 0)
        let targetName = replacingName ?? probe.name
        if let targetName,
           let existing = entry(named: targetName, in: section, text: text),
           let replaced = replace(existing, with: line, text: text) {
            return replaced
        }
        return insert(line: line, into: section, text: text)
    }

    // MARK: - 引用维护（节点/组改名、删除）

    /// 改名后同步引用：策略组成员、规则策略、subnet 条件值。
    public static func renameReferences(from old: String, to new: String,
                                        text: String) -> String {
        guard old != new, !old.isEmpty, !new.isEmpty else { return text }
        var lines = splitLines(text)
        var section: String?
        for index in lines.indices {
            let trimmed = lines[index]
                .trimmingCharacters(in: .whitespaces)
            if isSectionHeader(trimmed) {
                section = String(trimmed.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces).lowercased()
                continue
            }
            guard !trimmed.isEmpty else { continue }
            let disabled = trimmed.hasPrefix(disabledMarker)
            let content = disabled
                ? String(trimmed.dropFirst(disabledMarker.count))
                : trimmed
            if isComment(content) { continue }
            var updated: String?
            switch section {
            case "proxy group":
                updated = renameGroupMember(content, from: old, to: new)
            case "rule":
                updated = renameRulePolicy(content, from: old, to: new)
            default:
                break
            }
            if let updated, updated != content {
                lines[index] = disabled ? disabledMarker + updated : updated
            }
        }
        return lines.joined(separator: "\n")
    }

    /// 删除节点/组后清理引用：从策略组成员中移除；
    /// 指向它的规则策略改 DIRECT（避免校验报错整份配置失效，
    /// 调用方应在确认框里先告知用户受影响条数）。
    public static func removeReferences(to name: String,
                                        text: String) -> String {
        var lines = splitLines(text)
        var section: String?
        for index in lines.indices {
            let trimmed = lines[index]
                .trimmingCharacters(in: .whitespaces)
            if isSectionHeader(trimmed) {
                section = String(trimmed.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces).lowercased()
                continue
            }
            guard !trimmed.isEmpty else { continue }
            let disabled = trimmed.hasPrefix(disabledMarker)
            let content = disabled
                ? String(trimmed.dropFirst(disabledMarker.count))
                : trimmed
            if isComment(content) { continue }
            var updated: String?
            switch section {
            case "proxy group":
                updated = removeGroupMember(content, name: name)
            case "rule":
                updated = renameRulePolicy(content, from: name, to: "DIRECT")
            default:
                break
            }
            if let updated, updated != content {
                lines[index] = disabled ? disabledMarker + updated : updated
            }
        }
        return lines.joined(separator: "\n")
    }

    /// 统计引用某名称的组/规则条数（删除确认提示用）。
    public static func referenceCount(of name: String,
                                      text: String) -> (groups: Int, rules: Int) {
        var groups = 0, rules = 0
        for entry in entries(in: "Proxy Group", text: text)
        where entry.name != name {
            if groupMembers(of: entry.content).contains(name) { groups += 1 }
        }
        for entry in entries(in: "Rule", text: text) {
            if rulePolicy(of: entry.content) == name { rules += 1 }
        }
        return (groups, rules)
    }

    // MARK: - 行内容解析辅助（供 UI 预填表单）

    /// 策略组行成员列表（去掉类型与 key=value 参数）。
    public static func groupMembers(of line: String) -> [String] {
        guard let eq = line.firstIndex(of: "=") else { return [] }
        let parts = splitTopLevel(String(line[line.index(after: eq)...]))
        return parts.dropFirst().filter { !$0.contains("=") }
    }

    /// 规则行策略（最后一个顶层逗号之后；FINAL,Proxy 同理）。
    public static func rulePolicy(of line: String) -> String? {
        let parts = splitTopLevel(line)
        // 形如 TYPE,value,policy[,options]；options 为 no-resolve 等
        // 标志或 key=value，策略是第一个非标志的尾部字段，
        // 实践中策略恒在第 3 字段（FINAL 在第 2 字段）。
        guard parts.count >= 2 else { return nil }
        if parts[0].uppercased() == "FINAL" { return parts[1] }
        guard parts.count >= 3 else { return nil }
        // 逻辑规则 AND,((...),(...)),policy：顶层切分后策略在末尾，
        // 且子规则整体是一个字段。
        if ["AND", "OR", "NOT"].contains(parts[0].uppercased()) {
            return parts.last
        }
        return parts[2]
    }

    /// 顶层逗号切分（括号/引号内不切），字段 trim。
    public static func splitTopLevel(_ s: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var depth = 0
        var inQuote = false
        for ch in s {
            if ch == "\"" { inQuote.toggle(); current.append(ch); continue }
            if !inQuote {
                if ch == "(" { depth += 1 }
                if ch == ")" { depth = max(0, depth - 1) }
                if ch == ",", depth == 0 {
                    parts.append(current
                        .trimmingCharacters(in: .whitespaces))
                    current = ""
                    continue
                }
            }
            current.append(ch)
        }
        parts.append(current.trimmingCharacters(in: .whitespaces))
        return parts
    }

    // MARK: - 序列化（模型 -> 配置行）

    /// 策略组 -> [Proxy Group] 行。subnet 组用 conditions。
    public static func groupLine(name: String, kind: ProxyGroup.Kind,
                                 members: [String],
                                 testURL: String? = nil,
                                 interval: Int? = nil,
                                 timeout: Int? = nil,
                                 tolerance: Int? = nil,
                                 policyPath: String? = nil,
                                 updateInterval: Int? = nil,
                                 options: [String: String] = [:],
                                 conditions: [String: String] = [:]) -> String {
        var parts = [kind.rawValue]
        if kind == .subnet {
            // default 条件放首位，其余按 key 排序保证稳定输出。
            let keys = conditions.keys.sorted {
                if $0 == "default" { return true }
                if $1 == "default" { return false }
                return $0 < $1
            }
            for key in keys {
                parts.append("\(key)=\(conditions[key] ?? "")")
            }
        } else {
            parts += members.filter { !$0.isEmpty }
        }
        if let policyPath, !policyPath.isEmpty {
            parts.append("policy-path="
                + SubscriptionImport.quotedValue(policyPath))
        }
        if let testURL, !testURL.isEmpty {
            parts.append("url="
                + SubscriptionImport.quotedValue(testURL))
        }
        if let interval { parts.append("interval=\(interval)") }
        if let timeout { parts.append("timeout=\(timeout)") }
        if let tolerance { parts.append("tolerance=\(tolerance)") }
        if let updateInterval {
            parts.append("update-interval=\(updateInterval)")
        }
        for key in options.keys.sorted() {
            let value = options[key] ?? ""
            // 含逗号的值（如 sub-protocols=ss,trojan、
            // 正则）引号包裹，解析侧 splitTopLevel+
            // unquote 还原，不切错段。
            if !value.isEmpty {
                parts.append("\(key)="
                    + SubscriptionImport.quotedValue(value))
            }
        }
        return "\(name) = " + parts.joined(separator: ", ")
    }

    /// 规则 -> [Rule] 行。value 为空时（FINAL）只写 TYPE,policy。
    public static func ruleLine(type: String, value: String,
                                policy: String,
                                options: [String] = []) -> String {
        var parts = [type.uppercased()]
        if !value.isEmpty { parts.append(value) }
        parts.append(policy)
        parts += options.filter { !$0.isEmpty }
        return parts.joined(separator: ",")
    }

    // MARK: - 内部

    static func splitLines(_ text: String) -> [String] {
        text.components(separatedBy: .newlines)
    }

    static func isSectionHeader(_ trimmed: String) -> Bool {
        trimmed.hasPrefix("[") && trimmed.hasSuffix("]")
    }

    static func isComment(_ trimmed: String) -> Bool {
        trimmed.hasPrefix("#") || trimmed.hasPrefix(";")
            || trimmed.hasPrefix("//")
    }

    /// 第 index 行所属段名（小写，无段为 nil）。
    /// 行数多时 O(n^2)；配置通常千行内，UI 操作可接受，
    /// entries() 已按此逐行判定。
    static func sectionName(ofLineAt index: Int,
                            in lines: [String]) -> String? {
        var current: String?
        for i in 0...index {
            let trimmed = lines[i].trimmingCharacters(in: .whitespaces)
            if isSectionHeader(trimmed) {
                current = String(trimmed.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces).lowercased()
            }
        }
        return current
    }

    /// 首个同名段落的 body 行范围（段头之后到下一段头之前）。
    static func firstSectionBodyRange(_ section: String,
                                      in lines: [String]) -> Range<Int>? {
        let target = section.lowercased()
        var start: Int?
        for (index, raw) in lines.enumerated() {
            let trimmed = raw.trimmingCharacters(in: .whitespaces)
            guard isSectionHeader(trimmed) else { continue }
            let name = String(trimmed.dropFirst().dropLast())
                .trimmingCharacters(in: .whitespaces).lowercased()
            if let start {
                return start..<index
            }
            if name == target { start = index + 1 }
        }
        if let start { return start..<lines.count }
        return nil
    }

    /// 在当前文本中定位条目行号（内容+出现次序复核）。
    static func locate(_ entry: Entry, in text: String) -> Int? {
        let current = entries(in: entry.section, text: text)
        return current.first {
            $0.content == entry.content
                && $0.occurrence == entry.occurrence
                && $0.enabled == entry.enabled
        }?.lineIndex
    }

    static func renameGroupMember(_ line: String, from old: String,
                                  to new: String) -> String {
        guard let eq = line.firstIndex(of: "=") else { return line }
        let name = line[..<eq].trimmingCharacters(in: .whitespaces)
        var parts = splitTopLevel(String(line[line.index(after: eq)...]))
        for i in parts.indices.dropFirst() {
            if parts[i] == old {
                parts[i] = new
            } else if parts[i].hasSuffix("=\(old)") {
                // subnet 条件 default=Proxy / TYPE:CELLULAR=DIRECT
                parts[i] = String(parts[i].dropLast(old.count)) + new
            }
        }
        return "\(name) = " + parts.joined(separator: ", ")
    }

    static func removeGroupMember(_ line: String, name: String) -> String {
        guard let eq = line.firstIndex(of: "=") else { return line }
        let groupName = line[..<eq].trimmingCharacters(in: .whitespaces)
        var parts = splitTopLevel(String(line[line.index(after: eq)...]))
        guard parts.count > 1 else { return line }
        let head = parts[0]
        let rest = parts.dropFirst().filter {
            $0 != name && !$0.hasSuffix("=\(name)")
        }
        parts = [head] + rest
        return "\(groupName) = " + parts.joined(separator: ", ")
    }

    static func renameRulePolicy(_ line: String, from old: String,
                                 to new: String) -> String {
        guard rulePolicy(of: line) == old else { return line }
        var parts = splitTopLevel(line)
        if parts[0].uppercased() == "FINAL" {
            parts[1] = new
        } else if ["AND", "OR", "NOT"].contains(parts[0].uppercased()) {
            parts[parts.count - 1] = new
        } else {
            parts[2] = new
        }
        return parts.joined(separator: ",")
    }
}
