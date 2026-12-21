import Foundation

/// .sgmodule 模块元数据（#!name 等）。
public struct ModuleMetadata: Equatable, Sendable {
    public var name: String?
    public var description: String?
    public var author: String?
    public var category: String?
    public var system: String?
    public var requirement: String?
    /// #!arguments 声明的参数（名 -> 默认值，可为空串）。
    public var arguments: [String: String] = [:]
    public var argumentsDescription: String?
    public init() {}
}

public struct ModuleImportResult: Sendable {
    public let profileText: String
    public let metadata: ModuleMetadata
    /// 已应用的段落名（小写）。
    public let appliedSections: [String]
    /// 未支持/被忽略内容的明确提示，不静默。
    public let warnings: [String]
}

/// Surge 模块（.sgmodule）导入解析：把模块段落合并进当前配置文本。
///
/// 支持：
/// - 元数据 #!name/#!desc/#!author/#!category/#!system/
///   #!requirement/#!arguments/#!arguments-desc；
/// - 参数 {{{name}}} 占位替换（用户值优先，其次默认值；
///   未声明占位保留原文并警告）；
/// - 行段落 Rule/Script/URL Rewrite/Header Rewrite/Body Rewrite/
///   Map Local/Host/Panel：插入对应段落顶部（段落不存在则新建）；
/// - [General]/[MITM] 键覆盖、%APPEND% 追加、%INSERT% 前插；
///   MITM 仅 hostname/client-source-address/skip-server-cert-verify/
///   tcp-connection/h2 可调，ca-* 明确忽略并警告（模块不能换 CA）。
/// 不支持：[Proxy]/[Proxy Group]（模块规范本就不允许）、
/// WireGuard/Tailscale 等段落——明确警告并跳过，不假装。
/// 模块经 ModuleStore 单独保存（独立开关/订阅更新），生效时合并。
public enum ModuleImporter {

    /// 各段落非空行数（LocalAPI modules.sections 用）。
    public static func sectionLineCounts(_ text: String)
        -> [String: Int] {
        var counts: [String: Int] = [:]
        var current: String?
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("["), line.hasSuffix("]") {
                current = String(line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                if counts[current!] == nil { counts[current!] = 0 }
                continue
            }
            if let current, !line.isEmpty,
               !line.hasPrefix("#!") {
                counts[current, default: 0] += 1
            }
        }
        return counts
    }

    public static func parseMetadata(_ text: String) -> ModuleMetadata {
        var metadata = ModuleMetadata()
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            // 元数据只认首个段落之前的头部：段落内
            // 脚本/规则行里的 #!name= 不是模块元数据
            // （旧实现全文扫描，可被正文伪造覆盖）。
            if line.hasPrefix("["), line.hasSuffix("]") { break }
            guard line.hasPrefix("#!") else { continue }
            let body = String(line.dropFirst(2))
            guard let eq = body.firstIndex(of: "=") else { continue }
            let key = body[..<eq].trimmingCharacters(in: .whitespaces)
                .lowercased()
            let value = String(body[body.index(after: eq)...])
                .trimmingCharacters(in: .whitespaces)
            switch key {
            case "name": metadata.name = value
            case "desc", "description": metadata.description = value
            case "author": metadata.author = value
            case "category": metadata.category = value
            case "system": metadata.system = value
            case "requirement": metadata.requirement = value
            case "arguments-desc": metadata.argumentsDescription = value
            case "arguments":
                for item in value.split(separator: ",") {
                    let pair = item.split(separator: ":", maxSplits: 1)
                    let name = String(pair[0])
                        .trimmingCharacters(in: .whitespaces)
                    guard !name.isEmpty else { continue }
                    metadata.arguments[name] = pair.count > 1
                        ? String(pair[1]).trimmingCharacters(in: .whitespaces)
                        : ""
                }
            default:
                break
            }
        }
        return metadata
    }

    public static func importModule(
        _ moduleText: String, into profileText: String,
        arguments userArguments: [String: String] = [:]
    ) -> ModuleImportResult {
        let metadata = parseMetadata(moduleText)
        var warnings: [String] = []
        if let system = metadata.system,
           !system.lowercased().contains("ios") {
            // #!system 声明不含 iOS 的模块在 iOS 上
            // 不应用（与 requirement 不满足同口径；
            // 旧实现警告后仍合并，macOS 专属规则/
            // 脚本会被塞进 iOS 生效配置）。
            warnings.append(
                "模块声明 system=\(system)，不适用于 iOS，模块未应用")
            return ModuleImportResult(
                profileText: profileText, metadata: metadata,
                appliedSections: [], warnings: warnings)
        }
        if let requirement = metadata.requirement,
           !RequirementExpression.evaluate(requirement) {
            warnings.append(
                "模块 requirement=\(requirement) 不满足，模块未应用")
            return ModuleImportResult(
                profileText: profileText, metadata: metadata,
                appliedSections: [], warnings: warnings)
        }

        // 参数替换：{{{name}}} 单次扫描替换。旧实现按
        // 字典序逐个 replacingOccurrences：参数值里
        // 含 {{{other}}} 时结果随字典序漂移、还可能
        // 被二次替换。单次扫描只替换原文占位。
        var values = metadata.arguments
        for (key, value) in userArguments { values[key] = value }
        var substituted = ""
        var undeclared: [String] = []
        var rest = Substring(moduleText)
        while let open = rest.range(of: "{{{") {
            substituted += rest[..<open.lowerBound]
            let afterOpen = rest[open.upperBound...]
            guard let close = afterOpen.range(of: "}}}") else {
                substituted += rest[open.lowerBound...]
                rest = ""
                break
            }
            let name = String(afterOpen[..<close.lowerBound])
                .trimmingCharacters(in: .whitespaces)
            if let value = values[name] {
                substituted += value
            } else {
                substituted += "{{{\(name)}}}"
                if !undeclared.contains(name) {
                    undeclared.append(name)
                }
            }
            rest = afterOpen[close.upperBound...]
        }
        substituted += rest
        if !undeclared.isEmpty {
            warnings.append("模块含未声明的参数占位 "
                + undeclared.map { "{{{\($0)}}}" }
                    .joined(separator: "、")
                + "，已保留原文，请手动处理")
        }

        // 切分模块段落（保留原始行）。
        var sections: [(name: String, rawName: String,
                        lines: [String])] = []
        var currentName = ""
        var currentRawName = ""
        var currentLines: [String] = []
        func flush() {
            if !currentName.isEmpty {
                sections.append((currentName, currentRawName,
                                 currentLines))
            }
            currentLines = []
        }
        for rawLine in substituted.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("#!") { continue }
            if line.hasPrefix("["), line.hasSuffix("]") {
                flush()
                currentRawName = String(
                    line.dropFirst().dropLast())
                    .trimmingCharacters(in: .whitespaces)
                currentName = currentRawName.lowercased()
                continue
            }
            if currentName.isEmpty { continue }
            currentLines.append(rawLine)
        }
        flush()

        var result = profileText
        var applied: [String] = []
        let lineSections: [String: String] = [
            "rule": "Rule", "script": "Script",
            "url rewrite": "URL Rewrite",
            "header rewrite": "Header Rewrite",
            "body rewrite": "Body Rewrite",
            "map local": "Map Local", "host": "Host", "panel": "Panel",
            "ip rewrite": "IP Rewrite",
            "ssid setting": "SSID Setting",
            "dns server": "DNS Server", "dns rule": "DNS Rule",
        ]
        for section in sections {
            let contentLines = section.lines.filter {
                !$0.trimmingCharacters(in: .whitespaces).isEmpty
            }
            if contentLines.isEmpty { continue }
            if let display = lineSections[section.name] {
                result = insertLines(contentLines, intoSection: display,
                                     profileText: result)
                applied.append(section.name)
            } else if section.name == "general" || section.name == "mitm" {
                let display = section.name == "general" ? "General" : "MITM"
                for line in contentLines {
                    let trimmed = line.trimmingCharacters(in: .whitespaces)
                    if trimmed.hasPrefix("#") || trimmed.hasPrefix(";")
                        || trimmed.hasPrefix("//") { continue }
                    guard let eq = trimmed.firstIndex(of: "=") else {
                        warnings.append("[\(display)] 行无法解析已跳过：\(trimmed)")
                        continue
                    }
                    let key = trimmed[..<eq]
                        .trimmingCharacters(in: .whitespaces).lowercased()
                    var value = String(trimmed[trimmed.index(after: eq)...])
                        .trimmingCharacters(in: .whitespaces)
                    if section.name == "mitm" {
                        let allowed = ["hostname", "client-source-address",
                                       "skip-server-cert-verify",
                                       "tcp-connection", "h2", "enable"]
                        if !allowed.contains(key) {
                            warnings.append("[MITM] \(key) 不允许由模块调整，已忽略")
                            continue
                        }
                    }
                    var mode = "override"
                    if value.hasPrefix("%APPEND%") {
                        mode = "append"
                        value = String(value.dropFirst("%APPEND%".count))
                            .trimmingCharacters(in: .whitespaces)
                    } else if value.hasPrefix("%INSERT%") {
                        mode = "insert"
                        value = String(value.dropFirst("%INSERT%".count))
                            .trimmingCharacters(in: .whitespaces)
                    }
                    result = setKey(key, value: value, mode: mode,
                                    section: display, profileText: result)
                }
                applied.append(section.name)
            } else if section.name.hasPrefix("ruleset ") {
                // [Ruleset <name>] 合并行（手册）；段名
                // 原样保留大小写（规则集名大小写敏感，
                // 旧实现把名字整体小写化）。
                let display = section.rawName
                result = insertLines(contentLines,
                                     intoSection: display,
                                     profileText: result)
                applied.append(section.name)
            } else if section.name.hasPrefix("wireguard ")
                || section.name.hasPrefix("tailscale ")
                || ["mtproto", "snell server", "ponte", "dhcp"]
                    .contains(section.name) {
                // 整段替换（手册）；新建时保留原段名
                // 大小写（[WireGuard MyWG] 不得变成
                // [Wireguard Mywg]，节点引用随之失效）。
                result = replaceSection(
                    section.rawName, lines: contentLines,
                    profileText: result)
                applied.append(section.name)
            } else if section.name == "proxy" || section.name == "proxy group" {
                warnings.append("模块 [\(section.name)] 段不允许调整代理/策略组，已跳过 \(contentLines.count) 行")
            } else {
                warnings.append("模块段落 [\(section.name)] 暂不支持，已跳过 \(contentLines.count) 行")
            }
        }
        return ModuleImportResult(profileText: result, metadata: metadata,
                                  appliedSections: applied,
                                  warnings: warnings)
    }

    // MARK: - 配置文本操作

    /// 整段替换；不存在时新建。
    static func replaceSection(_ name: String, lines newLines: [String],
                               profileText: String) -> String {
        var lines = profileText.components(separatedBy: .newlines)
        var start: Int?
        var end = lines.count
        for (index, line) in lines.enumerated() {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
                if start != nil { end = index; break }
                if trimmed.dropFirst().dropLast().lowercased()
                    == name.lowercased() {
                    start = index
                }
            }
        }
        if let start {
            lines.replaceSubrange((start + 1)..<end, with: newLines)
            return lines.joined(separator: "\n")
        }
        return insertLines(newLines, intoSection: name,
                           profileText: profileText)
    }

    /// 把行插入段落顶部；段落不存在时在文末新建。
    static func insertLines(_ newLines: [String], intoSection section: String,
                            profileText: String) -> String {
        var lines = profileText.components(separatedBy: .newlines)
        if let headerIndex = lines.firstIndex(where: {
            $0.trimmingCharacters(in: .whitespaces).lowercased()
                == "[\(section.lowercased())]"
        }) {
            lines.insert(contentsOf: newLines, at: headerIndex + 1)
            return lines.joined(separator: "\n")
        }
        if !profileText.isEmpty, !profileText.hasSuffix("\n") {
            lines.append("")
        }
        lines.append("[\(section)]")
        lines.append(contentsOf: newLines)
        return lines.joined(separator: "\n")
    }

    /// 设置段落内 key：override 覆盖、append 追加到原值后、
    /// insert 插到原值前（逗号连接）；key 不存在则新增到段落顶部。
    static func setKey(_ key: String, value: String, mode: String,
                       section: String, profileText: String) -> String {
        var lines = profileText.components(separatedBy: .newlines)
        var inSection = false
        var headerIndex: Int?
        for index in lines.indices {
            let trimmed = lines[index]
                .trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
                inSection = trimmed.lowercased()
                    == "[\(section.lowercased())]"
                if inSection { headerIndex = index }
                continue
            }
            guard inSection, let eq = trimmed.firstIndex(of: "=") else {
                continue
            }
            let existingKey = trimmed[..<eq]
                .trimmingCharacters(in: .whitespaces).lowercased()
            guard existingKey == key else { continue }
            let existingValue = String(trimmed[trimmed.index(after: eq)...])
                .trimmingCharacters(in: .whitespaces)
            let newValue: String
            switch mode {
            case "append":
                newValue = existingValue.isEmpty
                    ? value : existingValue + ", " + value
            case "insert":
                newValue = existingValue.isEmpty
                    ? value : value + ", " + existingValue
            default:
                newValue = value
            }
            lines[index] = "\(key) = \(newValue)"
            return lines.joined(separator: "\n")
        }
        if let headerIndex {
            lines.insert("\(key) = \(value)", at: headerIndex + 1)
            return lines.joined(separator: "\n")
        }
        return insertLines(["\(key) = \(value)"], intoSection: section,
                           profileText: profileText)
    }
}
