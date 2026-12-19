import Foundation

/// 行需求表达式（Surge 手册 Requirement Expressions /
/// Pipe line requirements）：`#!REQUIREMENT <expr>` 前置或后置、
/// 简化记法 `#!IOS-ONLY` / `#!MACOS-ONLY` / `#!TVOS-ONLY`。
/// 不满足的行按注释处理（可开关项按禁用处理的效果相同：
/// 不进入生效配置，原文仍在配置文本中不丢）。
public enum RequirementExpression {

    /// 本实现声明的 CORE_VERSION：按手册编码 major*1e6+minor*1e3
    /// +patch，取已实现功能对应的 Surge Mac 6.13.0 编码，
    /// 使 `CORE_VERSION>=22` / `>=6008000` 等门控正确放行。
    public static let coreVersion = 6_013_000

    public struct Environment: Equatable, Sendable {
        public var coreVersion: Int
        public var system: String
        public var systemVersion: String
        public var deviceModel: String
        public var language: String
        public var deviceName: String
        public init(coreVersion: Int = RequirementExpression.coreVersion,
                    system: String = "iOS",
                    systemVersion: String = ProcessInfo.processInfo
                        .operatingSystemVersionString,
                    deviceModel: String = RequirementExpression
                        .currentDeviceModel(),
                    language: String = Locale.preferredLanguages.first
                        ?? "en",
                    deviceName: String = ProcessInfo.processInfo.hostName) {
            self.coreVersion = coreVersion
            self.system = system
            self.systemVersion = systemVersion
            self.deviceModel = deviceModel
            self.language = language
            self.deviceName = deviceName
        }
    }

    public static func currentDeviceModel() -> String {
        var info = utsname()
        uname(&info)
        let mirror = Mirror(reflecting: info.machine)
        var model = ""
        for child in mirror.children {
            if let value = child.value as? Int8, value != 0 {
                model.append(Character(UnicodeScalar(UInt8(value))))
            }
        }
        return model
    }

    /// 处理一行原文：返回应继续解析的行内容；nil 表示该行
    /// 因需求不满足而跳过。无需求标记时原样返回。
    public static func applying(to rawLine: String,
                                environment: Environment = Environment())
        -> String? {
        let trimmed = rawLine.trimmingCharacters(in: .whitespaces)
        // 简化记法（行尾或行首）。
        for (marker, system) in [("#!IOS-ONLY", "iOS"),
                                 ("#!MACOS-ONLY", "macOS"),
                                 ("#!TVOS-ONLY", "tvOS")] {
            if trimmed == marker { return nil }
            if trimmed.hasPrefix(marker + " ") {
                guard environment.system == system else { return nil }
                return String(trimmed.dropFirst(marker.count + 1))
            }
            if trimmed.hasSuffix(" " + marker) {
                guard environment.system == system else { return nil }
                return String(trimmed.dropLast(marker.count + 1))
            }
        }
        // 前置形：#!REQUIREMENT <expr> <line> 或
        // #!REQUIREMENT "<expr with spaces>" <line>
        if trimmed.hasPrefix("#!REQUIREMENT ") {
            let rest = String(trimmed.dropFirst("#!REQUIREMENT ".count))
            if rest.hasPrefix("\""),
               let close = rest.dropFirst().firstIndex(of: "\"") {
                let expr = String(rest[rest.index(after: rest.startIndex)..<close])
                let line = String(rest[rest.index(after: close)...])
                    .trimmingCharacters(in: .whitespaces)
                return evaluate(expr, environment: environment)
                    ? line : nil
            }
            // 无引号：表达式为单个 token（无空格），其余为行内容。
            let parts = rest.split(separator: " ", maxSplits: 1)
            guard parts.count == 2 else { return nil }
            return evaluate(String(parts[0]), environment: environment)
                ? String(parts[1]) : nil
        }
        // 后置形：<line> #!REQUIREMENT <expr> 或 //!REQUIREMENT
        for marker in [" #!REQUIREMENT ", " //!REQUIREMENT "] {
            if let range = trimmed.range(of: marker) {
                let line = String(trimmed[..<range.lowerBound])
                var expr = String(trimmed[range.upperBound...])
                    .trimmingCharacters(in: .whitespaces)
                if expr.hasPrefix("\""), expr.hasSuffix("\""),
                   expr.count >= 2 {
                    expr = String(expr.dropFirst().dropLast())
                }
                return evaluate(expr, environment: environment)
                    ? line : nil
            }
        }
        return rawLine
    }

    /// 批量处理多行原文：逐行 applying，丢弃不满足需求的行。
    public static func applying(to lines: [String],
                                environment: Environment = Environment())
        -> [String] {
        lines.compactMap { applying(to: $0, environment: environment) }
    }

    /// 求值需求表达式。语法错误按不满足处理（不误放行）。
    public static func evaluate(_ expression: String,
                                environment: Environment = Environment())
        -> Bool {
        var parser = Parser(tokens: tokenize(expression),
                            environment: environment)
        guard let value = parser.parseOr(), parser.atEnd else {
            return false
        }
        return value
    }

    enum Token: Equatable {
        case ident(String)
        case string(String)
        case number(Double)
        case op(String)
        case lParen, rParen
        case and, or, not
    }

    static func tokenize(_ text: String) -> [Token] {
        var tokens: [Token] = []
        var i = text.startIndex
        while i < text.endIndex {
            let ch = text[i]
            if ch == " " || ch == "\t" {
                i = text.index(after: i); continue
            }
            if ch == "(" { tokens.append(.lParen)
                i = text.index(after: i); continue }
            if ch == ")" { tokens.append(.rParen)
                i = text.index(after: i); continue }
            if ch == "'" || ch == "\"" {
                var j = text.index(after: i)
                var value = ""
                while j < text.endIndex, text[j] != ch {
                    value.append(text[j]); j = text.index(after: j)
                }
                tokens.append(.string(value))
                i = j < text.endIndex ? text.index(after: j) : j
                continue
            }
            if ch == "&" || ch == "|" {
                let next = text.index(after: i)
                if next < text.endIndex, text[next] == ch {
                    tokens.append(ch == "&" ? .and : .or)
                    i = text.index(after: next); continue
                }
                return []
            }
            if ch == "!" {
                let next = text.index(after: i)
                if next < text.endIndex, text[next] == "=" {
                    tokens.append(.op("!="))
                    i = text.index(after: next)
                } else {
                    tokens.append(.not)
                    i = next
                }
                continue
            }
            if "=<>".contains(ch) {
                var op = String(ch)
                var j = text.index(after: i)
                if j < text.endIndex, "=<>".contains(text[j]) {
                    op.append(text[j]); j = text.index(after: j)
                }
                tokens.append(.op(op)); i = j; continue
            }
            if ch.isNumber || (ch == "-" && tokens.last.map {
                if case .op = $0 { return true }
                if case .lParen = $0 { return true }
                return false
            } ?? true) {
                var j = i
                var value = ""
                while j < text.endIndex,
                      text[j].isNumber || text[j] == "."
                        || (j == i && text[j] == "-") {
                    value.append(text[j]); j = text.index(after: j)
                }
                guard let number = Double(value) else { return [] }
                tokens.append(.number(number)); i = j; continue
            }
            if ch.isLetter || ch == "_" {
                var j = i
                var value = ""
                while j < text.endIndex,
                      text[j].isLetter || text[j].isNumber
                        || text[j] == "_" || text[j] == "-" {
                    value.append(text[j]); j = text.index(after: j)
                }
                switch value.uppercased() {
                case "AND": tokens.append(.and)
                case "OR": tokens.append(.or)
                case "NOT": tokens.append(.not)
                case "BEGINSWITH", "CONTAINS", "ENDSWITH", "LIKE",
                     "MATCHES":
                    tokens.append(.op(value.uppercased()))
                default: tokens.append(.ident(value))
                }
                i = j; continue
            }
            return []
        }
        return tokens
    }

    struct Parser {
        let tokens: [Token]
        let environment: Environment
        var pos = 0
        var atEnd: Bool { pos >= tokens.count }

        mutating func parseOr() -> Bool? {
            guard var value = parseAnd() else { return nil }
            while pos < tokens.count, tokens[pos] == .or {
                pos += 1
                guard let rhs = parseAnd() else { return nil }
                value = value || rhs
            }
            return value
        }
        mutating func parseAnd() -> Bool? {
            guard var value = parseUnary() else { return nil }
            while pos < tokens.count, tokens[pos] == .and {
                pos += 1
                guard let rhs = parseUnary() else { return nil }
                value = value && rhs
            }
            return value
        }
        mutating func parseUnary() -> Bool? {
            if pos < tokens.count, tokens[pos] == .not {
                pos += 1
                return parseUnary().map { !$0 }
            }
            if pos < tokens.count, tokens[pos] == .lParen {
                pos += 1
                guard let value = parseOr(),
                      pos < tokens.count, tokens[pos] == .rParen
                else { return nil }
                pos += 1
                return value
            }
            return parseComparison()
        }
        mutating func parseComparison() -> Bool? {
            guard let lhs = operand() else { return nil }
            // 裸变量：非空/非零为真。
            guard pos < tokens.count, case .op(let op) = tokens[pos]
            else { return lhs.truthy }
            pos += 1
            guard let rhs = operand() else { return nil }
            return compare(lhs, op, rhs)
        }
        mutating func operand() -> Operand? {
            guard pos < tokens.count else { return nil }
            defer { pos += 1 }
            switch tokens[pos] {
            case .number(let n): return .number(n)
            case .string(let s): return .string(s)
            case .ident(let name):
                switch name.uppercased() {
                case "CORE_VERSION":
                    return .number(Double(environment.coreVersion))
                case "SYSTEM": return .string(environment.system)
                case "SYSTEM_VERSION":
                    return .string(environment.systemVersion)
                case "DEVICE_MODEL":
                    return .string(environment.deviceModel)
                case "LANGUAGE": return .string(environment.language)
                case "DEVICE_NAME":
                    return .string(environment.deviceName)
                default: return .string(name)
                }
            default: return nil
            }
        }
    }

    enum Operand {
        case number(Double)
        case string(String)
        var truthy: Bool {
            switch self {
            case .number(let n): return n != 0
            case .string(let s): return !s.isEmpty
            }
        }
        var text: String {
            switch self {
            case .number(let n):
                return n == n.rounded() ? String(Int(n)) : String(n)
            case .string(let s): return s
            }
        }
    }

    static func compare(_ lhs: Operand, _ op: String,
                        _ rhs: Operand) -> Bool {
        switch op {
        case "BEGINSWITH":
            return lhs.text.lowercased()
                .hasPrefix(rhs.text.lowercased())
        case "ENDSWITH":
            return lhs.text.lowercased()
                .hasSuffix(rhs.text.lowercased())
        case "CONTAINS":
            return lhs.text.lowercased()
                .contains(rhs.text.lowercased())
        case "LIKE":
            return RuleEngine.wildcardMatch(pattern: rhs.text,
                                            value: lhs.text)
        case "MATCHES":
            guard let regex = RegexSafety.compile(rhs.text) else {
                return false
            }
            return RegexSafety.matches(regex, in: lhs.text) != nil
        default:
            break
        }
        if case .number(let a) = lhs, case .number(let b) = rhs {
            switch op {
            case "=", "==": return a == b
            case "!=", "<>": return a != b
            case ">": return a > b
            case "<": return a < b
            case ">=", "=>": return a >= b
            case "<=", "=<": return a <= b
            default: return false
            }
        }
        let a = lhs.text, b = rhs.text
        switch op {
        case "=", "==":
            return a.caseInsensitiveCompare(b) == .orderedSame
        case "!=", "<>":
            return a.caseInsensitiveCompare(b) != .orderedSame
        case ">": return a > b
        case "<": return a < b
        case ">=", "=>": return a >= b
        case "<=", "=<": return a <= b
        default: return false
        }
    }
}
