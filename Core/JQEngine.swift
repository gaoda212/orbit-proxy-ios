import Foundation
#if canImport(Darwin)
import Darwin
#elseif canImport(Glibc)
import Glibc
#endif

/// jq 引擎（Body Rewrite 的 http-request-jq / http-response-jq）。
///
/// 实现 jq 1.7 的常用子集，足以覆盖社区模块的典型表达式：
/// 管道/逗号流、路径与迭代/切片、赋值与更新赋值（含
/// del/setpath/getpath）、对象/数组构造与字符串插值、
/// if/try、变量绑定（as $x）、比较与算术、// 与 and/or、
/// 以及常用内置函数（map/select/with_entries/sort_by/
/// group_by/unique_by/test/match/sub/gsub/split/join/
/// walk/recurse/limit/first/any/all 等）。
///
/// 已含 def 自定义函数（值参数 $x 与过滤器参数闭包、
/// 递归、按元数重载）、reduce/foreach、格式化字符串
/// （@text/@json/@html/@uri/@csv/@tsv/@sh/@base64/@base64d，
/// 含 @format "\(...)" 形）与日期函数（now/todate/fromdate/
/// gmtime/localtime/mktime/strptime/strftime/strflocaltime）。
/// $__loc__（file=<top-level>，行号恒 1——本引擎
/// 不保留源码位置）、input（单 body 无后续输入，
/// 按 jq 语义抛 "break"，try 可捕获）/inputs（空流）/
/// input_filename（"<stdin>"）已按单输入流语义实现。
/// 模块 import/include 已实现（语义对照 jq 1.7）：
/// 单 body 场景无文件系统模块源，模块源码只能来自
/// 配置内嵌库段 [JQ Library <path>]（见
/// libraryModules(fromSections:)），经 evaluate 的
/// modules 参数传入；无源时明确报错（不静默跳过）。
/// import "path" as $x; 后以 $x::f 调用（jq 1.7
/// 只许 0 元命名空间调用，本引擎为超集、也接受
/// $x::f(args)）；include "path"; 把库函数并入
/// 当前命名空间；.json 路径为数据导入，$x 绑定为
/// JSON 值数组（与 jq 一致）；库内可再 import/
/// include（循环导入明确报错）；库文件只许 def/
/// import/include/module 指令，含主表达式报错
/// （与 jq 一致）；库内 def 互相可见（含前向引用，
/// jq 要求先定义后用，此为超集）；module {...};
/// 元数据指令接受并忽略，modulemeta 对已定义库
/// 返回空对象（不解析元数据内容）。env/$ENV 恒为
/// 空对象（不泄漏扩展进程环境变量）。
/// as 解构模式（as [$a, [$b]] / as {$a, k: [$c]}，含 ?// 备选模式）已实现。
/// 求值有步数与输出数上限，防恶意表达式卡死 Tunnel。
public enum JQEngine {
    public enum JQError: Error, Equatable, CustomStringConvertible {
        case parse(String)
        case runtime(String)
        case unsupported(String)
        case limitExceeded(String)
        /// 原始消息（try/catch 的 catch 输入，
        /// 与 jq 一致不带前缀）。
        public var message: String {
            switch self {
            case .parse(let m), .runtime(let m),
                 .unsupported(let m), .limitExceeded(let m):
                return m
            }
        }
        public var description: String {
            switch self {
            case .parse(let m): return "jq 语法错误：\(m)"
            case .runtime(let m): return "jq 运行错误：\(m)"
            case .unsupported(let m): return "jq 未支持：\(m)"
            case .limitExceeded(let m): return "jq 超限：\(m)"
            }
        }
    }

    /// Double -> Int 安全转换：jq 数字可为 1e100/NaN/Inf，
    /// 直接 Int(n) 会陷阱崩溃 Tunnel。截断语义与 Int(n)
    /// 一致，越界/非有限返回 nil 由调用方按 jq 语义处理。
    static func safeInt(_ n: Double) -> Int? {
        guard n.isFinite,
              n >= -9_223_372_036_854_775_808.0,
              n < 9_223_372_036_854_775_808.0 else { return nil }
        return Int(n)
    }

    /// 钳制到 [lower, upper] 的整数（切片/limit 等
    /// 越界即取边界的语义）；NaN 按 lower 处理。
    static func clampedInt(_ n: Double, lower: Int,
                           upper: Int) -> Int {
        if n.isNaN { return lower }
        if n <= Double(lower) { return lower }
        if n >= Double(upper) { return upper }
        return Int(n)
    }

    public static let maxSteps = 3_000_000
    public static let maxOutputs = 10_000
    public static let maxExpressionLength = 65_536
    /// 单个内嵌 jq 库源码上限（字符）与库个数上限：
    /// 配置可来自订阅/模块，防超大库撑爆隧道内存。
    public static let maxModuleLength = 262_144
    public static let maxModuleCount = 64
    /// import/include 嵌套深度上限（循环另行报错）。
    public static let maxModuleDepth = 16

    /// 对 JSON 文本运行 jq 程序，返回全部输出的 JSON 文本
    /// 数组（空数组 = 无输出，调用方按 Surge 语义保留原文）。
    /// modules 为内嵌模块源（path -> jq/JSON 源码，
    /// import/include 从中解析；缺省为空，程序用到
    /// import/include 时明确报错）。
    public static func evaluate(
        program: String, jsonText: String,
        modules: [String: String] = [:]) throws -> [String] {
        let values = try evaluateValues(program: program,
                                        jsonText: jsonText,
                                        modules: modules)
        return values.map { $0.jsonText }
    }

    /// Body Rewrite 入口：取第一个输出替换 body；
    /// 无输出/解析失败返回 nil（保留原文）。
    public static func applyFirst(
        program: String, toJSONText text: String,
        modules: [String: String] = [:]) -> String? {
        guard let outputs = try? evaluate(program: program,
                                          jsonText: text,
                                          modules: modules),
              let first = outputs.first else { return nil }
        return first
    }

    /// 只校验不求值：解析程序并递归解析其 import/
    /// include 引用的全部内嵌库（缺库/循环/库语法
    /// 错误在此暴露）。配置加载期调用，错误可日志
    /// 明确报出，而不是等请求命中才静默不生效。
    public static func validate(
        program: String,
        modules: [String: String] = [:]) throws {
        guard program.count <= maxExpressionLength else {
            throw JQError.limitExceeded(
                "表达式超过 \(maxExpressionLength) 字符")
        }
        var parser = JQParser(program: program)
        let expr = try parser.parseProgram()
        let evaluator = JQEvaluator(context: JQContext(),
                                    modules: modules)
        try evaluator.resolveImports(in: expr)
    }

    /// [JQ Library] 多模块合并报告：模块表 + 合并期
    /// 问题（冲突/超限被跳过的库），供配置校验如实
    /// 上报，而不是静默丢库等请求命中才报错。
    public struct LibraryMergeReport: Equatable, Sendable {
        public var modules: [String: String]
        public var issues: [String]
    }

    /// 从配置未知段提取内嵌 jq 库：段名形如
    /// [JQ Library <path>]（关键字大小写不敏感，
    /// path 原样保留、大小写敏感），段内行原文拼接为
    /// 库源码（SurgeParser 对该段不剥注释，jq 的 //
    /// 与 ; 不被截断）。例：
    ///   [JQ Library ads]
    ///   def strip: del(.ads);
    /// 程序以 import "ads" as $ads; / include "ads";
    /// 引用。
    ///
    /// 多模块合并语义（与 jq 1.7 对照实测，差异注明）：
    /// - 不同 path 的库互不影响；import 以 $别名:: 隔离，
    ///   同一库多别名/同别名重复 import 后者覆盖前者
    ///   （作用域退出恢复）。
    /// - 程序多次 include 不同库：同名同元数后 include
    ///   的胜出（直接调用）；但各库内部调用按词法环境
    ///   绑定自己库的定义，不被后 include 的同名函数
    ///   改写（jq 实测 include a; include b; 中 a 的
    ///   g 调 f 仍是 a 的 f）。
    /// - 库内 include 的函数只供本库 def 使用，不再
    ///   导出给导入方（jq 实测；此前本引擎会再导出，
    ///   已修正）——要复用请在本库 def 转发或由程序
    ///   直接 include 两个库。
    /// - 同名不同元数并存（f/0 与 f/1 不冲突）。
    /// - 同一 path 的多个 [JQ Library] 段在解析期按
    ///   出现顺序拼接为一个库：同名同元数后定义胜出，
    ///   库内调用也绑定最终定义。此点与 jq 单文件
    ///   不同（jq 实测 def f:1; def g:f+10; def f:2;
    ///   得 [2,11]，g 绑定义点 f；本引擎因前向引用
    ///   超集——库内 def 互相可见含互递归——得
    ///   [2,12]）；解析期对此发警告（见 SurgeParser），
    ///   合并模块时勿靠同名覆盖改写库内行为。
    /// - 段名关键字大小写变体指向同一 path（如
    ///   [jq library ads] 与 [JQ Library ads]）视为
    ///   冲突：规范写法 [JQ Library ...] 胜出，其余
    ///   跳过并在报告中说明，不按字典序静默取舍。
    /// - 超限库（个数/单库长度）跳过并报告，引用它
    ///   时按缺库明确报错。
    public static func libraryModulesWithReport(
        fromSections sections: [String: [String]]
    ) -> LibraryMergeReport {
        var modules: [String: String] = [:]
        var issues: [String] = []
        // 规范段名优先：先处理 "JQ Library " 精确前缀，
        // 再处理大小写变体，冲突时规范者已占位。
        let titles = sections.keys.sorted { a, b in
            let aCanonical = a.hasPrefix("JQ Library ")
            let bCanonical = b.hasPrefix("JQ Library ")
            if aCanonical != bCanonical { return aCanonical }
            return a < b
        }
        for title in titles {
            let lower = title.lowercased()
            guard lower.hasPrefix("jq library ") else {
                continue
            }
            let path = String(title.dropFirst(
                "jq library ".count))
                .trimmingCharacters(in: .whitespaces)
            guard !path.isEmpty else {
                issues.append("[JQ Library] 段缺少路径名，已跳过")
                continue
            }
            if modules[path] != nil {
                issues.append(
                    "[JQ Library \(path)] 与已有同名库冲突"
                    + "（段名大小写变体），已跳过后者")
                continue
            }
            guard modules.count < maxModuleCount else {
                issues.append(
                    "[JQ Library \(path)] 超过库个数上限 "
                    + "\(maxModuleCount)，已跳过")
                continue
            }
            let source = (sections[title] ?? [])
                .joined(separator: "\n")
            guard source.count <= maxModuleLength else {
                issues.append(
                    "[JQ Library \(path)] 源码 \(source.count) "
                    + "字符超过上限 \(maxModuleLength)，已跳过")
                continue
            }
            modules[path] = source
        }
        return LibraryMergeReport(modules: modules,
                                  issues: issues)
    }

    public static func libraryModules(
        fromSections sections: [String: [String]]
    ) -> [String: String] {
        libraryModulesWithReport(fromSections: sections).modules
    }

    static func evaluateValues(
        program: String, jsonText: String,
        modules: [String: String] = [:]) throws -> [JQValue] {
        guard program.count <= maxExpressionLength else {
            throw JQError.limitExceeded(
                "表达式超过 \(maxExpressionLength) 字符")
        }
        let input = try JQValue.parseJSON(jsonText)
        var parser = JQParser(program: program)
        let expr = try parser.parseProgram()
        let context = JQContext()
        let outputs = try JQEvaluator(
            context: context, modules: modules).eval(
            expr, input: input, variables: [:])
        guard outputs.count <= maxOutputs else {
            throw JQError.limitExceeded("输出超过 \(maxOutputs) 个")
        }
        return outputs
    }
}

/// jq 值：对象保序（键值对数组），数字统一 Double。
enum JQValue: Equatable {
    case null
    case bool(Bool)
    case number(Double)
    case string(String)
    case array([JQValue])
    case object([(String, JQValue)])

    static func == (lhs: JQValue, rhs: JQValue) -> Bool {
        switch (lhs, rhs) {
        case (.null, .null): return true
        case (.bool(let a), .bool(let b)): return a == b
        case (.number(let a), .number(let b)): return a == b
        case (.string(let a), .string(let b)): return a == b
        case (.array(let a), .array(let b)): return a == b
        case (.object(let a), .object(let b)):
            return a.count == b.count && zip(a, b).allSatisfy {
                $0.0 == $1.0 && $0.1 == $1.1
            }
        default: return false
        }
    }

    var typeName: String {
        switch self {
        case .null: return "null"
        case .bool: return "boolean"
        case .number: return "number"
        case .string: return "string"
        case .array: return "array"
        case .object: return "object"
        }
    }

    var isTruthy: Bool {
        switch self {
        case .null, .bool(false): return false
        default: return true
        }
    }

    func field(_ key: String) -> JQValue {
        switch self {
        case .null: return .null
        case .object(let pairs):
            return pairs.first(where: { $0.0 == key })?.1 ?? .null
        default:
            return .null   // 类型错误由调用方按需检查
        }
    }

    /// jq 排序序：null < false < true < number < string
    /// < array < object。
    func compare(to other: JQValue) -> Int {
        func rank(_ value: JQValue) -> Int {
            switch value {
            case .null: return 0
            case .bool(false): return 1
            case .bool(true): return 2
            case .number: return 3
            case .string: return 4
            case .array: return 5
            case .object: return 6
            }
        }
        let ra = rank(self), rb = rank(other)
        if ra != rb { return ra < rb ? -1 : 1 }
        switch (self, other) {
        case (.number(let a), .number(let b)):
            return a == b ? 0 : (a < b ? -1 : 1)
        case (.string(let a), .string(let b)):
            return a == b ? 0 : (a < b ? -1 : 1)
        case (.array(let a), .array(let b)):
            for (x, y) in zip(a, b) {
                let c = x.compare(to: y)
                if c != 0 { return c }
            }
            return a.count == b.count ? 0 : (a.count < b.count ? -1 : 1)
        case (.object(let a), .object(let b)):
            // jq 对象比较：先比排序后的键数组，再逐值比。
            let aSorted = a.sorted { $0.0 < $1.0 }
            let bSorted = b.sorted { $0.0 < $1.0 }
            let keysCompare = JQValue.array(aSorted.map { .string($0.0) })
                .compare(to: .array(bSorted.map { .string($0.0) }))
            if keysCompare != 0 { return keysCompare }
            for (x, y) in zip(aSorted, bSorted) {
                let c = x.1.compare(to: y.1)
                if c != 0 { return c }
            }
            return 0
        default:
            return 0
        }
    }

    var jsonText: String {
        switch self {
        case .null: return "null"
        case .bool(let b): return b ? "true" : "false"
        case .number(let n): return Self.formatNumber(n)
        case .string(let s): return Self.quote(s)
        case .array(let items):
            return "[" + items.map(\.jsonText).joined(separator: ",")
                + "]"
        case .object(let pairs):
            return "{" + pairs.map {
                Self.quote($0.0) + ":" + $0.1.jsonText
            }.joined(separator: ",") + "}"
        }
    }

    static func formatNumber(_ n: Double) -> String {
        if n.isNaN || n.isInfinite { return "null" }
        if n == n.rounded(), abs(n) < 1e15 {
            return String(Int64(n))
        }
        var text = String(n)
        if text.hasSuffix(".0") { text = String(text.dropLast(2)) }
        return text
    }

    static func quote(_ s: String) -> String {
        var out = "\""
        for scalar in s.unicodeScalars {
            switch scalar {
            case "\"": out += "\\\""
            case "\\": out += "\\\\"
            case "\n": out += "\\n"
            case "\r": out += "\\r"
            case "\t": out += "\\t"
            default:
                if scalar.value < 0x20 {
                    out += String(format: "\\u%04x", scalar.value)
                } else {
                    out.unicodeScalars.append(scalar)
                }
            }
        }
        return out + "\""
    }

    // MARK: JSON 解析（保序、深度上限）

    static func parseJSON(_ text: String) throws -> JQValue {
        var parser = JSONValueParser(text: text)
        let value = try parser.parseValue(depth: 0)
        parser.skipWhitespace()
        guard parser.atEnd else {
            throw JQEngine.JQError.parse("JSON 文本有尾随内容")
        }
        return value
    }
}

private struct JSONValueParser {
    let chars: [Character]
    var index = 0
    var atEnd: Bool { index >= chars.count }

    init(text: String) { chars = Array(text) }

    mutating func skipWhitespace() {
        while index < chars.count,
              chars[index] == " " || chars[index] == "\n"
                || chars[index] == "\r" || chars[index] == "\t" {
            index += 1
        }
    }

    mutating func parseValue(depth: Int) throws -> JQValue {
        guard depth <= 256 else {
            throw JQEngine.JQError.limitExceeded("JSON 嵌套过深")
        }
        skipWhitespace()
        guard index < chars.count else {
            throw JQEngine.JQError.parse("JSON 意外结束")
        }
        switch chars[index] {
        case "{":
            index += 1
            var pairs: [(String, JQValue)] = []
            skipWhitespace()
            if index < chars.count, chars[index] == "}" {
                index += 1
                return .object(pairs)
            }
            while true {
                skipWhitespace()
                let key = try parseString()
                skipWhitespace()
                guard index < chars.count, chars[index] == ":" else {
                    throw JQEngine.JQError.parse("JSON 对象缺冒号")
                }
                index += 1
                let value = try parseValue(depth: depth + 1)
                if let existing = pairs.firstIndex(
                    where: { $0.0 == key }) {
                    pairs[existing].1 = value
                } else {
                    pairs.append((key, value))
                }
                skipWhitespace()
                guard index < chars.count else {
                    throw JQEngine.JQError.parse("JSON 对象未闭合")
                }
                if chars[index] == "," { index += 1; continue }
                if chars[index] == "}" {
                    index += 1
                    return .object(pairs)
                }
                throw JQEngine.JQError.parse("JSON 对象分隔符无效")
            }
        case "[":
            index += 1
            var items: [JQValue] = []
            skipWhitespace()
            if index < chars.count, chars[index] == "]" {
                index += 1
                return .array(items)
            }
            while true {
                items.append(try parseValue(depth: depth + 1))
                skipWhitespace()
                guard index < chars.count else {
                    throw JQEngine.JQError.parse("JSON 数组未闭合")
                }
                if chars[index] == "," { index += 1; continue }
                if chars[index] == "]" {
                    index += 1
                    return .array(items)
                }
                throw JQEngine.JQError.parse("JSON 数组分隔符无效")
            }
        case "\"":
            return .string(try parseString())
        case "t":
            try expectLiteral("true"); return .bool(true)
        case "f":
            try expectLiteral("false"); return .bool(false)
        case "n":
            try expectLiteral("null"); return .null
        default:
            return .number(try parseNumber())
        }
    }

    mutating func expectLiteral(_ literal: String) throws {
        for ch in literal {
            guard index < chars.count, chars[index] == ch else {
                throw JQEngine.JQError.parse("JSON 字面量无效")
            }
            index += 1
        }
    }

    mutating func parseNumber() throws -> Double {
        let start = index
        if index < chars.count, chars[index] == "-" { index += 1 }
        while index < chars.count,
              chars[index].isNumber || chars[index] == "."
                || chars[index] == "e" || chars[index] == "E"
                || chars[index] == "+" || chars[index] == "-" {
            index += 1
        }
        let text = String(chars[start..<index])
        guard let value = Double(text) else {
            throw JQEngine.JQError.parse("JSON 数字无效：\(text)")
        }
        return value
    }

    mutating func parseString() throws -> String {
        guard index < chars.count, chars[index] == "\"" else {
            throw JQEngine.JQError.parse("JSON 字符串缺引号")
        }
        index += 1
        var out = ""
        while index < chars.count {
            let ch = chars[index]
            index += 1
            if ch == "\"" { return out }
            if ch == "\\" {
                guard index < chars.count else { break }
                let esc = chars[index]
                index += 1
                switch esc {
                case "\"": out += "\""
                case "\\": out += "\\"
                case "/": out += "/"
                case "b": out += "\u{08}"
                case "f": out += "\u{0C}"
                case "n": out += "\n"
                case "r": out += "\r"
                case "t": out += "\t"
                case "u":
                    let scalar = try parseUnicodeEscape()
                    out.unicodeScalars.append(scalar)
                default:
                    throw JQEngine.JQError.parse("JSON 转义无效")
                }
            } else {
                out.append(ch)
            }
        }
        throw JQEngine.JQError.parse("JSON 字符串未闭合")
    }

    mutating func parseUnicodeEscape() throws -> UnicodeScalar {
        func hex4() throws -> UInt32 {
            var value: UInt32 = 0
            for _ in 0..<4 {
                guard index < chars.count,
                      let digit = chars[index].hexDigitValue else {
                    throw JQEngine.JQError.parse("\\u 转义无效")
                }
                value = value * 16 + UInt32(digit)
                index += 1
            }
            return value
        }
        let first = try hex4()
        if (0xD800...0xDBFF).contains(first) {
            // 高代理：须跟 \uDC00-\uDFFF。
            guard index + 1 < chars.count,
                  chars[index] == "\\", chars[index + 1] == "u"
            else { throw JQEngine.JQError.parse("代理对不完整") }
            index += 2
            let second = try hex4()
            guard (0xDC00...0xDFFF).contains(second) else {
                throw JQEngine.JQError.parse("代理对无效")
            }
            let combined = 0x10000 + ((first - 0xD800) << 10)
                + (second - 0xDC00)
            guard let scalar = UnicodeScalar(combined) else {
                throw JQEngine.JQError.parse("Unicode 码点无效")
            }
            return scalar
        }
        guard let scalar = UnicodeScalar(first) else {
            throw JQEngine.JQError.parse("Unicode 码点无效")
        }
        return scalar
    }
}

// MARK: - AST

/// as 绑定模式：$x / [$a, [$b]] / {$a, k: [$c]} / 备选 ?//。
indirect enum JQPattern {
    case variable(String)
    case array([JQPattern])
    case object([(String, JQPattern)])
    case alternative([JQPattern])
}

indirect enum JQExpr {
    case identity
    case literal(JQValue)
    case stringParts([(String, JQExpr?)])   // 文本段 + 插值表达式
    case field(String)                       // .name（作用于输入）
    case index(JQExpr)                       // .[expr]
    case iterate                             // .[]
    case slice(JQExpr?, JQExpr?)             // .[a:b]
    case recurse                             // ..
    case variable(String)
    case pipe(JQExpr, JQExpr)
    case comma(JQExpr, JQExpr)
    case postfix(JQExpr, JQExpr)             // base | .field 等（base 后缀）
    case arrayConstruct(JQExpr?)
    case objectConstruct([(JQExpr, JQExpr)]) // key 表达式 -> value
    case negate(JQExpr)
    case binary(String, JQExpr, JQExpr)      // + - * / % == != < <= > >= and or //
    case assign(String, JQExpr, JQExpr)      // = |= += -= *= /= %= //=
    case ifElse([(JQExpr, JQExpr)], JQExpr?)
    case tryCatch(JQExpr, JQExpr?)
    case optional(JQExpr)                    // expr?
    case bind(JQExpr, JQPattern, JQExpr)        // expr as $x | body
    case call(String, [JQExpr])              // 内置函数（参数为表达式）
    /// def name(params): body; rest。params 为 (名, 是否 $值参数)；
    /// 裸名参数是过滤器闭包（在调用点环境求值）。
    case define(String, [(String, Bool)], JQExpr, JQExpr)
    case reduce(JQExpr, JQPattern, JQExpr, JQExpr)
    case foreach(JQExpr, JQPattern, JQExpr, JQExpr, JQExpr?)
    case format(String)                      // @csv 等
    /// import "path" as $alias; rest（.json 路径为
    /// 数据导入，alias 绑定 JSON 值数组）。
    case importModule(String, String, JQExpr)
    /// include "path"; rest（库函数并入当前命名空间）。
    case includeModule(String, JQExpr)
}

// MARK: - 词法

private enum JQToken: Equatable {
    case dotField(String)        // .name
    case dot                     // .
    case dotDot                  // ..
    case ident(String)
    case format(String)          // @csv
    case variable(String)
    case number(Double)
    case stringParts([(String, String?)])
    // 上面元组不可 Equatable 自动合成，改用自定义比较
    case symbol(String)

    static func == (lhs: JQToken, rhs: JQToken) -> Bool {
        switch (lhs, rhs) {
        case (.dotField(let a), .dotField(let b)): return a == b
        case (.dot, .dot), (.dotDot, .dotDot): return true
        case (.ident(let a), .ident(let b)): return a == b
        case (.format(let a), .format(let b)): return a == b
        case (.variable(let a), .variable(let b)): return a == b
        case (.number(let a), .number(let b)): return a == b
        case (.symbol(let a), .symbol(let b)): return a == b
        case (.stringParts(let a), .stringParts(let b)):
            return a.count == b.count && zip(a, b).allSatisfy {
                $0.0 == $1.0 && $0.1 == $1.1
            }
        default: return false
        }
    }
}

private struct JQLexer {
    let chars: [Character]
    var index = 0

    init(_ text: String) { chars = Array(text) }

    mutating func tokenize() throws -> [JQToken] {
        var tokens: [JQToken] = []
        while true {
            skipWhitespaceAndComments()
            guard index < chars.count else { break }
            let ch = chars[index]
            switch ch {
            case ".":
                if peek(1) == "." {
                    tokens.append(.dotDot); index += 2
                } else if let next = peek(1), next.isLetter || next == "_" {
                    index += 1
                    tokens.append(.dotField(readIdent()))
                } else {
                    tokens.append(.dot); index += 1
                }
            case "$":
                index += 1
                if index < chars.count, chars[index] == "$" {
                    // $$ 特殊变量不支持
                    throw JQEngine.JQError.unsupported("$$ 变量")
                }
                let name = readIdent()
                guard !name.isEmpty else {
                    throw JQEngine.JQError.parse("$ 后缺变量名")
                }
                // $alias::f 命名空间函数调用（import 后）：
                // 词法合并为单个 ident "$alias::f"，求值按
                // 函数表 key "$alias::f/元数" 查找。
                if peek(0) == ":", peek(1) == ":",
                   let after = peek(2),
                   after.isLetter || after == "_" {
                    index += 2
                    let function = readIdent()
                    tokens.append(
                        .ident("$\(name)::\(function)"))
                } else {
                    tokens.append(.variable(name))
                }
            case "\"":
                tokens.append(.stringParts(try readStringParts()))
            case "@":
                index += 1
                let name = readIdent()
                guard !name.isEmpty else {
                    throw JQEngine.JQError.parse("@ 后缺格式名")
                }
                tokens.append(.format(name))
            default:
                if ch.isNumber
                    || (ch == "-" && (peek(1)?.isNumber ?? false)
                        && (tokens.last.map(isValueEnd) ?? false) == false) {
                    tokens.append(.number(try readNumber()))
                } else if ch.isLetter || ch == "_" {
                    tokens.append(.ident(readIdent()))
                } else {
                    tokens.append(.symbol(try readSymbol()))
                }
            }
        }
        return tokens
    }

    private func isValueEnd(_ token: JQToken) -> Bool {
        switch token {
        case .dotField, .dot, .dotDot, .variable, .number,
             .stringParts, .format:
            return true
        case .ident(let name):
            return ["true", "false", "null"].contains(name)
        case .symbol(let s):
            return [")", "]", "}", "?"].contains(s)
        }
    }

    private func peek(_ offset: Int) -> Character? {
        let i = index + offset
        return i < chars.count ? chars[i] : nil
    }

    private mutating func skipWhitespaceAndComments() {
        while index < chars.count {
            let ch = chars[index]
            if ch == " " || ch == "\n" || ch == "\r" || ch == "\t" {
                index += 1
            } else if ch == "#" {
                while index < chars.count, chars[index] != "\n" {
                    index += 1
                }
            } else {
                break
            }
        }
    }

    private mutating func readIdent() -> String {
        var name = ""
        while index < chars.count,
              chars[index].isLetter || chars[index].isNumber
                || chars[index] == "_" {
            name.append(chars[index])
            index += 1
        }
        return name
    }

    private mutating func readNumber() throws -> Double {
        let start = index
        if chars[index] == "-" { index += 1 }
        while index < chars.count,
              chars[index].isNumber || chars[index] == "."
                || chars[index] == "e" || chars[index] == "E"
                || ((chars[index] == "+" || chars[index] == "-")
                    && index > start
                    && (chars[index - 1] == "e"
                        || chars[index - 1] == "E")) {
            index += 1
        }
        let text = String(chars[start..<index])
        guard let value = Double(text) else {
            throw JQEngine.JQError.parse("数字无效：\(text)")
        }
        return value
    }

    private mutating func readSymbol() throws -> String {
        let three = String(chars[index..<min(index + 3, chars.count)])
        if three == "?//" { index += 3; return "?//" }
        let two = String(chars[index..<min(index + 2, chars.count)])
        if ["|=", "+=", "-=", "*=", "/=", "%=", "//=", "==",
            "!=", "<=", ">=", "//"].contains(two) {
            index += 2
            return two
        }
        let ch = chars[index]
        guard "|,;:()[]{}=<>+-*/%!?".contains(ch) else {
            throw JQEngine.JQError.parse("意外字符：\(ch)")
        }
        index += 1
        return String(ch)
    }

    /// 字符串字面量，拆为文本段与 \(...) 插值源码段。
    private mutating func readStringParts()
        throws -> [(String, String?)] {
        // chars[index] == "\""
        index += 1
        var parts: [(String, String?)] = []
        var text = ""
        while index < chars.count {
            let ch = chars[index]
            index += 1
            if ch == "\"" {
                parts.append((text, nil))
                return parts
            }
            if ch == "\\" {
                guard index < chars.count else { break }
                let esc = chars[index]
                if esc == "(" {
                    index += 1
                    let inner = try readInterpolation()
                    parts.append((text, inner))
                    text = ""
                    continue
                }
                index += 1
                switch esc {
                case "\"": text += "\""
                case "\\": text += "\\"
                case "/": text += "/"
                case "b": text += "\u{08}"
                case "f": text += "\u{0C}"
                case "n": text += "\n"
                case "r": text += "\r"
                case "t": text += "\t"
                case "u":
                    var parser = JSONValueParser(
                        text: "\"\\u" + String(
                            chars[index..<min(index + 4, chars.count)])
                            + "\"")
                    if case .string(let s) = try parser.parseValue(
                        depth: 0) {
                        text += s
                    }
                    index += 4
                default:
                    throw JQEngine.JQError.parse("字符串转义无效")
                }
            } else {
                text.append(ch)
            }
        }
        throw JQEngine.JQError.parse("字符串未闭合")
    }

    /// 读 \( ... ) 内部源码（括号配平、跳过字符串）。
    private mutating func readInterpolation() throws -> String {
        var depth = 1
        var inner = ""
        while index < chars.count {
            let ch = chars[index]
            if ch == "\"" {
                // 整段字符串原样带入（含其插值由子解析处理）
                inner.append(ch)
                index += 1
                while index < chars.count {
                    let c = chars[index]
                    inner.append(c)
                    index += 1
                    if c == "\\", index < chars.count {
                        inner.append(chars[index])
                        index += 1
                    } else if c == "\"" {
                        break
                    }
                }
                continue
            }
            index += 1
            if ch == "(" { depth += 1 }
            if ch == ")" {
                depth -= 1
                if depth == 0 { return inner }
            }
            inner.append(ch)
        }
        throw JQEngine.JQError.parse("字符串插值未闭合")
    }
}

// MARK: - 语法解析
//
// 优先级（低 -> 高）：
//   pipe |  <  comma ,  <  assign = |= += ...  <  // ?//
//   <  or  <  and  <  比较  <  + -  <  * / %  <  一元 -
//   <  后缀（.field / [..] / ?）
// jq 中逗号比管道结合更紧：`1,2 | .+1` 为 (1,2)|(.+1)。

private struct JQParser {
    var tokens: [JQToken]
    var pos = 0

    init(program: String) {
        // tokenize 在 parseProgram 中执行以抛错
        tokens = []
        self.program = program
    }
    let program: String

    mutating func parseProgram() throws -> JQExpr {
        var lexer = JQLexer(program)
        tokens = try lexer.tokenize()
        pos = 0
        let expr = try parsePipe()
        guard pos >= tokens.count else {
            throw JQEngine.JQError.parse(
                "表达式尾部有多余内容：\(tokens[pos])")
        }
        return expr
    }

    private var current: JQToken? {
        pos < tokens.count ? tokens[pos] : nil
    }

    private mutating func advance() -> JQToken? {
        defer { pos += 1 }
        return current
    }

    private mutating func expectSymbol(_ symbol: String) throws {
        guard current == .symbol(symbol) else {
            throw JQEngine.JQError.parse(
                "期望 \(symbol)，实际 \(String(describing: current))")
        }
        pos += 1
    }

    private mutating func matchSymbol(_ symbol: String) -> Bool {
        guard current == .symbol(symbol) else { return false }
        pos += 1
        return true
    }

    private mutating func matchIdent(_ name: String) -> Bool {
        guard current == .ident(name) else { return false }
        pos += 1
        return true
    }

    mutating func parsePipe() throws -> JQExpr {
        if current == .ident("def") {
            return try parseDefine()
        }
        // 模块指令（jq 只许出现在程序/库开头；本引擎
        // 在管道级一律接受，为超集，语义相同）。
        if current == .ident("import") {
            let directive = try parseImportDirective()
            let rest = try parsePipe()
            return .importModule(directive.path,
                                 directive.alias, rest)
        }
        if current == .ident("include") {
            let path = try parseIncludeDirective()
            let rest = try parsePipe()
            return .includeModule(path, rest)
        }
        if current == .ident("module") {
            try parseModuleDirective()
            return try parsePipe()
        }
        var left = try parseComma()
        // expr as $x | body
        if matchIdent("as") {
            let pattern = try parsePattern()
            try expectSymbol("|")
            let body = try parsePipe()
            return .bind(left, pattern, body)
        }
        if matchSymbol("|") {
            let right = try parsePipe()
            left = .pipe(left, right)
        }
        return left
    }

    /// def name: body; rest / def name($x; f): body; rest。
    /// body 以 ; 结束（parsePipe 不吃 ;）；rest 为其后管道级表达式。
    mutating func parseDefine() throws -> JQExpr {
        let header = try parseDefineHeader()
        let rest = try parsePipe()
        return .define(header.name, header.params,
                       header.body, rest)
    }

    /// def 头 + body + 结尾 ;（程序内 def 与库文件
    /// def 共用；库文件 def 后无 rest）。
    mutating func parseDefineHeader() throws
        -> (name: String, params: [(String, Bool)],
            body: JQExpr) {
        pos += 1  // def
        guard case .ident(let name)? = advance(),
              !name.hasPrefix("$") else {
            throw JQEngine.JQError.parse("def 后需函数名")
        }
        var params: [(String, Bool)] = []
        if matchSymbol("(") {
            while true {
                if case .variable(let param)? = current {
                    pos += 1
                    params.append((param, true))
                } else if case .ident(let param)? = current {
                    pos += 1
                    params.append((param, false))
                } else {
                    throw JQEngine.JQError.parse(
                        "def 参数应为 $变量 或过滤器名")
                }
                if matchSymbol(";") { continue }
                try expectSymbol(")")
                break
            }
        }
        try expectSymbol(":")
        let body = try parsePipe()
        try expectSymbol(";")
        return (name, params, body)
    }

    /// 模块路径字符串字面量（不许插值）。
    private mutating func parseModulePath(
        _ directive: String) throws -> String {
        guard case .stringParts(let parts)? = advance(),
              parts.count == 1, parts[0].1 == nil else {
            throw JQEngine.JQError.parse(
                "\(directive) 后需字符串路径")
        }
        return parts[0].0
    }

    /// 指令尾可选元数据对象 {search: ...}：内嵌库
    /// 无搜索路径概念，解析后忽略（与 jq 语法兼容）。
    private mutating func parseDirectiveMetadata() throws {
        if current == .symbol("{") {
            _ = try parseTerm()
        }
        try expectSymbol(";")
    }

    /// import "path" as $alias [{...}];
    mutating func parseImportDirective() throws
        -> (path: String, alias: String) {
        pos += 1  // import
        let path = try parseModulePath("import")
        guard matchIdent("as") else {
            throw JQEngine.JQError.parse("import 后缺 as")
        }
        guard case .variable(let alias)? = advance() else {
            throw JQEngine.JQError.parse(
                "import as 后需 $别名")
        }
        try parseDirectiveMetadata()
        return (path, alias)
    }

    /// include "path" [{...}];
    mutating func parseIncludeDirective() throws -> String {
        pos += 1  // include
        let path = try parseModulePath("include")
        try parseDirectiveMetadata()
        return path
    }

    /// module [{...}]; 元数据指令：接受并忽略。
    mutating func parseModuleDirective() throws {
        pos += 1  // module
        try parseDirectiveMetadata()
    }

    /// 解析内嵌库文件：只许 module/import/include/
    /// def 指令序列；含主表达式明确报错（jq：
    /// "library should only have function definitions,
    /// not a main expression"）。
    mutating func parseModuleFile() throws
        -> (imports: [(path: String, alias: String?)],
            defs: [(name: String,
                    params: [(String, Bool)],
                    body: JQExpr)]) {
        var lexer = JQLexer(program)
        tokens = try lexer.tokenize()
        pos = 0
        var imports: [(path: String, alias: String?)] = []
        var defs: [(name: String,
                    params: [(String, Bool)],
                    body: JQExpr)] = []
        while pos < tokens.count {
            switch current {
            case .ident("def"):
                defs.append(try parseDefineHeader())
            case .ident("import"):
                let directive = try parseImportDirective()
                imports.append((directive.path,
                                directive.alias))
            case .ident("include"):
                let path = try parseIncludeDirective()
                imports.append((path, nil))
            case .ident("module"):
                try parseModuleDirective()
            default:
                throw JQEngine.JQError.parse(
                    "jq 库只应包含 def/import/include，"
                    + "不应有主表达式")
            }
        }
        return (imports, defs)
    }

    /// reduce/foreach TERM as $x (init; update[; extract])。
    mutating func parseReduceForeach(
        foreach: Bool) throws -> JQExpr {
        let source = try parsePostfix()
        guard matchIdent("as") else {
            throw JQEngine.JQError.parse(
                "\(foreach ? "foreach" : "reduce") 后缺 as")
        }
        let name = try parsePattern()
        try expectSymbol("(")
        let initial = try parsePipe()
        try expectSymbol(";")
        let update = try parsePipe()
        var extract: JQExpr?
        if foreach, matchSymbol(";") {
            extract = try parsePipe()
        }
        try expectSymbol(")")
        return foreach
            ? .foreach(source, name, initial, update, extract)
            : .reduce(source, name, initial, update)
    }

    /// as 模式：$x / [模式, ...] / {$a, k: 模式, "k": 模式}，
    /// 顶层可 ?// 备选（前一模式匹配失败时试下一模式）。
    mutating func parsePattern() throws -> JQPattern {
        var alternatives = [try parseSinglePattern()]
        while matchSymbol("?//") {
            alternatives.append(try parseSinglePattern())
        }
        return alternatives.count == 1
            ? alternatives[0] : .alternative(alternatives)
    }

    mutating func parseSinglePattern() throws -> JQPattern {
        if case .variable(let name)? = current {
            pos += 1
            return .variable(name)
        }
        if matchSymbol("[") {
            var items: [JQPattern] = []
            if !matchSymbol("]") {
                while true {
                    items.append(try parsePattern())
                    if matchSymbol(",") { continue }
                    try expectSymbol("]")
                    break
                }
            }
            return .array(items)
        }
        if matchSymbol("{") {
            var entries: [(String, JQPattern)] = []
            if !matchSymbol("}") {
                while true {
                    if case .variable(let name)? = current {
                        pos += 1
                        entries.append((name, .variable(name)))
                    } else if case .ident(let key)? = current {
                        pos += 1
                        try expectSymbol(":")
                        entries.append((key, try parsePattern()))
                    } else if case .stringParts(let parts)? = current,
                              parts.count == 1, parts[0].1 == nil {
                        pos += 1
                        try expectSymbol(":")
                        entries.append((parts[0].0, try parsePattern()))
                    } else {
                        throw JQEngine.JQError.parse(
                            "对象模式应为 $变量 或 键: 模式")
                    }
                    if matchSymbol(",") { continue }
                    try expectSymbol("}")
                    break
                }
            }
            return .object(entries)
        }
        throw JQEngine.JQError.parse("as 后需 $变量或解构模式")
    }

    mutating func parseComma() throws -> JQExpr {
        var left = try parseAssign()
        if matchSymbol(",") {
            let right = try parseComma()
            left = .comma(left, right)
        }
        return left
    }

    mutating func parseAssign() throws -> JQExpr {
        let left = try parseAlternative()
        if let token = current, case .symbol(let op) = token,
           ["=", "|=", "+=", "-=", "*=", "/=", "%=", "//="]
               .contains(op) {
            pos += 1
            // RHS 吃到 // 级：.a = 1, .b = 2 的逗号是流分隔
            // 而非 RHS 的一部分；多输出 RHS 用括号 (.b, .c)。
            let right = try parseAlternative()
            return .assign(op, left, right)
        }
        return left
    }

    mutating func parseAlternative() throws -> JQExpr {
        var left = try parseOr()
        while current == .symbol("//") || current == .symbol("?//") {
            pos += 1
            let right = try parseOr()
            left = .binary("//", left, right)
        }
        return left
    }

    mutating func parseOr() throws -> JQExpr {
        var left = try parseAnd()
        while matchIdent("or") {
            left = .binary("or", left, try parseAnd())
        }
        return left
    }

    mutating func parseAnd() throws -> JQExpr {
        var left = try parseComparison()
        while matchIdent("and") {
            left = .binary("and", left, try parseComparison())
        }
        return left
    }

    mutating func parseComparison() throws -> JQExpr {
        var left = try parseAdditive()
        while let token = current, case .symbol(let op) = token,
              ["==", "!=", "<", "<=", ">", ">="].contains(op) {
            pos += 1
            left = .binary(op, left, try parseAdditive())
        }
        return left
    }

    mutating func parseAdditive() throws -> JQExpr {
        var left = try parseMultiplicative()
        while current == .symbol("+") || current == .symbol("-") {
            let op = current == .symbol("+") ? "+" : "-"
            pos += 1
            left = .binary(op, left, try parseMultiplicative())
        }
        return left
    }

    mutating func parseMultiplicative() throws -> JQExpr {
        var left = try parseUnary()
        while let token = current, case .symbol(let op) = token,
              ["*", "/", "%"].contains(op) {
            pos += 1
            left = .binary(op, left, try parseUnary())
        }
        return left
    }

    mutating func parseUnary() throws -> JQExpr {
        if matchSymbol("-") {
            return .negate(try parseUnary())
        }
        return try parsePostfix()
    }

    /// 后缀：term 后跟 .field / [expr] / [] / [a:b] / ?
    mutating func parsePostfix() throws -> JQExpr {
        var expr = try parseTerm()
        while true {
            if let token = current, case .dotField(let name) = token {
                pos += 1
                expr = .postfix(expr, .field(name))
            } else if current == .symbol("[") {
                pos += 1
                if matchSymbol("]") {
                    expr = .postfix(expr, .iterate)
                } else if matchSymbol(":") {
                    let upper: JQExpr? = current == .symbol("]")
                        ? nil : try parsePipe()
                    try expectSymbol("]")
                    expr = .postfix(expr, .slice(nil, upper))
                } else {
                    let inner = try parsePipe()
                    if matchSymbol(":") {
                        let upper: JQExpr? = current == .symbol("]")
                            ? nil : try parsePipe()
                        try expectSymbol("]")
                        expr = .postfix(expr, .slice(inner, upper))
                    } else {
                        try expectSymbol("]")
                        expr = .postfix(expr, .index(inner))
                    }
                }
            } else if current == .symbol("?") {
                pos += 1
                expr = .optional(expr)
            } else {
                break
            }
        }
        return expr
    }

    mutating func parseTerm() throws -> JQExpr {
        guard let token = advance() else {
            throw JQEngine.JQError.parse("表达式意外结束")
        }
        switch token {
        case .dot:
            return .identity
        case .dotDot:
            return .recurse
        case .dotField(let name):
            return .field(name)
        case .variable(let name):
            return .variable(name)
        case .format(let name):
            guard JQEvaluator.formatNames.contains(name) else {
                throw JQEngine.JQError.unsupported(
                    "格式化字符串 @\(name)")
            }
            // @sh "echo \(.a)"：插值逐个按格式渲染，字面段原样。
            if case .stringParts(let parts)? = current {
                pos += 1
                var converted: [(String, JQExpr?)] = []
                for (text, interpolation) in parts {
                    if let interpolation {
                        var sub = JQParser(program: interpolation)
                        converted.append((text, .pipe(
                            try sub.parseProgram(), .format(name))))
                    } else {
                        converted.append((text, nil))
                    }
                }
                return .stringParts(converted)
            }
            return .format(name)
        case .number(let value):
            return .literal(.number(value))
        case .stringParts(let parts):
            var converted: [(String, JQExpr?)] = []
            for (text, interpolation) in parts {
                if let interpolation {
                    var sub = JQParser(program: interpolation)
                    converted.append((text, try sub.parseProgram()))
                } else {
                    converted.append((text, nil))
                }
            }
            if converted.count == 1, converted[0].1 == nil {
                return .literal(.string(converted[0].0))
            }
            return .stringParts(converted)
        case .symbol("("):
            let expr = try parsePipe()
            try expectSymbol(")")
            return expr
        case .symbol("["):
            if matchSymbol("]") {
                return .arrayConstruct(nil)
            }
            let expr = try parsePipe()
            try expectSymbol("]")
            return .arrayConstruct(expr)
        case .symbol("{"):
            return try parseObjectConstruct()
        case .symbol("-"):
            return .negate(try parseUnary())
        case .ident(let name):
            switch name {
            case "null": return .literal(.null)
            case "true": return .literal(.bool(true))
            case "false": return .literal(.bool(false))
            case "if":
                return try parseIf()
            case "try":
                let body = try parsePostfix()
                if matchIdent("catch") {
                    return .tryCatch(body, try parsePostfix())
                }
                return .tryCatch(body, nil)
            case "reduce":
                return try parseReduceForeach(foreach: false)
            case "foreach":
                return try parseReduceForeach(foreach: true)
            case "import", "include", "module":
                // 指令只许在管道级（程序/库开头）出现，
                // 与 jq 一致；此处明确语法报错。
                throw JQEngine.JQError.parse(
                    "\(name) 指令只能出现在程序开头")
            case "modulemeta":
                return .call("modulemeta", [])
            default:
                // 函数调用：name / name(arg; arg)
                var args: [JQExpr] = []
                if matchSymbol("(") {
                    if !matchSymbol(")") {
                        while true {
                            args.append(try parsePipe())
                            if matchSymbol(";") { continue }
                            try expectSymbol(")")
                            break
                        }
                    }
                }
                return .call(name, args)
            }
        default:
            throw JQEngine.JQError.parse("意外 token：\(token)")
        }
    }

    mutating func parseIf() throws -> JQExpr {
        var branches: [(JQExpr, JQExpr)] = []
        let condition = try parsePipe()
        guard matchIdent("then") else {
            throw JQEngine.JQError.parse("if 后缺 then")
        }
        branches.append((condition, try parsePipe()))
        while matchIdent("elif") {
            let cond = try parsePipe()
            guard matchIdent("then") else {
                throw JQEngine.JQError.parse("elif 后缺 then")
            }
            branches.append((cond, try parsePipe()))
        }
        var elseExpr: JQExpr?
        if matchIdent("else") {
            elseExpr = try parsePipe()
        }
        guard matchIdent("end") else {
            throw JQEngine.JQError.parse("if 缺 end")
        }
        return .ifElse(branches, elseExpr)
    }

    mutating func parseObjectValue() throws -> JQExpr {
        var left = try parseAssign()
        if matchSymbol("|") {
            left = .pipe(left, try parseObjectValue())
        }
        return left
    }

    mutating func parseObjectConstruct() throws -> JQExpr {
        var pairs: [(JQExpr, JQExpr)] = []
        if matchSymbol("}") {
            return .objectConstruct(pairs)
        }
        while true {
            let keyExpr: JQExpr
            var shorthandField: String?
            if let token = current {
                switch token {
                case .ident(let name):
                    pos += 1
                    keyExpr = .literal(.string(name))
                    shorthandField = name
                case .dotField(let name):
                    pos += 1
                    keyExpr = .literal(.string(name))
                    shorthandField = name
                case .stringParts:
                    keyExpr = try parseTerm()
                case .symbol("("):
                    pos += 1
                    keyExpr = try parsePipe()
                    try expectSymbol(")")
                case .variable(let name):
                    pos += 1
                    keyExpr = .literal(.string(name))
                    // {$x} 简写：值即变量
                    pairs.append((keyExpr, .variable(name)))
                    if matchSymbol(",") { continue }
                    try expectSymbol("}")
                    return .objectConstruct(pairs)
                default:
                    throw JQEngine.JQError.parse(
                        "对象键无效：\(token)")
                }
            } else {
                throw JQEngine.JQError.parse("对象构造意外结束")
            }
            if matchSymbol(":") {
                // 值可带管道（{a: .b | .c}），但逗号分隔
                // 键值对，故用不吃逗号的管道解析。
                let value = try parseObjectValue()
                pairs.append((keyExpr, value))
            } else if let shorthandField {
                pairs.append((keyExpr, .field(shorthandField)))
            } else {
                throw JQEngine.JQError.parse("对象键后缺冒号")
            }
            if matchSymbol(",") { continue }
            try expectSymbol("}")
            return .objectConstruct(pairs)
        }
    }
}

// MARK: - 求值

final class JQContext {
    var steps = 0
    var callDepth = 0
    func tick() throws {
        steps += 1
        if steps > JQEngine.maxSteps {
            throw JQEngine.JQError.limitExceeded(
                "步数超过 \(JQEngine.maxSteps)")
        }
    }
}

/// def 函数定义（闭包）：捕获定义点的变量与函数表，
/// 使递归与词法作用域成立；过滤器参数同理以 0 元函数注入。
final class JQFunctionDef {
    let params: [(String, Bool)]
    let body: JQExpr
    let capturedVariables: [String: JQValue]
    var capturedFunctions: [String: JQFunctionDef]
    init(params: [(String, Bool)], body: JQExpr,
         capturedVariables: [String: JQValue],
         capturedFunctions: [String: JQFunctionDef]) {
        self.params = params
        self.body = body
        self.capturedVariables = capturedVariables
        self.capturedFunctions = capturedFunctions
    }
}

final class JQEvaluator {
    let context: JQContext
    /// 当前可见的 def 函数，key 为 "名/元数"（同名不同元数并存；
    /// import 的库函数 key 为 "$别名::名/元数"）。
    var functions: [String: JQFunctionDef] = [:]
    /// 内嵌模块源（path -> 源码），import/include 从中解析。
    let modules: [String: String]
    /// 已解析库的函数表缓存（key 为命中的模块源键，
    /// 表内 key 未加别名前缀，别名在合并时加）。
    private var moduleCache: [String: [String: JQFunctionDef]]
        = [:]
    /// 正在解析的库链（循环导入检测）。
    private var resolving: [String] = []

    init(context: JQContext,
         modules: [String: String] = [:]) {
        self.context = context
        self.modules = modules
    }

    // MARK: 模块解析

    /// 模块源查找：精确键、去 ./ 前缀、补/去 .jq
    /// 后缀依次尝试（jq 的文件搜索简化为内嵌键
    /// 匹配）；返回命中的键与源码。
    func moduleSource(for path: String)
        -> (key: String, source: String)? {
        var candidates = [path]
        if path.hasPrefix("./") {
            candidates.append(String(path.dropFirst(2)))
        }
        let stripped = candidates.last ?? path
        if stripped.hasSuffix(".jq") {
            candidates.append(String(stripped.dropLast(3)))
        } else if !stripped.hasSuffix(".json") {
            candidates.append(stripped + ".jq")
        }
        for candidate in candidates {
            if let source = modules[candidate] {
                return (candidate, source)
            }
        }
        return nil
    }

    private func moduleNotFound(_ path: String)
        -> JQEngine.JQError {
        .runtime("jq 模块未找到：\(path)"
            + "（无文件系统模块源；请在配置中添加 "
            + "[JQ Library \(path)] 段定义该库）")
    }

    /// 数据导入（.json 路径）：$alias 绑定为库内
    /// 全部 JSON 值组成的数组（与 jq 一致）。
    func importData(path: String) throws -> JQValue {
        guard let found = moduleSource(for: path) else {
            throw moduleNotFound(path)
        }
        guard found.source.count
                <= JQEngine.maxModuleLength else {
            throw JQEngine.JQError.limitExceeded(
                "jq 数据模块 \(path) 超过 "
                + "\(JQEngine.maxModuleLength) 字符")
        }
        var parser = JSONValueParser(text: found.source)
        var values: [JQValue] = []
        parser.skipWhitespace()
        while !parser.atEnd {
            values.append(try parser.parseValue(depth: 0))
            parser.skipWhitespace()
            if values.count > JQEngine.maxOutputs {
                throw JQEngine.JQError.limitExceeded(
                    "jq 数据模块 \(path) 值过多")
            }
        }
        return .array(values)
    }

    /// 解析一个库为函数表（未加别名前缀）：库内
    /// import 以 $别名:: 前缀、include 并入、数据
    /// 导入绑定为库 def 的捕获变量；库自身 def
    /// 互相可见（含前向引用与递归，超集于 jq 的
    /// 先定义后用）。循环/超深/缺库明确报错。
    func resolveModule(path: String) throws
        -> [String: JQFunctionDef] {
        guard let found = moduleSource(for: path) else {
            throw moduleNotFound(path)
        }
        if let cached = moduleCache[found.key] {
            return cached
        }
        if resolving.contains(found.key) {
            throw JQEngine.JQError.runtime(
                "jq 模块循环导入："
                + (resolving + [found.key])
                    .joined(separator: " -> "))
        }
        guard resolving.count < JQEngine.maxModuleDepth else {
            throw JQEngine.JQError.limitExceeded(
                "jq 模块导入深度超过 "
                + "\(JQEngine.maxModuleDepth)")
        }
        guard found.source.count
                <= JQEngine.maxModuleLength else {
            throw JQEngine.JQError.limitExceeded(
                "jq 库 \(path) 超过 "
                + "\(JQEngine.maxModuleLength) 字符")
        }
        resolving.append(found.key)
        defer { resolving.removeLast() }
        var parser = JQParser(program: found.source)
        let file = try parser.parseModuleFile()
        // exported 为对外可见表（仅自身 def，库内
        // include 不再导出，与 jq 一致）；visible
        // 另含库内 include 与 import 的
        // $别名:: 前缀键，只供库内 def 词法环境，
        // 不随 include/import 泄漏到导入方（与 jq
        // 命名空间隔离一致）。
        var exported: [String: JQFunctionDef] = [:]
        var visible: [String: JQFunctionDef] = [:]
        var dataVariables: [String: JQValue] = [:]
        for directive in file.imports {
            if let alias = directive.alias {
                if directive.path.hasSuffix(".json") {
                    dataVariables[alias] = try importData(
                        path: directive.path)
                } else {
                    let sub = try resolveModule(
                        path: directive.path)
                    for (key, definition) in sub {
                        visible["$\(alias)::\(key)"]
                            = definition
                    }
                }
            } else {
                // 库内 include：只进本库词法环境 visible，
                // 不进 exported——jq 实测被 include 的
                // 函数不向导入方再导出（冲突面最小化：
                // 两个库各 include 不同版本同名函数时
                // 互不污染）。程序层 include 仍并入
                // 程序命名空间（eval 的 includeModule）。
                let sub = try resolveModule(
                    path: directive.path)
                for (key, definition) in sub {
                    visible[key] = definition
                }
            }
        }
        var own: [JQFunctionDef] = []
        for definition in file.defs {
            let function = JQFunctionDef(
                params: definition.params,
                body: definition.body,
                capturedVariables: dataVariables,
                capturedFunctions: [:])
            own.append(function)
            let key = "\(definition.name)/"
                + "\(definition.params.count)"
            exported[key] = function
            visible[key] = function
        }
        // 库内 def 的词法环境 = visible（含其
        // import/include），不捕获导入方变量/函数。
        for function in own {
            function.capturedFunctions = visible
        }
        moduleCache[found.key] = exported
        return exported
    }

    /// 校验用：递归解析表达式中全部 import/include
    /// （含 def 体与参数内的指令），缺库/循环在此抛错。
    func resolveImports(in expr: JQExpr) throws {
        switch expr {
        case .importModule(let path, _, let rest):
            if path.hasSuffix(".json") {
                _ = try importData(path: path)
            } else {
                _ = try resolveModule(path: path)
            }
            try resolveImports(in: rest)
        case .includeModule(let path, let rest):
            _ = try resolveModule(path: path)
            try resolveImports(in: rest)
        case .pipe(let a, let b), .comma(let a, let b),
             .postfix(let a, let b):
            try resolveImports(in: a)
            try resolveImports(in: b)
        case .binary(_, let a, let b),
             .assign(_, let a, let b):
            try resolveImports(in: a)
            try resolveImports(in: b)
        case .index(let a), .negate(let a),
             .optional(let a):
            try resolveImports(in: a)
        case .slice(let a, let b):
            if let a { try resolveImports(in: a) }
            if let b { try resolveImports(in: b) }
        case .arrayConstruct(let inner):
            if let inner { try resolveImports(in: inner) }
        case .objectConstruct(let pairs):
            for (key, value) in pairs {
                try resolveImports(in: key)
                try resolveImports(in: value)
            }
        case .stringParts(let parts):
            for (_, interpolation) in parts {
                if let interpolation {
                    try resolveImports(in: interpolation)
                }
            }
        case .ifElse(let branches, let elseExpr):
            for (condition, body) in branches {
                try resolveImports(in: condition)
                try resolveImports(in: body)
            }
            if let elseExpr {
                try resolveImports(in: elseExpr)
            }
        case .tryCatch(let body, let handler):
            try resolveImports(in: body)
            if let handler { try resolveImports(in: handler) }
        case .bind(let source, _, let body):
            try resolveImports(in: source)
            try resolveImports(in: body)
        case .call(_, let args):
            for arg in args { try resolveImports(in: arg) }
        case .define(_, _, let body, let rest):
            try resolveImports(in: body)
            try resolveImports(in: rest)
        case .reduce(let source, _, let initial, let update):
            try resolveImports(in: source)
            try resolveImports(in: initial)
            try resolveImports(in: update)
        case .foreach(let source, _, let initial,
                      let update, let extract):
            try resolveImports(in: source)
            try resolveImports(in: initial)
            try resolveImports(in: update)
            if let extract { try resolveImports(in: extract) }
        case .identity, .literal, .field, .iterate,
             .recurse, .variable, .format:
            break
        }
    }

    /// 把值按 as 模式绑定进变量表。数组模式要求数组（缺位为
    /// null）、对象模式要求对象（缺键为 null），类型不符抛
    /// runtime 错误；?// 备选逐个尝试、全部失败抛最后一个。
    func bindPattern(_ pattern: JQPattern, value: JQValue,
                     into variables: inout [String: JQValue]) throws {
        switch pattern {
        case .variable(let name):
            variables[name] = value
        case .array(let items):
            guard case .array(let elements) = value else {
                throw JQEngine.JQError.runtime(
                    "无法用数组模式解构 \(value.typeName)")
            }
            for (i, item) in items.enumerated() {
                try bindPattern(
                    item,
                    value: i < elements.count ? elements[i] : .null,
                    into: &variables)
            }
        case .object(let entries):
            guard case .object(let pairs) = value else {
                throw JQEngine.JQError.runtime(
                    "无法用对象模式解构 \(value.typeName)")
            }
            for (key, sub) in entries {
                let found = pairs.first { $0.0 == key }?.1 ?? .null
                try bindPattern(sub, value: found, into: &variables)
            }
        case .alternative(let options):
            var lastError: Error?
            for option in options {
                var trial = variables
                do {
                    try bindPattern(option, value: value, into: &trial)
                    variables = trial
                    return
                } catch {
                    lastError = error
                }
            }
            if let lastError { throw lastError }
        }
    }

    func eval(_ expr: JQExpr, input: JQValue,
              variables: [String: JQValue]) throws -> [JQValue] {
        try context.tick()
        switch expr {
        case .identity:
            return [input]
        case .literal(let value):
            return [value]
        case .stringParts(let parts):
            // 插值多输出时笛卡尔积（上限保护）
            var results = [""]
            for (text, interpolation) in parts {
                if let interpolation {
                    let values = try eval(
                        interpolation, input: input,
                        variables: variables)
                    var next: [String] = []
                    for prefix in results {
                        for value in values {
                            next.append(prefix + text
                                + Self.interpolateText(value))
                            if next.count > JQEngine.maxOutputs {
                                throw JQEngine.JQError.limitExceeded(
                                    "插值输出过多")
                            }
                        }
                    }
                    results = next
                } else {
                    results = results.map { $0 + text }
                }
            }
            return results.map { .string($0) }
        case .field(let name):
            switch input {
            case .null: return [.null]
            case .object: return [input.field(name)]
            default:
                throw JQEngine.JQError.runtime(
                    "不能用 .\(name) 索引 \(input.typeName)")
            }
        case .index(let keyExpr):
            var outputs: [JQValue] = []
            for key in try eval(keyExpr, input: input,
                                variables: variables) {
                outputs.append(try Self.index(input, key: key))
            }
            return outputs
        case .iterate:
            switch input {
            case .array(let items): return items
            case .object(let pairs): return pairs.map(\.1)
            default:
                throw JQEngine.JQError.runtime(
                    "不能迭代 \(input.typeName)")
            }
        case .slice(let lowerExpr, let upperExpr):
            let lower = try lowerExpr.map {
                try eval($0, input: input, variables: variables).first
            } ?? nil
            let upper = try upperExpr.map {
                try eval($0, input: input, variables: variables).first
            } ?? nil
            return [try Self.slice(input, lower: lower, upper: upper)]
        case .recurse:
            return Self.recurseValues(input)
        case .variable(let name):
            if let value = variables[name] {
                return [value]
            }
            // jq 内置变量：$__loc__ / $ENV（空对象，
            // 不泄漏进程环境）。用户绑定同名优先。
            switch name {
            case "__loc__":
                return [.object([
                    ("file", .string("<top-level>")),
                    ("line", .number(1)),
                ])]
            case "ENV":
                return [.object([])]
            default:
                throw JQEngine.JQError.runtime(
                    "变量 $\(name) 未绑定")
            }
        case .pipe(let left, let right):
            var outputs: [JQValue] = []
            for value in try eval(left, input: input,
                                  variables: variables) {
                outputs += try eval(right, input: value,
                                    variables: variables)
                if outputs.count > JQEngine.maxOutputs {
                    throw JQEngine.JQError.limitExceeded("输出过多")
                }
            }
            return outputs
        case .comma(let left, let right):
            return try eval(left, input: input, variables: variables)
                + eval(right, input: input, variables: variables)
        case .postfix(let base, let suffix):
            var outputs: [JQValue] = []
            for value in try eval(base, input: input,
                                  variables: variables) {
                outputs += try eval(suffix, input: value,
                                    variables: variables)
            }
            return outputs
        case .arrayConstruct(let inner):
            guard let inner else { return [.array([])] }
            return [.array(try eval(inner, input: input,
                                    variables: variables))]
        case .objectConstruct(let pairs):
            var results: [[(String, JQValue)]] = [[]]
            for (keyExpr, valueExpr) in pairs {
                let keys = try eval(keyExpr, input: input,
                                    variables: variables)
                let values = try eval(valueExpr, input: input,
                                      variables: variables)
                var next: [[(String, JQValue)]] = []
                for existing in results {
                    for key in keys {
                        guard case .string(let keyText) = key else {
                            throw JQEngine.JQError.runtime(
                                "对象键须为字符串")
                        }
                        for value in values {
                            var copy = existing
                            if let i = copy.firstIndex(
                                where: { $0.0 == keyText }) {
                                copy[i].1 = value
                            } else {
                                copy.append((keyText, value))
                            }
                            next.append(copy)
                            if next.count > JQEngine.maxOutputs {
                                throw JQEngine.JQError.limitExceeded(
                                    "对象构造输出过多")
                            }
                        }
                    }
                }
                results = next
            }
            return results.map { .object($0) }
        case .negate(let inner):
            return try eval(inner, input: input,
                            variables: variables).map { value in
                guard case .number(let n) = value else {
                    throw JQEngine.JQError.runtime(
                        "不能对 \(value.typeName) 取负")
                }
                return .number(-n)
            }
        case .binary(let op, let left, let right):
            return try evalBinary(op, left: left, right: right,
                                  input: input, variables: variables)
        case .assign(let op, let left, let right):
            return try evalAssign(op, left: left, right: right,
                                  input: input, variables: variables)
        case .ifElse(let branches, let elseExpr):
            for (condition, body) in branches {
                let values = try eval(condition, input: input,
                                      variables: variables)
                // jq：条件多输出时逐个分支（简化：任一为真
                // 即走该分支，与单输出常见情形一致）
                if values.contains(where: { $0.isTruthy }) {
                    return try eval(body, input: input,
                                    variables: variables)
                }
            }
            if let elseExpr {
                return try eval(elseExpr, input: input,
                                variables: variables)
            }
            return [input]
        case .tryCatch(let body, let handler):
            do {
                return try eval(body, input: input,
                                variables: variables)
            } catch let error as JQEngine.JQError {
                if case .limitExceeded = error { throw error }
                if let handler {
                    return try eval(handler,
                                    input: .string(error.message),
                                    variables: variables)
                }
                return []
            }
        case .optional(let inner):
            do {
                return try eval(inner, input: input,
                                variables: variables)
            } catch let error as JQEngine.JQError {
                if case .limitExceeded = error { throw error }
                return []
            }
        case .bind(let source, let name, let body):
            var outputs: [JQValue] = []
            for value in try eval(source, input: input,
                                  variables: variables) {
                var bound = variables
                try bindPattern(name, value: value, into: &bound)
                outputs += try eval(body, input: input,
                                    variables: bound)
            }
            return outputs
        case .call(let name, let args):
            return try evalCall(name, args: args, input: input,
                                variables: variables)
        case .define(let name, let params, let body, let rest):
            let key = "\(name)/\(params.count)"
            let definition = JQFunctionDef(
                params: params, body: body,
                capturedVariables: variables,
                capturedFunctions: functions)
            // 自引用进捕获表，递归成立；rest 期间同名覆盖，
            // 退出恢复外层定义（词法作用域）。
            definition.capturedFunctions[key] = definition
            let previous = functions[key]
            functions[key] = definition
            defer { functions[key] = previous }
            return try eval(rest, input: input,
                            variables: variables)
        case .importModule(let path, let alias, let rest):
            if path.hasSuffix(".json") {
                var bound = variables
                bound[alias] = try importData(path: path)
                return try eval(rest, input: input,
                                variables: bound)
            }
            let table = try resolveModule(path: path)
            let saved = functions
            for (key, definition) in table {
                functions["$\(alias)::\(key)"] = definition
            }
            defer { functions = saved }
            return try eval(rest, input: input,
                            variables: variables)
        case .includeModule(let path, let rest):
            let table = try resolveModule(path: path)
            let saved = functions
            for (key, definition) in table {
                functions[key] = definition
            }
            defer { functions = saved }
            return try eval(rest, input: input,
                            variables: variables)
        case .reduce(let source, let name, let initial, let update):
            // jq 语义（实测 1.7）：init 多输出逐个成状态；
            // update 多输出取最后一个，空输出状态变 null。
            var states = try eval(initial, input: input,
                                  variables: variables)
            for item in try eval(source, input: input,
                                 variables: variables) {
                var next: [JQValue] = []
                for state in states {
                    var bound = variables
                    try bindPattern(name, value: item, into: &bound)
                    let outputs = try eval(
                        update, input: state, variables: bound)
                    next.append(outputs.last ?? .null)
                }
                states = next
                if states.count > JQEngine.maxOutputs {
                    throw JQEngine.JQError.limitExceeded(
                        "reduce 状态过多")
                }
            }
            return states
        case .foreach(let source, let name, let initial,
                      let update, let extract):
            // update 多输出逐个分支成状态，每步对每个状态
            // 输出 extract（缺省为状态本身）。
            var states = try eval(initial, input: input,
                                  variables: variables)
            var outputs: [JQValue] = []
            for item in try eval(source, input: input,
                                 variables: variables) {
                var next: [JQValue] = []
                for state in states {
                    var bound = variables
                    try bindPattern(name, value: item, into: &bound)
                    next += try eval(update, input: state,
                                     variables: bound)
                }
                states = next
                if states.count > JQEngine.maxOutputs {
                    throw JQEngine.JQError.limitExceeded(
                        "foreach 状态过多")
                }
                for state in states {
                    if let extract {
                        // extract 可见本轮 $x（jq 语义实测）。
                        var bound = variables
                        try bindPattern(name, value: item,
                                        into: &bound)
                        outputs += try eval(
                            extract, input: state,
                            variables: bound)
                    } else {
                        outputs.append(state)
                    }
                }
                if outputs.count > JQEngine.maxOutputs {
                    throw JQEngine.JQError.limitExceeded(
                        "foreach 输出过多")
                }
            }
            return outputs
        case .format(let name):
            return [.string(try Self.formatValue(name, input))]
        }
    }

    /// 调用 def 函数：$值参数在调用点求值（多输出笛卡尔积），
    /// 裸名参数为过滤器闭包（捕获调用点变量/函数表）。
    func invoke(_ definition: JQFunctionDef, args: [JQExpr],
                input: JQValue,
                variables: [String: JQValue]) throws -> [JQValue] {
        context.callDepth += 1
        defer { context.callDepth -= 1 }
        guard context.callDepth <= 512 else {
            throw JQEngine.JQError.limitExceeded(
                "def 调用深度超过 512（疑似无限递归）")
        }
        var combinations: [[String: JQValue]] = [[:]]
        var closures: [String: JQFunctionDef] = [:]
        for (index, param) in definition.params.enumerated() {
            if param.1 {
                let values = try eval(args[index], input: input,
                                      variables: variables)
                var next: [[String: JQValue]] = []
                for combo in combinations {
                    for value in values {
                        var copy = combo
                        copy[param.0] = value
                        next.append(copy)
                    }
                }
                combinations = next
                if combinations.count > JQEngine.maxOutputs {
                    throw JQEngine.JQError.limitExceeded(
                        "def 参数组合过多")
                }
            } else {
                closures["\(param.0)/0"] = JQFunctionDef(
                    params: [], body: args[index],
                    capturedVariables: variables,
                    capturedFunctions: functions)
            }
        }
        var outputs: [JQValue] = []
        for combo in combinations {
            var bound = definition.capturedVariables
            for (key, value) in combo { bound[key] = value }
            let saved = functions
            functions = definition.capturedFunctions
            for (key, closure) in closures {
                functions[key] = closure
            }
            defer { functions = saved }
            outputs += try eval(definition.body, input: input,
                                variables: bound)
        }
        return outputs
    }

    static func interpolateText(_ value: JQValue) -> String {
        switch value {
        case .string(let s): return s
        default: return value.jsonText
        }
    }

    static func index(_ input: JQValue, key: JQValue) throws -> JQValue {
        switch (input, key) {
        case (.null, .string), (.null, .number):
            return .null
        case (.object, .string(let name)):
            return input.field(name)
        case (.array(let items), .number(let n)):
            guard var i = JQEngine.safeInt(n) else { return .null }
            if i < 0 { i += items.count }
            guard i >= 0, i < items.count else { return .null }
            return items[i]
        default:
            throw JQEngine.JQError.runtime(
                "不能用 \(key.typeName) 索引 \(input.typeName)")
        }
    }

    static func slice(_ input: JQValue, lower: JQValue?,
                      upper: JQValue?) throws -> JQValue {
        func bound(_ value: JQValue?, count: Int,
                   defaultValue: Int) -> Int {
            guard let value, case .number(let n) = value else {
                return defaultValue
            }
            // 负下标从尾部算；大数钳制到边界不崩溃。
            if n < 0 {
                return JQEngine.clampedInt(
                    n + Double(count), lower: 0, upper: count)
            }
            return JQEngine.clampedInt(n, lower: 0, upper: count)
        }
        switch input {
        case .array(let items):
            let lo = bound(lower, count: items.count, defaultValue: 0)
            let hi = bound(upper, count: items.count,
                           defaultValue: items.count)
            guard lo <= hi else { return .array([]) }
            return .array(Array(items[lo..<hi]))
        case .string(let s):
            let chars = Array(s)
            let lo = bound(lower, count: chars.count, defaultValue: 0)
            let hi = bound(upper, count: chars.count,
                           defaultValue: chars.count)
            guard lo <= hi else { return .string("") }
            return .string(String(chars[lo..<hi]))
        case .null:
            return .null
        default:
            throw JQEngine.JQError.runtime(
                "不能切片 \(input.typeName)")
        }
    }

    static func recurseValues(_ value: JQValue) -> [JQValue] {
        var out = [value]
        switch value {
        case .array(let items):
            for item in items { out += recurseValues(item) }
        case .object(let pairs):
            for pair in pairs { out += recurseValues(pair.1) }
        default:
            break
        }
        return out
    }

    // MARK: 二元运算

    func evalBinary(_ op: String, left: JQExpr, right: JQExpr,
                    input: JQValue,
                    variables: [String: JQValue]) throws -> [JQValue] {
        if op == "//" {
            let leftValues = try eval(left, input: input,
                                      variables: variables)
                .filter { $0.isTruthy }
            if !leftValues.isEmpty { return leftValues }
            return try eval(right, input: input, variables: variables)
        }
        if op == "and" || op == "or" {
            var outputs: [JQValue] = []
            for a in try eval(left, input: input, variables: variables) {
                for b in try eval(right, input: input,
                                  variables: variables) {
                    outputs.append(.bool(op == "and"
                        ? a.isTruthy && b.isTruthy
                        : a.isTruthy || b.isTruthy))
                }
            }
            return outputs
        }
        var outputs: [JQValue] = []
        for a in try eval(left, input: input, variables: variables) {
            for b in try eval(right, input: input,
                              variables: variables) {
                outputs.append(try Self.applyBinary(op, a, b))
            }
        }
        return outputs
    }

    static func applyBinary(_ op: String, _ a: JQValue,
                            _ b: JQValue) throws -> JQValue {
        switch op {
        case "==": return .bool(a == b)
        case "!=": return .bool(a != b)
        case "<": return .bool(a.compare(to: b) < 0)
        case "<=": return .bool(a.compare(to: b) <= 0)
        case ">": return .bool(a.compare(to: b) > 0)
        case ">=": return .bool(a.compare(to: b) >= 0)
        case "+":
            switch (a, b) {
            case (.null, _): return b
            case (_, .null): return a
            case (.number(let x), .number(let y)):
                return .number(x + y)
            case (.string(let x), .string(let y)):
                return .string(x + y)
            case (.array(let x), .array(let y)):
                return .array(x + y)
            case (.object(let x), .object(let y)):
                var merged = x
                for pair in y {
                    if let i = merged.firstIndex(
                        where: { $0.0 == pair.0 }) {
                        merged[i].1 = pair.1
                    } else {
                        merged.append(pair)
                    }
                }
                return .object(merged)
            default:
                throw JQEngine.JQError.runtime(
                    "\(a.typeName) 与 \(b.typeName) 不能相加")
            }
        case "-":
            switch (a, b) {
            case (.number(let x), .number(let y)):
                return .number(x - y)
            case (.array(let x), .array(let y)):
                return .array(x.filter { !y.contains($0) })
            default:
                throw JQEngine.JQError.runtime(
                    "\(a.typeName) 与 \(b.typeName) 不能相减")
            }
        case "*":
            switch (a, b) {
            case (.number(let x), .number(let y)):
                return .number(x * y)
            case (.string(let s), .number(let n)),
                 (.number(let n), .string(let s)):
                guard let count = JQEngine.safeInt(n),
                      count >= 0, count <= 100_000,
                      s.count * max(count, 1) <= 4_000_000 else {
                    throw JQEngine.JQError.runtime("字符串重复次数无效")
                }
                return count == 0 ? .null
                    : .string(String(repeating: s, count: count))
            case (.object, .object):
                return recursiveMerge(a, b)
            default:
                throw JQEngine.JQError.runtime(
                    "\(a.typeName) 与 \(b.typeName) 不能相乘")
            }
        case "/":
            switch (a, b) {
            case (.number(let x), .number(let y)):
                guard y != 0 else {
                    throw JQEngine.JQError.runtime("除以零")
                }
                return .number(x / y)
            case (.string(let s), .string(let sep)):
                if sep.isEmpty {
                    return .array(s.map { .string(String($0)) })
                }
                return .array(s.components(separatedBy: sep)
                    .map { .string($0) })
            default:
                throw JQEngine.JQError.runtime(
                    "\(a.typeName) 与 \(b.typeName) 不能相除")
            }
        case "%":
            guard case .number(let x) = a,
                  case .number(let y) = b,
                  let xi = JQEngine.safeInt(x),
                  let yi = JQEngine.safeInt(y), yi != 0 else {
                throw JQEngine.JQError.runtime("取模需非零数字")
            }
            // Int.min % -1 在 Swift 陷阱，jq 结果为 0。
            if xi == Int.min && yi == -1 { return .number(0) }
            return .number(Double(xi % yi))
        default:
            throw JQEngine.JQError.unsupported("运算符 \(op)")
        }
    }

    static func recursiveMerge(_ a: JQValue, _ b: JQValue) -> JQValue {
        guard case .object(let x) = a, case .object(let y) = b else {
            return b
        }
        var merged = x
        for pair in y {
            if let i = merged.firstIndex(where: { $0.0 == pair.0 }) {
                merged[i].1 = recursiveMerge(merged[i].1, pair.1)
            } else {
                merged.append(pair)
            }
        }
        return .object(merged)
    }

    // MARK: 赋值

    /// 从路径表达式提取路径组件；非路径返回 nil。
    /// 组件为 .string 键 / .number 下标 / .null 表示 [] 全体。
    func pathComponents(_ expr: JQExpr, input: JQValue,
                        variables: [String: JQValue])
        throws -> [JQValue]? {
        switch expr {
        case .identity:
            return []
        case .field(let name):
            return [.string(name)]
        case .iterate:
            return [.null]
        case .index(let keyExpr):
            let keys = try eval(keyExpr, input: input,
                                variables: variables)
            guard keys.count == 1 else { return nil }
            return [keys[0]]
        case .postfix(let base, let suffix):
            guard let basePath = try pathComponents(
                base, input: input, variables: variables),
                  let suffixPath = try pathComponents(
                    suffix, input: input, variables: variables)
            else { return nil }
            return basePath + suffixPath
        case .pipe(let left, let right):
            guard let leftPath = try pathComponents(
                left, input: input, variables: variables),
                  let rightPath = try pathComponents(
                    right, input: input, variables: variables)
            else { return nil }
            return leftPath + rightPath
        case .optional(let inner):
            return try pathComponents(inner, input: input,
                                      variables: variables)
        default:
            return nil
        }
    }

    func evalAssign(_ op: String, left: JQExpr, right: JQExpr,
                    input: JQValue,
                    variables: [String: JQValue]) throws -> [JQValue] {
        guard let path = try pathComponents(
            left, input: input, variables: variables) else {
            throw JQEngine.JQError.runtime("赋值左侧不是路径表达式")
        }
        switch op {
        case "=":
            var outputs: [JQValue] = []
            for value in try eval(right, input: input,
                                  variables: variables) {
                outputs.append(try Self.setPath(
                    input, path: path, value: value))
            }
            return outputs
        case "|=":
            return [try updatePath(input, path: path) { old in
                let values = try eval(right, input: old,
                                      variables: variables)
                return values.first   // nil 表示删除该路径
            }]
        case "+=", "-=", "*=", "/=", "%=", "//=":
            let binaryOp = String(op.dropLast())
            return [try updatePath(input, path: path) { old in
                let values = try eval(right, input: input,
                                      variables: variables)
                guard let value = values.first else { return old }
                if binaryOp == "//" {
                    return old.isTruthy ? old : value
                }
                return try Self.applyBinary(binaryOp, old, value)
            }]
        default:
            throw JQEngine.JQError.unsupported("赋值 \(op)")
        }
    }

    /// 沿路径更新：transform 返回 nil 删除该节点。
    /// 路径含 [] 时对每个元素应用。
    func updatePath(_ value: JQValue, path: [JQValue],
                    transform: (JQValue) throws -> JQValue?)
        throws -> JQValue {
        guard let head = path.first else {
            return try transform(value) ?? .null
        }
        let rest = Array(path.dropFirst())
        switch head {
        case .null:
            // [] 全体
            switch value {
            case .array(let items):
                var out: [JQValue] = []
                for item in items {
                    if rest.isEmpty {
                        if let updated = try transform(item) {
                            out.append(updated)
                        }
                    } else {
                        out.append(try updatePath(
                            item, path: rest, transform: transform))
                    }
                }
                return .array(out)
            case .object(let pairs):
                var out: [(String, JQValue)] = []
                for pair in pairs {
                    if rest.isEmpty {
                        if let updated = try transform(pair.1) {
                            out.append((pair.0, updated))
                        }
                    } else {
                        out.append((pair.0, try updatePath(
                            pair.1, path: rest, transform: transform)))
                    }
                }
                return .object(out)
            default:
                throw JQEngine.JQError.runtime(
                    "不能对 \(value.typeName) 用 [] 更新")
            }
        case .string(let key):
            var pairs: [(String, JQValue)]
            switch value {
            case .object(let existing): pairs = existing
            case .null: pairs = []
            default:
                throw JQEngine.JQError.runtime(
                    "不能在 \(value.typeName) 上设置键 \(key)")
            }
            let existing = pairs.first(where: { $0.0 == key })?.1
                ?? .null
            let updated: JQValue?
            if rest.isEmpty {
                updated = try transform(existing)
            } else {
                updated = try updatePath(existing, path: rest,
                                         transform: transform)
            }
            if let updated {
                if let i = pairs.firstIndex(where: { $0.0 == key }) {
                    pairs[i].1 = updated
                } else {
                    pairs.append((key, updated))
                }
            } else {
                pairs.removeAll { $0.0 == key }
            }
            return .object(pairs)
        case .number(let n):
            var items: [JQValue]
            switch value {
            case .array(let existing): items = existing
            case .null: items = []
            default:
                throw JQEngine.JQError.runtime(
                    "不能在 \(value.typeName) 上设置下标")
            }
            guard var i = JQEngine.safeInt(n) else {
                throw JQEngine.JQError.runtime("下标越界")
            }
            if i < 0 { i += items.count }
            // 上限防 setpath(.[100000000]) 填 null 爆内存。
            guard i >= 0, i <= 100_000 else {
                throw JQEngine.JQError.runtime("下标越界")
            }
            while items.count <= i { items.append(.null) }
            if rest.isEmpty {
                if let updated = try transform(items[i]) {
                    items[i] = updated
                } else {
                    items.remove(at: i)
                }
            } else {
                items[i] = try updatePath(items[i], path: rest,
                                          transform: transform)
            }
            return .array(items)
        default:
            throw JQEngine.JQError.runtime("路径组件无效")
        }
    }

    static func setPath(_ value: JQValue, path: [JQValue],
                        value newValue: JQValue) throws -> JQValue {
        let evaluator = JQEvaluator(context: JQContext())
        return try evaluator.updatePath(value, path: path) { _ in
            newValue
        }
    }

    static func getPath(_ value: JQValue, path: [JQValue]) -> JQValue {
        var current = value
        for component in path {
            switch component {
            case .string(let key):
                current = current.field(key)
            case .number(let n):
                if case .array(let items) = current {
                    var i = JQEngine.safeInt(n) ?? Int.min
                    if i < 0 { i += items.count }
                    current = (i >= 0 && i < items.count)
                        ? items[i] : .null
                } else {
                    current = .null
                }
            default:
                return .null
            }
        }
        return current
    }

    static func deletePath(_ value: JQValue,
                           path: [JQValue]) throws -> JQValue {
        guard !path.isEmpty else {
            throw JQEngine.JQError.runtime("不能 del(.)")
        }
        let evaluator = JQEvaluator(context: JQContext())
        return try evaluator.updatePath(value, path: path) { _ in nil }
    }
}

// MARK: - 内置函数

extension JQEvaluator {
    func evalCall(_ name: String, args: [JQExpr], input: JQValue,
                  variables: [String: JQValue]) throws -> [JQValue] {
        func argValues(_ index: Int) throws -> [JQValue] {
            guard index < args.count else {
                throw JQEngine.JQError.runtime(
                    "\(name) 参数不足")
            }
            return try eval(args[index], input: input,
                            variables: variables)
        }
        func firstArg(_ index: Int) throws -> JQValue {
            try argValues(index).first ?? .null
        }
        // def 定义优先于同名同元数内置函数（jq 语义）。
        if let definition = functions["\(name)/\(args.count)"] {
            return try invoke(definition, args: args, input: input,
                              variables: variables)
        }

        switch name {
        // 基础
        case "empty":
            return []
        case "not":
            return [.bool(!input.isTruthy)]
        case "type":
            return [.string(input.typeName)]
        case "length":
            switch input {
            case .null: return [.number(0)]
            case .number(let n): return [.number(abs(n))]
            case .string(let s): return [.number(Double(s.count))]
            case .array(let items):
                return [.number(Double(items.count))]
            case .object(let pairs):
                return [.number(Double(pairs.count))]
            case .bool:
                throw JQEngine.JQError.runtime("boolean 无 length")
            }
        case "utf8bytelength":
            guard case .string(let s) = input else {
                throw JQEngine.JQError.runtime(
                    "utf8bytelength 需字符串")
            }
            return [.number(Double(s.utf8.count))]
        case "keys", "keys_unsorted":
            switch input {
            case .object(let pairs):
                let keys = pairs.map(\.0)
                return [.array((name == "keys" ? keys.sorted() : keys)
                    .map { .string($0) })]
            case .array(let items):
                return [.array(items.indices.map {
                    .number(Double($0))
                })]
            default:
                throw JQEngine.JQError.runtime(
                    "\(name) 需对象/数组")
            }
        case "has":
            let key = try firstArg(0)
            switch (input, key) {
            case (.object(let pairs), .string(let k)):
                return [.bool(pairs.contains { $0.0 == k })]
            case (.array(let items), .number(let n)):
                return [.bool(JQEngine.safeInt(n).map { $0 >= 0 && $0 < items.count } ?? false)]
            default:
                throw JQEngine.JQError.runtime("has 参数无效")
            }
        case "in":
            let container = try firstArg(0)
            switch (input, container) {
            case (.string(let k), .object(let pairs)):
                return [.bool(pairs.contains { $0.0 == k })]
            case (.number(let n), .array(let items)):
                return [.bool(JQEngine.safeInt(n).map { $0 >= 0 && $0 < items.count } ?? false)]
            default:
                throw JQEngine.JQError.runtime("in 参数无效")
            }
        case "contains":
            return [.bool(Self.contains(input, try firstArg(0)))]
        case "inside":
            return [.bool(Self.contains(try firstArg(0), input))]
        case "values":
            return input == .null ? [] : [input]
        case "nulls":
            return input == .null ? [input] : []
        case "booleans", "numbers", "strings", "arrays",
             "objects", "iterables", "scalars":
            let wanted: [String: [String]] = [
                "booleans": ["boolean"], "numbers": ["number"],
                "strings": ["string"], "arrays": ["array"],
                "objects": ["object"],
                "iterables": ["array", "object"],
                "scalars": ["null", "boolean", "number", "string"],
            ]
            return (wanted[name]?.contains(input.typeName) ?? false)
                ? [input] : []
        case "select":
            var outputs: [JQValue] = []
            for condition in try argValues(0) where condition.isTruthy {
                outputs.append(input)
            }
            return outputs
        case "error":
            if args.isEmpty {
                throw JQEngine.JQError.runtime(input.jsonText)
            }
            throw JQEngine.JQError.runtime(
                Self.interpolateText(try firstArg(0)))
        case "halt", "halt_error":
            throw JQEngine.JQError.runtime("halt")
        case "debug":
            return [input]
        case "env", "$ENV":
            return [.object([])]
        case "modulemeta":
            // 输入为模块名；内嵌库不解析 module {...}
            // 元数据内容，已定义返回空对象、未定义
            // 返回 null（jq 对未找到模块返回 null）。
            guard case .string(let path) = input else {
                throw JQEngine.JQError.runtime(
                    "modulemeta input module name "
                    + "must be a string")
            }
            return [moduleSource(for: path) != nil
                ? .object([]) : .null]
        case "tostring":
            if case .string = input { return [input] }
            return [.string(input.jsonText)]
        case "tonumber":
            switch input {
            case .number: return [input]
            case .string(let s):
                guard let n = Double(s) else {
                    throw JQEngine.JQError.runtime(
                        "不能把 \(s) 转为数字")
                }
                return [.number(n)]
            default:
                throw JQEngine.JQError.runtime(
                    "\(input.typeName) 不能转为数字")
            }
        case "ascii_downcase", "ascii_upcase":
            guard case .string(let s) = input else {
                throw JQEngine.JQError.runtime("\(name) 需字符串")
            }
            // ascii_* 只动 ASCII 字母（jq 语义），
            // Unicode 大小写变换会改 İ/ß 等字符。
            let down = name == "ascii_downcase"
            return [.string(String(s.unicodeScalars.map {
                scalar -> Character in
                if down, scalar.value >= 65, scalar.value <= 90 {
                    return Character(UnicodeScalar(
                        scalar.value + 32)!)
                }
                if !down, scalar.value >= 97,
                   scalar.value <= 122 {
                    return Character(UnicodeScalar(
                        scalar.value - 32)!)
                }
                return Character(scalar)
            }))]
        case "ltrimstr", "rtrimstr":
            guard case .string(let s) = input,
                  case .string(let prefix) = try firstArg(0) else {
                throw JQEngine.JQError.runtime("\(name) 需字符串")
            }
            if name == "ltrimstr", s.hasPrefix(prefix) {
                return [.string(String(s.dropFirst(prefix.count)))]
            }
            if name == "rtrimstr", s.hasSuffix(prefix) {
                return [.string(String(s.dropLast(prefix.count)))]
            }
            return [input]
        case "startswith", "endswith":
            guard case .string(let s) = input,
                  case .string(let part) = try firstArg(0) else {
                throw JQEngine.JQError.runtime("\(name) 需字符串")
            }
            return [.bool(name == "startswith"
                ? s.hasPrefix(part) : s.hasSuffix(part))]
        case "explode":
            guard case .string(let s) = input else {
                throw JQEngine.JQError.runtime("explode 需字符串")
            }
            return [.array(s.unicodeScalars.map {
                .number(Double($0.value))
            })]
        case "implode":
            guard case .array(let items) = input else {
                throw JQEngine.JQError.runtime("implode 需数组")
            }
            var out = ""
            for item in items {
                guard case .number(let n) = item,
                      n >= 0, n <= 0x10FFFF,
                      let scalar = UnicodeScalar(UInt32(n)) else {
                    throw JQEngine.JQError.runtime(
                        "implode 元素无效")
                }
                out.unicodeScalars.append(scalar)
            }
            return [.string(out)]
        case "floor", "ceil", "round", "sqrt", "fabs":
            guard case .number(let n) = input else {
                throw JQEngine.JQError.runtime("\(name) 需数字")
            }
            let result: Double
            switch name {
            case "floor": result = n.rounded(.down)
            case "ceil": result = n.rounded(.up)
            case "round": result = n.rounded()
            case "sqrt": result = n.squareRoot()
            default: result = abs(n)
            }
            return [.number(result)]
        case "to_entries":
            guard case .object(let pairs) = input else {
                throw JQEngine.JQError.runtime(
                    "to_entries 需对象")
            }
            return [.array(pairs.map {
                .object([("key", .string($0.0)), ("value", $0.1)])
            })]
        case "from_entries":
            guard case .array(let items) = input else {
                throw JQEngine.JQError.runtime(
                    "from_entries 需数组")
            }
            var pairs: [(String, JQValue)] = []
            for item in items {
                let keyValue = item.field("key") != .null
                    ? item.field("key")
                    : (item.field("Key") != .null
                        ? item.field("Key") : item.field("name"))
                let value = item.field("value") != .null
                    || item.field("Value") == .null
                    ? item.field("value") : item.field("Value")
                guard case .string(let key) = keyValue else {
                    throw JQEngine.JQError.runtime(
                        "from_entries 键无效")
                }
                if let i = pairs.firstIndex(where: { $0.0 == key }) {
                    pairs[i].1 = value
                } else {
                    pairs.append((key, value))
                }
            }
            return [.object(pairs)]
        case "with_entries":
            guard args.count == 1 else {
                throw JQEngine.JQError.runtime("with_entries 参数")
            }
            let entries = try evalCall("to_entries", args: [],
                                       input: input,
                                       variables: variables)
            // jq 定义：with_entries(f) == to_entries | map(f)
            // | from_entries，f 逐条作用于每个 entry，
            // 不是作用于 entries 数组整体。
            guard let first = entries.first,
                  case .array(let items) = first else { return [] }
            var mapped: [JQValue] = []
            for item in items {
                mapped += try eval(args[0], input: item,
                                   variables: variables)
            }
            return try evalCall(
                "from_entries", args: [], input: .array(mapped),
                variables: variables)
        case "map", "map_values":
            guard args.count == 1 else {
                throw JQEngine.JQError.runtime("\(name) 参数")
            }
            switch input {
            case .array(let items):
                var out: [JQValue] = []
                for item in items {
                    let values = try eval(args[0], input: item,
                                          variables: variables)
                    if name == "map" {
                        out += values
                    } else if let first = values.first {
                        out.append(first)
                    }
                }
                return [.array(out)]
            case .object(let pairs):
                var out: [(String, JQValue)] = []
                for pair in pairs {
                    let values = try eval(args[0], input: pair.1,
                                          variables: variables)
                    if let first = values.first {
                        out.append((pair.0, first))
                    }
                }
                return [.object(out)]
            default:
                throw JQEngine.JQError.runtime(
                    "\(name) 需数组/对象")
            }
        case "add":
            guard case .array(let items) = input else {
                throw JQEngine.JQError.runtime("add 需数组")
            }
            var result = JQValue.null
            for item in items {
                result = try Self.applyBinary("+", result, item)
            }
            return [result]
        case "any", "all":
            return [try evalAnyAll(name, args: args, input: input,
                                   variables: variables)]
        case "sort", "reverse", "unique", "min", "max":
            guard case .array(let items) = input else {
                throw JQEngine.JQError.runtime("\(name) 需数组")
            }
            switch name {
            case "sort":
                return [.array(items.sorted {
                    $0.compare(to: $1) < 0
                })]
            case "reverse":
                return [.array(items.reversed())]
            case "unique":
                let sorted = items.sorted {
                    $0.compare(to: $1) < 0
                }
                var out: [JQValue] = []
                for item in sorted where out.last != item {
                    out.append(item)
                }
                return [.array(out)]
            case "min":
                return [items.min { $0.compare(to: $1) < 0 }
                    ?? .null]
            default:
                return [items.max { $0.compare(to: $1) < 0 }
                    ?? .null]
            }
        case "sort_by", "group_by", "unique_by", "min_by", "max_by":
            return [try evalByFunction(name, args: args, input: input,
                                       variables: variables)]
        case "join":
            guard case .array(let items) = input,
                  case .string(let separator) = try firstArg(0)
            else {
                throw JQEngine.JQError.runtime("join 参数无效")
            }
            let parts = try items.map { item -> String in
                switch item {
                case .string(let s): return s
                case .number(let n): return JQValue.formatNumber(n)
                case .bool(let b): return b ? "true" : "false"
                case .null: return ""
                default:
                    throw JQEngine.JQError.runtime(
                        "join 元素须为标量")
                }
            }
            return [.string(parts.joined(separator: separator))]
        case "flatten":
            let depth: Int?
            if args.isEmpty {
                depth = nil
            } else if case .number(let n) = try firstArg(0) {
                // 大深度等价全展开，钳制防 Int(n) 陷阱。
                depth = JQEngine.clampedInt(n, lower: -1,
                                             upper: 10_000)
            } else {
                throw JQEngine.JQError.runtime("flatten 深度无效")
            }
            guard case .array = input else {
                throw JQEngine.JQError.runtime("flatten 需数组")
            }
            return [.array(Self.flatten(input, depth: depth))]
        case "range":
            let numbers = try args.map { arg -> Double in
                let values = try eval(arg, input: input,
                                      variables: variables)
                guard case .number(let n)? = values.first else {
                    throw JQEngine.JQError.runtime("range 参数无效")
                }
                return n
            }
            let from: Double, to: Double, step: Double
            switch numbers.count {
            case 1: from = 0; to = numbers[0]; step = 1
            case 2: from = numbers[0]; to = numbers[1]; step = 1
            case 3:
                from = numbers[0]; to = numbers[1]; step = numbers[2]
            default:
                throw JQEngine.JQError.runtime("range 参数个数")
            }
            guard step != 0 else {
                throw JQEngine.JQError.runtime("range 步长为零")
            }
            var outputs: [JQValue] = []
            var current = from
            while step > 0 ? current < to : current > to {
                outputs.append(.number(current))
                current += step
                if outputs.count > JQEngine.maxOutputs {
                    throw JQEngine.JQError.limitExceeded(
                        "range 输出过多")
                }
            }
            return outputs
        case "del":
            var result = input
            for arg in args {
                guard let path = try pathComponents(
                    arg, input: input, variables: variables) else {
                    throw JQEngine.JQError.runtime(
                        "del 参数不是路径")
                }
                result = try Self.deletePath(result, path: path)
            }
            return [result]
        case "getpath":
            guard case .array(let path) = try firstArg(0) else {
                throw JQEngine.JQError.runtime("getpath 需路径数组")
            }
            return [Self.getPath(input, path: path)]
        case "setpath":
            guard args.count == 2,
                  case .array(let path) = try firstArg(0) else {
                throw JQEngine.JQError.runtime("setpath 参数")
            }
            return [try Self.setPath(input, path: path,
                                     value: try firstArg(1))]
        case "delpaths":
            guard case .array(let paths) = try firstArg(0) else {
                throw JQEngine.JQError.runtime("delpaths 需数组")
            }
            var result = input
            // 降序删除避免下标移位
            let sortedPaths = paths.compactMap { path -> [JQValue]? in
                if case .array(let components) = path {
                    return components
                }
                return nil
            }.sorted {
                $0.map(\.jsonText).joined()
                    > $1.map(\.jsonText).joined()
            }
            for path in sortedPaths {
                result = try Self.deletePath(result, path: path)
            }
            return [result]
        case "paths", "leaf_paths":
            var out: [JQValue] = []
            Self.collectPaths(input, prefix: [],
                              leafOnly: name == "leaf_paths",
                              into: &out)
            if args.count == 1 {
                // paths(scalars) 等过滤形式：对路径指向的
                // 值求值过滤表达式，有输出才保留该路径。
                var filtered: [JQValue] = []
                for pathValue in out {
                    guard case .array(let components) = pathValue
                    else { continue }
                    let value = Self.getPath(input,
                                             path: components)
                    let kept = try eval(args[0], input: value,
                                        variables: variables)
                    if !kept.isEmpty {
                        filtered.append(pathValue)
                    }
                }
                return filtered
            }
            return out
        case "path":
            guard args.count == 1,
                  let path = try pathComponents(
                      args[0], input: input, variables: variables)
            else {
                throw JQEngine.JQError.runtime("path 参数不是路径")
            }
            return [.array(path)]
        case "recurse":
            if args.isEmpty {
                return Self.recurseValues(input)
            }
            // recurse(f)：反复应用 f 直到无输出（深度上限）
            var outputs: [JQValue] = []
            var frontier = [input]
            var depth = 0
            while !frontier.isEmpty, depth < 256 {
                outputs += frontier
                var next: [JQValue] = []
                for value in frontier {
                    next += try eval(args[0], input: value,
                                     variables: variables)
                        .filter { $0 != .null }
                }
                frontier = next
                depth += 1
                if outputs.count > JQEngine.maxOutputs {
                    throw JQEngine.JQError.limitExceeded(
                        "recurse 输出过多")
                }
            }
            return outputs
        case "walk":
            guard args.count == 1 else {
                throw JQEngine.JQError.runtime("walk 参数")
            }
            return [try walk(input, expr: args[0],
                             variables: variables)]
        case "transpose":
            guard case .array(let rows) = input else {
                throw JQEngine.JQError.runtime("transpose 需数组")
            }
            let width = rows.map { row -> Int in
                if case .array(let cells) = row { return cells.count }
                return 0
            }.max() ?? 0
            var out: [JQValue] = []
            for column in 0..<width {
                var cells: [JQValue] = []
                for row in rows {
                    if case .array(let items) = row,
                       column < items.count {
                        cells.append(items[column])
                    } else {
                        cells.append(.null)
                    }
                }
                out.append(.array(cells))
            }
            return [.array(out)]
        case "first", "last", "nth", "limit", "isempty":
            return try evalStreamFunction(name, args: args,
                                          input: input,
                                          variables: variables)
        case "indices", "index", "rindex":
            return [try evalIndices(name, args: args, input: input,
                                    variables: variables)]
        case "test", "match", "capture", "sub", "gsub",
             "splits", "split":
            return try evalRegexFunction(name, args: args,
                                         input: input,
                                         variables: variables)
        case "now":
            return [.number(Date().timeIntervalSince1970)]
        case "todate", "todateiso8601":
            guard case .number(let epoch) = input else {
                throw JQEngine.JQError.runtime(
                    "todate 需 epoch 秒数")
            }
            return [.string(Self.iso8601Text(epoch: epoch))]
        case "fromdate", "fromdateiso8601":
            guard case .string(let text) = input,
                  let epoch = Self.parseISO8601(text) else {
                throw JQEngine.JQError.runtime(
                    "日期不符合 \"%Y-%m-%dT%H:%M:%SZ\" 格式")
            }
            return [.number(epoch)]
        case "gmtime", "localtime":
            guard case .number(let epoch) = input else {
                throw JQEngine.JQError.runtime(
                    "\(name) 需 epoch 秒数")
            }
            return [Self.brokenDownValue(
                epoch: epoch, local: name == "localtime")]
        case "mktime":
            return [.number(try Self.epoch(
                fromBrokenDown: input))]
        case "strptime":
            guard case .string(let text) = input,
                  case .string(let format) = try firstArg(0),
                  let broken = Self.parseDate(
                    text: text, format: format) else {
                throw JQEngine.JQError.runtime(
                    "strptime 解析失败")
            }
            return [broken]
        case "strftime", "strflocaltime":
            guard case .string(let format) = try firstArg(0)
            else {
                throw JQEngine.JQError.runtime(
                    "\(name) 需格式字符串")
            }
            // jq：输入可为 broken-down 数组或 epoch 秒数。
            let broken: JQValue
            if case .number(let epoch) = input {
                broken = Self.brokenDownValue(
                    epoch: epoch, local: name == "strflocaltime")
            } else {
                broken = input
            }
            return [.string(try Self.formatDate(
                broken: broken, format: format,
                local: name == "strflocaltime"))]
        case "input":
            // 单 body 输入流已消费：jq 语义抛 "break"
            // （try input catch . == "break"）。
            throw JQEngine.JQError.runtime("break")
        case "inputs":
            return []
        case "input_filename":
            return [.string("<stdin>")]
        case "tojson":
            return [.string(input.jsonText)]
        case "fromjson":
            guard case .string(let text) = input else {
                throw JQEngine.JQError.runtime(
                    "fromjson 需字符串输入")
            }
            return [try JQValue.parseJSON(text)]
        case "pick":
            // pick(.a.b, .c)：按路径摘取子集，
            // 缺失路径补 null（jq 1.7 语义）。
            var result = JQValue.object([])
            // 输入为数组时结果为数组（pick(.[0])）。
            if case .array = input { result = .array([]) }
            for arg in args {
                guard let path = try pathComponents(
                    arg, input: input, variables: variables)
                else {
                    throw JQEngine.JQError.runtime(
                        "pick 参数不是路径")
                }
                result = try Self.setPath(
                    result, path: path,
                    value: Self.getPath(input, path: path))
            }
            return [result]
        case "bsearch":
            guard case .array(let items) = input else {
                throw JQEngine.JQError.runtime(
                    "bsearch 需数组输入")
            }
            let target = try firstArg(0)
            var low = 0, high = items.count
            while low < high {
                let mid = (low + high) / 2
                if items[mid].compare(to: target) < 0 {
                    low = mid + 1
                } else {
                    high = mid
                }
            }
            if low < items.count, items[low] == target {
                return [.number(Double(low))]
            }
            return [.number(Double(-low - 1))]
        case "combinations":
            return try evalCombinations(
                args: args, input: input,
                variables: variables)
        case "until", "while":
            return try evalUntilWhile(
                name, args: args, input: input,
                variables: variables)
        case "repeat":
            guard args.count == 1 else {
                throw JQEngine.JQError.runtime("repeat 参数")
            }
            // 无界流有界截断：产出 maxOutputs 份，
            // limit(n; repeat(f)) 取前缀语义成立；
            // 单独 repeat 不会卡死 Tunnel。
            let values = try eval(args[0], input: input,
                                  variables: variables)
            guard !values.isEmpty else { return [] }
            var outputs: [JQValue] = []
            while outputs.count < JQEngine.maxOutputs {
                outputs += values
            }
            return Array(outputs.prefix(JQEngine.maxOutputs))
        case "infinite":
            // jq 的 infinite 是 DBL_MAX（非 IEEE inf）。
            return [.number(Double.greatestFiniteMagnitude)]
        case "nan":
            return [.number(Double.nan)]
        case "isinfinite", "isnan", "isnormal":
            guard case .number(let n) = input else {
                throw JQEngine.JQError.runtime(
                    "\(name) 需数字输入")
            }
            switch name {
            case "isinfinite":
                return [.bool(n.isInfinite
                    || abs(n) >= Double
                        .greatestFiniteMagnitude)]
            case "isnan":
                return [.bool(n.isNaN)]
            default:
                return [.bool(n.isNormal)]
            }
        case "acos", "acosh", "asin", "asinh", "atan",
             "atanh", "cbrt", "cos", "cosh", "erf", "erfc",
             "exp", "exp10", "exp2", "expm1", "gamma",
             "j0", "j1", "lgamma", "log", "log10", "log1p",
             "log2", "logb", "nearbyint", "rint",
             "significand", "sin", "sinh", "tan", "tanh",
             "tgamma", "trunc", "y0", "y1":
            guard case .number(let n) = input else {
                throw JQEngine.JQError.runtime(
                    "\(name) 需数字输入")
            }
            return [.number(Self.unaryMath(name, n))]
        case "frexp", "modf":
            guard case .number(let n) = input else {
                throw JQEngine.JQError.runtime(
                    "\(name) 需数字输入")
            }
            if name == "frexp" {
                if n == 0 || !n.isFinite {
                    return [.array([.number(n), .number(0)])]
                }
                let exponent = Int(floor(log2(abs(n)))) + 1
                let mantissa = n / pow(2.0, Double(exponent))
                return [.array([.number(mantissa),
                                .number(Double(exponent))])]
            }
            let integral = n.rounded(.towardZero)
            return [.array([.number(n - integral),
                            .number(integral)])]
        case "pow", "hypot", "atan2", "copysign", "drem",
             "remainder", "fdim", "fmax", "fmin", "jn", "yn",
             "ldexp", "scalb", "scalbln", "nextafter",
             "nexttoward":
            guard args.count == 2,
                  case .number(let x) = try firstArg(0),
                  case .number(let y) = try firstArg(1)
            else {
                throw JQEngine.JQError.runtime(
                    "\(name) 需两个数字参数")
            }
            return [.number(Self.binaryMath(name, x, y))]
        case "fma":
            guard args.count == 3,
                  case .number(let x) = try firstArg(0),
                  case .number(let y) = try firstArg(1),
                  case .number(let z) = try firstArg(2)
            else {
                throw JQEngine.JQError.runtime(
                    "fma 需三个数字参数")
            }
            return [.number(z.addingProduct(x, y))]
        case "sourceline", "getpath_":
            throw JQEngine.JQError.unsupported(name)
        default:
            // 日期/格式化等未实现函数明确报错
            throw JQEngine.JQError.unsupported("函数 \(name)")
        }
    }

    static func contains(_ a: JQValue, _ b: JQValue) -> Bool {
        switch (a, b) {
        case (.string(let x), .string(let y)):
            return x.contains(y)
        case (.array(let x), .array(let y)):
            return y.allSatisfy { item in
                x.contains { contains($0, item) }
            }
        case (.object(let x), .object(let y)):
            return y.allSatisfy { pair in
                x.first(where: { $0.0 == pair.0 }).map {
                    contains($0.1, pair.1)
                } ?? false
            }
        default:
            return a == b
        }
    }

    static func flatten(_ value: JQValue, depth: Int?) -> [JQValue] {
        guard case .array(let items) = value else { return [value] }
        var out: [JQValue] = []
        for item in items {
            if case .array = item, depth == nil || (depth ?? 0) > 0 {
                out += flatten(item,
                               depth: depth.map { $0 - 1 })
            } else {
                out.append(item)
            }
        }
        return out
    }

    static func collectPaths(_ value: JQValue, prefix: [JQValue],
                             leafOnly: Bool,
                             into out: inout [JQValue]) {
        switch value {
        case .array(let items):
            for (index, item) in items.enumerated() {
                let path = prefix + [.number(Double(index))]
                if !leafOnly || isLeaf(item) {
                    out.append(.array(path))
                }
                collectPaths(item, prefix: path,
                             leafOnly: leafOnly, into: &out)
            }
        case .object(let pairs):
            for pair in pairs {
                let path = prefix + [.string(pair.0)]
                if !leafOnly || isLeaf(pair.1) {
                    out.append(.array(path))
                }
                collectPaths(pair.1, prefix: path,
                             leafOnly: leafOnly, into: &out)
            }
        default:
            break
        }
    }

    static func isLeaf(_ value: JQValue) -> Bool {
        switch value {
        case .array(let items): return items.isEmpty
        case .object(let pairs): return pairs.isEmpty
        default: return true
        }
    }

    func walk(_ value: JQValue, expr: JQExpr,
              variables: [String: JQValue]) throws -> JQValue {
        let transformed: JQValue
        switch value {
        case .array(let items):
            transformed = .array(try items.map {
                try walk($0, expr: expr, variables: variables)
            })
        case .object(let pairs):
            transformed = .object(try pairs.map {
                ($0.0, try walk($0.1, expr: expr,
                                variables: variables))
            })
        default:
            transformed = value
        }
        let outputs = try eval(expr, input: transformed,
                               variables: variables)
        return outputs.first ?? .null
    }

    /// combinations / combinations(n)：笛卡尔积，
    /// 输出有界（超 maxOutputs 抛 limitExceeded）。
    func evalCombinations(args: [JQExpr], input: JQValue,
                          variables: [String: JQValue])
        throws -> [JQValue] {
        guard case .array(let items) = input else {
            throw JQEngine.JQError.runtime(
                "combinations 需数组输入")
        }
        let pools: [[JQValue]]
        if args.isEmpty {
            pools = try items.map { item in
                guard case .array(let pool) = item else {
                    throw JQEngine.JQError.runtime(
                        "combinations 元素须为数组")
                }
                return pool
            }
        } else {
            guard args.count == 1,
                  case .number(let n)? = try eval(
                      args[0], input: input,
                      variables: variables).first,
                  n >= 0, n <= 64
            else {
                throw JQEngine.JQError.runtime(
                    "combinations(n) 的 n 无效")
            }
            pools = Array(repeating: items, count: Int(n))
        }
        var results: [[JQValue]] = [[]]
        for pool in pools {
            var next: [[JQValue]] = []
            for prefix in results {
                for value in pool {
                    next.append(prefix + [value])
                    if next.count > JQEngine.maxOutputs {
                        throw JQEngine.JQError.limitExceeded(
                            "combinations 输出过多")
                    }
                }
            }
            results = next
            if results.isEmpty { break }
        }
        return results.map { .array($0) }
    }

    /// until(cond; update) / while(cond; update)：
    /// until 产出首个满足 cond 的状态（迭代有界，
    /// 超限抛错不给部分结果）；while 产出每个
    /// 满足 cond 的状态（输出有界截断，与 repeat
    /// 同为流式有界语义）。
    func evalUntilWhile(_ name: String, args: [JQExpr],
                        input: JQValue,
                        variables: [String: JQValue])
        throws -> [JQValue] {
        guard args.count == 2 else {
            throw JQEngine.JQError.runtime("\(name) 参数")
        }
        var states = [input]
        var outputs: [JQValue] = []
        var iterations = 0
        while !states.isEmpty {
            iterations += 1
            if iterations > JQEngine.maxOutputs {
                if name == "until" {
                    throw JQEngine.JQError.limitExceeded(
                        "until 迭代超过 \(JQEngine.maxOutputs) 次")
                }
                break
            }
            var next: [JQValue] = []
            for state in states {
                let conditions = try eval(
                    args[0], input: state,
                    variables: variables)
                let satisfied = conditions.contains {
                    $0.isTruthy
                }
                if name == "until" {
                    if satisfied {
                        outputs.append(state)
                    } else {
                        next += try eval(
                            args[1], input: state,
                            variables: variables)
                    }
                } else if satisfied {
                    outputs.append(state)
                    if outputs.count
                        >= JQEngine.maxOutputs {
                        return outputs
                    }
                    next += try eval(
                        args[1], input: state,
                        variables: variables)
                }
            }
            if name == "until", !outputs.isEmpty {
                return outputs
            }
            states = next
            if states.count > JQEngine.maxOutputs {
                throw JQEngine.JQError.limitExceeded(
                    "\(name) 状态过多")
            }
        }
        return outputs
    }

    /// jq 一元数学函数（libm）。gamma 即 lgamma
    /// （jq 历史语义），significand/logb 按 BSD
    /// 定义手算（现代 libm 已移除）。
    static func unaryMath(_ name: String, _ n: Double)
        -> Double {
        switch name {
        case "acos": return acos(n)
        case "acosh": return acosh(n)
        case "asin": return asin(n)
        case "asinh": return asinh(n)
        case "atan": return atan(n)
        case "atanh": return atanh(n)
        case "cbrt": return cbrt(n)
        case "cos": return cos(n)
        case "cosh": return cosh(n)
        case "erf": return erf(n)
        case "erfc": return erfc(n)
        case "exp": return exp(n)
        case "exp10": return pow(10, n)
        case "exp2": return exp2(n)
        case "expm1": return expm1(n)
        case "gamma", "lgamma": return lgamma(n)
        case "j0": return j0(n)
        case "j1": return j1(n)
        case "log": return log(n)
        case "log10": return log10(n)
        case "log1p": return log1p(n)
        case "log2": return log2(n)
        case "logb":
            if n == 0 {
                return -Double.greatestFiniteMagnitude
            }
            if !n.isFinite { return abs(n) }
            return floor(log2(abs(n)))
        case "nearbyint", "rint": return n.rounded()
        case "significand":
            if n == 0 || !n.isFinite { return n }
            return n / pow(2.0, floor(log2(abs(n))))
        case "sin": return sin(n)
        case "sinh": return sinh(n)
        case "tan": return tan(n)
        case "tanh": return tanh(n)
        case "tgamma": return tgamma(n)
        case "trunc": return n.rounded(.towardZero)
        case "y0": return y0(n)
        case "y1": return y1(n)
        default: return .nan
        }
    }

    /// jq 二元数学函数（libm）；jn/yn 的第一参
    /// 为阶数，ldexp/scalb/scalbln 第二参为指数。
    static func binaryMath(_ name: String,
                           _ x: Double, _ y: Double)
        -> Double {
        switch name {
        case "pow": return pow(x, y)
        case "hypot": return hypot(x, y)
        case "atan2": return atan2(x, y)
        case "copysign": return copysign(x, y)
        case "drem", "remainder": return remainder(x, y)
        case "fdim": return max(x - y, 0)
        case "fmax": return x.isNaN ? y : (y.isNaN ? x : max(x, y))
        case "fmin": return x.isNaN ? y : (y.isNaN ? x : min(x, y))
        case "jn":
            return jn(Int32(JQEngine.clampedInt(
                x, lower: Int(Int32.min), upper: Int(Int32.max))), y)
        case "yn":
            return yn(Int32(JQEngine.clampedInt(
                x, lower: Int(Int32.min), upper: Int(Int32.max))), y)
        case "ldexp", "scalb", "scalbln":
            return x * pow(2.0, y)
        case "nextafter", "nexttoward":
            if x == y { return y }
            return y > x ? x.nextUp : x.nextDown
        default: return .nan
        }
    }

    func evalAnyAll(_ name: String, args: [JQExpr], input: JQValue,
                    variables: [String: JQValue]) throws -> JQValue {
        let values: [JQValue]
        if args.count == 2 {
            // any(generator; condition)
            var collected: [JQValue] = []
            for generated in try eval(args[0], input: input,
                                      variables: variables) {
                collected += try eval(args[1], input: generated,
                                      variables: variables)
            }
            values = collected
        } else if args.count == 1 {
            // any(condition) 作用于数组元素；any 无参同理
            guard case .array(let items) = input else {
                throw JQEngine.JQError.runtime("\(name) 需数组")
            }
            var collected: [JQValue] = []
            for item in items {
                collected += try eval(args[0], input: item,
                                      variables: variables)
            }
            values = collected
        } else {
            guard case .array(let items) = input else {
                throw JQEngine.JQError.runtime("\(name) 需数组")
            }
            values = items
        }
        if name == "any" {
            return .bool(values.contains { $0.isTruthy })
        }
        return .bool(values.allSatisfy { $0.isTruthy })
    }

    func evalByFunction(_ name: String, args: [JQExpr],
                        input: JQValue,
                        variables: [String: JQValue]) throws -> JQValue {
        guard case .array(let items) = input, args.count == 1 else {
            throw JQEngine.JQError.runtime("\(name) 需数组与键表达式")
        }
        var keyed: [(key: JQValue, value: JQValue)] = []
        for item in items {
            let keys = try eval(args[0], input: item,
                                variables: variables)
            keyed.append((keys.count == 1 ? keys[0]
                          : .array(keys), item))
        }
        let sorted = keyed.sorted {
            $0.key.compare(to: $1.key) < 0
        }
        switch name {
        case "sort_by":
            return .array(sorted.map(\.value))
        case "group_by":
            var groups: [[JQValue]] = []
            var lastKey: JQValue?
            for entry in sorted {
                if let lastKey, lastKey == entry.key,
                   !groups.isEmpty {
                    groups[groups.count - 1].append(entry.value)
                } else {
                    groups.append([entry.value])
                    lastKey = entry.key
                }
            }
            return .array(groups.map { .array($0) })
        case "unique_by":
            var out: [JQValue] = []
            var seen: [JQValue] = []
            for entry in sorted where !seen.contains(entry.key) {
                seen.append(entry.key)
                out.append(entry.value)
            }
            return .array(out)
        case "min_by":
            return sorted.first?.value ?? .null
        default:   // max_by
            return sorted.last?.value ?? .null
        }
    }

    func evalStreamFunction(_ name: String, args: [JQExpr],
                            input: JQValue,
                            variables: [String: JQValue])
        throws -> [JQValue] {
        switch name {
        case "first":
            guard args.count == 1 else {
                throw JQEngine.JQError.runtime("first 参数")
            }
            let values = try eval(args[0], input: input,
                                  variables: variables)
            return values.first.map { [$0] } ?? []
        case "last":
            guard args.count == 1 else {
                throw JQEngine.JQError.runtime("last 参数")
            }
            let values = try eval(args[0], input: input,
                                  variables: variables)
            return values.last.map { [$0] } ?? []
        case "nth":
            guard args.count == 2,
                  case .number(let n)? = try eval(
                      args[0], input: input,
                      variables: variables).first else {
                throw JQEngine.JQError.runtime("nth 参数")
            }
            let values = try eval(args[1], input: input,
                                  variables: variables)
            guard let index = JQEngine.safeInt(n) else { return [] }
            return (index >= 0 && index < values.count)
                ? [values[index]] : []
        case "limit":
            guard args.count == 2,
                  case .number(let n)? = try eval(
                      args[0], input: input,
                      variables: variables).first else {
                throw JQEngine.JQError.runtime("limit 参数")
            }
            let values = try eval(args[1], input: input,
                                  variables: variables)
            return Array(values.prefix(JQEngine.clampedInt(
                n, lower: 0, upper: values.count)))
        case "isempty":
            guard args.count == 1 else {
                throw JQEngine.JQError.runtime("isempty 参数")
            }
            let values = try eval(args[0], input: input,
                                  variables: variables)
            return [.bool(values.isEmpty)]
        default:
            throw JQEngine.JQError.unsupported(name)
        }
    }

    func evalIndices(_ name: String, args: [JQExpr],
                     input: JQValue,
                     variables: [String: JQValue]) throws -> JQValue {
        guard args.count == 1 else {
            throw JQEngine.JQError.runtime("\(name) 参数")
        }
        let needle = try eval(args[0], input: input,
                              variables: variables).first ?? .null
        var found: [Int] = []
        switch (input, needle) {
        case (.string(let haystack), .string(let part)):
            guard !part.isEmpty else { return .array([]) }
            var searchRange = haystack.startIndex..<haystack.endIndex
            while let range = haystack.range(of: part,
                                             range: searchRange) {
                found.append(haystack.distance(
                    from: haystack.startIndex, to: range.lowerBound))
                searchRange = range.upperBound..<haystack.endIndex
            }
        case (.array(let items), .array(let sub)):
            if sub.isEmpty { return .array([]) }
            for start in 0...max(0, items.count - sub.count)
            where start + sub.count <= items.count {
                if Array(items[start..<(start + sub.count)]) == sub {
                    found.append(start)
                }
            }
        case (.array(let items), _):
            for (index, item) in items.enumerated()
            where item == needle {
                found.append(index)
            }
        default:
            throw JQEngine.JQError.runtime("\(name) 类型无效")
        }
        switch name {
        case "indices":
            return .array(found.map { .number(Double($0)) })
        case "index":
            return found.first.map { .number(Double($0)) } ?? .null
        default:
            return found.last.map { .number(Double($0)) } ?? .null
        }
    }

    func evalRegexFunction(_ name: String, args: [JQExpr],
                           input: JQValue,
                           variables: [String: JQValue])
        throws -> [JQValue] {
        guard case .string(let text) = input else {
            throw JQEngine.JQError.runtime("\(name) 需字符串输入")
        }
        func stringArg(_ index: Int) throws -> String {
            guard index < args.count,
                  case .string(let s)? = try eval(
                      args[index], input: input,
                      variables: variables).first else {
                throw JQEngine.JQError.runtime("\(name) 参数须字符串")
            }
            return s
        }
        func flagsArg(_ index: Int) throws -> String {
            // jq 标志参数可为 null（split(re; null)）。
            guard index < args.count else { return "" }
            let value = try eval(args[index], input: input,
                                 variables: variables).first
            if value == nil || value == .null { return "" }
            guard case .string(let flags)? = value else {
                throw JQEngine.JQError.runtime(
                    "\(name) 标志参数须字符串或 null")
            }
            return flags
        }
        if name == "split" {
            // split/1 是正则分割（jq 语义）；纯字面量请用 /
            let pattern = try stringArg(0)
            let flags = try flagsArg(1)
            let regex = try Self.makeRegex(pattern, flags: flags)
            return [.array(Self.splitByRegex(text, regex: regex)
                .map { .string($0) })]
        }
        if name == "splits" {
            let pattern = try stringArg(0)
            let flags = try flagsArg(1)
            let regex = try Self.makeRegex(pattern, flags: flags)
            return Self.splitByRegex(text, regex: regex)
                .map { .string($0) }
        }
        let pattern = try stringArg(0)
        var flags = ""
        var replacement: String?
        if name == "sub" || name == "gsub" {
            replacement = try stringArg(1)
            flags = try flagsArg(2)
        } else {
            flags = try flagsArg(1)
        }
        let regex = try Self.makeRegex(pattern, flags: flags)
        let fullRange = NSRange(text.startIndex..., in: text)
        switch name {
        case "test":
            return [.bool(regex.firstMatch(in: text,
                                           range: fullRange) != nil)]
        case "match", "capture":
            // jq：无 g/p 标志只产出首个匹配，
            // match(re; "g") 才产出全部。
            let global = flags.contains("g")
                || flags.contains("p")
            var outputs: [JQValue] = []
            let allMatches = regex.matches(
                in: text, range: fullRange)
            for match in global ? allMatches
                : Array(allMatches.prefix(1)) {
                if name == "capture" {
                    outputs.append(Self.captureObject(
                        match: match, text: text, regex: regex))
                } else {
                    outputs.append(Self.matchObject(
                        match: match, text: text, regex: regex))
                }
            }
            return outputs
        case "sub", "gsub":
            let template = replacement ?? ""
            var result = ""
            var lastEnd = text.startIndex
            let matches = regex.matches(in: text, range: fullRange)
            let chosen = name == "sub"
                ? Array(matches.prefix(1)) : matches
            for match in chosen {
                guard let range = Range(match.range, in: text) else {
                    continue
                }
                result += text[lastEnd..<range.lowerBound]
                result += Self.expandReplacement(
                    template, match: match, text: text, regex: regex)
                lastEnd = range.upperBound
            }
            result += text[lastEnd...]
            return [.string(result)]
        default:
            throw JQEngine.JQError.unsupported(name)
        }
    }

    static func makeRegex(_ pattern: String,
                          flags: String) throws -> NSRegularExpression {
        var options: NSRegularExpression.Options = []
        for flag in flags {
            switch flag {
            case "i": options.insert(.caseInsensitive)
            case "m": options.insert(.anchorsMatchLines)
            case "s": options.insert(.dotMatchesLineSeparators)
            case "x": options.insert(.allowCommentsAndWhitespace)
            case "p":
                // Oniguruma p = s + m（jq match 全局
                // 语义由调用方按 g/p 判定）。
                options.insert(.dotMatchesLineSeparators)
                options.insert(.anchorsMatchLines)
            case "g", "l", "n": break   // g 由函数名/调用方决定
            default:
                throw JQEngine.JQError.runtime(
                    "正则标志 \(flag) 未支持")
            }
        }
        // 嵌套量词灾难回溯防护（与 Rewrite 同
        // 口径）：jq 表达式来自配置/模块，body
        // 可达 1MB，(a+)+ 类 pattern 可卡死
        // MITM 线程且 ICU 无匹配超时。
        guard pattern.count <= 4096,
              !RegexSafety.hasNestedQuantifier(pattern)
        else {
            throw JQEngine.JQError.runtime(
                "正则过长或含嵌套量词，有灾难回溯风险")
        }
        do {
            return try NSRegularExpression(pattern: pattern,
                                           options: options)
        } catch {
            throw JQEngine.JQError.runtime(
                "正则无效：\(pattern)")
        }
    }

    static func splitByRegex(_ text: String,
                             regex: NSRegularExpression) -> [String] {
        var parts: [String] = []
        var lastEnd = text.startIndex
        for match in regex.matches(
            in: text, range: NSRange(text.startIndex..., in: text)) {
            guard let range = Range(match.range, in: text) else {
                continue
            }
            parts.append(String(text[lastEnd..<range.lowerBound]))
            lastEnd = range.upperBound
        }
        parts.append(String(text[lastEnd...]))
        return parts
    }

    static func matchObject(match: NSTextCheckingResult,
                            text: String,
                            regex: NSRegularExpression) -> JQValue {
        let offset = Range(match.range, in: text).map {
            text.distance(from: text.startIndex, to: $0.lowerBound)
        } ?? 0
        let matched = Range(match.range, in: text).map {
            String(text[$0])
        } ?? ""
        var captures: [JQValue] = []
        for index in 1..<match.numberOfRanges {
            let range = match.range(at: index)
            if range.location == NSNotFound {
                captures.append(.object([
                    ("offset", .number(-1)),
                    ("length", .number(-1)),
                    ("string", .null),
                    ("name", .null),
                ]))
            } else if let swiftRange = Range(range, in: text) {
                captures.append(.object([
                    ("offset", .number(Double(text.distance(
                        from: text.startIndex,
                        to: swiftRange.lowerBound)))),
                    ("length", .number(Double(
                        text.distance(from: swiftRange.lowerBound,
                                      to: swiftRange.upperBound)))),
                    ("string", .string(String(text[swiftRange]))),
                    ("name", .null),
                ]))
            }
        }
        return .object([
            ("offset", .number(Double(offset))),
            ("length", .number(Double(matched.count))),
            ("string", .string(matched)),
            ("captures", .array(captures)),
        ])
    }

    static func captureObject(match: NSTextCheckingResult,
                              text: String,
                              regex: NSRegularExpression) -> JQValue {
        // 命名组 (?<name>...) 提取：NSRegularExpression 无
        // 公开组名枚举，从 pattern 文本解析组名顺序。
        let names = namedGroups(in: regex.pattern)
        var pairs: [(String, JQValue)] = []
        for (name, groupIndex) in names {
            guard groupIndex < match.numberOfRanges else { break }
            let range = match.range(at: groupIndex)
            if range.location == NSNotFound {
                pairs.append((name, .null))
            } else if let swiftRange = Range(range, in: text) {
                pairs.append((name,
                              .string(String(text[swiftRange]))))
            }
        }
        return .object(pairs)
    }

    /// 扫描 pattern 计算命名组的真实捕获序号（无名组
    /// 交错时序号不等于命名组顺序）：跳过转义、字符类、
    /// 非捕获组 (?: (?= (?! (?<= (?<! (?flags) 等。
    static func namedGroups(in pattern: String)
        -> [(name: String, index: Int)] {
        var result: [(String, Int)] = []
        let chars = Array(pattern)
        var groupCount = 0
        var i = 0
        var inClass = false
        while i < chars.count {
            let c = chars[i]
            if c == "\\" { i += 2; continue }
            if inClass {
                if c == "]" { inClass = false }
                i += 1
                continue
            }
            if c == "[" { inClass = true; i += 1; continue }
            if c == "(" {
                // 命名组 (?<name>...) / (?'name'...) / (?P<name>...)
                var name: String?
                var consumed = 1
                if i + 2 < chars.count, chars[i + 1] == "?" {
                    if chars[i + 2] == "<", i + 3 < chars.count,
                       chars[i + 3] != "=", chars[i + 3] != "!" {
                        var j = i + 3
                        var collected = ""
                        while j < chars.count, chars[j] != ">" {
                            collected.append(chars[j]); j += 1
                        }
                        if j < chars.count {
                            name = collected
                            consumed = j - i + 1
                        }
                    } else if chars[i + 2] == "'"
                        || (chars[i + 2] == "P" && i + 3 < chars.count
                            && chars[i + 3] == "<") {
                        let quote: Character = chars[i + 2] == "'"
                            ? "'" : ">"
                        var j = i + (quote == "'" ? 3 : 4)
                        var collected = ""
                        while j < chars.count, chars[j] != quote {
                            collected.append(chars[j]); j += 1
                        }
                        if j < chars.count {
                            name = collected
                            consumed = j - i + 1
                        }
                    }
                }
                if let name {
                    groupCount += 1
                    result.append((name, groupCount))
                    i += consumed
                    continue
                }
                // 非捕获构造不计数：(?: (?= (?! (?<= (?<! (?flags)
                if i + 1 < chars.count, chars[i + 1] == "?" {
                    i += 2
                    continue
                }
                groupCount += 1
                i += 1
                continue
            }
            i += 1
        }
        return result
    }

    /// sub/gsub 替换模板：支持 \(.name) / \(.[n]) 引用捕获，
    /// 其余按字面量（jq 替换是字符串插值语义）。
    static func expandReplacement(_ template: String,
                                  match: NSTextCheckingResult,
                                  text: String,
                                  regex: NSRegularExpression) -> String {
        var result = template
        let captures = captureObject(match: match, text: text,
                                     regex: regex)
        if case .object(let pairs) = captures {
            for pair in pairs {
                let value = pair.1 == .null
                    ? "" : Self.interpolateText(pair.1)
                result = result.replacingOccurrences(
                    of: "\\(.\(pair.0))", with: value)
            }
        }
        for index in 0..<match.numberOfRanges {
            let range = match.range(at: index)
            let value = range.location == NSNotFound
                ? ""
                : Range(range, in: text).map { String(text[$0]) }
                    ?? ""
            result = result.replacingOccurrences(
                of: "\\(.[\(index)])", with: value)
        }
        return result
    }
}

// MARK: - 格式化字符串与日期函数

extension JQEvaluator {
    static let formatNames: Set<String> = [
        "text", "json", "html", "uri", "csv", "tsv", "sh",
        "base64", "base64d",
    ]

    /// @format 渲染（语义对照 jq 1.7 实测）。
    static func formatValue(_ name: String,
                            _ input: JQValue) throws -> String {
        switch name {
        case "text":
            return interpolateText(input)
        case "json":
            return input.jsonText
        case "html":
            return interpolateText(input)
                .replacingOccurrences(of: "&", with: "&amp;")
                .replacingOccurrences(of: "<", with: "&lt;")
                .replacingOccurrences(of: ">", with: "&gt;")
                .replacingOccurrences(of: "'", with: "&apos;")
                .replacingOccurrences(of: "\"", with: "&quot;")
        case "uri":
            // jq @uri：仅 [A-Za-z0-9-_.~] 不编码，其余 %XX。
            var out = ""
            for byte in interpolateText(input).utf8 {
                let scalar = UnicodeScalar(byte)
                if CharacterSet.alphanumerics.contains(scalar)
                    || "-_.~".contains(Character(scalar)) {
                    out.append(Character(scalar))
                } else {
                    out += String(format: "%%%02X", byte)
                }
            }
            return out
        case "csv", "tsv":
            guard case .array(let items) = input else {
                throw JQEngine.JQError.runtime(
                    "\(input.typeName) 不能 @\(name) 格式化，仅数组")
            }
            return try items.map { item in
                switch item {
                case .null: return ""
                case .bool(let b): return b ? "true" : "false"
                case .number(let n):
                    return JQValue.number(n).jsonText
                case .string(let text):
                    if name == "csv" {
                        return "\"" + text.replacingOccurrences(
                            of: "\"", with: "\"\"") + "\""
                    }
                    return text
                        .replacingOccurrences(of: "\\", with: "\\\\")
                        .replacingOccurrences(of: "\t", with: "\\t")
                        .replacingOccurrences(of: "\n", with: "\\n")
                        .replacingOccurrences(of: "\r", with: "\\r")
                case .array, .object:
                    throw JQEngine.JQError.runtime(
                        "@\(name) 元素须为标量")
                }
            }.joined(separator: name == "csv" ? "," : "\t")
        case "sh":
            func quote(_ value: JQValue) throws -> String {
                switch value {
                case .null: return "null"
                case .bool(let b): return b ? "true" : "false"
                case .number(let n):
                    return JQValue.number(n).jsonText
                case .string(let text):
                    return "'" + text.replacingOccurrences(
                        of: "'", with: "'\\''") + "'"
                case .array, .object:
                    throw JQEngine.JQError.runtime(
                        "@sh 元素须为标量")
                }
            }
            if case .array(let items) = input {
                return try items.map(quote).joined(separator: " ")
            }
            return try quote(input)
        case "base64":
            return Data(interpolateText(input).utf8)
                .base64EncodedString()
        case "base64d":
            guard case .string(let text) = input,
                  let data = Data(base64Encoded: text),
                  let decoded = String(data: data,
                                       encoding: .utf8) else {
                throw JQEngine.JQError.runtime(
                    "@base64d 输入不是有效 base64 字符串")
            }
            return decoded
        default:
            throw JQEngine.JQError.unsupported(
                "格式化字符串 @\(name)")
        }
    }

    // MARK: 日期（民用历算法，不依赖时区数据库；
    // localtime/strflocaltime 用系统当前时区偏移）

    /// epoch -> [年, 月-1, 日, 时, 分, 秒, 星期(周日0), 年内日-1]。
    static func brokenDown(epoch: Double,
                           local: Bool) -> [Int] {
        // epoch 可为 1e100/Inf：钳制到民用历算法安全范围，
        // 不让 Int64(epoch) 陷阱崩溃。
        let clamped = epoch.isNaN ? 0
            : min(max(epoch, -253_402_300_799_999.0),
                  253_402_300_799_999.0)
        var seconds = Int64(clamped.rounded(.down))
        if local {
            seconds += Int64(TimeZone.current
                .secondsFromGMT(for: Date(
                    timeIntervalSince1970: clamped)))
        }
        let days = floorDiv(seconds, 86400)
        let daySeconds = seconds - days * 86400
        let (year, month, day) = civil(fromDays: days)
        // 1970-01-01 为周四（4）。
        let weekday = Int(((days % 7) + 7 + 4) % 7)
        let yearStart = daysFromCivil(year: year, month: 1, day: 1)
        return [year, month - 1, day,
                Int(daySeconds / 3600),
                Int(daySeconds % 3600 / 60),
                Int(daySeconds % 60),
                weekday, Int(days - yearStart)]
    }

    static func brokenDownValue(epoch: Double,
                                local: Bool) -> JQValue {
        .array(brokenDown(epoch: epoch, local: local)
            .map { .number(Double($0)) })
    }

    static func epoch(fromBrokenDown value: JQValue) throws
        -> Double {
        let parts = try brokenParts(value)
        let days = daysFromCivil(year: parts[0],
                                 month: parts[1] + 1, day: parts[2])
        return Double(days * 86400 + Int64(parts[3]) * 3600
                      + Int64(parts[4]) * 60 + Int64(parts[5]))
    }

    static func brokenParts(_ value: JQValue) throws -> [Int] {
        guard case .array(let items) = value, items.count >= 6
        else {
            throw JQEngine.JQError.runtime(
                "broken-down 时间须为至少 6 元数组")
        }
        return try items.map { item in
            guard case .number(let n) = item,
                  let value = JQEngine.safeInt(n),
                  abs(value) <= 10_000_000 else {
                throw JQEngine.JQError.runtime(
                    "broken-down 时间元素须为数字")
            }
            return value
        }
    }

    static func iso8601Text(epoch: Double) -> String {
        let p = brokenDown(epoch: epoch, local: false)
        return String(format: "%04d-%02d-%02dT%02d:%02d:%02dZ",
                      p[0], p[1] + 1, p[2], p[3], p[4], p[5])
    }

    /// jq fromdate 严格 "%Y-%m-%dT%H:%M:%SZ"（实测拒绝
    /// 小数秒与时区偏移），此处同口径不放宽。
    static func parseISO8601(_ text: String) -> Double? {
        let chars = Array(text)
        guard chars.count == 20, chars[4] == "-",
              chars[7] == "-", chars[10] == "T",
              chars[13] == ":", chars[16] == ":",
              chars[19] == "Z" else { return nil }
        func num(_ range: ClosedRange<Int>) -> Int? {
            let part = String(chars[range])
            guard part.allSatisfy({ $0.isNumber }) else {
                return nil
            }
            return Int(part)
        }
        guard let year = num(0...3), let month = num(5...6),
              let day = num(8...9), let hour = num(11...12),
              let minute = num(14...15),
              let second = num(17...18),
              (1...12).contains(month), (1...31).contains(day),
              hour < 24, minute < 60, second < 61 else {
            return nil
        }
        let days = daysFromCivil(year: year, month: month,
                                 day: day)
        return Double(days * 86400 + Int64(hour) * 3600
                      + Int64(minute) * 60 + Int64(second))
    }

    /// strftime 子集：%Y %y %C %m %d %e %H %k %I %l %M %S
    /// %p %P %j %a %A %b %B %h %F %T %R %r %D %s %z %Z %u %w %%.
    static func formatDate(broken: JQValue, format: String,
                           local: Bool) throws -> String {
        var parts = try brokenParts(broken)
        while parts.count < 8 { parts.append(0) }
        let epoch = try epoch(fromBrokenDown: broken)
        // 星期/年内日缺失或为占位时由日期重算，保证 %a/%j 正确。
        let recomputed = brokenDown(epoch: epoch, local: false)
        parts[6] = recomputed[6]
        parts[7] = recomputed[7]
        let weekdays = ["Sun", "Mon", "Tue", "Wed", "Thu",
                        "Fri", "Sat"]
        let weekdaysFull = ["Sunday", "Monday", "Tuesday",
                            "Wednesday", "Thursday", "Friday",
                            "Saturday"]
        let months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun",
                      "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"]
        let monthsFull = ["January", "February", "March",
                          "April", "May", "June", "July",
                          "August", "September", "October",
                          "November", "December"]
        func pad(_ value: Int, _ width: Int = 2) -> String {
            String(format: "%0\(width)d", value)
        }
        var out = ""
        var index = format.startIndex
        while index < format.endIndex {
            let ch = format[index]
            index = format.index(after: index)
            guard ch == "%", index < format.endIndex else {
                out.append(ch)
                continue
            }
            let code = format[index]
            index = format.index(after: index)
            let hour12 = parts[3] % 12 == 0 ? 12 : parts[3] % 12
            switch code {
            case "Y": out += pad(parts[0], 4)
            case "y": out += pad(((parts[0] % 100) + 100) % 100)
            case "C": out += pad(parts[0] / 100)
            case "m": out += pad(parts[1] + 1)
            case "d": out += pad(parts[2])
            case "e": out += String(format: "%2d", parts[2])
            case "H": out += pad(parts[3])
            case "k": out += String(format: "%2d", parts[3])
            case "I": out += pad(hour12)
            case "l": out += String(format: "%2d", hour12)
            case "M": out += pad(parts[4])
            case "S": out += pad(parts[5])
            case "p": out += parts[3] < 12 ? "AM" : "PM"
            case "P": out += parts[3] < 12 ? "am" : "pm"
            case "j": out += pad(parts[7] + 1, 3)
            case "a": out += weekdays[parts[6] % 7]
            case "A": out += weekdaysFull[parts[6] % 7]
            case "b", "h": out += months[min(11, max(0, parts[1]))]
            case "B":
                out += monthsFull[min(11, max(0, parts[1]))]
            case "F":
                out += "\(pad(parts[0], 4))-\(pad(parts[1] + 1))"
                    + "-\(pad(parts[2]))"
            case "T":
                out += "\(pad(parts[3])):\(pad(parts[4]))"
                    + ":\(pad(parts[5]))"
            case "R": out += "\(pad(parts[3])):\(pad(parts[4]))"
            case "r":
                out += "\(pad(hour12)):\(pad(parts[4]))"
                    + ":\(pad(parts[5])) "
                    + (parts[3] < 12 ? "AM" : "PM")
            case "D":
                out += "\(pad(parts[1] + 1))/\(pad(parts[2]))"
                    + "/\(pad(((parts[0] % 100) + 100) % 100))"
            case "s":
                out += JQEngine.safeInt(epoch).map(String.init)
                    ?? JQValue.formatNumber(epoch)
            case "u": out += String(parts[6] == 0 ? 7 : parts[6])
            case "w": out += String(parts[6])
            case "z", "Z":
                if local {
                    let offset = TimeZone.current
                        .secondsFromGMT(for: Date(
                            timeIntervalSince1970: epoch))
                    if code == "Z" {
                        out += TimeZone.current.abbreviation(
                            for: Date(timeIntervalSince1970: epoch))
                            ?? ""
                    } else {
                        let sign = offset < 0 ? "-" : "+"
                        let absOffset = abs(offset)
                        out += sign + pad(absOffset / 3600)
                            + pad(absOffset % 3600 / 60)
                    }
                } else {
                    out += code == "z" ? "+0000" : "UTC"
                }
            case "%": out += "%"
            case "n": out += "\n"
            case "t": out += "\t"
            default:
                throw JQEngine.JQError.unsupported(
                    "strftime 格式 %\(code)")
            }
        }
        return out
    }

    /// strptime 子集（与 formatDate 对应常用码）；解析失败 nil。
    static func parseDate(text: String,
                          format: String) -> JQValue? {
        var year = 1970, month = 1, day = 1
        var hour = 0, minute = 0, second = 0
        var pm: Bool?
        var textIndex = text.startIndex
        var formatIndex = format.startIndex
        func readNumber(maxDigits: Int) -> Int? {
            var digits = ""
            while textIndex < text.endIndex,
                  text[textIndex].isNumber,
                  digits.count < maxDigits {
                digits.append(text[textIndex])
                textIndex = text.index(after: textIndex)
            }
            return digits.isEmpty ? nil : Int(digits)
        }
        func readWord() -> String {
            var word = ""
            while textIndex < text.endIndex,
                  text[textIndex].isLetter {
                word.append(text[textIndex])
                textIndex = text.index(after: textIndex)
            }
            return word
        }
        let monthNames = ["jan": 1, "feb": 2, "mar": 3,
                          "apr": 4, "may": 5, "jun": 6,
                          "jul": 7, "aug": 8, "sep": 9,
                          "oct": 10, "nov": 11, "dec": 12,
                          "january": 1, "february": 2,
                          "march": 3, "april": 4, "june": 6,
                          "july": 7, "august": 8,
                          "september": 9, "october": 10,
                          "november": 11, "december": 12]
        while formatIndex < format.endIndex {
            let fch = format[formatIndex]
            formatIndex = format.index(after: formatIndex)
            if fch == " " {
                while textIndex < text.endIndex,
                      text[textIndex] == " " {
                    textIndex = text.index(after: textIndex)
                }
                continue
            }
            guard fch == "%", formatIndex < format.endIndex
            else {
                guard textIndex < text.endIndex,
                      text[textIndex] == fch else { return nil }
                textIndex = text.index(after: textIndex)
                continue
            }
            let code = format[formatIndex]
            formatIndex = format.index(after: formatIndex)
            switch code {
            case "Y":
                guard let v = readNumber(maxDigits: 4)
                else { return nil }
                year = v
            case "y":
                guard let v = readNumber(maxDigits: 2)
                else { return nil }
                year = v >= 69 ? 1900 + v : 2000 + v
            case "m":
                guard let v = readNumber(maxDigits: 2)
                else { return nil }
                month = v
            case "d", "e":
                while textIndex < text.endIndex,
                      text[textIndex] == " " {
                    textIndex = text.index(after: textIndex)
                }
                guard let v = readNumber(maxDigits: 2)
                else { return nil }
                day = v
            case "H", "k":
                while textIndex < text.endIndex,
                      text[textIndex] == " " {
                    textIndex = text.index(after: textIndex)
                }
                guard let v = readNumber(maxDigits: 2)
                else { return nil }
                hour = v
            case "I", "l":
                while textIndex < text.endIndex,
                      text[textIndex] == " " {
                    textIndex = text.index(after: textIndex)
                }
                guard let v = readNumber(maxDigits: 2)
                else { return nil }
                hour = v % 12
            case "M":
                guard let v = readNumber(maxDigits: 2)
                else { return nil }
                minute = v
            case "S":
                guard let v = readNumber(maxDigits: 2)
                else { return nil }
                second = v
            case "p", "P":
                let word = readWord().lowercased()
                guard word == "am" || word == "pm"
                else { return nil }
                pm = word == "pm"
            case "b", "B", "h":
                guard let v = monthNames[readWord().lowercased()]
                else { return nil }
                month = v
            case "a", "A":
                _ = readWord()  // 星期名忽略，由日期重算
            case "j":
                guard let v = readNumber(maxDigits: 3)
                else { return nil }
                let days = daysFromCivil(year: year, month: 1,
                                         day: 1) + Int64(v - 1)
                let civil = civil(fromDays: days)
                month = civil.1
                day = civil.2
            case "F":
                guard let nested = parseDate(
                    text: String(text[textIndex...]),
                    format: "%Y-%m-%d"),
                      let parts = try? brokenParts(nested)
                else { return nil }
                year = parts[0]; month = parts[1] + 1
                day = parts[2]
                textIndex = text.index(textIndex, offsetBy: 10,
                                       limitedBy: text.endIndex)
                    ?? text.endIndex
            case "T":
                guard let nested = parseDate(
                    text: String(text[textIndex...]),
                    format: "%H:%M:%S"),
                      let parts = try? brokenParts(nested)
                else { return nil }
                hour = parts[3]; minute = parts[4]
                second = parts[5]
                textIndex = text.index(textIndex, offsetBy: 8,
                                       limitedBy: text.endIndex)
                    ?? text.endIndex
            case "s":
                guard let v = readNumber(maxDigits: 12)
                else { return nil }
                return brokenDownValue(epoch: Double(v),
                                       local: false)
            case "%":
                guard textIndex < text.endIndex,
                      text[textIndex] == "%" else { return nil }
                textIndex = text.index(after: textIndex)
            default:
                return nil
            }
        }
        if let pm, pm { hour += 12 }
        guard (1...12).contains(month), (1...31).contains(day),
              hour < 24, minute < 60, second < 61 else {
            return nil
        }
        let days = daysFromCivil(year: year, month: month,
                                 day: day)
        let epoch = Double(days * 86400 + Int64(hour) * 3600
                           + Int64(minute) * 60 + Int64(second))
        return brokenDownValue(epoch: epoch, local: false)
    }

    static func floorDiv(_ a: Int64, _ b: Int64) -> Int64 {
        let q = a / b
        return (a % b != 0 && (a < 0) != (b < 0)) ? q - 1 : q
    }

    /// days since 1970-01-01 -> (年, 月, 日)（Hinnant 算法）。
    static func civil(fromDays days: Int64) -> (Int, Int, Int) {
        let z = days + 719468
        let era = floorDiv(z, 146097)
        let doe = z - era * 146097
        let yoe = (doe - doe / 1460 + doe / 36524
                   - doe / 146096) / 365
        let y = yoe + era * 400
        let doy = doe - (365 * yoe + yoe / 4 - yoe / 100)
        let mp = (5 * doy + 2) / 153
        let d = doy - (153 * mp + 2) / 5 + 1
        let m = mp + (mp < 10 ? 3 : -9)
        return (Int(y + (m <= 2 ? 1 : 0)), Int(m), Int(d))
    }

    static func daysFromCivil(year: Int, month: Int,
                              day: Int) -> Int64 {
        var y = Int64(year)
        let m = Int64(month)
        if m <= 2 { y -= 1 }
        let era = floorDiv(y, 400)
        let yoe = y - era * 400
        let mp = m + (m > 2 ? -3 : 9)
        let doy = (153 * mp + 2) / 5 + Int64(day) - 1
        let doe = yoe * 365 + yoe / 4 - yoe / 100 + doy
        return era * 146097 + doe - 719468
    }
}
