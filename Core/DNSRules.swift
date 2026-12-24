import Foundation

/// Pipe 风格命名 DNS 服务器与有序 DNS 规则
/// （[DNS Server] / [DNS Rule]，参考 Pipe 手册 DNS 页）。
///
/// 语义子集（完整实现核心路径）：
/// - [DNS Server] name = 地址或 URL[, domain-resolver=name]
///   [, skip-cert-verification=true]；system/local 表示系统解析器。
/// - [DNS Rule] 条件,动作[,选项]：条件 DOMAIN / DOMAIN-SUFFIX
///   （前导点仅子域）/ DOMAIN-KEYWORD / DOMAIN-REGEX /
///   QUERY-TYPE / RULE-SET / DOMAIN-SET / AND / OR / NOT /
///   FINAL；响应条件 RESPONSE-RCODE / IP-CIDR / IP-IS-PRIVATE
///   需配合 EVALUATE 绑定（match-response / response-tag）。
/// - 动作：服务器名 / ROUTE,server=name / REJECT（REFUSED，
///   30 秒内超过 50 次改为丢弃，no-drop=true 例外；
///   method=drop 恒丢弃）/ REJECT-DROP / PREDEFINED
///   （rcode/answer）/ ROUTE-OPTIONS（累积选项继续）/
///   EVALUATE（查询并保存响应后继续）/ RESPOND（返回已保存响应）。
/// - 交换选项：disable-cache / rewrite-ttl / timeout /
///   client-subnet / remove-client-subnet 累积传递。
/// 解析在 SurgeParser 中以原文存入 unknownSections，
/// 本类型负责结构化解析与求值；求值不做网络 IO，
/// EVALUATE/ROUTE 的实际查询由调用方闭包完成。
public struct NamedDNSServer: Equatable, Sendable {
    public var name: String
    /// 地址或加密 DNS URL 原文（system/local 为系统解析器）。
    public var address: String
    public var domainResolver: String?
    public var skipCertVerification: Bool
    public init(name: String, address: String,
                domainResolver: String? = nil,
                skipCertVerification: Bool = false) {
        self.name = name
        self.address = address
        self.domainResolver = domainResolver
        self.skipCertVerification = skipCertVerification
    }
    public var isSystem: Bool {
        ["system", "local"].contains(address.lowercased())
    }
}

public struct DNSExchangeOptions: Equatable, Sendable {
    public var disableCache = false
    public var rewriteTTL: UInt32?
    public var timeout: TimeInterval?
    public var clientSubnet: String?
    public var removeClientSubnet = false
    public init() {}
    public mutating func merge(_ other: DNSExchangeOptions) {
        if other.disableCache { disableCache = true }
        if let v = other.rewriteTTL { rewriteTTL = v }
        if let v = other.timeout { timeout = v }
        if let v = other.clientSubnet { clientSubnet = v }
        if other.removeClientSubnet { removeClientSubnet = true }
    }
}

public enum DNSRuleAction: Equatable, Sendable {
    case route(server: String, options: DNSExchangeOptions)
    case reject(drop: Bool, noDrop: Bool)
    case predefined(rcode: String, answers: [String])
    /// 返回 EVALUATE 已保存的响应（payload 为完整
    /// DNS 应答报文，调用方直接回客户端；payload
    /// 为 nil 表示保存时超限被丢弃，调用方应
    /// SERVFAIL 并记日志，不得假装已应答）。
    case respond(tag: String?, response: DNSEvaluatedResponse?)
    /// 无规则命中：走 dns-final 或普通服务器竞速。
    case unhandled(options: DNSExchangeOptions)
}

public struct DNSRuleQuestion: Sendable {
    public var name: String
    public var qtype: UInt16
    public init(name: String, qtype: UInt16) {
        self.name = name.lowercased()
            .trimmingCharacters(in: CharacterSet(charactersIn: "."))
        self.qtype = qtype
    }
}

/// EVALUATE 得到的响应摘要（供响应条件匹配）+
/// 完整应答报文（供 RESPOND 直接回客户端）。
public struct DNSEvaluatedResponse: Equatable, Sendable {
    public var rcode: Int
    public var addresses: [String]
    /// 完整 DNS 应答报文；超限保存时被引擎丢弃为 nil。
    public var payload: Data?
    /// 实际查询的上游描述（溯源日志用，无凭据）。
    public var upstream: String?
    /// 溯源分类（RESPOND 应答记录用）。
    public var source: DNSResolutionSource?
    public init(rcode: Int, addresses: [String],
                payload: Data? = nil,
                upstream: String? = nil,
                source: DNSResolutionSource? = nil) {
        self.rcode = rcode
        self.addresses = addresses
        self.payload = payload
        self.upstream = upstream
        self.source = source
    }

    /// 从完整应答报文构造摘要：rcode + 至多 32 条
    /// A/AAAA 地址（有界，防大应答放大内存）。
    public static func summarize(payload: Data,
                                 upstream: String? = nil)
        -> DNSEvaluatedResponse? {
        guard let message = try? DNSPacket.parse(payload),
              message.isResponse else { return nil }
        let addresses = message.answers
            .compactMap(\.ipString)
            .prefix(32)
        return DNSEvaluatedResponse(
            rcode: Int(message.responseCode),
            addresses: Array(addresses),
            payload: payload, upstream: upstream)
    }
}

public final class DNSRuleEngine: @unchecked Sendable {
    public private(set) var servers: [String: NamedDNSServer] = [:]
    public private(set) var serverOrder: [String] = []
    public private(set) var ruleLines: [String] = []
    public private(set) var issues: [String] = []
    /// dns-final 选定服务器名。
    public var finalServer: String?
    /// dns-strategy: as_is/prefer_ipv4/prefer_ipv6/ipv4_only/ipv6_only
    public var strategy: String = "as_is"

    private let lock = NSLock()
    private var rejectCounts: [String: [Date]] = [:]
    /// 规则行预解析（init 一次）：此前每条 DNS
    /// 查询对每行重做 splitTopLevel + parseLine +
    /// 条件重解析（uppercased/lowercased/options
    /// 字典分配），200 行规则每查询付全表解析。
    /// servers/ruleLines init 后不变，预解析与
    /// 逐查询解析结果恒同；无效行记 nil 跳过。
    private var parsedLines: [(line: String,
                               parsed: ParsedLine?)] = []

    public init(profile: Profile) {
        finalServer = profile.generalValue("dns-final")
        if let s = profile.generalValue("dns-strategy") {
            strategy = s.lowercased()
            if !["as_is", "prefer_ipv4", "prefer_ipv6",
                 "ipv4_only", "ipv6_only"].contains(strategy) {
                issues.append(
                    "dns-strategy 未知值：\(s)，按 as_is 处理")
                strategy = "as_is"
            }
        }
        parseServers(profile.unknownSections["DNS Server"] ?? [])
        ruleLines = profile.unknownSections["DNS Rule"] ?? []
        if ruleLines.count > 1024 {
            issues.append("[DNS Rule] 超过 1024 条上限，已截断")
            ruleLines = Array(ruleLines.prefix(1024))
        }
        if servers.count > 256 {
            issues.append("[DNS Server] 超过 256 个上限")
        }
        if let finalServer, servers[finalServer] == nil {
            issues.append("dns-final 引用的服务器未定义：\(finalServer)")
        }
        parsedLines = ruleLines.map { line in
            let parts = SurgeParser.splitTopLevel(line)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            let parsed = parts.count >= 2
                ? parseLine(parts) : nil
            return (line: line, parsed: parsed)
        }
    }

    public var isEmpty: Bool { ruleLines.isEmpty && servers.isEmpty }

    private func parseServers(_ lines: [String]) {
        for line in lines {
            guard let eq = line.firstIndex(of: "=") else {
                issues.append("[DNS Server] 无效行：\(line)")
                continue
            }
            let name = String(line[..<eq])
                .trimmingCharacters(in: .whitespaces)
            let rest = String(line[line.index(after: eq)...])
            let parts = SurgeParser.splitTopLevel(rest)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard !name.isEmpty, let address = parts.first,
                  !address.isEmpty else {
                issues.append("[DNS Server] 无效行：\(line)")
                continue
            }
            var server = NamedDNSServer(
                name: name,
                address: SurgeParser.unquote(address))
            for part in parts.dropFirst() {
                let kv = part.split(separator: "=", maxSplits: 1)
                    .map(String.init)
                if kv.count == 2 {
                    switch kv[0].lowercased() {
                    case "domain-resolver":
                        server.domainResolver = kv[1]
                    case "skip-cert-verification":
                        server.skipCertVerification =
                            SurgeParser.parseBool(kv[1]) ?? false
                    default:
                        issues.append(
                            "[DNS Server] \(name) 未知选项 \(kv[0])")
                    }
                }
            }
            if servers[name] == nil { serverOrder.append(name) }
            servers[name] = server
        }
        // domain-resolver 引用校验（未定义/环）。
        for server in servers.values {
            if let resolver = server.domainResolver,
               servers[resolver] == nil {
                issues.append(
                    "[DNS Server] \(server.name) 的 domain-resolver"
                    + " 未定义：\(resolver)")
            }
        }
    }

    /// 单条查询最多执行的 EVALUATE 次数：防规则
    /// 写成大量 EVALUATE 把一次客户端查询放大成
    /// 无界上游查询（内存/带宽）。超限后 EVALUATE
    /// 行跳过并记日志，后续规则照常求值。
    public static let maxEvaluatesPerQuery = 16
    /// 保存的 EVALUATE 应答报文总上限（字节）：
    /// 超限只留摘要（响应条件仍可匹配），RESPOND
    /// 的 payload 为 nil 由调用方 SERVFAIL。
    public static let maxSavedPayloadBytes = 256 * 1024

    /// 求值一条查询（同步版）。evaluate 闭包执行
    /// EVALUATE 的实际查询（返回响应摘要+报文）；
    /// routeSetContains 供 RULE-SET 条件。Tunnel
    /// 热路径用 evaluateAsync 真查询，不阻塞线程。
    public func evaluate(
        question: DNSRuleQuestion,
        ruleSetContains: @escaping (String, String) -> Bool = { _, _ in false },
        evaluate: (NamedDNSServer, DNSExchangeOptions)
            -> DNSEvaluatedResponse? = { _, _ in nil }
    ) -> DNSRuleAction {
        let session = Evaluation(
            engine: self, question: question,
            ruleSetContains: ruleSetContains)
        var step = session.advance()
        while case .needEvaluate(let server, let options)
            = step {
            step = session.provide(evaluate(server, options))
        }
        guard case .done(let action) = step else {
            return .unhandled(options: DNSExchangeOptions())
        }
        return action
    }

    /// 求值一条查询（异步版）：EVALUATE 时 await
    /// 调用方闭包做真查询（命名服务器上游），拿到
    /// 应答后继续后续规则（响应条件/RESPOND）。
    public func evaluateAsync(
        question: DNSRuleQuestion,
        ruleSetContains: @escaping (String, String) -> Bool = { _, _ in false },
        evaluate: (NamedDNSServer, DNSExchangeOptions) async
            -> DNSEvaluatedResponse?
    ) async -> DNSRuleAction {
        let session = Evaluation(
            engine: self, question: question,
            ruleSetContains: ruleSetContains)
        var step = session.advance()
        while case .needEvaluate(let server, let options)
            = step {
            step = session.provide(
                await evaluate(server, options))
        }
        guard case .done(let action) = step else {
            return .unhandled(options: DNSExchangeOptions())
        }
        return action
    }

    /// 求值状态机：同步/异步驱动共用同一套规则
    /// 语义，避免两份实现漂移。advance 推进到下
    /// 一个 EVALUATE 或终局；provide 喂回查询
    /// 结果后继续。单查询单实例，不跨线程共享。
    final class Evaluation {
        enum Step {
            case needEvaluate(NamedDNSServer,
                              DNSExchangeOptions)
            case done(DNSRuleAction)
        }

        private let engine: DNSRuleEngine
        private let question: DNSRuleQuestion
        private let ruleSetContains: (String, String) -> Bool
        private var index = 0
        private var accumulated = DNSExchangeOptions()
        private var tagged: [String: DNSEvaluatedResponse] = [:]
        private var anonymous: DNSEvaluatedResponse?
        private var pendingTag: String??
        private var evaluateCount = 0
        private var savedPayloadBytes = 0

        init(engine: DNSRuleEngine,
             question: DNSRuleQuestion,
             ruleSetContains: @escaping (String, String) -> Bool) {
            self.engine = engine
            self.question = question
            self.ruleSetContains = ruleSetContains
        }

        func provide(_ response: DNSEvaluatedResponse?)
            -> Step {
            if let pending = pendingTag {
                pendingTag = nil
                let bounded = boundedResponse(response)
                if let tag = pending {
                    if let bounded { tagged[tag] = bounded }
                    else { tagged.removeValue(forKey: tag) }
                } else {
                    anonymous = bounded
                }
            }
            return advance()
        }

        /// payload 有界保存：单包 >64KiB 或累计超
        /// 上限时只留摘要。
        private func boundedResponse(
            _ response: DNSEvaluatedResponse?)
            -> DNSEvaluatedResponse? {
            guard var response else { return nil }
            if let payload = response.payload {
                if payload.count > 64 * 1024
                    || savedPayloadBytes + payload.count
                        > DNSRuleEngine.maxSavedPayloadBytes {
                    OrbitLog.warnOnce(
                        "dns-evaluate-payload-dropped", .dns,
                        "[DNS Rule] EVALUATE 应答过大，"
                        + "只保存摘要（RESPOND 将 SERVFAIL）")
                    response.payload = nil
                } else {
                    savedPayloadBytes += payload.count
                }
            }
            if response.addresses.count > 32 {
                response.addresses = Array(
                    response.addresses.prefix(32))
            }
            return response
        }

        func advance() -> Step {
            while index < engine.parsedLines.count {
                let entry = engine.parsedLines[index]
                let line = entry.line
                index += 1
                guard let parsed = entry.parsed
                else { continue }
                let binding = parsed.options["response-tag"]
                    ?? parsed.options["match-response"]
                let boundResponse: DNSEvaluatedResponse?
                if let binding, binding != "true" {
                    boundResponse = tagged[binding]
                } else if parsed.options["match-response"]
                            == "true" || parsed.needsResponse {
                    boundResponse = anonymous
                } else {
                    boundResponse = nil
                }
                if parsed.needsResponse,
                   boundResponse == nil,
                   parsed.action != "RESPOND" {
                    continue
                }
                guard engine.conditionMatches(
                    parsed.conditionTree, question: question,
                    response: boundResponse,
                    ruleSetContains: ruleSetContains)
                else { continue }
                var options = accumulated
                options.merge(parsed.exchange)
                switch parsed.action {
                case "ROUTE-OPTIONS":
                    accumulated = options
                    continue
                case "EVALUATE":
                    guard let name = parsed.options["server"],
                          let server = engine.servers[name]
                    else {
                        OrbitLog.warnOnce(
                            "dns-evaluate-no-server-\(line.prefix(64))",
                            .dns,
                            "[DNS Rule] EVALUATE 引用的服务器"
                            + "未定义：\(parsed.options["server"] ?? "(缺 server=)")，已跳过")
                        continue
                    }
                    guard evaluateCount
                            < DNSRuleEngine
                                .maxEvaluatesPerQuery else {
                        OrbitLog.warnOnce(
                            "dns-evaluate-cap", .dns,
                            "[DNS Rule] 单查询 EVALUATE 超过"
                            + " \(DNSRuleEngine.maxEvaluatesPerQuery) 次，后续 EVALUATE 跳过")
                        continue
                    }
                    evaluateCount += 1
                    accumulated = options
                    pendingTag = .some(parsed.options["tag"])
                    return .needEvaluate(server, options)
                case "RESPOND":
                    // 无已保存响应时不假装应答：跳过本行
                    // 继续后续规则（通常落 FINAL/默认）。
                    guard let boundResponse else {
                        OrbitLog.warnOnce(
                            "dns-respond-no-saved-\(line.prefix(64))",
                            .dns,
                            "[DNS Rule] RESPOND 无已保存响应"
                            + "（EVALUATE 未执行或失败），继续后续规则")
                        continue
                    }
                    return .done(.respond(
                        tag: (binding != nil && binding != "true")
                            ? binding : nil,
                        response: boundResponse))
                case "REJECT", "REJECT-DROP":
                    let noDrop = parsed.options["no-drop"]
                        == "true"
                    var drop = parsed.action == "REJECT-DROP"
                        || parsed.options["method"] == "drop"
                    if !drop, !noDrop {
                        // 30 秒内同规则拒绝超过 50 次改为丢弃。
                        engine.lock.lock()
                        let now = Date()
                        var stamps = (engine.rejectCounts[line]
                            ?? []).filter {
                                now.timeIntervalSince($0) < 30
                            }
                        stamps.append(now)
                        // 拒绝计数表有界：规则数本身
                        // ≤1024，单表时间戳窗口内清理。
                        if engine.rejectCounts.count > 1024 {
                            engine.rejectCounts.removeAll()
                        }
                        engine.rejectCounts[line] = stamps
                        if stamps.count > 50 { drop = true }
                        engine.lock.unlock()
                    }
                    return .done(.reject(drop: drop,
                                         noDrop: noDrop))
                case "PREDEFINED":
                    let rcode = parsed.options["rcode"]
                        ?? "NOERROR"
                    return .done(.predefined(
                        rcode: rcode.uppercased(),
                        answers: parsed.answers))
                case "ROUTE":
                    if let name = parsed.options["server"] {
                        return .done(.route(
                            server: name, options: options))
                    }
                    continue
                default:
                    // 服务器名动作。
                    if engine.servers[parsed.action] != nil {
                        return .done(.route(
                            server: parsed.action,
                            options: options))
                    }
                    OrbitLog.warnOnce(
                        "dns-rule-unknown-action-\(parsed.action.prefix(64))",
                        .dns,
                        "[DNS Rule] 未知动作 \(parsed.action)，已跳过")
                    continue
                }
            }
            if let finalServer = engine.finalServer,
               engine.servers[finalServer] != nil {
                return .done(.route(server: finalServer,
                                    options: accumulated))
            }
            return .done(.unhandled(options: accumulated))
        }
    }

    // MARK: - 行解析

    struct ParsedLine {
        var condition: String
        var conditionTree: Condition
        var action: String
        var options: [String: String]
        var answers: [String]
        var exchange: DNSExchangeOptions
        var needsResponse: Bool
    }

    /// 条件预解析树（init 期构建）：叶子预计算
    /// 大写类型/小写值/qtype/rcode/正则，查询期
    /// 只求值。invalid 为段数不足（恒假）。
    indirect enum Condition {
        case final
        case invalid
        case and([Condition])
        case or([Condition])
        case not(Condition?)
        case leaf(type: String, value: String,
                  lowerValue: String, invert: Bool,
                  qtype: UInt16?, rcode: Int?,
                  regex: NSRegularExpression?)
    }

    private static let actionWords: Set<String> = [
        "REJECT", "REJECT-DROP", "PREDEFINED", "ROUTE",
        "ROUTE-OPTIONS", "EVALUATE", "RESPOND",
    ]

    func parseLine(_ parts: [String]) -> ParsedLine? {
        // 动作位置：首个等于动作词或已定义服务器名的段；
        // FINAL,server 形式动作在第二段。
        var actionIndex: Int?
        for (index, part) in parts.enumerated() where index > 0 {
            if Self.actionWords.contains(part.uppercased())
                || servers[part] != nil {
                actionIndex = index
                break
            }
        }
        guard let idx = actionIndex else { return nil }
        let condition = parts[..<idx].joined(separator: ",")
        let action = parts[idx].uppercased() == parts[idx]
            || Self.actionWords.contains(parts[idx].uppercased())
            ? parts[idx].uppercased() : parts[idx]
        var options: [String: String] = [:]
        var answers: [String] = []
        var exchange = DNSExchangeOptions()
        for part in parts[(idx + 1)...] {
            let kv = part.split(separator: "=", maxSplits: 1)
                .map(String.init)
            if kv.count == 2 {
                let key = kv[0].lowercased()
                let value = SurgeParser.unquote(kv[1])
                if key == "answer" || key == "ns" || key == "extra" {
                    answers.append(value)
                } else {
                    options[key] = value
                }
                switch key {
                case "disable-cache":
                    exchange.disableCache =
                        SurgeParser.parseBool(value) ?? false
                case "rewrite-ttl":
                    exchange.rewriteTTL = UInt32(value)
                case "timeout":
                    exchange.timeout = Self.parseDuration(value)
                case "client-subnet":
                    exchange.clientSubnet = value
                case "remove-client-subnet":
                    exchange.removeClientSubnet =
                        SurgeParser.parseBool(value) ?? false
                default: break
                }
            } else {
                options[part.lowercased()] = "true"
            }
        }
        let needs = condition.uppercased().contains("RESPONSE-")
            || condition.uppercased().contains("IP-CIDR")
            || condition.uppercased().contains("IP-IS-PRIVATE")
            || condition.uppercased().contains("IP-ACCEPT-ANY")
        return ParsedLine(
            condition: condition,
            conditionTree: Self.parseCondition(condition),
            action: action,
            options: options, answers: answers,
            exchange: exchange, needsResponse: needs)
    }

    static func parseDuration(_ raw: String) -> TimeInterval? {
        let s = raw.lowercased()
        if s.hasSuffix("ms"), let v = Double(s.dropLast(2)) {
            return v / 1000
        }
        if s.hasSuffix("s"), let v = Double(s.dropLast()) { return v }
        return Double(s)
    }

    // MARK: - 条件匹配

    /// 条件字符串 -> 预解析树（与原 conditionMatches
    /// 逐查询解析同口径：FINAL/AND/OR/NOT 前缀、
    /// 段切分、invert 扫描均在此完成一次）。
    static func parseCondition(_ condition: String) -> Condition {
        let trimmed = condition.trimmingCharacters(in: .whitespaces)
        let upper = trimmed.uppercased()
        if upper == "FINAL" { return .final }
        for op in ["AND", "OR", "NOT"] where upper.hasPrefix(op + ",") {
            let inner = String(trimmed.dropFirst(op.count + 1))
            let children = SurgeParser.logicalChildren(inner)
                .map(parseCondition)
            switch op {
            case "AND": return .and(children)
            case "OR": return .or(children)
            default: return .not(children.first)
            }
        }
        let parts = SurgeParser.splitTopLevel(trimmed)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count >= 2 else { return .invalid }
        let type = parts[0].uppercased()
        let value = SurgeParser.unquote(parts[1])
        let invert = parts.dropFirst(2).contains {
            $0.lowercased() == "invert=true"
        }
        return .leaf(
            type: type, value: value,
            lowerValue: value.lowercased(), invert: invert,
            qtype: type == "QUERY-TYPE"
                ? qtypeNumber(value) : nil,
            rcode: type == "RESPONSE-RCODE"
                ? rcodeNumber(value) : nil,
            regex: type == "DOMAIN-REGEX"
                ? RegexSafety.compile(value) : nil)
    }

    func conditionMatches(
        _ condition: String, question: DNSRuleQuestion,
        response: DNSEvaluatedResponse?,
        ruleSetContains: (String, String) -> Bool
    ) -> Bool {
        conditionMatches(
            Self.parseCondition(condition), question: question,
            response: response, ruleSetContains: ruleSetContains)
    }

    func conditionMatches(
        _ condition: Condition, question: DNSRuleQuestion,
        response: DNSEvaluatedResponse?,
        ruleSetContains: (String, String) -> Bool
    ) -> Bool {
        switch condition {
        case .final:
            return true
        case .invalid:
            return false
        case .and(let children):
            return children.allSatisfy {
                conditionMatches($0, question: question,
                                 response: response,
                                 ruleSetContains: ruleSetContains)
            }
        case .or(let children):
            return children.contains {
                conditionMatches($0, question: question,
                                 response: response,
                                 ruleSetContains: ruleSetContains)
            }
        case .not(let child):
            guard let child else { return false }
            return !conditionMatches(
                child, question: question, response: response,
                ruleSetContains: ruleSetContains)
        case .leaf(let type, let value, let lowerValue,
                   let invert, let qtype, let rcode, let regex):
            let result: Bool
            switch type {
            case "DOMAIN":
                result = question.name == lowerValue
            case "DOMAIN-SUFFIX":
                if lowerValue.hasPrefix(".") {
                    result = question.name.hasSuffix(lowerValue)
                } else {
                    result = question.name == lowerValue
                        || question.name.hasSuffix("." + lowerValue)
                }
            case "DOMAIN-KEYWORD":
                result = question.name.contains(lowerValue)
            case "DOMAIN-REGEX":
                if let regex {
                    result = RegexSafety.matches(
                        regex, in: question.name) != nil
                } else { result = false }
            case "QUERY-TYPE":
                result = qtype == question.qtype
            case "RULE-SET", "DOMAIN-SET", "GEOSITE":
                result = ruleSetContains(value, question.name)
            case "RESPONSE-RCODE":
                // 无响应恒假（不经 invert，与原实现一致）。
                guard let response else { return false }
                result = rcode == response.rcode
            case "IP-CIDR", "IP-CIDR6":
                guard let response else { return false }
                result = response.addresses.contains {
                    Self.cidrContains(network: value, ip: $0)
                }
            case "IP-IS-PRIVATE":
                guard let response else { return false }
                result = !response.addresses.isEmpty
                    && response.addresses.allSatisfy {
                        RuleEngine.isLocalDestination($0)
                    }
            case "IP-ACCEPT-ANY":
                result = response != nil
            default:
                result = false
            }
            return invert ? !result : result
        }
    }

    static func cidrContains(network: String, ip: String) -> Bool {
        // IP-CIDR 与 IP-CIDR6 共用此入口：必须同时支持 v4/v6，
        // 只走 ipv4 会让 IP-CIDR6 对 AAAA 应答恒不命中。
        RuleEngine.ipOrCIDRContains(network: network, ip: ip)
    }

    public static func qtypeNumber(_ name: String) -> UInt16? {
        if let n = UInt16(name) { return n }
        return ["A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12,
                "MX": 15, "TXT": 16, "AAAA": 28, "SRV": 33,
                "SVCB": 64, "HTTPS": 65, "ANY": 255][name.uppercased()]
    }

    public static func rcodeNumber(_ name: String) -> Int? {
        if let n = Int(name) { return n }
        return ["NOERROR": 0, "FORMERR": 1, "SERVFAIL": 2,
                "NXDOMAIN": 3, "NOTIMP": 4, "REFUSED": 5][
                    name.uppercased()]
    }
}
