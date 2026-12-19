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
    case respond(tag: String?)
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

/// EVALUATE 得到的响应摘要（供响应条件匹配）。
public struct DNSEvaluatedResponse: Sendable {
    public var rcode: Int
    public var addresses: [String]
    public init(rcode: Int, addresses: [String]) {
        self.rcode = rcode
        self.addresses = addresses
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

    public init(profile: Profile) {
        finalServer = profile.generalValue("dns-final")
        if let s = profile.generalValue("dns-strategy") {
            strategy = s.lowercased()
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

    /// 求值一条查询。evaluate 闭包执行 EVALUATE 的实际查询
    /// （返回响应摘要）；routeSetContains 供 RULE-SET 条件。
    public func evaluate(
        question: DNSRuleQuestion,
        ruleSetContains: (String, String) -> Bool = { _, _ in false },
        evaluate: (NamedDNSServer, DNSExchangeOptions)
            -> DNSEvaluatedResponse? = { _, _ in nil }
    ) -> DNSRuleAction {
        var accumulated = DNSExchangeOptions()
        var tagged: [String: DNSEvaluatedResponse] = [:]
        var anonymous: DNSEvaluatedResponse?
        for line in ruleLines {
            let parts = SurgeParser.splitTopLevel(line)
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count >= 2 else { continue }
            // 定位动作：最后一个非选项段或已知动作词。
            let parsed = parseLine(parts)
            guard let parsed else { continue }
            let binding = parsed.options["response-tag"]
                ?? parsed.options["match-response"]
            let boundResponse: DNSEvaluatedResponse?
            if let binding, binding != "true" {
                boundResponse = tagged[binding]
            } else if parsed.options["match-response"] == "true"
                        || parsed.needsResponse {
                boundResponse = anonymous
            } else {
                boundResponse = nil
            }
            if parsed.needsResponse, boundResponse == nil,
               parsed.action != "RESPOND" {
                continue
            }
            guard conditionMatches(
                parsed.condition, question: question,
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
                      let server = servers[name] else { continue }
                let response = evaluate(server, options)
                if let tag = parsed.options["tag"] {
                    if let response { tagged[tag] = response }
                } else {
                    anonymous = response
                }
                accumulated = options
                continue
            case "RESPOND":
                if let binding, binding != "true" {
                    return .respond(tag: binding)
                }
                return .respond(tag: nil)
            case "REJECT", "REJECT-DROP":
                let noDrop = parsed.options["no-drop"] == "true"
                var drop = parsed.action == "REJECT-DROP"
                    || parsed.options["method"] == "drop"
                if !drop, !noDrop {
                    // 30 秒内同规则拒绝超过 50 次改为丢弃。
                    lock.lock()
                    let now = Date()
                    var stamps = (rejectCounts[line] ?? [])
                        .filter { now.timeIntervalSince($0) < 30 }
                    stamps.append(now)
                    rejectCounts[line] = stamps
                    if stamps.count > 50 { drop = true }
                    lock.unlock()
                }
                return .reject(drop: drop, noDrop: noDrop)
            case "PREDEFINED":
                let rcode = parsed.options["rcode"] ?? "NOERROR"
                return .predefined(
                    rcode: rcode.uppercased(),
                    answers: parsed.answers)
            case "ROUTE":
                if let name = parsed.options["server"] {
                    return .route(server: name, options: options)
                }
                continue
            default:
                // 服务器名动作。
                if servers[parsed.action] != nil {
                    return .route(server: parsed.action,
                                  options: options)
                }
                issues.append("[DNS Rule] 未知动作 \(parsed.action)")
                continue
            }
        }
        if let finalServer, servers[finalServer] != nil {
            return .route(server: finalServer, options: accumulated)
        }
        return .unhandled(options: accumulated)
    }

    // MARK: - 行解析

    struct ParsedLine {
        var condition: String
        var action: String
        var options: [String: String]
        var answers: [String]
        var exchange: DNSExchangeOptions
        var needsResponse: Bool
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
        return ParsedLine(condition: condition, action: action,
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

    func conditionMatches(
        _ condition: String, question: DNSRuleQuestion,
        response: DNSEvaluatedResponse?,
        ruleSetContains: (String, String) -> Bool
    ) -> Bool {
        let trimmed = condition.trimmingCharacters(in: .whitespaces)
        let upper = trimmed.uppercased()
        if upper == "FINAL" { return true }
        for op in ["AND", "OR", "NOT"] where upper.hasPrefix(op + ",") {
            let inner = String(trimmed.dropFirst(op.count + 1))
            let children = SurgeParser.logicalChildren(inner)
            switch op {
            case "AND":
                return children.allSatisfy {
                    conditionMatches($0, question: question,
                                     response: response,
                                     ruleSetContains: ruleSetContains)
                }
            case "OR":
                return children.contains {
                    conditionMatches($0, question: question,
                                     response: response,
                                     ruleSetContains: ruleSetContains)
                }
            default:
                guard let first = children.first else { return false }
                return !conditionMatches(
                    first, question: question, response: response,
                    ruleSetContains: ruleSetContains)
            }
        }
        let parts = SurgeParser.splitTopLevel(trimmed)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard parts.count >= 2 else { return false }
        let type = parts[0].uppercased()
        let value = SurgeParser.unquote(parts[1])
        let invert = parts.dropFirst(2).contains {
            $0.lowercased() == "invert=true"
        }
        let result: Bool
        switch type {
        case "DOMAIN":
            result = question.name == value.lowercased()
        case "DOMAIN-SUFFIX":
            let v = value.lowercased()
            if v.hasPrefix(".") {
                result = question.name.hasSuffix(v)
            } else {
                result = question.name == v
                    || question.name.hasSuffix("." + v)
            }
        case "DOMAIN-KEYWORD":
            result = question.name.contains(value.lowercased())
        case "DOMAIN-REGEX":
            if let regex = RegexSafety.compile(value) {
                result = RegexSafety.matches(
                    regex, in: question.name) != nil
            } else { result = false }
        case "QUERY-TYPE":
            result = Self.qtypeNumber(value) == question.qtype
        case "RULE-SET", "DOMAIN-SET", "GEOSITE":
            result = ruleSetContains(value, question.name)
        case "RESPONSE-RCODE":
            guard let response else { return false }
            result = Self.rcodeNumber(value) == response.rcode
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
