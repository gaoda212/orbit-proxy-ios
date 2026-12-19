import Foundation
import UserNotifications

/// 规则匹配上下文：host/port 之外，各数据路径还能提供的事实。
/// - HTTP 代理：User-Agent、完整 URL（普通 HTTP）、PROTOCOL=HTTP/HTTPS、
///   IN-PORT=本地代理端口、SRC-IP/SRC-PORT=回环客户端地址；
/// - UDP/DNS：PROTOCOL=UDP（DNS 查询另标 DOH 仅当走 DoH 上游时由
///   调用方标注）、SRC-IP/SRC-PORT=TUN 包源地址；
/// - tun2socks TCP：PROTOCOL=TCP、SRC-IP/SRC-PORT（桥接提供时）。
/// 上下文缺失时对应规则不命中，不假装。
public struct RuleMatchContext: Equatable, Sendable {
    public var userAgent: String?
    public var url: String?
    /// HTTP / HTTPS / TCP / UDP / DOH（大小写不敏感比较）。
    public var protocolName: String?
    /// 入站端口（本地代理监听端口等），供 IN-PORT。
    public var inboundPort: Int?
    public var sourceIP: String?
    public var sourcePort: Int?
    /// 网络类型 WIFI / CELLULAR / WIRED，供 subnet 组 TYPE 条件。
    public var networkType: String?
    /// 当前 Wi-Fi SSID（NEHotspotNetwork 取得，需 wifi-info
    /// entitlement + 位置/VPN 条件；取不到 nil 优雅降级）。
    public var ssid: String?
    /// 当前 Wi-Fi BSSID（同上）。
    public var bssid: String?
    /// TLS SNI / HTTP Host（extended-matching 用）。
    public var sni: String?
    public var hostHeader: String?
    /// 蜂窝运营商名 / 无线电技术（CELLULAR-* 规则，iOS）。
    public var cellularCarrier: String?
    public var cellularRadio: String?
    /// 当前网络所在国家码（GEOIP,REGION，Pipe Direct Region）。
    public var regionCode: String?
    public init(userAgent: String? = nil, url: String? = nil,
                protocolName: String? = nil, inboundPort: Int? = nil,
                sourceIP: String? = nil, sourcePort: Int? = nil,
                networkType: String? = nil,
                ssid: String? = nil,
                bssid: String? = nil,
                sni: String? = nil,
                hostHeader: String? = nil,
                cellularCarrier: String? = nil,
                cellularRadio: String? = nil,
                regionCode: String? = nil) {
        self.userAgent = userAgent
        self.url = url
        self.protocolName = protocolName
        self.inboundPort = inboundPort
        self.sourceIP = sourceIP
        self.sourcePort = sourcePort
        self.networkType = networkType
        self.ssid = ssid
        self.bssid = bssid
        self.sni = sni
        self.hostHeader = hostHeader
        self.cellularCarrier = cellularCarrier
        self.cellularRadio = cellularRadio
        self.regionCode = regionCode
    }
    public static let none = RuleMatchContext()
}

/// SCRIPT 规则求值请求（传给 type=rule 脚本的 $request 子集）。
public struct RuleScriptRequest: Equatable, Sendable {
    public let scriptName: String
    public let host: String
    public let port: Int?
    public let context: RuleMatchContext
    public init(scriptName: String, host: String, port: Int?,
                context: RuleMatchContext) {
        self.scriptName = scriptName
        self.host = host
        self.port = port
        self.context = context
    }
}

/// 规则引擎：按配置顺序逐条匹配，返回策略名，再把策略组解析到具体节点。
public final class RuleEngine: @unchecked Sendable {
    // 线程安全：代理转发（多队列）、UDP/DNS、测速任务、远程资源刷新会
    // 并发读写本类状态，全部经递归锁保护（resolve 递归展开策略组，
    // 普通 NSLock 会自死锁，故用 NSRecursiveLock）。
    private let lock = NSRecursiveLock()
    private var _profile: Profile
    private var _selections: [String: String] = [:]
    private var _ruleSets: [String: [Rule]] = [:]
    private var _latencies: [String: Int] = [:]
    private var _geoIP: GeoIPDatabase?
    /// 域名->IP 解析缓存（DNSService 填充，GEOIP/IP-CIDR 域名匹配用）。
    private var _domainIPs: [String: String] = [:]
    public func recordResolvedIP(domain: String, ip: String) {
        lock.lock()
        if _domainIPs.count > 4096 { _domainIPs.removeAll() }
        _domainIPs[domain.lowercased()] = ip
        lock.unlock()
    }
    /// 本次求值是否发生 DNS 解析失败（dns-failed 语义）。
    private var dnsFailedInEvaluation = false
    func resolvedIP(for host: String, rule: Rule) -> String? {
        if GeoIPDatabase.isIPAddress(host) { return host }
        if rule.options["no-resolve"] == "true" { return nil }
        if let cached = _domainIPs[host.lowercased()] { return cached }
        // 手册：IP 类规则对域名触发一次 DNS 解析后继续求值。
        // requires-resolve 的 SCRIPT 规则同理在 matches 内处理。
        if let resolver = _dnsResolver {
            if let ip = resolver(host) {
                if _domainIPs.count > 4096 { _domainIPs.removeAll() }
                _domainIPs[host.lowercased()] = ip
                return ip
            }
            dnsFailedInEvaluation = true
        }
        return nil
    }
    private var _asnDatabase: GeoIPDatabase?
    /// load-balance 轮询计数（组名 -> 下一个序号）。
    private var loadBalanceCounters: [String: Int] = [:]
    /// load-balance persistent=true 时同目标固定成员（组|host -> 成员名）。
    /// 内存缓存 + App Group 持久化（跨进程/重启保持，24h 过期），
    /// 见 LoadBalanceStickyStore。
    private var loadBalanceSticky: [String: String] = [:]
    /// smart 组平滑加权轮询当前权重（组名 -> 成员名 -> 当前值）。
    private var smartCurrentWeights: [String: [String: Double]] = [:]
    /// smart 组同目标亲和（组|host -> 成员名）：成员仍在同档
    /// 容差内时不换出口，避免同站连接 IP 跳变。
    private var smartSticky: [String: String] = [:]
    /// 节点延迟历史统计（EWMA/抖动/连续失败），smart 评分用。
    private var _latencyStats: [String: NodeLatencyStats] = [:]
    /// Explain Route 的 resolve 追踪（仅 explain 期间非 nil）。
    private var _resolveTrace: [String]?
    /// 规则命中计数（规则原文 -> 次数），持久化见 RuleHitCountStore。
    private var _hitCounts: [String: Int]?
    private var hitsSinceSave = 0
    /// SCRIPT 规则同步求值器（SharedConfig 注入脚本引擎实现）；
    /// nil 时 SCRIPT 规则不命中并只提示一次。
    private var _scriptEvaluator: ((RuleScriptRequest) -> Bool)?
    private var didLogMissingScriptEvaluator = false
    /// 出站模式：rule（按规则，默认）/ direct（全部直连）/
    /// global-proxy（全部走主策略组）。$surge.setOutboundMode 设置。
    private var _outboundMode = "rule"
    /// 临时规则条目（规则 + 到期 + 断开清除标记）；求值时
    /// 逐条查到期，长驻 Tunnel 不必等重载才失效。
    private var _temporaryRules: [TemporaryRuleEntry] = []
    private var _avoidedPolicies: Set<String> = []
    private var _groupOverrides: [String: String] = [:]
    private var _globalPolicy: String?
    /// IP 类规则触发的同步 DNS 解析回调（手册：求值暂停在首条
    /// IP 规则处做一次解析）；返回 nil 表示解析失败。
    private var _dnsResolver: ((String) -> String?)?
    private var didLogMissingASN = false
    /// 无库提示是否已打过：只提示一次，注入/更换库后重置，避免刷屏。
    private var didLogMissingGeoIP = false
    /// URL-REGEX 编译缓存（pattern -> 正则，nil 为不安全/无效）。
    private var regexCache: [String: NSRegularExpression?] = [:]

    public private(set) var profile: Profile {
        get { lock.lock(); defer { lock.unlock() }; return _profile }
        set { lock.lock(); defer { lock.unlock() }; _profile = newValue }
    }
    /// select 组的当前选择（App 修改后同步到共享配置；Tunnel 启动时读入）。
    public var selections: [String: String] {
        get { lock.lock(); defer { lock.unlock() }; return _selections }
        set { lock.lock(); defer { lock.unlock() }; _selections = newValue }
    }
    /// RULE-SET / DOMAIN-SET 展开后的子规则，key 为规则集 URL（RemoteResources 填充）。
    public var ruleSets: [String: [Rule]] {
        get { lock.lock(); defer { lock.unlock() }; return _ruleSets }
        set { lock.lock(); defer { lock.unlock() }; _ruleSets = newValue }
    }
    /// 节点延迟（毫秒），key 为节点名；url-test / fallback 据此选优（LatencyTester 填充）。
    public var latencies: [String: Int] {
        get { lock.lock(); defer { lock.unlock() }; return _latencies }
        set {
            lock.lock(); defer { lock.unlock() }
            _latencies = newValue
            for (name, value) in newValue {
                recordLatencySampleLocked(name: name, ms: value)
            }
        }
    }

    /// 节点延迟历史统计（smart 评分与诊断展示用）。
    public var latencyStats: [String: NodeLatencyStats] {
        lock.lock(); defer { lock.unlock() }
        return _latencyStats
    }

    private func recordLatencySampleLocked(name: String, ms: Int) {
        var stats = _latencyStats[name] ?? NodeLatencyStats()
        let sample = Double(max(1, ms))
        if stats.samples == 0 {
            stats.ewmaMs = sample
            stats.jitterMs = 0
        } else {
            let deviation = abs(sample - stats.ewmaMs)
            stats.jitterMs = stats.jitterMs * 0.65
                + deviation * 0.35
            stats.ewmaMs = stats.ewmaMs * 0.65 + sample * 0.35
        }
        stats.samples += 1
        stats.consecutiveFailures = 0
        stats.lastMs = ms
        stats.updatedAt = Date()
        _latencyStats[name] = stats
    }
    /// GeoIP 数据库，GEOIP 规则据此查国家码（GeoIPStore 加载后注入）。
    /// 为 nil 时 GEOIP 永不命中（域名目标同样不命中，不做 DNS 解析）。
    public var geoIP: GeoIPDatabase? {
        get { lock.lock(); defer { lock.unlock() }; return _geoIP }
        set {
            lock.lock(); defer { lock.unlock() }
            _geoIP = newValue
            didLogMissingGeoIP = false
        }
    }

    /// ASN 数据库（[General] asn-db-url），IP-ASN 规则据此查 ASN 号。
    /// 为 nil 时 IP-ASN 永不命中（默认内置 DB-IP ASN Lite，
    /// asn-db-url 可覆盖，=none 关闭）。
    public var asnDatabase: GeoIPDatabase? {
        get { lock.lock(); defer { lock.unlock() }; return _asnDatabase }
        set {
            lock.lock(); defer { lock.unlock() }
            _asnDatabase = newValue
            didLogMissingASN = false
        }
    }

    public var scriptEvaluator: ((RuleScriptRequest) -> Bool)? {
        get { lock.lock(); defer { lock.unlock() }; return _scriptEvaluator }
        set {
            lock.lock(); defer { lock.unlock() }
            _scriptEvaluator = newValue
            didLogMissingScriptEvaluator = false
        }
    }

    public var outboundMode: String {
        get { lock.lock(); defer { lock.unlock() }; return _outboundMode }
        set {
            lock.lock(); defer { lock.unlock() }
            let normalized = newValue.lowercased() == "proxy"
                ? "global-proxy" : newValue.lowercased()
            _outboundMode = ["rule", "direct", "global-proxy"]
                .contains(normalized) ? normalized : "rule"
        }
    }

    /// 临时规则（优先于 [Rule]，不写回配置）。
    public var temporaryRules: [Rule] {
        get {
            lock.lock(); defer { lock.unlock() }
            pruneTemporaryRulesLocked()
            return _temporaryRules.map(\.rule)
        }
        set {
            lock.lock(); defer { lock.unlock() }
            _temporaryRules = newValue.map {
                TemporaryRuleEntry(rule: $0, expiresAt: nil,
                                   clearOnDisconnect: false)
            }
        }
    }

    /// 带到期/断开清除语义地装载临时规则（SharedConfig 用）。
    public func applyTemporaryRules(_ rules: [TemporaryRule]) {
        lock.lock(); defer { lock.unlock() }
        _temporaryRules = rules.compactMap { temporary in
            SurgeParser.parse(
                "[Rule]\n\(temporary.raw)\nFINAL,DIRECT")
                .profile.rules.first.map {
                    TemporaryRuleEntry(
                        rule: $0, expiresAt: temporary.expiresAt,
                        clearOnDisconnect:
                            temporary.clearOnDisconnect)
                }
        }
        pruneTemporaryRulesLocked()
    }

    /// 断开 VPN 时调用：清除标记了 clearOnDisconnect 的
    /// 临时规则（其余保留至到期）。返回清除条数。
    @discardableResult
    public func clearTemporaryRulesOnDisconnect() -> Int {
        lock.lock(); defer { lock.unlock() }
        let before = _temporaryRules.count
        _temporaryRules.removeAll { $0.clearOnDisconnect }
        return before - _temporaryRules.count
    }

    private func pruneTemporaryRulesLocked(
        now: Date = Date()) {
        _temporaryRules.removeAll {
            $0.expiresAt.map { $0 <= now } ?? false
        }
    }
    /// 自动组回避标记（Temporary Avoidance）。
    public var avoidedPolicies: Set<String> {
        get { lock.lock(); defer { lock.unlock() }
              return _avoidedPolicies }
        set { lock.lock(); defer { lock.unlock() }
              _avoidedPolicies = newValue }
    }
    /// 自动组临时覆盖选择（Temporary Override）。
    public var groupOverrides: [String: String] {
        get { lock.lock(); defer { lock.unlock() }
              return _groupOverrides }
        set { lock.lock(); defer { lock.unlock() }
              _groupOverrides = newValue }
    }
    /// Global 模式选定策略（/v1/outbound/global）。
    public var globalPolicy: String? {
        get { lock.lock(); defer { lock.unlock() }
              return _globalPolicy }
        set { lock.lock(); defer { lock.unlock() }
              _globalPolicy = newValue }
    }
    public var dnsResolver: ((String) -> String?)? {
        get { lock.lock(); defer { lock.unlock() }
              return _dnsResolver }
        set { lock.lock(); defer { lock.unlock() }
              _dnsResolver = newValue }
    }

    public init(profile: Profile) {
        self._profile = profile
        Upstream.registerNodes(profile.proxies)
        Upstream.registerKeystore(profile: profile)
        for g in profile.groups where g.kind == .select {
            if let s = g.selected { _selections[g.name] = s }
        }
    }

    public func update(profile: Profile) {
        self.profile = profile
        Upstream.registerNodes(profile.proxies)
        Upstream.registerKeystore(profile: profile)
    }

    /// 原子合并一轮测速结果：成功更新、失败（tested 中无结果）删除旧值。
    /// 避免调用方「读整表→改→写回」与转发线程并发时互相覆盖。
    public func mergeLatencies(results: [String: Int], testedNames: Set<String>) {
        lock.lock(); defer { lock.unlock() }
        for name in testedNames where results[name] == nil {
            _latencies.removeValue(forKey: name)
            var stats = _latencyStats[name] ?? NodeLatencyStats()
            stats.consecutiveFailures += 1
            stats.updatedAt = Date()
            _latencyStats[name] = stats
        }
        _latencies.merge(results) { _, new in new }
        for (name, value) in results {
            recordLatencySampleLocked(name: name, ms: value)
        }
    }

    /// 对一个目标主机（域名或 IP 字面量）做决策，返回最终节点。
    /// - Parameter host: 目标主机名或 IP 字符串（不含端口）。
    public func decide(host: String, port: Int? = nil,
                       context: RuleMatchContext = .none) -> ProxyNode {
        let policy = matchPolicy(host: host.lowercased(), port: port,
                                 context: context)
        return resolve(policy: policy, depth: 0,
                       targetHost: host.lowercased(), context: context)
    }

    /// 返回命中的策略名（未命中且无 FINAL 时返回 DIRECT）。
    public func matchPolicy(host: String, port: Int? = nil,
                            context: RuleMatchContext = .none) -> String {
        matchedRule(host: host, port: port, context: context)?.policy ?? "DIRECT"
    }

    /// 返回命中的规则（RULE-SET/DOMAIN-SET 命中时返回该条本身）；无命中返回 nil。
    /// port 供 DEST-PORT 规则匹配，nil 时该类规则不命中；
    /// context 供 USER-AGENT / URL-REGEX 匹配，缺失时该类规则不命中。
    public func matchedRule(host: String, port: Int? = nil,
                            context: RuleMatchContext = .none) -> Rule? {
        lock.lock(); defer { lock.unlock() }
        let h = host.lowercased()
        dnsFailedInEvaluation = false
        // 临时规则优先于 [Rule]（Pipe/Surge CLI rule temp），
        // 到期条目求值时即失效。
        pruneTemporaryRulesLocked()
        for entry in _temporaryRules
        where matches(entry.rule, host: h, port: port,
                      context: context) {
            return entry.rule
        }
        // pre-matching 规则优先于普通规则顺序求值。
        let ordered = _profile.rules.filter {
            $0.options["pre-matching"] == "true"
        } + _profile.rules.filter {
            $0.options["pre-matching"] != "true"
        }
        var finalRule: Rule?
        for rule in ordered {
            if rule.type == "FINAL" { finalRule = rule; continue }
            if matches(rule, host: h, port: port, context: context) {
                return rule
            }
            // 手册：DNS 解析失败时求值中止并报错，除非 FINAL
            // 带 dns-failed，此时用 FINAL 策略。
            if dnsFailedInEvaluation {
                if let final = _profile.rules.first(
                    where: { $0.type == "FINAL" }),
                   final.options["dns-failed"] == "true" {
                    return final
                }
                // 无 dns-failed：以 REJECT 表达 DNS 失败中止，
                // 不静默落到 FINAL/DIRECT 泄漏。
                return Rule(type: "FINAL", value: "",
                            policy: "REJECT",
                            raw: "DNS-FAILED,REJECT")
            }
        }
        return finalRule
    }

    /// 规则集子规则解析：内置 SYSTEM/LAN、[Ruleset <name>]
    /// 内联、外部缓存（_ruleSets）；嵌套深度上限 8、环检测。
    func ruleSetSubrules(named name: String, depth: Int,
                         visiting: Set<String>) -> [Rule]? {
        guard depth <= 8, !visiting.contains(name) else { return nil }
        if let builtin = BuiltinRulesets.rules(named: name) {
            return builtin
        }
        if let inline = _profile.rulesetSections[name] {
            return inline
        }
        return _ruleSets[name]
    }

    func matchesRuleSet(_ rule: Rule, host: String, port: Int?,
                        context: RuleMatchContext,
                        depth: Int = 0,
                        visiting: Set<String> = []) -> Bool {
        guard let subs = ruleSetSubrules(
            named: rule.value, depth: depth, visiting: visiting)
        else { return false }
        var nextVisiting = visiting
        nextVisiting.insert(rule.value)
        // 整集参数传播：no-resolve / extended-matching。
        let propagateNoResolve = rule.options["no-resolve"] == "true"
        let propagateExtended =
            rule.options["extended-matching"] == "true"
            || subs.contains {
                $0.options["extended-matching"] == "true"
            }
        return subs.contains { sub in
            var effective = sub
            if propagateNoResolve || propagateExtended {
                var options = sub.options
                if propagateNoResolve { options["no-resolve"] = "true" }
                if propagateExtended {
                    options["extended-matching"] = "true"
                }
                effective = Rule(type: sub.type, value: sub.value,
                                 policy: sub.policy, raw: sub.raw,
                                 options: options,
                                 subrules: sub.subrules)
            }
            if effective.type == "RULE-SET"
                || effective.type == "DOMAIN-SET" {
                return matchesRuleSet(
                    effective, host: host, port: port,
                    context: context, depth: depth + 1,
                    visiting: nextVisiting)
            }
            return matches(effective, host: host, port: port,
                           context: context)
        }
    }

    /// 完整决策：节点 + 命中规则原文（供日志）。
    /// countHit=true 时计入规则命中计数（Tunnel 真实流量路径）；
    /// 规则查询/预览类调用应传 false，避免污染统计。
    public func decision(host: String, port: Int? = nil,
                         context: RuleMatchContext = .none,
                         countHit: Bool = true)
        -> (node: ProxyNode, rule: String) {
        lock.lock(); defer { lock.unlock() }
        // [SSID Setting] suspend=true：命中网络整体直连
        // （家用 Wi-Fi 暂停代理）。SSID 取不到时不生效。
        if _profile.isSuspended(ssid: context.ssid,
                                bssid: context.bssid,
                                networkType: context.networkType) {
            return (.direct, "SSID-SETTING-SUSPEND")
        }
        if _outboundMode == "direct" {
            return (.direct, "OUTBOUND-DIRECT")
        }
        if _outboundMode == "global-proxy" {
            // Pipe Global：本地目的地（私网/回环/链路本地/CGNAT/
            // 组播/.local/单标签名）仍直连。
            if Self.isLocalDestination(host) {
                return (.direct, "OUTBOUND-GLOBAL-LOCAL-DIRECT")
            }
            let policy = _globalPolicy
                ?? _profile.groups.first { $0.kind == .select }?.name
                ?? _profile.rules.last { $0.type == "FINAL" }?.policy
                ?? "DIRECT"
            return (resolve(policy: policy, depth: 0,
                            targetHost: host.lowercased(), context: context),
                    "OUTBOUND-GLOBAL-PROXY")
        }
        let rule = matchedRule(host: host, port: port, context: context)
        if countHit, let rule {
            recordHitLocked(ruleRaw: rule.raw)
        }
        if let rule {
            // 手册 notification-text / notification-interval
            // （默认 300s）；notification=true 为旧兼容形。
            if let text = rule.options["notification-text"] {
                let interval = rule.options["notification-interval"]
                    .flatMap(Double.init) ?? 300
                Self.notifyRuleHit(host: host, rule: rule.raw,
                                   text: text, interval: interval)
            } else if rule.options["notification"] == "true" {
                Self.notifyRuleHit(host: host, rule: rule.raw,
                                   text: nil, interval: 300)
            }
        }
        return (resolve(policy: rule?.policy ?? "DIRECT", depth: 0,
                        targetHost: host.lowercased(),
                        context: context),
                rule?.raw ?? "FINAL,DIRECT")
    }

    public static func isLocalDestination(_ host: String) -> Bool {
        let h = host.trimmingCharacters(in: .whitespaces).lowercased()
        // IP 字面量先按网段判定：裸 IPv6 不含 "."，不能落入
        // 下面的单标签主机名分支，否则公网 IPv6 会被误判本地
        // （global-proxy 绕过、IP-IS-PRIVATE 误命中）。
        if let ip = ipv4(h) {
            return ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10",
                    "127.0.0.0/8", "169.254.0.0/16",
                    "172.16.0.0/12", "192.168.0.0/16",
                    "224.0.0.0/4"].contains {
                cidrContains(network: $0, ip: ip)
            }
        }
        if ipv6Bytes(h) != nil {
            return ["::1/128", "fc00::/7", "fe80::/10",
                    "ff00::/8"].contains {
                ipv6CIDRContains(network: $0, host: h)
            }
        }
        if h.hasSuffix(".local") { return true }
        // 单标签主机名（printer / localhost）：含冒号的不是
        // 主机名（多为非法 IPv6 字面量），不按本地处理。
        return !h.isEmpty && !h.contains(".") && !h.contains(":")
    }

    func matches(_ rule: Rule, host: String, port: Int? = nil,
                 context: RuleMatchContext = .none) -> Bool {
        let v = rule.value.lowercased()
        switch rule.type {
        case "AND":
            return !rule.subrules.isEmpty && rule.subrules.allSatisfy {
                matches($0, host: host, port: port, context: context)
            }
        case "OR":
            return rule.subrules.contains {
                matches($0, host: host, port: port, context: context)
            }
        case "NOT":
            guard rule.subrules.count == 1 else { return false }
            return !matches(rule.subrules[0], host: host, port: port,
                            context: context)
        case "RULE-SET", "DOMAIN-SET":
            return matchesRuleSet(rule, host: host, port: port,
                                  context: context)
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
             "DOMAIN-WILDCARD", "DOMAIN-REGEX":
            // extended-matching：同时匹配 TLS SNI 与 HTTP Host。
            var hosts = [host]
            if rule.options["extended-matching"] == "true" {
                if let sni = context.sni { hosts.append(sni.lowercased()) }
                if let hh = context.hostHeader {
                    hosts.append(hh.lowercased())
                }
            }
            return hosts.contains { candidate in
                switch rule.type {
                case "DOMAIN": return candidate == v
                case "DOMAIN-SUFFIX":
                    return candidate == v
                        || candidate.hasSuffix("." + v)
                case "DOMAIN-KEYWORD": return candidate.contains(v)
                case "DOMAIN-WILDCARD":
                    return Self.domainWildcardMatch(
                        pattern: rule.value, host: candidate)
                default:
                    guard let regex = compiledRegex(rule.value)
                    else { return false }
                    return RegexSafety.matches(regex, in: candidate)
                        != nil
                }
            }
        case "HOSTNAME-TYPE":
            switch v.uppercased() {
            case "DOMAIN": return !GeoIPDatabase.isIPAddress(host)
            case "IP", "IP-ADDRESS":
                return GeoIPDatabase.isIPAddress(host)
            case "IPV4": return Self.ipv4(host) != nil
            case "IPV6": return host.contains(":")
                && GeoIPDatabase.isIPAddress(host)
            case "SIMPLE", "SIMPLE-HOSTNAME":
                // 裸 IPv6 无 "."，但它是 IP 字面量不是简单主机名。
                return !host.contains(".") && !host.contains(":")
                    && !GeoIPDatabase.isIPAddress(host)
            default: return false
            }
        case "CELLULAR-CARRIER":
            guard let carrier = context.cellularCarrier
            else { return false }
            return Self.wildcardMatch(pattern: rule.value,
                                      value: carrier)
        case "CELLULAR-RADIO":
            guard let radio = context.cellularRadio else { return false }
            return radio.caseInsensitiveCompare(rule.value)
                == .orderedSame
        case "IP-CIDR":
            guard let ip = resolvedIP(for: host, rule: rule) else {
                return false
            }
            return Self.ipv4(ip).map {
                Self.cidrContains(network: v, ip: $0)
            } ?? false
        case "IP-CIDR6":
            guard let ip = resolvedIP(for: host, rule: rule) else {
                return false
            }
            return Self.ipv6CIDRContains(network: v, host: ip)
        case "SUBNET":
            // SUBNET,SSID:MyHome,DIRECT / SUBNET,TYPE:WIFI,DIRECT
            let snapshot = NetworkSnapshot(
                ssid: context.ssid, bssid: context.bssid,
                networkType: context.networkType)
            return Self.subnetExpressionMatches(rule.value,
                                                snapshot: snapshot)
        case "FINAL": return true
        case "GEOIP":
            // IP 字面量或已解析域名（DNS 缓存）查库；no-resolve 时
            // 域名不命中。GEOIP,UNKNOWN：无库或查不到时命中。
            guard let ip = resolvedIP(for: host, rule: rule) else {
                return rule.value.uppercased() == "UNKNOWN"
            }
            guard let geoIP = _geoIP else {
                if rule.value.uppercased() == "UNKNOWN" { return true }
                if !didLogMissingGeoIP {
                    didLogMissingGeoIP = true
                    OrbitLog.warn(.rule, "GEOIP 规则无可用数据库"
                          + "（内置库未打包或 geoip-db-url=none），GEOIP 不命中")
                }
                return false
            }
            guard let code = geoIP.countryCode(forIP: ip) else {
                return rule.value.uppercased() == "UNKNOWN"
            }
            if rule.value.uppercased() == "REGION" {
                // Pipe GEOIP,REGION：与当前网络所在国家相同。
                guard let region = context.regionCode
                    ?? _profile.generalValue("direct-region")
                else { return false }
                return code.caseInsensitiveCompare(region)
                    == .orderedSame
            }
            return code.caseInsensitiveCompare(rule.value) == .orderedSame
        case "IP-ASN":
            guard let ip = resolvedIP(for: host, rule: rule) else {
                return rule.value.uppercased() == "UNKNOWN"
            }
            guard let asnDatabase = _asnDatabase else {
                if rule.value.uppercased() == "UNKNOWN" { return true }
                if !didLogMissingASN {
                    didLogMissingASN = true
                    OrbitLog.warn(.rule, "IP-ASN 规则无可用数据库"
                          + "（内置库未打包或 asn-db-url=none），IP-ASN 不命中")
                }
                return false
            }
            guard let info = asnDatabase.asnInfo(forIP: ip) else {
                return rule.value.uppercased() == "UNKNOWN"
            }
            let wanted = rule.value.uppercased()
                .replacingOccurrences(of: "AS", with: "")
            return UInt64(wanted) == info.number
        case "DEST-PORT":
            guard let port else { return false }
            return Self.portExpressionMatches(rule.value, port: port)
        case "SRC-PORT":
            guard let sourcePort = context.sourcePort else { return false }
            return Self.portExpressionMatches(rule.value, port: sourcePort)
        case "IN-PORT":
            guard let inboundPort = context.inboundPort else { return false }
            return Self.portExpressionMatches(rule.value, port: inboundPort)
        case "SRC-IP":
            guard let sourceIP = context.sourceIP else { return false }
            return Self.ipOrCIDRContains(network: rule.value, ip: sourceIP)
        case "PROTOCOL":
            guard let protocolName = context.protocolName else { return false }
            return protocolName.uppercased() == rule.value.uppercased()
        case "SCRIPT":
            if rule.options["requires-resolve"] == "true" {
                _ = resolvedIP(for: host, rule: rule)
            }
            guard let evaluator = _scriptEvaluator else {
                if !didLogMissingScriptEvaluator {
                    didLogMissingScriptEvaluator = true
                    OrbitLog.warn(.script, "SCRIPT 规则 \(rule.value) 无脚本求值器"
                          + "（脚本未预取或类型非 rule），不命中")
                }
                return false
            }
            return evaluator(RuleScriptRequest(
                scriptName: rule.value, host: host, port: port,
                context: context))
        case "USER-AGENT":
            // Surge 语义：* / ? 通配、大小写不敏感、全串匹配
            // （如 *MicroMessenger*）。无 UA 上下文不命中。
            guard let ua = context.userAgent, !ua.isEmpty else { return false }
            return Self.wildcardMatch(pattern: rule.value, value: ua)
        case "URL-REGEX":
            // 完整 URL 上正则搜索；仅普通 HTTP 请求有 URL。
            guard let url = context.url, !url.isEmpty,
                  let regex = compiledRegex(rule.value) else { return false }
            return RegexSafety.matches(regex, in: url) != nil
        case "PROCESS-NAME", "DEVICE-NAME", "MAC-ADDRESS":
            // iOS 无公开 API 取得进程名/设备名/MAC，永不命中；
            // 配置校验会明确警告，不假装实现。
            return false
        default:
            return false
        }
    }

    /// 端口表达式：单端口、范围 8000-9000、> < >= <= 比较。
    public static func portExpressionMatches(_ expression: String,
                                             port: Int) -> Bool {
        let text = expression.trimmingCharacters(in: .whitespaces)
        for (prefix, compare) in [(">=", { (a: Int, b: Int) in a >= b }),
                                  ("<=", { (a: Int, b: Int) in a <= b }),
                                  (">", { (a: Int, b: Int) in a > b }),
                                  ("<", { (a: Int, b: Int) in a < b })] {
            if text.hasPrefix(prefix) {
                guard let value = Int(text.dropFirst(prefix.count)),
                      (0...65535).contains(value) else { return false }
                return compare(port, value)
            }
        }
        let seg = text.split(separator: "-")
        if seg.count == 1, let p = Int(seg[0]) {
            return (0...65535).contains(p) && port == p
        }
        if seg.count == 2, let lo = Int(seg[0]), let hi = Int(seg[1]) {
            return (min(lo, hi)...max(lo, hi)).contains(port)
        }
        return false
    }

    /// BSSID 规范化：去分隔符（: - .）转大写，使
    /// aa:bb:cc:dd:ee:ff 与 AA-BB-CC-DD-EE-FF 等价。
    public static func normalizeBSSID(_ bssid: String) -> String {
        bssid.uppercased().filter { $0.isHexDigit }
    }

    /// SUBNET 规则 / [SSID Setting] 的网络条件表达式：
    /// SSID:<name> / BSSID:<mac> / TYPE:WIFI|CELLULAR|WIRED
    /// （前缀大小写不敏感；SSID 大小写不敏感比较，与
    /// subnet 组选路一致）。快照对应字段未取得（nil）时
    /// 不命中——优雅降级，不误判。ROUTER/MCCMNC/default
    /// 等无公开 API 或非条件表达式一律不命中。
    public static func subnetExpressionMatches(
        _ expression: String, snapshot: NetworkSnapshot) -> Bool {
        let text = expression.trimmingCharacters(in: .whitespaces)
        guard let colon = text.firstIndex(of: ":") else {
            return false
        }
        let kind = text[..<colon].uppercased()
        let value = String(text[text.index(after: colon)...])
            .trimmingCharacters(in: .whitespaces)
        guard !value.isEmpty else { return false }
        switch kind {
        case "SSID":
            guard let ssid = snapshot.ssid else { return false }
            return ssid.caseInsensitiveCompare(value) == .orderedSame
        case "BSSID":
            guard let bssid = snapshot.bssid else { return false }
            let normalized = normalizeBSSID(bssid)
            return !normalized.isEmpty
                && normalized == normalizeBSSID(value)
        case "TYPE":
            guard let networkType = snapshot.networkType else {
                return false
            }
            let wanted = value.uppercased() == "WI-FI"
                ? "WIFI" : value.uppercased()
            return networkType.uppercased() == wanted
        default:
            return false
        }
    }

    public static func isValidPortExpression(_ expression: String) -> Bool {
        let text = expression.trimmingCharacters(in: .whitespaces)
        for prefix in [">=", "<=", ">", "<"] where text.hasPrefix(prefix) {
            guard let value = Int(text.dropFirst(prefix.count)) else {
                return false
            }
            return (0...65535).contains(value)
        }
        let seg = text.split(separator: "-")
        if seg.count == 1, let p = Int(seg[0]) {
            return (0...65535).contains(p)
        }
        if seg.count == 2, let lo = Int(seg[0]), let hi = Int(seg[1]) {
            return (0...65535).contains(lo) && (0...65535).contains(hi)
        }
        return false
    }

    /// IP 或 CIDR（v4/v6）是否包含目标 IP；无 / 时按单地址
    /// 精确匹配（按解析后字节比较，压缩/展开/大小写/方括号/
    /// zone id 等写法等价，不做字符串相等）。
    public static func ipOrCIDRContains(network: String, ip: String) -> Bool {
        let text = network.trimmingCharacters(in: .whitespaces)
        let target = ip.trimmingCharacters(in: .whitespaces)
        if !text.contains("/") {
            if let a = ipv6Bytes(text), let b = ipv6Bytes(target) {
                return a == b
            }
            if let a = ipv4(text), let b = ipv4(target) {
                return a == b
            }
            return text.lowercased() == target.lowercased()
        }
        if let value = ipv4(target) {
            return cidrContains(network: text, ip: value)
        }
        return ipv6CIDRContains(network: text, host: target)
    }

    public static func isValidIPOrCIDR(_ value: String) -> Bool {
        let text = value.trimmingCharacters(in: .whitespaces)
        if !text.contains("/") {
            return GeoIPDatabase.isIPAddress(text)
        }
        // 严格切分：fd00:://8、fd00::/8/、/8 均非法，
        // 不能靠 split 省略空段蒙混过关。
        let seg = text.split(separator: "/",
                             omittingEmptySubsequences: false)
        guard seg.count == 2,
              let bits = prefixBits(String(seg[1])) else { return false }
        if ipv4(String(seg[0])) != nil { return (0...32).contains(bits) }
        if ipv6Bytes(String(seg[0])) != nil { return (0...128).contains(bits) }
        return false
    }

    /// CIDR 前缀长度：仅十进制数字（拒绝 +8 / -1 / 8x 等
    /// Int() 会放行或误读的写法），范围由调用方按地址族校验。
    static func prefixBits(_ s: String) -> Int? {
        let text = s.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty,
              text.allSatisfy({ $0.isASCII && $0.isNumber }) else {
            return nil
        }
        return Int(text)
    }

    /// DOMAIN-WILDCARD：* 任意串（含点）、? 单字符、
    /// [abc] / [!abc] / [a-z] 字符类，大小写不敏感、全串锚定。
    /// 动态规划匹配，无回溯爆炸；长度上限防滥用。
    public static func domainWildcardMatch(pattern: String,
                                           host: String) -> Bool {
        guard pattern.count <= 512, host.count <= 1024 else { return false }
        let p = Array(pattern.lowercased())
        let h = Array(host.lowercased())
        // 把 pattern 切成 token：星号 / 单字符匹配器。
        enum Token { case star; case any; case literal(Character)
                     case charClass(Set<Character>, negated: Bool) }
        var tokens: [Token] = []
        var i = 0
        while i < p.count {
            switch p[i] {
            case "*": tokens.append(.star); i += 1
            case "?": tokens.append(.any); i += 1
            case "[":
                var j = i + 1
                var negated = false
                if j < p.count, p[j] == "!" || p[j] == "^" {
                    negated = true; j += 1
                }
                var set = Set<Character>()
                var closed = false
                while j < p.count {
                    if p[j] == "]", !set.isEmpty {
                        closed = true; j += 1; break
                    }
                    if j + 2 < p.count, p[j + 1] == "-",
                       p[j + 2] != "]" {
                        let lo = p[j].unicodeScalars.first?.value ?? 0
                        let hi = p[j + 2].unicodeScalars.first?.value ?? 0
                        if lo <= hi, hi - lo <= 256 {
                            for value in lo...hi {
                                if let scalar = UnicodeScalar(value) {
                                    set.insert(Character(scalar))
                                }
                            }
                        }
                        j += 3
                    } else {
                        set.insert(p[j]); j += 1
                    }
                }
                if closed {
                    tokens.append(.charClass(set, negated: negated))
                    i = j
                } else {
                    tokens.append(.literal("["))
                    i += 1
                }
            default:
                tokens.append(.literal(p[i])); i += 1
            }
        }
        // DP：dp[t][s] = 前 t 个 token 匹配前 s 个字符。
        var dp = [Bool](repeating: false, count: h.count + 1)
        dp[0] = true
        for token in tokens {
            var next = [Bool](repeating: false, count: h.count + 1)
            switch token {
            case .star:
                var reachable = false
                for s in 0...h.count {
                    reachable = reachable || dp[s]
                    next[s] = reachable
                }
            case .any:
                for s in 1...max(1, h.count) where s <= h.count {
                    next[s] = dp[s - 1]
                }
            case .literal(let ch):
                if h.count > 0 {
                    for s in 1...h.count where dp[s - 1] && h[s - 1] == ch {
                        next[s] = true
                    }
                }
            case .charClass(let set, let negated):
                if h.count > 0 {
                    for s in 1...h.count where dp[s - 1] {
                        next[s] = set.contains(h[s - 1]) != negated
                    }
                }
            }
            dp = next
        }
        return dp[h.count]
    }

    /// 把策略名解析成具体节点：策略组递归展开（防环，深度上限 8）。
    /// url-test：延迟最低；fallback：第一个探活成功；
    /// load-balance：在可用成员（有延迟数据者优先）间轮询，
    /// persistent=true 时同目标主机固定同一成员；
    /// smart：延迟加权近似（最低延迟优先，容差内按延迟倒数加权轮询）；
    /// subnet：按 SSID/BSSID/TYPE 条件/default 选成员。
    public func resolve(policy: String, depth: Int,
                        targetHost: String? = nil,
                        context: RuleMatchContext = .none) -> ProxyNode {
        lock.lock(); defer { lock.unlock() }
        // 组环引用：手册语义为该组临时按 REJECT 处理（FAILED）。
        guard depth < 8 else { return .reject }
        if policy.uppercased() == "CELLULAR" { return .cellular }
        if let variant = RejectVariant(policyName: policy),
           policy.uppercased() != "REJECT" {
            return variant.node()
        }
        if let node = _profile.proxy(named: policy) { return node }
        guard let rawGroup = _profile.group(named: policy) else {
            return .direct
        }
        // 临时覆盖（自动组）：覆盖成员直接生效。
        if rawGroup.kind != .select,
           let override = _groupOverrides[rawGroup.name] {
            return resolve(policy: override, depth: depth + 1,
                           targetHost: targetHost, context: context)
        }
        let members = assembledMembers(of: rawGroup)
        // 无可用成员：手册回退 DIRECT（SUBSTITUTE）；
        // Pipe：组内含 DIRECT 时用 DIRECT，否则拒绝。
        // 含 include-all-proxies 的空组（默认配置）拒绝，
        // 不静默直连泄漏。
        if members.isEmpty {
            if rawGroup.options["include-all-proxies"] == "true" {
                return .reject
            }
            return .direct
        }
        var group = ProxyGroup(
            name: rawGroup.name, kind: rawGroup.kind,
            members: members, selected: rawGroup.selected,
            testURL: rawGroup.testURL, interval: rawGroup.interval,
            policyPath: rawGroup.policyPath,
            timeout: rawGroup.timeout, tolerance: rawGroup.tolerance,
            updateInterval: rawGroup.updateInterval,
            options: rawGroup.options,
            conditions: rawGroup.conditions)
        // 自动组回避：有其它可用成员时避开被标记策略。
        if [.urlTest, .fallback, .loadBalance, .smart]
            .contains(group.kind), !_avoidedPolicies.isEmpty {
            let kept = group.members.filter {
                !_avoidedPolicies.contains($0)
            }
            if !kept.isEmpty {
                group = ProxyGroup(
                    name: group.name, kind: group.kind, members: kept,
                    selected: group.selected, testURL: group.testURL,
                    interval: group.interval,
                    policyPath: group.policyPath,
                    timeout: group.timeout, tolerance: group.tolerance,
                    updateInterval: group.updateInterval,
                    options: group.options,
                    conditions: group.conditions)
            }
        }
        // 组级 underlying-proxy：成员节点派生为
        // "Name (via Relay)" 并注入链式参数（手册）。
        if let via = rawGroup.options["underlying-proxy"],
           rawGroup.kind != .subnet {
            let base = resolveGroup(group, depth: depth,
                                    targetHost: targetHost,
                                    context: context)
            if base.kind == .direct || base.kind == .reject {
                return base
            }
            var options = base.options
            options["underlying-proxy"] = via
            return ProxyNode(
                name: "\(base.name) (via \(via))", kind: base.kind,
                host: base.host, port: base.port,
                username: base.username, password: base.password,
                options: options)
        }
        let resolved = resolveGroup(group, depth: depth,
                                    targetHost: targetHost,
                                    context: context)
        if _resolveTrace != nil {
            _resolveTrace?.append(
                "\(group.name)（\(group.kind.rawValue)）→ \(resolved.name)")
        }
        return resolved
    }

    /// 成员装配（手册 Policy Including 顺序）：显式成员 ->
    /// include-other-group -> include-all-proxies -> policy-path
    /// （policy-path 节点已由 RemoteResources 合并进 members，
    /// 此处去重保序）。policy-regex-filter 只作用于纳入成员，
    /// 不作用于显式成员；exclude-filter 反向过滤；
    /// policy-priority 按给定正则顺序优先排序。
    /// DNS 规则 RULE-SET 条件：域名是否属于命名规则集。
    public func ruleSetContains(set: String, host: String) -> Bool {
        guard let subrules = ruleSetSubrules(
            named: set, depth: 0, visiting: []) else {
            return false
        }
        return subrules.contains {
            matches($0, host: host, port: nil, context: .none)
        }
    }

    func assembledMembers(of group: ProxyGroup) -> [String] {
        var explicit = group.members
        var included: [String] = []
        if let others = group.options["include-other-group"] {
            for name in others.split(separator: ",") {
                let trimmed = name.trimmingCharacters(
                    in: .whitespaces)
                if let other = _profile.group(named: trimmed) {
                    included += assembledMembersShallow(of: other)
                }
            }
        }
        if group.options["include-all-proxies"] == "true" {
            included += _profile.proxies.map(\.name)
        }
        if let pattern = group.options["policy-regex-filter"]
            ?? group.options["external-policy-regex-filter"],
           let regex = compiledRegex(pattern) {
            included = included.filter {
                regex.firstMatch(in: $0, range: NSRange(
                    $0.startIndex..., in: $0)) != nil
            }
            // 兼容旧行为：无纳入来源时过滤显式成员，
            // 过滤为空保留原成员不让组变空。
            if included.isEmpty,
               group.options["include-all-proxies"] != "true",
               group.options["include-other-group"] == nil,
               group.policyPath == nil {
                let filtered = explicit.filter {
                    regex.firstMatch(in: $0, range: NSRange(
                        $0.startIndex..., in: $0)) != nil
                }
                if !filtered.isEmpty { explicit = filtered }
            }
        }
        if let pattern = group.options["policy-regex-exclude-filter"]
            ?? group.options["external-policy-regex-exclude-filter"],
           let regex = compiledRegex(pattern) {
            included = included.filter {
                regex.firstMatch(in: $0, range: NSRange(
                    $0.startIndex..., in: $0)) == nil
            }
        }
        var seen: Set<String> = []
        var result: [String] = []
        for member in explicit + included
        where seen.insert(member).inserted {
            result.append(member)
        }
        if let priority = group.options["policy-priority"] {
            let patterns = priority.split(separator: ";")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            result = result.enumerated().sorted { a, b in
                func rank(_ name: String) -> Int {
                    for (index, pattern) in patterns.enumerated() {
                        if let regex = compiledRegex(pattern),
                           regex.firstMatch(
                            in: name,
                            range: NSRange(name.startIndex...,
                                           in: name)) != nil {
                            return index
                        }
                    }
                    return patterns.count
                }
                let ra = rank(a.element), rb = rank(b.element)
                return ra != rb ? ra < rb : a.offset < b.offset
            }.map(\.element)
        }
        return result
    }

    private func assembledMembersShallow(of group: ProxyGroup)
        -> [String] {
        var members = group.members
        if group.options["include-all-proxies"] == "true" {
            members += _profile.proxies.map(\.name)
        }
        var seen: Set<String> = []
        return members.filter { seen.insert($0).inserted }
    }

    private func resolveGroup(_ group: ProxyGroup, depth: Int,
                              targetHost: String?,
                              context: RuleMatchContext) -> ProxyNode {
        switch group.kind {
        case .select:
            let chosen = _selections[group.name] ?? group.selected ?? group.members.first ?? "DIRECT"
            return resolve(policy: chosen, depth: depth + 1,
                           targetHost: targetHost, context: context)
        case .urlTest:
            var best: (node: ProxyNode, latency: Int)?
            var firstUsable: ProxyNode?
            for m in group.members {
                let n = resolve(policy: m, depth: depth + 1,
                                targetHost: targetHost, context: context)
                guard n.kind != .reject else { continue }
                if firstUsable == nil { firstUsable = n }
                if let l = _latencies[n.name],
                   group.timeout.map({ l <= $0 * 1000 }) ?? true,
                   best == nil || l < best!.latency {
                    best = (n, l)
                }
            }
            return best?.node ?? firstUsable ?? .reject
        case .fallback:
            var firstUsable: ProxyNode?
            for m in group.members {
                let n = resolve(policy: m, depth: depth + 1,
                                targetHost: targetHost, context: context)
                guard n.kind != .reject else { continue }
                if firstUsable == nil { firstUsable = n }
                if _latencies[n.name] != nil { return n }
            }
            return firstUsable ?? .reject
        case .loadBalance:
            // 可用成员：解析非 REJECT；有延迟数据时只在探活成功者间分发，
            // 全部无数据时在全部成员间轮询（不假装已探活）。
            var usable: [(member: String, node: ProxyNode)] = []
            for m in group.members {
                let n = resolve(policy: m, depth: depth + 1,
                                targetHost: targetHost, context: context)
                if n.kind != .reject { usable.append((m, n)) }
            }
            guard !usable.isEmpty else { return .reject }
            let alive = usable.filter { _latencies[$0.node.name] != nil }
            let pool = alive.isEmpty ? usable : alive
            if group.boolOption("persistent"), let targetHost {
                let key = group.name + "|" + targetHost.lowercased()
                // 内存未命中时读跨进程持久化表（App/Tunnel/
                // 重启后同目标仍固定同一成员，24h 过期）。
                if loadBalanceSticky[key] == nil,
                   let persisted = LoadBalanceStickyStore
                    .load()[key] {
                    loadBalanceSticky[key] = persisted
                }
                if let sticky = loadBalanceSticky[key],
                   let hit = pool.first(where: { $0.member == sticky }) {
                    return hit.node
                }
                let picked = nextLoadBalanceMember(group: group.name, pool: pool)
                if loadBalanceSticky.count > 4096 { loadBalanceSticky.removeAll() }
                loadBalanceSticky[key] = picked.member
                LoadBalanceStickyStore.save(key: key,
                                            member: picked.member)
                return picked.node
            }
            return nextLoadBalanceMember(group: group.name, pool: pool).node
        case .smart:
            // 手册：smart 静默忽略嵌套组与内置策略成员。
            // 评分 = EWMA 延迟 + 0.5×抖动（历史统计，见
            // recordLatencySampleLocked）；无历史时退化为
            // 当前延迟。非 Surge Smart 完整算法（其按域名
            // 学习的历史数据本实现无反馈通道），不冒充。
            var candidates: [(member: String, node: ProxyNode,
                              score: Double)] = []
            var firstUsable: ProxyNode?
            for m in group.members
            where _profile.group(named: m) == nil
                && !["DIRECT", "REJECT", "CELLULAR"]
                    .contains(m.uppercased()) {
                let n = resolve(policy: m, depth: depth + 1,
                                targetHost: targetHost, context: context)
                guard n.kind != .reject else { continue }
                if firstUsable == nil { firstUsable = n }
                if let l = _latencies[n.name] {
                    let stats = _latencyStats[n.name]
                    let score = (stats?.ewmaMs ?? Double(l))
                        + 0.5 * (stats?.jitterMs ?? 0)
                    candidates.append((m, n, score))
                }
            }
            guard let best = candidates.min(by: { $0.score < $1.score })
            else { return firstUsable ?? .reject }
            // 容差（默认 50ms）内视为同档。
            let tolerance = Double(group.tolerance ?? 50)
            let tier = candidates.filter {
                $0.score <= best.score + tolerance
            }
            if tier.count == 1 {
                if let targetHost {
                    smartSticky[group.name + "|"
                        + targetHost.lowercased()] = tier[0].member
                }
                return tier[0].node
            }
            // 同目标亲和：上次成员仍在同档内则不换出口。
            if let targetHost {
                let key = group.name + "|" + targetHost.lowercased()
                if let sticky = smartSticky[key],
                   let hit = tier.first(where: {
                       $0.member == sticky }) {
                    return hit.node
                }
                let picked = smoothWeightedPick(
                    group: group.name, tier: tier)
                if smartSticky.count > 4096 {
                    smartSticky.removeAll()
                }
                smartSticky[key] = picked.member
                return picked.node
            }
            return smoothWeightedPick(group: group.name,
                                      tier: tier).node
        case .subnet:
            var chosen: String?
            if let ssid = context.ssid {
                for (condition, member) in group.conditions
                where condition.uppercased() == "SSID:" + ssid.uppercased() {
                    chosen = member
                    break
                }
            }
            if chosen == nil, let bssid = context.bssid {
                let normalized = Self.normalizeBSSID(bssid)
                for (condition, member) in group.conditions
                where condition.uppercased().hasPrefix("BSSID:")
                    && Self.normalizeBSSID(
                        String(condition.dropFirst(6))) == normalized {
                    chosen = member
                    break
                }
            }
            if chosen == nil, let networkType = context.networkType?.uppercased() {
                for (condition, member) in group.conditions
                where condition.uppercased() == "TYPE:" + networkType {
                    chosen = member
                    break
                }
            }
            if chosen == nil {
                for (condition, member) in group.conditions
                where condition.lowercased() == "default" {
                    chosen = member
                    break
                }
            }
            let member = chosen ?? group.members.first ?? "DIRECT"
            return resolve(policy: member, depth: depth + 1,
                           targetHost: targetHost, context: context)
        }
    }

    private func nextLoadBalanceMember(
        group: String,
        pool: [(member: String, node: ProxyNode)]
    ) -> (member: String, node: ProxyNode) {
        let counter = loadBalanceCounters[group, default: 0]
        loadBalanceCounters[group] = counter + 1
        return pool[counter % pool.count]
    }

    /// 平滑加权轮询（nginx SWRR）：权重 = 1/评分，
    /// 分布均匀且无突发连选同一成员。调用方已持锁。
    private func smoothWeightedPick(
        group: String,
        tier: [(member: String, node: ProxyNode, score: Double)]
    ) -> (member: String, node: ProxyNode) {
        var current = smartCurrentWeights[group] ?? [:]
        let weights = tier.map { 1.0 / max(1.0, $0.score) }
        let total = weights.reduce(0, +)
        var bestIndex = 0
        for (index, candidate) in tier.enumerated() {
            current[candidate.member, default: 0] += weights[index]
            if current[candidate.member, default: 0]
                > current[tier[bestIndex].member, default: 0] {
                bestIndex = index
            }
        }
        current[tier[bestIndex].member, default: 0] -= total
        // 清掉已不在同档的成员权重，防表膨胀。
        let tierMembers = Set(tier.map(\.member))
        smartCurrentWeights[group] = current.filter {
            tierMembers.contains($0.key)
        }
        return (tier[bestIndex].member, tier[bestIndex].node)
    }

    /// URL-REGEX 编译缓存（调用方已持锁）。
    private func compiledRegex(_ pattern: String) -> NSRegularExpression? {
        if let cached = regexCache[pattern] { return cached }
        let compiled = RegexSafety.compile(pattern)
        regexCache[pattern] = compiled
        return compiled
    }

    /// 通配匹配：* 匹配任意串、? 匹配单字符，大小写不敏感、全串锚定。
    /// 迭代双指针（星号回溯），无正则回溯风险；pattern/值均有长度上限。
    static func wildcardMatch(pattern: String, value: String) -> Bool {
        guard pattern.count <= 512, value.count <= 4096 else { return false }
        let p = Array(pattern.lowercased())
        let v = Array(value.lowercased())
        var pi = 0, vi = 0
        var starP = -1, starV = -1
        while vi < v.count {
            if pi < p.count, p[pi] == "?" || p[pi] == v[vi] {
                pi += 1; vi += 1
            } else if pi < p.count, p[pi] == "*" {
                starP = pi; starV = vi; pi += 1
            } else if starP >= 0 {
                pi = starP + 1; starV += 1; vi = starV
            } else {
                return false
            }
        }
        while pi < p.count, p[pi] == "*" { pi += 1 }
        return pi == p.count
    }

    // MARK: - IP 工具

    static func ipv4(_ s: String) -> UInt32? {
        // 严格切分并只接受十进制数字段：1.2.3.4. / 1..2.3 /
        // +1.2.3.4 均非法（与 inet_pton 口径一致）。
        let text = s.trimmingCharacters(in: .whitespaces)
        let parts = text.split(separator: ".",
                               omittingEmptySubsequences: false)
        guard parts.count == 4 else { return nil }
        var v: UInt32 = 0
        for p in parts {
            guard !p.isEmpty,
                  p.allSatisfy({ $0.isASCII && $0.isNumber }),
                  let n = UInt32(p), n <= 255 else { return nil }
            v = (v << 8) | n
        }
        return v
    }

    static func cidrContains(network: String, ip: UInt32) -> Bool {
        let seg = network.trimmingCharacters(in: .whitespaces)
            .split(separator: "/", omittingEmptySubsequences: false)
        guard seg.count == 2, let base = ipv4(String(seg[0])),
              let bits = prefixBits(String(seg[1])),
              (0...32).contains(bits) else { return false }
        if bits == 0 { return true }
        let mask: UInt32 = bits == 32 ? 0xFFFF_FFFF : (~UInt32(0) << (32 - bits))
        return (base & mask) == (ip & mask)
    }

    /// IPv6 CIDR：用 inet_pton 解析后逐字节比较前缀。
    /// 基址与目标均经 ipv6Bytes 归一（压缩/展开/大小写、
    /// [方括号]、%zone id 写法等价）；前缀长度严格校验，
    /// ::1/128 只命中 ::1 本身、fe80::/10 覆盖 fe80–febf。
    static func ipv6CIDRContains(network: String, host: String) -> Bool {
        let seg = network.trimmingCharacters(in: .whitespaces)
            .split(separator: "/", omittingEmptySubsequences: false)
        guard seg.count == 2,
              let bits = prefixBits(String(seg[1])),
              (0...128).contains(bits),
              let base = ipv6Bytes(String(seg[0])),
              let ip = ipv6Bytes(host) else { return false }
        let full = bits / 8, rem = bits % 8
        for i in 0..<full where base[i] != ip[i] { return false }
        if rem > 0 {
            let mask: UInt8 = UInt8(0xFF) << (8 - rem)
            if (base[full] & mask) != (ip[full] & mask) { return false }
        }
        return true
    }

    /// IPv6 字面量 → 16 字节。容忍首尾空白、[::1] 方括号与
    /// fe80::1%en0 zone id（与 GeoIPDatabase.parseIP 口径
    /// 一致；zone 只标识接口、不影响网段归属）。压缩与展开
    /// 写法由 inet_pton 统一解析。域名/IPv4 返回 nil。
    static func ipv6Bytes(_ s: String) -> [UInt8]? {
        var text = s.trimmingCharacters(in: .whitespaces)
        if text.hasPrefix("["), text.hasSuffix("]"), text.count > 2 {
            text = String(text.dropFirst().dropLast())
        }
        if let zone = text.firstIndex(of: "%") {
            text = String(text[..<zone])
        }
        guard text.contains(":") else { return nil }
        var addr = in6_addr()
        guard inet_pton(AF_INET6, text, &addr) == 1 else { return nil }
        return withUnsafeBytes(of: &addr) { Array($0) }
    }
}

extension RuleEngine {
    /// 规则命中通知（notification-text 参数）：同规则按
    /// notification-interval 节流（手册默认 300 秒）。
    private static var lastNotify: [String: Date] = [:]
    private static let notifyLock = NSLock()
    static func notifyRuleHit(host: String, rule: String,
                              text: String?, interval: Double) {
        notifyLock.lock()
        let now = Date()
        if let last = lastNotify[rule],
           now.timeIntervalSince(last) < interval {
            notifyLock.unlock()
            return
        }
        if lastNotify.count > 512 { lastNotify.removeAll() }
        lastNotify[rule] = now
        notifyLock.unlock()
        let content = UNMutableNotificationContent()
        content.title = "Orbit 规则命中"
        content.body = text ?? "\(host) → \(rule)"
        let request = UNNotificationRequest(
            identifier: "orbit-rule-\(abs(rule.hashValue))",
            content: content, trigger: nil)
        UNUserNotificationCenter.current().add(request)
    }
}

// MARK: - 延迟统计 / Explain Route / 命中计数 / 持久化粘性

/// 节点延迟历史统计（smart 评分、诊断展示）。
public struct NodeLatencyStats: Codable, Equatable, Sendable {
    public var ewmaMs: Double = 0
    public var jitterMs: Double = 0
    public var lastMs: Int = 0
    public var samples: Int = 0
    public var consecutiveFailures: Int = 0
    public var updatedAt: Date = .distantPast
    public init() {}
    /// smart 评分（越小越好）：EWMA + 半抖动。
    public var score: Double { ewmaMs + 0.5 * jitterMs }
}

struct TemporaryRuleEntry {
    var rule: Rule
    var expiresAt: Date?
    var clearOnDisconnect: Bool
}

/// Explain Route 结果：输入域名/IP + 端口/传输层，
/// 输出命中规则、策略路径、实际出站与 DNS 需求。
/// 与 decision() 同一求值路径（matchedRule + resolve），
/// 但不计命中、不发通知；load-balance/smart 的轮询
/// 状态会随 explain 推进一格（与真实决策一致）。
public struct RouteExplanation: Equatable, Sendable {
    public var host: String
    public var port: Int?
    /// TCP / UDP（context.protocolName 透传，缺省 TCP）。
    public var transport: String
    public var outboundMode: String
    /// 命中的规则原文；出站模式短路时为模式标记。
    public var matchedRuleRaw: String?
    public var matchedRuleType: String?
    public var matchedPolicy: String?
    /// 是否命中临时规则（排在配置规则之前）。
    public var viaTemporaryRule: Bool
    /// 策略组展开路径，如 ["Proxy（select）→ HK"]，
    /// 外层在前。
    public var policyPath: [String]
    /// 实际出站节点名与类型。
    public var outboundNode: String
    public var outboundKind: String
    /// 目标是否为 IP 字面量。
    public var isIPLiteral: Bool
    /// 求值是否需要先做 DNS 解析（存在无 no-resolve 的
    /// IP 类规则且域名未缓存、非 IP 字面量）。
    public var needsDNSResolution: Bool
    /// 域名解析缓存是否已命中（命中则 IP 类规则可直接判定）。
    public var dnsCacheHit: Bool
    public var resolvedIP: String?
    /// 求值中 DNS 解析失败（dns-failed 语义触发）。
    public var dnsFailed: Bool
}

extension RuleEngine {
    /// Explain Route（借鉴 Reka 的同类功能，Core 实现）：
    /// 不发真实连接，只跑规则求值与策略展开。
    public func explain(host: String, port: Int? = nil,
                        transport: String = "TCP",
                        context: RuleMatchContext = .none)
        -> RouteExplanation {
        lock.lock(); defer { lock.unlock() }
        var ctx = context
        if ctx.protocolName == nil {
            ctx.protocolName = transport.uppercased()
        }
        let h = host.lowercased()
        let isIP = GeoIPDatabase.isIPAddress(h)
        let cachedIP = isIP ? h : _domainIPs[h]
        // 是否需要 DNS：非 IP、未缓存，且配置含需解析的
        // IP 类规则（无 no-resolve）或 requires-resolve 脚本。
        let needsDNS = !isIP && cachedIP == nil
            && _profile.rules.contains { rule in
                (["IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"]
                    .contains(rule.type)
                    && rule.options["no-resolve"] != "true")
                || rule.options["requires-resolve"] == "true"
            }
        func finish(rule: Rule?, viaTemporary: Bool,
                    node: ProxyNode,
                    path: [String]) -> RouteExplanation {
            RouteExplanation(
                host: h, port: port,
                transport: ctx.protocolName ?? "TCP",
                outboundMode: _outboundMode,
                matchedRuleRaw: rule?.raw,
                matchedRuleType: rule?.type,
                matchedPolicy: rule?.policy,
                viaTemporaryRule: viaTemporary,
                policyPath: path,
                outboundNode: node.name,
                outboundKind: node.kind.rawValue,
                isIPLiteral: isIP,
                needsDNSResolution: needsDNS,
                dnsCacheHit: !isIP && cachedIP != nil,
                resolvedIP: cachedIP ?? _domainIPs[h],
                dnsFailed: dnsFailedInEvaluation)
        }
        if _profile.isSuspended(ssid: ctx.ssid,
                                bssid: ctx.bssid,
                                networkType: ctx.networkType) {
            return finish(
                rule: Rule(type: "SSID-SETTING", value: "",
                           policy: "DIRECT",
                           raw: "SSID-SETTING-SUSPEND"),
                viaTemporary: false, node: .direct, path: [])
        }
        if _outboundMode == "direct" {
            return finish(
                rule: Rule(type: "OUTBOUND", value: "",
                           policy: "DIRECT",
                           raw: "OUTBOUND-DIRECT"),
                viaTemporary: false, node: .direct, path: [])
        }
        _resolveTrace = []
        defer { _resolveTrace = nil }
        if _outboundMode == "global-proxy" {
            if Self.isLocalDestination(h) {
                return finish(
                    rule: Rule(type: "OUTBOUND", value: "",
                               policy: "DIRECT",
                               raw: "OUTBOUND-GLOBAL-LOCAL-DIRECT"),
                    viaTemporary: false, node: .direct, path: [])
            }
            let policy = _globalPolicy
                ?? _profile.groups.first { $0.kind == .select }?.name
                ?? _profile.rules.last { $0.type == "FINAL" }?.policy
                ?? "DIRECT"
            let node = resolve(policy: policy, depth: 0,
                               targetHost: h, context: ctx)
            return finish(
                rule: Rule(type: "OUTBOUND", value: "",
                           policy: policy,
                           raw: "OUTBOUND-GLOBAL-PROXY"),
                viaTemporary: false, node: node,
                path: Array((_resolveTrace ?? []).reversed()))
        }
        let rule = matchedRule(host: h, port: port, context: ctx)
        let viaTemporary = rule.map { matched in
            _temporaryRules.contains {
                $0.rule.raw == matched.raw
            }
        } ?? false
        let node = resolve(policy: rule?.policy ?? "DIRECT",
                           depth: 0, targetHost: h, context: ctx)
        return finish(rule: rule, viaTemporary: viaTemporary,
                      node: node,
                      path: Array((_resolveTrace ?? []).reversed()))
    }

    // MARK: 规则命中计数

    /// 全部命中计数（规则原文 -> 次数），含持久化历史。
    public var ruleHitCounts: [String: Int] {
        lock.lock(); defer { lock.unlock() }
        if _hitCounts == nil {
            _hitCounts = RuleHitCountStore.load()
        }
        return _hitCounts ?? [:]
    }

    /// 重置命中计数（内存 + 持久化一并清）。
    public func resetRuleHitCounts() {
        lock.lock(); defer { lock.unlock() }
        _hitCounts = [:]
        hitsSinceSave = 0
        RuleHitCountStore.save([:])
    }

    /// 立即落盘命中计数（断开/进后台时调用，避免丢最近计数）。
    public func flushRuleHitCounts() {
        lock.lock(); defer { lock.unlock() }
        guard let counts = _hitCounts else { return }
        RuleHitCountStore.save(counts)
        hitsSinceSave = 0
    }

    func recordHitLocked(ruleRaw: String) {
        if _hitCounts == nil {
            _hitCounts = RuleHitCountStore.load()
        }
        let key = ruleRaw.trimmingCharacters(in: .whitespaces)
        guard !key.isEmpty else { return }
        if _hitCounts?[key] == nil,
           (_hitCounts?.count ?? 0) >= 4096 {
            return  // 表满后只计已有规则，防膨胀
        }
        _hitCounts?[key, default: 0] += 1
        hitsSinceSave += 1
        // 每 16 次落盘一次：真实流量路径不做逐次 IO，
        // 进程被杀最多丢 15 次计数。
        if hitsSinceSave >= 16, let counts = _hitCounts {
            RuleHitCountStore.save(counts)
            hitsSinceSave = 0
        }
    }
}

/// 规则命中计数持久化（App Group UserDefaults，跨进程合并：
/// 保存时读-改-写取每键最大值，避免 App/Tunnel 互相覆盖）。
public enum RuleHitCountStore {
    private static let key = "orbit.ruleHitCounts.v1"
    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConstants.appGroup)
    }
    public static func load() -> [String: Int] {
        guard let data = defaults?.data(forKey: key),
              let counts = try? JSONDecoder().decode(
                [String: Int].self, from: data) else { return [:] }
        return counts
    }
    public static func save(_ counts: [String: Int]) {
        SharedFileCoordinator.withLock {
            var merged = load()
            if counts.isEmpty {
                merged = [:]  // 显式重置
            } else {
                for (rule, count) in counts {
                    merged[rule] = max(merged[rule] ?? 0, count)
                }
            }
            if let data = try? JSONEncoder().encode(merged) {
                defaults?.set(data, forKey: key)
            }
        }
    }
}

/// load-balance persistent 粘性表持久化（App Group，
/// 跨进程/重启保持同目标同成员，24h 过期，上限 4096 条）。
public enum LoadBalanceStickyStore {
    public static let ttl: TimeInterval = 24 * 3600
    private static let key = "orbit.loadBalanceSticky.v1"
    private struct Entry: Codable {
        var member: String
        var updatedAt: Date
    }
    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConstants.appGroup)
    }
    private static func loadEntries() -> [String: Entry] {
        guard let data = defaults?.data(forKey: key),
              let entries = try? JSONDecoder().decode(
                [String: Entry].self, from: data) else {
            return [:]
        }
        let cutoff = Date().addingTimeInterval(-ttl)
        return entries.filter { $0.value.updatedAt > cutoff }
    }
    public static func load() -> [String: String] {
        loadEntries().mapValues(\.member)
    }
    public static func save(key stickyKey: String,
                            member: String) {
        SharedFileCoordinator.withLock {
            var entries = loadEntries()
            entries[stickyKey] = Entry(member: member,
                                       updatedAt: Date())
            if entries.count > 4096 {
                // 淘汰最旧的四分之一，避免逐条淘汰反复写。
                let sorted = entries.sorted {
                    $0.value.updatedAt < $1.value.updatedAt
                }
                for (oldKey, _) in sorted.prefix(
                    entries.count / 4) {
                    entries.removeValue(forKey: oldKey)
                }
            }
            if let data = try? JSONEncoder().encode(entries) {
                defaults?.set(data, forKey: key)
            }
        }
    }
    public static func clear() {
        SharedFileCoordinator.withLock {
            defaults?.removeObject(forKey: key)
        }
    }
}
