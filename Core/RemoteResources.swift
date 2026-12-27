import Foundation
import CryptoKit
import Compression

/// 远程资源：RULE-SET / DOMAIN-SET 规则集与策略组 policy-path 订阅的
/// 下载、App Group 容器缓存与合并。App 与 Tunnel 扩展共用同一份缓存。
///
/// 缓存布局：<App Group>/RemoteResources/<SHA256(URL)>.txt 存原文，
/// 同名 .json 存元数据（fetchedAt）。文件名只含哈希，订阅链接（含 token）
/// 不落盘到缓存目录；错误信息也只带主机名、不带完整 URL。
///
/// 用法：
/// - 启动时同步 `applyCached(profile:engine:)`，先用缓存让引擎立刻可用；
/// - 后台 `refresh(profile:)` 下载过期/缺失的资源，成功后再 applyCached 一次；
/// - 下载失败保留旧缓存并返回错误列表，不中断引擎。
public enum RemoteResources {

    /// 未写 update-interval 时的默认刷新间隔（秒）。
    public static let defaultUpdateInterval = 86400
    /// 单个响应大小上限：Tunnel 扩展内存有限，超限直接放弃并保留旧缓存。
    public static let maxResponseBytes = 8 * 1024 * 1024
    /// 单个规则集子规则条数上限（解析期即截断，
    /// 不等整表物化后再砍——8MB 短行文本可展开
    /// 数十万条，解析中间量先把扩展内存打爆）。
    /// CN-DOMAINS 内置表约 9 万条，此上限留足余量。
    public static let maxRulesPerSet = 120_000
    /// 全部规则集合计条数上限：此前只有单响应
    /// 8MB、总量仅 >6 万条打一条日志，多个大集
    /// 叠加可常驻数十 MB 顶穿 50MB jetsam 线。
    /// 超限按配置引用顺序保留靠前规则集，靠后
    /// 规则集尾部截断（见 cachedRuleSets），不整集
    /// 丢弃、不中断引擎——FINAL/域名规则照常工作，
    /// 被截部分只是不命中，日志明示截了哪集多少条。
    public static let maxTotalRuleSetRules = 160_000
    /// 全部规则集合计常驻字节上限（估算口径见
    /// estimatedResidentBytes：每条 128B 结构/索引
    /// 摊销 + 类型/值/参数字符串字节）。与条数
    /// 上限双闸：长值规则（URL-REGEX/SCRIPT 等）
    /// 条数未超也可能字节先爆。
    public static let maxTotalRuleSetBytes = 24 * 1024 * 1024

    /// 一条子规则的常驻字节估算（含预备表归一化
    /// 值/域名索引摊销；逻辑子规则递归计入，
    /// 深度封顶防异常嵌套）。只作封顶判定，
    /// 不冒充精确 footprint。
    static func estimatedResidentBytes(
        _ rule: Rule, depth: Int = 0
    ) -> Int {
        var bytes = 128 + rule.type.utf8.count
            + rule.value.utf8.count + rule.raw.utf8.count
            + rule.policy.utf8.count
        for (key, value) in rule.options {
            bytes += 32 + key.utf8.count + value.utf8.count
        }
        if depth < 8 {
            for sub in rule.subrules {
                bytes += estimatedResidentBytes(
                    sub, depth: depth + 1)
            }
        }
        return bytes
    }

    static func estimatedResidentBytes(
        _ rules: [Rule]
    ) -> Int {
        rules.reduce(0) { $0 + estimatedResidentBytes($1) }
    }

    /// 按条数+字节双上限保留前缀（规则顺序即
    /// 优先级，尾部截断语义明确）；返回保留表与
    /// 丢弃条数。至少保留首条：单条估算超限
    /// （超长正则等）也不整集清零自砖。
    static func truncatedToBudget(
        _ rules: [Rule], maxCount: Int, maxBytes: Int
    ) -> (rules: [Rule], dropped: Int) {
        guard maxCount > 0 else {
            return ([], rules.count)
        }
        var bytes = 0
        var keep = 0
        for rule in rules {
            if keep >= maxCount { break }
            let cost = estimatedResidentBytes(rule)
            if keep > 0, bytes + cost > maxBytes { break }
            bytes += cost
            keep += 1
        }
        guard keep < rules.count else { return (rules, 0) }
        return (compacted(Array(rules.prefix(keep))),
                rules.count - keep)
    }
    /// 单次下载超时（秒）。
    public static let downloadTimeout: TimeInterval = 15

    /// 订阅/远程资源拉取的客户端标识（User-Agent）
    /// 重试链：首选 Surge 兼容标识——多数机场面板按
    /// UA 白名单下发订阅（Surge/Shadowrocket/Clash
    /// 等），旧版写死 Orbit/0.1 不在白名单内，被回
    /// 403 或 HTML 错误页，表现为「订阅导入不了」。
    /// 首选被拒（401/403/404/406）或回内容校验不过
    /// （如 policy-path 未解析出节点）时依次换下一个
    /// 标识重试，全部失败才报错并明示原因。
    public static let subscriptionUserAgents = [
        "Surge iOS/6.1.0",
        "Shadowrocket/2.2.0",
        "clash.meta",
    ]

    /// 换 UA 重试可能有救的 HTTP 状态（面板按 UA
    /// 拦截多回这几个）；429 限流重试只会加重、
    /// 5xx 是服务端问题，均不换标识重试。
    static func isRetryableHTTPStatus(_ code: Int) -> Bool {
        [401, 403, 404, 406].contains(code)
    }

    /// 响应是不是 HTML 错误页（面板拦截未知 UA 时
    /// 常以 200 回登录/错误页）：是 HTML 且既解析
    /// 不出节点、也不是 Surge 配置文本才算，防把
    /// 真含 [Proxy] 的配置误判。
    static func looksLikeHTMLErrorPage(_ text: String) -> Bool {
        let head = text.prefix(512).lowercased()
        guard head.contains("<!doctype html")
            || head.contains("<html") else { return false }
        return NodeURI.parseSubscription(text: text).isEmpty
            && !text.contains("[Proxy]")
            && !text.contains("[General]")
    }

    /// 缓存内容校验（防污染）：空/HTML 错误页/
    /// 按用途解析不出节点或规则的缓存一律视为
    /// 无效——旧版错误页一旦入缓存，isStale 在
    /// update-interval 内恒 false，订阅节点恒空
    /// 且不重拉，用户只能手动刷新。校验不过的
    /// 缓存不应用、不算新鲜，刷新路径强制重拉。
    static func isValidCachedContent(
        _ text: String, isRuleSet: Bool,
        isPolicyPath: Bool
    ) -> Bool {
        if !text.contains(where: { !$0.isWhitespace }) {
            return false
        }
        if looksLikeHTMLErrorPage(text) { return false }
        if isPolicyPath,
           NodeURI.parseSubscription(text: text).isEmpty {
            return false
        }
        if isRuleSet,
           parseRuleSet(text: text,
                        isDomainSet: false).isEmpty {
            return false
        }
        return true
    }

    // MARK: - 缓存读写

    /// 一份缓存资源：原文 + 拉取时间。
    public struct CachedResource {
        public let text: String
        public let fetchedAt: Date
        /// 订阅用量（subscription-userinfo 响应头解析，
        /// 服务未返回时 nil，不编造）。
        public let usage: SubscriptionUsage?
        public init(text: String, fetchedAt: Date,
                    usage: SubscriptionUsage? = nil) {
            self.text = text; self.fetchedAt = fetchedAt
            self.usage = usage
        }
    }

    private struct CacheMetadata: Codable {
        var fetchedAt: TimeInterval   // epoch 秒
        /// 旧缓存无此字段，Optional 解码兼容。
        var usage: SubscriptionUsage?
    }

    private static let lock = NSLock()

    /// 缓存文件名（不含扩展名）：URL 字符串 UTF-8 的 SHA256 十六进制。
    public static func cacheKey(for urlString: String) -> String {
        let digest = SHA256.hash(data: Data(urlString.utf8))
        return digest.map { String(format: "%02x", $0) }.joined()
    }

    /// 读缓存；无缓存或原文损坏返回 nil。directory 仅供测试注入临时目录，
    /// 正常传 nil 走 App Group 容器（取不到容器时退回 Caches 目录）。
    public static func cachedResource(for urlString: String,
                                      directory: URL? = nil) -> CachedResource? {
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return nil }
        let key = cacheKey(for: urlString)
        let textURL = dir.appendingPathComponent(key + ".txt")
        guard let data = SharedFileCoordinator.read(textURL),
              let text = String(data: data, encoding: .utf8) else { return nil }
        // 防污染：空/HTML 错误页缓存视为无缓存
        // （不应用、isStale 判过期触发重拉），
        // 不让旧错误页在刷新间隔内一直冒充订阅。
        guard text.contains(where: { !$0.isWhitespace }),
              !looksLikeHTMLErrorPage(text) else {
            return nil
        }
        // fetchedAt 优先读元数据，缺失/损坏时退回原文文件修改时间。
        var fetchedAt: Date?
        var usage: SubscriptionUsage?
        let metaURL = dir.appendingPathComponent(key + ".json")
        if let data = SharedFileCoordinator.read(metaURL),
           let meta = try? JSONDecoder().decode(CacheMetadata.self, from: data) {
            fetchedAt = Date(timeIntervalSince1970: meta.fetchedAt)
            usage = meta.usage
        } else if let attrs = try? FileManager.default.attributesOfItem(atPath: textURL.path),
                  let mtime = attrs[.modificationDate] as? Date {
            fetchedAt = mtime
        }
        return CachedResource(text: text,
                              fetchedAt: fetchedAt ?? .distantPast,
                              usage: usage)
    
        }
    }

    /// 只取缓存原文。
    public static func cachedText(for urlString: String, directory: URL? = nil) -> String? {
        cachedResource(for: urlString, directory: directory)?.text
    }

    /// 写缓存（原文 + 元数据，均原子写）。成功返回 true。
    @discardableResult
    public static func store(text: String, for urlString: String,
                             fetchedAt: Date = Date(),
                             usage: SubscriptionUsage? = nil,
                             directory: URL? = nil) -> Bool {
        // 写入闸口防污染：空/HTML 错误页永不入
        // 缓存（下载校验之外的第二道，含手动
        // store 调用方）。
        guard text.contains(where: { !$0.isWhitespace }),
              !looksLikeHTMLErrorPage(text) else {
            return false
        }
        // 与下载上限同闸：手动 store 调用方也不得
        // 把超限文本塞进缓存，读缓存时整份物化。
        guard text.utf8.count <= maxResponseBytes else {
            OrbitLog.warn(.profile,
                "远程资源缓存写入拒绝：文本 \(text.utf8.count) 字节"
                + "超过 \(maxResponseBytes / 1024 / 1024)MB 上限，保留旧缓存")
            return false
        }
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return false }
        do {
            try FileManager.default.createDirectory(at: dir, withIntermediateDirectories: true)
            let key = cacheKey(for: urlString)
            // 先写原文再写元数据：元数据写失败时还能靠文件 mtime 判断新鲜度。
            guard SharedFileCoordinator.write(Data(text.utf8), to: dir.appendingPathComponent(key + ".txt")) else { return false }
            let meta = CacheMetadata(
                fetchedAt: fetchedAt.timeIntervalSince1970,
                usage: usage)
            guard SharedFileCoordinator.write(try JSONEncoder().encode(meta), to: dir.appendingPathComponent(key + ".json")) else { return false }
            return true
        } catch {
            return false
        }
    
        }
    }

    /// 删除某个 URL 的缓存。
    public static func removeCached(for urlString: String, directory: URL? = nil) {
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return }
        let key = cacheKey(for: urlString)
        SharedFileCoordinator.remove(dir.appendingPathComponent(key + ".txt"))
        SharedFileCoordinator.remove(dir.appendingPathComponent(key + ".json"))
    
        }
    }

    /// 清空全部远程资源缓存。
    public static func clearCache(directory: URL? = nil) {
        return SharedFileCoordinator.withLock {
        lock.lock(); defer { lock.unlock() }
        guard let dir = resolvedDirectory(directory) else { return }
        SharedFileCoordinator.remove(dir)
    
        }
    }

    /// 是否需要刷新：无缓存，或距上次拉取已超过 interval 秒。
    /// interval < 0（如 update-interval=-1）为禁用自动
    /// 更新：已有缓存时永不自动刷新（首次下载与手动
    /// force 刷新仍可，与 Map Local 同语义）；interval
    /// == 0 视为未配置，用默认值，避免频繁下载。
    public static func isStale(urlString: String, interval: Int,
                               now: Date = Date(), directory: URL? = nil) -> Bool {
        guard let cached = cachedResource(for: urlString, directory: directory) else {
            return true
        }
        if interval < 0 { return false }
        let effective = interval > 0 ? interval : defaultUpdateInterval
        return now.timeIntervalSince(cached.fetchedAt) >= TimeInterval(effective)
    }

    /// policy-path 归一：空/纯空白视为未配置（nil），
    /// 首尾空白剥掉。解析器已归一，程序化构造的组
    /// （编辑器/旧存档）在此再兜一层，空串不进下载
    /// 目标、不作缓存键。
    static func normalizedPolicyPath(_ group: ProxyGroup) -> String? {
        guard let path = group.policyPath?
            .trimmingCharacters(in: .whitespacesAndNewlines),
              !path.isEmpty else { return nil }
        return path
    }

    private static func resolvedDirectory(_ override: URL?) -> URL? {
        if let override { return override }
        if let group = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: SharedConfig.appGroup) {
            return group.appendingPathComponent("RemoteResources", isDirectory: true)
        }
        // 无 App Group（未配 entitlement / 单元测试宿主）时退回本进程 Caches，
        // App 与 Tunnel 各自一份、互不共享，但功能不中断。
        return FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)
            .first?.appendingPathComponent("RemoteResources", isDirectory: true)
    }

    // MARK: - 规则集解析

    /// 解析规则集文本为子规则列表。子规则 policy 一律置空字符串，
    /// 实际策略由引用它的 RULE-SET / DOMAIN-SET 外层规则决定。
    ///
    /// 支持的行形态（注释 # / // / ; 与空行跳过）：
    /// - 类型行：全部已知规则类型（DOMAIN* / IP-CIDR* /
    ///   GEOIP / IP-ASN / DEST-PORT / SRC-* / PROTOCOL /
    ///   DOMAIN-WILDCARD / DOMAIN-REGEX / USER-AGENT /
    ///   URL-REGEX / PROCESS-NAME / SUBNET / HOSTNAME-TYPE /
    ///   CELLULAR-* / SCRIPT / 嵌套 RULE-SET / DOMAIN-SET，
    ///   含 HOST* / IP6-CIDR / DST-PORT 别名），可带策略列
    ///   与 no-resolve 等参数，策略列忽略、参数保留；
    /// - 逻辑行 AND/OR/NOT,((子规则),...)：复用
    ///   SurgeParser.parseSubruleLine 解析；
    /// - 纯域名行 example.com：DOMAIN-SET 按手册为精确
    ///   DOMAIN；RULE-SET 兼容域名列表按 DOMAIN-SUFFIX；
    /// - 前缀点 .example.com（DOMAIN-SET 含自身与子域）、
    ///   +.example.com、*.example.com：DOMAIN-SUFFIX；
    /// - 纯 IP / CIDR 行：自动识别 v4 / v6，裸 IP 补 /32 或 /128；
    /// - 域名,策略 形式（无类型列）：按 DOMAIN-SUFFIX，策略忽略；
    /// - Clash payload 的 "- 'DOMAIN-SUFFIX,example.com'" 形式亦可。
    /// FINAL 与未知类型行跳过；重复子规则去重。
    /// 压实数组容量：append 增长的容量可达条数近 2 倍，
    /// Rule 结构体 80B 量级，大规则集常驻浪费可达 MB 级。
    /// 容量超出条数 1/4 时按条数重建精确容量副本。
    static func compacted(_ rules: [Rule]) -> [Rule] {
        guard rules.capacity > rules.count + rules.count / 4
        else { return rules }
        var out: [Rule] = []
        out.reserveCapacity(rules.count)
        out.append(contentsOf: rules)
        return out
    }

    public static func parseRuleSet(text: String, isDomainSet: Bool) -> [Rule] {
        parseRuleSet(text: text, isDomainSet: isDomainSet,
                     limit: maxRulesPerSet)
    }

    /// limit 为解析期条数上限（cachedRuleSets 按
    /// 总量剩余预算传入更小值，靠后大集不必先
    /// 整表物化再截断）。达限即停扫并日志明示，
    /// 保留前缀、其余行不命中（不整集作废）。
    static func parseRuleSet(text: String, isDomainSet: Bool,
                             limit: Int) -> [Rule] {
        // DOMAIN-SET 纯域名行精确匹配、前导点后缀匹配
        // （手册）；RULE-SET 纯域名行兼容后缀语义。
        var rules: [Rule] = []
        var seen: Set<String> = []

        func append(_ rule: Rule) {
            let optionKey = rule.options.keys.sorted()
                .map { "\($0)=\(rule.options[$0] ?? "")" }
                .joined(separator: "&")
            let key = rule.type + "|" + rule.value + "|"
                + optionKey + "|\(rule.subrules.count)"
            guard seen.insert(key).inserted else { return }
            rules.append(rule)
        }
        func append(type: String, value: String, raw: String,
                    options: [String: String] = [:]) {
            // raw 与 type+value 重复：大规则集十万条时
            // 每条多一份字符串分配，隧道内存大户。子规则
            // 展示需要时由 type+value 现拼，不驻留。
            _ = raw
            append(Rule(type: type, value: value, policy: "",
                        raw: "", options: options))
        }

        // 已知规则类型（与 SurgeParser.parseRule 同集）：
        // 远程集里的 GEOIP/DEST-PORT/PROTOCOL 等子规则
        // 必须保留，不能因不在域名/IP 子集就丢弃。
        let knownTypes: Set<String> = [
            "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
            "DOMAIN-WILDCARD", "DOMAIN-REGEX", "IP-CIDR",
            "IP-CIDR6", "GEOIP", "IP-ASN", "PROCESS-NAME",
            "USER-AGENT", "URL-REGEX", "DEST-PORT", "SRC-PORT",
            "IN-PORT", "SRC-IP", "PROTOCOL", "DEVICE-NAME",
            "MAC-ADDRESS", "SCRIPT", "RULE-SET", "DOMAIN-SET",
            "SUBNET", "HOSTNAME-TYPE", "CELLULAR-RADIO",
            "CELLULAR-CARRIER",
        ]
        // 裸参数词（非策略列）：出现时保留为 options。
        let bareParams: Set<String> = [
            "no-resolve", "extended-matching", "dns-failed",
            "requires-resolve", "notification",
        ]

        for rawLine in text.split(separator: "\n", omittingEmptySubsequences: false) {
            if rules.count >= limit {
                OrbitLog.warnOnce(
                    "ruleset-parse-truncated-\(limit)",
                    .memory,
                    "规则集解析达条数上限 \(limit)，尾部子规则已截断"
                    + "（保留前缀、其余不命中）；请拆分或精简规则集")
                break
            }
            var line = String(rawLine).trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//")
                || line.hasPrefix(";") { continue }
            // 行内注释：值里不会出现 " #"，可安全剥离。
            if let r = line.range(of: " #") { line = String(line[..<r.lowerBound]) }
            // Clash payload 列表项：- '...' / - "..."
            if line.hasPrefix("- ") {
                line = String(line.dropFirst(2)).trimmingCharacters(in: .whitespaces)
                if line.count >= 2,
                   (line.hasPrefix("'") && line.hasSuffix("'"))
                    || (line.hasPrefix("\"") && line.hasSuffix("\"")) {
                    line = String(line.dropFirst().dropLast())
                }
            }
            if line.isEmpty { continue }

            let parts = SurgeParser.splitCSVRespectingQuotes(line)
            guard let first = parts.first else { continue }
            let head = first.uppercased()

            // 逻辑子规则：复用 [Ruleset] 段解析（含嵌套）。
            if ["AND", "OR", "NOT"].contains(head) {
                var issues: [ProfileIssue] = []
                if let rule = SurgeParser.parseSubruleLine(
                    line, lineNo: 0, issues: &issues) {
                    append(rule)
                }
                continue
            }
            if head == "FINAL" { continue }

            let type = normalizedRuleType(head)
                ?? (knownTypes.contains(head) ? head : nil)
            if parts.count >= 2, let type {
                // 类型行：第二列为值；其余列中首个非参数裸词
                // 是策略列（忽略），参数（no-resolve 等与
                // k=v）保留。pre-matching 在规则集内无效，忽略。
                var options: [String: String] = [:]
                var policyStripped = false
                for part in parts.dropFirst(2) {
                    let token = part.trimmingCharacters(
                        in: .whitespaces)
                    let lower = token.lowercased()
                    if lower == "pre-matching" {
                        continue
                    } else if bareParams.contains(lower) {
                        options[lower] = "true"
                    } else if let eq = token.firstIndex(of: "=") {
                        options[token[..<eq].lowercased()] =
                            SurgeParser.unquote(
                                String(token[token.index(
                                    after: eq)...]))
                    } else if !policyStripped {
                        policyStripped = true
                    } else {
                        options[lower] = "true"
                    }
                }
                let rawValue = SurgeParser.unquote(parts[1])
                switch type {
                case "DOMAIN", "DOMAIN-SUFFIX":
                    if let domain = normalizedDomain(rawValue) {
                        append(type: type, value: domain,
                               raw: line, options: options)
                    }
                case "DOMAIN-KEYWORD", "DOMAIN-WILDCARD":
                    var value = rawValue.lowercased()
                    while value.hasSuffix(".") { value.removeLast() }
                    append(type: type, value: value, raw: line,
                           options: options)
                case "IP-CIDR", "IP-CIDR6":
                    if let ip = normalizedIPRule(rawValue) {
                        append(type: ip.type, value: ip.value,
                               raw: line, options: options)
                    }
                case "GEOIP", "IP-ASN", "PROTOCOL",
                     "HOSTNAME-TYPE", "CELLULAR-RADIO":
                    append(type: type,
                           value: rawValue.uppercased(),
                           raw: line, options: options)
                default:
                    append(type: type, value: rawValue,
                           raw: line, options: options)
                }
            } else if isUnsupportedTypeToken(first) {
                // 未知类型行跳过，不能误当成域名
                // （类型词本身是合法单标签域名形态）。
                continue
            } else if parts.count == 1 {
                // 纯域名 / 纯 IP 行。
                if let ip = normalizedIPRule(first) {
                    append(type: ip.type, value: ip.value, raw: line)
                } else if let domain = normalizedDomain(first) {
                    let trimmed = first.trimmingCharacters(
                        in: .whitespaces)
                    let hasSuffixPrefix = [".", "+.", "*."]
                        .contains { trimmed.hasPrefix($0) }
                    append(type: isDomainSet && !hasSuffixPrefix
                               ? "DOMAIN" : "DOMAIN-SUFFIX",
                           value: domain, raw: line)
                }
            } else if let domain = normalizedDomain(first) {
                // 域名,策略（无类型列）。
                append(type: "DOMAIN-SUFFIX", value: domain, raw: line)
            } else if let ip = normalizedIPRule(first) {
                // IP/CIDR,策略（无类型列）。
                append(type: ip.type, value: ip.value, raw: line)
            }
            // 其余垃圾行跳过。
        }
        return compacted(rules)
    }

    /// 规则类型归一（含别名）；不支持的类型返回 nil。
    private static func normalizedRuleType(_ head: String) -> String? {
        switch head {
        case "DOMAIN", "HOST": return "DOMAIN"
        case "DOMAIN-SUFFIX", "HOST-SUFFIX": return "DOMAIN-SUFFIX"
        case "DOMAIN-KEYWORD", "HOST-KEYWORD": return "DOMAIN-KEYWORD"
        case "IP-CIDR": return "IP-CIDR"
        case "IP-CIDR6", "IP6-CIDR": return "IP-CIDR6"
        case "DST-PORT": return "DEST-PORT"
        case "SRC-IP-CIDR": return "SRC-IP"
        default: return nil
        }
    }

    /// 是否像不支持的规则类型词（全大写、无点、含字母，如 GEOIP / PROCESS-NAME）。
    /// 代价：全大写单标签域名带策略列（LOCAL,DIRECT）也会被跳过，
    /// 这种写法应改用 DOMAIN-SUFFIX,local,DIRECT。
    private static func isUnsupportedTypeToken(_ first: String) -> Bool {
        !first.contains(".") && !first.contains(":")
            && first == first.uppercased()
            && first.contains(where: { $0.isLetter })
    }

    /// 域名归一：小写、剥 . / +. / *. 前缀与尾点，并做基本合法性校验。
    private static func normalizedDomain(_ s: String) -> String? {
        var d = s.trimmingCharacters(in: .whitespaces).lowercased()
        for prefix in ["+.", "*.", "."] where d.hasPrefix(prefix) {
            d = String(d.dropFirst(prefix.count))
            break
        }
        if d.hasSuffix(".") { d = String(d.dropLast()) }
        guard !d.isEmpty, d.count <= 253, !d.contains("..") else { return nil }
        let labels = d.split(separator: ".", omittingEmptySubsequences: false)
        // 四段纯数字是 IP 形态而非域名（合法 IP 已在调用前处理）。
        if labels.count == 4,
           labels.allSatisfy({ !$0.isEmpty && $0.allSatisfy({ $0.isNumber }) }) {
            return nil
        }
        for label in labels {
            guard !label.isEmpty, label.count <= 63,
                  !label.hasPrefix("-"), !label.hasSuffix("-"),
                  label.allSatisfy({ $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_" })
            else { return nil }
        }
        return d
    }

    /// IP / CIDR 归一：返回规则类型与规范值；裸 IP 补 /32（v4）或 /128（v6）。
    private static func normalizedIPRule(_ s: String) -> (type: String, value: String)? {
        let value = s.trimmingCharacters(in: .whitespaces)
        if let slash = value.firstIndex(of: "/") {
            let ip = String(value[..<slash])
            let prefixRaw = String(value[value.index(after: slash)...])
            guard let prefix = Int(prefixRaw) else { return nil }
            if isIPv4(ip), (0...32).contains(prefix) {
                return ("IP-CIDR", "\(ip)/\(prefix)")
            }
            if isIPv6(ip), (0...128).contains(prefix) {
                return ("IP-CIDR6", "\(ip.lowercased())/\(prefix)")
            }
            return nil
        }
        if isIPv4(value) { return ("IP-CIDR", value + "/32") }
        if isIPv6(value) { return ("IP-CIDR6", value.lowercased() + "/128") }
        return nil
    }

    private static func isIPv4(_ s: String) -> Bool {
        var addr = in_addr()
        return inet_pton(AF_INET, s, &addr) == 1
    }

    private static func isIPv6(_ s: String) -> Bool {
        guard s.contains(":") else { return false }
        var addr = in6_addr()
        return inet_pton(AF_INET6, s, &addr) == 1
    }

    // MARK: - 合并缓存到 Profile / 引擎

    /// 配置里引用的全部远程资源 URL（规则集 + policy-path），去重保序。
    /// [Host] 的 RULE-SET:/DOMAIN-SET: 前缀引用
    /// （与 [Rule] 同 URL 共享下载/缓存）。
    public static func hostSetReferences(profile: Profile)
        -> [(key: String, isDomainSet: Bool)] {
        profile.hosts.compactMap {
            HostMatcher.setReference(pattern: $0.pattern)
        }
    }

    /// 一处规则集引用：key 为 URL / 内置集名，
    /// interval 为该处 update-interval 原值
    /// （nil 未写、0 同未写、<0 禁用自动更新）。
    struct RuleSetReference {
        let key: String
        let isDomainSet: Bool
        let interval: Int?
    }

    /// 配置实际引用的全部规则集（远程 + 内置），
    /// 供下载目标、缓存装载与 URL 清单共用同一
    /// 口径——此前三处各扫一遍且口径不一：逻辑
    /// 规则（AND/OR/NOT）子规则里的 RULE-SET、
    /// [Host] 的 RULE-SET:/DOMAIN-SET: 集合在
    /// targets 里漏掉（永不下载），本地
    /// [Ruleset <name>] 段名又被当 URL 去下载。
    /// 现统一：递归逻辑子规则；纳入 [Host] 集合；
    /// 本地段名不作远程目标，而是展开其子规则
    /// 继续收集内层引用（段内嵌套远程集同样要
    /// 下载；每段只展开一次防环）。内置集保留
    /// 在结果里（缓存装载要用），下载侧过滤。
    /// 同一 key 多处引用保留多条（interval 合并
    /// 在 targets 里做），保序：[Rule] 在前、
    /// [Host] 在后，与旧 remoteResourceURLs 一致。
    static func ruleSetReferences(profile: Profile)
        -> [RuleSetReference] {
        var references: [RuleSetReference] = []
        var expandedSections: Set<String> = []
        func collect(rules: [Rule]) {
            for rule in rules {
                if rule.type == "RULE-SET"
                    || rule.type == "DOMAIN-SET" {
                    let interval = rule.options[
                        "update-interval"].flatMap(Int.init)
                    if isBuiltinRuleSetName(rule.value) {
                        references.append(RuleSetReference(
                            key: rule.value,
                            isDomainSet: rule.type == "DOMAIN-SET",
                            interval: interval))
                    } else if let section = profile
                        .rulesetSections[rule.value] {
                        // 本地段：展开内层，不下载段名。
                        if expandedSections
                            .insert(rule.value).inserted {
                            collect(rules: section)
                        }
                    } else if !rule.value
                        .trimmingCharacters(
                            in: .whitespaces).isEmpty {
                        references.append(RuleSetReference(
                            key: rule.value,
                            isDomainSet: rule.type == "DOMAIN-SET",
                            interval: interval))
                    }
                }
                // 逻辑子规则递归（普通规则 subrules 为空）。
                if !rule.subrules.isEmpty {
                    collect(rules: rule.subrules)
                }
            }
        }
        collect(rules: profile.rules)
        for reference in hostSetReferences(profile: profile) {
            if isBuiltinRuleSetName(reference.key) {
                references.append(RuleSetReference(
                    key: reference.key,
                    isDomainSet: reference.isDomainSet,
                    interval: nil))
            } else if let section = profile
                .rulesetSections[reference.key] {
                if expandedSections
                    .insert(reference.key).inserted {
                    collect(rules: section)
                }
            } else {
                references.append(RuleSetReference(
                    key: reference.key,
                    isDomainSet: reference.isDomainSet,
                    interval: nil))
            }
        }
        return references
    }

    public static func remoteResourceURLs(profile: Profile) -> [String] {
        var seen: Set<String> = []
        var urls: [String] = []
        for reference in ruleSetReferences(profile: profile) {
            // 内置集（LAN / GEOSITE-* / CN-DOMAINS）不走远程下载；
            // 本地 [Ruleset] 段名已在收集时展开、不出现在此。
            guard !isBuiltinRuleSetName(reference.key)
            else { continue }
            if seen.insert(reference.key).inserted {
                urls.append(reference.key)
            }
        }
        for group in profile.groups {
            if let path = normalizedPolicyPath(group),
               seen.insert(path).inserted {
                urls.append(path)
            }
        }
        return urls
    }

    /// 从缓存读出各规则集的子规则，key 为规则集 URL（与 RuleEngine.ruleSets 一致）。
    /// 无缓存的规则集不出现在结果里（引擎匹配时自然跳过）。
    public static func cachedRuleSets(profile: Profile,
                                      directory: URL? = nil) -> [String: [Rule]] {
        var sets: [String: [Rule]] = [:]
        // 与下载目标同一收集口径：逻辑子规则内、
        // [Host] 集合、本地段展开后的内层远程集
        // 都装载（同 key 只解析一次，见下 guard）；
        // 本地段本身由引擎直接读 rulesetSections，
        // 不进 ruleSets 表。
        let references = ruleSetReferences(profile: profile)
        // 内置集别名共享同一份展开数组（CoW 同缓冲）：
        // CN-DOMAINS/CHINA-DOMAINS 与 GEOSITE- 大小写
        // 变体此前各解析一份整表常驻（CN 表数万条，
        // 重复一份即 MB 级）。LAN 与 SYSTEM 是不同
        // 集，不合并（canonical 只归一大小写与 CN 别名）。
        var builtinShared: [String: [Rule]] = [:]
        func canonicalBuiltinKey(_ value: String) -> String {
            let name = value.uppercased()
            return name == "CHINA-DOMAINS"
                ? "CN-DOMAINS" : name
        }
        // 总量预算（条数+估算字节双闸）：按配置
        // 引用顺序分配，靠前规则集优先完整保留，
        // 靠后规则集尾部截断；预算耗尽后其余集
        // 置空集（不命中）而非整表丢弃，FINAL 与
        // 靠前规则照常工作，不自砖。别名共享集
        // 只计一次预算（CoW 同缓冲）。
        var remainingRules = maxTotalRuleSetRules
        var remainingBytes = maxTotalRuleSetBytes
        var totalRules = 0
        var totalBytes = 0
        var truncatedSets: [String] = []
        func label(for key: String) -> String {
            // 日志只带内置名/主机名/文件名，不带
            // 订阅 URL 全文（可能含 token）。
            if isBuiltinRuleSetName(key) { return key }
            if let host = URL(string: key)?.host {
                return "远程规则集（\(host)）"
            }
            return "本地规则集（\((key as NSString).lastPathComponent)）"
        }
        func admit(_ rules: [Rule], for key: String) -> [Rule] {
            guard remainingRules > 0, remainingBytes > 0
            else {
                if !rules.isEmpty {
                    truncatedSets.append(
                        "\(label(for: key)) 预算耗尽整集未装载"
                        + "（\(rules.count) 条）")
                }
                return []
            }
            let capped = truncatedToBudget(
                rules, maxCount: remainingRules,
                maxBytes: remainingBytes)
            if capped.dropped > 0 {
                truncatedSets.append(
                    "\(label(for: key)) 截断 \(capped.dropped) 条"
                    + "（保留 \(capped.rules.count) 条）")
            }
            let bytes = estimatedResidentBytes(capped.rules)
            remainingRules -= capped.rules.count
            remainingBytes -= bytes
            totalRules += capped.rules.count
            totalBytes += bytes
            return capped.rules
        }
        for reference in references {
          // 每集解析在独立 autoreleasepool 内：整份
          // 文本/split 中间量集与集之间及时释放，
          // 不叠加成启动峰值。
          autoreleasepool {
            let rule = (value: reference.key,
                        type: reference.isDomainSet
                            ? "DOMAIN-SET" : "RULE-SET")
            guard sets[rule.value] == nil else { return }
            // 内置集：RULE-SET,LAN / GEOSITE-<名单> / CN-DOMAINS
            // （数据随 App 打包，见 Resources/Data/LICENSES.md）。
            // 数据未打包时返回空集，规则不命中且不误走远程下载。
            if isBuiltinRuleSetName(rule.value) {
                let canonical = canonicalBuiltinKey(rule.value)
                if let shared = builtinShared[canonical] {
                    // 别名共享：不重复计预算。
                    sets[rule.value] = shared
                } else {
                    let rules = builtinRuleSet(
                        named: rule.value) ?? []
                    let admitted = admit(rules, for: rule.value)
                    builtinShared[canonical] = admitted
                    sets[rule.value] = admitted
                }
                return
            }
            // 解析期上限取单集上限与总量剩余较小者，
            // 靠后大集不先整表物化再截断。
            let parseLimit = min(maxRulesPerSet,
                                 max(0, remainingRules))
            if parseLimit == 0 || remainingBytes <= 0 {
                // 预算耗尽：不解析、不物化，置空集
                // 明示（靠前规则与 FINAL 不受影响）。
                truncatedSets.append(
                    "\(label(for: rule.value)) 预算耗尽未装载")
                sets[rule.value] = []
                return
            }
            // 本地文件集：file://<App Group 相对路径> 或裸文件名
            // （App Group 容器内 RuleSets/ 目录）。
            if let text = localRuleSetText(rule.value) {
                sets[rule.value] = admit(
                    parseRuleSet(
                        text: text,
                        isDomainSet: rule.type == "DOMAIN-SET",
                        limit: parseLimit),
                    for: rule.value)
                return
            }
            guard let text = cachedText(for: rule.value,
                                        directory: directory)
            else { return }
            sets[rule.value] = admit(
                parseRuleSet(text: text,
                             isDomainSet: rule.type == "DOMAIN-SET",
                             limit: parseLimit),
                for: rule.value)
          }
        }
        if !truncatedSets.isEmpty {
            OrbitLog.warn(.memory,
                "规则集总量超限（上限 \(maxTotalRuleSetRules) 条 / "
                + "\(maxTotalRuleSetBytes / 1_048_576)MB 估算常驻），"
                + "按引用顺序保留靠前规则集、尾部截断："
                + truncatedSets.joined(separator: "；")
                + "。被截子规则不命中，其余规则与 FINAL 照常；"
                + "请精简规则集或调整引用顺序")
        } else if totalRules > 60_000 {
            OrbitLog.warn(.memory,
                "规则集展开共 \(totalRules) 条子规则"
                + "（估算常驻约 \(totalBytes / 1_048_576)MB），"
                + "可能抬高隧道常态内存")
        }
        return sets
    }

    /// 内置 LAN 规则集（私有/保留网段 + .local 域名）。
    public static var lanRules: [Rule] { BuiltinRulesets.lan }

    // MARK: - 内置规则集（打包数据）

    /// 是否内置规则集名：LAN、CN-DOMAINS（别名 CHINA-DOMAINS）、
    /// GEOSITE-<名单名>（v2fly domain-list-community 名单，
    /// 如 GEOSITE-GEOLOCATION-CN、GEOSITE-GOOGLE、
    /// GEOSITE-CATEGORY-ADS-ALL；名单名大小写不敏感）。
    public static func isBuiltinRuleSetName(_ value: String) -> Bool {
        let name = value.uppercased()
        return name == "LAN" || name == "SYSTEM" || name == "CN-DOMAINS"
            || name == "CHINA-DOMAINS" || name.hasPrefix("GEOSITE-")
    }

    /// 内置规则集子规则；数据未打包/名单不存在返回 nil。
    /// 只解析被引用的名单，不把整份数据展开进内存：
    /// geosite 全文约 3.8MB 文本、11.5 万条，单名单通常数千条。
    public static func builtinRuleSet(named value: String) -> [Rule]? {
        if let rules = BuiltinRulesets.rules(named: value) {
            return compacted(rules)
        }
        let name = value.uppercased()
        if name == "LAN" { return lanRules }
        if name == "CN-DOMAINS" || name == "CHINA-DOMAINS" {
            return withBundledLines(.chinaDomains) {
                parseChinaDomains(lines: $0)
            }
        }
        if name.hasPrefix("GEOSITE-") {
            let listName = String(name.dropFirst("GEOSITE-".count))
                .lowercased()
            guard !listName.isEmpty else { return nil }
            return withBundledLines(.geosite) {
                parseGeosite(lines: $0, listName: listName)
            } ?? nil
        }
        return nil
    }

    /// 内置文本数据逐行入口：.app 内为 .deflate
    /// （流式解压），测试注入/本地为明文（mmap）。
    /// 解压中途失败整集作废返回 nil 并记日志，
    /// 不拿半份名单冒充完整规则集。
    private static func withBundledLines<T>(
        _ resource: BundledData.Resource,
        _ body: (AnySequence<String>) -> T
    ) -> T? {
        guard let url = BundledData.url(for: resource)
        else { return nil }
        if url.pathExtension == "deflate" {
            guard let lines = DeflateLines(url: url)
            else { return nil }
            let result = body(AnySequence(lines))
            if lines.failed {
                OrbitLog.warn(.system,
                    "内置数据解压失败：\(url.lastPathComponent)，"
                    + "该内置规则集不可用")
                return nil
            }
            return result
        }
        guard let lines = MappedLines(url: url)
        else { return nil }
        return body(AnySequence(lines))
    }

    /// 解析 dlc.dat_plain.yml 中指定名单：
    /// domain:x → DOMAIN-SUFFIX，full:x → DOMAIN，
    /// keyword:x → DOMAIN-KEYWORD；regexp:x 无对应域名规则类型，
    /// 跳过（全文约 373 条）。属性后缀（:@cn 等）剥离。
    /// 名单不存在返回 nil，存在但为空返回空数组。
    static func parseGeosite(text: String, listName: String) -> [Rule]? {
        parseGeosite(
            lines: text.split(separator: "\n",
                              omittingEmptySubsequences: false)
                .map(String.init),
            listName: listName)
    }

    /// 逐行版：内置数据走 MappedLines 流式扫描，
    /// 不把 3.8MB 全文整载成 String 再 split 复制
    /// （启动瞬时峰值大户）；只物化目标名单条目。
    static func parseGeosite<S: Sequence>(
        lines: S, listName: String
    ) -> [Rule]? where S.Element == String {
        var rules: [Rule] = []
        var seen: Set<String> = []
        var inTargetList = false
        var found = false
        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("- name:") {
                let name = line.dropFirst("- name:".count)
                    .trimmingCharacters(in: .whitespaces)
                    .trimmingCharacters(in: CharacterSet(charactersIn: "\""))
                inTargetList = name.lowercased() == listName
                if inTargetList { found = true }
                continue
            }
            guard inTargetList, line.hasPrefix("- \""),
                  line.hasSuffix("\"") else { continue }
            var entry = String(line.dropFirst(3).dropLast())
            if let attr = entry.range(of: ":@") {
                entry = String(entry[..<attr.lowerBound])
            }
            guard let colon = entry.firstIndex(of: ":") else { continue }
            let kind = String(entry[..<colon])
            let value = String(entry[entry.index(after: colon)...])
            let type: String
            switch kind {
            case "domain": type = "DOMAIN-SUFFIX"
            case "full": type = "DOMAIN"
            case "keyword": type = "DOMAIN-KEYWORD"
            default: continue   // regexp 等不支持类型跳过
            }
            let normalized = type == "DOMAIN-KEYWORD"
                ? value.lowercased() : normalizedDomain(value)
            guard let normalized,
                  seen.insert(type + "|" + normalized).inserted else {
                continue
            }
            rules.append(Rule(type: type, value: normalized, policy: "",
                              raw: ""))
            if rules.count >= maxRulesPerSet {
                OrbitLog.warnOnce(
                    "geosite-parse-truncated", .memory,
                    "GEOSITE-\(listName) 达单集上限 \(maxRulesPerSet) 条，"
                    + "尾部已截断（保留前缀）")
                break
            }
        }
        return found ? compacted(rules) : nil
    }

    /// 解析 dnsmasq-china-list 的 server=/<域名>/<DNS> 行，
    /// 全部按 DOMAIN-SUFFIX 语义（中国域名直连集）。
    static func parseChinaDomains(text: String) -> [Rule] {
        parseChinaDomains(
            lines: text.split(separator: "\n",
                              omittingEmptySubsequences: false)
                .map(String.init))
    }

    static func parseChinaDomains<S: Sequence>(
        lines: S
    ) -> [Rule] where S.Element == String {
        var rules: [Rule] = []
        var seen: Set<String> = []
        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard line.hasPrefix("server=/") else { continue }
            let rest = line.dropFirst("server=/".count)
            guard let slash = rest.firstIndex(of: "/") else { continue }
            guard let domain = normalizedDomain(String(rest[..<slash])),
                  seen.insert(domain).inserted else { continue }
            rules.append(Rule(type: "DOMAIN-SUFFIX", value: domain,
                              policy: "", raw: ""))
            if rules.count >= maxRulesPerSet {
                OrbitLog.warnOnce(
                    "china-domains-parse-truncated", .memory,
                    "CN-DOMAINS 达单集上限 \(maxRulesPerSet) 条，"
                    + "尾部已截断（保留前缀）")
                break
            }
        }
        return compacted(rules)
    }

    /// mmap 逐行序列：文件以 .mappedIfSafe 映射，
    /// 逐行切 String 交付，整份文本不驻留堆内存
    /// （触页由系统按需回收，计入 footprint 的只是
    /// 扫描过的页且可被回收）。映射失败回退整读。
    struct MappedLines: Sequence, IteratorProtocol {
        private let data: Data
        private var offset: Int

        init?(url: URL) {
            if let mapped = try? Data(
                contentsOf: url, options: .mappedIfSafe) {
                data = mapped
            } else if let loaded = try? Data(contentsOf: url) {
                data = loaded
            } else {
                return nil
            }
            offset = data.startIndex
        }

        mutating func next() -> String? {
            guard offset < data.endIndex else { return nil }
            let start = offset
            if let newline = data[offset...]
                .firstIndex(of: 0x0A) {
                offset = data.index(after: newline)
                return String(
                    decoding: data[start..<newline],
                    as: UTF8.self)
            }
            offset = data.endIndex
            return String(decoding: data[start...],
                          as: UTF8.self)
        }
    }

    /// raw DEFLATE 流式解压逐行序列（.app 内置文本
    /// 数据形态，构建脚本以 zlib wbits=-15 压缩，
    /// Apple Compression 的 COMPRESSION_ZLIB 即 raw
    /// DEFLATE）。压缩数据 mmap、解压 64KB 一块喂
    /// 行缓冲，整份明文（3.8/3.9MB）不驻留堆内存，
    /// 与 MappedLines 同口径守扩展内存上限。
    /// 失败（格式损坏/行超限）置 failed 并终止迭代，
    /// 调用方整集作废，不用半份数据。
    final class DeflateLines: Sequence, IteratorProtocol {
        private let compressed: Data
        private var stream: UnsafeMutablePointer<compression_stream>?
        private var srcOffset = 0
        private var pending: [UInt8] = []
        private var pendingHead = 0
        private var finished = false
        private(set) var failed = false
        private var dstBuffer = [UInt8](
            repeating: 0, count: 64 * 1024)
        /// 单行上限：域名表行远短于此，超限即数据损坏。
        private static let maxLineBytes = 1024 * 1024

        init?(url: URL) {
            if let mapped = try? Data(
                contentsOf: url, options: .mappedIfSafe) {
                compressed = mapped
            } else if let loaded = try? Data(contentsOf: url) {
                compressed = loaded
            } else {
                return nil
            }
            let ptr = UnsafeMutablePointer<compression_stream>
                .allocate(capacity: 1)
            let status = compression_stream_init(
                ptr, COMPRESSION_STREAM_DECODE,
                COMPRESSION_ZLIB)
            guard status.rawValue
                    == COMPRESSION_STATUS_OK.rawValue else {
                ptr.deallocate()
                return nil
            }
            stream = ptr
        }

        deinit {
            if let stream {
                compression_stream_destroy(stream)
                stream.deallocate()
            }
        }

        func next() -> String? {
            while true {
                if let newline = pending[pendingHead...]
                    .firstIndex(of: 0x0A) {
                    let line = String(
                        decoding: pending[pendingHead..<newline],
                        as: UTF8.self)
                    pendingHead = newline + 1
                    if pendingHead >= pending.count {
                        pending.removeAll(keepingCapacity: true)
                        pendingHead = 0
                    }
                    return line
                }
                if failed { return nil }
                if finished {
                    guard pendingHead < pending.count
                    else { return nil }
                    let line = String(
                        decoding: pending[pendingHead...],
                        as: UTF8.self)
                    pending.removeAll()
                    pendingHead = 0
                    return line
                }
                if pending.count - pendingHead
                    > Self.maxLineBytes {
                    failed = true
                    return nil
                }
                decodeMore()
            }
        }

        /// 解压一块（至多 64KB）追加到行缓冲。
        private func decodeMore() {
            guard let stream else {
                failed = true
                finished = true
                return
            }
            // 压实已消费前缀，pending 不随全文增长。
            if pendingHead > 0 {
                pending.removeFirst(pendingHead)
                pendingHead = 0
            }
            let remaining = compressed.count - srcOffset
            guard !compressed.isEmpty else {
                failed = true
                finished = true
                return
            }
            let status: compression_status = compressed
                .withUnsafeBytes { raw in
                    dstBuffer.withUnsafeMutableBufferPointer { dst in
                        stream.pointee.src_ptr = raw.baseAddress!
                            .advanced(by: srcOffset)
                            .assumingMemoryBound(to: UInt8.self)
                        stream.pointee.src_size = remaining
                        stream.pointee.dst_ptr = dst.baseAddress!
                        stream.pointee.dst_size = dst.count
                        let flags: Int32 = remaining == 0
                            ? Int32(COMPRESSION_STREAM_FINALIZE
                                .rawValue)
                            : 0
                        return compression_stream_process(
                            stream, flags)
                    }
                }
            let consumed = remaining - stream.pointee.src_size
            let produced = dstBuffer.count
                - stream.pointee.dst_size
            srcOffset += consumed
            if produced > 0 {
                pending.append(
                    contentsOf: dstBuffer[..<produced])
            }
            switch status.rawValue {
            case COMPRESSION_STATUS_END.rawValue:
                finished = true
            case COMPRESSION_STATUS_OK.rawValue:
                if consumed == 0 && produced == 0 {
                    // 无进展（输入耗尽却未到流尾）：
                    // 数据截断，整集作废。
                    failed = true
                    finished = true
                }
            default:
                failed = true
                finished = true
            }
        }
    }

    /// 本地规则集文本：file:// 相对 App Group，或裸文件名查 RuleSets/。
    static func localRuleSetText(_ value: String) -> String? {
        guard !value.lowercased().hasPrefix("http") else { return nil }
        guard let container = SharedConfig.containerURL else { return nil }
        let relative = value.hasPrefix("file://")
            ? String(value.dropFirst("file://".count)) : value
        let candidates = [
            container.appendingPathComponent(relative),
            container.appendingPathComponent("RuleSets")
                .appendingPathComponent(relative),
        ]
        for url in candidates {
            // 本地文件与远程响应同闸：此前整文件
            // 无上限物化，用户放一个几十 MB 文件
            // 即在启动装载时打爆扩展。超限只读
            // 前 maxResponseBytes 并在行边界截断，
            // 保留前缀规则、不整集作废。
            guard let handle = try? FileHandle(
                forReadingFrom: url) else { continue }
            defer { try? handle.close() }
            guard let data = try? handle.read(
                upToCount: maxResponseBytes + 1),
                  !data.isEmpty else { continue }
            if data.count > maxResponseBytes {
                OrbitLog.warnOnce(
                    "local-ruleset-truncated-\(url.lastPathComponent)",
                    .memory,
                    "本地规则集 \(url.lastPathComponent) 超过 "
                    + "\(maxResponseBytes / 1024 / 1024)MB，"
                    + "只装载前段（行边界截断）")
                let head = data.prefix(maxResponseBytes)
                let cut = head.lastIndex(of: 0x0A)
                    .map { head[..<$0] } ?? head
                if let text = String(
                    data: Data(cut), encoding: .utf8) {
                    return text
                }
                continue
            }
            if let text = String(data: data, encoding: .utf8) {
                return text
            }
        }
        return nil
    }

    /// 订阅原文解析备忘：App 预览每次编辑重算合并、
    /// 原文未变不重复读盘解析（大订阅数千节点）；
    /// Tunnel 侧 applyCached 后即清（见 applyCached）。
    /// 以缓存文件大小+修改时间为戳（store 原子写会
    /// 更新 mtime）；最多 2 份、单份超 20000 节点
    /// 不缓存，内存有界。
    private static var parsedSubscriptionCache:
        [String: (stamp: String, nodes: [ProxyNode])] = [:]
    private static let parsedSubscriptionCacheLimit = 2

    private static func cachedSubscriptionNodes(
        for path: String, directory: URL?
    ) -> [ProxyNode]? {
        guard let dir = resolvedDirectory(directory)
        else { return nil }
        let file = dir.appendingPathComponent(
            cacheKey(for: path) + ".txt")
        // 缓存文件已清掉：备忘一并失效，不返回旧节点。
        guard let attrs = try? FileManager.default
            .attributesOfItem(atPath: file.path) else {
            lock.lock()
            parsedSubscriptionCache.removeValue(
                forKey: dir.path + "|" + path)
            lock.unlock()
            return nil
        }
        let stamp = "\((attrs[.size] as? NSNumber)?.int64Value ?? -1)"
            + "|\((attrs[.modificationDate] as? Date)?.timeIntervalSince1970 ?? -1)"
        let key = dir.path + "|" + path
        lock.lock()
        let hit = parsedSubscriptionCache[key]
        lock.unlock()
        if let hit, hit.stamp == stamp { return hit.nodes }
        guard let text = cachedText(for: path,
                                    directory: directory)
        else { return nil }
        let nodes = NodeURI.parseSubscription(text: text)
        if nodes.count <= 20_000 {
            lock.lock()
            if parsedSubscriptionCache.count
                >= parsedSubscriptionCacheLimit,
               parsedSubscriptionCache[key] == nil {
                parsedSubscriptionCache.removeAll()
            }
            parsedSubscriptionCache[key] = (stamp, nodes)
            lock.unlock()
        }
        return nodes
    }

    /// 内存压力释放订阅解析备忘（节点已合并进引擎
    /// profile，备忘是重复驻留；下次重载按需重解析）。
    public static func clearParsedCache() {
        lock.lock()
        parsedSubscriptionCache.removeAll()
        lock.unlock()
        SubscriptionScriptTransform.clearCache()
    }

    /// 从缓存读出各 policy-path 的订阅节点，key 为 policy-path URL。
    public static func cachedNodesByPolicyPath(profile: Profile,
                                               directory: URL? = nil) -> [String: [ProxyNode]] {
        var out: [String: [ProxyNode]] = [:]
        for group in profile.groups {
            guard let path = normalizedPolicyPath(group),
                  out[path] == nil,
                  let nodes = cachedSubscriptionNodes(
                    for: path, directory: directory)
            else { continue }
            out[path] = nodes
        }
        return out
    }

    /// 各 policy-path 订阅的用量快照（组名 + 用量），
    /// 供诊断页展示；同一订阅被多组引用只报一次（首组名），
    /// 服务未返回 subscription-userinfo 的不出现（不编造）。
    public static func subscriptionUsages(
        profile: Profile, directory: URL? = nil)
        -> [(group: String, usage: SubscriptionUsage)] {
        var seen: Set<String> = []
        var result: [(group: String, usage: SubscriptionUsage)] = []
        for group in profile.groups {
            guard let path = normalizedPolicyPath(group),
                  seen.insert(path).inserted,
                  let usage = cachedResource(
                    for: path, directory: directory)?.usage
            else { continue }
            result.append((group.name, usage))
        }
        return result
    }

    /// 纯函数：把订阅节点合并进 Profile，返回新 Profile（不读缓存、不改引擎，便于测试）。
    /// - cachedNodes 的 key 为 policy-path URL；
    /// - 节点并入 proxies：同名同内容复用，同名不同内容自动改名加 " 2" / " 3" 后缀
    ///   （与策略组名、DIRECT / REJECT 冲突同样改名）；
    /// - 合并去重（默认开，组参数 sub-dedupe=false 关）：异名同身份
    ///   （协议+地址+端口+凭据指纹，见 SubscriptionTransform
    ///   .nodeIdentity）只留首个，后到组成员指向首个最终名；
    ///   配置已有节点优先于订阅节点、先合并的组优先；
    /// - 对应策略组 members 追加订阅节点名（去重）；同一 policy-path 被多个组引用时
    ///   节点只入一份、各组都追加；
    /// - select 组 selected 为空或已不在 members 中时，重置为第一个成员。
    public static func merge(profile: Profile,
                             withCachedNodes cachedNodes: [String: [ProxyNode]]) -> Profile {
        merge(profile: profile) { group in
            normalizedPolicyPath(group).flatMap { cachedNodes[$0] }
        }
    }

    /// merge 的按组取节点版：applyCached 在此应用
    /// 每组的订阅转换（SubscriptionTransform，
    /// 同一 policy-path 被多组引用时各组过滤/重命名
    /// 互不影响）。finalName 映射键含组名，转换后
    /// 同名不同内容仍走既有改名去重。
    static func merge(profile: Profile,
                      nodesForGroup: (ProxyGroup) -> [ProxyNode]?)
        -> Profile {
        var merged = profile
        let groupNames = Set(profile.groups.map(\.name))
        // (组名, 原节点名, 身份) -> 合并后的最终名，
        // 保证多组引用同一订阅时映射一致；键含身份，
        // 同组同名不同身份不误映射到首个（走改名）。
        var finalName: [String: String] = [:]
        // 身份 -> 首个最终名（合并去重索引）：
        // 配置已有节点先入索引（优先保留），
        // 订阅节点按合并顺序登记，先到者胜。
        var identityIndex: [String: String] = [:]
        for proxy in profile.proxies {
            if let identity = SubscriptionTransform
                .nodeIdentity(proxy),
               identityIndex[identity] == nil {
                identityIndex[identity] = proxy.name
            }
        }

        // 合并索引：此前每节点对 merged.proxies /
        // members 线性扫描，万级节点订阅合并是
        // O(n²) 字符串比较，隧道启动/热重载时
        // 可卡数十秒。proxyByName 只记首个同名
        // 节点（与旧 first(where:) 语义一致）。
        var proxyNames = Set(profile.proxies.map(\.name))
        var proxyByName: [String: ProxyNode] = [:]
        for proxy in profile.proxies
        where proxyByName[proxy.name] == nil {
            proxyByName[proxy.name] = proxy
        }
        func registerMerged(_ node: ProxyNode) {
            proxyNames.insert(node.name)
            if proxyByName[node.name] == nil {
                proxyByName[node.name] = node
            }
        }
        var mergedGroups: [ProxyGroup] = []
        for group in profile.groups {
            var members = group.members
            var memberSet = Set(members)
            if let nodes = nodesForGroup(group) {
                let dedupe = SubscriptionTransform(
                    options: group.options).dedupe
                for node in nodes {
                    let identity = SubscriptionTransform
                        .nodeIdentity(node)
                    let mapKey = group.name + "\u{1}"
                        + node.name + "\u{1}"
                        + (identity ?? "")
                    let name: String
                    if let mapped = finalName[mapKey] {
                        name = mapped
                    } else if dedupe, let identity,
                              let first = identityIndex[identity],
                              proxyNames.contains(first) {
                        // 异名同身份：复用首个节点，
                        // 本组成员指向其最终名。
                        name = first
                        finalName[mapKey] = name
                    } else if let existing = proxyByName[node.name],
                              existing == node {
                        name = node.name          // 同名同内容：复用已有节点
                        finalName[mapKey] = name
                    } else if proxyNames.contains(node.name)
                                || groupNames.contains(node.name)
                                || node.name == "DIRECT" || node.name == "REJECT" {
                        var n = 2
                        while proxyNames.contains("\(node.name) \(n)")
                                || groupNames.contains("\(node.name) \(n)") { n += 1 }
                        name = "\(node.name) \(n)"
                        let renamedNode = renamed(node, to: name)
                        merged.proxies.append(renamedNode)
                        registerMerged(renamedNode)
                        finalName[mapKey] = name
                    } else {
                        name = node.name
                        merged.proxies.append(node)
                        registerMerged(node)
                        finalName[mapKey] = name
                    }
                    // 登记身份（关去重的组也登记，
                    // 供后续开去重的组复用首个）。
                    if let identity,
                       identityIndex[identity] == nil {
                        identityIndex[identity] = name
                    }
                    if memberSet.insert(name).inserted {
                        members.append(name)
                    }
                }
            }
            var selected = group.selected
            if group.kind == .select,
               selected == nil || !memberSet.contains(selected!) {
                selected = members.first
            }
            mergedGroups.append(ProxyGroup(
                name: group.name, kind: group.kind, members: members,
                selected: selected, testURL: group.testURL,
                interval: group.interval,
                policyPath: normalizedPolicyPath(group),
                timeout: group.timeout, tolerance: group.tolerance,
                updateInterval: group.updateInterval,
                options: group.options, conditions: group.conditions,
                conditionOrder: group.conditionOrder))
        }
        merged.groups = mergedGroups
        return merged
    }

    private static func renamed(_ node: ProxyNode, to name: String) -> ProxyNode {
        ProxyNode(name: name, kind: node.kind, host: node.host, port: node.port,
                  username: node.username, password: node.password, options: node.options)
    }

    /// 订阅叠加合并的唯一实现：policy-path 缓存节点
    /// 经每组 sub-* 转换后合并进 Profile。Tunnel
    /// （applyCached）与 App 预览（AppState.reparse /
    /// 覆盖层预览）共用同一函数、同一缓存数据源，
    /// 预览看到的组员就是隧道实际跑的组员——此前
    /// App 预览不合并缓存订阅，组里看不到订阅节点。
    public static func mergedProfileWithCachedSubscriptions(
        profile: Profile, directory: URL? = nil
    ) -> Profile {
        // 无 policy-path 组时原样返回，不读缓存。
        guard profile.groups.contains(
            where: { normalizedPolicyPath($0) != nil }) else {
            return profile
        }
        let byPath = cachedNodesByPolicyPath(
            profile: profile, directory: directory)
        let merged = merge(profile: profile) { group in
            guard let path = normalizedPolicyPath(group),
                  let nodes = byPath[path] else { return nil }
            // Sub-Store 式转换：按组 sub-* 参数
            // 声明式过滤/重命名 + 可选 JS 脚本
            // （无参数原样）。JS 失败保留转换前
            // 节点并报错，不丢订阅。
            let transform = SubscriptionTransform(
                options: group.options)
            if transform.isEmpty { return nodes }
            let issues = transform.validate()
            if !issues.isEmpty {
                OrbitLog.warn(.profile,
                    "订阅转换参数问题（组 \(group.name)）："
                    + issues.joined(separator: "；"))
            }
            let result = transform.applyWithScript(
                nodes: nodes, groupName: group.name)
            if let error = result.error {
                // 同组同错只记一次：applyCached 在
                // 刷新/重载时反复调用，防刷屏。
                OrbitLog.warnOnce(
                    "sub-script-\(group.name)-\(error)",
                    .profile,
                    "订阅 JS 转换失败（组 \(group.name)）："
                    + "\(error)；保留 \(result.nodes.count) 个节点")
            }
            return result.nodes
        }
        return merged
    }

    /// 同步把缓存应用到引擎：填充 engine.ruleSets，并把 policy-path 缓存节点
    /// 合并进 profile 后更新 engine.profile。engine 的 selections / latencies 不受影响。
    /// 返回合并后的 Profile。传入的 profile 应为原始解析结果（重复调用幂等）。
    @discardableResult
    public static func applyCached(profile: Profile, engine: RuleEngine,
                                   directory: URL? = nil) -> Profile {
        engine.ruleSets = cachedRuleSets(profile: profile, directory: directory)
        let merged = mergedProfileWithCachedSubscriptions(
            profile: profile, directory: directory)
        engine.update(profile: merged)
        // 隧道扩展内不保留订阅解析备忘：节点已合并进
        // 引擎 profile，备忘是整份重复驻留（大订阅
        // 数千节点）；下次重载按需重解析。App 预览
        // 频繁重算，保留备忘换响应速度。
        if ScriptEngine.isExtensionProcess {
            clearParsedCache()
        }
        return merged
    }

    // MARK: - 异步刷新

    /// 一个待刷新的远程资源（同一 URL 被多处引用时
    /// 合并为一个目标）。interval：nil 未写（用
    /// 默认间隔）、<0 禁用自动更新、>0 刷新间隔秒。
    struct Target {
        let urlString: String
        var interval: Int?
        var isRuleSet = false
        var isPolicyPath = false
        /// 判过期用的有效间隔（未写 -> 默认，
        /// 禁用标记原样保留给 isStale）。
        var effectiveInterval: Int {
            interval ?? defaultUpdateInterval
        }
    }

    /// 多处引用同一 URL 时的间隔合并：任一处写了
    /// 正间隔就按最小正间隔刷新（那处需要新鲜度）；
    /// 无正间隔时，任一处写了负值（显式禁用）就
    /// 禁用——未写只是无意见，不压过显式禁用；
    /// 全未写/写 0 则 nil（默认间隔）。
    static func mergedInterval(_ a: Int?, _ b: Int?) -> Int? {
        let positives = [a, b].compactMap {
            ($0 ?? 0) > 0 ? $0 : nil
        }
        if let smallest = positives.min() { return smallest }
        if (a ?? 0) < 0 || (b ?? 0) < 0 { return -1 }
        return nil
    }

    /// 下载目标清单：规则集引用走统一收集
    /// （逻辑子规则内 RULE-SET、[Host] 集合、
    /// 本地 [Ruleset] 段展开内层、段名本身排除、
    /// 内置集排除）+ 各组 policy-path（空值已
    /// 归一 nil，不入目标）。
    static func targets(profile: Profile) -> [Target] {
        var order: [String] = []
        var byURL: [String: Target] = [:]
        func add(urlString: String, interval: Int?,
                 ruleSet: Bool) {
            if var existing = byURL[urlString] {
                existing.interval = mergedInterval(
                    existing.interval, interval)
                if ruleSet {
                    existing.isRuleSet = true
                } else {
                    existing.isPolicyPath = true
                }
                byURL[urlString] = existing
            } else {
                order.append(urlString)
                byURL[urlString] = Target(
                    urlString: urlString,
                    interval: mergedInterval(nil, interval),
                    isRuleSet: ruleSet,
                    isPolicyPath: !ruleSet)
            }
        }
        for reference in ruleSetReferences(profile: profile) {
            guard !isBuiltinRuleSetName(reference.key)
            else { continue }
            add(urlString: reference.key,
                interval: reference.interval, ruleSet: true)
        }
        for group in profile.groups {
            if let path = normalizedPolicyPath(group) {
                add(urlString: path,
                    interval: group.updateInterval,
                    ruleSet: false)
            }
        }
        return order.compactMap { byURL[$0] }
    }

    /// 下载过期（按 update-interval，默认 86400 秒）或无缓存的规则集与 policy-path，
    /// 成功写缓存；失败保留旧缓存。update-interval=-1
    /// 禁用自动更新：有有效缓存时跳过，无/无效缓存
    /// 仍首次拉取。force=true 时无视间隔（含禁用项）
    /// 全部重拉（手动刷新用）。
    /// 逐个串行下载以控制 Tunnel 扩展内存；单响应上限 8MB、超时 15 秒。
    /// 返回错误列表（空数组表示全部成功/无需刷新），错误信息不含完整 URL。
    public static func refresh(profile: Profile, force: Bool = false,
                               directory: URL? = nil) async -> [String] {
        var errors: [String] = []
        for target in targets(profile: profile) {
            if Task.isCancelled { break }
            let label = target.isRuleSet && target.isPolicyPath ? "远程资源"
                : target.isPolicyPath ? "订阅" : "规则集"
            guard let url = URL(string: target.urlString),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https", url.host != nil else {
                errors.append("\(label)地址无效（仅支持 http/https）")
                continue
            }
            if !force, !isStale(urlString: target.urlString, interval: target.effectiveInterval,
                                directory: directory) {
                // 缓存内容校验防污染：新鲜但内容无效
                // （解析不出节点/规则）仍强制重拉，
                // 不等 update-interval 到期。
                if let cached = cachedText(
                    for: target.urlString,
                    directory: directory),
                   isValidCachedContent(
                    cached, isRuleSet: target.isRuleSet,
                    isPolicyPath: target.isPolicyPath) {
                    continue
                }
                if cachedText(for: target.urlString,
                              directory: directory) != nil {
                    OrbitLog.warn(.profile,
                        "\(label)缓存内容无效（\(url.host ?? "未知主机")），强制重新拉取")
                }
            }
            let host = url.host ?? "未知主机"
            do {
                // 内容校验随下载一起做：面板回 HTML
                // 错误页/空节点时换 UA 重试（见
                // subscriptionUserAgents），校验全过
                // 才覆盖缓存，避免错误页冲掉旧缓存。
                let (data, usage) = try await download(
                    url: url, validateText: { text in
                        if target.isRuleSet,
                           parseRuleSet(text: text,
                                        isDomainSet: false)
                            .isEmpty { return false }
                        if target.isPolicyPath,
                           NodeURI.parseSubscription(
                               text: text).isEmpty {
                            return false
                        }
                        return !text.isEmpty
                    })
                guard !data.isEmpty else {
                    errors.append("\(label)下载失败（\(host)）：响应为空")
                    continue
                }
                guard let text = String(data: data, encoding: .utf8) else {
                    errors.append("\(label)下载失败（\(host)）：响应不是 UTF-8 文本")
                    continue
                }
                // 内容校验通过才覆盖缓存，避免错误页/空订阅冲掉可用旧缓存。
                if target.isRuleSet,
                   parseRuleSet(text: text, isDomainSet: false).isEmpty {
                    errors.append("\(label)下载失败（\(host)）：未解析出任何规则（已换客户端标识重试），保留旧缓存；请确认链接有效")
                    continue
                }
                if target.isPolicyPath,
                   NodeURI.parseSubscription(text: text).isEmpty {
                    errors.append("\(label)下载失败（\(host)）：未解析出任何节点（已换客户端标识重试，服务器可能回了错误页或链接已失效），保留旧缓存；请在面板重置订阅链接后重试")
                    continue
                }
                if !store(text: text, for: target.urlString,
                          usage: usage, directory: directory) {
                    errors.append("\(label)缓存写入失败（\(host)）")
                }
            } catch let error as DownloadError {
                errors.append("\(label)下载失败（\(host)）：\(error.description)")
            } catch {
                errors.append("\(label)下载失败（\(host)）：\(error.localizedDescription)")
            }
        }
        return errors
    }

    /// 是否有资源需要拉取（无缓存/过期/缓存
    /// 内容无效）：连接前预拉先问它，无需拉取
    /// 时零网络、零等待。
    public static func needsRefresh(
        profile: Profile, directory: URL? = nil
    ) -> Bool {
        for target in targets(profile: profile) {
            guard let url = URL(string: target.urlString),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  url.host != nil else { continue }
            if isStale(urlString: target.urlString,
                       interval: target.effectiveInterval,
                       directory: directory) {
                return true
            }
            guard let cached = cachedText(
                for: target.urlString,
                directory: directory),
                  isValidCachedContent(
                    cached, isRuleSet: target.isRuleSet,
                    isPolicyPath: target.isPolicyPath)
            else { return true }
        }
        return false
    }

    /// refresh + 成功后重新 applyCached 到同一引擎（保留 selections / latencies）。
    /// profile 应传原始解析结果；返回错误列表。
    @discardableResult
    public static func refresh(profile: Profile, engine: RuleEngine, force: Bool = false,
                               directory: URL? = nil) async -> [String] {
        let errors = await refresh(profile: profile, force: force, directory: directory)
        // 即使部分失败，其余成功项也要生效，故无条件重新应用缓存。
        applyCached(profile: profile, engine: engine, directory: directory)
        return errors
    }

    /// 拉取一份订阅/资源文本（订阅一键导入用）：流式限长、超时同刷新，
    /// 错误只带主机名不带完整链接。成功后同时写缓存（policy-path
    /// 后续刷新可复用）。
    public static func downloadText(urlString: String) async throws -> String {
        guard let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https", url.host != nil else {
            throw DownloadError.transport("链接无效（仅支持 http/https）")
        }
        let host = url.host ?? "未知主机"
        do {
            let (data, usage) = try await download(
                url: url,
                validateText: { !looksLikeHTMLErrorPage($0) })
            guard !data.isEmpty,
                  let text = String(data: data, encoding: .utf8) else {
                throw DownloadError.transport("响应为空或不是 UTF-8 文本（\(host)）")
            }
            guard !looksLikeHTMLErrorPage(text) else {
                throw DownloadError.transport(
                    "服务器回了网页而不是订阅内容（\(host)），"
                    + "已换客户端标识重试仍如此：链接可能已失效"
                    + "或被重置，请在面板复制最新订阅链接")
            }
            // 只缓存校验过的内容：解析得出节点或
            // 是 Surge 配置文本才入缓存，模块/其它
            // 文本不污染 policy-path 缓存键。
            if !NodeURI.parseSubscription(
                    text: text).isEmpty
                || text.contains("[Proxy]")
                || text.contains("[General]") {
                store(text: text, for: urlString,
                      usage: usage)
            }
            return text
        } catch let error as DownloadError {
            throw DownloadError.transport("\(error.description)（\(host)）")
        } catch {
            throw DownloadError.transport(
                "\(error.localizedDescription)（\(host)）")
        }
    }

    // MARK: - 下载（流式限长）

    enum DownloadError: Error, CustomStringConvertible, LocalizedError {
        var errorDescription: String? { description }
        case httpStatus(Int)
        case tooLarge
        case transport(String)

        var description: String {
            switch self {
            case .httpStatus(let code):
                // 明示可行动原因：只报 HTTP 码用户
                // 无从下手（真机订阅被拒只看到失败）。
                switch code {
                case 401, 403:
                    return "HTTP \(code) 服务器拒绝访问"
                        + "（已换客户端标识重试）：订阅链接"
                        + "可能已失效/被重置，或账号被限制，"
                        + "请在面板复制最新链接"
                case 404:
                    return "HTTP 404 链接不存在"
                        + "（已换客户端标识重试）：请确认"
                        + "订阅链接完整、未被重置"
                case 429:
                    return "HTTP 429 请求太频繁，"
                        + "请稍后再刷新"
                case 500...599:
                    return "HTTP \(code) 服务器错误，"
                        + "请稍后再试"
                default:
                    return "HTTP \(code)"
                }
            case .tooLarge: return "响应超过 \(RemoteResources.maxResponseBytes / 1024 / 1024)MB 上限"
            case .transport(let message): return message
            }
        }
    }

    /// URLSessionDataDelegate 流式接收，累计超过上限立即取消，
    /// 避免大响应整包进内存（Tunnel 扩展内存配额小）。
    private final class DownloadDelegate: NSObject, URLSessionDataDelegate {
        private let limit: Int
        private var buffer = Data()
        private var failure: DownloadError?
        /// subscription-userinfo 响应头解析结果（订阅用量，
        /// 随缓存元数据保存，诊断页展示）。
        private(set) var usage: SubscriptionUsage?
        private var continuation: CheckedContinuation<Data, Error>?
        private var task: URLSessionDataTask?
        private var cancelRequested = false
        private var redirectHops = 0
        private let stateLock = NSLock()

        init(limit: Int) { self.limit = limit }

        func start(session: URLSession, request: URLRequest,
                   continuation: CheckedContinuation<Data, Error>) {
            stateLock.lock()
            self.continuation = continuation
            let task = session.dataTask(with: request)
            self.task = task
            let cancelled = cancelRequested
            stateLock.unlock()
            if cancelled { task.cancel() } else { task.resume() }
        }

        func cancel() {
            stateLock.lock()
            cancelRequested = true
            let task = self.task
            stateLock.unlock()
            task?.cancel()
        }

        private func finish(with result: Result<Data, Error>) {
            stateLock.lock()
            let continuation = self.continuation
            self.continuation = nil
            stateLock.unlock()
            continuation?.resume(with: result)
        }

        func urlSession(
            _ session: URLSession, task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            // 与脚本下载同口径：https 不得降级 http
            // （订阅/规则集内容被明文注入等于节点与
            // 分流被劫持），最多 5 跳。此前订阅下载
            // 无重定向委托，系统默认跟随降级。
            redirectHops += 1
            let from = response.url ?? task.currentRequest?.url
            if let from, let to = request.url,
               let reason = ScriptStore.redirectRejection(
                   from: from, to: to, hop: redirectHops) {
                failure = .transport(
                    "重定向被拒绝（\(reason)）")
                completionHandler(nil)
                return
            }
            completionHandler(request)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                        didReceive response: URLResponse,
                        completionHandler: @escaping (URLSession.ResponseDisposition) -> Void) {
            if let http = response as? HTTPURLResponse {
                usage = SubscriptionUsage.parse(
                    response: http, fetchedAt: Date())
            }
            if let http = response as? HTTPURLResponse,
               !(200...299).contains(http.statusCode) {
                failure = .httpStatus(http.statusCode)
                completionHandler(.cancel)
                return
            }
            if response.expectedContentLength > Int64(limit) {
                failure = .tooLarge
                completionHandler(.cancel)
                return
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession, dataTask: URLSessionDataTask,
                        didReceive data: Data) {
            buffer.append(data)
            if buffer.count > limit {
                failure = .tooLarge
                buffer = Data()   // 及时释放已收数据
                dataTask.cancel()
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask,
                        didCompleteWithError error: Error?) {
            if let failure {
                finish(with: .failure(failure))
            } else if let error {
                finish(with: .failure(DownloadError.transport(error.localizedDescription)))
            } else {
                finish(with: .success(buffer))
            }
        }
    }

    /// 按 UA 重试链下载：被面板按标识拦截
    /// （401/403/404/406）或 validateText 校验
    /// 不过（如回 HTML 错误页、未解析出节点）时
    /// 换下一个标识；最后一档的响应/错误原样
    /// 返回，由调用方明示。取消不重试。
    private static func download(
        url: URL,
        validateText: ((String) -> Bool)? = nil
    ) async throws -> (data: Data, usage: SubscriptionUsage?) {
        do {
            return try await downloadChain(
                url: url, validateText: validateText,
                viaSystemProxy: false)
        } catch let error as DownloadError {
            // 默认直连（清系统代理，防 VPN 开时订阅
            // 下载绕回自己隧道自依赖死锁）；直连
            // 传输失败（订阅域名须经代理才通）时
            // 经系统代理重试一轮。HTTP 状态/超限/
            // 取消不重试代理：那不是路径问题。
            guard case .transport = error,
                  !Task.isCancelled else { throw error }
            OrbitLog.warn(.profile,
                "订阅直连下载失败，改经系统代理重试："
                + error.description)
            return try await downloadChain(
                url: url, validateText: validateText,
                viaSystemProxy: true)
        }
    }

    private static func downloadChain(
        url: URL,
        validateText: ((String) -> Bool)?,
        viaSystemProxy: Bool
    ) async throws -> (data: Data, usage: SubscriptionUsage?) {
        var lastError: Error?
        for (index, userAgent)
            in subscriptionUserAgents.enumerated() {
            let isLast =
                index == subscriptionUserAgents.count - 1
            do {
                let result = try await downloadOnce(
                    url: url, userAgent: userAgent,
                    viaSystemProxy: viaSystemProxy)
                if !isLast, let validateText {
                    let text = String(
                        data: result.data, encoding: .utf8)
                    if text.map(validateText) != true {
                        continue
                    }
                }
                return result
            } catch let error as DownloadError {
                lastError = error
                if !isLast,
                   case .httpStatus(let code) = error,
                   isRetryableHTTPStatus(code) {
                    continue
                }
                throw error
            }
        }
        throw lastError
            ?? DownloadError.transport("下载失败")
    }

    private static func downloadOnce(
        url: URL, userAgent: String,
        viaSystemProxy: Bool = false
    ) async throws -> (data: Data, usage: SubscriptionUsage?) {
        var request = URLRequest(url: url, timeoutInterval: downloadTimeout)
        request.setValue(userAgent, forHTTPHeaderField: "User-Agent")
        request.setValue("text/plain, */*", forHTTPHeaderField: "Accept")
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = downloadTimeout
        config.timeoutIntervalForResource = downloadTimeout
        config.waitsForConnectivity = false
        // 默认清系统代理直连：VPN 开时系统代理指向
        // 自己隧道本地代理，订阅下载绕回隧道，
        // 节点组无节点/隧道未就绪时自依赖死锁。
        // 仅直连传输失败后的重试轮走系统代理。
        if !viaSystemProxy {
            config.connectionProxyDictionary = [:]
        }
        let delegate = DownloadDelegate(limit: maxResponseBytes)
        let session = URLSession(configuration: config, delegate: delegate,
                                 delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        let data = try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(session: session, request: request,
                               continuation: continuation)
            }
        } onCancel: {
            delegate.cancel()
        }
        return (data, delegate.usage)
    }
}
