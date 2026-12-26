import Foundation

/// 网络诊断 Core 逻辑（借鉴 Reka 的泄漏测试 / NAT 类型 /
/// 一键诊断等功能，只借鉴功能形态，独立实现）。
///
/// 本文件只含可单测的纯逻辑与记录存储：STUN 探测、泄漏
/// 测试域名查询等网络动作在 Core/NetworkProbes.swift
/// 执行后把观测结果喂进来分类/汇总，避免假装已完成探测。

// MARK: - DNS 结果来源记录

/// 一次 DNS 应答的来源（借鉴 Reka 的 DNS 结果溯源）。
public enum DNSResolutionSource: String, Codable, Sendable {
    case cache          // 本地响应缓存
    case hosts          // [Host] 本地映射
    case fakeIP         // Fake-IP 合成
    case upstreamPlain  // 明文上游（UDP/TCP 53）
    case upstreamDoH    // DoH / DoH3
    case upstreamDoT    // DoT
    case upstreamDoQ    // DoQ
    case script         // [Host] script: / DNS 脚本
    case rejected       // 规则 REJECT（NXDOMAIN/静默）
}

public struct DNSResolutionRecord: Codable, Equatable, Sendable {
    public var domain: String
    public var queryType: String
    public var source: DNSResolutionSource
    /// 上游服务器描述（如 "8.8.8.8" / DoH URL 主机），
    /// 非上游来源为 nil。不得含凭据/query。
    public var upstream: String?
    public var answers: [String]
    public var elapsedMs: Int
    public var timestamp: Date
    /// explain 三字段（与 TrafficRecord 同口径；
    /// 旧记录无此三键，解码为 nil）：dnsResult 为
    /// 应答摘要（答案/rcode），failureReason 仅
    /// 失败时有值，durationMs 与 elapsedMs 同值
    /// 显式落盘供详情页统一读取。
    public var dnsResult: String?
    public var failureReason: String?
    public var durationMs: Int?

    public init(domain: String, queryType: String,
                source: DNSResolutionSource,
                upstream: String? = nil,
                answers: [String] = [],
                elapsedMs: Int,
                timestamp: Date = Date(),
                dnsResult: String? = nil,
                failureReason: String? = nil,
                durationMs: Int? = nil) {
        var normalized = domain.lowercased()
            .trimmingCharacters(in: .whitespaces)
        while normalized.hasSuffix(".") {
            normalized = String(normalized.dropLast())
        }
        self.domain = String(normalized.prefix(253))
        self.queryType = String(queryType.uppercased().prefix(16))
        self.source = source
        self.upstream = upstream.map { String($0.prefix(128)) }
        self.answers = answers.prefix(8).map {
            String($0.prefix(128))
        }
        self.elapsedMs = min(max(0, elapsedMs), 600_000)
        self.timestamp = timestamp
        self.dnsResult = dnsResult.map {
            String($0.prefix(256))
        }
        self.failureReason = failureReason.map {
            String($0.prefix(256))
        }
        self.durationMs = durationMs.map {
            min(max(0, $0), 600_000)
        }
    }
}

/// 一次 DNS 应答的 explain 摘要（纯逻辑）：只解析
/// 已拿到的应答报文抽答案/rcode，不为记录额外
/// 发起解析。failed 口径：无应答（静默丢弃）或
/// rcode 非 NOERROR 记失败并给如实原因；NOERROR
/// 无答案（NODATA）是正常应答，不记失败。
public struct DNSExplainSummary: Equatable, Sendable {
    public let dnsResult: String
    public let failureReason: String?
    public let failed: Bool
    /// 应答中的 A/AAAA 地址（至多 8 个，与
    /// DNSResolutionRecord.answers 同口径）。
    public let answers: [String]
}

public enum DNSExplain {
    /// explicitFailure 为调用方已知的失败原因
    /// （上游全部失败的原始错误等），优先于按
    /// rcode 推导的原因；source 为 .rejected 时
    /// 原因标注规则拦截，不误报上游故障。
    public static func summarize(
        response: Data?,
        source: DNSResolutionSource?,
        upstream: String? = nil,
        explicitFailure: String? = nil
    ) -> DNSExplainSummary {
        let upstreamSuffix = upstream.map {
            "（上游 \($0)）"
        } ?? ""
        guard let response else {
            let reason = explicitFailure
                ?? (source == .rejected
                    ? "规则 REJECT 静默丢弃 DNS 查询"
                    : "DNS 查询被丢弃，无应答")
            return DNSExplainSummary(
                dnsResult: "无应答（丢弃）",
                failureReason: reason, failed: true,
                answers: [])
        }
        guard let message = try? DNSPacket.parse(response)
        else {
            return DNSExplainSummary(
                dnsResult: "应答报文无法解析",
                failureReason: explicitFailure
                    ?? "DNS 应答报文无法解析",
                failed: true, answers: [])
        }
        let answers = Array(message.answers.prefix(8)
            .compactMap { $0.ipString })
        switch message.responseCode {
        case DNSResponseCode.noError:
            if answers.isEmpty {
                let hasAnyAnswer = !message.answers.isEmpty
                return DNSExplainSummary(
                    dnsResult: hasAnyAnswer
                        ? "NOERROR，\(message.answers.count) 条非地址记录"
                        : "NOERROR 无答案（NODATA）",
                    failureReason: explicitFailure,
                    failed: explicitFailure != nil,
                    answers: answers)
            }
            return DNSExplainSummary(
                dnsResult: answers.prefix(4)
                    .joined(separator: ", "),
                failureReason: explicitFailure,
                failed: explicitFailure != nil,
                answers: answers)
        case DNSResponseCode.nameError:
            return DNSExplainSummary(
                dnsResult: "NXDOMAIN（域名不存在）",
                failureReason: explicitFailure
                    ?? (source == .rejected
                        ? "规则 REJECT 拦截（NXDOMAIN）"
                        : "DNS NXDOMAIN（域名不存在）"
                            + upstreamSuffix),
                failed: true, answers: answers)
        case DNSResponseCode.serverFailure:
            return DNSExplainSummary(
                dnsResult: "SERVFAIL（解析失败）",
                failureReason: explicitFailure
                    ?? "DNS SERVFAIL（上游解析失败）"
                        + upstreamSuffix,
                failed: true, answers: answers)
        case DNSResponseCode.refused:
            return DNSExplainSummary(
                dnsResult: "REFUSED（拒绝查询）",
                failureReason: explicitFailure
                    ?? (source == .rejected
                        ? "规则 REJECT 拦截（REFUSED）"
                        : "DNS REFUSED（上游拒绝查询）"
                            + upstreamSuffix),
                failed: true, answers: answers)
        case DNSResponseCode.formatError:
            return DNSExplainSummary(
                dnsResult: "FORMERR（查询格式错误）",
                failureReason: explicitFailure
                    ?? "DNS FORMERR（查询格式错误）",
                failed: true, answers: answers)
        case DNSResponseCode.notImplemented:
            return DNSExplainSummary(
                dnsResult: "NOTIMP（查询类型不支持）",
                failureReason: explicitFailure
                    ?? "DNS NOTIMP（上游不支持该查询）"
                        + upstreamSuffix,
                failed: true, answers: answers)
        default:
            return DNSExplainSummary(
                dnsResult: "rcode=\(message.responseCode)",
                failureReason: explicitFailure
                    ?? "DNS 应答 rcode=\(message.responseCode)"
                        + upstreamSuffix,
                failed: true, answers: answers)
        }
    }
}

/// DNS 响应缓存的一条明细（LocalAPI /v1/dns/cache
/// 暴露，工具页 DNS 缓存列表展示）。隧道进程内
/// 缓存的快照：remainingTTL 为快照时刻剩余秒数，
/// 展示端按刷新节奏递减理解，不逐秒跳动。
/// records 为答案摘要（"A 1.2.3.4" 形，至多 8 条；
/// 非地址记录只给类型名，不解 rdata）。
public struct DNSCacheEntryInfo: Codable, Equatable,
    Sendable, Identifiable {
    public var domain: String
    public var queryType: String
    public var records: [String]
    public var remainingTTL: Int
    public var originalTTL: Int
    /// 来源 rawValue（DNSResolutionSource，如
    /// upstreamDoH）；旧条目未知时为 "upstreamPlain"。
    public var source: String
    /// 上游描述（host[:port]，不含凭据/query）。
    public var upstream: String?
    public var storedAt: Date

    public var id: String {
        "\(domain)|\(queryType)|\(source)|\(upstream ?? "")"
    }

    public init(domain: String, queryType: String,
                records: [String], remainingTTL: Int,
                originalTTL: Int, source: String,
                upstream: String? = nil,
                storedAt: Date) {
        self.domain = String(domain.prefix(253))
        self.queryType = String(queryType.prefix(16))
        self.records = Array(records.prefix(8).map {
            String($0.prefix(128))
        })
        self.remainingTTL = max(0, remainingTTL)
        self.originalTTL = max(0, originalTTL)
        self.source = String(source.prefix(32))
        self.upstream = upstream.map {
            String($0.prefix(128))
        }
        self.storedAt = storedAt
    }

    /// LocalAPI JSON 字典形（与 /v1/dns 同口径）。
    public var jsonObject: [String: Any] {
        var json: [String: Any] = [
            "domain": domain,
            "queryType": queryType,
            "records": records,
            "remainingTTL": remainingTTL,
            "originalTTL": originalTTL,
            "source": source,
            "storedAt": storedAt.timeIntervalSince1970,
        ]
        if let upstream { json["upstream"] = upstream }
        return json
    }

    /// 从 LocalAPI JSON 字典还原（App 侧解析；
    /// 字段缺失/类型不符返回 nil，不编造）。
    public init?(json: [String: Any]) {
        guard let domain = json["domain"] as? String,
              let queryType = json["queryType"] as? String
        else { return nil }
        let records = (json["records"] as? [Any])?
            .compactMap { $0 as? String } ?? []
        func intValue(_ key: String) -> Int {
            (json[key] as? NSNumber)?.intValue ?? 0
        }
        let stored = (json["storedAt"] as? NSNumber)?
            .doubleValue
        self.init(
            domain: domain, queryType: queryType,
            records: records,
            remainingTTL: intValue("remainingTTL"),
            originalTTL: intValue("originalTTL"),
            source: json["source"] as? String
                ?? DNSResolutionSource.upstreamPlain.rawValue,
            upstream: json["upstream"] as? String,
            storedAt: stored.map {
                Date(timeIntervalSince1970: $0)
            } ?? Date())
    }
}

/// DNS 解析记录环形存储（App Group，跨进程可读，
/// 上限 500 条；Tunnel 记录、App 展示）。
/// 无 App Group 兜底模式下共享 defaults 两进程
/// 不互通，记录只进本进程内存环，主 App 经
/// provider message 回拉合并（与日志/流量同款；
/// 旧实现无此通道，兜底模式 DNS 记录恒空）。
public enum DNSResolutionLog {
    public static let capacity = 500
    /// 快照/落盘解码前字节门：500 条正常约
    /// 150KB，2MB 已是数量级余量；超限视为
    /// 损坏/异常数据，不整表解码打爆内存。
    public static let maxEncodedBytes = 2_000_000
    private static let key = "orbit.dnsResolutionLog.v1"
    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConstants.appGroup)
    }
    private static let memoryLock = NSLock()
    private static var memoryRing: [DNSResolutionRecord] = []

    public static func record(_ entry: DNSResolutionRecord) {
        recordBatch([entry])
    }

    /// 整批追加：先入本进程内存环（回拉通道的
    /// 数据源），再一次读-改-写共享存储
    /// （DNSService 后台 flush 每波至多 64 条，
    /// 此前逐条全量 JSON 读改写 64 次）。
    public static func recordBatch(
        _ batch: [DNSResolutionRecord]) {
        guard !batch.isEmpty else { return }
        memoryLock.lock()
        memoryRing.append(contentsOf: batch)
        if memoryRing.count > capacity {
            memoryRing.removeFirst(
                memoryRing.count - capacity)
        }
        memoryLock.unlock()
        SharedFileCoordinator.withLock {
            var entries = loadLocked()
            entries.append(contentsOf: batch)
            if entries.count > capacity {
                entries.removeFirst(entries.count - capacity)
            }
            if let data = try? JSONEncoder().encode(entries) {
                defaults?.set(data, forKey: key)
            }
        }
    }

    /// 最新在前。共享存储与本进程内存环合并去重
    /// （回拉合并的记录在内存环，容器可用时两处
    /// 同一份记录只算一次）。
    public static func load(limit: Int = capacity)
        -> [DNSResolutionRecord] {
        // 负数 limit 旧实现 suffix(-1) 直接陷阱崩溃。
        let capped = min(max(0, limit), capacity)
        guard capped > 0 else { return [] }
        memoryLock.lock()
        let memory = memoryRing
        memoryLock.unlock()
        let merged = mergedRecords(loadLocked() + memory)
        return Array(merged.suffix(capped).reversed())
    }

    public static func clear() {
        memoryLock.lock()
        memoryRing.removeAll()
        memoryLock.unlock()
        SharedFileCoordinator.withLock {
            defaults?.removeObject(forKey: key)
        }
    }

    /// 跨进程快照（无 App Group 兜底通道）：隧道
    /// 内存环编码回传主 App（最旧在前）。
    public static func encodedSnapshot() -> Data? {
        memoryLock.lock()
        let records = memoryRing
        memoryLock.unlock()
        // 内存环为空时回退共享存储（容器可用但
        // 隧道刚重启、记录都在落盘表里）。
        let source = records.isEmpty ? loadLocked() : records
        return try? JSONEncoder().encode(source)
    }

    /// 解码回拉快照：字节门 + 条数上限，异常
    /// 数据返回 nil 不整表解码。
    public static func decodeSnapshot(
        _ data: Data) -> [DNSResolutionRecord]? {
        guard data.count <= maxEncodedBytes,
              let records = try? JSONDecoder().decode(
                [DNSResolutionRecord].self, from: data)
        else { return nil }
        return Array(records.suffix(capacity))
    }

    /// 主 App 合并隧道回拉记录进内存环（去重、
    /// 按时间序、上限截断）；返回新增条数。
    @discardableResult
    public static func ingestRemote(
        _ records: [DNSResolutionRecord]) -> Int {
        memoryLock.lock()
        defer { memoryLock.unlock() }
        let before = memoryRing.count
        let merged = mergedRecords(memoryRing + records)
        memoryRing = Array(merged.suffix(capacity))
        return max(0, memoryRing.count - before)
    }

    private static func dedupeKey(
        _ record: DNSResolutionRecord) -> String {
        "\(record.timestamp.timeIntervalSince1970)"
            + "|\(record.domain)|\(record.queryType)"
            + "|\(record.source.rawValue)"
            + "|\(record.elapsedMs)"
            + "|\(record.answers.joined(separator: ","))"
            + "|\(record.failureReason ?? "")"
    }

    /// 去重保序后按时间升序（同刻保持入序）。
    private static func mergedRecords(
        _ records: [DNSResolutionRecord])
        -> [DNSResolutionRecord] {
        var seen: Set<String> = []
        let unique = records.filter {
            seen.insert(dedupeKey($0)).inserted
        }
        return unique.enumerated().sorted {
            $0.element.timestamp != $1.element.timestamp
                ? $0.element.timestamp < $1.element.timestamp
                : $0.offset < $1.offset
        }.map(\.element)
    }

    private static func loadLocked() -> [DNSResolutionRecord] {
        guard let data = defaults?.data(forKey: key),
              data.count <= maxEncodedBytes,
              let entries = try? JSONDecoder().decode(
                [DNSResolutionRecord].self, from: data)
        else { return [] }
        return Array(entries.suffix(capacity))
    }

    /// 按来源汇总：次数与平均耗时（诊断页展示）。
    public static func summary(
        _ entries: [DNSResolutionRecord])
        -> [(source: DNSResolutionSource, count: Int,
             averageMs: Double)] {
        var grouped: [DNSResolutionSource: [Int]] = [:]
        for entry in entries {
            grouped[entry.source, default: []]
                .append(entry.elapsedMs)
        }
        return grouped.map { source, values in
            // Double 累加防 Int 溢出；同数按来源名
            // 定序，诊断页不随字典序跳动。
            (source, values.count,
             values.reduce(0.0) { $0 + Double($1) }
                 / Double(values.count))
        }.sorted {
            $0.count != $1.count
                ? $0.count > $1.count
                : $0.source.rawValue < $1.source.rawValue
        }
    }
}

// MARK: - NAT 类型分类

public enum NATType: String, Codable, Sendable {
    case openInternet = "开放网络（无 NAT）"
    case fullCone = "Full Cone（全锥型）"
    case restrictedCone = "Restricted Cone（受限锥型）"
    case portRestrictedCone = "Port Restricted Cone（端口受限锥型）"
    case symmetric = "Symmetric（对称型）"
    case symmetricUDPFirewall = "Symmetric UDP 防火墙"
    case blocked = "UDP 被阻断"
    case unknown = "未知"
}

/// STUN 探测观测（RFC 3489 经典流程的观测结果，
/// 探测动作由上层执行；nil = 该步未测）。
public struct NATProbeObservations: Equatable, Sendable {
    /// STUN 服务器是否可达（收到 Binding 响应）。
    public var stunReachable: Bool
    /// 映射地址是否与本地地址相同（无 NAT）。
    public var mappedEqualsLocal: Bool?
    /// 换目的 IP 后映射地址是否变化（对称型特征）。
    public var mappingChangesWithDestination: Bool?
    /// 能否收到来自不同 IP 的包（全锥型过滤特征）。
    public var receivesFromDifferentIP: Bool?
    /// 能否收到同 IP 不同端口的包（受限锥型过滤特征）。
    public var receivesFromDifferentPort: Bool?
    public init(stunReachable: Bool,
                mappedEqualsLocal: Bool? = nil,
                mappingChangesWithDestination: Bool? = nil,
                receivesFromDifferentIP: Bool? = nil,
                receivesFromDifferentPort: Bool? = nil) {
        self.stunReachable = stunReachable
        self.mappedEqualsLocal = mappedEqualsLocal
        self.mappingChangesWithDestination =
            mappingChangesWithDestination
        self.receivesFromDifferentIP = receivesFromDifferentIP
        self.receivesFromDifferentPort =
            receivesFromDifferentPort
    }
}

public enum NATClassifier {
    public static func classify(
        _ observations: NATProbeObservations) -> NATType {
        guard observations.stunReachable else { return .blocked }
        // 矛盾观测（无 NAT 却随目的变化）如实未知，
        // 不硬套分类。
        if observations.mappedEqualsLocal == true,
           observations.mappingChangesWithDestination == true {
            return .unknown
        }
        if observations.mappedEqualsLocal == true {
            // 无 NAT 但过滤仍可能挡不同来源：防火墙型。
            if observations.receivesFromDifferentIP == false {
                return .symmetricUDPFirewall
            }
            return .openInternet
        }
        if observations.mappingChangesWithDestination == true {
            return .symmetric
        }
        guard observations.mappingChangesWithDestination == false
        else { return .unknown }
        if observations.receivesFromDifferentIP == true {
            return .fullCone
        }
        if observations.receivesFromDifferentPort == true {
            return .restrictedCone
        }
        if observations.receivesFromDifferentPort == false {
            return .portRestrictedCone
        }
        return .unknown
    }
}

// MARK: - DNS 泄漏判定

public enum DNSLeakVerdict: String, Codable, Sendable {
    case noLeak = "未发现泄漏"
    case possibleLeak = "可能泄漏"
    case leak = "存在泄漏"
    case inconclusive = "无法判定"
}

public struct DNSLeakAssessment: Equatable, Sendable {
    public var verdict: DNSLeakVerdict
    public var reasons: [String]
}

/// 泄漏测试服务观测到的一个解析器（权威服务器记录的
/// 查询来源）。countryName/asn 由服务返回，可能缺失。
public struct ObservedResolver: Equatable, Sendable {
    public var ip: String
    public var countryName: String?
    public var asn: String?
    public init(ip: String, countryName: String? = nil,
                asn: String? = nil) {
        self.ip = ip
        self.countryName = countryName
        self.asn = asn
    }
}

/// 泄漏判定纯逻辑：观测到的解析器集合（泄漏测试服务
/// 返回）与预期解析器（配置上游/代理出口侧解析器）、
/// 已知本地 ISP 解析器比对。观测动作由上层执行。
///
/// 判定保守原则：公共 anycast 上游（1.1.1.1/8.8.8.8 等）
/// 的出口解析器 IP 本就与配置 IP 不同，单凭 IP 不一致
/// 不能断言泄漏——须有本地 ISP 命中（泄漏）、服务商
/// ASN 匹配（未发现泄漏）或国家与出口不一致（可能
/// 泄漏）等证据，否则如实「无法判定」并列观测值。
public enum DNSLeakChecker {

    /// 完整判定（主动探测喂入）。
    public static func assess(
        observed: [ObservedResolver],
        expectedResolvers: [String],
        expectedProviderKeywords: [String] = [],
        knownLocalResolvers: [String] = [],
        expectedCountryName: String? = nil,
        expectedExactMatch: Bool = false)
        -> DNSLeakAssessment {
        // 去重 + 丢空 IP：同一解析器重复上报不放大
        // 证据，空串不参与比对。
        var seenIPs: Set<String> = []
        let observed = observed.filter {
            !$0.ip.trimmingCharacters(in: .whitespaces).isEmpty
                && seenIPs.insert($0.ip).inserted
        }
        guard !observed.isEmpty else {
            return DNSLeakAssessment(
                verdict: .inconclusive,
                reasons: ["未观测到解析器（泄漏测试未完成、"
                          + "被拦截或查询被 Fake-IP 合成）"])
        }
        let observedIPs = Set(observed.map(\.ip))
        let localHits = observedIPs.intersection(
            Set(knownLocalResolvers))
        if !localHits.isEmpty {
            return DNSLeakAssessment(
                verdict: .leak,
                reasons: ["观测到本地 ISP 解析器："
                          + localHits.sorted()
                              .joined(separator: ", ")])
        }
        let expected = Set(expectedResolvers)
        let unexpected = observedIPs.subtracting(expected)
        if !expected.isEmpty, unexpected.isEmpty {
            return DNSLeakAssessment(
                verdict: .noLeak,
                reasons: ["解析器与配置上游一致"])
        }
        // 服务商 ASN 匹配：anycast 出口 IP 不同但归属
        // 预期服务商，视为走了配置上游。
        // 过短关键词（<3）子串匹配误报率高，丢弃。
        let keywords = expectedProviderKeywords
            .map { $0.lowercased() }.filter { $0.count >= 3 }
        if !keywords.isEmpty,
           observed.allSatisfy({ resolver in
               guard let asn = resolver.asn?.lowercased()
               else { return false }
               return keywords.contains { asn.contains($0) }
           }) {
            return DNSLeakAssessment(
                verdict: .noLeak,
                reasons: ["解析器归属预期服务商（"
                          + keywords.joined(separator: "/")
                          + "），出口 IP 与配置 IP 不同属 "
                          + "anycast 正常现象"])
        }
        if expectedExactMatch, !expected.isEmpty,
           !unexpected.isEmpty {
            return DNSLeakAssessment(
                verdict: .leak,
                reasons: ["观测到预期外解析器："
                          + unexpected.sorted()
                              .joined(separator: ", ")
                          + "（预期精确匹配 "
                          + expected.sorted()
                              .joined(separator: ", ") + "）"])
        }
        if let expectedCountryName {
            let countries = Set(observed.compactMap(
                \.countryName))
            if !countries.isEmpty {
                let mismatched = countries.filter {
                    $0.caseInsensitiveCompare(
                        expectedCountryName) != .orderedSame
                }
                if mismatched.isEmpty {
                    // 同国不等于证明无泄漏（本地 ISP 也
                    // 可能同国），只报「未发现泄漏证据」
                    // 并在理由里写清依据。
                    return DNSLeakAssessment(
                        verdict: .noLeak,
                        reasons: ["解析器所在国家与代理出口"
                                  + "一致（\(expectedCountryName)），"
                                  + "未发现泄漏证据"])
                }
                return DNSLeakAssessment(
                    verdict: .possibleLeak,
                    reasons: ["解析器国家（"
                              + mismatched.sorted()
                                  .joined(separator: ", ")
                              + "）与代理出口（"
                              + expectedCountryName
                              + "）不一致；若上游为境外公共"
                              + " DNS 属预期则可忽略"])
            }
        }
        if !expected.isEmpty, !unexpected.isEmpty {
            return DNSLeakAssessment(
                verdict: .inconclusive,
                reasons: ["观测解析器与配置上游 IP 不一致（"
                          + unexpected.sorted()
                              .joined(separator: ", ")
                          + "），但公共 anycast/转发上游的"
                          + "出口 IP 本就不同，无国家/ASN "
                          + "证据时无法判定是否泄漏"])
        }
        return DNSLeakAssessment(
            verdict: .inconclusive,
            reasons: ["无预期解析器/国家可比对，仅记录观测结果"])
    }

    /// 兼容旧签名：转调完整判定（国家按序配对，
    /// 数量不符时只取首个国家作全体观测值）。
    public static func assess(
        observedResolvers: [String],
        expectedResolvers: [String],
        knownLocalResolvers: [String] = [],
        observedCountries: [String] = [],
        expectedCountry: String? = nil)
        -> DNSLeakAssessment {
        let observed = observedResolvers.enumerated().map {
            index, ip in
            ObservedResolver(
                ip: ip,
                countryName: observedCountries.count
                    == observedResolvers.count
                    ? observedCountries[index]
                    : observedCountries.first)
        }
        return assess(
            observed: observed,
            expectedResolvers: expectedResolvers,
            knownLocalResolvers: knownLocalResolvers,
            expectedCountryName: expectedCountry)
    }
}

// MARK: - 一键网络诊断汇总

public enum DiagnosticStatus: String, Codable, Sendable {
    case pass, warn, fail, unknown
}

public struct DiagnosticCheck: Equatable, Sendable {
    public var name: String
    public var status: DiagnosticStatus
    public var detail: String
    public init(name: String, status: DiagnosticStatus,
                detail: String) {
        self.name = name
        self.status = status
        self.detail = detail
    }
}

/// 一键诊断的输入观测（各探测由上层执行，缺失为 nil
/// 并在报告中如实标「未测」，不冒充通过）。
public struct NetworkDiagnosticInput: Sendable {
    public var vpnConnected: Bool?
    public var outboundNode: String?
    public var nodeLatencyMs: Int?
    public var dnsElapsedMs: Int?
    public var dnsSource: DNSResolutionSource?
    public var dnsLeak: DNSLeakAssessment?
    /// 泄漏探测证据行（观测解析器/失败原因，主动探测
    /// 喂入；与判定理由一并展示）。
    public var dnsLeakDetail: String?
    public var natType: NATType?
    /// STUN 探测证据行（映射地址/服务器/映射与过滤
    /// 行为/失败原因；NAT 未知时靠它说明测到了什么）。
    public var natDetail: String?
    public var ipv6LeakDetected: Bool?
    public var captivePortalSuspected: Bool?
    public init() {}
}

public struct NetworkDiagnosticReport: Equatable, Sendable {
    public var checks: [DiagnosticCheck]
    /// 通过数 / 已测数（unknown 不计入分母）。
    public var passedCount: Int
    public var measuredCount: Int
    public var summaryLine: String
}

public enum NetworkDiagnostics {
    public static func report(
        _ input: NetworkDiagnosticInput)
        -> NetworkDiagnosticReport {
        var checks: [DiagnosticCheck] = []
        func add(_ name: String, _ status: DiagnosticStatus,
                 _ detail: String) {
            checks.append(DiagnosticCheck(
                name: name, status: status, detail: detail))
        }
        switch input.vpnConnected {
        case .some(true):
            add("VPN 连接", .pass,
                input.outboundNode.map { "出站节点 \($0)" }
                    ?? "已连接")
        case .some(false):
            add("VPN 连接", .fail, "未连接")
        case .none:
            add("VPN 连接", .unknown, "未测")
        }
        switch input.nodeLatencyMs {
        case .some(let ms) where ms < 0:
            add("节点延迟", .unknown, "数据无效（负值）")
        case .some(let ms) where ms <= 300:
            add("节点延迟", .pass, "\(ms) ms")
        case .some(let ms) where ms <= 800:
            add("节点延迟", .warn, "\(ms) ms（偏高）")
        case .some(let ms):
            add("节点延迟", .fail, "\(ms) ms（过高）")
        case .none:
            add("节点延迟", .unknown, "未测")
        }
        switch input.dnsElapsedMs {
        case .some(let ms) where ms < 0:
            add("DNS 解析", .unknown, "数据无效（负值）")
        case .some(let ms) where ms <= 200:
            add("DNS 解析", .pass, dnsDetail(input, ms: ms))
        case .some(let ms) where ms <= 1000:
            add("DNS 解析", .warn, dnsDetail(input, ms: ms))
        case .some(let ms):
            add("DNS 解析", .fail, dnsDetail(input, ms: ms))
        case .none:
            add("DNS 解析", .unknown, "未测")
        }
        if let leak = input.dnsLeak {
            let status: DiagnosticStatus
            switch leak.verdict {
            case .noLeak: status = .pass
            case .possibleLeak: status = .warn
            case .leak: status = .fail
            case .inconclusive: status = .unknown
            }
            var detail = leak.verdict.rawValue + "："
                + leak.reasons.joined(separator: "；")
            if let evidence = input.dnsLeakDetail,
               !evidence.isEmpty {
                detail += "（" + evidence + "）"
            }
            add("DNS 泄漏", status, detail)
        } else if let evidence = input.dnsLeakDetail,
                  !evidence.isEmpty {
            // 探测跑过但无判定（失败/取消）：如实标未测
            // 并说明原因，不冒充通过。
            add("DNS 泄漏", .unknown, evidence)
        } else {
            add("DNS 泄漏", .unknown, "未测")
        }
        if let nat = input.natType {
            let status: DiagnosticStatus
            switch nat {
            case .openInternet, .fullCone: status = .pass
            case .restrictedCone, .portRestrictedCone:
                status = .warn
            case .symmetric, .symmetricUDPFirewall, .blocked:
                status = .fail
            case .unknown: status = .unknown
            }
            var detail = nat.rawValue
            if let evidence = input.natDetail,
               !evidence.isEmpty {
                detail += "（" + evidence + "）"
            }
            add("NAT 类型", status, detail)
        } else if let evidence = input.natDetail,
                  !evidence.isEmpty {
            add("NAT 类型", .unknown, evidence)
        } else {
            add("NAT 类型", .unknown, "未测")
        }
        switch input.ipv6LeakDetected {
        case .some(true):
            add("IPv6 泄漏", .fail, "检测到 IPv6 直连泄漏")
        case .some(false):
            add("IPv6 泄漏", .pass, "未检测到")
        case .none:
            add("IPv6 泄漏", .unknown, "未测")
        }
        switch input.captivePortalSuspected {
        case .some(true):
            add("强制门户", .warn, "疑似需要网页认证")
        case .some(false):
            add("强制门户", .pass, "未检测到")
        case .none:
            add("强制门户", .unknown, "未测")
        }
        let measured = checks.filter { $0.status != .unknown }
        let passed = measured.filter { $0.status == .pass }.count
        let failed = measured.filter { $0.status == .fail }.count
        let summary: String
        if measured.isEmpty {
            summary = "尚无诊断数据"
        } else if failed > 0 {
            summary = "\(passed)/\(measured.count) 项通过，"
                + "\(failed) 项异常"
        } else if passed == measured.count {
            summary = "全部 \(measured.count) 项检查通过"
        } else {
            summary = "\(passed)/\(measured.count) 项通过，"
                + "其余为警告"
        }
        return NetworkDiagnosticReport(
            checks: checks, passedCount: passed,
            measuredCount: measured.count, summaryLine: summary)
    }

    private static func dnsDetail(
        _ input: NetworkDiagnosticInput, ms: Int) -> String {
        if let source = input.dnsSource {
            return "\(ms) ms（来源 \(source.rawValue)）"
        }
        return "\(ms) ms"
    }
}
