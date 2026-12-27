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
    /// 当前网络默认网关 IP（SUBNET,ROUTER: / subnet 组）。
    public var router: String?
    /// 客户端设备名 / MAC（DEVICE-NAME / MAC-ADDRESS；
    /// iOS 本机流量取不到，LAN 入站由调用方提供时才命中）。
    public var deviceName: String?
    public var macAddress: String?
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
                regionCode: String? = nil,
                router: String? = nil,
                deviceName: String? = nil,
                macAddress: String? = nil) {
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
        self.router = router
        self.deviceName = deviceName
        self.macAddress = macAddress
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
/// 一次决策的精确分流字段（记录时落盘，见
/// TrafficRecord 同名字段）。alwaysCapture 来自
/// 命中规则的 always-capture 参数（裸标志或
/// =true/1/yes/on）；RULE-SET 子规则内部的
/// always-capture 不上浮（matchedRule 只回集规则
/// 本身），需写在集规则行上才强制记录。
public struct DecisionDetail: Equatable, Sendable {
    public let rule: String
    public let ruleIndex: Int?
    public let ruleTotal: Int
    public let ruleType: String
    public let ruleValue: String?
    public let rulePolicy: String?
    public let policyChain: [String]
    public let outboundKind: String
    public let alwaysCapture: Bool
    public let viaTemporaryRule: Bool
    /// 决策时 DNS 结果摘要（缓存命中地址/IP 字面量/
    /// 解析失败/未解析），记录落盘供详情页显示。
    public let dnsResult: String?

    public init(rule: String, ruleIndex: Int?,
                ruleTotal: Int, ruleType: String,
                ruleValue: String?, rulePolicy: String?,
                policyChain: [String], outboundKind: String,
                alwaysCapture: Bool,
                viaTemporaryRule: Bool = false,
                dnsResult: String? = nil) {
        self.rule = rule
        self.ruleIndex = ruleIndex
        self.ruleTotal = ruleTotal
        self.ruleType = ruleType
        self.ruleValue = ruleValue
        self.rulePolicy = rulePolicy
        self.policyChain = policyChain
        self.outboundKind = outboundKind
        self.alwaysCapture = alwaysCapture
        self.viaTemporaryRule = viaTemporaryRule
        self.dnsResult = dnsResult
    }

    /// 以本详情构造流量记录：policy 为实际出站名
    /// （retry 换节点时与决策首选不同），策略链尾
    /// 与出站类型据实际出站校正，链中间组不变。
    public func makeRecord(
        time: Date = Date(), host: String, port: Int,
        policy: String, outboundKind actualKind: String? = nil,
        upload: Int64 = 0, download: Int64 = 0,
        failed: Bool = false,
        requestBodyPreview: String? = nil,
        responseBodyPreview: String? = nil,
        failureReason: String? = nil,
        dnsResultOverride: String? = nil,
        durationMsOverride: Int? = nil,
        httpMethod: String? = nil,
        httpURL: String? = nil,
        httpStatusCode: Int? = nil,
        httpRequestHeaders: [TrafficHTTPHeader]? = nil,
        httpResponseHeaders: [TrafficHTTPHeader]? = nil)
        -> TrafficRecord {
        var chain = policyChain
        if chain.last != policy {
            if chain.count > 1 {
                chain[chain.count - 1] = policy
            } else {
                chain = [policy]
            }
        }
        return TrafficRecord(
            time: time, host: host, port: port, rule: rule,
            policy: policy, upload: upload,
            download: download, failed: failed,
            requestBodyPreview: requestBodyPreview,
            responseBodyPreview: responseBodyPreview,
            ruleIndex: ruleIndex, ruleTotal: ruleTotal,
            ruleType: ruleType, ruleValue: ruleValue,
            rulePolicy: rulePolicy, policyChain: chain,
            outboundKind: actualKind ?? outboundKind,
            alwaysCapture: alwaysCapture,
            // dnsResultOverride：DNS 请求以实际应答
            // 摘要为准（答案/rcode），不用决策时缓存
            // 摘要；两者都不为记录额外触发解析。
            dnsResult: dnsResultOverride ?? dnsResult,
            failureReason: failureReason ?? (failed
                ? (download == 0
                    ? "建连/转发失败，无下载数据"
                    : "转发中途异常中断")
                : nil),
            // durationMsOverride：UDP 流以首包→末次
            // 活跃计时，不把空闲清理等待（120 秒）
            // 算进耗时；缺省为记录时刻-开始时刻。
            durationMs: durationMsOverride.map {
                min(max(0, $0), 86_400_000)
            } ?? max(0, Int(
                Date().timeIntervalSince(time) * 1000)),
            httpMethod: httpMethod,
            httpURL: httpURL,
            httpStatusCode: httpStatusCode,
            httpRequestHeaders: httpRequestHeaders,
            httpResponseHeaders: httpResponseHeaders)
    }
}

/// 一条 UDP 流的 explain 记录状态（TUN 中继与
/// SOCKS5 UDP ASSOCIATE 共用）：首包决策时创建，
/// 逐数据报只累加字节数与末次活跃（不逐包落盘、
/// 不逐包决策），流结束（空闲清理/显式失败/
/// 候选耗尽/淘汰/隧道停止）时 finish 一次产出
/// TrafficRecord，dnsResult/failureReason/
/// durationMs 三字段齐全（成功时 failureReason
/// 为 nil，与 TCP 口径一致）。finish 幂等：重复
/// 调用返回 nil，一条流只记一条。状态仅含详情
/// 字段与计数，单流常驻远小于 1KB；流数由各
/// 中继的会话上限（256）封顶，内存有界。
/// 线程：调用方串行化（UDPRelay 的 queue /
/// UDPAssociation 的 lock），本类不自带锁。
public final class UDPFlowExplainTracker {
    public let detail: DecisionDetail
    public let host: String
    public let port: Int
    public let startedAt: Date
    public private(set) var policy: String
    public private(set) var outboundKind: String
    public private(set) var upload: Int64 = 0
    public private(set) var download: Int64 = 0
    public private(set) var lastActivityAt: Date
    public private(set) var responded = false
    /// 最近一次候选失败/静默超时原因；收到响应
    /// 后清空（最终成功不误报失败原因）。
    public private(set) var pendingFailureReason: String?
    private var finished = false

    public init(detail: DecisionDetail, host: String,
                port: Int, policy: String,
                outboundKind: String,
                startedAt: Date = Date()) {
        self.detail = detail
        self.host = host
        self.port = port
        self.policy = policy
        self.outboundKind = outboundKind
        self.startedAt = startedAt
        self.lastActivityAt = startedAt
    }

    /// 客户端数据报发出（重放的未确认数据报不
    /// 重复计数，调用方只在新数据报时调用）。
    public func noteSent(bytes: Int, at: Date = Date()) {
        guard !finished, bytes > 0 else { return }
        upload = TrafficStore.saturatingAdd(
            upload, Int64(bytes))
        if at > lastActivityAt { lastActivityAt = at }
    }

    /// 上游响应数据报到达：确认流可用，清待报
    /// 失败原因。
    public func noteReceived(bytes: Int,
                             at: Date = Date()) {
        guard !finished, bytes > 0 else { return }
        download = TrafficStore.saturatingAdd(
            download, Int64(bytes))
        responded = true
        pendingFailureReason = nil
        if at > lastActivityAt { lastActivityAt = at }
    }

    /// 候选切换（smart retry 换节点）：记录最终
    /// 实际出站，策略链尾由 makeRecord 校正。
    public func noteCandidate(policy: String,
                              outboundKind: String) {
        guard !finished else { return }
        self.policy = policy
        self.outboundKind = outboundKind
    }

    /// 候选显式失败/静默超时：先记原因，流最终
    /// 失败时如实写入 failureReason；后续候选
    /// 成功收到响应则清空。
    public func noteFailure(_ reason: String) {
        guard !finished else { return }
        pendingFailureReason = String(reason.prefix(256))
    }

    /// 流结束产出记录（只产出一次）。failed 为
    /// nil 时按「无下载且有待报失败原因」判定；
    /// durationMs 为首包→末次活跃（不含空闲
    /// 清理等待），立即失败的流传 endAt=now。
    public func finish(failed: Bool? = nil,
                       failureReason: String? = nil,
                       endAt: Date? = nil) -> TrafficRecord? {
        guard !finished else { return nil }
        finished = true
        let isFailed = failed
            ?? (download == 0
                && (failureReason != nil
                    || pendingFailureReason != nil))
        let end = endAt ?? lastActivityAt
        let duration = max(0, Int(
            end.timeIntervalSince(startedAt) * 1000))
        return detail.makeRecord(
            time: startedAt, host: host, port: port,
            policy: policy, outboundKind: outboundKind,
            upload: upload, download: download,
            failed: isFailed,
            failureReason: isFailed
                ? (failureReason ?? pendingFailureReason
                    ?? (download == 0
                        ? "UDP 转发失败，无响应数据"
                        : "UDP 转发中途异常中断"))
                : nil,
            durationMsOverride: duration)
    }
}

/// 可整层释放的递归锁：语义同 NSRecursiveLock，另提供
/// unlockAll/relock，供 SCRIPT 求值、同步 DNS 解析等
/// 可能阻塞数秒的外部回调在锁外执行（调用栈深度任意：
/// decision -> matchedRule -> matches 已嵌套多层，
/// 单层 unlock 并不能真正放行其他线程）。
/// 此前 SCRIPT 求值在引擎锁内同步等 JS（上限约 6 秒），
/// 期间全部并发决策阻塞；脚本若回调引擎 API
/// （$surge.setOutboundMode 等，运行于另一线程）
/// 还会与等待中的决策线程互等至超时。
final class EngineRecursiveLock: @unchecked Sendable {
    private let condition = NSCondition()
    private var owner: Thread?
    private var depth = 0

    func lock() {
        condition.lock()
        let me = Thread.current
        while let current = owner, current !== me {
            condition.wait()
        }
        owner = me
        depth += 1
        condition.unlock()
    }

    func unlock() {
        condition.lock()
        depth -= 1
        if depth == 0 {
            owner = nil
            condition.broadcast()
        }
        condition.unlock()
    }

    /// 释放本线程全部层级，返回原深度（调用方须持锁）。
    func unlockAll() -> Int {
        condition.lock()
        let saved = depth
        depth = 0
        owner = nil
        condition.broadcast()
        condition.unlock()
        return saved
    }

    /// 重新取得锁并恢复 unlockAll 前的深度。
    func relock(depth saved: Int) {
        guard saved > 0 else { return }
        lock()
        condition.lock()
        depth = saved
        condition.unlock()
    }
}

public final class RuleEngine: @unchecked Sendable {
    // 线程安全：代理转发（多队列）、UDP/DNS、测速任务、远程资源刷新会
    // 并发读写本类状态，全部经递归锁保护（resolve 递归展开策略组，
    // 普通 NSLock 会自死锁，故用递归锁）。
    private let lock = EngineRecursiveLock()

    /// 在锁外执行可能阻塞的外部回调（SCRIPT 求值、
    /// 同步 DNS 解析、粘性表首次全表读盘）：快照调用方
    /// 已取的数据后整层解锁，回调期间其他决策照常进行、
    /// 回调也可重入引擎 API；回锁后恢复求值期共享标记
    /// （dnsFailedInEvaluation / _resolveTrace 在解锁
    /// 期间可能被其他求值改写，恢复本求值的值，
    /// 其他求值各自在回锁时恢复自己的，互不串扰）。
    /// 调用方须持锁；body 不得直接读写引擎内部状态，
    /// 只能用快照入参，写回在返回后持锁完成。
    func withEngineLockReleased<T>(_ body: () -> T) -> T {
        let savedDNSFailed = dnsFailedInEvaluation
        let savedTrace = _resolveTrace
        dnsFailedInEvaluation = false
        _resolveTrace = nil
        let depth = lock.unlockAll()
        defer {
            lock.relock(depth: depth)
            dnsFailedInEvaluation = savedDNSFailed
            _resolveTrace = savedTrace
        }
        return body()
    }
    private var _profile: Profile
    private var _selections: [String: String] = [:]
    private var _ruleSets: [String: [Rule]] = [:]
    private var _latencies: [String: Int] = [:]
    private var _geoIP: GeoIPDatabase?
    /// 域名->IP 解析缓存（DNSService 填充 A/AAAA，
    /// GEOIP/IP-CIDR/IP-CIDR6 域名匹配用）。每域名
    /// 最多留 8 个地址（双栈域名 A 与 AAAA 并存，
    /// 此前单值缓存后查的家族会覆盖先查的，
    /// IP-CIDR6 对只查过 A 的域名恒不命中）。
    /// 条目带 TTL（DNS 答案 TTL 钳 30...3600 秒，
    /// 未知时 600 秒）：此前无过期，CDN 换 IP 后
    /// GEOIP 长期按旧地址判定；容量 512 域名，
    /// 满时淘汰过期+最旧四分之一（此前 >512
    /// 整表清空，工作集刚过线即命中率悬崖、
    /// GEOIP 批量退化为未解析跳过）。
    private struct DomainIPEntry {
        var ips: [String]
        var expiresAt: Date
        var lastUsedAt: Date
    }
    private var _domainIPs: [String: DomainIPEntry] = [:]
    static let domainIPCacheCapacity = 512
    /// IP->域名反查表（TUN 目的为真实 IP 时恢复
    /// 域名做 DOMAIN 规则匹配，见 DNSService
    /// .domain(forDestinationIP:)）：键为规范化
    /// IP 字符串（v6 经字节重格式化，写法差异
    /// 不影响命中）。同 IP 被多个未过期域名
    /// 共用（CDN）时记空串歧义标记、反查返回
    /// nil——宁可不恢复域名，也不把流量误归
    /// 到另一个域名。容量 2048，TTL 与正向一致。
    private var _ipDomains: [String: (domain: String,
                                      expiresAt: Date)] = [:]
    static let ipDomainCacheCapacity = 2048
    /// 同步解析失败负缓存（域名 -> 可重试时刻）：
    /// 此前解析器失败后每条连接/每条 IP 规则都
    /// 重新同步解析（阻塞决策线程），上游故障时
    /// 形成解析风暴。30 秒内直接按失败语义返回
    /// （dnsFailedInEvaluation 照常置位，与真
    /// 解析失败的求值中止语义一致）。
    private var _domainResolveFailures: [String: Date] = [:]
    static let resolveFailureTTL: TimeInterval = 30

    private static func canonicalIP(_ ip: String) -> String? {
        guard let bytes = IPAddressFormat.bytes(ip) else {
            return nil
        }
        return IPAddressFormat.string(bytes)
    }

    /// 淘汰正向缓存至容量内（调用方持锁）：先清
    /// 过期，仍超则按最近使用淘汰最旧四分之一。
    private func pruneDomainIPCacheLocked(now: Date) {
        if _domainIPs.count <= Self.domainIPCacheCapacity {
            return
        }
        _domainIPs = _domainIPs.filter {
            $0.value.expiresAt > now
        }
        guard _domainIPs.count > Self.domainIPCacheCapacity
        else { return }
        let evict = _domainIPs.count
            - Self.domainIPCacheCapacity
            + Self.domainIPCacheCapacity / 4
        for key in _domainIPs.sorted(by: {
            $0.value.lastUsedAt < $1.value.lastUsedAt
        }).prefix(evict).map(\.key) {
            _domainIPs.removeValue(forKey: key)
        }
    }

    private func pruneIPDomainCacheLocked(now: Date) {
        if _ipDomains.count <= Self.ipDomainCacheCapacity {
            return
        }
        _ipDomains = _ipDomains.filter {
            $0.value.expiresAt > now
        }
        guard _ipDomains.count > Self.ipDomainCacheCapacity
        else { return }
        let evict = _ipDomains.count
            - Self.ipDomainCacheCapacity
            + Self.ipDomainCacheCapacity / 4
        for key in _ipDomains.sorted(by: {
            $0.value.expiresAt < $1.value.expiresAt
        }).prefix(evict).map(\.key) {
            _ipDomains.removeValue(forKey: key)
        }
    }

    /// 回填一条已解析地址（正向+反向同 TTL）。
    /// ttl 为 DNS 答案 TTL 秒数，未知传 nil（600 秒）。
    public func recordResolvedIP(domain: String, ip: String,
                                 ttl: TimeInterval? = nil) {
        guard let canonical = Self.canonicalIP(ip) else {
            return
        }
        lock.lock(); defer { lock.unlock() }
        recordResolvedIPLocked(domain: domain,
                               canonicalIP: canonical,
                               ttl: ttl)
    }

    /// 批量回填（一次 DNS 应答多条 A/AAAA 只加
    /// 一次锁；预解析/应答回填用）。
    public func recordResolvedIPs(domain: String,
                                  ips: [String],
                                  ttl: TimeInterval? = nil) {
        let canonical = ips.compactMap(Self.canonicalIP)
        guard !canonical.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        for ip in canonical {
            recordResolvedIPLocked(domain: domain,
                                   canonicalIP: ip, ttl: ttl)
        }
    }

    private func recordResolvedIPLocked(
        domain: String, canonicalIP ip: String,
        ttl: TimeInterval?
    ) {
        let now = Date()
        let clampedTTL = min(max(ttl ?? 600, 30), 3600)
        let expiresAt = now.addingTimeInterval(clampedTTL)
        var key = domain.lowercased()
        while key.hasSuffix(".") { key.removeLast() }
        guard !key.isEmpty else { return }
        var entry = _domainIPs[key]
            ?? DomainIPEntry(ips: [], expiresAt: expiresAt,
                             lastUsedAt: now)
        if entry.expiresAt <= now { entry.ips = [] }
        if !entry.ips.contains(ip) {
            entry.ips.append(ip)
            if entry.ips.count > 8 {
                entry.ips.removeFirst(entry.ips.count - 8)
            }
        }
        entry.expiresAt = max(entry.expiresAt, expiresAt)
        entry.lastUsedAt = now
        _domainIPs[key] = entry
        pruneDomainIPCacheLocked(now: now)
        // 反查：同 IP 异域名共用即歧义（空串标记），
        // 过期后可被新域名重新占用。
        if let existing = _ipDomains[ip],
           existing.expiresAt > now,
           existing.domain != key {
            _ipDomains[ip] = ("", max(existing.expiresAt,
                                      expiresAt))
        } else {
            _ipDomains[ip] = (key, expiresAt)
        }
        pruneIPDomainCacheLocked(now: now)
        _domainResolveFailures.removeValue(forKey: key)
    }

    /// 未过期缓存地址（不触发解析）：预解析等待
    /// 完成后的同步取数、explain 展示用。
    public func cachedResolvedIPs(domain: String) -> [String] {
        lock.lock(); defer { lock.unlock() }
        var key = domain.lowercased()
        while key.hasSuffix(".") { key.removeLast() }
        guard let entry = _domainIPs[key],
              entry.expiresAt > Date() else { return [] }
        return entry.ips
    }

    /// 凭真实目的 IP 反查域名（TUN 域名恢复）：
    /// 无映射/已过期/多域名共用歧义时 nil。
    /// Fake-IP 映射不在此表（FakeIPPool 独立管理）。
    public func domain(forResolvedIP ip: String) -> String? {
        guard let canonical = Self.canonicalIP(ip) else {
            return nil
        }
        lock.lock(); defer { lock.unlock() }
        guard let entry = _ipDomains[canonical],
              entry.expiresAt > Date(),
              !entry.domain.isEmpty else { return nil }
        return entry.domain
    }

    /// 清空域名解析缓存（DNS flush/上游变更时）：
    /// 正向、反向、失败负缓存一并清，下次按新
    /// 上游答案重新填充。
    public func clearResolvedIPs() {
        lock.lock(); defer { lock.unlock() }
        _domainIPs.removeAll()
        _ipDomains.removeAll()
        _domainResolveFailures.removeAll()
    }

    /// 决策时 DNS 结果摘要（调用方须持 lock）：
    /// IP 字面量/缓存地址/解析失败/未解析如实标注，
    /// 不为记录额外触发解析（耗电与延迟）。
    func dnsResultSummaryLocked(host: String) -> String {
        if GeoIPDatabase.isIPAddress(host) {
            return "IP 目标 \(host)"
        }
        if let entry = _domainIPs[host.lowercased()],
           entry.expiresAt > Date(), !entry.ips.isEmpty {
            return entry.ips.prefix(4).joined(separator: ", ")
        }
        if dnsFailedInEvaluation {
            return "DNS 解析失败"
        }
        return "未解析（域名交给节点/系统解析）"
    }
    /// 本次求值是否发生 DNS 解析失败（dns-failed 语义）。
    private var dnsFailedInEvaluation = false
    /// isIPAddress 单条 memo（同 host 的多条 IP/
    /// GEOIP 规则免重复 inet_pton 解析；键不符
    /// 即重算，解锁窗口重入求值也不会串扰）。
    private var ipLiteralMemo: (host: String, isIP: Bool)?
    private func isIPLiteral(_ host: String) -> Bool {
        if let memo = ipLiteralMemo, memo.host == host {
            return memo.isIP
        }
        let result = GeoIPDatabase.isIPAddress(host)
        ipLiteralMemo = (host, result)
        return result
    }
    /// 域名全部已知地址（IP 字面量为自身单元素；
    /// no-resolve 返回空；缓存未命中时按手册触发
    /// 一次 DNS 解析并回填）。hostLowercased：
    /// matches 路径 host 已归一，免逐条 lowercased
    /// 分配（_domainIPs 键为小写域名）。
    /// 缓存只有异族地址时（IP-CIDR 只有 AAAA、
    /// IP-CIDR6 只有 A）同样触发解析补齐本族，
    /// 结果合并入缓存不覆盖已有家族；GEOIP/
    /// IP-ASN 任一家族可判定，不为补齐双栈
    /// 额外解析。
    func resolvedIPs(for host: String, rule: Rule,
                     hostLowercased: Bool = false) -> [String] {
        if isIPLiteral(host) { return [host] }
        if rule.options["no-resolve"] == "true" { return [] }
        let key = hostLowercased ? host : host.lowercased()
        let now = Date()
        var cached: [String] = []
        if let entry = _domainIPs[key],
           entry.expiresAt > now, !entry.ips.isEmpty {
            cached = entry.ips
            let hasV4 = cached.contains { !$0.contains(":") }
            let hasV6 = cached.contains { $0.contains(":") }
            let familySatisfied: Bool
            switch rule.type {
            case "IP-CIDR": familySatisfied = hasV4
            case "IP-CIDR6": familySatisfied = hasV6
            default: familySatisfied = true
            }
            if familySatisfied {
                _domainIPs[key]?.lastUsedAt = now
                return cached
            }
        }
        // 手册：IP 类规则对域名触发一次 DNS 解析后继续求值。
        // requires-resolve 的 SCRIPT 规则同理在 matches 内处理。
        // 同步解析回调可能阻塞数秒，锁外执行（同 SCRIPT
        // 求值），回锁后再回填缓存/置失败标记。
        // 无解析器注入时（如 App 预览）不置失败标记，
        // IP 规则按未解析跳过、继续后续规则。
        guard _dnsResolverMulti != nil || _dnsResolver != nil,
              !Self.syncIPResolutionSuppressed else {
            return cached
        }
        if let retryAt = _domainResolveFailures[key],
           retryAt > now {
            // 负缓存期内按解析失败语义（见上），
            // 已有异族缓存仍返回供其它规则判定。
            if cached.isEmpty {
                dnsFailedInEvaluation = true
            }
            return cached
        }
        let multi = _dnsResolverMulti
        let single = _dnsResolver
        let resolved = withEngineLockReleased {
            () -> [String]? in
            if let multi { return multi(host) }
            if let single {
                return single(host).map { [$0] } ?? []
            }
            return []
        }
        guard let resolved else {
            // 解析器明确跳过（见 _dnsResolverMulti）：
            // 不置失败标记、不入负缓存。
            return cached
        }
        let canonical = resolved.compactMap(Self.canonicalIP)
        guard !canonical.isEmpty else {
            if _domainResolveFailures.count > 512 {
                _domainResolveFailures = _domainResolveFailures
                    .filter { $0.value > now }
                if _domainResolveFailures.count > 512 {
                    _domainResolveFailures.removeAll()
                }
            }
            _domainResolveFailures[key] = now.addingTimeInterval(
                Self.resolveFailureTTL)
            if cached.isEmpty {
                dnsFailedInEvaluation = true
            }
            return cached
        }
        for ip in canonical {
            recordResolvedIPLocked(domain: key,
                                   canonicalIP: ip, ttl: nil)
        }
        return _domainIPs[key]?.ips ?? canonical
    }
    func resolvedIP(for host: String, rule: Rule,
                    hostLowercased: Bool = false) -> String? {
        let ips = resolvedIPs(for: host, rule: rule,
                              hostLowercased: hostLowercased)
        // 按规则家族优先：IP-CIDR 取 v4、IP-CIDR6 取
        // v6，其余取首个已知地址。
        switch rule.type {
        case "IP-CIDR":
            return ips.first { !$0.contains(":") } ?? ips.first
        case "IP-CIDR6":
            return ips.first { $0.contains(":") } ?? ips.first
        default:
            return ips.first
        }
    }
    /// 同步 IP 解析抑制（线程级）：DNSService 做
    /// DNS 阶段规则决策时抑制——该阶段 IP 规则
    /// 按未解析跳过是既定语义，且同步解析会与
    /// 随后真正的上游查询重复一遍。连接阶段
    /// 决策不抑制，GEOIP/IP 规则触发预解析等待。
    private static let suppressKey =
        "orbit.ruleEngine.suppressSyncIPResolution"
    private static var syncIPResolutionSuppressed: Bool {
        Thread.current.threadDictionary[suppressKey] != nil
    }
    public func withSyncIPResolutionSuppressed<T>(
        _ body: () -> T
    ) -> T {
        let dict = Thread.current.threadDictionary
        let previous = dict[Self.suppressKey]
        dict[Self.suppressKey] = true
        defer { dict[Self.suppressKey] = previous }
        return body()
    }
    private var _asnDatabase: GeoIPDatabase?
    /// smart 直连 IP 的 ASN 查询覆盖（测试/注入用）：nil 时
    /// 查 _asnDatabase。返回 ASN 号，同 ASN 的 v4/v6 地址
    /// 共用 smart 出口选择（见 smartSiteKeyLocked）。
    private var _smartASNResolver: ((String) -> UInt64?)?
    /// url-test 上次选中成员（组名 -> 成员名）：tolerance
    /// 防抖用，当前成员延迟在最佳 + tolerance 内不切换。
    private var urlTestLastPick: [String: String] = [:]
    /// load-balance 轮询计数（组名 -> 下一个序号）。
    private var loadBalanceCounters: [String: Int] = [:]
    /// load-balance persistent=true 时同目标固定成员（组|host -> 成员名）。
    /// 内存缓存 + App Group 持久化（跨进程/重启保持，24h 过期），
    /// 见 LoadBalanceStickyStore。
    private var loadBalanceSticky: [String: String] = [:]
    /// 粘性表持久化是否已全表载入内存（只载一次，
    /// 载入在锁外做；此前每次内存未命中都在引擎锁内
    /// 全表读盘解码、每次新选都在锁内全表读-改-写）。
    private var loadBalanceStickyLoaded = false
    /// 粘性表异步节流落盘：待写条目合并，串行队列
    /// 批量写（攒满 32 条立即写，否则 2 秒后写）；
    /// flushLoadBalanceSticky 在停止/切配置时同步排空。
    private let stickySaveQueue = DispatchQueue(
        label: "com.example.orbit.lb-sticky", qos: .utility)
    private let stickySaveLock = NSLock()
    private var stickySavePending: [String: String] = [:]
    private var stickySaveScheduled = false
    static let stickySaveDelay: TimeInterval = 2
    static let stickySaveBatchSize = 32
    /// smart 组平滑加权轮询当前权重（组名 -> 成员名 -> 当前值）。
    private var smartCurrentWeights: [String: [String: Double]] = [:]
    /// smart per-site 记忆（站点键 -> 记忆）：站点键为注册域
    /// （或 Google/Microsoft/OpenAI 服务键，见 smartSiteKey）。
    /// 成功/失败/亲和约 1 小时过期，首 MB 基线保留 1 天；
    /// 表有界（SmartGroupPolicy.siteMemoryLimit），超限淘汰
    /// 已过期与最旧条目。成员维度记录，跨 smart 组共享。
    private var smartSiteMemory: [String: SmartSiteMemory] = [:]
    /// smart 组最近一次选择（组名 -> 成员/时刻）：新站同刻
    /// 连接复用同一策略，避免同站多出口 IP。
    private var smartLastPick: [String: (member: String, at: Date)] = [:]
    /// smart 组最近一轮复测时刻（组名 -> 时刻），固定 5 分钟
    /// 复测调度由父层计时器驱动，见 smartRetestDue。
    private var smartLastRetestRound: [String: Date] = [:]
    /// 节点延迟历史统计（EWMA/抖动/连续失败），smart 评分用。
    private var _latencyStats: [String: NodeLatencyStats] = [:]
    /// Explain Route 的 resolve 追踪（仅 explain 期间非 nil）。
    private var _resolveTrace: [String]?
    /// 规则命中计数（规则原文 -> 次数），持久化见 RuleHitCountStore。
    private var _hitCounts: [String: Int]?
    private var hitsSinceSave = 0
    /// 命中计数异步落盘：串行队列 + 待写快照合并
    /// （突发时只写最新一份）；generation 防 reset
    /// 后旧快照复活计数。save 任务不取引擎锁，
    /// reset/flush 持引擎锁 queue.sync 不死锁。
    private let hitSaveQueue = DispatchQueue(
        label: "com.example.orbit.rule-hits", qos: .utility)
    private let hitSaveLock = NSLock()
    private var hitSavePending: [String: Int]?
    private var hitSaveScheduled = false
    private var hitSaveGeneration = 0
    /// 命中计数落盘时间节流：两次写盘至少间隔 5 秒
    /// （叠加每 16 次触发，突发流量不再高频全表写）；
    /// flush/reset 不受节流。进程被杀最多丢约 5 秒
    /// 内的计数增量（计数为统计用途，可接受）。
    private var lastHitSaveAt = Date.distantPast
    static let hitSaveMinInterval: TimeInterval = 5
    static let hitSaveBatchSize = 16

    /// 距下次允许写盘的等待秒数（纯函数，单测覆盖）。
    static func hitSaveDelay(now: Date, lastSave: Date,
                             minInterval: TimeInterval) -> TimeInterval {
        max(0, minInterval - now.timeIntervalSince(lastSave))
    }
    /// SCRIPT 规则同步求值器（SharedConfig 注入脚本引擎实现）；
    /// nil 时 SCRIPT 规则不命中并只提示一次。
    private var _scriptEvaluator: ((RuleScriptRequest) -> Bool)?
    private var didLogMissingScriptEvaluator = false
    /// SCRIPT 求值结果短 TTL 缓存：同请求（脚本可见的
    /// $request 全部字段为键）突发连接只跑一次 JS，
    /// 其余直接命中缓存，不再逐连接等脚本串行队列。
    /// TTL 5 秒封顶时效偏差（脚本依赖时间/网络状态时
    /// 最多滞后 5 秒）；容量 512 有界，满时清过期与
    /// 四分之一。求值器更换/配置切换即清空。
    private struct ScriptCacheKey: Hashable {
        let scriptName: String
        let host: String
        let port: Int
        let url: String
        let userAgent: String
        let protocolName: String
        let sourceIP: String
        let sourcePort: Int
        let inboundPort: Int
        init(_ request: RuleScriptRequest) {
            scriptName = request.scriptName
            host = request.host
            port = request.port ?? -1
            url = request.context.url ?? ""
            userAgent = request.context.userAgent ?? ""
            protocolName = request.context.protocolName ?? ""
            sourceIP = request.context.sourceIP ?? ""
            sourcePort = request.context.sourcePort ?? -1
            inboundPort = request.context.inboundPort ?? -1
        }
    }
    private var scriptResultCache:
        [ScriptCacheKey: (matched: Bool, at: Date)] = [:]
    private var scriptEvaluatorGeneration = 0
    static let scriptCacheTTL: TimeInterval = 5
    static let scriptCacheCapacity = 128
    /// 出站模式：rule（按规则，默认）/ direct（全部直连）/
    /// global-proxy（全部走主策略组）。$surge.setOutboundMode 设置。
    private var _outboundMode = "rule"
    /// 临时规则条目（规则 + 到期 + 断开清除标记）；求值时
    /// 逐条查到期，长驻 Tunnel 不必等重载才失效。
    private var _temporaryRules: [TemporaryRuleEntry] = []
    private var _avoidedPolicies: Set<String> = []
    private var _groupOverrides: [String: String] = [:]
    private var _globalPolicy: String?
    /// 用户明确点选过的 select 组（App 落盘同步）：
    /// 默认 DIRECT 修复不碰这些组，选 DIRECT 也尊重。
    private var _explicitSelectionGroups: Set<String> = []
    /// IP 类规则触发的同步 DNS 解析回调（手册：求值暂停在首条
    /// IP 规则处做一次解析）；返回 nil 表示解析失败。
    private var _dnsResolver: ((String) -> String?)?
    /// 多地址同步解析器（A+AAAA 一并回填，优先于
    /// 单地址 _dnsResolver）：DNSService 注入，
    /// 内部以配置上游异步预解析+有界等待实现，
    /// 见 DNSService.installRuleEngineResolver。
    /// 返回 nil = 本次跳过解析（引导主机/并发满/
    /// 等待超时），IP 规则按未解析跳过、不置
    /// DNS 失败标记；返回空数组 = 解析确已失败，
    /// 走 dns-failed 语义 + 负缓存。两者不可混：
    /// 混同会让节点主机连接被误判 DNS 失败中止。
    private var _dnsResolverMulti: ((String) -> [String]?)?
    /// 配置是否含需域名预解析的 IP 类规则
    /// （IP-CIDR/IP-CIDR6/GEOIP/IP-ASN 且无
    /// no-resolve，含规则集/逻辑子规则内）：
    /// DNSService 据此决定 Fake-IP 时是否后台
    /// 预解析回填，避免无此类规则时白查 DNS。
    /// Profile/ruleSets 变更时重算。
    private var _needsIPResolution = false
    public var needsIPResolution: Bool {
        lock.lock(); defer { lock.unlock() }
        return _needsIPResolution
    }

    /// 重算 _needsIPResolution（调用方持锁）：
    /// 沿顶层规则引用遍历规则集（整集 no-resolve
    /// 的集不计——用户明确不要为它解析），
    /// 深度/环检测与 matchesRuleSet 同口径。
    private func recomputeNeedsIPResolutionLocked() {
        func ruleNeeds(_ rule: Rule, depth: Int,
                       visiting: Set<String>) -> Bool {
            if rule.options["no-resolve"] == "true" {
                return false
            }
            switch rule.type {
            case "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN":
                return true
            case "RULE-SET", "DOMAIN-SET":
                guard depth <= 8,
                      !visiting.contains(rule.value),
                      let subs = ruleSetSubrules(
                        named: rule.value, depth: depth,
                        visiting: visiting)
                else { return false }
                var next = visiting
                next.insert(rule.value)
                return subs.contains {
                    ruleNeeds($0, depth: depth + 1,
                              visiting: next)
                }
            default:
                return rule.subrules.contains {
                    ruleNeeds($0, depth: depth,
                              visiting: visiting)
                }
            }
        }
        _needsIPResolution = _profile.rules.contains {
            ruleNeeds($0, depth: 0, visiting: [])
        }
    }
    private var didLogMissingASN = false
    /// 无库提示是否已打过：只提示一次，注入/更换库后重置，避免刷屏。
    private var didLogMissingGeoIP = false
    /// URL-REGEX 编译缓存（pattern -> 正则，nil 为不安全/无效）。
    /// 上限 256，满时整体清空（pattern 来自规则集，
    /// 重编译语义不变；防远程规则集轮换无界累积）。
    private var regexCache: [String: NSRegularExpression?] = [:]
    static let regexCacheLimit = 64
    /// Profile 世代号：每次 update 递增，供调用方以
    /// 世代号判缓存失效（免整份 Profile 等值比较）。
    private var _profileGeneration = 0
    public var profileGeneration: Int {
        lock.lock(); defer { lock.unlock() }
        return _profileGeneration
    }
    /// 原子取 Profile 快照 + 世代号（两者一致）。
    public func profileSnapshot()
        -> (profile: Profile, generation: Int) {
        lock.lock(); defer { lock.unlock() }
        return (_profile, _profileGeneration)
    }

    // MARK: 规则匹配预备表与结果缓存
    //
    // 此前每次 decision 都把全部规则 filter 两遍重排
    // （pre-matching 优先）并逐条 lowercased 规则值，
    // 规则上千时每连接 O(n) 分配。现按 Profile 世代
    // 预备一次：排序后规则 + 归一化值 + FINAL。
    // 结果缓存只在「全部规则均为纯函数类型」时启用
    // （域名/IP-CIDR/端口/协议等，结果只取决于
    // host/port/protocolName）；含 SCRIPT/GEOIP/
    // RULE-SET/SUBNET/UA/URL/SRC 等上下文相关规则、
    // extended-matching 或临时规则时不缓存，
    // 语义与逐条求值完全一致。IP-CIDR 对域名会触发
    // DNS 解析（副作用+缓存依赖），故域名目标且含
    // IP 规则时也不走缓存。
    /// 端口表达式预解析（与 portExpressionMatches
    /// 同口径，解析期判定非法/范围/比较）。
    enum PortExpression {
        case invalid
        case single(Int)
        case range(Int, Int)
        case greater(Int), greaterEqual(Int)
        case less(Int), lessEqual(Int)

        func matches(port: Int) -> Bool {
            switch self {
            case .invalid: return false
            case .single(let value): return port == value
            case .range(let lo, let hi):
                return (lo...hi).contains(port)
            case .greater(let value): return port > value
            case .greaterEqual(let value): return port >= value
            case .less(let value): return port < value
            case .lessEqual(let value): return port <= value
            }
        }
    }

    /// 规则值预解析载荷：匹配时免逐条 split/parse/
    /// uppercased 分配。invalid 表示值非法永不命中
    /// （与逐条解析返回 false 同口径；DNS 触发等
    /// 副作用仍按原顺序先执行，见 matches）。
    enum PreparedPayload {
        case none
        case invalid
        case cidr4(base: UInt32, mask: UInt32)
        case cidr6(base: [UInt8], bits: Int)
        case port(PortExpression)
        /// PROTOCOL/GEOIP 的大写值；DOMAIN-SUFFIX
        /// 线性求值时的 "."+值（免拼接分配）。
        case upper(String)
        case asn(UInt64?)
        case wildcard([WildcardToken])
    }

    /// 一份规则表（顶层 [Rule] 或单个 RULE-SET/
    /// DOMAIN-SET 子规则）的预备形态：归一化值 +
    /// 预解析载荷 + 保序域名索引。
    ///
    /// 索引语义（顺序优先铁律）：DOMAIN/DOMAIN-
    /// SUFFIX（无 extended-matching）进字典，键为
    /// 归一化值，值编码该键 exact/suffix 两类各自
    /// 的最小下标；查询枚举 host 的标签后缀取
    /// 全局最小命中下标 best。DOMAIN-KEYWORD 只扫
    /// keyword 子集且止于 best。FINAL 记首条下标、
    /// PROCESS-NAME 永不命中直接跳过。其余规则
    /// （IP/GEOIP/SCRIPT/逻辑/嵌套集/extended 等，
    /// 含副作用或上下文依赖）按原序逐条求值，但
    /// 只求值下标 < best 者——下标 ≥ best 的规则
    /// 在逐条语义下本就不会被求值（best 先命中），
    /// 下标 < best 的索引类规则已知未命中（否则
    /// best 更小）。故命中规则、副作用求值集合与
    /// 顺序与逐条线性扫描完全一致，万级域名集
    /// 命中/未命中均与表长无关（标签数级）。
    /// 小表（≤64）不建索引走线性（省内存），仍
    /// 享归一化/预解析。平行数组而非结构体数组，
    /// 规则集场景 rules 与 _ruleSets COW 共享不
    /// 复制；payloads 全 .none 时为空数组不占位。
    private struct PreparedRuleList {
        var rules: [Rule] = []
        var normalizedValues: [String] = []
        var payloads: [PreparedPayload] = []
        /// 顶层规则在 [Rule] 中的序号（1 起，与
        /// DecisionDetail.ruleIndex 同口径）；规则集
        /// 为空（下标即序号）。重复规则记实际命中
        /// 那条的序号（旧线性找序号记首条相同文本，
        /// 精确详情以实际命中为准）。
        var profileIndices: [Int] = []
        /// 归一化域名 -> (exact 最小下标+1)<<32 |
        /// (suffix 最小下标+1)，0 表示该类无此键。
        var domainIndex: [String: Int64] = [:]
        var keywordIndices: [Int] = []
        var otherIndices: [Int] = []
        var finalIndex: Int?
        /// 表内任一规则带 extended-matching
        /// （RULE-SET 整集传播判定预计算，免每
        /// 连接全表扫描——大集首命中此前也付 O(n)）。
        var anyExtended = false
        var indexed = false

        func payload(at index: Int) -> PreparedPayload {
            payloads.isEmpty ? .none : payloads[index]
        }
    }
    private var preparedList: PreparedRuleList?
    /// RULE-SET/DOMAIN-SET 预备表缓存（集名 -> 表）；
    /// Profile/ruleSets 变更时清空，内存压力时
    /// clearTransientCaches 一并释放（可再生）。
    /// 此前每连接对子规则逐条重算 lowercased 并
    /// 全表扫 extended 标志，十万级 DOMAIN-SET
    /// 首命中也要付全表成本。
    private var ruleSetPreparedCache: [String: PreparedRuleList] = [:]
    /// 建索引的表长阈值：以下线性扫描已足够快，
    /// 不为小表付字典内存。
    private static let ruleIndexThreshold = 64
    private var preparedFinalRule: Rule?
    private var preparedFinalIndex: Int?
    private var preparedCacheable = false
    private var preparedHasIPRules = false
    private struct MatchKey: Hashable {
        let host: String
        let port: Int   // -1 = nil
        let protocolName: String
    }
    private struct CachedMatch {
        let rule: Rule?
        let profileIndex: Int?
    }
    private var matchCache: [MatchKey: CachedMatch] = [:]
    private static let matchCacheCapacity = 256
    /// 组名 -> 装配后成员表缓存（Profile 世代内
    /// 不变；选择变化不影响装配结果）。此前每次
    /// resolve/策略链 DFS 都重装配：include-all-
    /// proxies 组每连接 map 全部节点名（上千字符串
    /// 数组分配），include-other-group 还递归。
    /// Profile 变更时清空；内存压力时一并释放。
    private var assembledMembersCache: [String: [String]] = [:]

    /// 规则值归一化（与 matches 内原逻辑一致）：
    /// 小写；DOMAIN-SUFFIX 去前导 +./*./. 与尾点。
    static func normalizedRuleValue(_ rule: Rule) -> String {
        var v = rule.value.lowercased()
        if rule.type == "DOMAIN-SUFFIX" {
            for prefix in ["+.", "*.", "."] where v.hasPrefix(prefix) {
                v = String(v.dropFirst(prefix.count))
                break
            }
            while v.hasSuffix(".") { v.removeLast() }
        }
        return v
    }

    /// 单条规则的预解析载荷。linearOnlySuffix：
    /// DOMAIN-SUFFIX 只在线性求值（小表/extended）
    /// 时需要 "."+值，索引类后缀不占 payload 位。
    private static func preparedPayload(
        for rule: Rule, normalizedValue: String,
        linearSuffix: Bool) -> PreparedPayload {
        switch rule.type {
        case "IP-CIDR":
            guard let parsed = parseCIDR4(normalizedValue)
            else { return .invalid }
            return .cidr4(base: parsed.base, mask: parsed.mask)
        case "IP-CIDR6":
            guard let parsed = parseCIDR6(normalizedValue)
            else { return .invalid }
            return .cidr6(base: parsed.base, bits: parsed.bits)
        case "DEST-PORT", "SRC-PORT", "IN-PORT":
            return .port(parsePortExpression(rule.value))
        case "PROTOCOL", "GEOIP":
            return .upper(rule.value.uppercased())
        case "IP-ASN":
            var wanted = rule.value.uppercased()
            if wanted.hasPrefix("AS") {
                wanted = String(wanted.dropFirst(2))
            }
            return .asn(UInt64(wanted))
        case "DOMAIN-SUFFIX" where linearSuffix:
            return .upper("." + normalizedValue)
        case "DOMAIN-WILDCARD":
            guard let tokens = compileWildcardTokens(
                pattern: rule.value) else { return .invalid }
            return .wildcard(tokens)
        default:
            return .none
        }
    }

    /// 构建预备表（顶层与规则集共用）。
    private static func buildPreparedList(
        rules: [Rule], profileIndices: [Int])
        -> PreparedRuleList {
        var list = PreparedRuleList()
        list.rules = rules
        list.profileIndices = profileIndices
        list.normalizedValues = rules.map(normalizedRuleValue)
        list.anyExtended = rules.contains {
            $0.options["extended-matching"] == "true"
        }
        list.indexed = rules.count > ruleIndexThreshold
        var payloads: [PreparedPayload] = []
        payloads.reserveCapacity(rules.count)
        var hasPayload = false
        for (index, rule) in rules.enumerated() {
            let extended = rule.options[
                "extended-matching"] == "true"
            let payload = preparedPayload(
                for: rule,
                normalizedValue: list.normalizedValues[index],
                linearSuffix: !list.indexed || extended)
            if case .none = payload {} else { hasPayload = true }
            payloads.append(payload)
            guard list.indexed else { continue }
            switch rule.type {
            case "DOMAIN", "DOMAIN-SUFFIX" where !extended:
                let key = list.normalizedValues[index]
                let packed = list.domainIndex[key] ?? 0
                let shift: Int64 = rule.type == "DOMAIN" ? 32 : 0
                if (packed >> shift) & 0xFFFF_FFFF == 0 {
                    list.domainIndex[key] = packed
                        | (Int64(index + 1) << shift)
                }
            case "DOMAIN-KEYWORD" where !extended:
                list.keywordIndices.append(index)
            case "FINAL":
                if list.finalIndex == nil {
                    list.finalIndex = index
                }
            case "PROCESS-NAME":
                break   // 永不命中、无副作用，跳过
            default:
                list.otherIndices.append(index)
            }
        }
        if hasPayload { list.payloads = payloads }
        return list
    }

    /// 在预备表中找首命中下标（语义见
    /// PreparedRuleList 注释）。host/extraHosts 须
    /// 已归一（小写、去尾点）；extraHosts 为
    /// extended-matching 的 SNI/Host 候选（规则集
    /// 整集传播时索引类域名规则同样匹配它们）。
    /// evaluateOther 只对非索引类规则调用（线性
    /// 模式下对全部规则调用），返回是否命中。
    /// stopOnDNSFailure：顶层语义——任一未命中
    /// 规则后若 DNS 已失败则中止（dnsAborted），
    /// 不再求值后续规则；含求值开始前已置位的
    /// 情形（临时规则触发），此时首条规则未命中
    /// 即中止、首条命中则照常返回。
    private func scanPreparedList(
        _ list: PreparedRuleList, host: String,
        extraHosts: [String], stopOnDNSFailure: Bool,
        evaluateOther: (Int) -> Bool)
        -> (index: Int?, dnsAborted: Bool) {
        guard list.indexed else {
            for index in list.rules.indices {
                if evaluateOther(index) {
                    return (index, false)
                }
                if stopOnDNSFailure, dnsFailedInEvaluation {
                    return (nil, true)
                }
            }
            return (nil, false)
        }
        var best = list.finalIndex
        func consider(_ candidate: Int?) {
            guard let candidate else { return }
            if best == nil || candidate < best! {
                best = candidate
            }
        }
        func queryDomainIndex(_ candidate: String) {
            if let packed = list.domainIndex[candidate] {
                let exact = Int(packed >> 32)
                if exact > 0 { consider(exact - 1) }
            }
            var suffix = candidate
            while true {
                if let packed = list.domainIndex[suffix] {
                    let hit = Int(packed & 0xFFFF_FFFF)
                    if hit > 0 { consider(hit - 1) }
                }
                guard let dot = suffix.firstIndex(of: ".")
                else { break }
                suffix = String(
                    suffix[suffix.index(after: dot)...])
                if suffix.isEmpty { break }
            }
        }
        queryDomainIndex(host)
        for extra in extraHosts { queryDomainIndex(extra) }
        for index in list.keywordIndices {
            if let best, index >= best { break }
            let keyword = list.normalizedValues[index]
            if host.contains(keyword)
                || extraHosts.contains(where: {
                    $0.contains(keyword)
                }) {
                best = index
                break
            }
        }
        if stopOnDNSFailure, dnsFailedInEvaluation {
            if best == 0 { return (0, false) }
            if list.rules.isEmpty { return (nil, false) }
            if list.otherIndices.first == 0 {
                return evaluateOther(0)
                    ? (0, false) : (nil, true)
            }
            return (nil, true)
        }
        for index in list.otherIndices {
            if let best, index >= best { break }
            if evaluateOther(index) {
                return (index, false)
            }
            if stopOnDNSFailure, dnsFailedInEvaluation {
                return (nil, true)
            }
        }
        return (best, false)
    }

    /// 该规则结果是否只取决于 host/port/protocolName。
    private static func isCacheableRule(_ rule: Rule) -> Bool {
        if rule.options["extended-matching"] == "true" {
            return false
        }
        switch rule.type {
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
             "DOMAIN-WILDCARD", "DOMAIN-REGEX",
             "HOSTNAME-TYPE", "IP-CIDR", "IP-CIDR6",
             "DEST-PORT", "PROTOCOL", "FINAL",
             "PROCESS-NAME":
            return true
        case "AND", "OR", "NOT":
            return rule.subrules.allSatisfy(isCacheableRule)
        default:
            return false
        }
    }

    private static func containsIPRule(_ rule: Rule) -> Bool {
        // GEOIP/IP-ASN 同样依赖域名解析结果：
        // 含此类规则时域名决策不走结果缓存
        // （缓存键不含解析结果，解析前后结果不同）。
        ["IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN"]
            .contains(rule.type)
            || rule.subrules.contains(where: containsIPRule)
    }

    /// 构建预备表（调用方持锁；Profile 变更后首次
    /// matchedRule 时惰性构建，热重载不阻塞更新线程）。
    private func prepareRulesLocked() {
        func isPreMatching(_ rule: Rule) -> Bool {
            rule.options["pre-matching"] == "true"
                && RejectVariant(policyName: rule.policy) != nil
        }
        // pre-matching 仅 REJECT 家族优先（手册语义，
        // 与原逐次 filter+filter 排序完全一致）。
        // 手册：FINAL 终止匹配，其后的规则永不求值；
        // 多条 FINAL 时最后一条为生效的默认策略。
        let indexed = Array(_profile.rules.enumerated())
        let upToFinal: [(offset: Int, element: Rule)]
        if let firstFinal = indexed.firstIndex(
            where: { $0.element.type == "FINAL" }) {
            upToFinal = Array(indexed[..<firstFinal])
        } else {
            upToFinal = indexed
        }
        let ordered = upToFinal.filter {
                isPreMatching($0.element)
            }
            + upToFinal.filter { !isPreMatching($0.element) }
        let finalEntry = indexed.last {
            $0.element.type == "FINAL"
        }
        var cacheable = true
        var hasIP = false
        var rules: [Rule] = []
        var profileIndices: [Int] = []
        rules.reserveCapacity(ordered.count)
        profileIndices.reserveCapacity(ordered.count)
        for entry in ordered {
            let rule = entry.element
            if rule.type == "FINAL" { continue }
            rules.append(rule)
            profileIndices.append(entry.offset + 1)
            if cacheable, !Self.isCacheableRule(rule) {
                cacheable = false
            }
            if !hasIP, Self.containsIPRule(rule) { hasIP = true }
        }
        preparedList = Self.buildPreparedList(
            rules: rules, profileIndices: profileIndices)
        preparedFinalRule = finalEntry?.element
        preparedFinalIndex = finalEntry.map { $0.offset + 1 }
        preparedCacheable = cacheable
        preparedHasIPRules = hasIP
    }

    /// 内存压力时释放可再生缓存（匹配结果/正则/
    /// 域名 IP/规则集预备表），顶层预备表保留
    /// （重建成本高且与规则数成正比、本身不大；
    /// 规则集预备表可达十万级，先释放它）。
    public func clearTransientCaches() {
        lock.lock(); defer { lock.unlock() }
        matchCache.removeAll()
        ruleSetPreparedCache.removeAll()
        assembledMembersCache.removeAll()
        regexCache.removeAll()
        RegexSafety.clearCache()
        _domainIPs.removeAll()
        _ipDomains.removeAll()
        _domainResolveFailures.removeAll()
        scriptResultCache.removeAll()
    }

    public private(set) var profile: Profile {
        get { lock.lock(); defer { lock.unlock() }; return _profile }
        set {
            lock.lock(); defer { lock.unlock() }
            // 切配置前排空节流中的落盘（命中计数/粘性表），
            // 无待写时 flush 为空操作。
            flushRuleHitCounts()
            flushLoadBalanceSticky()
            // 大数组容量压实：解析 append 增长的容量
            // 可达条数近 2 倍，隧道常驻不留空槽。
            var compact = newValue
            compact.rules = RemoteResources.compacted(
                compact.rules)
            _profile = compact
            _profileGeneration += 1
            preparedList = nil
            preparedFinalRule = nil
            preparedFinalIndex = nil
            ruleSetPreparedCache.removeAll()
            matchCache.removeAll()
            assembledMembersCache.removeAll()
            scriptResultCache.removeAll()
            recomputeNeedsIPResolutionLocked()
        }
    }
    /// select 组的当前选择（App 修改后同步到共享配置；Tunnel 启动时读入）。
    public var selections: [String: String] {
        get { lock.lock(); defer { lock.unlock() }; return _selections }
        set {
            lock.lock(); defer { lock.unlock() }
            _selections = newValue
            // underlying-proxy 组展开按当前选中排首位。
            Upstream.registerGroupSelections(newValue)
        }
    }
    /// 用户明确点选过的 select 组集合（见
    /// OutboundModeDecider.effectiveSelectMember）。
    public var explicitSelectionGroups: Set<String> {
        get { lock.lock(); defer { lock.unlock() }
              return _explicitSelectionGroups }
        set { lock.lock(); defer { lock.unlock() }
              _explicitSelectionGroups = newValue }
    }
    /// RULE-SET / DOMAIN-SET 展开后的子规则，key 为规则集 URL（RemoteResources 填充）。
    public var ruleSets: [String: [Rule]] {
        get { lock.lock(); defer { lock.unlock() }; return _ruleSets }
        set {
            lock.lock(); defer { lock.unlock() }
            _ruleSets = newValue
            ruleSetPreparedCache.removeAll()
            matchCache.removeAll()
            recomputeNeedsIPResolutionLocked()
        }
    }
    /// 节点延迟（毫秒），key 为节点名；url-test / fallback 据此选优（LatencyTester 填充）。
    public var latencies: [String: Int] {
        get { lock.lock(); defer { lock.unlock() }; return _latencies }
        set {
            lock.lock(); defer { lock.unlock() }
            _latencies = newValue
            for (name, value) in newValue {
                recordLatencySampleLocked(
                    name: name, ms: Double(value), at: Date(),
                    isURLTest: true, isRealConnection: false)
            }
        }
    }

    /// 节点延迟历史统计（smart 评分与诊断展示用）。
    public var latencyStats: [String: NodeLatencyStats] {
        lock.lock(); defer { lock.unlock() }
        return _latencyStats
    }

    /// 时间加权系数：样本间隔越久，旧历史权重衰减越多、
    /// 新样本权重越大（手册：time-weighted moving average）。
    /// 下限 0.35 保持高频样本下的既有 EWMA 行为，上限 0.9
    /// 避免单样本完全抹掉历史。
    static func timeWeightedAlpha(previous: Date, at: Date) -> Double {
        let elapsed = max(0, at.timeIntervalSince(previous))
        let decayed = 1 - exp(-elapsed / 180)
        return min(0.9, max(0.35, decayed))
    }

    /// 记录一个延迟样本：真实连接首字节与 URL test 结果
    /// 进入同一评分（手册语义）。成功样本清除连续失败、
    /// 大幅削减失败惩罚；平均延迟回落到阈值内时解除
    /// failed 标记（失败可恢复）。调用方已持锁。
    func recordLatencySampleLocked(name: String, ms: Double,
                                   at: Date, isURLTest: Bool,
                                   isRealConnection: Bool) {
        var stats = _latencyStats[name] ?? NodeLatencyStats()
        let sample = max(1, ms)
        if stats.samples == 0 || stats.ewmaMs <= 0 {
            stats.ewmaMs = sample
            stats.jitterMs = 0
        } else {
            let alpha = Self.timeWeightedAlpha(
                previous: stats.updatedAt, at: at)
            let deviation = abs(sample - stats.ewmaMs)
            stats.jitterMs = stats.jitterMs * (1 - alpha)
                + deviation * alpha
            stats.ewmaMs = stats.ewmaMs * (1 - alpha)
                + sample * alpha
        }
        stats.samples += 1
        if isRealConnection { stats.realSamples += 1 }
        if isURLTest { stats.lastTestedAt = at }
        stats.consecutiveFailures = 0
        stats.failurePenaltyMs =
            stats.decayedFailurePenalty(now: at) * 0.25
        stats.failurePenaltyAt = at
        if stats.ewmaMs
            <= SmartGroupPolicy.failedDelayThresholdMs {
            stats.isFailed = false
        }
        stats.lastMs = Int(sample.rounded())
        stats.updatedAt = at
        _latencyStats[name] = stats
    }

    /// 记录一次失败（真实连接无数据死亡 / URL test 失败）：
    /// 评分显著变差（失败惩罚 + 平均延迟上抬），连续失败
    /// 达阈值或平均延迟过大时标记 failed；后续成功样本
    /// 可恢复（见 recordLatencySampleLocked）。调用方已持锁。
    func recordFailureLocked(name: String, at: Date,
                             penaltyMs: Double) {
        var stats = _latencyStats[name] ?? NodeLatencyStats()
        stats.consecutiveFailures += 1
        stats.failurePenaltyMs = min(
            3000, stats.decayedFailurePenalty(now: at) + penaltyMs)
        stats.failurePenaltyAt = at
        if stats.samples > 0, stats.ewmaMs > 0 {
            stats.ewmaMs = max(stats.ewmaMs * 1.4,
                               stats.ewmaMs + 400)
        } else if stats.ewmaMs <= 0 {
            // 无历史样本的节点死亡：给一个显著差的基线，
            // 使其在评分与 retry 顺序中靠后而非被当未知优选。
            stats.ewmaMs = 1500
        }
        if stats.consecutiveFailures >= 3
            || stats.ewmaMs
                > SmartGroupPolicy.failedDelayThresholdMs {
            stats.isFailed = true
        }
        stats.updatedAt = at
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

    /// smart 直连 IP 的 ASN 查询覆盖（nil = 查 asnDatabase）。
    public var smartASNResolver: ((String) -> UInt64?)? {
        get { lock.lock(); defer { lock.unlock() }
              return _smartASNResolver }
        set { lock.lock(); defer { lock.unlock() }
              _smartASNResolver = newValue }
    }

    public var scriptEvaluator: ((RuleScriptRequest) -> Bool)? {
        get { lock.lock(); defer { lock.unlock() }; return _scriptEvaluator }
        set {
            lock.lock(); defer { lock.unlock() }
            _scriptEvaluator = newValue
            didLogMissingScriptEvaluator = false
            scriptEvaluatorGeneration += 1
            scriptResultCache.removeAll()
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

    /// 多地址同步解析器（见 _dnsResolverMulti）。
    public var dnsResolverMulti: ((String) -> [String]?)? {
        get { lock.lock(); defer { lock.unlock() }
              return _dnsResolverMulti }
        set { lock.lock(); defer { lock.unlock() }
              _dnsResolverMulti = newValue }
    }

    public init(profile: Profile) {
        self._profile = profile
        Upstream.registerNodes(profile.proxies)
        Upstream.registerGroups(profile.groups)
        Upstream.registerKeystore(profile: profile)
        for g in profile.groups where g.kind == .select {
            if let s = g.selected { _selections[g.name] = s }
        }
        // 默认选择修复：首成员 DIRECT 的组不默认全网
        // 直连（见 OutboundModeDecider），隧道与 App
        // 同一口径。显式点选经 explicitSelectionGroups
        // 后续注入时在 update/装载处再修一遍且不碰。
        _selections = OutboundModeDecider.repairedSelections(
            profile: profile, selections: _selections)
        Upstream.registerGroupSelections(_selections)
        recomputeNeedsIPResolutionLocked()
    }

    public func update(profile: Profile) {
        self.profile = profile
        Upstream.registerNodes(profile.proxies)
        Upstream.registerGroups(profile.groups)
        Upstream.registerKeystore(profile: profile)
        // 新配置（订阅缓存合并/热重载）下默认 DIRECT
        // 选择再修一遍：合并后组内才出现非 DIRECT
        // 成员时同样生效；显式点选不碰。
        lock.lock()
        _selections = OutboundModeDecider.repairedSelections(
            profile: profile, selections: _selections,
            explicitGroups: _explicitSelectionGroups)
        let repaired = _selections
        lock.unlock()
        Upstream.registerGroupSelections(repaired)
    }

    /// 原子合并一轮测速结果：成功更新、失败（tested 中无结果）删除旧值。
    /// 避免调用方「读整表→改→写回」与转发线程并发时互相覆盖。
    public func mergeLatencies(results: [String: Int], testedNames: Set<String>) {
        lock.lock(); defer { lock.unlock() }
        let now = Date()
        for name in testedNames where results[name] == nil {
            _latencies.removeValue(forKey: name)
            // TS/WG/Hy2/TUIC/MASQUE 等 UDP/overlay 协议
            // TCP 探活不适用、经代理测速也可能因 overlay
            // 无出口而失败：不记失败惩罚、不标 failed
            // （真实连接失败仍走 recordConnectionFailure）。
            if let node = _profile.proxy(named: name),
               !LatencyTester.tcpProbeApplicable(kind: node.kind) {
                _latencyStats[name]?.lastTestedAt = now
                continue
            }
            // URL test 失败与真实连接失败同评分通道：
            // 惩罚较无数据死亡轻，但连续失败同样标记 failed。
            recordFailureLocked(name: name, at: now, penaltyMs: 300)
            _latencyStats[name]?.lastTestedAt = now
        }
        _latencies.merge(results) { _, new in new }
        for (name, value) in results {
            recordLatencySampleLocked(
                name: name, ms: Double(value), at: now,
                isURLTest: true, isRealConnection: false)
        }
    }

    /// 对一个目标主机（域名或 IP 字面量）做决策，返回最终节点。
    /// - Parameter host: 目标主机名或 IP 字符串（不含端口）。
    public func decide(host: String, port: Int? = nil,
                       context: RuleMatchContext = .none) -> ProxyNode {
        // lowercased 只算一次（此前每连接 2~3 次
        // 分配同一小写串）。
        let lowered = host.lowercased()
        if let device = Ponte.sgponteDevice(host: host) {
            return resolve(policy: "DEVICE:\(device)", depth: 0,
                           targetHost: lowered,
                           context: context)
        }
        // 直达 detailed 并标记已小写：经 matchPolicy
        // 会在 detailed 内对同一串再 lowercased()
        // 分配一遍（每连接固定税）。
        let policy = matchedRuleDetailed(
            host: lowered, port: port, context: context,
            hostAlreadyLowercased: true).rule?.policy
            ?? "DIRECT"
        return resolve(policy: policy, depth: 0,
                       targetHost: lowered, context: context)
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
        matchedRuleDetailed(host: host, port: port,
                            context: context).rule
    }

    /// matchedRule + [Rule] 序号（1 起；临时规则/
    /// 合成 REJECT 为 nil）。精确决策用，免每连接
    /// 线性扫全部规则找序号。
    private func matchedRuleDetailed(
        host: String, port: Int? = nil,
        context: RuleMatchContext = .none,
        hostAlreadyLowercased: Bool = false)
        -> (rule: Rule?, profileIndex: Int?) {
        lock.lock(); defer { lock.unlock() }
        // host 尾点归一（example.com. 与 example.com 同义）。
        var h = hostAlreadyLowercased
            ? host : host.lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        dnsFailedInEvaluation = false
        // 临时规则优先于 [Rule]（Pipe/Surge CLI rule temp），
        // 到期条目求值时即失效。
        pruneTemporaryRulesLocked()
        for entry in _temporaryRules
        where matches(entry.rule, host: h, port: port,
                      context: context, hostNormalized: true) {
            return (entry.rule, nil)
        }
        if preparedList == nil { prepareRulesLocked() }
        let prepared = preparedList ?? PreparedRuleList()
        // 结果缓存（纯函数规则集 + 无临时规则时）：
        // key 只含结果真正依赖的 host/port/protocol。
        let cacheKey: MatchKey? = {
            guard preparedCacheable, _temporaryRules.isEmpty
            else { return nil }
            if preparedHasIPRules,
               !GeoIPDatabase.isIPAddress(h) {
                return nil   // IP 规则对域名触发解析，不缓存
            }
            return MatchKey(
                host: h, port: port ?? -1,
                protocolName: context.protocolName?
                    .lowercased() ?? "")
        }()
        if let cacheKey, let cached = matchCache[cacheKey] {
            return (cached.rule, cached.profileIndex)
        }
        // 保序索引扫描（见 PreparedRuleList）：
        // 命中/副作用求值集合与逐条线性扫描一致。
        let scan = scanPreparedList(
            prepared, host: h, extraHosts: [],
            stopOnDNSFailure: true) { index in
            matches(prepared.rules[index], host: h,
                    port: port, context: context,
                    normalizedValue:
                        prepared.normalizedValues[index],
                    payload: prepared.payload(at: index),
                    hostNormalized: true)
        }
        // 手册：DNS 解析失败时求值中止并报错，除非 FINAL
        // 带 dns-failed，此时用 FINAL 策略。
        if scan.dnsAborted {
            if let final = preparedFinalRule,
               final.options["dns-failed"] == "true" {
                return (final, preparedFinalIndex)
            }
            // 无 dns-failed：以 REJECT 表达 DNS 失败中止，
            // 不静默落到 FINAL/DIRECT 泄漏。
            return (Rule(type: "FINAL", value: "",
                         policy: "REJECT",
                         raw: "DNS-FAILED,REJECT"), nil)
        }
        let matched = scan.index.map { prepared.rules[$0] }
            ?? preparedFinalRule
        let matchedIndex = scan.index.map {
            prepared.profileIndices[$0]
        } ?? preparedFinalIndex
        if let cacheKey {
            if matchCache.count >= Self.matchCacheCapacity {
                // 满时清四分之一（任意键），摊销 O(1)。
                for key in Array(matchCache.keys.prefix(
                    Self.matchCacheCapacity / 4)) {
                    matchCache.removeValue(forKey: key)
                }
            }
            matchCache[cacheKey] = CachedMatch(
                rule: matched, profileIndex: matchedIndex)
        }
        return (matched, matchedIndex)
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

    /// 规则集预备表（缓存；来源优先级与
    /// ruleSetSubrules 一致，深度/环检测先行）。
    /// 调用方须持锁（matchedRuleDetailed 路径；
    /// ruleSetContains 自行加锁）。
    private func preparedRuleSet(
        named name: String, depth: Int,
        visiting: Set<String>) -> PreparedRuleList? {
        guard depth <= 8, !visiting.contains(name)
        else { return nil }
        if let cached = ruleSetPreparedCache[name] {
            return cached
        }
        guard let subs = ruleSetSubrules(
            named: name, depth: depth, visiting: visiting)
        else { return nil }
        // 预备表总量封顶（与规则集总量上限同闸）：
        // 预备表另有归一化值+域名索引常驻，逐集
        // 缓存不设总闸时多集叠加可再翻一倍。
        // 超限整表清空后只留当前集（可再生，
        // 下次用到的集按需重建），不截断单集
        // 语义、不影响已装载规则集本身。
        let preparedTotal = ruleSetPreparedCache.values
            .reduce(0) { $0 + $1.rules.count }
        if preparedTotal + subs.count
            > RemoteResources.maxTotalRuleSetRules {
            ruleSetPreparedCache.removeAll()
        }
        let list = Self.buildPreparedList(
            rules: subs, profileIndices: [])
        ruleSetPreparedCache[name] = list
        return list
    }

    func matchesRuleSet(_ rule: Rule, host rawHost: String,
                        port: Int?,
                        context: RuleMatchContext,
                        depth: Int = 0,
                        visiting: Set<String> = [],
                        hostNormalized: Bool = false) -> Bool {
        guard let list = preparedRuleSet(
            named: rule.value, depth: depth,
            visiting: visiting)
        else { return false }
        var nextVisiting = visiting
        nextVisiting.insert(rule.value)
        // host 归一一次（此前逐条子规则在 matches
        // 内重复 lowercased）。
        let host: String
        if hostNormalized {
            host = rawHost
        } else {
            var normalized = rawHost.lowercased()
            while normalized.hasSuffix(".") {
                normalized.removeLast()
            }
            host = normalized
        }
        // 整集参数传播：no-resolve / extended-matching
        // （anyExtended 预计算，免每连接全表扫描）。
        let propagateNoResolve = rule.options["no-resolve"] == "true"
        let propagateExtended =
            rule.options["extended-matching"] == "true"
            || list.anyExtended
        // 索引类域名子规则在整集 extended 时同样
        // 匹配 SNI/Host 候选（与逐条 effective
        // 规则在 matches 内的 extended 分支一致）。
        var extraHosts: [String] = []
        if propagateExtended, list.indexed {
            for raw in [context.sni, context.hostHeader] {
                guard let raw else { continue }
                var value = raw.lowercased()
                while value.hasSuffix(".") {
                    value.removeLast()
                }
                extraHosts.append(value)
            }
        }
        let scan = scanPreparedList(
            list, host: host, extraHosts: extraHosts,
            stopOnDNSFailure: false) { index in
            let sub = list.rules[index]
            var effective = sub
            if propagateNoResolve || propagateExtended {
                var options = sub.options
                if propagateNoResolve {
                    options["no-resolve"] = "true"
                }
                if propagateExtended {
                    options["extended-matching"] = "true"
                }
                effective = Rule(
                    type: sub.type, value: sub.value,
                    policy: sub.policy, raw: sub.raw,
                    options: options,
                    subrules: sub.subrules)
            }
            if effective.type == "RULE-SET"
                || effective.type == "DOMAIN-SET" {
                return matchesRuleSet(
                    effective, host: host, port: port,
                    context: context, depth: depth + 1,
                    visiting: nextVisiting,
                    hostNormalized: true)
            }
            return matches(
                effective, host: host, port: port,
                context: context,
                normalizedValue: list.normalizedValues[index],
                payload: list.payload(at: index),
                hostNormalized: true)
        }
        return scan.index != nil
    }

    /// 完整决策：节点 + 命中规则原文（供日志）。
    /// countHit=true 时计入规则命中计数（Tunnel 真实流量路径）；
    /// 规则查询/预览类调用应传 false，避免污染统计。
    public func decision(host: String, port: Int? = nil,
                         context: RuleMatchContext = .none,
                         countHit: Bool = true)
        -> (node: ProxyNode, rule: String) {
        // 热路径（DNS/UDP）只取节点+原文，不做
        // 策略链 DFS/序号扫描（precise=false）。
        let detailed = decisionCandidatesDetailed(
            host: host, port: port, context: context,
            countHit: countHit, candidates: false,
            precise: false)
        return (detailed.nodes.first ?? .direct,
                detailed.detail.rule)
    }

    /// decision 的精确版：同时产出记录时分流字段
    /// （规则序号/类型/匹配值/策略链/出站类型/
    /// always-capture），供 TrafficRecord 落盘，
    /// 详情页不再靠当前配置重构历史。求值路径与
    /// decision 完全一致（同一实现），只多做一次
    /// 有界的策略链 DFS（深度 ≤8、展开 ≤256 组）。
    public func decisionDetailed(
        host: String, port: Int? = nil,
        context: RuleMatchContext = .none,
        countHit: Bool = true)
        -> (node: ProxyNode, detail: DecisionDetail) {
        let result = decisionCandidatesDetailed(
            host: host, port: port, context: context,
            countHit: countHit, candidates: false,
            precise: true)
        return (result.nodes.first ?? .direct, result.detail)
    }

    /// 与 decision 同一求值路径，但返回有序 retry 候选：
    /// smart 组返回选中 + preferred 其余 + 健康 +
    /// failed；url-test 按延迟升序（tolerance 保持的
    /// 上次选中在首）、fallback 存活成员按声明序、
    /// load-balance 本次轮询/粘性选中在首、其余按
    /// 轮询序；select 组穿透到选中成员的候选。
    /// 数据路径建连失败依次换下一个（见
    /// Upstream.connect(candidates:)）；其它策略返回单
    /// 元素，与 decision 的节点一致。调用消费一次组
    /// 选择，不要与 decision 重复调用同一连接。
    /// 候选上限 8：组再大也不让单连接串行试遍全部成员。
    public func decisionCandidates(
        host: String, port: Int? = nil,
        context: RuleMatchContext = .none,
        countHit: Bool = true)
        -> (nodes: [ProxyNode], rule: String) {
        let detailed = decisionCandidatesDetailed(
            host: host, port: port, context: context,
            countHit: countHit, candidates: true,
            precise: false)
        return (detailed.nodes, detailed.detail.rule)
    }

    /// decisionCandidates 的精确版（见 decisionDetailed）。
    /// 策略链以首选候选为尾；retry 换节点后记录时
    /// 经 DecisionDetail.makeRecord 把链尾校正为
    /// 实际出站名。
    public func decisionCandidatesDetailed(
        host: String, port: Int? = nil,
        context: RuleMatchContext = .none,
        countHit: Bool = true)
        -> (nodes: [ProxyNode], detail: DecisionDetail) {
        decisionCandidatesDetailed(
            host: host, port: port, context: context,
            countHit: countHit, candidates: true,
            precise: true)
    }

    private func decisionCandidatesDetailed(
        host: String, port: Int?,
        context: RuleMatchContext,
        countHit: Bool, candidates: Bool,
        precise: Bool)
        -> (nodes: [ProxyNode], detail: DecisionDetail) {
        lock.lock(); defer { lock.unlock() }
        func finish(nodes: [ProxyNode], raw: String,
                    type: String, value: String?,
                    policy: String?, rule: Rule?,
                    ruleIndex: Int? = nil,
                    viaTemporary: Bool = false)
            -> (nodes: [ProxyNode], detail: DecisionDetail) {
            let node = nodes.first ?? .direct
            // 序号由 matchedRuleDetailed 随命中一并
            // 给出（预备表构建时记下），不再每连接
            // 线性扫全部规则比对 raw/type/policy。
            let index: Int? = (precise && !viaTemporary)
                ? ruleIndex : nil
            let chain = precise
                ? policyChainLocked(from: policy,
                                    to: node.name)
                : [policy, node.name].compactMap { $0 }
            return (nodes, DecisionDetail(
                rule: raw, ruleIndex: index,
                ruleTotal: _profile.rules.count,
                ruleType: type, ruleValue: value,
                rulePolicy: policy, policyChain: chain,
                outboundKind: node.kind.rawValue,
                alwaysCapture: rule.map {
                    ProxyNode.isTruthyOption(
                        $0.options["always-capture"])
                } ?? false,
                viaTemporaryRule: viaTemporary,
                dnsResult: dnsResultSummaryLocked(
                    host: host)))
        }
        func resolveNodes(policy: String) -> [ProxyNode] {
            if candidates {
                return resolveCandidates(
                    policy: policy,
                    targetHost: host.lowercased(),
                    context: context)
            }
            return [resolve(policy: policy, depth: 0,
                            targetHost: host.lowercased(),
                            context: context)]
        }
        // [SSID Setting] suspend=true：命中网络整体直连
        // （家用 Wi-Fi 暂停代理）。SSID 取不到时不生效。
        if !_profile.ssidSettings.isEmpty,
           _profile.isSuspended(ssid: context.ssid,
                                bssid: context.bssid,
                                networkType: context.networkType) {
            return finish(nodes: [.direct],
                          raw: "SSID-SETTING-SUSPEND",
                          type: "SSID-SETTING", value: nil,
                          policy: "DIRECT", rule: nil)
        }
        // Ponte <name>.sgponte（手册）：设备主机名隐式
        // 经该设备寻址，不走规则/outbound 模式（直连
        // 模式下该名也无从解析）；拨号目标由 Rust
        // MagicDNS 剥后缀解析 peer 地址。
        if let device = Ponte.sgponteDevice(host: host) {
            let policy = "DEVICE:\(device)"
            return finish(
                nodes: [resolve(policy: policy, depth: 0,
                                targetHost: host.lowercased(),
                                context: context)],
                raw: "PONTE-SGPONTE", type: "PONTE",
                value: device, policy: policy, rule: nil)
        }
        if _outboundMode == "direct" {
            return finish(nodes: [.direct],
                          raw: "OUTBOUND-DIRECT",
                          type: "OUTBOUND", value: nil,
                          policy: "DIRECT", rule: nil)
        }
        if _outboundMode == "global-proxy" {
            // Pipe Global：本地目的地（私网/回环/链路本地/CGNAT/
            // 组播/.local/单标签名）仍直连。
            if Self.isLocalDestination(host) {
                return finish(
                    nodes: [.direct],
                    raw: "OUTBOUND-GLOBAL-LOCAL-DIRECT",
                    type: "OUTBOUND", value: nil,
                    policy: "DIRECT", rule: nil)
            }
            // 与 App 预计出口同一口径：跳过解析为
            // DIRECT/REJECT 的组（有备选时），不再
            // 全局代理却全网直连（见 OutboundModeDecider）。
            let policy = OutboundModeDecider.globalPolicy(
                profile: _profile, selections: _selections,
                explicitGroups: _explicitSelectionGroups,
                explicitPolicy: _globalPolicy)
            return finish(
                nodes: resolveNodes(policy: policy),
                raw: "OUTBOUND-GLOBAL-PROXY",
                type: "OUTBOUND", value: nil,
                policy: policy, rule: nil)
        }
        let matched = matchedRuleDetailed(
            host: host, port: port, context: context)
        let rule = matched.rule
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
        let viaTemporary = rule.map { matched in
            _temporaryRules.contains {
                $0.rule.raw == matched.raw
                    && $0.rule.type == matched.type
            }
        } ?? false
        return finish(
            nodes: resolveNodes(
                policy: rule?.policy ?? "DIRECT"),
            raw: rule?.raw ?? "FINAL,DIRECT",
            type: rule?.type ?? "FINAL",
            value: (rule?.value.isEmpty == false)
                ? rule?.value : nil,
            policy: rule?.policy ?? "DIRECT",
            rule: rule, ruleIndex: matched.profileIndex,
            viaTemporary: viaTemporary)
    }

    /// 记录时策略链：沿当时组嵌套 DFS 找
    /// policy → … → outbound 的通路（select 组当前
    /// 选择优先试；深度 ≤8 与 resolve 同口径，展开
    /// 组数封顶 256 防大配置每连接爆炸）。找不到
    /// 通路（组外选优/派生名等）回退 [policy, outbound]
    /// 去重。调用方持锁。
    private func policyChainLocked(from policy: String?,
                                   to outbound: String)
        -> [String] {
        guard let policy, !policy.isEmpty else {
            return [outbound]
        }
        if policy == outbound { return [outbound] }
        var expansions = 0
        func search(_ name: String, depth: Int,
                    visited: Set<String>) -> [String]? {
            if name == outbound { return [name] }
            guard depth < 8, !visited.contains(name),
                  expansions < 256,
                  let group = _profile.group(named: name)
            else { return nil }
            expansions += 1
            var members = assembledMembers(of: group)
            if group.kind == .select {
                let chosen: String? = OutboundModeDecider
                    .effectiveSelectMember(
                        group: group, profile: _profile,
                        selections: _selections,
                        explicitGroups:
                            _explicitSelectionGroups)
                if let chosen,
                   let index = members.firstIndex(
                       of: chosen) {
                    members.remove(at: index)
                    members.insert(chosen, at: 0)
                }
            }
            var next = visited
            next.insert(name)
            for member in members {
                if let rest = search(member,
                                     depth: depth + 1,
                                     visited: next) {
                    return [name] + rest
                }
            }
            return nil
        }
        if let path = search(policy, depth: 0,
                             visited: []) {
            return path
        }
        return [policy, outbound]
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

    /// normalizedValue/payload/hostNormalized 为
    /// 预备表快路径：调用方已归一/预解析时免逐条
    /// lowercased 与值解析分配；缺省保持原行为
    /// （子规则/临时规则/程序化规则）。payload
    /// 只替代纯解析，DNS 触发等副作用顺序不变。
    func matches(_ rule: Rule, host rawHost: String,
                 port: Int? = nil,
                 context: RuleMatchContext = .none,
                 normalizedValue: String? = nil,
                 payload: PreparedPayload? = nil,
                 hostNormalized: Bool = false) -> Bool {
        // host 尾点归一；DOMAIN-SUFFIX 值前导点归一
        // （解析层已归一，此处兜底程序化构造的规则）。
        let host: String
        if hostNormalized {
            host = rawHost
        } else {
            var normalized = rawHost.lowercased()
            while normalized.hasSuffix(".") {
                normalized.removeLast()
            }
            host = normalized
        }
        let v = normalizedValue
            ?? Self.normalizedRuleValue(rule)
        switch rule.type {
        case "AND":
            return !rule.subrules.isEmpty && rule.subrules.allSatisfy {
                matches($0, host: host, port: port,
                        context: context, hostNormalized: true)
            }
        case "OR":
            return rule.subrules.contains {
                matches($0, host: host, port: port,
                        context: context, hostNormalized: true)
            }
        case "NOT":
            guard rule.subrules.count == 1 else { return false }
            return !matches(rule.subrules[0], host: host, port: port,
                            context: context,
                            hostNormalized: true)
        case "RULE-SET", "DOMAIN-SET":
            return matchesRuleSet(rule, host: host, port: port,
                                  context: context,
                                  hostNormalized: true)
        case "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD",
             "DOMAIN-WILDCARD", "DOMAIN-REGEX":
            func matchCandidate(_ candidate: String) -> Bool {
                switch rule.type {
                case "DOMAIN": return candidate == v
                case "DOMAIN-SUFFIX":
                    // 预备表带 "."+v 载荷时免拼接与
                    // count/index 的 O(n) 字素扫描；
                    // 缺省后缀相等且前一字符为点
                    // （或整串相等）。
                    if case .upper(let dotted) = payload {
                        return candidate == v
                            || candidate.hasSuffix(dotted)
                    }
                    guard candidate.hasSuffix(v) else {
                        return false
                    }
                    if candidate.count == v.count { return true }
                    let dotIndex = candidate.index(
                        candidate.endIndex,
                        offsetBy: -(v.count + 1))
                    return candidate[dotIndex] == "."
                case "DOMAIN-KEYWORD": return candidate.contains(v)
                case "DOMAIN-WILDCARD":
                    // 预备表带预编译 token（pattern 已
                    // 小写；candidate 已归一小写）。
                    if case .wildcard(let tokens) = payload {
                        return Self.wildcardTokensMatch(
                            tokens, host: candidate)
                    }
                    if case .invalid = payload { return false }
                    return Self.domainWildcardMatch(
                        pattern: rule.value, host: candidate)
                default:
                    guard let regex = compiledRegex(rule.value)
                    else { return false }
                    return RegexSafety.matches(regex, in: candidate)
                        != nil
                }
            }
            if matchCandidate(host) { return true }
            // extended-matching：同时匹配 TLS SNI 与 HTTP Host。
            guard rule.options["extended-matching"] == "true"
            else { return false }
            func normalized(_ raw: String) -> String {
                var value = raw.lowercased()
                while value.hasSuffix(".") { value.removeLast() }
                return value
            }
            if let sni = context.sni,
               matchCandidate(normalized(sni)) {
                return true
            }
            if let hh = context.hostHeader,
               matchCandidate(normalized(hh)) {
                return true
            }
            return false
        case "HOSTNAME-TYPE":
            // 手册：关键字大小写敏感（IPv4/IPv6 须精确写法），
            // 未识别关键字使规则失效；DOMAIN 指含点的域名，
            // SIMPLE 指无点简单主机名，二者不重叠。
            switch rule.value {
            case "DOMAIN":
                return host.contains(".") && !isIPLiteral(host)
            case "IPv4": return Self.ipv4(host) != nil
            case "IPv6": return host.contains(":")
                && isIPLiteral(host)
            case "SIMPLE":
                return !host.contains(".") && !host.contains(":")
                    && !isIPLiteral(host)
            default: return false
            }
        case "CELLULAR-CARRIER":
            // 手册：值是 MCC+MNC 数字串精确匹配，且仅在
            // 非 Wi-Fi 时命中。
            guard context.networkType?.uppercased() != "WIFI",
                  let carrier = context.cellularCarrier
            else { return false }
            return carrier == rule.value
        case "CELLULAR-RADIO":
            // 手册：值大小写敏感（LTE/NR/NRNSA/Edge 等），
            // 仅在非 Wi-Fi 时命中。
            guard context.networkType?.uppercased() != "WIFI",
                  let radio = context.cellularRadio else { return false }
            return radio == rule.value
        case "IP-CIDR":
            // 双栈域名任一 A 地址命中即命中。先取
            // 地址（DNS 触发副作用顺序不变），再用
            // 预解析网段整数比较（免逐条 split/parse）。
            let ips = resolvedIPs(for: host, rule: rule,
                                  hostLowercased: true)
            if case .cidr4(let base, let mask) = payload {
                return ips.contains {
                    Self.ipv4($0).map {
                        ($0 & mask) == (base & mask)
                    } ?? false
                }
            }
            if case .invalid = payload { return false }
            return ips.contains {
                Self.ipv4($0).map {
                    Self.cidrContains(network: v, ip: $0)
                } ?? false
            }
        case "IP-CIDR6":
            let ips = resolvedIPs(for: host, rule: rule,
                                  hostLowercased: true)
            if case .cidr6(let base, let bits) = payload {
                return ips.contains {
                    Self.ipv6Bytes($0).map {
                        Self.ipv6PrefixContains(
                            base: base, bits: bits, ip: $0)
                    } ?? false
                }
            }
            if case .invalid = payload { return false }
            return ips.contains {
                Self.ipv6CIDRContains(network: v, host: $0)
            }
        case "SUBNET":
            // SUBNET,SSID:MyHome,DIRECT / SUBNET,TYPE:WIFI,DIRECT
            let snapshot = NetworkSnapshot(
                ssid: context.ssid, bssid: context.bssid,
                networkType: context.networkType,
                cellularCarrier: context.cellularCarrier,
                primaryRouter: context.router)
            return Self.subnetExpressionMatches(rule.value,
                                                snapshot: snapshot)
        case "FINAL": return true
        case "GEOIP":
            // IP 字面量或已解析域名（DNS 缓存）查库；no-resolve 时
            // 域名不命中。GEOIP,UNKNOWN：无库或查不到时命中。
            // 手册：未解析域名不是 UNKNOWN（no-resolve/
            // 解析失败时不命中），只有查库无结果才命中。
            let ips = resolvedIPs(for: host, rule: rule,
                                  hostLowercased: true)
            guard !ips.isEmpty else { return false }
            // 大写值预解析（预备表）；缺省逐条算。
            let wantedUpper: String
            if case .upper(let upper) = payload {
                wantedUpper = upper
            } else {
                wantedUpper = rule.value.uppercased()
            }
            guard let geoIP = _geoIP else {
                if wantedUpper == "UNKNOWN" { return true }
                if !didLogMissingGeoIP {
                    didLogMissingGeoIP = true
                    OrbitLog.warn(.rule, "GEOIP 规则无可用数据库"
                          + "（内置库未打包或 geoip-db-url=none），GEOIP 不命中")
                }
                return false
            }
            // 双栈域名任一地址的国家命中即命中；
            // 全部地址查不到才算 UNKNOWN。
            let codes = ips.compactMap {
                geoIP.countryCode(forIP: $0) }
            guard !codes.isEmpty else {
                return wantedUpper == "UNKNOWN"
            }
            if wantedUpper == "REGION" {
                // Pipe GEOIP,REGION：与当前网络所在国家相同。
                guard let region = context.regionCode
                    ?? _profile.generalValue("direct-region")
                else { return false }
                return codes.contains {
                    $0.caseInsensitiveCompare(region)
                        == .orderedSame }
            }
            return codes.contains {
                $0.caseInsensitiveCompare(rule.value)
                    == .orderedSame }
        case "IP-ASN":
            // 手册：未解析域名不是 UNKNOWN（no-resolve/
            // 解析失败时不命中），只有查库无结果才命中。
            let ips = resolvedIPs(for: host, rule: rule,
                                  hostLowercased: true)
            guard !ips.isEmpty else { return false }
            guard let asnDatabase = _asnDatabase else {
                if rule.value.uppercased() == "UNKNOWN" { return true }
                if !didLogMissingASN {
                    didLogMissingASN = true
                    OrbitLog.warn(.rule, "IP-ASN 规则无可用数据库"
                          + "（内置库未打包或 asn-db-url=none），IP-ASN 不命中")
                }
                return false
            }
            let infos = ips.compactMap {
                asnDatabase.asnInfo(forIP: $0) }
            guard !infos.isEmpty else {
                return rule.value.uppercased() == "UNKNOWN"
            }
            // ASN 号码预解析（预备表）；缺省逐条算。
            let wantedNumber: UInt64?
            if case .asn(let number) = payload {
                wantedNumber = number
            } else {
                var wanted = rule.value.uppercased()
                if wanted.hasPrefix("AS") {
                    wanted = String(wanted.dropFirst(2))
                }
                wantedNumber = UInt64(wanted)
            }
            return infos.contains {
                wantedNumber == $0.number }
        case "DEST-PORT":
            guard let port else { return false }
            if case .port(let expression) = payload {
                return expression.matches(port: port)
            }
            return Self.portExpressionMatches(rule.value, port: port)
        case "SRC-PORT":
            guard let sourcePort = context.sourcePort else { return false }
            if case .port(let expression) = payload {
                return expression.matches(port: sourcePort)
            }
            return Self.portExpressionMatches(rule.value, port: sourcePort)
        case "IN-PORT":
            guard let inboundPort = context.inboundPort else { return false }
            if case .port(let expression) = payload {
                return expression.matches(port: inboundPort)
            }
            return Self.portExpressionMatches(rule.value, port: inboundPort)
        case "SRC-IP":
            guard let sourceIP = context.sourceIP else { return false }
            return Self.ipOrCIDRContains(network: rule.value, ip: sourceIP)
        case "PROTOCOL":
            guard let protocolName = context.protocolName else { return false }
            // 手册伞形匹配：PROTOCOL,TCP 同时命中 HTTP/HTTPS/
            // MTProto/DOH/DOT/SOCKS5（均为 TCP 传输）；
            // PROTOCOL,UDP 同时命中 QUIC/STUN/DNS/DOQ/DOH3
            // （均为 UDP 传输；DNSService 以 protocolName=DNS
            // 决策，漏掉 DNS 会让 PROTOCOL,UDP 规则对 DNS
            // 查询失效）。其余值精确匹配（大小写不敏感，
            // 手册要求大写，宽容不改变命中集合）。
            let actual = protocolName.uppercased()
            let wanted: String
            if case .upper(let upper) = payload {
                wanted = upper
            } else {
                wanted = rule.value.uppercased()
            }
            if actual == wanted { return true }
            switch wanted {
            case "TCP":
                return ["HTTP", "HTTPS", "MTPROTO", "DOH",
                        "DOT", "SOCKS5"].contains(actual)
            case "UDP":
                return ["QUIC", "STUN", "DNS", "DOQ",
                        "DOH3"].contains(actual)
            default:
                return false
            }
        case "SCRIPT":
            if rule.options["requires-resolve"] == "true" {
                _ = resolvedIP(for: host, rule: rule,
                               hostLowercased: true)
            }
            guard let evaluator = _scriptEvaluator else {
                if !didLogMissingScriptEvaluator {
                    didLogMissingScriptEvaluator = true
                    OrbitLog.warn(.script, "SCRIPT 规则 \(rule.value) 无脚本求值器"
                          + "（脚本未预取或类型非 rule），不命中")
                }
                return false
            }
            let request = RuleScriptRequest(
                scriptName: rule.value, host: host, port: port,
                context: context)
            let cacheKey = ScriptCacheKey(request)
            if let cached = scriptResultCache[cacheKey],
               Date().timeIntervalSince(cached.at)
                   < Self.scriptCacheTTL {
                return cached.matched
            }
            // JS 求值在锁外同步等（上限由脚本引擎 timeout
            // 封顶，约 6 秒）：此前在引擎锁内等，全部并发
            // 决策被一条慢脚本阻塞，脚本回调引擎 API 还会
            // 互等至超时。快照 evaluator/request 后整层
            // 解锁，回锁写缓存；解锁期间配置/求值器若已
            // 更换，旧结果不入缓存（仍按本次求值返回，
            // 与求值开始时语义一致）。
            let generation = _profileGeneration
            let evaluatorGeneration = scriptEvaluatorGeneration
            let matched = withEngineLockReleased {
                evaluator(request)
            }
            if generation == _profileGeneration,
               evaluatorGeneration == scriptEvaluatorGeneration {
                if scriptResultCache.count
                    >= Self.scriptCacheCapacity {
                    let now = Date()
                    scriptResultCache = scriptResultCache.filter {
                        now.timeIntervalSince($0.value.at)
                            < Self.scriptCacheTTL
                    }
                    if scriptResultCache.count
                        >= Self.scriptCacheCapacity {
                        for key in Array(
                            scriptResultCache.keys.prefix(
                                Self.scriptCacheCapacity / 4)) {
                            scriptResultCache.removeValue(forKey: key)
                        }
                    }
                }
                scriptResultCache[cacheKey] = (matched, Date())
            }
            return matched
        case "USER-AGENT":
            // 手册：* / ? 通配、大小写敏感、全串匹配
            // （如 *MicroMessenger*）。无 UA 上下文不命中。
            guard let ua = context.userAgent, !ua.isEmpty else { return false }
            return Self.wildcardMatch(pattern: rule.value, value: ua,
                                      caseSensitive: true)
        case "URL-REGEX":
            // 完整 URL 上正则搜索（大小写敏感）；仅 HTTP
            // 引擎可见的请求有 URL。extended-matching 时
            // 另测 host 替换为 SNI / Host 头的 URL 变体。
            guard let url = context.url, !url.isEmpty,
                  let regex = compiledRegex(rule.value) else { return false }
            if RegexSafety.matches(regex, in: url) != nil {
                return true
            }
            guard rule.options["extended-matching"] == "true"
            else { return false }
            for replacement in [context.sni, context.hostHeader]
                .compactMap({ $0 }) {
                if let variant = Self.urlByReplacingHost(
                    url, with: replacement),
                   RegexSafety.matches(regex, in: variant) != nil {
                    return true
                }
            }
            return false
        case "DEVICE-NAME":
            // 手册：* / ? 通配、大小写敏感。上下文无设备名
            // （iOS 本机流量）时不命中，不假装。
            guard let device = context.deviceName,
                  !device.isEmpty else { return false }
            return Self.wildcardMatch(pattern: rule.value,
                                      value: device,
                                      caseSensitive: true)
        case "MAC-ADDRESS":
            guard let mac = context.macAddress,
                  !mac.isEmpty else { return false }
            let normalized = Self.normalizeBSSID(mac)
            return !normalized.isEmpty
                && normalized == Self.normalizeBSSID(rule.value)
        case "PROCESS-NAME":
            // iOS 无公开 API 取得进程名，永不命中；
            // 配置校验会明确警告，不假装实现。
            return false
        default:
            return false
        }
    }

    /// 端口表达式解析：单端口、范围 8000-9000、
    /// > < >= <= 比较（与 portExpressionMatches
    /// 原逐条解析同口径，预备表构建时算一次）。
    static func parsePortExpression(
        _ expression: String) -> PortExpression {
        let text = expression.trimmingCharacters(in: .whitespaces)
        for prefix in [">=", "<=", ">", "<"] {
            if text.hasPrefix(prefix) {
                guard let value = Int(text.dropFirst(prefix.count)),
                      (0...65535).contains(value)
                else { return .invalid }
                switch prefix {
                case ">=": return .greaterEqual(value)
                case "<=": return .lessEqual(value)
                case ">": return .greater(value)
                default: return .less(value)
                }
            }
        }
        let seg = text.split(separator: "-")
        if seg.count == 1, let p = Int(seg[0]) {
            return (0...65535).contains(p)
                ? .single(p) : .invalid
        }
        if seg.count == 2, let lo = Int(seg[0]),
           let hi = Int(seg[1]) {
            return .range(min(lo, hi), max(lo, hi))
        }
        return .invalid
    }

    /// 端口表达式：单端口、范围 8000-9000、> < >= <= 比较。
    public static func portExpressionMatches(_ expression: String,
                                             port: Int) -> Bool {
        parsePortExpression(expression).matches(port: port)
    }

    /// BSSID 规范化：去分隔符（: - .）转大写，使
    /// aa:bb:cc:dd:ee:ff 与 AA-BB-CC-DD-EE-FF 等价。
    public static func normalizeBSSID(_ bssid: String) -> String {
        bssid.uppercased().filter { $0.isHexDigit }
    }

    /// SUBNET 规则 / subnet 组 / [SSID Setting] 的网络
    /// 条件表达式（手册 subnet expressions）：SSID/BSSID
    /// 通配、ROUTER 网关 IP、TYPE、MCCMNC、裸值 legacy。
    /// 快照对应字段未取得（nil）时不命中——优雅降级。
    public static func subnetExpressionMatches(
        _ expression: String, snapshot: NetworkSnapshot) -> Bool {
        let text = expression.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return false }
        // 前缀识别：仅已知前缀按条件解析；裸值（旧写法，
        // 可含冒号如 BSSID 原文）走 legacy 分支。
        let knownPrefixes = ["SSID", "BSSID", "ROUTER", "TYPE",
                             "MCCMNC"]
        var kind: String?
        var value = text
        if let colon = text.firstIndex(of: ":") {
            let head = text[..<colon].uppercased()
            if knownPrefixes.contains(head) {
                kind = head
                value = String(text[text.index(after: colon)...])
                    .trimmingCharacters(in: .whitespaces)
            }
        }
        guard !value.isEmpty else { return false }
        switch kind {
        case "SSID":
            // 手册：* / ? 通配、大小写敏感。
            guard let ssid = snapshot.ssid else { return false }
            return wildcardMatch(pattern: value, value: ssid,
                                 caseSensitive: true)
        case "BSSID":
            // 手册：通配、大小写不敏感。含通配时按原文
            // （冒号保留）匹配；无通配时规范化比较，
            // 使 aa-bb 与 aa:bb 等价。
            guard let bssid = snapshot.bssid else { return false }
            if value.contains("*") || value.contains("?") {
                return wildcardMatch(pattern: value, value: bssid)
            }
            let normalized = normalizeBSSID(bssid)
            return !normalized.isEmpty
                && normalized == normalizeBSSID(value)
        case "ROUTER":
            guard let router = snapshot.primaryRouter
            else { return false }
            return ipOrCIDRContains(network: value, ip: router)
                && !value.contains("/")
        case "TYPE":
            guard let networkType = snapshot.networkType else {
                return false
            }
            let wanted = value.uppercased() == "WI-FI"
                ? "WIFI" : value.uppercased()
            return networkType.uppercased() == wanted
        case "MCCMNC":
            // 手册：仅非 Wi-Fi 时命中。
            guard snapshot.networkType?.uppercased() != "WIFI",
                  let carrier = snapshot.cellularCarrier
            else { return false }
            return carrier == value
        default:
            // 裸值 legacy：含通配按 SSID 通配（大小写敏感）；
            // 否则 SSID 精确 / BSSID 不敏感 / 路由器 IP 精确。
            if text.contains("*") || text.contains("?") {
                guard let ssid = snapshot.ssid else { return false }
                return wildcardMatch(pattern: text, value: ssid,
                                     caseSensitive: true)
            }
            if let ssid = snapshot.ssid, ssid == text {
                return true
            }
            if let bssid = snapshot.bssid,
               !normalizeBSSID(bssid).isEmpty,
               normalizeBSSID(bssid) == normalizeBSSID(text) {
                return true
            }
            if let router = snapshot.primaryRouter,
               ipOrCIDRContains(network: text, ip: router),
               !text.contains("/") {
                return true
            }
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

    /// DOMAIN-WILDCARD 预编译 token（pattern 已
    /// 小写切分，预备表构建时算一次，免每连接
    /// lowercased + 切分 + 字符类集合重建）。
    enum WildcardToken {
        case star
        case any
        case literal(Character)
        case charClass(Set<Character>, negated: Bool)
    }

    /// pattern 切 token；超长返回 nil（永不命中，
    /// 与 domainWildcardMatch 长度上限同口径）。
    static func compileWildcardTokens(
        pattern: String) -> [WildcardToken]? {
        guard pattern.count <= 512 else { return nil }
        let p = Array(pattern.lowercased())
        var tokens: [WildcardToken] = []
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
        return tokens
    }

    /// token 序列匹配已小写 host（动态规划，无
    /// 回溯爆炸；host 长度上限与原实现一致）。
    static func wildcardTokensMatch(
        _ tokens: [WildcardToken], host: String) -> Bool {
        guard host.count <= 1024 else { return false }
        let h = Array(host)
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

    /// DOMAIN-WILDCARD：* 任意串（含点）、? 单字符、
    /// [abc] / [!abc] / [a-z] 字符类，大小写不敏感、全串锚定。
    public static func domainWildcardMatch(pattern: String,
                                           host: String) -> Bool {
        guard host.count <= 1024,
              let tokens = compileWildcardTokens(
                pattern: pattern) else { return false }
        return wildcardTokensMatch(
            tokens, host: host.lowercased())
    }

    /// 把策略名解析成具体节点：策略组递归展开（防环，深度上限 8）。
    /// url-test：延迟最低；fallback：第一个探活成功；
    /// load-balance：在可用成员（有延迟数据者优先）间轮询，
    /// persistent=true 时同目标主机固定同一成员；
    /// smart：真实连接/URL test 同评分，preferred 集内
    /// 平滑加权 + per-site 亲和（retry 顺序见
    /// resolveCandidates）；
    /// subnet：按 SSID/BSSID/TYPE 条件/default 选成员。
    public func resolve(policy: String, depth: Int,
                        targetHost: String? = nil,
                        context: RuleMatchContext = .none) -> ProxyNode {
        lock.lock(); defer { lock.unlock() }
        // 组环引用：手册语义为该组临时按 REJECT 处理（FAILED）。
        guard depth < 8 else { return .reject }
        if policy.uppercased() == "CELLULAR" { return .cellular }
        // Ponte DEVICE:<name>（手册）：经 Tailscale 承载
        // 派生节点转发（Core/Ponte.swift）；未启用/无
        // 承载 tailscale 节点时 REJECT，不静默直连泄漏
        // 到本机局域网同网段。
        if let device = Ponte.deviceName(policy: policy) {
            return Ponte.derivedNode(device: device,
                                     profile: _profile)
                ?? .reject
        }
        if let variant = RejectVariant(policyName: policy),
           policy.uppercased() != "REJECT" {
            return variant.node()
        }
        if let node = _profile.proxy(named: policy) { return node }
        guard let rawGroup = _profile.group(named: policy) else {
            // 未知策略：REJECT 而非 DIRECT，不静默直连泄漏
            // （配置校验期已报错，运行时兜底拒绝）。
            return .reject
        }
        // 临时覆盖（自动组）：覆盖成员直接生效。
        if rawGroup.kind != .select,
           let override = _groupOverrides[rawGroup.name] {
            return resolve(policy: override, depth: depth + 1,
                           targetHost: targetHost, context: context)
        }
        let members = assembledMembers(of: rawGroup)
        // 空组（尤其自动组 include 后仍无成员）：REJECT，
        // 不回退 DIRECT 静默直连泄漏。显式含 DIRECT 成员
        // 的组 members 非空，不受影响。
        if members.isEmpty {
            return .reject
        }
        let group = preparedGroupLocked(rawGroup, members: members)
        // 组级 underlying-proxy：成员节点派生为
        // "Name (via Relay)" 并注入链式参数（手册）。
        if let via = rawGroup.options["underlying-proxy"],
           rawGroup.kind != .subnet {
            let base = resolveGroup(group, depth: depth,
                                    targetHost: targetHost,
                                    context: context)
            return applyingUnderlyingProxy(base, via: via)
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

    /// 装配后成员 + 自动组回避过滤，组装可解析的组副本。
    /// resolve 与 smart 候选 API 共用，保证口径一致。
    /// 调用方已持锁。
    func preparedGroupLocked(_ rawGroup: ProxyGroup,
                             members: [String]) -> ProxyGroup {
        var kept = members
        // 自动组回避：有其它可用成员时避开被标记策略。
        if [.urlTest, .fallback, .loadBalance, .smart]
            .contains(rawGroup.kind), !_avoidedPolicies.isEmpty {
            let filtered = members.filter {
                !_avoidedPolicies.contains($0)
            }
            if !filtered.isEmpty { kept = filtered }
        }
        return ProxyGroup(
            name: rawGroup.name, kind: rawGroup.kind,
            members: kept, selected: rawGroup.selected,
            testURL: rawGroup.testURL, interval: rawGroup.interval,
            policyPath: rawGroup.policyPath,
            timeout: rawGroup.timeout, tolerance: rawGroup.tolerance,
            updateInterval: rawGroup.updateInterval,
            options: rawGroup.options,
            conditions: rawGroup.conditions,
            conditionOrder: rawGroup.conditionOrder)
    }

    /// 组级 underlying-proxy 派生（手册）：节点改名为
    /// "Name (via Relay)" 并注入链式参数；DIRECT/REJECT
    /// 不派生。resolve 与候选 API 共用。
    func applyingUnderlyingProxy(_ node: ProxyNode,
                                 via: String?) -> ProxyNode {
        guard let via, node.kind != .direct,
              node.kind != .reject else { return node }
        var options = node.options
        options["underlying-proxy"] = via
        return ProxyNode(
            name: "\(node.name) (via \(via))", kind: node.kind,
            host: node.host, port: node.port,
            username: node.username, password: node.password,
            options: options)
    }

    /// 成员装配（手册 Policy Including 顺序）：显式成员 ->
    /// include-other-group -> include-all-proxies -> policy-path
    /// （policy-path 节点已由 RemoteResources 合并进 members，
    /// 此处去重保序）。policy-regex-filter 只作用于纳入成员，
    /// 不作用于显式成员；exclude-filter 反向过滤。
    /// policy-priority 手册格式为 regex:factor 乘数（smart
    /// 评分时应用，不在此排序）；无 factor 的旧式纯正则
    /// 列表保留按序优先排序的兼容行为。
    /// DNS 规则 RULE-SET 条件：域名是否属于命名规则集。
    public func ruleSetContains(set: String, host: String) -> Bool {
        // 持锁走预备表（此前无锁逐条 matches，
        // 与决策线程并发读写引擎状态且大集线性扫）。
        // 无整集参数传播、嵌套集走 matches 原路径，
        // 与原逐条求值语义一致。
        lock.lock(); defer { lock.unlock() }
        guard let list = preparedRuleSet(
            named: set, depth: 0, visiting: []) else {
            return false
        }
        var h = host.lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        let scan = scanPreparedList(
            list, host: h, extraHosts: [],
            stopOnDNSFailure: false) { index in
            matches(list.rules[index], host: h, port: nil,
                    context: .none,
                    normalizedValue:
                        list.normalizedValues[index],
                    payload: list.payload(at: index),
                    hostNormalized: true)
        }
        return scan.index != nil
    }

    func assembledMembers(of group: ProxyGroup) -> [String] {
        // 调用方多已持锁（递归锁可重入）；缓存以
        // 组名为键，Profile 世代内装配结果不变。
        lock.lock(); defer { lock.unlock() }
        if let cached = assembledMembersCache[group.name] {
            return cached
        }
        let members = Self.assembledMembers(
            of: group, profile: _profile) {
            self.compiledRegex($0)
        }
        assembledMembersCache[group.name] = members
        return members
    }

    /// 成员装配静态版（LatencyTester 测速展开复用同一口径：
    /// include-all-proxies / include-other-group /
    /// policy-regex-filter 与选路一致，不另写一套）。
    public static func assembledMembers(
        of group: ProxyGroup, profile: Profile) -> [String] {
        assembledMembers(of: group, profile: profile) {
            RegexSafety.compile($0)
        }
    }

    private static func assembledMembers(
        of group: ProxyGroup, profile: Profile,
        regexProvider: (String) -> NSRegularExpression?,
        visiting: Set<String> = []
    ) -> [String] {
        // include-other-group 递归展开（手册）；环引用
        // 截断，避免 A<->B 无限递归。
        guard !visiting.contains(group.name) else { return [] }
        let visiting = visiting.union([group.name])
        var explicit = group.members
        var included: [String] = []
        if let others = group.options["include-other-group"] {
            for name in others.split(separator: ",") {
                let trimmed = name.trimmingCharacters(
                    in: .whitespaces)
                if let other = profile.group(named: trimmed) {
                    included += assembledMembers(
                        of: other, profile: profile,
                        regexProvider: regexProvider,
                        visiting: visiting)
                }
            }
        }
        if group.boolOption("include-all-proxies") {
            included += profile.proxies.map(\.name)
        }
        if let pattern = group.options["policy-regex-filter"]
            ?? group.options["external-policy-regex-filter"],
           let regex = regexProvider(pattern) {
            included = included.filter {
                regex.firstMatch(in: $0, range: NSRange(
                    $0.startIndex..., in: $0)) != nil
            }
            // 兼容旧行为：无纳入来源时过滤显式成员，
            // 过滤为空保留原成员不让组变空。
            if included.isEmpty,
               !group.boolOption("include-all-proxies"),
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
           let regex = regexProvider(pattern) {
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
        // 手册格式 regex:factor 是 smart 评分乘数（见
        // policyPriorityFactor），不在装配阶段排序；仅当
        // 全部条目都不是乘数格式时，按旧式纯正则列表排序。
        if let priority = group.options["policy-priority"],
           Self.parsePolicyPriority(priority).isEmpty {
            let patterns = priority.split(separator: ";")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            result = result.enumerated().sorted { a, b in
                func rank(_ name: String) -> Int {
                    for (index, pattern) in patterns.enumerated() {
                        if let regex = regexProvider(pattern),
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

    private func resolveGroup(_ group: ProxyGroup, depth: Int,
                              targetHost: String?,
                              context: RuleMatchContext) -> ProxyNode {
        switch group.kind {
        case .select:
            // 生效成员与 App 展示同一口径（含默认
            // DIRECT 修复）；所选已不在成员中时用
            // 首个非 DIRECT/REJECT 成员，再无用首成员。
            let effective = OutboundModeDecider
                .effectiveSelectMember(
                    group: group, profile: _profile,
                    selections: _selections,
                    explicitGroups: _explicitSelectionGroups)
            let chosen = group.members.contains(effective)
                ? effective
                : (group.members.first(where: {
                      !OutboundModeDecider.isDirectOrReject(
                          OutboundModeDecider.resolvedLeafName(
                              policy: $0, profile: _profile,
                              selections: _selections,
                              explicitGroups:
                                  _explicitSelectionGroups,
                              visited: [group.name]))
                  }) ?? group.members.first ?? "REJECT")
            return resolve(policy: chosen, depth: depth + 1,
                           targetHost: targetHost, context: context)
        case .urlTest:
            // 候选：有延迟且不超 timeout（秒->毫秒）；
            // tolerance 防抖：上次选中仍在最佳 + tolerance
            // 内则保持不切换，避免出口频繁跳变。
            var candidates: [(member: String, node: ProxyNode,
                              latency: Int)] = []
            var firstUsable: ProxyNode?
            for m in group.members {
                let n = resolve(policy: m, depth: depth + 1,
                                targetHost: targetHost, context: context)
                guard n.kind != .reject else { continue }
                if firstUsable == nil { firstUsable = n }
                if let l = _latencies[n.name],
                   group.timeout.map({ l < $0 * 1000 }) ?? true {
                    candidates.append((m, n, l))
                }
            }
            guard let best = candidates.min(by: {
                $0.latency < $1.latency
            }) else {
                return firstUsable ?? .reject
            }
            let tolerance = max(0, group.tolerance ?? 100)
            if tolerance > 0,
               let last = urlTestLastPick[group.name],
               let kept = candidates.first(where: {
                   $0.member == last
               }),
               kept.latency <= best.latency + tolerance {
                return kept.node
            }
            urlTestLastPick[group.name] = best.member
            return best.node
        case .fallback:
            var firstMember: ProxyNode?
            for m in group.members {
                let n = resolve(policy: m, depth: depth + 1,
                                targetHost: targetHost, context: context)
                if firstMember == nil { firstMember = n }
                guard n.kind != .reject else { continue }
                // 存活判定含 timeout：延迟超 timeout 视为
                // 不可用，继续找下一个存活成员。
                if let l = _latencies[n.name],
                   group.timeout.map({ l < $0 * 1000 }) ?? true {
                    return n
                }
            }
            // 手册：无成员可用时仍用第一个成员，
            // 流量不至于无策略可用。
            return firstMember ?? .reject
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
            // 存活判定含 timeout：超 timeout 的延迟不算存活。
            let alive = usable.filter { entry in
                guard let l = _latencies[entry.node.name]
                else { return false }
                return group.timeout.map { l < $0 * 1000 } ?? true
            }
            let pool = alive.isEmpty ? usable : alive
            return loadBalancePickLocked(
                group: group, pool: pool,
                targetHost: targetHost).node
        case .smart:
            // 手册 Smart：真实连接首字节/URL test 同评分
            // （时间加权均值 + 抖动 + 丢包惩罚 + 失败惩罚
            // + UDP 质量 + 首 MB 慢传输），policy-priority
            // 乘数，近最佳 preferred 集内平滑加权，per-site
            // 成功/失败记忆与亲和。反馈通道见 record* 方法；
            // retry 顺序见 resolveCandidates。
            guard let selection = smartSelectionLocked(
                group: group, depth: depth,
                targetHost: targetHost, context: context,
                now: Date()) else { return .reject }
            return selection.picked.node
        case .subnet:
            // 手册：cellular（旧参数）蜂窝时优先于条件表；
            // 条件按声明序首命中；无命中用 default。
            var chosen: String?
            if context.networkType?.uppercased() == "CELLULAR",
               let cellular = group.conditions["cellular"] {
                chosen = cellular
            }
            if chosen == nil {
                let snapshot = NetworkSnapshot(
                    ssid: context.ssid, bssid: context.bssid,
                    networkType: context.networkType,
                    cellularCarrier: context.cellularCarrier,
                    primaryRouter: context.router)
                let order = group.conditionOrder.isEmpty
                    ? group.conditions.keys.sorted()
                    : group.conditionOrder
                for condition in order {
                    let key = condition.lowercased()
                    guard key != "default", key != "cellular",
                          let member = group.conditions[condition]
                    else { continue }
                    if Self.subnetExpressionMatches(
                        condition, snapshot: snapshot) {
                        chosen = member
                        break
                    }
                }
            }
            if chosen == nil {
                chosen = group.conditions["default"]
            }
            let member = chosen ?? group.members.first ?? "REJECT"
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

    /// load-balance 选一个成员：persistent 同目标
    /// 粘性命中优先，否则轮询推进一格。resolve 与
    /// resolveCandidates 共用，消费口径一致（候选
    /// 路径只消费一次选择，retry 顺序由此展开）。
    /// 调用方已持锁、pool 非空。
    private func loadBalancePickLocked(
        group: ProxyGroup,
        pool: [(member: String, node: ProxyNode)],
        targetHost: String?
    ) -> (member: String, node: ProxyNode) {
        if group.boolOption("persistent"), let targetHost {
            let key = group.name + "|" + targetHost.lowercased()
            // 跨进程持久化表只全表载入一次（App/Tunnel/
            // 重启后同目标仍固定同一成员，24h 过期），
            // 且在锁外读盘解码：此前每次内存未命中都在
            // 引擎锁内全表 load()。并发首载可能重复读
            // 一次，合并时不覆盖期间已选的成员。
            if !loadBalanceStickyLoaded {
                let persisted = withEngineLockReleased {
                    LoadBalanceStickyStore.load()
                }
                for (stickyKey, member) in persisted
                where loadBalanceSticky[stickyKey] == nil {
                    loadBalanceSticky[stickyKey] = member
                }
                loadBalanceStickyLoaded = true
            }
            if let sticky = loadBalanceSticky[key],
               let hit = pool.first(where: { $0.member == sticky }) {
                return hit
            }
            let picked = nextLoadBalanceMember(group: group.name, pool: pool)
            if loadBalanceSticky.count > 4096 { loadBalanceSticky.removeAll() }
            loadBalanceSticky[key] = picked.member
            // 落盘异步节流批量写，不在锁内全表
            // 读-改-写（此前每新目标阻塞全部决策）。
            scheduleStickySave(key: key, member: picked.member)
            return picked
        }
        return nextLoadBalanceMember(group: group.name, pool: pool)
    }

    /// 平滑加权轮询（nginx SWRR）：权重 = 1/评分，
    /// 分布均匀且无突发连选同一成员。调用方已持锁。
    func smoothWeightedPick(
        group: String,
        tier: [SmartScoredMember]
    ) -> SmartScoredMember {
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
        return tier[bestIndex]
    }

    /// URL-REGEX 编译缓存（调用方已持锁）。
    private func compiledRegex(_ pattern: String) -> NSRegularExpression? {
        if let cached = regexCache[pattern] { return cached }
        let compiled = RegexSafety.compile(pattern)
        if regexCache.count >= Self.regexCacheLimit {
            regexCache.removeAll()
        }
        regexCache[pattern] = compiled
        return compiled
    }

    /// URL-REGEX extended-matching：把 URL 的 host 部分
    /// 替换为 SNI/Host 头（保留 scheme/端口/路径），
    /// 供 IP 直连时仍能按域名正则命中。无法解析返回 nil。
    static func urlByReplacingHost(_ url: String,
                                   with host: String) -> String? {
        var replacement = host.trimmingCharacters(in: .whitespaces)
        // Host 头可能带端口；URL 自带端口时以 URL 为准，
        // 替换值只取主机部分（IPv6 方括号内冒号不切）。
        if !replacement.hasPrefix("["),
           let colon = replacement.lastIndex(of: ":"),
           Int(replacement[replacement.index(after: colon)...])
               != nil {
            replacement = String(replacement[..<colon])
        }
        guard !replacement.isEmpty,
              var components = URLComponents(string: url),
              components.host != nil else { return nil }
        components.host = replacement
            .trimmingCharacters(in: CharacterSet(charactersIn: "[]"))
        return components.string
    }

    /// 通配匹配：* 匹配任意串、? 匹配单字符，默认大小写
    /// 不敏感（USER-AGENT/DEVICE-NAME/SSID 按手册敏感）、全串锚定。
    /// 迭代双指针（星号回溯），无正则回溯风险；pattern/值均有长度上限。
    static func wildcardMatch(pattern: String, value: String,
                              caseSensitive: Bool = false) -> Bool {
        guard pattern.count <= 512, value.count <= 4096 else { return false }
        let p = Array(caseSensitive ? pattern : pattern.lowercased())
        let v = Array(caseSensitive ? value : value.lowercased())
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

    /// IPv4 CIDR 预解析（基址+掩码）；非法返回 nil。
    /// bits=0 时掩码为 0，任意地址命中（与原
    /// cidrContains 特判一致）。
    static func parseCIDR4(
        _ network: String) -> (base: UInt32, mask: UInt32)? {
        let seg = network.trimmingCharacters(in: .whitespaces)
            .split(separator: "/", omittingEmptySubsequences: false)
        guard seg.count == 2, let base = ipv4(String(seg[0])),
              let bits = prefixBits(String(seg[1])),
              (0...32).contains(bits) else { return nil }
        let mask: UInt32 = bits == 0 ? 0
            : bits == 32 ? 0xFFFF_FFFF
            : (~UInt32(0) << (32 - bits))
        return (base, mask)
    }

    static func cidrContains(network: String, ip: UInt32) -> Bool {
        guard let parsed = parseCIDR4(network) else {
            return false
        }
        return (parsed.base & parsed.mask) == (ip & parsed.mask)
    }

    /// IPv6 CIDR 预解析（基址字节+前缀长）；非法
    /// 返回 nil。基址经 ipv6Bytes 归一（压缩/展开/
    /// 大小写、[方括号]、%zone id 写法等价）；
    /// 前缀长度严格校验。
    static func parseCIDR6(
        _ network: String) -> (base: [UInt8], bits: Int)? {
        let seg = network.trimmingCharacters(in: .whitespaces)
            .split(separator: "/", omittingEmptySubsequences: false)
        guard seg.count == 2,
              let bits = prefixBits(String(seg[1])),
              (0...128).contains(bits),
              let base = ipv6Bytes(String(seg[0]))
        else { return nil }
        return (base, bits)
    }

    /// IPv6 前缀比较（::1/128 只命中 ::1 本身、
    /// fe80::/10 覆盖 fe80–febf）。
    static func ipv6PrefixContains(
        base: [UInt8], bits: Int, ip: [UInt8]) -> Bool {
        let full = bits / 8, rem = bits % 8
        for i in 0..<full where base[i] != ip[i] { return false }
        if rem > 0 {
            let mask: UInt8 = UInt8(0xFF) << (8 - rem)
            if (base[full] & mask) != (ip[full] & mask) {
                return false
            }
        }
        return true
    }

    /// IPv6 CIDR：用 inet_pton 解析后逐字节比较前缀。
    static func ipv6CIDRContains(network: String, host: String) -> Bool {
        guard let parsed = parseCIDR6(network),
              let ip = ipv6Bytes(host) else { return false }
        return ipv6PrefixContains(
            base: parsed.base, bits: parsed.bits, ip: ip)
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

/// Smart 组算法常量（Surge 手册公开语义的本实现取值）。
/// 数据路径/调度层接线时引用此处，避免各处硬编码不一致：
/// - 复测固定 5 分钟，interval 参数对 smart 无效；
/// - UDP 无响应 3 秒判静默失败并可 retry；
/// - 丢包惩罚约 50ms/1%。
public enum SmartGroupPolicy {
    /// smart 成员固定复测间隔（秒），忽略组 interval。
    public static let retestInterval: TimeInterval = 300
    /// 成员数超过此值时，常规复测轮只测子集
    /// （最常用 + 最久未测），手动测试测全部。
    public static let maxMembersPerRetestRound = 12
    /// UDP 中继无响应判静默失败的等待上限（秒）。
    public static let udpSilentTimeout: TimeInterval = 3
    /// 丢包惩罚：每 1% 丢包约加 50ms 评分。
    public static let packetLossPenaltyMsPerPercent: Double = 50
    /// per-site 成功/失败/亲和记忆有效期（约 1 小时）。
    public static let siteMemoryTTL: TimeInterval = 3600
    /// per-site 首 MB 最快基线有效期（1 天）。
    public static let firstMegabyteBaselineTTL: TimeInterval = 86400
    /// 平均延迟超过此值标记 failed，成功样本恢复后解除。
    public static let failedDelayThresholdMs: Double = 3000
    /// per-site 记忆表上限（条），超限淘汰过期/最旧。
    public static let siteMemoryLimit = 1024
    /// 新站同刻连接复用同一策略的时间窗（秒）。
    public static let sameMomentWindow: TimeInterval = 2
}

/// smart 候选（preferred 集 / 健康 retry / failed retry）。
/// resolveCandidates 与 smartCandidates 返回顺序即 retry
/// 顺序：首个为本次选中，其后依次为 preferred 其余成员、
/// 其余健康成员、failed 成员（各档内按评分升序）。
public struct SmartCandidate: Equatable, Sendable {
    public enum Tier: String, Equatable, Sendable {
        /// 近最佳 preferred 集成员。
        case preferred
        /// 健康但不在 preferred 集（retry 次序）。
        case healthy
        /// 已标记 failed（retry 最后）。
        case failed
    }
    public let member: String
    public let node: ProxyNode
    /// 最终评分（越小越好）：基础评分经 per-site 调整与
    /// policy-priority 乘数后。
    public let score: Double
    /// 乘数与 per-site 调整前的基础评分。
    public let baseScore: Double
    public let tier: Tier
    /// 是否为本次选中（恒为返回数组首个）。
    public let isPicked: Bool
    public init(member: String, node: ProxyNode, score: Double,
                baseScore: Double, tier: Tier, isPicked: Bool) {
        self.member = member
        self.node = node
        self.score = score
        self.baseScore = baseScore
        self.tier = tier
        self.isPicked = isPicked
    }
}

/// smart 内部评分成员（选择与 retry 排序用）。
struct SmartScoredMember {
    var member: String
    var node: ProxyNode
    /// 最终评分（per-site 调整 + priority 乘数后）。
    var score: Double
    /// 基础评分（调整前）。
    var baseScore: Double
    var failed: Bool
    /// 成员声明顺序，评分并列时稳定排序。
    var index: Int
}

/// 常见二级公共后缀（co.uk / com.cn 等）与托管平台
/// 后缀：注册域 = 后缀再加一节。完整公共后缀表过
/// 大，此处覆盖常见国家二级后缀与手册点名的托管
/// 平台（appspot.com 等每站独立，不并入服务键）。
private let smartTwoLevelPublicSuffixes: Set<String> = [
        "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk",
        "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn",
        "com.tw", "org.tw", "net.tw", "edu.tw",
        "com.hk", "org.hk", "net.hk", "edu.hk",
        "com.au", "net.au", "org.au", "edu.au",
        "co.jp", "or.jp", "ne.jp", "ac.jp", "go.jp",
        "co.kr", "or.kr", "ne.kr", "ac.kr", "go.kr",
        "com.br", "com.mx", "co.in", "com.in", "net.in",
        "co.nz", "org.nz", "net.nz", "com.sg", "com.my",
        "co.id", "com.ph", "com.vn", "com.tr", "co.za",
        "com.ar", "com.co", "com.pe", "com.ve", "com.eg",
        "com.ng", "com.pk", "com.bd", "com.np", "com.kh",
        "com.mm", "com.lk", "co.th", "com.ua", "com.pl",
        "github.io", "appspot.com", "web.app",
        "azurewebsites.net", "herokuapp.com",
        "netlify.app", "vercel.app", "s3.amazonaws.com",
        "firebaseapp.com", "blogspot.com",
]

/// smart per-site 记忆：亲和成员、成功/失败时刻、慢传输
/// 降级与首 MB 最快基线。时间戳各自按 TTL 判定过期。
struct SmartSiteMemory {
    var affinityMember: String?
    var affinityAt: Date?
    var successes: [String: Date] = [:]
    var failures: [String: Date] = [:]
    var slowDemoted: [String: Date] = [:]
    var slowStreak: [String: Int] = [:]
    var firstMegabyteBestMs: Double?
    var firstMegabyteBestAt: Date?
    var firstMegabyteBestMember: String?
    var updatedAt: Date = .distantPast
}

/// 节点延迟历史统计（smart 评分、诊断展示）。
/// 基础评分是真实连接首字节延迟与 URL test 结果共用的
/// 时间加权移动平均（ewmaMs），另加抖动、丢包惩罚、
/// 失败惩罚、UDP 质量与首 MB 慢传输惩罚。
/// Codable 自定义解码：新字段缺失时取默认值，旧版本
/// 持久化数据可直接解码不失败。
public struct NodeLatencyStats: Codable, Equatable, Sendable {
    public var ewmaMs: Double = 0
    public var jitterMs: Double = 0
    public var lastMs: Int = 0
    public var samples: Int = 0
    public var consecutiveFailures: Int = 0
    public var updatedAt: Date = .distantPast
    /// 真实连接首字节样本数（samples 的子集）。
    public var realSamples: Int = 0
    /// TCP 重传/丢包率估计（0...1，EWMA）。
    public var packetLossRatio: Double = 0
    /// UDP 响应延迟 EWMA（毫秒），0 表示无样本。
    public var udpEwmaMs: Double = 0
    public var udpSamples: Int = 0
    /// UDP 静默失败连续次数（成功响应清零）。
    public var udpSilentFailures: Int = 0
    /// 首 MB 传输耗时 EWMA（毫秒），0 表示无样本。
    public var firstMegabyteEwmaMs: Double = 0
    public var firstMegabyteSamples: Int = 0
    /// 失败惩罚（毫秒）：无数据死亡/测试失败累加，
    /// 随时间半衰（半衰期 120 秒），成功样本大幅削减。
    public var failurePenaltyMs: Double = 0
    public var failurePenaltyAt: Date?
    /// 平均延迟过大/连续失败标记；成功样本恢复后解除。
    public var isFailed: Bool = false
    /// 最近 URL test 时刻（复测子集选择用）。
    public var lastTestedAt: Date?
    /// 被 smart 选中的累计次数与最近时刻（最常用成员与
    /// 当前选择展示用）。
    public var useCount: Int = 0
    public var lastUsedAt: Date?
    public init() {}

    private enum CodingKeys: String, CodingKey {
        case ewmaMs, jitterMs, lastMs, samples
        case consecutiveFailures, updatedAt, realSamples
        case packetLossRatio, udpEwmaMs, udpSamples
        case udpSilentFailures, firstMegabyteEwmaMs
        case firstMegabyteSamples, failurePenaltyMs
        case failurePenaltyAt, isFailed, lastTestedAt
        case useCount, lastUsedAt
    }

    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ewmaMs = try c.decodeIfPresent(Double.self, forKey: .ewmaMs) ?? 0
        jitterMs = try c.decodeIfPresent(Double.self, forKey: .jitterMs) ?? 0
        lastMs = try c.decodeIfPresent(Int.self, forKey: .lastMs) ?? 0
        samples = try c.decodeIfPresent(Int.self, forKey: .samples) ?? 0
        consecutiveFailures = try c.decodeIfPresent(
            Int.self, forKey: .consecutiveFailures) ?? 0
        updatedAt = try c.decodeIfPresent(
            Date.self, forKey: .updatedAt) ?? .distantPast
        realSamples = try c.decodeIfPresent(
            Int.self, forKey: .realSamples) ?? 0
        packetLossRatio = try c.decodeIfPresent(
            Double.self, forKey: .packetLossRatio) ?? 0
        udpEwmaMs = try c.decodeIfPresent(
            Double.self, forKey: .udpEwmaMs) ?? 0
        udpSamples = try c.decodeIfPresent(
            Int.self, forKey: .udpSamples) ?? 0
        udpSilentFailures = try c.decodeIfPresent(
            Int.self, forKey: .udpSilentFailures) ?? 0
        firstMegabyteEwmaMs = try c.decodeIfPresent(
            Double.self, forKey: .firstMegabyteEwmaMs) ?? 0
        firstMegabyteSamples = try c.decodeIfPresent(
            Int.self, forKey: .firstMegabyteSamples) ?? 0
        failurePenaltyMs = try c.decodeIfPresent(
            Double.self, forKey: .failurePenaltyMs) ?? 0
        failurePenaltyAt = try c.decodeIfPresent(
            Date.self, forKey: .failurePenaltyAt)
        isFailed = try c.decodeIfPresent(
            Bool.self, forKey: .isFailed) ?? false
        lastTestedAt = try c.decodeIfPresent(
            Date.self, forKey: .lastTestedAt)
        useCount = try c.decodeIfPresent(
            Int.self, forKey: .useCount) ?? 0
        lastUsedAt = try c.decodeIfPresent(
            Date.self, forKey: .lastUsedAt)
    }

    public func encode(to encoder: Encoder) throws {
        var c = encoder.container(keyedBy: CodingKeys.self)
        try c.encode(ewmaMs, forKey: .ewmaMs)
        try c.encode(jitterMs, forKey: .jitterMs)
        try c.encode(lastMs, forKey: .lastMs)
        try c.encode(samples, forKey: .samples)
        try c.encode(consecutiveFailures, forKey: .consecutiveFailures)
        try c.encode(updatedAt, forKey: .updatedAt)
        try c.encode(realSamples, forKey: .realSamples)
        try c.encode(packetLossRatio, forKey: .packetLossRatio)
        try c.encode(udpEwmaMs, forKey: .udpEwmaMs)
        try c.encode(udpSamples, forKey: .udpSamples)
        try c.encode(udpSilentFailures, forKey: .udpSilentFailures)
        try c.encode(firstMegabyteEwmaMs, forKey: .firstMegabyteEwmaMs)
        try c.encode(firstMegabyteSamples, forKey: .firstMegabyteSamples)
        try c.encode(failurePenaltyMs, forKey: .failurePenaltyMs)
        try c.encodeIfPresent(failurePenaltyAt, forKey: .failurePenaltyAt)
        try c.encode(isFailed, forKey: .isFailed)
        try c.encodeIfPresent(lastTestedAt, forKey: .lastTestedAt)
        try c.encode(useCount, forKey: .useCount)
        try c.encodeIfPresent(lastUsedAt, forKey: .lastUsedAt)
    }

    /// 失败惩罚按半衰期 120 秒衰减后的当前值。
    public func decayedFailurePenalty(now: Date) -> Double {
        guard failurePenaltyMs > 0, let at = failurePenaltyAt
        else { return failurePenaltyMs }
        let elapsed = max(0, now.timeIntervalSince(at))
        return failurePenaltyMs * pow(0.5, elapsed / 120)
    }

    /// 是否处于 failed 状态：显式标记、平均延迟过大或
    /// 连续失败达阈值。成功样本可恢复（解除标记并
    /// 拉低平均延迟）。
    public var isMarkedFailed: Bool {
        isFailed || consecutiveFailures >= 3
            || (samples > 0
                && ewmaMs > SmartGroupPolicy.failedDelayThresholdMs)
    }

    /// smart 基础评分（越小越好，未含 policy-priority
    /// 乘数与 per-site 调整）：时间加权平均延迟 + 半抖动，
    /// 有 UDP 样本时与 UDP 响应延迟混合，另加丢包惩罚
    /// （约 50ms/1%）、衰减后的失败惩罚、UDP 静默失败
    /// 惩罚与首 MB 慢传输惩罚。
    public func effectiveScore(now: Date = Date()) -> Double {
        var score = (ewmaMs > 0 ? ewmaMs : udpEwmaMs)
            + 0.5 * jitterMs
        if ewmaMs > 0, udpSamples > 0 {
            score = score * 0.75 + udpEwmaMs * 0.25
        }
        score += packetLossRatio * 100 *
            SmartGroupPolicy.packetLossPenaltyMsPerPercent
        score += decayedFailurePenalty(now: now)
        score += 250 * Double(min(udpSilentFailures, 4))
        if firstMegabyteSamples > 0 {
            score += min(400, max(0, firstMegabyteEwmaMs - 3000)
                * 0.05)
        }
        return score
    }

    /// smart 评分（越小越好），effectiveScore 的当前值。
    public var score: Double { effectiveScore() }
}


// MARK: - Smart 组算法（评分 / per-site / retry / 复测）

extension RuleEngine {

    // MARK: policy-priority 乘数

    /// 解析 policy-priority 手册格式：引号内以 `;` 分隔的
    /// `regex:factor` 列表（如 "Premium:0.9;Backup:1.3"）。
    /// factor 必须为正数（手册：零/负数拒绝，此处忽略该
    /// 条目，配置校验警告由解析层负责）；无 factor 的条目
    /// 不是乘数格式，不返回。正则本身可含冒号，故取最后
    /// 一个冒号且其后能解析为正数时才认作 factor。
    public static func parsePolicyPriority(
        _ raw: String?) -> [(pattern: String, factor: Double)] {
        guard let raw else { return [] }
        var result: [(pattern: String, factor: Double)] = []
        for entry in raw.split(separator: ";") {
            let text = entry.trimmingCharacters(in: .whitespaces)
            guard let colon = text.lastIndex(of: ":"),
                  colon != text.startIndex else { continue }
            let factorText = text[text.index(after: colon)...]
                .trimmingCharacters(in: .whitespaces)
            guard let factor = Double(factorText), factor > 0,
                  factor.isFinite else { continue }
            let pattern = String(text[..<colon])
                .trimmingCharacters(in: .whitespaces)
            guard !pattern.isEmpty else { continue }
            result.append((pattern, factor))
        }
        return result
    }

    /// 成员的 policy-priority 乘数：首个正则命中的条目
    /// 生效（手册 first matching wins），默认 1.0；小于 1
    /// 更优先，大于 1 降优先。评分乘以该系数。
    public static func policyPriorityFactor(
        member: String, option: String?) -> Double {
        for (pattern, factor) in parsePolicyPriority(option) {
            if let regex = RegexSafety.compile(pattern),
               regex.firstMatch(
                in: member,
                range: NSRange(member.startIndex...,
                               in: member)) != nil {
                return factor
            }
        }
        return 1
    }

    /// 同上，走引擎正则缓存（调用方已持锁）。
    func policyPriorityFactorLocked(member: String,
                                    option: String?) -> Double {
        for (pattern, factor) in Self.parsePolicyPriority(option) {
            if let regex = compiledRegex(pattern),
               regex.firstMatch(
                in: member,
                range: NSRange(member.startIndex...,
                               in: member)) != nil {
                return factor
            }
        }
        return 1
    }

    // MARK: 注册域 / 站点键


    /// 主机名规范化：小写、去方括号/端口/尾点。
    static func normalizedHost(_ host: String) -> String {
        var h = host.trimmingCharacters(in: .whitespaces)
            .lowercased()
        if h.hasPrefix("["), let close = h.firstIndex(of: "]") {
            h = String(h[h.index(after: h.startIndex)..<close])
        } else if !h.contains("::"),
                  let colon = h.lastIndex(of: ":"),
                  h[h.index(after: colon)...]
                    .allSatisfy({ $0.isNumber }) {
            h = String(h[..<colon])
        }
        while h.hasSuffix(".") { h.removeLast() }
        return h
    }

    /// 注册域近似：www.example.com / api.example.com 同为
    /// example.com；www.example.co.uk 为 example.co.uk。
    /// IP 字面量、单标签名原样返回（小写、去尾点/端口）。
    public static func registeredDomain(forHost host: String) -> String {
        let h = normalizedHost(host)
        if h.isEmpty || GeoIPDatabase.isIPAddress(h) { return h }
        let labels = h.split(separator: ".").map(String.init)
        guard labels.count > 2 else { return h }
        let lastTwo = labels.suffix(2).joined(separator: ".")
        if smartTwoLevelPublicSuffixes.contains(lastTwo) {
            return labels.suffix(3).joined(separator: ".")
        }
        // 通用兜底：co/com/net/org/ac/gov/edu/ne/or + 两字
        // 国家码视为二级后缀（如 com.de 之外的新组合）。
        let secondLevel: Set<String> = [
            "co", "com", "net", "org", "ac", "gov", "edu",
            "ne", "or",
        ]
        if labels[labels.count - 1].count == 2,
           secondLevel.contains(labels[labels.count - 2]) {
            return labels.suffix(3).joined(separator: ".")
        }
        return lastTwo
    }

    /// 常用搜索/视频服务的跨域域名表：同一服务的各地区
    /// 域名、登录域名、人机验证域名与视频资源域名视为
    /// 同一站点，共用 smart 出口选择与故障切换（出口 IP
    /// 中途跳变会触发登录风控/验证循环/视频地区判定
    /// 漂移）。键为注册域，值为服务名。托管平台
    /// （appspot/github.io 等每站独立）不在表内。
    private static let smartServiceDomains: [String: String] = [
        // Google 搜索/YouTube：地区域走标签规则（google.*），
        // 此处为登录/验证/视频资源等跨域域名。
        "youtube.com": "google", "youtu.be": "google",
        "youtube-nocookie.com": "google",
        "googlevideo.com": "google", "ytimg.com": "google",
        "ggpht.com": "google", "gstatic.com": "google",
        "googleapis.com": "google",
        "googleusercontent.com": "google",
        "recaptcha.net": "google", "gvt1.com": "google",
        "gvt2.com": "google", "withgoogle.com": "google",
        // Microsoft / Bing 搜索与登录。
        "bing.com": "microsoft", "microsoft.com": "microsoft",
        "microsoftonline.com": "microsoft",
        "live.com": "microsoft", "outlook.com": "microsoft",
        "office.com": "microsoft", "sharepoint.com": "microsoft",
        "msn.com": "microsoft", "xbox.com": "microsoft",
        "microsoftstore.com": "microsoft",
        // OpenAI / ChatGPT 登录与资源。
        "chatgpt.com": "openai", "openai.com": "openai",
        "oaistatic.com": "openai",
        "oaiusercontent.com": "openai",
        // Yahoo 搜索（地区域走标签规则）与资源。
        "yimg.com": "yahoo", "aol.com": "yahoo",
        // 其它搜索：DuckDuckGo / Brave / Ecosia / Yandex
        // （地区域走标签规则）/ Naver / Baidu / Sogou。
        "duckduckgo.com": "duckduckgo",
        "brave.com": "brave", "ecosia.org": "ecosia",
        "startpage.com": "startpage", "mojeek.com": "mojeek",
        "naver.com": "naver", "pstatic.net": "naver",
        "baidu.com": "baidu", "bdstatic.com": "baidu",
        "bcebos.com": "baidu", "sogou.com": "sogou",
        "so.com": "360search", "qhimg.com": "360search",
        // Netflix 登录与视频资源。
        "netflix.com": "netflix", "nflxvideo.net": "netflix",
        "nflximg.net": "netflix", "nflxext.com": "netflix",
        "nflxso.net": "netflix",
        // Disney+ / Hulu。
        "disneyplus.com": "disneyplus",
        "disney-plus.net": "disneyplus",
        "dssott.com": "disneyplus", "bamgrid.com": "disneyplus",
        "hulu.com": "hulu", "hulustream.com": "hulu",
        "huluim.com": "hulu",
        // Amazon / Prime Video（地区域走标签规则）。
        "primevideo.com": "amazon",
        "amazonvideo.com": "amazon", "aiv-cdn.net": "amazon",
        "media-amazon.com": "amazon",
        "ssl-images-amazon.com": "amazon",
        // Max / HBO、Paramount+、Peacock。
        "max.com": "max", "hbomax.com": "max",
        "hbo.com": "max", "warnermediacdn.com": "max",
        "paramountplus.com": "paramountplus",
        "cbsi.com": "paramountplus",
        "peacocktv.com": "peacock",
        // Apple TV / 登录 / 媒体资源。
        "apple.com": "apple", "mzstatic.com": "apple",
        "icloud.com": "apple",
        // TikTok / 抖音国际版资源与登录。
        "tiktok.com": "tiktok", "tiktokcdn.com": "tiktok",
        "tiktokv.com": "tiktok", "musical.ly": "tiktok",
        "byteoversea.com": "tiktok", "ibytedtos.com": "tiktok",
        // Twitch 直播与视频资源。
        "twitch.tv": "twitch", "twitchcdn.net": "twitch",
        "jtvnw.net": "twitch", "ttvnw.net": "twitch",
        "twitchsvc.net": "twitch",
        // Meta（Facebook/Instagram/Threads）登录与视频资源。
        "facebook.com": "meta", "fbcdn.net": "meta",
        "instagram.com": "meta", "cdninstagram.com": "meta",
        "threads.net": "meta", "messenger.com": "meta",
        // X / Twitter 视频资源。
        "x.com": "x", "twitter.com": "x", "twimg.com": "x",
        // Reddit 视频资源。
        "reddit.com": "reddit", "redd.it": "reddit",
        "redditmedia.com": "reddit",
        "redditstatic.com": "reddit",
        // Vimeo / Dailymotion / Niconico。
        "vimeo.com": "vimeo", "vimeocdn.com": "vimeo",
        "dailymotion.com": "dailymotion",
        "dmcdn.net": "dailymotion",
        "nicovideo.jp": "niconico", "nimg.jp": "niconico",
        // Bilibili 登录/弹幕/视频资源。
        "bilibili.com": "bilibili", "bilibili.tv": "bilibili",
        "bilivideo.com": "bilibili", "hdslb.com": "bilibili",
        "biliapi.net": "bilibili", "biligame.com": "bilibili",
        "b23.tv": "bilibili",
        // 国内视频：爱奇艺 / 优酷 / 腾讯视频资源 / 芒果TV /
        // 抖音 / 快手。
        "iqiyi.com": "iqiyi", "iqiyipic.com": "iqiyi",
        "qiyi.com": "iqiyi",
        "youku.com": "youku", "ykimg.com": "youku",
        "gtimg.com": "tencentvideo",
        "mgtv.com": "mgtv", "hitv.com": "mgtv",
        "douyin.com": "douyin", "douyinvod.com": "douyin",
        "zjcdn.com": "douyin",
        "kuaishou.com": "kuaishou", "yximgs.com": "kuaishou",
        "kwimgs.com": "kuaishou",
        // 通用人机验证（无法归属具体站点时共用同一出口，
        // 避免验证过程出口跳变反复触发挑战）。
        "hcaptcha.com": "captcha", "arkoselabs.com": "captcha",
        "funcaptcha.com": "captcha", "geetest.com": "captcha",
        "geetest.co": "captcha",
    ]

    /// 地区域标签规则：google.co.uk / google.com.hk /
    /// yahoo.co.jp / yandex.ru / amazon.de 等注册域首标签
    /// 即服务名。仅当尾标签为国家码或常见通用尾缀时
    /// 生效，防 google.evil 之类仿冒域被并入。
    private static let smartServiceLabels: [String: String] = [
        "google": "google", "youtube": "google",
        "yahoo": "yahoo", "yandex": "yandex",
        "amazon": "amazon", "bing": "microsoft",
        "baidu": "baidu", "naver": "naver",
        "netflix": "netflix", "disneyplus": "disneyplus",
        "hulu": "hulu", "primevideo": "amazon",
        "tiktok": "tiktok", "twitch": "twitch",
        "bilibili": "bilibili", "iqiyi": "iqiyi",
        "youku": "youku", "douyin": "douyin",
        "kuaishou": "kuaishou", "vimeo": "vimeo",
        "dailymotion": "dailymotion", "reddit": "reddit",
        "facebook": "meta", "instagram": "meta",
        "twitter": "x",
    ]

    /// per-site 记忆键：注册域；常用搜索/视频服务的
    /// 各地区域名、登录、人机验证与视频资源域名合并为
    /// 单一服务键，使其全部域名共用同一 smart 出口选择
    /// 与故障切换。直连 IP 的 ASN 归组见
    /// smartSiteKeyLocked（需查 ASN 库，非静态）。
    public static func smartSiteKey(forHost host: String) -> String {
        let full = normalizedHost(host)
        // Turnstile 验证域名在 cloudflare.com 之下，不能把
        // 整个 cloudflare.com 并入验证键，只认该子域。
        if full == "challenges.cloudflare.com"
            || full.hasSuffix(".challenges.cloudflare.com") {
            return "service:captcha"
        }
        let domain = registeredDomain(forHost: host)
        if let service = smartServiceDomains[domain] {
            return "service:" + service
        }
        let labels = domain.split(separator: ".").map(String.init)
        if labels.count >= 2,
           let service = smartServiceLabels[labels[0]] {
            let tail = labels[labels.count - 1]
            let commonTails: Set<String> = [
                "com", "net", "org", "tv", "me", "io", "app",
                "co", "info", "biz", "online", "site", "video",
                "live", "stream", "cc",
            ]
            if tail.count == 2 || commonTails.contains(tail) {
                return "service:" + service
            }
        }
        return domain
    }

    /// per-site 记忆键（持锁版）：直连 IP 按 ASN 归组，
    /// 同 ASN 的 v4/v6 地址共用出口选择与亲和；查不到
    /// ASN（无库/=none/库无记录）时退回单地址键。域名
    /// 走静态服务键/注册域。
    func smartSiteKeyLocked(forHost host: String) -> String {
        let normalized = Self.normalizedHost(host)
        if GeoIPDatabase.isIPAddress(normalized) {
            let asn = _smartASNResolver?(normalized)
                ?? _asnDatabase?.asnInfo(forIP: normalized)?.number
            if let asn, asn > 0 { return "asn:\(asn)" }
            return normalized
        }
        return Self.smartSiteKey(forHost: host)
    }

    /// 直连 IP 的单地址失败键：单地址失败只降级该地址，
    /// 不污染同 ASN 其它地址的出口选择。非 IP 返回 nil
    /// （失败记在站点/服务键上，整站共用故障切换）。
    static func addressFailureKey(forHost host: String) -> String? {
        let normalized = normalizedHost(host)
        guard GeoIPDatabase.isIPAddress(normalized) else {
            return nil
        }
        return "ip:" + normalized
    }

    // MARK: per-site 记忆存取（调用方已持锁）

    /// 取站点记忆并清掉已过期字段（成功/失败/亲和/慢
    /// 降级按 siteMemoryTTL，首 MB 基线按 1 天）。
    func siteMemoryLocked(key: String, now: Date) -> SmartSiteMemory {
        var memory = smartSiteMemory[key] ?? SmartSiteMemory()
        let cutoff = now.addingTimeInterval(
            -SmartGroupPolicy.siteMemoryTTL)
        memory.successes = memory.successes.filter { $0.value > cutoff }
        memory.failures = memory.failures.filter { $0.value > cutoff }
        memory.slowDemoted = memory.slowDemoted.filter {
            $0.value > cutoff
        }
        if let at = memory.affinityAt, at <= cutoff {
            memory.affinityMember = nil
            memory.affinityAt = nil
        }
        if let at = memory.firstMegabyteBestAt,
           at <= now.addingTimeInterval(
            -SmartGroupPolicy.firstMegabyteBaselineTTL) {
            memory.firstMegabyteBestMs = nil
            memory.firstMegabyteBestAt = nil
            memory.firstMegabyteBestMember = nil
        }
        return memory
    }

    /// 写回站点记忆并保持表有界：超限先淘汰全部字段已
    /// 过期的条目，仍超限淘汰最旧的四分之一。
    func storeSiteMemoryLocked(key: String,
                               memory: SmartSiteMemory,
                               now: Date) {
        var memory = memory
        memory.updatedAt = now
        smartSiteMemory[key] = memory
        guard smartSiteMemory.count
                > SmartGroupPolicy.siteMemoryLimit else { return }
        let cutoff = now.addingTimeInterval(
            -SmartGroupPolicy.siteMemoryTTL)
        smartSiteMemory = smartSiteMemory.filter {
            $0.value.updatedAt > cutoff
        }
        if smartSiteMemory.count
            > SmartGroupPolicy.siteMemoryLimit {
            let sorted = smartSiteMemory.sorted {
                $0.value.updatedAt < $1.value.updatedAt
            }
            for (oldKey, _) in sorted.prefix(
                smartSiteMemory.count / 4) {
                smartSiteMemory.removeValue(forKey: oldKey)
            }
        }
    }

    /// 记录站点成功（可选同时设亲和）。直连 IP 成功记在
    /// ASN 归组键上，同 ASN 的 v4/v6 共用亲和；同时清掉
    /// 该单地址的失败降级（该地址已恢复）。调用方已持锁。
    func recordSiteSuccessLocked(node: String, host: String?,
                                 at: Date, setAffinity: Bool) {
        guard let host, !host.isEmpty else { return }
        if let failureKey = Self.addressFailureKey(forHost: host) {
            var addressMemory = siteMemoryLocked(
                key: failureKey, now: at)
            if addressMemory.failures.removeValue(forKey: node)
                != nil
                || addressMemory.slowDemoted.removeValue(
                    forKey: node) != nil {
                storeSiteMemoryLocked(key: failureKey,
                                      memory: addressMemory,
                                      now: at)
            }
        }
        let key = smartSiteKeyLocked(forHost: host)
        var memory = siteMemoryLocked(key: key, now: at)
        memory.successes[node] = at
        if setAffinity {
            memory.affinityMember = node
            memory.affinityAt = at
        }
        storeSiteMemoryLocked(key: key, memory: memory, now: at)
    }

    /// 记录站点失败：该成员对本站降级；真实连接死亡时
    /// 一并清除其亲和（手册：备用连接接管后，原策略不
    /// 再凭旧记录保留本站位置）。直连 IP 例外：失败只记
    /// 单地址键、只影响该地址，不清 ASN 归组亲和、不
    /// 降级同 ASN 的其它 v4/v6 地址。调用方已持锁。
    func recordSiteFailureLocked(node: String, host: String?,
                                 at: Date, clearAffinity: Bool) {
        guard let host, !host.isEmpty else { return }
        if let failureKey = Self.addressFailureKey(forHost: host) {
            var addressMemory = siteMemoryLocked(
                key: failureKey, now: at)
            addressMemory.failures[node] = at
            storeSiteMemoryLocked(key: failureKey,
                                  memory: addressMemory, now: at)
            return
        }
        let key = smartSiteKeyLocked(forHost: host)
        var memory = siteMemoryLocked(key: key, now: at)
        memory.failures[node] = at
        if clearAffinity, memory.affinityMember == node {
            memory.affinityMember = nil
            memory.affinityAt = nil
        }
        storeSiteMemoryLocked(key: key, memory: memory, now: at)
    }

    // MARK: 数据路径反馈通道（公开 record API）

    /// 真实 TCP 连接首字节到达：延迟进入与 URL test 相同
    /// 的时间加权评分，并记本站成功/亲和。数据路径在
    /// 收到首字节时调用，latencyMs 为建连到首字节耗时。
    public func recordConnectionFirstByte(
        node: String, host: String? = nil,
        latencyMs: Double, at: Date = Date()) {
        guard !node.isEmpty, latencyMs > 0 else { return }
        lock.lock(); defer { lock.unlock() }
        recordLatencySampleLocked(
            name: node, ms: latencyMs, at: at,
            isURLTest: false, isRealConnection: true)
        recordSiteSuccessLocked(node: node, host: host, at: at,
                                setAffinity: true)
    }

    /// 真实连接在收到任何数据前死亡：评分显著变差、
    /// 记本站失败并清除亲和，供 retry 换策略。
    /// 同时失效该节点延迟：旧测速值不再证明它活着，
    /// url-test/fallback/load-balance 下一连接不得
    /// 凭陈旧低延迟继续首选已死节点（下轮测速或
    /// URL test 成功后恢复，见 mergeLatencies）。
    public func recordConnectionFailure(
        node: String, host: String? = nil, at: Date = Date()) {
        guard !node.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        // 链式派生名 "X (via Relay)" 还原为节点本体：
        // 延迟表与评分都以本体名为键，派生名记账
        // 等于没记（自动组仍凭旧延迟首选它）。
        var base = node
        if node.hasSuffix(")"),
           let viaRange = node.range(of: " (via ",
                                     options: .backwards) {
            let stripped = String(node[..<viaRange.lowerBound])
            if _profile.proxy(named: stripped) != nil {
                base = stripped
            }
        }
        // 直连单地址失败只影响该地址：不记节点级全局
        // 惩罚，否则同 ASN 其它 v4/v6 地址的出口选择
        // 也被拖累（降级只记单地址键，见下）。
        let isAddress = host.map {
            Self.addressFailureKey(forHost: $0) != nil
        } ?? false
        if !isAddress {
            _latencies.removeValue(forKey: base)
            recordFailureLocked(name: base, at: at, penaltyMs: 600)
        }
        recordSiteFailureLocked(node: base, host: host, at: at,
                                clearAffinity: true)
    }

    /// UDP 中继收到响应：响应延迟进入评分（与 TCP 混合），
    /// 清除静默失败计数，记本站成功（不设亲和，避免
    /// DNS 类 UDP 流量劫持 TCP 站点亲和）。
    public func recordUDPResponse(
        node: String, host: String? = nil,
        latencyMs: Double, at: Date = Date()) {
        guard !node.isEmpty, latencyMs > 0 else { return }
        lock.lock(); defer { lock.unlock() }
        var stats = _latencyStats[node] ?? NodeLatencyStats()
        let sample = max(1, latencyMs)
        if stats.udpSamples == 0 || stats.udpEwmaMs <= 0 {
            stats.udpEwmaMs = sample
        } else {
            let alpha = Self.timeWeightedAlpha(
                previous: stats.updatedAt, at: at)
            stats.udpEwmaMs = stats.udpEwmaMs * (1 - alpha)
                + sample * alpha
        }
        stats.udpSamples += 1
        stats.udpSilentFailures = 0
        stats.updatedAt = at
        _latencyStats[node] = stats
        recordSiteSuccessLocked(node: node, host: host, at: at,
                                setAffinity: false)
    }

    /// UDP 中继静默失败：SmartGroupPolicy.udpSilentTimeout
    /// （3 秒）内无任何响应数据时由数据路径调用，评分
    /// 受罚且本站降级，便于尽早 retry 其它策略。
    public func recordUDPSilentFailure(
        node: String, host: String? = nil, at: Date = Date()) {
        guard !node.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        // 直连单地址静默失败同理只记单地址降级，不记
        // 节点级 UDP 静默计数（隔离同 ASN 其它地址）。
        let isAddress = host.map {
            Self.addressFailureKey(forHost: $0) != nil
        } ?? false
        if !isAddress {
            var stats = _latencyStats[node] ?? NodeLatencyStats()
            stats.udpSilentFailures += 1
            stats.updatedAt = at
            _latencyStats[node] = stats
        }
        recordSiteFailureLocked(node: node, host: host, at: at,
                                clearAffinity: false)
    }

    /// TCP 重传/丢包率观测（ratio 为 0...1）：评分加
    /// 约 50ms/1% 惩罚。数据路径按连接或周期上报。
    public func recordPacketLoss(
        node: String, ratio: Double, at: Date = Date()) {
        guard !node.isEmpty, ratio.isFinite else { return }
        lock.lock(); defer { lock.unlock() }
        var stats = _latencyStats[node] ?? NodeLatencyStats()
        let clamped = min(1, max(0, ratio))
        if stats.packetLossRatio == 0 {
            stats.packetLossRatio = clamped
        } else {
            stats.packetLossRatio = stats.packetLossRatio * 0.65
                + clamped * 0.35
        }
        stats.updatedAt = at
        _latencyStats[node] = stats
    }

    /// 首 MB 传输耗时（TCP）：节点级 EWMA 进入评分；
    /// per-site 与本站近 1 天最快基线比较，持续数倍
    /// 更慢（连续 2 次达 3 倍）则本站降级该成员、新
    /// 连接改走其它策略（已打开连接不受影响）。若换
    /// 另一成员同样慢，判定站点本身慢：重置基线并
    /// 解除降级，不再归责于先前成员。
    public func recordFirstMegabyte(
        node: String, host: String? = nil,
        durationMs: Double, at: Date = Date()) {
        guard !node.isEmpty, durationMs > 0 else { return }
        lock.lock(); defer { lock.unlock() }
        var stats = _latencyStats[node] ?? NodeLatencyStats()
        if stats.firstMegabyteSamples == 0
            || stats.firstMegabyteEwmaMs <= 0 {
            stats.firstMegabyteEwmaMs = durationMs
        } else {
            let alpha = Self.timeWeightedAlpha(
                previous: stats.updatedAt, at: at)
            stats.firstMegabyteEwmaMs =
                stats.firstMegabyteEwmaMs * (1 - alpha)
                + durationMs * alpha
        }
        stats.firstMegabyteSamples += 1
        stats.updatedAt = at
        _latencyStats[node] = stats
        guard let host, !host.isEmpty else { return }
        // 基线/成功/亲和记站点键（直连 IP 为 ASN 归组键，
        // v4/v6 共用）；慢传输降级对直连 IP 只记单地址键，
        // 单地址慢只影响该地址，不搬走同 ASN 其它地址。
        let key = smartSiteKeyLocked(forHost: host)
        var memory = siteMemoryLocked(key: key, now: at)
        let failureKey = Self.addressFailureKey(forHost: host)
        var demoteMemory = failureKey.map {
            siteMemoryLocked(key: $0, now: at)
        } ?? memory
        if let best = memory.firstMegabyteBestMs {
            if durationMs <= best * 1.5 {
                if durationMs < best {
                    memory.firstMegabyteBestMs = durationMs
                    memory.firstMegabyteBestAt = at
                    memory.firstMegabyteBestMember = node
                }
                demoteMemory.slowStreak[node] = 0
                demoteMemory.slowDemoted.removeValue(forKey: node)
            } else if durationMs >= best * 3 {
                let othersDemoted = demoteMemory.slowDemoted.keys
                    .contains { $0 != node }
                if othersDemoted {
                    // 另一成员同样慢：站点本身慢，重置基线
                    // 并解除全部慢传输降级。
                    memory.firstMegabyteBestMs = durationMs
                    memory.firstMegabyteBestAt = at
                    memory.firstMegabyteBestMember = node
                    demoteMemory.slowDemoted.removeAll()
                    demoteMemory.slowStreak.removeAll()
                } else {
                    let streak = (demoteMemory.slowStreak[node]
                        ?? 0) + 1
                    demoteMemory.slowStreak[node] = streak
                    if streak >= 2 {
                        demoteMemory.slowDemoted[node] = at
                        // 域名整站降级清亲和；直连 IP 只降级
                        // 该地址，ASN 亲和保留给其它地址。
                        if failureKey == nil,
                           memory.affinityMember == node {
                            memory.affinityMember = nil
                            memory.affinityAt = nil
                        }
                    }
                }
            } else {
                demoteMemory.slowStreak[node] = 0
            }
        } else {
            memory.firstMegabyteBestMs = durationMs
            memory.firstMegabyteBestAt = at
            memory.firstMegabyteBestMember = node
            demoteMemory.slowStreak[node] = 0
        }
        memory.successes[node] = at
        if demoteMemory.slowDemoted[node] == nil {
            memory.affinityMember = node
            memory.affinityAt = at
        }
        if let failureKey {
            storeSiteMemoryLocked(key: failureKey,
                                  memory: demoteMemory, now: at)
        } else {
            // 非 IP：demoteMemory 即站点记忆的降级字段，
            // 合并回 memory 一并落盘。
            memory.slowDemoted = demoteMemory.slowDemoted
            memory.slowStreak = demoteMemory.slowStreak
        }
        storeSiteMemoryLocked(key: key, memory: memory, now: at)
    }

    /// URL test 结果进入与真实连接相同的评分；latencyMs
    /// 为 nil 表示测试失败（惩罚并可能标记 failed，
    /// 后续成功恢复）。同时维护 latencies 表与复测时刻。
    public func recordURLTestResult(
        node: String, latencyMs: Int?, at: Date = Date()) {
        guard !node.isEmpty else { return }
        lock.lock(); defer { lock.unlock() }
        if let latencyMs {
            _latencies[node] = latencyMs
            recordLatencySampleLocked(
                name: node, ms: Double(latencyMs), at: at,
                isURLTest: true, isRealConnection: false)
        } else {
            _latencies.removeValue(forKey: node)
            // 同 mergeLatencies：UDP/overlay 协议测速失败
            // 不记惩罚（探活不适用），只清延迟与记时刻。
            if let found = _profile.proxy(named: node),
               !LatencyTester.tcpProbeApplicable(kind: found.kind) {
                _latencyStats[node]?.lastTestedAt = at
                return
            }
            recordFailureLocked(name: node, at: at, penaltyMs: 300)
            _latencyStats[node]?.lastTestedAt = at
        }
    }

    // MARK: smart 选择核心

    /// smart 成员是否可参与（手册：嵌套组与内置策略
    /// 静默忽略）。
    func isSmartMemberLocked(_ member: String) -> Bool {
        // 嵌套组、内置策略与未定义成员均不参与 smart
        // （未定义成员此前经 resolve 兜底成 DIRECT 参与
        // 评分，等于把流量静默直连）。
        _profile.group(named: member) == nil
            && RejectVariant(policyName: member) == nil
            && !["DIRECT", "CELLULAR"]
                .contains(member.uppercased())
            && _profile.proxies.contains { $0.name == member }
    }

    /// smart 选择：评分 -> preferred 集 -> per-site 亲和 /
    /// 新站同刻复用 / 平滑加权 -> retry 顺序。
    /// 返回 nil 表示无可用成员。调用方已持锁；每次调用
    /// 消费一次选择（推进轮询/亲和/使用计数），与
    /// resolve 语义一致。
    func smartSelectionLocked(
        group: ProxyGroup, depth: Int, targetHost: String?,
        context: RuleMatchContext, now: Date
    ) -> (picked: SmartScoredMember,
          ordered: [SmartScoredMember],
          preferred: Set<String>)? {
        let siteKey = targetHost.flatMap {
            $0.isEmpty ? nil : smartSiteKeyLocked(forHost: $0)
        }
        let memory = siteKey.map {
            siteMemoryLocked(key: $0, now: now)
        }
        // 直连 IP 的单地址失败/慢降级记忆：只影响该地址，
        // 与 ASN 归组记忆（亲和/成功共用）分开判定。
        let addressMemory = targetHost.flatMap {
            Self.addressFailureKey(forHost: $0)
        }.map { siteMemoryLocked(key: $0, now: now) }
        func siteFailed(_ member: String) -> Bool {
            // IP 目标只看单地址失败（ASN 键上的失败不算，
            // 防单地址失败污染同 ASN 其它地址）；域名目标
            // 看站点/服务键失败，整站共用故障切换。
            if let addressMemory {
                return addressMemory.failures[member] != nil
            }
            return memory?.failures[member] != nil
        }
        func siteSlowDemoted(_ member: String) -> Bool {
            memory?.slowDemoted[member] != nil
                || addressMemory?.slowDemoted[member] != nil
        }
        let tolerance = Double(group.tolerance ?? 50)
        var scored: [SmartScoredMember] = []
        var knownRawScores: [Double] = []
        for (index, member) in group.members.enumerated()
        where isSmartMemberLocked(member) {
            let node = resolve(policy: member, depth: depth + 1,
                               targetHost: targetHost,
                               context: context)
            guard node.kind != .reject else { continue }
            let stats = _latencyStats[node.name]
            let latency = _latencies[node.name]
            let known = (stats.map {
                $0.samples > 0 || $0.udpSamples > 0
                    || $0.consecutiveFailures > 0
                    || $0.udpSilentFailures > 0
                    || $0.firstMegabyteSamples > 0
                    || $0.packetLossRatio > 0
            } ?? false) || latency != nil
            var base = stats?.effectiveScore(now: now) ?? 0
            if (stats?.ewmaMs ?? 0) <= 0,
               (stats?.udpEwmaMs ?? 0) <= 0 {
                // 只有丢包/首 MB 等惩罚项、无延迟基线时，
                // 以当前延迟或默认 300ms 为基线，避免
                // 惩罚项单独构成虚低评分。
                base += Double(latency ?? 300)
            }
            if known { knownRawScores.append(base) }
            // per-site 调整：本站近期失败或慢传输降级者
            // 大幅降优先（仍可 retry，不直接剔除）。
            var siteAdjustment = 0.0
            if siteFailed(member) { siteAdjustment += 800 }
            if siteSlowDemoted(member) { siteAdjustment += 800 }
            let factor = policyPriorityFactorLocked(
                member: member,
                option: group.options["policy-priority"])
            scored.append(SmartScoredMember(
                member: member, node: node,
                score: (base + siteAdjustment) * factor,
                baseScore: base,
                failed: stats?.isMarkedFailed ?? false,
                index: index))
            // 未知成员暂存 factor 于 score 占位，待已知
            // 最佳确定后按探索分重算（见下）。
            if !known {
                scored[scored.count - 1].baseScore = -factor
            }
        }
        guard !scored.isEmpty else { return nil }
        // 未知成员探索分：已知最佳 + 容差，使其进入
        // preferred 集边缘获得真实流量反馈，而非永不
        // 被选或盲目优选；全未知时评分均为 0 按声明序。
        if knownRawScores.isEmpty {
            for i in scored.indices {
                scored[i].score = 0
                scored[i].baseScore = 0
            }
        } else {
            let explore = (knownRawScores.min() ?? 0) + tolerance
            for i in scored.indices where scored[i].baseScore < 0 {
                let factor = -scored[i].baseScore
                scored[i].baseScore = explore
                scored[i].score = explore * factor
            }
        }
        let healthy = scored.filter { !$0.failed }
        let bestHealthy = healthy.map(\.score).min()
        // preferred 集：健康且接近最佳（容差与相对 10%
        // 取大者）。
        var preferred: Set<String> = []
        if let bestHealthy {
            let margin = max(tolerance, bestHealthy * 0.1)
            preferred = Set(healthy.filter {
                $0.score <= bestHealthy + margin
            }.map(\.member))
        }
        // 明显更快的门槛：亲和/同刻复用成员只要不比
        // 最佳慢出此幅度就保留，避免同站出口跳变；
        // 单次慢响应只经 EWMA 小幅影响评分，不搬站。
        let clearlyFasterMargin = bestHealthy.map {
            max(150, $0 * 0.5)
        } ?? 0
        func reusable(_ candidate: SmartScoredMember) -> Bool {
            guard !candidate.failed, let bestHealthy,
                  !siteFailed(candidate.member),
                  !siteSlowDemoted(candidate.member)
            else { return false }
            return candidate.score
                <= bestHealthy + clearlyFasterMargin
        }
        var picked: SmartScoredMember?
        // 1) per-site 亲和：本站正在用的策略优先保留，
        //    除非另一策略明显更快或本站已失败/降级。
        if let affinity = memory?.affinityMember,
           let hit = scored.first(where: { $0.member == affinity }),
           reusable(hit) {
            picked = hit
        }
        // 2) 新站同刻连接复用本组刚选的策略。
        if picked == nil, siteKey != nil,
           memory?.affinityMember == nil,
           (memory?.successes.isEmpty ?? true),
           (memory?.failures.isEmpty ?? true),
           (addressMemory?.failures.isEmpty ?? true),
           let last = smartLastPick[group.name],
           now.timeIntervalSince(last.at)
               <= SmartGroupPolicy.sameMomentWindow,
           let hit = scored.first(where: {
               $0.member == last.member
           }), reusable(hit) {
            picked = hit
        }
        // 3) preferred 集内平滑加权（权重 1/评分）。
        if picked == nil, !preferred.isEmpty {
            let tier = scored.filter {
                preferred.contains($0.member)
            }
            picked = tier.count == 1
                ? tier[0]
                : smoothWeightedPick(group: group.name, tier: tier)
        }
        // 4) 全部 failed：选评分最不差者，retry 其余。
        if picked == nil {
            picked = scored.min {
                ($0.score, $0.index) < ($1.score, $1.index)
            }
        }
        guard let picked else { return nil }
        // retry 顺序：选中 -> preferred 其余 -> 其余健康
        // -> failed，各档评分升序、声明序稳定。
        func byScore(_ a: SmartScoredMember,
                     _ b: SmartScoredMember) -> Bool {
            (a.score, a.index) < (b.score, b.index)
        }
        let rest = scored.filter { $0.member != picked.member }
        let ordered = [picked]
            + rest.filter {
                preferred.contains($0.member)
            }.sorted(by: byScore)
            + rest.filter {
                !$0.failed && !preferred.contains($0.member)
            }.sorted(by: byScore)
            + rest.filter { $0.failed }.sorted(by: byScore)
        // 消费本次选择：亲和、同刻复用、使用计数。
        // 直连 IP 因单地址失败/慢降级被迫换成员时，不把
        // ASN 归组亲和改写成替补成员——单地址故障只影响
        // 该地址，同 ASN 其它地址继续用原亲和出口。
        let affinityDisplacedByAddressFault: Bool = {
            guard addressMemory != nil,
                  let affinity = memory?.affinityMember,
                  affinity != picked.member else { return false }
            return siteFailed(affinity)
                || siteSlowDemoted(affinity)
        }()
        if let siteKey, !affinityDisplacedByAddressFault {
            var updated = memory ?? SmartSiteMemory()
            updated.affinityMember = picked.member
            updated.affinityAt = now
            storeSiteMemoryLocked(key: siteKey, memory: updated,
                                  now: now)
        }
        smartLastPick[group.name] = (picked.member, now)
        var stats = _latencyStats[picked.node.name]
            ?? NodeLatencyStats()
        stats.useCount += 1
        stats.lastUsedAt = now
        _latencyStats[picked.node.name] = stats
        return (picked, ordered, preferred)
    }

    // MARK: 候选 / retry API

    /// smart 组候选详情（preferred/healthy/failed 分档与
    /// 评分），顺序即 retry 顺序、首个为本次选中。
    /// 注意：调用消费一次选择（与 resolve 相同），数据
    /// 路径应直接用首个候选建连、失败依次 retry 其余，
    /// 不要再单独 resolve。非 smart 组或无可用成员
    /// 返回 nil。
    public func smartCandidates(
        group name: String, targetHost: String? = nil,
        context: RuleMatchContext = .none) -> [SmartCandidate]? {
        lock.lock(); defer { lock.unlock() }
        guard let rawGroup = _profile.group(named: name),
              rawGroup.kind == .smart,
              _groupOverrides[rawGroup.name] == nil else {
            return nil
        }
        let members = assembledMembers(of: rawGroup)
        guard !members.isEmpty else { return nil }
        let group = preparedGroupLocked(rawGroup, members: members)
        guard let selection = smartSelectionLocked(
            group: group, depth: 0, targetHost: targetHost,
            context: context, now: Date()) else { return nil }
        let via = rawGroup.options["underlying-proxy"]
        return selection.ordered.map { candidate in
            SmartCandidate(
                member: candidate.member,
                node: applyingUnderlyingProxy(candidate.node,
                                             via: via),
                score: candidate.score,
                baseScore: candidate.baseScore,
                tier: candidate.failed
                    ? .failed
                    : (selection.preferred.contains(candidate.member)
                        ? .preferred : .healthy),
                isPicked: candidate.member
                    == selection.picked.member)
        }
    }

    /// 策略的 retry 候选节点列表：smart/url-test/
    /// fallback/load-balance 组返回有序列表（首个
    /// 为本次选中，顺序见 resolveCandidatesLocked），
    /// 数据路径建连失败/无数据死亡时依次换下一个并
    /// 回报 recordConnectionFailure；其它策略返回
    /// [resolve(...)] 单元素，保持既有 resolve 兼容。
    /// 调用消费一次选择，不要与 resolve 重复调用。
    public func resolveCandidates(
        policy: String, targetHost: String? = nil,
        context: RuleMatchContext = .none) -> [ProxyNode] {
        lock.lock(); defer { lock.unlock() }
        return resolveCandidatesLocked(
            policy: policy, depth: 0,
            targetHost: targetHost, context: context)
    }

    /// resolveCandidates 的持锁实现：smart/url-test/
    /// fallback/load-balance 组给有序候选；select 组
    /// 穿透到当前选中成员（选中自动组时同样给候选，
    /// 组级 underlying-proxy 逐候选派生）；其余策略
    /// 单元素。去重保序、上限 8，防大组串行重试过久。
    private func resolveCandidatesLocked(
        policy: String, depth: Int,
        targetHost: String?,
        context: RuleMatchContext) -> [ProxyNode] {
        guard depth < 8 else { return [.reject] }
        if let candidates = smartCandidates(
            group: policy, targetHost: targetHost,
            context: context) {
            return Self.cappedCandidates(candidates.map(\.node))
        }
        if let group = _profile.group(named: policy),
           group.kind == .select {
            let members = assembledMembers(of: group)
            let effective = OutboundModeDecider
                .effectiveSelectMember(
                    group: group, profile: _profile,
                    selections: _selections,
                    explicitGroups: _explicitSelectionGroups)
            let chosen = members.contains(effective)
                ? effective
                : (members.first ?? "REJECT")
            var nodes = resolveCandidatesLocked(
                policy: chosen, depth: depth + 1,
                targetHost: targetHost, context: context)
            if let via = group.options["underlying-proxy"] {
                nodes = nodes.map {
                    applyingUnderlyingProxy($0, via: via)
                }
            }
            return Self.cappedCandidates(nodes)
        }
        if let rawGroup = _profile.group(named: policy),
           [.urlTest, .fallback, .loadBalance]
               .contains(rawGroup.kind) {
            return Self.cappedCandidates(
                autoGroupCandidatesLocked(
                    rawGroup, depth: depth,
                    targetHost: targetHost, context: context))
        }
        return [resolve(policy: policy, depth: depth,
                        targetHost: targetHost, context: context)]
    }

    /// url-test/fallback/load-balance 的有序 retry
    /// 候选：首个与 resolve 同口径选中，其余为建连
    /// 失败时的依次替补。成员先逐个 resolve 成代表
    /// 节点（嵌套组取其本次选中，不再展开嵌套候选，
    /// 避免每成员重复消费嵌套组选择）；REJECT 成员
    /// 不进候选（全员 REJECT 时回单元素 REJECT，
    /// 与 resolve 一致）。无延迟/超 timeout 的成员
    /// 垫后作最后替补，不因探活数据缺失被丢弃。
    /// 调用方已持锁。
    private func autoGroupCandidatesLocked(
        _ rawGroup: ProxyGroup, depth: Int,
        targetHost: String?,
        context: RuleMatchContext) -> [ProxyNode] {
        // 临时覆盖（自动组）：与 resolve 同口径，
        // 覆盖成员的候选直接生效，不展开本组。
        if let override = _groupOverrides[rawGroup.name] {
            return resolveCandidatesLocked(
                policy: override, depth: depth + 1,
                targetHost: targetHost, context: context)
        }
        let members = assembledMembers(of: rawGroup)
        guard !members.isEmpty else { return [.reject] }
        let group = preparedGroupLocked(rawGroup, members: members)
        var entries: [(member: String, node: ProxyNode,
                       latency: Int?)] = []
        var firstMember: ProxyNode?
        for member in group.members {
            let node = resolve(policy: member, depth: depth + 1,
                               targetHost: targetHost,
                               context: context)
            if firstMember == nil { firstMember = node }
            guard node.kind != .reject else { continue }
            // 存活延迟：有数据且不超 timeout（秒->毫秒），
            // 与 resolveGroup 三种自动组的判定一致。
            let latency = _latencies[node.name].flatMap { value in
                (group.timeout.map { value < $0 * 1000 } ?? true)
                    ? value : nil
            }
            entries.append((member, node, latency))
        }
        guard !entries.isEmpty else {
            return [firstMember ?? .reject]
        }
        let alive = entries.filter { $0.latency != nil }
        let rest = entries.filter { $0.latency == nil }
        let ordered: [(member: String, node: ProxyNode,
                       latency: Int?)]
        switch group.kind {
        case .urlTest:
            // 延迟升序（同延迟声明序稳定）；tolerance
            // 内保持上次选中在首，与 resolve 一致。
            var sorted = alive.enumerated().sorted {
                ($0.element.latency ?? .max, $0.offset)
                    < ($1.element.latency ?? .max, $1.offset)
            }.map(\.element)
            if let best = sorted.first {
                let tolerance = max(0, group.tolerance ?? 100)
                if tolerance > 0,
                   let last = urlTestLastPick[group.name],
                   let keptIndex = sorted.firstIndex(
                       where: { $0.member == last }),
                   let keptLatency = sorted[keptIndex].latency,
                   let bestLatency = best.latency,
                   keptLatency <= bestLatency + tolerance {
                    let kept = sorted.remove(at: keptIndex)
                    sorted.insert(kept, at: 0)
                }
                urlTestLastPick[group.name] = sorted[0].member
            }
            ordered = sorted + rest
        case .fallback:
            // 存活成员按声明序（首个即 resolve 选中），
            // 无存活时全部可用成员按声明序依次替补。
            ordered = alive + rest
        case .loadBalance:
            // 本次选中（轮询推进一格/粘性命中）置首，
            // 池内其余按轮询序跟随，池外垫后。
            let pool = alive.isEmpty ? entries : alive
            let picked = loadBalancePickLocked(
                group: group,
                pool: pool.map { ($0.member, $0.node) },
                targetHost: targetHost)
            let start = pool.firstIndex {
                $0.member == picked.member
            } ?? 0
            let rotated = Array(pool[start...])
                + Array(pool[..<start])
            let poolMembers = Set(pool.map(\.member))
            ordered = rotated + entries.filter {
                !poolMembers.contains($0.member)
            }
        default:
            ordered = entries
        }
        let via = rawGroup.options["underlying-proxy"]
        return ordered.map {
            applyingUnderlyingProxy($0.node, via: via)
        }
    }

    private static func cappedCandidates(
        _ nodes: [ProxyNode]) -> [ProxyNode] {
        var seen: Set<String> = []
        var result: [ProxyNode] = []
        for node in nodes where seen.insert(node.name).inserted {
            result.append(node)
            if result.count >= 8 { break }
        }
        return result.isEmpty ? [.reject] : result
    }

    // MARK: 固定 5 分钟复测（调度接线）

    /// smart 组本轮应复测的成员：固定 5 分钟一轮
    /// （SmartGroupPolicy.retestInterval，组 interval
    /// 参数无效，由调度层计时并在到期时调用本方法 +
    /// markSmartRetestRound）。成员超过 12 个的常规轮
    /// 只测子集：最常用一半 + 最久未测补齐；manual
    /// 为 true 时测全部。非 smart 组返回空。
    public func smartRetestMembers(
        group name: String, manual: Bool = false,
        now: Date = Date()) -> [String] {
        lock.lock(); defer { lock.unlock() }
        guard let rawGroup = _profile.group(named: name),
              rawGroup.kind == .smart else { return [] }
        let members = assembledMembers(of: rawGroup)
            .filter { isSmartMemberLocked($0) }
        let limit = SmartGroupPolicy.maxMembersPerRetestRound
        guard !manual, members.count > limit else { return members }
        var chosen: Set<String> = []
        let mostUsed = members.sorted {
            let a = _latencyStats[$0], b = _latencyStats[$1]
            if (a?.useCount ?? 0) != (b?.useCount ?? 0) {
                return (a?.useCount ?? 0) > (b?.useCount ?? 0)
            }
            return (a?.lastUsedAt ?? .distantPast)
                > (b?.lastUsedAt ?? .distantPast)
        }
        for member in mostUsed.prefix(limit / 2) {
            chosen.insert(member)
        }
        let leastRecent = members.sorted {
            (_latencyStats[$0]?.lastTestedAt ?? .distantPast)
                < (_latencyStats[$1]?.lastTestedAt ?? .distantPast)
        }
        for member in leastRecent where chosen.count < limit {
            chosen.insert(member)
        }
        return members.filter { chosen.contains($0) }
    }

    /// smart 组是否到固定 5 分钟复测时间（从未复测或
    /// 距上轮已满 retestInterval）。调度层轮询/计时后
    /// 测 smartRetestMembers 并 markSmartRetestRound。
    public func smartRetestDue(
        group name: String, now: Date = Date()) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard _profile.group(named: name)?.kind == .smart
        else { return false }
        guard let last = smartLastRetestRound[name] else {
            return true
        }
        return now.timeIntervalSince(last)
            >= SmartGroupPolicy.retestInterval
    }

    /// 标记 smart 组已完成一轮复测（调度层测完调用）。
    public func markSmartRetestRound(
        group name: String, at: Date = Date()) {
        lock.lock(); defer { lock.unlock() }
        smartLastRetestRound[name] = at
    }

    /// smart 组当前选择展示：近 1 小时最常用成员
    /// （手册：展示的是近期最常用者，不代表每条新
    /// 连接都走它）。无近期使用返回 nil。
    public func smartCurrentSelection(
        group name: String, now: Date = Date()) -> String? {
        lock.lock(); defer { lock.unlock() }
        guard let rawGroup = _profile.group(named: name),
              rawGroup.kind == .smart else { return nil }
        let cutoff = now.addingTimeInterval(
            -SmartGroupPolicy.siteMemoryTTL)
        return assembledMembers(of: rawGroup)
            .filter { isSmartMemberLocked($0) }
            .filter {
                (_latencyStats[$0]?.lastUsedAt ?? .distantPast)
                    > cutoff
            }
            .max {
                (_latencyStats[$0]?.useCount ?? 0)
                    < (_latencyStats[$1]?.useCount ?? 0)
            }
    }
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
        var h = host.lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        let isIP = GeoIPDatabase.isIPAddress(h)
        let cachedEntry = _domainIPs[h]
        let cachedIP = isIP ? h
            : (cachedEntry.flatMap {
                $0.expiresAt > Date() ? $0.ips.first : nil
            })
        // 是否需要 DNS：非 IP、未缓存，且配置含需
        // 解析的 IP 类规则（含规则集/逻辑子规则内，
        // _needsIPResolution 预计算）或
        // requires-resolve 脚本。此前只扫顶层，
        // GEOIP 在规则集内时误报不需解析。
        let needsDNS = !isIP && cachedIP == nil
            && (_needsIPResolution
                || _profile.rules.contains {
                    $0.options["requires-resolve"] == "true"
                })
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
                resolvedIP: cachedIP ?? _domainIPs[h].flatMap {
                    $0.expiresAt > Date() ? $0.ips.first : nil
                },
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
            // 与 App 预计出口同一口径：跳过解析为
            // DIRECT/REJECT 的组（有备选时），不再
            // 全局代理却全网直连（见 OutboundModeDecider）。
            let policy = OutboundModeDecider.globalPolicy(
                profile: _profile, selections: _selections,
                explicitGroups: _explicitSelectionGroups,
                explicitPolicy: _globalPolicy)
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
            // 首次全表读盘在锁外（只发生一次）。
            let loaded = withEngineLockReleased {
                RuleHitCountStore.load()
            }
            if _hitCounts == nil { _hitCounts = loaded }
        }
        return _hitCounts ?? [:]
    }

    /// 重置命中计数（内存 + 持久化一并清）。
    public func resetRuleHitCounts() {
        lock.lock(); defer { lock.unlock() }
        _hitCounts = [:]
        hitsSinceSave = 0
        hitSaveLock.lock()
        hitSaveGeneration += 1
        hitSavePending = nil
        hitSaveLock.unlock()
        // 排空在途异步保存后再清，避免旧快照复活。
        hitSaveQueue.sync { RuleHitCountStore.save([:]) }
    }

    /// 立即落盘命中计数（断开/切配置时调用，不受
    /// 5 秒节流；无待写时为空操作）。
    public func flushRuleHitCounts() {
        lock.lock(); defer { lock.unlock() }
        guard let counts = _hitCounts else { return }
        hitSaveLock.lock()
        let hasPending = hitSavePending != nil
        hitSavePending = nil
        hitSaveLock.unlock()
        guard hitsSinceSave > 0 || hasPending else { return }
        hitsSinceSave = 0
        hitSaveQueue.sync { RuleHitCountStore.save(counts) }
        hitSaveLock.lock()
        lastHitSaveAt = Date()
        hitSaveLock.unlock()
    }

    func recordHitLocked(ruleRaw: String) {
        if _hitCounts == nil {
            let loaded = withEngineLockReleased {
                RuleHitCountStore.load()
            }
            if _hitCounts == nil { _hitCounts = loaded }
        }
        // raw 通常无首尾空白，免 trimming 分配。
        let key = (ruleRaw.first?.isWhitespace == true
                   || ruleRaw.last?.isWhitespace == true)
            ? ruleRaw.trimmingCharacters(in: .whitespaces)
            : ruleRaw
        guard !key.isEmpty else { return }
        if _hitCounts?[key] == nil,
           (_hitCounts?.count ?? 0) >= 4096 {
            return  // 表满后只计已有规则，防膨胀
        }
        _hitCounts?[key, default: 0] += 1
        hitsSinceSave += 1
        // 每 16 次递交快照异步落盘，且两次写盘至少
        // 间隔 5 秒：此前虽已异步，突发流量下仍可
        // 每 16 次命中触发一次全表读-改-写。节流期内
        // 只更新待写快照（合并为最新一份），到期由
        // 已排的 drain 写出；flush/reset 不受节流。
        // 进程被杀最多丢约 5 秒内计数增量。
        if hitsSinceSave >= Self.hitSaveBatchSize,
           let counts = _hitCounts {
            hitsSinceSave = 0
            hitSaveLock.lock()
            hitSavePending = counts
            let generation = hitSaveGeneration
            let shouldSchedule = !hitSaveScheduled
            if shouldSchedule { hitSaveScheduled = true }
            let delay = Self.hitSaveDelay(
                now: Date(), lastSave: lastHitSaveAt,
                minInterval: Self.hitSaveMinInterval)
            hitSaveLock.unlock()
            if shouldSchedule {
                hitSaveQueue.asyncAfter(
                    deadline: .now() + delay) { [weak self] in
                    self?.drainHitSaves(generation: generation)
                }
            }
        }
    }

    private func drainHitSaves(generation: Int) {
        while true {
            hitSaveLock.lock()
            guard generation == hitSaveGeneration,
                  let counts = hitSavePending else {
                hitSavePending = nil
                hitSaveScheduled = false
                hitSaveLock.unlock()
                return
            }
            // 节流期内新快照到达：等满间隔再写最新一份。
            let delay = Self.hitSaveDelay(
                now: Date(), lastSave: lastHitSaveAt,
                minInterval: Self.hitSaveMinInterval)
            if delay > 0 {
                hitSaveLock.unlock()
                hitSaveQueue.asyncAfter(
                    deadline: .now() + delay) { [weak self] in
                    self?.drainHitSaves(generation: generation)
                }
                return
            }
            hitSavePending = nil
            lastHitSaveAt = Date()
            hitSaveLock.unlock()
            RuleHitCountStore.save(counts)
        }
    }

    // MARK: load-balance 粘性表节流落盘

    /// 递交一条粘性记录异步批量落盘（调用方持引擎锁，
    /// 本方法只动待写表，不做 IO）：攒满 32 条立即写，
    /// 否则 2 秒后合并写；期间新条目并入同一批。
    func scheduleStickySave(key: String, member: String) {
        stickySaveLock.lock()
        stickySavePending[key] = member
        let shouldSchedule = !stickySaveScheduled
        if shouldSchedule { stickySaveScheduled = true }
        let delay: TimeInterval =
            stickySavePending.count >= Self.stickySaveBatchSize
            ? 0 : Self.stickySaveDelay
        stickySaveLock.unlock()
        if shouldSchedule {
            stickySaveQueue.asyncAfter(
                deadline: .now() + delay) { [weak self] in
                self?.drainStickySaves()
            }
        }
    }

    private func drainStickySaves() {
        stickySaveLock.lock()
        let batch = stickySavePending
        stickySavePending = [:]
        stickySaveScheduled = false
        stickySaveLock.unlock()
        guard !batch.isEmpty else { return }
        LoadBalanceStickyStore.saveBatch(batch)
    }

    /// 立即落盘粘性表待写条目（断开/切配置时调用；
    /// 无待写时为空操作）。已排的延迟 drain 之后
    /// 触发时待写为空，不重复写。
    public func flushLoadBalanceSticky() {
        stickySaveLock.lock()
        let batch = stickySavePending
        stickySavePending = [:]
        stickySaveLock.unlock()
        guard !batch.isEmpty else { return }
        stickySaveQueue.sync {
            LoadBalanceStickyStore.saveBatch(batch)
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
        saveBatch([stickyKey: member])
    }
    /// 批量写：整批只做一次全表读-改-写（节流合并后
    /// 由引擎异步队列调用，不在决策锁内）。
    public static func saveBatch(_ batch: [String: String]) {
        guard !batch.isEmpty else { return }
        SharedFileCoordinator.withLock {
            var entries = loadEntries()
            let now = Date()
            for (stickyKey, member) in batch {
                entries[stickyKey] = Entry(member: member,
                                           updatedAt: now)
            }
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
