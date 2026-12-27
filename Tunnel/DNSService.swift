import Foundation
import Network

// MARK: - DNS 服务（隧道内 DNS 拦截处理）
//
// 数据路径：系统/应用发往 UDP 53 的查询进入 TUN 后由 UDPRelay 转交本服务，
// 本服务返回完整 DNS 响应报文，UDPRelay 再封装成 IP/UDP 包回写 TUN
// （源地址伪装成客户端原本查询的 DNS 服务器地址）。
//
// 处理顺序：
// 1. 解析报文；畸形包 / 响应包（QR=1）直接丢弃（返回 nil）。
// 2. 按问题域名做规则决策（RuleEngine.decision）：
//    - REJECT → NXDOMAIN 应答（广告/追踪域名快速失败，不发上游查询）。
// 3. Fake-IP 开启（[General] fake-ip=true，默认关）且决策非 DIRECT 时：
//    - A 查询 → 分配假 IP 应答，真实解析推迟到连接建立时由代理端完成，
//      域名不经本地 DNS 泄漏，IP-CIDR 规则对这类域名不生效（已知取舍，
//      与 Surge 增强模式一致）；
//    - AAAA / HTTPS / SVCB 查询 → NOERROR 空应答（NODATA），迫使客户端
//      走 IPv4 假 IP，避免真实 IPv6 地址与 HTTPS 记录的 IP hint 绕过分流；
//    - 其它类型（TXT/MX/…）→ 转发上游真实查询。
//    DIRECT 域名不发假 IP：直连需要真实地址，且其 DNS 本就应本地解析。
//    若决策在查询后变化（切组等），UDPRelay 凭假 IP 还原域名后重新决策，
//    DIRECT 时以域名直连（系统解析），不依赖假 IP 本身。
// 4. 其余查询转发上游：
//    - 配置了 encrypted-dns-server（DoH）→ 先走加密链
//      （DoH/DoH3/DoT/DoQ，RFC 8484 等）；全部失败回退
//      明文 dns-server，再失败兜底公共 DNS 并 warnOnce
//      明示降级——真机曾加密上游不通即全网 DNS 黑洞
//      （已连接但无任何请求/DNS 记录），可用性优先，
//      降级不静默、日志可查。
//    - 否则按 dns-server 列表顺序逐个 UDP 查询，首个有效响应胜出；
//      未配置时用 8.8.8.8 兜底。
//    - 上游查询由扩展进程直接发出，不进入自身隧道（Packet Tunnel
//      Provider 的流量天然绕过隧道），故无回环；DoH 的主机名也由系统
//      在隧道外解析。注意这意味着 DNS 上游本身不经代理节点——与 Surge
//      dns-server 的语义一致（需要防污染请用 DoH 或 Fake-IP）。
//
// 5. 每条应答（含 REJECT 静默丢弃）记录 DNSResolutionRecord
//    供诊断溯源（来源/上游/耗时/答案）：热路径只入内存环形
//    缓冲，后台限频批量落盘 DNSResolutionLog（见下方常量），
//    不在查询路径做文件/UserDefaults IO。
//
// 与现有路径的冲突与开关：默认（fake-ip 关、无 DoH）时本服务只是把
// 原本进入 TUN 后被丢弃的 DNS 包转发到配置的 dns-server 并回填响应，
// 修复 MVP 下「非系统代理流量 DNS 黑洞」的问题，不改变系统 HTTP 代理
// 路径的行为。Fake-IP 默认关，因为它改变解析结果语义（客户端拿到假
// 地址），须用户显式开启；开启后 NEDNSSettings 指向虚拟 DNS 地址，
// 见 PacketTunnelProvider 的设计说明。

final class DNSService {

    /// 虚拟 DNS 地址：NEDNSSettings 指向它时，查询包的目的地址即此 IP，
    /// 进入 TUN 后由 UDPRelay 拦截处理；它本身不是真实主机。
    /// 选址铁律（1.0.4 修黑洞）：不得等于 tunnelRemoteAddress
    /// （系统自动把隧道服务器地址排除出 TUN，查询永不进隧道），
    /// 不得落在 excludedRoutes 私网段内（excluded 压过 included，
    /// 长前缀反压不成立）。198.20.0.1 在 benchmarking 段，
    /// 与 Fake-IP 198.18/16、Ponte 198.19/16 均不重叠。
    static let virtualDNSAddress = "198.20.0.1"
    /// TUN 接口地址（与虚拟 DNS 同 /24）。
    static let tunnelInterfaceAddress = "198.20.0.2"
    /// 隧道服务器占位地址：只作展示/系统排除对象，
    /// 不承载业务。TEST-NET-1 文档段，永不与真实主机冲突，
    /// 且与虚拟 DNS/接口地址完全分离。
    static let tunnelRemoteAddress = "192.0.2.1"

    /// 热重载快照：config/[DNS Rule]/[Host]/Fake-IP/
    /// Ponte 池/DNS 脚本引擎整组原子替换（stateLock
    /// 保护，读者取整份快照不混新旧）。此前这些是
    /// 启动期 let，改上游/Fake-IP/[Host] 须重启隧道；
    /// 现 reload(profile:config:) 不重启生效：
    /// - 上游/加密 DNS/always-real-ip 等 config 字段
    ///   下一查询即用新值（在途查询的上游重试亦读
    ///   新 config，Host/Fake-IP 判定用查询开始时
    ///   快照，不中途换池）；
    /// - Fake-IP 网段不变保留同一池（已发假 IP 映射
    ///   不丢）；网段变更/关闭换新池，旧假 IP 无法
    ///   还原（客户端重新查询恢复），日志明示；
    /// - 响应缓存整表失效 + generation 递增，在途
    ///   旧查询完成时不再回写缓存（防旧上游/旧
    ///   [Host] 答案复活）。
    /// NEDNSSettings 虚拟 DNS 指向与 TUN 路由是
    /// 隧道网络设置，热重载不重设：hasExplicitDNS
    /// Settings 开关变化、或新 Fake-IP 网段落在
    /// excluded 私网段内时仍需重启（调用方日志）。
    private struct Snapshot {
        var config: DNSConfig
        var dnsRuleEngine: DNSRuleEngine?
        var hostMatcher: HostMatcher
        var fakeIPPool: FakeIPPool?
        var ponteFakeIPPool: FakeIPPool?
        var scriptEngine: ScriptEngine?
        var cacheKeyPrefix: String
        var generation: Int
    }
    private let stateLock = NSLock()
    private var snapshot: Snapshot

    private func currentSnapshot() -> Snapshot {
        stateLock.lock(); defer { stateLock.unlock() }
        return snapshot
    }

    /// 引导主机豁免：节点 host、订阅（policy-path/
    /// 远程规则集）主机、加密 DNS（DoH/DoH3/DoT/DoQ/
    /// DNS-TCP）与明文上游主机本身必须真实解析——
    /// 给它们发 Fake-IP 会让拨号目标变成假地址回环，
    /// 被规则/[DNS Rule] REJECT 则节点/订阅/DoH
    /// 永远连不上（广告规则误伤自家引导域名是
    /// 常见配置事故）。仅精确匹配主机名本身，
    /// 子域不豁免；节点 sni/host 伪装域名不豁免
    /// （那不是拨号目标，豁免等于放行伪装站）。
    /// [Host] 显式映射仍优先（在 resolve 更早处理），
    /// 豁免只跳过 REJECT 与 Fake-IP、照常上游真实查。
    private func isBootstrapExempt(
        domain rawDomain: String, snap: Snapshot) -> Bool {
        var domain = rawDomain.lowercased()
        while domain.hasSuffix(".") { domain.removeLast() }
        let key = "\(engine.profileGeneration)|\(snap.generation)"
        breakerLock.lock()
        if let cached = exemptCache, cached.key == key {
            let hit = cached.hosts.contains(domain)
            breakerLock.unlock()
            return hit
        }
        breakerLock.unlock()
        var hosts: Set<String> = []
        func add(_ raw: String?) {
            guard let raw else { return }
            var host = raw.trimmingCharacters(in: .whitespaces)
                .lowercased()
            while host.hasSuffix(".") { host.removeLast() }
            if host.hasPrefix("["), host.hasSuffix("]") {
                host = String(host.dropFirst().dropLast())
            }
            if !host.isEmpty { hosts.insert(host) }
        }
        let profile = engine.profile
        for node in profile.proxies {
            add(node.host)
            // WireGuard 等 endpoint 选项形如 host:port
            // 或 [v6]:port，取主机部分。
            if let endpoint = node.options["endpoint"] {
                let trimmed = endpoint.trimmingCharacters(
                    in: .whitespaces)
                if trimmed.hasPrefix("["),
                   let close = trimmed.firstIndex(of: "]") {
                    add(String(trimmed[...close]))
                } else if let colon = trimmed.lastIndex(of: ":"),
                          Int(trimmed[trimmed.index(
                              after: colon)...]) != nil {
                    add(String(trimmed[..<colon]))
                } else {
                    add(trimmed)
                }
            }
        }
        for group in profile.groups {
            if let path = group.policyPath {
                add(URL(string: path)?.host)
            }
        }
        for rule in profile.rules
        where rule.type == "RULE-SET"
            || rule.type == "DOMAIN-SET" {
            add(URL(string: rule.value)?.host)
        }
        let config = snap.config
        for url in config.dohURLs { add(url.host) }
        for endpoint in config.doh3Endpoints { add(endpoint.host) }
        for endpoint in config.dotEndpoints { add(endpoint.host) }
        for endpoint in config.doqEndpoints { add(endpoint.host) }
        for server in config.tcpServers { add(server.host) }
        for server in config.servers { add(server.host) }
        breakerLock.lock()
        exemptCache = (key, hosts)
        breakerLock.unlock()
        return hosts.contains(domain)
    }

    var config: DNSConfig { currentSnapshot().config }
    var dnsRuleEngine: DNSRuleEngine? {
        currentSnapshot().dnsRuleEngine
    }
    /// Fake-IP 映射池；fake-ip 未开启或网段非法时为 nil。
    /// UDPRelay 凭它把目的假 IP 还原成域名。
    var fakeIPPool: FakeIPPool? {
        currentSnapshot().fakeIPPool
    }
    /// Ponte <name>.sgponte 专用假 IP 池（198.19.0.0/16，
    /// 与默认 Fake-IP 198.18 段分开）：peer 真实地址只
    /// 在 Rust netmap 内，Swift 侧无从应答，故恒以假 IP
    /// 应答、连接时凭映射还原域名再经 DEVICE: 拨号
    /// （MagicDNS 解析 peer）。仅 Ponte 有承载节点时建。
    var ponteFakeIPPool: FakeIPPool? {
        currentSnapshot().ponteFakeIPPool
    }

    private let engine: RuleEngine
    private var hostMatcher: HostMatcher {
        currentSnapshot().hostMatcher
    }
    private var scriptEngine: ScriptEngine? {
        currentSnapshot().scriptEngine
    }
    private let dohSession: URLSession
    /// skip-cert-verification 专用 DoH 会话（仅配置
    /// 显式要求时使用，默认会话仍严格校验）。
    private let dohSkipCertSession: URLSession
    /// DoH 会话按并用模式缓存：URLSession 的
    /// multipathServiceType 在配置期固定，SSID/全局
    /// 并用设置变化后按当前模式取会话（至多
    /// off/wifi-assist/always × 是否跳过证书校验）。
    private var dohSessions: [String: URLSession] = [:]
    private let dohSessionsLock = NSLock()
    /// 明文 TCP 重查超时（秒，TC 截断回退）。UDP 重发
    /// 策略见 Core DNSUpstreamPolicy（1/2/4 秒重发、
    /// 6 秒截止）；上游列表逐个尝试，总耗时上限 ≈
    /// 服务器数 × 截止，配置多个服务器时注意。
    private let upstreamTCPTimeout: TimeInterval = 5
    private let dohTimeout: TimeInterval = 5
    /// 加密 DNS 链总截止：DoH/DoH3/DoT/DoQ/TCP
    /// 全部端点串行尝试的总预算（旧实现每端点
    /// 各 5 秒，配 4 个端点最坏 20 秒，客户端
    /// 早已超时重试、查询堆积）。单次尝试上限
    /// 取剩余预算。降级回退另有同等预算封顶。
    static let encryptedTotalDeadline: TimeInterval = 4
    static let fallbackTotalDeadline: TimeInterval = 4
    /// 加密链熔断：整链失败后打开熔断，窗口内
    /// 查询直接降级不逐个烧超时；到期放行单个
    /// 半开探针，成功闭合、失败按退避重开
    /// （30s 起、翻倍、上限 120s）。上游配置
    /// 指纹变化（热重载换服务器）立即重置。
    private let breakerLock = NSLock()
    private var breakerOpenUntil: Date?
    private var breakerProbeInFlight = false
    private var breakerBackoff: TimeInterval = 30
    private var breakerFingerprint: String?
    /// 明文 DNS 熔断（按上游服务器列表指纹分开记）：
    /// 整列明文上游全部失败后打开，窗口内同列查询
    /// 立即抛错走既有降级（公共兜底/system/SERVFAIL），
    /// 不再每查询串行烧满超时；到期放行单个半开
    /// 探针，成功闭合、失败退避重开（10s 起、翻倍、
    /// 上限 60s）。与加密链熔断同一套语义，见
    /// queryPlainWithTCFallback 的门控。
    private struct PlainBreaker {
        var openUntil: Date?
        var probeInFlight = false
        var backoff: TimeInterval = 10
    }
    private var plainBreakers: [String: PlainBreaker] = [:]
    /// 引导主机豁免集缓存（节点 host/订阅/加密 DNS
    /// 主机，见 isBootstrapExempt）：以 profile 世代
    /// + 快照世代为键，配置不变时不逐查询重建
    /// （节点可达数千）。breakerLock 保护。
    private var exemptCache: (key: String,
                              hosts: Set<String>)?
    /// DNS 响应缓存（key 含上游指纹|域名|类型，见
    /// cacheKeyPrefix；TTL 取响应最小 TTL 上限 3600s，
    /// 命中时按已存时长递减各记录 TTL）+ 统计。
    /// queryType/source/upstream 供 LocalAPI
    /// /v1/dns/cache 明细展示；域名不另存（key 与
    /// 应答问题段已有，明细展示时从问题段还原），
    /// 每条少一份域名串常驻。条数上限按内存档位
    /// （MemoryBudget.Tier.dnsCacheMaxEntries，常态
    /// 192 条）；query 只在 TTL≥20s（预取规划器
    /// 最低门槛）时保存，短 TTL 条目不存用不上的
    /// 查询副本。
    private var dnsCache: [String: (response: Data, expiry: Date,
                                    query: Data, ttl: TimeInterval,
                                    storedAt: Date,
                                    queryType: UInt16,
                                    source: String,
                                    upstream: String?)] = [:]

    /// 普通路径缓存 key 前缀：上游配置指纹（快照内
    /// 预计算，热重载随 config 一起换）。换上游
    /// （dns-server/DoH/system 等）后旧答案不串用；
    /// ROUTE 路径另用 route:<服务器名> 前缀隔离，
    /// 不入共享缓存（见 resolve）。
    private var cacheKeyPrefix: String {
        currentSnapshot().cacheKeyPrefix
    }

    private static func makeCacheKeyPrefix(
        config: DNSConfig) -> String {
        var parts: [String] = []
        if config.useSystemServers { parts.append("system") }
        parts += config.servers.map { "\($0.host):\($0.port)" }
        parts += config.dohURLs.map { "doh:\($0.host ?? "?")" }
        parts += config.doh3Endpoints.map {
            "doh3:\($0.host):\($0.port)"
        }
        parts += config.dotEndpoints.map {
            "dot:\($0.host):\($0.port)"
        }
        parts += config.doqEndpoints.map {
            "doq:\($0.host):\($0.port)"
        }
        parts += config.tcpServers.map {
            "tcp:\($0.host):\($0.port)"
        }
        return parts.isEmpty ? "default"
            : parts.joined(separator: ",")
    }
    /// 预取状态：进行中 key 集 + 每 key 上次预取时刻（限频）。
    private var prefetchInFlight: Set<String> = []
    private var prefetchLastAt: [String: Date] = [:]
    /// 最近一条缓存的 upstream 串（cacheLock 保护）：
    /// 同一上游的条目共享同一 String 存储（CoW），
    /// 不再每条复制一份上游主机名常驻。
    private var lastCachedUpstream: String?
    private(set) var prefetchCount = 0
    /// GEOIP/IP 规则域名预解析状态（cacheLock 保护）：
    /// Fake-IP 应答后后台以配置上游查 A+AAAA 回填
    /// 引擎缓存，连接阶段决策即可判定 GEOIP/
    /// IP-CIDR/IP-CIDR6（此前 Fake-IP 域名恒无真实
    /// 地址，IP 类规则在连接阶段恒跳过）。并发
    /// 上限 8、同域名 60 秒内只预解析一次；同步
    /// 解析器（连接决策触发）等待进行中预解析的
    /// 信号量在此登记，有界等待见
    /// installRuleEngineResolver。
    private var geoPreResolveInFlight: Set<String> = []
    private var geoPreResolveLastAt: [String: Date] = [:]
    private var geoPreResolveWaiters:
        [String: GeoPreResolveWaiter] = [:]

    /// 预解析完成广播：同域名可有多个连接决策
    /// 同步等待，信号量只唤醒一个不够，用条件
    /// 变量 broadcast 全部唤醒；已完成时后到
    /// 等待者立即返回。
    final class GeoPreResolveWaiter: @unchecked Sendable {
        private let condition = NSCondition()
        private var done = false
        private var failed = false
        /// 等待完成返回 (是否完成, 是否确已失败)：
        /// 超时未完成与解析失败须区分（前者跳过
        /// IP 规则、后者走 dns-failed 语义）。
        func wait(timeout: TimeInterval)
            -> (done: Bool, failed: Bool) {
            condition.lock()
            if !done {
                _ = condition.wait(
                    until: Date().addingTimeInterval(timeout))
            }
            let result = (done, failed)
            condition.unlock()
            return result
        }
        func signal(failed: Bool = false) {
            condition.lock()
            done = true
            self.failed = failed
            condition.broadcast()
            condition.unlock()
        }
    }
    static let geoPreResolveMaxConcurrent = 8
    static let geoPreResolveMinInterval: TimeInterval = 60
    /// 连接决策同步等待预解析的上限：GEOIP 判定
    /// 值得等一次上游往返，但不能让上游故障把
    /// 每条新连接拖到 DNS 总截止（数秒）；超时
    /// 按未解析跳过 IP 规则、后台预解析完成后
    /// 后续连接命中缓存。
    static let geoPreResolveSyncWait: TimeInterval = 0.8
    private let cacheLock = NSLock()
    /// 缓存世代（cacheLock 保护）：flush/热重载递增，
    /// 旧世代在途查询的 storeCache 丢弃。
    private var cacheGeneration = 0
    private(set) var cacheHits = 0
    private(set) var cacheMisses = 0
    private(set) var upstreamQueries = 0
    /// 并发查询上限：超限直接丢弃（客户端会重试），防止 DNS 洪泛
    /// 把扩展内存/连接数打满。丢弃日志限频（10 秒一条，附抑制数）。
    static let maxConcurrentQueries = 64
    /// 单个查询报文上限（EDNS 查询通常 < 1232 字节）。
    static let maxQueryBytes = 4096
    /// DoH 响应上限（DNS 报文 16 位长度上限）。
    static let maxDoHResponseBytes = 64 * 1024
    private let gateLock = NSLock()
    private var inFlight = 0
    private var droppedOverLimit = 0
    private var lastDropLog = Date.distantPast
    /// 高频失败限流日志（上游/Host/脚本失败随查询出现）。
    private let rateLogger = RateLimitedLogger()
    /// 上游明文查询共用回调队列（此前每查询新建
    /// DispatchQueue；并发队列回调互不阻塞，
    /// OnceContinuation 保证单次 resume）。
    private static let upstreamQueue = DispatchQueue(
        label: "com.example.orbit.dns-upstream",
        qos: .userInitiated, attributes: .concurrent)

    // MARK: DNS 解析记录（诊断溯源，热路径限频）

    /// 待落盘记录环形缓冲上限：超限丢最旧并计数。
    /// 每条记录仅域名/类型/来源/上游/至多 8 个答案/耗时；
    /// 落盘每 2 秒批量 64 条，128 条已容两个落盘周期
    /// 的突发（此前 256 条纯属诊断数据常驻翻倍）。
    static let resolutionLogPendingCapacity = 128
    /// 单次落盘批量与间隔：DNSResolutionLog.record 为
    /// 全量读-改-写（环形上限 500），逐条同步调用会把
    /// 查询热路径拖进 UserDefaults IO；故后台 utility 队列
    /// 每 2 秒至多落盘 64 条，突发查询先入环形缓冲排队，
    /// 持续洪泛时丢最旧（计数，停止时汇总 debug 日志）。
    static let resolutionLogFlushBatch = 64
    static let resolutionLogFlushInterval: TimeInterval = 2
    private let resolutionLogLock = NSLock()
    private var pendingResolutionRecords: [DNSResolutionRecord] = []
    private var resolutionLogFlushScheduled = false
    private var resolutionLogStopped = false
    private var droppedResolutionRecords = 0
    private let resolutionLogQueue = DispatchQueue(
        label: "com.example.orbit.dns-resolution-log",
        qos: .utility)

    /// 一次解析的结局：应答报文（nil = 静默丢弃）+ 溯源。
    /// source 为 nil 表示无可归因来源（如上游未配置的
    /// SERVFAIL）：解析溯源记录不记（避免误标来源），
    /// 但 explain 流量记录照记（失败原因如实）。
    /// detail/policy/ruleLabel/explicitFailure 为
    /// explain 落盘字段：detail 是规则决策精确字段
    /// （仅走决策的分支有，缓存/[Host] 命中不为
    /// 记录额外决策、不消费 smart/load-balance
    /// 选择），policy 是实际 DNS 出口（上游/本地/
    /// REJECT/假 IP 对应节点），explicitFailure 是
    /// 调用方已知的原始失败原因。
    private struct ResolutionOutcome {
        var response: Data?
        var source: DNSResolutionSource?
        var upstream: String?
        var detail: DecisionDetail?
        var policy: String?
        var ruleLabel: String?
        var explicitFailure: String?
        init(_ response: Data?,
             source: DNSResolutionSource? = nil,
             upstream: String? = nil) {
            self.response = response
            self.source = source
            self.upstream = upstream
        }
        func explained(
            detail: DecisionDetail? = nil,
            policy: String? = nil,
            ruleLabel: String? = nil,
            explicitFailure: String? = nil
        ) -> ResolutionOutcome {
            var copy = self
            if let detail { copy.detail = detail }
            if let policy { copy.policy = policy }
            if let ruleLabel { copy.ruleLabel = ruleLabel }
            if let explicitFailure {
                copy.explicitFailure = explicitFailure
            }
            return copy
        }
    }

    /// 上游查询成功结果（报文 + 实际命中的上游溯源）。
    private struct UpstreamResult {
        var data: Data
        var source: DNSResolutionSource
        var upstream: String
        /// 降级结果（加密失败回退明文/system/公共
        /// 兜底）：可用但不入响应缓存——降级答案
        /// 可能被污染/与加密上游不一致，缓存后
        /// 加密恢复了还继续喂旧降级答案。
        var degraded: Bool = false
        func markedDegraded() -> UpstreamResult {
            var copy = self
            copy.degraded = true
            return copy
        }
    }

    /// 上游全部失败：携带最后尝试的上游溯源，
    /// 供 SERVFAIL 应答仍可记录来源/上游/耗时。
    private struct UpstreamFailure: Error, CustomStringConvertible {
        var underlying: Error
        var source: DNSResolutionSource?
        var upstream: String?
        var description: String { "\(underlying)" }
    }

    /// 上游描述：仅 host[:port]，不含 URL path/query/凭据。
    private static func upstreamDescription(host: String,
                                            port: Int?) -> String {
        let wrapped = host.contains(":") && !host.hasPrefix("[")
            ? "[\(host)]" : host
        return port.map { "\(wrapped):\($0)" } ?? wrapped
    }

    private static func queryTypeName(_ type: UInt16) -> String {
        switch type {
        case DNSRecordType.a: return "A"
        case DNSRecordType.ns: return "NS"
        case DNSRecordType.cname: return "CNAME"
        case DNSRecordType.soa: return "SOA"
        case DNSRecordType.ptr: return "PTR"
        case DNSRecordType.mx: return "MX"
        case DNSRecordType.txt: return "TXT"
        case DNSRecordType.aaaa: return "AAAA"
        case DNSRecordType.srv: return "SRV"
        case DNSRecordType.svcb: return "SVCB"
        case DNSRecordType.https: return "HTTPS"
        case DNSRecordType.any: return "ANY"
        default: return "TYPE\(type)"
        }
    }

    /// 记录一条应答（handle 单点调用）：explain
    /// 流量记录（TrafficStore，三字段齐全）+
    /// 解析溯源记录（环形缓冲，后台限频落盘）。
    /// 只解析已拿到的应答抽答案/rcode，不为记录
    /// 额外发起解析；两类存储均有界（流量记录
    /// 200 条环形 + 待写批上限，溯源 256/500）。
    private func recordResolution(domain: String,
                                  queryType: UInt16,
                                  outcome: ResolutionOutcome,
                                  queryBytes: Int,
                                  startedAt: DispatchTime,
                                  startedDate: Date) {
        let elapsedMs = Int(
            (DispatchTime.now().uptimeNanoseconds
                - startedAt.uptimeNanoseconds) / 1_000_000)
        let summary = DNSExplain.summarize(
            response: outcome.response,
            source: outcome.source,
            upstream: outcome.upstream,
            explicitFailure: outcome.explicitFailure)
        // explain 流量记录：每条已解析出域名的
        // DNS 请求都记（含 SERVFAIL/静默丢弃）。
        let policy = outcome.policy
            ?? (outcome.source == .rejected
                ? "REJECT"
                : (outcome.upstream ?? "local"))
        let upload = Int64(queryBytes)
        let download = Int64(outcome.response?.count ?? 0)
        if let detail = outcome.detail {
            TrafficStore.append(detail.makeRecord(
                time: startedDate, host: domain, port: 53,
                policy: policy,
                outboundKind: outcome.source == .rejected
                    ? "reject" : "dns",
                upload: upload, download: download,
                failed: summary.failed,
                failureReason: summary.failureReason,
                dnsResultOverride: summary.dnsResult,
                durationMsOverride: elapsedMs))
        } else {
            let ruleLabel = outcome.ruleLabel
                ?? Self.dnsRuleLabel(source: outcome.source)
            TrafficStore.append(TrafficRecord(
                time: startedDate, host: domain, port: 53,
                rule: ruleLabel, policy: policy,
                upload: upload, download: download,
                failed: summary.failed,
                ruleType: "DNS",
                ruleValue: Self.queryTypeName(queryType),
                rulePolicy: policy,
                policyChain: [policy],
                outboundKind: outcome.source == .rejected
                    ? "reject" : "dns",
                dnsResult: summary.dnsResult,
                failureReason: summary.failureReason,
                durationMs: elapsedMs))
        }
        // 解析溯源记录：无来源不记（避免误标）。
        guard let source = outcome.source else { return }
        let answers = outcome.response
            .flatMap { try? DNSPacket.parse($0) }?
            .answers.prefix(8)
            .map { $0.ipString ?? Self.queryTypeName($0.type) }
            ?? []
        let record = DNSResolutionRecord(
            domain: String(domain.prefix(253)),
            queryType: Self.queryTypeName(queryType),
            source: source,
            upstream: outcome.upstream.map {
                String($0.prefix(128))
            },
            answers: answers,
            elapsedMs: elapsedMs,
            dnsResult: summary.dnsResult,
            failureReason: summary.failureReason,
            durationMs: elapsedMs)
        resolutionLogLock.lock()
        if resolutionLogStopped {
            droppedResolutionRecords += 1
            resolutionLogLock.unlock()
            return
        }
        pendingResolutionRecords.append(record)
        if pendingResolutionRecords.count
            > Self.resolutionLogPendingCapacity {
            let overflow = pendingResolutionRecords.count
                - Self.resolutionLogPendingCapacity
            pendingResolutionRecords.removeFirst(overflow)
            droppedResolutionRecords += overflow
        }
        let shouldSchedule = !resolutionLogFlushScheduled
        if shouldSchedule { resolutionLogFlushScheduled = true }
        resolutionLogLock.unlock()
        if shouldSchedule { scheduleResolutionLogFlush() }
    }

    /// 无规则决策分支的 explain 规则标签（按来源）。
    private static func dnsRuleLabel(
        source: DNSResolutionSource?) -> String {
        switch source {
        case .cache: return "DNS-CACHE"
        case .hosts: return "DNS-HOST"
        case .fakeIP: return "DNS-FAKE-IP"
        case .script: return "DNS-SCRIPT"
        case .rejected: return "DNS-REJECT"
        case .upstreamPlain: return "DNS-UPSTREAM"
        case .upstreamDoH: return "DNS-DOH"
        case .upstreamDoT: return "DNS-DOT"
        case .upstreamDoQ: return "DNS-DOQ"
        case nil: return "DNS"
        }
    }

    /// 同步排空待落盘记录（provider message 回拉
    /// 前调用：不排空则最近 2 秒的记录不在快照
    /// 里，用户刚产生解析就导出仍看不到）。
    func flushResolutionRecordsNow() {
        resolutionLogLock.lock()
        let batch = pendingResolutionRecords
        pendingResolutionRecords.removeAll()
        resolutionLogLock.unlock()
        DNSResolutionLog.recordBatch(batch)
    }

    private func scheduleResolutionLogFlush() {
        resolutionLogQueue.asyncAfter(
            deadline: .now() + Self.resolutionLogFlushInterval
        ) { [weak self] in
            self?.flushResolutionRecords()
        }
    }

    /// 后台批量落盘一波（至多 flushBatch 条）；
    /// 仍有积压则隔一个间隔再排一波，形成限频。
    private func flushResolutionRecords() {
        resolutionLogLock.lock()
        resolutionLogFlushScheduled = false
        let batch = Array(pendingResolutionRecords
            .prefix(Self.resolutionLogFlushBatch))
        pendingResolutionRecords.removeFirst(batch.count)
        resolutionLogLock.unlock()
        // 落盘在锁外：record 内部有跨进程文件协调锁，
        // 不得与缓冲锁嵌套。
        DNSResolutionLog.recordBatch(batch)
        resolutionLogLock.lock()
        let shouldReschedule = !pendingResolutionRecords.isEmpty
            && !resolutionLogStopped
            && !resolutionLogFlushScheduled
        if shouldReschedule { resolutionLogFlushScheduled = true }
        resolutionLogLock.unlock()
        if shouldReschedule { scheduleResolutionLogFlush() }
    }

    /// 尝试占一个并发槽；满返回 false。
    private func acquireSlot() -> Bool {
        gateLock.lock(); defer { gateLock.unlock() }
        guard inFlight < Self.maxConcurrentQueries else { return false }
        inFlight += 1
        return true
    }
    private func releaseSlot() {
        gateLock.lock(); defer { gateLock.unlock() }
        inFlight = max(0, inFlight - 1)
    }
    private func logDropRateLimited(_ message: String) {
        gateLock.lock()
        droppedOverLimit += 1
        let now = Date()
        let shouldLog = now.timeIntervalSince(lastDropLog) >= 10
        let suppressed = droppedOverLimit
        if shouldLog {
            lastDropLog = now
            droppedOverLimit = 0
        }
        gateLock.unlock()
        if shouldLog {
            OrbitLog.warn(.dns, "\(message)（累计丢弃 \(suppressed) 个）")
        }
    }

    init(engine: RuleEngine, config: DNSConfig) {
        self.engine = engine
        self.snapshot = Self.makeSnapshot(
            engine: engine, profile: engine.profile,
            config: config, previous: nil, generation: 0)
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.timeoutIntervalForRequest = dohTimeout
        sessionConfig.timeoutIntervalForResource = dohTimeout
        // 不走系统代理：扩展内本地代理是给系统流量用的，DoH 直连上游。
        sessionConfig.connectionProxyDictionary = [:]
        self.dohSession = URLSession(configuration: sessionConfig)
        self.dohSkipCertSession = URLSession(
            configuration: sessionConfig,
            delegate: SkipCertDelegate(), delegateQueue: nil)
        self.dohSessions = [
            "off": self.dohSession,
            "off-skip": self.dohSkipCertSession,
        ]
        for issue in config.issues {
            OrbitLog.warn(.dns, "DNS 配置：\(issue)")
        }
        installRuleEngineResolver()
    }

    /// 把多地址同步解析器注入规则引擎：连接阶段
    /// 决策遇到未缓存域名的 GEOIP/IP 规则时，
    /// 引擎锁外调用本闭包——启动（或加入）该
    /// 域名预解析并有界等待，返回已回填地址。
    /// 此前生产路径无人注入 dnsResolver，IP 类
    /// 规则对域名只能靠此前恰好查过 DNS 的缓存，
    /// HTTP 代理域名/Fake-IP 域名恒跳过。
    /// 引导主机（节点/订阅/DoH 主机）不预解析：
    /// 它们的决策不应被自家上游查询阻塞/泄漏。
    private func installRuleEngineResolver() {
        engine.dnsResolverMulti = { [weak self] domain in
            // nil = 跳过解析（不置 DNS 失败标记）；
            // [] = 解析确已失败（dns-failed 语义）。
            guard let self else { return nil }
            var key = domain.lowercased()
            while key.hasSuffix(".") { key.removeLast() }
            guard !key.isEmpty,
                  !self.isBootstrapExempt(
                    domain: key, snap: self.currentSnapshot())
            else { return nil }
            let cached = self.engine.cachedResolvedIPs(
                domain: key)
            // 双栈齐全直接返回；只有单族时仍预解析
            // 补齐另一族（IP-CIDR6 对只查过 A 的域名
            // 此前恒跳过），但受 60 秒限频——无 AAAA
            // 的域名不逐连接重查。
            let hasV4 = cached.contains { !$0.contains(":") }
            let hasV6 = cached.contains { $0.contains(":") }
            if hasV4 && hasV6 { return cached }
            guard let waiter = self.beginGeoPreResolve(
                domain: key, force: cached.isEmpty) else {
                // 并发已满/限频：不阻塞决策，按未解析
                // 跳过（有单族缓存时引擎用缓存判定）。
                return nil
            }
            let outcome = waiter.wait(
                timeout: Self.geoPreResolveSyncWait)
            let resolved = self.engine.cachedResolvedIPs(
                domain: key)
            if !resolved.isEmpty { return resolved }
            // 确已失败才报失败；等待超时只是还没
            // 结果，后台预解析完成后后续连接命中。
            return outcome.done && outcome.failed ? [] : nil
        }
    }

    /// 启动一轮域名预解析（A+AAAA 并行查配置
    /// 上游，结果回填引擎正向+反向缓存）；返回
    /// 完成信号量（已在进行中则返回同一信号量，
    /// 同步等待者加入等待）。force=false 时受
    /// 60 秒限频（Fake-IP 触发）；force=true 为
    /// 连接决策同步触发，绕过限频但仍受并发
    /// 上限。并发满返回 nil。
    @discardableResult
    private func beginGeoPreResolve(
        domain: String, force: Bool
    ) -> GeoPreResolveWaiter? {
        let now = Date()
        cacheLock.lock()
        if let waiter = geoPreResolveWaiters[domain] {
            cacheLock.unlock()
            return waiter
        }
        if !force,
           now.timeIntervalSince(
               geoPreResolveLastAt[domain] ?? .distantPast)
               < Self.geoPreResolveMinInterval {
            cacheLock.unlock()
            return nil
        }
        guard geoPreResolveInFlight.count
                < Self.geoPreResolveMaxConcurrent else {
            cacheLock.unlock()
            return nil
        }
        let waiter = GeoPreResolveWaiter()
        geoPreResolveInFlight.insert(domain)
        geoPreResolveWaiters[domain] = waiter
        geoPreResolveLastAt[domain] = now
        if geoPreResolveLastAt.count > 1024 {
            geoPreResolveLastAt = geoPreResolveLastAt.filter {
                now.timeIntervalSince($0.value) < 600
            }
        }
        cacheLock.unlock()
        Task { [weak self] in
            guard let self else {
                waiter.signal()
                return
            }
            let answered = await self
                .performGeoPreResolve(domain: domain)
            self.cacheLock.lock()
            self.geoPreResolveInFlight.remove(domain)
            self.geoPreResolveWaiters.removeValue(
                forKey: domain)
            self.cacheLock.unlock()
            waiter.signal(failed: !answered)
        }
        return waiter
    }

    /// 预解析执行：A 与 AAAA 各查一次配置上游
    /// （含加密链/降级，与普通查询同路径同隐私
    /// 口径，不走系统解析器泄漏）。答案回填
    /// 引擎缓存（带 TTL）；失败静默（连接决策
    /// 按未解析跳过，负缓存由引擎侧记）。
    /// 不记 DNS 解析记录、不写响应缓存——这不是
    /// 客户端查询，客户端随后真查时照常走完整
    /// 路径（Fake-IP/缓存语义不变）。
    /// 返回是否至少一族拿到地址答案（NODATA
    /// 两族皆空同样算失败：域名无地址可用）。
    private func performGeoPreResolve(
        domain: String
    ) async -> Bool {
        // A/AAAA 并行：串行时同步等待上限内可能
        // 只拿到 A，IP-CIDR6 仍跳过。
        let answered = await withTaskGroup(
            of: Bool.self
        ) { group in
            for type in [DNSRecordType.a, DNSRecordType.aaaa] {
                group.addTask { [weak self] in
                    guard let self else { return false }
                    let id = UInt16.random(
                        in: 1...UInt16.max)
                    guard let query = try? DNSPacket.makeQuery(
                        id: id, name: domain, type: type)
                    else { return false }
                    do {
                        let result = try await self
                            .queryUpstream(
                                query: query, expectedID: id)
                        return self.recordAnswers(
                            domain: domain,
                            response: result.data)
                    } catch {
                        OrbitLog.debug(.dns,
                            "GEOIP 预解析 \(domain) "
                            + "\(Self.queryTypeName(type)) "
                            + "失败：\(error)")
                        return false
                    }
                }
            }
            var any = false
            for await result in group where result {
                any = true
            }
            return any
        }
        return answered
    }

    /// 把应答中的 A/AAAA 答案回填引擎域名缓存
    /// （正向 GEOIP 判定 + 反向 TUN 域名恢复，
    /// TTL 取答案最小值）。Fake-IP 应答的假地址
    /// 不得回填（调用方按 source 排除）。
    @discardableResult
    private func recordAnswers(domain: String,
                               response: Data?) -> Bool {
        guard let response,
              let message = try? DNSPacket.parse(response)
        else { return false }
        var ips: [String] = []
        var minTTL: UInt32?
        for answer in message.answers
        where (answer.type == DNSRecordType.a
                && answer.rdata.count == 4)
            || (answer.type == DNSRecordType.aaaa
                && answer.rdata.count == 16) {
            let ip = IPAddressFormat.string(
                [UInt8](answer.rdata))
            if !ip.isEmpty, !ips.contains(ip) {
                ips.append(ip)
                minTTL = min(minTTL ?? answer.ttl,
                             answer.ttl)
            }
        }
        guard !ips.isEmpty else { return false }
        engine.recordResolvedIPs(
            domain: domain, ips: ips,
            ttl: minTTL.map { TimeInterval($0) })
        return true
    }

    /// 构建一份快照。previous 非 nil（热重载）时：
    /// Fake-IP 网段未变保留旧池、Ponte 仍启用保留
    /// 旧池、DNS 脚本集未变复用旧 ScriptEngine
    /// （update profile），避免无谓丢映射/重下脚本。
    private static func makeSnapshot(
        engine: RuleEngine, profile: Profile,
        config: DNSConfig, previous: Snapshot?,
        generation: Int) -> Snapshot {
        let ruleEngine = DNSRuleEngine(profile: profile)
        // Host 集合前缀读引擎当前 ruleSets（远程集刷新后
        // 即时生效，不必重建 DNSService）。
        let hostMatcher = HostMatcher(
            mappings: profile.hosts,
            ruleSetsProvider: { [weak engine] in
                engine?.ruleSets ?? [:]
            })
        let dnsScripts = profile.scripts.filter {
            $0.type.lowercased() == "dns"
        }
        let scriptEngine: ScriptEngine?
        if dnsScripts.isEmpty {
            scriptEngine = nil
        } else if let previousEngine = previous?.scriptEngine {
            previousEngine.update(profile: profile)
            scriptEngine = previousEngine
        } else {
            let created = ScriptEngine(profile: profile)
            created.ruleEngine = engine
            scriptEngine = created
            Task { _ = await created.prefetchScripts() }
        }
        let fakeIPPool: FakeIPPool?
        if config.fakeIPEnabled {
            if let previousPool = previous?.fakeIPPool,
               previous?.config.fakeIPEnabled == true,
               previous?.config.fakeIPRange
                   == config.fakeIPRange {
                fakeIPPool = previousPool
            } else {
                fakeIPPool = FakeIPPool(
                    cidr: config.fakeIPRange)
                if fakeIPPool == nil {
                    OrbitLog.error(.dns,
                        "fake-ip-range 非法：\(config.fakeIPRange)，Fake-IP 已禁用")
                }
            }
        } else {
            fakeIPPool = nil
        }
        let ponteConfig = Ponte.config(profile: profile)
        let ponteEnabled = ponteConfig.enabled
            && Ponte.carrierNode(profile: profile,
                                 config: ponteConfig) != nil
        let pontePool: FakeIPPool? = ponteEnabled
            ? (previous?.ponteFakeIPPool
                ?? FakeIPPool(cidr: "198.19.0.1/16",
                              capacity: 1024))
            : nil
        return Snapshot(
            config: config,
            dnsRuleEngine: ruleEngine.isEmpty
                ? nil : ruleEngine,
            hostMatcher: hostMatcher,
            fakeIPPool: fakeIPPool,
            ponteFakeIPPool: pontePool,
            scriptEngine: scriptEngine,
            cacheKeyPrefix: makeCacheKeyPrefix(
                config: config),
            generation: generation)
    }

    /// 配置热重载（不重启隧道）：整组替换快照 +
    /// 清响应缓存，返回变更摘要供调用方日志。
    /// 并发安全：新快照在锁外构建（脚本预取/池
    /// 创建不阻塞查询），锁内只换引用；读者要么
    /// 整份旧、要么整份新。缓存 generation 递增，
    /// 在途旧查询的 storeCache 被丢弃。
    @discardableResult
    func reload(profile: Profile,
                config newConfig: DNSConfig) -> [String] {
        let old = currentSnapshot()
        var changes: [String] = []
        let oldPrefix = old.cacheKeyPrefix
        let newPrefix = Self.makeCacheKeyPrefix(
            config: newConfig)
        if oldPrefix != newPrefix {
            changes.append("上游已更新")
        }
        if old.config.fakeIPEnabled
            != newConfig.fakeIPEnabled
            || old.config.fakeIPRange
                != newConfig.fakeIPRange {
            changes.append(newConfig.fakeIPEnabled
                ? "Fake-IP 网段 \(newConfig.fakeIPRange)"
                    + "（旧假 IP 映射失效，重新查询恢复）"
                : "Fake-IP 已关闭")
        }
        if old.hostMatcher.mappings != profile.hosts {
            changes.append("[Host] 已更新"
                + "（\(profile.hosts.count) 条）")
        }
        if old.config.alwaysRealIPPatterns
            != newConfig.alwaysRealIPPatterns {
            changes.append("always-real-ip 已更新")
        }
        // NEDNSSettings 恒虚拟 DNS（1.0.6），
        // 显式 DNS 键增减不再改变系统指向，
        // 热重载无需提示重启。
        let next = Self.makeSnapshot(
            engine: engine, profile: profile,
            config: newConfig, previous: old,
            generation: old.generation + 1)
        stateLock.lock()
        // 并发 reload 时后到者以最新 generation 为准，
        // 不回退（热重载实际由单一入口串行触发，
        // 此为防御）。
        if snapshot.generation <= old.generation {
            snapshot = next
        }
        stateLock.unlock()
        flushCache()
        for issue in newConfig.issues {
            OrbitLog.warn(.dns, "DNS 配置：\(issue)")
        }
        OrbitLog.info(.dns,
            "DNS 热重载生效（不重启隧道）："
            + (changes.isEmpty
                ? "无 DNS 相关变化，缓存已清"
                : changes.joined(separator: "；")))
        return changes
    }

    convenience init(engine: RuleEngine) {
        // [SSID Setting] 命中参数覆盖 [General] 的 DNS 设置
        // （启动时按当前网络快照生效；切网后重启隧道重新应用）。
        let snapshot = NetworkInfoProvider.shared.current()
        self.init(engine: engine,
                  config: DNSConfig.parse(
                    general: engine.profile.effectiveGeneral(
                        ssid: snapshot.ssid, bssid: snapshot.bssid,
                        networkType: snapshot.networkType,
                        router: snapshot.primaryRouter)))
    }

    /// NEDNSSettings 恒指向虚拟 DNS 地址（1.0.6
    /// 起不分是否显式配 DNS 键）：查询确定进入
    /// TUN 由 DNSService 按配置/缺省上游处理，
    /// 不靠默认路由捕获 8.8.8.8（用户排除路由
    /// 覆盖它时泄漏/黑洞，见 PacketTunnelProvider）。
    var shouldUseVirtualDNSAddress: Bool { true }

    // MARK: 查询处理

    /// 处理一个 DNS 查询报文，返回响应报文；返回 nil 表示丢弃（畸形包）。
    /// 逐应答记录解析溯源（来源/上游/耗时）：resolve 只产出
    /// 结局，此处单点计时并入环形缓冲（落盘后台限频）。
    /// 畸形包/响应包/无问题段无域名可记，不记录。
    func handle(query: Data, sourceIP: String? = nil,
                sourcePort: Int? = nil,
                inboundPort: Int? = 53) async -> Data? {
        let startedAt = DispatchTime.now()
        let startedDate = Date()
        guard query.count <= Self.maxQueryBytes else {
            logDropRateLimited("DNS 查询过大（\(query.count) 字节），丢弃")
            return nil
        }
        guard acquireSlot() else {
            logDropRateLimited(
                "DNS 并发达上限 \(Self.maxConcurrentQueries)，新查询丢弃")
            return nil
        }
        defer { releaseSlot() }
        let message: DNSMessage
        do {
            message = try DNSPacket.parse(query)
        } catch {
            rateLogger.log(category: "dns-malformed", level: .warn,
                           orbitCategory: .dns,
                           "DNS 查询解析失败，丢弃：\(error)")
            return nil
        }
        guard !message.isResponse else { return nil }   // 不处理响应包
        guard let question = message.questions.first else {
            return try? DNSPacket.makeErrorResponse(
                query: query, responseCode: DNSResponseCode.formatError)
        }
        // 多问题查询极罕见且上游多不支持；仍原样转发，由上游裁决，
        // 但规则/Fake-IP 只看第一个问题（下方逻辑天然如此）。
        let domain = question.name.lowercased()
        let outcome = await resolve(
            query: query, message: message, domain: domain,
            question: question, sourceIP: sourceIP,
            sourcePort: sourcePort, inboundPort: inboundPort ?? 53)
        // 全路径答案回填引擎域名缓存（缓存命中/
        // [Host]/ROUTE/PREDEFINED/脚本/上游统一
        // 在此单点）：此前只有普通上游路径回填，
        // 其余路径查到的真实地址不进 GEOIP 缓存、
        // TUN 反查也无映射。Fake-IP 应答的假地址
        // 排除（回填会把假 IP 当真实地址判定）。
        if outcome.source != .fakeIP {
            recordAnswers(domain: domain,
                          response: outcome.response)
        }
        recordResolution(domain: domain, queryType: question.type,
                         outcome: outcome,
                         queryBytes: query.count,
                         startedAt: startedAt,
                         startedDate: startedDate)
        return outcome.response
    }

    /// 解析主体：各应答路径返回结局（报文 + 来源/上游溯源），
    /// 由 handle 统一记录。来源映射：缓存 .cache、[Host] 本地
    /// 映射/预定义 .hosts、Fake-IP .fakeIP、脚本地址 .script、
    /// 规则拒绝 .rejected、上游按实际传输（明文/DoH/DoH3/
    /// DoT/DoQ）记 upstream*；上游全部失败的 SERVFAIL 记
    /// 最后尝试的上游（无上游可归因时不记录）。
    private func resolve(query: Data, message: DNSMessage,
                         domain: String, question: DNSQuestion,
                         sourceIP: String?, sourcePort: Int?,
                         inboundPort: Int) async -> ResolutionOutcome {
        // 查询开始时整份快照：热重载中途不换
        // [Host]/Fake-IP 池/[DNS Rule]（上游重试
        // 读新 config，见 Snapshot 注释）。
        let snap = currentSnapshot()
        let dnsRuleEngine = snap.dnsRuleEngine
        let cacheGen = currentCacheGeneration()
        // 引导主机豁免（节点/订阅/加密 DNS 主机）：
        // 不 REJECT、不 Fake-IP，真实上游解析，
        // 防自家引导域名被规则误伤致全隧道死锁。
        let bootstrapExempt = isBootstrapExempt(
            domain: domain, snap: snap)
        // Pipe [DNS Rule]：REJECT/PREDEFINED 直接应答，
        // ROUTE 指定命名服务器上游，EVALUATE 真查询
        // 保存响应后继续（响应条件/RESPOND），优先于
        // Host/Fake-IP。ROUTE-OPTIONS 累积的选项在
        // unhandled 时透传到下方普通路径。
        var ruleOptions = DNSExchangeOptions()
        if let dnsRuleEngine {
            let action = await dnsRuleEngine.evaluateAsync(
                question: DNSRuleQuestion(name: domain,
                                      qtype: question.type),
                ruleSetContains: { [weak engine] set, host in
                    engine?.ruleSetContains(set: set, host: host)
                        ?? false
                },
                evaluate: { [weak self] server, options in
                    // EVALUATE 真查询闭包：向命名服务器
                    // 发真实上游查询（选项 ECS/timeout/
                    // rewrite-ttl 一并应用），失败返回
                    // nil（响应条件不命中、RESPOND 无
                    // 保存响应继续后续规则），记限频日志。
                    guard let self else { return nil }
                    do {
                        let result = try await self
                            .queryNamedServer(
                                server, options: options,
                                query: query,
                                expectedID: message.id)
                        OrbitLog.debug(.dns,
                            "[DNS Rule] EVALUATE \(domain) 经 "
                            + "\(server.name)（\(result.upstream)）")
                        return DNSEvaluatedResponse.summarize(
                            payload: result.data,
                            upstream: result.upstream)
                            .map { summary in
                                var summary = summary
                                summary.source = result.source
                                return summary
                            }
                    } catch {
                        self.rateLogger.log(
                            category: "dns-rule-evaluate-fail",
                            level: .warn, orbitCategory: .dns,
                            "[DNS Rule] EVALUATE \(domain) 经 "
                            + "\(server.name) 查询失败：\(error)")
                        return nil
                    }
                })
            switch action {
            case .reject(let drop, _) where bootstrapExempt:
                // 豁免主机不吃 [DNS Rule] REJECT，
                // 落回普通真实解析（其余动作如
                // ROUTE/PREDEFINED 仍按显式配置）。
                break
            case .reject(let drop, _):
                if drop {
                    return ResolutionOutcome(nil, source: .rejected)
                        .explained(ruleLabel: "DNS-RULE-REJECT")
                }
                // 手册 REJECT = REFUSED（非 NXDOMAIN）。
                return ResolutionOutcome(
                    try? DNSPacket.makeErrorResponse(
                        query: query,
                        responseCode: DNSResponseCode.refused),
                    source: .rejected)
                    .explained(ruleLabel: "DNS-RULE-REJECT")
            case .predefined(let rcode, let answers):
                let code = UInt8(clamping:
                    DNSRuleEngine.rcodeNumber(rcode) ?? 0)
                // answer= 给出 A/AAAA 地址时合成地址
                // 应答（类型不匹配给 NODATA）；无
                // answer 时按 rcode 合成空应答。
                if !answers.isEmpty, code == 0,
                   let response = try? DNSPacket
                       .makeAddressResponse(
                           query: query, ips: answers) {
                    return ResolutionOutcome(
                        response, source: .hosts)
                        .explained(
                            ruleLabel: "DNS-RULE-PREDEFINED")
                }
                if !answers.isEmpty {
                    rateLogger.log(
                        category: "dns-rule-predefined-answer",
                        level: .warn, orbitCategory: .dns,
                        "[DNS Rule] PREDEFINED answer 无效"
                        + "或 rcode 非 NOERROR：\(answers)，"
                        + "按 rcode=\(rcode) 应答")
                }
                return ResolutionOutcome(
                    try? DNSPacket.makeErrorResponse(
                        query: query, responseCode: code),
                    source: code == DNSResponseCode.nameError
                        || code == DNSResponseCode.refused
                        ? .rejected : .hosts)
                    .explained(
                        ruleLabel: "DNS-RULE-PREDEFINED")
            case .route(let server, let options):
                if let named = dnsRuleEngine.servers[server] {
                    // ROUTE 答案只进 route:<服务器> 隔离缓存，
                    // 不污染普通路径共享缓存（不同上游答案
                    // 可能不同，如内网/分流解析）。
                    let routeKey = "route:\(server)|\(domain)"
                        + "|\(question.type)|"
                        + DNSPacket.cacheDiscriminator(query: query)
                    if !options.disableCache,
                       let cached = cachedResponse(
                        key: routeKey, id: message.id,
                        query: query) {
                        return ResolutionOutcome(
                            cached, source: .cache,
                            upstream: server)
                            .explained(
                                ruleLabel: "DNS-RULE-ROUTE")
                    }
                    do {
                        let result = try await queryNamedServer(
                            named, options: options,
                            query: query,
                            expectedID: message.id)
                        if !options.disableCache,
                           !result.degraded {
                            storeCache(
                                key: routeKey,
                                response: result.data,
                                query: query,
                                generation: cacheGen,
                                queryType: question.type,
                                source: result.source,
                                upstream: result.upstream)
                        }
                        return ResolutionOutcome(
                            result.data, source: result.source,
                            upstream: result.upstream)
                            .explained(
                                ruleLabel: "DNS-RULE-ROUTE")
                    } catch {
                        rateLogger.log(
                            category: "dns-rule-route-fail",
                            level: .warn, orbitCategory: .dns,
                            "DNS 规则服务器 \(server) 查询失败：\(error)")
                        let failure = error as? UpstreamFailure
                        return ResolutionOutcome(
                            try? DNSPacket.makeErrorResponse(
                                query: query,
                                responseCode:
                                    DNSResponseCode.serverFailure),
                            source: failure?.source,
                            upstream: failure?.upstream)
                            .explained(
                                policy: failure?.upstream
                                    ?? server,
                                ruleLabel: "DNS-RULE-ROUTE",
                                explicitFailure: "DNS 规则服务器 \(server) 查询失败：\(error)")
                    }
                }
                rateLogger.log(
                    category: "dns-rule-route-undefined",
                    level: .warn, orbitCategory: .dns,
                    "[DNS Rule] ROUTE 服务器未定义：\(server)，"
                    + "落回普通解析")
            case .respond(_, let response):
                if let payload = response?.payload {
                    return ResolutionOutcome(
                        payload,
                        source: response?.source ?? .hosts,
                        upstream: response?.upstream)
                        .explained(
                            ruleLabel: "DNS-RULE-RESPOND")
                }
                rateLogger.log(
                    category: "dns-rule-respond-no-payload",
                    level: .warn, orbitCategory: .dns,
                    "[DNS Rule] RESPOND 保存响应无报文"
                    + "（超限丢弃），SERVFAIL")
                return ResolutionOutcome(
                    try? DNSPacket.makeErrorResponse(
                        query: query,
                        responseCode:
                            DNSResponseCode.serverFailure),
                    source: response?.source,
                    upstream: response?.upstream)
                    .explained(
                        ruleLabel: "DNS-RULE-RESPOND",
                        explicitFailure: "DNS Rule RESPOND 无保存响应（超限丢弃）")
            case .unhandled(let options):
                ruleOptions = options
            }
        }

        // dns-strategy：ipv4_only/ipv6_only 对异族
        // 地址查询回 NODATA（显式 [DNS Rule] 已在
        // 上方优先处理）；prefer_* 只影响双栈竞速
        // 排序，单查询无可排序对象，记一次日志
        // 不假装生效。
        if let dnsRuleEngine, !bootstrapExempt {
            switch dnsRuleEngine.strategy {
            case "ipv4_only"
                where question.type == DNSRecordType.aaaa,
                 "ipv6_only"
                where question.type == DNSRecordType.a:
                return ResolutionOutcome(
                    try? DNSPacket.makeEmptyResponse(
                        query: query),
                    source: .hosts,
                    upstream: "dns-strategy")
                    .explained(policy: "local",
                               ruleLabel: "DNS-STRATEGY")
            case "prefer_ipv4", "prefer_ipv6":
                OrbitLog.warnOnce(
                    "dns-strategy-prefer", .dns,
                    "dns-strategy=\(dnsRuleEngine.strategy) "
                    + "仅影响双栈竞速排序，单查询按原样转发")
            default:
                break
            }
        }

        // [Host] 本地映射优先于规则/Fake-IP：固定 IP 直接应答，
        // 别名/指定服务器/DNS 脚本走各自解析路径。
        if let hostResolution = snap.hostMatcher.resolve(host: domain) {
            if let outcome = await resolveHostMapping(
                hostResolution, query: query, domain: domain,
                questionType: question.type, messageID: message.id) {
                return outcome.explained(
                    ruleLabel: "DNS-HOST")
            }
            // 映射解析失败已在内部记日志，落回正常规则路径不静默。
        } else if domain.lowercased().hasSuffix(".local") {
            // 手册：.local 默认交系统解析（mDNS），不经上游/
            // Fake-IP；系统解析失败落回正常路径并记日志。
            if let outcome = await resolveHostMapping(
                .system, query: query, domain: domain,
                questionType: question.type, messageID: message.id) {
                return outcome.explained(
                    ruleLabel: "DNS-HOST")
            }
        }

        // 先查缓存再决策：缓存命中不消费 load-balance/
        // smart 选择（decision 会推进轮询/记录选择）。
        // Fake-IP 开启且查询类型会被假 IP 拦截时不走此
        // 快捷路径（真实答案会绕过假 IP 语义），仍先
        // 决策；其余类型/未开 Fake-IP 时命中直接应答。
        // 代价：策略刚改为 REJECT 时，缓存期内仍应答
        // 旧答案（至多剩余 TTL），热重载已清缓存兜底。
        let cacheKey = "\(snap.cacheKeyPrefix)|\(domain)"
            + "|\(question.type)|"
            + DNSPacket.cacheDiscriminator(query: query)
        let fakeIPIntercepted = !bootstrapExempt
            && (snap.fakeIPPool != nil
            || Ponte.sgponteDevice(host: domain) != nil)
            && [DNSRecordType.a, DNSRecordType.aaaa,
                DNSRecordType.https, DNSRecordType.svcb]
                .contains(question.type)
        if !ruleOptions.disableCache, !fakeIPIntercepted,
           let cached = cachedResponse(key: cacheKey,
                                       id: message.id,
                                       query: query) {
            maybePrefetch(key: cacheKey, domain: domain)
            return ResolutionOutcome(cached, source: .cache)
        }

        // 规则决策：REJECT 域名直接 NXDOMAIN，不发上游查询。
        // protocolName=DNS：PROTOCOL,DNS 规则可命中，
        // PROTOCOL,UDP 伞形由 RuleEngine 侧处理。
        // 注：IP-CIDR 类规则对域名不命中；无 FINAL 时默认 DIRECT。
        // 精确版决策：detail 落盘 explain 字段
        // （缓存/[Host] 命中不走到这里，不为记录
        // 额外决策）；dnsResult 以实际应答摘要
        // 覆盖，不额外解析。
        // DNS 阶段决策抑制同步 IP 解析：IP 类规则
        // 在此按已缓存地址判定、未缓存跳过（既定
        // 语义），不为 DNS 查询先同步预解析一遍
        // 再查上游重复一遍；连接阶段决策不抑制。
        let decision = engine.withSyncIPResolutionSuppressed {
            engine.decisionDetailed(
                host: domain, port: 53,
                context: RuleMatchContext(
                    protocolName: "DNS",
                    inboundPort: inboundPort,
                    sourceIP: sourceIP, sourcePort: sourcePort)
                    .withCurrentNetwork())
        }
        if decision.node.kind == .reject, !bootstrapExempt {
            let variant = RejectUpgradeTracker.shared
                .effectiveVariant(decision.node.rejectVariant,
                                  host: domain)
            OrbitLog.debug(.dns,
                "DNS 拒绝 \(domain)（\(decision.detail.rule)，\(variant.policyName)）")
            // REJECT-DROP 静默丢弃查询；其余 NXDOMAIN 快速失败。
            if variant == .drop {
                return ResolutionOutcome(nil, source: .rejected)
                    .explained(detail: decision.detail,
                               policy: "REJECT")
            }
            return ResolutionOutcome(
                try? DNSPacket.makeErrorResponse(
                    query: query,
                    responseCode: DNSResponseCode.nameError),
                source: .rejected)
                .explained(detail: decision.detail,
                           policy: "REJECT")
        }

        // Ponte <name>.sgponte：内部名不发上游（上游必
        // NXDOMAIN），以 Ponte 假 IP 池应答 A、AAAA/HTTPS
        // 空应答，连接凭映射还原域名经 DEVICE: 拨号。
        // 决策为 REJECT 时已在上方 NXDOMAIN；无承载节点
        // 时 decision 同为 REJECT，不会走到这里。
        if Ponte.sgponteDevice(host: domain) != nil,
           decision.node.option("ponte-device") != nil {
            let pool = snap.ponteFakeIPPool ?? snap.fakeIPPool
            if let pool {
                switch question.type {
                case DNSRecordType.a:
                    return ResolutionOutcome(
                        try? DNSPacket.makeFakeIPResponse(
                            query: query,
                            fakeIPv4: pool.fakeIP(
                                forDomain: domain)),
                        source: .fakeIP)
                        .explained(detail: decision.detail,
                                   policy: decision.node.name)
                case DNSRecordType.aaaa, DNSRecordType.https,
                     DNSRecordType.svcb:
                    return ResolutionOutcome(
                        try? DNSPacket.makeEmptyResponse(
                            query: query),
                        source: .fakeIP)
                        .explained(detail: decision.detail,
                                   policy: decision.node.name)
                default:
                    return ResolutionOutcome(
                        try? DNSPacket.makeEmptyResponse(
                            query: query),
                        source: .fakeIP)
                        .explained(detail: decision.detail,
                                   policy: decision.node.name)
                }
            }
        }

        // Fake-IP：仅对非 DIRECT 决策发假 IP（见文件头说明）；
        // always-real-ip 命中的域名始终真实解析。
        // always-real-ip 通配匹配只在真要发假 IP 时算
        // （此前每查询都逐 pattern 匹配）。
        if let pool = snap.fakeIPPool, !bootstrapExempt,
           decision.node.kind != ProxyNode.Kind.direct,
           !snap.config.alwaysRealIPPatterns.contains(where: {
               RuleEngine.wildcardMatch(pattern: $0, value: domain)
           }) {
            switch question.type {
            case DNSRecordType.a:
                let fakeIP = pool.fakeIP(forDomain: domain)
                // 配置含 GEOIP/IP 类规则时后台预解析
                // 真实 A+AAAA 回填引擎：连接凭假 IP
                // 还原域名决策时 IP 规则可判定（同步
                // 解析器还会加入等待这一轮）。无此类
                // 规则不查，Fake-IP 不泄漏域名到上游
                // 的原有取舍不变。
                if engine.needsIPResolution {
                    beginGeoPreResolve(domain: domain,
                                       force: false)
                }
                return ResolutionOutcome(
                    try? DNSPacket.makeFakeIPResponse(
                        query: query, fakeIPv4: fakeIP),
                    source: .fakeIP)
                    .explained(detail: decision.detail,
                               policy: decision.node.name)
            case DNSRecordType.aaaa, DNSRecordType.https, DNSRecordType.svcb:
                return ResolutionOutcome(
                    try? DNSPacket.makeEmptyResponse(query: query),
                    source: .fakeIP)
                    .explained(detail: decision.detail,
                               policy: decision.node.name)
            default:
                break   // 其它类型落到上游转发
            }
        }

        // 缓存已在决策前查过（见上）；此处直接上游转发。
        // 上游转发：加密 DNS（DoH/DoT/DoQ）优先且不降级；否则明文。
        // ROUTE-OPTIONS 累积选项在此应用（ECS/timeout/
        // rewrite-ttl/disable-cache）。
        do {
            let result = try await queryWithOptions(
                ruleOptions, query: query,
                expectedID: message.id) { [self] effective in
                try await queryUpstream(query: effective,
                                        expectedID: message.id)
            }
            if !ruleOptions.disableCache, !result.degraded {
                storeCache(key: cacheKey, response: result.data,
                           query: query,
                           generation: cacheGen,
                           queryType: question.type,
                           source: result.source,
                           upstream: result.upstream)
            }
            // 答案回填引擎缓存统一在 handle 单点
            // （recordAnswers），此处不重复。
            return ResolutionOutcome(result.data,
                                     source: result.source,
                                     upstream: result.upstream)
                .explained(detail: decision.detail,
                           policy: result.upstream)
        } catch {
            rateLogger.log(
                category: "dns-upstream-all-fail", level: .warn,
                orbitCategory: .dns,
                "DNS 查询 \(domain) 上游全部失败：\(error)")
            // SERVFAIL 让客户端快速失败/重试，好过静默丢弃等超时。
            let failure = error as? UpstreamFailure
            return ResolutionOutcome(
                try? DNSPacket.makeErrorResponse(
                    query: query,
                    responseCode: DNSResponseCode.serverFailure),
                source: failure?.source,
                upstream: failure?.upstream)
                .explained(
                    detail: decision.detail,
                    policy: failure?.upstream ?? "local",
                    explicitFailure: "DNS 上游全部失败：\(error)")
        }
    }

    /// [Host] 映射解析；成功返回结局（含溯源：固定 IP/脚本
    /// 地址为本地来源，别名/指定服务器/脚本指定服务器按实际
    /// 上游传输记），失败返回 nil 落回正常路径。
    private func resolveHostMapping(_ resolution: HostResolution,
                                    query: Data, domain: String,
                                    questionType: UInt16,
                                    messageID: UInt16)
        async -> ResolutionOutcome? {
        switch resolution {
        case .fixedIPs(let ips):
            // 固定 IP 无效时构造失败：返回 nil 落回正常路径
            // （与原行为一致，不静默丢弃）。
            guard let response = try? DNSPacket.makeAddressResponse(
                query: query, ips: ips) else { return nil }
            OrbitLog.debug(.dns,
                "[Host] \(domain) -> \(ips.joined(separator: ", "))")
            return ResolutionOutcome(response, source: .hosts)
        case .system:
            // server:system：系统解析器（扩展进程流量绕过
            // 自身隧道，mDNS/.local 可达）；只合成 A/AAAA
            // 应答，其它类型返回 nil 落回正常路径。
            guard questionType == DNSRecordType.a
                    || questionType == DNSRecordType.aaaa else {
                return nil
            }
            let addresses = await Self.systemResolve(
                host: domain, questionType: questionType)
            guard !addresses.isEmpty,
                  let response = try? DNSPacket.makeAddressResponse(
                    query: query, ips: addresses) else {
                rateLogger.log(
                    category: "dns-host-system-fail", level: .warn,
                    orbitCategory: .dns,
                    "[Host] 系统解析失败 \(domain)，落回正常解析")
                return nil
            }
            OrbitLog.debug(.dns,
                "[Host] \(domain) 系统解析 -> "
                + addresses.joined(separator: ", "))
            return ResolutionOutcome(response, source: .hosts,
                                     upstream: "system")
        case .alias(let alias, let servers):
            do {
                let aliasQuery = try DNSPacket.makeQueryLike(query,
                                                             name: alias)
                let result = try await queryUpstream(
                    query: aliasQuery, expectedID: messageID,
                    serverOverrides: servers.isEmpty ? nil : servers)
                OrbitLog.debug(.dns, "[Host] \(domain) 别名 \(alias)")
                return ResolutionOutcome(
                    try DNSPacket.replacingQuestion(
                        in: result.data, withQuery: query),
                    source: result.source, upstream: result.upstream)
            } catch {
                rateLogger.log(
                    category: "dns-host-alias-fail", level: .warn,
                    orbitCategory: .dns,
                    "[Host] 别名解析失败 \(domain) -> \(alias)：\(error)")
                return nil
            }
        case .servers(let servers):
            do {
                let result = try await queryUpstream(
                    query: query, expectedID: messageID,
                    serverOverrides: servers)
                return ResolutionOutcome(
                    result.data, source: result.source,
                    upstream: result.upstream)
            } catch {
                rateLogger.log(
                    category: "dns-host-server-fail", level: .warn,
                    orbitCategory: .dns,
                    "[Host] 指定服务器解析失败 \(domain)：\(error)")
                return nil
            }
        case .script(let name):
            guard let scriptEngine else {
                OrbitLog.warnOnce(
                    "dns-host-script-no-engine-\(name)", .dns,
                    "[Host] DNS 脚本 \(name) 无引擎，落回正常解析")
                return nil
            }
            let result = await scriptEngine.runDNSScript(name: name,
                                                         domain: domain)
            for address in result.addresses {
                if let response = try? DNSPacket.makeAddressResponse(
                    query: query, ip: address) {
                    // 类型不匹配时 makeAddressResponse 给 NODATA；
                    // 继续找类型匹配的地址。
                    if let parsed = try? DNSPacket.parse(response),
                       !parsed.answers.isEmpty {
                        OrbitLog.debug(.dns,
                            "[Host] \(domain) 脚本 \(name) -> \(address)")
                        return ResolutionOutcome(response,
                                                 source: .script)
                    }
                }
            }
            if !result.servers.isEmpty {
                do {
                    let upstreamResult = try await queryUpstream(
                        query: query, expectedID: messageID,
                        serverOverrides: result.servers)
                    return ResolutionOutcome(
                        upstreamResult.data,
                        source: upstreamResult.source,
                        upstream: upstreamResult.upstream)
                } catch {
                    rateLogger.log(
                        category: "dns-host-script-server-fail",
                        level: .warn, orbitCategory: .dns,
                        "[Host] 脚本指定服务器解析失败 \(domain)：\(error)")
                    return nil
                }
            }
            if !result.addresses.isEmpty {
                // 脚本给了地址但与查询类型不匹配：NODATA。
                guard let response = try? DNSPacket
                    .makeEmptyResponse(query: query)
                else { return nil }
                return ResolutionOutcome(response, source: .script)
            }
            OrbitLog.debug(.dns,
                "[Host] DNS 脚本 \(name) 未给出结果，落回正常解析")
            return nil
        }
    }

    /// 系统解析器查询（getaddrinfo，阻塞调用放后台队列 +
    /// 5 秒超时竞速；超时后迟到结果丢弃，线程自行结束）。
    /// 按查询类型限定地址族，去重保序，上限 8 条。
    static func systemResolve(host: String,
                              questionType: UInt16) async -> [String] {
        let family: Int32 = questionType == DNSRecordType.aaaa
            ? AF_INET6 : AF_INET
        return await withCheckedContinuation { continuation in
            let box = SystemResolveBox(continuation)
            DispatchQueue.global(qos: .utility).async {
                box.resume(Self.systemResolveSync(
                    host: host, family: family))
            }
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + 5) {
                    box.resume([])
                }
        }
    }

    private final class SystemResolveBox: @unchecked Sendable {
        private let lock = NSLock()
        private var continuation:
            CheckedContinuation<[String], Never>?
        init(_ continuation: CheckedContinuation<[String], Never>) {
            self.continuation = continuation
        }
        func resume(_ value: [String]) {
            lock.lock()
            let pending = continuation
            continuation = nil
            lock.unlock()
            pending?.resume(returning: value)
        }
    }

    private static func systemResolveSync(host: String,
                                          family: Int32) -> [String] {
        var hints = addrinfo()
        hints.ai_family = family
        hints.ai_socktype = SOCK_STREAM
        var info: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &info) == 0,
              let first = info else { return [] }
        defer { freeaddrinfo(info) }
        var results: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let current = cursor, results.count < 8 {
            defer { cursor = current.pointee.ai_next }
            guard current.pointee.ai_family == family,
                  let raw = current.pointee.ai_addr else { continue }
            var buffer = [CChar](repeating: 0, count: 64)
            let text: UnsafePointer<CChar>?
            if family == AF_INET6 {
                var address = raw.withMemoryRebound(
                    to: sockaddr_in6.self, capacity: 1) {
                    $0.pointee.sin6_addr
                }
                text = inet_ntop(AF_INET6, &address, &buffer,
                                 socklen_t(buffer.count))
            } else {
                var address = raw.withMemoryRebound(
                    to: sockaddr_in.self, capacity: 1) {
                    $0.pointee.sin_addr
                }
                text = inet_ntop(AF_INET, &address, &buffer,
                                 socklen_t(buffer.count))
            }
            guard text != nil else { continue }
            let ip = String(cString: buffer)
            if !results.contains(ip) { results.append(ip) }
        }
        return results
    }

    /// [DNS Rule] 命名服务器真查询（ROUTE/EVALUATE
    /// 共用）：应用交换选项、skip-cert-verification
    /// 与 domain-resolver（服务器主机名先经指定
    /// 解析服务器查 A 记录再替换为 IP，一层防环）。
    private func queryNamedServer(
        _ server: NamedDNSServer,
        options: DNSExchangeOptions,
        query: Data, expectedID: UInt16)
        async throws -> UpstreamResult {
        let address = try await resolvedServerAddress(server)
        return try await queryWithOptions(
            options, query: query, expectedID: expectedID
        ) { [self] effective in
            try await queryUpstream(
                query: effective, expectedID: expectedID,
                serverOverrides: [address],
                skipCertVerification:
                    server.skipCertVerification)
        }
    }

    /// domain-resolver 解析：地址主机为域名时经
    /// 解析服务器查其 A 记录并替换；IP 字面量/
    /// system/无解析器原样返回。解析失败抛错
    /// （不静默改走系统解析泄漏/绕过指定路径）。
    private func resolvedServerAddress(
        _ server: NamedDNSServer) async throws -> String {
        guard let resolverName = server.domainResolver,
              !server.isSystem,
              let dnsRuleEngine,
              var resolver = dnsRuleEngine.servers[resolverName],
              resolverName != server.name
        else { return server.address }
        // 提取主机名（URL 或 host[:port] 端点）。
        let host: String?
        if server.address.contains("://") {
            host = URL(string: server.address)?.host
        } else {
            host = DNSConfig.parseEndpoint(server.address)?.host
        }
        guard let host, IPAddressFormat.bytes(host) == nil
        else { return server.address }
        // 解析器自身不再递归 domain-resolver（防环，
        // 配置环在引擎 issues 已报告）。
        resolver.domainResolver = nil
        let probeID = UInt16.random(in: 0...UInt16.max)
        let probe = try DNSPacket.makeQuery(
            id: probeID, name: host, type: DNSRecordType.a)
        let result = try await queryNamedServer(
            resolver, options: DNSExchangeOptions(),
            query: probe, expectedID: probeID)
        guard let message = try? DNSPacket.parse(result.data),
              let ip = message.answers
                  .compactMap(\.ipString).first
        else {
            throw DNSError.badResponse(
                "domain-resolver \(resolverName) 未能解析"
                + "服务器主机 \(host)")
        }
        OrbitLog.debug(.dns,
            "[DNS Server] \(server.name) 主机 \(host) 经 "
            + "\(resolverName) 解析为 \(ip)")
        if server.address.contains("://"),
           var components = URLComponents(
               string: server.address) {
            // URLComponents.host 不带方括号（string
            // 生成时自动为 IPv6 加括号）。
            components.host = ip
            if let rebuilt = components.string {
                return rebuilt
            }
            throw DNSError.badResponse(
                "服务器地址重组失败：\(server.name)")
        }
        if let endpoint = DNSConfig.parseEndpoint(server.address) {
            return endpoint.port == 53
                ? ip : "\(ip):\(endpoint.port)"
        }
        return ip
    }

    /// 应用 DNS 交换选项后执行查询：ECS 写入/删除、
    /// timeout 竞速（钳制 0.1...30s，超时抛错；
    /// 底层连接由其自身超时回收）、rewrite-ttl。
    /// disable-cache 由调用方处理（不入缓存）。
    private func queryWithOptions(
        _ options: DNSExchangeOptions,
        query: Data, expectedID: UInt16,
        operation: @escaping (Data) async throws
            -> UpstreamResult)
        async throws -> UpstreamResult {
        var effective = query
        if options.removeClientSubnet {
            guard let stripped = DNSPacket
                .applyingClientSubnet(effective, subnet: nil)
            else {
                throw DNSError.badResponse(
                    "remove-client-subnet 处理失败（报文畸形）")
            }
            effective = stripped
        }
        if let subnet = options.clientSubnet {
            guard let withECS = DNSPacket
                .applyingClientSubnet(effective, subnet: subnet)
            else {
                throw DNSError.badResponse(
                    "client-subnet 非法：\(subnet)")
            }
            effective = withECS
        }
        let result: UpstreamResult
        if let timeout = options.timeout, timeout > 0 {
            let clamped = min(max(timeout, 0.1), 30)
            result = try await withThrowingTaskGroup(
                of: UpstreamResult.self
            ) { group in
                group.addTask { try await operation(effective) }
                group.addTask {
                    try await Task.sleep(
                        nanoseconds: UInt64(
                            clamped * 1_000_000_000))
                    throw DNSError.timeout(
                        "DNS 规则 timeout=\(clamped)s")
                }
                guard let first = try await group.next()
                else { throw DNSError.noUpstream }
                group.cancelAll()
                return first
            }
        } else {
            result = try await operation(effective)
        }
        if let ttl = options.rewriteTTL {
            if let rewritten = DNSPacket.rewritingTTL(
                result.data, ttl: ttl) {
                return UpstreamResult(
                    data: rewritten, source: result.source,
                    upstream: result.upstream)
            }
            rateLogger.log(
                category: "dns-rewrite-ttl-fail",
                level: .warn, orbitCategory: .dns,
                "rewrite-ttl 处理失败（应答畸形），原样返回")
        }
        return result
    }

    /// 上游查询统一入口：serverOverrides 非空时只用指定服务器
    /// （https DoH 或明文端点混合，逐个尝试）；否则按配置
    /// DoH 列表 / 明文列表。显式上游全部无效时抛错不降级。
    /// 成功返回实际命中的上游溯源；全部失败抛 UpstreamFailure
    /// （携带最后尝试的上游，供 SERVFAIL 记录）。
    /// 最后兜底公共 DNS：加密/明文/system 全部失败
    /// 时用，防 DNS 黑洞拖死全网。system 解析在隧道
    /// 内可能回环到虚拟 DNS 自问自答，故 system
    /// 失败不重试 system、直接落公共明文（扩展进程
    /// 流量绕过自身隧道，无回环）。
    static let publicFallbackServers = [
        DNSServerEndpoint(host: "223.5.5.5"),
        DNSServerEndpoint(host: "8.8.8.8"),
    ]

    private func queryPublicFallback(
        query: Data, expectedID: UInt16, reason: String
    ) async throws -> UpstreamResult {
        OrbitLog.warnOnce(
            "dns-public-fallback", .dns,
            "DNS 上游全部失败（\(reason)），兜底公共 DNS "
            + "223.5.5.5/8.8.8 明文查询防黑洞；"
            + "请检查 dns-server/encrypted-dns-server 配置")
        let result = try await queryPlainWithTCFallback(
            servers: Self.publicFallbackServers,
            query: query, expectedID: expectedID,
            totalDeadline: Self.fallbackTotalDeadline)
        return result.markedDegraded()
    }

    /// 隧道启动真实 DNS 自检：走完整 handle 路径
    /// （规则/Fake-IP/上游/回退）查一次 example.com，
    /// 结果记日志。启动后异步跑，不挡隧道建立；
    /// 全网不通时日志能区分 DNS 死还是节点死。
    func startupSelfCheck() async {
        guard let query = try? DNSPacket.makeQuery(
            id: UInt16.random(in: 1...UInt16.max),
            name: "example.com", type: DNSRecordType.a)
        else { return }
        let started = Date()
        let response = await handle(query: query)
        let ms = Int(Date().timeIntervalSince(started) * 1000)
        if let response,
           let message = try? DNSPacket.parse(response),
           message.isResponse {
            let answers = message.answers.count
            OrbitLog.feedback(.dns,
                "DNS 启动自检：example.com 应答 "
                + "\(answers) 条记录，耗时 \(ms)ms，"
                + "rcode=\(message.responseCode)")
        } else {
            OrbitLog.error(.dns,
                "DNS 启动自检失败：example.com 无应答"
                + "（耗时 \(ms)ms），检查上游 DNS 配置"
                + "与网络；上游=\(config.servers.map { $0.host }) "
                + "DoH=\(config.dohURLs.map { $0.host ?? "?" }) "
                + "system=\(config.useSystemServers)")
        }
    }

    /// 带截止的竞速执行：到期先返回超时错误，
    /// 迟到结果丢弃（底层调用自带超时收尾，
    /// 不靠 TaskGroup 等不可取消的阻塞调用）。
    private func withDeadline<T: Sendable>(
        _ seconds: TimeInterval, label: String,
        operation: @escaping @Sendable () async throws -> T
    ) async throws -> T {
        guard seconds > 0 else {
            throw DNSError.timeout("\(label)总截止已耗尽")
        }
        return try await withCheckedThrowingContinuation {
            (cont: CheckedContinuation<T, Error>) in
            let once = OnceContinuation(cont)
            Task {
                do {
                    once.resume(returning: try await operation())
                } catch {
                    once.resume(throwing: error)
                }
            }
            Task {
                try? await Task.sleep(nanoseconds:
                    UInt64(seconds * 1_000_000_000))
                once.resume(throwing: DNSError.timeout(
                    "\(label)超过总截止 "
                    + "\(String(format: "%.1f", seconds)) 秒"))
            }
        }
    }

    /// 熔断门控：true = 本查询可走加密链
    /// （闭合，或半开探针名额被本查询占用）。
    private func encryptedBreakerAllowsAttempt() -> Bool {
        breakerLock.lock()
        defer { breakerLock.unlock() }
        let fingerprint = cacheKeyPrefix
        if breakerFingerprint != fingerprint {
            breakerFingerprint = fingerprint
            breakerOpenUntil = nil
            breakerProbeInFlight = false
            breakerBackoff = 30
        }
        guard let openUntil = breakerOpenUntil else {
            return true
        }
        if Date() < openUntil { return false }
        if breakerProbeInFlight { return false }
        breakerProbeInFlight = true
        return true
    }

    private func recordEncryptedSuccess() {
        breakerLock.lock()
        let wasOpen = breakerOpenUntil != nil
        breakerOpenUntil = nil
        breakerProbeInFlight = false
        breakerBackoff = 30
        breakerLock.unlock()
        if wasOpen {
            OrbitLog.feedback(.dns,
                "加密 DNS 熔断探针成功，恢复加密上游")
        }
    }

    private func recordEncryptedFailure() {
        breakerLock.lock()
        let backoff = breakerBackoff
        breakerOpenUntil = Date()
            .addingTimeInterval(backoff)
        breakerProbeInFlight = false
        breakerBackoff = min(backoff * 2, 120)
        breakerLock.unlock()
        OrbitLog.warnOnce(
            "dns-encrypted-breaker-open", .dns,
            "加密 DNS 整链失败，熔断 \(Int(backoff)) 秒："
            + "窗口内直接降级明文/兜底，不再逐查询"
            + "烧加密超时；到期自动探针恢复")
    }

    private func queryUpstream(query: Data, expectedID: UInt16,
                               serverOverrides: [String]? = nil,
                               skipCertVerification: Bool = false)
        async throws -> UpstreamResult {
        // 上游查询计数在实际发起处（旧实现只在入
        // 缓存时 +1，未缓存应答/失败都不计，诊断
        // 页 upstreamQueries 口径错误）。
        cacheLock.lock()
        upstreamQueries += 1
        cacheLock.unlock()
        if let overrides = serverOverrides {
            var lastError: Error?
            var lastAttempt: (source: DNSResolutionSource,
                              upstream: String)?
            for server in overrides {
                if HostMatcher.isSystemServer(server) {
                    // 别名/脚本指定 server:system：按查询问题名
                    // 系统解析并合成应答。
                    guard let parsed = try? DNSPacket.parse(query),
                          let question = parsed.questions.first
                    else { continue }
                    let addresses = await Self.systemResolve(
                        host: question.name,
                        questionType: question.type)
                    if !addresses.isEmpty,
                       let response = try? DNSPacket
                        .makeAddressResponse(query: query,
                                             ips: addresses) {
                        return UpstreamResult(
                            data: response, source: .hosts,
                            upstream: "system")
                    }
                    lastAttempt = (.hosts, "system")
                    lastError = Upstream.UpstreamError
                        .handshakeFailed("系统解析失败")
                    continue
                }
                do {
                    if server.lowercased().hasPrefix("https://"),
                       let url = URL(string: server),
                       let host = url.host {
                        let upstream = Self.upstreamDescription(
                            host: host, port: url.port)
                        lastAttempt = (.upstreamDoH, upstream)
                        return UpstreamResult(
                            data: try await queryDoH(
                                url: url, query: query,
                                expectedID: expectedID,
                                skipCertVerification:
                                    skipCertVerification),
                            source: .upstreamDoH, upstream: upstream)
                    }
                    if let url = URL(string: server),
                       let host = url.host {
                        switch url.scheme?.lowercased() {
                        case "h3":
                            let port = url.port ?? 443
                            let upstream = Self.upstreamDescription(
                                host: host, port: port)
                            lastAttempt = (.upstreamDoH, upstream)
                            return UpstreamResult(
                                data: try await RustDNS.queryDoH3(
                                    host: host, port: port,
                                    path: url.path.isEmpty
                                        ? "/dns-query" : url.path,
                                    query: query,
                                    expectedID: expectedID),
                                source: .upstreamDoH,
                                upstream: upstream)
                        case "tls":
                            let port = url.port ?? 853
                            let upstream = Self.upstreamDescription(
                                host: host, port: port)
                            lastAttempt = (.upstreamDoT, upstream)
                            return UpstreamResult(
                                data: try await queryDoT(
                                    host: host, port: port,
                                    query: query,
                                    expectedID: expectedID,
                                    skipCertVerification:
                                        skipCertVerification),
                                source: .upstreamDoT,
                                upstream: upstream)
                        case "quic":
                            let port = url.port ?? 853
                            let upstream = Self.upstreamDescription(
                                host: host, port: port)
                            lastAttempt = (.upstreamDoQ, upstream)
                            return UpstreamResult(
                                data: try await RustDNS.queryDoQ(
                                    host: host, port: port,
                                    query: query,
                                    expectedID: expectedID),
                                source: .upstreamDoQ,
                                upstream: upstream)
                        case "tcp":
                            let port = url.port ?? 53
                            // URL.port 可 >65535，UInt16 转换前校验。
                            guard (1...65535).contains(port) else {
                                throw DNSError.badResponse(
                                    "DNS 服务器端口无效：\(port)")
                            }
                            let upstream = Self.upstreamDescription(
                                host: host, port: port)
                            lastAttempt = (.upstreamPlain, upstream)
                            return UpstreamResult(
                                data: try await queryTCP(
                                    server: DNSServerEndpoint(
                                        host: host,
                                        port: UInt16(port)),
                                    query: query,
                                    expectedID: expectedID),
                                source: .upstreamPlain,
                                upstream: upstream)
                        default:
                            break
                        }
                    }
                    if server.lowercased() == "system" {
                        throw DNSError.noUpstream
                    }
                    guard let endpoint = DNSConfig.parseEndpoint(server)
                    else { throw DNSError.badResponse("服务器无效：\(server)") }
                    return try await queryPlainWithTCFallback(
                        servers: [endpoint], query: query,
                        expectedID: expectedID)
                } catch {
                    lastError = error
                    if let failure = error as? UpstreamFailure,
                       let source = failure.source,
                       let upstream = failure.upstream {
                        lastAttempt = (source, upstream)
                    }
                }
            }
            throw UpstreamFailure(
                underlying: lastError ?? DNSError.noUpstream,
                source: lastAttempt?.source,
                upstream: lastAttempt?.upstream)
        }
        if !config.dohURLs.isEmpty
            || !config.doh3Endpoints.isEmpty
            || !config.dotEndpoints.isEmpty
            || !config.doqEndpoints.isEmpty
            || !config.tcpServers.isEmpty {
            // 加密上游链式尝试 DoH -> DoH3 -> DoT
            // -> DoQ（tcp:// 为手册明文 TCP 形式，
            // 排最后），整链共享总截止；熔断打开时
            // 跳过整链直接降级。全部失败/熔断才
            // 回退明文 dns-server，再失败落公共兜底
            // （降级结果标记 degraded 不入缓存）。
            var lastError: Error?
            var lastAttempt: (source: DNSResolutionSource,
                              upstream: String)?
            let hasEncrypted = !config.dohURLs.isEmpty
                || !config.doh3Endpoints.isEmpty
                || !config.dotEndpoints.isEmpty
                || !config.doqEndpoints.isEmpty
            let attemptEncrypted = !hasEncrypted
                || encryptedBreakerAllowsAttempt()
            if attemptEncrypted {
                let deadline = Date().addingTimeInterval(
                    Self.encryptedTotalDeadline)
                func remaining() -> TimeInterval {
                    deadline.timeIntervalSinceNow
                }
                // 每端点尝试封顶剩余总预算；预算耗尽
                // 后续端点不再尝试（记截止错误）。
                func attempt(
                    _ label: String,
                    _ operation: @escaping @Sendable ()
                        async throws -> Data
                ) async throws -> Data {
                    try await withDeadline(
                        remaining(), label: label,
                        operation: operation)
                }
                for url in config.dohURLs {
                    let upstream = Self.upstreamDescription(
                        host: url.host ?? "?", port: url.port)
                    lastAttempt = (.upstreamDoH, upstream)
                    do {
                        let data = try await attempt(
                            "DoH \(url.host ?? "?")"
                        ) { [self] in
                            try await queryDoH(
                                url: url, query: query,
                                expectedID: expectedID,
                                skipCertVerification: config
                                    .encryptedSkipCertVerification)
                        }
                        if hasEncrypted {
                            recordEncryptedSuccess()
                        }
                        return UpstreamResult(
                            data: data,
                            source: .upstreamDoH,
                            upstream: upstream)
                    } catch {
                        lastError = error
                        rateLogger.log(
                            category: "dns-doh-fail",
                            level: .warn, orbitCategory: .dns,
                            "DoH \(url.host ?? "?") 失败：\(error)，尝试下一个")
                    }
                    if remaining() <= 0 { break }
                }
                if remaining() > 0 {
                    for endpoint in config.doh3Endpoints {
                        let upstream = Self
                            .upstreamDescription(
                                host: endpoint.host,
                                port: endpoint.port)
                        lastAttempt = (.upstreamDoH, upstream)
                        do {
                            let data = try await attempt(
                                "DoH3 \(endpoint.host)"
                            ) {
                                try await RustDNS.queryDoH3(
                                    host: endpoint.host,
                                    port: endpoint.port,
                                    path: endpoint.path,
                                    query: query,
                                    expectedID: expectedID)
                            }
                            recordEncryptedSuccess()
                            return UpstreamResult(
                                data: data,
                                source: .upstreamDoH,
                                upstream: upstream)
                        } catch {
                            lastError = error
                            rateLogger.log(
                                category: "dns-doh3-fail",
                                level: .warn,
                                orbitCategory: .dns,
                                "DoH3 \(endpoint.host) 失败：\(error)，尝试下一个")
                        }
                        if remaining() <= 0 { break }
                    }
                }
                if remaining() > 0 {
                    for endpoint in config.dotEndpoints {
                        let upstream = Self
                            .upstreamDescription(
                                host: endpoint.host,
                                port: endpoint.port)
                        lastAttempt = (.upstreamDoT, upstream)
                        do {
                            let data = try await attempt(
                                "DoT \(endpoint.host)"
                            ) { [self] in
                                try await queryDoT(
                                    host: endpoint.host,
                                    port: endpoint.port,
                                    query: query,
                                    expectedID: expectedID,
                                    skipCertVerification: config
                                        .encryptedSkipCertVerification)
                            }
                            recordEncryptedSuccess()
                            return UpstreamResult(
                                data: data,
                                source: .upstreamDoT,
                                upstream: upstream)
                        } catch {
                            lastError = error
                            rateLogger.log(
                                category: "dns-dot-fail",
                                level: .warn,
                                orbitCategory: .dns,
                                "DoT \(endpoint.host) 失败：\(error)，尝试下一个")
                        }
                        if remaining() <= 0 { break }
                    }
                }
                if remaining() > 0 {
                    for endpoint in config.doqEndpoints {
                        let upstream = Self
                            .upstreamDescription(
                                host: endpoint.host,
                                port: endpoint.port)
                        lastAttempt = (.upstreamDoQ, upstream)
                        do {
                            let data = try await attempt(
                                "DoQ \(endpoint.host)"
                            ) {
                                try await RustDNS.queryDoQ(
                                    host: endpoint.host,
                                    port: endpoint.port,
                                    query: query,
                                    expectedID: expectedID)
                            }
                            recordEncryptedSuccess()
                            return UpstreamResult(
                                data: data,
                                source: .upstreamDoQ,
                                upstream: upstream)
                        } catch {
                            lastError = error
                            rateLogger.log(
                                category: "dns-doq-fail",
                                level: .warn,
                                orbitCategory: .dns,
                                "DoQ \(endpoint.host) 失败：\(error)，尝试下一个")
                        }
                        if remaining() <= 0 { break }
                    }
                }
                if remaining() > 0 {
                    for server in config.tcpServers {
                        let upstream = Self
                            .upstreamDescription(
                                host: server.host,
                                port: Int(server.port))
                        lastAttempt = (.upstreamPlain, upstream)
                        do {
                            let data = try await attempt(
                                "DNS-TCP \(server.host)"
                            ) { [self] in
                                try await queryTCP(
                                    server: server,
                                    query: query,
                                    expectedID: expectedID)
                            }
                            if hasEncrypted {
                                recordEncryptedSuccess()
                            }
                            return UpstreamResult(
                                data: data,
                                source: .upstreamPlain,
                                upstream: upstream)
                        } catch {
                            lastError = error
                            rateLogger.log(
                                category: "dns-tcp-fail",
                                level: .warn,
                                orbitCategory: .dns,
                                "DNS-TCP \(server.host) 失败：\(error)，尝试下一个")
                        }
                        if remaining() <= 0 { break }
                    }
                }
                if hasEncrypted {
                    recordEncryptedFailure()
                }
            } else {
                rateLogger.log(
                    category: "dns-encrypted-breaker-skip",
                    level: .warn, orbitCategory: .dns,
                    "加密 DNS 熔断中，本查询直接降级"
                    + "（不烧加密超时）")
                lastError = DNSError.timeout(
                    "加密 DNS 熔断中")
            }
            _ = lastAttempt
            // 加密链全部失败/熔断：回退明文
            // dns-server（总截止封顶、标记降级
            // 不入缓存），再失败落公共兜底。
            if !config.servers.isEmpty {
                OrbitLog.warnOnce(
                    "dns-encrypted-fallback-plain", .dns,
                    "加密 DNS 全部失败，回退明文 dns-server "
                    + "\(config.servers.map { $0.host })")
                do {
                    let result = try await queryPlainWithTCFallback(
                        servers: config.servers,
                        query: query,
                        expectedID: expectedID,
                        totalDeadline:
                            Self.fallbackTotalDeadline)
                    return result.markedDegraded()
                } catch {
                    return try await queryPublicFallback(
                        query: query, expectedID: expectedID,
                        reason: "加密与明文上游均失败")
                }
            }
            if config.useSystemServers {
                do {
                    let result = try await withDeadline(
                        Self.fallbackTotalDeadline,
                        label: "system DNS 降级"
                    ) { [self] in
                        try await querySystem(query: query)
                    }
                    return result.markedDegraded()
                } catch {
                    return try await queryPublicFallback(
                        query: query, expectedID: expectedID,
                        reason: "加密与 system 解析均失败")
                }
            }
            return try await queryPublicFallback(
                query: query, expectedID: expectedID,
                reason: "加密 DNS 全部失败且无明文上游"
                    + (lastError.map { "（\($0)）" } ?? ""))
        }
        // dns-server=system：用 getaddrinfo 系统解析
        // （扩展进程绕过自身隧道），不因 servers 为空
        // 直接 SERVFAIL。明文服务器同时配置时先试明文、
        // 失败再落系统解析（配置顺序在 DNSConfig 中
        // 已丢失，此为确定性取舍）。
        if config.servers.isEmpty, config.useSystemServers {
            // system 失败兜底公共 DNS：隧道内系统
            // 解析可能回环虚拟 DNS，不重试 system。
            do {
                return try await querySystem(query: query)
            } catch {
                return try await queryPublicFallback(
                    query: query, expectedID: expectedID,
                    reason: "system 解析失败")
            }
        }
        if config.upstreamConfigured, config.servers.isEmpty {
            return try await queryPublicFallback(
                query: query, expectedID: expectedID,
                reason: "已配置上游但无可用服务器")
        }
        let servers = config.servers.isEmpty
            ? Self.publicFallbackServers : config.servers
        do {
            return try await queryPlainWithTCFallback(
                servers: servers, query: query,
                expectedID: expectedID, totalDeadline: 6)
        } catch {
            if config.useSystemServers {
                do {
                    return try await querySystem(query: query)
                        .markedDegraded()
                } catch {
                    return try await queryPublicFallback(
                        query: query, expectedID: expectedID,
                        reason: "明文与 system 解析均失败")
                }
            }
            // 明文上游全失败同样兜底公共 DNS 防黑洞
            // （配置的服务器已与公共列表重合时跳过
            // 重复尝试，直接抛原错误）。
            let alreadyPublic = servers.allSatisfy { server in
                Self.publicFallbackServers.contains {
                    $0.host == server.host
                }
            }
            if alreadyPublic { throw error }
            return try await queryPublicFallback(
                query: query, expectedID: expectedID,
                reason: "明文上游全部失败")
        }
    }

    /// dns-server=system 的系统解析：getaddrinfo 合成
    /// A/AAAA 应答；其它类型系统解析器无从查询，回
    /// NOERROR 空应答（NODATA）而非 SERVFAIL；A/AAAA
    /// 解析无结果抛错（上层 SERVFAIL，属真实失败）。
    private func querySystem(query: Data)
        async throws -> UpstreamResult {
        guard let parsed = try? DNSPacket.parse(query),
              let question = parsed.questions.first
        else { throw DNSError.noUpstream }
        guard question.type == DNSRecordType.a
            || question.type == DNSRecordType.aaaa else {
            guard let empty = try? DNSPacket
                .makeEmptyResponse(query: query)
            else { throw DNSError.noUpstream }
            return UpstreamResult(data: empty, source: .hosts,
                                  upstream: "system")
        }
        let addresses = await Self.systemResolve(
            host: question.name, questionType: question.type)
        guard !addresses.isEmpty,
              let response = try? DNSPacket.makeAddressResponse(
                query: query, ips: addresses) else {
            throw UpstreamFailure(
                underlying: DNSError.badResponse(
                    "系统解析失败：\(question.name)"),
                source: .hosts, upstream: "system")
        }
        return UpstreamResult(data: response, source: .hosts,
                              upstream: "system")
    }

    /// 明文熔断门控：nil = 熔断中立即抛错（调用方
    /// 走既有降级）；否则返回本查询是否为半开探针。
    private func plainBreakerGate(
        fingerprint: String) -> Bool? {
        breakerLock.lock()
        defer { breakerLock.unlock() }
        var breaker = plainBreakers[fingerprint]
            ?? PlainBreaker()
        guard let openUntil = breaker.openUntil else {
            return false
        }
        if Date() < openUntil || breaker.probeInFlight {
            return nil
        }
        breaker.probeInFlight = true
        plainBreakers[fingerprint] = breaker
        return true
    }

    private func recordPlainSuccess(fingerprint: String) {
        breakerLock.lock()
        plainBreakers.removeValue(forKey: fingerprint)
        breakerLock.unlock()
    }

    private func recordPlainFailure(
        fingerprint: String, wasProbe: Bool,
        servers: [DNSServerEndpoint]) {
        breakerLock.lock()
        var breaker = plainBreakers[fingerprint]
            ?? PlainBreaker()
        // 并发在途查询的迟到失败不重复延长熔断：
        // 已被先失败者打开且本查询非探针时跳过。
        if !wasProbe, let openUntil = breaker.openUntil,
           Date() < openUntil {
            breakerLock.unlock()
            return
        }
        let backoff = breaker.backoff
        breaker.openUntil = Date().addingTimeInterval(backoff)
        breaker.probeInFlight = false
        breaker.backoff = min(backoff * 2, 60)
        if plainBreakers.count >= 32,
           plainBreakers[fingerprint] == nil {
            plainBreakers.removeAll()
        }
        plainBreakers[fingerprint] = breaker
        breakerLock.unlock()
        rateLogger.log(
            category: "dns-plain-breaker-open", level: .warn,
            orbitCategory: .dns,
            "明文 DNS 上游 \(servers.map { $0.host }) "
            + "整列失败，熔断 \(Int(backoff)) 秒：窗口内"
            + "直接降级兜底，不再逐查询烧明文超时；"
            + "到期自动探针恢复")
    }

    /// 明文上游查询（带熔断）：同列服务器整列失败
    /// 后窗口内立即抛错，调用方按既有路径降级
    /// 公共兜底/system/SERVFAIL；半开探针成功闭合。
    private func queryPlainWithTCFallback(
        servers: [DNSServerEndpoint],
        query: Data, expectedID: UInt16,
        totalDeadline: TimeInterval? = nil)
        async throws -> UpstreamResult {
        let fingerprint = servers
            .map { "\($0.host):\($0.port)" }
            .joined(separator: ",")
        guard let isProbe = plainBreakerGate(
            fingerprint: fingerprint) else {
            throw UpstreamFailure(
                underlying: DNSError.timeout(
                    "明文 DNS 熔断中（上游 "
                    + "\(servers.map { $0.host }) 近期整列失败）"),
                source: .upstreamPlain,
                upstream: servers.first.map {
                    Self.upstreamDescription(
                        host: $0.host, port: Int($0.port))
                })
        }
        do {
            let result = try await queryPlainWithTCFallbackInner(
                servers: servers, query: query,
                expectedID: expectedID,
                totalDeadline: totalDeadline)
            recordPlainSuccess(fingerprint: fingerprint)
            return result
        } catch {
            recordPlainFailure(
                fingerprint: fingerprint, wasProbe: isProbe,
                servers: servers)
            throw error
        }
    }

    /// 明文 UDP 逐个尝试，TC 截断时同服务器 TCP 重查；
    /// 全部 TCP 失败但有截断响应时把截断响应交回客户端。
    /// 明文上游串行尝试；totalDeadline 非 nil 时
    /// 全部服务器共享总预算（旧实现每台 UDP
    /// 重发策略各 6 秒，多台串行最坏几十秒）。
    private func queryPlainWithTCFallbackInner(
        servers: [DNSServerEndpoint],
        query: Data, expectedID: UInt16,
        totalDeadline: TimeInterval? = nil)
        async throws -> UpstreamResult {
        let deadline = totalDeadline.map {
            Date().addingTimeInterval($0)
        }
        func remaining() -> TimeInterval {
            deadline?.timeIntervalSinceNow ?? .infinity
        }
        var lastError: Error?
        var lastServer: DNSServerEndpoint?
        var truncatedFallback: UpstreamResult?
        for server in servers {
            if remaining() <= 0 {
                lastError = DNSError.timeout(
                    "明文 DNS 总截止已耗尽")
                break
            }
            lastServer = server
            let upstream = Self.upstreamDescription(
                host: server.host, port: Int(server.port))
            do {
                let response = try await withDeadline(
                    min(remaining(), 6),
                    label: "明文 DNS \(server.host)"
                ) { [self] in
                    try await queryUDP(
                        server: server, query: query,
                        expectedID: expectedID)
                }
                guard DNSPacket.isTruncated(response) else {
                    return UpstreamResult(data: response,
                                          source: .upstreamPlain,
                                          upstream: upstream)
                }
                OrbitLog.debug(.dns,
                    "DNS 上游 \(server.host):\(server.port) "
                    + "响应 TC 截断，改 TCP 重查")
                truncatedFallback = UpstreamResult(
                    data: response, source: .upstreamPlain,
                    upstream: upstream)
                do {
                    let data = try await withDeadline(
                        min(remaining(), upstreamTCPTimeout),
                        label: "DNS-TCP \(server.host)"
                    ) { [self] in
                        try await queryTCP(
                            server: server, query: query,
                            expectedID: expectedID)
                    }
                    return UpstreamResult(
                        data: data,
                        source: .upstreamPlain, upstream: upstream)
                } catch {
                    lastError = error
                    rateLogger.log(
                        category: "dns-tcp-requery-fail",
                        level: .warn, orbitCategory: .dns,
                        "DNS TCP 重查 "
                        + "\(server.host):\(server.port) 失败：\(error)，"
                        + "尝试下一个上游")
                }
            } catch {
                lastError = error
                rateLogger.log(
                    category: "dns-plain-fail", level: .warn,
                    orbitCategory: .dns,
                    "DNS 上游 \(server.host):\(server.port) 失败：\(error)")
            }
        }
        if let truncatedFallback { return truncatedFallback }
        throw UpstreamFailure(
            underlying: lastError ?? DNSError.noUpstream,
            source: .upstreamPlain,
            upstream: lastServer.map {
                Self.upstreamDescription(host: $0.host,
                                         port: Int($0.port))
            })
    }

    /// 凭假 IP 还原域名（UDPRelay 连接还原接口的转发）。
    func domain(forFakeIP ip: [UInt8]) -> String? {
        fakeIPPool?.domain(forFakeIP: ip)
            ?? ponteFakeIPPool?.domain(forFakeIP: ip)
    }

    /// 凭 TUN 目的 IP 反查域名：先 Fake-IP 池
    /// （假地址映射），再真实地址反查表（此前
    /// DNS 应答回填的 A/AAAA，含 IPv6 目的）。
    /// 真实 IP 无映射/多域名共用歧义时 nil，
    /// 调用方按 IP 字面量决策（GEOIP/IP-CIDR
    /// 仍可命中，DOMAIN 规则不命中——不编造）。
    /// 注：现有 TUN/UDP 调用方只在 isFakeIP 时
    /// 还原域名；真实 IP 反查接入需调用方改为
    /// 决策用域名、拨号保留原 IP（见残留说明），
    /// 本入口先备好且映射已由全路径回填维护。
    func domain(forDestinationIP ip: [UInt8]) -> String? {
        if let domain = domain(forFakeIP: ip) {
            return domain
        }
        let text = IPAddressFormat.string(ip)
        guard !text.isEmpty else { return nil }
        return engine.domain(forResolvedIP: text)
    }

    /// 该地址是否落在 Fake-IP 网段内（映射可能已被淘汰）。
    func isFakeIP(_ ip: [UInt8]) -> Bool {
        (fakeIPPool?.contains(ip) ?? false)
            || (ponteFakeIPPool?.contains(ip) ?? false)
    }

    private func currentCacheGeneration() -> Int {
        cacheLock.lock(); defer { cacheLock.unlock() }
        return cacheGeneration
    }

    private func cachedResponse(key: String, id: UInt16,
                                query: Data) -> Data? {
        cacheLock.lock()
        guard let entry = dnsCache[key], entry.expiry > Date() else {
            cacheMisses += 1
            cacheLock.unlock()
            return nil
        }
        cacheHits += 1
        var response = entry.response
        let elapsed = Date().timeIntervalSince(entry.storedAt)
        cacheLock.unlock()
        // TTL 递减：按已存时长扣减各记录 TTL，客户端
        // 不会把旧答案再缓存一个完整 TTL（旧实现原样
        // 返回，TTL 永不衰减）。
        if elapsed >= 1 {
            response = Self.decrementingTTLs(
                response, by: UInt32(elapsed))
        }
        if response.count >= 2 {
            response[response.startIndex] = UInt8(id >> 8)
            response[response.index(after: response.startIndex)] =
                UInt8(id & 0xFF)
        }
        // 问题段换成本次查询的（大小写/EDNS 与首次查询可能不同，
        // 严格客户端会校验问题段一致性）；失败回退仅改 ID 的版本。
        return (try? DNSPacket.replacingQuestion(
            in: response, withQuery: query)) ?? response
    }

    /// 逐记录递减 TTL（OPT 的 TTL 是 EDNS 标志位不改；
    /// 畸形报文原样返回）。recordRanges 为 Core 内部
    /// 遍历器（同模块可见）。
    private static func decrementingTTLs(
        _ data: Data, by elapsed: UInt32) -> Data {
        guard let records = DNSPacket.recordRanges(data)
        else { return data }
        // COW 单次拷贝后就地改 TTL 字节（此前
        // [UInt8] 拷贝 + Data(bytes) 再拷贝）。
        var out = data
        let base = out.startIndex
        for record in records where record.type != 41 {
            let offset = base + record.ttlOffset
            let ttl = UInt32(out[offset]) << 24
                | UInt32(out[offset + 1]) << 16
                | UInt32(out[offset + 2]) << 8
                | UInt32(out[offset + 3])
            let reduced = ttl > elapsed ? ttl - elapsed : 0
            out[offset] = UInt8(reduced >> 24)
            out[offset + 1] = UInt8((reduced >> 16) & 0xFF)
            out[offset + 2] = UInt8((reduced >> 8) & 0xFF)
            out[offset + 3] = UInt8(reduced & 0xFF)
        }
        return out
    }

    private func storeCache(key: String, response: Data,
                            query: Data? = nil,
                            generation: Int? = nil,
                            queryType: UInt16 = 0,
                            source: DNSResolutionSource
                                = .upstreamPlain,
                            upstream: String? = nil) {
        // 只缓存 NOERROR 且未截断的响应：NXDOMAIN/SERVFAIL/TC
        // 不入缓存，瞬时失败不被放大到整个 TTL 窗口。
        guard let parsed = try? DNSPacket.parse(response),
              parsed.responseCode == DNSResponseCode.noError,
              !parsed.truncated else { return }
        // TTL 取答案最小 TTL（上限 3600s），不设下限
        // 抬升：TTL=1 的答案只缓存 1 秒，TTL=0 不缓存。
        // 无答案（NODATA 等负响应）至多缓存 30 秒，
        // 不长缓存（新记录上线可及时恢复）。
        // 最小 TTL 直接取已解析答案（此前 minTTL
        // 再全报文扫描一遍）；无答案至多 30 秒。
        let ttl: Int
        if parsed.answers.isEmpty {
            ttl = 30
        } else {
            ttl = min(Int(parsed.answers.map(\.ttl).min() ?? 60),
                      3600)
        }
        guard ttl > 0 else { return }
        let now = Date()
        // 条数上限按内存档位收紧（常态 192、升档
        // 128/64/32）；档位查询在锁外做，storeCache
        // 只在上游应答路径调用，非逐包热路径。
        let maxEntries = MemoryBudget.currentTier()
            .dnsCacheMaxEntries
        cacheLock.lock()
        if let generation, generation != cacheGeneration {
            // 热重载/flush 前开始的查询：旧答案不回写。
            cacheLock.unlock()
            return
        }
        if dnsCache.count >= maxEntries,
           dnsCache[key] == nil {
            // 先清过期条目；仍满则淘汰最早过期的一批
            // （超限量 + 上限 1/8，摊薄排序成本），
            // 不再整表清空造成命中率悬崖；被淘汰的
            // 只是缓存，下次查询走上游，语义不变。
            dnsCache = dnsCache.filter { $0.value.expiry > now }
            if dnsCache.count >= maxEntries {
                let evictCount = dnsCache.count
                    - maxEntries + max(1, maxEntries / 8) + 1
                let victims = dnsCache
                    .sorted { $0.value.expiry < $1.value.expiry }
                    .prefix(evictCount)
                    .map(\.key)
                for victim in victims {
                    dnsCache.removeValue(forKey: victim)
                }
            }
        }
        // upstream 串驻留：与上一条相同则复用同一
        // String 存储，192 条缓存只留一份上游名。
        let upstreamText = upstream.map {
            String($0.prefix(64))
        }
        let internedUpstream: String?
        if let upstreamText, upstreamText == lastCachedUpstream {
            internedUpstream = lastCachedUpstream
        } else {
            lastCachedUpstream = upstreamText
            internedUpstream = upstreamText
        }
        dnsCache[key] = (response,
                         now.addingTimeInterval(TimeInterval(ttl)),
                         // 预取规划器要求 originalTTL≥20
                         // 才刷新（DNSPrefetchPlanner），
                         // 短 TTL 存 query 永不使用，省
                         // 一份查询副本常驻。
                         ttl >= 20 ? (query ?? Data()) : Data(),
                         TimeInterval(ttl), now,
                         queryType,
                         source.rawValue,
                         internedUpstream)
        cacheLock.unlock()
    }

    /// 缓存条目明细（LocalAPI /v1/dns/cache）：
    /// 未过期条目按剩余 TTL 升序（快过期的排前面），
    /// 上限 limit 条（钳 1...500）。锁内只快照元组，
    /// 答案解析在锁外做，不堵查询热路径。
    func cacheEntries(limit: Int = 200)
        -> [DNSCacheEntryInfo] {
        let capped = min(max(limit, 1), 500)
        let now = Date()
        cacheLock.lock()
        dnsCache = dnsCache.filter { $0.value.expiry > now }
        let snapshot = dnsCache.values
            .sorted { $0.expiry < $1.expiry }
            .prefix(capped)
            .map { $0 }
        cacheLock.unlock()
        return snapshot.map { entry in
            let answers = (try? DNSPacket.parse(
                entry.response))?.answers.prefix(8).map {
                    answer -> String in
                    let typeName = Self.queryTypeName(
                        answer.type)
                    return answer.ipString.map {
                        "\(typeName) \($0)"
                    } ?? typeName
                } ?? []
            // 域名从应答问题段还原（缓存不另存域名串），
            // 解析不出时留空，不编造。
            let domain = (try? DNSPacket.parse(entry.response))?
                .questions.first?.name ?? ""
            return DNSCacheEntryInfo(
                domain: domain,
                queryType: Self.queryTypeName(
                    entry.queryType),
                records: answers,
                remainingTTL: Int(
                    entry.expiry.timeIntervalSince(now)
                        .rounded()),
                originalTTL: Int(entry.ttl),
                source: entry.source,
                upstream: entry.upstream,
                storedAt: entry.storedAt)
        }
    }

    /// 空闲回收：只清过期条目与过期预取限频表，
    /// 不动未过期缓存（内存监控周期调用，常态档
    /// 也跑，避免过期条目长期驻留抬高常态水位）。
    func pruneExpired() {
        let now = Date()
        cacheLock.lock()
        dnsCache = dnsCache.filter { $0.value.expiry > now }
        prefetchLastAt = prefetchLastAt.filter {
            now.timeIntervalSince($0.value) < 600
        }
        cacheLock.unlock()
    }

    /// 清空 DNS 缓存（LocalAPI /v1/dns/flush 经隧道进程内调用）。
    func flushCache() {
        cacheLock.lock()
        cacheGeneration += 1
        dnsCache.removeAll()
        prefetchInFlight.removeAll()
        prefetchLastAt.removeAll()
        geoPreResolveLastAt.removeAll()
        cacheLock.unlock()
        // 引擎域名/IP 缓存同清：flush 后 GEOIP
        // 不应继续按旧上游答案判定，TUN 反查
        // 映射一并失效（下次查询重新回填）。
        engine.clearResolvedIPs()
    }

    /// 缓存统计（LocalAPI /v1/dns 用）。entries 只计
    /// 未过期条目（顺带清理）；fakeIPAllocated 为
    /// 当前映射数（诊断页此前无数据源）。
    func cacheStats() -> (entries: Int, hits: Int, misses: Int,
                          upstreamQueries: Int, prefetches: Int,
                          fakeIPAllocated: Int,
                          fakeIPCapacity: Int) {
        cacheLock.lock()
        let now = Date()
        dnsCache = dnsCache.filter { $0.value.expiry > now }
        let stats = (dnsCache.count, cacheHits, cacheMisses,
                     upstreamQueries, prefetchCount)
        cacheLock.unlock()
        return (stats.0, stats.1, stats.2, stats.3, stats.4,
                fakeIPPool?.count ?? 0,
                fakeIPPool?.capacity ?? 0)
    }

    /// 近过期预取：命中应答后后台重查同一查询更新缓存。
    /// 上限并发 8、同 key 10s 内只预取一次；失败保留旧条目。
    private func maybePrefetch(key: String, domain: String) {
        let now = Date()
        cacheLock.lock()
        guard let entry = dnsCache[key], !entry.query.isEmpty,
              DNSPrefetchPlanner.shouldRefresh(
                remainingTTL: entry.expiry.timeIntervalSince(now),
                originalTTL: entry.ttl),
              !prefetchInFlight.contains(key),
              prefetchInFlight.count < DNSPrefetchPlanner.maxConcurrent,
              now.timeIntervalSince(prefetchLastAt[key] ?? .distantPast)
                >= DNSPrefetchPlanner.minIntervalPerKey
        else {
            cacheLock.unlock()
            return
        }
        prefetchInFlight.insert(key)
        prefetchLastAt[key] = now
        if prefetchLastAt.count > 1024 { prefetchLastAt.removeAll() }
        let refreshQuery = entry.query
        let refreshQueryType = entry.queryType
        let generation = cacheGeneration
        cacheLock.unlock()
        Task { [weak self] in
            guard let self else { return }
            defer {
                self.cacheLock.lock()
                self.prefetchInFlight.remove(key)
                self.cacheLock.unlock()
            }
            let expectedID = refreshQuery.count >= 2
                ? UInt16(refreshQuery[refreshQuery.startIndex]) << 8
                    | UInt16(refreshQuery[refreshQuery.index(
                        after: refreshQuery.startIndex)])
                : 0
            do {
                // 预取不是客户端应答，不记解析记录。
                let result = try await self.queryUpstream(
                    query: refreshQuery, expectedID: expectedID)
                // 降级结果不刷新缓存（保留旧加密答案）。
                guard !result.degraded else { return }
                self.storeCache(key: key, response: result.data,
                                query: refreshQuery,
                                generation: generation,
                                queryType: refreshQueryType,
                                source: result.source,
                                upstream: result.upstream)
                // 预取刷新的新地址同步回填引擎缓存，
                // GEOIP/反查不滞留在旧答案 TTL 内。
                self.recordAnswers(domain: domain,
                                   response: result.data)
                self.cacheLock.lock()
                self.prefetchCount += 1
                self.cacheLock.unlock()
                OrbitLog.debug(.dns, "DNS 预取刷新 \(domain)")
            } catch {
                OrbitLog.debug(.dns,
                    "DNS 预取刷新失败 \(domain)：\(error)（保留旧缓存）")
            }
        }
    }

    /// DoT（RFC 7858）：TLS 连接 + 2 字节长度前缀 DNS 报文。
    private func queryDoT(host: String, port: Int, query: Data,
                          expectedID: UInt16,
                          skipCertVerification: Bool = false)
        async throws -> Data {
        // DoT 是 TCP 连接：并用设置生效（本地 DoT 豁免，
        // 见 Upstream.applyGenericParams）。
        let dnsNode = ProxyNode(
            name: "DNS", kind: .direct,
            options: ["hybrid":
                Upstream.currentHybridMode(node: nil)
                    .rawValue])
        let conn = try await Upstream.tcpConnect(
            host: host, port: port, useTLS: true, tlsServerName: host,
            skipCertVerify: skipCertVerification,
            tlsALPN: ["dot"], node: dnsNode)
        defer { conn.cancel() }
        let stream = NWConnectionStream(conn)
        var framed = Data([UInt8(query.count >> 8),
                           UInt8(query.count & 0xFF)])
        framed += query
        // DoT 无内置超时：看门狗到期 cancel 连接使 receive 抛错，
        // 避免上游黑洞永久占用 DNS 并发槽。
        let watchdog = DispatchWorkItem { conn.cancel() }
        DispatchQueue.global(qos: .utility).asyncAfter(
            deadline: .now() + dohTimeout, execute: watchdog)
        defer { watchdog.cancel() }
        try await stream.send(framed)
        var buffer = Data()
        while buffer.count < 2 {
            guard let chunk = try await stream.receive() else {
                throw DNSError.badResponse("DoT 连接关闭")
            }
            buffer += chunk
        }
        let length = Int(buffer[buffer.startIndex]) << 8
            | Int(buffer[buffer.index(after: buffer.startIndex)])
        while buffer.count < 2 + length {
            guard let chunk = try await stream.receive() else {
                throw DNSError.badResponse("DoT 响应未读完")
            }
            buffer += chunk
        }
        let response = Data(buffer.dropFirst(2).prefix(length))
        guard response.count >= 2,
              UInt16(response[response.startIndex]) << 8
                | UInt16(response[response.index(
                    after: response.startIndex)]) == expectedID else {
            throw DNSError.badResponse("DoT 响应 ID 不匹配")
        }
        return response
    }

    /// 按当前并用模式取 DoH 会话（本地 DoH 主机
    /// 不并用）。模式变化（切 SSID/改设置）即换会话，
    /// 已建立连接不受影响。
    private func dohSessionForQuery(
        host: String, skipCertVerification: Bool) -> URLSession {
        let mode = NetworkInterfacePolicy.isLocalTarget(host)
            ? NetworkInterfacePolicy.HybridMode.off
            : Upstream.currentHybridMode(node: nil)
        let key = mode.rawValue
            + (skipCertVerification ? "-skip" : "")
        dohSessionsLock.lock()
        defer { dohSessionsLock.unlock() }
        if let existing = dohSessions[key] { return existing }
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = dohTimeout
        config.timeoutIntervalForResource = dohTimeout
        config.connectionProxyDictionary = [:]
        switch mode {
        case .always:
            config.multipathServiceType = .interactive
        case .wifiAssist:
            config.multipathServiceType = .handover
        case .off:
            config.multipathServiceType = .none
        }
        let session = skipCertVerification
            ? URLSession(configuration: config,
                         delegate: SkipCertDelegate(),
                         delegateQueue: nil)
            : URLSession(configuration: config)
        dohSessions[key] = session
        return session
    }

    func invalidate() {
        // 摘掉引擎同步解析器并唤醒等待者：隧道
        // 停止后决策不应再触发本服务预解析，
        // 同步等待者立即按未解析返回不拖满上限。
        engine.dnsResolverMulti = nil
        cacheLock.lock()
        let waiters = Array(geoPreResolveWaiters.values)
        geoPreResolveWaiters.removeAll()
        geoPreResolveInFlight.removeAll()
        geoPreResolveLastAt.removeAll()
        cacheLock.unlock()
        for waiter in waiters { waiter.signal() }
        dohSessionsLock.lock()
        let sessions = Array(dohSessions.values)
        dohSessions.removeAll()
        dohSessionsLock.unlock()
        for session in sessions {
            session.invalidateAndCancel()
        }
        // 断开前同步落盘最近一批记录（至多 flushBatch 条，
        // 控制停止耗时）；更旧积压丢弃并计数汇总。
        // 已排期的后台 flush 之后触发时缓冲为空、无操作。
        resolutionLogLock.lock()
        resolutionLogStopped = true
        resolutionLogFlushScheduled = false
        let batch = Array(pendingResolutionRecords
            .suffix(Self.resolutionLogFlushBatch))
        droppedResolutionRecords += pendingResolutionRecords.count
            - batch.count
        pendingResolutionRecords.removeAll()
        let dropped = droppedResolutionRecords
        resolutionLogLock.unlock()
        DNSResolutionLog.recordBatch(batch)
        if dropped > 0 {
            OrbitLog.debug(.dns,
                "DNS 解析记录限频丢弃累计 \(dropped) 条"
                + "（环形缓冲上限 \(Self.resolutionLogPendingCapacity)）")
        }
    }

    // MARK: 上游查询

    enum DNSError: Error, CustomStringConvertible {
        case noUpstream
        case timeout(String)
        case badResponse(String)
        case httpStatus(Int)
        var description: String {
            switch self {
            case .noUpstream: return "无可用 DNS 上游"
            case .timeout(let m): return "DNS 查询超时：\(m)"
            case .badResponse(let m): return "DNS 响应无效：\(m)"
            case .httpStatus(let code): return "DoH HTTP 状态 \(code)"
            }
        }
    }

    /// 明文 UDP 查询单个上游。NWConnection UDP 为「已连接」语义，
    /// 只接收该对端的报文，天然过滤杂包；再校验 ID 与 QR。
    /// 无应答按 DNSUpstreamPolicy（1/2/4 秒）重发同一查询，
    /// 到总截止仍无匹配应答判超时。
    private func queryUDP(server: DNSServerEndpoint, query: Data,
                          expectedID: UInt16) async throws -> Data {
        guard let port = NWEndpoint.Port(rawValue: server.port) else {
            throw DNSError.badResponse("端口无效：\(server.port)")
        }
        let connection = NWConnection(host: NWEndpoint.Host(server.host),
                                      port: port, using: .udp)
        defer { connection.cancel() }
        let queue = Self.upstreamQueue
        return try await withCheckedThrowingContinuation { continuation in
            let once = OnceContinuation(continuation)
            // 超时兜底：NWConnection UDP 无内置超时，手动计时。
            queue.asyncAfter(
                deadline: .now() + DNSUpstreamPolicy.udpResponseDeadline) {
                once.resume(throwing: DNSError.timeout(
                    "\(server.host):\(server.port)"))
                connection.cancel()
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    // 首发 + 1/2/4 秒无应答重发（已应答/已
                    // 失败则跳过，不在取消的连接上空发）。
                    let sendQuery = {
                        guard !once.isResumed else { return }
                        connection.send(
                            content: query,
                            completion: .contentProcessed { error in
                                if let error {
                                    once.resume(throwing: error)
                                }
                            })
                    }
                    sendQuery()
                    for offset in DNSUpstreamPolicy.udpResendOffsets {
                        queue.asyncAfter(
                            deadline: .now() + offset,
                            execute: sendQuery)
                    }
                    Self.receiveMatching(connection: connection,
                                         expectedID: expectedID, once: once)
                case .failed(let error):
                    once.resume(throwing: error)
                case .cancelled:
                    once.resume(throwing: DNSError.timeout(
                        "\(server.host):\(server.port)（连接取消）"))
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }
    }

    /// 循环收包直到 ID/QR 匹配（杂包/迟到响应不判服务器失败，
    /// 等到 queryUDP 的超时兜底为止）。
    private static func receiveMatching(connection: NWConnection,
                                        expectedID: UInt16,
                                        once: OnceContinuation<Data>) {
        connection.receiveMessage { data, _, _, error in
            if let error {
                once.resume(throwing: error)
                return
            }
            guard let data, !data.isEmpty,
                  let response = try? DNSPacket.parse(data),
                  response.isResponse, response.id == expectedID else {
                receiveMatching(connection: connection,
                                expectedID: expectedID, once: once)
                return
            }
            once.resume(returning: data)
        }
    }

    /// 明文 TCP 查询单个上游（TC 截断回退）：2 字节长度前缀帧，
    /// 读满一条完整报文并校验 ID/QR。超时与 UDP 相同量级（略宽）。
    private func queryTCP(server: DNSServerEndpoint, query: Data,
                          expectedID: UInt16) async throws -> Data {
        guard let port = NWEndpoint.Port(rawValue: server.port) else {
            throw DNSError.badResponse("端口无效：\(server.port)")
        }
        let tcpParams = NWParameters.tcp
        tcpParams.multipathServiceType =
            Upstream.dnsMultipathServiceType(
                targetHost: server.host)
        let connection = NWConnection(host: NWEndpoint.Host(server.host),
                                      port: port, using: tcpParams)
        defer { connection.cancel() }
        let queue = Self.upstreamQueue
        let timeout = upstreamTCPTimeout
        return try await withCheckedThrowingContinuation { continuation in
            let once = OnceContinuation(continuation)
            queue.asyncAfter(deadline: .now() + timeout) {
                once.resume(throwing: DNSError.timeout(
                    "\(server.host):\(server.port)（TCP）"))
                connection.cancel()
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(
                        content: DNSPacket.tcpFramed(query),
                        completion: .contentProcessed { error in
                            if let error { once.resume(throwing: error) }
                        })
                    Self.receiveTCPMessage(connection: connection,
                                           buffer: Data(),
                                           expectedID: expectedID,
                                           once: once)
                case .failed(let error):
                    once.resume(throwing: error)
                case .cancelled:
                    once.resume(throwing: DNSError.timeout(
                        "\(server.host):\(server.port)（TCP 连接取消）"))
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }
    }

    /// 循环收 TCP 字节直到凑满一条 DNS 报文（长度前缀帧）。
    private static func receiveTCPMessage(connection: NWConnection,
                                          buffer: Data,
                                          expectedID: UInt16,
                                          once: OnceContinuation<Data>) {
        if let extracted = DNSPacket.extractTCPMessage(from: buffer) {
            guard !extracted.message.isEmpty,
                  let response = try? DNSPacket.parse(extracted.message),
                  response.isResponse, response.id == expectedID else {
                once.resume(throwing: DNSError.badResponse(
                    "TCP DNS 响应 ID/QR 不符或畸形"))
                return
            }
            once.resume(returning: extracted.message)
            return
        }
        connection.receive(minimumIncompleteLength: 1,
                           maximumLength: 64 * 1024) { data, _, isComplete, error in
            if let error {
                once.resume(throwing: error)
                return
            }
            guard let data, !data.isEmpty else {
                once.resume(throwing: DNSError.badResponse(
                    "TCP DNS 连接提前关闭（complete=\(isComplete)）"))
                return
            }
            receiveTCPMessage(connection: connection,
                              buffer: buffer + data,
                              expectedID: expectedID, once: once)
        }
    }

    /// DoH 查询（RFC 8484）：POST application/dns-message。
    /// 不做 GET + ?dns= 形式（POST 无长度限制且不进日志/缓存键）。
    private func queryDoH(url: URL, query: Data,
                          expectedID: UInt16,
                          skipCertVerification: Bool = false)
        async throws -> Data {
        // RFC 8484 建议 DoH 请求 ID 置 0 以利缓存，许多服务端回 ID=0；
        // 发出前清零、收到后回填客户端 ID，避免严格校验误杀。
        var dohQuery = query
        if dohQuery.count >= 2 {
            dohQuery[dohQuery.startIndex] = 0
            dohQuery[dohQuery.index(after: dohQuery.startIndex)] = 0
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = dohQuery
        request.setValue("application/dns-message",
                         forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message",
                         forHTTPHeaderField: "Accept")
        request.timeoutInterval = dohTimeout
        let session = dohSessionForQuery(
            host: url.host ?? "",
            skipCertVerification: skipCertVerification)
        // 流式收并封顶 64KiB（DNS 报文上限）：此前
        // session.data 整载无上限，坏/恶意 DoH 服务端
        // 持续吐数据可把隧道扩展内存打爆（并发查询
        // 上限 64 路叠加更甚）。超限即抛错换上游。
        let (bytes, response) = try await session.bytes(
            for: request)
        if response.expectedContentLength
            > Int64(Self.maxDoHResponseBytes) {
            throw DNSError.badResponse(
                "DoH 响应超过 64KiB 上限")
        }
        var data = Data()
        data.reserveCapacity(512)
        for try await byte in bytes {
            data.append(byte)
            if data.count > Self.maxDoHResponseBytes {
                throw DNSError.badResponse(
                    "DoH 响应超过 64KiB 上限")
            }
        }
        if let http = response as? HTTPURLResponse, http.statusCode != 200 {
            throw DNSError.httpStatus(http.statusCode)
        }
        // Content-Type 严格校验会误伤个别实现（缺失/带 charset），
        // 故只在明确不是 dns-message 时拒绝。
        if let mime = response.mimeType,
           !mime.lowercased().contains("application/dns-message") {
            throw DNSError.badResponse("DoH Content-Type 非预期：\(mime)")
        }
        let message = try DNSPacket.parse(data)
        guard message.isResponse,
              message.id == expectedID || message.id == 0 else {
            throw DNSError.badResponse("DoH 响应 ID/QR 不符（id=\(message.id)）")
        }
        var result = data
        if result.count >= 2 {
            result[result.startIndex] = UInt8(expectedID >> 8)
            result[result.index(after: result.startIndex)] =
                UInt8(expectedID & 0xFF)
        }
        return result
    }

    /// skip-cert-verification 的 DoH 信任代理：仅
    /// 接受服务器信任挑战（配置显式要求时），其余
    /// 挑战走默认处理。
    private final class SkipCertDelegate: NSObject,
        URLSessionDelegate {
        func urlSession(
            _ session: URLSession,
            didReceive challenge: URLAuthenticationChallenge,
            completionHandler: @escaping (
                URLSession.AuthChallengeDisposition,
                URLCredential?) -> Void) {
            if challenge.protectionSpace
                .authenticationMethod
                == NSURLAuthenticationMethodServerTrust,
               let trust = challenge.protectionSpace
                   .serverTrust {
                completionHandler(.useCredential,
                                  URLCredential(trust: trust))
            } else {
                completionHandler(.performDefaultHandling, nil)
            }
        }
    }
}
