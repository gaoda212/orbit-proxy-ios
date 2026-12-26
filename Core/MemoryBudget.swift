import Foundation

/// 全局内存预算（硬指标：常态目标 ≤15MB、峰值 ≤50MB；
/// 分级刹车点仍为 20/30/40MB——真机基线未校准前
/// 不把 elevated 刹车压到 15MB，避免基线偏高时
/// 常态误触发降载拒连）。
///
/// 此前各入口（本地代理 256 / SOCKS5 128 / MTProto 128 /
/// TUN 内核 192）各自封顶，叠加理论连接数远超扩展上限，
/// 且内存压力只清缓存、不拒新连接。本预算把全部 TCP
/// 入口收进同一计数，并按 phys_footprint 分级降载：
/// - normal   (<20MB)：总连接 ≤128（与 TUN 内核连接
///   上限对齐，本地代理入口不再叠加出内核之外的余量），
///   抓包/body 收集正常；
/// - elevated (20–30MB)：总连接 ≤80，触发缓存修剪；
/// - high     (30–40MB)：总连接 ≤40，关抓包、body 收集 ≤1；
/// - critical (≥40MB)：只保留保底名额（8 条，见
///   maxConnections），关抓包、body 收集 0、清全部
///   可再生缓存。40MB 起收紧是给 50MB 硬上限留的
///   刹车距离：存量连接缓冲排空与系统回收都需要
///   余量，等到 49MB 再动作来不及。保底名额非 0：
///   旧版 critical 直接拒全部新连接，用户感知为
///   「已连接但整个网络不通」且无从恢复（存量排空
///   前新请求全灭）；留 8 条让关键请求（DNS 后首
///   连接/测速/控制面）仍能进来，内存靠关抓包/清
///   缓存/存量排空回落。
///
/// UDP 待处理队列、抓包积压、DNS 缓存条数同样按档位
/// 收紧（见 Tier 各 cap）：这些队列在压力下继续按常态
/// 上限灌入只会把峰值顶高，UDP 超限丢弃由客户端重试/
/// QUIC 重传兜底，DNS 缓存缩小只降命中率，抓包积压
/// 只影响观察完整性，均不伤转发正确性。QUIC 窗口的
/// 压力自适应在 Rust 侧自采样同一 footprint 阈值
/// （quic_client::quic_windows_for），不经 FFI 传档位。
///
/// 分级只影响新连接与可再生功能，存量连接不主动断开
/// （断存量会让用户感知为断网，且缓冲随排空自然回落）。
public enum MemoryBudget {

    public enum Tier: Int, Comparable, Sendable {
        case normal = 0
        case elevated = 1
        case high = 2
        case critical = 3

        public static func < (lhs: Tier, rhs: Tier) -> Bool {
            lhs.rawValue < rhs.rawValue
        }

        public var label: String {
            switch self {
            case .normal: return "常态"
            case .elevated: return "偏高"
            case .high: return "高"
            case .critical: return "临界"
            }
        }

        /// 该档允许的全局 TCP 连接总数（全部入口合计）。
        public var maxConnections: Int {
            switch self {
            case .normal: return 128
            case .elevated: return 80
            case .high: return 40
            // 保底名额非 0（见类注释）：critical 不是
            // 全拒，留 8 条关键连接名额。
            case .critical: return 8
            }
        }

        /// 该档 UDP 入包/回包待处理队列的单向字节上限
        /// （UDPRelay 背压；常态 256KiB 约 170 个满 MTU
        /// 数据报，串行队列正常排空远快于灌入，超限丢弃
        /// 新数据报）。热路径只在积压越过 high 档上限时
        /// 才查档位，常态小积压零查表成本。
        public var udpPendingBytesPerDirection: Int {
            switch self {
            case .normal: return 256 * 1024
            case .elevated: return 128 * 1024
            case .high: return 64 * 1024
            case .critical: return 32 * 1024
            }
        }

        /// 该档抓包观察积压字节上限（只丢观察包，
        /// 不影响转发；high 起抓包本已关闭，0 为兜底）。
        public var captureBacklogBytes: Int {
            switch self {
            case .normal: return 256 * 1024
            case .elevated: return 128 * 1024
            case .high, .critical: return 0
            }
        }

        /// 该档 DNS 响应缓存条数上限（超限淘汰最早
        /// 过期条目，不整表清空；缩小只降命中率）。
        /// 常态 192 条覆盖日常热域名工作集；此前
        /// 384 条时缓存常驻约 0.14MiB 且命中收益边际
        /// 递减（长尾域名 TTL 内难复用），减半只降
        /// 长尾命中、不伤热路径。升档同步减半。
        public var dnsCacheMaxEntries: Int {
            switch self {
            case .normal: return 192
            case .elevated: return 128
            case .high: return 64
            case .critical: return 32
            }
        }

        /// 该档允许的 MITM body 并发收集数。
        public var maxBodyCollects: Int {
            switch self {
            case .normal: return 2
            case .elevated: return 1
            case .high: return 1
            case .critical: return 0
            }
        }

        /// 抓包（pcap 环 + 积压队列）是否允许继续记录。
        public var captureAllowed: Bool {
            self <= .elevated
        }
    }

    /// 常态目标上限（MB）：日常使用应控制在此内
    /// （估算口径，见 scripts/memory_peak_estimate.py）。
    public static let steadyTargetMB = 15.0
    /// 峰值硬上限（MB）：Packet Tunnel 约 50MB jetsam 线。
    public static let hardLimitMB = 50.0

    /// elevated 刹车点（MB）：与常态目标分开，真机
    /// 基线校准前保持 20MB 不误触发降载（见类注释）。
    public static let elevatedBrakeMB = 20.0

    /// 纯函数分级（单测覆盖边界）。
    public static func tier(forFootprintMB mb: Double) -> Tier {
        if mb >= 40 { return .critical }
        if mb >= 30 { return .high }
        if mb >= elevatedBrakeMB { return .elevated }
        return .normal
    }

    private static let lock = NSLock()
    private static var activeTokens: Set<UUID> = []
    private static var sampledTier: Tier = .normal
    private static var sampledMB = 0.0
    private static var sampledAt = Date.distantPast
    /// 拒新连接计数（诊断/日志汇总用）。
    private static var rejectedCount = 0
    /// 拒连失败记录节流：同入口 1 秒至多写一条
    /// （洪泛拒连逐条写记录会把 200 条记录表刷满、
    /// 真实请求被挤掉，且落盘 IO 反噬内存压力）。
    private static var lastRejectionRecordAt:
        [String: Date] = [:]

    /// 采样并更新当前档位（内存监控周期调用）。
    /// 返回 (MB, 档位, 是否升档)。降档不触发动作，
    /// 升档由调用方执行对应释放（清缓存/关抓包）。
    @discardableResult
    public static func sample() -> (mb: Double, tier: Tier,
                                    escalated: Bool) {
        let mb = MemoryGuard.footprintMB()
        let tier = tier(forFootprintMB: mb)
        lock.lock()
        let escalated = tier > sampledTier
        sampledTier = tier
        sampledMB = mb
        sampledAt = Date()
        lock.unlock()
        return (mb, tier, escalated)
    }

    /// 当前档位：采样过期（>5 秒）时即时重采，
    /// 保证突发连接洪泛时准入判定不看旧数据。
    public static func currentTier() -> Tier {
        lock.lock()
        let stale = Date().timeIntervalSince(sampledAt) > 5
        let tier = sampledTier
        lock.unlock()
        return stale ? sample().tier : tier
    }

    public static func currentFootprintMB() -> Double {
        lock.lock()
        let stale = Date().timeIntervalSince(sampledAt) > 5
        let mb = sampledMB
        lock.unlock()
        return stale ? sample().mb : mb
    }

    public static var activeConnectionCount: Int {
        lock.lock(); defer { lock.unlock() }
        return activeTokens.count
    }

    public static var totalRejectedCount: Int {
        lock.lock(); defer { lock.unlock() }
        return rejectedCount
    }

    /// 申请一条全局连接名额。成功返回 token，连接结束
    /// 必须 release（幂等，重复 release 无副作用）；
    /// 失败返回 nil 与可直接进日志/流量记录的原因。
    public static func acquireConnection(
        ingress: String
    ) -> (token: UUID?, reason: String?) {
        let tier = currentTier()
        lock.lock()
        defer { lock.unlock() }
        guard activeTokens.count < tier.maxConnections else {
            rejectedCount += 1
            let mb = sampledMB
            let reason = tier == .critical
                ? "内存临界（\(String(format: "%.1f", mb))MB/"
                    + "\(Int(hardLimitMB))MB），保底名额 "
                    + "\(activeTokens.count)/\(tier.maxConnections) 已满，"
                    + "拒绝新连接保护隧道"
                    + "（入口 \(ingress)）"
                : "全局连接预算已满（\(activeTokens.count)/"
                    + "\(tier.maxConnections)，内存档位"
                    + "\(tier.label) \(String(format: "%.1f", mb))MB），"
                    + "拒绝新连接（入口 \(ingress)）"
            return (nil, reason)
        }
        let token = UUID()
        activeTokens.insert(token)
        return (token, nil)
    }

    /// 拒连写一条失败流量记录（请求页可见）：此前
    /// 拒连只记运行日志，用户在请求页看到的是
    /// 「没有请求记录」，无从判断是没流量还是被
    /// 预算拒了。host/port 未知（本地代理/SOCKS5/
    /// MTProto 准入在握手前）时传占位，原因带入口
    /// 与档位。同入口 1 秒节流，节流掉的只计数
    /// （totalRejectedCount）不写记录。
    public static func recordRejectedConnection(
        ingress: String, host: String? = nil,
        port: Int = 0, reason: String
    ) {
        lock.lock()
        let now = Date()
        if let last = lastRejectionRecordAt[ingress],
           now.timeIntervalSince(last) < 1 {
            lock.unlock()
            return
        }
        lastRejectionRecordAt[ingress] = now
        lock.unlock()
        TrafficStore.append(TrafficRecord(
            host: host ?? "(目标未解析)",
            port: port,
            rule: "MEMORY-BUDGET",
            policy: "REJECT",
            failed: true,
            ruleType: "MEMORY-BUDGET",
            rulePolicy: "REJECT",
            policyChain: ["REJECT"],
            outboundKind: "local",
            failureReason: reason))
    }

    public static func releaseConnection(_ token: UUID?) {
        guard let token else { return }
        lock.lock()
        activeTokens.remove(token)
        lock.unlock()
    }

    /// 隧道停止兜底：全部连接名额 + body 预算清零
    /// （个别入口连接结束回调未达时 token 泄漏，
    /// 重启后新连接被误拒；stop 时存量连接已全停）。
    public static func releaseAllBudgetTokens() {
        lock.lock()
        activeTokens.removeAll()
        reservedBodyBytes = 0
        lock.unlock()
    }

    // MARK: body 收集全局字节预算

    /// 全部入口（MITM/本地代理）body 收集合计上限
    /// 1MiB：此前 MITM 2 路 × 1MiB + 本地代理无
    /// 全局名额，叠加可达数 MiB 峰值。按预计收集
    /// 字节预留（定长取实际长度，未知取 cap），
    /// 满则拒绝本次收集（调用方按超限报错/放行
    /// 流式），不排队防互等死锁。
    public static let maxReservedBodyBytes = 1024 * 1024
    private static var reservedBodyBytes = 0

    public static func tryReserveBodyBytes(
        _ bytes: Int
    ) -> Bool {
        // 单次预留超过全局预算直接拒绝，不钳制：
        // 钳制会掩盖 cap>预算的调用方（如本地代理
        // cap 2MiB），实际持有字节超过记账，
        // 全局上限形同虚设。调用方须把 cap 对齐
        // 到 maxReservedBodyBytes 以内。
        guard bytes <= maxReservedBodyBytes
        else { return false }
        let want = max(0, bytes)
        lock.lock()
        defer { lock.unlock() }
        guard reservedBodyBytes + want
                <= maxReservedBodyBytes else { return false }
        reservedBodyBytes += want
        return true
    }

    public static func releaseBodyBytes(_ bytes: Int) {
        let want = max(0, min(bytes, maxReservedBodyBytes))
        lock.lock()
        reservedBodyBytes = max(0, reservedBodyBytes - want)
        lock.unlock()
    }

    public static var currentReservedBodyBytes: Int {
        lock.lock(); defer { lock.unlock() }
        return reservedBodyBytes
    }

    /// 测试隔离：清空计数与采样（生产路径不调用）。
    static func resetForTesting() {
        lock.lock()
        activeTokens.removeAll()
        reservedBodyBytes = 0
        sampledTier = .normal
        sampledMB = 0
        sampledAt = Date.distantPast
        rejectedCount = 0
        lastRejectionRecordAt.removeAll()
        lock.unlock()
    }
}
