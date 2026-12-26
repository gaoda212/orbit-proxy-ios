import Foundation
import Network
import NetworkExtension
import CryptoKit

// MARK: - TUN UDP 中继 + 包泵（第三期）
//
// 数据路径：NEPacketTunnelFlow 读到的 IP 包经 PacketFlowPump 交给
// UDPRelay，按规则决策分流：
// - UDP/53 → DNSService（拦截处理，见 DNSService.swift 文件头）；
//   但载荷被判定为 STUN/QUIC（PROTOCOL 判定，见
//   Core/NetworkProbes.swift 的 UDPProtocolClassifier）时不进
//   DNS 拦截，按普通 UDP 决策转发，使 PROTOCOL,STUN,REJECT
//   之类规则在转发前命中；
// - PROTOCOL 判定：决策前按载荷分类 STUN/QUIC/UDP 并以
//   protocolName 传规则引擎（PROTOCOL,UDP 伞形匹配由
//   RuleEngine 做）；block-quic 只作用于判定为 QUIC 的
//   UDP/443（STUN over UDP/443 不被误阻断），且规则已
//   REJECT 时以规则为准（日志记规则而非 block-quic）；
// - DIRECT → NWConnection UDP 直连目标，响应封装回 IP/UDP 包写回 TUN；
// - SOCKS5 → UDP ASSOCIATE（TCP 控制连接保活 + UDP 中继封装 RFC 1928）；
// - Shadowsocks → UDP AEAD（SIP004：每包随机 salt + 地址头 + 载荷整体
//   AEAD 加密，nonce 恒 0）；
// - Hysteria2 / TUIC / Snell / WireGuard / Tailscale / TrustTunnel
//   → Rust 协议库 UDP（见 Core/RustProtocols.swift；未编译 Rust
//   库时会话创建明确失败）；
// - Trojan → UDP ASSOCIATE（cmd=0x03，TLS/WS/gRPC 之上帧格式，
//   Core/TrojanVLESS.swift）；
// - VLESS → cmd=2 长度前缀数据报（非 REALITY 走 Swift，
//   REALITY 走 Rust reality_tls run_udp；Vision 不走 padding，
//   plain vision 拦截 UDP/443，-udp443 变体放行）；
// - VMess → cmd=2，一个数据块承载一个数据报（Core/VMess.swift）；
// - REJECT / http / https → 丢弃并限流日志（http(s) 代理无 UDP）。
// 节点 udp-relay/udp=false 时不中继 UDP（丢弃+日志，不直连）；
// 开关值非法或两开关冲突同样丢弃并日志说明。
// - TCP 包 → 本类仍不转发（计数 + 限流日志）。TCP 主路径是系统
//   HTTP/HTTPS 代理（NEProxySettings → LocalProxyServer）；编译启用
//   Rust tun2socks 内核时，PacketFlowPump 先把 TCP 包交
//   Tun2SocksBridge 终结转发，不再进入本类（见 Tun2SocksBridge.swift）。
//   ICMP/其它协议丢弃（ping 不通）。
//
// smart 候选 retry：新流用 decisionCandidates
// 取有序候选（非 smart 单候选，行为不变）。
// 首响应前静默超时（3 秒）/会话显式失败时
// 换下一候选（最多 4 个）并重发缓冲的未确认
// 数据报（8 包/16KB 上限），失败逐个回报降分
// （静默 recordUDPSilentFailure、显式失败
// recordConnectionFailure，与 TCP 口径一致）；
// 收到首响应即确认、永不重放已确认流。纯
// 状态机见 Core/UDPRetry.swift。
//
// 会话复用：先按四元组（源/目的地址+端口，协议恒 UDP）查
// 已有会话，命中直转、不重新决策（旧实现每包决策：
// load-balance/smart 每包换节点拆流、规则命中计数虚增）。
// 只有新流才决策（含 block-quic 首包判定）；会话 key 另含
// 节点配置指纹，同名节点改配置后新流不误用旧会话参数。
// 空闲 120 秒清理，会话数上限 128，满时淘汰最久未活跃。
// 响应包的源地址恒为客户端原本的目的地址（NAT 式伪装）：即使上游
// 实际从别的地址回包（域名解析结果、SOCKS5 中继报告的源），客户端
// 的 UDP socket 也能匹配上。
//
// 线程模型：会话表与状态 confined 在串行队列 queue 上；NWConnection
// 回调也投递到同一队列；DNS 异步处理完成后回队列写包。
//
// udp-priority（[General]，手册默认 true，游戏模式）：高负载、
// 包处理延迟时优先处理 UDP。落地两处：PacketFlowPump 同一批
// 包里 UDP 先于 TCP 交 tun2socks（批内稳定序，UDP 之间不乱序）；
// 本类队列工作以 .userInteractive QoS 投递（关时 .default），
// 与 TCP/本地代理队列竞争 CPU 时 UDP 先跑。热重载后至多
// 1 秒内生效（优先级缓存节流，避免逐包拷贝 Profile）。
// 背压：入包与回包投递队列均有界（包数+字节双上限，与
// Tun2SocksBridge 同口径 1024 包/4MB），超限丢弃新数据报
// （UDP 允许丢包）——旧实现 queue.async 无界，洪泛时载荷
// 拷贝无限堆积，是 Tunnel 约 50MB 上限的残留风险。

/// 限流日志：同一类别 10 秒最多一条，附带被抑制条数，避免刷屏
/// （TCP 丢弃、REJECT 等高频事件）。统一走 OrbitLog 分级：
/// 策略性丢弃（REJECT/QUIC 阻断）与畸形包为 debug（默认不落盘），
/// 容量上限为 warn/.memory，其余失败为 warn；调用方可显式指定
/// 级别/分类。限流在 OrbitLog 之前，被抑制时不构造消息、
/// 不做脱敏与落盘 IO，守扩展内存/CPU。
final class RateLimitedLogger: @unchecked Sendable {
    private let lock = NSLock()
    private var lastLog: [String: Date] = [:]
    private var suppressed: [String: Int] = [:]
    private let interval: TimeInterval

    init(interval: TimeInterval = 10) { self.interval = interval }

    /// 旧调用（仅类别字符串）：按类别名映射分级。
    func log(category: String, _ message: @autoclosure () -> String) {
        let grading = Self.grading(for: category)
        log(category: category, level: grading.level,
            orbitCategory: grading.category, message())
    }

    func log(category: String, level: OrbitLog.Level,
             orbitCategory: OrbitLog.Category,
             _ message: @autoclosure () -> String) {
        let now = Date()
        lock.lock()
        if let last = lastLog[category], now.timeIntervalSince(last) < interval {
            suppressed[category, default: 0] += 1
            lock.unlock()
            return
        }
        let count = suppressed[category] ?? 0
        lastLog[category] = now
        suppressed[category] = 0
        lock.unlock()
        let suffix = count > 0 ? "（另抑制 \(count) 条同类日志）" : ""
        OrbitLog.log(level, orbitCategory, "\(message())\(suffix)")
    }

    private static func grading(
        for category: String
    ) -> (level: OrbitLog.Level, category: OrbitLog.Category) {
        switch category {
        case "reject", "block-quic":
            return (.debug, .rule)
        case "tcp-drop", "other-proto", "malformed",
             "tun2socks-self", "tun2socks-input":
            return (.debug, .connection)
        case "fake-ip-unknown", "dns-over-limit",
             "tun2socks-fake-ip":
            return (.warn, .dns)
        case let name where name.hasPrefix("unsupported-")
            || name.hasPrefix("udp-relay-"):
            return (.warn, .node)
        case let name where name.hasSuffix("-full"):
            return (.warn, .memory)
        default:
            return (.warn, .connection)
        }
    }
}

/// 中继计数器（stopTunnel 时汇总日志，便于诊断）。
struct UDPRelayCounters {
    var udpPackets = 0
    var udpForwarded = 0
    var dnsPackets = 0
    var tcpDropped = 0
    var otherProtocolDropped = 0
    var malformedDropped = 0
    var rejectedDropped = 0
    var unsupportedDropped = 0
    var responsePackets = 0
    var dnsOverLimitDropped = 0
    var sendOverLimitDropped = 0
    /// 入包投递队列超限丢弃（有界背压，见文件头）。
    var inboundOverLimitDropped = 0
    /// 回包投递队列超限丢弃（同上）。
    var responseOverLimitDropped = 0
    /// udp-priority 生效时被提前到同批 TCP 之前的 UDP 包数。
    var udpPrioritizedPackets = 0
    /// smart UDP retry 换候选次数。
    var udpRetrySwitched = 0
    /// smart UDP retry 全部候选静默/失败耗尽次数。
    var udpRetryExhausted = 0
}

/// 节点配置指纹：kind/host/port/凭据/options 的 SHA-256。
/// 会话 key 用它区分「同名但配置已变」的节点；只进内存
/// 字典 key，不落日志（凭据不以明文出现在 key 中）。
func nodeConfigFingerprint(_ node: ProxyNode) -> String {
    var parts = [node.kind.rawValue, node.host ?? "",
                 node.port.map(String.init) ?? "",
                 node.username ?? "", node.password ?? ""]
    for key in node.options.keys.sorted() {
        parts.append("\(key)=\(node.options[key] ?? "")")
    }
    let digest = SHA256.hash(data: Data(parts.joined(
        separator: "\u{1}").utf8))
    return digest.map { String(format: "%02x", $0) }.joined()
}

final class UDPRelay {

    /// 响应包回调：(完整 IP 包, 地址族 AF_INET/AF_INET6)。
    /// 由 PacketFlowPump 设置，转发到 flow.writePackets。
    var onResponsePacket: ((Data, Int32) -> Void)?

    private let engine: RuleEngine
    private let dnsService: DNSService
    private let queue: DispatchQueue
    private let logger = RateLimitedLogger()

    // udp-priority 缓存：engine.profile 每次访问拷贝整份
    // Profile，逐包读太贵；1 秒节流刷新，热重载至多迟 1 秒。
    private let priorityLock = NSLock()
    private var cachedUDPPriority = true
    private var priorityCheckedAt = Date.distantPast
    // [IP Rewrite] 规则缓存（同 1 秒节流，逐包不拷贝 Profile）。
    private var cachedIPRewrites: [IPRewriteRule] = []
    private var ipRewritesCheckedAt = Date.distantPast

    // 入包/回包投递队列背压（包数+字节双上限，锁保护，
    // 任意线程占槽、queue 上执行时释放）。
    private static let maxPendingPackets = 512
    // 入/回单向常态上限 256KiB（约 170 个满 MTU 数据报；
    // 串行队列正常排空远快于灌入，超限丢弃新数据报由
    // 客户端重试/QUIC 重传兜底）。内存升档后按
    // MemoryBudget.Tier.udpPendingBytesPerDirection
    // 再收紧（128/64/32KiB），见 pendingByteCap。
    private static let maxPendingBytes = 256 * 1024
    private let pendingLock = NSLock()
    private var pendingInboundPackets = 0
    private var pendingInboundBytes = 0
    private var pendingResponsePackets = 0
    private var pendingResponseBytes = 0

    /// 四元组流标识：会话命中查找用（决策前）。
    private struct FlowKey: Hashable {
        let sourceAddress: [UInt8]
        let sourcePort: UInt16
        let destinationAddress: [UInt8]
        let destinationPort: UInt16
    }

    /// 会话 key：四元组 + 节点名 + 节点配置指纹。
    private struct SessionKey: Hashable {
        let flow: FlowKey
        let nodeName: String
        let nodeFingerprint: String
    }

    /// 一条流的 smart retry 上下文（只在 queue
    /// 上访问）：确认/耗尽/会话结束即从 retries
    /// 移除，缓冲与包上下文随之释放。
    private final class FlowRetry {
        var state: UDPRetryState
        let targetHost: String
        let parsed: ParsedIPPacket
        let segment: UDPSegment
        /// 本流 explain 记录状态（跨候选共用，
        /// 确认后由会话持有，流结束落盘一条）。
        let tracker: UDPFlowExplainTracker
        /// 当前尝试序号，静默定时器凭此+对象
        /// 身份识别过期回调。
        var generation = 0
        init(state: UDPRetryState, targetHost: String,
             parsed: ParsedIPPacket,
             segment: UDPSegment,
             tracker: UDPFlowExplainTracker) {
            self.state = state
            self.targetHost = targetHost
            self.parsed = parsed
            self.segment = segment
            self.tracker = tracker
        }
    }

    // 以下状态只在 queue 上访问。
    private var sessions: [SessionKey: UDPSessionBase] = [:]
    /// 四元组 -> 会话 key 索引（命中直转不决策）。
    private var flowIndex: [FlowKey: SessionKey] = [:]
    /// 四元组 -> 未确认流的 retry 上下文。
    private var retries: [FlowKey: FlowRetry] = [:]
    /// unsupported/建会话失败的流负缓存（到期时刻）：
    /// socks5-tls 等不支持类型不为每包重试决策+建会话。
    /// 上限 512 条（见 markUnsupported）。
    private var unsupportedFlows: [FlowKey: Date] = [:]
    private let unsupportedFlowTTL: TimeInterval = 30
    /// REJECT/block-quic/假 IP 无映射等即时失败
    /// 记录的去重表（流 -> 上次记录时刻）：这类
    /// 流不建会话、客户端会逐包重试，不去重会
    /// 逐包落盘刷掉流量记录。有界：上限 512，
    /// 超限清过期、仍满则整表清空（与
    /// unsupportedFlows 同口径）；30 秒内同流
    /// 只记一条，之后重试再记。
    private var immediateRecordFlows: [FlowKey: Date] = [:]
    private var cleanupTimer: DispatchSourceTimer?
    private var running = false
    private var nextIdentification: UInt16 = 0

    private let countersLock = NSLock()
    private var counters = UDPRelayCounters()

    private let sessionIdleTimeout: TimeInterval = 120
    private let maxSessions = 128
    /// DNS 在途查询上限（Task  spawn 前拦截，与 DNSService 内部
    /// 并发上限双层背压）：超限丢弃，客户端自行重试。
    private let maxInFlightDNS = 64
    private var inFlightDNS = 0   // 只在 queue 上访问

    init(engine: RuleEngine, dnsService: DNSService) {
        self.engine = engine
        self.dnsService = dnsService
        // 队列 QoS 按启动时配置定基线；热重载改开关后，
        // 逐个工作项的 QoS（见 enqueue）即时跟随缓存值。
        let priority = engine.profile.udpPriority
        self.cachedUDPPriority = priority
        self.queue = DispatchQueue(
            label: "com.example.orbit.udp-relay",
            qos: priority ? .userInteractive : .default)
    }

    /// 当前是否启用 udp-priority（1 秒节流读 Profile，
    /// PacketFlowPump 每批调用一次）。
    func udpPriorityEnabled() -> Bool {
        priorityLock.lock()
        let now = Date()
        if now.timeIntervalSince(priorityCheckedAt) < 1 {
            let cached = cachedUDPPriority
            priorityLock.unlock()
            return cached
        }
        priorityCheckedAt = now
        priorityLock.unlock()
        let value = engine.profile.udpPriority
        priorityLock.lock()
        cachedUDPPriority = value
        priorityLock.unlock()
        return value
    }

    /// [IP Rewrite] VIF 入口决策（PacketFlowPump 每包调用，
    /// 在 TCP/UDP 栈与规则之前）：reject/drop 命中返回动作，
    /// reflect/无命中返回 nil 继续原路径。规则空时零成本。
    /// 当前 [IP Rewrite] 规则快照（1 秒节流刷新）：
    /// PacketFlowPump 每批取一次，逐包只做纯判定，
    /// 不再每包加锁+读时钟；规则空时泵整段跳过。
    func currentIPRewrites() -> [IPRewriteRule] {
        let now = Date()
        priorityLock.lock()
        if now.timeIntervalSince(ipRewritesCheckedAt) < 1 {
            let cached = cachedIPRewrites
            priorityLock.unlock()
            return cached
        }
        ipRewritesCheckedAt = now
        priorityLock.unlock()
        let rules = engine.profile.ipRewrites
        priorityLock.lock()
        cachedIPRewrites = rules
        priorityLock.unlock()
        return rules
    }

    func ipRewriteDecision(packet: Data)
        -> IPRewriteRule.Action? {
        let rules = currentIPRewrites()
        guard !rules.isEmpty else { return nil }
        return IPRewritePacket.decision(rules: rules, packet: packet)
    }

    /// 当前积压下适用的单向字节上限：积压未越过
    /// high 档上限（64KiB）时直接用常态上限，免逐包
    /// 查档位（currentTier 含锁与可能的重采样）；
    /// 越过后才按内存档位收紧。压力下已积压部分
    /// 不追溯丢弃，只拦新数据报继续灌入。
    private func pendingByteCap(current: Int,
                                adding: Int) -> Int {
        if current + adding
            <= MemoryBudget.Tier.high
                .udpPendingBytesPerDirection {
            return Self.maxPendingBytes
        }
        return MemoryBudget.currentTier()
            .udpPendingBytesPerDirection
    }

    /// 占入包槽；满返回 false（调用方丢弃并计数）。
    private func acquireInboundSlot(bytes: Int) -> Bool {
        pendingLock.lock()
        let current = pendingInboundBytes
        pendingLock.unlock()
        let cap = pendingByteCap(current: current,
                                 adding: bytes)
        pendingLock.lock(); defer { pendingLock.unlock() }
        guard pendingInboundPackets < Self.maxPendingPackets,
              pendingInboundBytes + bytes <= cap
        else { return false }
        pendingInboundPackets += 1
        pendingInboundBytes += bytes
        return true
    }

    private func releaseInboundSlot(bytes: Int) {
        pendingLock.lock(); defer { pendingLock.unlock() }
        pendingInboundPackets = max(0, pendingInboundPackets - 1)
        pendingInboundBytes = max(0, pendingInboundBytes - bytes)
    }

    /// 整批占入包槽（handleBatch 用）：全有或全无，
    /// 失败时调用方退回逐包占槽接受前缀部分。
    private func acquireInboundSlots(count: Int,
                                     bytes: Int) -> Bool {
        pendingLock.lock()
        let current = pendingInboundBytes
        pendingLock.unlock()
        let cap = pendingByteCap(current: current,
                                 adding: bytes)
        pendingLock.lock(); defer { pendingLock.unlock() }
        guard pendingInboundPackets + count
                <= Self.maxPendingPackets,
              pendingInboundBytes + bytes <= cap
        else { return false }
        pendingInboundPackets += count
        pendingInboundBytes += bytes
        return true
    }

    private func releaseInboundSlots(count: Int, bytes: Int) {
        pendingLock.lock(); defer { pendingLock.unlock() }
        pendingInboundPackets = max(
            0, pendingInboundPackets - count)
        pendingInboundBytes = max(
            0, pendingInboundBytes - bytes)
    }

    /// 占回包槽；满返回 false（调用方丢弃该响应数据报）。
    private func acquireResponseSlot(bytes: Int) -> Bool {
        pendingLock.lock()
        let current = pendingResponseBytes
        pendingLock.unlock()
        let cap = pendingByteCap(current: current,
                                 adding: bytes)
        pendingLock.lock(); defer { pendingLock.unlock() }
        guard pendingResponsePackets < Self.maxPendingPackets,
              pendingResponseBytes + bytes <= cap
        else { return false }
        pendingResponsePackets += 1
        pendingResponseBytes += bytes
        return true
    }

    private func releaseResponseSlot(bytes: Int) {
        pendingLock.lock(); defer { pendingLock.unlock() }
        pendingResponsePackets = max(0, pendingResponsePackets - 1)
        pendingResponseBytes = max(0, pendingResponseBytes - bytes)
    }

    /// 向串行队列投递，QoS 跟随 udp-priority：
    /// 开=.userInteractive（游戏模式抢占 CPU），关=.default。
    private func enqueue(_ work: @escaping () -> Void) {
        queue.async(qos: udpPriorityEnabled()
                        ? .userInteractive : .default,
                    execute: work)
    }

    /// PacketFlowPump 批内重排计数（UDP 提前于 TCP 的包数）。
    func notePrioritizedPackets(_ count: Int) {
        guard count > 0 else { return }
        bump { $0.udpPrioritizedPackets += count }
    }

    // MARK: 生命周期

    func start() {
        queue.async { [weak self] in
            guard let self, !self.running else { return }
            self.running = true
            let timer = DispatchSource.makeTimerSource(queue: self.queue)
            // 清理不要求准点：leeway 合并唤醒省电。
            timer.schedule(deadline: .now() + 30, repeating: 30,
                           leeway: .seconds(5))
            timer.setEventHandler { [weak self] in self?.cleanupIdleSessions() }
            timer.resume()
            self.cleanupTimer = timer
            OrbitLog.info(.connection,
                "UDP 中继已启动（udp-priority="
                + "\(self.udpPriorityEnabled() ? "开" : "关")）")
        }
    }

    func stop() {
        queue.sync {
            running = false
            cleanupTimer?.cancel()
            cleanupTimer = nil
            for session in sessions.values {
                // 流结束落盘 explain 记录（无响应
                // 记失败并注明隧道停止）。
                if let tracker = session.explainTracker,
                   let record = tracker.finish(
                       failed: tracker.download == 0,
                       failureReason: tracker.download == 0
                           ? (tracker.pendingFailureReason
                               ?? "隧道停止时 UDP 流未收到响应")
                           : nil) {
                    TrafficStore.append(record)
                }
                session.cancel()
            }
            sessions.removeAll()
            flowIndex.removeAll()
            retries.removeAll()
            unsupportedFlows.removeAll()
            immediateRecordFlows.removeAll()
        }
        OrbitLog.info(.connection, "UDP 中继已停止：\(countersSnapshot())")
    }

    func countersSnapshot() -> UDPRelayCounters {
        countersLock.lock(); defer { countersLock.unlock() }
        return counters
    }

    private func bump(_ mutate: (inout UDPRelayCounters) -> Void) {
        countersLock.lock()
        mutate(&counters)
        countersLock.unlock()
    }

    // MARK: 入包处理

    /// 处理一个 TUN 读到的 IP 包。可从任意线程调用。
    func handle(packet: Data) {
        handleBatch([packet])
    }

    /// 批量处理一批 TUN 包（PacketFlowPump 每批 readPackets
    /// 调用一次）：解析/分类在调用线程逐包进行，投递到
    /// 串行 queue 只投一个工作块（此前每包一个 queue.async
    /// + 一次 udp-priority 检查 + 多次计数器锁），入包槽
    /// 整批占、计数整批合并。批内顺序与逐包处理一致
    /// （DNS 与普通 UDP 相对序不变）。
    func handleBatch(_ packets: [Data]) {
        guard !packets.isEmpty else { return }
        struct Work {
            let parsed: ParsedIPPacket
            let segment: UDPSegment
            let protocolKind: UDPProtocolKind
            let isDNS: Bool
        }
        var works: [Work] = []
        works.reserveCapacity(packets.count)
        var delta = UDPRelayCounters()
        for packet in packets {
            let parsed: ParsedIPPacket
            do {
                parsed = try IPPacket.parse(packet)
            } catch {
                delta.malformedDropped += 1
                logger.log(category: "malformed",
                           "IP 包解析失败，丢弃：\(error)")
                continue
            }
            if parsed.isTCP {
                // 明确不转发：TCP 走系统 HTTP 代理路径。
                delta.tcpDropped += 1
                logger.log(category: "tcp-drop",
                           "TCP TUN 包不转发（走系统代理路径）："
                           + "\(parsed.sourceString) -> "
                           + "\(parsed.destinationString)")
                continue
            }
            guard parsed.isUDP else {
                delta.otherProtocolDropped += 1
                logger.log(category: "other-proto",
                           "不支持的 IP 协议 "
                           + "\(parsed.protocolNumber) 包丢弃："
                           + "\(parsed.sourceString) -> "
                           + "\(parsed.destinationString)")
                continue
            }
            let segment: UDPSegment
            do {
                // 不验 UDP 校验和：TUN 包常带校验和
                // 卸载（offload）留下的 0/未完成值，
                // 系统栈本会在网卡侧补算，进 TUN 后
                // 验算会误杀正常 UDP（QUIC/游戏/DNS）。
                // 载荷完整性由上层协议（QUIC/TLS/
                // DNS 事务）自校验，转发层不重复验。
                segment = try IPPacket.parseUDP(
                    parsed, verifyChecksum: false)
            } catch {
                delta.malformedDropped += 1
                logger.log(category: "malformed",
                           "UDP 段解析失败，丢弃：\(error)")
                continue
            }
            delta.udpPackets += 1
            guard segment.destinationPort != 0 else {
                delta.malformedDropped += 1
                logger.log(category: "malformed",
                           "UDP 目的端口为 0，丢弃")
                continue
            }
            // PROTOCOL 判定（决策前）：STUN/QUIC/UDP
            // 分类，protocolName 传规则引擎。
            let protocolKind = UDPProtocolClassifier.classify(
                segment.payload,
                destinationPort: Int(segment.destinationPort))
            // DNS 拦截：UDP/53 交 DNSService；载荷判定
            // 为 STUN/QUIC 的不拦截，走普通 UDP 决策
            // （理由见文件头）。
            let isDNS = segment.destinationPort == 53
                && protocolKind == .udp
            if isDNS { delta.dnsPackets += 1 }
            works.append(Work(parsed: parsed, segment: segment,
                              protocolKind: protocolKind,
                              isDNS: isDNS))
        }
        if delta.udpPackets > 0 || delta.malformedDropped > 0
            || delta.tcpDropped > 0
            || delta.otherProtocolDropped > 0
            || delta.dnsPackets > 0 {
            bump { counters in
                counters.udpPackets += delta.udpPackets
                counters.malformedDropped += delta.malformedDropped
                counters.tcpDropped += delta.tcpDropped
                counters.otherProtocolDropped
                    += delta.otherProtocolDropped
                counters.dnsPackets += delta.dnsPackets
            }
        }
        guard !works.isEmpty else { return }
        // 入包背压：投递队列有界，洪泛时丢弃新数据报。
        // 整批占槽失败时逐包占槽接受前缀（与逐包语义
        // 一致：先到先得，超限尾部丢弃）。
        var totalBytes = 0
        for work in works {
            totalBytes += work.segment.payload.count
        }
        var accepted = works
        var acceptedBytes = totalBytes
        if !acquireInboundSlots(count: works.count,
                                bytes: totalBytes) {
            accepted = []
            acceptedBytes = 0
            var dropped = 0
            for work in works {
                let bytes = work.segment.payload.count
                if acquireInboundSlot(bytes: bytes) {
                    accepted.append(work)
                    acceptedBytes += bytes
                } else {
                    dropped += 1
                    logger.log(
                        category: "udp-inbound-full",
                        "UDP 入包队列达上限，丢弃数据报 "
                        + "\(work.parsed.sourceString) -> "
                        + "\(work.parsed.destinationString):"
                        + "\(work.segment.destinationPort)")
                }
            }
            if dropped > 0 {
                bump { $0.inboundOverLimitDropped += dropped }
            }
            guard !accepted.isEmpty else { return }
        }
        let batch = accepted
        let batchBytes = acceptedBytes
        enqueue { [weak self] in
            guard let self else { return }
            self.releaseInboundSlots(count: batch.count,
                                     bytes: batchBytes)
            for work in batch {
                if work.isDNS {
                    self.startDNSOnQueue(
                        parsed: work.parsed,
                        segment: work.segment)
                } else {
                    self.forwardUDP(
                        parsed: work.parsed,
                        segment: work.segment,
                        protocolKind: work.protocolKind)
                }
            }
        }
    }

    /// DNS 查询启动（须在 queue 上调用）：在途计数
    /// 超限不 spawn Task 直接丢弃。
    private func startDNSOnQueue(parsed: ParsedIPPacket,
                                 segment: UDPSegment) {
        let query = segment.payload
        guard running else { return }
        guard inFlightDNS < maxInFlightDNS else {
            bump { $0.dnsOverLimitDropped += 1 }
            logger.log(
                category: "dns-over-limit",
                "DNS 在途查询达上限 \(maxInFlightDNS)，新查询丢弃")
            return
        }
        inFlightDNS += 1
        Task { [weak self] in
            let response = await self?.dnsService.handle(
                query: query, sourceIP: parsed.sourceString,
                sourcePort: Int(segment.sourcePort),
                inboundPort: Int(segment.destinationPort))
            guard let self else { return }
            self.enqueue { [weak self] in
                guard let self else { return }
                self.inFlightDNS = max(0, self.inFlightDNS - 1)
                guard self.running, let response else { return }
                self.emitResponse(payload: response,
                                  fromAddress: parsed.destinationAddress,
                                  fromPort: segment.destinationPort,
                                  toAddress: parsed.sourceAddress,
                                  toPort: segment.sourcePort)
            }
        }
    }

    /// 在 queue 上执行：先按四元组查会话（命中直转），
    /// 新流才决策 + 创建会话 + 发送。
    private func forwardUDP(parsed: ParsedIPPacket, segment: UDPSegment,
                            protocolKind: UDPProtocolKind) {
        guard running else { return }
        let flow = FlowKey(
            sourceAddress: parsed.sourceAddress,
            sourcePort: segment.sourcePort,
            destinationAddress: parsed.destinationAddress,
            destinationPort: segment.destinationPort)
        if let key = flowIndex[flow],
           let session = sessions[key] {
            session.lastActivity = Date()
            // 未确认阶段的新数据报进 retry 缓冲，
            // 换候选时一并重发（超限只丢缓冲副本）。
            if let retry = retries[flow] {
                retry.state.noteSent(segment.payload)
            }
            session.explainTracker?.noteSent(
                bytes: segment.payload.count)
            session.send(payload: segment.payload)
            bump { $0.udpForwarded += 1 }
            return
        }
        // unsupported 负缓存期内直接丢弃，不重复决策/建会话
        // （配置修复后至多等 TTL 恢复；REJECT/block-quic
        // 不入负缓存，adaptive 需观察重试包）。
        if let until = unsupportedFlows[flow] {
            if until > Date() {
                bump { $0.unsupportedDropped += 1 }
                return
            }
            unsupportedFlows.removeValue(forKey: flow)
        }

        // 目的为假 IP 时先还原域名，按域名决策并把域名交给代理端解析；
        // 映射已被淘汰则无法路由，丢弃（客户端重新查询可恢复）。
        let targetHost: String
        if dnsService.isFakeIP(parsed.destinationAddress) {
            guard let domain = dnsService.domain(forFakeIP: parsed.destinationAddress)
            else {
                bump { $0.malformedDropped += 1 }
                logger.log(category: "fake-ip-unknown",
                           "假 IP \(parsed.destinationString) 无映射（可能已被淘汰），丢弃")
                if shouldRecordImmediate(flow) {
                    TrafficStore.append(TrafficRecord(
                        host: parsed.destinationString,
                        port: Int(segment.destinationPort),
                        rule: "FAKE-IP-UNKNOWN",
                        policy: "REJECT",
                        upload: Int64(segment.payload.count),
                        failed: true, outboundKind: "local",
                        dnsResult: "假 IP \(parsed.destinationString) 无映射",
                        failureReason: "假 IP 无映射（可能已被淘汰），UDP 丢弃",
                        durationMs: 0))
                }
                return
            }
            targetHost = domain
        } else {
            targetHost = parsed.destinationString
        }

        // 有序候选：smart 组（或 select 选中 smart）
        // 给 retry 顺序，其余策略单候选。与旧
        // decision 同一求值、同样消费一次选择。
        let flowStartedAt = Date()
        // 精确版决策：多一次有界策略链展开（仅
        // 新流，逐包命中会话不决策），换
        // DecisionDetail 落盘 explain 三字段，
        // dnsResult 为决策时缓存摘要，不为记录
        // 额外解析 DNS。
        let decision = engine.decisionCandidatesDetailed(
            host: targetHost, port: Int(segment.destinationPort),
            context: RuleMatchContext(
                protocolName: protocolKind.rawValue,
                inboundPort: Int(segment.destinationPort),
                sourceIP: parsed.sourceString,
                sourcePort: Int(segment.sourcePort))
                .withCurrentNetwork())
        let firstNode = decision.nodes.first ?? .direct
        // block-quic：UDP/443（QUIC）按手册语义丢弃
        // （per-policy/all-proxy/all/always-allow + 每策略
        // auto/on/off/adaptive）。
        // MITM auto-quic-block（默认 true）：MITM 目标的
        // QUIC 恒阻断，即使 block-quic=always-allow。
        // 新流只取一次 Profile 快照（此前 mitm/general
        // 各访问一次、每次整份拷贝+加锁）。
        let profile = engine.profile
        let mitmAutoBlock = protocolKind == .quic
            && segment.destinationPort == 443
            && profile.mitm.options["auto-quic-block"]?
                .lowercased() != "false"
            && MITMHostnameMatcher.shouldIntercept(
                host: targetHost, port: 443,
                config: profile.mitm)
        // 顺序：规则决策在先——PROTOCOL,QUIC,REJECT 已
        // REJECT 时走下方 REJECT 分支（日志记命中规则），
        // block-quic 不抢；block-quic 只阻断判定为 QUIC
        // 的 UDP/443，STUN/普通 UDP over 443 不误阻断。
        // 显式 PROTOCOL,QUIC,DIRECT 仍受 block-quic
        // 全局开关约束（既有语义不变）。
        if firstNode.kind == .reject {
            bump { $0.rejectedDropped += 1 }
            logger.log(category: "reject",
                       "UDP REJECT \(targetHost):\(segment.destinationPort)（\(decision.detail.rule)）")
            if shouldRecordImmediate(flow) {
                TrafficStore.append(decision.detail.makeRecord(
                    time: flowStartedAt, host: targetHost,
                    port: Int(segment.destinationPort),
                    policy: firstNode.name,
                    outboundKind: firstNode.kind.rawValue,
                    upload: Int64(segment.payload.count),
                    failed: true,
                    failureReason: "规则 REJECT 拦截 UDP"))
            }
            return
        }
        if mitmAutoBlock {
            bump { $0.rejectedDropped += 1 }
            logger.log(category: "block-quic",
                       "丢弃 QUIC \(targetHost):443")
            if shouldRecordImmediate(flow) {
                TrafficStore.append(decision.detail.makeRecord(
                    time: flowStartedAt, host: targetHost,
                    port: Int(segment.destinationPort),
                    policy: firstNode.name,
                    outboundKind: firstNode.kind.rawValue,
                    upload: Int64(segment.payload.count),
                    failed: true,
                    failureReason: "MITM auto-quic-block 阻断 QUIC/443"))
            }
            return
        }
        // 候选过滤：UDP 不支持的协议、udp-relay
        // 关闭/非法、per-policy block-quic 命中的
        // 候选跳过（配置原因，不回报降分），其余
        // 按序 retry。首选被跳过时日志说明，不
        // 静默换出口。
        let candidates = decision.nodes.filter { node in
            Self.udpCandidateEligible(
                node: node, targetHost: targetHost,
                protocolKind: protocolKind,
                destinationPort: segment.destinationPort,
                general: profile.general)
        }
        guard let node = candidates.first else {
            // 无可用候选：沿用旧单节点口径处理
            // 首选（unsupported 行为开关/负缓存/
            // block-quic/udp-relay 日志）。
            handleNoUDPCandidate(
                flow: flow, node: firstNode,
                targetHost: targetHost, parsed: parsed,
                segment: segment, protocolKind: protocolKind,
                profile: profile, detail: decision.detail,
                startedAt: flowStartedAt)
            return
        }
        if node.name != firstNode.name {
            logger.log(category: "udp-candidate-skip",
                       "UDP 首选 \(firstNode.name) 不可用"
                       + "（协议不支持/udp-relay 关闭/"
                       + "block-quic），改用候选 \(node.name)")
        }
        let tracker = UDPFlowExplainTracker(
            detail: decision.detail, host: targetHost,
            port: Int(segment.destinationPort),
            policy: node.name,
            outboundKind: node.kind.rawValue,
            startedAt: flowStartedAt)
        tracker.noteSent(bytes: segment.payload.count)
        let retry = FlowRetry(
            state: UDPRetryState(candidates: candidates),
            targetHost: targetHost, parsed: parsed,
            segment: segment, tracker: tracker)
        retries[flow] = retry
        retry.state.noteSent(segment.payload)
        guard startAttempts(flow: flow, retry: retry,
                            replay: [segment.payload])
        else {
            // 全部候选建会话抛错（已逐个回报
            // 降分）：负缓存防每包重试。
            retries.removeValue(forKey: flow)
            bump { $0.unsupportedDropped += 1 }
            markUnsupported(flow)
            if let record = tracker.finish(
                failed: true, endAt: Date()) {
                TrafficStore.append(record)
            }
            let candidateNames = candidates
                .map { $0.name }.joined(separator: ",")
            logger.log(category: "session-create",
                       "UDP 会话创建全部失败 -> "
                       + "\(targetHost):\(segment.destinationPort)"
                       + "（候选 \(candidateNames)）")
            return
        }
        bump { $0.udpForwarded += 1 }
        OrbitLog.debug(.connection,
            "UDP 新会话 \(parsed.sourceString):\(segment.sourcePort) -> "
            + "\(targetHost):\(segment.destinationPort) 经 \(node.name)"
            + "（\(decision.detail.rule)，PROTOCOL=\(protocolKind.rawValue)"
            + (candidates.count > 1
                ? "，retry 候选 \(candidates.count) 个" : "")
            + "）")
    }

    /// 候选是否可走 UDP：协议支持、udp-relay
    /// 未关闭/合法、QUIC/443 未被 per-policy
    /// block-quic 阻断。REJECT 不入候选。
    private static func udpCandidateEligible(
        node: ProxyNode, targetHost: String,
        protocolKind: UDPProtocolKind,
        destinationPort: UInt16,
        general: [String: String]) -> Bool {
        switch node.kind {
        case .direct, .socks5, .ss, .trojan, .vless,
             .vmess, .hysteria2, .tuic, .snell,
             .wireguard, .tailscale, .trusttunnel,
             .anytls, .h2Connect, .masque, .ssr,
             .shadowquic:
            break
        case .reject, .http, .https, .ssh, .naive,
             .socks5TLS:
            return false
        }
        if node.kind != .direct,
           (try? Upstream.udpRelayEnabled(node: node))
            != true {
            return false
        }
        if protocolKind == .quic,
           destinationPort == 443,
           BlockQUICDecider.shared.shouldBlock(
               host: targetHost, node: node,
               general: general) {
            return false
        }
        return true
    }

    /// 无可用 UDP 候选时的旧口径处理（须在
    /// queue 上）：unsupported 协议看
    /// udp-policy-not-supported-behaviour，
    /// DIRECT 时直连建会话；其余丢弃+负缓存。
    private func handleNoUDPCandidate(
        flow: FlowKey, node: ProxyNode,
        targetHost: String, parsed: ParsedIPPacket,
        segment: UDPSegment,
        protocolKind: UDPProtocolKind,
        profile: Profile, detail: DecisionDetail,
        startedAt: Date) {
        // 即时失败记录（unsupported/block-quic/
        // udp-relay 关闭）共用：三字段齐全，原因
        // 如实；同流后续包进 unsupported 负缓存
        // 不再重复记录。
        func recordFailure(_ reason: String) {
            TrafficStore.append(detail.makeRecord(
                time: startedAt, host: targetHost,
                port: Int(segment.destinationPort),
                policy: node.name,
                outboundKind: node.kind.rawValue,
                upload: Int64(segment.payload.count),
                failed: true, failureReason: reason))
        }
        switch node.kind {
        case .http, .https, .ssh, .naive, .socks5TLS:
            let behaviour = (profile.general[
                "udp-policy-not-supported-behaviour"]
                ?? "REJECT").uppercased()
            if behaviour == "DIRECT" {
                let tracker = UDPFlowExplainTracker(
                    detail: detail, host: targetHost,
                    port: Int(segment.destinationPort),
                    policy: ProxyNode.direct.name,
                    outboundKind: ProxyNode.Kind.direct
                        .rawValue,
                    startedAt: startedAt)
                tracker.noteSent(
                    bytes: segment.payload.count)
                let retry = FlowRetry(
                    state: UDPRetryState(
                        candidates: [.direct]),
                    targetHost: targetHost,
                    parsed: parsed, segment: segment,
                    tracker: tracker)
                retries[flow] = retry
                retry.state.noteSent(segment.payload)
                if startAttempts(
                    flow: flow, retry: retry,
                    replay: [segment.payload]) {
                    bump { $0.udpForwarded += 1 }
                } else {
                    retries.removeValue(forKey: flow)
                    bump { $0.unsupportedDropped += 1 }
                    markUnsupported(flow)
                    if let record = tracker.finish(
                        failed: true, endAt: Date()) {
                        TrafficStore.append(record)
                    }
                }
                return
            }
            bump { $0.unsupportedDropped += 1 }
            markUnsupported(flow)
            logger.log(
                category: "unsupported-\(node.kind.rawValue)",
                "UDP 不支持经 \(node.kind.rawValue) 节点 "
                + "\(node.name) 转发，丢弃 "
                + "\(targetHost):\(segment.destinationPort)"
                + "（\(detail.rule)）")
            recordFailure(
                "UDP 不支持经 \(node.kind.rawValue) 节点 \(node.name) 转发")
        default:
            // 协议支持但候选全被过滤：block-quic
            // 或 udp-relay 关闭/非法，日志区分。
            if protocolKind == .quic,
               segment.destinationPort == 443,
               BlockQUICDecider.shared.shouldBlock(
                   host: targetHost, node: node,
                   general: profile.general) {
                bump { $0.rejectedDropped += 1 }
                logger.log(category: "block-quic",
                           "丢弃 QUIC \(targetHost):443")
                if shouldRecordImmediate(flow) {
                    recordFailure(
                        "block-quic 阻断 QUIC/443")
                }
                return
            }
            bump { $0.unsupportedDropped += 1 }
            markUnsupported(flow)
            do {
                _ = try Upstream.udpRelayEnabled(node: node)
                logger.log(category: "udp-relay-off",
                           "节点 \(node.name) 配置 "
                           + "udp-relay=false，UDP 丢弃")
                recordFailure(
                    "节点 \(node.name) 配置 udp-relay=false，UDP 丢弃")
            } catch {
                logger.log(category: "udp-relay-invalid",
                           "UDP 丢弃：\(error)")
                recordFailure("UDP 丢弃：\(error)")
            }
        }
    }

    /// 从 retry.state.current 起逐候选建会话
    /// 并重发 replay 数据报（须在 queue 上）：
    /// 建会话抛错即回报 recordConnectionFailure
    /// 降分（与 TCP 建连失败一致）并换下一
    /// 候选；成功后挂静默定时器。全部抛错
    /// 返回 false（state 已耗尽）。
    private func startAttempts(flow: FlowKey,
                               retry: FlowRetry,
                               replay: [Data]) -> Bool {
        while let node = retry.state.current {
            let key = SessionKey(
                flow: flow, nodeName: node.name,
                nodeFingerprint: nodeConfigFingerprint(node))
            // 满时淘汰最久未活跃会话给新流让位，
            // 而非丢弃新流（旧会话多为已结束未
            // 清理的 QUIC/游戏流）。
            if sessions[key] == nil,
               sessions.count >= maxSessions,
               let (lruKey, lru) = sessions.min(by: {
                   $0.value.lastActivity
                       < $1.value.lastActivity
               }) {
                sessions.removeValue(forKey: lruKey)
                if flowIndex[lruKey.flow] == lruKey {
                    flowIndex.removeValue(
                        forKey: lruKey.flow)
                }
                if lruKey.flow != flow {
                    retries.removeValue(forKey: lruKey.flow)
                }
                if let tracker = lru.explainTracker,
                   let record = tracker.finish(
                       failed: tracker.download == 0,
                       failureReason: tracker.download == 0
                           ? "UDP 会话数达上限被淘汰，未收到响应"
                           : nil) {
                    TrafficStore.append(record)
                }
                lru.cancel()
                logger.log(category: "session-evict",
                           "UDP 会话数达上限 "
                           + "\(maxSessions)，淘汰最久未活跃会话")
            }
            retry.tracker.noteCandidate(
                policy: node.name,
                outboundKind: node.kind.rawValue)
            do {
                let session = try makeSession(
                    key: key, node: node,
                    targetHost: retry.targetHost,
                    targetPort: retry.segment
                        .destinationPort,
                    parsed: retry.parsed,
                    segment: retry.segment)
                session.explainTracker = retry.tracker
                sessions[key] = session
                flowIndex[flow] = key
                retry.generation += 1
                session.start()
                for payload in replay {
                    session.send(payload: payload)
                }
                scheduleSilentCheck(flow: flow,
                                    retry: retry)
                return true
            } catch {
                retry.tracker.noteFailure(
                    "UDP 会话创建失败（\(node.name)）：\(error)")
                engine.recordConnectionFailure(
                    node: node.name,
                    host: retry.targetHost)
                logger.log(category: "session-create",
                           "UDP 会话创建失败 \(node.name) -> "
                           + "\(retry.targetHost):"
                           + "\(retry.segment.destinationPort)"
                           + "：\(error)")
                guard let step = retry.state
                    .advanceAfterFailure(),
                      step.next != nil else {
                    return false
                }
                bump { $0.udpRetrySwitched += 1 }
            }
        }
        return false
    }

    /// 静默窗定时器：到点仍无首响应则判当前
    /// 候选静默失败并换候选（单候选只降分、
    /// 会话保留，见 failCurrentAttempt）。
    private func scheduleSilentCheck(flow: FlowKey,
                                     retry: FlowRetry) {
        let generation = retry.generation
        queue.asyncAfter(
            deadline: .now()
                + UDPRetryState.silentTimeout
        ) { [weak self, weak retry] in
            guard let self, let retry, self.running,
                  self.retries[flow] === retry,
                  retry.generation == generation,
                  !retry.state.confirmed,
                  let key = self.flowIndex[flow],
                  let session = self.sessions[key],
                  !session.hasRespondedForSmart
            else { return }
            self.failCurrentAttempt(
                flow: flow, retry: retry,
                explicitReason: nil)
        }
    }

    /// 当前候选失败（须在 queue 上）：
    /// explicitReason 非 nil 为会话显式失败，
    /// nil 为静默超时。失败回报降分与 TCP
    /// 一致：显式失败 recordConnectionFailure、
    /// 静默 recordUDPSilentFailure，各候选只
    /// 回报一次。有下一候选时拆旧会话、换
    /// 候选重发未确认数据；无下一候选时
    /// 静默失败保留会话（迟到响应仍可达，
    /// 旧口径），显式失败拆会话。
    private func failCurrentAttempt(
        flow: FlowKey, retry: FlowRetry,
        explicitReason: String?) {
        guard let step = retry.state
            .advanceAfterFailure() else {
            retries.removeValue(forKey: flow)
            return
        }
        retry.tracker.noteFailure(
            explicitReason.map {
                "UDP 会话失败（\(step.failed.name)）：\($0)"
            } ?? "UDP 首响应静默超时（\(step.failed.name)）")
        if explicitReason != nil {
            engine.recordConnectionFailure(
                node: step.failed.name,
                host: retry.targetHost)
        } else {
            engine.recordUDPSilentFailure(
                node: step.failed.name,
                host: retry.targetHost)
        }
        guard let next = step.next else {
            if retry.state.candidates.count > 1 {
                bump { $0.udpRetryExhausted += 1 }
            }
            retries.removeValue(forKey: flow)
            if explicitReason != nil {
                removeSession(flow: flow)
                if let record = retry.tracker.finish(
                    failed: true, endAt: Date()) {
                    TrafficStore.append(record)
                }
            }
            // 静默超时单候选保留会话：不落盘，
            // 迟到响应 noteReceived 清失败原因，
            // 空闲清理时按最终结局落盘。
            logger.log(
                category: "udp-retry-exhausted",
                "UDP \(retry.targetHost):"
                + "\(retry.segment.destinationPort) "
                + "候选 \(step.failed.name) "
                + (explicitReason.map {
                    "失败（\($0)）"
                } ?? "静默超时")
                + "，无更多候选")
            return
        }
        bump { $0.udpRetrySwitched += 1 }
        logger.log(
            category: "udp-retry-switch",
            "UDP \(retry.targetHost):"
            + "\(retry.segment.destinationPort) 候选 "
            + "\(step.failed.name) "
            + (explicitReason.map { "失败（\($0)）" }
                ?? "静默超时")
            + "，换候选 \(next.name) 重发 "
            + "\(step.replay.count) 个未确认数据报")
        removeSession(flow: flow)
        if !startAttempts(flow: flow, retry: retry,
                          replay: step.replay) {
            retries.removeValue(forKey: flow)
            bump { $0.unsupportedDropped += 1 }
            markUnsupported(flow)
            if let record = retry.tracker.finish(
                failed: true, endAt: Date()) {
                TrafficStore.append(record)
            }
        }
    }

    /// 拆掉该流当前会话（须在 queue 上）。
    private func removeSession(flow: FlowKey) {
        guard let key = flowIndex[flow] else { return }
        flowIndex.removeValue(forKey: flow)
        if let session = sessions.removeValue(
            forKey: key) {
            session.cancel()
        }
    }

    /// 首响应确认（makeSession 回包路径调用，
    /// 须在 queue 上）：清缓冲并移除 retry
    /// 上下文，之后永不重放。
    private func noteRetryConfirmed(flow: FlowKey) {
        guard let retry = retries[flow] else { return }
        retry.state.noteResponse()
        retries.removeValue(forKey: flow)
    }

    /// 即时失败记录去重判定（须在 queue 上）：
    /// 同流 30 秒内只记一条；表有界（512），
    /// 满时先清过期、仍满整表清空。
    private func shouldRecordImmediate(
        _ flow: FlowKey) -> Bool {
        let now = Date()
        if let last = immediateRecordFlows[flow],
           now.timeIntervalSince(last) < 30 {
            return false
        }
        if immediateRecordFlows.count > 512 {
            immediateRecordFlows = immediateRecordFlows
                .filter { now.timeIntervalSince($0.value) < 30 }
            if immediateRecordFlows.count > 512 {
                immediateRecordFlows.removeAll()
            }
        }
        immediateRecordFlows[flow] = now
        return true
    }

    /// 记录 unsupported 流（有界：超限清空，防洪泛撑爆）。
    private func markUnsupported(_ flow: FlowKey) {
        if unsupportedFlows.count > 512 {
            unsupportedFlows.removeAll()
        }
        unsupportedFlows[flow] = Date().addingTimeInterval(
            unsupportedFlowTTL)
    }

    private func makeSession(key: SessionKey, node: ProxyNode,
                             targetHost: String, targetPort: UInt16,
                             parsed: ParsedIPPacket,
                             segment: UDPSegment) throws -> UDPSessionBase {
        // 响应回调：回 queue 更新活跃时间并封装回包。
        // 身份校验：回调只认自己这个会话实例，旧会话的迟到回调
        // 不得误杀/冒充同 key 的新会话（holder 在建会话后回填）。
        final class SessionHolder {
            weak var session: UDPSessionBase?
            var responded = false
        }
        let holder = SessionHolder()
        let sessionStartedAt = Date()
        let onPayload: (Data) -> Void = { [weak self] payload in
            guard let self else { return }
            // 回包背压：上游洪泛而 queue 积压时丢弃新响应，
            // 不让 NWConnection 接收循环把载荷无限堆进队列。
            guard self.acquireResponseSlot(bytes: payload.count)
            else {
                self.bump { $0.responseOverLimitDropped += 1 }
                self.logger.log(
                    category: "udp-response-full",
                    "UDP 回包队列达上限，丢弃响应数据报 "
                    + "\(targetHost):\(targetPort)")
                return
            }
            self.enqueue { [weak self] in
                guard let self else { return }
                self.releaseResponseSlot(bytes: payload.count)
                guard self.running,
                      let session = self.sessions[key],
                      session === holder.session else { return }
                session.lastActivity = Date()
                session.explainTracker?.noteReceived(
                    bytes: payload.count)
                if !holder.responded {
                    holder.responded = true
                    session.hasRespondedForSmart = true
                    // 首响应确认当前候选：清 retry
                    // 缓冲，之后永不重放已确认流。
                    self.noteRetryConfirmed(flow: key.flow)
                    // Smart UDP 反馈：首响应延迟
                    // （自本候选建会话起）进入评分。
                    self.engine.recordUDPResponse(
                        node: node.name, host: targetHost,
                        latencyMs: Date().timeIntervalSince(
                            sessionStartedAt) * 1000)
                }
                self.emitResponse(payload: payload,
                                  fromAddress: parsed.destinationAddress,
                                  fromPort: segment.destinationPort,
                                  toAddress: parsed.sourceAddress,
                                  toPort: segment.sourcePort)
            }
        }
        let onFailure: (String) -> Void = { [weak self] reason in
            guard let self else { return }
            self.enqueue { [weak self] in
                guard let self,
                      let session = self.sessions[key],
                      session === holder.session else { return }
                // 未确认阶段显式失败：换下一候选
                // 重发未确认数据（无候选则拆会话，
                // 均在 failCurrentAttempt 内处理）。
                if let retry = self.retries[key.flow],
                   !holder.responded,
                   !retry.state.confirmed,
                   retry.state.current?.name == node.name {
                    self.failCurrentAttempt(
                        flow: key.flow, retry: retry,
                        explicitReason: reason)
                    return
                }
                self.sessions.removeValue(forKey: key)
                if self.flowIndex[key.flow] == key {
                    self.flowIndex.removeValue(forKey: key.flow)
                }
                self.retries.removeValue(forKey: key.flow)
                if let tracker = session.explainTracker,
                   let record = tracker.finish(
                       failed: true,
                       failureReason: "UDP 会话结束（\(node.name)）：\(reason)",
                       endAt: Date()) {
                    TrafficStore.append(record)
                }
                session.cancel()
                self.logger.log(category: "session-failed",
                                "UDP 会话结束 \(node.name) -> \(targetHost):\(targetPort)：\(reason)")
            }
        }

        let session: UDPSessionBase
        switch node.kind {
        case .direct:
            // targetHost 为域名（假 IP 还原且决策变 DIRECT）时 NWConnection
            // 在隧道外系统解析后直连；为 IP 时直接连该地址。
            session = DirectUDPSession(targetHost: targetHost, targetPort: targetPort,
                                       queue: queue, onPayload: onPayload,
                                       onFailure: onFailure)
        case .socks5:
            guard let host = node.host, let port = node.port,
                  (1...65535).contains(port) else {
                throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
            }
            session = Socks5UDPSession(proxyHost: host, proxyPort: port, node: node,
                                       targetHost: targetHost, targetPort: targetPort,
                                       queue: queue, logger: logger,
                                       onPayload: onPayload, onFailure: onFailure)
        case .ss where RustProtocols.shouldUseRust(node: node):
            session = try RustQUICUDPSession(node: node,
                                             targetHost: targetHost,
                                             targetPort: targetPort,
                                             onPayload: onPayload,
                                             onFailure: onFailure)
        case .ss:
            session = try ShadowsocksUDPSession(node: node, targetHost: targetHost,
                                                targetPort: targetPort,
                                                queue: queue, logger: logger,
                                                onPayload: onPayload,
                                                onFailure: onFailure)
        case .trojan, .vmess
            where RustProtocols.shouldUseRust(node: node):
            try Upstream.validateUDPNode(node: node,
                                         targetPort: Int(targetPort))
            session = try RustQUICUDPSession(node: node,
                                             targetHost: targetHost,
                                             targetPort: targetPort,
                                             onPayload: onPayload,
                                             onFailure: onFailure)
        case .trojan, .vmess:
            // 同步预检：配置错误在此失败并限流日志，
            // 不为每个数据报反复建会话。
            try Upstream.validateUDPNode(node: node,
                                         targetPort: Int(targetPort))
            session = StreamProxyUDPSession(
                node: node, targetHost: targetHost,
                targetPort: targetPort, logger: logger,
                onPayload: onPayload, onFailure: onFailure)
        case .vless:
            if !RustProtocols.isReality(node: node),
               RustProtocols.shouldUseRust(node: node) {
                // plain VLESS + Chromium/none 指纹：UDP 同样
                // 走 Rust（cmd=2），不静默用系统 TLS。
                try Upstream.validateUDPNode(
                    node: node, targetPort: Int(targetPort))
                session = try RustQUICUDPSession(
                    node: node, targetHost: targetHost,
                    targetPort: targetPort, onPayload: onPayload,
                    onFailure: onFailure)
            } else if RustProtocols.isReality(node: node) {
                // REALITY UDP 在 Rust（cmd=2 长度前缀，无 Vision
                // padding）；先做 options 白名单 + flow/UDP443
                // 校验并规范化 flow，再交 RustProtocols.openUDP。
                try Upstream.validateUDPNode(
                    node: node, targetPort: Int(targetPort))
                let prepared = try TrojanVLESS.validatedRealityUDPNode(
                    node: node, targetPort: Int(targetPort))
                session = try RustQUICUDPSession(
                    node: prepared, targetHost: targetHost,
                    targetPort: targetPort, onPayload: onPayload,
                    onFailure: onFailure)
            } else {
                try Upstream.validateUDPNode(
                    node: node, targetPort: Int(targetPort))
                session = StreamProxyUDPSession(
                    node: node, targetHost: targetHost,
                    targetPort: targetPort, logger: logger,
                    onPayload: onPayload, onFailure: onFailure)
            }
        case .hysteria2, .tuic, .snell, .wireguard, .tailscale, .trusttunnel, .masque, .shadowquic:
            session = try RustQUICUDPSession(node: node,
                                             targetHost: targetHost,
                                             targetPort: targetPort,
                                             onPayload: onPayload,
                                             onFailure: onFailure)
        case .ssr where RustProtocols.shouldUseRust(node: node):
            session = try RustQUICUDPSession(node: node,
                                             targetHost: targetHost,
                                             targetPort: targetPort,
                                             onPayload: onPayload,
                                             onFailure: onFailure)
        case .ssr:
            // Swift 回退同 TCP：非 origin/plain 明确报错，
            // 不静默按 SS UDP 处理（旧实现漏检）。
            let ssrProto = (node.option("protocol") ?? "origin")
                .lowercased()
            let ssrObfs = (node.option("obfs") ?? "plain")
                .lowercased()
            guard ssrProto == "origin", ssrObfs == "plain" else {
                throw Upstream.UpstreamError.badNode(
                    "SSR protocol=\(ssrProto) obfs=\(ssrObfs) 未实现"
                    + "（节点 \(node.name)，仅 origin/plain）")
            }
            let ssNode = ProxyNode(
                name: node.name, kind: .ss, host: node.host,
                port: node.port, username: node.username,
                password: node.password, options: node.options)
            session = try ShadowsocksUDPSession(
                node: ssNode, targetHost: targetHost,
                targetPort: targetPort, queue: queue,
                logger: logger, onPayload: onPayload,
                onFailure: onFailure)
        case .h2Connect where RustProtocols.shouldUseRust(node: node):
            try Upstream.validateUDPNode(
                node: node, targetPort: Int(targetPort))
            session = try RustQUICUDPSession(node: node,
                                             targetHost: targetHost,
                                             targetPort: targetPort,
                                             onPayload: onPayload,
                                             onFailure: onFailure)
        case .h2Connect:
            try Upstream.validateUDPNode(
                node: node, targetPort: Int(targetPort))
            session = StreamProxyUDPSession(
                node: node, targetHost: targetHost,
                targetPort: targetPort, logger: logger,
                onPayload: onPayload, onFailure: onFailure)
        case .anytls where RustProtocols.shouldUseRust(node: node):
            session = try RustQUICUDPSession(node: node,
                                             targetHost: targetHost,
                                             targetPort: targetPort,
                                             onPayload: onPayload,
                                             onFailure: onFailure)
        case .anytls:
            session = AnyTLSUDPSession(
                node: node, targetHost: targetHost,
                targetPort: targetPort, onPayload: onPayload,
                onFailure: onFailure)
        default:
            throw Upstream.UpstreamError.badNode(
                "UDP 不支持节点类型 \(node.kind.rawValue)"
                + "（naive/socks5-tls UDP 未实现）")
        }
        holder.session = session
        return session
    }

    /// 封装响应 IP/UDP 包并回调写回 TUN。须在 queue 上调用。
    private func emitResponse(payload: Data, fromAddress: [UInt8], fromPort: UInt16,
                              toAddress: [UInt8], toPort: UInt16) {
        nextIdentification &+= 1
        do {
            let packet = try IPPacket.buildUDP(
                sourceAddress: fromAddress, sourcePort: fromPort,
                destinationAddress: toAddress, destinationPort: toPort,
                payload: payload, identification: nextIdentification)
            bump { $0.responsePackets += 1 }
            onResponsePacket?(packet, fromAddress.count == 4 ? AF_INET : AF_INET6)
        } catch {
            bump { $0.malformedDropped += 1 }
            logger.log(category: "emit", "响应包封装失败，丢弃：\(error)")
        }
    }

    private func cleanupIdleSessions() {
        let deadline = Date().addingTimeInterval(-sessionIdleTimeout)
        let idle = sessions.filter { $0.value.lastActivity < deadline }
        for (key, session) in idle {
            sessions.removeValue(forKey: key)
            if flowIndex[key.flow] == key {
                flowIndex.removeValue(forKey: key.flow)
                retries.removeValue(forKey: key.flow)
            }
            // 流结束落盘：无响应记失败（原因取
            // 待报的静默超时/会话失败，无则注明
            // 未收到响应），有响应记成功；
            // durationMs 只算到末次活跃。
            if let tracker = session.explainTracker,
               let record = tracker.finish(
                   failed: tracker.download == 0,
                   failureReason: tracker.download == 0
                       ? (tracker.pendingFailureReason
                           ?? "UDP 流结束前未收到响应")
                       : nil) {
                TrafficStore.append(record)
            }
            session.cancel()
        }
        unsupportedFlows = unsupportedFlows.filter {
            $0.value > Date()
        }
        if !idle.isEmpty {
            OrbitLog.debug(.connection,
                "UDP 会话空闲清理 \(idle.count) 个，剩余 \(sessions.count)")
        }
    }
}

// MARK: - UDP 会话基类

/// 一个 UDP 流的上游会话。send/cancel 可从任意线程调用；
/// onPayload/onFailure 由子类在收到数据/失败时调用（任意线程）。
class UDPSessionBase {
    /// 最后活跃时间，只在 UDPRelay 的 queue 上读写。
    var lastActivity = Date()
    /// Smart UDP 反馈：是否已收到首响应（queue 上读写）。
    var hasRespondedForSmart = false
    /// 本流 explain 记录状态（queue 上读写，
    /// retry 换候选时新会话接同一 tracker）。
    var explainTracker: UDPFlowExplainTracker?
    let onPayload: (Data) -> Void
    let onFailure: (String) -> Void

    /// 单会话在途发送上限（背压）：NWConnection send 队列无界，
    /// 上游黑洞时数据报会无限堆积占内存；超限丢弃新数据报
    /// （UDP 本身允许丢包，应用层会重传/降速）。
    static let maxPendingSends = 32
    private let sendGateLock = NSLock()
    private var pendingSends = 0

    /// 占一个发送槽；满返回 false（调用方丢弃并限流日志）。
    func acquireSendSlot() -> Bool {
        sendGateLock.lock(); defer { sendGateLock.unlock() }
        guard pendingSends < Self.maxPendingSends else { return false }
        pendingSends += 1
        return true
    }
    func releaseSendSlot() {
        sendGateLock.lock(); defer { sendGateLock.unlock() }
        pendingSends = max(0, pendingSends - 1)
    }

    init(onPayload: @escaping (Data) -> Void,
         onFailure: @escaping (String) -> Void) {
        self.onPayload = onPayload
        self.onFailure = onFailure
    }

    func start() {}
    func send(payload: Data) {}
    func cancel() {}
}

/// NWConnection UDP 接收循环的共用逻辑：逐个数据报交付，错误即失败。
/// NWConnection UDP 是「已连接」语义，只收对端报文。
func receiveUDPLoop(_ connection: NWConnection,
                    isCancelled: @escaping () -> Bool,
                    onDatagram: @escaping (Data) -> Void,
                    onFailure: @escaping (String) -> Void) {
    connection.receiveMessage { data, _, _, error in
        if isCancelled() { return }
        if let error {
            onFailure("UDP 接收失败：\(error.localizedDescription)")
            return
        }
        if let data, !data.isEmpty {
            onDatagram(data)
        }
        if !isCancelled() {
            receiveUDPLoop(connection, isCancelled: isCancelled,
                           onDatagram: onDatagram, onFailure: onFailure)
        }
    }
}

// MARK: DIRECT 会话

final class DirectUDPSession: UDPSessionBase {
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let lock = NSLock()
    private var cancelled = false

    init(targetHost: String, targetPort: UInt16, queue: DispatchQueue,
         onPayload: @escaping (Data) -> Void,
         onFailure: @escaping (String) -> Void) {
        self.queue = queue
        // targetPort 非 0 已由 UDPRelay 入口保证；.any 仅作类型兜底。
        let port = Network.NWEndpoint.Port(rawValue: targetPort) ?? .any
        // DIRECT 域名用预解析真实 IP（绕 Fake-IP）；
        // 无缓存先按域名连并触发预热（下次命中）。
        let connectHost = Upstream.cachedPreResolvedIP(
            host: targetHost) ?? targetHost
        self.connection = NWConnection(host: Network.NWEndpoint.Host(connectHost),
                                       port: port, using: .udp)
        super.init(onPayload: onPayload, onFailure: onFailure)
    }

    override func start() {
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, !self.isCancelled else { return }
            if case .failed(let error) = state {
                self.onFailure("直连 UDP 失败：\(error.localizedDescription)")
            }
        }
        connection.start(queue: queue)
        receiveUDPLoop(connection, isCancelled: { [weak self] in
            self?.isCancelled ?? true
        }, onDatagram: { [weak self] data in
            self?.onPayload(data)
        }, onFailure: { [weak self] reason in
            self?.onFailure(reason)
        })
    }

    override func send(payload: Data) {
        guard !isCancelled else { return }
        guard acquireSendSlot() else { return }   // 背压丢弃，见基类说明
        connection.send(content: payload,
                        completion: .contentProcessed { [weak self] error in
            self?.releaseSendSlot()
            if let error, let self, !self.isCancelled {
                self.onFailure("直连 UDP 发送失败：\(error.localizedDescription)")
            }
        })
    }

    override func cancel() {
        lock.lock()
        let first = !cancelled
        cancelled = true
        lock.unlock()
        if first { connection.cancel() }
    }

    private var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }
}

// MARK: SOCKS5 UDP ASSOCIATE 会话

/// RFC 1928 UDP ASSOCIATE：TCP 控制连接协商得到中继地址（BND），
/// UDP 数据报经中继封装收发；TCP 控制连接关闭即关联终止。
/// 限制：部分服务端要求 UDP 源 IP 与 TCP 客户端 IP 一致（同设备满足）；
/// BND 若为服务端内网地址（NAT 后误报）则不可达，会话超时清理。
final class Socks5UDPSession: UDPSessionBase {
    private let proxyHost: String
    private let proxyPort: Int
    private let node: ProxyNode
    private let targetHost: String
    private let targetPort: UInt16
    private let queue: DispatchQueue
    private let logger: RateLimitedLogger

    private let lock = NSLock()
    private var cancelled = false
    private var controlConnection: NWConnection?
    private var udpConnection: NWConnection?
    /// 关联建立前排队的载荷（上限 64 个，超出丢弃）。
    private var pending: [Data] = []
    private var ready = false

    init(proxyHost: String, proxyPort: Int, node: ProxyNode,
         targetHost: String, targetPort: UInt16,
         queue: DispatchQueue, logger: RateLimitedLogger,
         onPayload: @escaping (Data) -> Void,
         onFailure: @escaping (String) -> Void) {
        self.proxyHost = proxyHost
        self.proxyPort = proxyPort
        self.node = node
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.queue = queue
        self.logger = logger
        super.init(onPayload: onPayload, onFailure: onFailure)
    }

    override func start() {
        Task { [weak self] in
            guard let self else { return }
            do {
                try await self.establish()
            } catch {
                if !self.isCancelled {
                    self.onFailure("SOCKS5 UDP ASSOCIATE 失败：\(error)")
                }
            }
        }
    }

    private func establish() async throws {
        // Upstream.socks5Handshake 只做 CONNECT（CMD=0x01 写死），
        // 故此处自实现协商 + UDP ASSOCIATE（CMD=0x03）。
        let control = try await Upstream.tcpConnect(host: proxyHost, port: proxyPort)
        lock.lock()
        if cancelled {
            lock.unlock()
            control.cancel()
            return
        }
        controlConnection = control
        lock.unlock()
        do {
            // 协商+ASSOCIATE 统一超时：服务端不回话时 cancel 控制连接
            // 使 receiveExact 以错误结束，避免会话永久卡死。
            let relay = try await Upstream.withHandshakeDeadline(
                onTimeout: { control.cancel() }) {
                try await negotiate(control)
                return try await requestAssociate(control)
            }
            let udp = NWConnection(host: Network.NWEndpoint.Host(relay.host),
                                   port: relay.port, using: .udp)
            lock.lock()
            if cancelled {
                lock.unlock()
                udp.cancel()
                control.cancel()
                return
            }
            udpConnection = udp
            ready = true
            let queued = pending
            pending.removeAll()
            lock.unlock()

            udp.stateUpdateHandler = { [weak self] state in
                guard let self, !self.isCancelled else { return }
                if case .failed(let error) = state {
                    self.onFailure("SOCKS5 UDP 中继连接失败：\(error.localizedDescription)")
                }
            }
            udp.start(queue: queue)
            receiveUDPLoop(udp, isCancelled: { [weak self] in
                self?.isCancelled ?? true
            }, onDatagram: { [weak self] data in
                guard let self else { return }
                do {
                    // 响应源地址不校验与目标一致（域名解析结果可能不同），
                    // 回包源地址由 UDPRelay 伪装为原目的地址。
                    let decoded = try Socks5UDPDatagram.decode(data)
                    self.onPayload(decoded.payload)
                } catch {
                    self.logger.log(category: "socks5-udp-decode",
                                    "SOCKS5 UDP 响应解码失败，丢弃：\(error)")
                }
            }, onFailure: { [weak self] reason in
                self?.onFailure(reason)
            })
            monitorControl(control)
            for payload in queued { send(payload: payload) }
        } catch {
            control.cancel()
            throw error
        }
    }

    /// 方法协商 + 用户名密码认证（RFC 1928/1929，与 CONNECT 路径一致）。
    private func negotiate(_ control: NWConnection) async throws {
        let methods: [UInt8] = node.username == nil ? [0x00] : [0x00, 0x02]
        try await Upstream.send(control, Data([0x05, UInt8(methods.count)] + methods))
        let selection = [UInt8](try await Upstream.receiveExact(control, 2))
        guard selection[0] == 0x05 else {
            throw Upstream.UpstreamError.handshakeFailed("SOCKS5 版本不符")
        }
        switch selection[1] {
        case 0x00:
            break
        case 0x02:
            guard let username = node.username else {
                throw Upstream.UpstreamError.handshakeFailed("上游要求认证但未配置用户名")
            }
            let ub = [UInt8](username.utf8)
            let pb = [UInt8]((node.password ?? "").utf8)
            guard ub.count <= 255, pb.count <= 255 else {
                throw Upstream.UpstreamError.badNode("用户名/密码过长")
            }
            try await Upstream.send(
                control, Data([0x01, UInt8(ub.count)] + ub + [UInt8(pb.count)] + pb))
            let auth = [UInt8](try await Upstream.receiveExact(control, 2))
            guard auth[1] == 0x00 else {
                throw Upstream.UpstreamError.handshakeFailed("SOCKS5 用户名密码认证失败")
            }
        default:
            throw Upstream.UpstreamError.handshakeFailed(
                "SOCKS5 无可接受的认证方法：\(selection[1])")
        }
    }

    /// 发送 UDP ASSOCIATE 请求，解析 BND.ADDR/BND.PORT（中继端点）。
    private func requestAssociate(_ control: NWConnection) async throws
        -> (host: String, port: Network.NWEndpoint.Port) {
        // DST 填 0.0.0.0:0 表示客户端 UDP 源地址未知/不限。
        try await Upstream.send(control,
                                Data([0x05, 0x03, 0x00, 0x01, 0, 0, 0, 0, 0, 0]))
        let head = [UInt8](try await Upstream.receiveExact(control, 4))
        guard head[0] == 0x05 else {
            throw Upstream.UpstreamError.handshakeFailed("SOCKS5 响应版本不符")
        }
        guard head[1] == 0x00 else {
            throw Upstream.UpstreamError.handshakeFailed(
                "SOCKS5 UDP ASSOCIATE 失败，REP=\(head[1])")
        }
        let host: String
        switch head[3] {
        case 0x01:
            let bytes = [UInt8](try await Upstream.receiveExact(control, 4))
            host = IPAddressFormat.string(bytes)
        case 0x04:
            let bytes = [UInt8](try await Upstream.receiveExact(control, 16))
            host = IPAddressFormat.string(bytes)
        case 0x03:
            let length = Int([UInt8](try await Upstream.receiveExact(control, 1))[0])
            let bytes = [UInt8](try await Upstream.receiveExact(control, length))
            host = String(decoding: bytes, as: UTF8.self)
        default:
            throw Upstream.UpstreamError.handshakeFailed(
                "SOCKS5 响应 ATYP 未知：\(head[3])")
        }
        let portBytes = [UInt8](try await Upstream.receiveExact(control, 2))
        let portValue = UInt16(portBytes[0]) << 8 | UInt16(portBytes[1])
        guard let port = Network.NWEndpoint.Port(rawValue: portValue) else {
            throw Upstream.UpstreamError.handshakeFailed("SOCKS5 中继端口无效：\(portValue)")
        }
        // BND 为 0.0.0.0/:: 时服务端意为「用代理服务器地址」。
        let effectiveHost = (host == "0.0.0.0" || host == "::") ? proxyHost : host
        return (effectiveHost, port)
    }

    /// 监视 TCP 控制连接：关闭/出错即关联终止，结束会话。
    private func monitorControl(_ control: NWConnection) {
        control.receive(minimumIncompleteLength: 1, maximumLength: 4096) {
            [weak self] _, _, isComplete, error in
            guard let self, !self.isCancelled else { return }
            if let error {
                self.onFailure("SOCKS5 控制连接断开：\(error.localizedDescription)")
            } else if isComplete {
                self.onFailure("SOCKS5 控制连接被服务端关闭，UDP 关联终止")
            } else {
                // 控制连接不应再有数据；忽略并继续监视。
                self.monitorControl(control)
            }
        }
    }

    override func send(payload: Data) {
        lock.lock()
        if cancelled {
            lock.unlock()
            return
        }
        guard ready, let udp = udpConnection else {
            if pending.count < 64 {
                pending.append(payload)
            } else {
                logger.log(category: "socks5-pending-full",
                           "SOCKS5 UDP 关联未就绪且排队已满，丢弃数据报")
            }
            lock.unlock()
            return
        }
        lock.unlock()
        guard acquireSendSlot() else {
            logger.log(category: "socks5-send-full",
                       "SOCKS5 UDP 在途发送达上限，丢弃数据报")
            return
        }
        do {
            let datagram = try Socks5UDPDatagram.encode(
                host: targetHost, port: targetPort, payload: payload)
            udp.send(content: datagram,
                     completion: .contentProcessed { [weak self] error in
                self?.releaseSendSlot()
                if let error, let self, !self.isCancelled {
                    self.onFailure("SOCKS5 UDP 发送失败：\(error.localizedDescription)")
                }
            })
        } catch {
            releaseSendSlot()
            logger.log(category: "socks5-encode",
                       "SOCKS5 UDP 封装失败，丢弃：\(error)")
        }
    }

    override func cancel() {
        lock.lock()
        let first = !cancelled
        cancelled = true
        let control = controlConnection
        let udp = udpConnection
        pending.removeAll()
        lock.unlock()
        if first {
            control?.cancel()
            udp?.cancel()
        }
    }

    private var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }
}

// MARK: Shadowsocks UDP AEAD 会话

/// SIP004 UDP：每包独立加密——[salt][AEAD(地址头 || 载荷)]，
/// 子密钥 = HKDF-SHA1(主密钥, salt, "ss-subkey")，nonce 恒为 12 字节 0
/// （每包新 salt 保证密钥不重用）。响应同格式，地址头为实际源地址。
/// SIP022（2022 方法）走 Shadowsocks2022UDPCodec 会话化编解码。
///
/// 复用说明：Shadowsocks.swift 的 Method.parse / evpBytesToKey / subkey
/// 为 internal，直接复用；但其 AEAD seal/open 是 ShadowsocksStream 的
/// private 实例方法且带 TCP 分块计数器 nonce 语义，不便复用，故此处
/// 基于 CryptoKit 按 UDP 语义（nonce=0）另行实现。
final class ShadowsocksUDPSession: UDPSessionBase {
    private let connection: NWConnection
    private let queue: DispatchQueue
    private let logger: RateLimitedLogger
    private let method: Shadowsocks.Method
    private let masterKey: Data
    /// 2022 方法的会话编解码器；legacy AEAD 为 nil。
    private let codec2022: Shadowsocks2022UDPCodec?
    private let addressHeader: Data
    private let lock = NSLock()
    private var cancelled = false

    init(node: ProxyNode, targetHost: String, targetPort: UInt16,
         queue: DispatchQueue, logger: RateLimitedLogger,
         onPayload: @escaping (Data) -> Void,
         onFailure: @escaping (String) -> Void) throws {
        guard let host = node.host, let port = node.port,
              let nwPort = Network.NWEndpoint.Port(rawValue: UInt16(clamping: port)),
              (1...65535).contains(port) else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        guard let methodRaw = node.option("encrypt-method") else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 encrypt-method")
        }
        guard let password = node.password ?? node.option("password"),
              !password.isEmpty else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 password")
        }
        self.method = try Shadowsocks.Method.parse(methodRaw)
        // SIP003 plugin（simple-obfs/v2ray-plugin）是 TCP
        // 隧道，无 UDP 线格式规范：明确失败，不静默裸发
        // （会与服务端预期不符且暴露特征）。
        if try ShadowsocksPlugin.parse(node: node) != nil {
            throw Upstream.UpstreamError.badNode(
                "ss plugin 节点 \(node.name) 不支持 UDP 中继"
                + "（SIP003 插件无 UDP 线格式，仅 TCP）")
        }
        if method.is2022 {
            let chain = try Shadowsocks2022.parsePSKChain(
                password, keyLength: method.keyLength)
            if chain.count > 1, method.isChaCha {
                throw Upstream.UpstreamError.badNode(
                    "ss 2022 ChaCha 方法不支持多用户 iPSK"
                    + "（SIP023，节点 \(node.name)）")
            }
            let psk = chain.last!
            self.codec2022 = Shadowsocks2022UDPCodec(
                method: method, psk: psk, pskChain: chain)
            self.masterKey = psk
        } else {
            self.codec2022 = nil
            self.masterKey = Shadowsocks.evpBytesToKey(password: password,
                                                       keyLength: method.keyLength)
        }
        self.addressHeader = try SocksAddress.encode(host: targetHost,
                                                     port: targetPort)
        self.queue = queue
        self.logger = logger
        // 节点域名用预解析真实 IP（绕 Fake-IP）。
        let connectHost = Upstream.cachedPreResolvedIP(
            host: host) ?? host
        self.connection = NWConnection(host: Network.NWEndpoint.Host(connectHost),
                                       port: nwPort, using: .udp)
        super.init(onPayload: onPayload, onFailure: onFailure)
    }

    override func start() {
        connection.stateUpdateHandler = { [weak self] state in
            guard let self, !self.isCancelled else { return }
            if case .failed(let error) = state {
                self.onFailure("ss UDP 连接失败：\(error.localizedDescription)")
            }
        }
        connection.start(queue: queue)
        receiveUDPLoop(connection, isCancelled: { [weak self] in
            self?.isCancelled ?? true
        }, onDatagram: { [weak self] data in
            self?.handleResponse(data)
        }, onFailure: { [weak self] reason in
            self?.onFailure(reason)
        })
    }

    override func send(payload: Data) {
        guard !isCancelled else { return }
        guard acquireSendSlot() else {
            logger.log(category: "ss-send-full",
                       "ss UDP 在途发送达上限，丢弃数据报")
            return
        }
        do {
            let wire: Data
            if let codec2022 {
                wire = try codec2022.encode(addressHeader: addressHeader,
                                            payload: payload)
            } else {
                let salt = ProxyRandom.bytes(method.saltLength)
                let subkey = Shadowsocks.subkey(masterKey: masterKey, salt: salt,
                                                keyLength: method.keyLength)
                var legacyWire = salt
                legacyWire += try Self.aeadSeal(addressHeader + payload,
                                                method: method, key: subkey)
                wire = legacyWire
            }
            connection.send(content: wire,
                            completion: .contentProcessed { [weak self] error in
                self?.releaseSendSlot()
                if let error, let self, !self.isCancelled {
                    self.onFailure("ss UDP 发送失败：\(error.localizedDescription)")
                }
            })
        } catch {
            releaseSendSlot()
            logger.log(category: "ss-udp-encrypt",
                       "ss UDP 加密失败，丢弃：\(error)")
        }
    }

    private func handleResponse(_ data: Data) {
        do {
            if let codec2022 {
                let decoded = try codec2022.decode(data)
                onPayload(decoded.payload)
                return
            }
            guard data.count > method.saltLength + 16 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "ss UDP 响应过短：\(data.count) 字节")
            }
            let salt = Data(data.prefix(method.saltLength))
            let sealed = Data(data.dropFirst(method.saltLength))
            let subkey = Shadowsocks.subkey(masterKey: masterKey, salt: salt,
                                            keyLength: method.keyLength)
            let plain = try Self.aeadOpen(sealed, method: method, key: subkey)
            let (_, consumed) = try SocksAddress.decode(plain)
            onPayload(Data(plain.dropFirst(consumed)))
        } catch {
            // 密码/方法错误时每个响应都会失败，限流日志后丢弃；
            // 会话靠空闲超时清理，不立即拆除（可能是杂包）。
            logger.log(category: "ss-udp-decrypt",
                       "ss UDP 响应解密/解析失败，丢弃：\(error)")
        }
    }

    override func cancel() {
        lock.lock()
        let first = !cancelled
        cancelled = true
        lock.unlock()
        if first { connection.cancel() }
    }

    private var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    // MARK: AEAD 原语（nonce 恒 0，见类型注释）

    private static let zeroNonce = Data(repeating: 0, count: 12)

    private static func aeadSeal(_ plaintext: Data, method: Shadowsocks.Method,
                                 key: Data) throws -> Data {
        do {
            if method.isChaCha {
                let box = try ChaChaPoly.seal(
                    plaintext, using: SymmetricKey(data: key),
                    nonce: ChaChaPoly.Nonce(data: zeroNonce))
                return box.ciphertext + box.tag
            } else {
                let box = try AES.GCM.seal(
                    plaintext, using: SymmetricKey(data: key),
                    nonce: AES.GCM.Nonce(data: zeroNonce))
                return box.ciphertext + box.tag
            }
        } catch {
            throw Upstream.UpstreamError.handshakeFailed("ss UDP 加密失败：\(error)")
        }
    }

    private static func aeadOpen(_ sealed: Data, method: Shadowsocks.Method,
                                 key: Data) throws -> Data {
        guard sealed.count >= 16 else {
            throw Upstream.UpstreamError.handshakeFailed("ss UDP 密文过短")
        }
        let ciphertext = Data(sealed.prefix(sealed.count - 16))
        let tag = Data(sealed.suffix(16))
        do {
            if method.isChaCha {
                let box = try ChaChaPoly.SealedBox(
                    nonce: ChaChaPoly.Nonce(data: zeroNonce),
                    ciphertext: ciphertext, tag: tag)
                return try ChaChaPoly.open(box, using: SymmetricKey(data: key))
            } else {
                let box = try AES.GCM.SealedBox(
                    nonce: AES.GCM.Nonce(data: zeroNonce),
                    ciphertext: ciphertext, tag: tag)
                return try AES.GCM.open(box, using: SymmetricKey(data: key))
            }
        } catch {
            throw Upstream.UpstreamError.handshakeFailed(
                "ss UDP 解密校验失败（密码或 encrypt-method 可能不正确）")
        }
    }
}

// MARK: - pcap/逐流统计包序定序

/// 抓包观察定序器：保证 PacketTap 看到的包序与包在
/// 隧道入口/出口实际发生的顺序一致，方向不串。
///
/// 修正前的问题：上行在 readPackets 回调线程同步
/// observe，下行在 flushWrites 时才 observe（回写批
/// 异步 flush、满批时又在入队线程同步 flush）。两
/// 方向并发入环（环锁只保单包）使批次逐包交错，
/// 且下行包按 flush 时刻而非生成/入队时刻入账：
/// 先生成的响应包可排到后读到的请求包之后，pcap
/// 里请求/响应次序倒置、时间戳非单调（observe 内
/// 部取 Date()，后入环的批次可带更早时间戳）。
///
/// 现在：下行包入待写队列时即登记（与回写序同一
/// 把 writeLock 内登记，登记序=回写序）；上行整批
/// 登记前先把已登记未提交的下行包提交。全部
/// observe 在一条串行队列按登记序执行，环内顺序=
/// 登记顺序、时间戳非递减。方向由登记入口决定
/// （读包=.up、回写=.down），不靠事后推断。
///
/// 内存有界：待观察积压按字节封顶（与抓包环默认
/// 上限同量级），超限丢弃观察（只丢抓包/统计，
/// 不阻塞数据路径）并计数，stop 时汇总日志。
/// 抓包关闭时 observe 本身快速返回，积压不形成。
final class PacketCaptureSequencer {
    typealias Observe = ([Data], PacketDirection) -> Void
    private let observe: Observe
    /// 观察是否开启（默认查 PacketTap）。关闭时
    /// noteUp/noteDown 整批跳过：此前每批仍加锁、
    /// 拷贝包数组、投递串行队列，observe 再加锁
    /// 发现关闭返回——下载突发时每批两次 dispatch
    /// + 数组拷贝纯浪费，还短暂 retain 全部包。
    /// 已登记的下行包不受影响（flushDown/drain
    /// 不门控），开关切换瞬间至多漏登记切换前
    /// 一批，与 observe 内检查的既有语义一致。
    private let isEnabled: () -> Bool
    private let queue = DispatchQueue(
        label: "com.example.orbit.packet-capture",
        qos: .utility)
    private let lock = NSLock()
    /// 已登记未提交的下行包（等下一次提交点整批
    /// 提交，避免逐包投递队列）。
    private var pendingDown: [Data] = []
    private var pendingDownBytes = 0
    /// 已提交未观察的积压字节（有界封顶依据）。
    private var backlogBytes = 0
    private var droppedPackets = 0

    /// 积压超限丢弃的观察包数（stop 汇总日志用）。
    func droppedCount() -> Int {
        lock.lock()
        defer { lock.unlock() }
        return droppedPackets
    }
    // 抓包积压常态上限 256KiB（只丢观察包不影响
    // 转发）；内存升档按 MemoryBudget 档位再收紧
    // （elevated 128KiB、high 起抓包关闭为 0 兜底）。
    private static let maxBacklogBytes = 256 * 1024

    init(observe: @escaping Observe = { packets, direction in
        PacketTap.shared.observe(packets: packets,
                                 direction: direction)
    }, isEnabled: @escaping () -> Bool = {
        PacketTap.shared.isActive
    }) {
        self.observe = observe
        self.isEnabled = isEnabled
    }

    /// 下行包登记：回写包入待写队列时调用（调用方
    /// 持有 writeLock，保证登记序与回写序一致）。
    func noteDown(_ packets: [Data]) {
        guard !packets.isEmpty, isEnabled() else { return }
        lock.lock()
        pendingDown.append(contentsOf: packets)
        pendingDownBytes += packets.reduce(0) { $0 + $1.count }
        // 待写批本身有界（64 包/128KB），但 flush 前
        // 若持续入队（flush 被 flushLock 串行化等待）
        // 登记表仍须封顶：超限先提交已登记部分。
        let shouldSubmit =
            pendingDownBytes >= 128 * 1024
        lock.unlock()
        if shouldSubmit { submitPendingDown() }
    }

    /// 上行整批登记：先提交已登记下行（它们在本批
    /// 读到之前已生成），再提交本批，次序不倒置。
    /// 取下行批与提交两批在同一把锁内完成，防并发
    /// 提交者插队使已取走的批次后入队。
    func noteUp(_ packets: [Data]) {
        guard !packets.isEmpty, isEnabled() else { return }
        lock.lock()
        submitPendingDownLocked()
        submitLocked(packets, direction: .up)
        lock.unlock()
    }

    /// 回写 flush 时提交已登记下行（与 writePackets
    /// 同批；其后登记的下行排在本批之后）。
    func flushDown() {
        submitPendingDown()
    }

    /// 等待全部已提交观察执行完（stop 时在
    /// PacketTap.setRunning(false) 前调用，防尾批
    /// 观察落在停抓之后被丢）。
    func drain() {
        submitPendingDown()
        queue.sync {}
    }

    private func submitPendingDown() {
        lock.lock()
        submitPendingDownLocked()
        lock.unlock()
    }

    /// 调用方须持有 lock：取批与入队原子完成，入队
    /// 序即登记序（queue.async 不阻塞，持锁安全）。
    private func submitPendingDownLocked() {
        let packets = pendingDown
        pendingDown = []
        pendingDownBytes = 0
        guard !packets.isEmpty else { return }
        submitLocked(packets, direction: .down)
    }

    /// 调用方须持有 lock。
    private func submitLocked(_ packets: [Data],
                              direction: PacketDirection) {
        let bytes = packets.reduce(0) { $0 + $1.count }
        // 积压未越过 elevated 上限时免查档位（抓包
        // 热路径）；越过后按档位收紧，high 起为 0。
        let cap = backlogBytes + bytes
                <= MemoryBudget.Tier.elevated
                    .captureBacklogBytes
            ? Self.maxBacklogBytes
            : MemoryBudget.currentTier()
                .captureBacklogBytes
        if backlogBytes + bytes > cap {
            droppedPackets += packets.count
            return
        }
        backlogBytes += bytes
        queue.async { [self] in
            observe(packets, direction)
            lock.lock()
            backlogBytes -= bytes
            lock.unlock()
        }
    }
}

// MARK: - TUN 包泵

/// NEPacketTunnelFlow ↔ UDPRelay / Tun2SocksBridge 的桥：循环
/// readPackets 读包，TCP 包先交 tun2socks 桥接（启用时），其余交
/// UDP 中继；两者响应均经 writePackets 回写。start/stop 幂等；
/// 单实例对应一次隧道启动，stop 后不应复用（Provider 每次新建）。
final class PacketFlowPump {
    private let flow: NEPacketTunnelFlow
    private let relay: UDPRelay
    /// TCP TUN 转发桥接（Rust 内核）；nil 表示未启用，TCP 包仍由
    /// UDPRelay 计数丢弃、靠系统 HTTP 代理路径。
    private let tcpBridge: Tun2SocksBridge?
    private let lock = NSLock()
    private var running = false
    /// pcap/逐流统计定序（见 PacketCaptureSequencer）：
    /// 上行读包与下行回写按实际发生序入账。
    private let captureSequencer = PacketCaptureSequencer()

    // MARK: 回写合并
    //
    // 此前每响应包一次 flow.writePackets([packet]) 单包
    // IPC + NSNumber 分配；下载突发/tun2socks 整批排空时
    // 一批生成几十个包，逐包写是吞吐瓶颈。现入待写批，
    // 首包投递异步 flush（突发后续包在 flush 运行前
    // 汇入同批），满 64 包/128KB 立即同步 flush 封顶
    // 内存与延迟。flushLock 串行化「交换批次+写」，
    // 保证批间不乱序（TCP 包序敏感）。
    private let writeLock = NSLock()
    private let flushLock = NSLock()
    private var pendingWritePackets: [Data] = []
    private var pendingWriteProtocols: [NSNumber] = []
    private var pendingWriteBytes = 0
    private var writeFlushScheduled = false
    private let writeQueue = DispatchQueue(
        label: "com.example.orbit.packet-write",
        qos: .userInteractive)
    private static let maxPendingWritePackets = 64
    private static let maxPendingWriteBytes = 128 * 1024
    private static let ipv4Protocol = NSNumber(value: AF_INET)
    private static let ipv6Protocol = NSNumber(value: AF_INET6)

    init(flow: NEPacketTunnelFlow, relay: UDPRelay,
         tcpBridge: Tun2SocksBridge? = nil) {
        self.flow = flow
        self.relay = relay
        self.tcpBridge = tcpBridge
    }

    func start() {
        lock.lock()
        guard !running else { lock.unlock(); return }
        running = true
        lock.unlock()
        relay.onResponsePacket = { [weak self] packet, family in
            self?.enqueueWrite(packet: packet, family: family)
        }
        tcpBridge?.onPacket = { [weak self] packet, family in
            self?.enqueueWrite(packet: packet, family: family)
        }
        // tun2socks 批量回包：一轮 pump 的回包整批入队，
        // 一次加锁替代逐包回调 + 逐包加锁。
        tcpBridge?.onPackets = { [weak self] packets in
            self?.enqueueWriteBatch(packets)
        }
        relay.start()
        tcpBridge?.start()
        // 逐包实时统计/抓包接入（关闭时每批零成本，
        // 见 Core/PacketCapture.swift）。
        PacketTap.shared.setRunning(true)
        readLoop()
        OrbitLog.info(.system, "TUN 包泵已启动")
    }

    func stop() {
        lock.lock()
        let wasRunning = running
        running = false
        lock.unlock()
        guard wasRunning else { return }
        relay.onResponsePacket = nil
        tcpBridge?.onPacket = nil
        tcpBridge?.onPackets = nil
        // 已接受的待写包先落 TUN 再拆组件（与逐包写
        // 时「已生成即已写」语义一致）。
        flushWrites()
        captureSequencer.drain()
        let captureDropped = captureSequencer.droppedCount()
        if captureDropped > 0 {
            OrbitLog.info(
                .system,
                "抓包观察积压超限丢弃 \(captureDropped) 包"
                    + "（仅影响 pcap/统计，不影响转发）")
        }
        PacketTap.shared.setRunning(false)
        tcpBridge?.stop()
        relay.stop()
        OrbitLog.info(.system, "TUN 包泵已停止")
    }

    private var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return running
    }

    private func enqueueWrite(packet: Data, family: Int32) {
        guard isRunning else { return }
        writeLock.lock()
        pendingWritePackets.append(packet)
        pendingWriteProtocols.append(
            family == AF_INET6
                ? Self.ipv6Protocol : Self.ipv4Protocol)
        pendingWriteBytes += packet.count
        // 抓包登记与回写序同锁：登记序=回写序，且
        // 按生成时刻而非 flush 时刻与上行定序。
        // 关闭时不登记（免逐包 [packet] 数组分配；
        // 定序器内另有同门控兜底）。
        if PacketTap.shared.isActive {
            captureSequencer.noteDown([packet])
        }
        let full = pendingWritePackets.count
                >= Self.maxPendingWritePackets
            || pendingWriteBytes >= Self.maxPendingWriteBytes
        let shouldSchedule = !writeFlushScheduled && !full
        if shouldSchedule { writeFlushScheduled = true }
        writeLock.unlock()
        if full {
            flushWrites()
        } else if shouldSchedule {
            writeQueue.async { [weak self] in
                self?.flushWrites()
            }
        }
    }

    /// 整批入待写队列（tun2socks 批量回包）：一次加锁
    /// 追加全部包，flush 规则与逐包入队一致。
    private func enqueueWriteBatch(_ packets: [(Data, Int32)]) {
        guard isRunning, !packets.isEmpty else { return }
        writeLock.lock()
        for (packet, family) in packets {
            pendingWritePackets.append(packet)
            pendingWriteProtocols.append(
                family == AF_INET6
                    ? Self.ipv6Protocol : Self.ipv4Protocol)
            pendingWriteBytes += packet.count
        }
        if PacketTap.shared.isActive {
            captureSequencer.noteDown(packets.map(\.0))
        }
        let full = pendingWritePackets.count
                >= Self.maxPendingWritePackets
            || pendingWriteBytes >= Self.maxPendingWriteBytes
        let shouldSchedule = !writeFlushScheduled && !full
        if shouldSchedule { writeFlushScheduled = true }
        writeLock.unlock()
        if full {
            flushWrites()
        } else if shouldSchedule {
            writeQueue.async { [weak self] in
                self?.flushWrites()
            }
        }
    }

    private func flushWrites() {
        flushLock.lock()
        writeLock.lock()
        let packets = pendingWritePackets
        let protocols = pendingWriteProtocols
        pendingWritePackets = []
        pendingWriteProtocols = []
        pendingWriteBytes = 0
        writeFlushScheduled = false
        writeLock.unlock()
        if !packets.isEmpty {
            // 下行包已在入队时登记，此处只提交定序
            // （不再按 flush 时刻入账，防与上行倒置）。
            captureSequencer.flushDown()
            flow.writePackets(packets, withProtocols: protocols)
        }
        flushLock.unlock()
    }

    /// 只看 IP 头协议号判 UDP（不做完整解析）：IPv4 协议
    /// 字节在偏移 9；IPv6 Next Header 在偏移 6，带扩展头
    /// 的包判非 UDP 按原序走（完整解析在 UDPRelay 内）。
    private static func isUDPPacket(_ packet: Data) -> Bool {
        guard let first = packet.first else { return false }
        switch first >> 4 {
        case 4:
            return packet.count > 9
                && packet[packet.startIndex + 9] == 17
        case 6:
            return packet.count > 6
                && packet[packet.startIndex + 6] == 17
        default:
            return false
        }
    }

    /// readPackets 是完成回调式 API：每批处理完再发起下一批读取。
    /// protocols 为每包的地址族（AF_INET/AF_INET6）；本实现以包内
    /// 版本字段为准解析，不依赖该数组，仅作一致性参考。
    private func readLoop() {
        flow.readPackets { [weak self] packets, _ in
            guard let self, self.isRunning else { return }
            // L3 抓包/逐流统计：按原始到达序整批入账
            // （含随后被 IP Rewrite 丢弃的包，与真实
            // TUN 入口一致）；定序器先提交此前已登记
            // 的下行响应包，请求/响应次序不倒置。
            captureSequencer.noteUp(packets)
            // udp-priority（默认开，游戏模式）：同批 UDP 先于
            // TCP 处理，避免大批 TCP 包进 tun2socks 的同步
            // 处理把游戏/语音 UDP 压在批尾；批内稳定序，
            // UDP 之间、TCP 之间均不乱序。关时严格原序。
            // 先扫一遍确认确有「非 UDP 在 UDP 前」才分区
            // 分配（纯 UDP/纯 TCP/已序批次零分配）。
            var ordered = packets
            if packets.count > 1, self.relay.udpPriorityEnabled() {
                var sawRestBeforeUDP = false
                var needsReorder = false
                for packet in packets {
                    if Self.isUDPPacket(packet) {
                        if sawRestBeforeUDP {
                            needsReorder = true
                            break
                        }
                    } else {
                        sawRestBeforeUDP = true
                    }
                }
                if needsReorder {
                    var udp: [Data] = []
                    var rest: [Data] = []
                    udp.reserveCapacity(packets.count)
                    rest.reserveCapacity(packets.count)
                    var prioritized = 0
                    var sawRest = false
                    for packet in packets {
                        if Self.isUDPPacket(packet) {
                            udp.append(packet)
                            if sawRest { prioritized += 1 }
                        } else {
                            rest.append(packet)
                            sawRest = true
                        }
                    }
                    ordered = udp + rest
                    self.relay.notePrioritizedPackets(prioritized)
                }
            }
            // [IP Rewrite] 规则每批取一次快照（空时整段
            // 跳过，逐包零成本）。
            let ipRewrites = self.relay.currentIPRewrites()
            // 非 TCP 包攒批交 UDPRelay（整批一次投递）；
            // 遇 TCP 桥接包先 flush 已攒 UDP，保持
            // UDP 优先于同批 TCP 的处理序。
            var relayBatch: [Data] = []
            relayBatch.reserveCapacity(ordered.count)
            for packet in ordered {
                // [IP Rewrite] VIF 入口首命中：drop 静默
                // 丢弃，reject 回 RST/ICMP 不可达后丢弃
                // （不进栈、不记请求，与手册一致）。
                if !ipRewrites.isEmpty,
                   let action = IPRewritePacket.decision(
                       rules: ipRewrites, packet: packet) {
                    if action == .reject,
                       let response = IPRewritePacket
                           .rejectResponse(for: packet) {
                        let family: Int32 =
                            (packet.first ?? 0) >> 4 == 6
                            ? AF_INET6 : AF_INET
                        self.enqueueWrite(packet: response,
                                          family: family)
                    }
                    continue
                }
                // TCP 包先交 tun2socks 内核终结（启用时）；
                // 桥接返回 false（非 TCP/未运行）才走
                // UDP 中继原路径。
                if let tcpBridge = self.tcpBridge,
                   Tun2SocksBridge.isTCPPacket(packet) {
                    if !relayBatch.isEmpty {
                        self.relay.handleBatch(relayBatch)
                        relayBatch.removeAll(
                            keepingCapacity: true)
                    }
                    if tcpBridge.handleTCPPacket(packet) {
                        continue
                    }
                }
                relayBatch.append(packet)
            }
            if !relayBatch.isEmpty {
                self.relay.handleBatch(relayBatch)
            }
            if self.isRunning {
                self.readLoop()
            }
        }
    }
}


// MARK: - Rust 协议库 UDP 会话（Hy2/TUIC/Snell/WG/TS/TT/VLESS REALITY）

/// 经 Rust 协议库的 UDP 会话：QUIC 连接按节点缓存复用，
/// 本会话对应 Hy2 session id / TUIC assoc id / REALITY 的
/// 一条 TLS 流。连接/认证异步完成，首包在 Rust 桥接层排队，
/// 失败经 onFailure 上报后 UDPRelay 移除会话（后续包重建）。
final class RustQUICUDPSession: UDPSessionBase {
    private var rustSession: RustUDPSession?
    private let lock = NSLock()
    private var cancelled = false

    init(node: ProxyNode, targetHost: String, targetPort: UInt16,
         onPayload: @escaping (Data) -> Void,
         onFailure: @escaping (String) -> Void) throws {
        super.init(onPayload: onPayload, onFailure: onFailure)
        rustSession = try RustProtocols.openUDP(
            node: node, targetHost: targetHost,
            targetPort: Int(targetPort),
            onPayload: onPayload, onFailure: onFailure)
    }

    override func send(payload: Data) {
        lock.lock()
        let cancelled = self.cancelled
        lock.unlock()
        guard !cancelled else { return }
        guard acquireSendSlot() else { return }
        rustSession?.send(payload: payload)
        releaseSendSlot()
    }

    override func cancel() {
        lock.lock()
        cancelled = true
        lock.unlock()
        rustSession?.cancel()
        rustSession = nil
    }
}

// MARK: - Trojan / VLESS / VMess UDP 会话（Swift 流式协议）

/// UDPSessionBase 适配 Core 的 ProxyUDPSession：异步建连
/// （Upstream.connectUDP），建连前排队数据报（上限 64，
/// 超出丢弃）；发送经任务链串行化保序；接收泵逐个交付
/// 数据报，EOF/错误经 onFailure 上报后 UDPRelay 移除会话
/// （后续包重建）。发送失败同样结束会话，避免半死流上
/// 继续堆积（服务端拒收/认证失败通常表现为断流）。
final class StreamProxyUDPSession: UDPSessionBase {
    private let node: ProxyNode
    private let targetHost: String
    private let targetPort: UInt16
    private let logger: RateLimitedLogger

    private let lock = NSLock()
    private var cancelled = false
    private var failed = false
    private var session: (any ProxyUDPSession)?
    /// 建连完成前排队的载荷（已占发送槽，补发时释放）。
    private var pending: [Data] = []
    /// 发送任务链尾，保证数据报顺序与到达顺序一致。
    private var sendTail: Task<Void, Never>?

    init(node: ProxyNode, targetHost: String, targetPort: UInt16,
         logger: RateLimitedLogger,
         onPayload: @escaping (Data) -> Void,
         onFailure: @escaping (String) -> Void) {
        self.node = node
        self.targetHost = targetHost
        self.targetPort = targetPort
        self.logger = logger
        super.init(onPayload: onPayload, onFailure: onFailure)
    }

    override func start() {
        Task { [weak self] in
            guard let self else { return }
            do {
                let established = try await Upstream.connectUDP(
                    node: self.node, targetHost: self.targetHost,
                    targetPort: Int(self.targetPort))
                self.lock.lock()
                if self.cancelled || self.failed {
                    self.lock.unlock()
                    established.cancel()
                    return
                }
                self.session = established
                let queued = self.pending
                self.pending.removeAll()
                self.lock.unlock()
                for payload in queued {
                    self.enqueueSend(payload, session: established,
                                     slotHeld: true)
                }
                self.receiveLoop(established)
            } catch {
                self.fail("\(self.node.kind.rawValue) UDP 建连失败：\(error)")
            }
        }
    }

    override func send(payload: Data) {
        lock.lock()
        if cancelled || failed {
            lock.unlock()
            return
        }
        guard acquireSendSlot() else {
            lock.unlock()
            logger.log(category: "stream-udp-send-full",
                       "\(node.kind.rawValue) UDP 在途发送达上限，丢弃数据报")
            return
        }
        guard let session else {
            if pending.count < 64 {
                pending.append(payload)
            } else {
                releaseSendSlot()
                logger.log(category: "stream-udp-pending-full",
                           "\(node.kind.rawValue) UDP 建连未完成且排队已满，丢弃数据报")
            }
            lock.unlock()
            return
        }
        lock.unlock()
        enqueueSend(payload, session: session, slotHeld: true)
    }

    private func enqueueSend(_ payload: Data,
                             session: any ProxyUDPSession,
                             slotHeld: Bool) {
        lock.lock()
        let previous = sendTail
        let task = Task { [weak self] in
            await previous?.value
            do {
                try await session.sendDatagram(payload)
            } catch {
                self?.fail("UDP 发送失败：\(error)")
            }
            if slotHeld { self?.releaseSendSlot() }
        }
        sendTail = task
        lock.unlock()
    }

    private func receiveLoop(_ session: any ProxyUDPSession) {
        Task { [weak self] in
            do {
                while let payload = try await session.receiveDatagram() {
                    guard let self, !self.isCancelled else { return }
                    self.onPayload(payload)
                }
                self?.fail("UDP 流被服务端关闭")
            } catch {
                self?.fail("UDP 接收失败：\(error)")
            }
        }
    }

    private func fail(_ reason: String) {
        lock.lock()
        if cancelled || failed {
            lock.unlock()
            return
        }
        failed = true
        let session = self.session
        self.session = nil
        pending.removeAll()
        lock.unlock()
        session?.cancel()
        onFailure("\(node.kind.rawValue) \(reason)")
    }

    override func cancel() {
        lock.lock()
        cancelled = true
        let session = self.session
        self.session = nil
        pending.removeAll()
        lock.unlock()
        session?.cancel()
    }

    private var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }
}

/// AnyTLS UDP over TCP（sing-box UoT v2 connect 模式，
/// Rust 路径已与 sing-box 互通验证）：流目标
/// sp.v2.udp-over-tcp.arpa:0，首包 [0x01][SOCKS 地址]，
/// 之后双向 [uint16 BE 长度][载荷]。
final class AnyTLSUDPSession: UDPSessionBase {
    private let node: ProxyNode
    private let targetHost: String
    private let targetPort: UInt16
    private let lock = NSLock()
    private var stream: (any ByteStream)?
    private var cancelled = false
    private var pending: [Data] = []
    private var sendTail: Task<Void, Never>?
    private let logger = RateLimitedLogger()

    init(node: ProxyNode, targetHost: String, targetPort: UInt16,
         onPayload: @escaping (Data) -> Void,
         onFailure: @escaping (String) -> Void) {
        self.node = node
        self.targetHost = targetHost
        self.targetPort = targetPort
        super.init(onPayload: onPayload, onFailure: onFailure)
    }

    override func start() {
        Task { [weak self] in
            guard let self else { return }
            do {
                var uotHeader = Data([0x01])
                uotHeader.append(ExtraProtocols.socksAddress(
                    host: self.targetHost,
                    port: Int(self.targetPort)))
                let stream = try await ExtraProtocols
                    .connectAnyTLS(
                        node: self.node,
                        targetHost: "sp.v2.udp-over-tcp.arpa",
                        targetPort: 0, timeout: 10,
                        initialPayload: uotHeader)
                self.lock.lock()
                if self.cancelled {
                    self.lock.unlock()
                    stream.cancel()
                    return
                }
                self.stream = stream
                let queued = self.pending
                self.pending = []
                self.lock.unlock()
                // 排队包与后续 send 共用串行链，避免建连完成
                // 瞬间新包插队到旧包前面（UoT 是流，顺序即语义）。
                for payload in queued {
                    self.enqueueSend(payload, stream: stream)
                }
                try await self.receiveLoop(stream)
            } catch {
                self.lock.lock()
                let cancelled = self.cancelled
                self.lock.unlock()
                if !cancelled {
                    self.onFailure("anytls UDP 失败：\(error)")
                }
            }
        }
    }

    private func sendPacket(_ stream: any ByteStream,
                            _ payload: Data) async throws {
        var packet = Data()
        packet.append(UInt8(payload.count >> 8))
        packet.append(UInt8(payload.count & 0xFF))
        packet.append(payload)
        try await stream.send(packet)
    }

    override func send(payload: Data) {
        // UoT 长度字段 uint16：超长直接丢弃，旧实现移位
        // 截断会把长度写错、整条流帧错位。
        guard payload.count <= 65535 else {
            logger.log(category: "anytls-udp-oversize",
                       "anytls UDP 载荷超 65535 字节，丢弃数据报")
            return
        }
        lock.lock()
        if cancelled {
            lock.unlock()
            return
        }
        // 与其它 UDP 会话同一背压口径：占发送槽（上限 128），
        // 满则丢弃。旧实现每包裸 Task，上游黑洞时任务与
        // 载荷无界堆积（守 Tunnel 约 50MB），且并发 send
        // 帧顺序无保证。
        guard acquireSendSlot() else {
            lock.unlock()
            logger.log(category: "anytls-udp-send-full",
                       "anytls UDP 在途发送达上限，丢弃数据报")
            return
        }
        guard let stream else {
            if pending.count < 64 {
                pending.append(payload)
            } else {
                releaseSendSlot()
                logger.log(category: "anytls-udp-pending-full",
                           "anytls UDP 建连未完成且排队已满，丢弃数据报")
            }
            lock.unlock()
            return
        }
        lock.unlock()
        enqueueSend(payload, stream: stream)
    }

    /// 串行发送链（调用方已占发送槽，完成后释放）。
    private func enqueueSend(_ payload: Data,
                             stream: any ByteStream) {
        lock.lock()
        let previous = sendTail
        let task = Task { [weak self] in
            await previous?.value
            do {
                try await self?.sendPacket(stream, payload)
            } catch {
                if let self, !self.isCancelled {
                    self.onFailure("anytls UDP 发送失败：\(error)")
                }
            }
            self?.releaseSendSlot()
        }
        sendTail = task
        lock.unlock()
    }

    private var isCancelled: Bool {
        lock.lock(); defer { lock.unlock() }
        return cancelled
    }

    private func receiveLoop(_ stream: any ByteStream) async throws {
        // UoT v2 回包：[uint16 BE 长度][载荷] 重复。
        var buffer = Data()
        while let chunk = try await stream.receive() {
            buffer.append(chunk)
            while buffer.count >= 2 {
                let length = Int(buffer[buffer.startIndex]) << 8
                    | Int(buffer[buffer.startIndex + 1])
                guard buffer.count >= 2 + length else { break }
                let payload = Data(buffer[
                    (buffer.startIndex + 2)..<(buffer.startIndex + 2 + length)])
                buffer.removeFirst(2 + length)
                onPayload(payload)
            }
            if buffer.count > 65536 + 2 {
                throw Upstream.UpstreamError.handshakeFailed(
                    "anytls UoT 缓冲溢出")
            }
        }
    }

    override func cancel() {
        lock.lock()
        cancelled = true
        let stream = self.stream
        self.stream = nil
        // 排队包随取消丢弃并归还发送槽，不等建连完成。
        let queuedCount = pending.count
        pending.removeAll()
        lock.unlock()
        for _ in 0..<queuedCount { releaseSendSlot() }
        stream?.cancel()
    }
}
