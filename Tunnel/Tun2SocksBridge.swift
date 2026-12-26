import Foundation

// MARK: - Rust tun2socks 内核桥接（TCP TUN 转发）
//
// 背景：此前 TCP 只走 NEProxySettings 系统 HTTP 代理，绕过系统代理的
// 直连 TCP 进 TUN 后被 UDPRelay 计数丢弃。本桥接把 TUN 里的 TCP 包
// 喂给 Rust 内核（rust/tun2socks，smoltcp any_ip 终结连接），连接
// 事件复用既有 RuleEngine（含 Fake-IP 还原）+ Upstream + Relay 转发，
// 与 LocalProxyServer 共用同一套规则/节点/流量记录。UDP 不进内核，
// 继续走 UDPRelay 原路径，不受影响。
//
// 启用方式（默认关，见 project.yml 与 README 路线图说明）：
// 编译时定义 TUN2SOCKS_ENABLED 并链接 libtun2socks.a 后本文件才包含
// 真实实现；否则 isCompiledIn=false，PacketTunnelProvider 不创建
// 桥接，TCP 维持原系统代理路径，默认构建不依赖 Rust 工具链。
// 已编译进内核时可用配置 [General] tun2socks = false 运行时关闭。
//
// 线程模型（与内核契约一致，见 rust/tun2socks/include/tun2socks.h）：
// - 所有 FFI 调用 confined 在串行队列 queue 上（含定时器 poll）；
// - 内核回调在 queue 上同步触发，回调内只拷贝数据/登记状态，
//   绝不重入 FFI，后续动作（建连、abort 等）投递到 queue 或 Task；
// - Relay 的泵在 Swift 并发任务上运行，经 TunConnection 把
//   send/closeWrite/cancel 投递回 queue；入站数据经锁保护的队列
//   交给 receive()，背压超限时暂停内核读事件（窗口关闭）。

final class Tun2SocksBridge: @unchecked Sendable {

    /// 内核是否已编译进本构建（TUN2SOCKS_ENABLED + 链接静态库）。
    #if TUN2SOCKS_ENABLED
    static let isCompiledIn = true
    #else
    static let isCompiledIn = false
    #endif

    /// 内核生成的 IP 包回调：(完整 IP 包, AF_INET/AF_INET6)。
    /// 由 PacketFlowPump 在 start 前设置，转发到 flow.writePackets。
    var onPacket: ((Data, Int32) -> Void)?

    /// 批量回包回调：一轮 pump 的全部回包一次交付，
    /// PacketFlowPump 一次加锁整批入待写队列。未设置时
    /// 回退逐包 onPacket。
    var onPackets: (([(Data, Int32)]) -> Void)?

    private let engine: RuleEngine
    private let dnsService: DNSService
    private let logger = RateLimitedLogger()
    private let queue = DispatchQueue(label: "com.example.orbit.tun2socks")

    #if TUN2SOCKS_ENABLED
    // 以下状态只在 queue 上访问。
    private var kernel: UnsafeMutableRawPointer?
    private var running = false
    private var connections: [UInt64: TunConnection] = [:]
    private var relays: [UInt64: Relay] = [:]
    private var budgetTokens: [UInt64: UUID] = [:]
    private var pollTimer: DispatchSourceTimer?
    private var timerRefreshScheduled = false
    /// 已武装 poll 定时器的截止时刻（uptime 毫秒，
    /// nil=未武装/无定时器）：刷新请求若已有定时器
    /// 在内核全扫拉近窗口（250ms）内到期，跳过
    /// 本次 queue 投递+poll（见 scheduleTimerRefreshLocked）。
    private var pollDeadlineMs: Int64?
    /// 同步可读的「是否接受 TCP 包」标志（handleTCPPacket 在任意
    /// 线程调用，不能 queue.sync 读 running 以免阻塞包泵）。
    /// 与入站队列共用 inboundLock：每包只加一次锁。
    private var acceptingPackets = false
    /// 入站包批量队列（任意线程投递、queue 上整批排空）：
    /// 此前每包一个 queue.async 块且无上限，包泵快于内核时
    /// DispatchQueue 无界积压是 jetsam 风险；现批量合并 +
    /// 有界（超限丢包，TCP 自行重传）。
    private let inboundLock = NSLock()
    private var pendingPackets: [Data] = []
    private var pendingBytes = 0
    private var drainScheduled = false
    private static let maxPendingPackets = 512
    // 256KiB（此前 512KiB）：入站队列串行排空极快，
    // 256KiB 仍容约 170 个满 MTU 包/512 个小包，
    // 超限丢包由 TCP 重传兜底；与 UDP 队列同口径
    // （scripts/memory_peak_estimate.py）。
    private static let maxPendingBytes = 256 * 1024
    /// 批量 FFI 分块上限（与内核 MAX_BATCH_* 一致）：
    /// 一次 tun2socks_input_packets 至多 64 包/256KB，
    /// 封顶串行队列占用；拼接缓冲复用容量不反复分配。
    private static let maxBatchPackets = 64
    private static let maxBatchBytes = 256 * 1024
    private var batchBuffer: [UInt8] = []
    private var batchLens: [UInt32] = []
    /// 每分钟 stats 采样定时器（Usage Timeline 式诊断）。
    private var statsTimer: DispatchSourceTimer?
    private var lastSampledPacketsIn: UInt64 = 0
    #endif

    init(engine: RuleEngine, dnsService: DNSService) {
        self.engine = engine
        self.dnsService = dnsService
    }

    deinit {
        #if TUN2SOCKS_ENABLED
        // 正常路径 PacketTunnelProvider 先 stop() 再释放；此处兜底，
        // 避免内核句柄泄漏。destroy 不触发回调，可直接调用。
        if let kernel {
            tun2socks_destroy(kernel)
        }
        #endif
    }

    // MARK: 生命周期

    func start() {
        #if TUN2SOCKS_ENABLED
        queue.sync {
            guard !running, kernel == nil else { return }
            let ctx = Unmanaged.passUnretained(self).toOpaque()
            // MTU 与 PacketTunnelProvider 的 settings.mtu=1500 一致。
            kernel = tun2socks_create(
                ctx, 1500,
                tun2socksBridgeOnPacket,
                tun2socksBridgeOnNewConnection,
                tun2socksBridgeOnData,
                tun2socksBridgeOnReadClosed,
                tun2socksBridgeOnWritable,
                tun2socksBridgeOnClosed)
            guard kernel != nil else {
                OrbitLog.error(.system,
                    "tun2socks 内核创建失败，TCP TUN 转发不可用")
                return
            }
            // 批量回包：一轮 pump 的回包一次回调，替代逐包
            // 回调 + 逐包加锁入待写队列。
            _ = tun2socks_set_packet_batch_callback(
                kernel, ctx, tun2socksBridgeOnPacketBatch)
            running = true
            setAccepting(true)
            startStatsTimerLocked()
            OrbitLog.info(.system, "tun2socks 内核已启动（TCP TUN 转发）")
        }
        #endif
    }

    func stop() {
        #if TUN2SOCKS_ENABLED
        var relaysToClose: [Relay] = []
        queue.sync {
            guard running || kernel != nil else { return }
            running = false
            setAccepting(false)
            pollTimer?.cancel()
            pollTimer = nil
            pollDeadlineMs = nil
            statsTimer?.cancel()
            statsTimer = nil
            inboundLock.lock()
            pendingPackets.removeAll()
            pendingBytes = 0
            drainScheduled = false
            inboundLock.unlock()
            // 先销毁内核再关 Relay：Relay 关闭触发的 conn.cancel()
            // 投递回 queue 时 kernel 已为 nil，只做本地状态清理。
            if let kernel {
                tun2socks_destroy(kernel)
                self.kernel = nil
            }
            for conn in connections.values { conn.markClosed() }
            connections.removeAll()
            budgetTokens.values.forEach {
                MemoryBudget.releaseConnection($0)
            }
            budgetTokens.removeAll()
            relaysToClose = Array(relays.values)
            relays.removeAll()
        }
        relaysToClose.forEach { $0.close() }
        OrbitLog.info(.system, "tun2socks 内核已停止")
        #endif
    }

    // MARK: 入包（PacketFlowPump 调用，任意线程）

    /// 处理一个 TUN 包。返回 true 表示已消费（TCP 包交内核）；
    /// false 表示非 TCP 或内核未运行，调用方走原 UDPRelay 路径。
    func handleTCPPacket(_ packet: Data) -> Bool {
        guard Self.isTCPPacket(packet) else { return false }
        #if TUN2SOCKS_ENABLED
        inboundLock.lock()
        guard acceptingPackets else {
            inboundLock.unlock()
            return false
        }
        if pendingPackets.count >= Self.maxPendingPackets
            || pendingBytes + packet.count > Self.maxPendingBytes {
            inboundLock.unlock()
            logger.log(category: "tun2socks-inbound-full",
                       "tun2socks 入站队列已满，丢弃 TCP 包（客户端将重传）")
            return true
        }
        pendingPackets.append(packet)
        pendingBytes += packet.count
        let shouldSchedule = !drainScheduled
        if shouldSchedule { drainScheduled = true }
        inboundLock.unlock()
        if shouldSchedule {
            queue.async { [weak self] in
                self?.drainPendingPacketsLocked()
            }
        }
        return true
        #else
        return false
        #endif
    }

    /// 窥探 IP 包是否为 TCP（与 Core/IPPacket 的 IPv6 扩展头判定一致：
    /// 走 0/43/60 扩展头链，Fragment/AH/ESP 不算可转发 TCP）。
    static func isTCPPacket(_ packet: Data) -> Bool {
        packet.withUnsafeBytes { raw -> Bool in
            let b = raw.bindMemory(to: UInt8.self)
            guard let first = b.first else { return false }
            switch first >> 4 {
            case 4:
                guard b.count >= 20 else { return false }
                return b[9] == 6
            case 6:
                guard b.count >= 40 else { return false }
                let payloadLength = Int(b[4]) << 8 | Int(b[5])
                let end = min(40 + payloadLength, b.count)
                var nextHeader = b[6]
                var offset = 40
                // switch 判定免每包建数组（此函数每包调用）。
                while nextHeader == 0 || nextHeader == 43
                    || nextHeader == 60 {
                    guard offset + 2 <= end else { return false }
                    let extLength = (Int(b[offset + 1]) + 1) * 8
                    guard offset + extLength <= end else { return false }
                    nextHeader = b[offset]
                    offset += extLength
                }
                return nextHeader == 6
            default:
                return false
            }
        }
    }

    #if TUN2SOCKS_ENABLED

    // MARK: 内核回调处理（均在 queue 上，禁止重入 FFI）

    /// 整批排空入站包（queue 上）：一批只刷新一次定时器，
    /// 每包不再单独投递 Dispatch 块。快照语义：排空期间新到
    /// 的包形成下一批，不越过已入队的 send/abort 块。
    private func drainPendingPacketsLocked() {
        inboundLock.lock()
        let batch = pendingPackets
        pendingPackets = []
        if batch.count >= 32 {
            // 大批排空后预留容量，免下一批 append 逐级扩容。
            // 预留容量封顶 256 槽：大批后不把整批
            // 槽位容量常驻（Data 槽 16B/个）。
            pendingPackets.reserveCapacity(
                min(batch.count, 256))
        }
        pendingBytes = 0
        drainScheduled = false
        inboundLock.unlock()
        guard running, let kernel else { return }
        // 批量 FFI：64 包/256KB 一块拼接后一次调用，内核
        // 同分片多包只 poll 一次；此前逐包 FFI + 逐包 poll
        // 扫全部连接。拼接多一次 memcpy，换掉
        // 每包的 FFI 穿越与协议栈全扫，净收益为正（本地
        // bench 见 rust/tun2socks/examples/egress_bench.rs）。
        var index = 0
        while index < batch.count {
            batchBuffer.removeAll(keepingCapacity: true)
            batchLens.removeAll(keepingCapacity: true)
            var chunkBytes = 0
            while index < batch.count
                && batchLens.count < Self.maxBatchPackets
                && (batchLens.isEmpty
                    || chunkBytes + batch[index].count
                        <= Self.maxBatchBytes) {
                batchBuffer.append(contentsOf: batch[index])
                batchLens.append(UInt32(batch[index].count))
                chunkBytes += batch[index].count
                index += 1
            }
            var counts: [UInt32] = [0, 0, 0, 0]
            let rc = batchBuffer.withUnsafeBufferPointer { buf in
                batchLens.withUnsafeBufferPointer { lens in
                    counts.withUnsafeMutableBufferPointer { out in
                        tun2socks_input_packets(
                            kernel, buf.baseAddress, lens.baseAddress,
                            lens.count, Self.nowMs(), out.baseAddress)
                    }
                }
            }
            if rc == -100 {
                OrbitLog.error(.system,
                    "tun2socks 内核内部错误（panic），TCP TUN 转发已停用")
                running = false
                setAccepting(false)
                return
            }
            if rc != 0 {
                logger.log(category: "tun2socks-input",
                           "tun2socks 批量喂包失败，rc=\(rc)")
                continue
            }
            if counts[3] > 0 {
                logger.log(category: "tun2socks-full",
                           "tun2socks 连接数达上限，\(counts[3]) 条新 TCP 连接被丢弃（客户端将重传）")
            }
            if counts[1] + counts[2] > 0 {
                logger.log(category: "tun2socks-input",
                           "tun2socks 丢弃非 TCP/非法包 \(counts[1] + counts[2]) 个")
            }
        }
        // 拼接缓冲用后即清大容量：批量喂包曾涨到
        // 256KB 的 batchBuffer 若保留容量即常驻
        // 一份空缓冲；小容量保留复用免重分配。
        if batchBuffer.capacity > 64 * 1024 {
            batchBuffer = []
            batchLens = []
        }
        scheduleTimerRefreshLocked()
    }

    /// 每分钟采样内核计数 + 扩展 resident memory 并打一行日志：
    /// 定位内存增长与连接数/流量的相关性（借鉴 Usage Timeline）。
    /// 无流量且无连接时不打，避免空闲刷日志。
    /// stats 采样间隔：活跃 60 秒，空闲（无连接且
    /// 包计数未动）放宽 300 秒，少空闲唤醒+FFI 查询；
    /// 有流量后下一轮恢复 60 秒。
    private func startStatsTimerLocked(
        intervalSeconds: Int = 60) {
        statsTimer?.cancel()
        let timer = DispatchSource.makeTimerSource(queue: queue)
        // 统计采样不要求准点：leeway 合并唤醒省电。
        timer.schedule(
            deadline: .now() + .seconds(intervalSeconds),
            leeway: .seconds(10))
        timer.setEventHandler { [weak self] in
            guard let self, self.running, let kernel = self.kernel
            else { return }
            var stats = Tun2SocksStats()
            guard tun2socks_stats(kernel, &stats) == 0 else {
                self.startStatsTimerLocked(
                    intervalSeconds: 300)
                return
            }
            let active = stats.currentConnections > 0
            let moved = stats.packetsIn != self.lastSampledPacketsIn
            self.lastSampledPacketsIn = stats.packetsIn
            if active || moved {
                OrbitLog.info(.memory, String(
                    format: "tun2socks stats resident=%.1fMB conns=%llu "
                        + "peak=%llu in=%llu/%lluB out=%llu/%lluB "
                        + "data=%lluB send=%lluB droppedFull=%llu "
                        + "malformed=%llu batchIn=%llu batchOut=%llu",
                    Self.residentMemoryMB(),
                    stats.currentConnections, stats.peakConnections,
                    stats.packetsIn, stats.bytesIn,
                    stats.packetsOut, stats.bytesOut,
                    stats.dataBytesToHost, stats.sendBytesAccepted,
                    stats.droppedFull, stats.droppedMalformed,
                    stats.inputBatchCalls, stats.packetBatchCallbacks))
            }
            self.startStatsTimerLocked(
                intervalSeconds: (active || moved) ? 60 : 300)
        }
        timer.resume()
        statsTimer = timer
    }

    private static func residentMemoryMB() -> Double {
        var info = mach_task_basic_info()
        var count = mach_msg_type_number_t(
            MemoryLayout<mach_task_basic_info>.size
                / MemoryLayout<integer_t>.size)
        let result = withUnsafeMutablePointer(to: &info) { ptr in
            ptr.withMemoryRebound(to: integer_t.self,
                                  capacity: Int(count)) { intPtr in
                task_info(mach_task_self_,
                          task_flavor_t(MACH_TASK_BASIC_INFO),
                          intPtr, &count)
            }
        }
        guard result == KERN_SUCCESS else { return -1 }
        return Double(info.resident_size) / 1_048_576
    }

    fileprivate func kernelPacket(_ packet: Data, ipVersion: Int32) {
        onPacket?(packet, ipVersion == 6 ? AF_INET6 : AF_INET)
    }

    fileprivate func kernelPacketsBatch(_ packets: [(Data, Int32)]) {
        if let onPackets {
            onPackets(packets)
        } else {
            for (packet, family) in packets {
                onPacket?(packet, family)
            }
        }
    }

    fileprivate func kernelNewConnection(id: UInt64,
                                         dstBytes: [UInt8], dstPort: UInt16,
                                         srcBytes: [UInt8], srcPort: UInt16) {
        let conn = TunConnection(id: id, bridge: self)
        connections[id] = conn
        // 全局内存预算：与本地代理/SOCKS5/MTProto 合计
        // 封顶，分级降载时拒新 TUN 连接（RST，客户端
        // 自行重试）并记原因，不让四入口叠加撑爆扩展。
        let (token, reason) = MemoryBudget
            .acquireConnection(ingress: "TUN")
        guard let token else {
            let reason = reason ?? "内存预算拒绝新连接"
            logger.log(category: "tun-budget-reject",
                       level: .warn, orbitCategory: .memory,
                       reason)
            // 失败记录带真实目标（假 IP 还原域名），
            // 请求页能看到是哪条连接被预算拒了。
            MemoryBudget.recordRejectedConnection(
                ingress: "TUN",
                host: dnsService.domain(
                    forFakeIP: dstBytes)
                    ?? IPAddressFormat.string(dstBytes),
                port: Int(dstPort), reason: reason)
            abortConnection(conn)
            return
        }
        budgetTokens[id] = token
        // 建连是异步的（规则决策 + Upstream 握手），不阻塞内核队列；
        // 期间客户端数据先在 conn 入站队列缓冲，背压由 TunConnection 管。
        Task { [weak self] in
            await self?.openUpstream(conn: conn, dstBytes: dstBytes,
                                     dstPort: Int(dstPort),
                                     srcDescription: "\(IPAddressFormat.string(srcBytes)):\(srcPort)")
        }
    }

    fileprivate func kernelData(id: UInt64, data: Data) {
        connections[id]?.deliver(data)
    }

    fileprivate func kernelReadClosed(id: UInt64) {
        connections[id]?.markReadClosed()
    }

    fileprivate func kernelWritable(id: UInt64) {
        connections[id]?.markWritable()
    }

    fileprivate func kernelClosed(id: UInt64, reason: Int32) {
        MemoryBudget.releaseConnection(
            budgetTokens.removeValue(forKey: id))
        let conn = connections.removeValue(forKey: id)
        conn?.markClosed()
        // 非正常结束（RST/abort）时立即拆 Relay，避免上游泵空等
        // 半关闭宽限期；正常挥手让 Relay 自己收尾记流量。
        if reason != 0, let relay = relays[id] {
            relay.close()
        }
    }

    // MARK: 上游建连（Task 上执行）

    private func openUpstream(conn: TunConnection, dstBytes: [UInt8],
                              dstPort: Int, srcDescription: String) async {
        let startTime = Date()
        let dstString = IPAddressFormat.string(dstBytes)

        // 目的为隧道自身地址（虚拟 DNS / 虚拟网关）：TCP/53 等无对应
        // 服务，直接 RST 让客户端快速回退（如 DNS 回退 UDP 拦截路径）。
        if dstString == DNSService.virtualDNSAddress
            || dstString == DNSService.tunnelInterfaceAddress
            || dstString == "fd00::2" {
            logger.log(category: "tun2socks-self",
                       "TCP 目的为隧道自身地址 \(dstString):\(dstPort)，拒绝")
            abortConnection(conn)
            return
        }

        // Fake-IP 还原域名后按域名决策（与 UDPRelay 一致）；映射已
        // 淘汰则无法路由，RST 后客户端重新查询可恢复。
        let targetHost: String
        if dnsService.isFakeIP(dstBytes) {
            guard let domain = dnsService.domain(forFakeIP: dstBytes) else {
                logger.log(category: "tun2socks-fake-ip",
                           "假 IP \(dstString) 无映射，TCP 连接拒绝")
                abortConnection(conn)
                return
            }
            targetHost = domain
        } else {
            targetHost = dstString
        }

        // 连接 Timeline 式阶段耗时：规则决策 / 上游建连分别计时，
        // 失败日志带阶段名，定位慢/失败卡在哪一步。
        let decisionStart = DispatchTime.now()
        let decision = engine.decisionCandidatesDetailed(
            host: targetHost, port: dstPort,
            context: RuleMatchContext(protocolName: "TCP",
                                      inboundPort: dstPort)
                .withCurrentNetwork())
        var node = decision.nodes.first ?? .direct
        let decisionMs = Self.elapsedMs(since: decisionStart)
        if node.kind == .reject {
            OrbitLog.debug(.rule,
                "TCP REJECT \(targetHost):\(dstPort)（\(decision.detail.rule)）"
                + " stage=rule-reject decision=\(decisionMs)ms")
            TrafficStore.append(decision.detail.makeRecord(
                time: startTime, host: targetHost, port: dstPort,
                policy: node.name,
                outboundKind: node.kind.rawValue, failed: true,
                failureReason: "规则 REJECT 拦截"))
            abortConnection(conn)
            return
        }

        let connectStart = DispatchTime.now()
        do {
            let connected = try await Upstream.connect(
                candidates: decision.nodes,
                targetHost: targetHost, targetPort: dstPort,
                onFailure: { failed, _ in
                    engine.recordConnectionFailure(
                        node: failed.name, host: targetHost)
                })
            let upstream = connected.stream
            node = connected.node
            // 建连期间客户端可能已断开或隧道已停止：不再启动 Relay。
            if conn.isClosed || !isRunning {
                upstream.cancel()
                TrafficStore.append(decision.detail.makeRecord(
                    time: startTime, host: targetHost, port: dstPort,
                    policy: node.name,
                    outboundKind: node.kind.rawValue, failed: true,
                    failureReason: "建连期间客户端断开/隧道停止"))
                return
            }
            OrbitLog.debug(.connection,
                "TCP 新连接 \(srcDescription) -> "
                + "\(targetHost):\(dstPort) 经 \(node.name)（\(decision.detail.rule)）"
                + " decision=\(decisionMs)ms"
                + " connect=\(Self.elapsedMs(since: connectStart))ms")
            let relay = Relay(
                client: conn, upstream: upstream,
                connectionStartedAt: startTime,
                onDownloadMilestone: { [weak self] isFirstMB, ms in
                    guard let engine = self?.engine else { return }
                    if isFirstMB {
                        engine.recordFirstMegabyte(
                            node: node.name, host: targetHost,
                            durationMs: ms)
                    } else {
                        engine.recordConnectionFirstByte(
                            node: node.name, host: targetHost,
                            latencyMs: ms)
                    }
                }) { [weak self] upload, download, failed in
                if failed, download == 0 {
                    self?.engine.recordConnectionFailure(
                        node: node.name, host: targetHost)
                }
                TrafficStore.append(decision.detail.makeRecord(
                    time: startTime, host: targetHost, port: dstPort,
                    policy: node.name,
                    outboundKind: node.kind.rawValue,
                    upload: upload, download: download, failed: failed))
                self?.queue.async { [weak self] in
                    self?.relays.removeValue(forKey: conn.id)
                }
            }
            queue.async { [weak self] in
                guard let self, self.running else {
                    relay.close()
                    return
                }
                self.relays[conn.id] = relay
                relay.start()
            }
        } catch {
            logger.log(
                category: "tun2socks-connect-fail", level: .warn,
                orbitCategory: .node,
                "TCP 上游建连失败 \(targetHost):\(dstPort) "
                + "经 \(node.name)：\(error)"
                + " stage=upstream-connect decision=\(decisionMs)ms"
                + " connect=\(Self.elapsedMs(since: connectStart))ms")
            TrafficStore.append(decision.detail.makeRecord(
                time: startTime, host: targetHost, port: dstPort,
                policy: node.name,
                outboundKind: node.kind.rawValue, failed: true,
                failureReason: "上游建连失败：\(error)"))
            // 各候选失败已在 connect 的 onFailure 逐个回报
            // 降分，此处不重复记首选节点。
            abortConnection(conn)
        }
    }

    private var isRunning: Bool {
        queue.sync { running }
    }

    private func setAccepting(_ value: Bool) {
        inboundLock.lock()
        acceptingPackets = value
        inboundLock.unlock()
    }

    /// 经 queue abort 一条连接（回调/Task 上调用均安全）。
    fileprivate func abortConnection(_ conn: TunConnection) {
        queue.async { [weak self] in
            guard let self, let kernel = self.kernel else { return }
            _ = tun2socks_abort(kernel, conn.id, Self.nowMs())
            self.scheduleTimerRefreshLocked()
        }
    }

    // MARK: TunConnection 回调入口（Relay 泵任务上调用，投递到 queue）

    /// 把数据回送内核，返回被接受字节数；连接已不可写返回 nil。
    /// offset 之前的字节已发送：直接偏移指针，不拷贝剩余数据
    /// （此前每次部分接受都 Data(dropFirst) 拷贝一遍）。
    fileprivate func kernelSend(id: UInt64, data: Data,
                                offset: Int) async -> Int? {
        await withCheckedContinuation { (cont: CheckedContinuation<Int?, Never>) in
            queue.async { [weak self] in
                guard let self, let kernel = self.kernel else {
                    cont.resume(returning: nil)
                    return
                }
                let accepted = data.withUnsafeBytes { buf -> Int64 in
                    guard let base = buf.baseAddress else { return -1 }
                    return tun2socks_send(
                        kernel, id,
                        base.advanced(by: offset)
                            .assumingMemoryBound(to: UInt8.self),
                        buf.count - offset, Self.nowMs())
                }
                self.scheduleTimerRefreshLocked()
                cont.resume(returning: accepted >= 0 ? Int(accepted) : nil)
            }
        }
    }

    fileprivate func kernelCloseWrite(id: UInt64) async {
        await withCheckedContinuation { (cont: CheckedContinuation<Void, Never>) in
            queue.async { [weak self] in
                if let self, let kernel = self.kernel {
                    _ = tun2socks_close_write(kernel, id, Self.nowMs())
                    self.scheduleTimerRefreshLocked()
                }
                cont.resume()
            }
        }
    }

    fileprivate func kernelSetReadPaused(id: UInt64, paused: Bool) {
        queue.async { [weak self] in
            guard let self, let kernel = self.kernel else { return }
            _ = tun2socks_set_read_paused(kernel, id, paused ? 1 : 0,
                                          Self.nowMs())
            self.scheduleTimerRefreshLocked()
        }
    }

    // MARK: 定时器（重传/超时/TIME-WAIT/半开回收）

    /// 合并多次刷新请求：刷新块排在已入队包处理之后执行，
    /// 一批包只 poll 一次拿下一次截止时间。
    private func scheduleTimerRefreshLocked() {
        guard running, !timerRefreshScheduled else { return }
        // 已有定时器在 250ms 内到期则跳过：内核定向
        // 活动（喂包/send/abort 等）保证下一次全扫
        // 截止不晚于活动后 250ms（FULL_POLL_PULL_IN_MS），
        // 已武装定时器到期时的 poll 全扫会覆盖本次
        // 活动新建的定时器并重算精确截止。此前每批包/
        // 每段 send 都投递一个刷新块再 poll 一次，
        // 批量传输时是串行队列上的固定税。
        if let deadline = pollDeadlineMs,
           deadline <= Self.nowMs() + 250 {
            return
        }
        timerRefreshScheduled = true
        queue.async { [weak self] in
            guard let self else { return }
            self.timerRefreshScheduled = false
            self.refreshTimerLocked()
        }
    }

    /// 在 queue 上调用：poll 一次并按返回延迟重设定时器。
    private func refreshTimerLocked() {
        guard running, let kernel else { return }
        let delayMs = tun2socks_poll(kernel, Self.nowMs())
        if delayMs == -100 {
            OrbitLog.error(.system,
                "tun2socks 内核内部错误（panic），TCP TUN 转发已停用")
            running = false
            setAccepting(false)
            pollTimer?.cancel()
            pollTimer = nil
            pollDeadlineMs = nil
            return
        }
        let timer: DispatchSourceTimer
        if let existing = pollTimer {
            timer = existing
        } else {
            timer = DispatchSource.makeTimerSource(queue: queue)
            timer.setEventHandler { [weak self] in
                self?.refreshTimerLocked()
            }
            timer.resume()
            pollTimer = timer
        }
        if delayMs < 0 {
            pollDeadlineMs = nil
            timer.schedule(deadline: .distantFuture)
        } else {
            // 最小 5ms，避免 delay=0 时忙循环占住队列。
            let delay = max(delayMs, 5)
            pollDeadlineMs = Self.nowMs() + delay
            // 长延迟（TIME-WAIT/半开回收/keep-alive，
            // 秒级以上）给 10% 上限 1 秒 leeway 合并
            // 系统唤醒；亚秒级（重传/窗口）保持精确。
            let leewayMs = delay >= 5_000
                ? min(delay / 10, 1_000) : 0
            timer.schedule(
                deadline: .now() + .milliseconds(Int(delay)),
                leeway: .milliseconds(Int(leewayMs)))
        }
    }

    private static func elapsedMs(since start: DispatchTime) -> Int64 {
        Int64((DispatchTime.now().uptimeNanoseconds
               - start.uptimeNanoseconds) / 1_000_000)
    }

    private static func nowMs() -> Int64 {
        Int64(DispatchTime.now().uptimeNanoseconds / 1_000_000)
    }

    #endif
}

#if TUN2SOCKS_ENABLED

// MARK: - C 回调（无捕获的全局函数，ctx 为桥接对象）
// 回调在内核串行队列上同步触发；此处只拷贝数据并转交桥接，
// 不调用任何 FFI（契约要求，见文件头）。

private func tun2socksBridgeOnPacket(
    _ ctx: UnsafeMutableRawPointer?, _ packet: UnsafePointer<UInt8>?,
    _ len: Int, _ ipVersion: Int32
) {
    guard let ctx, let packet, len > 0 else { return }
    let bridge = Unmanaged<Tun2SocksBridge>.fromOpaque(ctx)
        .takeUnretainedValue()
    bridge.kernelPacket(Data(bytes: packet, count: len), ipVersion: ipVersion)
}

private func tun2socksBridgeOnPacketBatch(
    _ ctx: UnsafeMutableRawPointer?,
    _ packetsRaw: UnsafeRawPointer?,
    _ count: Int
) {
    guard let ctx, let packetsRaw, count > 0 else { return }
    let packets = packetsRaw.assumingMemoryBound(
        to: Tun2SocksPacketRef.self)
    let bridge = Unmanaged<Tun2SocksBridge>.fromOpaque(ctx)
        .takeUnretainedValue()
    // 指针仅在回调期间有效：逐包拷贝为 Data 后整批交付，
    // PacketFlowPump 一次加锁入队（此前逐包回调+逐包加锁）。
    var batch: [(Data, Int32)] = []
    batch.reserveCapacity(count)
    for i in 0..<count {
        let ref = packets[i]
        guard let ptr = ref.ptr, ref.len > 0 else { continue }
        batch.append((Data(bytes: ptr, count: ref.len),
                      ref.ipVersion == 6 ? AF_INET6 : AF_INET))
    }
    if !batch.isEmpty {
        bridge.kernelPacketsBatch(batch)
    }
}

private func tun2socksBridgeOnNewConnection(
    _ ctx: UnsafeMutableRawPointer?, _ id: UInt64,
    _ dstAddr: UnsafePointer<UInt8>?, _ dstLen: Int, _ dstPort: UInt16,
    _ srcAddr: UnsafePointer<UInt8>?, _ srcLen: Int, _ srcPort: UInt16
) {
    guard let ctx, let dstAddr, let srcAddr else { return }
    let bridge = Unmanaged<Tun2SocksBridge>.fromOpaque(ctx)
        .takeUnretainedValue()
    bridge.kernelNewConnection(
        id: id,
        dstBytes: [UInt8](UnsafeBufferPointer(start: dstAddr, count: dstLen)),
        dstPort: dstPort,
        srcBytes: [UInt8](UnsafeBufferPointer(start: srcAddr, count: srcLen)),
        srcPort: srcPort)
}

private func tun2socksBridgeOnData(
    _ ctx: UnsafeMutableRawPointer?, _ id: UInt64,
    _ data: UnsafePointer<UInt8>?, _ len: Int
) {
    guard let ctx, let data, len > 0 else { return }
    let bridge = Unmanaged<Tun2SocksBridge>.fromOpaque(ctx)
        .takeUnretainedValue()
    bridge.kernelData(id: id, data: Data(bytes: data, count: len))
}

private func tun2socksBridgeOnReadClosed(
    _ ctx: UnsafeMutableRawPointer?, _ id: UInt64
) {
    guard let ctx else { return }
    Unmanaged<Tun2SocksBridge>.fromOpaque(ctx).takeUnretainedValue()
        .kernelReadClosed(id: id)
}

private func tun2socksBridgeOnWritable(
    _ ctx: UnsafeMutableRawPointer?, _ id: UInt64
) {
    guard let ctx else { return }
    Unmanaged<Tun2SocksBridge>.fromOpaque(ctx).takeUnretainedValue()
        .kernelWritable(id: id)
}

private func tun2socksBridgeOnClosed(
    _ ctx: UnsafeMutableRawPointer?, _ id: UInt64, _ reason: Int32
) {
    guard let ctx else { return }
    Unmanaged<Tun2SocksBridge>.fromOpaque(ctx).takeUnretainedValue()
        .kernelClosed(id: id, reason: reason)
}

// MARK: - FFI 声明（与 rust/tun2socks/include/tun2socks.h 一致）
// 用 @_silgen_name 直接绑定静态库符号，避免为 Tunnel target 引入
// bridging header 改动默认构建；签名变更时须同步头文件与此处。

@_silgen_name("tun2socks_create")
private func tun2socks_create(
    _ ctx: UnsafeMutableRawPointer?, _ mtu: UInt32,
    _ onPacket: @convention(c) (UnsafeMutableRawPointer?,
                                UnsafePointer<UInt8>?, Int, Int32) -> Void,
    _ onNewConnection: @convention(c) (UnsafeMutableRawPointer?, UInt64,
                                       UnsafePointer<UInt8>?, Int, UInt16,
                                       UnsafePointer<UInt8>?, Int, UInt16) -> Void,
    _ onData: @convention(c) (UnsafeMutableRawPointer?, UInt64,
                              UnsafePointer<UInt8>?, Int) -> Void,
    _ onReadClosed: @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void,
    _ onWritable: @convention(c) (UnsafeMutableRawPointer?, UInt64) -> Void,
    _ onClosed: @convention(c) (UnsafeMutableRawPointer?, UInt64, Int32) -> Void
) -> UnsafeMutableRawPointer?

@_silgen_name("tun2socks_destroy")
private func tun2socks_destroy(_ kernel: UnsafeMutableRawPointer?)

@_silgen_name("tun2socks_input_packets")
private func tun2socks_input_packets(
    _ kernel: UnsafeMutableRawPointer?,
    _ buffer: UnsafePointer<UInt8>?,
    _ lens: UnsafePointer<UInt32>?,
    _ count: Int, _ nowMs: Int64,
    _ outCounts: UnsafeMutablePointer<UInt32>?
) -> Int32

/// 与 rust/tun2socks/include/tun2socks.h 的
/// tun2socks_packet_ref 布局一致（ptr/len/ip_version/reserved）。
private struct Tun2SocksPacketRef {
    var ptr: UnsafePointer<UInt8>?
    var len: Int
    var ipVersion: Int32
    var reserved: Int32
}

@_silgen_name("tun2socks_set_packet_batch_callback")
private func tun2socks_set_packet_batch_callback(
    _ kernel: UnsafeMutableRawPointer?,
    _ ctx: UnsafeMutableRawPointer?,
    _ onPacketBatch: @convention(c) (UnsafeMutableRawPointer?,
                                     UnsafeRawPointer?,
                                     Int) -> Void
) -> Int32

@_silgen_name("tun2socks_poll")
private func tun2socks_poll(
    _ kernel: UnsafeMutableRawPointer?, _ nowMs: Int64
) -> Int64

@_silgen_name("tun2socks_send")
private func tun2socks_send(
    _ kernel: UnsafeMutableRawPointer?, _ id: UInt64,
    _ data: UnsafePointer<UInt8>?, _ len: Int, _ nowMs: Int64
) -> Int64

@_silgen_name("tun2socks_close_write")
private func tun2socks_close_write(
    _ kernel: UnsafeMutableRawPointer?, _ id: UInt64, _ nowMs: Int64
) -> Int32

@_silgen_name("tun2socks_abort")
private func tun2socks_abort(
    _ kernel: UnsafeMutableRawPointer?, _ id: UInt64, _ nowMs: Int64
) -> Int32

@_silgen_name("tun2socks_set_read_paused")
private func tun2socks_set_read_paused(
    _ kernel: UnsafeMutableRawPointer?, _ id: UInt64, _ paused: Int32,
    _ nowMs: Int64
) -> Int32

/// 与 rust/tun2socks/include/tun2socks.h 的 tun2socks_stats_t
/// 布局一致（16 个 u64）。
private struct Tun2SocksStats {
    var packetsIn: UInt64 = 0
    var bytesIn: UInt64 = 0
    var packetsOut: UInt64 = 0
    var bytesOut: UInt64 = 0
    var dataBytesToHost: UInt64 = 0
    var sendBytesAccepted: UInt64 = 0
    var connectionsOpened: UInt64 = 0
    var connectionsClosed: UInt64 = 0
    var peakConnections: UInt64 = 0
    var currentConnections: UInt64 = 0
    var droppedFull: UInt64 = 0
    var droppedMalformed: UInt64 = 0
    var fullScans: UInt64 = 0
    var targetedScans: UInt64 = 0
    var inputBatchCalls: UInt64 = 0
    var packetBatchCallbacks: UInt64 = 0
}

@_silgen_name("tun2socks_stats")
private func tun2socks_stats(
    _ kernel: UnsafeMutableRawPointer?,
    _ out: UnsafeMutablePointer<Tun2SocksStats>?
) -> Int32

// MARK: - 单连接字节流（Relay 的 client 侧）

/// 把内核连接事件适配成 ByteStream，与 NWConnectionStream 同接口：
/// receive 拉取入站队列（空则挂起等待），send 等内核缓冲可写后
/// 分段回送，closeWrite 半关闭，cancel 拆除（正常挥手已完成时
/// 只补 close_write，不发 RST 误伤已成功传输的连接）。
final class TunConnection: ByteStream, @unchecked Sendable {
    let id: UInt64
    private weak var bridge: Tun2SocksBridge?

    private let lock = NSLock()
    private var inbound: [Data] = []
    /// 队首下标（避免 removeFirst 的 O(n) 搬移）；压实摊销。
    private var inboundHead = 0
    private var inboundBytes = 0
    private var readClosed = false     // 客户端 FIN，数据排空后 EOF
    private var closed = false         // 内核 Closed，不再有事件
    private var cancelled = false
    private var sentCloseWrite = false
    private var readPaused = false
    private var writableSignaled = false
    private var receiveWaiter: CheckedContinuation<Data?, Error>?
    private var writableWaiter: CheckedContinuation<Void, Error>?

    /// 入站积压超此值暂停内核读事件（窗口关闭背压），排空到低水位恢复。
    /// 32KB/连接：256 连接全积压上限约 8MB，与内核缓冲叠加后
    /// 仍在 Tunnel 约 50MB 限额内留有余量（此前 128KB 全积压约 32MB）。
    private static let pauseThreshold = 8 * 1024
    private static let resumeThreshold = 8 * 1024
    /// receive 合并交付上限：多块小数据合并为一次上游 send，
    /// 减少 TLS 记录/队列块数量；单块时零拷贝原样交付。
    private static let coalesceLimit = 16 * 1024

    init(id: UInt64, bridge: Tun2SocksBridge) {
        self.id = id
        self.bridge = bridge
    }

    var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed || cancelled
    }

    // 内核事件（桥接 queue 上调用）

    /// 锁内：队列是否为空。
    private var inboundIsEmptyLocked: Bool {
        inboundHead >= inbound.count
    }

    /// 锁内：取出队首一块（更新字节数并摊销压实）。
    private func popHeadLocked() -> Data? {
        guard !inboundIsEmptyLocked else { return nil }
        let data = inbound[inboundHead]
        inboundHead += 1
        inboundBytes -= data.count
        if inboundHead >= inbound.count {
            inbound.removeAll(keepingCapacity: true)
            inboundHead = 0
        } else if inboundHead >= 64 && inboundHead * 2 >= inbound.count {
            inbound.removeFirst(inboundHead)
            inboundHead = 0
        }
        return data
    }

    /// 锁内：合并取出至多 coalesceLimit 字节（多块才拷贝合并）。
    private func popCoalescedLocked() -> Data? {
        guard let first = popHeadLocked() else { return nil }
        if inboundIsEmptyLocked || first.count >= Self.coalesceLimit {
            return first
        }
        var merged = Data(capacity: min(
            Self.coalesceLimit, first.count + inboundBytes))
        merged.append(first)
        while merged.count < Self.coalesceLimit,
              let next = popHeadLocked() {
            merged.append(next)
        }
        return merged
    }

    func deliver(_ data: Data) {
        lock.lock()
        inbound.append(data)
        inboundBytes += data.count
        // 有等待者说明队列此前为空：在同一把锁内取出队首交付，
        // 避免与并发 receive() 抢同一块数据导致误报 EOF。
        var waiter: CheckedContinuation<Data?, Error>?
        var head: Data?
        if let w = receiveWaiter {
            receiveWaiter = nil
            waiter = w
            head = popHeadLocked()
        }
        let shouldPause = inboundBytes > Self.pauseThreshold && !readPaused
        if shouldPause { readPaused = true }
        lock.unlock()
        waiter?.resume(returning: head)
        if shouldPause {
            bridge?.kernelSetReadPaused(id: id, paused: true)
        }
    }

    func markReadClosed() {
        lock.lock()
        readClosed = true
        let waiter = inboundIsEmptyLocked ? receiveWaiter : nil
        if waiter != nil { receiveWaiter = nil }
        lock.unlock()
        waiter?.resume(returning: nil)
    }

    func markWritable() {
        lock.lock()
        if let waiter = writableWaiter {
            writableWaiter = nil
            lock.unlock()
            waiter.resume()
        } else {
            // send 尚未挂起等待：记信号，下轮 send 直接重试。
            writableSignaled = true
            lock.unlock()
        }
    }

    func markClosed() {
        lock.lock()
        closed = true
        let recvWaiter = inboundIsEmptyLocked ? receiveWaiter : nil
        if recvWaiter != nil { receiveWaiter = nil }
        let writeWaiter = writableWaiter
        writableWaiter = nil
        lock.unlock()
        recvWaiter?.resume(returning: nil)
        writeWaiter?.resume(throwing: Upstream.UpstreamError
            .connectFailed("TCP 连接已关闭"))
    }

    // ByteStream

    func receive() async throws -> Data? {
        if let data = popInbound() { return data }
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data?, Error>) in
            lock.lock()
            if !inboundIsEmptyLocked {
                let data = popCoalescedLocked()!
                lock.unlock()
                maybeResumeReading()
                cont.resume(returning: data)
            } else if readClosed || closed || cancelled {
                lock.unlock()
                cont.resume(returning: nil)
            } else {
                receiveWaiter = cont
                lock.unlock()
            }
        }
    }

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        var offset = 0
        while offset < data.count {
            if isClosed {
                throw Upstream.UpstreamError.connectFailed("TCP 连接已关闭")
            }
            guard let bridge else {
                throw Upstream.UpstreamError.connectFailed("tun2socks 桥接已释放")
            }
            guard let accepted = await bridge.kernelSend(
                id: id, data: data, offset: offset)
            else {
                throw Upstream.UpstreamError.connectFailed("TCP 连接已不可写")
            }
            offset += accepted
            if offset < data.count {
                try await waitWritable()
            }
        }
    }

    func closeWrite() async {
        guard markCloseWriteSent() else { return }
        await bridge?.kernelCloseWrite(id: id)
    }

    /// 首次调用返回 true（需要发 FIN），重复调用返回 false。
    private func markCloseWriteSent() -> Bool {
        lock.lock(); defer { lock.unlock() }
        if sentCloseWrite { return false }
        sentCloseWrite = true
        return true
    }

    func cancel() {
        lock.lock()
        let first = !cancelled
        cancelled = true
        let graceful = closed || (readClosed && sentCloseWrite)
        let recvWaiter = receiveWaiter
        receiveWaiter = nil
        let writeWaiter = writableWaiter
        writableWaiter = nil
        lock.unlock()
        guard first else { return }
        recvWaiter?.resume(returning: nil)
        writeWaiter?.resume(throwing: Upstream.UpstreamError
            .connectFailed("TCP 连接已取消"))
        guard let bridge else { return }
        if graceful {
            // 正常挥手进行中：补 FIN 即可，不发 RST。
            Task { await bridge.kernelCloseWrite(id: id) }
        } else {
            bridge.abortConnection(self)
        }
    }

    // 内部

    private func popInbound() -> Data? {
        lock.lock()
        guard !inboundIsEmptyLocked else {
            lock.unlock()
            return nil
        }
        let data = popCoalescedLocked()!
        lock.unlock()
        maybeResumeReading()
        return data
    }

    private func maybeResumeReading() {
        lock.lock()
        let shouldResume = readPaused && inboundBytes < Self.resumeThreshold
        if shouldResume { readPaused = false }
        lock.unlock()
        if shouldResume {
            bridge?.kernelSetReadPaused(id: id, paused: false)
        }
    }

    private func waitWritable() async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            lock.lock()
            if writableSignaled {
                writableSignaled = false
                lock.unlock()
                cont.resume()
            } else if closed || cancelled {
                lock.unlock()
                cont.resume(throwing: Upstream.UpstreamError
                    .connectFailed("TCP 连接已关闭"))
            } else {
                writableWaiter = cont
                lock.unlock()
            }
        }
    }
}

#endif
