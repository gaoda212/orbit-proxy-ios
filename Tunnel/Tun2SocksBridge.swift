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
    private var pollTimer: DispatchSourceTimer?
    private var timerRefreshScheduled = false
    /// 同步可读的「是否接受 TCP 包」标志（handleTCPPacket 在任意
    /// 线程调用，不能 queue.sync 读 running 以免阻塞包泵）。
    private let acceptingLock = NSLock()
    private var acceptingPackets = false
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
                NSLog("[Orbit] tun2socks 内核创建失败，TCP TUN 转发不可用")
                return
            }
            running = true
            setAccepting(true)
            NSLog("[Orbit] tun2socks 内核已启动（TCP TUN 转发）")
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
            // 先销毁内核再关 Relay：Relay 关闭触发的 conn.cancel()
            // 投递回 queue 时 kernel 已为 nil，只做本地状态清理。
            if let kernel {
                tun2socks_destroy(kernel)
                self.kernel = nil
            }
            for conn in connections.values { conn.markClosed() }
            connections.removeAll()
            relaysToClose = Array(relays.values)
            relays.removeAll()
        }
        relaysToClose.forEach { $0.close() }
        NSLog("[Orbit] tun2socks 内核已停止")
        #endif
    }

    // MARK: 入包（PacketFlowPump 调用，任意线程）

    /// 处理一个 TUN 包。返回 true 表示已消费（TCP 包交内核）；
    /// false 表示非 TCP 或内核未运行，调用方走原 UDPRelay 路径。
    func handleTCPPacket(_ packet: Data) -> Bool {
        guard Self.isTCPPacket(packet) else { return false }
        #if TUN2SOCKS_ENABLED
        acceptingLock.lock()
        let accepting = acceptingPackets
        acceptingLock.unlock()
        guard accepting else { return false }
        queue.async { [weak self] in
            guard let self, self.running, let kernel = self.kernel else { return }
            let rc = packet.withUnsafeBytes { buf -> Int32 in
                tun2socks_input_packet(
                    kernel,
                    buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                    buf.count, Self.nowMs())
            }
            switch rc {
            case 0:
                break
            case 3:
                self.logger.log(category: "tun2socks-full",
                                "tun2socks 连接数达上限，新 TCP 连接被丢弃（客户端将重传）")
            case -100:
                NSLog("[Orbit] tun2socks 内核内部错误（panic），TCP TUN 转发已停用")
                self.running = false
                self.setAccepting(false)
            default:
                self.logger.log(category: "tun2socks-input",
                                "tun2socks 丢弃 TCP 包，rc=\(rc)")
            }
            self.scheduleTimerRefreshLocked()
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
                while [0, 43, 60].contains(nextHeader) {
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

    fileprivate func kernelPacket(_ packet: Data, ipVersion: Int32) {
        onPacket?(packet, ipVersion == 6 ? AF_INET6 : AF_INET)
    }

    fileprivate func kernelNewConnection(id: UInt64,
                                         dstBytes: [UInt8], dstPort: UInt16,
                                         srcBytes: [UInt8], srcPort: UInt16) {
        let conn = TunConnection(id: id, bridge: self)
        connections[id] = conn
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
            || dstString == "10.0.0.2" || dstString == "fd00::2" {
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

        let decision = engine.decision(
            host: targetHost, port: dstPort,
            context: RuleMatchContext(protocolName: "TCP",
                                      inboundPort: dstPort)
                .withCurrentNetwork())
        let node = decision.node
        if node.kind == .reject {
            NSLog("[Orbit] TCP REJECT \(targetHost):\(dstPort)（\(decision.rule)）")
            TrafficStore.append(TrafficRecord(
                time: startTime, host: targetHost, port: dstPort,
                rule: decision.rule, policy: node.name, failed: true))
            abortConnection(conn)
            return
        }

        do {
            let upstream = try await Upstream.connect(
                node: node, targetHost: targetHost, targetPort: dstPort)
            // 建连期间客户端可能已断开或隧道已停止：不再启动 Relay。
            if conn.isClosed || !isRunning {
                upstream.cancel()
                TrafficStore.append(TrafficRecord(
                    time: startTime, host: targetHost, port: dstPort,
                    rule: decision.rule, policy: node.name, failed: true))
                return
            }
            NSLog("[Orbit] TCP 新连接 \(srcDescription) -> "
                  + "\(targetHost):\(dstPort) 经 \(node.name)（\(decision.rule)）")
            let relay = Relay(client: conn, upstream: upstream) { [weak self] upload, download, failed in
                TrafficStore.append(TrafficRecord(
                    time: startTime, host: targetHost, port: dstPort,
                    rule: decision.rule, policy: node.name,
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
            NSLog("[Orbit] TCP 上游建连失败 \(targetHost):\(dstPort) "
                  + "经 \(node.name)：\(error)")
            TrafficStore.append(TrafficRecord(
                time: startTime, host: targetHost, port: dstPort,
                rule: decision.rule, policy: node.name, failed: true))
            abortConnection(conn)
        }
    }

    private var isRunning: Bool {
        queue.sync { running }
    }

    private func setAccepting(_ value: Bool) {
        acceptingLock.lock()
        acceptingPackets = value
        acceptingLock.unlock()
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
    fileprivate func kernelSend(id: UInt64, data: Data) async -> Int? {
        await withCheckedContinuation { (cont: CheckedContinuation<Int?, Never>) in
            queue.async { [weak self] in
                guard let self, let kernel = self.kernel else {
                    cont.resume(returning: nil)
                    return
                }
                let accepted = data.withUnsafeBytes { buf -> Int64 in
                    tun2socks_send(
                        kernel, id,
                        buf.baseAddress?.assumingMemoryBound(to: UInt8.self),
                        buf.count, Self.nowMs())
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
            NSLog("[Orbit] tun2socks 内核内部错误（panic），TCP TUN 转发已停用")
            running = false
            setAccepting(false)
            pollTimer?.cancel()
            pollTimer = nil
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
            timer.schedule(deadline: .distantFuture)
        } else {
            // 最小 5ms，避免 delay=0 时忙循环占住队列。
            let delay = max(delayMs, 5)
            timer.schedule(deadline: .now() + .milliseconds(Int(delay)))
        }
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

@_silgen_name("tun2socks_input_packet")
private func tun2socks_input_packet(
    _ kernel: UnsafeMutableRawPointer?, _ packet: UnsafePointer<UInt8>?,
    _ len: Int, _ nowMs: Int64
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
    private static let pauseThreshold = 256 * 1024
    private static let resumeThreshold = 64 * 1024

    init(id: UInt64, bridge: Tun2SocksBridge) {
        self.id = id
        self.bridge = bridge
    }

    var isClosed: Bool {
        lock.lock(); defer { lock.unlock() }
        return closed || cancelled
    }

    // 内核事件（桥接 queue 上调用）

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
            head = inbound.removeFirst()
            inboundBytes -= head!.count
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
        let waiter = inbound.isEmpty ? receiveWaiter : nil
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
        let recvWaiter = inbound.isEmpty ? receiveWaiter : nil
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
            if !inbound.isEmpty {
                let data = inbound.removeFirst()
                inboundBytes -= data.count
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
            let slice = Data(data.dropFirst(offset))
            guard let accepted = await bridge.kernelSend(id: id, data: slice)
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
        guard !inbound.isEmpty else {
            lock.unlock()
            return nil
        }
        let data = inbound.removeFirst()
        inboundBytes -= data.count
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
