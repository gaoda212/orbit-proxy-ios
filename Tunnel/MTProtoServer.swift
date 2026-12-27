import Foundation
import Network

/// [MTProto] 内置服务端：本机 Telegram 客户端以 MTProto proxy
/// 方式连入（127.0.0.1:port + secret），服务端做 Obfuscated2
/// 握手校验、按 init 内的 DC ID 选 DC endpoint、经规则引擎
/// 决策后用 Upstream.connect 转发到 DC，双向 AES-256-CTR
/// 解密/加密。纯逻辑（配置/secret/握手/DC 选择）在
/// Core/MTProtoCore.swift，本文件只管监听与连接生命周期。
///
/// 语义与边界：
/// - 未配置 [MTProto] / enabled=false：不监听，静默。
/// - 配置无效：记 error 日志、不监听；
///   热重载时配置变无效/被删除则停掉旧监听，不让旧 secret
///   继续服务。
/// - interface 通配（0.0.0.0 等）在 iOS 改绑 127.0.0.1
///   （见 MTProtoServerConfig.bindHost）。
/// - ee FakeTLS secret：先做 FakeTLS 握手（ClientHello
///   SNI/HMAC/时间戳校验 + session ID 重放缓存，见
///   Core/MTProtoCore.swift 的 MTProtoFakeTLS），回
///   ServerHello flight 后 Obfuscated2 流封在 appdata
///   记录里；校验失败直接断开、不回落真实伪装域名
///   （本机回环定位，无主动探测回落配置）。
/// - 握手失败（secret/tag/DC 错误）直接断开、不回任何字节。
/// - 规则决策以 DC endpoint 的 IP:port 为目标、protocolName
///   为 "MTProto"；REJECT 直接断开且不换其它 DC 地址绕行。
/// - 直连 DC 前先发 transport 标识（abridged 0xef /
///   intermediate 系 4 字节 tag），再转发解密后的载荷流；
///   上游->客户端不带 tag，直接加密回送。
/// - dc-config-url 配置后：启动先用持久缓存/内置快照立即
///   监听，缓存缺失或超过 30 天时后台非阻塞拉取更新，
///   成功后换入并持久化到 App Group 容器；失败保留旧配置。
///   拉取走 URLSession（不经规则引擎选节点），在隧道内其
///   流量路径由系统决定，见集成说明。
/// - 连接数有界（64）、握手 10 秒超时、单块转发有界
///   （NWConnectionStream 每块至多 64KB），守扩展内存上限。
final class MTProtoServer: @unchecked Sendable {
    private let engine: RuleEngine
    private let queue = DispatchQueue(
        label: "orbit.mtproto", attributes: .concurrent)
    private let lock = NSLock()
    /// 串行化 start/reload 的配置应用，避免并发重启竞态。
    private let applyLock = NSLock()
    private let selector = MTProtoDCSelector()
    private let rateLogger = RateLimitedLogger()

    private var listener: NWListener?
    private var appliedConfig: MTProtoServerConfig?
    /// 已应用的 dc-config-url（与 selector 当前来源对应）。
    private var appliedDCConfigURL: URL?
    /// 当前 selector 配置对应的缓存拉取时间（nil = 内置快照
    /// 或尚无缓存），用于 30 天过期判定。
    private var dcConfigFetchedAt: Date?
    private var lastDCFetchAttempt: [String: Date] = [:]
    private var dcUpdateTask: Task<Void, Never>?
    /// 代际号：stop/重启后旧连接与旧 listener 回调据此失效。
    private var generation = 0
    private var activeIDs: Set<UUID> = []
    private var pendingClients: [UUID: NWConnection] = [:]
    private var relays: [UUID: Relay] = [:]
    private var budgetTokens: [UUID: UUID] = [:]
    /// FakeTLS 重放缓存：session ID（为空时用 client
    /// random）-> 过期时间。lock 保护，容量有界。
    private var fakeTLSSeenSessions: [Data: Date] = [:]
    static let fakeTLSReplayCacheLimit = 1024

    static let maxConcurrentConnections = 64
    static let handshakeTimeout: TimeInterval = 10
    /// 单连接最多尝试的 DC endpoint 数（失败轮换上限）。
    static let maxEndpointAttempts = 6
    /// 握手 + 全部 DC/节点候选建连的总 deadline（秒）：
    /// 单次 connect 超时按剩余预算分配，不让 6 个
    /// endpoint × 多节点候选串行拖到分钟级。
    static let connectDeadline: TimeInterval = 30
    static let dcFetchSizeLimit = 256 * 1024
    /// DC 配置拉取失败后的重试间隔（进程内）。
    static let dcFetchRetryInterval: TimeInterval = 3600

    init(engine: RuleEngine) { self.engine = engine }

    var isRunning: Bool {
        lock.lock(); defer { lock.unlock() }
        return listener != nil
    }

    /// 当前监听端点描述（未运行时 nil），供诊断展示。
    var listeningEndpoint: String? {
        lock.lock(); defer { lock.unlock() }
        guard listener != nil, let config = appliedConfig
        else { return nil }
        return "\(config.bindHost):\(config.port)"
    }

    // MARK: - 生命周期

    /// 隧道启动时调用：配置了 [MTProto] 才监听。
    func startIfConfigured() { applyCurrentConfig() }

    /// 配置热重载后调用：配置未变则不动监听（仅检查 DC
    /// 配置是否到期更新）；变了则重启监听并断开旧连接；
    /// 配置被删除/禁用/变无效则停掉监听。
    func reloadIfNeeded() { applyCurrentConfig() }

    func stop() {
        stopInternal()
        lock.lock()
        let task = dcUpdateTask
        dcUpdateTask = nil
        appliedDCConfigURL = nil
        dcConfigFetchedAt = nil
        lock.unlock()
        task?.cancel()
    }

    private func applyCurrentConfig() {
        applyLock.lock()
        defer { applyLock.unlock() }
        let parsed: MTProtoServerConfig?
        do {
            parsed = try MTProtoServerConfig.parse(
                profile: engine.profile)
        } catch {
            OrbitLog.error(.profile, "\(error)，MTProto 服务端未启动")
            stopInternal()
            return
        }
        guard let config = parsed else {
            if isRunning {
                OrbitLog.info(.connection,
                              "MTProto 服务端已停（配置已删除或禁用）")
            }
            stopInternal()
            return
        }
        lock.lock()
        let unchanged = listener != nil && appliedConfig == config
        lock.unlock()
        if unchanged {
            maybeUpdateDCConfig(config: config)
            return
        }
        restart(with: config)
        maybeUpdateDCConfig(config: config)
    }

    private func restart(with config: MTProtoServerConfig) {
        stopInternal()
        prepareDCConfig(for: config)
        for warning in config.warnings {
            OrbitLog.warn(.profile, "[MTProto] \(warning)")
        }
        // config.port 解析时已校验 1...65535，此处仍不
        // 强制解包：校验口径将来变化时只报错不崩隧道。
        guard (1...65535).contains(config.port),
              let nwPort = NWEndpoint.Port(
                rawValue: UInt16(config.port)) else {
            OrbitLog.error(.connection,
                "MTProto 端口无效：\(config.port)，未监听")
            return
        }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(
            host: NWEndpoint.Host(config.bindHost),
            port: nwPort)
        let newListener: NWListener
        do {
            newListener = try NWListener(using: params)
        } catch {
            OrbitLog.error(
                .connection,
                "MTProto 监听创建失败 "
                + "\(config.bindHost):\(config.port)：\(error)")
            return
        }
        lock.lock()
        generation += 1
        let gen = generation
        listener = newListener
        appliedConfig = config
        lock.unlock()
        newListener.newConnectionHandler = { [weak self] conn in
            guard let self else { conn.cancel(); return }
            self.accept(client: conn, config: config, generation: gen)
        }
        newListener.stateUpdateHandler = { [weak self] state in
            guard let self else { return }
            switch state {
            case .ready:
                OrbitLog.info(
                    .connection,
                    "MTProto 服务端已监听 "
                    + "\(config.bindHost):\(config.port)"
                    + "（secret 模式 \(config.secret.mode.rawValue)）")
            case .failed(let error):
                OrbitLog.error(
                    .connection,
                    "MTProto 监听失败 "
                    + "\(config.bindHost):\(config.port)：\(error)")
                self.lock.lock()
                if self.generation == gen {
                    self.listener = nil
                    self.appliedConfig = nil
                }
                self.lock.unlock()
            case .waiting(let error):
                OrbitLog.warn(
                    .connection,
                    "MTProto 监听等待中 "
                    + "\(config.bindHost):\(config.port)：\(error)")
            default:
                break
            }
        }
        newListener.start(queue: queue)
        // ready 看门狗：端口被占时 listener 停在
        // waiting 不进 failed，appliedConfig 已登记
        // 会让后续 apply 误判「未变化」永不重试。
        // 3 秒未 ready 则取消并清登记，下次 apply
        // 重新监听；失败原因日志明示。
        queue.asyncAfter(deadline: .now() + 3) { [weak self] in
            guard let self else { return }
            self.lock.lock()
            let stillPending = self.generation == gen
                && self.listener === newListener
                && newListener.state != .ready
            if stillPending {
                self.listener = nil
                self.appliedConfig = nil
            }
            self.lock.unlock()
            if stillPending {
                OrbitLog.error(.connection,
                    "MTProto 监听超时未就绪 "
                    + "\(config.bindHost):\(config.port)"
                    + "（端口可能被占用），已取消等待重试")
                newListener.cancel()
            }
        }
    }

    /// 停监听并断开全部连接（握手中的与已转发的）。
    /// Relay 的 onFinish 仍会回调记流量，finishOnce 以
    /// activeIDs 集合保证计数不重复扣减。
    private func stopInternal() {
        lock.lock()
        generation += 1
        let oldListener = listener
        listener = nil
        appliedConfig = nil
        let pending = Array(pendingClients.values)
        pendingClients.removeAll()
        let activeRelays = Array(relays.values)
        relays.removeAll()
        activeIDs.removeAll()
        let tokens = Array(budgetTokens.values)
        budgetTokens.removeAll()
        lock.unlock()
        tokens.forEach { MemoryBudget.releaseConnection($0) }
        oldListener?.cancel()
        pending.forEach { $0.cancel() }
        activeRelays.forEach { $0.close() }
    }

    private func isCurrent(generation gen: Int) -> Bool {
        lock.lock(); defer { lock.unlock() }
        return generation == gen && listener != nil
    }

    // MARK: - 连接处理

    private func accept(client: NWConnection,
                        config: MTProtoServerConfig,
                        generation gen: Int) {
        let id = UUID()
        // 名额锁内预留 + 代际校验：旧实现查上限
        // 后放锁、申请预算完才登记，并发队列上
        // 洪泛可超限；stop/重启后迟到回调还可
        // 用旧配置完成握手转发。
        lock.lock()
        let stale = generation != gen || listener == nil
        let overLimit = !stale && activeIDs.count
            >= Self.maxConcurrentConnections
        if !stale && !overLimit {
            activeIDs.insert(id)
            pendingClients[id] = client
        }
        lock.unlock()
        if stale {
            client.cancel()
            return
        }
        if overLimit {
            rateLogger.log(
                category: "mtproto-over-limit",
                level: .warn, orbitCategory: .memory,
                "MTProto 并发连接达上限 "
                + "\(Self.maxConcurrentConnections)，拒绝新连接")
            client.cancel()
            return
        }
        let (token, reason) = MemoryBudget
            .acquireConnection(ingress: "MTProto")
        guard let token else {
            finishOnce(id: id)
            rateLogger.log(
                category: "mtproto-over-limit",
                level: .warn, orbitCategory: .memory,
                reason ?? "内存预算拒绝新连接")
            client.cancel()
            return
        }
        lock.lock()
        let stillCurrent = generation == gen
            && listener != nil
            && activeIDs.contains(id)
        if stillCurrent {
            budgetTokens[id] = token
        }
        lock.unlock()
        guard stillCurrent else {
            // 申请预算期间已 stop/重启：回滚预算，
            // 不启动握手（finishOnce 幂等清登记）。
            MemoryBudget.releaseConnection(token)
            finishOnce(id: id)
            client.cancel()
            return
        }
        client.start(queue: queue)
        Task { [weak self] in
            await self?.handle(client: client, id: id,
                               config: config, generation: gen)
        }
    }

    /// 连接收尾（幂等）：释放名额与待处理登记。
    private func finishOnce(id: UUID) {
        lock.lock()
        activeIDs.remove(id)
        pendingClients.removeValue(forKey: id)
        relays.removeValue(forKey: id)
        let token = budgetTokens.removeValue(forKey: id)
        lock.unlock()
        MemoryBudget.releaseConnection(token)
    }

    private func handle(client: NWConnection, id: UUID,
                        config: MTProtoServerConfig,
                        generation gen: Int) async {
        let stream = NWConnectionStream(client)
        let reader = StreamReader(stream)
        let deadline = Date().addingTimeInterval(
            Self.connectDeadline)
        let handshake: MTProtoHandshake
        var fakeTLSContext: (decoder: MTProtoFakeTLSRecordDecoder,
                             initialCiphertext: Data)?
        do {
            let result = try await Upstream.withHandshakeDeadline(
                Self.handshakeTimeout,
                onTimeout: { client.cancel() }
            ) { [self] in
                try await performHandshake(
                    stream: stream, reader: reader,
                    config: config)
            }
            handshake = result.handshake
            fakeTLSContext = result.fakeTLS
        } catch {
            // secret/tag/DC 错误或超时：直接断开，不回显。
            rateLogger.log(
                category: "mtproto-handshake",
                level: .debug, orbitCategory: .connection,
                "MTProto 握手失败已断开：\(error)")
            client.cancel()
            finishOnce(id: id)
            return
        }
        guard isCurrent(generation: gen) else {
            client.cancel()
            finishOnce(id: id)
            return
        }

        let candidates = selector.orderedCandidates(
            dcID: handshake.dcID, isMedia: handshake.isMedia,
            ipv6Enabled: config.ipv6Enabled)
        guard !candidates.isEmpty else {
            rateLogger.log(
                category: "mtproto-no-endpoint",
                level: .warn, orbitCategory: .connection,
                "\(MTProtoError.noEndpoint(dc: handshake.dcID, media: handshake.isMedia))，已断开")
            client.cancel()
            finishOnce(id: id)
            return
        }

        let (sourceIP, sourcePort) = Self.remoteEndpoint(client)
        var lastError: Error?
        for (attempt, endpoint) in candidates
            .prefix(Self.maxEndpointAttempts).enumerated() {
            guard isCurrent(generation: gen) else {
                client.cancel()
                finishOnce(id: id)
                return
            }
            // 总 deadline：剩余预算不足即停，不再试新
            // endpoint（客户端自行重连）。
            let remaining = deadline.timeIntervalSinceNow
            guard remaining > 0.5 else {
                lastError = Upstream.UpstreamError
                    .connectFailed("MTProto 建连总超时")
                break
            }
            // smart 组有序候选：建连失败依次换节点并回报
            // recordConnectionFailure（旧实现只用
            // decision 单节点，smart 失败不换、不降分）。
            let decision = engine.decisionCandidatesDetailed(
                host: endpoint.ip, port: endpoint.port,
                context: RuleMatchContext(
                    protocolName: "MTProto",
                    inboundPort: config.port,
                    sourceIP: sourceIP,
                    sourcePort: sourcePort)
                    .withCurrentNetwork(),
                // 同一客户端连接的轮换重试不重复计规则命中。
                countHit: attempt == 0)
            var node = decision.nodes.first ?? .direct
            if node.kind == .reject {
                // REJECT 是策略决定，不换其它 DC 地址绕行。
                rateLogger.log(
                    category: "mtproto-reject",
                    level: .debug, orbitCategory: .rule,
                    "MTProto DC\(handshake.dcID) "
                    + "\(endpoint.ip):\(endpoint.port) "
                    + "命中 REJECT（\(decision.detail.rule)），已断开")
                client.cancel()
                finishOnce(id: id)
                return
            }
            do {
                // 候选内部最多试 4 个节点：单次超时按
                // 剩余预算均分，保证总时长不超 deadline。
                let candidateAttempts = max(
                    1, min(decision.nodes.count, 4))
                let timeout = min(
                    10, remaining / Double(candidateAttempts))
                let connected = try await Upstream.connect(
                    candidates: decision.nodes,
                    targetHost: endpoint.ip,
                    targetPort: endpoint.port,
                    timeout: timeout,
                    onFailure: { [weak self] failed, _ in
                        self?.engine.recordConnectionFailure(
                            node: failed.name,
                            host: endpoint.ip)
                    })
                let upstream = connected.stream
                node = connected.node
                guard isCurrent(generation: gen),
                      deadline.timeIntervalSinceNow > 0 else {
                    upstream.cancel()
                    client.cancel()
                    finishOnce(id: id)
                    return
                }
                // 先发 transport 标识，DC 据此识别 framing；
                // 随后 Relay 转发解密后的载荷流。首发失败
                // 同样回报节点失败。
                do {
                    try await upstream.send(
                        handshake.transport.upstreamPrefix)
                } catch {
                    engine.recordConnectionFailure(
                        node: node.name, host: endpoint.ip)
                    upstream.cancel()
                    throw error
                }
                selector.recordSuccess(endpoint)
                let clientStream = MTProtoClientStream(
                    base: BufferedByteStream(
                        base: stream,
                        initial: reader.takeBuffered()),
                    handshake: handshake,
                    fakeTLSDecoder: fakeTLSContext?.decoder,
                    initialCiphertext:
                        fakeTLSContext?.initialCiphertext
                        ?? Data())
                let startTime = Date()
                let relay = Relay(
                    client: clientStream, upstream: upstream,
                    connectionStartedAt: startTime,
                    onDownloadMilestone: { [weak self] isFirstMB, ms in
                        guard let engine = self?.engine else { return }
                        if isFirstMB {
                            engine.recordFirstMegabyte(
                                node: node.name, host: endpoint.ip,
                                durationMs: ms)
                        } else {
                            engine.recordConnectionFirstByte(
                                node: node.name, host: endpoint.ip,
                                latencyMs: ms)
                        }
                    }
                ) { [weak self] upload, download, failed in
                    if failed, download == 0 {
                        self?.engine.recordConnectionFailure(
                            node: node.name, host: endpoint.ip)
                    }
                    TrafficStore.append(decision.detail.makeRecord(
                        time: startTime, host: endpoint.ip,
                        port: endpoint.port, policy: node.name,
                        outboundKind: node.kind.rawValue,
                        upload: upload,
                        download: download, failed: failed))
                    self?.finishOnce(id: id)
                }
                lock.lock()
                relays[id] = relay
                pendingClients.removeValue(forKey: id)
                lock.unlock()
                OrbitLog.debug(
                    .connection,
                    "MTProto DC\(handshake.rawDCID) "
                    + "\(handshake.transport.rawValue) -> "
                    + "\(endpoint.ip):\(endpoint.port) "
                    + "via \(node.name)（\(decision.detail.rule)）")
                relay.start()
                return
            } catch {
                // 建连/首发失败：记轮换状态，试下一个候选。
                // 注意经代理节点时 connect 成功不代表 DC 已
                // 接受，首包后失败只能由客户端重试触发轮换。
                selector.recordFailure(endpoint)
                lastError = error
                continue
            }
        }
        rateLogger.log(
            category: "mtproto-connect-failed",
            level: .warn, orbitCategory: .connection,
            "MTProto DC\(handshake.rawDCID) 全部候选连接失败"
            + "（\(min(candidates.count, Self.maxEndpointAttempts)) 个）："
            + "\(lastError.map { "\($0)" } ?? "未知错误")")
        client.cancel()
        finishOnce(id: id)
    }

    /// 握手阶段（10 秒 deadline 内）：plain/dd 直接读
    /// 64 字节 init；ee FakeTLS 先读 ClientHello（可
    /// 分片）、校验 SNI/HMAC/时间戳与重放、回
    /// ServerHello flight，再从 appdata 记录里取
    /// 64 字节 init。返回握手结果与 FakeTLS 记录层
    /// 状态（解码器 + init 后多出的密文字节）。
    private func performHandshake(
        stream: NWConnectionStream, reader: StreamReader,
        config: MTProtoServerConfig
    ) async throws -> (handshake: MTProtoHandshake,
                       fakeTLS: (decoder:
                           MTProtoFakeTLSRecordDecoder,
                           initialCiphertext: Data)?) {
        guard config.secret.mode == .fakeTLS else {
            let initData = try await reader.readExact(
                MTProtoObfuscated2.initLength)
            return (try MTProtoObfuscated2.accept(
                initData: initData, secret: config.secret), nil)
        }
        // 读 ClientHello：逐 handshake 记录拼载荷，直到
        // 01 + uint24 长度声明的 body 齐全。记录数与
        // 总长有界，防慢速/超大 hello 占内存。
        var handshakePayload = Data()
        var fragments = 0
        while true {
            fragments += 1
            guard fragments <= 10 else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS ClientHello 分片过多")
            }
            let header = try await reader.readExact(5)
            let headerBytes = [UInt8](header)
            guard headerBytes[0] == 0x16,
                  headerBytes[1] == 0x03,
                  headerBytes[2] == 0x01 else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS 首记录不是 ClientHello")
            }
            let recordLength = Int(headerBytes[3]) << 8
                | Int(headerBytes[4])
            guard recordLength > 0,
                  recordLength
                      <= MTProtoFakeTLS.maxClientHelloLength
            else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS ClientHello 记录过长")
            }
            handshakePayload += try await reader.readExact(
                recordLength)
            guard handshakePayload.count
                    <= MTProtoFakeTLS.maxClientHelloLength + 4
            else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS ClientHello 过长")
            }
            if handshakePayload.count >= 4 {
                let head = [UInt8](handshakePayload.prefix(4))
                guard head[0] == 0x01 else {
                    throw MTProtoError.invalidHandshake(
                        "FakeTLS 首记录不是 ClientHello")
                }
                let declared = 4 + (Int(head[1]) << 16
                    | Int(head[2]) << 8 | Int(head[3]))
                if handshakePayload.count == declared {
                    break
                }
                guard handshakePayload.count < declared else {
                    throw MTProtoError.invalidHandshake(
                        "FakeTLS ClientHello 长度不符")
                }
            }
        }
        let hello = try MTProtoFakeTLS.validateClientHello(
            handshake: handshakePayload, secret: config.secret)
        let replayKey = hello.sessionID.isEmpty
            ? hello.random : hello.sessionID
        guard !checkAndRecordFakeTLSSession(replayKey) else {
            throw MTProtoError.invalidHandshake(
                "FakeTLS 重放的 ClientHello 已拒绝")
        }
        let noiseLength = 2500
            + Int(ProxyRandom.bytes(2).reduce(0) {
                ($0 << 8) | Int($1) }) % 2200
        let flight = MTProtoFakeTLS.makeServerFlight(
            secret: config.secret, hello: hello,
            keyShare: ProxyRandom.bytes(32),
            noise: ProxyRandom.bytes(noiseLength))
        try await stream.send(flight)
        // 从 appdata 记录取 Obfuscated2 init（客户端
        // 先发 CCS，解码器跳过）。记录逐条读，init 后
        // 多出的密文交给 Relay 先行消费。
        var decoder = MTProtoFakeTLSRecordDecoder()
        var plain = Data()
        var records = 0
        while plain.count < MTProtoObfuscated2.initLength {
            records += 1
            guard records <= 64 else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS init 记录过多")
            }
            let header = try await reader.readExact(5)
            let headerBytes = [UInt8](header)
            let recordLength = Int(headerBytes[3]) << 8
                | Int(headerBytes[4])
            guard recordLength
                    <= MTProtoFakeTLS.maxRecordPayload else {
                throw MTProtoError.invalidHandshake(
                    "FakeTLS appdata 记录过长")
            }
            let payload = try await reader.readExact(
                recordLength)
            for chunk in try decoder.append(header + payload) {
                plain += chunk
            }
        }
        let initData = Data(plain.prefix(
            MTProtoObfuscated2.initLength))
        let extra = Data(plain.dropFirst(
            MTProtoObfuscated2.initLength))
        let handshake = try MTProtoObfuscated2.accept(
            initData: initData, secret: config.secret)
        return (handshake, (decoder, extra))
    }

    /// FakeTLS 重放检查并登记：已见且未过期返回 true
    /// （拒绝）；否则登记并返回 false。过期条目顺带
    /// 清理；缓存满时先清过期，仍满则拒绝新连接
    /// （返回 true），不无界增长。
    private func checkAndRecordFakeTLSSession(_ key: Data)
        -> Bool {
        let now = Date()
        let expiry = now.addingTimeInterval(
            MTProtoFakeTLS.timestampTolerance * 2)
        lock.lock()
        defer { lock.unlock() }
        if let seen = fakeTLSSeenSessions[key], seen > now {
            return true
        }
        if fakeTLSSeenSessions.count
            >= Self.fakeTLSReplayCacheLimit {
            fakeTLSSeenSessions = fakeTLSSeenSessions.filter {
                $0.value > now
            }
            guard fakeTLSSeenSessions.count
                    < Self.fakeTLSReplayCacheLimit else {
                return true
            }
        }
        fakeTLSSeenSessions[key] = expiry
        return false
    }

    private static func remoteEndpoint(_ client: NWConnection)
        -> (ip: String?, port: Int?) {
        if case .hostPort(let host, let port) = client.endpoint {
            return ("\(host)", Int(port.rawValue))
        }
        return (nil, nil)
    }
}

// MARK: - DC 配置缓存与后台更新

extension MTProtoServer {
    /// App Group 容器内的 DC 配置缓存文件（与 TrafficStore
    /// 等共享文件同目录；无容器时仅内存使用）。
    private var dcCacheURL: URL? {
        SharedConfig.containerURL?
            .appendingPathComponent("mtproto-dc-config-cache.json")
    }

    /// 配置应用时准备 DC 配置来源：URL 未变则保持现状；
    /// 变了则先加载该 URL 的持久缓存（过期也先用，优于
    /// 内置快照），无缓存用内置快照；未配置 URL 回到内置。
    private func prepareDCConfig(for config: MTProtoServerConfig) {
        lock.lock()
        let urlChanged = appliedDCConfigURL != config.dcConfigURL
        lock.unlock()
        guard urlChanged else { return }
        lock.lock()
        appliedDCConfigURL = config.dcConfigURL
        dcConfigFetchedAt = nil
        lock.unlock()
        guard let url = config.dcConfigURL else {
            selector.update(config: .builtin)
            return
        }
        if let cache = loadDCCache(), cache.url == url.absoluteString,
           let cached = try? cache.decodedConfig(),
           cached.hasUsableCandidate(
               ipv6Enabled: config.ipv6Enabled) {
            selector.update(config: cached)
            lock.lock()
            dcConfigFetchedAt = cache.fetchedAt
            lock.unlock()
            OrbitLog.info(
                .connection,
                "MTProto DC 配置已加载缓存（\(cached.endpoints.count) "
                + "个 endpoint，拉取于 \(cache.fetchedAt)）")
        } else {
            selector.update(config: .builtin)
        }
    }

    /// 缓存缺失/超过 30 天时后台拉取（非阻塞监听与连接）；
    /// 同一 URL 失败后 1 小时内不重试，防热重载刷请求。
    private func maybeUpdateDCConfig(config: MTProtoServerConfig) {
        guard let url = config.dcConfigURL else { return }
        lock.lock()
        let fetchedAt = dcConfigFetchedAt
        let alreadyUpdating = dcUpdateTask != nil
        let lastAttempt = lastDCFetchAttempt[url.absoluteString]
        lock.unlock()
        let stale = fetchedAt.map {
            Date().timeIntervalSince($0) >= MTProtoDCConfigCache.maxAge
        } ?? true
        guard stale, !alreadyUpdating else { return }
        if let lastAttempt,
           Date().timeIntervalSince(lastAttempt)
               < Self.dcFetchRetryInterval {
            return
        }
        let ipv6Enabled = config.ipv6Enabled
        // 持锁创建并登记任务，避免任务极快完成时其收尾
        // 先把 dcUpdateTask 置空、随后被已完成任务覆盖，
        // 导致后续更新被误判为进行中。
        lock.lock()
        lastDCFetchAttempt[url.absoluteString] = Date()
        dcUpdateTask = Task { [weak self] in
            await self?.fetchDCConfig(url: url,
                                      ipv6Enabled: ipv6Enabled)
            guard let self else { return }
            self.lock.lock()
            self.dcUpdateTask = nil
            self.lock.unlock()
        }
        lock.unlock()
    }

    /// DC 配置拉取重定向守卫：https 不得降级
    /// http（DC endpoint 列表被明文注入等于
    /// Telegram 流量被引向攻击者服务器），
    /// 最多 5 跳，与订阅/脚本下载同口径。
    private final class DCRedirectGuard: NSObject,
        URLSessionTaskDelegate {
        private(set) var rejected: String?
        private var hops = 0
        func urlSession(
            _ session: URLSession, task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            hops += 1
            let from = response.url ?? task.currentRequest?.url
            if let from, let to = request.url,
               let reason = ScriptStore.redirectRejection(
                   from: from, to: to, hop: hops) {
                rejected = reason
                completionHandler(nil)
                return
            }
            completionHandler(request)
        }
    }

    private func fetchDCConfig(url: URL, ipv6Enabled: Bool) async {
        do {
            var request = URLRequest(url: url)
            request.timeoutInterval = 15
            request.cachePolicy = .reloadIgnoringLocalCacheData
            let redirectGuard = DCRedirectGuard()
            let session = URLSession(
                configuration: .ephemeral,
                delegate: redirectGuard, delegateQueue: nil)
            defer { session.finishTasksAndInvalidate() }
            let (bytes, response) = try await session
                .bytes(for: request)
            if let rejected = redirectGuard.rejected {
                throw MTProtoError.invalidDCConfig(
                    "重定向被拒绝（\(rejected)）")
            }
            if let http = response as? HTTPURLResponse,
               http.statusCode != 200 {
                throw MTProtoError.invalidDCConfig(
                    "HTTP \(http.statusCode)")
            }
            var data = Data()
            for try await byte in bytes {
                data.append(byte)
                if data.count > Self.dcFetchSizeLimit {
                    throw MTProtoError.invalidDCConfig(
                        "响应超过 \(Self.dcFetchSizeLimit) 字节上限")
                }
            }
            let fetched = try MTProtoDCConfig.parse(jsonData: data)
            guard fetched.hasUsableCandidate(
                ipv6Enabled: ipv6Enabled) else {
                throw MTProtoError.invalidDCConfig(
                    "无可用 endpoint（全部被过滤）")
            }
            // 配置已切换/服务端已停时不换入、不落盘，避免
            // 旧 URL 的结果覆盖当前来源。
            lock.lock()
            let stillApplied = appliedDCConfigURL == url
            if stillApplied { dcConfigFetchedAt = Date() }
            lock.unlock()
            guard stillApplied else { return }
            selector.update(config: fetched)
            saveDCCache(MTProtoDCConfigCache(
                url: url.absoluteString, fetchedAt: Date(),
                json: String(decoding: data, as: UTF8.self)))
            OrbitLog.info(
                .connection,
                "MTProto DC 配置已更新（\(fetched.endpoints.count) "
                + "个 endpoint，跳过 \(fetched.skippedCount) 条无效）")
        } catch {
            if Task.isCancelled { return }
            rateLogger.log(
                category: "mtproto-dc-config",
                level: .warn, orbitCategory: .connection,
                "MTProto DC 配置更新失败，保留现有配置：\(error)")
        }
    }

    private func loadDCCache() -> MTProtoDCConfigCache? {
        guard let url = dcCacheURL,
              let data = try? Data(contentsOf: url) else { return nil }
        return MTProtoDCConfigCache.decode(data)
    }

    private func saveDCCache(_ cache: MTProtoDCConfigCache) {
        guard let url = dcCacheURL else {
            OrbitLog.warnOnce(
                "mtproto-dc-cache-no-container", .connection,
                "MTProto DC 配置无 App Group 容器可持久化，"
                + "本次仅内存使用")
            return
        }
        do {
            try cache.encoded().write(to: url, options: .atomic)
        } catch {
            OrbitLog.warn(
                .connection,
                "MTProto DC 配置缓存写入失败：\(error)")
        }
    }
}

// MARK: - 客户端侧加解密流

/// 把客户端连接包成明文字节流供 Relay 使用：receive 解密
/// 客户端->上游，send 加密上游->客户端。半关闭透传底层。
/// FakeTLS 模式另有记录层：send 把密文封 appdata 记录，
/// receive 先解记录（跳 CCS）再解密；init 后多出的密文
/// （initialCiphertext）优先消费。解码器只在 receive
/// 方向使用，Relay 单消费者保证无并发访问。
private final class MTProtoClientStream: ByteStream,
    @unchecked Sendable {
    private let base: any ByteStream
    private let handshake: MTProtoHandshake
    private var fakeTLSDecoder: MTProtoFakeTLSRecordDecoder?
    private var pendingCiphertext: [Data] = []

    init(base: any ByteStream, handshake: MTProtoHandshake,
         fakeTLSDecoder: MTProtoFakeTLSRecordDecoder? = nil,
         initialCiphertext: Data = Data()) {
        self.base = base
        self.handshake = handshake
        self.fakeTLSDecoder = fakeTLSDecoder
        if !initialCiphertext.isEmpty {
            pendingCiphertext = [initialCiphertext]
        }
    }

    func send(_ data: Data) async throws {
        let encrypted = handshake.encryptToClient(data)
        if fakeTLSDecoder != nil {
            try await base.send(
                MTProtoFakeTLS.appDataRecords(encrypted))
        } else {
            try await base.send(encrypted)
        }
    }

    func receive() async throws -> Data? {
        // decoder 为 struct 值类型：本地 var 推进后
        // 必须写回属性，否则跨 receive 的分片状态丢失。
        guard var fakeTLSDecoder else {
            guard let chunk = try await base.receive()
            else { return nil }
            return handshake.decryptFromClient(chunk)
        }
        while pendingCiphertext.isEmpty {
            guard let chunk = try await base.receive() else {
                if fakeTLSDecoder.bufferedCount > 0 {
                    throw MTProtoError.invalidHandshake(
                        "FakeTLS 记录未完整即关闭")
                }
                return nil
            }
            pendingCiphertext = try fakeTLSDecoder
                .append(chunk)
            self.fakeTLSDecoder = fakeTLSDecoder
        }
        return handshake.decryptFromClient(
            pendingCiphertext.removeFirst())
    }

    func cancel() { base.cancel() }

    func closeWrite() async { await base.closeWrite() }
}
