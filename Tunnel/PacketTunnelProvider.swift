import NetworkExtension
import Foundation
import CoreFoundation

/// Packet Tunnel 扩展入口。
///
/// 数据路径（重要，勿误解为完整 Surge）：
/// - TCP：通过 NEProxySettings 把系统 HTTP/HTTPS 流量指向扩展内本地代理
///   （127.0.0.1:6152），由 LocalProxyServer 按规则分流（重写/MITM/
///   脚本只在这条路径生效）。编译启用 Rust tun2socks 内核
///   （TUN2SOCKS_ENABLED，默认关）时，绕过系统代理进入 TUN 的 TCP
///   由 Tun2SocksBridge 终结并复用同一规则/上游转发；未启用时仍被
///   UDPRelay 计数+限流日志后丢弃。两条路径并存不冲突：系统代理
///   流量走回环、不进 TUN。
/// - UDP：PacketFlowPump 从 TUN 读包，UDPRelay 按规则分流
///   （DIRECT / SOCKS5 UDP ASSOCIATE / Shadowsocks UDP AEAD，
///   REJECT 与 http/trojan/vless 丢弃），响应封装回 TUN。
/// - DNS：UDP/53 被 UDPRelay 拦截交 DNSService（规则 REJECT、
///   dns-server 明文转发、encrypted-dns-server DoH、fake-ip 假 IP）。
///
/// DNS 设置的设计取舍：
/// - NEDNSSettings 只能填明文 DNS 服务器 IP，无法表达 DoH、Fake-IP
///   或域名规则。因此配置出现任一 DNS 相关键（dns-server /
///   encrypted-dns-server / fake-ip / fake-ip-range）时，NEDNSSettings
///   指向虚拟 DNS 地址 198.20.0.1：系统查询包进入 TUN 后由 DNSService
///   按配置处理，目的地址确定、不泄漏到 ISP 解析器。
/// - 完全未配置 DNS 时保留旧行为：NEDNSSettings 填 8.8.8.8。注意该
///   查询包同样经默认路由进入 TUN、被 UDPRelay 按 53 端口拦截转发
///   （上游默认 8.8.8.8），所以两条路径最终都由 DNSService 处理；
///   区别只在 NEDNSSettings 呈现的服务器地址与拦截的确定性。
/// - 虚拟 DNS 198.20.0.1 不在 excludedRoutes 私网段内、也不等于
///   tunnelRemoteAddress（192.0.2.1 占位），系统不会把它排除
///   出 TUN；仍额外加 /32 includedRoute 明示纳入。旧版虚拟
///   DNS 与 tunnelRemoteAddress 同为 10.0.0.1 被系统自动
///   排除，DNS 全黑洞（1.0.4 修）。
/// - Fake-IP 网段同理加 includedRoute，防止与局域网排除段重叠时
///   假 IP 流量绕过隧道。
/// - 扩展进程自身的上游连接（DNS 转发、DoH、UDP 中继）天然绕过
///   自身隧道，不会回环。
/// - IPv6：默认不设置 NEIPv6Settings，原生 IPv6 绕过隧道（已知
///   泄漏面），但不弄坏直连 v6。配置 [General] ipv6 = true 时
///   启用 v6 默认路由防泄漏：v6 UDP/DNS 经 UDPRelay 中继；v6 TCP
///   在 tun2socks 内核启用时经内核转发，未启用时进入 TUN 后被丢弃、
///   应用通常回退 IPv4，纯 v6 目标不可达——防泄漏与可用性的取舍，
///   默认关。
///   Fake-IP 模式下 AAAA 返回空应答，也能减少应用走 v6 的机会。
final class PacketTunnelProvider: NEPacketTunnelProvider {

    static let localProxyPort: UInt16 = 6152

    /// CIDR 列表 -> NEIPv4Route（tun-included/
    /// excluded-routes；解析归一化见
    /// Core/TunnelRoutes.swift，可单测）。
    static func parseRoutes(_ raw: String?) -> [NEIPv4Route] {
        IPv4RouteSpec.parseList(raw).map {
            NEIPv4Route(destinationAddress: $0.networkString,
                        subnetMask: $0.maskString)
        }
    }

    /// 路由是否覆盖某地址（防用户 excluded 路由
    /// 把虚拟 DNS 排除出 TUN 造成 DNS 黑洞）。
    static func route(_ route: NEIPv4Route,
                      covers address: String) -> Bool {
        guard let network = RuleEngine.ipv4(
                route.destinationAddress),
              let mask = RuleEngine.ipv4(
                route.destinationSubnetMask),
              let target = RuleEngine.ipv4(address)
        else { return false }
        return target & mask == network & mask
    }
    private var proxyServer: LocalProxyServer?
    private var localAPIServer: LocalAPIServer?
    private var socks5Server: Socks5Server?
    /// [MTProto] 内置服务端（配置了才监听）。
    private var mtprotoServer: MTProtoServer?
    /// App↔Tunnel 跨进程 LocalAPI RPC 服务。
    private var localAPIRPCServer: LocalAPIRPCServer?
    /// TUN 包泵 + UDP 中继（stopTunnel 时停止并释放）。
    private var packetPump: PacketFlowPump?
    private var dnsService: DNSService?
    /// TCP TUN 转发桥接（Rust 内核编译启用且配置未关时创建）。
    private var tcpBridge: Tun2SocksBridge?
    /// 周期测速任务（stopTunnel 时取消）。
    private var latencyTask: Task<Void, Never>?
    /// 当前规则引擎（热重载时原地更新 profile，数据路径不中断）。
    private var engine: RuleEngine?
    /// 内存自检周期任务。
    private var memoryTask: Task<Void, Never>?
    /// 其它后台任务（脚本预取、LocalAPI 测速/求值）：
    /// stop/启动失败时统一取消，不留悬挂任务引用旧引擎。
    private var trackedTasks: [UUID: Task<Void, Never>] = [:]
    private let trackedTasksLock = NSLock()
    /// 热重载合并状态（见 requestReload）：上次实际
    /// 重载时刻 + 待执行的尾随重载。
    private let reloadLock = NSLock()
    private var lastReloadAt = Date.distantPast
    private var pendingReload: DispatchWorkItem?
    /// 配置应用串行链：热下发全量包、Darwin 热重载、
    /// LocalAPI reload 全部排队串行执行，防并发交错
    /// 把引擎更新成新旧混合快照（profile/selections
    /// 分步写入，交错即分叉）。旧包判定在链内做，
    /// 后到的旧 revision 被拒，不覆盖新包。
    private let configApplyLock = NSLock()
    private var configApplyChain: Task<Void, Never>?
    /// 隧道网络设置已成功提交（finish 前）：启动期
    /// 不接受热下发/热重载与 continueStart 并发抢
    /// 组件，App 连上后对账会重推，不丢变更。
    private var isEstablished = false
    /// 上次 ack 是否明示仍需重连（重复包 ack 沿用）。
    private var lastAckNeedsReconnect = false
    /// 启动期组件指纹基线（网络设置/SOCKS5 监听/
    /// LocalAPI 监听/只能重连生效项）：热下发时与
    /// 新配置比对，变了才重提网络设置/重启监听，
    /// 没变不扰动已建立连接。
    private struct StartOnlyFingerprints: Equatable {
        var network: Int
        var socks: Int
        var localAPI: Int
        var reconnectOnly: Int
    }
    private var appliedStartOnly: StartOnlyFingerprints?
    /// 启动完成状态（startStateLock 保护）：完成回调
    /// 只回一次且跨线程安全（旧版 finished 裸变量，
    /// 启动 Task 与网络设置回调并发时可能双回，
    /// 系统状态机错乱）；abandoned 表示本轮启动已
    /// 超时/失败/被 stop 取代，迟到的异步阶段
    /// 不得再拉起包泵/监听（旧版 stop 后迟到的
    /// 网络设置成功回调仍 pump.start()）。
    private let startStateLock = NSLock()
    private var startCompletionFired = false
    private var startAbandoned = false
    /// 启动代次：扩展进程被系统复用、stop 后立刻
    /// 重启时，上一轮的看门狗/迟到回调凭代次识别
    /// 自己已过期，不误杀/误拉起新一轮启动。
    private var startGeneration = 0

    /// 原子认领本代启动完成回调：首个调用者返回
    /// true；过期代次一律 false（其 completion 已由
    /// 当轮看门狗/stop 回传或随进程回收失效）。
    private func claimStartCompletion(generation: Int) -> Bool {
        startStateLock.lock()
        defer { startStateLock.unlock() }
        if generation != startGeneration { return false }
        if startCompletionFired { return false }
        startCompletionFired = true
        return true
    }

    private func isCurrentStart(generation: Int) -> Bool {
        startStateLock.lock()
        defer { startStateLock.unlock() }
        return generation == startGeneration && !startAbandoned
    }

    private func markStartAbandoned() {
        startStateLock.lock()
        startAbandoned = true
        startStateLock.unlock()
    }

    /// 把一次配置应用排进串行链（链尾任务保留引用，
    /// stop 时不取消已排队项，靠 isEstablished/
    /// engine 守卫在执行时跳过）。
    private func enqueueConfigApply(
        _ work: @escaping () async -> Void
    ) {
        configApplyLock.lock()
        let previous = configApplyChain
        configApplyChain = Task {
            await previous?.value
            await work()
        }
        configApplyLock.unlock()
    }

    /// 启动期组件指纹：只取影响网络设置/监听/
    /// 安装期选项的 general 键与 DEVICE 路由/Ponte
    /// 段，其余配置变更走引擎热应用不扰动网络层。
    private static func startOnlyFingerprints(
        profile: Profile
    ) -> StartOnlyFingerprints {
        func fingerprint(_ keys: [String],
                         extra: [String] = []) -> Int {
            var hasher = Hasher()
            for key in keys {
                hasher.combine(key)
                hasher.combine(profile.general[key] ?? "")
            }
            for value in extra { hasher.combine(value) }
            return hasher.finalize()
        }
        let deviceRoutes = profile.rules
            .filter {
                $0.type == "IP-CIDR"
                    && Ponte.isDevicePolicy($0.policy)
            }
            .map(\.value).sorted()
        let ponte = profile.serverSections["ponte"] ?? [:]
        let ponteExtra = ponte.keys.sorted().map {
            "\($0)=\(ponte[$0] ?? "")"
        } + deviceRoutes
        return StartOnlyFingerprints(
            network: fingerprint([
                "tun-included-routes", "tun-excluded-routes",
                "ipv6", "ipv6-vif", "skip-proxy",
                "exclude-simple-hostnames",
                "compatibility-mode", "fake-ip",
                "fake-ip-range",
            ], extra: ponteExtra),
            socks: fingerprint([
                "allow-wifi-access", "allow-hotspot-access",
                "wifi-access-socks5-port",
            ]),
            localAPI: fingerprint([
                "http-api", "external-controller-access",
                "http-api-tls",
            ]),
            reconnectOnly: fingerprint([
                "tun2socks", "include-all-networks",
                "include-local-networks", "include-apns",
                "include-cellular-services",
                "include-device-communication",
                "auto-suspend",
            ]))
    }

    @discardableResult
    private func track(_ task: Task<Void, Never>)
        -> Task<Void, Never> {
        let id = UUID()
        trackedTasksLock.lock()
        trackedTasks[id] = task
        trackedTasksLock.unlock()
        Task { [weak self] in
            await task.value
            guard let self else { return }
            self.trackedTasksLock.lock()
            self.trackedTasks.removeValue(forKey: id)
            self.trackedTasksLock.unlock()
        }
        return task
    }

    private func cancelTrackedTasks() {
        trackedTasksLock.lock()
        let all = Array(trackedTasks.values)
        trackedTasks.removeAll()
        trackedTasksLock.unlock()
        all.forEach { $0.cancel() }
    }

    override func startTunnel(options: [String: NSObject]? = nil,
                              completionHandler: @escaping (Error?) -> Void) {
        startStateLock.lock()
        startCompletionFired = false
        startAbandoned = false
        startGeneration += 1
        let generation = startGeneration
        startStateLock.unlock()
        // completion 只回一次：多路径（本地代理启动失败/
        // 网络设置回调/启动看门狗）重复调用会让系统
        // 状态机错乱，认领走锁防跨线程双回。
        let finish: (Error?) -> Void = { [weak self] error in
            if let self,
               !self.claimStartCompletion(generation: generation) {
                return
            }
            if let error {
                OrbitLog.error(.system,
                    "隧道启动失败回传系统："
                    + error.localizedDescription)
            }
            OrbitLog.flush()
            completionHandler(error)
        }
        // 第一行先落盘：扩展若在引擎加载期被 jetsam
        // 杀/崩溃，日志里至少有「进程起来过」这条，
        // 能区分「扩展根本没被拉起（签名/provider
        // 问题）」与「起来后死掉（内存/配置问题）」。
        // 旧实现第一条日志在 makeEngine 之后，死在
        // 加载期时日志一片空白，用户无从反馈。
        OrbitLog.feedback(.system,
            "隧道扩展进程已启动，开始自检"
            + String(format: "（内存 %.1fMB）",
                     MemoryGuard.footprintMB()))
        OrbitLog.flush()
        // 启动自检与无 App Group 兜底：主 App 保存
        // VPN 配置时把启动包写入 providerConfiguration
        // （系统通道），先装为覆盖层。容器可用时仍
        // 走共享存储原路径（启动包只作共享配置为空
        // 时的备份）；容器不可用时靠启动包连接，
        // 日志明示兜底模式与受限项；两者都无才回
        // error 给系统，App 侧看门狗把原因显示到
        // 首页横幅。
        let bootstrap = TunnelBootstrapPayload
            .fromProviderConfiguration(
                (protocolConfiguration
                    as? NETunnelProviderProtocol)?
                    .providerConfiguration)
        SharedConfig.installBootstrapOverride(bootstrap)
        let containerAvailable =
            SharedConfig.isContainerAvailable
        if !containerAvailable {
            if let bootstrap {
                OrbitLog.feedback(.system,
                    "无 App Group 兜底模式：共享容器不可用"
                    + "（\(SharedConfig.appGroup)），使用 "
                    + "providerConfiguration 启动包连接"
                    + "（配置 \(bootstrap.profileText.utf8.count) "
                    + "字节，策略组选择 "
                    + "\(bootstrap.selections.count) 项，"
                    + "revision \(bootstrap.revision ?? 0)，"
                    + "快照保存于 "
                    + "\(Int(bootstrap.savedAt))）；"
                    + SharedConfig.fallbackLimitations)
            } else {
                finish(NSError(domain: "OrbitTunnel", code: 1,
                    userInfo: [NSLocalizedDescriptionKey:
                        "App Group 共享容器不可用"
                        + "（\(SharedConfig.appGroup)），且 "
                        + "providerConfiguration 里没有兜底"
                        + "启动包：请打开 Orbit 点一次连接，"
                        + "由主 App 重新保存 VPN 配置后重试"]))
                return
            }
        }
        let profileText = SharedConfig.effectiveProfileText()
        guard !profileText.trimmingCharacters(
            in: .whitespacesAndNewlines).isEmpty else {
            finish(NSError(domain: "OrbitTunnel", code: 2,
                userInfo: [NSLocalizedDescriptionKey:
                    containerAvailable
                        ? "配置为空，隧道无内容可运行"
                        : "无 App Group 兜底启动包里的配置"
                            + "为空：请打开 Orbit 添加配置后"
                            + "重新点连接"]))
            return
        }
        if containerAvailable, bootstrap != nil,
           SharedConfig.loadProfileText() == nil,
           SharedConfig.loadProfileLibrary()?.active == nil {
            OrbitLog.feedback(.system,
                "共享配置为空，使用 providerConfiguration "
                + "启动包备份连接")
        }
        let check: SurgeParser.Result
        do {
            check = SurgeParser.parse(profileText)
            let errors = check.issues
                .filter { $0.level == .error }
            OrbitLog.feedback(.system,
                "隧道自检：配置 \(profileText.utf8.count) 字节，"
                + "\(check.profile.proxies.count) 节点 "
                + "\(check.profile.groups.count) 组 "
                + "\(check.profile.rules.count) 规则，"
                + "校验错误 \(errors.count) 条，"
                + "tun2socks 编译="
                + "\(Tun2SocksBridge.isCompiledIn ? "是" : "否")")
            for issue in errors.prefix(5) {
                OrbitLog.error(.profile,
                    "配置校验错误 第\(issue.line)行："
                    + issue.message)
            }
            // 只报打包预期内资源的缺失：geoIPCity
            // 未打包是预期状态，不误报（见 BundledData）。
            let missing = BundledData.missingExpectedResources()
            if !missing.isEmpty {
                OrbitLog.warn(.system,
                    "内置数据缺失："
                    + missing.map(\.fileName)
                        .joined(separator: ", "))
            }
        }
        OrbitLog.flush()
        // 连接前完整性校验点（签名/白名单/调试器/注入/越狱）：
        // 只记录与提示，永不拦截连接，避免误伤自签导致断网；
        // 白名单不匹配时限制的是 App 内导入类敏感功能。
        _ = IntegrityGuard.checkpoint(.tunnelStart)
        // 复用自检的解析结果，不再整份重读+重解析
        // （启动瞬时峰值减半，见 SharedConfig.makeEngine）。
        let engine = SharedConfig.makeEngine(parsed: check)
        self.engine = engine
        // 节点域名预解析预热（绕 Fake-IP）：首连接
        // 不等解析、UDP 会话同步建连可命中缓存 IP。
        Upstream.prewarmHosts(
            engine.profile.proxies.compactMap(\.host))
        registerInboundRuleHandler(engine: engine)
        // SSID/网络类型监测：subnet 组、[SSID Setting]、
        // $network 共用；取不到 SSID 时优雅降级不阻塞启动。
        NetworkInfoProvider.shared.startMonitoring()
        observeProfileChanges()
        OrbitLog.info(.system, "隧道启动：\(engine.profile.proxies.count) 节点 "
            + "\(engine.profile.groups.count) 组 "
            + "\(engine.profile.rules.count) 规则")
        MemoryGuard.logFootprint(context: "隧道启动")
        startMemoryMonitor()
        // 载入上次测速结果，url-test / fallback 启动即可选优，不必等首轮测速。
        engine.latencies = LatencyTester.loadLatencies()
        let server = LocalProxyServer(engine: engine)
        // 脚本引擎：MITM 解密路径经适配层调用；远程脚本后台预取到缓存，
        // 热路径只读缓存。无脚本配置时不创建，零开销。
        // wake-system cron：排静默唤醒通知（见 Core
        // CronSchedule 平台标注；App 补跑到期脚本）。
        WakeSystemScheduler.schedule(profile: engine.profile)
        if !engine.profile.scripts.isEmpty {
            let adapter = ScriptHookAdapter(
                profile: engine.profile, ruleEngine: engine)
            server.scriptHook = adapter
            track(Task {
                _ = await adapter.engine.prefetchScripts()
            })
        }
        // 先登记再启动：启动抛错时统一清理能停到它。
        proxyServer = server
        // 本地代理（主数据路径）监听 ready 门控是
        // 异步的：剩余启动在 Task 里继续，门控失败
        // finish(error) 回传系统，不假装已连接。
        // SOCKS5/Wi-Fi 是辅助监听，失败只降级记日志，
        // 不拖死隧道（见 continueStart）。
        // 启动看门狗（异步阶段 25 秒）：本地代理门控/
        // 网络设置回调任一永不返回时，旧版 completion
        // 永不回、系统侧连接恒 connecting 只能等系统
        // 杀扩展。超时先标记 abandoned 并清理，再回
        // error，App 侧看门狗横幅能报明确原因；迟到
        // 的成功回调见 abandoned 只清理不拉起包泵。
        DispatchQueue.global(qos: .utility).asyncAfter(
            deadline: .now() + 25) { [weak self] in
            guard let self else { return }
            self.startStateLock.lock()
            let fired = self.startCompletionFired
                || generation != self.startGeneration
            self.startStateLock.unlock()
            guard !fired else { return }
            OrbitLog.error(.system,
                "隧道启动超时（25 秒未完成异步阶段），"
                + "清理后回传失败")
            self.markStartAbandoned()
            self.cleanupAfterStartFailure()
            finish(NSError(domain: "OrbitTunnel", code: 7,
                userInfo: [NSLocalizedDescriptionKey:
                    "隧道启动超时：本地代理或网络设置"
                    + "25 秒未就绪，请导出日志反馈"]))
        }
        Task { [weak self] in
            guard let self else {
                finish(NSError(domain: "OrbitTunnel", code: 3,
                    userInfo: [NSLocalizedDescriptionKey:
                        "隧道启动中扩展已被系统回收"]))
                return
            }
            await self.continueStart(
                engine: engine, server: server,
                generation: generation, finish: finish)
        }
    }

    /// 启动后半程：主监听门控（本地代理未 ready
    /// 即清理 + finish(error)，系统代理指向它，
    /// 死端口等于全网不通）→ 网络设置 → finish。
    /// SOCKS5/Wi-Fi 为辅助监听：失败只降级记日志
    /// 并停掉该监听，隧道照常建立——辅助端口被占
    /// 不该让主流量陪葬，日志里能定位即可。
    private func continueStart(
        engine: RuleEngine, server: LocalProxyServer,
        generation: Int,
        finish: @escaping (Error?) -> Void) async {
        do {
            try await server.start(port: Self.localProxyPort)
        } catch {
            if !isCurrentStart(generation: generation) { return }
            // 启动失败统一清理已启动组件/任务/监听，
            // 不留半启动状态（内存监控、通知观察等）。
            cleanupAfterStartFailure()
            finish(error); return
        }
        // 启动已被超时/stop 取代：不再新建组件，
        // 清理与失败回传已由看门狗/stop 完成。
        guard isCurrentStart(generation: generation) else {
            server.stop()
            return
        }
        let socks5 = Socks5Server(engine: engine)
        socks5Server = socks5
        do {
            try await socks5.startIfEnabled()
        } catch {
            // 辅助监听降级：停掉 SOCKS5 并明示，
            // 主代理/TUN/DNS 不受影响，继续启动。
            OrbitLog.error(.system,
                "SOCKS5 辅助监听启动失败，已降级关闭"
                + "（隧道与主代理不受影响）：\(error)")
            socks5.stop()
            socks5Server = nil
        }
        // DNS 服务 + UDP 中继 + 包泵：先建好并持有，网络设置生效后
        // 再启动包泵读包（见下方回调），失败则一并清理。
        let dnsService = DNSService(engine: engine)
        let relay = UDPRelay(engine: engine, dnsService: dnsService)
        // TCP TUN 转发：内核编译启用（TUN2SOCKS_ENABLED）且配置
        // [General] tun2socks 未设为 false 时创建桥接；否则为 nil，
        // TCP 维持系统代理 + TUN 丢弃的原行为。
        let tun2socksDisabled = ["false", "0", "no"].contains(
            (engine.profile.general["tun2socks"] ?? "")
                .trimmingCharacters(in: .whitespaces).lowercased())
        let bridge = (Tun2SocksBridge.isCompiledIn && !tun2socksDisabled)
            ? Tun2SocksBridge(engine: engine, dnsService: dnsService)
            : nil
        if Tun2SocksBridge.isCompiledIn {
            OrbitLog.info(.system,
                "tun2socks 内核已编译进构建，"
                + (bridge != nil ? "TCP TUN 转发启用" : "配置已关闭 TCP TUN 转发"))
        }
        let pump = PacketFlowPump(flow: packetFlow, relay: relay,
                                  tcpBridge: bridge)
        self.dnsService = dnsService
        self.tcpBridge = bridge
        packetPump = pump

        let settings = makeNetworkSettings(
            engine: engine, dnsService: dnsService,
            hasTCPbridge: bridge != nil)
        OrbitLog.flush()
        setTunnelNetworkSettings(settings) { [weak self] error in
            if self?.isCurrentStart(generation: generation) != true {
                // 超时/stop 后迟到的回调：只清理，
                // 不拉起包泵/辅助服务、不再回 completion
                // （看门狗已回失败，认领锁也会挡住双回）。
                OrbitLog.warn(.system,
                    "隧道启动已被取代，迟到的网络设置"
                    + "回调只清理不建立")
                self?.cleanupAfterStartFailure()
                return
            }
            if let error {
                OrbitLog.error(.system, "设置隧道网络失败：\(error)")
                self?.cleanupAfterStartFailure()
            } else {
                OrbitLog.feedback(.system,
                    "隧道已启动，本地代理 127.0.0.1:\(Self.localProxyPort)")
                MemoryGuard.logFootprint(context: "隧道连接后")
                // 启动期组件指纹基线 + 建立标记：此后
                // 热下发/热重载才进串行链应用。
                self?.appliedStartOnly =
                    Self.startOnlyFingerprints(
                        profile: engine.profile)
                self?.lastAckNeedsReconnect = false
                pump.start()
                // 辅助服务（MTProto/HTTP API/RPC/
                // MITM CA）等网络设置成功后再起：它们不
                // 决定隧道能否建立，放在 completion 前
                // 只会抬高启动内存峰值与超时风险，失败
                // 也曾被吞在启动路径里无从定位。
                self?.startAuxiliaryServers(
                    engine: engine, server: server)
                self?.startLatencyLoop(engine: engine)
                // 真实 DNS 自检（异步不挡建立）：日志
                // 区分 DNS 黑洞与节点不通。
                if let dnsService = self?.dnsService {
                    self?.track(Task {
                        await dnsService.startupSelfCheck()
                    })
                }
                // 引擎已建好，启动包配置文本释放
                // （与解析后 Profile 双份驻留）。
                SharedConfig.releaseBootstrapProfileText()
                // 辅助服务都起完才接受热下发，防与
                // aux 启动抢 SOCKS5/LocalAPI 监听。
                self?.isEstablished = true
            }
            finish(error)
        }
    }

    /// 构建隧道网络设置（启动与热下发共用同一份
    /// 构建逻辑）：路由/IPv6/DNS/系统代理按当前
    /// 引擎 profile 生成。热下发时启动期指纹变了
    /// 就重新 setTunnelNetworkSettings 热提交，
    /// 不必断开重连（失败才明示需重连）。
    private func makeNetworkSettings(
        engine: RuleEngine, dnsService: DNSService,
        hasTCPbridge: Bool
    ) -> NEPacketTunnelNetworkSettings {
        let settings = NEPacketTunnelNetworkSettings(
            tunnelRemoteAddress: DNSService.tunnelRemoteAddress)
        settings.mtu = 1500

        // 虚拟 IPv4 + 默认路由（占位网段，避免与常见局域网冲突请按需改）。
        let ipv4 = NEIPv4Settings(
            addresses: [DNSService.tunnelInterfaceAddress],
            subnetMasks: ["255.255.255.0"])
        var includedRoutes = [NEIPv4Route.default()]
        if dnsService.shouldUseVirtualDNSAddress {
            // 虚拟 DNS 的 /32 主机路由：压过下方 10.0.0.0/8 排除段，
            // 保证发往虚拟 DNS:53 的查询进入 TUN 被拦截。
            includedRoutes.append(NEIPv4Route(
                destinationAddress: DNSService.virtualDNSAddress,
                subnetMask: "255.255.255.255"))
        }
        if let pool = dnsService.fakeIPPool {
            // 假 IP 网段必须进 TUN 才能凭映射还原域名分流。
            includedRoutes.append(NEIPv4Route(
                destinationAddress: pool.networkString,
                subnetMask: pool.subnetMaskString))
        }
        if let pool = dnsService.ponteFakeIPPool {
            // Ponte <name>.sgponte 假 IP 段同理进 TUN。
            includedRoutes.append(NEIPv4Route(
                destinationAddress: pool.networkString,
                subnetMask: pool.subnetMaskString))
        }
        // Ponte DEVICE: 规则的 IP-CIDR 网段（对端局域网）
        // 显式纳入 TUN：私网段默认在下方 excludedRoutes
        // 直连本机局域网，不纳入则 DEVICE: 规则永不命中
        // 数据路径。更长前缀的 included 路由压过 excluded
        // 的 /16、/8 段；其余私网仍直连不受影响。
        for rule in engine.profile.rules
        where rule.type == "IP-CIDR"
            && Ponte.isDevicePolicy(rule.policy) {
            includedRoutes += Self.parseRoutes(rule.value)
        }
        // [General] tun-included-routes：额外纳入 TUN 的网段。
        for route in Self.parseRoutes(
            engine.profile.general["tun-included-routes"]) {
            includedRoutes.append(route)
        }
        ipv4.includedRoutes = includedRoutes
        // 本地代理与局域网直连，避免回环。链路本地
        // 169.254/16、CGNAT 100.64/10（Tailscale 等
        // 100.x 直连不进 TUN）、组播 224/4、广播
        // 255.255.255.255 同样不进 TUN：这些流量进
        // TUN 只会被丢弃/误分流，还弄坏局域网发现
        // 与组播应用。
        var excludedRoutes = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
            NEIPv4Route(destinationAddress: "169.254.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "100.64.0.0", subnetMask: "255.192.0.0"),
            NEIPv4Route(destinationAddress: "224.0.0.0", subnetMask: "240.0.0.0"),
            NEIPv4Route(destinationAddress: "255.255.255.255", subnetMask: "255.255.255.255"),
        ]
        // [General] tun-excluded-routes：绕过 TUN 的网段。
        // 防排除虚拟 DNS/隧道接口地址：用户写
        // 198.20.0.0/24、198.0.0.0/8 甚至 0.0.0.0/0
        // 时虚拟 DNS 被排除出 TUN，DNS 全黑洞且
        // 日志看不出原因；覆盖保护地址的用户路由
        // 整条丢弃并明示（其余排除项不受影响）。
        let protectedAddresses = [
            DNSService.virtualDNSAddress,
            DNSService.tunnelInterfaceAddress,
        ]
        for route in Self.parseRoutes(
            engine.profile.general["tun-excluded-routes"]) {
            if let hit = protectedAddresses.first(where: {
                Self.route(route, covers: $0)
            }) {
                OrbitLog.warn(.system,
                    "tun-excluded-routes 的 "
                    + "\(route.destinationAddress)/"
                    + "\(route.destinationSubnetMask) 覆盖"
                    + "保护地址 \(hit)（虚拟 DNS/隧道接口），"
                    + "已忽略该条以防 DNS 黑洞")
                continue
            }
            excludedRoutes.append(route)
        }
        // 默认段与用户段归一后可能重复，去重保序。
        var seenRoutes: Set<String> = []
        ipv4.excludedRoutes = excludedRoutes.filter {
            seenRoutes.insert(
                "\($0.destinationAddress)/"
                + "\($0.destinationSubnetMask)").inserted
        }
        settings.ipv4Settings = ipv4

        // IPv6 防泄漏（可选，[General] ipv6 = true）：v6 默认路由进
        // TUN，UDP/DNS 中继；TCP 经 tun2socks 内核转发（启用时）或
        // 丢弃（未启用时，取舍见类注释）。默认不启用。
        // ipv6-vif：disabled/auto/always（旧 off）；always 或
        // ipv6=true 时启用 v6 VIF，disabled 强制关闭。
        let ipv6VIF = (engine.profile.general["ipv6-vif"] ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let ipv6Enabled = ipv6VIF == "always"
            || (ipv6VIF != "disabled" && ipv6VIF != "off"
                && ["true", "1", "yes"].contains(
                    (engine.profile.general["ipv6"] ?? "")
                        .trimmingCharacters(in: .whitespaces)
                        .lowercased()))
        if ipv6Enabled {
            let ipv6 = NEIPv6Settings(addresses: ["fd00::2"],
                                      networkPrefixLengths: [64])
            ipv6.includedRoutes = [NEIPv6Route.default()]
            ipv6.excludedRoutes = [
                // 链路本地与 ULA 直连，避免弄坏局域网 v6。
                NEIPv6Route(destinationAddress: "fe80::",
                            networkPrefixLength: 10),
                NEIPv6Route(destinationAddress: "fc00::",
                            networkPrefixLength: 7),
            ]
            settings.ipv6Settings = ipv6
            OrbitLog.info(.system,
                "IPv6 防泄漏已启用（v6 TCP "
                + (hasTCPbridge ? "经 tun2socks 内核转发" : "将被丢弃，应用回退 IPv4")
                + "）")
        }

        // DNS 恒指向虚拟 DNS 地址由 DNSService
        // 处理（上游按配置，缺省 8.8.8.8/223.5.5.5
        // 公共上游）：旧版未配 DNS 键时填 8.8.8.8，
        // 靠默认路由把查询包送进 TUN 拦截，用户
        // tun-excluded-routes 覆盖 8.8.8.8 时查询
        // 绕过隧道泄漏/黑洞且日志无从定位；虚拟
        // 地址有 /32 includedRoute + 保护地址守卫。
        let dnsServers = [DNSService.virtualDNSAddress]
        let dns = NEDNSSettings(servers: dnsServers)
        dns.matchDomains = [""]   // 匹配所有域名
        settings.dnsSettings = dns
        // DoH 只记主机，不记完整 URL（防 query/凭据进日志）。
        OrbitLog.info(.dns,
            "DNS 设置：NEDNSSettings=\(dnsServers)，"
            + "上游=\(dnsService.config.servers.map { "\($0.host):\($0.port)" })，"
            + "DoH=\(dnsService.config.dohURL?.host ?? "无")，"
            + "Fake-IP=\(dnsService.fakeIPPool != nil ? dnsService.config.fakeIPRange : "关")")

        // 系统 HTTP/HTTPS 代理 → 扩展内本地代理（TCP 的主数据路径）。
        let proxy = NEProxySettings()
        proxy.httpEnabled = true
        proxy.httpServer = NEProxyServer(address: "127.0.0.1", port: Int(Self.localProxyPort))
        proxy.httpsEnabled = true
        proxy.httpsServer = NEProxyServer(address: "127.0.0.1", port: Int(Self.localProxyPort))
        // exclude-simple-hostnames（手册默认 true）。
        proxy.excludeSimpleHostnames =
            (engine.profile.general["exclude-simple-hostnames"] ?? "true")
                .trimmingCharacters(in: .whitespaces).lowercased()
                != "false"
        proxy.matchDomains = [""]
        // [General] skip-proxy：系统代理例外列表（域名/IP/CIDR 原样传）。
        if let skip = engine.profile.general["skip-proxy"] {
            let exceptions = skip.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            if !exceptions.isEmpty {
                proxy.exceptionList = exceptions
                OrbitLog.info(.profile, "skip-proxy 例外 \(exceptions.count) 项")
            }
        }
        settings.proxySettings = proxy
        // compatibility-mode（iOS 0-5）：2 = 仅 VIF 不设系统
        // 代理；其余模式在 iOS 公开 API 下与默认等价，记录日志。
        if let mode = engine.profile.general["compatibility-mode"]?
            .trimmingCharacters(in: .whitespaces), !mode.isEmpty {
            if mode == "2" {
                settings.proxySettings = nil
                OrbitLog.info(.system,
                    "compatibility-mode=2：仅 VIF，不设置系统代理")
            } else if mode != "0" {
                OrbitLog.warn(.system,
                    "compatibility-mode=\(mode)："
                    + "iOS 公开 API 下按默认模式运行")
            }
        }
        if (engine.profile.general["hide-vpn-icon"] ?? "")
            .lowercased() == "true" {
            OrbitLog.warn(.system,
                "hide-vpn-icon：iOS 无公开 API 隐藏 VPN 图标，已忽略")
        }

        OrbitLog.feedback(.system,
            "提交隧道网络设置：includedRoutes="
            + "\(ipv4.includedRoutes?.count ?? 0) "
            + "excludedRoutes=\(ipv4.excludedRoutes?.count ?? 0) "
            + "DNS=\(dnsServers) MTU=1500 "
            + "系统代理=\(settings.proxySettings != nil ? "127.0.0.1:\(Self.localProxyPort)" : "关")")
        return settings
    }

    /// 辅助服务启动（隧道已建立后调用）：任一失败
    /// 只记日志，不影响已建立的隧道。
    private func startAuxiliaryServers(
        engine: RuleEngine, server: LocalProxyServer) {
        server.prepareMITMCAIfNeeded()
        // [MTProto] 内置服务端：本机 Telegram 客户端连入，
        // 经规则决策转发到 DC（PROTOCOL,MTProto 可命中）。
        let mtproto = MTProtoServer(engine: engine)
        mtproto.startIfConfigured()
        mtprotoServer = mtproto
        startLocalAPIServer(engine: engine)
        startLocalAPIRPC(engine: engine)
    }

    /// 启动失败统一清理：停全部已启动组件与后台任务、
    /// 注销通知观察、清 LocalAPI 上下文。stopTunnel
    /// 有自己的完整收尾（含临时规则清理），不共用此路。
    private func cleanupAfterStartFailure() {
        markStartAbandoned()
        isEstablished = false
        cancelPendingReload()
        cancelTrackedTasks()
        memoryTask?.cancel(); memoryTask = nil
        latencyTask?.cancel(); latencyTask = nil
        packetPump?.stop(); packetPump = nil
        tcpBridge = nil
        dnsService?.invalidate(); dnsService = nil
        proxyServer?.stop(); proxyServer = nil
        localAPIServer?.stop(); localAPIServer = nil
        socks5Server?.stop(); socks5Server = nil
        mtprotoServer?.stop(); mtprotoServer = nil
        localAPIRPCServer?.stop(); localAPIRPCServer = nil
        LocalAPI.registerTunnelContext(LocalAPI.Context(),
                                       engine: nil)
        // 异步合并的日志/流量/命中计数同步落盘，
        // 正常停止不丢（强杀至多丢最近一小批）。
        TrafficStore.flush()
        engine?.flushRuleHitCounts()
        engine?.flushLoadBalanceSticky()
        OrbitLog.flush()
        engine = nil
        // 预算名额兜底清零：个别入口连接回调未达
        // 时 token 泄漏，重启后新连接被误拒。
        MemoryBudget.releaseAllBudgetTokens()
        Upstream.registerInboundRuleHandler(nil)
        NetworkInfoProvider.shared.stopMonitoring()
        CFNotificationCenterRemoveEveryObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque())
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        markStartAbandoned()
        isEstablished = false
        cancelPendingReload()
        OrbitLog.info(.system, "隧道停止：reason=\(reason.rawValue)")
        MemoryGuard.logFootprint(context: "隧道停止")
        cancelTrackedTasks()
        memoryTask?.cancel()
        memoryTask = nil
        latencyTask?.cancel()
        latencyTask = nil
        // 先停包泵（停止读包、拆除 UDP 会话与 tun2socks 内核），
        // 再停本地代理。
        packetPump?.stop()
        packetPump = nil
        tcpBridge = nil
        dnsService?.invalidate()
        dnsService = nil
        proxyServer?.stop()
        proxyServer = nil
        localAPIServer?.stop()
        localAPIServer = nil
        socks5Server?.stop()
        socks5Server = nil
        mtprotoServer?.stop()
        mtprotoServer = nil
        localAPIRPCServer?.stop()
        localAPIRPCServer = nil
        LocalAPI.registerTunnelContext(LocalAPI.Context(),
                                       engine: nil)
        // 断开清除 clearOnDisconnect 临时规则：共享存储落盘
        // （下次启动不再载入）+ 运行中引擎同步移除（防热重载
        // 前残留生效）；未标记的临时规则保留至到期。
        let clearedStored = TemporaryRuleStore
            .clearOnDisconnectRules()
        let clearedEngine = engine?
            .clearTemporaryRulesOnDisconnect() ?? 0
        if clearedStored > 0 || clearedEngine > 0 {
            OrbitLog.info(.rule,
                "断开清除临时规则：存储 \(clearedStored) 条，"
                + "引擎 \(clearedEngine) 条")
        }
        // 节流中的命中计数/粘性表同步落盘（此前只有
        // 启动失败清理路径 flush，正常停止会丢最近一批）。
        engine?.flushRuleHitCounts()
        engine?.flushLoadBalanceSticky()
        // UDP 流结束/DNS explain 记录在停包泵时
        // 入待写批，同步落盘不丢（与启动失败
        // 清理路径同口径）。
        TrafficStore.flush()
        OrbitLog.flush()
        engine = nil
        MemoryBudget.releaseAllBudgetTokens()
        NetworkInfoProvider.shared.stopMonitoring()
        CFNotificationCenterRemoveEveryObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque())
        completionHandler()
    }

    // MARK: - url-test / fallback 周期测速

    /// 启动周期测速：按各自动组 interval（默认 600s，最小 60s）到期测速，
    /// 结果写回 engine.latencies 并同步共享存储（App 界面读取展示）。
    /// 任务只捕获 engine、不强引用 self，stopTunnel 时取消，避免扩展泄漏。
    private func startLatencyLoop(engine: RuleEngine) {
        latencyTask?.cancel()
        let groups = engine.profile.groups.filter {
            [.urlTest, .fallback, .loadBalance, .smart].contains($0.kind)
        }
        guard !groups.isEmpty else { return }
        latencyTask = Task {
            await Self.latencyLoop(engine: engine, groups: groups)
        }
    }

    /// 测速主循环：每组独立到期时间；数据过期（或从未测过）的组启动即测，
    /// 否则等满一个 interval。逐组串行测（组内并发），控制扩展内存与连接数。
    private static func latencyLoop(engine: RuleEngine, groups: [ProxyGroup]) async {
        func interval(of group: ProxyGroup) -> TimeInterval {
            // 手册：Smart 组固定 5 分钟复测，interval 参数
            // 对 smart 无效。
            if group.kind == .smart { return 300 }
            return TimeInterval(max(60, group.interval ?? 600))
        }
        var nextDue: [String: Date] = [:]
        for group in groups {
            // 延迟表为空或已过期：立即测；否则按 interval 排期。
            let stale = engine.latencies.isEmpty || LatencyTester.isStale(maxAge: interval(of: group))
            nextDue[group.name] = stale ? Date() : Date().addingTimeInterval(interval(of: group))
        }
        while !Task.isCancelled {
            guard let earliest = nextDue.values.min() else { return }
            let wait = earliest.timeIntervalSinceNow
            if wait > 0 {
                do {
                    try await Task.sleep(nanoseconds: UInt64(wait * 1_000_000_000))
                } catch {
                    return  // 被取消（stopTunnel）
                }
            }
            for group in groups where (nextDue[group.name] ?? .distantPast) <= Date() {
                if Task.isCancelled { return }
                let nodes = LatencyTester.expandedNodes(of: group, profile: engine.profile)
                // 节点只展开一次、testedNames 只建一次
                // （此前 testGroup 内再展开，Set 亦建两遍）。
                let testedNames = Set(nodes.map(\.name))
                let results = await LatencyTester.testGroup(
                    group, profile: engine.profile, nodes: nodes)
                if Task.isCancelled { return }
                // 合并：成功更新、失败删除旧值（fallback 据此判定存活）。
                // RuleEngine 内部加锁，此处原子合并，不与转发线程互相覆盖。
                engine.mergeLatencies(results: results,
                                      testedNames: testedNames)
                LatencyTester.updateLatencies(results, testedNames: testedNames)
                OrbitLog.info(.node,
                    "测速 \(group.name)：\(results.count)/\(nodes.count) 可达")
                nextDue[group.name] = Date().addingTimeInterval(interval(of: group))
            }
        }
    }

    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)? = nil) {
        // 完整启动包热下发（改配置/切节点/切模式）：
        // 主 App 经此通道下发与启动包同口径的完整
        // 配置，串行链内按 revision 判定后热应用
        // 引擎/网络设置/监听，回 ack 主 App 才确认
        // 热生效并清需重连提示；旧包/冲突包被拒并
        // 在 ack 里明示，主 App 跳号重发自愈。
        if messageData.starts(with: Data(
            TunnelBootstrapPayload.hotMessagePrefix.utf8)) {
            guard let payload = TunnelBootstrapPayload
                    .parseHotMessage(messageData) else {
                let ack = TunnelConfigAck(
                    revision: 0,
                    appliedRevision: SharedConfig
                        .appliedBootstrapRevision,
                    status: "rejected",
                    needsReconnect: true,
                    message: "热下发包损坏或超限")
                OrbitLog.error(.profile,
                    "热下发完整启动包解析失败，已拒绝"
                    + "（保留当前配置继续运行）")
                completionHandler?(ack.encodedData())
                return
            }
            enqueueConfigApply { [weak self] in
                guard let self else {
                    completionHandler?(nil)
                    return
                }
                await self.applyHotBootstrap(
                    payload, completion: completionHandler)
            }
            return
        }
        // 运行中变更小包（旧通道兼容）：应用到启动
        // 包覆盖层与引擎；revision 过期拒绝不应用，
        // 回 nil 让旧版 App 提示重连。
        if let update = TunnelRuntimeUpdate.parse(
            messageData: messageData) {
            enqueueConfigApply { [weak self] in
                guard let self else {
                    completionHandler?(nil)
                    return
                }
                let result = SharedConfig
                    .applyRuntimeUpdate(update)
                guard result.accepted else {
                    OrbitLog.warn(.profile,
                        "运行中变更小包 revision "
                        + "\(update.revision ?? -1) 已过期"
                        + "（已应用 "
                        + "\(SharedConfig.appliedBootstrapRevision)），"
                        + "拒绝应用防旧选择覆盖新选择")
                    completionHandler?(nil)
                    return
                }
                let clean = result.update
                if let engine = self.engine {
                    engine.explicitSelectionGroups =
                        Set(clean.explicitSelections)
                    engine.selections = OutboundModeDecider
                        .repairedSelections(
                            profile: engine.profile,
                            selections: clean.selections,
                            explicitGroups: engine
                                .explicitSelectionGroups)
                    engine.outboundMode = clean.outboundMode
                    engine.globalPolicy = clean.globalPolicy
                }
                OrbitLog.feedback(.profile,
                    "运行中变更小包已热生效：策略组选择 "
                    + "\(clean.selections.count) 项，模式 "
                    + "\(clean.outboundMode)")
                completionHandler?(Data("ok".utf8))
            }
            return
        }
        // App 可发 "reload" 立即热重载配置（Darwin 通知的兜底通道）。
        // "logs" 回传内存日志环：无 App Group 时没有
        // 共享日志文件，主 App 靠此通道拿到隧道日志
        // 供日志页/导出（条目写入时已脱敏）。
        switch String(decoding: messageData, as: UTF8.self) {
        case "reload":
            // App 显式要求立即重载：取消待合并的尾随
            // 重载，排进串行链执行完再回 ok（与热
            // 下发不交错）。
            cancelPendingReload()
            enqueueConfigApply { [weak self] in
                self?.reloadProfileFromStore()
                completionHandler?(Data("ok".utf8))
            }
        case "logs":
            completionHandler?(
                OrbitLog.encodedMemoryEntries())
        case "traffic":
            // 无 App Group 时流量记录无共享文件，
            // 经此通道回拉（旧版无此通道，请求数恒 0）。
            completionHandler?(
                TrafficStore.encodedSnapshot())
        case "clear-traffic":
            // 兜底清空同步：主 App 清空请求记录时
            // 同步清隧道内存份，防下次回拉复活。
            TrafficStore.clear()
            completionHandler?(Data("ok".utf8))
        case "clear-logs":
            OrbitLog.clear()
            completionHandler?(Data("ok".utf8))
        case "dns":
            // 无 App Group 时 DNS 解析记录同样无
            // 共享存储，经此通道回拉（先排空待
            // 落盘缓冲，最新记录不漏）。
            dnsService?.flushResolutionRecordsNow()
            completionHandler?(
                DNSResolutionLog.encodedSnapshot())
        default:
            completionHandler?(nil)
        }
    }

    // MARK: - 内存自检与压力响应

    /// 内存预算监控（硬指标常态 ≤20MB / 峰值 ≤50MB）：
    /// 活跃/升档每 15 秒、空闲常态每 60 秒采样
    /// phys_footprint 分级（MemoryBudget），
    /// 升档即释放可再生占用；每分钟空闲回收过期缓存；
    /// 每 5 分钟或档位变化记一行自检日志（校准基线用）。
    /// 系统内存压力事件走同一释放路径（不等下个周期）。
    private func startMemoryMonitor() {
        MemoryGuard.observePressure { [weak self] event in
            OrbitLog.warn(.memory,
                "系统内存压力 \(event.contains(.critical) ? "critical" : "warning")，释放缓存")
            self?.releaseMemory(
                tier: event.contains(.critical)
                    ? .critical : .high)
            MemoryGuard.logFootprint(context: "内存压力释放后")
        }
        memoryTask?.cancel()
        memoryTask = Task { [weak self] in
            // 自适应采样：活跃/升档 15 秒，空闲常态
            // 60 秒（隧道空闲时少 3/4 定时器唤醒）。
            // prune/自检日志按实际流逝节流，节奏与
            // 此前固定 15 秒时一致（60 秒/300 秒）。
            var interval: TimeInterval = 15
            var sincePrune: TimeInterval = 0
            var sinceLog: TimeInterval = 0
            while !Task.isCancelled {
                try? await Task.sleep(
                    nanoseconds: UInt64(interval * 1_000_000_000))
                if Task.isCancelled { break }
                sincePrune += interval
                sinceLog += interval
                let sample = MemoryBudget.sample()
                if sample.escalated {
                    OrbitLog.warn(.memory,
                        "内存升至\(sample.tier.label)档 "
                        + String(format: "%.1fMB", sample.mb)
                        + "（常态目标 "
                        + "\(Int(MemoryBudget.steadyTargetMB))MB"
                        + "/硬上限 "
                        + "\(Int(MemoryBudget.hardLimitMB))MB），"
                        + "执行降载释放")
                    self?.releaseMemory(tier: sample.tier)
                }
                // 空闲回收：过期 DNS/预取表每分钟清，
                // 常态档也跑，防过期条目抬高水位。
                if sincePrune >= 60 {
                    sincePrune = 0
                    self?.dnsService?.pruneExpired()
                    // 无活跃连接时顺带释放可再生缓存
                    // （匹配/正则/脚本结果/订阅备忘/
                    // 流量记录缓存），空闲水位回落到
                    // 基线附近；下个连接按需重建，
                    // 语义不变。
                    if MemoryBudget.activeConnectionCount == 0 {
                        self?.releaseMemory(tier: .elevated)
                        TrafficStore.releaseMemory()
                    }
                }
                if sample.escalated || sinceLog >= 300 {
                    sinceLog = 0
                    MemoryGuard.logFootprint(
                        context: "周期自检 档位"
                            + sample.tier.label
                            + " 连接"
                            + "\(MemoryBudget.activeConnectionCount)"
                            + " 累计拒新"
                            + "\(MemoryBudget.totalRejectedCount)")
                }
                interval = MemoryGuard.monitorIntervalSeconds(
                    activeConnections:
                        MemoryBudget.activeConnectionCount,
                    tierIsSteady: sample.tier == .normal)
            }
        }
    }

    /// 按档位释放可再生占用（不碰存量连接与规则表）：
    /// elevated 清匹配/正则/域名缓存与订阅备忘；
    /// high 另停抓包环、清 DNS 全缓存、修剪日志环；
    /// critical 同 high 并清流量记录进程内缓存。
    /// 新连接准入与抓包开关由 MemoryBudget 档位
    /// 在各自入口即时判定，这里只做存量释放。
    private func releaseMemory(tier: MemoryBudget.Tier) {
        engine?.clearTransientCaches()
        RemoteResources.clearParsedCache()
        // 日志读取缓存（loadEntries 结果表）用后即清：
        // 诊断/LocalAPI 读过一次后整表常驻，空闲回收
        // 与升档释放都清，下次读按文件戳重解码。
        OrbitLog.releaseLoadCache()
        // 引擎未引用 GeoIP/ASN 库（配置无 GEOIP/IP-ASN
        // 规则，或热重载后已去掉）时卸载 store 里的
        // 旧 mmap：此前只在 applyCached 时加载、从不
        // 卸载，触页在进程余生常驻。脚本 $utils 与
        // LocalAPI 诊断在库卸载后返回 nil（与从未
        // 加载同语义），规则路径不受影响。
        if engine?.geoIP == nil {
            GeoIPStore.shared.unload()
        }
        if engine?.asnDatabase == nil {
            GeoIPStore.asnShared.unload()
        }
        if tier >= .high {
            dnsService?.flushCache()
            PacketTap.shared.releaseMemory()
            OrbitLog.trimMemory()
            // City 库仅 UI/诊断显式查询才加载，压力下
            // 先释放其 mmap 触页，下次查询按需重开。
            BundledData.releaseCityDatabase()
        }
        if tier >= .critical {
            TrafficStore.releaseMemory()
        }
    }

    // MARK: - 配置热重载

    /// 监听 App 的配置变更 Darwin 通知（编辑节点/规则/策略组、
    /// 切换策略选择、开关模块后发出）。
    private func observeProfileChanges() {
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, observer, _, _, _ in
                guard let observer else { return }
                let provider = Unmanaged<PacketTunnelProvider>
                    .fromOpaque(observer).takeUnretainedValue()
                provider.requestReload()
            },
            SharedConfig.profileChangedNotification as CFString,
            nil, .deliverImmediately)
        // 出站模式单独通知：只更新引擎模式（新连接立即按
        // 新模式判定，已建立连接不受影响），不整表重载。
        CFNotificationCenterAddObserver(
            CFNotificationCenterGetDarwinNotifyCenter(),
            Unmanaged.passUnretained(self).toOpaque(),
            { _, observer, _, _, _ in
                guard let observer else { return }
                let provider = Unmanaged<PacketTunnelProvider>
                    .fromOpaque(observer).takeUnretainedValue()
                // 兜底模式读不到主 App 的新模式（只有
                // 启动包快照）：主 App 切换走 provider
                // message 全量热下发（handleAppMessage），
                // 此 Darwin 通知只剩隧道内脚本（引擎已
                // 同步改）/快捷指令等来源，后者等主 App
                // 打开对账下发，不在此误读旧快照。
                if SharedConfig.isFallbackModeActive {
                    OrbitLog.warnOnce(
                        "fallback-outbound", .profile,
                        "无 App Group 兜底模式：出站模式"
                        + "变更等待主 App 全量热下发对齐"
                        + "（主 App 内切换已自动下发）")
                    return
                }
                let mode = SharedConfig.outboundMode()
                provider.engine?.outboundMode = mode
                OrbitLog.info(.profile,
                              "出站模式已切换为 \(mode)（热生效）")
            },
            SharedConfig.outboundModeChangedNotification as CFString,
            nil, .deliverImmediately)
    }

    /// LocalAPI 实时上下文：DNS flush/统计、配置重载、
    /// 测速触发、脚本求值，全部作用于运行中的隧道组件。
    private func makeLocalAPIContext(engine: RuleEngine)
        -> LocalAPI.Context {
        var context = LocalAPI.Context()
        context.dnsFlush = { [weak self] in
            self?.dnsService?.flushCache()
            OrbitLog.info(.dns, "DNS 缓存已刷新（LocalAPI）")
        }
        context.dnsStats = { [weak self] in
            guard let stats = self?.dnsService?.cacheStats() else {
                return [:]
            }
            return ["entries": stats.entries, "hits": stats.hits,
                    "misses": stats.misses,
                    "upstreamQueries": stats.upstreamQueries,
                    "prefetches": stats.prefetches,
                    "fakeIPAllocated": stats.fakeIPAllocated,
                    "fakeIPCapacity": stats.fakeIPCapacity]
        }
        context.dnsCacheEntries = { [weak self] limit in
            self?.dnsService?.cacheEntries(limit: limit)
                ?? []
        }
        context.reloadProfile = { [weak self] in
            self?.reloadProfile()
        }
        context.testPolicyGroup = { [weak self] groupName in
            guard let self, let engine = self.engine,
                  let group = engine.profile.group(named: groupName)
            else { return false }
            track(Task {
                let nodes = LatencyTester.expandedNodes(
                    of: group, profile: engine.profile)
                let results = await LatencyTester.testGroup(
                    group, profile: engine.profile, nodes: nodes)
                // 原子合并：旧版 engine.latencies.merge 是
                // 读整表-合并-写整表，与周期测速并发互覆，
                // 且 setter 对全表逐条重复记延迟样本。
                engine.mergeLatencies(
                    results: results,
                    testedNames: Set(nodes.map(\.name)))
            })
            return true
        }
        context.testPolicy = { [weak self] policyName in
            guard let self, let engine = self.engine,
                  let node = engine.profile.proxy(named: policyName)
            else { return false }
            track(Task {
                let results = await LatencyTester.testNodes([node])
                engine.mergeLatencies(
                    results: results,
                    testedNames: [node.name])
            })
            return true
        }
        context.evaluateScript = { [weak self] name, code, cronName in
            guard let self, let engine = self.engine else {
                return ["error": "隧道引擎不可用"]
            }
            let scriptEngine = ScriptEngine(profile: engine.profile)
            scriptEngine.ruleEngine = engine
            let semaphore = DispatchSemaphore(value: 0)
            // 结果盒加锁：超时后 Task 迟到写入与调用方
            // 读取并发，旧版裸 var 是数据竞争。
            let resultLock = NSLock()
            var result: [String: Any] = ["error": "脚本求值超时"]
            track(Task {
                let runResult: ScriptRunResult
                if let code {
                    runResult = await scriptEngine.evaluate(
                        code: code, name: name ?? "evaluate")
                } else if let target = cronName ?? name,
                          let rule = engine.profile.scripts.first(
                            where: { $0.name == target }) {
                    runResult = await scriptEngine.runStandalone(
                        rule: rule)
                } else {
                    runResult = ScriptRunResult(
                        scriptName: name ?? "",
                        error: "脚本不存在或未提供 script_text")
                }
                resultLock.lock()
                result = [
                    "script": runResult.scriptName,
                    "logs": runResult.logs,
                    "done": runResult.doneValue ?? NSNull(),
                    "error": runResult.error ?? NSNull(),
                    "timedOut": runResult.timedOut,
                ]
                resultLock.unlock()
                semaphore.signal()
            })
            _ = semaphore.wait(timeout: .now() + 15)
            resultLock.lock()
            defer { resultLock.unlock() }
            return result
        }
        context.refreshExternalResources = { [weak self] _, _ in
            guard let self, let engine = self.engine else {
                return false
            }
            // 强制刷新全部外部资源（key 仅作受理回执
            // 标识，下载串行限长见 RemoteResources）；
            // 完成后重新应用缓存到同一引擎。
            track(Task {
                let errors = await RemoteResources.refresh(
                    profile: engine.profile, engine: engine,
                    force: true)
                if errors.isEmpty {
                    OrbitLog.info(.profile,
                        "外部资源已更新（LocalAPI）")
                } else {
                    OrbitLog.warn(.profile,
                        "外部资源更新部分失败："
                        + errors.joined(separator: "；"))
                }
            })
            return true
        }
        return context
    }

    /// 本地 HTTP API 监听启动/重启（辅助服务与
    /// 热下发共用）：http-api 配置变更时热下发路径
    /// 停旧监听后调此重起，不必断开重连。
    private func startLocalAPIServer(engine: RuleEngine) {
        // 本地 HTTP API（[General] http-api = key@127.0.0.1:port）。
        // http-api-tls=true 时以 MITM CA 为 127.0.0.1 签发
        // 的叶子证书做 TLS 监听；identity 签发失败则不
        // 启动 API（不降级明文冒充 TLS）。
        if let api = LocalAPIServer.parse(
            engine.profile.general["http-api"]
                ?? engine.profile.general[
                    "external-controller-access"]) {
            var tlsIdentity: sec_identity_t?
            var tlsFailed = false
            if engine.profile.generalBool("http-api-tls") {
                let caStore = MITMCAStore()
                caStore.configure(profile: engine.profile,
                                  mitm: engine.profile.mitm)
                do {
                    tlsIdentity = try caStore.leafIdentity(
                        forHost: "127.0.0.1")
                } catch {
                    tlsFailed = true
                    OrbitLog.error(.system,
                        "http-api-tls 证书签发失败，本地 API "
                        + "未启动（不降级明文）：\(error)")
                }
            }
            if !tlsFailed {
                let apiServer = LocalAPIServer(
                    profile: engine.profile, ruleEngine: engine,
                    key: api.key, tlsIdentity: tlsIdentity)
                localAPIServer = apiServer
                // ready 门控异步等：就绪才记「已启动」，
                // 端口被占记失败原因（辅助服务不拖垮
                // 已建立的隧道）。
                Task { [weak self] in
                    do {
                        try await apiServer.start(port: api.port)
                        OrbitLog.info(.system,
                            "本地 HTTP API 已启动 "
                            + "\(apiServer.usesTLS ? "https" : "http")"
                            + "://127.0.0.1:\(api.port)")
                    } catch {
                        OrbitLog.error(.system,
                            "本地 HTTP API 启动失败：\(error)")
                        if self?.localAPIServer === apiServer {
                            self?.localAPIServer = nil
                        }
                    }
                }
            }
        } else if engine.profile.general["http-api"] != nil {
            OrbitLog.warn(.profile,
                "http-api 配置无效（需 key@127.0.0.1:port），未启动")
        }

    }

    /// 启动跨进程 RPC：App 经 App Group 邮箱 + Darwin
    /// 通知调用，请求在本进程 dispatch（与回环 HTTP API
    /// / $httpAPI 同一路径）。
    private func startLocalAPIRPC(engine: RuleEngine) {
        let context = makeLocalAPIContext(engine: engine)
        LocalAPI.registerTunnelContext(context, engine: engine)
        let server = LocalAPIRPCServer { [weak self] request in
            guard let self, let engine = self.engine else {
                return LocalAPIRPC.Response(
                    id: request.id, status: 503,
                    json: ["error": "隧道引擎不可用"])
            }
            let response = LocalAPI.dispatch(
                method: request.method, path: request.path,
                body: request.body, profile: engine.profile,
                ruleEngine: engine,
                context: self.makeLocalAPIContext(engine: engine))
            return LocalAPIRPC.Response(
                id: request.id, status: response.status,
                json: response.json)
        }
        server.start()
        localAPIRPCServer = server
        OrbitLog.info(.system, "LocalAPI 跨进程 RPC 已启动")
    }

    /// 重读生效配置并原地更新引擎：节点/策略组/规则/重写/脚本
    /// 列表即时生效，已建立连接不受影响。
    /// - 订阅节点/远程规则集：RemoteResources.applyCached
    ///   合并缓存后更新引擎（旧实现直接 update 原始
    ///   profile，policy-path 订阅节点在热重载后消失）。
    /// - loglevel 立即 apply；latency loop 按新组重启
    ///   （旧实现旧组继续测速、新组永不测）。
    /// - DNSService 热重载：上游/Fake-IP/[Host]/
    ///   [DNS Rule] 快照替换不重启生效；NEDNSSettings
    ///   虚拟 DNS 指向变化仍需重启（日志明示）。
    /// WireGuard/Tailscale accept-incoming 入站按
    /// [Rule] 处理：以目的 IP:端口决策（TCP 上下文），
    /// REJECT 关闭，其余经候选节点建连后由桥中继。
    private func registerInboundRuleHandler(engine: RuleEngine) {
        Upstream.registerInboundRuleHandler { host, port in
            let decision = engine.decisionCandidates(
                host: host, port: port,
                context: RuleMatchContext(protocolName: "TCP")
                    .withCurrentNetwork())
            OrbitLog.info(.connection,
                "accept-incoming 入站 \(host):\(port) -> "
                + "\(decision.nodes.first?.name ?? "DIRECT") "
                + "[\(decision.rule)]")
            let result = try await Upstream.connect(
                candidates: decision.nodes,
                targetHost: host, targetPort: port)
            return result.stream
        }
    }

    /// 配置变更通知的合并入口（前沿+尾随节流）：
    /// 编辑/切换选择常在 1 秒内连发多次通知，此前
    /// 每次都整份重读+重解析+合并缓存+重启测速
    /// 循环。现首个立即重载（单次变更零延迟，
    /// 语义不变），1 秒窗口内的后续变更合并为
    /// 窗口末尾的一次尾随重载，最终状态不丢。
    private func requestReload() {
        reloadLock.lock()
        let now = Date()
        let elapsed = now.timeIntervalSince(lastReloadAt)
        if elapsed >= 1 {
            lastReloadAt = now
            reloadLock.unlock()
            reloadProfile()
            return
        }
        if pendingReload == nil {
            let item = DispatchWorkItem { [weak self] in
                guard let self else { return }
                self.reloadLock.lock()
                self.pendingReload = nil
                self.lastReloadAt = Date()
                self.reloadLock.unlock()
                self.reloadProfile()
            }
            pendingReload = item
            DispatchQueue.global(qos: .utility).asyncAfter(
                deadline: .now() + (1 - elapsed),
                execute: item)
        }
        reloadLock.unlock()
    }

    private func cancelPendingReload() {
        reloadLock.lock()
        pendingReload?.cancel()
        pendingReload = nil
        reloadLock.unlock()
    }

    /// 热重载入口（Darwin 通知/LocalAPI）：排进
    /// 配置应用串行链，与热下发全量包不交错。
    private func reloadProfile() {
        enqueueConfigApply { [weak self] in
            self?.reloadProfileFromStore()
        }
    }

    /// 从共享存储重读生效配置并热应用（串行链内
    /// 执行）。无 App Group 兜底时读不到主 App 的
    /// 新配置，变更靠 provider message 全量热下发，
    /// 此处只明示等待下发，不拿旧启动包快照假装
    /// 热重载成功（warnOnce 防连发刷屏）。
    private func reloadProfileFromStore() {
        guard isEstablished, engine != nil else { return }
        if SharedConfig.isFallbackModeActive {
            OrbitLog.warnOnce(
                "fallback-reload", .profile,
                "无 App Group 兜底模式：配置变更等待"
                + "主 App 经 provider message 全量热"
                + "下发对齐（主 App 内改配置/切节点/"
                + "切模式已自动下发）")
            return
        }
        let text = SharedConfig.effectiveProfileText()
        guard !text.trimmingCharacters(
            in: .whitespacesAndNewlines).isEmpty else {
            // 启动包文本已释放且共享配置为空：保留
            // 当前引擎继续跑，不拿空配置覆盖。
            OrbitLog.warnOnce(
                "reload-empty-keep", .profile,
                "热重载读到空配置，保留当前引擎不重载")
            return
        }
        _ = applyEngineProfile(
            text: text, payload: nil, authoritative: false)
    }

    /// 把一份生效配置热应用到运行中的引擎及周边
    /// 组件（Darwin 热重载与全量热下发共用）：
    /// 节点/策略组/规则/重写/脚本即时生效，已建立
    /// 连接不受影响；订阅节点/远程规则集合并缓存；
    /// DNS 快照替换；MTProto/ScriptHook/MITM CA/
    /// 测速循环/WakeSystem/LocalAPI 上下文同步；
    /// GeoIP/ASN 按需加载；远程资源过期项后台刷新
    /// 后在 revision 未变时重新应用（旧刷新不覆盖
    /// 新配置）。authoritative=true 时选择/模式/
    /// global/临时规则以启动包为准整表替换（全量
    /// 热下发），false 时与引擎现值合并（共享存储
    /// 热重载，保留隧道本地改动）。返回合并后
    /// profile，引擎不可用时 nil。
    @discardableResult
    private func applyEngineProfile(
        text: String, payload: TunnelBootstrapPayload?,
        authoritative: Bool
    ) -> Profile? {
        guard let engine else { return nil }
        registerInboundRuleHandler(engine: engine)
        let result = SurgeParser.parse(text)
        var merged = RemoteResources.applyCached(
            profile: result.profile, engine: engine)
        // 订阅缓存节点随包合并（热下发包/备份启动
        // 包，与 makeEngine 同口径），热应用不丢节点。
        let nodesByPath = payload?.subscriptionNodesByPath
            ?? SharedConfig.activeBootstrapPayload?
                .subscriptionNodesByPath
        if let nodesByPath, !nodesByPath.isEmpty {
            merged = RemoteResources.merge(
                profile: merged, withCachedNodes: nodesByPath)
            engine.update(profile: merged)
        }
        Upstream.registerNodes(merged.proxies)
        Upstream.registerGroups(merged.groups)
        Upstream.prewarmHosts(
            merged.proxies.compactMap(\.host))
        if authoritative, let payload {
            engine.explicitSelectionGroups = Set(
                payload.explicitSelections ?? [])
            var selections: [String: String] = [:]
            for group in merged.groups
            where group.kind == .select {
                if let selected = group.selected {
                    selections[group.name] = selected
                }
            }
            selections.merge(payload.selections) {
                _, new in new
            }
            engine.selections = OutboundModeDecider
                .repairedSelections(
                    profile: merged, selections: selections,
                    explicitGroups: engine
                        .explicitSelectionGroups)
            engine.outboundMode = payload.outboundMode
            engine.globalPolicy = payload.globalPolicy
            engine.applyTemporaryRules(
                payload.temporaryRules.filter {
                    $0.isActive()
                })
        } else {
            engine.explicitSelectionGroups = SharedConfig
                .loadExplicitSelectionGroups()
            var selections = engine.selections
            selections.merge(SharedConfig.loadSelections()) {
                _, new in new
            }
            engine.selections = OutboundModeDecider
                .repairedSelections(
                    profile: merged, selections: selections,
                    explicitGroups: engine
                        .explicitSelectionGroups)
            engine.outboundMode = SharedConfig.outboundMode()
            engine.globalPolicy = SharedConfig.globalPolicy()
            engine.applyTemporaryRules(
                SharedConfig.activeBootstrapPayload?
                    .temporaryRules.filter { $0.isActive() }
                    ?? TemporaryRuleStore.load())
        }
        OrbitLog.applyLoglevel(general: merged.general)
        // [MTProto] 配置热重载：未变不动监听，删除/禁用/
        // 变无效停监听（不让旧 secret 继续服务）。
        mtprotoServer?.reloadIfNeeded()
        if let server = proxyServer {
            if !merged.scripts.isEmpty {
                let adapter = ScriptHookAdapter(
                    profile: merged, ruleEngine: engine)
                server.scriptHook = adapter
                track(Task {
                    _ = await adapter.engine.prefetchScripts()
                })
            } else {
                server.scriptHook = nil
            }
            server.prepareMITMCAIfNeeded()
        }
        // DNS 热重载（不重启隧道）：上游/Fake-IP/
        // [Host]/[DNS Rule]/always-real-ip 整组快照
        // 替换 + 缓存失效（见 DNSService.reload）。
        if let dnsService {
            let snapshot = NetworkInfoProvider.shared.current()
            let newDNS = DNSConfig.parse(
                general: merged.effectiveGeneral(
                    ssid: snapshot.ssid, bssid: snapshot.bssid,
                    networkType: snapshot.networkType,
                    router: snapshot.primaryRouter))
            dnsService.reload(profile: merged,
                              config: newDNS)
        }
        // WakeSystem cron 与 LocalAPI 上下文按新配置
        // 同步（此前热重载漏这两处，cron 计划与 RPC
        // 上下文停留在启动时配置）。
        WakeSystemScheduler.schedule(profile: merged)
        LocalAPI.registerTunnelContext(
            makeLocalAPIContext(engine: engine),
            engine: engine)
        applyGeoIPIfNeeded(profile: merged, engine: engine)
        refreshRemoteResourcesGuarded(
            parsed: result.profile, nodesByPath: nodesByPath,
            engine: engine)
        // 按新策略组重启周期测速（无自动组时停旧 loop）。
        startLatencyLoop(engine: engine)
        OrbitLog.info(.profile,
            "配置已热应用：\(merged.proxies.count) 节点 "
            + "\(merged.groups.count) 组 "
            + "\(merged.rules.count) 规则，模式 "
            + "\(engine.outboundMode)，revision "
            + "\(SharedConfig.appliedBootstrapRevision)")
        return merged
    }

    /// GEOIP/IP-ASN 规则出现时按需加载数据库并
    /// 后台刷新（与 makeEngine 同口径；此前热重载
    /// 新增 GEOIP 规则时库从不加载，规则恒不命中）。
    /// 刷新完成时 revision 已变则不注入旧库。
    private func applyGeoIPIfNeeded(
        profile: Profile, engine: RuleEngine
    ) {
        func contains(_ rules: [Rule], _ type: String) -> Bool {
            rules.contains {
                $0.type == type
                    || contains($0.subrules, type)
            }
        }
        var needsGeoIP = contains(profile.rules, "GEOIP")
        var needsASN = contains(profile.rules, "IP-ASN")
        for rules in engine.ruleSets.values
        where !(needsGeoIP && needsASN) {
            if !needsGeoIP {
                needsGeoIP = contains(rules, "GEOIP")
            }
            if !needsASN {
                needsASN = contains(rules, "IP-ASN")
            }
        }
        for rules in profile.rulesetSections.values
        where !(needsGeoIP && needsASN) {
            if !needsGeoIP {
                needsGeoIP = contains(rules, "GEOIP")
            }
            if !needsASN {
                needsASN = contains(rules, "IP-ASN")
            }
        }
        let revisionAtStart = SharedConfig
            .appliedBootstrapRevision
        if needsGeoIP {
            GeoIPStore.shared.applyCached(
                profile: profile, engine: engine)
            track(Task { [weak self] in
                let errors = await GeoIPStore.shared
                    .refresh(profile: profile)
                for error in errors {
                    OrbitLog.warn(.system,
                        "GeoIP 刷新：\(error)")
                }
                guard let self, self.isEstablished,
                      self.engine === engine,
                      SharedConfig.appliedBootstrapRevision
                        == revisionAtStart else { return }
                GeoIPStore.shared.applyCached(
                    profile: profile, engine: engine)
            })
        }
        if needsASN {
            GeoIPStore.asnShared.applyCached(
                profile: profile, engine: engine)
            track(Task { [weak self] in
                let errors = await GeoIPStore.asnShared
                    .refresh(profile: profile)
                for error in errors {
                    OrbitLog.warn(.system,
                        "ASN 刷新：\(error)")
                }
                guard let self, self.isEstablished,
                      self.engine === engine,
                      SharedConfig.appliedBootstrapRevision
                        == revisionAtStart else { return }
                GeoIPStore.asnShared.applyCached(
                    profile: profile, engine: engine)
            })
        }
    }

    /// 远程资源（RULE-SET/policy-path）过期/缺失项
    /// 后台刷新：只写缓存，完成后 revision 与引擎
    /// 未变才重新合并应用，防旧配置的刷新结果覆盖
    /// 随后热下发的新配置。Map Local 同理刷新缓存。
    private func refreshRemoteResourcesGuarded(
        parsed: Profile,
        nodesByPath: [String: [ProxyNode]]?,
        engine: RuleEngine
    ) {
        let revisionAtStart = SharedConfig
            .appliedBootstrapRevision
        if RemoteResources.needsRefresh(profile: parsed) {
            track(Task { [weak self] in
                let errors = await RemoteResources.refresh(
                    profile: parsed)
                for error in errors {
                    OrbitLog.warn(.profile,
                        "远程资源刷新：\(error)")
                }
                guard let self, self.isEstablished,
                      self.engine === engine,
                      SharedConfig.appliedBootstrapRevision
                        == revisionAtStart else {
                    OrbitLog.info(.profile,
                        "远程资源刷新完成但配置已更新，"
                        + "旧结果不覆盖新配置")
                    return
                }
                // 排进串行链重新合并，避免与正在应用
                // 的热下发交错。
                self.enqueueConfigApply { [weak self] in
                    guard let self, self.isEstablished,
                          self.engine === engine,
                          SharedConfig
                            .appliedBootstrapRevision
                            == revisionAtStart else { return }
                    var merged = RemoteResources.applyCached(
                        profile: parsed, engine: engine)
                    if let nodesByPath,
                       !nodesByPath.isEmpty {
                        merged = RemoteResources.merge(
                            profile: merged,
                            withCachedNodes: nodesByPath)
                        engine.update(profile: merged)
                    }
                    Upstream.registerNodes(merged.proxies)
                    Upstream.registerGroups(merged.groups)
                    self.startLatencyLoop(engine: engine)
                    OrbitLog.info(.profile,
                        "远程资源已刷新并热应用："
                        + "\(merged.proxies.count) 节点 "
                        + "\(merged.rules.count) 规则")
                }
            })
        }
        if !MapLocalStore.remoteRules(
            profile: parsed).isEmpty {
            track(Task {
                let errors = await MapLocalStore.refresh(
                    profile: parsed)
                for error in errors {
                    OrbitLog.warn(.profile,
                        "Map Local 刷新：\(error)")
                }
            })
        }
    }

    /// 全量热下发应用（串行链内）：revision 判定与
    /// 三方合并在 SharedConfig.claimHotBootstrap-
    /// Payload，引擎整表热应用，启动期组件按指纹
    /// 决定重提网络设置/重启监听，完成后回 ack。
    /// 只能重连生效的安装期选项变更或网络设置
    /// 提交失败时 ack 明示 needsReconnect，App
    /// 首页保留需重连横幅，不假装全热生效。
    private func applyHotBootstrap(
        _ payload: TunnelBootstrapPayload,
        completion: ((Data?) -> Void)?
    ) async {
        func ack(_ status: String, revision: Int64,
                 needsReconnect: Bool,
                 message: String? = nil) {
            let value = TunnelConfigAck(
                revision: revision,
                appliedRevision: SharedConfig
                    .appliedBootstrapRevision,
                status: status,
                needsReconnect: needsReconnect,
                message: message)
            completion?(value.encodedData())
        }
        let incomingRevision = payload.revision ?? 0
        guard isEstablished, let engine else {
            ack("rejected", revision: incomingRevision,
                needsReconnect: false,
                message: "隧道启动中，稍后对账重推")
            return
        }
        guard SharedConfig.isUsableProfileText(
            payload.profileText) else {
            OrbitLog.error(.profile,
                "热下发配置文本为空或不可用，已拒绝"
                + "（保留当前配置继续运行）")
            ack("rejected", revision: incomingRevision,
                needsReconnect: true,
                message: "配置文本为空或不可用")
            return
        }
        switch SharedConfig.claimHotBootstrapPayload(payload) {
        case .duplicate(let revision):
            OrbitLog.info(.profile,
                "热下发重复包 revision \(revision)，"
                + "引擎已是这份配置，直接 ack")
            ack("duplicate", revision: revision,
                needsReconnect: lastAckNeedsReconnect)
        case .stale(let applied):
            OrbitLog.warn(.profile,
                "热下发旧包 revision \(incomingRevision) "
                + "被拒（已应用 \(applied)），"
                + "防旧配置覆盖新配置")
            ack("stale", revision: incomingRevision,
                needsReconnect: false)
        case .conflict(let applied):
            OrbitLog.warn(.profile,
                "热下发包 revision \(incomingRevision) "
                + "与已应用同号但内容不同被拒"
                + "（已应用 \(applied)），等 App 跳号重发")
            ack("conflict", revision: incomingRevision,
                needsReconnect: false)
        case .applied(let effective):
            let revision = effective.revision
                ?? incomingRevision
            guard let merged = applyEngineProfile(
                text: effective.profileText,
                payload: effective, authoritative: true)
            else {
                lastAckNeedsReconnect = true
                ack("applied", revision: revision,
                    needsReconnect: true,
                    message: "引擎不可用")
                return
            }
            var needsReconnect = false
            var reasons: [String] = []
            let fingerprints = Self.startOnlyFingerprints(
                profile: merged)
            // 基线缺失（不应发生，建立时已记录）时
            // 按全变处理重提/重启，reconnectOnly 以
            // 当前为准不误报需重连。
            var baseline = appliedStartOnly
                ?? StartOnlyFingerprints(
                    network: 0, socks: 0, localAPI: 0,
                    reconnectOnly: fingerprints.reconnectOnly)
            // 网络设置（路由/IPv6/系统代理/Fake-IP 段）
            // 指纹变了就热重提，不必断开重连。
            if baseline.network != fingerprints.network {
                if let dnsService, isEstablished {
                    let settings = makeNetworkSettings(
                        engine: engine, dnsService: dnsService,
                        hasTCPbridge: tcpBridge != nil)
                    let error = await withCheckedContinuation {
                        (continuation:
                            CheckedContinuation<Error?, Never>) in
                        setTunnelNetworkSettings(settings) {
                            continuation.resume(
                                returning: $0)
                        }
                    }
                    if let error {
                        needsReconnect = true
                        reasons.append(
                            "网络设置热提交失败："
                            + error.localizedDescription)
                        OrbitLog.error(.system,
                            "热下发网络设置提交失败，"
                            + "引擎已应用但路由/代理设置"
                            + "仍是旧的，需断开重连：\(error)")
                    } else {
                        baseline.network =
                            fingerprints.network
                        OrbitLog.feedback(.system,
                            "热下发网络设置已热提交"
                            + "（路由/DNS/系统代理已更新，"
                            + "无需重连）")
                    }
                } else {
                    needsReconnect = true
                    reasons.append("DNS 服务不可用")
                }
            }
            // SOCKS5 Wi-Fi 监听开关/端口变更：重启监听。
            if baseline.socks != fingerprints.socks {
                socks5Server?.stop()
                let socks5 = Socks5Server(engine: engine)
                socks5Server = socks5
                do {
                    try await socks5.startIfEnabled()
                    baseline.socks = fingerprints.socks
                } catch {
                    socks5.stop()
                    socks5Server = nil
                    needsReconnect = true
                    reasons.append(
                        "SOCKS5 监听重启失败")
                    OrbitLog.error(.system,
                        "热下发 SOCKS5 监听重启失败，"
                        + "已降级关闭，需断开重连恢复："
                        + "\(error)")
                }
            }
            // LocalAPI 监听配置变更：停旧起新。
            if baseline.localAPI != fingerprints.localAPI {
                localAPIServer?.stop()
                localAPIServer = nil
                startLocalAPIServer(engine: engine)
                baseline.localAPI = fingerprints.localAPI
            }
            // 安装期选项（tun2socks 开关/include-all-
            // networks/auto-suspend 等）只能重连生效：
            // 引擎已应用，ack 明示保留需重连横幅，
            // 基线不推进（重连前每次 ack 都明示）。
            if baseline.reconnectOnly
                != fingerprints.reconnectOnly {
                needsReconnect = true
                reasons.append(
                    "tun2socks/include-all-networks/"
                    + "auto-suspend 等安装期选项变更")
            }
            appliedStartOnly = baseline
            lastAckNeedsReconnect = needsReconnect
            SharedConfig.releaseBootstrapProfileText()
            OrbitLog.feedback(.profile,
                "完整启动包已热应用 revision \(revision)"
                + "（\(merged.proxies.count) 节点 "
                + "\(merged.groups.count) 组，模式 "
                + "\(effective.outboundMode)）"
                + (needsReconnect
                    ? "，但仍需断开重连："
                        + reasons.joined(separator: "；")
                    : "，无需断开重连"))
            ack("applied", revision: revision,
                needsReconnect: needsReconnect,
                message: reasons.isEmpty
                    ? nil : reasons.joined(separator: "；"))
        }
    }

}
