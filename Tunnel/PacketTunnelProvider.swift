import NetworkExtension
import Foundation

/// Packet Tunnel 扩展入口。
///
/// MVP 策略（重要，勿误解为完整 Surge）：
/// - 通过 NEProxySettings 把系统 HTTP/HTTPS 流量指向扩展内本地代理
///   （127.0.0.1:6152），由 LocalProxyServer 按规则分流；
/// - 同时设置虚拟 IP / DNS / 默认路由，使 VPN 通道成立。未经系统代理的
///   流量（如 UDP/QUIC、部分 App 的直连 TCP）会进入 tun 接口，
///   MVP 不做 tun 包转发——完整实现需集成 tun2socks 类组件
///   （如 sing-box / hev-socks5-tunnel 等，需自行评估许可证），见 README 路线图。
final class PacketTunnelProvider: NEPacketTunnelProvider {

    static let localProxyPort: UInt16 = 6152
    private var proxyServer: LocalProxyServer?
    /// 周期测速任务（stopTunnel 时取消）。
    private var latencyTask: Task<Void, Never>?

    override func startTunnel(options: [String: NSObject]? = nil,
                              completionHandler: @escaping (Error?) -> Void) {
        let engine = SharedConfig.makeEngine()
        // 载入上次测速结果，url-test / fallback 启动即可选优，不必等首轮测速。
        engine.latencies = LatencyTester.loadLatencies()
        let server = LocalProxyServer(engine: engine)
        do {
            try server.start(port: Self.localProxyPort)
        } catch {
            completionHandler(error); return
        }
        proxyServer = server

        let settings = NEPacketTunnelNetworkSettings(tunnelRemoteAddress: "10.0.0.1")
        settings.mtu = 1500

        // 虚拟 IPv4 + 默认路由（占位网段，避免与常见局域网冲突请按需改）。
        let ipv4 = NEIPv4Settings(addresses: ["10.0.0.2"], subnetMasks: ["255.255.255.0"])
        ipv4.includedRoutes = [NEIPv4Route.default()]
        // 本地代理与局域网直连，避免回环。
        ipv4.excludedRoutes = [
            NEIPv4Route(destinationAddress: "127.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "192.168.0.0", subnetMask: "255.255.0.0"),
            NEIPv4Route(destinationAddress: "10.0.0.0", subnetMask: "255.0.0.0"),
            NEIPv4Route(destinationAddress: "172.16.0.0", subnetMask: "255.240.0.0"),
        ]
        settings.ipv4Settings = ipv4

        // DNS：优先用配置 [General] dns-server 的第一个，否则 8.8.8.8。
        let dnsList = (engine.profile.general["dns-server"] ?? "")
            .split(separator: ",").map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let dns = NEDNSSettings(servers: dnsList.isEmpty ? ["8.8.8.8"] : dnsList)
        dns.matchDomains = [""]   // 匹配所有域名
        settings.dnsSettings = dns

        // 系统 HTTP/HTTPS 代理 → 扩展内本地代理（MVP 的主数据路径）。
        let proxy = NEProxySettings()
        proxy.httpEnabled = true
        proxy.httpServer = NEProxyServer(address: "127.0.0.1", port: Int(Self.localProxyPort))
        proxy.httpsEnabled = true
        proxy.httpsServer = NEProxyServer(address: "127.0.0.1", port: Int(Self.localProxyPort))
        proxy.excludeSimpleHostnames = true
        proxy.matchDomains = [""]
        settings.proxySettings = proxy

        setTunnelNetworkSettings(settings) { [weak self] error in
            if let error {
                NSLog("[SurgeClone] 设置隧道网络失败：\(error)")
                server.stop()
            } else {
                NSLog("[SurgeClone] 隧道已启动，本地代理 127.0.0.1:\(Self.localProxyPort)")
                self?.startLatencyLoop(engine: engine)
            }
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        NSLog("[SurgeClone] 隧道停止：\(reason.rawValue)")
        latencyTask?.cancel()
        latencyTask = nil
        proxyServer?.stop()
        proxyServer = nil
        completionHandler()
    }

    // MARK: - url-test / fallback 周期测速

    /// 启动周期测速：按各自动组 interval（默认 600s，最小 60s）到期测速，
    /// 结果写回 engine.latencies 并同步共享存储（App 界面读取展示）。
    /// 任务只捕获 engine、不强引用 self，stopTunnel 时取消，避免扩展泄漏。
    private func startLatencyLoop(engine: RuleEngine) {
        latencyTask?.cancel()
        let groups = engine.profile.groups.filter { $0.kind == .urlTest || $0.kind == .fallback }
        guard !groups.isEmpty else { return }
        latencyTask = Task {
            await Self.latencyLoop(engine: engine, groups: groups)
        }
    }

    /// 测速主循环：每组独立到期时间；数据过期（或从未测过）的组启动即测，
    /// 否则等满一个 interval。逐组串行测（组内并发），控制扩展内存与连接数。
    private static func latencyLoop(engine: RuleEngine, groups: [ProxyGroup]) async {
        func interval(of group: ProxyGroup) -> TimeInterval {
            TimeInterval(max(60, group.interval ?? 600))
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
                let results = await LatencyTester.testGroup(group, profile: engine.profile)
                if Task.isCancelled { return }
                // 合并：成功更新、失败删除旧值（fallback 据此判定存活）。
                // 注意：engine.latencies 与代理转发线程并发读写为既有设计，
                // 此处整表赋值缩短临界窗口；彻底解决需给 RuleEngine 加锁。
                var merged = engine.latencies
                for node in nodes where results[node.name] == nil {
                    merged.removeValue(forKey: node.name)
                }
                merged.merge(results) { _, new in new }
                engine.latencies = merged
                LatencyTester.updateLatencies(results, testedNames: Set(nodes.map(\.name)))
                NSLog("[SurgeClone] 测速 \(group.name)：\(results.count)/\(nodes.count) 可达")
                nextDue[group.name] = Date().addingTimeInterval(interval(of: group))
            }
        }
    }

    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)? = nil) {
        // 预留：App 可通过 sendProviderMessage 查询状态/流量，后续实现。
        completionHandler?(nil)
    }
}
