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

    override func startTunnel(options: [String: NSObject]? = nil,
                              completionHandler: @escaping (Error?) -> Void) {
        let engine = SharedConfig.makeEngine()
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

        setTunnelNetworkSettings(settings) { error in
            if let error {
                NSLog("[SurgeClone] 设置隧道网络失败：\(error)")
                server.stop()
            } else {
                NSLog("[SurgeClone] 隧道已启动，本地代理 127.0.0.1:\(Self.localProxyPort)")
            }
            completionHandler(error)
        }
    }

    override func stopTunnel(with reason: NEProviderStopReason,
                             completionHandler: @escaping () -> Void) {
        NSLog("[SurgeClone] 隧道停止：\(reason.rawValue)")
        proxyServer?.stop()
        proxyServer = nil
        completionHandler()
    }

    override func handleAppMessage(_ messageData: Data,
                                   completionHandler: ((Data?) -> Void)? = nil) {
        // 预留：App 可通过 sendProviderMessage 查询状态/流量，后续实现。
        completionHandler?(nil)
    }
}
