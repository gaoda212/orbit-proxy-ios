import Foundation
import NetworkExtension
import Combine

/// 管理 Packet Tunnel 的安装与启停（NETunnelProviderManager）。
@MainActor
final class VPNManager: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published var lastError: String?
    /// 本次连接建立时间（状态变为 connected 时记录，断开清空）；首页显示连接时长。
    @Published private(set) var connectedSince: Date?
    /// 按需连接（On Demand）是否启用：系统在网络变化/应用请求时
    /// 按规则自动拉起隧道。期望值持久化在 App Group，实际规则
    /// 写入 NEVPNManager 并保存到系统偏好。
    @Published private(set) var onDemandEnabled: Bool =
        SharedConfig.onDemandEnabled()

    /// Tunnel 扩展 Bundle ID：主 Bundle ID + .tunnel，
    /// 随 Config/Signing.xcconfig 的 ORBIT_BUNDLE_ID 自动变化。
    static var tunnelBundleID: String { "\(SharedConstants.mainBundleID).tunnel" }

    private var manager: NETunnelProviderManager?
    private var observer: NSObjectProtocol?

    init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let conn = note.object as? NEVPNConnection else { return }
            Task { @MainActor in self?.updateStatus(conn.status) }
        }
        Task { await load() }
    }

    private func updateStatus(_ newStatus: NEVPNStatus) {
        if newStatus == .connected, status != .connected {
            connectedSince = Date()
        } else if newStatus == .disconnected || newStatus == .invalid {
            connectedSince = nil
        }
        status = newStatus
    }

    var isOn: Bool { status == .connected || status == .connecting || status == .reasserting }
    var statusText: String {
        switch status {
        case .invalid: return "未安装"
        case .disconnected: return "未连接"
        case .connecting: return "连接中…"
        case .connected: return "已连接"
        case .reasserting: return "重连中…"
        case .disconnecting: return "断开中…"
        @unknown default: return "未知"
        }
    }

    /// 加载已保存的 VPN 配置（没有则新建待保存的）。
    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
            }) {
                manager = existing
                onDemandEnabled = existing.isOnDemandEnabled
                SharedConfig.saveOnDemandEnabled(onDemandEnabled)
                updateStatus(existing.connection.status)
            }
        } catch {
            lastError = "加载 VPN 配置失败：\(error.localizedDescription)"
        }
    }

    /// 安装（保存）VPN 配置到系统，首次会弹系统授权框。
    func installIfNeeded() async throws {
        if manager == nil {
            let m = NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.tunnelBundleID
            proto.serverAddress = "Orbit"   // 展示用，非真实服务器
            m.protocolConfiguration = proto
            m.localizedDescription = "Orbit"
            m.isEnabled = true
            manager = m
        }
        // 生效配置只解析一次：effectiveProfileText 含读共享
        // 存储 + 模块合并，SurgeParser 全量解析大配置不便宜，
        // 且本类在主线程，旧实现下面两个 apply 各解析一遍。
        let general = SurgeParser.parse(
            SharedConfig.effectiveProfileText()).profile.general
        applyOnDemandRules(to: manager, general: general)
        applyGeneralNetworkOptions(to: manager, general: general)
        try await manager?.saveToPreferences()
        try await manager?.loadFromPreferences()
    }

    /// 把当前期望的 On Demand 状态写入 manager（不保存）。
    private func applyOnDemandRules(to manager: NETunnelProviderManager?,
                                    general: [String: String]) {
        guard let manager else { return }
        manager.isOnDemandEnabled = onDemandEnabled
        if onDemandEnabled {
            // 任意接口（Wi-Fi/蜂窝）都自动连接；更细的 SSID/域名
            // 规则后续按需扩展。注意：开启后系统可能立即拉起隧道，
            // 手动断开后也可能被规则重新拉起，关闭开关即可停用。
            // [General] on-demand-ssid / on-demand-domain 细则：
            // 配置了 SSID 时仅匹配 SSID 连接（并加域名规则），
            // 否则任意接口连接。
            let ssids = (general["on-demand-ssid"] ?? "")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            let domains = (general["on-demand-domain"] ?? "")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            var rules: [NEOnDemandRule] = []
            if !ssids.isEmpty {
                let rule = NEOnDemandRuleConnect()
                rule.interfaceTypeMatch = .wiFi
                rule.ssidMatch = ssids
                rules.append(rule)
                let disconnect = NEOnDemandRuleDisconnect()
                disconnect.interfaceTypeMatch = .wiFi
                rules.append(disconnect)
            }
            if !domains.isEmpty {
                let rule = NEOnDemandRuleConnect()
                rule.interfaceTypeMatch = .any
                rule.dnsSearchDomainMatch = domains
                rules.append(rule)
            }
            if rules.isEmpty {
                let rule = NEOnDemandRuleConnect()
                rule.interfaceTypeMatch = .any
                rules.append(rule)
            }
            manager.onDemandRules = rules
        } else {
            manager.onDemandRules = []
        }
    }

    /// [General] include-all-networks 等（iOS 14+ NETunnel-
    /// ProviderProtocol 属性；后四者须配合 include-all-networks）。
    private func applyGeneralNetworkOptions(
        to manager: NETunnelProviderManager?,
        general: [String: String]) {
        guard let manager,
              let proto = manager.protocolConfiguration
                as? NETunnelProviderProtocol else { return }
        func flag(_ key: String) -> Bool {
            (general[key] ?? "").trimmingCharacters(
                in: .whitespaces).lowercased() == "true"
        }
        if #available(iOS 14.0, *) {
            proto.includeAllNetworks = flag("include-all-networks")
            if proto.includeAllNetworks {
                proto.excludeLocalNetworks =
                    !flag("include-local-networks")
                if #available(iOS 16.4, *) {
                    proto.excludeAPNs = !flag("include-apns")
                    proto.excludeCellularServices =
                        !flag("include-cellular-services")
                }
                if #available(iOS 17.4, *) {
                    proto.excludeDeviceCommunication =
                        !flag("include-device-communication")
                }
            }
        }
        // auto-suspend：系统休眠时断开（disconnectOnSleep）。
        proto.disconnectOnSleep = flag("auto-suspend")
        manager.protocolConfiguration = proto
    }

    /// 设置按需连接开关：安装/更新系统 VPN 配置并保存。
    func setOnDemandEnabled(_ enabled: Bool) async {
        onDemandEnabled = enabled
        SharedConfig.saveOnDemandEnabled(enabled)
        do {
            try await installIfNeeded()
            lastError = nil
            logOnDemand(enabled)
        } catch {
            lastError = "按需连接设置失败：\(error.localizedDescription)"
        }
    }

    private func logOnDemand(_ enabled: Bool) {
        OrbitLog.info(.system, "On Demand \(enabled ? "已启用" : "已停用")")
    }

    func toggle() async {
        do {
            if isOn {
                manager?.connection.stopVPNTunnel()
            } else {
                try await installIfNeeded()
                try manager?.connection.startVPNTunnel()
            }
            lastError = nil
        } catch {
            // 常见原因：无 NetworkExtension entitlement / 未付费开发者账号 / 用户拒绝授权。
            lastError = "启停失败：\(error.localizedDescription)"
        }
    }
}
