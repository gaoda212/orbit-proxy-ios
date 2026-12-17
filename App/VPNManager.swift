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

    /// TODO: 改成你自己的 Tunnel 扩展 Bundle ID（与 project.yml 一致）。
    static let tunnelBundleID = "com.example.surgeclone.tunnel"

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
            proto.serverAddress = "SurgeClone"   // 展示用，非真实服务器
            m.protocolConfiguration = proto
            m.localizedDescription = "SurgeClone"
            m.isEnabled = true
            manager = m
        }
        try await manager?.saveToPreferences()
        try await manager?.loadFromPreferences()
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
