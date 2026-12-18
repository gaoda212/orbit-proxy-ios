import AppIntents
import Foundation
import NetworkExtension

/// 快捷指令 App Intent：开关 Orbit VPN、查询状态。
/// 脚本 $intent 在隧道进程内无快捷指令上下文，仍为 null（如实标注）；
/// 用户侧自动化经此 Intent 完成。
@available(iOS 16.0, *)
struct ToggleOrbitIntent: AppIntent {
    static var title: LocalizedStringResource = "开关 Orbit"
    static var description = IntentDescription("连接或断开 Orbit VPN")

    @Parameter(title: "连接")
    var connect: Bool

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let managers = try await NETunnelProviderManager
            .loadAllFromPreferences()
        guard let manager = managers.first else {
            return .result(dialog: "Orbit VPN 配置不存在，请先在 App 内连接一次。")
        }
        if connect {
            try manager.connection.startVPNTunnel()
            return .result(dialog: "Orbit 正在连接。")
        } else {
            manager.connection.stopVPNTunnel()
            return .result(dialog: "Orbit 已断开。")
        }
    }
}

@available(iOS 16.0, *)
struct OrbitStatusIntent: AppIntent {
    static var title: LocalizedStringResource = "Orbit 状态"
    static var description = IntentDescription("查询 Orbit 连接状态与流量")

    func perform() async throws -> some IntentResult & ProvidesDialog {
        let managers = try await NETunnelProviderManager
            .loadAllFromPreferences()
        let connected = managers.contains {
            $0.connection.status == .connected
        }
        let totals = TrafficStore.totals()
        let up = ByteCountFormatter.string(
            fromByteCount: totals.upload, countStyle: .file)
        let down = ByteCountFormatter.string(
            fromByteCount: totals.download, countStyle: .file)
        let message = connected
            ? "Orbit 已连接，累计上行 \(up)，下行 \(down)。"
            : "Orbit 未连接，累计上行 \(up)，下行 \(down)。"
        return .result(dialog: "\(message)")
    }
}

@available(iOS 16.0, *)
struct OrbitShortcuts: AppShortcutsProvider {
    static var appShortcuts: [AppShortcut] {
        AppShortcut(intent: ToggleOrbitIntent(),
                    phrases: ["开关 \(.applicationName)"],
                    shortTitle: "开关 Orbit",
                    systemImageName: "shield.fill")
        AppShortcut(intent: OrbitStatusIntent(),
                    phrases: ["\(.applicationName) 状态"],
                    shortTitle: "Orbit 状态",
                    systemImageName: "chart.bar.fill")
    }
}
