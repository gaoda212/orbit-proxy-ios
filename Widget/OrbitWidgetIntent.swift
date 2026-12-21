import AppIntents
import Foundation
import NetworkExtension
import WidgetKit

/// 小组件交互 Intent（iOS 17+ 点按盾牌开关 VPN）。
/// 与主 App 的 ToggleOrbitIntent 分开定义：Widget target
/// 不编入 App 源码。isDiscoverable=false 使其不出现在
/// 快捷指令列表中（用户侧自动化用主 App 的 Intent）。
/// 需要 Widget.entitlements 含 networkextension 权限，
/// 否则 loadAllFromPreferences 取不到配置、点按无效果。
@available(iOS 16.0, *)
struct ToggleOrbitWidgetIntent: AppIntent {
    static var title: LocalizedStringResource = "开关 Orbit（小组件）"
    static var description = IntentDescription(
        "在小组件上连接或断开 Orbit VPN")
    static var isDiscoverable: Bool = false
    static var openAppWhenRun: Bool = false

    func perform() async throws -> some IntentResult {
        let managers = try await NETunnelProviderManager
            .loadAllFromPreferences()
        if let manager = managers.first(where: {
            ($0.protocolConfiguration
                as? NETunnelProviderProtocol)?
                .providerBundleIdentifier
                == SharedConstants.tunnelBundleID
        }) {
            switch manager.connection.status {
            case .connected, .connecting, .reasserting:
                manager.connection.stopVPNTunnel()
            default:
                try manager.connection.startVPNTunnel()
            }
        }
        WidgetCenter.shared.reloadAllTimelines()
        return .result()
    }
}
