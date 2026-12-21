import AppIntents
import Foundation
import NetworkExtension
import SwiftUI
import WidgetKit

/// 控制中心控件（iOS 18+）：一键开关 Orbit VPN。
/// 低版本不注册（见 OrbitWidgetBundle 的可用性守卫），
/// iOS 16/17 用户仍可用小组件盾牌按钮（OrbitWidgetIntent）。
///
/// 与小组件 Intent 同理：本 target 不编入 App 源码，
/// 开关动作直接经 NETunnelProviderManager 完成，
/// 需要 Widget.entitlements 含 networkextension 权限，
/// 否则取不到配置、点按无效果（状态恒显示未连接）。
/// Toggle 的当前值由 ControlValueProvider 实时读系统
/// VPN 状态，不缓存，避免与真实状态不一致。

@available(iOS 18.0, *)
struct OrbitControlToggleIntent: SetValueIntent {
    static var title: LocalizedStringResource = "开关 Orbit"
    static var description = IntentDescription(
        "在控制中心连接或断开 Orbit VPN")
    static var isDiscoverable: Bool = false
    static var openAppWhenRun: Bool = false

    @Parameter(title: "连接")
    var value: Bool

    func perform() async throws -> some IntentResult {
        let managers = try await NETunnelProviderManager
            .loadAllFromPreferences()
        if let manager = managers.first(where: {
            ($0.protocolConfiguration
                as? NETunnelProviderProtocol)?
                .providerBundleIdentifier
                == SharedConstants.tunnelBundleID
        }) {
            if value {
                try manager.connection.startVPNTunnel()
            } else {
                manager.connection.stopVPNTunnel()
            }
        }
        // 状态变化后刷新控件与小组件，避免显示旧状态；
        // VPN 真正连上/断开后系统还会再触发一次刷新机会，
        // provider 每次都读实时状态，最终以系统状态为准。
        ControlCenter.shared.reloadControls(
            ofKind: OrbitControlWidget.kind)
        WidgetCenter.shared.reloadAllTimelines()
        return .result()
    }
}

@available(iOS 18.0, *)
struct OrbitControlValueProvider: ControlValueProvider {
    var previewValue: Bool { true }

    func currentValue() async throws -> Bool {
        let managers = try await NETunnelProviderManager
            .loadAllFromPreferences()
        return managers.contains {
            guard ($0.protocolConfiguration
                    as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier
                    == SharedConstants.tunnelBundleID
            else { return false }
            switch $0.connection.status {
            case .connected, .connecting, .reasserting:
                return true
            default:
                return false
            }
        }
    }
}

@available(iOS 18.0, *)
struct OrbitControlWidget: ControlWidget {
    static let kind = "OrbitControlWidget"

    var body: some ControlWidgetConfiguration {
        StaticControlConfiguration(
            kind: Self.kind,
            provider: OrbitControlValueProvider()
        ) { isOn in
            ControlWidgetToggle(
                "Orbit",
                isOn: isOn,
                action: OrbitControlToggleIntent()
            ) { on in
                Label(on ? "Orbit 已连接" : "Orbit 未连接",
                      systemImage: on
                          ? "shield.fill" : "shield.slash")
            }
            .tint(Color.indigo)
        }
        .displayName("Orbit")
        .description("连接或断开 Orbit VPN")
    }
}
