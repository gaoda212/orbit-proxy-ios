import ActivityKit
import SwiftUI
import WidgetKit

/// Orbit Live Activity（灵动岛 / 锁屏）：连接状态、模式、
/// 当前节点与上下行速率。iOS 16.1+，低版本不注册
/// （见 OrbitWidgetBundle 的可用性守卫），不影响小组件。
///
/// 本文件同时编入主 App 与 Widget 扩展两个 target
/// （project.yml 中 App sources 单独引用此文件）：
/// ActivityAttributes 类型必须在请求方（App 的 VPNManager）
/// 与渲染方（Widget 扩展）之间是同一份定义，系统按类型
/// 匹配活动；两处各写一份同名结构体并不可靠。
/// 因此这里不依赖任何 App/Core 类型，只用系统框架，
/// 保证两个 target 都能独立编译。
///
/// 速率是更新时刻的快照（App 在状态变化时与连接期间
/// 定时采样 TrafficStore 累计差分后推送 update）；
/// 无 APNs 推送，App 被杀/挂起后系统按 staleDate
/// 把活动标记为过期，不会假装实时。

@available(iOS 16.1, *)
struct OrbitActivityAttributes: ActivityAttributes {
    struct ContentState: Codable, Hashable {
        /// 是否已连接（connecting/reasserting 时为 false，
        /// statusText 给出具体阶段文案）。
        var connected: Bool
        var statusText: String
        var modeTitle: String
        var nodeName: String
        /// 字节/秒，更新时刻采样值。
        var uploadRate: Double
        var downloadRate: Double
        var updatedAt: Date
    }

    /// 本次连接开始时间（活动创建时固定）。
    var startedAt: Date
}

@available(iOS 16.1, *)
struct OrbitLiveActivity: Widget {
    var body: some WidgetConfiguration {
        ActivityConfiguration(for: OrbitActivityAttributes.self) { context in
            // 锁屏 / 横幅形态：系统材质背景（液态玻璃语义，
            // 不自绘仿玻璃），语义色与小组件一致。
            HStack(spacing: 12) {
                Image(systemName: context.state.connected
                      ? "shield.fill" : "shield.slash")
                    .font(.title2)
                    .foregroundStyle(context.state.connected
                                     ? Color.green : Color.secondary)
                VStack(alignment: .leading, spacing: 2) {
                    HStack(spacing: 6) {
                        Text("Orbit \(context.state.statusText)")
                            .font(.headline)
                            .lineLimit(1)
                        Text(context.state.modeTitle)
                            .font(.caption2.weight(.semibold))
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule()
                                .fill(Color.indigo.opacity(0.16)))
                            .foregroundStyle(Color.indigo)
                    }
                    Text(context.state.nodeName)
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
                VStack(alignment: .trailing, spacing: 2) {
                    Text("↑ \(Self.rate(context.state.uploadRate))")
                        .font(.caption.monospacedDigit().weight(.semibold))
                        .foregroundStyle(Color.orange)
                    Text("↓ \(Self.rate(context.state.downloadRate))")
                        .font(.caption.monospacedDigit().weight(.semibold))
                        .foregroundStyle(Color.green)
                }
            }
            .padding()
            .activityBackgroundTint(Color.indigo.opacity(0.12))
            .activitySystemActionForegroundColor(Color.indigo)
            .widgetURL(URL(string: "orbit://home"))
        } dynamicIsland: { context in
            DynamicIsland {
                DynamicIslandExpandedRegion(.leading) {
                    Label(context.state.statusText,
                          systemImage: context.state.connected
                              ? "shield.fill" : "shield.slash")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(context.state.connected
                                         ? Color.green : Color.secondary)
                        .lineLimit(1)
                }
                DynamicIslandExpandedRegion(.trailing) {
                    Text(context.state.modeTitle)
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(Color.indigo)
                        .lineLimit(1)
                }
                DynamicIslandExpandedRegion(.center) {
                    Text(context.state.nodeName)
                        .font(.headline)
                        .lineLimit(1)
                }
                DynamicIslandExpandedRegion(.bottom) {
                    HStack(spacing: 16) {
                        Text("↑ \(Self.rate(context.state.uploadRate))")
                            .font(.subheadline.monospacedDigit()
                                .weight(.semibold))
                            .foregroundStyle(Color.orange)
                        Text("↓ \(Self.rate(context.state.downloadRate))")
                            .font(.subheadline.monospacedDigit()
                                .weight(.semibold))
                            .foregroundStyle(Color.green)
                        Spacer(minLength: 0)
                        // 连接时长由系统按 startedAt 自行走字，
                        // 不依赖 App 推送更新。
                        Text(context.attributes.startedAt,
                             style: .timer)
                            .font(.subheadline.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .frame(maxWidth: 72, alignment: .trailing)
                    }
                }
            } compactLeading: {
                Image(systemName: context.state.connected
                      ? "shield.fill" : "shield.slash")
                    .foregroundStyle(context.state.connected
                                     ? Color.green : Color.secondary)
            } compactTrailing: {
                Text("↓ \(Self.compactRate(context.state.downloadRate))")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(Color.green)
                    .lineLimit(1)
            } minimal: {
                Image(systemName: context.state.connected
                      ? "shield.fill" : "shield.slash")
                    .foregroundStyle(context.state.connected
                                     ? Color.green : Color.secondary)
            }
            .widgetURL(URL(string: "orbit://home"))
            .keylineTint(Color.indigo)
        }
    }

    static func rate(_ bytesPerSecond: Double) -> String {
        let formatted = ByteCountFormatter.string(
            fromByteCount: Int64(max(0, bytesPerSecond)),
            countStyle: .file)
        return "\(formatted)/s"
    }

    /// 紧凑形态宽度有限：只保留数值与量级（如 1.2M）。
    static func compactRate(_ bytesPerSecond: Double) -> String {
        let value = max(0, bytesPerSecond)
        switch value {
        case ..<1_000:
            return "\(Int(value))B"
        case ..<1_000_000:
            return String(format: "%.0fK", value / 1_000)
        case ..<1_000_000_000:
            return String(format: "%.1fM", value / 1_000_000)
        default:
            return String(format: "%.1fG", value / 1_000_000_000)
        }
    }
}
