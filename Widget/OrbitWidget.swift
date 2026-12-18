import WidgetKit
import SwiftUI
import NetworkExtension

/// Orbit 小组件：显示 VPN 状态与累计流量（App Group 共享数据）。
/// 状态经 NETunnelProviderManager 读取（需 networkextension 权限，
/// 与主 App 同 entitlement）；流量读 TrafficStore 累计。
struct OrbitEntry: TimelineEntry {
    let date: Date
    let connected: Bool
    let upload: Int64
    let download: Int64
}

struct OrbitTimelineProvider: TimelineProvider {
    func placeholder(in context: Context) -> OrbitEntry {
        OrbitEntry(date: Date(), connected: false, upload: 0, download: 0)
    }
    func getSnapshot(in context: Context,
                     completion: @escaping (OrbitEntry) -> Void) {
        Task { completion(await loadEntry()) }
    }
    func getTimeline(in context: Context,
                     completion: @escaping (Timeline<OrbitEntry>) -> Void) {
        Task {
            let entry = await loadEntry()
            let next = Calendar.current.date(
                byAdding: .minute, value: 15, to: Date()) ?? Date()
            completion(Timeline(entries: [entry], policy: .after(next)))
        }
    }
    private func loadEntry() async -> OrbitEntry {
        let totals = TrafficStore.totals()
        var connected = false
        if let managers = try? await NETunnelProviderManager
            .loadAllFromPreferences() {
            connected = managers.contains {
                $0.connection.status == .connected
            }
        }
        return OrbitEntry(date: Date(), connected: connected,
                          upload: totals.upload, download: totals.download)
    }
}

struct OrbitWidgetView: View {
    var entry: OrbitEntry
    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack {
                Image(systemName: entry.connected
                      ? "shield.fill" : "shield.slash")
                    .foregroundStyle(entry.connected ? .green : .secondary)
                Text(entry.connected ? "已连接" : "未连接")
                    .font(.headline)
            }
            Text("↑ \(Self.format(entry.upload))  ↓ \(Self.format(entry.download))")
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .leading)
        .padding()
    }
    static func format(_ bytes: Int64) -> String {
        ByteCountFormatter.string(fromByteCount: bytes, countStyle: .file)
    }
}

struct OrbitWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "OrbitWidget",
                            provider: OrbitTimelineProvider()) { entry in
            if #available(iOS 17.0, *) {
                OrbitWidgetView(entry: entry)
                    .containerBackground(.fill.tertiary, for: .widget)
            } else {
                OrbitWidgetView(entry: entry)
            }
        }
        .configurationDisplayName("Orbit")
        .description("VPN 状态与累计流量")
        .supportedFamilies([.systemSmall, .systemMedium])
    }
}

@main
struct OrbitWidgetBundle: WidgetBundle {
    var body: some Widget { OrbitWidget() }
}
