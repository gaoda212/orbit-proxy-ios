import WidgetKit
import SwiftUI
import NetworkExtension

/// Orbit 小组件：VPN 状态、当前节点、策略组、出站模式与累计流量。
///
/// 数据全部来自 App Group（无需主 App 额外接线）：
/// - 流量：TrafficStore 累计（Core/TrafficLog.swift 单独编入本 target）；
/// - 模式/策略组选择/延迟表：直接读 App Group
///   UserDefaults 的既有键（outboundMode / groupSelections /
///   nodeLatencies）；策略组结构读主 App 发布的非敏感快照
///   （WidgetSnapshotStore，生效配置含模块合并结果）。
///   配置文本已加密落盘，本 target 无解密层，不能再直接
///   读 profileText（只能读到密文）；仅当快照不存在
///   （旧版本升级未打开主 App）时回退旧明文解析。
/// - 连接状态：NETunnelProviderManager（需 networkextension
///   entitlement 与主 App 一致，见 Widget.entitlements 接线说明；
///   无权限时 connected 恒为 false，其余字段不受影响）。
/// iOS 17+ 小组件内按钮可直接开关 VPN（ToggleOrbitWidgetIntent）。

struct OrbitEntry: TimelineEntry {
    let date: Date
    let connected: Bool
    let upload: Int64
    let download: Int64
    let modeTitle: String
    let groupName: String?
    let nodeName: String
    let latencyMs: Int?
}

struct OrbitTimelineProvider: TimelineProvider {
    func placeholder(in context: Context) -> OrbitEntry {
        OrbitEntry(date: Date(), connected: true,
                   upload: 12_000_000, download: 86_000_000,
                   modeTitle: "按规则", groupName: "Proxy",
                   nodeName: "HK", latencyMs: 42)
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
                ($0.protocolConfiguration
                    as? NETunnelProviderProtocol)?
                    .providerBundleIdentifier
                    == SharedConstants.tunnelBundleID
                    && $0.connection.status == .connected
            }
        }
        let defaults = UserDefaults(suiteName: SharedConstants.appGroup)
        let mode = defaults?.string(forKey: "outboundMode") ?? "rule"
        let selections = defaults?.dictionary(forKey: "groupSelections")
            as? [String: String] ?? [:]
        var latencies: [String: Int] = [:]
        if let data = defaults?.data(forKey: "nodeLatencies"),
           let decoded = try? JSONDecoder().decode(
               [String: Int].self, from: data) {
            latencies = decoded
        }
        let snapshot = WidgetSnapshotStore.loadGroups()
        let groups: [WidgetGroupParser.Group]
        if !snapshot.isEmpty {
            groups = snapshot.map {
                WidgetGroupParser.Group(
                    name: $0.name, kind: $0.kind,
                    members: $0.members,
                    options: $0.defaultPolicy.map {
                        ["default": $0]
                    } ?? [:])
            }
        } else {
            // 旧版本回退：profileText 尚为明文时解析。
            let profileText = defaults?.string(
                forKey: "profileText") ?? ""
            groups = WidgetGroupParser.parse(profileText)
        }
        let resolved = WidgetGroupParser.resolveCurrentNode(
            groups: groups, selections: selections,
            latencies: latencies)
        return OrbitEntry(
            date: Date(), connected: connected,
            upload: totals.upload, download: totals.download,
            modeTitle: Self.modeTitle(mode),
            groupName: resolved.groupName,
            nodeName: resolved.nodeName,
            latencyMs: latencies[resolved.nodeName])
    }

    static func modeTitle(_ mode: String) -> String {
        switch mode {
        case "direct": return "全部直连"
        case "global-proxy": return "全局代理"
        default: return "按规则"
        }
    }
}

// MARK: - 最小化策略组解析（仅 [Proxy Group] 段）

enum WidgetGroupParser {
    struct Group {
        var name: String
        var kind: String
        var members: [String]
        var options: [String: String]
    }

    static func parse(_ profileText: String) -> [Group] {
        var groups: [Group] = []
        var inGroupSection = false
        for rawLine in profileText.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("[") {
                inGroupSection = line.lowercased() == "[proxy group]"
                continue
            }
            guard inGroupSection, !line.isEmpty,
                  !line.hasPrefix("#"), !line.hasPrefix(";"),
                  !line.hasPrefix("//"),
                  let equal = line.firstIndex(of: "=") else { continue }
            let name = String(line[..<equal])
                .trimmingCharacters(in: .whitespaces)
            let rest = String(line[line.index(after: equal)...])
            let tokens = rest.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            guard !name.isEmpty, let kind = tokens.first else { continue }
            var members: [String] = []
            var options: [String: String] = [:]
            for token in tokens.dropFirst() {
                if let sep = token.firstIndex(of: "=") {
                    let key = String(token[..<sep])
                        .trimmingCharacters(in: .whitespaces)
                        .lowercased()
                    let value = String(token[token.index(after: sep)...])
                        .trimmingCharacters(in: .whitespaces)
                    options[key] = value
                } else {
                    members.append(token)
                }
            }
            groups.append(Group(name: name, kind: kind.lowercased(),
                                members: members, options: options))
        }
        return groups
    }

    /// 主策略组（第一个 select）与当前预计出口节点，
    /// 口径与 AppState/OrbitIntents 一致。
    static func resolveCurrentNode(
        groups: [Group], selections: [String: String],
        latencies: [String: Int]
    ) -> (groupName: String?, nodeName: String) {
        guard let main = groups.first(where: { $0.kind == "select" })
        else { return (nil, "DIRECT") }
        let node = resolve(policy: main.name, groups: groups,
                           selections: selections,
                           latencies: latencies, visited: [])
        return (main.name, node)
    }

    private static func resolve(
        policy: String, groups: [Group],
        selections: [String: String], latencies: [String: Int],
        visited: Set<String>
    ) -> String {
        guard let group = groups.first(where: { $0.name == policy }),
              !visited.contains(group.name) else {
            return policy
        }
        var visited = visited
        visited.insert(group.name)
        func resolveMember(_ member: String) -> String {
            resolve(policy: member, groups: groups,
                    selections: selections, latencies: latencies,
                    visited: visited)
        }
        func firstMember() -> String {
            group.members.first.map(resolveMember) ?? "DIRECT"
        }
        // 组内具体节点（成员不是组名者）展开一层即可满足小组件展示；
        // 嵌套组在 url-test 时以组名为候选、无延迟数据则自然落选。
        let leafMembers = group.members.filter { member in
            !groups.contains { $0.name == member }
        }
        switch group.kind {
        case "select":
            // 选择已不在成员中（配置改过）时回退首成员，
            // 不展示已不存在的节点名。
            let selected = selections[group.name]
            let member = (selected != nil
                    && group.members.contains(selected!))
                ? selected!
                : group.members.first ?? "DIRECT"
            return resolveMember(member)
        case "url-test", "smart":
            if let best = leafMembers
                .filter({ latencies[$0] != nil })
                .min(by: { (latencies[$0] ?? .max)
                           < (latencies[$1] ?? .max) }) {
                return best
            }
            return firstMember()
        case "fallback":
            if let first = leafMembers.first(where: {
                latencies[$0] != nil
            }) {
                return first
            }
            return firstMember()
        case "subnet", "ssid":
            let fallback = group.options["default"]
            let member = (fallback != nil
                    && group.members.contains(fallback!))
                ? fallback!
                : group.members.first ?? "DIRECT"
            return resolveMember(member)
        default: // load-balance 等
            return firstMember()
        }
    }
}

// MARK: - 视图（液态玻璃语义：系统容器背景 + 语义色，不自绘仿玻璃）

struct OrbitWidgetView: View {
    var entry: OrbitEntry
    @Environment(\.widgetFamily) private var family

    var body: some View {
        switch family {
        case .accessoryCircular:
            ZStack {
                AccessoryWidgetBackground()
                Image(systemName: entry.connected
                      ? "shield.fill" : "shield.slash")
                    .font(.title3)
            }
        case .accessoryRectangular:
            VStack(alignment: .leading, spacing: 2) {
                HStack(spacing: 4) {
                    Image(systemName: entry.connected
                          ? "shield.fill" : "shield.slash")
                    Text(entry.connected ? "Orbit 已连接" : "Orbit 未连接")
                        .font(.headline)
                        .lineLimit(1)
                }
                Text("\(entry.nodeName) · \(entry.modeTitle)")
                    .font(.caption)
                    .lineLimit(1)
                Text("↑ \(Self.format(entry.upload)) "
                     + "↓ \(Self.format(entry.download))")
                    .font(.caption2)
                    .lineLimit(1)
            }
            .frame(maxWidth: .infinity, maxHeight: .infinity,
                   alignment: .leading)
        case .accessoryInline:
            Label("\(entry.nodeName) · \(entry.modeTitle)",
                  systemImage: entry.connected
                      ? "shield.fill" : "shield.slash")
        case .systemMedium:
            mediumView
        default:
            smallView
        }
    }

    private var statusHeader: some View {
        HStack(spacing: 6) {
            statusIcon
            Text(entry.connected ? "已连接" : "未连接")
                .font(.headline)
            Spacer()
            modeCapsule
        }
    }

    /// iOS 17+ 点按直接开关 VPN；低版本仅展示状态图标。
    @ViewBuilder
    private var statusIcon: some View {
        if #available(iOS 17.0, *) {
            Button(intent: ToggleOrbitWidgetIntent()) {
                // 图标档 36×36 命中区（小组件内放不下 44，
                // 至少不再是裸图标小目标）+ 平涂圆底。
                Image(systemName: entry.connected
                      ? "shield.fill" : "shield.slash")
                    .font(.body.weight(.semibold))
                    .foregroundStyle(entry.connected
                                     ? Color.green : Color.secondary)
                    .frame(width: 36, height: 36)
                    .background(Circle().fill(
                        (entry.connected ? Color.green
                                         : Color.secondary)
                            .opacity(0.14)))
                    .contentShape(Circle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel(entry.connected
                                ? "断开 Orbit" : "连接 Orbit")
        } else {
            Image(systemName: entry.connected
                  ? "shield.fill" : "shield.slash")
                .foregroundStyle(entry.connected
                                 ? Color.green : Color.secondary)
        }
    }

    private var modeCapsule: some View {
        Text(entry.modeTitle)
            .font(.caption2.weight(.semibold))
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(Capsule().fill(Color.indigo.opacity(0.16)))
            .foregroundStyle(Color.indigo)
    }

    private var nodeLine: some View {
        HStack(spacing: 6) {
            Image(systemName: "point.3.connected.trianglepath.dotted")
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(entry.nodeName)
                .font(.subheadline.weight(.semibold))
                .lineLimit(1)
            if let latencyMs = entry.latencyMs {
                Text("\(latencyMs) ms")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .padding(.horizontal, 6)
                    .padding(.vertical, 2)
                    .background(Capsule().fill(
                        latencyColor(latencyMs).opacity(0.16)))
                    .foregroundStyle(latencyColor(latencyMs))
            }
        }
    }

    private var smallView: some View {
        VStack(alignment: .leading, spacing: 7) {
            statusHeader
            nodeLine
            if let groupName = entry.groupName {
                Text("策略组 \(groupName)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer(minLength: 0)
            Text("↑ \(Self.format(entry.upload))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(Color.orange)
            Text("↓ \(Self.format(entry.download))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(Color.green)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity,
               alignment: .leading)
        .padding()
    }

    private var mediumView: some View {
        HStack(alignment: .top, spacing: 14) {
            VStack(alignment: .leading, spacing: 7) {
                statusHeader
                nodeLine
                if let groupName = entry.groupName {
                    Text("策略组 \(groupName)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 0)
                Text("更新于 \(entry.date.formatted(date: .omitted, time: .shortened))")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            Divider()
            VStack(alignment: .leading, spacing: 8) {
                trafficRow(title: "上行", bytes: entry.upload,
                           systemImage: "arrow.up", tint: .orange)
                trafficRow(title: "下行", bytes: entry.download,
                           systemImage: "arrow.down", tint: .green)
                Spacer(minLength: 0)
                Text(entry.connected
                     ? "点按盾牌可断开" : "点按盾牌可连接")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity, alignment: .leading)
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity,
               alignment: .leading)
        .padding()
    }

    private func trafficRow(title: String, bytes: Int64,
                            systemImage: String, tint: Color) -> some View {
        HStack(spacing: 6) {
            Image(systemName: systemImage)
                .font(.caption.weight(.bold))
                .foregroundStyle(tint)
            VStack(alignment: .leading, spacing: 1) {
                Text(title)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Text(Self.format(bytes))
                    .font(.subheadline.monospacedDigit().weight(.semibold))
                    .lineLimit(1)
            }
        }
    }

    private func latencyColor(_ ms: Int) -> Color {
        ms < 200 ? .green : (ms < 500 ? .orange : .red)
    }

    static func format(_ bytes: Int64) -> String {
        ByteCountFormatter.string(
            fromByteCount: max(0, bytes), countStyle: .file)
    }
}

struct OrbitWidget: Widget {
    var body: some WidgetConfiguration {
        StaticConfiguration(kind: "OrbitWidget",
                            provider: OrbitTimelineProvider()) { entry in
            if #available(iOS 17.0, *) {
                OrbitWidgetView(entry: entry)
                    .containerBackground(for: .widget) {
                        LinearGradient(
                            colors: [Color.indigo.opacity(0.20),
                                     Color.teal.opacity(0.10)],
                            startPoint: .topLeading,
                            endPoint: .bottomTrailing)
                    }
            } else {
                OrbitWidgetView(entry: entry)
            }
        }
        .configurationDisplayName("Orbit")
        .description("VPN 状态、当前节点、模式与累计流量")
        .supportedFamilies([.systemSmall, .systemMedium,
                            .accessoryRectangular, .accessoryCircular,
                            .accessoryInline])
    }
}

@main
struct OrbitWidgetBundle: WidgetBundle {
    var body: some Widget {
        OrbitWidget()
        // Live Activity（iOS 16.1+）与控制中心控件（iOS 18+）
        // 按系统版本注册，低版本部署目标下自动跳过。
        if #available(iOS 16.1, *) {
            OrbitLiveActivity()
        }
        if #available(iOS 18.0, *) {
            OrbitControlWidget()
        }
    }
}
