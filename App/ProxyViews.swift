import SwiftUI

/// 策略页：策略组与节点列表、延迟着色、点选切换（select 组）、
/// 按组/全部测速、搜索、按延迟排序、节点详情。
struct ProxyListView: View {
    @EnvironmentObject var state: AppState
    @State private var searchText = ""
    @State private var sortByLatency = false
    @State private var detailNode: ProxyNode?

    var body: some View {
        NavigationStack {
            List {
                if state.profile.groups.isEmpty && state.profile.proxies.isEmpty {
                    EmptyStateView(systemImage: "point.3.connected.trianglepath.dotted",
                                   title: "没有节点或策略组",
                                   message: "到「配置」页导入或编辑配置后，这里会显示策略组与节点。")
                }
                if !state.profile.panels.isEmpty {
                    Section("信息面板") {
                        ForEach(state.profile.panels) { panel in
                            panelRow(panel)
                        }
                    }
                }
                ForEach(filteredGroups) { group in
                    groupSection(group)
                }
                if !filteredNodes.isEmpty {
                    Section("全部节点（\(filteredNodes.count)）") {
                        ForEach(sortedNodes(filteredNodes)) { node in
                            nodeRow(node, group: nil)
                        }
                    }
                }
                if let at = state.lastLatencyTestAt {
                    Section {
                        Text("上次测速：\(at.formatted(date: .omitted, time: .standard))（模式：\(SharedConfig.latencyMode().displayName)）")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            }
            .navigationTitle("策略")
            .searchable(text: $searchText, prompt: "搜索节点或策略组")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Menu {
                        Picker("排序", selection: $sortByLatency) {
                            Text("配置顺序").tag(false)
                            Text("延迟优先").tag(true)
                        }
                    } label: {
                        Image(systemName: "arrow.up.arrow.down")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    if state.isTestingLatencies {
                        ProgressView()
                    } else {
                        Button("全部测速") { Task { await state.testAllNodes() } }
                    }
                }
            }
            .onAppear { state.refreshLatencies() }
            .sheet(item: $detailNode) { node in
                NodeDetailView(node: node)
            }
        }
    }

    @ViewBuilder
    private func panelRow(_ panel: PanelRule) -> some View {
        let result = state.scriptScheduler.panelResults[panel.name]
        VStack(alignment: .leading, spacing: 3) {
            HStack {
                Text(result?.panelTitle ?? panel.title ?? panel.name)
                    .font(.subheadline.weight(.medium))
                Spacer()
                if panel.scriptName != nil {
                    Button {
                        Task {
                            _ = await state.scriptScheduler.runPanel(
                                panel: panel, profile: state.profile)
                        }
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .buttonStyle(.borderless)
                }
            }
            if let content = result?.panelContent ?? panel.content {
                Text(content).font(.caption).foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }

    // MARK: - 策略组

    @ViewBuilder
    private func groupSection(_ group: ProxyGroup) -> some View {
        Section {
            ForEach(sortedMembers(group), id: \.self) { member in
                memberRow(member, group: group)
            }
            if group.members.isEmpty {
                Text(group.policyPath != nil ? "订阅节点尚未拉取，刷新远程资源后显示"
                                             : "该组暂无成员")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        } header: {
            HStack(spacing: 6) {
                Text(group.name)
                    .font(.subheadline.bold())
                    .foregroundStyle(.primary)
                KindBadge(text: group.kind.rawValue)
                Spacer()
                if state.testingGroups.contains(group.name) {
                    ProgressView().controlSize(.small)
                } else {
                    Button("测速") { Task { await state.testGroup(group) } }
                        .font(.caption)
                        .textCase(nil)
                        .controlSize(.small)
                        .liquidGlassButtonStyle()
                }
            }
        } footer: {
            groupFooter(group)
        }
    }

    @ViewBuilder
    private func groupFooter(_ group: ProxyGroup) -> some View {
        let resolved = state.resolvedNodeName(policy: group.name)
        switch group.kind {
        case .select:
            Text("点选成员切换；当前预计出口：\(resolved)")
        case .urlTest:
            Text("自动选择延迟最低的成员；当前预计出口：\(resolved)")
        case .fallback:
            Text("自动选择第一个可达的成员；当前预计出口：\(resolved)")
        case .loadBalance:
            Text("在可用成员间轮询分发流量")
        case .smart:
            Text("按延迟加权选优（近似实现）；当前预计出口：\(resolved)")
        case .subnet:
            Text("按网络条件选择成员；当前预计出口：\(resolved)")
        }
    }

    @ViewBuilder
    private func memberRow(_ member: String, group: ProxyGroup) -> some View {
        let isSelected = group.kind == .select && state.selections[group.name] == member
        let isResolved = group.kind != .select
            && state.resolvedNodeName(policy: group.name) == member
        Button {
            if group.kind == .select {
                state.select(group: group.name, member: member)
            } else if let node = state.profile.proxy(named: member) {
                detailNode = node
            }
        } label: {
            HStack(spacing: 10) {
                Image(systemName: (isSelected || isResolved)
                      ? "checkmark.circle.fill" : "circle")
                    .foregroundStyle((isSelected || isResolved) ? Color.accentColor : Color.secondary.opacity(0.4))
                VStack(alignment: .leading, spacing: 2) {
                    Text(member)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let node = state.profile.proxy(named: member), let host = node.host {
                        Text("\(host):\(node.port.map(String.init) ?? "")")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    } else if state.profile.group(named: member) != nil {
                        Text("策略组 → \(state.resolvedNodeName(policy: member))")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer()
                if let node = state.profile.proxy(named: member) {
                    KindBadge(text: node.kind.rawValue)
                    if node.kind != .direct && node.kind != .reject {
                        LatencyPill(ms: state.latencies[member])
                    }
                }
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .listRowBackground((isSelected || isResolved)
                           ? Color.accentColor.opacity(0.08) : Color.clear)
    }

    private func nodeRow(_ node: ProxyNode, group: ProxyGroup?) -> some View {
        Button {
            detailNode = node
        } label: {
            HStack(spacing: 10) {
                VStack(alignment: .leading, spacing: 2) {
                    Text(node.name).foregroundStyle(.primary).lineLimit(1)
                    if let host = node.host {
                        Text("\(host):\(node.port.map(String.init) ?? "")")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer()
                KindBadge(text: node.kind.rawValue)
                LatencyPill(ms: state.latencies[node.name])
                Image(systemName: "chevron.right")
                    .font(.caption2)
                    .foregroundStyle(.secondary)
            }
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
    }

    // MARK: - 过滤与排序

    private var filteredGroups: [ProxyGroup] {
        guard !searchText.isEmpty else { return state.profile.groups }
        return state.profile.groups.filter { group in
            group.name.localizedCaseInsensitiveContains(searchText)
                || group.members.contains { $0.localizedCaseInsensitiveContains(searchText) }
        }
    }

    private var filteredNodes: [ProxyNode] {
        guard !searchText.isEmpty else { return state.profile.proxies }
        return state.profile.proxies.filter {
            $0.name.localizedCaseInsensitiveContains(searchText)
                || ($0.host ?? "").localizedCaseInsensitiveContains(searchText)
        }
    }

    private func sortedMembers(_ group: ProxyGroup) -> [String] {
        let members = searchText.isEmpty || group.name.localizedCaseInsensitiveContains(searchText)
            ? group.members
            : group.members.filter { $0.localizedCaseInsensitiveContains(searchText) }
        guard sortByLatency else { return members }
        return members.sorted {
            (state.latencies[$0] ?? Int.max) < (state.latencies[$1] ?? Int.max)
        }
    }

    private func sortedNodes(_ nodes: [ProxyNode]) -> [ProxyNode] {
        guard sortByLatency else { return nodes }
        return nodes.sorted {
            (state.latencies[$0.name] ?? Int.max) < (state.latencies[$1.name] ?? Int.max)
        }
    }
}

/// 节点详情：协议、地址与非敏感参数（密码/uuid 等不展示明文）。
struct NodeDetailView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let node: ProxyNode

    private var visibleOptions: [(key: String, value: String)] {
        let sensitive = ["password", "uuid", "psk", "token",
                         "private-key", "preshared-key",
                         "wg-private-key", "wg-peers",
                         "ts-auth-key", "ts-machine-key",
                         "ts-node-key", "ts-disco-key",
                         "certificate", "subscription-url",
                         "client-random-auth-key"]
        return node.options
            .filter { !sensitive.contains($0.key.lowercased()) }
            .sorted { $0.key < $1.key }
            .map { (key: $0.key, value: $0.value) }
    }

    var body: some View {
        NavigationStack {
            List {
                Section("节点") {
                    LabeledContent("名称", value: node.name)
                    LabeledContent("协议", value: node.kind.rawValue.uppercased())
                    if let host = node.host {
                        LabeledContent("服务器", value: host)
                    }
                    if let port = node.port {
                        LabeledContent("端口", value: String(port))
                    }
                    if let username = node.username {
                        LabeledContent("用户名", value: username)
                    }
                    HStack {
                        Text("延迟")
                        Spacer()
                        LatencyPill(ms: state.latencies[node.name])
                    }
                }
                if !visibleOptions.isEmpty {
                    Section("参数") {
                        ForEach(visibleOptions, id: \.key) { option in
                            LabeledContent(option.key, value: option.value)
                        }
                    }
                }
                Section {
                    Button {
                        Task { await state.testAllNodes() }
                    } label: {
                        HStack {
                            Label("重新测速全部节点", systemImage: "speedometer")
                            Spacer()
                            if state.isTestingLatencies { ProgressView() }
                        }
                    }
                    .disabled(state.isTestingLatencies)
                } footer: {
                    Text("延迟为到节点服务器的 TCP 握手耗时；端口可达但代理认证失败时仍会显示延迟。")
                }
            }
            .navigationTitle(node.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}
