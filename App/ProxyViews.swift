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
                                   message: "到「配置」页导入或编辑配置后，这里会显示策略组与节点。",
                                   tint: .teal)
                } else if !searchText.isEmpty, filteredGroups.isEmpty,
                          filteredNodes.isEmpty {
                    EmptyStateView(systemImage: "magnifyingglass",
                                   title: "没有匹配的节点",
                                   message: "换个关键词试试，或清除搜索查看全部策略组与节点。",
                                   tint: .teal,
                                   actionTitle: "清除搜索") { searchText = "" }
                }
                ForEach(filteredGroups) { group in
                    groupSection(group)
                }
                if !filteredNodes.isEmpty {
                    Section {
                        ForEach(sortedNodes(filteredNodes)) { node in
                            nodeRow(node, group: nil)
                        }
                    } header: {
                        OrbitSectionHeader(title: "全部节点",
                                           systemImage: "server.rack",
                                           count: filteredNodes.count,
                                           tint: .teal)
                    }
                }
                if let at = state.lastLatencyTestAt {
                    Section {
                        HStack(spacing: 8) {
                            Image(systemName: "clock")
                                .foregroundStyle(.secondary)
                            Text("上次测速：\(at.formatted(date: .omitted, time: .standard))（模式：\(SharedConfig.latencyMode().displayName)）")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                    }
                }
            }
            .orbitListStyle(accent: .teal)
            .animation(.spring(response: 0.4, dampingFraction: 0.85),
                       value: sortByLatency)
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
                        Image(systemName: sortByLatency
                              ? "arrow.up.arrow.down.circle.fill"
                              : "arrow.up.arrow.down")
                    }
                    .accessibilityLabel("排序方式")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    if state.isTestingLatencies {
                        ProgressView().controlSize(.small)
                    } else {
                        Button("全部测速") { Task { await state.testAllNodes() } }
                    }
                }
            }
            .onAppear { state.refreshLatencies() }
            .sheet(item: $detailNode) { node in
                NodeDetailView(node: node)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
        }
    }

    // MARK: - 策略组

    @ViewBuilder
    private func groupSection(_ group: ProxyGroup) -> some View {
        Section {
            ForEach(sortedMembers(group), id: \.self) { member in
                memberRow(member, group: group)
            }
            if group.members.isEmpty {
                HStack(spacing: 8) {
                    Image(systemName: "tray")
                        .foregroundStyle(.secondary)
                    Text(group.policyPath != nil ? "订阅节点尚未拉取，刷新远程资源后显示"
                                                 : "该组暂无成员")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .padding(.vertical, 2)
            }
        } header: {
            HStack(spacing: 7) {
                Image(systemName: "square.stack.3d.up.fill")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(OrbitTheme.accent)
                Text(group.name)
                    .font(.subheadline.weight(.bold))
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                KindBadge(text: group.kind.rawValue)
                Spacer()
                if state.testingGroups.contains(group.name) {
                    ProgressView().controlSize(.small)
                } else {
                    Button {
                        Task { await state.testGroup(group) }
                    } label: {
                        Label("测速", systemImage: "speedometer")
                    }
                    .font(.caption.weight(.medium))
                    .textCase(nil)
                    .controlSize(.small)
                    .liquidGlassButtonStyle()
                }
            }
            .textCase(nil)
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
                    .font(.title3)
                    .symbolRenderingMode(.hierarchical)
                    .foregroundStyle((isSelected || isResolved)
                                     ? OrbitTheme.accent
                                     : Color.secondary.opacity(0.45))
                    .animation(.spring(response: 0.35, dampingFraction: 0.7),
                               value: isSelected || isResolved)
                VStack(alignment: .leading, spacing: 2) {
                    Text(member)
                        .fontWeight((isSelected || isResolved) ? .semibold : .regular)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let node = state.profile.proxy(named: member), let host = node.host {
                        Text("\(host):\(node.port.map(String.init) ?? "")")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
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
            .padding(.vertical, 2)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .contextMenu {
            if let node = state.profile.proxy(named: member) {
                Button {
                    detailNode = node
                } label: {
                    Label("查看节点详情", systemImage: "info.circle")
                }
            }
        }
        .orbitRowBackground(selected: isSelected || isResolved)
        .animation(.easeInOut(duration: 0.25), value: isSelected || isResolved)
        .accessibilityAddTraits((isSelected || isResolved) ? .isSelected : [])
    }

    private func nodeRow(_ node: ProxyNode, group: ProxyGroup?) -> some View {
        Button {
            detailNode = node
        } label: {
            HStack(spacing: 10) {
                OrbitIconBadge(systemImage: "server.rack", tint: .teal, size: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text(node.name)
                        .fontWeight(.medium)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let host = node.host {
                        Text("\(host):\(node.port.map(String.init) ?? "")")
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                Spacer()
                KindBadge(text: node.kind.rawValue)
                LatencyPill(ms: state.latencies[node.name])
                Image(systemName: "chevron.right")
                    .font(.caption2.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(.vertical, 2)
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
                Section {
                    HStack(spacing: 14) {
                        OrbitIconBadge(systemImage: "server.rack",
                                       tint: .teal, size: 48)
                        VStack(alignment: .leading, spacing: 5) {
                            Text(node.name)
                                .font(.headline)
                                .lineLimit(2)
                            HStack(spacing: 6) {
                                KindBadge(text: node.kind.rawValue)
                                LatencyPill(ms: state.latencies[node.name])
                            }
                        }
                        Spacer()
                    }
                    .padding(16)
                    .frame(maxWidth: 760, alignment: .leading)
                    .orbitCard(tint: Color.teal.opacity(0.28))
                    .frame(maxWidth: .infinity)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                              bottom: 6, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                }
                Section {
                    LabeledContent("名称", value: node.name)
                    HStack {
                        Text("协议")
                        Spacer()
                        KindBadge(text: node.kind.rawValue)
                    }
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
                } header: {
                    OrbitSectionHeader(title: "节点", systemImage: "server.rack",
                                       tint: .teal)
                } footer: {
                    Text("延迟口径见「设置 > 连接与测速」；重新测速在策略页右上「全部测速」。密码、UUID 等敏感参数不在此展示。")
                }
                if !visibleOptions.isEmpty {
                    Section {
                        ForEach(visibleOptions, id: \.key) { option in
                            LabeledContent(option.key, value: option.value)
                        }
                    } header: {
                        OrbitSectionHeader(title: "参数",
                                           systemImage: "slider.horizontal.3",
                                           count: visibleOptions.count,
                                           tint: .gray)
                    }
                }
            }
            .orbitListStyle(accent: .teal)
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
