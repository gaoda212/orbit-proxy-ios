import SwiftUI
import UIKit

/// 策略页：策略组与节点的唯一主入口（首页/配置页只做快捷
/// 跳转到这里，不另设一套组/节点编辑菜单）。策略组与节点列表、
/// 地区标识（国旗/协议图标）、延迟 ms + 延迟条、点选切换
/// （select 组）、组头与右上「全部测速」、搜索、按延迟排序、
/// 节点详情。
/// 菜单口径：右上大玻璃「+」只管新增/导入（新增节点/导入
/// 节点/订阅导入/新增策略组，名称 = 目标页标题）；「管理
/// 节点」是批量删除不是新增，只在顶部提示条留一个入口，
/// 不与「+」重复。每行可见铅笔编辑钮 + 左滑（编辑/删除）+
/// 长按菜单三处口径一致；表单/详情走 sheet，列表 push 只
/// 发生在 embedded 复用时由宿主页承担。
/// embedded=true 时不自带 NavigationStack，供首页/配置页 push 复用。
struct ProxyListView: View {
    var embedded = false
    @EnvironmentObject var state: AppState
    @State private var searchText = ""
    @State private var sortByLatency = false
    @State private var detailNode: ProxyNode?
    @State private var editingNode: ProxyNode?
    @State private var showNewNode = false
    @State private var showImportNodes = false
    @State private var showSubscriptionImport = false
    @State private var editingGroup: ProxyGroup?
    @State private var showNewGroup = false
    @State private var deletingNode: ProxyNode?
    @State private var deletingGroup: ProxyGroup?
    @State private var editError: String?
    @State private var hideUnreachable = false
    @State private var showNodeManager = false

    var body: some View {
        Group {
            if embedded {
                content
            } else {
                NavigationStack { content }
            }
        }
    }

    private var content: some View {
            List {
                hintSection
                if state.profile.groups.isEmpty && state.profile.proxies.isEmpty {
                    EmptyStateView(systemImage: "point.3.connected.trianglepath.dotted",
                                   title: "没有节点或策略组",
                                   message: "先订阅导入或新增一个节点，策略组与节点会显示在这里；分享链接批量导入在右上「+ > 导入节点」。",
                                   tint: .teal,
                                   actionTitle: "订阅导入",
                                   secondaryActionTitle: "新增节点",
                                   secondaryAction: { showNewNode = true },
                                   action: { showSubscriptionImport = true })
                } else if !searchText.isEmpty, filteredGroups.isEmpty,
                          filteredNodes.isEmpty {
                    EmptyStateView(systemImage: "magnifyingglass",
                                   title: "没有匹配的策略组或节点",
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
                        Toggle("隐藏不可达", isOn: $hideUnreachable)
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
                        // 工具栏按钮走系统尺寸/玻璃，不自写字号与
                        // controlSize（按钮尺寸规范只管行内/整行）。
                        Button {
                            Task { await state.testAllNodes() }
                        } label: {
                            Label("全部测速", systemImage: "speedometer")
                        }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button {
                            showNewNode = true
                        } label: {
                            Label("新增节点", systemImage: "plus")
                        }
                        Button {
                            showImportNodes = true
                        } label: {
                            Label("导入节点", systemImage: "link.badge.plus")
                        }
                        Button {
                            showSubscriptionImport = true
                        } label: {
                            Label("订阅导入",
                                  systemImage: "arrow.down.circle")
                        }
                        Divider()
                        Button {
                            showNewGroup = true
                        } label: {
                            Label("新增策略组",
                                  systemImage: "square.stack.3d.up.badge.plus")
                        }
                    } label: {
                        OrbitGlassPlusLabel(tint: .teal)
                    }
                    .accessibilityLabel("新增节点、导入节点、订阅导入或新增策略组")
                }
            }
            .onAppear { state.refreshLatencies() }
            .sheet(item: $detailNode) { node in
                NodeDetailView(node: node)
                    .environmentObject(state)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(item: $editingNode) { node in
                NodeEditorView(editing: node).environmentObject(state)
            }
            .sheet(isPresented: $showNewNode) {
                NodeEditorView(editing: nil).environmentObject(state)
            }
            .sheet(isPresented: $showImportNodes) {
                ImportNodesView().environmentObject(state)
            }
            .sheet(isPresented: $showSubscriptionImport) {
                SubscriptionImportView()
                    .environmentObject(state)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(item: $editingGroup) { group in
                GroupEditorView(editing: group).environmentObject(state)
            }
            .sheet(isPresented: $showNewGroup) {
                GroupEditorView(editing: nil).environmentObject(state)
            }
            .sheet(isPresented: $showNodeManager) {
                NodeManagerView().environmentObject(state)
            }
            .overlay(alignment: .bottom) {
                if state.undoText != nil {
                    HStack(spacing: 8) {
                        Text(state.undoLabel ?? "已删除")
                            .font(.subheadline.weight(.medium))
                            .lineLimit(1)
                            .truncationMode(.tail)
                        Spacer(minLength: 4)
                        OrbitCapsuleButton(title: "撤销",
                                           prominent: true) {
                            state.performUndo()
                        }
                        OrbitIconButton(systemImage: "xmark",
                                        label: "关闭撤销提示") {
                            state.clearUndo()
                        }
                    }
                    .padding(.horizontal, 16)
                    .padding(.vertical, 8)
                    .liquidGlassCapsule(interactive: true)
                    .padding(.horizontal, 16)
                    .padding(.bottom, 12)
                    .transition(.move(edge: .bottom).combined(with: .opacity))
                }
            }
            .animation(.spring(response: 0.4, dampingFraction: 0.85),
                       value: state.undoText != nil)
            .sheet(item: $deletingNode) { node in
                DeletePolicyView(name: node.name, isGroup: false)
                    .environmentObject(state)
                    .presentationDetents([.medium, .large])
            }
            .sheet(item: $deletingGroup) { group in
                DeletePolicyView(name: group.name, isGroup: true)
                    .environmentObject(state)
                    .presentationDetents([.medium, .large])
            }
            .alert("提示", isPresented: Binding(
                get: { editError != nil },
                set: { if !$0 { editError = nil } })) {
                Button("好", role: .cancel) { editError = nil }
            } message: {
                Text(editError ?? "")
            }
    }

    /// 操作提示条：铅笔/左滑/右上 + 三种编辑方式一次说清；
    /// 「管理节点」（多选删除）的唯一入口也在这里，不进「+」菜单。
    private var hintSection: some View {
        Section {
            HStack(spacing: 8) {
                Image(systemName: "hand.tap.fill")
                    .foregroundStyle(.teal)
                Text("点铅笔编辑 · 左滑删除 · 右上 + 新增/导入")
                    .font(.footnote.weight(.medium))
                    .lineLimit(2)
                Spacer(minLength: 4)
                OrbitCapsuleButton(title: "管理节点",
                                   systemImage: "checklist",
                                   tint: .teal) {
                    showNodeManager = true
                }
            }
            .padding(.horizontal, 14)
            .padding(.vertical, 10)
            .liquidGlassCapsule(tint: Color.teal.opacity(0.25),
                                interactive: true)
            .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                      bottom: 2, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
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
                    Spacer(minLength: 4)
                    if group.policyPath == nil {
                        OrbitCapsuleButton(title: "编辑策略组",
                                           systemImage: "pencil") {
                            editingGroup = group
                        }
                    }
                }
                .padding(.vertical, 2)
            }
        } header: {
            groupHeader(group)
        } footer: {
            groupFooter(group)
        }
    }

    /// 组头一行：组名 + 类型徽标 + 等高胶囊操作（高 32，
    /// OrbitCapsuleButton，文字 lineLimit(1)+fixedSize 不竖排）。
    /// 「全部测速」prominent 始终可见；宽度不够时先把「编辑」
    /// 收进溢出菜单（…），再不够（大字号/窄分屏）把「用最快」
    /// 与类型徽标也收起，组名截断让位、按钮不被挤压。
    /// 宽屏（iPad/横屏）三胶囊全显。
    private func groupHeader(_ group: ProxyGroup) -> some View {
        ViewThatFits(in: .horizontal) {
            groupHeaderRow(group, mode: .full)
            groupHeaderRow(group, mode: .editOverflow)
            groupHeaderRow(group, mode: .compact)
        }
        .textCase(nil)
    }

    private enum GroupHeaderMode {
        /// 用最快 / 编辑 / 全部测速三胶囊全显（组名完整才选此档）。
        case full
        /// 编辑收进 … 菜单，组名可截断。
        case editOverflow
        /// 用最快与编辑都进 … 菜单、隐藏类型徽标，只保全部测速。
        case compact
    }

    private func groupHeaderRow(_ group: ProxyGroup,
                                mode: GroupHeaderMode) -> some View {
        HStack(spacing: 6) {
            Image(systemName: "square.stack.3d.up.fill")
                .font(.caption.weight(.semibold))
                .foregroundStyle(OrbitTheme.accent)
            Text(group.name)
                .font(.subheadline.weight(.bold))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .truncationMode(.tail)
                // full 档组名按完整宽度参与测量：放不下就落到
                // 下一档（编辑进菜单）而不是挤压按钮；其余档
                // 组名截断、优先保按钮。
                .fixedSize(horizontal: mode == .full, vertical: false)
                .layoutPriority(mode == .full ? 0 : -1)
            if mode != .compact {
                KindBadge(text: group.kind.rawValue)
                    .fixedSize(horizontal: true, vertical: false)
            }
            Spacer(minLength: 4)
            HStack(spacing: 6) {
                if group.kind == .select, mode != .compact {
                    OrbitCapsuleButton(title: "用最快",
                                       systemImage: "bolt.fill") {
                        state.useFastest(group: group)
                    }
                    .accessibilityLabel("用最快，策略组 \(group.name)")
                }
                if mode == .full {
                    OrbitCapsuleButton(title: "编辑",
                                       systemImage: "pencil") {
                        editingGroup = group
                    }
                    .accessibilityLabel("编辑策略组 \(group.name)")
                } else {
                    Menu {
                        if group.kind == .select, mode == .compact {
                            Button {
                                state.useFastest(group: group)
                            } label: {
                                Label("用最快", systemImage: "bolt.fill")
                            }
                        }
                        Button {
                            editingGroup = group
                        } label: {
                            Label("编辑策略组", systemImage: "pencil")
                        }
                    } label: {
                        // Menu 标签不能套 OrbitCapsuleButton（那是
                        // Button），按胶囊同一口径复刻：高 32、
                        // 水平内边距 12、液态玻璃胶囊，与相邻
                        // 胶囊等高一行。
                        Image(systemName: "ellipsis")
                            .font(.footnote.weight(.semibold))
                            .padding(.horizontal, 12)
                            .frame(height: OrbitButtonMetrics.capsuleHeight)
                            .foregroundStyle(OrbitTheme.accent)
                            .liquidGlassCapsule(interactive: true)
                    }
                    .accessibilityLabel("更多操作，策略组 \(group.name)")
                }
                if state.testingGroups.contains(group.name) {
                    // 测试中占位与胶囊等高（32），组头不跳高。
                    HStack(spacing: 5) {
                        ProgressView().controlSize(.small)
                        Text("测试中…")
                            .font(.footnote.weight(.semibold))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                    }
                    .padding(.horizontal, 12)
                    .frame(height: OrbitButtonMetrics.capsuleHeight)
                    .accessibilityLabel("策略组 \(group.name) 测试中")
                } else {
                    OrbitCapsuleButton(title: "全部测速",
                                       systemImage: "speedometer",
                                       prominent: true,
                                       tint: .teal) {
                        Task { await state.testGroup(group) }
                    }
                    .accessibilityLabel("全部测速策略组 \(group.name)")
                }
            }
            .layoutPriority(1)
        }
        .textCase(nil)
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
                // 地区标识：国旗 emoji / 地区码推导，无则协议图标；
                // 选中/预计出口以徽标右下小对勾标示。
                NodeRegionBadge(
                    name: member,
                    kind: state.profile.proxy(named: member)?.kind,
                    selected: isSelected || isResolved)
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
                        latencyColumn(ms: state.latencies[member])
                    }
                }
            }
            .padding(.vertical, 2)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.trailing, 34)
        .overlay(alignment: .trailing) {
            // 可见铅笔编辑钮（不藏长按）：节点进节点编辑，
            // 子策略组进组编辑；DIRECT/REJECT 不可编辑不显示。
            if let node = state.profile.proxy(named: member),
               node.kind != .direct, node.kind != .reject {
                OrbitIconButton(systemImage: "pencil",
                                label: "编辑节点 \(member)",
                                tint: .teal) {
                    editingNode = node
                }
                .offset(x: 6)
            } else if let subgroup = state.profile.group(named: member) {
                OrbitIconButton(systemImage: "pencil",
                                label: "编辑策略组 \(member)") {
                    editingGroup = subgroup
                }
                .offset(x: 6)
            }
        }
        .swipeActions(edge: .trailing) {
            if let node = state.profile.proxy(named: member),
               node.kind != .direct, node.kind != .reject {
                Button(role: .destructive) {
                    deletingNode = node
                } label: {
                    Label("删除", systemImage: "trash")
                }
                Button {
                    editingNode = node
                } label: {
                    Label("编辑", systemImage: "pencil")
                }
                .tint(.blue)
            } else if let subgroup = state.profile.group(named: member) {
                Button(role: .destructive) {
                    deletingGroup = subgroup
                } label: {
                    Label("删除", systemImage: "trash")
                }
                Button {
                    editingGroup = subgroup
                } label: {
                    Label("编辑", systemImage: "pencil")
                }
                .tint(.blue)
            }
        }
        .swipeActions(edge: .leading) {
            if let node = state.profile.proxy(named: member),
               node.kind != .direct, node.kind != .reject {
                Button {
                    Task { await state.testNode(node) }
                } label: {
                    Label("测速", systemImage: "speedometer")
                }
                .tint(.teal)
            }
        }
        .contextMenu {
            if let node = state.profile.proxy(named: member),
               node.kind != .direct, node.kind != .reject {
                nodeActions(node)
            } else if let subgroup = state.profile.group(named: member) {
                Button {
                    editingGroup = subgroup
                } label: {
                    Label("编辑策略组", systemImage: "pencil")
                }
                Button(role: .destructive) {
                    deletingGroup = subgroup
                } label: {
                    Label("删除策略组", systemImage: "trash")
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
                NodeRegionBadge(name: node.name, kind: node.kind)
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
                latencyColumn(ms: state.latencies[node.name])
            }
            .padding(.vertical, 2)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.trailing, 34)
        .overlay(alignment: .trailing) {
            // DIRECT/REJECT 不是可编辑节点，不挂假铅笔入口
            // （与组内成员行口径一致）。
            if node.kind != .direct, node.kind != .reject {
                OrbitIconButton(systemImage: "pencil",
                                label: "编辑节点 \(node.name)",
                                tint: .teal) {
                    editingNode = node
                }
                .offset(x: 6)
            }
        }
        .contextMenu { nodeActions(node) }
        .swipeActions(edge: .trailing) {
            if node.kind != .direct, node.kind != .reject {
                Button(role: .destructive) {
                    deletingNode = node
                } label: {
                    Label("删除", systemImage: "trash")
                }
                Button {
                    editingNode = node
                } label: {
                    Label("编辑", systemImage: "pencil")
                }
                .tint(.blue)
            }
        }
        .swipeActions(edge: .leading) {
            Button {
                Task { await state.testNode(node) }
            } label: {
                Label("测速", systemImage: "speedometer")
            }
            .tint(.teal)
        }
    }

    /// 节点行右侧延迟列：ms 胶囊 + 同色延迟条（颜色分档），
    /// 未测显示「—」与空轨道。
    private func latencyColumn(ms: Int?) -> some View {
        VStack(alignment: .trailing, spacing: 5) {
            LatencyPill(ms: ms)
            LatencyBar(ms: ms)
        }
    }

    @ViewBuilder
    private func nodeActions(_ node: ProxyNode) -> some View {
        if node.kind != .direct, node.kind != .reject {
            Button {
                editingNode = node
            } label: {
                Label("编辑节点", systemImage: "pencil")
            }
            Button {
                duplicateNode(node)
            } label: {
                Label("复制节点", systemImage: "doc.on.doc")
            }
        }
        Button {
            Task { await state.testNode(node) }
        } label: {
            Label("测速", systemImage: "speedometer")
        }
        Button {
            UIPasteboard.general.string =
                SubscriptionImport.surgeLine(for: node)
        } label: {
            Label("复制节点行", systemImage: "doc.on.clipboard")
        }
        Button {
            detailNode = node
        } label: {
            Label("查看详情", systemImage: "info.circle")
        }
        if node.kind != .direct, node.kind != .reject {
            Button(role: .destructive) {
                deletingNode = node
            } label: {
                Label("删除节点", systemImage: "trash")
            }
        }
    }

    private func duplicateNode(_ node: ProxyNode) {
        var name = node.name + " 副本"
        var n = 2
        let used = Set(state.profile.proxies.map(\.name)
                       + state.profile.groups.map(\.name))
        while used.contains(name) {
            name = "\(node.name) 副本 \(n)"; n += 1
        }
        let copy = ProxyNode(name: name, kind: node.kind, host: node.host,
                             port: node.port, username: node.username,
                             password: node.password, options: node.options)
        let newText = ProfileTextEditor.insert(
            line: SubscriptionImport.surgeLine(for: copy),
            into: "Proxy", text: state.profileText)
        editError = state.applyEditedText(newText, action: "复制节点")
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
        var members = searchText.isEmpty || group.name.localizedCaseInsensitiveContains(searchText)
            ? group.members
            : group.members.filter { $0.localizedCaseInsensitiveContains(searchText) }
        if hideUnreachable, !state.latencies.isEmpty {
            members = members.filter {
                $0 == "DIRECT" || $0 == "REJECT"
                    || state.latencies[$0] != nil
                    || state.profile.group(named: $0) != nil
            }
        }
        guard sortByLatency else { return members }
        return members.sorted {
            (state.latencies[$0] ?? Int.max) < (state.latencies[$1] ?? Int.max)
        }
    }

    private func sortedNodes(_ nodes: [ProxyNode]) -> [ProxyNode] {
        let nodes = (hideUnreachable && !state.latencies.isEmpty)
            ? nodes.filter { state.latencies[$0.name] != nil }
            : nodes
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
    @State private var showEditor = false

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
                        NodeRegionBadge(name: node.name,
                                        kind: node.kind, size: 48)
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
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        Task { await state.testNode(node) }
                    } label: {
                        Label("测速", systemImage: "speedometer")
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    if node.kind != .direct && node.kind != .reject {
                        Button("编辑节点") { showEditor = true }
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
            .sheet(isPresented: $showEditor) {
                NodeEditorView(editing: node).environmentObject(state)
            }
        }
    }
}
