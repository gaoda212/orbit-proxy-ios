import SwiftUI
import UIKit

/// 策略页：策略组与节点的唯一主入口（首页/配置页只做快捷
/// 跳转到这里，不另设一套组/节点编辑菜单）。策略组与节点列表、
/// 地区标识（国旗/协议图标）、延迟 ms + 延迟条、点选切换
/// （select 组）、组头与右上「全部测速」、搜索、按延迟排序、
/// 节点详情。
/// 菜单口径（对照 Surge/FlClash：新增与整理分离）：
/// 右上大玻璃「+」只管新增/导入（新增节点/导入节点/
/// 新增策略组，名称 = 目标页标题）；订阅导入在本页
/// 顶部动作行一级可见（与配置 > 导入导出、首页「+」
/// 同一入口同一呈现，不再只藏空状态）；左上菜单管对已有
/// 节点的整理（排序/隐藏不可达/管理节点多选删除）；右上
/// 「全部测速」测全部节点，组头「测速」只测本组，行内
/// 「测速」只测单节点，三者同名不同范围已改名消歧。
/// 每行可见铅笔编辑钮 + 左滑（编辑/删除）+
/// 长按菜单三处口径一致；表单/详情全屏呈现，列表 push 只
/// 发生在 embedded 复用时由宿主页承担。
/// 策略组默认折叠：摘要行只显组名/类型/当前选中/成员数/
/// 延迟摘要，点开才展开成员（展开状态持久化，搜索时自动
/// 展开匹配组）；全部节点同样默认折叠。折叠组不建成员行、
/// 不排序成员，长列表滚动只剩摘要行。
/// embedded=true 时不自带 NavigationStack，供配置内容编辑
/// （「节点与策略组」）/设置网络场景（「选节点」）push 复用，
/// 标题随入口意图走（title 参数，入口名 = 标题）；Tab 本体
/// 标题「策略」。首页当前节点卡切 Tab，不 push 本页。
struct ProxyListView: View {
    var embedded = false
    var title = "策略"
    @EnvironmentObject var state: AppState
    @State private var searchText = ""
    @State private var sortByLatency = false
    @State private var detailNode: ProxyNode?
    @State private var editingNode: ProxyNode?
    @State private var showNewNode = false
    @State private var showImportNodes = false
    @State private var editingGroup: ProxyGroup?
    @State private var showNewGroup = false
    @State private var deletingNode: ProxyNode?
    @State private var deletingGroup: ProxyGroup?
    @State private var editError: String?
    @State private var hideUnreachable = false
    @State private var showNodeManager = false
    @State private var showSubscriptionImport = false
    @State private var showAddProfile = false
    @State private var pendingAddAction: AddProfileAction?
    @State private var showQRImport = false
    @State private var showURLImport = false
    @State private var showFileImporter = false
    @State private var showNewProfile = false
    @State private var newProfileName = ""
    @State private var importMessage: String?
    /// 分页渲染上限：组内成员按组名、全部节点单独一份
    /// （订阅数百节点时整表 diff 是滑动卡顿来源，见
    /// OrbitListPaging）；搜索结果同样分页。
    /// 搜索/排序/隐藏不可达变化时重置回第一页。
    @State private var groupRenderLimits: [String: Int] = [:]
    @State private var nodeRenderLimit = OrbitListPaging.nodePageSize
    /// 测速模式名缓存：body 每逢发布重算，不再每次读
    /// UserDefaults + 建 FormatStyle；出现时刷新一次。
    @State private var latencyModeName =
        SharedConfig.latencyMode().displayName
    /// 已展开策略组名（JSON 数组持久化，默认全折叠）。
    @AppStorage("orbit.proxy.expandedGroups")
    private var expandedGroupsRaw = "[]"
    /// 「全部节点」展开状态（默认折叠，与组内成员重复，
    /// 展开才渲染长列表；搜索时自动展开）。
    @AppStorage("orbit.proxy.showAllNodes")
    private var showAllNodes = false
    /// 是否已种过默认展开：首次进策略页默认展开
    /// 第一组（此前全折叠，用户找不到节点在哪），
    /// 之后尊重用户自己的展开/折叠选择。
    @AppStorage("orbit.proxy.didSeedExpandedGroup")
    private var didSeedExpandedGroup = false

    private var expandedGroups: Set<String> {
        guard let data = expandedGroupsRaw.data(using: .utf8),
              let names = try? JSONDecoder().decode(
                [String].self, from: data) else { return [] }
        return Set(names)
    }

    private func toggleGroup(_ group: ProxyGroup) {
        var names = expandedGroups
        if names.contains(group.name) {
            names.remove(group.name)
        } else {
            names.insert(group.name)
        }
        let sorted = names.sorted()
        if let data = try? JSONEncoder().encode(sorted),
           let raw = String(data: data, encoding: .utf8) {
            // 不挂整表动画：展开/折叠直接落位，长列表逐行
            // 动画是滑动卡顿来源。
            expandedGroupsRaw = raw
        }
    }

    private func runPendingAddAction() {
        guard let action = pendingAddAction else { return }
        pendingAddAction = nil
        switch action {
        case .subscription: showSubscriptionImport = true
        case .qrScan: showQRImport = true
        case .urlImport: showURLImport = true
        case .fileImport: showFileImporter = true
        case .newProfile: showNewProfile = true
        }
    }

    private func handleFileImport(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            Task {
                let text = await Task.detached(priority: .utility) { () -> String? in
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                    return OrbitBoundedFileRead.text(url: url)
                }.value
                if let text {
                    importMessage = state.importProfileFile(
                        text: text, fileName: url.lastPathComponent,
                        mode: .replaceCurrent)
                } else {
                    importMessage = "导入失败：无法以 UTF-8 读取该文件（或文件超过 16MB）。"
                }
            }
        case .failure(let error):
            importMessage = "导入失败：\(error.localizedDescription)"
        }
    }

    var body: some View {
        Group {
            if embedded {
                content
            } else {
                NavigationStack { content }
            }
        }
    }

    /// 一次 body 只算一遍的派生数据：过滤/排序结果 +
    /// 名称查找字典 + 每组已排序成员 + 每组预计出口。
    /// 旧实现每个计算属性在 body 里被反复求值，每行再做
    /// 多次线性查找（proxy(named:)）与递归出口解析，
    /// 节点多时滑动必卡。
    private struct Derived {
        var groups: [ProxyGroup]
        /// 全部节点行数据：仅展开「全部节点」或搜索时
        /// 才排序构建；折叠时为空、只保留 nodesCount
        /// 给摘要行（数百/上千节点时每次派生重算都
        /// 全量排序+拷贝是进页/测速后卡顿来源）。
        var nodes: [ProxyNode]
        var nodesCount: Int
        var nodeByName: [String: ProxyNode]
        var groupByName: [String: ProxyGroup]
        var membersByGroup: [String: [String]]
        var resolvedByGroup: [String: String]
        /// 子策略组成员的预计出口（行内不再逐行解析）。
        var resolvedByMember: [String: String]
        /// 节点行副标题（协议 · host:port）预计算：行 body
        /// 不再逐行拼字符串/格式化端口。
        var subtitleByNodeName: [String: String]
        /// 折叠摘要（当前选中/成员数/延迟摘要），派生时
        /// 一次算齐，摘要行 body 只读字典。
        var summaryByGroup: [String: GroupSummary]
        /// 已展开组集合（派生时解码一次；行 body 不再
        /// 每行 JSON 解码 expandedGroupsRaw）。
        var expandedGroups: Set<String>
    }

    private struct GroupSummary: Equatable {
        var current: String
        var memberCount: Int
        var currentLatency: Int?
        var fastestName: String?
        var fastestLatency: Int?
    }

    /// 派生数据备忘：body 会因日志、撤销提示、测速状态等
    /// 与列表内容无关的发布而重算，键不变时直接复用上次
    /// 结果（字典构建 + 全组排序 + 出口解析只在配置/延迟/
    /// 选择/搜索/排序真正变化时重做）。缓存盒是引用类型，
    /// body 内写入不触发发布。
    private final class DerivedCache {
        var key: DerivedKey?
        var value: Derived?
    }

    private struct DerivedKey: Equatable {
        var profileVersion: Int
        var latenciesVersion: Int
        var selectionsVersion: Int
        var searchText: String
        var sortByLatency: Bool
        var hideUnreachable: Bool
        /// 展开集合变化要重算成员（折叠组不排序成员）。
        var expandedGroupsRaw: String
        /// 「全部节点」展开才构建 nodes 行数据。
        var showAllNodes: Bool
    }

    @State private var derivedCache = DerivedCache()

    private var derived: Derived {
        let key = DerivedKey(
            profileVersion: state.profileVersion,
            latenciesVersion: state.latenciesVersion,
            selectionsVersion: state.selectionsVersion,
            searchText: searchText,
            sortByLatency: sortByLatency,
            hideUnreachable: hideUnreachable,
            expandedGroupsRaw: expandedGroupsRaw,
            showAllNodes: showAllNodes)
        if derivedCache.key == key, let cached = derivedCache.value {
            return cached
        }
        let value = computeDerived()
        derivedCache.key = key
        derivedCache.value = value
        return value
    }

    private func computeDerived() -> Derived {
        let groups = filteredGroups
        let expanded = expandedGroups
        let searching = !searchText.isEmpty
        // 成员行只在展开组/搜索时渲染：全折叠时不建
        // 节点名字典、不拼全部副标题、不排序全部节点，
        // 派生只剩组摘要（进页与延迟/选择变化时最明显）。
        let needsMemberRows = searching || groups.contains {
            expanded.contains($0.name)
        }
        var nodeByName: [String: ProxyNode] = [:]
        if needsMemberRows {
            nodeByName = Dictionary(
                state.profile.proxies.map { ($0.name, $0) },
                uniquingKeysWith: { first, _ in first })
            // 内置策略与 proxy(named:) 同口径（大小写不敏感的
            // direct/reject/cellular 在行内以大写成员名出现）。
            if nodeByName["DIRECT"] == nil { nodeByName["DIRECT"] = .direct }
            if nodeByName["REJECT"] == nil { nodeByName["REJECT"] = .reject }
            if nodeByName["CELLULAR"] == nil { nodeByName["CELLULAR"] = .cellular }
        }
        let groupByName = Dictionary(
            state.profile.groups.map { ($0.name, $0) },
            uniquingKeysWith: { first, _ in first })
        var membersByGroup: [String: [String]] = [:]
        var resolvedByGroup: [String: String] = [:]
        var resolvedByMember: [String: String] = [:]
        var summaryByGroup: [String: GroupSummary] = [:]
        let allGroupNames = Set(state.profile.groups.map(\.name))
        for group in groups {
            let resolved = state.resolvedNodeName(
                policy: group.name)
            resolvedByGroup[group.name] = resolved
            // 折叠摘要：当前选中（select）/预计出口（其余）
            // + 成员数 + 当前/最快延迟，一次扫描算齐。
            var fastestName: String?
            var fastestLatency: Int?
            for member in group.members {
                if let ms = state.latencies[member],
                   ms < (fastestLatency ?? .max) {
                    fastestName = member
                    fastestLatency = ms
                }
            }
            let current = group.kind == .select
                ? (state.selections[group.name]
                   ?? group.selected ?? resolved)
                : resolved
            summaryByGroup[group.name] = GroupSummary(
                current: current,
                memberCount: group.members.count,
                currentLatency: state.latencies[resolved]
                    ?? state.latencies[current],
                fastestName: fastestName,
                fastestLatency: fastestLatency)
            // 折叠组不排序/不建成员行（长列表滚动热点）；
            // 展开或搜索时才算成员与子组出口。
            guard !searchText.isEmpty
                || expanded.contains(group.name) else { continue }
            let members = sortedMembers(group, groupNames: allGroupNames)
            membersByGroup[group.name] = members
            for member in members where groupByName[member] != nil {
                if resolvedByMember[member] == nil {
                    resolvedByMember[member] =
                        state.resolvedNodeName(policy: member)
                }
            }
        }
        var subtitleByNodeName: [String: String] = [:]
        if needsMemberRows || showAllNodes {
            subtitleByNodeName.reserveCapacity(
                state.profile.proxies.count)
            var seenNames = Set<String>()
            for node in state.profile.proxies
            where seenNames.insert(node.name).inserted {
                if let host = node.host {
                    subtitleByNodeName[node.name] =
                        "\(node.kind.rawValue) · \(host):\(node.port.map(String.init) ?? "")"
                }
            }
        }
        // 全部节点行数据同理门控；折叠时只算计数
        // （含隐藏不可达口径，与 sortedNodes 一致）。
        let nodes = (searching || showAllNodes)
            ? sortedNodes(filteredNodes) : []
        let nodesCount: Int
        if searching || showAllNodes {
            nodesCount = nodes.count
        } else if hideUnreachable, !state.latencies.isEmpty {
            nodesCount = state.profile.proxies.lazy
                .filter { state.latencies[$0.name] != nil }.count
        } else {
            nodesCount = state.profile.proxies.count
        }
        return Derived(groups: groups,
                       nodes: nodes,
                       nodesCount: nodesCount,
                       nodeByName: nodeByName,
                       groupByName: groupByName,
                       membersByGroup: membersByGroup,
                       resolvedByGroup: resolvedByGroup,
                       resolvedByMember: resolvedByMember,
                       subtitleByNodeName: subtitleByNodeName,
                       summaryByGroup: summaryByGroup,
                       expandedGroups: expanded)
    }

    /// 顶部一级动作钮（ViewThatFits 一行/两行两处
    /// 共用同一份定义，动作与文案不分叉）。
    private var subscriptionImportButton: some View {
        OrbitCapsuleButton(
            title: "订阅导入",
            systemImage: "arrow.down.circle",
            prominent: true, tint: .teal) {
            showSubscriptionImport = true
        }
    }

    private var newNodeButton: some View {
        OrbitCapsuleButton(
            title: "新增节点", systemImage: "plus",
            tint: .teal) { showNewNode = true }
    }

    private var importNodesButton: some View {
        OrbitCapsuleButton(
            title: "导入节点",
            systemImage: "link.badge.plus",
            tint: .teal) { showImportNodes = true }
    }

    private var testAllButton: some View {
        OrbitCapsuleButton(
            title: state.isTestingLatencies
                ? "测速中" : "全部测速",
            systemImage: "speedometer",
            tint: .orange) {
            Task { await state.testAllNodes() }
        }
    }

    private var content: some View {
        let data = derived
        return content(data)
    }

    private func content(_ data: Derived) -> some View {
            List {
                // 顶部动作行（学 AsteriskBOX 代理页主操作前置）：
                // 新增节点/导入节点/订阅导入/全部测速一级可见，
                // 不只藏在右上「+」菜单里。
                Section {
                    // 四个一级动作：订阅导入排首位（多数
                    // 用户加节点的来路，此前本页只有空
                    // 状态才有、已有节点后入口消失）。
                    // 一行放不下（小屏/大字体）时
                    // ViewThatFits 自动折两行，不挤压
                    // 不溢出屏幕。
                    ViewThatFits(in: .horizontal) {
                        HStack(spacing: OrbitTheme.inlineSpacing) {
                            subscriptionImportButton
                            newNodeButton
                            importNodesButton
                            testAllButton
                        }
                        VStack(alignment: .leading,
                               spacing: OrbitTheme.inlineSpacing) {
                            HStack(spacing: OrbitTheme.inlineSpacing) {
                                subscriptionImportButton
                                newNodeButton
                            }
                            HStack(spacing: OrbitTheme.inlineSpacing) {
                                importNodesButton
                                testAllButton
                            }
                        }
                    }
                    .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .listRowInsets(EdgeInsets(
                        top: 4, leading: 0, bottom: 4, trailing: 0))
                }
                if state.profile.groups.isEmpty && state.profile.proxies.isEmpty {
                    // 空状态一级给全三条路：订阅导入/添加配置
                    // 与首页、配置页同一入口同一分发（顶部
                    // 动作行已有订阅导入，空状态再给大入口
                    // 引导首配）。
                    EmptyStateView(systemImage: "point.3.connected.trianglepath.dotted",
                                   title: "没有节点或策略组",
                                   message: "有订阅链接选「订阅导入」；有整份配置文件、二维码或文件选「添加配置」；也可以手动新增一个节点。加好后策略组与节点会显示在这里。",
                                   tint: .teal,
                                   actionTitle: "订阅导入",
                                   action: { showSubscriptionImport = true })
                    HStack(spacing: OrbitTheme.inlineSpacing) {
                        OrbitCapsuleButton(
                            title: "添加配置",
                            systemImage: "doc.badge.plus",
                            tint: .blue,
                            height: OrbitButtonMetrics.secondaryHeight) { showAddProfile = true }
                        OrbitCapsuleButton(
                            title: "新增节点", systemImage: "plus",
                            tint: .teal,
                            height: OrbitButtonMetrics.secondaryHeight) { showNewNode = true }
                    }
                    .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .listRowInsets(EdgeInsets(
                        top: 4, leading: 0, bottom: 4, trailing: 0))
                } else if !searchText.isEmpty, data.groups.isEmpty,
                          data.nodesCount == 0 {
                    EmptyStateView(systemImage: "magnifyingglass",
                                   title: "没有匹配的策略组或节点",
                                   message: "换个关键词试试，或清除搜索查看全部策略组与节点。",
                                   tint: .teal,
                                   actionTitle: "清除搜索") { searchText = "" }
                }
                ForEach(data.groups) { group in
                    groupSection(group, data: data)
                }
                if data.nodesCount != 0 {
                    // 全部节点与组内成员重复，默认折叠只显
                    // 摘要行；展开/搜索才渲染（分页 60/页）。
                    Section {
                        Button {
                            showAllNodes.toggle()
                        } label: {
                            HStack(spacing: OrbitTheme.rowSpacing) {
                                Image(systemName: "chevron.right")
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(.secondary)
                                    .rotationEffect(.degrees(
                                        showAllNodes
                                            || !searchText.isEmpty
                                            ? 90 : 0))
                                    .frame(width: 20)
                                OrbitIconBadge(
                                    systemImage: "server.rack",
                                    tint: .teal)
                                VStack(alignment: .leading,
                                       spacing: 2) {
                                    Text("全部节点")
                                        .font(.subheadline
                                            .weight(.bold))
                                        .foregroundStyle(.primary)
                                    Text("\(data.nodesCount) 个节点")
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                }
                                Spacer(minLength: 4)
                            }
                            .frame(minHeight:
                                OrbitButtonMetrics.iconHitSize)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(
                            "全部节点，\(data.nodesCount) 个，"
                            + (showAllNodes ? "已展开" : "已折叠"))
                        if showAllNodes || !searchText.isEmpty {
                            let shown = OrbitListPaging
                                .visibleCount(
                                    limit: nodeRenderLimit,
                                    total: data.nodesCount)
                            ForEach(data.nodes.prefix(shown)) { node in
                                nodeRow(node, data: data)
                            }
                            if shown < data.nodesCount {
                                OrbitShowMoreButton(
                                    shown: shown,
                                    total: data.nodesCount) {
                                    nodeRenderLimit =
                                        OrbitListPaging
                                            .expandedLimit(
                                                current:
                                                    nodeRenderLimit,
                                                total:
                                                    data.nodesCount)
                                }
                            }
                        }
                    }
                }
                if let at = state.lastLatencyTestAt {
                    Section {
                        HStack(spacing: OrbitTheme.inlineSpacing) {
                            Image(systemName: "clock")
                                .foregroundStyle(.secondary)
                            Text("上次测速：\(orbitTimeString(at))（模式：\(latencyModeName)）")
                                .font(.footnote)
                                .foregroundStyle(.secondary)
                        }
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                    }
                }
            }
            .orbitListStyle(accent: .teal)
            // 不对整表挂排序动画：数百行同时 spring 是滑动/
            // 切换卡顿来源，排序结果直接落位。
            .scrollDismissesKeyboard(.immediately)
            .navigationTitle(title)
            .searchable(text: $searchText, prompt: "搜索节点或策略组")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    // 左上菜单 = 对已有节点的整理：排序、过滤、
                    // 管理节点（多选删除）。新增/导入只在右上
                    // 「+」，两边不重复（见文件头菜单口径）。
                    Menu {
                        Picker("排序", selection: $sortByLatency) {
                            Text("配置顺序").tag(false)
                            Text("延迟优先").tag(true)
                        }
                        Toggle("隐藏不可达", isOn: $hideUnreachable)
                        Divider()
                        Button {
                            let names = state.profile.groups
                                .map(\.name).sorted()
                            if let data = try? JSONEncoder()
                                .encode(names),
                               let raw = String(
                                data: data, encoding: .utf8) {
                                expandedGroupsRaw = raw
                            }
                        } label: {
                            Label("展开全部组",
                                  systemImage: "chevron.down.square")
                        }
                        .disabled(state.profile.groups.isEmpty)
                        Button {
                            expandedGroupsRaw = "[]"
                            showAllNodes = false
                        } label: {
                            Label("折叠全部组",
                                  systemImage: "chevron.right.square")
                        }
                        Divider()
                        Button {
                            showNodeManager = true
                        } label: {
                            Label("管理节点",
                                  systemImage: "checklist")
                        }
                        .disabled(state.profile.proxies.isEmpty)
                    } label: {
                        OrbitToolbarIconLabel(
                            systemImage: sortByLatency || hideUnreachable
                                ? "arrow.up.arrow.down.circle.fill"
                                : "arrow.up.arrow.down",
                            tint: .teal)
                    }
                    .accessibilityLabel("排序、隐藏不可达与管理节点")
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
                    .accessibilityLabel("新增节点、导入节点或新增策略组")
                }
            }
            .onAppear {
                state.refreshLatencies()
                latencyModeName =
                    SharedConfig.latencyMode().displayName
                if !didSeedExpandedGroup {
                    didSeedExpandedGroup = true
                    if expandedGroups.isEmpty,
                       let first = state.profile.groups.first,
                       let data = try? JSONEncoder()
                           .encode([first.name]),
                       let raw = String(data: data,
                                        encoding: .utf8) {
                        expandedGroupsRaw = raw
                    }
                }
            }
            // 列表口径变化回第一页，避免旧分页上限套到
            // 新的过滤/排序结果上（同请求/规则页口径）。
            .onChange(of: searchText) { _ in resetPaging() }
            .onChange(of: sortByLatency) { _ in resetPaging() }
            .onChange(of: hideUnreachable) { _ in resetPaging() }
            .fullScreenCover(item: $detailNode) { node in
                NodeDetailView(node: node)
                    .environmentObject(state)
            }
            .fullScreenCover(item: $editingNode) { node in
                NodeEditorView(editing: node).environmentObject(state)
            }
            .fullScreenCover(isPresented: $showNewNode) {
                NodeEditorView(editing: nil).environmentObject(state)
            }
            .fullScreenCover(isPresented: $showImportNodes) {
                ImportNodesView().environmentObject(state)
            }
            .fullScreenCover(isPresented: $showSubscriptionImport) {
                SubscriptionImportView().environmentObject(state)
            }
            .fullScreenCover(isPresented: $showAddProfile,
                             onDismiss: runPendingAddAction) {
                AddProfileView { pendingAddAction = $0 }
            }
            .fullScreenCover(isPresented: $showQRImport) {
                NavigationStack {
                    QRImportView()
                        .environmentObject(state)
                        .toolbar {
                            ToolbarItem(placement: .topBarLeading) {
                                OrbitCloseButton { showQRImport = false }
                            }
                        }
                }
            }
            .fullScreenCover(isPresented: $showURLImport) {
                ProfileURLImportView().environmentObject(state)
            }
            .fileImporter(isPresented: $showFileImporter,
                          allowedContentTypes: ProfileView.importTypes) { result in
                handleFileImport(result)
            }
            .alert("新建配置", isPresented: $showNewProfile) {
                TextField("配置名称，留空为新配置.conf", text: $newProfileName)
                Button("创建") {
                    state.createProfile(name: newProfileName.isEmpty ? "新配置" : newProfileName)
                    newProfileName = ""
                }
                Button("取消", role: .cancel) { newProfileName = "" }
            }
            .alert("提示", isPresented: Binding(
                get: { importMessage != nil },
                set: { if !$0 { importMessage = nil } })) {
                Button("好", role: .cancel) { importMessage = nil }
            } message: { Text(importMessage ?? "") }
            .fullScreenCover(item: $editingGroup) { group in
                GroupEditorView(editing: group).environmentObject(state)
            }
            .fullScreenCover(isPresented: $showNewGroup) {
                GroupEditorView(editing: nil).environmentObject(state)
            }
            .fullScreenCover(isPresented: $showNodeManager) {
                NodeManagerView().environmentObject(state)
            }
            .overlay(alignment: .bottom) {
                if state.undoText != nil {
                    HStack(spacing: OrbitTheme.inlineSpacing) {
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
            .fullScreenCover(item: $deletingNode) { node in
                DeletePolicyView(name: node.name, isGroup: false)
                    .environmentObject(state)
            }
            .fullScreenCover(item: $deletingGroup) { group in
                DeletePolicyView(name: group.name, isGroup: true)
                    .environmentObject(state)
            }
            .alert("提示", isPresented: Binding(
                get: { editError != nil },
                set: { if !$0 { editError = nil } })) {
                Button("好", role: .cancel) { editError = nil }
            } message: {
                Text(editError ?? "")
            }
    }

    // MARK: - 策略组

    private func resetPaging() {
        groupRenderLimits = [:]
        nodeRenderLimit = OrbitListPaging.nodePageSize
    }

    @ViewBuilder
    private func groupSection(_ group: ProxyGroup,
                              data: Derived) -> some View {
        let expanded = !searchText.isEmpty
            || data.expandedGroups.contains(group.name)
        Section {
            groupSummaryRow(group, data: data,
                            expanded: expanded)
            if expanded {
                // 展开动作行：用最快/编辑整行可见、胶囊
                // fixedSize 不挤压竖排；测速在摘要行常驻，
                // 删除在摘要行溢出菜单（破坏性操作不常驻）。
                HStack(spacing: OrbitTheme.inlineSpacing) {
                    if group.kind == .select {
                        OrbitCapsuleButton(
                            title: "用最快",
                            systemImage: "bolt.fill",
                            tint: .teal) {
                            state.useFastest(group: group)
                        }
                    }
                    OrbitCapsuleButton(
                        title: "编辑策略组",
                        systemImage: "pencil", tint: .teal) {
                        editingGroup = group
                    }
                    Spacer(minLength: 0)
                }
                .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                groupMembers(group, data: data)
            }
        } footer: {
            if expanded {
                groupFooter(group, data: data)
            }
        }
    }

    /// 展开后的成员列表（分页 60/页保持；选中/预计出口
    /// 排在分页外时扩页不藏对勾行）。
    @ViewBuilder
    private func groupMembers(_ group: ProxyGroup,
                              data: Derived) -> some View {
        let members = data.membersByGroup[group.name] ?? []
        let focusMember = group.kind == .select
            ? state.selections[group.name]
            : data.resolvedByGroup[group.name]
        let focusIndex = focusMember.flatMap {
            members.firstIndex(of: $0)
        }
        let shown = OrbitListPaging.limitCovering(
            index: focusIndex,
            limit: groupRenderLimits[group.name]
                ?? OrbitListPaging.nodePageSize,
            total: members.count)
        ForEach(members.prefix(shown), id: \.self) { member in
            memberRow(member, group: group, data: data)
        }
        if shown < members.count {
            OrbitShowMoreButton(shown: shown,
                                total: members.count) {
                groupRenderLimits[group.name] =
                    OrbitListPaging.expandedLimit(
                        current: shown, total: members.count)
            }
        }
        if group.members.isEmpty {
            HStack(spacing: OrbitTheme.inlineSpacing) {
                Image(systemName: "tray")
                    .foregroundStyle(.secondary)
                Text(group.policyPath != nil
                     ? "订阅节点尚未拉取，刷新远程资源后显示"
                     : "该组暂无成员")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                Spacer(minLength: 4)
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
        }
    }

    /// 折叠摘要行：chevron + 组名/类型 + 当前选中与延迟
    /// 摘要 + 当前延迟胶囊 + 测速 + 溢出菜单。左侧整块
    /// 点按展开/折叠；测速/菜单独立按钮不被整行吞掉。
    /// 按钮全部 fixedSize，组名先截断、永不竖排。
    private func groupSummaryRow(_ group: ProxyGroup,
                                 data: Derived,
                                 expanded: Bool) -> some View {
        let summary = data.summaryByGroup[group.name]
        return HStack(spacing: OrbitTheme.tightSpacing) {
            Button {
                toggleGroup(group)
            } label: {
                HStack(spacing: OrbitTheme.inlineSpacing) {
                    Image(systemName: "chevron.right")
                        .font(.caption.weight(.bold))
                        .foregroundStyle(.secondary)
                        .rotationEffect(
                            .degrees(expanded ? 90 : 0))
                        .frame(width: 16)
                    VStack(alignment: .leading, spacing: 2) {
                        HStack(spacing: OrbitTheme.tightSpacing) {
                            Text(group.name)
                                .font(.subheadline.weight(.bold))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                                .truncationMode(.tail)
                            KindBadge(text: group.kind.rawValue)
                                .fixedSize(horizontal: true,
                                           vertical: false)
                        }
                        Text(summaryText(group, summary: summary))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.tail)
                    }
                    Spacer(minLength: 4)
                }
                .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .layoutPriority(-1)
            .accessibilityLabel(
                "策略组 \(group.name)，"
                + (expanded ? "已展开" : "已折叠")
                + "，\(summaryText(group, summary: summary))")
            LatencyPill(ms: summary?.currentLatency)
                .equatable()
                .fixedSize(horizontal: true, vertical: false)
            if state.testingGroups.contains(group.name) {
                HStack(spacing: 5) {
                    ProgressView().controlSize(.small)
                    Text("测试中…")
                        .font(.footnote.weight(.semibold))
                        .lineLimit(1)
                }
                .padding(.horizontal, 12)
                .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                .background(Capsule().fill(
                    Color.teal.opacity(0.14)))
                .fixedSize(horizontal: true, vertical: false)
            } else {
                OrbitCapsuleButton(title: "测速",
                                   systemImage: "speedometer",
                                   prominent: true, tint: .teal) {
                    Task { await state.testGroup(group) }
                }
                .accessibilityLabel(
                    "测速策略组 \(group.name) 的全部成员")
            }
            Menu {
                if group.kind == .select {
                    Button { state.useFastest(group: group) } label: {
                        Label("用最快", systemImage: "bolt.fill")
                    }
                }
                Button { editingGroup = group } label: {
                    Label("编辑策略组", systemImage: "pencil")
                }
                Button(role: .destructive) {
                    deletingGroup = group
                } label: {
                    Label("删除策略组", systemImage: "trash")
                }
            } label: {
                // 平涂胶囊与测速钮同尺寸，不逐组上玻璃。
                Image(systemName: "ellipsis")
                    .orbitCapsuleLabel()
                    .frame(minWidth: OrbitButtonMetrics.iconHitSize,
                           minHeight: OrbitButtonMetrics.iconHitSize)
                    .contentShape(Rectangle())
            }
            .accessibilityLabel("更多操作，策略组 \(group.name)")
        }
        .frame(minHeight: OrbitButtonMetrics.iconHitSize)
    }

    private func summaryText(_ group: ProxyGroup,
                             summary: GroupSummary?) -> String {
        guard let summary else { return group.kind.rawValue }
        var parts = ["当前 \(summary.current)",
                     "\(summary.memberCount) 个成员"]
        if let fastest = summary.fastestLatency,
           let name = summary.fastestName,
           name != summary.current {
            parts.append("最快 \(name) \(fastest) ms")
        }
        return parts.joined(separator: " · ")
    }

    @ViewBuilder
    private func groupFooter(_ group: ProxyGroup,
                             data: Derived) -> some View {
        let resolved = data.resolvedByGroup[group.name] ?? group.name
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
    private func memberRow(_ member: String, group: ProxyGroup,
                           data: Derived) -> some View {
        // 行内只做字典查找，不再线性扫 proxies/groups、
        // 不再递归解析出口（派生数据已在 body 入口算好）。
        let node = data.nodeByName[member]
        let subgroup = data.groupByName[member]
        let isSelected = group.kind == .select && state.selections[group.name] == member
        let isResolved = group.kind != .select
            && data.resolvedByGroup[group.name] == member
        Button {
            if group.kind == .select {
                state.select(group: group.name, member: member)
            } else if let node {
                detailNode = node
            }
        } label: {
            HStack(spacing: OrbitTheme.rowSpacing) {
                // 地区标识：国旗 emoji / 地区码推导，无则协议图标；
                // 选中/预计出口以徽标右下小对勾标示。
                NodeRegionBadge(
                    name: member,
                    kind: node?.kind,
                    selected: isSelected || isResolved).equatable()
                VStack(alignment: .leading, spacing: 2) {
                    Text(member)
                        .fontWeight((isSelected || isResolved) ? .semibold : .regular)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let subtitle = data.subtitleByNodeName[member] {
                        Text(subtitle)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    } else if subgroup != nil {
                        Text("策略组 → \(data.resolvedByMember[member] ?? member)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
                Spacer(minLength: 8)
                if let node, node.kind != .direct, node.kind != .reject {
                    LatencyPill(ms: state.latencies[member]).equatable()
                        .fixedSize(horizontal: true, vertical: false)
                }
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .padding(.trailing, 34)
        .overlay(alignment: .trailing) {
            // 可见铅笔编辑钮（不藏长按）：节点进节点编辑，
            // 子策略组进组编辑；DIRECT/REJECT 不可编辑不显示。
            if let node, node.kind != .direct, node.kind != .reject {
                OrbitIconButton(systemImage: "pencil",
                                label: "编辑节点 \(member)",
                                tint: .teal) {
                    editingNode = node
                }
                .offset(x: 10)
            } else if let subgroup {
                OrbitIconButton(systemImage: "pencil",
                                label: "编辑策略组 \(member)") {
                    editingGroup = subgroup
                }
                .offset(x: 10)
            }
        }
        .swipeActions(edge: .trailing) {
            if let node, node.kind != .direct, node.kind != .reject {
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
            } else if let subgroup {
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
            if let node, node.kind != .direct, node.kind != .reject {
                Button {
                    Task { await state.testNode(node) }
                } label: {
                    Label("测速", systemImage: "speedometer")
                }
                .tint(.teal)
            }
        }
        .contextMenu {
            if let node, node.kind != .direct, node.kind != .reject {
                nodeActions(node)
            } else if let subgroup {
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
        .overlay {
            // 选中节点 1pt 主色描边（与淡染行底叠加，
            // 选中态在长列表里一眼可辨）。
            if isSelected || isResolved {
                RoundedRectangle(cornerRadius: OrbitTheme.innerRadius,
                                 style: .continuous)
                    .strokeBorder(OrbitTheme.accent, lineWidth: 1)
                    .padding(.horizontal, -10)
                    .padding(.vertical, -4)
                    .allowsHitTesting(false)
            }
        }
        .accessibilityAddTraits((isSelected || isResolved) ? .isSelected : [])
    }

    private func nodeRow(_ node: ProxyNode, data: Derived) -> some View {
        Button {
            detailNode = node
        } label: {
            HStack(spacing: OrbitTheme.rowSpacing) {
                NodeRegionBadge(name: node.name, kind: node.kind).equatable()
                VStack(alignment: .leading, spacing: 2) {
                    Text(node.name)
                        .fontWeight(.medium)
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    if let subtitle = data.subtitleByNodeName[node.name] {
                        Text(subtitle)
                            .font(.caption.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                }
                Spacer(minLength: 8)
                LatencyPill(ms: state.latencies[node.name]).equatable()
                    .fixedSize(horizontal: true, vertical: false)
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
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
                .offset(x: 10)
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
                Label("复制为新节点", systemImage: "doc.on.doc")
            }
        }
        Button {
            Task { await state.testNode(node) }
        } label: {
            Label("测速", systemImage: "speedometer")
        }
        // 长按复制 Proxy 行（与首页/详情/管理/质量同名同口径）。
        CopyProxyLineMenuItems(node: node)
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
        editError = state.applyEditedText(newText, action: "复制为新节点")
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

    private func sortedMembers(_ group: ProxyGroup,
                               groupNames: Set<String>) -> [String] {
        var members = searchText.isEmpty || group.name.localizedCaseInsensitiveContains(searchText)
            ? group.members
            : group.members.filter { $0.localizedCaseInsensitiveContains(searchText) }
        if hideUnreachable, !state.latencies.isEmpty {
            members = members.filter {
                $0 == "DIRECT" || $0 == "REJECT"
                    || state.latencies[$0] != nil
                    || groupNames.contains($0)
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
    @State private var copiedLine = false
    /// 参数表分页上限（参数可达上百项时不整表渲染）。
    @State private var optionRenderLimit = OrbitListPaging.nodePageSize
    /// 非敏感参数在 init 时算一次：body 会随延迟发布重算，
    /// 不再每次过滤 + 排序参数表。
    private let visibleOptions: [(key: String, value: String)]

    init(node: ProxyNode) {
        self.node = node
        let sensitive: Set<String> = ["password", "uuid", "psk", "token",
                         "userkey", "user-key", "user_key",
                         "private-key", "preshared-key",
                         "wg-private-key", "wg-peers",
                         "ts-auth-key", "ts-machine-key",
                         "ts-node-key", "ts-disco-key",
                         "certificate", "subscription-url",
                         "client-random-auth-key"]
        visibleOptions = node.options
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
                            HStack(spacing: OrbitTheme.tightSpacing) {
                                KindBadge(text: node.kind.rawValue)
                                LatencyPill(ms: state.latencies[node.name]).equatable()
                            }
                        }
                        Spacer()
                    }
                    .padding(16)
                    .frame(maxWidth: 760, alignment: .leading)
                    // 列表行内不用玻璃：平涂淡染底即可，
                    // 玻璃只留工具栏/浮层等功能层。
                    .background(RoundedRectangle(
                        cornerRadius: OrbitTheme.cardRadius,
                        style: .continuous)
                        .fill(Color.teal.opacity(0.10)))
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
                        LatencyPill(ms: state.latencies[node.name]).equatable()
                    }
                } header: {
                    OrbitSectionHeader(title: "节点", systemImage: "server.rack",
                                       tint: .teal)
                } footer: {
                    Text("延迟口径见「设置 > 连接与测速」；重新测速在策略页右上「全部测速」。密码、UUID 等敏感参数不在此展示。")
                }
                if !visibleOptions.isEmpty {
                    Section {
                        ForEach(visibleOptions.prefix(
                            OrbitListPaging.visibleCount(
                                limit: optionRenderLimit,
                                total: visibleOptions.count)),
                                id: \.key) { option in
                            LabeledContent(option.key, value: option.value)
                        }
                        if optionRenderLimit < visibleOptions.count {
                            OrbitShowMoreButton(
                                shown: min(optionRenderLimit,
                                           visibleOptions.count),
                                total: visibleOptions.count) {
                                optionRenderLimit =
                                    OrbitListPaging.expandedLimit(
                                        current: optionRenderLimit,
                                        total: visibleOptions.count)
                            }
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
                    Menu {
                        Button {
                            UIPasteboard.general.string =
                                SubscriptionImport.surgeLine(for: node)
                            copiedLine = true
                        } label: {
                            Label(copiedLine ? "已复制节点行"
                                              : "复制节点行",
                                  systemImage: copiedLine
                                      ? "checkmark"
                                      : "doc.on.clipboard")
                        }
                        Button {
                            UIPasteboard.general.string = node.name
                        } label: {
                            Label("复制节点名称",
                                  systemImage: "doc.on.doc")
                        }
                        if node.kind != .direct
                            && node.kind != .reject {
                            Button { showEditor = true } label: {
                                Label("编辑节点",
                                      systemImage: "pencil")
                            }
                        }
                    } label: {
                        Image(systemName: "ellipsis.circle")
                    }
                    .accessibilityLabel("节点操作")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
            .fullScreenCover(isPresented: $showEditor) {
                NodeEditorView(editing: node).environmentObject(state)
            }
        }
    }
}
