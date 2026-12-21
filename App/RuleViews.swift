import SwiftUI
import UIKit

/// 规则页（可编辑，参考 Clash/Hiddify 规则管理）：
/// 按配置顺序展示，搜索、按类型/策略筛选，新增/编辑/删除、
/// 拖拽排序（即匹配顺序）、启用开关（禁用行保留在配置中）。
/// 数据源为配置文本 [Rule] 段条目（含禁用行），保存校验后热重载。
/// Explain Route / 临时规则 / 规则命中计数唯一主入口在
/// 「工具 > 诊断 > 路由与规则工具」，本页不重复设入口；
/// 规则行内显示该条命中次数（RuleHitCountStore，后台载入）。
struct RuleListView: View {
    @EnvironmentObject var state: AppState
    @State private var searchText = ""
    @State private var policyFilter: String?
    @State private var typeFilter: String?
    @State private var editingEntry: ProfileTextEditor.Entry?
    @State private var showNewRule = false
    @State private var editError: String?

    /// 规则行预解析模型：类型/值/策略在配置变化时算一次，
    /// 行 body 不再逐行 splitTopLevel/rulePolicy 解析。
    private struct RuleRowModel: Identifiable, Sendable {
        let index: Int
        let entry: ProfileTextEditor.Entry
        let type: String
        let value: String
        let policy: String
        var id: String { entry.id }
    }

    /// 缓存的解析结果（配置文本变化时重算）：旧实现 entries/
    /// policies/types/filteredEntries 每个计算属性都重新
    /// 全文扫描解析，一次 body 扫 6 遍，大配置必卡。
    @State private var entries: [ProfileTextEditor.Entry] = []
    @State private var rowModels: [RuleRowModel] = []
    @State private var policies: [String] = []
    @State private var types: [String] = []
    /// 命中计数（规则原文 -> 次数）：后台载入，
    /// 行内只做字典查表，不在 body 解码。
    @State private var hitCounts: [String: Int] = [:]
    /// 渲染上限：规则可达数千条，全量进 List 滑动卡；
    /// 先渲染 200 条，底部逐页展开（同请求/日志口径）。
    /// 搜索/筛选变化时重置；排序拖拽只作用于已展开范围。
    @State private var renderLimit = OrbitListPaging.nodePageSize

    private func loadToolData() {
        Task {
            let loaded = await Task.detached(priority: .utility) {
                RuleHitCountStore.load()
            }.value
            if loaded != hitCounts { hitCounts = loaded }
        }
    }

    /// 过滤结果备忘键：条目版本 + 搜索/筛选条件。
    /// body 会因撤销提示等无关发布重算，规则可达数千条，
    /// 键不变时不重过滤（缓存盒写入不触发发布）。
    private final class FilterCache {
        var key: FilterKey?
        var value: [RuleRowModel] = []
    }

    private struct FilterKey: Equatable {
        var version: Int
        var search: String
        var policy: String?
        var type: String?
    }

    @State private var filterCache = FilterCache()
    @State private var entriesVersion = 0

    /// 解析代次：后台解析回来时文本已变则丢弃旧结果。
    @State private var reloadGeneration = 0

    private func reloadEntries() {
        // 全文扫描 + 逐行解析（规则可达数千条）放后台，
        // 主线程只赋值；编辑保存后短暂显示旧列表优于卡帧。
        reloadGeneration += 1
        let generation = reloadGeneration
        let text = state.profileText
        Task {
            let loaded = await Task.detached(priority: .utility) {
                () -> ([ProfileTextEditor.Entry],
                       [RuleRowModel], [String], [String]) in
                let parsed = ProfileTextEditor.entries(
                    in: "Rule", text: text)
                var seenPolicies: [String] = []
                var seenTypes: [String] = []
                let models = parsed.enumerated().map {
                    index, entry -> RuleRowModel in
                    let parts = ProfileTextEditor
                        .splitTopLevel(entry.content)
                    let type = parts.first?.uppercased() ?? ""
                    let policy = ProfileTextEditor.rulePolicy(
                        of: entry.content) ?? ""
                    let value = parts.count > 2 ? parts[1]
                        : (type == "FINAL" ? ""
                           : (parts.count > 1 ? parts[1] : ""))
                    if !policy.isEmpty,
                       !seenPolicies.contains(policy) {
                        seenPolicies.append(policy)
                    }
                    if !seenTypes.contains(type) {
                        seenTypes.append(type)
                    }
                    return RuleRowModel(index: index, entry: entry,
                                        type: type, value: value,
                                        policy: policy)
                }
                return (parsed, models, seenPolicies, seenTypes)
            }.value
            guard generation == reloadGeneration else { return }
            entries = loaded.0
            rowModels = loaded.1
            policies = loaded.2
            types = loaded.3
            entriesVersion += 1
        }
    }

    private var isFiltering: Bool {
        !searchText.isEmpty || policyFilter != nil || typeFilter != nil
    }

    private var filteredModels: [RuleRowModel] {
        let key = FilterKey(version: entriesVersion,
                            search: searchText,
                            policy: policyFilter,
                            type: typeFilter)
        if filterCache.key == key { return filterCache.value }
        let value = computeFilteredModels()
        filterCache.key = key
        filterCache.value = value
        return value
    }

    private func computeFilteredModels() -> [RuleRowModel] {
        rowModels.filter { model in
            if let policyFilter, model.policy != policyFilter {
                return false
            }
            if let typeFilter, model.type != typeFilter { return false }
            if !searchText.isEmpty,
               !model.entry.content
                   .localizedCaseInsensitiveContains(searchText) {
                return false
            }
            return true
        }
    }

    var body: some View {
        let filtered = filteredModels
        return List {
            if entries.isEmpty {
                EmptyStateView(systemImage: "list.bullet.rectangle",
                               title: "没有规则",
                               message: "点右上角 + 新增规则，或到「配置 > 导入导出」导入。",
                               tint: .blue,
                               actionTitle: "新增规则") { showNewRule = true }
            } else if filtered.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的规则",
                               message: "换个关键词或清除筛选试试。",
                               tint: .blue,
                               actionTitle: "清除筛选") {
                    searchText = ""
                    policyFilter = nil
                    typeFilter = nil
                }
            } else {
                Section {
                    ForEach(filtered.prefix(renderLimit)) { model in
                        ruleRow(model)
                    }
                    .onMove(perform: isFiltering ? nil : moveRules)
                    .onDelete(perform: deleteRules)
                    if filtered.count > renderLimit {
                        OrbitShowMoreButton(shown: renderLimit,
                                            total: filtered.count) {
                            renderLimit += OrbitListPaging.nodePageSize
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: "规则",
                                       systemImage: "list.bullet.rectangle",
                                       count: filtered.count,
                                       tint: .blue)
                } footer: {
                    Text("共 \(entries.count) 条，显示 \(filtered.count) 条。规则自上而下匹配，命中第一条即决定策略；FINAL 为兜底。编辑按钮进入排序模式拖拽调整顺序\(isFiltering ? "（筛选时不可排序）" : "")；开关可临时禁用一条规则。")
                }
            }
        }
        .orbitListStyle(accent: .blue)
        .onAppear {
            reloadEntries()
            loadToolData()
        }
        .onChange(of: state.profileText) { _ in reloadEntries() }
        .onChange(of: searchText) { _ in renderLimit = OrbitListPaging.nodePageSize }
        .onChange(of: policyFilter) { _ in renderLimit = OrbitListPaging.nodePageSize }
        .onChange(of: typeFilter) { _ in renderLimit = OrbitListPaging.nodePageSize }
        .navigationTitle("规则")
        .searchable(text: $searchText, prompt: "搜索类型、域名或策略")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Menu("按类型筛选") {
                        Button {
                            typeFilter = nil
                        } label: {
                            Label("全部类型",
                                  systemImage: typeFilter == nil
                                      ? "checkmark" : "circle")
                        }
                        ForEach(types, id: \.self) { type in
                            Button {
                                typeFilter = type
                            } label: {
                                Label(type,
                                      systemImage: typeFilter == type
                                          ? "checkmark" : "circle")
                            }
                        }
                    }
                    Menu("按策略筛选") {
                        Button {
                            policyFilter = nil
                        } label: {
                            Label("全部策略",
                                  systemImage: policyFilter == nil
                                      ? "checkmark" : "circle")
                        }
                        ForEach(policies, id: \.self) { policy in
                            Button {
                                policyFilter = policy
                            } label: {
                                Label(policy,
                                      systemImage: policyFilter == policy
                                          ? "checkmark" : "circle")
                            }
                        }
                    }
                } label: {
                    Image(systemName: (policyFilter == nil && typeFilter == nil)
                          ? "line.3.horizontal.decrease.circle"
                          : "line.3.horizontal.decrease.circle.fill")
                }
                .accessibilityLabel("筛选规则")
            }
            ToolbarItem(placement: .topBarTrailing) {
                Menu {
                    Button {
                        addPreset("PROTOCOL,UDP,REJECT")
                    } label: {
                        Label("一键 Block QUIC（UDP 拒绝）",
                              systemImage: "bolt.slash")
                    }
                    Button {
                        addPreset("IP-CIDR,192.168.0.0/16,DIRECT,no-resolve")
                        addPreset("IP-CIDR,10.0.0.0/8,DIRECT,no-resolve")
                        addPreset("DOMAIN-SUFFIX,local,DIRECT")
                    } label: {
                        Label("局域网直连预设", systemImage: "house")
                    }
                } label: {
                    Image(systemName: "wand.and.stars")
                }
                .accessibilityLabel("快速预设")
            }
            ToolbarItem(placement: .topBarTrailing) {
                EditButton()
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    showNewRule = true
                } label: {
                    // 与首页/策略/配置右上新增入口同尺寸
                    // （36pt 玻璃圆（图标档）），不再各页一个大小。
                    OrbitGlassPlusLabel(tint: .blue)
                }
                .accessibilityLabel("新增规则")
            }
        }
        .fullScreenCover(item: $editingEntry) { entry in
            RuleEditorView(editing: entry).environmentObject(state)
        }
        .fullScreenCover(isPresented: $showNewRule) {
            RuleEditorView(editing: nil).environmentObject(state)
        }
        .overlay(alignment: .bottom) {
            if state.undoText != nil {
                HStack(spacing: 12) {
                    Text(state.undoLabel ?? "已删除")
                        .font(.subheadline.weight(.medium))
                        .lineLimit(1)
                    Spacer()
                    OrbitCapsuleButton(title: "撤销") {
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
            }
        }
        .alert("提示", isPresented: Binding(
            get: { editError != nil },
            set: { if !$0 { editError = nil } })) {
            Button("好", role: .cancel) { editError = nil }
        } message: {
            Text(editError ?? "")
        }
    }

    private func moveRules(fromOffsets: IndexSet, toOffset: Int) {
        let newText = ProfileTextEditor.moveEntries(
            in: "Rule", fromOffsets: fromOffsets, toOffset: toOffset,
            text: state.profileText)
        editError = state.applyEditedText(newText, action: "规则排序")
    }

    private func addPreset(_ line: String) {
        guard !entries.contains(where: { $0.content == line }) else {
            editError = "该预设规则已存在。"
            return
        }
        let newText = ProfileTextEditor.insert(
            line: line, into: "Rule", text: state.profileText,
            atStart: true)
        editError = state.applyEditedText(newText, action: "添加预设规则")
    }

    private func deleteRules(at offsets: IndexSet) {
        state.markUndo(label: "删除 \(offsets.count) 条规则")
        var newText = state.profileText
        // 从后往前删，避免 occurrence 定位漂移。
        for offset in offsets.sorted(by: >) {
            let entry = filteredModels[offset].entry
            if let updated = ProfileTextEditor.delete(entry, text: newText) {
                newText = updated
            }
        }
        editError = state.applyEditedText(newText, action: "删除规则")
        if editError != nil { state.clearUndo() }
    }

    private func ruleRow(_ model: RuleRowModel) -> some View {
        let index = model.index
        let entry = model.entry
        let type = model.type
        let policy = model.policy
        let value = model.value
        return HStack(spacing: 10) {
            Text("\(index + 1)")
                .font(.caption2.monospacedDigit().weight(.semibold))
                .foregroundStyle(.secondary)
                .frame(width: OrbitButtonMetrics.rowBadgeSize,
                       height: OrbitButtonMetrics.rowBadgeSize)
                .background(Circle().fill(Color.secondary.opacity(0.10)))
            VStack(alignment: .leading, spacing: 4) {
                HStack(spacing: 6) {
                    Text(type)
                        .font(.caption2.weight(.bold))
                        .tracking(0.3)
                        .foregroundStyle(typeColor(type))
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Capsule()
                            .fill(typeColor(type).opacity(0.12)))
                    if !entry.enabled {
                        Text("已禁用")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.secondary)
                    }
                    // 命中计数徽标（键为规则原文，与隧道
                    // decision 计入口径一致；0 次不显示）。
                    if let hitCount = hitCounts[entry.content],
                       hitCount > 0 {
                        Text("命中 \(hitCount)")
                            .font(.caption2.monospacedDigit()
                                .weight(.semibold))
                            .foregroundStyle(OrbitTheme.accent)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(Capsule().fill(
                                OrbitTheme.accent.opacity(0.12)))
                            .fixedSize()
                    }
                }
                if !value.isEmpty {
                    Text(value)
                        .font(.subheadline)
                        .lineLimit(2)
                        .truncationMode(.middle)
                }
            }
            Spacer(minLength: 8)
            PolicyPill(policy: policy)
            Toggle("", isOn: Binding(
                get: { entry.enabled },
                set: { enabled in
                    if let newText = ProfileTextEditor.setEnabled(
                        entry, enabled: enabled, text: state.profileText) {
                        editError = state.applyEditedText(
                            newText,
                            action: enabled ? "启用规则" : "禁用规则")
                    }
                }))
                .labelsHidden()
                .accessibilityLabel("\(type) \(value) \(entry.enabled ? "已启用" : "已禁用")")
        }
        .padding(.vertical, 3)
        .opacity(entry.enabled ? 1 : 0.45)
        .contentShape(Rectangle())
        .onTapGesture { editingEntry = entry }
        .contextMenu {
            Button {
                editingEntry = entry
            } label: {
                Label("编辑规则", systemImage: "pencil")
            }
            Button {
                UIPasteboard.general.string = entry.content
            } label: {
                Label("复制规则行", systemImage: "doc.on.clipboard")
            }
            Button {
                let newText = ProfileTextEditor.insert(
                    line: entry.content, into: "Rule",
                    text: state.profileText)
                editError = state.applyEditedText(
                    newText, action: "复制为新规则")
            } label: {
                Label("复制为新规则", systemImage: "doc.on.doc")
            }
            Button(role: .destructive) {
                if let newText = ProfileTextEditor.delete(
                    entry, text: state.profileText) {
                    editError = state.applyEditedText(
                        newText, action: "删除规则")
                }
            } label: {
                Label("删除规则", systemImage: "trash")
            }
        }
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                if let offset = filteredModels.firstIndex(
                    where: { $0.entry.id == entry.id }) {
                    deleteRules(at: IndexSet([offset]))
                }
            } label: {
                Label("删除规则", systemImage: "trash")
            }
            Button {
                editingEntry = entry
            } label: {
                Label("编辑规则", systemImage: "pencil")
            }
            .tint(.blue)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("第 \(index + 1) 条，\(type) \(value)，策略 \(policy)\(entry.enabled ? "" : "，已禁用")\(hitCounts[entry.content].map { "，命中 \($0) 次" } ?? "")")
    }

    private func typeColor(_ type: String) -> Color {
        switch type.uppercased() {
        case "FINAL": return .purple
        case "GEOIP": return .teal
        case "RULE-SET", "DOMAIN-SET": return .indigo
        case let t where t.hasPrefix("IP-CIDR"): return .orange
        case let t where t.hasPrefix("DOMAIN"): return .blue
        default: return .secondary
        }
    }
}

/// 规则编辑表单：类型选择（动态提示）、值、策略选择、选项。
/// RULE-SET/DOMAIN-SET 的值即订阅 URL，可在此编辑更新间隔。
struct RuleEditorView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let editing: ProfileTextEditor.Entry?

    @State private var type = "DOMAIN-SUFFIX"
    @State private var value = ""
    @State private var policy = "DIRECT"
    @State private var optionsText = ""
    @State private var insertAtTop = false
    @State private var errorMessage: String?
    @State private var loaded = false

    /// 与 SurgeParser 已知规则类型全表一致：此前缺
    /// DOMAIN-REGEX/HOSTNAME-TYPE/SUBNET/CELLULAR-* 与
    /// PROCESS-NAME/DEVICE-NAME/MAC-ADDRESS，编辑这类
    /// 已有规则时 Picker 无对应项、类型显示为空。
    private static let types = [
        "DOMAIN", "DOMAIN-SUFFIX", "DOMAIN-KEYWORD", "DOMAIN-WILDCARD",
        "DOMAIN-REGEX", "HOSTNAME-TYPE",
        "IP-CIDR", "IP-CIDR6", "GEOIP", "IP-ASN", "DEST-PORT",
        "SRC-IP", "SRC-PORT", "IN-PORT", "PROTOCOL", "SUBNET",
        "CELLULAR-RADIO", "CELLULAR-CARRIER",
        "PROCESS-NAME", "DEVICE-NAME", "MAC-ADDRESS",
        "USER-AGENT", "URL-REGEX", "RULE-SET", "DOMAIN-SET",
        "SCRIPT", "AND", "OR", "NOT", "FINAL",
    ]

    private var valueHint: String {
        switch type {
        case "DOMAIN", "DOMAIN-SUFFIX": return "域名，如 example.com"
        case "DOMAIN-KEYWORD": return "关键词，如 ads"
        case "DOMAIN-WILDCARD": return "通配域名，如 *.example.com"
        case "IP-CIDR", "SRC-IP": return "网段，如 192.168.0.0/16"
        case "IP-CIDR6": return "IPv6 网段，如 ::1/128"
        case "GEOIP": return "国家码，如 CN"
        case "IP-ASN": return "ASN 号，如 13335"
        case "DEST-PORT", "SRC-PORT", "IN-PORT": return "端口，如 443"
        case "PROTOCOL": return "TCP / UDP / QUIC / STUN / MTProto / HTTP / HTTPS"
        case "USER-AGENT": return "UA 通配，如 *MicroMessenger*"
        case "URL-REGEX": return "URL 正则"
        case "RULE-SET", "DOMAIN-SET": return "规则集订阅 URL"
        case "SCRIPT": return "脚本名"
        case "AND", "OR", "NOT":
            return "子规则组合，如 ((DOMAIN-SUFFIX,example.com),(DEST-PORT,443))"
        case "DOMAIN-REGEX": return "域名正则，如 ^ads\\."
        case "HOSTNAME-TYPE": return "DOMAIN / IP / IPV4 / IPV6 / SIMPLE"
        case "SUBNET": return "网络条件，如 SSID:Home / TYPE:CELLULAR"
        case "CELLULAR-RADIO": return "无线技术，如 LTE / NR"
        case "CELLULAR-CARRIER": return "运营商名或 MCC-MNC"
        case "PROCESS-NAME": return "进程名（iOS 永不命中，仅兼容）"
        case "DEVICE-NAME": return "设备名（iOS 永不命中，仅兼容）"
        case "MAC-ADDRESS": return "MAC 地址（iOS 永不命中，仅兼容）"
        case "FINAL": return "兜底规则无值"
        default: return "规则值"
        }
    }

    private var policyCandidates: [String] {
        var items = ["DIRECT", "REJECT", "REJECT-TINYGIF",
                     "REJECT-DICT", "REJECT-200", "REJECT-IMG",
                     "REJECT-DROP", "REJECT-NO-DROP", "CELLULAR",
                     "CELLULAR-ONLY", "HYBRID", "NO-HYBRID"]
        items += state.profile.groups.map(\.name)
        items += state.profile.proxies.map(\.name)
        if !items.contains(policy) { items.append(policy) }
        return items
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    OrbitEditorHeader(
                        systemImage: "list.bullet.rectangle",
                        title: editing == nil ? "新增规则" : "编辑规则",
                        subtitle: "自上而下匹配，保存后热重载",
                        tint: .blue)
                }
                Section {
                    Picker("类型", selection: $type) {
                        // 未知/新类型（如导入的未来类型）也列出
                        // 当前值，编辑不丢类型、Picker 不空白。
                        ForEach(Self.types.contains(type)
                                ? Self.types : Self.types + [type],
                                id: \.self) { item in
                            Text(item).tag(item)
                        }
                    }
                    if type != "FINAL" {
                        TextField(valueHint, text: $value)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                            .font(.system(.body, design: .monospaced))
                    }
                    Picker("策略", selection: $policy) {
                        ForEach(policyCandidates, id: \.self) { item in
                            Text(item).tag(item)
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: "规则",
                                       systemImage: "list.bullet.rectangle",
                                       tint: .blue)
                } footer: {
                    if type == "RULE-SET" || type == "DOMAIN-SET" {
                        Text("规则集订阅：在下方选项填 update-interval=86400 控制刷新间隔；刷新入口在「配置 > 远程资源」。")
                    } else if editing == nil {
                        Text("新规则默认加到末尾（FINAL 之前请手动排序）；打开下方开关可加到最前面优先匹配。")
                    }
                }
                Section {
                    TextField("选项，如 no-resolve 或 update-interval=86400",
                              text: $optionsText)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.system(.body, design: .monospaced))
                    if editing == nil {
                        Toggle("插入到最前面", isOn: $insertAtTop)
                    }
                } header: {
                    OrbitSectionHeader(title: "选项",
                                       systemImage: "slider.horizontal.3",
                                       tint: .gray)
                }
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "xmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(OrbitTheme.danger)
                    }
                }
            }
            .orbitListStyle(accent: .blue)
            .navigationTitle(editing == nil ? "新增规则" : "编辑规则")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("保存") { save() }.bold()
                }
            }
            .onAppear(perform: load)
        }
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        if let group = state.profile.groups.first {
            policy = group.name
        }
        guard let entry = editing else { return }
        let parts = ProfileTextEditor.splitTopLevel(entry.content)
        guard let first = parts.first else { return }
        type = first.uppercased()
        policy = ProfileTextEditor.rulePolicy(of: entry.content) ?? "DIRECT"
        if type == "FINAL" {
            value = ""
            optionsText = parts.dropFirst(2).joined(separator: ",")
        } else if ["AND", "OR", "NOT"].contains(type) {
            value = parts.count > 2
                ? parts[1..<(parts.count - 1)].joined(separator: ",")
                : ""
            optionsText = ""
        } else {
            value = parts.count > 1 ? parts[1] : ""
            optionsText = parts.dropFirst(3).joined(separator: ",")
        }
    }

    private func save() {
        let trimmedValue = value.trimmingCharacters(in: .whitespaces)
        if type != "FINAL", trimmedValue.isEmpty {
            errorMessage = "规则值不能为空。"; return
        }
        let options = optionsText
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
        let line = ProfileTextEditor.ruleLine(
            type: type, value: type == "FINAL" ? "" : trimmedValue,
            policy: policy, options: options)
        let newText: String
        if let entry = editing {
            guard let replaced = ProfileTextEditor.replace(
                entry, with: line, text: state.profileText) else {
                errorMessage = "原规则已不存在，请返回刷新。"
                return
            }
            newText = replaced
        } else {
            newText = ProfileTextEditor.insert(
                line: line, into: "Rule", text: state.profileText,
                atStart: insertAtTop)
        }
        if let error = state.applyEditedText(
            newText, action: editing == nil ? "新增规则" : "编辑规则") {
            errorMessage = error
        } else {
            dismiss()
        }
    }
}
