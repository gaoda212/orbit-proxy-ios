import SwiftUI
import UIKit

/// 通用段落条目编辑器（脚本/重写/本地响应/域名映射/信息面板/通用参数等）：
/// 列表 + 新增/编辑（原始行表单，带格式示例）+ 删除 + 启用开关
/// + 拖拽排序。参考 Surge 的段落组织与 FlClash 的列表编辑习惯：
/// 左滑删除、长按菜单、编辑按钮排序。
/// 条件导航标题：title 为 nil 时不挂 navigationTitle
/// （嵌入分段页由宿主设标题）。
private struct SectionEntriesTitleModifier: ViewModifier {
    let title: String?
    func body(content: Content) -> some View {
        if let title {
            content.navigationTitle(title)
        } else {
            content
        }
    }
}

struct SectionEntriesView: View {
    @EnvironmentObject var state: AppState
    let title: String
    let section: String
    let systemImage: String
    let tint: Color
    /// 新增/编辑表单的格式示例与说明。
    let example: String
    let footer: String
    /// General 等 key=value 段不提供启用开关（注释掉即删除语义不同）。
    var allowToggle: Bool = true
    var allowReorder: Bool = true
    /// 敏感段（Keystore/MTProto）：列表行只显示键名 +
    /// 遮罩值，secret/证书明文不摆在列表里；
    /// 编辑表单与长按复制仍是原文。
    var maskValues: Bool = false
    /// 嵌入分段页（重写三类合并页）时不自设导航标题，
    /// 标题由宿主页承担（入口名 = 宿主标题「重写」）；
    /// 搜索/工具栏/新增编辑照常。
    var embedded: Bool = false

    @State private var editingEntry: ProfileTextEditor.Entry?
    @State private var showNew = false
    @State private var searchText = ""
    @State private var editError: String?

    /// 缓存解析结果：旧实现每次 body 全文扫描解析段落，
    /// 且 filtered/count 反复求值；配置变化时才重算。
    @State private var entries: [ProfileTextEditor.Entry] = []

    /// 过滤结果备忘（同规则页）：body 无关发布不重过滤
    /// 全部条目（域名映射等段可达数千条）。
    private final class FilterCache {
        var version = -1
        var search = ""
        var value: [ProfileTextEditor.Entry] = []
    }

    @State private var filterCache = FilterCache()
    @State private var entriesVersion = 0
    /// 渲染上限（域名映射等段可达数千条）：先 200 条，
    /// 底部逐页展开；搜索变化重置（同规则页口径）。
    @State private var renderLimit = OrbitListPaging.nodePageSize

    /// 解析代次：后台解析回来时文本已变则丢弃旧结果。
    @State private var reloadGeneration = 0

    private func reloadEntries() {
        // 全文扫描解析放后台（域名映射等段可达数千条），
        // 主线程只赋值。
        reloadGeneration += 1
        let generation = reloadGeneration
        let text = state.profileText
        let sectionName = section
        Task {
            let parsed = await Task.detached(priority: .utility) {
                ProfileTextEditor.entries(
                    in: sectionName, text: text)
            }.value
            guard generation == reloadGeneration else { return }
            entries = parsed
            entriesVersion += 1
        }
    }

    /// 当前搜索筛选结果；body 展示与 onDelete 下标共用同一口径，
    /// 避免 body 局部变量在 delete(at:) 中不可见。
    private var filtered: [ProfileTextEditor.Entry] {
        if filterCache.version == entriesVersion,
           filterCache.search == searchText {
            return filterCache.value
        }
        let value = searchText.isEmpty
            ? entries
            : entries.filter {
                $0.content.localizedCaseInsensitiveContains(searchText)
            }
        filterCache.version = entriesVersion
        filterCache.search = searchText
        filterCache.value = value
        return value
    }

    var body: some View {
        let filtered = filtered
        return List {
            if entries.isEmpty {
                EmptyStateView(systemImage: systemImage,
                               title: "暂无\(title)",
                               message: "点右上角 + 新增。示例：\n\(example)",
                               tint: tint,
                               actionTitle: "新增") { showNew = true }
            } else if filtered.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的\(title)",
                               message: "换个关键词，或清除搜索查看全部条目。",
                               tint: tint,
                               actionTitle: "清除搜索") { searchText = "" }
            } else {
                Section {
                    ForEach(filtered.prefix(renderLimit)) { entry in
                        entryRow(entry)
                    }
                    .onMove(perform: (allowReorder && searchText.isEmpty)
                            ? move : nil)
                    .onDelete(perform: delete)
                    if filtered.count > renderLimit {
                        OrbitShowMoreButton(shown: renderLimit,
                                            total: filtered.count) {
                            renderLimit += OrbitListPaging.nodePageSize
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: title, systemImage: systemImage,
                                       count: filtered.count, tint: tint)
                } footer: {
                    Text(footer)
                }
            }
        }
        .orbitListStyle(accent: tint)
        .onAppear { reloadEntries() }
        .onChange(of: state.profileText) { _ in reloadEntries() }
        .onChange(of: searchText) { _ in renderLimit = OrbitListPaging.nodePageSize }
        // embedded 时不设标题，避免盖掉宿主页「重写」。
        .modifier(SectionEntriesTitleModifier(
            title: embedded ? nil : title))
        .searchable(text: $searchText, prompt: "搜索")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) { EditButton() }
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    showNew = true
                } label: {
                    // 与各一级页右上新增入口同尺寸（36pt 玻璃圆（图标档））。
                    OrbitGlassPlusLabel(tint: tint)
                }
                .accessibilityLabel("新增\(title)")
            }
        }
        .fullScreenCover(item: $editingEntry) { entry in
            entryEditor(editing: entry)
                .environmentObject(state)
        }
        .fullScreenCover(isPresented: $showNew) {
            entryEditor(editing: nil)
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

    /// 新增/编辑入口：有结构化表单的段（脚本/域名映射/
    /// 本地响应/信息面板/三类重写/MTProto）走字段表单，
    /// 其余段保留原始行编辑。
    @ViewBuilder
    private func entryEditor(
        editing: ProfileTextEditor.Entry?) -> some View {
        if SectionEntryFormKind(section: section) != nil {
            SectionEntryFormView(title: title, section: section,
                                 example: example,
                                 editing: editing)
        } else {
            SectionEntryEditorView(title: title, section: section,
                                   example: example,
                                   editing: editing)
        }
    }

    private func entryRow(_ entry: ProfileTextEditor.Entry) -> some View {
        HStack(spacing: 10) {
            OrbitIconBadge(systemImage: systemImage,
                           tint: entry.enabled ? tint : .gray, size: 28)
            VStack(alignment: .leading, spacing: 2) {
                Text(maskValues
                     ? OrbitSensitiveText.maskedEntry(entry.content)
                     : (entry.name ?? entry.content))
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                if entry.name != nil, !maskValues {
                    Text(entry.content)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                        .lineLimit(2)
                        .truncationMode(.middle)
                }
                if !entry.enabled {
                    Text("已禁用").font(.caption2.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if allowToggle {
                Toggle("", isOn: Binding(
                    get: { entry.enabled },
                    set: { enabled in
                        if let newText = ProfileTextEditor.setEnabled(
                            entry, enabled: enabled,
                            text: state.profileText) {
                            editError = state.applyEditedText(
                                newText,
                                action: enabled ? "启用\(title)"
                                                : "禁用\(title)")
                        }
                    }))
                    .labelsHidden()
            }
        }
        .padding(.vertical, 2)
        .opacity(entry.enabled ? 1 : 0.45)
        .contentShape(Rectangle())
        .onTapGesture { editingEntry = entry }
        .contextMenu {
            Button {
                editingEntry = entry
            } label: {
                Label("编辑", systemImage: "pencil")
            }
            Button {
                UIPasteboard.general.string = entry.content
            } label: {
                Label("复制条目行", systemImage: "doc.on.clipboard")
            }
            Button(role: .destructive) {
                if let newText = ProfileTextEditor.delete(
                    entry, text: state.profileText) {
                    editError = state.applyEditedText(
                        newText, action: "删除\(title)")
                }
            } label: {
                Label("删除", systemImage: "trash")
            }
        }
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                if let newText = ProfileTextEditor.delete(
                    entry, text: state.profileText) {
                    editError = state.applyEditedText(
                        newText, action: "删除\(title)")
                }
            } label: {
                Label("删除", systemImage: "trash")
            }
            Button {
                editingEntry = entry
            } label: {
                Label("编辑", systemImage: "pencil")
            }
            .tint(.blue)
        }
    }

    private func move(fromOffsets: IndexSet, toOffset: Int) {
        let newText = ProfileTextEditor.moveEntries(
            in: section, fromOffsets: fromOffsets, toOffset: toOffset,
            text: state.profileText)
        editError = state.applyEditedText(newText, action: "\(title)排序")
    }

    private func delete(at offsets: IndexSet) {
        // 先快照筛选结果：逐条删除会改 profileText 并触发重载，
        // offsets 必须始终对应删除前的列表。
        let snapshot = filtered
        var newText = state.profileText
        for offset in offsets.sorted(by: >) {
            guard snapshot.indices.contains(offset) else { continue }
            if let updated = ProfileTextEditor.delete(
                snapshot[offset], text: newText) {
                newText = updated
            }
        }
        editError = state.applyEditedText(newText, action: "删除\(title)")
    }
}

/// 单条原始行编辑（等宽字体 + 示例 + 保存校验）。
struct SectionEntryEditorView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let title: String
    let section: String
    let example: String
    let editing: ProfileTextEditor.Entry?

    @State private var draft = ""
    @State private var errorMessage: String?
    @State private var loaded = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    OrbitEditorHeader(
                        systemImage: "square.and.pencil",
                        title: editing == nil ? "新增\(title)" : "编辑\(title)",
                        subtitle: "保存时校验整份配置，校验不过不写入",
                        tint: .blue)
                }
                Section {
                    TextEditor(text: $draft)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 110)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                } header: {
                    OrbitSectionHeader(title: "\(title)条目",
                                       systemImage: "square.and.pencil",
                                       tint: .blue)
                } footer: {
                    Text("格式示例：\n\(example)\n保存时会校验整份配置，校验不过不写入。")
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
            .navigationTitle(editing == nil ? "新增\(title)" : "编辑\(title)")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("保存") { save() }.bold()
                }
            }
            .onAppear {
                guard !loaded else { return }
                loaded = true
                draft = editing?.content ?? ""
            }
        }
    }

    private func save() {
        let line = draft.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !line.isEmpty else {
            errorMessage = "内容不能为空。"; return
        }
        guard !line.contains("\n") else {
            errorMessage = "一条条目只能写一行。"; return
        }
        let newText: String
        if let entry = editing {
            guard let replaced = ProfileTextEditor.replace(
                entry, with: line, text: state.profileText) else {
                errorMessage = "原条目已不存在，请返回刷新。"
                return
            }
            newText = replaced
        } else {
            newText = ProfileTextEditor.insert(
                line: line, into: section, text: state.profileText)
        }
        if let error = state.applyEditedText(
            newText, action: editing == nil ? "新增\(title)"
                                            : "编辑\(title)") {
            errorMessage = error
        } else {
            dismiss()
        }
    }
}

// MARK: - 各段落编辑页（配置 > 内容编辑 入口，入口名 = 本页标题）

struct ScriptEditorListView: View {
    var body: some View {
        SectionEntriesView(
            title: "脚本", section: "Script",
            systemImage: "curlybraces", tint: .purple,
            example: "AdBlock = type=http-request, pattern=^https://ads\\.example\\.com, script-path=https://example.com/adblock.js, requires-body=false",
            footer: "type 支持 http-request/http-response/cron/generic/rule/dns；http 类 pattern 只跑首个命中脚本。engine=auto/jsc/webview（webview 在隧道扩展进程无 WebKit，回退 JavaScriptCore 并记日志；JSC 至多 2 会话并行，超出排队）。cron 写 wake-system=true 排唤醒通知，App 启动/回前台补跑错过的触发。开关可临时禁用脚本。")
    }
}

/// 重写三类合并一页分段切换（学请求与日志）：入口名 =
/// 标题「重写」，URL/Header/Body 在页内分段，不再钻
/// 内容编辑 > 重写 > 某类 > 条目 四层。计数显示在分段
/// 标签上；每类条目编辑（增删改/开关/排序/搜索）复用
/// SectionEntriesView embedded 模式。
struct RewriteEditorListView: View {
    @EnvironmentObject var state: AppState
    @State private var kindIndex = 0

    /// 三类重写计数备忘：旧实现 body 内对整份配置文本
    /// 全文扫描解析 3 遍只为数条数；配置版本不变复用。
    private final class CountsCache {
        var version = -1
        var value = (url: 0, header: 0, body: 0)
    }

    @State private var countsCache = CountsCache()

    private var counts: (url: Int, header: Int, body: Int) {
        if countsCache.version == state.profileVersion {
            return countsCache.value
        }
        let value = (url: count("URL Rewrite"),
                     header: count("Header Rewrite"),
                     body: count("Body Rewrite"))
        countsCache.version = state.profileVersion
        countsCache.value = value
        return value
    }

    var body: some View {
        let counts = counts
        return Group {
            switch kindIndex {
            case 1:
                SectionEntriesView(
                    title: "Header 重写", section: "Header Rewrite",
                    systemImage: "text.badge.plus", tint: .teal,
                    example: "http-request ^https?://example\\.com header-add X-Test value",
                    footer: "格式：阶段 URL正则 操作 头名 [值]，操作为 header-add/header-del/header-replace/header-replace-regex（后者为 头名 查找正则 替换模板，含空格时双引号包裹）。每类重写可增删改、开关与排序；保存后热重载。",
                    embedded: true)
            case 2:
                SectionEntriesView(
                    title: "Body 重写", section: "Body Rewrite",
                    systemImage: "doc.text.magnifyingglass",
                    tint: .teal,
                    example: "http-response ^https://example\\.com value abc",
                    footer: "格式：阶段 URL正则 查找正则 替换文本，可在一行写多组查找/替换（依次应用，含空格时双引号包裹）；支持 http-response-jq 变体。每类重写可增删改、开关与排序；保存后热重载。",
                    embedded: true)
            default:
                SectionEntriesView(
                    title: "URL 重写", section: "URL Rewrite",
                    systemImage: "link", tint: .teal,
                    example: "^https?://example\\.com/old https://example.com/new 302",
                    footer: "格式：URL正则 替换地址 动作（302/307/reject/reject-200 等）。替换地址支持 $1 捕获与 {{{GATEWAY_ADDRESS}}}（当前默认网关，取不到时占位保留）。每类重写可增删改、开关与排序；保存后热重载。",
                    embedded: true)
            }
        }
        .navigationTitle("重写")
        .navigationBarTitleDisplayMode(.inline)
        .safeAreaInset(edge: .top) {
            OrbitGlassSegmentedControl(
                items: [
                    .init(title: "URL",
                          systemImage: "link",
                          badge: counts.url),
                    .init(title: "Header",
                          systemImage: "text.badge.plus",
                          badge: counts.header),
                    .init(title: "Body",
                          systemImage: "doc.text.magnifyingglass",
                          badge: counts.body),
                ],
                selection: $kindIndex,
                tint: .teal)
                .padding(.horizontal, OrbitTheme.pageMargin)
                .padding(.vertical, 8)
                .background(.bar)
        }
    }

    private func count(_ section: String) -> Int {
        ProfileTextEditor.entries(in: section, text: state.profileText).count
    }
}

struct MapLocalEditorListView: View {
    var body: some View {
        SectionEntriesView(
            title: "本地响应", section: "Map Local",
            systemImage: "doc.badge.gearshape", tint: .orange,
            example: "^http://example\\.com/json data-type=text data=\"{}\" status-code=200",
            footer: "[Map Local] 命中后不发上游，直接以本地数据合成响应。data-type 支持 text/tiny-gif/base64/file。")
    }
}

struct HostEditorListView: View {
    var body: some View {
        SectionEntriesView(
            title: "域名映射", section: "Host",
            systemImage: "network", tint: .cyan,
            example: "example.com = 1.2.3.4",
            footer: "[Host] 值可为固定 IP、别名域名、server:<dns>（支持 https/h3/tls/quic/tcp）或 script:<脚本名>；pattern 支持 * 通配，也可用 DOMAIN-SET:<url> / RULE-SET:<url> 集合前缀（仅域名条目参与）。DNS 改动将热下发到运行中的隧道。")
    }
}

/// 信息面板：预览与编辑同页（静态内容直接展示，动态脚本
/// 点刷新运行，点按行直接进字段表单编辑，左滑删除，
/// 长按禁用/复制）。不再钻「信息面板条目」二级列表，
/// 内容编辑 -> 信息面板 -> 条目表单两层到底。
struct PanelEditorListView: View {
    @EnvironmentObject var state: AppState
    @State private var showNew = false
    @State private var editingEntry: ProfileTextEditor.Entry?
    @State private var editError: String?

    private static let example =
        "PanelA = title=\"标题\", content=\"内容\", style=info"

    var body: some View {
        List {
            if state.profile.panels.isEmpty {
                EmptyStateView(systemImage: "rectangle.on.rectangle",
                               title: "没有信息面板",
                               message: "新增 [Panel] 条目后，静态内容与动态脚本结果显示在这里。示例：\n\(Self.example)",
                               tint: .pink,
                               actionTitle: "新增") { showNew = true }
            } else {
                Section {
                    ForEach(state.profile.panels) { panel in
                        panelRow(panel)
                    }
                } header: {
                    OrbitSectionHeader(title: "信息面板",
                                       systemImage: "rectangle.on.rectangle",
                                       count: state.profile.panels.count,
                                       tint: .pink)
                } footer: {
                    Text("点按面板直接编辑字段，左滑删除，长按禁用/复制。动态面板点右侧刷新运行脚本；带 update-interval 的面板进入本页时自动刷新。")
                }
            }
        }
        .orbitListStyle(accent: .pink)
        .navigationTitle("信息面板")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    showNew = true
                } label: {
                    OrbitGlassPlusLabel(tint: .pink)
                }
                .accessibilityLabel("新增信息面板条目")
            }
        }
        .fullScreenCover(isPresented: $showNew) {
            SectionEntryFormView(title: "信息面板", section: "Panel",
                                 example: Self.example, editing: nil)
                .environmentObject(state)
        }
        .fullScreenCover(item: $editingEntry) { entry in
            SectionEntryFormView(title: "信息面板", section: "Panel",
                                 example: Self.example,
                                 editing: entry)
                .environmentObject(state)
        }
        .alert("提示", isPresented: Binding(
            get: { editError != nil },
            set: { if !$0 { editError = nil } })) {
            Button("好", role: .cancel) { editError = nil }
        } message: {
            Text(editError ?? "")
        }
        .task {
            for panel in state.profile.panels
            where panel.scriptName != nil
                && state.scriptScheduler.panelUpdateDue(panel) {
                _ = await state.scriptScheduler.runPanel(
                    panel: panel, profile: state.profile,
                    trigger: "auto-interval")
            }
        }
    }

    @ViewBuilder
    private func panelRow(_ panel: PanelRule) -> some View {
        let result = state.scriptScheduler.panelResults[panel.name]
        // Panel icon：脚本 $done({icon, icon-color}) 非空时
        // 优先，其次静态条目 icon=/icon-color=；脚本回空串
        // 不冲掉静态图标，无效符号/颜色回退默认（解析与
        // 缓存见 OrbitPanelIcon，滚动时不逐行查符号表）。
        let iconName = OrbitPanelIcon.systemImage(
            OrbitPanelIcon.resolvedRaw(
                script: result?.panelIcon,
                staticValue: panel.options["icon"]))
        let iconTint = OrbitPanelIcon.color(
            OrbitPanelIcon.resolvedRaw(
                script: result?.panelIconColor,
                staticValue: panel.options["icon-color"]))
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 10) {
                OrbitIconBadge(systemImage: iconName,
                               tint: iconTint,
                               size: OrbitButtonMetrics.rowBadgeSize)
                Text(result?.panelTitle ?? panel.title ?? panel.name)
                    .font(.headline)
                    .lineLimit(1)
                Spacer()
                if let style = result?.panelStyle ?? panel.style {
                    KindBadge(text: style)
                }
                if panel.scriptName != nil {
                    OrbitIconButton(systemImage: "arrow.clockwise",
                                    label: "刷新面板") {
                        Task {
                            _ = await state.scriptScheduler.runPanel(
                                panel: panel, profile: state.profile)
                        }
                    }
                }
            }
            if let content = result?.panelContent ?? panel.content {
                Text(content)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 38)
            }
            if let error = result?.error {
                Label("脚本失败：\(error)",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(OrbitTheme.danger)
                    .padding(.leading, 38)
            }
            if let scriptName = panel.scriptName {
                Text("脚本：\(scriptName)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 38)
            }
        }
        .padding(.vertical, 3)
        .contentShape(Rectangle())
        .contextMenu {
            if let content = result?.panelContent ?? panel.content {
                Button {
                    UIPasteboard.general.string = content
                } label: {
                    Label("复制面板内容",
                          systemImage: "doc.on.clipboard")
                }
            }
            Button {
                UIPasteboard.general.string = panel.raw
            } label: {
                Label("复制条目行", systemImage: "doc.on.doc")
            }
            if panel.scriptName != nil {
                Button {
                    Task {
                        _ = await state.scriptScheduler.runPanel(
                            panel: panel, profile: state.profile)
                    }
                } label: {
                    Label("刷新面板", systemImage: "arrow.clockwise")
                }
            }
            Button {
                editPanel(panel)
            } label: {
                Label("编辑", systemImage: "pencil")
            }
            Button {
                togglePanel(panel)
            } label: {
                Label("禁用/启用", systemImage: "pause.circle")
            }
            Button(role: .destructive) {
                deletePanel(panel)
            } label: {
                Label("删除", systemImage: "trash")
            }
        }
        .onTapGesture { editPanel(panel) }
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                deletePanel(panel)
            } label: {
                Label("删除", systemImage: "trash")
            }
            Button {
                editPanel(panel)
            } label: {
                Label("编辑", systemImage: "pencil")
            }
            .tint(.blue)
        }
    }

    /// 面板名 -> [Panel] 条目（模块合并来的面板不在
    /// 当前配置文本里，明确提示去模块里改，不假装可编）。
    private func panelEntry(
        _ panel: PanelRule) -> ProfileTextEditor.Entry? {
        ProfileTextEditor.entry(named: panel.name, in: "Panel",
                                text: state.profileText)
    }

    private func editPanel(_ panel: PanelRule) {
        if let entry = panelEntry(panel) {
            editingEntry = entry
        } else {
            editError = "面板「\(panel.name)」不在当前配置的 "
                + "[Panel] 段里（可能来自模块），请在模块里编辑。"
        }
    }

    private func deletePanel(_ panel: PanelRule) {
        guard let entry = panelEntry(panel),
              let newText = ProfileTextEditor.delete(
                  entry, text: state.profileText) else {
            editError = "面板「\(panel.name)」不在当前配置的 "
                + "[Panel] 段里（可能来自模块），无法在此删除。"
            return
        }
        editError = state.applyEditedText(newText,
                                          action: "删除信息面板")
    }

    private func togglePanel(_ panel: PanelRule) {
        guard let entry = panelEntry(panel),
              let newText = ProfileTextEditor.setEnabled(
                  entry, enabled: !entry.enabled,
                  text: state.profileText) else {
            editError = "面板「\(panel.name)」不在当前配置的 "
                + "[Panel] 段里（可能来自模块），无法在此禁用。"
            return
        }
        editError = state.applyEditedText(
            newText,
            action: entry.enabled ? "禁用信息面板"
                                  : "启用信息面板")
    }
}

struct GeneralEditorListView: View {
    var body: some View {
        SectionEntriesView(
            title: "全部参数（原始行）", section: "General",
            systemImage: "slider.horizontal.3", tint: .gray,
            example: "dns-server = 223.5.5.5, 8.8.8.8",
            footer: "常用键：loglevel（verbose/notify/info/warning/error）、dns-server、encrypted-dns-server（https/h3/tls/quic/tcp/off）、fake-ip、ipv6、skip-proxy、show-error-page-for-reject。DNS 类改动将热下发到运行中的隧道。",
            allowToggle: false, allowReorder: false)
    }
}

/// MITM 编辑：总开关 + 域名列表增删（- 前缀为排除项）。
struct MITMEditorView: View {
    @EnvironmentObject var state: AppState
    @State private var newHostname = ""
    @State private var editError: String?
    /// 域名分页 60/页（可达数百）。
    @State private var hostnameRenderLimit =
        OrbitListPaging.nodePageSize

    private var mitm: MITMConfig { state.profile.mitm }

    var body: some View {
        List {
            Section {
                Toggle(isOn: Binding(
                    get: { mitm.enabled },
                    set: { setEnabled($0) })) {
                    OrbitIconLabel(title: "启用 MITM",
                                   systemImage: "lock.shield",
                                   tint: .purple)
                }
            } footer: {
                Text("开启后对下方域名做 HTTPS 解密（需在设置里安装并信任 CA 证书）。开关与域名改动保存后热重载，CA 本身需重启连接生成。")
            }
            Section {
                if mitm.hostnames.isEmpty {
                    Text("尚未添加域名，在下方输入后点「添加」。")
                        .foregroundStyle(.secondary)
                }
                ForEach(mitm.hostnames.prefix(hostnameRenderLimit),
                        id: \.self) { hostname in
                    HStack(spacing: 10) {
                        Image(systemName: hostname.hasPrefix("-")
                              ? "minus.circle" : "checkmark.circle")
                            .foregroundStyle(hostname.hasPrefix("-")
                                             ? OrbitTheme.danger
                                             : OrbitTheme.success)
                        Text(hostname)
                            .font(.subheadline.monospaced())
                            .lineLimit(1)
                    }
                }
                .onDelete(perform: deleteHostnames)
                if hostnameRenderLimit < mitm.hostnames.count {
                    OrbitShowMoreButton(
                        shown: hostnameRenderLimit,
                        total: mitm.hostnames.count) {
                        hostnameRenderLimit = OrbitListPaging
                            .expandedLimit(
                                current: hostnameRenderLimit,
                                total: mitm.hostnames.count)
                    }
                }
                HStack(spacing: 8) {
                    TextField("域名，如 *.example.com 或 -api.example.com",
                              text: $newHostname)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.system(.body, design: .monospaced))
                    OrbitCapsuleButton(title: "添加") { addHostname() }
                        .disabled(newHostname
                            .trimmingCharacters(in: .whitespaces).isEmpty)
                }
            } header: {
                OrbitSectionHeader(title: "解密域名",
                                   systemImage: "globe",
                                   count: mitm.hostnames.count,
                                   tint: .purple)
            } footer: {
                Text("支持 *.example.com 通配；- 前缀表示排除。左滑删除。")
            }
            Section {
                NavigationLink {
                    SectionEntriesView(
                        title: "高级参数（原始行）", section: "MITM",
                        systemImage: "slider.horizontal.3", tint: .gray,
                        example: "skip-server-cert-verify = true",
                        footer: "ca-passphrase / ca-p12 / skip-server-cert-verify 等参数在此编辑。enable 与 hostname 建议用上方控件。",
                        allowToggle: false, allowReorder: false)
                } label: {
                    OrbitIconLabel(title: "高级参数（原始行）",
                                   systemImage: "curlybraces", tint: .gray)
                }
            } header: {
                OrbitSectionHeader(title: "高级",
                                   systemImage: "slider.horizontal.3",
                                   tint: .gray)
            }
        }
        .orbitListStyle(accent: .purple)
        .navigationTitle("MITM")
        .alert("提示", isPresented: Binding(
            get: { editError != nil },
            set: { if !$0 { editError = nil } })) {
            Button("好", role: .cancel) { editError = nil }
        } message: {
            Text(editError ?? "")
        }
    }

    private func setEnabled(_ enabled: Bool) {
        let line = "enable = \(enabled ? "true" : "false")"
        let newText = ProfileTextEditor.upsertNamed(
            section: "MITM", line: line, text: state.profileText)
        editError = state.applyEditedText(newText, action: "MITM 开关")
    }

    private func writeHostnames(_ hostnames: [String]) {
        let line = "hostname = " + hostnames.joined(separator: ", ")
        let newText: String
        if hostnames.isEmpty,
           let entry = ProfileTextEditor.entry(
               named: "hostname", in: "MITM", text: state.profileText),
           let deleted = ProfileTextEditor.delete(
               entry, text: state.profileText) {
            newText = deleted
        } else {
            newText = ProfileTextEditor.upsertNamed(
                section: "MITM", line: line, text: state.profileText)
        }
        editError = state.applyEditedText(newText, action: "MITM 域名")
    }

    private func addHostname() {
        let hostname = newHostname
            .trimmingCharacters(in: .whitespaces)
        guard !hostname.isEmpty, !mitm.hostnames.contains(hostname)
        else { return }
        writeHostnames(mitm.hostnames + [hostname])
        newHostname = ""
    }

    private func deleteHostnames(at offsets: IndexSet) {
        var hostnames = mitm.hostnames
        hostnames.remove(atOffsets: offsets)
        writeHostnames(hostnames)
    }
}

/// 已安装模块文本编辑（等宽 + 保存校验由模块合并解析兜底）。
struct ModuleTextEditorView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let module: InstalledModule
    @State private var draft = ""
    @State private var errorMessage: String?
    @State private var loaded = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                TextEditor(text: $draft)
                    .font(.system(.footnote, design: .monospaced))
                    .lineSpacing(2)
                    .scrollContentBackground(.hidden)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                if let errorMessage {
                    Divider()
                    Label(errorMessage, systemImage: "xmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(OrbitTheme.danger)
                        .padding(10)
                }
            }
            .navigationTitle("编辑模块")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("保存") {
                        if let error = state.updateModuleText(
                            id: module.id, text: draft) {
                            errorMessage = error
                        } else {
                            dismiss()
                        }
                    }
                    .bold()
                }
            }
            .onAppear {
                guard !loaded else { return }
                loaded = true
                draft = module.text
            }
        }
    }
}

/// [General] 结构化设置表单：全部已知参数都有 UI 入口，
/// 未知键在「全部参数（原始行）」里增删改，不丢数据。
struct GeneralSettingsEditorView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var values: [String: String] = [:]
    @State private var toggles: [String: Bool] = [:]
    @State private var loadedValues: [String: String] = [:]
    @State private var loadedToggles: [String: Bool] = [:]
    @State private var loadedBlockQUIC = "per-policy"
    @State private var loaded = false
    @State private var editError: String?
    @State private var saved = false
    @State private var showExitConfirm = false

    private var isDirty: Bool {
        loaded && (values != loadedValues || toggles != loadedToggles
                   || blockQUIC != loadedBlockQUIC)
    }

    /// 通用参数字段：options 非 nil 为枚举 Picker
    /// （首项为空值 = 未设置、用官方/引擎默认，选中即
    /// 显示默认；保存时空值删键，不写冗余默认）。
    /// 数值/文本字段 hint 写「默认 xxx」作 placeholder
    /// 显示默认值，留空删键恢复默认。
    private struct GeneralField {
        let key: String
        let label: String
        let hint: String
        var options: [(value: String, label: String)]? = nil
    }

    private static let fields: [GeneralField] = [
        GeneralField(key: "loglevel", label: "日志级别",
                     hint: "默认 notify",
                     options: [("", "默认（notify）"),
                               ("verbose", "verbose"),
                               ("notify", "notify"),
                               ("info", "info"),
                               ("warning", "warning"),
                               ("error", "error")]),
        GeneralField(key: "dns-server", label: "DNS 服务器",
                     hint: "默认 system；如 223.5.5.5, 8.8.8.8"),
        GeneralField(key: "encrypted-dns-server",
                     label: "加密 DNS",
                     hint: "如 https://dns.alidns.com/dns-query，off 关闭"),
        GeneralField(key: "dns-final",
                     label: "DNS Final 服务器（Pipe）",
                     hint: "如 secure（[DNS Server] 名）"),
        GeneralField(key: "dns-strategy",
                     label: "DNS 策略（Pipe）",
                     hint: "默认 as_is",
                     options: [("", "默认（as_is）"),
                               ("as_is", "as_is"),
                               ("prefer_ipv4", "prefer_ipv4"),
                               ("prefer_ipv6", "prefer_ipv6"),
                               ("ipv4_only", "ipv4_only"),
                               ("ipv6_only", "ipv6_only")]),
        GeneralField(key: "fake-ip-range",
                     label: "Fake-IP 网段（Orbit 扩展）",
                     hint: "默认 198.18.0.1/16"),
        GeneralField(key: "always-real-ip",
                     label: "始终真实 IP 域名",
                     hint: "*.example.com"),
        GeneralField(key: "hijack-dns", label: "劫持 DNS",
                     hint: "8.8.8.8:53 或 *"),
        GeneralField(key: "skip-proxy", label: "系统代理例外",
                     hint: "192.168.0.0/16, *.local"),
        GeneralField(key: "tun-excluded-routes",
                     label: "TUN 排除网段",
                     hint: "192.168.0.0/16"),
        GeneralField(key: "tun-included-routes",
                     label: "TUN 纳入网段", hint: "10.0.0.0/8"),
        GeneralField(key: "ipv6-vif", label: "IPv6 VIF",
                     hint: "默认 disabled",
                     options: [("", "默认（disabled）"),
                               ("disabled", "disabled"),
                               ("auto", "auto"),
                               ("always", "always")]),
        GeneralField(key: "proxy-test-url",
                     label: "代理测速 URL",
                     hint: "默认 http://bing.com/"),
        GeneralField(key: "internet-test-url",
                     label: "网络测速 URL",
                     hint: "默认 http://bing.com/"),
        GeneralField(key: "test-timeout",
                     label: "测速超时（秒）", hint: "默认 5"),
        GeneralField(key: "proxy-test-udp",
                     label: "UDP 测速目标",
                     hint: "example.com@8.8.8.8"),
        GeneralField(key: "geoip-maxmind-url",
                     label: "GeoIP 数据库 URL",
                     hint: "https://example.com/Country.mmdb"),
        GeneralField(key: "geoip-db-url",
                     label: "GeoIP URL（Orbit 旧键）",
                     hint: "https://example.com/Country.mmdb"),
        GeneralField(key: "asn-db-url",
                     label: "ASN 数据库 URL",
                     hint: "https://example.com/asn.mmdb"),
        GeneralField(key: "geoip-db-update-interval",
                     label: "GeoIP 更新间隔（秒）",
                     hint: "默认 86400"),
        GeneralField(key: "asn-db-update-interval",
                     label: "ASN 更新间隔（秒）",
                     hint: "默认 86400"),
        GeneralField(key: "http-api", label: "本地 HTTP API",
                     hint: "key@127.0.0.1:6171"),
        GeneralField(key: "external-controller-access",
                     label: "外部控制器",
                     hint: "key@127.0.0.1:6171"),
        GeneralField(key: "wifi-access-http-port",
                     label: "Wi-Fi HTTP 代理端口",
                     hint: "默认 6152"),
        GeneralField(key: "wifi-access-socks5-port",
                     label: "Wi-Fi SOCKS5 端口",
                     hint: "默认 6153"),
        GeneralField(key: "wifi-access-http-auth",
                     label: "Wi-Fi 访问认证", hint: "user:pass"),
        GeneralField(key: "compatibility-mode",
                     label: "兼容模式",
                     hint: "默认 0",
                     options: [("", "默认（0）"),
                               ("0", "0"), ("1", "1"),
                               ("2", "2（仅 VIF，不设系统代理）"),
                               ("3", "3"), ("4", "4"),
                               ("5", "5")]),
        GeneralField(
            key: "udp-policy-not-supported-behaviour",
            label: "UDP 不支持策略行为", hint: "默认 REJECT",
            options: [("", "默认（REJECT）"),
                      ("REJECT", "REJECT"),
                      ("DIRECT", "DIRECT")]),
        GeneralField(key: "force-http-engine-hosts",
                     label: "强制 HTTP 引擎域名",
                     hint: "*.example.com"),
        GeneralField(key: "always-raw-tcp-hosts",
                     label: "始终原始 TCP 域名",
                     hint: "*.example.com"),
        GeneralField(key: "on-demand-ssid",
                     label: "On Demand SSID", hint: "HomeWiFi"),
        GeneralField(key: "on-demand-domain",
                     label: "On Demand 域名",
                     hint: "example.com"),
        GeneralField(key: "direct-region",
                     label: "Direct Region（Pipe）",
                     hint: "CN"),
    ]
    private static let toggleFields: [(key: String, label: String)] = [
        ("ipv6", "IPv6 防泄漏"),
        ("fake-ip", "Fake-IP（Orbit 扩展）"),
        ("allow-dns-svcb", "允许 DNS SVCB"),
        ("use-local-host-item-for-proxy", "代理域名用 Host 映射"),
        ("encrypted-dns-follow-outbound-mode", "加密 DNS 跟随出站模式"),
        ("encrypted-dns-skip-cert-verification", "加密 DNS 跳过证书校验"),
        ("disable-geoip-db-auto-update", "禁用 GeoIP 自动更新"),
        ("icmp-forwarding", "ICMP 转发（iOS 不支持）"),
        ("exclude-simple-hostnames", "排除简单主机名"),
        ("proxy-restricted-to-lan", "代理限局域网"),
        ("gateway-restricted-to-lan", "网关限局域网（iOS 不支持）"),
        ("udp-priority", "UDP 优先"),
        ("show-error-page-for-reject", "REJECT 显示错误页"),
        ("http-api-tls", "HTTP API TLS"),
        ("http-api-web-dashboard", "HTTP API Web 仪表盘"),
        ("http-api-mcp", "HTTP API MCP"),
        ("auto-suspend", "自动挂起"),
        ("allow-wifi-access", "允许 Wi-Fi 访问"),
        ("allow-hotspot-access", "允许热点访问"),
        ("wifi-assist", "Wi-Fi Assist（Wi-Fi 不佳时蜂窝辅助）"),
        ("all-hybrid", "全 Hybrid（始终 Wi-Fi+蜂窝并用）"),
        ("hide-vpn-icon", "隐藏 VPN 图标（iOS 不支持）"),
        ("include-all-networks", "包含所有网络"),
        ("include-local-networks", "包含本地网络"),
        ("include-apns", "包含 APNs"),
        ("include-cellular-services", "包含蜂窝服务"),
        ("include-device-communication", "包含设备通信"),
        ("tun2socks", "Rust tun2socks 内核"),
    ]
    /// 手册/引擎默认开的开关：缺省即开（见 load/save）。
    /// udp-priority 默认 true（游戏模式：高负载时优先
    /// 处理 UDP 包），tun2socks 默认启用 Rust 内核。
    private static let defaultOnToggleKeys: Set<String> = [
        "tun2socks", "udp-priority",
        // 手册/运行时默认开：缺省显示开，显式 false 才关
        // （PacketTunnelProvider / LocalProxyServer 同口径）。
        "exclude-simple-hostnames", "proxy-restricted-to-lan",
    ]
    /// iOS 无公开 API、运行时明确忽略的键：表单里禁用
    /// 并标注，不假装开关有效（原文仍可在全部参数里改，
    /// 校验报告会警告）。
    private static let unsupportedToggleKeys: Set<String> = [
        "icmp-forwarding", "gateway-restricted-to-lan",
        "hide-vpn-icon",
    ]
    @State private var blockQUIC: String = "per-policy"

    var body: some View {
        Form {
            Section {
                OrbitEditorHeader(
                    systemImage: "slider.horizontal.3",
                    title: "通用参数",
                    subtitle: "DNS、测速、On Demand 与数据库参数",
                    tint: .gray)
            }
            Section {
                ForEach(Self.fields, id: \.key) { field in
                    if let options = field.options {
                        Picker(field.label,
                               selection: binding(field.key)) {
                            ForEach(generalOptions(field, options),
                                    id: \.0) { option in
                                Text(option.label)
                                    .tag(option.value)
                            }
                        }
                    } else {
                        VStack(alignment: .leading, spacing: 3) {
                            Text(field.label)
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(.secondary)
                            TextField(field.hint,
                                      text: binding(field.key))
                                .autocorrectionDisabled()
                                .textInputAutocapitalization(.never)
                                .font(.system(.body,
                                              design: .monospaced))
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                OrbitSectionHeader(title: "通用与 DNS 参数",
                                   systemImage: "slider.horizontal.3",
                                   tint: .gray)
            } footer: {
                Text("枚举选「默认」或文本留空即删除该参数、恢复默认值（placeholder 即默认值）。DNS 类参数（dns-server/加密 DNS/Fake-IP）改动需重启连接生效，其余热重载。")
            }
            Section {
                Picker("阻止 QUIC（block-quic）", selection: $blockQUIC) {
                    Text("按策略").tag("per-policy")
                    Text("全部代理").tag("all-proxy")
                    Text("全部").tag("all")
                    Text("始终允许").tag("always-allow")
                }
                ForEach(Self.toggleFields, id: \.key) { field in
                    Toggle(isOn: toggleBinding(field.key)) {
                        HStack(spacing: 6) {
                            Text(field.label)
                            Text((toggles[field.key] ?? false)
                                 ? "开" : "关")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(
                                    (toggles[field.key] ?? false)
                                    ? OrbitTheme.success
                                    : .secondary)
                            Text(Self.defaultOnToggleKeys
                                 .contains(field.key)
                                 ? "默认开" : "默认关")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .disabled(Self.unsupportedToggleKeys
                        .contains(field.key))
                }
            } header: {
                OrbitSectionHeader(title: "开关", systemImage: "switch.2",
                                   tint: .teal)
            } footer: {
                Text("「UDP 优先」「Rust tun2socks 内核」「排除简单主机名」「代理限局域网」默认开。标注 iOS 不支持的开关在 iOS 上无公开 API，运行时忽略并在校验报告中警告。")
            }
            Section {
                Button {
                    save()
                } label: {
                    Text(saved ? "已保存" : "保存通用参数")
                }
                .orbitPrimaryButton()
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
                NavigationLink {
                    GeneralEditorListView()
                } label: {
                    OrbitIconLabel(title: "全部参数（原始行）",
                                   systemImage: "list.bullet", tint: .gray)
                }
            }
            if let editError {
                Section {
                    Label(editError, systemImage: "xmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(OrbitTheme.danger)
                }
            }
        }
        .orbitListStyle(accent: .gray)
        .navigationTitle("通用参数")
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    if isDirty { showExitConfirm = true } else { dismiss() }
                } label: {
                    HStack(spacing: 2) {
                        Image(systemName: "chevron.left")
                            .font(.body.weight(.semibold))
                        Text("内容编辑")
                    }
                }
                .accessibilityLabel("返回内容编辑")
            }
        }
        .confirmationDialog("有未保存的通用参数修改，放弃并返回？",
                            isPresented: $showExitConfirm,
                            titleVisibility: .visible) {
            Button("放弃修改", role: .destructive) { dismiss() }
            Button("继续编辑", role: .cancel) {}
        }
        .onAppear(perform: load)
    }


    /// 枚举 Picker 选项补当前未知值（如 ipv6-vif=off
    /// 旧写法），不改时原样保存，不被静默改义。
    private func generalOptions(
        _ field: GeneralField,
        _ options: [(value: String, label: String)]
    ) -> [(value: String, label: String)] {
        let current = values[field.key] ?? ""
        // 枚举值大小写归一显示：REJECT/DIRECT 以大写
        // 为准，其余小写；与选项仅大小写不同时选中该项。
        if options.contains(where: { $0.value == current }) {
            return options
        }
        return options + [(current, "当前值 \(current)")]
    }

    private func binding(_ key: String) -> Binding<String> {
        Binding(get: { values[key] ?? "" },
                set: { values[key] = $0; saved = false })
    }
    private func toggleBinding(_ key: String) -> Binding<Bool> {
        Binding(get: { toggles[key] ?? false },
                set: { toggles[key] = $0; saved = false })
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        for field in Self.fields {
            values[field.key] = state.profile.general[field.key] ?? ""
        }
        for field in Self.toggleFields {
            // 默认开的键（tun2socks、udp-priority 手册默认
            // true）：缺省显示开，显式 false 才关；其余缺省关。
            let raw = state.profile.general[field.key]?
                .lowercased()
            if Self.defaultOnToggleKeys.contains(field.key) {
                toggles[field.key] = !["false", "0", "no", "off"]
                    .contains(raw ?? "")
            } else {
                toggles[field.key] = ["true", "1", "yes", "on"]
                    .contains(raw ?? "")
            }
        }
        blockQUIC = state.profile.general["block-quic"]
            ?? "per-policy"
        if blockQUIC == "true" { blockQUIC = "all-proxy" }
        if blockQUIC == "false" { blockQUIC = "always-allow" }
        loadedValues = values
        loadedToggles = toggles
        loadedBlockQUIC = blockQUIC
    }

    private func save() {
        var newText = state.profileText
        for field in Self.fields {
            let value = (values[field.key] ?? "")
                .trimmingCharacters(in: .whitespaces)
            newText = writeGeneral(key: field.key, value: value,
                                   text: newText)
        }
        newText = writeGeneral(
            key: "block-quic",
            value: blockQUIC == "per-policy" ? "" : blockQUIC,
            text: newText)
        for field in Self.toggleFields {
            // 默认开的键（tun2socks/udp-priority）：关时写
            // false，开时删键恢复默认，不写冗余 true。
            let on = toggles[field.key] ?? false
            let value: String
            if Self.defaultOnToggleKeys.contains(field.key) {
                value = on ? "" : "false"
            } else {
                value = on ? "true" : ""
            }
            newText = writeGeneral(key: field.key, value: value,
                                   text: newText)
        }
        if let error = state.applyEditedText(newText, action: "通用参数") {
            editError = error
        } else {
            editError = nil
            saved = true
            loadedValues = values
            loadedToggles = toggles
            loadedBlockQUIC = blockQUIC
        }
    }

    private func writeGeneral(key: String, value: String,
                              text: String) -> String {
        if value.isEmpty {
            if let entry = ProfileTextEditor.entry(
                named: key, in: "General", text: text),
               let deleted = ProfileTextEditor.delete(entry, text: text) {
                return deleted
            }
            return text
        }
        return ProfileTextEditor.upsertNamed(
            section: "General", line: "\(key) = \(value)", text: text)
    }
}

// MARK: - 具名段落（[WireGuard 名]/[Tailscale 名]/[Ruleset 名]）

/// 具名段落条目编辑：段名含类型前缀（如 "WireGuard wg1"），
/// 与 ProfileTextEditor 的段名口径一致；段不存在时首条
/// 新增即在文末建段（insert 语义），故新建节点引用
/// section-name 后可直接在此补齐段内容，不必去原始文本。
/// WireGuard/Tailscale 含私钥/auth-key，列表遮罩；
/// Ruleset 子规则顺序即匹配顺序，可开关与排序。
struct NamedSectionEntriesView: View {
    let section: String

    private var kind: String {
        section.split(separator: " ").first.map(String.init) ?? section
    }

    var body: some View {
        switch kind.lowercased() {
        case "wireguard":
            SectionEntriesView(
                title: section, section: section,
                systemImage: "lock.shield", tint: .teal,
                example: "private-key = <base64 私钥>\nself-ip = 10.0.0.2\npeer = (public-key = <base64 公钥>, allowed-ips = \"0.0.0.0/0, ::/0\", endpoint = vpn.example.com:51820, keepalive = 25)",
                footer: "键：private-key / self-ip / self-ip-v6 / dns-server / mtu / allow-peer-access / accept-incoming / peer-passthrough-ports / listen-port；peer = (public-key, allowed-ips, endpoint, preshared-key, keepalive) 可多行，多 peer 按 allowed-ips 最长前缀路由。allow-peer-access 允许 peer 访问本机直通端口服务；accept-incoming 允许 peer 入站到其它目的并按 [Rule] 处理；listen-port 为服务端监听端口。列表已遮罩密钥。节点以 section-name=\(section.dropFirst(kind.count + 1)) 引用本段；保存后热重载，未变更的 WireGuard 保持连接，改密钥/端点建议重启连接。",
                allowToggle: false, allowReorder: false,
                maskValues: true)
        case "tailscale":
            SectionEntriesView(
                title: section, section: section,
                systemImage: "point.3.connected.trianglepath.dotted",
                tint: .indigo,
                example: "auth-key = tskey-auth-example\ncontrol-url = https://headscale.example.com\nhostname = orbit-ios",
                footer: "键：auth-key / control-url / hostname / accept-routes / exit-node / dns-server / mtu / allow-peer-access / accept-incoming / peer-passthrough-ports / listen-port / ephemeral / tags / idle-timeout（空闲超时秒，0 不回收；旧名 idle-keepalive 兼容）。allow-peer-access 允许 peer 访问本机直通端口服务；accept-incoming 允许 peer 入站到其它目的并按 [Rule] 处理；listen-port 为直连监听端口。列表已遮罩 auth-key。节点以 section-name=\(section.dropFirst(kind.count + 1)) 引用本段；保存后热重载，改身份/控制面建议重启连接。",
                allowToggle: false, allowReorder: false,
                maskValues: true)
        case "jq":
            SectionEntriesView(
                title: section, section: section,
                systemImage: "curlybraces.square", tint: .indigo,
                example: "def clean: del(.ads);",
                footer: "jq 库源码段：Body Rewrite 的 jq 表达式以 import \"路径\" as $x; 或 include \"路径\"; 引用本段（路径即段名后半，如 [JQ Library ads] 对应 import \"ads\"）。逐行编辑源码，不要开关/排序行序。",
                allowToggle: false, allowReorder: false)
        default:
            SectionEntriesView(
                title: section, section: section,
                systemImage: "list.bullet.rectangle", tint: .blue,
                example: "DOMAIN-SUFFIX,example.com\nIP-CIDR,10.0.0.0/8,no-resolve",
                footer: "内联规则集子规则（无策略列）：[Rule] 以 RULE-SET,\(section.dropFirst(kind.count + 1)),策略 引用；可嵌套 RULE-SET/DOMAIN-SET。顺序即匹配顺序，可开关与拖拽排序。")
        }
    }
}

/// 新建具名段落：选类型 + 填段名后进入条目编辑，
/// 首条保存时建段。已有段落直接在内容编辑目录里
/// 按段名列出（动态入口），不在此重复列。
struct NamedSectionCreateView: View {
    @State private var kind = "WireGuard"
    @State private var name = ""

    private var trimmedName: String {
        name.trimmingCharacters(in: .whitespaces)
    }
    private var isValid: Bool {
        !trimmedName.isEmpty
            && !trimmedName.contains("[")
            && !trimmedName.contains("]")
            && !trimmedName.contains("\n")
    }

    var body: some View {
        Form {
            Section {
                OrbitEditorHeader(
                    systemImage: "plus.rectangle.on.rectangle",
                    title: "新建具名段落",
                    subtitle: "WireGuard / Tailscale / Ruleset / JQ Library 段",
                    tint: .teal)
            }
            Section {
                Picker("段落类型", selection: $kind) {
                    Text("WireGuard").tag("WireGuard")
                    Text("Tailscale").tag("Tailscale")
                    Text("Ruleset").tag("Ruleset")
                    Text("JQ Library").tag("JQ Library")
                }
                TextField("段名，如 wg-home", text: $name)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            } header: {
                OrbitSectionHeader(title: "段落",
                                   systemImage: "rectangle.stack",
                                   tint: .teal)
            } footer: {
                Text("段名与节点 section-name（WireGuard/Tailscale）、[Rule] 的 RULE-SET 引用名（Ruleset）或 jq import/include 路径（JQ Library）保持一致；进入后新增第一条即建段，空段不会写入配置。")
            }
            Section {
                if isValid {
                    NavigationLink {
                        NamedSectionEntriesView(
                            section: "\(kind) \(trimmedName)")
                    } label: {
                        OrbitIconLabel(
                            title: "编辑 [\(kind) \(trimmedName)]",
                            systemImage: "square.and.pencil",
                            tint: .teal)
                    }
                } else {
                    Text("填写段名后可进入编辑（不能含 [ ]）。")
                        .foregroundStyle(.secondary)
                }
            }
        }
        .orbitListStyle(accent: .teal)
        .navigationTitle("新建具名段落")
        .navigationBarTitleDisplayMode(.inline)
    }
}
