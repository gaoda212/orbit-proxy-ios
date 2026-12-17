import SwiftUI
import UniformTypeIdentifiers
import UIKit

/// 配置页：当前配置摘要、问题报告、编辑/导入/导出入口，
/// 以及规则、脚本、重写、MITM、[General] 的只读明细入口。
struct ProfileView: View {
    @EnvironmentObject var state: AppState
    @State private var showImporter = false
    @State private var showRestoreConfirm = false
    @State private var importMessage: String?
    @State private var showSubscriptionImport = false
    @State private var showModuleImport = false
    @State private var newProfileName = ""
    @State private var showNewProfile = false
    @State private var renamingProfile: StoredProfile?
    @State private var renameText = ""

    private var errorCount: Int { state.issues.filter { $0.level == .error }.count }
    private var warningCount: Int { state.issues.filter { $0.level == .warning }.count }

    var body: some View {
        NavigationStack {
            List {
                profilesSection
                summarySection
                if !state.issues.isEmpty {
                    issuesSection
                }
                actionsSection
                detailSection
                resourcesSection
            }
            .navigationTitle("配置")
            .fileImporter(isPresented: $showImporter,
                          allowedContentTypes: Self.importTypes) { result in
                handleImport(result)
            }
            .confirmationDialog("恢复示例配置？", isPresented: $showRestoreConfirm,
                                titleVisibility: .visible) {
                Button("恢复示例配置", role: .destructive) { state.restoreSampleProfile() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("当前配置将被内置示例（占位节点）覆盖，此操作不可撤销。")
            }
            .sheet(isPresented: $showSubscriptionImport) {
                SubscriptionImportView()
                    .environmentObject(state)
            }
            .sheet(isPresented: $showModuleImport) {
                ModuleImportView()
                    .environmentObject(state)
            }
            .alert("新建配置", isPresented: $showNewProfile) {
                TextField("配置名称", text: $newProfileName)
                Button("创建") {
                    state.createProfile(
                        name: newProfileName.isEmpty ? "新配置" : newProfileName)
                    newProfileName = ""
                }
                Button("取消", role: .cancel) { newProfileName = "" }
            }
            .alert("重命名配置", isPresented: Binding(
                get: { renamingProfile != nil },
                set: { if !$0 { renamingProfile = nil } })) {
                TextField("配置名称", text: $renameText)
                Button("保存") {
                    if let profile = renamingProfile {
                        state.renameProfile(id: profile.id, to: renameText)
                    }
                    renamingProfile = nil
                }
                Button("取消", role: .cancel) { renamingProfile = nil }
            }
            .alert("导入", isPresented: Binding(
                get: { importMessage != nil },
                set: { if !$0 { importMessage = nil } })) {
                Button("好", role: .cancel) { importMessage = nil }
            } message: {
                Text(importMessage ?? "")
            }
        }
    }

    static var importTypes: [UTType] {
        var types: [UTType] = [.plainText, .text, .data]
        if let conf = UTType(filenameExtension: "conf") { types.append(conf) }
        return types
    }

    private func handleImport(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            if let text = try? String(contentsOf: url, encoding: .utf8) {
                state.profileText = text
                state.log("已导入配置文件 \(url.lastPathComponent)")
                importMessage = "已导入并保存：\(url.lastPathComponent)"
            } else {
                importMessage = "导入失败：无法以 UTF-8 读取该文件。"
            }
        case .failure(let error):
            importMessage = "导入失败：\(error.localizedDescription)"
        }
    }

    // MARK: - 多配置

    private var profilesSection: some View {
        Section {
            ForEach(state.profiles) { profile in
                Button {
                    state.switchProfile(id: profile.id)
                } label: {
                    HStack {
                        Image(systemName: profile.id == state.activeProfileID
                              ? "checkmark.circle.fill" : "circle")
                            .foregroundStyle(profile.id == state.activeProfileID
                                             ? Color.accentColor
                                             : Color.secondary.opacity(0.4))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(profile.name).foregroundStyle(.primary)
                            Text(profile.updatedAt.formatted(
                                date: .abbreviated, time: .shortened))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        Spacer()
                        if profile.id == state.activeProfileID {
                            Text("当前").font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .swipeActions(edge: .trailing) {
                    Button(role: .destructive) {
                        state.deleteProfile(id: profile.id)
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                    Button {
                        renamingProfile = profile
                        renameText = profile.name
                    } label: {
                        Label("重命名", systemImage: "pencil")
                    }
                    Button {
                        state.duplicateProfile(id: profile.id)
                    } label: {
                        Label("复制", systemImage: "doc.on.doc")
                    }
                }
            }
            Button {
                showNewProfile = true
            } label: {
                Label("新建配置", systemImage: "plus.circle")
            }
        } header: {
            Text("配置列表（\(state.profiles.count)）")
        } footer: {
            Text("切换配置后，运行中的隧道需重启连接才应用新配置。")
        }
    }

    // MARK: - 摘要与问题

    private var summarySection: some View {
        Section {
            HStack(spacing: 12) {
                Image(systemName: errorCount > 0
                      ? "exclamationmark.triangle.fill" : "checkmark.seal.fill")
                    .font(.title)
                    .foregroundStyle(errorCount > 0 ? .orange : .green)
                VStack(alignment: .leading, spacing: 3) {
                    Text(errorCount > 0 ? "配置有 \(errorCount) 个错误" : "配置校验通过")
                        .font(.headline)
                    Text("\(state.profile.proxies.count) 节点 · \(state.profile.groups.count) 策略组 · \(state.profile.rules.count) 规则"
                         + (warningCount > 0 ? " · \(warningCount) 警告" : ""))
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.vertical, 4)
        }
    }

    private var issuesSection: some View {
        Section("校验报告（\(state.issues.count)）") {
            ForEach(Array(state.issues.enumerated()), id: \.offset) { _, issue in
                Label {
                    Text(issue.line > 0 ? "第 \(issue.line) 行：\(issue.message)" : issue.message)
                        .font(.footnote)
                } icon: {
                    Image(systemName: issue.level == .error
                          ? "xmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(issue.level == .error ? .red : .orange)
                }
            }
        }
    }

    // MARK: - 操作

    private var actionsSection: some View {
        Section("配置操作") {
            NavigationLink {
                ProfileEditView()
            } label: {
                Label("编辑配置文本", systemImage: "square.and.pencil")
            }
            Button {
                showSubscriptionImport = true
            } label: {
                Label("订阅链接一键导入", systemImage: "link.badge.plus")
            }
            Button {
                showModuleImport = true
            } label: {
                Label("导入模块 .sgmodule", systemImage: "puzzlepiece.extension")
            }
            Button {
                showImporter = true
            } label: {
                Label("从文件导入", systemImage: "square.and.arrow.down")
            }
            Button {
                if let text = UIPasteboard.general.string, !text.isEmpty {
                    state.profileText = text
                    state.log("已从剪贴板导入配置")
                    importMessage = "已从剪贴板导入并保存。"
                } else {
                    importMessage = "剪贴板里没有文本。"
                }
            } label: {
                Label("从剪贴板导入", systemImage: "doc.on.clipboard")
            }
            ShareLink(item: state.profileText) {
                Label("导出配置文本", systemImage: "square.and.arrow.up")
            }
            Button(role: .destructive) {
                showRestoreConfirm = true
            } label: {
                Label("恢复示例配置", systemImage: "arrow.counterclockwise")
            }
        }
    }

    // MARK: - 明细入口

    private var detailSection: some View {
        Section("配置明细") {
            NavigationLink {
                RuleListView()
            } label: {
                detailLabel("规则", systemImage: "list.bullet.rectangle",
                            count: state.profile.rules.count)
            }
            NavigationLink {
                ScriptListView()
            } label: {
                detailLabel("脚本", systemImage: "curlybraces",
                            count: state.profile.scripts.count)
            }
            NavigationLink {
                RewriteListView()
            } label: {
                detailLabel("重写", systemImage: "arrow.triangle.2.circlepath",
                            count: state.profile.urlRewrites.count
                                + state.profile.headerRewrites.count
                                + state.profile.bodyRewrites.count
                                + state.profile.mapLocals.count)
            }
            NavigationLink {
                PanelListView()
            } label: {
                detailLabel("信息面板 [Panel]", systemImage: "rectangle.on.rectangle",
                            count: state.profile.panels.count)
            }
            HStack {
                Label("本地映射 [Host]", systemImage: "network")
                Spacer()
                Text("\(state.profile.hosts.count)")
                    .foregroundStyle(.secondary).monospacedDigit()
            }
            HStack {
                Label("Map Local / Body Rewrite", systemImage: "doc.badge.gearshape")
                Spacer()
                Text("\(state.profile.mapLocals.count + state.profile.bodyRewrites.count)")
                    .foregroundStyle(.secondary).monospacedDigit()
            }
            NavigationLink {
                GeneralSettingsView()
            } label: {
                detailLabel("通用设置 [General]", systemImage: "slider.horizontal.3",
                            count: state.profile.general.count)
            }
            HStack {
                Label("MITM", systemImage: "lock.shield")
                Spacer()
                Text(state.profile.mitm.enabled
                     ? "已启用 · \(state.profile.mitm.hostnames.count) 个域名"
                     : "未启用")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func detailLabel(_ title: String, systemImage: String, count: Int) -> some View {
        HStack {
            Label(title, systemImage: systemImage)
            Spacer()
            Text("\(count)")
                .foregroundStyle(.secondary)
                .monospacedDigit()
        }
    }

    // MARK: - 远程资源

    private var resourcesSection: some View {
        Section {
            Button {
                Task { await state.refreshResources() }
            } label: {
                HStack {
                    Label("刷新远程资源", systemImage: "arrow.triangle.2.circlepath")
                    Spacer()
                    if state.isRefreshingResources { ProgressView() }
                }
            }
            .disabled(state.isRefreshingResources)
            if let at = state.lastResourceRefreshAt {
                LabeledContent("上次刷新",
                               value: at.formatted(date: .omitted, time: .standard))
                if state.resourceRefreshErrors.isEmpty {
                    Label("全部成功", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                        .font(.subheadline)
                } else {
                    ForEach(state.resourceRefreshErrors, id: \.self) { error in
                        Label(error, systemImage: "xmark.circle.fill")
                            .foregroundStyle(.red)
                            .font(.footnote)
                    }
                }
            }
        } header: {
            Text("远程资源")
        } footer: {
            Text("刷新 RULE-SET / DOMAIN-SET 与 policy-path 订阅缓存；运行中的隧道需重启连接后才应用新缓存。")
        }
    }
}

/// 配置文本编辑器：等宽字体、实时校验预览、未保存标记、保存/还原/导入。
struct ProfileEditView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var draft = ""
    @State private var showImporter = false
    @State private var showSaveWithErrors = false
    @State private var showDiscardConfirm = false

    private var isDirty: Bool { draft != state.profileText }
    private var draftResult: SurgeParser.Result { SurgeParser.parse(draft) }
    private var draftErrors: Int { draftResult.issues.filter { $0.level == .error }.count }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: 12) {
                Label("\(draft.components(separatedBy: .newlines).count) 行",
                      systemImage: "text.alignleft")
                if draftErrors > 0 {
                    Label("\(draftErrors) 个错误", systemImage: "xmark.circle.fill")
                        .foregroundStyle(.red)
                } else {
                    Label("校验通过", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(.green)
                }
                Spacer()
                if isDirty {
                    Text("未保存").foregroundStyle(.orange)
                }
            }
            .font(.caption)
            .padding(.horizontal)
            .padding(.vertical, 8)

            Divider()

            TextEditor(text: $draft)
                .font(.system(.footnote, design: .monospaced))
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)

            if !draftResult.issues.isEmpty {
                Divider()
                List(Array(draftResult.issues.enumerated()), id: \.offset) { _, issue in
                    Label {
                        Text(issue.line > 0 ? "第 \(issue.line) 行：\(issue.message)" : issue.message)
                            .font(.footnote)
                    } icon: {
                        Image(systemName: issue.level == .error
                              ? "xmark.circle.fill" : "exclamationmark.triangle.fill")
                            .foregroundStyle(issue.level == .error ? .red : .orange)
                    }
                }
                .listStyle(.plain)
                .frame(maxHeight: 150)
            }
        }
        .navigationTitle("编辑配置")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button("导入") { showImporter = true }
            }
            ToolbarItemGroup(placement: .topBarTrailing) {
                Button("还原") { showDiscardConfirm = true }
                    .disabled(!isDirty)
                Button("保存") {
                    if draftErrors > 0 {
                        showSaveWithErrors = true
                    } else {
                        save()
                    }
                }
                .bold()
                .disabled(!isDirty)
            }
        }
        .onAppear { if draft.isEmpty { draft = state.profileText } }
        .fileImporter(isPresented: $showImporter,
                      allowedContentTypes: ProfileView.importTypes) { result in
            if case .success(let url) = result {
                let scoped = url.startAccessingSecurityScopedResource()
                defer { if scoped { url.stopAccessingSecurityScopedResource() } }
                if let text = try? String(contentsOf: url, encoding: .utf8) {
                    draft = text
                }
            }
        }
        .confirmationDialog("配置仍有 \(draftErrors) 个错误，仍要保存？",
                            isPresented: $showSaveWithErrors, titleVisibility: .visible) {
            Button("仍要保存", role: .destructive) { save() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("保存后隧道将按这份配置运行，出错的行会被跳过。")
        }
        .confirmationDialog("放弃未保存的修改？", isPresented: $showDiscardConfirm,
                            titleVisibility: .visible) {
            Button("放弃修改", role: .destructive) { draft = state.profileText }
            Button("取消", role: .cancel) {}
        }
    }

    private func save() {
        state.profileText = draft
        state.log("配置已保存（\(draftErrors) 个错误）")
        dismiss()
    }
}

/// [Script] 只读列表。
struct ScriptListView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        List {
            if state.profile.scripts.isEmpty {
                EmptyStateView(systemImage: "curlybraces", title: "没有脚本",
                               message: "在配置 [Script] 段添加后显示在这里。")
            } else {
                ForEach(state.profile.scripts) { script in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(script.name).font(.subheadline.weight(.medium))
                            Spacer()
                            KindBadge(text: script.type)
                        }
                        if let pattern = script.pattern {
                            Text(pattern).font(.caption).foregroundStyle(.secondary).lineLimit(2)
                        }
                        if let cron = script.cronExpression {
                            Text("cron：\(cron)").font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                        }
                        if let path = script.scriptPath {
                            Text(path).font(.caption).foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .navigationTitle("脚本")
    }
}

/// [URL Rewrite] / [Header Rewrite] 只读列表。
struct RewriteListView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        List {
            Section("URL 重写（\(state.profile.urlRewrites.count)）") {
                if state.profile.urlRewrites.isEmpty {
                    Text("无").foregroundStyle(.secondary)
                }
                ForEach(state.profile.urlRewrites) { rule in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(rule.pattern).font(.subheadline).lineLimit(2)
                            Spacer()
                            KindBadge(text: rule.action)
                        }
                        if !rule.replacement.isEmpty {
                            Text("→ \(rule.replacement)")
                                .font(.caption).foregroundStyle(.secondary).lineLimit(2)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
            Section("Header 重写（\(state.profile.headerRewrites.count)）") {
                if state.profile.headerRewrites.isEmpty {
                    Text("无").foregroundStyle(.secondary)
                }
                ForEach(state.profile.headerRewrites) { rule in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text("\(rule.operation) \(rule.headerName)")
                                .font(.subheadline).lineLimit(1)
                            Spacer()
                            KindBadge(text: rule.phase)
                        }
                        Text(rule.pattern).font(.caption)
                            .foregroundStyle(.secondary).lineLimit(2)
                        if let value = rule.headerValue {
                            Text(value).font(.caption)
                                .foregroundStyle(.secondary).lineLimit(1)
                        }
                    }
                    .padding(.vertical, 2)
                }
            }
        }
        .navigationTitle("重写")
    }
}

/// [General] 只读列表。
struct GeneralSettingsView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        List {
            if state.profile.general.isEmpty {
                EmptyStateView(systemImage: "slider.horizontal.3",
                               title: "没有通用设置",
                               message: "在配置 [General] 段添加后显示在这里。")
            } else {
                ForEach(state.profile.general.keys.sorted(), id: \.self) { key in
                    LabeledContent(key, value: state.profile.general[key] ?? "")
                }
            }
        }
        .navigationTitle("通用设置")
    }
}


/// 订阅链接一键导入：粘贴链接 -> 拉取 -> 解析节点 ->
/// 生成新配置或合并进当前配置。链接不进日志。
struct SubscriptionImportView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var urlText = ""
    @State private var merge = false
    @State private var resultMessage: String?

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("https://…（订阅链接）", text: $urlText)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button {
                        if let text = UIPasteboard.general.string {
                            urlText = text.trimmingCharacters(
                                in: .whitespacesAndNewlines)
                        }
                    } label: {
                        Label("从剪贴板粘贴", systemImage: "doc.on.clipboard")
                    }
                } header: {
                    Text("订阅链接")
                } footer: {
                    Text("支持 ss/trojan/vless URI 列表、base64 订阅与 Surge 节点行；"
                         + "Clash YAML 暂不支持。链接只保存在你自己的配置中。")
                }
                Section {
                    Toggle("合并到当前配置", isOn: $merge)
                } footer: {
                    Text(merge
                         ? "节点与新策略组插入当前配置，现有规则不改动。"
                         : "生成一份新配置并覆盖当前配置（节点组 Subscription / Auto）。")
                }
                if let resultMessage {
                    Section {
                        Text(resultMessage).font(.footnote)
                    }
                }
                Section {
                    Button {
                        Task {
                            resultMessage = await state.importSubscription(
                                urlString: urlText, merge: merge)
                        }
                    } label: {
                        HStack {
                            Label("拉取并导入", systemImage: "square.and.arrow.down.on.square")
                            Spacer()
                            if state.isImportingSubscription { ProgressView() }
                        }
                    }
                    .disabled(state.isImportingSubscription
                              || urlText.trimmingCharacters(
                                    in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .navigationTitle("订阅导入")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}

/// [Panel] 信息面板列表：静态内容直接展示，动态脚本点刷新运行。
struct PanelListView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        List {
            if state.profile.panels.isEmpty {
                EmptyStateView(systemImage: "rectangle.on.rectangle",
                               title: "没有信息面板",
                               message: "在配置 [Panel] 段添加后显示在这里。")
            } else {
                ForEach(state.profile.panels) { panel in
                    panelRow(panel)
                }
            }
        }
        .navigationTitle("信息面板")
        .task {
            // 进入页面时自动刷新带 update-interval 的动态面板。
            for panel in state.profile.panels
            where panel.scriptName != nil
                && (panel.updateInterval ?? 0) > 0 {
                _ = await state.scriptScheduler.runPanel(
                    panel: panel, profile: state.profile,
                    trigger: "auto-interval")
            }
        }
    }

    @ViewBuilder
    private func panelRow(_ panel: PanelRule) -> some View {
        let result = state.scriptScheduler.panelResults[panel.name]
        VStack(alignment: .leading, spacing: 4) {
            HStack {
                Text(result?.panelTitle ?? panel.title ?? panel.name)
                    .font(.headline)
                Spacer()
                if let style = result?.panelStyle ?? panel.style {
                    KindBadge(text: style)
                }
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
                Text(content)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            if let error = result?.error {
                Text("脚本失败：\(error)")
                    .font(.caption)
                    .foregroundStyle(.red)
            }
            if let scriptName = panel.scriptName {
                Text("脚本：\(scriptName)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}

/// .sgmodule 模块导入：粘贴内容或拉取链接，参数可填，
/// 合并进当前配置文本（独立开关未实现，导入后可见可改）。
struct ModuleImportView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var moduleText = ""
    @State private var urlText = ""
    @State private var argumentValues: [String: String] = [:]
    @State private var resultMessage: String?
    @State private var isFetching = false

    private var metadata: ModuleMetadata {
        ModuleImporter.parseMetadata(moduleText)
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("https://…（模块链接）", text: $urlText)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button {
                        Task { await fetchModule() }
                    } label: {
                        HStack {
                            Label("拉取模块", systemImage: "square.and.arrow.down")
                            Spacer()
                            if isFetching { ProgressView() }
                        }
                    }
                    .disabled(isFetching || urlText.isEmpty)
                } header: {
                    Text("模块链接")
                }
                Section {
                    TextEditor(text: $moduleText)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 160)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button {
                        if let text = UIPasteboard.general.string {
                            moduleText = text
                        }
                    } label: {
                        Label("从剪贴板粘贴", systemImage: "doc.on.clipboard")
                    }
                } header: {
                    Text("模块内容")
                } footer: {
                    if let name = metadata.name {
                        Text("模块：\(name)"
                             + (metadata.description.map { " — \($0)" } ?? ""))
                    }
                }
                if !metadata.arguments.isEmpty {
                    Section("模块参数") {
                        ForEach(metadata.arguments.keys.sorted(), id: \.self) { key in
                            HStack {
                                Text(key)
                                Spacer()
                                TextField(metadata.arguments[key] ?? "",
                                          text: Binding(
                                            get: { argumentValues[key] ?? "" },
                                            set: { argumentValues[key] = $0 }))
                                    .multilineTextAlignment(.trailing)
                                    .autocorrectionDisabled()
                                    .textInputAutocapitalization(.never)
                            }
                        }
                    }
                }
                if let resultMessage {
                    Section {
                        Text(resultMessage).font(.footnote)
                    }
                }
                Section {
                    Button {
                        resultMessage = state.importModule(
                            text: moduleText, arguments: argumentValues)
                    } label: {
                        Label("合并到当前配置", systemImage: "puzzlepiece.extension")
                    }
                    .disabled(moduleText.trimmingCharacters(
                        in: .whitespacesAndNewlines).isEmpty)
                } footer: {
                    Text("Rule/Script/重写/Map Local/Host/Panel 插入对应段落顶部；"
                         + "General/MITM 按覆盖/%APPEND%/%INSERT% 合并；"
                         + "Proxy/Proxy Group 不允许模块调整。")
                }
            }
            .navigationTitle("导入模块")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }

    private func fetchModule() async {
        isFetching = true
        defer { isFetching = false }
        do {
            moduleText = try await RemoteResources.downloadText(
                urlString: urlText.trimmingCharacters(
                    in: .whitespacesAndNewlines))
            resultMessage = nil
        } catch {
            resultMessage = "拉取失败：\(error.localizedDescription)"
        }
    }
}
