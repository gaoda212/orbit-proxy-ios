import SwiftUI
import UniformTypeIdentifiers
import UIKit

/// 配置页（编辑入口一级可见，自上而下）：
/// 编辑宫格（节点/策略组/规则/脚本/重写/模块/General/MITM 一级直达
/// + 醒目文本编辑器入口）> 当前配置摘要与校验报告 > 配置列表 >
/// 模块（独立开关/更新/删除/导入）> 全部编辑入口列表（Map Local、
/// 本地映射、信息面板等）> 导入与导出 > 版本快照 > 远程资源 >
/// 危险操作。右上大玻璃「+」：新建/订阅/模块/托管/URL 导入。
/// MITM 证书不在此重复展示，规范入口为「设置 > MITM CA 证书」。
struct ProfileView: View {
    @EnvironmentObject var state: AppState
    @State private var showImporter = false
    @State private var showRestoreConfirm = false
    @State private var importMessage: String?
    @State private var showSubscriptionImport = false
    @State private var showModuleImport = false
    @State private var showManagedImport = false
    @State private var updatingModuleIDs: Set<String> = []
    @State private var updatingProfileIDs: Set<String> = []
    @State private var newProfileName = ""
    @State private var showNewProfile = false
    @State private var renamingProfile: StoredProfile?
    @State private var editingModule: InstalledModule?
    @State private var showURLImport = false
    @State private var renameText = ""

    private var errorCount: Int { state.issues.filter { $0.level == .error }.count }
    private var warningCount: Int { state.issues.filter { $0.level == .warning }.count }

    var body: some View {
        NavigationStack {
            ScrollViewReader { scrollProxy in
            List {
                editGridSection(scrollProxy: scrollProxy)
                summarySection
                if !state.issues.isEmpty {
                    issuesSection
                }
                profilesSection
                modulesSection
                    .id("modules")
                detailSection
                importExportSection
                snapshotsSection
                resourcesSection
                dangerSection
            }
            }
            .orbitListStyle(accent: .blue)
            .animation(.easeInOut(duration: 0.3), value: state.activeProfileID)
            .navigationTitle("配置")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Menu {
                        Button {
                            showNewProfile = true
                        } label: {
                            Label("新建配置", systemImage: "doc.badge.plus")
                        }
                        Button {
                            showSubscriptionImport = true
                        } label: {
                            Label("订阅链接导入", systemImage: "link.badge.plus")
                        }
                        Button {
                            showModuleImport = true
                        } label: {
                            Label("导入模块 .sgmodule",
                                  systemImage: "puzzlepiece.extension")
                        }
                        Button {
                            showManagedImport = true
                        } label: {
                            Label("导入托管配置",
                                  systemImage: "cloud.and.arrow.down")
                        }
                        Button {
                            showURLImport = true
                        } label: {
                            Label("从 URL 导入配置", systemImage: "link")
                        }
                    } label: {
                        OrbitGlassPlusLabel(tint: .blue)
                    }
                    .accessibilityLabel("新建或导入配置")
                }
            }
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
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showManagedImport) {
                ManagedProfileImportView()
                    .environmentObject(state)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(item: $editingModule) { module in
                ModuleTextEditorView(module: module)
                    .environmentObject(state)
            }
            .sheet(isPresented: $showURLImport) {
                ProfileURLImportView()
                    .environmentObject(state)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showModuleImport) {
                ModuleImportView()
                    .environmentObject(state)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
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
            .alert("提示", isPresented: Binding(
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

    // MARK: - 编辑宫格（一级直达）

    /// 顶部编辑宫格：全部编辑入口一级可见，不藏二级列表深处。
    /// 模块磁贴滚动到下方模块区（开关/更新/删除都在那一区）。
    private func editGridSection(scrollProxy: ScrollViewProxy) -> some View {
        Section {
            LiquidGlassContainer(spacing: 10) {
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 10),
                                    GridItem(.flexible(), spacing: 10),
                                    GridItem(.flexible(), spacing: 10),
                                    GridItem(.flexible(), spacing: 10)],
                          spacing: 10) {
                    NavigationLink {
                        ProxyListView(embedded: true)
                    } label: {
                        OrbitGlassActionTile(
                            title: "节点",
                            subtitle: "\(state.profile.proxies.count) 个",
                            systemImage: "server.rack", tint: .teal,
                            compact: true)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        ProxyListView(embedded: true)
                    } label: {
                        OrbitGlassActionTile(
                            title: "策略组",
                            subtitle: "\(state.profile.groups.count) 个",
                            systemImage: "square.stack.3d.up.fill",
                            tint: OrbitTheme.accent, compact: true)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        RuleListView()
                    } label: {
                        OrbitGlassActionTile(
                            title: "规则",
                            subtitle: "\(state.profile.rules.count) 条",
                            systemImage: "list.bullet.rectangle", tint: .blue,
                            compact: true)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        ScriptEditorListView()
                    } label: {
                        OrbitGlassActionTile(
                            title: "脚本",
                            subtitle: "\(state.profile.scripts.count) 个",
                            systemImage: "curlybraces", tint: .purple,
                            compact: true)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        RewriteEditorListView()
                    } label: {
                        OrbitGlassActionTile(
                            title: "重写",
                            subtitle: "\(state.profile.urlRewrites.count + state.profile.headerRewrites.count + state.profile.bodyRewrites.count) 条",
                            systemImage: "arrow.triangle.2.circlepath",
                            tint: .teal, compact: true)
                    }
                    .buttonStyle(.plain)
                    Button {
                        withAnimation {
                            scrollProxy.scrollTo("modules", anchor: .top)
                        }
                    } label: {
                        OrbitGlassActionTile(
                            title: "模块",
                            subtitle: "\(state.modules.count) 个已装",
                            systemImage: "puzzlepiece.extension",
                            tint: .purple, compact: true)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        GeneralSettingsEditorView()
                    } label: {
                        OrbitGlassActionTile(
                            title: "General",
                            subtitle: "\(state.profile.general.count) 项参数",
                            systemImage: "slider.horizontal.3", tint: .gray,
                            compact: true)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        MITMEditorView()
                    } label: {
                        OrbitGlassActionTile(
                            title: "MITM",
                            subtitle: "\(state.profile.mitm.hostnames.count) 个域名",
                            systemImage: "lock.shield", tint: .pink,
                            compact: true)
                    }
                    .buttonStyle(.plain)
                }
            }
            .frame(maxWidth: 760)
            .frame(maxWidth: .infinity)
            .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                      bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)

            NavigationLink {
                ProfileEditView()
            } label: {
                HStack(spacing: 12) {
                    Image(systemName: "square.and.pencil")
                        .font(.title3.weight(.semibold))
                        .foregroundStyle(.white)
                        .frame(width: 44, height: 44)
                        .liquidGlassCircle(tint: OrbitTheme.accent,
                                           interactive: true)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("编辑配置文本")
                            .font(.headline)
                            .foregroundStyle(.primary)
                        Text("段落文本直接编辑 · 实时校验 · 保存热重载")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Image(systemName: "chevron.right")
                        .font(.subheadline.weight(.semibold))
                        .foregroundStyle(.secondary)
                }
                .padding(14)
                .frame(maxWidth: 760, alignment: .leading)
                .orbitCard(tint: OrbitTheme.accent.opacity(0.35))
                .frame(maxWidth: .infinity)
                .contentShape(RoundedRectangle(
                    cornerRadius: OrbitTheme.cardRadius,
                    style: .continuous))
            }
            .buttonStyle(.plain)
            .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                      bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        } header: {
            OrbitSectionHeader(title: "编辑入口",
                               systemImage: "square.grid.2x2.fill",
                               tint: .blue)
        } footer: {
            Text("节点/策略组/规则/脚本/重写/模块/General/MITM 点按直达编辑；更多段落见下方「全部编辑入口」。")
        }
    }

    // MARK: - 多配置

    private var profilesSection: some View {
        Section {
            ForEach(state.profiles) { profile in
                Button {
                    state.switchProfile(id: profile.id)
                } label: {
                    HStack(spacing: 10) {
                        Image(systemName: profile.id == state.activeProfileID
                              ? "checkmark.circle.fill" : "circle")
                            .font(.title3)
                            .symbolRenderingMode(.hierarchical)
                            .foregroundStyle(profile.id == state.activeProfileID
                                             ? OrbitTheme.accent
                                             : Color.secondary.opacity(0.45))
                        VStack(alignment: .leading, spacing: 2) {
                            Text(profile.name)
                                .fontWeight(profile.id == state.activeProfileID
                                            ? .semibold : .regular)
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Text(profileSubtitle(profile))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                                .truncationMode(.middle)
                        }
                        Spacer()
                        if profile.id == state.activeProfileID {
                            Text("当前")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(OrbitTheme.accent)
                                .padding(.horizontal, 8)
                                .padding(.vertical, 3)
                                .background(Capsule()
                                    .fill(OrbitTheme.accent.opacity(0.12)))
                        }
                    }
                    .padding(.vertical, 2)
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .orbitRowBackground(selected: profile.id == state.activeProfileID)
                .accessibilityAddTraits(profile.id == state.activeProfileID
                                        ? .isSelected : [])
                .contextMenu { profileActions(profile) }
                .swipeActions(edge: .trailing) {
                    Button(role: .destructive) {
                        state.deleteProfile(id: profile.id)
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                    if profile.sourceURL != nil {
                        Button {
                            updateManaged(profile)
                        } label: {
                            Label("更新托管配置", systemImage: "arrow.clockwise")
                        }
                        .tint(.teal)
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
                OrbitIconLabel(title: "新建配置", systemImage: "plus",
                               tint: OrbitTheme.success)
            }
            Button {
                showManagedImport = true
            } label: {
                OrbitIconLabel(title: "导入托管配置（Managed Profile）",
                               systemImage: "cloud.and.arrow.down", tint: .teal)
            }
        } header: {
            OrbitSectionHeader(title: "配置列表", systemImage: "doc.on.doc.fill",
                               count: state.profiles.count, tint: .blue)
        } footer: {
            Text("点按切换配置；左滑或长按可重命名、复制、删除，托管配置还可更新。切换或更新后，运行中的隧道需重启连接才生效。")
        }
    }

    private func profileSubtitle(_ profile: StoredProfile) -> String {
        let date = profile.updatedAt.formatted(
            date: .abbreviated, time: .shortened)
        guard let source = profile.sourceURL,
              let host = URL(string: source)?.host else { return date }
        var subtitle = "托管 · \(host) · \(date)"
        if let interval = profile.managedInterval {
            subtitle += " · 间隔 \(Int(interval))s"
        }
        if profile.pinnedFingerprint != nil {
            subtitle += " · 指纹已锁定"
        }
        return subtitle
    }

    @ViewBuilder
    private func profileActions(_ profile: StoredProfile) -> some View {
        if profile.sourceURL != nil {
            Button {
                updateManaged(profile)
            } label: {
                Label(updatingProfileIDs.contains(profile.id)
                      ? "更新中…" : "更新托管配置",
                      systemImage: "arrow.clockwise")
            }
            .disabled(updatingProfileIDs.contains(profile.id))
            Button {
                state.setManagedFingerprintPin(
                    id: profile.id,
                    pinned: profile.pinnedFingerprint == nil)
            } label: {
                Label(profile.pinnedFingerprint == nil
                      ? "锁定 SHA-256 指纹" : "解除指纹锁定",
                      systemImage: "lock.shield")
            }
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
        Button(role: .destructive) {
            state.deleteProfile(id: profile.id)
        } label: {
            Label("删除", systemImage: "trash")
        }
    }

    private func updateManaged(_ profile: StoredProfile) {
        guard !updatingProfileIDs.contains(profile.id) else { return }
        updatingProfileIDs.insert(profile.id)
        Task {
            importMessage = await state.updateManagedProfile(id: profile.id)
            updatingProfileIDs.remove(profile.id)
        }
    }

    // MARK: - 摘要与问题

    private var summarySection: some View {
        Section {
            HStack(spacing: 14) {
                OrbitIconBadge(systemImage: errorCount > 0
                                   ? "exclamationmark.triangle.fill"
                                   : "checkmark.seal.fill",
                               tint: errorCount > 0 ? OrbitTheme.warning
                                                    : OrbitTheme.success,
                               size: 48)
                VStack(alignment: .leading, spacing: 4) {
                    Text(errorCount > 0 ? "配置有 \(errorCount) 个错误" : "配置校验通过")
                        .font(.headline)
                    Text("\(state.profile.proxies.count) 节点 · \(state.profile.groups.count) 策略组 · \(state.profile.rules.count) 规则"
                         + (warningCount > 0 ? " · \(warningCount) 警告" : ""))
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(16)
            .frame(maxWidth: 760, alignment: .leading)
            .orbitCard(tint: (errorCount > 0 ? OrbitTheme.warning
                                             : OrbitTheme.success).opacity(0.25))
            .frame(maxWidth: .infinity)
            .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
            .accessibilityElement(children: .combine)
        }
    }

    private var issuesSection: some View {
        Section {
            // 校验问题逐条列出（错误红 / 警告橙）。
            ForEach(Array(state.issues.enumerated()), id: \.offset) { _, issue in
                Label {
                    Text(issue.line > 0 ? "第 \(issue.line) 行：\(issue.message)" : issue.message)
                        .font(.footnote)
                } icon: {
                    Image(systemName: issue.level == .error
                          ? "xmark.circle.fill" : "exclamationmark.triangle.fill")
                        .foregroundStyle(issue.level == .error ? OrbitTheme.danger
                                                               : OrbitTheme.warning)
                }
            }
        } header: {
            OrbitSectionHeader(title: "校验报告",
                               systemImage: "exclamationmark.triangle.fill",
                               count: state.issues.count,
                               tint: errorCount > 0 ? OrbitTheme.danger
                                                    : OrbitTheme.warning)
        }
    }

    // MARK: - 模块（独立开关 / 更新 / 删除）

    private var modulesSection: some View {
        Section {
            if state.modules.isEmpty {
                HStack(spacing: 10) {
                    OrbitIconBadge(systemImage: "puzzlepiece.extension",
                                   tint: .purple, size: 30)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("尚未安装模块")
                            .font(.subheadline.weight(.medium))
                        Text("导入 .sgmodule 后可在此独立开关、更新或删除，不改动基础配置。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.vertical, 2)
            }
            ForEach(state.modules) { module in
                moduleRow(module)
            }
            Button {
                showModuleImport = true
            } label: {
                OrbitIconLabel(title: "导入模块 .sgmodule",
                               systemImage: "plus", tint: .purple)
            }
        } header: {
            OrbitSectionHeader(title: "模块", systemImage: "puzzlepiece.extension",
                               count: state.modules.isEmpty
                                   ? nil : state.modules.count,
                               tint: .purple)
        } footer: {
            if !state.modules.isEmpty {
                Text("生效配置 = 当前配置 + 已启用模块；开关、更新或删除后，运行中的隧道需重启连接才生效。")
            }
        }
    }

    private func moduleRow(_ module: InstalledModule) -> some View {
        HStack(spacing: 10) {
            OrbitIconBadge(systemImage: "puzzlepiece.extension",
                           tint: module.enabled ? .purple : .gray, size: 30)
            VStack(alignment: .leading, spacing: 2) {
                Text(module.name)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(module.enabled ? .primary : .secondary)
                    .lineLimit(1)
                Text(moduleSubtitle(module))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Spacer()
            if updatingModuleIDs.contains(module.id) {
                ProgressView().controlSize(.small)
            }
            Toggle("", isOn: Binding(
                get: { module.enabled },
                set: { state.setModuleEnabled(id: module.id, enabled: $0) }))
                .labelsHidden()
                .accessibilityLabel("\(module.name) \(module.enabled ? "已启用" : "已关闭")")
        }
        .padding(.vertical, 2)
        .contentShape(Rectangle())
        .onTapGesture { editingModule = module }
        .contextMenu { moduleActions(module) }
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                state.deleteModule(id: module.id)
            } label: {
                Label("删除", systemImage: "trash")
            }
            Button {
                editingModule = module
            } label: {
                Label("编辑", systemImage: "pencil")
            }
            .tint(.blue)
            if module.url != nil {
                Button {
                    updateModule(module)
                } label: {
                    Label("更新", systemImage: "arrow.clockwise")
                }
                .tint(.teal)
            }
        }
    }

    private func moduleSubtitle(_ module: InstalledModule) -> String {
        let date = module.updatedAt.formatted(
            date: .abbreviated, time: .shortened)
        if let url = module.url, let host = URL(string: url)?.host {
            return "\(host) · \(date)"
        }
        return "本地导入 · \(date)"
    }

    @ViewBuilder
    private func moduleActions(_ module: InstalledModule) -> some View {
        Button {
            editingModule = module
        } label: {
            Label("编辑模块内容", systemImage: "pencil")
        }
        if module.url != nil {
            Button {
                updateModule(module)
            } label: {
                Label(updatingModuleIDs.contains(module.id)
                      ? "更新中…" : "更新模块",
                      systemImage: "arrow.clockwise")
            }
            .disabled(updatingModuleIDs.contains(module.id))
        }
        Button(role: .destructive) {
            state.deleteModule(id: module.id)
        } label: {
            Label("删除模块", systemImage: "trash")
        }
    }

    private func updateModule(_ module: InstalledModule) {
        guard !updatingModuleIDs.contains(module.id) else { return }
        updatingModuleIDs.insert(module.id)
        Task {
            importMessage = await state.updateModule(id: module.id)
            updatingModuleIDs.remove(module.id)
        }
    }

    // MARK: - 导入与导出

    private var importExportSection: some View {
        Section {
            Button {
                showSubscriptionImport = true
            } label: {
                OrbitIconLabel(title: "订阅链接一键导入",
                               systemImage: "link.badge.plus", tint: .teal)
            }
            Button {
                showImporter = true
            } label: {
                OrbitIconLabel(title: "从文件导入",
                               systemImage: "square.and.arrow.down", tint: .blue)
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
                OrbitIconLabel(title: "从剪贴板导入",
                               systemImage: "doc.on.clipboard", tint: .orange)
            }
            Button {
                showURLImport = true
            } label: {
                OrbitIconLabel(title: "从 URL 导入配置",
                               systemImage: "link",
                               tint: .indigo)
            }
            ShareLink(item: state.profileText) {
                OrbitIconLabel(title: "导出配置文本",
                               systemImage: "square.and.arrow.up",
                               tint: OrbitTheme.success)
            }
            Button {
                UIPasteboard.general.string = state.profileText
                importMessage = "配置文本已复制到剪贴板。"
            } label: {
                OrbitIconLabel(title: "复制配置到剪贴板",
                               systemImage: "doc.on.doc",
                               tint: .gray)
            }
        } header: {
            OrbitSectionHeader(title: "导入与导出",
                               systemImage: "square.and.arrow.down.on.square",
                               tint: .blue)
        } footer: {
            Text("文件 / 剪贴板导入会覆盖当前配置文本；订阅导入可选合并或生成新配置。托管配置与模块的导入分别在上方「配置列表」「模块」中。")
        }
    }

    /// 版本快照（Pipe 式）：编辑前自动留存，最多 30 个。
    private var snapshotsSection: some View {
        Section {
            if state.snapshots.isEmpty {
                Label("暂无快照，编辑配置后自动生成",
                      systemImage: "clock.arrow.circlepath")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            ForEach(state.snapshots.prefix(10)) { snapshot in
                HStack(spacing: 10) {
                    OrbitIconBadge(systemImage: "clock.arrow.circlepath",
                                   tint: .indigo, size: 28)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(snapshot.label)
                            .font(.subheadline.weight(.medium))
                            .lineLimit(1)
                        Text(snapshot.createdAt.formatted(
                            date: .abbreviated, time: .standard))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    Button("恢复") {
                        state.restoreSnapshot(snapshot)
                    }
                    .font(.caption.weight(.semibold))
                    .buttonStyle(.borderless)
                }
                .swipeActions(edge: .trailing) {
                    Button(role: .destructive) {
                        state.deleteSnapshot(snapshot)
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                }
            }
        } header: {
            OrbitSectionHeader(title: "版本快照",
                               systemImage: "clock.arrow.circlepath",
                               count: state.snapshots.isEmpty
                                   ? nil : state.snapshots.count,
                               tint: .indigo)
        } footer: {
            if !state.snapshots.isEmpty {
                Text("每次编辑保存前自动留一份（最多 30 个）；恢复前也会先留当前版本。")
            }
        }
    }

    private var dangerSection: some View {
        Section {
            Button(role: .destructive) {
                showRestoreConfirm = true
            } label: {
                Label("恢复示例配置", systemImage: "arrow.counterclockwise")
            }
        } header: {
            OrbitSectionHeader(title: "危险操作",
                               systemImage: "exclamationmark.triangle.fill",
                               tint: OrbitTheme.danger)
        }
    }

    // MARK: - 配置内容（编辑 + 只读明细，均为 push 二级页）

    private var detailSection: some View {
        Section {
            NavigationLink {
                ProxyListView(embedded: true)
            } label: {
                detailLabel("节点与策略组", systemImage: "server.rack",
                            tint: .teal,
                            count: state.profile.proxies.count
                                + state.profile.groups.count)
            }
            NavigationLink {
                ProfileEditView()
            } label: {
                OrbitIconLabel(title: "编辑配置文本",
                               systemImage: "square.and.pencil",
                               tint: OrbitTheme.accent)
            }
            NavigationLink {
                RuleListView()
            } label: {
                detailLabel("规则", systemImage: "list.bullet.rectangle",
                            tint: .blue, count: state.profile.rules.count)
            }
            NavigationLink {
                ScriptEditorListView()
            } label: {
                detailLabel("脚本", systemImage: "curlybraces",
                            tint: .purple, count: state.profile.scripts.count)
            }
            NavigationLink {
                RewriteEditorListView()
            } label: {
                detailLabel("重写", systemImage: "arrow.triangle.2.circlepath",
                            tint: .teal,
                            count: state.profile.urlRewrites.count
                                + state.profile.headerRewrites.count
                                + state.profile.bodyRewrites.count)
            }
            NavigationLink {
                MapLocalEditorListView()
            } label: {
                detailLabel("Map Local", systemImage: "doc.badge.gearshape",
                            tint: .orange, count: state.profile.mapLocals.count)
            }
            NavigationLink {
                HostEditorListView()
            } label: {
                detailLabel("本地映射 [Host]", systemImage: "network",
                            tint: .cyan, count: state.profile.hosts.count)
            }
            NavigationLink {
                PanelEditorListView()
            } label: {
                detailLabel("信息面板 [Panel]", systemImage: "rectangle.on.rectangle",
                            tint: .pink, count: state.profile.panels.count)
            }
            NavigationLink {
                MITMEditorView()
            } label: {
                detailLabel("MITM", systemImage: "lock.shield",
                            tint: .purple,
                            count: state.profile.mitm.hostnames.count)
            }
            NavigationLink {
                SectionEntriesView(
                    title: "IP Rewrite", section: "IP Rewrite",
                    systemImage: "arrow.left.arrow.right", tint: .cyan,
                    example: "1.2.3.4 = 5.6.7.8",
                    footer: "目标 IP 字面量改写，可带端口。")
            } label: {
                detailLabel("IP Rewrite",
                            systemImage: "arrow.left.arrow.right",
                            tint: .cyan,
                            count: state.profile.ipRewrites.count)
            }
            NavigationLink {
                SectionEntriesView(
                    title: "Keystore", section: "Keystore",
                    systemImage: "key.fill", tint: .orange,
                    example: "my-cert = <base64>",
                    footer: "证书/密钥条目；敏感值请勿提交公开仓库。",
                    allowToggle: false, allowReorder: false)
            } label: {
                detailLabel("Keystore", systemImage: "key.fill",
                            tint: .orange,
                            count: state.profile.keystore.count)
            }
            NavigationLink {
                SectionEntriesView(
                    title: "SSID Setting", section: "SSID Setting",
                    systemImage: "wifi", tint: .blue,
                    example: "HomeWiFi = Proxy",
                    footer: "按 Wi-Fi SSID 切换策略（iOS 取 SSID 受限，见校验警告）。",
                    allowToggle: false, allowReorder: false)
            } label: {
                detailLabel("SSID Setting", systemImage: "wifi",
                            tint: .blue,
                            count: state.profile.ssidSettings.count)
            }
            NavigationLink {
                GeneralSettingsEditorView()
            } label: {
                detailLabel("通用参数 [General]", systemImage: "slider.horizontal.3",
                            tint: .gray, count: state.profile.general.count)
            }
            NavigationLink {
                TemporaryRulesView()
            } label: {
                OrbitIconLabel(title: "临时规则",
                               systemImage: "clock.badge",
                               tint: .orange)
            }
            NavigationLink {
                WhichRuleView()
            } label: {
                OrbitIconLabel(title: "规则查询 Which Rule",
                               systemImage: "magnifyingglass",
                               tint: .blue)
            }
            NavigationLink {
                OverrideLayerView()
            } label: {
                OrbitIconLabel(title: "覆盖层（自定义规则/节点/组）",
                               systemImage: "square.stack.3d.up",
                               tint: .purple)
            }
            NavigationLink {
                ProxyQualityView()
            } label: {
                OrbitIconLabel(title: "节点质量 Proxy Quality",
                               systemImage: "gauge.with.dots.needle.50percent",
                               tint: .teal)
            }
            NavigationLink {
                SectionSearchView()
            } label: {
                OrbitIconLabel(title: "段落搜索",
                               systemImage: "text.magnifyingglass",
                               tint: .gray)
            }
        } header: {
            OrbitSectionHeader(title: "全部编辑入口", systemImage: "list.bullet",
                               tint: .blue)
        } footer: {
            Text("全部段落均可直接增删改与开关，保存后热重载；CA 证书在「设置」页。")
        }
    }

    private func detailLabel(_ title: String, systemImage: String,
                             tint: Color, count: Int) -> some View {
        HStack {
            OrbitIconLabel(title: title, systemImage: systemImage, tint: tint)
            Spacer()
            countPill(count)
        }
    }

    private func countPill(_ count: Int) -> some View {
        Text("\(count)")
            .font(.caption.monospacedDigit().weight(.semibold))
            .foregroundStyle(.secondary)
            .padding(.horizontal, 7)
            .padding(.vertical, 2)
            .background(Capsule().fill(Color.secondary.opacity(0.12)))
    }

    // MARK: - 远程资源

    private var resourcesSection: some View {
        Section {
            if externalResources.isEmpty {
                Label("暂无远程资源", systemImage: "tray")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            ForEach(externalResources, id: \.self) { resource in
                Label(resource, systemImage: "link")
                    .font(.footnote)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Button {
                Task { await state.refreshResources() }
            } label: {
                HStack {
                    OrbitIconLabel(title: "刷新远程资源",
                                   systemImage: "arrow.triangle.2.circlepath",
                                   tint: .teal)
                    Spacer()
                    if state.isRefreshingResources {
                        ProgressView().controlSize(.small)
                    }
                }
            }
            .disabled(state.isRefreshingResources)
            if let at = state.lastResourceRefreshAt {
                LabeledContent("上次刷新",
                               value: at.formatted(date: .omitted, time: .standard))
                if state.resourceRefreshErrors.isEmpty {
                    Label("全部成功", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(OrbitTheme.success)
                        .font(.subheadline)
                } else {
                    ForEach(state.resourceRefreshErrors, id: \.self) { error in
                        Label(error, systemImage: "xmark.circle.fill")
                            .foregroundStyle(OrbitTheme.danger)
                            .font(.footnote)
                    }
                }
            }
        } header: {
            OrbitSectionHeader(title: "远程资源",
                               systemImage: "arrow.triangle.2.circlepath",
                               tint: .teal)
        } footer: {
            Text("刷新 RULE-SET / DOMAIN-SET 与 policy-path 订阅缓存；运行中的隧道需重启连接后才应用新缓存。清单只显示主机与文件名，不展示完整链接。")
        }
    }

    /// 外部资源清单（只显示主机与文件名，不展示完整链接防泄漏）。
    private var externalResources: [String] {
        var items: [String] = []
        for url in RemoteResources.remoteResourceURLs(profile: state.profile) {
            items.append(Self.resourceLabel(url))
        }
        for script in state.profile.scripts {
            if let path = script.scriptPath,
               path.hasPrefix("http://") || path.hasPrefix("https://") {
                items.append("脚本 \(script.name)：\(Self.resourceLabel(path))")
            }
        }
        if let geo = state.profile.general["geoip-db-url"] {
            items.append("GeoIP 库：\(Self.resourceLabel(geo))")
        }
        if let asn = state.profile.general["asn-db-url"] {
            items.append("ASN 库：\(Self.resourceLabel(asn))")
        }
        return items
    }

    private static func resourceLabel(_ urlString: String) -> String {
        guard let url = URL(string: urlString), let host = url.host else {
            return "本地文件"
        }
        let file = url.lastPathComponent
        return file.isEmpty ? host : "\(host)/…/\(file)"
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
    @State private var scrollToLine: Int?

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
                    Text("未保存")
                        .fontWeight(.semibold)
                        .foregroundStyle(OrbitTheme.warning)
                        .padding(.horizontal, 8)
                        .padding(.vertical, 3)
                        .background(Capsule()
                            .fill(OrbitTheme.warning.opacity(0.14)))
                        .transition(.opacity.combined(with: .scale(scale: 0.9)))
                }
            }
            .font(.caption)
            .padding(.horizontal)
            .padding(.vertical, 8)
            .background(.ultraThinMaterial)
            .animation(.spring(response: 0.35, dampingFraction: 0.8),
                       value: isDirty)

            Divider()

            CodeEditorView(text: $draft, scrollToLine: $scrollToLine)
                .background(Color(uiColor: .systemBackground))

            if !draftResult.issues.isEmpty {
                Divider()
                List(Array(draftResult.issues.enumerated()), id: \.offset) { _, issue in
                    Button {
                        if issue.line > 0 { scrollToLine = issue.line }
                    } label: {
                        Label {
                            Text(issue.line > 0 ? "第 \(issue.line) 行：\(issue.message)" : issue.message)
                                .font(.footnote)
                                .foregroundStyle(.primary)
                                .multilineTextAlignment(.leading)
                        } icon: {
                            Image(systemName: issue.level == .error
                                  ? "xmark.circle.fill" : "exclamationmark.triangle.fill")
                                .foregroundStyle(issue.level == .error ? OrbitTheme.danger
                                                                       : OrbitTheme.warning)
                        }
                    }
                    .buttonStyle(.plain)
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .background(Color(uiColor: .secondarySystemGroupedBackground))
                .frame(maxHeight: 150)
            }
        }
        .navigationTitle("编辑配置")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItemGroup(placement: .topBarTrailing) {
                Menu {
                    Button {
                        showImporter = true
                    } label: {
                        Label("从文件载入到编辑器",
                              systemImage: "square.and.arrow.down")
                    }
                } label: {
                    Image(systemName: "ellipsis.circle")
                }
                .accessibilityLabel("更多操作")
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
                               message: "在配置 [Script] 段添加后显示在这里。",
                               tint: .purple)
            } else {
                Section {
                    ForEach(state.profile.scripts) { script in
                        VStack(alignment: .leading, spacing: 4) {
                            HStack(spacing: 10) {
                                OrbitIconBadge(systemImage: "curlybraces",
                                               tint: .purple, size: 28)
                                Text(script.name)
                                    .font(.subheadline.weight(.medium))
                                    .lineLimit(1)
                                Spacer()
                                KindBadge(text: script.type)
                            }
                            Group {
                                if let pattern = script.pattern {
                                    Text(pattern).lineLimit(2)
                                }
                                if let cron = script.cronExpression {
                                    Text("cron：\(cron)").font(.caption.monospaced())
                                }
                                if let path = script.scriptPath {
                                    Text(path).lineLimit(1)
                                        .truncationMode(.middle)
                                }
                            }
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .padding(.leading, 38)
                        }
                        .padding(.vertical, 3)
                    }
                } header: {
                    OrbitSectionHeader(title: "脚本", systemImage: "curlybraces",
                                       count: state.profile.scripts.count,
                                       tint: .purple)
                }
            }
        }
        .orbitListStyle(accent: .purple)
        .navigationTitle("脚本")
    }
}

/// [URL Rewrite] / [Header Rewrite] / [Body Rewrite] 只读列表（Map Local 单独成页）。
struct RewriteListView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        List {
            Section {
                if state.profile.urlRewrites.isEmpty {
                    Label("暂无 URL 重写", systemImage: "tray")
                        .foregroundStyle(.secondary)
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
                    .padding(.vertical, 3)
                }
            } header: {
                OrbitSectionHeader(title: "URL 重写",
                                   systemImage: "link",
                                   count: state.profile.urlRewrites.count,
                                   tint: .teal)
            }
            Section {
                if state.profile.headerRewrites.isEmpty {
                    Label("暂无 Header 重写", systemImage: "tray")
                        .foregroundStyle(.secondary)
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
                    .padding(.vertical, 3)
                }
            } header: {
                OrbitSectionHeader(title: "Header 重写",
                                   systemImage: "text.badge.plus",
                                   count: state.profile.headerRewrites.count,
                                   tint: .teal)
            }
            Section {
                if state.profile.bodyRewrites.isEmpty {
                    Label("暂无 Body 重写", systemImage: "tray")
                        .foregroundStyle(.secondary)
                }
                ForEach(state.profile.bodyRewrites) { rule in
                    VStack(alignment: .leading, spacing: 3) {
                        HStack {
                            Text(rule.pattern).font(.subheadline).lineLimit(2)
                            Spacer()
                            KindBadge(text: rule.phase)
                        }
                        ForEach(Array(rule.replacements.enumerated()),
                                id: \.offset) { _, replacement in
                            Text("\(replacement.find) → \(replacement.replace)")
                                .font(.caption).foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                    }
                    .padding(.vertical, 3)
                }
            } header: {
                OrbitSectionHeader(title: "Body 重写",
                                   systemImage: "doc.text.magnifyingglass",
                                   count: state.profile.bodyRewrites.count,
                                   tint: .teal)
            }
        }
        .orbitListStyle(accent: .teal)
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
                               title: "没有通用参数",
                               message: "在配置 [General] 段添加后显示在这里。",
                               tint: .gray)
            } else {
                Section {
                    ForEach(state.profile.general.keys.sorted(), id: \.self) { key in
                        LabeledContent {
                            Text(Self.displayValue(
                                key: key,
                                value: state.profile.general[key] ?? ""))
                                .font(.subheadline.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                        } label: {
                            Text(key).font(.subheadline.monospaced())
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: "通用参数 [General]",
                                       systemImage: "slider.horizontal.3",
                                       count: state.profile.general.count,
                                       tint: .gray)
                }
            }
        }
        .orbitListStyle(accent: .gray)
        .navigationTitle("通用参数")
    }
}


extension GeneralSettingsView {
    /// 敏感键（http-api 的 key、密码、令牌等）不展示明文。
    static func displayValue(key: String, value: String) -> String {
        let lowered = key.lowercased()
        let sensitive = ["key", "password", "token", "secret", "psk"]
        if sensitive.contains(where: { lowered.contains($0) }) {
            return "••••••"
        }
        if lowered == "http-api", let at = value.lastIndex(of: "@") {
            return "••••••@" + String(value[value.index(after: at)...])
        }
        return value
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
                        OrbitIconLabel(title: "从剪贴板粘贴",
                                       systemImage: "doc.on.clipboard",
                                       tint: .orange)
                    }
                } header: {
                    OrbitSectionHeader(title: "订阅链接", systemImage: "link",
                                       tint: .teal)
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
                        Label(resultMessage, systemImage: "info.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section {
                    Button {
                        Task {
                            resultMessage = await state.importSubscription(
                                urlString: urlText, merge: merge)
                        }
                    } label: {
                        HStack(spacing: 8) {
                            if state.isImportingSubscription {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "square.and.arrow.down.on.square")
                            }
                            Text(state.isImportingSubscription
                                 ? "导入中…" : "拉取并导入")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                    }
                    .liquidGlassButtonStyle(prominent: true)
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .disabled(state.isImportingSubscription
                              || urlText.trimmingCharacters(
                                    in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .orbitListStyle(accent: .teal)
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
                               message: "在配置 [Panel] 段添加后显示在这里。",
                               tint: .pink)
            } else {
                Section {
                    ForEach(state.profile.panels) { panel in
                        panelRow(panel)
                    }
                } header: {
                    OrbitSectionHeader(title: "信息面板 [Panel]",
                                       systemImage: "rectangle.on.rectangle",
                                       count: state.profile.panels.count,
                                       tint: .pink)
                }
            }
        }
        .orbitListStyle(accent: .pink)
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
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 10) {
                OrbitIconBadge(systemImage: "rectangle.on.rectangle",
                               tint: .pink, size: 30)
                Text(result?.panelTitle ?? panel.title ?? panel.name)
                    .font(.headline)
                    .lineLimit(1)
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
                    .accessibilityLabel("刷新面板")
                }
            }
            if let content = result?.panelContent ?? panel.content {
                Text(content)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 40)
            }
            if let error = result?.error {
                Label("脚本失败：\(error)",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.caption)
                    .foregroundStyle(OrbitTheme.danger)
                    .padding(.leading, 40)
            }
            if let scriptName = panel.scriptName {
                Text("脚本：\(scriptName)")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .padding(.leading, 40)
            }
        }
        .padding(.vertical, 3)
    }
}

/// .sgmodule 模块导入：粘贴内容或拉取链接，参数可填。
/// 安装后单独保存（不写入基础配置），在「配置 > 模块」独立开关/更新/删除；
/// 经链接拉取时保留来源 URL 以便订阅更新。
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
                            OrbitIconLabel(title: "拉取模块",
                                           systemImage: "square.and.arrow.down",
                                           tint: .purple)
                            Spacer()
                            if isFetching { ProgressView().controlSize(.small) }
                        }
                    }
                    .disabled(isFetching || urlText.isEmpty)
                } header: {
                    OrbitSectionHeader(title: "模块链接", systemImage: "link",
                                       tint: .purple)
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
                        OrbitIconLabel(title: "从剪贴板粘贴",
                                       systemImage: "doc.on.clipboard",
                                       tint: .orange)
                    }
                } header: {
                    OrbitSectionHeader(title: "模块内容",
                                       systemImage: "puzzlepiece.extension",
                                       tint: .purple)
                } footer: {
                    if let name = metadata.name {
                        Text("模块：\(name)"
                             + (metadata.description.map { " — \($0)" } ?? ""))
                    }
                }
                if !metadata.arguments.isEmpty {
                    Section {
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
                    } header: {
                        OrbitSectionHeader(title: "模块参数",
                                           systemImage: "slider.horizontal.3",
                                           count: metadata.arguments.count,
                                           tint: .purple)
                    }
                }
                if let resultMessage {
                    Section {
                        Label(resultMessage, systemImage: "info.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section {
                    Button {
                        let url = urlText.trimmingCharacters(
                            in: .whitespacesAndNewlines)
                        resultMessage = state.importModule(
                            text: moduleText,
                            url: url.isEmpty ? nil : url,
                            arguments: argumentValues)
                    } label: {
                        HStack(spacing: 8) {
                            Image(systemName: "puzzlepiece.extension")
                            Text("安装模块").fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                    }
                    .liquidGlassButtonStyle(prominent: true)
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .disabled(moduleText.trimmingCharacters(
                        in: .whitespacesAndNewlines).isEmpty)
                } footer: {
                    Text("安装后默认启用，在「配置 > 模块」可开关、更新或删除，基础配置文本不受影响；"
                         + "Rule/Script/重写/Map Local/Host/Panel 插入对应段落顶部，"
                         + "General/MITM 按覆盖/%APPEND%/%INSERT% 合并，"
                         + "Proxy/Proxy Group 不允许模块调整。")
                }
            }
            .orbitListStyle(accent: .purple)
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

/// 托管配置（Managed Profile）导入：从 URL 拉取并保存为新配置，
/// 保留来源 URL，后续在「配置列表」左滑/长按更新。
struct ManagedProfileImportView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var urlText = ""
    @State private var resultMessage: String?
    @State private var isImporting = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("https://…/profile.conf（托管配置链接）",
                              text: $urlText)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button {
                        if let text = UIPasteboard.general.string {
                            urlText = text.trimmingCharacters(
                                in: .whitespacesAndNewlines)
                        }
                    } label: {
                        OrbitIconLabel(title: "从剪贴板粘贴",
                                       systemImage: "doc.on.clipboard",
                                       tint: .orange)
                    }
                } header: {
                    OrbitSectionHeader(title: "托管配置链接",
                                       systemImage: "cloud.and.arrow.down",
                                       tint: .teal)
                } footer: {
                    Text("拉取后保存为一份新配置并切换为当前配置，来源链接会保留，"
                         + "之后可在「配置列表」左滑或长按该配置选择「更新托管配置」。"
                         + "Surge 公开手册未定义托管配置签名规范，无法做服务端"
                         + "签名校验；Orbit 改以 #!MANAGED-CONFIG 头 URL 一致性"
                         + "与 SHA-256 指纹（可锁定）做完整性校验，请使用 HTTPS"
                         + "并确认来源可信。")
                }
                if let resultMessage {
                    Section {
                        Label(resultMessage, systemImage: "info.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section {
                    Button {
                        isImporting = true
                        Task {
                            resultMessage = await state.importManagedProfile(
                                urlString: urlText)
                            isImporting = false
                        }
                    } label: {
                        HStack(spacing: 8) {
                            if isImporting {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "cloud.and.arrow.down")
                            }
                            Text(isImporting ? "导入中…" : "拉取并导入")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                        .padding(.vertical, 4)
                    }
                    .liquidGlassButtonStyle(prominent: true)
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .disabled(isImporting
                              || urlText.trimmingCharacters(
                                    in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .orbitListStyle(accent: .teal)
            .navigationTitle("导入托管配置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}

/// [Host] 本地映射只读列表。
struct HostListView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        List {
            if state.profile.hosts.isEmpty {
                EmptyStateView(systemImage: "network",
                               title: "没有本地映射",
                               message: "在配置 [Host] 段添加后显示在这里。",
                               tint: .cyan)
            } else {
                Section {
                    ForEach(state.profile.hosts) { host in
                        VStack(alignment: .leading, spacing: 3) {
                            Text(host.pattern)
                                .font(.subheadline.weight(.medium))
                                .lineLimit(1)
                                .truncationMode(.middle)
                            Text("→ \(host.value)")
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                        }
                        .padding(.vertical, 3)
                    }
                } header: {
                    OrbitSectionHeader(title: "本地映射 [Host]",
                                       systemImage: "network",
                                       count: state.profile.hosts.count,
                                       tint: .cyan)
                }
            }
        }
        .orbitListStyle(accent: .cyan)
        .navigationTitle("本地映射")
    }
}

/// [Map Local] 只读列表（本地数据合成响应，不展示 data 明文）。
struct MapLocalListView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        List {
            if state.profile.mapLocals.isEmpty {
                EmptyStateView(systemImage: "doc.badge.gearshape",
                               title: "没有 Map Local 规则",
                               message: "在配置 [Map Local] 段添加后显示在这里。",
                               tint: .orange)
            } else {
                Section {
                    ForEach(state.profile.mapLocals) { rule in
                        VStack(alignment: .leading, spacing: 3) {
                            HStack {
                                Text(rule.pattern)
                                    .font(.subheadline)
                                    .lineLimit(2)
                                Spacer()
                                KindBadge(text: rule.dataType)
                            }
                            Text("状态码 \(rule.statusCode)"
                                 + (rule.headers.isEmpty
                                    ? "" : " · \(rule.headers.count) 个响应头"))
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 3)
                    }
                } header: {
                    OrbitSectionHeader(title: "Map Local",
                                       systemImage: "doc.badge.gearshape",
                                       count: state.profile.mapLocals.count,
                                       tint: .orange)
                } footer: {
                    Text("命中后以本地数据合成响应、不发上游；data 内容不在此展示。")
                }
            }
        }
        .orbitListStyle(accent: .orange)
        .navigationTitle("Map Local")
    }
}

/// 从 URL 导入整份配置（覆盖当前配置，保存前校验提示）。
struct ProfileURLImportView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var urlText = ""
    @State private var resultMessage: String?
    @State private var isFetching = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("https://…（配置链接）", text: $urlText)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button {
                        if let text = UIPasteboard.general.string {
                            urlText = text.trimmingCharacters(
                                in: .whitespacesAndNewlines)
                        }
                    } label: {
                        OrbitIconLabel(title: "从剪贴板粘贴",
                                       systemImage: "doc.on.clipboard",
                                       tint: .orange)
                    }
                } header: {
                    OrbitSectionHeader(title: "配置链接", systemImage: "link",
                                       tint: .indigo)
                } footer: {
                    Text("拉取后覆盖当前配置文本（多配置库中其它配置不受影响）；带托管更新的配置请用「导入托管配置」。")
                }
                if let resultMessage {
                    Section {
                        Label(resultMessage, systemImage: "info.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section {
                    Button {
                        Task { await fetch() }
                    } label: {
                        HStack(spacing: 8) {
                            if isFetching {
                                ProgressView().controlSize(.small)
                            }
                            Text(isFetching ? "拉取中…" : "拉取并导入")
                                .fontWeight(.semibold)
                        }
                        .frame(maxWidth: .infinity)
                    }
                    .liquidGlassButtonStyle(prominent: true)
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .disabled(isFetching || urlText
                        .trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .orbitListStyle(accent: .indigo)
            .navigationTitle("URL 导入配置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }

    private func fetch() async {
        isFetching = true
        defer { isFetching = false }
        do {
            let text = try await RemoteResources.downloadText(
                urlString: urlText.trimmingCharacters(
                    in: .whitespacesAndNewlines))
            let errors = SurgeParser.parse(text).issues
                .filter { $0.level == .error }.count
            state.profileText = text
            state.log("已从 URL 导入配置（\(errors) 个错误）")
            resultMessage = errors == 0
                ? "导入成功，校验通过。"
                : "已导入，但有 \(errors) 个校验错误，请到配置页查看报告。"
        } catch {
            resultMessage = "拉取失败：\(error.localizedDescription)"
        }
    }
}

/// 代码编辑器：等宽字体、行号栏、基础语法高亮
/// （段头/注释/禁用行/键名）、按行滚动定位（报错点击跳转）。
struct CodeEditorView: UIViewRepresentable {
    @Binding var text: String
    @Binding var scrollToLine: Int?

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> UIView {
        let container = UIView()
        let gutter = UITextView()
        gutter.isEditable = false
        gutter.isSelectable = false
        gutter.isScrollEnabled = false
        gutter.backgroundColor = .secondarySystemGroupedBackground
        gutter.textAlignment = .right
        gutter.font = .monospacedSystemFont(ofSize: 12, weight: .regular)
        gutter.textColor = .tertiaryLabel
        gutter.textContainerInset = UIEdgeInsets(
            top: 8, left: 2, bottom: 8, right: 6)
        gutter.translatesAutoresizingMaskIntoConstraints = false

        let editor = UITextView()
        editor.delegate = context.coordinator
        editor.font = .monospacedSystemFont(ofSize: 13, weight: .regular)
        editor.autocorrectionType = .no
        editor.autocapitalizationType = .none
        editor.smartQuotesType = .no
        editor.smartDashesType = .no
        editor.backgroundColor = .systemBackground
        editor.textContainerInset = UIEdgeInsets(
            top: 8, left: 6, bottom: 8, right: 6)
        editor.translatesAutoresizingMaskIntoConstraints = false

        container.addSubview(gutter)
        container.addSubview(editor)
        NSLayoutConstraint.activate([
            gutter.leadingAnchor.constraint(
                equalTo: container.leadingAnchor),
            gutter.topAnchor.constraint(equalTo: container.topAnchor),
            gutter.bottomAnchor.constraint(
                equalTo: container.bottomAnchor),
            gutter.widthAnchor.constraint(equalToConstant: 44),
            editor.leadingAnchor.constraint(
                equalTo: gutter.trailingAnchor),
            editor.trailingAnchor.constraint(
                equalTo: container.trailingAnchor),
            editor.topAnchor.constraint(equalTo: container.topAnchor),
            editor.bottomAnchor.constraint(
                equalTo: container.bottomAnchor),
        ])
        context.coordinator.gutter = gutter
        context.coordinator.editor = editor
        editor.attributedText = Self.highlight(text)
        context.coordinator.refreshGutter()
        return container
    }

    func updateUIView(_ container: UIView, context: Context) {
        let coordinator = context.coordinator
        guard let editor = coordinator.editor else { return }
        if editor.text != text, !coordinator.isEditing {
            editor.attributedText = Self.highlight(text)
            coordinator.refreshGutter()
        }
        if let line = scrollToLine {
            coordinator.scroll(toLine: line)
            DispatchQueue.main.async { scrollToLine = nil }
        }
    }

    static func highlight(_ text: String) -> NSAttributedString {
        let result = NSMutableAttributedString(string: text)
        let full = NSRange(location: 0, length: result.length)
        let font = UIFont.monospacedSystemFont(ofSize: 13, weight: .regular)
        result.addAttributes(
            [.font: font, .foregroundColor: UIColor.label], range: full)
        var location = 0
        for line in text.components(separatedBy: "\n") {
            let length = (line as NSString).length
            let range = NSRange(location: location, length: length)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                result.addAttributes(
                    [.foregroundColor: UIColor.systemBlue,
                     .font: UIFont.monospacedSystemFont(
                        ofSize: 13, weight: .bold)],
                    range: range)
            } else if trimmed.hasPrefix(
                ProfileTextEditor.disabledMarker) {
                result.addAttribute(
                    .foregroundColor, value: UIColor.systemOrange,
                    range: range)
            } else if trimmed.hasPrefix("#") || trimmed.hasPrefix(";")
                        || trimmed.hasPrefix("//") {
                result.addAttribute(
                    .foregroundColor, value: UIColor.secondaryLabel,
                    range: range)
            } else if let eq = line.firstIndex(of: "=") {
                let keyLength = line.distance(
                    from: line.startIndex, to: eq)
                result.addAttribute(
                    .foregroundColor, value: UIColor.systemTeal,
                    range: NSRange(location: location, length: keyLength))
            }
            location += length + 1
        }
        return result
    }

    final class Coordinator: NSObject, UITextViewDelegate {
        var parent: CodeEditorView
        weak var editor: UITextView?
        weak var gutter: UITextView?
        var isEditing = false

        init(_ parent: CodeEditorView) { self.parent = parent }

        func textViewDidChange(_ textView: UITextView) {
            isEditing = true
            parent.text = textView.text
            // 重高亮但保留光标位置。
            let selection = textView.selectedRange
            textView.attributedText = CodeEditorView.highlight(
                textView.text)
            textView.selectedRange = selection
            refreshGutter()
            isEditing = false
        }

        func scrollViewDidScroll(_ scrollView: UIScrollView) {
            gutter?.contentOffset = scrollView.contentOffset
        }

        func refreshGutter() {
            guard let editor, let gutter else { return }
            let count = editor.text
                .components(separatedBy: "\n").count
            gutter.text = (1...max(count, 1))
                .map(String.init).joined(separator: "\n")
            gutter.contentOffset = editor.contentOffset
        }

        func scroll(toLine line: Int) {
            guard let editor else { return }
            let lines = editor.text.components(separatedBy: "\n")
            guard line >= 1, line <= lines.count else { return }
            var location = 0
            for i in 0..<(line - 1) {
                location += (lines[i] as NSString).length + 1
            }
            let range = NSRange(
                location: location,
                length: (lines[line - 1] as NSString).length)
            editor.scrollRangeToVisible(range)
            editor.selectedRange = range
            editor.becomeFirstResponder()
        }
    }
}
