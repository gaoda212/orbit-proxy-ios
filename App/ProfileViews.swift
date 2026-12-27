import SwiftUI
import UniformTypeIdentifiers
import UIKit

/// 配置页菜单（每功能一个主入口，入口名 = 目标页标题）：
/// 顶部「添加配置 / 编辑配置」双大按钮（编辑直达文本
/// 编辑器，配置库行长按/左滑亦可直达）>
/// 当前配置摘要/校验报告 >
/// 配置库（配置切换/模块开关/版本快照，子标题分段）>
/// 内容编辑（目录行：策略/规则/脚本/重写/域名映射/
/// 本地响应/信息面板/通用参数/MITM/编辑配置，每行一个
/// 入口、行内不用玻璃；段落与工具为同区列表行）>
/// 配置文件四入口一级直达（链接拉取/本地导入/
/// 在线编辑/导出 xxx.conf）；导入导出二级只留
/// 订阅/扫码/模块/剪贴板等补充方式 > 远程资源。
/// 危险操作（恢复示例）在配置库底部。校验报告行点按直达
/// 编辑配置出错行。右上大玻璃「+」只做新建配置。
/// MITM CA 证书规范入口为「设置 > 证书与自动化 > MITM CA 证书」，此处不重复。
struct ProfileView: View {
    @EnvironmentObject var state: AppState
    @State private var showImporter = false
    @State private var showRestoreConfirm = false
    @State private var importMessage: String?
    @State private var showSubscriptionImport = false
    @State private var showModuleImport = false
    @State private var updatingModuleIDs: Set<String> = []
    @State private var updatingProfileIDs: Set<String> = []
    @State private var newProfileName = ""
    @State private var showNewProfile = false
    /// 长列表分页上限：校验问题（一级页只先露一页，
    /// 不把目录顶到屏幕外）/ 模块 / 远程资源与刷新错误。
    @State private var issueRenderLimit = 10
    @State private var moduleRenderLimit = OrbitListPaging.nodePageSize
    @State private var resourceRenderLimit = OrbitListPaging.nodePageSize
    @State private var scriptRenderLimit = OrbitListPaging.nodePageSize
    @State private var renamingProfile: StoredProfile?
    @State private var editingModule: InstalledModule?
    @State private var previewingModule: InstalledModule?
    @State private var showURLImport = false
    @State private var renameText = ""
    /// 添加配置五选一（顶部大按钮/右上「+」共用）与
    /// 选完后待执行的导入动作（全屏页关闭后再呈现，
    /// 避免两个 fullScreenCover 同帧冲突）。
    @State private var showAddProfile = false
    @State private var pendingAddAction: AddProfileAction?
    @State private var showQRImport = false
    /// 配置库行内「编辑配置」直达文本编辑器：非当前配置
    /// 先切换为当前（编辑器只编当前配置）再 push。
    @State private var editingProfileID: String?
    /// 破坏性操作二次确认（与版本快照页口径一致）：
    /// 配置库行内恢复/删除此前一触即执行，误触覆盖
    /// 或删掉配置且无任何提示。
    @State private var restoringSnapshot: ProfileSnapshot?
    @State private var deletingProfile: StoredProfile?
    @State private var deletingModule: InstalledModule?

    private var activeProfileName: String {
        state.profiles.first { $0.id == state.activeProfileID }?.name ?? "当前配置"
    }

    var body: some View {
        // 校验计数与远程资源清单在 body 入口各算一遍：
        // 旧实现 errorCount 在摘要/校验区被求值 5 次、
        // externalResources（扫全部规则找远程引用）4 次。
        let errors = state.issues.lazy.filter { $0.level == .error }.count
        let warnings = state.issues.count - errors
        let resources = memoizedResources
        return NavigationStack {
            List {
                addProfileSection
                summarySection(errors: errors, warnings: warnings)
                configFileSection
                if !state.issues.isEmpty {
                    // 校验报告收成一行目录：一级页只做目录，
                    // 问题清单进二级页，不把目录顶出首屏。
                    Section {
                        hubLink("校验报告",
                                subtitle: errors > 0 ? "\(errors) 个错误 · 点按定位出错行" : "\(warnings) 个警告 · 点按定位出错行",
                                systemImage: "exclamationmark.triangle.fill",
                                tint: errors > 0 ? OrbitTheme.danger : OrbitTheme.warning) {
                            subpage("校验报告") { issuesSection(errors: errors) }
                        }
                    }
                }
                // 一级页只做目录（学 sing-box Profiles / Surge 配置）：
                // 每行一个入口、入口名 = 目标页标题，细节进二级页，
                // 不再一页堆六个分区长滚动。
                Section {
                    hubLink("配置库", subtitle: "\(state.profiles.count) 个配置 · \(state.modules.count) 个模块",
                            systemImage: "doc.on.doc.fill", tint: .blue) {
                        // 危险操作降级到配置库底部，不与
                        // 主入口同级占一级目录一行。
                        subpage("配置库") {
                            librarySection
                            dangerSection
                        }
                    }
                    hubLink("内容编辑", subtitle: "改节点、规则和脚本",
                            systemImage: "square.grid.3x3.fill", tint: .purple) {
                        ContentEditView(
                            activeProfileName: activeProfileName)
                    }
                    hubLink("导入导出", subtitle: "导入新配置或导出当前配置",
                            systemImage: "square.and.arrow.down.on.square", tint: .teal) {
                        subpage("导入导出") { importExportSection }
                    }
                    hubLink("远程资源", subtitle: resources.isEmpty && remoteScripts.isEmpty ? "没有需要更新的远程文件" : "\(resources.count + remoteScripts.count) 项可更新",
                            systemImage: "arrow.triangle.2.circlepath", tint: .cyan) {
                        subpage("远程资源") {
                            resourcesSection(resources: resources,
                                             scripts: remoteScripts)
                        }
                    }
                }
            }
            .orbitListStyle(accent: .blue)
            // 快照懒载：进配置页才载入（启动不载入
            // 整表常驻，见 AppState）。
            .onAppear { state.ensureSnapshotsLoaded() }
            .onDisappear { state.releaseSnapshotCache() }
            // 不对整表挂切换动画（长列表逐行动画是卡顿来源）。
            .navigationTitle("配置")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        showAddProfile = true
                    } label: {
                        OrbitGlassPlusLabel(tint: .blue)
                    }
                    .accessibilityLabel("添加配置")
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
                Text("当前配置将被内置示例（占位节点）覆盖；覆盖前会留版本快照，可在配置库恢复。")
            }
            .fullScreenCover(isPresented: $showSubscriptionImport) {
                SubscriptionImportView()
                    .environmentObject(state)
            }
            .fullScreenCover(item: $editingModule) { module in
                ModuleTextEditorView(module: module)
                    .environmentObject(state)
            }
            .fullScreenCover(item: $previewingModule) { module in
                ModulePreviewView(module: module)
            }
            .fullScreenCover(isPresented: $showURLImport) {
                ProfileURLImportView()
                    .environmentObject(state)
            }
            .fullScreenCover(isPresented: $showModuleImport) {
                ModuleImportView()
                    .environmentObject(state)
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
                                OrbitCloseButton {
                                    showQRImport = false
                                }
                            }
                        }
                }
            }
            .alert("新建配置", isPresented: $showNewProfile) {
                TextField("配置名称，留空为新配置.conf", text: $newProfileName)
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
                        // 重名会自动加后缀、空名回退默认：
                        // 结果与输入不一致时明示，不让用户
                        // 以为改名没生效或改错了对象。
                        let result = state.profiles.first {
                            $0.id == profile.id
                        }?.name
                        if let result,
                           result != renameText.trimmingCharacters(
                               in: .whitespaces) {
                            importMessage = "已重命名为「\(result)」"
                                + "（与已有配置重名或名称为空时"
                                + "自动调整）。"
                        }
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
            .confirmationDialog("恢复到该快照？",
                                isPresented: Binding(
                                    get: { restoringSnapshot != nil },
                                    set: { if !$0 { restoringSnapshot = nil } }),
                                titleVisibility: .visible) {
                Button("恢复快照", role: .destructive) {
                    if let restoringSnapshot,
                       let note = state.restoreSnapshot(
                           restoringSnapshot) {
                        importMessage = note
                    }
                    restoringSnapshot = nil
                }
                Button("取消", role: .cancel) {
                    restoringSnapshot = nil
                }
            } message: {
                Text("当前配置将被快照内容覆盖；恢复前会自动留一份新快照，可再恢复回来。将热下发到运行中的隧道。")
            }
            .confirmationDialog("删除配置「\(deletingProfile?.name ?? "")」？",
                                isPresented: Binding(
                                    get: { deletingProfile != nil },
                                    set: { if !$0 { deletingProfile = nil } }),
                                titleVisibility: .visible) {
                Button("删除配置", role: .destructive) {
                    if let deletingProfile {
                        state.deleteProfile(id: deletingProfile.id)
                    }
                    deletingProfile = nil
                }
                Button("取消", role: .cancel) {
                    deletingProfile = nil
                }
            } message: {
                Text("该配置及其版本快照将被删除，无法恢复。")
            }
            .confirmationDialog("删除模块「\(deletingModule?.name ?? "")」？",
                                isPresented: Binding(
                                    get: { deletingModule != nil },
                                    set: { if !$0 { deletingModule = nil } }),
                                titleVisibility: .visible) {
                Button("删除模块", role: .destructive) {
                    if let deletingModule {
                        state.deleteModule(id: deletingModule.id)
                    }
                    deletingModule = nil
                }
                Button("取消", role: .cancel) {
                    deletingModule = nil
                }
            } message: {
                Text("模块将从生效配置中移除；基础配置文本不受影响。")
            }
        }
    }

    /// 删除配置入口统一走确认；最后一份直接说明
    /// 不能删（旧实现只记日志，界面毫无反应）。
    private func requestDeleteProfile(_ profile: StoredProfile) {
        if state.profiles.count <= 1 {
            importMessage = "至少保留一份配置，不能删除最后一份。"
        } else {
            deletingProfile = profile
        }
    }

    /// 本地导入可选类型：原生 .conf、模块 .sgmodule、
    /// 转换导入 .yaml/.yml/.json（Clash/sing-box），
    /// 外加纯文本与无扩展名文件（.data 兜底）。
    static var importTypes: [UTType] {
        var types: [UTType] = [.plainText, .text, .json, .data]
        for ext in ["conf", "sgmodule", "yaml", "yml", "txt"] {
            if let type = UTType(filenameExtension: ext) {
                types.append(type)
            }
        }
        return types
    }

    /// 配置文件四入口（一级直达，不进二级目录找）：
    /// 链接拉取 / 本地导入 / 在线编辑 / 导出 .conf。
    private var configFileSection: some View {
        Section {
            Button {
                showURLImport = true
            } label: {
                entryLabel("链接拉取配置",
                           subtitle: "粘贴 .conf / 订阅链接，自动识别",
                           systemImage: "link.circle.fill", tint: .indigo,
                           showsChevron: true)
            }
            .buttonStyle(.plain)
            Button {
                showImporter = true
            } label: {
                entryLabel("本地导入配置",
                           subtitle: ".conf 文件覆盖当前；YAML/JSON 自动转换",
                           systemImage: "folder.fill", tint: .blue)
            }
            .buttonStyle(.plain)
            NavigationLink {
                ProfileEditView(backTitle: "配置")
            } label: {
                entryLabel("在线编辑配置",
                           subtitle: "编辑 \(activeProfileFileName) 段落文本",
                           systemImage: "square.and.pencil", tint: .purple)
            }
            if let exportURL = state.activeProfileExportURL {
                ShareLink(item: exportURL,
                          preview: SharePreview(activeProfileFileName)) {
                    entryLabel("导出配置文件",
                               subtitle: "分享 \(activeProfileFileName)",
                               systemImage: "square.and.arrow.up",
                               tint: OrbitTheme.success)
                }
            }
        } header: {
            Text("配置文件")
        }
    }

    private var activeProfileFileName: String {
        state.profiles.first { $0.id == state.activeProfileID }?.fileName
            ?? ProfileFileFormat.fileName(forProfileName: activeProfileName)
    }

    private func handleImport(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            // 文件读取放后台（大配置不卡主线程），
            // security-scoped 访问在读取线程内开关。
            Task {
                let text = await Task.detached(priority: .utility) {
                    () -> String? in
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer {
                        if scoped { url.stopAccessingSecurityScopedResource() }
                    }
                    return try? String(contentsOf: url, encoding: .utf8)
                }.value
                if let text {
                    importMessage = state.importProfileFile(
                        text: text, fileName: url.lastPathComponent,
                        mode: .replaceCurrent)
                } else {
                    importMessage = "导入失败：无法以 UTF-8 读取该文件。"
                }
            }
        case .failure(let error):
            importMessage = "导入失败：\(error.localizedDescription)"
        }
    }


    private func hubLink<Destination: View>(
        _ title: String, subtitle: String, systemImage: String,
        tint: Color, @ViewBuilder destination: () -> Destination
    ) -> some View {
        NavigationLink { destination() } label: {
            entryLabel(title, subtitle: subtitle,
                       systemImage: systemImage, tint: tint)
        }
    }

    private func subpage<Content: View>(
        _ title: String, @ViewBuilder content: () -> Content
    ) -> some View {
        List { content() }
            .orbitListStyle(accent: .blue)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
    }

    // MARK: - 添加配置（一级大按钮）

    /// 配置页第一眼就是「添加配置 / 编辑配置」双大按钮：
    /// 添加点开五选一卡片直达订阅/扫码/URL/文件/新建；
    /// 编辑直达当前配置的文本编辑器（真机反馈入口藏在
    /// 「内容编辑」二级目录里找不到，故提升到一级并排）。
    /// 无节点时先给空状态说明 + 同一对按钮。
    private var addProfileSection: some View {
        Section {
            // 未改动的示例配置（example.com 占位节点）
            // 与无节点同等对待：旧实现只看节点数，
            // 示例配置在配置页看起来一切正常，
            // 首页却进引导态，两处口径不一致。
            if state.profile.proxies.isEmpty
                || SampleProfile.isPlaceholder(state.profileText) {
                VStack(spacing: OrbitTheme.rowSpacing) {
                    OrbitIconBadge(
                        systemImage: "doc.badge.plus",
                        tint: .blue, size: 48)
                    Text("还没有真实节点").font(.headline)
                    Text("添加一份配置后即可在首页连接、"
                         + "在「策略」页切换节点；"
                         + "已有配置可直接编辑原文。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                        .multilineTextAlignment(.center)
                    topActionButtons
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 8)
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            } else {
                topActionButtons
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .listRowInsets(EdgeInsets(
                        top: 4, leading: 0, bottom: 4, trailing: 0))
            }
        }
    }

    /// 顶部双按钮：等宽等高（主按钮档 50），添加为主、
    /// 编辑为次；入口名 = 目标页标题（「编辑配置」）。
    private var topActionButtons: some View {
        HStack(spacing: OrbitTheme.rowSpacing) {
            OrbitAddProfileButton { showAddProfile = true }
            NavigationLink {
                ProfileEditView(backTitle: "配置")
            } label: {
                Label("编辑配置", systemImage: "square.and.pencil")
            }
            .orbitSecondaryButton(
                height: OrbitButtonMetrics.primaryHeight)
            .accessibilityHint("打开当前配置的文本编辑器")
        }
    }

    private func runPendingAddAction() {
        guard let action = pendingAddAction else { return }
        pendingAddAction = nil
        switch action {
        case .subscription: showSubscriptionImport = true
        case .qrScan: showQRImport = true
        case .urlImport: showURLImport = true
        case .fileImport: showImporter = true
        case .newProfile: showNewProfile = true
        }
    }

    // MARK: - 当前配置摘要与校验报告

    /// 当前配置一行状态行：校验结论 + 计数压成一行，
    /// 不占首屏，目录行紧随其后（一级页只做目录）。
    private func summarySection(errors: Int, warnings: Int) -> some View {
        Section {
            HStack(spacing: OrbitTheme.rowSpacing) {
                OrbitIconBadge(systemImage: errors > 0
                                   ? "exclamationmark.triangle.fill"
                                   : "checkmark.seal.fill",
                               tint: errors > 0 ? OrbitTheme.warning
                                                : OrbitTheme.success)
                Text((errors > 0 ? "配置有 \(errors) 个错误" : "配置校验通过")
                     + " · \(activeProfileName)"
                     + " · \(state.profile.proxies.count) 节点"
                     + " · \(state.profile.groups.count) 策略组"
                     + " · \(state.profile.rules.count) 规则"
                     + (warnings > 0 ? " · \(warnings) 警告" : ""))
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.tail)
                Spacer(minLength: 0)
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .accessibilityElement(children: .combine)
        }
    }

    private func issuesSection(errors: Int) -> some View {
        Section {
            // 校验问题可达数千条（整份坏配置逐行报错）：
            // 一级页先渲染一页（10 条），「显示更多」逐页
            // 展开，不让问题行把下方目录顶出屏幕/卡住滚动。
            ForEach(Array(state.issues.prefix(issueRenderLimit).enumerated()),
                    id: \.offset) { _, issue in
                // 点按直达编辑配置的出错行，不用自己翻找。
                NavigationLink {
                    ProfileEditView(initialLine: issue.line > 0
                                        ? issue.line : nil,
                                    backTitle: "校验报告")
                } label: {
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
            }
            if issueRenderLimit < state.issues.count {
                OrbitShowMoreButton(
                    shown: min(issueRenderLimit, state.issues.count),
                    total: state.issues.count) {
                    issueRenderLimit = OrbitListPaging.expandedLimit(
                        current: issueRenderLimit,
                        total: state.issues.count, pageSize: OrbitListPaging.nodePageSize)
                }
            }
        } header: {
            OrbitSectionHeader(title: "校验报告",
                               systemImage: "exclamationmark.triangle.fill",
                               count: state.issues.count,
                               tint: errors > 0 ? OrbitTheme.danger
                                                : OrbitTheme.warning)
        }
    }

    // MARK: - 配置库（配置 / 模块 / 版本快照）

    private var librarySection: some View {
        Section {
            subheader("配置", count: state.profiles.count)
            ForEach(state.profiles) { profile in
                profileRow(profile)
            }

            subheader("模块", count: state.modules.isEmpty
                      ? nil : state.modules.count)
            if state.modules.isEmpty {
                emptyRow(systemImage: "puzzlepiece.extension", tint: .purple,
                         title: "尚未安装模块",
                         message: "在配置页「导入导出」导入模块后，可在此独立开关、更新或删除。")
            }
            ForEach(state.modules.prefix(
                OrbitListPaging.visibleCount(
                    limit: moduleRenderLimit,
                    total: state.modules.count))) { module in
                moduleRow(module)
            }
            if moduleRenderLimit < state.modules.count {
                OrbitShowMoreButton(
                    shown: min(moduleRenderLimit, state.modules.count),
                    total: state.modules.count) {
                    moduleRenderLimit = OrbitListPaging.expandedLimit(
                        current: moduleRenderLimit,
                        total: state.modules.count)
                }
            }

            subheader("版本快照", count: state.snapshots.isEmpty
                      ? nil : state.snapshots.count)
            if state.snapshots.isEmpty {
                emptyRow(systemImage: "clock.arrow.circlepath", tint: .indigo,
                         title: "暂无快照",
                         message: "编辑保存前自动留存，最多 30 个。")
            }
            ForEach(state.snapshots.prefix(3)) { snapshot in
                snapshotRow(snapshot)
            }
            if state.snapshots.count > 3 {
                NavigationLink {
                    SnapshotListView()
                } label: {
                    entryLabel("版本快照",
                               subtitle: "全部 \(state.snapshots.count) 个，可恢复或删除",
                               systemImage: "clock.arrow.circlepath",
                               tint: .indigo,
                               count: state.snapshots.count)
                }
            }
        } footer: {
            Text("点按配置切换，左滑或长按可编辑配置原文、重命名、复制、删除（编辑非当前配置会先切换为当前），托管配置还可更新；点按模块编辑内容，左滑或长按可预览模块重写。生效配置 = 当前配置 + 已启用模块；切换、开关或恢复快照后，将热下发到运行中的隧道。快照在此显示最近 3 个，全部在「版本快照」页。添加/编辑配置在配置页顶部双大按钮。")
        }
    }

    private func profileRow(_ profile: StoredProfile) -> some View {
        Button {
            state.switchProfile(id: profile.id)
        } label: {
            HStack(spacing: OrbitTheme.rowSpacing) {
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
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .orbitRowBackground(selected: profile.id == state.activeProfileID)
        .accessibilityAddTraits(profile.id == state.activeProfileID
                                ? .isSelected : [])
        // 行内「编辑配置」的 push 目标：长按/左滑触发，
        // 非当前配置先切换再打开编辑器（见 editProfile）。
        .background {
            NavigationLink(isActive: Binding(
                get: { editingProfileID == profile.id },
                set: { if !$0 { editingProfileID = nil } })) {
                ProfileEditView(backTitle: "配置库")
            } label: {
                EmptyView()
            }
            .hidden()
        }
        .contextMenu { profileActions(profile) }
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                requestDeleteProfile(profile)
            } label: {
                Label("删除", systemImage: "trash")
            }
            Button {
                editProfile(profile)
            } label: {
                Label("编辑配置", systemImage: "square.and.pencil")
            }
            .tint(.blue)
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
            // 「复制」只留长按菜单：左滑四项已满，
            // 编辑配置优先（真机反馈找不到编辑入口）。
        }
    }

    /// 直达某份配置的文本编辑器：编辑器只编当前配置，
    /// 非当前配置先切换为当前再 push（切换即生效口径
    /// 与点按行切换一致，热下发到运行中的隧道跟随）。
    private func editProfile(_ profile: StoredProfile) {
        if profile.id != state.activeProfileID {
            state.switchProfile(id: profile.id)
        }
        editingProfileID = profile.id
    }

    /// 行日期格式化缓存：.formatted() 每次 body 新建
    /// FormatStyle，长列表滚动逐行调用太贵。
    private static let rowDateFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .short
        return f
    }()

    static let rowDateTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .medium
        return f
    }()

    private func profileSubtitle(_ profile: StoredProfile) -> String {
        let date = Self.rowDateFormatter.string(from: profile.updatedAt)
        guard let source = profile.sourceURL,
              let host = URL(string: source)?.host else {
            return "\(profile.fileName) · \(date)"
        }
        var subtitle = "\(profile.fileName) · 托管 · \(host) · \(date)"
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
        Button {
            editProfile(profile)
        } label: {
            Label("编辑配置", systemImage: "square.and.pencil")
        }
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
        if let exportURL = state.profileExportURL(for: profile) {
            ShareLink(item: exportURL,
                      preview: SharePreview(profile.fileName)) {
                Label("导出 \(profile.fileName)",
                      systemImage: "square.and.arrow.up")
            }
        }
        Button(role: .destructive) {
            requestDeleteProfile(profile)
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

    private func moduleRow(_ module: InstalledModule) -> some View {
        HStack(spacing: OrbitTheme.rowSpacing) {
            // 编辑区与开关分离：旧版整行 onTapGesture 与
            // Toggle 抢手势，点开关可能误开编辑页。
            Button {
                editingModule = module
            } label: {
                HStack(spacing: OrbitTheme.rowSpacing) {
                    OrbitIconBadge(systemImage: "puzzlepiece.extension",
                                   tint: module.enabled ? .purple : .gray)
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
                    Spacer(minLength: 8)
                }
                .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .accessibilityLabel("编辑模块 \(module.name)")
            if updatingModuleIDs.contains(module.id) {
                ProgressView().controlSize(.small)
            }
            Toggle("", isOn: Binding(
                get: { module.enabled },
                set: { state.setModuleEnabled(id: module.id, enabled: $0) }))
                .labelsHidden()
                .frame(minWidth: OrbitButtonMetrics.iconHitSize,
                       minHeight: OrbitButtonMetrics.iconHitSize)
                .accessibilityLabel("\(module.name) \(module.enabled ? "已启用" : "已关闭")")
        }
        .contextMenu { moduleActions(module) }
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                deletingModule = module
            } label: {
                Label("删除", systemImage: "trash")
            }
            Button {
                editingModule = module
            } label: {
                Label("编辑模块", systemImage: "pencil")
            }
            .tint(.blue)
            Button {
                previewingModule = module
            } label: {
                Label("预览模块", systemImage: "eye")
            }
            .tint(.purple)
            if module.url != nil {
                Button {
                    updateModule(module)
                } label: {
                    Label("更新模块", systemImage: "arrow.clockwise")
                }
                .tint(.teal)
            }
        }
    }

    private func moduleSubtitle(_ module: InstalledModule) -> String {
        let date = Self.rowDateFormatter.string(from: module.updatedAt)
        if let url = module.url, let host = URL(string: url)?.host {
            return "\(host) · \(date)"
        }
        return "\(module.fileName) · 本地导入 · \(date)"
    }

    @ViewBuilder
    private func moduleActions(_ module: InstalledModule) -> some View {
        Button {
            previewingModule = module
        } label: {
            Label("预览模块", systemImage: "eye")
        }
        Button {
            editingModule = module
        } label: {
            Label("编辑模块", systemImage: "pencil")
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
        if let exportURL = state.moduleExportURL(for: module) {
            ShareLink(item: exportURL,
                      preview: SharePreview(module.fileName)) {
                Label("导出 \(module.fileName)",
                      systemImage: "square.and.arrow.up")
            }
        }
        Button(role: .destructive) {
            deletingModule = module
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

    private func snapshotRow(_ snapshot: ProfileSnapshot) -> some View {
        HStack(spacing: OrbitTheme.rowSpacing) {
            OrbitIconBadge(systemImage: "clock.arrow.circlepath",
                           tint: .indigo)
            VStack(alignment: .leading, spacing: 2) {
                Text(snapshot.label)
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                Text(ProfileView.rowDateTimeFormatter
                    .string(from: snapshot.createdAt))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            OrbitCapsuleButton(title: "恢复") {
                restoringSnapshot = snapshot
            }
        }
        .frame(minHeight: OrbitButtonMetrics.iconHitSize)
        .swipeActions(edge: .trailing) {
            Button(role: .destructive) {
                state.deleteSnapshot(snapshot)
            } label: {
                Label("删除", systemImage: "trash")
            }
        }
    }

    // MARK: - 导入导出

    private var importExportSection: some View {
        Section {
            subheader("导入")
            Button {
                showSubscriptionImport = true
            } label: {
                entryLabel("订阅导入", subtitle: "链接拉取节点，可合并或覆盖当前配置",
                           systemImage: "arrow.down.circle", tint: .teal,
                           showsChevron: true)
            }
            .buttonStyle(.plain)
            NavigationLink {
                QRImportView()
            } label: {
                entryLabel("扫码导入", subtitle: "扫描二维码导入节点或订阅",
                           systemImage: "qrcode.viewfinder", tint: .purple)
            }
            Button {
                showURLImport = true
            } label: {
                entryLabel("链接拉取配置",
                           subtitle: ".conf / 订阅链接自动识别，托管保留来源",
                           systemImage: "link", tint: .indigo,
                           showsChevron: true)
            }
            .buttonStyle(.plain)
            Button {
                showModuleImport = true
            } label: {
                entryLabel("导入模块", subtitle: ".sgmodule，独立开关不改基础配置",
                           systemImage: "puzzlepiece.extension", tint: .purple,
                           showsChevron: true)
            }
            .buttonStyle(.plain)
            Button {
                showImporter = true
            } label: {
                entryLabel("本地导入配置", subtitle: ".conf 覆盖当前；.sgmodule 装模块；YAML/JSON 转换",
                           systemImage: "square.and.arrow.down", tint: .blue)
            }
            .buttonStyle(.plain)
            Button {
                if let text = UIPasteboard.general.string, !text.isEmpty {
                    // 剪贴板是节点分享链接/订阅链接而非整份
                    // 配置时，整份导入只会报一串行号错误；
                    // 直接指出该走哪个入口。
                    let trimmed = text.trimmingCharacters(
                        in: .whitespacesAndNewlines)
                    if !trimmed.contains("["),
                       trimmed.contains("://") {
                        importMessage = "剪贴板里是链接，不是整份配置："
                            + "订阅链接请用上方「订阅导入」，"
                            + "节点分享链接请用首页「+ > 导入节点」。"
                        return
                    }
                    importMessage = state.importProfileFile(
                        text: text, fileName: "剪贴板.conf",
                        mode: .replaceCurrent)
                } else {
                    importMessage = "剪贴板里没有文本。"
                }
            } label: {
                entryLabel("从剪贴板导入", subtitle: "覆盖当前配置",
                           systemImage: "doc.on.clipboard", tint: .orange)
            }
            .buttonStyle(.plain)

            subheader("导出")
            if let exportURL = state.activeProfileExportURL {
                ShareLink(item: exportURL,
                          preview: SharePreview(activeProfileFileName)) {
                    entryLabel("导出配置文件",
                               subtitle: "分享 \(activeProfileFileName)（段落文本）",
                               systemImage: "square.and.arrow.up",
                               tint: OrbitTheme.success)
                }
            }
            Button {
                UIPasteboard.general.string = state.profileText
                importMessage = "配置文本已复制到剪贴板。"
            } label: {
                entryLabel("复制配置到剪贴板", subtitle: "复制当前配置的段落文本",
                           systemImage: "doc.on.doc", tint: .gray)
            }
            .buttonStyle(.plain)
        } footer: {
            Text("标「覆盖当前配置」的导入只替换当前配置文本，配置库中其它配置不受影响；订阅导入可选合并到当前配置，或覆盖当前配置。")
        }
    }

    // MARK: - 远程资源

    private func resourcesSection(resources: [String],
                                  scripts: [ScriptRule]) -> some View {
        Section {
            if resources.isEmpty && scripts.isEmpty {
                emptyRow(systemImage: "tray", tint: .teal,
                         title: "暂无远程资源",
                         message: "配置里引用 RULE-SET / DOMAIN-SET、policy-path 或远程脚本后显示在这里。")
            }
            ForEach(Array(resources.prefix(
                OrbitListPaging.visibleCount(
                    limit: resourceRenderLimit,
                    total: resources.count))), id: \.self) { resource in
                Label(resource, systemImage: "link")
                    .font(.footnote)
                    .lineLimit(1)
                    .truncationMode(.middle)
                    .frame(minHeight: OrbitButtonMetrics.iconHitSize,
                           alignment: .leading)
            }
            if resourceRenderLimit < resources.count {
                OrbitShowMoreButton(
                    shown: min(resourceRenderLimit, resources.count),
                    total: resources.count) {
                    resourceRenderLimit = OrbitListPaging.expandedLimit(
                        current: resourceRenderLimit,
                        total: resources.count)
                }
            }
            if !scripts.isEmpty {
                subheader("远程脚本", count: scripts.count)
                // 脚本名理论上可重名，id 用下标不用 name。
                ForEach(Array(scripts.prefix(
                    OrbitListPaging.visibleCount(
                        limit: scriptRenderLimit,
                        total: scripts.count)).enumerated()),
                        id: \.offset) { _, script in
                    NavigationLink {
                        RemoteScriptDetailView(rule: script)
                    } label: {
                        entryLabel(
                            script.name,
                            subtitle: RemoteScripts.sourceLabel(
                                script.scriptPath ?? "")
                                + " · "
                                + RemoteScripts.intervalLabel(
                                    ScriptStore.updateInterval(
                                        for: script)),
                            systemImage: "curlybraces",
                            tint: .purple)
                    }
                }
                if scriptRenderLimit < scripts.count {
                    OrbitShowMoreButton(
                        shown: min(scriptRenderLimit, scripts.count),
                        total: scripts.count) {
                        scriptRenderLimit =
                            OrbitListPaging.expandedLimit(
                                current: scriptRenderLimit,
                                total: scripts.count)
                    }
                }
            }
            // 整行次操作：次按钮规范（高 44）。
            Button {
                Task { await state.refreshResources() }
            } label: {
                HStack(spacing: OrbitTheme.inlineSpacing) {
                    if state.isRefreshingResources {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "arrow.triangle.2.circlepath")
                    }
                    Text(state.isRefreshingResources
                         ? "刷新中…" : "刷新远程资源")
                }
            }
            .tint(.teal)
            .orbitSecondaryButton()
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
            .disabled(state.isRefreshingResources || (resources.isEmpty && scripts.isEmpty))
            if let at = state.lastResourceRefreshAt {
                LabeledContent("上次刷新", value: orbitTimeString(at))
                if state.resourceRefreshErrors.isEmpty {
                    Label("全部成功", systemImage: "checkmark.circle.fill")
                        .foregroundStyle(OrbitTheme.success)
                        .font(.subheadline)
                } else {
                    ForEach(Array(state.resourceRefreshErrors.prefix(20)),
                            id: \.self) { error in
                        Label(error, systemImage: "xmark.circle.fill")
                            .foregroundStyle(OrbitTheme.danger)
                            .font(.footnote)
                    }
                    if state.resourceRefreshErrors.count > 20 {
                        Text("其余 \(state.resourceRefreshErrors.count - 20) 条刷新错误未显示，见「工具 > 运行日志」。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
            }
        } footer: {
            Text("刷新 RULE-SET / DOMAIN-SET、policy-path 订阅与远程脚本缓存；点远程脚本行可单独更新或清除其缓存。清单只显示主机与文件名，不展示完整链接。")
        }
    }

    /// 远程资源清单备忘：清单要扫全部规则找远程引用，
    /// body 却会因刷新状态/快照等无关发布重算；
    /// 配置版本不变时直接复用（缓存盒写入不触发发布）。
    private final class ResourcesCache {
        var version = -1
        var value: [String] = []
    }

    @State private var resourcesCache = ResourcesCache()

    private var memoizedResources: [String] {
        if resourcesCache.version == state.profileVersion {
            return resourcesCache.value
        }
        let value = externalResources
        resourcesCache.version = state.profileVersion
        resourcesCache.value = value
        return value
    }

    /// 远程脚本（结构化行，点按进详情单独更新/清缓存；
    /// 不再混在纯文本清单里只列名）。
    private var remoteScripts: [ScriptRule] {
        RemoteScripts.entries(profile: state.profile)
    }

    /// 外部资源清单（只显示主机与文件名，不展示完整链接防泄漏；
    /// 远程脚本走 remoteScripts 结构化行，不在此重复）。
    private var externalResources: [String] {
        var items: [String] = []
        for url in RemoteResources.remoteResourceURLs(profile: state.profile) {
            items.append(Self.resourceLabel(url))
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

    // MARK: - 危险操作

    private var dangerSection: some View {
        Section {
            // 整行次操作：次按钮规范（高 44），危险色着色。
            Button(role: .destructive) {
                showRestoreConfirm = true
            } label: {
                Label("恢复示例配置", systemImage: "arrow.counterclockwise")
            }
            .tint(OrbitTheme.danger)
            .orbitSecondaryButton()
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
    }

    // MARK: - 行组件

    /// 区内子标题（配置库/内容编辑/导入导出的二级分组）。
    private func subheader(_ title: String, count: Int? = nil) -> some View {
        HStack(spacing: OrbitTheme.tightSpacing) {
            Text(title)
                .font(.caption.weight(.semibold))
                .foregroundStyle(.secondary)
            if let count {
                Text("\(count)")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule()
                        .fill(Color.secondary.opacity(0.14)))
            }
            Spacer()
        }
        .padding(.top, 6)
        .listRowInsets(EdgeInsets(top: 2, leading: 20,
                                  bottom: 2, trailing: 20))
        .listRowSeparator(.hidden)
        .accessibilityAddTraits(.isHeader)
    }

    /// 目录行标签：showsChevron=true 表示点按进一页
    /// （push 或全屏表单），行尾 chevron；直接动作行
    /// （文件/剪贴板导入、复制等）不传 chevron，靠无
    /// chevron 与进页行区分。NavigationLink 行由系统
    /// 自带 chevron，不传 showsChevron 免双 chevron。
    private func entryLabel(_ title: String, subtitle: String,
                            systemImage: String, tint: Color,
                            count: Int? = nil,
                            showsChevron: Bool = false) -> some View {
        HStack(spacing: OrbitTheme.inlineSpacing) {
            OrbitDirectoryRow(title: title, subtitle: subtitle,
                              systemImage: systemImage, tint: tint,
                              count: count)
            if showsChevron {
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(Color.secondary.opacity(0.5))
            }
        }
    }

    private func emptyRow(systemImage: String, tint: Color,
                          title: String, message: String) -> some View {
        HStack(spacing: OrbitTheme.rowSpacing) {
            OrbitIconBadge(systemImage: systemImage, tint: tint)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.secondary)
                Text(message)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer(minLength: 8)
        }
        .frame(minHeight: OrbitButtonMetrics.iconHitSize)
    }
}


/// 内容编辑：单一可搜索目录（原「目录行 + 段落搜索」
/// 两套入口逻辑合并）。全部入口在一份 catalog 里定义
/// 一次：分组/标题/副标题/图标/计数/搜索关键词（段落名）
/// 与目标页 switch 同处；页顶搜索按标题/段落名过滤同一
/// 目录，不再有第二套段落列表与跳转表。分级：常用 /
/// 段落 / 具名段落（WireGuard/Tailscale/Ruleset
/// 按段名动态列出 + 新建入口）/ 工具 / 段落
/// （Ponte/DHCP/DNS Server 等与未知段落均进结构化
/// 条目编辑增删改开关排序，原始文本只作兜底）。
struct ContentEditView: View {
    @EnvironmentObject var state: AppState
    let activeProfileName: String
    @State private var query = ""
    /// 当前配置已存在的段落名（小写）：后台扫描文本，
    /// body 不全文拆行。
    @State private var existingSections: Set<String> = []

    private struct Entry: Identifiable {
        let id: String
        let group: String
        let title: String
        let subtitle: String
        let systemImage: String
        let tint: Color
        var count: Int?
        /// 搜索关键词：段落英文名等（如 "Proxy Group"）。
        let keywords: String
    }

    private var catalog: [Entry] {
        let profile = state.profile
        // 具名段落动态入口：已解析段落（保大小写）与文本中
        // 存在但为空的段头（existingSections，小写）合并，
        // 空段/未被引用段也不丢入口。
        var named: [Entry] = []
        var namedSeen = Set<String>()
        func namedEntry(_ section: String, _ icon: String,
                        _ tint: Color, count: Int?) {
            guard namedSeen.insert(section.lowercased()).inserted
            else { return }
            named.append(Entry(
                id: "named:" + section, group: "具名段落",
                title: section, subtitle: "[\(section)]",
                systemImage: icon, tint: tint, count: count,
                keywords: section))
        }
        for section in profile.wireguardSections {
            namedEntry("WireGuard \(section.name)",
                       "lock.shield", .teal, count: nil)
        }
        for section in profile.tailscaleSections {
            namedEntry("Tailscale \(section.name)",
                       "point.3.connected.trianglepath.dotted",
                       .indigo, count: nil)
        }
        for name in profile.rulesetSections.keys.sorted() {
            namedEntry("Ruleset \(name)",
                       "list.bullet.rectangle", .blue,
                       count: profile.rulesetSections[name]?.count)
        }
        for lower in existingSections.sorted() {
            if lower.hasPrefix("wireguard ") {
                namedEntry("WireGuard " + String(lower.dropFirst(10)),
                           "lock.shield", .teal, count: nil)
            } else if lower.hasPrefix("tailscale ") {
                namedEntry("Tailscale " + String(lower.dropFirst(10)),
                           "point.3.connected.trianglepath.dotted",
                           .indigo, count: nil)
            } else if lower.hasPrefix("ruleset ") {
                namedEntry("Ruleset " + String(lower.dropFirst(8)),
                           "list.bullet.rectangle", .blue,
                           count: nil)
            } else if lower.hasPrefix("jq library ") {
                namedEntry("JQ Library " + String(lower.dropFirst(11)),
                           "curlybraces.square", .indigo,
                           count: nil)
            }
        }
        named.append(Entry(
            id: "named-new", group: "具名段落",
            title: "新建具名段落",
            subtitle: "WireGuard / Tailscale / Ruleset / JQ Library 段",
            systemImage: "plus.rectangle.on.rectangle",
            tint: .teal, keywords: "WireGuard Tailscale Ruleset JQ Library 新建段落"))
        // 未知段落动态入口（DNS Server/DNS Rule 已有固定
        // 入口）：导入的未知段原样保留，也要有增删改入口，
        // 不能只能去原始文本里找。
        let knownSections: Set<String> = [
            "general", "proxy", "proxy group", "rule", "mitm",
            "url rewrite", "header rewrite", "body rewrite",
            "script", "host", "map local", "panel", "ip rewrite",
            "keystore", "ssid setting", "mtproto", "ponte",
            "port forwarding", "testing", "dhcp", "snell server",
            "dns server", "dns rule",
        ]
        var unknown: [Entry] = []
        var unknownSeen = Set<String>()
        func unknownEntry(_ name: String, count: Int?) {
            let lower = name.lowercased()
            guard !knownSections.contains(lower),
                  !lower.hasPrefix("wireguard "),
                  !lower.hasPrefix("tailscale "),
                  !lower.hasPrefix("ruleset "),
                  !lower.hasPrefix("jq library "),
                  unknownSeen.insert(lower).inserted else { return }
            unknown.append(Entry(
                id: "unknown:" + name, group: "段落",
                title: name, subtitle: "[\(name)] · 未知段落",
                systemImage: "questionmark.folder", tint: .gray,
                count: count, keywords: name))
        }
        for name in profile.unknownSections.keys.sorted() {
            unknownEntry(name,
                         count: profile.unknownSections[name]?.count)
        }
        for lower in existingSections.sorted() {
            unknownEntry(lower, count: nil)
        }
        func moreEntry(_ id: String, _ name: String, _ icon: String,
                       _ tint: Color, count: Int?) -> Entry {
            Entry(id: id, group: "段落", title: name,
                  subtitle: "[\(name)]",
                  systemImage: icon, tint: tint, count: count,
                  keywords: name)
        }
        return [
            Entry(id: "proxy", group: "常用", title: "节点与策略组",
                  subtitle: "\(profile.proxies.count) 节点 · \(profile.groups.count) 策略组",
                  systemImage: "square.stack.3d.up.fill",
                  tint: OrbitTheme.accent,
                  keywords: "Proxy Proxy Group 节点 策略组"),
            Entry(id: "rule", group: "常用", title: "规则",
                  subtitle: "[Rule]",
                  systemImage: "list.bullet.rectangle",
                  tint: .blue, count: profile.rules.count,
                  keywords: "Rule"),
            Entry(id: "script", group: "常用", title: "脚本",
                  subtitle: "[Script]",
                  systemImage: "curlybraces", tint: .purple,
                  count: profile.scripts.count,
                  keywords: "Script"),
            Entry(id: "rewrite", group: "常用", title: "重写",
                  subtitle: "URL / Header / Body 改写",
                  systemImage: "arrow.triangle.2.circlepath",
                  tint: .teal,
                  count: profile.urlRewrites.count
                      + profile.headerRewrites.count
                      + profile.bodyRewrites.count,
                  keywords: "URL Rewrite Header Rewrite Body Rewrite"),
            Entry(id: "host", group: "常用", title: "域名映射",
                  subtitle: "[Host]", systemImage: "network",
                  tint: .cyan, count: profile.hosts.count,
                  keywords: "Host DNS 映射"),
            Entry(id: "maplocal", group: "常用",
                  title: "本地响应", subtitle: "[Map Local]",
                  systemImage: "doc.badge.gearshape",
                  tint: .orange, count: profile.mapLocals.count,
                  keywords: "Map Local"),
            Entry(id: "panel", group: "常用", title: "信息面板",
                  subtitle: "[Panel]",
                  systemImage: "rectangle.on.rectangle",
                  tint: .pink, count: profile.panels.count,
                  keywords: "Panel"),
            Entry(id: "general", group: "常用",
                  title: "通用参数", subtitle: "[General]",
                  systemImage: "slider.horizontal.3",
                  tint: .gray, count: profile.general.count,
                  keywords: "General DNS fake-ip"),
            Entry(id: "mitm", group: "常用", title: "MITM",
                  subtitle: "\(profile.mitm.hostnames.count) 个域名",
                  systemImage: "lock.shield", tint: .purple,
                  keywords: "MITM 证书 解密"),
            Entry(id: "text", group: "常用", title: "编辑配置",
                  subtitle: "段落文本直接编辑 · 实时校验 · 保存热重载",
                  systemImage: "square.and.pencil",
                  tint: OrbitTheme.accent,
                  keywords: "文本 原文 配置文件"),
            Entry(id: "iprewrite", group: "段落",
                  title: "IP 改写", subtitle: "[IP Rewrite]",
                  systemImage: "arrow.left.arrow.right",
                  tint: .cyan, count: profile.ipRewrites.count,
                  keywords: "IP Rewrite"),
            Entry(id: "keystore", group: "段落",
                  title: "密钥库", subtitle: "[Keystore]",
                  systemImage: "key.fill", tint: .orange,
                  count: profile.keystore.count,
                  keywords: "Keystore 证书 密钥"),
            Entry(id: "mtproto", group: "段落",
                  title: "MTProto",
                  subtitle: "[MTProto] · 本地 Telegram 代理服务端",
                  systemImage: "paperplane.fill", tint: .indigo,
                  count: profile.serverSections["mtproto"]?
                      .count ?? 0,
                  keywords: "MTProto Telegram"),
        ] + named + [
            Entry(id: "override", group: "工具",
                  title: "覆盖层",
                  subtitle: "自定义规则/节点/策略组，订阅更新不丢失",
                  systemImage: "square.stack.3d.up",
                  tint: .purple, keywords: "Override 覆盖"),
            Entry(id: "quality", group: "工具",
                  title: "节点质量",
                  subtitle: "延迟与请求失败率",
                  systemImage: "gauge.with.dots.needle.50percent",
                  tint: .teal, keywords: "质量 延迟 失败率"),
            moreEntry("dnsserver", "DNS Server", "server.rack",
                      .teal,
                      count: profile.unknownSections["DNS Server"]?
                          .count ?? 0),
            moreEntry("dnsrule", "DNS Rule",
                      "list.bullet.rectangle", .teal,
                      count: profile.unknownSections["DNS Rule"]?
                          .count ?? 0),
            moreEntry("portforwarding", "Port Forwarding",
                      "arrow.left.arrow.right.square", .gray,
                      count: profile.portForwardings.count),
            moreEntry("testing", "Testing", "testtube.2", .gray,
                      count: profile.testing.count),
            moreEntry("ponte", "Ponte",
                      "antenna.radiowaves.left.and.right", .gray,
                      count: profile.serverSections["ponte"]?
                          .count ?? 0),
            moreEntry("dhcp", "DHCP",
                      "network.badge.shield.half.filled", .gray,
                      count: profile.serverSections["dhcp"]?
                          .count ?? 0),
            moreEntry("snellserver", "Snell Server",
                      "server.rack", .gray,
                      count: profile.serverSections["snell server"]?
                          .count ?? 0),
        ] + unknown
    }

    private var filtered: [Entry] {
        let q = query.trimmingCharacters(in: .whitespaces)
        guard !q.isEmpty else { return catalog }
        return catalog.filter {
            $0.title.localizedCaseInsensitiveContains(q)
                || $0.subtitle.localizedCaseInsensitiveContains(q)
                || $0.keywords.localizedCaseInsensitiveContains(q)
        }
    }

    var body: some View {
        let entries = filtered
        let groups = ["常用", "段落", "具名段落", "工具"]
            .filter { group in
                entries.contains { $0.group == group }
            }
        return List {
            if entries.isEmpty {
                EmptyStateView(
                    systemImage: "magnifyingglass",
                    title: "没有匹配的入口",
                    message: "换个标题或段落名（如 Rule、MTProto），或清除搜索查看全部目录。",
                    tint: .gray,
                    actionTitle: "清除搜索") { query = "" }
            }
            ForEach(groups, id: \.self) { group in
                Section {
                    ForEach(entries.filter {
                        $0.group == group
                    }) { entry in
                        NavigationLink {
                            destination(for: entry)
                        } label: {
                            entryRow(entry)
                        }
                    }
                } header: {
                    OrbitSectionHeader(
                        title: group,
                        systemImage: group == "常用"
                            ? "square.grid.3x3.fill"
                            : "text.magnifyingglass",
                        tint: .purple)
                } footer: {
                    if group == groups.last {
                        Text("编辑当前配置「\(activeProfileName)」，保存后热重载；「节点与策略组」编辑节点与策略组，其余入口编辑对应段落。SSID 策略在「设置 > 网络场景 > SSID 策略」，MITM CA 证书在「设置 > 证书与自动化 > MITM CA 证书」安装与信任。")
                    }
                }
            }
        }
        .orbitListStyle(accent: .blue)
        .navigationTitle("内容编辑")
        .navigationBarTitleDisplayMode(.inline)
        .searchable(text: $query,
                    prompt: "搜索入口或段落名")
        .scrollDismissesKeyboard(.immediately)
        .onAppear { loadExistingSections() }
        .onChange(of: state.profileText) { _ in
            loadExistingSections()
        }
    }

    private func loadExistingSections() {
        let text = state.profileText
        Task {
            let names = await Task.detached(priority: .utility) {
                Set(LocalAPIExtra.sections(of: text)
                    .map { $0.name.lowercased() })
            }.value
            if names != existingSections {
                existingSections = names
            }
        }
    }

    private func entryRow(_ entry: Entry) -> some View {
        OrbitDirectoryRow(title: entry.title,
                          subtitle: entry.subtitle,
                          systemImage: entry.systemImage,
                          tint: entry.tint, count: entry.count)
    }

    /// 目录唯一跳转表：入口 id -> 目标页（与上方 catalog
    /// 同文件同处维护，不再有第二套段落跳转逻辑）。
    @ViewBuilder
    private func destination(for entry: Entry) -> some View {
        switch entry.id {
        case "proxy":
            ProxyListView(embedded: true, title: "节点与策略组")
        case "rule":
            RuleListView()
        case "script":
            ScriptEditorListView()
        case "rewrite":
            RewriteEditorListView()
        case "host":
            HostEditorListView()
        case "maplocal":
            MapLocalEditorListView()
        case "panel":
            PanelEditorListView()
        case "general":
            GeneralSettingsEditorView()
        case "mitm":
            MITMEditorView()
        case "iprewrite":
            SectionEntriesView(
                title: "IP 改写", section: "IP Rewrite",
                systemImage: "arrow.left.arrow.right", tint: .cyan,
                example: "203.0.113.0/24 = reject",
                footer: "手册语义：CIDR/IP = reject 或 drop，在 TUN 入口首命中拒绝/丢弃；reflect 已移除（接受但无效果）。")
        case "keystore":
            SectionEntriesView(
                title: "密钥库", section: "Keystore",
                systemImage: "key.fill", tint: .orange,
                example: "my-cert = type=p12, base64=<PKCS#12 base64>, password=<口令>",
                footer: "证书/密钥条目；列表已遮罩显示，点按条目编辑原文；敏感值请勿提交公开仓库。",
                allowToggle: false, allowReorder: false,
                maskValues: true)
        case "mtproto":
            // 整段字段表单直达（内容编辑 -> MTProto 两层），
            // 不再先钻键值条目列表；secret 密文输入。
            MTProtoSettingsView()
        case "named-new":
            NamedSectionCreateView()
        case "dnsserver":
            SectionEntriesView(
                title: "DNS Server", section: "DNS Server",
                systemImage: "server.rack", tint: .teal,
                example: "ali = https://dns.alidns.com/dns-query",
                footer: "命名 DNS 服务器：name = 地址或加密 DNS URL，可带 domain-resolver=<名>、skip-cert-verification=true；system/local 为系统解析器。供 [DNS Rule] 与 [General] dns-final 引用；DNS 改动将热下发到运行中的隧道。")
        case "dnsrule":
            SectionEntriesView(
                title: "DNS Rule", section: "DNS Rule",
                systemImage: "list.bullet.rectangle", tint: .teal,
                example: "DOMAIN-SUFFIX,example.com,ali",
                footer: "有序 DNS 规则：条件,动作[,选项]。条件含 DOMAIN/DOMAIN-SUFFIX/DOMAIN-KEYWORD/DOMAIN-REGEX/QUERY-TYPE/RULE-SET/DOMAIN-SET/逻辑/FINAL；动作可为 [DNS Server] 名、ROUTE、REJECT、PREDEFINED、EVALUATE 等。顺序即匹配顺序，可开关与排序；DNS 改动将热下发到运行中的隧道。")
        case "portforwarding":
            SectionEntriesView(
                title: "Port Forwarding", section: "Port Forwarding",
                systemImage: "arrow.left.arrow.right.square",
                tint: .gray,
                example: "web = 127.0.0.1:8080, 192.168.1.10:80",
                footer: "格式：name = listen:port, target:port[, policy=<策略>]，或 listen:port = target:port。iOS 扩展监听局域网受限，条目保留并校验、保存后热重载尝试监听。")
        case "testing":
            SectionEntriesView(
                title: "Testing", section: "Testing",
                systemImage: "testtube.2", tint: .gray,
                example: "download-url = https://example.com/speedtest.bin",
                footer: "吞吐测试参数（download-url 等键值）。保存后热重载。",
                allowToggle: false, allowReorder: false)
        case "ponte":
            SectionEntriesView(
                title: "Ponte", section: "Ponte",
                systemImage: "antenna.radiowaves.left.and.right",
                tint: .gray,
                example: "tailscale = HomeTailnet\ndevice-homemac = homemac",
                footer: "Ponte 经 Tailscale 实现：对端加入同一 tailnet 并通告子网路由/exit node；规则用 DEVICE:<设备名> 经该设备转发，<设备名>.sgponte 直接寻址设备。tailscale= 指定承载节点（只有一个 tailscale 节点时可省略），device-<别名>=<peer 名> 做别名映射。",
                allowToggle: false, allowReorder: false)
        case "dhcp":
            SectionEntriesView(
                title: "DHCP", section: "DHCP",
                systemImage: "network.badge.shield.half.filled",
                tint: .gray,
                example: "enable = true",
                footer: "DHCP 为 Mac 网关模式功能，iOS 扩展无法提供 DHCP 服务：条目保留原文不生效（校验报告会提示），可在此增删改。",
                allowToggle: false, allowReorder: false)
        case "snellserver":
            SectionEntriesView(
                title: "Snell Server", section: "Snell Server",
                systemImage: "server.rack", tint: .gray,
                example: "port = 8443\npsk = <预共享密钥>",
                footer: "Snell 内置服务端在 iOS 未运行（扩展监听局域网受限）：条目保留原文，列表已遮罩 psk 等敏感值，可在此增删改。",
                allowToggle: false, allowReorder: false,
                maskValues: true)
        case "override":
            OverrideLayerView()
        case "quality":
            ProxyQualityView()
        default:
            if entry.id.hasPrefix("named:") {
                NamedSectionEntriesView(
                    section: String(entry.id.dropFirst(6)))
            } else if entry.id.hasPrefix("unknown:") {
                let name = String(entry.id.dropFirst(8))
                SectionEntriesView(
                    title: name, section: name,
                    systemImage: "questionmark.folder",
                    tint: .gray,
                    example: "key = value",
                    footer: "未知段落原样保留不生效（手册口径）；在此增删改、开关与排序，保存时校验整份配置。")
            } else {
                // 编辑配置（原始文本兜底）。
                ProfileEditView()
            }
        }
    }
}

/// 全部版本快照（配置库只显示最近 3 个，此页可恢复/删除
/// 任意一个；恢复前会自动再留一份快照）。
struct SnapshotListView: View {
    @EnvironmentObject var state: AppState
    @State private var restoring: ProfileSnapshot?
    @State private var restoreNote: String?

    var body: some View {
        List {
            if state.snapshots.isEmpty {
                EmptyStateView(systemImage: "clock.arrow.circlepath",
                               title: "暂无快照",
                               message: "编辑保存前自动留存，每份配置最多 30 个。",
                               tint: .indigo)
            }
            ForEach(state.snapshots) { snapshot in
                HStack(spacing: OrbitTheme.rowSpacing) {
                    OrbitIconBadge(systemImage: "clock.arrow.circlepath",
                                   tint: .indigo)
                    VStack(alignment: .leading, spacing: 2) {
                        Text(snapshot.label)
                            .font(.subheadline.weight(.medium))
                            .lineLimit(1)
                        Text(ProfileView.rowDateTimeFormatter
                            .string(from: snapshot.createdAt))
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                    OrbitCapsuleButton(title: "恢复") {
                        restoring = snapshot
                    }
                }
                .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                .swipeActions(edge: .trailing) {
                    Button(role: .destructive) {
                        state.deleteSnapshot(snapshot)
                    } label: {
                        Label("删除", systemImage: "trash")
                    }
                }
            }
        }
        .orbitListStyle(accent: .indigo)
        .navigationTitle("版本快照")
        // 启动后快照后台载入；极快进到此页时同步补齐，
        // 不把「还没载入」误报成「暂无快照」。
        .onAppear { state.ensureSnapshotsLoaded() }
            .onDisappear { state.releaseSnapshotCache() }
        .confirmationDialog("恢复到该快照？",
                            isPresented: Binding(
                                get: { restoring != nil },
                                set: { if !$0 { restoring = nil } }),
                            titleVisibility: .visible) {
            Button("恢复快照", role: .destructive) {
                if let restoring {
                    restoreNote = state.restoreSnapshot(restoring)
                }
                restoring = nil
            }
            Button("取消", role: .cancel) { restoring = nil }
        } message: {
            Text("当前配置将被快照内容覆盖；恢复前会自动留一份新快照，可再恢复回来。将热下发到运行中的隧道。")
        }
        .alert("提示", isPresented: Binding(
            get: { restoreNote != nil },
            set: { if !$0 { restoreNote = nil } })) {
            Button("好", role: .cancel) { restoreNote = nil }
        } message: {
            Text(restoreNote ?? "")
        }
    }
}

/// 编辑配置（段落文本编辑器）：等宽字体、实时校验预览、未保存标记、保存/还原/导入。
struct ProfileEditView: View {
    /// 从校验报告点入时定位到的出错行（1 基）。
    var initialLine: Int? = nil
    /// 自绘返回钮文案 = 实际父级（内容编辑 / 校验报告）。
    var backTitle = "内容编辑"
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var draft = ""
    @State private var showImporter = false
    @State private var showSaveWithErrors = false
    @State private var showDiscardConfirm = false
    @State private var showExitConfirm = false
    @State private var scrollToLine: Int?
    @State private var saveBlockedMessage: String?
    /// 草稿是否已载入：不能用 draft.isEmpty 判断——
    /// 用户清空编辑器后文件选择器等 sheet 关闭触发
    /// onAppear，会把草稿重置回保存文本。
    @State private var draftLoaded = false

    private var isDirty: Bool { draft != state.profileText }
    /// 校验结果缓存：打字时防抖 250ms 后解析一次。
    /// 旧实现 draftResult 是计算属性，body 内被求值多次，
    /// 每次按键全量解析整份配置数遍，编辑大配置必卡。
    @State private var draftIssues: [ProfileIssue] = []
    /// 校验问题列表分页上限（坏配置可达数千条）。
    @State private var draftIssueRenderLimit = OrbitListPaging.nodePageSize
    @State private var draftErrorCount = 0
    @State private var draftLineCount = 1

    /// 全文校验（解析 + 导入闸口各扫一遍整份文本）：
    /// 纯函数，可后台跑。错误计数含导入闸口
    /// （ImportValidator）：保存确认与拦截判定同一
    /// 口径，不出现界面说校验通过、保存却被拦。
    private static func validate(
        text: String
    ) -> (issues: [ProfileIssue], errorCount: Int,
          lineCount: Int) {
        let result = SurgeParser.parse(text)
        let gateErrors = ImportGate.check(text: text)
            .errors.count
        return (result.issues,
                max(result.issues.lazy
                    .filter { $0.level == .error }.count,
                    gateErrors),
                1 + text.utf8.lazy.filter { $0 == 10 }.count)
    }

    private func applyValidation(
        _ result: (issues: [ProfileIssue], errorCount: Int,
                   lineCount: Int)) {
        draftIssues = result.issues
        draftErrorCount = result.errorCount
        draftLineCount = result.lineCount
    }

    /// 同步校验：只给保存判定用（防抖/后台结果可能
    /// 滞后最后几次按键，不拿旧结果放行/拦截）。
    private func revalidate() {
        applyValidation(Self.validate(text: draft))
    }

    /// 后台校验：进页与打字防抖走这条，大配置的双遍
    /// 全文扫描不再卡主线程（进页动画/停手瞬间）。
    /// 回来时草稿已变则丢弃，等新一轮防抖结果。
    private func revalidateInBackground() async {
        let text = draft
        let result = await Task.detached(priority: .utility) {
            Self.validate(text: text)
        }.value
        guard !Task.isCancelled, draft == text else { return }
        applyValidation(result)
    }

    var body: some View {
        VStack(spacing: 0) {
            HStack(spacing: OrbitTheme.sectionSpacing) {
                Label("\(draftLineCount) 行",
                      systemImage: "text.alignleft")
                if draftErrorCount > 0 {
                    Label("\(draftErrorCount) 个错误", systemImage: "xmark.circle.fill")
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
            // 平涂底：材质/玻璃只在 LiquidGlass.swift 功能层。
            .background(Color(uiColor: .secondarySystemGroupedBackground))

            Divider()

            CodeEditorView(text: $draft, scrollToLine: $scrollToLine)
                .background(Color(uiColor: .systemBackground))

            if !draftIssues.isEmpty {
                Divider()
                List {
                    ForEach(Array(draftIssues.prefix(
                        draftIssueRenderLimit).enumerated()),
                            id: \.offset) { _, issue in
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
                            .frame(minHeight: OrbitButtonMetrics.iconHitSize,
                                   alignment: .leading)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                    }
                    if draftIssueRenderLimit < draftIssues.count {
                        OrbitShowMoreButton(
                            shown: min(draftIssueRenderLimit,
                                       draftIssues.count),
                            total: draftIssues.count) {
                            draftIssueRenderLimit =
                                OrbitListPaging.expandedLimit(
                                    current: draftIssueRenderLimit,
                                    total: draftIssues.count,
                                    pageSize: OrbitListPaging.nodePageSize)
                        }
                    }
                }
                .listStyle(.plain)
                .scrollContentBackground(.hidden)
                .background(Color(uiColor: .secondarySystemGroupedBackground))
                .frame(maxHeight: 150)
            }
        }
        .navigationTitle(state.profiles.first {
            $0.id == state.activeProfileID
        }?.fileName ?? "编辑配置")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    if isDirty { showExitConfirm = true } else { dismiss() }
                } label: {
                    HStack(spacing: 2) {
                        Image(systemName: "chevron.left")
                            .font(.body.weight(.semibold))
                        Text(backTitle)
                    }
                }
                .accessibilityLabel("返回\(backTitle)")
            }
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
                    // 保存判定同步解析一次（防抖缓存可能滞后
                    // 最后几次按键），不拿旧结果放行/拦截。
                    revalidate()
                    if draftErrorCount > 0 {
                        showSaveWithErrors = true
                    } else {
                        save()
                    }
                }
                .bold()
                .disabled(!isDirty)
            }
        }
        .onAppear {
            if !draftLoaded {
                draftLoaded = true
                draft = state.profileText
            }
            Task { await revalidateInBackground() }
            if let initialLine { scrollToLine = initialLine }
        }
        .task(id: draft) {
            // 打字防抖校验：停手 250ms 后后台解析一次。
            try? await Task.sleep(nanoseconds: 250_000_000)
            if !Task.isCancelled {
                await revalidateInBackground()
            }
        }
        .fileImporter(isPresented: $showImporter,
                      allowedContentTypes: ProfileView.importTypes) { result in
            switch result {
            case .success(let url):
                Task {
                    let text = await Task.detached(priority: .utility) {
                        () -> String? in
                        let scoped = url
                            .startAccessingSecurityScopedResource()
                        defer {
                            if scoped {
                                url.stopAccessingSecurityScopedResource()
                            }
                        }
                        return try? String(contentsOf: url,
                                           encoding: .utf8)
                    }.value
                    if let text {
                        if ProfileFileFormat.isModuleFile(
                            url.lastPathComponent) {
                            saveBlockedMessage = "这是 .sgmodule 模块文件，"
                                + "请用「配置 > 导入导出 > 导入模块」安装，"
                                + "不要载入配置编辑器。"
                        } else if let native = AppState.nativeProfileText(
                            fromImportedText: text,
                            fileName: url.lastPathComponent) {
                            draft = native.text
                            if let note = native.note {
                                saveBlockedMessage = note
                            }
                        } else {
                            saveBlockedMessage = "这个文件不是可转换的 "
                                + "Clash YAML / sing-box JSON，编辑器内容未改动。"
                        }
                    } else {
                        saveBlockedMessage = "文件载入失败："
                            + "无法以 UTF-8 读取该文件，"
                            + "编辑器内容未改动。"
                    }
                }
            case .failure(let error):
                saveBlockedMessage = "文件载入失败："
                    + error.localizedDescription
            }
        }
        .confirmationDialog("配置仍有 \(draftErrorCount) 个错误，仍要保存？",
                            isPresented: $showSaveWithErrors, titleVisibility: .visible) {
            Button("仍要保存", role: .destructive) {
                save(allowErrors: true)
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("保存后隧道将按这份配置运行，出错的行会被跳过。")
        }
        .confirmationDialog("放弃未保存的修改？", isPresented: $showDiscardConfirm,
                            titleVisibility: .visible) {
            Button("放弃修改", role: .destructive) { draft = state.profileText }
            Button("取消", role: .cancel) {}
        }
        .confirmationDialog("有未保存的修改，放弃并返回？",
                            isPresented: $showExitConfirm,
                            titleVisibility: .visible) {
            Button("放弃修改", role: .destructive) { dismiss() }
            Button("继续编辑", role: .cancel) {}
        }
        .alert("提示", isPresented: Binding(
            get: { saveBlockedMessage != nil },
            set: { if !$0 { saveBlockedMessage = nil } })) {
            Button("好", role: .cancel) {
                saveBlockedMessage = nil
            }
        } message: {
            Text(saveBlockedMessage ?? "")
        }
    }

    private func save(allowErrors: Bool = false) {
        let result = state.replaceProfileText(
            draft, snapshotLabel: "编辑配置前",
            allowErrors: allowErrors)
        guard result.applied else {
            // 被导入闸口拦下：留在编辑页报行号，
            // 不假装保存成功退出。
            saveBlockedMessage = result.message
                ?? "保存被校验拦下，配置未改动。"
            return
        }
        state.log("配置已保存（\(draftErrorCount) 个错误）")
        dismiss()
    }
}

/// 订阅链接一键导入：粘贴链接 -> 拉取 -> 解析节点 ->
/// 覆盖当前配置或合并进当前配置（不往配置库新增
/// 配置）。链接不进日志。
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
                    Text("支持 ss/trojan/vless 等 URI 列表、base64 订阅、"
                         + "Surge 节点行与 Clash YAML proxies。"
                         + "链接只保存在你自己的配置中。")
                }
                Section {
                    Toggle("合并到当前配置", isOn: $merge)
                } footer: {
                    Text(merge
                         ? "节点与新策略组插入当前配置，现有规则不改动；导入前自动留版本快照，可在「配置 > 配置库 > 版本快照」恢复。"
                         : "用订阅节点生成配置并覆盖当前配置（节点组 Subscription / Auto，FINAL 走 Subscription）；覆盖前自动留版本快照，可在「配置 > 配置库 > 版本快照」恢复。")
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
                        // 覆盖前留快照在 importSubscription
                        // 内统一做（分享/扫码/深链入口同
                        // 样覆盖），此处不再先留：拉取或
                        // 校验失败时不会留垃圾快照。
                        Task {
                            let message = await state
                                .importSubscription(
                                    urlString: urlText, merge: merge)
                            resultMessage = Self
                                .subscriptionResultCopy(message)
                        }
                    } label: {
                        HStack(spacing: OrbitTheme.inlineSpacing) {
                            if state.isImportingSubscription {
                                ProgressView().controlSize(.small)
                            } else {
                                Image(systemName: "square.and.arrow.down.on.square")
                            }
                            Text(state.isImportingSubscription
                                 ? "导入中…" : "拉取并导入")
                        }
                    }
                    .orbitPrimaryButton()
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

    /// 成功收尾文案校正：非合并导入实际是把生成的
    /// 配置文本写回当前配置（覆盖），配置库不新增
    /// 一份；AppState 返回的「已生成新配置」会让
    /// 用户以为旧配置还在库里，收尾改明说覆盖
    /// 当前配置。合并成功与失败文案原样保留。
    private static func subscriptionResultCopy(
        _ message: String) -> String {
        let generatedPrefix = "已生成新配置"
        guard message.hasPrefix(generatedPrefix) else {
            return message
        }
        return "已覆盖当前配置"
            + message.dropFirst(generatedPrefix.count)
            + "配置库未新增配置。"
    }
}

/// 模块预览：列出模块内全部重写，点按任意一条查看
/// 全部匹配条件与操作参数（参数占位已按当前参数值
/// 替换）。导入页内嵌预览区与已安装模块预览页共用。
struct ModuleRewritePreviewSection: View {
    let moduleText: String
    let arguments: [String: String]
    @State private var preview: (
        previews: [ModuleRewritePreview], issues: [String]
    ) = ([], [])
    @State private var previewLoaded = false

    var body: some View {
        Section {
            if !previewLoaded {
                HStack(spacing: OrbitTheme.inlineSpacing) {
                    ProgressView().controlSize(.small)
                    Text("解析模块预览…")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } else if preview.previews.isEmpty
                        && preview.issues.isEmpty {
                Label("该模块没有 URL/Header/Body 重写",
                      systemImage: "arrow.triangle.2.circlepath")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            ForEach(preview.previews) { item in
                // push 进详情（宿主均为 NavigationStack：
                // 模块预览页 / 导入模块页），不用半屏 sheet。
                NavigationLink {
                    ModuleRewriteDetailView(preview: item)
                } label: {
                    HStack(spacing: OrbitTheme.rowSpacing) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(item.title)
                                .font(.subheadline.weight(.medium))
                                .foregroundStyle(.primary)
                                .lineLimit(1)
                            Text(item.subtitle)
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                                .truncationMode(.middle)
                        }
                        Spacer(minLength: 8)
                    }
                    .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                    .contentShape(Rectangle())
                }
                .accessibilityLabel(
                    "查看重写详情：\(item.title)，\(item.subtitle)")
            }
            ForEach(Array(preview.issues.enumerated()),
                    id: \.offset) { pair in
                Label(pair.element,
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote)
                    .foregroundStyle(OrbitTheme.warning)
            }
        } header: {
            OrbitSectionHeader(
                title: "模块预览 · 重写",
                systemImage: "arrow.triangle.2.circlepath",
                count: preview.previews.isEmpty
                    ? nil : preview.previews.count,
                tint: .purple)
        } footer: {
            Text("点按任意重写查看全部匹配条件与操作参数。")
        }
        // 防抖解析：导入页逐字输入时不每键重解析整段
        // 模块文本（大模块会卡输入），停顿 300ms 再算。
        .task(id: previewTaskID) {
            do {
                try await Task.sleep(nanoseconds: 300_000_000)
            } catch {
                return
            }
            preview = ModuleImporter.rewritePreview(
                moduleText, arguments: arguments)
            previewLoaded = true
        }
    }

    private var previewTaskID: String {
        let args = arguments.keys.sorted()
            .map { "\($0)=\(arguments[$0] ?? "")" }
            .joined(separator: "&")
        return "\(moduleText.count)-\(moduleText.hashValue)-\(args)"
    }
}

/// 已安装模块预览页（配置库左滑/长按「预览模块」）。
struct ModulePreviewView: View {
    @Environment(\.dismiss) private var dismiss
    let module: InstalledModule

    var body: some View {
        NavigationStack {
            List {
                Section {
                    LabeledContent("模块", value: module.name)
                    LabeledContent(
                        "状态",
                        value: module.enabled ? "已启用" : "已关闭")
                    if let url = module.url {
                        LabeledContent("来源", value: url)
                    }
                }
                ModuleRewritePreviewSection(
                    moduleText: module.text,
                    arguments: module.arguments)
            }
            .orbitListStyle(accent: .purple)
            .navigationTitle("模块预览")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}

/// 单条重写详情：匹配条件与操作参数逐项完整展示
/// （长正则/模板可换行、可选中复制，不截断）。
struct ModuleRewriteDetailView: View {
    let preview: ModuleRewritePreview

    var body: some View {
        // push 二级页：系统返回，不自带 NavigationStack/完成钮。
        List {
            Section {
                LabeledContent("段落", value: "[\(preview.section)]")
            }
            fieldSection("匹配条件", fields: preview.matchFields)
            fieldSection("操作参数",
                         fields: preview.operationFields)
            Section {
                Text(preview.raw)
                    .font(.footnote.monospaced())
                    .textSelection(.enabled)
            } header: {
                OrbitSectionHeader(
                    title: "原文行",
                    systemImage: "text.alignleft", tint: .purple)
            }
        }
        .orbitListStyle(accent: .purple)
        .navigationTitle(preview.title)
        .navigationBarTitleDisplayMode(.inline)
    }

    private func fieldSection(
        _ title: String,
        fields: [ModuleRewritePreview.Field]
    ) -> some View {
        Section {
            ForEach(fields) { field in
                VStack(alignment: .leading, spacing: 3) {
                    Text(field.label)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if let value = field.value {
                        Text(value.isEmpty ? "（空字符串）" : value)
                            .font(.subheadline.monospaced())
                            .textSelection(.enabled)
                    } else {
                        Text("未设置")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .accessibilityElement(children: .combine)
            }
        } header: {
            OrbitSectionHeader(
                title: title,
                systemImage: title == "匹配条件"
                    ? "scope" : "slider.horizontal.3",
                tint: .purple)
        }
    }
}

/// .sgmodule 模块导入：粘贴内容、拉取链接或选本地文件，参数可填。
/// 安装后单独保存（不写入基础配置），在「配置 > 配置库」独立开关/更新/删除；
/// 经链接拉取时保留来源 URL 以便订阅更新。
struct ModuleImportView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var moduleText = ""
    @State private var urlText = ""
    @State private var argumentValues: [String: String] = [:]
    @State private var resultMessage: String?
    @State private var isFetching = false
    @State private var showFileImporter = false

    private var metadata: ModuleMetadata {
        ModuleImporter.parseMetadata(moduleText)
    }

    var body: some View {
        // 元数据在 body 入口解析一次：旧实现 footer 与参数区
        // 多次求值，每次按键重解析整段模块文本数遍。
        content(metadata: metadata)
    }

    private func content(metadata: ModuleMetadata) -> some View {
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
                    .disabled(isFetching || urlText.trimmingCharacters(
                                    in: .whitespacesAndNewlines).isEmpty)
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
                    Button {
                        showFileImporter = true
                    } label: {
                        OrbitIconLabel(title: "从文件选择 .sgmodule",
                                       systemImage: "folder",
                                       tint: .blue)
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
                if !moduleText.trimmingCharacters(
                    in: .whitespacesAndNewlines).isEmpty {
                    ModuleRewritePreviewSection(
                        moduleText: moduleText,
                        arguments: argumentValues)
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
                        HStack(spacing: OrbitTheme.inlineSpacing) {
                            Image(systemName: "puzzlepiece.extension")
                            Text("安装模块")
                        }
                    }
                    .orbitPrimaryButton()
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .disabled(moduleText.trimmingCharacters(
                        in: .whitespacesAndNewlines).isEmpty)
                } footer: {
                    Text("安装后默认启用，在「配置 > 配置库」可开关、更新或删除，基础配置文本不受影响；"
                         + "Rule/Script/重写/本地响应/域名映射/信息面板插入对应段落顶部，"
                         + "General/MITM 按覆盖/%APPEND%/%INSERT% 合并，"
                         + "Proxy/Proxy Group 不允许模块调整。")
                }
            }
            .orbitListStyle(accent: .purple)
            .fileImporter(isPresented: $showFileImporter,
                          allowedContentTypes: ProfileView.importTypes) {
                result in
                if case .success(let url) = result {
                    Task {
                        let text = await Task.detached(
                            priority: .utility) { () -> String? in
                            let scoped = url
                                .startAccessingSecurityScopedResource()
                            defer {
                                if scoped {
                                    url.stopAccessingSecurityScopedResource()
                                }
                            }
                            return try? String(contentsOf: url,
                                               encoding: .utf8)
                        }.value
                        if let text {
                            moduleText = text
                        } else {
                            resultMessage = "文件载入失败：无法以 UTF-8 读取该文件。"
                        }
                    }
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

/// 链接拉取配置（统一入口）：粘贴链接自动识别——
/// .conf 托管（带 #!MANAGED-CONFIG 头，保留来源可更新）/
/// .conf 整份 / 订阅节点 / Clash YAML / sing-box JSON
/// 转换 / .sgmodule 模块，用户不必先分辨类型。
struct ProfileURLImportView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var urlText = ""
    @State private var resultMessage: String?
    @State private var isFetching = false
    /// 保存方式：新建一份（命名取链接文件名 xxx.conf）
    /// 或覆盖当前配置；托管配置始终新建保留来源。
    @State private var asNewProfile = true

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    TextField("https://…/xxx.conf（配置链接）",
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
                    OrbitSectionHeader(title: "配置链接", systemImage: "link",
                                       tint: .indigo)
                } footer: {
                    Text("自动识别：.conf 托管配置保留来源链接、可在配置库更新；"
                         + "整份 .conf 与订阅/Clash YAML/sing-box JSON 链接"
                         + "转换生成 .conf 配置；.sgmodule 链接安装为模块。")
                }
                Section {
                    Picker("保存方式", selection: $asNewProfile) {
                        Text("新建配置").tag(true)
                        Text("覆盖当前配置").tag(false)
                    }
                    .pickerStyle(.segmented)
                } footer: {
                    Text(asNewProfile
                         ? "新建一份并切换为当前配置，命名取链接文件名（如 xxx.conf）；当前配置保留在配置库。"
                         : "覆盖当前配置文本（覆盖前留版本快照）；托管配置不受此项影响，始终新建。")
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
                        HStack(spacing: OrbitTheme.inlineSpacing) {
                            if isFetching {
                                ProgressView().controlSize(.small)
                            }
                            Text(isFetching ? "拉取中…" : "拉取并导入")
                        }
                    }
                    .orbitPrimaryButton()
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .disabled(isFetching || urlText
                        .trimmingCharacters(in: .whitespaces).isEmpty)
                }
            }
            .orbitListStyle(accent: .indigo)
            .navigationTitle("链接拉取配置")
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
        resultMessage = await state.importProfileURL(
            urlString: urlText,
            mode: asNewProfile ? .newProfile : .replaceCurrent)
        isFetching = false
    }
}

/// 代码编辑器：等宽字体、行号栏、基础语法高亮
/// （段头/注释/禁用行/键名）、按行滚动定位（报错点击跳转）。
struct CodeEditorView: UIViewRepresentable {
    @Binding var text: String
    @Binding var scrollToLine: Int?

    /// 正文与行号共用同一字号/行高：旧版行号 12pt、
    /// 正文 13pt，每行差约 1pt，几十行后行号与正文
    /// 明显错位。段落样式把行高钉死为字体 lineHeight，
    /// 粗体段头行也不撑高，逐行严格对齐。
    static let fontSize: CGFloat = 13
    static var editorFont: UIFont {
        .monospacedSystemFont(ofSize: fontSize, weight: .regular)
    }
    static func paragraphStyle(
        alignment: NSTextAlignment) -> NSMutableParagraphStyle {
        let style = NSMutableParagraphStyle()
        style.alignment = alignment
        style.minimumLineHeight = editorFont.lineHeight
        style.maximumLineHeight = editorFont.lineHeight
        return style
    }

    func makeCoordinator() -> Coordinator { Coordinator(self) }

    func makeUIView(context: Context) -> UIView {
        let container = UIView()
        let gutter = UITextView()
        gutter.isEditable = false
        gutter.isSelectable = false
        gutter.isScrollEnabled = false
        gutter.backgroundColor = .secondarySystemGroupedBackground
        gutter.textAlignment = .right
        gutter.font = Self.editorFont
        gutter.textColor = .tertiaryLabel
        gutter.textContainerInset = UIEdgeInsets(
            top: 8, left: 2, bottom: 8, right: 6)
        gutter.translatesAutoresizingMaskIntoConstraints = false

        let editor = UITextView()
        editor.delegate = context.coordinator
        editor.font = Self.editorFont
        // 新输入字符沿用同字号/行高，不回落默认段落。
        editor.typingAttributes = [
            .font: Self.editorFont,
            .foregroundColor: UIColor.label,
            .paragraphStyle: Self.paragraphStyle(alignment: .left),
        ]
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
            gutter.widthAnchor.constraint(equalToConstant: 48),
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
        result.addAttributes(
            [.font: editorFont, .foregroundColor: UIColor.label,
             .paragraphStyle: paragraphStyle(alignment: .left)],
            range: full)
        var location = 0
        for line in text.components(separatedBy: "\n") {
            let length = (line as NSString).length
            let range = NSRange(location: location, length: length)
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("[") && trimmed.hasSuffix("]") {
                result.addAttributes(
                    [.foregroundColor: UIColor.systemBlue,
                     .font: UIFont.monospacedSystemFont(
                        ofSize: fontSize, weight: .bold)],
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
        private var highlightWork: DispatchWorkItem?
        private var lastGutterCount = -1

        init(_ parent: CodeEditorView) { self.parent = parent }

        func textViewDidChange(_ textView: UITextView) {
            parent.text = textView.text
            // 全文重高亮 + 行号重建防抖 150ms：逐键全量
            // 高亮大配置时打字必卡；停手后一次补齐，
            // 期间新输入的字符暂为默认色。
            highlightWork?.cancel()
            let work = DispatchWorkItem { [weak self] in
                guard let self, let editor = self.editor else { return }
                self.isEditing = true
                let selection = editor.selectedRange
                editor.attributedText = CodeEditorView.highlight(
                    editor.text)
                editor.selectedRange = selection
                self.refreshGutter()
                self.isEditing = false
            }
            highlightWork = work
            DispatchQueue.main.asyncAfter(
                deadline: .now() + 0.15, execute: work)
        }

        func scrollViewDidScroll(_ scrollView: UIScrollView) {
            gutter?.contentOffset = scrollView.contentOffset
        }

        func refreshGutter() {
            guard let editor, let gutter else { return }
            // 行数没变不重建行号文本（千行配置每次按键
            // 拼一遍 1...N 字符串纯属浪费）。
            let count = 1 + editor.text.utf8.lazy
                .filter { $0 == 10 }.count
            if count != lastGutterCount {
                lastGutterCount = count
                // 行号带与正文相同的字体+段落行高
                // （右对齐），逐行与正文对齐不漂移。
                gutter.attributedText = NSAttributedString(
                    string: (1...max(count, 1))
                        .map(String.init).joined(separator: "\n"),
                    attributes: [
                        .font: CodeEditorView.editorFont,
                        .foregroundColor: UIColor.tertiaryLabel,
                        .paragraphStyle: CodeEditorView
                            .paragraphStyle(alignment: .right),
                    ])
            }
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
