import SwiftUI
import UIKit
import UniformTypeIdentifiers

// MARK: - 备份与恢复页面（WebDAV / iCloud Drive / 本地文件）
//
// 唯一入口：设置 > 数据 > 备份与恢复。扫码导入节点/订阅
// 不属于备份，不在此重复（唯一入口在配置 > 导入导出）。
//
// 一份备份打包全部配置 + 模块 + 策略组选择 + 模式（见
// Core/BackupService.swift 的 OrbitBackupPackage）。
// 恢复流程统一为：下载/读取 -> 解码校验 -> 预览确认 ->
// 本地留安全副本 -> 写入共享存储并通知 Tunnel 热重载。
// 恢复后调用 AppState.reloadFromSharedStorage() 刷新
// 内存副本，列表立即对齐（隧道同时热重载生效）。
// WebDAV 密码只存 Keychain，配置（无密码）存 App Group。

/// 本地文件导出文档（JSON）。
struct OrbitBackupDocument: FileDocument {
    static var readableContentTypes: [UTType] { [.json] }
    static var writableContentTypes: [UTType] { [.json] }

    var data: Data

    init(data: Data) { self.data = data }

    init(configuration: ReadConfiguration) throws {
        data = configuration.file.regularFileContents ?? Data()
    }

    func fileWrapper(configuration: WriteConfiguration) throws
        -> FileWrapper {
        FileWrapper(regularFileWithContents: data)
    }
}

struct BackupSettingsView: View {
    @EnvironmentObject var state: AppState

    // WebDAV 表单
    @State private var serverURL = ""
    @State private var username = ""
    @State private var password = ""
    @State private var directory = "Orbit"
    @State private var fileName = OrbitBackupPackage.defaultFileName
    @State private var keepTimestampedCopy = true
    @State private var formLoaded = false

    // 运行状态
    @State private var busyLabel: String?
    @State private var message: String?
    @State private var webDAVEntries: [WebDAVEntry] = []
    @State private var iCloudEntries: [WebDAVEntry] = []
    @State private var iCloudAvailable = false
    @State private var iCloudStatus = "正在检查 iCloud Drive…"
    @State private var lastBackupText: String?

    // 文件导入导出与恢复确认
    @State private var exportDocument = OrbitBackupDocument(data: Data())
    @State private var showExporter = false
    @State private var showImporter = false
    @State private var pendingRestore: PendingRestore?

    private struct PendingRestore: Identifiable {
        let id = UUID()
        let package: OrbitBackupPackage
        let source: String
    }

    private var restorePresented: Binding<Bool> {
        Binding(get: { pendingRestore != nil },
                set: { if !$0 { pendingRestore = nil } })
    }

    private var restoreMessage: String {
        guard let pendingRestore else { return "" }
        var text = "来源：\(pendingRestore.source)\n"
        text += pendingRestore.package.summary
        text += "\n合并恢复：备份并入当前，同名同文跳过、"
        text += "同名异文改名保留两份，当前激活配置与"
        text += "出站模式不变，选择只补缺失。"
        text += "\n覆盖恢复：以备份替换当前全部。"
        text += "\n恢复前会自动在本地留一份当前状态的安全副本。"
        let validationErrors = pendingRestore.package
            .importValidationErrors()
        if !validationErrors.isEmpty {
            text += "\n\n注意：备份里有校验错误，恢复后出错的行会被跳过：\n"
                + validationErrors.joined(separator: "\n")
        }
        return text
    }

    @ViewBuilder
    private var messageSection: some View {
        if let message {
            Section {
                Text(message)
                    .font(.footnote)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } header: {
                OrbitSectionHeader(title: "结果",
                                   systemImage: "info.circle",
                                   tint: OrbitTheme.accent)
            }
        }
    }

    private var mainList: some View {
        List {
            overviewSection
            messageSection
            webDAVSection
            iCloudSection
        }
        .orbitListStyle(accent: .blue)
        .navigationTitle("备份与恢复")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { loadFormIfNeeded() }
    }

    var body: some View {
        mainList
        .fileExporter(isPresented: $showExporter,
                      document: exportDocument,
                      contentType: .json,
                      defaultFilename: OrbitBackupPackage
                          .timestampedFileName()) { result in
            handleExportResult(result)
        }
        .fileImporter(isPresented: $showImporter,
                      allowedContentTypes: [.json]) { result in
            handleImportedFile(result)
        }
        .confirmationDialog(
            "恢复这份备份？",
            isPresented: restorePresented,
            titleVisibility: .visible
        ) {
            restoreButtons
        } message: {
            Text(restoreMessage)
        }
    }

    @ViewBuilder
    private var restoreButtons: some View {
        Button("合并恢复（保留当前配置）") {
            if let pendingRestore {
                performRestore(pendingRestore, mode: .merge)
            }
            pendingRestore = nil
        }
        Button("恢复并覆盖当前配置", role: .destructive) {
            if let pendingRestore {
                performRestore(pendingRestore, mode: .replace)
            }
            pendingRestore = nil
        }
        Button("取消", role: .cancel) { pendingRestore = nil }
    }

    private func handleExportResult(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            BackupService.recordLastBackup(source: "本地文件")
            refreshLastBackup()
            message = "已导出备份文件：\(url.lastPathComponent)"
        case .failure(let error):
            message = "导出失败：\(error.localizedDescription)"
        }
    }

    // MARK: 概览与本地文件

    private var overviewSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Image(systemName: "externaldrive.fill.badge.timemachine")
                        .foregroundStyle(.blue)
                    Text("当前数据").font(.headline)
                    Spacer()
                    if let busyLabel {
                        HStack(spacing: 6) {
                            ProgressView()
                            Text(busyLabel).font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                Text("\(state.profiles.count) 份配置 · "
                     + "\(state.modules.count) 个模块 · "
                     + "\(state.selections.count) 个策略组选择")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                Text(lastBackupText ?? "尚无备份记录")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            .padding(14)
            .frame(maxWidth: .infinity, alignment: .leading)
            .orbitCard(tint: .blue)
            .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                      bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)

            Button {
                exportLocalFile()
            } label: {
                OrbitIconLabel(title: "导出备份文件（JSON）",
                               systemImage: "square.and.arrow.up",
                               tint: .blue)
            }
            .disabled(busyLabel != nil)
            Button {
                showImporter = true
            } label: {
                OrbitIconLabel(title: "从本地文件恢复",
                               systemImage: "square.and.arrow.down",
                               tint: .teal)
            }
            .disabled(busyLabel != nil)
        } header: {
            OrbitSectionHeader(title: "概览与本地文件",
                               systemImage: "externaldrive.fill",
                               tint: .blue)
        } footer: {
            Text("备份包含全部配置、模块、策略组选择与出站模式，"
                 + "内含节点密码等敏感信息，请只存放到可信位置。")
        }
    }

    // MARK: WebDAV

    private var webDAVSection: some View {
        Section {
            fieldRow(title: "服务器地址",
                     placeholder: "https://dav.example.com/dav/",
                     text: $serverURL, keyboard: .URL)
            fieldRow(title: "用户名", placeholder: "WebDAV 用户名",
                     text: $username)
            HStack {
                Text("密码").frame(width: 84, alignment: .leading)
                SecureField("密码 / 应用专用密码", text: $password)
                    .textContentType(.password)
            }
            fieldRow(title: "备份目录", placeholder: "Orbit",
                     text: $directory)
            fieldRow(title: "文件名",
                     placeholder: OrbitBackupPackage.defaultFileName,
                     text: $fileName)
            Toggle(isOn: $keepTimestampedCopy) {
                OrbitIconLabel(title: "同时保留带时间戳副本",
                               systemImage: "clock.arrow.circlepath",
                               tint: .indigo)
            }

            if config.usesPlainHTTP {
                Label("当前为明文 http，密码与备份内容在网络上可被窃听；"
                      + "局域网外请改用 https。",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.footnote)
                    .foregroundStyle(OrbitTheme.warning)
            }

            if !config.isComplete {
                Text("填完服务器地址与用户名后，下方 WebDAV 操作可用。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Button {
                run("测试连接") {
                    let entries = try await client().testConnection()
                    persistConfig()
                    return entries.isEmpty
                        ? "连接成功：服务器与凭据可用，备份目录尚不存在"
                          + "（首次备份时自动创建）。"
                        : "连接成功：备份目录中有 \(entries.count) 项。"
                }
            } label: {
                OrbitIconLabel(title: "测试连接",
                               systemImage: "network", tint: .teal)
            }
            .disabled(!canUseWebDAV)

            Button {
                run("备份到 WebDAV") {
                    let data = try OrbitBackupPackage.makeCurrent()
                        .encodedData()
                    let client = client()
                    try await client.upload(data: data)
                    if keepTimestampedCopy {
                        try await client.upload(
                            data: data,
                            fileName: OrbitBackupPackage
                                .timestampedFileName())
                    }
                    persistConfig()
                    BackupService.recordLastBackup(source: "WebDAV")
                    refreshLastBackup()
                    return "已备份到 WebDAV：\(config.directory)/"
                        + config.sanitizedFileName
                }
            } label: {
                Label("立即备份到 WebDAV",
                      systemImage: "arrow.up.circle.fill")
            }
            .orbitPrimaryButton()
            .disabled(!canUseWebDAV)

            Button {
                run("下载备份") {
                    let data = try await client().download()
                    persistConfig()
                    pendingRestore = PendingRestore(
                        package: try OrbitBackupPackage.decode(data),
                        source: "WebDAV · \(config.sanitizedFileName)")
                    return "已下载并校验备份，请确认恢复。"
                }
            } label: {
                OrbitIconLabel(title: "从 WebDAV 恢复",
                               systemImage: "arrow.down.circle",
                               tint: .orange)
            }
            .disabled(!canUseWebDAV)

            Button {
                run("列出备份") {
                    webDAVEntries = try await client().listBackups()
                    persistConfig()
                    return webDAVEntries.isEmpty
                        ? "WebDAV 备份目录中没有 JSON 备份。"
                        : "找到 \(webDAVEntries.count) 份 WebDAV 备份。"
                }
            } label: {
                OrbitIconLabel(title: "列出 WebDAV 备份",
                               systemImage: "list.bullet", tint: .gray)
            }
            .disabled(!canUseWebDAV)

            ForEach(webDAVEntries) { entry in
                entryRow(entry) {
                    run("下载备份") {
                        let data = try await client()
                            .download(fileName: entry.displayName)
                        pendingRestore = PendingRestore(
                            package: try OrbitBackupPackage.decode(data),
                            source: "WebDAV · \(entry.displayName)")
                        return "已下载并校验备份，请确认恢复。"
                    }
                }
            }
        } header: {
            OrbitSectionHeader(title: "WebDAV",
                               systemImage: "server.rack", tint: .indigo)
        } footer: {
            Text("支持坚果云、Nextcloud、群晖等 WebDAV 服务；"
                 + "密码只保存在本机 Keychain，不写入备份文件。")
        }
    }

    // MARK: iCloud Drive

    private var iCloudSection: some View {
        Section {
            HStack(alignment: .top, spacing: 8) {
                Image(systemName: iCloudAvailable
                      ? "checkmark.icloud.fill" : "icloud.slash")
                    .foregroundStyle(iCloudAvailable
                                     ? OrbitTheme.success
                                     : OrbitTheme.warning)
                Text(iCloudStatus)
                    .font(.footnote)
                    .frame(maxWidth: .infinity, alignment: .leading)
            }
            Button {
                run("备份到 iCloud") {
                    let data = try OrbitBackupPackage.makeCurrent()
                        .encodedData()
                    try await ICloudBackupStore.saveAsync(
                        data: data,
                        fileName: OrbitBackupPackage.defaultFileName)
                    if keepTimestampedCopy {
                        try await ICloudBackupStore.saveAsync(
                            data: data,
                            fileName: OrbitBackupPackage
                                .timestampedFileName())
                    }
                    BackupService.recordLastBackup(source: "iCloud Drive")
                    refreshLastBackup()
                    return "已备份到 iCloud Drive（Documents/Orbit/）。"
                }
            } label: {
                Label("立即备份到 iCloud Drive",
                      systemImage: "icloud.and.arrow.up.fill")
            }
            .orbitPrimaryButton()
            .disabled(!iCloudAvailable || busyLabel != nil)

            Button {
                run("读取 iCloud 备份") {
                    let data = try await ICloudBackupStore.loadAsync(
                        fileName: OrbitBackupPackage.defaultFileName)
                    pendingRestore = PendingRestore(
                        package: try OrbitBackupPackage.decode(data),
                        source: "iCloud Drive")
                    return "已读取并校验备份，请确认恢复。"
                }
            } label: {
                OrbitIconLabel(title: "从 iCloud Drive 恢复",
                               systemImage: "icloud.and.arrow.down",
                               tint: .orange)
            }
            .disabled(!iCloudAvailable || busyLabel != nil)

            Button {
                run("列出 iCloud 备份") {
                    iCloudEntries = try await ICloudBackupStore
                        .listBackupsAsync()
                    return iCloudEntries.isEmpty
                        ? "iCloud Drive 中没有 JSON 备份。"
                        : "找到 \(iCloudEntries.count) 份 iCloud 备份。"
                }
            } label: {
                OrbitIconLabel(title: "列出 iCloud 备份",
                               systemImage: "list.bullet", tint: .gray)
            }
            .disabled(!iCloudAvailable || busyLabel != nil)

            ForEach(iCloudEntries) { entry in
                entryRow(entry) {
                    run("读取 iCloud 备份") {
                        let data = try await ICloudBackupStore
                            .loadAsync(fileName: entry.displayName)
                        pendingRestore = PendingRestore(
                            package: try OrbitBackupPackage.decode(data),
                            source: "iCloud Drive · \(entry.displayName)")
                        return "已读取并校验备份，请确认恢复。"
                    }
                }
            }

            Button {
                checkICloud()
            } label: {
                OrbitIconLabel(title: "重新检查 iCloud 状态",
                               systemImage: "arrow.clockwise", tint: .gray)
            }
        } header: {
            OrbitSectionHeader(title: "iCloud Drive",
                               systemImage: "icloud.fill", tint: .blue)
        } footer: {
            Text("备份存放在 iCloud Drive 的 Documents/Orbit/，"
                 + "可在「文件」App 中查看。未开启 iCloud Drive "
                 + "或 App 未配置 iCloud 容器时此处会说明原因。")
        }
    }

    // MARK: 行组件

    private func fieldRow(title: String, placeholder: String,
                          text: Binding<String>,
                          keyboard: UIKeyboardType = .default) -> some View {
        HStack {
            Text(title).frame(width: 84, alignment: .leading)
            TextField(placeholder, text: text)
                .keyboardType(keyboard)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
        }
    }

    private func entryRow(_ entry: WebDAVEntry,
                          restore: @escaping () -> Void) -> some View {
        HStack(spacing: 10) {
            Image(systemName: "doc.badge.clock")
                .foregroundStyle(.secondary)
            VStack(alignment: .leading, spacing: 2) {
                Text(entry.displayName)
                    .font(.subheadline)
                    .lineLimit(1)
                Text(entryDetail(entry))
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Spacer()
            OrbitCapsuleButton(title: "恢复", action: restore)
                .disabled(busyLabel != nil)
        }
    }

    private func entryDetail(_ entry: WebDAVEntry) -> String {
        var parts: [String] = []
        if let date = entry.lastModified {
            parts.append(date.formatted(date: .abbreviated,
                                        time: .shortened))
        }
        if let length = entry.contentLength {
            parts.append(ByteCountFormatter.string(
                fromByteCount: length, countStyle: .file))
        }
        return parts.isEmpty ? "备份文件" : parts.joined(separator: " · ")
    }

    // MARK: 逻辑

    private var config: WebDAVConfig {
        WebDAVConfig(baseURLString: serverURL, username: username,
                     directory: directory, fileName: fileName)
    }

    private var canUseWebDAV: Bool {
        config.isComplete && busyLabel == nil
    }

    private func client() -> WebDAVClient {
        WebDAVClient(config: config, password: password)
    }

    private func loadFormIfNeeded() {
        refreshLastBackup()
        checkICloud()
        guard !formLoaded else { return }
        formLoaded = true
        let saved = WebDAVConfigStore.load()
        serverURL = saved.baseURLString
        username = saved.username
        directory = saved.directory
        fileName = saved.fileName
        password = WebDAVCredentialStore
            .load(account: saved.credentialAccount) ?? ""
    }

    private func persistConfig() {
        WebDAVConfigStore.save(config)
        WebDAVCredentialStore.save(password: password,
                                   account: config.credentialAccount)
    }

    private func refreshLastBackup() {
        if let last = BackupService.lastBackup() {
            lastBackupText = "上次备份：\(last.source) · "
                + last.at.formatted(date: .abbreviated, time: .shortened)
        } else {
            lastBackupText = nil
        }
    }

    private func checkICloud() {
        Task {
            switch await ICloudBackupStore.availabilityAsync() {
            case .success:
                iCloudAvailable = true
                iCloudStatus = "iCloud Drive 可用，备份将存入 "
                    + "Documents/Orbit/。"
            case .failure(let error):
                iCloudAvailable = false
                iCloudStatus = error.localizedDescription
            }
        }
    }

    /// 统一异步执行：忙碌标签 + 成功/失败文案，不吞错误。
    private func run(_ label: String,
                     _ operation: @escaping () async throws -> String) {
        guard busyLabel == nil else { return }
        busyLabel = label
        message = nil
        Task {
            do {
                message = try await operation()
            } catch {
                message = "\(label)失败：\(error.localizedDescription)"
            }
            busyLabel = nil
        }
    }

    private func exportLocalFile() {
        do {
            exportDocument = OrbitBackupDocument(
                data: try OrbitBackupPackage.makeCurrent().encodedData())
            showExporter = true
        } catch {
            message = "导出失败：\(error.localizedDescription)"
        }
    }

    private func handleImportedFile(_ result: Result<URL, Error>) {
        switch result {
        case .failure(let error):
            message = "导入失败：\(error.localizedDescription)"
        case .success(let url):
            let scoped = url.startAccessingSecurityScopedResource()
            defer { if scoped { url.stopAccessingSecurityScopedResource() } }
            do {
                // 先有界读再解码：旧版整份读入后才在
                // decode 里查 20MB 上限，大文件先打爆内存。
                guard let data = OrbitBoundedFileRead.data(
                    url: url,
                    maxBytes: OrbitBackupPackage.maxBytes)
                else {
                    message = "导入失败：备份文件超过 "
                        + "\(OrbitBackupPackage.maxBytes / 1024 / 1024) MB 上限。"
                    return
                }
                pendingRestore = PendingRestore(
                    package: try OrbitBackupPackage.decode(data),
                    source: "本地文件 · \(url.lastPathComponent)")
                message = "已读取并校验备份，请确认恢复。"
            } catch {
                message = "导入失败：\(error.localizedDescription)"
            }
        }
    }

    private func performRestore(_ pending: PendingRestore,
                                mode: OrbitBackupRestoreMode) {
        if let block = IntegrityGuard.sensitiveBlockReason(
            action: "备份恢复") {
            message = block
            return
        }
        do {
            let safety = try BackupService.saveLocalSafetyCopy()
            let report = try pending.package.apply(mode: mode)
            state.reloadFromSharedStorage()
            state.log("已从\(pending.source)恢复备份"
                + "（\(mode == .merge ? "合并" : "覆盖")）：\(report.summary)")
            message = "恢复完成（\(mode == .merge ? "合并" : "覆盖")）："
                + "\(report.summary)。配置/模块列表已刷新，"
                + "运行中的隧道已按恢复内容热重载。"
                + "恢复前状态已留本地安全副本（\(safety.lastPathComponent)）。"
        } catch {
            message = "恢复失败，当前配置未改动："
                + error.localizedDescription
        }
    }
}
