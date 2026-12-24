import SwiftUI

/// 远程脚本（script-path 为 http(s) URL）的 UI 入口：
/// 配置 > 远程资源 > 远程脚本行 > 本详情页（push，
/// 标题 = 脚本名，与入口行名一致）。
/// 此前远程脚本只在远程资源清单里以一行纯文本出现：
/// 看不到缓存状态、不能单独更新/清缓存，「刷新远程
/// 资源」甚至不拉脚本。数据层复用既有 ScriptStore
/// 公开接口（isRemote / updateInterval / cachedSource /
/// refreshOne / removeCached），不新增数据契约。
/// 单脚本强制更新走 refreshOne，失败原因如实展示
/// （只带主机名，不含完整 URL/token）。
/// 缓存状态经 cachedSource 后台读取、只留拉取时间
/// 与字节数，不持有源码。
enum RemoteScripts {
    /// 当前配置引用的远程脚本（保序；同 URL 多脚本
    /// 各占一行，用户按脚本名认，缓存按 URL 共享）。
    static func entries(profile: Profile) -> [ScriptRule] {
        profile.scripts.filter { rule in
            guard let path = rule.scriptPath else { return false }
            return ScriptStore.isRemote(path)
        }
    }

    /// 来源展示：只显主机与文件名，完整链接（含
    /// token）不在此展示，防截图泄漏；改地址走
    /// 「配置 > 内容编辑 > 脚本」。
    static func sourceLabel(_ path: String) -> String {
        guard let url = URL(string: path), let host = url.host
        else { return "远程地址" }
        let file = url.lastPathComponent
        return file.isEmpty ? host : "\(host)/…/\(file)"
    }

    /// 更新间隔人话：负值 = 不自动更新（手册语义），
    /// 其余按秒/分/时/天折算。
    static func intervalLabel(_ seconds: Int) -> String {
        if seconds < 0 { return "不自动更新（仅手动）" }
        if seconds % 86_400 == 0 {
            return "每 \(seconds / 86_400) 天"
        }
        if seconds % 3_600 == 0 {
            return "每 \(seconds / 3_600) 小时"
        }
        if seconds % 60 == 0 {
            return "每 \(seconds / 60) 分钟"
        }
        return "每 \(seconds) 秒"
    }
}

/// 远程脚本详情：来源/类型/更新间隔/缓存状态 +
/// 立即更新 + 清除缓存。全部动作一级可见，
/// 不藏菜单；清除走确认弹窗（删缓存后下次运行
/// 前需重新下载，无缓存时脚本不执行）。
struct RemoteScriptDetailView: View {
    let rule: ScriptRule

    @State private var cacheInfo: (fetchedAt: Date, bytes: Int)?
    @State private var loaded = false
    @State private var busy = false
    @State private var message: String?
    @State private var showClearConfirm = false

    private var path: String { rule.scriptPath ?? "" }
    private var interval: Int {
        ScriptStore.updateInterval(for: rule)
    }
    private var isStale: Bool {
        guard let cacheInfo else { return true }
        if interval < 0 { return false }
        let effective = interval > 0
            ? interval : ScriptStore.defaultUpdateInterval
        return Date().timeIntervalSince(cacheInfo.fetchedAt)
            >= TimeInterval(effective)
    }

    var body: some View {
        List {
            Section {
                LabeledContent("来源",
                               value: RemoteScripts.sourceLabel(path))
                LabeledContent("类型", value: rule.type)
                LabeledContent(
                    "更新间隔",
                    value: RemoteScripts.intervalLabel(interval))
            } header: {
                OrbitSectionHeader(title: "远程脚本",
                                   systemImage: "curlybraces",
                                   tint: .purple)
            } footer: {
                Text("完整地址不在此展示（含 token 时防截图泄漏）；改地址或间隔在「配置 > 内容编辑 > 脚本」编辑该脚本。")
            }
            Section {
                if !loaded {
                    HStack(spacing: OrbitTheme.inlineSpacing) {
                        ProgressView().controlSize(.small)
                        Text("读取缓存状态…")
                            .foregroundStyle(.secondary)
                    }
                } else if let cacheInfo {
                    LabeledContent("缓存状态",
                                   value: isStale ? "已过期" : "已缓存")
                    LabeledContent(
                        "上次拉取",
                        value: orbitDateTimeString(cacheInfo.fetchedAt))
                    LabeledContent(
                        "大小",
                        value: formatBytes(Int64(cacheInfo.bytes)))
                } else {
                    Label("未缓存：下载前该脚本不执行",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(OrbitTheme.warning)
                        .font(.subheadline)
                }
                if let message {
                    Text(message)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                OrbitSectionHeader(title: "缓存",
                                   systemImage: "tray.full.fill",
                                   tint: .teal)
            }
            Section {
                Button {
                    Task { await updateNow() }
                } label: {
                    HStack(spacing: OrbitTheme.inlineSpacing) {
                        if busy {
                            ProgressView().controlSize(.small)
                        } else {
                            Image(systemName:
                                "arrow.triangle.2.circlepath")
                        }
                        Text(busy ? "更新中…" : "立即更新")
                    }
                }
                .orbitPrimaryButton()
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
                .disabled(busy)
                Button(role: .destructive) {
                    showClearConfirm = true
                } label: {
                    Label("清除缓存", systemImage: "trash")
                }
                .tint(OrbitTheme.danger)
                .orbitSecondaryButton()
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
                .disabled(busy || cacheInfo == nil)
            } footer: {
                Text("立即更新无视更新间隔强制重拉，失败保留旧缓存；运行中的隧道在下次执行该脚本时用新缓存（http 类脚本热路径只读缓存）。")
            }
        }
        .orbitListStyle(accent: .purple)
        .navigationTitle(rule.name)
        .navigationBarTitleDisplayMode(.inline)
        .task { await loadCacheInfo() }
        .confirmationDialog("清除该脚本的缓存？",
                            isPresented: $showClearConfirm,
                            titleVisibility: .visible) {
            Button("清除缓存", role: .destructive) {
                Task { await clearCache() }
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("清除后下次运行前需重新下载；无缓存期间该脚本不执行，请求照常放行。")
        }
    }

    /// 后台读缓存元信息：cachedSource 会整份读源码
    /// （上限 4MB），不在主线程做、读完只留时间与
    /// 字节数（见文件头接口边界）。
    private func loadCacheInfo() async {
        let path = path
        let info = await Task.detached(priority: .utility) {
            () -> (fetchedAt: Date, bytes: Int)? in
            guard let cached = ScriptStore.cachedSource(for: path)
            else { return nil }
            return (cached.fetchedAt, cached.text.utf8.count)
        }.value
        cacheInfo = info
        loaded = true
    }

    private func updateNow() async {
        guard !busy else { return }
        busy = true
        message = nil
        let error = await ScriptStore.refreshOne(
            urlString: path,
            expectedSHA256: ScriptStore.expectedSHA256(
                for: rule))
        await loadCacheInfo()
        busy = false
        message = error ?? "已更新到最新缓存。"
    }

    private func clearCache() async {
        guard !busy else { return }
        busy = true
        let path = path
        await Task.detached(priority: .utility) {
            ScriptStore.removeCached(for: path)
        }.value
        await loadCacheInfo()
        busy = false
        message = "缓存已清除。"
    }
}
