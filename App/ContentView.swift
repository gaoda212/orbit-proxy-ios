import SwiftUI
import UniformTypeIdentifiers

struct ContentView: View {
    var body: some View {
        TabView {
            HomeView().tabItem { Label("首页", systemImage: "house") }
            ProxyListView().tabItem { Label("代理", systemImage: "point.3.connected.trianglepath.dotted") }
            ProfileEditView().tabItem { Label("配置", systemImage: "doc.text") }
            RuleListView().tabItem { Label("规则", systemImage: "list.bullet.rectangle") }
            LogView().tabItem { Label("日志", systemImage: "terminal") }
            SettingsView().tabItem { Label("设置", systemImage: "gearshape") }
        }
    }
}

// MARK: - 首页：连接开关 + 当前策略 + 流量概览

struct HomeView: View {
    @EnvironmentObject var state: AppState
    @StateObject private var vpn = VPNManager()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack {
                        VStack(alignment: .leading, spacing: 4) {
                            Text(vpn.statusText).font(.title3.bold())
                            Text("当前策略：\(state.currentPolicyName)")
                                .font(.subheadline).foregroundStyle(.secondary)
                        }
                        Spacer()
                        Toggle("", isOn: Binding(
                            get: { vpn.isOn },
                            set: { _ in Task { await vpn.toggle() } }
                        )).labelsHidden()
                    }
                    if let err = vpn.lastError {
                        Text(err).font(.footnote).foregroundStyle(.red)
                    }
                }
                Section("流量概览") {
                    LabeledContent("累计上传", value: formatBytes(state.totals.upload))
                    LabeledContent("累计下载", value: formatBytes(state.totals.download))
                    LabeledContent("连接记录", value: "\(state.trafficRecords.count)")
                }
                Section("配置摘要") {
                    LabeledContent("节点", value: "\(state.profile.proxies.count)")
                    LabeledContent("策略组", value: "\(state.profile.groups.count)")
                    LabeledContent("规则", value: "\(state.profile.rules.count)")
                    if state.issues.contains(where: { $0.level == .error }) {
                        Label("配置有错误，见「配置」页", systemImage: "exclamationmark.triangle")
                            .foregroundStyle(.orange)
                    }
                }
            }
            .navigationTitle("SurgeClone")
            .onAppear { state.refreshTraffic(); state.refreshLatencies() }
            .refreshable { state.refreshTraffic(); state.refreshLatencies() }
        }
    }
}

// MARK: - 代理 / 策略组

struct ProxyListView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        NavigationStack {
            List {
                ForEach(state.profile.groups) { group in
                    Section {
                        ForEach(group.members, id: \.self) { member in
                            Button {
                                if group.kind == .select { state.select(group: group.name, member: member) }
                            } label: {
                                HStack {
                                    Text(member).foregroundStyle(.primary)
                                    Spacer()
                                    if group.kind == .select && state.selections[group.name] == member {
                                        Image(systemName: "checkmark").foregroundStyle(.tint)
                                    }
                                    if let node = state.profile.proxy(named: member) {
                                        Text(node.kind.rawValue).font(.caption).foregroundStyle(.secondary)
                                    } else if state.profile.group(named: member) != nil {
                                        Text("策略组").font(.caption).foregroundStyle(.secondary)
                                    }
                                    if state.profile.proxy(named: member) != nil {
                                        latencyLabel(for: member)
                                    }
                                }
                            }
                        }
                    } header: {
                        HStack {
                            Text("\(group.name)（\(group.kind.rawValue)）")
                            Spacer()
                            if group.kind == .urlTest || group.kind == .fallback {
                                if state.testingGroups.contains(group.name) {
                                    ProgressView().controlSize(.small)
                                } else {
                                    Button("测速") { Task { await state.testGroup(group) } }
                                        .font(.caption)
                                }
                            }
                        }
                    }
                }
                Section("全部节点") {
                    ForEach(state.profile.proxies) { node in
                        HStack {
                            Text(node.name)
                            Spacer()
                            Text("\(node.kind.rawValue) \(node.host ?? ""):\(node.port.map(String.init) ?? "")")
                                .font(.caption).foregroundStyle(.secondary)
                            latencyLabel(for: node.name)
                        }
                    }
                }
                if let at = state.lastLatencyTestAt {
                    Section {
                        Text("上次测速：\(at.formatted(date: .omitted, time: .standard))（TCP 握手延迟）")
                            .font(.footnote).foregroundStyle(.secondary)
                    }
                }
            }
            .navigationTitle("代理")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    if state.isTestingLatencies {
                        ProgressView()
                    } else {
                        Button("全部测速") { Task { await state.testAllGroups() } }
                    }
                }
            }
            .onAppear { state.refreshLatencies() }
        }
    }

    /// 延迟标签：<200ms 绿、<500ms 橙、其余红；无数据（未测/不可达）显示 —。
    @ViewBuilder
    private func latencyLabel(for name: String) -> some View {
        if let ms = state.latencies[name] {
            Text("\(ms) ms")
                .font(.caption.monospacedDigit())
                .foregroundStyle(ms < 200 ? .green : (ms < 500 ? .orange : .red))
        } else {
            Text("—").font(.caption).foregroundStyle(.secondary)
        }
    }
}

// MARK: - 配置编辑

struct ProfileEditView: View {
    @EnvironmentObject var state: AppState
    @State private var draft = ""
    @State private var showImporter = false

    var body: some View {
        NavigationStack {
            VStack(spacing: 0) {
                TextEditor(text: $draft)
                    .font(.system(.footnote, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                if !state.issues.isEmpty {
                    List(state.issues, id: \.message) { issue in
                        Label(issue.message,
                              systemImage: issue.level == .error ? "xmark.circle" : "exclamationmark.triangle")
                            .font(.footnote)
                            .foregroundStyle(issue.level == .error ? .red : .orange)
                    }
                    .frame(maxHeight: 160)
                }
            }
            .navigationTitle("配置")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("导入") { showImporter = true }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("保存") {
                        state.profileText = draft
                        state.log("配置已保存（\(state.issues.filter { $0.level == .error }.count) 个错误）")
                    }.bold()
                }
            }
            .onAppear { draft = state.profileText }
            .fileImporter(isPresented: $showImporter, allowedContentTypes: [.plainText]) { result in
                if case .success(let url) = result,
                   url.startAccessingSecurityScopedResource(),
                   let text = try? String(contentsOf: url, encoding: .utf8) {
                    draft = text
                    url.stopAccessingSecurityScopedResource()
                }
            }
        }
    }
}

// MARK: - 规则 / 日志 / 设置

struct RuleListView: View {
    @EnvironmentObject var state: AppState
    var body: some View {
        NavigationStack {
            List(state.profile.rules) { rule in
                HStack {
                    VStack(alignment: .leading) {
                        Text(rule.type).font(.caption.bold())
                        if !rule.value.isEmpty {
                            Text(rule.value).font(.footnote).foregroundStyle(.secondary)
                        }
                    }
                    Spacer()
                    Text(rule.policy).font(.footnote)
                }
            }
            .navigationTitle("规则（按序匹配）")
        }
    }
}

struct LogView: View {
    @EnvironmentObject var state: AppState
    @State private var showClearConfirm = false

    var body: some View {
        NavigationStack {
            List {
                Section("请求日志（\(state.trafficRecords.count)）") {
                    if state.trafficRecords.isEmpty {
                        Text("暂无请求记录（开启 VPN 并产生流量后在此显示）")
                            .foregroundStyle(.secondary)
                    }
                    ForEach(Array(state.trafficRecords.enumerated()), id: \.offset) { _, record in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack {
                                Text("\(record.host):\(record.port)")
                                    .font(.subheadline).lineLimit(1)
                                Spacer()
                                if record.failed {
                                    Text("失败").font(.caption.bold()).foregroundStyle(.red)
                                }
                                Text(record.time.formatted(date: .omitted, time: .standard))
                                    .font(.caption).foregroundStyle(.secondary)
                            }
                            Text("\(record.policy) · \(record.rule)")
                                .font(.caption).foregroundStyle(.secondary).lineLimit(1)
                            Text("↑ \(formatBytes(record.upload))  ↓ \(formatBytes(record.download))")
                                .font(.caption.monospacedDigit()).foregroundStyle(.secondary)
                        }
                    }
                }
                Section("App 日志") {
                    if state.logs.isEmpty {
                        Text("暂无日志").foregroundStyle(.secondary)
                    }
                    ForEach(state.logs, id: \.self) { line in
                        Text(line).font(.system(.footnote, design: .monospaced))
                    }
                }
            }
            .navigationTitle("日志")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("清空") { showClearConfirm = true }
                        .disabled(state.trafficRecords.isEmpty && state.totals.upload == 0 && state.totals.download == 0)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("刷新") { state.refreshTraffic() }
                }
            }
            .confirmationDialog("清空请求日志？", isPresented: $showClearConfirm, titleVisibility: .visible) {
                Button("清空日志与累计流量", role: .destructive) { state.clearTraffic() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将删除全部请求记录，首页累计上行/下行流量一并清零。")
            }
            .onAppear { state.refreshTraffic() }
            .refreshable { state.refreshTraffic() }
        }
    }
}

/// 字节数格式化：B / KB / MB / GB（1024 进制）。
func formatBytes(_ bytes: Int64) -> String {
    let units = ["B", "KB", "MB", "GB"]
    var value = Double(max(0, bytes))
    var unit = 0
    while value >= 1024, unit < units.count - 1 {
        value /= 1024
        unit += 1
    }
    if unit == 0 { return "\(Int64(value)) B" }
    return String(format: "%.1f %@", value, units[unit])
}

struct SettingsView: View {
    var body: some View {
        NavigationStack {
            List {
                Section("关于") {
                    LabeledContent("版本", value: "0.1.0 MVP")
                    Text("参照 Surge 通用形态自研的开源式实现，未使用 Surge 的商标、图标或专有代码。")
                        .font(.footnote).foregroundStyle(.secondary)
                }
                Section("限制") {
                    Text("MVP 以系统 HTTP/HTTPS 代理路径为主；UDP/QUIC 与完整 tun 转发需另行集成 tun2socks 类组件。")
                        .font(.footnote).foregroundStyle(.secondary)
                }
            }
            .navigationTitle("设置")
        }
    }
}
