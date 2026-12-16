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

// MARK: - 首页：连接开关 + 当前策略 + 流量概览（占位）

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
                    // TODO: Tunnel 侧通过 App Group 回写计数后在此展示；MVP 为占位。
                    LabeledContent("上传", value: "—")
                    LabeledContent("下载", value: "—")
                    LabeledContent("连接数", value: "—")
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
                    Section("\(group.name)（\(group.kind.rawValue)）") {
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
                                    }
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
                        }
                    }
                }
            }
            .navigationTitle("代理")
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
    var body: some View {
        NavigationStack {
            List(state.logs, id: \.self) { line in
                Text(line).font(.system(.footnote, design: .monospaced))
            }
            .navigationTitle("日志")
            .overlay {
                if state.logs.isEmpty {
                    Text("暂无日志（Tunnel 日志回写为后续工作）").foregroundStyle(.secondary)
                }
            }
        }
    }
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
