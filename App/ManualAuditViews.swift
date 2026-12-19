import SwiftUI

/// 规则工具 UI：临时规则、规则查询、覆盖层、节点质量、段落搜索。
/// 入口在「配置 > 内容编辑 > 规则工具」，入口名 = 本页标题。液态玻璃风格一致。

struct TemporaryRulesView: View {
    @EnvironmentObject var state: AppState
    @State private var rules: [TemporaryRule] = []
    @State private var draft = ""
    @State private var hours = 1.0

    var body: some View {
        List {
            Section {
                TextField("DOMAIN-SUFFIX,example.com,DIRECT",
                          text: $draft)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.system(.body, design: .monospaced))
                Stepper("有效 \(Int(hours)) 小时", value: $hours,
                        in: 1...168)
                Button("添加临时规则") {
                    let raw = draft.trimmingCharacters(
                        in: .whitespaces)
                    guard !raw.isEmpty else { return }
                    rules.append(TemporaryRule(
                        raw: raw,
                        expiresAt: Date().addingTimeInterval(
                            hours * 3600)))
                    TemporaryRuleStore.save(rules)
                    draft = ""
                }
                .liquidGlassButtonStyle(prominent: true)
                .disabled(draft.trimmingCharacters(
                    in: .whitespaces).isEmpty)
            } header: {
                OrbitSectionHeader(title: "新增临时规则",
                                   systemImage: "clock.badge",
                                   tint: .orange)
            }
            Section {
                ForEach(rules) { rule in
                    VStack(alignment: .leading, spacing: 2) {
                        Text(rule.raw)
                            .font(.system(.body, design: .monospaced))
                        if let expires = rule.expiresAt {
                            Text("到期 \(expires.formatted())")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                }
                .onDelete { offsets in
                    rules.remove(atOffsets: offsets)
                    TemporaryRuleStore.save(rules)
                }
                if rules.isEmpty {
                    Text("暂无临时规则，在上方添加；到期自动失效，左滑可提前删除。")
                        .foregroundStyle(.secondary)
                }
            } header: {
                OrbitSectionHeader(title: "临时规则",
                                   systemImage: "list.bullet",
                                   count: rules.isEmpty ? nil : rules.count,
                                   tint: .orange)
            } footer: {
                Text("临时规则优先于 [Rule] 匹配，不写入配置文本。")
            }
        }
        .orbitListStyle(accent: .orange)
        .navigationTitle("临时规则")
        .onAppear { rules = TemporaryRuleStore.load() }
    }
}

struct WhichRuleView: View {
    @EnvironmentObject var state: AppState
    @State private var host = ""
    @State private var result: String?

    var body: some View {
        List {
            Section {
                TextField("example.com", text: $host)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                Button("查询命中规则") {
                    let engine = RuleEngine(profile: state.profile)
                    engine.temporaryRules =
                        TemporaryRuleStore.engineRules()
                    let decision = engine.decision(
                        host: host.trimmingCharacters(
                            in: .whitespaces),
                        port: 443,
                        context: RuleMatchContext()
                            .withCurrentNetwork())
                    result = "\(decision.rule)\n→ \(decision.node.name)"
                }
                .liquidGlassButtonStyle(prominent: true)
                .disabled(host.trimmingCharacters(
                    in: .whitespaces).isEmpty)
                if let result {
                    Text(result)
                        .font(.system(.body, design: .monospaced))
                }
            } header: {
                OrbitSectionHeader(
                    title: "规则查询",
                    systemImage: "magnifyingglass", tint: .blue)
            }
        }
        .orbitListStyle(accent: .blue)
        .navigationTitle("规则查询")
    }
}

struct OverrideLayerView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var layer = OverrideLayer()
    @State private var loadedLayer: OverrideLayer?
    @State private var loaded = false
    @State private var saved = false
    @State private var showExitConfirm = false

    private var isDirty: Bool {
        loadedLayer != nil && layer != loadedLayer
    }

    var body: some View {
        List {
            Section {
                Toggle("启用覆盖层", isOn: $layer.enabled)
                Text("自定义规则/节点/策略组独立存储，订阅更新不丢失（FlClash 覆盖层）。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            editorSection(title: "自定义规则（每行一条，插 [Rule] 顶部）",
                          text: linesBinding(\.rules))
            editorSection(title: "自定义节点（每行一条）",
                          text: linesBinding(\.proxies))
            editorSection(title: "自定义策略组（每行一条）",
                          text: linesBinding(\.groups))
            Section {
                TextEditor(text: $layer.script)
                    .frame(minHeight: 100)
                    .font(.system(.body, design: .monospaced))
                Text("override script：JS 接收 profileText，返回变换后文本。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } header: {
                OrbitSectionHeader(title: "Override Script",
                                   systemImage: "curlybraces",
                                   tint: .purple)
            }
            Section {
                Button(saved && !isDirty ? "已保存" : "保存覆盖层") {
                    OverrideStore.save(layer)
                    loadedLayer = layer
                    saved = true
                }
                .liquidGlassButtonStyle(prominent: true)
            }
        }
        .orbitListStyle(accent: .purple)
        .navigationTitle("覆盖层")
        .navigationBarBackButtonHidden(true)
        .toolbar {
            ToolbarItem(placement: .topBarLeading) {
                Button {
                    if isDirty { showExitConfirm = true } else { dismiss() }
                } label: {
                    HStack(spacing: 2) {
                        Image(systemName: "chevron.left")
                            .font(.body.weight(.semibold))
                        Text("配置")
                    }
                }
                .accessibilityLabel("返回配置")
            }
        }
        .confirmationDialog("放弃未保存的覆盖层修改？",
                            isPresented: $showExitConfirm,
                            titleVisibility: .visible) {
            Button("放弃修改", role: .destructive) { dismiss() }
            Button("继续编辑", role: .cancel) {}
        }
        .onChange(of: layer) { _ in saved = false }
        .onAppear {
            guard !loaded else { return }
            loaded = true
            layer = OverrideStore.load()
            loadedLayer = layer
        }
    }

    private func editorSection(title: String,
                               text: Binding<String>) -> some View {
        Section {
            TextEditor(text: text)
                .frame(minHeight: 80)
                .font(.system(.body, design: .monospaced))
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
        } header: {
            OrbitSectionHeader(title: title,
                               systemImage: "square.stack.3d.up",
                               tint: .purple)
        }
    }

    private func linesBinding(
        _ keyPath: WritableKeyPath<OverrideLayer, [String]>)
        -> Binding<String> {
        Binding(
            get: { layer[keyPath: keyPath].joined(separator: "\n") },
            set: {
                layer[keyPath: keyPath] = $0
                    .components(separatedBy: .newlines)
                    .map { $0.trimmingCharacters(in: .whitespaces) }
                    .filter { !$0.isEmpty }
                saved = false
            })
    }
}

struct ProxyQualityView: View {
    @EnvironmentObject var state: AppState

    var body: some View {
        let latencies = LatencyTester.loadLatencies()
        let records = TrafficStore.loadRecords()
        List {
            if state.profile.proxies.isEmpty {
                EmptyStateView(systemImage: "gauge.with.dots.needle.50percent",
                               title: "没有节点",
                               message: "在「策略」页添加节点或导入订阅后，这里显示延迟与失败率。",
                               tint: .teal)
            }
            Section {
                ForEach(state.profile.proxies) { node in
                    let nodeRecords = records.filter {
                        $0.policy == node.name
                    }
                    let failures = nodeRecords.filter(\.failed).count
                    let quality = nodeRecords.isEmpty
                        ? 0.0
                        : 1.0 - Double(failures)
                            / Double(nodeRecords.count)
                    VStack(alignment: .leading, spacing: 4) {
                        HStack {
                            Text(node.name)
                            Spacer()
                            Text(latencies[node.name].map {
                                "\($0) ms"
                            } ?? "未测速")
                                .foregroundStyle(.secondary)
                                .font(.caption)
                        }
                        ProgressView(value: quality)
                            .tint(quality > 0.8 ? .green
                                  : quality > 0.5 ? .orange : .red)
                        Text("请求 \(nodeRecords.count) · 失败 \(failures)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                }
            } header: {
                OrbitSectionHeader(title: "节点质量",
                                   systemImage: "gauge.with.dots.needle.50percent",
                                   count: state.profile.proxies.isEmpty
                                       ? nil : state.profile.proxies.count,
                                   tint: .teal)
            }
        }
        .orbitListStyle(accent: .teal)
        .navigationTitle("节点质量")
    }
}

struct SectionSearchView: View {
    @EnvironmentObject var state: AppState
    @State private var query = ""

    private static let knownSections = [
        "General", "Proxy", "Proxy Group", "Rule", "Host",
        "URL Rewrite", "Header Rewrite", "Body Rewrite",
        "Map Local", "MITM", "Keystore", "SSID Setting",
        "Script", "Panel", "Ponte", "Port Forwarding",
        "IP Rewrite", "Testing", "DHCP", "Snell Server",
        "MTProto", "DNS Server", "DNS Rule",
    ]

    var body: some View {
        let existing = Set(LocalAPIExtra.sections(
            of: state.profileText).map { $0.name.lowercased() })
        let sections = Self.knownSections.filter {
            query.isEmpty
                || $0.lowercased().contains(query.lowercased())
        }
        List {
            if sections.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的段落",
                               message: "换个段落名，或清除搜索查看全部段落。",
                               tint: .gray,
                               actionTitle: "清除搜索") { query = "" }
            } else {
                Section {
                    ForEach(sections, id: \.self) { name in
                        NavigationLink {
                            destination(for: name)
                        } label: {
                            HStack {
                                Text("[\(name)]")
                                    .font(.system(.body, design: .monospaced))
                                Spacer()
                                Text(existing.contains(name.lowercased())
                                     ? "已存在" : "空段落")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: "段落",
                                       systemImage: "text.magnifyingglass",
                                       count: sections.count, tint: .gray)
                } footer: {
                    Text("点按段落跳转到对应编辑页；没有专用编辑页的段落打开「编辑配置」定位文本。")
                }
            }
        }
        .orbitListStyle(accent: .gray)
        .navigationTitle("段落搜索")
        .searchable(text: $query, prompt: "搜索段落")
    }

    /// 段落 -> 编辑页（与「配置 > 内容编辑」同一批目标页，搜索只是索引）。
    @ViewBuilder
    private func destination(for name: String) -> some View {
        switch name {
        case "General":
            GeneralSettingsEditorView()
        case "Proxy", "Proxy Group":
            ProxyListView(embedded: true)
        case "Rule":
            RuleListView()
        case "Host":
            HostEditorListView()
        case "URL Rewrite":
            SectionEntriesView(
                title: "URL 重写", section: "URL Rewrite",
                systemImage: "link", tint: .teal,
                example: "^https?://example\\.com/old https://example.com/new 302",
                footer: "格式：URL正则 替换地址 动作（302/307/reject/reject-200 等）。")
        case "Header Rewrite":
            SectionEntriesView(
                title: "Header 重写", section: "Header Rewrite",
                systemImage: "text.badge.plus", tint: .teal,
                example: "http-request ^https?://example\\.com header-add X-Test value",
                footer: "格式：阶段 URL正则 操作 头名 [值]，操作为 header-add/header-del/header-replace。")
        case "Body Rewrite":
            SectionEntriesView(
                title: "Body 重写", section: "Body Rewrite",
                systemImage: "doc.text.magnifyingglass", tint: .teal,
                example: "http-response ^https://example\\.com value abc",
                footer: "格式：阶段 URL正则 查找正则 替换文本；支持 http-response-jq 变体。")
        case "Map Local":
            MapLocalEditorListView()
        case "MITM":
            MITMEditorView()
        case "Keystore":
            SectionEntriesView(
                title: "密钥库", section: "Keystore",
                systemImage: "key.fill", tint: .orange,
                example: "my-cert = <base64>",
                footer: "证书/密钥条目；敏感值请勿提交公开仓库。",
                allowToggle: false, allowReorder: false)
        case "SSID Setting":
            SectionEntriesView(
                title: "SSID 策略", section: "SSID Setting",
                systemImage: "wifi", tint: .blue,
                example: "HomeWiFi = Proxy",
                footer: "按 Wi-Fi SSID 切换策略（iOS 取 SSID 受限，见校验警告）。",
                allowToggle: false, allowReorder: false)
        case "Script":
            ScriptEditorListView()
        case "Panel":
            PanelEditorListView()
        case "IP Rewrite":
            SectionEntriesView(
                title: "IP 改写", section: "IP Rewrite",
                systemImage: "arrow.left.arrow.right", tint: .cyan,
                example: "1.2.3.4 = 5.6.7.8",
                footer: "目标 IP 字面量改写，可带端口。")
        default:
            ProfileEditView()
        }
    }
}

/// 请求详情动作：Copy as cURL / Share HAR（脱敏）。
enum RequestDetailActions {
    static func curl(for record: TrafficRecord) -> String {
        "curl -x http://127.0.0.1:6152 "
            + "https://\(record.host):\(record.port)/"
    }

    static func har(for records: [TrafficRecord]) -> String {
        let entries = records.map { record in
            [
                "startedDateTime": ISO8601DateFormatter()
                    .string(from: record.time),
                "request": [
                    "method": "CONNECT",
                    "url": "https://\(record.host):\(record.port)/",
                    "headers": [] as [[String: String]],
                ] as [String: Any],
                "response": [
                    "status": record.failed ? 502 : 200,
                    "headers": [] as [[String: String]],
                ] as [String: Any],
                "comment": "\(record.rule) → \(record.policy)",
            ] as [String: Any]
        }
        let har: [String: Any] = [
            "log": [
                "version": "1.2",
                "creator": ["name": "Orbit", "version": "0.1.0"],
                "entries": entries,
            ] as [String: Any],
        ]
        let data = (try? JSONSerialization.data(
            withJSONObject: har, options: [.prettyPrinted]))
            ?? Data()
        return String(decoding: data, as: UTF8.self)
    }
}
