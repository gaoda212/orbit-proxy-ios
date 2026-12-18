import SwiftUI

/// 手册审计补齐的 UI：临时规则、Which Rule、覆盖层、
/// Proxy Quality、段落搜索。液态玻璃风格与现有页面一致。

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
            } header: {
                OrbitSectionHeader(title: "新增（优先于 [Rule]）",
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
                    Text("暂无临时规则").foregroundStyle(.secondary)
                }
            } header: {
                OrbitSectionHeader(title: "临时规则",
                                   systemImage: "list.bullet",
                                   tint: .orange)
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
                if let result {
                    Text(result)
                        .font(.system(.body, design: .monospaced))
                }
            } header: {
                OrbitSectionHeader(
                    title: "Which Rule Takes a Site",
                    systemImage: "magnifyingglass", tint: .blue)
            }
        }
        .orbitListStyle(accent: .blue)
        .navigationTitle("规则查询")
    }
}

struct OverrideLayerView: View {
    @EnvironmentObject var state: AppState
    @State private var layer = OverrideLayer()
    @State private var loaded = false
    @State private var saved = false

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
                Button(saved ? "已保存" : "保存覆盖层") {
                    OverrideStore.save(layer)
                    saved = true
                }
                .liquidGlassButtonStyle(prominent: true)
            }
        }
        .orbitListStyle(accent: .purple)
        .navigationTitle("覆盖层")
        .onAppear {
            guard !loaded else { return }
            loaded = true
            layer = OverrideStore.load()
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
                OrbitSectionHeader(title: "Proxy Quality",
                                   systemImage: "gauge.with.dots.needle.50percent",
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
            ForEach(sections, id: \.self) { name in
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
        .orbitListStyle(accent: .gray)
        .navigationTitle("段落搜索")
        .searchable(text: $query, prompt: "搜索段落")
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
