import SwiftUI

/// 规则工具 UI：覆盖层、节点质量、段落搜索。临时规则/路由解释见 ExplainRouteViews。
/// 入口在「配置 > 内容编辑 > 规则工具」，入口名 = 本页标题。液态玻璃风格一致。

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
                .orbitPrimaryButton()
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
    @EnvironmentObject var traffic: TrafficState
    @State private var renderLimit = 100

    /// 按策略聚合请求/失败数。ViewBuilder 里不能写 for 循环，
    /// 聚合放计算属性；只读已发布的内存记录，不做 IO。
    private var stats: [String: (total: Int, failed: Int)] {
        var result: [String: (total: Int, failed: Int)] = [:]
        for record in traffic.records {
            var entry = result[record.policy] ?? (0, 0)
            entry.total += 1
            if record.failed { entry.failed += 1 }
            result[record.policy] = entry
        }
        return result
    }

    var body: some View {
        // 延迟/记录都用已发布的内存状态：旧实现每次 body 重算
        // 都同步读 UserDefaults + flock 读文件解码 500 条记录，
        // 且逐节点 filter 全部记录（O(节点×记录)），滑动即卡。
        let latencies = state.latencies
        let stats = stats
        List {
            if state.profile.proxies.isEmpty {
                EmptyStateView(systemImage: "gauge.with.dots.needle.50percent",
                               title: "没有节点",
                               message: "在「策略」页添加节点或导入订阅后，这里显示延迟与失败率。",
                               tint: .teal)
            }
            Section {
                ForEach(state.profile.proxies.prefix(renderLimit)) { node in
                    let entry = stats[node.name] ?? (0, 0)
                    let failures = entry.failed
                    let quality = entry.total == 0
                        ? 0.0
                        : 1.0 - Double(failures)
                            / Double(entry.total)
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
                        Text("请求 \(entry.total) · 失败 \(failures)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .contentShape(Rectangle())
                    // 长按复制 Proxy 行，与策略页节点行同口径。
                    .contextMenu { CopyProxyLineMenuItems(node: node) }
                }
                if state.profile.proxies.count > renderLimit {
                    OrbitShowMoreButton(
                        shown: renderLimit,
                        total: state.profile.proxies.count) {
                        renderLimit += 100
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
                footer: "格式：URL正则 替换地址 动作（302/307/reject/reject-200 等）。替换地址支持 $1 捕获与 {{{GATEWAY_ADDRESS}}}（当前默认网关，取不到时占位保留）。")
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
                footer: "证书/密钥条目；列表已遮罩显示，点按条目编辑原文；敏感值请勿提交公开仓库。",
                allowToggle: false, allowReorder: false,
                maskValues: true)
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
        case "MTProto":
            SectionEntriesView(
                title: "MTProto", section: "MTProto",
                systemImage: "paperplane.fill", tint: .indigo,
                example: "port = 8443\nsecret = dd<32位hex>",
                footer: "内置 MTProto 服务端：必填 port 与 secret（32 位 hex，可 dd 前缀；ee FakeTLS 不支持）；可选 interface / ipv6 / dc-config-url / enabled。列表已遮罩 secret；改后需重启连接生效。",
                allowToggle: false, allowReorder: false,
                maskValues: true)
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

/// 请求详情动作：Copy as cURL / Share HAR（脱敏：不含请求头、
/// body 与凭据，只含主机/端口/规则/策略/字节数）。
/// 入口在「请求 > 请求详情 > 导出」。
enum RequestDetailActions {
    /// 记录只有主机/端口（CONNECT 语义）：443 按 https、
    /// 80 按 http，其余按 https 拼 URL（curl 经本地代理
    /// 发 CONNECT 复现分流，不保证与原请求方法/路径一致）。
    static func url(for record: TrafficRecord) -> String {
        let scheme = record.port == 80 ? "http" : "https"
        let host = record.host.contains(":")
            && !record.host.hasPrefix("[")
            ? "[\(record.host)]" : record.host
        return "\(scheme)://\(host):\(record.port)/"
    }

    static func curl(for record: TrafficRecord) -> String {
        // 单引号包裹并转义内部单引号，主机名含特殊字符
        // 时粘贴到终端也不会被 shell 拆词/执行。
        let quoted = url(for: record)
            .replacingOccurrences(of: "'", with: "'\\''")
        return "curl -x http://127.0.0.1:6152 '\(quoted)'"
    }

    static func har(for records: [TrafficRecord]) -> String {
        let formatter = ISO8601DateFormatter()
        let entries = records.map { record in
            [
                "startedDateTime": formatter.string(from: record.time),
                "time": 0,
                "request": [
                    "method": "CONNECT",
                    "url": url(for: record),
                    "httpVersion": "HTTP/1.1",
                    "headers": [] as [[String: String]],
                    "queryString": [] as [[String: String]],
                    "headersSize": -1,
                    "bodySize": Int(record.upload),
                ] as [String: Any],
                "response": [
                    "status": record.failed ? 502 : 200,
                    "statusText": record.failed ? "Bad Gateway" : "OK",
                    "httpVersion": "HTTP/1.1",
                    "headers": [] as [[String: String]],
                    "content": [
                        "size": Int(record.download),
                        "mimeType": "application/octet-stream",
                    ] as [String: Any],
                    "headersSize": -1,
                    "bodySize": Int(record.download),
                ] as [String: Any],
                "cache": [:] as [String: Any],
                "timings": ["send": 0, "wait": 0, "receive": 0],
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
            withJSONObject: har,
            options: [.prettyPrinted, .sortedKeys])) ?? Data()
        return String(decoding: data, as: UTF8.self)
    }
}
