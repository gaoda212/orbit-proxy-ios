import SwiftUI

/// 规则工具 UI：覆盖层、节点质量（段落搜索已合并进
/// 配置 > 内容编辑的单一可搜索目录）。临时规则/路由解释见 ExplainRouteViews。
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
                LabeledContent("我的修改",
                               value: "规则 \(layer.rules.count) · 节点 \(layer.proxies.count) · 组 \(layer.groups.count)")
                Text("这一层单独存储，订阅更新不会覆盖；清除后恢复订阅原文。")
                    .font(.footnote).foregroundStyle(.secondary)
                Button("清除我的修改", role: .destructive) {
                    layer = OverrideLayer()
                    OverrideStore.save(layer)
                    loadedLayer = layer
                    saved = true
                }
            } header: {
                OrbitSectionHeader(title: "订阅叠加修改层",
                                   systemImage: "square.stack.3d.up.fill",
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
                        Text("内容编辑")
                    }
                }
                .accessibilityLabel("返回内容编辑")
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
    @State private var renderLimit = OrbitListPaging.nodePageSize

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
                        renderLimit += OrbitListPaging.nodePageSize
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
