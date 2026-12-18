import SwiftUI

/// 请求页：请求日志（搜索/成败过滤/详情/清空）与 App 日志两个分段。
/// 页面可见时每 3 秒自动刷新请求记录。
struct LogView: View {
    @EnvironmentObject var state: AppState
    @State private var segment = 0
    @State private var searchText = ""
    @State private var resultFilter = 0   // 0 全部 / 1 成功 / 2 失败
    @State private var showClearConfirm = false
    @State private var detailRecord: TrafficRecord?

    private var failedCount: Int {
        state.trafficRecords.filter(\.failed).count
    }

    private var filteredRecords: [TrafficRecord] {
        state.trafficRecords.filter { record in
            if resultFilter == 1, record.failed { return false }
            if resultFilter == 2, !record.failed { return false }
            if !searchText.isEmpty,
               !record.host.localizedCaseInsensitiveContains(searchText),
               !record.policy.localizedCaseInsensitiveContains(searchText),
               !record.rule.localizedCaseInsensitiveContains(searchText) {
                return false
            }
            return true
        }
    }

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Picker("日志类型", selection: $segment) {
                        Text("请求记录").tag(0)
                        Text("App 日志").tag(1)
                    }
                    .pickerStyle(.segmented)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 2, trailing: 16))
                    .listRowSeparator(.hidden)
                }

                if segment == 0 {
                    requestSections
                } else {
                    appLogSection
                }
            }
            .orbitListStyle(accent: .orange)
            .animation(.easeInOut(duration: 0.25), value: segment)
            .animation(.easeInOut(duration: 0.25), value: resultFilter)
            .navigationTitle("请求")
            .searchable(text: $searchText,
                        prompt: segment == 0 ? "搜索主机、策略或规则" : "搜索 App 日志")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    // 清空只作用于请求记录，App 日志分段不显示，避免误清流量。
                    if segment == 0 {
                        Button("清空") { showClearConfirm = true }
                            .disabled(state.trafficRecords.isEmpty
                                      && state.totals.upload == 0
                                      && state.totals.download == 0)
                    }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        state.refreshTraffic()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .accessibilityLabel("刷新请求记录")
                }
            }
            .confirmationDialog("清空请求日志？", isPresented: $showClearConfirm,
                                titleVisibility: .visible) {
                Button("清空日志与累计流量", role: .destructive) { state.clearTraffic() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将删除全部请求记录，首页累计上行/下行流量一并清零。")
            }
            .sheet(item: $detailRecord) { record in
                TrafficRecordDetailView(record: record)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .onAppear { state.refreshTraffic() }
            .refreshable { state.refreshTraffic() }
            .task {
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 3_000_000_000)
                    if Task.isCancelled { break }
                    state.refreshTraffic()
                }
            }
        }
    }

    @ViewBuilder
    private var requestSections: some View {
        Section {
            Picker("结果", selection: $resultFilter) {
                Text("全部").tag(0)
                Text("成功").tag(1)
                Text("失败").tag(2)
            }
            .pickerStyle(.segmented)
            HStack(spacing: 14) {
                Label("↑ \(formatBytes(state.totals.upload))", systemImage: "arrow.up")
                    .foregroundStyle(OrbitTheme.upload)
                Label("↓ \(formatBytes(state.totals.download))", systemImage: "arrow.down")
                    .foregroundStyle(OrbitTheme.download)
                Spacer()
                Text("失败 \(failedCount) / 共 \(state.trafficRecords.count)")
                    .foregroundStyle(failedCount > 0 ? OrbitTheme.danger : .secondary)
                    .fontWeight(failedCount > 0 ? .semibold : .regular)
            }
            .font(.caption.monospacedDigit())
            .contentTransition(.numericText())
            .accessibilityElement(children: .combine)
        }

        Section {
            if state.trafficRecords.isEmpty {
                EmptyStateView(systemImage: "tray",
                               title: "暂无请求记录",
                               message: "开启连接并产生流量后，请求会出现在这里。",
                               tint: .orange)
            } else if filteredRecords.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的记录",
                               message: "换个关键词或结果过滤试试。",
                               tint: .orange,
                               actionTitle: "清除过滤") {
                    searchText = ""
                    resultFilter = 0
                }
            } else {
                ForEach(filteredRecords) { record in
                    Button {
                        detailRecord = record
                    } label: {
                        TrafficRecordRow(record: record)
                    }
                    .buttonStyle(.plain)
                }
            }
        } header: {
            OrbitSectionHeader(title: "请求记录",
                               systemImage: "arrow.up.arrow.down.circle",
                               count: filteredRecords.count,
                               tint: .orange)
        }
    }

    private var filteredLogs: [String] {
        guard !searchText.isEmpty else { return state.logs }
        return state.logs.filter {
            $0.localizedCaseInsensitiveContains(searchText)
        }
    }

    @ViewBuilder
    private var appLogSection: some View {
        Section {
            if state.logs.isEmpty {
                EmptyStateView(systemImage: "text.alignleft",
                               title: "暂无日志",
                               message: "App 运行日志会显示在这里。",
                               tint: .gray)
            } else if filteredLogs.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的日志",
                               message: "换个关键词试试。",
                               tint: .gray,
                               actionTitle: "清除搜索") { searchText = "" }
            } else {
                ForEach(Array(filteredLogs.enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.system(.footnote, design: .monospaced))
                        .lineSpacing(2)
                        .padding(.vertical, 1)
                        .textSelection(.enabled)
                }
            }
        } header: {
            OrbitSectionHeader(title: "App 日志",
                               systemImage: "text.alignleft",
                               count: filteredLogs.count,
                               tint: .gray)
        }
    }
}

/// 单条请求详情。
struct TrafficRecordDetailView: View {
    @Environment(\.dismiss) private var dismiss
    let record: TrafficRecord

    var body: some View {
        NavigationStack {
            List {
                Section {
                    HStack(spacing: 14) {
                        ZStack {
                            Circle()
                                .fill((record.failed ? OrbitTheme.danger
                                                     : OrbitTheme.success)
                                    .opacity(0.14))
                            Image(systemName: record.failed ? "xmark" : "checkmark")
                                .font(.title3.weight(.bold))
                                .foregroundStyle(record.failed
                                                 ? OrbitTheme.danger
                                                 : OrbitTheme.success)
                        }
                        .frame(width: 52, height: 52)
                        VStack(alignment: .leading, spacing: 5) {
                            Text(record.host)
                                .font(.headline)
                                .lineLimit(2)
                                .truncationMode(.middle)
                            HStack(spacing: 6) {
                                PolicyPill(policy: record.policy)
                                Text(record.failed ? "失败" : "成功")
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(record.failed
                                                     ? OrbitTheme.danger
                                                     : OrbitTheme.success)
                            }
                        }
                        Spacer()
                    }
                    .padding(16)
                    .frame(maxWidth: 760, alignment: .leading)
                    .orbitCard(tint: (record.failed ? OrbitTheme.danger
                                                    : OrbitTheme.success)
                        .opacity(0.25))
                    .frame(maxWidth: .infinity)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                              bottom: 6, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                }
                Section {
                    LabeledContent("主机", value: record.host)
                    LabeledContent("端口", value: String(record.port))
                    LabeledContent("时间", value: record.time.formatted(
                        date: .abbreviated, time: .standard))
                    HStack {
                        Text("结果")
                        Spacer()
                        Label(record.failed ? "失败" : "成功",
                              systemImage: record.failed ? "xmark.circle.fill" : "checkmark.circle.fill")
                            .foregroundStyle(record.failed ? OrbitTheme.danger
                                                           : OrbitTheme.success)
                    }
                } header: {
                    OrbitSectionHeader(title: "请求",
                                       systemImage: "arrow.up.arrow.down.circle",
                                       tint: .orange)
                }
                Section {
                    HStack {
                        Text("策略")
                        Spacer()
                        PolicyPill(policy: record.policy)
                    }
                    LabeledContent("命中规则", value: record.rule)
                } header: {
                    OrbitSectionHeader(title: "分流",
                                       systemImage: "arrow.triangle.branch",
                                       tint: OrbitTheme.accent)
                }
                Section {
                    HStack {
                        OrbitIconLabel(title: "上行", systemImage: "arrow.up",
                                       tint: OrbitTheme.upload)
                        Spacer()
                        Text(formatBytes(record.upload))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                    HStack {
                        OrbitIconLabel(title: "下行", systemImage: "arrow.down",
                                       tint: OrbitTheme.download)
                        Spacer()
                        Text(formatBytes(record.download))
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                } header: {
                    OrbitSectionHeader(title: "流量",
                                       systemImage: "chart.bar.fill",
                                       tint: OrbitTheme.download)
                }
            }
            .orbitListStyle(accent: .orange)
            .navigationTitle("请求详情")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}
