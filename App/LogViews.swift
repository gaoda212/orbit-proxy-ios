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
                        Text("请求").tag(0)
                        Text("App 日志").tag(1)
                    }
                    .pickerStyle(.segmented)
                    .listRowBackground(Color.clear)
                    .listRowInsets(EdgeInsets(top: 4, leading: 0, bottom: 4, trailing: 0))
                }

                if segment == 0 {
                    requestSections
                } else {
                    appLogSection
                }
            }
            .navigationTitle("请求")
            .searchable(text: $searchText, prompt: "搜索主机、策略或规则")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("清空") { showClearConfirm = true }
                        .disabled(state.trafficRecords.isEmpty
                                  && state.totals.upload == 0
                                  && state.totals.download == 0)
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        state.refreshTraffic()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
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
            HStack {
                Label("↑ \(formatBytes(state.totals.upload))", systemImage: "arrow.up")
                    .foregroundStyle(.orange)
                Label("↓ \(formatBytes(state.totals.download))", systemImage: "arrow.down")
                    .foregroundStyle(.green)
                Spacer()
                Text("失败 \(state.trafficRecords.filter(\.failed).count) / 共 \(state.trafficRecords.count)")
                    .foregroundStyle(.secondary)
            }
            .font(.caption.monospacedDigit())
        }

        Section("请求记录（\(filteredRecords.count)）") {
            if state.trafficRecords.isEmpty {
                EmptyStateView(systemImage: "tray",
                               title: "暂无请求记录",
                               message: "开启连接并产生流量后，请求会出现在这里。")
            } else if filteredRecords.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的记录",
                               message: "换个关键词或结果过滤试试。")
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
        }
    }

    @ViewBuilder
    private var appLogSection: some View {
        Section("App 日志（\(state.logs.count)）") {
            if state.logs.isEmpty {
                Text("暂无日志").foregroundStyle(.secondary)
            } else {
                ForEach(Array(state.logs.enumerated()), id: \.offset) { _, line in
                    Text(line)
                        .font(.system(.footnote, design: .monospaced))
                        .textSelection(.enabled)
                }
            }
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
                Section("请求") {
                    LabeledContent("主机", value: record.host)
                    LabeledContent("端口", value: String(record.port))
                    LabeledContent("时间", value: record.time.formatted(
                        date: .abbreviated, time: .standard))
                    HStack {
                        Text("结果")
                        Spacer()
                        Label(record.failed ? "失败" : "成功",
                              systemImage: record.failed ? "xmark.circle.fill" : "checkmark.circle.fill")
                            .foregroundStyle(record.failed ? .red : .green)
                    }
                }
                Section("分流") {
                    HStack {
                        Text("策略")
                        Spacer()
                        PolicyPill(policy: record.policy)
                    }
                    LabeledContent("命中规则", value: record.rule)
                }
                Section("流量") {
                    LabeledContent("上行", value: formatBytes(record.upload))
                    LabeledContent("下行", value: formatBytes(record.download))
                }
            }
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
