import SwiftUI

/// 请求页是活动与日志的唯一管理入口：请求记录（搜索/成败过滤/
/// 详情/清空，含累计流量清零）与运行日志两个分段，设置页不再重复；
/// 顶部大玻璃胶囊切换（运行日志带条数徽标，一眼可见不藏二级）。
/// 页面可见时每 3 秒自动刷新请求记录。
/// embedded=true 时不自带 NavigationStack，供首页快捷入口 push 直达
/// 运行日志分段（initialSegment=1）。
struct LogView: View {
    var embedded = false
    @EnvironmentObject var state: AppState
    @State private var segment: Int

    init(initialSegment: Int = 0, embedded: Bool = false) {
        self.embedded = embedded
        _segment = State(initialValue: initialSegment)
    }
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
        Group {
            if embedded {
                content
            } else {
                NavigationStack { content }
            }
        }
    }

    private var content: some View {
            List {
                Section {
                    OrbitGlassSegmentedControl(
                        items: [
                            .init(title: "请求记录",
                                  systemImage: "arrow.up.arrow.down.circle",
                                  badge: failedCount),
                            .init(title: "运行日志",
                                  systemImage: "text.alignleft",
                                  badge: logEntries.isEmpty
                                      ? nil : logEntries.count),
                        ],
                        selection: $segment, tint: .orange)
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
            .onChange(of: segment) { _ in searchText = "" }
            .animation(.easeInOut(duration: 0.25), value: resultFilter)
            .navigationTitle(embedded && segment == 1 ? "运行日志" : "请求")
            .searchable(text: $searchText,
                        prompt: segment == 0 ? "搜索主机、策略或规则" : "搜索运行日志")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        state.refreshTraffic()
                        refreshLogs()
                    } label: {
                        Image(systemName: "arrow.clockwise")
                    }
                    .accessibilityLabel(segment == 0
                                        ? "刷新请求记录" : "刷新运行日志")
                }
            }
            .confirmationDialog("清空请求记录与累计流量？", isPresented: $showClearConfirm,
                                titleVisibility: .visible) {
                Button("清空记录与累计流量", role: .destructive) { state.clearTraffic() }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将删除全部请求记录，首页累计上行/下行流量一并清零。")
            }
            .sheet(item: $detailRecord) { record in
                TrafficRecordDetailView(record: record)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .onAppear {
                state.refreshTraffic()
                refreshLogs()
            }
            .refreshable { state.refreshTraffic(); refreshLogs() }
            .task {
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 3_000_000_000)
                    if Task.isCancelled { break }
                    state.refreshTraffic()
                    if segment == 1, !logPaused { refreshLogs() }
                }
            }
            .confirmationDialog("清空运行日志？",
                                isPresented: $showLogClearConfirm,
                                titleVisibility: .visible) {
                Button("清空日志", role: .destructive) {
                    OrbitLog.clear()
                    logEntries = []
                }
                Button("取消", role: .cancel) {}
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

        // 破坏性操作放列表末尾（不在导航栏），且只清请求记录与
        // 累计流量，不动运行日志；运行日志的清空在日志分段内。
        Section {
            Button(role: .destructive) {
                showClearConfirm = true
            } label: {
                Label("清空请求记录与累计流量", systemImage: "trash")
                    .lineLimit(1)
            }
            .disabled(state.trafficRecords.isEmpty
                      && state.totals.upload == 0
                      && state.totals.download == 0)
        } footer: {
            Text("只删除请求记录并清零首页累计上行/下行流量，运行日志不受影响。")
        }
    }

    @State private var logEntries: [OrbitLog.Entry] = []
    @State private var logLevelFilter: OrbitLog.Level?
    @State private var logCategoryFilter: OrbitLog.Category?
    @State private var logPaused = false
    @State private var showLogClearConfirm = false

    private var filteredLogEntries: [OrbitLog.Entry] {
        logEntries.filter { entry in
            if let logLevelFilter,
               entry.level.severity < logLevelFilter.severity {
                return false
            }
            if let logCategoryFilter, entry.category != logCategoryFilter {
                return false
            }
            if !searchText.isEmpty,
               !entry.message.localizedCaseInsensitiveContains(searchText),
               !entry.category.rawValue.contains(searchText) {
                return false
            }
            return true
        }
    }

    @ViewBuilder
    private var appLogSection: some View {
        Section {
            // 行内小操作统一胶囊高 32；五个胶囊一行放不下，
            // 分两行（过滤 / 动作）防挤压竖排。
            VStack(alignment: .leading, spacing: 8) {
                HStack(spacing: 8) {
                    Menu {
                        Button("全部级别") { logLevelFilter = nil }
                        ForEach(OrbitLog.Level.allCases, id: \.self) { level in
                            Button("\(level.rawValue) 及以上") {
                                logLevelFilter = level
                            }
                        }
                    } label: {
                        Label(logLevelFilter?.rawValue ?? "级别",
                              systemImage: "line.3.horizontal.decrease.circle")
                            .font(.footnote.weight(.semibold))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .padding(.horizontal, 12)
                            .frame(height: OrbitButtonMetrics.capsuleHeight)
                    }
                    .foregroundStyle(OrbitTheme.accent)
                    .liquidGlassCapsule(interactive: true)
                    Menu {
                        Button("全部分类") { logCategoryFilter = nil }
                        ForEach(OrbitLog.Category.allCases, id: \.self) { cat in
                            Button(cat.rawValue) { logCategoryFilter = cat }
                        }
                    } label: {
                        Label(logCategoryFilter?.rawValue ?? "分类",
                              systemImage: "tag")
                            .font(.footnote.weight(.semibold))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .padding(.horizontal, 12)
                            .frame(height: OrbitButtonMetrics.capsuleHeight)
                    }
                    .foregroundStyle(OrbitTheme.accent)
                    .liquidGlassCapsule(interactive: true)
                    Spacer()
                }
                HStack(spacing: 8) {
                    OrbitCapsuleButton(
                        title: logPaused ? "继续" : "暂停",
                        systemImage: logPaused ? "play.fill" : "pause.fill") {
                        logPaused.toggle()
                        if !logPaused { refreshLogs() }
                    }
                    ShareLink(item: OrbitLog.exportText()) {
                        Label("导出", systemImage: "square.and.arrow.up")
                            .font(.footnote.weight(.semibold))
                            .lineLimit(1)
                            .fixedSize(horizontal: true, vertical: false)
                            .padding(.horizontal, 12)
                            .frame(height: OrbitButtonMetrics.capsuleHeight)
                    }
                    .foregroundStyle(OrbitTheme.accent)
                    .liquidGlassCapsule(interactive: true)
                    OrbitCapsuleButton(title: "清空", systemImage: "trash",
                                       tint: OrbitTheme.danger) {
                        showLogClearConfirm = true
                    }
                    Spacer()
                }
            }
            .buttonStyle(.borderless)
        }
        Section {
            if filteredLogEntries.isEmpty, !logEntries.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的日志",
                               message: "换个关键词，或清除级别/分类过滤试试。",
                               tint: .gray,
                               actionTitle: "清除过滤") {
                    searchText = ""
                    logLevelFilter = nil
                    logCategoryFilter = nil
                }
            } else if filteredLogEntries.isEmpty {
                EmptyStateView(systemImage: "text.alignleft",
                               title: "暂无运行日志",
                               message: "App 与 Tunnel 的运行日志汇聚在这里（敏感信息已脱敏）。",
                               tint: .gray)
            } else {
                ForEach(filteredLogEntries) { entry in
                    logRow(entry)
                }
            }
        } header: {
            OrbitSectionHeader(title: "运行日志",
                               systemImage: "text.alignleft",
                               count: filteredLogEntries.count,
                               tint: .gray)
        } footer: {
            Text("App/Tunnel 双进程汇聚，环形保留最近日志；内存分类含扩展占用自检（上限约 50MB）。")
        }
    }

    private func logRow(_ entry: OrbitLog.Entry) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(entry.level.rawValue.uppercased())
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(levelColor(entry.level))
                KindBadge(text: entry.category.rawValue)
                Text(entry.process)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text(entry.time.formatted(date: .omitted,
                                          time: .standard))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Text(entry.message)
                .font(.system(.footnote, design: .monospaced))
                .lineSpacing(2)
                .textSelection(.enabled)
        }
        .padding(.vertical, 2)
    }

    private func levelColor(_ level: OrbitLog.Level) -> Color {
        switch level {
        case .debug: return .secondary
        case .info: return OrbitTheme.accent
        case .warn: return OrbitTheme.warning
        case .error: return OrbitTheme.danger
        }
    }

    private func refreshLogs() {
        logEntries = OrbitLog.loadEntries()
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
