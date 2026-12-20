import SwiftUI
import UIKit

/// 请求页是活动与日志的唯一管理入口：请求记录（搜索/成败过滤/
/// 详情/清空，含累计流量清零）与运行日志两个分段，设置页不再重复；
/// 顶部大玻璃胶囊切换（运行日志带条数徽标，一眼可见不藏二级）。
/// 页面可见时每 3 秒自动刷新请求记录。
/// embedded=true 时不自带 NavigationStack，供 push 直达
/// 运行日志分段（initialSegment=1）。
struct LogView: View {
    var embedded = false
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState
    @State private var segment: Int

    init(initialSegment: Int = 0, embedded: Bool = false) {
        self.embedded = embedded
        _segment = State(initialValue: initialSegment)
    }
    @State private var searchText = ""
    @State private var resultFilter = 0   // 0 全部 / 1 成功 / 2 失败
    @State private var showClearConfirm = false
    @State private var detailRecord: TrafficRecord?
    /// 渲染上限（分页）：记录最多 500 条、日志最多 2000 条，
    /// 一次全量进 List 是滑动卡顿来源；先渲染一页，
    /// 底部「显示更多」逐页展开。过滤/搜索变化时重置。
    @State private var recordRenderLimit = 100
    @State private var logRenderLimit = 200
    /// 滚动冻结（借鉴 Reka 的 live 列表模式）：用户开始
    /// 滚动即冻结自动刷新，列表不再在手指下跳动/重排；
    /// 点顶部横幅恢复 live 并立即刷新一次。
    @State private var liveFrozen = false
    @State private var exportItem: ExportTextItem?

    private var failedCount: Int { traffic.failedCount }

    private var filteredRecords: [TrafficRecord] {
        traffic.records.filter { record in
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

    /// 过滤结果备忘：body 会因 AppState 无关发布（日志、
    /// 测速状态等）重算，键不变时不重过滤 500 条记录 /
    /// 2000 条日志；且只算当前分段的那一份，另一分段
    /// 不再陪跑（旧实现两份都算）。
    private final class FilterCache {
        var recordsKey: RecordsKey?
        var records: [TrafficRecord] = []
        var logsKey: LogsKey?
        var logs: [OrbitLog.Entry] = []
    }

    private struct RecordsKey: Equatable {
        var version: Int
        var search: String
        var resultFilter: Int
    }

    private struct LogsKey: Equatable {
        var version: Int
        var search: String
        var level: String?
        var category: String?
    }

    @State private var filterCache = FilterCache()
    @State private var logEntriesVersion = 0

    private var memoizedRecords: [TrafficRecord] {
        let key = RecordsKey(version: traffic.recordsVersion,
                             search: searchText,
                             resultFilter: resultFilter)
        if filterCache.recordsKey == key { return filterCache.records }
        let value = filteredRecords
        filterCache.recordsKey = key
        filterCache.records = value
        return value
    }

    private var memoizedLogs: [OrbitLog.Entry] {
        let key = LogsKey(version: logEntriesVersion,
                          search: searchText,
                          level: logLevelFilter?.rawValue,
                          category: logCategoryFilter?.rawValue)
        if filterCache.logsKey == key { return filterCache.logs }
        let value = filteredLogEntries
        filterCache.logsKey = key
        filterCache.logs = value
        return value
    }

    private var content: some View {
        if segment == 0 {
            content(records: memoizedRecords, logs: [])
        } else {
            content(records: [], logs: memoizedLogs)
        }
    }

    private func content(records: [TrafficRecord],
                         logs: [OrbitLog.Entry]) -> some View {
            List {
                Section {
                    OrbitGlassSegmentedControl(
                        items: [
                            // 请求记录徽标 = 失败数（红色警示），
                            // 运行日志徽标 = 总条数。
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

                if liveFrozen {
                    Section {
                        Button {
                            liveFrozen = false
                            state.refreshTraffic()
                            if segment == 1 { refreshLogs() }
                        } label: {
                            HStack(spacing: 8) {
                                Image(systemName: "pause.circle.fill")
                                    .foregroundStyle(OrbitTheme.warning)
                                Text("已冻结实时更新 · 点按恢复")
                                    .font(.subheadline.weight(.semibold))
                                    .foregroundStyle(.primary)
                                Spacer()
                                Image(systemName: "play.circle")
                                    .foregroundStyle(OrbitTheme.accent)
                            }
                            .frame(minHeight:
                                OrbitButtonMetrics.secondaryHeight)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .listRowBackground(
                            OrbitTheme.warning.opacity(0.12))
                    }
                }
                if segment == 0 {
                    requestSections(records)
                } else {
                    appLogSection(logs)
                }
            }
            .orbitListStyle(accent: .orange)
            // 滚动即冻结 live 刷新（与 List 滚动手势并行识别，
            // 不拦截滚动本身）；恢复靠顶部横幅点按。
            .simultaneousGesture(
                DragGesture(minimumDistance: 12)
                    .onChanged { _ in
                        if !liveFrozen { liveFrozen = true }
                    })
            .onChange(of: segment) { _ in
                searchText = ""
                recordRenderLimit = 100
                logRenderLimit = 200
            }
            .onChange(of: searchText) { _ in
                recordRenderLimit = 100
                logRenderLimit = 200
            }
            .onChange(of: resultFilter) { _ in
                recordRenderLimit = 100
            }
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
                    // 冻结（滚动中）或日志暂停时不刷新，
                    // 列表内容在手指下保持不动。
                    if liveFrozen { continue }
                    state.refreshTraffic()
                    if segment == 1, !logPaused { refreshLogs() }
                }
            }
            .sheet(item: $exportItem) { item in
                NavigationStack {
                    ScrollView {
                        Text(item.text)
                            .font(.system(.caption, design: .monospaced))
                            .textSelection(.enabled)
                            .frame(maxWidth: .infinity,
                                   alignment: .leading)
                            .padding()
                    }
                    .navigationTitle("导出运行日志")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            ShareLink(item: item.text) {
                                Label("分享", systemImage: "square.and.arrow.up")
                            }
                        }
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("完成") { exportItem = nil }
                        }
                    }
                }
            }
            .confirmationDialog("清空运行日志？",
                                isPresented: $showLogClearConfirm,
                                titleVisibility: .visible) {
                Button("清空日志", role: .destructive) {
                    OrbitLog.clear()
                    logEntries = []
                    logEntriesVersion += 1
                }
                Button("取消", role: .cancel) {}
            }
    }

    @ViewBuilder
    private func requestSections(_ records: [TrafficRecord]) -> some View {
        Section {
            // 分段档统一 44（OrbitGlassSegmentedControl），
            // 与页顶请求/日志分段同口径。
            OrbitGlassSegmentedControl(
                items: [.init(title: "全部"),
                        .init(title: "成功"),
                        .init(title: "失败")],
                selection: $resultFilter, tint: .orange)
            HStack(spacing: 14) {
                Label("↑ \(formatBytes(traffic.totals.upload))", systemImage: "arrow.up")
                    .foregroundStyle(OrbitTheme.upload)
                Label("↓ \(formatBytes(traffic.totals.download))", systemImage: "arrow.down")
                    .foregroundStyle(OrbitTheme.download)
                Spacer()
                Text("失败 \(failedCount) / 共 \(traffic.records.count)")
                    .foregroundStyle(failedCount > 0 ? OrbitTheme.danger : .secondary)
                    .fontWeight(failedCount > 0 ? .semibold : .regular)
            }
            .font(.caption.monospacedDigit())
            .contentTransition(.numericText())
            .accessibilityElement(children: .combine)
        }

        Section {
            if traffic.records.isEmpty {
                EmptyStateView(systemImage: "tray",
                               title: "暂无请求记录",
                               message: "开启连接并产生流量后，请求会出现在这里。",
                               tint: .orange)
            } else if records.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的记录",
                               message: "换个关键词或结果过滤试试。",
                               tint: .orange,
                               actionTitle: "清除过滤") {
                    searchText = ""
                    resultFilter = 0
                }
            } else {
                ForEach(records.prefix(recordRenderLimit)) { record in
                    Button {
                        detailRecord = record
                    } label: {
                        TrafficRecordRow(record: record).equatable()
                    }
                    .buttonStyle(.plain)
                }
                if records.count > recordRenderLimit {
                    Button {
                        recordRenderLimit += 100
                    } label: {
                        Text("显示更多（已显示 \(recordRenderLimit) / \(records.count)）")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity,
                                   minHeight: OrbitButtonMetrics.secondaryHeight)
                    }
                }
            }
        } header: {
            OrbitSectionHeader(title: "请求记录",
                               systemImage: "arrow.up.arrow.down.circle",
                               count: records.count,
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
            .disabled(traffic.records.isEmpty
                      && traffic.totals.upload == 0
                      && traffic.totals.download == 0)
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
    private func appLogSection(_ logs: [OrbitLog.Entry]) -> some View {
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
                            .orbitCapsuleLabel()
                    }
                    Menu {
                        Button("全部分类") { logCategoryFilter = nil }
                        ForEach(OrbitLog.Category.allCases, id: \.self) { cat in
                            Button(cat.rawValue) { logCategoryFilter = cat }
                        }
                    } label: {
                        Label(logCategoryFilter?.rawValue ?? "分类",
                              systemImage: "tag")
                            .orbitCapsuleLabel()
                    }
                    Spacer()
                }
                HStack(spacing: 8) {
                    OrbitCapsuleButton(
                        title: logPaused ? "继续" : "暂停",
                        systemImage: logPaused ? "play.fill" : "pause.fill") {
                        logPaused.toggle()
                        if !logPaused { refreshLogs() }
                    }
                    // 导出文本点按时后台生成：旧实现 ShareLink
                    // 参数在每次 body 求值时同步读文件+格式化
                    // 最多 5000 条日志，是日志页卡顿重灾区。
                    Button {
                        Task {
                            let text = await Task.detached(
                                priority: .utility) {
                                OrbitLog.exportText()
                            }.value
                            exportItem = ExportTextItem(text: text)
                        }
                    } label: {
                        Label("导出", systemImage: "square.and.arrow.up")
                            .orbitCapsuleLabel()
                    }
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
            if logs.isEmpty, !logEntries.isEmpty {
                EmptyStateView(systemImage: "magnifyingglass",
                               title: "没有匹配的日志",
                               message: "换个关键词，或清除级别/分类过滤试试。",
                               tint: .gray,
                               actionTitle: "清除过滤") {
                    searchText = ""
                    logLevelFilter = nil
                    logCategoryFilter = nil
                }
            } else if logs.isEmpty {
                EmptyStateView(systemImage: "text.alignleft",
                               title: "暂无运行日志",
                               message: "App 与 Tunnel 的运行日志汇聚在这里（敏感信息已脱敏）。",
                               tint: .gray)
            } else {
                ForEach(logs.prefix(logRenderLimit)) { entry in
                    // Equatable 行：3 秒轮询新增日志时，
                    // 未变的 200 行不重算 body。
                    LogEntryRow(entry: entry).equatable()
                }
                if logs.count > logRenderLimit {
                    Button {
                        logRenderLimit += 200
                    } label: {
                        Text("显示更多（已显示 \(logRenderLimit) / \(logs.count)）")
                            .font(.subheadline.weight(.semibold))
                            .frame(maxWidth: .infinity,
                                   minHeight: OrbitButtonMetrics.secondaryHeight)
                    }
                }
            }
        } header: {
            OrbitSectionHeader(title: "运行日志",
                               systemImage: "text.alignleft",
                               count: logs.count,
                               tint: .gray)
        } footer: {
            Text("App/Tunnel 双进程汇聚，环形保留最近日志；内存分类含扩展占用自检（上限约 50MB）。")
        }
    }

    @State private var logRefreshInFlight = false

    /// 后台读日志文件并解码（最多 2000 行 JSON），
    /// 主线程只在内容变化时赋值，避免轮询全页重绘。
    private func refreshLogs() {
        // 在途合并：onAppear/下拉/轮询/工具栏可重叠触发，
        // 不并发重复读+解码最多 2000 行日志文件。
        guard !logRefreshInFlight else { return }
        logRefreshInFlight = true
        Task {
            let loaded = await Task.detached(priority: .utility) {
                OrbitLog.loadEntries()
            }.value
            logRefreshInFlight = false
            if loaded != logEntries {
                logEntries = loaded
                logEntriesVersion += 1
            }
        }
    }
}

/// 运行日志单行（Equatable，见列表处说明）。
private struct LogEntryRow: View, Equatable {
    let entry: OrbitLog.Entry

    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .none
        f.timeStyle = .medium
        return f
    }()

    var body: some View {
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
                Text(Self.timeFormatter.string(from: entry.time))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Text(entry.message)
                .font(.system(.footnote, design: .monospaced))
                .lineSpacing(2)
        }
        .padding(.vertical, 2)
        // 不逐行 textSelection（每行一个可选文本视图是
        // 200 行列表滑动的重灾区）；长按复制单条，
        // 整份导出走上方「导出」。
        .contextMenu {
            Button {
                UIPasteboard.general.string = entry.message
            } label: {
                Label("复制日志", systemImage: "doc.on.doc")
            }
        }
    }

    private func levelColor(_ level: OrbitLog.Level) -> Color {
        switch level {
        case .debug: return .secondary
        case .info: return OrbitTheme.accent
        case .warn: return OrbitTheme.warning
        case .error: return OrbitTheme.danger
        }
    }
}

/// 导出文本 sheet 的 Identifiable 包装。id 用 UUID：
/// 旧实现 id 含 text.hashValue，Binding get 每次 body
/// 求值都把整份导出文本（可达数千行）哈希一遍。
private struct ExportTextItem: Identifiable {
    let id = UUID()
    let text: String
}

/// 单条请求详情。
struct TrafficRecordDetailView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var copiedCurl = false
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
                if let preview = record.requestBodyPreview,
                   !preview.isEmpty {
                    bodyPreviewSection(title: "请求 Body 预览",
                                       preview: preview)
                }
                if let preview = record.responseBodyPreview,
                   !preview.isEmpty {
                    bodyPreviewSection(title: "响应 Body 预览",
                                       preview: preview)
                }
                Section {
                    Button {
                        UIPasteboard.general.string =
                            RequestDetailActions.curl(for: record)
                        copiedCurl = true
                    } label: {
                        Label(copiedCurl ? "已复制 cURL" : "复制为 cURL",
                              systemImage: copiedCurl
                                  ? "checkmark" : "terminal")
                    }
                    ShareLink(
                        item: RequestDetailActions.har(for: [record])) {
                        Label("分享 HAR",
                              systemImage: "square.and.arrow.up")
                    }
                } header: {
                    OrbitSectionHeader(title: "导出",
                                       systemImage: "square.and.arrow.up",
                                       tint: .orange)
                } footer: {
                    Text("cURL 经本地代理（127.0.0.1:6152）复现分流；HAR 已脱敏，不含请求头、body 与凭据。记录只有主机/端口，原请求方法与路径不在记录中。")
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

    /// body 预览（记录时已截断 4KB，仅缓冲路径有）：等宽
    /// 可选文本，长按可复制；不做语法高亮避免详情页重算。
    private func bodyPreviewSection(title: String,
                                    preview: String) -> some View {
        Section {
            Text(preview)
                .font(.system(.caption, design: .monospaced))
                .textSelection(.enabled)
        } header: {
            OrbitSectionHeader(title: title,
                               systemImage: "doc.text",
                               tint: .orange)
        }
    }
}
