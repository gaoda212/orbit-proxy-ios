import SwiftUI
import UIKit

/// 重行/重卡列表的渲染上限（内存审计口径，诊断与
/// Explain 页共用）：请求/日志/命中计数走 60/页分页
/// （OrbitListPaging），订阅卡与 DNS 配置问题这类
/// 整行重视图直接封顶并注明省略条数，不整表进 List。
enum OrbitRenderCaps {
    /// 诊断页订阅用量卡最多渲染张数（其余注明省略）。
    static let subscriptionCards = 20
    /// 诊断页 DNS 配置问题最多渲染行数。
    static let dnsConfigIssues = 20
    /// 临时规则列表一页条数（与节点/请求同口径）。
    static let temporaryRulesPage = OrbitListPaging.nodePageSize
}

/// 请求详情「分流」展示结果（纯函数，可单测）。
///
/// 新记录带记录时精确字段（ruleIndex/ruleType/
/// ruleValue/rulePolicy/policyChain/outboundKind，
/// Tunnel 决策时落盘），derive 优先原样使用，
/// 配置事后变更不影响历史展示（isPrecise=true）。
/// 旧记录无精确字段时回退旧还原：按「当前生效
/// 配置」以原文精确匹配得序号/类型/匹配值/规则
/// 策略，策略链沿当前组嵌套找通向记录出站的
/// 路径，出站类型查当前节点表；配置改过时还原
/// 可能与当时不一致，界面 footer 如实标注。
struct TrafficRuleDetail: Equatable, Sendable {
    /// 当前配置 [Rule] 中的 1 起序号；未找到为 nil。
    let ruleIndex: Int?
    /// 当前配置规则总数（序号的分母）。
    let ruleTotal: Int
    /// 同一原文在当前配置中出现的次数（>1 时序号取首条）。
    let duplicateCount: Int
    /// 规则类型（DOMAIN-SUFFIX / FINAL / OUTBOUND 等）。
    let ruleType: String
    /// 匹配值（FINAL/特殊标记为空）。
    let ruleValue: String?
    /// 规则指向的策略（组名/节点名/DIRECT…）；无法
    /// 从原文与当前配置确定时为 nil。
    let rulePolicy: String?
    /// 策略链：规则策略 → … → 实际出站（含两端）；
    /// 还原不出中间组时为 [规则策略, 实际出站]。
    let policyChain: [String]
    /// 策略链是否完整还原（中间组都来自当前组嵌套）。
    let chainComplete: Bool
    /// 实际出站名（记录 policy 原值）。
    let outbound: String
    /// 出站类型（节点 kind / direct / 本地处理等）；
    /// 当前配置查不到为 nil。
    let outboundKind: String?
    /// 是否命中临时规则（原文与当前临时规则一致）。
    let viaTemporaryRule: Bool
    /// 是否为出站模式/本地处理等特殊标记（无配置序号）。
    let isSpecialMarker: Bool
    /// 是否来自记录时精确字段（false = 按当前配置还原）。
    var isPrecise: Bool = false

    static func derive(record: TrafficRecord, profile: Profile,
                       temporaryRuleRaws: [String] = [])
        -> TrafficRuleDetail {
        let raw = record.rule.trimmingCharacters(
            in: .whitespacesAndNewlines)
        let outbound = record.policy
        if record.hasPreciseRuleDetail {
            let chain = record.policyChain
                ?? [record.rulePolicy, outbound]
                    .compactMap { $0 }
            return TrafficRuleDetail(
                ruleIndex: record.ruleIndex,
                ruleTotal: record.ruleTotal
                    ?? profile.rules.count,
                duplicateCount: 0,
                ruleType: record.ruleType ?? "未知",
                ruleValue: (record.ruleValue?.isEmpty
                    == true) ? nil : record.ruleValue,
                rulePolicy: record.rulePolicy,
                policyChain: chain.isEmpty
                    ? [outbound] : chain,
                chainComplete: true,
                outbound: outbound,
                outboundKind: record.outboundKind == "local"
                    ? "本地处理（未出站）"
                    : record.outboundKind,
                viaTemporaryRule: false,
                isSpecialMarker: record.ruleIndex == nil
                    && ["OUTBOUND", "SSID-SETTING", "PONTE",
                        "URL-REWRITE", "MAP-LOCAL", "SCRIPT"]
                        .contains(record.ruleType ?? ""),
                isPrecise: true)
        }
        let outboundKind = Self.outboundKind(
            outbound: outbound, profile: profile)
        let viaTemporary = temporaryRuleRaws.contains {
            $0.trimmingCharacters(in: .whitespacesAndNewlines)
                == raw
        }
        // 特殊标记：出站模式短路 / SSID 暂停 / DNS 失败 /
        // 本地处理（重写、Map Local、脚本），本就不在
        // [Rule] 里，没有序号可言。
        if let special = Self.specialMarker(raw) {
            let chain = Self.chain(from: special.policy,
                                   to: outbound, profile: profile)
            return TrafficRuleDetail(
                ruleIndex: nil, ruleTotal: profile.rules.count,
                duplicateCount: 0, ruleType: special.type,
                ruleValue: nil, rulePolicy: special.policy,
                policyChain: chain.path,
                chainComplete: chain.complete,
                outbound: outbound, outboundKind: outboundKind,
                viaTemporaryRule: false, isSpecialMarker: true)
        }
        let matches = profile.rules.enumerated()
            .filter { $0.element.raw == raw }
        let matched = matches.first
        let parsed = Self.parseRaw(raw)
        let ruleType = matched?.element.type ?? parsed.type
        let ruleValue = matched.map { $0.element.value }
            ?? parsed.value
        let rulePolicy = matched?.element.policy
            ?? parsed.policy
        let chain = Self.chain(from: rulePolicy, to: outbound,
                               profile: profile)
        return TrafficRuleDetail(
            ruleIndex: matched.map { $0.offset + 1 },
            ruleTotal: profile.rules.count,
            duplicateCount: matches.count,
            ruleType: ruleType,
            ruleValue: (ruleValue?.isEmpty == true)
                ? nil : ruleValue,
            rulePolicy: rulePolicy,
            policyChain: chain.path,
            chainComplete: chain.complete,
            outbound: outbound, outboundKind: outboundKind,
            viaTemporaryRule: viaTemporary,
            isSpecialMarker: false)
    }

    /// 特殊标记 → (类型, 策略)。策略取记录出站前的
    /// 已知指向；本地处理无策略，链只剩出站本身。
    private static func specialMarker(
        _ raw: String) -> (type: String, policy: String?)? {
        switch raw {
        case "OUTBOUND-DIRECT", "OUTBOUND-GLOBAL-LOCAL-DIRECT":
            return ("OUTBOUND", "DIRECT")
        case "OUTBOUND-GLOBAL-PROXY":
            // 全局策略名未记录，只能以出站为链首。
            return ("OUTBOUND", nil)
        case "SSID-SETTING-SUSPEND":
            return ("SSID-SETTING", "DIRECT")
        case "DNS-FAILED,REJECT":
            return ("FINAL", "REJECT")
        case "URL Rewrite":
            return ("URL-REWRITE", nil)
        case "SCRIPT":
            return ("SCRIPT", nil)
        default:
            return nil
        }
    }

    /// 原文兜底解析（当前配置找不到该规则时）：
    /// FINAL,策略 / 类型,值,策略[,选项…]。逻辑规则
    /// AND,((…)),策略 的值含逗号，取末段为策略；
    /// 值含逗号的普通规则（如 USER-AGENT 正则）兜底
    /// 可能不准，界面以原文为准、此为辅助展示。
    private static func parseRaw(
        _ raw: String)
        -> (type: String, value: String?, policy: String?) {
        let parts = raw.split(separator: ",",
                              omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard let type = parts.first, !type.isEmpty else {
            return ("未知", nil, nil)
        }
        if type.uppercased() == "FINAL" {
            return ("FINAL", nil,
                    parts.count > 1 ? parts[1] : nil)
        }
        if ["AND", "OR", "NOT"].contains(type.uppercased()) {
            return (type.uppercased(), nil,
                    parts.count > 2 ? parts.last : nil)
        }
        guard parts.count >= 3 else {
            return (type.uppercased(),
                    parts.count > 1 ? parts[1] : nil, nil)
        }
        return (type.uppercased(), parts[1], parts[2])
    }

    /// 沿当前组嵌套找 from → outbound 的路径（DFS，
    /// 环检测 + 深度上限 8，与引擎 resolve 同口径）。
    /// from 为空/与出站相同：链即 [出站]；找不到通路
    /// （配置已改/组外选优）：[from, 出站] 且不完整。
    private static func chain(from: String?, to outbound: String,
                              profile: Profile)
        -> (path: [String], complete: Bool) {
        guard let from, !from.isEmpty else {
            return ([outbound], true)
        }
        if from == outbound { return ([outbound], true) }
        func search(_ name: String, depth: Int,
                    visited: Set<String>) -> [String]? {
            if name == outbound { return [name] }
            guard depth < 8, !visited.contains(name),
                  let group = profile.group(named: name)
            else { return nil }
            var next = visited
            next.insert(name)
            // 当前选择优先试（select 组最常见通路），
            // 其余成员按配置顺序。
            var members = group.members
            if let selected = group.selected,
               let index = members.firstIndex(of: selected) {
                members.remove(at: index)
                members.insert(selected, at: 0)
            }
            for member in members {
                if let rest = search(member, depth: depth + 1,
                                     visited: next) {
                    return [name] + rest
                }
            }
            return nil
        }
        if let path = search(from, depth: 0, visited: []) {
            return (path, true)
        }
        return ([from, outbound], false)
    }

    private static func outboundKind(outbound: String,
                                     profile: Profile) -> String? {
        switch outbound.uppercased() {
        case "REWRITE", "MAP-LOCAL", "SCRIPT":
            return "本地处理（未出站）"
        default:
            return profile.proxy(named: outbound)?.kind.rawValue
        }
    }
}

/// 请求页是活动与日志的唯一管理入口：请求记录（搜索/成败过滤/
/// 详情/清空，含累计流量清零）与运行日志两个分段，设置页不再重复；
/// 顶部大玻璃胶囊切换（运行日志带条数徽标，一眼可见不藏二级）。
/// 页面可见时每 3 秒自动刷新请求记录。
/// embedded=true 时不自带 NavigationStack，供 push 直达
/// 运行日志分段（initialSegment=1）。
struct LogView: View {
    var embedded = false
    /// 入口名 = 标题：工具页「最近请求」/「日志本」
    /// 两入口进同一页不同分段，标题随入口。
    var title = "请求与日志"
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState
    /// 导出报告带连接状态/失败原因（根视图统一注入，
    /// 各入口都在同一环境树内）。
    @EnvironmentObject var vpn: VPNManager
    @State private var segment: Int

    init(initialSegment: Int = 0, embedded: Bool = false,
         title: String = "请求与日志") {
        self.embedded = embedded
        self.title = title
        _segment = State(initialValue: initialSegment)
    }
    @State private var searchText = ""
    @State private var resultFilter = 0   // 0 全部 / 1 成功 / 2 失败
    @State private var showClearConfirm = false
    @State private var detailRecord: TrafficRecord?
    /// 渲染上限（分页）：记录最多 500 条、日志最多 2000 条，
    /// 一次全量进 List 是滑动卡顿来源；先渲染一页，
    /// 底部「显示更多」逐页展开。过滤/搜索变化时重置。
    @State private var recordRenderLimit = OrbitListPaging.nodePageSize
    @State private var logRenderLimit = OrbitListPaging.nodePageSize
    /// 滚动冻结：滚动期间暂停自动刷新，列表不在手指下
    /// 跳动/重排；停稳自动恢复并立即补刷一次。
    @State private var liveFrozen = false
    @State private var exportItem: ExportTextItem?
    /// 导出进行中：生成要回拉隧道日志+后台拼全文，
    /// 期间禁用导出按钮防连点重复生成/重复弹预览。
    @State private var isExporting = false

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

                if segment == 0 {
                    requestSections(records)
                } else {
                    appLogSection(logs)
                }
            }
            .orbitListStyle(accent: .orange)
            // 滚动时冻结 live 刷新，停稳自动恢复并补刷
            // （orbitScrollFreeze，iOS 18+；低版本靠下方
            // 轮询节流与无变化不发布兜底）。
            .orbitScrollFreeze($liveFrozen)
            .onChange(of: liveFrozen) { frozen in
                if !frozen {
                    Task {
                        await vpn.fetchTunnelSnapshot()
                        state.refreshTraffic()
                        if segment == 1, !logPaused {
                            refreshLogs()
                        }
                    }
                }
            }
            .onChange(of: segment) { _ in
                searchText = ""
                recordRenderLimit = OrbitListPaging.nodePageSize
                logRenderLimit = OrbitListPaging.nodePageSize
            }
            .onChange(of: searchText) { _ in
                recordRenderLimit = OrbitListPaging.nodePageSize
                logRenderLimit = OrbitListPaging.nodePageSize
            }
            .onChange(of: resultFilter) { _ in
                recordRenderLimit = OrbitListPaging.nodePageSize
            }
            .onChange(of: logLevelFilter) { _ in
                logRenderLimit = OrbitListPaging.nodePageSize
            }
            .onChange(of: logCategoryFilter) { _ in
                logRenderLimit = OrbitListPaging.nodePageSize
            }
            .navigationTitle(title)
            .searchable(text: $searchText,
                        prompt: segment == 0 ? "搜索主机、策略或规则" : "搜索运行日志")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button {
                        Task {
                            // 兜底模式先回拉隧道记录
                            // 再刷新（请求页此前只读
                            // 本地，隧道记录恒不出现）。
                            await vpn.fetchTunnelSnapshot(
                                force: true)
                            state.refreshTraffic()
                            refreshLogs()
                        }
                    } label: {
                        OrbitToolbarIconLabel(
                            systemImage: "arrow.clockwise",
                            tint: .orange)
                    }
                    .accessibilityLabel(segment == 0
                                        ? "刷新请求记录" : "刷新运行日志")
                }
            }
            .confirmationDialog("清空请求记录与累计流量？", isPresented: $showClearConfirm,
                                titleVisibility: .visible) {
                Button("清空记录与累计流量", role: .destructive) {
                    Task {
                        // 清空同步：先清隧道内存份
                        // （兜底模式），再清本地，
                        // 防下次回拉复活。
                        _ = await vpn.clearTunnelTraffic()
                        state.clearTraffic()
                    }
                }
                Button("取消", role: .cancel) {}
            } message: {
                Text("将删除全部请求记录，首页累计上行/下行流量一并清零。")
            }
            .fullScreenCover(item: $detailRecord) { record in
                TrafficRecordDetailView(
                    record: record, profile: state.profile,
                    temporaryRuleRaws: TemporaryRuleStore.load()
                        .map(\.raw))
            }
            .onAppear {
                Task {
                    await vpn.fetchTunnelSnapshot(
                        force: true)
                    state.refreshTraffic()
                    refreshLogs()
                }
            }
            .refreshable {
                await vpn.fetchTunnelSnapshot(force: true)
                state.refreshTraffic()
                refreshLogs()
            }
            .task {
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 3_000_000_000)
                    if Task.isCancelled { break }
                    // 冻结（滚动中）或日志暂停时不刷新，
                    // 列表内容在手指下保持不动。
                    if liveFrozen { continue }
                    // 请求页轮询回拉（兜底模式 10 秒
                    // 节流在 fetch 内，容器可用直接
                    // 跳过），隧道新记录及时出现。
                    await vpn.fetchTunnelSnapshot()
                    state.refreshTraffic()
                    if segment == 1, !logPaused { refreshLogs() }
                }
            }
            .fullScreenCover(item: $exportItem) { item in
                NavigationStack {
                    ScrollView {
                        // 预览只渲染前段：整份可达 5000 行，
                        // 全量进单个 Text 是打开即卡/吃内存；
                        // 分享与复制仍是全文。
                        VStack(alignment: .leading, spacing: 8) {
                            Text(item.previewText)
                                .font(.system(.caption, design: .monospaced))
                                .textSelection(.enabled)
                            if item.isTruncated {
                                Text("预览已截断（共 \(item.text.count) 字），点「分享」发出的 .log 文件与「复制全文」都是完整日志。")
                                    .font(.footnote)
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .frame(maxWidth: .infinity,
                               alignment: .leading)
                        .padding()
                    }
                    .navigationTitle("导出日志发给开发者")
                    .navigationBarTitleDisplayMode(.inline)
                    // 底部大分享按钮：分享是这页的唯一
                    // 目的，此前只在右上工具栏小图标，
                    // 用户预览完找不到怎么发出去。
                    .safeAreaInset(edge: .bottom) {
                        HStack(spacing: OrbitTheme.rowSpacing) {
                            Button {
                                UIPasteboard.general.string
                                    = item.text
                            } label: {
                                Label("复制全文",
                                      systemImage: "doc.on.doc")
                            }
                            .orbitSecondaryButton(
                                height: OrbitButtonMetrics
                                    .primaryHeight)
                            shareLogLink(item, title: "分享日志")
                                .orbitPrimaryButton()
                        }
                        .padding(.horizontal,
                                 OrbitTheme.pageMargin)
                        .padding(.vertical, 8)
                        .background(.bar)
                    }
                    .toolbar {
                        ToolbarItem(placement: .topBarTrailing) {
                            Button {
                                UIPasteboard.general.string = item.text
                            } label: {
                                Label("复制全文", systemImage: "doc.on.doc")
                            }
                        }
                        ToolbarItem(placement: .topBarTrailing) {
                            shareLogLink(item, title: "分享")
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
                    Task {
                        // 清空同步隧道日志（兜底模式），
                        // 防回拉复活。
                        _ = await vpn.clearTunnelLogs()
                        OrbitLog.clear()
                        logEntries = []
                        logEntriesVersion += 1
                    }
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
                ForEach(records.prefix(OrbitListPaging.visibleCount(
                    limit: recordRenderLimit,
                    total: records.count))) { record in
                    Button {
                        detailRecord = record
                    } label: {
                        TrafficRecordRow(record: record).equatable()
                    }
                    .buttonStyle(.plain)
                }
                if records.count > recordRenderLimit {
                    OrbitShowMoreButton(
                        shown: OrbitListPaging.visibleCount(
                            limit: recordRenderLimit,
                            total: records.count),
                        total: records.count) {
                        recordRenderLimit = OrbitListPaging
                            .expandedLimit(
                                current: recordRenderLimit,
                                total: records.count)
                    }
                }
                if recordRenderLimit
                    > OrbitListPaging.nodePageSize {
                    collapseButton {
                        recordRenderLimit
                            = OrbitListPaging.nodePageSize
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

    /// 分享入口：优先分享 .log 文件（开发者收到的是
    /// 附件文件而非一大段文本，文件名带导出时间）；
    /// 写临时文件失败时回退分享纯文本，不堵反馈通道。
    @ViewBuilder
    private func shareLogLink(_ item: ExportTextItem,
                              title: String) -> some View {
        if let fileURL = item.fileURL {
            ShareLink(item: fileURL) {
                Label(title, systemImage: "square.and.arrow.up")
            }
        } else {
            ShareLink(item: item.text) {
                Label(title, systemImage: "square.and.arrow.up")
            }
        }
    }

    /// 生成脱敏反馈报告并打开全屏预览（内含分享按钮）。
    /// 后台生成：读文件+格式化最多 5000 条不在主线程做。
    /// isExporting 守卫+按钮禁用双保险防连点：连点旧版
    /// 会并发跑多份回拉/拼全文并反复弹预览。
    private func exportReport() {
        guard !isExporting else { return }
        isExporting = true
        let errors = state.issues.filter {
            $0.level == .error }.count
        let warnings = state.issues.count - errors
        let proxyCount = state.profile.proxies.count
        let groupCount = state.profile.groups.count
        let ruleCount = state.profile.rules.count
        let statusText = vpn.statusText
        let outboundMode = SharedConfig.outboundMode()
        let nodeName = state.currentNodeName
        let lastError = vpn.lastError
        Task {
            defer { isExporting = false }
            // 无 App Group 时先回拉隧道日志+流量再
            // 导出（容器可用时直接跳过）；头部在
            // 回拉后一次性拼（旧版回拉前拼好、再
            // sleep 300ms 靠字符串替换改计数，
            // refreshTraffic 异步未完成时替换恒
            // 失效，头部请求数停在回拉前的旧值）。
            // 计数直接读 TrafficStore，不等界面
            // 状态刷新。
            await vpn.fetchTunnelLogs(force: true)
            state.refreshTraffic()
            let snapshot = await Task.detached(
                priority: .utility) {
                (records: TrafficStore.loadRecords(),
                 totals: TrafficStore.totals())
            }.value
            let failed = snapshot.records.filter {
                $0.failed }.count
            // 上下文带齐排查第一问：连没连上、
            // 失败原因、出站模式、当前出口、
            // 请求成败与累计流量。只报计数与
            // 名称，不含订阅链接/节点凭据；出口
            // 名是用户自命名，导出前由 OrbitLog
            // 再脱敏。
            var context = "当前配置：节点 \(proxyCount)"
                + "，策略组 \(groupCount)"
                + "，规则 \(ruleCount)"
                + "，校验错误 \(errors)，警告 \(warnings)"
                + "\n连接状态：\(statusText)"
                + "，出站模式：\(outboundMode)"
                + "，预计出口：\(nodeName)"
                + "\n请求记录：共 \(snapshot.records.count)"
                + "，失败 \(failed)"
                + "，累计上行 "
                + "\(formatBytes(snapshot.totals.upload))"
                + "，累计下行 "
                + "\(formatBytes(snapshot.totals.download))"
            if let lastError {
                context += "\n最近连接失败：\(lastError)"
            }
            let item = await Task.detached(
                priority: .utility) { () -> ExportTextItem in
                let text = OrbitLog.exportReportText(
                    context: context)
                // 分享走 .log 文件：写临时目录，
                // 文件名带时间戳便于开发者对版本/
                // 时刻；写失败 fileURL=nil 回退文本。
                let stamp = DateFormatter()
                stamp.locale = Locale(identifier: "en_US_POSIX")
                stamp.dateFormat = "yyyyMMdd-HHmmss"
                let fileURL = FileManager.default
                    .temporaryDirectory
                    .appendingPathComponent(
                        "Orbit-log-"
                        + stamp.string(from: Date()) + ".log")
                let written = (try? text.write(
                    to: fileURL, atomically: true,
                    encoding: .utf8)) != nil
                return ExportTextItem(
                    text: text,
                    fileURL: written ? fileURL : nil)
            }.value
            exportItem = item
        }
    }

    @ViewBuilder
    private func appLogSection(_ logs: [OrbitLog.Entry]) -> some View {
        // 反馈入口放最顶部大按钮：用户出错时不用找
        // 工具栏/胶囊小图标，点开预览后分享发给开发者。
        Section {
            Button { exportReport() } label: {
                if isExporting {
                    HStack(spacing: OrbitTheme.inlineSpacing) {
                        ProgressView()
                            .controlSize(.small)
                            .tint(.white)
                        Text("正在生成日志…")
                    }
                } else {
                    Label("导出日志发给开发者",
                          systemImage: "square.and.arrow.up")
                }
            }
            .orbitPrimaryButton()
            .disabled(isExporting)
            .listRowBackground(Color.clear)
            .listRowInsets(EdgeInsets(
                top: 6, leading: 16, bottom: 2, trailing: 16))
            .listRowSeparator(.hidden)
            Text("日志已脱敏，不含订阅链接和密码。启动、导入配置、切换配置、点连接和失败原因都会记录在这里，隧道没启动时也不为空。")
                .font(.footnote)
                .foregroundStyle(.secondary)
        }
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
                               message: "启动、导入、连接等操作都会记录在这里。若仍为空，点上方「导出日志发给开发者」把报告发出去。",
                               tint: .gray)
            } else {
                ForEach(logs.prefix(OrbitListPaging.visibleCount(
                    limit: logRenderLimit,
                    total: logs.count))) { entry in
                    // Equatable 行：3 秒轮询新增日志时，
                    // 未变的 200 行不重算 body。
                    LogEntryRow(entry: entry).equatable()
                }
                if logs.count > logRenderLimit {
                    OrbitShowMoreButton(
                        shown: OrbitListPaging.visibleCount(
                            limit: logRenderLimit,
                            total: logs.count),
                        total: logs.count) {
                        logRenderLimit = OrbitListPaging
                            .expandedLimit(
                                current: logRenderLimit,
                                total: logs.count)
                    }
                }
                if logRenderLimit > OrbitListPaging.nodePageSize {
                    collapseButton {
                        logRenderLimit
                            = OrbitListPaging.nodePageSize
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

    /// 展开多页后收起回首屏，释放已渲染行（请求最多
    /// 500 条、日志最多 2000 条，展开上限由
    /// OrbitListPaging.expandedLimit 钳制到总数，
    /// 不再出现「已显示 540 / 500」）。
    private func collapseButton(
        action: @escaping () -> Void) -> some View {
        Button(action: action) {
            Label("收起至首屏（\(OrbitListPaging.nodePageSize) 条）",
                  systemImage: "chevron.up")
                .font(.body.weight(.semibold))
                .lineLimit(1)
                .frame(maxWidth: .infinity,
                       minHeight: OrbitButtonMetrics
                           .secondaryHeight)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .foregroundStyle(.secondary)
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
            // 无 App Group 时节流回拉隧道日志合并进
            // 内存环，列表才看得到隧道侧记录。
            await vpn.fetchTunnelLogs()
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

/// 导出文本全屏页的 Identifiable 包装。id 用 UUID：
/// 旧实现 id 含 text.hashValue，Binding get 每次 body
/// 求值都把整份导出文本（可达数千行）哈希一遍。
private struct ExportTextItem: Identifiable {
    let id = UUID()
    let text: String
    /// 同一份全文落盘的 .log 临时文件（分享附件用）；
    /// 写盘失败为 nil，分享回退纯文本。
    var fileURL: URL?
    /// 预览上限（字）：头部+最近日志足够确认导对了，
    /// 全文走分享/复制，不整份渲染。
    static let previewLimit = 20_000
    var isTruncated: Bool { text.count > Self.previewLimit }
    var previewText: String {
        isTruncated ? String(text.prefix(Self.previewLimit)) : text
    }
}

/// 单条请求详情。分流区优先用记录时精确字段；
/// profile 为打开详情时的当前配置快照，仅旧记录
/// 回退还原时使用（见 TrafficRuleDetail）。
struct TrafficRecordDetailView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var copiedCurl = false
    let record: TrafficRecord
    var profile = Profile()
    var temporaryRuleRaws: [String] = []

    private var ruleDetail: TrafficRuleDetail {
        TrafficRuleDetail.derive(
            record: record, profile: profile,
            temporaryRuleRaws: temporaryRuleRaws)
    }

    var body: some View {
        // 一次求值还原结果，分流区各行共用（规则表
        // 可达数千条，不逐行重复 derive）。
        let detail = ruleDetail
        return NavigationStack {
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
                    LabeledContent("规则序号",
                                   value: ruleIndexText(detail))
                    LabeledContent("规则类型",
                                   value: detail.ruleType)
                    if let value = detail.ruleValue {
                        LabeledContent("匹配值", value: value)
                    }
                    VStack(alignment: .leading, spacing: 3) {
                        Text("命中规则")
                        Text(record.rule)
                            .font(.system(.footnote,
                                          design: .monospaced))
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                    }
                    if let policy = detail.rulePolicy {
                        HStack {
                            Text("规则策略")
                            Spacer()
                            PolicyPill(policy: policy)
                        }
                    }
                    VStack(alignment: .leading, spacing: 5) {
                        Text("策略链")
                        Text(detail.policyChain
                            .joined(separator: " → "))
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                            .textSelection(.enabled)
                        if !detail.chainComplete {
                            Text("中间策略组未能按当前配置还原"
                                 + "（配置可能已变更），"
                                 + "仅列规则策略与实际出站。")
                                .font(.caption)
                                .foregroundStyle(OrbitTheme.warning)
                        }
                    }
                    HStack {
                        Text("实际出站")
                        Spacer()
                        PolicyPill(policy: detail.outbound)
                        if let kind = detail.outboundKind {
                            Text(kind)
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: "分流",
                                       systemImage: "arrow.triangle.branch",
                                       tint: OrbitTheme.accent)
                } footer: {
                    if detail.isPrecise {
                        Text("序号、类型与策略链为连接当时"
                             + "记录的精确字段，配置变更"
                             + "不影响本条历史。")
                    } else {
                        Text("旧记录只保存命中规则原文与"
                             + "最终出站；序号、类型与策略链"
                             + "按当前配置还原，配置变更后"
                             + "可能与当时不一致。")
                    }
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
                Section {
                    LabeledContent("命中规则", value: record.rule)
                    LabeledContent("策略链",
                                   value: detail.policyChain
                                       .joined(separator: " → "))
                    LabeledContent("最终节点", value: record.policy)
                    LabeledContent("DNS 结果",
                                   value: record.dnsResult ?? "未记录")
                    LabeledContent("耗时",
                                   value: record.durationMs.map {
                                       "\($0) ms" } ?? "未记录")
                    if record.failed {
                        LabeledContent("失败原因",
                                       value: record.failureReason
                                           ?? "未记录，去日志本看错误")
                    }
                } header: {
                    OrbitSectionHeader(title: "为什么走这里",
                                       systemImage: "questionmark.circle.fill",
                                       tint: .indigo)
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

    private func ruleIndexText(
        _ detail: TrafficRuleDetail) -> String {
        if detail.viaTemporaryRule {
            return "临时规则（优先于 [Rule]）"
        }
        if detail.isSpecialMarker {
            return "特殊标记（不在 [Rule] 中）"
        }
        guard let index = detail.ruleIndex else {
            return detail.isPrecise
                ? "无序号（临时规则或特殊标记）"
                : "未在当前配置中找到"
        }
        var text = "第 \(index) 条 / 共 \(detail.ruleTotal) 条"
        if detail.duplicateCount > 1 {
            text += "（同原文 \(detail.duplicateCount) 条，取首条）"
        }
        return text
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
