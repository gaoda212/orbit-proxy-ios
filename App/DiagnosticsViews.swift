import SwiftUI
import UIKit

// MARK: - 诊断页组件
//
// 本文件包含（唯一主入口：工具 > 诊断；首页不再放诊断
// 入口，请求/日志列表只在工具 > 请求记录 / 运行日志一处）：
// - DiagnosticsView：诊断单页，只留结论与聚合——一键诊断
//   结论（STUN NAT / DNS 泄漏主动探测）、路由与规则工具
//   入口、引擎状况、出站模式、近 60 秒流量图、订阅用量、
//   DNS 配置与来源汇总、按策略聚合、规则命中计数 Top5、
//   脚本类型计数。不再设连接/请求/DNS/日志实时分段，
//   不再重复渲染请求记录与日志行（与工具页去重）。
// - OutboundModeCard / TrafficRateChartCard /
//   SubscriptionUsageCard / EngineStatusCard：概览卡片。
// Explain Route、临时规则、命中计数全表、DNS 来源全表在
// ExplainRouteViews.swift。
//
// 视觉：系统 List + orbitListStyle，功能层卡片走 orbitCard /
// liquidGlassCapsule（LiquidGlass.swift 封装，iOS 26 真玻璃、
// 低版本材质回退），不自绘仿玻璃。

// MARK: - 纯数据变换（可单测）

/// 流量图窗口截取与统计。
enum TrafficChartSeries {
    /// 取最近 seconds 秒内的采样（按时间升序）。
    /// 未来时间的采样（时钟回拨等异常）剔除，避免曲线右端跳变。
    static func window(samples: [TrafficSample], now: Date,
                       seconds: TimeInterval = 60) -> [TrafficSample] {
        let cutoff = now.addingTimeInterval(-seconds)
        return samples
            .filter { $0.id >= cutoff && $0.id <= now }
            .sorted { $0.id < $1.id }
    }

    /// 窗口内峰值速率（上下行取大者），无采样为 0。
    static func peakRate(samples: [TrafficSample]) -> Double {
        samples.map { max($0.uploadRate, $0.downloadRate) }.max() ?? 0
    }
}

/// 按策略聚合的连接统计（连接实时视图用）。
struct ConnectionStats {
    struct PolicyStat: Identifiable, Equatable {
        let policy: String
        var count = 0
        var upload: Int64 = 0
        var download: Int64 = 0
        var failed = 0
        var id: String { policy }
        var totalBytes: Int64 {
            TrafficStore.saturatingAdd(upload, download)
        }
    }

    /// 按总流量降序（并列时按连接数降序、策略名升序，保证稳定）。
    static func make(records: [TrafficRecord]) -> [PolicyStat] {
        var byPolicy: [String: PolicyStat] = [:]
        for record in records {
            var stat = byPolicy[record.policy]
                ?? PolicyStat(policy: record.policy)
            stat.count += 1
            stat.upload = TrafficStore.saturatingAdd(
                stat.upload, record.upload)
            stat.download = TrafficStore.saturatingAdd(
                stat.download, record.download)
            if record.failed { stat.failed += 1 }
            byPolicy[record.policy] = stat
        }
        return byPolicy.values.sorted {
            if $0.totalBytes != $1.totalBytes {
                return $0.totalBytes > $1.totalBytes
            }
            if $0.count != $1.count { return $0.count > $1.count }
            return $0.policy < $1.policy
        }
    }
}

// MARK: - 诊断页

/// 诊断单页：结论与聚合（见文件头去重口径）。
/// 作为 push 二级页使用（自带 List，不嵌 NavigationStack）。
struct DiagnosticsView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState
    @EnvironmentObject var liveRate: LiveRateState
    @EnvironmentObject var vpn: VPNManager

    /// DNS 来源汇总（后台载入、预计算，body 不解码/
    /// 不分组；无变化不赋值，防轮询整页重绘）。内存
    /// 审计：诊断页只用条数与最新一条，不再常驻整表
    /// 最多 500 条解析记录（全表在 DNS 来源页现载）。
    @State private var dnsRecordCount = 0
    @State private var latestDNSRecord: DNSResolutionRecord?
    @State private var dnsSummaryRows: [DNSSourceSummaryRow] = []
    /// 「粘贴 URL 解释路由」目标与失败提示。
    @State private var pasteRouteTarget: ExplainPasteTarget?
    @State private var pasteRouteMessage: String?
    /// 规则命中计数 Top 行与总数（同上，后台预计算）。
    @State private var hitCountRows: [RuleHitCountRow] = []
    @State private var hitCountTotal = 0
    @State private var temporaryRuleCount = 0
    @State private var showHitResetConfirm = false
    /// 引擎卡需要的最近日志（DNS 错误计数 + Tunnel 内存
    /// 自检解析）：后台 10 秒一刷、无变化不赋值；只喂
    /// 引擎卡聚合，不在诊断页渲染日志行。
    @State private var logEntries: [OrbitLog.Entry] = []
    /// 按策略聚合（连接结论，非请求列表）：记录变化时
    /// 在 refresh 里算一次，body 只读。
    @State private var policyStats: [ConnectionStats.PolicyStat] = []
    /// 订阅用量（policy-path 缓存元数据，后台读）。
    @State private var subscriptionUsages:
        [(group: String, usage: SubscriptionUsage)] = []
    /// 主动探测结果（点「一键诊断」才跑，见
    /// Core/NetworkProbes；10 分钟后过期回「未测」）。
    @State private var stunResult: STUNProbeResult?
    @State private var dnsLeakResult: DNSLeakProbeResult?
    @State private var probeStage: String?
    @State private var probeTask: Task<Void, Never>?
    /// 自有泄漏探测服务（可选；留空用 bash.ws）。
    @AppStorage("orbit.dnsLeak.customTriggerDomain")
    private var customTriggerDomain = ""
    @AppStorage("orbit.dnsLeak.customResultURLTemplate")
    private var customResultURLTemplate = ""
    /// 重数据刷新节流：流量 2 秒一刷（图表/结论），
    /// 日志/DNS/命中/用量等文件读取 10 秒一刷。
    @State private var heavyRefreshTick = 0
    /// 滚动中冻结 2 秒轮询，停稳补刷。
    @State private var isScrolling = false
    @State private var heavyInFlight = false

    private var dnsConfig: DNSConfig {
        DNSConfig.parse(general: state.profile.general)
    }
    private var dnsErrorCount: Int {
        logEntries.lazy.filter {
            $0.category == .dns && $0.level == .error
        }.count
    }

    var body: some View {
        let config = dnsConfig
        return List {
            networkSummarySection()
            toolsSection
            Section {
                EngineStatusCard(records: traffic.records,
                                 dnsConfig: config,
                                 logEntries: logEntries,
                                 isConnected: vpn.isOn)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                              bottom: 6, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            } header: {
                OrbitSectionHeader(title: "引擎状况",
                                   systemImage: "cpu.fill",
                                   tint: OrbitTheme.success)
            }
            Section {
                OutboundModeCard(profile: state.profile)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                              bottom: 6, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            } header: {
                OrbitSectionHeader(title: "出站模式",
                                   systemImage: "arrow.triangle.branch",
                                   tint: OrbitTheme.accent)
            }
            Section {
                TrafficRateChartCard(samples: liveRate.history)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                              bottom: 6, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            } header: {
                OrbitSectionHeader(title: "流量 · 近 60 秒",
                                   systemImage: "chart.xyaxis.line",
                                   tint: OrbitTheme.download)
            }
            subscriptionSection
            dnsSection(config: config)
            policyStatsSection
            hitCountsSection
            scriptSection
        }
        .orbitListStyle(accent: .teal)
        .orbitScrollFreeze($isScrolling)
        .onChange(of: isScrolling) { scrolling in
            if !scrolling { refresh() }
        }
        .navigationTitle("诊断")
        .navigationDestination(item: $pasteRouteTarget) { target in
            ExplainRouteView(initialHost: target.host,
                             initialPort: target.port,
                             autoRun: true)
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { refresh(forceHeavy: true) } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .accessibilityLabel("刷新诊断数据")
            }
        }
        .refreshable { refresh(forceHeavy: true) }
        .confirmationDialog(
            "重置全部命中计数？",
            isPresented: $showHitResetConfirm,
            titleVisibility: .visible) {
            Button("重置", role: .destructive) {
                resetHitCounts()
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("已保存的计数立即清零；运行中的隧道内存计数"
                 + "可能在下次落盘时合并回来，重启连接后"
                 + "彻底清零。")
        }
        .onDisappear {
            probeTask?.cancel()
            probeTask = nil
            probeStage = nil
        }
        .task {
            refresh(forceHeavy: true)
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                if Task.isCancelled { break }
                if !isScrolling { refresh() }
            }
        }
    }

    private func refresh(forceHeavy: Bool = false) {
        state.refreshTraffic()
        let stats = ConnectionStats.make(
            records: traffic.records)
        if stats != policyStats { policyStats = stats }
        heavyRefreshTick += 1
        // 文件类重数据 10 秒一刷（2 秒 × 5），手动刷新
        // 强制；结论/图表仍 2 秒更新。
        guard forceHeavy || heavyRefreshTick % 5 == 0,
              !heavyInFlight else { return }
        heavyInFlight = true
        let profile = state.profile
        Task {
            let loaded = await Task.detached(priority: .utility) {
                let logs = OrbitLog.loadEntries(limit: 500)
                let records = DNSResolutionLog.load()
                let counts = RuleHitCountStore.load()
                return (logs, records,
                        DNSSourceSummary.rows(records),
                        RuleHitCountSummary.rows(counts, limit: 5),
                        RuleHitCountSummary.total(counts),
                        TemporaryRuleStore.load().count,
                        RemoteResources.subscriptionUsages(
                            profile: profile))
            }.value
            heavyInFlight = false
            if loaded.0 != logEntries { logEntries = loaded.0 }
            if loaded.1.count != dnsRecordCount {
                dnsRecordCount = loaded.1.count
            }
            if loaded.1.first != latestDNSRecord {
                latestDNSRecord = loaded.1.first
            }
            if loaded.2 != dnsSummaryRows {
                dnsSummaryRows = loaded.2
            }
            if loaded.3 != hitCountRows {
                hitCountRows = loaded.3
            }
            if loaded.4 != hitCountTotal {
                hitCountTotal = loaded.4
            }
            if loaded.5 != temporaryRuleCount {
                temporaryRuleCount = loaded.5
            }
            let usages = loaded.6
            if usages.count != subscriptionUsages.count
                || zip(usages, subscriptionUsages).contains(
                    where: { $0.group != $1.group
                        || $0.usage != $1.usage }) {
                subscriptionUsages = usages
            }
        }
    }

    private func resetHitCounts() {
        RuleHitCountStore.save([:])
        hitCountRows = []
        hitCountTotal = 0
    }

    /// 一键粘贴 URL：剪贴板只在点按时读，提取成功
    /// 直接跳 Explain Route 并自动求值；失败原地提示，
    /// 不跳空页。提取口径与 Explain 页共用
    /// ExplainRouteInput.pasteCandidate。
    private func pasteURLToExplain() {
        guard let parsed = ExplainRouteInput.pasteCandidate(
            from: UIPasteboard.general.string) else {
            pasteRouteMessage = "剪贴板里没有可识别的 URL "
                + "或域名，先复制一条链接再试。"
            return
        }
        pasteRouteMessage = nil
        pasteRouteTarget = ExplainPasteTarget(
            host: parsed.host, port: parsed.port)
    }

    // MARK: 分区

    private var toolsSection: some View {
        Section {
            NavigationLink {
                ExplainRouteView()
            } label: {
                OrbitToolLinkRow(
                    title: "Explain Route",
                    subtitle: "输入域名/IP，看命中规则与实际出站",
                    systemImage: "arrow.triangle.branch",
                    tint: OrbitTheme.accent)
            }
            Button {
                pasteURLToExplain()
            } label: {
                OrbitToolLinkRow(
                    title: "粘贴 URL 解释路由",
                    subtitle: "读剪贴板链接，直接看命中规则与出站",
                    systemImage: "doc.on.clipboard",
                    tint: OrbitTheme.accent)
            }
            .buttonStyle(.plain)
            if let pasteRouteMessage {
                Label(pasteRouteMessage,
                      systemImage: "exclamationmark.circle")
                    .font(.footnote)
                    .foregroundStyle(OrbitTheme.warning)
            }
            NavigationLink {
                TemporaryRulesEditorView()
            } label: {
                OrbitToolLinkRow(
                    title: "临时规则",
                    subtitle: temporaryRuleCount > 0
                        ? "\(temporaryRuleCount) 条生效中"
                        : "1 分钟–24 小时，到期自动失效",
                    systemImage: "clock.badge",
                    tint: .orange)
            }
            NavigationLink {
                RuleHitCountsView()
            } label: {
                OrbitToolLinkRow(
                    title: "规则命中计数",
                    subtitle: hitCountTotal > 0
                        ? "共命中 \(hitCountTotal) 次"
                        : "暂无计数",
                    systemImage: "chart.bar.fill",
                    tint: .blue)
            }
            NavigationLink {
                DNSSourceSummaryView()
            } label: {
                OrbitToolLinkRow(
                    title: "DNS 来源",
                    subtitle: dnsRecordCount == 0
                        ? "暂无解析来源记录"
                        : "最近 \(dnsRecordCount) 条解析",
                    systemImage: "network",
                    tint: .teal)
            }
        } header: {
            OrbitSectionHeader(title: "路由与规则工具",
                               systemImage: "wrench.and.screwdriver",
                               tint: OrbitTheme.accent)
        }
    }

    private var subscriptionSection: some View {
        Section {
            if subscriptionUsages.isEmpty {
                SubscriptionUsageCard(usage: nil)
                    .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                              bottom: 6, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            } else {
                ForEach(Array(subscriptionUsages.prefix(
                    OrbitRenderCaps.subscriptionCards)),
                        id: \.group) { item in
                    SubscriptionUsageCard(
                        usage: item.usage,
                        title: "订阅用量 · \(item.group)")
                        .listRowInsets(EdgeInsets(
                            top: 6, leading: 16,
                            bottom: 6, trailing: 16))
                        .listRowBackground(Color.clear)
                        .listRowSeparator(.hidden)
                }
            }
        } header: {
            OrbitSectionHeader(
                title: "订阅",
                systemImage: "gauge.with.dots.needle.33percent",
                tint: .purple)
        } footer: {
            Text("用量来自订阅响应头 subscription-userinfo，"
                 + "刷新远程资源或重新导入订阅时更新；"
                 + "服务未返回时如实显示暂无。"
                 + (subscriptionUsages.count
                    > OrbitRenderCaps.subscriptionCards
                    ? "仅显示前 \(OrbitRenderCaps.subscriptionCards) 组，"
                      + "共 \(subscriptionUsages.count) 组。"
                    : ""))
        }
    }

    @ViewBuilder
    private func dnsSection(config: DNSConfig) -> some View {
        Section {
            DNSConfigRows(config: config)
            if dnsSummaryRows.isEmpty {
                Text("暂无 DNS 来源记录，开启连接并产生域名解析后，"
                     + "这里按缓存/Host/Fake-IP/上游等来源汇总。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(dnsSummaryRows) { row in
                    DNSSourceSummaryRowView(row: row)
                }
            }
        } header: {
            OrbitSectionHeader(title: "DNS / Fake-IP",
                               systemImage: "network",
                               tint: .teal)
        } footer: {
            Text("配置取自当前配置 [General] 的 dns-server / "
                 + "encrypted-dns-server / fake-ip；来源汇总为"
                 + "最近解析记录聚合，逐条记录在「DNS 来源」。")
        }
    }

    private var policyStatsSection: some View {
        Section {
            if policyStats.isEmpty {
                Text("暂无连接数据，产生流量后这里按策略聚合"
                     + "连接数与流量；逐条请求在「工具 > 请求记录」。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(Array(policyStats.prefix(10))) { stat in
                    HStack(spacing: 10) {
                        PolicyPill(policy: stat.policy)
                        Text("\(stat.count) 条连接"
                             + (stat.failed > 0
                                ? " · 失败 \(stat.failed)" : ""))
                            .font(.caption)
                            .foregroundStyle(stat.failed > 0
                                             ? OrbitTheme.danger
                                             : .secondary)
                        Spacer()
                        Text("↑ \(formatBytes(stat.upload))  ↓ \(formatBytes(stat.download))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                    .accessibilityElement(children: .combine)
                }
            }
        } header: {
            OrbitSectionHeader(title: "按策略聚合",
                               systemImage: "chart.pie.fill",
                               count: policyStats.isEmpty
                                   ? nil : policyStats.count,
                               tint: OrbitTheme.accent)
        } footer: {
            if policyStats.count > 10 {
                Text("仅显示流量前 10 个策略，共 \(policyStats.count) 个；"
                     + "逐条请求在「工具 > 请求记录」。")
            }
        }
    }

    private var hitCountsSection: some View {
        Section {
            if hitCountRows.isEmpty {
                Text("暂无命中计数，开启连接并产生流量后，"
                     + "命中最多的规则会出现在这里。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(hitCountRows) { row in
                    RuleHitCountRowView(row: row)
                }
            }
        } header: {
            HStack(spacing: 8) {
                OrbitSectionHeader(title: "规则命中计数",
                                   systemImage: "chart.bar.fill",
                                   count: hitCountTotal > 0
                                       ? hitCountTotal : nil,
                                   tint: .blue)
                Spacer()
                if !hitCountRows.isEmpty {
                    OrbitCapsuleButton(title: "重置",
                                       systemImage: "trash",
                                       tint: OrbitTheme.danger) {
                        showHitResetConfirm = true
                    }
                }
            }
        } footer: {
            Text("计数由隧道真实流量累计；Explain Route 求值"
                 + "不计入。全表在「路由与规则工具 > 规则命中计数」。")
        }
    }

    private var scriptSection: some View {
        Section {
            if state.profile.scripts.isEmpty {
                Text("当前配置没有 [Script]；脚本运行日志在"
                     + "「工具 > 运行日志」按分类筛选。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(Array(scriptTypeCounts.enumerated()),
                        id: \.offset) { _, item in
                    HStack {
                        OrbitIconLabel(title: item.type,
                                       systemImage: "curlybraces",
                                       tint: .purple)
                        Spacer()
                        Text("\(item.count) 个")
                            .foregroundStyle(.secondary)
                            .monospacedDigit()
                    }
                }
            }
        } header: {
            OrbitSectionHeader(title: "脚本",
                               systemImage: "curlybraces",
                               count: state.profile.scripts.count,
                               tint: .purple)
        } footer: {
            Text("脚本管理在「配置 > 内容编辑 > 脚本」。")
        }
    }

    /// 一键诊断结论：无问题显示 Network OK，否则逐条列
    /// 问题（只报已有数据源能证实的项，不编造）。
    private func networkProblems() -> [String] {
        let configErrors = state.issues
            .filter { $0.level == .error }.count
        let dnsErrors = dnsErrorCount
        var problems: [String] = []
        if !vpn.isOn { problems.append("隧道未连接") }
        if configErrors > 0 {
            problems.append("配置有 \(configErrors) 个错误")
        }
        if traffic.failedCount > 0 {
            problems.append("最近请求失败 \(traffic.failedCount) 条")
        }
        if dnsErrors > 0 {
            problems.append("DNS 错误日志 \(dnsErrors) 条")
        }
        return problems
    }

    /// 一键诊断结论区：结论行（Network OK / 问题数）+
    /// NetworkDiagnostics 逐项检查（VPN/延迟/DNS/泄漏/NAT/
    /// IPv6/强制门户，无数据源标「未测」）+ 既有问题清单
    /// （配置错误/请求失败/DNS 错误日志）。点「一键诊断」
    /// 主动跑 STUN NAT 探测与 DNS 泄漏探测（走当前网络
    /// 路径）并把结果喂入报告；探测只在点按时运行。
    @ViewBuilder
    private func networkSummarySection() -> some View {
        let problems = networkProblems()
        let report = OneTapDiagnostics.report(
            vpnConnected: vpn.isOn,
            outboundNode: state.currentNodeName,
            nodeLatencyMs: state.currentLatency,
            latestDNS: latestDNSRecord,
            stun: stunResult,
            dnsLeak: dnsLeakResult)
        let failedChecks = report.checks
            .filter { $0.status == .fail }.count
        let issueCount = problems.count + failedChecks
        // 隧道未连接同时出现在 problems 与检查项里，
        // 结论只报「有问题」，明细逐条看，不重复计数误导。
        let healthy = issueCount == 0
        Section {
            HStack(spacing: 10) {
                Image(systemName: healthy
                      ? "checkmark.seal.fill"
                      : "exclamationmark.triangle.fill")
                    .font(.title3)
                    .foregroundStyle(healthy
                                     ? OrbitTheme.success
                                     : OrbitTheme.warning)
                VStack(alignment: .leading, spacing: 3) {
                    Text(healthy ? "Network OK" : "发现问题")
                        .font(.headline)
                    Text(healthy
                         && stunResult == nil
                         && dnsLeakResult == nil
                         ? "连接、配置与 DNS 暂无异常记录；"
                           + "NAT 与 DNS 泄漏点「一键诊断」"
                           + "主动探测"
                         : report.summaryLine)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                    if !problems.isEmpty {
                        Text(problems.joined(separator: "；"))
                            .font(.caption)
                            .foregroundStyle(OrbitTheme.warning)
                    }
                }
                Spacer()
                if probeStage != nil {
                    OrbitCapsuleButton(
                        title: "取消",
                        systemImage: "xmark",
                        prominent: false,
                        tint: OrbitTheme.danger) {
                        probeTask?.cancel()
                    }
                } else {
                    OrbitCapsuleButton(
                        title: "一键诊断",
                        systemImage: "stethoscope",
                        prominent: true,
                        tint: OrbitTheme.success) {
                        runOneTapDiagnostics()
                    }
                }
            }
            .padding(.vertical, 4)
            if let probeStage {
                HStack(spacing: 8) {
                    ProgressView()
                    Text(probeStage)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                .accessibilityLabel(probeStage)
            }
            ForEach(Array(report.checks.enumerated()),
                    id: \.offset) { _, check in
                DiagnosticCheckRowView(check: check)
            }
            DisclosureGroup {
                TextField("自有探测域名，如 leak.example.com",
                          text: $customTriggerDomain)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    .font(.system(.footnote,
                                  design: .monospaced))
                TextField("结果 URL 模板（含 {id}），如 "
                          + "https://example.com/leak/{id}",
                          text: $customResultURLTemplate)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    .font(.system(.footnote,
                                  design: .monospaced))
                Text("两项都填则用自有服务（权威域名记录来"
                     + "查询的解析器，结果返回 bash.ws 同格式"
                     + " JSON），不再联系 bash.ws；留空用 "
                     + "bash.ws。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            } label: {
                Label("DNS 泄漏探测服务",
                      systemImage: "server.rack")
                    .font(.subheadline.weight(.medium))
            }
        } header: {
            OrbitSectionHeader(title: "一键诊断",
                               systemImage: "stethoscope",
                               tint: healthy
                                   ? OrbitTheme.success
                                   : OrbitTheme.warning)
        } footer: {
            Text("结论基于当前连接状态、节点延迟与最近 DNS "
                 + "解析记录；点「一键诊断」另行主动探测："
                 + "STUN 测 NAT 类型与映射地址、唯一子域名"
                 + "测 DNS 泄漏，均走当前网络路径（VPN 开时"
                 + "经隧道按规则分流），结果 10 分钟内有效。"
                 + "泄漏探测会把随机子域名交给探测服务"
                 + "（默认 bash.ws），只在点按时运行；IPv6/"
                 + "强制门户暂无探测数据源，如实标「未测」。")
        }
    }

    /// 一键诊断主动探测：先 STUN（映射地址经 GeoIP 得
    /// 出口国家），再 DNS 泄漏（预期上游取当前配置，
    /// 出口国家喂判定）。顺序跑避免两类探测互相干扰，
    /// 全程可取消；旧结果先清，避免误读为本次结论。
    private func runOneTapDiagnostics() {
        refresh(forceHeavy: true)
        probeTask?.cancel()
        stunResult = nil
        dnsLeakResult = nil
        let config = dnsConfig
        let vpnConnected = vpn.isOn
        let triggerDomain = customTriggerDomain
        let resultTemplate = customResultURLTemplate
        probeStage = "正在探测 NAT 类型（STUN）…"
        probeTask = Task {
            let stun = await STUNProbe.run()
            if Task.isCancelled {
                probeStage = nil
                return
            }
            stunResult = stun
            probeStage = "正在探测 DNS 泄漏（唯一子域名）…"
            var leakConfig = DNSLeakProbeConfig()
            leakConfig.customTriggerDomain =
                triggerDomain.isEmpty ? nil : triggerDomain
            leakConfig.customResultURLTemplate =
                resultTemplate.isEmpty ? nil : resultTemplate
            let upstreamDescriptions =
                config.servers.map(\.host)
                + config.tcpServers.map(\.host)
                + config.dohURLs.compactMap(\.host)
                + config.dotEndpoints.map { $0.host }
                + config.doqEndpoints.map { $0.host }
                + config.doh3Endpoints.map { $0.host }
            let expectations = DNSLeakProbe.expectations(
                upstreamDescriptions: upstreamDescriptions)
            leakConfig.expectedResolvers =
                expectations.resolverIPs
            leakConfig.expectedProviderKeywords =
                expectations.providerKeywords
            if vpnConnected, let mappedIP = stun.mapped?.ip,
               let code = GeoIPStore.shared.current?
                   .countryCode(forIP: mappedIP) {
                leakConfig.expectedCountryName =
                    DNSLeakProbe.countryName(forCode: code)
            }
            let leak = await DNSLeakProbe.run(
                config: leakConfig)
            if !Task.isCancelled {
                dnsLeakResult = leak
            }
            probeStage = nil
            probeTask = nil
            refresh(forceHeavy: true)
        }
    }

    private var scriptTypeCounts: [(type: String, count: Int)] {
        var counts: [String: Int] = [:]
        for script in state.profile.scripts {
            counts[script.type.lowercased(), default: 0] += 1
        }
        return counts
            .map { (type: $0.key, count: $0.value) }
            .sorted { $0.type < $1.type }
    }
}

// MARK: - 出站模式卡

/// 规则 / 全局 / 直连三模式切换卡。持久化走既有
/// SharedConfig.saveOutboundMode（与首页分段、脚本
/// $surge.setOutboundMode 同一存储）；保存即发 Darwin
/// 通知，运行中的隧道热生效，无需重启连接。
struct OutboundModeCard: View {
    let profile: Profile
    var onModeChange: ((OutboundMode) -> Void)?

    @State private var mode: OutboundMode =
        .normalized(SharedConfig.outboundMode())

    /// 展示顺序固定为 规则 / 全局 / 直连（与 allCases 的
    /// rule/direct/globalProxy 声明序不同，按用户心智排）。
    static let displayModes: [OutboundMode] =
        [.rule, .globalProxy, .direct]

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                OrbitIconBadge(systemImage: mode.systemImage,
                               tint: OrbitTheme.accent, size: 28)
                Text("出站模式")
                    .font(.headline)
                Spacer()
                Text(mode.displayName)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(OrbitTheme.accent)
                    .padding(.horizontal, 9)
                    .padding(.vertical, 4)
                    .liquidGlassCapsule(
                        tint: OrbitTheme.accent.opacity(0.35))
                    .contentTransition(.numericText())
            }
            // 醒目玻璃胶囊三模式切换（规则 / 全局 / 直连），
            // 首页大连接卡与本卡共用同一组件与持久化口径。
            OutboundModeSegmented(profile: profile, mode: $mode)
            Text("切换后立即生效（已建立的连接不受影响）。")
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(16)
        .frame(maxWidth: 760, alignment: .leading)
        .orbitCard(tint: OrbitTheme.accent.opacity(0.22))
        .frame(maxWidth: .infinity)
        .animation(.easeInOut(duration: 0.25), value: mode)
        .onAppear {
            // 同步设置页 / 脚本在别处改过的模式。
            mode = .normalized(SharedConfig.outboundMode())
        }
        .onChange(of: mode) { newMode in
            SharedConfig.saveOutboundMode(newMode.rawValue)
            onModeChange?(newMode)
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("出站模式，当前\(mode.displayName)")
    }
}


/// 出站模式分段控件（规则 / 全局 / 直连）+ 模式说明 +
/// 全局目标。首页大连接卡内嵌与诊断页 OutboundModeCard
/// 共用；持久化由调用方 onChange 写 SharedConfig，
/// 与设置页 Picker、脚本 $surge.setOutboundMode 同一存储。
struct OutboundModeSegmented: View {
    let profile: Profile
    @Binding var mode: OutboundMode

    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            OrbitGlassSegmentedControl(
                items: OutboundModeCard.displayModes.map {
                    .init(title: $0.shortName, systemImage: $0.systemImage)
                },
                selection: Binding(
                    get: {
                        OutboundModeCard.displayModes
                            .firstIndex(of: mode) ?? 0
                    },
                    set: { mode = OutboundModeCard.displayModes[$0] }),
                tint: OrbitTheme.accent)
            Text(mode.subtitle)
                .font(.caption)
                .foregroundStyle(.secondary)
            if mode == .globalProxy {
                Label("全局目标：\(OutboundModeDecider.globalPolicy(profile: profile))",
                      systemImage: "globe")
                    .font(.caption.weight(.medium))
                    .foregroundStyle(OrbitTheme.accent)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
        }
        .animation(.easeInOut(duration: 0.25), value: mode)
    }
}

// MARK: - 引擎状况卡

/// 引擎状况纯解析（可单测）：从共享日志里取 Tunnel 进程
/// 最近一次内存自检值。MemoryGuard.logFootprint 的文案为
/// 「内存 X.XMB（上下文，扩展上限约 50MB）」，进程字段为
/// Tunnel；解析不到返回 nil，界面如实标注来源、不编造。
enum EngineStatusParser {
    static func tunnelMemory(
        entries: [OrbitLog.Entry]
    ) -> (megabytes: Double, at: Date)? {
        // loadEntries 最新在前，首个命中即最近一次自检。
        for entry in entries
        where entry.process == "Tunnel"
            && entry.category == .memory {
            if let mb = memoryMegabytes(in: entry.message) {
                return (mb, entry.time)
            }
        }
        return nil
    }

    static func memoryMegabytes(in message: String) -> Double? {
        guard let marker = message.range(of: "内存 ") else { return nil }
        let tail = message[marker.upperBound...]
        var number = ""
        for character in tail {
            if character.isNumber || character == "." {
                number.append(character)
            } else {
                break
            }
        }
        guard tail.dropFirst(number.count).hasPrefix("MB") else {
            return nil
        }
        return Double(number)
    }

    /// 内存占比与分档色阈值（MB）：>40 红、>30 黄、其余绿，
    /// 与 MemoryGuard.logFootprint 的日志分级口径一致。
    static func memoryLevel(megabytes: Double) -> Int {
        megabytes > 40 ? 2 : (megabytes > 30 ? 1 : 0)
    }
}

/// 引擎状况卡（诊断页概览顶部）：内存占用/剩余（50MB 上限）、
/// 连接记录、DNS 缓存、预留地址（Fake-IP）、DNS 错误、
/// 解析器统计。数据来源如实标注：
/// - 内存优先取共享日志中 Tunnel 最近自检值；读不到时显示
///   App 进程 phys_footprint 并注明非 Tunnel 占用；
/// - DNS 缓存/解析器统计经 LocalAPIRPC GET /v1/dns 向运行中
///   隧道取真实计数，隧道未运行/无响应显示「—」；
/// - 连接数为已记录请求数（无活跃连接数数据源，不冒充）；
/// - Fake-IP 已分配数经 /v1/dns cache.fakeIPAllocated
///   取隧道真实映射数，无响应时只显示配置网段。
struct EngineStatusCard: View {
    let records: [TrafficRecord]
    let dnsConfig: DNSConfig
    let logEntries: [OrbitLog.Entry]
    let isConnected: Bool

    @State private var dnsCacheStats: [String: Int]?
    @State private var appMemoryMB = MemoryGuard.footprintMB()

    private static let limitMB: Double = 50

    private func memoryColor(megabytes: Double) -> Color {
        switch EngineStatusParser.memoryLevel(
            megabytes: megabytes) {
        case 2: return OrbitTheme.danger
        case 1: return OrbitTheme.warning
        default: return OrbitTheme.success
        }
    }

    var body: some View {
        // 内存审计：一次 body 只扫一遍日志算齐计数、
        // 只解析一次隧道内存自检（旧实现每个计算属性
        // 各扫一遍最多 500 条日志，body 内多次访问）。
        var dnsError = 0, dnsWarn = 0
        for entry in logEntries where entry.category == .dns {
            if entry.level == .error { dnsError += 1 }
            else if entry.level == .warn { dnsWarn += 1 }
        }
        let failedCount = records.lazy.filter(\.failed).count
        let tunnelMemory = EngineStatusParser.tunnelMemory(
            entries: logEntries)
        let primaryMemoryMB = tunnelMemory?.megabytes
            ?? appMemoryMB
        let memoryColor = memoryColor(megabytes: primaryMemoryMB)
        return VStack(alignment: .leading, spacing: 12) {
            HStack(spacing: 10) {
                OrbitIconBadge(systemImage: "cpu.fill",
                               tint: memoryColor, size: 28)
                Text("引擎状况").font(.headline)
                Spacer()
                Text(isConnected ? "隧道运行中" : "隧道未连接")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(isConnected
                                     ? OrbitTheme.success : .secondary)
            }
            memoryBlock(megabytes: primaryMemoryMB,
                        tunnelMemory: tunnelMemory,
                        color: memoryColor)
            Divider()
            statusRow(title: "连接数", systemImage: "arrow.up.arrow.down",
                      tint: .orange,
                      value: "\(records.count) 条记录"
                          + (failedCount > 0
                             ? " · 失败 \(failedCount)" : ""))
            statusRow(title: "DNS 缓存", systemImage: "tray.full.fill",
                      tint: .teal, value: dnsCacheText)
            statusRow(title: "预留地址 (Fake-IP)",
                      systemImage: "theatermasks", tint: .purple,
                      value: fakeIPText)
            statusRow(title: "DNS 错误",
                      systemImage: "exclamationmark.triangle.fill",
                      tint: dnsError > 0
                          ? OrbitTheme.danger : .secondary,
                      value: "\(dnsError) 错误 · \(dnsWarn) 警告")
            statusRow(title: "解析器统计", systemImage: "network",
                      tint: .blue, value: resolverText)
            Text(sourceNote)
                .font(.caption2)
                .foregroundStyle(.secondary)
        }
        .padding(16)
        .frame(maxWidth: 760, alignment: .leading)
        .orbitCard(tint: memoryColor.opacity(0.18))
        .frame(maxWidth: .infinity)
        .task(id: isConnected) {
            appMemoryMB = MemoryGuard.footprintMB()
            while !Task.isCancelled {
                await fetchDNSStats()
                appMemoryMB = MemoryGuard.footprintMB()
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel(
                "引擎状况，内存 "
                + String(format: "%.1f MB", primaryMemoryMB))
    }

    private func memoryBlock(
        megabytes: Double,
        tunnelMemory: (megabytes: Double, at: Date)?,
        color: Color) -> some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(String(format: "%.1f MB", megabytes))
                    .font(.system(.title, design: .rounded)
                        .weight(.bold).monospacedDigit())
                    .foregroundStyle(color)
                    .contentTransition(.numericText())
                Text("/ \(Int(Self.limitMB)) MB 上限")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                Text("剩余 \(String(format: "%.1f", max(0, Self.limitMB - megabytes))) MB")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(color)
                    .contentTransition(.numericText())
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.secondary.opacity(0.16))
                    Capsule()
                        .fill(color.gradient)
                        .frame(width: max(
                            8, geo.size.width
                                * CGFloat(min(1, megabytes
                                              / Self.limitMB))))
                }
            }
            .frame(height: 10)
            .accessibilityHidden(true)
            Text(memorySourceText(tunnelMemory: tunnelMemory))
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func memorySourceText(
        tunnelMemory: (megabytes: Double, at: Date)?) -> String {
        if let tunnelMemory {
            return "Tunnel 进程占用（共享日志最近自检 "
                + tunnelMemory.at.formatted(date: .omitted,
                                            time: .standard)
                + "）；>30 MB 黄、>40 MB 红。"
        }
        return "App 进程占用（phys_footprint）；Tunnel 占用暂无"
            + "共享日志记录，连接后周期自检会写入。"
    }

    private var dnsCacheText: String {
        guard let stats = dnsCacheStats,
              let entries = stats["entries"] else {
            return isConnected ? "—（暂无响应）" : "—（隧道未运行）"
        }
        let hits = stats["hits"] ?? 0
        let misses = stats["misses"] ?? 0
        return "\(entries) 条 · 命中 \(hits) / 未命中 \(misses)"
    }

    private var fakeIPText: String {
        guard dnsConfig.fakeIPEnabled else { return "未启用" }
        if let allocated = dnsCacheStats?["fakeIPAllocated"] {
            let capacity = dnsCacheStats?["fakeIPCapacity"] ?? 0
            return capacity > 0
                ? "\(dnsConfig.fakeIPRange) · 已分配 "
                    + "\(allocated)/\(capacity)"
                : "\(dnsConfig.fakeIPRange) · 已分配 \(allocated)"
        }
        return dnsConfig.fakeIPRange
    }

    private var resolverText: String {
        if let stats = dnsCacheStats,
           let upstream = stats["upstreamQueries"] {
            let prefetches = stats["prefetches"] ?? 0
            return "上游查询 \(upstream) · 预取 \(prefetches)"
        }
        let configured = dnsConfig.servers.count
            + dnsConfig.dohURLs.count + dnsConfig.dotEndpoints.count
            + dnsConfig.doqEndpoints.count
            + dnsConfig.doh3Endpoints.count
        return configured > 0
            ? "上游 \(configured) 个（配置）· 查询 —"
            : "未配置上游 · 查询 —"
    }

    private var sourceNote: String {
        "连接数为已记录请求数（非实时活跃连接）；DNS 错误为"
            + "最近 \(logEntries.count) 条共享日志内计数；"
            + "Fake-IP 已分配数为隧道实时映射数，无响应时只显示网段。"
    }

    private func statusRow(title: String, systemImage: String,
                           tint: Color, value: String) -> some View {
        HStack(spacing: 10) {
            OrbitIconBadge(systemImage: systemImage, tint: tint,
                           size: 24)
            Text(title).font(.subheadline)
            Spacer()
            Text(value)
                .font(.subheadline.monospacedDigit().weight(.medium))
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .minimumScaleFactor(0.75)
                .contentTransition(.numericText())
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title)：\(value)")
    }

    /// 向运行中隧道取 DNS 缓存/解析器真实计数
    /// （GET /v1/dns 的 cache 字段）；失败清空为「—」，
    /// 不保留过期数字冒充实时。
    @MainActor
    private func fetchDNSStats() async {
        guard isConnected else {
            dnsCacheStats = nil
            return
        }
        do {
            let response = try await LocalAPIRPC.call(
                method: "GET", path: "/v1/dns", timeout: 2)
            guard response.status == 200,
                  let cache = response.json["cache"]
                      as? [String: Any] else {
                dnsCacheStats = nil
                return
            }
            var parsed: [String: Int] = [:]
            for (key, value) in cache {
                if let number = value as? NSNumber {
                    parsed[key] = number.intValue
                }
            }
            dnsCacheStats = parsed.isEmpty ? nil : parsed
        } catch LocalAPIRPC.RPCError.busy {
            // 另一条 RPC 在途：保留上一轮真实计数，下轮再刷。
            return
        } catch {
            dnsCacheStats = nil
        }
    }
}

// MARK: - 流量图表（近 60 秒）

/// 近 60 秒上下行速率图卡：图例 + 峰值 + 自绘双线曲线
/// （RateSparkline）+ 时间轴标注 + 当前速率。
struct TrafficRateChartCard: View {
    let samples: [TrafficSample]
    var windowSeconds: TimeInterval = 60
    var now: Date = Date()

    private var windowed: [TrafficSample] {
        TrafficChartSeries.window(samples: samples, now: now,
                                  seconds: windowSeconds)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 14) {
                legendItem(title: "下行", color: OrbitTheme.download)
                legendItem(title: "上行", color: OrbitTheme.upload)
                Spacer()
                Text("峰值 \(formatRate(TrafficChartSeries.peakRate(samples: windowed)))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .contentTransition(.numericText())
            }
            if windowed.count > 1 {
                RateSparkline(samples: windowed, height: 88)
                HStack {
                    Text("-\(Int(windowSeconds)) 秒")
                    Spacer()
                    Text("现在")
                }
                .font(.caption2.monospacedDigit())
                .foregroundStyle(.secondary)
            } else {
                HStack(spacing: 12) {
                    OrbitIconBadge(systemImage: "waveform.path.ecg",
                                   tint: .secondary, size: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("暂无速率数据")
                            .font(.subheadline.weight(.medium))
                        Text("开启连接并产生流量后，这里显示近 "
                             + "\(Int(windowSeconds)) 秒速率曲线。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
                .padding(.vertical, 8)
            }
            if let last = windowed.last {
                HStack(spacing: 14) {
                    Label("↓ \(formatRate(last.downloadRate))",
                          systemImage: "arrow.down")
                        .foregroundStyle(OrbitTheme.download)
                    Label("↑ \(formatRate(last.uploadRate))",
                          systemImage: "arrow.up")
                        .foregroundStyle(OrbitTheme.upload)
                    Spacer()
                    Text("\(windowed.count) 个采样")
                        .foregroundStyle(.secondary)
                }
                .font(.caption.monospacedDigit().weight(.medium))
                .contentTransition(.numericText())
            }
        }
        .padding(14)
        .frame(maxWidth: 760, alignment: .leading)
        .orbitCard()
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("近 \(Int(windowSeconds)) 秒流量速率图")
    }

    private func legendItem(title: String, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(title)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }
}

// MARK: - 订阅用量卡

/// 订阅用量 / 到期卡：进度条（按用量健康度着色）、已用/总量/
/// 剩余、上下行拆分、到期日与剩余天数。usage 为 nil 时显示
/// 空状态（服务未返回 subscription-userinfo）。
struct SubscriptionUsageCard: View {
    let usage: SubscriptionUsage?
    var title: String = "订阅用量"
    var now: Date = Date()

    var body: some View {
        VStack(alignment: .leading, spacing: 10) {
            HStack(spacing: 10) {
                OrbitIconBadge(
                    systemImage: "gauge.with.dots.needle.33percent",
                    tint: .purple, size: 28)
                Text(title)
                    .font(.headline)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                if let usage {
                    expiryBadge(usage)
                }
            }
            if let usage {
                usageBody(usage)
            } else {
                Text("暂无用量信息。订阅服务未返回 subscription-userinfo，"
                     + "或尚未刷新订阅。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(16)
        .frame(maxWidth: 760, alignment: .leading)
        .orbitCard(tint: Color.purple.opacity(0.20))
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(accessibilityText)
    }

    @ViewBuilder
    private func usageBody(_ usage: SubscriptionUsage) -> some View {
        progressBar(usage)
        HStack(alignment: .firstTextBaseline, spacing: 6) {
            Text(usage.usedBytes.map(formatBytes) ?? "已用未知")
                .font(.system(.title3, design: .rounded)
                    .weight(.bold).monospacedDigit())
                .contentTransition(.numericText())
            Text(usage.total.map { "/ \(formatBytes($0))" }
                 ?? "/ 不限量或总量未知")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
            Spacer()
            if let remaining = usage.remainingBytes {
                Text("剩余 \(formatBytes(remaining))")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(levelColor(usage.usageLevel))
                    .contentTransition(.numericText())
            }
        }
        HStack(spacing: 14) {
            Label("↓ \(usage.download.map(formatBytes) ?? "—")",
                  systemImage: "arrow.down")
                .foregroundStyle(OrbitTheme.download)
            Label("↑ \(usage.upload.map(formatBytes) ?? "—")",
                  systemImage: "arrow.up")
                .foregroundStyle(OrbitTheme.upload)
            Spacer()
            if let fetchedAt = usage.fetchedAt {
                Text("更新于 \(fetchedAt.formatted(date: .omitted, time: .shortened))")
                    .foregroundStyle(.secondary)
            }
        }
        .font(.caption.monospacedDigit())
        if let expire = usage.expire {
            Label(expiryText(usage, expire: expire),
                  systemImage: "calendar")
                .font(.caption.weight(.medium))
                .foregroundStyle(expiryColor(usage.expiryState(now: now)))
        }
    }

    private func progressBar(_ usage: SubscriptionUsage) -> some View {
        GeometryReader { geo in
            ZStack(alignment: .leading) {
                Capsule()
                    .fill(Color.secondary.opacity(0.16))
                if let fraction = usage.usedFraction, fraction > 0 {
                    Capsule()
                        .fill(levelColor(usage.usageLevel).gradient)
                        .frame(width: max(10, geo.size.width
                                           * CGFloat(fraction)))
                }
            }
        }
        .frame(height: 10)
        .animation(.easeInOut(duration: 0.4),
                   value: usage.usedFraction)
        .accessibilityHidden(true)
    }

    @ViewBuilder
    private func expiryBadge(_ usage: SubscriptionUsage) -> some View {
        let state = usage.expiryState(now: now)
        if state != .unknown {
            Text(badgeText(usage, state: state))
                .font(.caption.weight(.semibold))
                .foregroundStyle(expiryColor(state))
                .padding(.horizontal, 9)
                .padding(.vertical, 4)
                .liquidGlassCapsule(
                    tint: expiryColor(state).opacity(0.35))
        }
    }

    private func badgeText(_ usage: SubscriptionUsage,
                           state: SubscriptionUsage.ExpiryState) -> String {
        switch state {
        case .expired: return "已到期"
        case .expiringSoon:
            return "剩 \(usage.remainingDays(now: now) ?? 0) 天"
        case .active:
            return "剩 \(usage.remainingDays(now: now) ?? 0) 天"
        case .unknown: return ""
        }
    }

    private func expiryText(_ usage: SubscriptionUsage,
                            expire: Date) -> String {
        let date = expire.formatted(date: .abbreviated, time: .omitted)
        if usage.isExpired(now: now) {
            return "\(date) 已到期"
        }
        return "\(date) 到期 · 剩余 \(usage.remainingDays(now: now) ?? 0) 天"
    }

    private func levelColor(
        _ level: SubscriptionUsage.UsageLevel) -> Color {
        switch level {
        case .unknown: return .secondary
        case .normal: return OrbitTheme.success
        case .high: return OrbitTheme.warning
        case .exhausted: return OrbitTheme.danger
        }
    }

    private func expiryColor(
        _ state: SubscriptionUsage.ExpiryState) -> Color {
        switch state {
        case .unknown: return .secondary
        case .expired: return OrbitTheme.danger
        case .expiringSoon: return OrbitTheme.warning
        case .active: return OrbitTheme.success
        }
    }

    private var accessibilityText: String {
        guard let usage else { return "\(title)，暂无用量信息" }
        var parts = [title]
        if let used = usage.usedBytes {
            parts.append("已用 \(formatBytes(used))")
        }
        if let total = usage.total {
            parts.append("总量 \(formatBytes(total))")
        }
        if let days = usage.remainingDays(now: now) {
            parts.append(usage.isExpired(now: now)
                         ? "已到期" : "剩余 \(days) 天")
        }
        return parts.joined(separator: "，")
    }
}

// MARK: - DNS 配置摘要行

/// DNS/Fake-IP 配置摘要行（概览与 DNS 分段共用）。
/// 诊断页粘贴 URL 的导航目标（Identifiable 供
/// navigationDestination(item:) 使用）。
struct ExplainPasteTarget: Identifiable, Equatable {
    let host: String
    let port: Int
    var id: String { "\(host):\(port)" }
}

struct DNSConfigRows: View {
    let config: DNSConfig

    var body: some View {
        Group {
            if !config.hasExplicitDNSSettings {
                Label("未显式配置 DNS（无 dns-server / "
                      + "encrypted-dns-server / fake-ip）",
                      systemImage: "info.circle")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            diagRow(title: "上游 DNS", systemImage: "server.rack",
                    tint: .teal,
                    value: config.servers.isEmpty
                        ? "未配置"
                        : config.servers.map {
                            $0.port == 53 ? $0.host
                                          : "\($0.host):\($0.port)"
                          }.joined(separator: ", "))
            if !config.dohURLs.isEmpty {
                diagRow(title: "DoH", systemImage: "lock.shield",
                        tint: .teal,
                        value: config.dohURLs
                            .map(\.absoluteString)
                            .joined(separator: ", "))
            }
            if !config.dotEndpoints.isEmpty {
                diagRow(title: "DoT", systemImage: "lock.shield",
                        tint: .teal,
                        value: config.dotEndpoints
                            .map { "tls://\($0.host):\($0.port)" }
                            .joined(separator: ", "))
            }
            if !config.doqEndpoints.isEmpty {
                diagRow(title: "DoQ", systemImage: "lock.shield",
                        tint: .teal,
                        value: config.doqEndpoints
                            .map { "quic://\($0.host):\($0.port)" }
                            .joined(separator: ", "))
            }
            diagRow(title: "Fake-IP", systemImage: "theatermasks",
                    tint: config.fakeIPEnabled
                        ? OrbitTheme.success : .secondary,
                    value: config.fakeIPEnabled
                        ? "开启 · \(config.fakeIPRange)" : "关闭")
            if !config.alwaysRealIPPatterns.isEmpty {
                diagRow(title: "真实 IP 例外",
                        systemImage: "checkmark.shield",
                        tint: .teal,
                        value: config.alwaysRealIPPatterns
                            .joined(separator: ", "))
            }
            if config.hijackDNS {
                diagRow(title: "Hijack DNS",
                        systemImage: "arrow.triangle.turn.up.right.diamond",
                        tint: .teal, value: "开启")
            }
            ForEach(Array(config.issues.prefix(
                        OrbitRenderCaps.dnsConfigIssues)
                        .enumerated()),
                    id: \.offset) { _, issue in
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(OrbitTheme.warning)
                    Text(issue)
                        .font(.footnote)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            if config.issues.count
                > OrbitRenderCaps.dnsConfigIssues {
                Text("另有 \(config.issues.count - OrbitRenderCaps.dnsConfigIssues) 条配置问题未显示，"
                     + "完整校验在配置页。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        }
    }

    private func diagRow(title: String, systemImage: String,
                         tint: Color, value: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            OrbitIconLabel(title: title, systemImage: systemImage,
                           tint: tint)
            Spacer()
            Text(value)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title)：\(value)")
    }
}

