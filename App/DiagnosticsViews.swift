import SwiftUI

// MARK: - 诊断页与实时视图组件
//
// 本文件包含（唯一主入口：首页下方「诊断」push 进入；
// 设置/请求页不再设诊断入口，请求页只管记录与日志管理）：
// - DiagnosticsView：诊断二级页，概览（一键诊断结论 / 路由与
//   规则工具入口 / 出站模式 / 近 60 秒流量图 / 订阅用量 /
//   DNS 来源汇总与 Fake-IP / 规则命中行号与计数 / 脚本日志）+
//   连接、请求、DNS、日志四个实时分段。Explain Route、临时
//   规则、命中计数全表、DNS 来源全表在 ExplainRouteViews.swift。
// - OutboundModeCard：规则 / 全局 / 直连三模式切换卡
//   （模型与判定在 Core/OutboundMode.swift，持久化走既有
//   SharedConfig.outboundMode，与设置页 Picker 同一存储）。
// - TrafficRateChartCard：近 60 秒上下行速率图，复用 UIHelpers 的
//   自绘 RateSparkline（与首页曲线同一视觉语言，避免引入 Charts
//   的版本差异）；窗口截取为纯函数 TrafficChartSeries，可单测。
// - SubscriptionUsageCard：订阅用量/到期卡（解析在
//   Core/SubscriptionUsage.swift；当前尚无数据写入方，usage 为 nil
//   时显示空状态，不编造数字）。
// - ConnectionLiveView / RequestLiveView / DNSLiveView /
//   LogLiveView：四个实时视图组件，入参为纯数据，可独立复用；
//   刷新由父视图 .task 每 2 秒驱动（refreshTraffic + 重读日志）。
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
        var totalBytes: Int64 { upload + download }
    }

    /// 按总流量降序（并列时按连接数降序、策略名升序，保证稳定）。
    static func make(records: [TrafficRecord]) -> [PolicyStat] {
        var byPolicy: [String: PolicyStat] = [:]
        for record in records {
            var stat = byPolicy[record.policy]
                ?? PolicyStat(policy: record.policy)
            stat.count += 1
            stat.upload += record.upload
            stat.download += record.download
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

/// 诊断二级页：概览 + 连接/请求/DNS/日志实时分段。
/// 作为 push 二级页使用（自带 List，不嵌 NavigationStack，
/// 与规则/脚本等二级页一致）。subscriptionUsage 由调用方注入，
/// 未接线数据前传 nil 显示空状态。
struct DiagnosticsView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState
    @EnvironmentObject var liveRate: LiveRateState
    @EnvironmentObject var vpn: VPNManager
    var subscriptionUsage: SubscriptionUsage?
    var subscriptionTitle: String = "订阅用量"

    @State private var segment = 0
    @State private var logEntries: [OrbitLog.Entry] = []
    /// 规则命中行号缓存（规则原文 -> 行号）：定位要全文
    /// 扫描，旧实现概览 8 行每行每次 body 各扫一遍。
    @State private var hitLineCache: [String: Int] = [:]
    /// DNS 来源记录与汇总（后台载入、预计算，body 不解码/
    /// 不分组；无变化不赋值，防 2 秒轮询整页重绘）。
    @State private var dnsRecords: [DNSResolutionRecord] = []
    @State private var dnsSummaryRows: [DNSSourceSummaryRow] = []
    /// 规则命中计数 Top 行与总数（同上，后台预计算）。
    @State private var hitCountRows: [RuleHitCountRow] = []
    @State private var hitCountTotal = 0
    @State private var temporaryRuleCount = 0
    @State private var showHitResetConfirm = false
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

    private var dnsConfig: DNSConfig {
        DNSConfig.parse(general: state.profile.general)
    }
    private var dnsEntries: [OrbitLog.Entry] {
        logEntries.filter { $0.category == .dns }
    }
    private var scriptEntries: [OrbitLog.Entry] {
        logEntries.filter { $0.category == .script }
    }

    var body: some View {
        // DNS/脚本日志过滤与 DNS 配置解析一次 body 只算一遍。
        let dns = dnsEntries
        let script = scriptEntries
        let config = dnsConfig
        return List {
            Section {
                Picker("诊断视图", selection: $segment) {
                    Text("概览").tag(0)
                    Text("连接").tag(1)
                    Text("请求").tag(2)
                    Text("DNS").tag(3)
                    Text("日志").tag(4)
                }
                .pickerStyle(.segmented)
                .listRowBackground(Color.clear)
                .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                          bottom: 2, trailing: 16))
                .listRowSeparator(.hidden)
            }

            switch segment {
            case 1:
                ConnectionLiveView(
                    records: traffic.records,
                    totals: traffic.totals,
                    uploadRate: liveRate.uploadRate,
                    downloadRate: liveRate.downloadRate,
                    isConnected: vpn.isOn,
                    statusText: vpn.statusText,
                    connectedSince: vpn.connectedSince,
                    currentNodeName: state.currentNodeName)
            case 2:
                RequestLiveView(records: traffic.records)
            case 3:
                DNSLiveView(config: config, entries: dns)
            case 4:
                LogLiveView(entries: logEntries)
            default:
                overviewSections(dns: dns, script: script,
                                 config: config)
            }
        }
        .orbitListStyle(accent: .teal)
        .animation(.easeInOut(duration: 0.25), value: segment)
        .navigationTitle("诊断")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { refresh() } label: {
                    Image(systemName: "arrow.clockwise")
                }
                .accessibilityLabel("刷新诊断数据")
            }
        }
        .refreshable { refresh() }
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
        .onAppear { recomputeHitLines() }
        .onDisappear {
            probeTask?.cancel()
            probeTask = nil
            probeStage = nil
        }
        .onChange(of: traffic.records) { _ in recomputeHitLines() }
        .onChange(of: state.profileText) { _ in recomputeHitLines() }
        .task {
            refresh()
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 2_000_000_000)
                if Task.isCancelled { break }
                refresh()
            }
        }
    }

    private func refresh() {
        state.refreshTraffic()
        // 日志/DNS 来源/命中计数/临时规则的读取+解码+汇总
        // 全部放后台预计算，无变化不赋值（防轮询重绘）。
        Task {
            let loaded = await Task.detached(priority: .utility) {
                let logs = OrbitLog.loadEntries(limit: 500)
                let records = DNSResolutionLog.load()
                let counts = RuleHitCountStore.load()
                return (logs, records,
                        DNSSourceSummary.rows(records),
                        RuleHitCountSummary.rows(counts, limit: 5),
                        RuleHitCountSummary.total(counts),
                        TemporaryRuleStore.load().count)
            }.value
            if loaded.0 != logEntries { logEntries = loaded.0 }
            if loaded.1 != dnsRecords { dnsRecords = loaded.1 }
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
        }
    }

    private func resetHitCounts() {
        RuleHitCountStore.save([:])
        hitCountRows = []
        hitCountTotal = 0
    }

    /// 重算最近 8 条命中的行号缓存（记录/配置变化时调用，
    /// 不在 body 里全文扫描）。
    private func recomputeHitLines() {
        var cache: [String: Int] = [:]
        for record in traffic.records.prefix(8)
        where cache[record.rule] == nil {
            if let line = RuleHitLocator.lineNumber(
                ruleLabel: record.rule,
                rules: state.profile.rules,
                profileText: state.profileText) {
                cache[record.rule] = line
            }
        }
        if cache != hitLineCache { hitLineCache = cache }
    }

    // MARK: 概览

    @ViewBuilder
    private func overviewSections(dns: [OrbitLog.Entry],
                                  script: [OrbitLog.Entry],
                                  config: DNSConfig) -> some View {
        // 一键结论（借鉴 Reka 诊断的 Network OK / 问题清单）：
        // 先给结论，再往下看细节卡。
        networkSummarySection(dns: dns)
        // 路由与规则工具：一级入口直达 Explain Route /
        // 临时规则 / 命中计数 / DNS 来源（ExplainRouteViews）。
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
                    subtitle: dnsRecords.isEmpty
                        ? "暂无解析来源记录"
                        : "最近 \(dnsRecords.count) 条解析",
                    systemImage: "network",
                    tint: .teal)
            }
        } header: {
            OrbitSectionHeader(title: "路由与规则工具",
                               systemImage: "wrench.and.screwdriver",
                               tint: OrbitTheme.accent)
        }
        // 四瓷砖直达（借鉴 Reka Tools 顶部瓷砖的组织方式，
        // 只借鉴信息层级）：最近请求/连接/DNS 结果/日志。
        Section {
            LazyVGrid(columns: [GridItem(.flexible()),
                                GridItem(.flexible()),
                                GridItem(.flexible()),
                                GridItem(.flexible())],
                      spacing: 10) {
                Button { segment = 2 } label: {
                    OrbitGlassActionTile(
                        title: "最近请求",
                        subtitle: "\(traffic.records.count) 条",
                        systemImage: "arrow.up.arrow.down.circle",
                        tint: .orange, compact: true)
                }
                .buttonStyle(.plain)
                Button { segment = 1 } label: {
                    OrbitGlassActionTile(
                        title: "连接",
                        subtitle: vpn.isOn ? "运行中" : "未连接",
                        systemImage: "point.3.connected.trianglepath.dotted",
                        tint: .teal, compact: true)
                }
                .buttonStyle(.plain)
                Button { segment = 3 } label: {
                    OrbitGlassActionTile(
                        title: "DNS 结果",
                        subtitle: "\(dns.count) 条",
                        systemImage: "network",
                        tint: .blue, compact: true)
                }
                .buttonStyle(.plain)
                Button { segment = 4 } label: {
                    OrbitGlassActionTile(
                        title: "日志",
                        subtitle: "\(logEntries.count) 条",
                        systemImage: "text.alignleft",
                        tint: .gray, compact: true)
                }
                .buttonStyle(.plain)
            }
            .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                      bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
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

        Section {
            SubscriptionUsageCard(usage: subscriptionUsage,
                                  title: subscriptionTitle)
                .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                          bottom: 6, trailing: 16))
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
        } header: {
            OrbitSectionHeader(title: "订阅",
                               systemImage: "gauge.with.dots.needle.33percent",
                               tint: .purple)
        }

        Section {
            DNSConfigRows(config: config)
            // DNS 来源汇总（DNSResolutionLog）：次数/占比/
            // 平均耗时；无记录时如实空状态，不编造。
            if dnsSummaryRows.isEmpty {
                Text("暂无 DNS 来源记录，开启连接并产生域名解析后，"
                     + "这里按缓存/Host/Fake-IP/上游等来源汇总。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(dnsSummaryRows) { row in
                    DNSSourceSummaryRowView(row: row)
                }
                NavigationLink {
                    DNSSourceSummaryView()
                } label: {
                    OrbitToolLinkRow(
                        title: "全部 DNS 来源与最近解析",
                        subtitle: "最近 \(dnsRecords.count) 条记录",
                        systemImage: "list.bullet",
                        tint: .teal)
                }
            }
            if dns.isEmpty {
                Text("暂无 DNS 日志，开启连接并产生域名解析后会出现在这里。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            ForEach(Array(dns.prefix(3))) { entry in
                OrbitLogRow(entry: entry)
            }
        } header: {
            OrbitSectionHeader(title: "DNS / Fake-IP",
                               systemImage: "network",
                               count: dns.count,
                               tint: .teal)
        } footer: {
            Text("配置取自当前配置 [General] 的 dns-server / "
                 + "encrypted-dns-server / fake-ip；下方为最近 DNS 日志，"
                 + "完整列表见上方 DNS 分段。")
        }

        Section {
            if traffic.records.isEmpty {
                EmptyStateView(systemImage: "arrow.triangle.branch",
                               title: "暂无规则命中记录",
                               message: "开启连接并产生流量后，最近命中的规则与行号会出现在这里。",
                               tint: OrbitTheme.accent)
            } else {
                ForEach(Array(traffic.records.prefix(8))) { record in
                    DiagRecordRow(
                        record: record,
                        lineNumber: hitLineCache[record.rule])
                }
            }
        } header: {
            OrbitSectionHeader(title: "规则命中",
                               systemImage: "list.bullet.rectangle",
                               count: state.profile.rules.count,
                               tint: .blue)
        } footer: {
            Text("行号为命中规则在当前配置文本 [Rule] 段中的位置；"
                 + "规则集展开或模块注入的规则无对应行，显示「行号未知」。")
        }

        // 规则命中计数 Top 5（RuleHitCountStore）+ 重置；
        // 全表在「路由与规则工具 > 规则命中计数」。
        Section {
            if hitCountRows.isEmpty {
                Text("暂无命中计数，开启连接并产生流量后，"
                     + "命中最多的规则会出现在这里。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(hitCountRows) { row in
                    RuleHitCountRowView(row: row)
                }
                NavigationLink {
                    RuleHitCountsView()
                } label: {
                    OrbitToolLinkRow(
                        title: "全部命中计数",
                        subtitle: "共命中 \(hitCountTotal) 次",
                        systemImage: "chart.bar.fill",
                        tint: .blue)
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
                 + "不计入。重置后运行中的隧道内存计数可能合并"
                 + "回来，重启连接后彻底清零。")
        }

        Section {
            if state.profile.scripts.isEmpty, script.isEmpty {
                EmptyStateView(systemImage: "curlybraces",
                               title: "暂无脚本",
                               message: "当前配置没有 [Script]，也没有脚本运行日志。",
                               tint: .purple)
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
                ForEach(Array(script.prefix(5))) { entry in
                    OrbitLogRow(entry: entry)
                }
            }
        } header: {
            OrbitSectionHeader(title: "脚本",
                               systemImage: "curlybraces",
                               count: state.profile.scripts.count,
                               tint: .purple)
        } footer: {
            Text("上方为配置内脚本按类型计数与最近脚本日志；"
                 + "脚本管理在「配置 > 脚本」。")
        }
    }

    /// 一键诊断结论：无问题显示 Network OK，否则逐条列
    /// 问题（只报已有数据源能证实的项，不编造）。
    private func networkProblems(dns: [OrbitLog.Entry]) -> [String] {
        let configErrors = state.issues
            .filter { $0.level == .error }.count
        let dnsErrors = dns.filter { $0.level == .error }.count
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
    private func networkSummarySection(
        dns: [OrbitLog.Entry]) -> some View {
        let problems = networkProblems(dns: dns)
        let report = OneTapDiagnostics.report(
            vpnConnected: vpn.isOn,
            outboundNode: state.currentNodeName,
            nodeLatencyMs: state.currentLatency,
            latestDNS: dnsRecords.first,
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
        refresh()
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
            refresh()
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
/// SharedConfig.saveOutboundMode（与设置页 Picker、脚本
/// $surge.setOutboundMode 同一存储）；运行中的隧道需重启连接
/// 才生效，与设置页现有提示口径一致。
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
            Text("切换后运行中的隧道需重启连接生效。")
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
/// - Fake-IP 已分配数无数据源，只显示配置网段。
struct EngineStatusCard: View {
    let records: [TrafficRecord]
    let dnsConfig: DNSConfig
    let logEntries: [OrbitLog.Entry]
    let isConnected: Bool

    @State private var dnsCacheStats: [String: Int]?
    @State private var appMemoryMB = MemoryGuard.footprintMB()

    private static let limitMB: Double = 50

    private var tunnelMemory: (megabytes: Double, at: Date)? {
        EngineStatusParser.tunnelMemory(entries: logEntries)
    }
    private var primaryMemoryMB: Double {
        tunnelMemory?.megabytes ?? appMemoryMB
    }
    private var memoryColor: Color {
        switch EngineStatusParser.memoryLevel(
            megabytes: primaryMemoryMB) {
        case 2: return OrbitTheme.danger
        case 1: return OrbitTheme.warning
        default: return OrbitTheme.success
        }
    }
    /// 一次遍历算齐三项计数（旧实现每次 body 过滤三遍）。
    private var counts: (dnsError: Int, dnsWarn: Int, failed: Int) {
        var dnsError = 0, dnsWarn = 0
        for entry in logEntries where entry.category == .dns {
            if entry.level == .error { dnsError += 1 }
            else if entry.level == .warn { dnsWarn += 1 }
        }
        return (dnsError, dnsWarn,
                records.lazy.filter(\.failed).count)
    }
    private var dnsErrorCount: Int { counts.dnsError }
    private var dnsWarnCount: Int { counts.dnsWarn }
    private var failedCount: Int { counts.failed }

    var body: some View {
        VStack(alignment: .leading, spacing: 12) {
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
            memoryBlock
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
                      value: dnsConfig.fakeIPEnabled
                          ? dnsConfig.fakeIPRange : "未启用")
            statusRow(title: "DNS 错误",
                      systemImage: "exclamationmark.triangle.fill",
                      tint: dnsErrorCount > 0
                          ? OrbitTheme.danger : .secondary,
                      value: "\(dnsErrorCount) 错误 · \(dnsWarnCount) 警告")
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
        .animation(.easeInOut(duration: 0.35), value: primaryMemoryMB)
        .task(id: isConnected) {
            appMemoryMB = MemoryGuard.footprintMB()
            while !Task.isCancelled {
                await fetchDNSStats()
                appMemoryMB = MemoryGuard.footprintMB()
                try? await Task.sleep(nanoseconds: 5_000_000_000)
            }
        }
        .accessibilityElement(children: .contain)
        .accessibilityLabel("引擎状况，内存 \(memoryText)")
    }

    private var memoryText: String {
        String(format: "%.1f MB", primaryMemoryMB)
    }

    private var memoryBlock: some View {
        VStack(alignment: .leading, spacing: 7) {
            HStack(alignment: .firstTextBaseline, spacing: 6) {
                Text(memoryText)
                    .font(.system(.title, design: .rounded)
                        .weight(.bold).monospacedDigit())
                    .foregroundStyle(memoryColor)
                    .contentTransition(.numericText())
                Text("/ \(Int(Self.limitMB)) MB 上限")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Spacer()
                Text("剩余 \(String(format: "%.1f", max(0, Self.limitMB - primaryMemoryMB))) MB")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(memoryColor)
                    .contentTransition(.numericText())
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    Capsule().fill(Color.secondary.opacity(0.16))
                    Capsule()
                        .fill(memoryColor.gradient)
                        .frame(width: max(
                            8, geo.size.width
                                * CGFloat(min(1, primaryMemoryMB
                                              / Self.limitMB))))
                }
            }
            .frame(height: 10)
            .accessibilityHidden(true)
            Text(memorySourceText)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private var memorySourceText: String {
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
            + "Fake-IP 已分配地址数无数据源，只显示配置网段。"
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
/// 空状态（服务未返回 subscription-userinfo 或尚未接线）。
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

// MARK: - 实时视图：连接

/// 连接实时视图：连接状态、累计/速率汇总、按策略聚合、
/// 最近连接。数据由父视图定时刷新后传入。
struct ConnectionLiveView: View {
    let records: [TrafficRecord]
    let totals: (upload: Int64, download: Int64)
    let uploadRate: Double
    let downloadRate: Double
    let isConnected: Bool
    let statusText: String
    let connectedSince: Date?
    let currentNodeName: String

    private var failedCount: Int { records.filter(\.failed).count }
    private var policyStats: [ConnectionStats.PolicyStat] {
        ConnectionStats.make(records: records)
    }

    var body: some View {
        Section {
            HStack(spacing: 10) {
                OrbitStatusDot(
                    color: isConnected ? OrbitTheme.success : .secondary,
                    pulsing: isConnected)
                VStack(alignment: .leading, spacing: 2) {
                    Text(statusText)
                        .font(.headline)
                    Text("预计出口：\(currentNodeName)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                if let connectedSince, isConnected {
                    Text(formatDuration(
                        Date().timeIntervalSince(connectedSince)))
                        .font(.caption.monospacedDigit().weight(.semibold))
                        .foregroundStyle(.secondary)
                        .contentTransition(.numericText())
                }
            }
            HStack(spacing: 14) {
                Label("↓ \(formatBytes(totals.download)) · \(formatRate(downloadRate))",
                      systemImage: "arrow.down")
                    .foregroundStyle(OrbitTheme.download)
                Label("↑ \(formatBytes(totals.upload)) · \(formatRate(uploadRate))",
                      systemImage: "arrow.up")
                    .foregroundStyle(OrbitTheme.upload)
                Spacer()
            }
            .font(.caption.monospacedDigit().weight(.medium))
            .contentTransition(.numericText())
            HStack {
                Text("连接记录")
                Spacer()
                Text("失败 \(failedCount) / 共 \(records.count)")
                    .foregroundStyle(failedCount > 0
                                     ? OrbitTheme.danger : .secondary)
                    .fontWeight(failedCount > 0 ? .semibold : .regular)
                    .monospacedDigit()
            }
        } header: {
            OrbitSectionHeader(title: "连接状态",
                               systemImage: "antenna.radiowaves.left.and.right",
                               tint: OrbitTheme.success)
        }

        Section {
            if policyStats.isEmpty {
                EmptyStateView(systemImage: "chart.pie",
                               title: "暂无连接数据",
                               message: "产生流量后，这里按策略聚合连接数与流量。",
                               tint: OrbitTheme.success)
            } else {
                ForEach(Array(policyStats.prefix(10))) { stat in
                    HStack(spacing: 10) {
                        PolicyPill(policy: stat.policy)
                        VStack(alignment: .leading, spacing: 2) {
                            Text("\(stat.count) 条连接"
                                 + (stat.failed > 0
                                    ? " · 失败 \(stat.failed)" : ""))
                                .font(.caption)
                                .foregroundStyle(stat.failed > 0
                                                 ? OrbitTheme.danger
                                                 : .secondary)
                        }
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
                               count: policyStats.count,
                               tint: OrbitTheme.accent)
        }

        Section {
            if records.isEmpty {
                EmptyStateView(systemImage: "tray",
                               title: "暂无连接记录",
                               message: "开启连接并产生流量后，最近连接会出现在这里。",
                               tint: .orange)
            } else {
                ForEach(Array(records.prefix(20))) { record in
                    DiagRecordRow(record: record, lineNumber: nil,
                                  showLineNumber: false)
                }
            }
        } header: {
            OrbitSectionHeader(title: "最近连接",
                               systemImage: "arrow.up.arrow.down.circle",
                               count: records.count,
                               tint: .orange)
        }
    }
}

// MARK: - 实时视图：请求

/// 请求实时视图：最近请求记录（主机/端口/策略/规则/流量/成败）。
/// 与「请求」页的完整列表（搜索/过滤/详情）分工：此处为诊断
/// 场景的只读速览。
struct RequestLiveView: View {
    let records: [TrafficRecord]

    var body: some View {
        Section {
            if records.isEmpty {
                EmptyStateView(systemImage: "tray",
                               title: "暂无请求记录",
                               message: "开启连接并产生流量后，请求会出现在这里。",
                               tint: .orange)
            } else {
                ForEach(Array(records.prefix(50))) { record in
                    DiagRecordRow(record: record, lineNumber: nil,
                                  showLineNumber: false)
                }
            }
        } header: {
            OrbitSectionHeader(title: "最近请求",
                               systemImage: "arrow.up.arrow.down.circle",
                               count: records.count,
                               tint: .orange)
        } footer: {
            Text(records.count > 50
                 ? "仅显示最近 50 条；完整请求列表（搜索、成败过滤、详情、清空）在「请求」页。"
                 : "完整请求列表（搜索、成败过滤、详情、清空）在「请求」页。")
        }
    }
}

// MARK: - 实时视图：DNS

/// DNS 实时视图：当前 DNS/Fake-IP 配置摘要 + 最近 DNS 日志。
struct DNSLiveView: View {
    let config: DNSConfig
    let entries: [OrbitLog.Entry]

    var body: some View {
        Section {
            DNSConfigRows(config: config)
        } header: {
            OrbitSectionHeader(title: "DNS 配置",
                               systemImage: "network",
                               tint: .teal)
        } footer: {
            Text("取自当前配置 [General]；修改后需重启连接生效。")
        }

        Section {
            if entries.isEmpty {
                EmptyStateView(systemImage: "network",
                               title: "暂无 DNS 日志",
                               message: "开启连接并产生域名解析后，DNS 日志会出现在这里。",
                               tint: .teal)
            } else {
                ForEach(Array(entries.prefix(30))) { entry in
                    OrbitLogRow(entry: entry)
                }
            }
        } header: {
            OrbitSectionHeader(title: "DNS 日志",
                               systemImage: "text.alignleft",
                               count: entries.count,
                               tint: .teal)
        }
    }
}

/// DNS/Fake-IP 配置摘要行（概览与 DNS 分段共用）。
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
            ForEach(Array(config.issues.enumerated()),
                    id: \.offset) { _, issue in
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(OrbitTheme.warning)
                    Text(issue)
                        .font(.footnote)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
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

// MARK: - 实时视图：日志

/// 日志实时视图：最近运行日志（只读速览；级别/分类过滤与
/// 导出在「请求 > 运行日志」）。
struct LogLiveView: View {
    let entries: [OrbitLog.Entry]

    var body: some View {
        Section {
            if entries.isEmpty {
                EmptyStateView(systemImage: "text.alignleft",
                               title: "暂无日志",
                               message: "App 与 Tunnel 的运行日志汇聚在这里（敏感信息已脱敏）。",
                               tint: .gray)
            } else {
                ForEach(Array(entries.prefix(80))) { entry in
                    OrbitLogRow(entry: entry)
                }
            }
        } header: {
            OrbitSectionHeader(title: "运行日志",
                               systemImage: "text.alignleft",
                               count: entries.count,
                               tint: .gray)
        } footer: {
            Text(entries.count > 80
                 ? "仅显示最近 80 条，每 2 秒自动刷新；过滤、导出与清空在「请求 > 运行日志」。"
                 : "每 2 秒自动刷新；过滤、导出与清空在「请求 > 运行日志」。")
        }
    }
}

// MARK: - 共用行

/// 一条流量记录行（诊断场景）：成败图标、主机:端口、命中规则、
/// 可选行号胶囊、策略与流量。
struct DiagRecordRow: View, Equatable {
    let record: TrafficRecord
    /// 命中规则在配置文本中的行号；nil 显示「行号未知」，
    /// 传入 .some(nil) 与不传无区别——连接/请求分段传 nil
    /// 时不显示行号胶囊，概览规则命中区用 showLineNumber 控制。
    var lineNumber: Int?
    var showLineNumber: Bool = true

    var body: some View {
        HStack(spacing: 10) {
            Image(systemName: record.failed
                  ? "xmark.circle.fill" : "checkmark.circle.fill")
                .foregroundStyle(record.failed
                                 ? OrbitTheme.danger
                                 : OrbitTheme.success)
            VStack(alignment: .leading, spacing: 3) {
                Text("\(record.host):\(record.port)")
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 6) {
                    Text(record.rule)
                        .font(.system(.caption2, design: .monospaced))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    if showLineNumber {
                        Text(lineNumber.map { "第 \($0) 行" }
                             ?? "行号未知")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(lineNumber == nil
                                             ? .secondary
                                             : OrbitTheme.accent)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(
                                (lineNumber == nil
                                 ? Color.secondary
                                 : OrbitTheme.accent).opacity(0.12)))
                            .fixedSize()
                    }
                }
            }
            Spacer()
            VStack(alignment: .trailing, spacing: 3) {
                PolicyPill(policy: record.policy)
                Text("↑ \(formatBytes(record.upload))  ↓ \(formatBytes(record.download))")
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                Text(orbitTimeString(record.time))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(record.host):\(record.port)，策略 \(record.policy)，"
            + "规则 \(record.rule)"
            + (lineNumber.map { "，第 \($0) 行" } ?? "")
            + "，\(record.failed ? "失败" : "成功")")
    }
}

/// 一条运行日志行（诊断场景只读版，与 LogViews 的行同语言）。
struct OrbitLogRow: View, Equatable {
    let entry: OrbitLog.Entry

    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(entry.level.rawValue.uppercased())
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(levelColor)
                KindBadge(text: entry.category.rawValue)
                Text(entry.process)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                Spacer()
                Text(orbitTimeString(entry.time))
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

    private var levelColor: Color {
        switch entry.level {
        case .debug: return .secondary
        case .info: return OrbitTheme.accent
        case .warn: return OrbitTheme.warning
        case .error: return OrbitTheme.danger
        }
    }
}
