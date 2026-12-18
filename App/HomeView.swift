import SwiftUI
import NetworkExtension

/// 首页：大玻璃头卡（连接开关 + 当前组/节点点按编辑）+ 出站模式
/// 玻璃胶囊（规则/全局/直连）+ 快捷入口宫格（添加节点/导入/编辑规则/
/// 诊断/运行日志/配置文本，一级直达不藏二级）+ 流量与最近请求。
/// 页面可见时每 2 秒刷新流量与延迟（速率由此估算）。
/// 视觉：头卡渐变氛围 + 轨道环 + 玻璃宫格，与旧版一眼可辨；
/// 低版本材质回退见 LiquidGlass.swift。
struct HomeView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var haloPhase = false
    @State private var detailRecord: TrafficRecord?
    @State private var showNewNode = false
    @State private var showImportChoice = false
    @State private var showSubscriptionImport = false
    @State private var showImportNodes = false
    @State private var editingCurrentNode: ProxyNode?
    @State private var editingCurrentGroup: ProxyGroup?

    private var isBusy: Bool {
        vpn.status == .connecting || vpn.status == .reasserting
            || vpn.status == .disconnecting
    }

    private var powerTint: Color {
        vpn.isOn ? OrbitTheme.success : OrbitTheme.accent
    }

    var body: some View {
        NavigationStack {
            List {
                connectionSection
                modeSection
                quickActionsSection
                trafficSection
                summarySection
                recentSection
            }
            .orbitListStyle(accent: vpn.isOn ? OrbitTheme.success
                                             : OrbitTheme.accent)
            .navigationTitle("Orbit")
            .refreshable {
                state.refreshTraffic()
                state.refreshLatencies()
            }
            .task {
                state.refreshTraffic()
                state.refreshLatencies()
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    if Task.isCancelled { break }
                    state.refreshTraffic()
                    state.refreshLatencies()
                }
            }
            .onAppear { restartHalo() }
            .onChange(of: vpn.isOn) { _ in restartHalo() }
            .sheet(item: $detailRecord) { record in
                TrafficRecordDetailView(record: record)
                    .presentationDetents([.medium, .large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showNewNode) {
                NodeEditorView(editing: nil).environmentObject(state)
            }
            .sheet(isPresented: $showSubscriptionImport) {
                SubscriptionImportView()
                    .environmentObject(state)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showImportNodes) {
                ImportNodesView().environmentObject(state)
            }
            .sheet(item: $editingCurrentNode) { node in
                NodeEditorView(editing: node).environmentObject(state)
            }
            .sheet(item: $editingCurrentGroup) { group in
                GroupEditorView(editing: group).environmentObject(state)
            }
            .confirmationDialog("导入节点", isPresented: $showImportChoice,
                                titleVisibility: .visible) {
                Button("订阅链接导入") { showSubscriptionImport = true }
                Button("粘贴分享链接") { showImportNodes = true }
                Button("取消", role: .cancel) {}
            } message: {
                Text("订阅链接一键拉取，或粘贴 ss:// / trojan:// 等分享链接批量导入；扫码导入在「设置」。")
            }
        }
    }

    private func restartHalo() {
        haloPhase = false
        guard vpn.isOn, !reduceMotion else { return }
        withAnimation(.easeInOut(duration: 1.8).repeatForever(autoreverses: true)) {
            haloPhase = true
        }
    }

    // MARK: - 连接卡

    private var connectionSection: some View {
        Section {
            VStack(spacing: 16) {
                powerButton
                statusText
                Divider()
                connectionInfo
                if let error = vpn.lastError {
                    errorBanner(error)
                        .transition(.opacity.combined(with: .move(edge: .top)))
                }
            }
            .padding(20)
            .frame(maxWidth: 760)
            .background { heroBackdrop }
            .orbitCard(tint: powerTint.opacity(0.28))
            .frame(maxWidth: .infinity)
            .animation(.spring(response: 0.45, dampingFraction: 0.85),
                       value: vpn.lastError)
            .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
    }

    /// 头卡渐变氛围 + 轨道环装饰（随连接状态变色），
    /// 让新版首页与旧版纯色卡一眼可辨；只是氛围底，
    /// 玻璃本体仍由 orbitCard 的 glassEffect / 材质回退承担。
    private var heroBackdrop: some View {
        ZStack {
            LinearGradient(
                colors: [powerTint.opacity(0.30),
                         Color.teal.opacity(0.16),
                         Color.purple.opacity(0.14)],
                startPoint: .topLeading, endPoint: .bottomTrailing)
            Circle()
                .stroke(Color.white.opacity(0.22), lineWidth: 1)
                .frame(width: 300, height: 300)
                .offset(x: 130, y: -120)
            Circle()
                .stroke(Color.white.opacity(0.14), lineWidth: 1)
                .frame(width: 210, height: 210)
                .offset(x: -150, y: 130)
            Circle()
                .fill(Color.white.opacity(0.35))
                .frame(width: 7, height: 7)
                .offset(x: 130, y: -270)
        }
        .clipShape(RoundedRectangle(cornerRadius: OrbitTheme.cardRadius,
                                    style: .continuous))
        .animation(.easeInOut(duration: 0.6), value: vpn.isOn)
        .accessibilityHidden(true)
    }

    // MARK: - 出站模式与快捷入口（一级直达）

    private var modeSection: some View {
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
    }

    private var quickActionsSection: some View {
        Section {
            LiquidGlassContainer(spacing: 12) {
                LazyVGrid(columns: [GridItem(.flexible(), spacing: 12),
                                    GridItem(.flexible(), spacing: 12),
                                    GridItem(.flexible(), spacing: 12)],
                          spacing: 12) {
                    Button { showNewNode = true } label: {
                        OrbitGlassActionTile(
                            title: "添加节点", subtitle: "手动填写参数",
                            systemImage: "plus.circle.fill", tint: .teal)
                    }
                    .buttonStyle(.plain)
                    Button { showImportChoice = true } label: {
                        OrbitGlassActionTile(
                            title: "导入订阅", subtitle: "订阅 / 分享链接",
                            systemImage: "link.badge.plus", tint: .blue)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        RuleListView()
                    } label: {
                        OrbitGlassActionTile(
                            title: "编辑规则",
                            subtitle: "\(state.profile.rules.count) 条规则",
                            systemImage: "list.bullet.rectangle", tint: .indigo)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        DiagnosticsView()
                    } label: {
                        OrbitGlassActionTile(
                            title: "诊断", subtitle: "连接 / DNS / 脚本",
                            systemImage: "stethoscope", tint: .orange)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        LogView(initialSegment: 1, embedded: true)
                    } label: {
                        OrbitGlassActionTile(
                            title: "运行日志", subtitle: "App 与 Tunnel",
                            systemImage: "text.alignleft", tint: .gray)
                    }
                    .buttonStyle(.plain)
                    NavigationLink {
                        ProfileEditView()
                    } label: {
                        OrbitGlassActionTile(
                            title: "配置文本", subtitle: "段落文本编辑",
                            systemImage: "square.and.pencil",
                            tint: OrbitTheme.accent)
                    }
                    .buttonStyle(.plain)
                }
            }
            .frame(maxWidth: 760)
            .frame(maxWidth: .infinity)
            .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                      bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        } header: {
            OrbitSectionHeader(title: "快捷入口",
                               systemImage: "square.grid.2x2.fill",
                               tint: OrbitTheme.accent)
        }
    }

    private var powerButton: some View {
        Button {
            Task { await vpn.toggle() }
        } label: {
            ZStack {
                // 状态光晕环：开启时呼吸扩散，关闭时只留一圈淡环。
                Circle()
                    .stroke(powerTint.opacity(vpn.isOn ? 0.20 : 0.10),
                            lineWidth: 1)
                    .frame(width: 140, height: 140)
                    .scaleEffect(haloPhase ? 1.07 : 0.98)
                    .opacity(haloPhase ? 0.45 : 1)
                Circle()
                    .stroke(powerTint.opacity(vpn.isOn ? 0.12 : 0.06),
                            lineWidth: 1)
                    .frame(width: 164, height: 164)
                    .scaleEffect(haloPhase ? 1.05 : 0.97)
                    .opacity(haloPhase ? 0.35 : 1)
                // iOS 26：可交互的圆形液态玻璃（开启绿 / 关闭靛蓝着色）；
                // 低版本回退着色实心圆。见 LiquidGlass.swift。
                ZStack {
                    if isBusy {
                        ProgressView()
                            .controlSize(.large)
                            .tint(.white)
                            .transition(.opacity.combined(with: .scale(scale: 0.85)))
                    } else {
                        Image(systemName: "power")
                            .font(.system(size: 44, weight: .semibold))
                            .foregroundStyle(.white)
                            .transition(.opacity.combined(with: .scale(scale: 0.85)))
                    }
                }
                .frame(width: 112, height: 112)
                .liquidGlassCircle(tint: powerTint, interactive: true)
                .shadow(color: powerTint.opacity(0.38), radius: 16, y: 8)
                .animation(.spring(response: 0.4, dampingFraction: 0.8),
                           value: isBusy)
                .animation(.easeInOut(duration: 0.45), value: vpn.isOn)
            }
            .frame(width: 176, height: 176)
            .contentShape(Circle())
        }
        .buttonStyle(OrbitPressButtonStyle())
        .accessibilityLabel(vpn.isOn ? "断开连接" : "开启连接")
        .accessibilityValue(vpn.statusText)
    }

    private var statusText: some View {
        VStack(spacing: 5) {
            HStack(spacing: 8) {
                OrbitStatusDot(color: vpn.isOn ? OrbitTheme.success : .secondary,
                               pulsing: isBusy)
                Text(vpn.statusText)
                    .font(.title2.weight(.bold))
                    .contentTransition(.opacity)
            }
            if let since = vpn.connectedSince, vpn.status == .connected {
                TimelineView(.periodic(from: since, by: 1)) { context in
                    Text("已连接 \(formatDuration(context.date.timeIntervalSince(since)))")
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            } else {
                Text(vpn.isOn ? "正在建立隧道…" : "点按上方按钮开启代理")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
        }
        .animation(.easeInOut(duration: 0.3), value: vpn.statusText)
        .accessibilityElement(children: .combine)
    }

    private var connectionInfo: some View {
        VStack(spacing: 12) {
            // 当前组 / 节点卡可点进编辑（铅笔图标明示，不藏长按）。
            Button {
                if let name = state.currentGroupName,
                   let group = state.profile.group(named: name) {
                    editingCurrentGroup = group
                }
            } label: {
                HStack(spacing: 10) {
                    infoRow(title: "当前策略组",
                            systemImage: "point.3.connected.trianglepath.dotted",
                            tint: .teal,
                            value: state.currentGroupName ?? "—")
                    editHint
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            .disabled(state.currentGroupName == nil)
            Button {
                if let node = state.profile.proxy(
                    named: state.currentNodeName),
                   node.kind != .direct, node.kind != .reject {
                    editingCurrentNode = node
                }
            } label: {
                HStack(spacing: 10) {
                    OrbitIconBadge(systemImage: "arrow.up.forward.circle.fill",
                                   tint: OrbitTheme.success, size: 24)
                    Text("预计出口")
                    Spacer()
                    Text(state.currentNodeName)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                    LatencyPill(ms: state.currentLatency)
                    editHint
                }
                .contentShape(Rectangle())
            }
            .buttonStyle(.plain)
            if let groupName = state.currentGroupName,
               let selected = state.selections[groupName],
               selected != state.currentNodeName {
                infoRow(title: "组内选择",
                        systemImage: "checkmark.circle.fill",
                        tint: OrbitTheme.accent,
                        value: selected)
            }
        }
        .font(.subheadline)
    }

    private var editHint: some View {
        Image(systemName: "pencil.circle.fill")
            .font(.body)
            .foregroundStyle(OrbitTheme.accent)
            .accessibilityLabel("点按编辑")
    }

    private func infoRow(title: String, systemImage: String,
                         tint: Color, value: String) -> some View {
        HStack(spacing: 10) {
            OrbitIconBadge(systemImage: systemImage, tint: tint, size: 24)
            Text(title)
            Spacer()
            Text(value)
                .foregroundStyle(.secondary)
                .lineLimit(1)
                .truncationMode(.middle)
        }
    }

    private func errorBanner(_ error: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(OrbitTheme.danger)
            Text(error)
                .font(.footnote)
                .foregroundStyle(.primary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(OrbitTheme.danger.opacity(0.10)))
        .accessibilityElement(children: .combine)
    }

    // MARK: - 流量

    private var trafficSection: some View {
        Section {
            // 两张流量卡同属一个玻璃容器，iOS 26 下正确融合渲染。
            LiquidGlassContainer(spacing: 12) {
                HStack(spacing: 12) {
                    StatCard(title: "下行", value: formatBytes(state.totals.download),
                             detail: "↓ \(formatRate(state.downloadRate))",
                             systemImage: "arrow.down", tint: OrbitTheme.download)
                    StatCard(title: "上行", value: formatBytes(state.totals.upload),
                             detail: "↑ \(formatRate(state.uploadRate))",
                             systemImage: "arrow.up", tint: OrbitTheme.upload)
                }
            }
            .frame(maxWidth: 760)
            .frame(maxWidth: .infinity)
            .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)

            rateCard
        } header: {
            OrbitSectionHeader(title: "流量", systemImage: "chart.bar.fill",
                               tint: OrbitTheme.download)
        }
    }

    @ViewBuilder
    private var rateCard: some View {
        Group {
            if state.trafficHistory.count > 1 {
                VStack(alignment: .leading, spacing: 10) {
                    HStack(spacing: 14) {
                        legendItem(title: "下行速率", color: OrbitTheme.download)
                        legendItem(title: "上行速率", color: OrbitTheme.upload)
                        Spacer()
                        Text("峰值 \(formatRate(peakRate))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                            .contentTransition(.numericText())
                    }
                    RateSparkline(samples: state.trafficHistory)
                }
            } else {
                HStack(spacing: 12) {
                    OrbitIconBadge(systemImage: "waveform.path.ecg",
                                   tint: .secondary, size: 32)
                    VStack(alignment: .leading, spacing: 2) {
                        Text("暂无速率数据")
                            .font(.subheadline.weight(.medium))
                        Text("开启连接并产生流量后，这里会显示速率曲线 · 连接记录 \(state.trafficRecords.count)")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    Spacer()
                }
            }
        }
        .padding(14)
        .frame(maxWidth: 760, alignment: .leading)
        .orbitCard()
        .frame(maxWidth: .infinity)
        .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
        .listRowBackground(Color.clear)
        .listRowSeparator(.hidden)
    }

    private var peakRate: Double {
        state.trafficHistory
            .map { max($0.uploadRate, $0.downloadRate) }.max() ?? 0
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

    // MARK: - 配置摘要与快捷操作

    private var summarySection: some View {
        Section {
            HStack(spacing: 8) {
                NavigationLink {
                    ProxyListView(embedded: true)
                } label: {
                    summaryItem(value: state.profile.proxies.count, label: "节点",
                                systemImage: "server.rack", tint: .teal)
                }
                .buttonStyle(.plain)
                NavigationLink {
                    ProxyListView(embedded: true)
                } label: {
                    summaryItem(value: state.profile.groups.count, label: "策略组",
                                systemImage: "square.stack.3d.up.fill",
                                tint: OrbitTheme.accent)
                }
                .buttonStyle(.plain)
                NavigationLink {
                    RuleListView()
                } label: {
                    summaryItem(value: state.profile.rules.count, label: "规则",
                                systemImage: "list.bullet.rectangle", tint: .blue)
                }
                .buttonStyle(.plain)
                NavigationLink {
                    ScriptEditorListView()
                } label: {
                    summaryItem(value: state.profile.scripts.count, label: "脚本",
                                systemImage: "curlybraces", tint: .purple)
                }
                .buttonStyle(.plain)
            }
            .padding(.vertical, 6)
            .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))

            if state.issues.contains(where: { $0.level == .error }) {
                HStack(spacing: 8) {
                    Image(systemName: "exclamationmark.triangle.fill")
                        .foregroundStyle(OrbitTheme.warning)
                    Text("配置有 \(state.issues.filter { $0.level == .error }.count) 个错误，见「配置」页")
                        .font(.subheadline)
                }
                .accessibilityElement(children: .combine)
            }

            Button {
                Task { await state.testAllNodes() }
            } label: {
                HStack(spacing: 8) {
                    if state.isTestingAllNodes {
                        ProgressView().controlSize(.small)
                    } else {
                        Image(systemName: "speedometer")
                    }
                    Text(state.isTestingAllNodes ? "测速中…" : "测速全部节点")
                        .fontWeight(.medium)
                }
                .frame(maxWidth: .infinity)
                .padding(.vertical, 4)
            }
            .liquidGlassButtonStyle()
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
            .disabled(state.isTestingLatencies)

        } header: {
            OrbitSectionHeader(title: "当前配置", systemImage: "doc.text.fill",
                               tint: .blue)
        }
    }

    private func summaryItem(value: Int, label: String,
                             systemImage: String, tint: Color) -> some View {
        VStack(spacing: 5) {
            OrbitIconBadge(systemImage: systemImage, tint: tint, size: 30)
            Text("\(value)")
                .font(.system(.title3, design: .rounded).weight(.bold).monospacedDigit())
                .contentTransition(.numericText())
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(label) \(value)")
    }

    // MARK: - 最近请求

    private var recentSection: some View {
        Section {
            if state.trafficRecords.isEmpty {
                EmptyStateView(systemImage: "tray",
                               title: "暂无请求记录",
                               message: "开启连接并产生流量后，最近的请求会显示在这里。")
            } else {
                ForEach(state.trafficRecords.prefix(5)) { record in
                    Button {
                        detailRecord = record
                    } label: {
                        TrafficRecordRow(record: record)
                    }
                    .buttonStyle(.plain)
                }
            }
        } header: {
            OrbitSectionHeader(title: "最近请求",
                               systemImage: "clock.arrow.circlepath",
                               count: state.trafficRecords.isEmpty
                                   ? nil : state.trafficRecords.count,
                               tint: .orange)
        }
    }
}

/// 一条请求记录行（首页最近请求与请求页共用）：
/// 成败图标徽标 + 主机/策略规则 + 时间与流量右对齐。
struct TrafficRecordRow: View {
    let record: TrafficRecord
    var body: some View {
        HStack(spacing: 10) {
            ZStack {
                Circle()
                    .fill((record.failed ? OrbitTheme.danger
                                         : OrbitTheme.success).opacity(0.12))
                Image(systemName: record.failed ? "xmark" : "checkmark")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(record.failed ? OrbitTheme.danger
                                                   : OrbitTheme.success)
            }
            .frame(width: 32, height: 32)
            .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 4) {
                Text("\(record.host):\(String(record.port))")
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 6) {
                    PolicyPill(policy: record.policy)
                    Text(record.rule)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer(minLength: 8)

            VStack(alignment: .trailing, spacing: 4) {
                Text(record.time.formatted(date: .omitted, time: .standard))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Text("↑ \(formatBytes(record.upload))  ↓ \(formatBytes(record.download))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(record.host):\(String(record.port))，"
            + "\(record.failed ? "失败" : "成功")，策略 \(record.policy)，"
            + "规则 \(record.rule)，上行 \(formatBytes(record.upload))，"
            + "下行 \(formatBytes(record.download))")
    }
}
