import SwiftUI
import UIKit
import NetworkExtension

/// 首页只做连接（学 Hiddify/SFI：大连接钮 + 当前节点卡 +
/// 模式分段，见 docs/design-reference.md）。右上「+」是
/// 策略页新增/导入的同名同序快捷入口（空状态时不必先切
/// Tab），主入口在策略页；左上滑杆「编辑首页」管可选
/// 卡片（Tailnet/速率/波形/诊断）显隐与拖拽排序。
/// 状态 → 电源 → 当前节点卡（点按进策略切换）→ 规则/全局/
/// 直连 → 可选卡片（按用户顺序）；无节点给订阅导入/新增
/// 节点。不再堆快捷宫格/摘要/最近请求（与各 Tab 重复）。
/// 页面可见时每 2 秒刷新流量与延迟。

/// 首页仪表盘可选卡片（连接核心：状态/电源/当前节点/模式
/// 始终在卡顶，不参与排序与隐藏）。顺序与显隐只存本机
/// UserDefaults，不进配置文本，换配置不丢布局。
enum OrbitHomeCard: String, CaseIterable, Identifiable {
    case rate
    case waveform
    case tailnet
    case diagnostics

    var id: String { rawValue }

    var title: String {
        switch self {
        case .rate: return "速率与累计流量"
        case .waveform: return "流量波形"
        case .tailnet: return "Tailnet 状态"
        case .diagnostics: return "诊断入口"
        }
    }

    var systemImage: String {
        switch self {
        case .rate: return "arrow.up.arrow.down"
        case .waveform: return "waveform.path.ecg"
        case .tailnet: return "point.3.connected.trianglepath.dotted"
        case .diagnostics: return "stethoscope"
        }
    }
}

/// 卡片顺序的编解码/归一/移动（纯函数，单测覆盖）：
/// 持久化为逗号分隔 rawValue；未知值丢弃、重复去重、
/// 缺失的卡片按默认序补到末尾（新版本加卡不丢旧布局）。
enum OrbitHomeCardLayout {
    /// 默认序沿用旧版自上而下：Tailnet 行、速率、波形、诊断。
    static var defaultOrder: [OrbitHomeCard] {
        [.tailnet, .rate, .waveform, .diagnostics]
    }

    static func normalize(_ rawValues: [String]) -> [OrbitHomeCard] {
        var seen = Set<OrbitHomeCard>()
        var order: [OrbitHomeCard] = []
        for raw in rawValues {
            guard let card = OrbitHomeCard(rawValue: raw),
                  seen.insert(card).inserted else { continue }
            order.append(card)
        }
        for card in defaultOrder where !seen.contains(card) {
            order.append(card)
        }
        return order
    }

    static func decode(_ stored: String) -> [OrbitHomeCard] {
        normalize(stored.split(separator: ",").map(String.init))
    }

    static func encode(_ order: [OrbitHomeCard]) -> String {
        normalize(order.map(\.rawValue)).map(\.rawValue)
            .joined(separator: ",")
    }

    /// 与 SwiftUI List.onMove 相同的移动语义（自实现以便
    /// 纯函数单测，不依赖 SwiftUI 的 Array 扩展）。
    static func reorder(_ order: [OrbitHomeCard],
                        fromOffsets: IndexSet,
                        toOffset: Int) -> [OrbitHomeCard] {
        var result = order
        let moving = fromOffsets.sorted().map { result[$0] }
        for index in fromOffsets.sorted(by: >) {
            result.remove(at: index)
        }
        let removedBefore = fromOffsets.filter { $0 < toOffset }.count
        let destination = min(max(toOffset - removedBefore, 0),
                              result.count)
        result.insert(contentsOf: moving, at: destination)
        return result
    }
}

struct HomeView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState
    @EnvironmentObject var liveRate: LiveRateState
    @EnvironmentObject var vpn: VPNManager
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var haloPhase = false
    @State private var showNewNode = false
    @State private var showSubscriptionImport = false
    @State private var showImportNodes = false
    /// 出站模式（大连接卡副标题与卡内分段共用；持久化口径
    /// 与 OutboundModeCard / 设置页一致，见 onChange）。
    @State private var outboundMode: OutboundMode =
        .normalized(SharedConfig.outboundMode())
    /// 仪表盘卡片可编辑（左上「编辑首页」）：速率行/波形/
    /// Tailnet 行/诊断行可显隐，电源/当前节点/模式为核心
    /// 不可隐藏。偏好只存本机 UserDefaults，不进配置文本。
    @AppStorage("orbit.home.showRate") private var showRate = true
    @AppStorage("orbit.home.showWaveform") private var showWaveform = true
    @AppStorage("orbit.home.showTailnet") private var showTailnet = true
    @AppStorage("orbit.home.showDiagnostics")
    private var showDiagnostics = true
    /// 可选卡片顺序（逗号分隔，见 OrbitHomeCardLayout）；
    /// 显隐沿用上面四个既有键，老用户布局不重置。
    @AppStorage("orbit.home.cardOrder") private var cardOrderRaw = ""
    @State private var showHomeEditor = false

    private var cardOrder: [OrbitHomeCard] {
        OrbitHomeCardLayout.decode(cardOrderRaw)
    }

    private func isVisible(_ card: OrbitHomeCard) -> Bool {
        switch card {
        case .rate: return showRate
        case .waveform: return showWaveform
        case .tailnet: return showTailnet && state.hasTailnet
        case .diagnostics: return showDiagnostics
        }
    }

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
                if state.profile.proxies.isEmpty {
                    emptyNodesSection
                }
            }
            .orbitListStyle(accent: vpn.isOn ? OrbitTheme.success
                                             : OrbitTheme.accent)
            .navigationTitle("Orbit")
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button { showHomeEditor = true } label: {
                        OrbitToolbarIconLabel(
                            systemImage: "slider.horizontal.3")
                    }
                    .accessibilityLabel("编辑首页卡片")
                }
                ToolbarItem(placement: .topBarTrailing) {
                    // 与策略页「+」同名同序（新增/导入/订阅），
                    // 两处菜单肌肉记忆一致。
                    Menu {
                        Button { showNewNode = true } label: {
                            Label("新增节点", systemImage: "plus")
                        }
                        Button { showImportNodes = true } label: {
                            Label("导入节点", systemImage: "link.badge.plus")
                        }
                        Button { showSubscriptionImport = true } label: {
                            Label("订阅导入", systemImage: "arrow.down.circle")
                        }
                    } label: {
                        OrbitGlassPlusLabel(tint: OrbitTheme.accent)
                    }
                    .accessibilityLabel("新增节点、导入节点或订阅导入")
                }
            }
            .refreshable {
                state.refreshTraffic()
                state.refreshLatencies()
            }
            // 轮询只在隧道开启时跑（未连接时流量/延迟不会变）；
            // 页面不可见 .task 自动取消，波形随之停。刷新本身
            // 已移后台线程且无变化不发布（见 AppState）。
            .task(id: vpn.isOn) {
                state.refreshTraffic()
                state.refreshLatencies()
                guard vpn.isOn else { return }
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    if Task.isCancelled { break }
                    state.refreshTraffic()
                    state.refreshLatencies()
                }
            }
            .onAppear {
                restartHalo()
                // 同步设置页 / 脚本在别处改过的出站模式。
                outboundMode = .normalized(SharedConfig.outboundMode())
            }
            .onChange(of: vpn.isOn) { _ in restartHalo() }
            // 页面不可见停呼吸光晕，避免后台常驻动画合成。
            .onDisappear { haloPhase = false }
            .onChange(of: outboundMode) { newMode in
                // onAppear 同步别处改过的值时不回写一遍。
                guard SharedConfig.outboundMode() != newMode.rawValue
                else { return }
                SharedConfig.saveOutboundMode(newMode.rawValue)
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
            .sheet(isPresented: $showHomeEditor) {
                homeEditorSheet
            }
        }
    }

    /// 编辑首页卡片（sheet 表单，右上「完成」关闭，与
    /// 全 App 表单口径一致）：开关管显隐，点「排序」后
    /// 拖动右侧手柄改顺序；两者即时持久化，不改连接行为。
    private var homeEditorSheet: some View {
        NavigationStack {
            List {
                Section {
                    ForEach(cardOrder) { card in
                        Toggle(isOn: visibilityBinding(card)) {
                            OrbitIconLabel(title: card.title,
                                           systemImage: card.systemImage,
                                           tint: cardTint(card))
                        }
                    }
                    .onMove { offsets, destination in
                        cardOrderRaw = OrbitHomeCardLayout.encode(
                            OrbitHomeCardLayout.reorder(
                                cardOrder, fromOffsets: offsets,
                                toOffset: destination))
                    }
                } header: {
                    OrbitSectionHeader(title: "首页卡片",
                                       systemImage: "rectangle.on.rectangle",
                                       tint: OrbitTheme.accent)
                } footer: {
                    Text("开关控制显隐；点右上「排序」后拖动手柄调整顺序，首页按此顺序排列。电源按钮、当前节点与出站模式为连接核心，始终显示；隐藏诊断入口后仍可在此重新打开。")
                }
                Section {
                    Button {
                        showRate = true
                        showWaveform = true
                        showTailnet = true
                        showDiagnostics = true
                        cardOrderRaw = OrbitHomeCardLayout.encode(
                            OrbitHomeCardLayout.defaultOrder)
                    } label: {
                        Label("恢复默认显示与顺序",
                              systemImage: "arrow.counterclockwise")
                            .lineLimit(1)
                    }
                }
            }
            .orbitListStyle()
            .navigationTitle("编辑首页")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    EditButton()
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { showHomeEditor = false }
                }
            }
            .presentationDetents([.medium, .large])
            .presentationDragIndicator(.visible)
        }
    }

    private func cardTint(_ card: OrbitHomeCard) -> Color {
        switch card {
        case .rate: return OrbitTheme.download
        case .waveform: return OrbitTheme.accent
        case .tailnet: return .teal
        case .diagnostics: return .orange
        }
    }

    private func visibilityBinding(
        _ card: OrbitHomeCard
    ) -> Binding<Bool> {
        switch card {
        case .rate: return $showRate
        case .waveform: return $showWaveform
        case .tailnet: return $showTailnet
        case .diagnostics: return $showDiagnostics
        }
    }

    /// 无节点空状态（Hiddify/SFI 式）：首页只给两个动作，
    /// 不让用户先去别的 Tab 找入口。
    private var emptyNodesSection: some View {
        Section {
            VStack(spacing: 10) {
                Text("还没有节点").font(.headline)
                Text("导入订阅，或手动新增一个节点后即可连接。")
                    .font(.subheadline).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button { showSubscriptionImport = true } label: {
                    Label("订阅导入", systemImage: "arrow.down.circle")
                }
                .orbitPrimaryButton()
                Button { showNewNode = true } label: {
                    Label("新增节点", systemImage: "plus")
                }
                .orbitSecondaryButton()
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
    }

    /// 诊断入口行：与速率/波形/Tailnet 同为可选卡片，
    /// 在连接卡内按用户顺序排列（旧版是卡外独立分区，
    /// 无法参与排序）；整行可点、图标徽标同行语言。
    private var diagnosticsRow: some View {
        NavigationLink { DiagnosticsView() } label: {
            HStack(spacing: 10) {
                OrbitIconBadge(systemImage: "stethoscope", tint: .orange,
                               size: OrbitButtonMetrics.rowBadgeSize)
                VStack(alignment: .leading, spacing: 2) {
                    Text("诊断").font(.subheadline.weight(.semibold))
                        .foregroundStyle(.primary)
                    Text("连接、DNS、内存与引擎状态")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityLabel("诊断，连接、DNS、内存与引擎状态")
    }

    /// 一张可选卡片的渲染（显隐与顺序由编辑首页控制）。
    @ViewBuilder
    private func homeCard(_ card: OrbitHomeCard) -> some View {
        switch card {
        case .rate: rateRow
        case .waveform: waveform
        case .tailnet: tailnetRow
        case .diagnostics: diagnosticsRow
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
                statusHeader
                powerButton
                connectionInfo
                VStack(alignment: .leading, spacing: 6) {
                    OutboundModeSegmented(profile: state.profile,
                                          mode: $outboundMode)
                    Text("切换出站模式后，运行中的隧道需重启连接生效。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                // 可选卡片按用户排序渲染（编辑首页拖拽），
                // 隐藏的不占位；首张可见卡片前一条分隔线。
                let visibleCards = cardOrder.filter(isVisible)
                if !visibleCards.isEmpty {
                    Divider()
                    ForEach(visibleCards) { card in
                        homeCard(card)
                    }
                }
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

    /// 大连接卡头部：状态大标题（已连接/未连接…）+ 随出站
    /// 模式变化的副标题 + 连接时长，右上角当前延迟胶囊。
    private var statusHeader: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 9) {
                    OrbitStatusDot(
                        color: vpn.isOn ? OrbitTheme.success : .secondary,
                        pulsing: isBusy)
                    Text(vpn.statusText)
                        .font(.system(.largeTitle, design: .rounded)
                            .weight(.bold))
                        .contentTransition(.opacity)
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                }
                Text(modeSubtitle)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                    .contentTransition(.opacity)
                if let since = vpn.connectedSince,
                   vpn.status == .connected {
                    TimelineView(.periodic(from: since, by: 1)) { context in
                        Text("已连接 \(formatDuration(context.date.timeIntervalSince(since)))")
                            .font(.caption.monospacedDigit())
                            .foregroundStyle(.secondary)
                    }
                } else {
                    Text(vpn.isOn ? "正在建立隧道…"
                                  : "点按下方按钮开启代理")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            Spacer()
            if vpn.isOn {
                LatencyPill(ms: state.currentLatency).equatable()
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .animation(.easeInOut(duration: 0.3), value: vpn.statusText)
        .animation(.easeInOut(duration: 0.3), value: outboundMode)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(vpn.statusText)，\(modeSubtitle)")
    }

    /// 副标题随出站模式变化：规则模式报策略组数，
    /// 全局报目标策略，直连说明规则不参与。
    private var modeSubtitle: String {
        switch outboundMode {
        case .rule:
            return "按规则 · \(state.profile.groups.count) 个策略组"
        case .globalProxy:
            return "全局代理 · 走 "
                + OutboundModeDecider.globalPolicy(profile: state.profile)
        case .direct:
            return "全部直连 · 规则不参与判定"
        }
    }

    /// 卡内流量波形：复用 trafficHistory 采样与 RateSparkline；
    /// 无数据时保留同高占位（平直基线 + 说明），卡高不跳变。
    @ViewBuilder
    private var waveform: some View {
        if liveRate.history.count > 1 {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 14) {
                    legendItem(title: "下行", color: OrbitTheme.download)
                    legendItem(title: "上行", color: OrbitTheme.upload)
                    Spacer()
                    Text("峰值 \(formatRate(peakRate))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .contentTransition(.numericText())
                }
                RateSparkline(samples: liveRate.history, height: 56).equatable()
            }
        } else {
            VStack(spacing: 6) {
                RateSparkline(samples: [], height: 40).equatable()
                Text("暂无流量波形 · 开启连接并产生流量后显示")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
        }
    }

    /// 上/下行速率行：当前速率大字 + 累计总量小字，
    /// 与下方流量统计卡同口径（refreshTraffic 估算）。
    private var rateRow: some View {
        HStack(spacing: 12) {
            rateCell(title: "下行", systemImage: "arrow.down",
                     rate: liveRate.downloadRate,
                     total: traffic.totals.download,
                     tint: OrbitTheme.download)
            Divider().frame(height: 40)
            rateCell(title: "上行", systemImage: "arrow.up",
                     rate: liveRate.uploadRate,
                     total: traffic.totals.upload,
                     tint: OrbitTheme.upload)
        }
    }

    private func rateCell(title: String, systemImage: String,
                          rate: Double, total: Int64,
                          tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Label(title, systemImage: systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tint)
            Text(formatRate(rate))
                .font(.system(.title3, design: .rounded)
                    .weight(.bold).monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.7)
                .contentTransition(.numericText())
            Text("累计 \(formatBytes(total))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
                .contentTransition(.numericText())
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(title)速率 \(formatRate(rate))，累计 \(formatBytes(total))")
    }

    /// Tailnet 状态行：配置里有 tailscale 节点或 [Tailscale]
    /// 段时显示节点名与配置/隧道状态；无则显示未配置入口
    /// （点按打开新增节点，协议可选 Tailscale）。
    /// 只报配置与隧道状态，不冒充 Tailnet 在线状态
    /// （无控制面状态数据源）。
    @ViewBuilder
    private var tailnetRow: some View {
        // 节点名清单由 AppState 在 reparse 时缓存，body
        // 随流量每 2 秒重算时不再过滤全部节点。
        Group {
            HStack(spacing: 10) {
                OrbitIconBadge(
                    systemImage: "point.3.connected.trianglepath.dotted",
                    tint: vpn.isOn ? OrbitTheme.success : .teal, size: 24)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Tailnet").font(.subheadline)
                    Text(state.tailnetNames)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
                Spacer()
                OrbitStatusDot(
                    color: vpn.isOn ? OrbitTheme.success : .secondary,
                    pulsing: isBusy)
                Text(vpn.isOn ? "隧道运行中" : "已配置 · 未连接")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(vpn.isOn
                                     ? OrbitTheme.success : .secondary)
                    .lineLimit(1)
            }
            .accessibilityElement(children: .combine)
            .accessibilityLabel(
                "Tailnet \(state.tailnetNames)，"
                + (vpn.isOn ? "隧道运行中" : "已配置，未连接"))
        }
    }

    /// 当前节点卡（Hiddify 式）：一整行点按进策略页切换，
    /// 不在首页再放编辑铅笔/组编辑等第二套入口。
    private var connectionInfo: some View {
        NavigationLink { ProxyListView(embedded: true) } label: {
            HStack(spacing: 12) {
                NodeRegionBadge(
                    name: state.currentNodeName,
                    kind: state.nodeKind(named: state.currentNodeName),
                    selected: vpn.isOn, size: 40).equatable()
                VStack(alignment: .leading, spacing: 2) {
                    Text(state.currentNodeName)
                        .font(.headline).foregroundStyle(.primary)
                        .lineLimit(1).truncationMode(.middle)
                    Text(state.currentGroupName.map { "策略组 \($0) · 点按切换" }
                         ?? "点按切换节点")
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                LatencyPill(ms: state.currentLatency).equatable()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(12)
            .contentShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            // 本行已在大连接卡的玻璃层内，不再叠第二层玻璃
            // （玻璃叠玻璃逐帧双重模糊合成）；平涂底 + 细描边
            // 分隔层级即可，玻璃只留卡体/电源/分段控件。
            .background(RoundedRectangle(cornerRadius: 16,
                                         style: .continuous)
                .fill(Color.primary.opacity(0.06)))
            .overlay(RoundedRectangle(cornerRadius: 16,
                                      style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 0.5))
        }
        .buttonStyle(.plain)
        .contextMenu {
            // 长按复制当前节点的 Proxy 行（与策略页节点行
            // 长按「复制节点行」同名同口径）；DIRECT 等
            // 内置策略无节点行时只给复制名称。
            if let node = state.profile.proxies.first(
                where: { $0.name == state.currentNodeName }) {
                CopyProxyLineMenuItems(node: node)
            } else {
                Button {
                    UIPasteboard.general.string = state.currentNodeName
                } label: {
                    Label("复制节点名称", systemImage: "doc.on.doc")
                }
            }
            Button { showHomeEditor = true } label: {
                Label("编辑首页", systemImage: "slider.horizontal.3")
            }
        }
        .accessibilityLabel("当前节点 \(state.currentNodeName)，点按切换")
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

    // MARK: - 流量波形辅助

    private var peakRate: Double {
        liveRate.history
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

}

/// 一条请求记录行（请求页使用）：
/// 成败图标徽标 + 主机/策略规则 + 时间与流量右对齐。
struct TrafficRecordRow: View, Equatable {
    let record: TrafficRecord
    /// 行时间格式化缓存：.formatted() 每行每次 body 都建
    /// FormatStyle，500 行列表滚动时积少成多。
    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .none
        f.timeStyle = .medium
        return f
    }()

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
            .frame(width: OrbitButtonMetrics.rowBadgeSize,
                   height: OrbitButtonMetrics.rowBadgeSize)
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
                Text(Self.timeFormatter.string(from: record.time))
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
