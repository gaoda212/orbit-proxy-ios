import SwiftUI
import UIKit

/// 首页只做连接，版式学 Surge Panel Pro 总览：品牌头
/// （名称 + 状态点/文案 + 次级副标题，右上版本号）→
/// 电源钮 → 当前节点行卡 → 出站模式 → 快捷行 →
/// 活动连接一级行 → 双列统计卡
/// （实时下/上行，峰值作副标题）→ 实时速率图卡。
/// 右上「+」是新增/导入/订阅的快捷入口（订阅导入主入口在
/// 配置 > 导入导出），空状态时不必先切 Tab。
/// 不再有编辑首页/可选卡片：诊断在工具页、Tailnet 在策略/
/// 配置，首页不重复放第二入口。页面可见且已连接时每 2 秒
/// 刷新流量与延迟（见 body 的 .task）。

/// 旧版可选卡片的持久化标识。首页已改为固定布局（速率+
/// 波形常驻，诊断/Tailnet 不再上首页），此类型与下面的
/// OrbitHomeCardLayout 只作纯逻辑保留：单测覆盖其编解码/
/// 排序语义，且老版本写下的 UserDefaults 值仍可被解析，
/// 不再参与任何渲染。勿在新 UI 里引用。
enum OrbitHomeCard: String, CaseIterable, Identifiable {
    case rate
    case waveform
    case tailnet
    case diagnostics

    var id: String { rawValue }
}

/// 卡片顺序的编解码/归一/移动（纯函数，单测覆盖）：
/// 持久化为逗号分隔 rawValue；未知值丢弃、重复去重、
/// 缺失的卡片按默认序补到末尾（新版本加卡不丢旧布局）。
enum OrbitHomeCardLayout {
    /// 旧版默认序（仅兼容既有持久化值与单测）。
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
    // 不直接观察 traffic/liveRate：二者每 2 秒发布，
    // 观察它们会让整页 body（Hero/快捷行/出站组）
    // 跟着重算。统计卡与速率图卡拆为子视图各自观察
    // （HomeStatGridView / HomeRateChartCardView），
    // 本页只随 state/vpn 的低频变化重绘。
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @State private var showNewNode = false
    @State private var showSubscriptionImport = false
    @State private var showImportNodes = false
    /// 添加配置五选一（空状态大按钮/快捷行/右上「+」共用，
    /// 与配置页同一入口同一分发）。
    @State private var showAddProfile = false
    @State private var pendingAddAction: AddProfileAction?
    @State private var showQRImport = false
    @State private var showURLImport = false
    @State private var showFileImporter = false
    @State private var showNewProfile = false
    @State private var newProfileName = ""
    @State private var importMessage: String?
    /// 出站模式（副标题与分段控件共用；持久化口径与设置页
    /// 一致，见 onChange）。
    @State private var outboundMode: OutboundMode =
        .normalized(SharedConfig.outboundMode())
    /// 滚动中冻结流量/延迟刷新，停稳补刷（见 orbitScrollFreeze）。
    @State private var isScrolling = false

    private var isBusy: Bool {
        // startInFlight 覆盖点连接后的 load/install
        // 等待期（状态仍是未连接）；reconnectInFlight
        // 覆盖一键重连的断开等待期。两者都由
        // VPNManager 发布，电源钮据此显示忙碌，
        // 不让用户以为没点上而连点。
        vpn.startInFlight || vpn.reconnectInFlight
            || vpn.status == .connecting
            || vpn.status == .reasserting
            || vpn.status == .disconnecting
    }

    private var powerTint: Color {
        vpn.isOn ? OrbitTheme.success : OrbitTheme.accent
    }

    var body: some View {
        NavigationStack {
            // 首页只做连接，单列排布（品牌头 → 电源钮 →
            // 当前节点 → 模式 → 统计卡 → 速率图卡），不用
            // List 把一切塞进一张卡：信息层平涂分卡，玻璃只
            // 在电源钮与模式分段两个功能层控件上。
            ScrollView {
                // 无节点 = 首次引导态：只给说明和两个动作，
                // 不显示电源/统计/速率等空卡（找得到优先）。
                // 旧版本写入的未改动示例配置（全是
                // example.com 占位节点）同样进引导态，
                // 不让假节点冒充可用节点可点连接。
                if state.profile.proxies.isEmpty
                    || state.isPlaceholderProfile {
                    onboardingSection
                        .padding(.horizontal, OrbitTheme.pageMargin)
                        .padding(.top, 24)
                        .padding(.bottom, 24)
                        .frame(maxWidth: 640)
                        .frame(maxWidth: .infinity)
                } else {
                VStack(spacing: OrbitTheme.pageSpacing) {
                    // Hero 区只做结构分组（状态 → 电源 →
                    // 当前节点 → 模式），平涂中性卡底，
                    // 不做状态渐变装饰：连接状态由状态点、
                    // 状态文案与电源钮颜色表达，一处一义。
                    VStack(spacing: OrbitTheme.pageSpacing) {
                        statusHeader
                        powerButton
                        connectionInfo
                        // 模式分段自带文案、副标题已报当前
                        // 模式，不再加通用说明填充行。
                        OutboundModeSegmented(
                            profile: state.profile,
                            mode: $outboundMode,
                            selections: state.selections,
                            explicitGroups:
                                state.explicitSelectionGroups)
                    }
                    .padding(OrbitTheme.pageMargin)
                    .background {
                        RoundedRectangle(
                            cornerRadius: OrbitTheme.heroRadius,
                            style: .continuous)
                            .fill(OrbitTheme.cardBackground)
                        RoundedRectangle(
                            cornerRadius: OrbitTheme.heroRadius,
                            style: .continuous)
                            .strokeBorder(
                                Color.primary.opacity(0.06),
                                lineWidth: 1)
                    }
                    // 连接失败/需重连/自检警告紧跟 Hero
                    // 直接显示，不埋在页面底部。
                    statusBanners
                    shortcutRow
                    activeConnectionsRow
                    HomeStatGridView()
                    HomeRateChartCardView()
                    groupOverviewCard
                }
                .padding(.horizontal, OrbitTheme.pageMargin)
                .padding(.top, 4)
                .padding(.bottom, 24)
                .frame(maxWidth: 640)
                .frame(maxWidth: .infinity)
                }
            }
            .orbitScrollFreeze($isScrolling)
            .orbitPageBackground()
            // 不设导航标题：品牌头（Orbit + 状态）已是页内
            // 大标题，导航栏再放「首页」是双层标题；Tab 名
            // 本身已标明所在页。inline 模式只留右上「+」。
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    // 与策略页「+」同名同序（新增/导入/订阅），
                    // 两处菜单肌肉记忆一致。
                    Menu {
                        Button { showAddProfile = true } label: {
                            Label("添加配置",
                                  systemImage: "doc.badge.plus")
                        }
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
                    .accessibilityLabel("添加配置、新增节点、导入节点或订阅导入")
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
                var tick = 0
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    if Task.isCancelled { break }
                    // 滚动中冻结实时刷新，停稳由 onChange 补刷。
                    guard !isScrolling else { continue }
                    tick += 1
                    // 回拉隧道流量（无条件尝试，10 秒
                    // 节流在 VPNManager 内；容器不对称
                    // 时不拉首页累计恒 0）。
                    await vpn.fetchTunnelLogs()
                    state.refreshTraffic()
                    // 延迟表分钟级才变（周期测速 interval
                    // ≥60 秒）：10 秒同步一次足够，免每
                    // 2 秒读 defaults + 字典比对唤醒。
                    // 手动测速结果由 performTest 直接写入
                    // state，不依赖此轮询。
                    if tick % 5 == 0 {
                        state.refreshLatencies()
                    }
                }
            }
            .onChange(of: isScrolling) { scrolling in
                if !scrolling {
                    state.refreshTraffic()
                    state.refreshLatencies()
                }
            }
            .onAppear {
                // 同步设置页 / 脚本在别处改过的出站模式。
                outboundMode = .normalized(SharedConfig.outboundMode())
                // 兜底模式连接后在别页改了配置：回首页
                // 时查指纹置需重连横幅（补 Darwin 通知
                // 未送达本进程的情形）。
                vpn.refreshPendingReconnect()
            }
            .onChange(of: outboundMode) { newMode in
                // onAppear 同步别处改过的值时不回写一遍。
                guard SharedConfig.outboundMode() != newMode.rawValue
                else { return }
                SharedConfig.saveOutboundMode(newMode.rawValue)
            }
            .fullScreenCover(isPresented: $showNewNode) {
                NodeEditorView(editing: nil).environmentObject(state)
            }
            .fullScreenCover(isPresented: $showSubscriptionImport) {
                SubscriptionImportView()
                    .environmentObject(state)
            }
            .fullScreenCover(isPresented: $showImportNodes) {
                ImportNodesView().environmentObject(state)
            }
            .fullScreenCover(isPresented: $showAddProfile,
                             onDismiss: runPendingAddAction) {
                AddProfileView { pendingAddAction = $0 }
            }
            .fullScreenCover(isPresented: $showQRImport) {
                NavigationStack {
                    QRImportView()
                        .environmentObject(state)
                        .toolbar {
                            ToolbarItem(placement: .topBarLeading) {
                                OrbitCloseButton {
                                    showQRImport = false
                                }
                            }
                        }
                }
            }
            .fullScreenCover(isPresented: $showURLImport) {
                ProfileURLImportView().environmentObject(state)
            }
            .fileImporter(isPresented: $showFileImporter,
                          allowedContentTypes: ProfileView.importTypes) {
                result in
                handleFileImport(result)
            }
            .alert("新建配置", isPresented: $showNewProfile) {
                TextField("配置名称，留空为新配置.conf", text: $newProfileName)
                Button("创建") {
                    state.createProfile(
                        name: newProfileName.isEmpty
                            ? "新配置" : newProfileName)
                    newProfileName = ""
                }
                Button("取消", role: .cancel) { newProfileName = "" }
            }
            .alert("提示", isPresented: Binding(
                get: { importMessage != nil },
                set: { if !$0 { importMessage = nil } })) {
                Button("好", role: .cancel) { importMessage = nil }
            } message: {
                Text(importMessage ?? "")
            }
        }
    }

    /// 首次打开/无节点引导：大标题 + 一句话 + 主次按钮，
    /// 一眼知道先干什么。添加配置五选一，订阅导入直达。
    private var onboardingSection: some View {
        VStack(spacing: OrbitTheme.pageSpacing) {
            OrbitIconBadge(systemImage: "paperplane.fill",
                           tint: OrbitTheme.accent, size: 64)
            Text("先添加一份配置")
                .font(.largeTitle.weight(.bold))
                .multilineTextAlignment(.center)
            Text("有订阅链接就选「订阅导入」；有整份配置文件、二维码或文件，选「添加配置」。加好后回首页点电源即可连接。")
                .font(.body)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.center)
            // 无节点时点连接的失败原因也必须可见：
            // 此前横幅只在有节点分支，引导页点连接
            // 失败后界面毫无变化。
            statusBanners
            // 添加/编辑双大按钮（与配置页顶部同一对，
            // 等宽等高一级直达）：引导态此前编辑只是
            // 文字链接，已有配置原文的用户找不到。
            HStack(spacing: OrbitTheme.rowSpacing) {
                OrbitAddProfileButton { showAddProfile = true }
                NavigationLink {
                    ProfileEditView(backTitle: "首页")
                } label: {
                    Label("编辑配置",
                          systemImage: "square.and.pencil")
                }
                .orbitSecondaryButton(
                    height: OrbitButtonMetrics.primaryHeight)
                .accessibilityHint("打开当前配置的文本编辑器")
            }
            Button { showSubscriptionImport = true } label: {
                Label("订阅导入", systemImage: "arrow.down.circle")
            }
            .orbitSecondaryButton()
            Button { showNewNode = true } label: {
                Text("手动新增一个节点")
                    .font(.subheadline.weight(.medium))
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            // 导入失败/用不了时反馈入口就在引导页，
            // 不用先学会切 Tab 找工具页。
            NavigationLink {
                LogView(initialSegment: 1, embedded: true,
                        title: "运行日志")
            } label: {
                Label("运行日志", systemImage: "book.fill")
                    .font(.subheadline.weight(.medium))
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
        }
        .frame(maxWidth: .infinity)
        .padding(OrbitTheme.pageMargin)
    }

    private func runPendingAddAction() {
        guard let action = pendingAddAction else { return }
        pendingAddAction = nil
        switch action {
        case .subscription: showSubscriptionImport = true
        case .qrScan: showQRImport = true
        case .urlImport: showURLImport = true
        case .fileImport: showFileImporter = true
        case .newProfile: showNewProfile = true
        }
    }

    private func handleFileImport(_ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            Task {
                let text = await Task.detached(priority: .utility) {
                    () -> String? in
                    let scoped = url.startAccessingSecurityScopedResource()
                    defer {
                        if scoped {
                            url.stopAccessingSecurityScopedResource()
                        }
                    }
                    return OrbitBoundedFileRead.text(url: url)
                }.value
                if let text {
                    importMessage = state.importProfileFile(
                        text: text, fileName: url.lastPathComponent,
                        mode: .replaceCurrent)
                } else {
                    importMessage = "导入失败：无法以 UTF-8 读取该文件（或文件超过 16MB）。"
                }
            }
        case .failure(let error):
            importMessage = "导入失败：\(error.localizedDescription)"
        }
    }

    /// 出站组概览卡（学 AsteriskBOX 仪表盘出站组列表）：
    /// 最多三组，组名 + 当前出口 + 延迟徽标，整卡点按切
    /// 策略 Tab 切换，不在首页再做一套选择器。
    private var groupOverviewCard: some View {
        OrbitPanelCard(title: "出站组",
                       caption: state.profile.groups.isEmpty
                           ? nil
                           : "\(state.profile.groups.count) 个策略组") {
            if state.profile.groups.isEmpty {
                Text("暂无策略组，添加配置后显示在这里。")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .frame(maxWidth: .infinity, alignment: .leading)
            } else {
                VStack(spacing: 0) {
                    ForEach(Array(state.profile.groups.prefix(3))) {
                        group in
                        Button {
                            NotificationCenter.default.post(
                                name: .orbitSelectProxyTab, object: nil)
                        } label: {
                            // 出口名只解析一次（此前行文案与
                            // 延迟徽标各解析一遍）。
                            let exitName = state.resolvedNodeName(
                                policy: group.name)
                            HStack(spacing: OrbitTheme.rowSpacing) {
                                OrbitIconBadge(
                                    systemImage:
                                        "point.3.connected.trianglepath.dotted",
                                    tint: OrbitTheme.accent)
                                VStack(alignment: .leading, spacing: 2) {
                                    Text(group.name)
                                        .font(.subheadline.weight(.medium))
                                        .foregroundStyle(.primary)
                                        .lineLimit(1)
                                    Text(exitName)
                                        .font(.caption)
                                        .foregroundStyle(.secondary)
                                        .lineLimit(1)
                                        .truncationMode(.middle)
                                }
                                Spacer(minLength: 8)
                                LatencyPill(ms: state.latencies[
                                    exitName])
                                    .equatable()
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 12,
                                                  weight: .semibold))
                                    .foregroundStyle(Color(
                                        uiColor: .tertiaryLabel))
                            }
                            .frame(minHeight:
                                OrbitButtonMetrics.iconHitSize)
                            .contentShape(Rectangle())
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(
                            "策略组 \(group.name)，点按到策略页切换")
                    }
                }
            }
        }
    }

    /// 快捷入口行：一级高频动作全部首页可见——添加配置、
    /// 新增节点、全部测速、日志本（切工具 Tab）。
    private var shortcutRow: some View {
        HStack(spacing: OrbitTheme.statGridSpacing) {
            shortcutButton("添加配置", systemImage: "doc.badge.plus",
                           tint: OrbitTheme.accent) { showAddProfile = true }
            shortcutButton("新增节点", systemImage: "plus.circle.fill",
                           tint: OrbitTheme.accent) { showNewNode = true }
            // 编辑配置一级直达（此前只有引导态与配置
            // Tab 有入口，有节点后首页找不到编辑）。
            NavigationLink {
                ProfileEditView(backTitle: "首页")
            } label: {
                shortcutLabel("编辑配置",
                              systemImage: "square.and.pencil",
                              tint: OrbitTheme.accent)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("编辑配置")
            shortcutButton(state.isTestingLatencies ? "测速中" : "全部测速",
                           systemImage: "speedometer",
                           tint: OrbitTheme.accent) {
                Task { await state.testAllNodes() }
            }
            // 日志本直达日志页（不再只切到工具 Tab
            // 让用户自己再找一行）。
            NavigationLink {
                LogView(initialSegment: 1, embedded: true,
                        title: "日志本")
            } label: {
                shortcutLabel("日志本", systemImage: "book.fill",
                              tint: OrbitTheme.accent)
            }
            .buttonStyle(.plain)
            .accessibilityLabel("日志本")
        }
    }

    /// 活动连接一级入口（整行）：此前只有工具 >
    /// 故障排查里一条（层级 2），连上后想看正在走
    /// 的连接、断开卡住的连接要先学会切 Tab 再找。
    /// 入口名与目标页标题同为「活动连接」，图标/色
    /// 与目标页表头一致；不做实时计数轮询（省电，
    /// 进页后每 3 秒刷新），副标题只随开关状态变。
    private var activeConnectionsRow: some View {
        NavigationLink {
            ActiveConnectionsView()
        } label: {
            HStack(spacing: OrbitTheme.rowSpacing) {
                OrbitIconBadge(
                    systemImage: "arrow.up.arrow.down.circle",
                    tint: OrbitTheme.accent)
                VStack(alignment: .leading, spacing: 2) {
                    Text("活动连接")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(.primary)
                        .lineLimit(1)
                    Text(vpn.isOn
                         ? "查看正在走的连接，可单独断开"
                         : "连接后查看正在走的连接")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color(
                        uiColor: .tertiaryLabel))
            }
            .padding(OrbitTheme.cardPadding)
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .contentShape(RoundedRectangle(
                cornerRadius: OrbitTheme.cardRadius,
                style: .continuous))
            .orbitCard()
        }
        .buttonStyle(.plain)
        .accessibilityLabel("活动连接")
        .accessibilityHint(vpn.isOn
                           ? "查看正在走的连接"
                           : "连接后查看正在走的连接")
    }

    private func shortcutButton(_ title: String, systemImage: String,
                                tint: Color,
                                action: @escaping () -> Void)
        -> some View {
        Button(action: action) {
            shortcutLabel(title, systemImage: systemImage,
                          tint: tint)
        }
        .buttonStyle(.plain)
        .accessibilityLabel(title)
    }

    private func shortcutLabel(_ title: String,
                               systemImage: String,
                               tint: Color) -> some View {
        VStack(spacing: OrbitTheme.tightSpacing) {
            OrbitIconBadge(systemImage: systemImage,
                           tint: tint, size: 40)
            Text(title)
                .font(.caption.weight(.medium))
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 10)
        .contentShape(RoundedRectangle(
            cornerRadius: OrbitTheme.cardRadius,
            style: .continuous))
        .orbitCard()
    }

    /// 大电源钮：唯一主操作。iOS 26 交互液态玻璃圆，
    /// 低版本着色实心圆（LiquidGlass.swift）。无呼吸光晕/
    /// 投影/弹簧动画——常驻动画是持续合成，状态已由颜色、
    /// 标题与状态点表达。视觉 128，命中区整钮 144。
    private var powerButton: some View {
        Button {
            Task { await vpn.toggle() }
        } label: {
            ZStack {
                if isBusy {
                    ProgressView()
                        .controlSize(.large)
                        .tint(.white)
                } else {
                    Image(systemName: "power")
                        .font(.system(size: 50, weight: .semibold))
                        .foregroundStyle(.white)
                }
            }
            .frame(width: 128, height: 128)
            .liquidGlassCircle(tint: powerTint, interactive: true)
            .frame(width: 144, height: 144)
            .contentShape(Circle())
        }
        .buttonStyle(OrbitPressButtonStyle())
        .accessibilityLabel(vpn.isOn ? "断开连接" : "开启连接")
        .accessibilityValue(vpn.startInFlight
                            ? "正在启动" : vpn.statusText)
    }

    /// 品牌头（学面板总览）：左「Orbit」28 粗体 + 状态点
    /// 8 + 状态文案 13 语义色，下行 13 次级副标题
    /// （模式 + 连接时长/提示）；右上版本号次级小字。
    private var statusHeader: some View {
        HStack(alignment: .top, spacing: OrbitTheme.sectionSpacing) {
            VStack(alignment: .leading, spacing: 3) {
                HStack(spacing: OrbitTheme.inlineSpacing) {
                    Text("Orbit")
                        .font(.system(size: 28, weight: .bold))
                        .lineLimit(1)
                    HStack(spacing: 4) {
                        Circle()
                            .fill(vpn.isOn ? OrbitTheme.success
                                           : Color.secondary)
                            .frame(width: 8, height: 8)
                        Text(vpn.statusText)
                            .font(.system(size: 13))
                            .foregroundStyle(vpn.isOn
                                ? OrbitTheme.success : .secondary)
                            .lineLimit(1)
                    }
                }
                Text(headerSubtitle)
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
            Spacer(minLength: 8)
            if let version = Bundle.main.object(
                forInfoDictionaryKey: "CFBundleShortVersionString")
                as? String {
                Text("v\(version)")
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(vpn.statusText)，\(modeSubtitle)")
    }

    private var headerSubtitle: String {
        if let since = vpn.connectedSince,
           vpn.status == .connected {
            return "\(modeSubtitle) · 已连接 "
                + formatDuration(Date().timeIntervalSince(since))
        }
        return "\(modeSubtitle) · "
            + (vpn.startInFlight ? "正在启动…"
               : vpn.isOn ? "正在建立隧道…"
               : "点按下方按钮开启代理")
    }

    /// 副标题随出站模式变化：规则模式报策略组数，
    /// 全局报目标策略，直连说明规则不参与。
    private var modeSubtitle: String {
        switch outboundMode {
        case .rule:
            return "按规则 · \(state.profile.groups.count) 个策略组"
        case .globalProxy:
            return "全局代理 · 走 "
                + OutboundModeDecider.globalPolicy(
                    profile: state.profile,
                    selections: state.selections,
                    explicitGroups:
                        state.explicitSelectionGroups,
                    explicitPolicy: SharedConfig.globalPolicy())
        case .direct:
            return "全部直连 · 不走代理"
        }
    }

    /// 当前节点卡（Hiddify 式）：一整行点按切 Tab 到策略页
    /// 切换（策略页只有 Tab 一份，不 push 复用），不在首页
    /// 再放编辑铅笔/组编辑等第二套入口。
    private var connectionInfo: some View {
        Button {
            NotificationCenter.default.post(
                name: .orbitSelectProxyTab, object: nil)
        } label: {
            HStack(spacing: OrbitTheme.sectionSpacing) {
                NodeRegionBadge(
                    name: state.currentNodeName,
                    kind: state.nodeKind(named: state.currentNodeName),
                    selected: vpn.isOn, size: 40).equatable()
                VStack(alignment: .leading, spacing: 2) {
                    Text(state.currentNodeName)
                        .font(.system(size: 15, weight: .semibold))
                        .foregroundStyle(.primary)
                        .lineLimit(1).truncationMode(.middle)
                    Text(state.currentGroupName.map { "策略组 \($0) · 点按到策略页切换" }
                         ?? "点按到策略页切换节点")
                        .font(.system(size: 12))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                LatencyPill(ms: state.currentLatency).equatable()
                Image(systemName: "chevron.right")
                    .font(.system(size: 12, weight: .semibold))
                    .foregroundStyle(Color(uiColor: .tertiaryLabel))
            }
            .padding(OrbitTheme.cardPadding)
            .contentShape(RoundedRectangle(
                cornerRadius: OrbitTheme.cardRadius, style: .continuous))
            // 平涂信息卡，不上玻璃：玻璃只留电源钮/模式分段。
            .orbitCard()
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
        }
        .accessibilityLabel("当前节点 \(state.currentNodeName)，点按切换")
    }

    /// 首页状态横幅组（有节点/引导两分支共用）：
    /// 连接失败（红）→ 需重连（橙，带一键重连）
    /// → 自检警告（橙，连上后保留）。三者来源
    /// 分离、互不清掉（见 VPNManager）。
    @ViewBuilder
    private var statusBanners: some View {
        if let error = vpn.lastError {
            messageBanner(error, tint: OrbitTheme.danger)
        }
        if vpn.pendingReconnect, vpn.isOn {
            pendingReconnectBanner
        }
        if let warning = vpn.lastWarning {
            messageBanner(warning, tint: OrbitTheme.warning)
        }
    }

    /// 需重连横幅：兜底模式连接后改了配置，或
    /// 切节点/模式下发失败，运行中的隧道仍是
    /// 旧配置/旧选择。一键重连走 VPNManager
    /// .reconnect（断开等真正未连接再启动）。
    private var pendingReconnectBanner: some View {
        VStack(alignment: .leading,
               spacing: OrbitTheme.inlineSpacing) {
            HStack(alignment: .top,
                   spacing: OrbitTheme.inlineSpacing) {
                Image(systemName: "arrow.triangle.2.circlepath")
                    .foregroundStyle(OrbitTheme.warning)
                Text(vpn.usingFallbackMode
                     ? "无 App Group 兜底模式：配置或选择"
                        + "已变更，运行中的隧道仍是旧的，"
                        + "断开重连后生效。"
                     : "刚才的配置或选择变更未能下发到"
                        + "运行中的隧道，断开重连后生效。")
                    .font(.footnote)
                    .foregroundStyle(.primary)
                    .frame(maxWidth: .infinity,
                           alignment: .leading)
            }
            OrbitCapsuleButton(
                title: vpn.reconnectInFlight
                    ? "重连中…" : "立即重连",
                systemImage: "arrow.triangle.2.circlepath",
                prominent: true,
                tint: OrbitTheme.warning) {
                Task { await vpn.reconnect() }
            }
            .disabled(vpn.reconnectInFlight
                      || vpn.startInFlight)
            .accessibilityLabel("立即断开并重新连接，"
                                + "使新配置生效")
        }
        .padding(OrbitTheme.cardPadding)
        .background(RoundedRectangle(
            cornerRadius: OrbitTheme.cardRadius, style: .continuous)
            .fill(OrbitTheme.warning.opacity(0.10)))
    }

    private func messageBanner(_ message: String,
                               tint: Color) -> some View {
        VStack(alignment: .leading,
               spacing: OrbitTheme.inlineSpacing) {
            HStack(alignment: .top,
                   spacing: OrbitTheme.inlineSpacing) {
                Image(systemName: "exclamationmark.triangle.fill")
                    .foregroundStyle(tint)
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.primary)
                    .frame(maxWidth: .infinity,
                           alignment: .leading)
            }
            NavigationLink {
                LogView(initialSegment: 1, embedded: true,
                        title: "运行日志")
            } label: {
                Label("运行日志", systemImage: "book.fill")
                    .font(.subheadline.weight(.semibold))
                    .frame(minHeight:
                        OrbitButtonMetrics.iconHitSize)
                    .contentShape(Rectangle())
            }
        }
        .padding(OrbitTheme.cardPadding)
        .background(RoundedRectangle(
            cornerRadius: OrbitTheme.cardRadius, style: .continuous)
            .fill(tint.opacity(0.10)))
    }

}

/// 首页双列统计卡（独立观察 traffic/liveRate）：
/// 2 秒速率/流量发布只重绘本卡，不拖整页 body。
private struct HomeStatGridView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState
    @EnvironmentObject var liveRate: LiveRateState
    @EnvironmentObject var vpn: VPNManager

    /// 双列统计卡：实时下载/上传（数值+单位拆分大字，
    /// 累计进副标题，峰值在图卡标题行），与面板总览同排布。
    var body: some View {
        // 数值/单位拆分与当前延迟每轮只算一次
        // （此前 value/unit 各调一次 formatRateParts）。
        let download = formatRateParts(liveRate.downloadRate)
        let upload = formatRateParts(liveRate.uploadRate)
        let latency = state.currentLatency
        VStack(spacing: OrbitTheme.statGridSpacing) {
            HStack(spacing: OrbitTheme.statGridSpacing) {
                OrbitStatCard(
                    systemImage: "arrow.down.circle.fill",
                    tint: OrbitTheme.download, title: "实时下载",
                    value: download.value,
                    unit: download.unit,
                    subtitle: "累计 \(formatBytes(traffic.totals.download))")
                OrbitStatCard(
                    systemImage: "arrow.up.circle.fill",
                    tint: OrbitTheme.upload, title: "实时上传",
                    value: upload.value,
                    unit: upload.unit,
                    subtitle: "累计 \(formatBytes(traffic.totals.upload))")
            }
            HStack(spacing: OrbitTheme.statGridSpacing) {
                OrbitStatCard(
                    systemImage: "clock.fill",
                    tint: OrbitTheme.accent, title: "运行时长",
                    value: connectedDurationText,
                    subtitle: vpn.isOn ? "隧道已开启" : "未连接")
                OrbitStatCard(
                    systemImage: "bolt.horizontal.circle.fill",
                    tint: OrbitTheme.accent, title: "当前延迟",
                    value: latency.map { "\($0)" } ?? "—",
                    unit: latency == nil ? nil : "ms",
                    subtitle: state.currentNodeName,
                    badge: traffic.failedCount > 0
                        ? "失败 \(traffic.failedCount)" : nil)
            }
        }
    }

    private var connectedDurationText: String {
        guard let since = vpn.connectedSince,
              vpn.status == .connected else { return "—" }
        return formatDuration(Date().timeIntervalSince(since))
    }

}

/// 首页实时速率图卡（独立观察 liveRate，理由同上）。
private struct HomeRateChartCardView: View {
    @EnvironmentObject var liveRate: LiveRateState

    /// 实时速率图卡：标题 15 semibold + 右侧采样说明，
    /// 下行蓝/上行绿双线（RateSparkline），无数据保留
    /// 同高占位，卡高不跳变。
    var body: some View {
        OrbitPanelCard(title: "实时速率",
                       caption: peakRate > 0
                           ? "峰值 \(formatRate(peakRate))"
                           : "2 秒采样") {
            waveform
        }
    }

    /// 图卡内波形：图例（下行蓝/上行绿）+ 双线曲线；
    /// 无数据时平直基线 + 说明占位，卡高不跳变。
    @ViewBuilder
    private var waveform: some View {
        if liveRate.history.count > 1 {
            VStack(alignment: .leading, spacing: OrbitTheme.tightSpacing) {
                HStack(spacing: 14) {
                    legendItem(title: "下载", color: OrbitTheme.download)
                    legendItem(title: "上传", color: OrbitTheme.upload)
                    Spacer()
                }
                RateSparkline(samples: liveRate.history, height: 120)
                    .equatable()
            }
        } else {
            VStack(spacing: OrbitTheme.tightSpacing) {
                RateSparkline(samples: [], height: 120).equatable()
                Text("采样中，开启连接并产生流量后展示速率曲线…")
                    .font(.system(size: 13))
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
        }
    }

    /// 峰值单趟归约，不建中间数组（每轮 body 调用）。
    private var peakRate: Double {
        liveRate.history.reduce(0) {
            max($0, $1.uploadRate, $1.downloadRate)
        }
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
        HStack(spacing: OrbitTheme.rowSpacing) {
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
                HStack(spacing: OrbitTheme.tightSpacing) {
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
