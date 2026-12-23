import SwiftUI
import UIKit

/// 根视图：iPhone（compact）五页 + 自绘悬浮液态玻璃药丸
/// 底栏（真机反馈系统 TabView 在旧系统上只是普通底栏、
/// 不是药丸形，故隐藏系统 tab bar 自绘：iOS 26 原生
/// glassEffect、低版本 ultraThinMaterial 回退，统一走
/// LiquidGlass.swift）；iPad（regular）分栏
/// （NavigationSplitView 侧边栏 + 详情）不变。其余系统组件
/// （NavigationStack/List/toolbar/searchable）不自绘仿玻璃。
/// 信息架构（固定五项，顺序即 Tab 序）：
/// 首页（只做连接：状态/电源/当前节点/模式/速率波形）｜
/// 策略（组与节点选择、测速、管理节点）｜配置（配置库、
/// 内容编辑、导入导出、远程资源）｜工具（请求、日志、
/// 诊断）｜设置（偏好、证书与自动化、数据、维护、关于）。
/// 每功能一个主入口：诊断只在工具、远程资源只在配置、
/// MITM CA 只在设置；快捷入口仅首页右上「+」；首页当前节点卡
/// 切 Tab 到策略页（不 push 第二份策略页）；其余功能一个主入口。
/// 二级页一律 push + 系统返回；仅单条详情速览、表单编辑与
/// 导入表单全屏呈现（fullScreenCover，无半屏）+ 取消/完成钮。入口名等于目标页标题。
struct ContentView: View {
    @ObservedObject private var appearance = OrbitAppearanceStore.shared
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var selection: Section? = .home
    @State private var columnVisibility = NavigationSplitViewVisibility.automatic
    /// 药丸底栏选中胶囊的滑动动画命名空间。
    @Namespace private var pillNamespace
    /// 键盘弹出时收起药丸底栏并释放底部预留，
    /// 不遮编辑器/输入框（见 tabView）。
    @State private var keyboardVisible = false

    enum Section: String, CaseIterable, Identifiable {
        case home, proxy, profile, logs, settings
        var id: String { rawValue }
        var title: String {
            switch self {
            case .home: return "首页"
            case .proxy: return "策略"
            case .logs: return "工具"
            case .profile: return "配置"
            case .settings: return "设置"
            }
        }
        var systemImage: String {
            switch self {
            case .home: return "house.fill"
            case .proxy: return "point.3.connected.trianglepath.dotted"
            case .logs: return "wrench.and.screwdriver.fill"
            case .profile: return "doc.text.fill"
            case .settings: return "gearshape.fill"
            }
        }
        /// 未选中时的描边版图标（Tab 选中态由系统着色 + 实心图标双重反馈）。
        var inactiveSystemImage: String {
            switch self {
            case .home: return "house"
            case .proxy: return "point.3.connected.trianglepath.dotted"
            case .logs: return "wrench.and.screwdriver"
            case .profile: return "doc.text"
            case .settings: return "gearshape"
            }
        }
        /// 侧边栏二级说明（一句话说清该一级页管什么，iPhone Tab 不显示）。
        var subtitle: String {
            switch self {
            case .home: return "连接、当前节点与模式"
            case .proxy: return "策略组、节点、测速与管理"
            case .logs: return "请求、日志与诊断"
            case .profile: return "配置库与内容编辑"
            case .settings: return "偏好、证书与数据"
            }
        }
        /// 侧边栏图标徽标色（与各页分区标题语义色呼应）。
        var tint: Color {
            switch self {
            case .home: return OrbitTheme.accent
            case .proxy: return .teal
            case .logs: return .orange
            case .profile: return .blue
            case .settings: return .gray
            }
        }
    }

    /// 失败角标数：只订阅 failedCount 的变化（见 body 的
    /// onReceive），不观察整个 TrafficState——否则每条新
    /// 请求都会让根视图重算并连带重建全部 Tab 页。
    /// 数值由 TrafficState 写入时算好，不再过滤 500 条。
    @State private var failedCount = 0

    var body: some View {
        Group {
            if sizeClass == .regular {
                splitView
            } else {
                tabView
            }
        }
        .tint(appearance.preset.color)
        .animation(.easeInOut(duration: 0.25), value: appearance.preset)
        .animation(.easeInOut(duration: 0.25), value: appearance.glassSurface)
        // 首页当前节点卡切 Tab 到策略页（见 HomeView）：
        // 策略页只有 Tab 一份，不再 push 复用。
        .onReceive(NotificationCenter.default.publisher(
            for: .orbitSelectProxyTab)) { _ in
            selection = .proxy
        }
        .onReceive(NotificationCenter.default.publisher(
            for: .orbitSelectToolsTab)) { _ in
            selection = .logs
        }
        .onReceive(state.traffic.failedCountPublisher) {
            failedCount = $0
        }
        .onReceive(NotificationCenter.default.publisher(
            for: UIResponder.keyboardWillShowNotification)) { _ in
            withAnimation(.easeOut(duration: 0.25)) {
                keyboardVisible = true
            }
        }
        .onReceive(NotificationCenter.default.publisher(
            for: UIResponder.keyboardWillHideNotification)) { _ in
            withAnimation(.easeOut(duration: 0.25)) {
                keyboardVisible = false
            }
        }
    }

    /// 药丸底栏预留高：栏体约 56 + 上下悬浮间距，
    /// 各页底部留白由此统一预留，滚动最后一行不被遮。
    private static let pillReserveHeight: CGFloat = 76

    /// iPhone：系统 tab bar 隐藏，自绘悬浮液态玻璃药丸
    /// 底栏叠在底部安全区上方；safeAreaInset 预留等高
    /// 留白（含 push 的二级页），内容不被药丸遮挡。
    /// 键盘弹出时药丸收起、预留归零。
    private var tabView: some View {
        ZStack(alignment: .bottom) {
            TabView(selection: Binding(
                get: { selection ?? .home },
                set: { selection = $0 })) {
                ForEach(Section.allCases) { section in
                    page(for: section)
                        .toolbar(.hidden, for: .tabBar)
                        .tag(section)
                }
            }
            .safeAreaInset(edge: .bottom) {
                Color.clear.frame(
                    height: keyboardVisible
                        ? 0 : Self.pillReserveHeight)
            }
            if !keyboardVisible {
                pillTabBar
                    .transition(.move(edge: .bottom)
                        .combined(with: .opacity))
            }
        }
    }

    /// 悬浮药丸底栏：全圆角胶囊、液态玻璃（iOS 26 原生
    /// glassEffect，低版本 ultraThinMaterial + 细描边）、
    /// 五 Tab 图标 + 小字、选中项胶囊高亮滑动跟随。
    private var pillTabBar: some View {
        HStack(spacing: 2) {
            ForEach(Section.allCases) { section in
                pillTabItem(section)
            }
        }
        .padding(6)
        .liquidGlassCapsule(interactive: true)
        .shadow(color: .black.opacity(0.14), radius: 14, y: 4)
        .padding(.horizontal, OrbitTheme.pageMargin)
        .padding(.bottom, 6)
    }

    private func pillTabItem(_ section: Section) -> some View {
        let selected = (selection ?? .home) == section
        return Button {
            withAnimation(.spring(response: 0.34,
                                  dampingFraction: 0.82)) {
                selection = section
            }
        } label: {
            VStack(spacing: 2) {
                Image(systemName: selected
                      ? section.systemImage
                      : section.inactiveSystemImage)
                    .font(.system(size: 19, weight: .semibold))
                    .frame(height: 22)
                    .overlay(alignment: .topTrailing) {
                        if section == .logs, failedCount > 0 {
                            Text("\(failedCount)")
                                .font(.system(size: 10,
                                              weight: .bold))
                                .foregroundStyle(.white)
                                .padding(.horizontal, 5)
                                .padding(.vertical, 1)
                                .background(Capsule()
                                    .fill(OrbitTheme.danger))
                                .offset(x: 14, y: -6)
                        }
                    }
                Text(section.title)
                    .font(.system(size: 10,
                                  weight: selected
                                      ? .semibold : .regular))
            }
            .foregroundStyle(selected
                             ? OrbitTheme.accent : Color.secondary)
            .frame(maxWidth: .infinity)
            .padding(.vertical, 6)
            .background {
                if selected {
                    Capsule()
                        .fill(OrbitTheme.accent.opacity(0.16))
                        .overlay {
                            Capsule().stroke(
                                OrbitTheme.accent.opacity(0.35),
                                lineWidth: 0.5)
                        }
                        .matchedGeometryEffect(
                            id: "pillSelection",
                            in: pillNamespace)
                }
            }
            .contentShape(Capsule())
        }
        .buttonStyle(.plain)
        .accessibilityLabel(section.title)
        .accessibilityAddTraits(selected ? .isSelected : [])
    }

    /// iPad 分栏：侧边栏选页（图标徽标 + 状态提示），
    /// 详情列复用各页自带 NavigationStack；底部常驻连接状态卡。
    private var splitView: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            List(Section.allCases, selection: $selection) { section in
                HStack(spacing: 10) {
                    OrbitIconBadge(systemImage: section.systemImage,
                                   tint: section.tint)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(section.title)
                        Text(section.subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    if section == .home, vpn.isOn {
                        OrbitStatusDot(color: OrbitTheme.success,
                                       pulsing: vpn.status != .connected)
                    }
                    if section == .logs, failedCount > 0 {
                        Text("\(failedCount)")
                            .font(.caption2.monospacedDigit().weight(.bold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(OrbitTheme.danger))
                    }
                }
                .padding(.vertical, 2)
                .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                .tag(section)
            }
            .listStyle(.sidebar)
            .navigationTitle("Orbit")
            .safeAreaInset(edge: .bottom) {
                sidebarStatusCard
            }
        } detail: {
            page(for: selection ?? .home)
        }
    }

    /// 侧边栏底部连接状态卡（平涂信息卡，不上玻璃：
    /// 它不可点按，玻璃只留可交互的功能层）。
    private var sidebarStatusCard: some View {
        HStack(spacing: 10) {
            OrbitStatusDot(color: vpn.isOn ? OrbitTheme.success : .secondary,
                           pulsing: vpn.isOn && vpn.status != .connected)
            VStack(alignment: .leading, spacing: 2) {
                Text(vpn.statusText)
                    .font(.subheadline.weight(.semibold))
                Text(state.currentNodeName)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            if vpn.isOn {
                LatencyPill(ms: state.currentLatency).equatable()
            }
        }
        .padding(12)
        .orbitCard(tint: vpn.isOn ? OrbitTheme.success.opacity(0.3) : nil)
        .padding(.horizontal, 12)
        .padding(.bottom, 10)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("连接状态 \(vpn.statusText)，预计出口 \(state.currentNodeName)")
    }

    @ViewBuilder
    private func page(for section: Section) -> some View {
        switch section {
        case .home: HomeView()
        case .proxy: ProxyListView()
        case .logs: ToolsView()
        case .profile: ProfileView()
        case .settings: SettingsView()
        }
    }
}

extension Notification.Name {
    /// 首页当前节点卡点按：切到策略 Tab（iPhone TabView 与
    /// iPad 侧边栏共用 selection，一处处理两处生效）。
    static let orbitSelectProxyTab =
        Notification.Name("orbit.selectProxyTab")
    /// 首页快捷行「日志本」：切到工具 Tab。
    static let orbitSelectToolsTab =
        Notification.Name("orbit.selectToolsTab")
}
