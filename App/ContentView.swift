import SwiftUI

/// 根视图：iPhone（compact）五页 Tab；iPad（regular）分栏
/// （NavigationSplitView 侧边栏 + 详情）。两边都保持原生
/// TabView/NavigationStack/List/toolbar/sheet/searchable：
/// 用 iOS 26 SDK 编译时，标签栏、导航栏、工具栏、搜索框与表单会由系统
/// 自动套用 Liquid Glass，无需（也不应）自绘仿玻璃；自定义功能层元素的
/// 显式玻璃效果统一走 LiquidGlass.swift。
/// 信息架构（一级 / 二级，对照 Surge 的功能分区与
/// Hiddify/sing-box/FlClash/Reka 的浅层级）：
/// 一级（Tab / 侧边栏，固定五项）：首页（连接、当前节点、
/// 出站模式、诊断入口）/ 策略（组与节点选择、测速、管理
/// 节点）/ 请求（请求记录与运行日志）/ 配置（配置库、模块、
/// 版本快照、内容编辑、导入导出、远程资源）/ 设置（连接
/// 偏好、证书与自动化、数据、当前网络与维护、关于）。
/// 二级：一律从所属一级页 push 进入并以系统返回键回退（规则、脚本、重写、
/// 信息面板、域名映射、本地响应、通用参数、版本快照、
/// MITM CA 证书、本地 API 与自动化、备份与恢复、关于 Orbit）；
/// 仅「单条详情速览」（节点详情、请求详情）、「表单编辑」
/// （节点/策略组编辑、管理节点）与「导入表单」（订阅 / 模块 /
/// 托管配置 / URL 导入配置）用 sheet + 右上「完成」关闭，
/// 避免与 push 返回混用。入口名一律等于目标页标题。
/// 每功能一个主入口，快捷入口只保留两处且同名同序：
/// 首页右上「+」= 策略页新增/导入的快捷（空状态直达），
/// 配置「内容编辑 > 策略」磁贴跳转策略页；远程资源刷新
/// 只在「配置」、MITM CA 证书只在「设置」、诊断只在首页、
/// 请求/日志清空只在「工具」，不在别处重复。Explain
/// Route / 临时规则 / 规则命中计数 / DNS 来源唯一主入口
/// 在「工具 > 诊断 > 路由与规则工具」，配置页与规则页
/// 不再各设一套（诊断页内汇总区也不再放同目标的
/// 「全部…」第二入口）。
/// 底部保持五项 Tab（首页/策略/请求/配置/设置，Orbit 功能
/// 多于四 Tab 客户端），系统液态玻璃标签栏；视觉层级向
/// 大标题 + 卡片留白 + 状态色靠拢（借鉴信息组织，不抄素材）。
struct ContentView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var selection: Section? = .home
    @State private var columnVisibility = NavigationSplitViewVisibility.automatic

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
            case .logs: return "wrench.and.screwdriver.fill"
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
        .tint(OrbitTheme.accent)
        .onReceive(state.traffic.failedCountPublisher) {
            failedCount = $0
        }
    }

    private var tabView: some View {
        TabView(selection: Binding(
            get: { selection ?? .home },
            set: { selection = $0 })) {
            ForEach(Section.allCases) { section in
                page(for: section)
                    .tabItem {
                        Label(section.title,
                              systemImage: selection == section
                                  ? section.systemImage
                                  : section.inactiveSystemImage)
                    }
                    .tag(section)
                    .badge(section == .logs ? failedCount : 0)
            }
        }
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
                .tag(section)
            }
            .listStyle(.sidebar)
            .navigationTitle("Orbit")
            .safeAreaInset(edge: .bottom) {
                sidebarStatusCard
            }
        } detail: {
            Group {
                page(for: selection ?? .home)
            }
            .animation(.easeInOut(duration: 0.25), value: selection)
        }
    }

    /// 侧边栏底部连接状态卡（玻璃功能层，与首页电源状态同色语言）。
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
        .animation(.easeInOut(duration: 0.35), value: vpn.isOn)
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
