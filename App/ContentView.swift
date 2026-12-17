import SwiftUI

/// 根视图：iPhone（compact）五页 Tab；iPad（regular）分栏
/// （NavigationSplitView 侧边栏 + 详情）。两边都保持原生
/// TabView/NavigationStack/List/toolbar/sheet/searchable：
/// 用 iOS 26 SDK 编译时，标签栏、导航栏、工具栏、搜索框与表单会由系统
/// 自动套用 Liquid Glass，无需（也不应）自绘仿玻璃；自定义功能层元素的
/// 显式玻璃效果统一走 LiquidGlass.swift。
/// 规则、脚本等明细从「配置」页进入，避免 Tab 超过五个被系统折叠成「更多」。
struct ContentView: View {
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var selection: Section? = .home

    enum Section: String, CaseIterable, Identifiable {
        case home, proxy, logs, profile, settings
        var id: String { rawValue }
        var title: String {
            switch self {
            case .home: return "首页"
            case .proxy: return "策略"
            case .logs: return "请求"
            case .profile: return "配置"
            case .settings: return "设置"
            }
        }
        var systemImage: String {
            switch self {
            case .home: return "house.fill"
            case .proxy: return "point.3.connected.trianglepath.dotted"
            case .logs: return "arrow.up.arrow.down.circle"
            case .profile: return "doc.text.fill"
            case .settings: return "gearshape.fill"
            }
        }
    }

    var body: some View {
        if sizeClass == .regular {
            splitView
        } else {
            tabView
        }
    }

    private var tabView: some View {
        TabView {
            HomeView()
                .tabItem { Label("首页", systemImage: "house.fill") }
            ProxyListView()
                .tabItem { Label("策略", systemImage: "point.3.connected.trianglepath.dotted") }
            LogView()
                .tabItem { Label("请求", systemImage: "arrow.up.arrow.down.circle") }
            ProfileView()
                .tabItem { Label("配置", systemImage: "doc.text.fill") }
            SettingsView()
                .tabItem { Label("设置", systemImage: "gearshape.fill") }
        }
    }

    /// iPad 分栏：侧边栏选页，详情列复用各页自带 NavigationStack。
    private var splitView: some View {
        NavigationSplitView {
            List(Section.allCases, selection: $selection) { section in
                Label(section.title, systemImage: section.systemImage)
                    .tag(section)
            }
            .navigationTitle("SurgeClone")
        } detail: {
            switch selection ?? .home {
            case .home: HomeView()
            case .proxy: ProxyListView()
            case .logs: LogView()
            case .profile: ProfileView()
            case .settings: SettingsView()
            }
        }
    }
}
