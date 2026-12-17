import SwiftUI

/// 根视图：五页 Tab（首页 / 策略 / 请求 / 配置 / 设置）。
/// 保持原生 TabView/NavigationStack/List/toolbar/sheet/searchable：
/// 用 iOS 26 SDK 编译时，标签栏、导航栏、工具栏、搜索框与表单会由系统
/// 自动套用 Liquid Glass，无需（也不应）自绘仿玻璃；自定义功能层元素的
/// 显式玻璃效果统一走 LiquidGlass.swift。
/// 规则、脚本等明细从「配置」页进入，避免 Tab 超过五个被系统折叠成「更多」。
struct ContentView: View {
    var body: some View {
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
}
