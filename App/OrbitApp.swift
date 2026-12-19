import SwiftUI
import UserNotifications

@main
struct OrbitApp: App {
    @StateObject private var state = AppState()
    @StateObject private var vpn = VPNManager()

    init() {
        // cron 脚本后台任务必须在启动完成前注册。
        ScriptScheduler.registerBackgroundTask()
        // $notification.post 需要主 App 先拿到通知授权（扩展内无法弹框）。
        UNUserNotificationCenter.current()
            .requestAuthorization(options: [.alert, .sound]) { _, _ in }
    }

    var body: some Scene {
        WindowGroup {
            ContentView()
                .environmentObject(state)
                .environmentObject(state.traffic)
                .environmentObject(state.liveRate)
                .environmentObject(vpn)
                // 全 App 主题色（靛蓝）；语义色见 UIHelpers.OrbitTheme。
                .tint(OrbitTheme.accent)
                .onOpenURL { url in
                    handleDeepLink(url)
                }
        }
    }
}


extension OrbitApp {
    /// 深链导入：clash:// / clashmeta:// / flclash://
    /// install-config?url=...、pipe://add?subscription=...、
    /// orbit://add?module|profile|subscription=<url>。
    /// 打开不自动抓取 profile 内容之外的资源；订阅经
    /// 既有导入审查路径处理。
    func handleDeepLink(_ url: URL) {
        let components = URLComponents(
            url: url, resolvingAgainstBaseURL: false)
        let query = Dictionary(
            uniqueKeysWithValues: (components?.queryItems ?? [])
                .compactMap { item in
                    item.value.map { (item.name, $0) }
                })
        let target = query["url"] ?? query["subscription"]
            ?? query["profile"] ?? query["module"]
        guard let target,
              target.hasPrefix("http://")
                || target.hasPrefix("https://"),
              target.count <= 2048 else { return }
        Task {
            _ = await state.importSubscription(
                urlString: target, merge: false)
        }
    }
}
