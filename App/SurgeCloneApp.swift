import SwiftUI
import UserNotifications

@main
struct SurgeCloneApp: App {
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
                .environmentObject(vpn)
        }
    }
}
