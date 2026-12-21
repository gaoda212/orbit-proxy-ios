import SwiftUI
import UserNotifications

@main
struct OrbitApp: App {
    @StateObject private var state = AppState()
    @StateObject private var vpn = VPNManager()
    @Environment(\.scenePhase) private var scenePhase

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
                // 全 App 主题色（深空蓝）；语义色见 UIHelpers.OrbitTheme。
                .tint(OrbitTheme.accent)
                .onOpenURL { url in
                    handleDeepLink(url)
                }
                .onAppear {
                    drainPendingImports()
                    catchUpCron(reason: "launch")
                }
                .onChange(of: scenePhase) { phase in
                    if phase == .active {
                        drainPendingImports()
                        // wake-system 补跑：回前台检查错过
                        // 的 cron（与启动双触发时由调度器
                        // 5 秒合并 + lastRun 到期判定去重）。
                        catchUpCron(reason: "foreground")
                    }
                }
        }
    }
}


extension OrbitApp {
    /// App 启动/回前台补跑错过的 cron 脚本（含
    /// wake-system；通知不保证唤醒挂起的 App，
    /// 这是可靠的补跑时机）。
    func catchUpCron(reason: String) {
        Task {
            await state.scriptScheduler.catchUpMissedCron(
                reason: reason)
        }
    }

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

extension OrbitApp {
    /// 消费分享扩展写入 App Group 的待导入队列：
    /// 订阅链接合并导入（保留现有规则）、节点链接合并进
    /// 当前配置、完整配置文件替换当前配置。逐条顺序处理，
    /// 结果写入日志；队列先清空，失败不自动重试。
    func drainPendingImports() {
        let items = SharedConfig.drainPendingImports()
        guard !items.isEmpty else { return }
        Task {
            for item in items {
                let result: String
                switch item.kind {
                case .subscriptionURL:
                    result = await state.importSubscription(
                        urlString: item.payload, merge: true)
                case .nodeLinks:
                    result = state.importNodes(fromText: item.payload)
                case .profileText:
                    if let block = IntegrityGuard.sensitiveBlockReason(
                        action: "分享配置导入") {
                        result = block
                    } else {
                        state.replaceProfileText(
                            item.payload,
                            snapshotLabel: "分享配置导入前")
                        result = "已导入分享的配置文件（替换当前配置）。"
                    }
                }
                OrbitLog.info(.system, "分享导入：\(result)")
            }
        }
    }
}
