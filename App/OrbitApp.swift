import SwiftUI
import UIKit
import UserNotifications

/// 本地通知代理：前台展示 + 点按打开通知携带的 URL。
/// 脚本 $notification.post 把 url/media-url/action
/// 放进 userInfo（Core/ScriptEngine），旧实现主 App
/// 无代理：前台通知不展示、点按不跳转，options.url
/// 等于没实现。仅打开 http/https（脚本可控内容，
/// 不放行任意 scheme 深链）。
final class OrbitNotificationDelegate: NSObject,
    UNUserNotificationCenterDelegate {
    static let shared = OrbitNotificationDelegate()

    /// 通知点按应打开的 URL（纯函数，可单测）：
    /// userInfo["url"] 优先，其次 media-url；
    /// 仅 http/https 且长度有界。
    static func openURL(from userInfo: [AnyHashable: Any])
        -> URL? {
        for key in ["url", "media-url"] {
            guard let raw = userInfo[key] as? String,
                  raw.count <= 2048,
                  let url = URL(string: raw),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  url.host?.isEmpty == false else { continue }
            return url
        }
        return nil
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        willPresent notification: UNNotification,
        withCompletionHandler completionHandler:
            @escaping (UNNotificationPresentationOptions) -> Void
    ) {
        completionHandler([.banner, .sound, .badge])
    }

    func userNotificationCenter(
        _ center: UNUserNotificationCenter,
        didReceive response: UNNotificationResponse,
        withCompletionHandler completionHandler:
            @escaping () -> Void
    ) {
        if let url = Self.openURL(
            from: response.notification.request.content.userInfo) {
            UIApplication.shared.open(url)
        }
        completionHandler()
    }
}

@main
struct OrbitApp: App {
    @StateObject private var state = AppState()
    @StateObject private var vpn = VPNManager()
    @Environment(\.scenePhase) private var scenePhase

    init() {
        // cron 脚本后台任务必须在启动完成前注册。
        ScriptScheduler.registerBackgroundTask()
        // $notification.post 需要主 App 先拿到通知授权（扩展内无法弹框）。
        // 先装代理（前台展示/点按跳转），授权只在未决定
        // 时请求，不在每次启动重复走授权流程。
        let center = UNUserNotificationCenter.current()
        center.delegate = OrbitNotificationDelegate.shared
        center.getNotificationSettings { settings in
            guard settings.authorizationStatus == .notDetermined
            else { return }
            center.requestAuthorization(
                options: [.alert, .sound, .badge]) { _, _ in }
        }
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
                .onReceive(NotificationCenter.default.publisher(
                    for: UIApplication
                        .didReceiveMemoryWarningNotification)) { _ in
                    // 主 App 内存警告：释放可再生常驻
                    // （快照整表/备忘/订阅解析/日志缓存），
                    // 真机主 App 曾达 113MB。
                    state.handleMemoryWarning()
                }
                .onAppear {
                    scheduleLaunchFollowUps(reason: "launch")
                }
                .onChange(of: scenePhase) { phase in
                    if phase == .active {
                        scheduleLaunchFollowUps(
                            reason: "foreground")
                    }
                }
        }
    }
}


extension OrbitApp {
    /// 启动/回前台后续批：先等两段式启动载入完成
    /// （骨架期不拿半载入状态导入/跑脚本），再
    /// 分批做分享导入 → cron 补跑 → 托管配置到期
    /// 检查（网络），批间留间隔不与首屏揭示抢
    /// 主线程。双触发（onAppear+scenePhase）由
    /// 队列清空/cron 合并/托管运行标记各自去重。
    func scheduleLaunchFollowUps(reason: String) {
        Task {
            await state.bootstrapIfNeeded()
            drainPendingImports()
            // 等脚本调度 configure 批（揭示后约
            // 600ms）先完成，补跑才看得到 cron 表。
            try? await Task.sleep(nanoseconds: 1_200_000_000)
            catchUpCron(reason: reason)
            try? await Task.sleep(nanoseconds: 800_000_000)
            await state.checkManagedProfilesDue()
        }
    }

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
        // 系统「用 Orbit 打开」的 .conf/.sgmodule 文件
        // （project.yml CFBundleDocumentTypes 声明）：
        // 读入后按扩展名分流，.conf 新建一份不覆盖当前。
        if url.isFileURL {
            handleOpenedFile(url)
            return
        }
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
            await state.bootstrapIfNeeded()
            // 深链无界面承接结果：成功/被导入闸口
            // 拦截都记运行日志（可导出），不静默。
            // 统一链接拉取：.conf 托管/整份、订阅、
            // .sgmodule 自动识别，新建不覆盖当前配置。
            let result = await state.importProfileURL(
                urlString: target, mode: .newProfile)
            OrbitLog.info(.system, "深链链接导入：\(result)")
        }
    }
}

extension OrbitApp {
    func handleOpenedFile(_ url: URL) {
        Task {
            let text = await Task.detached(priority: .utility) {
                () -> String? in
                let scoped = url.startAccessingSecurityScopedResource()
                defer {
                    if scoped { url.stopAccessingSecurityScopedResource() }
                }
                guard let data = try? Data(contentsOf: url),
                      data.count <= 16_000_000 else { return nil }
                return String(data: data, encoding: .utf8)
            }.value
            await state.bootstrapIfNeeded()
            let result: String
            if let text {
                result = state.importProfileFile(
                    text: text, fileName: url.lastPathComponent,
                    mode: .newProfile)
            } else {
                result = "打开文件失败：无法以 UTF-8 读取 "
                    + "\(url.lastPathComponent)（或文件过大）。"
            }
            OrbitLog.info(.system, "文件打开导入：\(result)")
        }
    }

    /// 消费分享扩展写入 App Group 的待导入队列：
    /// 订阅链接合并导入（保留现有规则）、节点链接合并进
    /// 当前配置、完整配置文件替换当前配置。逐条顺序处理，
    /// 结果写入日志；队列先清空，失败不自动重试。
    func drainPendingImports() {
        let items = SharedConfig.drainPendingImports()
        guard !items.isEmpty else { return }
        Task {
            await state.bootstrapIfNeeded()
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
                    } else if let fileName = item.fileName {
                        // 带原文件名：.conf 原样覆盖当前，
                        // .yaml/.json 转换后按 .conf 存。
                        result = state.importProfileFile(
                            text: item.payload, fileName: fileName,
                            mode: .replaceCurrent)
                    } else {
                        // 导入闸口：分享来的整份配置错误
                        // 带行号拦截，结果记日志可导出。
                        let replaced = state.replaceProfileText(
                            item.payload,
                            snapshotLabel: "分享配置导入前")
                        result = replaced.applied
                            ? "已导入分享的配置文件（替换当前配置）。"
                                + (replaced.message.map {
                                    "\n" + $0 } ?? "")
                            : (replaced.message ?? "分享配置导入失败。")
                    }
                case .moduleText:
                    result = state.importModule(text: item.payload)
                case .moduleURL:
                    result = await state.importModule(
                        urlString: item.payload)
                case .managedProfileURL:
                    result = await state.importManagedProfile(
                        urlString: item.payload)
                }
                OrbitLog.info(.system, "分享导入：\(result)")
            }
        }
    }
}
