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

    /// 深链导入目标提取（纯函数，可单测）：
    /// clash:// / clashmeta:// / flclash://
    /// install-config?url=...、pipe://add?subscription=...、
    /// orbit://add?module|profile|subscription=<url>。
    /// 重复 query 键取第一个（旧版
    /// Dictionary(uniqueKeysWithValues:) 遇重复键
    /// 直接崩溃，任意网页深链即可触发闪退）。
    static func deepLinkImportTarget(_ url: URL) -> String? {
        let components = URLComponents(
            url: url, resolvingAgainstBaseURL: false)
        var query: [String: String] = [:]
        for item in components?.queryItems ?? [] {
            if query[item.name] == nil, let value = item.value {
                query[item.name] = value
            }
        }
        guard let target = query["url"] ?? query["subscription"]
                ?? query["profile"] ?? query["module"],
              target.hasPrefix("http://")
                || target.hasPrefix("https://"),
              target.count <= 2048 else { return nil }
        return target
    }

    /// 深链导入：只登记待确认，不自动抓取/切换
    /// （任意 App/网页都能拉起深链，静默切换配置
    /// 等于把出口交给链接提供方）。确认框见
    /// ContentView，确认后经既有导入审查路径处理。
    func handleDeepLink(_ url: URL) {
        // 系统「用 Orbit 打开」的 .conf/.sgmodule 文件
        // （project.yml CFBundleDocumentTypes 声明）：
        // 用户已在系统打开方式里选了 Orbit，属明确
        // 动作，读入后按扩展名分流，.conf 新建一份
        // 不覆盖当前。
        if url.isFileURL {
            handleOpenedFile(url)
            return
        }
        guard let target = Self.deepLinkImportTarget(url)
        else { return }
        Task {
            await state.bootstrapIfNeeded()
            state.requestDeepLinkImport(urlString: target)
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
                return OrbitBoundedFileRead.text(url: url)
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
