import Foundation
import NetworkExtension
import Combine
import ActivityKit
import WidgetKit

/// 管理 Packet Tunnel 的安装与启停（NETunnelProviderManager）。
@MainActor
final class VPNManager: ObservableObject {
    @Published private(set) var status: NEVPNStatus = .invalid
    @Published var lastError: String?
    /// 本次连接建立时间（状态变为 connected 时记录，断开清空）；首页显示连接时长。
    @Published private(set) var connectedSince: Date?
    /// 按需连接（On Demand）是否启用：系统在网络变化/应用请求时
    /// 按规则自动拉起隧道。期望值持久化在 App Group，实际规则
    /// 写入 NEVPNManager 并保存到系统偏好。
    @Published private(set) var onDemandEnabled: Bool =
        SharedConfig.onDemandEnabled()

    /// Tunnel 扩展 Bundle ID：主 Bundle ID + .tunnel，
    /// 随 Config/Signing.xcconfig 的 ORBIT_BUNDLE_ID 自动变化。
    static var tunnelBundleID: String { "\(SharedConstants.mainBundleID).tunnel" }

    private var manager: NETunnelProviderManager?
    /// 用户主动点断开标记：区分「自己断的」与
    /// 「连接中途失败掉线」，后者要报失败原因。
    private var userRequestedStop = false
    private var observer: NSObjectProtocol?
    /// Live Activity 速率采样：上次累计流量与采样时刻，
    /// 差分得字节/秒（与首页 LiveRate 同口径的累计源）。
    private var lastTrafficSample: (upload: Int64, download: Int64,
                                    date: Date)?
    private var liveActivityTimer: Timer?

    init() {
        observer = NotificationCenter.default.addObserver(
            forName: .NEVPNStatusDidChange, object: nil, queue: .main
        ) { [weak self] note in
            guard let conn = note.object as? NEVPNConnection else { return }
            Task { @MainActor in self?.updateStatus(conn.status) }
        }
        Task { await load() }
    }

    private func updateStatus(_ newStatus: NEVPNStatus) {
        let oldStatus = status
        let changed = newStatus != status
        if newStatus == .connected, status != .connected {
            connectedSince = Date()
        } else if newStatus == .disconnected || newStatus == .invalid {
            connectedSince = nil
        }
        status = newStatus
        if changed {
            OrbitLog.feedback(.connection,
                              "连接状态：\(statusText)")
            // 连接中途掉回未连接且不是用户主动断开：
            // 明确报失败，首页横幅 + 日志都有原因，
            // 不让用户只看到电源钮自己灭了。
            if (oldStatus == .connecting
                || oldStatus == .reasserting),
               newStatus == .disconnected
                || newStatus == .invalid,
               !userRequestedStop {
                lastError = "连接失败：隧道未能建立，"
                    + "请点「查看日志」导出日志反馈。"
                OrbitLog.error(.connection,
                    "连接失败：隧道未能建立"
                    + "（状态 \(oldStatus.rawValue)"
                    + " → \(newStatus.rawValue)）")
            }
            if newStatus == .connected
                || newStatus == .disconnected {
                userRequestedStop = false
            }
        }
        syncLiveActivity()
        if changed {
            WidgetCenter.shared.reloadAllTimelines()
        }
    }

    var isOn: Bool { status == .connected || status == .connecting || status == .reasserting }
    var statusText: String {
        switch status {
        case .invalid: return "未安装"
        case .disconnected: return "未连接"
        case .connecting: return "连接中…"
        case .connected: return "已连接"
        case .reasserting: return "重连中…"
        case .disconnecting: return "断开中…"
        @unknown default: return "未知"
        }
    }

    /// 加载已保存的 VPN 配置（没有则新建待保存的）。
    func load() async {
        do {
            let managers = try await NETunnelProviderManager.loadAllFromPreferences()
            if let existing = managers.first(where: {
                ($0.protocolConfiguration as? NETunnelProviderProtocol)?.providerBundleIdentifier == Self.tunnelBundleID
            }) {
                manager = existing
                onDemandEnabled = existing.isOnDemandEnabled
                SharedConfig.saveOnDemandEnabled(onDemandEnabled)
                updateStatus(existing.connection.status)
            }
        } catch {
            lastError = "加载 VPN 配置失败：\(error.localizedDescription)"
            OrbitLog.error(.connection, lastError ?? "")
        }
    }

    /// 安装（保存）VPN 配置到系统，首次会弹系统授权框。
    func installIfNeeded() async throws {
        if manager == nil {
            let m = NETunnelProviderManager()
            let proto = NETunnelProviderProtocol()
            proto.providerBundleIdentifier = Self.tunnelBundleID
            proto.serverAddress = "Orbit"   // 展示用，非真实服务器
            m.protocolConfiguration = proto
            m.localizedDescription = "Orbit"
            m.isEnabled = true
            manager = m
        }
        // 生效配置只解析一次：effectiveProfileText 含读共享
        // 存储 + 模块合并，SurgeParser 全量解析大配置不便宜，
        // 且本类在主线程，旧实现下面两个 apply 各解析一遍。
        let general = SurgeParser.parse(
            SharedConfig.effectiveProfileText()).profile.general
        applyOnDemandRules(to: manager, general: general)
        applyGeneralNetworkOptions(to: manager, general: general)
        try await manager?.saveToPreferences()
        try await manager?.loadFromPreferences()
    }

    /// 把当前期望的 On Demand 状态写入 manager（不保存）。
    private func applyOnDemandRules(to manager: NETunnelProviderManager?,
                                    general: [String: String]) {
        guard let manager else { return }
        manager.isOnDemandEnabled = onDemandEnabled
        if onDemandEnabled {
            // 规则计划见 Core/OnDemandPlan（顺序：SSID
            // 连接 → 域名连接 → 其它 Wi-Fi 断开；键名
            // 大小写不敏感、无效域名过滤并记日志）。
            // 注意：开启后系统可能立即拉起隧道，手动
            // 断开后也可能被规则重新拉起，关开关停用。
            let plan = OnDemandPlan.plan(general: general)
            if !plan.invalidDomains.isEmpty {
                OrbitLog.warn(.system,
                    "On Demand 域名细则无效已忽略："
                    + plan.invalidDomains
                        .joined(separator: ", "))
            }
            manager.onDemandRules = plan.rules.map { rule in
                switch rule {
                case .connectAnyInterface:
                    let connect = NEOnDemandRuleConnect()
                    connect.interfaceTypeMatch = .any
                    return connect
                case .connectWiFiSSIDs(let ssids):
                    let connect = NEOnDemandRuleConnect()
                    connect.interfaceTypeMatch = .wiFi
                    connect.ssidMatch = ssids
                    return connect
                case .connectDNSSearchDomains(let domains):
                    let connect = NEOnDemandRuleConnect()
                    connect.interfaceTypeMatch = .any
                    connect.dnsSearchDomainMatch = domains
                    return connect
                case .disconnectWiFi:
                    let disconnect = NEOnDemandRuleDisconnect()
                    disconnect.interfaceTypeMatch = .wiFi
                    return disconnect
                }
            }
        } else {
            manager.onDemandRules = []
        }
    }

    /// [General] include-all-networks 等（iOS 14+ NETunnel-
    /// ProviderProtocol 属性；后四者须配合 include-all-networks）。
    private func applyGeneralNetworkOptions(
        to manager: NETunnelProviderManager?,
        general: [String: String]) {
        guard let manager,
              let proto = manager.protocolConfiguration
                as? NETunnelProviderProtocol else { return }
        func flag(_ key: String) -> Bool {
            (general[key] ?? "").trimmingCharacters(
                in: .whitespaces).lowercased() == "true"
        }
        if #available(iOS 14.0, *) {
            proto.includeAllNetworks = flag("include-all-networks")
            if proto.includeAllNetworks {
                proto.excludeLocalNetworks =
                    !flag("include-local-networks")
                if #available(iOS 16.4, *) {
                    proto.excludeAPNs = !flag("include-apns")
                    proto.excludeCellularServices =
                        !flag("include-cellular-services")
                }
                if #available(iOS 17.4, *) {
                    proto.excludeDeviceCommunication =
                        !flag("include-device-communication")
                }
            }
        }
        // auto-suspend：系统休眠时断开（disconnectOnSleep）。
        proto.disconnectOnSleep = flag("auto-suspend")
        manager.protocolConfiguration = proto
    }

    /// 设置按需连接开关：安装/更新系统 VPN 配置并保存。
    func setOnDemandEnabled(_ enabled: Bool) async {
        onDemandEnabled = enabled
        SharedConfig.saveOnDemandEnabled(enabled)
        do {
            try await installIfNeeded()
            lastError = nil
            logOnDemand(enabled)
        } catch {
            lastError = "按需连接设置失败：\(error.localizedDescription)"
            OrbitLog.error(.connection, lastError ?? "")
        }
    }

    private func logOnDemand(_ enabled: Bool) {
        OrbitLog.info(.system, "On Demand \(enabled ? "已启用" : "已停用")")
    }

    func toggle() async {
        // 点连接/断开恒记日志：反馈时能确认用户
        // 确实点过、当时状态是什么。
        OrbitLog.feedback(.connection,
            isOn ? "用户点按断开连接（状态：\(statusText)）"
                 : "用户点按开启连接（状态：\(statusText)）")
        do {
            if isOn {
                userRequestedStop = true
                manager?.connection.stopVPNTunnel()
                OrbitLog.feedback(.connection,
                                  "已请求系统断开隧道")
            } else {
                userRequestedStop = false
                try await installIfNeeded()
                try manager?.connection.startVPNTunnel()
                OrbitLog.feedback(.connection,
                    "已请求系统启动隧道，等待连接…")
            }
            lastError = nil
        } catch {
            // 常见原因：无 NetworkExtension entitlement / 未付费开发者账号 / 用户拒绝授权。
            lastError = "启停失败：\(error.localizedDescription)"
            OrbitLog.error(.connection, lastError ?? "")
        }
    }
}

// MARK: - Live Activity 接线（iOS 16.1+）
//
// 状态变化时启动/更新/结束活动；连接期间每 30 秒采样
// 累计流量差分刷新速率。App 被挂起后定时器停转，活动
// 按 staleDate 过期变灰，不假装实时（无 APNs 推送）。
// 活动实例不缓存 id：每次从系统 activities 列表取，
// App 重启后也能接管/清理遗留活动。

extension VPNManager {
    private func syncLiveActivity() {
        guard #available(iOS 16.1, *) else { return }
        if isOn {
            startLiveActivityTimerIfNeeded()
            Task { await upsertLiveActivity() }
        } else {
            liveActivityTimer?.invalidate()
            liveActivityTimer = nil
            lastTrafficSample = nil
            Task { await endLiveActivities() }
        }
    }

    private func startLiveActivityTimerIfNeeded() {
        guard liveActivityTimer == nil else { return }
        let timer = Timer(timeInterval: 30, repeats: true) {
            [weak self] _ in
            Task { @MainActor in
                guard let self, self.isOn else { return }
                if #available(iOS 16.1, *) {
                    await self.upsertLiveActivity()
                }
            }
        }
        RunLoop.main.add(timer, forMode: .common)
        liveActivityTimer = timer
    }

    @available(iOS 16.1, *)
    private func liveActivityState()
        -> OrbitActivityAttributes.ContentState {
        let totals = TrafficStore.totals()
        let now = Date()
        var uploadRate: Double = 0
        var downloadRate: Double = 0
        if let last = lastTrafficSample {
            let elapsed = now.timeIntervalSince(last.date)
            if elapsed > 0.5 {
                uploadRate = Double(max(0, totals.upload - last.upload))
                    / elapsed
                downloadRate = Double(
                    max(0, totals.download - last.download)) / elapsed
            }
        }
        lastTrafficSample = (totals.upload, totals.download, now)
        let profile = OrbitIntentSupport.currentProfile()
        let node = OrbitIntentSupport.currentNodeName(
            profile: profile,
            selections: SharedConfig.loadSelections(),
            latencies: LatencyTester.loadLatencies())
        return OrbitActivityAttributes.ContentState(
            connected: status == .connected,
            statusText: statusText,
            modeTitle: OrbitIntentSupport.modeTitle(
                SharedConfig.outboundMode()),
            nodeName: node,
            uploadRate: uploadRate,
            downloadRate: downloadRate,
            updatedAt: now)
    }

    @available(iOS 16.1, *)
    private func upsertLiveActivity() async {
        guard ActivityAuthorizationInfo().areActivitiesEnabled
        else { return }
        let state = liveActivityState()
        if let activity = Activity<OrbitActivityAttributes>
            .activities.first {
            await update(activity, with: state)
            return
        }
        let attributes = OrbitActivityAttributes(
            startedAt: connectedSince ?? Date())
        do {
            if #available(iOS 16.2, *) {
                _ = try Activity.request(
                    attributes: attributes,
                    content: ActivityContent(
                        state: state,
                        staleDate: Date().addingTimeInterval(120)),
                    pushType: nil)
            } else {
                _ = try Activity.request(
                    attributes: attributes,
                    contentState: state,
                    pushType: nil)
            }
        } catch {
            OrbitLog.warn(.system,
                          "Live Activity 启动失败：\(error.localizedDescription)")
        }
    }

    @available(iOS 16.1, *)
    private func update(
        _ activity: Activity<OrbitActivityAttributes>,
        with state: OrbitActivityAttributes.ContentState
    ) async {
        if #available(iOS 16.2, *) {
            await activity.update(ActivityContent(
                state: state,
                staleDate: Date().addingTimeInterval(120)))
        } else {
            await activity.update(using: state)
        }
    }

    @available(iOS 16.1, *)
    private func endLiveActivities() async {
        for activity in Activity<OrbitActivityAttributes>.activities {
            if #available(iOS 16.2, *) {
                await activity.end(nil, dismissalPolicy: .immediate)
            } else {
                await activity.end(
                    using: activity.contentState,
                    dismissalPolicy: .immediate)
            }
        }
    }
}
