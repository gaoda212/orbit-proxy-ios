import Foundation
import Network
import NetworkExtension
#if canImport(CoreLocation)
import CoreLocation
#endif

/// 当前网络快照：SSID/BSSID/网络类型，供 subnet/ssid 策略组、
/// [SSID Setting] 与脚本 $network 共用。
///
/// SSID 获取的平台条件（Apple 文档，NEHotspotNetwork
/// .fetchCurrent）：必须同时满足
/// 1. App 具备 Access Wi-Fi Information entitlement
///    （com.apple.developer.networking.wifi-info，需在
///    Apple Developer 后台为 App ID 开启该 capability 并
///    重新签发 provisioning profile；仅往 entitlements
///    文件加键而 profile 不含该 entitlement 会导致安装
///    失败，故本仓库默认不写该键，见设置页说明）；
/// 2. 以下任一：精确位置授权 / 已用 NEHotspotConfiguration
///    配置当前网络 / 有 active VPN 配置 / 有 active
///    NEDNSSettingsManager 配置。Orbit 作为 VPN 客户端，
///    隧道已安装时满足第 3 项，无需定位权限。
/// 任一条件不满足时 fetchCurrent 回调 nil——优雅降级：
/// SSID 条件不命中、$network.wifi.ssid 为 null，其余功能
/// 不受影响，绝不崩溃或阻塞数据路径（同步读取只读缓存，
/// 刷新在后台异步进行）。
public struct NetworkSnapshot: Codable, Equatable, Sendable {
    public var ssid: String?
    public var bssid: String?
    /// WIFI / CELLULAR / WIRED / nil（未知）。
    public var networkType: String?
    public var fetchedAt: Date

    public init(ssid: String? = nil, bssid: String? = nil,
                networkType: String? = nil,
                fetchedAt: Date = .distantPast) {
        self.ssid = ssid
        self.bssid = bssid
        self.networkType = networkType
        self.fetchedAt = fetchedAt
    }

    public static let unknown = NetworkSnapshot()
}

/// SSID/网络类型提供者：后台刷新 + 同步读缓存。
/// App 与 Tunnel 各自一份（进程内单例）；App 取得后经
/// App Group 共享给 Tunnel（Tunnel 扩展内 fetchCurrent
/// 是否可用取决于签名，共享缓存是可靠路径，见
/// SharedConfig.saveNetworkSnapshot）。
public final class NetworkInfoProvider: @unchecked Sendable {
    public static let shared = NetworkInfoProvider()

    private let lock = NSLock()
    private var snapshot = NetworkSnapshot.unknown
    private var lastRefreshAttempt = Date.distantPast
    private var refreshing = false
    private var pathMonitor: NWPathMonitor?
    private let monitorQueue = DispatchQueue(
        label: "orbit.networkinfo", qos: .utility)
    /// 缓存有效期：超过则同步读取时触发后台刷新（仍返回旧值）。
    public var cacheTTL: TimeInterval = 15
    /// 两次 fetchCurrent 的最小间隔，防高频调用。
    public var minRefreshInterval: TimeInterval = 5

    public init() {}

    /// 同步读当前快照（数据路径热调用）：不阻塞，过期时
    /// 触发一次后台刷新。先合并 App Group 共享快照（App
    /// 进程取得的 SSID 对 Tunnel 可见）。
    public func current() -> NetworkSnapshot {
        lock.lock()
        var current = snapshot
        lock.unlock()
        if let shared = SharedConfig.loadNetworkSnapshot(),
           shared.fetchedAt > current.fetchedAt {
            current = shared
            lock.lock()
            if shared.fetchedAt > snapshot.fetchedAt {
                snapshot = shared
            }
            lock.unlock()
        }
        if Date().timeIntervalSince(current.fetchedAt) > cacheTTL {
            refresh()
        }
        return current
    }

    /// 测试/注入用：直接设置快照。
    public func setSnapshotForTesting(_ newSnapshot: NetworkSnapshot) {
        lock.lock()
        snapshot = newSnapshot
        lock.unlock()
    }

    /// 启动 NWPathMonitor：路径变化（Wi-Fi 切换/蜂窝切换）
    /// 时刷新 SSID 与网络类型。幂等。
    public func startMonitoring() {
        lock.lock()
        guard pathMonitor == nil else { lock.unlock(); return }
        let monitor = NWPathMonitor()
        pathMonitor = monitor
        lock.unlock()
        monitor.pathUpdateHandler = { [weak self] path in
            guard let self else { return }
            let type: String?
            if path.usesInterfaceType(.wifi) {
                type = "WIFI"
            } else if path.usesInterfaceType(.cellular) {
                type = "CELLULAR"
            } else if path.usesInterfaceType(.wiredEthernet) {
                type = "WIRED"
            } else {
                type = nil
            }
            self.lock.lock()
            if self.snapshot.networkType != type {
                self.snapshot.networkType = type
            }
            self.lock.unlock()
            self.refresh(force: true)
        }
        monitor.start(queue: monitorQueue)
        refresh(force: true)
    }

    public func stopMonitoring() {
        lock.lock()
        let monitor = pathMonitor
        pathMonitor = nil
        lock.unlock()
        monitor?.cancel()
    }

    /// 异步刷新 SSID/BSSID（NEHotspotNetwork.fetchCurrent）。
    /// 未授权/无 entitlement/非 Wi-Fi 时回调 nil，快照 SSID
    /// 清空（不保留旧 SSID 误判 subnet 条件），仅记 debug 日志。
    public func refresh(force: Bool = false) {
        lock.lock()
        let now = Date()
        guard !refreshing,
              force || now.timeIntervalSince(lastRefreshAttempt)
                  >= minRefreshInterval else {
            lock.unlock()
            return
        }
        refreshing = true
        lastRefreshAttempt = now
        lock.unlock()
        NEHotspotNetwork.fetchCurrent { [weak self] network in
            guard let self else { return }
            self.lock.lock()
            self.refreshing = false
            self.snapshot.ssid = network?.ssid
            self.snapshot.bssid = network?.bssid
            if network != nil, self.snapshot.networkType == nil {
                self.snapshot.networkType = "WIFI"
            }
            self.snapshot.fetchedAt = Date()
            let updated = self.snapshot
            self.lock.unlock()
            SharedConfig.saveNetworkSnapshot(updated)
            if network == nil {
                OrbitLog.debug(
                    .system,
                    "SSID 未取得（无 wifi-info entitlement/未满足"
                    + "位置或 VPN 条件/非 Wi-Fi），SSID 条件不命中")
            }
        }
    }

    /// 精确位置授权状态说明（设置页展示用，不主动请求权限：
    /// VPN 已安装时不需要定位；仅当用户希望在 VPN 未安装
    /// 时也能取 SSID 才需要，且仍需 wifi-info entitlement）。
    public static var locationAuthorizationDescription: String {
        #if canImport(CoreLocation)
        let manager = CLLocationManager()
        switch manager.authorizationStatus {
        case .authorizedAlways, .authorizedWhenInUse:
            return manager.accuracyAuthorization == .fullAccuracy
                ? "已授权精确位置"
                : "已授权但为模糊位置（取 SSID 需精确位置）"
        case .denied, .restricted:
            return "位置权限已拒绝/受限"
        case .notDetermined:
            return "未请求位置权限（VPN 已安装时不需要）"
        @unknown default:
            return "位置权限状态未知"
        }
        #else
        return "本平台无 CoreLocation"
        #endif
    }
}

extension RuleMatchContext {
    /// 用当前网络快照填充 ssid/networkType（已有值不覆盖）。
    public func withCurrentNetwork(
        _ snapshot: NetworkSnapshot = NetworkInfoProvider.shared.current()
    ) -> RuleMatchContext {
        var copy = self
        if copy.ssid == nil { copy.ssid = snapshot.ssid }
        if copy.bssid == nil { copy.bssid = snapshot.bssid }
        if copy.networkType == nil {
            copy.networkType = snapshot.networkType
        }
        return copy
    }
}
