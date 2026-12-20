import Foundation
import Network
import NetworkExtension
#if canImport(CoreTelephony)
import CoreTelephony
#endif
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
    /// 蜂窝运营商名 / 无线电技术（CELLULAR-* 规则、$network）。
    public var cellularCarrier: String?
    public var cellularRadio: String?
    /// 主 IPv4 地址/接口/路由器（$network.v4，尽力取得）。
    public var primaryAddress: String?
    public var primaryInterface: String?
    public var primaryRouter: String?
    public var fetchedAt: Date

    public init(ssid: String? = nil, bssid: String? = nil,
                networkType: String? = nil,
                cellularCarrier: String? = nil,
                cellularRadio: String? = nil,
                primaryAddress: String? = nil,
                primaryInterface: String? = nil,
                primaryRouter: String? = nil,
                fetchedAt: Date = .distantPast) {
        self.ssid = ssid
        self.bssid = bssid
        self.networkType = networkType
        self.cellularCarrier = cellularCarrier
        self.cellularRadio = cellularRadio
        self.primaryAddress = primaryAddress
        self.primaryInterface = primaryInterface
        self.primaryRouter = primaryRouter
        self.fetchedAt = fetchedAt
    }

    public static let unknown = NetworkSnapshot()

    private enum CodingKeys: String, CodingKey {
        case ssid, bssid, networkType, cellularCarrier, cellularRadio
        case primaryAddress, primaryInterface, primaryRouter, fetchedAt
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        ssid = try c.decodeIfPresent(String.self, forKey: .ssid)
        bssid = try c.decodeIfPresent(String.self, forKey: .bssid)
        networkType = try c.decodeIfPresent(
            String.self, forKey: .networkType)
        cellularCarrier = try c.decodeIfPresent(
            String.self, forKey: .cellularCarrier)
        cellularRadio = try c.decodeIfPresent(
            String.self, forKey: .cellularRadio)
        primaryAddress = try c.decodeIfPresent(
            String.self, forKey: .primaryAddress)
        primaryInterface = try c.decodeIfPresent(
            String.self, forKey: .primaryInterface)
        primaryRouter = try c.decodeIfPresent(
            String.self, forKey: .primaryRouter)
        fetchedAt = try c.decodeIfPresent(
            Date.self, forKey: .fetchedAt) ?? .distantPast
    }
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
            // 默认网关（NWPath.gateways）：URL Rewrite 的
            // {{{GATEWAY_ADDRESS}}} 与 $network.v4
            // .primaryRouter 共用。优先 IPv4 网关；
            // VPN 已开时 path 可能含隧道网关，App 侧
            // 快照经 App Group 共享给 Tunnel 兜底，
            // 取不到时保持旧值不清空（refresh 同理）。
            if let gateway = Self.gatewayAddress(from: path) {
                self.lock.lock()
                if self.snapshot.primaryRouter != gateway {
                    self.snapshot.primaryRouter = gateway
                }
                self.lock.unlock()
            }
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
            let cellular = Self.cellularInfo()
            self.snapshot.cellularCarrier = cellular.carrier
            self.snapshot.cellularRadio = cellular.radio
            if let primary = Self.primaryIPv4() {
                self.snapshot.primaryAddress = primary.address
                self.snapshot.primaryInterface = primary.interface
                // primaryRouter 由 NWPath.gateways 填充，
                // 不用恒 nil 的 primary.router 覆盖。
                if let router = primary.router {
                    self.snapshot.primaryRouter = router
                }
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

    /// 运营商/无线电（CoreTelephony；扩展进程可能取不到，
    /// nil 优雅降级）。radio 归一为 2G/3G/4G/5G 风格与
    /// CTRadioAccessTechnology 原名均可匹配（规则侧大小写
    /// 不敏感精确比较，存归一名）。
    public static func cellularInfo()
        -> (carrier: String?, radio: String?) {
        #if canImport(CoreTelephony)
        let info = CTTelephonyNetworkInfo()
        let carrier = info.serviceSubscriberCellularProviders?
            .values.first?.carrierName
        let rawRadio = info.serviceCurrentRadioAccessTechnology?
            .values.first
        let radio: String?
        switch rawRadio {
        case CTRadioAccessTechnologyNR,
             CTRadioAccessTechnologyNRNSA:
            radio = "5G"
        case CTRadioAccessTechnologyLTE:
            radio = "LTE"
        case CTRadioAccessTechnologyWCDMA,
             CTRadioAccessTechnologyHSDPA,
             CTRadioAccessTechnologyHSUPA,
             CTRadioAccessTechnologyCDMAEVDORev0,
             CTRadioAccessTechnologyCDMAEVDORevA,
             CTRadioAccessTechnologyCDMAEVDORevB,
             CTRadioAccessTechnologyeHRPD:
            radio = "3G"
        case CTRadioAccessTechnologyGPRS,
             CTRadioAccessTechnologyEdge,
             CTRadioAccessTechnologyCDMA1x:
            radio = "2G"
        default:
            radio = rawRadio
        }
        return (carrier, radio)
        #else
        return (nil, nil)
        #endif
    }

    /// NWPath 的默认网关地址：gateways 列表优先取
    /// IPv4，其次 IPv6/主机名。无网关（蜂窝直连等）
    /// 返回 nil，调用方保持旧值/占位不展开。
    public static func gatewayAddress(from path: NWPath)
        -> String? {
        var fallback: String?
        for gateway in path.gateways {
            guard case .hostPort(let host, _) = gateway
            else { continue }
            switch host {
            case .ipv4(let address):
                return address.rawValue
                    .map(String.init).joined(separator: ".")
            case .ipv6(let address):
                if fallback == nil { fallback = "\(address)" }
            case .name(let name, _):
                if fallback == nil { fallback = name }
            @unknown default:
                continue
            }
        }
        return fallback
    }

    /// 主 IPv4（getifaddrs 取 en0/pdp_ip0 等非回环地址；
    /// 路由器地址由 NWPath.gateways 另行填充，见
    /// startMonitoring，此处恒 nil 不覆盖）。
    public static func primaryIPv4()
        -> (address: String, interface: String, router: String?)?
    {
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr
        else { return nil }
        defer { freeifaddrs(ifaddr) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        var fallback: (String, String)?
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard let addr = current.pointee.ifa_addr,
                  addr.pointee.sa_family == UInt8(AF_INET)
            else { continue }
            let name = String(cString: current.pointee.ifa_name)
            if name == "lo0" || name.hasPrefix("utun") { continue }
            var host = [CChar](repeating: 0, count: Int(NI_MAXHOST))
            guard getnameinfo(
                addr, socklen_t(addr.pointee.sa_len),
                &host, socklen_t(host.count), nil, 0,
                NI_NUMERICHOST) == 0 else { continue }
            let address = String(cString: host)
            if name == "en0" { return (address, name, nil) }
            if fallback == nil { fallback = (address, name) }
        }
        return fallback.map { ($0.0, $0.1, nil) }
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
        if copy.cellularCarrier == nil {
            copy.cellularCarrier = snapshot.cellularCarrier
        }
        if copy.cellularRadio == nil {
            copy.cellularRadio = snapshot.cellularRadio
        }
        return copy
    }
}
