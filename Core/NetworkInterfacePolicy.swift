import Foundation

/// Wi-Fi 与蜂窝并用（Surge wifi-assist / all-hybrid /
/// [SSID Setting] cellular-fallback / 每策略 hybrid）与
/// 出口接口偏好（interface + allow-other-interface，
/// 内置 CELLULAR / CELLULAR-ONLY）的纯逻辑裁决层。
///
/// 语义（手册口径，执行层见 Upstream.tcpConnect 与
/// DNSService 上游查询）：
/// - wifi-assist：Wi-Fi 不佳时才用蜂窝（Multipath TCP
///   handover，系统在 Wi-Fi 劣化/断开时切换）；
/// - all-hybrid / hybrid=on：始终 Wi-Fi 与蜂窝并用
///   （Multipath TCP interactive，双路同时建连取快者）；
/// - 按 SSID 单独设置：[SSID Setting] 命中行写
///   cellular-fallback=wifi-assist|hybrid|off，覆盖
///   [General] 全局开关（off 表示该网络不用蜂窝）；
/// - 按节点单独设置：节点 hybrid=on|wifi-assist|off|auto，
///   on/off/wifi-assist 覆盖全局与 SSID 设置，auto/未写
///   跟随全局；内置 HYBRID=on、NO-HYBRID=off 即此机制；
/// - 仅作用于新建 TCP 连接与 DNS 上游查询：已建立连接
///   的参数在建连时已固定、不受设置变化影响；本地流量
///   （回环/局域网/link-local/.local）不启用并用，
///   避免蜂窝路径劫持局域网访问；UDP 数据报不并用。
///
/// CELLULAR 与 CELLULAR-ONLY：
/// - CELLULAR：优先蜂窝，蜂窝不可用/建连失败时回退
///   Wi-Fi（interface=cellular + allow-other-interface
///   =true 的「偏好」语义）；
/// - CELLULAR-ONLY：只走蜂窝，无蜂窝即失败
///   （allow-other-interface=false 的「必需」语义）。
public enum NetworkInterfacePolicy {

    /// 并用模式。rawValue 供日志/诊断展示。
    public enum HybridMode: String, Equatable, Sendable {
        /// 不并用：只走当前默认接口（通常 Wi-Fi）。
        case off
        /// Wi-Fi 不佳时用蜂窝（handover）。
        case wifiAssist = "wifi-assist"
        /// 始终并用（interactive）。
        case always = "hybrid"
    }

    /// 出口接口裁决。
    public enum InterfacePreference: Equatable, Sendable {
        /// 不指定接口，系统默认路由。
        case any
        /// 必须走该接口（cellular/wifi/wired），
        /// 不可用即建连失败。
        case required(String)
        /// 优先该接口，失败/超时回退默认路由
        /// （CELLULAR 优先蜂窝、必要时 Wi-Fi）。
        case preferred(String)
    }

    private static func normalized(_ raw: String?) -> String {
        (raw ?? "").trimmingCharacters(in: .whitespaces)
            .lowercased()
    }

    private static func isTruthy(_ raw: String?) -> Bool {
        ProxyNode.isTruthyOption(normalized(raw))
    }

    /// 节点 hybrid 参数值是否合法（空/auto/on/off/
    /// true/false/wifi-assist/hybrid/always）。
    public static func isValidHybridValue(_ raw: String) -> Bool {
        ["", "auto", "on", "off", "true", "false",
         "wifi-assist", "hybrid", "always", "yes", "no",
         "1", "0"].contains(normalized(raw))
    }

    /// [SSID Setting]/[General] cellular-fallback 值
    /// 是否合法（wifi-assist/hybrid/off 及布尔别名）。
    public static func isValidCellularFallbackValue(
        _ raw: String) -> Bool {
        isValidHybridValue(raw)
    }

    /// interface 参数值是否合法：cellular/wifi/wired
    /// 及接口名（en0/pdp_ip0/en1）与任意接口名
    /// （按名绑定无公开 API，执行层告警近似，
    /// 故此处不拒绝未知接口名，只拒绝空/含空白）。
    public static func isValidInterfaceValue(_ raw: String) -> Bool {
        let value = normalized(raw)
        return !value.isEmpty
            && !value.contains(where: { $0.isWhitespace })
    }

    /// 裁决并用模式。
    /// - nodeOptions: 节点 options（hybrid 键）；DNS
    ///   路径传空字典（只看全局/SSID）。
    /// - effectiveGeneral: [General] 叠加当前网络命中
    ///   的 [SSID Setting] 参数后的生效值（见
    ///   Profile.effectiveGeneral）。SSID 行的
    ///   cellular-fallback 覆盖全局 wifi-assist/
    ///   all-hybrid：effectiveGeneral 已把 SSID 值
    ///   写入 cellular-fallback 键，故此处
    ///   cellular-fallback 优先于 all-hybrid/wifi-assist。
    public static func hybridMode(
        nodeOptions: [String: String],
        effectiveGeneral: [String: String]) -> HybridMode {
        switch normalized(nodeOptions["hybrid"]) {
        case "on", "true", "yes", "1", "hybrid", "always":
            return .always
        case "wifi-assist":
            return .wifiAssist
        case "off", "false", "no", "0":
            return .off
        default:
            break   // auto/未写/非法（校验层报错）：跟随全局
        }
        switch normalized(effectiveGeneral["cellular-fallback"]) {
        case "wifi-assist":
            return .wifiAssist
        case "hybrid", "always", "on", "true", "yes", "1":
            return .always
        case "off", "false", "no", "0":
            return .off
        default:
            break
        }
        if isTruthy(effectiveGeneral["all-hybrid"]) {
            return .always
        }
        if isTruthy(effectiveGeneral["wifi-assist"]) {
            return .wifiAssist
        }
        return .off
    }

    /// 配置是否含并用相关键（执行层免每连接解析的
    /// 快速判定；[SSID Setting] 非空即相关）。
    public static func hybridRelevant(profile: Profile) -> Bool {
        if !profile.ssidSettings.isEmpty { return true }
        let keys: Set<String> = [
            "cellular-fallback", "wifi-assist", "all-hybrid",
        ]
        return profile.general.keys.contains {
            keys.contains($0.lowercased())
        }
    }

    /// 接口名归一：pdp_ip0->cellular、en0->wifi、
    /// en1->wired；其余原样小写（按名绑定近似）。
    public static func normalizedInterface(
        _ raw: String?) -> String? {
        let value = normalized(raw)
        guard !value.isEmpty else { return nil }
        switch value {
        case "pdp_ip0": return "cellular"
        case "en0": return "wifi"
        case "en1": return "wired"
        case "wi-fi": return "wifi"
        default: return value
        }
    }

    /// 裁决出口接口：interface + allow-other-interface。
    /// allow-other-interface=true 为偏好语义（优先该
    /// 接口、必要时其它接口），false/未写为必需语义。
    /// 内置 CELLULAR 带 allow-other-interface=true，
    /// CELLULAR-ONLY 带 false，见 Models。
    public static func interfacePreference(
        nodeOptions: [String: String]) -> InterfacePreference {
        guard let interface = normalizedInterface(
            nodeOptions["interface"]) else { return .any }
        if isTruthy(nodeOptions["allow-other-interface"]) {
            return .preferred(interface)
        }
        return .required(interface)
    }

    /// 目标是否为本地流量：回环/私有/link-local/
    /// CGNAT 共享地址段/ULA、localhost 与 .local
    /// 域名。并用设置与接口偏好对本地目标不生效
    /// （本地流量不受影响）；CELLULAR-ONLY 的必需
    /// 接口不在此豁免（显式策略决定）。
    public static func isLocalTarget(_ host: String) -> Bool {
        let value = host.trimmingCharacters(in: .whitespaces)
            .lowercased()
            .trimmingCharacters(in: CharacterSet(
                charactersIn: "[]"))
        if value == "localhost" || value.hasSuffix(".local") {
            return true
        }
        if let v4 = RuleEngine.ipv4(value) {
            let a = UInt8(v4 >> 24)
            let b = UInt8((v4 >> 16) & 0xFF)
            switch a {
            case 0, 10, 127:
                return true
            case 169:
                return b == 254
            case 172:
                return (16...31).contains(b)
            case 192:
                return b == 168
            case 100:
                return (64...127).contains(b)
            default:
                return false
            }
        }
        if value.contains(":") {
            // IPv6：::1 回环、fe80::/10 link-local、
            // fc00::/7 ULA、:: 未指定。
            if value == "::1" || value == "::" { return true }
            let head = value.split(separator: ":").first
                .map(String.init) ?? ""
            if let first = UInt16(head, radix: 16) {
                if (0xFE80...0xFEBF).contains(first) {
                    return true
                }
                if (0xFC00...0xFDFF).contains(first) {
                    return true
                }
            }
            return false
        }
        return false
    }

    /// 本地接口地址（getifaddrs）：cellular 取
    /// pdp_ip*、wifi 取 en0、wired 取 en1 的 IPv4
    /// 地址，供 Rust 路径以源地址绑定近似接口选择
    /// （Rust 无 NWConnection requiredInterfaceType）。
    /// 取不到返回 nil（调用方按 fallback 语义处理）。
    public static func localInterfaceAddress(
        _ interface: String) -> String? {
        let prefixes: [String]
        switch normalizedInterface(interface) {
        case "cellular": prefixes = ["pdp_ip"]
        case "wifi": prefixes = ["en0"]
        case "wired": prefixes = ["en1"]
        case let name?: prefixes = [name]
        case nil: return nil
        }
        var ifaddr: UnsafeMutablePointer<ifaddrs>?
        guard getifaddrs(&ifaddr) == 0, let first = ifaddr
        else { return nil }
        defer { freeifaddrs(ifaddr) }
        var cursor: UnsafeMutablePointer<ifaddrs>? = first
        while let current = cursor {
            defer { cursor = current.pointee.ifa_next }
            guard let addr = current.pointee.ifa_addr,
                  addr.pointee.sa_family == UInt8(AF_INET)
            else { continue }
            let name = String(cString: current.pointee.ifa_name)
            guard prefixes.contains(where: {
                name == $0 || name.hasPrefix($0)
            }) else { continue }
            var host = [CChar](repeating: 0,
                                count: Int(NI_MAXHOST))
            guard getnameinfo(
                addr, socklen_t(addr.pointee.sa_len),
                &host, socklen_t(host.count), nil, 0,
                NI_NUMERICHOST) == 0 else { continue }
            let address = String(cString: host)
            if address != "0.0.0.0" { return address }
        }
        return nil
    }
}
