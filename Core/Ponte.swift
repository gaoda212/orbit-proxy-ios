import Foundation

// MARK: - Ponte（经 Tailscale 实现）
//
// Surge Ponte 语义（手册 features/ponte）：把多台设备组
// 成设备间网络，一台设备可经另一台访问其局域网：
//   - 规则策略 `DEVICE:<name>`：匹配流量经名为 <name>
//     的设备转发（该设备作网关，含其局域网子网）；
//   - 主机名 `<name>.sgponte`：直接寻址该设备本身；
//   - [Ponte] 段只承载引用代理策略的参数
//     client-proxy-name / server-proxy-name，设备记录与
//     密钥在 Surge 由 iCloud 向导管理，不进 profile。
//
// Orbit 无 iCloud Ponte 服务，改用已实现的 Tailscale
// 客户端作承载网络（用户定版）：对端设备加入同一
// tailnet（官方 Tailscale / Headscale 均可），并在对端
// 通告子网路由（subnet router）或开启 exit node；
// 本机侧：
//   - DEVICE:<name> 解析为派生 Tailscale 节点，带
//     ponte-device=<peer 选择器> 与 accept-routes=true，
//     Rust 引擎按连接把出站包强制发往该 peer（不依赖
//     全局 exit-node 选择，见 rust tailscale.rs 的
//     forced peer 路由），局域网子网与互联网出口都经它；
//   - <name>.sgponte 隐式路由到 DEVICE:<name>，拨号
//     目标改写为短名 <name> 交 MagicDNS 解析 peer 地址。
//
// [Ponte] 段（Surge 键 + Orbit 扩展键）：
//   [Ponte]
//   tailscale = <tailscale 节点名或 [Tailscale 段名]>
//       承载 Ponte 的 Tailscale 实例；省略时要求配置里
//       恰好一个 tailscale 节点（多个则校验报错指明）。
//   enabled = true|false   缺省 true（写了 [Ponte] 或
//       规则用了 DEVICE: 即启用；false 时 DEVICE: 明确
//       REJECT 不静默直连）。
//   device-<别名> = <peer 选择器>
//       DEVICE:<别名> / <别名>.sgponte 映射到 tailnet
//       peer（短名/全名/IP/StableID，Rust 侧唯一匹配）；
//       未映射时别名本身即选择器。
//   client-proxy-name = <策略>   Surge 中继代理；
//       Tailscale 承载下中继由 DERP/直连承担，该键仅
//       校验引用存在并警告不生效，不冒充已用中继。
//   server-proxy-name = <策略>[, <策略>...]
//       Surge 服务端 NAT 穿透代理；同上，仅校验+警告。
//
// 身份隔离：派生节点保留原节点名与 section-name，
// Tailscale 身份作用域不变；Rust 引擎缓存键剔除
// ponte-device，同身份只起一个引擎（控制面不双开）。

public enum Ponte {
    /// [Ponte] 段解析结果（键已小写，见 SurgeParser）。
    public struct Config: Equatable, Sendable {
        public var enabled: Bool = true
        /// tailscale = 指定的节点名/[Tailscale 段名]。
        public var tailscaleName: String?
        public var clientProxyName: String?
        public var serverProxyNames: [String] = []
        /// device-<别名小写> -> peer 选择器（原样保留大小写）。
        public var deviceAliases: [String: String] = [:]
        /// 段里出现的未知键（校验警告用，不静默吞）。
        public var unknownKeys: [String] = []
        /// 配置里是否存在 [Ponte] 段。
        public var sectionPresent: Bool = false
    }

    public static func config(profile: Profile) -> Config {
        var config = Config()
        guard let section = profile.serverSections["ponte"] else {
            return config
        }
        config.sectionPresent = true
        for (key, rawValue) in section {
            let value = rawValue
                .trimmingCharacters(in: .whitespaces)
            switch key {
            case "enabled":
                config.enabled =
                    ProxyNode.isTruthyOption(value)
            case "tailscale":
                config.tailscaleName =
                    value.isEmpty ? nil : value
            case "client-proxy-name":
                config.clientProxyName =
                    value.isEmpty ? nil : value
            case "server-proxy-name":
                config.serverProxyNames = value
                    .split(separator: ",")
                    .map {
                        $0.trimmingCharacters(in: .whitespaces)
                    }
                    .filter { !$0.isEmpty }
            default:
                if key.hasPrefix("device-"),
                   key.count > "device-".count {
                    let alias = String(
                        key.dropFirst("device-".count))
                    if !value.isEmpty {
                        config.deviceAliases[alias] = value
                    }
                } else {
                    config.unknownKeys.append(key)
                }
            }
        }
        config.unknownKeys.sort()
        return config
    }

    /// 策略名是否为 DEVICE:<name>（前缀大小写不敏感，
    /// 设备名原样保留；空名不算）。
    public static func deviceName(policy: String) -> String? {
        guard policy.count > "DEVICE:".count,
              policy.prefix("DEVICE:".count)
                .uppercased() == "DEVICE:" else {
            return nil
        }
        let name = String(policy.dropFirst("DEVICE:".count))
            .trimmingCharacters(in: .whitespaces)
        return name.isEmpty ? nil : name
    }

    public static func isDevicePolicy(_ policy: String) -> Bool {
        deviceName(policy: policy) != nil
    }

    /// `<name>.sgponte` 主机名 -> 设备名（单标签 + 后缀，
    /// 尾点容忍）；其余返回 nil。
    public static func sgponteDevice(host: String) -> String? {
        var h = host.trimmingCharacters(in: .whitespaces)
            .lowercased()
        while h.hasSuffix(".") { h.removeLast() }
        guard h.hasSuffix(".sgponte") else { return nil }
        let label = String(h.dropLast(".sgponte".count))
        guard !label.isEmpty, !label.contains("."),
              !label.contains(":") else { return nil }
        return label
    }

    /// 承载 Ponte 的 Tailscale 节点：[Ponte] tailscale=
    /// 指定（节点名，或 [Tailscale <段名>] 的段名——段
    /// 合并后节点 options 带 section-name）；未指定时
    /// 恰好一个 tailscale 节点才自动选用，多义返回 nil
    /// 并由校验报告指明须指定。
    public static func carrierNode(profile: Profile,
                                   config: Config)
        -> ProxyNode? {
        let tailscaleNodes = profile.proxies
            .filter { $0.kind == .tailscale }
        if let name = config.tailscaleName {
            if let node = tailscaleNodes.first(where: {
                $0.name == name
            }) {
                return node
            }
            return tailscaleNodes.first(where: {
                $0.option("section-name") == name
            })
        }
        return tailscaleNodes.count == 1
            ? tailscaleNodes[0] : nil
    }

    /// DEVICE:<name> 的 peer 选择器：别名映射优先，
    /// 否则设备名本身（Rust 按短名/全名/IP/StableID
    /// 唯一匹配，歧义/不存在时连接明确报错）。
    public static func peerSelector(device: String,
                                    config: Config) -> String {
        config.deviceAliases[device.lowercased()] ?? device
    }

    /// DEVICE:<name> 派生节点：原 Tailscale 节点 +
    /// ponte-device 选择器 + accept-routes 强制开
    /// （对端局域网靠子网路由）。保留原节点名与
    /// section-name 保身份作用域；options 增
    /// "ponte-device"（RustProtocols 下发 ponte_device，
    /// 引擎缓存键剔除该字段同身份复用）。
    /// 未启用/无承载节点返回 nil（调用方 REJECT）。
    public static func derivedNode(device: String,
                                   profile: Profile) -> ProxyNode? {
        let config = config(profile: profile)
        guard config.enabled,
              let carrier = carrierNode(profile: profile,
                                        config: config)
        else { return nil }
        var options = carrier.options
        options["ponte-device"] = peerSelector(
            device: device, config: config)
        // 原承载节点名：派生节点改名 DEVICE:<name> 供
        // 日志/评分区分，但 Tailscale 身份作用域必须与
        // 原节点一致（fillTailscaleConfig 以此名查身份，
        // section-name 存在时仍以段名为作用域）。
        options["ponte-carrier"] = carrier.name
        options["ts-accept-routes"] = "true"
        return ProxyNode(
            name: "DEVICE:\(device)", kind: .tailscale,
            host: carrier.host, port: carrier.port,
            username: carrier.username,
            password: carrier.password, options: options)
    }

    /// 配置校验问题（SurgeParser.validate 调用）：
    /// 返回 (是否错误, 消息)。只在用了 Ponte（段存在
    /// 或规则/组引用 DEVICE:）时报告，避免无 Ponte
    /// 配置被噪声打扰。
    public static func validationIssues(profile: Profile)
        -> [(isError: Bool, message: String)] {
        let config = config(profile: profile)
        let devicePolicies: [String] = (
            profile.rules.map(\.policy)
                + profile.groups.flatMap(\.members)
        ).filter { isDevicePolicy($0) }
        guard config.sectionPresent
                || !devicePolicies.isEmpty else {
            return []
        }
        var issues: [(Bool, String)] = []
        for key in config.unknownKeys {
            issues.append((false,
                "[Ponte] 未知参数 \(key) 已保留原文不生效"
                + "（支持 tailscale/enabled/device-<别名>/"
                + "client-proxy-name/server-proxy-name）"))
        }
        if !config.enabled {
            if !devicePolicies.isEmpty {
                issues.append((true,
                    "[Ponte] enabled=false 但规则/策略组仍引用 "
                    + devicePolicies.joined(separator: ", ")
                    + "，这些流量将被 REJECT"))
            }
            return issues
        }
        let tailscaleNodes = profile.proxies
            .filter { $0.kind == .tailscale }
        if let name = config.tailscaleName {
            if carrierNode(profile: profile,
                           config: config) == nil {
                issues.append((true,
                    "[Ponte] tailscale=\(name) 不是已定义的 "
                    + "tailscale 节点或 [Tailscale \(name)] 段"))
            }
        } else if tailscaleNodes.isEmpty {
            issues.append((true,
                "[Ponte] 经 Tailscale 实现，但配置里没有 "
                + "tailscale 节点：请先添加 [Tailscale] 段"
                + "与 tailscale 节点，对端设备加入同一 "
                + "tailnet 并通告子网路由/exit node"))
        } else if tailscaleNodes.count > 1 {
            issues.append((true,
                "[Ponte] 有多个 tailscale 节点（"
                + tailscaleNodes.map(\.name)
                    .joined(separator: ", ")
                + "），请在 [Ponte] 用 tailscale=<节点名> "
                + "指定承载实例"))
        }
        // Surge 中继键：Tailscale 承载下由 DERP/直连承担，
        // 引用须存在（写错名是配置错误），但不冒充生效。
        let known = Set(profile.proxies.map(\.name)
                        + profile.groups.map(\.name))
        if let client = config.clientProxyName {
            if known.contains(client) {
                issues.append((false,
                    "[Ponte] client-proxy-name=\(client) 在 "
                    + "Tailscale 承载下不生效（中继由 "
                    + "DERP/直连承担）"))
            } else {
                issues.append((true,
                    "[Ponte] client-proxy-name=\(client) "
                    + "引用的策略不存在"))
            }
        }
        for server in config.serverProxyNames {
            if known.contains(server) {
                issues.append((false,
                    "[Ponte] server-proxy-name=\(server) 在 "
                    + "Tailscale 承载下不生效（NAT 穿透由 "
                    + "Tailscale disco/DERP 承担）"))
            } else {
                issues.append((true,
                    "[Ponte] server-proxy-name=\(server) "
                    + "引用的策略不存在"))
            }
        }
        return issues
    }
}
