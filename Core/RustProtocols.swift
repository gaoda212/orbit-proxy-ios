import Foundation

// MARK: - Rust 协议库桥接（Vision/Hysteria2/TUIC/Snell/WireGuard/Tailscale/TrustTunnel）
//
// 架构（docs/architecture.md）：新协议实现在 Rust workspace
// （rust/protocol），与 tun2socks 组装成唯一静态库
// liborbit_rust.a，只链接进 Tunnel Extension。开关
// RUST_PROTOCOLS_ENABLED 默认 1（project.yml）：默认构建即
// 编入 Rust 协议库；显式设 0 的构建相关节点连接时明确报错
// 并说明启用方式，不静默降级。App 进程不链接 Rust 库，故 App 内
// 经代理 HTTP 测速对 hy2/tuic 节点会明确失败（Tunnel 内测速
// 与转发正常）。
//
// FFI 模型与 tun2socks 一致：conn_id 注册 + 单一事件回调
// （Connected/Data/UdpData/Closed/Error/Writable 背压），
// 回调在 Rust runtime 线程触发，只拷贝数据/登记状态。

enum RustProtocols {
    /// 当前进程是否链接了 Rust FFI（Tunnel 内为 true；
    /// 主 App 只做配置校验、不链接静态库，为 false）。
    #if RUST_PROTOCOLS_ENABLED
    static let isCompiledIn = true
    #else
    static let isCompiledIn = false
    #endif

    /// 本构建的 Tunnel 是否编入 Rust 协议库（配置校验用）。
    /// 主 App 经 ORBIT_RUST_PROTOCOLS_BUNDLED 标记得知同一
    /// 构建的 Tunnel 能力，避免校验报告误报「未编入」——
    /// 校验在 App 进程跑、FFI 只在 Tunnel，这是两个问题。
    #if RUST_PROTOCOLS_ENABLED || ORBIT_RUST_PROTOCOLS_BUNDLED
    static let isBundled = true
    #else
    static let isBundled = false
    #endif

    static var notCompiledError: Upstream.UpstreamError {
        .badNode("Rust 协议库未编译进本构建（Vision/Hysteria2/TUIC/"
            + "Snell/WireGuard/Tailscale/TrustTunnel/shadow-tls 需以 "
            + "RUST_PROTOCOLS_ENABLED=1 构建，"
            + "见 README「Rust 核心」）")
    }

    // MARK: shadow-tls（Surge shadow-tls-* 传输包装）

    /// 节点是否带 shadow-tls 参数（任一非空即视为启用意图，
    /// 密码缺失等不一致由 validateShadowTLS 明确报错）。
    static func hasShadowTLS(node: ProxyNode) -> Bool {
        ["shadow-tls-password", "shadow-tls-sni",
         "shadow-tls-version"].contains {
            !(node.option($0) ?? "").isEmpty
        }
    }

    /// shadow-tls 参数校验（与 Rust config.rs 同规则）：
    /// 密码必填、version 2/3（缺省 2）、v3 须 shadow-tls-sni
    /// 为借用站点域名；QUIC/WireGuard/Tailscale 等不能组合
    /// 的协议明确报错。实现为 Rust 自研 TLS 1.3 客户端
    /// （rust/protocol/src/shadow_tls.rs），系统 TLS 无
    /// session_id 注入 API，Swift 路径不冒充。
    static func validateShadowTLS(node: ProxyNode) throws {
        guard hasShadowTLS(node: node) else { return }
        guard let password = node.option("shadow-tls-password"),
              !password.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) shadow-tls-sni/shadow-tls-version "
                + "需配合 shadow-tls-password")
        }
        let versionRaw = node.option("shadow-tls-version") ?? ""
        let version = versionRaw.isEmpty ? 2 : Int(versionRaw)
        guard let version, [2, 3].contains(version) else {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) shadow-tls-version=\(versionRaw) "
                + "未实现（支持 2/3，缺省 2）")
        }
        switch node.kind {
        case .ss, .trojan, .vmess, .snell, .trusttunnel,
             .anytls, .h2Connect, .naive, .ssh, .ssr,
             .socks5, .http:
            break
        case .vless where isReality(node: node):
            break
        case .vless:
            throw Upstream.UpstreamError.badNode(
                "shadow-tls 节点 \(node.name) 为非 REALITY VLESS，"
                + "未实现（shadow-tls 包装仅支持 TCP 型 Rust "
                + "协议经 Rust）")
        default:
            throw Upstream.UpstreamError.badNode(
                "shadow-tls 不能与 \(node.kind.rawValue) 组合"
                + "（节点 \(node.name)，TCP 包装层；仅支持 TCP 型 "
                + "Rust 协议）")
        }
        if node.kind == .naive,
           (node.option("transport") ?? "").lowercased() == "quic" {
            throw Upstream.UpstreamError.badNode(
                "shadow-tls 不能与 naive quic 组合"
                + "（节点 \(node.name)，QUIC），请用 https 传输")
        }
        if node.kind == .trusttunnel {
            let proto = (node.option("protocol")
                ?? node.option("upstream-protocol") ?? "").lowercased()
            if ["http3", "h3"].contains(proto)
                || node.boolOption("h3") {
                throw Upstream.UpstreamError.badNode(
                    "shadow-tls 不能与 trusttunnel http3 组合"
                    + "（节点 \(node.name)，QUIC），请用 http2")
            }
        }
        let sni = (node.option("shadow-tls-sni") ?? "")
            .trimmingCharacters(in: .whitespaces)
        if version == 3, sni.isEmpty {
            throw Upstream.UpstreamError.badNode(
                "shadow-tls v3 节点 \(node.name) 缺少 "
                + "shadow-tls-sni（Surge 手册必填）")
        }
        if !sni.isEmpty, !isValidShadowSNI(sni) {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) shadow-tls-sni=\(sni) 不是有效"
                + "主机名（应为借用站点域名，非 IP 字面量）")
        }
    }

    private static func isValidShadowSNI(_ sni: String) -> Bool {
        guard sni.count <= 253, !sni.hasPrefix("."),
              !sni.hasSuffix("."),
              !ProxyAddress.isIPLiteral(sni) else { return false }
        return sni.split(separator: ".").allSatisfy { label in
            !label.isEmpty && label.count <= 63
                && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.allSatisfy {
                    $0.isASCII && ($0.isLetter || $0.isNumber || $0 == "-")
                }
        }
    }

    /// shadow-tls 参数写入 Rust NodeConfig 字典。
    /// skip-cert-verify（通用字段）同时作用于 shadow-tls
    /// 握手借用站点证书校验。
    private static func fillShadowTLS(node: ProxyNode,
                                      dict: inout [String: Any]) throws {
        try validateShadowTLS(node: node)
        guard hasShadowTLS(node: node) else { return }
        dict["shadow_tls_password"] =
            node.option("shadow-tls-password") ?? ""
        dict["shadow_tls_sni"] = (node.option("shadow-tls-sni") ?? "")
            .trimmingCharacters(in: .whitespaces)
        if let raw = node.option("shadow-tls-version"),
           !raw.isEmpty, let version = Int(raw) {
            dict["shadow_tls_version"] = version
        }
    }

    private static let shadowTLSOptions: Set<String> = [
        "shadow-tls-password", "shadow-tls-sni", "shadow-tls-version",
    ]

    // MARK: VLESS flow / REALITY 校验

    /// 校验 VLESS flow/security 组合，未知/未实现明确报错。
    /// 返回 flow（空字符串表示无 flow）。
    /// requireFFI=false 供配置校验：只查参数与本构建是否
    /// 编入（isBundled），不要求当前进程链接 FFI。
    static func validateVLESS(node: ProxyNode,
                              requireFFI: Bool = true) throws -> String {
        let flow = (node.option("flow") ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let security = (node.option("security") ?? "").lowercased()
        let transport = (node.option("transport")
            ?? node.option("type") ?? "tcp").lowercased()

        if security == "reality" || node.boolOption("reality") {
            // REALITY 完整握手在 Rust 自研 TLS 1.3 客户端实现
            // （rust/protocol/src/reality_tls.rs），连接走 Rust
            // 协议库；不当普通 TLS 静默降级。
            try validateRealityParams(node: node)
            guard ["tcp", "grpc", "gun", ""].contains(transport) else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS REALITY 传输 type=\(transport) 未实现"
                    + "（节点 \(node.name)，支持 tcp/grpc）")
            }
            if transport == "grpc" || transport == "gun" {
                guard flow.isEmpty else {
                    throw Upstream.UpstreamError.badNode(
                        "VLESS REALITY+gRPC 不支持 flow=\(flow)"
                        + "（节点 \(node.name)）")
                }
                _ = try GRPCConfig.parse(node: node)
            }
            if !flow.isEmpty, flow != "xtls-rprx-vision" {
                throw Upstream.UpstreamError.badNode(
                    "VLESS flow=\(flow) 未实现（节点 \(node.name)，"
                    + "仅支持 xtls-rprx-vision）")
            }
            guard requireFFI ? isCompiledIn : isBundled else { throw notCompiledError }
            return flow
        }
        if !flow.isEmpty {
            guard flow == "xtls-rprx-vision" else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS flow=\(flow) 未实现（节点 \(node.name)，"
                    + "仅支持 xtls-rprx-vision）")
            }
            guard transport == "tcp" || transport.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS flow=xtls-rprx-vision 仅支持 TCP 传输"
                    + "（节点 \(node.name)，当前 type=\(transport)）")
            }
            let tls = ProxyTransport.useTLS(node: node, defaultTLS: false)
            guard tls else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS flow=xtls-rprx-vision 必须配合 TLS"
                    + "（节点 \(node.name)，请设置 security=tls）")
            }
            guard requireFFI ? isCompiledIn : isBundled else { throw notCompiledError }
        }
        return flow
    }

    /// REALITY 参数校验：pbk 须 32 字节 base64url、sid 偶数 hex
    /// ≤16、sni 必填、fp 已知指纹名、spx 路径形态。
    static func validateRealityParams(node: ProxyNode) throws {
        guard let pbk = node.option("pbk"), !pbk.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) 缺少 pbk（服务端公钥）")
        }
        var base64 = pbk.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = base64.count % 4
        if remainder > 0 {
            base64 += String(repeating: "=", count: 4 - remainder)
        }
        guard let keyData = Data(base64Encoded: base64),
              keyData.count == 32 else {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) pbk 应为 32 字节"
                + " X25519 公钥的 base64url")
        }
        if let sid = node.option("sid"), !sid.isEmpty {
            let hexOK = sid.allSatisfy { $0.isHexDigit }
            guard hexOK, sid.count % 2 == 0, sid.count <= 16 else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS REALITY 节点 \(node.name) sid 应为偶数长度"
                    + "且不超过 16 个 hex 字符")
            }
        }
        guard let sni = node.option("sni"), !sni.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) 缺少 sni（借用站点域名）")
        }
        if let fp = node.option("fp"), !fp.isEmpty,
           !["chrome", "firefox", "safari", "ios", "android", "edge",
             "360", "qq", "random", "randomized"].contains(fp.lowercased()) {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) fp=\(fp) 未知指纹")
        }
        if let spx = node.option("spx"), !spx.isEmpty,
           !spx.hasPrefix("/") {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) spx 应为以 / 开头的路径")
        }
    }

    /// 是否为 REALITY 节点（连接分派用）。
    static func isReality(node: ProxyNode) -> Bool {
        (node.option("security") ?? "").lowercased() == "reality"
            || node.boolOption("reality")
    }

    /// VLESS addon protobuf（field 1 = flow）。与 Rust
    /// vision::encode_addon 同格式（Rust 侧有向量测试）。
    static func vlessAddon(flow: String) -> Data {
        guard !flow.isEmpty else { return Data() }
        var out = Data([0x0A, UInt8(flow.utf8.count)])
        out += Data(flow.utf8)
        return out
    }

    /// SS/Trojan/VMess 是否走 Rust 实现：编入 Rust 库且
    /// 节点不依赖 Swift 独有路径（ws 自定义头、
    /// client-cert、header-type 伪装）时走 Rust（已与真实
    /// 服务端互通验证，见 docs/interop-testing.md）；否则
    /// 回退 Swift 实现，不静默丢参数。
    static func shouldUseRust(node: ProxyNode) -> Bool {
        guard isCompiledIn else { return false }
        // shadow-tls 节点必须走 Rust（自研 TLS 1.3 客户端）；
        // 与 Swift 独有参数的组合由 configDict 明确报错，
        // 不回退 Swift 路径静默丢 shadow-tls。
        if hasShadowTLS(node: node) {
            return [.ss, .trojan, .vmess, .anytls, .h2Connect,
                    .naive, .ssh, .ssr].contains(node.kind)
        }
        switch node.kind {
        case .ss:
            // plugin（simple-obfs http/tls、v2ray-plugin ws/wss）
            // 已在 Rust 实现并真实测通，走 Rust。
            return true
        case .anytls, .h2Connect, .naive, .ssh, .ssr:
            // Rust 实现（extra.rs/ssh.rs）已与真实服务端互通
            // 验证（见 docs/interop-testing.md）；Swift 独有
            // 参数（client-cert/ECH/指纹伪装/接口绑定）时
            // 回退 Swift，不静默丢参数。
            for key in ["client-cert", "ech-config",
                        "server-cert-verify-name",
                        "client-fingerprint", "interface"] {
                if let value = node.option(key), !value.isEmpty {
                    return false
                }
            }
            return true
        case .trojan, .vmess:
            for key in ["ws-headers", "client-cert",
                        "header-type", "shadow-tls-password",
                        "ech-config", "server-cert-fingerprint-sha256",
                        "client-fingerprint", "interface"] {
                if let value = node.option(key), !value.isEmpty {
                    return false
                }
            }
            return true
        default:
            return false
        }
    }

    // MARK: Hy2 / TUIC 配置 JSON（传 Rust，严格未知字段校验）

    /// 把节点 options 转成 Rust NodeConfig JSON；未知参数明确报错。
    static func configJSON(node: ProxyNode) throws -> String {
        let dict = try configDict(node: node, depth: 0)
        let data = try JSONSerialization.data(
            withJSONObject: dict, options: [.withoutEscapingSlashes])
        return String(decoding: data, as: UTF8.self)
    }

    /// NodeConfig 字典（underlying-proxy 嵌套递归用）。
    static func configDict(node: ProxyNode, depth: Int) throws
        -> [String: Any] {
        // block-quic 值校验（执行在 UDPRelay，不下发 Rust）：
        // 非法值明确报错，不静默当 auto。
        if let raw = node.option("block-quic"), !raw.isEmpty,
           !BlockQUICDecider.isValidPolicyValue(raw) {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) block-quic=\(raw) 无效"
                + "（应为 auto/on/off/adaptive）")
        }
        // tt:// subscription-only 节点无 host/port，先明确
        // 报拉取未实现，而不是含糊的缺少 host/port。
        if node.kind == .trusttunnel,
           let subscription = node.option("subscription-url"),
           !subscription.isEmpty, node.host == nil {
            throw Upstream.UpstreamError.badNode(
                "trusttunnel 节点 \(node.name) tt:// subscription-url "
                + "拉取未实现，请用静态 hostname/addresses 链接")
        }
        // WireGuard/Tailscale 无 host/port。
        let host = node.host ?? ""
        let port = node.port ?? 0
        if node.kind != .wireguard, node.kind != .tailscale,
           node.host == nil || node.port == nil {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) 缺少 host/port")
        }
        if node.kind != .wireguard, node.kind != .tailscale,
           !(1...65535).contains(port) {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) port 无效：\(port)")
        }
        var dict: [String: Any] = [
            "host": host,
            "port": port,
            "sni": node.option("sni") ?? "",
            // 严格布尔：skip-cert-verify=maybe 不得静默按 false。
            "skip_cert_verify": try Upstream.parseBoolOption(
                node: node, key: "skip-cert-verify") ?? false,
        ]
        if let alpn = node.option("alpn"), !alpn.isEmpty {
            dict["alpn"] = alpn.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        try fillShadowTLS(node: node, dict: &dict)
        // 通用保留参数（不影响协议执行，允许出现）。
        // block-quic 为每策略通用参数（UDP/443 阻断语义在
        // Tunnel UDPRelay + BlockQUICDecider 执行，不下发
        // Rust），所有节点类型均可写，值在 validationIssues
        // 与 configJSON 入口校验。
        let commonAllowed: Set<String> = [
            "sni", "skip-cert-verify", "alpn", "udp-relay", "test-url",
            "test-timeout",
            "password", "username", "block-quic",
        ]
        switch node.kind {
        case .hysteria2:
            dict["protocol"] = "hysteria2"
            guard let password = node.password
                    ?? node.option("password"), !password.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "hysteria2 节点 \(node.name) 缺少 password")
            }
            dict["password"] = password
            let allowed = commonAllowed.union([
                "obfs", "obfs-password", "download-bandwidth",
                "upload-bandwidth", "up", "down", "pinsha256",
                "pin-sha256", "port-range", "port-hopping", "cc",
                "congestion-controller", "congestion-control",
                "ech", "ech-config-list", "ech-config",
            ])
            try rejectUnknownOptions(node: node, allowed: allowed)
            // Surge ech-config（ECHConfigList base64）与
            // Clash ech-config-list 同义映射；给了 config
            // 即启用 ECH（手册：不可用则失败不降级明文）。
            let echConfig = node.option("ech-config-list")
                ?? node.option("ech-config") ?? ""
            dict["ech"] = try (Upstream.parseBoolOption(
                node: node, key: "ech") ?? !echConfig.isEmpty)
            dict["ech_config_list"] = echConfig
            if let obfs = node.option("obfs"), !obfs.isEmpty {
                dict["obfs"] = obfs.lowercased()
                dict["obfs_password"] = node.option("obfs-password") ?? ""
            }
            if let pin = node.option("pinsha256")
                ?? node.option("pin-sha256"), !pin.isEmpty {
                dict["pin_sha256"] = pin
            }
            // 带宽：Surge download/upload-bandwidth 与 Clash up/down
            // 均为 Mbps，换算 bytes/s。
            if let down = try bandwidthBps(
                node.option("download-bandwidth")
                    ?? node.option("down"), node: node) {
                dict["down_bps"] = down
            }
            if let up = try bandwidthBps(
                node.option("upload-bandwidth")
                    ?? node.option("up"), node: node) {
                dict["up_bps"] = up
            }
            if let range = node.option("port-range")
                ?? node.option("port-hopping"), !range.isEmpty {
                let parts = range.split(separator: "-")
                guard parts.count == 2, let start = Int(parts[0]),
                      let end = Int(parts[1]),
                      (1...65535).contains(start),
                      (1...65535).contains(end), end >= start else {
                    throw Upstream.UpstreamError.badNode(
                        "hysteria2 节点 \(node.name) 端口范围无效：\(range)")
                }
                dict["port_range"] = [start, end]
            }
            if let cc = node.option("cc")
                ?? node.option("congestion-controller")
                ?? node.option("congestion-control"), !cc.isEmpty {
                dict["cc"] = cc.lowercased()
            }
        case .tuic:
            dict["protocol"] = "tuic"
            guard let uuid = node.option("uuid") ?? node.username,
                  TrojanVLESS.parseUUID(uuid) != nil else {
                throw Upstream.UpstreamError.badNode(
                    "tuic 节点 \(node.name) 缺少有效 uuid")
            }
            guard let password = node.password
                    ?? node.option("password"), !password.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "tuic 节点 \(node.name) 缺少 password")
            }
            dict["uuid"] = uuid
            dict["password"] = password
            let allowed = commonAllowed.union([
                "uuid", "udp-relay-mode", "heartbeat-interval",
                "heartbeat", "cc", "congestion-controller",
                "congestion-control",
                "disable-sni", "reduce-rtt", "ech", "ech-config-list",
                "ech-config",
            ])
            dict["zero_rtt"] = try Upstream.parseBoolOption(
                node: node, key: "reduce-rtt") ?? false
            // Surge ech-config（ECHConfigList base64）与
            // Clash ech-config-list 同义映射；给了 config
            // 即启用 ECH（手册：不可用则失败不降级明文）。
            let echConfig = node.option("ech-config-list")
                ?? node.option("ech-config") ?? ""
            dict["ech"] = try (Upstream.parseBoolOption(
                node: node, key: "ech") ?? !echConfig.isEmpty)
            dict["ech_config_list"] = echConfig
            try rejectUnknownOptions(node: node, allowed: allowed)
            if node.boolOption("disable-sni") {
                // TUIC disable-sni：不发 SNI。Rust 侧以空 sni +
                // host 为 IP 时 rustls 不发 SNI；host 为域名时
                // 无法禁用，明确报错不静默。
                if !ProxyAddress.isIPLiteral(host) {
                    throw Upstream.UpstreamError.badNode(
                        "tuic 节点 \(node.name) disable-sni 仅支持"
                        + " IP 字面量 host")
                }
                dict["sni"] = host
            }
            // reduce-rtt：Rust 侧有会话票据时 0-RTT 先行、
            // 无票据回退 1-RTT（quic_client zero_rtt），此处放行。
            if let mode = node.option("udp-relay-mode"), !mode.isEmpty {
                dict["udp_relay_mode"] = mode.lowercased()
            }
            if let heartbeat = node.option("heartbeat-interval")
                ?? node.option("heartbeat"), !heartbeat.isEmpty {
                guard let secs = Int(heartbeat), secs >= 0 else {
                    throw Upstream.UpstreamError.badNode(
                        "tuic 节点 \(node.name) heartbeat-interval 无效")
                }
                dict["heartbeat_secs"] = secs
            }
            if let cc = node.option("cc")
                ?? node.option("congestion-controller")
                ?? node.option("congestion-control"), !cc.isEmpty {
                dict["cc"] = cc.lowercased()
            }
        case .snell:
            dict["protocol"] = "snell"
            guard let psk = node.option("psk") ?? node.password,
                  !psk.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "snell 节点 \(node.name) 缺少 psk")
            }
            dict["psk"] = psk
            let allowed: Set<String> = Set([
                "psk", "version", "obfs", "obfs-host", "obfs-uri",
                "reuse", "udp-port", "mode", "tfo", "udp-relay",
                "test-url", "test-timeout", "password", "username",
                "block-quic",
                "underlying-proxy",
            ]).union(shadowTLSOptions)
            try rejectUnknownOptions(node: node, allowed: allowed)
            dict["tfo"] = node.boolOption("tfo")
            let versionRaw = node.option("version") ?? ""
            guard let version = Int(versionRaw) else {
                throw Upstream.UpstreamError.badNode(
                    "snell 节点 \(node.name) 缺少有效 version"
                    + "（请显式声明 version=4/5，v6 实验性）")
            }
            dict["snell_version"] = version
            if let obfs = node.option("obfs"), !obfs.isEmpty {
                dict["obfs"] = obfs.lowercased()
            }
            dict["obfs_host"] = node.option("obfs-host") ?? ""
            dict["obfs_uri"] = node.option("obfs-uri") ?? ""
            dict["reuse"] = node.boolOption("reuse")
            if let udpPort = node.option("udp-port"), !udpPort.isEmpty {
                guard let value = Int(udpPort),
                      (1...65535).contains(value) else {
                    throw Upstream.UpstreamError.badNode(
                        "snell 节点 \(node.name) udp-port 无效")
                }
                dict["udp_port"] = value
            }
            if let mode = node.option("mode"), !mode.isEmpty {
                dict["mode"] = mode.lowercased()
            }
            // version/obfs/mode/psk 组合校验镜像 Rust
            // config.rs + snell.rs：Swift 校验期就明确报错，
            // 不等连接时 Rust 才拒绝（单一事实源仍在 Rust，
            // 此处规则须与之同步）。
            let obfs = (node.option("obfs") ?? "").lowercased()
            let modeValue = (node.option("mode") ?? "")
                .lowercased()
            switch version {
            case 4, 5:
                if !modeValue.isEmpty {
                    throw Upstream.UpstreamError.badNode(
                        "snell mode 仅 v6 可用（节点 \(node.name) "
                        + "version=\(version) mode=\(modeValue)，"
                        + "低版本设置 mode 为配置错误）")
                }
                switch obfs {
                case "", "off", "none", "http":
                    break
                case "tls":
                    throw Upstream.UpstreamError.badNode(
                        "snell v4/v5 obfs=tls 官方服务端不支持"
                        + "（仅 http），未实现（节点 \(node.name)）")
                default:
                    throw Upstream.UpstreamError.badNode(
                        "snell obfs=\(obfs) 未实现"
                        + "（v4/v5 支持 http，节点 \(node.name)）")
                }
            case 6:
                if !(12...255).contains(psk.utf8.count) {
                    throw Upstream.UpstreamError.badNode(
                        "snell v6 psk 须为 12-255 字节"
                        + "（实际 \(psk.utf8.count) 字节，"
                        + "节点 \(node.name)）")
                }
                if !obfs.isEmpty,
                   !["off", "none"].contains(obfs) {
                    throw Upstream.UpstreamError.badNode(
                        "snell v6 不支持 obfs=\(obfs)"
                        + "（整形由 PSK 派生，节点 \(node.name)）")
                }
            default:
                break
            }
            if version == 6 {
                // v6 default：以 v5 整形帧（padding+swap）
                // 尽力兼容连接，不再校验阻塞；unshaped/
                // unsafe-raw 按公开语义。未与真实 v6 服务端
                // 实测，见 docs/snell-v6.md。
                let mode = (node.option("mode") ?? "default")
                    .lowercased()
                guard ["default", "unshaped", "unsafe-raw"]
                    .contains(mode)
                else {
                    throw Upstream.UpstreamError.badNode(
                        "snell v6 节点 \(node.name) mode=\(mode) "
                        + "未知（default/unshaped/unsafe-raw）")
                }
                dict["mode"] = mode
            }
            guard [4, 5, 6].contains(version) else {
                throw Upstream.UpstreamError.badNode(
                    "snell version=\(version) 未实现（节点 \(node.name)，"
                    + "支持 version=4/5，v6 实验性）")
            }
        case .wireguard:
            dict["protocol"] = "wireguard"
            try fillWireGuardConfig(node: node, dict: &dict)
        case .tailscale:
            dict["protocol"] = "tailscale"
            try fillTailscaleConfig(node: node, dict: &dict)
        case .masque:
            dict["protocol"] = "masque"
            dict["username"] = node.username
                ?? node.option("username") ?? ""
            dict["password"] = node.password
                ?? node.option("password") ?? ""
            if let hopping = node.option("port-hopping") {
                dict["port_hopping"] = hopping
                    .split(separator: ";")
                    .compactMap {
                        Int($0.trimmingCharacters(
                            in: .whitespaces))
                    }
            }
            dict["port_hopping_interval"] = node
                .option("port-hopping-interval")
                .flatMap(Int.init) ?? 0
            if let pin = node.option(
                "server-cert-fingerprint-sha256")
                ?? node.option("pinsha256"), !pin.isEmpty {
                dict["pin_sha256"] = pin
            }
            if let path = node.option("path"), !path.isEmpty {
                throw Upstream.UpstreamError.badNode(
                    "masque 节点 \(node.name) path=\(path) 未实现"
                    + "（CONNECT-UDP 用标准 well-known 路径）")
            }
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "port-hopping", "port-hopping-interval",
                    "server-cert-fingerprint-sha256", "pinsha256",
                    "path", "underlying-proxy",
                ]).union(shadowTLSOptions))
        case .trusttunnel:
            dict["protocol"] = "trusttunnel"
            try fillTrustTunnelConfig(node: node, dict: &dict,
                                      commonAllowed: commonAllowed)
        case .vless:
            // 仅 REALITY 走 Rust；普通 VLESS 由 Swift 实现。
            guard isReality(node: node) else {
                throw Upstream.UpstreamError.badNode(
                    "节点 \(node.name) 非 REALITY VLESS 不走 Rust 协议库")
            }
            // 参数校验（不要求已编译 Rust 库，配置面可先行生成；
            // 连接入口 connectTCP 再查 isCompiledIn）。
            try validateRealityParams(node: node)
            let flow = (node.option("flow") ?? "")
                .trimmingCharacters(in: .whitespaces).lowercased()
            guard flow.isEmpty || flow == "xtls-rprx-vision" else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS flow=\(flow) 未实现（节点 \(node.name)）")
            }
            dict["protocol"] = "vless"
            guard let uuid = node.option("uuid") ?? node.username,
                  TrojanVLESS.parseUUID(uuid) != nil else {
                throw Upstream.UpstreamError.badNode(
                    "vless 节点 \(node.name) 缺少有效 uuid")
            }
            dict["uuid"] = uuid
            dict["reality_pbk"] = node.option("pbk") ?? ""
            dict["reality_sid"] = node.option("sid") ?? ""
            dict["reality_spx"] = node.option("spx") ?? ""
            dict["reality_fp"] = (node.option("fp") ?? "").lowercased()
            dict["flow"] = flow
            let transport = (node.option("transport")
                ?? node.option("type") ?? "tcp").lowercased()
            dict["transport"] = transport
            if transport == "grpc" || transport == "gun" {
                let grpc = try GRPCConfig.parse(node: node)
                dict["grpc_service_name"] =
                    node.option("grpc-service-name")
                    ?? node.option("service-name")
                    ?? node.option("servicename")
                    ?? node.option("path") ?? ""
                dict["grpc_mode"] = grpc.multiMode ? "multi" : "gun"
                dict["grpc_compression"] = grpc.compression
            }
            let allowed = commonAllowed.union([
                "uuid", "security", "reality", "pbk", "sid", "spx",
                "fp", "flow", "transport", "type", "encryption",
                "underlying-proxy", "grpc-service-name",
                "service-name", "servicename", "path", "mode",
                "multi-mode", "multimode", "compression",
                "grpc-compression",
            ]).union(shadowTLSOptions)
            try rejectUnknownOptions(node: node, allowed: allowed)
        case .ss:
            // Rust SS/SS2022/legacy（shadowsocks.rs）；plugin
            // 节点由 Upstream 路由回 Swift（simple-obfs 等）。
            dict["protocol"] = "ss"
            guard let method = node.option("encrypt-method"),
                  !method.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "ss 节点 \(node.name) 缺少 encrypt-method")
            }
            guard let password = node.password
                    ?? node.option("password"), !password.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "ss 节点 \(node.name) 缺少 password")
            }
            dict["ss_method"] = method.lowercased()
            dict["password"] = password
            dict["ss_plugin"] = node.option("plugin") ?? ""
            dict["ss_plugin_opts"] = node.option("plugin-opts")
                ?? node.option("plugin_opts") ?? ""
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "encrypt-method", "plugin", "plugin-opts",
                    "plugin_opts", "udp", "underlying-proxy",
                ]).union(shadowTLSOptions))
        case .trojan, .vmess:
            // Rust Trojan/VMess（trojan_vmess.rs）：tcp/ws/grpc。
            dict["protocol"] = node.kind == .trojan
                ? "trojan" : "vmess"
            if node.kind == .trojan {
                guard let password = node.password
                        ?? node.option("password"),
                      !password.isEmpty else {
                    throw Upstream.UpstreamError.badNode(
                        "trojan 节点 \(node.name) 缺少 password")
                }
                dict["password"] = password
            } else {
                guard let uuid = node.option("uuid") ?? node.username,
                      TrojanVLESS.parseUUID(uuid) != nil else {
                    throw Upstream.UpstreamError.badNode(
                        "vmess 节点 \(node.name) 缺少有效 uuid")
                }
                dict["uuid"] = uuid
                dict["vmess_security"] = (node.option("encrypt-method")
                    ?? node.option("security-cipher")
                    ?? node.option("cipher") ?? "").lowercased()
                let alterRaw = node.option("alter-id")
                    ?? node.option("alterid") ?? node.option("aid")
                    ?? "0"
                guard let alter = Int(alterRaw),
                      (0...65535).contains(alter) else {
                    throw Upstream.UpstreamError.badNode(
                        "vmess 节点 \(node.name) alter-id 无效")
                }
                dict["alter_id"] = alter
            }
            dict["security"] = (node.option("security") ?? "")
                .lowercased()
            let transport = (node.option("transport")
                ?? node.option("type") ?? "tcp").lowercased()
            dict["transport"] = transport
            dict["ws_path"] = node.option("ws-path")
                ?? node.option("path") ?? ""
            dict["ws_host"] = node.option("host") ?? ""
            if transport == "grpc" || transport == "gun" {
                let grpc = try GRPCConfig.parse(node: node)
                dict["grpc_service_name"] =
                    node.option("grpc-service-name")
                    ?? node.option("service-name")
                    ?? node.option("servicename")
                    ?? node.option("path") ?? ""
                dict["grpc_mode"] = grpc.multiMode ? "multi" : "gun"
                dict["grpc_compression"] = grpc.compression
            }
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "uuid", "security", "transport", "type", "ws",
                    "ws-path", "path", "host", "grpc",
                    "grpc-service-name", "service-name",
                    "servicename", "mode", "multi-mode", "multimode",
                    "compression", "grpc-compression", "udp",
                    "underlying-proxy", "encrypt-method",
                    "security-cipher", "cipher", "alter-id",
                    "alterid", "aid", "tls", "vmess-aead",
                ]).union(shadowTLSOptions))
        case .anytls:
            dict["protocol"] = "anytls"
            guard let password = node.password
                    ?? node.option("password"), !password.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "anytls 节点 \(node.name) 缺少 password")
            }
            dict["password"] = password
            dict["reuse"] = node.boolOption("reuse")
            if let raw = node.option("idle-session-timeout"),
               !raw.isEmpty {
                guard let secs = Int(raw), secs >= 0 else {
                    throw Upstream.UpstreamError.badNode(
                        "anytls 节点 \(node.name) "
                        + "idle-session-timeout 无效：\(raw)")
                }
                dict["anytls_idle_timeout"] = secs
            }
            for key in ["idle-session-check-interval",
                        "min-idle-session"] {
                if let value = node.option(key), !value.isEmpty {
                    throw Upstream.UpstreamError.badNode(
                        "anytls 节点 \(node.name) \(key)=\(value) "
                        + "未实现（会话池按需建连+空闲回收）")
                }
            }
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "reuse", "idle-session-timeout",
                    "idle-session-check-interval", "min-idle-session",
                    "underlying-proxy",
                ]).union(shadowTLSOptions))
        case .h2Connect:
            dict["protocol"] = "h2connect"
            dict["username"] = node.username
                ?? node.option("username") ?? ""
            dict["password"] = node.password
                ?? node.option("password") ?? ""
            if let path = node.option("path"), !path.isEmpty {
                throw Upstream.UpstreamError.badNode(
                    "h2-connect 节点 \(node.name) path=\(path) 未实现"
                    + "（CONNECT-UDP 用标准 well-known 路径）")
            }
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "path", "underlying-proxy",
                ]))
        case .naive:
            dict["protocol"] = "naive"
            dict["username"] = node.username
                ?? node.option("username") ?? ""
            dict["password"] = node.password
                ?? node.option("password") ?? ""
            dict["transport"] = (node.option("transport")
                ?? "").lowercased()
            dict["naive_padding"] = try Upstream.parseBoolOption(
                node: node, key: "padding") ?? true
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "transport", "padding", "underlying-proxy",
                ]).union(shadowTLSOptions))
        case .ssh:
            dict["protocol"] = "ssh"
            guard let username = node.username
                    ?? node.option("username"), !username.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "ssh 节点 \(node.name) 缺少 username")
            }
            dict["username"] = username
            dict["password"] = node.password
                ?? node.option("password") ?? ""
            if let passphrase = node.option(
                "private-key-passphrase"), !passphrase.isEmpty {
                throw Upstream.UpstreamError.badNode(
                    "ssh 节点 \(node.name) private-key-passphrase "
                    + "未实现（加密私钥未支持，请用未加密私钥）")
            }
            if let keyName = node.option("private-key"),
               !keyName.isEmpty {
                let profile = Upstream.keystoreProfileSnapshot()
                guard let item = Keystore.item(
                    named: keyName, profile: profile),
                      let pem = Data(base64Encoded: item.base64)
                else {
                    throw Upstream.UpstreamError.badNode(
                        "ssh private-key=\(keyName) 在 [Keystore] "
                        + "中未找到（节点 \(node.name)）")
                }
                dict["ssh_private_key"] = String(
                    decoding: pem, as: UTF8.self)
            }
            dict["ssh_fingerprint"] =
                node.option("server-fingerprint") ?? ""
            dict["ssh_host_key"] = node.option("host-key") ?? ""
            if let raw = node.option("idle-timeout"), !raw.isEmpty {
                guard let secs = Int(raw), secs >= 0 else {
                    throw Upstream.UpstreamError.badNode(
                        "ssh 节点 \(node.name) idle-timeout 无效：\(raw)")
                }
                dict["ssh_idle_timeout"] = secs
            }
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "private-key", "private-key-passphrase",
                    "host-key", "server-fingerprint", "idle-timeout",
                    "underlying-proxy",
                ]).union(shadowTLSOptions))
        case .ssr:
            dict["protocol"] = "ssr"
            guard let method = node.option("encrypt-method"),
                  !method.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "ssr 节点 \(node.name) 缺少 encrypt-method")
            }
            guard let password = node.password
                    ?? node.option("password"), !password.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "ssr 节点 \(node.name) 缺少 password")
            }
            dict["ss_method"] = method.lowercased()
            dict["password"] = password
            dict["ssr_protocol"] = (node.option("protocol")
                ?? "origin").lowercased()
            dict["ssr_obfs"] = (node.option("obfs")
                ?? "plain").lowercased()
            dict["ssr_protocol_param"] =
                node.option("protocol-param") ?? ""
            dict["ssr_obfs_param"] = node.option("obfs-param") ?? ""
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "encrypt-method", "protocol", "protocol-param",
                    "obfs", "obfs-param", "udp", "underlying-proxy",
                ]).union(shadowTLSOptions))
        case .shadowquic:
            throw Upstream.UpstreamError.badNode(
                "shadowquic 节点 \(node.name) 未实现：命令层有公开"
                + "规范，但 JLS 认证客户端未完成，不冒充兼容")
        default:
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) 类型 \(node.kind.rawValue) 不是 Rust 协议")
        }
        // underlying-proxy 链式：TCP 型 Rust 协议（snell/
        // trusttunnel/REALITY）经 Rust chain 建连，前置节点
        // 递归序列化为嵌套 NodeConfig。QUIC/WG/Tailscale
        // 主节点需 UDP 中继面，明确报错（见 rejectUnknownOptions
        // 与各 fill 函数）。
        if let underlyingName = node.option("underlying-proxy")?
            .trimmingCharacters(in: .whitespaces),
           !underlyingName.isEmpty,
           underlyingName.uppercased() != "DIRECT" {
            guard depth < 4 else {
                throw Upstream.UpstreamError.badNode(
                    "underlying-proxy 链过深/成环（节点 \(node.name)）")
            }
            guard [.snell, .trusttunnel, .vless, .ss, .trojan, .vmess,
                   .anytls, .h2Connect, .naive, .ssh, .ssr].contains(node.kind)
            else {
                throw Upstream.UpstreamError.badNode(
                    "\(node.kind.rawValue) 节点 \(node.name) "
                    + "underlying-proxy 链式未实现（QUIC/WG/"
                    + "Tailscale 需 UDP 中继面）")
            }
            guard let underlying = Upstream.registeredNode(
                named: underlyingName) else {
                throw Upstream.UpstreamError.badNode(
                    "underlying-proxy=\(underlyingName) 节点不存在"
                    + "（节点 \(node.name)）")
            }
            dict["underlying"] = try underlyingDict(
                node: underlying, depth: depth + 1,
                mainNode: node)
        }
        return dict
    }

    /// 前置节点序列化：socks5/http/snell/trusttunnel/
    /// REALITY 可作 Rust chain 前置；Swift 协议（ss/trojan/
    /// vmess）与 QUIC/WG/Tailscale 明确报错说明支持范围。
    private static func underlyingDict(node: ProxyNode, depth: Int,
                                       mainNode: ProxyNode) throws
        -> [String: Any] {
        switch node.kind {
        case .socks5, .http:
            guard let host = node.host, let port = node.port else {
                throw Upstream.UpstreamError.badNode(
                    "underlying-proxy 前置节点 \(node.name) "
                    + "缺少 host/port")
            }
            var dict: [String: Any] = [
                "protocol": node.kind == .socks5 ? "socks5" : "http",
                "host": host,
                "port": port,
            ]
            if let username = node.username, !username.isEmpty {
                dict["username"] = username
            }
            if let password = node.password, !password.isEmpty {
                dict["password"] = password
            }
            // 前置节点自身带 shadow-tls：Rust chain 在拨号到
            // 前置服务器时先做 shadow-tls 握手。
            try fillShadowTLS(node: node, dict: &dict)
            return dict
        case .snell, .trusttunnel, .ss, .trojan, .vmess,
             .anytls, .h2Connect, .naive, .ssh, .ssr:
            return try configDict(node: node, depth: depth)
        case .vless where isReality(node: node):
            return try configDict(node: node, depth: depth)
        default:
            throw Upstream.UpstreamError.badNode(
                "underlying-proxy 前置节点 \(node.name)"
                + "（\(node.kind.rawValue)）链式未实现"
                + "（节点 \(mainNode.name)；支持 socks5/http/"
                + "snell/trusttunnel/ss/trojan/vmess/REALITY 前置）")
        }
    }


    /// WireGuard 节点 options（wg-* 前缀，段合并/内联/URI 同形）
    /// -> Rust NodeConfig 字段。未知段键/peer 字段明确报错；
    /// allow-peer-access/listen-port 已接线传 Rust；
    /// prefer-ipv6 等未实现功能明确报错；Keystore 私钥已接线。
    private static func fillWireGuardConfig(
        node: ProxyNode, dict: inout [String: Any]) throws {
        let allowed: Set<String> = [
            "section-name", "test-url", "test-timeout", "udp-relay",
            "underlying-proxy",
            "block-quic",
            "wg-private-key", "wg-self-ip", "wg-self-ip-v6",
            "wg-dns-server", "wg-mtu", "wg-peers",
            // 以下为已知但未实现的 Surge 段键，单独报错说明。
            "wg-allow-peer-access", "wg-accept-incoming",
            "wg-listen-port", "wg-prefer-ipv6",
            "wg-peer-passthrough-ports",
            "wg-private-key-keystore-name",
        ]
        try rejectUnknownOptions(node: node, allowed: allowed)
        if let underlying = node.option("underlying-proxy"),
           !underlying.isEmpty,
           underlying.uppercased() != "DIRECT" {
            throw Upstream.UpstreamError.badNode(
                "wireguard 节点 \(node.name) underlying-proxy=\(underlying) "
                + "未实现（WG UDP 暂只能直连 endpoint）")
        }
        let allowPeer = node.boolOption("wg-allow-peer-access")
            || node.boolOption("wg-accept-incoming")
        dict["wg_allow_peer_access"] = allowPeer
        if let ports = node.option("wg-peer-passthrough-ports"),
           !ports.isEmpty {
            var values: [Int] = []
            for part in ports.split(separator: ",") {
                let text = part.trimmingCharacters(in: .whitespaces)
                guard let value = Int(text),
                      (1...65535).contains(value) else {
                    throw Upstream.UpstreamError.badNode(
                        "wireguard 节点 \(node.name) "
                        + "peer-passthrough-ports 无效：\(text)")
                }
                values.append(value)
            }
            dict["wg_peer_ports"] = values
        }
        if let listen = node.option("wg-listen-port"),
           !listen.isEmpty {
            guard let value = Int(listen),
                  (0...65535).contains(value) else {
                throw Upstream.UpstreamError.badNode(
                    "wireguard 节点 \(node.name) listen-port 无效")
            }
            dict["wg_listen_port"] = value
        }
        // private-key-keystore-name：从 [Keystore] 的
        // wireguard-private-key 条目取私钥（与 private-key
        // 二选一，keystore 优先，与 Surge 一致）。
        var keystorePrivateKey: String?
        if let keystoreName = node.option(
            "wg-private-key-keystore-name")?
            .trimmingCharacters(in: .whitespaces),
           !keystoreName.isEmpty {
            // Keystore 内容经 Upstream 注册表取得当前 profile
            guard let key = Keystore.wireGuardPrivateKey(
                named: keystoreName,
                profile: Upstream.keystoreProfileSnapshot())
            else {
                throw Upstream.UpstreamError.badNode(
                    "wireguard 节点 \(node.name) "
                    + "private-key-keystore-name=\(keystoreName) "
                    + "在 [Keystore] 中不存在或不是 "
                    + "wireguard-private-key 条目")
            }
            keystorePrivateKey = key
        }
        // prefer-ipv6：已解析但不改变选路（目标 IP 字面量/隧道
        // DNS 按 self-ip 家族查询），明确报错不静默。
        if node.boolOption("wg-prefer-ipv6") {
            throw Upstream.UpstreamError.badNode(
                "wireguard 节点 \(node.name) prefer-ipv6 未实现")
        }
        guard let privateKey = keystorePrivateKey
                ?? node.option("wg-private-key"),
              !privateKey.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "wireguard 节点 \(node.name) 缺少 private-key")
        }
        dict["private_key"] = privateKey
        dict["self_ip"] = node.option("wg-self-ip") ?? ""
        dict["self_ip_v6"] = node.option("wg-self-ip-v6") ?? ""
        if let dns = node.option("wg-dns-server"), !dns.isEmpty {
            dict["dns_servers"] = dns.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty && $0.lowercased() != "system" }
        }
        if let mtu = node.option("wg-mtu"), !mtu.isEmpty {
            guard let value = Int(mtu) else {
                throw Upstream.UpstreamError.badNode(
                    "wireguard 节点 \(node.name) mtu 无效")
            }
            dict["mtu"] = value
        }
        guard let peersJSON = node.option("wg-peers"),
              let peersData = peersJSON.data(using: .utf8),
              let rawPeers = try? JSONSerialization.jsonObject(
                with: peersData) as? [[String: String]],
              !rawPeers.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "wireguard 节点 \(node.name) 缺少 peer")
        }
        var peers: [[String: Any]] = []
        for raw in rawPeers {
            let peerAllowed: Set<String> = [
                "public-key", "preshared-key", "allowed-ips",
                "endpoint", "keepalive", "persistent-keepalive",
                "client-id",
            ]
            for key in raw.keys where !peerAllowed.contains(key) {
                throw Upstream.UpstreamError.badNode(
                    "wireguard 节点 \(node.name) peer 参数 \(key) "
                    + "未实现，不静默忽略")
            }
            var peer: [String: Any] = [
                "public_key": raw["public-key"] ?? "",
                "preshared_key": raw["preshared-key"] ?? "",
                "endpoint": raw["endpoint"] ?? "",
            ]
            peer["allowed_ips"] = (raw["allowed-ips"] ?? "")
                .split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            let keepaliveRaw = raw["keepalive"]
                ?? raw["persistent-keepalive"] ?? ""
            if !keepaliveRaw.isEmpty {
                guard let value = Int(keepaliveRaw), value >= 0 else {
                    throw Upstream.UpstreamError.badNode(
                        "wireguard 节点 \(node.name) keepalive 无效")
                }
                peer["keepalive"] = value
            }
            if let clientID = raw["client-id"], !clientID.isEmpty {
                peer["client_id"] = try normalizeClientID(
                    clientID, node: node)
            }
            peers.append(peer)
        }
        dict["peers"] = peers
    }

/// Tailscale 节点 options（ts-* 前缀，段合并/内联/URI 同形）
    /// -> Rust NodeConfig。interactive-login 已接线；未知参数
    /// 与未实现功能（allow-peer-access、advertise-*、
    /// underlying-proxy 等）明确报错，不静默忽略。见 README。
    private static func fillTailscaleConfig(
        node: ProxyNode, dict: inout [String: Any]) throws {
        let allowed: Set<String> = [
            "section-name", "test-url", "test-timeout", "udp-relay",
            "underlying-proxy", "interface", "block-quic", "ip-version",
            "ts-auth-key", "ts-control-url", "ts-hostname",
            "ts-accept-routes", "ts-exit-node", "ts-derp-only",
            "ts-dns-server", "ts-mtu", "ts-prefer-ipv6",
            "ts-listen-port", "ts-ephemeral", "ts-tags",
            "ts-machine-key", "ts-node-key", "ts-disco-key",
            // 已知但未实现，单独报错说明。
            "ts-interactive-login", "ts-allow-peer-access",
            "ts-accept-incoming", "ts-advertise-exit-node",
            "ts-advertise-routes", "ts-auto-add-magic-dns-rule",
            "ts-magic-dns-short-name", "ts-idle-keepalive",
            "ts-peer-passthrough-ports",
            // Ponte DEVICE: 派生节点内部标记（Core/Ponte.swift）。
            "ponte-device", "ponte-carrier",
        ]
        try rejectUnknownOptions(node: node, allowed: allowed)
        if let underlying = node.option("underlying-proxy"),
           !underlying.isEmpty,
           underlying.uppercased() != "DIRECT" {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) underlying-proxy=\(underlying) "
                + "未实现（控制面/DERP 暂只能直连）")
        }
        if let interface = node.option("interface"),
           !interface.isEmpty {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) interface 未实现")
        }
        let interactiveLogin = node.boolOption("ts-interactive-login")
        // allow-peer-access / advertise-exit-node /
        // advertise-routes 已接线（Rust 入站 TCP 转发 +
        // Hostinfo RoutableIPs；UDP exit 转发未实现）。
        dict["allow_peer_access"] =
            node.boolOption("ts-allow-peer-access")
            || node.boolOption("ts-accept-incoming")
        dict["advertise_exit_node"] =
            node.boolOption("ts-advertise-exit-node")
        if let routes = node.option("ts-advertise-routes"),
           !routes.isEmpty {
            dict["advertise_routes"] = routes.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        if node.boolOption("ts-auto-add-magic-dns-rule") {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) auto-add-magic-dns-rule "
                + "未实现（请手动加规则把 *.ts.net 路由到本节点）")
        }
        if let keepalive = node.option("ts-idle-keepalive"),
           !keepalive.isEmpty, keepalive != "0", keepalive != "-1" {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) idle-keepalive 未实现")
        }
        if let ports = node.option("ts-peer-passthrough-ports"),
           !ports.isEmpty {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) peer-passthrough-ports "
                + "未实现（allow-peer-access 监听常用端口集）")
        }
        // magic-dns-short-name：短名解析已实现（恒开）；
        // 显式 false 的语义差异如实报错而非静默。
        if let short = node.option("ts-magic-dns-short-name"),
           ["false", "0", "no"].contains(short.lowercased()) {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) magic-dns-short-name=false "
                + "未实现（短名解析恒开）")
        }
        let authKey = node.option("ts-auth-key") ?? ""
        // 多实例身份隔离作用域：控制面 + 实例名（引用
        // [Tailscale] 段时以段名为实例，同段别名共享
        // 同一机器身份；内联以节点名）。同名节点指向
        // 不同控制面不再共用同一 machine/node 私钥。
        let controlURL = node.option("ts-control-url") ?? ""
        let sectionName = node.option("section-name")
        var machineKey = node.option("ts-machine-key") ?? ""
        var nodeKey = node.option("ts-node-key") ?? ""
        var discoKey = node.option("ts-disco-key") ?? ""
        if machineKey.isEmpty || nodeKey.isEmpty || discoKey.isEmpty {
            // 身份持久化：有 auth-key（将注册绑定）/交互登录/
            // 已有保存身份时生成或复用；三者皆无时不生成新身份
            // 冒充已注册，下方明确报缺少 auth-key。
            // Ponte 派生节点（DEVICE:<name>）身份作用域
            // 与承载节点一致：以 ponte-carrier 原名查身份，
            // 不为每个 DEVICE: 另注册一台机器。
            let identityName = node.option("ponte-carrier")
                ?? node.name
            let stored = SharedConfig.storedTailscaleIdentity(
                nodeName: identityName, controlURL: controlURL,
                sectionName: sectionName)
            // 只显式给 machine/node 一半、且与本作用域已
            // 保存身份的对应一半不一致：拼出的将是两台
            // 机器的混合身份，控制面必然拒绝，明确报错
            // 而不静默拼接（另一实例的私钥也不会被借用）。
            if let stored,
               machineKey.isEmpty != nodeKey.isEmpty,
               (!machineKey.isEmpty
                    && machineKey != stored.machine)
                   || (!nodeKey.isEmpty
                       && nodeKey != stored.node) {
                throw Upstream.UpstreamError.badNode(
                    "tailscale 节点 \(node.name) 只提供了 "
                    + "machine-key/node-key 之一且与已保存"
                    + "身份不匹配：请同时提供两者，或都省略"
                    + "以复用已保存身份")
            }
            if !authKey.isEmpty || interactiveLogin || stored != nil {
                let identity = SharedConfig.tailscaleIdentity(
                    nodeName: identityName, controlURL: controlURL,
                    sectionName: sectionName)
                if machineKey.isEmpty { machineKey = identity.machine }
                if nodeKey.isEmpty { nodeKey = identity.node }
                if discoKey.isEmpty { discoKey = identity.disco }
            }
        }
        if authKey.isEmpty, !interactiveLogin,
           machineKey.isEmpty || nodeKey.isEmpty {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) 缺少 auth-key"
                + "（或已注册身份的 machine-key+node-key）")
        }
        dict["auth_key"] = authKey
        dict["control_url"] = controlURL
        dict["hostname"] = node.option("ts-hostname") ?? ""
        dict["accept_routes"] = node.boolOption("ts-accept-routes")
        dict["exit_node"] = node.option("ts-exit-node") ?? ""
        // Ponte DEVICE: 每连接强制 peer 选择器（Rust
        // 引擎缓存键剔除此字段，同身份复用单引擎）。
        if let ponteDevice = node.option("ponte-device"),
           !ponteDevice.isEmpty {
            dict["ponte_device"] = ponteDevice
        }
        dict["derp_only"] = node.boolOption("ts-derp-only")
        dict["ephemeral"] = node.boolOption("ts-ephemeral")
        // ip-version 通用参数：prefer-ipv6/v6-only 偏好 v6，
        // prefer-ipv4/v4-only 偏好 v4；原值下发 Rust 做
        // 地址族过滤/排序（MagicDNS 与拨号）。
        let ipVersion = (node.option("ip-version") ?? "")
            .lowercased()
        if !ipVersion.isEmpty {
            guard ["prefer-ipv4", "prefer-ipv6", "v4-only",
                   "v6-only", "ipv4-only", "ipv6-only", "auto"]
                .contains(ipVersion) else {
                throw Upstream.UpstreamError.badNode(
                    "tailscale 节点 \(node.name) ip-version="
                    + "\(ipVersion) 无效（prefer-ipv4/prefer-ipv6/"
                    + "v4-only/v6-only）")
            }
            dict["ip_version"] = ipVersion
        }
        dict["prefer_ipv6"] = node.boolOption("ts-prefer-ipv6")
            || ipVersion == "prefer-ipv6" || ipVersion == "v6-only"
            || ipVersion == "ipv6-only"
        dict["machine_key"] = machineKey
        dict["node_key"] = nodeKey
        dict["disco_key"] = discoKey
        dict["interactive_login"] = interactiveLogin
        if let dns = node.option("ts-dns-server"), !dns.isEmpty {
            dict["dns_servers"] = dns.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty && $0.lowercased() != "system" }
        }
        if let tags = node.option("ts-tags"), !tags.isEmpty {
            dict["tags"] = tags.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        if let mtu = node.option("ts-mtu"), !mtu.isEmpty {
            guard let value = Int(mtu), (576...1420).contains(value)
            else {
                throw Upstream.UpstreamError.badNode(
                    "tailscale 节点 \(node.name) mtu 无效（576-1420）")
            }
            dict["mtu"] = value
        }
        if let listen = node.option("ts-listen-port"),
           !listen.isEmpty {
            guard let value = Int(listen),
                  (0...65535).contains(value) else {
                throw Upstream.UpstreamError.badNode(
                    "tailscale 节点 \(node.name) listen-port 无效")
            }
            dict["listen_port"] = value
        }
    }

    /// TrustTunnel 节点 options -> Rust NodeConfig。anti-dpi/
    /// client-random 已接线（填充头近似）；tls-profile 等
    /// 未实现特性与未知参数明确报错。
    private static func fillTrustTunnelConfig(
        node: ProxyNode, dict: inout [String: Any],
        commonAllowed: Set<String>) throws {
        let allowed = commonAllowed.union([
            "protocol", "upstream-protocol", "h3", "udp",
            "pinsha256", "pin-sha256", "certificate", "cert-der",
            "addresses", "has-ipv6", "dns-upstreams",
            "anti-dpi", "client-random-prefix",
            "client-random-auth-key", "tls-profile",
            "subscription-url", "underlying-proxy",
        ]).union(shadowTLSOptions)
        try rejectUnknownOptions(node: node, allowed: allowed)
        guard let username = node.username
                ?? node.option("username"), !username.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "trusttunnel 节点 \(node.name) 缺少 username")
        }
        guard let password = node.password
                ?? node.option("password"), !password.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "trusttunnel 节点 \(node.name) 缺少 password")
        }
        dict["username"] = username
        dict["password"] = password
        var proto = (node.option("protocol")
            ?? node.option("upstream-protocol") ?? "").lowercased()
        if let h3 = node.option("h3"), !h3.isEmpty {
            let wantH3 = ["true", "1", "yes"].contains(h3.lowercased())
            let implied = wantH3 ? "http3" : "http2"
            if !proto.isEmpty, proto != implied,
               !(proto == "h3" && wantH3),
               !(proto == "h2" && !wantH3) {
                throw Upstream.UpstreamError.badNode(
                    "trusttunnel 节点 \(node.name) protocol 与 h3 参数冲突")
            }
            proto = implied
        }
        if !proto.isEmpty {
            guard ["http2", "h2", "http3", "h3"].contains(proto) else {
                throw Upstream.UpstreamError.badNode(
                    "trusttunnel 节点 \(node.name) protocol=\(proto) "
                    + "未实现（支持 http2/http3）")
            }
            dict["tt_protocol"] = proto
        }
        var udp = true
        if let raw = node.option("udp"), !raw.isEmpty {
            udp = ["true", "1", "yes"].contains(raw.lowercased())
        }
        if let raw = node.option("udp-relay"), !raw.isEmpty {
            let relay = ["true", "1", "yes"].contains(raw.lowercased())
            if node.option("udp") != nil, relay != udp {
                throw Upstream.UpstreamError.badNode(
                    "trusttunnel 节点 \(node.name) udp 与 udp-relay 冲突")
            }
            udp = relay
        }
        dict["tt_udp"] = udp
        if let pin = node.option("pinsha256")
            ?? node.option("pin-sha256"), !pin.isEmpty {
            dict["pin_sha256"] = pin
        }
        if let cert = node.option("certificate")
            ?? node.option("cert-der"), !cert.isEmpty {
            dict["cert_der_b64"] = cert
        }
        if let addresses = node.option("addresses"), !addresses.isEmpty {
            var list = addresses.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            // has-ipv6=false：过滤 IPv6 endpoint（Rust 配置无此
            // 字段，在此完成，不静默忽略该参数）。
            if node.option("has-ipv6")?.lowercased() == "false" {
                list = list.filter {
                    !$0.hasPrefix("[")
                        && $0.filter { $0 == ":" }.count < 2
                }
            }
            dict["tt_addresses"] = list
        }
        dict["tt_anti_dpi"] = node.boolOption("anti-dpi")
        dict["tt_client_random_prefix"] =
            node.option("client-random-prefix") ?? ""
        dict["tt_client_random_auth_key"] =
            node.option("client-random-auth-key") ?? ""
        if let profile = node.option("tls-profile"),
           !profile.isEmpty,
           !["boringssl", "none"].contains(profile.lowercased()) {
            throw Upstream.UpstreamError.badNode(
                "trusttunnel 节点 \(node.name) tls-profile=\(profile) "
                + "指纹模拟未实现")
        }
        dict["tt_subscription_url"] =
            node.option("subscription-url") ?? ""
        if let dns = node.option("dns-upstreams"), !dns.isEmpty {
            dict["tt_dns_upstreams"] = dns.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
    }

    /// client-id 三种形态 -> 6 hex：83/12/235、六位 hex、
    /// 四字符 base64（3 字节）。
    private static func normalizeClientID(
        _ raw: String, node: ProxyNode) throws -> String {
        let parts = raw.split(separator: "/")
        if parts.count == 3 {
            var bytes: [UInt8] = []
            for part in parts {
                guard let value = Int(part), (0...255).contains(value)
                else {
                    throw Upstream.UpstreamError.badNode(
                        "wireguard 节点 \(node.name) client-id 无效")
                }
                bytes.append(UInt8(value))
            }
            return bytes.map { String(format: "%02x", $0) }.joined()
        }
        if raw.count == 6, raw.allSatisfy({ $0.isHexDigit }) {
            return raw.lowercased()
        }
        if let data = Data(base64Encoded: raw), data.count == 3 {
            return data.map { String(format: "%02x", $0) }.joined()
        }
        throw Upstream.UpstreamError.badNode(
            "wireguard 节点 \(node.name) client-id 无效"
            + "（应为 83/12/235、6 位 hex 或 4 字符 base64）")
    }

    private static func bandwidthBps(_ raw: String?,
                                     node: ProxyNode) throws -> Int? {
        guard let raw, !raw.isEmpty else { return nil }
        // 容忍 "100" / "100 Mbps" / "100Mbps"；非法值明确报错，
        // 不静默丢弃（Brutal 带宽写错会改变拥塞控制语义）。
        let number = raw.lowercased()
            .replacingOccurrences(of: "mbps", with: "")
            .trimmingCharacters(in: .whitespaces)
        guard let mbps = Double(number), mbps > 0 else {
            throw Upstream.UpstreamError.badNode(
                "hysteria2 节点 \(node.name) 带宽值无效：\(raw)"
                + "（应为 Mbps 数字）")
        }
        return Int(mbps * 1_000_000 / 8)
    }

    private static func rejectUnknownOptions(
        node: ProxyNode, allowed: Set<String>) throws {
        // QUIC/WG/Tailscale 主节点 underlying 需 UDP 中继面，
        // 明确报错；TCP 型 Rust 协议在 configDict 嵌套处理。
        if let underlying = node.option("underlying-proxy"),
           !underlying.isEmpty,
           underlying.uppercased() != "DIRECT",
           [.hysteria2, .tuic, .wireguard, .tailscale]
            .contains(node.kind) {
            throw Upstream.UpstreamError.badNode(
                "\(node.kind.rawValue) 节点 \(node.name) "
                + "underlying-proxy=\(underlying) 链式未实现"
                + "（需 UDP 中继面）")
        }
        for key in node.options.keys where !allowed.contains(key) {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) 参数 \(key) 未实现"
                + "（\(node.kind.rawValue)），不静默忽略")
        }
    }

    /// 配置校验期的问题列表（SurgeParser validate 用，不抛错）。
    static func validationIssues(node: ProxyNode) -> [String] {
        var issues: [String] = []
        switch node.kind {
        case .vless:
            if let raw = node.option("block-quic"), !raw.isEmpty,
               !BlockQUICDecider.isValidPolicyValue(raw) {
                issues.append("节点 \(node.name) block-quic=\(raw) "
                    + "无效（应为 auto/on/off/adaptive）")
            }
            do { _ = try validateVLESS(node: node, requireFFI: false) }
            catch {
                // REALITY 参数无效/未编译 Rust 库时作警告。
                issues.append("\(error)")
            }
        case .hysteria2, .tuic, .snell, .wireguard, .tailscale, .trusttunnel:
            do { _ = try configJSON(node: node) }
            catch { issues.append("\(error)") }
            // snell v6 default（含未写 mode）：实验性整形，
            // 未与真实 v6 服务端实测，校验期明确警告
            // （SurgeParser 据「实验性/未实测」降为 warning）。
            if node.kind == .snell,
               node.option("version") == "6",
               ["", "default"].contains(
                   (node.option("mode") ?? "").lowercased()) {
                issues.append(
                    "snell v6 节点 \(node.name) mode=default "
                    + "为实验性实现，未与真实 v6 服务端实测，"
                    + "连接失败请改用 version=5")
            }
            if !isBundled {
                issues.append("节点 \(node.name) 需 RUST_PROTOCOLS_ENABLED=1 "
                    + "构建才可连接（当前构建未编入 Rust 协议库）")
            }
        default:
            if hasShadowTLS(node: node) {
                do { _ = try configJSON(node: node) }
                catch { issues.append("\(error)") }
                if !isBundled {
                    issues.append("shadow-tls 节点 \(node.name) 需 "
                        + "RUST_PROTOCOLS_ENABLED=1 构建才可连接"
                        + "（当前构建未编入 Rust 协议库）")
                }
            }
        }
        return issues
    }

    // MARK: 连接入口

    static func connectTCP(node: ProxyNode, targetHost: String,
                           targetPort: Int,
                           timeout: TimeInterval) async throws
        -> any ByteStream {
        guard (1...65535).contains(targetPort) else {
            throw Upstream.UpstreamError.badNode(
                "目标端口无效：\(targetPort)")
        }
        let json = try configJSON(node: node)
        guard isCompiledIn else { throw notCompiledError }
        #if RUST_PROTOCOLS_ENABLED
        return try await RustQUICManager.shared.connectTCP(
            configJSON: json, targetHost: targetHost,
            targetPort: targetPort, timeout: timeout)
        #else
        throw notCompiledError
        #endif
    }

    static func openUDP(node: ProxyNode, targetHost: String,
                        targetPort: Int,
                        onPayload: @escaping (Data) -> Void,
                        onFailure: @escaping (String) -> Void) throws
        -> RustUDPSession {
        guard (1...65535).contains(targetPort) else {
            throw Upstream.UpstreamError.badNode(
                "目标端口无效：\(targetPort)")
        }
        if hasShadowTLS(node: node) {
            throw Upstream.UpstreamError.badNode(
                "shadow-tls 节点 \(node.name) 不支持 UDP 中继"
                + "（TCP 包装层），请改用 TCP 或去掉 "
                + "shadow-tls-password")
        }
        let json = try configJSON(node: node)
        guard isCompiledIn else { throw notCompiledError }
        #if RUST_PROTOCOLS_ENABLED
        return RustQUICManager.shared.openUDP(
            configJSON: json, targetHost: targetHost,
            targetPort: targetPort, onPayload: onPayload,
            onFailure: onFailure)
        #else
        throw notCompiledError
        #endif
    }
}

/// UDP 会话句柄（UDPRelay 用）。未编译 Rust 库时 openUDP 直接抛错，
/// 本类仅作类型占位与真实会话共用接口。
final class RustUDPSession: @unchecked Sendable {
    private let sendImpl: (Data) -> Void
    private let cancelImpl: () -> Void

    init(send: @escaping (Data) -> Void, cancel: @escaping () -> Void) {
        self.sendImpl = send
        self.cancelImpl = cancel
    }

    func send(payload: Data) { sendImpl(payload) }
    func cancel() { cancelImpl() }
}
