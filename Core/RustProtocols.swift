import Foundation

// MARK: - Rust 协议库桥接（Vision/Hysteria2/TUIC/Snell/WireGuard/Tailscale/TrustTunnel/ShadowQUIC）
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
            + "Snell/WireGuard/Tailscale/TrustTunnel/ShadowQUIC/shadow-tls 需以 "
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

        if isReality(node: node) {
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

    /// REALITY 公钥（pbk / reality-public-key 别名，冲突报错）。
    static func realityPublicKey(node: ProxyNode) throws -> String {
        try aliasedOption(node: node, keys: ["pbk", "reality-public-key"],
                          label: "REALITY 公钥 pbk/reality-public-key")
    }

    static func realityShortID(node: ProxyNode) throws -> String {
        try aliasedOption(node: node, keys: ["sid", "reality-short-id"],
                          label: "REALITY shortId sid/reality-short-id")
    }

    /// ML-DSA-65 校验公钥（reality-mldsa65-verify /
    /// mldsa65-verify / 分享链接 pqv 别名，冲突报错）。
    static func realityMLDSA65Verify(node: ProxyNode) throws -> String {
        try aliasedOption(
            node: node,
            keys: ["reality-mldsa65-verify", "mldsa65-verify", "pqv"],
            label: "REALITY ML-DSA-65 公钥 reality-mldsa65-verify/pqv")
    }

    /// 别名归一：多键同值放行，异值明确报错不静默取一。
    static func aliasedOption(node: ProxyNode, keys: [String],
                              label: String) throws -> String {
        var values: [String] = []
        for key in keys {
            if let value = node.option(key)?
                .trimmingCharacters(in: .whitespaces), !value.isEmpty,
               !values.contains(value) {
                values.append(value)
            }
        }
        guard values.count <= 1 else {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) \(label) 别名取值冲突："
                + values.joined(separator: " / "))
        }
        return values.first ?? ""
    }

    /// 布尔别名归一：多键同值放行，异值明确报错不静默取一；
    /// 非布尔值由 parseBoolOption 明确报错。全未写返回 nil。
    static func aliasedBoolOption(node: ProxyNode, keys: [String],
                                  label: String) throws -> Bool? {
        var values: [Bool] = []
        for key in keys {
            if let value = try Upstream.parseBoolOption(
                node: node, key: key), !values.contains(value) {
                values.append(value)
            }
        }
        guard values.count <= 1 else {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) \(label) 别名取值冲突")
        }
        return values.first
    }

    /// REALITY 参数校验：pbk 须 32 字节 base64url、sid 偶数 hex
    /// ≤16、sni 必填且不得 off、fp 已知指纹名、spx 路径形态、
    /// ML-DSA-65 公钥须 1952 字节 base64、fp 与
    /// client-fingerprint 不得冲突。
    static func validateRealityParams(node: ProxyNode) throws {
        let pbk = try realityPublicKey(node: node)
        guard !pbk.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) 缺少 pbk/"
                + "reality-public-key（服务端公钥）")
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
        let sid = try realityShortID(node: node)
        if !sid.isEmpty {
            let hexOK = sid.allSatisfy { $0.isHexDigit }
            guard hexOK, sid.count % 2 == 0, sid.count <= 16 else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS REALITY 节点 \(node.name) sid 应为偶数长度"
                    + "且不超过 16 个 hex 字符")
            }
        }
        guard let sni = node.option("sni")?
                .trimmingCharacters(in: .whitespaces),
              !sni.isEmpty else {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) 缺少 sni（借用站点域名）")
        }
        guard sni.lowercased() != "off" else {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) 不支持 sni=off"
                + "（SNI 须为服务端借用站点域名）")
        }
        let mldsa = try realityMLDSA65Verify(node: node)
        if !mldsa.isEmpty {
            var base64 = mldsa.replacingOccurrences(of: "-", with: "+")
                .replacingOccurrences(of: "_", with: "/")
            let rem = base64.count % 4
            if rem > 0 {
                base64 += String(repeating: "=", count: 4 - rem)
            }
            guard let keyData = Data(base64Encoded: base64),
                  keyData.count == 1952 else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS REALITY 节点 \(node.name) "
                    + "reality-mldsa65-verify 应为 ML-DSA-65 "
                    + "公钥 1952 字节的 base64")
            }
        }
        // fp 与 client-fingerprint 同时设置且映射不一致时报错。
        if let fp = node.option("fp"), !fp.isEmpty,
           TLSFingerprint.isRealityFP(fp) {
            let mapped = TLSFingerprint.mapShareLinkFP(fp) ?? ""
            let explicit = TLSFingerprint.rawValue(node: node)
            if !explicit.isEmpty, explicit != "auto",
               mapped != explicit,
               !(mapped == "auto" && explicit == "apple-26") {
                throw Upstream.UpstreamError.badNode(
                    "VLESS REALITY 节点 \(node.name) fp=\(fp) 与 "
                    + "client-fingerprint=\(explicit) 冲突，请只保留其一")
            }
        }
        try TLSFingerprint.validateCommon(node: node)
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

    /// 是否为 REALITY 节点（连接分派用）：security=reality、
    /// reality=true，或 Surge 形态 reality-public-key/pbk
    /// 存在（手册：设置 reality-public-key 即启用 REALITY）。
    static func isReality(node: ProxyNode) -> Bool {
        if (node.option("security") ?? "").lowercased() == "reality"
            || node.boolOption("reality") {
            return true
        }
        guard node.kind == .vless else { return false }
        return !(node.option("reality-public-key") ?? "").isEmpty
            || !(node.option("pbk") ?? "").isEmpty
    }

    /// VLESS addon protobuf（field 1 = flow）。与 Rust
    /// vision::encode_addon 同格式（Rust 侧有向量测试）。
    static func vlessAddon(flow: String) -> Data {
        guard !flow.isEmpty else { return Data() }
        // protobuf 长度为 varint：flow 异常超长时
        // UInt8(count) 会陷阱崩隧道，按 varint 编码，
        // 总长上限由调用方 addonLen 单字节校验。
        var out = Data([0x0A])
        var length = flow.utf8.count
        while length >= 0x80 {
            out.append(UInt8(length & 0x7F) | 0x80)
            length >>= 7
        }
        out.append(UInt8(length))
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
        // 每节点 hybrid（Multipath）/interface 接口绑定/
        // 内置策略上一跳（CELLULAR 等）只有 Swift
        // NWConnection 路径能精确执行，相关节点回退
        // Swift 实现，不静默丢参数。
        if let hybrid = node.option("hybrid"),
           !["", "auto", "off", "false"].contains(
               hybrid.lowercased()) {
            return false
        }
        if let underlying = node.option("underlying-proxy"),
           ["CELLULAR", "CELLULAR-ONLY", "HYBRID",
            "NO-HYBRID"].contains(
               underlying.trimmingCharacters(
                   in: .whitespaces).uppercased()) {
            return false
        }
        // 指纹路由：显式 auto/apple-26 走 Swift 系统 TLS
        // （真 Apple 指纹，naive 除外——其 Swift 路径与
        // NaiveProxy 线格式不兼容，必须走 Rust 塑形）；
        // chromium-155/none 走 Rust 塑形（Swift 系统 TLS
        // 无法冒充 Chromium/无指纹，不静默发 Apple
        // ClientHello）；未设保持既有 Rust 路径并按
        // Apple 口径塑形。
        let explicitFingerprint = TLSFingerprint.rawValue(node: node)
        let wantsApple = ["auto", "apple-26"].contains(explicitFingerprint)
        switch node.kind {
        case .ss:
            if let interface = node.option("interface"),
               !interface.isEmpty {
                return false
            }
            // plugin（simple-obfs http/tls、v2ray-plugin ws/wss）
            // 已在 Rust 实现并真实测通，走 Rust。
            return true
        case .anytls, .h2Connect, .naive, .ssh, .ssr:
            // Rust 实现（extra.rs/ssh.rs）已与真实服务端互通
            // 验证（见 docs/interop-testing.md）；Swift 独有
            // 参数（client-cert/接口绑定）时回退 Swift，
            // 不静默丢参数。server-cert-verify-name /
            // client-fingerprint / pin 两侧均已实现。
            // ECH：naive+quic 走 Rust QUIC ECH；TCP 类
            // ECH 两侧均未实现，由 configDict/Upstream
            // 明确报错，不回退冒充。
            for key in ["client-cert", "interface", "hybrid"] {
                if let value = node.option(key), !value.isEmpty {
                    return false
                }
            }
            if wantsApple, node.kind != .naive, node.kind != .ssh,
               node.kind != .ssr {
                return false
            }
            return true
        case .trojan, .vmess:
            for key in ["ws-headers", "client-cert",
                        "header-type", "shadow-tls-password",
                        "interface", "hybrid"] {
                if let value = node.option(key), !value.isEmpty {
                    return false
                }
            }
            if wantsApple { return false }
            return true
        case .https, .socks5TLS:
            // Chromium/none 指纹走 Rust 塑形；Apple/未设走
            // Swift 系统 TLS（真 Apple）。
            return ["chromium-155", "none"].contains(explicitFingerprint)
        case .vless:
            if isReality(node: node) { return true }
            return ["chromium-155", "none"].contains(explicitFingerprint)
        default:
            return false
        }
    }

    /// TCP 类 TLS 的 ECH：Rust TCP 路径与 Swift 系统 TLS
    /// 均未实现，明确报错不静默明文 SNI 降级（QUIC 类
    /// 节点走 Rust QUIC ECH，不经此函数）。
    static func rejectTCPECH(node: ProxyNode) throws {
        let hasECH = node.boolOption("ech")
            || !(node.option("ech-config") ?? "").isEmpty
            || !(node.option("ech-config-list") ?? "").isEmpty
        if hasECH {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) ech/ech-config 在 TCP 类 TLS "
                + "未实现（仅 QUIC 协议支持 ECH），不静默降级")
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
        // WireGuard/Tailscale 无 host/port。MASQUE WARP
        // 模式 host/port 有官方默认 endpoint
        // （162.159.198.2:443），未写时按默认下发；
        // 配置文本行本身仍要求 host, port 位置参数。
        let isWarpMasque = WarpMasque.isWarp(node: node)
        var host = (node.host ?? "")
            .trimmingCharacters(in: .whitespaces)
        var port = node.port ?? 0
        if isWarpMasque {
            if host.isEmpty {
                host = WarpMasque.defaultEndpointHost
            }
            if node.port == nil {
                port = WarpMasque.defaultPort
            }
        }
        if node.kind != .wireguard, node.kind != .tailscale,
           host.isEmpty || port == 0 {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) 缺少 host/port")
        }
        if node.kind != .wireguard, node.kind != .tailscale,
           !(1...65535).contains(port) {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) port 无效：\(port)")
        }
        try Upstream.validateNetworkOptions(node: node)
        // TLS/QUIC 通用参数校验（指纹/ALPN/SNI=off/预期
        // 证书名/ECH 冲突/pin 形态），与 Rust config.rs
        // 同口径，配置期先行报错。
        let tlsKinds: [ProxyNode.Kind] = [
            .hysteria2, .tuic, .masque, .trusttunnel, .vless,
            .trojan, .vmess, .anytls, .h2Connect, .naive,
            .https, .socks5TLS, .shadowquic,
        ]
        if tlsKinds.contains(node.kind) {
            try TLSFingerprint.validateCommon(node: node)
        }
        var dict: [String: Any] = [
            "host": host,
            "port": port,
            "sni": (node.option("sni") ?? "")
                .trimmingCharacters(in: .whitespaces),
            // 严格布尔：skip-cert-verify=maybe 不得静默按 false。
            "skip_cert_verify": try Upstream.parseBoolOption(
                node: node, key: "skip-cert-verify") ?? false,
        ]
        let explicitALPN = try TLSFingerprint.explicitALPN(node: node)
        if !explicitALPN.isEmpty {
            dict["alpn"] = explicitALPN
        }
        // 预期证书名（含分享链接 vcn 别名）与指纹（含 fp
        // 映射）统一填充；冲突/未知明确报错。
        let verifyName = try aliasedOption(
            node: node,
            keys: ["server-cert-verify-name", "vcn"],
            label: "server-cert-verify-name/vcn")
        if !verifyName.isEmpty {
            dict["cert_verify_name"] = verifyName
        }
        var fingerprint = TLSFingerprint.rawValue(node: node)
        if fingerprint.isEmpty, node.kind != .vless,
           let fp = node.option("fp"), !fp.isEmpty {
            guard let mapped = TLSFingerprint.mapShareLinkFP(fp)
            else {
                throw Upstream.UpstreamError.badNode(
                    "节点 \(node.name) fp=\(fp) 未知指纹")
            }
            fingerprint = mapped
        }
        if !fingerprint.isEmpty {
            dict["client_fingerprint"] = fingerprint
        }
        let pin = try aliasedOption(
            node: node,
            keys: ["server-cert-fingerprint-sha256", "pinsha256",
                   "pin-sha256", "pinSHA256", "pcs"],
            label: "server-cert-fingerprint-sha256/pinsha256")
        if !pin.isEmpty {
            dict["pin_sha256"] = pin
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
            // TLS 通用（Surge 手册）：指纹/预期证书名/pin
            // 及分享链接别名 fp/vcn/pcs。
            "client-fingerprint", "server-cert-verify-name", "vcn",
            "server-cert-fingerprint-sha256", "pinsha256",
            "pin-sha256", "pinSHA256", "pcs", "fp",
            // 通用策略参数：interface/allow-other-interface
            // 映射 bind_* 下发 Rust（见 fillBindFields）；
            // hybrid 的 Multipath 仅 Swift TCP/DNS 路径，
            // Rust 协议节点写 hybrid 在 validationIssues
            // 警告；其余为元数据/近似参数。
            "interface", "allow-other-interface", "hybrid",
            "dns-follow-interface", "no-error-alert",
            "tfo", "tos", "ecn", "test-udp", "ip-version",
        ]
        // 节点自身 interface= 出口绑定（CELLULAR 语义
        // 同理：allow-other-interface=true 偏好回退，
        // 否则必需）。WG/TS/QUIC 的 UDP socket 与
        // TCP 拨号共用 bind_* 字段。
        try fillBindFields(node: node, dict: &dict)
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
                // Surge 混淆字段（二选一）与 Gecko 包长界。
                "gecko-password", "salamander-password",
                "gecko-min-packet-size", "gecko-max-packet-size",
                "underlying-proxy",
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
            // 混淆归一：Surge gecko-password /
            // salamander-password（互斥）与既有
            // obfs=... + obfs-password 并存；冲突明确报错。
            let geckoPassword = (node.option("gecko-password") ?? "")
                .trimmingCharacters(in: .whitespaces)
            let salamanderPassword =
                (node.option("salamander-password") ?? "")
                .trimmingCharacters(in: .whitespaces)
            if !geckoPassword.isEmpty, !salamanderPassword.isEmpty {
                throw Upstream.UpstreamError.badNode(
                    "hysteria2 节点 \(node.name) gecko-password 与 "
                    + "salamander-password 不能同时设置（二选一）")
            }
            var obfsMode = (node.option("obfs") ?? "").lowercased()
            var obfsPassword = node.option("obfs-password") ?? ""
            let surgeMode = !geckoPassword.isEmpty ? "gecko"
                : (!salamanderPassword.isEmpty ? "salamander" : "")
            let surgePassword = !geckoPassword.isEmpty
                ? geckoPassword : salamanderPassword
            if !surgeMode.isEmpty {
                if !obfsMode.isEmpty, obfsMode != surgeMode {
                    throw Upstream.UpstreamError.badNode(
                        "hysteria2 节点 \(node.name) obfs=\(obfsMode) 与 "
                        + "\(surgeMode)-password 冲突，请只保留一种写法")
                }
                if !obfsPassword.isEmpty,
                   obfsPassword != surgePassword {
                    throw Upstream.UpstreamError.badNode(
                        "hysteria2 节点 \(node.name) obfs-password 与 "
                        + "\(surgeMode)-password 取值冲突")
                }
                obfsMode = surgeMode
                obfsPassword = surgePassword
            }
            if !obfsMode.isEmpty {
                guard ["salamander", "gecko"].contains(obfsMode) else {
                    throw Upstream.UpstreamError.badNode(
                        "hysteria2 节点 \(node.name) obfs=\(obfsMode) "
                        + "未实现（支持 salamander/gecko）")
                }
                guard obfsPassword.utf8.count >= 4 else {
                    throw Upstream.UpstreamError.badNode(
                        "hysteria2 节点 \(node.name) "
                        + "\(obfsMode) 混淆密码至少 4 字节")
                }
                dict["obfs"] = obfsMode
                dict["obfs_password"] = obfsPassword
            } else if !obfsPassword.isEmpty {
                throw Upstream.UpstreamError.badNode(
                    "hysteria2 节点 \(node.name) obfs-password 需配合 "
                    + "obfs=salamander/gecko 或 gecko-password/"
                    + "salamander-password")
            }
            for (key, field) in [
                ("gecko-min-packet-size", "gecko_min_packet_size"),
                ("gecko-max-packet-size", "gecko_max_packet_size"),
            ] {
                if let raw = node.option(key), !raw.isEmpty {
                    guard obfsMode == "gecko" else {
                        throw Upstream.UpstreamError.badNode(
                            "hysteria2 节点 \(node.name) \(key) "
                            + "仅 Gecko 混淆可设")
                    }
                    guard let value = Int(raw), value > 0 else {
                        throw Upstream.UpstreamError.badNode(
                            "hysteria2 节点 \(node.name) \(key)=\(raw) 无效")
                    }
                    dict[field] = value
                }
            }
            let geckoMin = dict["gecko_min_packet_size"] as? Int ?? 512
            let geckoMax = dict["gecko_max_packet_size"] as? Int ?? 1200
            if obfsMode == "gecko",
               geckoMin < 64 || geckoMax > 2048 || geckoMax < geckoMin {
                throw Upstream.UpstreamError.badNode(
                    "hysteria2 节点 \(node.name) Gecko 包长界无效："
                    + "min=\(geckoMin) max=\(geckoMax)"
                    + "（须 64≤min≤max≤2048）")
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
                // TUIC disable-sni = sni=off：不发 SNI，
                // 按预期证书名/服务器地址校验（Rust
                // enable_sni=false）。
                let sni = (node.option("sni") ?? "")
                    .trimmingCharacters(in: .whitespaces)
                if !sni.isEmpty, sni.lowercased() != "off" {
                    throw Upstream.UpstreamError.badNode(
                        "tuic 节点 \(node.name) disable-sni 与 "
                        + "sni=\(sni) 冲突，请只保留其一")
                }
                dict["sni"] = "off"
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
                "reuse", "udp-port", "mode", "userkey", "user-key",
                "user_key", "tfo", "udp-relay",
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
                    + "（请显式声明 version=4/5/6）")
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
            // userkey（多用户服务端用户密钥，Surge 手册无此
            // 参数，mihomo/sing-box/Stash 同名；Clash 写
            // user-key）：作请求头 ClientID 发送，psk 仍是
            // 传输共享密钥。≤255B（长度字段 1B），超限明确
            // 报错不截断；v4/v5/v6 请求头均有 ClientID
            // 字段，不按版本拒绝（镜像 Rust config.rs）。
            if let userkey = node.option("userkey")
                ?? node.option("user-key")
                ?? node.option("user_key"), !userkey.isEmpty {
                guard userkey.utf8.count <= 255 else {
                    throw Upstream.UpstreamError.badNode(
                        "snell userkey 须为至多 255 字节"
                        + "（实际 \(userkey.utf8.count) 字节，"
                        + "节点 \(node.name)）")
                }
                dict["userkey"] = userkey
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
                // v6 三 mode（default/unshaped/unsafe-raw）
                // 已与官方 snell-server 6.0.0 实测互通，
                // 见 docs/snell-v6.md。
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
                    + "支持 version=4/5/6）")
            }
        case .wireguard:
            dict["protocol"] = "wireguard"
            try fillWireGuardConfig(node: node, dict: &dict)
        case .tailscale:
            dict["protocol"] = "tailscale"
            try fillTailscaleConfig(node: node, dict: &dict)
        case .masque:
            dict["protocol"] = "masque"
            // 模式：不写 mode / mode=generic 为通用
            // CONNECT-UDP（username/password 认证）；
            // mode=warp 为 Cloudflare WARP cf-connect-ip
            // （设备私钥 + endpoint 公钥钉扎，无账号密码，
            // 见 WarpMasque）。未知值明确报错，不静默
            // 按通用模式连。
            let masqueMode = (node.option("mode") ?? "")
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
            guard ["", "generic", "warp"].contains(masqueMode)
            else {
                throw Upstream.UpstreamError.badNode(
                    "masque 节点 \(node.name) mode=\(masqueMode) "
                    + "未知（通用模式不写 mode，Cloudflare WARP "
                    + "写 mode=warp）")
            }
            if let rawMTU = node.option("mtu")?
                .trimmingCharacters(in: .whitespaces),
               !rawMTU.isEmpty {
                guard let mtu = Int(rawMTU),
                      (576...9000).contains(mtu) else {
                    throw Upstream.UpstreamError.badNode(
                        "masque 节点 \(node.name) mtu=\(rawMTU) "
                        + "无效（应为 576-9000 的整数，如 WARP "
                        + "常用 1280）")
                }
                dict["mtu"] = mtu
            }
            if masqueMode == "warp" {
                try fillWarpMasqueConfig(
                    node: node, dict: &dict)
                try rejectUnknownOptions(
                    node: node,
                    allowed: commonAllowed.union([
                        "mode", "private-key",
                        "endpoint-public-key", "self-ip",
                        "self-ip-v6", "mtu",
                        "underlying-proxy",
                    ]).union(shadowTLSOptions))
                break
            }
            // 通用模式写了 WARP 专有参数多半是漏了
            // mode=warp：明确指出，不静默忽略私钥等
            // 参数按通用模式连。
            for key in ["private-key", "endpoint-public-key",
                        "self-ip", "self-ip-v6"]
            where !(node.option(key) ?? "")
                .trimmingCharacters(in: .whitespaces)
                .isEmpty {
                throw Upstream.UpstreamError.badNode(
                    "masque 节点 \(node.name) 参数 \(key) "
                    + "仅 Cloudflare WARP 模式可用，请加 "
                    + "mode=warp，或删掉该参数走通用模式")
            }
            let masqueUsername = node.username
                ?? node.option("username") ?? ""
            dict["username"] = masqueUsername
            dict["password"] = node.password
                ?? node.option("password") ?? ""
            if masqueUsername.contains(":") {
                throw Upstream.UpstreamError.badNode(
                    "masque 节点 \(node.name) username 不得含冒号"
                    + "（HTTP Basic 认证限制）")
            }
            // port-hopping：分号分隔单端口与范围
            // （5000;5001-5003;6000），严格解析，非法项
            // 明确报错不静默丢弃；展开后去重。
            if let hopping = node.option("port-hopping")?
                .trimmingCharacters(in: .whitespaces),
               !hopping.isEmpty {
                var ports: [Int] = []
                for item in hopping.split(
                    separator: ";", omittingEmptySubsequences: false) {
                    let token = item.trimmingCharacters(
                        in: .whitespaces)
                    if token.contains("-") {
                        let bounds = token.split(
                            separator: "-",
                            omittingEmptySubsequences: false)
                        guard bounds.count == 2,
                              let start = Int(bounds[0].trimmingCharacters(in: .whitespaces)),
                              let end = Int(bounds[1].trimmingCharacters(in: .whitespaces)),
                              (1...65535).contains(start),
                              (1...65535).contains(end),
                              end >= start,
                              end - start < 4096 else {
                            throw Upstream.UpstreamError.badNode(
                                "masque 节点 \(node.name) "
                                + "port-hopping 范围无效：\(token)")
                        }
                        ports.append(contentsOf: start...end)
                    } else {
                        guard let value = Int(token),
                              (1...65535).contains(value) else {
                            throw Upstream.UpstreamError.badNode(
                                "masque 节点 \(node.name) "
                                + "port-hopping 项无效：\(token)")
                        }
                        ports.append(value)
                    }
                }
                guard Set(ports).count == ports.count else {
                    throw Upstream.UpstreamError.badNode(
                        "masque 节点 \(node.name) port-hopping 端口重复")
                }
                dict["port_hopping"] = ports
            }
            if let raw = node.option("port-hopping-interval")?
                .trimmingCharacters(in: .whitespaces),
               !raw.isEmpty {
                guard let interval = Int(raw),
                      (1...7 * 24 * 3600).contains(interval) else {
                    throw Upstream.UpstreamError.badNode(
                        "masque 节点 \(node.name) "
                        + "port-hopping-interval=\(raw) 无效"
                        + "（应为正整数秒）")
                }
                dict["port_hopping_interval"] = interval
            }
            // ECH（QUIC TLS 参数）：ech-config 与
            // ech-config-list 同义。
            let masqueECH = node.option("ech-config-list")
                ?? node.option("ech-config") ?? ""
            dict["ech"] = try (Upstream.parseBoolOption(
                node: node, key: "ech") ?? !masqueECH.isEmpty)
            dict["ech_config_list"] = masqueECH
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
                    "ech", "ech-config", "ech-config-list",
                    // mode/mtu 两模式共用；WARP 专有键
                    // 非空时已在上方明确报错，空值容忍。
                    "mode", "mtu", "private-key",
                    "endpoint-public-key", "self-ip",
                    "self-ip-v6",
                ]).union(shadowTLSOptions))
        case .trusttunnel:
            dict["protocol"] = "trusttunnel"
            try fillTrustTunnelConfig(node: node, dict: &dict,
                                      commonAllowed: commonAllowed)
        case .vless:
            if !isReality(node: node) {
                // 普通 VLESS（Chromium/none 指纹路由）：
                // security/transport/ws 字段同 trojan。
                try rejectTCPECH(node: node)
                dict["protocol"] = "vless"
                guard let uuid = node.option("uuid") ?? node.username,
                      TrojanVLESS.parseUUID(uuid) != nil else {
                    throw Upstream.UpstreamError.badNode(
                        "vless 节点 \(node.name) 缺少有效 uuid")
                }
                dict["uuid"] = uuid
                dict["security"] = (node.option("security") ?? "")
                    .lowercased()
                let transport = (node.option("transport")
                    ?? node.option("type") ?? "tcp").lowercased()
                dict["transport"] = transport
                dict["ws_path"] = node.option("ws-path")
                    ?? node.option("path") ?? ""
                dict["ws_host"] = node.option("host") ?? ""
                dict["flow"] = (node.option("flow") ?? "")
                    .trimmingCharacters(in: .whitespaces).lowercased()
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
                // ML-DSA 公钥无 REALITY 时明确报错。
                if !(try realityMLDSA65Verify(node: node)).isEmpty {
                    throw Upstream.UpstreamError.badNode(
                        "vless 节点 \(node.name) "
                        + "reality-mldsa65-verify 需配合 "
                        + "reality-public-key")
                }
                try rejectUnknownOptions(
                    node: node,
                    allowed: commonAllowed.union([
                        "uuid", "security", "transport", "type", "ws",
                        "ws-path", "path", "host", "grpc",
                        "grpc-service-name", "service-name",
                        "servicename", "mode", "multi-mode",
                        "multimode", "compression",
                        "grpc-compression", "udp", "underlying-proxy",
                        "encryption", "flow", "tls",
                        "reality-mldsa65-verify", "mldsa65-verify",
                        "pqv",
                    ]).union(shadowTLSOptions))
                break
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
            dict["reality_pbk"] = try realityPublicKey(node: node)
            dict["reality_sid"] = try realityShortID(node: node)
            dict["reality_spx"] = node.option("spx") ?? ""
            dict["reality_fp"] = (node.option("fp") ?? "").lowercased()
            let mldsaVerify = try realityMLDSA65Verify(node: node)
            if !mldsaVerify.isEmpty {
                dict["reality_mldsa65_verify"] = mldsaVerify
            }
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
                "reality-public-key", "reality-short-id",
                "reality-mldsa65-verify", "mldsa65-verify", "pqv",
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
            try rejectTCPECH(node: node)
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
            try rejectTCPECH(node: node)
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
            try rejectTCPECH(node: node)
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
            let naiveTransport = (node.option("transport")
                ?? "").lowercased()
            dict["transport"] = naiveTransport
            dict["naive_padding"] = try Upstream.parseBoolOption(
                node: node, key: "padding") ?? true
            if naiveTransport == "quic" {
                let echConfig = node.option("ech-config-list")
                    ?? node.option("ech-config") ?? ""
                dict["ech"] = try (Upstream.parseBoolOption(
                    node: node, key: "ech") ?? !echConfig.isEmpty)
                dict["ech_config_list"] = echConfig
            } else {
                try rejectTCPECH(node: node)
            }
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "transport", "padding", "underlying-proxy",
                    "ech", "ech-config", "ech-config-list",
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
        case .https, .socks5TLS:
            // Chromium/none 指纹路由的 Rust 实现
            // （chain connect_via + TLS 塑形）。
            try rejectTCPECH(node: node)
            dict["protocol"] = node.kind == .https ? "http" : "socks5"
            dict["tls"] = true
            dict["username"] = node.username
                ?? node.option("username") ?? ""
            dict["password"] = node.password
                ?? node.option("password") ?? ""
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "underlying-proxy", "udp", "udp-relay",
                    "ech", "ech-config", "ech-config-list",
                ]).union(shadowTLSOptions))
        case .shadowquic:
            // Rust JLS 客户端（rust/protocol/src/shadowquic.rs，
            // 已与官方 shadowquic 0.4.16 实测互通，见
            // docs/interop-testing.md）：username/password 为
            // JLS user_iv/user_pwd，sni 为伪装域名（须与服务端
            // jls-upstream 一致；未写时以服务器域名为伪装域名，
            // 服务器为 IP 时必须显式写 sni）。JLS 认证替代证书
            // 校验：pin/预期证书名/指纹/ECH 无从生效，显式拒绝
            // 不静默忽略；skip-cert-verify 同理无作用但为导入
            // 兼容放行（JLS 本就不校验伪装站点证书）。
            dict["protocol"] = "shadowquic"
            guard let username = (node.username
                    ?? node.option("username"))?
                    .trimmingCharacters(in: .whitespaces),
                  !username.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "shadowquic 节点 \(node.name) 缺少 username"
                    + "（JLS user_iv）")
            }
            guard let password = node.password
                    ?? node.option("password"), !password.isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "shadowquic 节点 \(node.name) 缺少 password"
                    + "（JLS user_pwd）")
            }
            dict["username"] = username
            dict["password"] = password
            let sni = (node.option("sni") ?? "")
                .trimmingCharacters(in: .whitespaces)
            guard sni.lowercased() != "off" else {
                throw Upstream.UpstreamError.badNode(
                    "shadowquic 节点 \(node.name) 不支持 sni=off"
                    + "（SNI 是 JLS 伪装域名，必填）")
            }
            let effectiveSNI = sni.isEmpty ? host : sni
            guard isValidShadowSNI(effectiveSNI) else {
                throw Upstream.UpstreamError.badNode(
                    "shadowquic 节点 \(node.name) SNI "
                    + "\(effectiveSNI) 不是伪装域名（须为域名"
                    + "且与服务端 jls-upstream 一致；服务器为 "
                    + "IP 时请显式写 sni=伪装域名）")
            }
            dict["sni"] = effectiveSNI
            for key in ["server-cert-verify-name", "vcn",
                        "server-cert-fingerprint-sha256",
                        "pinsha256", "pin-sha256", "pinSHA256",
                        "pcs", "client-fingerprint", "fp",
                        "ech", "ech-config", "ech-config-list"] {
                // ech=false / client-fingerprint=auto 为
                // 缺省语义，放行；其余显式值拒绝。
                let rawValue = (node.option(key) ?? "")
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                let isDefault = rawValue.isEmpty
                    || (key.hasPrefix("ech")
                        && ["false", "0", "no", "off"]
                            .contains(rawValue))
                    || (key == "client-fingerprint"
                        && rawValue == "auto")
                if !isDefault {
                    throw Upstream.UpstreamError.badNode(
                        "shadowquic 节点 \(node.name) 参数 "
                        + "\(key) 不适用（JLS 认证替代证书校验，"
                        + "无 pin/预期证书名/指纹/ECH 语义），"
                        + "请移除")
                }
            }
            // zero-rtt：PSK 票据恢复 + 0-RTT early data
            // （Rust shadowquic.rs；无票据回退 1-RTT）。
            dict["zero_rtt"] = try aliasedBoolOption(
                node: node,
                keys: ["zero-rtt", "zero_rtt", "reduce-rtt"],
                label: "zero-rtt") ?? false
            dict["udp_over_stream"] = try aliasedBoolOption(
                node: node,
                keys: ["udp-over-stream", "udp_over_stream",
                       "over-stream", "over_stream"],
                label: "udp-over-stream") ?? false
            if let cc = node.option("cc")
                ?? node.option("congestion-controller")
                ?? node.option("congestion-control")
                ?? node.option("congestion_control"),
               !cc.trimmingCharacters(in: .whitespaces).isEmpty {
                // mihomo 值集 cubic/new_reno/bbr；Rust 通用
                // cc 校验只认 reno，new_reno 在此归一。
                let normalized = cc.trimmingCharacters(
                    in: .whitespaces).lowercased()
                guard ["cubic", "bbr", "reno", "new_reno"]
                    .contains(normalized) else {
                    throw Upstream.UpstreamError.badNode(
                        "shadowquic 节点 \(node.name) "
                        + "congestion-control=\(normalized) "
                        + "不支持（cubic/bbr/reno）")
                }
                dict["cc"] = normalized == "new_reno"
                    ? "reno" : normalized
            }
            try rejectUnknownOptions(
                node: node,
                allowed: commonAllowed.union([
                    "udp-over-stream", "udp_over_stream",
                    "over-stream", "over_stream",
                    "zero-rtt", "zero_rtt", "reduce-rtt",
                    "cc", "congestion-controller",
                    "congestion-control", "congestion_control",
                    "underlying-proxy",
                ]))
        default:
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) 类型 \(node.kind.rawValue) 不是 Rust 协议")
        }
        // underlying-proxy 链式：TCP 型 Rust 协议（snell/
        // trusttunnel/REALITY 等）经 Rust chain 建连，前置节点
        // 递归序列化为嵌套 NodeConfig（masque 前置含通用
        // CONNECT 与 WARP CONNECT-IP 内层 TCP，如
        // US02 underlying-proxy=WARP；hy2/tuic/WireGuard/
        // Tailscale 前置经 Rust front 引擎内层栈）；
        // QUIC/WireGuard/ShadowQUIC 主节点的数据报经前置
        // UDP 中继（socks5/ss/ssr/masque 通用与 WARP/
        // hy2/tuic/WireGuard/Tailscale/shadowquic，Rust chain
        // open_udp_relay_socket）。Tailscale 主节点（及 TS
        // 前置自身 underlying）无中继面、
        // WG listen-port 前置明确报错（见
        // rejectUnknownOptions 与 underlyingDict）。
        if let underlyingName = node.option("underlying-proxy")?
            .trimmingCharacters(in: .whitespaces),
           !underlyingName.isEmpty,
           underlyingName.uppercased() != "DIRECT" {
            guard depth < 4 else {
                throw Upstream.UpstreamError.badNode(
                    "underlying-proxy 链过深/成环（节点 \(node.name)）")
            }
            // 内置直连类上一跳（CELLULAR/CELLULAR-ONLY/
            // HYBRID/NO-HYBRID）：不嵌套 underlying，
            // 接口语义直接映射到本节点 bind_*（TCP 拨号
            // 与 WG/TS/QUIC 的 UDP socket 共用）；组名
            // 首成员为内置策略时同理。
            if let builtin = builtinDirectNode(
                named: underlyingName)
                ?? Upstream.underlyingCandidates(
                    named: underlyingName).first.flatMap({
                        $0.kind == .direct ? $0 : nil
                    }) {
                try fillBindFields(node: builtin, dict: &dict,
                                   override: true)
                return dict
            }
            // underlying-proxy 可写组名：配置序列化取首个
            // 成员（校验/UDP 用）；TCP 建连时 connectTCP
            // 按成员序逐个尝试，上一跳握手中断换下一成员
            // 重试最多 2 次。
            guard let underlying = Upstream
                .underlyingCandidates(named: underlyingName).first
            else {
                throw Upstream.UpstreamError.badNode(
                    "underlying-proxy=\(underlyingName) 节点/组不存在"
                    + "或组无可用成员（节点 \(node.name)）")
            }
            // 主节点分两类（与 Rust validate_config 同口径）：
            // TCP 型经 chain 字节流建连，前置范围由
            // underlyingDict 把关；UDP 型（QUIC/WireGuard/
            // ShadowQUIC/naive+quic/trusttunnel http3）
            // 数据报经前置 UDP 中继面，前置支持
            // socks5/ss/ssr/masque（通用与 WARP）/hy2/
            // tuic/WireGuard/Tailscale/shadowquic，其余明确报错，
            // 不静默直连。
            let tcpChainMains: [ProxyNode.Kind] = [
                .snell, .trusttunnel, .vless, .ss, .trojan,
                .vmess, .anytls, .h2Connect, .ssh, .ssr,
            ]
            let naiveQUIC = node.kind == .naive
                && (node.option("transport") ?? "")
                    .lowercased() == "quic"
            let trusttunnelH3 = node.kind == .trusttunnel
                && (["http3", "h3"].contains(
                        (node.option("protocol")
                            ?? node.option("upstream-protocol")
                            ?? "").lowercased())
                    || ["true", "1", "yes"].contains(
                        (node.option("h3") ?? "").lowercased()))
            let udpRelayMain = [
                ProxyNode.Kind.hysteria2, .tuic, .masque,
                .shadowquic, .wireguard,
            ].contains(node.kind) || naiveQUIC || trusttunnelH3
            if udpRelayMain {
                guard [.socks5, .ss, .ssr, .masque,
                       .hysteria2, .tuic, .wireguard,
                       .tailscale, .shadowquic]
                    .contains(underlying.kind)
                else {
                    throw Upstream.UpstreamError.badNode(
                        "\(node.kind.rawValue) 节点 \(node.name) "
                        + "underlying-proxy 前置 "
                        + "\(underlying.name)（\(underlying.kind.rawValue)）"
                        + "的 UDP 中继未实现（已实现 "
                        + "socks5/ss/ssr/masque 通用与 WARP/"
                        + "hy2/tuic/WireGuard/Tailscale/shadowquic 前置），"
                        + "不静默直连")
                }
            } else if node.kind == .naive && !naiveQUIC {
                // naive https 传输为 TCP 型 chain 主节点。
            } else if !tcpChainMains.contains(node.kind) {
                throw Upstream.UpstreamError.badNode(
                    "\(node.kind.rawValue) 节点 \(node.name) "
                    + "underlying-proxy 前置链式未实现（"
                    + "CELLULAR/CELLULAR-ONLY 上一跳可用）")
            }
            dict["underlying"] = try underlyingDict(
                node: underlying, depth: depth + 1,
                mainNode: node)
        }
        return dict
    }

    /// 内置直连类策略（可作 underlying-proxy 上一跳）。
    static func builtinDirectNode(named name: String)
        -> ProxyNode? {
        switch name.trimmingCharacters(in: .whitespaces)
            .uppercased() {
        case "DIRECT": return .direct
        case "CELLULAR": return .cellular
        case "CELLULAR-ONLY": return .cellularOnly
        case "HYBRID": return .hybrid
        case "NO-HYBRID": return .noHybrid
        default: return nil
        }
    }

    /// interface/allow-other-interface -> Rust bind_*
    /// 字段：解析接口当前 IPv4 地址作源绑定；
    /// 偏好语义（CELLULAR）bind_fallback=true，
    /// 必需语义（CELLULAR-ONLY）bind_required=true
    /// （接口无地址时 Rust 报错不直连）。
    /// override=true 时上一跳接口覆盖节点自身设置。
    private static func fillBindFields(
        node: ProxyNode, dict: inout [String: Any],
        override: Bool = false) throws {
        let preference = NetworkInterfacePolicy
            .interfacePreference(nodeOptions: node.options)
        switch preference {
        case .any:
            if override {
                dict.removeValue(forKey: "bind_ip")
                dict.removeValue(forKey: "bind_fallback")
                dict.removeValue(forKey: "bind_required")
            }
        case .preferred(let interface):
            dict["bind_ip"] = NetworkInterfacePolicy
                .localInterfaceAddress(interface) ?? ""
            dict["bind_fallback"] = true
            dict["bind_required"] = false
        case .required(let interface):
            dict["bind_ip"] = NetworkInterfacePolicy
                .localInterfaceAddress(interface) ?? ""
            dict["bind_fallback"] = false
            dict["bind_required"] = true
        }
    }

    /// 前置节点序列化：socks5/http/snell/trusttunnel/
    /// REALITY/masque（通用 CONNECT 与 WARP）/hy2/tuic/
    /// WireGuard/Tailscale/shadowquic 可作 Rust chain 前置（TCP
    /// 链式与 UDP 中继，见 Rust chain/front）；
    /// WG listen-port 前置明确报错，
    /// TS 前置自身 underlying 由 configDict 明确拒绝，
    /// 失败均带「前置」。前置自身再带
    /// underlying-proxy 时递归嵌套（深度由 configDict
    /// 的 depth 把关，socks5/http 在此显式递归，不
    /// 静默丢弃上一跳）。
    private static func underlyingDict(node: ProxyNode, depth: Int,
                                       mainNode: ProxyNode) throws
        -> [String: Any] {
        switch node.kind {
        case .direct:
            // CELLULAR 等直连类上一跳（组展开成员）：
            // Rust chain 以 bind_* 语义直连目标。
            var dict: [String: Any] = ["protocol": "direct"]
            try fillBindFields(node: node, dict: &dict,
                               override: true)
            if let nested = node.option("underlying-proxy"),
               !nested.isEmpty,
               nested.uppercased() != "DIRECT" {
                guard let next = Upstream
                    .underlyingCandidates(named: nested).first
                else {
                    throw Upstream.UpstreamError.badNode(
                        "underlying-proxy=\(nested) 节点/组不存在"
                        + "（节点 \(mainNode.name)）")
                }
                dict["underlying"] = try underlyingDict(
                    node: next, depth: depth + 1,
                    mainNode: mainNode)
            }
            return dict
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
            if let nested = node.option("underlying-proxy")?
                .trimmingCharacters(in: .whitespaces),
               !nested.isEmpty,
               nested.uppercased() != "DIRECT" {
                guard depth < 4 else {
                    throw Upstream.UpstreamError.badNode(
                        "underlying-proxy 链过深/成环"
                        + "（节点 \(mainNode.name)）")
                }
                if let builtin = builtinDirectNode(named: nested) {
                    var directDict: [String: Any] = [
                        "protocol": "direct",
                    ]
                    try fillBindFields(
                        node: builtin, dict: &directDict,
                        override: true)
                    dict["underlying"] = directDict
                } else {
                    guard let next = Upstream
                        .underlyingCandidates(named: nested).first
                    else {
                        throw Upstream.UpstreamError.badNode(
                            "underlying-proxy=\(nested) 节点/组不存在"
                            + "（节点 \(mainNode.name)）")
                    }
                    dict["underlying"] = try underlyingDict(
                        node: next, depth: depth + 1,
                        mainNode: mainNode)
                }
            }
            return dict
        case .snell, .trusttunnel, .ss, .trojan, .vmess,
             .anytls, .h2Connect, .naive, .ssh, .ssr, .masque,
             .hysteria2, .tuic, .tailscale, .shadowquic:
            // masque 前置：通用 CONNECT / WARP CONNECT-IP
            // 均经 configDict 序列化（含其自身 underlying
            // 嵌套与 WARP 字段校验，私钥只进 dict）。
            // hy2/tuic/Tailscale 前置同经 configDict（含
            // 其自身 underlying 嵌套校验；TS 前置自身
            // underlying 在 rejectUnknownOptions 明确
            // 拒绝，失败带「前置」）。
            return try configDict(node: node, depth: depth)
        case .wireguard:
            // WG listen-port 服务端模式无主动握手面，
            // 不能作前置（与 Rust validate_config 同
            // 口径）；客户端模式经 configDict 序列化。
            if (Int(node.option("wg-listen-port") ?? "") ?? 0)
                != 0 {
                throw Upstream.UpstreamError.badNode(
                    "underlying-proxy 前置 WireGuard 节点 "
                    + "\(node.name) 为 listen-port 服务端模式，"
                    + "不能作前置（请去掉 listen-port 或改用"
                    + "客户端节点，节点 \(mainNode.name)）")
            }
            return try configDict(node: node, depth: depth)
        case .vless where isReality(node: node):
            return try configDict(node: node, depth: depth)
        default:
            // 未支持的前置类型明确拒绝，不静默直连。
            throw Upstream.UpstreamError.badNode(
                "underlying-proxy 前置节点 \(node.name)"
                + "（\(node.kind.rawValue)）链式未实现"
                + "（节点 \(mainNode.name)；支持 socks5/http/"
                + "snell/trusttunnel/ss/trojan/vmess/REALITY/"
                + "masque 通用/WARP/hy2/tuic/WireGuard/"
                + "Tailscale/shadowquic 前置）")
        }
    }


    /// MASQUE WARP 模式（mode=warp）options -> Rust
    /// NodeConfig：masque_mode / endpoint_pub_key 为
    /// WARP 新字段，private_key / self_ip / self_ip_v6
    /// 与 host / port / sni / mtu 复用既有字段。
    /// 认证靠设备私钥签名 + endpoint 公钥钉扎，
    /// username/password 不用；通用模式专有参数
    /// （port-hopping/ECH/证书 pin 等）写了明确报错，
    /// 不静默忽略。私钥只进 dict，不进错误信息。
    private static func fillWarpMasqueConfig(
        node: ProxyNode, dict: inout [String: Any]) throws {
        func option(_ key: String) -> String {
            (node.option(key) ?? "")
                .trimmingCharacters(in: .whitespaces)
        }
        let username = node.username ?? option("username")
        let password = node.password ?? option("password")
        if !username.isEmpty || !password.isEmpty {
            throw Upstream.UpstreamError.badNode(
                "masque WARP 节点 \(node.name) 不用 "
                + "username/password（靠设备私钥认证），"
                + "请删掉账号密码；要用账号密码请去掉 mode=warp")
        }
        // 通用 CONNECT-UDP 专有参数与 WARP 不兼容：
        // endpoint 固定、证书靠公钥钉扎、ALPN 固定 h3。
        for key in ["port-hopping", "port-hopping-interval",
                    "ech-config", "ech-config-list", "path",
                    "server-cert-verify-name", "vcn",
                    "server-cert-fingerprint-sha256",
                    "pinsha256", "pin-sha256", "pinSHA256",
                    "pcs"]
        where !option(key).isEmpty {
            throw Upstream.UpstreamError.badNode(
                "masque WARP 节点 \(node.name) 参数 \(key) "
                + "不适用于 WARP 模式（endpoint 与证书由 "
                + "endpoint-public-key 钉扎），请删掉该参数")
        }
        if node.boolOption("ech") {
            throw Upstream.UpstreamError.badNode(
                "masque WARP 节点 \(node.name) 不支持 ech，"
                + "请删掉 ech 参数")
        }
        if dict["skip_cert_verify"] as? Bool == true {
            throw Upstream.UpstreamError.badNode(
                "masque WARP 节点 \(node.name) 不能开 "
                + "skip-cert-verify（证书靠 endpoint 公钥"
                + "钉扎校验），请关掉该开关")
        }
        let alpn = option("alpn").lowercased()
        if !alpn.isEmpty, alpn != "h3" {
            throw Upstream.UpstreamError.badNode(
                "masque WARP 节点 \(node.name) alpn 固定为 "
                + "h3，请删掉 alpn 或改成 h3")
        }
        let privateKey = option("private-key")
        let endpointPublicKey = option("endpoint-public-key")
        let selfIPv4 = option("self-ip")
        let selfIPv6 = option("self-ip-v6")
        if let error = WarpMasque.validationError(
            privateKey: privateKey,
            endpointPublicKey: endpointPublicKey,
            selfIPv4: selfIPv4, selfIPv6: selfIPv6) {
            throw Upstream.UpstreamError.badNode(
                "masque WARP 节点 \(node.name)：\(error)")
        }
        // SNI 缺省官方域名；WARP 必须发 SNI 选站，
        // sni=off 明确报错不静默改义。
        let sni = (dict["sni"] as? String ?? "")
            .trimmingCharacters(in: .whitespaces)
        if sni.lowercased() == "off" {
            throw Upstream.UpstreamError.badNode(
                "masque WARP 节点 \(node.name) sni 不能填 "
                + "off（需发 SNI 选站，默认 "
                + "\(WarpMasque.defaultSNI)）")
        }
        dict["sni"] = sni.isEmpty ? WarpMasque.defaultSNI : sni
        dict["masque_mode"] = "warp"
        dict["private_key"] = WarpMasque.normalizedBase64(
            privateKey) ?? privateKey
        dict["endpoint_pub_key"] = WarpMasque
            .normalizedBase64(endpointPublicKey)
            ?? endpointPublicKey
        dict["self_ip"] = selfIPv4
        dict["self_ip_v6"] = selfIPv6
        dict["username"] = ""
        dict["password"] = ""
        dict["ech"] = false
        dict["ech_config_list"] = ""
    }

    /// WireGuard 节点 options（wg-* 前缀，段合并/内联/URI 同形）
    /// -> Rust NodeConfig 字段。未知段键/peer 字段明确报错；
    /// allow-peer-access/listen-port 已接线传 Rust；
    /// prefer-ipv6 已接线传 Rust；Keystore 私钥已接线。
    private static func fillWireGuardConfig(
        node: ProxyNode, dict: inout [String: Any]) throws {
        let allowed: Set<String> = [
            "section-name", "test-url", "test-timeout", "udp-relay",
            "underlying-proxy",
            "block-quic", "interface", "allow-other-interface",
            "hybrid", "dns-follow-interface", "no-error-alert",
            "tfo", "tos", "ecn", "test-udp", "ip-version",
            "wg-private-key", "wg-self-ip", "wg-self-ip-v6",
            "wg-dns-server", "wg-mtu", "wg-peers",
            // 以下段键已接线传 Rust（allow-peer-access/
            // listen-port/prefer-ipv6 等）。
            "wg-allow-peer-access", "wg-accept-incoming",
            "wg-listen-port", "wg-prefer-ipv6",
            "wg-peer-passthrough-ports",
            "wg-private-key-keystore-name",
        ]
        try rejectUnknownOptions(node: node, allowed: allowed)
        // underlying-proxy：WG 数据报经前置 UDP 中继面
        // （socks5/ss/ssr/masque 通用与 WARP/hy2/tuic/
        // WireGuard/Tailscale，Rust chain open_udp_relay_socket；
        // CELLULAR/CELLULAR-ONLY 上一跳走 bind_* 接口
        // 绑定）。嵌套序列化与前置类型校验在 configDict
        // 尾部统一处理，无 UDP 中继面的前置明确报错，
        // 不静默直连 endpoint。
        // allow-peer-access（peer 访问本机服务）与
        // accept-incoming（peer 入站按 [Rule] 处理）
        // 为两个独立开关，不再合并。
        dict["wg_allow_peer_access"] =
            try Upstream.parseBoolOption(
                node: node, key: "wg-allow-peer-access") ?? false
        dict["wg_accept_incoming"] =
            try Upstream.parseBoolOption(
                node: node, key: "wg-accept-incoming") ?? false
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
                if !values.contains(value) {
                    values.append(value)
                }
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
        // prefer-ipv6（段键或通用 ip-version=prefer-ipv6/
        // v6-only）：endpoint 域名解析优先 IPv6 结果、
        // 隧道 DNS 在配了 self-ip-v6 时优先查 AAAA；
        // 无 IPv6 结果回退 IPv4（偏好语义，Rust 侧
        // wireguard::pick_addr）。
        let ipVersion = (node.option("ip-version") ?? "")
            .lowercased()
        dict["prefer_ipv6"] = node.boolOption("wg-prefer-ipv6")
            || ipVersion == "prefer-ipv6"
            || ipVersion == "v6-only"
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
    /// Tailscale 空闲超时（秒）解析：新名 idle-timeout
    /// 优先，旧名 idle-keepalive 兼容；空/0/-1 = 不回收
    /// 返回 0；非整数或小于 -1 明确报错。
    static func tailscaleIdleTimeout(node: ProxyNode) throws -> Int {
        func parse(_ key: String) throws -> Int? {
            guard let raw = node.option(key)?
                .trimmingCharacters(in: .whitespaces),
                  !raw.isEmpty else { return nil }
            guard let value = Int(raw), value >= -1 else {
                throw Upstream.UpstreamError.badNode(
                    "tailscale 节点 \(node.name) "
                    + "\(key.dropFirst(3))=\(raw) 无效"
                    + "（应为秒数，0/-1 表示不回收）")
            }
            return max(0, value)
        }
        let current = try parse("ts-idle-timeout")
        let legacy = try parse("ts-idle-keepalive")
        if let current, let legacy, current != legacy {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) idle-timeout 与"
                + "旧名 idle-keepalive 不一致"
                + "（\(current) vs \(legacy)），请只保留 idle-timeout")
        }
        return current ?? legacy ?? 0
    }

    private static func fillTailscaleConfig(
        node: ProxyNode, dict: inout [String: Any]) throws {
        let allowed: Set<String> = [
            "section-name", "test-url", "test-timeout", "udp-relay",
            "underlying-proxy", "interface", "block-quic", "ip-version",
            "allow-other-interface", "hybrid",
            "dns-follow-interface", "no-error-alert",
            "tfo", "tos", "ecn", "test-udp",
            "ts-auth-key", "ts-control-url", "ts-hostname",
            "ts-accept-routes", "ts-accept-dns", "ts-exit-node", "ts-derp-only",
            "ts-dns-server", "ts-mtu", "ts-prefer-ipv6",
            "ts-listen-port", "ts-ephemeral", "ts-tags",
            "ts-machine-key", "ts-node-key", "ts-disco-key",
            // 已知但未实现，单独报错说明。
            "ts-interactive-login", "ts-allow-peer-access",
            "ts-accept-incoming", "ts-advertise-exit-node",
            "ts-advertise-routes", "ts-auto-add-magic-dns-rule",
            "ts-magic-dns-short-name", "ts-idle-timeout",
            // 旧名兼容：idle-keepalive 已更名 idle-timeout。
            "ts-idle-keepalive",
            "ts-peer-passthrough-ports",
            // Ponte DEVICE: 派生节点内部标记（Core/Ponte.swift）。
            "ponte-device", "ponte-carrier",
        ]
        try rejectUnknownOptions(node: node, allowed: allowed)
        if let underlying = node.option("underlying-proxy"),
           !underlying.isEmpty,
           builtinDirectNode(named: underlying) == nil {
            throw Upstream.UpstreamError.badNode(
                "tailscale 节点 \(node.name) underlying-proxy=\(underlying) "
                + "未实现（控制面/DERP 只能直连，"
                + "CELLULAR/CELLULAR-ONLY 上一跳可用）")
        }
        // interface= 已映射 bind_*（直连 UDP socket
        // 源绑定；控制面 TCP 经系统默认路由）。
        let interactiveLogin = node.boolOption("ts-interactive-login")
        // allow-peer-access / advertise-exit-node /
        // advertise-routes 已接线（Rust 入站 TCP 转发 +
        // Hostinfo RoutableIPs；UDP exit 转发未实现）。
        dict["allow_peer_access"] =
            try Upstream.parseBoolOption(
                node: node, key: "ts-allow-peer-access") ?? false
        dict["accept_incoming"] =
            try Upstream.parseBoolOption(
                node: node, key: "ts-accept-incoming") ?? false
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
        // 空闲超时 idle-timeout（秒）：引擎无活动超过该
        // 时长后自动停机回收，下次连接重建；0/-1 = 不回收
        // （常驻）。旧名 idle-keepalive 兼容同义，两者同
        // 写且不一致时明确报错，不静默取一。
        let idleTimeout = try tailscaleIdleTimeout(node: node)
        if idleTimeout > 0 {
            dict["ts_idle_timeout"] = idleTimeout
        }
        if let ports = node.option("ts-peer-passthrough-ports"),
           !ports.isEmpty {
            var values: [Int] = []
            for part in ports.split(separator: ",") {
                let text = part.trimmingCharacters(
                    in: .whitespaces)
                guard let value = Int(text),
                      (1...65535).contains(value) else {
                    throw Upstream.UpstreamError.badNode(
                        "tailscale 节点 \(node.name) "
                        + "peer-passthrough-ports 无效：\(text)")
                }
                if !values.contains(value) {
                    values.append(value)
                }
            }
            dict["peer_ports"] = values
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
        // accept-dns 官方默认开：未写即开，显式 false 才关。
        dict["accept_dns"] = try Upstream.parseBoolOption(
            node: node, key: "ts-accept-dns") ?? true
        // 状态上报作用域 = 身份存储键，App 据此把
        // 等待授权/已加入状态归属到本节点。
        dict["status_scope"] =
            SharedConfig.tailscaleIdentityStorageKey(
                nodeName: node.option("ponte-carrier") ?? node.name,
                controlURL: controlURL,
                sectionName: sectionName)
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
            "ech", "ech-config", "ech-config-list",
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
        // ECH 仅 http3（QUIC）走 Rust ECH；http2 TCP 类
        // 未实现明确报错。
        let ttECH = node.option("ech-config-list")
            ?? node.option("ech-config") ?? ""
        let ttECHEnabled = try (Upstream.parseBoolOption(
            node: node, key: "ech") ?? !ttECH.isEmpty)
        if ttECHEnabled || !ttECH.isEmpty {
            guard ["http3", "h3"].contains(proto) else {
                throw Upstream.UpstreamError.badNode(
                    "trusttunnel 节点 \(node.name) ech 仅 http3 "
                    + "传输支持（http2 TCP 类 ECH 未实现）")
            }
            dict["ech"] = ttECHEnabled
            dict["ech_config_list"] = ttECH
        }
        if !(node.option("client-random-auth-key") ?? "").isEmpty,
           TLSFingerprint.sniIsOff(node: node) {
            throw Upstream.UpstreamError.badNode(
                "trusttunnel 节点 \(node.name) "
                + "client-random-auth-key 与 sni=off 不能组合"
                + "（派生绑定 SNI）")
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
        // Tailscale 主节点（及 TS 前置自身）underlying
        // 无中继面，明确报错且带「前置」；QUIC/WireGuard
        // 主节点经前置 UDP 中继面（socks5/ss/ssr/masque
        // 通用与 WARP/hy2/tuic/WireGuard/Tailscale）、
        // TCP 型 Rust 协议经 chain 字节流，均在
        // configDict 尾部嵌套处理并校验前置组合，此处
        // 不提前拦截。
        if let underlying = node.option("underlying-proxy"),
           !underlying.isEmpty,
           builtinDirectNode(named: underlying) == nil,
           node.kind == .tailscale {
            throw Upstream.UpstreamError.badNode(
                "\(node.kind.rawValue) 节点 \(node.name) "
                + "underlying-proxy 前置=\(underlying) "
                + "链式未实现（Tailscale 前置自身 underlying "
                + "无中继面，控制面/DERP 只能直连；"
                + "CELLULAR/CELLULAR-ONLY 上一跳可用）")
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
        case .hysteria2, .tuic, .snell, .wireguard, .tailscale, .trusttunnel, .masque, .shadowquic:
            do { _ = try configJSON(node: node) }
            catch { issues.append("\(error)") }
            if let hybrid = node.option("hybrid"),
               !["", "auto", "off", "false"].contains(
                   hybrid.lowercased()) {
                issues.append(
                    "节点 \(node.name) hybrid=\(hybrid) 的 "
                    + "Wi-Fi/蜂窝并用仅 Swift TCP 与 DNS "
                    + "路径生效，\(node.kind.rawValue) 的 "
                    + "Rust 连接不并用（实验性提示）")
            }
            if !isBundled {
                issues.append("节点 \(node.name) 需 RUST_PROTOCOLS_ENABLED=1 "
                    + "构建才可连接（当前构建未编入 Rust 协议库）")
            }
        case .anytls, .h2Connect, .naive, .trojan, .vmess,
             .https, .socks5TLS:
            // TLS 通用参数（指纹/ALPN/SNI=off/预期证书名）
            // 配置期校验；TCP ECH 未实现明确提示。
            do {
                try TLSFingerprint.validateCommon(node: node)
                if node.kind != .naive
                    || (node.option("transport") ?? "")
                        .lowercased() != "quic" {
                    try rejectTCPECH(node: node)
                }
                // 显式 Chromium/none 需 Rust 路径；未编入时提示。
                let fp = TLSFingerprint.rawValue(node: node)
                if ["chromium-155", "none"].contains(fp),
                   !isBundled,
                   [.https, .socks5TLS].contains(node.kind) {
                    issues.append(
                        "节点 \(node.name) client-fingerprint=\(fp) "
                        + "需 Rust 协议库塑形，当前构建未编入")
                }
            } catch { issues.append("\(error)") }
            if hasShadowTLS(node: node) {
                do { _ = try configJSON(node: node) }
                catch { issues.append("\(error)") }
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
        // underlying-proxy 写组名时按成员序逐个尝试：
        // 上一跳（前置）握手中断换下一成员重试最多 2 次；
        // 主节点自身失败不换成员（换前置修不好主节点）。
        let underlyingName = node.option("underlying-proxy")?
            .trimmingCharacters(in: .whitespaces) ?? ""
        let candidates = underlyingName.isEmpty
            || underlyingName.uppercased() == "DIRECT"
            ? []
            : Upstream.underlyingCandidates(named: underlyingName)
        if candidates.count > 1 {
            return try await Upstream.withUnderlyingRetry(
                candidates: candidates,
                shouldRetry: isUnderlyingHopFailure
            ) { candidate, _ in
                let attemptNode = Upstream.node(
                    node, replacingOptions: [
                        "underlying-proxy": candidate.name,
                    ])
                return try await connectTCPOnce(
                    node: attemptNode, targetHost: targetHost,
                    targetPort: targetPort, timeout: timeout)
            }
        }
        return try await connectTCPOnce(
            node: node, targetHost: targetHost,
            targetPort: targetPort, timeout: timeout)
    }

    /// Rust 路径上一跳失败判定：建连/握手失败且消息
    /// 指向前置节点（chain.rs 的「前置」错误）。
    static func isUnderlyingHopFailure(_ error: Error) -> Bool {
        guard Upstream.isUnderlyingHandshakeInterruption(error)
        else { return false }
        let message = "\(error)"
        return message.contains("前置")
            || message.contains("underlying")
    }

    private static func connectTCPOnce(
        node: ProxyNode, targetHost: String,
        targetPort: Int,
        timeout: TimeInterval) async throws -> any ByteStream {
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

    /// WireGuard 握手延迟探活（毫秒）：经引擎发起
    /// 一次握手（已有会话则 rekey 握手）并等 response，
    /// 不依赖 test-url 与隧道内 DNS。无 endpoint 的
    /// 服务端模式 peer 无法主动握手，明确报错。
    static func probeWireGuardHandshake(
        node: ProxyNode, timeout: TimeInterval) async throws
        -> Int {
        guard node.kind == .wireguard else {
            throw Upstream.UpstreamError.badNode(
                "握手探活仅 WireGuard 节点（\(node.name)）")
        }
        let json = try configJSON(node: node)
        guard isCompiledIn else { throw notCompiledError }
        #if RUST_PROTOCOLS_ENABLED
        return try await RustQUICManager.shared
            .probeHandshake(configJSON: json, timeout: timeout)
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
