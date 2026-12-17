import Foundation

// MARK: - Rust 协议库桥接（Vision / Hysteria2 / TUIC，统一 FFI 事件模型）
//
// 架构（docs/architecture.md）：新协议实现在 Rust workspace
// （rust/protocol），与 tun2socks 组装成唯一静态库
// libsurgeclone_rust.a，只链接进 Tunnel Extension。开关
// RUST_PROTOCOLS_ENABLED=1 时编译进（project.yml），默认关：
// 默认构建不依赖 Rust 工具链，相关节点连接时明确报错并说明
// 启用方式，不静默降级。App 进程不链接 Rust 库，故 App 内
// 经代理 HTTP 测速对 hy2/tuic 节点会明确失败（Tunnel 内测速
// 与转发正常）。
//
// FFI 模型与 tun2socks 一致：conn_id 注册 + 单一事件回调
// （Connected/Data/UdpData/Closed/Error/Writable 背压），
// 回调在 Rust runtime 线程触发，只拷贝数据/登记状态。

enum RustProtocols {
    #if RUST_PROTOCOLS_ENABLED
    static let isCompiledIn = true
    #else
    static let isCompiledIn = false
    #endif

    static var notCompiledError: Upstream.UpstreamError {
        .badNode("Rust 协议库未编译进本构建（Vision/Hysteria2/TUIC 需以 "
            + "RUST_PROTOCOLS_ENABLED=1 构建，见 README「Rust 核心」）")
    }

    // MARK: VLESS flow / REALITY 校验

    /// 校验 VLESS flow/security 组合，未知/未实现明确报错。
    /// 返回 flow（空字符串表示无 flow）。
    static func validateVLESS(node: ProxyNode) throws -> String {
        let flow = (node.option("flow") ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        let security = (node.option("security") ?? "").lowercased()
        let transport = (node.option("transport")
            ?? node.option("type") ?? "tcp").lowercased()

        if security == "reality" || node.boolOption("reality") {
            // REALITY 参数先校验（pbk/sid/sni），再明确报错未实现，
            // 不当普通 TLS 静默降级。原语已在 Rust 实现并测试，
            // 完整握手卡点见 rust/protocol/src/reality.rs。
            try validateRealityParams(node: node)
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 完整握手未实现（节点 \(node.name)）："
                + "系统 TLS 与 rustls 均不暴露自选 X25519 key_share + "
                + "session_id 密封 + 自定义证书校验，需自研 TLS 1.3 "
                + "客户端栈，未经真实服务端互通验证前不启用；"
                + "认证原语已在 Rust 实现（见 docs/architecture.md）")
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
            guard isCompiledIn else { throw notCompiledError }
        }
        return flow
    }

    /// REALITY 参数校验：pbk 须 32 字节 base64url、sid 偶数 hex
    /// ≤16、sni 必填、fp 已知指纹名。校验通过后仍由调用方报
    /// 未实现（见 validateVLESS）。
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
    }

    /// VLESS addon protobuf（field 1 = flow）。与 Rust
    /// vision::encode_addon 同格式（Rust 侧有向量测试）。
    static func vlessAddon(flow: String) -> Data {
        guard !flow.isEmpty else { return Data() }
        var out = Data([0x0A, UInt8(flow.utf8.count)])
        out += Data(flow.utf8)
        return out
    }

    // MARK: Hy2 / TUIC 配置 JSON（传 Rust，严格未知字段校验）

    /// 把节点 options 转成 Rust NodeConfig JSON；未知参数明确报错。
    static func configJSON(node: ProxyNode) throws -> String {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) 缺少 host/port")
        }
        var dict: [String: Any] = [
            "host": host,
            "port": port,
            "sni": node.option("sni") ?? "",
            "skip_cert_verify": node.boolOption("skip-cert-verify"),
        ]
        if let alpn = node.option("alpn"), !alpn.isEmpty {
            dict["alpn"] = alpn.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
        }
        // 通用保留参数（不影响协议执行，允许出现）。
        let commonAllowed: Set<String> = [
            "sni", "skip-cert-verify", "alpn", "udp-relay", "test-url",
            "password", "username",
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
                "congestion-controller",
            ])
            try rejectUnknownOptions(node: node, allowed: allowed)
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
            if let down = bandwidthBps(node.option("download-bandwidth")
                                        ?? node.option("down")) {
                dict["down_bps"] = down
            }
            if let up = bandwidthBps(node.option("upload-bandwidth")
                                      ?? node.option("up")) {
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
                ?? node.option("congestion-controller"), !cc.isEmpty {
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
                "disable-sni", "reduce-rtt",
            ])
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
            if node.boolOption("reduce-rtt") {
                throw Upstream.UpstreamError.badNode(
                    "tuic 节点 \(node.name) reduce-rtt（0-RTT）未启用："
                    + "认证 token 依赖 TLS exporter，0-RTT 阶段不可用")
            }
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
                ?? node.option("congestion-controller"), !cc.isEmpty {
                dict["cc"] = cc.lowercased()
            }
        default:
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) 类型 \(node.kind.rawValue) 不是 QUIC 协议")
        }
        let data = try JSONSerialization.data(withJSONObject: dict)
        return String(decoding: data, as: UTF8.self)
    }

    private static func bandwidthBps(_ raw: String?) -> Int? {
        guard let raw, !raw.isEmpty else { return nil }
        // 容忍 "100" / "100 Mbps" / "100Mbps"。
        let number = raw.lowercased()
            .replacingOccurrences(of: "mbps", with: "")
            .trimmingCharacters(in: .whitespaces)
        guard let mbps = Double(number), mbps > 0 else { return nil }
        return Int(mbps * 1_000_000 / 8)
    }

    private static func rejectUnknownOptions(
        node: ProxyNode, allowed: Set<String>) throws {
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
            do { _ = try validateVLESS(node: node) }
            catch {
                // REALITY 未实现在校验期作警告（配置可保存，
                // 连接时明确报错）；参数本身无效作错误由调用方区分。
                issues.append("\(error)")
            }
        case .hysteria2, .tuic:
            do { _ = try configJSON(node: node) }
            catch { issues.append("\(error)") }
            if !isCompiledIn {
                issues.append("节点 \(node.name) 需 RUST_PROTOCOLS_ENABLED=1 "
                    + "构建才可连接（当前构建未编入 Rust 协议库）")
            }
        default:
            break
        }
        return issues
    }

    // MARK: 连接入口

    static func connectTCP(node: ProxyNode, targetHost: String,
                           targetPort: Int,
                           timeout: TimeInterval) async throws
        -> any ByteStream {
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
