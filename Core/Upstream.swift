// 本文件位于 Core/：App 与 Tunnel 共享协议实现（经代理 HTTP 测速
// 需要在 App 进程内也能经 ss/trojan/vless 等节点建连）。
// Tunnel/ 下的同名旧文件已在 project.yml 中排除编译，待手动删除，
// 修改协议实现只改 Core/ 这一份。
import Foundation
import Network
import Security
import CryptoKit
#if canImport(Darwin)
import Darwin
#endif

/// 上游连接建立：直连 TCP / HTTP(S) 代理 CONNECT / SOCKS5 握手 /
/// Shadowsocks AEAD / Trojan / VLESS / VMess（见 Shadowsocks.swift、
/// TrojanVLESS.swift、VMess.swift）。
/// 全部基于 Network.framework 的 NWConnection，对外统一返回 ByteStream；
/// UDP 中继会话（Trojan UDP ASSOCIATE / VLESS cmd=2 / VMess cmd=2）
/// 经 connectUDP 返回 ProxyUDPSession，数据报边界由各协议帧格式保持。

/// 一个固定目标的 UDP 中继会话（UDPRelay 按五元组建一个）。
/// 约定：sendDatagram 一次一个数据报、顺序发送；receiveDatagram
/// 一次返回一个完整数据报（空 Data 是合法的零长数据报），
/// 返回 nil 表示对端正常关闭，协议错误抛错。receive 单消费者。
protocol ProxyUDPSession: AnyObject, Sendable {
    func sendDatagram(_ payload: Data) async throws
    func receiveDatagram() async throws -> Data?
    func cancel()
}

enum Upstream {

    enum UpstreamError: Error, CustomStringConvertible {
        case badNode(String)
        case connectFailed(String)
        case handshakeFailed(String)
        var description: String {
            switch self {
            case .badNode(let m), .connectFailed(let m), .handshakeFailed(let m): return m
            }
        }
    }

    // MARK: - 节点参数校验（Trojan / VLESS / VMess）

    /// 复制节点并替换/删除 options（flow 变体规范化等用）。
    static func node(_ node: ProxyNode,
                     replacingOptions changes: [String: String?]) -> ProxyNode {
        var options = node.options
        for (key, value) in changes {
            if let value { options[key] = value }
            else { options.removeValue(forKey: key) }
        }
        return ProxyNode(name: node.name, kind: node.kind, host: node.host,
                         port: node.port, username: node.username,
                         password: node.password, options: options)
    }

    /// 严格解析布尔选项：缺失/空返回 nil；无法识别的值明确报错，
    /// 不按 false 静默处理（如 udp-relay=maybe、tls=on-off）。
    static func parseBoolOption(node: ProxyNode, key: String) throws -> Bool? {
        guard let raw = node.option(key)?
            .trimmingCharacters(in: .whitespaces).lowercased(),
            !raw.isEmpty else { return nil }
        switch raw {
        case "true", "1", "yes", "on": return true
        case "false", "0", "no", "off": return false
        default:
            throw UpstreamError.badNode(
                "节点 \(node.name) 参数 \(key)=\(raw) 不是布尔值"
                + "（应为 true/false）")
        }
    }

    /// 节点是否中继 UDP：udp-relay（Surge）与 udp（Clash/URI 习惯）
    /// 两个开关都认，冲突或非法值明确报错；缺省开启。
    static func udpRelayEnabled(node: ProxyNode) throws -> Bool {
        let relay = try parseBoolOption(node: node, key: "udp-relay")
        let udp = try parseBoolOption(node: node, key: "udp")
        if let relay, let udp, relay != udp {
            throw UpstreamError.badNode(
                "节点 \(node.name) udp 与 udp-relay 冲突，不静默取一")
        }
        if let value = relay ?? udp { return value }
        // 手册 UDP Relay 表：socks5/socks5-tls/ss/h2-connect
        // 需显式 udp-relay=true（默认 false）；其余支持 UDP 的
        // 协议默认开启。
        switch node.kind {
        case .socks5, .socks5TLS, .ss, .h2Connect:
            return false
        default:
            return true
        }
    }

    /// 通用网络参数值域校验（hybrid/interface/
    /// allow-other-interface/dns-follow-interface）：
    /// 非法值明确报错，不静默当 auto/默认接口。
    static func validateNetworkOptions(node: ProxyNode) throws {
        if let hybrid = node.option("hybrid"),
           !NetworkInterfacePolicy.isValidHybridValue(hybrid) {
            throw UpstreamError.badNode(
                "节点 \(node.name) hybrid=\(hybrid) 无效"
                + "（应为 on/off/auto/wifi-assist）")
        }
        if let interface = node.option("interface"),
           !interface.trimmingCharacters(in: .whitespaces)
               .isEmpty,
           !NetworkInterfacePolicy.isValidInterfaceValue(
               interface) {
            throw UpstreamError.badNode(
                "节点 \(node.name) interface=\(interface) 无效"
                + "（应为 cellular/wifi/wired 或接口名）")
        }
        for key in ["allow-other-interface",
                    "dns-follow-interface"] {
            _ = try parseBoolOption(node: node, key: key)
        }
    }

    /// Trojan/VLESS/VMess 的 options 白名单校验：未知或未实现参数
    /// （如 fp 指纹伪装、ech、interface）明确报错；
    /// underlying-proxy 链式已实现（dial），在白名单内。
    /// 不静默忽略——与 Rust 协议的 rejectUnknownOptions 同一策略。
    /// test-url/test-timeout 为测速元数据，允许出现。
    static func validateStreamNodeOptions(node: ProxyNode) throws {
        let common: Set<String> = [
            "sni", "skip-cert-verify", "alpn", "tls", "security",
            "transport", "type", "ws", "ws-path", "ws-headers",
            "path", "host", "grpc", "grpc-service-name",
            "service-name", "servicename", "mode", "multi-mode",
            "multimode", "udp", "udp-relay", "test-url",
            "test-timeout", "password", "username", "underlying-proxy",
            "client-cert",
            // 通用策略参数（手册）：
            "interface", "allow-other-interface",
            "dns-follow-interface", "no-error-alert", "ip-version",
            "hybrid", "tfo", "tos", "ecn", "block-quic", "test-udp",
            // TLS 参数（手册）：
            "server-cert-verify-name", "vcn",
            "server-cert-fingerprint-sha256", "pinsha256",
            "pinSHA256", "pcs", "client-fingerprint", "fp",
            "ech", "ech-config", "ech-config-list",
            "shadow-tls-password", "shadow-tls-sni",
            "shadow-tls-version",
        ]
        let extra: Set<String>
        switch node.kind {
        case .trojan:
            extra = []
        case .vless:
            extra = ["uuid", "encryption", "flow", "reality",
                     "pbk", "sid", "spx", "fp",
                     "reality-public-key", "reality-short-id",
                     "reality-mldsa65-verify", "mldsa65-verify",
                     "pqv"]
        case .vmess:
            extra = ["uuid", "encrypt-method", "security-cipher",
                     "cipher", "alter-id", "alterid", "aid",
                     "header-type", "vmess-aead"]
        default:
            return
        }
        let allowed = common.union(extra)
        for key in node.options.keys.sorted() where !allowed.contains(key) {
            throw UpstreamError.badNode(
                "节点 \(node.name) 参数 \(key) 未实现"
                + "（\(node.kind.rawValue)），不静默忽略")
        }
        for key in ["tls", "ws", "grpc", "skip-cert-verify",
                    "udp", "udp-relay", "reality",
                    "multi-mode", "multimode"]
        where node.option(key) != nil {
            _ = try parseBoolOption(node: node, key: key)
        }
        // Surge vmess-aead：本实现即 AEAD 模式，true 放行；
        // false 是旧 MD5 认证，未实现明确报错。
        if node.kind == .vmess,
           let aead = try parseBoolOption(node: node,
                                          key: "vmess-aead"),
           !aead {
            throw UpstreamError.badNode(
                "vmess vmess-aead=false 的旧 MD5 认证模式未实现"
                + "（节点 \(node.name)，仅支持 AEAD）")
        }
        // REALITY 专属参数无公钥时多半是配置写错，明确
        // 报错不静默丢弃。fp 例外：普通 TLS VLESS 的 fp
        // 按 client-fingerprint 映射（分享链接语义）。
        if node.kind == .vless, !RustProtocols.isReality(node: node) {
            for key in ["sid", "spx", "reality-short-id",
                        "reality-mldsa65-verify",
                        "mldsa65-verify", "pqv"] {
                if let value = node.option(key), !value.isEmpty {
                    throw UpstreamError.badNode(
                        "节点 \(node.name) 参数 \(key) 仅 REALITY "
                        + "可用（需 reality-public-key）")
                }
            }
        }
        // 指纹/ALPN/SNI/预期证书名通用校验。
        try TLSFingerprint.validateCommon(node: node)
        if let fp = node.option("fp"), !fp.isEmpty,
           !RustProtocols.isReality(node: node),
           TLSFingerprint.mapShareLinkFP(fp) == nil {
            throw UpstreamError.badNode(
                "节点 \(node.name) fp=\(fp) 未知指纹")
        }
        try validateNetworkOptions(node: node)
        // shadow-tls 参数一致性（密码/version/sni/协议组合）。
        try RustProtocols.validateShadowTLS(node: node)
    }

    /// Trojan/VLESS/VMess UDP 建连前的同步校验（options 白名单、
    /// udp 开关、security/encryption/transport、flow 策略、
    /// 必填凭据）：UDPRelay 建会话时先跑，配置错误同步失败
    /// 并限流日志，不为每个数据报反复建会话。connectUDP
    /// 内部同样调用（REALITY 的分派错误在此之后）。
    static func validateUDPNode(node: ProxyNode,
                                targetPort: Int) throws {
        guard (1...65535).contains(targetPort) else {
            throw UpstreamError.badNode("目标端口无效：\(targetPort)")
        }
        try validateStreamNodeOptions(node: node)
        guard try udpRelayEnabled(node: node) else {
            throw UpstreamError.badNode(
                "节点 \(node.name) 配置 udp-relay=false，不中继 UDP")
        }
        if RustProtocols.hasShadowTLS(node: node) {
            throw UpstreamError.badNode(
                "shadow-tls 节点 \(node.name) 不支持 UDP 中继"
                + "（TCP 包装层），请改用 TCP 或去掉 "
                + "shadow-tls-password")
        }
        guard let host = node.host, let port = node.port,
              !host.isEmpty, (1...65535).contains(port) else {
            throw UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        _ = try ProxyTransport.kind(node: node)
        let security = node.option("security")?.lowercased() ?? ""
        switch node.kind {
        case .trojan:
            guard ["", "none", "tls"].contains(security) else {
                throw UpstreamError.badNode(
                    "Trojan security=\(security) 未实现（节点 \(node.name)）")
            }
            guard let password = node.password
                    ?? node.option("password"), !password.isEmpty else {
                throw UpstreamError.badNode(
                    "节点 \(node.name) 缺少 password")
            }
        case .vmess:
            guard ["", "none", "tls"].contains(security) else {
                throw UpstreamError.badNode(
                    "VMess security=\(security) 未实现（节点 \(node.name)）")
            }
            try VMess.validateAlterID(node: node)
            guard let uuidRaw = node.option("uuid") ?? node.username,
                  TrojanVLESS.parseUUID(uuidRaw) != nil else {
                throw UpstreamError.badNode(
                    "节点 \(node.name) 缺少有效 uuid")
            }
            if let headerType = node.option("header-type")?.lowercased(),
               !headerType.isEmpty, headerType != "none" {
                throw UpstreamError.badNode(
                    "vmess header type=\(headerType) 伪装未实现"
                    + "（节点 \(node.name)）")
            }
            _ = try VMess.Security.parse(
                node.option("encrypt-method")
                    ?? node.option("security-cipher")
                    ?? node.option("cipher"))
        case .vless:
            guard ["", "none", "tls", "reality"].contains(security)
            else {
                throw UpstreamError.badNode(
                    "VLESS security=\(security) 未实现（节点 \(node.name)）")
            }
            if let encryption = node.option("encryption")?.lowercased(),
               !["", "none"].contains(encryption) {
                throw UpstreamError.badNode(
                    "VLESS encryption=\(encryption) 未实现"
                    + "（节点 \(node.name)）")
            }
            guard let uuidRaw = node.option("uuid") ?? node.username,
                  TrojanVLESS.parseUUID(uuidRaw) != nil else {
                throw UpstreamError.badNode(
                    "节点 \(node.name) 缺少有效 uuid")
            }
            _ = try TrojanVLESS.validateVLESSUDP(
                node: node, targetPort: targetPort)
        case .h2Connect:
            // CONNECT-UDP（RFC 9298）；udp-relay 需显式
            // true 已由 udpRelayEnabled 把关。
            break
        default:
            throw UpstreamError.badNode(
                "UDP 不支持经 \(node.kind.rawValue) 节点 \(node.name) 转发"
                + "（本入口仅 trojan/vless/vmess/h2-connect）")
        }
    }

    // MARK: - 基础 TCP 连接

    /// 建立 TCP 连接，可选 TLS。
    /// - tlsServerName: SNI（同时用作证书校验名）；为 IP 字面量时不发 SNI，
    ///   校验按连接 host 进行。为 nil 时用系统默认（连接 host）。
    /// - skipCertVerify: 跳过证书校验（Surge skip-cert-verify），慎用。
    /// - tlsALPN: ALPN 协议列表（如 ["h2", "http/1.1"]），空为不设置。
    /// 上游建连/握手统一超时（秒）。NWConnection 自身无连接超时，
    /// 黑洞地址会让 connect 悬挂到系统 TCP 超时（分钟级），必须自加。
    static let connectTimeout: TimeInterval = 15

    // MARK: - underlying-proxy 链式代理

    private static let registryLock = NSLock()
    private static var nodeRegistry: [String: ProxyNode] = [:]
    /// 策略组注册表：underlying-proxy 可写组名，上一跳
    /// 握手中断时按成员序换下一个重试（最多 2 次）。
    private static var groupRegistry: [String: ProxyGroup] = [:]
    /// select 组当前选中（RuleEngine.selections 同步）：
    /// underlying 组展开时选中成员排首位。
    private static var groupSelectionRegistry: [String: String] = [:]
    private static var keystoreProfile = Profile()

    /// 注册当前配置的 [Keystore]，供 client-cert=<name>
    /// 解析客户端证书。RuleEngine 初始化/热重载时调用。
    /// [General]/[SSID Setting] 是否含 multipath 相关
    /// 键（registerKeystore 时算一次）：无关时
    /// applyGenericParams 跳过每连接的 Profile 快照
    /// 拷贝 + effectiveGeneral 解析。
    private static var multipathRelevant = false

    static func registerKeystore(profile: Profile) {
        let relevant = NetworkInterfacePolicy
            .hybridRelevant(profile: profile)
        // 只留实际用到的三段（keystore 查证书/私钥、
        // general+ssidSettings 算 effectiveGeneral）：
        // 此前整份 Profile 静态常驻，节点/组/规则
        // 数组被注册表钉住，引擎热重载后旧表也
        // 无法释放（CoW 共享缓冲被静态引用续命）。
        var slim = Profile()
        slim.general = profile.general
        slim.ssidSettings = profile.ssidSettings
        slim.keystore = profile.keystore
        registryLock.lock()
        keystoreProfile = slim
        multipathRelevant = relevant
        registryLock.unlock()
    }

    static func keystoreProfileSnapshot() -> Profile {
        registryLock.lock(); defer { registryLock.unlock() }
        return keystoreProfile
    }

    /// 节点 client-cert 引用的客户端 identity；未配置返回
    /// nil，配置了却找不到/导入失败抛错（不静默无证书连接，
    /// 否则 mTLS 服务端只会以晦涩的握手失败呈现）。
    static func clientIdentity(for node: ProxyNode)
        throws -> SecIdentity? {
        guard let name = node.option("client-cert")?
            .trimmingCharacters(in: .whitespaces),
              !name.isEmpty else { return nil }
        registryLock.lock()
        let profile = keystoreProfile
        registryLock.unlock()
        guard let identity = Keystore.identity(named: name,
                                               profile: profile)
        else {
            throw UpstreamError.badNode(
                "节点 \(node.name) client-cert=\(name) 在 "
                + "[Keystore] 中不存在或 PKCS#12 导入失败"
                + "（检查 type=p12/base64/password）")
        }
        return identity
    }

    /// RuleEngine 初始化/更新时注册全部节点，供 underlying-proxy
    /// 按名查找前置节点。整表替换（热重载删掉的节点不残留
    /// 作上一跳）；内置策略一并注册，CELLULAR/CELLULAR-ONLY/
    /// HYBRID/NO-HYBRID 可直接作 underlying-proxy 上一跳。
    static func registerNodes(_ nodes: [ProxyNode]) {
        var registry: [String: ProxyNode] = [:]
        for builtin in [ProxyNode.direct, .cellular,
                        .cellularOnly, .hybrid, .noHybrid] {
            registry[builtin.name] = builtin
        }
        for node in nodes { registry[node.name] = node }
        registryLock.lock()
        nodeRegistry = registry
        registryLock.unlock()
    }

    static func registeredNode(named name: String) -> ProxyNode? {
        // 内置策略名大小写不敏感（underlying-proxy=cellular
        // 与 CELLULAR 等价），注册表未初始化时亦可解析。
        switch name.uppercased() {
        case "DIRECT": return .direct
        case "CELLULAR": return .cellular
        case "CELLULAR-ONLY": return .cellularOnly
        case "HYBRID": return .hybrid
        case "NO-HYBRID": return .noHybrid
        case "REJECT": return .reject
        default: break
        }
        registryLock.lock(); defer { registryLock.unlock() }
        return nodeRegistry[name]
    }

    /// WireGuard/Tailscale accept-incoming 入站 TCP 的
    /// 规则处理入口：Tunnel 启动时注册（按 [Rule] 决策
    /// 目的 IP:端口并建连返回上游流）；未注册（App 进程
    /// 或隧道未启动）时入站连接直接关闭，不直连绕过规则。
    typealias InboundRuleHandler =
        @Sendable (String, Int) async throws -> any ByteStream
    private static var inboundRuleHandler: InboundRuleHandler?

    static func registerInboundRuleHandler(
        _ handler: InboundRuleHandler?) {
        registryLock.lock()
        inboundRuleHandler = handler
        registryLock.unlock()
    }

    static func currentInboundRuleHandler()
        -> InboundRuleHandler? {
        registryLock.lock(); defer { registryLock.unlock() }
        return inboundRuleHandler
    }

    /// RuleEngine 初始化/更新时注册全部策略组，供
    /// underlying-proxy=<组名> 展开成员。
    static func registerGroups(_ groups: [ProxyGroup]) {
        registryLock.lock()
        groupRegistry = Dictionary(
            groups.map { ($0.name, $0) },
            uniquingKeysWith: { _, last in last })
        registryLock.unlock()
    }

    /// 同步 select 组当前选中（引擎 selections 变更时）。
    static func registerGroupSelections(
        _ selections: [String: String]) {
        registryLock.lock()
        groupSelectionRegistry = selections
        registryLock.unlock()
    }

    /// underlying-proxy 目标展开为有序候选成员：写节点名
    /// 返回单元素；写组名递归展开成员（嵌套组深度优先，
    /// select 组当前选中排首位、其余按声明序作替补，
    /// 去重保序，REJECT 成员跳过、DIRECT 保留为直连
    /// 候选）；目标不存在/组无可用成员返回空。
    static func underlyingCandidates(named name: String)
        -> [ProxyNode] {
        registryLock.lock()
        let nodes = nodeRegistry
        let groups = groupRegistry
        let selections = groupSelectionRegistry
        registryLock.unlock()
        var result: [ProxyNode] = []
        var seen: Set<String> = []
        func append(_ node: ProxyNode) {
            if seen.insert(node.name).inserted {
                result.append(node)
            }
        }
        func expand(_ member: String, visiting: Set<String>) {
            // 内置策略作上一跳：DIRECT/CELLULAR/
            // CELLULAR-ONLY/HYBRID/NO-HYBRID 均为直连
            // 类候选（接口/并用参数由 connect 直连路径
            // 执行）；REJECT 不作上一跳。
            switch member.uppercased() {
            case "DIRECT": append(.direct); return
            case "CELLULAR": append(.cellular); return
            case "CELLULAR-ONLY":
                append(.cellularOnly); return
            case "HYBRID": append(.hybrid); return
            case "NO-HYBRID": append(.noHybrid); return
            case "REJECT": return
            default: break
            }
            if let node = nodes[member] {
                if node.kind != .reject { append(node) }
                return
            }
            guard let group = groups[member],
                  !visiting.contains(member) else { return }
            var members = group.members
            if group.kind == .select,
               let selected = selections[member] ?? group.selected,
               let index = members.firstIndex(of: selected) {
                members.remove(at: index)
                members.insert(selected, at: 0)
            }
            for child in members {
                expand(child, visiting: visiting.union([member]))
            }
        }
        expand(name, visiting: [])
        return result
    }

    /// underlying-proxy 是否指向策略组（可换成员重试）。
    static func underlyingIsGroup(named name: String) -> Bool {
        registryLock.lock(); defer { registryLock.unlock() }
        return nodeRegistry[name] == nil
            && groupRegistry[name] != nil
    }

    /// 上一跳握手中断判定：建连/握手失败可换成员重试；
    /// 配置错误（badNode）不重试，换成员也修不好。
    /// Rust 路径的上一跳失败同样以 connectFailed/
    /// handshakeFailed 呈现（消息含「前置」）。
    static func isUnderlyingHandshakeInterruption(
        _ error: Error) -> Bool {
        switch error {
        case UpstreamError.connectFailed,
             UpstreamError.handshakeFailed,
             TLSClientStream.TLSError.handshake,
             TLSClientStream.TLSError.io:
            return true
        default:
            // 证书校验失败换成员也无用，不重试。
            return false
        }
    }

    /// underlying-proxy 换成员重试上限（重试次数，
    /// 不含首次尝试；总尝试 = 1 + 2）。
    static let underlyingMaxRetries = 2

    /// 按候选成员依次尝试建连：shouldRetry 判定为真
    /// （上一跳握手中断）且还有替补成员时换下一个，
    /// 最多重试 underlyingMaxRetries 次；其余错误立即
    /// 抛出。attempt 收到候选节点与尝试序号（0 起）。
    static func withUnderlyingRetry<T>(
        candidates: [ProxyNode],
        shouldRetry: (Error) -> Bool
            = Upstream.isUnderlyingHandshakeInterruption,
        attempt: (ProxyNode, Int) async throws -> T
    ) async throws -> T {
        let attempts = Array(
            candidates.prefix(1 + underlyingMaxRetries))
        guard !attempts.isEmpty else {
            throw UpstreamError.badNode("underlying-proxy 无可用成员")
        }
        var lastError: Error?
        for (index, candidate) in attempts.enumerated() {
            if Task.isCancelled { throw CancellationError() }
            do {
                return try await attempt(candidate, index)
            } catch {
                if Task.isCancelled { throw CancellationError() }
                lastError = error
                let hasNext = index + 1 < attempts.count
                guard hasNext, shouldRetry(error) else {
                    throw error
                }
                OrbitLog.warn(
                    .node,
                    "underlying-proxy 成员 \(candidate.name) "
                    + "握手中断（\(error)），换下一成员重试 "
                    + "\(index + 1)/\(underlyingMaxRetries)")
            }
        }
        throw lastError
            ?? UpstreamError.badNode("underlying-proxy 全部成员失败")
    }

    /// 拨号到节点服务器 host:port（可选 TLS）。节点配置
    /// underlying-proxy=<前置节点名> 时先经前置节点建连到
    /// host:port，再在该字节流上叠 TLS（TLSClientStream）；
    /// 前置节点自身也可链式（深度上限 4 防环）。DIRECT/空为直连。
    static func dial(node: ProxyNode, host: String, port: Int,
                     useTLS: Bool = false, tlsServerName: String? = nil,
                     skipCertVerify: Bool = false,
                     tlsALPN: [String] = [],
                     timeout: TimeInterval = connectTimeout,
                     depth: Int = 0) async throws -> any ByteStream {
        // client-cert 只对 TLS 连接有意义；非 TLS 节点配了
        // 也明确报错，避免用户以为 mTLS 已生效。
        let clientIdentity = try clientIdentity(for: node)
        if clientIdentity != nil, !useTLS {
            throw UpstreamError.badNode(
                "节点 \(node.name) 配了 client-cert 但连接不是 "
                + "TLS，客户端证书无处呈现")
        }
        if RustProtocols.hasShadowTLS(node: node) {
            // shadow-tls 由 Rust 自研 TLS 1.3 客户端实现
            // （系统 TLS 无 session_id 注入 API），支持的
            // 节点在 connect() 已分派 Rust、不经本 dial；
            // 走到这里说明协议组合未实现或 Rust 库未编入，
            // 明确报错，不静默直连/丢包装。
            try RustProtocols.validateShadowTLS(node: node)
            guard RustProtocols.isCompiledIn else {
                throw RustProtocols.notCompiledError
            }
            throw UpstreamError.badNode(
                "shadow-tls 节点 \(node.name)"
                + "（\(node.kind.rawValue)）未实现该组合"
                + "（支持 ss/trojan/vmess/snell/trusttunnel/"
                + "VLESS+REALITY 经 Rust），不静默直连")
        }
        // TLS 参数统一解析：指纹/ALPN/SNI=off/预期证书名/
        // pin。Chromium/none 指纹应已路由 Rust 塑形；
        // 走到 Swift 系统 TLS 说明组合未实现（如
        // client-cert + chromium），明确报错不冒充 Apple。
        var sniName: String? = tlsServerName
        var verifyName: String? = nil
        var pinSHA256: String? = nil
        if useTLS {
            try TLSFingerprint.validateCommon(node: node)
            let fingerprint = TLSFingerprint.rawValue(node: node)
            if ["chromium-155", "none"].contains(fingerprint) {
                throw UpstreamError.badNode(
                    "节点 \(node.name) client-fingerprint="
                    + "\(fingerprint) 需 Rust 协议库塑形，"
                    + "当前组合未实现（Swift 系统 TLS 为 "
                    + "Apple 指纹，不冒充）")
            }
            try RustProtocols.rejectTCPECH(node: node)
            if node.option("sni") != nil {
                sniName = TLSFingerprint.sniName(node: node)
            } else if tlsServerName?.lowercased() == "off" {
                sniName = nil
            }
            let explicitVerify = (node.option(
                "server-cert-verify-name") ?? node.option("vcn") ?? "")
                .trimmingCharacters(in: .whitespaces)
            verifyName = explicitVerify.isEmpty
                ? (sniName ?? host) : explicitVerify
            let pinRaw = node.option(
                "server-cert-fingerprint-sha256")
                ?? node.option("pinsha256")
                ?? node.option("pinSHA256")
                ?? node.option("pcs")
            if let pinRaw, !pinRaw.isEmpty {
                pinSHA256 = pinRaw
                    .filter { $0 != ":" && !$0.isWhitespace }
                    .lowercased()
            }
        }
        let underlyingName = node.option("underlying-proxy")?
            .trimmingCharacters(in: .whitespaces) ?? ""
        if underlyingName.isEmpty
            || underlyingName.uppercased() == "DIRECT" {
            // sni=off / 校验名与 SNI 分离 / pin：走明文
            // TCP + SecureTransport，精确控制不发 SNI
            // （NWConnection 无 SNI 时会默认用 endpoint
            // host 作 SNI，无法保证 off）。
            let needsSeparation = useTLS && (
                sniName == nil
                || (verifyName != nil && verifyName != sniName)
                || pinSHA256 != nil)
            if needsSeparation {
                let conn = try await tcpConnect(
                    host: host, port: port, useTLS: false,
                    timeout: timeout, node: node)
                let tls = TLSClientStream(
                    inner: NWConnectionStream(conn),
                    serverName: sniName,
                    skipCertVerify: skipCertVerify,
                    alpn: tlsALPN,
                    clientIdentity: clientIdentity,
                    verifyName: verifyName,
                    pinSHA256: pinSHA256)
                do {
                    try await withHandshakeDeadline(
                        timeout, onTimeout: { tls.cancel() }) {
                        try await tls.handshake()
                    }
                } catch {
                    tls.cancel()
                    throw error
                }
                return tls
            }
            let conn = try await tcpConnect(
                host: host, port: port, useTLS: useTLS,
                tlsServerName: sniName,
                skipCertVerify: skipCertVerify, tlsALPN: tlsALPN,
                clientIdentity: clientIdentity,
                timeout: timeout, node: node)
            return NWConnectionStream(conn)
        }
        guard depth < 4 else {
            throw UpstreamError.badNode(
                "underlying-proxy 链过深/成环（节点 \(node.name)）")
        }
        // underlying-proxy 可写节点名或组名：组名展开为
        // 有序成员，上一跳握手中断自动换下一成员重试，
        // 最多 2 次（单节点无替补，不重试）。
        let candidates = underlyingCandidates(named: underlyingName)
        guard !candidates.isEmpty else {
            throw UpstreamError.badNode(
                "underlying-proxy=\(underlyingName) 节点/组不存在"
                + "或组无可用成员（节点 \(node.name)）")
        }
        return try await withUnderlyingRetry(
            candidates: candidates
        ) { underlying, _ -> any ByteStream in
            switch underlying.kind {
            case .wireguard where (Int(
                underlying.option("wg-listen-port") ?? "") ?? 0) != 0:
                // WireGuard listen-port 服务端模式无主动
                // 握手面，不能作前置（与 Rust 同口径）。
                throw UpstreamError.badNode(
                    "underlying-proxy 前置 WireGuard 节点 "
                    + "\(underlying.name) 为 listen-port 服务端模式，"
                    + "不能作前置（请去掉 listen-port 或改用"
                    + "客户端节点，节点 \(node.name)）")
            case .reject:
                throw UpstreamError.badNode(
                    "underlying-proxy 前置不能为 REJECT"
                    + "（节点 \(node.name)）")
            default:
                // hy2/tuic/WireGuard/Tailscale/shadowquic/masque（通用与
                // WARP）/snell/trusttunnel/REALITY 等前置经
                // Rust 协议库 connectTCP 建连（TCP 链式，
                // 其自身 underlying 在 Rust config 嵌套
                // 处理；TS 前置自身 underlying 由
                // RustProtocols 明确拒绝）。
                break
            }
            let base = try await connect(
                node: underlying, targetHost: host,
                targetPort: port,
                timeout: timeout, depth: depth + 1)
            if !useTLS { return base }
            let tls = TLSClientStream(
                inner: base, serverName: sniName,
                skipCertVerify: skipCertVerify,
                alpn: tlsALPN,
                clientIdentity: clientIdentity,
                verifyName: verifyName,
                pinSHA256: pinSHA256)
            do {
                try await withHandshakeDeadline(
                    timeout, onTimeout: { tls.cancel() }) {
                    try await tls.handshake()
                }
            } catch {
                tls.cancel()
                throw error
            }
            return tls
        }
    }

    /// 当前生效并用模式：节点 hybrid 覆盖 [SSID Setting]
    /// cellular-fallback，再覆盖 [General] all-hybrid/
    /// wifi-assist（裁决见 NetworkInterfacePolicy）。
    /// 配置无相关键且节点未写 hybrid 时免 Profile 快照。
    static func currentHybridMode(node: ProxyNode?)
        -> NetworkInterfacePolicy.HybridMode {
        let nodeOptions = node?.options ?? [:]
        if let hybrid = nodeOptions["hybrid"],
           !hybrid.trimmingCharacters(in: .whitespaces)
               .isEmpty,
           hybrid.lowercased() != "auto" {
            return NetworkInterfacePolicy.hybridMode(
                nodeOptions: nodeOptions, effectiveGeneral: [:])
        }
        registryLock.lock()
        let relevant = multipathRelevant
        registryLock.unlock()
        guard relevant else { return .off }
        let snapshot = NetworkInfoProvider.shared.current()
        let effective = keystoreProfileSnapshot()
            .effectiveGeneral(
                ssid: snapshot.ssid, bssid: snapshot.bssid,
                networkType: snapshot.networkType,
                router: snapshot.primaryRouter)
        return NetworkInterfacePolicy.hybridMode(
            nodeOptions: nodeOptions,
            effectiveGeneral: effective)
    }

    /// interface/hybrid/tos/ecn/ip-version 通用参数映射。
    /// - interface 必需语义（CELLULAR-ONLY）映射
    ///   requiredInterfaceType；偏好语义（CELLULAR）
    ///   由 tcpConnect 先以必需接口尝试、失败回退，
    ///   此处不设 required（否则无蜂窝时永不回退）。
    /// - 并用模式映射 Multipath TCP：wifi-assist=
    ///   handover（Wi-Fi 不佳时切换）、always=
    ///   interactive（始终双路）。仅新建 TCP 连接；
    ///   本地目标不启用（本地流量不受影响），
    ///   已建立连接参数已固定不受设置变化影响。
    /// - interfaceOverride 非 nil 时强制该接口为
    ///   必需（tcpConnect 偏好尝试/回退尝试用）。
    static func applyGenericParams(
        _ params: NWParameters, node: ProxyNode,
        targetHost: String? = nil,
        interfaceOverride: String?? = nil) {
        let preference = NetworkInterfacePolicy
            .interfacePreference(nodeOptions: node.options)
        let requiredInterface: String?
        if let interfaceOverride {
            requiredInterface = interfaceOverride
        } else if case .required(let interface) = preference {
            requiredInterface = interface
        } else {
            requiredInterface = nil
        }
        if let interface = requiredInterface {
            switch interface {
            case "cellular":
                params.requiredInterfaceType = .cellular
            case "wifi":
                params.requiredInterfaceType = .wifi
            case "wired":
                params.requiredInterfaceType = .wiredEthernet
            default:
                // 按接口名匹配（NWInterface 无公开按名构造，
                // 以类型近似并记录）。
                OrbitLog.warnOnce(
                    "interface-\(interface)-\(node.name)", .node,
                    "interface=\(interface) 按名绑定"
                    + "无公开 API，未生效（节点 \(node.name)）")
            }
        }
        let isLocal = targetHost.map(
            NetworkInterfacePolicy.isLocalTarget) ?? false
        if !isLocal {
            switch currentHybridMode(node: node) {
            case .always:
                params.multipathServiceType = .interactive
            case .wifiAssist:
                params.multipathServiceType = .handover
            case .off:
                break
            }
        }
        if let tosRaw = node.option("tos"),
           let tos = UInt8(tosRaw.hasPrefix("0x")
               ? String(tosRaw.dropFirst(2)) : tosRaw,
               radix: tosRaw.hasPrefix("0x") ? 16 : 10) {
            // DSCP 高 6 位映射 serviceClass 近似。
            params.serviceClass = (tos >> 2) >= 46
                ? .responsiveData : .bestEffort
        }
        // ecn：NWProtocolTCP 无公开开关，接受参数不报错。
        // ip-version：NWConnection 无地址族过滤 API，
        // prefer-* 由系统 Happy Eyeballs 近似；v4/v6-only
        // 在目标为异族字面量时由连接失败呈现。
    }

    /// DNS 上游查询的并用参数（仅 TCP/UDP DNS 连接与
    /// DoH 会话用；本地 DNS 服务器不受影响）。
    /// 返回 Multipath 服务类型，.disabled 表示不并用。
    static func dnsMultipathServiceType(targetHost: String)
        -> NWParameters.MultipathServiceType {
        guard !NetworkInterfacePolicy.isLocalTarget(targetHost)
        else { return .disabled }
        switch currentHybridMode(node: nil) {
        case .always: return .interactive
        case .wifiAssist: return .handover
        case .off: return .disabled
        }
    }

    // MARK: - 节点/DIRECT 域名预解析（绕 Fake-IP）

    /// 预解析缓存：host -> 真实 IP 列表（60 秒）。
    /// 节点服务器域名与 DIRECT 目标域名建连前先
    /// 解析成真实 IP 再连：若直接把域名交给
    /// NWConnection，系统解析可能命中隧道虚拟
    /// DNS 拿到 Fake-IP（198.18/15），连到假地址
    /// 必然失败/回环，且表现为「已连接但不通」。
    /// 预解析结果过滤 Fake-IP 段；系统解析只剩
    /// 假 IP/为空时直查配置的 dns-server 上游
    /// （UDP 明文，绕过虚拟 DNS），仍无结果才
    /// 回退域名直连（不比旧行为差）。
    private static let preResolveLock = NSLock()
    private static var preResolveCache:
        [String: (ips: [String], expiry: Date)] = [:]
    private static var preResolveInFlight: Set<String> = []

    /// 是否 Fake-IP 段地址（198.18.0.0/15，含
    /// 默认 198.18/16 与 Ponte 198.19/16）。
    static func isFakeIPAddress(_ ip: String) -> Bool {
        let parts = ip.split(separator: ".")
        guard parts.count == 4,
              parts[0] == "198",
              let second = Int(parts[1]) else {
            return false
        }
        return second == 18 || second == 19
    }

    /// 同步取缓存的预解析 IP（UDP 会话同步建连
    /// 用）：无缓存触发后台预热并返回 nil，调用
    /// 方先按域名连，下次会话即命中缓存 IP。
    static func cachedPreResolvedIP(host: String) -> String? {
        let key = host.lowercased()
        preResolveLock.lock()
        let hit = preResolveCache[key]
        preResolveLock.unlock()
        if let hit, hit.expiry > Date() {
            return hit.ips.first
        }
        prewarmHosts([host])
        return nil
    }

    /// 后台预热一批域名（隧道启动时预解析全部
    /// 节点服务器域名，首连接不等解析；上限 64
    /// 个唯一域名防大订阅千节点齐发查询）。
    static func prewarmHosts(_ hosts: [String]) {
        var seen: Set<String> = []
        var todo: [String] = []
        for host in hosts {
            let key = host.lowercased()
            guard !key.isEmpty,
                  !ProxyAddress.isIPLiteral(host),
                  seen.insert(key).inserted else { continue }
            todo.append(host)
            if todo.count >= 64 { break }
        }
        for host in todo {
            let key = host.lowercased()
            preResolveLock.lock()
            let fresh = preResolveCache[key]
                .map { $0.expiry > Date() } ?? false
            let inFlight = preResolveInFlight.contains(key)
            if !fresh, !inFlight {
                preResolveInFlight.insert(key)
            }
            preResolveLock.unlock()
            guard !fresh, !inFlight else { continue }
            Task.detached(priority: .utility) {
                _ = await preResolvedAddresses(host: host)
                preResolveLock.lock()
                preResolveInFlight.remove(key)
                preResolveLock.unlock()
            }
        }
    }

    /// 预解析域名为真实 IP 列表（过滤 Fake-IP）；
    /// 失败返回空（调用方回退域名直连）。
    static func preResolvedAddresses(
        host: String
    ) async -> [String] {
        let key = host.lowercased()
        preResolveLock.lock()
        if let hit = preResolveCache[key],
           hit.expiry > Date() {
            preResolveLock.unlock()
            return hit.ips
        }
        preResolveLock.unlock()
        var ips = await systemResolvedAddresses(host: host)
            .filter { !isFakeIPAddress($0) }
        if ips.isEmpty {
            ips = await directDNSAddresses(host: host)
                .filter { !isFakeIPAddress($0) }
            if !ips.isEmpty {
                OrbitLog.debug(.dns,
                    "预解析 \(host) 系统解析无真实地址"
                    + "（可能命中 Fake-IP），直查上游得 "
                    + ips.joined(separator: ","))
            }
        }
        if !ips.isEmpty {
            preResolveLock.lock()
            if preResolveCache.count > 256 {
                preResolveCache.removeAll()
            }
            preResolveCache[key] = (
                ips, Date().addingTimeInterval(60))
            preResolveLock.unlock()
        }
        return ips
    }

    /// getaddrinfo 系统解析（阻塞调用放后台 +
    /// 2.5 秒竞速；扩展进程流量绕隧道，正常拿
    /// 真实地址）。
    private static func systemResolvedAddresses(
        host: String
    ) async -> [String] {
        await withCheckedContinuation { continuation in
            let lock = NSLock()
            var resumed = false
            let resumeOnce: ([String]) -> Void = { value in
                lock.lock()
                let should = !resumed
                resumed = true
                lock.unlock()
                if should {
                    continuation.resume(returning: value)
                }
            }
            DispatchQueue.global(qos: .utility).async {
                resumeOnce(Self.getaddrinfoAddresses(
                    host: host))
            }
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + 2.5) {
                    resumeOnce([])
                }
        }
    }

    private static func getaddrinfoAddresses(
        host: String) -> [String] {
        var hints = addrinfo()
        hints.ai_family = AF_UNSPEC
        hints.ai_socktype = SOCK_STREAM
        var info: UnsafeMutablePointer<addrinfo>?
        guard getaddrinfo(host, nil, &hints, &info) == 0,
              let first = info else { return [] }
        defer { freeaddrinfo(info) }
        var results: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let current = cursor, results.count < 8 {
            defer { cursor = current.pointee.ai_next }
            guard let raw = current.pointee.ai_addr
            else { continue }
            var buffer = [CChar](repeating: 0, count: 64)
            let text: UnsafePointer<CChar>?
            if current.pointee.ai_family == AF_INET6 {
                var address = raw.withMemoryRebound(
                    to: sockaddr_in6.self, capacity: 1) {
                    $0.pointee.sin6_addr
                }
                text = inet_ntop(AF_INET6, &address,
                                 &buffer,
                                 socklen_t(buffer.count))
            } else if current.pointee.ai_family == AF_INET {
                var address = raw.withMemoryRebound(
                    to: sockaddr_in.self, capacity: 1) {
                    $0.pointee.sin_addr
                }
                text = inet_ntop(AF_INET, &address,
                                 &buffer,
                                 socklen_t(buffer.count))
            } else {
                continue
            }
            guard text != nil else { continue }
            let ip = String(cString: buffer)
            if !results.contains(ip) { results.append(ip) }
        }
        return results
    }

    /// 直查上游 DNS（绕虚拟 DNS/Fake-IP）：用
    /// 配置 dns-server 的 IP 端点，缺省 8.8.8.8；
    /// A 与 AAAA 各查一次（2 秒超时），只在系统
    /// 解析无真实地址时兜底。
    private static func directDNSAddresses(
        host: String
    ) async -> [String] {
        let config = DNSConfig.parse(
            general: keystoreProfileSnapshot().general)
        var servers = config.servers
            .filter { ProxyAddress.isIPLiteral($0.host) }
            .map { ($0.host, $0.port) }
        if servers.isEmpty {
            servers = [("8.8.8.8", 53)]
        }
        for (server, port) in servers.prefix(2) {
            var ips: [String] = []
            for type in [DNSRecordType.a,
                         DNSRecordType.aaaa] {
                ips += await directDNSQuery(
                    host: host, type: type,
                    server: server, port: port)
            }
            if !ips.isEmpty { return ips }
        }
        return []
    }

    private static func directDNSQuery(
        host: String, type: UInt16,
        server: String, port: UInt16
    ) async -> [String] {
        guard let query = try? DNSPacket.makeQuery(
            id: UInt16.random(in: 0...UInt16.max),
            name: host, type: type),
              let nwPort = NWEndpoint.Port(
                rawValue: port) else { return [] }
        let data: Data? = await withCheckedContinuation {
            continuation in
            let lock = NSLock()
            var resumed = false
            let resumeOnce: (Data?) -> Void = { value in
                lock.lock()
                let should = !resumed
                resumed = true
                lock.unlock()
                if should {
                    continuation.resume(returning: value)
                }
            }
            let conn = NWConnection(
                host: NWEndpoint.Host(server),
                port: nwPort, using: .udp)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    conn.send(
                        content: query,
                        completion: .contentProcessed {
                            _ in
                            conn.receiveMessage {
                                data, _, _, _ in
                                resumeOnce(data)
                                conn.cancel()
                            }
                        })
                case .failed, .cancelled:
                    resumeOnce(nil)
                default:
                    break
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + 2) {
                    resumeOnce(nil)
                    conn.cancel()
                }
        }
        guard let data,
              let message = try? DNSPacket.parse(data)
        else { return [] }
        return message.answers.compactMap(\.ipString)
    }

    static func tcpConnect(host: String, port: Int, useTLS: Bool = false,
                           tlsServerName: String? = nil,
                           skipCertVerify: Bool = false,
                           tlsALPN: [String] = [],
                           clientIdentity: SecIdentity? = nil,
                           timeout: TimeInterval = connectTimeout,
                           node: ProxyNode? = nil) async throws -> NWConnection {
        // 节点/DIRECT 域名预解析绕 Fake-IP（见上）：
        // 解析出真实 IP 就连 IP，TLS SNI/证书名仍
        // 用原域名；IP 全失败回退域名直连。
        let lowered = host.lowercased()
        if !ProxyAddress.isIPLiteral(host),
           lowered != "localhost",
           !lowered.hasSuffix(".local") {
            let ips = await preResolvedAddresses(host: host)
            if !ips.isEmpty {
                var lastError: Error?
                for ip in ips.prefix(3) {
                    do {
                        return try await tcpConnectResolved(
                            host: ip, port: port,
                            useTLS: useTLS,
                            tlsServerName: tlsServerName
                                ?? (useTLS ? host : nil),
                            skipCertVerify: skipCertVerify,
                            tlsALPN: tlsALPN,
                            clientIdentity: clientIdentity,
                            timeout: timeout, node: node)
                    } catch {
                        if Task.isCancelled {
                            throw CancellationError()
                        }
                        lastError = error
                    }
                }
                OrbitLog.debug(.node,
                    "预解析 IP 连接 \(host):\(port) 全部"
                    + "失败（\(String(describing: lastError))），"
                    + "回退域名直连")
            }
        }
        return try await tcpConnectResolved(
            host: host, port: port, useTLS: useTLS,
            tlsServerName: tlsServerName,
            skipCertVerify: skipCertVerify,
            tlsALPN: tlsALPN,
            clientIdentity: clientIdentity,
            timeout: timeout, node: node)
    }

    private static func tcpConnectResolved(host: String, port: Int, useTLS: Bool = false,
                           tlsServerName: String? = nil,
                           skipCertVerify: Bool = false,
                           tlsALPN: [String] = [],
                           clientIdentity: SecIdentity? = nil,
                           timeout: TimeInterval = connectTimeout,
                           node: ProxyNode? = nil) async throws -> NWConnection {
        guard (1...65535).contains(port), let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            throw UpstreamError.badNode("端口无效：\(port)")
        }
        // 接口偏好（CELLULAR 优先蜂窝、必要时 Wi-Fi）：
        // 先以必需接口短超时尝试，失败/超时回退默认
        // 路由再试；本地目标不做偏好尝试（本地流量
        // 不受影响）。必需语义（CELLULAR-ONLY）只试
        // 一次、无回退。
        if let node,
           case .preferred(let interface) = NetworkInterfacePolicy
               .interfacePreference(nodeOptions: node.options),
           !NetworkInterfacePolicy.isLocalTarget(host) {
            let preferredTimeout = min(timeout, 4)
            do {
                return try await tcpConnectOnce(
                    host: host, port: port, nwPort: nwPort,
                    useTLS: useTLS,
                    tlsServerName: tlsServerName,
                    skipCertVerify: skipCertVerify,
                    tlsALPN: tlsALPN,
                    clientIdentity: clientIdentity,
                    timeout: preferredTimeout, node: node,
                    interfaceOverride: interface)
            } catch {
                if Task.isCancelled { throw CancellationError() }
                OrbitLog.debug(
                    .node,
                    "节点 \(node.name) 优先接口 \(interface) "
                    + "建连失败（\(error)），回退默认接口")
                let remaining = max(1, timeout - preferredTimeout)
                return try await tcpConnectOnce(
                    host: host, port: port, nwPort: nwPort,
                    useTLS: useTLS,
                    tlsServerName: tlsServerName,
                    skipCertVerify: skipCertVerify,
                    tlsALPN: tlsALPN,
                    clientIdentity: clientIdentity,
                    timeout: remaining, node: node,
                    interfaceOverride: .some(nil))
            }
        }
        return try await tcpConnectOnce(
            host: host, port: port, nwPort: nwPort,
            useTLS: useTLS, tlsServerName: tlsServerName,
            skipCertVerify: skipCertVerify, tlsALPN: tlsALPN,
            clientIdentity: clientIdentity, timeout: timeout,
            node: node, interfaceOverride: nil)
    }

    private static func tcpConnectOnce(
        host: String, port: Int, nwPort: NWEndpoint.Port,
        useTLS: Bool, tlsServerName: String?,
        skipCertVerify: Bool, tlsALPN: [String],
        clientIdentity: SecIdentity?,
        timeout: TimeInterval, node: ProxyNode?,
        interfaceOverride: String??) async throws -> NWConnection {
        let params: NWParameters
        if useTLS {
            let tlsOptions = NWProtocolTLS.Options()
            let secOptions = tlsOptions.securityProtocolOptions
            if let tlsServerName, !tlsServerName.isEmpty,
               !ProxyAddress.isIPLiteral(tlsServerName) {
                sec_protocol_options_set_tls_server_name(secOptions, tlsServerName)
            }
            for proto in tlsALPN {
                sec_protocol_options_add_tls_application_protocol(secOptions, proto)
            }
            if let clientIdentity,
               let secIdentity = sec_identity_create(clientIdentity) {
                // mTLS：服务端请求客户端证书时呈现 Keystore 身份。
                sec_protocol_options_set_local_identity(
                    secOptions, secIdentity)
            }
            let pin = (node?.option(
                "server-cert-fingerprint-sha256")
                ?? node?.option("pinsha256")
                ?? node?.option("pinSHA256")
                ?? node?.option("pcs"))?
                .filter { $0 != ":" && !$0.isWhitespace }
                .lowercased()
            let verifyName = node?.option("server-cert-verify-name")
                ?? node?.option("vcn")
            if skipCertVerify || pin != nil || verifyName != nil {
                sec_protocol_options_set_verify_block(
                    secOptions, { _, trust, complete in
                        if let pin {
                            // 叶子证书 DER SHA-256 pin 校验。
                            let secTrust = sec_trust_copy_ref(trust)
                                .takeRetainedValue()
                            guard let chain = SecTrustCopyCertificateChain(
                                secTrust) as? [SecCertificate],
                                  let leaf = chain.first
                            else { complete(false); return }
                            let der = SecCertificateCopyData(leaf)
                                as Data
                            let digest = SHA256.hash(data: der)
                                .map { String(format: "%02x", $0) }
                                .joined()
                            complete(digest == pin)
                            return
                        }
                        if skipCertVerify {
                            complete(true)
                            return
                        }
                        // server-cert-verify-name：以指定名做
                        // 主机名校验（系统评估 + 名称策略）。
                        let secTrust = sec_trust_copy_ref(trust)
                            .takeRetainedValue()
                        if let verifyName {
                            let policy = SecPolicyCreateSSL(
                                true, verifyName as CFString)
                            SecTrustSetPolicies(secTrust, policy)
                        }
                        var error: CFError?
                        complete(SecTrustEvaluateWithError(
                            secTrust, &error))
                    }, .global(qos: .userInitiated))
            }
            let tcpOptions = NWProtocolTCP.Options()
            if node?.boolOption("tfo") == true {
                tcpOptions.enableFastOpen = true
            }
            params = NWParameters(tls: tlsOptions, tcp: tcpOptions)
        } else {
            let tcpOptions = NWProtocolTCP.Options()
            if node?.boolOption("tfo") == true {
                tcpOptions.enableFastOpen = true
            }
            params = NWParameters(tls: nil, tcp: tcpOptions)
        }
        // 通用策略参数：interface / hybrid / tos。
        if let node {
            applyGenericParams(params, node: node,
                               targetHost: host,
                               interfaceOverride: interfaceOverride)
        } else if let interfaceOverride,
                  let interface = interfaceOverride {
            // 无节点但强制接口（DNS 等内部路径预留）。
            switch interface {
            case "cellular":
                params.requiredInterfaceType = .cellular
            case "wifi":
                params.requiredInterfaceType = .wifi
            case "wired":
                params.requiredInterfaceType = .wiredEthernet
            default:
                break
            }
        }
        let conn = NWConnection(host: NWEndpoint.Host(host), port: nwPort, using: params)
        do {
            try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
                let box = ResumeOnce(cont)
                conn.stateUpdateHandler = { state in
                    switch state {
                    case .ready: box.resume(.success(()))
                    case .failed(let e): box.resume(.failure(UpstreamError.connectFailed(e.localizedDescription)))
                    case .cancelled: box.resume(.failure(UpstreamError.connectFailed("连接被取消")))
                    default: break
                    }
                }
                conn.start(queue: .global(qos: .userInitiated))
                // 超时兜底：先以超时错误 resume（ResumeOnce 保证只生效一次），
                // 再 cancel 连接回收资源；ready 后到期的定时器 resume 无效，
                // 但 cancel 会误杀已就绪连接，故用 box.isResumed 判断。
                DispatchQueue.global(qos: .utility).asyncAfter(
                    deadline: .now() + timeout) {
                    if box.resumeIfPending(.failure(UpstreamError.connectFailed(
                        "连接超时（\(Int(timeout))s）：\(host):\(port)"))) {
                        conn.cancel()
                    }
                }
            }
        } catch {
            conn.stateUpdateHandler = nil
            conn.cancel()
            throw error
        }
        conn.stateUpdateHandler = nil
        return conn
    }

    /// 握手阶段超时看门狗：到期执行 onTimeout（通常 cancel 底层连接，
    /// 使在途 receive/send 以错误结束）；body 正常完成则取消定时器。
    static func withHandshakeDeadline<T>(
        _ seconds: TimeInterval = connectTimeout,
        onTimeout: @escaping @Sendable () -> Void,
        _ body: () async throws -> T) async throws -> T {
        let work = DispatchWorkItem { onTimeout() }
        DispatchQueue.global(qos: .utility).asyncAfter(
            deadline: .now() + seconds, execute: work)
        defer { work.cancel() }
        return try await body()
    }

    static func send(_ conn: NWConnection, _ data: Data) async throws {
        try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Void, Error>) in
            conn.send(content: data, completion: .contentProcessed { error in
                if let error { cont.resume(throwing: error) } else { cont.resume() }
            })
        }
    }

    /// 精确读取 n 字节（对端关闭则抛错）。
    static func receiveExact(_ conn: NWConnection, _ n: Int) async throws -> Data {
        var buf = Data()
        while buf.count < n {
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                conn.receive(minimumIncompleteLength: 1, maximumLength: n - buf.count) { data, _, isComplete, error in
                    if let error { cont.resume(throwing: error) }
                    else if let data, !data.isEmpty { cont.resume(returning: data) }
                    else { cont.resume(throwing: UpstreamError.handshakeFailed("对端关闭（complete=\(isComplete)）")) }
                }
            }
            buf += chunk
        }
        return buf
    }

    // MARK: - 按节点建立到目标的连接

    /// 按有序候选建连（smart 组 retry 接线）：依次尝试
    /// 候选节点，建连/握手抛错即回报 onFailure（数据路径
    /// 据此 recordConnectionFailure 降分）并换下一个，
    /// 成功返回字节流与实际使用的节点。最多试 4 个；
    /// 多候选时单次超时收紧到 6 秒，避免首选黑洞把
    /// retry 拖到分钟级。REJECT 是策略决定，立即抛错
    /// 不换候选绕行；任务取消立即停止。
    /// 限制：ss/trojan/vless 等无握手确认的协议建连
    /// 「成功」不代表服务端接受，首字节前死亡仍由
    /// Relay 失败回报降分、下一条连接换候选，本函数
    /// 不做已发送数据的重放。
    static func connect(
        candidates: [ProxyNode], targetHost: String,
        targetPort: Int,
        timeout: TimeInterval = connectTimeout,
        onFailure: (ProxyNode, Error) -> Void = { _, _ in })
        async throws -> (stream: any ByteStream, node: ProxyNode) {
        let attempts = Array(candidates.prefix(4))
        guard let first = attempts.first else {
            throw UpstreamError.badNode("无可用候选节点")
        }
        if first.kind == .reject {
            throw UpstreamError.badNode("REJECT")
        }
        let attemptTimeout = attempts.count > 1
            ? min(timeout, 6) : timeout
        var lastError: Error?
        for node in attempts {
            if Task.isCancelled { throw CancellationError() }
            if node.kind == .reject { continue }
            do {
                let stream = try await connect(
                    node: node, targetHost: targetHost,
                    targetPort: targetPort,
                    timeout: attemptTimeout)
                return (stream, node)
            } catch {
                if Task.isCancelled { throw CancellationError() }
                lastError = error
                onFailure(node, error)
            }
        }
        throw lastError
            ?? UpstreamError.badNode("候选节点全部建连失败")
    }

    /// 返回已连通到 targetHost:targetPort 的字节流。
    /// 本函数只负责建连（及协议握手）；普通 HTTP 请求的 origin-form 改写 /
    /// absolute-form 原样转发由调用方处理（见 LocalProxyServer）。
    /// 注意：ss/trojan/vless 无握手确认，返回成功不代表服务端已接受，
    /// 认证失败会在首包收发时暴露。
    static func connect(node: ProxyNode, targetHost: String, targetPort: Int,
                        timeout: TimeInterval = connectTimeout,
                        depth: Int = 0) async throws -> any ByteStream {
        guard !targetHost.isEmpty, (1...65535).contains(targetPort) else {
            throw UpstreamError.badNode(
                "目标无效：\(targetHost):\(targetPort)")
        }
        if RustProtocols.hasShadowTLS(node: node) {
            // shadow-tls 节点走 Rust 自研 TLS 1.3 客户端：
            // 参数先校验、未编入 Rust 库明确报错；支持的
            // 协议在下方 switch 中经 RustProtocols 分派
            // （ss/trojan/vmess 由 shouldUseRust 判定，
            // snell/trusttunnel/VLESS+REALITY 本就走 Rust）。
            try RustProtocols.validateShadowTLS(node: node)
            guard RustProtocols.isCompiledIn else {
                throw RustProtocols.notCompiledError
            }
            switch node.kind {
            case .ss, .trojan, .vmess, .snell, .trusttunnel,
                 .anytls, .h2Connect, .naive, .ssh, .ssr:
                break
            case .vless where RustProtocols.isReality(node: node):
                break
            default:
                throw UpstreamError.badNode(
                    "shadow-tls 节点 \(node.name)"
                    + "（\(node.kind.rawValue)）未实现该组合"
                    + "（仅支持 TCP 型 Rust 协议）")
            }
        }
        switch node.kind {
        case .direct:
            // 直连类含内置 CELLULAR/CELLULAR-ONLY/HYBRID/
            // NO-HYBRID：节点 interface/hybrid 参数必须
            // 传给 tcpConnect（此前丢弃，CELLULAR 与
            // DIRECT 无区别）；自身带 underlying-proxy
            // 时经 dial 链式（上一跳可为 CELLULAR 等）。
            try validateNetworkOptions(node: node)
            let underlying = node.option("underlying-proxy")?
                .trimmingCharacters(in: .whitespaces) ?? ""
            if !underlying.isEmpty,
               underlying.uppercased() != "DIRECT" {
                return try await dial(
                    node: node, host: targetHost,
                    port: targetPort, timeout: timeout,
                    depth: depth)
            }
            return NWConnectionStream(try await tcpConnect(
                host: targetHost, port: targetPort,
                timeout: timeout, node: node))
        case .reject:
            throw UpstreamError.badNode("REJECT")
        case .http, .https:
            if node.kind == .https,
               RustProtocols.shouldUseRust(node: node) {
                return try await RustProtocols.connectTCP(
                    node: node, targetHost: targetHost,
                    targetPort: targetPort, timeout: timeout)
            }
            guard let host = node.host, let port = node.port else {
                throw UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
            }
            let stream = try await dial(
                node: node, host: host, port: port,
                useTLS: node.kind == .https,
                tlsServerName: node.option("sni"),
                skipCertVerify: node.boolOption("skip-cert-verify"),
                tlsALPN: node.kind == .https
                    ? try TLSFingerprint.tcpALPN(
                        node: node, http1Only: true) : [],
                timeout: timeout, depth: depth)
            let reader = StreamReader(stream)
            do {
              try await withHandshakeDeadline(timeout, onTimeout: { stream.cancel() }) {
                // IPv6 目标在 CONNECT 请求行/Host 中须加方括号。
                let authority = targetHost.contains(":")
                    && !targetHost.hasPrefix("[")
                    ? "[\(targetHost)]:\(targetPort)"
                    : "\(targetHost):\(targetPort)"
                var req = "CONNECT \(authority) HTTP/1.1\r\nHost: \(authority)\r\n"
                if let u = node.username {
                    let cred = "\(u):\(node.password ?? "")"
                    req += "Proxy-Authorization: Basic \(Data(cred.utf8).base64EncodedString())\r\n"
                }
                req += "\r\n"
                try await stream.send(Data(req.utf8))
                let headData = try await reader.readUntil(
                    Data("\r\n\r\n".utf8), limit: 64 * 1024)
                let head = String(decoding: headData, as: UTF8.self)
                let statusCode = head.split(separator: "\r\n").first?
                    .split(separator: " ").dropFirst().first
                    .flatMap { Int($0) }
                guard statusCode == 200 else {
                    throw UpstreamError.handshakeFailed("上游 HTTP 代理 CONNECT 失败：\(head.prefix(80))")
                }
              }
            } catch {
                stream.cancel(); throw error
            }
            return BufferedByteStream(base: stream, initial: reader.buffer)
        case .socks5:
            guard let host = node.host, let port = node.port else {
                throw UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
            }
            let stream = try await dial(
                node: node, host: host, port: port,
                timeout: timeout, depth: depth)
            let reader = StreamReader(stream)
            do {
                try await withHandshakeDeadline(timeout, onTimeout: { stream.cancel() }) {
                    try await socks5Handshake(stream, reader: reader, node: node,
                                              targetHost: targetHost, targetPort: targetPort)
                }
            } catch {
                stream.cancel(); throw error
            }
            return BufferedByteStream(base: stream, initial: reader.buffer)
        case .ss:
            if RustProtocols.shouldUseRust(node: node) {
                return try await RustProtocols.connectTCP(
                    node: node, targetHost: targetHost,
                    targetPort: targetPort, timeout: timeout)
            }
            // plugin（simple-obfs http/tls 支持，其余明确报错）与
            // 2022 方法分派都在 Shadowsocks.connect 内处理。
            return try await Shadowsocks.connect(node: node, targetHost: targetHost, targetPort: targetPort, timeout: timeout)
        case .trojan:
            try validateStreamNodeOptions(node: node)
            if let security = node.option("security")?.lowercased(),
               !["", "none", "tls"].contains(security) {
                throw UpstreamError.badNode(
                    "Trojan security=\(security) 未实现（节点 \(node.name)）")
            }
            // 传输 tcp/ws/grpc 由 ProxyTransport 校验，未知明确报错。
            _ = try ProxyTransport.kind(node: node)
            if RustProtocols.shouldUseRust(node: node) {
                return try await RustProtocols.connectTCP(
                    node: node, targetHost: targetHost,
                    targetPort: targetPort, timeout: timeout)
            }
            return try await TrojanVLESS.connectTrojan(node: node, targetHost: targetHost, targetPort: targetPort, timeout: timeout)
        case .vmess:
            try validateStreamNodeOptions(node: node)
            if let security = node.option("security")?.lowercased(),
               !["", "none", "tls"].contains(security) {
                throw UpstreamError.badNode(
                    "VMess security=\(security) 未实现（节点 \(node.name)）")
            }
            _ = try ProxyTransport.kind(node: node)
            if RustProtocols.shouldUseRust(node: node) {
                return try await RustProtocols.connectTCP(
                    node: node, targetHost: targetHost,
                    targetPort: targetPort, timeout: timeout)
            }
            return try await VMess.connect(node: node, targetHost: targetHost, targetPort: targetPort, timeout: timeout)
        case .vless:
            try validateStreamNodeOptions(node: node)
            // 未知 security/transport/encryption 明确报错，禁止静默降级明文。
            if let security = node.option("security")?.lowercased(),
               !["", "none", "tls", "reality"].contains(security) {
                throw UpstreamError.badNode(
                    "VLESS security=\(security) 未实现（节点 \(node.name)）")
            }
            _ = try ProxyTransport.kind(node: node)
            if let encryption = node.option("encryption")?.lowercased(),
               !["", "none"].contains(encryption) {
                throw UpstreamError.badNode(
                    "VLESS encryption=\(encryption) 未实现（节点 \(node.name)）")
            }
            // flow=xtls-rprx-vision-udp443 是客户端本地的 UDP/443
            // 放行策略，线格式与 xtls-rprx-vision 相同：TCP 路径
            // 规范化后再校验/建连（UDP 路径见 TrojanVLESS）。
            let effectiveNode = TrojanVLESS.normalizedNodeForTCP(node)
            // flow/REALITY 组合校验在 RustProtocols；REALITY
            // 完整握手走 Rust 协议库，其余 VLESS 走 Swift。
            _ = try RustProtocols.validateVLESS(node: effectiveNode)
            if RustProtocols.isReality(node: effectiveNode)
                || RustProtocols.shouldUseRust(node: effectiveNode) {
                return try await RustProtocols.connectTCP(
                    node: effectiveNode, targetHost: targetHost,
                    targetPort: targetPort, timeout: timeout)
            }
            return try await TrojanVLESS.connectVLESS(node: effectiveNode, targetHost: targetHost, targetPort: targetPort, timeout: timeout)
        case .hysteria2, .tuic, .snell, .wireguard, .tailscale, .trusttunnel, .masque, .shadowquic:
            // Rust 协议客户端（统一 FFI 事件模型）。
            return try await RustProtocols.connectTCP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .socks5TLS:
            if RustProtocols.shouldUseRust(node: node) {
                return try await RustProtocols.connectTCP(
                    node: node, targetHost: targetHost,
                    targetPort: targetPort, timeout: timeout)
            }
            guard let host = node.host, let port = node.port else {
                throw UpstreamError.badNode(
                    "节点 \(node.name) 缺少 host/port")
            }
            let stream = try await dial(
                node: node, host: host, port: port, useTLS: true,
                tlsServerName: node.option("sni"),
                skipCertVerify: node.boolOption("skip-cert-verify"),
                tlsALPN: try TLSFingerprint.tcpALPN(node: node),
                timeout: timeout, depth: depth)
            let reader = StreamReader(stream)
            do {
                try await withHandshakeDeadline(
                    timeout, onTimeout: { stream.cancel() }) {
                    try await socks5Handshake(
                        stream, reader: reader, node: node,
                        targetHost: targetHost, targetPort: targetPort)
                }
            } catch {
                stream.cancel(); throw error
            }
            return BufferedByteStream(base: stream,
                                      initial: reader.buffer)
        case .anytls where RustProtocols.shouldUseRust(node: node):
            return try await RustProtocols.connectTCP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .anytls:
            return try await ExtraProtocols.connectAnyTLS(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .h2Connect where RustProtocols.shouldUseRust(node: node):
            return try await RustProtocols.connectTCP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .h2Connect:
            return try await ExtraProtocols.connectH2(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .naive where RustProtocols.shouldUseRust(node: node):
            return try await RustProtocols.connectTCP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .naive:
            return try await ExtraProtocols.connectNaive(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .ssh where RustProtocols.shouldUseRust(node: node):
            return try await RustProtocols.connectTCP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .ssh:
            return try await SSHClient.connect(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .ssr where RustProtocols.shouldUseRust(node: node):
            return try await RustProtocols.connectTCP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .ssr:
            // SSR origin/plain 与 SS 线格式相同，复用 SS 核心；
            // 其余 protocol/obfs 插件明确报错不静默降级。
            let proto = (node.option("protocol") ?? "origin")
                .lowercased()
            let obfs = (node.option("obfs") ?? "plain").lowercased()
            guard proto == "origin", obfs == "plain" else {
                throw UpstreamError.badNode(
                    "SSR protocol=\(proto) obfs=\(obfs) 未实现"
                    + "（节点 \(node.name)，仅 origin/plain）")
            }
            let ssNode = ProxyNode(
                name: node.name, kind: .ss, host: node.host,
                port: node.port, username: node.username,
                password: node.password, options: node.options)
            return try await Shadowsocks.connect(
                node: ssNode, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        }
    }

    /// 建立到 targetHost:targetPort 的 UDP 中继会话
    /// （Trojan UDP ASSOCIATE / VLESS cmd=2 / VMess cmd=2）。
    /// VLESS REALITY 的 UDP 在 Rust 协议库（reality_tls run_udp），
    /// 由 UDPRelay 经 RustProtocols.openUDP 分派，不走本函数；
    /// direct/socks5/ss/Rust 协议同样在 UDPRelay 分派。
    /// udp-relay/udp=false 的节点在此明确报错，不静默直连。
    static func connectUDP(node: ProxyNode, targetHost: String,
                           targetPort: Int,
                           timeout: TimeInterval = connectTimeout)
        async throws -> any ProxyUDPSession {
        try validateUDPNode(node: node, targetPort: targetPort)
        switch node.kind {
        case .trojan:
            return try await TrojanVLESS.connectTrojanUDP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .vmess:
            return try await VMess.connectUDP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .h2Connect:
            return try await ExtraProtocols.connectH2UDP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        case .vless:
            if RustProtocols.isReality(node: node) {
                throw UpstreamError.badNode(
                    "VLESS REALITY UDP 走 Rust 协议库"
                    + "（节点 \(node.name)，由 UDPRelay 分派 openUDP）")
            }
            return try await TrojanVLESS.connectVLESSUDP(
                node: node, targetHost: targetHost,
                targetPort: targetPort, timeout: timeout)
        default:
            // validateUDPNode 已对其它类型报错，此处不可达。
            throw UpstreamError.badNode(
                "UDP 不支持经 \(node.kind.rawValue) 节点 \(node.name) 转发")
        }
    }

    /// 读取 HTTP 响应头（到 \r\n\r\n）。注意：MVP 假设代理不在同一包里附带隧道数据，
    /// CONNECT 成功后对端通常等待客户端先发数据，实践中成立。
    static func readHTTPHead(_ conn: NWConnection) async throws -> String {
        var buf = Data()
        while buf.range(of: Data("\r\n\r\n".utf8)) == nil {
            if buf.count > 64 * 1024 { throw UpstreamError.handshakeFailed("响应头过大") }
            buf += try await receiveExact(conn, 1)
        }
        return String(decoding: buf, as: UTF8.self)
    }

    // MARK: - SOCKS5（RFC 1928 / 1929）

    static func socks5Handshake(_ stream: any ByteStream,
                                reader: StreamReader, node: ProxyNode,
                                targetHost: String, targetPort: Int) async throws {
        // 1) 方法协商：无认证(0x00) + 用户名密码(0x02，如有凭据)
        let methods: [UInt8] = node.username == nil ? [0x00] : [0x00, 0x02]
        try await stream.send(Data([0x05, UInt8(methods.count)] + methods))
        let sel = [UInt8](try await reader.readExact(2))
        guard sel[0] == 0x05 else { throw UpstreamError.handshakeFailed("SOCKS5 版本不符") }
        switch sel[1] {
        case 0x00:
            break
        case 0x02:
            guard let u = node.username else { throw UpstreamError.handshakeFailed("上游要求认证但未配置用户名") }
            let ub = [UInt8](u.utf8), pb = [UInt8]((node.password ?? "").utf8)
            guard ub.count <= 255, pb.count <= 255 else { throw UpstreamError.badNode("用户名/密码过长") }
            try await stream.send(Data([0x01, UInt8(ub.count)] + ub + [UInt8(pb.count)] + pb))
            let auth = [UInt8](try await reader.readExact(2))
            guard auth[1] == 0x00 else { throw UpstreamError.handshakeFailed("SOCKS5 用户名密码认证失败") }
        default:
            throw UpstreamError.handshakeFailed("SOCKS5 无可接受的认证方法：\(sel[1])")
        }

        // 2) CONNECT 请求：域名形式（ATYP=0x03）让上游做 DNS，避免本地泄漏；
        //    目标是 IPv4 字面量时用 ATYP=0x01。
        var req: [UInt8] = [0x05, 0x01, 0x00]
        if let ip = RuleEngine.ipv4(targetHost) {
            req += [0x01, UInt8(ip >> 24), UInt8((ip >> 16) & 0xFF), UInt8((ip >> 8) & 0xFF), UInt8(ip & 0xFF)]
        } else if let v6 = RuleEngine.ipv6Bytes(
            targetHost.trimmingCharacters(
                in: CharacterSet(charactersIn: "[]"))) {
            req += [0x04] + v6
        } else {
            let hb = [UInt8](targetHost.utf8)
            guard hb.count <= 255 else { throw UpstreamError.badNode("目标主机名过长") }
            req += [0x03, UInt8(hb.count)] + hb
        }
        req += [UInt8(targetPort >> 8), UInt8(targetPort & 0xFF)]
        try await stream.send(Data(req))

        // 3) 响应：VER REP RSV ATYP BND.ADDR BND.PORT
        let head = [UInt8](try await reader.readExact(4))
        guard head[0] == 0x05 else { throw UpstreamError.handshakeFailed("SOCKS5 响应版本不符") }
        guard head[1] == 0x00 else { throw UpstreamError.handshakeFailed("SOCKS5 CONNECT 失败，REP=\(head[1])") }
        let addrLen: Int
        switch head[3] {
        case 0x01: addrLen = 4
        case 0x04: addrLen = 16
        case 0x03: addrLen = Int([UInt8](try await reader.readExact(1))[0])
        default: throw UpstreamError.handshakeFailed("SOCKS5 响应 ATYP 未知：\(head[3])")
        }
        _ = try await reader.readExact(addrLen + 2)
    }
}

/// 保证 continuation 只 resume 一次。
final class ResumeOnce: @unchecked Sendable {
    private var cont: CheckedContinuation<Void, Error>?
    private let lock = NSLock()
    init(_ cont: CheckedContinuation<Void, Error>) { self.cont = cont }
    func resume(_ result: Result<Void, Error>) {
        _ = resumeIfPending(result)
    }

    /// 仅当尚未 resume 时生效，返回是否生效（超时定时器据此决定
    /// 是否 cancel 连接，避免误杀已就绪的连接）。
    @discardableResult
    func resumeIfPending(_ result: Result<Void, Error>) -> Bool {
        lock.lock(); defer { lock.unlock() }
        guard let c = cont else { return false }
        cont = nil
        switch result {
        case .success: c.resume()
        case .failure(let e): c.resume(throwing: e)
        }
        return true
    }
}


/// 握手后带残留缓冲的字节流（CONNECT/SOCKS5 握手多读字节不丢）。
final class BufferedByteStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let lock = NSLock()
    private var initial: Data?

    init(base: any ByteStream, initial: Data) {
        self.base = base
        self.initial = initial.isEmpty ? nil : initial
    }

    func send(_ data: Data) async throws { try await base.send(data) }

    func receive() async throws -> Data? {
        lock.lock()
        let buffered = initial
        initial = nil
        lock.unlock()
        if let buffered { return buffered }
        return try await base.receive()
    }

    func cancel() { base.cancel() }
    func closeWrite() async { await base.closeWrite() }
}
