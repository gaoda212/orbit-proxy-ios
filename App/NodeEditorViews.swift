import SwiftUI
import UIKit
import UniformTypeIdentifiers

/// 节点编辑表单（参考 sing-box SFI / Hiddify / NekoBox 的动态字段）：
/// 协议切换时字段随之变化；未覆盖的高级参数在「高级参数」里
/// 以 key=value 逐行编辑，不丢已有配置。保存走
/// AppState.applyEditedText 校验后写回并热重载。
struct NodeEditorView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss

    /// 编辑已有节点时传入；新建为 nil。presetKind 为新建默认协议。
    let editing: ProxyNode?
    var presetKind: ProxyNode.Kind = .ss

    @State private var name = ""
    @State private var kind: ProxyNode.Kind = .ss
    @State private var host = ""
    @State private var port = ""
    @State private var username = ""
    @State private var password = ""
    @State private var fields: [String: String] = [:]
    @State private var toggles: [String: Bool] = [:]
    @State private var extraOptions = ""
    @State private var errorMessage: String?
    @State private var loaded = false
    /// 保存校验未过的必填项 id（name/host/port/username/
    /// password 或 options 键），行内红字定位，不静默失败。
    @State private var missingKeys: Set<String> = []
    @State private var showAdvanced = false
    /// Tailscale 官方加入方式表单（账号登录/Auth Key/
    /// Headscale）与 WireGuard 密钥/Peer 表单。
    @State private var tsJoin = TailscaleJoinState.load(from: nil)
    @State private var wgEdit = WireGuardEditState.load(from: nil)
    /// MASQUE WARP：导入 usque config.json 的 sheet。
    @State private var showWarpImport = false

    /// MASQUE 当前是否选了 WARP 模式（mode=warp）。
    /// 字段集/必填/认证区都随它切换；通用模式不写
    /// mode 参数，与既有节点完全兼容。
    private var masqueWarpMode: Bool {
        (fields["mode"] ?? "")
            .trimmingCharacters(in: .whitespaces)
            .lowercased() == "warp"
    }
    @FocusState private var focusedField: String?

    private static let kinds: [(kind: ProxyNode.Kind, title: String)] = [
        (.ss, "Shadowsocks"), (.trojan, "Trojan"),
        (.vless, "VLESS"), (.vmess, "VMess"),
        (.hysteria2, "Hysteria2"), (.tuic, "TUIC"),
        (.snell, "Snell"), (.wireguard, "WireGuard"),
        (.tailscale, "Tailscale"), (.trusttunnel, "TrustTunnel"),
        (.socks5, "SOCKS5"), (.http, "HTTP"), (.https, "HTTPS"),
        (.socks5TLS, "SOCKS5-TLS"), (.h2Connect, "H2-CONNECT"),
        (.anytls, "AnyTLS"), (.ssh, "SSH"), (.masque, "MASQUE"),
        (.ssr, "SSR"), (.naive, "NaiveProxy"),
        (.shadowquic, "ShadowQUIC"),
        (.direct, "DIRECT"), (.reject, "REJECT"),
    ]

    /// 各协议表单字段：(options 键, 标签, 是否敏感)。
    private func fieldSpecs(for kind: ProxyNode.Kind)
        -> [(key: String, label: String, secure: Bool)] {
        var specs: [(key: String, label: String, secure: Bool)] = switch kind {
        case .ss:
            [("encrypt-method", "加密方式", false),
                    ("obfs", "混淆 obfs（http/tls）", false),
                    ("obfs-host", "混淆域名", false),
                    ("obfs-uri", "混淆 URI obfs-uri（simple-obfs）", false),
                    ("plugin", "插件 plugin", false),
                    ("plugin-opts", "插件参数 plugin-opts", false)]
        case .trojan:
            [("sni", "SNI（off=不发送）", false),
                    ("ws-path", "WebSocket 路径", false),
                    ("host", "WS Host（ws 域名）", false),
                    ("ws-headers", "WS 请求头", false),
                    ("transport", "传输（grpc）", false),
                    ("grpc-service-name", "gRPC 服务名", false),
                    ("client-cert", "客户端证书 client-cert（Keystore 名）", false)]
        case .vless:
            [("uuid", "UUID", true),
                    ("flow", "Flow（xtls-rprx-vision）", false),
                    ("encryption", "加密 encryption（none 或 ML-KEM 串）", false),
                    ("sni", "SNI（off=不发送）", false),
                    ("security", "安全（tls/reality）", false),
                    ("pbk", "REALITY 公钥 pbk", true),
                    ("sid", "REALITY Short ID", false),
                    ("spx", "REALITY SpiderX", false),
                    ("fp", "REALITY 指纹 fp（chrome/safari）", false),
                    ("reality-mldsa65-verify",
                     "REALITY ML-DSA-65 公钥", true),
                    ("ws-path", "WebSocket 路径", false),
                    ("host", "WS Host（ws 域名）", false),
                    ("ws-headers", "WS 请求头", false),
                    ("transport", "传输（grpc）", false),
                    ("grpc-service-name", "gRPC 服务名", false),
                    ("client-cert", "客户端证书 client-cert（Keystore 名）", false)]
        case .vmess:
            [("uuid", "UUID", true),
                    ("encrypt-method", "加密方式", false),
                    ("alter-id", "Alter ID", false),
                    ("sni", "SNI（off=不发送）", false),
                    ("ws-path", "WebSocket 路径", false),
                    ("host", "WS Host（ws 域名）", false),
                    ("ws-headers", "WS 请求头", false),
                    ("transport", "传输（grpc）", false),
                    ("grpc-service-name", "gRPC 服务名", false),
                    ("client-cert", "客户端证书 client-cert（Keystore 名）", false)]
        case .hysteria2:
            [("sni", "SNI（off=不发送）", false),
                    ("obfs", "混淆（salamander/gecko）", false),
                    ("obfs-password", "混淆密码", true),
                    ("port-range", "端口跳跃范围", false),
                    ("up", "上行带宽 Mbps", false),
                    ("down", "下行带宽 Mbps", false),
                    ("alpn", "ALPN", false),
                    ("gecko-password", "Gecko 混淆密码", true),
                    ("salamander-password",
                     "Salamander 混淆密码", true),
                    ("gecko-min-packet-size",
                     "Gecko 最小包长（默认 512）", false),
                    ("gecko-max-packet-size",
                     "Gecko 最大包长（默认 1200）", false),
                    ("congestion-control", "拥塞控制（bbr/cubic/reno）", false),
                    ("ech-config", "ECH 配置 ech-config（base64，可选）", false),
                    ("pinsha256", "证书指纹 pinsha256", false)]
        case .tuic:
            [("uuid", "UUID", true),
                    ("sni", "SNI（off=不发送）", false),
                    ("congestion-control", "拥塞控制", false),
                    ("alpn", "ALPN", false),
                    ("udp-relay-mode", "UDP 中继模式（native/quic）", false),
                    ("ech-config", "ECH 配置 ech-config（base64，可选）", false),
                    ("heartbeat-interval", "心跳间隔 ms", false)]
        case .snell:
            [("psk", "PSK", true),
                    ("version", "版本（4/5/6）", false),
                    ("userkey", "用户密钥 userkey（多用户服务端，留空不发送）", true),
                    ("mode", "v6 模式 mode（default/unshaped/unsafe-raw）", false),
                    ("obfs", "混淆 obfs（v4/v5 http）", false),
                    ("obfs-host", "混淆域名", false),
                    ("obfs-uri", "混淆 URI obfs-uri", false),
                    ("udp-port", "UDP 端口 udp-port（留空同 TCP）", false)]
        case .wireguard:
            [("section-name", "段名 section-name", false)]
        case .tailscale:
            [("section-name", "段名 section-name", false)]
        case .trusttunnel:
            [("protocol", "协议（http2/http3）", false),
                    ("sni", "SNI（off=不发送）", false),
                    ("addresses", "地址列表 addresses", false),
                    ("dns-upstreams", "DNS 上游 dns-upstreams", false),
                    ("certificate", "服务端证书 certificate（DER base64）", true),
                    ("subscription-url", "订阅地址 subscription-url", false),
                    ("ech-config", "ECH 配置 ech-config（仅 http3）", false),
                    ("client-random-prefix",
                     "ClientRandom 前缀 client-random-prefix", false),
                    ("client-random-auth-key",
                     "ClientRandom 认证键 client-random-auth-key", true),
                    ("tls-profile", "TLS 指纹 tls-profile", false),
                    ("has-ipv6", "含 IPv6 地址 has-ipv6", false)]
        case .https:
            [("sni", "SNI（off=不发送）", false),
                    ("client-cert", "客户端证书 client-cert（Keystore 名）", false)]
        case .socks5TLS:
            [("sni", "SNI（off=不发送）", false),
                    ("client-cert", "客户端证书 client-cert（Keystore 名）", false)]
        case .h2Connect:
            [("sni", "SNI（off=不发送）", false),
                    ("path", "路径 path", false)]
        case .anytls:
            [("sni", "SNI（off=不发送）", false),
                    ("idle-session-check-interval", "空闲检查间隔 s", false),
                    ("idle-session-timeout", "空闲超时 s", false),
                    ("min-idle-session", "最小空闲会话", false)]
        case .ssh:
            [("private-key", "私钥条目名 private-key（[Keystore]）", true),
                    ("private-key-passphrase", "私钥口令", true),
                    ("host-key", "主机公钥 host-key", false),
                    ("server-fingerprint", "主机指纹 server-fingerprint（SHA256:…）", false),
                    ("idle-timeout", "空闲超时 idle-timeout（秒）", false)]
        case .masque:
            // 模式二选一：通用 CONNECT-UDP（上方认证区
            // 用户名/密码）或 Cloudflare WARP
            // cf-connect-ip（设备私钥 + endpoint 公钥，
            // 无账号密码）。切换模式只换字段集，另一
            // 模式已填的值保留在内存、保存时不写出。
            masqueWarpMode
            ? [("mode", "模式", false),
                    ("private-key",
                     "设备私钥 private-key", true),
                    ("endpoint-public-key",
                     "Endpoint 公钥 endpoint-public-key",
                     false),
                    ("self-ip", "分配 IPv4 self-ip", false),
                    ("self-ip-v6",
                     "分配 IPv6 self-ip-v6", false),
                    ("sni", "SNI", false),
                    ("mtu", "MTU（默认 1280）", false)]
            : [("mode", "模式", false),
                    ("sni", "SNI（off=不发送）", false),
                    ("port-hopping",
                     "端口跳跃（如 5000;5001-5003）", false),
                    ("port-hopping-interval",
                     "端口跳跃间隔（秒）", false),
                    ("ech-config", "ECH 配置 ech-config（base64，可选）", false),
                    ("mtu", "MTU mtu（576-9000，可选）", false)]
        case .ssr:
            [("encrypt-method", "加密方式", false),
                    ("protocol", "协议 protocol", false),
                    ("protocol-param", "协议参数", false),
                    ("obfs", "混淆 obfs", false),
                    ("obfs-param", "混淆参数", false)]
        case .naive:
            [("sni", "SNI（off=不发送）", false),
                    ("transport", "传输（https/quic）", false),
                    ("ech-config", "ECH 配置 ech-config（仅 quic 传输）", false)]
        case .shadowquic:
            // username/password 在上方「认证」区（JLS
            // user_iv/user_pwd，必填）；sni 为伪装域名
            // （必填语义：留空以服务器域名为伪装域名，
            // 服务器为 IP 时必须填；不支持 off）。
            [("sni", "SNI 伪装域名（与服务端 jls-upstream 一致）", false),
                    ("alpn", "ALPN（默认 h3）", false),
                    ("congestion-control",
                     "拥塞控制（cubic/bbr/reno）", false)]
        case .reject:
            [("reject-variant",
              "拒绝方式（reject/reject-drop/reject-200/"
              + "reject-dict/reject-tinygif）", false)]
        case .socks5, .http, .direct:
            []
        }
        // TLS 通用字段：TCP 类给客户端指纹（默认 Apple，
        // 可选 Chromium/无）+ ALPN + 预期证书名；QUIC 类
        // 指纹不适用，只给 ALPN/预期证书名。SNI 填 off
        // 表示不发送 SNI、仍按服务器地址校验（REALITY 除外）。
        let tcpTLS: [ProxyNode.Kind] = [
            .trojan, .vless, .vmess, .https, .socks5TLS,
            .h2Connect, .anytls, .naive, .trusttunnel]
        let quicTLS: [ProxyNode.Kind] = [
            .hysteria2, .tuic, .masque]
        // ShadowQUIC JLS 认证替代证书校验：只给 ALPN，
        // 不给预期证书名/pin（填了配置校验明确拒绝）。
        // WARP 证书靠 endpoint 公钥钉扎、ALPN 固定 h3，
        // 通用 TLS 字段（预期证书名/pin/ALPN）不适用，
        // 不展示以免填出运行时必报错的组合。
        if (tcpTLS.contains(kind) || quicTLS.contains(kind)),
           !(kind == .masque && masqueWarpMode) {
            if tcpTLS.contains(kind) {
                specs.append((
                    "client-fingerprint",
                    "客户端指纹（auto/apple-26/chromium-155/none）",
                    false))
            }
            if !specs.contains(where: { $0.key == "alpn" }) {
                specs.append(("alpn", "ALPN（逗号分隔）", false))
            }
            specs.append((
                "server-cert-verify-name",
                "预期证书名 server-cert-verify-name", false))
            if !specs.contains(where: {
                $0.key == "server-cert-fingerprint-sha256"
                    || $0.key == "pinsha256"
            }) {
                specs.append((
                    "server-cert-fingerprint-sha256",
                    "证书指纹 SHA256（pin）", false))
            }
        }
        // gRPC 传输官方参数（gun/multi 模式 + 压缩）。
        if [.trojan, .vless, .vmess].contains(kind) {
            specs.append(("grpc-mode",
                          "gRPC 模式（gun/multi）", false))
            specs.append(("compression",
                          "gRPC 压缩（none/gzip）", false))
        }
        // shadow-tls 伪装层（v2/v3，官方字段）：
        // 填了密码即启用，SNI 为伪装域名。
        if [.ss, .ssr, .trojan, .vmess, .snell, .anytls,
            .naive, .ssh, .h2Connect].contains(kind) {
            specs.append(("shadow-tls-password",
                          "shadow-tls 密码（填了即启用）", true))
            specs.append(("shadow-tls-sni",
                          "shadow-tls 伪装域名", false))
            specs.append(("shadow-tls-version",
                          "shadow-tls 版本（2/3）", false))
        }
        return specs
    }

    private func toggleSpecs(for kind: ProxyNode.Kind)
        -> [(key: String, label: String)] {
        var specs: [(String, String)] = []
        if [.vless, .vmess].contains(kind) {
            specs.append(("tls", "TLS"))
            specs.append(("ws", "WebSocket"))
        }
        if kind == .trojan { specs.append(("ws", "WebSocket")) }
        if [.trojan, .vless, .vmess, .hysteria2, .tuic, .https,
            .trusttunnel, .anytls, .naive, .masque, .h2Connect,
            .socks5TLS].contains(kind),
           // WARP 靠公钥钉扎校验，不能跳过。
           !(kind == .masque && masqueWarpMode) {
            specs.append(("skip-cert-verify", "跳过证书校验"))
        }
        if kind == .snell {
            specs.append(("reuse", "连接复用 reuse（v4+）"))
        }
        if kind == .anytls {
            specs.append(("reuse", "会话复用 reuse"))
        }
        if kind == .tuic {
            specs.append(("disable-sni", "不发送 SNI disable-sni"))
            specs.append(("reduce-rtt", "0-RTT reduce-rtt"))
        }
        if kind == .shadowquic {
            specs.append(("zero-rtt", "0-RTT zero-rtt"))
        }
        if kind == .naive {
            specs.append(("padding", "流量填充 padding"))
        }
        if kind == .trusttunnel {
            specs.append(("anti-dpi", "抗 DPI 填充 anti-dpi"))
        }
        if kind == .shadowquic {
            // 关=QUIC datagram（大包受路径 MTU 限制），
            // 开=UDP over stream（大包可用）。
            specs.append(("udp-over-stream",
                          "UDP over stream（大包推荐）"))
        }
        if ![.direct, .reject, .wireguard, .tailscale].contains(kind) {
            specs.append(("udp-relay", "UDP 转发"))
        }
        // TFO（TCP Fast Open）：TCP 类协议通用，默认关
        // （需服务端支持，乱开可能连不上）。
        if ![.direct, .reject, .wireguard, .tailscale,
             .hysteria2, .tuic, .masque, .shadowquic].contains(kind) {
            specs.append(("tfo", "TCP Fast Open（TFO）"))
        }
        return specs
    }

    /// 全协议通用参数（此前只能在高级参数里手写）：
    /// 链式代理、出口接口、每策略 QUIC、测速与 IP 版本。
    private static let commonFieldSpecs:
        [(key: String, label: String, secure: Bool)] = [
        ("underlying-proxy", "前置代理 underlying-proxy（节点/组名/CELLULAR/CELLULAR-ONLY）", false),
        ("interface", "出口接口 interface（cellular/wifi/wired）", false),
        ("allow-other-interface", "接口不可用时回退 allow-other-interface（true/false）", false),
        ("hybrid", "Wi-Fi+蜂窝并用 hybrid（wifi-assist/hybrid/off）", false),
        ("dns-follow-interface", "DNS 跟随接口 dns-follow-interface（true/false）", false),
        ("block-quic", "阻止 QUIC（all-proxy/all/always-allow）", false),
        ("test-url", "测速 URL test-url", false),
        ("test-timeout", "测速超时 test-timeout（秒）", false),
        ("ip-version", "IP 版本（prefer-ipv4/prefer-ipv6/v4-only/v6-only）", false),
        ("no-error-alert", "连接失败不弹窗 no-error-alert（true/false）", false),
        ("tos", "TOS/DSCP tos（0-255）", false),
        ("ecn", "ECN ecn（true/false）", false),
        ("test-udp", "测速含 UDP test-udp（true/false）", false),
    ]

    /// 通用参数按协议过滤：Snell 运行时白名单不含
    /// interface/hybrid/ip-version 等通用键，填了保存
    /// 即成未知参数节点；REJECT 不接受任何通用参数。
    /// 其余协议（含 WARP/ShadowQUIC 作主节点或前置）
    /// 通用键均在运行时允许集内。
    private func commonSpecs(for kind: ProxyNode.Kind)
        -> [(key: String, label: String, secure: Bool)] {
        switch kind {
        case .reject:
            return []
        case .snell:
            return Self.commonFieldSpecs.filter {
                ["underlying-proxy", "block-quic",
                 "test-url", "test-timeout"].contains($0.key)
            }
        default:
            return Self.commonFieldSpecs
        }
    }


    // MARK: - 默认值（选协议即预填，不留一排空白）

    /// 各协议惯例端口：新建/切换协议时预填，可改。
    private static func defaultPort(for kind: ProxyNode.Kind) -> String {
        switch kind {
        case .ss, .ssr: return "8388"
        case .socks5: return "1080"
        case .http: return "8080"
        case .ssh: return "22"
        case .wireguard: return "51820"
        case .direct, .reject, .tailscale: return ""
        default: return "443"
        }
    }

    /// 字段默认值：与运行时缺省语义一致的才预填真值，
    /// 保存写出也无副作用；SNI 等只给占位示例不填值。
    private static func defaultFields(for kind: ProxyNode.Kind)
        -> [String: String] {
        switch kind {
        case .ss: return ["encrypt-method": "aes-256-gcm"]
        case .ssr: return ["encrypt-method": "aes-256-cfb",
                           "protocol": "origin", "obfs": "plain"]
        case .vmess: return ["encrypt-method": "auto",
                             "alter-id": "0", "transport": "tcp"]
        case .vless: return ["security": "tls", "transport": "tcp",
                             "encryption": "none"]
        case .trojan: return ["transport": "tcp"]
        case .hysteria2: return ["alpn": "h3",
                                 "congestion-control": "bbr"]
        case .tuic: return ["congestion-control": "bbr",
                            "alpn": "h3",
                            "udp-relay-mode": "native"]
        case .snell: return ["version": "5"]
        case .trusttunnel: return ["protocol": "http2"]
        case .shadowquic: return ["alpn": "h3",
                                  "congestion-control": "bbr"]
        case .naive: return ["transport": "https"]
        case .reject: return ["reject-variant": "reject"]
        default: return [:]
        }
    }

    /// 开关默认值：该开的开、该关的关，不留未定状态。
    /// TLS（vless/vmess）默认开；UDP 转发对原生支持 UDP
    /// 的协议默认开；跳过证书校验默认关（安全）；TFO
    /// 默认关（需服务端支持）；Snell 复用默认开；
    /// ShadowQUIC UDP over stream 默认开（大包可用）。
    private static func defaultToggles(for kind: ProxyNode.Kind)
        -> [String: Bool] {
        var result: [String: Bool] = [:]
        let udpOn: [ProxyNode.Kind] = [
            .ss, .ssr, .trojan, .vless, .vmess, .hysteria2,
            .tuic, .snell, .socks5, .shadowquic,
            // MASQUE（含 WARP connect-ip）运行时默认开
            // UDP，表单默认与之对齐，避免保存写出
            // udp-relay=false 把 UDP 关掉。
            .masque]
        result["udp-relay"] = udpOn.contains(kind)
        result["tls"] = true
        result["ws"] = false
        result["skip-cert-verify"] = false
        result["tfo"] = false
        // Snell 复用默认开；AnyTLS 会话复用默认关
        // （与运行时缺省一致，服务端支持再开）。
        result["reuse"] = kind != .anytls
        result["udp-over-stream"] = true
        // TUIC 官方默认发 SNI、0-RTT 关；ShadowQUIC
        // 0-RTT 关（票据恢复需服务端开启）；Naive
        // padding 默认开（官方流量填充）；TrustTunnel
        // anti-dpi 默认关。
        result["disable-sni"] = false
        result["reduce-rtt"] = false
        result["zero-rtt"] = false
        result["padding"] = true
        result["anti-dpi"] = false
        return result
    }

    /// 预填默认值：只填空位，不覆盖用户/导入已有值。
    /// forNew=false（编辑已有节点）时不预填 TLS/安全类
    /// 开关与 security，避免把明文/REALITY 节点改义；
    /// 其余语义缺省值照填，表单不再一排空白。
    private func applyDefaults(for kind: ProxyNode.Kind,
                               forNew: Bool) {
        if port.trimmingCharacters(in: .whitespaces).isEmpty {
            port = Self.defaultPort(for: kind)
        }
        for (key, value) in Self.defaultFields(for: kind) {
            if !forNew, key == "security" { continue }
            // WS 节点 transport 留空靠 ws 开关表达，
            // 预填 tcp 会与 ws 语义冲突。
            if !forNew, key == "transport",
               toggles["ws"] == true { continue }
            if (fields[key] ?? "").isEmpty { fields[key] = value }
        }
        for spec in toggleSpecs(for: kind) {
            if toggles[spec.key] != nil { continue }
            if !forNew, spec.key == "tls" { continue }
            toggles[spec.key] =
                Self.defaultToggles(for: kind)[spec.key] ?? false
        }
        // MASQUE WARP 官方默认值预填（只填空位）：
        // endpoint 162.159.198.2:443、SNI 官方域名、
        // 分配 IPv4 常见为 172.16.0.2；导入 usque
        // config.json 时以文件里的值为准覆盖。
        if kind == .masque, masqueWarpMode {
            if host.trimmingCharacters(
                in: .whitespaces).isEmpty {
                host = WarpMasque.defaultEndpointHost
            }
            if port.trimmingCharacters(
                in: .whitespaces).isEmpty {
                port = String(WarpMasque.defaultPort)
            }
            if (fields["sni"] ?? "").isEmpty {
                fields["sni"] = WarpMasque.defaultSNI
            }
            if (fields["self-ip"] ?? "").isEmpty {
                fields["self-ip"] = WarpMasque.defaultSelfIPv4
            }
        }
    }

    /// 必填 options 键（与 SurgeParser/RustProtocols
    /// 校验口径一致），保存时逐项指出缺哪项。
    private func requiredFieldKeys(for kind: ProxyNode.Kind)
        -> [String] {
        switch kind {
        case .ss, .ssr: return ["encrypt-method"]
        case .vless, .vmess, .tuic: return ["uuid"]
        case .snell: return ["psk", "version"]
        case .wireguard, .tailscale: return ["section-name"]
        case .masque:
            // WARP 必填三项（self-ip-v6 可选、sni/host/
            // port 有默认值预填）；通用模式无必填字段，
            // 账号密码可选。
            return masqueWarpMode
                ? ["private-key", "endpoint-public-key",
                   "self-ip"]
                : []
        default: return []
        }
    }

    private var passwordRequired: Bool {
        [.ss, .trojan, .hysteria2, .tuic, .anytls, .ssr,
         .trusttunnel, .shadowquic].contains(kind)
    }
    private var usernameRequired: Bool {
        [.trusttunnel, .ssh, .shadowquic].contains(kind)
    }

    /// 高级字段（折叠区）：低频/证书类参数默认收起，
    /// 常用参数一级可见；已有值时编辑页自动展开。
    private static let advancedKeys: Set<String> = [
        "client-cert", "ws-headers", "grpc-service-name",
        "spx", "fp", "reality-mldsa65-verify", "pinsha256",
        "gecko-min-packet-size", "gecko-max-packet-size",
        "heartbeat-interval", "idle-session-check-interval",
        "idle-session-timeout", "min-idle-session", "host-key",
        "private-key-passphrase", "padding", "addresses",
        "client-fingerprint", "server-cert-verify-name",
        "server-cert-fingerprint-sha256", "alpn",
        "port-hopping-interval", "grpc-mode", "compression",
        "shadow-tls-password", "shadow-tls-sni",
        "shadow-tls-version", "plugin-opts", "ech-config",
        "certificate", "subscription-url", "dns-upstreams",
        "server-fingerprint", "mtu", "obfs-uri",
        "client-random-prefix", "client-random-auth-key",
        "tls-profile", "has-ipv6", "tos", "ecn",
        "no-error-alert", "test-udp",
    ]

    /// 占位示例（灰字提示填什么样，不当真值保存）。
    private func placeholder(for key: String) -> String {
        switch key {
        case "sni":
            return kind == .masque && masqueWarpMode
                ? WarpMasque.defaultSNI
                : "如 example.com，留空用服务器域名"
        case "uuid": return "如 123e4567-e89b-12d3-a456-426614174000"
        case "encrypt-method": return "如 aes-256-gcm"
        case "psk": return "服务端设置的预共享密钥"
        case "version": return "4 / 5 / 6"
        case "section-name": return "如 office（对应配置段名）"
        case "ws-path": return "如 /ws"
        case "host": return "如 cdn.example.com"
        case "flow": return "xtls-rprx-vision 或留空"
        case "security": return "tls / reality / none"
        case "transport": return "tcp / ws / grpc"
        case "pbk": return "REALITY 公钥"
        case "sid": return "REALITY Short ID"
        case "obfs": return "留空表示不用混淆"
        case "obfs-host": return "如 www.bing.com"
        case "up", "down": return "如 50"
        case "port-range": return "如 20000-30000"
        case "test-timeout": return "默认 5"
        case "tls-profile": return "默认 / boringssl / none"
        case "has-ipv6": return "默认 true"
        case "ip-version": return "默认 prefer-ipv4"
        case "alter-id": return "默认 0"
        case "gecko-min-packet-size": return "默认 512"
        case "gecko-max-packet-size": return "默认 1200"
        case "test-url": return "默认 http://bing.com/"
        case "interface": return "cellular / wifi"
        case "block-quic": return "all-proxy / always-allow"
        case "private-key":
            return kind == .masque
                ? "usque config.json 的 private_key（base64）"
                : "SSH 私钥（与密码二选一）"
        case "endpoint-public-key":
            return "usque config.json 的 endpoint_pub_key（base64）"
        case "self-ip": return "如 172.16.0.2"
        case "self-ip-v6": return "如 2606:4700:110:xxxx::2，可留空"
        case "mtu": return kind == .masque && masqueWarpMode
            ? "默认 1280" : "留空用默认，如 1280"
        case "tos": return "如 184（DSCP EF），留空不用"
        case "underlying-proxy":
            return "前置节点/组名，如 WARP、ShadowQUIC 节点"
        default: return "可选，留空用默认"
        }
    }

    /// 一句大白话说明（字段下方小字）。
    private func hint(for key: String) -> String? {
        switch key {
        case "sni": return "TLS 握手时报的域名，一般与服务器证书一致；填 off 表示不发送。"
        case "uuid": return "服务端分配的用户 ID，照抄订阅/服务端给的值。"
        case "encrypt-method": return "必须与服务端一致，不一致连不上。"
        case "psk": return "必须与服务端 psk 一致。"
        case "version": return "必须与服务端 Snell 版本一致。"
        case "section-name": return "指向配置里的同名段，段内填私钥与 peer。"
        case "security": return "tls=普通 TLS，reality=REALITY（需填公钥），none=明文。"
        case "transport": return "tcp 直连最常见；ws/grpc 需服务端对应开启。"
        case "flow": return "仅 REALITY/Vision 服务端开启时填。"
        case "skip-cert-verify": return "默认关；自签证书才开，开了不校验真伪。"
        case "udp-relay": return "游戏/语音/QUIC 需要 UDP；服务端不支持时关掉。"
        case "tfo": return "默认关；服务端支持 TCP Fast Open 时才开。"
        case "tls": return "服务端开了 TLS 就开；明文节点关掉。"
        case "ws": return "走 WebSocket 传输时开，并填路径。"
        case "reuse": return "复用连接更快，服务端不支持时关掉。"
        case "udp-over-stream": return "开=UDP 走流、大包可用；关=QUIC datagram。"
        case "disable-sni": return "默认关；服务端证书与域名不一致时才开。"
        case "reduce-rtt", "zero-rtt": return "默认关；服务端开启 0-RTT 时开，首包更快。"
        case "padding": return "默认开；官方流量填充，抗流量分析。"
        case "anti-dpi": return "默认关；TrustTunnel 抗 DPI 填充，服务端支持时开。"
        case "encryption": return "VLESS 加密：none 为标准写法，ML-KEM 串照抄服务端。"
        case "plugin-opts": return "插件参数，如 obfs=http;obfs-host=example.com。"
        case "udp-relay-mode": return "native 走 QUIC datagram，quic 走流；与服务端一致。"
        case "congestion-control": return "与服务端一致，常用 bbr。"
        case "server-fingerprint": return "填了就严格校验主机指纹，防中间人。"
        case "ech-config": return "ECHConfigList 的 base64，服务端提供时填。"
        case "mode":
            return kind == .masque
                ? "通用=自建 MASQUE 服务（用户名/密码）；"
                    + "Cloudflare WARP=usque 注册的设备凭据，"
                    + "可用下方「导入 WARP 配置」一键填充。"
                : nil
        case "private-key":
            return kind == .masque
                ? "设备私钥，只保存在本机配置里，不要分享给别人。"
                : nil
        case "endpoint-public-key":
            return "用来校验 WARP endpoint 真伪，照抄 config.json 的 endpoint_pub_key。"
        case "self-ip":
            return "WARP 分配给这台设备的 IPv4，照抄 config.json 的 ipv4。"
        case "self-ip-v6":
            return "WARP 分配的 IPv6，照抄 config.json 的 ipv6；留空只用 IPv4。"
        case "mtu":
            return "隧道 MTU；WARP 默认 1280，大包丢/连不上时调小。"
        case "underlying-proxy":
            return "链式前置：先连前置再连本节点。前置可用 "
                + "WARP/ShadowQUIC/Hysteria2/TUIC/WireGuard/"
                + "Tailscale 等支持 UDP 中继的节点（UDP 类"
                + "主节点），或 CELLULAR/CELLULAR-ONLY。"
        case "no-error-alert":
            return "默认关；开后本节点连接失败不弹错误提示。"
        case "test-udp":
            return "默认关；开后测速同时测 UDP 可用性。"
        case "client-random-auth-key":
            return "TrustTunnel ClientRandom 派生键，照抄服务端；与 sni=off 不能组合。"
        default: return nil
        }
    }

    private var needsHostPort: Bool {
        ![.direct, .reject, .wireguard, .tailscale].contains(kind)
    }
    private var needsUsername: Bool {
        // 与 SurgeParser 必填/运行时消费口径一致：ssh 与
        // shadowquic（JLS user_iv）必填用户名，
        // masque/naive/h2-connect/socks5-tls 的
        // Basic/代理认证用户名可选但须有入口填写；
        // MASQUE WARP 靠设备私钥认证，无账号密码。
        [.socks5, .http, .https, .trusttunnel, .ssh, .masque,
         .naive, .h2Connect, .socks5TLS, .shadowquic].contains(kind)
            && !(kind == .masque && masqueWarpMode)
    }
    private var needsPassword: Bool {
        // anytls/ssr 解析必填 password，ssh 密码与私钥二选一，
        // 其余为认证密码；此前这些协议表单无密码入口，
        // 只能靠高级参数手写 password= 才能建出来。
        [.ss, .trojan, .hysteria2, .tuic, .trusttunnel,
         .socks5, .http, .https, .anytls, .ssr, .ssh, .masque,
         .naive, .shadowquic, .h2Connect, .socks5TLS]
            .contains(kind)
            && !(kind == .masque && masqueWarpMode)
    }


    /// 表单行：标签（必填带 *）+ 输入框（占位示例）+
    /// 大白话说明；校验未过时红字指出。
    @ViewBuilder
    private func editorRow(id: String, label: String,
                           required: Bool, placeholder: String,
                           hint: String?,
                           secure: Bool = false,
                           text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(required ? label + " *" : label)
                .font(.subheadline.weight(.medium))
            if secure {
                SecureField(placeholder, text: text)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .focused($focusedField, equals: id)
            } else {
                TextField(placeholder, text: text)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .focused($focusedField, equals: id)
            }
            if missingKeys.contains(id) {
                Text("必填，还没填")
                    .font(.caption)
                    .foregroundStyle(OrbitTheme.danger)
            } else if let hint {
                Text(hint)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .id(id)
    }

    /// 枚举字段选项（值域与引擎校验口径一致）：
    /// nil = 自由文本。首项空值表示未设置、用默认，
    /// Picker 选中即显示默认状态；当前未知值（如导入
    /// 的旧写法）由 specRow 补为「当前值」选项保留。
    private func pickerOptions(
        for key: String) -> [(value: String, label: String)]? {
        func plain(_ values: [String])
            -> [(value: String, label: String)] {
            values.map { ($0, $0) }
        }
        switch key {
        case "encrypt-method":
            switch kind {
            case .ss:
                return plain(["aes-128-gcm", "aes-192-gcm",
                              "aes-256-gcm",
                              "chacha20-ietf-poly1305",
                              "2022-blake3-aes-128-gcm",
                              "2022-blake3-aes-256-gcm",
                              "2022-blake3-chacha20-poly1305"])
            case .vmess:
                return plain(["auto", "aes-128-gcm",
                              "chacha20-poly1305", "none"])
            default:
                return nil
            }
        case "obfs":
            switch kind {
            case .ss:
                return [("", "不用混淆（默认）"),
                        ("http", "http"), ("tls", "tls")]
            case .snell:
                return [("", "不用混淆（默认）"),
                        ("http", "http")]
            case .hysteria2:
                return [("", "不用混淆（默认）"),
                        ("salamander", "salamander"),
                        ("gecko", "gecko")]
            default:
                return nil
            }
        case "transport":
            if kind == .naive {
                return [("", "默认（https）"),
                        ("https", "https"), ("quic", "quic")]
            }
            return [("", "默认（tcp）"), ("tcp", "tcp"),
                    ("ws", "ws"), ("grpc", "grpc")]
        case "flow":
            return [("", "不用（默认）"),
                    ("xtls-rprx-vision", "xtls-rprx-vision")]
        case "security":
            return [("", "默认"), ("tls", "tls"),
                    ("reality", "reality"), ("none", "none")]
        case "congestion-control":
            return [("", "默认（bbr）"), ("bbr", "bbr"),
                    ("cubic", "cubic"), ("reno", "reno")]
        case "udp-relay-mode":
            return [("", "默认（native）"),
                    ("native", "native"), ("quic", "quic")]
        case "version":
            return plain(["4", "5", "6"])
        case "mode":
            // MASQUE 模式二选一（通用不写 mode 参数，
            // 与既有节点兼容）；Snell v6 mode 值域不变。
            if kind == .masque {
                return [("", "通用（用户名/密码）"),
                        ("warp", "Cloudflare WARP")]
            }
            return [("", "默认（default）"),
                    ("default", "default"),
                    ("unshaped", "unshaped"),
                    ("unsafe-raw", "unsafe-raw")]
        case "protocol":
            // trusttunnel 协议；ssr protocol 值域开放，
            // 保持自由文本。
            return kind == .trusttunnel
                ? [("", "默认（http2）"), ("http2", "http2"),
                   ("http3", "http3")] : nil
        case "reject-variant":
            return [("", "默认（reject）")]
                + plain(["reject", "reject-drop",
                          "reject-200", "reject-dict",
                          "reject-tinygif", "reject-no-drop"])
        case "client-fingerprint":
            return [("", "默认"), ("auto", "auto"),
                    ("apple-26", "apple-26"),
                    ("chromium-155", "chromium-155"),
                    ("none", "none")]
        case "grpc-mode":
            return [("", "默认（gun）"), ("gun", "gun"),
                    ("multi", "multi")]
        case "compression":
            return [("", "默认（none）"), ("none", "none"),
                    ("gzip", "gzip")]
        case "shadow-tls-version":
            return [("", "默认（2）"), ("2", "2"),
                    ("3", "3")]
        case "interface":
            return [("", "默认"), ("cellular", "cellular"),
                    ("wifi", "wifi"), ("wired", "wired")]
        case "allow-other-interface",
             "dns-follow-interface", "no-error-alert",
             "ecn", "test-udp":
            return [("", "默认"), ("true", "true（开）"),
                    ("false", "false（关）")]
        case "hybrid":
            return [("", "默认"),
                    ("wifi-assist", "wifi-assist"),
                    ("hybrid", "hybrid"), ("off", "off")]
        case "block-quic":
            return [("", "默认（per-policy）"),
                    ("per-policy", "per-policy"),
                    ("all-proxy", "all-proxy"),
                    ("all", "all"),
                    ("always-allow", "always-allow")]
        case "ip-version":
            return [("", "默认"),
                    ("prefer-ipv4", "prefer-ipv4"),
                    ("prefer-ipv6", "prefer-ipv6"),
                    ("v4-only", "v4-only"),
                    ("v6-only", "v6-only")]
        case "tls-profile":
            return [("", "默认"), ("boringssl", "boringssl"),
                    ("none", "none")]
        case "has-ipv6":
            return [("", "默认（true）"),
                    ("true", "true（保留 IPv6 地址）"),
                    ("false", "false（过滤 IPv6 地址）")]
        default:
            return nil
        }
    }

    @ViewBuilder
    private func specRow(
        _ spec: (key: String, label: String, secure: Bool)
    ) -> some View {
        if let options = pickerOptions(for: spec.key) {
            let required = requiredFieldKeys(for: kind)
                .contains(spec.key)
            let current = fields[spec.key] ?? ""
            let shown = options.contains(
                where: { $0.value == current })
                ? options
                : options + [(current, "当前值 \(current)")]
            VStack(alignment: .leading, spacing: 4) {
                Picker(required ? spec.label + " *"
                                : spec.label,
                       selection: fieldBinding(spec.key)) {
                    ForEach(shown, id: \.0) { option in
                        Text(option.label).tag(option.value)
                    }
                }
                if missingKeys.contains(spec.key) {
                    Text("必填，还没填")
                        .font(.caption)
                        .foregroundStyle(OrbitTheme.danger)
                } else if let hint = hint(for: spec.key) {
                    Text(hint)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            .id(spec.key)
        } else {
            editorRow(id: spec.key, label: spec.label,
                      required: requiredFieldKeys(for: kind)
                          .contains(spec.key),
                      placeholder: placeholder(for: spec.key),
                      hint: hint(for: spec.key),
                      secure: spec.secure,
                      text: fieldBinding(spec.key))
        }
    }

    /// 开关行：显示当前开/关状态 + 说明，默认值已预填。
    @ViewBuilder
    private func toggleRow(
        _ spec: (key: String, label: String)
    ) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Toggle(isOn: toggleBinding(spec.key)) {
                HStack(spacing: 6) {
                    Text(spec.label)
                    Text(toggles[spec.key] == true ? "开" : "关")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(
                            toggles[spec.key] == true
                                ? OrbitTheme.success : .secondary)
                }
            }
            if let hint = hint(for: spec.key) {
                Text(hint)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    OrbitEditorHeader(
                        systemImage: "server.rack",
                        title: editing == nil ? "新增节点" : name,
                        subtitle: "按协议填写参数，保存后校验并热重载",
                        tint: .teal)
                }
                Section {
                    editorRow(id: "name", label: "节点名称",
                              required: true,
                              placeholder: "如 香港 01",
                              hint: "自己起的名字，策略组里按这个选。",
                              text: $name)
                    Picker("协议", selection: $kind) {
                        ForEach(Self.kinds, id: \.kind) { item in
                            Text(item.title).tag(item.kind)
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: "基本", systemImage: "server.rack",
                                       tint: .teal)
                } footer: {
                    if editing != nil {
                        Text("改名会自动同步策略组成员与规则策略引用。")
                    }
                }
                if needsHostPort {
                    Section {
                        editorRow(
                            id: "host",
                            label: kind == .masque
                                && masqueWarpMode
                                ? "Endpoint 地址" : "服务器地址",
                            required: true,
                            placeholder: kind == .masque
                                && masqueWarpMode
                                ? WarpMasque.defaultEndpointHost
                                : "域名或 IP，如 hk.example.com",
                            hint: kind == .masque
                                && masqueWarpMode
                                ? "WARP endpoint，默认 "
                                    + "\(WarpMasque.defaultEndpointHost)"
                                    + "；导入 config.json 时自动填 endpoint_v4。"
                                : "填服务端的域名或 IP，不要带 http:// 前缀。",
                            text: $host)
                            .keyboardType(.URL)
                        editorRow(id: "port", label: "端口",
                                  required: true,
                                  placeholder: Self.defaultPort(for: kind),
                                  hint: "已按协议预填惯例端口，与服务端不一致时改。",
                                  text: $port)
                            .keyboardType(.numberPad)
                    } header: {
                        OrbitSectionHeader(title: "服务器",
                                           systemImage: "network", tint: .teal)
                    }
                }
                if needsUsername || needsPassword {
                    Section {
                        if needsUsername {
                            editorRow(
                                id: "username", label: "用户名",
                                required: usernameRequired,
                                placeholder: "服务端账号",
                                hint: usernameRequired
                                    ? "必填，照抄服务端给的账号。"
                                    : "服务端没设账号就留空。",
                                text: $username)
                        }
                        if needsPassword {
                            editorRow(
                                id: "password", label: "密码",
                                required: passwordRequired,
                                placeholder: "服务端密码",
                                hint: passwordRequired
                                    ? "必填，必须与服务端一致。"
                                    : "服务端没设密码就留空。",
                                secure: true, text: $password)
                        }
                    } header: {
                        OrbitSectionHeader(title: "认证",
                                           systemImage: "key", tint: .orange)
                    }
                }
                if !fieldSpecs(for: kind).filter({
                    !Self.advancedKeys.contains($0.key)
                }).isEmpty || !toggleSpecs(for: kind).isEmpty {
                Section {
                    ForEach(fieldSpecs(for: kind).filter {
                        !Self.advancedKeys.contains($0.key)
                    }, id: \.key) { spec in
                        specRow(spec)
                    }
                    ForEach(toggleSpecs(for: kind), id: \.key) { spec in
                        toggleRow(spec)
                    }
                } header: {
                    OrbitSectionHeader(title: "协议参数",
                                       systemImage: "slider.horizontal.3",
                                       tint: .indigo)
                } footer: {
                    Text("带 * 为必填；已预填的默认值与服务端不一致时改。高级参数在下方折叠区，一般不用动。")
                }
                }
                if kind == .masque {
                    Section {
                        Button {
                            showWarpImport = true
                        } label: {
                            OrbitIconLabel(
                                title: "导入 WARP 配置",
                                systemImage: "square.and.arrow.down",
                                tint: .orange)
                        }
                    } header: {
                        OrbitSectionHeader(
                            title: "Cloudflare WARP",
                            systemImage: "cloud", tint: .orange)
                    } footer: {
                        Text("粘贴或选择 usque 注册生成的 config.json，一键填充 endpoint、私钥、公钥与分配地址并切到 WARP 模式；文件里的 id 与 access_token 不会保存。")
                    }
                }
                if kind == .tailscale {
                    TailscaleJoinSection(
                        join: $tsJoin,
                        nodeName: name.trimmingCharacters(
                            in: .whitespaces),
                        sectionName: (fields["section-name"] ?? "")
                            .trimmingCharacters(in: .whitespaces))
                }
                if kind == .wireguard {
                    WireGuardEditSection(wg: $wgEdit)
                }
                Section {
                    DisclosureGroup(isExpanded: $showAdvanced) {
                        ForEach(fieldSpecs(for: kind).filter {
                            Self.advancedKeys.contains($0.key)
                        }, id: \.key) { spec in
                            specRow(spec)
                        }
                        if kind != .reject {
                            ForEach(commonSpecs(for: kind),
                                    id: \.key) { spec in
                                specRow(spec)
                            }
                        }
                        VStack(alignment: .leading, spacing: 4) {
                            Text("其它参数（key=value）")
                                .font(.subheadline.weight(.medium))
                            TextEditor(text: $extraOptions)
                                .font(.system(.footnote,
                                              design: .monospaced))
                                .frame(minHeight: 70)
                                .autocorrectionDisabled()
                                .textInputAutocapitalization(.never)
                            Text("每行一个 key=value，表单未覆盖的参数在此编辑；留空即删除。")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    } label: {
                        OrbitIconLabel(
                            title: "高级参数（一般不用改）",
                            systemImage: "curlybraces", tint: .gray)
                    }
                } footer: {
                    Text("证书指纹、链式代理、测速等低频参数在此；已有值的节点会自动展开。underlying-proxy 也可填 CELLULAR/CELLULAR-ONLY 作上一跳，block-quic 覆盖 [General]。")
                }
                if kind == .wireguard || kind == .tailscale {
                    Section {
                        let sectionName = (fields["section-name"] ?? "")
                            .trimmingCharacters(in: .whitespaces)
                        if sectionName.isEmpty {
                            Text("先填写上方 section-name，即可在此编辑段内容。")
                                .foregroundStyle(.secondary)
                        } else {
                            NavigationLink {
                                NamedSectionEntriesView(
                                    section: (kind == .wireguard
                                        ? "WireGuard " : "Tailscale ")
                                        + sectionName)
                            } label: {
                                OrbitIconLabel(
                                    title: "编辑段内容 [\(kind == .wireguard ? "WireGuard" : "Tailscale") \(sectionName)]",
                                    systemImage: "square.and.pencil",
                                    tint: .teal)
                            }
                        }
                    } header: {
                        OrbitSectionHeader(title: "段内容",
                                           systemImage: "rectangle.stack",
                                           tint: .teal)
                    } footer: {
                        Text("私钥/auth-key、peer、exit-node 等段内参数在此增删改（列表遮罩）；段不存在时新增第一条即建段。也可在「配置 > 内容编辑 > 具名段落」进入。")
                    }
                }
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "xmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(OrbitTheme.danger)
                    }
                }
            }
            .orbitListStyle(accent: .teal)
            .navigationTitle(editing == nil ? "新增节点" : "编辑节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("保存") { save() }.bold()
                }
            }
            .onAppear(perform: load)
            .onChange(of: kind) { newKind in
                // 切换协议：端口若还是旧协议默认值则换新
                // 默认，其余空位预填新协议默认值。
                let defaults = Self.kinds.map {
                    Self.defaultPort(for: $0.kind)
                }
                if defaults.contains(port) {
                    port = Self.defaultPort(for: newKind)
                }
                // mode 在 MASQUE（warp）与 Snell v6
                // （default/unshaped/unsafe-raw）值域不同，
                // 跨协议残留会写出必报错的组合，切换时清掉
                // 不属于新协议的值。
                let modeValue = (fields["mode"] ?? "")
                    .lowercased()
                if newKind == .masque,
                   !["", "generic", "warp"].contains(modeValue) {
                    fields["mode"] = nil
                } else if newKind == .snell,
                          !["", "default", "unshaped",
                            "unsafe-raw"].contains(modeValue) {
                    fields["mode"] = nil
                } else if newKind != .masque,
                          newKind != .snell,
                          !modeValue.isEmpty {
                    fields["mode"] = nil
                }
                applyDefaults(for: newKind,
                              forNew: editing == nil)
                missingKeys = []
                errorMessage = nil
            }
            .onChange(of: fields["mode"]) { _ in
                // MASQUE 切到 WARP：预填官方默认值
                // （endpoint/SNI/分配 IPv4），不覆盖
                // 已填值；切回通用不清理 WARP 字段，
                // 保存时按模式决定写出哪些参数。
                guard kind == .masque else { return }
                applyDefaults(for: .masque,
                              forNew: editing == nil)
                missingKeys = []
                errorMessage = nil
            }
            .fullScreenCover(isPresented: $showWarpImport) {
                WarpImportView { imported in
                    applyWarpImport(imported)
                }
            }
        }
    }

    /// usque config.json 导入填充：切 WARP 模式并
    /// 覆盖 endpoint/密钥/分配地址；账号密码与通用
    /// 模式专有参数清掉，避免保存时组合报错。
    /// id/access_token 在解析层已丢弃，不进表单。
    private func applyWarpImport(
        _ imported: WarpMasque.ImportedConfig) {
        kind = .masque
        host = imported.host
        port = String(imported.port)
        username = ""
        password = ""
        for (key, value) in imported.options {
            fields[key] = value
        }
        if imported.selfIPv6.isEmpty {
            fields["self-ip-v6"] = ""
        }
        for key in ["port-hopping", "port-hopping-interval",
                    "ech-config", "alpn",
                    "server-cert-verify-name",
                    "server-cert-fingerprint-sha256"] {
            fields[key] = nil
        }
        toggles["skip-cert-verify"] = nil
        let conflictKeys: Set<String> = [
            "port-hopping", "port-hopping-interval",
            "ech", "ech-config", "ech-config-list", "path",
            "username", "password", "skip-cert-verify",
        ]
        extraOptions = extraOptions
            .components(separatedBy: "\n")
            .filter { line in
                guard let eq = line.firstIndex(of: "=")
                else { return true }
                let key = line[..<eq]
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                return !conflictKeys.contains(key)
            }
            .joined(separator: "\n")
        if editing == nil,
           name.trimmingCharacters(in: .whitespaces)
               .isEmpty {
            name = "Cloudflare WARP"
        }
        missingKeys = []
        errorMessage = nil
    }

    private func fieldBinding(_ key: String) -> Binding<String> {
        Binding(get: { fields[key] ?? "" },
                set: { fields[key] = $0 })
    }
    private func toggleBinding(_ key: String) -> Binding<Bool> {
        Binding(get: { toggles[key] ?? false },
                set: { toggles[key] = $0 })
    }

    /// 段名预填：节点名净化 + -ts/-wg（与 NodeURI
    /// 段名生成同口径）。
    private static func defaultSectionName(
        nodeName: String, kind: ProxyNode.Kind
    ) -> String {
        let sanitized = nodeName.map {
            $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_"
                ? $0 : "-"
        }
        let base = String(sanitized)
            .trimmingCharacters(in: CharacterSet(
                charactersIn: "-"))
        return (base.isEmpty ? "node" : base)
            + (kind == .tailscale ? "-ts" : "-wg")
    }

    /// 把段条目写入配置文本：空值删条目，非空 upsert。
    /// 密钥值只进配置文本，不记日志。
    private func applySectionEntries(
        _ entries: [(String, String)], section: String,
        text: String
    ) -> String {
        var result = text
        for (key, value) in entries {
            if value.isEmpty {
                if let entry = ProfileTextEditor.entry(
                    named: key, in: section, text: result),
                   let deleted = ProfileTextEditor.delete(
                       entry, text: result) {
                    result = deleted
                }
            } else {
                result = ProfileTextEditor.upsertNamed(
                    section: section,
                    line: "\(key) = \(value)",
                    text: result)
            }
        }
        return result
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        guard let node = editing else {
            kind = presetKind
            // 新建即预填：端口/加密/传输/TLS/UDP 等
            // 全部有默认值，不留一排空白。
            applyDefaults(for: presetKind, forNew: true)
            tsJoin = TailscaleJoinState.load(from: nil)
            wgEdit = WireGuardEditState.load(from: nil)
            return
        }
        name = node.name
        kind = node.kind
        host = node.host ?? ""
        port = node.port.map(String.init) ?? ""
        username = node.username ?? ""
        password = node.password ?? ""
        // MASQUE 先归位 mode：字段集随模式切换，
        // 不先定模式，WARP 的 private-key 等会被
        // 误判为未知参数塞进高级参数区。
        if node.kind == .masque {
            fields["mode"] = node.option("mode") ?? ""
        }
        let knownKeys = Set(fieldSpecs(for: node.kind).map(\.key)
                            + toggleSpecs(for: node.kind).map(\.key)
                            + commonSpecs(for: node.kind)
                                .map(\.key))
        var extra: [String] = []
        for key in node.options.keys.sorted() {
            let value = node.options[key] ?? ""
            // wg-*/ts-* 段内容不进表单，避免误改密钥结构。
            if key.hasPrefix("wg-") || key.hasPrefix("ts-") { continue }
            // username/password 已在认证区（options 里的
            // 同名键载入时归位，见下），不重复进高级参数，
            // 避免保存写出重复键。
            if key == "username", needsUsername { continue }
            if key == "password", needsPassword { continue }
            if toggleSpecs(for: node.kind).contains(where: { $0.key == key }) {
                toggles[key] = ProxyNode.isTruthyOption(value)
            } else if knownKeys.contains(key) {
                fields[key] = value
            } else {
                extra.append("\(key)=\(value)")
            }
        }
        extraOptions = extra.joined(separator: "\n")
        // 旧写法位置：uuid 只在 username（vmess Surge 写法）、
        // snell psk 只在 password 时，表单字段为空会误以为
        // 没填、保存即丢；载入时归位到协议字段。
        if [.vless, .vmess, .tuic].contains(node.kind),
           (fields["uuid"] ?? "").isEmpty,
           let user = node.username, !user.isEmpty {
            fields["uuid"] = user
        }
        if node.kind == .snell,
           (fields["psk"] ?? "").isEmpty,
           let pass = node.password, !pass.isEmpty {
            fields["psk"] = pass
        }
        // userkey 别名 user-key/user_key 归位到表单字段，
        // 并从高级参数移除别名行，避免保存写出重复键。
        if node.kind == .snell,
           (fields["userkey"] ?? "").isEmpty {
            for alias in ["user-key", "user_key"] {
                if let value = node.option(alias), !value.isEmpty {
                    fields["userkey"] = value
                    extraOptions = extraOptions
                        .components(separatedBy: "\n")
                        .filter { !$0.hasPrefix(alias + "=") }
                        .joined(separator: "\n")
                    break
                }
            }
        }
        // 导入节点 username 可能只在 options：归位到
        // 认证区，避免保存时丢弃（shadowquic 必填）。
        if username.isEmpty,
           let optionUser = node.option("username"),
           !optionUser.isEmpty {
            username = optionUser
        }
        if password.isEmpty,
           let optionPass = node.option("password"),
           !optionPass.isEmpty {
            password = optionPass
        }
        // Tailscale/WireGuard 加入表单回填（段合并后
        // ts-*/wg-* options）；内联形态无段名时预填段名，
        // 保存时统一写成段形态。
        tsJoin = TailscaleJoinState.load(from: node)
        wgEdit = WireGuardEditState.load(from: node)
        if [.tailscale, .wireguard].contains(node.kind),
           (fields["section-name"] ?? "")
               .trimmingCharacters(in: .whitespaces).isEmpty {
            fields["section-name"] = Self.defaultSectionName(
                nodeName: node.name, kind: node.kind)
        }
        // 别名键归位到表单字段（cipher/cc/aid 等导入形态），
        // 避免默认值预填覆盖别名语义、保存写双键。
        // 别名归位须按协议守卫：如 path 在 h2-connect
        // 是本字段、在 trojan 才是 ws-path 别名；无守卫
        // 会把值塞进本协议不写出的字段而丢失。
        let aliases: [(String, [String],
                       Set<ProxyNode.Kind>)] = [
            ("encrypt-method",
             ["cipher", "security-cipher", "method"],
             [.ss, .ssr, .vmess]),
            ("alter-id", ["aid", "alterid"], [.vmess]),
            ("congestion-control",
             ["cc", "congestion-controller",
              "congestion_control"],
             [.hysteria2, .tuic, .shadowquic]),
            ("transport", ["type"],
             [.trojan, .vless, .vmess, .naive]),
            ("ws-path", ["path"], [.trojan, .vless, .vmess]),
            ("grpc-service-name",
             ["service-name", "servicename"],
             [.trojan, .vless, .vmess]),
            ("pbk", ["reality-public-key"], [.vless]),
            ("sid", ["reality-short-id"], [.vless]),
            ("plugin-opts", ["plugin_opts"], [.ss]),
            ("heartbeat-interval", ["heartbeat"], [.tuic]),
            ("ech-config", ["ech-config-list"],
             [.hysteria2, .tuic, .masque, .naive,
              .trusttunnel]),
            ("up", ["upload-bandwidth"], [.hysteria2]),
            ("down", ["download-bandwidth"], [.hysteria2]),
            ("port-range", ["port-hopping"], [.hysteria2]),
        ]
        for (canonical, names, kinds) in aliases
        where kinds.contains(node.kind)
            && (fields[canonical] ?? "").isEmpty {
            for alias in names {
                if let value = node.option(alias), !value.isEmpty {
                    fields[canonical] = value
                    extraOptions = extraOptions
                        .components(separatedBy: "\n")
                        .filter { !$0.hasPrefix(alias + "=") }
                        .joined(separator: "\n")
                    break
                }
            }
        }
        // 编辑已有节点空位预填语义默认值（不改义项已在
        // applyDefaults 内排除），表单不留一排空白。
        applyDefaults(for: node.kind, forNew: false)
        // 已有高级/通用参数值的节点自动展开折叠区，
        // 与页脚说明一致，不让用户以为参数丢了。
        let advancedFilled = fieldSpecs(for: node.kind)
            .filter { Self.advancedKeys.contains($0.key) }
            .contains {
                !(fields[$0.key] ?? "")
                    .trimmingCharacters(in: .whitespaces)
                    .isEmpty
            }
        let commonFilled = commonSpecs(for: node.kind)
            .contains {
                !(fields[$0.key] ?? "")
                    .trimmingCharacters(in: .whitespaces)
                    .isEmpty
            }
        if advancedFilled || commonFilled
            || !extraOptions.isEmpty {
            showAdvanced = true
        }
        // udp-over-stream 别名（导入形态）归位到开关，
        // 并从高级参数移除别名行，避免保存时别名冲突。
        if node.kind == .shadowquic {
            for alias in ["zero_rtt", "reduce-rtt"] {
                if let value = node.option(alias) {
                    toggles["zero-rtt"] =
                        ProxyNode.isTruthyOption(value)
                    extraOptions = extraOptions
                        .components(separatedBy: "\n")
                        .filter { !$0.hasPrefix(alias + "=") }
                        .joined(separator: "\n")
                }
            }
            for alias in ["udp_over_stream", "over-stream",
                          "over_stream"] {
                if let value = node.option(alias) {
                    toggles["udp-over-stream"] =
                        ProxyNode.isTruthyOption(value)
                    extraOptions = extraOptions
                        .components(separatedBy: "\n")
                        .filter { !$0.hasPrefix(alias + "=") }
                        .joined(separator: "\n")
                }
            }
        }
    }


    /// 逐协议官方格式校验（保存前）：字段名/语义/取值
    /// 按各协议官方标准，错误大白话指出改哪项。
    /// 与运行时校验口径一致，提前到保存时报，不等连接。
    private func protocolValidationError() -> String? {
        func field(_ key: String) -> String {
            (fields[key] ?? "").trimmingCharacters(in: .whitespaces)
        }
        func isUUID(_ text: String) -> Bool {
            UUID(uuidString: text) != nil
        }
        let tos = field("tos")
        let tosValue = tos.lowercased().hasPrefix("0x")
            ? Int(tos.dropFirst(2), radix: 16) : Int(tos)
        if !tos.isEmpty,
           tosValue.map({ !(0...255).contains($0) }) ?? true {
            return "tos 应为 0-255 的整数（可 0x 十六进制），或留空不用。"
        }
        switch kind {
        case .tailscale:
            return tsJoin.validationError()
        case .wireguard:
            return wgEdit.validationError()
        case .ss:
            let method = field("encrypt-method").lowercased()
            let known = [
                "aes-128-gcm", "aes-192-gcm", "aes-256-gcm",
                "chacha20-ietf-poly1305", "chacha20-poly1305",
                "2022-blake3-aes-128-gcm",
                "2022-blake3-aes-256-gcm",
                "2022-blake3-chacha20-poly1305",
                "2022-blake3-chacha20-ietf-poly1305",
                "aes-128-cfb", "aes-192-cfb", "aes-256-cfb",
                "aes-128-ctr", "aes-192-ctr", "aes-256-ctr",
                "camellia-128-cfb", "camellia-192-cfb",
                "camellia-256-cfb", "chacha20-ietf",
                "chacha20", "salsa20", "rc4-md5", "none",
            ]
            if !known.contains(method) {
                return "加密方式 \(method) 不是 Shadowsocks "
                    + "官方方法，常用 aes-256-gcm 或 "
                    + "2022-blake3-aes-256-gcm。"
            }
            // SS2022（SIP022）PSK 必须是对应长度的 base64
            // 密钥（可冒号拼接 iPSK:uPSK 多用户）。
            let ssObfs = field("obfs").lowercased()
            if !ssObfs.isEmpty,
               !["http", "tls"].contains(ssObfs) {
                return "SS 混淆 obfs 应为 http 或 tls，或留空不用。"
            }
            if !ssObfs.isEmpty, field("obfs-host").isEmpty {
                return "SS 混淆还缺混淆域名 obfs-host。"
            }
            if !ssObfs.isEmpty, !field("plugin").isEmpty {
                return "SS 混淆 obfs 与 plugin 二选一："
                    + "用 obfs 就清空 plugin，反之亦然。"
            }
            if method.hasPrefix("2022-blake3-") {
                let want = method.contains("aes-128") ? 16 : 32
                for part in password.split(separator: ":") {
                    let text = String(part)
                    guard let data = Data(base64Encoded: text),
                          data.count == want else {
                        return "SS2022 密码须为 \(want) 字节密钥的 "
                            + "base64（服务端 ssserver 生成），"
                            + "普通口令不行。"
                    }
                }
            }
        case .ssr:
            let protocols = [
                "origin", "auth_sha1_v4", "auth_aes128_md5",
                "auth_aes128_sha1", "auth_chain_a",
                "auth_chain_b", "auth_chain_c", "auth_chain_d",
                "auth_chain_e", "auth_chain_f",
            ]
            let obfsList = [
                "plain", "http_simple", "http_post",
                "random_head", "tls1.2_ticket_auth",
                "tls1.2_ticket_fastauth",
            ]
            if !protocols.contains(field("protocol").lowercased()) {
                return "SSR protocol 应为 origin / auth_chain_a 等官方值。"
            }
            if !obfsList.contains(field("obfs").lowercased()) {
                return "SSR obfs 应为 plain / http_simple / "
                    + "tls1.2_ticket_auth 等官方值。"
            }
        case .vless, .vmess, .tuic:
            if !isUUID(field("uuid")) {
                return "UUID 格式不对，应为 "
                    + "123e4567-e89b-12d3-a456-426614174000 形式。"
            }
            if kind == .vless {
                let security = field("security").lowercased()
                if !["", "tls", "reality", "none"]
                    .contains(security) {
                    return "security 应为 tls / reality / none。"
                }
                if security == "reality", field("pbk").isEmpty {
                    return "REALITY 还缺公钥 pbk（服务端 x25519 公钥）。"
                }
                let flow = field("flow").lowercased()
                if !flow.isEmpty, flow != "xtls-rprx-vision" {
                    return "flow 只支持 xtls-rprx-vision 或留空。"
                }
            }
            if kind == .vmess {
                let method = field("encrypt-method").lowercased()
                if !["auto", "aes-128-gcm", "chacha20-poly1305",
                     "none", "zero"]
                    .contains(method) {
                    return "VMess 加密应为 auto / aes-128-gcm / "
                        + "chacha20-poly1305 / none。"
                }
                if Int(field("alter-id")) == nil {
                    return "Alter ID 应为数字，新服务端填 0。"
                }
            }
            if kind == .tuic {
                let cc = field("congestion-control").lowercased()
                if !cc.isEmpty,
                   !["bbr", "cubic", "new_reno", "reno"]
                       .contains(cc) {
                    return "拥塞控制应为 bbr / cubic / new_reno。"
                }
                let mode = field("udp-relay-mode").lowercased()
                if !mode.isEmpty,
                   !["native", "quic"].contains(mode) {
                    return "UDP 中继模式应为 native 或 quic。"
                }
            }
        case .trojan:
            let transport = field("transport").lowercased()
            if !["", "tcp", "ws", "grpc"].contains(transport) {
                return "传输应为 tcp / ws / grpc。"
            }
        case .hysteria2:
            let obfs = field("obfs").lowercased()
            if !obfs.isEmpty,
               !["salamander", "gecko"].contains(obfs) {
                return "混淆 obfs 应为 salamander 或 gecko，或留空不用。"
            }
            if !obfs.isEmpty,
               field("obfs-password").utf8.count < 4,
               field("gecko-password").isEmpty,
               field("salamander-password").isEmpty {
                return "混淆密码至少 4 字节。"
            }
            for key in ["up", "down"] {
                let value = field(key)
                if !value.isEmpty,
                   Double(value.replacingOccurrences(
                       of: "Mbps", with: "")
                       .trimmingCharacters(in: .whitespaces))
                       .map({ $0 <= 0 }) ?? true {
                    return "带宽应为 Mbps 数字，如 50。"
                }
            }
        case .snell:
            guard let version = Int(field("version")),
                  [4, 5, 6].contains(version) else {
                return "Snell 版本应为 4 / 5 / 6，与服务端一致。"
            }
            if version < 6, !field("mode").isEmpty {
                return "mode 仅 Snell v6 可用。"
            }
            if field("userkey").utf8.count > 255 {
                return "userkey 至多 255 字节。"
            }
        case .ssh:
            if password.isEmpty, field("private-key").isEmpty {
                return "SSH 选一种认证：填密码，或填 [Keystore] "
                    + "里的私钥条目名。"
            }
            if !field("private-key-passphrase").isEmpty {
                return "加密私钥口令暂不支持，请用未加密私钥。"
            }
        case .shadowquic:
            let sni = field("sni")
            if sni.lowercased() == "off" {
                return "ShadowQUIC 的 SNI 是伪装域名，不能填 off。"
            }
            let sqCC = field("congestion-control").lowercased()
            if !sqCC.isEmpty,
               !["cubic", "bbr", "reno", "new_reno"]
                   .contains(sqCC) {
                return "拥塞控制应为 cubic / bbr / reno。"
            }
            if sni.isEmpty,
               host.trimmingCharacters(in: .whitespaces)
                   .allSatisfy({ $0.isNumber || $0 == "." }) {
                return "服务器是 IP 时必须填 SNI 伪装域名"
                    + "（与服务端 jls-upstream 一致）。"
            }
        case .naive:
            let transport = field("transport").lowercased()
            if !["", "https", "quic"].contains(transport) {
                return "Naive 传输应为 https 或 quic。"
            }
            if !field("ech-config").isEmpty,
               transport != "quic" {
                return "Naive 的 ECH 仅 quic 传输可用，"
                    + "请把传输改 quic 或清空 ech-config。"
            }
        case .trusttunnel:
            let proto = field("protocol").lowercased()
            if !["", "http2", "h2", "http3", "h3"]
                .contains(proto) {
                return "TrustTunnel 协议应为 http2 或 http3。"
            }
            if !field("ech-config").isEmpty,
               !["http3", "h3"].contains(proto) {
                return "TrustTunnel 的 ECH 仅 http3 可用，"
                    + "请改协议 http3 或清空 ech-config。"
            }
            let tlsProfile = field("tls-profile").lowercased()
            if !["", "boringssl", "none"].contains(tlsProfile) {
                return "tls-profile 应为 boringssl 或 none，或留空。"
            }
        case .reject:
            let variant = field("reject-variant").lowercased()
            if !variant.isEmpty,
               !["reject", "reject-drop", "reject-no-drop",
                 "reject-200", "reject-dict", "reject-tinygif",
                 "reject-img"].contains(variant) {
                return "拒绝方式应为 reject / reject-drop / "
                    + "reject-200 / reject-dict / reject-tinygif。"
            }
        case .masque:
            let mtu = field("mtu")
            if !mtu.isEmpty,
               Int(mtu).map({ !(576...9000).contains($0) })
                   ?? true {
                return "MTU 应为 576-9000 的整数，WARP 常用 1280，或留空用默认。"
            }
            let mode = field("mode").lowercased()
            if !["", "generic", "warp"].contains(mode) {
                return "模式应为「通用」或「Cloudflare WARP」，"
                    + "请在上方模式里重新选择。"
            }
            if mode == "warp" {
                if let error = WarpMasque.validationError(
                    privateKey: field("private-key"),
                    endpointPublicKey: field(
                        "endpoint-public-key"),
                    selfIPv4: field("self-ip"),
                    selfIPv6: field("self-ip-v6")) {
                    return error
                }
                if field("sni").lowercased() == "off" {
                    return "WARP 的 SNI 不能填 off"
                        + "（需发 SNI 选站），默认 "
                        + WarpMasque.defaultSNI + "。"
                }
            }
        case .direct, .http, .https, .socks5,
             .socks5TLS, .h2Connect, .anytls:
            break
        }
        return nil
    }

    /// 服务器地址归一：用户常整段粘贴
    /// https://hk.example.com:8443/ 或 hk.example.com:8443，
    /// 原样写进配置连接必失败且原因难查。剥 scheme/
    /// 路径，host:port 拆出端口（IPv6 带括号保留）。
    private func normalizeHostPort() {
        port = port.trimmingCharacters(in: .whitespaces)
        var value = host.trimmingCharacters(in: .whitespaces)
        if let schemeRange = value.range(of: "://") {
            value = String(value[schemeRange.upperBound...])
        }
        if let slash = value.firstIndex(of: "/") {
            value = String(value[..<slash])
        }
        if value.hasPrefix("["),
           let close = value.firstIndex(of: "]") {
            let inside = String(
                value[value.index(after: value.startIndex)..<close])
            let rest = String(value[value.index(after: close)...])
            if rest.hasPrefix(":"),
               let parsed = Int(rest.dropFirst()),
               (1...65535).contains(parsed) {
                port = String(parsed)
            }
            host = inside
            return
        }
        let parts = value.split(separator: ":",
                                omittingEmptySubsequences: false)
        if parts.count == 2, let parsed = Int(parts[1]),
           (1...65535).contains(parsed) {
            host = String(parts[0])
            port = String(parsed)
            return
        }
        host = value
    }

    private func save() {
        let trimmedName = name.trimmingCharacters(in: .whitespaces)
        if needsHostPort { normalizeHostPort() }
        // Tailscale/WireGuard 段名未填时按节点名自动生成，
        // 不让用户先想段名才能保存。
        if [.tailscale, .wireguard].contains(kind),
           (fields["section-name"] ?? "")
               .trimmingCharacters(in: .whitespaces).isEmpty,
           !trimmedName.isEmpty {
            fields["section-name"] = Self.defaultSectionName(
                nodeName: trimmedName, kind: kind)
        }
        // 必填逐项校验：缺哪项明确指出并定位聚焦，
        // 不静默失败、不只报一句笼统错误。
        var missing: [(id: String, label: String)] = []
        if trimmedName.isEmpty { missing.append(("name", "节点名称")) }
        if needsHostPort {
            if host.trimmingCharacters(in: .whitespaces).isEmpty {
                missing.append(("host", "服务器地址"))
            }
            if Int(port).map({ !(1...65535).contains($0) }) ?? true {
                missing.append(("port", "端口（1-65535）"))
            }
        }
        if usernameRequired,
           username.trimmingCharacters(in: .whitespaces).isEmpty {
            missing.append(("username", "用户名"))
        }
        if passwordRequired,
           password.trimmingCharacters(in: .whitespaces).isEmpty {
            missing.append(("password", "密码"))
        }
        if kind == .ssh, password.isEmpty,
           (fields["private-key"] ?? "").isEmpty {
            missing.append(("password", "密码或私钥（二选一）"))
        }
        for key in requiredFieldKeys(for: kind) {
            if (fields[key] ?? "")
                .trimmingCharacters(in: .whitespaces).isEmpty {
                let label = fieldSpecs(for: kind)
                    .first { $0.key == key }?.label ?? key
                missing.append((key, label))
            }
        }
        guard missing.isEmpty else {
            missingKeys = Set(missing.map(\.id))
            errorMessage = "还缺："
                + missing.map(\.label).joined(separator: "、")
                + "。带 * 的是必填项。"
            focusedField = missing.first?.id
            if missing.contains(where: {
                Self.advancedKeys.contains($0.id)
            }) {
                showAdvanced = true
            }
            return
        }
        missingKeys = []
        if let validation = protocolValidationError() {
            errorMessage = validation
            return
        }
        guard !trimmedName.contains(","), !trimmedName.contains("=") else {
            errorMessage = "节点名称不能包含逗号或等号。"; return
        }
        // 与策略组/内置策略/其它节点重名会让规则引用
        // 歧义（保存闸口未必拦）：保存前明确指出。
        let reserved: Set<String> = ["DIRECT", "REJECT"]
        if reserved.contains(trimmedName.uppercased()) {
            errorMessage = "节点名称不能用内置策略名 DIRECT / REJECT。"
            return
        }
        if editing?.name != trimmedName,
           state.profile.groups.contains(
               where: { $0.name == trimmedName }) {
            errorMessage = "已有同名策略组「\(trimmedName)」，请换个节点名称。"
            return
        }
        if editing?.name != trimmedName,
           state.profile.proxies.contains(
               where: { $0.name == trimmedName }) {
            errorMessage = "已有同名节点「\(trimmedName)」，请换个名称或编辑已有节点。"
            return
        }
        // 高级参数坏行（无 =）不静默丢弃：用户以为
        // 参数已保存，实际被吞是真机难查的断点。
        for line in extraOptions.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty, !trimmed.contains("=") {
                errorMessage = "高级参数有一行格式不对：「\(trimmed)」"
                    + "，应为 key=value 一行一个。"
                showAdvanced = true
                return
            }
        }
        var options: [String: String] = [:]
        // 保留 wg-*/ts-* 段合并参数不进文本行（段本身在配置里）。
        if let node = editing {
            for (key, value) in node.options
            where key.hasPrefix("wg-") || key.hasPrefix("ts-") {
                options[key] = value
            }
        }
        for spec in fieldSpecs(for: kind)
            + commonSpecs(for: kind) {
            let value = (fields[spec.key] ?? "")
                .trimmingCharacters(in: .whitespaces)
            if !value.isEmpty { options[spec.key] = value }
        }
        // 开关写明确状态（true/false 都写），配置里
        // 一眼可见，不靠缺省猜。
        for spec in toggleSpecs(for: kind) {
            options[spec.key] =
                toggles[spec.key] == true ? "true" : "false"
        }
        for line in extraOptions.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, let eq = trimmed.firstIndex(of: "=")
            else { continue }
            let key = trimmed[..<eq]
                .trimmingCharacters(in: .whitespaces).lowercased()
            let value = trimmed[trimmed.index(after: eq)...]
                .trimmingCharacters(in: .whitespaces)
            if !key.isEmpty, !value.isEmpty { options[key] = value }
        }
        // SS Surge 风格 obfs/obfs-host 运行时白名单不收，
        // 保存时转 SIP003 plugin 形态（obfs-local），
        // 否则表单填出的节点连接时报未知参数。
        if kind == .ss, let ssObfs = options["obfs"],
           !ssObfs.isEmpty {
            var opts = ["obfs=\(ssObfs)"]
            if let obfsHost = options["obfs-host"],
               !obfsHost.isEmpty {
                opts.append("obfs-host=\(obfsHost)")
            }
            if let obfsURI = options["obfs-uri"],
               !obfsURI.isEmpty {
                opts.append("obfs-uri=\(obfsURI)")
            }
            options["plugin"] = "obfs-local"
            options["plugin-opts"] = opts.joined(separator: ";")
            options["obfs"] = nil
            options["obfs-host"] = nil
            options["obfs-uri"] = nil
        }
        // ws 路径填了但没开 ws 开关时自动补齐，避免参数失效。
        if options["ws-path"] != nil, options["ws"] == nil,
           [.trojan, .vless, .vmess].contains(kind) {
            options["ws"] = "true"
        }
        let node = ProxyNode(
            name: trimmedName, kind: kind,
            host: needsHostPort
                ? host.trimmingCharacters(in: .whitespaces) : nil,
            port: needsHostPort ? Int(port) : nil,
            username: needsUsername && !username.isEmpty
                ? username : nil,
            password: needsPassword && !password.isEmpty
                ? password : nil,
            options: options)
        var newText = ProfileTextEditor.upsertNamed(
            section: "Proxy",
            line: SubscriptionImport.surgeLine(for: node),
            replacingName: editing?.name,
            text: state.profileText)
        if let old = editing, old.name != trimmedName {
            newText = ProfileTextEditor.renameReferences(
                from: old.name, to: trimmedName, text: newText)
        }
        // Tailscale/WireGuard 段条目写入对应具名段
        // （加入方式/密钥/peer 在段内，节点行只引用段名）。
        let sectionName = (fields["section-name"] ?? "")
            .trimmingCharacters(in: .whitespaces)
        if kind == .tailscale, !sectionName.isEmpty {
            newText = applySectionEntries(
                tsJoin.sectionEntries(),
                section: "Tailscale \(sectionName)",
                text: newText)
        }
        if kind == .wireguard, !sectionName.isEmpty {
            newText = applySectionEntries(
                wgEdit.sectionEntries(),
                section: "WireGuard \(sectionName)",
                text: newText)
            newText = ProfileTextEditor.upsertNamed(
                section: "WireGuard \(sectionName)",
                line: wgEdit.peerLine(), text: newText)
        }
        // 新增节点自动加入第一个手动策略组（与导入
        // 节点同口径）：此前只写 [Proxy] 行不进任何
        // 组，起始配置 FINAL 走只含 DIRECT 的组，
        // 手动加完节点连上仍是直连、节点选不到。
        // 编辑已有节点不动组员关系（改名已同步引用）。
        var joinedGroupName: String?
        let wasPlaceholderOrEmpty = state.profile.proxies.isEmpty
            || SampleProfile.isPlaceholder(state.profileText)
        if editing == nil {
            if let group = state.profile.groups.first(
                where: { $0.kind == .select }),
               let entry = ProfileTextEditor.entry(
                   named: group.name, in: "Proxy Group",
                   text: newText) {
                if !group.members.contains(trimmedName) {
                    let line = ProfileTextEditor.groupLine(
                        name: group.name, kind: group.kind,
                        members: group.members + [trimmedName],
                        testURL: group.testURL,
                        interval: group.interval,
                        timeout: group.timeout,
                        tolerance: group.tolerance,
                        policyPath: group.policyPath,
                        updateInterval: group.updateInterval,
                        options: group.options,
                        conditions: group.conditions)
                    newText = ProfileTextEditor.replace(
                        entry, with: line, text: newText)
                        ?? newText
                }
                joinedGroupName = group.name
            } else {
                newText = ProfileTextEditor.insert(
                    line: ProfileTextEditor.groupLine(
                        name: "Proxy", kind: .select,
                        members: [trimmedName, "DIRECT"]),
                    into: "Proxy Group", text: newText)
                joinedGroupName = "Proxy"
            }
        }
        if let error = state.applyEditedText(
            newText, action: editing == nil ? "新增节点" : "编辑节点") {
            errorMessage = error
        } else {
            // 此前无真实节点时自动选中新节点（起始组
            // 默认选择 DIRECT，不选连上仍直连）；已有
            // 节点时不动用户当前选择。
            if editing == nil, wasPlaceholderOrEmpty,
               let joinedGroupName {
                state.select(group: joinedGroupName,
                             member: trimmedName)
            }
            dismiss()
        }
    }
}

/// 导入 usque config.json 一键填充 WARP 节点：
/// 粘贴文本 / 剪贴板 / 文件选择三种入口与既有导入
/// UI 一致。解析在 Core/WarpMasque，id/access_token
/// 不保存；粘贴内容含私钥，绝不进日志，全屏页关闭
/// 即随 @State 释放。
private struct WarpImportView: View {
    @Environment(\.dismiss) private var dismiss
    let onImport: (WarpMasque.ImportedConfig) -> Void
    @State private var text = ""
    @State private var errorMessage: String?
    @State private var showFileImporter = false

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    OrbitEditorHeader(
                        systemImage: "cloud",
                        title: "导入 WARP 配置",
                        subtitle: "粘贴或选择 usque 注册生成的 config.json",
                        tint: .orange)
                }
                Section {
                    TextEditor(text: $text)
                        .font(.system(.footnote,
                                      design: .monospaced))
                        .frame(minHeight: 160)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button {
                        if let clip = UIPasteboard.general.string {
                            text = clip
                            errorMessage = nil
                        }
                    } label: {
                        OrbitIconLabel(title: "从剪贴板粘贴",
                                       systemImage: "doc.on.clipboard",
                                       tint: .orange)
                    }
                    Button {
                        showFileImporter = true
                    } label: {
                        OrbitIconLabel(title: "选择 config.json 文件",
                                       systemImage: "folder",
                                       tint: .teal)
                    }
                } header: {
                    OrbitSectionHeader(title: "config.json",
                                       systemImage: "doc.text",
                                       tint: .orange)
                } footer: {
                    Text("只读取 endpoint_v4、private_key、endpoint_pub_key、ipv4、ipv6 填充节点；id 与 access_token 不会保存。私钥只进本机配置，不要把这份文件分享给别人。")
                }
                if let errorMessage {
                    Section {
                        Label(errorMessage,
                              systemImage: "xmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(OrbitTheme.danger)
                    }
                }
                Section {
                    Button {
                        parseAndFill()
                    } label: {
                        Text("解析并填充")
                    }
                    .orbitPrimaryButton()
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .disabled(text.trimmingCharacters(
                        in: .whitespacesAndNewlines).isEmpty)
                }
            }
            .orbitListStyle(accent: .orange)
            .navigationTitle("导入 WARP 配置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
            }
            .fileImporter(isPresented: $showFileImporter,
                          allowedContentTypes: [.json,
                                                .plainText]) {
                result in
                handleFile(result)
            }
        }
    }

    private func parseAndFill() {
        do {
            let imported = try WarpMasque.parseUsqueConfig(
                jsonText: text)
            onImport(imported)
            dismiss()
        } catch let error as WarpMasque.ImportError {
            errorMessage = error.message
        } catch {
            errorMessage = "解析失败，请确认粘贴的是 usque "
                + "注册生成的 config.json 全文。"
        }
    }

    private func handleFile(
        _ result: Result<URL, Error>) {
        switch result {
        case .success(let url):
            Task {
                let content = await Task.detached(
                    priority: .utility) { () -> String? in
                    let scoped = url
                        .startAccessingSecurityScopedResource()
                    defer {
                        if scoped {
                            url.stopAccessingSecurityScopedResource()
                        }
                    }
                    return try? String(contentsOf: url,
                                       encoding: .utf8)
                }.value
                if let content {
                    text = content
                    errorMessage = nil
                } else {
                    errorMessage = "这个文件读不出来"
                        + "（应为 UTF-8 文本的 config.json），"
                        + "请换个文件或直接粘贴内容。"
                }
            }
        case .failure:
            errorMessage = "没有选到文件，可重新选择或直接粘贴内容。"
        }
    }
}

/// 从剪贴板/粘贴导入分享链接（多行批量）。
struct ImportNodesView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var text = ""
    @State private var resultMessage: String?
    @State private var reviewed = false
    /// 审查时解析出的节点数：为 0 时确认按钮禁用，
    /// 不让用户点「确认导入」只换来一句失败。
    @State private var reviewedCount = 0

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    OrbitEditorHeader(
                        systemImage: "link.badge.plus",
                        title: "导入节点",
                        subtitle: "粘贴分享链接，先审查再写入配置",
                        tint: .teal)
                }
                Section {
                    TextEditor(text: $text)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 140)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Button {
                        if let clip = UIPasteboard.general.string {
                            text = clip
                        }
                    } label: {
                        OrbitIconLabel(title: "从剪贴板粘贴",
                                       systemImage: "doc.on.clipboard",
                                       tint: .orange)
                    }
                } header: {
                    OrbitSectionHeader(title: "分享链接",
                                       systemImage: "link.badge.plus",
                                       tint: .teal)
                } footer: {
                    Text("支持 ss:// trojan:// vless:// vmess:// hysteria2:// tuic:// snell:// 等，一行一个可批量导入；也可粘贴整段订阅内容。新节点自动加入第一个手动策略组。")
                }
                if reviewed {
                    reviewSection
                }
                if let resultMessage {
                    Section {
                        Label(resultMessage, systemImage: "info.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                    }
                }
                Section {
                    Button {
                        if reviewed {
                            resultMessage = state.importNodes(fromText: text)
                            reviewed = false
                        } else {
                            reviewedCount = state.previewImport(
                                fromText: text).nodes.count
                            reviewed = true
                        }
                    } label: {
                        Text(reviewed ? "确认导入" : "审查导入内容")
                    }
                    .orbitPrimaryButton()
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                    .disabled(text.trimmingCharacters(
                        in: .whitespacesAndNewlines).isEmpty
                        || (reviewed && reviewedCount == 0))
                }
            }
            .orbitListStyle(accent: .teal)
            .navigationTitle("导入节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                // 表单类全屏页统一左上「取消」关闭（与新增/编辑
                // 节点、策略组一致）；导入动作在表单内完成。
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
            }
            .onChange(of: text) { _ in reviewed = false }
        }
    }

    /// 导入审查报告（Pipe 式）：数量、协议分布、重名改名提示。
    private var reviewSection: some View {
        let preview = state.previewImport(fromText: text)
        return Section {
            if preview.nodes.isEmpty {
                Label("没有解析出节点，请检查链接格式。",
                      systemImage: "xmark.circle.fill")
                    .foregroundStyle(OrbitTheme.danger)
            } else {
                Label("将导入 \(preview.nodes.count) 个节点",
                      systemImage: "checkmark.circle.fill")
                    .foregroundStyle(OrbitTheme.success)
                ForEach(preview.nodes.prefix(
                    OrbitListPaging.nodePageSize)) { node in
                    HStack(spacing: 8) {
                        Text(node.name).lineLimit(1)
                        Spacer()
                        KindBadge(text: node.kind.rawValue)
                        if preview.renamed.contains(node.name) {
                            Text("重名将改名")
                                .font(.caption2.weight(.semibold))
                                .foregroundStyle(OrbitTheme.warning)
                        }
                    }
                }
            }
            if preview.nodes.count > OrbitListPaging.nodePageSize {
                Text("仅预览前 \(OrbitListPaging.nodePageSize) 个，其余 \(preview.nodes.count - OrbitListPaging.nodePageSize) 个确认后一并导入。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        } header: {
            OrbitSectionHeader(title: "导入审查",
                               systemImage: "doc.text.magnifyingglass",
                               tint: .indigo)
        } footer: {
            Text("确认后写入当前配置并加入第一个手动策略组；保存前会自动留版本快照。")
        }
    }
}

/// 策略组编辑：类型切换、成员多选+排序、测速参数、订阅地址。
struct GroupEditorView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let editing: ProxyGroup?

    @State private var name = ""
    @State private var kind: ProxyGroup.Kind = .select
    @State private var members: [String] = []
    @State private var testURL = ""
    @State private var interval = ""
    @State private var timeout = ""
    @State private var tolerance = ""
    @State private var policyPath = ""
    @State private var updateInterval = ""
    @State private var extraOptions = ""
    @State private var conditionsText = ""
    // 订阅转换（sub-* 组参数，见 SubscriptionTransform）
    @State private var subProtocols = ""
    @State private var subFilter = ""
    @State private var subExcludeFilter = ""
    @State private var subRenamePattern = ""
    @State private var subRenameTemplate = ""
    // 合并去重默认开，关时写 sub-dedupe=false。
    @State private var subDedupe = true
    // JS 脚本转换原文（保存时 base64 进
    // sub-script-b64，见 SubscriptionTransform）。
    @State private var subScriptSource = ""
    @State private var subScriptTimeout = ""
    /// 配置里已有 sub-script-b64 但解码失败：
    /// 原文保留，编辑页警告、保存时不覆盖，
    /// 除非用户写入新脚本或清除。
    @State private var subScriptInvalidRaw: String?
    @State private var errorMessage: String?
    @State private var loaded = false
    @State private var showMemberPicker = false

    private static let kinds: [(kind: ProxyGroup.Kind, title: String)] = [
        (.select, "手动选择 select"),
        (.urlTest, "测速选优 url-test"),
        (.fallback, "故障转移 fallback"),
        (.loadBalance, "负载均衡 load-balance"),
        (.smart, "智能选优 smart"),
        (.subnet, "网络条件 subnet"),
    ]

    /// 成员名 -> 徽标文案（节点协议 / 策略组）：一次 body
    /// 建字典，行内查表。旧实现每行 proxy(named:) +
    /// group(named:) 两次线性扫，成员/节点多时 O(n²) 卡顿。
    private var memberBadges: [String: String] {
        var badges: [String: String] = [:]
        for group in state.profile.groups {
            badges[group.name] = "策略组"
        }
        for node in state.profile.proxies {
            badges[node.name] = node.kind.rawValue
        }
        // 内置策略与 proxy(named:) 同口径。
        badges["DIRECT"] = badges["DIRECT"] ?? "direct"
        badges["REJECT"] = badges["REJECT"] ?? "reject"
        badges["CELLULAR"] = badges["CELLULAR"] ?? "cellular"
        return badges
    }

    var body: some View {
        let badges = memberBadges
        return NavigationStack {
            Form {
                Section {
                    OrbitEditorHeader(
                        systemImage: "square.stack.3d.up.fill",
                        title: editing == nil ? "新增策略组" : name,
                        subtitle: "成员可多选、拖拽排序，类型随时切换",
                        tint: .teal)
                }
                Section {
                    TextField("策略组名称 *", text: $name)
                        .autocorrectionDisabled()
                    Picker("类型", selection: $kind) {
                        ForEach(Self.kinds, id: \.kind) { item in
                            Text(item.title).tag(item.kind)
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: "基本",
                                       systemImage: "square.stack.3d.up.fill",
                                       tint: .teal)
                }
                if kind == .subnet {
                    Section {
                        TextEditor(text: $conditionsText)
                            .font(.system(.footnote, design: .monospaced))
                            .frame(minHeight: 90)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    } header: {
                        OrbitSectionHeader(title: "条件",
                                           systemImage: "wifi", tint: .indigo)
                    } footer: {
                        Text("每行一个条件=策略，如 default=Proxy、TYPE:CELLULAR=DIRECT、SSID:Home=DIRECT。")
                    }
                } else {
                    Section {
                        if members.isEmpty {
                            Text("尚未选择成员")
                                .foregroundStyle(.secondary)
                        }
                        ForEach(members, id: \.self) { member in
                            HStack {
                                Text(member).lineLimit(1)
                                Spacer()
                                if let badge = badges[member] {
                                    KindBadge(text: badge)
                                }
                            }
                        }
                        .onMove { members.move(fromOffsets: $0, toOffset: $1) }
                        .onDelete { members.remove(atOffsets: $0) }
                        Button {
                            showMemberPicker = true
                        } label: {
                            OrbitIconLabel(title: "选择成员", systemImage: "plus",
                                           tint: OrbitTheme.success)
                        }
                    } header: {
                        OrbitSectionHeader(title: "成员",
                                           systemImage: "list.bullet",
                                           count: members.count, tint: .teal)
                    } footer: {
                        Text("长按拖拽排序，左滑移除。fallback 按顺序取第一个可达成员，顺序有意义。")
                    }
                }
                Section {
                    TextField("订阅地址 policy-path（可选）", text: $policyPath)
                        .keyboardType(.URL)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    if kind != .subnet {
                        TextField("测速 URL（默认 http://bing.com/）", text: $testURL)
                            .keyboardType(.URL)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                        TextField("测速间隔（秒，默认 600）", text: $interval)
                            .keyboardType(.numberPad)
                        TextField("测速超时（秒，默认 5）", text: $timeout)
                            .keyboardType(.numberPad)
                        if kind != .select {
                            TextField("容差（毫秒，默认 100）", text: $tolerance)
                                .keyboardType(.numberPad)
                        }
                    }
                    TextField("订阅更新间隔（秒，默认 86400）", text: $updateInterval)
                        .keyboardType(.numberPad)
                } header: {
                    OrbitSectionHeader(title: "测速与订阅",
                                       systemImage: "speedometer", tint: .orange)
                }
                Section {
                    TextField("只保留协议（如 ss,trojan）",
                              text: $subProtocols)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    TextField("保留正则 sub-filter",
                              text: $subFilter)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.system(.footnote,
                                      design: .monospaced))
                    TextField("排除正则 sub-exclude-filter",
                              text: $subExcludeFilter)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.system(.footnote,
                                      design: .monospaced))
                    TextField("重命名正则 sub-rename-pattern",
                              text: $subRenamePattern)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .font(.system(.footnote,
                                      design: .monospaced))
                    TextField("重命名模板（如 HK-$1 / {name}）",
                              text: $subRenameTemplate)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Toggle(isOn: $subDedupe) {
                        HStack(spacing: 6) {
                            Text("合并去重（同服务器只留一个）")
                            Text(subDedupe ? "开" : "关")
                                .font(.caption.weight(.semibold))
                                .foregroundStyle(subDedupe
                                                 ? OrbitTheme.success
                                                 : .secondary)
                            Text("默认开")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                        }
                    }
                    NavigationLink {
                        SubscriptionScriptEditorView(
                            source: $subScriptSource,
                            timeout: $subScriptTimeout,
                            invalidRaw: $subScriptInvalidRaw)
                    } label: {
                        OrbitDirectoryRow(
                            title: "JS 脚本转换",
                            subtitle: "transform(nodes) 自定义过滤/重命名",
                            systemImage: "curlybraces.square",
                            tint: .indigo,
                            status: subScriptStatus,
                            statusTint: subScriptInvalidRaw != nil
                                ? OrbitTheme.warning
                                : (subScriptSource.isEmpty
                                    ? .secondary
                                    : OrbitTheme.success))
                    }
                } header: {
                    OrbitSectionHeader(
                        title: "订阅转换",
                        systemImage: "arrow.triangle.2.circlepath",
                        tint: .indigo)
                } footer: {
                    Text("对 policy-path 订阅节点生效：协议"
                         + "过滤、名称正则保留/排除、重命名"
                         + "（模板支持 $1 捕获与 {name}/"
                         + "{index}/{protocol}），JS 脚本在"
                         + "声明式转换后运行。留空不转换；"
                         + "脚本失败保留转换前节点并记日志。"
                         + "合并去重默认开：多订阅异名同"
                         + "服务器（协议+地址+端口+凭据）"
                         + "只留首个；需同服务器多份成员时"
                         + "关闭。")
                }
                Section {
                    TextEditor(text: $extraOptions)
                        .font(.system(.footnote, design: .monospaced))
                        .frame(minHeight: 60)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                } header: {
                    OrbitSectionHeader(title: "高级参数",
                                       systemImage: "curlybraces", tint: .gray)
                } footer: {
                    Text("每行一个 key=value，如 persistent=true、policy-regex-filter=HK。")
                }
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "xmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(OrbitTheme.danger)
                    }
                }
            }
            .orbitListStyle(accent: .teal)
            .navigationTitle(editing == nil ? "新增策略组" : "编辑策略组")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    EditButton()
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("保存") { save() }.bold()
                }
            }
            .fullScreenCover(isPresented: $showMemberPicker) {
                MemberPickerView(excluding: name, selected: $members)
                    .environmentObject(state)
            }
            .onAppear(perform: load)
        }
    }

    private var subScriptStatus: String {
        if subScriptInvalidRaw != nil { return "脚本损坏" }
        if subScriptSource.trimmingCharacters(
            in: .whitespacesAndNewlines).isEmpty {
            return "未配置"
        }
        let lines = subScriptSource
            .components(separatedBy: .newlines).count
        return "已配置 · \(lines) 行"
    }

    private func load() {
        guard !loaded else { return }
        loaded = true
        guard let group = editing else {
            // 新建预填官方惯例默认值（与占位说明一致），
            // 不留一排空白让用户猜该填什么。
            testURL = "http://bing.com/"
            interval = "600"
            timeout = "5"
            tolerance = "100"
            return
        }
        name = group.name
        kind = group.kind
        members = group.members
        testURL = group.testURL ?? ""
        interval = group.interval.map(String.init) ?? ""
        timeout = group.timeout.map(String.init) ?? ""
        tolerance = group.tolerance.map(String.init) ?? ""
        policyPath = group.policyPath ?? ""
        updateInterval = group.updateInterval.map(String.init) ?? ""
        subProtocols = group.options["sub-protocols"] ?? ""
        subFilter = group.options["sub-filter"] ?? ""
        subExcludeFilter =
            group.options["sub-exclude-filter"] ?? ""
        subRenamePattern =
            group.options["sub-rename-pattern"] ?? ""
        subRenameTemplate =
            group.options["sub-rename-template"] ?? ""
        subDedupe = SubscriptionTransform(
            options: group.options).dedupe
        subScriptTimeout =
            group.options["sub-script-timeout"] ?? ""
        if let raw = group.options["sub-script-b64"],
           !raw.isEmpty {
            let transform = SubscriptionTransform(
                options: group.options)
            if let source = transform.scriptSource {
                subScriptSource = source
            } else {
                subScriptInvalidRaw = raw
            }
        }
        extraOptions = group.options.keys.sorted()
            .filter {
                !SubscriptionTransform.optionKeys
                    .contains($0)
            }
            .map { "\($0)=\(group.options[$0] ?? "")" }
            .joined(separator: "\n")
        conditionsText = group.conditions.keys.sorted {
            if $0 == "default" { return true }
            if $1 == "default" { return false }
            return $0 < $1
        }.map { "\($0)=\(group.conditions[$0] ?? "")" }
            .joined(separator: "\n")
    }

    private func save() {
        let trimmedName = name.trimmingCharacters(in: .whitespaces)
        guard !trimmedName.isEmpty else {
            errorMessage = "策略组名称不能为空。"; return
        }
        guard !trimmedName.contains(","), !trimmedName.contains("=")
        else {
            errorMessage = "名称不能包含逗号或等号。"; return
        }
        // 数字字段填错不静默丢弃（旧实现 Int(...) 为
        // nil 直接不写，用户以为间隔已改其实没生效）。
        // 先 trim：带空格的 " 600 " 校验能过但
        // Int(" 600 ") 为 nil，仍会被静默丢弃。
        interval = interval.trimmingCharacters(in: .whitespaces)
        timeout = timeout.trimmingCharacters(in: .whitespaces)
        tolerance = tolerance.trimmingCharacters(in: .whitespaces)
        updateInterval = updateInterval.trimmingCharacters(
            in: .whitespaces)
        testURL = testURL.trimmingCharacters(in: .whitespaces)
        policyPath = policyPath.trimmingCharacters(in: .whitespaces)
        for (label, raw) in [
            ("测速间隔", interval), ("测速超时", timeout),
            ("容差", tolerance),
            ("订阅更新间隔", updateInterval),
        ] {
            let value = raw.trimmingCharacters(in: .whitespaces)
            if !value.isEmpty,
               Int(value).map({ $0 < 0 }) ?? true {
                errorMessage = "\(label)应为非负整数（秒/毫秒），"
                    + "或留空用默认。"
                return
            }
        }
        for line in extraOptions.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty, !trimmed.contains("=") {
                errorMessage = "高级参数有一行格式不对：「\(trimmed)」"
                    + "，应为 key=value 一行一个。"
                return
            }
        }
        var options: [String: String] = [:]
        for line in extraOptions.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard !trimmed.isEmpty, let eq = trimmed.firstIndex(of: "=")
            else { continue }
            let key = trimmed[..<eq]
                .trimmingCharacters(in: .whitespaces).lowercased()
            let value = trimmed[trimmed.index(after: eq)...]
                .trimmingCharacters(in: .whitespaces)
            if !key.isEmpty, !value.isEmpty { options[key] = value }
        }
        for (key, raw) in [
            ("sub-protocols", subProtocols),
            ("sub-filter", subFilter),
            ("sub-exclude-filter", subExcludeFilter),
            ("sub-rename-pattern", subRenamePattern),
            ("sub-rename-template", subRenameTemplate),
        ] {
            let value = raw.trimmingCharacters(
                in: .whitespaces)
            if !value.isEmpty { options[key] = value }
        }
        // 去重默认开：只在关闭时落盘
        // sub-dedupe=false，配置行保持干净。
        if !subDedupe { options["sub-dedupe"] = "false" }
        // JS 脚本原文 base64 进组行；已有损坏
        // 脚本且用户未改写/清除时原样保留，
        // 不静默丢弃。超时只随脚本一起保存。
        if !subScriptSource.trimmingCharacters(
            in: .whitespacesAndNewlines).isEmpty {
            options["sub-script-b64"] =
                SubscriptionTransform.encodeScript(
                    subScriptSource)
            let timeout = subScriptTimeout
                .trimmingCharacters(in: .whitespaces)
            if !timeout.isEmpty {
                options["sub-script-timeout"] = timeout
            }
        } else if let invalidRaw = subScriptInvalidRaw {
            options["sub-script-b64"] = invalidRaw
            let timeout = subScriptTimeout
                .trimmingCharacters(in: .whitespaces)
            if !timeout.isEmpty {
                options["sub-script-timeout"] = timeout
            }
        }
        var transformIssues = SubscriptionTransform(
            options: options).validate()
        if subScriptInvalidRaw != nil,
           subScriptSource.trimmingCharacters(
               in: .whitespacesAndNewlines).isEmpty {
            // 损坏脚本原样保留时不挡组其它字段
            // 保存（编辑页已警告，运行时记日志
            // 并保留节点）；改写新脚本则照常校验。
            transformIssues.removeAll {
                $0.contains("sub-script-b64")
            }
        }
        guard transformIssues.isEmpty else {
            errorMessage = transformIssues
                .joined(separator: "；")
            return
        }
        var conditions: [String: String] = [:]
        if kind == .subnet {
            for line in conditionsText.components(separatedBy: .newlines) {
                let trimmed = line.trimmingCharacters(in: .whitespaces)
                guard !trimmed.isEmpty, let eq = trimmed.firstIndex(of: "=")
                else { continue }
                let key = trimmed[..<eq]
                    .trimmingCharacters(in: .whitespaces)
                let value = trimmed[trimmed.index(after: eq)...]
                    .trimmingCharacters(in: .whitespaces)
                if !key.isEmpty, !value.isEmpty { conditions[key] = value }
            }
            guard conditions["default"] != nil else {
                errorMessage = "subnet 组必须有 default 条件。"; return
            }
        } else if members.isEmpty && policyPath.isEmpty {
            errorMessage = "请至少添加一个成员，或填写订阅地址。"
            return
        }
        let line = ProfileTextEditor.groupLine(
            name: trimmedName, kind: kind, members: members,
            testURL: testURL.isEmpty ? nil : testURL,
            interval: Int(interval), timeout: Int(timeout),
            // select 组不写容差（表单也不展示该项，
            // 新建预填值不能漏写进 select 行）。
            tolerance: kind == .select ? nil : Int(tolerance),
            policyPath: policyPath.isEmpty ? nil : policyPath,
            updateInterval: Int(updateInterval),
            options: options, conditions: conditions)
        var newText = ProfileTextEditor.upsertNamed(
            section: "Proxy Group", line: line,
            replacingName: editing?.name, text: state.profileText)
        if let old = editing, old.name != trimmedName {
            newText = ProfileTextEditor.renameReferences(
                from: old.name, to: trimmedName, text: newText)
        }
        if let error = state.applyEditedText(
            newText, action: editing == nil ? "新增策略组" : "编辑策略组") {
            errorMessage = error
        } else {
            dismiss()
        }
    }
}

/// JS 脚本转换编辑页（组编辑器「订阅转换」段
/// 入口，入口名 = 本页标题）：编辑脚本原文与
/// 超时，保存组时 base64 进 sub-script-b64。
/// 试运行用内置示例节点，不动真实订阅。
struct SubscriptionScriptEditorView: View {
    @Binding var source: String
    @Binding var timeout: String
    @Binding var invalidRaw: String?
    @State private var testMessage: String?
    @State private var testFailed = false
    @State private var isTesting = false

    private var sourceBytes: Int { source.utf8.count }
    private var overLimit: Bool {
        sourceBytes
            > SubscriptionScriptTransform.maxSourceBytes
    }

    var body: some View {
        Form {
            if invalidRaw != nil {
                Section {
                    Label("配置中的脚本已损坏（Base64/UTF-8 "
                          + "非法），运行时会跳过并保留节点。"
                          + "写入新脚本或清除后恢复。",
                          systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote)
                        .foregroundStyle(OrbitTheme.warning)
                }
            }
            Section {
                TextEditor(text: $source)
                    .font(.system(.footnote, design: .monospaced))
                    .frame(minHeight: 220)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                HStack {
                    Text("源码 \(sourceBytes) / "
                         + "\(SubscriptionScriptTransform.maxSourceBytes / 1024)KB")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(overLimit
                            ? OrbitTheme.danger : .secondary)
                    Spacer()
                    if source.isEmpty {
                        Button("插入示例") {
                            source = Self.example
                            invalidRaw = nil
                        }
                        .font(.footnote.weight(.semibold))
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "脚本",
                    systemImage: "curlybraces.square",
                    tint: .indigo)
            } footer: {
                Text("定义 function transform(nodes) 并 return "
                     + "节点数组（也认 Sub-Store 式 operator、"
                     + "给 $result 赋值或原地改 $nodes）。"
                     + "节点字段：name/type/server/port/"
                     + "username/password/options；$group "
                     + "为组名；console.log 进运行日志。"
                     + "支持 async/Promise 与 setTimeout"
                     + "（在超时内等待落定），无网络/文件。"
                     + "脚本能看到节点密码，"
                     + "只粘贴可信脚本。失败时保留转换前"
                     + "节点并记日志，不丢订阅。")
            }
            Section {
                TextField("超时（秒，默认 2，最高 5）",
                          text: $timeout)
                    .keyboardType(.decimalPad)
                    .autocorrectionDisabled()
            } header: {
                OrbitSectionHeader(
                    title: "运行限制",
                    systemImage: "timer", tint: .orange)
            } footer: {
                Text("转换在订阅合并时同步运行，超时按"
                     + "失败回退。源码、节点数与输出大小"
                     + "均有上限，见脚本段说明。")
            }
            Section {
                Button {
                    runTest()
                } label: {
                    if isTesting {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("试运行中…")
                        }
                        .frame(maxWidth: .infinity)
                    } else {
                        Label("用示例节点试运行",
                              systemImage: "play.circle")
                            .frame(maxWidth: .infinity)
                    }
                }
                .orbitSecondaryButton()
                .disabled(isTesting || overLimit
                          || source.trimmingCharacters(
                              in: .whitespacesAndNewlines)
                              .isEmpty)
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
                if let testMessage {
                    Text(testMessage)
                        .font(.footnote)
                        .foregroundStyle(testFailed
                            ? OrbitTheme.danger : .secondary)
                        .textSelection(.enabled)
                }
            } header: {
                OrbitSectionHeader(
                    title: "试运行",
                    systemImage: "play.circle", tint: .teal)
            } footer: {
                Text("示例节点：香港 01（ss）、日本 01"
                     + "（trojan）、剩余流量 100G（ss）。"
                     + "试运行不改动配置与真实订阅。")
            }
            if !source.isEmpty || invalidRaw != nil {
                Section {
                    Button(role: .destructive) {
                        source = ""
                        timeout = ""
                        invalidRaw = nil
                        testMessage = nil
                    } label: {
                        Label("清除脚本", systemImage: "trash")
                            .lineLimit(1)
                    }
                }
            }
        }
        .orbitListStyle(accent: .indigo)
        .navigationTitle("JS 脚本转换")
        .navigationBarTitleDisplayMode(.inline)
        .onChange(of: source) { _ in
            // 写入新脚本即视为替换损坏脚本。
            if invalidRaw != nil,
               !source.trimmingCharacters(
                   in: .whitespacesAndNewlines).isEmpty {
                invalidRaw = nil
            }
            testMessage = nil
        }
    }

    private static let example = """
        function transform(nodes) {
          return nodes
            .filter(n => !/剩余|到期/.test(n.name))
            .map(n => ({ ...n, name: n.name + " [" + n.type + "]" }));
        }
        """

    private func runTest() {
        isTesting = true
        testMessage = nil
        let script = source
        let limit = TimeInterval(
            timeout.trimmingCharacters(in: .whitespaces))
            ?? SubscriptionScriptTransform.defaultTimeout
        let sample = [
            ProxyNode(name: "香港 01", kind: .ss,
                      host: "hk.example.com", port: 8388),
            ProxyNode(name: "日本 01", kind: .trojan,
                      host: "jp.example.com", port: 443),
            ProxyNode(name: "剩余流量 100G", kind: .ss,
                      host: "info.example.com", port: 8388),
        ]
        Task {
            // 脚本在专用队列跑、调用方等超时，
            // 放后台任务避免卡住界面。
            let result = await Task.detached(
                priority: .userInitiated) {
                SubscriptionScriptTransform.run(
                    source: script, nodes: sample,
                    groupName: "试运行", timeout: limit)
            }.value
            isTesting = false
            if let error = result.error {
                testFailed = true
                testMessage = "失败：\(error)\n"
                    + "（真实运行时会保留转换前 "
                    + "\(result.nodes.count) 个节点）"
            } else {
                testFailed = false
                var lines = [
                    "成功：输出 \(result.nodes.count) 个节点",
                ]
                lines += result.nodes.map {
                    "· \($0.name)（\($0.kind.rawValue)）"
                }
                lines += result.logs.map { "日志：\($0)" }
                testMessage = lines.joined(separator: "\n")
            }
        }
    }
}

/// 成员多选：节点 + 其它策略组 + DIRECT/REJECT，勾选即加入。
struct MemberPickerView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let excluding: String
    @Binding var selected: [String]
    @State private var searchText = ""
    /// 分页 60/页：订阅节点可达数百，整表进 List 滚动卡。
    @State private var renderLimit = OrbitListPaging.nodePageSize

    private var candidates: [(name: String, detail: String)] {
        var items: [(String, String)] = [("DIRECT", "直连"),
                                         ("REJECT", "拒绝")]
        items += state.profile.proxies.map { ($0.name, $0.kind.rawValue) }
        items += state.profile.groups
            .filter { $0.name != excluding }
            .map { ($0.name, "策略组 · \($0.kind.rawValue)") }
        guard !searchText.isEmpty else { return items }
        return items.filter {
            $0.0.localizedCaseInsensitiveContains(searchText)
        }
    }

    var body: some View {
        // 候选与已选集合一次算齐，行内不逐行线性查找。
        let items = candidates
        let selectedSet = Set(selected)
        let shown = OrbitListPaging.visibleCount(
            limit: renderLimit, total: items.count)
        return NavigationStack {
            List {
                if items.isEmpty {
                    EmptyStateView(systemImage: "magnifyingglass",
                                   title: "没有匹配的成员",
                                   message: "换个关键词试试，或清除搜索查看全部节点与策略组。",
                                   tint: .teal,
                                   actionTitle: "清除搜索") {
                        searchText = ""
                    }
                }
                ForEach(items.prefix(shown), id: \.name) { item in
                    Button {
                        if let idx = selected.firstIndex(of: item.name) {
                            selected.remove(at: idx)
                        } else {
                            selected.append(item.name)
                        }
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: selectedSet.contains(item.name)
                                  ? "checkmark.circle.fill" : "circle")
                                .foregroundStyle(selectedSet.contains(item.name)
                                                 ? OrbitTheme.accent
                                                 : Color.secondary.opacity(0.45))
                            Text(item.name).foregroundStyle(.primary)
                                .lineLimit(1)
                            Spacer()
                            KindBadge(text: item.detail)
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                    .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                }
                if shown < items.count {
                    OrbitShowMoreButton(shown: shown,
                                        total: items.count) {
                        renderLimit = OrbitListPaging.expandedLimit(
                            current: renderLimit, total: items.count)
                    }
                }
            }
            .orbitListStyle(accent: .teal)
            .onChange(of: searchText) { _ in
                renderLimit = OrbitListPaging.nodePageSize
            }
            .navigationTitle("选择成员")
            .navigationBarTitleDisplayMode(.inline)
            .searchable(text: $searchText, prompt: "搜索节点或策略组")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    Button("完成") { dismiss() }
                }
            }
        }
    }
}

/// 删除被引用节点/组（Pipe Replace With）：预览受影响行，
/// 选择替代策略后全量替换；删除后可 Undo。
struct DeletePolicyView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let name: String
    let isGroup: Bool
    @State private var replacement = "DIRECT"
    @State private var errorMessage: String?

    private var affectedLines: [String] {
        var lines: [String] = []
        for entry in ProfileTextEditor.entries(
            in: "Proxy Group", text: state.profileText)
        where entry.name != name {
            if ProfileTextEditor.groupMembers(of: entry.content)
                .contains(name)
                || entry.content.contains("=\(name)") {
                lines.append("[Proxy Group] \(entry.content)")
            }
        }
        for entry in ProfileTextEditor.entries(
            in: "Rule", text: state.profileText)
        where ProfileTextEditor.rulePolicy(of: entry.content) == name {
            lines.append("[Rule] \(entry.content)")
        }
        return lines
    }

    private var candidates: [String] {
        var items = ["DIRECT", "REJECT"]
        items += state.profile.groups.map(\.name).filter { $0 != name }
        items += state.profile.proxies.map(\.name).filter { $0 != name }
        return items
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    if affectedLines.isEmpty {
                        Label("未被策略组或规则引用，可直接删除。",
                              systemImage: "checkmark.circle.fill")
                            .foregroundStyle(OrbitTheme.success)
                    } else {
                        ForEach(affectedLines.prefix(
                            OrbitListPaging.nodePageSize),
                                id: \.self) { line in
                            Text(line)
                                .font(.caption.monospaced())
                                .lineLimit(2)
                                .truncationMode(.middle)
                        }
                    }
                } header: {
                    OrbitSectionHeader(
                        title: "受影响引用（\(affectedLines.count)）",
                        systemImage: "link", tint: .orange)
                }
                if !affectedLines.isEmpty {
                    Section {
                        Picker("替代为", selection: $replacement) {
                            ForEach(candidates, id: \.self) { item in
                                Text(item).tag(item)
                            }
                        }
                    } footer: {
                        Text("组内成员与规则策略将全量替换为所选策略；选 DIRECT 时从组中移除、规则改直连。删除后可在策略页底部撤销。")
                    }
                }
                if let errorMessage {
                    Section {
                        Label(errorMessage, systemImage: "xmark.circle.fill")
                            .font(.footnote)
                            .foregroundStyle(OrbitTheme.danger)
                    }
                }
                Section {
                    Button(role: .destructive) {
                        if let error = state.deletePolicy(
                            name: name, isGroup: isGroup,
                            replacement: replacement) {
                            errorMessage = error
                        } else {
                            dismiss()
                        }
                    } label: {
                        Text("删除「\(name)」")
                            .fontWeight(.semibold)
                            .lineLimit(1)
                            .frame(maxWidth: .infinity)
                    }
                }
            }
            .orbitListStyle(accent: .orange)
            .navigationTitle(isGroup ? "删除策略组" : "删除节点")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
            }
        }
    }
}

/// 节点多选管理（Pipe Edit 多选删除 + Undo）。
struct NodeManagerView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var selection: Set<String> = []
    @State private var searchText = ""
    @State private var errorMessage: String?
    /// 分页渲染上限（同策略页口径）：数百节点整表进
    /// List 是滑动卡顿来源；「全选」仍选全部匹配项，
    /// 不只已渲染的这一页。搜索变化重置。
    @State private var renderLimit = OrbitListPaging.nodePageSize

    private var nodes: [ProxyNode] {
        guard !searchText.isEmpty else { return state.profile.proxies }
        return state.profile.proxies.filter {
            $0.name.localizedCaseInsensitiveContains(searchText)
        }
    }

    var body: some View {
        NavigationStack {
            // 过滤只算一遍（旧实现 isEmpty/ForEach 各过滤一次）。
            let allNodes = nodes
            let shown = OrbitListPaging.visibleCount(
                limit: renderLimit, total: allNodes.count)
            List(selection: $selection) {
                if allNodes.isEmpty {
                    EmptyStateView(
                        systemImage: searchText.isEmpty
                            ? "server.rack" : "magnifyingglass",
                        title: searchText.isEmpty
                            ? "没有节点" : "没有匹配的节点",
                        message: searchText.isEmpty
                            ? "先在策略页右上「+」新增或导入节点，再回来批量管理。"
                            : "换个关键词试试，或清除搜索查看全部节点。",
                        tint: .teal,
                        actionTitle: searchText.isEmpty ? nil : "清除搜索",
                        action: { searchText = "" })
                        .orbitSelectionDisabled(true)
                }
                ForEach(allNodes.prefix(shown)) { node in
                    HStack(spacing: 10) {
                        VStack(alignment: .leading, spacing: 2) {
                            Text(node.name).lineLimit(1)
                            if let host = node.host {
                                Text("\(host):\(node.port.map(String.init) ?? "")")
                                    .font(.caption.monospaced())
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                        }
                        Spacer()
                        KindBadge(text: node.kind.rawValue)
                        LatencyPill(ms: state.latencies[node.name]).equatable()
                    }
                    .contentShape(Rectangle())
                    // 管理页长按同样可复制 Proxy 行（与策略页
                    // 节点行同名同口径），不必退回策略页找。
                    .contextMenu { CopyProxyLineMenuItems(node: node) }
                    .tag(node.name)
                }
                if shown < allNodes.count {
                    OrbitShowMoreButton(shown: shown,
                                        total: allNodes.count) {
                        renderLimit = OrbitListPaging.expandedLimit(
                            current: renderLimit,
                            total: allNodes.count)
                    }
                    .orbitSelectionDisabled(true)
                }
            }
            .orbitListStyle(accent: .teal)
            .environment(\.editMode, .constant(.active))
            .navigationTitle("管理节点")
            .navigationBarTitleDisplayMode(.inline)
            .searchable(text: $searchText, prompt: "搜索节点")
            .onChange(of: searchText) { _ in
                renderLimit = OrbitListPaging.nodePageSize
            }
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    Button("取消") { dismiss() }
                }
                ToolbarItem(placement: .topBarTrailing) {
                    Button("全选") {
                        selection = Set(nodes.map(\.name))
                    }
                }
                ToolbarItem(placement: .bottomBar) {
                    Button(role: .destructive) {
                        deleteSelected()
                    } label: {
                        Label("删除所选（\(selection.count)）",
                              systemImage: "trash")
                    }
                    .disabled(selection.isEmpty)
                }
            }
            .alert("提示", isPresented: Binding(
                get: { errorMessage != nil },
                set: { if !$0 { errorMessage = nil } })) {
                Button("好", role: .cancel) { errorMessage = nil }
            } message: {
                Text(errorMessage ?? "")
            }
        }
    }

    private func deleteSelected() {
        var newText = state.profileText
        for name in selection {
            if let entry = ProfileTextEditor.entry(
                named: name, in: "Proxy", text: newText),
               let updated = ProfileTextEditor.delete(
                   entry, text: newText) {
                newText = ProfileTextEditor.removeReferences(
                    to: name, text: updated)
            }
        }
        state.markUndo(label: "删除 \(selection.count) 个节点")
        if let error = state.applyEditedText(
            newText, action: "批量删除节点") {
            errorMessage = error
            state.clearUndo()
        } else {
            dismiss()
        }
    }
}
