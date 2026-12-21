import Foundation

// MARK: - TLS 客户端指纹 / SNI / ALPN（Surge client-fingerprint）
//
// Surge 口径（手册 TLS 参数）：
// - client-fingerprint: auto（缺省，当前 = Apple 26）/
//   apple-26 / chromium-155 / none；仅 TLS-over-TCP 生效
//   （https、socks5-tls、h2-connect、trusttunnel、trojan、
//   anytls、vmess/vless TLS 或 REALITY）；QUIC 协议
//   （tuic/hysteria2/masque 等）自建 ClientHello、忽略此项。
// - 节点 alpn 显式值优先；缺省：QUIC h3、TCP 指纹非 none
//   时 h2,http/1.1、https 代理与 WebSocket 只报
//   http/1.1、none 时不发 ALPN（协议必需 h2/h3 除外）。
// - sni=off 不发送 SNI，证书按 server-cert-verify-name
//   （未设则服务器地址）校验。
// - Apple/Chromium 指纹不声明 Ed25519：服务端用 Ed25519
//   证书时握手可能失败，须把 client-fingerprint 设为
//   none（REALITY 例外，其临时证书本就是 Ed25519）。
//
// 实现诚实性：Swift 系统 TLS（Network.framework /
// SecureTransport）是真 Apple 指纹；Rust 路径以 rustls
// provider 塑形（套件/组/sigalgs 顺序），扩展集与顺序
// 无法与 BoringSSL/Apple 逐字节一致，不冒充 uTLS。

enum TLSFingerprint {
    enum Effective: Equatable {
        case apple
        case chromium
        case none
    }

    /// 合法 client-fingerprint 取值（空 = 未设 = auto）。
    static let validValues: Set<String> = [
        "", "auto", "apple-26", "chromium-155", "none",
    ]

    /// 节点显式 client-fingerprint（归一小写，空 = 未设）。
    static func rawValue(node: ProxyNode) -> String {
        (node.option("client-fingerprint") ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
    }

    static func isValid(raw: String) -> Bool {
        validValues.contains(
            raw.trimmingCharacters(in: .whitespaces).lowercased())
    }

    /// 生效指纹：未设/auto/apple-26 → Apple。
    static func effective(node: ProxyNode) -> Effective {
        switch rawValue(node: node) {
        case "chromium-155": return .chromium
        case "none": return .none
        default: return .apple
        }
    }

    /// 分享链接/订阅 fp → client-fingerprint（Surge 映射）：
    /// chrome/edge/android/360/qq → chromium-155；
    /// safari/ios → apple-26；firefox/golang/random 等 →
    /// auto；uTLS 名（hellochrome_120 等）按浏览器名映射。
    /// 未知值返回 nil（调用方明确报错，不静默忽略）。
    static func mapShareLinkFP(_ raw: String) -> String? {
        let value = raw.trimmingCharacters(in: .whitespaces)
            .lowercased()
        if value.isEmpty { return "" }
        if validValues.contains(value) { return value }
        // uTLS 形态：hello<browser>[_<version>] / <browser>_<version>
        var name = value
        if name.hasPrefix("hello") {
            name = String(name.dropFirst("hello".count))
        }
        if let cut = name.firstIndex(where: { $0 == "_" || $0 == "-" }),
           name[cut...].dropFirst().allSatisfy({ $0.isNumber }) {
            name = String(name[..<cut])
        }
        switch name {
        case "chrome", "edge", "android", "360", "qq":
            return "chromium-155"
        case "safari", "ios":
            return "apple-26"
        case "firefox", "golang", "go", "random", "randomized":
            return "auto"
        default:
            return nil
        }
    }

    /// REALITY fp 原生名是否已知（分享链接 fp 在 REALITY
    /// 下保留浏览器名走自研 ClientHello 塑形）。
    static func isRealityFP(_ raw: String) -> Bool {
        ["chrome", "firefox", "safari", "ios", "android",
         "edge", "360", "qq", "random", "randomized"]
            .contains(raw.trimmingCharacters(in: .whitespaces)
                .lowercased())
    }

    // MARK: SNI / 校验名

    static func sniIsOff(node: ProxyNode) -> Bool {
        (node.option("sni") ?? "")
            .trimmingCharacters(in: .whitespaces)
            .lowercased() == "off"
    }

    /// 实际发送的 SNI；nil = 不发送（sni=off）。
    static func sniName(node: ProxyNode) -> String? {
        if sniIsOff(node: node) { return nil }
        let sni = (node.option("sni") ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !sni.isEmpty { return sni }
        return node.host
    }

    /// 证书校验名：server-cert-verify-name 优先；
    /// sni=off 时按服务器地址；否则按 SNI。
    static func verifyName(node: ProxyNode) -> String {
        let verify = (node.option("server-cert-verify-name") ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !verify.isEmpty { return verify }
        if sniIsOff(node: node) { return node.host ?? "" }
        return sniName(node: node) ?? node.host ?? ""
    }

    /// HTTP Host 头 / gRPC authority 缺省名：自定义 SNI
    /// （非 off）优先，否则服务器地址；绝不发出 "off"。
    static func hostHeaderName(node: ProxyNode) -> String {
        let sni = (node.option("sni") ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !sni.isEmpty, sni.lowercased() != "off" { return sni }
        return node.host ?? ""
    }

    /// TLS 名称形态：DNS 主机名或 IP 字面量。
    static func isValidTLSName(_ name: String) -> Bool {
        let value = name.trimmingCharacters(in: .whitespaces)
        guard !value.isEmpty, value.count <= 253 else { return false }
        if ProxyAddress.isIPLiteral(value) { return true }
        guard !value.hasPrefix("."), !value.hasSuffix(".")
        else { return false }
        return value.split(separator: ".").allSatisfy { label in
            !label.isEmpty && label.count <= 63
                && !label.hasPrefix("-") && !label.hasSuffix("-")
                && label.allSatisfy {
                    $0.isASCII
                        && ($0.isLetter || $0.isNumber
                            || $0 == "-" || $0 == "_")
                }
        }
    }

    // MARK: ALPN

    /// 节点显式 alpn 列表（已校验形态，非法抛错）。
    static func explicitALPN(node: ProxyNode) throws -> [String] {
        guard let raw = node.option("alpn"),
              !raw.trimmingCharacters(in: .whitespaces).isEmpty
        else { return [] }
        let tokens = raw.split(separator: ",", omittingEmptySubsequences: false)
            .map { $0.trimmingCharacters(in: .whitespaces) }
        for token in tokens {
            guard !token.isEmpty, token.utf8.count <= 255,
                  token.allSatisfy({
                      $0.isASCII && !$0.isWhitespace
                          && $0 != "," && $0.asciiValue ?? 0 > 0x20
                          && $0.asciiValue ?? 0 < 0x7f
                  }) else {
                throw Upstream.UpstreamError.badNode(
                    "节点 \(node.name) alpn 项无效：\(token)")
            }
        }
        return tokens
    }

    /// TCP 类 TLS 的 ALPN 决定（与 Rust tcp_alpn 同口径）：
    /// 显式优先（required 不在其中报错）；required 缺省只报
    /// required；https/ws 缺省 http/1.1；none 不发；其余
    /// h2,http/1.1。
    static func tcpALPN(node: ProxyNode,
                        required: String? = nil,
                        http1Only: Bool = false) throws -> [String] {
        let explicit = try explicitALPN(node: node)
        if !explicit.isEmpty {
            if let required, !explicit.contains(required) {
                throw Upstream.UpstreamError.badNode(
                    "节点 \(node.name) alpn=\(explicit.joined(separator: ",")) "
                    + "不含本协议必需的 \(required)，拒绝连接")
            }
            return explicit
        }
        if let required { return [required] }
        if effective(node: node) == .none { return [] }
        if http1Only { return ["http/1.1"] }
        return ["h2", "http/1.1"]
    }

    // MARK: 通用校验

    /// TLS/QUIC 节点通用参数校验（指纹/ALPN/SNI/校验名/
    /// ECH 冲突）。REALITY 的 sni=off 由 REALITY 校验另行
    /// 拒绝（此处放行 off 形态本身）。
    static func validateCommon(node: ProxyNode) throws {
        let fp = rawValue(node: node)
        guard validValues.contains(fp) else {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) client-fingerprint=\(fp) 未知"
                + "（支持 auto/apple-26/chromium-155/none）")
        }
        _ = try explicitALPN(node: node)
        let sni = (node.option("sni") ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !sni.isEmpty, sni.lowercased() != "off",
           !isValidTLSName(sni) {
            throw Upstream.UpstreamError.badNode(
                "节点 \(node.name) sni=\(sni) 不是有效主机名/IP"
                + "（不发送 SNI 请写 sni=off）")
        }
        let verify = (node.option("server-cert-verify-name") ?? "")
            .trimmingCharacters(in: .whitespaces)
        if !verify.isEmpty {
            guard verify.lowercased() != "off",
                  isValidTLSName(verify) else {
                throw Upstream.UpstreamError.badNode(
                    "节点 \(node.name) "
                    + "server-cert-verify-name=\(verify) "
                    + "不是有效主机名/IP")
            }
        }
        if sniIsOff(node: node) {
            let ech = node.boolOption("ech")
                || !(node.option("ech-config") ?? "").isEmpty
                || !(node.option("ech-config-list") ?? "").isEmpty
            if ech {
                throw Upstream.UpstreamError.badNode(
                    "节点 \(node.name) sni=off 与 ECH 不能组合"
                    + "（ECH 需外层 SNI 选站），请二选一")
            }
        }
        if let pin = node.option("server-cert-fingerprint-sha256")
            ?? node.option("pinsha256"), !pin.isEmpty {
            let hex = pin.filter { $0 != ":" && !$0.isWhitespace }
            guard hex.count == 64,
                  hex.allSatisfy({ $0.isHexDigit }) else {
                throw Upstream.UpstreamError.badNode(
                    "节点 \(node.name) "
                    + "server-cert-fingerprint-sha256 应为 "
                    + "32 字节证书哈希的 hex")
            }
        }
    }

    /// Ed25519 证书提示（UI 文案，单一来源）。
    static let ed25519Hint =
        "Apple/Chromium 指纹不声明 Ed25519：服务端使用 "
        + "Ed25519 证书且握手失败时，请把 client-fingerprint "
        + "设为 none。"
}
