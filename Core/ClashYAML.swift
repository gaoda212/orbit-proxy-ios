import Foundation

/// Clash YAML 订阅子集解析（proxies: 列表）。
/// 支持 ss/trojan/vless/vmess/hysteria2/tuic/snell/wireguard/http/
/// socks5/shadowquic 常见字段；未知类型/字段跳过该节点或保留 options，
/// 不假装完整 YAML（仅处理订阅常见缩进结构与 flow 映射）。
public enum ClashYAML {
    public static func looksLikeClash(_ text: String) -> Bool {
        text.contains("proxies:") || text.contains("proxy-groups:")
    }

    public static func parseProxies(_ text: String) -> [ProxyNode] {
        var nodes: [ProxyNode] = []
        var inProxies = false
        var current: [String: String] = [:]
        var currentIndent: Int?
        func flush() {
            if let node = node(from: current) { nodes.append(node) }
            current = [:]
        }
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") { continue }
            if !rawLine.hasPrefix(" "), !rawLine.hasPrefix("\t") {
                // proxies 列表项可零缩进（YAML 合法，常见于手写配置）：
                // 在 proxies 段内且以 "- " 开头时按列表项处理。
                if !(inProxies && (line.hasPrefix("- ")
                                   || line == "-")) {
                    if inProxies { flush() }
                    inProxies = line.hasPrefix("proxies:")
                    currentIndent = nil
                    continue
                }
            }
            guard inProxies else { continue }
            let indent = rawLine.prefix { $0 == " " }.count
            if line.hasPrefix("- ") || line == "-" {
                if currentIndent == nil { currentIndent = indent }
                if indent == currentIndent {
                    flush()
                    let rest = String(line.dropFirst(2))
                        .trimmingCharacters(in: .whitespaces)
                    if rest.hasPrefix("{"), rest.hasSuffix("}") {
                        current = parseFlowMap(
                            String(rest.dropFirst().dropLast()))
                        flush()
                    } else if !rest.isEmpty {
                        applyKeyValue(rest, into: &current)
                    }
                    continue
                }
            }
            // alpn 块列表：
            //   alpn:
            //     - h2
            //     - http/1.1
            if line == "alpn:" {
                current["__alpn_list"] = ""
                continue
            }
            if current["__alpn_list"] != nil,
               line.hasPrefix("- ") {
                let item = String(line.dropFirst(2))
                    .trimmingCharacters(in: .whitespaces)
                    .trimmingCharacters(
                        in: CharacterSet(charactersIn: "\"'"))
                let existing = current["__alpn_list"] ?? ""
                current["__alpn_list"] = existing.isEmpty
                    ? item : existing + "," + item
                continue
            }
            // 嵌套字段（ws-opts.headers.Host 等）拍平为 key.subkey
            applyKeyValue(line, into: &current)
        }
        if inProxies { flush() }
        return nodes
    }

    private static func applyKeyValue(_ line: String,
                                      into dict: inout [String: String]) {
        guard let colon = line.firstIndex(of: ":") else { return }
        let key = String(line[..<colon])
            .trimmingCharacters(in: .whitespaces)
        var value = String(line[line.index(after: colon)...])
            .trimmingCharacters(in: .whitespaces)
        if value.hasPrefix("\""), value.hasSuffix("\""), value.count >= 2 {
            value = String(value.dropFirst().dropLast())
        } else if value.hasPrefix("'"), value.hasSuffix("'"),
                  value.count >= 2 {
            value = String(value.dropFirst().dropLast())
        }
        if !value.isEmpty { dict[key] = value }
    }

    private static func parseFlowMap(_ text: String) -> [String: String] {
        var dict: [String: String] = [:]
        for part in splitTopLevel(text) {
            applyKeyValue(part.trimmingCharacters(in: .whitespaces),
                          into: &dict)
        }
        return dict
    }

    private static func splitTopLevel(_ text: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var depth = 0
        var quote: Character?
        for char in text {
            if let q = quote {
                current.append(char)
                if char == q { quote = nil }
                continue
            }
            switch char {
            case "\"", "'": quote = char; current.append(char)
            case "{", "[": depth += 1; current.append(char)
            case "}", "]": depth -= 1; current.append(char)
            case "," where depth == 0:
                parts.append(current); current = ""
            default: current.append(char)
            }
        }
        if !current.isEmpty { parts.append(current) }
        return parts
    }

    private static func node(from fields: [String: String]) -> ProxyNode? {
        // port 容忍行尾注释（port: 443 # comment）。
        let portText = fields["port"]?
            .split(separator: "#").first
            .map { $0.trimmingCharacters(in: .whitespaces) }
        guard let type = fields["type"]?.lowercased(),
              let server = fields["server"],
              let port = portText.flatMap(Int.init),
              (1...65535).contains(port) else { return nil }
        let name = fields["name"] ?? "\(server):\(port)"
        var options: [String: String] = [:]
        func bool(_ key: String) -> Bool {
            ["true", "1", "yes"].contains(
                (fields[key] ?? "").lowercased())
        }
        if bool("skip-cert-verify") { options["skip-cert-verify"] = "true" }
        if let sni = fields["sni"] ?? fields["servername"] {
            options["sni"] = sni
        }
        if bool("udp") { options["udp-relay"] = "true" }
        // TLS 通用：client-fingerprint（Clash 值多为
        // chrome/safari 等浏览器名，按 Surge fp 映射）、
        // alpn（flow 列表或块列表）、证书 pin、预期证书名。
        if let fingerprint = fields["client-fingerprint"] {
            guard let mapped = TLSFingerprint.mapShareLinkFP(
                fingerprint) else { return nil }
            if !mapped.isEmpty {
                options["client-fingerprint"] = mapped
            }
        }
        if let alpn = fields["__alpn_list"], !alpn.isEmpty {
            options["alpn"] = alpn
        } else if let alpn = fields["alpn"] {
            let cleaned = alpn
                .trimmingCharacters(
                    in: CharacterSet(charactersIn: "[]"))
                .split(separator: ",")
                .map {
                    $0.trimmingCharacters(in: .whitespaces)
                        .trimmingCharacters(
                            in: CharacterSet(
                                charactersIn: "\"'"))
                }
                .filter { !$0.isEmpty }
                .joined(separator: ",")
            if !cleaned.isEmpty { options["alpn"] = cleaned }
        }
        if let pin = fields["fingerprint"] {
            options["server-cert-fingerprint-sha256"] = pin
        }
        if let verify = fields["server-cert-verify-name"]
            ?? fields["vcn"] {
            options["server-cert-verify-name"] = verify
        }
        if let ech = fields["ech-config"] ?? fields["ech"] {
            if ["true", "1", "yes"].contains(ech.lowercased()) {
                options["ech"] = "true"
            } else {
                options["ech-config"] = ech
            }
        }
        switch type {
        case "ss", "shadowsocks":
            guard let cipher = fields["cipher"],
                  let password = fields["password"] else { return nil }
            options["encrypt-method"] = cipher
            if let plugin = fields["plugin"] { options["plugin"] = plugin }
            return ProxyNode(name: name, kind: .ss, host: server,
                             port: port, password: password,
                             options: options)
        case "trojan":
            guard let password = fields["password"] else { return nil }
            if fields["network"] == "ws" {
                options["ws"] = "true"
                if let path = fields["path"] { options["ws-path"] = path }
            }
            return ProxyNode(name: name, kind: .trojan, host: server,
                             port: port, password: password,
                             options: options)
        case "vless":
            guard let uuid = fields["uuid"] else { return nil }
            options["uuid"] = uuid
            if bool("tls") { options["tls"] = "true" }
            if let flow = fields["flow"] { options["flow"] = flow }
            if fields["network"] == "ws" {
                options["ws"] = "true"
                if let path = fields["path"] { options["ws-path"] = path }
            }
            if fields["network"] == "grpc" {
                options["grpc"] = "true"
                if let svc = fields["grpc-service-name"] {
                    options["grpc-service-name"] = svc
                }
            }
            if let pbk = fields["public-key"]
                ?? fields["reality-public-key"] {
                options["reality"] = "true"
                options["security"] = "reality"
                options["pbk"] = pbk
                if let sid = fields["short-id"]
                    ?? fields["reality-short-id"] {
                    options["sid"] = sid
                }
                if let mldsa = fields["mldsa65-verify"]
                    ?? fields["reality-mldsa65-verify"] {
                    options["reality-mldsa65-verify"] = mldsa
                }
            }
            return ProxyNode(name: name, kind: .vless, host: server,
                             port: port, options: options)
        case "vmess":
            guard let uuid = fields["uuid"] else { return nil }
            options["uuid"] = uuid
            options["alter-id"] = fields["alterId"] ?? "0"
            options["cipher"] = fields["cipher"] ?? "auto"
            if bool("tls") { options["tls"] = "true" }
            if fields["network"] == "ws" {
                options["ws"] = "true"
                if let path = fields["path"] { options["ws-path"] = path }
            }
            return ProxyNode(name: name, kind: .vmess, host: server,
                             port: port, options: options)
        case "hysteria2", "hy2":
            guard let password = fields["password"] else { return nil }
            options["password"] = password
            if let obfs = fields["obfs"] { options["obfs"] = obfs }
            if let obfsPassword = fields["obfs-password"] {
                options["obfs-password"] = obfsPassword
            }
            if let ports = fields["ports"] {
                options["port-range"] = ports
            }
            if let up = fields["up"] { options["up"] = up }
            if let down = fields["down"] { options["down"] = down }
            return ProxyNode(name: name, kind: .hysteria2, host: server,
                             port: port, password: password,
                             options: options)
        case "tuic":
            guard let uuid = fields["uuid"] else { return nil }
            options["uuid"] = uuid
            options["password"] = fields["password"] ?? ""
            if let cc = fields["congestion-controller"] {
                options["cc"] = cc
            }
            return ProxyNode(name: name, kind: .tuic, host: server,
                             port: port, password: fields["password"],
                             options: options)
        case "snell":
            guard let psk = fields["psk"] else { return nil }
            options["psk"] = psk
            options["version"] = fields["version"] ?? "5"
            // mihomo v6 字段：userkey（Clash 写 user-key，
            // 作 ClientID）、mode、reuse。此前导入即丢弃，
            // 多用户节点导入后连不上且无提示。
            if let userkey = fields["userkey"]
                ?? fields["user-key"] {
                options["userkey"] = userkey
            }
            if let mode = fields["mode"] {
                options["mode"] = mode.lowercased()
            }
            if bool("reuse") { options["reuse"] = "true" }
            return ProxyNode(name: name, kind: .snell, host: server,
                             port: port, password: psk, options: options)
        case "wireguard":
            guard let privateKey = fields["private-key"],
                  let publicKey = fields["public-key"] else { return nil }
            options["private-key"] = privateKey
            options["public-key"] = publicKey
            if let ip = fields["ip"] { options["self-ip"] = ip }
            return ProxyNode(name: name, kind: .wireguard, host: server,
                             port: port, options: options)
        case "http":
            return ProxyNode(name: name, kind: bool("tls") ? .https : .http,
                             host: server, port: port,
                             username: fields["username"],
                             password: fields["password"], options: options)
        case "socks5":
            return ProxyNode(
                name: name, kind: bool("tls") ? .socks5TLS : .socks5,
                host: server, port: port,
                username: fields["username"],
                password: fields["password"], options: options)
        case "anytls":
            guard let password = fields["password"] else { return nil }
            return ProxyNode(name: name, kind: .anytls, host: server,
                             port: port, password: password,
                             options: options)
        case "shadowquic":
            // mihomo 字段：username/password 必填（JLS
            // 凭据）、sni 伪装域名、alpn、udp-over-stream、
            // congestion-controller（cubic/new_reno/bbr）、
            // zero-rtt（PSK/0-RTT 已实现）。quic-versions/
            // up/down/cwnd 等
            // mihomo 私有字段未实现：原样保留 options，
            // 配置校验明确拒绝，不静默丢弃。
            guard let username = fields["username"],
                  !username.isEmpty,
                  let password = fields["password"],
                  !password.isEmpty else { return nil }
            if options["sni"] == nil,
               let serverName = fields["server-name"] {
                options["sni"] = serverName
            }
            if let cc = fields["congestion-controller"]
                ?? fields["congestion-control"] {
                options["congestion-control"] = cc
            }
            for key in ["udp-over-stream", "over-stream"] {
                if let value = fields[key] {
                    options["udp-over-stream"] =
                        value.lowercased()
                }
            }
            if bool("zero-rtt") {
                options["zero-rtt"] = "true"
            }
            for key in ["quic-versions", "keep-alive-interval",
                        "cwnd", "up", "down",
                        "max-datagram-frame-size",
                        "max-open-streams", "bbr-profile",
                        "recv-window-conn", "recv-window-stream",
                        "initial-mtu", "min-mtu", "gso",
                        "mtu-discovery"] {
                if let value = fields[key] {
                    options[key] = value
                }
            }
            return ProxyNode(name: name, kind: .shadowquic,
                             host: server, port: port,
                             username: username,
                             password: password,
                             options: options)
        case "masque":
            if let hopping = fields["port-hopping"] {
                options["port-hopping"] = hopping
            }
            if let interval = fields["port-hopping-interval"] {
                options["port-hopping-interval"] = interval
            }
            return ProxyNode(
                name: name, kind: .masque, host: server, port: port,
                username: fields["username"],
                password: fields["password"], options: options)
        default:
            return nil
        }
    }
}
