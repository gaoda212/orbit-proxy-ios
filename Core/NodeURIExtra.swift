import Foundation

/// 分享链接补齐（Surge/Pipe 手册）：anytls://、ssh://、
/// socks/socks5/socks5h、socks5+tls、http/https（须带端口，
/// 带 path 视为网址拒绝）、trojan-go、ssr://、
/// naive+https/naive+quic、shadowquic://。
/// TLS 参数映射：sni/peer、allowInsecure/insecure、
/// alpn、pinSHA256/pcs、vcn、fp/client-fingerprint
/// （chrome/edge/android/360/qq->chromium-155，
/// safari/ios->apple-26，firefox/golang/random->auto，
/// 未知值拒绝导入不静默）。
enum NodeURIExtra {
    static func parse(scheme: String, authority: String,
                      query: [String: String],
                      fragmentName: String?) -> ProxyNode? {
        // http/https 带 path 视为网址而非代理链接。
        if scheme == "http" || scheme == "https" {
            let afterAt = authority.split(separator: "@").last
                .map(String.init) ?? authority
            if afterAt.contains("/") { return nil }
        }
        guard let parsed = parseAuthority(authority) else {
            return nil
        }
        var options: [String: String] = [:]
        guard applyTLSQuery(query, to: &options) else { return nil }
        let name = fragmentName.flatMap {
            $0.isEmpty ? nil : $0
        } ?? "\(parsed.host):\(parsed.port)"
        let userinfo = parsed.userinfo.map(percentDecode)
        func splitCredential() -> (String?, String?) {
            guard let userinfo else { return (nil, nil) }
            if let colon = userinfo.firstIndex(of: ":") {
                return (String(userinfo[..<colon]),
                        String(userinfo[userinfo.index(
                            after: colon)...]))
            }
            return (userinfo, nil)
        }
        switch scheme {
        case "anytls":
            guard let password = userinfo, !password.isEmpty
            else { return nil }
            return ProxyNode(name: name, kind: .anytls,
                             host: parsed.host, port: parsed.port,
                             password: password, options: options)
        case "ssh":
            let (username, password) = splitCredential()
            guard let username, !username.isEmpty else { return nil }
            if let hk = query["hk"] ?? query["host-key"]
                ?? query["fingerprint"] {
                options["server-fingerprint"] = hk
            }
            // 内嵌私钥不导入（手册）。
            if query["private-key"] != nil
                || query["privatekey"] != nil {
                return nil
            }
            return ProxyNode(name: name, kind: .ssh,
                             host: parsed.host, port: parsed.port,
                             username: username,
                             password: password, options: options)
        case "socks", "socks5", "socks5h":
            let (username, password) = splitCredential()
            return ProxyNode(name: name, kind: .socks5,
                             host: parsed.host, port: parsed.port,
                             username: username,
                             password: password, options: options)
        case "socks5+tls":
            let (username, password) = splitCredential()
            return ProxyNode(name: name, kind: .socks5TLS,
                             host: parsed.host, port: parsed.port,
                             username: username,
                             password: password, options: options)
        case "http", "https":
            let (username, password) = splitCredential()
            return ProxyNode(
                name: name,
                kind: scheme == "https" ? .https : .http,
                host: parsed.host, port: parsed.port,
                username: username, password: password,
                options: options)
        case "trojan-go":
            guard let password = userinfo, !password.isEmpty
            else { return nil }
            if let type = query["type"], type == "ws" {
                options["ws"] = "true"
                if let path = query["path"] {
                    options["ws-path"] = path
                }
                if let host = query["host"] {
                    options["ws-headers"] = "Host:\(host)"
                }
            }
            return ProxyNode(name: name, kind: .trojan,
                             host: parsed.host, port: parsed.port,
                             password: password, options: options)
        case "naive+https", "naive+quic":
            let (username, password) = splitCredential()
            if scheme == "naive+quic" {
                options["transport"] = "quic"
            }
            return ProxyNode(name: name, kind: .naive,
                             host: parsed.host, port: parsed.port,
                             username: username,
                             password: password, options: options)
        case "shadowquic":
            // shadowquic://username:password@host:port
            // ?sni=&alpn=h3&udp-over-stream=true
            // &congestion-control=bbr#name
            // username/password 为 JLS 凭据，必填（也可写
            // 在 query）；别名参数归一到 Surge 风格键名，
            // 未知参数保留 options 由配置校验明确拒绝。
            var (username, password) = splitCredential()
            if username == nil || username?.isEmpty == true {
                username = options.removeValue(forKey: "username")
            } else {
                options.removeValue(forKey: "username")
            }
            if password == nil || password?.isEmpty == true {
                password = options.removeValue(forKey: "password")
            } else {
                options.removeValue(forKey: "password")
            }
            guard let username, !username.isEmpty,
                  let password, !password.isEmpty else {
                return nil
            }
            let aliases: [(String, [String])] = [
                ("udp-over-stream",
                 ["udp_over_stream", "over-stream",
                  "over_stream"]),
                ("congestion-control",
                 ["congestion_control",
                  "congestion-controller", "cc"]),
                ("zero-rtt", ["zero_rtt"]),
                ("sni", ["server-name"]),
            ]
            for (canonical, names) in aliases {
                for alias in names {
                    if let value = options.removeValue(
                        forKey: alias), options[canonical] == nil {
                        options[canonical] = value
                    }
                }
            }
            return ProxyNode(name: name, kind: .shadowquic,
                             host: parsed.host, port: parsed.port,
                             username: username,
                             password: password,
                             options: options)
        case "ssr":
            return parseSSR(authority: authority,
                            fragmentName: fragmentName)
        default:
            return nil
        }
    }

    /// ssr://base64(host:port:protocol:method:obfs:
    /// base64(password)/?obfsparam=&protoparam=&remarks=)
    static func parseSSR(authority: String,
                         fragmentName: String?) -> ProxyNode? {
        var text = authority
        if let decoded = base64Decode(text) {
            text = decoded
        }
        var query: [String: String] = [:]
        if let q = text.firstIndex(of: "?") {
            let queryText = String(text[text.index(after: q)...])
            text = String(text[..<q])
                .trimmingCharacters(
                    in: CharacterSet(charactersIn: "/"))
            for pair in queryText.split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                    .map(String.init)
                if kv.count == 2 {
                    query[kv[0]] = base64Decode(kv[1]) ?? kv[1]
                }
            }
        }
        let parts = text.split(separator: ":").map(String.init)
        guard parts.count >= 6, let port = Int(parts[1]) else {
            return nil
        }
        let password = base64Decode(parts[5]) ?? parts[5]
        var options: [String: String] = [
            "protocol": parts[2],
            "encrypt-method": parts[3],
            "obfs": parts[4],
        ]
        if let value = query["obfsparam"] {
            options["obfs-param"] = value
        }
        if let value = query["protoparam"] {
            options["protocol-param"] = value
        }
        let name = fragmentName ?? query["remarks"]
            ?? "\(parts[0]):\(port)"
        return ProxyNode(name: name, kind: .ssr, host: parts[0],
                         port: port, password: password,
                         options: options)
    }

    static func applyTLSQuery(_ query: [String: String],
                              to options: inout [String: String])
        -> Bool {
        for (key, value) in query {
            switch key.lowercased() {
            case "sni", "peer", "servername":
                if !value.isEmpty { options["sni"] = value }
            case "allowinsecure", "allow-insecure", "insecure":
                if ["1", "true", "yes"].contains(
                    value.lowercased()) {
                    options["skip-cert-verify"] = "true"
                }
            case "alpn":
                options["alpn"] = value
            case "pinsha256", "pcs":
                options["server-cert-fingerprint-sha256"] = value
            case "vcn":
                options["server-cert-verify-name"] = value
            case "fp", "client-fingerprint":
                guard let mapped = mapFingerprint(value) else {
                    return false
                }
                options["client-fingerprint"] = mapped
            case "udp", "udp-relay":
                options["udp-relay"] = value.lowercased()
            default:
                if !value.isEmpty, options[key] == nil {
                    options[key] = value
                }
            }
        }
        return true
    }

    static func mapFingerprint(_ raw: String) -> String? {
        // 与 Surge fp 映射同口径（含 uTLS 名），单一来源。
        TLSFingerprint.mapShareLinkFP(raw)
    }

    struct ParsedAuthority {
        var userinfo: String?
        var host: String
        var port: Int
    }

    static func parseAuthority(_ s: String) -> ParsedAuthority? {
        var rest = s
        var userinfo: String?
        if let at = rest.lastIndex(of: "@") {
            userinfo = String(rest[..<at])
            rest = String(rest[rest.index(after: at)...])
        }
        if let slash = rest.firstIndex(of: "/") {
            rest = String(rest[..<slash])
        }
        let host: String
        let portText: String
        if rest.hasPrefix("[") {
            guard let close = rest.firstIndex(of: "]") else {
                return nil
            }
            host = String(rest[rest.index(after: rest.startIndex)..<close])
            let tail = rest[rest.index(after: close)...]
            guard tail.hasPrefix(":") else { return nil }
            portText = String(tail.dropFirst())
        } else {
            guard let colon = rest.lastIndex(of: ":") else {
                return nil
            }
            host = String(rest[..<colon])
            portText = String(rest[rest.index(after: colon)...])
            guard !host.contains(":") else { return nil }
        }
        guard !host.isEmpty, let port = Int(portText),
              (1...65535).contains(port) else { return nil }
        return ParsedAuthority(userinfo: userinfo, host: host,
                               port: port)
    }

    static func percentDecode(_ s: String) -> String {
        s.removingPercentEncoding ?? s
    }

    static func base64Decode(_ s: String) -> String? {
        var text = s.replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        while text.count % 4 != 0 { text += "=" }
        guard let data = Data(base64Encoded: text) else {
            return nil
        }
        return String(data: data, encoding: .utf8)
    }
}

/// sing-box JSON 配置导入（Pipe 转换）：outbounds 转节点，
/// route.rules 转规则行（审查报告以注释留存丢弃项）。
enum SingBoxImport {
    static func looksLikeSingBox(_ text: String) -> Bool {
        let trimmed = text.trimmingCharacters(
            in: .whitespacesAndNewlines)
        return trimmed.hasPrefix("{")
            && trimmed.contains("\"outbounds\"")
    }

    static func parseProxies(_ text: String) -> [ProxyNode] {
        guard let data = text.data(using: .utf8),
              let json = try? JSONSerialization.jsonObject(
                with: data) as? [String: Any],
              let outbounds = json["outbounds"]
                as? [[String: Any]] else { return [] }
        return outbounds.compactMap(parseOutbound)
    }

    private static func parseOutbound(
        _ outbound: [String: Any]) -> ProxyNode? {
        guard let type = outbound["type"] as? String,
              let tag = outbound["tag"] as? String else {
            return nil
        }
        let server = outbound["server"] as? String
        let port = (outbound["server_port"] as? NSNumber)?.intValue
        var options: [String: String] = [:]
        if let tls = outbound["tls"] as? [String: Any],
           tls["enabled"] as? Bool == true {
            options["tls"] = "true"
            if let sni = tls["server_name"] as? String {
                options["sni"] = sni
            }
            if tls["insecure"] as? Bool == true {
                options["skip-cert-verify"] = "true"
            }
            if let alpn = tls["alpn"] as? [String] {
                options["alpn"] = alpn.joined(separator: ",")
            }
            if let utls = tls["utls"] as? [String: Any],
               utls["enabled"] as? Bool == true,
               let fingerprint = utls["fingerprint"] as? String,
               let mapped = TLSFingerprint.mapShareLinkFP(
                   fingerprint), !mapped.isEmpty {
                options["client-fingerprint"] = mapped
            }
            if let ech = tls["ech"] as? [String: Any],
               ech["enabled"] as? Bool == true {
                if let config = ech["config"] as? String,
                   !config.isEmpty {
                    options["ech-config"] = config
                } else {
                    options["ech"] = "true"
                }
            }
            if let reality = tls["reality"] as? [String: Any],
               reality["enabled"] as? Bool == true {
                options["security"] = "reality"
                if let pbk = reality["public_key"] as? String {
                    options["pbk"] = pbk
                }
                if let sid = reality["short_id"] as? String {
                    options["sid"] = sid
                }
                if let mldsa = reality["mldsa65_verify"]
                    as? String ?? reality["mldsa65-verify"]
                    as? String, !mldsa.isEmpty {
                    options["reality-mldsa65-verify"] = mldsa
                }
            }
        }
        if let transport = outbound["transport"]
            as? [String: Any],
           let transportType = transport["type"] as? String {
            options["transport"] = transportType
            if transportType == "ws" {
                options["ws"] = "true"
                if let path = transport["path"] as? String {
                    options["ws-path"] = path
                }
            }
        }
        switch type {
        case "shadowsocks":
            options["encrypt-method"] =
                outbound["method"] as? String ?? ""
            return ProxyNode(
                name: tag, kind: .ss, host: server, port: port,
                password: outbound["password"] as? String,
                options: options)
        case "trojan":
            return ProxyNode(
                name: tag, kind: .trojan, host: server, port: port,
                password: outbound["password"] as? String,
                options: options)
        case "vless":
            options["uuid"] = outbound["uuid"] as? String ?? ""
            if let flow = outbound["flow"] as? String {
                options["flow"] = flow
            }
            return ProxyNode(
                name: tag, kind: .vless, host: server, port: port,
                username: outbound["uuid"] as? String,
                options: options)
        case "vmess":
            options["uuid"] = outbound["uuid"] as? String ?? ""
            options["encrypt-method"] =
                outbound["security"] as? String ?? "auto"
            return ProxyNode(
                name: tag, kind: .vmess, host: server, port: port,
                username: outbound["uuid"] as? String,
                options: options)
        case "hysteria2":
            return ProxyNode(
                name: tag, kind: .hysteria2, host: server,
                port: port,
                password: outbound["password"] as? String,
                options: options)
        case "tuic":
            options["uuid"] = outbound["uuid"] as? String ?? ""
            return ProxyNode(
                name: tag, kind: .tuic, host: server, port: port,
                username: outbound["uuid"] as? String,
                password: outbound["password"] as? String,
                options: options)
        case "anytls":
            return ProxyNode(
                name: tag, kind: .anytls, host: server, port: port,
                password: outbound["password"] as? String,
                options: options)
        case "socks":
            return ProxyNode(
                name: tag, kind: .socks5, host: server, port: port,
                username: outbound["username"] as? String,
                password: outbound["password"] as? String,
                options: options)
        case "http":
            return ProxyNode(
                name: tag, kind: .http, host: server, port: port,
                username: outbound["username"] as? String,
                password: outbound["password"] as? String,
                options: options)
        case "ssh":
            return ProxyNode(
                name: tag, kind: .ssh, host: server, port: port,
                username: outbound["user"] as? String,
                password: outbound["password"] as? String,
                options: options)
        case "shadowquic":
            // sing-box 上游无 shadowquic outbound，此为
            // fork/自研配置的容错导入：username/password
            // 必填（JLS 凭据），tls.server_name 为伪装
            // 域名（通用 TLS 解析已填 sni/alpn），
            // udp_over_stream/over_stream、congestion_
            // control、zero_rtt（PSK/0-RTT 已实现）、
            // detour 作 underlying-proxy。
            guard let username = outbound["username"]
                    as? String, !username.isEmpty,
                  let password = outbound["password"]
                    as? String, !password.isEmpty else {
                return nil
            }
            options.removeValue(forKey: "tls")
            if options["sni"] == nil,
               let serverName = outbound["server_name"]
                   as? String {
                options["sni"] = serverName
            }
            if let cc = outbound["congestion_control"]
                as? String {
                options["congestion-control"] = cc
            }
            for key in ["udp_over_stream", "over_stream"] {
                if let value = outbound[key] as? Bool {
                    options["udp-over-stream"] =
                        value ? "true" : "false"
                }
            }
            if outbound["zero_rtt"] as? Bool == true {
                options["zero-rtt"] = "true"
            }
            if let detour = outbound["detour"] as? String,
               !detour.isEmpty {
                options["underlying-proxy"] = detour
            }
            return ProxyNode(
                name: tag, kind: .shadowquic, host: server,
                port: port, username: username,
                password: password, options: options)
        case "snell":
            // sing-box 1.14+ snell outbound：psk/userkey/
            // version/mode/reuse/obfs_mode。此前无此 case，
            // snell 节点导入即被丢弃。
            guard let psk = outbound["psk"] as? String,
                  !psk.isEmpty else { return nil }
            options["psk"] = psk
            if let userkey = outbound["userkey"] as? String,
               !userkey.isEmpty {
                options["userkey"] = userkey
            }
            if let version = outbound["version"] as? NSNumber {
                options["version"] = String(version.intValue)
            } else if let version = outbound["version"] as? String {
                options["version"] = version
            }
            if let mode = outbound["mode"] as? String,
               !mode.isEmpty {
                options["mode"] = mode.lowercased()
            }
            if outbound["reuse"] as? Bool == true {
                options["reuse"] = "true"
            }
            if let obfsMode = outbound["obfs_mode"] as? String,
               !obfsMode.isEmpty, obfsMode != "none" {
                options["obfs"] = obfsMode.lowercased()
            }
            if let obfsHost = outbound["obfs_host"] as? String,
               !obfsHost.isEmpty {
                options["obfs-host"] = obfsHost
            }
            return ProxyNode(
                name: tag, kind: .snell, host: server,
                port: port, password: psk, options: options)
        case "wireguard":
            options["wg-private-key"] =
                outbound["private_key"] as? String ?? ""
            return ProxyNode(
                name: tag, kind: .wireguard, host: server,
                port: port, options: options)
        default:
            return nil
        }
    }
}
