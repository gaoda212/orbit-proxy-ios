import Foundation

/// 节点 URI 与订阅文本解析：ss:// / trojan:// / vless:// / vmess:// /
/// hysteria2://（hy2://）/ tuic:// / snell:// / wireguard:// /
/// trusttunnel:// / tt://（官方深链）/ tailscale://
/// -> ProxyNode。
///
/// 协议参数落点（与 Models / SurgeParser 的 options 约定一致）：
/// - ss：password 存 ProxyNode.password，加密方法存 options["encrypt-method"]；
///   query 参数（如 plugin / plugin-opts）原样存入 options——simple-obfs/
///   v2ray-plugin 由 Rust 执行，其余插件连接时明确报错。
/// - trojan：password 存 ProxyNode.password，options 含 sni / skip-cert-verify 等。
/// - vless：options 含 uuid / tls / sni / ws / ws-path / ws-headers（形如
///   "Host:cdn.example.com"）/ flow；security=reality 时另置 options["reality"]="true"
///   （REALITY 握手在 Rust 实现，不要当普通 TLS 用）。
///
/// 节点名取 URI 的 #fragment（百分号解码），无 fragment 时用 "host:port"。
/// 解析失败返回 nil，不抛错；订阅解析跳过无法识别的行。
public enum NodeURI {

    // MARK: - 单条 URI

    /// 解析一条 ss:// / trojan:// / vless:// URI，其它 scheme 返回 nil。
    public static func parse(_ uri: String) -> ProxyNode? {
        let trimmed = uri.trimmingCharacters(in: .whitespacesAndNewlines)
        guard let schemeEnd = trimmed.range(of: "://") else { return nil }
        let scheme = trimmed[..<schemeEnd.lowerBound].lowercased()
        guard ["ss", "trojan", "vless", "vmess", "hysteria2", "hy2", "tuic",
               "snell", "wireguard", "wg", "trusttunnel", "tt",
               "tailscale", "anytls", "ssh", "socks", "socks5",
               "socks5h", "socks5+tls", "http", "https",
               "trojan-go", "ssr", "naive+https", "naive+quic",
               "shadowquic"]
            .contains(scheme) else { return nil }
        var rest = String(trimmed[schemeEnd.upperBound...])

        // #fragment 为节点名（百分号解码）；fragment 内的 ? 不算 query。
        var fragmentName: String?
        if let hash = rest.firstIndex(of: "#") {
            let raw = String(rest[rest.index(after: hash)...])
            fragmentName = percentDecode(raw).trimmingCharacters(in: .whitespaces)
            rest = String(rest[..<hash])
        }
        // tt:// 官方深链：payload 在 ? 后（base64url TLV），
        // 不能走通用 query 切分。
        if scheme == "tt" {
            let payload = rest.hasPrefix("?")
                ? String(rest.dropFirst()) : rest
            return parseTTLink(payload: payload,
                               fragmentName: fragmentName)
        }
        // ?query
        var query: [String: String] = [:]
        if let q = rest.firstIndex(of: "?") {
            query = parseQuery(String(rest[rest.index(after: q)...]))
            rest = String(rest[..<q])
        }

        switch scheme {
        case "anytls", "ssh", "socks", "socks5", "socks5h",
             "socks5+tls", "http", "https", "trojan-go", "ssr",
             "naive+https", "naive+quic", "shadowquic":
            return NodeURIExtra.parse(
                scheme: scheme, authority: rest, query: query,
                fragmentName: fragmentName)
        case "hysteria2", "hy2":
            return parseHysteria2(authority: rest, query: query,
                                  fragmentName: fragmentName)
        case "tuic":
            return parseTUIC(authority: rest, query: query,
                             fragmentName: fragmentName)
        case "snell":
            return parseSnell(authority: rest, query: query,
                              fragmentName: fragmentName)
        case "wireguard", "wg":
            return parseWireGuard(authority: rest, query: query,
                                  fragmentName: fragmentName)
        case "trusttunnel":
            return parseTrustTunnel(authority: rest, query: query,
                                    fragmentName: fragmentName)
        case "tailscale":
            return parseTailscale(query: query,
                                  fragmentName: fragmentName)
        case "ss": return parseSS(authority: rest, query: query, fragmentName: fragmentName)
        case "trojan": return parseTrojan(authority: rest, query: query, fragmentName: fragmentName)
        case "vmess":
            // vmess 主流形态是 vmess://base64(JSON)，无 authority/query；
            // 此时 rest 已被 fragment/query 切分逻辑处理过，JSON 的
            // base64 不含 #/?，安全。少数客户端用 vless 式 authority 形态。
            if rest.contains("@") {
                return parseVMessAuthority(authority: rest, query: query,
                                           fragmentName: fragmentName)
            }
            return parseVMessJSON(base64: rest, fragmentName: fragmentName)
        default: return parseVLESS(authority: rest, query: query, fragmentName: fragmentName)
        }
    }

    // MARK: - 订阅文本

    /// 解析一份订阅文本，返回节点列表（保持原文顺序，名字冲突自动加 " 2" / " 3" 后缀）。
    /// 支持三种形态：
    /// 1. 整段 base64（可含换行、URL-safe 字母表）解码后逐行 URI；
    /// 2. 逐行 ss:// / trojan:// / vless:// / vmess:// / hysteria2:// /
    ///    tuic:// / snell:// / wireguard:// / trusttunnel:// /
    ///    tt:// / tailscale:// URI；
    /// 3. Surge 格式行（`HK = ss, example.com, 8388, encrypt-method=..., password=...`），
    ///    包一层 [Proxy] 段复用 SurgeParser 解析；若文本本身含 [Proxy] 段则按完整配置解析。
    /// 空行与 # / // 注释行跳过；无法识别的行（暂不支持协议）跳过。
    public static func parseSubscription(text: String) -> [ProxyNode] {
        parseSubscription(text: text, depth: 0)
    }

    private static func parseSubscription(text: String, depth: Int) -> [ProxyNode] {
        let trimmed = text.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return [] }

        // 整段 base64：去掉空白后字符集须纯 base64，且解码结果像订阅内容才采纳，
        // 避免把普通文本误判。depth 上限防双重编码套娃。
        if depth < 2, let decoded = decodeWholeBase64(trimmed),
           decoded.contains("://") || decoded.contains("[Proxy]")
            || decoded.contains("=") || decoded.contains("\n") {
            return parseSubscription(text: decoded, depth: depth + 1)
        }

        // sing-box JSON 配置（outbounds）。
        if SingBoxImport.looksLikeSingBox(trimmed) {
            return deduplicated(
                SingBoxImport.parseProxies(trimmed))
        }
        // Clash YAML 订阅（proxies: 列表子集）。
        if ClashYAML.looksLikeClash(trimmed) {
            return deduplicated(ClashYAML.parseProxies(trimmed))
        }
        let lines = trimmed.components(separatedBy: .newlines)
        // 文本自带 [Proxy] 段：按完整 Surge 配置解析，只取节点。
        if lines.contains(where: {
            let t = $0.trimmingCharacters(in: .whitespaces).lowercased()
            return t == "[proxy]" || t.hasPrefix("[wireguard ")
                || t.hasPrefix("[tailscale ")
        }) {
            return deduplicated(SurgeParser.parse(trimmed).profile.proxies)
        }

        var nodes: [ProxyNode] = []
        for rawLine in lines {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.isEmpty || line.hasPrefix("#") || line.hasPrefix("//") { continue }
            if line.contains("://") {
                if let node = parse(line) { nodes.append(node) }
            } else if line.contains("=") {
                // Surge 格式行：包一层 [Proxy] 复用 SurgeParser（含必填校验）。
                let result = SurgeParser.parse("[Proxy]\n" + line)
                nodes.append(contentsOf: result.profile.proxies)
            }
            // 其余行（说明文字、暂不支持格式）静默跳过。
        }
        return deduplicated(nodes)
    }

    /// 名字去重：与已有节点或保留名 DIRECT / REJECT 冲突时加数字后缀。
    private static func deduplicated(_ nodes: [ProxyNode]) -> [ProxyNode] {
        var used: Set<String> = ["DIRECT", "REJECT"]
        var out: [ProxyNode] = []
        for node in nodes {
            var name = node.name
            if used.contains(name) {
                var n = 2
                while used.contains("\(node.name) \(n)") { n += 1 }
                name = "\(node.name) \(n)"
            }
            used.insert(name)
            out.append(name == node.name ? node : ProxyNode(
                name: name, kind: node.kind, host: node.host, port: node.port,
                username: node.username, password: node.password, options: node.options))
        }
        return out
    }

    // MARK: - ss

    /// 两种形态：
    /// - SIP002：ss://base64(method:password)@host:port/?plugin=...#name
    /// - 明文：  ss://method:password@host:port#name（userinfo 百分号编码）
    /// 另兼容老式整段 base64：ss://base64(method:password@host:port)#name。
    private static func parseSS(authority: String, query: [String: String],
                                fragmentName: String?) -> ProxyNode? {
        var authority = authority
        // 老式整段 base64 没有 @，解码后是 method:password@host:port。
        if !authority.contains("@") {
            guard let decoded = base64DecodeString(authority),
                  decoded.contains("@") else { return nil }
            authority = decoded
        }
        guard let auth = parseAuthority(authority) else { return nil }

        let method: String
        let password: String
        if auth.userinfo.contains(":") {
            // 明文形态：第一个冒号分隔 method 与 password（各自百分号解码）。
            let idx = auth.userinfo.firstIndex(of: ":")!
            method = percentDecode(String(auth.userinfo[..<idx]))
            password = percentDecode(String(auth.userinfo[auth.userinfo.index(after: idx)...]))
        } else {
            // SIP002：userinfo 是 base64(method:password)。
            guard let decoded = base64DecodeString(percentDecode(auth.userinfo)),
                  let idx = decoded.firstIndex(of: ":") else { return nil }
            method = String(decoded[..<idx])
            password = String(decoded[decoded.index(after: idx)...])
        }
        guard !method.isEmpty, !password.isEmpty else { return nil }

        // query 原样保留（plugin / plugin-opts 等；插件执行暂不支持，仅保留标注）。
        var options = query
        options["encrypt-method"] = method.lowercased()
        return ProxyNode(name: nodeName(fragmentName, host: auth.host, port: auth.port),
                         kind: .ss, host: auth.host, port: auth.port,
                         password: password, options: options)
    }

    // MARK: - trojan

    /// trojan://password@host:port?sni=example.com&allowInsecure=1#name
    private static func parseTrojan(authority: String, query: [String: String],
                                    fragmentName: String?) -> ProxyNode? {
        guard let auth = parseAuthority(authority) else { return nil }
        let password = percentDecode(auth.userinfo)
        guard !password.isEmpty else { return nil }

        var options: [String: String] = [:]
        for (key, value) in query {
            switch key {
            case "allowinsecure", "allow-insecure", "insecure":
                if isTruthy(value) { options["skip-cert-verify"] = "true" }
            case "peer", "servername":
                if options["sni"] == nil, !value.isEmpty { options["sni"] = value }
            case "udp", "udp-relay", "udp_relay":
                // UDP 开关统一落 udp-relay（Surge 语义）；非法值保留，
                // 连接校验时明确报错，不在此静默丢弃。
                if !value.isEmpty { options["udp-relay"] = value.lowercased() }
            default:
                // sni / type / path / host / alpn 等原样保留（空值不落 options）
                if !value.isEmpty { options[key] = value }
            }
        }
        applyWebSocketOptions(query: query, to: &options)
        return ProxyNode(name: nodeName(fragmentName, host: auth.host, port: auth.port),
                         kind: .trojan, host: auth.host, port: auth.port,
                         password: password, options: options)
    }

    // MARK: - vless

    /// vless://uuid@host:port?encryption=none&security=tls&type=ws&sni=&path=&host=&flow=#name
    private static func parseVLESS(authority: String, query: [String: String],
                                   fragmentName: String?) -> ProxyNode? {
        guard let auth = parseAuthority(authority) else { return nil }
        let uuid = percentDecode(auth.userinfo)
        guard !uuid.isEmpty else { return nil }

        var options: [String: String] = ["uuid": uuid]
        for (key, value) in query {
            switch key {
            case "security":
                if value.isEmpty { break }
                options["security"] = value.lowercased()
                switch value.lowercased() {
                case "tls":
                    options["tls"] = "true"
                case "reality":
                    // REALITY：置 reality 标记供上层分派到 Rust 握手；
                    // tls 一并置 true 表示其传输层仍是 TLS 类握手。
                    options["tls"] = "true"
                    options["reality"] = "true"
                default:
                    break   // none / 空：明文，不置 tls
                }
            case "type":
                if !value.isEmpty { options["transport"] = value.lowercased() }
            case "sni", "peer", "servername":
                if options["sni"] == nil, !value.isEmpty { options["sni"] = value }
            case "allowinsecure", "allow-insecure", "insecure":
                if isTruthy(value) { options["skip-cert-verify"] = "true" }
            case "path", "host":
                break   // 由 applyWebSocketOptions 按 type 决定落点
            case "udp", "udp-relay", "udp_relay":
                if !value.isEmpty { options["udp-relay"] = value.lowercased() }
            default:
                // encryption / flow / alpn / fp / pbk / sid / spx 等原样保留，
                // reality 公钥等参数不丢弃，将来实现时可直接用。
                if !value.isEmpty { options[key] = value }
            }
        }
        applyWebSocketOptions(query: query, to: &options)
        return ProxyNode(name: nodeName(fragmentName, host: auth.host, port: auth.port),
                         kind: .vless, host: auth.host, port: auth.port,
                         options: options)
    }

    // MARK: - vmess

    /// vmess://base64(JSON)：字段 v/ps/add/port/id/aid/scy/net/type/
    /// host/path/tls/sni/alpn。net=tcp/ws/grpc 映射传输；net 为
    /// h2/quic/kcp 等原样存 transport，连接时明确报错。
    /// type 为 TCP header 伪装类型（none/http），http 存 header-type，
    /// 连接时明确报错（未实现）。
    private static func parseVMessJSON(base64: String,
                                       fragmentName: String?) -> ProxyNode? {
        guard let jsonText = base64DecodeString(base64),
              let obj = try? JSONSerialization.jsonObject(
                with: Data(jsonText.utf8)) as? [String: Any] else {
            return nil
        }
        func field(_ key: String) -> String? {
            if let value = obj[key] as? String {
                return value.isEmpty ? nil : value
            }
            if let value = obj[key] as? NSNumber {
                return value.stringValue
            }
            return nil
        }
        guard let host = field("add"), let portRaw = field("port"),
              let port = Int(portRaw), (1...65535).contains(port),
              let uuid = field("id") else { return nil }

        var options: [String: String] = ["uuid": uuid]
        options["alter-id"] = field("aid") ?? "0"
        options["encrypt-method"] = (field("scy") ?? "auto").lowercased()
        let net = (field("net") ?? "tcp").lowercased()
        options["transport"] = net
        if let headerType = field("type"), headerType.lowercased() != "none" {
            options["header-type"] = headerType.lowercased()
        }
        if let hostHeader = field("host") { options["host"] = hostHeader }
        if let path = field("path") { options["path"] = path }
        if net == "ws" {
            options["ws"] = "true"
            let path = field("path") ?? "/"
            options["ws-path"] = path.hasPrefix("/") ? path : "/" + path
            if let hostHeader = field("host") {
                options["ws-headers"] = "Host:\(hostHeader)"
            }
        }
        if (field("tls") ?? "").lowercased() == "tls" {
            options["tls"] = "true"
            options["security"] = "tls"
        }
        if let sni = field("sni") { options["sni"] = sni }
        if let alpn = field("alpn") { options["alpn"] = alpn }
        if let allowInsecure = field("allowInsecure"),
           isTruthy(allowInsecure) {
            options["skip-cert-verify"] = "true"
        }
        if let udp = field("udp") ?? field("udp-relay") {
            options["udp-relay"] = udp.lowercased()
        }
        // 未知 JSON 字段（如 fp/ech）原样保留进 options，
        // 连接校验时明确报错，不静默忽略。
        let knownFields: Set<String> = [
            "v", "ps", "add", "port", "id", "aid", "scy", "net",
            "type", "host", "path", "tls", "sni", "alpn",
            "allowInsecure", "udp", "udp-relay",
        ]
        for (key, value) in obj where !knownFields.contains(key) {
            if let text = value as? String, !text.isEmpty {
                options[key.lowercased()] = text
            } else if let number = value as? NSNumber {
                options[key.lowercased()] = number.stringValue
            }
        }
        let name = fragmentName ?? field("ps")
        return ProxyNode(name: nodeName(name, host: host.lowercased(), port: port),
                         kind: .vmess, host: host.lowercased(), port: port,
                         username: uuid, options: options)
    }

    /// vmess://uuid@host:port?encryption=&security=&type=&path=&host=&sni=#name
    /// （少数客户端的 authority 形态，参数语义同 vless）。
    private static func parseVMessAuthority(authority: String,
                                            query: [String: String],
                                            fragmentName: String?) -> ProxyNode? {
        guard let auth = parseAuthority(authority) else { return nil }
        let uuid = percentDecode(auth.userinfo)
        guard !uuid.isEmpty else { return nil }
        var options: [String: String] = ["uuid": uuid, "alter-id": "0"]
        for (key, value) in query {
            switch key {
            case "encryption", "cipher", "scy":
                if !value.isEmpty { options["encrypt-method"] = value.lowercased() }
            case "security":
                if !value.isEmpty {
                    options["security"] = value.lowercased()
                    if value.lowercased() == "tls" { options["tls"] = "true" }
                }
            case "type":
                if !value.isEmpty { options["transport"] = value.lowercased() }
            case "sni", "peer", "servername":
                if options["sni"] == nil, !value.isEmpty { options["sni"] = value }
            case "allowinsecure", "allow-insecure", "insecure":
                if isTruthy(value) { options["skip-cert-verify"] = "true" }
            case "aid", "alterid", "alter-id":
                if !value.isEmpty { options["alter-id"] = value }
            case "path", "host":
                break
            case "udp", "udp-relay", "udp_relay":
                if !value.isEmpty { options["udp-relay"] = value.lowercased() }
            default:
                if !value.isEmpty { options[key] = value }
            }
        }
        if options["encrypt-method"] == nil {
            options["encrypt-method"] = "auto"
        }
        applyWebSocketOptions(query: query, to: &options)
        return ProxyNode(name: nodeName(fragmentName, host: auth.host, port: auth.port),
                         kind: .vmess, host: auth.host, port: auth.port,
                         username: uuid, options: options)
    }

    /// type=ws 时映射 ws / ws-path / ws-headers；非 ws 时 path / host 原样保留在 options。
    private static func applyWebSocketOptions(query: [String: String],
                                              to options: inout [String: String]) {
        let type = (query["type"] ?? "tcp").lowercased()
        if type == "ws" {
            options["ws"] = "true"
            let path = query["path"] ?? ""
            options["ws-path"] = path.isEmpty ? "/"
                : path.hasPrefix("/") ? path : "/" + path
            if let host = query["host"], !host.isEmpty {
                options["ws-headers"] = "Host:\(host)"
            }
        } else {
            if let path = query["path"], !path.isEmpty { options["path"] = path }
            if let host = query["host"], !host.isEmpty { options["host"] = host }
        }
    }


    // MARK: - hysteria2

    /// hysteria2://password@host:port/?obfs=salamander&obfs-password=&sni=&insecure=1&pinSHA256=#name
    /// hy2:// 为别名；端口可为跳跃范围 host:20000-50000；
    /// userinfo 可为 user:password 形态（整体作 auth 密码）。
    /// ech 等未知参数原样保留，连接时明确报错不静默忽略。
    private static func parseHysteria2(authority: String,
                                       query: [String: String],
                                       fragmentName: String?) -> ProxyNode? {
        guard let auth = parseAuthority(authority, allowPortRange: true)
        else { return nil }
        let password = percentDecode(auth.userinfo)
        guard !password.isEmpty else { return nil }
        var options: [String: String] = [:]
        for (key, value) in query {
            switch key {
            case "insecure", "allowinsecure", "allow-insecure":
                if isTruthy(value) { options["skip-cert-verify"] = "true" }
            case "peer", "servername":
                if options["sni"] == nil, !value.isEmpty {
                    options["sni"] = value
                }
            case "pinsha256":
                if !value.isEmpty { options["pinsha256"] = value }
            default:
                if !value.isEmpty { options[key] = value }
            }
        }
        if let end = auth.portRangeEnd {
            options["port-range"] = "\(auth.port)-\(end)"
        }
        return ProxyNode(
            name: nodeName(fragmentName, host: auth.host, port: auth.port),
            kind: .hysteria2, host: auth.host, port: auth.port,
            password: password, options: options)
    }

    // MARK: - tuic

    /// tuic://uuid:password@host:port?congestion_control=bbr&
    /// udp_relay_mode=native&alpn=h3&sni=&allow_insecure=1#name
    /// 下划线参数名归一为连字符 options；未知参数保留待连接报错。
    private static func parseTUIC(authority: String,
                                  query: [String: String],
                                  fragmentName: String?) -> ProxyNode? {
        guard let auth = parseAuthority(authority) else { return nil }
        guard let colon = auth.userinfo.firstIndex(of: ":") else {
            return nil
        }
        let uuid = percentDecode(String(auth.userinfo[..<colon]))
        let password = percentDecode(
            String(auth.userinfo[auth.userinfo.index(after: colon)...]))
        guard !uuid.isEmpty, !password.isEmpty else { return nil }
        var options: [String: String] = ["uuid": uuid]
        for (key, value) in query {
            let normalized = key.replacingOccurrences(of: "_", with: "-")
            switch normalized {
            case "allow-insecure", "insecure":
                if isTruthy(value) { options["skip-cert-verify"] = "true" }
            case "peer", "servername":
                if options["sni"] == nil, !value.isEmpty {
                    options["sni"] = value
                }
            case "congestion-control", "congestion-controller":
                // URI 规范参数名 congestion_control 归一后为
                // congestion-control；congestion-controller 为
                // 配置行写法别名，两者都映射到 cc。
                if !value.isEmpty { options["cc"] = value.lowercased() }
            case "disable-sni", "reduce-rtt":
                if isTruthy(value) { options[normalized] = "true" }
            default:
                if !value.isEmpty { options[normalized] = value }
            }
        }
        return ProxyNode(
            name: nodeName(fragmentName, host: auth.host, port: auth.port),
            kind: .tuic, host: auth.host, port: auth.port,
            username: uuid, password: password, options: options)
    }


    // MARK: - snell

    /// snell://psk@host:port?version=5&obfs=http&obfs-host=&reuse=1#name
    /// （社区 URI 形态；psk 也可放 query psk=，userinfo 可空缺省
    /// 需 psk query。未知参数保留待连接时明确报错。）
    private static func parseSnell(authority: String,
                                   query: [String: String],
                                   fragmentName: String?) -> ProxyNode? {
        let auth = parseAuthority(authority)
        let host: String
        let port: Int
        var psk = ""
        if let auth {
            host = auth.host
            port = auth.port
            psk = percentDecode(auth.userinfo)
        } else {
            // 无 userinfo 形态 host:port（psk 在 query）。
            let hostPort = authority.split(separator: "/").first
                .map(String.init) ?? authority
            guard let colon = hostPort.lastIndex(of: ":"),
                  let p = Int(hostPort[hostPort.index(after: colon)...]),
                  (1...65535).contains(p) else { return nil }
            host = percentDecode(String(hostPort[..<colon])).lowercased()
            port = p
        }
        var options: [String: String] = [:]
        for (key, value) in query {
            let normalized = key.replacingOccurrences(of: "_", with: "-")
            if !value.isEmpty { options[normalized] = value }
        }
        if psk.isEmpty { psk = options["psk"] ?? "" }
        guard !psk.isEmpty, !host.isEmpty else { return nil }
        options["psk"] = psk
        if options["version"] == nil { options["version"] = "5" }
        return ProxyNode(
            name: nodeName(fragmentName, host: host, port: port),
            kind: .snell, host: host, port: port, options: options)
    }

    // MARK: - wireguard

    /// wireguard://<private-key>@host:port?publickey=&presharedkey=
    /// &address=10.0.0.2&allowedips=0.0.0.0/0&mtu=1280&keepalive=25
    /// &dns=10.0.0.1#name（社区 URI 形态，无统一标准；同时接受
    /// 连字符参数名 private-key/public-key/allowed-ips/self-ip 等。
    /// private-key 含 base64 的 +/= 须百分号编码或放 query。）
    private static func parseWireGuard(authority: String,
                                       query: [String: String],
                                       fragmentName: String?) -> ProxyNode? {
        guard let auth = parseAuthority(authority) else { return nil }
        var q: [String: String] = [:]
        for (key, value) in query {
            q[key.replacingOccurrences(of: "_", with: "-")] = value
        }
        let privateKey = q["private-key"] ?? percentDecode(auth.userinfo)
        guard !privateKey.isEmpty else { return nil }
        guard let publicKey = q["public-key"] ?? q["publickey"],
              !publicKey.isEmpty else { return nil }
        var options: [String: String] = ["wg-private-key": privateKey]
        // address 可为 10.0.0.2/32 或逗号分隔 v4,v6。
        let address = q["address"] ?? q["self-ip"] ?? ""
        for part in address.split(separator: ",") {
            let ip = part.split(separator: "/").first
                .map(String.init) ?? String(part)
            let trimmed = ip.trimmingCharacters(in: .whitespaces)
            if trimmed.contains(":") {
                options["wg-self-ip-v6"] = trimmed
            } else if !trimmed.isEmpty {
                options["wg-self-ip"] = trimmed
            }
        }
        if let v6 = q["self-ip-v6"] { options["wg-self-ip-v6"] = v6 }
        if let dns = q["dns"] ?? q["dns-server"] {
            options["wg-dns-server"] = dns
        }
        if let mtu = q["mtu"] { options["wg-mtu"] = mtu }
        let endpointHost = auth.host.contains(":")
            ? "[\(auth.host)]" : auth.host
        var peer: [String: String] = [
            "public-key": publicKey,
            "allowed-ips": q["allowed-ips"] ?? q["allowedips"]
                ?? "0.0.0.0/0",
            "endpoint": "\(endpointHost):\(auth.port)",
        ]
        if let psk = q["preshared-key"] ?? q["presharedkey"] {
            peer["preshared-key"] = psk
        }
        if let keepalive = q["keepalive"]
            ?? q["persistent-keepalive"] ?? q["persistentkeepalive"] {
            peer["keepalive"] = keepalive
        }
        if let clientID = q["client-id"] ?? q["clientid"] {
            peer["client-id"] = clientID
        }
        options["wg-peers"] = SurgeParser.encodePeersJSON([peer])
        // 未识别 query 参数保留（连接校验明确报错）。
        let known: Set<String> = [
            "private-key", "public-key", "publickey", "preshared-key",
            "presharedkey", "address", "self-ip", "self-ip-v6", "dns",
            "dns-server", "mtu", "allowed-ips", "allowedips",
            "keepalive", "persistent-keepalive", "persistentkeepalive",
            "client-id", "clientid",
        ]
        for (key, value) in q where !known.contains(key) {
            options[key] = value
        }
        return ProxyNode(
            name: nodeName(fragmentName, host: auth.host, port: auth.port),
            kind: .wireguard, options: options)
    }

// MARK: - trusttunnel / tt / tailscale

    /// trusttunnel://username:password@host[:port]
    /// ?protocol=http3&sni=&skip-cert-verify=1#name
    /// （本地便利形态；官方形态为 tt:// TLV，见 parseTTLink。
    /// 未知 query 参数保留，连接校验明确报错。）
    private static func parseTrustTunnel(
        authority: String, query: [String: String],
        fragmentName: String?) -> ProxyNode? {
        let auth = parseAuthority(authority)
            ?? parseAuthority(authority + ":443")
        guard let auth,
              let colon = auth.userinfo.firstIndex(of: ":") else {
            return nil
        }
        let username = percentDecode(
            String(auth.userinfo[..<colon]))
        let password = percentDecode(String(
            auth.userinfo[auth.userinfo.index(after: colon)...]))
        guard !username.isEmpty, !password.isEmpty else {
            return nil
        }
        var options: [String: String] = [:]
        for (key, value) in query {
            let normalized = key.replacingOccurrences(
                of: "_", with: "-")
            switch normalized {
            case "allow-insecure", "insecure":
                if isTruthy(value) {
                    options["skip-cert-verify"] = "true"
                }
            case "peer", "servername":
                if options["sni"] == nil, !value.isEmpty {
                    options["sni"] = value
                }
            default:
                if !value.isEmpty { options[normalized] = value }
            }
        }
        return ProxyNode(
            name: nodeName(fragmentName, host: auth.host,
                           port: auth.port),
            kind: .trusttunnel, host: auth.host, port: auth.port,
            username: username, password: password,
            options: options)
    }

    /// tailscale://?auth-key=...&control-url=https%3A%2F%2F...
    /// &hostname=&accept-routes=true&exit-node=auto#name
    /// （本地便利形态，非官方标准；参数名与 [Tailscale] 段一致，
    /// 落 options 时加 ts- 前缀。未知参数保留待校验报错。）
    private static func parseTailscale(
        query: [String: String],
        fragmentName: String?) -> ProxyNode? {
        var options: [String: String] = [:]
        for (key, value) in query {
            let normalized = key.replacingOccurrences(
                of: "_", with: "-")
            // 通用键不加 ts- 前缀（与 SurgeParser 内联/
            // 段合并同一口径，含 block-quic/ip-version）。
            if SurgeParser.tailscaleCommonKeys
                .contains(normalized) {
                options[normalized] = value
            } else if !value.isEmpty {
                options["ts-" + normalized] = value
            }
        }
        let hasAuth = !(options["ts-auth-key"] ?? "").isEmpty
        let hasIdentity = !(options["ts-machine-key"] ?? "").isEmpty
            && !(options["ts-node-key"] ?? "").isEmpty
        guard hasAuth || hasIdentity else { return nil }
        let name = fragmentName.flatMap {
            $0.isEmpty ? nil : $0
        } ?? options["ts-hostname"] ?? "Tailscale"
        return ProxyNode(name: name, kind: .tailscale,
                         options: options)
    }

    /// 官方 tt:// 深链（TrustTunnel DEEP_LINK.md v2）：
    /// tt://?<base64url TLV>，tag/length 为 QUIC varint，
    /// 未知 tag 按规范忽略，重复 tag 后者胜（addresses 累加）。
    /// anti-dpi/client-random/tls-profile/subscription 等
    /// 未实现特性落 options，由 RustProtocols 明确报错。
    private static func parseTTLink(
        payload: String, fragmentName: String?) -> ProxyNode? {
        guard let data = base64URLDecodeData(payload) else {
            return nil
        }
        let bytes = [UInt8](data)
        var offset = 0
        func readVarint() -> UInt64? {
            guard offset < bytes.count else { return nil }
            let prefix = bytes[offset] >> 6
            let length = 1 << Int(prefix)
            guard offset + length <= bytes.count else { return nil }
            var value = UInt64(bytes[offset] & 0x3F)
            for i in 1..<length {
                value = (value << 8) | UInt64(bytes[offset + i])
            }
            offset += length
            return value
        }
        var version: UInt64 = 0
        var hostname = ""
        var addresses: [String] = []
        var customSNI = ""
        var username = ""
        var password = ""
        var name = ""
        var options: [String: String] = [:]
        while offset < bytes.count {
            guard let tag = readVarint(),
                  let length = readVarint(),
                  offset + Int(length) <= bytes.count else {
                return nil
            }
            let value = Array(bytes[offset..<(offset + Int(length))])
            offset += Int(length)
            let text = String(decoding: value, as: UTF8.self)
            switch tag {
            case 0x00:
                // version 值本身是 varint 编码。
                var sub = 0
                guard !value.isEmpty else { return nil }
                let subLength = 1 << Int(value[0] >> 6)
                guard value.count >= subLength else { return nil }
                var v = UInt64(value[0] & 0x3F)
                for i in 1..<subLength {
                    v = (v << 8) | UInt64(value[i])
                }
                sub = Int(v)
                version = UInt64(sub)
            case 0x01: hostname = text
            case 0x02: addresses.append(text)
            case 0x03: customSNI = text
            case 0x04:
                if value.first == 0 {
                    options["has-ipv6"] = "false"
                } else {
                    options.removeValue(forKey: "has-ipv6")
                }
            case 0x05: username = text
            case 0x06: password = text
            case 0x07:
                if value.first != 0 {
                    options["skip-cert-verify"] = "true"
                } else {
                    options.removeValue(forKey: "skip-cert-verify")
                }
            case 0x08:
                options["certificate"] =
                    Data(value).base64EncodedString()
            case 0x09:
                switch value.first {
                case 0x01: options["protocol"] = "http2"
                case 0x02: options["protocol"] = "http3"
                default: return nil
                }
            case 0x0A:
                if value.first != 0 {
                    options["anti-dpi"] = "true"
                } else {
                    options.removeValue(forKey: "anti-dpi")
                }
            case 0x0B: options["client-random-prefix"] = text
            case 0x0C: name = text
            case 0x0D:
                // 字符串列表：varint 长度 + UTF-8 逐个。
                var items: [String] = []
                var pos = 0
                while pos < value.count {
                    let lenPrefix = value[pos] >> 6
                    let lenBytes = 1 << Int(lenPrefix)
                    guard pos + lenBytes <= value.count else {
                        return nil
                    }
                    var itemLength = Int(value[pos] & 0x3F)
                    for i in 1..<lenBytes {
                        itemLength = (itemLength << 8)
                            | Int(value[pos + i])
                    }
                    pos += lenBytes
                    guard pos + itemLength <= value.count else {
                        return nil
                    }
                    items.append(String(
                        decoding: value[pos..<(pos + itemLength)],
                        as: UTF8.self))
                    pos += itemLength
                }
                options["dns-upstreams"] =
                    items.joined(separator: ",")
            case 0x0E:
                guard text.hasPrefix("https://") else { return nil }
                options["subscription-url"] = text
            case 0x0F: options["client-random-auth-key"] = text
            case 0x10:
                let profiles = [
                    "chrome", "chrome-canary", "safari", "firefox",
                    "okhttp", "openssl", "boringssl",
                ]
                guard let raw = value.first,
                      Int(raw) < profiles.count else { return nil }
                options["tls-profile"] = profiles[Int(raw)]
            default:
                // 规范要求忽略未知 tag（前向兼容）。
                continue
            }
        }
        guard version <= 2 else { return nil }
        let displayName = fragmentName.flatMap {
            $0.isEmpty ? nil : $0
        } ?? (name.isEmpty ? nil : name)
        // subscription-only：保留节点，连接/校验时明确报错
        // tt subscription 拉取未实现，不静默丢弃。
        if hostname.isEmpty || addresses.isEmpty
            || username.isEmpty || password.isEmpty {
            guard options["subscription-url"] != nil else {
                return nil
            }
            return ProxyNode(
                name: displayName ?? "TrustTunnel",
                kind: .trusttunnel, options: options)
        }
        // addresses 首个作 endpoint；多个时保留全表，
        // 故障转移未实现由校验明确报错。
        if addresses.count > 1 {
            options["addresses"] = addresses.joined(separator: ",")
        }
        guard let endpoint = parseHostPort(addresses[0]) else {
            return nil
        }
        if !customSNI.isEmpty {
            options["sni"] = customSNI
        } else if hostname != endpoint.host {
            options["sni"] = hostname
        }
        return ProxyNode(
            name: displayName ?? hostname,
            kind: .trusttunnel, host: endpoint.host,
            port: endpoint.port, username: username,
            password: password, options: options)
    }

    /// "host:port" / "[v6]:port" -> (host, port)。
    private static func parseHostPort(
        _ raw: String) -> (host: String, port: Int)? {
        let hostRaw: String
        let portRaw: String
        if raw.hasPrefix("[") {
            guard let close = raw.firstIndex(of: "]") else {
                return nil
            }
            hostRaw = String(
                raw[raw.index(after: raw.startIndex)..<close])
            let rest = raw[raw.index(after: close)...]
            guard rest.hasPrefix(":") else { return nil }
            portRaw = String(rest.dropFirst())
        } else {
            guard let colon = raw.lastIndex(of: ":") else {
                return nil
            }
            hostRaw = String(raw[..<colon])
            portRaw = String(raw[raw.index(after: colon)...])
            guard !hostRaw.contains(":") else { return nil }
        }
        guard !hostRaw.isEmpty, let port = Int(portRaw),
              (1...65535).contains(port) else { return nil }
        return (hostRaw.lowercased(), port)
    }

    private static func base64URLDecodeData(
        _ s: String) -> Data? {
        var t = s.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = t.count % 4
        if remainder == 1 { return nil }
        if remainder > 0 {
            t += String(repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: t)
    }

    // MARK: - URI 零件

    private struct Authority {
        let userinfo: String   // 未解码（各协议自行处理百分号/base64）
        let host: String       // 已解码、小写；IPv6 不带方括号
        let port: Int
        /// 端口跳跃范围上界（hysteria2 host:20000-50000），其余协议为 nil。
        var portRangeEnd: Int? = nil
    }

    /// 解析 userinfo@host:port。userinfo 以最后一个 @ 切分，容忍密码里未编码的 @；
    /// host:port 后可能跟 "/" 路径（SIP002 的 /?plugin 形态），一并剥掉。
    private static func parseAuthority(_ s: String,
                                       allowPortRange: Bool = false) -> Authority? {
        guard let at = s.lastIndex(of: "@") else { return nil }
        let userinfo = String(s[..<at])
        var hostPort = String(s[s.index(after: at)...])
        if let slash = hostPort.firstIndex(of: "/") {
            hostPort = String(hostPort[..<slash])
        }
        guard !userinfo.isEmpty, !hostPort.isEmpty else { return nil }

        let hostRaw: String
        let portRaw: String
        if hostPort.hasPrefix("[") {
            // IPv6 字面量 [::1]:443
            guard let close = hostPort.firstIndex(of: "]") else { return nil }
            hostRaw = String(hostPort[hostPort.index(after: hostPort.startIndex)..<close])
            let rest = hostPort[hostPort.index(after: close)...]
            guard rest.hasPrefix(":") else { return nil }
            portRaw = String(rest.dropFirst())
        } else {
            guard let colon = hostPort.lastIndex(of: ":") else { return nil }
            hostRaw = String(hostPort[..<colon])
            portRaw = String(hostPort[hostPort.index(after: colon)...])
            // 未加方括号的 IPv6（含多个冒号）不接受，避免切分歧义。
            guard !hostRaw.contains(":") else { return nil }
        }
        let host = percentDecode(hostRaw).lowercased()
        guard !host.isEmpty, !host.contains(" ") else { return nil }
        // 端口跳跃范围 host:20000-50000（仅 hysteria2）。
        if allowPortRange, portRaw.contains("-") {
            let bounds = portRaw.split(separator: "-")
            guard bounds.count == 2,
                  let start = Int(bounds[0]), let end = Int(bounds[1]),
                  (1...65535).contains(start), (1...65535).contains(end),
                  end >= start else { return nil }
            return Authority(userinfo: userinfo, host: host, port: start,
                             portRangeEnd: end)
        }
        guard !portRaw.isEmpty, portRaw.allSatisfy({ $0.isNumber }),
              let port = Int(portRaw), (1...65535).contains(port) else { return nil }
        return Authority(userinfo: userinfo, host: host, port: port)
    }

    /// query 串 -> 字典：键小写，键值百分号解码；无 = 的键值记 "true"。
    /// 值中可含 =（如 plugin-opts），只切第一个 =。
    private static func parseQuery(_ s: String) -> [String: String] {
        var out: [String: String] = [:]
        for pair in s.split(separator: "&") {
            if let eq = pair.firstIndex(of: "=") {
                let key = percentDecode(String(pair[..<eq])).lowercased()
                let value = percentDecode(String(pair[pair.index(after: eq)...]))
                if !key.isEmpty { out[key] = value }
            } else {
                let key = percentDecode(String(pair)).lowercased()
                if !key.isEmpty { out[key] = "true" }
            }
        }
        return out
    }

    private static func nodeName(_ fragmentName: String?, host: String, port: Int) -> String {
        if let name = fragmentName, !name.isEmpty { return name }
        // IPv6 主机在名字里加方括号，避免与端口混淆。
        return host.contains(":") ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    private static func percentDecode(_ s: String) -> String {
        s.removingPercentEncoding ?? s
    }

    private static func isTruthy(_ s: String) -> Bool {
        ["1", "true", "yes"].contains(s.lowercased())
    }

    // MARK: - base64

    /// 整段订阅 base64 解码：先剥空白并校验字符集，解不出 UTF-8 文本返回 nil。
    private static func decodeWholeBase64(_ text: String) -> String? {
        let compact = text.filter { !$0.isWhitespace }
        guard compact.count >= 16 else { return nil }
        let allowed = CharacterSet(charactersIn:
            "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/=_-")
        guard compact.unicodeScalars.allSatisfy({ allowed.contains($0) }) else { return nil }
        return base64DecodeString(compact)
    }

    /// 宽容 base64 解码：兼容 URL-safe 字母表（-/_）与缺失的 = 填充。
    private static func base64DecodeString(_ s: String) -> String? {
        var t = s.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        let remainder = t.count % 4
        if remainder == 1 { return nil }          // 不可能是合法 base64
        if remainder > 0 { t += String(repeating: "=", count: 4 - remainder) }
        guard let data = Data(base64Encoded: t) else { return nil }
        return String(data: data, encoding: .utf8)
    }
}

// MARK: - 订阅一键导入（节点序列化与配置生成/合并，纯逻辑）

/// 把订阅节点生成新配置、或合并进现有配置文本。
/// 生成的策略组带 policy-path=<订阅链接>，后续远程资源刷新可
/// 更新节点（同名同内容复用，见 RemoteResources.merge）；
/// 节点同时内嵌写入 [Proxy]，导入后立即可用、不依赖刷新。
/// 链接只写入用户自己的配置文本，不进日志/错误信息。
public enum SubscriptionImport {

    /// 节点 -> Surge [Proxy] 行。direct/reject 无 host 时只写类型。
    /// 值含逗号时原样写出（Surge 格式无转义，极少数密码含逗号的
    /// 节点解析回读可能错位，属格式本身限制）。
    public static func surgeLine(for node: ProxyNode) -> String {
        if node.kind == .wireguard || node.kind == .tailscale {
            // 段内容由 *SectionText 另行输出；行内只引用。
            let isTailscale = node.kind == .tailscale
            var line = "\(node.name) = "
                + (isTailscale ? "tailscale" : "wireguard")
                + ", section-name="
                + (isTailscale ? tailscaleSectionName(for: node)
                               : wireguardSectionName(for: node))
            if let testURL = node.option("test-url") {
                line += ", test-url=\(testURL)"
            }
            return line
        }
        // REJECT 变体写成类型本身（reject-tinygif 等）：
        // 只写 reject 会在回读时丢变体、TINYGIF/DROP
        // 静默变普通 REJECT。
        var parts = [node.kind == .reject
            ? node.rejectVariant.policyName.lowercased()
            : node.kind.rawValue]
        if let host = node.host, let port = node.port {
            parts.append(host)
            parts.append(String(port))
        }
        if node.kind != .direct, node.kind != .reject {
            if let username = node.username, !username.isEmpty {
                parts.append("username=\(username)")
            }
            if let password = node.password, !password.isEmpty {
                parts.append("password=\(password)")
            }
        }
        for key in node.options.keys.sorted() {
            // uuid 已可能同时在 username 里，避免重复写；
            // reject-variant 已编码进类型；wg-*/ts-* 是段
            // 内容合并键，不属于 [Proxy] 行。
            if key == "uuid", node.username == node.options[key] { continue }
            if key == "reject-variant" { continue }
            if key.hasPrefix("wg-") || key.hasPrefix("ts-") { continue }
            let value = node.options[key] ?? ""
            // 含逗号值加引号（trusttunnel addresses 等；
            // 解析侧对 trusttunnel 行引号感知切分）。
            parts.append(value.contains(",")
                ? "\(key)=\"\(value)\"" : "\(key)=\(value)")
        }
        return "\(node.name) = " + parts.joined(separator: ", ")
    }

    static func wireguardSectionName(for node: ProxyNode) -> String {
        if let existing = node.option("section-name"), !existing.isEmpty {
            return existing
        }
        let sanitized = node.name.map {
            $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_"
                ? $0 : "-"
        }
        return String(sanitized) + "-wg"
    }

    /// WireGuard 节点 -> [WireGuard <name>] 段文本（无 wg 内容
    /// 时返回 nil）。makeProfileText/merge 负责附带输出，
    /// 保证 surgeLine 的 section-name 引用可回读。
    public static func wireguardSectionText(for node: ProxyNode) -> String? {
        guard node.kind == .wireguard,
              node.option("wg-private-key") != nil else { return nil }
        var lines = ["[WireGuard \(wireguardSectionName(for: node))]"]
        let fields: [(String, String)] = [
            ("private-key", "wg-private-key"),
            ("self-ip", "wg-self-ip"),
            ("self-ip-v6", "wg-self-ip-v6"),
            ("dns-server", "wg-dns-server"),
            ("mtu", "wg-mtu"),
        ]
        for (label, key) in fields {
            if let value = node.option(key), !value.isEmpty {
                lines.append("\(label) = \(value)")
            }
        }
        if let peersJSON = node.option("wg-peers"),
           let data = peersJSON.data(using: .utf8),
           let peers = try? JSONSerialization.jsonObject(with: data)
               as? [[String: String]] {
            for peer in peers {
                var fields: [String] = []
                for key in ["public-key", "preshared-key", "allowed-ips",
                            "endpoint", "keepalive", "client-id"] {
                    if let value = peer[key], !value.isEmpty {
                        let rendered = value.contains(",")
                            ? "\"\(value)\"" : value
                        fields.append("\(key) = \(rendered)")
                    }
                }
                lines.append("peer = (\(fields.joined(separator: ", ")))")
            }
        }
        return lines.joined(separator: "\n")
    }

static func tailscaleSectionName(for node: ProxyNode) -> String {
        if let existing = node.option("section-name"),
           !existing.isEmpty {
            return existing
        }
        let sanitized = node.name.map {
            $0.isLetter || $0.isNumber || $0 == "-" || $0 == "_"
                ? $0 : "-"
        }
        return String(sanitized) + "-ts"
    }

    /// Tailscale 节点 -> [Tailscale <name>] 段文本（无 ts-*
    /// 内容时返回 nil）。makeProfileText/merge 负责附带输出，
    /// 保证 surgeLine 的 section-name 引用可回读。
    public static func tailscaleSectionText(
        for node: ProxyNode) -> String? {
        guard node.kind == .tailscale,
              node.options.keys.contains(
                where: { $0.hasPrefix("ts-") }) else { return nil }
        var lines = ["[Tailscale \(tailscaleSectionName(for: node))]"]
        for key in node.options.keys.sorted()
        where key.hasPrefix("ts-") {
            let value = node.options[key] ?? ""
            if !value.isEmpty {
                lines.append("\(key.dropFirst(3)) = \(value)")
            }
        }
        return lines.joined(separator: "\n")
    }

    /// 生成一份完整新配置（占位规则：局域网直连、其余走订阅组）。
    public static func makeProfileText(nodes: [ProxyNode],
                                       subscriptionURL: String,
                                       groupName: String = "Subscription")
        -> String {
        let names = nodes.map(\.name)
        var lines: [String] = [
            "[General]",
            "loglevel = notify",
            "dns-server = 223.5.5.5, 8.8.8.8",
            "",
            "[Proxy]",
        ]
        lines += nodes.map { surgeLine(for: $0) }
        for node in nodes {
            if let section = wireguardSectionText(for: node)
                ?? tailscaleSectionText(for: node) {
                lines += ["", section]
            }
        }
        lines += [
            "",
            "[Proxy Group]",
            "\(groupName) = select, \(names.joined(separator: ", ")), DIRECT, "
                + "policy-path=\(subscriptionURL)",
            "Auto = url-test, \(names.joined(separator: ", ")), "
                + "url=\(LatencyTester.defaultTestURL), interval=600, "
                + "policy-path=\(subscriptionURL)",
            "",
            "[Rule]",
            "DOMAIN-SUFFIX,local,DIRECT",
            "IP-CIDR,192.168.0.0/16,DIRECT,no-resolve",
            "IP-CIDR,10.0.0.0/8,DIRECT,no-resolve",
            "FINAL,\(groupName)",
            "",
        ]
        return lines.joined(separator: "\n")
    }

    /// 合并进现有配置文本：节点行插入 [Proxy] 段（无段则新建），
    /// 策略组插入 [Proxy Group] 段；与现有节点/组重名时自动改名
    /// 加后缀。规则不改动——用户自行把 FINAL/规则指向新组，
    /// 避免导入悄悄改掉现有分流。
    /// 返回新文本与实际组名。
    public static func mergeProfileText(existing: String,
                                        nodes: [ProxyNode],
                                        subscriptionURL: String,
                                        groupName: String = "Subscription")
        -> (text: String, groupName: String) {
        let profile = SurgeParser.parse(existing).profile
        var used = Set(profile.proxies.map(\.name)
                       + profile.groups.map(\.name) + ["DIRECT", "REJECT"])
        var renamed: [ProxyNode] = []
        for node in nodes {
            var name = node.name
            if used.contains(name) {
                var n = 2
                while used.contains("\(node.name) \(n)") { n += 1 }
                name = "\(node.name) \(n)"
            }
            used.insert(name)
            renamed.append(name == node.name ? node : ProxyNode(
                name: name, kind: node.kind, host: node.host,
                port: node.port, username: node.username,
                password: node.password, options: node.options))
        }
        var finalGroup = groupName
        if used.contains(finalGroup) {
            var n = 2
            while used.contains("\(groupName) \(n)") { n += 1 }
            finalGroup = "\(groupName) \(n)"
        }
        let nodeLines = renamed.map { surgeLine(for: $0) }
        let groupLine = "\(finalGroup) = select, "
            + renamed.map(\.name).joined(separator: ", ")
            + ", DIRECT, policy-path=\(subscriptionURL)"
        var text = insert(lines: nodeLines, intoSection: "Proxy",
                          of: existing)
        text = insert(lines: [groupLine], intoSection: "Proxy Group",
                      of: text)
        for node in renamed {
            let section = wireguardSectionText(for: node)
                ?? tailscaleSectionText(for: node)
            let header = node.kind == .tailscale
                ? "[Tailscale \(tailscaleSectionName(for: node))]"
                : "[WireGuard \(wireguardSectionName(for: node))]"
            if let section, !text.contains(header) {
                if !text.hasSuffix("\n") { text += "\n" }
                text += "\n" + section + "\n"
            }
        }
        return (text, finalGroup)
    }

    /// 把行插入指定段落末尾（下一个段头之前）；段不存在则在文末新建。
    static func insert(lines: [String], intoSection section: String,
                       of text: String) -> String {
        var all = text.components(separatedBy: .newlines)
        let header = "[\(section)]"
        guard let start = all.firstIndex(where: {
            $0.trimmingCharacters(in: .whitespaces).lowercased()
                == header.lowercased()
        }) else {
            if let last = all.last, !last.isEmpty { all.append("") }
            all.append(header)
            all += lines
            all.append("")
            return all.joined(separator: "\n")
        }
        var insertAt = all.count
        for i in (start + 1)..<all.count {
            let t = all[i].trimmingCharacters(in: .whitespaces)
            if t.hasPrefix("[") && t.hasSuffix("]") {
                insertAt = i
                break
            }
        }
        // 段尾空行之前插入，保持段落分隔。
        while insertAt > start + 1,
              all[insertAt - 1].trimmingCharacters(in: .whitespaces).isEmpty {
            insertAt -= 1
        }
        all.insert(contentsOf: lines, at: insertAt)
        return all.joined(separator: "\n")
    }
}
