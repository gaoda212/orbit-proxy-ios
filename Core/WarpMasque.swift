import Foundation
#if canImport(Darwin)
import Darwin
#endif

// MARK: - Cloudflare WARP MASQUE（cf-connect-ip）
//
// MASQUE 节点的 WARP 模式：配置文本写 mode=warp，并带
// private-key / endpoint-public-key / self-ip / self-ip-v6
// （host 为 endpoint，默认 162.159.198.2:443，sni 默认
// consumer-masque.cloudflareclient.com）。Rust NodeConfig
// 映射见 RustProtocols 的 masque 分支（masque_mode /
// endpoint_pub_key / private_key / self_ip / self_ip_v6）。
//
// 凭据来源是 usque 注册生成的 config.json，本文件只按
// 其结构解析导入：private_key / endpoint_v4 /
// endpoint_pub_key / ipv4 / ipv6 被填充到节点字段，
// id / access_token 不读取、不保存。私钥只进配置文本与
// Rust NodeConfig，绝不进日志与错误信息（错误只报
// 字段名，不回显值）。
enum WarpMasque {
    static let defaultEndpointHost = "162.159.198.2"
    static let defaultPort = 443
    static let defaultSNI = "consumer-masque.cloudflareclient.com"
    static let defaultSelfIPv4 = "172.16.0.2"

    /// 配置文本参数名（编辑表单 / 校验 / 白名单共用，
    /// 避免各处手写字符串漂移）。
    static let optionKeys: Set<String> = [
        "mode", "private-key", "endpoint-public-key",
        "self-ip", "self-ip-v6",
    ]

    /// 节点是否为 WARP 模式（mode=warp，大小写不敏感）。
    /// mode 写了未知值时此处为 false，由 RustProtocols
    /// 映射时明确报错，不静默按通用模式连。
    static func isWarp(node: ProxyNode) -> Bool {
        node.kind == .masque
            && (node.option("mode") ?? "")
                .trimmingCharacters(in: .whitespaces)
                .lowercased() == "warp"
    }

    // MARK: - usque config.json 导入

    /// 导入解析结果：只含要填充到节点的字段，
    /// 不含 id / access_token。
    struct ImportedConfig: Equatable {
        var host: String
        var port: Int
        var privateKey: String
        var endpointPublicKey: String
        var selfIPv4: String
        var selfIPv6: String
        var sni: String

        /// 写回节点 options 的参数（host/port/sni 之外
        /// 的部分与 sni 一并给出，表单逐项填充）。
        var options: [String: String] {
            var result: [String: String] = [
                "mode": "warp",
                "private-key": privateKey,
                "endpoint-public-key": endpointPublicKey,
                "self-ip": selfIPv4,
                "sni": sni,
            ]
            if !selfIPv6.isEmpty {
                result["self-ip-v6"] = selfIPv6
            }
            return result
        }
    }

    struct ImportError: LocalizedError, Equatable {
        var message: String
        var errorDescription: String? { message }
    }

    /// 解析 usque config.json 文本。必填字段
    /// private_key / endpoint_v4 / endpoint_pub_key /
    /// ipv4 缺失或格式不对时报错并指出字段名；
    /// ipv6 可选。endpoint_v6 / endpoint_h2_* /
    /// id / access_token 一律忽略、不保存。
    static func parseUsqueConfig(
        jsonText: String) throws -> ImportedConfig {
        let trimmed = jsonText.trimmingCharacters(
            in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else {
            throw ImportError(
                message: "还没有粘贴或选择 usque 的 config.json 内容。")
        }
        // config.json 只有几百字节；超大文本多半贴错了
        // 文件，先拦下免得把整份配置当 JSON 硬解析。
        guard trimmed.utf8.count <= 1_000_000 else {
            throw ImportError(
                message: "内容太大了，不像 usque 的 config.json"
                    + "（应为几百字节的 JSON），请检查贴的是不是注册生成的那份。")
        }
        guard let data = trimmed.data(using: .utf8),
              let object = try? JSONSerialization.jsonObject(
                  with: data),
              let dict = object as? [String: Any] else {
            throw ImportError(
                message: "不是有效的 JSON：请粘贴 usque 注册生成的"
                    + " config.json 全文（以 { 开头、以 } 结尾）。")
        }
        func requiredString(_ key: String) throws -> String {
            guard let raw = dict[key] as? String else {
                throw ImportError(
                    message: "config.json 里缺少 \(key) 字段"
                        + "（或它不是字符串），请确认是 usque 注册生成的完整文件。")
            }
            let value = raw.trimmingCharacters(
                in: .whitespacesAndNewlines)
            guard !value.isEmpty else {
                throw ImportError(
                    message: "config.json 里的 \(key) 是空的，"
                        + "请重新注册生成一份再导入。")
            }
            return value
        }
        let privateKey = try requiredString("private_key")
        let endpoint = try requiredString("endpoint_v4")
        let endpointPublicKey = try requiredString(
            "endpoint_pub_key")
        let selfIPv4 = stripCIDRSuffix(
            try requiredString("ipv4"))
        var selfIPv6 = ""
        if let raw = dict["ipv6"] as? String {
            selfIPv6 = stripCIDRSuffix(raw.trimmingCharacters(
                in: .whitespacesAndNewlines))
        }
        // endpoint_v4 一般是纯 IP；容忍 ip:port 写法，
        // 端口拆出来填表单端口，其余情况默认 443。
        var host = endpoint
        var port = defaultPort
        if let colon = endpoint.lastIndex(of: ":"),
           isValidIPv4(String(endpoint[..<colon])),
           let parsed = Int(endpoint[
               endpoint.index(after: colon)...]),
           (1...65535).contains(parsed) {
            host = String(endpoint[..<colon])
            port = parsed
        }
        guard isValidIPv4(host) || isValidIPv6(host) else {
            throw ImportError(
                message: "config.json 里的 endpoint_v4 不是有效的 IP 地址，"
                    + "请确认文件没有被改动过。")
        }
        if let error = validationError(
            privateKey: privateKey,
            endpointPublicKey: endpointPublicKey,
            selfIPv4: selfIPv4, selfIPv6: selfIPv6,
            labels: [
                "private-key": "private_key",
                "endpoint-public-key": "endpoint_pub_key",
                "self-ip": "ipv4",
                "self-ip-v6": "ipv6",
            ]) {
            throw ImportError(message: "config.json " + error)
        }
        return ImportedConfig(
            host: host, port: port,
            privateKey: normalizedBase64(privateKey)
                ?? privateKey,
            endpointPublicKey: normalizedBase64(
                endpointPublicKey) ?? endpointPublicKey,
            selfIPv4: selfIPv4, selfIPv6: selfIPv6,
            sni: defaultSNI)
    }

    /// 分配地址容忍 CIDR 后缀（172.16.0.2/32 只取地址）。
    private static func stripCIDRSuffix(
        _ value: String) -> String {
        guard let slash = value.firstIndex(of: "/") else {
            return value
        }
        return String(value[..<slash])
    }

    // MARK: - 字段校验（表单 / 导入 / Rust 映射共用）

    /// WARP 必填与格式校验。返回大白话错误（只报
    /// 字段名，不回显私钥等值），nil 表示通过。
    /// labels 把配置参数名换成导入 JSON 的字段名。
    static func validationError(
        privateKey: String, endpointPublicKey: String,
        selfIPv4: String, selfIPv6: String,
        labels: [String: String] = [:]
    ) -> String? {
        func label(_ key: String) -> String {
            labels[key] ?? key
        }
        let privateKey = privateKey.trimmingCharacters(
            in: .whitespaces)
        if privateKey.isEmpty {
            return "还缺 \(label("private-key"))"
                + "（设备私钥，usque config.json 的 private_key）。"
        }
        guard let decoded = decodeBase64(privateKey),
              decoded.count >= 32 else {
            return "\(label("private-key")) 不是有效的 base64 私钥"
                + "，请照抄 usque config.json 里的 private_key，不要改动或截断。"
        }
        let endpointPublicKey = endpointPublicKey
            .trimmingCharacters(in: .whitespaces)
        if endpointPublicKey.isEmpty {
            return "还缺 \(label("endpoint-public-key"))"
                + "（endpoint 公钥，usque config.json 的 endpoint_pub_key）。"
        }
        guard let decoded = decodeBase64(endpointPublicKey),
              decoded.count >= 65 else {
            return "\(label("endpoint-public-key")) 不是有效的 base64 公钥"
                + "（SPKI 格式），请照抄 usque config.json 里的"
                + " endpoint_pub_key，不要改动或截断。"
        }
        let selfIPv4 = selfIPv4.trimmingCharacters(
            in: .whitespaces)
        if selfIPv4.isEmpty {
            return "还缺 \(label("self-ip"))"
                + "（分配的 IPv4，usque config.json 的 ipv4，如 172.16.0.2）。"
        }
        guard isValidIPv4(selfIPv4) else {
            return "\(label("self-ip")) 不是有效的 IPv4 地址"
                + "（如 172.16.0.2），请照抄 usque config.json 里的 ipv4。"
        }
        let selfIPv6 = selfIPv6.trimmingCharacters(
            in: .whitespaces)
        if !selfIPv6.isEmpty, !isValidIPv6(selfIPv6) {
            return "\(label("self-ip-v6")) 不是有效的 IPv6 地址"
                + "，请照抄 usque config.json 里的 ipv6，或留空只用 IPv4。"
        }
        return nil
    }

    /// 规范化为标准 base64（带填充）：容忍 url-safe
    /// 字母表与缺失填充，写回配置 / 下发 Rust 时
    /// 统一形态。非法输入返回 nil。
    static func normalizedBase64(_ text: String) -> String? {
        decodeBase64(text)?.base64EncodedString()
    }

    /// base64 解码：容忍缺失的尾部 = 填充、换行与
    /// url-safe 字母表（- / _），其余非法字符明确
    /// 判失败（不静默截断）。
    static func decodeBase64(_ text: String) -> Data? {
        let compact = text.filter { !$0.isWhitespace }
            .replacingOccurrences(of: "-", with: "+")
            .replacingOccurrences(of: "_", with: "/")
        guard !compact.isEmpty else { return nil }
        var padded = compact
        let remainder = padded.count % 4
        if remainder == 1 { return nil }
        if remainder != 0 {
            padded += String(
                repeating: "=", count: 4 - remainder)
        }
        return Data(base64Encoded: padded)
    }

    static func isValidIPv4(_ text: String) -> Bool {
        var addr = in_addr()
        return inet_pton(AF_INET, text, &addr) == 1
    }

    static func isValidIPv6(_ text: String) -> Bool {
        var addr = in6_addr()
        return inet_pton(AF_INET6, text, &addr) == 1
    }
}
