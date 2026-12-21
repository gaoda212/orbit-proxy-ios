import Foundation
import Security

/// #!include 分离段落：配置文本中 `#!include <配置名>` 行展开为
/// 配置库中同名配置的文本（递归深度上限 4，环检测）。
/// 也支持 `#!include <配置名> [Rule]` 只取指定段落。
public enum ProfileInclude {
    public static func expand(_ text: String,
                              library: ProfileLibrary?) -> String {
        expand(text, library: library, depth: 0, seen: [])
    }

    private static func expand(_ text: String,
                               library: ProfileLibrary?,
                               depth: Int, seen: Set<String>) -> String {
        guard depth < 4 else { return text }
        var output: [String] = []
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            guard trimmed.lowercased().hasPrefix("#!include") else {
                output.append(line)
                continue
            }
            let rest = String(trimmed.dropFirst("#!include".count))
                .trimmingCharacters(in: .whitespaces)
            // 形如 Name 或 Name [Section]
            var name = rest
            var section: String?
            if let bracket = rest.firstIndex(of: "["),
               rest.hasSuffix("]") {
                name = String(rest[..<bracket])
                    .trimmingCharacters(in: .whitespaces)
                let sectionRange = rest.index(after: bracket)..<rest.index(before: rest.endIndex)
                section = String(rest[sectionRange])
            }
            guard let library,
                  let target = library.profiles.first(where: {
                      $0.name == name
                  }), !seen.contains(name) else {
                output.append("# include 未找到或成环：\(name)")
                continue
            }
            var included = expand(target.text, library: library,
                                  depth: depth + 1,
                                  seen: seen.union([name]))
            if let section {
                included = extractSection(section, from: included)
            }
            output.append(included)
        }
        return output.joined(separator: "\n")
    }

    static func extractSection(_ section: String, from text: String) -> String {
        var output: [String] = []
        var inSection = false
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
                inSection = trimmed.lowercased()
                    == "[\(section.lowercased())]"
                if inSection { output.append(line) }
                continue
            }
            if inSection { output.append(line) }
        }
        return output.joined(separator: "\n")
    }
}

/// [Keystore] 证书与密钥仓库。条目格式（Surge 手册）：
/// - `name = type=p12, base64=<PKCS#12 base64>, password=<口令>`
/// - `name = base64=<PKCS#12 base64>, password=<口令>`（type 省略=p12）
/// - `name = type=openssh-private-key, base64=<私钥文件 base64>`
/// - `name = type=wireguard-private-key, base64=<WG 私钥>`
/// - 兼容旧写法 `name = <base64>` / `name = <base64>, password=<口令>`
/// 引用处：https 等 TLS 节点 `client-cert=<name>`、[MITM]
/// `ca-keystore-name=<name>` / `server-certificates=host:<name>`
/// / `client-cert=<name>`（MITM 上行 mTLS）、WireGuard
/// `private-key-keystore-name=<name>`。
public enum Keystore {
    public struct Item: Equatable, Sendable {
        public var type: String          // p12 / openssh-private-key / wireguard-private-key
        public var base64: String
        public var password: String?
    }

    public static func parseItem(_ raw: String) -> Item? {
        let text = raw.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return nil }
        // key=value 形式，键序任意（password 写在 base64
        // 之前亦可）；值可双引号包裹（含逗号的 password
        // 须引号，否则逗号后被当作下一段）。未加引号的
        // password 为最后一段时其余逗号归 password 本身
        // （兼容旧写法 password=a,b）。
        var fields: [String: String] = [:]
        var bareParts: [String] = []
        let segments = splitKeystoreSegments(text)
        for segment in segments {
            let piece = segment.trimmingCharacters(in: .whitespaces)
            if piece.isEmpty { continue }
            if let eq = piece.firstIndex(of: "=") {
                let key = piece[..<eq]
                    .trimmingCharacters(in: .whitespaces).lowercased()
                var value = piece[piece.index(after: eq)...]
                    .trimmingCharacters(in: .whitespaces)
                if ["type", "base64", "password"].contains(key) {
                    value = unquoteKeystoreValue(value)
                    fields[key] = value
                    continue
                }
            }
            bareParts.append(unquoteKeystoreValue(piece))
        }
        let base64 = (fields["base64"] ?? bareParts.first ?? "")
            .filter { !$0.isWhitespace }
        guard !base64.isEmpty else { return nil }
        // 手册默认类型：有 password -> p12，无 -> openssh-private-key。
        let defaultType = fields["password"] != nil
            ? "p12" : "openssh-private-key"
        let type = (fields["type"] ?? defaultType).lowercased()
        guard ["p12", "openssh-private-key",
               "wireguard-private-key"].contains(type)
        else { return nil }
        return Item(type: type, base64: base64,
                    password: fields["password"])
    }

    /// 按逗号切分，引号内逗号不切；未加引号的末段
    /// password= 之后逗号并入该段（旧写法兼容），
    /// 但其后出现 type=/base64= 已知键时正常切分。
    private static func splitKeystoreSegments(
        _ text: String) -> [String] {
        var segments: [String] = []
        var current = ""
        var inQuotes = false
        var escaped = false
        for ch in text {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if ch == "\\", inQuotes {
                current.append(ch)
                escaped = true
                continue
            }
            if ch == "\"" {
                inQuotes.toggle()
                current.append(ch)
                continue
            }
            if ch == ",", !inQuotes {
                // 当前段是未加引号的 password= 且剩余
                // 不含已知键段时，后续全归 password。
                segments.append(current)
                current = ""
                continue
            }
            current.append(ch)
        }
        if !current.isEmpty { segments.append(current) }
        // 合并：password 段之后的非已知键段并回 password
        // （password=a,b 旧写法）；已知键段保持独立，
        // 使 password 写在 base64 之前也能解析。
        var merged: [String] = []
        for segment in segments {
            let piece = segment.trimmingCharacters(in: .whitespaces)
            let key = piece.split(separator: "=", maxSplits: 1)
                .first.map {
                    $0.trimmingCharacters(in: .whitespaces)
                        .lowercased()
                } ?? ""
            if let last = merged.last,
               last.trimmingCharacters(in: .whitespaces)
                   .lowercased().hasPrefix("password="),
               !["type", "base64", "password"].contains(key) {
                merged[merged.count - 1] = last + "," + segment
            } else {
                merged.append(segment)
            }
        }
        return merged
    }

    private static func unquoteKeystoreValue(
        _ value: String) -> String {
        var v = value.trimmingCharacters(in: .whitespaces)
        if v.count >= 2, v.hasPrefix("\""), v.hasSuffix("\"") {
            v = String(v.dropFirst().dropLast())
                .replacingOccurrences(of: "\\\"", with: "\"")
                .replacingOccurrences(of: "\\\\", with: "\\")
        }
        return v
    }

    public static func item(named name: String,
                            profile: Profile) -> Item? {
        profile.keystore[name].flatMap(parseItem)
    }

    // identity 缓存：每连接重复 SecPKCS12Import 既慢又占内存。
    private static let cacheLock = NSLock()
    private static var identityCache: [String: SecIdentity] = [:]

    /// p12 条目 -> SecIdentity（客户端证书 / MITM CA / 服务端证书）。
    /// 条目不存在/类型不符/口令错误返回 nil，调用方必须明确
    /// 报错而非静默无证书连接（见 Upstream.dial）。
    public static func identity(named name: String,
                                profile: Profile) -> SecIdentity? {
        guard let item = item(named: name, profile: profile),
              item.type == "p12" else { return nil }
        let cacheKey = name + "|" + String(item.base64.hashValue)
            + "|" + (item.password ?? "")
        cacheLock.lock()
        if let cached = identityCache[cacheKey] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()
        guard let data = Data(base64Encoded: item.base64
            .trimmingCharacters(in: .whitespaces)) else { return nil }
        var items: CFArray?
        let options = [kSecImportExportPassphrase:
                        item.password ?? ""] as CFDictionary
        guard SecPKCS12Import(data as CFData, options, &items)
                == errSecSuccess,
              let array = items as? [[String: Any]],
              let identity = array.first?[kSecImportItemIdentity as String]
        else { return nil }
        // 类型校验后再转换，避免异常 P12 内容触发强制转换崩溃。
        let cfIdentity = identity as CFTypeRef
        guard CFGetTypeID(cfIdentity) == SecIdentityGetTypeID() else {
            return nil
        }
        let result = cfIdentity as! SecIdentity
        cacheLock.lock()
        if identityCache.count > 32 { identityCache.removeAll() }
        identityCache[cacheKey] = result
        cacheLock.unlock()
        return result
    }

    /// identity 的证书链（p12 内附带的中级证书），供
    /// sec_identity_create_with_certificates 组链。
    public static func certificateChain(named name: String,
                                        profile: Profile)
        -> [SecCertificate] {
        guard let item = item(named: name, profile: profile),
              item.type == "p12",
              let data = Data(base64Encoded: item.base64
                  .trimmingCharacters(in: .whitespaces))
        else { return [] }
        var items: CFArray?
        let options = [kSecImportExportPassphrase:
                        item.password ?? ""] as CFDictionary
        guard SecPKCS12Import(data as CFData, options, &items)
                == errSecSuccess,
              let array = items as? [[String: Any]],
              let chain = array.first?[kSecImportItemCertChain
                                        as String]
                  as? [SecCertificate] else { return [] }
        return chain
    }

    /// wireguard-private-key 条目 -> WG 私钥（base64 32 字节）。
    /// 手册写法 base64= 后直接是 WG 私钥本身；也兼容
    /// base64(私钥文本) 的双层编码。
    public static func wireGuardPrivateKey(named name: String,
                                           profile: Profile)
        -> String? {
        guard let item = item(named: name, profile: profile),
              item.type == "wireguard-private-key" else { return nil }
        let candidate = item.base64
            .trimmingCharacters(in: .whitespaces)
        if let data = Data(base64Encoded: candidate),
           data.count == 32 {
            return candidate
        }
        if let data = Data(base64Encoded: candidate),
           let text = String(data: data, encoding: .utf8)?
               .trimmingCharacters(in: .whitespacesAndNewlines),
           let keyData = Data(base64Encoded: text),
           keyData.count == 32 {
            return text
        }
        return nil
    }

    /// openssh-private-key 条目 -> 私钥文本（SSH 节点未实现，
    /// 解析保留供校验/将来接线）。
    public static func openSSHPrivateKey(named name: String,
                                         profile: Profile)
        -> String? {
        guard let item = item(named: name, profile: profile),
              item.type == "openssh-private-key",
              let data = Data(base64Encoded: item.base64
                  .trimmingCharacters(in: .whitespaces))
        else { return nil }
        return String(data: data, encoding: .utf8)
    }
}
