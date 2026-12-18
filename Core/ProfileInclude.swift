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
                let sectionRange = rest.index(after: bracket) ..< rest.index(before: rest.endIndex)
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
        // key=value 形式：按逗号拆，但 base64 本身不含逗号，
        // password 可能含逗号——password= 之后全部归 password。
        var fields: [String: String] = [:]
        var rest = text
        if let range = rest.range(of: "password=") {
            fields["password"] = String(rest[range.upperBound...])
                .trimmingCharacters(in: .whitespaces)
            rest = String(rest[..<range.lowerBound])
                .trimmingCharacters(
                    in: CharacterSet(charactersIn: " ,"))
        }
        var bareParts: [String] = []
        for part in rest.split(separator: ",") {
            let piece = part.trimmingCharacters(in: .whitespaces)
            if piece.isEmpty { continue }
            if let eq = piece.firstIndex(of: "=") {
                let key = piece[..<eq]
                    .trimmingCharacters(in: .whitespaces).lowercased()
                let value = piece[piece.index(after: eq)...]
                    .trimmingCharacters(in: .whitespaces)
                if ["type", "base64"].contains(key) {
                    fields[key] = value
                    continue
                }
            }
            bareParts.append(piece)
        }
        let base64 = fields["base64"] ?? bareParts.first ?? ""
        guard !base64.isEmpty else { return nil }
        // 手册默认类型：有 password -> p12，无 -> openssh-private-key。
        let defaultType = fields["password"] != nil
            ? "p12" : "openssh-private-key"
        return Item(type: (fields["type"] ?? defaultType).lowercased(),
                    base64: base64,
                    password: fields["password"])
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
