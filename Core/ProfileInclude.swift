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

/// [Keystore] 客户端证书：name = base64(PKCS#12) 或
/// name = <base64>, password=<口令>。供 https 代理/mTLS 使用。
public enum Keystore {
    public static func identity(named name: String,
                                profile: Profile) -> SecIdentity? {
        guard let raw = profile.keystore[name] else { return nil }
        var base64 = raw
        var password = ""
        if let range = raw.range(of: ", password=") {
            base64 = String(raw[..<range.lowerBound])
            password = String(raw[range.upperBound...])
                .trimmingCharacters(in: .whitespaces)
        }
        guard let data = Data(base64Encoded: base64
            .trimmingCharacters(in: .whitespaces)) else { return nil }
        var items: CFArray?
        let options = [kSecImportExportPassphrase: password] as CFDictionary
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
        return (cfIdentity as! SecIdentity)
    }
}
