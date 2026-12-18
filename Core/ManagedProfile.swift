import Foundation
import CryptoKit

/// Managed Profile（托管配置）头与完整性。
///
/// Surge 公开手册（profile/managed-profile）只定义了
/// `#!MANAGED-CONFIG <url> interval=<秒> strict=<bool>`
/// 头：interval 默认 86400，strict=true 时到期必须强制
/// 更新；远程配置也必须带同一头，否则退化为普通配置。
/// 手册未定义任何签名方案（无签名头、公钥格式或验签
/// 算法），因此不存在可互操作的「Surge 签名校验」——
/// 本实现不冒充验签，替代完整性措施：
/// 1. 解析并校验头 URL 与拉取来源一致（不一致拒绝
///    按托管配置更新，防配置被替换指向他处）；
/// 2. 记录 SHA-256 指纹，更新时报告指纹变化；
/// 3. 可选指纹锁定（pin）：锁定后指纹不符拒绝更新；
/// 4. 非 HTTPS 来源明确警告。
public enum ManagedProfile {
    public struct Header: Equatable, Sendable {
        public var url: String
        public var interval: TimeInterval
        public var strict: Bool
    }

    public static let defaultInterval: TimeInterval = 86_400

    /// 解析配置首行附近的 #!MANAGED-CONFIG 头
    /// （大小写不敏感，允许前导空行/注释）。
    public static func parseHeader(text: String) -> Header? {
        for rawLine in text.components(separatedBy: .newlines)
            .prefix(20) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            guard line.lowercased().hasPrefix("#!managed-config")
            else { continue }
            let rest = String(line.dropFirst(
                "#!MANAGED-CONFIG".count))
                .trimmingCharacters(in: .whitespaces)
            let parts = rest.split(separator: " ")
                .map { $0.trimmingCharacters(in: .whitespaces) }
                .filter { !$0.isEmpty }
            guard let url = parts.first,
                  url.lowercased().hasPrefix("http") else {
                return nil
            }
            var interval = defaultInterval
            var strict = false
            for part in parts.dropFirst() {
                let kv = part.split(separator: "=", maxSplits: 1)
                guard kv.count == 2 else { continue }
                switch kv[0].lowercased() {
                case "interval":
                    if let value = TimeInterval(kv[1]), value > 0 {
                        interval = value
                    }
                case "strict":
                    strict = kv[1].lowercased() == "true"
                default:
                    continue
                }
            }
            return Header(url: url, interval: interval,
                          strict: strict)
        }
        return nil
    }

    /// 配置文本 SHA-256 指纹（小写 hex）。
    public static func fingerprint(text: String) -> String {
        SHA256.hash(data: Data(text.utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    public enum UpdateVerdict: Equatable, Sendable {
        case ok(changed: Bool)
        /// 头缺失：按手册退化为普通配置（不再托管更新）。
        case headerMissing
        /// 头 URL 与来源不一致。
        case urlMismatch(headerURL: String)
        /// 指纹锁定不符。
        case fingerprintMismatch(expected: String, actual: String)
    }

    /// 更新前校验：来源 URL、头、指纹锁定。
    public static func verifyUpdate(
        text: String, sourceURL: String,
        pinnedFingerprint: String?,
        previousFingerprint: String?) -> UpdateVerdict {
        guard let header = parseHeader(text: text) else {
            return .headerMissing
        }
        if header.url != sourceURL {
            return .urlMismatch(headerURL: header.url)
        }
        let actual = fingerprint(text: text)
        if let pinnedFingerprint, !pinnedFingerprint.isEmpty,
           pinnedFingerprint.lowercased() != actual {
            return .fingerprintMismatch(
                expected: pinnedFingerprint.lowercased(),
                actual: actual)
        }
        return .ok(changed: previousFingerprint != actual)
    }

    public static func isHTTPS(_ urlString: String) -> Bool {
        urlString.lowercased().hasPrefix("https://")
    }
}
