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
            // 空格/制表符都作分隔（旧实现只认空格）。
            let parts = rest.split(whereSeparator: {
                $0 == " " || $0 == "\t"
            }).map(String.init).filter { !$0.isEmpty }
            guard let url = parts.first,
                  let parsed = URL(string: url),
                  let scheme = parsed.scheme?.lowercased(),
                  scheme == "http" || scheme == "https",
                  parsed.host?.isEmpty == false,
                  parsed.user == nil, parsed.password == nil
            else {
                return nil
            }
            var interval = defaultInterval
            var strict = false
            for part in parts.dropFirst() {
                let kv = part.split(separator: "=", maxSplits: 1)
                guard kv.count == 2 else { continue }
                switch kv[0].lowercased() {
                case "interval":
                    // 钳制到 [60s, 30d]：interval=1 会让
                    // 前台每次都拉取，超大值等于永不更新。
                    if let value = TimeInterval(kv[1]),
                       value > 0 {
                        interval = min(max(value, 60),
                                       30 * 86_400)
                    }
                case "strict":
                    strict = ["true", "1", "yes"]
                        .contains(kv[1].lowercased())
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
        if !urlsEquivalent(header.url, sourceURL) {
            return .urlMismatch(headerURL: header.url)
        }
        let actual = fingerprint(text: text)
        let pin = pinnedFingerprint?
            .trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if let pin, !pin.isEmpty, pin != actual {
            return .fingerprintMismatch(
                expected: pin, actual: actual)
        }
        return .ok(changed: previousFingerprint != actual)
    }

    public static func isHTTPS(_ urlString: String) -> Bool {
        urlString.lowercased().hasPrefix("https://")
    }

    /// 头 URL 与来源等价比对：scheme/host 大小写、
    /// 默认端口、尾斜杠差异不算不一致（旧实现逐字
    /// 比较，CDN 回源把 host 改大小写就拒绝更新）；
    /// path/query 仍须一致，防指向他处。
    public static func urlsEquivalent(_ a: String,
                                      _ b: String) -> Bool {
        func normalized(_ string: String) -> String? {
            guard var components = URLComponents(
                    string: string.trimmingCharacters(
                        in: .whitespaces)),
                  let scheme = components.scheme?.lowercased(),
                  let host = components.host?.lowercased()
            else { return nil }
            components.scheme = scheme
            components.host = host
            if (scheme == "https" && components.port == 443)
                || (scheme == "http" && components.port == 80) {
                components.port = nil
            }
            components.fragment = nil
            var path = components.percentEncodedPath
            if path.count > 1, path.hasSuffix("/") {
                path = String(path.dropLast())
                components.percentEncodedPath = path
            }
            return components.string
        }
        guard let na = normalized(a), let nb = normalized(b)
        else { return a == b }
        return na == nb
    }

    /// 是否到期应自动更新（interval 自上次更新起算；
    /// 从未更新视为到期）。strict 到期同判定，调用方
    /// 对 strict 失败须显式提示（见 AppState）。
    public static func isDue(lastUpdatedAt: Date?,
                             interval: TimeInterval?,
                             now: Date = Date()) -> Bool {
        guard let lastUpdatedAt else { return true }
        let effective = min(max(interval ?? defaultInterval, 60),
                            30 * 86_400)
        return now.timeIntervalSince(lastUpdatedAt) >= effective
    }
}
