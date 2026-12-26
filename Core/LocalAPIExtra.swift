import Foundation
import CryptoKit

/// LocalAPI 手册对齐辅助：profile 脱敏、段落读写、
/// capture filters、events、metrics、geoip、活跃请求。
enum LocalAPIExtra {
    // MARK: 脱敏

    /// profiles/current sensitive=0 脱敏（手册规则）：
    /// Proxy server/port -> masked,1234；秘密 -> <masked>；
    /// policy-path -> https://masked/；http-api 等 key ->
    /// <masked>；MITM ca-p12/passphrase -> -；
    /// Keystore base64/password -> -。
    static func maskedProfileText(_ text: String) -> String {
        var section = ""
        var output: [String] = []
        for rawLine in text.components(separatedBy: .newlines) {
            let line = rawLine.trimmingCharacters(in: .whitespaces)
            if line.hasPrefix("["), line.hasSuffix("]") {
                section = line.dropFirst().dropLast()
                    .lowercased()
                output.append(rawLine)
                continue
            }
            if line.isEmpty || line.hasPrefix("#")
                || line.hasPrefix(";") || line.hasPrefix("//") {
                output.append(rawLine)
                continue
            }
            switch section {
            case "proxy":
                output.append(maskProxyLine(line))
            case "mitm":
                if line.lowercased().hasPrefix("ca-p12")
                    || line.lowercased().hasPrefix("ca-passphrase") {
                    let key = line.split(separator: "=").first
                        .map(String.init) ?? line
                    output.append("\(key.trimmingCharacters(in: .whitespaces)) = -")
                } else {
                    output.append(rawLine)
                }
            case "keystore":
                if let eq = line.firstIndex(of: "=") {
                    output.append(
                        String(line[..<eq]) + "= -")
                } else {
                    output.append(rawLine)
                }
            case "general":
                let lower = line.lowercased()
                if lower.hasPrefix("http-api")
                    || lower.hasPrefix("external-controller-access")
                    || lower.hasPrefix("wifi-access-http-auth") {
                    let key = line.split(separator: "=").first
                        .map(String.init) ?? line
                    output.append("\(key.trimmingCharacters(in: .whitespaces)) = <masked>")
                } else {
                    output.append(rawLine)
                }
            case "proxy group":
                output.append(maskGroupLine(line))
            default:
                output.append(maskSecrets(line))
            }
        }
        return output.joined(separator: "\n")
    }

    private static func maskProxyLine(_ line: String) -> String {
        guard let eq = line.firstIndex(of: "=") else { return line }
        let name = String(line[..<eq])
            .trimmingCharacters(in: .whitespaces)
        let rest = String(line[line.index(after: eq)...])
        let parts = SurgeParser.splitTopLevel(rest)
        guard parts.count >= 3 else { return maskSecrets(line) }
        var masked = [parts[0], "masked", "1234"]
        for part in parts.dropFirst(3) {
            masked.append(maskSecretPair(part))
        }
        return "\(name) = " + masked.joined(separator: ", ")
    }

    private static func maskGroupLine(_ line: String) -> String {
        var result = line
        if let range = result.range(of: "policy-path=") {
            let tail = result[range.upperBound...]
            let end = tail.firstIndex(of: ",") ?? tail.endIndex
            result.replaceSubrange(
                range.upperBound..<end, with: "https://masked/")
        }
        return maskSecrets(result)
    }

    private static func maskSecretPair(_ part: String) -> String {
        let lower = part.lowercased()
        for key in ["password=", "psk=", "userkey=", "user-key=",
                    "uuid=", "private-key=",
                    "auth-key=", "token=", "secret="] {
            if lower.hasPrefix(key) {
                return String(part.prefix(key.count)) + "<masked>"
            }
        }
        return part
    }

    private static func maskSecrets(_ line: String) -> String {
        var result = line
        for key in ["password=", "psk=", "userkey=", "user-key=",
                    "private-key=",
                    "auth-key=", "ca-p12=", "ca-passphrase="] {
            var searchStart = result.startIndex
            while let range = result.range(
                of: key, options: .caseInsensitive,
                range: searchStart..<result.endIndex) {
                let tail = result[range.upperBound...]
                let end = tail.firstIndex(where: {
                    $0 == "," || $0 == " " || $0 == "\t"
                }) ?? tail.endIndex
                result.replaceSubrange(
                    range.upperBound..<end, with: "<masked>")
                searchStart = result.index(
                    range.upperBound, offsetBy: 8,
                    limitedBy: result.endIndex) ?? result.endIndex
            }
        }
        return result
    }

    // MARK: 段落

    static func sections(of text: String)
        -> [(name: String, content: String)] {
        var result: [(String, [String])] = []
        var current: (String, [String])?
        for line in text.components(separatedBy: .newlines) {
            let trimmed = line.trimmingCharacters(in: .whitespaces)
            if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
                if let current { result.append(current) }
                current = (String(trimmed.dropFirst().dropLast()),
                           [])
            } else if current != nil {
                current?.1.append(line)
            }
        }
        if let current { result.append(current) }
        return result.map {
            ($0.0, $0.1.joined(separator: "\n"))
        }
    }

    static func revision(of text: String) -> String {
        SHA256.hash(data: Data(text.utf8))
            .map { String(format: "%02x", $0) }.joined()
    }

    static func replacingSection(_ name: String,
                                 content: String,
                                 in text: String) -> String? {
        var lines = text.components(separatedBy: .newlines)
        var start: Int?
        var end = lines.count
        for (index, line) in lines.enumerated() {
            let trimmed = line.trimmingCharacters(
                in: .whitespaces)
            if trimmed.hasPrefix("["), trimmed.hasSuffix("]") {
                let sectionName = String(
                    trimmed.dropFirst().dropLast())
                if start != nil {
                    end = index
                    break
                }
                if sectionName.lowercased() == name.lowercased() {
                    start = index
                }
            }
        }
        guard let start else { return nil }
        let newLines = content.components(separatedBy: .newlines)
        lines.replaceSubrange((start + 1)..<end, with: newLines)
        return lines.joined(separator: "\n")
    }

    // MARK: Capture filters

    static func captureFilters() -> [String: Any] {
        let defaults = UserDefaults(
            suiteName: SharedConfig.appGroup)
        return [
            "scope": defaults?.string(
                forKey: "orbit.capture.scope") ?? "in-memory",
            "type": defaults?.string(
                forKey: "orbit.capture.type") ?? "off",
            "keywords": defaults?.stringArray(
                forKey: "orbit.capture.keywords") ?? [],
            "disabledKeywords": defaults?.stringArray(
                forKey: "orbit.capture.disabledKeywords") ?? [],
            "pattern": defaults?.string(
                forKey: "orbit.capture.pattern") ?? "",
        ]
    }

    /// 保存 capture filters；字段类型错误、超限或 pattern
    /// 不是合法正则时返回错误说明且不落盘（旧实现静默
    /// 忽略错类型字段、回 200 假装已保存）。
    @discardableResult
    static func saveCaptureFilters(_ body: [String: Any])
        -> String? {
        let defaults = UserDefaults(
            suiteName: SharedConfig.appGroup)
        for key in ["scope", "type", "pattern"]
        where body[key] != nil && !(body[key] is String) {
            return "\(key) 必须是字符串"
        }
        for key in ["keywords", "disabledKeywords"]
        where body[key] != nil && !(body[key] is [String]) {
            return "\(key) 必须是字符串数组"
        }
        func boundedList(_ key: String) -> [String]? {
            guard let list = body[key] as? [String] else {
                return nil
            }
            return Array(list.prefix(128).map {
                String($0.prefix(256))
            })
        }
        if let pattern = body["pattern"] as? String,
           !pattern.isEmpty {
            guard pattern.count <= 1024,
                  (try? NSRegularExpression(
                      pattern: pattern)) != nil else {
                return "pattern 不是合法正则（或超过 1024 字符）"
            }
        }
        if let scope = body["scope"] as? String {
            defaults?.set(String(scope.prefix(64)),
                          forKey: "orbit.capture.scope")
        }
        if let type = body["type"] as? String {
            defaults?.set(String(type.prefix(64)),
                          forKey: "orbit.capture.type")
        }
        if let keywords = boundedList("keywords") {
            defaults?.set(keywords,
                          forKey: "orbit.capture.keywords")
        }
        if let disabled = boundedList("disabledKeywords") {
            defaults?.set(disabled,
                          forKey: "orbit.capture.disabledKeywords")
        }
        if let pattern = body["pattern"] as? String {
            defaults?.set(pattern, forKey: "orbit.capture.pattern")
        }
        return nil
    }

    // MARK: Events / metrics

    private static let eventLock = NSLock()
    private static var events: [[String: Any]] = []
    static func recordEvent(_ type: String, message: String) {
        eventLock.lock()
        events.append([
            "time": Date().timeIntervalSince1970,
            "type": type,
            "message": message,
        ])
        if events.count > 200 {
            events.removeFirst(events.count - 200)
        }
        eventLock.unlock()
    }
    static func recentEvents() -> [[String: Any]] {
        eventLock.lock(); defer { eventLock.unlock() }
        return events
    }

    /// Prometheus label 值转义（反斜杠/引号/换行），
    /// 策略名含这些字符时不破坏 exposition 格式。
    static func prometheusLabel(_ value: String) -> String {
        value.replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
            .replacingOccurrences(of: "\n", with: "\\n")
    }

    static func metricsText(profile: Profile,
                            ruleEngine: RuleEngine?,
                            dnsCacheEntries: Int? = nil) -> String {
        let totals = TrafficStore.totals()
        let records = TrafficStore.loadRecords()
        var lines: [String] = []
        lines.append("# HELP surge_build_info Build info")
        lines.append("# TYPE surge_build_info gauge")
        lines.append("surge_build_info{version=\"Orbit 1.0.10\"} 1")
        lines.append("# TYPE surge_uptime_seconds gauge")
        lines.append("surge_uptime_seconds "
            + "\(Int(ProcessInfo.processInfo.systemUptime))")
        lines.append("# TYPE surge_memory_bytes gauge")
        lines.append("surge_memory_bytes \(MemoryGuard.physFootprintBytes())")
        lines.append("# TYPE surge_active_requests gauge")
        lines.append("surge_active_requests "
            + "\(ActiveRequestRegistry.shared.count)")
        // DNS 缓存条数来自隧道实时统计；无隧道上下文时
        // 不输出该指标（旧实现恒报 0，冒充真实值）。
        if let dnsCacheEntries {
            lines.append("# TYPE surge_dns_cache_entries gauge")
            lines.append("surge_dns_cache_entries "
                + "\(max(0, dnsCacheEntries))")
        }
        lines.append("# TYPE surge_traffic_upload_bytes counter")
        lines.append("surge_traffic_upload_bytes \(totals.upload)")
        lines.append("# TYPE surge_traffic_download_bytes counter")
        lines.append("surge_traffic_download_bytes \(totals.download)")
        var perPolicy: [String: (Int64, Int64)] = [:]
        for record in records {
            var entry = perPolicy[record.policy] ?? (0, 0)
            entry.0 = TrafficStore.saturatingAdd(
                entry.0, record.upload)
            entry.1 = TrafficStore.saturatingAdd(
                entry.1, record.download)
            perPolicy[record.policy] = entry
        }
        lines.append("# TYPE surge_policy_upload_bytes counter")
        lines.append("# TYPE surge_policy_download_bytes counter")
        for (policy, bytes) in perPolicy.sorted(by: { $0.key < $1.key }) {
            let label = prometheusLabel(policy)
            lines.append("surge_policy_upload_bytes{policy=\"\(label)\"} \(bytes.0)")
            lines.append("surge_policy_download_bytes{policy=\"\(label)\"} \(bytes.1)")
        }
        return lines.joined(separator: "\n") + "\n"
    }
}

/// 活跃请求注册表（requests/active、requests/kill）。
public final class ActiveRequestRegistry: @unchecked Sendable {
    public static let shared = ActiveRequestRegistry()
    private let lock = NSLock()
    private var entries: [String: (host: String, port: Int,
                                   policy: String, startedAt: Date,
                                   kill: () -> Void)] = [:]
    /// 条目上限：正常受全局连接预算（≤160）约束，
    /// 封顶防注册方漏注销时表无界增长常驻隧道；
    /// 超限的新连接只是不能被单独断开，不影响转发。
    public static let maxEntries = 512
    public init() {}
    public var count: Int {
        lock.lock(); defer { lock.unlock() }
        return entries.count
    }
    public func register(id: String, host: String, port: Int,
                         policy: String,
                         kill: @escaping () -> Void) {
        lock.lock()
        if entries[id] != nil
            || entries.count < Self.maxEntries {
            entries[id] = (host, port, policy, Date(), kill)
        }
        lock.unlock()
    }
    public func unregister(id: String) {
        lock.lock()
        entries.removeValue(forKey: id)
        lock.unlock()
    }
    public func list() -> [[String: Any]] {
        lock.lock(); defer { lock.unlock() }
        return entries.map { id, entry in
            ["id": id, "host": entry.host, "port": entry.port,
             "policy": entry.policy,
             "startedAt": entry.startedAt.timeIntervalSince1970]
        }
    }
    public func kill(id: String) -> Bool {
        lock.lock()
        let entry = entries.removeValue(forKey: id)
        lock.unlock()
        entry?.kill()
        return entry != nil
    }
}
