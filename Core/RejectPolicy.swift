import Foundation

/// REJECT 策略族语义（Surge 手册 policies/reject）：
/// - REJECT：拒绝；HTTP 请求返回错误页（可由
///   [General] show-error-page-for-reject 关闭，关闭时
///   直接断开）。同主机短时大量命中自动升级为 DROP。
/// - REJECT-TINYGIF：HTTP 返回 1px 透明 GIF；同样可升级。
/// - REJECT-DROP：静默丢弃连接（不回任何响应）。
/// - REJECT-NO-DROP：同 REJECT，但永不自动升级。
/// - REJECT-DICT / REJECT-200：Orbit 既有扩展（URL
///   Rewrite 同名动作）：200 + {} JSON / 200 空 body。
/// CONNECT/TLS 内无法投递合成 HTTP body：非 DROP 变体
/// 回 403 拒绝建连，DROP 直接断开（见 LocalProxyServer）。
/// DNS：非 DROP 返回 NXDOMAIN，DROP 静默丢弃查询。
public enum RejectVariant: String, Sendable, CaseIterable {
    case reject
    case tinyGIF = "reject-tinygif"
    case dict = "reject-dict"
    case ok200 = "reject-200"
    case drop = "reject-drop"
    case noDrop = "reject-no-drop"

    /// 策略名/节点类型名 -> 变体（大小写不敏感）。
    public init?(policyName: String) {
        switch policyName.uppercased() {
        case "REJECT": self = .reject
        case "REJECT-TINYGIF", "REJECT-IMG": self = .tinyGIF
        case "REJECT-DICT": self = .dict
        case "REJECT-200": self = .ok200
        case "REJECT-DROP": self = .drop
        case "REJECT-NO-DROP": self = .noDrop
        default: return nil
        }
    }

    public var policyName: String {
        switch self {
        case .reject: return "REJECT"
        case .tinyGIF: return "REJECT-TINYGIF"
        case .dict: return "REJECT-DICT"
        case .ok200: return "REJECT-200"
        case .drop: return "REJECT-DROP"
        case .noDrop: return "REJECT-NO-DROP"
        }
    }

    /// 是否参与自动升级 DROP（手册：REJECT 与
    /// REJECT-TINYGIF 参与，NO-DROP 明确不参与）。
    public var upgradesToDrop: Bool {
        self == .reject || self == .tinyGIF
    }

    public func node(name: String? = nil) -> ProxyNode {
        ProxyNode(name: name ?? policyName, kind: .reject,
                  options: ["reject-variant": rawValue])
    }

    /// 明文 HTTP 合成响应；nil 表示静默断开（DROP，
    /// 或 REJECT 且错误页关闭）。
    public func httpResponse(host: String,
                             showErrorPage: Bool) -> Data? {
        switch self {
        case .drop:
            return nil
        case .reject, .noDrop:
            guard showErrorPage else { return nil }
            let safeHost = host.filter {
                $0.isLetter || $0.isNumber || ".-:[]".contains($0)
            }
            let body = """
                <!DOCTYPE html><html><head><meta charset="utf-8">\
                <title>Blocked</title></head><body>\
                <h1>Connection Blocked</h1>\
                <p>The request to \(safeHost) was rejected by \
                your proxy rules.</p></body></html>
                """
            return Self.response(status: "403 Forbidden",
                                 contentType: "text/html; charset=utf-8",
                                 body: Data(body.utf8))
        case .tinyGIF:
            return Self.response(status: "200 OK",
                                 contentType: "image/gif",
                                 body: URLRewriteDecision.transparentGIF)
        case .dict:
            return Self.response(status: "200 OK",
                                 contentType: "application/json",
                                 body: Data("{}".utf8))
        case .ok200:
            return Self.response(status: "200 OK",
                                 contentType: "text/plain",
                                 body: Data())
        }
    }

    private static func response(status: String,
                                 contentType: String,
                                 body: Data) -> Data {
        var data = Data("""
            HTTP/1.1 \(status)\r
            Content-Type: \(contentType)\r
            Content-Length: \(body.count)\r
            Connection: close\r
            \r

            """.utf8)
        data += body
        return data
    }
}

extension ProxyNode {
    /// 节点的拒绝变体（kind=.reject 时有效；无标记按 REJECT）。
    public var rejectVariant: RejectVariant {
        if let raw = options["reject-variant"],
           let variant = RejectVariant(rawValue: raw.lowercased()) {
            return variant
        }
        return RejectVariant(policyName: name) ?? .reject
    }
}

/// REJECT 自动升级 DROP 追踪器：同主机在窗口内命中
/// 达到阈值后，后续 REJECT/TINYGIF 按 DROP 处理
/// （手册当前版本：30 秒内 50 次）。内存有界：主机表
/// 上限 1024，过期时间戳即时修剪。
public final class RejectUpgradeTracker: @unchecked Sendable {
    public static let shared = RejectUpgradeTracker()
    public static let threshold = 50
    public static let window: TimeInterval = 30
    static let maxHosts = 1024

    private let lock = NSLock()
    private var hits: [String: [Date]] = [:]

    public init() {}

    /// 记录一次命中并返回本次应生效的变体
    /// （达到阈值起升级为 .drop；不参与升级的变体原样）。
    public func effectiveVariant(_ variant: RejectVariant,
                                 host: String,
                                 now: Date = Date()) -> RejectVariant {
        guard variant.upgradesToDrop else { return variant }
        let key = host.lowercased()
        lock.lock()
        defer { lock.unlock() }
        var timestamps = (hits[key] ?? []).filter {
            now.timeIntervalSince($0) < Self.window
        }
        timestamps.append(now)
        if hits.count >= Self.maxHosts, hits[key] == nil {
            hits.removeAll()
        }
        hits[key] = timestamps
        return timestamps.count >= Self.threshold ? .drop : variant
    }

    public func reset() {
        lock.lock()
        hits.removeAll()
        lock.unlock()
    }
}
