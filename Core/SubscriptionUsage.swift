import Foundation

// MARK: - 订阅用量 / 到期（subscription-userinfo）
//
// 订阅服务在拉取订阅的 HTTP 响应头里返回用量信息，通行格式
// （Clash / Surge 等客户端共用）：
//
//   subscription-userinfo: upload=123456; download=789012;
//                          total=107374182400; expire=1735689600
//
// upload/download/total 为字节数，expire 为到期时间
// （Unix 秒，部分服务给毫秒或 ISO8601 字符串）。
// 本文件只做纯解析与派生计算（可单测）；UI 卡片在
// App/DiagnosticsViews.swift 的 SubscriptionUsageCard。
// Core 同时编入 App 与 Tunnel，故不依赖 SwiftUI。
//
// 接线：RemoteResources 下载时捕获该响应头并随缓存元数据
// 保存（policy-path 刷新与订阅一键导入同一路径），诊断页经
// RemoteResources.subscriptionUsages(profile:) 读取展示；
// 服务未返回时无快照，界面如实空状态。

/// 一份订阅的用量快照。字段均可缺省：服务只给部分字段时
/// 只填有的，派生量在数据不足时返回 nil，界面显示「未知」，
/// 不编造数字。
public struct SubscriptionUsage: Codable, Equatable, Sendable {
    /// 已用上行字节。
    public var upload: Int64?
    /// 已用下行字节。
    public var download: Int64?
    /// 总量字节；nil 表示不限量或服务未提供
    /// （total=0 按不限量处理，见 parse 说明）。
    public var total: Int64?
    /// 到期时间；nil 表示服务未提供。
    public var expire: Date?
    /// 本次快照的抓取时间（界面标注「更新于」用，可选）。
    public var fetchedAt: Date?

    public init(upload: Int64? = nil, download: Int64? = nil,
                total: Int64? = nil, expire: Date? = nil,
                fetchedAt: Date? = nil) {
        self.upload = upload
        self.download = download
        self.total = total
        self.expire = expire
        self.fetchedAt = fetchedAt
    }

    // MARK: 派生量

    /// 已用总量（上行 + 下行）；两者都缺失时 nil，
    /// 只给其一时缺失侧按 0 计（服务通常成对返回）。
    public var usedBytes: Int64? {
        guard upload != nil || download != nil else { return nil }
        return max(0, upload ?? 0) + max(0, download ?? 0)
    }

    /// 剩余字节（不为负）；总量或已用未知时 nil。
    public var remainingBytes: Int64? {
        guard let total, let usedBytes else { return nil }
        return max(0, total - usedBytes)
    }

    /// 已用比例 0...1（超额钳制为 1）；总量未知/为 0 时 nil。
    public var usedFraction: Double? {
        guard let total, total > 0, let usedBytes else { return nil }
        return min(1, max(0, Double(usedBytes) / Double(total)))
    }

    /// 是否已超额（已用 >= 总量且总量已知）。
    public var isExhausted: Bool {
        guard let total, total > 0, let usedBytes else { return false }
        return usedBytes >= total
    }

    /// 用量健康度（界面着色口径）：<80% 正常、80%–<100% 偏高、
    /// >=100% 已用完；总量未知为 unknown。
    public enum UsageLevel: Equatable, Sendable {
        case unknown, normal, high, exhausted
    }

    public var usageLevel: UsageLevel {
        guard let fraction = usedFraction else { return .unknown }
        if fraction >= 1 { return .exhausted }
        if fraction >= 0.8 { return .high }
        return .normal
    }

    /// 是否已到期（expire <= now）；无到期信息时 false，
    /// 是否「未知」由 expiryState 区分。
    public func isExpired(now: Date = Date()) -> Bool {
        guard let expire else { return false }
        return expire <= now
    }

    /// 距到期剩余天数：未到期向上取整（剩 1 小时也算 1 天，
    /// 与机场面板「剩余 X 天」口径接近）；已到期返回 0 或负数
    /// （过期天数向下取整）；无到期信息 nil。
    public func remainingDays(now: Date = Date()) -> Int? {
        guard let expire else { return nil }
        let seconds = expire.timeIntervalSince(now)
        if seconds > 0 {
            return Int(ceil(seconds / 86_400))
        }
        return Int(floor(seconds / 86_400))
    }

    /// 到期健康度：未知 / 已到期 / 7 天内到期 / 正常。
    public enum ExpiryState: Equatable, Sendable {
        case unknown, expired, expiringSoon, active
    }

    public func expiryState(now: Date = Date()) -> ExpiryState {
        guard let days = remainingDays(now: now) else { return .unknown }
        if isExpired(now: now) { return .expired }
        if days <= 7 { return .expiringSoon }
        return .active
    }

    // MARK: 解析（纯函数）

    /// 解析 subscription-userinfo 头的值。
    ///
    /// 宽容处理：分隔符 ; 或 ,；键大小写不敏感；值可带引号；
    /// 未知键忽略；单个字段非法只丢该字段，不整头失败。
    /// total<=0 视为不限量（total=nil）——部分面板用 0 表示不限，
    /// 若按 0 总量展示会误报「已用完」。
    /// expire 支持 Unix 秒、Unix 毫秒（> 1e12 自动识别）与
    /// ISO8601 字符串；expire=0 视为未提供。
    /// 无任何可识别字段时返回 nil。
    public static func parse(headerValue: String?,
                             fetchedAt: Date? = nil) -> SubscriptionUsage? {
        guard let headerValue else { return nil }
        var usage = SubscriptionUsage(fetchedAt: fetchedAt)
        var recognized = false
        let pairs = headerValue.split(whereSeparator: { $0 == ";" || $0 == "," })
        for pair in pairs {
            let parts = pair.split(separator: "=", maxSplits: 1)
            guard parts.count == 2 else { continue }
            let key = parts[0].trimmingCharacters(in: .whitespaces)
                .lowercased()
            var value = parts[1].trimmingCharacters(in: .whitespaces)
            if value.count >= 2, value.hasPrefix("\""),
               value.hasSuffix("\"") {
                value = String(value.dropFirst().dropLast())
            }
            switch key {
            case "upload":
                if let n = parseByteCount(value) {
                    usage.upload = n; recognized = true
                }
            case "download":
                if let n = parseByteCount(value) {
                    usage.download = n; recognized = true
                }
            case "total":
                if let n = parseByteCount(value) {
                    usage.total = n > 0 ? n : nil
                    recognized = true
                }
            case "expire":
                if let date = parseExpire(value) {
                    usage.expire = date; recognized = true
                }
            default:
                continue
            }
        }
        return recognized ? usage : nil
    }

    /// 从响应头字典解析（键大小写不敏感找 subscription-userinfo）。
    public static func parse(headers: [String: String],
                             fetchedAt: Date? = nil) -> SubscriptionUsage? {
        for (key, value) in headers
        where key.lowercased() == "subscription-userinfo" {
            return parse(headerValue: value, fetchedAt: fetchedAt)
        }
        return nil
    }

    /// 从 HTTP 响应解析（拉订阅 / policy-path 时直接调用）。
    public static func parse(response: HTTPURLResponse?,
                             fetchedAt: Date? = nil) -> SubscriptionUsage? {
        guard let response else { return nil }
        var headers: [String: String] = [:]
        for (key, value) in response.allHeaderFields {
            if let key = key as? String, let value = value as? String {
                headers[key] = value
            }
        }
        return parse(headers: headers, fetchedAt: fetchedAt)
    }

    /// 字节数：非负整数（允许小数形式如 1.0e9 的科学计数，
    /// 部分面板如此返回）；负数/非数字返回 nil。
    private static func parseByteCount(_ value: String) -> Int64? {
        if let n = Int64(value) {
            return n >= 0 ? n : nil
        }
        if let d = Double(value), d >= 0, d.isFinite,
           d <= Double(Int64.max) {
            return Int64(d)
        }
        return nil
    }

    /// 到期时间：Unix 秒 / 毫秒 / ISO8601；0 或非法返回 nil。
    private static func parseExpire(_ value: String) -> Date? {
        if let seconds = Double(value), seconds > 0, seconds.isFinite {
            // 毫秒时间戳量级 > 1e12（秒级要到公元 33658 年才达到），
            // 据此识别并换算。
            let unix = seconds > 1e12 ? seconds / 1000 : seconds
            return Date(timeIntervalSince1970: unix)
        }
        let iso = ISO8601DateFormatter()
        iso.formatOptions = [.withInternetDateTime]
        if let date = iso.date(from: value) { return date }
        iso.formatOptions = [.withInternetDateTime, .withFractionalSeconds]
        return iso.date(from: value)
    }

    // MARK: 格式化（纯函数，Core 侧共用）

    /// 字节格式化：B / KB / MB / GB / TB / PB（1024 进制，
    /// 保留一位小数；与 App 侧 formatBytes 口径一致，
    /// 此处为 Tunnel/Widget 等无 UIHelpers 的目标提供）。
    public static func formatBytes(_ bytes: Int64) -> String {
        let units = ["B", "KB", "MB", "GB", "TB", "PB"]
        var value = Double(max(0, bytes))
        var unit = 0
        while value >= 1024, unit < units.count - 1 {
            value /= 1024
            unit += 1
        }
        if unit == 0 { return "\(Int64(value)) B" }
        return String(format: "%.1f %@", value, units[unit])
    }
}
