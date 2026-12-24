import Foundation

// MARK: - HTTP 抓包会话 HAR 导出
//
// 把保存的 HTTP 抓包会话（或任意请求记录列表）导出为
// HAR 1.2（Chrome DevTools / Charles / mitmproxy 等
// 可直接打开）。数据口径如实标注：
// - 明文 HTTP 与缓冲响应路径的记录带真实方法/URL/
//   状态码/头/body 预览（预览截断 4KB，content.text
//   即预览，不是完整 body）；
// - CONNECT/TUN TCP 记录没有 HTTP 请求行，method
//   用 CONNECT（443）/UNKNOWN、url 合成
//   scheme://host:port/、status 为 0，条目 comment
//   明确标注为合成占位，不冒充真实抓包；
// - 规则/策略/失败原因/上下行字节放 _orbit 扩展
//   字段（HAR 规范允许下划线自定义字段）。
//
// 脱敏（导出必做，不可关）：
// - 敏感头（Authorization/Cookie/Set-Cookie/
//   X-Api-Key 及含 token/secret/password 等标记的
//   自定义头）整值替换为 [已脱敏]；记录落盘时已
//   脱敏一次，这里再脱敏兜底旧记录/外部构造；
// - URL 中 userinfo 密码与敏感 query 参数
//   （token/key/secret/password/auth/signature 等）
//   的值替换为 [已脱敏]。
//
// 内存有界：条目上限 maxEntries（与会话上限一致
// 500），单条预览已在记录层封顶 4KB，导出 Data
// 至多约数 MB；写文件走临时目录原子写。

public enum HARExporter {
    public static let maxEntries = 500

    /// 会话 → HAR Data（JSON，prettyPrinted）。
    public static func harData(
        session: HTTPCaptureSession) -> Data? {
        harData(records: session.records,
                title: session.name,
                startedAt: session.createdAt)
    }

    /// 记录列表 → HAR Data。records 顺序按时间升序
    /// 输出（HAR 惯例）；传入最新在前也自动排序。
    public static func harData(
        records: [TrafficRecord], title: String,
        startedAt: Date) -> Data? {
        let bounded = Array(records
            .sorted { $0.time < $1.time }
            .prefix(maxEntries))
        let entries = bounded.map { entry(for: $0) }
        let pageID = "orbit-page-1"
        let log: [String: Any] = [
            "version": "1.2",
            "creator": [
                "name": "Orbit",
                "version": "1",
                "comment": "敏感头与 URL 凭据已脱敏；"
                    + "body 为 4KB 预览；无 HTTP 请求行"
                    + "的连接条目为合成占位（见条目 comment）",
            ] as [String: Any],
            "pages": [[
                "startedDateTime": iso8601(startedAt),
                "id": pageID,
                "title": String(title.prefix(256)),
                "pageTimings": [
                    "onContentLoad": -1,
                    "onLoad": -1,
                ] as [String: Any],
            ] as [String: Any]],
            "entries": entries.map { entry -> [String: Any] in
                var entry = entry
                entry["pageref"] = pageID
                return entry
            },
        ]
        let root: [String: Any] = ["log": log]
        return try? JSONSerialization.data(
            withJSONObject: root,
            options: [.prettyPrinted, .sortedKeys])
    }

    /// 写 HAR 到临时目录供 ShareLink/文件分享，
    /// 返回文件 URL（失败 nil）。文件名含会话名
    /// （净化）与时间戳，同名覆盖旧导出。
    public static func writeHARFile(
        session: HTTPCaptureSession) -> URL? {
        guard let data = harData(session: session)
        else { return nil }
        let formatter = DateFormatter()
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        formatter.locale = Locale(identifier: "en_US_POSIX")
        let stamp = formatter.string(from: session.createdAt)
        let safeName = session.name.unicodeScalars.map {
            CharacterSet.alphanumerics
                .union(CharacterSet(charactersIn: "-_"))
                .contains($0) ? Character($0) : "-"
        }
        let fileName = "orbit-\(String(safeName).prefix(40))"
            + "-\(stamp).har"
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent(fileName)
        do {
            try data.write(to: url, options: .atomic)
            return url
        } catch {
            OrbitLog.warn(.system,
                          "HAR 导出写文件失败：\(error)")
            return nil
        }
    }

    // MARK: 条目构造

    private static func entry(
        for record: TrafficRecord) -> [String: Any] {
        let synthesized = record.httpMethod == nil
            || record.httpURL == nil
        let method = record.httpMethod
            ?? (record.port == 443 ? "CONNECT" : "UNKNOWN")
        let rawURL = record.httpURL
            ?? synthesizedURL(record)
        let url = redactedURLString(rawURL)
        let duration = max(0, record.durationMs ?? 0)
        let requestHeaders = redactedHeaders(
            record.httpRequestHeaders ?? [])
        let responseHeaders = redactedHeaders(
            record.httpResponseHeaders ?? [])
        let status = record.httpStatusCode ?? 0

        var request: [String: Any] = [
            "method": method,
            "url": url,
            "httpVersion": "HTTP/1.1",
            "cookies": [] as [Any],
            "headers": headerObjects(requestHeaders),
            "queryString": queryObjects(url),
            "headersSize": -1,
            "bodySize": record.requestBodyPreview
                .map { $0.utf8.count } ?? -1,
        ]
        if let preview = record.requestBodyPreview,
           !preview.isEmpty {
            request["postData"] = [
                "mimeType": contentType(requestHeaders)
                    ?? "text/plain",
                "text": preview,
            ] as [String: Any]
        }

        var content: [String: Any] = [
            // 有预览时 size 为预览字节（截断口径）；
            // 无预览用下载累计（含头，近似值），
            // _orbit.downloadBytes 给原始口径。
            "size": record.responseBodyPreview
                .map { $0.utf8.count }
                ?? Int(min(max(record.download, 0),
                           Int64(Int.max))),
            "mimeType": contentType(responseHeaders)
                ?? (record.responseBodyPreview != nil
                    ? "text/plain"
                    : "application/octet-stream"),
        ]
        if let preview = record.responseBodyPreview,
           !preview.isEmpty {
            content["text"] = preview
        }
        let response: [String: Any] = [
            "status": status,
            "statusText": statusText(status,
                                     failed: record.failed),
            "httpVersion": "HTTP/1.1",
            "cookies": [] as [Any],
            "headers": headerObjects(responseHeaders),
            "content": content,
            "redirectURL": headerValue(
                "Location", in: responseHeaders)
                .map(redactedURLString) ?? "",
            "headersSize": -1,
            "bodySize": -1,
        ]

        var orbit: [String: Any] = [
            "host": record.host,
            "port": record.port,
            "rule": record.rule,
            "policy": record.policy,
            "failed": record.failed,
            "uploadBytes": NSNumber(value: record.upload),
            "downloadBytes": NSNumber(
                value: record.download),
            "synthesizedRequestLine": synthesized,
        ]
        if let chain = record.policyChain {
            orbit["policyChain"] = chain
        }
        if let reason = record.failureReason {
            orbit["failureReason"] = reason
        }
        if let dns = record.dnsResult {
            orbit["dnsResult"] = dns
        }

        var entry: [String: Any] = [
            "startedDateTime": iso8601(record.time),
            "time": duration,
            "request": request,
            "response": response,
            "cache": [:] as [String: Any],
            "timings": [
                "blocked": -1,
                "dns": -1,
                "connect": -1,
                "send": 0,
                "wait": duration,
                "receive": 0,
                "ssl": -1,
            ] as [String: Any],
            "connection": record.id,
            "_orbit": orbit,
        ]
        if synthesized {
            entry["comment"] = "Orbit 记录未含 HTTP "
                + "方法/URL（CONNECT 或隧道 TCP 连接），"
                + "method/url/status 为合成占位"
        }
        return entry
    }

    private static func synthesizedURL(
        _ record: TrafficRecord) -> String {
        let scheme = record.port == 443 ? "https" : "http"
        let host = record.host.contains(":")
            && !record.host.hasPrefix("[")
            ? "[\(record.host)]" : record.host
        let defaultPort = record.port == 443 ? 443 : 80
        return record.port == defaultPort
            ? "\(scheme)://\(host)/"
            : "\(scheme)://\(host):\(record.port)/"
    }

    // MARK: 脱敏

    /// 头列表脱敏（敏感整值替换；其余原样）。
    public static func redactedHeaders(
        _ headers: [TrafficHTTPHeader])
        -> [TrafficHTTPHeader] {
        headers.map(\.redacted)
    }

    /// URL 脱敏：userinfo 密码、敏感 query 参数值
    /// 替换为 [已脱敏]；解析失败时做保守文本处理
    /// （截掉 userinfo 段），不原样放行带 @ 的串。
    public static func redactedURLString(
        _ raw: String) -> String {
        guard var components = URLComponents(string: raw)
        else {
            // 解析失败：至少去掉 scheme://userinfo@ 段。
            if let schemeEnd = raw.range(of: "://"),
               let at = raw.range(
                   of: "@",
                   range: schemeEnd.upperBound..<raw.endIndex) {
                return String(raw[..<schemeEnd.upperBound])
                    + TrafficHTTPHeader.redactedPlaceholder
                    + String(raw[at.lowerBound...])
            }
            return raw
        }
        if components.password != nil {
            components.password =
                TrafficHTTPHeader.redactedPlaceholder
        }
        if let items = components.queryItems {
            components.queryItems = items.map { item in
                isSensitiveQueryName(item.name)
                    ? URLQueryItem(
                        name: item.name,
                        value: TrafficHTTPHeader
                            .redactedPlaceholder)
                    : item
            }
        }
        // percentEncodedQuery 里的 [ ] 会被编码，
        // HAR 里显示 %5B已脱敏%5D 可接受但难看；
        // 用 string 后还原占位符的可读形。
        let encoded = components.string ?? raw
        return encoded
            .replacingOccurrences(
                of: "%5B%E5%B7%B2%E8%84%B1%E6%95%8F%5D",
                with: TrafficHTTPHeader.redactedPlaceholder)
            .replacingOccurrences(
                of: "%5b%e5%b7%b2%e8%84%b1%e6%95%8f%5d",
                with: TrafficHTTPHeader.redactedPlaceholder)
    }

    static func isSensitiveQueryName(_ name: String)
        -> Bool {
        let lowered = name.lowercased()
        let exact: Set<String> = [
            "token", "access_token", "refresh_token",
            "id_token", "key", "api_key", "apikey",
            "secret", "password", "passwd", "auth",
            "authorization", "signature", "sig",
            "session", "sessionid", "session_id",
            "csrf", "private_key",
        ]
        if exact.contains(lowered) { return true }
        return ["token", "secret", "password"]
            .contains { lowered.contains($0) }
    }

    // MARK: 小工具

    private static func headerObjects(
        _ headers: [TrafficHTTPHeader]) -> [[String: Any]] {
        headers.map {
            ["name": $0.name, "value": $0.value]
                as [String: Any]
        }
    }

    private static func headerValue(
        _ name: String,
        in headers: [TrafficHTTPHeader]) -> String? {
        headers.first {
            $0.name.lowercased() == name.lowercased()
        }?.value
    }

    private static func contentType(
        _ headers: [TrafficHTTPHeader]) -> String? {
        guard let value = headerValue(
            "Content-Type", in: headers) else { return nil }
        let mime = value.split(separator: ";").first
            .map { $0.trimmingCharacters(in: .whitespaces) }
        return (mime?.isEmpty == false) ? mime : nil
    }

    private static func queryObjects(
        _ url: String) -> [[String: Any]] {
        guard let items = URLComponents(string: url)?
            .queryItems else { return [] }
        return items.map {
            ["name": $0.name, "value": $0.value ?? ""]
                as [String: Any]
        }
    }

    private static func statusText(
        _ status: Int, failed: Bool) -> String {
        switch status {
        case 0: return failed ? "Failed" : ""
        case 200: return "OK"
        case 201: return "Created"
        case 204: return "No Content"
        case 301: return "Moved Permanently"
        case 302: return "Found"
        case 304: return "Not Modified"
        case 400: return "Bad Request"
        case 401: return "Unauthorized"
        case 403: return "Forbidden"
        case 404: return "Not Found"
        case 407: return "Proxy Authentication Required"
        case 500: return "Internal Server Error"
        case 502: return "Bad Gateway"
        case 503: return "Service Unavailable"
        case 504: return "Gateway Timeout"
        default: return ""
        }
    }

    private static func iso8601(_ date: Date) -> String {
        let formatter = ISO8601DateFormatter()
        formatter.formatOptions = [
            .withInternetDateTime, .withFractionalSeconds,
        ]
        return formatter.string(from: date)
    }
}
