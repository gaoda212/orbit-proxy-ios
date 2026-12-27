import Foundation
#if canImport(Darwin)
import Darwin
#endif

/// 跨进程共享常量（App / Tunnel / Widget 共用）。
/// 本文件自包含（不依赖其余 Core），供 Widget target 单独编入。
public enum SharedConstants {
    /// 主 App 的 Bundle ID，由当前进程的 bundle id 推导：
    /// App 本身即主 id，Tunnel/Widget 后缀 .tunnel/.widget 去掉即主 id。
    /// 签名时只改 Config/Signing.xcconfig 的 ORBIT_BUNDLE_ID，
    /// 代码无需同步修改。无 bundle id（单测宿主等）回退占位值。
    public static var mainBundleID: String {
        guard let id = Bundle.main.bundleIdentifier, !id.isEmpty else {
            return "com.example.orbit"
        }
        for suffix in [".tunnel", ".widget", ".share", ".tests"] where id.hasSuffix(suffix) {
            return String(id.dropLast(suffix.count))
        }
        return id
    }
    /// App Group：group.<主 Bundle ID>，与 Signing.xcconfig 的
    /// ORBIT_APP_GROUP 默认推导一致；若在 xcconfig 里单独改了
    /// ORBIT_APP_GROUP，须保证仍等于 group.<ORBIT_BUNDLE_ID>，
    /// 否则跨进程共享会静默失效（见 docs/device-testing.md）。
    public static var appGroup: String { "group.\(mainBundleID)" }
    /// Tunnel 扩展 Bundle ID。Widget/控件/Intent 从
    /// loadAllFromPreferences 里挑配置时必须按它过滤：
    /// 旧实现取 managers.first / 任一已连接，其它
    /// VPN App 的配置会被当成 Orbit 显示/开关。
    public static var tunnelBundleID: String {
        "\(mainBundleID).tunnel"
    }
}


/// 小组件策略组快照：只含组名/类型/成员名/subnet 默认
/// 策略，不含节点地址、密码、policy-path 订阅链接等
/// 敏感字段。配置文本已 AES-GCM 加密落盘，Widget target
/// 不编入解密层、也无共享 Keychain entitlement，直接读
/// profileText 只能读到密文 Data（string 为 nil），故由
/// 主 App 在每次解析生效配置后发布这份非敏感快照。
public struct WidgetGroupSnapshot: Codable, Equatable {
    public var name: String
    public var kind: String
    public var members: [String]
    public var defaultPolicy: String?
    public init(name: String, kind: String, members: [String],
                defaultPolicy: String? = nil) {
        self.name = name; self.kind = kind
        self.members = members; self.defaultPolicy = defaultPolicy
    }
}

/// 限长截断：utf8 字节数已在限内时字素数必然在限内，
/// 原样返回免拷贝（String(prefix) 每字段都复制一遍，
/// 记录初始化十余字段、每连接一次）。供单测。
func orbitBoundedString(_ value: String, limit: Int) -> String {
    if value.utf8.count <= limit { return value }
    return value.count <= limit
        ? value : String(value.prefix(limit))
}

public enum WidgetSnapshotStore {
    public static let groupsKey = "orbit.widget.groups"

    /// 写入快照；内容未变化不写，返回是否变化
    /// （调用方据此决定是否刷新小组件时间线）。
    @discardableResult
    public static func saveGroups(
        _ groups: [WidgetGroupSnapshot]) -> Bool {
        // 有界快照：组数/成员数/名字长度封顶，异常
        // 大配置不把小组件内存与 defaults 撑爆。
        let bounded = groups.prefix(64).map { group in
            WidgetGroupSnapshot(
                name: orbitBoundedString(group.name, limit: 128),
                kind: orbitBoundedString(group.kind, limit: 32),
                members: group.members.prefix(256).map {
                    orbitBoundedString($0, limit: 128)
                },
                defaultPolicy: group.defaultPolicy.map {
                    orbitBoundedString($0, limit: 128)
                })
        }
        guard let defaults = UserDefaults(
                suiteName: SharedConstants.appGroup),
              let data = try? JSONEncoder().encode(bounded)
        else { return false }
        if defaults.data(forKey: groupsKey) == data {
            return false
        }
        defaults.set(data, forKey: groupsKey)
        return true
    }

    public static func loadGroups() -> [WidgetGroupSnapshot] {
        guard let data = UserDefaults(
                suiteName: SharedConstants.appGroup)?
                .data(forKey: groupsKey),
              let groups = try? JSONDecoder().decode(
                [WidgetGroupSnapshot].self, from: data)
        else { return [] }
        return groups
    }
}

/// 流量记录里的一个 HTTP 头（HAR 导出/详情用）。
/// 定义在本文件而非 Rewrite.swift：Widget target 只
/// 编入 TrafficLog.swift，TrafficRecord 的字段类型
/// 必须自包含。敏感头值在 TrafficRecord 初始化时
/// 即脱敏落盘（见 redactedValue），不把凭据写进
/// 共享记录文件；HAR 导出再脱敏一次兜底旧记录。
public struct TrafficHTTPHeader: Codable, Equatable,
    Sendable {
    public var name: String
    public var value: String
    public init(name: String, value: String) {
        self.name = name
        self.value = value
    }

    /// 敏感头判定（大小写不敏感）：凭据类头名或
    /// 含 token/secret/password/cookie 等标记的
    /// 自定义头。宁可多脱敏，不漏凭据。
    // 静态表：此前每头每次调用现建 Set+数组（每连接
    // 数十头时纯分配浪费）。
    private static let sensitiveExactNames: Set<String> = [
        "authorization", "proxy-authorization",
        "cookie", "set-cookie", "x-api-key",
        "api-key", "apikey", "x-auth-token",
        "x-access-token", "x-session-id",
        "x-csrf-token", "x-xsrf-token",
    ]
    private static let sensitiveMarkers = [
        "token", "secret", "password", "passwd",
        "credential", "private-key", "sessionid",
        "session-id", "csrf", "xsrf",
    ]

    public static func isSensitiveName(_ name: String)
        -> Bool {
        let lowered = name.lowercased()
        if sensitiveExactNames.contains(lowered) {
            return true
        }
        return sensitiveMarkers.contains {
            lowered.contains($0)
        }
    }

    public static let redactedPlaceholder = "[已脱敏]"

    /// 脱敏后的值：敏感头整值替换，其余原样。
    public var redactedValue: String {
        Self.isSensitiveName(name)
            ? Self.redactedPlaceholder : value
    }

    public var redacted: TrafficHTTPHeader {
        TrafficHTTPHeader(name: name, value: redactedValue)
    }
}

/// 一条连接的流量记录（Tunnel 写入，App 读取）。
public struct TrafficRecord: Codable, Identifiable,
    Equatable, Sendable {
    /// 唯一 ID（旧记录无此字段时回退 time-host-port，Codable 兼容）。
    public var recordID: String? = UUID().uuidString
    public var id: String {
        recordID ?? "\(time.timeIntervalSince1970)-\(host)-\(port)"
    }
    public let time: Date
    public let host: String
    public let port: Int
    public let rule: String        // 命中的规则原文（或 FINAL 等）
    public let policy: String      // 最终节点名
    public var upload: Int64       // 客户端 -> 上游 字节
    public var download: Int64     // 上游 -> 客户端 字节
    public let failed: Bool
    /// HTTP 捕获 body 预览（UTF-8 截断 4KB，仅缓冲路径记录）。
    public var requestBodyPreview: String?
    public var responseBodyPreview: String?
    // MARK: 记录时精确分流字段（2026-12 新增；旧记录
    // 无这些键，合成 Codable 对可选字段 decodeIfPresent，
    // 兼容解码为 nil，详情页回退按当前配置还原）。
    /// 命中规则在当时 [Rule] 中的 1 起序号；临时规则/
    /// 特殊标记（出站模式等）为 nil。
    public var ruleIndex: Int?
    /// 当时 [Rule] 总数（序号分母）。
    public var ruleTotal: Int?
    public var ruleType: String?
    public var ruleValue: String?
    /// 规则指向的策略名（组/节点/DIRECT…）。
    public var rulePolicy: String?
    /// 策略链：规则策略 → … → 实际出站（含两端，
    /// 记录时展开，不随后续配置变更漂移）。
    public var policyChain: [String]?
    /// 实际出站节点类型（ProxyNode.Kind rawValue；
    /// 本地处理为 "local"）。
    public var outboundKind: String?
    /// 命中规则带 always-capture 参数（强制记录，
    /// 见 CaptureFilterSettings）。
    public var alwaysCapture: Bool?
    /// 请求可解释性字段（旧记录为 nil，详情页标注未记录）。
    public var dnsResult: String?
    public var failureReason: String?
    public var durationMs: Int?
    // MARK: HTTP 抓包字段（HAR 导出用；旧记录为 nil）
    /// 明文 HTTP / 缓冲响应路径记录的方法与完整 URL；
    /// CONNECT/TUN TCP 连接不可见，保持 nil，HAR
    /// 导出时合成占位并标注，不冒充真实请求行。
    public var httpMethod: String?
    public var httpURL: String?
    /// 响应状态码（缓冲路径可见时）；流式 Relay
    /// 不解析响应头，为 nil。
    public var httpStatusCode: Int?
    /// 请求/响应头（有界截断，敏感值初始化即脱敏）。
    public var httpRequestHeaders: [TrafficHTTPHeader]?
    public var httpResponseHeaders: [TrafficHTTPHeader]?

    public init(time: Date = Date(), host: String, port: Int, rule: String,
                policy: String, upload: Int64 = 0, download: Int64 = 0,
                failed: Bool = false,
                requestBodyPreview: String? = nil,
                responseBodyPreview: String? = nil,
                ruleIndex: Int? = nil, ruleTotal: Int? = nil,
                ruleType: String? = nil, ruleValue: String? = nil,
                rulePolicy: String? = nil,
                policyChain: [String]? = nil,
                outboundKind: String? = nil,
                alwaysCapture: Bool? = nil,
                dnsResult: String? = nil,
                failureReason: String? = nil,
                durationMs: Int? = nil,
                httpMethod: String? = nil,
                httpURL: String? = nil,
                httpStatusCode: Int? = nil,
                httpRequestHeaders: [TrafficHTTPHeader]? = nil,
                httpResponseHeaders: [TrafficHTTPHeader]? = nil) {
        self.time = time
        // host/rule/policy 此前无界：异常长规则原文
        // 或主机名可让单条记录无界膨胀（字节预算
        // 淘汰也救不了单条）。与其它字段同口径封顶。
        self.host = orbitBoundedString(host, limit: 512)
        self.port = port
        self.rule = orbitBoundedString(rule, limit: 1024)
        self.policy = orbitBoundedString(policy, limit: 256)
        self.upload = upload; self.download = download
        self.failed = failed
        self.requestBodyPreview = requestBodyPreview.map {
            orbitBoundedString($0, limit: 4096)
        }
        self.responseBodyPreview = responseBodyPreview.map {
            orbitBoundedString($0, limit: 4096)
        }
        self.ruleIndex = ruleIndex
        self.ruleTotal = ruleTotal
        self.ruleType = ruleType.map {
            orbitBoundedString($0, limit: 64) }
        self.ruleValue = ruleValue.map {
            orbitBoundedString($0, limit: 512) }
        self.rulePolicy = rulePolicy.map {
            orbitBoundedString($0, limit: 256) }
        self.policyChain = policyChain.map {
            Array($0.prefix(16).map {
                orbitBoundedString($0, limit: 256) })
        }
        self.outboundKind = outboundKind.map {
            orbitBoundedString($0, limit: 64)
        }
        self.alwaysCapture = alwaysCapture
        self.dnsResult = dnsResult.map {
            orbitBoundedString($0, limit: 256) }
        self.failureReason = failureReason.map {
            orbitBoundedString($0, limit: 256) }
        self.durationMs = durationMs
        // HTTP 字段有界：方法/URL/头数/头名/头值
        // 全部封顶，敏感头值脱敏后才落盘（记录文件
        // 在 App Group 共享容器，不存明文凭据）。
        self.httpMethod = httpMethod.map {
            orbitBoundedString($0, limit: 16)
        }
        self.httpURL = httpURL.map {
            orbitBoundedString($0, limit: 2048)
        }
        self.httpStatusCode = httpStatusCode.flatMap {
            (100...599).contains($0) ? $0 : nil
        }
        self.httpRequestHeaders = Self.boundedHeaders(
            httpRequestHeaders)
        self.httpResponseHeaders = Self.boundedHeaders(
            httpResponseHeaders)
    }

    /// 头列表有界化：至多 64 个，名 ≤128、值 ≤1024
    /// 字符，敏感值脱敏；空列表归一为 nil。
    static func boundedHeaders(
        _ headers: [TrafficHTTPHeader]?)
        -> [TrafficHTTPHeader]? {
        guard let headers, !headers.isEmpty else {
            return nil
        }
        let bounded = headers.prefix(64).map { header in
            TrafficHTTPHeader(
                name: orbitBoundedString(
                    header.name, limit: 128),
                value: orbitBoundedString(
                    header.redactedValue, limit: 1024))
        }.filter { !$0.name.isEmpty }
        return bounded.isEmpty ? nil : bounded
    }

    /// 是否带记录时精确字段（详情页优先用、footer
    /// 不再标注「按当前配置还原」）。
    public var hasPreciseRuleDetail: Bool {
        ruleType != nil || policyChain != nil
            || outboundKind != nil
    }

    /// 常驻/落盘字节估算（字符串 UTF-8 + 每字段
    /// 固定摊销）：TrafficStore 总字节预算判定用。
    /// Codable 解码绕过 init 封顶，旧/异常记录
    /// 也按此估算参与淘汰，不冒充精确 JSON 长度。
    public var estimatedByteCount: Int {
        var bytes = 256
        func add(_ value: String?) {
            if let value { bytes += 32 + value.utf8.count }
        }
        add(recordID); add(host); add(rule); add(policy)
        add(requestBodyPreview); add(responseBodyPreview)
        add(ruleType); add(ruleValue); add(rulePolicy)
        add(outboundKind); add(dnsResult)
        add(failureReason); add(httpMethod); add(httpURL)
        for name in policyChain ?? [] { add(name) }
        for header in (httpRequestHeaders ?? [])
            + (httpResponseHeaders ?? []) {
            bytes += 48 + header.name.utf8.count
                + header.value.utf8.count
        }
        return bytes
    }

    /// 单条超预算时逐级瘦身（先 body 预览、再头、
    /// 再 URL、最后截长串）：保留 host/规则/策略/
    /// 流量等元数据，不整条丢弃、不自砖。
    func slimmed(toByteLimit limit: Int) -> TrafficRecord {
        guard estimatedByteCount > limit else { return self }
        var copy = self
        copy.requestBodyPreview = nil
        copy.responseBodyPreview = nil
        if copy.estimatedByteCount <= limit { return copy }
        copy.httpRequestHeaders = nil
        copy.httpResponseHeaders = nil
        if copy.estimatedByteCount <= limit { return copy }
        copy.httpURL = nil
        copy.policyChain = copy.policyChain.map {
            Array($0.prefix(4))
        }
        if copy.estimatedByteCount <= limit { return copy }
        // 解码绕过 init 的异常长串在此截断
        // （host/rule/policy 为 let，重建一条）。
        var rebuilt = TrafficRecord(
            time: copy.time,
            host: orbitBoundedString(copy.host, limit: 253),
            port: copy.port,
            rule: orbitBoundedString(copy.rule, limit: 256),
            policy: orbitBoundedString(copy.policy, limit: 128),
            upload: copy.upload, download: copy.download,
            failed: copy.failed,
            ruleIndex: copy.ruleIndex,
            ruleTotal: copy.ruleTotal,
            ruleType: copy.ruleType,
            ruleValue: copy.ruleValue.map {
                orbitBoundedString($0, limit: 128) },
            rulePolicy: copy.rulePolicy,
            policyChain: copy.policyChain,
            outboundKind: copy.outboundKind,
            alwaysCapture: copy.alwaysCapture,
            dnsResult: copy.dnsResult.map {
                orbitBoundedString($0, limit: 128) },
            failureReason: copy.failureReason.map {
                orbitBoundedString($0, limit: 128) },
            durationMs: copy.durationMs,
            httpMethod: copy.httpMethod,
            httpStatusCode: copy.httpStatusCode)
        rebuilt.recordID = recordID
        return rebuilt
    }
}

/// Capture 过滤设置（LocalAPI /v1/capture/filters 与
/// App 设置页共用同一组 App Group 键，此前只存储
/// 未消费，现由 TrafficStore.append 在记录路径消费）。
///
/// 语义（本实现定义，值大小写不敏感）：
/// - scope: "in-memory"（默认，记录）/ "off"|"none"
///   （不记录）；其余值按 in-memory。
/// - type: "off"|"all"|"" 记录全部（含 body 预览）；
///   "metadata"|"headers" 记录但剥 body 预览；
///   "keywords" 仅 keywords 任一子串命中（host+规则+
///   策略，不分大小写）才记录；"pattern"|"regex"
///   仅 pattern 正则命中才记录（pattern 为空/非法
///   不记录）；"none" 不记录。
/// - disabledKeywords: 任一命中即不记录（优先级
///   高于 type 的放行，低于 always-capture）。
/// - alwaysCapture（规则参数 always-capture）：
///   强制记录含 body，覆盖 feature capture 开关、
///   scope/type/disabledKeywords 全部过滤。
/// 被过滤掉的连接不计入累计流量（与 feature
/// capture 关闭时口径一致）。
public struct CaptureFilterSettings: Equatable, Sendable {
    public var scope: String
    public var type: String
    public var keywords: [String]
    public var disabledKeywords: [String]
    public var pattern: String

    public init(scope: String = "in-memory",
                type: String = "off",
                keywords: [String] = [],
                disabledKeywords: [String] = [],
                pattern: String = "") {
        self.scope = scope
        self.type = type
        self.keywords = keywords
        self.disabledKeywords = disabledKeywords
        self.pattern = pattern
    }

    public static func load(
        defaults: UserDefaults? = UserDefaults(
            suiteName: SharedConstants.appGroup)
    ) -> CaptureFilterSettings {
        CaptureFilterSettings(
            scope: defaults?.string(
                forKey: "orbit.capture.scope") ?? "in-memory",
            type: defaults?.string(
                forKey: "orbit.capture.type") ?? "off",
            keywords: defaults?.stringArray(
                forKey: "orbit.capture.keywords") ?? [],
            disabledKeywords: defaults?.stringArray(
                forKey: "orbit.capture.disabledKeywords") ?? [],
            pattern: defaults?.string(
                forKey: "orbit.capture.pattern") ?? "")
    }

    // 归一化关键词与编译后正则的进程内缓存：设置每
    // 2 秒重读一份新值，但内容不变时判定每连接都
    // 重做 trim+lowercase、pattern 模式更每连接现编译
    // 正则。缓存以原值相等为键（小数组/短串比较廉价），
    // 内容变化自动失效；上限防异常多组设置撑大。
    private static let cacheLock = NSLock()
    private static var keywordCache:
        [[String]: [String]] = [:]
    private static var regexCache:
        [String: NSRegularExpression] = [:]

    static func normalizedKeywords(
        _ list: [String]) -> [String] {
        cacheLock.lock()
        if let cached = keywordCache[list] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()
        let normalized = list.compactMap { keyword -> String? in
            let needle = keyword.trimmingCharacters(
                in: .whitespaces).lowercased()
            return needle.isEmpty ? nil : needle
        }
        cacheLock.lock()
        if keywordCache.count >= 8 { keywordCache.removeAll() }
        keywordCache[list] = normalized
        cacheLock.unlock()
        return normalized
    }

    static func compiledPattern(
        _ text: String) -> NSRegularExpression? {
        cacheLock.lock()
        if let cached = regexCache[text] {
            cacheLock.unlock()
            return cached
        }
        cacheLock.unlock()
        // 嵌套量词灾难回溯防护：捕获 pattern 每
        // 连接判定一次，(a+)+ 类 pattern 可卡死
        // 转发线程（ICU 无匹配超时）。本文件被
        // Widget 单独编入须自包含，检测逻辑与
        // Core/Rewrite.swift RegexSafety 同口径
        // 本地实现（见文件尾 orbitHasNestedQuantifier）。
        guard !orbitHasNestedQuantifier(text),
              let regex = try? NSRegularExpression(
                pattern: text, options: [.caseInsensitive])
        else { return nil }
        cacheLock.lock()
        if regexCache.count >= 8 { regexCache.removeAll() }
        regexCache[text] = regex
        cacheLock.unlock()
        return regex
    }

    /// 记录判定：(是否记录, 是否保留 body 预览)。
    /// featureEnabled 为 /v1/features/capture 开关。
    public func decision(host: String, rule: String,
                         policy: String,
                         alwaysCapture: Bool,
                         featureEnabled: Bool = true)
        -> (record: Bool, includeBody: Bool) {
        if alwaysCapture { return (true, true) }
        guard featureEnabled else { return (false, false) }
        let scopeValue = scope.lowercased()
        if scopeValue == "off" || scopeValue == "none" {
            return (false, false)
        }
        let typeValue = type.lowercased()
        // 快速路径（默认配置）：无禁用词且 type 为
        // 全部记录时不拼 haystack、不 lowercase 三串
        // （此前每连接都拼+转小写再判）。
        if disabledKeywords.isEmpty {
            switch typeValue {
            case "", "off", "all":
                return (true, true)
            case "metadata", "headers":
                return (true, false)
            case "none":
                return (false, false)
            case "keywords", "pattern", "regex":
                break
            default:
                // 未知 type 按全部记录（同下方 default）。
                return (true, true)
            }
        }
        let haystack = (host + " " + rule + " " + policy)
            .lowercased()
        func hits(_ list: [String]) -> Bool {
            Self.normalizedKeywords(list).contains {
                haystack.contains($0)
            }
        }
        if hits(disabledKeywords) { return (false, false) }
        switch typeValue {
        case "", "off", "all":
            return (true, true)
        case "metadata", "headers":
            return (true, false)
        case "keywords":
            return hits(keywords) ? (true, true)
                : (false, false)
        case "pattern", "regex":
            let text = pattern.trimmingCharacters(
                in: .whitespaces)
            guard !text.isEmpty, text.count <= 1024,
                  let regex = Self.compiledPattern(text)
            else { return (false, false) }
            let matched = regex.firstMatch(
                in: haystack,
                range: NSRange(haystack.startIndex...,
                               in: haystack)) != nil
            return matched ? (true, true) : (false, false)
        case "none":
            return (false, false)
        default:
            // 未知 type 不静默丢记录：按全部记录，
            // 与旧存储未消费时的行为一致。
            return (true, true)
        }
    }
}

/// 流量日志共享存储：App Group 容器内 JSON 文件（最多最近 200 条且总字节预算 1MiB，超限淘汰最旧），
/// 另有累计上下行总量。Tunnel 与 App 共用；跨进程读写经
/// SharedFileCoordinator（flock + NSFileCoordinator + 原子写）协调，
/// 追加的「读-改-写」在同一把跨进程锁内完成，避免互相覆盖。
///
/// 写入合并（热路径优化）：append 只入内存待写批（每连接
/// 结束调用一次，此前同步全量读 500 条 JSON→改→双文件
/// 原子写+flock，压在 Relay 收尾线程上）。待写批满 32 条
/// 或 2 秒后在 utility 队列整批落盘；进程内缓存已落盘
/// 记录/总量，落盘时以文件大小+修改时间检测他进程
/// （App 清空/改写）变更，变更则重读后再合并待写批，
/// 不复活已清空记录。代价：进程被强杀时至多丢最近
/// 2 秒/32 条记录与对应总量增量（诊断数据可接受；
/// 隧道正常停止经 flush() 同步落盘不丢）。
/// loadRecords/totals 先 flush 待写批再读文件，
/// 保持读己之写与跨进程最新值。
public enum TrafficStore {
    private static let maxRecords = 200
    /// 记录表总字节预算（估算口径见
    /// TrafficRecord.estimatedByteCount）：此前只有
    /// 200 条条数上限，带 body 预览/头的记录单条
    /// 可达百 KB 量级，200 条即数十 MB 的 JSON
    /// 文件 + 解码常驻 + provider message 快照。
    /// 现条数与字节双闸，超限淘汰最旧；最新一条
    /// 永不因预算被丢（单条超限先瘦身，见
    /// slimmed）。1MiB 约容 200 条元数据记录或
    /// 数十条带 body 记录，诊断够用。
    static let maxRecordsBytes = 1024 * 1024
    /// 待写批字节上限（落盘前内存）：批满条数
    /// 或字节任一即触发/淘汰最旧待写记录。
    static let maxPendingBytes = 256 * 1024

    /// 条数+字节双闸裁剪：保留最新，淘汰最旧；
    /// 单条（最新）超预算时瘦身保留元数据。
    /// 纯函数，供单测与各落盘/读入路径共用。
    static func trimmedToBudget(
        _ records: [TrafficRecord],
        maxCount: Int = maxRecords,
        maxBytes: Int = maxRecordsBytes
    ) -> [TrafficRecord] {
        guard !records.isEmpty else { return records }
        var kept: [TrafficRecord] = []
        kept.reserveCapacity(min(records.count, maxCount))
        var bytes = 0
        for record in records.reversed() {
            if kept.count >= maxCount { break }
            let cost = record.estimatedByteCount
            if !kept.isEmpty, bytes + cost > maxBytes {
                break
            }
            // 最新一条超预算：瘦身后保留，不丢弃。
            let admitted = kept.isEmpty && cost > maxBytes
                ? record.slimmed(toByteLimit: maxBytes)
                : record
            bytes += admitted.estimatedByteCount
            kept.append(admitted)
        }
        return Array(kept.reversed())
    }
    private static let flushBatchSize = 32
    private static let flushInterval: TimeInterval = 2

    private static let containerURL: URL? =
        FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier:
                SharedConstants.appGroup)
    private static var recordsURL: URL? { containerURL?.appendingPathComponent("traffic-records.json") }
    private static var totalsURL: URL? { containerURL?.appendingPathComponent("traffic-totals.json") }

    private struct Totals: Codable { var upload: Int64 = 0; var download: Int64 = 0 }

    /// 待写批与缓存只在 queue 上访问（append 经 lock
    /// 入批后异步投递，调用线程不等 IO）。
    private static let queue = DispatchQueue(
        label: "com.example.orbit.traffic-store", qos: .utility)
    private static let pendingLock = NSLock()
    private static var pending: [TrafficRecord] = []
    /// pending 估算字节增量计数（pendingLock 内维护）：
    /// 此前每条记录入批都 reduce 全批（至多 64 条 ×
    /// 每条十余字段 utf8 计数）判字节闸，连接洪泛时
    /// 是记录路径的固定税。淘汰/清空时同步扣减。
    private static var pendingBytes = 0
    private static var flushScheduled = false
    // 以下只在 queue 上访问。
    private static var cachedRecords: [TrafficRecord]?
    private static var cachedTotals: Totals?
    private static var cachedStamp: Stamp?
    /// capture 开关缓存（2 秒节流读 UserDefaults，
    /// 此前每条记录构造 suite 并查一次）。
    private static var captureEnabled = true
    private static var captureFilters =
        CaptureFilterSettings()
    private static var captureCheckedAt = Date.distantPast

    public static func append(_ record: TrafficRecord) {
        // LocalAPI /v1/features/capture 开关（默认开）+
        // /v1/capture/filters 过滤 + 规则 always-capture
        // 强制记录（见 CaptureFilterSettings 语义）。
        // 关闭/被过滤时不记录请求明细与流量统计。
        pendingLock.lock()
        let now = Date()
        if now.timeIntervalSince(captureCheckedAt) >= 2 {
            captureCheckedAt = now
            let defaults = UserDefaults(
                suiteName: SharedConstants.appGroup)
            captureEnabled = defaults?
                .object(forKey: "orbit.feature.capture")
                as? Bool ?? true
            captureFilters = CaptureFilterSettings.load(
                defaults: defaults)
        }
        let filters = captureFilters
        let enabled = captureEnabled
        pendingLock.unlock()
        // 判定移出 pendingLock：pattern 正则匹配可能
        // 较慢，持锁会串行阻塞所有连接的记录入批。
        // 设置快照与判定间被刷新不影响本条口径。
        let verdict = filters.decision(
            host: record.host, rule: record.rule,
            policy: record.policy,
            alwaysCapture: record.alwaysCapture == true,
            featureEnabled: enabled)
        guard verdict.record else { return }
        var record = record
        if !verdict.includeBody {
            record.requestBodyPreview = nil
            record.responseBodyPreview = nil
            // metadata/headers 模式只记元数据：完整
            // URL（可能带 query 凭据）与头一并剥掉，
            // 方法/状态码保留。
            record.httpURL = nil
            record.httpRequestHeaders = nil
            record.httpResponseHeaders = nil
        }
        pendingLock.lock()
        pending.append(record)
        pendingBytes += record.estimatedByteCount
        if pending.count > 64 {
            // 落盘异常阻塞时丢最旧诊断记录，
            // 防待写批无界积压占扩展内存。
            let drop = pending.count - 64
            pendingBytes -= pending.prefix(drop)
                .reduce(0) { $0 + $1.estimatedByteCount }
            pending.removeFirst(drop)
        }
        // 待写批字节闸：带 body/头的记录数十条
        // 即可达 MB 级，条数闸（64）挡不住。
        // 超限淘汰最旧待写（最新永不丢，单条
        // 超限瘦身），总量增量随淘汰一并放弃
        // （与既有丢最旧口径一致）。
        if pendingBytes > maxPendingBytes {
            pending = trimmedToBudget(
                pending, maxCount: 64,
                maxBytes: maxPendingBytes)
            pendingBytes = pending.reduce(0) {
                $0 + $1.estimatedByteCount
            }
        }
        let shouldFlushNow = pending.count >= flushBatchSize
        let shouldSchedule = !flushScheduled && !shouldFlushNow
        if shouldSchedule { flushScheduled = true }
        pendingLock.unlock()
        if shouldFlushNow {
            queue.async { flushPendingLocked() }
        } else if shouldSchedule {
            queue.asyncAfter(deadline: .now() + flushInterval) {
                pendingLock.lock()
                flushScheduled = false
                pendingLock.unlock()
                flushPendingLocked()
            }
        }
    }

    /// 同步落盘待写批（隧道停止/读取前调用）。
    public static func flush() {
        queue.sync { flushPendingLocked() }
    }

    /// 在 queue 上整批落盘：跨进程锁内检测外部变更、
    /// 合并待写批、双文件原子写。
    private static func flushPendingLocked() {
        pendingLock.lock()
        let batch = pending
        // 批结构体较大，容量不常驻（突发后释放，
        // 稳态每批重新增长到 flushBatchSize 量级）。
        pending.removeAll()
        pendingBytes = 0
        pendingLock.unlock()
        guard !batch.isEmpty else { return }
        SharedFileCoordinator.withLock {
            // 无 App Group：记录只驻进程内存（主 App 经
            // provider message 回拉，见 encodedSnapshot），
            // 绝不按 nil 文件重读把已累计记录清零——
            // 旧实现每批 flush 都丢弃，请求数恒为 0。
            if containerURL == nil {
                var all = cachedRecords ?? []
                all.append(contentsOf: batch.map {
                    var r = $0
                    // 内存模式剥 body 预览封顶占用。
                    r.requestBodyPreview = nil
                    r.responseBodyPreview = nil
                    return r
                })
                all = trimmedToBudget(all)
                var t = cachedTotals ?? Totals()
                for record in batch {
                    t.upload = Self.saturatingAdd(
                        t.upload, record.upload)
                    t.download = Self.saturatingAdd(
                        t.download, record.download)
                }
                cachedRecords = all
                cachedTotals = t
                return
            }
            let stamp = fileStamp()
            if cachedRecords == nil || stamp != cachedStamp {
                cachedRecords = loadRecordsLocked()
                cachedTotals = loadTotalsLocked()
            }
            var all = cachedRecords ?? []
            all.append(contentsOf: batch)
            all = trimmedToBudget(all)
            var t = cachedTotals ?? Totals()
            for record in batch {
                // 饱和相加：累计文件损坏/极端值不让
                // Int64 溢出陷阱。
                t.upload = Self.saturatingAdd(
                    t.upload, record.upload)
                t.download = Self.saturatingAdd(
                    t.download, record.download)
            }
            saveLocked(all, to: recordsURL)
            saveLocked(t, to: totalsURL)
            // 记录表不常驻进程内：200 条多字段记录是
            // 常态大户，落盘后即释放，下批 flush 按
            // 文件重读合并（批间隔 ≥32 条/2 秒，重读
            // 解析 ≤200 条的开销远小于常驻占用）。
            // totals 极小保留，stamp 供外部变更检测。
            cachedRecords = nil
            cachedTotals = t
            cachedStamp = fileStamp()
        }
    }

    /// 两文件大小+修改时间指纹（外部变更检测；
    /// 缺失 size=-1）。元组式结构体比较，免每次
    /// flush/轮询拼字符串。
    struct Stamp: Equatable {
        var recordsSize: Int
        var recordsModified: Double
        var totalsSize: Int
        var totalsModified: Double
    }

    private static func fileStamp() -> Stamp {
        func stamp(_ url: URL?) -> (Int, Double) {
            guard let url,
                  let attrs = try? FileManager.default
                      .attributesOfItem(atPath: url.path),
                  let size = attrs[.size] as? Int,
                  let modified = attrs[.modificationDate]
                      as? Date
            else { return (-1, 0) }
            return (size, modified.timeIntervalSince1970)
        }
        let records = stamp(recordsURL)
        let totals = stamp(totalsURL)
        return Stamp(recordsSize: records.0,
                     recordsModified: records.1,
                     totalsSize: totals.0,
                     totalsModified: totals.1)
    }

    static func saturatingAdd(_ a: Int64, _ b: Int64) -> Int64 {
        let (value, overflow) = a.addingReportingOverflow(b)
        if overflow { return b >= 0 ? Int64.max : Int64.min }
        return value
    }

    /// 内存压力释放：待写批先落盘，再清进程内缓存
    /// （下次落盘按文件戳重读，记录不丢）。
    public static func releaseMemory() {
        flush()
        // 无容器时内存是唯一副本，释放即丢记录，
        // 只清文件戳缓存；有容器才清整表重读。
        guard containerURL != nil else { return }
        queue.sync {
            cachedRecords = nil
            cachedTotals = nil
            cachedStamp = nil
        }
    }

    /// 读路径文件戳缓存：首页/日志页 2~3 秒轮询
    /// 此前每轮 flush + flock + 整文件读 + JSON
    /// 解码至多 200 条记录（带头/body 预览），
    /// totals 再来一遍；无新记录时纯浪费。两文件
    /// 大小+修改时间戳未变直接回进程内缓存（与
    /// flush 路径同一戳口径），只剩两次 stat。
    /// 他进程恰在 stat 后写入的记录下一轮可见。
    /// 在 queue 上调用（与 flush/clear 同序：
    /// queue -> flock，不新增锁序）。
    private static func loadCachedLocked()
        -> (records: [TrafficRecord], totals: Totals) {
        // 无容器：读进程内存（隧道自有记录 / 主 App
        // 回拉合并的快照），不按 nil 文件返回空表。
        if containerURL == nil {
            return (cachedRecords ?? [],
                    cachedTotals ?? Totals())
        }
        let stamp = fileStamp()
        if stamp == cachedStamp,
           let records = cachedRecords,
           let totals = cachedTotals {
            return (records, totals)
        }
        let loaded = SharedFileCoordinator.withLock {
            (records: loadRecordsLocked(),
             totals: loadTotalsLocked())
        }
        cachedRecords = loaded.records
        cachedTotals = loaded.totals
        cachedStamp = stamp
        return loaded
    }

    public static func loadRecords() -> [TrafficRecord] {
        flush()
        return queue.sync { loadCachedLocked().records }
    }

    public static func totals() -> (upload: Int64, download: Int64) {
        flush()
        let t = queue.sync { loadCachedLocked().totals }
        return (t.upload, t.download)
    }

    /// 跨进程快照（无 App Group 兜底通道）：隧道把
    /// 内存记录+累计编码回传主 App，与日志回拉同款。
    public struct Snapshot: Codable {
        public var records: [TrafficRecord]
        public var upload: Int64
        public var download: Int64
    }

    public static func encodedSnapshot() -> Data? {
        flush()
        let snap = queue.sync { () -> Snapshot in
            let loaded = loadCachedLocked()
            return Snapshot(records: loaded.records,
                            upload: loaded.totals.upload,
                            download: loaded.totals.download)
        }
        return try? JSONEncoder().encode(snap)
    }

    public static func decodeSnapshot(
        _ data: Data) -> Snapshot? {
        // 解码前字节门：记录上限 200 条/1MiB 正常远小于
        // 4MB，异常大包不整表解码。
        guard data.count <= 4_000_000 else { return nil }
        return try? JSONDecoder().decode(
            Snapshot.self, from: data)
    }

    /// 主 App 合并隧道回拉快照（隧道为权威源，整表
    /// 替换；仅无容器时用，容器可用走共享文件）。
    public static func ingestRemoteSnapshot(_ snap: Snapshot) {
        queue.sync {
            cachedRecords = trimmedToBudget(snap.records)
            cachedTotals = Totals(upload: snap.upload,
                                  download: snap.download)
        }
    }

    public static func clear() {
        pendingLock.lock()
        pending.removeAll()
        pendingBytes = 0
        pendingLock.unlock()
        queue.sync {
            cachedRecords = nil
            cachedTotals = nil
            cachedStamp = nil
            SharedFileCoordinator.withLock {
                if let u = recordsURL {
                    SharedFileCoordinator.remove(u)
                }
                if let u = totalsURL {
                    SharedFileCoordinator.remove(u)
                }
            }
        }
    }

    // 编解码器复用：以下三函数只在 queue 上调用
    // （flush/loadCached/clear 同序），串行 confinement
    // 保证不并发使用同一实例。
    private static let jsonEncoder = JSONEncoder()
    private static let jsonDecoder = JSONDecoder()

    private static func loadRecordsLocked() -> [TrafficRecord] {
        // 读入先查文件大小：旧版/异常大文件不整表
        // 解码进内存（字节预算 1MiB，JSON 膨胀
        // 余量取 4 倍；超限视为损坏返回空表，
        // 下批落盘覆盖，不自砖转发路径）。
        if let u = recordsURL,
           let size = (try? FileManager.default
               .attributesOfItem(atPath: u.path))?[.size]
               as? Int,
           size > maxRecordsBytes * 4 {
            return []
        }
        guard let u = recordsURL, let data = SharedFileCoordinator.read(u),
              let v = try? jsonDecoder.decode([TrafficRecord].self, from: data) else { return [] }
        return trimmedToBudget(v)
    }
    private static func loadTotalsLocked() -> Totals {
        guard let u = totalsURL, let data = SharedFileCoordinator.read(u),
              let v = try? jsonDecoder.decode(Totals.self, from: data) else { return Totals() }
        return v
    }
    private static func saveLocked<T: Encodable>(_ v: T, to url: URL?) {
        guard let url, let data = try? jsonEncoder.encode(v) else { return }
        SharedFileCoordinator.write(data, to: url)
    }
}

/// App / Tunnel 跨进程共享文件协调。
///
/// 两层保护：
/// 1. App Group 容器内锁文件上的 POSIX flock——跨进程互斥，覆盖
///    「读-改-写」复合操作（流量日志追加、延迟表合并、订阅/规则集/
///    脚本/GeoIP 缓存写入），避免两进程同时写互相覆盖或读到半成品。
/// 2. NSFileCoordinator 协调读写 + 原子写（.atomic 先写临时文件再
///    rename），与系统文件协调机制（iCloud/文件提供者等）兼容。
///
/// 进程内用递归锁保证同一线程嵌套调用（withLock 内再 read/write）
/// 不自死锁；flock 只在最外层获取。锁文件取不到（无 App Group
/// entitlement 等）时退化为仅进程内锁 + 原子写，功能不中断。
public enum SharedFileCoordinator {
    private static let recursiveLock = NSRecursiveLock()
    private static var depth = 0
    private static var lockFD: Int32 = -1

    private static var lockFileURL: URL? {
        let base = FileManager.default.containerURL(
                forSecurityApplicationGroupIdentifier:
                    SharedConstants.appGroup)
            ?? FileManager.default.urls(for: .cachesDirectory,
                                        in: .userDomainMask).first
        return base?.appendingPathComponent(".orbit-shared.lock")
    }

    /// 在跨进程互斥下执行 body（可嵌套）。
    public static func withLock<T>(_ body: () throws -> T) rethrows -> T {
        recursiveLock.lock()
        defer { recursiveLock.unlock() }
        if depth == 0 { acquireFlock() }
        depth += 1
        defer {
            depth -= 1
            if depth == 0 { releaseFlock() }
        }
        return try body()
    }

    private static func acquireFlock() {
        guard let url = lockFileURL else { return }
        try? FileManager.default.createDirectory(
            at: url.deletingLastPathComponent(),
            withIntermediateDirectories: true)
        let fd = open(url.path, O_CREAT | O_RDWR, 0o644)
        guard fd >= 0 else { return }
        // 非阻塞 + 250ms 超时：另一进程持锁做大
        // 写入/轮转时，阻塞 flock 会把主线程（日志
        // error/流量刷新）拖到黑屏看门狗。超时后
        // 无 flock 继续（原子写仍保文件完整，读改
        // 写竞态窗口极小），好过整 App 卡死。
        let deadline = Date().addingTimeInterval(0.25)
        while true {
            if flock(fd, LOCK_EX | LOCK_NB) == 0 {
                lockFD = fd
                return
            }
            if errno != EWOULDBLOCK || Date() >= deadline {
                close(fd)
                return
            }
            usleep(5_000)
        }
    }

    private static func releaseFlock() {
        guard lockFD >= 0 else { return }
        flock(lockFD, LOCK_UN)
        close(lockFD)
        lockFD = -1
    }

    /// 协调读；文件不存在/不可读返回 nil。
    public static func read(_ url: URL) -> Data? {
        withLock {
            var result: Data?
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                readingItemAt: url, options: .withoutChanges,
                error: &coordError) { actual in
                result = try? Data(contentsOf: actual)
            }
            if coordError != nil {
                // 协调失败（沙盒/容器异常）时退回直读，仍有 flock 保护。
                result = try? Data(contentsOf: url)
            }
            return result
        }
    }

    /// 协调写（原子写）；成功返回 true。
    @discardableResult
    public static func write(_ data: Data, to url: URL) -> Bool {
        withLock {
            try? FileManager.default.createDirectory(
                at: url.deletingLastPathComponent(),
                withIntermediateDirectories: true)
            var ok = false
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                writingItemAt: url, options: .forReplacing,
                error: &coordError) { actual in
                ok = (try? data.write(to: actual, options: .atomic)) != nil
            }
            if coordError != nil || !ok {
                ok = (try? data.write(to: url, options: .atomic)) != nil
            }
            return ok
        }
    }

    /// 协调删除（不存在视为成功）。
    public static func remove(_ url: URL) {
        withLock {
            var coordError: NSError?
            NSFileCoordinator().coordinate(
                writingItemAt: url, options: .forDeleting,
                error: &coordError) { actual in
                try? FileManager.default.removeItem(at: actual)
            }
            if coordError != nil {
                try? FileManager.default.removeItem(at: url)
            }
        }
    }
}

/// 嵌套量词检测（组内已有量词、组外再加量词，
/// 如 (a+)+）：与 Core/Rewrite.swift 的
/// RegexSafety.hasNestedQuantifier 同口径。
/// 本文件被 Widget target 单独编入、必须自包含，
/// 故本地复制一份而非引用 Rewrite。
func orbitHasNestedQuantifier(_ pattern: String) -> Bool {
    let chars = Array(pattern)
    var stack: [Bool] = []
    var i = 0
    var inClass = false
    func markQuantifier() {
        if !stack.isEmpty { stack[stack.count - 1] = true }
    }
    func isQuantifierBrace(at start: Int) -> Bool {
        var j = start + 1
        var sawDigit = false
        while j < chars.count, chars[j].isNumber {
            sawDigit = true; j += 1
        }
        guard sawDigit else { return false }
        if j < chars.count, chars[j] == "," {
            j += 1
            while j < chars.count, chars[j].isNumber { j += 1 }
        }
        return j < chars.count && chars[j] == "}"
    }
    while i < chars.count {
        let c = chars[i]
        if c == "\\" { i += 2; continue }
        if inClass {
            if c == "]" { inClass = false }
            i += 1
            continue
        }
        switch c {
        case "[":
            inClass = true
            i += 1
            if i < chars.count, chars[i] == "^" { i += 1 }
            if i < chars.count, chars[i] == "]" { i += 1 }
        case "(":
            stack.append(false)
            i += 1
            if i < chars.count, chars[i] == "?" {
                i += 1
                while i < chars.count,
                      ":!<>PabcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789_-"
                        .contains(chars[i]) {
                    if chars[i] == ">" { i += 1; break }
                    i += 1
                }
            }
        case ")":
            let innerHadQuantifier = stack.popLast() ?? false
            i += 1
            if i < chars.count,
               chars[i] == "+" || chars[i] == "*"
                || (chars[i] == "{"
                    && isQuantifierBrace(at: i)) {
                if innerHadQuantifier { return true }
                markQuantifier()
                i += 1
                if i < chars.count, chars[i] == "?" { i += 1 }
            }
        case "+", "*":
            markQuantifier()
            i += 1
            if i < chars.count, chars[i] == "?" { i += 1 }
        case "{":
            if isQuantifierBrace(at: i) {
                markQuantifier()
                while i < chars.count, chars[i] != "}" { i += 1 }
                i += 1
                if i < chars.count, chars[i] == "?" { i += 1 }
            } else {
                i += 1
            }
        default:
            i += 1
        }
    }
    return false
}
