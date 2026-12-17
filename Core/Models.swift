import Foundation

// MARK: - 模型层（App 与 Tunnel 扩展共享）

/// 单个代理节点：direct / reject / http / https / socks5 / ss / trojan / vless。
/// 协议专有参数放 options：ss 的 encrypt-method；trojan 的 sni、skip-cert-verify；
/// vless 的 uuid、sni、ws、ws-path、ws-headers、tls、flow。
public struct ProxyNode: Codable, Identifiable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case direct, reject, http, https, socks5, ss, trojan, vless
    }
    public var id: String { name }
    public let name: String
    public let kind: Kind
    public let host: String?
    public let port: Int?
    public let username: String?
    public let password: String?
    public let options: [String: String]

    public init(name: String, kind: Kind, host: String? = nil, port: Int? = nil,
                username: String? = nil, password: String? = nil,
                options: [String: String] = [:]) {
        self.name = name; self.kind = kind; self.host = host
        self.port = port; self.username = username; self.password = password
        self.options = options
    }
    public func option(_ key: String) -> String? { options[key] }
    public func boolOption(_ key: String) -> Bool {
        ["true", "1", "yes"].contains((options[key] ?? "").lowercased())
    }
    public static let direct = ProxyNode(name: "DIRECT", kind: .direct)
    public static let reject = ProxyNode(name: "REJECT", kind: .reject)
}

/// 策略组：select（手动）/ url-test（测速选优）/ fallback（故障转移）。
/// policyPath 非空时成员节点由远程订阅拉取（见 RemoteResources）。
public struct ProxyGroup: Codable, Identifiable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case select
        case urlTest = "url-test"
        case fallback
    }
    public var id: String { name }
    public let name: String
    public let kind: Kind
    public let members: [String]          // 节点名或其它策略组名
    public var selected: String?          // select 组的当前选择
    public let testURL: String?
    public let interval: Int?
    public let policyPath: String?
    public let timeout: Int?        // 测速超时（秒）
    public let tolerance: Int?      // url-test 容差（毫秒）
    public let updateInterval: Int? // policy-path 订阅刷新间隔（秒），与测速 interval 独立

    public init(name: String, kind: Kind, members: [String], selected: String? = nil,
                testURL: String? = nil, interval: Int? = nil, policyPath: String? = nil,
                timeout: Int? = nil, tolerance: Int? = nil,
                updateInterval: Int? = nil) {
        self.name = name; self.kind = kind; self.members = members
        self.selected = selected; self.testURL = testURL; self.interval = interval
        self.policyPath = policyPath; self.timeout = timeout; self.tolerance = tolerance
        self.updateInterval = updateInterval
    }
}

/// 一条规则。type 例如 DOMAIN / DOMAIN-SUFFIX / IP-CIDR / FINAL。
public struct Rule: Codable, Identifiable, Equatable, Sendable {
    public var id: String { raw }
    public let type: String
    public let value: String              // FINAL 时为空
    public let policy: String             // 策略名：DIRECT / REJECT / 节点名 / 策略组名
    public let raw: String
    public let options: [String: String]  // 如 RULE-SET 的 update-interval；标志位存 "true"

    public init(type: String, value: String, policy: String, raw: String,
                options: [String: String] = [:]) {
        self.type = type; self.value = value; self.policy = policy; self.raw = raw
        self.options = options
    }
}

/// [MITM] 段：hostname 为需解密的域名模式（支持 *.example.com 与 - 排除项），
/// 其余键（ca-passphrase / ca-p12 / skip-server-cert-verify 等）原样存 options。
public struct MITMConfig: Codable, Equatable, Sendable {
    public var enabled: Bool = false
    public var hostnames: [String] = []
    public var options: [String: String] = [:]
    public init() {}
}

/// [URL Rewrite] 一行：pattern replacement action（302/307/reject/reject-200 等）。
public struct URLRewriteRule: Codable, Identifiable, Equatable, Sendable {
    public var id: String { raw }
    public let pattern: String
    public let replacement: String
    public let action: String
    public let raw: String
    public init(pattern: String, replacement: String, action: String, raw: String) {
        self.pattern = pattern; self.replacement = replacement
        self.action = action; self.raw = raw
    }
}

/// [Header Rewrite] 一行：
/// http-request <url-pattern> header-add|header-del|header-replace <name> [value]
public struct HeaderRewriteRule: Codable, Identifiable, Equatable, Sendable {
    public var id: String { raw }
    public let phase: String       // http-request / http-response
    public let pattern: String     // URL 正则
    public let operation: String   // header-add / header-del / header-replace
    public let headerName: String
    public let headerValue: String?
    public let raw: String
    public init(phase: String, pattern: String, operation: String,
                headerName: String, headerValue: String?, raw: String) {
        self.phase = phase; self.pattern = pattern; self.operation = operation
        self.headerName = headerName; self.headerValue = headerValue; self.raw = raw
    }
}

/// [Script] 一行：name = type=http-request, pattern=..., script-path=..., requires-body=true
/// cron 类型用 cronexp=...（五段 cron 表达式）。其余参数存 options。
public struct ScriptRule: Codable, Identifiable, Equatable, Sendable {
    public var id: String { name }
    public let name: String
    public let type: String        // http-request / http-response / cron / generic
    public let pattern: String?
    public let scriptPath: String?
    public let requiresBody: Bool
    public let cronExpression: String?
    public let options: [String: String]
    public let raw: String
    public init(name: String, type: String, pattern: String?, scriptPath: String?,
                requiresBody: Bool, cronExpression: String?,
                options: [String: String], raw: String) {
        self.name = name; self.type = type; self.pattern = pattern
        self.scriptPath = scriptPath; self.requiresBody = requiresBody
        self.cronExpression = cronExpression; self.options = options; self.raw = raw
    }
}

/// 一份完整配置（对应一个 Surge profile）。
public struct Profile: Codable, Equatable, Sendable {
    public var general: [String: String] = [:]
    public var proxies: [ProxyNode] = []
    public var groups: [ProxyGroup] = []
    public var rules: [Rule] = []
    public var mitm = MITMConfig()
    public var urlRewrites: [URLRewriteRule] = []
    public var headerRewrites: [HeaderRewriteRule] = []
    public var scripts: [ScriptRule] = []

    public init() {}

    public func proxy(named name: String) -> ProxyNode? {
        if name == "DIRECT" { return .direct }
        if name == "REJECT" { return .reject }
        return proxies.first { $0.name == name }
    }
    public func group(named name: String) -> ProxyGroup? {
        groups.first { $0.name == name }
    }
}

/// 解析/校验时收集的问题（不中断解析，汇总报告）。
public struct ProfileIssue: Equatable, Sendable {
    public enum Level: Sendable { case warning, error }
    public let level: Level
    public let line: Int
    public let message: String
    public init(level: Level, line: Int, message: String) {
        self.level = level; self.line = line; self.message = message
    }
}
