import Foundation

// MARK: - 模型层（App 与 Tunnel 扩展共享）

/// 单个代理节点。MVP 支持 direct / reject / http / https / socks5。
public struct ProxyNode: Codable, Identifiable, Equatable {
    public enum Kind: String, Codable {
        case direct, reject, http, https, socks5
    }
    public var id: String { name }
    public let name: String
    public let kind: Kind
    public let host: String?
    public let port: Int?
    public let username: String?
    public let password: String?

    public init(name: String, kind: Kind, host: String? = nil, port: Int? = nil,
                username: String? = nil, password: String? = nil) {
        self.name = name; self.kind = kind; self.host = host
        self.port = port; self.username = username; self.password = password
    }
    public static let direct = ProxyNode(name: "DIRECT", kind: .direct)
    public static let reject = ProxyNode(name: "REJECT", kind: .reject)
}

/// 策略组：select（手动）/ url-test（测速选优，MVP 先取第一个可用）/ fallback（故障转移，MVP 同上）。
public struct ProxyGroup: Codable, Identifiable, Equatable {
    public enum Kind: String, Codable {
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

    public init(name: String, kind: Kind, members: [String], selected: String? = nil,
                testURL: String? = nil, interval: Int? = nil) {
        self.name = name; self.kind = kind; self.members = members
        self.selected = selected; self.testURL = testURL; self.interval = interval
    }
}

/// 一条规则。type 例如 DOMAIN / DOMAIN-SUFFIX / IP-CIDR / FINAL。
public struct Rule: Codable, Identifiable, Equatable {
    public var id: String { raw }
    public let type: String
    public let value: String              // FINAL 时为空
    public let policy: String             // 策略名：DIRECT / REJECT / 节点名 / 策略组名
    public let raw: String

    public init(type: String, value: String, policy: String, raw: String) {
        self.type = type; self.value = value; self.policy = policy; self.raw = raw
    }
}

/// 一份完整配置（对应一个 Surge profile）。
public struct Profile: Codable, Equatable {
    public var general: [String: String] = [:]
    public var proxies: [ProxyNode] = []
    public var groups: [ProxyGroup] = []
    public var rules: [Rule] = []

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
public struct ProfileIssue: Equatable {
    public enum Level { case warning, error }
    public let level: Level
    public let line: Int
    public let message: String
    public init(level: Level, line: Int, message: String) {
        self.level = level; self.line = line; self.message = message
    }
}
