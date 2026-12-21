import Foundation

// MARK: - 模型层（App 与 Tunnel 扩展共享）

/// 单个代理节点：direct / reject / http / https / socks5 / ss / trojan /
/// vless / vmess / hysteria2 / tuic / snell / wireguard /
/// tailscale / trusttunnel（后六者为 Rust 协议，见 RustProtocols）。
/// 协议专有参数放 options：ss 的 encrypt-method；trojan 的 sni、skip-cert-verify；
/// vless 的 uuid、sni、ws、ws-path、ws-headers、tls、flow。
public struct ProxyNode: Codable, Identifiable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case direct, reject, http, https, socks5, ss, trojan, vless, vmess, hysteria2, tuic, snell, wireguard, tailscale, trusttunnel
        // Surge 手册其余协议（2026-12 手册审计补齐）：
        case socks5TLS = "socks5-tls"
        case h2Connect = "h2-connect"
        case anytls, ssh, masque
        // Pipe 手册协议（导入兼容）：
        case ssr, naive, shadowquic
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
        Self.isTruthyOption(options[key])
    }

    /// 布尔参数真值集（手册 true/1/yes/on；false/0/no/off
    /// 及其余值均为假）。节点与策略组共用，避免口径漂移。
    public static func isTruthyOption(_ raw: String?) -> Bool {
        ["true", "1", "yes", "on"].contains(
            (raw ?? "").trimmingCharacters(in: .whitespaces)
                .lowercased())
    }
    public static let direct = ProxyNode(name: "DIRECT", kind: .direct)
    public static let reject = ProxyNode(name: "REJECT", kind: .reject)
    /// 内置策略 CELLULAR：直连但优先蜂窝，蜂窝不可用/
    /// 建连失败时回退 Wi-Fi（interface=cellular +
    /// allow-other-interface=true 的偏好语义，见
    /// NetworkInterfacePolicy.interfacePreference）。
    public static let cellular = ProxyNode(
        name: "CELLULAR", kind: .direct,
        options: ["interface": "cellular",
                  "allow-other-interface": "true"])
    /// Surge 内置 CELLULAR-ONLY：只走蜂窝，无蜂窝即失败
    /// （interface=cellular 且不允许其它接口兜底）。
    public static let cellularOnly = ProxyNode(
        name: "CELLULAR-ONLY", kind: .direct,
        options: ["interface": "cellular",
                  "allow-other-interface": "false"])
    /// Surge 内置 HYBRID：Wi-Fi 与蜂窝始终并用
    /// （hybrid=on，Multipath interactive）。
    public static let hybrid = ProxyNode(
        name: "HYBRID", kind: .direct,
        options: ["hybrid": "on"])
    /// Surge 内置 NO-HYBRID：不用蜂窝并用
    /// （hybrid=off 覆盖 all-hybrid/wifi-assist 全局设置，
    /// 见 Upstream.applyGenericParams）。
    public static let noHybrid = ProxyNode(
        name: "NO-HYBRID", kind: .direct,
        options: ["hybrid": "off"])
}

/// 策略组：select（手动）/ url-test（测速选优）/ fallback（故障转移）/
/// load-balance（在可用成员间轮询分发）/ smart（按延迟加权近似 Surge
/// Smart 的选优语义）/ subnet（按网络条件选成员，ssid 为旧别名）。
/// policyPath 非空时成员节点由远程订阅拉取（见 RemoteResources）。
public struct ProxyGroup: Codable, Identifiable, Equatable, Sendable {
    public enum Kind: String, Codable, Sendable {
        case select
        case urlTest = "url-test"
        case fallback
        case loadBalance = "load-balance"
        case smart
        case subnet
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
    /// 组级其它参数原样保留：load-balance 的 persistent、smart 的
    /// policy-regex-filter 等；未知键不丢弃，校验时按需提示。
    public let options: [String: String]
    /// subnet 组的条件 -> 策略名，如 default / TYPE:CELLULAR /
    /// SSID:Home。iOS 无法可靠取得 SSID/BSSID（需定位与 entitlement），
    /// 运行时仅 TYPE 与 default 可判定，其余条件不命中并在校验中警告。
    public let conditions: [String: String]
    /// subnet 条件声明顺序（手册：按声明序首命中）。
    /// conditions 字典本身无序，故另存顺序；旧存档无此键
    /// 解码为 []，运行时回退字典序（见 RuleEngine）。
    public let conditionOrder: [String]

    public init(name: String, kind: Kind, members: [String], selected: String? = nil,
                testURL: String? = nil, interval: Int? = nil, policyPath: String? = nil,
                timeout: Int? = nil, tolerance: Int? = nil,
                updateInterval: Int? = nil,
                options: [String: String] = [:],
                conditions: [String: String] = [:],
                conditionOrder: [String] = []) {
        self.name = name; self.kind = kind; self.members = members
        self.selected = selected; self.testURL = testURL; self.interval = interval
        self.policyPath = policyPath; self.timeout = timeout; self.tolerance = tolerance
        self.updateInterval = updateInterval
        self.options = options
        self.conditions = conditions
        self.conditionOrder = conditionOrder
    }

    private enum CodingKeys: String, CodingKey {
        case name, kind, members, selected, testURL, interval
        case policyPath, timeout, tolerance, updateInterval
        case options, conditions, conditionOrder
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        name = try c.decode(String.self, forKey: .name)
        kind = try c.decode(Kind.self, forKey: .kind)
        members = try c.decode([String].self, forKey: .members)
        selected = try c.decodeIfPresent(String.self,
                                         forKey: .selected)
        testURL = try c.decodeIfPresent(String.self,
                                        forKey: .testURL)
        interval = try c.decodeIfPresent(Int.self,
                                         forKey: .interval)
        policyPath = try c.decodeIfPresent(String.self,
                                           forKey: .policyPath)
        timeout = try c.decodeIfPresent(Int.self,
                                        forKey: .timeout)
        tolerance = try c.decodeIfPresent(Int.self,
                                          forKey: .tolerance)
        updateInterval = try c.decodeIfPresent(
            Int.self, forKey: .updateInterval)
        options = try c.decodeIfPresent(
            [String: String].self, forKey: .options) ?? [:]
        conditions = try c.decodeIfPresent(
            [String: String].self, forKey: .conditions) ?? [:]
        conditionOrder = try c.decodeIfPresent(
            [String].self, forKey: .conditionOrder) ?? []
    }

    public func boolOption(_ key: String) -> Bool {
        ProxyNode.isTruthyOption(options[key])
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
    /// AND / OR / NOT 逻辑规则的子规则（无 policy，policy 字段为空）。
    /// 普通规则为空数组。嵌套深度由解析器限制（最多 10 层）。
    public let subrules: [Rule]

    public init(type: String, value: String, policy: String, raw: String,
                options: [String: String] = [:], subrules: [Rule] = []) {
        self.type = type; self.value = value; self.policy = policy; self.raw = raw
        self.options = options
        self.subrules = subrules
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
    /// header-replace-regex 的替换模板（headerValue 为查找正则）。
    public let replaceTemplate: String?
    public let raw: String
    public init(phase: String, pattern: String, operation: String,
                headerName: String, headerValue: String?,
                replaceTemplate: String? = nil, raw: String) {
        self.phase = phase; self.pattern = pattern; self.operation = operation
        self.headerName = headerName; self.headerValue = headerValue
        self.replaceTemplate = replaceTemplate; self.raw = raw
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

/// [Host] 本地 DNS 映射一行：pattern = value。
/// value 可为固定 IP、别名域名、server:<dns>（指定上游）、
/// script:<name>（DNS 脚本）。pattern 支持 * / ? 通配全串匹配。
public struct HostMapping: Codable, Identifiable, Equatable, Sendable {
    public var id: String { raw }
    public let pattern: String
    public let value: String
    public let raw: String
    public init(pattern: String, value: String, raw: String) {
        self.pattern = pattern; self.value = value; self.raw = raw
    }
}

/// [Map Local] 一行：URL 正则 + data-type/data/status-code/headers。
/// 命中后不发上游，直接以本地数据合成响应（普通 HTTP 与 MITM 路径）。
public struct MapLocalRule: Codable, Identifiable, Equatable, Sendable {
    public var id: String { raw }
    public let pattern: String
    public let dataType: String       // text / tiny-gif / base64 / file
    public let data: String?
    public let statusCode: Int
    public let headers: [String: String]
    /// 远程 file 的重拉间隔秒（nil/0 默认 86400，负值禁用
    /// 自动更新）；本地文件/其它 data-type 无效（手册）。
    public let updateInterval: Int?
    public let raw: String
    public init(pattern: String, dataType: String, data: String?,
                statusCode: Int, headers: [String: String],
                updateInterval: Int? = nil, raw: String) {
        self.pattern = pattern; self.dataType = dataType; self.data = data
        self.statusCode = statusCode; self.headers = headers
        self.updateInterval = updateInterval; self.raw = raw
    }
}

/// [Body Rewrite] 一行：阶段 + URL 正则 + 一组或多组
/// 「查找正则 替换文本」（替换支持 $1 捕获引用）。
/// jq 变体（http-request-jq / http-response-jq）phase 原样保留，
/// 引擎仅实现常用 jq 子集，见 Rewrite.swift 说明。
public struct BodyRewriteRule: Codable, Identifiable, Equatable, Sendable {
    public var id: String { raw }
    public let phase: String          // http-request / http-response / *-jq
    public let pattern: String
    public let replacements: [BodyReplacement]
    public let raw: String
    public init(phase: String, pattern: String,
                replacements: [BodyReplacement], raw: String) {
        self.phase = phase; self.pattern = pattern
        self.replacements = replacements; self.raw = raw
    }
}

public struct BodyReplacement: Codable, Equatable, Sendable {
    public let find: String
    public let replace: String
    public init(find: String, replace: String) {
        self.find = find; self.replace = replace
    }
}

/// [Panel] 信息面板一行：静态 title/content/style，或 script-name
/// 指向 type=generic 脚本动态生成；update-interval 为自动刷新秒数。
public struct PanelRule: Codable, Identifiable, Equatable, Sendable {
    public var id: String { name }
    public let name: String
    public let title: String?
    public let content: String?
    public let style: String?
    public let scriptName: String?
    public let updateInterval: Int?
    public let options: [String: String]
    public let raw: String
    public init(name: String, title: String?, content: String?,
                style: String?, scriptName: String?,
                updateInterval: Int?, options: [String: String],
                raw: String) {
        self.name = name; self.title = title; self.content = content
        self.style = style; self.scriptName = scriptName
        self.updateInterval = updateInterval; self.options = options
        self.raw = raw
    }
}

/// [WireGuard <name>] 段：private-key/self-ip/mtu/dns-server
/// 等存 options（键小写），每个 peer=(...) 存一字典
/// （public-key/preshared-key/allowed-ips/endpoint/keepalive/
/// client-id）。解析后由 SurgeParser 把段内容并入引用它的
/// wireguard 节点 options（wg-* 前缀），运行时不依赖本结构。
public struct WireGuardSection: Codable, Equatable, Sendable {
    public let name: String
    public var options: [String: String]
    public var peers: [[String: String]]
    public init(name: String, options: [String: String] = [:],
                peers: [[String: String]] = []) {
        self.name = name; self.options = options; self.peers = peers
    }
}

/// [Tailscale <name>] 段：auth-key/control-url/hostname/
/// accept-routes/exit-node 等存 options（键小写）。解析后由
/// SurgeParser 把段内容并入引用它的 tailscale 节点 options
/// （ts-* 前缀），运行时不依赖本结构。
public struct TailscaleSection: Codable, Equatable, Sendable {
    public let name: String
    public var options: [String: String]
    public init(name: String, options: [String: String] = [:]) {
        self.name = name; self.options = options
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
    public var hosts: [HostMapping] = []
    public var mapLocals: [MapLocalRule] = []
    public var bodyRewrites: [BodyRewriteRule] = []
    public var panels: [PanelRule] = []
    public var ipRewrites: [IPRewriteRule] = []
    public var keystore: [String: String] = [:]
    public var ssidSettings: [String: String] = [:]
    public var wireguardSections: [WireGuardSection] = []
    public var tailscaleSections: [TailscaleSection] = []
    /// [Ruleset <name>] 内联规则集（Surge/Pipe）：name -> 子规则
    /// （无 policy，policy 字段为空；可嵌套 RULE-SET/DOMAIN-SET）。
    public var rulesetSections: [String: [Rule]] = [:]
    /// [Testing] 吞吐测试参数（download-url 等，键小写）。
    public var testing: [String: String] = [:]
    /// [Port Forwarding] 行（原文保留，见 PortForwardingRule）。
    public var portForwardings: [PortForwardingRule] = []
    /// 未识别段落原文（手册：原样保留不报错；结构化编辑不触碰）。
    public var unknownSections: [String: [String]] = [:]
    /// [Ponte]/[DHCP]/[Snell Server]/[MTProto] 段键值
    /// （平台/服务端限制见校验警告，原文保留不丢）。
    public var serverSections: [String: [String: String]] = [:]

    public init() {}

    public func proxy(named name: String) -> ProxyNode? {
        // 内置策略名大小写不敏感（Surge 手册）：规则/组里写
        // direct / reject / cellular 与大写等价。此前精确匹配
        // 大写，小写 reject 查不到节点又查不到组，resolve
        // 兜底成 DIRECT——拒绝规则被静默放行直连。
        switch name.uppercased() {
        case "DIRECT": return .direct
        case "REJECT": return .reject
        case "CELLULAR": return .cellular
        case "CELLULAR-ONLY": return .cellularOnly
        case "HYBRID": return .hybrid
        case "NO-HYBRID": return .noHybrid
        default: return proxies.first { $0.name == name }
        }
    }
    public func group(named name: String) -> ProxyGroup? {
        groups.first { $0.name == name }
    }

    /// [SSID Setting] 命中当前网络的参数覆盖。
    /// 行形如 `SSID:MyHome suspend=true`、
    /// `SSID:MyHome dns-server=8.8.8.8,encrypted-dns-server=off`、
    /// `TYPE:CELLULAR dns-server=1.1.1.1`；旧写法
    /// `MyHome = suspend=true`（键为裸 SSID 名）同样支持。
    /// dns-server 值本身含逗号：无 `=` 的片段续接到上一参数。
    public func ssidSettingParameters(ssid: String?,
                                      bssid: String?,
                                      networkType: String?,
                                      router: String? = nil)
        -> [String: String] {
        var result: [String: String] = [:]
        // 字典无序：按 key 排序求值保证多条同时命中时
        // 结果确定（后者覆盖前者）；手册建议每网络一条。
        for (key, value) in ssidSettings.sorted(by: { $0.key < $1.key }) {
            guard Self.subnetSettingMatches(
                key, ssid: ssid, bssid: bssid,
                networkType: networkType, router: router)
            else { continue }
            var lastKey: String?
            for part in value.split(separator: ",") {
                let piece = part.trimmingCharacters(in: .whitespaces)
                if let eq = piece.firstIndex(of: "=") {
                    let k = piece[..<eq]
                        .trimmingCharacters(in: .whitespaces)
                        .lowercased()
                    let v = piece[piece.index(after: eq)...]
                        .trimmingCharacters(in: .whitespaces)
                    result[k] = v
                    lastKey = k
                } else if let lastKey, !piece.isEmpty {
                    result[lastKey] = (result[lastKey] ?? "")
                        + "," + piece
                }
            }
        }
        return result
    }

    /// [SSID Setting] 子网表达式（手册 Subnet Expressions）：
    /// SSID:<值> 大小写敏感、支持 */? 通配；BSSID: 大小写
    /// 不敏感通配；ROUTER:<ip> 精确；TYPE:WIFI/WIRED/CELLULAR；
    /// MCCMNC 无公开 API 不命中；裸值旧形：含通配按 SSID
    /// 通配，否则 SSID 精确（大小写敏感）/BSSID 不敏感/
    /// ROUTER 精确任一命中。快照字段 nil 时不命中。
    public static func subnetSettingMatches(
        _ expression: String, ssid: String?, bssid: String?,
        networkType: String?, router: String? = nil) -> Bool {
        let text = expression.trimmingCharacters(in: .whitespaces)
        guard !text.isEmpty else { return false }
        if let colon = text.firstIndex(of: ":") {
            let kind = text[..<colon].uppercased()
            let value = String(text[text.index(after: colon)...])
                .trimmingCharacters(in: .whitespaces)
            if ["SSID", "BSSID", "ROUTER", "TYPE", "MCCMNC"]
                .contains(kind) {
                guard !value.isEmpty else { return false }
                switch kind {
                case "SSID":
                    guard let ssid else { return false }
                    return wildcardMatch(pattern: value, value: ssid,
                                         caseSensitive: true)
                case "BSSID":
                    guard let bssid else { return false }
                    return wildcardMatch(pattern: value, value: bssid,
                                         caseSensitive: false)
                case "ROUTER":
                    guard let router else { return false }
                    return router.caseInsensitiveCompare(value)
                        == .orderedSame
                case "TYPE":
                    guard let networkType else { return false }
                    let wanted = value.uppercased() == "WI-FI"
                        ? "WIFI" : value.uppercased()
                    return networkType.uppercased() == wanted
                default:
                    return false   // MCCMNC 无公开 API
                }
            }
        }
        // 裸值旧形。
        if text.contains("*") || text.contains("?") {
            guard let ssid else { return false }
            return wildcardMatch(pattern: text, value: ssid,
                                 caseSensitive: true)
        }
        if let ssid, ssid == text { return true }
        if let bssid,
           bssid.caseInsensitiveCompare(text) == .orderedSame {
            return true
        }
        if let router,
           router.caseInsensitiveCompare(text) == .orderedSame {
            return true
        }
        return false
    }

    /// */? 全串通配（* 任意长、? 单字符），迭代 DP 防回溯爆炸。
    static func wildcardMatch(pattern: String, value: String,
                              caseSensitive: Bool) -> Bool {
        let p = Array(caseSensitive ? pattern : pattern.lowercased())
        let v = Array(caseSensitive ? value : value.lowercased())
        var prev = [Bool](repeating: false, count: v.count + 1)
        prev[0] = true
        for pc in p {
            var cur = [Bool](repeating: false, count: v.count + 1)
            cur[0] = pc == "*" && prev[0]
            for j in 1...max(v.count, 1) where j <= v.count {
                if pc == "*" {
                    cur[j] = prev[j] || cur[j - 1]
                } else if pc == "?" || pc == v[j - 1] {
                    cur[j] = prev[j - 1]
                }
            }
            prev = cur
        }
        return prev[v.count]
    }

    /// [General] 叠加 [SSID Setting] 命中参数后的生效值
    /// （dns-server / encrypted-dns-server=off 等）。
    public func effectiveGeneral(ssid: String?, bssid: String?,
                                 networkType: String?,
                                 router: String? = nil)
        -> [String: String] {
        var general = self.general
        for (key, value) in ssidSettingParameters(
            ssid: ssid, bssid: bssid, networkType: networkType,
            router: router)
        where key != "suspend" {
            general[key] = value
        }
        return general
    }

    public func isSuspended(ssid: String?, bssid: String?,
                            networkType: String?,
                            router: String? = nil) -> Bool {
        ProxyNode.isTruthyOption(
            ssidSettingParameters(ssid: ssid, bssid: bssid,
                                  networkType: networkType,
                                  router: router)["suspend"])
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

/// [IP Rewrite]：手册语义为 `CIDR/IP = reject|drop|reflect`
/// （reflect 已移除，接受但无效果、继续匹配下一行），
/// 在 VIF 入口 IP 层首命中。旧 Orbit 扩展形
/// `from = to`（目标 IP 改写）保留兼容，action=.rewrite。
public struct IPRewriteRule: Codable, Equatable, Sendable {
    public enum Action: String, Codable, Sendable {
        case reject, drop, reflect, rewrite
    }
    public var from: String
    public var to: String
    public var action: Action
    public init(from: String, to: String,
                action: Action = .rewrite) {
        self.from = from; self.to = to; self.action = action
    }
    private enum CodingKeys: String, CodingKey {
        case from, to, action
    }
    public init(from decoder: Decoder) throws {
        let c = try decoder.container(keyedBy: CodingKeys.self)
        from = try c.decode(String.self, forKey: .from)
        to = try c.decode(String.self, forKey: .to)
        action = try c.decodeIfPresent(Action.self, forKey: .action)
            ?? .rewrite
    }
    /// 目标 IP 是否命中本行（CIDR 或单 IP，v4/v6；单 IP 按
    /// 解析后字节比较，IPv6 压缩/展开写法等价）。
    public func matches(ip: String) -> Bool {
        RuleEngine.ipOrCIDRContains(network: from, ip: ip)
    }
    /// 首命中决策：reject/drop 返回动作，reflect 跳过继续。
    public static func decision(
        rules: [IPRewriteRule], ip: String) -> Action? {
        for rule in rules where rule.matches(ip: ip) {
            switch rule.action {
            case .reject, .drop: return rule.action
            case .reflect, .rewrite: continue
            }
        }
        return nil
    }
}

/// [Port Forwarding] 一行：`listen = target` 或 Surge 形
/// `name = listen-address:port, target-address:port[, policy]`。
/// 原文保留，解析字段供 Tunnel 监听转发使用。
public struct PortForwardingRule: Codable, Equatable, Sendable {
    public var raw: String
    public var listenHost: String
    public var listenPort: Int
    public var targetHost: String
    public var targetPort: Int
    public var policy: String?
    public init(raw: String, listenHost: String, listenPort: Int,
                targetHost: String, targetPort: Int,
                policy: String? = nil) {
        self.raw = raw; self.listenHost = listenHost
        self.listenPort = listenPort; self.targetHost = targetHost
        self.targetPort = targetPort; self.policy = policy
    }
}

/// 临时规则（Pipe Temporary Rules / Surge CLI rule temp）：
/// 运行时注入、优先于 [Rule]，到期自动失效，不写回配置。
public struct TemporaryRule: Codable, Equatable, Sendable,
                             Identifiable {
    public var id: String
    /// 规则原文（TYPE,value,POLICY[,params]）。
    public var raw: String
    public var createdAt: Date
    /// 到期时间；nil 为手动删除前一直有效。
    public var expiresAt: Date?
    /// 断开 VPN 时清除（借鉴 Reka 临时规则语义）；
    /// 旧存档无此键，解码缺省 false。
    public var clearOnDisconnect: Bool
    public init(id: String = UUID().uuidString, raw: String,
                createdAt: Date = Date(), expiresAt: Date? = nil,
                clearOnDisconnect: Bool = false) {
        self.id = id; self.raw = raw
        self.createdAt = createdAt; self.expiresAt = expiresAt
        self.clearOnDisconnect = clearOnDisconnect
    }
    private enum CodingKeys: String, CodingKey {
        case id, raw, createdAt, expiresAt, clearOnDisconnect
    }
    public init(from decoder: Decoder) throws {
        let container = try decoder.container(
            keyedBy: CodingKeys.self)
        id = try container.decode(String.self, forKey: .id)
        raw = try container.decode(String.self, forKey: .raw)
        createdAt = try container.decode(
            Date.self, forKey: .createdAt)
        expiresAt = try container.decodeIfPresent(
            Date.self, forKey: .expiresAt)
        clearOnDisconnect = try container.decodeIfPresent(
            Bool.self, forKey: .clearOnDisconnect) ?? false
    }
    public func isActive(now: Date = Date()) -> Bool {
        expiresAt.map { $0 > now } ?? true
    }
}

extension Profile {
    /// [General] 布尔键（大小写不敏感，true/1/yes/on）。
    public func generalBool(_ key: String, default fallback: Bool = false)
        -> Bool {
        guard let raw = general[key.lowercased()]?
            .trimmingCharacters(in: .whitespaces).lowercased()
        else { return fallback }
        if ["true", "1", "yes", "on"].contains(raw) { return true }
        if ["false", "0", "no", "off"].contains(raw) { return false }
        return fallback
    }
    public func generalValue(_ key: String) -> String? {
        general[key.lowercased()]?
            .trimmingCharacters(in: .whitespaces)
    }

    /// [General] udp-priority（Surge 手册：布尔，默认 true；
    /// 高负载、包处理延迟时优先处理 UDP 包，又称游戏模式）。
    /// 缺省即开，只有显式 false/0/no/off 才关；非法值由
    /// SurgeParser 归一时警告并删除（回到默认开）。
    /// 消费方：Tunnel/UDPRelay 入包调度（同批 UDP 先于
    /// TCP 交 tun2socks、UDP 队列 QoS 提升）。
    public var udpPriority: Bool {
        generalBool("udp-priority", default: true)
    }
}
