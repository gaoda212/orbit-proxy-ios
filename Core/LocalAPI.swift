import Foundation
import CryptoKit

/// 本地 API 分发（$httpAPI、回环 HTTP 服务、App↔Tunnel
/// 跨进程 RPC 共用同一 dispatch，保证三条路径行为一致）。
/// 路径参照 Surge HTTP API 公开文档；Mac 专属端点
/// （system_proxy/enhanced_mode/配置切换等）返回 501
/// 说明平台限制，未知端点 404，不假装成功。
///
/// 跨进程：App 侧经 LocalAPIRPC（App Group 邮箱文件 +
/// Darwin 通知门铃）把请求送到运行中的 Tunnel 执行，
/// DNS flush/配置重载/模块开关等真正作用于隧道进程；
/// Tunnel 未运行时 RPC 超时报错，App 回退到持久化状态
/// 并如实提示下次启动生效。
public enum LocalAPI {
    public struct Response: @unchecked Sendable {
        public var status: Int
        public var json: [String: Any]
        public init(status: Int, json: [String: Any]) {
            self.status = status; self.json = json
        }
    }

    /// 宿主进程注入的实时动作（Tunnel 提供 DNS/重载/测速/
    /// 脚本求值；App 进程内 dispatch 时为 nil，相关端点
    /// 返回 503 说明需经 RPC 到隧道执行）。
    public struct Context: @unchecked Sendable {
        public var dnsFlush: (() -> Void)?
        public var dnsStats: (() -> [String: Any])?
        public var reloadProfile: (() -> Void)?
        public var testPolicyGroup: ((String) -> Bool)?
        public var testPolicy: ((String) -> Bool)?
        /// 脚本求值：(脚本名, 代码, cron 名) -> 结果字典。
        public var evaluateScript:
            ((_ name: String?, _ code: String?,
              _ cronName: String?) -> [String: Any])?
        public init() {}
    }

    private static let contextLock = NSLock()
    private static var registeredContext: Context?
    private static var registeredEngine: RuleEngine?

    public static func registerTunnelContext(_ context: Context,
                                             engine: RuleEngine?) {
        contextLock.lock()
        registeredContext = context
        registeredEngine = engine
        contextLock.unlock()
    }

    static func tunnelContext() -> (Context?, RuleEngine?) {
        contextLock.lock(); defer { contextLock.unlock() }
        return (registeredContext, registeredEngine)
    }

    public static func dispatch(method: String, path: String,
                                body: [String: Any],
                                profile: Profile,
                                ruleEngine: RuleEngine?,
                                context: Context? = nil) -> Response {
        let parts = path.split(separator: "?", maxSplits: 1)
        let cleanPath = parts.first.map(String.init) ?? path
        let query: [String: String] = {
            guard parts.count > 1 else { return [:] }
            var result: [String: String] = [:]
            for pair in parts[1].split(separator: "&") {
                let kv = pair.split(separator: "=", maxSplits: 1)
                if kv.count == 2 {
                    result[String(kv[0])] = String(kv[1])
                        .removingPercentEncoding ?? String(kv[1])
                }
            }
            return result
        }()
        let method = method.uppercased()
        let effectiveContext = context ?? tunnelContext().0

        if cleanPath.hasPrefix("/v1/features/") {
            let feature = String(cleanPath.dropFirst(
                "/v1/features/".count))
            return featureResponse(method: method, feature: feature,
                                   body: body)
        }

        switch (method, cleanPath) {
        case ("GET", "/v1/profiles/current"):
            return .init(status: 200, json: [
                "name": SharedConfig.loadProfileLibrary()?.active?.name
                    ?? "默认配置",
                "proxies": profile.proxies.map(\.name),
                "policyGroups": profile.groups.map(\.name),
            ])
        case ("POST", "/v1/profiles/reload"):
            guard let reload = effectiveContext?.reloadProfile else {
                return tunnelUnavailable("配置重载")
            }
            reload()
            return .init(status: 200, json: ["ok": true])
        case ("GET", "/v1/policies"):
            let latencies = LatencyTester.loadLatencies()
            var policies: [String: Any] = [:]
            for node in profile.proxies {
                policies[node.name] = [
                    "type": node.kind.rawValue,
                    "latency": latencies[node.name] ?? NSNull(),
                ] as [String: Any]
            }
            return .init(status: 200, json: policies)
        case ("POST", "/v1/policies/test"):
            guard let name = (body["policy_name"] as? String)
                    ?? (body["policy"] as? String) else {
                return .init(status: 400,
                             json: ["error": "policy_name 无效"])
            }
            guard let test = effectiveContext?.testPolicy,
                  test(name) else {
                return tunnelUnavailable("节点测速")
            }
            return .init(status: 200, json: [
                "ok": true, "note": "测速已启动，结果见 /v1/policies",
            ])
        case ("GET", "/v1/policy_groups"):
            var groups: [String: Any] = [:]
            let selections = SharedConfig.loadSelections()
            for group in profile.groups {
                groups[group.name] = [
                    "type": group.kind.rawValue,
                    "members": group.members,
                    "selected": selections[group.name]
                        ?? group.selected ?? group.members.first ?? "",
                ] as [String: Any]
            }
            return .init(status: 200, json: groups)
        case ("GET", "/v1/policy_groups/select"):
            guard let groupName = query["group_name"],
                  let group = profile.group(named: groupName) else {
                return .init(status: 400,
                             json: ["error": "group_name 无效"])
            }
            let selections = SharedConfig.loadSelections()
            return .init(status: 200, json: [
                "group_name": groupName,
                "policy": selections[groupName] ?? group.selected
                    ?? group.members.first ?? "",
            ])
        case ("POST", "/v1/policy_groups/select"):
            guard let groupName = body["group_name"] as? String,
                  let policy = body["policy"] as? String,
                  let group = profile.group(named: groupName),
                  group.members.contains(policy)
                    || profile.proxy(named: policy) != nil else {
                return .init(status: 400,
                             json: ["error": "group_name/policy 无效"])
            }
            var selections = SharedConfig.loadSelections()
            selections[groupName] = policy
            SharedConfig.saveSelections(selections)
            ruleEngine?.selections = selections
            return .init(status: 200, json: ["ok": true])
        case ("GET", "/v1/policy_groups/test_results"):
            let latencies = LatencyTester.loadLatencies()
            var results: [String: Any] = [:]
            for group in profile.groups {
                var members: [String: Any] = [:]
                for member in group.members {
                    members[member] = latencies[member] ?? NSNull()
                }
                results[group.name] = members
            }
            return .init(status: 200, json: results)
        case ("POST", "/v1/policy_groups/test"):
            guard let groupName = body["group_name"] as? String else {
                return .init(status: 400,
                             json: ["error": "group_name 无效"])
            }
            guard let test = effectiveContext?.testPolicyGroup,
                  test(groupName) else {
                return tunnelUnavailable("策略组测速")
            }
            return .init(status: 200, json: [
                "ok": true,
                "note": "测速已启动，结果见 /v1/policy_groups/test_results",
            ])
        case ("GET", "/v1/outbound"):
            return .init(status: 200,
                         json: ["mode": SharedConfig.outboundMode()])
        case ("POST", "/v1/outbound"):
            guard let mode = (body["mode"] as? String)?.lowercased(),
                  ["rule", "direct", "global-proxy"].contains(mode) else {
                return .init(status: 400, json: ["error": "mode 无效"])
            }
            SharedConfig.saveOutboundMode(mode)
            ruleEngine?.outboundMode = mode
            return .init(status: 200, json: ["ok": true])
        case ("GET", "/v1/traffic"):
            let totals = TrafficStore.totals()
            return .init(status: 200, json: [
                "upload": NSNumber(value: totals.upload),
                "download": NSNumber(value: totals.download),
            ])
        case ("GET", "/v1/requests/recent"):
            let records = TrafficStore.loadRecords().suffix(100).map {
                ["host": $0.host, "port": $0.port, "rule": $0.rule,
                 "policy": $0.policy,
                 "upload": NSNumber(value: $0.upload),
                 "download": NSNumber(value: $0.download),
                 "failed": $0.failed] as [String: Any]
            }
            return .init(status: 200, json: ["requests": records])
        case ("GET", "/v1/dns"):
            let config = DNSConfig.parse(general: profile.general)
            var json: [String: Any] = [
                "servers": config.servers.map {
                    "\($0.host):\($0.port)"
                },
                "doh": config.dohURLs.map(\.absoluteString),
                "doh3": config.doh3Endpoints.map {
                    "h3://\($0.host):\($0.port)\($0.path)"
                },
                "dot": config.dotEndpoints.map {
                    "tls://\($0.host):\($0.port)"
                },
                "doq": config.doqEndpoints.map {
                    "quic://\($0.host):\($0.port)"
                },
                "encryptedDisabled": config.encryptedDisabled,
            ]
            if let stats = effectiveContext?.dnsStats?() {
                json["cache"] = stats
            }
            return .init(status: 200, json: json)
        case ("POST", "/v1/dns/flush"):
            guard let flush = effectiveContext?.dnsFlush else {
                return tunnelUnavailable("DNS 缓存刷新")
            }
            flush()
            return .init(status: 200, json: ["ok": true])
        case ("POST", "/v1/test/dns_delay"):
            return .init(status: 501, json: [
                "error": "dns_delay 未实现（需异步上游测量）",
            ])
        case ("GET", "/v1/modules"):
            let modules = SharedConfig.loadModules().map {
                ["name": $0.name, "enabled": $0.enabled,
                 "url": $0.url ?? ""] as [String: Any]
            }
            return .init(status: 200, json: ["modules": modules])
        case ("POST", "/v1/modules"):
            guard let name = body["name"] as? String,
                  let enabled = body["enabled"] as? Bool else {
                return .init(status: 400,
                             json: ["error": "name/enabled 无效"])
            }
            var modules = SharedConfig.loadModules()
            guard let index = modules.firstIndex(where: {
                $0.name == name
            }) else {
                return .init(status: 404, json: ["error": "模块不存在"])
            }
            modules[index].enabled = enabled
            SharedConfig.saveModules(modules)
            if let reload = effectiveContext?.reloadProfile {
                reload()
                return .init(status: 200, json: ["ok": true])
            }
            return .init(status: 200, json: [
                "ok": true, "note": "已保存，隧道重启或经 RPC 重载后生效",
            ])
        case ("GET", "/v1/scripting"):
            let scripts = profile.scripts.map {
                ["name": $0.name, "type": $0.type,
                 "engine": $0.options["engine"] ?? "auto"]
                    as [String: Any]
            }
            return .init(status: 200, json: ["scripts": scripts])
        case ("POST", "/v1/scripting/evaluate"),
             ("POST", "/v1/scripting/cron/evaluate"):
            guard let evaluate = effectiveContext?.evaluateScript
            else {
                return tunnelUnavailable("脚本求值")
            }
            let isCron = cleanPath.contains("cron")
            let result = evaluate(
                isCron ? nil : body["script_name"] as? String,
                (body["script_text"] as? String)
                    ?? (body["code"] as? String),
                isCron ? body["script_name"] as? String : nil)
            return .init(status: 200, json: result)
        case ("GET", "/v1/loglevel"):
            return .init(status: 200, json: [
                "loglevel": OrbitLog.currentLoglevelName,
            ])
        case ("POST", "/v1/loglevel"):
            guard let raw = body["loglevel"] as? String,
                  let level = OrbitLog.level(forLoglevel: raw) else {
                return .init(status: 400, json: [
                    "error": "loglevel 无效（verbose/info/notify/warning/error）",
                ])
            }
            OrbitLog.minimumLevel = level
            OrbitLog.minimumFileLevel = level
            return .init(status: 200, json: [
                "ok": true,
                "loglevel": OrbitLog.currentLoglevelName,
                "note": "仅当前进程即时生效；持久化请改 [General] loglevel",
            ])
        case ("GET", "/v1/mitm/ca"):
            guard let der = SharedConfig.loadMITMCACertificateDER()
            else {
                return .init(status: 404, json: [
                    "error": "MITM CA 尚未生成（开启 MITM 后生成）",
                ])
            }
            let fingerprint = SHA256.hash(data: der)
                .map { String(format: "%02X", $0) }
                .joined(separator: ":")
            return .init(status: 200, json: [
                "sha256": fingerprint,
                "derBase64": der.base64EncodedString(),
            ])
        case ("GET", "/v1/external_resources"):
            let urls = RemoteResources.remoteResourceURLs(
                profile: profile)
            let resources = urls.map { url in
                ["url": url,
                 "cached": RemoteResources.cachedText(for: url)
                     != nil] as [String: Any]
            }
            return .init(status: 200, json: ["resources": resources])
        default:
            let macOnly = [
                "/v1/features/system_proxy",
                "/v1/features/enhanced_mode",
                "/v1/profiles/switch", "/v1/profiles/list",
                "/v1/profiles/check",
            ]
            if macOnly.contains(cleanPath) {
                return .init(status: 501, json: [
                    "error": "该端点为桌面平台功能，iOS 不可用：\(cleanPath)",
                ])
            }
            return .init(status: 404, json: [
                "error": "端点未实现：\(method) \(cleanPath)",
            ])
        }
    }

    private static func tunnelUnavailable(_ action: String)
        -> Response {
        .init(status: 503, json: [
            "error": "\(action)需在运行中的隧道进程执行"
                + "（隧道未运行或未经 RPC 调用）",
        ])
    }

    private static func featureResponse(method: String,
                                        feature: String,
                                        body: [String: Any])
        -> Response {
        let known = ["mitm", "capture", "rewrite", "scripting"]
        guard known.contains(feature) else {
            if ["system_proxy", "enhanced_mode"].contains(feature) {
                return .init(status: 501, json: [
                    "error": "该功能为桌面平台功能，iOS 不可用：\(feature)",
                ])
            }
            return .init(status: 404, json: [
                "error": "未知功能开关：\(feature)",
            ])
        }
        if method == "GET" {
            return .init(status: 200, json: [
                "enabled": SharedConfig.featureEnabled(feature),
            ])
        }
        guard method == "POST",
              let enabled = body["enabled"] as? Bool else {
            return .init(status: 400, json: [
                "error": "enabled 无效",
            ])
        }
        SharedConfig.saveFeature(feature, enabled: enabled)
        return .init(status: 200, json: [
            "ok": true, "enabled": enabled,
            "note": "开关经共享存储即时被隧道读取（MITM/脚本/重写/抓包门控）",
        ])
    }
}
