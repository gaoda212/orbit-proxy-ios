import Foundation

/// 本地 HTTP API 分发（$httpAPI 脚本 API 与回环 HTTP 服务共用）。
/// 路径参照 Surge HTTP API 公开文档子集；未实现端点返回 404 JSON，
/// 不假装。写操作（选策略/出站模式/模块开关）落 App Group 共享存储，
/// 运行中隧道经 ruleEngine 弱引用即时生效（脚本路径）或重启生效。
public enum LocalAPI {
    // json 为 [String: Any]（JSONSerialization 产物），构造后只读；
    // @unchecked 因 Any 不满足 Sendable 静态检查。
    public struct Response: @unchecked Sendable {
        public var status: Int
        public var json: [String: Any]
        public init(status: Int, json: [String: Any]) {
            self.status = status; self.json = json
        }
    }

    public static func dispatch(method: String, path: String,
                                body: [String: Any],
                                profile: Profile,
                                ruleEngine: RuleEngine?) -> Response {
        let cleanPath = path.split(separator: "?").first.map(String.init)
            ?? path
        switch (method.uppercased(), cleanPath) {
        case ("GET", "/v1/profiles/current"):
            return .init(status: 200, json: [
                "name": SharedConfig.loadProfileLibrary()?.active?.name
                    ?? "默认配置",
                "proxies": profile.proxies.map(\.name),
                "policyGroups": profile.groups.map(\.name),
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
        case ("POST", "/v1/dns/flush"):
            // DNS 缓存为进程内结构，跨进程无失效通道；如实标注。
            return .init(status: 200, json: [
                "ok": true,
                "note": "DNS 缓存将在隧道重启或 TTL 到期后失效",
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
            return .init(status: 200, json: [
                "ok": true, "note": "隧道重启后生效",
            ])
        default:
            return .init(status: 404, json: [
                "error": "端点未实现：\(method.uppercased()) \(cleanPath)",
            ])
        }
    }
}
