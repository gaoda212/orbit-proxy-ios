import Foundation
import CryptoKit

/// 本地 API 分发（$httpAPI、回环 HTTP 服务、App↔Tunnel
/// 跨进程 RPC 共用同一 dispatch，保证三条路径行为一致）。
/// 路径参照 Surge HTTP API 公开文档；Mac 专属端点
/// （system_proxy/enhanced_mode）返回 501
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
        /// 非 JSON 响应（mitm/ca DER、metrics 文本、dashboard）。
        public var rawData: Data?
        public var contentType: String = "application/json"
        public init(status: Int, json: [String: Any]) {
            self.status = status; self.json = json
        }
        public init(status: Int, rawData: Data,
                    contentType: String) {
            self.status = status
            self.json = [:]
            self.rawData = rawData
            self.contentType = contentType
        }
    }

    /// 宿主进程注入的实时动作（Tunnel 提供 DNS/重载/测速/
    /// 脚本求值；App 进程内 dispatch 时为 nil，相关端点
    /// 返回 503 说明需经 RPC 到隧道执行）。
    public struct Context: @unchecked Sendable {
        public var dnsFlush: (() -> Void)?
        public var dnsStats: (() -> [String: Any])?
        /// DNS 缓存条目明细（limit -> 条目列表），
        /// /v1/dns/cache 用；无隧道上下文时 503。
        public var dnsCacheEntries:
            ((_ limit: Int) -> [DNSCacheEntryInfo])?
        public var reloadProfile: (() -> Void)?
        public var testPolicyGroup: ((String) -> Bool)?
        public var testPolicy: ((String) -> Bool)?
        /// 脚本求值：(脚本名, 代码, cron 名) -> 结果字典。
        public var evaluateScript:
            ((_ name: String?, _ code: String?,
              _ cronName: String?) -> [String: Any])?
        /// 外部资源强制刷新：(key, profile) -> 是否已受理。
        /// 隧道进程实现（异步下载+重新应用缓存）；无此
        /// 上下文时端点回 503，不再假报 success。
        public var refreshExternalResources:
            ((_ key: String, _ profile: Profile) -> Bool)?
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
            let text = SharedConfig.effectiveProfileText()
            let sensitive = query["sensitive"] != "0"
            return .init(status: 200, json: [
                "name": SharedConfig.loadProfileLibrary()?.active?.name
                    ?? "默认配置",
                "fileName": SharedConfig.loadProfileLibrary()?
                    .active?.fileName ?? "默认配置.conf",
                "profile": sensitive
                    ? text
                    : LocalAPIExtra.maskedProfileText(text),
                "originalProfile": sensitive
                    ? text
                    : LocalAPIExtra.maskedProfileText(text),
            ])
        case ("GET", "/v1/profiles/sections"):
            let text = SharedConfig.effectiveProfileText()
            return .init(status: 200, json: [
                "sections": LocalAPIExtra.sections(of: text)
                    .map(\.name),
                "revision": LocalAPIExtra.revision(of: text),
            ])
        case ("GET", "/v1/profiles/section"):
            guard let name = query["name"] else {
                return .init(status: 400,
                             json: ["error": "name 无效"])
            }
            let text = SharedConfig.effectiveProfileText()
            guard let section = LocalAPIExtra.sections(of: text)
                .first(where: {
                    $0.name.lowercased() == name.lowercased()
                }) else {
                return .init(status: 404,
                             json: ["error": "段落不存在"])
            }
            return .init(status: 200, json: [
                "name": section.name,
                "content": section.content,
                "revision": LocalAPIExtra.revision(of: text),
            ])
        case ("POST", "/v1/profiles/section"):
            guard let name = body["name"] as? String,
                  let content = body["content"] as? String
            else {
                return .init(status: 400, json: [
                    "error": "name/content 无效"])
            }
            let text = SharedConfig.effectiveProfileText()
            if let revision = body["revision"] as? String,
               revision != LocalAPIExtra.revision(of: text) {
                return .init(status: 409, json: [
                    "error": "revision 冲突，配置已被修改"])
            }
            guard let updated = LocalAPIExtra.replacingSection(
                name, content: content, in: text) else {
                return .init(status: 400, json: [
                    "error": "段落不存在或只读"])
            }
            let check = SurgeParser.parse(updated)
            // 与 App 导入入口同一校验器差分复核：
            // 新引入的错误带行号拒绝写入。
            let gate = ImportGate.checkMerged(
                before: text, after: updated)
            if check.issues.contains(where: { $0.level == .error })
                || gate.isBlocked {
                return .init(status: 400, json: [
                    "error": "段落校验失败",
                    "issues": check.issues.map {
                        $0.line > 0
                            ? "第 \($0.line) 行：\($0.message)"
                            : $0.message
                    } + gate.errors.map(\.plainText),
                ])
            }
            SharedConfig.saveProfileText(updated)
            effectiveContext?.reloadProfile?()
            return .init(status: 200, json: [
                "ok": true,
                "revision": LocalAPIExtra.revision(of: updated),
            ])
        case ("POST", "/v1/profiles/reload"):
            guard let reload = effectiveContext?.reloadProfile else {
                return tunnelUnavailable("配置重载")
            }
            reload()
            return .init(status: 200, json: ["ok": true])
        case ("GET", "/v1/profiles/list"):
            // iOS 本地多配置库可列（此前误标 Mac 专属 501）。
            return .init(status: 200, json: Self.profileListJSON(
                library: SharedConfig.loadProfileLibrary(),
                fallbackName: SharedConfig.loadProfileLibrary()?
                    .active?.name ?? "默认配置"))
        case ("GET", "/v1/profiles/check"),
             ("POST", "/v1/profiles/check"):
            // 校验指定配置（body.profile 文本 / body.name
            // 库内配置 / 缺省当前生效配置），只报告不切换。
            let text: String
            if let raw = body["profile"] as? String {
                text = raw
            } else if let name = (body["name"] as? String)
                        ?? query["name"] {
                guard let stored = SharedConfig
                    .loadProfileLibrary()?.profiles.first(
                        where: { $0.name == name }) else {
                    return .init(status: 404, json: [
                        "error": "配置不存在：\(name)"])
                }
                text = stored.text
            } else {
                text = SharedConfig.effectiveProfileText()
            }
            return .init(status: 200,
                         json: Self.profileCheckJSON(text: text))
        case ("POST", "/v1/profiles/switch"):
            // 切换激活配置：写配置库 + 同步激活文本，
            // 隧道上下文在场时立即热重载；无上下文时
            // 如实回 reloaded=false（下次启动生效），
            // 不假装已生效。目标以 name 或 id 指定。
            guard var library = SharedConfig
                .loadProfileLibrary() else {
                return .init(status: 404, json: [
                    "error": "本地配置库为空，无可切换配置"])
            }
            let targetName = (body["name"] as? String)
                ?? (body["profile"] as? String) ?? query["name"]
            let targetID = body["id"] as? String
            guard let target = library.profiles.first(where: {
                (targetID != nil && $0.id == targetID)
                    || (targetName != nil
                        && $0.name == targetName)
            }), let activated = library.activate(id: target.id)
            else {
                return .init(status: 404, json: [
                    "error": "配置不存在："
                        + (targetName ?? targetID ?? "")])
            }
            SharedConfig.saveProfileLibrary(library)
            SharedConfig.saveProfileText(activated.text)
            let reloaded = effectiveContext?.reloadProfile != nil
            effectiveContext?.reloadProfile?()
            LocalAPIExtra.recordEvent(
                "profiles",
                message: "switch name=\(activated.name)")
            return .init(status: 200, json: [
                "ok": true, "name": activated.name,
                "reloaded": reloaded,
            ])
        case ("GET", "/v1/policies"):
            var json: [String: Any] = [
                "proxies": profile.proxies.map(\.name),
                "policy-groups": profile.groups.map(\.name),
            ]
            if query["include_external"] == "true" {
                json["external-policies"] = profile.proxies.map {
                    ["name": $0.name, "group": "",
                     "identifier": "POLICY::\($0.name)"]
                        as [String: Any]
                }
            }
            return .init(status: 200, json: json)
        case ("GET", "/v1/policies/detail"):
            guard let name = query["policy_name"] else {
                return .init(status: 400, json: [
                    "error": "policy_name 无效"])
            }
            let latencies = LatencyTester.loadLatencies()
            if let node = profile.proxy(named: name) {
                return .init(status: 200, json: [
                    "name": node.name,
                    "type": node.kind.rawValue,
                    "host": node.host ?? NSNull(),
                    "port": node.port ?? NSNull(),
                    "latency": latencies[name] ?? NSNull(),
                ])
            }
            if let group = profile.group(named: name) {
                return .init(status: 200, json: [
                    "name": group.name,
                    "type": group.kind.rawValue,
                    "members": RuleEngine.assembledMembers(
                        of: group, profile: profile),
                    "decision": ruleEngine?.resolve(
                        policy: name, depth: 0).name ?? NSNull(),
                ])
            }
            return .init(status: 404,
                         json: ["error": "策略不存在"])
        case ("GET", "/v1/policies/avoided"):
            return .init(status: 200, json: [
                "avoided": Array(
                    ruleEngine?.avoidedPolicies ?? []).sorted(),
            ])
        case ("POST", "/v1/policies/avoided"):
            if body["clear"] as? Bool == true {
                ruleEngine?.avoidedPolicies = []
                return .init(status: 200, json: ["ok": true])
            }
            guard let name = body["policy_name"] as? String,
                  profile.proxy(named: name) != nil
                    || profile.group(named: name) != nil else {
                return .init(status: 400, json: [
                    "error": "policy_name 不存在"])
            }
            var avoided = ruleEngine?.avoidedPolicies ?? []
            if body["avoided"] as? Bool == true {
                avoided.insert(name)
            } else {
                avoided.remove(name)
            }
            ruleEngine?.avoidedPolicies = avoided
            return .init(status: 200, json: [
                "ok": true, "avoided": Array(avoided).sorted(),
            ])
        case ("POST", "/v1/policies/test"):
            let names = (body["policy_names"] as? [String])
                ?? (body["policy_name"] as? String).map { [$0] }
                ?? []
            guard !names.isEmpty else {
                return .init(status: 400,
                             json: ["error": "policy_names 无效"])
            }
            let unknown = names.filter {
                profile.proxy(named: $0) == nil
                    && profile.group(named: $0) == nil
            }
            guard unknown.isEmpty else {
                return .init(status: 400, json: [
                    "error": "策略不存在："
                        + unknown.joined(separator: ", "),
                ])
            }
            guard let test = effectiveContext?.testPolicy else {
                return tunnelUnavailable("节点测速")
            }
            for name in names { _ = test(name) }
            return .init(status: 200, json: [
                "ok": true, "note": "测速已启动，结果见 /v1/policies",
            ])
        case ("GET", "/v1/policy_groups"):
            var groups: [String: Any] = [:]
            let selections = SharedConfig.loadSelections()
            for group in profile.groups {
                let members = RuleEngine.assembledMembers(
                    of: group, profile: profile)
                groups[group.name] = [
                    "type": group.kind.rawValue,
                    "members": members,
                    "selected": selections[group.name]
                        ?? group.selected ?? members.first ?? "",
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
                    ?? RuleEngine.assembledMembers(
                        of: group, profile: profile).first
                    ?? "",
            ])
        case ("POST", "/v1/policy_groups/select"):
            guard let groupName = body["group_name"] as? String,
                  let policy = body["policy"] as? String,
                  let group = profile.group(named: groupName),
                  // 手册 select 只能选组内成员（旧实现任意
                  // 节点名都接受，存下引擎永不命中的选择）。
                  RuleEngine.assembledMembers(
                      of: group, profile: profile)
                      .contains(policy) else {
                return .init(status: 400,
                             json: ["error": "group_name/policy 无效"])
            }
            var selections = SharedConfig.loadSelections()
            selections[groupName] = policy
            SharedConfig.markSelectionExplicit(group: groupName)
            SharedConfig.saveSelections(selections)
            if let ruleEngine {
                ruleEngine.explicitSelectionGroups
                    .insert(groupName)
                ruleEngine.selections = selections
            }
            return .init(status: 200, json: ["ok": true])
        case ("GET", "/v1/policy_groups/test_results"):
            let latencies = LatencyTester.loadLatencies()
            var results: [String: Any] = [:]
            for group in profile.groups {
                var members: [String: Any] = [:]
                for member in RuleEngine.assembledMembers(
                    of: group, profile: profile) {
                    members[member] = latencies[member] ?? NSNull()
                }
                results[group.name] = members
            }
            return .init(status: 200, json: results)
        case ("POST", "/v1/policy_groups/test"):
            guard let groupName = body["group_name"] as? String,
                  let group = profile.group(named: groupName)
            else {
                return .init(status: 400,
                             json: ["error": "group_name 无效"])
            }
            guard let test = effectiveContext?.testPolicyGroup,
                  test(groupName) else {
                return tunnelUnavailable("策略组测速")
            }
            let latencies = LatencyTester.loadLatencies()
            return .init(status: 200, json: [
                "available": RuleEngine.assembledMembers(
                    of: group, profile: profile).filter {
                    latencies[$0] != nil
                },
            ])
        case ("GET", "/v1/outbound"):
            let mode = SharedConfig.outboundMode()
            return .init(status: 200, json: [
                "mode": mode == "global-proxy" ? "proxy" : mode,
            ])
        case ("POST", "/v1/outbound"):
            guard let rawMode = (body["mode"] as? String)?
                    .lowercased(),
                  ["rule", "direct", "proxy", "global-proxy"]
                    .contains(rawMode) else {
                return .init(status: 400, json: ["error": "mode 无效"])
            }
            let mode = rawMode == "proxy" ? "global-proxy" : rawMode
            SharedConfig.saveOutboundMode(mode)
            ruleEngine?.outboundMode = mode
            LocalAPIExtra.recordEvent(
                "outbound", message: "mode = \(mode)")
            return .init(status: 200, json: ["ok": true])
        case ("GET", "/v1/outbound/global"):
            return .init(status: 200, json: [
                "policy": ruleEngine?.globalPolicy
                    ?? SharedConfig.globalPolicy() ?? NSNull(),
            ])
        case ("POST", "/v1/outbound/global"):
            guard let policy = body["policy"] as? String,
                  profile.proxy(named: policy) != nil
                    || profile.group(named: policy) != nil
                    || ["DIRECT", "REJECT"].contains(
                        policy.uppercased()) else {
                return .init(status: 400,
                             json: ["error": "policy 无效"])
            }
            ruleEngine?.globalPolicy = policy
            SharedConfig.saveGlobalPolicy(policy)
            LocalAPIExtra.recordEvent(
                "outbound", message: "global policy = \(policy)")
            return .init(status: 200, json: ["ok": true])
        case ("GET", "/v1/traffic"):
            let totals = TrafficStore.totals()
            var perPolicy: [String: [String: Any]] = [:]
            for record in TrafficStore.loadRecords() {
                var entry = perPolicy[record.policy] ?? [
                    "upload": NSNumber(value: 0),
                    "download": NSNumber(value: 0),
                ]
                entry["upload"] = NSNumber(
                    value: ((entry["upload"] as? NSNumber)?
                        .int64Value ?? 0) + record.upload)
                entry["download"] = NSNumber(
                    value: ((entry["download"] as? NSNumber)?
                        .int64Value ?? 0) + record.download)
                perPolicy[record.policy] = entry
            }
            return .init(status: 200, json: [
                "upload": NSNumber(value: totals.upload),
                "download": NSNumber(value: totals.download),
                "connector": perPolicy,
            ])
        case ("GET", "/v1/traffic/speed"):
            let now = Date()
            let recent = TrafficStore.loadRecords().filter {
                now.timeIntervalSince($0.time) < 60
            }
            var historyIn = [Int64](repeating: 0, count: 60)
            var historyOut = [Int64](repeating: 0, count: 60)
            for record in recent {
                let bucket = min(59, max(0, Int(
                    now.timeIntervalSince(record.time))))
                historyIn[59 - bucket] += record.download
                historyOut[59 - bucket] += record.upload
            }
            return .init(status: 200, json: [
                "in": NSNumber(value: historyIn.last ?? 0),
                "out": NSNumber(value: historyOut.last ?? 0),
                "historyIn": historyIn.map {
                    NSNumber(value: $0)
                },
                "historyOut": historyOut.map {
                    NSNumber(value: $0)
                },
            ])
        case ("GET", "/v1/requests/active"):
            return .init(status: 200, json: [
                "requests": ActiveRequestRegistry.shared.list(),
            ])
        case ("POST", "/v1/requests/kill"):
            guard let id = body["id"] as? String else {
                return .init(status: 400,
                             json: ["error": "id 无效"])
            }
            let killed = ActiveRequestRegistry.shared.kill(id: id)
            return .init(status: killed ? 200 : 404, json: [
                "ok": killed,
            ])
        case ("GET", "/v1/rules"):
            return .init(status: 200, json: [
                "rules": profile.rules.map(\.raw),
            ])
        case ("GET", "/v1/events"):
            return .init(status: 200, json: [
                "events": LocalAPIExtra.recentEvents(),
            ])
        case ("GET", "/v1/geoip"):
            guard let ip = query["ip"],
                  GeoIPDatabase.isIPAddress(ip) else {
                return .init(status: 400,
                             json: ["error": "ip 无效"])
            }
            let country = GeoIPStore.shared.current?
                .countryCode(forIP: ip)
            let asn = GeoIPStore.asnShared.current?
                .asnInfo(forIP: ip)
            func dbDate(_ epoch: UInt64?) -> Any {
                guard let epoch, epoch > 0 else { return NSNull() }
                return ISO8601DateFormatter().string(
                    from: Date(timeIntervalSince1970:
                        TimeInterval(epoch)))
            }
            return .init(status: 200, json: [
                "address": ip,
                "country": country ?? NSNull(),
                "asn": asn.map { NSNumber(value: $0.number) }
                    ?? NSNull(),
                "organization": asn?.organization ?? NSNull(),
                // 库 build_epoch（旧实现恒 null）。
                "geoip-db-date": dbDate(
                    GeoIPStore.shared.current?.metadata.buildEpoch),
                "asn-db-date": dbDate(
                    GeoIPStore.asnShared.current?.metadata.buildEpoch),
            ])
        case ("GET", "/v1/metrics"):
            return .init(
                status: 200,
                rawData: Data(LocalAPIExtra.metricsText(
                    profile: profile,
                    ruleEngine: ruleEngine,
                    dnsCacheEntries: (effectiveContext?
                        .dnsStats?()["entries"] as? NSNumber)?
                        .intValue
                        ?? effectiveContext?.dnsStats?()["entries"]
                            as? Int).utf8),
                contentType: "text/plain; version=0.0.4")
        case ("POST", "/v1/stop"):
            SharedConfig.saveFeature("capture", enabled: false)
            return .init(status: 200, json: [
                "ok": true,
                "note": "iOS 隧道停止需经系统 VPN 接口，"
                    + "已关闭抓包；请在 App 内断开",
            ])
        case ("POST", "/v1/ponte/restart"):
            // Ponte 经 Tailscale 实现：无独立服务进程可
            // 重启，引擎随连接按需建立/复用；如实回报
            // 承载状态，不假装已重启。
            let ponteConfig = Ponte.config(profile: profile)
            let carrier = Ponte.carrierNode(
                profile: profile, config: ponteConfig)
            return .init(
                status: carrier != nil && ponteConfig.enabled
                    ? 200 : 400,
                json: [
                    "enabled": ponteConfig.enabled,
                    "carrier": carrier?.name ?? NSNull(),
                    "note": "Ponte 经 Tailscale 承载，引擎随"
                        + "连接按需建立，无需重启",
                ])
        case ("GET", "/v1/capture/filters"):
            return .init(status: 200,
                         json: LocalAPIExtra.captureFilters())
        case ("POST", "/v1/capture/filters"):
            if let error = LocalAPIExtra.saveCaptureFilters(body) {
                return .init(status: 400, json: ["error": error])
            }
            return .init(status: 200,
                         json: LocalAPIExtra.captureFilters())
        case ("GET", "/v1/capture/sessions"):
            let records = TrafficStore.loadRecords()
            let includeSize = query["include_size"] == "true"
            return .init(status: 200, json: [
                "sessions": [[
                    "id": "current",
                    "requests": records.count,
                    "size": includeSize
                        ? NSNumber(value: records.reduce(
                            Int64(0)) { $0 + $1.upload + $1.download })
                        : NSNull(),
                ] as [String: Any]],
            ])
        case ("GET", "/v1/capture/sessions/requests"):
            let offset = max(0, Int(query["offset"] ?? "") ?? 0)
            let limit = min(500, max(0,
                Int(query["limit"] ?? "") ?? 100))
            let filter = query["filter"]?.lowercased()
            var records = TrafficStore.loadRecords()
            if let filter, !filter.isEmpty {
                records = records.filter {
                    $0.host.lowercased().contains(filter)
                }
            }
            let page = Array(records.dropFirst(offset)
                .prefix(limit))
            return .init(status: 200, json: [
                "requests": page.map {
                    ["id": $0.id, "host": $0.host,
                     "port": $0.port, "rule": $0.rule,
                     "policy": $0.policy,
                     "failed": $0.failed] as [String: Any]
                },
                "total": records.count,
            ])
        case ("GET", "/v1/capture/sessions/data"):
            guard let key = query["key"] else {
                return .init(status: 400,
                             json: ["error": "key 无效"])
            }
            guard let record = TrafficStore.loadRecords()
                .first(where: { $0.id == key }) else {
                return .init(status: 404,
                             json: ["error": "请求不存在"])
            }
            let type = query["type"] ?? "request"
            guard type == "request" || type == "response" else {
                return .init(status: 400,
                             json: ["error": "type 无效"])
            }
            let preview = type == "response"
                ? record.responseBodyPreview
                : record.requestBodyPreview
            let data = Data((preview ?? "").utf8)
            let offset = max(0, Int(query["offset"] ?? "") ?? 0)
            let length = min(1024 * 1024, max(0,
                             Int(query["length"] ?? "") ?? 512 * 1024))
            let slice = data.dropFirst(offset).prefix(length)
            return .init(status: 200, json: [
                "data": Data(slice).base64EncodedString(),
                "truncated": offset + slice.count < data.count,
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
                "tcp": config.tcpServers.map {
                    "tcp://\($0.host):\($0.port)"
                },
                "useSystemServers": config.useSystemServers,
                "hijackDNS": config.hijackDNS,
                "alwaysRealIP": config.alwaysRealIPPatterns,
                "fakeIP": [
                    "enabled": config.fakeIPEnabled,
                    "range": config.fakeIPRange,
                ] as [String: Any],
                "issues": config.issues,
            ]
            if let stats = effectiveContext?.dnsStats?() {
                json["cache"] = stats
            }
            return .init(status: 200, json: json)
        case ("GET", "/v1/dns/cache"):
            guard let entriesProvider = effectiveContext?
                .dnsCacheEntries else {
                return tunnelUnavailable("DNS 缓存明细")
            }
            let limit = min(max(
                Int(query["limit"] ?? "") ?? 200, 1), 500)
            let entries = entriesProvider(limit)
            return .init(status: 200, json: [
                "entries": entries.map(\.jsonObject),
                "count": entries.count,
                "limit": limit,
            ])
        case ("POST", "/v1/dns/flush"):
            guard let flush = effectiveContext?.dnsFlush else {
                return tunnelUnavailable("DNS 缓存刷新")
            }
            flush()
            LocalAPIExtra.recordEvent("dns", message: "flush")
            return .init(status: 200, json: ["ok": true])
        case ("POST", "/v1/test/dns_delay"):
            // 同步测量：对配置的明文 DNS 服务器发一次查询计时。
            let config = DNSConfig.parse(general: profile.general)
            guard let server = config.servers.first else {
                return .init(status: 400, json: [
                    "error": "无明文 DNS 服务器可测",
                ])
            }
            let start = Date()
            let semaphore = DispatchSemaphore(value: 0)
            var success = false
            Task {
                success = await DNSDelayTester.measure(
                    host: server.host, port: Int(server.port))
                semaphore.signal()
            }
            _ = semaphore.wait(timeout: .now() + 6)
            let delay = Date().timeIntervalSince(start) * 1000
            return .init(status: 200, json: [
                "server": "\(server.host):\(server.port)",
                "delay": success ? NSNumber(value: delay) : NSNull(),
                "success": success,
            ])
        case ("GET", "/v1/modules"):
            let stored = SharedConfig.loadModules()
            // 元数据/段落计数/更新时间取真实模块文本
            // （旧实现恒空串/null，客户端无法展示）。
            let modules = stored.map { module -> [String: Any] in
                let meta = ModuleImporter.parseMetadata(module.text)
                var header: [String: String] = [:]
                if let v = meta.name { header["name"] = v }
                if let v = meta.description { header["desc"] = v }
                if let v = meta.author { header["author"] = v }
                if let v = meta.category { header["category"] = v }
                if let v = meta.system { header["system"] = v }
                if let v = meta.requirement {
                    header["requirement"] = v
                }
                return ["name": module.name,
                 "enabled": module.enabled,
                 "type": module.url == nil ? "local" : "installed",
                 "path": module.url ?? "",
                 "description": meta.description ?? "",
                 "category": meta.category ?? "",
                 "header": header,
                 "arguments": meta.arguments.keys.sorted(),
                 "updated-at": ISO8601DateFormatter().string(
                     from: module.updatedAt),
                 "sections": ModuleImporter.sectionLineCounts(
                     module.text),
                ] as [String: Any]
            }
            return .init(status: 200, json: [
                "enabled": stored.filter(\.enabled).map(\.name),
                "available": stored.map(\.name),
                "modules": modules,
            ])
        case ("GET", "/v1/modules/detail"):
            guard let name = query["name"],
                  let module = SharedConfig.loadModules()
                    .first(where: { $0.name == name }) else {
                return .init(status: 404,
                             json: ["error": "模块不存在"])
            }
            let meta = ModuleImporter.parseMetadata(module.text)
            return .init(status: 200, json: [
                "name": module.name,
                "enabled": module.enabled,
                "type": module.url == nil ? "local" : "installed",
                "path": module.url ?? "",
                "description": meta.description ?? "",
                "category": meta.category ?? "",
                "author": meta.author ?? "",
                "arguments": module.arguments,
                "argumentDefaults": meta.arguments,
                "updated-at": ISO8601DateFormatter().string(
                    from: module.updatedAt),
                "sections": ModuleImporter.sectionLineCounts(
                    module.text),
                "text": module.text,
            ])
        case ("POST", "/v1/modules"):
            var modules = SharedConfig.loadModules()
            // 手册映射形 {name: bool} 与兼容形 {name, enabled}。
            var changes: [String: Bool] = [:]
            if let name = body["name"] as? String,
               let enabled = body["enabled"] as? Bool {
                changes[name] = enabled
            } else {
                for (key, value) in body {
                    if let enabled = value as? Bool {
                        changes[key] = enabled
                    }
                }
            }
            guard !changes.isEmpty else {
                return .init(status: 400,
                             json: ["error": "模块开关无效"])
            }
            for (name, enabled) in changes {
                guard let index = modules.firstIndex(where: {
                    $0.name == name
                }) else {
                    return .init(status: 404,
                                 json: ["error": "模块不存在：\(name)"])
                }
                modules[index].enabled = enabled
            }
            SharedConfig.saveModules(modules)
            effectiveContext?.reloadProfile?()
            LocalAPIExtra.recordEvent(
                "modules",
                message: changes.map { "\($0.key)=\($0.value)" }
                    .sorted().joined(separator: ", "))
            return .init(status: 200, json: ["ok": true])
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
        case ("GET", "/v1/loglevel"), ("GET", "/v1/log/level"):
            return .init(status: 200, json: [
                "level": OrbitLog.currentLoglevelName,
                "loglevel": OrbitLog.currentLoglevelName,
            ])
        case ("POST", "/v1/loglevel"), ("POST", "/v1/log/level"):
            guard let raw = (body["level"] as? String)
                    ?? (body["loglevel"] as? String),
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
            // 手册：DER 二进制响应。
            return .init(status: 200, rawData: der,
                         contentType: "application/x-x509-ca-cert")
        case ("GET", "/v1/diagnostic-settings"):
            let defaults = UserDefaults(
                suiteName: SharedConfig.appGroup)
            return .init(status: 200, json: [
                "log-level": OrbitLog.currentLoglevelName,
                "log-file-size-limit": defaults?.integer(
                    forKey: "orbit.diag.logFileSizeLimit") ?? 0,
                "debug-cpu-usage": defaults?.bool(
                    forKey: "orbit.diag.debugCPU") ?? false,
                "ponte-debug-notification": false,
            ])
        case ("POST", "/v1/diagnostic-settings"):
            let defaults = UserDefaults(
                suiteName: SharedConfig.appGroup)
            if let level = body["log-level"] as? String {
                guard let parsed = OrbitLog.level(
                    forLoglevel: level) else {
                    return .init(status: 400, json: [
                        "error": "log-level 无效"])
                }
                OrbitLog.minimumLevel = parsed
                OrbitLog.minimumFileLevel = parsed
            }
            if let limit = body["log-file-size-limit"] as? NSNumber {
                defaults?.set(limit.intValue,
                              forKey: "orbit.diag.logFileSizeLimit")
            }
            if let debug = body["debug-cpu-usage"] as? Bool {
                defaults?.set(debug, forKey: "orbit.diag.debugCPU")
            }
            return .init(status: 200, json: ["ok": true])
        case ("GET", "/v1/external_resources"):
            let urls = RemoteResources.remoteResourceURLs(
                profile: profile)
            let policyPaths = Set(profile.groups
                .compactMap(\.policyPath))
            let defines = urls.map { url -> [String: Any] in
                let key = Insecure.MD5.hash(data: Data(url.utf8))
                    .map { String(format: "%02x", $0) }.joined()
                let cached = RemoteResources.cachedResource(
                    for: url)
                return [
                    "path": url,
                    "type": policyPaths.contains(url)
                        ? "policy-path" : "ruleset",
                    "key": key,
                    "local": !url.hasPrefix("http"),
                    "ready": cached != nil,
                    "updatedAt": cached.map {
                        ISO8601DateFormatter().string(
                            from: $0.fetchedAt) as Any
                    } ?? NSNull(),
                    "updating": false,
                    "fromModule": false,
                ]
            }
            return .init(status: 200, json: ["defines": defines])
        case ("POST", "/v1/external_resources/update"):
            let key = body["key"] as? String ?? "all"
            let urls = RemoteResources.remoteResourceURLs(
                profile: profile)
            var result: [String: Any] = [:]
            for url in urls {
                let urlKey = Insecure.MD5.hash(
                    data: Data(url.utf8))
                    .map { String(format: "%02x", $0) }.joined()
                if key == "all" || key == urlKey {
                    result[urlKey] = "success"
                }
            }
            if result.isEmpty {
                return .init(status: 404,
                             json: ["error": "资源不存在"])
            }
            // 真刷新经隧道上下文异步下载并重新应用缓存；
            // 无隧道上下文如实 503（旧实现不下载直接
            // 回 success，客户端以为已更新）。
            guard let refresh = effectiveContext?
                    .refreshExternalResources,
                  refresh(key, profile) else {
                return tunnelUnavailable("外部资源更新")
            }
            LocalAPIExtra.recordEvent(
                "external_resources",
                message: "update key=\(key)")
            return .init(status: 200, json: result.mapValues {
                _ in "updating"
            })
        case ("GET", "/v1/mcp"), ("DELETE", "/v1/mcp"):
            // Streamable HTTP 无状态实现不支持服务端
            // SSE 流/会话删除，明确 405 而非 404。
            return .init(status: 405, json: [
                "error": "MCP 端点仅支持 POST",
            ])
        case ("POST", "/v1/mcp"):
            guard profile.generalBool("http-api-mcp") else {
                return .init(status: 403, json: [
                    "error": "http-api-mcp 未启用",
                ])
            }
            return MCPHandler.handle(
                body: body, profile: profile,
                ruleEngine: ruleEngine,
                context: effectiveContext)
        default:
            // 真桌面专属（系统代理开关/增强模式）；
            // profiles/list|check|switch 已在上方实现。
            let macOnly = [
                "/v1/features/system_proxy",
                "/v1/features/enhanced_mode",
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

    /// profiles/list 响应体（纯函数，库为空时只报
    /// 当前名一份，不编造其它配置）。
    static func profileListJSON(library: ProfileLibrary?,
                                fallbackName: String)
        -> [String: Any] {
        guard let library else {
            return ["profiles": [fallbackName],
                    "active": fallbackName,
                    "items": [["name": fallbackName,
                               "active": true]]]
        }
        return [
            "profiles": library.profiles.map(\.name),
            "active": library.active?.name ?? fallbackName,
            "items": library.profiles.map { stored in
                ["name": stored.name, "fileName": stored.fileName,
                 "id": stored.id,
                 "active": stored.id == library.activeID,
                 "managed": stored.sourceURL != nil]
                    as [String: Any]
            },
        ]
    }

    /// profiles/check 响应体：解析校验报告（错误/
    /// 警告分级），ok = 无 error 级问题。
    static func profileCheckJSON(text: String) -> [String: Any] {
        let result = SurgeParser.parse(text)
        let issues = result.issues.map { issue in
            ["level": issue.level == .error
                ? "error" : "warning",
             "message": issue.message] as [String: Any]
        }
        return [
            "ok": !result.issues.contains {
                $0.level == .error },
            "issues": issues,
            "proxies": result.profile.proxies.count,
            "groups": result.profile.groups.count,
            "rules": result.profile.rules.count,
        ]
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
