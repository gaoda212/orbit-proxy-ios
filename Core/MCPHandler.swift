import Foundation
import Network

/// HTTP API MCP 端点（/v1/mcp，Streamable HTTP 无状态）：
/// JSON-RPC initialize / tools/list / tools/call，
/// 工具覆盖 CLI 能力子集（出站模式、策略、规则、流量、
/// DNS flush、模块开关），结果截断 256KB。
enum MCPHandler {
    static func handle(body: [String: Any], profile: Profile,
                       ruleEngine: RuleEngine?,
                       context: LocalAPI.Context?)
        -> LocalAPI.Response {
        let id = body["id"] ?? NSNull()
        let method = body["method"] as? String ?? ""
        func result(_ value: [String: Any]) -> LocalAPI.Response {
            .init(status: 200, json: [
                "jsonrpc": "2.0", "id": id, "result": value,
            ])
        }
        func error(_ code: Int, _ message: String)
            -> LocalAPI.Response {
            .init(status: 200, json: [
                "jsonrpc": "2.0", "id": id,
                "error": ["code": code, "message": message],
            ])
        }
        // JSON-RPC 通知（无 id）不回响应体：Streamable
        // HTTP 以 202 空体受理（旧实现回 result:{}，
        // 严格客户端会把通知响应判为协议错误）。
        if method.hasPrefix("notifications/") {
            return .init(status: 202, rawData: Data(),
                         contentType: "application/json")
        }
        guard body["jsonrpc"] as? String == "2.0"
                || body["jsonrpc"] == nil, !method.isEmpty else {
            return error(-32600, "无效的 JSON-RPC 请求")
        }
        switch method {
        case "initialize":
            // 协议版本协商：客户端版本在支持集内则回
            // 同版本，否则回本端最新支持版本。
            let supported = ["2024-11-05", "2025-03-26",
                             "2025-06-18"]
            let requested = (body["params"] as? [String: Any])?["protocolVersion"] as? String
            return result([
                "protocolVersion": requested.flatMap {
                    supported.contains($0) ? $0 : nil
                } ?? "2025-06-18",
                "capabilities": ["tools": ["listChanged": false]],
                "serverInfo": ["name": "Orbit", "version": "1.0.10"],
            ])
        case "ping":
            return result([:])
        case "tools/list":
            return result(["tools": tools])
        case "tools/call":
            guard let params = body["params"] as? [String: Any],
                  let name = params["name"] as? String else {
                return error(-32602, "params.name 无效")
            }
            if params["arguments"] != nil,
               !(params["arguments"] is [String: Any]) {
                return error(-32602, "params.arguments 必须是对象")
            }
            let arguments = params["arguments"]
                as? [String: Any] ?? [:]
            guard tools.contains(where: {
                $0["name"] as? String == name
            }) else {
                return error(-32602, "未知工具：\(name)")
            }
            let outcome = callTool(
                name: name, arguments: arguments,
                profile: profile, ruleEngine: ruleEngine,
                context: context)
            return result([
                "content": [["type": "text",
                             "text": String(outcome.text
                                 .prefix(256 * 1024))]],
                // dispatch 非 2xx 如实标 isError（旧实现
                // 恒 false，失败被客户端当成功结果）。
                "isError": outcome.isError,
            ])
        default:
            return error(-32601, "方法不存在：\(method)")
        }
    }

    private static var tools: [[String: Any]] {
        [
            ["name": "get_outbound_mode",
             "description": "Get outbound mode",
             "inputSchema": ["type": "object"]],
            ["name": "set_outbound_mode",
             "description": "Set outbound mode (rule/direct/proxy)",
             "inputSchema": ["type": "object",
                             "properties": ["mode": ["type": "string"]],
                             "required": ["mode"]]],
            ["name": "list_policies",
             "description": "List proxies and policy groups",
             "inputSchema": ["type": "object"]],
            ["name": "select_policy",
             "description": "Select policy in a group",
             "inputSchema": ["type": "object",
                             "properties": [
                                 "group_name": ["type": "string"],
                                 "policy": ["type": "string"]],
                             "required": ["group_name", "policy"]]],
            ["name": "list_rules",
             "description": "List rules",
             "inputSchema": ["type": "object"]],
            ["name": "traffic",
             "description": "Traffic totals",
             "inputSchema": ["type": "object"]],
            ["name": "dns_flush",
             "description": "Flush DNS cache",
             "inputSchema": ["type": "object"]],
            ["name": "recent_requests",
             "description": "Recent requests",
             "inputSchema": ["type": "object"]],
            ["name": "list_modules",
             "description": "List installed modules",
             "inputSchema": ["type": "object"]],
            ["name": "set_module_enabled",
             "description": "Enable or disable a module by name",
             "inputSchema": ["type": "object",
                             "properties": [
                                 "name": ["type": "string"],
                                 "enabled": ["type": "boolean"]],
                             "required": ["name", "enabled"]]],
            ["name": "dns_status",
             "description": "DNS servers, Fake-IP and cache stats",
             "inputSchema": ["type": "object"]],
            ["name": "dns_cache_entries",
             "description": "DNS cache entries: domain, records, remaining TTL, source",
             "inputSchema": ["type": "object"]],
            ["name": "test_policy_group",
             "description": "Start latency test for a policy group",
             "inputSchema": ["type": "object",
                             "properties": [
                                 "group_name": ["type": "string"]],
                             "required": ["group_name"]]],
        ]
    }

    private static func callTool(
        name: String, arguments: [String: Any],
        profile: Profile, ruleEngine: RuleEngine?,
        context: LocalAPI.Context?)
        -> (text: String, isError: Bool) {
        func dispatch(_ method: String, _ path: String,
                      _ body: [String: Any] = [:])
            -> (text: String, isError: Bool) {
            let response = LocalAPI.dispatch(
                method: method, path: path, body: body,
                profile: profile, ruleEngine: ruleEngine,
                context: context)
            let data = (try? JSONSerialization.data(
                withJSONObject: response.json)) ?? Data()
            return (String(decoding: data, as: UTF8.self),
                    !(200..<300).contains(response.status))
        }
        switch name {
        case "get_outbound_mode":
            return dispatch("GET", "/v1/outbound")
        case "set_outbound_mode":
            return dispatch("POST", "/v1/outbound", arguments)
        case "list_policies":
            return dispatch("GET", "/v1/policies")
        case "select_policy":
            return dispatch("POST", "/v1/policy_groups/select",
                            arguments)
        case "list_rules":
            return dispatch("GET", "/v1/rules")
        case "traffic":
            return dispatch("GET", "/v1/traffic")
        case "dns_flush":
            return dispatch("POST", "/v1/dns/flush")
        case "recent_requests":
            return dispatch("GET", "/v1/requests/recent")
        case "list_modules":
            return dispatch("GET", "/v1/modules")
        case "set_module_enabled":
            return dispatch("POST", "/v1/modules", arguments)
        case "dns_status":
            return dispatch("GET", "/v1/dns")
        case "dns_cache_entries":
            return dispatch("GET", "/v1/dns/cache")
        case "test_policy_group":
            return dispatch("POST", "/v1/policy_groups/test",
                            arguments)
        default:
            return ("未知工具：\(name)", true)
        }
    }
}

/// dns_delay 同步测量：UDP DNS 查询计时。
enum DNSDelayTester {
    static func measure(host: String, port: Int) async -> Bool {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(
                rawValue: UInt16(port)) else { return false }
        let connection = NWConnection(
            host: NWEndpoint.Host(host),
            port: nwPort,
            using: .udp)
        let queue = DispatchQueue(label: "orbit.dnsdelay")
        connection.start(queue: queue)
        defer { connection.cancel() }
        // 查询 example.com A 记录。
        var query = Data([0x12, 0x34, 0x01, 0x00, 0, 1, 0, 0,
                          0, 0, 0, 0])
        for label in ["example", "com"] {
            query.append(UInt8(label.count))
            query.append(Data(label.utf8))
        }
        query.append(contentsOf: [0, 0, 1, 0, 1])
        return await withCheckedContinuation { continuation in
            let box = ResumeOnceBool(continuation)
            connection.send(content: query,
                            completion: .contentProcessed { error in
                if error != nil { box.resume(false) }
            })
            connection.receiveMessage { data, _, _, error in
                box.resume(error == nil && (data?.count ?? 0) > 12)
            }
            queue.asyncAfter(deadline: .now() + 5) {
                box.resume(false)
            }
        }
    }
}

private final class ResumeOnceBool: @unchecked Sendable {
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Bool, Never>?
    init(_ continuation: CheckedContinuation<Bool, Never>) {
        self.continuation = continuation
    }
    func resume(_ value: Bool) {
        lock.lock()
        let continuation = self.continuation
        self.continuation = nil
        lock.unlock()
        continuation?.resume(returning: value)
    }
}
