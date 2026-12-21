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
        switch method {
        case "initialize":
            return result([
                "protocolVersion": "2025-03-26",
                "capabilities": ["tools": [String: Any]()],
                "serverInfo": ["name": "Orbit", "version": "0.1.0"],
            ])
        case "notifications/initialized", "ping":
            return result([:])
        case "tools/list":
            return result(["tools": tools])
        case "tools/call":
            guard let params = body["params"] as? [String: Any],
                  let name = params["name"] as? String else {
                return error(-32602, "params.name 无效")
            }
            let arguments = params["arguments"]
                as? [String: Any] ?? [:]
            let text = callTool(
                name: name, arguments: arguments,
                profile: profile, ruleEngine: ruleEngine,
                context: context)
            return result([
                "content": [["type": "text",
                             "text": String(text.prefix(256 * 1024))]],
                "isError": false,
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
        ]
    }

    private static func callTool(
        name: String, arguments: [String: Any],
        profile: Profile, ruleEngine: RuleEngine?,
        context: LocalAPI.Context?) -> String {
        func dispatch(_ method: String, _ path: String,
                      _ body: [String: Any] = [:]) -> String {
            let response = LocalAPI.dispatch(
                method: method, path: path, body: body,
                profile: profile, ruleEngine: ruleEngine,
                context: context)
            let data = (try? JSONSerialization.data(
                withJSONObject: response.json)) ?? Data()
            return String(decoding: data, as: UTF8.self)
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
        default:
            return "未知工具：\(name)"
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
