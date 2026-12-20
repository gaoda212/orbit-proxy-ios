import Foundation

/// block-quic 决策（Surge 手册）：
/// - [General] block-quic: per-policy（默认）/ all-proxy /
///   all / always-allow。
/// - 每策略 block-quic=auto|on|off|adaptive：缺省时代理
///   默认阻断、DIRECT 不阻断。
/// - adaptive：先阻断；3 秒内同 host 有 TCP 到达则保持
///   阻断；0.5 秒无 TCP 且 3 秒内 QUIC 重试则放行并记住
///   （LRU 200 host）；tether.edge.apple /
///   mask.icloud.com 恒阻断。
public final class BlockQUICDecider: @unchecked Sendable {
    public static let shared = BlockQUICDecider()

    /// 每策略 block-quic 合法值（手册 auto/on/off/adaptive；
    /// true/false 为旧配置兼容形）。校验层用它对非法值明确
    /// 报错，不把拼写错误静默当 auto。
    public static func isValidPolicyValue(_ raw: String) -> Bool {
        ["auto", "on", "off", "adaptive", "true", "false"]
            .contains(raw.trimmingCharacters(in: .whitespaces)
                .lowercased())
    }

    /// [General] block-quic 合法值。
    public static func isValidGeneralValue(_ raw: String) -> Bool {
        ["per-policy", "all-proxy", "all", "always-allow",
         "true", "false"]
            .contains(raw.trimmingCharacters(in: .whitespaces)
                .lowercased())
    }
    private let lock = NSLock()
    private var firstBlocked: [String: Date] = [:]
    private var tcpArrived: [String: Date] = [:]
    private var allowed: [String] = [] // LRU 顺序

    public init() {}

    /// TCP 连接到达时调用（adaptive 判定用）。
    public func noteTCP(host: String) {
        lock.lock()
        tcpArrived[host.lowercased()] = Date()
        if tcpArrived.count > 512 {
            tcpArrived = tcpArrived.filter {
                Date().timeIntervalSince($0.value) < 60
            }
        }
        lock.unlock()
    }

    public func shouldBlock(host: String, node: ProxyNode,
                            general: [String: String]) -> Bool {
        let h = host.lowercased()
        if h == "tether.edge.apple" || h == "mask.icloud.com" {
            return true
        }
        let mode = (general["block-quic"] ?? "per-policy")
            .trimmingCharacters(in: .whitespaces).lowercased()
        switch mode {
        case "always-allow":
            return false
        case "all":
            return true
        case "all-proxy":
            return node.kind != .direct
        default: // per-policy
            let perPolicy = (node.option("block-quic") ?? "auto")
                .trimmingCharacters(in: .whitespaces).lowercased()
            switch perPolicy {
            case "on", "true":
                return true
            case "off", "false":
                return false
            case "adaptive":
                return adaptiveDecision(host: h)
            default: // auto
                return node.kind != .direct
            }
        }
    }

    private func adaptiveDecision(host: String) -> Bool {
        lock.lock(); defer { lock.unlock() }
        if allowed.contains(host) { return false }
        let now = Date()
        guard let first = firstBlocked[host] else {
            firstBlocked[host] = now
            if firstBlocked.count > 512 {
                firstBlocked = firstBlocked.filter {
                    now.timeIntervalSince($0.value) < 60
                }
            }
            return true
        }
        let elapsed = now.timeIntervalSince(first)
        if elapsed > 3 {
            // 窗口过期，重新开始观察。
            firstBlocked[host] = now
            return true
        }
        if let tcp = tcpArrived[host],
           tcp.timeIntervalSince(first) <= 3, tcp >= first {
            return true // TCP 已回退，保持阻断
        }
        if elapsed >= 0.5 {
            // 无 TCP 且 QUIC 重试：放行并记住（LRU 200）。
            allowed.removeAll { $0 == host }
            allowed.append(host)
            if allowed.count > 200 {
                allowed.removeFirst(allowed.count - 200)
            }
            firstBlocked.removeValue(forKey: host)
            return false
        }
        return true
    }
}
