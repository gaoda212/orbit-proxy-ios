import Foundation
import Network

/// 节点延迟测速（App 与 Tunnel 扩展共用），供 url-test / fallback 选优。
///
/// 重要说明：这里测的是到节点 host:port 的 **TCP 握手延迟**（建连耗时），
/// 不是经代理转发到 testURL 的 HTTP 延迟。原因：各协议（ss/trojan/vless 等）
/// 的完整握手 + 转发测速成本高、且扩展内存有限；TCP 握手延迟足以反映节点
/// 可达性与大致快慢，足够 url-test 选优与 fallback 探活。代价是：节点端口
/// 可达但代理服务本身异常（密码错误、上游故障）时测速仍会显示成功。
/// 后续若要更准，可对 http/socks5 节点做经代理的 generate_204 请求。
public enum LatencyTester {

    // MARK: - 单节点测速

    /// 测单个节点的 TCP 握手延迟（毫秒）。
    /// - direct 返回 0；reject、无 host/port 或连接失败/超时返回 nil。
    /// - Parameter timeout: 超时秒数，内部钳制到 0.5...30。
    public static func test(node: ProxyNode, timeout: TimeInterval = 5) async -> Int? {
        switch node.kind {
        case .direct: return 0
        case .reject: return nil
        default: break
        }
        guard let host = node.host, !host.isEmpty,
              let port = node.port, (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(rawValue: UInt16(port)) else {
            return nil
        }
        let clamped = min(max(timeout, 0.5), 30)
        let probe = TCPProbe(host: host, port: nwPort)
        // 外层任务取消时立即断开连接，避免悬挂到超时。
        return await withTaskCancellationHandler {
            await probe.run(timeout: clamped)
        } onCancel: {
            probe.cancel()
        }
    }

    /// 并发测一批节点，只保留成功者（节点名 -> 毫秒）。
    /// 并发上限 16：订阅节点可能很多，避免同时开几百条连接耗尽
    /// 文件描述符 / 扩展内存；分批执行，批内并发。
    public static func testNodes(_ nodes: [ProxyNode], timeout: TimeInterval = 5) async -> [String: Int] {
        // 按名去重（同名节点只测一次），保持原顺序。
        var seen = Set<String>()
        let unique = nodes.filter { seen.insert($0.name).inserted }
        var results: [String: Int] = [:]
        let batchSize = 16
        var index = 0
        while index < unique.count {
            if Task.isCancelled { break }
            let batch = Array(unique[index..<min(index + batchSize, unique.count)])
            index += batch.count
            await withTaskGroup(of: (String, Int?).self) { group in
                for node in batch {
                    group.addTask { (node.name, await test(node: node, timeout: timeout)) }
                }
                for await (name, latency) in group {
                    if let latency { results[name] = latency }
                }
            }
        }
        return results
    }

    // MARK: - 策略组测速

    /// 把策略组成员递归展开到具体节点（成员是组时继续展开，防环、去重）。
    /// 展开顺序与配置顺序一致；未知成员名跳过。
    public static func expandedNodes(of group: ProxyGroup, profile: Profile) -> [ProxyNode] {
        var visitedGroups = Set<String>()
        var seenNodes = Set<String>()
        var nodes: [ProxyNode] = []
        func expand(_ members: [String]) {
            for member in members {
                if let node = profile.proxy(named: member) {
                    if seenNodes.insert(node.name).inserted { nodes.append(node) }
                } else if let sub = profile.group(named: member),
                          visitedGroups.insert(sub.name).inserted {
                    expand(sub.members)
                }
                // 未知成员：跳过（配置校验阶段已报告）。
            }
        }
        visitedGroups.insert(group.name)
        expand(group.members)
        return nodes
    }

    /// 测一个策略组的全部成员节点，只保留成功者。
    /// 超时取组配置 timeout（秒），未配置默认 5 秒。
    public static func testGroup(_ group: ProxyGroup, profile: Profile) async -> [String: Int] {
        let timeout = TimeInterval(group.timeout ?? 5)
        return await testNodes(expandedNodes(of: group, profile: profile), timeout: timeout)
    }

    // MARK: - 共享存储（App Group UserDefaults，App 与 Tunnel 互通）

    private static let latenciesKey = "nodeLatencies"
    private static let updatedAtKey = "nodeLatenciesUpdatedAt"

    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConfig.appGroup)
    }

    /// 全量保存延迟表（覆盖旧值）并更新时间戳。
    public static func saveLatencies(_ latencies: [String: Int]) {
        write(latencies)
    }

    /// 合并一轮测速结果：成功者写入新值；本轮测过但失败的节点删除旧值
    /// （否则 fallback 会把已挂掉的节点误判为存活）。未测的节点保持不变。
    public static func updateLatencies(_ results: [String: Int], testedNames: Set<String>) {
        var current = loadLatencies()
        for name in testedNames where results[name] == nil {
            current.removeValue(forKey: name)
        }
        current.merge(results) { _, new in new }
        write(current)
    }

    /// 读取共享延迟表；无数据或解码失败返回空表。
    public static func loadLatencies() -> [String: Int] {
        guard let data = defaults?.data(forKey: latenciesKey),
              let value = try? JSONDecoder().decode([String: Int].self, from: data) else {
            return [:]
        }
        return value
    }

    /// 上次保存延迟的时间；从未保存返回 nil。
    public static func lastUpdatedAt() -> Date? {
        guard let defaults, defaults.object(forKey: updatedAtKey) != nil else { return nil }
        return Date(timeIntervalSince1970: defaults.double(forKey: updatedAtKey))
    }

    /// 延迟数据是否过期：从未测过、或距上次保存超过 maxAge 秒。
    public static func isStale(maxAge: TimeInterval = 600) -> Bool {
        guard let updated = lastUpdatedAt() else { return true }
        return Date().timeIntervalSince(updated) > maxAge
    }

    /// 清空共享延迟表与时间戳。
    public static func clearLatencies() {
        defaults?.removeObject(forKey: latenciesKey)
        defaults?.removeObject(forKey: updatedAtKey)
    }

    private static func write(_ latencies: [String: Int]) {
        guard let defaults, let data = try? JSONEncoder().encode(latencies) else { return }
        defaults.set(data, forKey: latenciesKey)
        defaults.set(Date().timeIntervalSince1970, forKey: updatedAtKey)
    }
}

/// 一次 TCP 建连探活：ready 时返回耗时毫秒，failed/cancelled/超时返回 nil。
/// 用锁保证 continuation 只 resume 一次（状态回调、超时、取消三路竞争）。
private final class TCPProbe: @unchecked Sendable {
    private let connection: NWConnection
    private let lock = NSLock()
    private var continuation: CheckedContinuation<Int?, Never>?
    private var finished = false

    init(host: String, port: NWEndpoint.Port) {
        connection = NWConnection(host: NWEndpoint.Host(host), port: port, using: .tcp)
    }

    func run(timeout: TimeInterval) async -> Int? {
        await withCheckedContinuation { cont in
            lock.lock()
            if finished {
                // 取消先于 run 到达：直接返回 nil，避免 continuation 悬挂。
                lock.unlock()
                cont.resume(returning: nil)
                return
            }
            continuation = cont
            lock.unlock()

            let start = Date()
            connection.stateUpdateHandler = { [weak self] state in
                guard let self else { return }
                switch state {
                case .ready:
                    let ms = Int(Date().timeIntervalSince(start) * 1000)
                    self.finish(max(1, ms))
                case .failed, .cancelled:
                    self.finish(nil)
                default:
                    // setup / preparing / waiting：继续等，超时兜底。
                    break
                }
            }
            connection.start(queue: .global(qos: .utility))
            DispatchQueue.global(qos: .utility).asyncAfter(deadline: .now() + timeout) { [weak self] in
                self?.finish(nil)
            }
        }
    }

    func cancel() { finish(nil) }

    private func finish(_ value: Int?) {
        lock.lock()
        guard !finished else { lock.unlock(); return }
        finished = true
        let cont = continuation
        continuation = nil
        lock.unlock()
        connection.stateUpdateHandler = nil
        connection.cancel()
        cont?.resume(returning: value)
    }
}
