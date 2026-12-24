import Foundation
import Network

/// 测速模式（设置页可选，App/Tunnel 经 App Group 共享同一选择）。
public enum LatencyMode: String, CaseIterable, Sendable {
    /// 到节点 host:port 的 TCP 握手延迟：快、轻，但端口可达而
    /// 代理认证失败时仍显示成功。
    case tcp
    /// 经代理向测试 URL 发 HTTP 请求（generate_204 类）测全程延迟：
    /// 能发现认证/转发故障，代价是更慢、更耗流量与连接。
    case http

    public var displayName: String {
        switch self {
        case .tcp: return "TCP 握手"
        case .http: return "经代理 HTTP"
        }
    }
}

/// 节点延迟测速（App 与 Tunnel 扩展共用），供 url-test / fallback 选优。
/// 两种模式见 LatencyMode；模式由 SharedConfig.latencyMode() 决定，
/// url-test/fallback 周期测速与 App 手动测速共用同一选择。
/// HTTP 模式测试 URL 按手册解析：节点 test-url >
/// [General] proxy-test-url/internet-test-url > 默认；
/// 组行旧参数 url= 无效果。
/// 仅支持 http:// 测试地址——经代理字节流之上无公开 API 再套 TLS，
/// https 测试地址在 HTTP 模式下测速失败（配置校验会警告），
/// DIRECT 节点除外（可直连 TLS）。
public enum LatencyTester {

    // MARK: - 单节点测速

    /// TCP 握手探活是否适用于该协议。TS/WG 无 host/port、
    /// Hy2/TUIC/MASQUE/ShadowQUIC 是 UDP/QUIC：TCP 探活
    /// 必然失败或无意义，会误判节点死亡（smart 标 failed）。
    /// 这类节点改走经代理 HTTP 测速；测速失败也不记
    /// 失败惩罚（见 RuleEngine.mergeLatencies）。
    public static func tcpProbeApplicable(
        kind: ProxyNode.Kind) -> Bool {
        ![.tailscale, .wireguard, .hysteria2, .tuic,
          .masque, .shadowquic].contains(kind)
    }

    /// 节点 test-timeout（秒）优先于组/调用方超时；
    /// 无效值忽略回退。内部钳制在各测速实现里做。
    static func effectiveTimeout(node: ProxyNode,
                                 fallback: TimeInterval)
        -> TimeInterval {
        if let raw = node.option("test-timeout"),
           let value = Double(raw.trimmingCharacters(
               in: .whitespaces)), value > 0 {
            return value
        }
        return fallback
    }

    /// WireGuard 是否应以握手延迟测速：节点未写
    /// test-url 且段内未配 dns-server 时，经代理
    /// HTTP 测速需在隧道内解析测试域名（无 DNS
    /// 只能本地解析泄漏/失败），改测握手延迟
    /// （Surge 语义）。写了 test-url 或 dns-server
    /// 则照常 HTTP 测速。
    public static func wireGuardUsesHandshakeProbe(
        node: ProxyNode) -> Bool {
        guard node.kind == .wireguard else { return false }
        let testURL = node.option("test-url")?
            .trimmingCharacters(in: .whitespaces) ?? ""
        let dns = node.option("wg-dns-server")?
            .trimmingCharacters(in: .whitespaces) ?? ""
        return testURL.isEmpty && dns.isEmpty
    }

    /// 节点 test-url 优先于组 test-url；无效回退组/默认。
    static func effectiveTestURL(node: ProxyNode,
                                 groupURL: String?) -> String {
        if let raw = node.option("test-url"),
           !raw.trimmingCharacters(in: .whitespaces).isEmpty,
           resolveTestURL(groupURL: raw) == raw {
            return raw
        }
        return resolveTestURL(groupURL: groupURL)
    }

    /// 测单个节点的 TCP 握手延迟（毫秒）。
    /// - direct 返回 0；reject、无 host/port 或连接失败/超时返回 nil。
    /// - TCP 探活不适用的协议（见 tcpProbeApplicable）
    ///   改走经代理 HTTP 测速（节点 test-url 或默认地址；
    ///   https 地址无法经代理套 TLS 时用默认 http 地址）。
    /// - Parameter timeout: 超时秒数，内部钳制到 0.5...30；
    ///   节点 test-timeout 优先。
    public static func test(node: ProxyNode, timeout requestedTimeout: TimeInterval = 5) async -> Int? {
        switch node.kind {
        case .direct: return 0
        case .reject: return nil
        default: break
        }
        let timeout = effectiveTimeout(
            node: node, fallback: requestedTimeout)
        if wireGuardUsesHandshakeProbe(node: node) {
            return try? await RustProtocols
                .probeWireGuardHandshake(
                    node: node,
                    timeout: min(max(timeout, 0.5), 30))
        }
        if !tcpProbeApplicable(kind: node.kind) {
            var url = effectiveTestURL(node: node, groupURL: nil)
            if url.lowercased().hasPrefix("https://") {
                url = defaultTestURL
            }
            return await testHTTP(node: node, timeout: timeout,
                                  testURL: url)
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

    /// 手册默认测试地址（proxy-test-url 与
    /// internet-test-url 缺省均为 http://bing.com/）。
    public static let defaultTestURL = "http://bing.com/"

    /// 解析实际测试 URL：组配置优先，空/非法回退默认。
    public static func resolveTestURL(groupURL: String?) -> String {
        guard let groupURL,
              !groupURL.trimmingCharacters(in: .whitespaces).isEmpty,
              let url = URL(string: groupURL), url.host != nil,
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https" else {
            return defaultTestURL
        }
        return groupURL
    }

    /// 并发批量大小：HTTP 模式每节点全程建连+请求，并发更保守。
    public static func batchSize(mode: LatencyMode) -> Int {
        mode == .http ? 8 : 16
    }

    /// 按模式测单个节点。http 模式经代理发 GET 测试 URL，
    /// 状态码 200...399 视为成功，返回全程耗时毫秒。
    public static func test(node: ProxyNode,
                            timeout requestedTimeout: TimeInterval = 5,
                            mode: LatencyMode,
                            testURL: String? = nil) async -> Int? {
        // 节点 test-url / test-timeout 优先于组配置。
        let timeout = effectiveTimeout(
            node: node, fallback: requestedTimeout)
        if wireGuardUsesHandshakeProbe(node: node) {
            return try? await RustProtocols
                .probeWireGuardHandshake(
                    node: node,
                    timeout: min(max(timeout, 0.5), 30))
        }
        let url = effectiveTestURL(node: node, groupURL: testURL)
        switch mode {
        case .tcp:
            if tcpProbeApplicable(kind: node.kind) {
                return await test(node: node, timeout: timeout)
            }
            // UDP/overlay 协议 TCP 探活不适用：经代理测速；
            // https 测试地址无法套 TLS 时用默认 http 地址，
            // 不把「测不了」记成节点失败。
            return await testHTTP(
                node: node, timeout: timeout,
                testURL: url.lowercased().hasPrefix("https://")
                    ? defaultTestURL : url)
        case .http:
            return await testHTTP(node: node, timeout: timeout,
                                  testURL: url)
        }
    }

    /// 经代理 HTTP 测速实现：Upstream.connect 建连到测试主机，
    /// 发 origin-form GET，读响应头判状态码。整体超时封顶：
    /// 到期取消字节流使在途收发以错误结束。
    static func testHTTP(node: ProxyNode, timeout: TimeInterval,
                         testURL: String) async -> Int? {
        if node.kind == .reject { return nil }
        guard let url = URL(string: testURL), let host = url.host,
              let scheme = url.scheme?.lowercased() else { return nil }
        let isHTTPS = scheme == "https"
        // https 测试地址经代理无法再套 TLS（字节流无 TLS 升级 API）；
        // DIRECT 可直连 TLS，其余明确失败而非假装测了。
        if isHTTPS, node.kind != .direct { return nil }
        let port = url.port ?? (isHTTPS ? 443 : 80)
        let clamped = min(max(timeout, 0.5), 30)
        let start = Date()
        let stream: any ByteStream
        do {
            if isHTTPS {
                let conn = try await Upstream.tcpConnect(
                    host: host, port: port, useTLS: true,
                    timeout: clamped)
                stream = NWConnectionStream(conn)
            } else {
                stream = try await withTimeout(clamped) {
                    try await Upstream.connect(node: node,
                                               targetHost: host,
                                               targetPort: port,
                                               timeout: clamped)
                }
            }
        } catch {
            return nil
        }
        defer { stream.cancel() }
        var path = url.path.isEmpty ? "/" : url.path
        if let query = url.query { path += "?" + query }
        let hostHeader = url.port.map { "\(host):\($0)" } ?? host
        // 手册：HTTP HEAD 测速；第一轮建连、第二轮在复用
        // 连接上再发 HEAD，报告第二轮耗时（近似纯 RTT，
        // 不含握手）。不支持复用时回退第一轮全程耗时。
        let request = "HEAD \(path) HTTP/1.1\r\nHost: \(hostHeader)\r\n"
            + "User-Agent: Orbit-LatencyTest\r\n"
            + "Connection: keep-alive\r\n\r\n"
        func round() async throws -> Int {
            try await withTimeout(
                max(0.5, clamped - Date().timeIntervalSince(start)),
                onTimeout: { stream.cancel() }) {
                try await stream.send(Data(request.utf8))
                return try await readHTTPStatus(stream: stream)
            }
        }
        do {
            let status = try await round()
            guard (200...399).contains(status) else { return nil }
            let firstMs = max(
                1, Int(Date().timeIntervalSince(start) * 1000))
            let secondStart = Date()
            if let second = try? await round(),
               (200...399).contains(second) {
                return max(
                    1, Int(Date().timeIntervalSince(secondStart)
                        * 1000))
            }
            return firstMs
        } catch {
            return nil
        }
    }

    /// 读响应头并解析状态码（上限 64KiB，超限/畸形抛错）。
    static func readHTTPStatus(stream: any ByteStream) async throws -> Int {
        var buffer = Data()
        // 分隔符只查新增段（回退 3 字节防跨块切割）：
        // 此前每块 range(of:) 从头重扫整个缓冲，
        // 64KiB 头小块到达时 O(n^2)。
        var searched = 0
        while !Self.containsHeaderEnd(
            buffer, from: searched) {
            if buffer.count > 64 * 1024 {
                throw Upstream.UpstreamError.handshakeFailed("测速响应头过大")
            }
            searched = max(0, buffer.count - 3)
            guard let chunk = try await stream.receive() else { break }
            buffer += chunk
        }
        guard let status = parseHTTPStatus(head: buffer) else {
            throw Upstream.UpstreamError.handshakeFailed("测速响应无状态行")
        }
        return status
    }

    /// buffer[from...] 是否含 CRLFCRLF（供单测）。
    static func containsHeaderEnd(
        _ buffer: Data, from: Int) -> Bool {
        guard buffer.count >= 4 else { return false }
        let start = max(0, min(from, buffer.count - 4))
        return buffer.withUnsafeBytes { raw -> Bool in
            let bytes = raw.bindMemory(to: UInt8.self)
            var i = start
            while i + 3 < bytes.count {
                if bytes[i] == 0x0D, bytes[i + 1] == 0x0A,
                   bytes[i + 2] == 0x0D,
                   bytes[i + 3] == 0x0A {
                    return true
                }
                i += 1
            }
            return false
        }
    }

    /// 从响应头字节解析状态码（纯逻辑，供测试）。
    /// 只扫第一行字节：此前整头转 String +
    /// components 切全部行，只为取状态码三位数字。
    public static func parseHTTPStatus(head: Data) -> Int? {
        // 首行须以 HTTP/ 开头（与旧口径一致）。
        let prefix: [UInt8] = [72, 84, 84, 80, 47]  // HTTP/
        guard head.count > prefix.count,
              head.prefix(prefix.count).elementsEqual(prefix)
        else { return nil }
        // 跳过版本段到第一个空格，再读连续数字。
        var index = head.startIndex + prefix.count
        while index < head.endIndex, head[index] != 0x20 {
            // 版本段出现 CR/LF 即无状态码（畸形）。
            if head[index] == 0x0D || head[index] == 0x0A {
                return nil
            }
            index += 1
        }
        while index < head.endIndex, head[index] == 0x20 {
            index += 1
        }
        var status = 0
        var digits = 0
        while index < head.endIndex,
              head[index] >= 0x30, head[index] <= 0x39 {
            status = status * 10 + Int(head[index] - 0x30)
            digits += 1
            if digits > 9 { return nil }
            index += 1
        }
        return digits > 0 ? status : nil
    }

    /// 异步超时竞速：到期抛错（调用方负责取消底层流；
    /// 建连阶段的 NWConnection 由 Upstream 自身超时兜底回收）。
    private static func withTimeout<T: Sendable>(
        _ seconds: TimeInterval,
        onTimeout: @escaping @Sendable () -> Void = {},
        _ body: @escaping @Sendable () async throws -> T) async throws -> T {
        try await withThrowingTaskGroup(of: T.self) { group in
            group.addTask { try await body() }
            group.addTask {
                try await Task.sleep(
                    nanoseconds: UInt64(seconds * 1_000_000_000))
                // 取消底层流，使在途 receive 以错误结束，
                // 否则任务组会等 body 任务自然结束、超时形同虚设。
                onTimeout()
                throw Upstream.UpstreamError.connectFailed("测速超时")
            }
            guard let result = try await group.next() else {
                throw Upstream.UpstreamError.connectFailed("测速无结果")
            }
            group.cancelAll()
            return result
        }
    }

    /// 并发测一批节点，只保留成功者（节点名 -> 毫秒）。
    /// 并发上限 16：订阅节点可能很多，避免同时开几百条连接耗尽
    /// 文件描述符 / 扩展内存；分批执行，批内并发。
    public static func testNodes(
        _ nodes: [ProxyNode], timeout: TimeInterval = 5,
        mode: LatencyMode? = nil,
        testURL: String? = nil,
        urlForNode: (@Sendable (ProxyNode) -> String?)? = nil,
        timeoutForNode: (@Sendable (ProxyNode) -> TimeInterval)? = nil
    ) async -> [String: Int] {
        let mode = mode ?? SharedConfig.latencyMode()
        // 按名去重（同名节点只测一次），保持原顺序。
        var seen = Set<String>()
        let unique = nodes.filter { seen.insert($0.name).inserted }
        var results: [String: Int] = [:]
        // 滑动窗口并发（上限不变）：此前分批屏障，
        // 一批里一个慢节点（等满超时）拖住整批槽位，
        // 总时长与射频唤醒时间都被拉长；现完成一个
        // 立即补一个。
        let pairs = await slidingWindow(
            items: unique, limit: batchSize(mode: mode)
        ) { node in
            (node.name, await test(
                node: node,
                timeout: timeoutForNode?(node) ?? timeout,
                mode: mode,
                testURL: urlForNode?(node) ?? testURL))
        }
        for (name, latency) in pairs {
            if let latency { results[name] = latency }
        }
        return results
    }

    /// 滑动窗口并发执行：至多 limit 个在途，完成
    /// 一个补一个（非分批屏障）；任务取消后不再补新
    /// 项，在途项等其自然结束。结果顺序为完成序。
    /// 供单测。
    static func slidingWindow<Item: Sendable, Output: Sendable>(
        items: [Item], limit: Int,
        work: @escaping @Sendable (Item) async -> Output
    ) async -> [Output] {
        guard !items.isEmpty, limit > 0 else { return [] }
        return await withTaskGroup(of: Output.self) { group in
            var next = 0
            var outputs: [Output] = []
            outputs.reserveCapacity(items.count)
            while next < min(limit, items.count) {
                let item = items[next]
                next += 1
                group.addTask { await work(item) }
            }
            for await output in group {
                outputs.append(output)
                if next < items.count, !Task.isCancelled {
                    let item = items[next]
                    next += 1
                    group.addTask { await work(item) }
                }
            }
            return outputs
        }
    }

    // MARK: - 策略组测速

    /// 把策略组成员递归展开到具体节点（成员是组时继续展开，防环、去重）。
    /// 成员装配复用 RuleEngine.assembledMembers，与选路
    /// 同口径：include-all-proxies / include-other-group /
    /// policy-regex-filter 纳入的节点同样测速。
    /// 展开顺序与配置顺序一致；未知成员名跳过。
    public static func expandedNodes(of group: ProxyGroup, profile: Profile) -> [ProxyNode] {
        var visitedGroups = Set<String>()
        var seenNodes = Set<String>()
        var nodes: [ProxyNode] = []
        func expand(_ group: ProxyGroup) {
            for member in RuleEngine.assembledMembers(
                of: group, profile: profile) {
                if let node = profile.proxy(named: member) {
                    if seenNodes.insert(node.name).inserted { nodes.append(node) }
                } else if let sub = profile.group(named: member),
                          visitedGroups.insert(sub.name).inserted {
                    expand(sub)
                }
                // 未知成员：跳过（配置校验阶段已报告）。
            }
        }
        visitedGroups.insert(group.name)
        expand(group)
        return nodes
    }

    /// 测一个策略组的全部成员节点，只保留成功者。
    /// 手册解析顺序：测试 URL = 节点 test-url >
    /// [General] proxy-test-url（代理）/internet-test-url
    /// （直连类）> http://bing.com/；组行旧参数 url=
    /// 无效果。单测超时 = 节点 test-timeout >
    /// [General] test-timeout > 5 秒（直连类 10 秒）；
    /// 组 timeout 只是候选延迟过滤，不是测速超时。
    public static func testGroup(_ group: ProxyGroup, profile: Profile) async -> [String: Int] {
        await testGroup(
            group, profile: profile,
            nodes: expandedNodes(of: group, profile: profile))
    }

    /// 同 testGroup，但节点已由调用方展开（周期测速
    /// 循环先展开算 testedNames，此前 testGroup 内
    /// 再展开一遍，成员装配/去重付两次）。
    static func testGroup(
        _ group: ProxyGroup, profile: Profile,
        nodes: [ProxyNode]) async -> [String: Int] {
        let general = profile.general
        let generalTimeout = general["test-timeout"]
            .flatMap { TimeInterval($0) }
        return await testNodes(
            nodes,
            timeout: generalTimeout ?? 5,
            urlForNode: { node in
                node.kind == .direct
                    ? general["internet-test-url"]
                    : general["proxy-test-url"]
            },
            timeoutForNode: { node in
                generalTimeout
                    ?? (node.kind == .direct ? 10 : 5)
            })
    }

    // MARK: - 共享存储（App Group UserDefaults，App 与 Tunnel 互通）

    private static let latenciesKey = "nodeLatencies"
    private static let updatedAtKey = "nodeLatenciesUpdatedAt"

    /// suite 实例进程内缓存：此前每次访问现构造
    /// （loadLatencies 一轮两次、首页 2 秒轮询），
    /// UserDefaults 本身线程安全可共享。
    private static let defaults: UserDefaults? =
        UserDefaults(suiteName: SharedConfig.appGroup)

    /// 全量保存延迟表（覆盖旧值）并更新时间戳。
    public static func saveLatencies(_ latencies: [String: Int]) {
        SharedFileCoordinator.withLock { write(latencies) }
    }

    /// 合并一轮测速结果：成功者写入新值；本轮测过但失败的节点删除旧值
    /// （否则 fallback 会把已挂掉的节点误判为存活）。未测的节点保持不变。
    public static func updateLatencies(_ results: [String: Int], testedNames: Set<String>) {
        // 跨进程读-改-写在同一把锁内（App 手动测速与 Tunnel 周期
        // 测速并发时不互相覆盖）。
        SharedFileCoordinator.withLock {
            updateLatenciesLocked(results, testedNames: testedNames)
        }
    }

    private static func updateLatenciesLocked(_ results: [String: Int],
                                              testedNames: Set<String>) {
        var current = loadLatencies()
        for name in testedNames where results[name] == nil {
            current.removeValue(forKey: name)
        }
        current.merge(results) { _, new in new }
        write(current)
    }

    /// 解码缓存（updatedAt 时间戳 -> 表）：首页
    /// 2 秒轮询 + Live Activity 30 秒刷新此前每轮
    /// 整表 JSON 解码（节点多时上千条），测速结果
    /// 分钟级才变一次。write 先写数据后写时间戳，
    /// 见到新时间戳即数据已就绪；时间戳未变回
    /// 缓存，只剩一次 defaults double 读取。
    private static let loadCacheLock = NSLock()
    private static var loadCache:
        (updatedAt: Double, value: [String: Int])?

    /// 读取共享延迟表；无数据或解码失败返回空表。
    public static func loadLatencies() -> [String: Int] {
        let updatedAt = defaults?.object(forKey: updatedAtKey)
            as? Double
        if let updatedAt {
            loadCacheLock.lock()
            let cached = loadCache
            loadCacheLock.unlock()
            if let cached, cached.updatedAt == updatedAt {
                return cached.value
            }
        }
        guard let data = defaults?.data(forKey: latenciesKey),
              let value = try? JSONDecoder().decode([String: Int].self, from: data) else {
            return [:]
        }
        if let updatedAt {
            loadCacheLock.lock()
            loadCache = (updatedAt, value)
            loadCacheLock.unlock()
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
        SharedFileCoordinator.withLock {
            defaults?.removeObject(forKey: latenciesKey)
            defaults?.removeObject(forKey: updatedAtKey)
        }
        loadCacheLock.lock()
        loadCache = nil
        loadCacheLock.unlock()
    }

    private static func write(_ latencies: [String: Int]) {
        guard let defaults, let data = try? JSONEncoder().encode(latencies) else { return }
        defaults.set(data, forKey: latenciesKey)
        let now = Date().timeIntervalSince1970
        defaults.set(now, forKey: updatedAtKey)
        // 本进程刚写的表直接入缓存，免下轮自解码。
        loadCacheLock.lock()
        loadCache = (now, latencies)
        loadCacheLock.unlock()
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
