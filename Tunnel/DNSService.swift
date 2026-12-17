import Foundation
import Network

// MARK: - DNS 服务（隧道内 DNS 拦截处理）
//
// 数据路径：系统/应用发往 UDP 53 的查询进入 TUN 后由 UDPRelay 转交本服务，
// 本服务返回完整 DNS 响应报文，UDPRelay 再封装成 IP/UDP 包回写 TUN
// （源地址伪装成客户端原本查询的 DNS 服务器地址）。
//
// 处理顺序：
// 1. 解析报文；畸形包 / 响应包（QR=1）直接丢弃（返回 nil）。
// 2. 按问题域名做规则决策（RuleEngine.decision）：
//    - REJECT → NXDOMAIN 应答（广告/追踪域名快速失败，不发上游查询）。
// 3. Fake-IP 开启（[General] fake-ip=true，默认关）且决策非 DIRECT 时：
//    - A 查询 → 分配假 IP 应答，真实解析推迟到连接建立时由代理端完成，
//      域名不经本地 DNS 泄漏，IP-CIDR 规则对这类域名不生效（已知取舍，
//      与 Surge 增强模式一致）；
//    - AAAA / HTTPS / SVCB 查询 → NOERROR 空应答（NODATA），迫使客户端
//      走 IPv4 假 IP，避免真实 IPv6 地址与 HTTPS 记录的 IP hint 绕过分流；
//    - 其它类型（TXT/MX/…）→ 转发上游真实查询。
//    DIRECT 域名不发假 IP：直连需要真实地址，且其 DNS 本就应本地解析。
//    若决策在查询后变化（切组等），UDPRelay 凭假 IP 还原域名后重新决策，
//    DIRECT 时以域名直连（系统解析），不依赖假 IP 本身。
// 4. 其余查询转发上游：
//    - 配置了 encrypted-dns-server（DoH）→ 只走 DoH（RFC 8484
//      application/dns-message POST）；失败返回 SERVFAIL，不静默降级到
//      明文 DNS，避免用户以为加密却泄漏查询。
//    - 否则按 dns-server 列表顺序逐个 UDP 查询，首个有效响应胜出；
//      未配置时用 8.8.8.8 兜底。
//    - 上游查询由扩展进程直接发出，不进入自身隧道（Packet Tunnel
//      Provider 的流量天然绕过隧道），故无回环；DoH 的主机名也由系统
//      在隧道外解析。注意这意味着 DNS 上游本身不经代理节点——与 Surge
//      dns-server 的语义一致（需要防污染请用 DoH 或 Fake-IP）。
//
// 与现有路径的冲突与开关：默认（fake-ip 关、无 DoH）时本服务只是把
// 原本进入 TUN 后被丢弃的 DNS 包转发到配置的 dns-server 并回填响应，
// 修复 MVP 下「非系统代理流量 DNS 黑洞」的问题，不改变系统 HTTP 代理
// 路径的行为。Fake-IP 默认关，因为它改变解析结果语义（客户端拿到假
// 地址），须用户显式开启；开启后 NEDNSSettings 指向虚拟 DNS 地址，
// 见 PacketTunnelProvider 的设计说明。

final class DNSService {

    /// 虚拟 DNS 地址：NEDNSSettings 指向它时，查询包的目的地址即此 IP，
    /// 进入 TUN 后由 UDPRelay 拦截处理；它本身不是真实主机。
    static let virtualDNSAddress = "10.0.0.1"

    let config: DNSConfig
    /// Fake-IP 映射池；fake-ip 未开启或网段非法时为 nil。
    /// UDPRelay 凭它把目的假 IP 还原成域名。
    let fakeIPPool: FakeIPPool?

    private let engine: RuleEngine
    private let dohSession: URLSession
    /// 单个上游 UDP 服务器的查询超时（秒）。列表逐个尝试，
    /// 总耗时上限 ≈ 服务器数 × 该值，配置多个服务器时注意。
    private let upstreamTimeout: TimeInterval = 2.5
    private let dohTimeout: TimeInterval = 5

    init(engine: RuleEngine, config: DNSConfig) {
        self.engine = engine
        self.config = config
        if config.fakeIPEnabled {
            self.fakeIPPool = FakeIPPool(cidr: config.fakeIPRange)
            if fakeIPPool == nil {
                NSLog("[SurgeClone] fake-ip-range 非法：\(config.fakeIPRange)，Fake-IP 已禁用")
            }
        } else {
            self.fakeIPPool = nil
        }
        let sessionConfig = URLSessionConfiguration.ephemeral
        sessionConfig.timeoutIntervalForRequest = dohTimeout
        sessionConfig.timeoutIntervalForResource = dohTimeout
        // 不走系统代理：扩展内本地代理是给系统流量用的，DoH 直连上游。
        sessionConfig.connectionProxyDictionary = [:]
        self.dohSession = URLSession(configuration: sessionConfig)
        for issue in config.issues {
            NSLog("[SurgeClone] DNS 配置：\(issue)")
        }
    }

    convenience init(engine: RuleEngine) {
        self.init(engine: engine,
                  config: DNSConfig.parse(general: engine.profile.general))
    }

    /// 是否应把 NEDNSSettings 指向虚拟 DNS 地址：
    /// 配置了任一 DNS 相关键时为 true（理由见 PacketTunnelProvider）。
    var shouldUseVirtualDNSAddress: Bool { config.hasExplicitDNSSettings }

    // MARK: 查询处理

    /// 处理一个 DNS 查询报文，返回响应报文；返回 nil 表示丢弃（畸形包）。
    func handle(query: Data) async -> Data? {
        let message: DNSMessage
        do {
            message = try DNSPacket.parse(query)
        } catch {
            NSLog("[SurgeClone] DNS 查询解析失败，丢弃：\(error)")
            return nil
        }
        guard !message.isResponse else { return nil }   // 不处理响应包
        guard let question = message.questions.first else {
            return try? DNSPacket.makeErrorResponse(
                query: query, responseCode: DNSResponseCode.formatError)
        }
        // 多问题查询极罕见且上游多不支持；仍原样转发，由上游裁决，
        // 但规则/Fake-IP 只看第一个问题（下方逻辑天然如此）。
        let domain = question.name.lowercased()

        // 规则决策：REJECT 域名直接 NXDOMAIN，不发上游查询。
        // 注：IP-CIDR 类规则对域名不命中；无 FINAL 时默认 DIRECT。
        let decision = engine.decision(host: domain, port: 53)
        if decision.node.kind == .reject {
            NSLog("[SurgeClone] DNS 拒绝 \(domain)（\(decision.rule)）")
            return try? DNSPacket.makeErrorResponse(
                query: query, responseCode: DNSResponseCode.nameError)
        }

        // Fake-IP：仅对非 DIRECT 决策发假 IP（见文件头说明）。
        if let pool = fakeIPPool, decision.node.kind != .direct {
            switch question.type {
            case DNSRecordType.a:
                let fakeIP = pool.fakeIP(forDomain: domain)
                return try? DNSPacket.makeFakeIPResponse(query: query,
                                                         fakeIPv4: fakeIP)
            case DNSRecordType.aaaa, DNSRecordType.https, DNSRecordType.svcb:
                return try? DNSPacket.makeEmptyResponse(query: query)
            default:
                break   // 其它类型落到上游转发
            }
        }

        // 上游转发：DoH 优先且不降级；否则明文 UDP 逐个尝试。
        do {
            if let dohURL = config.dohURL {
                return try await queryDoH(url: dohURL, query: query,
                                          expectedID: message.id)
            }
            // 显式配了上游却全部无效：SERVFAIL，不静默降级明文 8.8.8.8。
            if config.upstreamConfigured, config.servers.isEmpty {
                throw DNSError.noUpstream
            }
            let servers = config.servers.isEmpty
                ? [DNSServerEndpoint(host: "8.8.8.8")] : config.servers
            var lastError: Error?
            for server in servers {
                do {
                    return try await queryUDP(server: server, query: query,
                                              expectedID: message.id)
                } catch {
                    lastError = error
                    NSLog("[SurgeClone] DNS 上游 \(server.host):\(server.port) 失败：\(error)")
                }
            }
            throw lastError ?? DNSError.noUpstream
        } catch {
            NSLog("[SurgeClone] DNS 查询 \(domain) 上游全部失败：\(error)")
            // SERVFAIL 让客户端快速失败/重试，好过静默丢弃等超时。
            return try? DNSPacket.makeErrorResponse(
                query: query, responseCode: DNSResponseCode.serverFailure)
        }
    }

    /// 凭假 IP 还原域名（UDPRelay 连接还原接口的转发）。
    func domain(forFakeIP ip: [UInt8]) -> String? {
        fakeIPPool?.domain(forFakeIP: ip)
    }

    /// 该地址是否落在 Fake-IP 网段内（映射可能已被淘汰）。
    func isFakeIP(_ ip: [UInt8]) -> Bool {
        fakeIPPool?.contains(ip) ?? false
    }

    func invalidate() {
        dohSession.invalidateAndCancel()
    }

    // MARK: 上游查询

    enum DNSError: Error, CustomStringConvertible {
        case noUpstream
        case timeout(String)
        case badResponse(String)
        case httpStatus(Int)
        var description: String {
            switch self {
            case .noUpstream: return "无可用 DNS 上游"
            case .timeout(let m): return "DNS 查询超时：\(m)"
            case .badResponse(let m): return "DNS 响应无效：\(m)"
            case .httpStatus(let code): return "DoH HTTP 状态 \(code)"
            }
        }
    }

    /// 明文 UDP 查询单个上游。NWConnection UDP 为「已连接」语义，
    /// 只接收该对端的报文，天然过滤杂包；再校验 ID 与 QR。
    private func queryUDP(server: DNSServerEndpoint, query: Data,
                          expectedID: UInt16) async throws -> Data {
        guard let port = NWEndpoint.Port(rawValue: server.port) else {
            throw DNSError.badResponse("端口无效：\(server.port)")
        }
        let connection = NWConnection(host: NWEndpoint.Host(server.host),
                                      port: port, using: .udp)
        defer { connection.cancel() }
        let queue = DispatchQueue(label: "com.example.surgeclone.dns-upstream")
        return try await withCheckedThrowingContinuation { continuation in
            let once = OnceContinuation(continuation)
            // 超时兜底：NWConnection UDP 无内置超时，手动计时。
            queue.asyncAfter(deadline: .now() + upstreamTimeout) {
                once.resume(throwing: DNSError.timeout(
                    "\(server.host):\(server.port)"))
                connection.cancel()
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    connection.send(content: query,
                                    completion: .contentProcessed { error in
                        if let error {
                            once.resume(throwing: error)
                        }
                    })
                    Self.receiveMatching(connection: connection,
                                         expectedID: expectedID, once: once)
                case .failed(let error):
                    once.resume(throwing: error)
                case .cancelled:
                    once.resume(throwing: DNSError.timeout(
                        "\(server.host):\(server.port)（连接取消）"))
                default:
                    break
                }
            }
            connection.start(queue: queue)
        }
    }

    /// 循环收包直到 ID/QR 匹配（杂包/迟到响应不判服务器失败，
    /// 等到 queryUDP 的超时兜底为止）。
    private static func receiveMatching(connection: NWConnection,
                                        expectedID: UInt16,
                                        once: OnceContinuation<Data>) {
        connection.receiveMessage { data, _, _, error in
            if let error {
                once.resume(throwing: error)
                return
            }
            guard let data, !data.isEmpty,
                  let response = try? DNSPacket.parse(data),
                  response.isResponse, response.id == expectedID else {
                receiveMatching(connection: connection,
                                expectedID: expectedID, once: once)
                return
            }
            once.resume(returning: data)
        }
    }

    /// DoH 查询（RFC 8484）：POST application/dns-message。
    /// 不做 GET + ?dns= 形式（POST 无长度限制且不进日志/缓存键）。
    private func queryDoH(url: URL, query: Data,
                          expectedID: UInt16) async throws -> Data {
        // RFC 8484 建议 DoH 请求 ID 置 0 以利缓存，许多服务端回 ID=0；
        // 发出前清零、收到后回填客户端 ID，避免严格校验误杀。
        var dohQuery = query
        if dohQuery.count >= 2 {
            dohQuery[dohQuery.startIndex] = 0
            dohQuery[dohQuery.index(after: dohQuery.startIndex)] = 0
        }
        var request = URLRequest(url: url)
        request.httpMethod = "POST"
        request.httpBody = dohQuery
        request.setValue("application/dns-message",
                         forHTTPHeaderField: "Content-Type")
        request.setValue("application/dns-message",
                         forHTTPHeaderField: "Accept")
        request.timeoutInterval = dohTimeout
        let (data, response) = try await dohSession.data(for: request)
        if let http = response as? HTTPURLResponse, http.statusCode != 200 {
            throw DNSError.httpStatus(http.statusCode)
        }
        // Content-Type 严格校验会误伤个别实现（缺失/带 charset），
        // 故只在明确不是 dns-message 时拒绝。
        if let mime = response.mimeType,
           !mime.lowercased().contains("application/dns-message") {
            throw DNSError.badResponse("DoH Content-Type 非预期：\(mime)")
        }
        let message = try DNSPacket.parse(data)
        guard message.isResponse,
              message.id == expectedID || message.id == 0 else {
            throw DNSError.badResponse("DoH 响应 ID/QR 不符（id=\(message.id)）")
        }
        var result = data
        if result.count >= 2 {
            result[result.startIndex] = UInt8(expectedID >> 8)
            result[result.index(after: result.startIndex)] =
                UInt8(expectedID & 0xFF)
        }
        return result
    }
}
