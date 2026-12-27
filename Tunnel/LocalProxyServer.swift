import Foundation
import Network

/// NWListener ready 门控：start() 只是异步发起监听，
/// 端口被占时进入 waiting/failed 而非抛错。旧实现
/// start 后立即报成功，系统代理指向死端口、全网不通
/// 还无从定位。门控等到 .ready 才返回；failed/
/// cancelled/超时（waiting 多为端口被占）抛错，
/// 调用方据此 finish(error) 不假装连上。
/// onState 只收到 waiting 与 ready 之后的状态变化
/// （ready 本身由调用方在 await 返回后记日志，
/// 门控期失败由抛错携带原因，不重复记）。
enum ListenerReadyGate {
    private final class State: @unchecked Sendable {
        let lock = NSLock()
        var settled = false
        var waitingError: Error?
    }

    static func startAndWaitReady(
        _ listener: NWListener, queue: DispatchQueue,
        label: String, timeout: TimeInterval = 3,
        onState: ((NWListener.State) -> Void)? = nil
    ) async throws {
        try await withCheckedThrowingContinuation {
            (cont: CheckedContinuation<Void, Error>) in
            let once = OnceContinuation(cont)
            let state = State()
            listener.stateUpdateHandler = { newState in
                state.lock.lock()
                let alreadySettled = state.settled
                if case .waiting(let error) = newState {
                    state.waitingError = error
                }
                let shouldSettle: Bool
                switch newState {
                case .ready, .failed, .cancelled:
                    shouldSettle = !alreadySettled
                    if shouldSettle { state.settled = true }
                default:
                    shouldSettle = false
                }
                state.lock.unlock()
                if alreadySettled {
                    onState?(newState)
                    return
                }
                if case .waiting = newState {
                    onState?(newState)
                }
                guard shouldSettle else { return }
                switch newState {
                case .ready:
                    once.resume(returning: ())
                case .failed(let error):
                    once.resume(throwing:
                        Upstream.UpstreamError.connectFailed(
                            "\(label)监听失败："
                            + error.localizedDescription))
                case .cancelled:
                    once.resume(throwing:
                        Upstream.UpstreamError.connectFailed(
                            "\(label)监听已取消"))
                default:
                    break
                }
            }
            listener.start(queue: queue)
            Task {
                try? await Task.sleep(nanoseconds:
                    UInt64(timeout * 1_000_000_000))
                state.lock.lock()
                let shouldSettle = !state.settled
                if shouldSettle { state.settled = true }
                let waiting = state.waitingError
                state.lock.unlock()
                guard shouldSettle else { return }
                listener.cancel()
                once.resume(throwing:
                    Upstream.UpstreamError.connectFailed(
                        "\(label)监听超时未就绪（\(Int(timeout)) 秒，"
                        + "端口可能被占用）"
                        + (waiting.map {
                            "：\($0.localizedDescription)"
                        } ?? "")))
            }
        }
    }
}

/// 扩展内本地 HTTP 代理：系统通过 NEProxySettings 把 HTTP/HTTPS 流量送到这里。
/// - HTTPS / 任意 TCP：客户端发 CONNECT host:port，按规则选节点建连后双向转发。
/// - 普通 HTTP：请求行是 absolute-form（http://host/path）；http/https 上游
///   原样转发，其余节点（direct/socks5/ss/trojan/vless）改写为 origin-form。
/// - 每条连接结束（或失败）时向 TrafficStore 记一条流量记录。
/// - 第四期重写/MITM：普通 HTTP 请求先过 URL Rewrite（302/307/reject 系
///   直接合成响应）与 Header Rewrite（http-request 阶段）；CONNECT 命中
///   [MITM] hostname 时走 MITM TLS 终止（DIRECT 直连 TLS、代理节点
///   经 TLSClientStream 再加密，见 MITM.swift）。
///   普通 HTTP 同样应用 http-request/http-response 脚本钩子与两阶段
///   Header/Body Rewrite（命中脚本时缓冲响应头判定）。
/// 限制：仅 TCP；UDP/QUIC 不经系统 HTTP 代理，不处理（见 README）。
final class LocalProxyServer {
    private let engine: RuleEngine
    private var listener: NWListener?
    private var wifiListener: NWListener?
    private let queue = DispatchQueue(label: "orbit.localproxy", attributes: .concurrent)
    private var relays: [UUID: Relay] = [:]
    private var terminators: [UUID: MITMTerminator] = [:]
    private let caStore = MITMCAStore()
    /// 脚本钩子（协调者接脚本引擎时在 start 前赋值；nil 为不启用）。
    var scriptHook: (any MITMScriptHook)?
    /// 重写引擎缓存：profile 世代未变时复用已编译
    /// 正则（此前每连接整份 Profile 等值比较，
    /// 规则/节点上千时逐字段比对字符串数组）。
    private var engineCache: (generation: Int,
                              url: URLRewriteEngine,
                              header: HeaderRewriteEngine,
                              mapLocal: MapLocalEngine,
                              body: BodyRewriteEngine)?
    private let lock = NSLock()
    /// 并发连接上限（扩展内存约 50MB）：超限直接拒绝新连接，
    /// 防止连接洪泛把扩展撑爆被系统杀。
    static let maxConcurrentConnections = 128
    private var activeConnections = 0
    /// stop 后准入关闭：监听回调与 stop 并发时，
    /// 已取消监听的迟到连接不得在隧道停止后
    /// 再完成转发（对象每轮新建，start 时清零）。
    private var stopped = false
    /// 全局内存预算 token（按连接对象登记，结束幂等释放；
    /// cancelled+failed 双回调不重复扣减）。
    private var budgetTokens: [ObjectIdentifier: UUID] = [:]
    /// 活跃客户端表（stop 时统一取消）：旧版 stop
    /// 只关监听/Relay/MITM，读头/建连阶段的连接
    /// 不在两表内，隧道停止后仍可完成转发。
    private var liveClients: [ObjectIdentifier: NWConnection] = [:]
    /// 高频失败限流日志（连接/脚本失败随请求出现，
    /// 防 OrbitLog 落盘 IO 放大；静态供 static 转发路径共用）。
    private static let rateLogger = RateLimitedLogger()

    private func rewriteEngines(for profile: Profile,
                                generation: Int)
        -> (url: URLRewriteEngine, header: HeaderRewriteEngine,
            mapLocal: MapLocalEngine, body: BodyRewriteEngine) {
        lock.lock()
        defer { lock.unlock() }
        if let cache = engineCache,
           cache.generation == generation {
            return (cache.url, cache.header, cache.mapLocal, cache.body)
        }
        let url = URLRewriteEngine(rules: profile.urlRewrites)
        let header = HeaderRewriteEngine(rules: profile.headerRewrites)
        let mapLocal = MapLocalEngine(rules: profile.mapLocals)
        let body = BodyRewriteEngine(
            rules: profile.bodyRewrites,
            jqModules: JQEngine.libraryModules(
                fromSections: profile.unknownSections))
        for raw in url.invalidRules + header.invalidRules
            + mapLocal.invalidRules + body.invalidRules {
            OrbitLog.warn(.profile, "重写规则正则无效，已跳过：\(raw)")
        }
        engineCache = (generation, url, header, mapLocal, body)
        return (url, header, mapLocal, body)
    }

    init(engine: RuleEngine) { self.engine = engine }

    /// 配置启用 MITM 时预生成 CA 并发布证书到 App Group，
    /// 让用户能在 App 设置页导出安装（不必等首个 MITM 连接）。
    func prepareMITMCAIfNeeded() {
        let mitm = engine.profile.mitm
        // ca-p12/ca-passphrase 注入（导入失败回退本地 CA 并日志）。
        caStore.configure(profile: engine.profile, mitm: mitm)
        guard mitm.enabled, !mitm.hostnames.isEmpty else { return }
        DispatchQueue.global(qos: .utility).async { [caStore] in
            do {
                _ = try caStore.ensureCA()
            } catch {
                OrbitLog.error(.mitm, "MITM CA 预生成失败：\(error)")
            }
        }
    }

    /// 主监听等到 ready 才返回；失败/超时抛错，
    /// Provider 据此 finish(error)，不把死端口
    /// 报成已连接（主代理门控保留）。Wi-Fi 为
    /// 辅助监听，失败只降级记日志不抛错，
    /// 不拖死已就绪的主监听与隧道。
    func start(port: UInt16) async throws {
        lock.lock(); stopped = false; lock.unlock()
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        // 默认只监听回环；allow-wifi-access 且 wifi 端口与
        // 本地代理同端口时绑全接口，非回环来源走 Wi-Fi
        // 访问认证/局域网限制（见 handle）。
        let general = engine.profile.general
        let wifiEnabled = engine.profile.generalBool("allow-wifi-access")
            || engine.profile.generalBool("allow-hotspot-access")
        // wifi 端口：未填默认 6152；填了但非法/为 0
        // 时为 nil（Wi-Fi 降级关闭），不回退默认冒充
        // 同端口把主监听绑成全接口。NWEndpoint.Port
        // (rawValue: 0) 为 nil，强制解包会崩隧道进程。
        let rawWifiPort = general["wifi-access-http-port"] ?? ""
        let wifiPort: UInt16? = rawWifiPort.isEmpty
            ? 6152
            : UInt16(rawWifiPort).flatMap { $0 > 0 ? $0 : nil }
        let bindAll = wifiEnabled && wifiPort == port
        guard let nwPort = NWEndpoint.Port(rawValue: port) else {
            throw Upstream.UpstreamError.badNode(
                "本地代理端口无效：\(port)")
        }
        params.requiredLocalEndpoint = .hostPort(
            host: bindAll ? "0.0.0.0" : "127.0.0.1",
            port: nwPort)
        let listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] conn in
            guard let self, self.admit(conn, ingress: "本地代理")
            else { conn.cancel(); return }
            self.handle(client: conn)
        }
        self.listener = listener
        do {
            try await ListenerReadyGate.startAndWaitReady(
                listener, queue: queue,
                label: "本地代理 "
                    + "\(bindAll ? "0.0.0.0" : "127.0.0.1"):\(port) "
            ) { state in
                switch state {
                case .waiting(let e):
                    OrbitLog.error(.connection,
                        "本地代理监听等待（端口可能被占用）：\(e)")
                case .failed(let e):
                    OrbitLog.error(.connection,
                        "本地代理监听失败：\(e)")
                default:
                    break
                }
            }
        } catch {
            listener.cancel()
            self.listener = nil
            throw error
        }
        OrbitLog.feedback(.connection,
            "本地代理监听就绪 "
            + "\(bindAll ? "0.0.0.0" : "127.0.0.1"):\(port)")
        await startWiFiAccessIfEnabled()
    }

    /// allow-wifi-access / allow-hotspot-access：局域网设备经
    /// wifi-access-http-port（默认 6152）使用本机代理；
    /// wifi-access-http-auth=user:pass 时要求 Basic 认证；
    /// proxy-restricted-to-lan（默认 true）拒绝非局域网来源。
    /// 辅助监听：端口无效/创建失败/未 ready 一律
    /// 降级记日志并返回，不抛错拖死主监听与隧道。
    private func startWiFiAccessIfEnabled() async {
        let general = engine.profile.general
        guard engine.profile.generalBool("allow-wifi-access")
            || engine.profile.generalBool("allow-hotspot-access")
        else { return }
        let rawPort = general["wifi-access-http-port"] ?? ""
        guard let port = UInt16(rawPort).flatMap({ $0 > 0 ? $0 : nil })
                ?? (rawPort.isEmpty ? 6152 : nil),
              let nwPort = NWEndpoint.Port(rawValue: port) else {
            OrbitLog.error(.connection,
                "wifi-access-http-port 无效：\(rawPort)，"
                + "Wi-Fi 访问已降级关闭（主代理与隧道"
                + "不受影响，请修正端口或关闭该选项）")
            return
        }
        // 与本地代理同端口时已在 start 全接口绑定，不重复监听。
        if port == PacketTunnelProvider.localProxyPort { return }
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        params.requiredLocalEndpoint = .hostPort(
            host: "0.0.0.0", port: nwPort)
        let wifi: NWListener
        do {
            wifi = try NWListener(using: params)
        } catch {
            OrbitLog.error(.connection,
                "Wi-Fi 访问监听创建失败 :\(port)，"
                + "已降级关闭（主代理与隧道不受影响）：\(error)")
            return
        }
        wifi.newConnectionHandler = { [weak self] conn in
            guard let self else { conn.cancel(); return }
            // Wi-Fi listener 与主 listener 共用并发上限
            // 与全局内存预算。
            guard self.admit(conn, ingress: "Wi-Fi代理")
            else { conn.cancel(); return }
            self.handle(client: conn, wifiAccess: true)
        }
        wifiListener = wifi
        do {
            try await ListenerReadyGate.startAndWaitReady(
                wifi, queue: queue,
                label: "Wi-Fi 访问代理 0.0.0.0:\(port) "
            ) { state in
                switch state {
                case .waiting(let e):
                    OrbitLog.error(.connection,
                        "Wi-Fi 访问监听等待（端口可能被占用）：\(e)")
                case .failed(let e):
                    OrbitLog.error(.connection,
                        "Wi-Fi 访问监听失败：\(e)")
                default:
                    break
                }
            }
        } catch {
            wifi.cancel()
            wifiListener = nil
            OrbitLog.error(.connection,
                "Wi-Fi 访问监听未就绪，已降级关闭"
                + "（主代理与隧道不受影响）：\(error)")
            return
        }
        OrbitLog.info(.connection, "Wi-Fi 访问代理已监听 0.0.0.0:\(port)")
    }

    /// 准入：本地上限 + 全局内存预算（分级降载，
    /// 临界档拒新连接并记原因）。成功登记 token 与
    /// 状态回调，结束时幂等释放。
    private func admit(_ conn: NWConnection,
                       ingress: String) -> Bool {
        // 名额先在锁内预留再申请全局预算：旧实现
        // 查上限后放锁、申请完才计数，并发队列上
        // 洪泛连接可同时通过检查超限准入。
        lock.lock()
        if stopped {
            lock.unlock()
            return false
        }
        let overLocal = activeConnections
            >= Self.maxConcurrentConnections
        if !overLocal { activeConnections += 1 }
        lock.unlock()
        if overLocal {
            let reason = "本地代理并发达上限 "
                + "\(Self.maxConcurrentConnections)，拒绝新连接"
            OrbitLog.warn(.memory, reason)
            MemoryBudget.recordRejectedConnection(
                ingress: ingress, reason: reason)
            return false
        }
        let (token, reason) = MemoryBudget
            .acquireConnection(ingress: ingress)
        guard let token else {
            lock.lock()
            activeConnections = max(0, activeConnections - 1)
            lock.unlock()
            let reason = reason ?? "内存预算拒绝新连接"
            OrbitLog.warn(.memory, reason)
            MemoryBudget.recordRejectedConnection(
                ingress: ingress, reason: reason)
            return false
        }
        lock.lock()
        if stopped {
            // 预留期间 stop 已清表：回滚名额与预算，
            // 不登记、不转发。
            lock.unlock()
            MemoryBudget.releaseConnection(token)
            return false
        }
        budgetTokens[ObjectIdentifier(conn)] = token
        liveClients[ObjectIdentifier(conn)] = conn
        lock.unlock()
        conn.stateUpdateHandler = { [weak self] state in
            if case .cancelled = state {
                self?.connectionEnded(conn)
            } else if case .failed = state {
                self?.connectionEnded(conn)
            }
        }
        return true
    }

    private func connectionEnded(_ conn: NWConnection) {
        lock.lock()
        liveClients.removeValue(forKey: ObjectIdentifier(conn))
        let token = budgetTokens
            .removeValue(forKey: ObjectIdentifier(conn))
        if token != nil {
            activeConnections = max(0, activeConnections - 1)
        }
        lock.unlock()
        MemoryBudget.releaseConnection(token)
    }

    func stop() {
        listener?.cancel(); listener = nil
        wifiListener?.cancel(); wifiListener = nil
        lock.lock()
        stopped = true
        let all = Array(relays.values); relays.removeAll()
        let terms = Array(terminators.values); terminators.removeAll()
        // 预算名额随 stop 释放：客户端连接回调在
        // stop 后未必到达，token 泄漏会误拒重启后
        // 的新连接。
        let tokens = Array(budgetTokens.values)
        budgetTokens.removeAll()
        let clients = Array(liveClients.values)
        liveClients.removeAll()
        activeConnections = 0
        lock.unlock()
        clients.forEach { $0.cancel() }
        tokens.forEach { MemoryBudget.releaseConnection($0) }
        all.forEach { $0.close() }
        terms.forEach { $0.cancel() }
    }

    // MARK: - 单连接处理

    private func handle(client: NWConnection,
                        wifiAccess: Bool = false) {
        client.start(queue: queue)
        Task {
            let startTime = Date()
            // 流量记录上下文：解析出目标并决策后才有；此前失败（400/客户端
            // 断开）无 host/rule 可记，不写记录。
            var recordContext: (host: String, port: Int,
                                detail: DecisionDetail,
                                policy: String, kind: String)?
            var initialUpload: Int64 = 0     // Relay 启动前已发往上游的字节
            var upstreamRef: (any ByteStream)?
            var sentConnectOK = false
            do {
                let (head, rest) = try await readHead(client)
                guard var request = HTTPProxyRequest.parse(head) else {
                    try? await Upstream.send(client, Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8))
                    client.cancel(); return
                }
                let remoteIP = Self.clientRemoteIP(client)
                let isRemote = remoteIP != nil
                    && remoteIP != "127.0.0.1" && remoteIP != "::1"
                if wifiAccess || isRemote {
                    let general = engine.profile.general
                    // proxy-restricted-to-lan 默认 true。
                    let restricted = (general[
                        "proxy-restricted-to-lan"] ?? "true")
                        .lowercased() != "false"
                    if restricted,
                       let remote = Self.clientRemoteIP(client),
                       !RuleEngine.isLocalDestination(remote),
                       remote != "127.0.0.1" {
                        client.cancel(); return
                    }
                    if let auth = general["wifi-access-http-auth"]?
                        .trimmingCharacters(in: .whitespaces),
                       !auth.isEmpty {
                        // 精确头值 + 恒定时间比较：旧版整头
                        // 小写子串匹配，base64 凭据大小写
                        // 不敏感（密码等效降熵），且任意头
                        // 值里嵌该子串即可绕过。
                        let expected = "Basic "
                            + Data(auth.utf8).base64EncodedString()
                        let presented = HTTPHead.parse(
                            Data(head.utf8))?
                            .value("Proxy-Authorization")?
                            .trimmingCharacters(in: .whitespaces)
                        if presented.map({
                            !LocalAPIServer.constantTimeEqual(
                                $0, expected)
                        }) ?? true {
                            try? await Upstream.send(client, Data(
                                ("HTTP/1.1 407 Proxy Authentication "
                                 + "Required\r\nProxy-Authenticate: "
                                 + "Basic realm=\"Orbit\"\r\n\r\n")
                                    .utf8))
                            client.cancel(); return
                        }
                    }
                }
                let snapshot = engine.profileSnapshot()
                let profile = snapshot.profile
                let engines = rewriteEngines(
                    for: profile,
                    generation: snapshot.generation)
                let clientStream = NWConnectionStream(client)

                // 手册管线：Header Rewrite -> URL Rewrite ->
                // Map Local -> Body Rewrite -> Script。
                // Header 请求阶段在此先应用（转发处不再重复，
                // 防 header-add 双份）。
                if !request.isConnect,
                   engines.header.hasRules(phase: .request,
                                           url: request.target),
                   var parsed = HTTPHead.parse(
                       Data(request.head.utf8)) {
                    parsed.headers = engines.header.apply(
                        phase: .request, url: request.target,
                        headers: parsed.headers)
                    request.head = String(
                        decoding: parsed.serialized(), as: UTF8.self)
                }
                // 普通 HTTP：URL Rewrite 先于规则决策，reject/302/307
                // 合成响应；header 透明重写改 target/host/port
                // 并同步 Host 头后继续（Map Local/Body/Script/
                // 规则均按新 URL）。请求 body 可能未读完，合成
                // 响应带 Connection: close 后关连接。
                if !request.isConnect {
                    let rewrite = engines.url.decide(url: request.target)
                    if case .transparent(let newURL, let rule) = rewrite,
                       let url = URL(string: newURL),
                       let host = url.host {
                        OrbitLog.debug(.rule,
                            "URL Rewrite header \(request.target) -> \(newURL)：\(rule)")
                        request.target = newURL
                        request.host = host
                        request.port = url.port
                            ?? ((url.scheme == "https"
                                 || url.scheme == "wss") ? 443 : 80)
                        if var head = HTTPHead.parse(
                            Data(request.head.utf8)) {
                            let hostValue = host.contains(":")
                                && !host.hasPrefix("[")
                                ? "[\(host)]" : host
                            let isDefaultPort =
                                (url.scheme == "https"
                                 || url.scheme == "wss")
                                ? request.port == 443
                                : request.port == 80
                            head.set("Host", isDefaultPort
                                ? hostValue
                                : "\(hostValue):\(request.port)")
                            // absolute-form 请求行同步新 URL
                            // （http 上游原样转发时亦正确）。
                            let version = head.startLine
                                .split(separator: " ").last
                                .map(String.init) ?? "HTTP/1.1"
                            head.startLine =
                                "\(request.method) \(newURL) \(version)"
                            request.head = String(
                                decoding: head.serialized(),
                                as: UTF8.self)
                        }
                    } else if let synthetic = rewrite.syntheticResponse() {
                        let payload = synthetic.serialized()
                        OrbitLog.debug(.rule,
                            "URL Rewrite 命中 \(request.target)：\(rewrite.matchedRule ?? "")")
                        try? await clientStream.send(payload)
                        TrafficStore.append(TrafficRecord(
                            time: startTime, host: request.host, port: request.port,
                            rule: rewrite.matchedRule ?? "URL Rewrite",
                            policy: "REWRITE", download: Int64(payload.count),
                            failed: false, ruleType: "URL-REWRITE",
                            policyChain: ["REWRITE"],
                            outboundKind: "local",
                            durationMs: max(0, Int(Date()
                                .timeIntervalSince(startTime)
                                * 1000)),
                            httpMethod: request.method,
                            httpURL: request.target,
                            httpStatusCode: synthetic.statusCode,
                            httpRequestHeaders: Self
                                .captureFields(request: request)
                                .headers,
                            httpResponseHeaders: synthetic
                                .headers.map {
                                    TrafficHTTPHeader(
                                        name: $0.name,
                                        value: $0.value)
                                }))
                        client.cancel(); return
                    }
                }

                // Map Local：命中直接合成响应，不发上游。
                if !request.isConnect,
                   let mapped = engines.mapLocal.decide(url: request.target) {
                    let payload = mapped.response.serialized()
                    OrbitLog.debug(.rule, "Map Local 命中 \(request.target)：\(mapped.rule)")
                    try? await clientStream.send(payload)
                    TrafficStore.append(TrafficRecord(
                        time: startTime, host: request.host, port: request.port,
                        rule: mapped.rule, policy: "MAP-LOCAL",
                        download: Int64(payload.count), failed: false,
                        ruleType: "MAP-LOCAL",
                        policyChain: ["MAP-LOCAL"],
                        outboundKind: "local",
                        durationMs: max(0, Int(Date()
                            .timeIntervalSince(startTime)
                            * 1000)),
                        httpMethod: request.method,
                        httpURL: request.target,
                        httpStatusCode: mapped.response
                            .statusCode,
                        httpRequestHeaders: Self
                            .captureFields(request: request)
                            .headers,
                        httpResponseHeaders: mapped.response
                            .headers.map {
                                TrafficHTTPHeader(
                                    name: $0.name,
                                    value: $0.value)
                            }))
                    client.cancel(); return
                }

                // Body Rewrite（请求阶段）：命中时整段收集请求体改写；
                // 未命中维持流式 Relay 不缓冲。超上限/组帧失败回 413/400。
                var collectedRequestBody: Data?
                var effectiveRest = rest
                // Content-Encoding 解码状态（同 MITM：
                // 改写/脚本看明文，发送前回写原编码）。
                var requestDecoded: HTTPContentCoding.Decoded?
                var requestBodyPreviewText: String?
                if !request.isConnect,
                   engines.body.matches(phase: "http-request",
                                        url: request.target),
                   let head = HTTPHead.parse(Data(request.head.utf8)) {
                    do {
                        let framing = try HTTPFraming.requestFraming(head)
                        let collected = try await Self.collectBody(
                            initial: rest, stream: clientStream,
                            framing: framing,
                            cap: BodyRewriteEngine.maxBodyBytes)
                        var plain = collected
                        if let decoded = HTTPContentCoding
                            .decode(
                                body: collected,
                                headers: head.headers,
                                maxDecodedBytes:
                                    BodyRewriteEngine
                                        .maxBodyBytes) {
                            requestDecoded = decoded
                            plain = decoded.body
                        } else if HTTPContentCoding
                            .hasDeclaredCoding(
                                headers: head.headers) {
                            OrbitLog.warnOnce(
                                "http-unsupported-coding-req",
                                .mitm,
                                "请求 Content-Encoding 未能"
                                + "解码（多重/未知编码、窗口"
                                + "超限、带字典、损坏或超上限），"
                                + "改写/脚本按压缩原文处理")
                        }
                        collectedRequestBody = engines.body.apply(
                            phase: "http-request", url: request.target,
                            body: plain)
                        effectiveRest = Data()
                    } catch {
                        Self.rateLogger.log(
                            category: "body-collect-fail", level: .warn,
                            orbitCategory: .connection,
                            "请求体收集失败 \(request.target)：\(error)")
                        try? await clientStream.send(Data(
                            "HTTP/1.1 413 Payload Too Large\r\n\r\n".utf8))
                        client.cancel(); return
                    }
                }

                // 普通 HTTP 脚本钩子（http-request）：与 MITM 路径同一
                // 适配层。脚本可改头/体/URL、短路响应或中断。
                if !request.isConnect, let hook = scriptHook,
                   hook.mitmHasRequestScripts(url: request.target) {
                    if hook.mitmWantsRequestBody(url: request.target),
                       collectedRequestBody == nil,
                       let head = HTTPHead.parse(Data(request.head.utf8)) {
                        do {
                            let framing = try HTTPFraming.requestFraming(head)
                            let collected = try await Self.collectBody(
                                initial: effectiveRest, stream: clientStream,
                                framing: framing,
                                cap: BodyRewriteEngine.maxBodyBytes)
                            if let decoded = HTTPContentCoding
                                .decode(
                                    body: collected,
                                    headers: head.headers,
                                    maxDecodedBytes:
                                        BodyRewriteEngine
                                            .maxBodyBytes) {
                                requestDecoded = decoded
                                collectedRequestBody =
                                    decoded.body
                            } else {
                                if HTTPContentCoding
                                    .hasDeclaredCoding(
                                        headers: head.headers) {
                                    OrbitLog.warnOnce(
                                        "http-unsupported-coding-req",
                                        .mitm,
                                        "请求 Content-Encoding "
                                        + "未能解码（多重/未知编码、"
                                        + "窗口超限、带字典、损坏或"
                                        + "超上限），改写/脚本"
                                        + "按压缩原文处理")
                                }
                                collectedRequestBody = collected
                            }
                            effectiveRest = Data()
                        } catch {
                            try? await clientStream.send(Data(
                                "HTTP/1.1 413 Payload Too Large\r\n\r\n".utf8))
                            client.cancel(); return
                        }
                    }
                    let parsedHead = HTTPHead.parse(Data(request.head.utf8))
                    let message = MITMHTTPMessage(
                        method: request.method, url: request.target,
                        headers: parsedHead?.headers ?? [],
                        body: collectedRequestBody)
                    do {
                        switch try await hook.mitmProcessRequest(message) {
                        case .respond(let resp):
                            let payload = Self.serializeScriptResponse(resp)
                            try? await clientStream.send(payload)
                            TrafficStore.append(TrafficRecord(
                                time: startTime, host: request.host,
                                port: request.port, rule: "SCRIPT",
                                policy: "SCRIPT",
                                download: Int64(payload.count), failed: false,
                                ruleType: "SCRIPT",
                                policyChain: ["SCRIPT"],
                                outboundKind: "local",
                                durationMs: max(0, Int(Date()
                                    .timeIntervalSince(startTime)
                                    * 1000)),
                                httpMethod: request.method,
                                httpURL: request.target,
                                httpStatusCode: resp.statusCode,
                                httpRequestHeaders: Self
                                    .captureFields(
                                        request: request)
                                    .headers,
                                httpResponseHeaders: Self
                                    .captureHeaders(resp.headers)))
                            client.cancel(); return
                        case .abort(let reason):
                            OrbitLog.debug(.script,
                                "脚本中断请求 \(request.target)：\(reason)")
                            try? await clientStream.send(Data(
                                "HTTP/1.1 403 Forbidden\r\n\r\n".utf8))
                            client.cancel(); return
                        case .proceed(let modified):
                            if var head = parsedHead {
                                head.headers = modified.headers
                                request.head = String(
                                    decoding: head.serialized(), as: UTF8.self)
                            }
                            if let body = modified.body {
                                collectedRequestBody = body
                                effectiveRest = Data()
                            }
                            if modified.url != request.target,
                               let url = URL(string: modified.url),
                               let host = url.host {
                                request.target = modified.url
                                request.host = host
                                request.port = url.port
                                    ?? (url.scheme == "https" ? 443 : 80)
                                // Host 头同步新目标，避免打错虚拟主机。
                                if var head = HTTPHead.parse(
                                    Data(request.head.utf8)) {
                                    let hostValue = host.contains(":")
                                        && !host.hasPrefix("[")
                                        ? "[\(host)]" : host
                                    head.set("Host", request.port == 80
                                        ? hostValue
                                        : "\(hostValue):\(request.port)")
                                    request.head = String(
                                        decoding: head.serialized(),
                                        as: UTF8.self)
                                }
                            }
                        }
                    } catch {
                        Self.rateLogger.log(
                            category: "http-request-script-fail",
                            level: .warn, orbitCategory: .script,
                            "http-request 脚本失败，放行：\(error)")
                    }
                }

                // 解码过的请求体回写原编码（脚本改/删
                // Content-Encoding 时尊重脚本）；预览
                // 文本在回写前取明文。
                if let body = collectedRequestBody {
                    requestBodyPreviewText = String(
                        data: body, encoding: .utf8)
                    if let decoded = requestDecoded,
                       var head = HTTPHead.parse(
                           Data(request.head.utf8)) {
                        var headers = head.headers
                        collectedRequestBody =
                            HTTPContentCoding.reencode(
                                body: body, decoded: decoded,
                                headers: &headers)
                        head.headers = headers
                        request.head = String(
                            decoding: head.serialized(),
                            as: UTF8.self)
                    }
                }

                // [IP Rewrite] reject/drop 手册语义仅 VIF 入口
                // 生效（PacketFlowPump），代理服务器请求不受
                // 影响，此处不执行。
                // [IP Rewrite] 兼容扩展：目标 IP 字面量改写，
                // from/to 均可带端口
                // （1.2.3.4:443 = 5.6.7.8:8443）；from 带端口时须
                // 端口也匹配，to 带端口时同步改目标端口。
                for rewrite in profile.ipRewrites
                where rewrite.action == .rewrite {
                    guard let from = HTTPProxyRequest.splitHostPort(
                            rewrite.from, defaultPort: -1),
                          from.0 == request.host,
                          from.1 == -1 || from.1 == request.port,
                          let to = HTTPProxyRequest.splitHostPort(
                            rewrite.to, defaultPort: -1)
                    else { continue }
                    OrbitLog.debug(.rule,
                        "IP Rewrite \(request.host) -> \(rewrite.to)")
                    request.host = to.0
                    if to.1 != -1 { request.port = to.1 }
                    break
                }

                // USER-AGENT / URL-REGEX 上下文：普通 HTTP 有完整 URL 与
                // UA 头；CONNECT 只有 host:port（UA 头若带了仍可匹配，
                // URL 路径在 TLS 内不可见，URL-REGEX 不命中）。
                // smart 组给有序候选：建连失败依次换下一个
                // （见 Upstream.connect(candidates:)），其余
                // 策略单候选、行为与 decision 一致。
                let decision = engine.decisionCandidatesDetailed(
                    host: request.host, port: request.port,
                    context: RuleMatchContext(
                        userAgent: request.userAgent,
                        url: request.isConnect ? nil : request.target,
                        protocolName: request.isConnect ? "HTTPS" : "HTTP",
                        inboundPort: Int(PacketTunnelProvider.localProxyPort),
                        // Wi-Fi 访问的远程客户端用真实
                        // 源 IP（SRC-IP 规则/日志口径）；
                        // 本机系统代理流量为 127.0.0.1。
                        sourceIP: remoteIP ?? "127.0.0.1",
                        sourcePort: Self.clientSourcePort(client))
                        .withCurrentNetwork())
                let candidates = decision.nodes
                var node = candidates.first ?? .direct
                BlockQUICDecider.shared.noteTCP(host: request.host)
                recordContext = (request.host, request.port,
                                 decision.detail, node.name,
                                 node.kind.rawValue)
                OrbitLog.debug(.connection,
                    "\(request.method) \(request.host):\(request.port) -> \(node.name) [\(decision.detail.rule)]")
                if node.kind == .reject {
                    // REJECT 族语义：自动升级 DROP、错误页、
                    // TINYGIF/DICT/200 合成响应（明文 HTTP）；
                    // CONNECT 无法投递合成 body，非 DROP 回
                    // 403、DROP 静默断开。
                    let variant = RejectUpgradeTracker.shared
                        .effectiveVariant(node.rejectVariant,
                                          host: request.host)
                    let showErrorPage = profile.general
                        .first { $0.key.lowercased()
                            == "show-error-page-for-reject" }?.value
                        .lowercased() == "true"
                    if request.isConnect {
                        if variant != .drop {
                            try? await clientStream.send(Data(
                                "HTTP/1.1 403 Forbidden\r\n\r\n".utf8))
                        }
                    } else if let payload = variant.httpResponse(
                        host: request.host,
                        showErrorPage: showErrorPage) {
                        try? await clientStream.send(payload)
                    }
                    let rejectCapture = Self.captureFields(
                        request: request)
                    TrafficStore.append(decision.detail.makeRecord(
                        time: startTime, host: request.host,
                        port: request.port,
                        policy: variant.policyName,
                        outboundKind: "reject", failed: true,
                        failureReason: "规则 REJECT 拦截",
                        httpMethod: rejectCapture.method,
                        httpURL: rejectCapture.url,
                        httpRequestHeaders:
                            rejectCapture.headers))
                    client.cancel(); return
                }

                let upstream: any ByteStream
                // force-http-engine-hosts 只是 hostname 名单的
                // 补充命中方式，不得绕过 MITM 总开关
                // （feature 开关 + [MITM] enabled）与
                // client-source-address 来源限制：三者对
                // shouldIntercept 与 force 命中一视同仁。
                if request.isConnect,
                   SharedConfig.featureEnabled("mitm"),
                   profile.mitm.enabled,
                   MITMHostnameMatcher.sourceAllowed(
                    Self.clientRemoteIP(client) ?? "127.0.0.1",
                    config: profile.mitm),
                   (MITMHostnameMatcher.shouldIntercept(
                    host: request.host, port: request.port,
                    config: profile.mitm)
                    || Self.forceHTTPEngine(host: request.host,
                                           port: request.port,
                                           profile: profile)) {
                    caStore.configure(profile: profile, mitm: profile.mitm)
                    // DIRECT 与代理节点均可 MITM（代理节点经 TLSClientStream 再加密）
                    // MITM：先起回环 TLS listener（identity 签发失败在此
                    // 抛错、尚未回 200，可回退透传），再回 200 并把客户端
                    // 与拼接端点原始转发；解密会话内部应用重写/脚本并
                    // 重新加密转发，流量按解密后字节记录。
                    var mitmContext = MITMContext(
                        host: request.host, port: request.port,
                        profile: profile, scriptHook: scriptHook,
                        urlEngine: engines.url,
                        headerEngine: engines.header,
                        mapLocalEngine: engines.mapLocal,
                        bodyEngine: engines.body, node: node)
                    // smart 候选随 MITM 上行 retry（建连/
                    // TLS 握手失败换下一个并回报降分；
                    // 实际选中节点校正流量记录）。
                    mitmContext.candidates = candidates
                    mitmContext.onCandidateFailure = { [weak self]
                        failed, _ in
                        self?.engine.recordConnectionFailure(
                            node: failed.name,
                            host: request.host)
                    }
                    mitmContext.onUpstreamSelected = {
                        selected in node = selected
                    }
                    let terminator = MITMTerminator(
                        context: mitmContext,
                        caStore: caStore, queue: queue)
                    let terminatorKey = UUID()
                    var splice: NWConnection?
                    do {
                        splice = try await terminator.start { [weak self] result in
                            if let self {
                                self.lock.lock()
                                self.terminators.removeValue(forKey: terminatorKey)
                                self.lock.unlock()
                            }
                            TrafficStore.append(
                                decision.detail.makeRecord(
                                    time: startTime,
                                    host: request.host,
                                    port: request.port,
                                    policy: node.name,
                                    outboundKind:
                                        node.kind.rawValue,
                                    upload: result.upload,
                                    download: result.download,
                                    failed: result.failed,
                                    // MITM 会话内逐请求未单独
                                    // 记录：只标 CONNECT 方法，
                                    // HAR 中为合成占位条目。
                                    httpMethod: "CONNECT"))
                        }
                    } catch {
                        Self.rateLogger.log(
                            category: "mitm-start-fail", level: .warn,
                            orbitCategory: .mitm,
                            "MITM 启动失败（\(request.host)），回退透传：\(error)")
                    }
                    if let splice {
                        lock.lock(); terminators[terminatorKey] = terminator; lock.unlock()
                        // 流量改由 terminator onFinish 记录，外层 catch 不再重复记。
                        recordContext = nil
                        try await clientStream.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                        sentConnectOK = true
                        let spliceStream = NWConnectionStream(splice)
                        upstreamRef = spliceStream
                        if !rest.isEmpty { try await spliceStream.send(rest) }
                        let relayKey = UUID()
                        // 拼接 Relay 只搬运 TLS 密文字节，不计流量
                        // （MITM 会话按明文字节经 onFinish 记录，避免重复）。
                        let relay = Relay(client: clientStream, upstream: spliceStream) { [weak self] _, _, _ in
                            if let self {
                                self.lock.lock()
                                self.relays.removeValue(forKey: relayKey)
                                self.lock.unlock()
                            }
                        }
                        lock.lock(); relays[relayKey] = relay; lock.unlock()
                        relay.start()
                        return
                    }
                    // MITM 启动失败：落入下方普通 CONNECT 透传。
                    let connected = try await Upstream.connect(
                        candidates: candidates,
                        targetHost: request.host,
                        targetPort: request.port,
                        onFailure: { failed, _ in
                            engine.recordConnectionFailure(
                                node: failed.name,
                                host: request.host)
                        })
                    upstream = connected.stream
                    node = connected.node
                    recordContext = (request.host, request.port,
                                     decision.detail, node.name,
                                     node.kind.rawValue)
                    upstreamRef = upstream
                    try await clientStream.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                    sentConnectOK = true
                    if !rest.isEmpty {
                        try await upstream.send(rest)
                        initialUpload += Int64(rest.count)
                    }
                } else if request.isConnect {
                    let connected = try await Upstream.connect(
                        candidates: candidates,
                        targetHost: request.host,
                        targetPort: request.port,
                        onFailure: { failed, _ in
                            engine.recordConnectionFailure(
                                node: failed.name,
                                host: request.host)
                        })
                    upstream = connected.stream
                    node = connected.node
                    recordContext = (request.host, request.port,
                                     decision.detail, node.name,
                                     node.kind.rawValue)
                    upstreamRef = upstream
                    try await clientStream.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                    sentConnectOK = true
                    if !rest.isEmpty {
                        try await upstream.send(rest)
                        initialUpload += Int64(rest.count)
                    }
                } else if node.kind == .http || node.kind == .https {
                    // Header Rewrite 已在管线头部应用。
                    var effectiveHead = request.head
                    if let collectedRequestBody {
                        effectiveHead = Self.headWithContentLength(
                            effectiveHead, length: collectedRequestBody.count)
                    }
                    // 普通 HTTP 强制 close 防第二请求绕规则
                    // （Upgrade 除外，见 headWithConnectionClose）。
                    if !request.head.lowercased()
                        .contains("\r\nupgrade:") {
                        effectiveHead = Self
                            .headWithConnectionClose(effectiveHead)
                    }
                    // HTTP 上游：原样转发 absolute-form 请求（不走 CONNECT）。
                    // smart 候选里同为 http/https 的依次重试
                    // （跨协议候选不在此分支混用，CONNECT 路径
                    // 才走全候选）；失败回报降分同其它路径。
                    var conn: NWConnection?
                    var lastError: Error?
                    for candidate in candidates.prefix(4)
                    where candidate.kind == .http
                        || candidate.kind == .https {
                        guard let h = candidate.host,
                              let p = candidate.port else {
                            lastError = Upstream.UpstreamError
                                .badNode("节点 \(candidate.name) 缺少 host/port")
                            continue
                        }
                        do {
                            conn = try await Upstream.tcpConnect(
                                host: h, port: p,
                                useTLS: candidate.kind == .https,
                                tlsServerName: candidate.option("sni"),
                                skipCertVerify: candidate
                                    .boolOption("skip-cert-verify"),
                                clientIdentity:
                                    candidate.kind == .https
                                    ? try Upstream
                                        .clientIdentity(for: candidate)
                                    : nil,
                                timeout: candidates.count > 1
                                    ? 6 : Upstream.connectTimeout)
                            node = candidate
                            recordContext = (request.host,
                                             request.port,
                                             decision.detail,
                                             node.name,
                                             node.kind.rawValue)
                            break
                        } catch {
                            lastError = error
                            engine.recordConnectionFailure(
                                node: candidate.name,
                                host: request.host)
                        }
                    }
                    guard let conn else {
                        throw lastError
                            ?? Upstream.UpstreamError.badNode(
                                "节点 \(node.name) 缺少 host/port")
                    }
                    upstream = NWConnectionStream(conn)
                    upstreamRef = upstream
                    var raw = effectiveHead
                    if let u = node.username, !effectiveHead.lowercased().contains("proxy-authorization:") {
                        let cred = Data("\(u):\(node.password ?? "")".utf8).base64EncodedString()
                        raw = effectiveHead.replacingOccurrences(of: "\r\n\r\n",
                                                        with: "\r\nProxy-Authorization: Basic \(cred)\r\n\r\n")
                    }
                    let payload = Data(raw.utf8) + (collectedRequestBody ?? effectiveRest)
                    try await upstream.send(payload)
                    initialUpload += Int64(payload.count)
                } else {
                    // direct/socks5/ss/trojan/vless：建连后发送改写过的 origin-form 请求。
                    let connected = try await Upstream.connect(
                        candidates: candidates,
                        targetHost: request.host,
                        targetPort: request.port,
                        onFailure: { failed, _ in
                            engine.recordConnectionFailure(
                                node: failed.name,
                                host: request.host)
                        })
                    upstream = connected.stream
                    node = connected.node
                    recordContext = (request.host, request.port,
                                     decision.detail, node.name,
                                     node.kind.rawValue)
                    upstreamRef = upstream
                    // Header Rewrite 已在管线头部应用；改 origin-form。
                    var effectiveHead = request.head
                    if let collectedRequestBody {
                        effectiveHead = Self.headWithContentLength(
                            effectiveHead, length: collectedRequestBody.count)
                    }
                    // 普通 HTTP 强制 close 防第二请求绕规则
                    // （Upgrade 除外，见 headWithConnectionClose）。
                    if !request.head.lowercased()
                        .contains("\r\nupgrade:") {
                        effectiveHead = Self
                            .headWithConnectionClose(effectiveHead)
                    }
                    let payload = Data(request.rewrittenHead(effectiveHead: effectiveHead).utf8) + (collectedRequestBody ?? effectiveRest)
                    try await upstream.send(payload)
                    initialUpload += Int64(payload.count)
                }

                // 响应阶段处理（普通 HTTP）：仅当 Body/Header Rewrite
                // 或 http-response 脚本命中该 URL 时才走缓冲/组帧
                // 路径并关连接；否则流式 Relay 转发，但请求已
                // 强制 Connection: close 且 Relay 在上游 EOF
                // 时立即断开，防止第二请求绕规则（见上）。
                // Header Rewrite 必须按 URL 命中判断（hasRules
                // phase:url:），不能只看「配了任意响应头规则」
                // 就把全部响应拖进缓冲路径。
                // Upgrade 请求（WebSocket 等）不缓冲，走 Relay 原始转发。
                let responseWorkNeeded =
                    engines.body.matches(phase: "http-response",
                                         url: request.target)
                    || engines.header.hasRules(phase: .response,
                                               url: request.target)
                    || (scriptHook?.mitmHasResponseScripts(
                        url: request.target) ?? false)
                let isUpgradeRequest = request.head.lowercased()
                    .contains("\r\nupgrade:")
                if !request.isConnect, responseWorkNeeded,
                   !isUpgradeRequest {
                    let captureBody = profile.mitm.options[
                        "capture-body"]?.lowercased() != "false"
                    let capture = Self.captureFields(
                        request: request)
                    do {
                        let forwarded = try await Self
                            .forwardBufferedResponse(
                            upstream: upstream, client: clientStream,
                            method: request.method, url: request.target,
                            bodyEngine: engines.body,
                            headerEngine: engines.header,
                            scriptHook: scriptHook)
                        TrafficStore.append(
                            decision.detail.makeRecord(
                                time: startTime,
                                host: request.host,
                                port: request.port,
                                policy: node.name,
                                outboundKind: node.kind.rawValue,
                                upload: initialUpload,
                                download: forwarded.download,
                                failed: false,
                                requestBodyPreview:
                                    captureBody
                                    ? requestBodyPreviewText
                                        ?? collectedRequestBody
                                            .flatMap {
                                                String(
                                                    data: $0,
                                                    encoding: .utf8)
                                            }
                                    : nil,
                                responseBodyPreview:
                                    captureBody
                                    ? forwarded.bodyPreview
                                    : nil,
                                httpMethod: capture.method,
                                httpURL: capture.url,
                                httpStatusCode:
                                    forwarded.statusCode,
                                httpRequestHeaders:
                                    capture.headers,
                                httpResponseHeaders:
                                    forwarded.headers))
                    } catch {
                        Self.rateLogger.log(
                            category: "buffered-response-fail",
                            level: .warn, orbitCategory: .connection,
                            "响应体改写转发失败 \(request.target)：\(error)")
                        TrafficStore.append(
                            decision.detail.makeRecord(
                                time: startTime,
                                host: request.host,
                                port: request.port,
                                policy: node.name,
                                outboundKind: node.kind.rawValue,
                                upload: initialUpload,
                                failed: true,
                                failureReason: "响应改写转发失败：\(error)",
                                httpMethod: capture.method,
                                httpURL: capture.url,
                                httpRequestHeaders:
                                    capture.headers))
                        try? await clientStream.send(Data(
                            "HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8))
                    }
                    upstream.cancel()
                    client.cancel()
                    return
                }

                let relayKey = UUID()
                // 流式 Relay 不解析响应头：记录带真实
                // 方法/URL/请求头，状态码保持 nil。
                let relayCapture = Self.captureFields(
                    request: request)
                let relay = Relay(
                    client: clientStream, upstream: upstream,
                    initialUpload: initialUpload,
                    closeWhenUpstreamEnds: !request.isConnect
                        && !isUpgradeRequest,
                    connectionStartedAt: startTime,
                    onDownloadMilestone: { [weak self] isFirstMB, ms in
                        guard let engine = self?.engine else { return }
                        if isFirstMB {
                            engine.recordFirstMegabyte(
                                node: node.name, host: request.host,
                                durationMs: ms)
                        } else {
                            engine.recordConnectionFirstByte(
                                node: node.name, host: request.host,
                                latencyMs: ms)
                        }
                    }) { [weak self] upload, download, failed in
                    if failed, download == 0 {
                        self?.engine.recordConnectionFailure(
                            node: node.name, host: request.host)
                    }
                    ActiveRequestRegistry.shared.unregister(
                        id: relayKey.uuidString)
                    if let self {
                        self.lock.lock(); self.relays.removeValue(forKey: relayKey); self.lock.unlock()
                    }
                    TrafficStore.append(decision.detail.makeRecord(
                        time: startTime, host: request.host,
                        port: request.port, policy: node.name,
                        outboundKind: node.kind.rawValue,
                        upload: upload, download: download,
                        failed: failed,
                        httpMethod: relayCapture.method,
                        httpURL: relayCapture.url,
                        httpRequestHeaders:
                            relayCapture.headers))
                }
                lock.lock(); relays[relayKey] = relay; lock.unlock()
                ActiveRequestRegistry.shared.register(
                    id: relayKey.uuidString, host: request.host,
                    port: request.port, policy: node.name) {
                    relay.close()
                }
                relay.start()
            } catch {
                Self.rateLogger.log(
                    category: "proxy-connect-fail", level: .warn,
                    orbitCategory: .connection,
                    "代理连接失败：\(error)")
                if let ctx = recordContext {
                    TrafficStore.append(ctx.detail.makeRecord(
                        time: startTime, host: ctx.host,
                        port: ctx.port, policy: ctx.policy,
                        outboundKind: ctx.kind,
                        upload: initialUpload, failed: true,
                        failureReason: "\(error)"))
                }
                upstreamRef?.cancel()
                if !sentConnectOK {
                    try? await Upstream.send(client, Data("HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8))
                }
                client.cancel()
            }
        }
    }

    /// [General] force-http-engine-hosts：host[:port] 列表命中时
    /// 强制走 HTTP 引擎（MITM 解密后重写/脚本），即使不在
    /// [MITM] hostname 内（仍需 CA 信任）。
    static func forceHTTPEngine(host: String, port: Int,
                                profile: Profile) -> Bool {
        // Host List 语义：通配、-排除首命中、:port/:0、
        // <ip-address>/<simple-hostname>（Core HostList）。
        HostList.matches(
            profile.general["force-http-engine-hosts"] ?? "",
            host: host, port: port)
    }

    /// 客户端源端口（IN-PORT/SRC-PORT 规则用）；取不到 nil。
    private static func clientRemoteIP(
        _ client: NWConnection) -> String? {
        if case .hostPort(let host, _) = client.endpoint {
            return "\(host)"
        }
        return nil
    }

    private static func clientSourcePort(_ client: NWConnection) -> Int? {
        if case .hostPort(_, let port) = client.currentPath?.remoteEndpoint {
            return Int(port.rawValue)
        }
        return nil
    }

    /// HAR 抓包字段：明文 HTTP 给真实方法/URL/请求头；
    /// CONNECT 只有方法（URL 在 TLS 内不可见，nil）。
    /// 头的封顶与敏感脱敏在 TrafficRecord 初始化做。
    private static func captureFields(
        request: HTTPProxyRequest)
        -> (method: String, url: String?,
            headers: [TrafficHTTPHeader]?) {
        let headers = HTTPHead.parse(Data(request.head.utf8))?
            .headers.map {
                TrafficHTTPHeader(name: $0.name,
                                  value: $0.value)
            }
        return (request.method,
                request.isConnect ? nil : request.target,
                headers)
    }

    private static func captureHeaders(
        _ headers: [(name: String, value: String)])
        -> [TrafficHTTPHeader] {
        headers.map {
            TrafficHTTPHeader(name: $0.name, value: $0.value)
        }
    }

    /// 普通 HTTP 强制 Connection: close：本代理只对首个
    /// 请求做规则决策，若保 keep-alive，同一连接的第二个
    /// 请求会经 Relay 直达上游绕过规则/重写/脚本。强制
    /// 上游响应后关连接，客户端为下一请求重连并重新
    /// 决策（Relay 侧 closeWhenUpstreamEnds 负责响应后
    /// 立即断开客户端，不等半关闭宽限期）。CONNECT
    /// 隧道与 Upgrade（WebSocket）不走此路径。
    private static func headWithConnectionClose(
        _ headText: String) -> String {
        guard var head = HTTPHead.parse(Data(headText.utf8)) else {
            return headText
        }
        head.set("Connection", "close")
        head.remove("Proxy-Connection")
        return String(decoding: head.serialized(), as: UTF8.self)
    }

    /// 把请求头 Content-Length 改为收集后 body 长度并去掉 TE。
    private static func headWithContentLength(_ headText: String,
                                              length: Int) -> String {
        guard var head = HTTPHead.parse(Data(headText.utf8)) else {
            return headText
        }
        head.remove("Transfer-Encoding")
        head.set("Content-Length", String(length))
        return String(decoding: head.serialized(), as: UTF8.self)
    }

    /// 按组帧收集 body（initial 为同包已读字节）。
    static func collectBody(initial: Data, stream: any ByteStream,
                            framing: HTTPBodyFraming,
                            cap requestedCap: Int) async throws -> Data {
        if case .none = framing { return Data() }
        // cap 对齐全局 body 预算 1MiB：调用方传的
        // BodyRewriteEngine.maxBodyBytes 是 2MiB，
        // 此前预留被钳到 1MiB、实际却收集 2MiB，
        // 记账与持有不一致。超 1MiB 按超限报错。
        let cap = min(requestedCap,
                      MemoryBudget.maxReservedBodyBytes)
        // 全局字节预算与 MITM 共用（合计 1MiB）：
        // 此前本地代理收集无全局名额，与 MITM 叠加
        // 峰值无界。满则按超限报错，调用方回 413。
        let reserveBytes: Int
        if case .length(let count) = framing {
            reserveBytes = min(count, cap)
        } else {
            reserveBytes = cap
        }
        guard MemoryBudget.tryReserveBodyBytes(reserveBytes)
        else {
            throw Upstream.UpstreamError.handshakeFailed(
                "body 收集全局预算已满（1MiB）")
        }
        defer { MemoryBudget.releaseBodyBytes(reserveBytes) }
        var buffer = initial
        func fill() async throws -> Bool {
            guard let chunk = try await stream.receive() else { return false }
            buffer += chunk
            return true
        }
        switch framing {
        case .none:
            return Data()
        case .length(let count):
            guard count <= cap else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "body \(count) 字节超过上限 \(cap)")
            }
            while buffer.count < count {
                guard try await fill() else {
                    throw Upstream.UpstreamError.handshakeFailed("body 未读完对端关闭")
                }
            }
            return Data(buffer.prefix(count))
        case .chunked:
            var body = Data()
            while true {
                while buffer.range(of: Data("\r\n".utf8)) == nil {
                    guard try await fill() else {
                        throw Upstream.UpstreamError.handshakeFailed("chunked body 未读完")
                    }
                    guard buffer.count <= cap + 64 * 1024 else {
                        throw Upstream.UpstreamError.handshakeFailed("chunked body 超上限")
                    }
                }
                let lineEnd = buffer.range(of: Data("\r\n".utf8))!.lowerBound
                let sizeText = String(decoding: buffer[..<lineEnd], as: UTF8.self)
                    .split(separator: ";").first.map(String.init) ?? ""
                // 负数（"-1" 可被 Int(radix:) 解析）与超 cap 的
                // chunk 必须在此拒绝：负数会让 prefix(size) 陷阱，
                // 接近 Int.max 的 size 会让 body.count + size /
                // size + 2 溢出陷阱，远程一包即可打崩隧道。
                // 用减法比较避免任何加法溢出（body.count <= cap
                // 为循环不变量，仍防御性校验）。
                guard let size = Int(sizeText.trimmingCharacters(in: .whitespaces),
                                     radix: 16),
                      size >= 0, body.count <= cap,
                      size <= cap - body.count else {
                    throw Upstream.UpstreamError.handshakeFailed("chunk 大小无效或超上限")
                }
                buffer = Data(buffer[buffer.index(lineEnd, offsetBy: 2)...])
                if size == 0 {
                    // 消费 trailers 直到空行（尽力而为，连接随后关闭）。
                    return body
                }
                while buffer.count < size + 2 {
                    guard try await fill() else {
                        throw Upstream.UpstreamError.handshakeFailed("chunk 数据未读完")
                    }
                }
                body += buffer.prefix(size)
                buffer = Data(buffer.dropFirst(size + 2))
            }
        case .untilClose:
            var body = buffer
            while let chunk = try await stream.receive() {
                body += chunk
                guard body.count <= cap else {
                    throw Upstream.UpstreamError.handshakeFailed("body 超上限")
                }
            }
            return body
        }
    }

    /// 缓冲式响应转发：读响应头、应用 Header/Body Rewrite、回客户端。
    /// 返回下载字节数。1xx 跳过；连接随后由调用方关闭。
    private static func forwardBufferedResponse(
        upstream: any ByteStream, client: any ByteStream,
        method: String, url: String,
        bodyEngine: BodyRewriteEngine,
        headerEngine: HeaderRewriteEngine,
        scriptHook: (any MITMScriptHook)? = nil)
        async throws -> (download: Int64, statusCode: Int,
                         headers: [TrafficHTTPHeader],
                         bodyPreview: String?) {
        // 返回值带状态码/响应头/body 预览供流量记录
        // 与 HAR 导出（流式转发段无预览，为 nil）。
        let reader = StreamReader(upstream)
        while true {
            let headData = try await reader.readUntil(
                Data("\r\n\r\n".utf8), limit: 64 * 1024)
            guard var head = HTTPHead.parse(headData) else {
                throw Upstream.UpstreamError.handshakeFailed("响应头无法解析")
            }
            let parts = head.startLine.split(separator: " ", maxSplits: 2)
            guard parts.count >= 2, let status = Int(parts[1]) else {
                throw Upstream.UpstreamError.handshakeFailed("状态行无效")
            }
            if (100..<200).contains(status), status != 101 {
                try await client.send(head.serialized())
                continue
            }
            head.headers = headerEngine.apply(phase: .response, url: url,
                                              headers: head.headers)
            // 无 body 改写且脚本不要响应体时流式转发剩余字节；
            // 脚本仍可改响应头/状态（body 不缓冲）。
            let scriptWantsBody = scriptHook?.mitmWantsResponseBody(
                url: url, statusCode: status) ?? false
            if !bodyEngine.matches(phase: "http-response", url: url),
               !scriptWantsBody {
                var effectiveStatus = status
                if let scriptHook,
                   scriptHook.mitmHasResponseScripts(url: url) {
                    let message = MITMHTTPMessage(
                        url: url, statusCode: status,
                        headers: head.headers, body: nil)
                    do {
                        switch try await scriptHook
                            .mitmProcessResponse(message) {
                        case .proceed(let modified):
                            head.headers = modified.headers
                            if let newStatus = modified.statusCode,
                               newStatus != status {
                                head.startLine =
                                    "HTTP/1.1 \(newStatus)"
                                effectiveStatus = newStatus
                            }
                            if let body = modified.body {
                                // 脚本给了 body：按合成响应发送，
                                // 上游剩余字节由调用方关连接丢弃。
                                let payload = serializeScriptResponse(
                                    modified)
                                try await client.send(payload)
                                return (
                                    download: Int64(payload.count),
                                    statusCode: modified.statusCode
                                        ?? status,
                                    headers: captureHeaders(
                                        modified.headers),
                                    bodyPreview: String(
                                        data: body,
                                        encoding: .utf8))
                            }
                        case .respond(let modified):
                            let payload = serializeScriptResponse(
                                modified)
                            try await client.send(payload)
                            return (
                                download: Int64(payload.count),
                                statusCode: modified.statusCode
                                    ?? status,
                                headers: captureHeaders(
                                    modified.headers),
                                bodyPreview: modified.body
                                    .flatMap {
                                        String(data: $0,
                                               encoding: .utf8)
                                    })
                        case .abort(let reason):
                            throw Upstream.UpstreamError
                                .handshakeFailed(
                                    "脚本中断响应：\(reason)")
                        }
                    } catch let error as Upstream.UpstreamError {
                        throw error
                    } catch {
                        rateLogger.log(
                            category: "http-response-script-fail",
                            level: .warn, orbitCategory: .script,
                            "http-response 脚本失败，放行：\(error)")
                    }
                }
                var total = Int64(0)
                // 调用方随后关闭连接，头里如实声明 close。
                head.set("Connection", "close")
                let headBytes = head.serialized()
                try await client.send(headBytes)
                total += Int64(headBytes.count)
                let framing = try HTTPFraming.responseFraming(
                    head, requestMethod: method, statusCode: status)
                total += try await forwardFramedBody(
                    reader: reader, stream: upstream, client: client,
                    framing: framing)
                return (download: total,
                        statusCode: effectiveStatus,
                        headers: captureHeaders(head.headers),
                        bodyPreview: nil)
            }
            let framing = try HTTPFraming.responseFraming(
                head, requestMethod: method, statusCode: status)
            let initial = reader.takeBuffered()
            var body = try await collectBody(
                initial: initial, stream: upstream, framing: framing,
                cap: BodyRewriteEngine.maxBodyBytes)
            var responseDecoded: HTTPContentCoding.Decoded?
            if let decoded = HTTPContentCoding.decode(
                body: body, headers: head.headers,
                maxDecodedBytes: BodyRewriteEngine.maxBodyBytes) {
                responseDecoded = decoded
                body = decoded.body
            } else if HTTPContentCoding.hasDeclaredCoding(
                headers: head.headers) {
                OrbitLog.warnOnce(
                    "http-unsupported-coding-resp", .mitm,
                    "响应 Content-Encoding 未能解码"
                    + "（多重/未知编码、窗口超限、带字典、"
                    + "损坏或超上限），改写/脚本"
                    + "按压缩原文处理")
            }
            body = bodyEngine.apply(phase: "http-response", url: url,
                                    body: body)
            if let scriptHook {
                let message = MITMHTTPMessage(
                    url: url, statusCode: status,
                    headers: head.headers, body: body)
                do {
                    switch try await scriptHook.mitmProcessResponse(message) {
                    case .proceed(let modified), .respond(let modified):
                        head.headers = modified.headers
                        if let newBody = modified.body { body = newBody }
                    case .abort(let reason):
                        throw Upstream.UpstreamError.handshakeFailed(
                            "脚本中断响应：\(reason)")
                    }
                } catch let error as Upstream.UpstreamError {
                    throw error
                } catch {
                    rateLogger.log(
                        category: "http-response-script-fail",
                        level: .warn, orbitCategory: .script,
                        "http-response 脚本失败，放行：\(error)")
                }
            }
            // 预览取回写编码前的明文（记录层截断 4KB）。
            let bodyPreview = String(data: body,
                                     encoding: .utf8)
            if let decoded = responseDecoded {
                var headers = head.headers
                body = HTTPContentCoding.reencode(
                    body: body, decoded: decoded,
                    headers: &headers)
                head.headers = headers
            }
            head.remove("Transfer-Encoding")
            head.set("Content-Length", String(body.count))
            head.set("Connection", "close")
            let headBytes = head.serialized()
            try await client.send(headBytes)
            if !body.isEmpty { try await client.send(body) }
            return (download: Int64(headBytes.count
                                    + body.count),
                    statusCode: status,
                    headers: captureHeaders(head.headers),
                    bodyPreview: bodyPreview)
        }
    }


    /// 脚本短路响应序列化（状态行 + 头 + Content-Length body）。
    static func serializeScriptResponse(_ resp: MITMHTTPMessage) -> Data {
        var head = HTTPHead(startLine: "HTTP/1.1 \(resp.statusCode ?? 200) OK",
                            headers: resp.headers)
        head.remove("Transfer-Encoding")
        head.set("Content-Length", String(resp.body?.count ?? 0))
        head.set("Connection", "close")
        return head.serialized() + (resp.body ?? Data())
    }

    /// 按组帧流式转发响应 body（reader 内含响应头后已缓冲字节）。
    /// chunked 解析终止块即止，不等上游关连接（keep-alive 上游
    /// 否则会挂死到超时）。返回转发字节数。
    private static func forwardFramedBody(
        reader: StreamReader, stream: any ByteStream,
        client: any ByteStream,
        framing: HTTPBodyFraming) async throws -> Int64 {
        var total: Int64 = 0
        func send(_ data: Data) async throws {
            if data.isEmpty { return }
            try await client.send(data)
            total += Int64(data.count)
        }
        switch framing {
        case .none:
            return 0
        case .length(let count):
            var remaining = count
            while remaining > 0 {
                let piece = try await reader.readExact(
                    min(remaining, 64 * 1024))
                try await send(piece)
                remaining -= piece.count
            }
        case .chunked:
            while true {
                let line = try await reader.readUntil(
                    Data("\r\n".utf8), limit: 8 * 1024)
                try await send(line)
                let sizeText = String(decoding: line, as: UTF8.self)
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .split(separator: ";").first.map(String.init) ?? ""
                // 单 chunk 上限 64MiB：防 size + 2 溢出陷阱与
                // 伪造巨型 chunk 让转发无限等待（流式转发不
                // 缓冲整段，故上限可远大于收集上限）。
                guard let size = Int(sizeText, radix: 16),
                      size >= 0, size <= 64 * 1024 * 1024
                else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "chunk 大小无效：\(sizeText)")
                }
                if size == 0 {
                    // trailers 直到空行。
                    while true {
                        let trailer = try await reader.readUntil(
                            Data("\r\n".utf8), limit: 8 * 1024)
                        try await send(trailer)
                        if trailer == Data("\r\n".utf8) { return total }
                    }
                }
                var remaining = size + 2  // 数据 + CRLF
                while remaining > 0 {
                    let piece = try await reader.readExact(
                        min(remaining, 64 * 1024))
                    try await send(piece)
                    remaining -= piece.count
                }
            }
        case .untilClose:
            try await send(reader.takeBuffered())
            while let chunk = try await stream.receive() {
                try await send(chunk)
            }
        }
        return total
    }

    /// 请求头读取总超时（秒）：慢速/半开客户端
    /// （连上不发或逐字节滴）此前可无限占用连接
    /// 名额与内存预算，名额被占满后正常连接全被
    /// 拒。10 秒足够正常客户端发完整请求头。
    static let readHeadTimeout: TimeInterval = 10

    /// 读到请求头结束（\r\n\r\n），返回头文本与同包多余字节。
    /// 分隔符搜索从上次尾部续扫，不每块重扫全缓冲。
    /// 总超时 readHeadTimeout：到期 cancel 连接使
    /// 在途 receive 以错误结束，名额随连接结束释放。
    private func readHead(_ conn: NWConnection) async throws -> (String, Data) {
        let deadline = Date().addingTimeInterval(
            Self.readHeadTimeout)
        let watchdog = DispatchWorkItem { conn.cancel() }
        DispatchQueue.global(qos: .utility).asyncAfter(
            deadline: .now() + Self.readHeadTimeout,
            execute: watchdog)
        defer { watchdog.cancel() }
        var buf = Data()
        buf.reserveCapacity(4096)
        let sep = Data("\r\n\r\n".utf8)
        var searchFrom = 0
        while true {
            let start = buf.startIndex
                + min(searchFrom, buf.count)
            if let range = buf.range(
                of: sep, in: start..<buf.endIndex) {
                let idx = range.upperBound
                return (String(decoding: buf[..<idx],
                               as: UTF8.self),
                        Data(buf[idx...]))
            }
            if buf.count > 64 * 1024 {
                throw Upstream.UpstreamError
                    .handshakeFailed("请求头过大")
            }
            if Date() >= deadline {
                throw Upstream.UpstreamError
                    .handshakeFailed(
                        "请求头读取超时（\(Int(Self.readHeadTimeout))s）")
            }
            searchFrom = max(0, buf.count - 3)
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                conn.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, _, error in
                    if let error { cont.resume(throwing: error) }
                    else if let data, !data.isEmpty { cont.resume(returning: data) }
                    else { cont.resume(throwing: Upstream.UpstreamError.handshakeFailed("客户端关闭")) }
                }
            }
            buf += chunk
        }
    }
}

// MARK: - 请求解析

struct HTTPProxyRequest {
    let method: String
    var target: String        // CONNECT 时为 host:port；普通请求为 absolute URI
    var host: String
    var port: Int
    var head: String
    var isConnect: Bool {
        method.caseInsensitiveCompare("CONNECT") == .orderedSame
    }

    /// User-Agent 头（大小写不敏感，取第一个）；无则 nil。
    /// 供 USER-AGENT 规则匹配（普通 HTTP 与带 UA 的 CONNECT 均可）。
    var userAgent: String? {
        // Substring 视图逐行扫描，不 components 全量
        // 分配每行字符串。
        var firstLine = true
        for rawLine in head.split(
            separator: "\n", omittingEmptySubsequences: false) {
            if firstLine { firstLine = false; continue }
            let line = rawLine.hasSuffix("\r")
                ? rawLine.dropLast() : rawLine
            guard let colon = line.firstIndex(of: ":")
            else { continue }
            let name = line[..<colon]
                .trimmingCharacters(in: .whitespaces)
            if name.caseInsensitiveCompare("user-agent")
                == .orderedSame {
                let value = line[line.index(after: colon)...]
                    .trimmingCharacters(in: .whitespaces)
                return value.isEmpty ? nil : value
            }
        }
        return nil
    }

    static func parse(_ head: String) -> HTTPProxyRequest? {
        guard let firstLine = head.components(separatedBy: "\r\n").first else { return nil }
        let parts = firstLine.split(separator: " ")
        guard parts.count >= 2 else { return nil }
        let method = String(parts[0]), target = String(parts[1])
        if method.uppercased() == "CONNECT" {
            guard let (h, p) = splitHostPort(target, defaultPort: 443) else { return nil }
            return .init(method: method, target: target, host: h, port: p, head: head)
        }
        guard let url = URL(string: target), let h = url.host else { return nil }
        return .init(method: method, target: target, host: h,
                     port: url.port ?? (url.scheme == "https" ? 443 : 80), head: head)
    }

    /// absolute-form → origin-form，并去掉 Proxy-* 头。
    func rewrittenHead() -> String { rewrittenHead(effectiveHead: head) }

    /// 同上，但基于 Header Rewrite 后的头文本（请求行仍取自该文本）。
    func rewrittenHead(effectiveHead: String) -> String {
        let url = URL(string: target)
        var path = url?.path ?? "/"
        if path.isEmpty { path = "/" }
        if let q = url?.query { path += "?" + q }
        var lines = effectiveHead.components(separatedBy: "\r\n")
        guard !lines.isEmpty else { return head }
        let version = lines[0].split(separator: " ").last.map(String.init) ?? "HTTP/1.1"
        lines[0] = "\(method) \(path) \(version)"
        lines = lines.filter { !$0.lowercased().hasPrefix("proxy-") }
        return lines.joined(separator: "\r\n")
    }

    static func splitHostPort(_ s: String, defaultPort: Int) -> (String, Int)? {
        if s.hasPrefix("[") {   // IPv6 字面量 [::1]:443
            guard let close = s.firstIndex(of: "]") else { return nil }
            let host = String(s[s.index(after: s.startIndex)..<close])
            let rest = s[s.index(after: close)...]
            if rest.hasPrefix(":"), let p = Int(rest.dropFirst()) { return (host, p) }
            return (host, defaultPort)
        }
        let seg = s.split(separator: ":")
        if seg.count == 2, let p = Int(seg[1]) { return (String(seg[0]), p) }
        if seg.count == 1 { return (String(seg[0]), defaultPort) }
        return nil
    }
}

// MARK: - 双向转发（ByteStream 泵 + 流量统计）

/// 客户端 <-> 上游双向 async 泵，统计上下行字节。
/// 半关闭：一方向 EOF 时只半关闭对端写方向（closeWrite），另一方向
/// 继续把剩余数据发完；出错则取消两端。两个泵都退出后回调 onFinish
/// 一次。failed 以先结束的那个泵为准：正常 EOF 不算失败。
/// 防悬挂：一方向 EOF 后另一方向超过宽限期仍无结束，强制取消两端。
final class Relay: @unchecked Sendable {
    private let client: any ByteStream
    private let upstream: any ByteStream
    private let onFinish: (Int64, Int64, Bool) -> Void
    /// Smart 反馈里程碑：首字节 / 首 MB 到达时回调
    /// (isFirstMegabyte, 自 connectionStartedAt 起毫秒)。
    /// 只在两个时刻各触发一次，热路径仅整数比较。
    private let connectionStartedAt: Date
    /// 普通 HTTP：上游 EOF（响应结束且已强制 close）即
    /// 断开两端，不等半关闭宽限期，防第二请求绕规则。
    private let closeWhenUpstreamEnds: Bool
    private let onDownloadMilestone: ((Bool, Double) -> Void)?
    private let lock = NSLock()
    /// 各方向泵本地计数、结束时一次汇总（此前每块
    /// 数据加锁更新共享计数 + 里程碑数组分配）。
    private let initialUpload: Int64
    private var upload: Int64 = 0
    private var download: Int64 = 0
    private var firstOutcomeFailed: Bool?
    private var finishedPumps = 0
    private var started = false
    /// 半关闭宽限期（秒）：一端 EOF 后等另一方向发完剩余数据的上限。
    private static let halfCloseGraceSeconds: UInt64 = 30

    init(client: any ByteStream, upstream: any ByteStream, initialUpload: Int64 = 0,
         closeWhenUpstreamEnds: Bool = false,
         connectionStartedAt: Date = Date(),
         onDownloadMilestone: ((Bool, Double) -> Void)? = nil,
         onFinish: @escaping (Int64, Int64, Bool) -> Void) {
        self.client = client
        self.upstream = upstream
        self.initialUpload = initialUpload
        self.closeWhenUpstreamEnds = closeWhenUpstreamEnds
        self.connectionStartedAt = connectionStartedAt
        self.onDownloadMilestone = onDownloadMilestone
        self.onFinish = onFinish
    }

    func start() {
        lock.lock()
        guard !started else { lock.unlock(); return }
        started = true
        lock.unlock()
        Task { await pump(from: client, to: upstream, isUpload: true) }
        Task { await pump(from: upstream, to: client, isUpload: false) }
    }

    /// 服务端主动关闭（如 stop()）：不记为失败，泵退出后照常回调 onFinish。
    func close() {
        lock.lock()
        if firstOutcomeFailed == nil { firstOutcomeFailed = false }
        lock.unlock()
        client.cancel()
        upstream.cancel()
    }

    private func pump(from src: any ByteStream, to dst: any ByteStream, isUpload: Bool) async {
        var bytes: Int64 = 0
        var reportedFirstByte = false
        var reportedFirstMegabyte = false
        do {
            while let data = try await src.receive() {
                if data.isEmpty { continue }   // 各 ByteStream 实现保证非空，此为兜底
                try await dst.send(data)
                bytes += Int64(data.count)
                if !isUpload, let onDownloadMilestone {
                    // 里程碑只在下载泵内判定，本地标志
                    // 无锁；elapsed 只在触发时算。
                    if !reportedFirstByte {
                        reportedFirstByte = true
                        onDownloadMilestone(
                            false,
                            Date().timeIntervalSince(
                                connectionStartedAt) * 1000)
                    }
                    if !reportedFirstMegabyte,
                       bytes >= 1_048_576 {
                        reportedFirstMegabyte = true
                        onDownloadMilestone(
                            true,
                            Date().timeIntervalSince(
                                connectionStartedAt) * 1000)
                    }
                }
            }
            // 正常 EOF：半关闭对端写方向，让另一方向发完剩余数据，
            // 不立即拆连接（旧行为会截断响应尾部）。
            await dst.closeWrite()
            pumpFinished(failed: false, isUpload: isUpload,
                         bytes: bytes)
        } catch {
            pumpFinished(failed: true, isUpload: isUpload,
                         bytes: bytes)
        }
    }

    private func pumpFinished(failed: Bool, isUpload: Bool,
                              bytes: Int64) {
        lock.lock()
        if firstOutcomeFailed == nil { firstOutcomeFailed = failed }
        if isUpload {
            upload = initialUpload + bytes
        } else {
            download = bytes
        }
        finishedPumps += 1
        let bothDone = finishedPumps == 2
        let up = upload, down = download
        let outcomeFailed = firstOutcomeFailed ?? failed
        lock.unlock()
        if bothDone {
            client.cancel()
            upstream.cancel()
            onFinish(up, down, outcomeFailed)
        } else if failed
            || (closeWhenUpstreamEnds && !isUpload) {
            // 出错、或普通 HTTP 上游已结束：立即拆两端，
            // 另一泵随即退出（第二请求无从绕规则转发）。
            client.cancel()
            upstream.cancel()
        } else {
            // 半关闭等待：宽限期后另一方向仍未结束则强制拆除，防悬挂。
            Task { [weak self] in
                try? await Task.sleep(
                    nanoseconds: Self.halfCloseGraceSeconds * 1_000_000_000)
                guard let self else { return }
                self.lock.lock()
                let done = self.finishedPumps == 2
                self.lock.unlock()
                if !done {
                    self.client.cancel()
                    self.upstream.cancel()
                }
            }
        }
    }
}
