import Foundation
import Network

/// 扩展内本地 HTTP 代理：系统通过 NEProxySettings 把 HTTP/HTTPS 流量送到这里。
/// - HTTPS / 任意 TCP：客户端发 CONNECT host:port，按规则选节点建连后双向转发。
/// - 普通 HTTP：请求行是 absolute-form（http://host/path）；http/https 上游
///   原样转发，其余节点（direct/socks5/ss/trojan/vless）改写为 origin-form。
/// - 每条连接结束（或失败）时向 TrafficStore 记一条流量记录。
/// - 第四期重写/MITM：普通 HTTP 请求先过 URL Rewrite（302/307/reject 系
///   直接合成响应）与 Header Rewrite（http-request 阶段）；CONNECT 命中
///   [MITM] hostname 且规则决策为 DIRECT 时走 MITM TLS 终止（见
///   MITM.swift，含非 DIRECT 无法再加密而回退透传的平台限制）。
///   非 MITM 的 CONNECT 内部 URL 不可见，不做重写；普通 HTTP 的
///   http-response 阶段 Header Rewrite 不应用（响应经 Relay 不透明转发，
///   解析响应需改泵结构；MITM 路径内两阶段都应用）。
/// 限制：仅 TCP；UDP/QUIC 不经系统 HTTP 代理，不处理（见 README）。
final class LocalProxyServer {
    private let engine: RuleEngine
    private var listener: NWListener?
    private let queue = DispatchQueue(label: "surgeclone.localproxy", attributes: .concurrent)
    private var relays: [UUID: Relay] = [:]
    private var terminators: [UUID: MITMTerminator] = [:]
    private let caStore = MITMCAStore()
    /// 脚本钩子（协调者接脚本引擎时在 start 前赋值；nil 为不启用）。
    var scriptHook: (any MITMScriptHook)?
    /// 重写引擎缓存：profile 未变时复用已编译正则，避免每连接重编译。
    private var engineCache: (profile: Profile, url: URLRewriteEngine,
                              header: HeaderRewriteEngine,
                              mapLocal: MapLocalEngine,
                              body: BodyRewriteEngine)?
    private let lock = NSLock()

    private func rewriteEngines(for profile: Profile)
        -> (url: URLRewriteEngine, header: HeaderRewriteEngine,
            mapLocal: MapLocalEngine, body: BodyRewriteEngine) {
        lock.lock()
        defer { lock.unlock() }
        if let cache = engineCache, cache.profile == profile {
            return (cache.url, cache.header, cache.mapLocal, cache.body)
        }
        let url = URLRewriteEngine(rules: profile.urlRewrites)
        let header = HeaderRewriteEngine(rules: profile.headerRewrites)
        let mapLocal = MapLocalEngine(rules: profile.mapLocals)
        let body = BodyRewriteEngine(rules: profile.bodyRewrites)
        for raw in url.invalidRules + header.invalidRules
            + mapLocal.invalidRules + body.invalidRules {
            NSLog("[SurgeClone] 重写规则正则无效，已跳过：\(raw)")
        }
        engineCache = (profile, url, header, mapLocal, body)
        return (url, header, mapLocal, body)
    }

    init(engine: RuleEngine) { self.engine = engine }

    /// 配置启用 MITM 时预生成 CA 并发布证书到 App Group，
    /// 让用户能在 App 设置页导出安装（不必等首个 MITM 连接）。
    func prepareMITMCAIfNeeded() {
        let mitm = engine.profile.mitm
        // ca-p12/ca-passphrase 注入（导入失败回退本地 CA 并日志）。
        caStore.configure(mitm: mitm)
        guard mitm.enabled, !mitm.hostnames.isEmpty else { return }
        DispatchQueue.global(qos: .utility).async { [caStore] in
            do {
                _ = try caStore.ensureCA()
            } catch {
                NSLog("[SurgeClone] MITM CA 预生成失败：\(error)")
            }
        }
    }

    func start(port: UInt16) throws {
        let params = NWParameters.tcp
        params.allowLocalEndpointReuse = true
        // 只监听本机回环，配合 NEProxySettings 的 127.0.0.1。
        params.requiredLocalEndpoint = .hostPort(host: "127.0.0.1",
                                                 port: NWEndpoint.Port(rawValue: port)!)
        let listener = try NWListener(using: params)
        listener.newConnectionHandler = { [weak self] conn in
            self?.handle(client: conn)
        }
        listener.stateUpdateHandler = { state in
            if case .failed(let e) = state { NSLog("[SurgeClone] 本地代理监听失败：\(e)") }
        }
        listener.start(queue: queue)
        self.listener = listener
    }

    func stop() {
        listener?.cancel(); listener = nil
        lock.lock()
        let all = Array(relays.values); relays.removeAll()
        let terms = Array(terminators.values); terminators.removeAll()
        lock.unlock()
        all.forEach { $0.close() }
        terms.forEach { $0.cancel() }
    }

    // MARK: - 单连接处理

    private func handle(client: NWConnection) {
        client.start(queue: queue)
        Task {
            let startTime = Date()
            // 流量记录上下文：解析出目标并决策后才有；此前失败（400/客户端
            // 断开）无 host/rule 可记，不写记录。
            var recordContext: (host: String, port: Int, rule: String, policy: String)?
            var initialUpload: Int64 = 0     // Relay 启动前已发往上游的字节
            var upstreamRef: (any ByteStream)?
            var sentConnectOK = false
            do {
                let (head, rest) = try await readHead(client)
                guard let request = HTTPProxyRequest.parse(head) else {
                    try? await Upstream.send(client, Data("HTTP/1.1 400 Bad Request\r\n\r\n".utf8))
                    client.cancel(); return
                }
                let profile = engine.profile
                let engines = rewriteEngines(for: profile)
                let clientStream = NWConnectionStream(client)

                // 普通 HTTP：URL Rewrite 先于规则决策，命中直接合成响应。
                // 请求 body 可能未读完，合成响应带 Connection: close 后关连接
                // （极少数客户端可能因未读 body 的 RST 丢响应，属已知取舍）。
                if !request.isConnect {
                    let rewrite = engines.url.decide(url: request.target)
                    if let synthetic = rewrite.syntheticResponse() {
                        let payload = synthetic.serialized()
                        NSLog("[SurgeClone] URL Rewrite 命中 \(request.target)：\(rewrite.matchedRule ?? "")")
                        try? await clientStream.send(payload)
                        TrafficStore.append(TrafficRecord(
                            time: startTime, host: request.host, port: request.port,
                            rule: rewrite.matchedRule ?? "URL Rewrite",
                            policy: "REWRITE", download: Int64(payload.count),
                            failed: false))
                        client.cancel(); return
                    }
                }

                // Map Local：命中直接合成响应，不发上游。
                if !request.isConnect,
                   let mapped = engines.mapLocal.decide(url: request.target) {
                    let payload = mapped.response.serialized()
                    NSLog("[SurgeClone] Map Local 命中 \(request.target)：\(mapped.rule)")
                    try? await clientStream.send(payload)
                    TrafficStore.append(TrafficRecord(
                        time: startTime, host: request.host, port: request.port,
                        rule: mapped.rule, policy: "MAP-LOCAL",
                        download: Int64(payload.count), failed: false))
                    client.cancel(); return
                }

                // Body Rewrite（请求阶段）：命中时整段收集请求体改写；
                // 未命中维持流式 Relay 不缓冲。超上限/组帧失败回 413/400。
                var collectedRequestBody: Data?
                var effectiveRest = rest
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
                        collectedRequestBody = engines.body.apply(
                            phase: "http-request", url: request.target,
                            body: collected)
                        effectiveRest = Data()
                    } catch {
                        NSLog("[SurgeClone] 请求体收集失败 \(request.target)：\(error)")
                        try? await clientStream.send(Data(
                            "HTTP/1.1 413 Payload Too Large\r\n\r\n".utf8))
                        client.cancel(); return
                    }
                }

                // USER-AGENT / URL-REGEX 上下文：普通 HTTP 有完整 URL 与
                // UA 头；CONNECT 只有 host:port（UA 头若带了仍可匹配，
                // URL 路径在 TLS 内不可见，URL-REGEX 不命中）。
                let decision = engine.decision(
                    host: request.host, port: request.port,
                    context: RuleMatchContext(
                        userAgent: request.userAgent,
                        url: request.isConnect ? nil : request.target,
                        protocolName: request.isConnect ? "HTTPS" : "HTTP",
                        inboundPort: Int(PacketTunnelProvider.localProxyPort),
                        sourceIP: "127.0.0.1",
                        sourcePort: Self.clientSourcePort(client)))
                let node = decision.node
                recordContext = (request.host, request.port, decision.rule, node.name)
                NSLog("[SurgeClone] \(request.method) \(request.host):\(request.port) -> \(node.name) [\(decision.rule)]")
                if node.kind == .reject {
                    try? await clientStream.send(Data("HTTP/1.1 403 Forbidden\r\n\r\n".utf8))
                    TrafficStore.append(TrafficRecord(time: startTime, host: request.host,
                                                      port: request.port, rule: decision.rule,
                                                      policy: node.name, failed: true))
                    client.cancel(); return
                }

                let upstream: any ByteStream
                if request.isConnect,
                   MITMHostnameMatcher.shouldIntercept(host: request.host,
                                                      config: profile.mitm) {
                    caStore.configure(mitm: profile.mitm)
                    if node.kind == .direct {
                        // MITM：先起回环 TLS listener（identity 签发失败在此
                        // 抛错、尚未回 200，可回退透传），再回 200 并把客户端
                        // 与拼接端点原始转发；解密会话内部应用重写/脚本并
                        // 重新加密转发，流量按解密后字节记录。
                        let terminator = MITMTerminator(
                            context: MITMContext(host: request.host, port: request.port,
                                                 profile: profile, scriptHook: scriptHook,
                                                 urlEngine: engines.url,
                                                 headerEngine: engines.header,
                                                 mapLocalEngine: engines.mapLocal,
                                                 bodyEngine: engines.body),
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
                                TrafficStore.append(TrafficRecord(
                                    time: startTime, host: request.host,
                                    port: request.port, rule: decision.rule,
                                    policy: node.name, upload: result.upload,
                                    download: result.download, failed: result.failed))
                            }
                        } catch {
                            NSLog("[SurgeClone] MITM 启动失败（\(request.host)），回退透传：\(error)")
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
                        upstream = try await Upstream.connect(node: node,
                                                              targetHost: request.host,
                                                              targetPort: request.port)
                        upstreamRef = upstream
                        try await clientStream.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                        sentConnectOK = true
                        if !rest.isEmpty {
                            try await upstream.send(rest)
                            initialUpload += Int64(rest.count)
                        }
                    } else {
                        // 非 DIRECT 节点之上无公开 API 再套 TLS 客户端，
                        // MITM 无法重新加密，回退透传（见 MITM.swift 限制 3）。
                        NSLog("[SurgeClone] \(request.host) 命中 MITM 但节点为 \(node.name)（非 DIRECT），回退透传不解密")
                        upstream = try await Upstream.connect(node: node,
                                                              targetHost: request.host,
                                                              targetPort: request.port)
                        upstreamRef = upstream
                        try await clientStream.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                        sentConnectOK = true
                        if !rest.isEmpty {
                            try await upstream.send(rest)
                            initialUpload += Int64(rest.count)
                        }
                    }
                } else if request.isConnect {
                    upstream = try await Upstream.connect(node: node,
                                                          targetHost: request.host,
                                                          targetPort: request.port)
                    upstreamRef = upstream
                    try await clientStream.send(Data("HTTP/1.1 200 Connection Established\r\n\r\n".utf8))
                    sentConnectOK = true
                    if !rest.isEmpty {
                        try await upstream.send(rest)
                        initialUpload += Int64(rest.count)
                    }
                } else if node.kind == .http || node.kind == .https {
                    // Header Rewrite（http-request 阶段）先作用于请求头。
                    var effectiveHead = request.head
                    if engines.header.hasRules(phase: .request),
                       var parsed = HTTPHead.parse(Data(request.head.utf8)) {
                        parsed.headers = engines.header.apply(
                            phase: .request, url: request.target, headers: parsed.headers)
                        effectiveHead = String(decoding: parsed.serialized(), as: UTF8.self)
                    }
                    if let collectedRequestBody {
                        effectiveHead = Self.headWithContentLength(
                            effectiveHead, length: collectedRequestBody.count)
                    }
                    // HTTP 上游：原样转发 absolute-form 请求（不走 CONNECT）。
                    guard let h = node.host, let p = node.port else {
                        throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
                    }
                    let conn = try await Upstream.tcpConnect(host: h, port: p,
                                                             useTLS: node.kind == .https,
                                                             tlsServerName: node.option("sni"),
                                                             skipCertVerify: node.boolOption("skip-cert-verify"))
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
                    upstream = try await Upstream.connect(node: node,
                                                          targetHost: request.host,
                                                          targetPort: request.port)
                    upstreamRef = upstream
                    // Header Rewrite（http-request 阶段）后改 origin-form。
                    var effectiveHead = request.head
                    if engines.header.hasRules(phase: .request),
                       var parsed = HTTPHead.parse(Data(request.head.utf8)) {
                        parsed.headers = engines.header.apply(
                            phase: .request, url: request.target, headers: parsed.headers)
                        effectiveHead = String(decoding: parsed.serialized(), as: UTF8.self)
                    }
                    if let collectedRequestBody {
                        effectiveHead = Self.headWithContentLength(
                            effectiveHead, length: collectedRequestBody.count)
                    }
                    let payload = Data(request.rewrittenHead(effectiveHead: effectiveHead).utf8) + (collectedRequestBody ?? effectiveRest)
                    try await upstream.send(payload)
                    initialUpload += Int64(payload.count)
                }

                // Body Rewrite（响应阶段，普通 HTTP）：命中时缓冲响应
                // 改写后回客户端并关连接；未命中走流式 Relay。
                if !request.isConnect,
                   engines.body.matches(phase: "http-response",
                                        url: request.target) {
                    do {
                        let download = try await Self.forwardBufferedResponse(
                            upstream: upstream, client: clientStream,
                            method: request.method, url: request.target,
                            bodyEngine: engines.body,
                            headerEngine: engines.header)
                        TrafficStore.append(TrafficRecord(
                            time: startTime, host: request.host,
                            port: request.port, rule: decision.rule,
                            policy: node.name, upload: initialUpload,
                            download: download, failed: false))
                    } catch {
                        NSLog("[SurgeClone] 响应体改写转发失败 \(request.target)：\(error)")
                        TrafficStore.append(TrafficRecord(
                            time: startTime, host: request.host,
                            port: request.port, rule: decision.rule,
                            policy: node.name, upload: initialUpload,
                            failed: true))
                        try? await clientStream.send(Data(
                            "HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8))
                    }
                    upstream.cancel()
                    client.cancel()
                    return
                }

                let relayKey = UUID()
                let relay = Relay(client: clientStream, upstream: upstream,
                                  initialUpload: initialUpload) { [weak self] upload, download, failed in
                    if let self {
                        self.lock.lock(); self.relays.removeValue(forKey: relayKey); self.lock.unlock()
                    }
                    TrafficStore.append(TrafficRecord(time: startTime, host: request.host,
                                                      port: request.port, rule: decision.rule,
                                                      policy: node.name,
                                                      upload: upload, download: download,
                                                      failed: failed))
                }
                lock.lock(); relays[relayKey] = relay; lock.unlock()
                relay.start()
            } catch {
                NSLog("[SurgeClone] 代理连接失败：\(error)")
                if let ctx = recordContext {
                    TrafficStore.append(TrafficRecord(time: startTime, host: ctx.host,
                                                      port: ctx.port, rule: ctx.rule,
                                                      policy: ctx.policy,
                                                      upload: initialUpload, failed: true))
                }
                upstreamRef?.cancel()
                if !sentConnectOK {
                    try? await Upstream.send(client, Data("HTTP/1.1 502 Bad Gateway\r\n\r\n".utf8))
                }
                client.cancel()
            }
        }
    }

    /// 客户端源端口（IN-PORT/SRC-PORT 规则用）；取不到 nil。
    private static func clientSourcePort(_ client: NWConnection) -> Int? {
        if case .hostPort(_, let port) = client.currentPath?.remoteEndpoint {
            return Int(port.rawValue)
        }
        return nil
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
                            framing: HTTPBodyFraming, cap: Int) async throws -> Data {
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
                guard let size = Int(sizeText.trimmingCharacters(in: .whitespaces),
                                     radix: 16) else {
                    throw Upstream.UpstreamError.handshakeFailed("chunk 大小无效")
                }
                buffer = Data(buffer[buffer.index(lineEnd, offsetBy: 2)...])
                if size == 0 {
                    // 消费 trailers 直到空行（尽力而为，连接随后关闭）。
                    return body
                }
                guard body.count + size <= cap else {
                    throw Upstream.UpstreamError.handshakeFailed("body 超上限")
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
        headerEngine: HeaderRewriteEngine) async throws -> Int64 {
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
            let framing = try HTTPFraming.responseFraming(
                head, requestMethod: method, statusCode: status)
            let initial = reader.takeBuffered()
            var body = try await collectBody(
                initial: initial, stream: upstream, framing: framing,
                cap: BodyRewriteEngine.maxBodyBytes)
            body = bodyEngine.apply(phase: "http-response", url: url,
                                    body: body)
            head.remove("Transfer-Encoding")
            head.set("Content-Length", String(body.count))
            head.set("Connection", "close")
            let headBytes = head.serialized()
            try await client.send(headBytes)
            if !body.isEmpty { try await client.send(body) }
            return Int64(headBytes.count + body.count)
        }
    }

    /// 读到请求头结束（\r\n\r\n），返回头文本与同包多余字节。
    private func readHead(_ conn: NWConnection) async throws -> (String, Data) {
        var buf = Data()
        let sep = Data("\r\n\r\n".utf8)
        while buf.range(of: sep) == nil {
            if buf.count > 64 * 1024 { throw Upstream.UpstreamError.handshakeFailed("请求头过大") }
            let chunk: Data = try await withCheckedThrowingContinuation { cont in
                conn.receive(minimumIncompleteLength: 1, maximumLength: 16 * 1024) { data, _, _, error in
                    if let error { cont.resume(throwing: error) }
                    else if let data, !data.isEmpty { cont.resume(returning: data) }
                    else { cont.resume(throwing: Upstream.UpstreamError.handshakeFailed("客户端关闭")) }
                }
            }
            buf += chunk
        }
        let idx = buf.range(of: sep)!.upperBound
        return (String(decoding: buf[..<idx], as: UTF8.self), Data(buf[idx...]))
    }
}

// MARK: - 请求解析

struct HTTPProxyRequest {
    let method: String
    let target: String        // CONNECT 时为 host:port；普通请求为 absolute URI
    let host: String
    let port: Int
    let head: String
    var isConnect: Bool { method.uppercased() == "CONNECT" }

    /// User-Agent 头（大小写不敏感，取第一个）；无则 nil。
    /// 供 USER-AGENT 规则匹配（普通 HTTP 与带 UA 的 CONNECT 均可）。
    var userAgent: String? {
        for line in head.components(separatedBy: "\r\n").dropFirst() {
            guard let colon = line.firstIndex(of: ":") else { continue }
            let name = line[..<colon].trimmingCharacters(in: .whitespaces)
            if name.lowercased() == "user-agent" {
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
    private let lock = NSLock()
    private var upload: Int64
    private var download: Int64 = 0
    private var firstOutcomeFailed: Bool?
    private var finishedPumps = 0
    private var started = false
    /// 半关闭宽限期（秒）：一端 EOF 后等另一方向发完剩余数据的上限。
    private static let halfCloseGraceSeconds: UInt64 = 30

    init(client: any ByteStream, upstream: any ByteStream, initialUpload: Int64 = 0,
         onFinish: @escaping (Int64, Int64, Bool) -> Void) {
        self.client = client
        self.upstream = upstream
        self.upload = initialUpload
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
        do {
            while let data = try await src.receive() {
                if data.isEmpty { continue }   // 各 ByteStream 实现保证非空，此为兜底
                try await dst.send(data)
                lock.lock()
                if isUpload { upload += Int64(data.count) } else { download += Int64(data.count) }
                lock.unlock()
            }
            // 正常 EOF：半关闭对端写方向，让另一方向发完剩余数据，
            // 不立即拆连接（旧行为会截断响应尾部）。
            await dst.closeWrite()
            pumpFinished(failed: false)
        } catch {
            pumpFinished(failed: true)
        }
    }

    private func pumpFinished(failed: Bool) {
        lock.lock()
        if firstOutcomeFailed == nil { firstOutcomeFailed = failed }
        finishedPumps += 1
        let bothDone = finishedPumps == 2
        let up = upload, down = download
        let outcomeFailed = firstOutcomeFailed ?? failed
        lock.unlock()
        if bothDone {
            client.cancel()
            upstream.cancel()
            onFinish(up, down, outcomeFailed)
        } else if failed {
            // 出错：立即拆两端，另一泵随即退出。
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
