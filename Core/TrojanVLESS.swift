// 本文件位于 Core/：App 与 Tunnel 共享协议实现（经代理 HTTP 测速
// 需要在 App 进程内也能经 ss/trojan/vless 等节点建连）。
// Tunnel/ 下的同名旧文件已在 project.yml 中排除编译，待手动删除，
// 修改协议实现只改 Core/ 这一份。
import Foundation
import CryptoKit

// MARK: - Trojan / VLESS（TCP + UDP，可选 TLS / WebSocket / gRPC）
//
// Trojan：TLS 之上发送 hex(SHA224(password)) + CRLF + CMD
//         + 地址头（SOCKS 风格 ATYP）+ CRLF。CMD=0x01 CONNECT
//         之后即裸字节流；CMD=0x03 UDP ASSOCIATE 之后每数据报一帧：
//         地址头 + 长度(2 大端) + CRLF + payload，响应同格式
//         （地址为回包源）。初始请求地址填会话目标、首帧地址重复
//         一次（sing-box 等实现同形，服务端以每帧地址为准）。
//         CryptoKit 无 SHA-224，下方纯 Swift 实现（SHA-256 压缩函数
//         换初始值、输出截断 28 字节）。
// VLESS：请求头 version(0) + UUID(16) + addonLen + addon
//        + cmd(1=TCP / 2=UDP) + 端口(大端) + 地址头
//        （VLESS 风格 ATYP：域名=0x02、IPv6=0x03）；
//        响应头 version + addonLen + addon 需在接收流中先剥离。
//        TCP 之后裸字节流；UDP（cmd=2，Xray 格式）每数据报
//        2 字节大端长度前缀 + payload，目标固定为请求头地址
//        （非 XUDP/mux，无每包地址）。
//        传输层支持裸 TCP、可选 TLS、WebSocket、gRPC（gun）。
//        flow=xtls-rprx-vision：TCP 的 addon protobuf 带 flow、
//        payload 经 Rust Vision padding 编解码
//        （Core/RustQUICBridge.swift）；UDP 不走 Vision padding
//        （Vision 仅 TCP），addon 仍带 flow 供服务端校验用户，
//        数据报为普通长度前缀格式。plain vision 按 Xray 语义
//        拦截 UDP/443（迫使 QUIC 回退 TCP），
//        flow=xtls-rprx-vision-udp443 为客户端本地放行变体，
//        线格式 addon 仍为 xtls-rprx-vision。
//        REALITY（TCP 与 UDP）在 Rust 协议库完整握手
//        （rust/protocol/src/reality_tls.rs），本文件只处理
//        非 REALITY；误入 REALITY 节点明确报错，不降级普通 TLS。

enum TrojanVLESS {

    // MARK: 请求头构造（纯函数，单元测试覆盖）

    /// Trojan 请求头：hex(SHA224(password)) + CRLF + CMD
    /// + 地址头（SOCKS 风格）+ CRLF。CMD 0x01=CONNECT / 0x03=UDP。
    static func trojanRequestHeader(password: String, command: UInt8,
                                    targetHost: String,
                                    targetPort: Int) throws -> Data {
        var header = Data()
        header += Data(hexString(SHA224.hash(Data(password.utf8))).utf8)
        header += Data("\r\n".utf8)
        header.append(command)
        header += try ProxyAddress.encode(host: targetHost,
                                          port: targetPort, style: .socks)
        header += Data("\r\n".utf8)
        return header
    }

    /// VLESS 请求头：version + UUID + addonLen + addon + cmd
    /// + 端口（大端，在地址前）+ ATYP+地址。cmd 1=TCP / 2=UDP；
    /// flow 为线格式 flow（空或 xtls-rprx-vision）。
    static func vlessRequestHeader(uuid: Data, flow: String,
                                   command: UInt8, targetHost: String,
                                   targetPort: Int) throws -> Data {
        guard (0...65535).contains(targetPort) else {
            throw Upstream.UpstreamError.badNode("目标端口无效：\(targetPort)")
        }
        var header = Data([0x00])
        header += uuid
        let addon = RustProtocols.vlessAddon(flow: flow)
        guard addon.count <= 255 else {
            throw Upstream.UpstreamError.badNode(
                "VLESS flow 过长：\(flow.prefix(64))")
        }
        header.append(UInt8(addon.count))
        header += addon
        header.append(command)
        header.append(UInt8(targetPort >> 8))
        header.append(UInt8(targetPort & 0xFF))
        // ProxyAddress.encode 自带端口，VLESS 头里端口在地址之前，
        // 故这里只取其 ATYP+地址部分（去掉末尾 2 字节端口）。
        let addrWithPort = try ProxyAddress.encode(
            host: targetHost, port: targetPort, style: .vless)
        header += Data(addrWithPort.dropLast(2))
        return header
    }

    // MARK: VLESS flow 解析

    /// flow 配置的解析结果。wireFlow 是 addon 里实际发送的 flow；
    /// xtls-rprx-vision-udp443 是 Xray 客户端本地策略（放行
    /// UDP/443），线格式仍为 xtls-rprx-vision。
    struct VLESSFlowInfo {
        let wireFlow: String
        let isVision: Bool
        let allowUDP443: Bool
    }

    static func parseVLESSFlow(node: ProxyNode) throws -> VLESSFlowInfo {
        let flow = (node.option("flow") ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        switch flow {
        case "":
            return VLESSFlowInfo(wireFlow: "", isVision: false,
                                 allowUDP443: true)
        case "xtls-rprx-vision":
            return VLESSFlowInfo(wireFlow: flow, isVision: true,
                                 allowUDP443: false)
        case "xtls-rprx-vision-udp443":
            return VLESSFlowInfo(wireFlow: "xtls-rprx-vision",
                                 isVision: true, allowUDP443: true)
        default:
            throw Upstream.UpstreamError.badNode(
                "VLESS flow=\(flow) 未实现（节点 \(node.name)，"
                + "仅支持 xtls-rprx-vision / xtls-rprx-vision-udp443）")
        }
    }

    /// TCP 路径的节点规范化：-udp443 变体改写为线格式 flow，
    /// 使既有 validateVLESS / Rust configJSON 校验通过。
    /// 未知 flow 原样保留，由校验明确报错。
    static func normalizedNodeForTCP(_ node: ProxyNode) -> ProxyNode {
        let flow = (node.option("flow") ?? "")
            .trimmingCharacters(in: .whitespaces).lowercased()
        guard flow == "xtls-rprx-vision-udp443" else { return node }
        return Upstream.node(node,
                             replacingOptions: ["flow": "xtls-rprx-vision"])
    }

    /// VLESS UDP 的 flow/传输组合校验，返回 flow 解析结果。
    /// 与 TCP 的 validateVLESS 区别：UDP 不走 Vision padding，
    /// plain TLS + Vision 的 UDP 不依赖 Rust 库；plain vision
    /// 拦截 UDP/443（Xray 语义），-udp443 变体放行。
    static func validateVLESSUDP(node: ProxyNode,
                                 targetPort: Int) throws -> VLESSFlowInfo {
        let info = try parseVLESSFlow(node: node)
        let transport = try ProxyTransport.kind(node: node)
        if RustProtocols.isReality(node: node) {
            try RustProtocols.validateRealityParams(node: node)
            guard transport == .tcp else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS REALITY 仅支持 TCP 传输（节点 \(node.name)）")
            }
        } else if info.isVision {
            guard transport == .tcp else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS flow=xtls-rprx-vision 仅支持 TCP 传输"
                    + "（节点 \(node.name)）")
            }
            guard ProxyTransport.useTLS(node: node, defaultTLS: false)
            else {
                throw Upstream.UpstreamError.badNode(
                    "VLESS flow=xtls-rprx-vision 必须配合 TLS"
                    + "（节点 \(node.name)，请设置 security=tls）")
            }
        }
        if info.isVision, !info.allowUDP443, targetPort == 443 {
            throw Upstream.UpstreamError.badNode(
                "flow=xtls-rprx-vision 按 Xray 语义拦截 UDP/443"
                + "（节点 \(node.name)，QUIC 回退 TCP）；"
                + "需放行请用 flow=xtls-rprx-vision-udp443")
        }
        return info
    }

    /// REALITY UDP 交 Rust 前的校验 + 节点规范化（flow 改写为
    /// 线格式，使 RustProtocols.configJSON 的 flow 白名单通过；
    /// UDP/443 策略已在此按原始 flow 判定）。
    static func validatedRealityUDPNode(node: ProxyNode,
                                        targetPort: Int) throws -> ProxyNode {
        let info = try validateVLESSUDP(node: node,
                                        targetPort: targetPort)
        return Upstream.node(node,
                             replacingOptions: ["flow": info.wireFlow])
    }

    // MARK: Trojan

    static func connectTrojan(node: ProxyNode, targetHost: String, targetPort: Int,
                              timeout: TimeInterval = Upstream.connectTimeout) async throws -> any ByteStream {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        guard let password = node.password ?? node.option("password"), !password.isEmpty else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 password")
        }
        let header = try trojanRequestHeader(
            password: password, command: 0x01,
            targetHost: targetHost, targetPort: targetPort)

        // Trojan 默认 TLS（协议本身要求）；security=none 或 tls=false
        // 时才明文（WS/gRPC 明文部署场景）。
        let base = try await ProxyTransport.connectBase(
            node: node, host: host, port: port, defaultTLS: true,
            timeout: timeout)
        do {
            let transport = try ProxyTransport.kind(node: node)
            if transport == .tcp {
                // 裸 TCP/TLS：立即发出请求头。
                let stream = PrefixStream(base: base, prefix: header)
                try await stream.flushPrefix()
                return stream
            }
            // WS/gRPC：请求头拼到首个发送前面（首帧/首消息前缀，
            // 部分服务端按首帧解析请求头）。
            return PrefixStream(base: base, prefix: header)
        } catch {
            base.cancel()
            throw error
        }
    }

    /// Trojan UDP ASSOCIATE 会话（cmd=0x03）。请求头随首个
    /// 数据报帧一同发出（WS/gRPC 即首帧前缀，与 TCP 同策略）。
    static func connectTrojanUDP(node: ProxyNode, targetHost: String,
                                 targetPort: Int,
                                 timeout: TimeInterval = Upstream.connectTimeout)
        async throws -> any ProxyUDPSession {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        guard let password = node.password ?? node.option("password"),
              !password.isEmpty else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 password")
        }
        let header = try trojanRequestHeader(
            password: password, command: 0x03,
            targetHost: targetHost, targetPort: targetPort)
        let addressHeader = try ProxyAddress.encode(
            host: targetHost, port: targetPort, style: .socks)
        let base = try await ProxyTransport.connectBase(
            node: node, host: host, port: port, defaultTLS: true,
            timeout: timeout)
        return TrojanUDPSession(base: base, requestHeader: header,
                                addressHeader: addressHeader)
    }

    // MARK: VLESS

    static func connectVLESS(node: ProxyNode, targetHost: String, targetPort: Int,
                             timeout: TimeInterval = Upstream.connectTimeout) async throws -> any ByteStream {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        guard let uuidRaw = node.option("uuid") ?? node.username,
              let uuid = parseUUID(uuidRaw) else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少有效 uuid")
        }
        // REALITY 完整握手在 Rust；误入此处明确报错，不降级普通 TLS。
        guard !RustProtocols.isReality(node: node) else {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY 节点 \(node.name) 应走 Rust 协议库，"
                + "不以普通 TLS 连接")
        }
        // -udp443 变体规范化后走既有 flow 校验。
        let effectiveNode = normalizedNodeForTCP(node)
        let flow = try RustProtocols.validateVLESS(node: effectiveNode)
        let header = try vlessRequestHeader(
            uuid: uuid, flow: flow, command: 0x01,
            targetHost: targetHost, targetPort: targetPort)

        let base = try await ProxyTransport.connectBase(
            node: effectiveNode, host: host, port: port, defaultTLS: false,
            timeout: timeout)
        do {
            let transport = try ProxyTransport.kind(node: effectiveNode)
            let stream = VLESSStream(base: base, requestHeader: header)
            if transport == .tcp {
                // 裸 TCP/TLS：立即发出请求头，服务端先说话（banner 类协议）也能通。
                try await stream.flushRequestHeader()
            }
            // WS/gRPC：请求头作为首帧/首消息前缀随首包发出。
            if flow == "xtls-rprx-vision" {
                #if RUST_PROTOCOLS_ENABLED
                // Vision padding 只作用于 payload：VLESS 头/响应头
                // 明文由内层 VLESSStream 处理，padding 帧在外层。
                return try VisionStream(base: stream, uuid: uuid)
                #else
                throw RustProtocols.notCompiledError
                #endif
            }
            return stream
        } catch {
            base.cancel()
            throw error
        }
    }

    /// VLESS UDP 会话（cmd=2，非 REALITY）。Vision flow 下
    /// addon 带 flow 但数据报不走 padding（见文件头）；请求头
    /// 随首个数据报一同发出。REALITY UDP 走 Rust run_udp。
    static func connectVLESSUDP(node: ProxyNode, targetHost: String,
                                targetPort: Int,
                                timeout: TimeInterval = Upstream.connectTimeout)
        async throws -> any ProxyUDPSession {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        guard let uuidRaw = node.option("uuid") ?? node.username,
              let uuid = parseUUID(uuidRaw) else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少有效 uuid")
        }
        guard !RustProtocols.isReality(node: node) else {
            throw Upstream.UpstreamError.badNode(
                "VLESS REALITY UDP 节点 \(node.name) 应走 Rust 协议库"
                + "（UDPRelay 分派 openUDP）")
        }
        let info = try validateVLESSUDP(node: node,
                                        targetPort: targetPort)
        let header = try vlessRequestHeader(
            uuid: uuid, flow: info.wireFlow, command: 0x02,
            targetHost: targetHost, targetPort: targetPort)
        let base = try await ProxyTransport.connectBase(
            node: node, host: host, port: port, defaultTLS: false,
            timeout: timeout)
        return VLESSUDPSession(base: base, requestHeader: header)
    }

    /// options alpn：逗号分隔，如 "h2,http/1.1"。
    static func alpnList(_ node: ProxyNode) -> [String] {
        (node.option("alpn") ?? "")
            .split(separator: ",")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    /// 解析 UUID 字符串为 16 字节（容忍无连字符形式）。
    static func parseUUID(_ raw: String) -> Data? {
        let hex = raw.replacingOccurrences(of: "-", with: "")
            .trimmingCharacters(in: .whitespaces)
        guard hex.count == 32 else { return nil }
        var out = Data()
        out.reserveCapacity(16)
        var idx = hex.startIndex
        while idx < hex.endIndex {
            let next = hex.index(idx, offsetBy: 2)
            guard let byte = UInt8(hex[idx..<next], radix: 16) else { return nil }
            out.append(byte)
            idx = next
        }
        return out
    }

    static func hexString(_ data: Data) -> String {
        data.map { String(format: "%02x", $0) }.joined()
    }

    /// 解析 ws-headers：Surge 格式 "Host:example.com|User-Agent:xxx"
    /// 或 JSON 对象 {"Host":"example.com"} 两种。
    static func parseWSHeaders(_ raw: String?) -> [(String, String)] {
        guard let raw, !raw.trimmingCharacters(in: .whitespaces).isEmpty else { return [] }
        let trimmed = raw.trimmingCharacters(in: .whitespaces)
        if trimmed.hasPrefix("{"),
           let obj = try? JSONSerialization.jsonObject(with: Data(trimmed.utf8)) as? [String: Any] {
            return obj.map { ($0.key, "\($0.value)") }
        }
        return trimmed.split(separator: "|").compactMap { part in
            guard let colon = part.firstIndex(of: ":") else { return nil }
            let key = part[..<colon].trimmingCharacters(in: .whitespaces)
            let value = part[part.index(after: colon)...].trimmingCharacters(in: .whitespaces)
            return key.isEmpty ? nil : (key, value)
        }
    }
}

// MARK: - VLESS 流（请求头前缀 + 响应头剥离）

/// 包装传输层 ByteStream：
/// - 发送：请求头未发时拼到首个 send 的前面（WS 场景即首帧前缀）。
/// - 接收：先剥离响应头 version(1) + addonLen(1) + addon，容忍任意分片；
///   剥离在首次 receive 时惰性完成，避免 connect 阶段等响应头造成死锁
///   （服务端通常要等客户端先发数据才回响应头）。
final class VLESSStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let sendMutex = AsyncMutex()   // 保证请求头不被并发首包越过
    private let lock = NSLock()
    private var pendingHeader: Data?
    private var responseBuffer: [UInt8] = []
    private var responseHeaderStripped = false
    private var plainBuffer = Data()

    init(base: any ByteStream, requestHeader: Data) {
        self.base = base
        self.pendingHeader = requestHeader
    }

    /// 立即单独发出请求头（裸 TCP/TLS 用）。
    func flushRequestHeader() async throws {
        try await sendMutex.withLock { [self] in
            lock.lock()
            let header = pendingHeader
            pendingHeader = nil
            lock.unlock()
            if let header { try await base.send(header) }
        }
    }

    func send(_ data: Data) async throws {
        try await sendMutex.withLock { [self] in
            lock.lock()
            let header = pendingHeader
            pendingHeader = nil
            lock.unlock()
            if let header {
                try await base.send(header + data)
            } else if !data.isEmpty {
                try await base.send(data)
            }
        }
    }

    func receive() async throws -> Data? {
        while true {
            lock.lock()
            if !plainBuffer.isEmpty {
                let out = plainBuffer
                plainBuffer = Data()
                lock.unlock()
                return out
            }
            let stripped = responseHeaderStripped
            lock.unlock()
            if stripped {
                // 响应头已剥离，之后直通（base 保证非空或 nil）。
                return try await base.receive()
            }

            guard let chunk = try await base.receive() else {
                // 响应头未读完对端就关闭：无任何数据时按正常关闭，
                // 已有半截响应头则视为截断。
                lock.lock()
                let partial = !responseBuffer.isEmpty
                lock.unlock()
                if partial {
                    throw Upstream.UpstreamError.handshakeFailed("VLESS 响应头被截断")
                }
                return nil
            }

            lock.lock()
            responseBuffer += [UInt8](chunk)
            if responseBuffer.count >= 2 {
                let version = responseBuffer[0]
                let addonLength = Int(responseBuffer[1])
                if responseBuffer.count >= 2 + addonLength {
                    guard version == 0x00 else {
                        lock.unlock()
                        throw Upstream.UpstreamError.handshakeFailed(
                            "VLESS 响应 version 不符：\(version)")
                    }
                    let rest = Array(responseBuffer.dropFirst(2 + addonLength))
                    responseBuffer = []
                    responseHeaderStripped = true
                    if !rest.isEmpty { plainBuffer = Data(rest) }
                }
            }
            lock.unlock()
            // 明文为空（响应头刚好占满本块）则继续读下一块。
        }
    }

    func cancel() { base.cancel() }

    /// 半关闭：先把未发的请求头补发，再半关闭传输层写方向。
    func closeWrite() async {
        try? await flushRequestHeader()
        await base.closeWrite()
    }
}

// MARK: - WebSocket 客户端流（RFC 6455）

/// 在 TCP/TLS ByteStream 之上做 WS 客户端：
/// - 握手：GET + Upgrade，校验 101 与 Sec-WebSocket-Accept。
/// - 发送：binary frame，客户端必须 mask，长度编码含 126/127 扩展。
/// - 接收：解析 frame，容忍任意分片；ping 自动回 pong，close 结束，
///   continuation 分片拼接；服务端 frame 若带 mask 也能解。
final class WebSocketStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let sendMutex = AsyncMutex()
    private let lock = NSLock()
    private var wireBuffer: [UInt8]
    private var fragmentBuffer: [UInt8] = []
    private var fragmenting = false
    private var closed = false

    private init(base: any ByteStream, leftover: Data) {
        self.base = base
        self.wireBuffer = [UInt8](leftover)
    }

    /// 完成 WS 握手，返回可用的 WS 流（握手同包多余字节已保留）。
    static func handshake(over base: any ByteStream, path: String,
                          headers: [(String, String)],
                          defaultHost: String) async throws -> WebSocketStream {
        var requestPath = path.isEmpty ? "/" : path
        if !requestPath.hasPrefix("/") { requestPath = "/" + requestPath }
        let hostHeader = headers.first { $0.0.lowercased() == "host" }?.1 ?? defaultHost
        let key = ProxyRandom.bytes(16).base64EncodedString()

        var req = "GET \(requestPath) HTTP/1.1\r\n"
        req += "Host: \(hostHeader)\r\n"
        req += "Upgrade: websocket\r\n"
        req += "Connection: Upgrade\r\n"
        req += "Sec-WebSocket-Key: \(key)\r\n"
        req += "Sec-WebSocket-Version: 13\r\n"
        // 用户自定义头（Host 已处理；握手保留头不允许覆盖）。
        let reserved: Set<String> = ["host", "upgrade", "connection",
                                     "sec-websocket-key", "sec-websocket-version"]
        for (k, v) in headers where !reserved.contains(k.lowercased()) {
            req += "\(k): \(v)\r\n"
        }
        req += "\r\n"
        try await base.send(Data(req.utf8))

        let reader = StreamReader(base)
        let headData = try await reader.readUntil(Data("\r\n\r\n".utf8), limit: 64 * 1024)
        let head = String(decoding: headData, as: UTF8.self)
        let lines = head.components(separatedBy: "\r\n")
        guard let statusLine = lines.first, statusLine.contains(" 101") else {
            throw Upstream.UpstreamError.handshakeFailed(
                "WebSocket 握手失败：\(lines.first ?? "无响应")")
        }
        // 校验 Sec-WebSocket-Accept = base64(SHA1(key + GUID))。
        let expected = Insecure.SHA1.hash(
            data: Data((key + "258EAFA5-E914-47DA-95CA-C5AB0DC85B11").utf8))
            .withUnsafeBytes { Data($0) }
            .base64EncodedString()
        let accept = lines.dropFirst().first {
            $0.lowercased().hasPrefix("sec-websocket-accept:")
        }?.split(separator: ":", maxSplits: 1).last?
            .trimmingCharacters(in: .whitespaces)
        guard accept == expected else {
            throw Upstream.UpstreamError.handshakeFailed(
                "WebSocket Sec-WebSocket-Accept 校验失败")
        }
        return WebSocketStream(base: base, leftover: reader.takeBuffered())
    }

    // MARK: 发送

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        try await sendFrame(opcode: 0x2, payload: [UInt8](data))
    }

    /// 发送一帧（FIN=1、必 mask）。sendMutex 串行化，ping 的 pong 也走这里。
    private func sendFrame(opcode: UInt8, payload: [UInt8]) async throws {
        try await sendMutex.withLock { [self] in
            var frame: [UInt8] = [0x80 | opcode]
            switch payload.count {
            case ..<126:
                frame.append(0x80 | UInt8(payload.count))
            case ..<65536:
                frame.append(0x80 | 126)
                frame.append(UInt8(payload.count >> 8))
                frame.append(UInt8(payload.count & 0xFF))
            default:
                frame.append(0x80 | 127)
                var n = UInt64(payload.count)
                var lenBytes: [UInt8] = []
                for _ in 0..<8 {
                    lenBytes.insert(UInt8(n & 0xFF), at: 0)
                    n >>= 8
                }
                frame += lenBytes
            }
            let mask = [UInt8](ProxyRandom.bytes(4))
            frame += mask
            frame += payload.enumerated().map { $0.element ^ mask[$0.offset % 4] }
            try await base.send(Data(frame))
        }
    }

    // MARK: 接收

    func receive() async throws -> Data? {
        while true {
            lock.lock()
            let isClosed = closed
            lock.unlock()
            if isClosed { return nil }

            guard let frame = try await nextFrame() else {
                // 底层 EOF：若正拼分片消息则属截断，否则正常关闭。
                lock.lock()
                let wasFragmenting = fragmenting
                closed = true
                lock.unlock()
                if wasFragmenting {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "WebSocket 分片消息被截断")
                }
                return nil
            }

            switch frame.opcode {
            case 0x1, 0x2:   // text / binary（VLESS 数据应为 binary，text 也照单全收）
                lock.lock()
                if fragmenting {
                    lock.unlock()
                    throw Upstream.UpstreamError.handshakeFailed(
                        "WebSocket 分片未结束又收到新消息")
                }
                if frame.fin {
                    lock.unlock()
                    if !frame.payload.isEmpty { return Data(frame.payload) }
                    // 空消息不交付（ByteStream 约定非空），继续读下一帧。
                } else {
                    fragmenting = true
                    fragmentBuffer = frame.payload
                    lock.unlock()
                }
            case 0x0:        // continuation
                lock.lock()
                guard fragmenting else {
                    lock.unlock()
                    throw Upstream.UpstreamError.handshakeFailed(
                        "WebSocket 收到无起始帧的 continuation")
                }
                fragmentBuffer += frame.payload
                if frame.fin {
                    let whole = fragmentBuffer
                    fragmentBuffer = []
                    fragmenting = false
                    lock.unlock()
                    if !whole.isEmpty { return Data(whole) }
                } else {
                    lock.unlock()
                }
            case 0x9:        // ping → pong（payload 原样回）
                try await sendFrame(opcode: 0xA, payload: frame.payload)
            case 0xA:        // pong，忽略
                continue
            case 0x8:        // close：回 close 帧后结束
                lock.lock(); closed = true; lock.unlock()
                try? await sendFrame(opcode: 0x8, payload: frame.payload)
                return nil
            default:
                throw Upstream.UpstreamError.handshakeFailed(
                    "WebSocket 未知 opcode：\(frame.opcode)")
            }
        }
    }

    private struct Frame {
        let fin: Bool
        let opcode: UInt8
        let payload: [UInt8]
    }

    /// 从 wireBuffer 解析一帧，不足则向底层补读；底层 EOF 返回 nil。
    private func nextFrame() async throws -> Frame? {
        while true {
            lock.lock()
            let frame: Frame?
            do {
                frame = try parseFrameLocked()
            } catch {
                lock.unlock()
                throw error
            }
            lock.unlock()
            if let frame { return frame }

            guard let chunk = try await base.receive() else {
                lock.lock()
                let leftover = wireBuffer.count
                lock.unlock()
                if leftover > 0 {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "WebSocket 帧被截断（残留 \(leftover) 字节）")
                }
                return nil
            }
            lock.lock()
            wireBuffer += [UInt8](chunk)
            lock.unlock()
        }
    }

    /// 尝试解析一帧；数据不足返回 nil（不消费），协议错误抛错。
    /// 调用方须持有 lock。
    private func parseFrameLocked() throws -> Frame? {
        guard wireBuffer.count >= 2 else { return nil }
        let b0 = wireBuffer[0], b1 = wireBuffer[1]
        let fin = b0 & 0x80 != 0
        guard b0 & 0x70 == 0 else {
            throw Upstream.UpstreamError.handshakeFailed("WebSocket RSV 位非零（不支持的扩展）")
        }
        let opcode = b0 & 0x0F
        let masked = b1 & 0x80 != 0
        var length = UInt64(b1 & 0x7F)
        var offset = 2
        if length == 126 {
            guard wireBuffer.count >= offset + 2 else { return nil }
            length = (UInt64(wireBuffer[offset]) << 8) | UInt64(wireBuffer[offset + 1])
            offset += 2
        } else if length == 127 {
            guard wireBuffer.count >= offset + 8 else { return nil }
            length = 0
            for i in 0..<8 { length = (length << 8) | UInt64(wireBuffer[offset + i]) }
            offset += 8
        }
        guard length <= 64 * 1024 * 1024 else {
            throw Upstream.UpstreamError.handshakeFailed("WebSocket 帧过大：\(length)")
        }
        var mask: [UInt8] = []
        if masked {
            guard wireBuffer.count >= offset + 4 else { return nil }
            mask = Array(wireBuffer[offset..<(offset + 4)])
            offset += 4
        }
        let total = offset + Int(length)
        guard wireBuffer.count >= total else { return nil }
        var payload = Array(wireBuffer[offset..<total])
        wireBuffer.removeFirst(total)
        if masked {
            for i in payload.indices { payload[i] ^= mask[i % 4] }
        }
        return Frame(fin: fin, opcode: opcode, payload: payload)
    }

    func cancel() {
        lock.lock(); closed = true; lock.unlock()
        base.cancel()
    }

    /// 半关闭：WS 无半关闭语义，发 close 帧告知对端发送结束，
    /// 再半关闭底层写方向；接收侧等对端 close/EOF 自然结束。
    func closeWrite() async {
        lock.lock()
        let alreadyClosed = closed
        lock.unlock()
        if !alreadyClosed {
            try? await sendFrame(opcode: 0x8, payload: [])
        }
        await base.closeWrite()
    }
}

// MARK: - SHA-224（纯 Swift，Trojan 密码哈希用）
//
// SHA-224 与 SHA-256 共用压缩函数与轮常量，仅初始值不同、输出截断为
// 前 7 个状态字（28 字节）。常量按 FIPS 180-4。

enum SHA224 {
    private static let initialState: [UInt32] = [
        0xc1059ed8, 0x367cd507, 0x3070dd17, 0xf70e5939,
        0xffc00b31, 0x68581511, 0x64f98fa7, 0xbefa4fa4,
    ]

    private static let roundConstants: [UInt32] = [
        0x428a2f98, 0x71374491, 0xb5c0fbcf, 0xe9b5dba5,
        0x3956c25b, 0x59f111f1, 0x923f82a4, 0xab1c5ed5,
        0xd807aa98, 0x12835b01, 0x243185be, 0x550c7dc3,
        0x72be5d74, 0x80deb1fe, 0x9bdc06a7, 0xc19bf174,
        0xe49b69c1, 0xefbe4786, 0x0fc19dc6, 0x240ca1cc,
        0x2de92c6f, 0x4a7484aa, 0x5cb0a9dc, 0x76f988da,
        0x983e5152, 0xa831c66d, 0xb00327c8, 0xbf597fc7,
        0xc6e00bf3, 0xd5a79147, 0x06ca6351, 0x14292967,
        0x27b70a85, 0x2e1b2138, 0x4d2c6dfc, 0x53380d13,
        0x650a7354, 0x766a0abb, 0x81c2c92e, 0x92722c85,
        0xa2bfe8a1, 0xa81a664b, 0xc24b8b70, 0xc76c51a3,
        0xd192e819, 0xd6990624, 0xf40e3585, 0x106aa070,
        0x19a4c116, 0x1e376c08, 0x2748774c, 0x34b0bcb5,
        0x391c0cb3, 0x4ed8aa4a, 0x5b9cca4f, 0x682e6ff3,
        0x748f82ee, 0x78a5636f, 0x84c87814, 0x8cc70208,
        0x90befffa, 0xa4506ceb, 0xbef9a3f7, 0xc67178f2,
    ]

    static func hash(_ input: Data) -> Data {
        // 填充：0x80 + 0x00... + 64 位大端比特长度，总长为 64 的倍数。
        var message = [UInt8](input)
        let bitLength = UInt64(message.count) &* 8
        message.append(0x80)
        while message.count % 64 != 56 { message.append(0) }
        for i in (0..<8).reversed() {
            message.append(UInt8((bitLength >> (8 * i)) & 0xFF))
        }

        var state = initialState
        var w = [UInt32](repeating: 0, count: 64)

        for blockStart in stride(from: 0, to: message.count, by: 64) {
            for i in 0..<16 {
                let j = blockStart + i * 4
                w[i] = (UInt32(message[j]) << 24) | (UInt32(message[j + 1]) << 16)
                    | (UInt32(message[j + 2]) << 8) | UInt32(message[j + 3])
            }
            for i in 16..<64 {
                let s0 = rotr(w[i - 15], 7) ^ rotr(w[i - 15], 18) ^ (w[i - 15] >> 3)
                let s1 = rotr(w[i - 2], 17) ^ rotr(w[i - 2], 19) ^ (w[i - 2] >> 10)
                w[i] = w[i - 16] &+ s0 &+ w[i - 7] &+ s1
            }

            var (a, b, c, d, e, f, g, h) =
                (state[0], state[1], state[2], state[3],
                 state[4], state[5], state[6], state[7])
            for i in 0..<64 {
                let s1 = rotr(e, 6) ^ rotr(e, 11) ^ rotr(e, 25)
                let ch = (e & f) ^ (~e & g)
                let temp1 = h &+ s1 &+ ch &+ roundConstants[i] &+ w[i]
                let s0 = rotr(a, 2) ^ rotr(a, 13) ^ rotr(a, 22)
                let maj = (a & b) ^ (a & c) ^ (b & c)
                let temp2 = s0 &+ maj
                h = g; g = f; f = e
                e = d &+ temp1
                d = c; c = b; b = a
                a = temp1 &+ temp2
            }
            state[0] = state[0] &+ a
            state[1] = state[1] &+ b
            state[2] = state[2] &+ c
            state[3] = state[3] &+ d
            state[4] = state[4] &+ e
            state[5] = state[5] &+ f
            state[6] = state[6] &+ g
            state[7] = state[7] &+ h
        }

        // 输出前 7 个状态字（大端），共 28 字节。
        var out = Data()
        for word in state.prefix(7) {
            out.append(UInt8(word >> 24))
            out.append(UInt8((word >> 16) & 0xFF))
            out.append(UInt8((word >> 8) & 0xFF))
            out.append(UInt8(word & 0xFF))
        }
        return out
    }

    private static func rotr(_ x: UInt32, _ n: UInt32) -> UInt32 {
        (x >> n) | (x << (32 - n))
    }
}

// MARK: - 公共传输层（Trojan / VLESS / VMess 共用）

/// 传输类型：tcp（裸 TCP，可选 TLS）/ ws（WebSocket，可选 TLS）/
/// grpc（HTTP/2 gun，可选 TLS）。未知传输（h2/http/quic/kcp/
/// splithttp/xhttp 等）明确报错，不静默降级。
enum ProxyTransport {
    case tcp, ws, grpc

    static func kind(node: ProxyNode) throws -> ProxyTransport {
        let raw = (node.option("transport") ?? node.option("type") ?? "")
            .lowercased().trimmingCharacters(in: .whitespaces)
        switch raw {
        case "", "tcp":
            if node.boolOption("ws") { return .ws }
            if node.boolOption("grpc") { return .grpc }
            return .tcp
        case "ws", "websocket":
            return .ws
        case "grpc", "gun":
            return .grpc
        default:
            throw Upstream.UpstreamError.badNode(
                "传输 type=\(raw) 未实现（节点 \(node.name)，支持 tcp/ws/grpc）")
        }
    }

    /// 是否启用 TLS：security=tls 强制开、security=none 强制关；
    /// 其次 tls 选项显式值；再次 sni 非空视为开（VLESS/VMess 习惯）；
    /// 最后用 defaultTLS（Trojan 为 true，其余 false）。
    static func useTLS(node: ProxyNode, defaultTLS: Bool) -> Bool {
        switch node.option("security")?.lowercased() {
        case "tls", "reality":
            return true
        case "none":
            return false
        default:
            break
        }
        if let tls = node.option("tls")?.lowercased(), !tls.isEmpty {
            return ["true", "1", "yes"].contains(tls)
        }
        if let sni = node.option("sni"), !sni.isEmpty {
            return true
        }
        return defaultTLS
    }

    /// 建立传输层字节流（TCP 连接 + 可选 TLS + 可选 WS/gRPC 握手）。
    static func connectBase(node: ProxyNode, host: String, port: Int,
                            defaultTLS: Bool,
                            timeout: TimeInterval) async throws -> any ByteStream {
        let transport = try kind(node: node)
        let tls = useTLS(node: node, defaultTLS: defaultTLS)
        // ALPN：显式优先；gRPC 必需 h2；WS 缺省
        // http/1.1；TCP 缺省 h2,http/1.1（指纹 none
        // 时不发，Swift 路径仅 Apple/none 组合检查在
        // dial 内把关）。
        let alpn = tls ? try TLSFingerprint.tcpALPN(
            node: node,
            required: transport == .grpc ? "h2" : nil,
            http1Only: transport == .ws) : []
        let base = try await Upstream.dial(
            node: node, host: host, port: port, useTLS: tls,
            tlsServerName: tls ? node.option("sni") : nil,
            skipCertVerify: node.boolOption("skip-cert-verify"),
            tlsALPN: alpn,
            timeout: timeout)
        do {
            switch transport {
            case .tcp:
                return base
            case .ws:
                return try await Upstream.withHandshakeDeadline(
                    timeout, onTimeout: { base.cancel() }) {
                    try await WebSocketStream.handshake(
                        over: base,
                        path: node.option("ws-path") ?? node.option("path") ?? "/",
                        headers: TrojanVLESS.parseWSHeaders(
                            node.option("ws-headers")),
                        defaultHost: TLSFingerprint.hostHeaderName(node: node))
                }
            case .grpc:
                let grpcConfig = try GRPCConfig.parse(node: node)
                // :authority 取 host 头选项或自定义 SNI
                // （sni=off 时用服务器地址），缺省 host:port。
                let authority = node.option("host")
                    ?? (TLSFingerprint.sniIsOff(node: node)
                        ? nil
                        : node.option("sni"))
                    ?? (port == (tls ? 443 : 80) ? host : "\(host):\(port)")
                return try await Upstream.withHandshakeDeadline(
                    timeout, onTimeout: { base.cancel() }) {
                    try await GRPCStream.connect(
                        base: base, authority: authority,
                        config: grpcConfig, useTLS: tls)
                }
            }
        } catch {
            base.cancel()
            throw error
        }
    }
}

// MARK: - 前缀流（Trojan 请求头）

/// 发送时把 prefix 拼到首个 send 前面（WS/gRPC 首帧语义），
/// 或 flushPrefix 立即单独发出（裸 TCP/TLS）。接收直通。
final class PrefixStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let sendMutex = AsyncMutex()
    private let lock = NSLock()
    private var pendingPrefix: Data?

    init(base: any ByteStream, prefix: Data) {
        self.base = base
        self.pendingPrefix = prefix
    }

    func flushPrefix() async throws {
        try await sendMutex.withLock { [self] in
            lock.lock()
            let prefix = pendingPrefix
            pendingPrefix = nil
            lock.unlock()
            if let prefix { try await base.send(prefix) }
        }
    }

    func send(_ data: Data) async throws {
        try await sendMutex.withLock { [self] in
            lock.lock()
            let prefix = pendingPrefix
            pendingPrefix = nil
            lock.unlock()
            if let prefix {
                try await base.send(prefix + data)
            } else if !data.isEmpty {
                try await base.send(data)
            }
        }
    }

    func receive() async throws -> Data? {
        try await base.receive()
    }

    func cancel() { base.cancel() }

    func closeWrite() async {
        try? await flushPrefix()
        await base.closeWrite()
    }
}

// MARK: - Trojan UDP 帧编解码

/// Trojan UDP ASSOCIATE 数据报帧：地址头（SOCKS 风格 ATYP+地址
/// +端口）+ 长度(2 大端) + CRLF + payload。增量解码，容忍任意
/// 分片/粘包；ATYP 未知、域名长度 0、CRLF 不符明确抛错。
struct TrojanUDPFrameDecoder {
    private var buffer: [UInt8] = []

    static func encode(addressHeader: Data, payload: Data) throws -> Data {
        guard payload.count <= 65535 else {
            throw Upstream.UpstreamError.badNode(
                "Trojan UDP 数据报过长：\(payload.count) 字节（上限 65535）")
        }
        var out = addressHeader
        out.append(UInt8(payload.count >> 8))
        out.append(UInt8(payload.count & 0xFF))
        out += Data("\r\n".utf8)
        out += payload
        return out
    }

    mutating func feed(_ data: Data) throws
        -> [(address: SocksAddress, payload: Data)] {
        buffer += [UInt8](data)
        var frames: [(address: SocksAddress, payload: Data)] = []
        while true {
            guard let atyp = buffer.first else { break }
            let headerLength: Int
            switch atyp {
            case 0x01:
                headerLength = 1 + 4 + 2
            case 0x04:
                headerLength = 1 + 16 + 2
            case 0x03:
                guard buffer.count >= 2 else { return frames }
                let domainLength = Int(buffer[1])
                guard domainLength > 0 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "Trojan UDP 帧域名长度为 0")
                }
                headerLength = 2 + domainLength + 2
            default:
                throw Upstream.UpstreamError.handshakeFailed(
                    "Trojan UDP 帧 ATYP 未知：\(atyp)")
            }
            // 地址头 + 长度(2) + CRLF(2) 齐了才能判定。
            guard buffer.count >= headerLength + 4 else { break }
            let length = (Int(buffer[headerLength]) << 8)
                | Int(buffer[headerLength + 1])
            guard buffer[headerLength + 2] == 0x0D,
                  buffer[headerLength + 3] == 0x0A else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "Trojan UDP 帧 CRLF 不符")
            }
            let total = headerLength + 4 + length
            guard buffer.count >= total else { break }
            let (address, _) = try SocksAddress.decode(
                Data(buffer.prefix(headerLength)))
            let payload = Data(
                buffer[(headerLength + 4)..<total])
            buffer.removeFirst(total)
            frames.append((address: address, payload: payload))
        }
        return frames
    }

    /// 流结束时校验无半截帧残留。
    func finish() throws {
        guard buffer.isEmpty else {
            throw Upstream.UpstreamError.handshakeFailed(
                "Trojan UDP 帧被截断（残留 \(buffer.count) 字节）")
        }
    }
}

// MARK: - VLESS UDP 帧编解码

/// VLESS UDP（cmd=2）数据报帧：2 字节大端长度 + payload。
/// 解码先剥离响应头 version + addonLen + addon（容忍分片），
/// 之后逐帧交付；零长帧是合法零长数据报。
struct VLESSUDPFrameDecoder {
    private var buffer: [UInt8] = []
    private var responseHeaderStripped = false

    static func encode(payload: Data) throws -> Data {
        guard payload.count <= 65535 else {
            throw Upstream.UpstreamError.badNode(
                "VLESS UDP 数据报过长：\(payload.count) 字节（上限 65535）")
        }
        var out = Data([UInt8(payload.count >> 8),
                        UInt8(payload.count & 0xFF)])
        out += payload
        return out
    }

    mutating func feed(_ data: Data) throws -> [Data] {
        buffer += [UInt8](data)
        var frames: [Data] = []
        while true {
            if !responseHeaderStripped {
                guard let version = buffer.first else { break }
                guard version == 0x00 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "VLESS 响应 version 不符：\(version)")
                }
                guard buffer.count >= 2 else { break }
                let addonLength = Int(buffer[1])
                guard buffer.count >= 2 + addonLength else { break }
                buffer.removeFirst(2 + addonLength)
                responseHeaderStripped = true
                continue
            }
            guard buffer.count >= 2 else { break }
            let length = (Int(buffer[0]) << 8) | Int(buffer[1])
            guard buffer.count >= 2 + length else { break }
            frames.append(Data(buffer[2..<(2 + length)]))
            buffer.removeFirst(2 + length)
        }
        return frames
    }

    /// 流结束时校验无半截响应头/帧残留。无任何字节即关闭
    /// （响应头未到）按正常 EOF 处理，与 VLESSStream 一致。
    func finish() throws {
        guard buffer.isEmpty else {
            throw Upstream.UpstreamError.handshakeFailed(
                "VLESS UDP 流被截断（残留 \(buffer.count) 字节）")
        }
    }
}

// MARK: - UDP 会话（Trojan / VLESS 共用骨架）

/// 在传输层 ByteStream 之上跑数据报帧：请求头拼到首个数据报
/// 前面同一次发送（WS/gRPC 首帧语义、Trojan 首包附带 payload
/// 的长度模式规避都靠这个）；接收侧增量解码后逐个交付。
/// 子类只提供帧编解码差异。receive 单消费者（UDPRelay 保证）。
class StreamFrameUDPSession: ProxyUDPSession, @unchecked Sendable {
    let base: any ByteStream
    private let sendMutex = AsyncMutex()
    private let lock = NSLock()
    private var pendingHeader: Data?
    private var readyDatagrams: [Data] = []
    private var sawEOF = false

    init(base: any ByteStream, requestHeader: Data) {
        self.base = base
        self.pendingHeader = requestHeader
    }

    /// 编码一个数据报帧（子类实现）。
    func encodeFrame(_ payload: Data) throws -> Data {
        throw Upstream.UpstreamError.handshakeFailed("未实现帧编码")
    }

    /// 把一块传输层数据喂给解码器，返回完整数据报（子类实现，
    /// 仅在 receive 路径调用）。
    func decodeFrames(_ data: Data) throws -> [Data] {
        throw Upstream.UpstreamError.handshakeFailed("未实现帧解码")
    }

    /// 流结束时校验解码器无半截帧（子类实现）。
    func finishDecoding() throws {}

    func sendDatagram(_ payload: Data) async throws {
        try await sendMutex.withLock { [self] in
            let frame = try encodeFrame(payload)
            lock.lock()
            let header = pendingHeader
            pendingHeader = nil
            lock.unlock()
            if let header {
                try await base.send(header + frame)
            } else {
                try await base.send(frame)
            }
        }
    }

    func receiveDatagram() async throws -> Data? {
        while true {
            lock.lock()
            if !readyDatagrams.isEmpty {
                let out = readyDatagrams.removeFirst()
                lock.unlock()
                return out
            }
            let eof = sawEOF
            lock.unlock()
            if eof { return nil }
            guard let chunk = try await base.receive() else {
                try finishDecoding()
                lock.lock()
                sawEOF = true
                lock.unlock()
                continue
            }
            let frames = try decodeFrames(chunk)
            if !frames.isEmpty {
                lock.lock()
                readyDatagrams += frames
                lock.unlock()
            }
        }
    }

    func cancel() { base.cancel() }
}

final class TrojanUDPSession: StreamFrameUDPSession {
    private let addressHeader: Data
    private var decoder = TrojanUDPFrameDecoder()

    init(base: any ByteStream, requestHeader: Data,
         addressHeader: Data) {
        self.addressHeader = addressHeader
        super.init(base: base, requestHeader: requestHeader)
    }

    override func encodeFrame(_ payload: Data) throws -> Data {
        try TrojanUDPFrameDecoder.encode(addressHeader: addressHeader,
                                         payload: payload)
    }

    override func decodeFrames(_ data: Data) throws -> [Data] {
        // 响应帧地址为实际回包源；会话目标固定，UDPRelay 以
        // NAT 方式把源伪装回原目的地址，故此处不校验地址一致
        // （域名目标的解析结果本就可能不同）。
        try decoder.feed(data).map { $0.payload }
    }

    override func finishDecoding() throws {
        try decoder.finish()
    }
}

final class VLESSUDPSession: StreamFrameUDPSession {
    private var decoder = VLESSUDPFrameDecoder()

    override func encodeFrame(_ payload: Data) throws -> Data {
        try VLESSUDPFrameDecoder.encode(payload: payload)
    }

    override func decodeFrames(_ data: Data) throws -> [Data] {
        try decoder.feed(data)
    }

    override func finishDecoding() throws {
        try decoder.finish()
    }
}
