// 本文件位于 Core/：App 与 Tunnel 共享协议实现（经代理 HTTP 测速
// 需要在 App 进程内也能经 ss/trojan/vless 等节点建连）。
// Tunnel/ 下的同名旧文件已在 project.yml 中排除编译，待手动删除，
// 修改协议实现只改 Core/ 这一份。
import Foundation
import CryptoKit

// MARK: - Trojan / VLESS（TCP，可选 TLS / WebSocket / gRPC）
//
// Trojan：TLS 之上发送 hex(SHA224(password)) + CRLF + 0x01(CONNECT)
//         + 地址头（SOCKS 风格 ATYP）+ CRLF，之后即裸字节流。
//         CryptoKit 无 SHA-224，下方纯 Swift 实现（SHA-256 压缩函数
//         换初始值、输出截断 28 字节）。
// VLESS：请求头 version(0) + UUID(16) + addonLen(0) + cmd(1=TCP)
//        + 端口(大端) + 地址头（VLESS 风格 ATYP：域名=0x02、IPv6=0x03）；
//        响应头 version + addonLen + addon 需在接收流中先剥离。
//        传输层支持裸 TCP、可选 TLS、WebSocket、gRPC（gun）。
//        flow=xtls-rprx-vision：addon protobuf 带 flow，payload 经
//        Rust Vision padding 编解码（Core/RustQUICBridge.swift）；
//        REALITY 在 Upstream 分派处明确报错（见 RustProtocols）。
// 限制：UDP 不支持（Trojan UDP ASSOCIATE / VLESS cmd=2 均未实现）。

enum TrojanVLESS {

    // MARK: Trojan

    static func connectTrojan(node: ProxyNode, targetHost: String, targetPort: Int,
                              timeout: TimeInterval = Upstream.connectTimeout) async throws -> any ByteStream {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 host/port")
        }
        guard let password = node.password ?? node.option("password"), !password.isEmpty else {
            throw Upstream.UpstreamError.badNode("节点 \(node.name) 缺少 password")
        }
        var header = Data()
        header += Data(hexString(SHA224.hash(Data(password.utf8))).utf8)
        header += Data("\r\n".utf8)
        header.append(0x01)   // CMD = CONNECT
        header += try ProxyAddress.encode(host: targetHost, port: targetPort, style: .socks)
        header += Data("\r\n".utf8)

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
        // flow 校验（Vision 组合/REALITY 未实现等明确报错）。
        let flow = try RustProtocols.validateVLESS(node: node)
        // 请求头：version + UUID + addonLen + addon + cmd + 端口 + 地址
        //（注意端口在地址前）。addon 为 protobuf（field 1 = flow）。
        var header = Data([0x00])
        header += uuid
        let addon = RustProtocols.vlessAddon(flow: flow)
        header.append(UInt8(addon.count))
        header += addon
        header.append(0x01)   // cmd = TCP
        guard (0...65535).contains(targetPort) else {
            throw Upstream.UpstreamError.badNode("目标端口无效：\(targetPort)")
        }
        header.append(UInt8(targetPort >> 8))
        header.append(UInt8(targetPort & 0xFF))
        // ProxyAddress.encode 自带端口，VLESS 头里端口在地址之前，
        // 故这里只取其 ATYP+地址部分（去掉末尾 2 字节端口）。
        let addrWithPort = try ProxyAddress.encode(host: targetHost, port: targetPort, style: .vless)
        header += Data(addrWithPort.dropLast(2))

        let base = try await ProxyTransport.connectBase(
            node: node, host: host, port: port, defaultTLS: false,
            timeout: timeout)
        do {
            let transport = try ProxyTransport.kind(node: node)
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
        let sni = node.option("sni")
        var alpn = TrojanVLESS.alpnList(node)
        if transport == .grpc, tls, alpn.isEmpty {
            alpn = ["h2"]
        }
        let conn = try await Upstream.tcpConnect(
            host: host, port: port, useTLS: tls,
            tlsServerName: tls ? (sni ?? host) : nil,
            skipCertVerify: node.boolOption("skip-cert-verify"),
            tlsALPN: tls ? alpn : [],
            timeout: timeout)
        let base = NWConnectionStream(conn)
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
                        defaultHost: sni ?? host)
                }
            case .grpc:
                let serviceName = try GRPCConfig.serviceName(node: node)
                // :authority 取 sni 或 host 头选项，缺省 host:port。
                let authority = sni
                    ?? node.option("host")
                    ?? (port == (tls ? 443 : 80) ? host : "\(host):\(port)")
                return try await Upstream.withHandshakeDeadline(
                    timeout, onTimeout: { base.cancel() }) {
                    try await GRPCStream.connect(
                        base: base, authority: authority,
                        serviceName: serviceName, useTLS: tls)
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
