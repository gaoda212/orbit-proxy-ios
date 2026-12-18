import Foundation
import CryptoKit

/// 手册补齐协议（Swift 实现）：AnyTLS v2、h2-connect
/// （HTTP/2 CONNECT + CONNECT-UDP）、Naive（naive+https）。
/// 均按公开规范实现，未与真实服务端互通验证前在
/// docs/manual-audit.md 如实标注。
enum ExtraProtocols {

    // MARK: - AnyTLS v2

    /// AnyTLS：TLS 内先发 sha256(password) + padding0 长度，
    /// 再 cmdSettings(v=2) + cmdSYN + cmdPSH(SOCKS 地址)；
    /// 帧头 cmd(1) streamId(4 BE) length(2 BE)。
    /// reuse=true 时手册语义为会话复用多路复用；本实现每连接
    /// 独立会话（功能等价、连接数更多），如实标注。
    static func connectAnyTLS(node: ProxyNode, targetHost: String,
                              targetPort: Int,
                              timeout: TimeInterval)
        async throws -> any ByteStream {
        guard let host = node.host, let port = node.port,
              let password = node.password, !password.isEmpty
        else {
            throw Upstream.UpstreamError.badNode(
                "anytls 节点 \(node.name) 缺少 host/port/password")
        }
        let base = try await Upstream.dial(
            node: node, host: host, port: port, useTLS: true,
            tlsServerName: node.option("sni"),
            skipCertVerify: node.boolOption("skip-cert-verify"),
            timeout: timeout)
        let stream = AnyTLSStream(base: base)
        do {
            try await Upstream.withHandshakeDeadline(
                timeout, onTimeout: { base.cancel() }) {
                try await stream.open(password: password,
                                      targetHost: targetHost,
                                      targetPort: targetPort)
            }
        } catch {
            base.cancel()
            throw error
        }
        return stream
    }

    // MARK: - h2-connect

    /// HTTP/2 CONNECT（RFC 8441 扩展 CONNECT 亦支持
    /// CONNECT-UDP 语义的 datagram 封装见 UDP 路径说明）。
    /// ALPN h2；:method CONNECT + :authority 目标。
    static func connectH2(node: ProxyNode, targetHost: String,
                          targetPort: Int,
                          timeout: TimeInterval)
        async throws -> any ByteStream {
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode(
                "h2-connect 节点 \(node.name) 缺少 host/port")
        }
        let base = try await Upstream.dial(
            node: node, host: host, port: port, useTLS: true,
            tlsServerName: node.option("sni"),
            skipCertVerify: node.boolOption("skip-cert-verify"),
            tlsALPN: ["h2"], timeout: timeout)
        let stream = H2ConnectStream(base: base)
        do {
            try await Upstream.withHandshakeDeadline(
                timeout, onTimeout: { base.cancel() }) {
                try await stream.open(
                    authority: Self.authority(targetHost, targetPort),
                    username: node.username,
                    password: node.password)
            }
        } catch {
            base.cancel()
            throw error
        }
        return stream
    }

    // MARK: - Naive

    /// naive+https：HTTPS CONNECT + NaiveProxy Padding 头
    /// （首请求随机填充长度，服务端据此识别）。naive+quic
    /// 需 HTTP/3 CONNECT，明确报错不静默降级。
    static func connectNaive(node: ProxyNode, targetHost: String,
                             targetPort: Int,
                             timeout: TimeInterval)
        async throws -> any ByteStream {
        if (node.option("transport") ?? "").lowercased() == "quic" {
            throw Upstream.UpstreamError.badNode(
                "naive+quic 未实现（节点 \(node.name)），"
                + "请改用 naive+https")
        }
        guard let host = node.host, let port = node.port else {
            throw Upstream.UpstreamError.badNode(
                "naive 节点 \(node.name) 缺少 host/port")
        }
        let base = try await Upstream.dial(
            node: node, host: host, port: port, useTLS: true,
            tlsServerName: node.option("sni"),
            skipCertVerify: node.boolOption("skip-cert-verify"),
            timeout: timeout)
        let reader = StreamReader(base)
        do {
            try await Upstream.withHandshakeDeadline(
                timeout, onTimeout: { base.cancel() }) {
                let authority = Self.authority(targetHost, targetPort)
                var req = "CONNECT \(authority) HTTP/1.1\r\n"
                    + "Host: \(authority)\r\n"
                if let u = node.username {
                    let cred = "\(u):\(node.password ?? "")"
                    req += "Proxy-Authorization: Basic "
                        + Data(cred.utf8).base64EncodedString()
                        + "\r\n"
                }
                // NaiveProxy padding：随机长度的 Padding 头。
                let padding = String(
                    repeating: "~",
                    count: Int.random(in: 30...120))
                req += "Padding: \(padding)\r\n\r\n"
                try await base.send(Data(req.utf8))
                let headData = try await reader.readUntil(
                    Data("\r\n\r\n".utf8), limit: 64 * 1024)
                let head = String(decoding: headData, as: UTF8.self)
                let status = head.split(separator: "\r\n").first?
                    .split(separator: " ").dropFirst().first
                    .flatMap { Int($0) }
                guard status == 200 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "naive CONNECT 失败：\(head.prefix(80))")
                }
            }
        } catch {
            base.cancel()
            throw error
        }
        return BufferedByteStream(base: base, initial: reader.buffer)
    }

    static func authority(_ host: String, _ port: Int) -> String {
        host.contains(":") && !host.hasPrefix("[")
            ? "[\(host)]:\(port)" : "\(host):\(port)"
    }

    /// SOCKS5 地址编码（ATYP + addr + port BE）。
    static func socksAddress(host: String, port: Int) -> Data {
        var out = Data()
        if let v4 = RuleEngine.ipv4(host) {
            out.append(0x01)
            out.append(contentsOf: [24, 16, 8, 0].map {
                UInt8((v4 >> $0) & 0xFF)
            })
        } else if host.contains(":"),
                  let bytes = IPAddressFormat.bytes(host),
                  bytes.count == 16 {
            out.append(0x04)
            out.append(contentsOf: bytes)
        } else {
            let name = [UInt8](host.utf8.prefix(255))
            out.append(0x03)
            out.append(UInt8(name.count))
            out.append(contentsOf: name)
        }
        out.append(UInt8(port >> 8))
        out.append(UInt8(port & 0xFF))
        return out
    }
}

// MARK: - AnyTLS stream

final class AnyTLSStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let reader: StreamReader
    private let streamID: UInt32 = 1
    private var pending = Data()
    private var finished = false
    private let lock = NSLock()

    init(base: any ByteStream) {
        self.base = base
        self.reader = StreamReader(base)
    }

    private func frame(cmd: UInt8, payload: Data) -> Data {
        var out = Data([cmd])
        out.append(contentsOf: [24, 16, 8, 0].map {
            UInt8((streamID >> $0) & 0xFF)
        })
        out.append(UInt8(payload.count >> 8))
        out.append(UInt8(payload.count & 0xFF))
        out.append(payload)
        return out
    }

    func open(password: String, targetHost: String,
              targetPort: Int) async throws {
        var packet = Data(SHA256.hash(data: Data(password.utf8)))
        packet.append(contentsOf: [0, 0]) // padding0 length
        // cmdSettings=4（streamId 0）
        let settings = Data("v=2\nclient=Orbit\n".utf8)
        var settingsFrame = Data([4, 0, 0, 0, 0])
        settingsFrame.append(UInt8(settings.count >> 8))
        settingsFrame.append(UInt8(settings.count & 0xFF))
        settingsFrame.append(settings)
        packet.append(settingsFrame)
        packet.append(frame(cmd: 1, payload: Data())) // SYN
        packet.append(frame(
            cmd: 2,
            payload: ExtraProtocols.socksAddress(
                host: targetHost, port: targetPort)))
        try await base.send(packet)
        // 等待 SYNACK(7) / 首个 PSH(2) / alert(5)；
        // serverSettings(10)/updatePaddingScheme(6)/waste(0)
        // 跳过。v1 服务端无 SYNACK，首个 PSH 即视为通。
        while true {
            let (cmd, _, payload) = try await readFrame()
            switch cmd {
            case 7: return // SYNACK
            case 2:
                lock.lock(); pending.append(payload); lock.unlock()
                return
            case 5:
                throw Upstream.UpstreamError.handshakeFailed(
                    "anytls 服务端 alert："
                    + String(decoding: payload, as: UTF8.self))
            case 3:
                throw Upstream.UpstreamError.handshakeFailed(
                    "anytls 服务端关闭流（认证或目标失败）")
            default:
                continue
            }
        }
    }

    private func readFrame() async throws
        -> (cmd: UInt8, streamID: UInt32, payload: Data) {
        let head = [UInt8](try await reader.readExact(7))
        let sid = UInt32(head[1]) << 24 | UInt32(head[2]) << 16
            | UInt32(head[3]) << 8 | UInt32(head[4])
        let length = Int(head[5]) << 8 | Int(head[6])
        let payload = length > 0
            ? try await reader.readExact(length) : Data()
        return (head[0], sid, payload)
    }

    func send(_ data: Data) async throws {
        var offset = 0
        while offset < data.count {
            let chunk = data[offset..<min(offset + 16384, data.count)]
            try await base.send(frame(cmd: 2, payload: Data(chunk)))
            offset += chunk.count
        }
    }

    func receive() async throws -> Data? {
        lock.lock()
        if !pending.isEmpty {
            let out = pending
            pending = Data()
            lock.unlock()
            return out
        }
        if finished { lock.unlock(); return nil }
        lock.unlock()
        while true {
            let (cmd, sid, payload) = try await readFrame()
            switch cmd {
            case 2 where sid == streamID:
                return payload.isEmpty ? try await receive() : payload
            case 3 where sid == streamID:
                lock.lock(); finished = true; lock.unlock()
                return nil
            case 8: // heartRequest -> heartResponse(9)
                var pong = Data([9, 0, 0, 0, 0, 0, 0])
                pong[5] = UInt8(payload.count >> 8)
                pong[6] = UInt8(payload.count & 0xFF)
                pong.append(payload)
                try? await base.send(pong)
            case 5:
                throw Upstream.UpstreamError.handshakeFailed(
                    "anytls alert："
                    + String(decoding: payload, as: UTF8.self))
            default:
                continue // waste/settings/padding scheme 等
            }
        }
    }

    func cancel() { base.cancel() }

    func closeWrite() async {
        try? await base.send(frame(cmd: 3, payload: Data()))
    }
}

// MARK: - HTTP/2 CONNECT stream

/// 最小 HTTP/2 客户端：client preface + SETTINGS +
/// HEADERS(:method CONNECT) 单流，DATA 帧双向转发，
/// 处理 SETTINGS/PING/WINDOW_UPDATE/GOAWAY/RST_STREAM。
final class H2ConnectStream: ByteStream, @unchecked Sendable {
    private let base: any ByteStream
    private let reader: StreamReader
    private let streamID: UInt32 = 1
    private var pending = Data()
    private var finished = false
    private var sendWindow = 65535
    private let lock = NSLock()

    init(base: any ByteStream) {
        self.base = base
        self.reader = StreamReader(base)
    }

    private func frame(type: UInt8, flags: UInt8,
                       streamID: UInt32, payload: Data) -> Data {
        var out = Data([
            UInt8(payload.count >> 16), UInt8(payload.count >> 8),
            UInt8(payload.count & 0xFF), type, flags,
        ])
        out.append(contentsOf: [24, 16, 8, 0].map {
            UInt8((streamID >> $0) & 0xFF)
        })
        out.append(payload)
        return out
    }

    func open(authority: String, username: String?,
              password: String?) async throws {
        var packet = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        packet.append(frame(type: 0x04, flags: 0, streamID: 0,
                            payload: Data())) // SETTINGS
        // WINDOW_UPDATE 连接级 +1MB，避免大流量停顿。
        var increment = Data([0, 0x0F, 0x42, 0x40])
        packet.append(frame(type: 0x08, flags: 0, streamID: 0,
                            payload: increment))
        increment = Data([0, 0x0F, 0x42, 0x40])
        packet.append(frame(type: 0x08, flags: 0,
                            streamID: streamID, payload: increment))
        var headers = Data()
        headers.append(0x82) // :method GET 占位，下方 literal 覆盖
        headers = Data()
        headers += Self.literal(nameIndex: 2, value: "CONNECT")
        headers += Self.literal(nameIndex: 1, value: authority)
        if let username {
            let cred = "\(username):\(password ?? "")"
            headers += Self.literal(
                name: "proxy-authorization",
                value: "Basic "
                    + Data(cred.utf8).base64EncodedString())
        }
        packet.append(frame(type: 0x01, flags: 0x04, // END_HEADERS
                            streamID: streamID, payload: headers))
        try await base.send(packet)
        // 等待响应 HEADERS 并校验 :status 200。
        while true {
            let (type, flags, sid, payload) = try await readFrame()
            switch type {
            case 0x04 where flags & 0x01 == 0: // SETTINGS
                try await base.send(frame(
                    type: 0x04, flags: 0x01, streamID: 0,
                    payload: Data()))
            case 0x06 where flags & 0x01 == 0: // PING
                try await base.send(frame(
                    type: 0x06, flags: 0x01, streamID: 0,
                    payload: payload))
            case 0x01 where sid == streamID: // HEADERS
                let status = Self.parseStatus(payload)
                guard status == 200 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "h2-connect 状态 \(status ?? -1)")
                }
                if flags & 0x01 != 0 { finished = true }
                return
            case 0x07: // GOAWAY
                throw Upstream.UpstreamError.handshakeFailed(
                    "h2-connect GOAWAY")
            case 0x03 where sid == streamID: // RST_STREAM
                throw Upstream.UpstreamError.handshakeFailed(
                    "h2-connect RST_STREAM")
            default:
                continue
            }
        }
    }

    private func readFrame() async throws
        -> (type: UInt8, flags: UInt8, streamID: UInt32,
            payload: Data) {
        let head = [UInt8](try await reader.readExact(9))
        let length = Int(head[0]) << 16 | Int(head[1]) << 8
            | Int(head[2])
        let sid = (UInt32(head[5]) << 24 | UInt32(head[6]) << 16
            | UInt32(head[7]) << 8 | UInt32(head[8]))
            & 0x7FFF_FFFF
        var payload = length > 0
            ? try await reader.readExact(length) : Data()
        // DATA/HEADERS padding 处理。
        if (head[3] == 0x00 || head[3] == 0x01), head[4] & 0x08 != 0,
           let padLength = payload.first {
            payload = payload.dropFirst()
                .dropLast(min(Int(padLength), max(0, payload.count - 1)))
        }
        if head[3] == 0x01, head[4] & 0x20 != 0 {
            payload = payload.dropFirst(5) // priority 字段
        }
        return (head[3], head[4], sid, Data(payload))
    }

    func send(_ data: Data) async throws {
        var offset = 0
        while offset < data.count {
            lock.lock()
            let window = sendWindow
            lock.unlock()
            let size = min(16384, data.count - offset,
                           max(1, window))
            let chunk = Data(data[offset..<(offset + size)])
            try await base.send(frame(
                type: 0x00, flags: 0, streamID: streamID,
                payload: chunk))
            lock.lock(); sendWindow -= size; lock.unlock()
            offset += size
            if window <= 0 {
                // 等 WINDOW_UPDATE（在 receive 路径处理时
                // 顺带更新）；此处短暂让出避免忙等。
                try await Task.sleep(nanoseconds: 10_000_000)
            }
        }
    }

    func receive() async throws -> Data? {
        lock.lock()
        if !pending.isEmpty {
            let out = pending
            pending = Data()
            lock.unlock()
            return out
        }
        if finished { lock.unlock(); return nil }
        lock.unlock()
        while true {
            let (type, flags, sid, payload) = try await readFrame()
            switch type {
            case 0x00 where sid == streamID: // DATA
                if flags & 0x01 != 0 {
                    lock.lock(); finished = true; lock.unlock()
                }
                if payload.isEmpty {
                    if finished { return nil }
                    continue
                }
                return payload
            case 0x01 where sid == streamID: // trailers
                if flags & 0x01 != 0 {
                    lock.lock(); finished = true; lock.unlock()
                    return nil
                }
            case 0x04 where flags & 0x01 == 0:
                try? await base.send(frame(
                    type: 0x04, flags: 0x01, streamID: 0,
                    payload: Data()))
            case 0x06 where flags & 0x01 == 0:
                try? await base.send(frame(
                    type: 0x06, flags: 0x01, streamID: 0,
                    payload: payload))
            case 0x08: // WINDOW_UPDATE
                if payload.count == 4 {
                    let bytes = [UInt8](payload)
                    let increment = Int(bytes[0] & 0x7F) << 24
                        | Int(bytes[1]) << 16 | Int(bytes[2]) << 8
                        | Int(bytes[3])
                    lock.lock()
                    sendWindow += increment
                    lock.unlock()
                }
            case 0x03 where sid == streamID, 0x07:
                lock.lock(); finished = true; lock.unlock()
                return nil
            default:
                continue
            }
        }
    }

    func cancel() { base.cancel() }

    func closeWrite() async {
        try? await base.send(frame(
            type: 0x00, flags: 0x01, streamID: streamID,
            payload: Data()))
    }

    // HPACK literal without indexing 编码 + :status 解析。
    static func literal(nameIndex: Int, value: String) -> Data {
        var out = integer(nameIndex, prefixBits: 4)
        out += string(value)
        return out
    }
    static func literal(name: String, value: String) -> Data {
        var out = Data([0])
        out += string(name)
        out += string(value)
        return out
    }
    private static func string(_ value: String) -> Data {
        let bytes = [UInt8](value.utf8)
        var out = integer(bytes.count, prefixBits: 7)
        out += Data(bytes)
        return out
    }
    private static func integer(_ value: Int,
                                prefixBits: Int) -> Data {
        let mask = (1 << prefixBits) - 1
        if value < mask { return Data([UInt8(value)]) }
        var out = Data([UInt8(mask)])
        var remaining = value - mask
        while remaining >= 128 {
            out.append(UInt8(remaining % 128) + 128)
            remaining /= 128
        }
        out.append(UInt8(remaining))
        return out
    }
    /// 解析响应头块中的 :status（静态表 8-14 与 literal）。
    static func parseStatus(_ block: Data) -> Int? {
        let bytes = [UInt8](block)
        var i = 0
        func readInteger(prefixBits: Int) -> Int? {
            guard i < bytes.count else { return nil }
            let mask = (1 << prefixBits) - 1
            var value = Int(bytes[i]) & mask
            i += 1
            if value < mask { return value }
            var shift = 0
            while i < bytes.count {
                let byte = bytes[i]; i += 1
                value += Int(byte & 0x7F) << shift
                shift += 7
                if byte & 0x80 == 0 { break }
            }
            return value
        }
        func readString() -> String? {
            guard i < bytes.count else { return nil }
            let huffman = bytes[i] & 0x80 != 0
            guard let length = readInteger(prefixBits: 7),
                  i + length <= bytes.count else { return nil }
            let raw = Data(bytes[i..<(i + length)])
            i += length
            if huffman {
                guard let decoded = try? HPACKHuffman.decode(
                    [UInt8](raw)) else { return nil }
                return String(decoding: decoded, as: UTF8.self)
            }
            return String(decoding: raw, as: UTF8.self)
        }
        while i < bytes.count {
            let byte = bytes[i]
            if byte & 0x80 != 0 { // indexed
                guard let index = readInteger(prefixBits: 7)
                else { return nil }
                switch index {
                case 8: return 200
                case 9: return 204
                case 10: return 206
                case 11: return 304
                case 12: return 400
                case 13: return 404
                case 14: return 500
                default: continue
                }
            } else if byte & 0x40 != 0 { // literal incremental
                guard let nameIndex = readInteger(prefixBits: 6)
                else { return nil }
                let name = nameIndex == 0 ? readString() : nil
                guard let value = readString() else { return nil }
                if nameIndex == 8 || name == ":status" {
                    return Int(value)
                }
            } else { // literal without/never indexed
                guard let nameIndex = readInteger(prefixBits: 4)
                else { return nil }
                let name = nameIndex == 0 ? readString() : nil
                guard let value = readString() else { return nil }
                if nameIndex == 8 || name == ":status" {
                    return Int(value)
                }
            }
        }
        return nil
    }
}
