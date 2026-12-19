// 本文件位于 Core/：App 与 Tunnel 共享协议实现。
import Foundation
#if canImport(Compression)
import Compression
#endif

// MARK: - gRPC 传输（gun 模式，VLESS / Trojan / VMess 共用）
//
// iOS 无公开 HTTP/2 双向流 API（URLSession 不支持全双工流式
// 上传+下载），故手写最小 HTTP/2 客户端（RFC 7540）+ HPACK
// 解码（RFC 7541，含 Huffman 与动态表）+ gRPC 消息帧
// （5 字节前缀 + protobuf Hunk{bytes data = 1}）。
// 仅单 stream（id=1）双向流：gun 模式 POST
// /{serviceName}/Tun、multiMode POST /{serviceName}/TunMulti
// （MultiHunk repeated bytes），serviceName 默认 GunService；
// 自定义路径 "a/b/tun|tunmulti" 按 Xray 语义替换末段。
// gRPC gzip 压缩：发送按配置协商（grpc-encoding: gzip），
// 接收 compressed flag=1 按 gzip 解压。
// 流控：发送侧遵守对端连接/流窗口与 MAX_FRAME_SIZE，窗口不足
// 时 send 挂起等待 WINDOW_UPDATE；接收侧初始窗口 1 MiB，
// 消费后以 WINDOW_UPDATE 补回。
// 未与真实 Xray/V2Ray gRPC 服务端做互通实测（无真机/服务端
// 环境），帧/HPACK 编解码按 RFC 向量与脚本化假服务器单元测试。

enum GRPCConfig {
    struct Parsed {
        var path: String
        var multiMode: Bool
        var compression: Bool
    }

    /// 从节点 options 解析 gRPC 路径/模式/压缩。
    /// mode=gun|multi、multi-mode=true、compression=gzip。
    static func parse(node: ProxyNode) throws -> Parsed {
        var multi = node.boolOption("multi-mode")
            || node.boolOption("multimode")
        if let mode = node.option("mode")?.lowercased(),
           !mode.isEmpty {
            switch mode {
            case "gun":
                break
            case "multi", "multimode", "multi-mode":
                multi = true
            default:
                throw Upstream.UpstreamError.badNode(
                    "gRPC mode=\(mode) 不支持（节点 \(node.name)，"
                    + "仅 gun/multi）")
            }
        }
        var compression = node.boolOption("grpc-compression")
        if let value = node.option("compression")?.lowercased(),
           !value.isEmpty {
            switch value {
            case "gzip":
                compression = true
            case "identity", "none", "false":
                compression = false
            default:
                throw Upstream.UpstreamError.badNode(
                    "gRPC compression=\(value) 不支持（节点 "
                    + "\(node.name)，仅 gzip）")
            }
        }
        var name = node.option("grpc-service-name")
            ?? node.option("service-name")
            ?? node.option("servicename")
            ?? node.option("path")
            ?? ""
        name = name.trimmingCharacters(in: .whitespaces)
        while name.hasPrefix("/") { name.removeFirst() }
        while name.hasSuffix("/") { name.removeLast() }
        if name.contains(" ") || name.contains("?") {
            throw Upstream.UpstreamError.badNode(
                "gRPC serviceName 非法：\(name)（节点 \(node.name)）")
        }
        let method = multi ? "TunMulti" : "Tun"
        let path: String
        if name.isEmpty {
            path = "/GunService/\(method)"
        } else if name.contains("|") {
            // Xray 自定义路径："/my/path/tun|tunmulti"。
            let parts = name.split(separator: "|",
                                   omittingEmptySubsequences: false)
            guard parts.count == 2, !parts[0].isEmpty else {
                throw Upstream.UpstreamError.badNode(
                    "gRPC serviceName 自定义路径非法：\(name)"
                    + "（节点 \(node.name)）")
            }
            if multi {
                var segments = parts[0].split(separator: "/")
                guard !segments.isEmpty else {
                    throw Upstream.UpstreamError.badNode(
                        "gRPC serviceName 自定义路径非法：\(name)")
                }
                segments[segments.count - 1] = parts[1]
                path = "/" + segments.joined(separator: "/")
            } else {
                path = "/" + String(parts[0])
            }
        } else {
            path = "/\(name)/\(method)"
        }
        return Parsed(path: path, multiMode: multi,
                      compression: compression)
    }

    /// 兼容旧调用：返回 serviceName（路径中段，剥掉
    /// gun 的 /Tun 与 multi 的 /TunMulti 末段）。
    static func serviceName(node: ProxyNode) throws -> String {
        let parsed = try parse(node: node)
        var path = parsed.path
        if path.hasSuffix("/TunMulti") {
            path.removeLast("/TunMulti".count)
        } else if path.hasSuffix("/Tun") {
            path.removeLast("/Tun".count)
        }
        if path.hasPrefix("/") { path.removeFirst() }
        return path
    }
}

// MARK: - HPACK

/// HPACK 解码器（RFC 7541）：静态表 + 动态表 + Huffman。
/// 一个连接一个实例，动态表跨 header block 保持。
final class HPACKDecoder {
    private var dynamicTable: [(name: String, value: String)] = []
    private var dynamicTableSize = 0
    private var maxDynamicTableSize = 4096

    static let staticTable: [(name: String, value: String)] = [
        (":authority", ""), (":method", "GET"), (":method", "POST"),
        (":path", "/"), (":path", "/index.html"),
        (":scheme", "http"), (":scheme", "https"),
        (":status", "200"), (":status", "204"), (":status", "206"),
        (":status", "304"), (":status", "400"), (":status", "404"),
        (":status", "500"), ("accept-charset", ""),
        ("accept-encoding", "gzip, deflate"), ("accept-language", ""),
        ("accept-ranges", ""), ("accept", ""),
        ("access-control-allow-origin", ""), ("age", ""), ("allow", ""),
        ("authorization", ""), ("cache-control", ""),
        ("content-disposition", ""), ("content-encoding", ""),
        ("content-language", ""), ("content-length", ""),
        ("content-location", ""), ("content-range", ""),
        ("content-type", ""), ("cookie", ""), ("date", ""), ("etag", ""),
        ("expect", ""), ("expires", ""), ("from", ""), ("host", ""),
        ("if-match", ""), ("if-modified-since", ""), ("if-none-match", ""),
        ("if-range", ""), ("if-unmodified-since", ""), ("last-modified", ""),
        ("link", ""), ("location", ""), ("max-forwards", ""),
        ("proxy-authenticate", ""), ("proxy-authorization", ""),
        ("range", ""), ("referer", ""), ("refresh", ""), ("retry-after", ""),
        ("server", ""), ("set-cookie", ""), ("strict-transport-security", ""),
        ("transfer-encoding", ""), ("user-agent", ""), ("vary", ""),
        ("via", ""), ("www-authenticate", ""),
    ]

    /// 解码一个 header block，返回字段列表（顺序保留）。
    func decode(_ block: Data) throws -> [(name: String, value: String)] {
        let bytes = [UInt8](block)
        var index = 0
        var fields: [(name: String, value: String)] = []

        func readInteger(prefixBits: Int, firstByte: UInt8) throws -> Int {
            let mask = UInt8((1 << prefixBits) - 1)
            var value = Int(firstByte & mask)
            if value < Int(mask) { return value }
            var shift = 0
            while true {
                guard index < bytes.count else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "HPACK 整数截断")
                }
                let byte = bytes[index]
                index += 1
                value += Int(byte & 0x7F) << shift
                shift += 7
                if byte & 0x80 == 0 { break }
                guard shift <= 28 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "HPACK 整数过长")
                }
            }
            return value
        }

        func readString() throws -> String {
            guard index < bytes.count else {
                throw Upstream.UpstreamError.handshakeFailed("HPACK 字符串截断")
            }
            let first = bytes[index]
            index += 1
            let huffman = first & 0x80 != 0
            let length = try readInteger(prefixBits: 7, firstByte: first)
            guard length <= 64 * 1024, index + length <= bytes.count else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "HPACK 字符串长度非法：\(length)")
            }
            let raw = Array(bytes[index..<(index + length)])
            index += length
            let decoded = huffman ? try HPACKHuffman.decode(raw) : raw
            return String(decoding: decoded, as: UTF8.self)
        }

        func entry(at tableIndex: Int) throws -> (name: String, value: String) {
            guard tableIndex >= 1 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "HPACK 索引 0 非法")
            }
            if tableIndex <= Self.staticTable.count {
                return Self.staticTable[tableIndex - 1]
            }
            let dynamicIndex = tableIndex - Self.staticTable.count - 1
            guard dynamicIndex < dynamicTable.count else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "HPACK 索引越界：\(tableIndex)")
            }
            return dynamicTable[dynamicIndex]
        }

        while index < bytes.count {
            let first = bytes[index]
            index += 1
            if first & 0x80 != 0 {
                // Indexed field
                let tableIndex = try readInteger(prefixBits: 7,
                                                 firstByte: first)
                fields.append(try entry(at: tableIndex))
            } else if first & 0xC0 == 0x40 {
                // Literal with incremental indexing
                let tableIndex = try readInteger(prefixBits: 6,
                                                 firstByte: first)
                let name = tableIndex == 0 ? try readString()
                    : try entry(at: tableIndex).name
                let value = try readString()
                fields.append((name, value))
                insertDynamic(name: name, value: value)
            } else if first & 0xE0 == 0x20 {
                // Dynamic table size update
                let newSize = try readInteger(prefixBits: 5,
                                              firstByte: first)
                guard newSize <= 65536 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "HPACK 动态表大小超限：\(newSize)")
                }
                maxDynamicTableSize = newSize
                evictDynamic()
            } else {
                // Literal without / never indexing（0000 / 0001 前缀）
                let tableIndex = try readInteger(prefixBits: 4,
                                                 firstByte: first)
                let name = tableIndex == 0 ? try readString()
                    : try entry(at: tableIndex).name
                let value = try readString()
                fields.append((name, value))
            }
        }
        return fields
    }

    private func insertDynamic(name: String, value: String) {
        dynamicTable.insert((name, value), at: 0)
        dynamicTableSize += name.utf8.count + value.utf8.count + 32
        evictDynamic()
    }

    private func evictDynamic() {
        while dynamicTableSize > maxDynamicTableSize,
              let last = dynamicTable.popLast() {
            dynamicTableSize -= last.name.utf8.count + last.value.utf8.count + 32
        }
    }
}

/// HPACK 编码（仅客户端请求头所需子集：indexed + literal
/// without indexing，字符串不做 Huffman）。
enum HPACKEncoder {
    static func encodeRequestHeaders(authority: String, path: String,
                                     scheme: String,
                                     compression: Bool = false) -> Data {
        var out = Data()
        out.append(0x83)   // :method POST（静态表 3）
        out.append(scheme == "https" ? 0x87 : 0x86)   // :scheme
        out += literal(nameIndex: 4, value: path)        // :path
        out += literal(nameIndex: 1, value: authority)   // :authority
        out += literal(nameIndex: 31, value: "application/grpc")
        out += literal(nameIndex: 58, value: "Orbit/0.1 grpc")
        out += literal(name: "te", value: "trailers")
        if compression {
            out += literal(name: "grpc-encoding", value: "gzip")
            out += literal(name: "grpc-accept-encoding",
                           value: "gzip")
        } else {
            out += literal(name: "grpc-accept-encoding",
                           value: "gzip, identity")
        }
        return out
    }

    private static func literal(nameIndex: Int, value: String) -> Data {
        var out = integer(nameIndex, prefixBits: 4, prefixValue: 0)
        out += string(value)
        return out
    }

    private static func literal(name: String, value: String) -> Data {
        var out = Data([0])
        out += string(name)
        out += string(value)
        return out
    }

    private static func string(_ value: String) -> Data {
        let bytes = [UInt8](value.utf8)
        var out = integer(bytes.count, prefixBits: 7, prefixValue: 0)
        out += Data(bytes)
        return out
    }

    private static func integer(_ value: Int, prefixBits: Int,
                                prefixValue: UInt8) -> Data {
        let mask = (1 << prefixBits) - 1
        if value < mask {
            return Data([prefixValue | UInt8(value)])
        }
        var out = Data([prefixValue | UInt8(mask)])
        var remaining = value - mask
        while remaining >= 128 {
            out.append(UInt8(remaining % 128) + 128)
            remaining /= 128
        }
        out.append(UInt8(remaining))
        return out
    }
}

/// HPACK Huffman 解码（RFC 7541 附录 B 码表）。
/// 码表为规范定义的事实数据；解码树由 (code, length) 现场构建。
enum HPACKHuffman {
    // (code, bit length)，符号 0...256（256 = EOS）
    private static let codes: [(UInt32, UInt8)] = [
        (0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28),
        (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28),
        (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28),
        (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28),
        (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28),
        (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28),
        (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28),
        (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28),
        (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12),
        (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11),
        (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11),
        (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6),
        (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6),
        (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6),
        (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8),
        (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10),
        (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7),
        (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7),
        (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7),
        (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7),
        (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7),
        (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7),
        (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13),
        (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6),
        (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5),
        (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6),
        (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7),
        (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5),
        (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5),
        (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7),
        (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15),
        (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28),
        (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20),
        (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23),
        (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23),
        (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23),
        (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23),
        (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23),
        (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23),
        (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24),
        (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22),
        (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21),
        (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24),
        (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23),
        (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21),
        (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23),
        (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22),
        (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23),
        (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19),
        (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25),
        (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27),
        (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25),
        (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27),
        (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24),
        (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26),
        (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27),
        (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21),
        (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23),
        (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25),
        (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23),
        (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26),
        (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27),
        (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27),
        (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26),
        (0x3fffffff, 30),
    ]

    /// 解码树节点：child[bit] 为节点下标（-1 无），symbol >= 0 为叶子。
    private struct Node {
        var child: [Int] = [-1, -1]
        var symbol: Int = -1
    }

    private static let tree: [Node] = {
        var nodes = [Node()]
        for (symbol, entry) in codes.enumerated() {
            let (code, length) = entry
            var current = 0
            for i in stride(from: Int(length) - 1, through: 0, by: -1) {
                let bit = Int((code >> UInt32(i)) & 1)
                if nodes[current].child[bit] == -1 {
                    nodes[current].child[bit] = nodes.count
                    nodes.append(Node())
                }
                current = nodes[current].child[bit]
            }
            nodes[current].symbol = symbol
        }
        return nodes
    }()

    static func decode(_ bytes: [UInt8]) throws -> [UInt8] {
        var out: [UInt8] = []
        var node = 0
        var pendingBits = 0        // 当前未成符号的位数
        var pendingAllOnes = true  // 未成符号的位是否全 1（合法填充）
        for byte in bytes {
            for shift in stride(from: 7, through: 0, by: -1) {
                let bit = Int((byte >> UInt8(shift)) & 1)
                let next = tree[node].child[bit]
                guard next != -1 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "HPACK Huffman 编码非法")
                }
                node = next
                pendingBits += 1
                if bit == 0 { pendingAllOnes = false }
                if tree[node].symbol >= 0 {
                    guard tree[node].symbol != 256 else {
                        throw Upstream.UpstreamError.handshakeFailed(
                            "HPACK Huffman 出现 EOS 符号")
                    }
                    out.append(UInt8(tree[node].symbol))
                    node = 0
                    pendingBits = 0
                    pendingAllOnes = true
                }
            }
        }
        // 尾部填充须为不超过 7 位的全 1（EOS 前缀）。
        guard node == 0 || (pendingAllOnes && pendingBits <= 7) else {
            throw Upstream.UpstreamError.handshakeFailed(
                "HPACK Huffman 填充非法")
        }
        return out
    }
}

// MARK: - gRPC gun 流（HTTP/2 单 stream 双向）

final class GRPCStream: ByteStream, @unchecked Sendable {
    private static let streamID: UInt32 = 1
    private static let initialWindow = 1024 * 1024

    private let base: any ByteStream
    private let multiMode: Bool
    private let compression: Bool
    private let lock = NSLock()
    private let hpackDecoder = HPACKDecoder()

    // 发送状态
    private let sendMutex = AsyncMutex()
    private var pendingSend = Data()       // 已帧化、待窗口的 DATA 载荷
    private var sendWindowConnection = 65535
    private var sendWindowStream = 65535
    private var peerMaxFrameSize = 16384
    private var peerInitialWindow = 65535
    private var sendWaiters: [CheckedContinuation<Void, Error>] = []
    private var localEnded = false
    private var endStreamQueued = false

    // 接收状态
    private var wireBuffer: [UInt8] = []
    private var grpcBuffer: [UInt8] = []   // DATA 载荷拼接，待切 gRPC 消息
    private var plainBuffer = Data()       // Hunk 数据，待交付
    private var receiveWaiters: [CheckedContinuation<Data?, Error>] = []
    private var headerBlockBuffer: [UInt8]?
    private var headerBlockEndStream = false
    private var remoteEnded = false
    private var terminalError: Error?
    private var cancelled = false
    private var readerTask: Task<Void, Never>?

    /// 建立 gRPC 流：发送连接前言 + SETTINGS + HEADERS。
    /// 不等待响应头（gun 服务端可能等首个 Hunk 才回头），
    /// :status / grpc-status 在接收路径校验并报错。
    static func connect(base: any ByteStream, authority: String,
                        serviceName: String, useTLS: Bool) async throws
        -> GRPCStream {
        try await connect(base: base, authority: authority,
                          config: GRPCConfig.Parsed(
                            path: "/\(serviceName)/Tun",
                            multiMode: false, compression: false),
                          useTLS: useTLS)
    }

    static func connect(base: any ByteStream, authority: String,
                        config: GRPCConfig.Parsed,
                        useTLS: Bool) async throws -> GRPCStream {
        let stream = GRPCStream(base: base, multiMode: config.multiMode,
                                compression: config.compression)
        var preface = Data("PRI * HTTP/2.0\r\n\r\nSM\r\n\r\n".utf8)
        // SETTINGS：HEADER_TABLE_SIZE=4096、INITIAL_WINDOW_SIZE=1MiB、
        // MAX_FRAME_SIZE=256KiB
        var settings = Data()
        settings += Self.setting(id: 0x1, value: 4096)
        // INITIAL_WINDOW_SIZE 的 SETTINGS id 是 0x4（0x3 是
        // MAX_CONCURRENT_STREAMS，写错会让对端按默认 64KiB
        // 窗口发数据、且误读并发上限）。
        settings += Self.setting(id: 0x4, value: UInt32(Self.initialWindow))
        settings += Self.setting(id: 0x5, value: 262144)
        preface += Self.frame(type: 0x4, flags: 0, streamID: 0,
                              payload: settings)
        // 连接级窗口补到 1 MiB
        preface += Self.windowUpdateFrame(
            streamID: 0, increment: UInt32(Self.initialWindow - 65535))
        let headerBlock = HPACKEncoder.encodeRequestHeaders(
            authority: authority, path: config.path,
            scheme: useTLS ? "https" : "http",
            compression: config.compression)
        // HEADERS：END_HEADERS，不 END_STREAM（双向流）
        preface += Self.frame(type: 0x1, flags: 0x4,
                              streamID: Self.streamID, payload: headerBlock)
        do {
            try await base.send(preface)
        } catch {
            base.cancel()
            throw error
        }
        stream.startReader()
        return stream
    }

    private init(base: any ByteStream, multiMode: Bool = false,
                 compression: Bool = false) {
        self.base = base
        self.multiMode = multiMode
        self.compression = compression
    }

    private static func setting(id: UInt16, value: UInt32) -> Data {
        Data([UInt8(id >> 8), UInt8(id & 0xFF),
              UInt8(value >> 24), UInt8((value >> 16) & 0xFF),
              UInt8((value >> 8) & 0xFF), UInt8(value & 0xFF)])
    }

    static func frame(type: UInt8, flags: UInt8, streamID: UInt32,
                      payload: Data) -> Data {
        var out = Data([UInt8((payload.count >> 16) & 0xFF),
                        UInt8((payload.count >> 8) & 0xFF),
                        UInt8(payload.count & 0xFF),
                        type, flags,
                        UInt8((streamID >> 24) & 0x7F),
                        UInt8((streamID >> 16) & 0xFF),
                        UInt8((streamID >> 8) & 0xFF),
                        UInt8(streamID & 0xFF)])
        out += payload
        return out
    }

    private static func windowUpdateFrame(streamID: UInt32,
                                          increment: UInt32) -> Data {
        frame(type: 0x8, flags: 0, streamID: streamID,
              payload: Data([UInt8((increment >> 24) & 0x7F),
                             UInt8((increment >> 16) & 0xFF),
                             UInt8((increment >> 8) & 0xFF),
                             UInt8(increment & 0xFF)]))
    }

    // MARK: gRPC 消息帧（Hunk protobuf）

    /// 一个 Hunk/MultiHunk 消息：5 字节 gRPC 前缀 +
    /// protobuf field 1 (bytes，multi 时 repeated 多块)；
    /// compression 时消息体 gzip 且 compressed flag=1。
    static func encodeHunk(_ data: Data) -> Data {
        encodeHunks([data], compression: false)
    }

    static func encodeHunks(_ chunks: [Data],
                            compression: Bool) -> Data {
        var message = Data()
        for chunk in chunks {
            message.append(0x0A)   // field 1, wire type 2
            message += varint(UInt64(chunk.count))
            message += chunk
        }
        var flag: UInt8 = 0
        if compression, let zipped = gzip(message) {
            message = zipped
            flag = 1
        }
        var out = Data([flag,
                        UInt8((message.count >> 24) & 0xFF),
                        UInt8((message.count >> 16) & 0xFF),
                        UInt8((message.count >> 8) & 0xFF),
                        UInt8(message.count & 0xFF)])
        out += message
        return out
    }

    /// gzip 压缩（Compression 框架 raw DEFLATE + gzip 头尾）。
    static func gzip(_ data: Data) -> Data? {
        #if canImport(Compression)
        let capacity = data.count + 1024
        var deflated = Data(count: capacity)
        let written = deflated.withUnsafeMutableBytes { dst -> Int in
            guard let dstBase = dst.baseAddress else { return 0 }
            return data.withUnsafeBytes { src -> Int in
                guard let srcBase = src.baseAddress else { return 0 }
                return compression_encode_buffer(
                    dstBase.assumingMemoryBound(to: UInt8.self),
                    capacity,
                    srcBase.assumingMemoryBound(to: UInt8.self),
                    data.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written > 0 else { return nil }
        deflated.count = written
        var out = Data([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF])
        out += deflated
        let crc = crc32([UInt8](data))
        for i in 0..<4 {
            out.append(UInt8((crc >> UInt32(i * 8)) & 0xFF))
        }
        let size = UInt32(truncatingIfNeeded: data.count)
        for i in 0..<4 {
            out.append(UInt8((size >> UInt32(i * 8)) & 0xFF))
        }
        return out
        #else
        return nil
        #endif
    }

    /// gzip 解压（剥头尾 + raw DEFLATE 解码，校验 ISIZE）。
    static func gunzip(_ data: Data) -> Data? {
        let bytes = [UInt8](data)
        guard bytes.count > 18, bytes[0] == 0x1F, bytes[1] == 0x8B,
              bytes[2] == 8 else { return nil }
        let flags = bytes[3]
        var offset = 10
        if flags & 0x04 != 0 {
            guard offset + 2 <= bytes.count else { return nil }
            let xlen = Int(bytes[offset]) | Int(bytes[offset + 1]) << 8
            offset += 2 + xlen
        }
        if flags & 0x08 != 0 {
            while offset < bytes.count, bytes[offset] != 0 {
                offset += 1
            }
            offset += 1
        }
        if flags & 0x10 != 0 {
            while offset < bytes.count, bytes[offset] != 0 {
                offset += 1
            }
            offset += 1
        }
        if flags & 0x02 != 0 { offset += 2 }
        guard offset < bytes.count - 8 else { return nil }
        let deflate = Data(bytes[offset..<(bytes.count - 8)])
        let isize = Int(bytes[bytes.count - 4])
            | Int(bytes[bytes.count - 3]) << 8
            | Int(bytes[bytes.count - 2]) << 16
            | Int(bytes[bytes.count - 1]) << 24
        guard isize > 0, isize <= 64 * 1024 * 1024 else { return nil }
        #if canImport(Compression)
        var output = Data(count: isize)
        let decoded = output.withUnsafeMutableBytes { dst -> Int in
            guard let dstBase = dst.baseAddress else { return 0 }
            return deflate.withUnsafeBytes { src -> Int in
                guard let srcBase = src.baseAddress else { return 0 }
                return compression_decode_buffer(
                    dstBase.assumingMemoryBound(to: UInt8.self), isize,
                    srcBase.assumingMemoryBound(to: UInt8.self),
                    deflate.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard decoded == isize else { return nil }
        return output
        #else
        return nil
        #endif
    }

    static func crc32(_ bytes: [UInt8]) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        for byte in bytes {
            crc ^= UInt32(byte)
            for _ in 0..<8 {
                crc = (crc >> 1)
                    ^ (0xEDB8_8320 & (0 &- (crc & 1)))
            }
        }
        return crc ^ 0xFFFF_FFFF
    }

    private static func varint(_ value: UInt64) -> Data {
        var value = value
        var out = Data()
        repeat {
            var byte = UInt8(value & 0x7F)
            value >>= 7
            if value != 0 { byte |= 0x80 }
            out.append(byte)
        } while value != 0
        return out
    }

    /// 解析一个 Hunk protobuf 消息，返回 data 字段内容。
    static func decodeHunk(_ message: Data) throws -> Data {
        let bytes = [UInt8](message)
        var index = 0
        var result = Data()
        func readVarint() throws -> UInt64 {
            var value: UInt64 = 0
            var shift: UInt64 = 0
            while true {
                guard index < bytes.count else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "gRPC Hunk protobuf 截断")
                }
                let byte = bytes[index]
                index += 1
                value |= UInt64(byte & 0x7F) << shift
                shift += 7
                if byte & 0x80 == 0 { break }
                guard shift <= 63 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "gRPC Hunk varint 过长")
                }
            }
            return value
        }
        while index < bytes.count {
            let tag = try readVarint()
            let field = tag >> 3
            switch tag & 0x7 {
            case 2:   // length-delimited
                let length = try readVarint()
                guard length <= UInt64(bytes.count - index) else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "gRPC Hunk 字段截断")
                }
                if field == 1 {
                    result += Data(bytes[index..<(index + Int(length))])
                }
                index += Int(length)
            case 0:
                _ = try readVarint()
            case 1:
                guard index + 8 <= bytes.count else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "gRPC Hunk 字段截断")
                }
                index += 8
            case 5:
                guard index + 4 <= bytes.count else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "gRPC Hunk 字段截断")
                }
                index += 4
            default:
                throw Upstream.UpstreamError.handshakeFailed(
                    "gRPC Hunk 未知 wire type：\(tag & 0x7)")
            }
        }
        return result
    }

    // MARK: 发送

    func send(_ data: Data) async throws {
        if data.isEmpty { return }
        let data = Data(data)
        try await sendMutex.withLock { [self] in
            // 大块切块（单块上限 64 KiB）；multiMode 合并为
            // 一条 MultiHunk 消息多块，gun 每块一条消息。
            var chunks: [Data] = []
            var offset = 0
            while offset < data.count {
                let n = min(64 * 1024, data.count - offset)
                chunks.append(Data(data[offset..<(offset + n)]))
                offset += n
            }
            var framed = Data()
            if multiMode {
                framed = Self.encodeHunks(chunks,
                                          compression: compression)
            } else {
                for chunk in chunks {
                    framed += Self.encodeHunks(
                        [chunk], compression: compression)
                }
            }
            try await enqueueAndFlush(framed)
        }
    }

    /// 把已帧化字节入队并按窗口尽量发出；窗口不足时挂起等
    /// WINDOW_UPDATE（reader 任务推进），全部发出才返回。
    private func enqueueAndFlush(_ framed: Data) async throws {
        try withStateLock {
            if let terminalError { throw terminalError }
            if cancelled {
                throw Upstream.UpstreamError.handshakeFailed("gRPC 流已取消")
            }
            if localEnded {
                throw Upstream.UpstreamError.handshakeFailed(
                    "gRPC 流已半关闭，不能再发送")
            }
            pendingSend += framed
        }
        while true {
            let chunk = withStateLock { () -> Data? in
                let allowed = min(sendWindowConnection, sendWindowStream,
                                  peerMaxFrameSize, pendingSend.count)
                guard allowed > 0 else { return nil }
                let out = Data(pendingSend.prefix(allowed))
                pendingSend = Data(pendingSend.dropFirst(allowed))
                sendWindowConnection -= allowed
                sendWindowStream -= allowed
                return out
            }
            if let chunk {
                try await base.send(Self.frame(
                    type: 0x0, flags: 0, streamID: Self.streamID,
                    payload: chunk))
                continue
            }
            let done: Bool = withStateLock { pendingSend.isEmpty }
            if done { return }
            // 等窗口更新或终止
            try await withCheckedThrowingContinuation {
                (cont: CheckedContinuation<Void, Error>) in
                let immediate: Result<Void, Error>? = withStateLock {
                    if let terminalError { return .failure(terminalError) }
                    if cancelled {
                        return .failure(Upstream.UpstreamError
                            .handshakeFailed("gRPC 流已取消"))
                    }
                    if pendingSend.isEmpty { return .success(()) }
                    if min(sendWindowConnection, sendWindowStream) > 0 {
                        return .success(())
                    }
                    sendWaiters.append(cont)
                    return nil
                }
                if let immediate { cont.resume(with: immediate) }
            }
        }
    }

    func closeWrite() async {
        try? await sendMutex.withLock { [self] in
            let shouldSend: Bool = withStateLock {
                if localEnded || cancelled { return false }
                localEnded = true
                return true
            }
            guard shouldSend else { return }
            // 先把待发数据按窗口发完（窗口不足时 reader 仍在推进；
            // 这里直接等待 enqueue 逻辑完成太复杂，改为轮询等待
            // pendingSend 清空或终止——closeWrite 调用方不在热路径）。
            while true {
                let state: (pending: Int, terminal: Bool) = withStateLock {
                    (pendingSend.count, terminalError != nil || cancelled)
                }
                if state.pending == 0 || state.terminal { break }
                // 主动推进一次 flush（不等待）
                let chunk = withStateLock { () -> Data? in
                    let allowed = min(sendWindowConnection, sendWindowStream,
                                      peerMaxFrameSize, pendingSend.count)
                    guard allowed > 0 else { return nil }
                    let out = Data(pendingSend.prefix(allowed))
                    pendingSend = Data(pendingSend.dropFirst(allowed))
                    sendWindowConnection -= allowed
                    sendWindowStream -= allowed
                    return out
                }
                if let chunk {
                    try? await base.send(Self.frame(
                        type: 0x0, flags: 0, streamID: Self.streamID,
                        payload: chunk))
                } else {
                    try? await Task.sleep(nanoseconds: 10_000_000)
                }
            }
            let alreadyQueued: Bool = withStateLock {
                defer { endStreamQueued = true }
                return endStreamQueued
            }
            if !alreadyQueued {
                try? await base.send(Self.frame(
                    type: 0x0, flags: 0x1, streamID: Self.streamID,
                    payload: Data()))
            }
        }
    }

    // MARK: 接收

    func receive() async throws -> Data? {
        try await withCheckedThrowingContinuation {
            (cont: CheckedContinuation<Data?, Error>) in
            let immediate: Result<Data?, Error>? = withStateLock {
                if !plainBuffer.isEmpty {
                    let out = plainBuffer
                    plainBuffer = Data()
                    return .success(out)
                }
                if let terminalError { return .failure(terminalError) }
                if remoteEnded || cancelled { return .success(nil) }
                receiveWaiters.append(cont)
                return nil
            }
            if let immediate { cont.resume(with: immediate) }
        }
    }

    func cancel() {
        let waiters: ([CheckedContinuation<Data?, Error>],
                      [CheckedContinuation<Void, Error>]) = withStateLock {
            if cancelled { return ([], []) }
            cancelled = true
            let r = receiveWaiters
            let s = sendWaiters
            receiveWaiters = []
            sendWaiters = []
            return (r, s)
        }
        readerTask?.cancel()
        base.cancel()
        for waiter in waiters.0 { waiter.resume(returning: nil) }
        for waiter in waiters.1 {
            waiter.resume(throwing: Upstream.UpstreamError
                .handshakeFailed("gRPC 流已取消"))
        }
    }

    private func withStateLock<T>(_ body: () throws -> T) rethrows -> T {
        lock.lock()
        defer { lock.unlock() }
        return try body()
    }

    /// 唤醒等待者（状态变化后调用）。
    private func wakeWaiters() {
        let actions: ([(CheckedContinuation<Data?, Error>, Result<Data?, Error>)],
                      [(CheckedContinuation<Void, Error>, Result<Void, Error>)])
            = withStateLock {
            var receiveActions:
                [(CheckedContinuation<Data?, Error>, Result<Data?, Error>)] = []
            while !receiveWaiters.isEmpty {
                if !plainBuffer.isEmpty {
                    let out = plainBuffer
                    plainBuffer = Data()
                    receiveActions.append((receiveWaiters.removeFirst(),
                                           .success(out)))
                } else if let terminalError {
                    receiveActions.append((receiveWaiters.removeFirst(),
                                           .failure(terminalError)))
                } else if remoteEnded || cancelled {
                    receiveActions.append((receiveWaiters.removeFirst(),
                                           .success(nil)))
                } else {
                    break
                }
            }
            var sendActions:
                [(CheckedContinuation<Void, Error>, Result<Void, Error>)] = []
            if !sendWaiters.isEmpty {
                if let terminalError {
                    sendActions = sendWaiters.map { ($0, .failure(terminalError)) }
                    sendWaiters = []
                } else if cancelled {
                    sendActions = sendWaiters.map {
                        ($0, .failure(Upstream.UpstreamError
                            .handshakeFailed("gRPC 流已取消")))
                    }
                    sendWaiters = []
                } else if pendingSend.isEmpty
                    || min(sendWindowConnection, sendWindowStream) > 0 {
                    sendActions = sendWaiters.map { ($0, .success(())) }
                    sendWaiters = []
                }
            }
            return (receiveActions, sendActions)
        }
        for (cont, result) in actions.0 { cont.resume(with: result) }
        for (cont, result) in actions.1 { cont.resume(with: result) }
    }

    private func setTerminalError(_ error: Error) {
        withStateLock {
            if terminalError == nil { terminalError = error }
        }
        wakeWaiters()
    }

    // MARK: Reader 任务（帧解析）

    private func startReader() {
        readerTask = Task { [weak self] in
            guard let self else { return }
            await self.readerLoop()
        }
    }

    private func readerLoop() async {
        do {
            while true {
                // 凑齐 9 字节帧头
                while withStateLock({ wireBuffer.count }) < 9 {
                    guard let chunk = try await base.receive() else {
                        handleBaseEOF()
                        return
                    }
                    withStateLock { wireBuffer += [UInt8](chunk) }
                }
                let header: [UInt8] = withStateLock {
                    Array(wireBuffer.prefix(9))
                }
                let length = (Int(header[0]) << 16) | (Int(header[1]) << 8)
                    | Int(header[2])
                guard length <= 16 * 1024 * 1024 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "HTTP/2 帧过大：\(length)")
                }
                while withStateLock({ wireBuffer.count }) < 9 + length {
                    guard let chunk = try await base.receive() else {
                        throw Upstream.UpstreamError.handshakeFailed(
                            "HTTP/2 帧被截断")
                    }
                    withStateLock { wireBuffer += [UInt8](chunk) }
                }
                let payload: Data = withStateLock {
                    let out = Data(wireBuffer[9..<(9 + length)])
                    wireBuffer.removeFirst(9 + length)
                    return out
                }
                let type = header[3]
                let flags = header[4]
                let frameStreamID = (UInt32(header[5] & 0x7F) << 24)
                    | (UInt32(header[6]) << 16) | (UInt32(header[7]) << 8)
                    | UInt32(header[8])
                try await handleFrame(type: type, flags: flags,
                                      streamID: frameStreamID,
                                      payload: payload)
                if withStateLock({ cancelled }) { return }
            }
        } catch {
            if !withStateLock({ cancelled }) {
                setTerminalError(error)
            }
        }
    }

    private func handleBaseEOF() {
        withStateLock {
            if !remoteEnded, terminalError == nil {
                // 对端直接关闭 TCP：已收到 END_STREAM 时为正常，
                // 否则也按 EOF 交付（上层结束连接），不报错。
                remoteEnded = true
            }
        }
        wakeWaiters()
    }

    private func handleFrame(type: UInt8, flags: UInt8, streamID: UInt32,
                             payload: Data) async throws {
        switch type {
        case 0x0:   // DATA
            guard streamID == Self.streamID else { return }
            var data = payload
            if flags & 0x8 != 0 {   // PADDED
                guard let padLength = data.first,
                      data.count >= 1 + Int(padLength) else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "HTTP/2 DATA padding 非法")
                }
                data = Data(data.dropFirst(1).dropLast(Int(padLength)))
            }
            let consumed = payload.count
            if !data.isEmpty {
                try withStateLock {
                    grpcBuffer += [UInt8](data)
                    try drainGRPCMessagesLocked()
                }
            }
            if flags & 0x1 != 0 {   // END_STREAM
                withStateLock { remoteEnded = true }
            }
            // 补回流控窗口（连接 + 流）
            if consumed > 0 {
                try? await base.send(Self.windowUpdateFrame(
                    streamID: 0, increment: UInt32(consumed)))
                try? await base.send(Self.windowUpdateFrame(
                    streamID: Self.streamID, increment: UInt32(consumed)))
            }
            wakeWaiters()

        case 0x1, 0x9:   // HEADERS / CONTINUATION
            guard streamID == Self.streamID else { return }
            var block = payload
            if type == 0x1 {
                if flags & 0x8 != 0 {   // PADDED
                    guard let padLength = block.first,
                          block.count >= 1 + Int(padLength) else {
                        throw Upstream.UpstreamError.handshakeFailed(
                            "HTTP/2 HEADERS padding 非法")
                    }
                    block = Data(block.dropFirst(1).dropLast(Int(padLength)))
                }
                if flags & 0x20 != 0 {   // PRIORITY：5 字节流依赖
                    guard block.count >= 5 else {
                        throw Upstream.UpstreamError.handshakeFailed(
                            "HTTP/2 HEADERS priority 截断")
                    }
                    block = Data(block.dropFirst(5))
                }
                withStateLock {
                    headerBlockBuffer = [UInt8](block)
                    headerBlockEndStream = flags & 0x1 != 0
                }
            } else {
                withStateLock {
                    if headerBlockBuffer == nil { headerBlockBuffer = [] }
                    headerBlockBuffer! += [UInt8](block)
                }
            }
            if flags & 0x4 != 0 {   // END_HEADERS
                let (blockBytes, endStream): ([UInt8], Bool) = withStateLock {
                    defer { headerBlockBuffer = nil }
                    return (headerBlockBuffer ?? [], headerBlockEndStream)
                }
                let fields = try hpackDecoder.decode(Data(blockBytes))
                try handleHeaderFields(fields, endStream: endStream)
            }

        case 0x3:   // RST_STREAM
            if streamID == Self.streamID {
                let code = payload.count >= 4
                    ? payload.reduce(UInt32(0)) { ($0 << 8) | UInt32($1) }
                    : 0
                throw Upstream.UpstreamError.handshakeFailed(
                    "HTTP/2 RST_STREAM（错误码 \(code)）")
            }

        case 0x4:   // SETTINGS
            if flags & 0x1 == 0 {   // 非 ACK：应用并回 ACK
                guard payload.count % 6 == 0 else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "HTTP/2 SETTINGS 长度非法")
                }
                let bytes = [UInt8](payload)
                for offset in stride(from: 0, to: bytes.count, by: 6) {
                    let id = (UInt16(bytes[offset]) << 8)
                        | UInt16(bytes[offset + 1])
                    let value = (UInt32(bytes[offset + 2]) << 24)
                        | (UInt32(bytes[offset + 3]) << 16)
                        | (UInt32(bytes[offset + 4]) << 8)
                        | UInt32(bytes[offset + 5])
                    switch id {
                    case 0x3:   // INITIAL_WINDOW_SIZE
                        guard value <= 0x7FFF_FFFF else {
                            throw Upstream.UpstreamError.handshakeFailed(
                                "HTTP/2 INITIAL_WINDOW_SIZE 非法")
                        }
                        withStateLock {
                            sendWindowStream += Int(value) - peerInitialWindow
                            peerInitialWindow = Int(value)
                        }
                    case 0x5:   // MAX_FRAME_SIZE
                        if (16384...16777215).contains(Int(value)) {
                            withStateLock { peerMaxFrameSize = Int(value) }
                        }
                    default:
                        break
                    }
                }
                try? await base.send(Self.frame(
                    type: 0x4, flags: 0x1, streamID: 0, payload: Data()))
                wakeWaiters()
            }

        case 0x6:   // PING
            if flags & 0x1 == 0 {
                try? await base.send(Self.frame(
                    type: 0x6, flags: 0x1, streamID: 0, payload: payload))
            }

        case 0x7:   // GOAWAY
            let code: UInt32 = payload.count >= 8
                ? [UInt8](payload)[4..<8].reduce(UInt32(0)) {
                    ($0 << 8) | UInt32($1)
                }
                : 0
            if code != 0 {
                throw Upstream.UpstreamError.handshakeFailed(
                    "HTTP/2 GOAWAY（错误码 \(code)）")
            }
            withStateLock { remoteEnded = true }
            wakeWaiters()

        case 0x8:   // WINDOW_UPDATE
            guard payload.count == 4 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "HTTP/2 WINDOW_UPDATE 长度非法")
            }
            let increment = payload.reduce(UInt32(0)) {
                ($0 << 8) | UInt32($1)
            } & 0x7FFF_FFFF
            guard increment > 0 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "HTTP/2 WINDOW_UPDATE 增量为 0")
            }
            withStateLock {
                if streamID == 0 {
                    sendWindowConnection += Int(increment)
                } else if streamID == Self.streamID {
                    sendWindowStream += Int(increment)
                }
            }
            wakeWaiters()

        case 0x5:   // PUSH_PROMISE：客户端不接受 server push
            throw Upstream.UpstreamError.handshakeFailed(
                "HTTP/2 PUSH_PROMISE 不支持")

        default:
            // 未知帧类型按 RFC 忽略
            break
        }
    }

    /// 处理响应头 / trailers：校验 :status 与 grpc-status。
    private func handleHeaderFields(
        _ fields: [(name: String, value: String)], endStream: Bool) throws {
        for field in fields {
            switch field.name.lowercased() {
            case ":status":
                guard field.value == "200" else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "gRPC HTTP 状态 \(field.value)（服务端可能不支持 gRPC 传输或路径错误）")
                }
            case "grpc-status":
                if field.value != "0" {
                    let message = fields.first {
                        $0.name.lowercased() == "grpc-message"
                    }?.value.removingPercentEncoding ?? ""
                    throw Upstream.UpstreamError.handshakeFailed(
                        "gRPC 状态 \(field.value)\(message.isEmpty ? "" : "：\(message)")")
                }
            default:
                break
            }
        }
        if endStream {
            withStateLock { remoteEnded = true }
            wakeWaiters()
        }
    }

    /// 从 grpcBuffer 切出完整 gRPC 消息，Hunk 数据入 plainBuffer。
    /// 调用方须持有 lock。
    private func drainGRPCMessagesLocked() throws {
        while grpcBuffer.count >= 5 {
            let compressed = grpcBuffer[0]
            guard compressed <= 1 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "gRPC compressed flag 非法：\(compressed)")
            }
            let length = (Int(grpcBuffer[1]) << 24)
                | (Int(grpcBuffer[2]) << 16) | (Int(grpcBuffer[3]) << 8)
                | Int(grpcBuffer[4])
            guard length <= 16 * 1024 * 1024 else {
                throw Upstream.UpstreamError.handshakeFailed(
                    "gRPC 消息过大：\(length)")
            }
            guard grpcBuffer.count >= 5 + length else { return }
            var message = Data(grpcBuffer[5..<(5 + length)])
            grpcBuffer.removeFirst(5 + length)
            if compressed == 1 {
                guard let unzipped = Self.gunzip(message) else {
                    throw Upstream.UpstreamError.handshakeFailed(
                        "gRPC gzip 消息解压失败")
                }
                message = unzipped
            }
            // Hunk 与 MultiHunk 同为 field 1 repeated，
            // decodeHunk 拼接全部块。
            plainBuffer += try Self.decodeHunk(message)
        }
    }
}
