import Foundation
#if canImport(Compression)
import Compression
#endif

/// HTTP Content-Encoding 编解码（MITM / 明文 HTTP
/// 缓冲路径共用）：Body Rewrite 与脚本看到压缩
/// body 前先解码，改完按原编码回写（脚本改掉/
/// 删除 Content-Encoding 头则尊重脚本、按其声明
/// 原样发送；回编码失败回退 identity 并剥头）。
///
/// 支持：gzip / x-gzip、deflate（zlib 包装与
/// raw DEFLATE 两种都认，回写用 zlib 包装，
/// RFC 9110 的 deflate 本义）、br（Brotli）与
/// zstd、identity（不处理）。
/// br/zstd：iOS Compression/Foundation 无公开
/// API，经 Rust content-coding crate 纯 Rust
/// 编解码（brotli 7 + ruzstd，见
/// rust/content-coding）。Rust 静态库只链接进
/// Tunnel（任一 Rust 开关开启即编入）；主 App/
/// 两开关都关的构建无编解码器，br/zstd 保持
/// 透传。回写：body 未改时原样回写原始压缩
/// 字节（不重压缩、不耗 CPU）；改了按原编码
/// 重新压缩（br q4/lgwin21、zstd Fastest，输入
/// 上限 4MiB、输出上限明文+1/16+4KiB，膨胀超界
/// 不如 identity 省流量）；编码失败/超上限回退
/// identity 并剥 Content-Encoding；
/// Content-Length 始终按最终发送 body 修正。
/// 不支持（如实标注，不假装）：多重编码
/// （如 "gzip, br"）、未知编码、zstd 窗口
/// >8MiB（RFC 9659 上限）或带 dictionary ID、
/// brotli large-window 扩展。此类 body 原样
/// 交给改写/脚本（多半非 UTF-8 而不生效），
/// 调用方记限频日志提示。
///
/// 内存：解码输出上限由调用方给（与收集 cap
/// 同口径），超限不解码（防 zip bomb 撑爆隧道
/// 约 50MB）；gzip 先看 ISIZE 快速拒绝，zstd
/// 先校验帧头窗口/content size，br 窗口
/// ≤24（环形缓冲 ≤16MiB）。
public enum HTTPContentCoding {

    public enum Coding: String, Equatable, Sendable {
        case gzip
        case deflate
        case br
        case zstd
    }

    /// 本进程是否链接了 Rust br/zstd 编解码器：
    /// Tunnel 任一 Rust 开关开启时静态库编入
    /// content-coding 且 Swift 标记开启；主 App
    /// 不链接静态库，为 false（br/zstd 透传）。
    #if TUN2SOCKS_ENABLED || RUST_PROTOCOLS_ENABLED
    public static let isRustDecoderCompiledIn = true
    #else
    public static let isRustDecoderCompiledIn = false
    #endif

    /// 一次成功解码的结果：明文 body + 原编码。
    /// body 保留解码原文供回写时判是否被改
    /// （ETag 失效判定）；originalEncoded 仅
    /// br/zstd 且压缩后不大于明文时保留原始
    /// 压缩字节，body 未改时原样回写（免重压缩），
    /// 否则为 nil。
    public struct Decoded: Equatable, Sendable {
        public let body: Data
        public let coding: Coding
        public let originalEncoded: Data?
        public init(body: Data, coding: Coding,
                    originalEncoded: Data? = nil) {
            self.body = body
            self.coding = coding
            self.originalEncoded = originalEncoded
        }
    }

    /// 头里声明的编码 token 列表（小写、去空）。
    public static func declaredCodings(
        headers: [(name: String, value: String)]) -> [String] {
        headers
            .filter {
                $0.name.lowercased() == "content-encoding"
            }
            .flatMap { $0.value.split(separator: ",") }
            .map {
                $0.trimmingCharacters(in: .whitespaces)
                    .lowercased()
            }
            .filter { !$0.isEmpty && $0 != "identity" }
    }

    /// 是否声明了本实现解不了的编码（多重/未知
    /// 编码，或 br/zstd 但本进程未编入 Rust
    /// 解码器）。注意：编码受支持但本次解码失败
    /// （窗口超限/带字典/损坏/超上限）不在此列，
    /// 调用方日志用 hasDeclaredCoding 覆盖。
    public static func hasUnsupportedCoding(
        headers: [(name: String, value: String)]) -> Bool {
        let codings = declaredCodings(headers: headers)
        guard codings.count == 1 else {
            return !codings.isEmpty
        }
        switch codings[0] {
        case "gzip", "x-gzip", "deflate":
            return false
        case "br", "zstd":
            return !isRustDecoderCompiledIn
        default:
            return true
        }
    }

    /// 是否声明了任何非 identity 编码。decode
    /// 返回 nil 且此项为真时，说明声明了编码却
    /// 没解成（不支持/窗口超限/带字典/损坏/
    /// 超上限/解码器未编入），调用方据此记限频
    /// 日志并透传压缩原文。
    public static func hasDeclaredCoding(
        headers: [(name: String, value: String)]) -> Bool {
        !declaredCodings(headers: headers).isEmpty
    }

    /// 按 Content-Encoding 解码；无编码/identity/
    /// 不支持/解码失败/超上限返回 nil（调用方
    /// 原样使用压缩 body，行为同旧版）。
    public static func decode(
        body: Data,
        headers: [(name: String, value: String)],
        maxDecodedBytes: Int) -> Decoded? {
        let codings = declaredCodings(headers: headers)
        guard codings.count == 1, !body.isEmpty,
              maxDecodedBytes > 0 else { return nil }
        let coding: Coding
        switch codings[0] {
        case "gzip", "x-gzip": coding = .gzip
        case "deflate": coding = .deflate
        case "br": coding = .br
        case "zstd": coding = .zstd
        default: return nil
        }
        let decoded: Data?
        switch coding {
        case .gzip:
            decoded = gunzip(body, maxBytes: maxDecodedBytes)
        case .deflate:
            decoded = inflate(body, maxBytes: maxDecodedBytes)
        case .br, .zstd:
            decoded = rustDecode(
                coding: coding, body: body,
                maxDecodedBytes: maxDecodedBytes)
        }
        guard let decoded else { return nil }
        // br/zstd：压缩后不大于明文时保留原始字节
        // 供未改回写原样发送（免重压缩 CPU）；
        // 不可压缩的 body 不保留（多占一份内存），
        // 未改也走重新压缩。
        let originalEncoded: Data? =
            (coding == .br || coding == .zstd)
                && body.count <= decoded.count ? body : nil
        return Decoded(body: decoded, coding: coding,
                       originalEncoded: originalEncoded)
    }

    /// 改写/脚本后的回写：headers 仍声明原编码时
    /// 按原编码重新压缩（gzip/deflate/br/zstd）；
    /// br/zstd body 未改且保留了原始压缩字节时
    /// 原样回写免重压缩。编码失败/超上限回退
    /// identity 并剥 Content-Encoding。脚本已改/
    /// 删该头则原样返回 body（脚本对编码负责）。
    /// body 与解码原文不同时移除 ETag/Content-MD5
    /// （校验值已失效）。headers 里已有
    /// Content-Length 时按最终发送 body 修正
    /// （无此头不新增，组帧由调用方负责）。
    /// 返回最终要发送的 body，headers 就地修正。
    public static func reencode(
        body: Data, decoded: Decoded,
        headers: inout [(name: String, value: String)])
        -> Data {
        if body != decoded.body {
            headers.removeAll {
                ["etag", "content-md5"].contains(
                    $0.name.lowercased())
            }
        }
        let declared = declaredCodings(headers: headers)
        let stillDeclared = declared.count == 1
            && (declared[0] == decoded.coding.rawValue
                || (decoded.coding == .gzip
                    && declared[0] == "x-gzip"))
        guard stillDeclared else {
            return finalize(body, headers: &headers)
        }
        if body.isEmpty {
            // 空 body 不必压缩：剥头按 identity 发，
            // 避免某些客户端对空压缩体的兼容问题。
            headers.removeAll {
                $0.name.lowercased() == "content-encoding"
            }
            return finalize(body, headers: &headers)
        }
        // br/zstd 未改且保留了原始字节：原样回写，
        // 不重压缩、不耗 CPU，ETag 等校验头继续有效。
        if body == decoded.body,
           let original = decoded.originalEncoded {
            return finalize(original, headers: &headers)
        }
        switch decoded.coding {
        case .gzip, .deflate:
            let encoded = decoded.coding == .gzip
                ? gzip(body) : deflate(body)
            guard let encoded else {
                headers.removeAll {
                    $0.name.lowercased() == "content-encoding"
                }
                return finalize(body, headers: &headers)
            }
            return finalize(encoded, headers: &headers)
        case .br, .zstd:
            // 按原 Content-Encoding 重新压缩，头不变；
            // 编码失败/输入超 4MiB/输出膨胀超界回退
            // identity 并剥头（脚本若需 identity 也可
            // 自行删头，上面 stillDeclared 分支尊重）。
            guard let encoded = rustEncode(
                coding: decoded.coding, body: body) else {
                headers.removeAll {
                    $0.name.lowercased() == "content-encoding"
                }
                return finalize(body, headers: &headers)
            }
            return finalize(encoded, headers: &headers)
        }
    }

    /// 回写收尾：已有 Content-Length 时修正为
    /// 最终 body 长度（多值合并为一），避免改写/
    /// 转码后长度与实际发送不一致破坏组帧。
    private static func finalize(
        _ body: Data,
        headers: inout [(name: String, value: String)])
        -> Data {
        if headers.contains(where: {
            $0.name.lowercased() == "content-length"
        }) {
            headers.removeAll {
                $0.name.lowercased() == "content-length"
            }
            headers.append((name: "Content-Length",
                            value: String(body.count)))
        }
        return body
    }

    // MARK: - br / zstd（Rust content-coding）

    /// 经 Rust FFI 解码 br/zstd；本进程未编入
    /// 解码器（主 App/两 Rust 开关都关）或解码
    /// 失败/超上限返回 nil，调用方透传原文。
    private static func rustDecode(
        coding: Coding, body: Data,
        maxDecodedBytes: Int) -> Data? {
        #if TUN2SOCKS_ENABLED || RUST_PROTOCOLS_ENABLED
        let codingID: Int32 = coding == .br ? 1 : 2
        var ok: Int32 = 0
        let buffer = withUnsafeMutablePointer(to: &ok) { okPtr in
            body.withUnsafeBytes { raw in
                orbit_coding_decode(
                    codingID,
                    raw.baseAddress?.assumingMemoryBound(
                        to: UInt8.self),
                    body.count, maxDecodedBytes, okPtr)
            }
        }
        defer { orbit_coding_buffer_free(buffer) }
        guard ok == 1, buffer.len >= 0,
              buffer.len <= maxDecodedBytes else {
            return nil
        }
        guard let ptr = buffer.ptr, buffer.len > 0 else {
            return Data()
        }
        return Data(bytes: ptr, count: buffer.len)
        #else
        return nil
        #endif
    }

    /// 经 Rust FFI 按原编码重新压缩 br/zstd；
    /// 本进程未编入编码器（主 App/两 Rust 开关都
    /// 关）、输入超 4MiB 或输出超上限（明文+1/16
    /// +4KiB，膨胀超界不如 identity）返回 nil，
    /// 调用方回退 identity 并剥头。
    private static func rustEncode(
        coding: Coding, body: Data) -> Data? {
        #if TUN2SOCKS_ENABLED || RUST_PROTOCOLS_ENABLED
        guard body.count <= 4 * 1024 * 1024 else {
            return nil
        }
        let maxEncoded = body.count + body.count / 16 + 4096
        let codingID: Int32 = coding == .br ? 1 : 2
        var ok: Int32 = 0
        let buffer = withUnsafeMutablePointer(to: &ok) { okPtr in
            body.withUnsafeBytes { raw in
                orbit_coding_encode(
                    codingID,
                    raw.baseAddress?.assumingMemoryBound(
                        to: UInt8.self),
                    body.count, maxEncoded, okPtr)
            }
        }
        defer { orbit_coding_buffer_free(buffer) }
        guard ok == 1, buffer.len >= 0,
              buffer.len <= maxEncoded,
              let ptr = buffer.ptr, buffer.len > 0 else {
            return nil
        }
        return Data(bytes: ptr, count: buffer.len)
        #else
        return nil
        #endif
    }

    // MARK: - gzip / deflate 原语

    public static func gzip(_ data: Data) -> Data? {
        guard let deflated = rawDeflate(data) else {
            return nil
        }
        var out = Data([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF])
        out += deflated
        appendLittleEndian(crc32(data), to: &out)
        appendLittleEndian(
            UInt32(truncatingIfNeeded: data.count), to: &out)
        return out
    }

    public static func gunzip(_ data: Data,
                              maxBytes: Int) -> Data? {
        let bytes = [UInt8](data)
        guard bytes.count >= 18, bytes[0] == 0x1F,
              bytes[1] == 0x8B, bytes[2] == 8 else {
            return nil
        }
        let flags = bytes[3]
        var offset = 10
        if flags & 0x04 != 0 {          // FEXTRA
            guard offset + 2 <= bytes.count else { return nil }
            let xlen = Int(bytes[offset])
                | Int(bytes[offset + 1]) << 8
            offset += 2 + xlen
        }
        if flags & 0x08 != 0 {          // FNAME
            while offset < bytes.count, bytes[offset] != 0 {
                offset += 1
            }
            offset += 1
        }
        if flags & 0x10 != 0 {          // FCOMMENT
            while offset < bytes.count, bytes[offset] != 0 {
                offset += 1
            }
            offset += 1
        }
        if flags & 0x02 != 0 { offset += 2 }   // FHCRC
        guard offset <= bytes.count - 8 else { return nil }
        let isize = Int(bytes[bytes.count - 4])
            | Int(bytes[bytes.count - 3]) << 8
            | Int(bytes[bytes.count - 2]) << 16
            | Int(bytes[bytes.count - 1]) << 24
        guard isize <= maxBytes else { return nil }
        if isize == 0 { return Data() }
        let deflate = Data(bytes[offset..<(bytes.count - 8)])
        guard let decoded = rawInflate(
            deflate, maxBytes: maxBytes),
            decoded.count == isize else { return nil }
        return decoded
    }

    /// deflate 回写：zlib 包装（RFC 1950）：
    /// 0x78 0x9C + raw DEFLATE + Adler-32。
    public static func deflate(_ data: Data) -> Data? {
        guard let deflated = rawDeflate(data) else {
            return nil
        }
        var out = Data([0x78, 0x9C])
        out += deflated
        let adler = adler32(data)
        for shift in [24, 16, 8, 0] {
            out.append(UInt8((adler >> UInt32(shift)) & 0xFF))
        }
        return out
    }

    /// deflate 解码：先认 zlib 包装（CMF/FLG 校验
    /// 位），剥头尾解 raw；否则整段按 raw DEFLATE
    /// 解（部分服务器的非标准实现）。
    public static func inflate(_ data: Data,
                               maxBytes: Int) -> Data? {
        let bytes = [UInt8](data)
        if bytes.count >= 6 {
            let cmf = Int(bytes[0])
            let flg = Int(bytes[1])
            if cmf & 0x0F == 8, (cmf << 8 | flg) % 31 == 0 {
                let raw = Data(bytes[2..<(bytes.count - 4)])
                if let decoded = rawInflate(
                    raw, maxBytes: maxBytes) {
                    return decoded
                }
            }
        }
        return rawInflate(data, maxBytes: maxBytes)
    }

    private static func rawDeflate(_ data: Data) -> Data? {
        #if canImport(Compression)
        guard !data.isEmpty else { return nil }
        let capacity = data.count + 1024
        var output = Data(count: capacity)
        let written = output.withUnsafeMutableBytes {
            dst -> Int in
            guard let dstBase = dst.baseAddress else { return 0 }
            return data.withUnsafeBytes { src -> Int in
                guard let srcBase = src.baseAddress else {
                    return 0
                }
                return compression_encode_buffer(
                    dstBase.assumingMemoryBound(to: UInt8.self),
                    capacity,
                    srcBase.assumingMemoryBound(to: UInt8.self),
                    data.count, nil, COMPRESSION_ZLIB)
            }
        }
        guard written > 0 else { return nil }
        output.count = written
        return output
        #else
        return nil
        #endif
    }

    /// raw DEFLATE 解码，输出封顶 maxBytes：
    /// 缓冲从 4 倍输入起倍增，写满即疑似截断
    /// 再扩，超上限放弃（zip bomb 防护）。
    private static func rawInflate(_ data: Data,
                                   maxBytes: Int) -> Data? {
        #if canImport(Compression)
        guard !data.isEmpty, maxBytes > 0 else { return nil }
        var capacity = min(maxBytes,
                           max(1024, data.count * 4))
        while true {
            var output = Data(count: capacity)
            let written = output.withUnsafeMutableBytes {
                dst -> Int in
                guard let dstBase = dst.baseAddress else {
                    return 0
                }
                return data.withUnsafeBytes { src -> Int in
                    guard let srcBase = src.baseAddress else {
                        return 0
                    }
                    return compression_decode_buffer(
                        dstBase.assumingMemoryBound(
                            to: UInt8.self),
                        capacity,
                        srcBase.assumingMemoryBound(
                            to: UInt8.self),
                        data.count, nil, COMPRESSION_ZLIB)
                }
            }
            if written > 0, written < capacity {
                output.count = written
                return output
            }
            // 写满（可能恰好等长或被截断）：扩容重试；
            // 已达上限仍写满则放弃（恰好等长于上限
            // 的极端情形一并放弃，调用方原样透传）。
            guard capacity < maxBytes else { return nil }
            capacity = min(maxBytes, capacity * 2)
            if written == 0, capacity >= maxBytes {
                // 解码直接失败且扩容无望时尽早放弃，
                // 避免对坏数据反复尝试到上限。
                // （written==0 也可能是缓冲太小，故
                // 只在已扩到上限后放弃。）
                return nil
            }
        }
        #else
        return nil
        #endif
    }

    private static func appendLittleEndian(
        _ value: UInt32, to data: inout Data) {
        for i in 0..<4 {
            data.append(UInt8((value >> UInt32(i * 8)) & 0xFF))
        }
    }

    /// CRC-32 查表（256 项启动时生成一次）：此前
    /// 逐位 8 轮/字节，4MiB body 回写 gzip 时是
    /// 纯 Swift 热循环；查表后每字节一次异或+查表。
    /// 直接读 Data 字节，不再 [UInt8](data) 整份拷贝。
    private static let crc32Table: [UInt32] = (0..<256).map {
        var crc = UInt32($0)
        for _ in 0..<8 {
            crc = (crc & 1) != 0
                ? (crc >> 1) ^ 0xEDB8_8320 : crc >> 1
        }
        return crc
    }

    static func crc32(_ data: Data) -> UInt32 {
        var crc: UInt32 = 0xFFFF_FFFF
        data.withUnsafeBytes { raw in
            for byte in raw.bindMemory(to: UInt8.self) {
                crc = Self.crc32Table[
                    Int((crc ^ UInt32(byte)) & 0xFF)]
                    ^ (crc >> 8)
            }
        }
        return crc ^ 0xFFFF_FFFF
    }

    /// Adler-32 分块取模：每 5552 字节（NMAX，32 位
    /// 累加不溢出的最大块长）取模一次，替代逐字节
    /// 两次 % 运算；同样直读 Data 不拷贝。
    static func adler32(_ data: Data) -> UInt32 {
        var a: UInt32 = 1
        var b: UInt32 = 0
        data.withUnsafeBytes { raw in
            let bytes = raw.bindMemory(to: UInt8.self)
            var index = 0
            while index < bytes.count {
                let end = min(index + 5552, bytes.count)
                while index < end {
                    a &+= UInt32(bytes[index])
                    b &+= a
                    index += 1
                }
                a %= 65521
                b %= 65521
            }
        }
        return (b << 16) | a
    }
}

#if TUN2SOCKS_ENABLED || RUST_PROTOCOLS_ENABLED
// Rust content-coding FFI（rust/ffi/include/
// orbit_rust.h 的 orbit_coding_*），@_silgen_name
// 直接声明（与 RustQUICBridge 同模式）。静态库
// 任一 Rust 开关开启即链接且无条件编入
// content-coding，故两标记任一开启即可声明；
// 主 App 不链接静态库、标记皆关，不声明。
private struct OrbitCodingBuffer {
    var ptr: UnsafeMutablePointer<UInt8>?
    var len: Int
    var cap: Int
}

@_silgen_name("orbit_coding_decode")
private func orbit_coding_decode(
    _ coding: Int32, _ data: UnsafePointer<UInt8>?,
    _ len: Int, _ maxDecoded: Int,
    _ ok: UnsafeMutablePointer<Int32>) -> OrbitCodingBuffer

@_silgen_name("orbit_coding_encode")
private func orbit_coding_encode(
    _ coding: Int32, _ data: UnsafePointer<UInt8>?,
    _ len: Int, _ maxEncoded: Int,
    _ ok: UnsafeMutablePointer<Int32>) -> OrbitCodingBuffer

@_silgen_name("orbit_coding_buffer_free")
private func orbit_coding_buffer_free(
    _ buf: OrbitCodingBuffer)
#endif
