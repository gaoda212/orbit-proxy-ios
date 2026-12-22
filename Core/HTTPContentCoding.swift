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
/// RFC 9110 的 deflate 本义）、identity（不处理）。
/// 不支持（如实标注，不假装）：br（Brotli）与
/// zstd——iOS Compression 框架只有 LZ4/ZLIB/
/// LZMA/LZFSE，Foundation NSData 压缩算法同样
/// 无 Brotli，公开 API 无从解码；多重编码
/// （如 "gzip, br"）亦不解。此类 body 原样交给
/// 改写/脚本（多半非 UTF-8 而不生效），调用方
/// 记限频日志提示。
///
/// 内存：解码输出上限由调用方给（与收集 cap
/// 同口径），超限不解码（防 zip bomb 撑爆隧道
/// 约 50MB）；gzip 先看 ISIZE 快速拒绝。
public enum HTTPContentCoding {

    public enum Coding: String, Equatable, Sendable {
        case gzip
        case deflate
    }

    /// 一次成功解码的结果：明文 body + 原编码。
    /// originalDecoded 保留解码原文供回写时判
    /// body 是否被改（ETag 失效判定）。
    public struct Decoded: Equatable, Sendable {
        public let body: Data
        public let coding: Coding
        public init(body: Data, coding: Coding) {
            self.body = body
            self.coding = coding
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

    /// 是否声明了本实现解不了的编码（br/zstd/
    /// 多重编码等），供调用方日志提示。
    public static func hasUnsupportedCoding(
        headers: [(name: String, value: String)]) -> Bool {
        let codings = declaredCodings(headers: headers)
        guard codings.count == 1 else {
            return !codings.isEmpty
        }
        return Coding(rawValue: codings[0]) == nil
            && codings[0] != "x-gzip"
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
        default: return nil
        }
        let decoded: Data?
        switch coding {
        case .gzip:
            decoded = gunzip(body, maxBytes: maxDecodedBytes)
        case .deflate:
            decoded = inflate(body, maxBytes: maxDecodedBytes)
        }
        guard let decoded else { return nil }
        return Decoded(body: decoded, coding: coding)
    }

    /// 改写/脚本后的回写：headers 仍声明原编码时
    /// 按原编码压缩（失败回退 identity 并剥
    /// Content-Encoding）；脚本已改/删该头则原样
    /// 返回 body（脚本对编码负责）。body 与解码
    /// 原文不同时移除 ETag/Content-MD5（校验值
    /// 已失效）。返回最终要发送的 body，headers
    /// 就地修正。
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
        guard stillDeclared else { return body }
        if body.isEmpty {
            // 空 body 不必压缩：剥头按 identity 发，
            // 避免某些客户端对空 gzip 的兼容问题。
            headers.removeAll {
                $0.name.lowercased() == "content-encoding"
            }
            return body
        }
        let encoded: Data?
        switch decoded.coding {
        case .gzip: encoded = gzip(body)
        case .deflate: encoded = deflate(body)
        }
        guard let encoded else {
            headers.removeAll {
                $0.name.lowercased() == "content-encoding"
            }
            return body
        }
        return encoded
    }

    // MARK: - gzip / deflate 原语

    public static func gzip(_ data: Data) -> Data? {
        guard let deflated = rawDeflate(data) else {
            return nil
        }
        var out = Data([0x1F, 0x8B, 8, 0, 0, 0, 0, 0, 0, 0xFF])
        out += deflated
        appendLittleEndian(crc32([UInt8](data)), to: &out)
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
        let adler = adler32([UInt8](data))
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

    static func adler32(_ bytes: [UInt8]) -> UInt32 {
        var a: UInt32 = 1
        var b: UInt32 = 0
        for byte in bytes {
            a = (a + UInt32(byte)) % 65521
            b = (b + a) % 65521
        }
        return (b << 16) | a
    }
}
