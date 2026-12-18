import Foundation

/// DNS-over-QUIC（RFC 9250）/ DNS-over-HTTP/3 经 Rust
/// 核心（quinn/h3，ALPN "doq"/"h3"）。Rust 协议未编入
/// 构建时明确报错，不降级明文/DoH。
enum RustDNS {
    enum DoQError: Error, CustomStringConvertible {
        case notCompiledIn
        case queryFailed(String)
        var description: String {
            switch self {
            case .notCompiledIn:
                return "DoQ/DoH3 需 Rust 协议核心编入构建（RUST_PROTOCOLS_ENABLED=1）"
            case .queryFailed(let m): return "加密 DNS 查询失败：\(m)"
            }
        }
    }

    static func queryDoQ(host: String, port: Int, query: Data,
                         expectedID: UInt16) async throws -> Data {
        guard (1...65535).contains(port) else {
            throw DoQError.queryFailed("端口无效：\(port)")
        }
        #if RUST_PROTOCOLS_ENABLED
        return try await withCheckedThrowingContinuation { (cont: CheckedContinuation<Data, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                var out = Data(count: 65535)
                var outLen = 0
                // 先拷贝长度：withUnsafeMutableBytes 是对 out 的
                // 独占（写）访问，闭包内再读 out.count 会触发
                // exclusivity 编译错误（overlapping accesses）。
                let queryCount = query.count
                let outCap = out.count
                let status = host.withCString { hostPtr in
                    query.withUnsafeBytes { queryRaw in
                        out.withUnsafeMutableBytes { outRaw in
                            orbit_doq_query(
                                hostPtr, UInt16(port),
                                queryRaw.baseAddress?
                                    .assumingMemoryBound(to: UInt8.self),
                                queryCount,
                                outRaw.baseAddress?
                                    .assumingMemoryBound(to: UInt8.self),
                                outCap, &outLen)
                        }
                    }
                }
                guard status == 0, outLen >= 2 else {
                    cont.resume(throwing: DoQError.queryFailed(
                        "status \(status)"))
                    return
                }
                let response = Data(out.prefix(outLen))
                let id = UInt16(response[response.startIndex]) << 8
                    | UInt16(response[response.index(
                        after: response.startIndex)])
                guard id == expectedID else {
                    cont.resume(throwing: DoQError.queryFailed(
                        "响应 ID 不匹配"))
                    return
                }
                cont.resume(returning: response)
            }
        }
        #else
        throw DoQError.notCompiledIn
        #endif
    }
    static func queryDoH3(host: String, port: Int, path: String,
                          query: Data,
                          expectedID: UInt16) async throws -> Data {
        guard (1...65535).contains(port) else {
            throw DoQError.queryFailed("端口无效：\(port)")
        }
        #if RUST_PROTOCOLS_ENABLED
        return try await withCheckedThrowingContinuation {
            (cont: CheckedContinuation<Data, Error>) in
            DispatchQueue.global(qos: .userInitiated).async {
                var out = Data(count: 65535)
                var outLen = 0
                let queryCount = query.count
                let outCap = out.count
                let status = host.withCString { hostPtr in
                    path.withCString { pathPtr in
                        query.withUnsafeBytes { queryRaw in
                            out.withUnsafeMutableBytes { outRaw in
                                orbit_doh3_query(
                                    hostPtr, UInt16(port), pathPtr,
                                    queryRaw.baseAddress?
                                        .assumingMemoryBound(to: UInt8.self),
                                    queryCount,
                                    outRaw.baseAddress?
                                        .assumingMemoryBound(to: UInt8.self),
                                    outCap, &outLen)
                            }
                        }
                    }
                }
                guard status == 0, outLen >= 2 else {
                    cont.resume(throwing: DoQError.queryFailed(
                        "DoH3 status \(status)"))
                    return
                }
                let response = Data(out.prefix(outLen))
                let id = UInt16(response[response.startIndex]) << 8
                    | UInt16(response[response.index(
                        after: response.startIndex)])
                guard id == expectedID else {
                    cont.resume(throwing: DoQError.queryFailed(
                        "DoH3 响应 ID 不匹配"))
                    return
                }
                cont.resume(returning: response)
            }
        }
        #else
        throw DoQError.notCompiledIn
        #endif
    }
}

#if RUST_PROTOCOLS_ENABLED
@_silgen_name("orbit_doh3_query")
private func orbit_doh3_query(
    _ host: UnsafePointer<CChar>, _ port: UInt16,
    _ path: UnsafePointer<CChar>,
    _ query: UnsafePointer<UInt8>?, _ queryLen: Int,
    _ out: UnsafeMutablePointer<UInt8>?, _ outCap: Int,
    _ outLen: UnsafeMutablePointer<Int>) -> Int32

@_silgen_name("orbit_doq_query")
private func orbit_doq_query(
    _ host: UnsafePointer<CChar>, _ port: UInt16,
    _ query: UnsafePointer<UInt8>?, _ queryLen: Int,
    _ out: UnsafeMutablePointer<UInt8>?, _ outCap: Int,
    _ outLen: UnsafeMutablePointer<Int>) -> Int32
#endif
