import Foundation

/// h2 MITM 纯逻辑（帧分片 / trailers 过滤 / gRPC 判定）：
/// 放在 Core 供 Tunnel 的 MITMSession、HTTP2UpstreamClient
/// 与单元测试共用——Tunnel 类型不在测试 target 内，
/// 纯逻辑抽到这里才可测。组帧本身（socket 发送、流控
/// 等待）仍在 Tunnel。
public enum HTTP2MITMCore {

    /// 一个待发送的 h2 帧（type/flags/payload，streamID
    /// 由调用方填）。
    public struct FrameChunk: Equatable, Sendable {
        public var type: UInt8
        public var flags: UInt8
        public var payload: Data
        public init(type: UInt8, flags: UInt8, payload: Data) {
            self.type = type
            self.flags = flags
            self.payload = payload
        }
    }

    public static let frameData: UInt8 = 0x0
    public static let frameHeaders: UInt8 = 0x1
    public static let frameContinuation: UInt8 = 0x9
    public static let flagEndStream: UInt8 = 0x1
    public static let flagEndHeaders: UInt8 = 0x4

    /// 把 HPACK 头块按对端 MAX_FRAME_SIZE 切成
    /// HEADERS + CONTINUATION 序列（RFC 7540 §6.2/6.10）：
    /// END_STREAM 只在首帧、END_HEADERS 只在末帧。
    /// 空头块也发一帧空 HEADERS（trailers 全被过滤时
    /// 调用方应改发空 DATA END_STREAM，不要用空 trailers）。
    /// maxFrameSize 小于 1 时按 16384（协议最小值）处理，
    /// 防调用方传 0 死循环。
    public static func headerBlockFrames(
        block: Data, endStream: Bool, maxFrameSize: Int
    ) -> [FrameChunk] {
        let limit = maxFrameSize >= 1 ? maxFrameSize : 16384
        var frames: [FrameChunk] = []
        var offset = 0
        var first = true
        repeat {
            let end = min(offset + limit, block.count)
            let chunk = Data(block[offset..<end])
            offset = end
            let isLast = offset >= block.count
            var flags: UInt8 = 0
            if isLast { flags |= flagEndHeaders }
            if first, endStream { flags |= flagEndStream }
            frames.append(FrameChunk(
                type: first ? frameHeaders : frameContinuation,
                flags: flags, payload: chunk))
            first = false
        } while offset < block.count
        return frames
    }

    /// trailers 转发过滤：头名小写化，剥离连接专属头与
    /// content-length（h2 trailers 不得携带，RFC 7540
    /// §8.1.2.2），伪头（: 开头）一律丢弃——上游若把
    /// :status 塞进 trailers 是协议错误，转发只会让
    /// 客户端整条连接报错。grpc-status/grpc-message/
    /// grpc-status-details-bin 等尾部元数据原样保留
    /// （值不改写，含 percent 编码的 grpc-message）。
    /// 重复头保留顺序（gRPC 多值 metadata 语义）。
    public static func sanitizedTrailers(
        _ fields: [(name: String, value: String)]
    ) -> [(name: String, value: String)] {
        let forbidden: Set<String> = [
            "connection", "keep-alive", "proxy-connection",
            "transfer-encoding", "upgrade", "te", "trailer",
            "content-length",
        ]
        return fields.compactMap { field in
            let name = field.name.lowercased()
            // CR/LF/NUL 一律丢弃：trailers 转 HTTP/1.1
            // chunked 尾部时是逐行文本，含换行即头注入。
            guard !name.hasPrefix(":"),
                  !name.isEmpty,
                  !forbidden.contains(name),
                  !name.contains(where: {
                      $0 == "\r" || $0 == "\n" || $0 == "\0"
                          || $0 == " " || $0 == ":"
                  }),
                  !field.value.contains(where: {
                      $0 == "\r" || $0 == "\n" || $0 == "\0"
                  }) else { return nil }
            return (name: name, value: field.value)
        }
    }

    /// 是否 gRPC 请求/响应（content-type 为
    /// application/grpc 或 application/grpc+<子类型>，
    /// 可带参数）。gRPC 必须原生 h2：上游只协商出
    /// HTTP/1.1 时转译 chunked 无法承载 trailers 语义，
    /// 调用方应明确失败而不是把帧字节塞给 1.1 服务端。
    public static func isGRPC(
        headers: [(name: String, value: String)]
    ) -> Bool {
        guard let contentType = headers.first(where: {
            $0.name.lowercased() == "content-type"
        })?.value.lowercased() else { return false }
        let mediaType = contentType
            .split(separator: ";").first?
            .trimmingCharacters(in: .whitespaces) ?? ""
        return mediaType == "application/grpc"
            || mediaType.hasPrefix("application/grpc+")
    }

    /// Trailers-Only 响应判定：HEADERS 带 END_STREAM 且
    /// 含 grpc-status（gRPC 错误响应形态，无 DATA）。
    /// 此类响应转发时不得再补 DATA/trailers，也不应
    /// 注入 content-length（部分 gRPC 客户端对
    /// Trailers-Only 带 content-length 报错）。
    public static func isGRPCTrailersOnly(
        headers: [(name: String, value: String)],
        endStream: Bool
    ) -> Bool {
        endStream && headers.contains {
            $0.name.lowercased() == "grpc-status"
        }
    }
}
