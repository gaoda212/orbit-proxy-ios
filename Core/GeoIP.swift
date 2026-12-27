import Foundation

// MARK: - GeoIP（MaxMind DB .mmdb）
//
// 纯 Swift 实现的 MaxMind DB 读取器，无第三方依赖，App 与 Tunnel 扩展共享。
// 格式参考 MaxMind DB 文件格式规范（binary format 2.x）：
//   [搜索树][16 字节空分隔][数据段][\xab\xcd\xefMaxMind.com 标记][metadata]
// - 搜索树每个节点两条记录，record_size 为 24 / 28 / 32 bit；
// - 记录值 < node_count 为下一节点，== node_count 为无数据，
//   > node_count 为数据段指针（绝对偏移 = 值 - node_count + 搜索树字节数，
//   因此第一条数据记录的值为 node_count + 16，即跳过 16 字节分隔区）；
// - 数据段内的 pointer 类型值是相对数据段起始（分隔区之后）的偏移。
//
// 用法（协调者在 SharedConfig.makeEngine 里整合）：
//   GeoIPStore.shared.applyCached(profile: profile, engine: engine)  // 同步用缓存
//   Task { _ = await GeoIPStore.shared.refresh(profile: profile, engine: engine) }
// 配置：[General] geoip-db-url = https://…/Country.mmdb
//       可选 geoip-db-update-interval = 86400（秒，默认同 RemoteResources）
//
// 内置库（默认启用）：CI 打包 DB-IP Country/ASN Lite（CC BY 4.0，
// 见 Resources/Data/LICENSES.md），未配置 geoip-db-url / asn-db-url
// 时直接用内置库，GEOIP / IP-ASN 开箱可用；配置了 URL 则以用户库
// 覆盖并按间隔在线更新，下载/缓存损坏时回退内置库不至于无库可用。
// 特殊值：geoip-db-url = bundled 强制内置；= none 关闭该库。
//
// 内存：文件型库（内置/缓存/本地文件）一律 mmap 按需分页
// （Data(contentsOf:options:.mappedIfSafe)），不整载内存；
// metadata 标记只扫文件尾 128KB，不触碰全库。查询只触及搜索树
// 路径与命中记录所在页，City 级别（百 MB）库在 Tunnel 约 50MB
// 扩展上限下也可安全使用。下载走 download task 落盘再 mmap，
// 不把整库读进内存。
//
// 限制：
// - 只支持未压缩的 .mmdb 直链；.mmdb.gz / .tar.gz / .zip 不做解压，下载后会
//   明确报错并保留旧库（Surge 的 geoip-db-url 同样要求 mmdb 文件本身）。
// - 不做 DNS 解析：GEOIP 只对 IP 字面量命中，域名目标需上层先解析出 IP。

/// 数据段解码出的值。pointer 类型在解码时透明跟随，不单独出现。
public indirect enum GeoIPValue: Equatable {
    case string(String)                       // utf8_string
    case double(Double)                       // double
    case float(Float)                         // float
    case bytes(Data)                          // bytes
    case uint(UInt64)                         // uint16 / uint32 / uint64
    case int(Int64)                           // int32
    case uint128(high: UInt64, low: UInt64)   // uint128
    case bool(Bool)                           // boolean
    case array([GeoIPValue])                  // array
    case map([String: GeoIPValue])            // map
    case container([GeoIPValue])              // container（已废弃，规范中从未使用）
    case endMarker                            // end_marker（已废弃）

    public var stringValue: String? {
        if case .string(let s) = self { return s }
        return nil
    }
    public var uintValue: UInt64? {
        if case .uint(let v) = self { return v }
        return nil
    }
    /// map 按键取值；非 map 返回 nil。
    public subscript(key: String) -> GeoIPValue? {
        if case .map(let m) = self { return m[key] }
        return nil
    }
}

/// mmdb 解析错误。截断文件 / 坏 metadata 一律抛错，不崩溃。
public enum GeoIPError: Error, CustomStringConvertible {
    case fileTooSmall
    case metadataMarkerNotFound
    case invalidMetadata(String)
    case unsupportedBinaryFormatVersion(Int)
    case unsupportedRecordSize(Int)
    case unsupportedIPVersion(Int)
    case truncated(String)
    case invalidData(String)

    public var description: String {
        switch self {
        case .fileTooSmall: return "GeoIP 数据库文件过小"
        case .metadataMarkerNotFound: return "GeoIP 数据库缺少 metadata 标记（不是有效的 .mmdb）"
        case .invalidMetadata(let m): return "GeoIP 数据库 metadata 无效：\(m)"
        case .unsupportedBinaryFormatVersion(let v):
            return "GeoIP 数据库 binary format 主版本 \(v) 不受支持（仅支持 2）"
        case .unsupportedRecordSize(let v):
            return "GeoIP 数据库 record_size \(v) 不受支持（仅支持 24/28/32）"
        case .unsupportedIPVersion(let v):
            return "GeoIP 数据库 ip_version \(v) 不受支持（仅支持 4/6）"
        case .truncated(let m): return "GeoIP 数据库文件截断：\(m)"
        case .invalidData(let m): return "GeoIP 数据库数据损坏：\(m)"
        }
    }
}

/// mmdb metadata（文件尾部标记之后解码出的 map）。
public struct GeoIPMetadata: Equatable {
    public let binaryFormatMajorVersion: Int
    public let binaryFormatMinorVersion: Int
    public let buildEpoch: UInt64
    public let databaseType: String
    public let description: [String: String]
    public let ipVersion: Int        // 4 或 6
    public let languages: [String]
    public let nodeCount: Int
    public let recordSize: Int       // 24 / 28 / 32
    /// 搜索树字节数 = node_count * record_size / 4（每节点两条记录）。
    public var searchTreeSize: Int { nodeCount * recordSize / 4 }

    init(value: GeoIPValue) throws {
        guard case .map(let fields) = value else {
            throw GeoIPError.invalidMetadata("metadata 不是 map")
        }
        func requiredUInt(_ key: String) throws -> UInt64 {
            guard let v = fields[key]?.uintValue else {
                throw GeoIPError.invalidMetadata("缺少或类型错误的字段 \(key)")
            }
            return v
        }
        func optionalUInt(_ key: String) -> UInt64 {
            fields[key]?.uintValue ?? 0
        }
        let major = try requiredUInt("binary_format_major_version")
        guard major == 2 else {
            throw GeoIPError.unsupportedBinaryFormatVersion(Int(clamping: major))
        }
        let recordSize = try requiredUInt("record_size")
        guard [24, 28, 32].contains(recordSize) else {
            throw GeoIPError.unsupportedRecordSize(Int(clamping: recordSize))
        }
        let ipVersion = try requiredUInt("ip_version")
        guard ipVersion == 4 || ipVersion == 6 else {
            throw GeoIPError.unsupportedIPVersion(Int(clamping: ipVersion))
        }
        let nodeCount = try requiredUInt("node_count")
        // 上限防溢出：真实库 node_count 在百万量级；具体是否超出文件在加载时再校验。
        guard nodeCount > 0, nodeCount <= UInt64(Int.max / 16) else {
            throw GeoIPError.invalidMetadata("node_count \(nodeCount) 不合理")
        }
        guard let databaseType = fields["database_type"]?.stringValue,
              !databaseType.isEmpty else {
            throw GeoIPError.invalidMetadata("缺少或类型错误的字段 database_type")
        }
        var description: [String: String] = [:]
        if case .map(let desc)? = fields["description"] {
            for (k, v) in desc { if let s = v.stringValue { description[k] = s } }
        }
        var languages: [String] = []
        if case .array(let langs)? = fields["languages"] {
            languages = langs.compactMap(\.stringValue)
        }
        self.binaryFormatMajorVersion = Int(major)
        self.binaryFormatMinorVersion = Int(clamping: optionalUInt("binary_format_minor_version"))
        self.buildEpoch = optionalUInt("build_epoch")
        self.databaseType = databaseType
        self.description = description
        self.ipVersion = Int(ipVersion)
        self.languages = languages
        self.nodeCount = Int(nodeCount)
        self.recordSize = Int(recordSize)
    }
}

// MARK: - 数据段解码器

/// mmdb 数据段 / metadata 共用的二进制解码器。
/// pointerBase：pointer 类型值的基准偏移（数据段为搜索树+16，metadata 为其起始）。
struct MMDBDecoder {
    /// 底层字节（文件型库为 mmap 的 Data，按需分页，不整载）。
    let bytes: Data
    let pointerBase: Int
    /// 嵌套深度上限：防损坏文件用自引用 pointer / 深层嵌套把栈打爆。
    static let maxDepth = 128

    func decode(at offset: Int) throws -> (value: GeoIPValue, nextOffset: Int) {
        try decode(at: offset, depth: 0)
    }

    private func decode(at offset: Int, depth: Int) throws
        -> (value: GeoIPValue, nextOffset: Int) {
        guard depth <= Self.maxDepth else {
            throw GeoIPError.invalidData("嵌套过深（偏移 \(offset)）")
        }
        guard offset >= 0, offset < bytes.count else {
            throw GeoIPError.truncated("偏移 \(offset) 超出文件（\(bytes.count) 字节）")
        }
        let control = bytes[offset]
        var cursor = offset + 1
        var type = Int(control >> 5)
        let sizeBits = Int(control & 0x1F)
        if type == 0 {
            // 扩展类型：下一字节 + 7（1=int32 … 8=float）。
            guard cursor < bytes.count else {
                throw GeoIPError.truncated("扩展类型字节缺失（偏移 \(offset)）")
            }
            type = Int(bytes[cursor]) + 7
            cursor += 1
        }

        switch type {
        case 1: // pointer：控制字节 001SSVVV，SS 决定后续字节数与值偏移
            let pointerSize = ((sizeBits >> 3) & 0x3) + 1   // 1...4
            let value: Int
            if pointerSize == 4 {
                // SS=3：后续 4 字节即完整指针值，无额外偏移，VVV 位忽略。
                guard cursor + 4 <= bytes.count else {
                    throw GeoIPError.truncated("pointer 截断（偏移 \(offset)）")
                }
                value = Int(bigEndianUInt(at: cursor, count: 4))
                cursor += 4
            } else {
                guard cursor + pointerSize <= bytes.count else {
                    throw GeoIPError.truncated("pointer 截断（偏移 \(offset)）")
                }
                var v = sizeBits & 0x7
                for i in 0..<pointerSize { v = (v << 8) | Int(bytes[cursor + i]) }
                // 各档位的值域偏移：11bit→0，12+2048，19+526336。
                v += [0, 0, 2048, 526336][pointerSize]
                value = v
                cursor += pointerSize
            }
            let target = pointerBase + value
            guard target >= 0, target < bytes.count else {
                throw GeoIPError.invalidData("pointer 指向文件外（偏移 \(offset) → \(target)）")
            }
            let resolved = try decode(at: target, depth: depth + 1)
            return (resolved.value, cursor)

        case 14: // boolean：size 位即值（0/1），无载荷
            guard sizeBits <= 1 else {
                throw GeoIPError.invalidData("boolean 值 \(sizeBits) 不合法（偏移 \(offset)）")
            }
            return (.bool(sizeBits == 1), cursor)

        default:
            break
        }

        // 其余类型的 size 编码：<29 直接值；29→29+1字节；30→285+2字节；31→65821+3字节。
        let size: Int
        switch sizeBits {
        case 0..<29:
            size = sizeBits
        case 29:
            guard cursor < bytes.count else {
                throw GeoIPError.truncated("size 字节缺失（偏移 \(offset)）")
            }
            size = 29 + Int(bytes[cursor]); cursor += 1
        case 30:
            guard cursor + 2 <= bytes.count else {
                throw GeoIPError.truncated("size 字节缺失（偏移 \(offset)）")
            }
            size = 285 + Int(bigEndianUInt(at: cursor, count: 2)); cursor += 2
        default: // 31
            guard cursor + 3 <= bytes.count else {
                throw GeoIPError.truncated("size 字节缺失（偏移 \(offset)）")
            }
            size = 65821 + Int(bigEndianUInt(at: cursor, count: 3)); cursor += 3
        }
        let remaining = bytes.count - cursor

        func payload(_ count: Int) throws -> Data {
            guard count >= 0, count <= remaining else {
                throw GeoIPError.truncated(
                    "类型 \(type) 需要 \(count) 字节，仅剩 \(remaining)（偏移 \(offset)）")
            }
            return bytes[cursor..<(cursor + count)]
        }

        switch type {
        case 2: // utf8_string
            let raw = try payload(size)
            guard let s = String(bytes: Array(raw), encoding: .utf8) else {
                throw GeoIPError.invalidData("utf8_string 不是合法 UTF-8（偏移 \(offset)）")
            }
            return (.string(s), cursor + size)
        case 3: // double：8 字节大端 IEEE 754
            guard size == 8 else {
                throw GeoIPError.invalidData("double 长度 \(size) != 8（偏移 \(offset)）")
            }
            _ = try payload(size)
            return (.double(Double(bitPattern: bigEndianUInt(at: cursor, count: 8))),
                    cursor + size)
        case 4: // bytes
            let raw = try payload(size)
            return (.bytes(Data(raw)), cursor + size)
        case 5, 6, 9: // uint16 / uint32 / uint64：大端，size 为字节数（0 表示 0）
            guard size <= 8 else {
                throw GeoIPError.invalidData("uint 长度 \(size) 过大（偏移 \(offset)）")
            }
            _ = try payload(size)
            return (.uint(bigEndianUInt(at: cursor, count: size)), cursor + size)
        case 7: // map：size 为键值对数，键必须是字符串（可经 pointer）
            guard size <= remaining else {
                throw GeoIPError.truncated("map 对数 \(size) 超出剩余字节（偏移 \(offset)）")
            }
            var map: [String: GeoIPValue] = [:]
            map.reserveCapacity(min(size, 1024))
            var next = cursor
            for _ in 0..<size {
                let (key, afterKey) = try decode(at: next, depth: depth + 1)
                guard let keyString = key.stringValue else {
                    throw GeoIPError.invalidData("map 键不是字符串（偏移 \(next)）")
                }
                let (value, afterValue) = try decode(at: afterKey, depth: depth + 1)
                map[keyString] = value
                next = afterValue
            }
            return (.map(map), next)
        case 8: // int32：大端有符号，size 为字节数，按最高位符号扩展
            guard size <= 8 else {
                throw GeoIPError.invalidData("int32 长度 \(size) 过大（偏移 \(offset)）")
            }
            _ = try payload(size)
            if size == 0 { return (.int(0), cursor) }
            var v = Int64(bitPattern: bigEndianUInt(at: cursor, count: size))
            if bytes[cursor] & 0x80 != 0, size < 8 {
                v -= Int64(1) << (size * 8)
            }
            return (.int(v), cursor + size)
        case 10: // uint128：大端，size <= 16
            guard size <= 16 else {
                throw GeoIPError.invalidData("uint128 长度 \(size) 过大（偏移 \(offset)）")
            }
            let raw = Array(try payload(size))
            var padded = [UInt8](repeating: 0, count: 16 - size) + raw
            let paddedData = Data(padded)
            let high = bigEndianUInt(in: paddedData, at: 0, count: 8)
            let low = bigEndianUInt(in: paddedData, at: 8, count: 8)
            padded.removeAll()
            return (.uint128(high: high, low: low), cursor + size)
        case 11, 12: // array / container（container 已废弃，按元素序列解码）
            guard size <= remaining else {
                throw GeoIPError.truncated("array 元素数 \(size) 超出剩余字节（偏移 \(offset)）")
            }
            var items: [GeoIPValue] = []
            items.reserveCapacity(min(size, 1024))
            var next = cursor
            for _ in 0..<size {
                let (item, after) = try decode(at: next, depth: depth + 1)
                items.append(item)
                next = after
            }
            return (type == 11 ? .array(items) : .container(items), next)
        case 13: // end_marker：无载荷
            return (.endMarker, cursor)
        case 15: // float：4 字节大端 IEEE 754
            guard size == 4 else {
                throw GeoIPError.invalidData("float 长度 \(size) != 4（偏移 \(offset)）")
            }
            _ = try payload(size)
            return (.float(Float(bitPattern: UInt32(bigEndianUInt(at: cursor, count: 4)))),
                    cursor + size)
        default:
            throw GeoIPError.invalidData("未知数据类型 \(type)（偏移 \(offset)）")
        }
    }

    private func bigEndianUInt(at offset: Int, count: Int) -> UInt64 {
        bigEndianUInt(in: bytes, at: offset, count: count)
    }

    private func bigEndianUInt(in buffer: Data, at offset: Int, count: Int) -> UInt64 {
        var v: UInt64 = 0
        for i in 0..<count { v = (v << 8) | UInt64(buffer[offset + i]) }
        return v
    }
}

// MARK: - 数据库

/// 一份 mmdb。不可变，任意线程可并发查询。
/// 文件型库以 mmap 持有（isMemoryMapped=true），只按需分页；
/// 内存型库（init(data:)）直接持有调用方的 Data 不再拷贝一份。
public final class GeoIPDatabase: @unchecked Sendable {
    public let metadata: GeoIPMetadata
    /// 是否以内存映射方式持有文件（false 为整库在内存中）。
    public let isMemoryMapped: Bool
    /// 库文件总字节数（mmap 时不代表内存占用）。
    public var byteCount: Int { data.count }
    private let data: Data
    /// metadata 标记偏移；数据段为 [searchTreeSize+16, markerOffset)。
    private let markerOffset: Int
    /// IPv6 库中沿 96 个 0 bit（::/96）预走的结果，IPv4 查询的起点（见 lookup 说明）。
    private let ipv4Prefix: Traversal?

    private let logLock = NSLock()
    private var didLogCorruptRecord = false

    /// 国家码/ASN 结果缓存（IP 字符串 -> 结果，
    /// 未命中记入 miss 集合）：库不可变，同 IP
    /// 结果恒定；GEOIP/IP-ASN 规则每连接查同一
    /// 出口 IP，此前每次走搜索树 + 解码记录
    /// （map 分配）。有界 512 条，满时整体清空
    /// （重查语义不变）；锁只护字典，查询在锁外。
    private let resultCacheLock = NSLock()
    private var countryCache: [String: String] = [:]
    private var countryMisses: Set<String> = []
    private var asnCache: [String: (number: UInt64,
                                     organization: String?)] = [:]
    private var asnMisses: Set<String> = []
    private static let resultCacheLimit = 512

    /// metadata 前的标记：\xab\xcd\xef + "MaxMind.com"。
    static let metadataMarker: [UInt8] =
        [0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8)
    /// 搜索树与数据段之间的空分隔字节数。
    static let dataSeparatorSize = 16

    /// 当前共享库（GeoIPStore.shared.current 的快捷方式，未加载时为 nil）。
    public static var shared: GeoIPDatabase? { GeoIPStore.shared.current }

    public convenience init(data: Data) throws {
        try self.init(data: data, memoryMapped: false)
    }

    init(data: Data, memoryMapped: Bool) throws {
        // Data 切片的 startIndex 可能非 0，归一化后下标即文件偏移；
        // 整段 Data 时不拷贝，mmap 页保持映射。
        let bytes = data.startIndex == 0 ? data : Data(data)
        guard bytes.count > Self.metadataMarker.count else {
            throw GeoIPError.fileTooSmall
        }
        // 从文件尾向前找标记。数据段/metadata 文本里理论上也可能出现同样的
        // 字节序列，故逐个候选尝试解码 metadata + 校验搜索树范围，
        // 第一个全部通过的为准（真实标记通常是最后一个）。
        let candidates = Self.markerOffsets(in: bytes)
        guard !candidates.isEmpty else { throw GeoIPError.metadataMarkerNotFound }
        var lastError: Error = GeoIPError.metadataMarkerNotFound
        for markerOffset in candidates {
            do {
                let metadataStart = markerOffset + Self.metadataMarker.count
                let decoder = MMDBDecoder(bytes: bytes, pointerBase: metadataStart)
                let (value, _) = try decoder.decode(at: metadataStart)
                let metadata = try GeoIPMetadata(value: value)
                guard metadata.searchTreeSize + Self.dataSeparatorSize <= markerOffset else {
                    throw GeoIPError.invalidMetadata(
                        "搜索树 \(metadata.searchTreeSize) 字节超出文件（标记在 \(markerOffset)）")
                }
                self.data = bytes
                self.isMemoryMapped = memoryMapped
                self.metadata = metadata
                self.markerOffset = markerOffset
                self.ipv4Prefix = metadata.ipVersion == 6
                    ? Self.traverse(bytes: bytes, metadata: metadata,
                                    markerOffset: markerOffset,
                                    bitCount: 96, bitAt: { _ in 0 },
                                    startNode: 0)
                    : nil
                return
            } catch {
                lastError = error
            }
        }
        throw lastError
    }

    /// 从文件打开：优先 mmap 按需分页（内置库/缓存/本地文件均走此路），
    /// 映射失败（如特殊文件系统）才回退整读并在日志中明示，
    /// isMemoryMapped 如实反映实际方式。
    public convenience init(contentsOf url: URL) throws {
        let loaded = try Self.loadFileData(url)
        try self.init(data: loaded.data, memoryMapped: loaded.mapped)
    }

    private static func loadFileData(_ url: URL) throws
        -> (data: Data, mapped: Bool) {
        do {
            return (try Data(contentsOf: url, options: .mappedIfSafe), true)
        } catch {
            OrbitLog.warn(.system, "GeoIP mmap 打开失败，回退整读：\(url.lastPathComponent)")
            return (try Data(contentsOf: url), false)
        }
    }

    /// metadata 标记搜索窗口：标记必在文件尾部（其后只有 metadata），
    /// 只扫最后 128KB，避免 mmap 场景把全库页都触进来
    /// （MaxMind 官方读取器同样只搜尾部窗口）。
    static let metadataSearchWindow = 128 * 1024

    /// 标记出现位置（降序，最多取最后 16 个候选，避免坏文件全量重试）。
    private static func markerOffsets(in bytes: Data) -> [Int] {
        let marker = metadataMarker
        guard bytes.count >= marker.count else { return [] }
        let windowStart = max(0, bytes.count - metadataSearchWindow)
        var offsets: [Int] = []
        var i = bytes.count - marker.count
        while i >= windowStart, offsets.count < 16 {
            if bytes[i] == marker[0] {
                var matched = true
                for j in 1..<marker.count where bytes[i + j] != marker[j] {
                    matched = false
                    break
                }
                if matched { offsets.append(i) }
            }
            i -= 1
        }
        return offsets
    }

    // MARK: 查询

    /// 查 IP 的原始记录；IP 不合法、无数据、记录损坏均返回 nil。
    ///
    /// IPv4 与 IPv6 树的对应关系（常见做法）：
    /// - ip_version=6 的库（GeoIP2-Country 等）把 IPv4 网段存放在 ::/96 之下
    ///   （即 ::a.b.c.d），官方读取器预走 96 个 0 bit 找到 IPv4 起点再走 32 bit；
    ///   本实现同样预走并缓存（ipv4Prefix）。
    /// - 少数 Country.mmdb 只把 IPv4 放在 ::ffff:0:0/96（IPv4-mapped）之下，
    ///   故 ::/96 路径无数据时再试 ::ffff:0:0/96 路径，两者都有时以 ::/96 为准
    ///   （MaxMind 官方库对 ::ffff:0:0/96 做了别名，两条路径结果一致）。
    /// - 查询 ::ffff:a.b.c.d 而全 128 bit 遍历无数据时，退回按 IPv4 查询；
    ///   ip_version=4 的库收到 ::ffff:a.b.c.d 时抽出 IPv4 部分查询，
    ///   其它 IPv6 地址直接无数据。
    public func lookup(ip: String) -> GeoIPValue? {
        guard let parsed = Self.parseIP(ip) else { return nil }
        var result: Traversal
        switch (metadata.ipVersion, parsed) {
        case (4, .v4(let v4)):
            result = traverse(ipBytes: v4, startNode: 0)
        case (4, .v6(let v6)):
            guard let v4 = Self.mappedIPv4(v6) else { return nil }
            result = traverse(ipBytes: v4, startNode: 0)
        case (6, .v6(let v6)):
            result = traverse(ipBytes: v6, startNode: 0)
            if case .data = result {
                // 命中（含 ::ffff 别名子树），直接用。
            } else if let v4 = Self.mappedIPv4(v6) {
                result = lookupIPv4InIPv6Tree(v4)
            }
        case (6, .v4(let v4)):
            result = lookupIPv4InIPv6Tree(v4)
        default:
            return nil
        }
        guard case .data(let offset) = result else { return nil }
        do {
            let decoder = MMDBDecoder(
                bytes: data,
                pointerBase: metadata.searchTreeSize + Self.dataSeparatorSize)
            return try decoder.decode(at: offset).value
        } catch {
            logCorruptOnce("记录解码失败（偏移 \(offset)）：\(error)")
            return nil
        }
    }

    /// 查 IP 所属国家码（大写，如 "CN"）；找不到返回 nil。
    /// 兼容的记录结构：
    /// - GeoIP2-Country / GeoLite2-Country：{"country": {"iso_code": "CN", …}, …}
    ///   （country 缺失时退回 registered_country.iso_code）；
    /// - Country.mmdb 常见变体：{"country": {"iso_code": …}}（同上）、
    ///   {"iso_code": "CN"}、{"country_code": "CN"}、{"country": "CN"}，
    ///   以及记录本身就是字符串 "CN"。
    public func countryCode(forIP ip: String) -> String? {
        resultCacheLock.lock()
        if let cached = countryCache[ip] {
            resultCacheLock.unlock()
            return cached
        }
        if countryMisses.contains(ip) {
            resultCacheLock.unlock()
            return nil
        }
        resultCacheLock.unlock()
        let code = lookup(ip: ip).flatMap {
            Self.countryCode(from: $0)
        }
        resultCacheLock.lock()
        if countryCache.count + countryMisses.count
            >= Self.resultCacheLimit {
            countryCache.removeAll()
            countryMisses.removeAll()
        }
        if let code {
            countryCache[ip] = code
        } else {
            countryMisses.insert(ip)
        }
        resultCacheLock.unlock()
        return code
    }

    static func countryCode(from record: GeoIPValue) -> String? {
        func normalized(_ s: String?) -> String? {
            guard let s else { return nil }
            let code = s.trimmingCharacters(in: .whitespaces).uppercased()
            // 国家码为 2 字符（如 CN / A1）；个别 Country.mmdb 对内网返回 LAN。
            guard (2...3).contains(code.count),
                  code.allSatisfy({ $0.isLetter || $0.isNumber }) else { return nil }
            return code
        }
        if let code = normalized(record.stringValue) { return code }
        guard case .map = record else { return nil }
        for key in ["country", "registered_country"] {
            guard let node = record[key] else { continue }
            if let code = normalized(node.stringValue) { return code }
            for field in ["iso_code", "country_code", "code"] {
                if let code = normalized(node[field]?.stringValue) { return code }
            }
        }
        for field in ["iso_code", "country_code", "code"] {
            if let code = normalized(record[field]?.stringValue) { return code }
        }
        return nil
    }

    /// 查 IP 的 ASN 信息（GeoLite2-ASN 记录：
    /// {"autonomous_system_number": 13335,
    ///  "autonomous_system_organization": "..."}，兼容 asn/org 变体）。
    public func asnInfo(forIP ip: String)
        -> (number: UInt64, organization: String?)? {
        resultCacheLock.lock()
        if let cached = asnCache[ip] {
            resultCacheLock.unlock()
            return cached
        }
        if asnMisses.contains(ip) {
            resultCacheLock.unlock()
            return nil
        }
        resultCacheLock.unlock()
        let info = lookup(ip: ip).flatMap {
            Self.asnInfo(from: $0)
        }
        resultCacheLock.lock()
        if asnCache.count + asnMisses.count
            >= Self.resultCacheLimit {
            asnCache.removeAll()
            asnMisses.removeAll()
        }
        if let info {
            asnCache[ip] = info
        } else {
            asnMisses.insert(ip)
        }
        resultCacheLock.unlock()
        return info
    }

    static func asnInfo(from record: GeoIPValue)
        -> (number: UInt64, organization: String?)? {
        func number(_ value: GeoIPValue?) -> UInt64? {
            guard let value else { return nil }
            if let n = value.uintValue { return n }
            if case .int(let n) = value, n >= 0 { return UInt64(n) }
            if let text = value.stringValue {
                return UInt64(text.trimmingCharacters(in: .whitespaces))
            }
            return nil
        }
        for key in ["autonomous_system_number", "asn", "as_number",
                    "autonomousSystemNumber"] {
            if let n = number(record[key]) {
                let org = ["autonomous_system_organization", "organization",
                           "org", "as_name", "name"]
                    .compactMap { record[$0]?.stringValue }.first
                return (n, org)
            }
        }
        if let n = number(record) { return (n, nil) }
        return nil
    }

    // MARK: 搜索树遍历

    private enum Traversal {
        case empty          // 记录 == node_count，或损坏的指针
        case data(Int)      // 数据段绝对偏移
        case node(Int)      // bit 走完仍在内部节点（前缀遍历时出现）
    }

    /// 沿 IP 字节逐 bit 遍历（免此前每查询展开
    /// 32/128 元素 bits 数组的分配）。
    private func traverse(ipBytes: [UInt8],
                          startNode: Int) -> Traversal {
        Self.traverse(bytes: data, metadata: metadata,
                      markerOffset: markerOffset,
                      bitCount: ipBytes.count * 8,
                      bitAt: { index in
                          (ipBytes[index / 8]
                              >> (7 - index % 8)) & 1
                      },
                      startNode: startNode)
    }

    private func lookupIPv4InIPv6Tree(_ v4: [UInt8]) -> Traversal {
        if let prefix = ipv4Prefix {
            switch prefix {
            case .data:
                return prefix   // ::/96 之上已有整段记录，覆盖全部 IPv4
            case .node(let start):
                let result = traverse(ipBytes: v4, startNode: start)
                if case .data = result { return result }
            case .empty:
                break
            }
        }
        // 退路：IPv4 只存放在 ::ffff:0:0/96 之下的库
        // （80 个 0 bit + 16 个 1 bit，免前缀数组分配）。
        let mapped = Self.traverse(
            bytes: data, metadata: metadata,
            markerOffset: markerOffset, bitCount: 96,
            bitAt: { $0 < 80 ? 0 : 1 }, startNode: 0)
        switch mapped {
        case .data(let offset):
            return .data(offset)
        case .node(let start):
            return traverse(ipBytes: v4, startNode: start)
        case .empty:
            return .empty
        }
    }

    private static func traverse(bytes: Data, metadata: GeoIPMetadata,
                                 markerOffset: Int, bitCount: Int,
                                 bitAt: (Int) -> UInt8,
                                 startNode: Int) -> Traversal {
        var node = startNode
        for index in 0..<bitCount {
            switch interpret(record: node, metadata: metadata, markerOffset: markerOffset) {
            case .node(let current):
                guard let record = readRecord(bytes: bytes, metadata: metadata,
                                              node: current,
                                              right: bitAt(index) == 1) else {
                    return .empty
                }
                node = record
            case let leaf:
                return leaf   // 提前到达叶子，剩余 bit 不再影响结果
            }
        }
        return interpret(record: node, metadata: metadata, markerOffset: markerOffset)
    }

    /// 记录值 → 遍历状态。数据指针须落在数据段内，越界按损坏处理（无数据）。
    private static func interpret(record: Int, metadata: GeoIPMetadata,
                                  markerOffset: Int) -> Traversal {
        if record < metadata.nodeCount { return .node(record) }
        if record == metadata.nodeCount { return .empty }
        let offset = record - metadata.nodeCount + metadata.searchTreeSize
        guard offset >= metadata.searchTreeSize + dataSeparatorSize,
              offset < markerOffset else { return .empty }
        return .data(offset)
    }

    /// 读节点的一条记录。node 必须 < node_count（调用方已保证），
    /// 偏移因此必在搜索树内；仍做边界检查防坏 metadata。
    private static func readRecord(bytes: Data, metadata: GeoIPMetadata,
                                   node: Int, right: Bool) -> Int? {
        let nodeByteSize = metadata.recordSize / 4   // 24→6，28→7，32→8
        let base = node * nodeByteSize
        guard base >= 0, base + nodeByteSize <= metadata.searchTreeSize,
              base + nodeByteSize <= bytes.count else { return nil }
        switch metadata.recordSize {
        case 24:
            let o = base + (right ? 3 : 0)
            return (Int(bytes[o]) << 16) | (Int(bytes[o + 1]) << 8) | Int(bytes[o + 2])
        case 28:
            // 中间字节高 4 位是左记录的最高位，低 4 位是右记录的最高位。
            let middle = bytes[base + 3]
            if right {
                return (Int(middle & 0x0F) << 24)
                    | (Int(bytes[base + 4]) << 16)
                    | (Int(bytes[base + 5]) << 8)
                    | Int(bytes[base + 6])
            }
            return (Int(middle & 0xF0) << 20)
                | (Int(bytes[base]) << 16)
                | (Int(bytes[base + 1]) << 8)
                | Int(bytes[base + 2])
        default: // 32
            let o = base + (right ? 4 : 0)
            return (Int(bytes[o]) << 24) | (Int(bytes[o + 1]) << 16)
                | (Int(bytes[o + 2]) << 8) | Int(bytes[o + 3])
        }
    }

    private func logCorruptOnce(_ message: String) {
        logLock.lock()
        let shouldLog = !didLogCorruptRecord
        didLogCorruptRecord = true
        logLock.unlock()
        if shouldLog {
            OrbitLog.error(.system, "GeoIP 数据库损坏，后续同类错误不再提示：\(message)")
        }
    }

    // MARK: IP 解析

    private enum ParsedIP {
        case v4([UInt8])   // 4 字节
        case v6([UInt8])   // 16 字节
    }

    /// 解析 IP 字面量（容忍首尾空白、[::1] 方括号、IPv6 zone id）。
    /// 域名返回 nil。是否 IP 供 RuleEngine 判断命中前提。
    static func isIPAddress(_ s: String) -> Bool { parseIP(s) != nil }

    private static func parseIP(_ s: String) -> ParsedIP? {
        // 首尾为 ASCII 非空白时免 trimming 分配
        // （热路径 host/IP 均无空白）；其余走原
        // trimming 口径（含 Unicode 空白）。
        var text = s
        if let first = s.utf8.first, let last = s.utf8.last,
           first > 0x20, last > 0x20, first < 0x80, last < 0x80 {
            // 无首尾空白，text 即原文
        } else {
            text = s.trimmingCharacters(in: .whitespaces)
        }
        if text.hasPrefix("["), text.hasSuffix("]"), text.count > 2 {
            text = String(text.dropFirst().dropLast())
        }
        if text.contains(":") {
            if let zone = text.firstIndex(of: "%") {
                text = String(text[..<zone])
            }
            var addr = in6_addr()
            guard inet_pton(AF_INET6, text, &addr) == 1 else { return nil }
            return .v6(withUnsafeBytes(of: &addr) { Array($0) })
        }
        var addr = in_addr()
        guard inet_pton(AF_INET, text, &addr) == 1 else { return nil }
        // in_addr.s_addr 为网络字节序，逐字节取出即点分顺序。
        return .v4(withUnsafeBytes(of: &addr) { Array($0) })
    }

    /// ::ffff:a.b.c.d 抽出 IPv4 部分；非 mapped 返回 nil。
    private static func mappedIPv4(_ v6: [UInt8]) -> [UInt8]? {
        guard v6.count == 16,
              v6[0..<10].allSatisfy({ $0 == 0 }),
              v6[10] == 0xFF, v6[11] == 0xFF else { return nil }
        return Array(v6[12..<16])
    }

}

// MARK: - 下载与缓存（模式同 RemoteResources）

/// GeoIP 数据库的下载、App Group 缓存与共享单例。
///
/// 缓存布局：<App Group>/GeoIP/<SHA256(URL)>.mmdb + 同名 .json（fetchedAt）。
/// 文件名只含哈希，下载链接（含可能的 token）不落盘；错误信息只带主机名。
/// 下载先落临时文件、mmap 解析校验通过才覆盖缓存与当前库，失败保留旧库。
///
/// 来源优先级：用户配置的 geoip-db-url / asn-db-url（http 直链按间隔
/// 更新、本地文件直接 mmap）> 内置 DB-IP Lite 库（随 App 打包，
/// 随发版更新）。未配置时用内置库；用户库尚无缓存/损坏时先回退
/// 内置库，刷新成功后切换。geoip-db-url = none 可关闭，= bundled
/// 强制内置。本地未打包数据（未跑 fetch 脚本）时内置库不存在，
/// 行为与无内置库一致并在状态中明示。
public final class GeoIPStore {
    public static let shared = GeoIPStore()
    /// ASN 库（[General] asn-db-url）：与 GeoIP 共用 MMDB 读取/缓存，
    /// 内置 DB-IP ASN Lite，未配置时 IP-ASN / $utils.ipasn 直接可用。
    public static let asnShared = GeoIPStore(configKey: "asn-db-url",
                                             label: "ASN")
    private let configKey: String
    private let label: String
    /// 内置库文件（nil 表示禁用内置或本地未打包数据）。
    private let bundledDatabaseURL: URL?
    /// 内置库来源标识（与用户 URL 区分，仅内存比对）。
    private var bundledSource: String? {
        bundledDatabaseURL.map { "bundled:\($0.lastPathComponent)" }
    }

    /// 未写 geoip-db-update-interval 时的默认刷新间隔（秒）。
    public static let defaultUpdateInterval = RemoteResources.defaultUpdateInterval
    /// 单次下载大小上限（落盘文件大小，非内存）：下载走 download
    /// task 落盘 + mmap，City 级别百 MB 库也不占扩展内存；
    /// 上限只防错误链接拉到无界文件。
    public static let maxResponseBytes = 256 * 1024 * 1024
    /// 单次下载超时（秒）：City 库百 MB 量级，给得比规则集宽。
    public static let downloadTimeout: TimeInterval = 120

    private let lock = NSLock()
    private var _current: GeoIPDatabase?
    /// 当前库的来源标识（geoip-db-url 原文，仅内存比对用，不落日志/状态）。
    private var _currentSource: String?
    /// 最近一次加载/刷新状态（失败保留旧库等），同步持久化到 App Group
    /// 供设置页展示，避免换源失败静默继续用旧库却无任何提示。
    private var _lastStatus: String?

    /// - useBundledDatabase: 未配置用户库时是否启用内置 DB-IP Lite
    ///   （默认启用；测试可关）。
    /// - bundledDatabaseURL: 注入内置库路径（测试用）；nil 时按
    ///   configKey 从 App bundle 定位（geoip→Country、asn→ASN）。
    public init(configKey: String = "geoip-db-url", label: String = "GeoIP",
                useBundledDatabase: Bool = true,
                bundledDatabaseURL: URL? = nil) {
        self.configKey = configKey
        self.label = label
        if let bundledDatabaseURL {
            self.bundledDatabaseURL = bundledDatabaseURL
        } else if useBundledDatabase {
            self.bundledDatabaseURL = BundledData.url(
                for: configKey == "asn-db-url" ? .asn : .geoIPCountry)
        } else {
            self.bundledDatabaseURL = nil
        }
    }

    /// 当前库是否为内置库（设置页展示来源用）。
    public var isUsingBundledDatabase: Bool {
        currentSource != nil && currentSource == bundledSource
    }

    /// 是否有内置库可用（已打包且文件存在）。
    public var hasBundledDatabase: Bool { bundledDatabaseURL != nil }

    /// 同步加载内置库并设为当前库；无内置/加载失败返回 nil 不动旧库。
    @discardableResult
    private func loadBundled() -> GeoIPDatabase? {
        guard let url = bundledDatabaseURL, let source = bundledSource
        else { return nil }
        if currentSource == source, let current { return current }
        do {
            let db = try GeoIPDatabase(contentsOf: url)
            setCurrent(db, source: source)
            return db
        } catch {
            OrbitLog.warn(.system, "\(label) 内置库加载失败：\(error)")
            return nil
        }
    }

    /// 当前已加载的库；未加载为 nil。线程安全。
    public var current: GeoIPDatabase? {
        lock.lock(); defer { lock.unlock() }
        return _current
    }

    public func setCurrent(_ database: GeoIPDatabase?) {
        lock.lock(); defer { lock.unlock() }
        _current = database
        if database == nil { _currentSource = nil }
    }

    /// 卸载当前库（内存回收用）：解除 mmap 归还触页，
    /// 来源标识一并清，下次 applyCached/refresh 按
    /// 配置重新加载。引擎仍引用该库时不要调用
    /// （调用方先确认 engine.geoIP/asnDatabase 为 nil）。
    public func unload() {
        setCurrent(nil)
    }

    /// 当前库来源（与配置 geoip-db-url 比对用）；未加载为 nil。
    public var currentSource: String? {
        lock.lock(); defer { lock.unlock() }
        return _currentSource
    }

    /// 最近状态说明；nil 表示无异常（或从未加载）。
    public var lastStatus: String? {
        lock.lock(); defer { lock.unlock() }
        return _lastStatus
    }

    private func setCurrent(_ database: GeoIPDatabase, source: String) {
        lock.lock(); defer { lock.unlock() }
        _current = database
        _currentSource = source
    }

    /// 记录状态：内存 + App Group 持久化 + 日志，三处一致不静默。
    private func recordStatus(_ status: String?) {
        lock.lock()
        _lastStatus = status
        lock.unlock()
        if configKey == "geoip-db-url" {
            SharedConfig.saveGeoIPStatus(status)
        }
        if let status {
            OrbitLog.info(.system, "\(label) 状态：\(status)")
        }
    }

    /// 来源主机名（状态/日志只带主机，不带完整 URL 防 token 泄漏）。
    private static func sourceHost(_ urlString: String) -> String {
        if urlString.hasPrefix("/") { return "本地文件" }
        return URL(string: urlString)?.host ?? "未知主机"
    }

    // MARK: 配置读取

    /// [General] geoip-db-url（键名大小写不敏感）；未配置/为空返回 nil。
    /// 支持 http(s) 直链、file:// URL 与本地绝对路径。
    public static func configuredURL(profile: Profile) -> String? {
        configuredURL(profile: profile, key: "geoip-db-url")
    }

    static func configuredURL(profile: Profile, key wanted: String) -> String? {
        for (key, value) in profile.general
        where key.lowercased() == wanted {
            let trimmed = value.trimmingCharacters(in: .whitespaces)
            return trimmed.isEmpty ? nil : trimmed
        }
        return nil
    }

    /// 刷新间隔（秒）：geoip-db-update-interval 优先，其次 geoip-update-interval、
    /// update-interval；未配置或不合法用默认值，<=0 同样用默认值防频繁下载。
    public static func updateInterval(profile: Profile) -> Int {
        let keys = ["geoip-db-update-interval", "geoip-update-interval",
                    "update-interval"]
        for wanted in keys {
            for (key, value) in profile.general where key.lowercased() == wanted {
                if let seconds = Int(value.trimmingCharacters(in: .whitespaces)),
                   seconds > 0 {
                    return seconds
                }
            }
        }
        return defaultUpdateInterval
    }

    // MARK: 缓存读写

    private struct CacheMetadata: Codable {
        var fetchedAt: TimeInterval   // epoch 秒
    }

    private static func resolvedDirectory(_ override: URL?) -> URL? {
        if let override { return override }
        if let group = FileManager.default
            .containerURL(forSecurityApplicationGroupIdentifier: SharedConfig.appGroup) {
            return group.appendingPathComponent("GeoIP", isDirectory: true)
        }
        // 无 App Group（未配 entitlement / 单元测试宿主）时退回 Caches，功能不中断。
        return FileManager.default.urls(for: .cachesDirectory, in: .userDomainMask)
            .first?.appendingPathComponent("GeoIP", isDirectory: true)
    }

    private static func cacheURLs(for urlString: String,
                                  directory: URL?) -> (db: URL, meta: URL)? {
        guard let dir = resolvedDirectory(directory) else { return nil }
        let key = RemoteResources.cacheKey(for: urlString)
        return (dir.appendingPathComponent(key + ".mmdb"),
                dir.appendingPathComponent(key + ".json"))
    }

    /// 缓存库文件路径（存在且非空才返回）；加载时直接 mmap 此文件，
    /// 不把整库读进内存。directory 仅供测试注入。
    public static func cachedFileURL(for urlString: String,
                                     directory: URL? = nil) -> URL? {
        guard let urls = cacheURLs(for: urlString, directory: directory),
              let attrs = try? FileManager.default
                .attributesOfItem(atPath: urls.db.path),
              let size = attrs[.size] as? NSNumber, size.intValue > 0 else {
            return nil
        }
        return urls.db
    }

    /// 缓存拉取时间（只读元数据/文件时间，不读库文件本身）。
    static func cachedFetchedAt(for urlString: String,
                                directory: URL? = nil) -> Date? {
        guard let urls = cacheURLs(for: urlString, directory: directory),
              FileManager.default.fileExists(atPath: urls.db.path) else {
            return nil
        }
        if let metaData = SharedFileCoordinator.read(urls.meta),
           let meta = try? JSONDecoder().decode(CacheMetadata.self,
                                                from: metaData) {
            return Date(timeIntervalSince1970: meta.fetchedAt)
        }
        if let attrs = try? FileManager.default
            .attributesOfItem(atPath: urls.db.path),
           let mtime = attrs[.modificationDate] as? Date {
            return mtime
        }
        return .distantPast
    }

    /// 把已下载落盘的库文件原子换入缓存（rename 替换：正在 mmap
    /// 旧缓存的进程继续读旧 inode，不受影响）并写拉取时间。
    /// 成功返回缓存文件路径，失败返回 nil（临时文件由调用方清理）。
    static func storeCachedFile(from sourceURL: URL, for urlString: String,
                                fetchedAt: Date = Date(),
                                directory: URL? = nil) -> URL? {
        SharedFileCoordinator.withLock {
            guard let urls = cacheURLs(for: urlString, directory: directory)
            else { return nil }
            do {
                try FileManager.default.createDirectory(
                    at: urls.db.deletingLastPathComponent(),
                    withIntermediateDirectories: true)
                if FileManager.default.fileExists(atPath: urls.db.path) {
                    _ = try FileManager.default.replaceItemAt(
                        urls.db, withItemAt: sourceURL)
                } else {
                    try FileManager.default.moveItem(at: sourceURL,
                                                     to: urls.db)
                }
                let meta = CacheMetadata(
                    fetchedAt: fetchedAt.timeIntervalSince1970)
                _ = SharedFileCoordinator.write(
                    try JSONEncoder().encode(meta), to: urls.meta)
                return urls.db
            } catch {
                return nil
            }
        }
    }

    /// 读缓存原文与拉取时间（整库读入内存，仅供测试/小库场景；
    /// 正式加载走 cachedFileURL + mmap）。无缓存返回 nil。
    public static func cachedData(for urlString: String,
                                  directory: URL? = nil) -> (data: Data, fetchedAt: Date)? {
        return SharedFileCoordinator.withLock {
        guard let urls = cacheURLs(for: urlString, directory: directory),
              let data = SharedFileCoordinator.read(urls.db), !data.isEmpty else {
            return nil
        }
        var fetchedAt: Date?
        if let metaData = SharedFileCoordinator.read(urls.meta),
           let meta = try? JSONDecoder().decode(CacheMetadata.self, from: metaData) {
            fetchedAt = Date(timeIntervalSince1970: meta.fetchedAt)
        } else if let attrs = try? FileManager.default
            .attributesOfItem(atPath: urls.db.path),
                  let mtime = attrs[.modificationDate] as? Date {
            fetchedAt = mtime
        }
        return (data, fetchedAt ?? .distantPast)
    
        }
    }

    /// 写缓存（原文 + 元数据，均原子写）。成功返回 true。
    @discardableResult
    public static func storeCached(data: Data, for urlString: String,
                                   fetchedAt: Date = Date(),
                                   directory: URL? = nil) -> Bool {
        return SharedFileCoordinator.withLock {
        guard let urls = cacheURLs(for: urlString, directory: directory) else {
            return false
        }
        do {
            try FileManager.default.createDirectory(
                at: urls.db.deletingLastPathComponent(),
                withIntermediateDirectories: true)
            guard SharedFileCoordinator.write(data, to: urls.db) else {
                return false
            }
            let meta = CacheMetadata(fetchedAt: fetchedAt.timeIntervalSince1970)
            return SharedFileCoordinator.write(
                try JSONEncoder().encode(meta), to: urls.meta)
        } catch {
            return false
        }
    
        }
    }

    /// 删除某个 URL 的缓存。
    public static func removeCached(for urlString: String, directory: URL? = nil) {
        guard let urls = cacheURLs(for: urlString, directory: directory) else { return }
        SharedFileCoordinator.withLock {
            SharedFileCoordinator.remove(urls.db)
            SharedFileCoordinator.remove(urls.meta)
        }
    }

    /// 是否需要刷新：无缓存，或距上次拉取已超过 interval 秒。
    /// 只看元数据，不读库文件（mmap 场景不触页）。
    public static func isStale(urlString: String, interval: Int,
                               now: Date = Date(), directory: URL? = nil) -> Bool {
        guard cachedFileURL(for: urlString, directory: directory) != nil,
              let fetchedAt = cachedFetchedAt(for: urlString,
                                              directory: directory) else {
            return true
        }
        let effective = interval > 0 ? interval : defaultUpdateInterval
        return now.timeIntervalSince(fetchedAt) >= TimeInterval(effective)
    }

    // MARK: 加载 / 刷新

    /// 配置值特殊形态：none/off 关闭该库，bundled 强制内置库。
    private enum ConfiguredSource {
        case disabled
        case bundled
        case user(String)
    }

    private func configuredSource(profile: Profile) -> ConfiguredSource? {
        guard let value = Self.configuredURL(profile: profile, key: configKey)
        else { return nil }
        switch value.lowercased() {
        case "none", "off", "disabled": return .disabled
        case "bundled", "builtin": return .bundled
        default: return .user(value)
        }
    }

    /// 同步加载当前应使用的库，启动时让引擎立刻可用（全部 mmap）。
    /// - 未配置 geoip-db-url：用内置库（未打包数据时清空并明示）；
    /// - = none：清空当前库；= bundled：强制内置库；
    /// - 配置了用户库：本地文件直接 mmap，http 库用缓存 mmap；
    ///   缓存缺失/损坏/本地文件失败时保留已有旧库，无旧库则回退
    ///   内置库，状态中明示，刷新成功后切换到用户库。
    @discardableResult
    public func loadCached(profile: Profile, directory: URL? = nil) -> GeoIPDatabase? {
        switch configuredSource(profile: profile) {
        case .disabled:
            setCurrent(nil)
            recordStatus(nil)
            return nil
        case .bundled, nil:
            if let db = loadBundled() {
                recordStatus(nil)
                return db
            }
            setCurrent(nil)
            recordStatus("\(label) 内置库未打包（构建时未下载数据），"
                         + "配置 \(configKey) 后可用")
            return nil
        case .user(let urlString):
            return loadUserDatabase(urlString: urlString, directory: directory)
        }
    }

    private func loadUserDatabase(urlString: String,
                                  directory: URL?) -> GeoIPDatabase? {
        let host = Self.sourceHost(urlString)
        let sourceChanged = currentSource != nil && currentSource != urlString
            && !isUsingBundledDatabase
        if let localURL = Self.localFileURL(urlString) {
            do {
                setCurrent(try GeoIPDatabase(contentsOf: localURL),
                           source: urlString)
                recordStatus(nil)
            } catch {
                // 本地文件失败：保留旧库，无旧库回退内置，均明示状态。
                let fallback = current ?? loadBundled()
                recordStatus(fallback == nil
                    ? "\(label) 本地文件加载失败（\(host)），当前无可用库：\(error)"
                    : "\(label) 本地文件加载失败（\(host)），"
                      + "\(isUsingBundledDatabase ? "暂用内置库" : "保留旧库")继续使用：\(error)")
            }
            return current
        }
        if let cacheURL = Self.cachedFileURL(for: urlString,
                                             directory: directory) {
            do {
                setCurrent(try GeoIPDatabase(contentsOf: cacheURL),
                           source: urlString)
                recordStatus(nil)
                return current
            } catch {
                let fallback = current ?? loadBundled()
                recordStatus(fallback == nil
                    ? "\(label) 缓存损坏（\(host)），当前无可用库，等待刷新下载"
                    : "\(label) 用户库缓存损坏（\(host)），"
                      + "\(isUsingBundledDatabase ? "暂用内置库" : "保留旧库")，等待刷新下载")
                return current
            }
        }
        // 用户库尚无缓存：旧库暂保留，无旧库先用内置库，
        // 状态明确标注，刷新下载成功后切换。
        if current != nil, !isUsingBundledDatabase {
            recordStatus(sourceChanged
                ? "\(label) 已换源（\(host)）但新源尚无缓存，暂保留旧库，刷新成功后切换"
                : "\(label) 缓存缺失（\(host)），暂保留内存中的旧库，刷新成功后更新")
        } else if loadBundled() != nil {
            recordStatus("\(label) 用户库尚无缓存（\(host)），暂用内置库，刷新下载成功后切换")
        } else {
            recordStatus("\(label) 尚无缓存（\(host)），刷新下载成功后规则才命中")
        }
        return current
    }

    /// loadCached + 注入引擎（同 RemoteResources.applyCached 的用法）。
    @discardableResult
    public func applyCached(profile: Profile, engine: RuleEngine,
                            directory: URL? = nil) -> GeoIPDatabase? {
        let db = loadCached(profile: profile, directory: directory)
        if configKey == "asn-db-url" { engine.asnDatabase = db }
        else { engine.geoIP = db }
        return db
    }

    /// 按 update-interval 下载刷新用户库（force 时无视间隔）。
    /// 未配置/=bundled 时确保内置库已加载即返回（内置库随 App
    /// 发版更新，不在线下载）；=none 清空。用户库成功：落盘下载 →
    /// mmap 校验解析 → 原子换入缓存 → mmap 当前库，全程不整载内存。
    /// 失败：保留旧缓存与旧库（无旧库时回退内置），返回错误列表
    /// （空表示成功/无需刷新），错误不含完整 URL。
    /// disable-geoip-db-auto-update（ASN 库对应
    /// disable-asn-db-auto-update）：true 时自动刷新不
    /// 下载，只用缓存/内置；手动 force 仍可下载。
    public static func autoUpdateDisabled(profile: Profile,
                                          configKey: String) -> Bool {
        let key = configKey == "asn-db-url"
            ? "disable-asn-db-auto-update"
            : "disable-geoip-db-auto-update"
        return profile.generalBool(key)
    }

    public func refresh(profile: Profile, force: Bool = false,
                        directory: URL? = nil) async -> [String] {
        if !force, Self.autoUpdateDisabled(
            profile: profile, configKey: configKey) {
            _ = loadCached(profile: profile, directory: directory)
            recordStatus("\(label) 自动更新已禁用"
                + "（disable-geoip-db-auto-update），使用缓存/内置库")
            return []
        }
        switch configuredSource(profile: profile) {
        case .disabled:
            setCurrent(nil)
            recordStatus(nil)
            return []
        case .bundled, nil:
            _ = loadCached(profile: profile, directory: directory)
            return []
        case .user(let urlString):
            return await refreshUserDatabase(
                urlString: urlString, profile: profile,
                force: force, directory: directory)
        }
    }

    private func refreshUserDatabase(urlString: String, profile: Profile,
                                     force: Bool,
                                     directory: URL?) async -> [String] {
        // 失败时当前可用库的如实描述（旧用户库/内置库/无库）。
        func fallbackNote() -> String {
            if current == nil { _ = loadBundled() }
            if current == nil { return "当前无可用库" }
            return isUsingBundledDatabase ? "暂用内置库" : "保留旧库"
        }
        if let localURL = Self.localFileURL(urlString) {
            // 本地文件不走缓存；未强制且已有库时不重复打开。
            if !force, current != nil, currentSource == urlString { return [] }
            do {
                setCurrent(try GeoIPDatabase(contentsOf: localURL),
                           source: urlString)
                recordStatus(nil)
                return []
            } catch {
                let message = "\(label) 数据库本地文件加载失败，"
                    + "\(fallbackNote())：\(error)"
                recordStatus(message)
                return [message]
            }
        }
        guard let url = URL(string: urlString),
              let scheme = url.scheme?.lowercased(),
              scheme == "http" || scheme == "https", url.host != nil else {
            let message = "\(label) 数据库地址无效"
                + "（仅支持 http/https 直链或本地文件），\(fallbackNote())"
            recordStatus(message)
            return [message]
        }
        let host = url.host ?? "未知主机"
        func fail(_ message: String) -> [String] {
            recordStatus(message)
            return [message]
        }
        if !force,
           !Self.isStale(urlString: urlString,
                         interval: Self.updateInterval(profile: profile),
                         directory: directory) {
            // 缓存还新鲜：确保当前库已从该源缓存 mmap 加载，不下载。
            if current == nil || currentSource != urlString {
                _ = loadCached(profile: profile, directory: directory)
            }
            return []
        }
        var downloadedURL: URL?
        defer {
            if let downloadedURL {
                try? FileManager.default.removeItem(at: downloadedURL)
            }
        }
        do {
            let fileURL = try await Self.downloadToFile(url: url)
            downloadedURL = fileURL
            let size = (try? FileManager.default
                .attributesOfItem(atPath: fileURL.path)[.size] as? NSNumber)?
                .intValue ?? 0
            guard size > 0 else {
                return fail("\(label) 数据库下载失败（\(host)）：响应为空，\(fallbackNote())")
            }
            // 只读文件头 2 字节识别压缩包，不整读。
            let head = Self.fileHead(fileURL, count: 2)
            if head == [0x1F, 0x8B] {
                return fail("\(label) 数据库下载失败（\(host)）：响应是 gzip 压缩包，"
                        + "请改用未压缩 .mmdb 直链，\(fallbackNote())")
            }
            if head == [0x50, 0x4B] {   // "PK" zip
                return fail("\(label) 数据库下载失败（\(host)）：响应是 zip 压缩包，"
                        + "请改用未压缩 .mmdb 直链，\(fallbackNote())")
            }
            // mmap 校验解析通过才换入缓存，避免错误页冲掉可用旧库。
            _ = try GeoIPDatabase(contentsOf: fileURL)
            var errors: [String] = []
            if let cacheURL = Self.storeCachedFile(
                from: fileURL, for: urlString, directory: directory) {
                downloadedURL = nil   // 已移入缓存，不再清理
                setCurrent(try GeoIPDatabase(contentsOf: cacheURL),
                           source: urlString)
            } else {
                // 缓存写失败：本次运行直接 mmap 临时文件，
                // 文件保留到进程结束（defer 清理会让映射失效，故保留）。
                errors.append("\(label) 数据库缓存写入失败（\(host)），本次运行仍使用新库")
                setCurrent(try GeoIPDatabase(contentsOf: fileURL),
                           source: urlString)
                downloadedURL = nil
            }
            recordStatus(errors.isEmpty ? nil : errors.joined(separator: "；"))
            return errors
        } catch let error as GeoIPError {
            return fail("\(label) 数据库下载失败（\(host)）：\(error.description)，\(fallbackNote())")
        } catch let error as DownloadError {
            return fail("\(label) 数据库下载失败（\(host)）：\(error.description)，\(fallbackNote())")
        } catch {
            return fail("\(label) 数据库下载失败（\(host)）：\(error.localizedDescription)，\(fallbackNote())")
        }
    }

    /// 读文件头若干字节（识别压缩包魔数用）。
    private static func fileHead(_ url: URL, count: Int) -> [UInt8] {
        guard let handle = try? FileHandle(forReadingFrom: url) else {
            return []
        }
        defer { try? handle.close() }
        let data = handle.readData(ofLength: count)
        return [UInt8](data)
    }

    /// refresh + 成功后把当前库注入同一引擎。
    @discardableResult
    public func refresh(profile: Profile, engine: RuleEngine, force: Bool = false,
                        directory: URL? = nil) async -> [String] {
        let errors = await refresh(profile: profile, force: force, directory: directory)
        if configKey == "asn-db-url" { engine.asnDatabase = current }
        else { engine.geoIP = current }
        return errors
    }

    /// file:// URL 或本地绝对路径 → 文件 URL；http(s) 等返回 nil。
    private static func localFileURL(_ urlString: String) -> URL? {
        if urlString.hasPrefix("/") {
            return URL(fileURLWithPath: urlString)
        }
        if let url = URL(string: urlString), url.isFileURL {
            return url
        }
        return nil
    }

    // MARK: 下载（download task 落盘 + 限长，不整载内存）

    private enum DownloadError: Error, CustomStringConvertible {
        case httpStatus(Int)
        case tooLarge
        case transport(String)

        var description: String {
            switch self {
            case .httpStatus(let code): return "HTTP \(code)"
            case .tooLarge:
                return "响应超过 \(GeoIPStore.maxResponseBytes / 1024 / 1024)MB 上限"
            case .transport(let message): return message
            }
        }
    }

    /// download task 委托：响应直接落系统临时文件，进度回调里
    /// 检查已写字节数超限即取消；完成时把文件移到自有临时路径
    /// （系统临时文件在回调返回后即被删除，必须同步移走）。
    private final class DownloadDelegate: NSObject, URLSessionDownloadDelegate {
        private let limit: Int64
        private var failure: DownloadError?
        private var downloadedURL: URL?
        private var continuation: CheckedContinuation<URL, Error>?
        private var task: URLSessionDownloadTask?
        private var cancelRequested = false
        private var redirectHops = 0
        private let stateLock = NSLock()

        init(limit: Int) { self.limit = Int64(limit) }

        func start(session: URLSession, request: URLRequest,
                   continuation: CheckedContinuation<URL, Error>) {
            stateLock.lock()
            self.continuation = continuation
            let task = session.downloadTask(with: request)
            self.task = task
            let cancelled = cancelRequested
            stateLock.unlock()
            if cancelled { task.cancel() } else { task.resume() }
        }

        func cancel() {
            stateLock.lock()
            cancelRequested = true
            let task = self.task
            stateLock.unlock()
            task?.cancel()
        }

        private func finish(with result: Result<URL, Error>) {
            stateLock.lock()
            let continuation = self.continuation
            self.continuation = nil
            stateLock.unlock()
            continuation?.resume(with: result)
        }

        func urlSession(
            _ session: URLSession, task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            // https 不得降级 http（GeoIP 库被明文
            // 注入等于分流判定被劫持），最多 5 跳，
            // 与脚本/订阅下载同口径。
            redirectHops += 1
            let from = response.url ?? task.currentRequest?.url
            if let from, let to = request.url,
               let reason = ScriptStore.redirectRejection(
                   from: from, to: to, hop: redirectHops) {
                failure = .transport(
                    "重定向被拒绝（\(reason)）")
                completionHandler(nil)
                return
            }
            completionHandler(request)
        }

        func urlSession(_ session: URLSession,
                        downloadTask: URLSessionDownloadTask,
                        didWriteData bytesWritten: Int64,
                        totalBytesWritten: Int64,
                        totalBytesExpectedToWrite: Int64) {
            if totalBytesWritten > limit
                || totalBytesExpectedToWrite > limit {
                failure = .tooLarge
                downloadTask.cancel()
            }
        }

        func urlSession(_ session: URLSession,
                        downloadTask: URLSessionDownloadTask,
                        didFinishDownloadingTo location: URL) {
            if let http = downloadTask.response as? HTTPURLResponse,
               !(200...299).contains(http.statusCode) {
                failure = .httpStatus(http.statusCode)
                return
            }
            let size = (try? FileManager.default
                .attributesOfItem(atPath: location.path)[.size] as? NSNumber)?
                .int64Value ?? 0
            guard size <= limit else {
                failure = .tooLarge
                return
            }
            let dest = FileManager.default.temporaryDirectory
                .appendingPathComponent(
                    "orbit-geoip-\(UUID().uuidString).mmdb")
            do {
                try FileManager.default.moveItem(at: location, to: dest)
                downloadedURL = dest
            } catch {
                failure = .transport("下载文件落盘失败")
            }
        }

        func urlSession(_ session: URLSession, task: URLSessionTask,
                        didCompleteWithError error: Error?) {
            if let failure {
                if let downloadedURL {
                    try? FileManager.default.removeItem(at: downloadedURL)
                }
                finish(with: .failure(failure))
            } else if let error {
                finish(with: .failure(
                    DownloadError.transport(error.localizedDescription)))
            } else if let downloadedURL {
                finish(with: .success(downloadedURL))
            } else {
                finish(with: .failure(
                    DownloadError.transport("下载未产生文件")))
            }
        }
    }

    /// 下载到临时文件并返回路径（调用方负责移入缓存或删除）。
    private static func downloadToFile(url: URL) async throws -> URL {
        var request = URLRequest(url: url, timeoutInterval: downloadTimeout)
        request.setValue(RemoteResources.subscriptionUserAgents[0],
                         forHTTPHeaderField: "User-Agent")
        request.setValue("application/octet-stream, */*",
                         forHTTPHeaderField: "Accept")
        let config = URLSessionConfiguration.ephemeral
        config.timeoutIntervalForRequest = downloadTimeout
        config.timeoutIntervalForResource = downloadTimeout
        config.waitsForConnectivity = false
        // 清系统代理直连：VPN 开时系统代理指向自己
        // 隧道，GeoIP 库下载绕回隧道自依赖（同订阅）。
        config.connectionProxyDictionary = [:]
        let delegate = DownloadDelegate(limit: maxResponseBytes)
        let session = URLSession(configuration: config, delegate: delegate,
                                 delegateQueue: nil)
        defer { session.finishTasksAndInvalidate() }
        return try await withTaskCancellationHandler {
            try await withCheckedThrowingContinuation { continuation in
                delegate.start(session: session, request: request,
                               continuation: continuation)
            }
        } onCancel: {
            delegate.cancel()
        }
    }
}
