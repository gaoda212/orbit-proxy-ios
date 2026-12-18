import XCTest
@testable import Orbit

// MARK: - 最小 mmdb 构造器（仅测试用）
//
// 在内存里拼一份合法的 MaxMind DB：
//   [搜索树][16 字节零分隔][数据段][\xab\xcd\xefMaxMind.com][metadata]
// 搜索树用二叉 trie 插入若干前缀路由；数据段用编码器手写，
// 国家记录的键与国家码经 pointer 引用数据段前部的字符串池，
// 以覆盖 pointer / map / utf8_string 解码。默认 record_size=28。

private enum MMDBEncode {
    /// 控制字节 + 扩展类型字节 + size 附加字节。
    static func header(type: Int, size: Int) -> [UInt8] {
        let sizeBits: Int
        var extra: [UInt8] = []
        if size < 29 {
            sizeBits = size
        } else if size < 285 {
            sizeBits = 29
            extra = [UInt8(size - 29)]
        } else if size < 65821 {
            sizeBits = 30
            let v = size - 285
            extra = [UInt8(v >> 8), UInt8(v & 0xFF)]
        } else {
            sizeBits = 31
            let v = size - 65821
            extra = [UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
        }
        if type < 8 { return [UInt8((type << 5) | sizeBits)] + extra }
        return [UInt8(sizeBits), UInt8(type - 7)] + extra
    }

    static func string(_ s: String) -> [UInt8] {
        let utf8 = Array(s.utf8)
        return header(type: 2, size: utf8.count) + utf8
    }

    /// uint16(5) / uint32(6) / uint64(9)：最小大端字节，0 编码为 size 0。
    static func uint(type: Int, value: UInt64) -> [UInt8] {
        if value == 0 { return header(type: type, size: 0) }
        var bytes: [UInt8] = []
        var v = value
        while v > 0 { bytes.insert(UInt8(v & 0xFF), at: 0); v >>= 8 }
        return header(type: type, size: bytes.count) + bytes
    }

    static func int32(_ value: Int64, byteCount: Int) -> [UInt8] {
        let bits = UInt64(bitPattern: value)
        var bytes: [UInt8] = []
        for i in stride(from: byteCount - 1, through: 0, by: -1) {
            bytes.append(UInt8((bits >> (i * 8)) & 0xFF))
        }
        return header(type: 8, size: byteCount) + bytes
    }

    static func map(_ pairs: [(String, [UInt8])]) -> [UInt8] {
        var out = header(type: 7, size: pairs.count)
        for (key, value) in pairs { out += string(key) + value }
        return out
    }

    static func array(_ items: [[UInt8]]) -> [UInt8] {
        header(type: 11, size: items.count) + items.flatMap { $0 }
    }

    static func bool(_ value: Bool) -> [UInt8] {
        [value ? 1 : 0, 7]   // 控制字节 size 位即值，扩展类型 7 → boolean(14)
    }

    static func double(_ value: Double) -> [UInt8] {
        header(type: 3, size: 8) + bigEndian(value.bitPattern, count: 8)
    }

    static func float(_ value: Float) -> [UInt8] {
        header(type: 15, size: 4) + bigEndian(UInt64(value.bitPattern), count: 4)
    }

    static func bytes(_ raw: [UInt8]) -> [UInt8] {
        header(type: 4, size: raw.count) + raw
    }

    static func uint128(high: UInt64, low: UInt64) -> [UInt8] {
        header(type: 10, size: 16) + bigEndian(high, count: 8) + bigEndian(low, count: 8)
    }

    /// pointer：按目标偏移选档位（0 / 2048 / 526336 / 4 字节直存）。
    static func pointer(to offset: Int) -> [UInt8] {
        if offset < 2048 {
            return [UInt8(0x20 | ((offset >> 8) & 0x7)), UInt8(offset & 0xFF)]
        }
        if offset < 526336 {
            let v = offset - 2048
            return [UInt8(0x28 | ((v >> 16) & 0x7)),
                    UInt8((v >> 8) & 0xFF), UInt8(v & 0xFF)]
        }
        if offset < 526336 + (1 << 27) {
            let v = offset - 526336
            return [UInt8(0x30 | ((v >> 24) & 0x7)),
                    UInt8((v >> 16) & 0xFF), UInt8((v >> 8) & 0xFF),
                    UInt8(v & 0xFF)]
        }
        return [0x38] + bigEndian(UInt64(offset), count: 4)
    }

    static func bigEndian(_ value: UInt64, count: Int) -> [UInt8] {
        (0..<count).map { UInt8((value >> ((count - 1 - $0) * 8)) & 0xFF) }
    }
}

/// 数据段拼装：字符串先入池，记录里用 pointer 引用（同真实写入器去重做法）。
private final class DataSectionBuilder {
    private(set) var bytes: [UInt8] = []
    private var stringOffsets: [String: Int] = [:]

    @discardableResult
    func intern(_ s: String) -> Int {
        if let offset = stringOffsets[s] { return offset }
        let offset = bytes.count
        bytes += MMDBEncode.string(s)
        stringOffsets[s] = offset
        return offset
    }

    func pointer(toString s: String) -> [UInt8] {
        MMDBEncode.pointer(to: intern(s))
    }

    @discardableResult
    func appendRecord(_ record: [UInt8]) -> Int {
        let offset = bytes.count
        bytes += record
        return offset
    }

    /// {"country": {"iso_code": <pointer 国家码>}}，键亦为 pointer。
    func countryRecord(code: String) -> Int {
        appendRecord(MMDBEncode.header(type: 7, size: 1)
            + pointer(toString: "country")
            + MMDBEncode.header(type: 7, size: 1)
            + pointer(toString: "iso_code")
            + pointer(toString: code))
    }
}

private enum TrieChild {
    case empty
    case data(Int)          // 数据段偏移
    case node(TrieNode)
}

private final class TrieNode {
    var left: TrieChild = .empty
    var right: TrieChild = .empty
    func child(_ bit: UInt8) -> TrieChild { bit == 0 ? left : right }
    func setChild(_ bit: UInt8, _ child: TrieChild) {
        if bit == 0 { left = child } else { right = child }
    }
}

private enum TestMMDB {
    /// 地址字节的前 length 个 bit。
    static func prefixBits(bytes: [UInt8], length: Int) -> [UInt8] {
        var bits: [UInt8] = []
        for byte in bytes {
            for shift in stride(from: 7, through: 0, by: -1) {
                if bits.count == length { return bits }
                bits.append((byte >> shift) & 1)
            }
        }
        return bits
    }

    static func build(ipVersion: Int = 4, recordSize: Int = 28,
                      majorVersion: UInt64 = 2,
                      databaseType: String = "GeoIP2-Country",
                      dataSection: [UInt8],
                      routes: [(bits: [UInt8], dataOffset: Int)]) -> Data {
        // 建 trie。
        let root = TrieNode()
        for route in routes {
            var node = root
            for (index, bit) in route.bits.enumerated() {
                if index == route.bits.count - 1 {
                    node.setChild(bit, .data(route.dataOffset))
                } else if case .node(let next) = node.child(bit) {
                    node = next
                } else {
                    let next = TrieNode()
                    node.setChild(bit, .node(next))
                    node = next
                }
            }
        }
        // 分配节点序号（先序，根为 0）。
        var nodes: [TrieNode] = []
        var indexOf: [ObjectIdentifier: Int] = [:]
        func collect(_ node: TrieNode) {
            indexOf[ObjectIdentifier(node)] = nodes.count
            nodes.append(node)
            for child in [node.left, node.right] {
                if case .node(let next) = child { collect(next) }
            }
        }
        collect(root)
        let nodeCount = nodes.count

        func recordValue(_ child: TrieChild) -> Int {
            switch child {
            case .empty: return nodeCount
            case .data(let offset): return nodeCount + 16 + offset
            case .node(let next): return indexOf[ObjectIdentifier(next)] ?? nodeCount
            }
        }
        // 序列化搜索树（recordSize 不合法时按 28 写，仅 metadata 标错，供错误测试）。
        var tree: [UInt8] = []
        for node in nodes {
            let l = recordValue(node.left), r = recordValue(node.right)
            switch recordSize {
            case 24:
                tree += MMDBEncode.bigEndian(UInt64(l), count: 3)
                tree += MMDBEncode.bigEndian(UInt64(r), count: 3)
            case 32:
                tree += MMDBEncode.bigEndian(UInt64(l), count: 4)
                tree += MMDBEncode.bigEndian(UInt64(r), count: 4)
            default: // 28：中间字节高/低 4 位分别是左/右记录最高位
                tree += [UInt8((l >> 16) & 0xFF), UInt8((l >> 8) & 0xFF),
                         UInt8(l & 0xFF),
                         UInt8((((l >> 24) & 0xF) << 4) | ((r >> 24) & 0xF)),
                         UInt8((r >> 16) & 0xFF), UInt8((r >> 8) & 0xFF),
                         UInt8(r & 0xFF)]
            }
        }

        let metadata = MMDBEncode.map([
            ("binary_format_major_version", MMDBEncode.uint(type: 5, value: majorVersion)),
            ("binary_format_minor_version", MMDBEncode.uint(type: 5, value: 0)),
            ("build_epoch", MMDBEncode.uint(type: 9, value: 1_700_000_000)),
            ("database_type", MMDBEncode.string(databaseType)),
            ("description", MMDBEncode.map([("en", MMDBEncode.string("Test DB"))])),
            ("ip_version", MMDBEncode.uint(type: 5, value: UInt64(ipVersion))),
            ("languages", MMDBEncode.array([MMDBEncode.string("en")])),
            ("node_count", MMDBEncode.uint(type: 6, value: UInt64(nodeCount))),
            ("record_size", MMDBEncode.uint(type: 5, value: UInt64(recordSize))),
        ])

        var file = tree
        file += [UInt8](repeating: 0, count: 16)          // 数据段分隔区
        file += dataSection
        file += [0xAB, 0xCD, 0xEF] + Array("MaxMind.com".utf8)
        file += metadata
        return Data(file)
    }

    /// IPv4 测试库：1.0.0.0/8→CN，5.6.0.0/16→US，7.0.0.0/8→全类型记录。
    static func ipv4Database(recordSize: Int = 28) throws -> GeoIPDatabase {
        let section = DataSectionBuilder()
        let cn = section.countryRecord(code: "CN")
        let us = section.countryRecord(code: "US")
        let types = section.appendRecord(MMDBEncode.map([
            ("u16", MMDBEncode.uint(type: 5, value: 513)),
            ("u32", MMDBEncode.uint(type: 6, value: 70000)),
            ("u64", MMDBEncode.uint(type: 9, value: 1 << 40)),
            ("i32", MMDBEncode.int32(-12345, byteCount: 4)),
            ("i32small", MMDBEncode.int32(-1, byteCount: 1)),
            ("f", MMDBEncode.float(1.5)),
            ("d", MMDBEncode.double(-2.25)),
            ("b", MMDBEncode.bool(true)),
            ("b0", MMDBEncode.bool(false)),
            ("raw", MMDBEncode.bytes([1, 2, 3])),
            ("arr", MMDBEncode.array([MMDBEncode.string("x"),
                                      MMDBEncode.uint(type: 5, value: 7)])),
            ("u128", MMDBEncode.uint128(high: 1, low: 2)),
            ("long", MMDBEncode.string(String(repeating: "a", count: 40))),
            ("long300", MMDBEncode.string(String(repeating: "b", count: 300))),
        ]))
        let data = build(recordSize: recordSize, dataSection: section.bytes, routes: [
            (prefixBits(bytes: [1, 0, 0, 0], length: 8), cn),
            (prefixBits(bytes: [5, 6, 0, 0], length: 16), us),
            (prefixBits(bytes: [7, 0, 0, 0], length: 8), types),
        ])
        return try GeoIPDatabase(data: data)
    }
}

final class GeoIPDatabaseTests: XCTestCase {
    func testIPv4CountryLookup28Bit() throws {
        let db = try TestMMDB.ipv4Database()
        XCTAssertEqual(db.metadata.recordSize, 28)
        XCTAssertEqual(db.metadata.ipVersion, 4)
        XCTAssertEqual(db.metadata.databaseType, "GeoIP2-Country")
        XCTAssertEqual(db.metadata.binaryFormatMajorVersion, 2)
        XCTAssertEqual(db.metadata.languages, ["en"])
        XCTAssertGreaterThan(db.metadata.nodeCount, 0)

        XCTAssertEqual(db.countryCode(forIP: "1.2.3.4"), "CN")
        XCTAssertEqual(db.countryCode(forIP: "1.255.0.1"), "CN")
        XCTAssertEqual(db.countryCode(forIP: "5.6.7.8"), "US")
        XCTAssertNil(db.countryCode(forIP: "5.7.0.1"))    // 前缀外
        XCTAssertNil(db.countryCode(forIP: "9.9.9.9"))    // 无数据
        XCTAssertNil(db.countryCode(forIP: "example.com"))
        XCTAssertNil(db.countryCode(forIP: "999.1.1.1"))
        XCTAssertNil(db.countryCode(forIP: ""))
    }

    func testAllDataTypesDecode() throws {
        let db = try TestMMDB.ipv4Database()
        let record = try XCTUnwrap(db.lookup(ip: "7.1.2.3"))
        XCTAssertEqual(record["u16"], .uint(513))
        XCTAssertEqual(record["u32"], .uint(70000))
        XCTAssertEqual(record["u64"], .uint(1 << 40))
        XCTAssertEqual(record["i32"], .int(-12345))
        XCTAssertEqual(record["i32small"], .int(-1))
        XCTAssertEqual(record["f"], .float(1.5))
        XCTAssertEqual(record["d"], .double(-2.25))
        XCTAssertEqual(record["b"], .bool(true))
        XCTAssertEqual(record["b0"], .bool(false))
        XCTAssertEqual(record["raw"], .bytes(Data([1, 2, 3])))
        XCTAssertEqual(record["arr"], .array([.string("x"), .uint(7)]))
        XCTAssertEqual(record["u128"], .uint128(high: 1, low: 2))
        XCTAssertEqual(record["long"]?.stringValue?.count, 40)     // size 29 编码
        XCTAssertEqual(record["long300"]?.stringValue?.count, 300) // size 30 编码
    }

    func testRecordSizes24And32() throws {
        for recordSize in [24, 32] {
            let db = try TestMMDB.ipv4Database(recordSize: recordSize)
            XCTAssertEqual(db.metadata.recordSize, recordSize)
            XCTAssertEqual(db.countryCode(forIP: "1.2.3.4"), "CN")
            XCTAssertEqual(db.countryCode(forIP: "5.6.7.8"), "US")
            XCTAssertNil(db.countryCode(forIP: "9.9.9.9"))
        }
    }

    func testIPv6DatabaseWithIPv4UnderSlash96() throws {
        let section = DataSectionBuilder()
        let cn = section.countryRecord(code: "CN")
        let jp = section.appendRecord(MMDBEncode.map([
            ("iso_code", MMDBEncode.string("JP")),   // Country.mmdb 扁平结构
        ]))
        let kr = section.appendRecord(MMDBEncode.map([
            ("registered_country", MMDBEncode.map([
                ("iso_code", MMDBEncode.string("KR")),
            ])),
        ]))
        let data = TestMMDB.build(ipVersion: 6, dataSection: section.bytes, routes: [
            // ::/96 之下的 1.0.0.0/8
            ([UInt8](repeating: 0, count: 96)
                + TestMMDB.prefixBits(bytes: [1, 0, 0, 0], length: 8), cn),
            (TestMMDB.prefixBits(bytes: [0x20, 0x01, 0x0D, 0xB8], length: 32), jp),
            (TestMMDB.prefixBits(bytes: [0x20, 0x01, 0x0D, 0xB9], length: 32), kr),
        ])
        let db = try GeoIPDatabase(data: data)
        XCTAssertEqual(db.countryCode(forIP: "1.2.3.4"), "CN")          // IPv4 查 IPv6 库
        XCTAssertEqual(db.countryCode(forIP: "::ffff:1.2.3.4"), "CN")   // mapped 退回 IPv4
        XCTAssertEqual(db.countryCode(forIP: "2001:db8::1"), "JP")
        XCTAssertEqual(db.countryCode(forIP: "2001:db9::1"), "KR")
        XCTAssertNil(db.countryCode(forIP: "2001:dba::1"))
        XCTAssertNil(db.countryCode(forIP: "2.3.4.5"))
    }

    func testIPv4OnlyUnderMappedPrefix() throws {
        // 少数 Country.mmdb 只把 IPv4 放在 ::ffff:0:0/96 之下。
        let section = DataSectionBuilder()
        let cn = section.countryRecord(code: "CN")
        let data = TestMMDB.build(ipVersion: 6, dataSection: section.bytes, routes: [
            ([UInt8](repeating: 0, count: 80) + [UInt8](repeating: 1, count: 16)
                + TestMMDB.prefixBits(bytes: [1, 0, 0, 0], length: 8), cn),
        ])
        let db = try GeoIPDatabase(data: data)
        XCTAssertEqual(db.countryCode(forIP: "1.2.3.4"), "CN")
        XCTAssertEqual(db.countryCode(forIP: "::ffff:1.2.3.4"), "CN")
        XCTAssertNil(db.countryCode(forIP: "2.3.4.5"))
    }

    func testFarPointerAndLargeSizeEncoding() throws {
        // 数据段先垫 600KB bytes 记录，国家码字符串落在 pointer 第三档值域，
        // 记录本身是指向它的 pointer（纯字符串记录结构）。
        let section = DataSectionBuilder()
        section.appendRecord(MMDBEncode.bytes([UInt8](repeating: 0, count: 600_000)))
        let record = section.appendRecord(section.pointer(toString: "CN"))
        let data = TestMMDB.build(dataSection: section.bytes, routes: [
            (TestMMDB.prefixBits(bytes: [1, 0, 0, 0], length: 8), record),
        ])
        let db = try GeoIPDatabase(data: data)
        XCTAssertEqual(db.countryCode(forIP: "1.2.3.4"), "CN")
    }

    func testCountryRecordShapes() {
        XCTAssertEqual(GeoIPDatabase.countryCode(from: .string("cn")), "CN")
        XCTAssertEqual(GeoIPDatabase.countryCode(
            from: .map(["country": .string("US")])), "US")
        XCTAssertEqual(GeoIPDatabase.countryCode(
            from: .map(["country_code": .string("JP")])), "JP")
        XCTAssertEqual(GeoIPDatabase.countryCode(
            from: .map(["country": .map(["iso_code": .string("CN")]),
                        "registered_country": .map(["iso_code": .string("US")])])),
            "CN")   // country 优先于 registered_country
        XCTAssertNil(GeoIPDatabase.countryCode(from: .map([:])))
        XCTAssertNil(GeoIPDatabase.countryCode(from: .string("China")))
        XCTAssertNil(GeoIPDatabase.countryCode(from: .uint(1)))
    }

    func testInvalidDatabasesThrowNotCrash() throws {
        XCTAssertThrowsError(try GeoIPDatabase(data: Data()))
        XCTAssertThrowsError(try GeoIPDatabase(
            data: Data(repeating: 0x41, count: 1024)))   // 无 metadata 标记

        let section = DataSectionBuilder()
        let cn = section.countryRecord(code: "CN")
        let route = [(TestMMDB.prefixBits(bytes: [1, 0, 0, 0], length: 8), cn)]
        let valid = TestMMDB.build(dataSection: section.bytes, routes: route)
        XCTAssertNoThrow(try GeoIPDatabase(data: valid))
        // 截断 metadata 尾部。
        XCTAssertThrowsError(try GeoIPDatabase(data: valid.dropLast(10)))
        // 截断到只剩搜索树。
        XCTAssertThrowsError(try GeoIPDatabase(data: valid.prefix(20)))
        // 不支持的 record_size / ip_version / 主版本。
        XCTAssertThrowsError(try GeoIPDatabase(data: TestMMDB.build(
            recordSize: 26, dataSection: section.bytes, routes: route)))
        XCTAssertThrowsError(try GeoIPDatabase(data: TestMMDB.build(
            ipVersion: 5, dataSection: section.bytes, routes: route)))
        XCTAssertThrowsError(try GeoIPDatabase(data: TestMMDB.build(
            majorVersion: 3, dataSection: section.bytes, routes: route)))
    }

    func testCorruptRecordPointerReturnsNil() throws {
        // 记录是越界 pointer（第四档编码），查询应返回 nil 而非崩溃。
        let section = DataSectionBuilder()
        let bad = section.appendRecord(MMDBEncode.pointer(to: 20_000_000))
        let data = TestMMDB.build(dataSection: section.bytes, routes: [
            (TestMMDB.prefixBits(bytes: [1, 0, 0, 0], length: 8), bad),
        ])
        let db = try GeoIPDatabase(data: data)
        XCTAssertNil(db.lookup(ip: "1.2.3.4"))
        XCTAssertNil(db.countryCode(forIP: "1.2.3.4"))
    }
}

final class GeoIPRuleEngineTests: XCTestCase {
    private func engine() -> RuleEngine {
        let text = """
        [Proxy]
        A = http, a.example.com, 8080
        [Rule]
        GEOIP,CN,DIRECT
        GEOIP,us,REJECT
        FINAL,A
        """
        return RuleEngine(profile: SurgeParser.parse(text).profile)
    }

    func testGeoIPMatchingWithDatabase() throws {
        let e = engine()
        e.geoIP = try TestMMDB.ipv4Database()
        XCTAssertEqual(e.decide(host: "1.2.3.4").kind, .direct)
        XCTAssertEqual(e.decide(host: "5.6.7.8").kind, .reject)  // 国家码大小写不敏感
        XCTAssertEqual(e.decide(host: "9.9.9.9").name, "A")      // 无数据落 FINAL
        XCTAssertEqual(e.decide(host: "www.example.com").name, "A") // 域名不命中
    }

    func testGeoIPWithoutDatabaseNeverMatches() {
        let e = engine()
        XCTAssertNil(e.geoIP)
        XCTAssertEqual(e.decide(host: "1.2.3.4").name, "A")
        XCTAssertEqual(e.decide(host: "5.6.7.8").name, "A")
    }
}

final class GeoIPStoreTests: XCTestCase {
    private func profile(url: String) -> Profile {
        var profile = Profile()
        profile.general["geoip-db-url"] = url
        profile.general["geoip-db-update-interval"] = "3600"
        return profile
    }

    func testConfigParsing() {
        var p = Profile()
        XCTAssertNil(GeoIPStore.configuredURL(profile: p))
        XCTAssertEqual(GeoIPStore.updateInterval(profile: p),
                       GeoIPStore.defaultUpdateInterval)
        p.general["GeoIP-DB-URL"] = " https://example.com/Country.mmdb "
        p.general["update-interval"] = "7200"
        XCTAssertEqual(GeoIPStore.configuredURL(profile: p),
                       "https://example.com/Country.mmdb")
        XCTAssertEqual(GeoIPStore.updateInterval(profile: p), 7200)
        p.general["geoip-db-update-interval"] = "3600"   // 专用键优先
        XCTAssertEqual(GeoIPStore.updateInterval(profile: p), 3600)
    }

    func testCacheLoadAndFreshRefreshSkipsDownload() async throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("GeoIPTests-\(UUID().uuidString)", isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }

        let section = DataSectionBuilder()
        let cn = section.countryRecord(code: "CN")
        let data = TestMMDB.build(dataSection: section.bytes, routes: [
            (TestMMDB.prefixBits(bytes: [1, 0, 0, 0], length: 8), cn),
        ])
        let url = "https://example.com/Country.mmdb"
        XCTAssertTrue(GeoIPStore.storeCached(data: data, for: url, directory: dir))
        XCTAssertFalse(GeoIPStore.isStale(urlString: url, interval: 3600,
                                          directory: dir))
        XCTAssertTrue(GeoIPStore.isStale(
            urlString: url, interval: 3600,
            now: Date().addingTimeInterval(3601), directory: dir))

        let store = GeoIPStore()
        let loaded = store.loadCached(profile: profile(url: url), directory: dir)
        XCTAssertEqual(loaded?.countryCode(forIP: "1.2.3.4"), "CN")
        // 缓存新鲜时 refresh 不下载（example.com 不可达也应返回空错误）。
        let errors = await store.refresh(profile: profile(url: url), directory: dir)
        XCTAssertTrue(errors.isEmpty)
        XCTAssertEqual(store.current?.countryCode(forIP: "1.2.3.4"), "CN")
    }

    func testRefreshFailureKeepsOldDatabase() async throws {
        let store = GeoIPStore(useBundledDatabase: false)
        store.setCurrent(try TestMMDB.ipv4Database())
        // 非 http(s)/本地路径的地址直接报错，旧库保留。
        let errors = await store.refresh(
            profile: profile(url: "ftp://example.com/Country.mmdb"), force: true)
        XCTAssertFalse(errors.isEmpty)
        XCTAssertEqual(store.current?.countryCode(forIP: "1.2.3.4"), "CN")
        // 未配置且无内置库时 loadCached 清空当前库并明示状态。
        XCTAssertNil(store.loadCached(profile: Profile()))
        XCTAssertNil(store.current)
        XCTAssertNotNil(store.lastStatus)
    }
}


// MARK: - mmap 与内置库

final class GeoIPMmapBundledTests: XCTestCase {
    private func writeTempDatabase() throws -> URL {
        let section = DataSectionBuilder()
        let cn = section.countryRecord(code: "CN")
        let data = TestMMDB.build(dataSection: section.bytes, routes: [
            (TestMMDB.prefixBits(bytes: [1, 0, 0, 0], length: 8), cn),
        ])
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("geoip-test-\(UUID().uuidString).mmdb")
        try data.write(to: url)
        return url
    }

    func testFileDatabaseIsMemoryMapped() throws {
        let url = try writeTempDatabase()
        defer { try? FileManager.default.removeItem(at: url) }
        let db = try GeoIPDatabase(contentsOf: url)
        XCTAssertTrue(db.isMemoryMapped)
        XCTAssertGreaterThan(db.byteCount, 0)
        XCTAssertEqual(db.countryCode(forIP: "1.2.3.4"), "CN")
        // 内存型库不标记 mmap。
        let memory = try TestMMDB.ipv4Database()
        XCTAssertFalse(memory.isMemoryMapped)
    }

    func testBundledDatabaseIsDefaultAndUserConfigOverrides() async throws {
        let bundledURL = try writeTempDatabase()
        defer { try? FileManager.default.removeItem(at: bundledURL) }
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("GeoIPTests-\(UUID().uuidString)",
                                    isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let store = GeoIPStore(bundledDatabaseURL: bundledURL)

        // 未配置 geoip-db-url：默认启用内置库（mmap）。
        let loaded = store.loadCached(profile: Profile(), directory: dir)
        XCTAssertEqual(loaded?.countryCode(forIP: "1.2.3.4"), "CN")
        XCTAssertTrue(store.isUsingBundledDatabase)
        XCTAssertTrue(loaded?.isMemoryMapped == true)
        // 未配置时 refresh 不下载、保持内置库。
        let errors = await store.refresh(profile: Profile(), directory: dir)
        XCTAssertTrue(errors.isEmpty)
        XCTAssertTrue(store.isUsingBundledDatabase)

        // 配置用户库但尚无缓存：暂用内置库并明示，等待刷新切换。
        var profile = Profile()
        profile.general["geoip-db-url"] = "https://example.com/Country.mmdb"
        _ = store.loadCached(profile: profile, directory: dir)
        XCTAssertTrue(store.isUsingBundledDatabase)
        XCTAssertTrue(store.lastStatus?.contains("内置库") == true)

        // = none 关闭；= bundled 强制内置。
        profile.general["geoip-db-url"] = "none"
        XCTAssertNil(store.loadCached(profile: profile, directory: dir))
        XCTAssertNil(store.current)
        profile.general["geoip-db-url"] = "bundled"
        XCTAssertNotNil(store.loadCached(profile: profile, directory: dir))
        XCTAssertTrue(store.isUsingBundledDatabase)
    }

    func testCachedUserDatabaseLoadsViaMmap() throws {
        let dir = FileManager.default.temporaryDirectory
            .appendingPathComponent("GeoIPTests-\(UUID().uuidString)",
                                    isDirectory: true)
        defer { try? FileManager.default.removeItem(at: dir) }
        let section = DataSectionBuilder()
        let us = section.countryRecord(code: "US")
        let data = TestMMDB.build(dataSection: section.bytes, routes: [
            (TestMMDB.prefixBits(bytes: [5, 0, 0, 0], length: 8), us),
        ])
        let url = "https://example.com/Country.mmdb"
        XCTAssertTrue(GeoIPStore.storeCached(data: data, for: url,
                                             directory: dir))
        XCTAssertNotNil(GeoIPStore.cachedFileURL(for: url, directory: dir))
        let store = GeoIPStore(useBundledDatabase: false)
        var profile = Profile()
        profile.general["geoip-db-url"] = url
        let loaded = store.loadCached(profile: profile, directory: dir)
        XCTAssertEqual(loaded?.countryCode(forIP: "5.1.2.3"), "US")
        XCTAssertTrue(loaded?.isMemoryMapped == true)
        XCTAssertFalse(store.isUsingBundledDatabase)
    }
}

final class BundledRuleSetTests: XCTestCase {
    func testBuiltinNames() {
        XCTAssertTrue(RemoteResources.isBuiltinRuleSetName("LAN"))
        XCTAssertTrue(RemoteResources.isBuiltinRuleSetName("CN-DOMAINS"))
        XCTAssertTrue(RemoteResources.isBuiltinRuleSetName(
            "GEOSITE-GEOLOCATION-CN"))
        XCTAssertFalse(RemoteResources.isBuiltinRuleSetName(
            "https://example.com/rules.list"))
    }

    func testParseGeositeSelectsOnlyTargetList() {
        let text = """
        lists:
          - name: "google"
            length: 3
            rules:
              - "domain:google.com"
              - "full:www.google.com:@cn"
              - "regexp:^google\\..*"
          - name: "geolocation-cn"
            length: 1
            rules:
              - "domain:example.cn"
        """
        let google = RemoteResources.parseGeosite(
            text: text, listName: "google")
        XCTAssertEqual(google?.map(\.value),
                       ["google.com", "www.google.com"])
        XCTAssertEqual(google?.map(\.type), ["DOMAIN-SUFFIX", "DOMAIN"])
        XCTAssertNil(RemoteResources.parseGeosite(
            text: text, listName: "missing"))
    }

    func testParseChinaDomains() {
        let text = """
        server=/example.cn/114.114.114.114
        server=/EXAMPLE.com/114.114.114.114
        # comment
        bogus-nxdomain=1.2.3.4
        """
        let rules = RemoteResources.parseChinaDomains(text: text)
        XCTAssertEqual(rules.map(\.value), ["example.cn", "example.com"])
        XCTAssertTrue(rules.allSatisfy { $0.type == "DOMAIN-SUFFIX" })
    }
}
