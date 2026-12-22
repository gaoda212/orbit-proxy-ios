import XCTest
@testable import Orbit

/// jq import/include 内嵌库、逐包实时流统计、
/// L3 环形抓包与 pcap 编码。
final class JQModuleCaptureTests: XCTestCase {

    // MARK: jq import/include

    private func eval(_ program: String,
                      _ json: String = "null",
                      modules: [String: String] = [:])
        throws -> [String] {
        try JQEngine.evaluate(program: program,
                              jsonText: json,
                              modules: modules)
    }

    func testJQImportNamespaced() throws {
        let modules = [
            "lib": "def double: . * 2; def quad: double | double;",
        ]
        XCTAssertEqual(
            try eval("import \"lib\" as $l; 3 | $l::quad",
                     modules: modules),
            ["12"])
        // 超集：jq 1.7 只许 0 元命名空间调用，
        // 本引擎也接受带参形。
        let params = [
            "p": "def add($x): . + $x; def apply(f): map(f);",
        ]
        XCTAssertEqual(
            try eval("import \"p\" as $p; 5 | $p::add(3)",
                     modules: params),
            ["8"])
        XCTAssertEqual(
            try eval("import \"p\" as $p; $p::apply(. + 10)",
                     "[1,2]", modules: params),
            ["[11,12]"])
    }

    func testJQIncludeMergesNamespace() throws {
        let modules = ["lib": "def inc: . + 1;"]
        XCTAssertEqual(
            try eval("include \"lib\"; inc", "41",
                     modules: modules),
            ["42"])
        // include 后本地 def 可覆盖库函数。
        XCTAssertEqual(
            try eval("include \"lib\"; def inc: . + 100; inc",
                     "1", modules: modules),
            ["101"])
    }

    func testJQNestedImportAndIsolation() throws {
        let modules = [
            "inner": "def inc: . + 1;",
            "outer": "import \"inner\" as $i; "
                + "def use: $i::inc | $i::inc;",
        ]
        XCTAssertEqual(
            try eval("import \"outer\" as $o; $o::use",
                     "5", modules: modules),
            ["7"])
        // 库内 import 的命名空间不泄漏到导入方。
        XCTAssertThrowsError(
            try eval("include \"outer\"; $i::inc", "5",
                     modules: modules))
        // 库 def 不捕获导入方变量。
        let capture = ["c": "def get: $x;"]
        XCTAssertThrowsError(
            try eval("import \"c\" as $c; 9 as $x | $c::get",
                     modules: capture))
    }

    func testJQDataImport() throws {
        let modules = ["data.json": "{\"a\": 1}\n{\"b\": 2}"]
        XCTAssertEqual(
            try eval("import \"data.json\" as $d; $d",
                     modules: modules),
            [#"[{"a":1},{"b":2}]"#])
        XCTAssertEqual(
            try eval("import \"data.json\" as $d; $d[0].a",
                     modules: modules),
            ["1"])
    }

    func testJQModuleErrorsAreExplicit() {
        // 缺库明确报错并指引配置库段，不静默。
        XCTAssertThrowsError(
            try eval("import \"nope\" as $x; 1")) { error in
            XCTAssertTrue(
                "\(error)".contains("[JQ Library nope]"),
                "\(error)")
        }
        XCTAssertThrowsError(
            try eval("include \"nope\"; 1"))
        // 循环导入报错。
        let cyclic = [
            "a": "include \"b\"; def fa: 1;",
            "b": "include \"a\"; def fb: 2;",
        ]
        XCTAssertThrowsError(
            try eval("include \"a\"; fa", modules: cyclic)) {
            error in
            XCTAssertTrue("\(error)".contains("循环"),
                          "\(error)")
        }
        // 库含主表达式报错（与 jq 一致）。
        let withMain = ["m": "def f: 1; . + 1"]
        XCTAssertThrowsError(
            try eval("include \"m\"; f", modules: withMain))
        // 指令出现在非管道位置语法报错。
        XCTAssertThrowsError(
            try eval("{a: import \"lib\" as $l; 1}",
                     modules: ["lib": "def f: 1;"]))
    }

    func testJQModuleDirectiveAndMeta() throws {
        let modules = [
            "m": "module {name: \"m\"}; def f: 42;",
        ]
        XCTAssertEqual(
            try eval("include \"m\"; f", modules: modules),
            ["42"])
        XCTAssertEqual(
            try eval("\"m\" | modulemeta", modules: modules),
            ["{}"])
        XCTAssertEqual(
            try eval("\"nope\" | modulemeta",
                     modules: modules),
            ["null"])
        XCTAssertEqual(
            try eval("module; 1"),
            ["1"])
    }

    func testJQLibrarySectionExtraction() throws {
        // [JQ Library] 段原文保留：// 与 ; 不被
        // 配置注释规则截断。
        let text = """
        [General]
        loglevel = notify

        [JQ Library ads]
        # 去广告库
        def strip: del(.ads) | .data = (.data // {});
        def clean: strip | .ok = true;

        [Body Rewrite]
        http-response-jq ^https://api\\.example\\.com 'import "ads" as $ads; $ads::clean'

        [Rule]
        FINAL,DIRECT
        """
        let result = SurgeParser.parse(text)
        let modules = JQEngine.libraryModules(
            fromSections: result.profile.unknownSections)
        XCTAssertEqual(modules.count, 1)
        XCTAssertTrue(modules["ads"]?.contains("// {}")
                      ?? false)
        let engine = BodyRewriteEngine(
            rules: result.profile.bodyRewrites,
            jqModules: modules)
        XCTAssertTrue(engine.invalidRules.isEmpty,
                      "\(engine.invalidRules)")
        let out = engine.apply(
            phase: "http-response",
            url: "https://api.example.com/x",
            body: Data(#"{"ads":[1],"data":{"a":1}}"#.utf8))
        XCTAssertEqual(String(data: out, encoding: .utf8),
                       #"{"data":{"a":1},"ok":true}"#)
        // 校验报告无 jq 错误。
        XCTAssertFalse(result.issues.contains {
            $0.message.contains("jq")
        }, "\(result.issues.map(\.message))")
    }

    func testJQLibraryMissingReportedInValidation() {
        let text = """
        [Body Rewrite]
        http-response-jq ^https://api\\.example\\.com 'import "ghost" as $g; $g::f'
        """
        let result = SurgeParser.parse(text)
        XCTAssertTrue(result.issues.contains {
            $0.message.contains("[JQ Library ghost]")
        }, "\(result.issues.map(\.message))")
    }

    // MARK: IP 包解析

    private func ipv4Packet(proto: UInt8 = 6,
                            source: [UInt8] = [10, 0, 0, 2],
                            dest: [UInt8] = [1, 2, 3, 4],
                            sourcePort: UInt16 = 12345,
                            destPort: UInt16 = 443,
                            payload: Int = 10) -> Data {
        var packet = Data(count: 20 + 20 + payload)
        packet[0] = 0x45
        packet[9] = proto
        for i in 0..<4 {
            packet[12 + i] = source[i]
            packet[16 + i] = dest[i]
        }
        packet[20] = UInt8(sourcePort >> 8)
        packet[21] = UInt8(sourcePort & 0xFF)
        packet[22] = UInt8(destPort >> 8)
        packet[23] = UInt8(destPort & 0xFF)
        return packet
    }

    func testIPFlowParserIPv4AndIPv6() {
        let parsed = IPFlowParser.parse(ipv4Packet())
        XCTAssertEqual(parsed?.protoName, "TCP")
        XCTAssertEqual(parsed?.sourceEndpoint, "10.0.0.2:12345")
        XCTAssertEqual(parsed?.destinationEndpoint,
                       "1.2.3.4:443")
        XCTAssertNil(IPFlowParser.parse(Data([0x00, 0x01])))
        XCTAssertNil(IPFlowParser.parse(Data()))

        var v6 = Data(count: 40 + 8)
        v6[0] = 0x60
        v6[6] = 17
        v6[8 + 15] = 1        // ::1
        v6[24] = 0x20
        v6[25] = 0x01
        v6[26] = 0x0D
        v6[27] = 0xB8         // 2001:db8::
        v6[40] = 0x14
        v6[41] = 0xE9         // 5353
        v6[42] = 0
        v6[43] = 53
        let parsed6 = IPFlowParser.parse(v6)
        XCTAssertEqual(parsed6?.protoName, "UDP")
        XCTAssertEqual(parsed6?.sourceEndpoint, "[::1]:5353")
        XCTAssertEqual(parsed6?.destinationEndpoint,
                       "[2001:db8::]:53")
        XCTAssertEqual(
            IPFlowParser.formatIPv6(
                [0x2001, 0x0DB8, 0, 0, 1, 0, 0, 1]),
            "2001:db8::1:0:0:1")
    }

    // MARK: 实时流计量

    func testLiveTrafficMeterFlowsAndRates() {
        let meter = LiveTrafficMeter()
        let start = Date(timeIntervalSince1970: 1_000)
        meter.reset(now: start)
        let up = ipv4Packet(payload: 100)
        let down = ipv4Packet(
            source: [1, 2, 3, 4], dest: [10, 0, 0, 2],
            sourcePort: 443, destPort: 12345,
            payload: 200)
        meter.observe(packets: [up, up], direction: .up,
                      now: start)
        meter.observe(packets: [down], direction: .down,
                      now: start)
        var snapshot = meter.snapshot(now: start)
        XCTAssertEqual(snapshot.flowCount, 1)
        XCTAssertEqual(snapshot.flows.first?.initiator,
                       "10.0.0.2:12345")
        XCTAssertEqual(snapshot.flows.first?.upPackets, 2)
        XCTAssertEqual(snapshot.flows.first?.downPackets, 1)
        XCTAssertEqual(snapshot.totalUpBytes,
                       Int64(up.count * 2))
        // 1 秒后再入账同量，速率应为正且量级正确
        // （EWMA 首步为瞬时速率一半）。
        meter.observe(packets: [up, up], direction: .up,
                      now: start.addingTimeInterval(1))
        snapshot = meter.snapshot(
            now: start.addingTimeInterval(1))
        XCTAssertEqual(snapshot.upRate,
                       Double(up.count * 2) * 0.5,
                       accuracy: 0.001)
        // 空闲过期清理。
        snapshot = meter.snapshot(
            now: start.addingTimeInterval(
                LiveTrafficMeter.idleExpiry + 10))
        XCTAssertEqual(snapshot.flowCount, 0)
    }

    func testLiveTrafficMeterFlowCap() {
        let meter = LiveTrafficMeter()
        let now = Date()
        meter.reset(now: now)
        var packets: [Data] = []
        for i in 0..<(LiveTrafficMeter.maxFlows + 100) {
            packets.append(ipv4Packet(
                sourcePort: UInt16(10_000 + i),
                payload: 0))
        }
        meter.observe(packets: packets, direction: .up,
                      now: now)
        let snapshot = meter.snapshot(now: now)
        XCTAssertLessThanOrEqual(
            snapshot.flowCount, LiveTrafficMeter.maxFlows)
        XCTAssertEqual(snapshot.totalUpPackets,
                       Int64(packets.count))
    }

    // MARK: 环形抓包与 pcap

    func testPacketCaptureRingEvictionAndSnaplen() {
        let ring = PacketCaptureRing(maxBytes: 64 * 1024)
        ring.setMaxBytes(1024)
        // setMaxBytes 下限 64KiB 保护在 init，调小
        // 经 setMaxBytes 同样受下限约束；用大包验淘汰。
        let big = Data(count: 10_000)
        for _ in 0..<20 {
            ring.append(packet: big, snaplen: 65_535)
        }
        let stats = ring.stats
        XCTAssertLessThanOrEqual(
            stats.bytes, 64 * 1024
                + 10_000 + PacketCaptureRing
                    .perPacketOverhead)
        XCTAssertGreaterThan(stats.evicted, 0)
        XCTAssertEqual(stats.packets + stats.evicted, 20)

        let truncated = PacketCaptureRing(
            maxBytes: 1024 * 1024)
        truncated.append(packet: Data(count: 500),
                         snaplen: 96)
        let entry = truncated.snapshotEntries().first
        XCTAssertEqual(entry?.data.count, 96)
        XCTAssertEqual(entry?.originalLength, 500)
    }

    func testPcapEncoding() {
        let entry = CapturedPacket(
            timestamp: Date(timeIntervalSince1970: 1.5),
            data: Data([0x45, 0x00, 0x00, 0x14]),
            originalLength: 20)
        let pcap = PacketCaptureRing.encodePcap(
            entries: [entry])
        XCTAssertEqual(pcap.count, 24 + 16 + 4)
        func uint32(at offset: Int) -> UInt32 {
            pcap.withUnsafeBytes {
                $0.loadUnaligned(fromByteOffset: offset,
                                 as: UInt32.self)
            }.littleEndian
        }
        XCTAssertEqual(uint32(at: 0), 0xA1B2_C3D4)
        XCTAssertEqual(uint32(at: 20), 101)  // LINKTYPE_RAW
        XCTAssertEqual(uint32(at: 24), 1)    // ts_sec
        XCTAssertEqual(uint32(at: 28), 500_000)
        XCTAssertEqual(uint32(at: 32), 4)    // incl_len
        XCTAssertEqual(uint32(at: 36), 20)   // orig_len
        // 空抓包只有全局头。
        XCTAssertEqual(
            PacketCaptureRing.encodePcap(entries: []).count,
            24)
    }
}
