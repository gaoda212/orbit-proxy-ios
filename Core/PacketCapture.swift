import Foundation

// MARK: - 逐包实时流量统计与 L3 抓包（pcap）
//
// 数据来源：PacketFlowPump 在 TUN 读包（设备 -> 网络，
// 上行）与回写包（网络 -> 设备，下行）两处把整批 IP 包
// 交给 PacketTap。覆盖范围如实说明：
// - 只含经 TUN 的 IP 包。系统 HTTP 代理路径
//   （LocalProxyServer）的连接不经 TUN，不在逐流统计与
//   pcap 内；隧道自身向上游的连接同样不经 TUN。
// - 字节口径为 L3 整包（含 IP/传输层包头），与
//   TrafficStore 的连接载荷累计口径不同，两者不相等。
// - 流的上下行以首个被观察到的包方向为发起方；抓包/
//   统计中途开始时，存量流方向可能与真实发起方相反。
// - always-capture 是规则级参数，L3 包无规则上下文，
//   不适用于 pcap；capture 总开关与过滤设置
//   （CaptureFilterSettings）适用于 pcap，过滤文本为
//   "协议 源 -> 目的 方向" 摘要，type=metadata 时只存
//   前 96 字节包头。
//
// 内存有界（隧道约 50MB）：流表上限 512 条、快照流
// 上限 64 条、抓包环形缓冲默认 4MiB（可调 1/2/4/8），
// 超限淘汰最旧包并计数。统计与抓包都关闭时，热路径
// 每批只做一次加锁布尔检查；开启时逐包只解析包头。
// 快照/状态经 App Group 文件 1 秒节流发布，App 诊断/
// 工具页轮询读取；观察窗口由 App 写 watchUntil 心跳
// 维持，页面关闭后隧道自动停统计，不常驻耗电。

/// 包方向：up = 设备 -> 网络（TUN 读入），
/// down = 网络 -> 设备（TUN 回写）。
public enum PacketDirection: String, Codable {
    case up
    case down
}

/// IP 包头解析结果（只解析到传输层端口，不验校验和，
/// 抓包/统计口径与原始包一致）。
public struct FlowPacketHeader: Equatable {
    public let version: Int
    public let proto: UInt8
    public let source: String
    public let destination: String
    public let sourcePort: UInt16
    public let destinationPort: UInt16

    public var protoName: String {
        switch proto {
        case 6: return "TCP"
        case 17: return "UDP"
        case 1, 58: return "ICMP"
        default: return "IP\(proto)"
        }
    }

    public func endpoint(_ address: String,
                         _ port: UInt16) -> String {
        if version == 6 {
            return "[\(address)]:\(port)"
        }
        return "\(address):\(port)"
    }
    public var sourceEndpoint: String {
        endpoint(source, sourcePort)
    }
    public var destinationEndpoint: String {
        endpoint(destination, destinationPort)
    }
}

public enum IPFlowParser {
    /// 解析 IPv4/IPv6 包头；非 IP/截断返回 nil。
    /// 分片非首片无端口（记 0）；IPv6 扩展头链
    /// 最多走 8 个，ESP/未知扩展头停在该协议号。
    public static func parse(_ packet: Data)
        -> FlowPacketHeader? {
        guard let first = packet.first else { return nil }
        switch first >> 4 {
        case 4: return parseIPv4(packet)
        case 6: return parseIPv6(packet)
        default: return nil
        }
    }

    private static func byte(_ packet: Data,
                             _ offset: Int) -> UInt8? {
        let index = packet.startIndex + offset
        guard index < packet.endIndex else { return nil }
        return packet[index]
    }

    private static func uint16(_ packet: Data,
                               _ offset: Int) -> UInt16 {
        guard let hi = byte(packet, offset),
              let lo = byte(packet, offset + 1) else {
            return 0
        }
        return (UInt16(hi) << 8) | UInt16(lo)
    }

    private static func parseIPv4(_ packet: Data)
        -> FlowPacketHeader? {
        guard packet.count >= 20,
              let first = byte(packet, 0) else { return nil }
        let headerLength = Int(first & 0x0F) * 4
        guard headerLength >= 20,
              packet.count >= headerLength,
              let proto = byte(packet, 9) else { return nil }
        func address(_ offset: Int) -> String {
            (0..<4).map {
                String(byte(packet, offset + $0) ?? 0)
            }.joined(separator: ".")
        }
        // 分片偏移非 0 时无传输层头。
        let fragment = uint16(packet, 6) & 0x1FFF
        var sourcePort: UInt16 = 0
        var destinationPort: UInt16 = 0
        if fragment == 0, proto == 6 || proto == 17 {
            sourcePort = uint16(packet, headerLength)
            destinationPort = uint16(packet,
                                     headerLength + 2)
        }
        return FlowPacketHeader(
            version: 4, proto: proto,
            source: address(12), destination: address(16),
            sourcePort: sourcePort,
            destinationPort: destinationPort)
    }

    private static func parseIPv6(_ packet: Data)
        -> FlowPacketHeader? {
        guard packet.count >= 40,
              var nextHeader = byte(packet, 6) else {
            return nil
        }
        func address(_ offset: Int) -> String {
            var groups: [UInt16] = []
            for i in 0..<8 {
                groups.append(uint16(packet, offset + i * 2))
            }
            return formatIPv6(groups)
        }
        var offset = 40
        var fragmentOffset = 0
        // 扩展头链：0/43/60 长度 (n+1)*8，44 固定 8，
        // 51 长度 (n+2)*4；其余即上层协议。
        for _ in 0..<8 {
            switch nextHeader {
            case 0, 43, 60:
                guard let following = byte(packet, offset),
                      let lengthByte = byte(packet,
                                            offset + 1)
                else { return nil }
                nextHeader = following
                offset += (Int(lengthByte) + 1) * 8
            case 44:
                guard let following = byte(packet, offset)
                else { return nil }
                fragmentOffset = Int(
                    uint16(packet, offset + 2) >> 3)
                nextHeader = following
                offset += 8
            case 51:
                guard let following = byte(packet, offset),
                      let lengthByte = byte(packet,
                                            offset + 1)
                else { return nil }
                nextHeader = following
                offset += (Int(lengthByte) + 2) * 4
            default:
                var sourcePort: UInt16 = 0
                var destinationPort: UInt16 = 0
                if fragmentOffset == 0,
                   nextHeader == 6 || nextHeader == 17 {
                    sourcePort = uint16(packet, offset)
                    destinationPort = uint16(packet,
                                             offset + 2)
                }
                return FlowPacketHeader(
                    version: 6, proto: nextHeader,
                    source: address(8),
                    destination: address(24),
                    sourcePort: sourcePort,
                    destinationPort: destinationPort)
            }
            guard offset <= packet.count else { return nil }
        }
        return FlowPacketHeader(
            version: 6, proto: nextHeader,
            source: address(8), destination: address(24),
            sourcePort: 0, destinationPort: 0)
    }

    /// IPv6 文本（最长零段 >=2 压缩为 ::，与 inet_ntop
    /// 常见输出一致；纯函数可单测）。
    public static func formatIPv6(_ groups: [UInt16])
        -> String {
        guard groups.count == 8 else {
            return groups.map {
                String($0, radix: 16)
            }.joined(separator: ":")
        }
        var bestStart = -1
        var bestLength = 0
        var runStart = -1
        var runLength = 0
        for i in 0..<8 {
            if groups[i] == 0 {
                if runStart < 0 { runStart = i; runLength = 0 }
                runLength += 1
                if runLength > bestLength {
                    bestStart = runStart
                    bestLength = runLength
                }
            } else {
                runStart = -1
                runLength = 0
            }
        }
        if bestLength < 2 { bestStart = -1 }
        var parts: [String] = []
        var i = 0
        while i < 8 {
            if i == bestStart {
                parts.append("")
                if i == 0 { parts.append("") }
                i += bestLength
                if i >= 8 { parts.append("") }
                continue
            }
            parts.append(String(groups[i], radix: 16))
            i += 1
        }
        return parts.joined(separator: ":")
    }
}

// MARK: - 实时流统计

/// 一条流的实时统计（快照行）。initiator 为首包
/// 发送方端点，peer 为对端；up 为 initiator -> peer。
public struct LiveFlowStat: Codable, Identifiable,
    Equatable {
    public var id: String
    public var protoName: String
    public var initiator: String
    public var peer: String
    public var upBytes: Int64
    public var downBytes: Int64
    public var upPackets: Int64
    public var downPackets: Int64
    public var upRate: Double
    public var downRate: Double
    public var lastSeen: Date
}

/// 隧道发布的实时快照（App Group 文件，1 秒节流）。
public struct LiveTrafficSnapshot: Codable, Equatable {
    public var timestamp: Date
    /// 本轮统计开始时刻（观察/抓包开启时重置）。
    public var since: Date
    public var upRate: Double
    public var downRate: Double
    public var totalUpBytes: Int64
    public var totalDownBytes: Int64
    public var totalUpPackets: Int64
    public var totalDownPackets: Int64
    /// 流表总数（flows 只含速率前列，上限 64）。
    public var flowCount: Int
    public var flows: [LiveFlowStat]
}

/// 逐包流计量：整批入账、流表有界、速率以快照
/// 间隔差分 + EWMA 平滑。线程安全（内部锁）。
public final class LiveTrafficMeter {
    // 流表 256 条（此前 512）：快照只展示速率前
    // 64 条，256 条已留足排序余量，表常驻减半。
    public static let maxFlows = 256
    public static let snapshotFlowLimit = 64
    /// 流空闲超过此秒数从流表移除（快照时清理）。
    public static let idleExpiry: TimeInterval = 180

    private struct FlowKey: Hashable {
        let proto: UInt8
        let lo: String
        let hi: String
    }

    private struct Counters {
        var initiator: String
        var peer: String
        var protoName: String
        var upBytes: Int64 = 0
        var downBytes: Int64 = 0
        var upPackets: Int64 = 0
        var downPackets: Int64 = 0
        var baselineUp: Int64 = 0
        var baselineDown: Int64 = 0
        var upRate: Double = 0
        var downRate: Double = 0
        var lastSeen: Date
    }

    private let lock = NSLock()
    private var flows: [FlowKey: Counters] = [:]
    private var totalUpBytes: Int64 = 0
    private var totalDownBytes: Int64 = 0
    private var totalUpPackets: Int64 = 0
    private var totalDownPackets: Int64 = 0
    private var baselineUp: Int64 = 0
    private var baselineDown: Int64 = 0
    private var upRate: Double = 0
    private var downRate: Double = 0
    private var since = Date()
    private var lastSnapshotAt: Date?

    public init() {}

    public func reset(now: Date = Date()) {
        lock.lock()
        defer { lock.unlock() }
        flows.removeAll()
        totalUpBytes = 0
        totalDownBytes = 0
        totalUpPackets = 0
        totalDownPackets = 0
        baselineUp = 0
        baselineDown = 0
        upRate = 0
        downRate = 0
        since = now
        lastSnapshotAt = nil
    }

    /// 整批入账（方向为整批一致：TUN 读入批为 up，
    /// 回写批为 down）。非 IP 包只计总量不建流。
    public func observe(packets: [Data],
                        direction: PacketDirection,
                        now: Date = Date()) {
        guard !packets.isEmpty else { return }
        lock.lock()
        defer { lock.unlock() }
        for packet in packets {
            let bytes = Int64(packet.count)
            if direction == .up {
                totalUpBytes = TrafficStore.saturatingAdd(
                    totalUpBytes, bytes)
                totalUpPackets += 1
            } else {
                totalDownBytes = TrafficStore
                    .saturatingAdd(totalDownBytes, bytes)
                totalDownPackets += 1
            }
            guard let parsed = IPFlowParser.parse(packet)
            else { continue }
            let source = parsed.sourceEndpoint
            let destination = parsed.destinationEndpoint
            let key = FlowKey(
                proto: parsed.proto,
                lo: min(source, destination),
                hi: max(source, destination))
            if flows[key] == nil {
                if flows.count >= Self.maxFlows {
                    evictOldestLocked()
                }
                flows[key] = Counters(
                    initiator: source, peer: destination,
                    protoName: parsed.protoName,
                    lastSeen: now)
            }
            guard var counters = flows[key] else { continue }
            if source == counters.initiator {
                counters.upBytes = TrafficStore
                    .saturatingAdd(counters.upBytes, bytes)
                counters.upPackets += 1
            } else {
                counters.downBytes = TrafficStore
                    .saturatingAdd(counters.downBytes, bytes)
                counters.downPackets += 1
            }
            counters.lastSeen = now
            flows[key] = counters
        }
    }

    /// 流表满时一次淘汰最旧的 1/8，避免逐新流扫描。
    private func evictOldestLocked() {
        let target = Self.maxFlows
            - Self.maxFlows / 8
        let sorted = flows.sorted {
            $0.value.lastSeen < $1.value.lastSeen
        }
        for (key, _) in sorted.prefix(
            max(0, flows.count - target)) {
            flows.removeValue(forKey: key)
        }
    }

    /// 生成快照并推进速率基线。间隔过短（<0.2 秒）
    /// 时沿用上次速率，避免差分抖动。
    public func snapshot(now: Date = Date())
        -> LiveTrafficSnapshot {
        lock.lock()
        defer { lock.unlock() }
        let cutoff = now.addingTimeInterval(
            -Self.idleExpiry)
        flows = flows.filter { $0.value.lastSeen >= cutoff }
        if let last = lastSnapshotAt {
            let dt = now.timeIntervalSince(last)
            if dt >= 0.2 {
                let instantUp = Double(max(
                    0, totalUpBytes - baselineUp)) / dt
                let instantDown = Double(max(
                    0, totalDownBytes - baselineDown)) / dt
                upRate = upRate * 0.5 + instantUp * 0.5
                downRate = downRate * 0.5
                    + instantDown * 0.5
                baselineUp = totalUpBytes
                baselineDown = totalDownBytes
                lastSnapshotAt = now
                for key in Array(flows.keys) {
                    guard var counters = flows[key]
                    else { continue }
                    let flowUp = Double(max(
                        0, counters.upBytes
                            - counters.baselineUp)) / dt
                    let flowDown = Double(max(
                        0, counters.downBytes
                            - counters.baselineDown)) / dt
                    counters.upRate = counters.upRate * 0.5
                        + flowUp * 0.5
                    counters.downRate = counters.downRate
                        * 0.5 + flowDown * 0.5
                    counters.baselineUp = counters.upBytes
                    counters.baselineDown = counters.downBytes
                    flows[key] = counters
                }
            }
        } else {
            baselineUp = totalUpBytes
            baselineDown = totalDownBytes
            lastSnapshotAt = now
            for key in Array(flows.keys) {
                guard var counters = flows[key]
                else { continue }
                counters.baselineUp = counters.upBytes
                counters.baselineDown = counters.downBytes
                flows[key] = counters
            }
        }
        let stats = flows.map { key, counters in
            LiveFlowStat(
                id: "\(key.proto)|\(key.lo)|\(key.hi)",
                protoName: counters.protoName,
                initiator: counters.initiator,
                peer: counters.peer,
                upBytes: counters.upBytes,
                downBytes: counters.downBytes,
                upPackets: counters.upPackets,
                downPackets: counters.downPackets,
                upRate: counters.upRate,
                downRate: counters.downRate,
                lastSeen: counters.lastSeen)
        }.sorted {
            let leftRate = $0.upRate + $0.downRate
            let rightRate = $1.upRate + $1.downRate
            if leftRate != rightRate {
                return leftRate > rightRate
            }
            let leftBytes = $0.upBytes + $0.downBytes
            let rightBytes = $1.upBytes + $1.downBytes
            if leftBytes != rightBytes {
                return leftBytes > rightBytes
            }
            return $0.id < $1.id
        }
        return LiveTrafficSnapshot(
            timestamp: now, since: since,
            upRate: upRate, downRate: downRate,
            totalUpBytes: totalUpBytes,
            totalDownBytes: totalDownBytes,
            totalUpPackets: totalUpPackets,
            totalDownPackets: totalDownPackets,
            flowCount: flows.count,
            flows: Array(stats.prefix(
                Self.snapshotFlowLimit)))
    }
}

// MARK: - 环形抓包缓冲与 pcap 编码

/// 一个被抓的包：data 可能已按 snaplen 截断，
/// originalLength 为原始整包长度。
public struct CapturedPacket: Equatable {
    public let timestamp: Date
    public let data: Data
    public let originalLength: Int
    public init(timestamp: Date, data: Data,
                originalLength: Int) {
        self.timestamp = timestamp
        self.data = data
        self.originalLength = originalLength
    }
}

/// 环形缓冲：字节与包数双上限，超限淘汰最旧并计数。
/// 线程安全（内部锁）。
public final class PacketCaptureRing {
    /// 每包记账开销估算（结构体 + Data 头），
    /// 使实际内存不超上限太多。
    public static let perPacketOverhead = 64
    public static let maxPackets = 20_000

    private let lock = NSLock()
    private var entries: [CapturedPacket] = []
    private var accountedBytes = 0
    private var evicted = 0
    public private(set) var maxBytes: Int

    public init(maxBytes: Int) {
        self.maxBytes = max(64 * 1024, maxBytes)
    }

    public func setMaxBytes(_ value: Int) {
        lock.lock()
        defer { lock.unlock() }
        maxBytes = max(64 * 1024, value)
        evictLocked()
    }

    public func clear() {
        lock.lock()
        defer { lock.unlock() }
        entries.removeAll()
        accountedBytes = 0
        evicted = 0
    }

    public func append(packet: Data, snaplen: Int,
                       now: Date = Date()) {
        let stored = packet.count > snaplen
            ? Data(packet.prefix(max(0, snaplen)))
            : packet
        lock.lock()
        defer { lock.unlock() }
        entries.append(CapturedPacket(
            timestamp: now, data: stored,
            originalLength: packet.count))
        accountedBytes += stored.count
            + Self.perPacketOverhead
        evictLocked()
    }

    private func evictLocked() {
        guard accountedBytes > maxBytes
                || entries.count > Self.maxPackets
        else { return }
        var drop = 0
        var bytes = accountedBytes
        while drop < entries.count,
              bytes > maxBytes
                || entries.count - drop > Self.maxPackets {
            bytes -= entries[drop].data.count
                + Self.perPacketOverhead
            drop += 1
        }
        // 单包大于上限时至少保留最新一包的截断形，
        // 不把刚抓的包也淘汰掉。
        if drop >= entries.count, !entries.isEmpty {
            drop = entries.count - 1
            bytes = entries[drop].data.count
                + Self.perPacketOverhead
        }
        entries.removeFirst(drop)
        accountedBytes = bytes
        evicted += drop
    }

    public var stats: (packets: Int, bytes: Int,
                       evicted: Int) {
        lock.lock()
        defer { lock.unlock() }
        return (entries.count, accountedBytes, evicted)
    }

    public func snapshotEntries() -> [CapturedPacket] {
        lock.lock()
        defer { lock.unlock() }
        return entries
    }

    /// 导出经典 pcap（小端，LINKTYPE_RAW=101 原始
    /// IP，Wireshark/tcpdump 可直接打开）。
    public func pcapData() -> Data {
        Self.encodePcap(entries: snapshotEntries())
    }

    public static func encodePcap(
        entries: [CapturedPacket]) -> Data {
        var data = Data()
        data.reserveCapacity(24 + entries.reduce(0) {
            $0 + 16 + $1.data.count
        })
        func append32(_ value: UInt32) {
            var little = value.littleEndian
            withUnsafeBytes(of: &little) {
                data.append(contentsOf: $0)
            }
        }
        func append16(_ value: UInt16) {
            var little = value.littleEndian
            withUnsafeBytes(of: &little) {
                data.append(contentsOf: $0)
            }
        }
        append32(0xA1B2_C3D4)   // magic
        append16(2)             // version major
        append16(4)             // version minor
        append32(0)             // thiszone
        append32(0)             // sigfigs
        append32(65_535)        // snaplen
        append32(101)           // LINKTYPE_RAW
        for entry in entries {
            let interval = entry.timestamp
                .timeIntervalSince1970
            let seconds = max(0, Int64(interval))
            let micros = max(0, min(999_999, Int64(
                (interval - Double(seconds)) * 1_000_000)))
            append32(UInt32(truncatingIfNeeded: seconds))
            append32(UInt32(micros))
            append32(UInt32(entry.data.count))
            append32(UInt32(max(entry.originalLength,
                                entry.data.count)))
            data.append(entry.data)
        }
        return data
    }
}

// MARK: - 跨进程开关 / 状态 / 文件

public enum PacketCaptureKeys {
    public static let enabled = "orbit.pcap.enabled"
    public static let maxMiB = "orbit.pcap.maxMiB"
    /// App 观察心跳：值为观察截止时刻（epoch 秒），
    /// 隧道在此之前做逐流统计并发布快照。
    public static let watchUntil = "orbit.liveTraffic.watchUntil"
    /// App 请求导出时刻（epoch 秒），隧道见到新值
    /// 即写 pcap 文件并更新状态。
    public static let exportRequestedAt =
        "orbit.pcap.exportRequestedAt"
    /// capture 功能总开关（与请求记录共用）。
    public static let featureCapture =
        "orbit.feature.capture"
}

/// 抓包状态（隧道发布，App 读取）。
public struct PacketCaptureStatus: Codable, Equatable {
    public var updatedAt: Date
    /// 隧道包泵是否在运行（false 时开关不生效）。
    public var tunnelRunning: Bool
    /// 用户抓包开关。
    public var enabled: Bool
    /// 是否正在实际记录（开关开 + 隧道运行 +
    /// capture 功能开关开）。
    public var recording: Bool
    public var featureCaptureEnabled: Bool
    public var capturingSince: Date?
    public var packets: Int
    public var bytes: Int
    public var evicted: Int
    public var maxMiB: Int
    public var exportedAt: Date?
    public var exportPackets: Int
    public var exportBytes: Int
}

public enum PacketCaptureStore {
    private static var containerURL: URL? {
        FileManager.default.containerURL(
            forSecurityApplicationGroupIdentifier:
                SharedConstants.appGroup)
    }
    public static var snapshotURL: URL? {
        containerURL?.appendingPathComponent(
            "live-traffic.json")
    }
    public static var statusURL: URL? {
        containerURL?.appendingPathComponent(
            "packet-capture-status.json")
    }
    public static var pcapURL: URL? {
        containerURL?.appendingPathComponent(
            "packet-capture.pcap")
    }

    public static func saveSnapshot(
        _ snapshot: LiveTrafficSnapshot) {
        guard let url = snapshotURL,
              let data = try? JSONEncoder()
                  .encode(snapshot) else { return }
        SharedFileCoordinator.write(data, to: url)
    }

    public static func loadSnapshot()
        -> LiveTrafficSnapshot? {
        guard let url = snapshotURL,
              let data = SharedFileCoordinator.read(url)
        else { return nil }
        return try? JSONDecoder().decode(
            LiveTrafficSnapshot.self, from: data)
    }

    public static func saveStatus(
        _ status: PacketCaptureStatus) {
        guard let url = statusURL,
              let data = try? JSONEncoder()
                  .encode(status) else { return }
        SharedFileCoordinator.write(data, to: url)
    }

    public static func loadStatus()
        -> PacketCaptureStatus? {
        guard let url = statusURL,
              let data = SharedFileCoordinator.read(url)
        else { return nil }
        return try? JSONDecoder().decode(
            PacketCaptureStatus.self, from: data)
    }

    /// 写 pcap 导出文件，返回字节数（失败 nil）。
    @discardableResult
    public static func savePcap(_ data: Data) -> Int? {
        guard let url = pcapURL else { return nil }
        return SharedFileCoordinator.write(data, to: url)
            ? data.count : nil
    }
}

// MARK: - 隧道侧接入点

/// PacketFlowPump 的抓包/统计接入点（单例）。
/// observe 在包泵线程调用：关闭时每批一次加锁检查
/// 即返回；开启时逐包解析包头入账/入环。设置刷新、
/// 快照/状态发布、导出处理在 1 秒定时器上节流进行。
public final class PacketTap {
    public static let shared = PacketTap()

    /// 当前是否在观察（统计页打开或抓包开启）。
    /// 包泵据此在关闭时整批跳过抓包定序登记，
    /// 不再每批加锁拷贝数组 + 投递队列只为在
    /// observe 里发现关闭（此前注释称零成本，
    /// 实为每批两次 dispatch + 数组拷贝）。
    public var isActive: Bool {
        lock.lock()
        defer { lock.unlock() }
        return active
    }

    /// tick 间隔：观察/抓包中 1 秒（快照速率与
    /// 导出请求时效）；空闲（隧道常开但无人看、
    /// 未抓包，这是绝大部分时间）3 秒，唤醒
    /// 3600 次/小时 -> 1200 次/小时。打开统计页
    /// 后至多 3 秒开始发布快照（心跳窗口 5 秒、
    /// 页面每秒刷新，仍在新鲜阈值内）；开启抓包
    /// 至多 3 秒开始记录。
    static func tickInterval(active: Bool) -> TimeInterval {
        active ? 1 : 3
    }

    private let lock = NSLock()
    private let meter = LiveTrafficMeter()
    private let ring = PacketCaptureRing(
        maxBytes: 1 * 1024 * 1024)
    private var running = false
    private var active = false
    private var recording = false
    private var enabled = false
    private var featureCaptureEnabled = true
    private var filters = CaptureFilterSettings()
    private var maxMiB = 1
    private var capturingSince: Date?
    private var exportedAt: Date?
    private var exportPackets = 0
    private var exportBytes = 0
    private var handledExportRequest: Double = 0
    private var lastPublishedKey = ""
    /// capture pattern 正则缓存（逐包判定不重复编译）。
    private var cachedPattern = ""
    private var cachedRegex: NSRegularExpression?

    private var timer: DispatchSourceTimer?
    /// 当前 tick 间隔（lock 保护；变化时才重排定时器）。
    private var currentTickInterval: TimeInterval = 1
    private let timerQueue = DispatchQueue(
        label: "com.example.orbit.packet-tap",
        qos: .utility)

    private init() {}

    /// 包泵启停时调用。停止时导出已抓内容并发布
    /// 最终状态（running=false），App 据此提示。
    public func setRunning(_ value: Bool) {
        lock.lock()
        if value == running {
            lock.unlock()
            return
        }
        running = value
        if value {
            lock.unlock()
            startTimer()
            tick()
            return
        }
        let wasRecording = recording
        recording = false
        active = false
        capturingSince = nil
        lock.unlock()
        stopTimer()
        if wasRecording {
            exportPcap()
        }
        publishStatus()
    }

    /// 内存压力时释放抓包环与流表（可再生数据）。
    public func releaseMemory() {
        ring.clear()
        meter.reset()
    }

    /// 整批观察（direction 整批一致）。关闭时快速
    /// 返回，不解析包头、不分配。
    public func observe(packets: [Data],
                        direction: PacketDirection) {
        lock.lock()
        let isActive = active
        let isRecording = recording
        let currentFilters = filters
        let featureEnabled = featureCaptureEnabled
        lock.unlock()
        guard isActive, !packets.isEmpty else { return }
        let now = Date()
        meter.observe(packets: packets,
                      direction: direction, now: now)
        guard isRecording else { return }
        for packet in packets {
            let summary: String
            if let parsed = IPFlowParser.parse(packet) {
                summary = "\(parsed.protoName) "
                    + "\(parsed.sourceEndpoint) -> "
                    + "\(parsed.destinationEndpoint) "
                    + direction.rawValue
            } else {
                summary = "ip \(direction.rawValue)"
            }
            let verdict = captureVerdict(
                summary: summary,
                filters: currentFilters,
                featureEnabled: featureEnabled)
            guard verdict.record else { continue }
            ring.append(
                packet: packet,
                snaplen: verdict.includeBody
                    ? 65_535 : 96,
                now: now)
        }
    }

    /// capture 过滤判定（语义镜像
    /// CaptureFilterSettings.decision，alwaysCapture
    /// 恒 false；区别仅 pattern 正则缓存编译，
    /// 逐包调用不重复编译）。摘要文本即 haystack。
    private func captureVerdict(
        summary: String,
        filters: CaptureFilterSettings,
        featureEnabled: Bool)
        -> (record: Bool, includeBody: Bool) {
        guard featureEnabled else { return (false, false) }
        let scope = filters.scope.lowercased()
        if scope == "off" || scope == "none" {
            return (false, false)
        }
        let haystack = summary.lowercased()
        func hits(_ list: [String]) -> Bool {
            list.contains { keyword in
                let needle = keyword
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                return !needle.isEmpty
                    && haystack.contains(needle)
            }
        }
        if hits(filters.disabledKeywords) {
            return (false, false)
        }
        switch filters.type.lowercased() {
        case "", "off", "all":
            return (true, true)
        case "metadata", "headers":
            return (true, false)
        case "keywords":
            return hits(filters.keywords)
                ? (true, true) : (false, false)
        case "pattern", "regex":
            let text = filters.pattern
                .trimmingCharacters(in: .whitespaces)
            guard !text.isEmpty, text.count <= 1024
            else { return (false, false) }
            lock.lock()
            if cachedPattern != text {
                cachedPattern = text
                // 嵌套量词防护（同 Rewrite 口径）：
                // 抓包 pattern 逐包判定，灾难回溯
                // 会卡住包泵线程。
                cachedRegex = RegexSafety
                    .hasNestedQuantifier(text)
                    ? nil
                    : try? NSRegularExpression(
                        pattern: text,
                        options: [.caseInsensitive])
            }
            let regex = cachedRegex
            lock.unlock()
            guard let regex else { return (false, false) }
            let matched = regex.firstMatch(
                in: haystack,
                range: NSRange(haystack.startIndex...,
                               in: haystack)) != nil
            return matched ? (true, true) : (false, false)
        case "none":
            return (false, false)
        default:
            return (true, true)
        }
    }

    private func startTimer() {
        let source = DispatchSource.makeTimerSource(
            queue: timerQueue)
        source.schedule(deadline: .now() + 1,
                        repeating: 1,
                        leeway: .milliseconds(100))
        source.setEventHandler { [weak self] in
            self?.tick()
        }
        lock.lock()
        timer?.cancel()
        timer = source
        currentTickInterval = 1
        lock.unlock()
        source.resume()
    }

    /// 按活跃状态调整 tick 间隔（仅变化时重排；
    /// leeway 让系统合并唤醒，空闲档更宽松）。
    private func adjustTickInterval(active: Bool) {
        let interval = Self.tickInterval(active: active)
        lock.lock()
        guard interval != currentTickInterval,
              let timer else {
            lock.unlock()
            return
        }
        currentTickInterval = interval
        lock.unlock()
        timer.schedule(
            deadline: .now() + interval,
            repeating: interval,
            leeway: active ? .milliseconds(100) : .seconds(1))
    }

    private func stopTimer() {
        lock.lock()
        timer?.cancel()
        timer = nil
        lock.unlock()
    }

    /// 1 秒节流：刷新开关、处理启停转换与导出
    /// 请求、发布快照与状态。
    private func tick() {
        let defaults = UserDefaults(
            suiteName: SharedConstants.appGroup)
        let now = Date()
        let newEnabled = defaults?.bool(
            forKey: PacketCaptureKeys.enabled) ?? false
        let storedMiB = defaults?.integer(
            forKey: PacketCaptureKeys.maxMiB) ?? 0
        // 隧道 50MB 上限：抓包环钳到 2MiB（设置里的
        // 4/8MiB 在扩展内不生效，避免挤爆常驻内存）。
        let newMaxMiB = [1, 2].contains(storedMiB)
            ? storedMiB : 1
        let watchUntil = defaults?.double(
            forKey: PacketCaptureKeys.watchUntil) ?? 0
        let watching = watchUntil
            > now.timeIntervalSince1970
        let featureEnabled = defaults?.object(
            forKey: PacketCaptureKeys.featureCapture)
            as? Bool ?? true
        // 空闲（无人看、未抓包）不读过滤设置（5 个
        // defaults 键含两个数组）：filters 只在
        // recording 时用，而 recording 蕴含 enabled，
        // 激活那一 tick 会先加载再置 active。
        let newFilters: CaptureFilterSettings? =
            (watching || newEnabled)
            ? CaptureFilterSettings.load(defaults: defaults)
            : nil
        let exportRequest = defaults?.double(
            forKey: PacketCaptureKeys.exportRequestedAt)
            ?? 0

        lock.lock()
        let wasActive = active
        let wasRecording = recording
        enabled = newEnabled
        featureCaptureEnabled = featureEnabled
        if let newFilters { filters = newFilters }
        if newMaxMiB != maxMiB {
            maxMiB = newMaxMiB
            ring.setMaxBytes(newMaxMiB * 1024 * 1024)
        }
        active = running && (watching || newEnabled)
        // 内存高/临界档自动停抓包记录（环+积压是纯
        // 可再生占用，先于拒新连接被牺牲）；档位回落
        // 后 tick 自动恢复。流统计（active）不受影响。
        recording = running && newEnabled
            && featureEnabled
            && MemoryBudget.currentTier().captureAllowed
        if active && !wasActive {
            meter.reset(now: now)
        }
        if recording && !wasRecording {
            ring.clear()
            capturingSince = now
        }
        if !recording && wasRecording {
            capturingSince = nil
        }
        let shouldExportOnStop = wasRecording
            && !recording
        let shouldExportOnRequest = exportRequest
            > handledExportRequest
        if shouldExportOnRequest {
            handledExportRequest = exportRequest
        }
        let isActive = active
        lock.unlock()

        if shouldExportOnStop || shouldExportOnRequest {
            exportPcap()
        }
        if isActive {
            PacketCaptureStore.saveSnapshot(
                meter.snapshot(now: now))
        }
        // 空闲且状态无转换时不发布（publishStatus
        // 虽去重写文件，每 tick 仍取环统计 + 拼
        // 比较键字符串）；激活/停抓/导出后照常发，
        // 页面打开（watching）即 active 不受影响。
        if isActive || wasActive
            || shouldExportOnStop || shouldExportOnRequest {
            publishStatus()
        }
        adjustTickInterval(active: isActive)
    }

    private func exportPcap() {
        let entries = ring.snapshotEntries()
        let data = PacketCaptureRing.encodePcap(
            entries: entries)
        if let bytes = PacketCaptureStore.savePcap(data) {
            lock.lock()
            exportedAt = Date()
            exportPackets = entries.count
            exportBytes = bytes
            lock.unlock()
        }
    }

    private func publishStatus() {
        let ringStats = ring.stats
        lock.lock()
        // 去重：状态未变不写文件（隧道常开但未观察/
        // 未抓包时零 IO）；updatedAt 不入比较键。
        let key = "\(running)|\(enabled)|\(recording)"
            + "|\(featureCaptureEnabled)"
            + "|\(capturingSince?.timeIntervalSince1970 ?? 0)"
            + "|\(ringStats.packets)|\(ringStats.bytes)"
            + "|\(ringStats.evicted)|\(maxMiB)"
            + "|\(exportedAt?.timeIntervalSince1970 ?? 0)"
            + "|\(exportPackets)|\(exportBytes)"
        if key == lastPublishedKey {
            lock.unlock()
            return
        }
        lastPublishedKey = key
        let status = PacketCaptureStatus(
            updatedAt: Date(),
            tunnelRunning: running,
            enabled: enabled,
            recording: recording,
            featureCaptureEnabled: featureCaptureEnabled,
            capturingSince: capturingSince,
            packets: ringStats.packets,
            bytes: ringStats.bytes,
            evicted: ringStats.evicted,
            maxMiB: maxMiB,
            exportedAt: exportedAt,
            exportPackets: exportPackets,
            exportBytes: exportBytes)
        lock.unlock()
        PacketCaptureStore.saveStatus(status)
    }
}
