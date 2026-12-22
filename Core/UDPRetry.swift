import Foundation

/// UDP 会话 smart 候选 retry 的纯状态机（数据路径
/// 接线在 Tunnel/UDPRelay.swift，本类只管候选推进
/// 与未确认数据缓冲，便于单测）。
///
/// 背景：TCP 路径靠 Upstream.connect(candidates:)
/// 建连失败换候选（最多 4 个、多候选单次超时
/// 6 秒）；UDP 无握手，建会话「成功」不代表
/// 节点活着，只能以「首响应」为确认信号：
/// - 会话发出数据后 silentTimeout 内无任何响应
///   数据报，判该候选静默失败，换下一候选并
///   重发缓冲的未确认数据报；
/// - 会话显式失败（SOCKS5 ASSOCIATE 被拒、
///   Rust 会话报错等）且尚未收到响应时同理
///   立即换候选，不等静默窗；
/// - 一旦收到任一响应即确认该候选，缓冲清空、
///   永不重放（已确认流换出口会拆流/重复，
///   与 TCP「不重放已发数据」口径一致），
///   后续失败只结束会话、不再 retry。
///
/// 上限/超时口径：候选最多 4 个（与 TCP 一致）；
/// 单候选静默窗 3 秒（SmartGroupPolicy
/// .udpSilentTimeout，既有静默失败降分口径），
/// 比 TCP 单次建连超时 6 秒短——UDP 请求/响应
/// （DNS/QUIC Initial/STUN）正常 RTT 远小于
/// 3 秒，且客户端自身重传在窗内已被缓冲，
/// 换候选重发不丢首包；全候选静默时最坏
/// 4×3=12 秒才放弃，期间新数据报照常经当前
/// 候选发出（不阻塞转发，只多一份缓冲）。
///
/// 缓冲上限：未确认阶段最多留 8 个数据报 /
/// 16KB（首包+客户端重传足够；QUIC Initial
/// 通常 1.2KB）。超限的数据报仍经当前候选
/// 实时发出，只是不进缓冲、换候选时不重发
/// （UDP 允许丢包，应用层会重传）。512 会话
/// 全缓冲的理论上限 8MB，实际只有多候选
/// smart 会话在确认前短暂占用，守隧道内存。
/// 注意：单向无响应 UDP（syslog 类）经多候选
/// smart 组时会被逐候选重发至多 4 份——无
/// 响应信号无法区分「节点死了」与「对端本就
/// 不回」，这是 smart UDP retry 的固有取舍；
/// 单候选/非 smart 会话行为不变（只降分）。
public struct UDPRetryState: Sendable {
    /// 候选上限（与 TCP connect(candidates:) 一致）。
    public static let maxCandidates = 4
    /// 单候选静默窗（秒），见文件头口径说明。
    public static let silentTimeout: TimeInterval =
        SmartGroupPolicy.udpSilentTimeout
    /// 未确认缓冲包数上限。
    public static let maxBufferedPackets = 8
    /// 未确认缓冲字节上限。
    public static let maxBufferedBytes = 16 * 1024

    /// 有序候选（已去重同名、截断到上限）。
    public private(set) var candidates: [ProxyNode]
    /// 当前候选下标。
    public private(set) var currentIndex: Int = 0
    /// 是否已收到首响应（确认后不再 retry）。
    public private(set) var confirmed = false
    /// 是否已耗尽全部候选（最后候选也失败）。
    public private(set) var exhausted = false
    /// 未确认数据报缓冲（确认/耗尽后清空）。
    public private(set) var buffered: [Data] = []
    private var bufferedBytes = 0

    /// candidates 为 decisionCandidates 的有序
    /// 结果（调用方已过滤 UDP 不支持/udp-relay
    /// 关闭/block-quic 的候选）；同名只留首个
    /// （同名同节点重复试无意义），REJECT 不
    /// 入候选（策略决定不绕行，与 TCP 一致）。
    public init(candidates: [ProxyNode]) {
        var seen: Set<String> = []
        var kept: [ProxyNode] = []
        for node in candidates {
            if kept.count >= Self.maxCandidates { break }
            guard node.kind != .reject,
                  seen.insert(node.name).inserted
            else { continue }
            kept.append(node)
        }
        self.candidates = kept
        self.exhausted = kept.isEmpty
    }

    /// 当前候选；耗尽/无候选时 nil。
    public var current: ProxyNode? {
        guard !exhausted,
              candidates.indices.contains(currentIndex)
        else { return nil }
        return candidates[currentIndex]
    }

    /// 是否还有未试候选（当前失败后可换）。
    public var hasNext: Bool {
        !confirmed && !exhausted
            && (currentIndex + 1) < candidates.count
    }

    /// 记录一个已发出的数据报：未确认且未耗尽
    /// 时进缓冲（超限只丢缓冲副本，实时发送
    /// 不受影响）；确认后不再缓冲。
    public mutating func noteSent(_ payload: Data) {
        guard !confirmed, !exhausted else { return }
        guard buffered.count < Self.maxBufferedPackets,
              bufferedBytes + payload.count
                <= Self.maxBufferedBytes
        else { return }
        buffered.append(payload)
        bufferedBytes += payload.count
    }

    /// 收到首响应：确认当前候选，清空缓冲，
    /// 之后永不 retry。重复调用无副作用。
    public mutating func noteResponse() {
        confirmed = true
        buffered.removeAll()
        bufferedBytes = 0
    }

    /// 当前候选失败（静默超时或显式会话失败，
    /// 失败回报降分由调用方按失败类型做）：
    /// 返回失败候选、下一候选（无则 nil 且
    /// exhausted=true）与要重发的未确认数据报。
    /// 已确认/已耗尽时返回 nil（不重复回报、
    /// 不重放已确认流）。
    public mutating func advanceAfterFailure()
        -> (failed: ProxyNode, next: ProxyNode?,
            replay: [Data])? {
        guard !confirmed, !exhausted,
              let failed = current else { return nil }
        let replay = buffered
        if hasNext {
            currentIndex += 1
            return (failed, candidates[currentIndex],
                    replay)
        }
        exhausted = true
        buffered.removeAll()
        bufferedBytes = 0
        return (failed, nil, replay)
    }
}
