import SwiftUI

/// 实时统计页（工具 > 当前会话 > 实时统计）：
/// 隧道侧逐包/逐流统计快照 + L3 pcap 抓包开关/
/// 环形缓冲状态/导出分享。数据经 App Group 文件
/// 1 秒节流发布（Core/PacketCapture.swift），本页
/// 可见期间写观察心跳，离开后隧道自动停统计。
///
/// 口径如实标注（页脚同步说明）：只含经 TUN 的
/// IP 包，系统 HTTP 代理路径不在内；字节含 IP/
/// 传输层包头，与请求记录的载荷累计不同。
struct PacketCaptureView: View {
    /// 入口名 = 标题（工具页入口「实时统计」；
    /// 页内含逐流统计与 L3 抓包控制）。
    var title = "实时统计"
    @EnvironmentObject var vpn: VPNManager

    @State private var snapshot: LiveTrafficSnapshot?
    @State private var status: PacketCaptureStatus?
    @State private var captureEnabled = false
    @State private var maxMiB = 4
    @State private var exportMessage: String?
    @State private var exporting = false

    private var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConstants.appGroup)
    }

    /// 快照是否新鲜（隧道在发布）；超 5 秒视为
    /// 隧道未运行/已停止，数字只作最后状态展示。
    private var snapshotFresh: Bool {
        guard let snapshot else { return false }
        return Date().timeIntervalSince(
            snapshot.timestamp) < 5
    }

    var body: some View {
        List {
            liveSection
            flowsSection
            captureSection
            exportSection
        }
        .orbitListStyle(accent: .orange)
        .navigationTitle(title)
        .task {
            loadSettings()
            while !Task.isCancelled {
                // 隧道未连接时无快照可刷：不写心跳、
                // 5 秒一查连接状态即可，省电省 IO；
                // 连上后恢复 1 秒实时刷新。
                if vpn.isOn { heartbeat() }
                await refresh()
                try? await Task.sleep(
                    nanoseconds: vpn.isOn
                        ? 1_000_000_000 : 5_000_000_000)
            }
        }
    }

    // MARK: 分区

    private var liveSection: some View {
        Section {
            if !vpn.isOn {
                Label("隧道未连接，连接后这里显示逐包"
                      + "实时速率与逐流统计",
                      systemImage: "wifi.slash")
                    .foregroundStyle(.secondary)
            } else if let snapshot, snapshotFresh {
                HStack(spacing: 24) {
                    rateLabel(title: "上行",
                              rate: snapshot.upRate,
                              systemImage: "arrow.up")
                    rateLabel(title: "下行",
                              rate: snapshot.downRate,
                              systemImage: "arrow.down")
                }
                LabeledContent("本轮累计") {
                    Text("↑ \(formatBytes(snapshot.totalUpBytes))"
                         + "（\(snapshot.totalUpPackets) 包）"
                         + "  ↓ \(formatBytes(snapshot.totalDownBytes))"
                         + "（\(snapshot.totalDownPackets) 包）")
                        .font(.footnote)
                }
                LabeledContent("活跃流",
                               value: "\(snapshot.flowCount)")
            } else {
                Label("等待隧道发布统计…",
                      systemImage: "hourglass")
                    .foregroundStyle(.secondary)
            }
        } header: {
            OrbitSectionHeader(title: "实时速率（TUN 逐包）",
                               systemImage: "waveform.path.ecg",
                               tint: .orange)
        } footer: {
            Text("只含经 TUN 的 IP 包（含包头字节）；"
                 + "系统 HTTP 代理路径的连接不经 TUN，"
                 + "不在此统计内，与请求记录的载荷累计"
                 + "口径不同。离开本页后自动停统计。")
        }
    }

    private var flowsSection: some View {
        Section {
            if let snapshot, snapshotFresh,
               !snapshot.flows.isEmpty {
                ForEach(snapshot.flows) { flow in
                    flowRow(flow)
                }
                if snapshot.flowCount > snapshot.flows.count {
                    Text("仅显示速率前 \(snapshot.flows.count)"
                         + " 条，共 \(snapshot.flowCount) 条流")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } else {
                Text("暂无流数据")
                    .foregroundStyle(.secondary)
            }
        } header: {
            OrbitSectionHeader(title: "逐流统计",
                               systemImage: "arrow.left.arrow.right",
                               tint: .teal)
        } footer: {
            Text("方向以首个被观察到的包为准；统计"
                 + "中途开启时存量流方向可能相反。")
        }
    }

    private var captureSection: some View {
        Section {
            Toggle("抓包（pcap）", isOn: $captureEnabled)
                .onChange(of: captureEnabled) { value in
                    defaults?.set(
                        value,
                        forKey: PacketCaptureKeys.enabled)
                }
            Picker("环形缓冲上限", selection: $maxMiB) {
                Text("1 MiB").tag(1)
                Text("2 MiB").tag(2)
                Text("4 MiB").tag(4)
                Text("8 MiB").tag(8)
            }
            .pickerStyle(.segmented)
            .onChange(of: maxMiB) { value in
                defaults?.set(
                    value, forKey: PacketCaptureKeys.maxMiB)
            }
            if let status {
                LabeledContent("状态",
                               value: statusText(status))
                LabeledContent("已抓") {
                    Text("\(status.packets) 包 · "
                         + formatBytes(Int64(status.bytes)))
                        .font(.footnote)
                }
                if status.evicted > 0 {
                    LabeledContent("已淘汰最旧") {
                        Text("\(status.evicted) 包")
                            .font(.footnote)
                    }
                }
                if captureEnabled,
                   !status.featureCaptureEnabled {
                    Label("capture 功能总开关已关闭，"
                          + "抓包不记录（设置 > 请求"
                          + "捕获过滤 / LocalAPI）",
                          systemImage:
                            "exclamationmark.triangle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
                if captureEnabled, vpn.isOn,
                   !status.tunnelRunning {
                    Label("隧道包泵未运行，开关暂不生效",
                          systemImage:
                            "exclamationmark.triangle")
                        .font(.footnote)
                        .foregroundStyle(.orange)
                }
            }
        } header: {
            OrbitSectionHeader(title: "L3 抓包",
                               systemImage: "record.circle",
                               tint: .red)
        } footer: {
            Text("默认关闭，缓冲默认 4 MiB。抓 TUN 入口与回写的原始 IP 包，导出为"
                 + " pcap（LINKTYPE_RAW，Wireshark 可开）。"
                 + "缓冲满后淘汰最旧包；capture 过滤设置"
                 + "同样生效（按协议/地址摘要匹配，"
                 + "metadata 只存包头），规则级 "
                 + "always-capture 不适用于 L3 包。")
        }
    }

    private var exportSection: some View {
        Section {
            Button {
                requestExport()
            } label: {
                Label(exporting ? "导出中…" : "导出 pcap",
                      systemImage: "square.and.arrow.up")
            }
            .disabled(exporting)
            if let status, let exportedAt = status.exportedAt,
               let url = PacketCaptureStore.pcapURL {
                LabeledContent("最近导出") {
                    Text("\(status.exportPackets) 包 · "
                         + formatBytes(
                            Int64(status.exportBytes))
                         + " · "
                         + exportedAt.formatted(
                            date: .omitted, time: .standard))
                        .font(.footnote)
                }
                ShareLink(item: url) {
                    Label("分享 pcap 文件",
                          systemImage: "doc.badge.arrow.up")
                }
            }
            if let exportMessage {
                Text(exportMessage)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            OrbitSectionHeader(title: "导出",
                               systemImage: "square.and.arrow.up",
                               tint: .blue)
        } footer: {
            Text("停止抓包或隧道停止时也会自动导出。"
                 + "pcap 含原始包内容（可能含明文），"
                 + "分享前请确认接收方。")
        }
    }

    // MARK: 行与小组件

    private func rateLabel(title: String, rate: Double,
                           systemImage: String) -> some View {
        VStack(alignment: .leading, spacing: 2) {
            Label(title, systemImage: systemImage)
                .font(.caption)
                .foregroundStyle(.secondary)
            Text(formatRate(rate))
                .font(.title3.monospacedDigit())
        }
    }

    private func flowRow(_ flow: LiveFlowStat) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Text(flow.protoName)
                    .font(.caption.bold())
                    .foregroundStyle(.teal)
                Text("\(flow.initiator) → \(flow.peer)")
                    .font(.footnote.monospaced())
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            Text("↑ \(formatRate(flow.upRate))"
                 + " · \(formatBytes(flow.upBytes))"
                 + "（\(flow.upPackets) 包）"
                 + "   ↓ \(formatRate(flow.downRate))"
                 + " · \(formatBytes(flow.downBytes))"
                 + "（\(flow.downPackets) 包）")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
    }

    private func statusText(
        _ status: PacketCaptureStatus) -> String {
        if status.recording { return "记录中" }
        if !status.enabled { return "已关闭" }
        if !status.tunnelRunning { return "等待隧道" }
        if !status.featureCaptureEnabled {
            return "被 capture 总开关拦截"
        }
        return "等待生效"
    }

    // MARK: 数据

    private func loadSettings() {
        captureEnabled = defaults?.bool(
            forKey: PacketCaptureKeys.enabled) ?? false
        let stored = defaults?.integer(
            forKey: PacketCaptureKeys.maxMiB) ?? 0
        maxMiB = [1, 2, 4, 8].contains(stored) ? stored : 4
    }

    /// 观察心跳：隧道在截止时刻前做逐流统计并
    /// 发布快照；本页每秒续期 5 秒窗口。
    private func heartbeat() {
        defaults?.set(
            Date().addingTimeInterval(5)
                .timeIntervalSince1970,
            forKey: PacketCaptureKeys.watchUntil)
    }

    private func refresh() async {
        let loaded = await Task.detached(priority: .utility) {
            (PacketCaptureStore.loadSnapshot(),
             PacketCaptureStore.loadStatus())
        }.value
        if loaded.0 != snapshot { snapshot = loaded.0 }
        if loaded.1 != status { status = loaded.1 }
    }

    private func requestExport() {
        guard vpn.isOn else {
            exportMessage = "隧道未连接：只能分享上次"
                + "导出的 pcap（如有）"
            return
        }
        exporting = true
        exportMessage = nil
        let requestedAt = Date().timeIntervalSince1970
        defaults?.set(
            requestedAt,
            forKey: PacketCaptureKeys.exportRequestedAt)
        Task {
            // 隧道 1 秒节流处理导出请求，轮询状态
            // 等 exportedAt 更新（最多约 5 秒）。
            for _ in 0..<10 {
                try? await Task.sleep(
                    nanoseconds: 500_000_000)
                await refresh()
                if let exportedAt = status?.exportedAt,
                   exportedAt.timeIntervalSince1970
                       >= requestedAt {
                    break
                }
            }
            exporting = false
            if let exportedAt = status?.exportedAt,
               exportedAt.timeIntervalSince1970
                   >= requestedAt {
                exportMessage = "已导出，可点上方分享"
            } else {
                exportMessage = "导出未确认：隧道可能"
                    + "未运行或无已抓包"
            }
        }
    }
}
