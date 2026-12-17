import SwiftUI
import NetworkExtension

/// 首页：连接开关（大按钮）、当前策略/预计出口、上下行流量与速率、
/// 配置摘要与最近请求。页面可见时每 2 秒刷新流量与延迟（速率由此估算）。
struct HomeView: View {
    @EnvironmentObject var state: AppState
    @StateObject private var vpn = VPNManager()

    var body: some View {
        NavigationStack {
            List {
                connectionSection
                trafficSection
                summarySection
                recentSection
            }
            .navigationTitle("SurgeClone")
            .refreshable {
                state.refreshTraffic()
                state.refreshLatencies()
            }
            .task {
                state.refreshTraffic()
                state.refreshLatencies()
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    if Task.isCancelled { break }
                    state.refreshTraffic()
                    state.refreshLatencies()
                }
            }
        }
    }

    // MARK: - 连接卡

    private var connectionSection: some View {
        Section {
            VStack(spacing: 14) {
                Button {
                    Task { await vpn.toggle() }
                } label: {
                    // iOS 26：可交互的圆形液态玻璃（开启时绿色着色）；
                    // 低版本回退着色实心圆。见 LiquidGlass.swift。
                    ZStack {
                        if vpn.status == .connecting || vpn.status == .reasserting
                            || vpn.status == .disconnecting {
                            ProgressView()
                                .controlSize(.large)
                                .tint(vpn.isOn ? Color.white : Color.primary)
                        } else {
                            Image(systemName: "power")
                                .font(.system(size: 42, weight: .semibold))
                                .foregroundStyle(vpn.isOn ? Color.white : Color.primary)
                        }
                    }
                    .frame(width: 104, height: 104)
                    .liquidGlassCircle(tint: vpn.isOn ? .green : .gray, interactive: true)
                    .shadow(color: (vpn.isOn ? Color.green : Color.gray).opacity(0.35),
                            radius: 14, y: 6)
                }
                .buttonStyle(.plain)
                .accessibilityLabel(vpn.isOn ? "断开连接" : "开启连接")

                VStack(spacing: 4) {
                    Text(vpn.statusText)
                        .font(.title3.bold())
                    if let since = vpn.connectedSince, vpn.status == .connected {
                        TimelineView(.periodic(from: since, by: 1)) { context in
                            Text("已连接 \(formatDuration(context.date.timeIntervalSince(since)))")
                                .font(.subheadline.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                    } else {
                        Text(vpn.isOn ? "正在建立隧道…" : "点按上方按钮开启代理")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                }

                Divider()

                VStack(spacing: 8) {
                    LabeledContent("当前策略组", value: state.currentGroupName ?? "—")
                    HStack {
                        Text("预计出口")
                        Spacer()
                        Text(state.currentNodeName)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                        LatencyPill(ms: state.currentLatency)
                    }
                    if let groupName = state.currentGroupName,
                       let selected = state.selections[groupName],
                       selected != state.currentNodeName {
                        LabeledContent("组内选择", value: selected)
                    }
                }
                .font(.subheadline)

                if let error = vpn.lastError {
                    Label(error, systemImage: "exclamationmark.triangle.fill")
                        .font(.footnote)
                        .foregroundStyle(.red)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
            }
            .padding(.vertical, 8)
        }
    }

    // MARK: - 流量

    private var trafficSection: some View {
        Section("流量") {
            // 两张流量卡同属一个玻璃容器，iOS 26 下正确融合渲染。
            LiquidGlassContainer(spacing: 12) {
                HStack(spacing: 12) {
                    StatCard(title: "下行", value: formatBytes(state.totals.download),
                             detail: "↓ \(formatRate(state.downloadRate))",
                             systemImage: "arrow.down.circle.fill", tint: .green)
                    StatCard(title: "上行", value: formatBytes(state.totals.upload),
                             detail: "↑ \(formatRate(state.uploadRate))",
                             systemImage: "arrow.up.circle.fill", tint: .orange)
                }
            }
            .listRowInsets(EdgeInsets(top: 6, leading: 12, bottom: 6, trailing: 12))
            .listRowBackground(Color.clear)

            if state.trafficHistory.count > 1 {
                VStack(alignment: .leading, spacing: 6) {
                    HStack(spacing: 14) {
                        Label("下行速率", systemImage: "minus")
                            .foregroundStyle(.green)
                        Label("上行速率", systemImage: "minus")
                            .foregroundStyle(.orange)
                        Spacer()
                        Text("连接记录 \(state.trafficRecords.count)")
                            .foregroundStyle(.secondary)
                    }
                    .font(.caption)
                    RateSparkline(samples: state.trafficHistory)
                }
                .padding(.vertical, 4)
            } else {
                LabeledContent("连接记录", value: "\(state.trafficRecords.count)")
            }
        }
    }

    // MARK: - 配置摘要与快捷操作

    private var summarySection: some View {
        Section("配置摘要") {
            HStack(spacing: 12) {
                summaryItem(value: state.profile.proxies.count, label: "节点")
                summaryItem(value: state.profile.groups.count, label: "策略组")
                summaryItem(value: state.profile.rules.count, label: "规则")
                summaryItem(value: state.profile.scripts.count, label: "脚本")
            }
            .listRowInsets(EdgeInsets(top: 8, leading: 12, bottom: 8, trailing: 12))

            if state.issues.contains(where: { $0.level == .error }) {
                Label("配置有 \(state.issues.filter { $0.level == .error }.count) 个错误，见「配置」页",
                      systemImage: "exclamationmark.triangle.fill")
                    .font(.subheadline)
                    .foregroundStyle(.orange)
            }

            Button {
                Task { await state.testAllNodes() }
            } label: {
                HStack {
                    Label("测速全部节点", systemImage: "speedometer")
                    Spacer()
                    if state.isTestingAllNodes { ProgressView() }
                }
            }
            .liquidGlassButtonStyle()
            .listRowBackground(Color.clear)
            .disabled(state.isTestingLatencies)

            NavigationLink {
                RuleListView()
            } label: {
                Label("查看规则（按序匹配）", systemImage: "list.bullet.rectangle")
            }
        }
    }

    private func summaryItem(value: Int, label: String) -> some View {
        VStack(spacing: 2) {
            Text("\(value)")
                .font(.title3.bold().monospacedDigit())
            Text(label)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity)
    }

    // MARK: - 最近请求

    private var recentSection: some View {
        Section("最近请求") {
            if state.trafficRecords.isEmpty {
                Text("暂无请求记录，开启连接并产生流量后在此显示")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(state.trafficRecords.prefix(5)) { record in
                    TrafficRecordRow(record: record)
                }
            }
        }
    }
}

/// 一条请求记录行（首页最近请求与请求页共用）。
struct TrafficRecordRow: View {
    let record: TrafficRecord
    var body: some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 6) {
                Image(systemName: record.failed ? "xmark.circle.fill" : "checkmark.circle.fill")
                    .font(.caption)
                    .foregroundStyle(record.failed ? .red : .green)
                Text("\(record.host):\(String(record.port))")
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                Spacer()
                Text(record.time.formatted(date: .omitted, time: .standard))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            HStack(spacing: 6) {
                PolicyPill(policy: record.policy)
                Text(record.rule)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                Spacer()
                Text("↑ \(formatBytes(record.upload))  ↓ \(formatBytes(record.download))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }
}
