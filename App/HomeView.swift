import SwiftUI
import UIKit
import NetworkExtension

/// 首页只做连接：状态 → 大电源钮 → 当前节点（点按进策略
/// 切换）→ 出站模式 → 速率与波形。右上「+」与策略页同名
/// 同序（新增/导入/订阅），空状态时不必先切 Tab。
/// 不再有编辑首页/可选卡片：诊断在工具页、Tailnet 在策略/
/// 配置，首页不重复放第二入口。页面可见且已连接时每 2 秒
/// 刷新流量与延迟（见 body 的 .task）。

/// 旧版可选卡片的持久化标识。首页已改为固定布局（速率+
/// 波形常驻，诊断/Tailnet 不再上首页），此类型与下面的
/// OrbitHomeCardLayout 只作纯逻辑保留：单测覆盖其编解码/
/// 排序语义，且老版本写下的 UserDefaults 值仍可被解析，
/// 不再参与任何渲染。勿在新 UI 里引用。
enum OrbitHomeCard: String, CaseIterable, Identifiable {
    case rate
    case waveform
    case tailnet
    case diagnostics

    var id: String { rawValue }
}

/// 卡片顺序的编解码/归一/移动（纯函数，单测覆盖）：
/// 持久化为逗号分隔 rawValue；未知值丢弃、重复去重、
/// 缺失的卡片按默认序补到末尾（新版本加卡不丢旧布局）。
enum OrbitHomeCardLayout {
    /// 旧版默认序（仅兼容既有持久化值与单测）。
    static var defaultOrder: [OrbitHomeCard] {
        [.tailnet, .rate, .waveform, .diagnostics]
    }

    static func normalize(_ rawValues: [String]) -> [OrbitHomeCard] {
        var seen = Set<OrbitHomeCard>()
        var order: [OrbitHomeCard] = []
        for raw in rawValues {
            guard let card = OrbitHomeCard(rawValue: raw),
                  seen.insert(card).inserted else { continue }
            order.append(card)
        }
        for card in defaultOrder where !seen.contains(card) {
            order.append(card)
        }
        return order
    }

    static func decode(_ stored: String) -> [OrbitHomeCard] {
        normalize(stored.split(separator: ",").map(String.init))
    }

    static func encode(_ order: [OrbitHomeCard]) -> String {
        normalize(order.map(\.rawValue)).map(\.rawValue)
            .joined(separator: ",")
    }

    /// 与 SwiftUI List.onMove 相同的移动语义（自实现以便
    /// 纯函数单测，不依赖 SwiftUI 的 Array 扩展）。
    static func reorder(_ order: [OrbitHomeCard],
                        fromOffsets: IndexSet,
                        toOffset: Int) -> [OrbitHomeCard] {
        var result = order
        let moving = fromOffsets.sorted().map { result[$0] }
        for index in fromOffsets.sorted(by: >) {
            result.remove(at: index)
        }
        let removedBefore = fromOffsets.filter { $0 < toOffset }.count
        let destination = min(max(toOffset - removedBefore, 0),
                              result.count)
        result.insert(contentsOf: moving, at: destination)
        return result
    }
}

struct HomeView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState
    @EnvironmentObject var liveRate: LiveRateState
    @EnvironmentObject var vpn: VPNManager
    @State private var showNewNode = false
    @State private var showSubscriptionImport = false
    @State private var showImportNodes = false
    /// 出站模式（副标题与分段控件共用；持久化口径与设置页
    /// 一致，见 onChange）。
    @State private var outboundMode: OutboundMode =
        .normalized(SharedConfig.outboundMode())

    private var isBusy: Bool {
        vpn.status == .connecting || vpn.status == .reasserting
            || vpn.status == .disconnecting
    }

    private var powerTint: Color {
        vpn.isOn ? OrbitTheme.success : OrbitTheme.accent
    }

    var body: some View {
        NavigationStack {
            List {
                connectionSection
                if state.profile.proxies.isEmpty {
                    emptyNodesSection
                }
            }
            .orbitListStyle(accent: vpn.isOn ? OrbitTheme.success
                                             : OrbitTheme.accent)
            .navigationTitle("首页")
            .toolbar {
                ToolbarItem(placement: .topBarTrailing) {
                    // 与策略页「+」同名同序（新增/导入/订阅），
                    // 两处菜单肌肉记忆一致。
                    Menu {
                        Button { showNewNode = true } label: {
                            Label("新增节点", systemImage: "plus")
                        }
                        Button { showImportNodes = true } label: {
                            Label("导入节点", systemImage: "link.badge.plus")
                        }
                        Button { showSubscriptionImport = true } label: {
                            Label("订阅导入", systemImage: "arrow.down.circle")
                        }
                    } label: {
                        OrbitGlassPlusLabel(tint: OrbitTheme.accent)
                    }
                    .accessibilityLabel("新增节点、导入节点或订阅导入")
                }
            }
            .refreshable {
                state.refreshTraffic()
                state.refreshLatencies()
            }
            // 轮询只在隧道开启时跑（未连接时流量/延迟不会变）；
            // 页面不可见 .task 自动取消，波形随之停。刷新本身
            // 已移后台线程且无变化不发布（见 AppState）。
            .task(id: vpn.isOn) {
                state.refreshTraffic()
                state.refreshLatencies()
                guard vpn.isOn else { return }
                while !Task.isCancelled {
                    try? await Task.sleep(nanoseconds: 2_000_000_000)
                    if Task.isCancelled { break }
                    state.refreshTraffic()
                    state.refreshLatencies()
                }
            }
            .onAppear {
                // 同步设置页 / 脚本在别处改过的出站模式。
                outboundMode = .normalized(SharedConfig.outboundMode())
            }
            .onChange(of: outboundMode) { newMode in
                // onAppear 同步别处改过的值时不回写一遍。
                guard SharedConfig.outboundMode() != newMode.rawValue
                else { return }
                SharedConfig.saveOutboundMode(newMode.rawValue)
            }
            .sheet(isPresented: $showNewNode) {
                NodeEditorView(editing: nil).environmentObject(state)
            }
            .sheet(isPresented: $showSubscriptionImport) {
                SubscriptionImportView()
                    .environmentObject(state)
                    .presentationDetents([.large])
                    .presentationDragIndicator(.visible)
            }
            .sheet(isPresented: $showImportNodes) {
                ImportNodesView().environmentObject(state)
            }
        }
    }

    /// 无节点空状态（Hiddify/SFI 式）：首页只给两个动作，
    /// 不让用户先去别的 Tab 找入口。
    private var emptyNodesSection: some View {
        Section {
            VStack(spacing: 10) {
                Text("还没有节点").font(.headline)
                Text("导入订阅，或手动新增一个节点后即可连接。")
                    .font(.subheadline).foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button { showSubscriptionImport = true } label: {
                    Label("订阅导入", systemImage: "arrow.down.circle")
                }
                .orbitPrimaryButton()
                Button { showNewNode = true } label: {
                    Label("新增节点", systemImage: "plus")
                }
                .orbitSecondaryButton()
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 8)
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
    }

    // MARK: - 连接卡

    private var connectionSection: some View {
        Section {
            VStack(spacing: 16) {
                statusHeader
                powerButton
                connectionInfo
                VStack(alignment: .leading, spacing: 6) {
                    OutboundModeSegmented(profile: state.profile,
                                          mode: $outboundMode)
                    Text("切换出站模式后，运行中的隧道需重启连接生效。")
                        .font(.caption2)
                        .foregroundStyle(.secondary)
                }
                Divider()
                rateRow
                waveform
                if let error = vpn.lastError {
                    errorBanner(error)
                }
            }
            .padding(20)
            .frame(maxWidth: 760)
            // 卡体平涂，不上玻璃：电源钮与模式分段已是功能层
            // 玻璃，玻璃叠玻璃逐帧双重模糊，且大面积玻璃在
            // 滚动/流量刷新时最贵。层级靠底色+细描边。
            .background(RoundedRectangle(cornerRadius: OrbitTheme.cardRadius,
                                         style: .continuous)
                .fill(Color(uiColor: .secondarySystemGroupedBackground)))
            .overlay(RoundedRectangle(cornerRadius: OrbitTheme.cardRadius,
                                      style: .continuous)
                .stroke(Color.primary.opacity(0.06), lineWidth: 0.5))
            .frame(maxWidth: .infinity)
            .listRowInsets(EdgeInsets(top: 6, leading: 16, bottom: 6, trailing: 16))
            .listRowBackground(Color.clear)
            .listRowSeparator(.hidden)
        }
    }

    /// 大电源钮：唯一主操作。iOS 26 交互液态玻璃圆，
    /// 低版本着色实心圆（LiquidGlass.swift）。无呼吸光晕/
    /// 投影/弹簧动画——常驻动画是持续合成，状态已由颜色、
    /// 标题与状态点表达。视觉 112，命中区整钮 128。
    private var powerButton: some View {
        Button {
            Task { await vpn.toggle() }
        } label: {
            ZStack {
                if isBusy {
                    ProgressView()
                        .controlSize(.large)
                        .tint(.white)
                } else {
                    Image(systemName: "power")
                        .font(.system(size: 44, weight: .semibold))
                        .foregroundStyle(.white)
                }
            }
            .frame(width: 112, height: 112)
            .liquidGlassCircle(tint: powerTint, interactive: true)
            .frame(width: 128, height: 128)
            .contentShape(Circle())
        }
        .buttonStyle(OrbitPressButtonStyle())
        .accessibilityLabel(vpn.isOn ? "断开连接" : "开启连接")
        .accessibilityValue(vpn.statusText)
    }

    /// 大连接卡头部：状态大标题（已连接/未连接…）+ 随出站
    /// 模式变化的副标题 + 连接时长。
    private var statusHeader: some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(alignment: .leading, spacing: 5) {
                HStack(spacing: 9) {
                    OrbitStatusDot(
                        color: vpn.isOn ? OrbitTheme.success : .secondary,
                        pulsing: isBusy)
                    Text(vpn.statusText)
                        .font(.system(.largeTitle, design: .rounded)
                            .weight(.bold))
                        .lineLimit(1)
                        .minimumScaleFactor(0.7)
                }
                Text(modeSubtitle)
                    .font(.subheadline.weight(.medium))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
                if let since = vpn.connectedSince,
                   vpn.status == .connected {
                    // 不用 TimelineView 每秒重绘：流量轮询每
                    // 2 秒刷新本页，时长随之更新足够。
                    Text("已连接 \(formatDuration(Date().timeIntervalSince(since)))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                } else {
                    Text(vpn.isOn ? "正在建立隧道…"
                                  : "点按下方按钮开启代理")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            // 延迟只在下方当前节点卡显示一处，头部不重复。
            Spacer()
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(vpn.statusText)，\(modeSubtitle)")
    }

    /// 副标题随出站模式变化：规则模式报策略组数，
    /// 全局报目标策略，直连说明规则不参与。
    private var modeSubtitle: String {
        switch outboundMode {
        case .rule:
            return "按规则 · \(state.profile.groups.count) 个策略组"
        case .globalProxy:
            return "全局代理 · 走 "
                + OutboundModeDecider.globalPolicy(profile: state.profile)
        case .direct:
            return "全部直连 · 规则不参与判定"
        }
    }

    /// 卡内流量波形：复用 trafficHistory 采样与 RateSparkline；
    /// 无数据时保留同高占位（平直基线 + 说明），卡高不跳变。
    @ViewBuilder
    private var waveform: some View {
        if liveRate.history.count > 1 {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 14) {
                    legendItem(title: "下行", color: OrbitTheme.download)
                    legendItem(title: "上行", color: OrbitTheme.upload)
                    Spacer()
                    Text("峰值 \(formatRate(peakRate))")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                RateSparkline(samples: liveRate.history, height: 56).equatable()
            }
        } else {
            VStack(spacing: 6) {
                RateSparkline(samples: [], height: 56).equatable()
                Text("暂无流量波形 · 开启连接并产生流量后显示")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            .frame(maxWidth: .infinity)
        }
    }

    /// 上/下行速率行：当前速率大字 + 累计总量小字，
    /// 与波形同源（refreshTraffic 估算）。
    private var rateRow: some View {
        HStack(spacing: 12) {
            rateCell(title: "下行", systemImage: "arrow.down",
                     rate: liveRate.downloadRate,
                     total: traffic.totals.download,
                     tint: OrbitTheme.download)
            Divider().frame(height: 40)
            rateCell(title: "上行", systemImage: "arrow.up",
                     rate: liveRate.uploadRate,
                     total: traffic.totals.upload,
                     tint: OrbitTheme.upload)
        }
    }

    private func rateCell(title: String, systemImage: String,
                          rate: Double, total: Int64,
                          tint: Color) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Label(title, systemImage: systemImage)
                .font(.caption.weight(.semibold))
                .foregroundStyle(tint)
            Text(formatRate(rate))
                .font(.system(.title3, design: .rounded)
                    .weight(.bold).monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.7)
            Text("累计 \(formatBytes(total))")
                .font(.caption.monospacedDigit())
                .foregroundStyle(.secondary)
        }
        .frame(maxWidth: .infinity, alignment: .leading)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(title)速率 \(formatRate(rate))，累计 \(formatBytes(total))")
    }

    /// 当前节点卡（Hiddify 式）：一整行点按进策略页切换，
    /// 不在首页再放编辑铅笔/组编辑等第二套入口。
    private var connectionInfo: some View {
        NavigationLink { ProxyListView(embedded: true) } label: {
            HStack(spacing: 12) {
                NodeRegionBadge(
                    name: state.currentNodeName,
                    kind: state.nodeKind(named: state.currentNodeName),
                    selected: vpn.isOn, size: 40).equatable()
                VStack(alignment: .leading, spacing: 2) {
                    Text(state.currentNodeName)
                        .font(.headline).foregroundStyle(.primary)
                        .lineLimit(1).truncationMode(.middle)
                    Text(state.currentGroupName.map { "策略组 \($0) · 点按切换" }
                         ?? "点按切换节点")
                        .font(.caption).foregroundStyle(.secondary)
                        .lineLimit(1)
                }
                Spacer(minLength: 8)
                LatencyPill(ms: state.currentLatency).equatable()
                Image(systemName: "chevron.right")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
            }
            .padding(12)
            .contentShape(RoundedRectangle(cornerRadius: 16, style: .continuous))
            // 平涂底 + 细描边与卡体分层，不上玻璃：
            // 玻璃只留电源钮/模式分段等功能层。
            .background(RoundedRectangle(cornerRadius: 16,
                                         style: .continuous)
                .fill(Color.primary.opacity(0.06)))
            .overlay(RoundedRectangle(cornerRadius: 16,
                                      style: .continuous)
                .stroke(Color.primary.opacity(0.08), lineWidth: 0.5))
        }
        .buttonStyle(.plain)
        .contextMenu {
            // 长按复制当前节点的 Proxy 行（与策略页节点行
            // 长按「复制节点行」同名同口径）；DIRECT 等
            // 内置策略无节点行时只给复制名称。
            if let node = state.profile.proxies.first(
                where: { $0.name == state.currentNodeName }) {
                CopyProxyLineMenuItems(node: node)
            } else {
                Button {
                    UIPasteboard.general.string = state.currentNodeName
                } label: {
                    Label("复制节点名称", systemImage: "doc.on.doc")
                }
            }
        }
        .accessibilityLabel("当前节点 \(state.currentNodeName)，点按切换")
    }

    private func errorBanner(_ error: String) -> some View {
        HStack(alignment: .top, spacing: 8) {
            Image(systemName: "exclamationmark.triangle.fill")
                .foregroundStyle(OrbitTheme.danger)
            Text(error)
                .font(.footnote)
                .foregroundStyle(.primary)
                .frame(maxWidth: .infinity, alignment: .leading)
        }
        .padding(10)
        .background(RoundedRectangle(cornerRadius: 12, style: .continuous)
            .fill(OrbitTheme.danger.opacity(0.10)))
        .accessibilityElement(children: .combine)
    }

    // MARK: - 流量波形辅助

    private var peakRate: Double {
        liveRate.history
            .map { max($0.uploadRate, $0.downloadRate) }.max() ?? 0
    }

    private func legendItem(title: String, color: Color) -> some View {
        HStack(spacing: 5) {
            Circle().fill(color).frame(width: 8, height: 8)
            Text(title)
                .font(.caption.weight(.medium))
                .foregroundStyle(.secondary)
        }
        .accessibilityElement(children: .combine)
    }

}

/// 一条请求记录行（请求页使用）：
/// 成败图标徽标 + 主机/策略规则 + 时间与流量右对齐。
struct TrafficRecordRow: View, Equatable {
    let record: TrafficRecord
    /// 行时间格式化缓存：.formatted() 每行每次 body 都建
    /// FormatStyle，500 行列表滚动时积少成多。
    private static let timeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .none
        f.timeStyle = .medium
        return f
    }()

    var body: some View {
        HStack(spacing: 10) {
            ZStack {
                Circle()
                    .fill((record.failed ? OrbitTheme.danger
                                         : OrbitTheme.success).opacity(0.12))
                Image(systemName: record.failed ? "xmark" : "checkmark")
                    .font(.system(size: 13, weight: .bold))
                    .foregroundStyle(record.failed ? OrbitTheme.danger
                                                   : OrbitTheme.success)
            }
            .frame(width: OrbitButtonMetrics.rowBadgeSize,
                   height: OrbitButtonMetrics.rowBadgeSize)
            .accessibilityHidden(true)

            VStack(alignment: .leading, spacing: 4) {
                Text("\(record.host):\(String(record.port))")
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                HStack(spacing: 6) {
                    PolicyPill(policy: record.policy)
                    Text(record.rule)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }

            Spacer(minLength: 8)

            VStack(alignment: .trailing, spacing: 4) {
                Text(Self.timeFormatter.string(from: record.time))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                Text("↑ \(formatBytes(record.upload))  ↓ \(formatBytes(record.download))")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
        }
        .padding(.vertical, 3)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(record.host):\(String(record.port))，"
            + "\(record.failed ? "失败" : "成功")，策略 \(record.policy)，"
            + "规则 \(record.rule)，上行 \(formatBytes(record.upload))，"
            + "下行 \(formatBytes(record.download))")
    }
}
