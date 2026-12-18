import SwiftUI
import UIKit

// MARK: - Orbit 视觉语言（全 App 统一）
//
// 原则：
// - 只用系统原生组件与材质：TabView / NavigationStack / List / Form /
//   toolbar / sheet / searchable 在 iOS 26 SDK 下由系统自动套 Liquid Glass；
//   自定义功能层（电源按钮、流量卡、延迟胶囊、空状态图标）走
//   LiquidGlass.swift 的 glassEffect 封装，低版本回退 ultraThinMaterial。
// - 不自绘仿玻璃（无贴图、无假高光渐变冒充玻璃）；图标徽标用 iOS
//   设置式实色圆角方块，曲线是数据绘图，均与玻璃层分工明确。
// - 颜色全部语义化：系统 grouped 背景、secondary 文字、固定语义色
//   （下行绿 / 上行橙 / 成功绿 / 警告橙 / 失败红 / 主题靛蓝），
//   深浅色自动适配，不写死黑白。
// - 圆角三档：卡片 20、行内徽标胶囊、图标徽标 8；间距以 4 的倍数递进。
// - 动画只用 iOS 16 可用 API（spring / easeInOut / numericText），
//   并尊重「减弱动态效果」。

/// 全 App 共享的视觉常量。
enum OrbitTheme {
    /// 主题色：Orbit 靛蓝（App 级 .tint 同步此色）。
    static let accent = Color.indigo
    static let download = Color.green
    static let upload = Color.orange
    static let success = Color.green
    static let warning = Color.orange
    static let danger = Color.red

    static let cardRadius: CGFloat = 20
    static let iconBadgeRadius: CGFloat = 8
    static let pageSpacing: CGFloat = 12
}

extension View {
    /// 页面背景：系统 grouped 底色 + 顶部一抹极淡的主题色氛围光。
    /// 氛围光只是给液态玻璃一个可折射的底，不冒充玻璃本身；
    /// 深色模式下自动降低强度。accent 变化（如连接成功变绿）时平滑过渡。
    func orbitPageBackground(accent: Color = OrbitTheme.accent) -> some View {
        modifier(OrbitPageBackground(accent: accent))
    }

    /// List / Form 统一外观：insetGrouped + 氛围背景。
    /// 行背景保持系统 secondarySystemGroupedBackground（深浅色自适应），
    /// 玻璃卡行由调用处自行 listRowBackground(.clear)。
    func orbitListStyle(accent: Color = OrbitTheme.accent) -> some View {
        listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .orbitPageBackground(accent: accent)
    }

    /// 功能层卡片：液态玻璃圆角矩形（iOS 26）/ 材质回退（低版本）
    /// + 一层极淡投影托起层级。应在 padding 之后调用。
    func orbitCard(tint: Color? = nil) -> some View {
        liquidGlassRounded(cornerRadius: OrbitTheme.cardRadius, tint: tint)
            .shadow(color: Color.black.opacity(0.06), radius: 10, y: 4)
    }

    /// 选中行背景：主题色淡染；未选中恢复系统行底色（深浅色自适应）。
    func orbitRowBackground(selected: Bool,
                            tint: Color = OrbitTheme.accent) -> some View {
        listRowBackground(selected
                          ? tint.opacity(0.10)
                          : Color(uiColor: .secondarySystemGroupedBackground))
    }
}

private struct OrbitPageBackground: ViewModifier {
    @Environment(\.colorScheme) private var colorScheme
    let accent: Color

    func body(content: Content) -> some View {
        content
            .background {
                ZStack {
                    Color(uiColor: .systemGroupedBackground)
                    // 顶部渐变氛围带：给玻璃层一个可折射的彩色底，
                    // 与旧版纯灰 grouped 背景一眼可辨（仍只是氛围，
                    // 不冒充玻璃本身）。
                    LinearGradient(
                        colors: [accent.opacity(colorScheme == .dark ? 0.34 : 0.22),
                                 Color.teal.opacity(colorScheme == .dark ? 0.18 : 0.10),
                                 .clear],
                        startPoint: .topLeading, endPoint: .center)
                    RadialGradient(
                        colors: [accent.opacity(colorScheme == .dark ? 0.38 : 0.24),
                                 .clear],
                        center: .topTrailing,
                        startRadius: 0, endRadius: 460)
                    RadialGradient(
                        colors: [Color.teal.opacity(colorScheme == .dark ? 0.22 : 0.13),
                                 .clear],
                        center: .bottomLeading,
                        startRadius: 0, endRadius: 420)
                    RadialGradient(
                        colors: [Color.purple.opacity(colorScheme == .dark ? 0.16 : 0.09),
                                 .clear],
                        center: .bottomTrailing,
                        startRadius: 0, endRadius: 380)
                }
                .ignoresSafeArea()
                .animation(.easeInOut(duration: 0.6), value: accent)
            }
    }
}

// MARK: - 通用格式化

/// 字节数格式化：B / KB / MB / GB（1024 进制）。
func formatBytes(_ bytes: Int64) -> String {
    let units = ["B", "KB", "MB", "GB", "TB"]
    var value = Double(max(0, bytes))
    var unit = 0
    while value >= 1024, unit < units.count - 1 {
        value /= 1024
        unit += 1
    }
    if unit == 0 { return "\(Int64(value)) B" }
    return String(format: "%.1f %@", value, units[unit])
}

/// 速率格式化（字节/秒）。
func formatRate(_ bytesPerSecond: Double) -> String {
    if bytesPerSecond < 1 { return "0 B/s" }
    return formatBytes(Int64(bytesPerSecond)) + "/s"
}

/// 连接时长格式化：HH:MM:SS。
func formatDuration(_ seconds: TimeInterval) -> String {
    let total = max(0, Int(seconds))
    return String(format: "%02d:%02d:%02d", total / 3600, (total % 3600) / 60, total % 60)
}

/// 延迟着色：<200ms 绿、<500ms 橙、其余红。
func latencyColor(_ ms: Int) -> Color {
    ms < 200 ? OrbitTheme.success : (ms < 500 ? OrbitTheme.warning : OrbitTheme.danger)
}

// MARK: - 小组件

/// iOS 设置式图标徽标：实色圆角方块 + 白色符号。
/// 给设置 / 配置 / 明细入口统一「彩色图标 + 标题」的行语言。
struct OrbitIconBadge: View {
    let systemImage: String
    var tint: Color = OrbitTheme.accent
    var size: CGFloat = 28

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: size * 0.5, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(
                RoundedRectangle(cornerRadius: OrbitTheme.iconBadgeRadius,
                                 style: .continuous)
                    .fill(tint.gradient)
            )
            .accessibilityHidden(true)
    }
}

/// 图标徽标 + 标题的行标签（替代裸 Label，视觉层级更整齐）。
struct OrbitIconLabel: View {
    let title: String
    let systemImage: String
    var tint: Color = OrbitTheme.accent

    var body: some View {
        HStack(spacing: 10) {
            OrbitIconBadge(systemImage: systemImage, tint: tint)
            Text(title)
                .foregroundStyle(.primary)
                .lineLimit(1)
        }
    }
}

/// List 分区标题：小图标 + 标题 + 可选计数胶囊。
/// 与系统 insetGrouped 分区标题同字号层级，只多一枚语义色图标。
struct OrbitSectionHeader: View {
    let title: String
    var systemImage: String?
    var count: Int?
    var tint: Color = OrbitTheme.accent

    var body: some View {
        HStack(spacing: 5) {
            if let systemImage {
                Image(systemName: systemImage)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(tint)
            }
            Text(title)
                .font(.footnote.weight(.semibold))
                .foregroundStyle(.secondary)
            if let count {
                Text("\(count)")
                    .font(.caption2.monospacedDigit().weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 6)
                    .padding(.vertical, 1)
                    .background(Capsule().fill(Color.secondary.opacity(0.14)))
            }
            Spacer()
        }
        .textCase(nil)
        .accessibilityElement(children: .combine)
    }
}

/// 状态圆点：连接中等状态可带呼吸光晕（尊重减弱动态效果）。
struct OrbitStatusDot: View {
    let color: Color
    var pulsing = false
    @Environment(\.accessibilityReduceMotion) private var reduceMotion
    @State private var phase = false

    var body: some View {
        ZStack {
            Circle()
                .fill(color.opacity(0.35))
                .frame(width: 9, height: 9)
                .scaleEffect(phase ? 2.1 : 1)
                .opacity(phase ? 0 : 1)
            Circle()
                .fill(color)
                .frame(width: 9, height: 9)
        }
        .frame(width: 9, height: 9)
        .onAppear { restart() }
        .onChange(of: pulsing) { _ in restart() }
        .accessibilityHidden(true)
    }

    private func restart() {
        phase = false
        guard pulsing, !reduceMotion else { return }
        withAnimation(.easeOut(duration: 1.4).repeatForever(autoreverses: false)) {
            phase = true
        }
    }
}

/// 按压微缩放按钮样式（电源按钮等大目标用；减弱动态效果时不缩放）。
struct OrbitPressButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.96 : 1)
            .opacity(configuration.isPressed ? 0.88 : 1)
            .animation(.spring(response: 0.28, dampingFraction: 0.72),
                       value: configuration.isPressed)
    }
}

/// 延迟胶囊标签；nil（未测/不可达）显示灰色「—」。
/// 圆点 + 等宽数字，宽度下限保证列表右缘对齐。
struct LatencyPill: View {
    let ms: Int?
    var body: some View {
        HStack(spacing: 4) {
            Circle()
                .fill(ms.map(latencyColor) ?? Color.secondary.opacity(0.5))
                .frame(width: 6, height: 6)
            Group {
                if let ms {
                    Text(ms == 0 ? "直连" : "\(ms) ms")
                        .foregroundStyle(latencyColor(ms))
                } else {
                    Text("—").foregroundStyle(.secondary)
                }
            }
            .contentTransition(.numericText())
        }
        .font(.caption.monospacedDigit().weight(.semibold))
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .frame(minWidth: 62)
        // iOS 26 液态玻璃胶囊（按延迟着色），低版本材质回退，见 LiquidGlass.swift。
        .liquidGlassCapsule(tint: ms.map { latencyColor($0).opacity(0.4) })
        .animation(.spring(response: 0.35, dampingFraction: 0.8), value: ms)
        .accessibilityLabel(ms.map { $0 == 0 ? "直连" : "延迟 \($0) 毫秒" }
                            ?? "延迟未测")
    }
}

/// 节点协议小徽标（SS / TROJAN / SOCKS5 …），与策略胶囊同为胶囊形。
struct KindBadge: View {
    let text: String
    var body: some View {
        Text(text.uppercased())
            .font(.caption2.weight(.semibold))
            .tracking(0.4)
            .foregroundStyle(.secondary)
            .lineLimit(1)
            .padding(.horizontal, 7)
            .padding(.vertical, 3)
            .background(Capsule().fill(Color.secondary.opacity(0.12)))
    }
}

/// 策略名胶囊：DIRECT 灰、REJECT 红、其余主题色。
struct PolicyPill: View {
    let policy: String

    private var tint: Color {
        switch policy {
        case "REJECT": return OrbitTheme.danger
        case "DIRECT": return .secondary
        default: return OrbitTheme.accent
        }
    }

    var body: some View {
        Text(policy)
            .font(.caption.weight(.semibold))
            .lineLimit(1)
            .foregroundStyle(tint)
            .padding(.horizontal, 8)
            .padding(.vertical, 3)
            .background(Capsule().fill(tint.opacity(0.12)))
    }
}

/// 空状态占位：玻璃圆图标 + 标题 + 说明 + 可选行动按钮。
/// 放在 List 里时自动去掉行背景与分隔线，像系统空状态一样浮在背景上。
struct EmptyStateView: View {
    let systemImage: String
    let title: String
    var message: String?
    var tint: Color = OrbitTheme.accent
    var actionTitle: String?
    /// 次要行动（如空状态「添加节点」旁的「导入分享链接」），
    /// 与主按钮并排的大按钮引导，避免空状态无路可走。
    /// 注意声明顺序：action 必须在最后，旧调用的尾随闭包才绑定主行动。
    var secondaryActionTitle: String?
    var secondaryAction: (() -> Void)?
    var action: (() -> Void)?

    var body: some View {
        VStack(spacing: 10) {
            Image(systemName: systemImage)
                .font(.title2.weight(.medium))
                .symbolRenderingMode(.hierarchical)
                .foregroundStyle(tint)
                .frame(width: 64, height: 64)
                .liquidGlassCircle(tint: tint.opacity(0.45))
            Text(title)
                .font(.headline)
                .multilineTextAlignment(.center)
            if let message {
                Text(message)
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                    .frame(maxWidth: 320)
            }
            if actionTitle != nil || secondaryActionTitle != nil {
                HStack(spacing: 10) {
                    if let actionTitle, let action {
                        Button(actionTitle, action: action)
                            .liquidGlassButtonStyle(prominent: true)
                            .controlSize(.large)
                            .fontWeight(.semibold)
                    }
                    if let secondaryActionTitle, let secondaryAction {
                        Button(secondaryActionTitle, action: secondaryAction)
                            .liquidGlassButtonStyle()
                            .controlSize(.large)
                            .fontWeight(.semibold)
                    }
                }
                .padding(.top, 4)
            }
        }
        .frame(maxWidth: .infinity)
        .padding(.vertical, 26)
        .padding(.horizontal, 16)
        .listRowBackground(Color.clear)
        .listRowSeparator(.hidden)
        .accessibilityElement(children: .combine)
    }
}

/// 首页流量等指标卡：图标徽标 + 大数值（数字滚动过渡）+ 速率明细。
struct StatCard: View {
    let title: String
    let value: String
    let detail: String
    let systemImage: String
    let tint: Color
    var body: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 7) {
                OrbitIconBadge(systemImage: systemImage, tint: tint, size: 24)
                Text(title)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(.secondary)
                Spacer()
            }
            Text(value)
                .font(.system(.title2, design: .rounded).weight(.bold).monospacedDigit())
                .lineLimit(1)
                .minimumScaleFactor(0.65)
                .contentTransition(.numericText())
            Text(detail)
                .font(.caption.monospacedDigit().weight(.medium))
                .foregroundStyle(tint)
                .lineLimit(1)
                .contentTransition(.numericText())
        }
        .frame(maxWidth: .infinity, minHeight: 96, alignment: .topLeading)
        .padding(14)
        // iOS 26 液态玻璃卡（轻着色），低版本材质回退，见 LiquidGlass.swift。
        .orbitCard(tint: tint.opacity(0.35))
        .animation(.easeInOut(duration: 0.35), value: value)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title) \(value)，\(detail)")
    }
}

/// 速率迷你曲线：平滑双线（下行绿 / 上行橙）+ 下行面积填充 +
/// 网格基线 + 末端圆点。自绘 Path 做数据绘图，避免引入 Charts 版本差异。
struct RateSparkline: View {
    let samples: [TrafficSample]
    var height: CGFloat = 64

    var body: some View {
        GeometryReader { geo in
            let maxRate = max(samples.map { max($0.uploadRate, $0.downloadRate) }.max() ?? 1, 1)
            let downloadPoints = points(values: samples.map(\.downloadRate),
                                        maxRate: maxRate, size: geo.size)
            let uploadPoints = points(values: samples.map(\.uploadRate),
                                      maxRate: maxRate, size: geo.size)
            ZStack {
                gridLines(size: geo.size)
                if downloadPoints.count > 1 {
                    areaPath(points: downloadPoints, size: geo.size)
                        .fill(LinearGradient(
                            colors: [OrbitTheme.download.opacity(0.22),
                                     OrbitTheme.download.opacity(0.02)],
                            startPoint: .top, endPoint: .bottom))
                    smoothPath(points: downloadPoints)
                        .stroke(OrbitTheme.download,
                                style: StrokeStyle(lineWidth: 2.5,
                                                   lineCap: .round, lineJoin: .round))
                    smoothPath(points: uploadPoints)
                        .stroke(OrbitTheme.upload,
                                style: StrokeStyle(lineWidth: 2.5,
                                                   lineCap: .round, lineJoin: .round))
                    endDot(at: downloadPoints.last, color: OrbitTheme.download)
                    endDot(at: uploadPoints.last, color: OrbitTheme.upload)
                }
            }
        }
        .frame(height: height)
        .animation(.easeInOut(duration: 0.45),
                   value: samples.map(\.downloadRate))
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("速率曲线")
        .accessibilityValue(samples.last.map {
            "下行 \(formatRate($0.downloadRate))，上行 \(formatRate($0.uploadRate))"
        } ?? "暂无数据")
    }

    private func points(values: [Double], maxRate: Double, size: CGSize) -> [CGPoint] {
        guard values.count > 1, size.width > 0, size.height > 0 else { return [] }
        let inset: CGFloat = 5
        let stepX = (size.width - inset * 2) / CGFloat(values.count - 1)
        return values.enumerated().map { index, value in
            let ratio = min(max(value / maxRate, 0), 1)
            return CGPoint(x: inset + stepX * CGFloat(index),
                           y: size.height - inset
                               - CGFloat(ratio) * (size.height - inset * 2))
        }
    }

    /// Catmull-Rom 转贝塞尔的平滑曲线。
    private func smoothPath(points: [CGPoint]) -> Path {
        Path { path in
            guard let first = points.first else { return }
            path.move(to: first)
            guard points.count > 2 else {
                if let last = points.last { path.addLine(to: last) }
                return
            }
            for index in 0..<(points.count - 1) {
                let p0 = points[max(index - 1, 0)]
                let p1 = points[index]
                let p2 = points[index + 1]
                let p3 = points[min(index + 2, points.count - 1)]
                let c1 = CGPoint(x: p1.x + (p2.x - p0.x) / 6,
                                 y: p1.y + (p2.y - p0.y) / 6)
                let c2 = CGPoint(x: p2.x - (p3.x - p1.x) / 6,
                                 y: p2.y - (p3.y - p1.y) / 6)
                path.addCurve(to: p2, control1: c1, control2: c2)
            }
        }
    }

    private func areaPath(points: [CGPoint], size: CGSize) -> Path {
        var path = smoothPath(points: points)
        guard let first = points.first, let last = points.last else { return path }
        path.addLine(to: CGPoint(x: last.x, y: size.height))
        path.addLine(to: CGPoint(x: first.x, y: size.height))
        path.closeSubpath()
        return path
    }

    private func gridLines(size: CGSize) -> some View {
        Path { path in
            for fraction in [0.25, 0.5, 0.75] {
                let y = size.height * fraction
                path.move(to: CGPoint(x: 0, y: y))
                path.addLine(to: CGPoint(x: size.width, y: y))
            }
        }
        .stroke(Color.secondary.opacity(0.14),
                style: StrokeStyle(lineWidth: 0.5, dash: [3, 4]))
    }

    @ViewBuilder
    private func endDot(at point: CGPoint?, color: Color) -> some View {
        if let point {
            Circle()
                .fill(color)
                .overlay(Circle().stroke(Color(uiColor: .systemBackground),
                                         lineWidth: 1.5))
                .frame(width: 8, height: 8)
                .position(point)
        }
    }
}

/// 编辑页液态玻璃头卡：图标 + 标题 + 副标题，功能层玻璃
/// （iOS 26 glassEffect，低版本 ultraThinMaterial 回退）。
/// 新增的全部编辑界面统一用它开场，避免普通表单堆砌感。
struct OrbitEditorHeader: View {
    let systemImage: String
    let title: String
    let subtitle: String
    var tint: Color = OrbitTheme.accent

    var body: some View {
        HStack(spacing: 14) {
            Image(systemName: systemImage)
                .font(.title2.weight(.semibold))
                .foregroundStyle(tint)
                .frame(width: 48, height: 48)
                .liquidGlassCircle(tint: tint.opacity(0.35),
                                   interactive: true)
            VStack(alignment: .leading, spacing: 3) {
                Text(title)
                    .font(.headline)
                    .lineLimit(1)
                Text(subtitle)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
            }
            Spacer()
        }
        .padding(16)
        .frame(maxWidth: 760, alignment: .leading)
        .orbitCard(tint: tint.opacity(0.28))
        .frame(maxWidth: .infinity)
        .listRowInsets(EdgeInsets(top: 6, leading: 16,
                                  bottom: 6, trailing: 16))
        .listRowBackground(Color.clear)
        .listRowSeparator(.hidden)
        .accessibilityElement(children: .combine)
    }
}

// MARK: - 可发现性组件（快捷宫格 / 玻璃分段 / 大玻璃圆钮）
//
// 真机反馈「编辑入口藏太深、和旧版没区别」后的统一整改件：
// 首页快捷入口、配置页编辑宫格共用 OrbitGlassActionTile；
// 出站模式与请求/运行日志共用 OrbitGlassSegmentedControl；
// 策略/配置页右上新增入口共用 OrbitGlassPlusLabel。
// 全部走 LiquidGlass.swift：iOS 26 真玻璃，低版本材质回退。

/// 玻璃快捷宫格磁贴：大玻璃圆图标 + 标题 + 副标题/计数。
/// 本身不带动作，调用处套 Button / NavigationLink（.plain）。
struct OrbitGlassActionTile: View {
    let title: String
    var subtitle: String?
    let systemImage: String
    var tint: Color = OrbitTheme.accent
    var compact = false

    var body: some View {
        VStack(spacing: compact ? 6 : 8) {
            Image(systemName: systemImage)
                .font(.system(size: compact ? 19 : 22, weight: .semibold))
                .foregroundStyle(tint)
                .frame(width: compact ? 44 : 52, height: compact ? 44 : 52)
                .liquidGlassCircle(tint: tint.opacity(0.40), interactive: true)
            Text(title)
                .font(compact ? .caption.weight(.semibold)
                              : .subheadline.weight(.semibold))
                .foregroundStyle(.primary)
                .lineLimit(1)
                .minimumScaleFactor(0.8)
            if let subtitle {
                Text(subtitle)
                    .font(.caption2)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
        }
        .frame(maxWidth: .infinity, minHeight: compact ? 96 : 112)
        .padding(.horizontal, 6)
        .padding(.vertical, 10)
        .orbitCard(tint: tint.opacity(0.30))
        .contentShape(RoundedRectangle(cornerRadius: OrbitTheme.cardRadius,
                                       style: .continuous))
        .accessibilityElement(children: .combine)
        .accessibilityLabel(subtitle.map { "\(title)，\($0)" } ?? title)
    }
}

/// 醒目玻璃胶囊分段控件：整条玻璃胶囊 + 选中项着色实心胶囊，
/// 比系统 segmented 大一号、带图标与可选计数徽标。
/// 用于出站模式（规则/全局/直连）与请求记录/运行日志切换。
struct OrbitGlassSegmentedControl: View {
    struct Item: Identifiable {
        let title: String
        var systemImage: String?
        var badge: Int?
        var id: String { title }
    }

    let items: [Item]
    @Binding var selection: Int
    var tint: Color = OrbitTheme.accent

    var body: some View {
        HStack(spacing: 4) {
            ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                Button {
                    withAnimation(.spring(response: 0.35,
                                          dampingFraction: 0.82)) {
                        selection = index
                    }
                } label: {
                    HStack(spacing: 5) {
                        if let systemImage = item.systemImage {
                            Image(systemName: systemImage)
                                .font(.subheadline.weight(.semibold))
                        }
                        Text(item.title)
                            .font(.subheadline.weight(.semibold))
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                        if let badge = item.badge, badge > 0 {
                            Text("\(badge)")
                                .font(.caption2.monospacedDigit().weight(.bold))
                                .foregroundStyle(selection == index
                                                 ? tint : .white)
                                .padding(.horizontal, 6)
                                .padding(.vertical, 1)
                                .background(Capsule().fill(
                                    selection == index
                                        ? Color.white.opacity(0.92)
                                        : OrbitTheme.danger))
                        }
                    }
                    .foregroundStyle(selection == index
                                     ? Color.white : Color.primary)
                    .frame(maxWidth: .infinity, minHeight: 42)
                    .background {
                        if selection == index {
                            Capsule().fill(tint.gradient)
                                .shadow(color: tint.opacity(0.35),
                                        radius: 6, y: 3)
                        }
                    }
                    .contentShape(Capsule())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selection == index ? .isSelected : [])
            }
        }
        .padding(4)
        .liquidGlassCapsule(tint: tint.opacity(0.22), interactive: true)
        .accessibilityElement(children: .contain)
    }
}

/// 右上角大玻璃圆形「+」标签（策略/配置页新增入口）：
/// 40pt 着色玻璃圆 + 粗白加号，比系统小图标醒目得多。
struct OrbitGlassPlusLabel: View {
    var tint: Color = OrbitTheme.accent

    var body: some View {
        Image(systemName: "plus")
            .font(.system(size: 18, weight: .bold))
            .foregroundStyle(.white)
            .frame(width: 40, height: 40)
            .liquidGlassCircle(tint: tint, interactive: true)
            .shadow(color: tint.opacity(0.35), radius: 7, y: 3)
            .accessibilityHidden(true)
    }
}
