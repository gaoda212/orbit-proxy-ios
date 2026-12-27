import SwiftUI
import UIKit

// MARK: - Orbit 视觉语言（全 App 统一）
//
// 方向（先定方向、再排结构）：工具型面板，状态与
// 真实数据优先，不做氛围装饰。结构顺序恒为
// 状态 → 主操作 → 当前对象 → 模式/入口 → 数据；
// 新元素先问归哪一层、带什么真实信息，无信息
// 不上屏（无占位文案、无装饰渐变/光晕/彩虹图标）。
// 配色克制：单一主题色 + 语义色（成功/警告/失败、
// 下行/上行），其余中性灰与系统色；入口图标不
// 一人一色，模式不一人一色。自检（改 UI 后逐项
// 过）：深浅色、Dynamic Type 大字号截断、
// Reduce Motion、VoiceOver 标签、命中区 ≥44、
// 窄屏（iPhone SE 宽）不溢出、滚动不掉帧
// （信息层平涂、玻璃只留功能层）。
//
// 原则：
// - 只用系统原生组件与材质：TabView / NavigationStack / List / Form /
//   toolbar / searchable 在 iOS 26 SDK 下由系统自动套 Liquid Glass；
//   自定义玻璃只留功能层（电源钮、模式分段、工具栏图标钮、整行
//   主/次按钮），走 LiquidGlass.swift 封装，低版本回退材质。
//   信息卡/磁贴/胶囊/徽标一律平涂：成排玻璃逐帧模糊合成是
//   滑动卡顿主因，信息层不需要玻璃。
// - 不自绘仿玻璃（无贴图、无假高光渐变冒充玻璃）；图标徽标用 iOS
//   设置式实色圆角方块，曲线是数据绘图，均与玻璃层分工明确。
// - 颜色全部语义化：系统 grouped 背景、secondary 文字、固定语义色
//   （下行绿 / 上行橙 / 成功绿 / 警告橙 / 失败红 / 主题靛蓝），
//   深浅色自动适配，不写死黑白。
// - 圆角一律 continuous（Apple 连续曲率）：卡片 16、按钮 12、
//   图标徽标 7、排行条 5；唯一例外扫码取景框 24
//   （OrbitTheme.viewfinderRadius，见 token 注释）；
//   间距以 4 的倍数递进。
// - 动画只留按压反馈一处短动画；无常驻呼吸、无数字滚动、
//   无整屏渐变动画（持续合成 = 持续掉帧与耗电）。

/// 全 App 共享的视觉常量（唯一口径，禁止各页自定间距/圆角）。
/// 学 Surge Panel Pro 面板的设计语言（只学组织与度量，
/// 不搬其代码/资产）：一套 token 管全 App——页边距 16、
/// 页间距 16、卡圆角 16（continuous）、卡内边距 14、
/// 卡内间距 10、卡底中性灰 14% 平涂、数值 22 粗体 +
/// 单位 13 次级、卡标题 15 semibold、说明 12 次级。
/// 配色用系统语义色（下行蓝/上行绿与面板一致），
/// 深浅色自动适配；信息层平涂，玻璃只在功能层。
enum OrbitTheme {
    /// 主题色：当前种子色预设（设置 > 外观与个性化，
    /// 默认深空蓝；App 级 .tint 同步此色，切换即时生效）。
    static var accent: Color {
        OrbitAppearanceStore.shared.preset.color
    }

    /// 出站模式色：克制配色下三档共用主题色，
    /// 模式靠文案与选中态区分，不靠一人一色
    /// （旧版规则紫/全局蓝/直连青绿与主题色、
    /// 状态色叠在一起，首页颜色失控）。保留
    /// 此入口供首页分段与诊断页模式卡同口径。
    static func modeColor(_ mode: OutboundMode) -> Color {
        accent
    }
    // 与面板一致的语义色：下载 systemBlue / 上传 systemGreen。
    static let download = Color.blue
    static let upload = Color.green
    static let success = Color(red: 0.10, green: 0.66, blue: 0.36)
    static let warning = Color(red: 0.92, green: 0.55, blue: 0.08)
    static let danger = Color(red: 0.88, green: 0.22, blue: 0.24)

    /// 圆角分档（continuous）：Hero 24 / 卡 16 /
    /// 内层 12 / 排行条 5；图标徽标 7。
    static let heroRadius: CGFloat = 24
    static let cardRadius: CGFloat = 16
    static let innerRadius: CGFloat = 12
    static let barRadius: CGFloat = 5
    static let iconBadgeRadius: CGFloat = 7
    /// 扫码取景框圆角（例外 token）：210pt 大框
    /// 非信息卡，cardRadius 16 与框尺寸不成比例、
    /// 观感偏方，故单列 24；全 App 仅 QRImportView
    /// 取景框一处使用，不要扩散到卡片/按钮。
    static let viewfinderRadius: CGFloat = 24
    static let pageSpacing: CGFloat = 16
    static let pageMargin: CGFloat = 16
    static let cardPadding: CGFloat = 14
    static let cardSpacing: CGFloat = 10
    /// 双列统计卡之间的间距。
    static let statGridSpacing: CGFloat = 12
    /// 间距分档（全 App 唯一口径）：紧贴 6 / 行内 8 /
    /// 行间 10 / 区块 12；页面级用 pageSpacing 16。
    static let tightSpacing: CGFloat = 6
    static let inlineSpacing: CGFloat = 8
    static let rowSpacing: CGFloat = 10
    static let sectionSpacing: CGFloat = 12
    /// 卡底：中性灰 14%（浅色浅灰、深色深灰，深浅色同口径）。
    static let cardBackground = Color.gray.opacity(0.14)
}

// MARK: - 按钮尺寸规范（全 App 唯一口径，禁止各写各的）
//
// 五档：主按钮（整行主操作）高 50 / 次按钮（整行次操作）高 44 /
// 分段控件高 44 / 胶囊按钮（行内/组头小操作）高 32 /
// 图标按钮视觉 36×36、命中区 44×44。列表行图标徽标统一 28，
// 卡片头徽标 48、空状态 64 属层级尺寸，不与行内混用。
// 字号：主/次 .body semibold，胶囊 .footnote semibold；
// 内边距：主/次水平 16，胶囊水平 12；圆角：主/次 12
// （OrbitButtonMetrics.cornerRadius），胶囊全圆。
// 文字一律 lineLimit(1)，胶囊 fixedSize 防挤压竖排。
// 用法：整行按钮套 .orbitPrimaryButton() / .orbitSecondaryButton()，
// 行内小按钮用 OrbitCapsuleButton，纯图标用 OrbitIconButton。

enum OrbitButtonMetrics {
    static let primaryHeight: CGFloat = 50
    static let secondaryHeight: CGFloat = 44
    static let segmentedHeight: CGFloat = 44
    static let capsuleHeight: CGFloat = 32
    static let iconSize: CGFloat = 36
    /// 图标按钮命中区（视觉圆仍为 iconSize）。
    static let iconHitSize: CGFloat = 44
    /// 列表行图标徽标统一尺寸。
    static let rowBadgeSize: CGFloat = 28
    static let cornerRadius: CGFloat = 12
}

extension View {
    /// 主按钮：整行、等高 50、着色液态玻璃 + 白字。
    /// 不用 .buttonStyle(.glassProminent)：系统按钮样式会在
    /// 标签外再加内边距，实际高度超出五档口径且随系统版本
    /// 漂移；plain + glassEffect 形状与 frame 严格等高。
    func orbitPrimaryButton() -> some View {
        modifier(OrbitFullWidthButton(prominent: true))
    }

    /// 次按钮：整行、等高 44、普通液态玻璃 + 主题色字。
    /// 与主按钮并排时传 height: primaryHeight 对齐等高
    /// （如配置页「添加配置 / 编辑配置」双按钮行）。
    func orbitSecondaryButton(height: CGFloat? = nil) -> some View {
        modifier(OrbitFullWidthButton(prominent: false, height: height))
    }

    /// 胶囊菜单标签：与 OrbitCapsuleButton 同尺寸（高 32、
    /// footnote semibold、水平内边距 12）、同平涂底，供
    /// Menu 的 label 使用（Menu 不能直接套 OrbitCapsuleButton）。
    /// 列表内不再逐个上 liquidGlassCapsule：每块玻璃都是一次
    /// 模糊合成，组头/过滤行数量一多滑动就掉帧；玻璃只留
    /// 电源钮、分段控件、工具栏与整行主次按钮等功能层。
    func orbitCapsuleLabel(tint: Color = OrbitTheme.accent) -> some View {
        font(.footnote.weight(.semibold))
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 12)
            .frame(height: OrbitButtonMetrics.capsuleHeight)
            .foregroundStyle(tint)
            .background(Capsule().fill(tint.opacity(0.14)))
            // 视觉胶囊 32，命中区放大到 44（背景在放大前
            // 已定型，不会被撑高）。
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .contentShape(Rectangle())
    }
}

/// 整行主/次按钮实现（见 orbitPrimaryButton 注释）：
/// 高度严格等于五档口径，禁用时整体降透明度
/// （.plain 样式本身不处理禁用外观）。
private struct OrbitFullWidthButton: ViewModifier {
    let prominent: Bool
    var height: CGFloat? = nil
    @Environment(\.isEnabled) private var isEnabled

    func body(content: Content) -> some View {
        content
            .font(.body.weight(.semibold))
            .lineLimit(1)
            .frame(maxWidth: .infinity,
                   minHeight: height ?? (prominent
                       ? OrbitButtonMetrics.primaryHeight
                       : OrbitButtonMetrics.secondaryHeight))
            .foregroundStyle(prominent ? Color.white
                                       : OrbitTheme.accent)
            .liquidGlassRounded(
                cornerRadius: OrbitButtonMetrics.cornerRadius,
                tint: OrbitTheme.accent, interactive: true,
                tintOpacity: prominent ? 0.85 : 0.12)
            .contentShape(RoundedRectangle(
                cornerRadius: OrbitButtonMetrics.cornerRadius,
                style: .continuous))
            .buttonStyle(.plain)
            .opacity(isEnabled ? 1 : 0.45)
    }
}

/// 胶囊小按钮（组头/行内操作）：等高 32、文字不换行、不被挤压。
struct OrbitCapsuleButton: View {
    let title: String
    var systemImage: String? = nil
    var prominent = false
    var tint: Color? = nil
    /// 默认胶囊档 32；空状态主行动传次按钮档 44（大目标好点）。
    var height: CGFloat = OrbitButtonMetrics.capsuleHeight
    let action: () -> Void

    /// 高度归一到五档：只认胶囊 32 与次按钮 44 两档，
    /// 调用处传任意值也不会长出第六种尺寸。
    private var tierHeight: CGFloat {
        height >= OrbitButtonMetrics.secondaryHeight
            ? OrbitButtonMetrics.secondaryHeight
            : OrbitButtonMetrics.capsuleHeight
    }

    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        Button(action: action) {
            HStack(spacing: 4) {
                if let systemImage {
                    Image(systemName: systemImage)
                }
                Text(title)
            }
            // 字号随档位：胶囊档 footnote；空状态借次按钮档
            // 高度时同步升到 body，与整行次按钮同口径。
            .font(tierHeight >= OrbitButtonMetrics.secondaryHeight
                  ? .body.weight(.semibold)
                  : .footnote.weight(.semibold))
            .lineLimit(1)
            .fixedSize(horizontal: true, vertical: false)
            .padding(.horizontal, 12)
            .frame(height: tierHeight)
            // 平涂着色胶囊（行内小按钮成排出现，不逐个上
            // 玻璃）。背景必须在命中区放大之前定型：旧版
            // 背景在 frame(minHeight: 44) 之后，胶囊被撑成
            // 44 高，与 32 档口径不符，是按钮大小不一的来源。
            .background(Capsule().fill(prominent
                ? (tint ?? OrbitTheme.accent)
                : (tint ?? OrbitTheme.accent).opacity(0.14)))
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .foregroundStyle(prominent ? Color.white : (tint ?? OrbitTheme.accent))
        .opacity(isEnabled ? 1 : 0.45)
        .accessibilityLabel(title)
    }
}

/// 图标按钮：视觉 36×36 平涂圆、命中 44×44，行内用
/// （成排出现不上玻璃；工具栏图标钮才用玻璃版标签）。
struct OrbitIconButton: View {
    let systemImage: String
    let label: String
    var tint: Color? = nil
    let action: () -> Void
    @Environment(\.isEnabled) private var isEnabled

    var body: some View {
        Button(action: action) {
            Image(systemName: systemImage)
                .font(.body.weight(.semibold))
                .frame(width: OrbitButtonMetrics.iconSize,
                       height: OrbitButtonMetrics.iconSize)
        }
        .buttonStyle(.plain)
        .foregroundStyle(tint ?? OrbitTheme.accent)
        // 同胶囊按钮：列表行内图标钮用平涂圆底，不逐行上玻璃。
        // 视觉圆 36×36，命中区放大到 44×44（不改变行布局，
        // overlay 场景下圆心位置由调用处 offset 对齐）。
        .background(Circle().fill(
            (tint ?? OrbitTheme.accent).opacity(0.12)))
        .frame(width: OrbitButtonMetrics.iconHitSize,
               height: OrbitButtonMetrics.iconHitSize)
        .contentShape(Rectangle())
        .opacity(isEnabled ? 1 : 0.45)
        .accessibilityLabel(label)
    }
}

extension View {
    /// selectionDisabled 的低版本兼容封装：该 API 为 iOS 17+，
    /// 部署目标 iOS 16 时直接调用会编译报错。iOS 17+ 走系统实现，
    /// iOS 16 回退为不参与命中测试（空状态行本就不可选，行为等价）。
    @ViewBuilder
    func orbitSelectionDisabled(_ disabled: Bool = true) -> some View {
        if #available(iOS 17.0, *) {
            selectionDisabled(disabled)
        } else {
            allowsHitTesting(!disabled)
        }
    }

    /// 滚动页背景：系统背景纯色（学面板：白/黑底 + 灰卡，
    /// 不加氛围渐变——渐变全屏合成费帧且非 Apple 原生语言）。
    /// accent 参数保留兼容既有调用，不再参与渲染。
    func orbitPageBackground(accent: Color = OrbitTheme.accent) -> some View {
        background {
            if OrbitAppearanceStore.shared.glassSurface {
                LinearGradient(
                    colors: [accent.opacity(0.16),
                             Color(uiColor: .systemBackground)],
                    startPoint: .topLeading, endPoint: .bottomTrailing)
                    .ignoresSafeArea()
            } else {
                Color(uiColor: .systemBackground)
                    .ignoresSafeArea()
            }
        }
    }

    /// List / Form 统一外观：insetGrouped + 系统 grouped 底
    /// （Apple 设置式：灰底 + 白行，深浅色自适应）。
    /// 平涂卡行由调用处自行 listRowBackground(.clear)。
    func orbitListStyle(accent: Color = OrbitTheme.accent) -> some View {
        listStyle(.insetGrouped)
            .scrollContentBackground(.hidden)
            .background {
                if OrbitAppearanceStore.shared.glassSurface {
                    LinearGradient(
                        colors: [accent.opacity(0.14),
                                 Color(uiColor: .systemGroupedBackground)],
                        startPoint: .topLeading,
                        endPoint: .bottomTrailing)
                        .ignoresSafeArea()
                } else {
                    Color(uiColor: .systemGroupedBackground)
                        .ignoresSafeArea()
                }
            }
    }

    /// 信息卡片：中性灰 14% 平涂 + 16 continuous 圆角，
    /// 无描边无投影（学面板 PanelCard/StatCard 的卡底）。
    /// 卡片成排出现不上玻璃/材质（逐卡模糊是滑动掉帧
    /// 来源）；玻璃只留可交互的功能层。应在 padding 后调用。
    /// tint 只作极淡着色（状态卡），不改变卡底口径。
    func orbitCard(tint: Color? = nil,
                   radius: CGFloat = OrbitTheme.cardRadius) -> some View {
        background {
            ZStack {
                if OrbitAppearanceStore.shared.glassSurface {
                    // 玻璃表面（个性化开关，默认关）：半透明
                    // 系统材质 + 极淡描边，透出页面渐变。
                    RoundedRectangle(cornerRadius: radius,
                                     style: .continuous)
                        .fill(.ultraThinMaterial)
                    RoundedRectangle(cornerRadius: radius,
                                     style: .continuous)
                        .strokeBorder(Color.primary.opacity(0.08),
                                      lineWidth: 1)
                } else {
                    RoundedRectangle(cornerRadius: radius,
                                     style: .continuous)
                        .fill(OrbitTheme.cardBackground)
                }
                if let tint {
                    RoundedRectangle(cornerRadius: radius,
                                     style: .continuous)
                        .fill(tint.opacity(0.10))
                }
            }
        }
    }

    /// 选中行背景：主题色淡染；未选中恢复系统行底色（深浅色自适应）。
    func orbitRowBackground(selected: Bool,
                            tint: Color = OrbitTheme.accent) -> some View {
        listRowBackground(selected
                          ? tint.opacity(0.10)
                          : Color(uiColor: .secondarySystemGroupedBackground))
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

/// 数值/单位拆分（统计卡大字数值 + 小字单位同基线排版）：
/// "12.3" + "MB/s"。纯函数，单测覆盖。
func formatRateParts(_ bytesPerSecond: Double)
    -> (value: String, unit: String) {
    let text = formatRate(bytesPerSecond)
    guard let space = text.lastIndex(of: " ") else {
        return (text, "")
    }
    return (String(text[..<space]),
            String(text[text.index(after: space)...]))
}

/// 字节数数值/单位拆分，同上。
func formatBytesParts(_ bytes: Int64)
    -> (value: String, unit: String) {
    let text = formatBytes(bytes)
    guard let space = text.lastIndex(of: " ") else {
        return (text, "")
    }
    return (String(text[..<space]),
            String(text[text.index(after: space)...]))
}

/// 行时间格式化（缓存 DateFormatter）：列表行不要用
/// .formatted()，它每次 body 都新建 FormatStyle。
private let orbitRowTimeFormatter: DateFormatter = {
    let f = DateFormatter()
    f.dateStyle = .none
    f.timeStyle = .medium
    return f
}()

func orbitTimeString(_ date: Date) -> String {
    orbitRowTimeFormatter.string(from: date)
}

/// 行日期+时间格式化（缓存 DateFormatter，同上：
/// 列表行不要用 .formatted() 逐行新建 FormatStyle）。
private let orbitRowDateTimeFormatter: DateFormatter = {
    let f = DateFormatter()
    f.dateStyle = .medium
    f.timeStyle = .short
    return f
}()

func orbitDateTimeString(_ date: Date) -> String {
    orbitRowDateTimeFormatter.string(from: date)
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


// MARK: - 面板式卡片（学 Surge Panel Pro 的组织与度量）

/// 内容卡：标题行（15 semibold + 右侧 12 次级说明）+
/// 内容，卡内边距 14、间距 10、灰底 16 continuous 圆角。
/// 图表/能力开关/事件摘要等整块内容统一用它，不再各页
/// 自拼 padding + orbitCard。
struct OrbitPanelCard<Content: View>: View {
    var title: String? = nil
    var caption: String? = nil
    var spacing: CGFloat = OrbitTheme.cardSpacing
    @ViewBuilder var content: Content

    var body: some View {
        VStack(alignment: .leading, spacing: spacing) {
            if title != nil || caption != nil {
                HStack(alignment: .firstTextBaseline) {
                    if let title {
                        Text(title)
                            .font(.system(size: 15, weight: .semibold))
                            .lineLimit(1)
                    }
                    Spacer(minLength: 8)
                    if let caption {
                        Text(caption)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                }
            }
            content
        }
        .padding(OrbitTheme.cardPadding)
        .frame(maxWidth: .infinity, alignment: .leading)
        .orbitCard()
    }
}

/// 统计卡：图标+次级标题（14）→ 数值 22 粗体 + 单位 13
/// 次级（同基线）→ 副标题 12 次级 + 右侧红色徽标。
/// 双列宫格间距 12；文字一律单行可缩小，不换行不挤压。
/// 可点按时整卡命中（内容形状与卡同圆角）。
struct OrbitStatCard: View {
    let systemImage: String
    var tint: Color = OrbitTheme.accent
    let title: String
    let value: String
    var unit: String? = nil
    var subtitle: String? = nil
    var badge: String? = nil
    var action: (() -> Void)? = nil

    var body: some View {
        Group {
            if let action {
                Button(action: action) { cardBody }
                    .buttonStyle(.plain)
            } else {
                cardBody
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(title) \(value)\(unit ?? "")"
            + (subtitle.map { "，\($0)" } ?? "")
            + (badge.map { "，\($0)" } ?? ""))
    }

    private var cardBody: some View {
        VStack(alignment: .leading, spacing: 8) {
            HStack(spacing: 6) {
                Image(systemName: systemImage)
                    .font(.system(size: 14))
                    .foregroundStyle(tint)
                Text(title)
                    .font(.system(size: 14))
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .minimumScaleFactor(0.8)
            }
            HStack(alignment: .firstTextBaseline, spacing: 4) {
                Text(value)
                    .font(.system(size: 22, weight: .bold))
                    .monospacedDigit()
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                if let unit, !unit.isEmpty {
                    Text(unit)
                        .font(.system(size: 13, weight: .medium))
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                }
            }
            if subtitle != nil || badge != nil {
                HStack(spacing: 6) {
                    if let subtitle {
                        Text(subtitle)
                            .font(.system(size: 12))
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .minimumScaleFactor(0.8)
                    }
                    Spacer(minLength: 4)
                    if let badge {
                        Text(badge)
                            .font(.system(size: 12, weight: .medium))
                            .foregroundStyle(OrbitTheme.danger)
                            .lineLimit(1)
                    }
                }
            }
        }
        .padding(.horizontal, OrbitTheme.cardPadding)
        .padding(.vertical, 12)
        .frame(maxWidth: .infinity, alignment: .leading)
        .orbitCard()
        .contentShape(RoundedRectangle(
            cornerRadius: OrbitTheme.cardRadius, style: .continuous))
    }
}

/// 排行条：标签 14 + 右侧数值 13 次级，下方高 10、
/// 圆角 5 continuous 的轨道（灰 22%）+ 主题色
/// 平涂填充（数据条不做渐变装饰），填充最小宽
/// 10 保证小占比也看得见。占比钳制纯函数。
struct OrbitGradientBar: View {
    let label: String
    let valueText: String
    let ratio: Double
    var colors: [Color] = [OrbitTheme.accent]

    /// 填充占比钳制到 [0.02, 1]；非有限值回退最小宽。
    static func clampedRatio(_ ratio: Double) -> Double {
        guard ratio.isFinite else { return 0.02 }
        return min(max(ratio, 0.02), 1)
    }

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 8) {
                Text(label)
                    .font(.system(size: 14))
                    .lineLimit(1)
                    .minimumScaleFactor(0.7)
                Spacer(minLength: 8)
                Text(valueText)
                    .font(.system(size: 13))
                    .monospacedDigit()
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            GeometryReader { geo in
                ZStack(alignment: .leading) {
                    RoundedRectangle(cornerRadius: OrbitTheme.barRadius,
                                     style: .continuous)
                        .fill(Color.gray.opacity(0.22))
                    RoundedRectangle(cornerRadius: OrbitTheme.barRadius,
                                     style: .continuous)
                        .fill(colors.first ?? OrbitTheme.accent)
                        .frame(width: max(
                            10, geo.size.width
                                * Self.clampedRatio(ratio)))
                }
            }
            .frame(height: 10)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(label)，\(valueText)")
    }
}

// MARK: - 小组件

/// iOS 设置式图标徽标：实色圆角方块 + 白色符号。
/// 给设置 / 配置 / 明细入口统一「彩色图标 + 标题」的行语言。
struct OrbitIconBadge: View {
    let systemImage: String
    var tint: Color = OrbitTheme.accent
    var size: CGFloat = OrbitButtonMetrics.rowBadgeSize

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: size * 0.5, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: size, height: size)
            .background(
                RoundedRectangle(cornerRadius: OrbitTheme.iconBadgeRadius,
                                 style: .continuous)
                    .fill(tint)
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

/// 一级/二级目录行（全 App 唯一目录语言）：图标徽标 +
/// 标题 + 一句副标题 + 右侧状态/计数，整行命中高 44。
/// 入口名必须等于目标页标题；同级目录只用这一行语言，
/// 不与磁贴、开关、内嵌表单混排摊开。行内平涂无玻璃，
/// chevron 由 NavigationLink 系统提供。
struct OrbitDirectoryRow: View {
    let title: String
    var subtitle: String? = nil
    let systemImage: String
    var tint: Color = OrbitTheme.accent
    var status: String? = nil
    var statusTint: Color = .secondary
    var count: Int? = nil

    var body: some View {
        HStack(spacing: 12) {
            OrbitIconBadge(systemImage: systemImage, tint: tint)
            VStack(alignment: .leading, spacing: 2) {
                Text(title)
                    .foregroundStyle(.primary)
                    .lineLimit(1)
                if let subtitle {
                    Text(subtitle)
                        .font(.caption)
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.tail)
                }
            }
            .layoutPriority(1)
            Spacer(minLength: 8)
            if let status {
                Text(status)
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(statusTint)
                    .lineLimit(1)
                    .fixedSize(horizontal: true, vertical: false)
            }
            if let count {
                Text("\(count)")
                    .font(.caption.monospacedDigit().weight(.semibold))
                    .foregroundStyle(.secondary)
                    .padding(.horizontal, 7)
                    .padding(.vertical, 2)
                    .background(Capsule()
                        .fill(Color.secondary.opacity(0.14)))
            }
        }
        .frame(minHeight: OrbitButtonMetrics.iconHitSize)
        .contentShape(Rectangle())
    }
}

/// 全屏页关闭钮（工具栏左上）：图标档视觉 36 / 命中 44，
/// 功能层玻璃。全屏呈现（fullScreenCover）无下拉关闭，
/// 每个全屏页必须有此钮或等价的「取消/完成」文字钮。
struct OrbitCloseButton: View {
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            OrbitToolbarIconLabel(systemImage: "xmark")
        }
        .accessibilityLabel("关闭")
    }
}

extension View {
    /// 滚动冻结：列表滚动期间把 isScrolling 置 true，
    /// 调用处据此暂停实时刷新（流量/日志轮询），停稳后
    /// 立即补刷一次——滚动时逐秒发布是掉帧主因之一。
    /// iOS 18+ 用系统 onScrollPhaseChange；低版本无此
    /// API，保持不冻结（刷新本身已节流且无变化不发布）。
    @ViewBuilder
    func orbitScrollFreeze(_ isScrolling: Binding<Bool>) -> some View {
        if #available(iOS 18.0, *) {
            onScrollPhaseChange { _, newPhase in
                isScrolling.wrappedValue = newPhase != .idle
            }
        } else {
            self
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

/// 状态圆点：静态圆点。pulsing 参数保留兼容既有调用，
/// 但不再做呼吸动画——常驻 repeatForever 让每一页都持续
/// 合成，状态已由颜色与文案表达，不需要动。
struct OrbitStatusDot: View {
    let color: Color
    var pulsing = false

    var body: some View {
        Circle()
            .fill(color)
            .frame(width: 9, height: 9)
            .accessibilityHidden(true)
    }
}

/// 按压微缩放按钮样式（电源按钮等大目标用；减弱动态效果时不缩放）。
struct OrbitPressButtonStyle: ButtonStyle {
    @Environment(\.accessibilityReduceMotion) private var reduceMotion

    func makeBody(configuration: Configuration) -> some View {
        configuration.label
            .scaleEffect(configuration.isPressed && !reduceMotion ? 0.96 : 1)
            .opacity(configuration.isPressed ? 0.88 : 1)
            .animation(.easeOut(duration: 0.12),
                       value: configuration.isPressed)
    }
}

/// 延迟胶囊标签；nil（未测/不可达）显示灰色「—」。
/// 圆点 + 等宽数字，宽度下限保证列表右缘对齐。
struct LatencyPill: View, Equatable {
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
        }
        .font(.caption.monospacedDigit().weight(.semibold))
        .padding(.horizontal, 8)
        .padding(.vertical, 4)
        .frame(minWidth: 62)
        // 延迟胶囊每行一枚：平涂着色胶囊代替逐行 glassEffect
        // （滚动列表里几十块玻璃逐帧模糊是最贵的合成）；
        // 也不挂 spring 动画，测速批量更新时不逐行弹跳。
        .background(Capsule().fill(
            (ms.map(latencyColor) ?? Color.secondary).opacity(0.14)))
        .accessibilityLabel(ms.map { $0 == 0 ? "直连" : "延迟 \($0) 毫秒" }
                            ?? "延迟未测")
    }
}


/// 节点地区标识解析（纯函数）：先取节点名里已有的国旗 emoji，
/// 再按地区码 token（HK / JP / US…，UK 归一 GB）或中文地区/
/// 城市关键词推导国旗；都无则 nil，界面回退协议图标。
/// 只做展示推导，不改变节点名与任何连接行为。
enum NodeRegion {
    private static let codes: Set<String> = [
        "HK", "TW", "JP", "SG", "KR", "US", "GB", "DE", "FR", "NL",
        "AU", "CA", "IN", "TH", "VN", "MY", "PH", "ID", "ES", "IT",
        "CH", "SE", "NO", "DK", "FI", "PL", "RU", "TR", "AE", "BR",
        "MX", "NZ", "IE", "BE", "AT", "CZ", "PT", "GR", "IL", "ZA",
        "AR", "CL", "CO", "PE", "EG", "NG", "KE", "PK", "BD", "LK",
        "KH", "MM", "LA", "NP", "MN", "KZ", "UA", "RO", "HU", "SK",
        "HR", "RS", "BG", "LT", "LV", "EE", "IS", "LU", "MT", "CY",
    ]

    private static let keywords: [(String, String)] = [
        ("香港", "HK"), ("台湾", "TW"), ("台灣", "TW"), ("台北", "TW"),
        ("日本", "JP"), ("东京", "JP"), ("大阪", "JP"),
        ("新加坡", "SG"), ("狮城", "SG"),
        ("韩国", "KR"), ("韓國", "KR"), ("首尔", "KR"),
        ("美国", "US"), ("美國", "US"), ("洛杉矶", "US"),
        ("纽约", "US"), ("硅谷", "US"), ("西雅图", "US"),
        ("芝加哥", "US"), ("达拉斯", "US"),
        ("英国", "GB"), ("英國", "GB"), ("伦敦", "GB"),
        ("德国", "DE"), ("德國", "DE"), ("法兰克福", "DE"),
        ("法国", "FR"), ("巴黎", "FR"),
        ("荷兰", "NL"), ("阿姆斯特丹", "NL"),
        ("澳大利亚", "AU"), ("澳洲", "AU"), ("悉尼", "AU"),
        ("加拿大", "CA"), ("多伦多", "CA"), ("温哥华", "CA"),
        ("印度尼西亚", "ID"), ("印尼", "ID"),
        ("印度", "IN"), ("泰国", "TH"), ("越南", "VN"),
        ("马来西亚", "MY"), ("吉隆坡", "MY"),
        ("菲律宾", "PH"),
        ("西班牙", "ES"), ("意大利", "IT"), ("瑞士", "CH"),
        ("瑞典", "SE"), ("挪威", "NO"), ("丹麦", "DK"),
        ("芬兰", "FI"), ("波兰", "PL"), ("俄罗斯", "RU"),
        ("土耳其", "TR"), ("阿联酋", "AE"), ("迪拜", "AE"),
        ("巴西", "BR"), ("墨西哥", "MX"), ("新西兰", "NZ"),
        ("爱尔兰", "IE"),
    ]

    /// 国旗推导缓存（节点名 -> 国旗，空串表示无地区）：
    /// 推导要扫 50 个关键词 + 分词，行渲染每帧调用太贵；
    /// 节点名集合有限，缓存后行 body 只剩字典查找。
    private static var flagCache: [String: String] = [:]
    private static let flagCacheLock = NSLock()

    /// 内存警告释放（可再生，下次行渲染重推导）。
    static func clearCache() {
        flagCacheLock.lock()
        flagCache.removeAll()
        flagCacheLock.unlock()
    }

    /// 节点名对应的国旗 emoji，无可识别地区时 nil。
    static func flag(forName name: String) -> String? {
        flagCacheLock.lock()
        let cached = flagCache[name]
        flagCacheLock.unlock()
        if let cached { return cached.isEmpty ? nil : cached }
        let flag = deriveFlag(forName: name)
        flagCacheLock.lock()
        if flagCache.count > 2000 { flagCache.removeAll() }
        flagCache[name] = flag ?? ""
        flagCacheLock.unlock()
        return flag
    }

    private static func deriveFlag(forName name: String) -> String? {
        if let existing = existingFlag(in: name) { return existing }
        for (keyword, code) in keywords where name.contains(keyword) {
            return flagEmoji(code: code)
        }
        let tokens = name.uppercased().split {
            !$0.isLetter && !$0.isNumber
        }
        for token in tokens {
            let code = String(token)
            if code == "UK" { return flagEmoji(code: "GB") }
            if codes.contains(code) { return flagEmoji(code: code) }
        }
        return nil
    }

    /// 提取名字中已有的国旗（区域指示符成对出现）。
    private static func existingFlag(in name: String) -> String? {
        let scalars = Array(name.unicodeScalars)
        guard scalars.count > 1 else { return nil }
        for index in 0..<(scalars.count - 1) {
            let first = scalars[index].value
            let second = scalars[index + 1].value
            if (0x1F1E6...0x1F1FF).contains(first),
               (0x1F1E6...0x1F1FF).contains(second) {
                var flag = ""
                flag.unicodeScalars.append(scalars[index])
                flag.unicodeScalars.append(scalars[index + 1])
                return flag
            }
        }
        return nil
    }

    private static func flagEmoji(code: String) -> String? {
        var flag = ""
        for scalar in code.unicodeScalars {
            guard let regional = UnicodeScalar(127_397 + scalar.value)
            else { return nil }
            flag.unicodeScalars.append(regional)
        }
        return flag.isEmpty ? nil : flag
    }

    /// 无地区标识时回退的协议图标（SF Symbols）。
    static func protocolSystemImage(kind: ProxyNode.Kind) -> String {
        switch kind {
        case .direct: return "arrow.right.circle.fill"
        case .reject: return "hand.raised.circle.fill"
        case .http, .https: return "globe"
        case .socks5, .socks5TLS: return "arrow.left.arrow.right.circle"
        case .ss, .ssr: return "lock.shield.fill"
        case .trojan, .anytls: return "shield.fill"
        case .vless, .vmess: return "bolt.horizontal.circle.fill"
        case .hysteria2, .tuic, .shadowquic: return "wind.circle.fill"
        case .snell: return "hare.fill"
        case .wireguard: return "key.fill"
        case .tailscale: return "point.3.connected.trianglepath.dotted"
        case .trusttunnel, .naive: return "lock.circle.fill"
        case .h2Connect: return "arrow.up.forward.circle.fill"
        case .ssh: return "terminal.fill"
        case .masque: return "theatermasks.fill"
        }
    }
}

/// 节点行左侧地区徽标：有地区显示国旗，无则协议图标；
/// 选中/预计出口时右下角叠一枚小对勾（替代整行左侧大圆圈，
/// 给节点名与延迟条让位）。
struct NodeRegionBadge: View, Equatable {
    let name: String
    var kind: ProxyNode.Kind?
    var selected = false
    var size: CGFloat = 38

    var body: some View {
        ZStack(alignment: .bottomTrailing) {
            ZStack {
                Circle()
                    .fill((selected ? OrbitTheme.accent
                                     : Color.secondary).opacity(0.12))
                if let flag = NodeRegion.flag(forName: name) {
                    Text(flag).font(.system(size: size * 0.52))
                } else if let kind {
                    Image(systemName:
                            NodeRegion.protocolSystemImage(kind: kind))
                        .font(.system(size: size * 0.44,
                                      weight: .semibold))
                        .foregroundStyle(selected ? OrbitTheme.accent
                                                  : .teal)
                } else {
                    Image(systemName: "square.stack.3d.up.fill")
                        .font(.system(size: size * 0.44,
                                      weight: .semibold))
                        .foregroundStyle(OrbitTheme.accent)
                }
            }
            .frame(width: size, height: size)
            if selected {
                Image(systemName: "checkmark.circle.fill")
                    .font(.system(size: 15, weight: .bold))
                    .foregroundStyle(.white, OrbitTheme.accent)
                    .background(Circle().fill(
                        Color(uiColor: .systemBackground)))
                    .offset(x: 3, y: 3)
            }
        }
        .frame(width: size, height: size)
        .accessibilityHidden(true)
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

/// 空状态占位：平涂圆图标 + 标题 + 说明 + 可选行动按钮。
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
                // 装饰图标不上玻璃（不可点按的功能层之外）。
                .background(Circle().fill(tint.opacity(0.14)))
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
                        OrbitCapsuleButton(
                            title: actionTitle, prominent: true,
                            height: OrbitButtonMetrics.secondaryHeight,
                            action: action)
                    }
                    if let secondaryActionTitle, let secondaryAction {
                        OrbitCapsuleButton(
                            title: secondaryActionTitle,
                            height: OrbitButtonMetrics.secondaryHeight,
                            action: secondaryAction)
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
        // 有行动按钮时不能 combine：否则 VoiceOver 把按钮
        // 并进一段文字、无法单独聚焦激活。
        .accessibilityElement(children: (actionTitle != nil
            || secondaryActionTitle != nil) ? .contain : .combine)
    }
}

/// 「显示更多」整行次按钮（高 44）：长列表分页展开统一口径，
/// 请求/日志/规则/段落条目/节点质量共用，不再各写一份。
struct OrbitShowMoreButton: View {
    let shown: Int
    let total: Int
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            Text("显示更多（已显示 \(shown) / \(total)）")
                .font(.body.weight(.semibold))
                .lineLimit(1)
                .frame(maxWidth: .infinity,
                       minHeight: OrbitButtonMetrics.secondaryHeight)
                .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .foregroundStyle(OrbitTheme.accent)
        .accessibilityLabel("显示更多，已显示 \(shown) 条，共 \(total) 条")
    }
}

/// 长列表分页口径（纯函数）：策略页组内成员/全部节点、
/// 节点管理共用。订阅节点可达数百，整表进 List 时每次
/// 延迟/选择发布都要 diff 全部行，是滑动卡顿来源之一；
/// 先渲染一页、「显示更多」逐页展开（与请求/规则页同口径）。
/// 搜索时由调用处传 bypass=true 全量显示匹配项（搜索已
/// 收窄结果，分页只会藏住用户正在找的行）。
enum OrbitListPaging {
    /// 节点类行（高约 52pt）一页条数：一屏约 12 行，
    /// 60 条覆盖数屏滚动且 diff 成本可控。
    static let nodePageSize = 60

    /// 当前应渲染条数：limit 钳制到 [0, total]，
    /// bypass 时全量。
    static func visibleCount(limit: Int, total: Int,
                             bypass: Bool = false) -> Int {
        if bypass { return max(0, total) }
        return min(max(0, limit), max(0, total))
    }

    /// 点「显示更多」后的新上限（不超过 total）。
    static func expandedLimit(current: Int, total: Int,
                              pageSize: Int = nodePageSize) -> Int {
        min(max(0, total), max(0, current) + max(1, pageSize))
    }

    /// 保证下标 index 的行可见所需的上限：选中/预计出口
    /// 成员排在分页之外时把上限扩到它为止，避免当前
    /// 出口在列表里看不见（对勾行被分页藏住）。
    static func limitCovering(index: Int?, limit: Int,
                              total: Int) -> Int {
        let base = visibleCount(limit: limit, total: total)
        guard let index, index >= base, index < total else {
            return base
        }
        return index + 1
    }
}

/// 敏感段落条目展示遮罩（纯函数）：[Keystore]/[MTProto]
/// 条目行只显示键名 + 遮罩，不把证书 base64 / secret
/// 明文摆在列表里（编辑表单与长按复制仍是原文，
/// 由用户主动操作）。无「=」的裸值整行遮罩。
enum OrbitSensitiveText {
    static func maskedEntry(_ content: String) -> String {
        let trimmed = content.trimmingCharacters(
            in: .whitespaces)
        guard let eq = trimmed.firstIndex(of: "=") else {
            return "••••••••"
        }
        let key = trimmed[..<eq].trimmingCharacters(
            in: .whitespaces)
        let value = trimmed[trimmed.index(after: eq)...]
            .trimmingCharacters(in: .whitespaces)
        if value.isEmpty { return "\(key) =" }
        return "\(key) = ••••••••"
    }
}

/// 长按菜单「复制节点行 / 复制节点名称」共用件：策略页
/// 节点行、首页当前节点卡、节点详情、节点管理、节点质量
/// 五处同名同口径（复制的是 [Proxy] 段的 Surge 行，
/// 即 SubscriptionImport.surgeLine 的输出，可直接粘回配置）。
/// 调用处把它放进 .contextMenu / Menu 即可，不再各写一份。
struct CopyProxyLineMenuItems: View {
    let node: ProxyNode

    var body: some View {
        Button {
            UIPasteboard.general.string =
                SubscriptionImport.surgeLine(for: node)
        } label: {
            Label("复制节点行", systemImage: "doc.on.clipboard")
        }
        Button {
            UIPasteboard.general.string = node.name
        } label: {
            Label("复制节点名称", systemImage: "doc.on.doc")
        }
    }
}

/// Panel icon 解析：Surge [Panel] icon= / 脚本 $done({icon})
/// 给的是 SF Symbol 名，icon-color 为 #RRGGBB 或颜色名。
/// 无效符号名回退默认图标，避免空白方块；颜色解析失败回退粉色。
enum OrbitPanelIcon {
    static let fallbackImage = "rectangle.on.rectangle"

    /// 脚本结果与静态条目的优先级：脚本 $done 给了非空值
    /// 才覆盖静态 icon=/icon-color=。脚本回空串时旧实现
    /// 直接用空串、把静态图标冲掉显示默认图，这里修掉。
    static func resolvedRaw(script: String?,
                            staticValue: String?) -> String? {
        for candidate in [script, staticValue] {
            if let candidate,
               !candidate.trimmingCharacters(in: .whitespacesAndNewlines)
                   .isEmpty {
                return candidate
            }
        }
        return nil
    }

    /// 符号名校验缓存：UIImage(systemName:) 每行每次 body
    /// 都查一遍系统符号表，Panel 多时滚动白白烧 CPU；
    /// 结果按原始串缓存（上限保护同 NodeRegion）。
    private static var imageCache: [String: String] = [:]
    private static let imageCacheLock = NSLock()

    /// 内存警告释放（可再生）。
    static func clearCache() {
        imageCacheLock.lock()
        imageCache.removeAll()
        imageCacheLock.unlock()
    }

    static func systemImage(_ raw: String?) -> String {
        guard let raw else { return fallbackImage }
        imageCacheLock.lock()
        let cached = imageCache[raw]
        imageCacheLock.unlock()
        if let cached { return cached }
        let resolved = resolveSystemImage(raw)
        imageCacheLock.lock()
        if imageCache.count > 512 { imageCache.removeAll() }
        imageCache[raw] = resolved
        imageCacheLock.unlock()
        return resolved
    }

    private static func resolveSystemImage(_ raw: String) -> String {
        // 模块里常见 icon="bolt.fill" 带引号、首尾空格；
        // 静态条目解析已去引号，脚本 $done 不一定。
        var name = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        if name.count >= 2,
           (name.hasPrefix("\"") && name.hasSuffix("\""))
            || (name.hasPrefix("'") && name.hasSuffix("'")) {
            name = String(name.dropFirst().dropLast())
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !name.isEmpty else { return fallbackImage }
        if UIImage(systemName: name) != nil { return name }
        // 低版本系统缺 .fill 变体时退到描边版，不整图回退默认。
        if name.hasSuffix(".fill") {
            let outline = String(name.dropLast(".fill".count))
            if UIImage(systemName: outline) != nil { return outline }
        }
        return fallbackImage
    }

    /// icon-color -> RGBA 分量（0...1）。支持颜色名、
    /// #RGB / #RRGGBB / #RRGGBBAA（CSS 序，alpha 在末位）、
    /// 0xRRGGBB、rgb(r,g,b) / rgba(r,g,b,a)；解析失败 nil。
    /// 纯函数便于单测，color(_:) 只做分量 -> Color 与回退。
    static func rgbaComponents(
        _ raw: String?
    ) -> (red: Double, green: Double, blue: Double, alpha: Double)? {
        guard let raw else { return nil }
        var value = raw.trimmingCharacters(in: .whitespacesAndNewlines)
            .lowercased()
        if value.count >= 2,
           (value.hasPrefix("\"") && value.hasSuffix("\""))
            || (value.hasPrefix("'") && value.hasSuffix("'")) {
            value = String(value.dropFirst().dropLast())
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        guard !value.isEmpty else { return nil }
        let named: [String: (Double, Double, Double)] = [
            "red": (1, 0.23, 0.19), "orange": (1, 0.58, 0),
            "yellow": (1, 0.8, 0), "green": (0.2, 0.78, 0.35),
            "mint": (0, 0.78, 0.75), "teal": (0.19, 0.69, 0.78),
            "cyan": (0.2, 0.78, 0.95), "blue": (0, 0.48, 1),
            "indigo": (0.35, 0.34, 0.84), "purple": (0.69, 0.32, 0.87),
            "pink": (1, 0.18, 0.33), "brown": (0.64, 0.45, 0.34),
            "gray": (0.56, 0.56, 0.58), "grey": (0.56, 0.56, 0.58),
            "black": (0, 0, 0), "white": (1, 1, 1),
        ]
        if let rgb = named[value] {
            return (rgb.0, rgb.1, rgb.2, 1)
        }
        if value.hasPrefix("rgb") {
            let inner = value.drop { $0 != "(" }.dropFirst()
                .prefix { $0 != ")" }
            let parts = inner.split(separator: ",")
                .map { $0.trimmingCharacters(in: .whitespaces) }
            guard parts.count == 3 || parts.count == 4,
                  let r = Double(parts[0]), let g = Double(parts[1]),
                  let b = Double(parts[2]) else { return nil }
            let alpha = parts.count == 4
                ? (Double(parts[3]) ?? 1) : 1
            return (min(max(r, 0), 255) / 255,
                    min(max(g, 0), 255) / 255,
                    min(max(b, 0), 255) / 255,
                    min(max(alpha, 0), 1))
        }
        var hex = value
        if hex.hasPrefix("#") { hex = String(hex.dropFirst()) }
        if hex.hasPrefix("0x") { hex = String(hex.dropFirst(2)) }
        if hex.count == 3 {
            hex = hex.map { "\($0)\($0)" }.joined()
        }
        guard hex.count == 6 || hex.count == 8,
              let number = UInt64(hex, radix: 16) else { return nil }
        if hex.count == 8 {
            // #RRGGBBAA：旧实现按 AARRGGBB 移位，颜色整体错位。
            return (Double((number >> 24) & 0xFF) / 255,
                    Double((number >> 16) & 0xFF) / 255,
                    Double((number >> 8) & 0xFF) / 255,
                    Double(number & 0xFF) / 255)
        }
        return (Double((number >> 16) & 0xFF) / 255,
                Double((number >> 8) & 0xFF) / 255,
                Double(number & 0xFF) / 255, 1)
    }

    static func color(_ raw: String?) -> Color {
        guard let rgba = rgbaComponents(raw) else { return .pink }
        return Color(red: rgba.red, green: rgba.green,
                     blue: rgba.blue, opacity: rgba.alpha)
    }
}

/// 速率迷你曲线：平滑双线（下行绿 / 上行橙）+ 下行面积填充 +
/// 网格基线 + 末端圆点。自绘 Path 做数据绘图，避免引入 Charts 版本差异。
struct RateSparkline: View, Equatable {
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
                        .fill(OrbitTheme.download.opacity(0.12))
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
        // 无插值动画：采样每 2 秒一帧直接重绘一帧即可，
        // 动画插值是每帧 Path 重算 + 合成。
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

/// 编辑页头卡：图标 + 标题 + 副标题，平涂信息卡
/// （orbitCard）。全部编辑界面统一用它开场。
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
                // 图标平涂圆底，与卡体分层。
                .background(Circle().fill(tint.opacity(0.16)))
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

// MARK: - 功能层组件（玻璃分段 / 玻璃圆钮）
//
// 出站模式与请求/运行日志共用 OrbitGlassSegmentedControl；
// 各页右上新增入口共用 OrbitGlassPlusLabel。两者是功能层
// 玻璃（LiquidGlass.swift）；目录一律同级行（OrbitDirectoryRow），
// 不再有宫格磁贴与目录行混排。

/// 玻璃胶囊分段控件（功能层）：整条玻璃胶囊 + 选中项
/// 着色实心胶囊，高 44、每项命中 44，带图标与计数徽标。
/// 用于出站模式（规则/全局/直连）与请求记录/运行日志切换。
struct OrbitGlassSegmentedControl: View {
    struct Item: Identifiable {
        let title: String
        var systemImage: String?
        var badge: Int?
        /// 每项语义色（出站模式用）；nil 跟随控件 tint。
        var tint: Color?
        var id: String { title }
    }

    let items: [Item]
    @Binding var selection: Int
    var tint: Color = OrbitTheme.accent

    var body: some View {
        HStack(spacing: 4) {
            ForEach(Array(items.enumerated()), id: \.element.id) { index, item in
                Button {
                    selection = index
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
                                                 ? (item.tint ?? tint) : .white)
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
                    // 整段高 44 且每项命中高 44（分段档）；
                    // 选中胶囊在背景内缩 4pt 呈现，不靠外层
                    // padding 把命中区压到 36。
                    .frame(maxWidth: .infinity,
                           minHeight: OrbitButtonMetrics.segmentedHeight)
                    .background {
                        if selection == index {
                            // 选中胶囊：语义色实心 + 1pt 主色描边。
                            Capsule().fill(item.tint ?? tint)
                                .padding(.vertical, 4)
                            Capsule()
                                .strokeBorder(item.tint ?? tint,
                                              lineWidth: 1)
                                .padding(.vertical, 4)
                        }
                    }
                    .contentShape(Rectangle())
                }
                .buttonStyle(.plain)
                .accessibilityAddTraits(selection == index ? .isSelected : [])
            }
        }
        .padding(.horizontal, 4)
        .liquidGlassCapsule(tint: tint.opacity(0.22), interactive: true)
        .accessibilityElement(children: .contain)
    }
}

/// 工具栏次级图标标签：与右上玻璃「+」同为图标档
/// （视觉 36、命中 44）；次级用淡着色玻璃 + 主题色符号，
/// 主操作「+」保持实心白符号。
struct OrbitToolbarIconLabel: View {
    let systemImage: String
    var tint: Color = OrbitTheme.accent

    var body: some View {
        Image(systemName: systemImage)
            .font(.system(size: 17, weight: .semibold))
            .foregroundStyle(tint)
            .frame(width: OrbitButtonMetrics.iconSize,
                   height: OrbitButtonMetrics.iconSize)
            .liquidGlassCircle(tint: tint.opacity(0.35),
                               interactive: true)
            // 视觉 36，命中放大到 44。
            .frame(width: OrbitButtonMetrics.iconHitSize,
                   height: OrbitButtonMetrics.iconHitSize)
            .contentShape(Rectangle())
            .accessibilityHidden(true)
    }
}

/// 右上角玻璃圆形「+」标签（各页新增入口）：图标档
/// 视觉 36×36 着色玻璃圆 + 粗白加号，命中 44×44。
struct OrbitGlassPlusLabel: View {
    var tint: Color = OrbitTheme.accent

    var body: some View {
        Image(systemName: "plus")
            .font(.system(size: 17, weight: .semibold))
            .foregroundStyle(.white)
            .frame(width: OrbitButtonMetrics.iconSize,
                   height: OrbitButtonMetrics.iconSize)
            .liquidGlassCircle(tint: tint, interactive: true)
            // 视觉 36，命中放大到 44；无投影（离屏渲染）。
            .frame(width: OrbitButtonMetrics.iconHitSize,
                   height: OrbitButtonMetrics.iconHitSize)
            .contentShape(Rectangle())
            .accessibilityHidden(true)
    }
}

/// 有界文件读取（文件导入统一入口）：先查文件大小、
/// 再流式读到上限+1 字节判超限，绝不整份读入后
/// 才查大小——旧版各导入页 String/Data(contentsOf:)
/// 无上限，选到几百 MB 文件即把主 App 内存打爆
/// （真机主 App 曾达 113MB）。security-scoped 访问
/// 由调用方在读取线程内开关，与旧口径一致。
enum OrbitBoundedFileRead {
    /// 单份配置/模块/节点文本导入上限（与深链
    /// 打开文件、节点文本解析的 16MB 口径一致）。
    static let maxImportTextBytes = 16_000_000

    static func data(url: URL, maxBytes: Int) -> Data? {
        if let size = try? url.resourceValues(
            forKeys: [.fileSizeKey]).fileSize,
           size > maxBytes {
            return nil
        }
        guard let handle = try? FileHandle(forReadingFrom: url)
        else { return nil }
        defer { try? handle.close() }
        var data = Data()
        while data.count <= maxBytes {
            let chunk: Data?
            do {
                chunk = try handle.read(
                    upToCount: min(256 * 1024,
                                   maxBytes + 1 - data.count))
            } catch {
                return nil
            }
            guard let chunk, !chunk.isEmpty else { break }
            data += chunk
        }
        return data.count <= maxBytes ? data : nil
    }

    static func text(url: URL,
                     maxBytes: Int = maxImportTextBytes)
        -> String? {
        guard let data = data(url: url, maxBytes: maxBytes)
        else { return nil }
        return String(data: data, encoding: .utf8)
    }
}
