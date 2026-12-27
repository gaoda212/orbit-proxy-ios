import SwiftUI
import UIKit

/// 根视图：iPhone（compact）五页 + 自绘悬浮液态玻璃药丸
/// 底栏（真机反馈系统 TabView 在旧系统上只是普通底栏、
/// 不是药丸形，故隐藏系统 tab bar 自绘：iOS 26 原生
/// glassEffect、低版本 ultraThinMaterial 回退，统一走
/// LiquidGlass.swift）；iPad（regular）分栏
/// （NavigationSplitView 侧边栏 + 详情）不变。其余系统组件
/// （NavigationStack/List/toolbar/searchable）不自绘仿玻璃。
/// 信息架构（固定五项，顺序即 Tab 序）：
/// 首页（只做连接：状态/电源/当前节点/模式/速率波形）｜
/// 策略（组与节点选择、测速、管理节点）｜配置（配置库、
/// 内容编辑、导入导出、远程资源）｜工具（请求、日志、
/// 诊断）｜设置（偏好、证书与自动化、数据、维护、关于）。
/// 每功能一个主入口：诊断只在工具、远程资源只在配置、
/// MITM CA 只在设置；快捷入口仅首页右上「+」；首页当前节点卡
/// 切 Tab 到策略页（不 push 第二份策略页）；其余功能一个主入口。
/// 二级页一律 push + 系统返回；仅单条详情速览、表单编辑与
/// 导入表单全屏呈现（fullScreenCover，无半屏）+ 取消/完成钮。入口名等于目标页标题。
struct ContentView: View {
    @ObservedObject private var appearance = OrbitAppearanceStore.shared
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @Environment(\.horizontalSizeClass) private var sizeClass
    @State private var selection: Section? = .home
    /// 保留视图层级的 Tab：只留当前 + 上一个
    /// （来回切换不重建、滚动位置不丢），更早的
    /// 页释放层级与各页派生/过滤缓存 @State，
    /// 下次切过去重建。五页全保留是主 App 内存
    /// 大头（真机曾达 113MB）；未访问的页不构建。
    @State private var visitedSections: Set<Section> = [.home]
    /// 上一个选中的 Tab（visitedSections 的第二名额）。
    @State private var lastSection: Section = .home
    /// 上一页闲置释放代次：切 Tab 后 90 秒没再
    /// 切换就释放上一页层级（快速来回仍保滚动
    /// 位置，久停一页时基线只留当前页——68MB
    /// 基线里第二页层级+派生缓存占一份）。
    @State private var previousReleaseGeneration = 0
    @State private var columnVisibility = NavigationSplitViewVisibility.automatic
    /// 键盘弹出时收起药丸底栏并释放底部预留，
    /// 不遮编辑器/输入框（见 tabView）。
    @State private var keyboardVisible = false

    enum Section: String, CaseIterable, Identifiable {
        case home, proxy, profile, logs, settings
        var id: String { rawValue }
        var title: String {
            switch self {
            case .home: return "首页"
            case .proxy: return "策略"
            case .logs: return "工具"
            case .profile: return "配置"
            case .settings: return "设置"
            }
        }
        var systemImage: String {
            switch self {
            case .home: return "house.fill"
            case .proxy: return "point.3.connected.trianglepath.dotted"
            case .logs: return "wrench.and.screwdriver.fill"
            case .profile: return "doc.text.fill"
            case .settings: return "gearshape.fill"
            }
        }
        /// 未选中时的描边版图标（Tab 选中态由系统着色 + 实心图标双重反馈）。
        var inactiveSystemImage: String {
            switch self {
            case .home: return "house"
            case .proxy: return "point.3.connected.trianglepath.dotted"
            case .logs: return "wrench.and.screwdriver"
            case .profile: return "doc.text"
            case .settings: return "gearshape"
            }
        }
        /// 侧边栏二级说明（一句话说清该一级页管什么，iPhone Tab 不显示）。
        var subtitle: String {
            switch self {
            case .home: return "连接、当前节点与模式"
            case .proxy: return "策略组、节点、测速与管理"
            case .logs: return "请求、日志与诊断"
            case .profile: return "配置库与内容编辑"
            case .settings: return "偏好、证书与数据"
            }
        }
        /// 侧边栏图标徽标色：克制配色下五页共用
        /// 主题色，靠图标与文案区分，不一人一色
        /// （失败角标的红色是语义色，保留）。
        var tint: Color { OrbitTheme.accent }
    }

    /// 失败角标数：只订阅 failedCount 的变化（见 body 的
    /// onReceive），不观察整个 TrafficState——否则每条新
    /// 请求都会让根视图重算并连带重建全部 Tab 页。
    /// 数值由 TrafficState 写入时算好，不再过滤 500 条。
    @State private var failedCount = 0

    var body: some View {
        Group {
            if !state.isBootstrapped {
                // 两段式启动第一段：首帧只出真实 UI
                // 骨架（背景/标题/卡片位/药丸位），
                // 不构建任何 Tab 页、不读解析结果；
                // 配置载入+全量解析在骨架帧后分批
                // 做（AppState.bootstrapIfNeeded），
                // 完成才揭示真实界面。旧版 AppState
                // init 同步做完重活才出第一帧，大
                // 配置下长时间黑屏。
                launchSkeleton
            } else if sizeClass == .regular {
                splitView
            } else {
                tabView
            }
        }
        .task {
            // 先让骨架帧真正上屏，再开始分批载入。
            try? await Task.sleep(nanoseconds: 30_000_000)
            await state.bootstrapIfNeeded()
        }
        .tint(appearance.preset.color)
        .animation(.easeInOut(duration: 0.25), value: appearance.preset)
        .animation(.easeInOut(duration: 0.25), value: appearance.glassSurface)
        // 首页当前节点卡切 Tab 到策略页（见 HomeView）：
        // 策略页只有 Tab 一份，不再 push 复用。
        .onChange(of: selection) { newValue in
            guard let newValue else { return }
            // 只留当前 + 上一个：第三个页的层级
            // 立即释放，不等内存警告。
            visitedSections = newValue == lastSection
                ? [newValue] : [newValue, lastSection]
            lastSection = newValue
            previousReleaseGeneration += 1
            let generation = previousReleaseGeneration
            DispatchQueue.main.asyncAfter(
                deadline: .now() + 90) {
                guard previousReleaseGeneration == generation,
                      selection == newValue,
                      visitedSections.count > 1 else { return }
                visitedSections = [newValue]
                lastSection = newValue
            }
        }
        .onReceive(NotificationCenter.default.publisher(
            for: UIApplication
                .didReceiveMemoryWarningNotification)) { _ in
            // 内存警告：连上一个 Tab 一并释放，
            // 只留当前页不打断操作；下次切换时
            // 当前页自动成为「上一个」保留。
            visitedSections = [selection ?? .home]
            lastSection = selection ?? .home
        }
        .onReceive(NotificationCenter.default.publisher(
            for: .orbitSelectProxyTab)) { _ in
            selection = .proxy
        }
        .onReceive(NotificationCenter.default.publisher(
            for: .orbitSelectToolsTab)) { _ in
            selection = .logs
        }
        .onReceive(state.traffic.failedCountPublisher) {
            failedCount = $0
        }
        .onReceive(NotificationCenter.default.publisher(
            for: UIResponder.keyboardWillShowNotification)) { _ in
            withAnimation(.easeOut(duration: 0.25)) {
                keyboardVisible = true
            }
        }
        .onReceive(NotificationCenter.default.publisher(
            for: UIResponder.keyboardWillHideNotification)) { _ in
            withAnimation(.easeOut(duration: 0.25)) {
                keyboardVisible = false
            }
        }
        // 深链导入确认：外部 App/网页拉起的配置链接
        // 先确认再抓取（只显示主机，完整链接常带
        // token 不上屏）。取消即丢弃，不留待导入。
        .alert("导入外部配置？",
               isPresented: Binding(
                get: { state.pendingDeepLinkImportURL != nil },
                set: { if !$0 { state.cancelDeepLinkImport() } })) {
            Button("取消", role: .cancel) {
                state.cancelDeepLinkImport()
            }
            Button("导入并切换") {
                Task { await state.confirmDeepLinkImport() }
            }
        } message: {
            Text("有外部链接想让 Orbit 从 "
                 + "\(URL(string: state.pendingDeepLinkImportURL ?? "")?.host ?? "未知主机") "
                 + "拉取配置并切换为当前配置。不是你主动点的就选取消。")
        }
    }

    /// 启动骨架：与首页同版式（页边距/卡圆角/
    /// 药丸位走 OrbitTheme 同一 token），揭示真实
    /// UI 时不跳版。只用系统语义色+主题色，
    /// 深浅色自动适配；不读任何配置/解析状态。
    private var launchSkeleton: some View {
        ZStack(alignment: .bottom) {
            Color(.systemBackground).ignoresSafeArea()
            VStack(alignment: .leading,
                   spacing: OrbitTheme.pageSpacing) {
                HStack {
                    Text("Orbit")
                        .font(.largeTitle.weight(.bold))
                    Spacer()
                    Circle()
                        .fill(OrbitTheme.cardBackground)
                        .frame(width: 36, height: 36)
                }
                RoundedRectangle(
                    cornerRadius: OrbitTheme.heroRadius,
                    style: .continuous)
                    .fill(OrbitTheme.cardBackground)
                    .frame(height: 190)
                    .overlay {
                        VStack(spacing: 10) {
                            ProgressView()
                            Text("正在载入配置…")
                                .font(.subheadline)
                                .foregroundStyle(.secondary)
                        }
                    }
                ForEach(0..<3, id: \.self) { _ in
                    RoundedRectangle(
                        cornerRadius: OrbitTheme.cardRadius,
                        style: .continuous)
                        .fill(OrbitTheme.cardBackground)
                        .frame(height: 64)
                }
                Spacer()
            }
            .padding(.horizontal, OrbitTheme.pageMargin)
            .padding(.top, 12)
            Capsule()
                .fill(.ultraThinMaterial)
                .overlay {
                    Capsule().strokeBorder(
                        Color.primary.opacity(0.08),
                        lineWidth: 1)
                }
                .frame(maxWidth: 430, minHeight: 64,
                       maxHeight: 64)
                .padding(.horizontal, OrbitTheme.pageMargin)
                .padding(.bottom, -8)
        }
        .accessibilityElement(children: .ignore)
        .accessibilityLabel("Orbit 正在载入配置")
    }

    /// 药丸底栏预留高：栏体 64 + 底部悬浮 6 + 上方间隙 6，
    /// 各页底部留白由此统一预留，滚动最后一行不被遮。
    private static let pillReserveHeight: CGFloat = 62

    /// iPhone：系统 tab bar 隐藏，自绘悬浮液态玻璃药丸
    /// 底栏叠在底部安全区上方；safeAreaInset 预留等高
    /// 留白（含 push 的二级页），内容不被药丸遮挡。
    /// 键盘弹出时药丸收起、预留归零。
    private var tabView: some View {
        ZStack(alignment: .bottom) {
            TabView(selection: Binding(
                get: { selection ?? .home },
                set: { selection = $0 })) {
                ForEach(Section.allCases) { section in
                    Group {
                        if visitedSections.contains(section)
                            || selection == section {
                            page(for: section)
                        } else {
                            Color.clear
                        }
                    }
                    .toolbar(.hidden, for: .tabBar)
                    .tag(section)
                }
            }
            .safeAreaInset(edge: .bottom) {
                Color.clear.frame(
                    height: keyboardVisible
                        ? 0 : Self.pillReserveHeight)
            }
            if !keyboardVisible {
                PillTabBar(
                    selection: Binding(
                        get: { selection ?? .home },
                        set: { selection = $0 }),
                    failedCount: failedCount)
                    .frame(maxWidth: 430)
                    .padding(.horizontal, OrbitTheme.pageMargin)
                    // 下移探入 Home 指示条区（15 Pro Max
                    // 上原底边离屏底约 40pt 显悬高）。
                    .padding(.bottom, -8)
                    .transition(.move(edge: .bottom)
                        .combined(with: .opacity))
            }
        }
    }

    /// 悬浮液态玻璃药丸底栏（iPhone 15 Pro Max 430×932pt
    /// 为基准：页边距 16 → 药丸宽 398、高 64，五项每项
    /// 约 75.6×52，图标 20pt + 小字 10pt，不挤不空；
    /// 底部落在安全区上方 6pt，避开 Home 指示条）。
    /// 交互按 Twitter/Threads 的 Liquid Glass 药丸标准：
    /// 可拖拽液态透镜指示器，拖动时横向拉长跨约
    /// 1.5–2 个标签位、前缘探后缘拖尾、高度胀大略超
    /// 栏体、图标被放大折射，松手弹性吸附，两端边缘
    /// 挤压，栏体半透明磨砂透内容色 + 高光描边。
    private struct PillTabBar: View {
        @Binding var selection: Section
        let failedCount: Int
        @Environment(\.accessibilityReduceMotion)
        private var reduceMotion
        /// 透镜连续位置（Tab 下标为单位）；nil = 未拖动。
        @State private var dragPosition: CGFloat?
        /// 拖动速度归一化 0–1，驱动透镜拉长/拖尾。
        @State private var stretch: CGFloat = 0
        /// 移动方向 -1 / 0 / 1，驱动前缘探出。
        @State private var dragDirection: CGFloat = 0
        @State private var isPressing = false
        /// 手势是否进行中：与 dragPosition 分开记。
        /// 松手后 dragPosition 保留 0.5 秒播吸附
        /// 动画，快速连点时新拖动若靠 dragPosition
        /// 判开始会被误判为续拖、不递增 session，
        /// 旧定时器随后把新拖动的透镜清掉。
        @State private var isDragging = false
        /// 本次手势是否已竖向取消（手指明显上/下
        /// 滑出药丸）：取消后松手不切换、透镜回
        /// 原选中项。
        @State private var dragCancelled = false
        @State private var lastHapticIndex: Int?
        @State private var dragSession = 0
        @State private var lastSample: (position: CGFloat, time: Date)?
        /// 手势是否被系统持有：GestureState 在手势
        /// 结束或被系统取消（来电/滚动抢占等）时
        /// 自动复位，DragGesture 却没有 onCancelled
        /// 回调——靠它检测取消并复位透镜，免得
        /// isDragging/isPressing 卡住、透镜停在
        /// 半路且下一次点按被误判为续拖。
        @GestureState private var gestureActive = false

        private let spacing: CGFloat = 2
        private let itemHeight: CGFloat = 52
        private var sections: [Section] { Section.allCases }
        private var selectedIndex: Int {
            sections.firstIndex(of: selection) ?? 0
        }
        private var effectivePosition: CGFloat {
            dragPosition ?? CGFloat(selectedIndex)
        }
        /// 弹性吸附：低阻尼带过冲，像液体回弹。
        private var snapAnimation: Animation {
            reduceMotion
                ? .easeOut(duration: 0.15)
                : .spring(response: 0.42, dampingFraction: 0.72)
        }

        var body: some View {
            GeometryReader { geo in
                let count = CGFloat(sections.count)
                // 内宽扣掉栏体 padding：手势区含 padding
                // 环（此前 6pt 环是死区，点边缘无反应）。
                let innerWidth = max(0, geo.size.width - 12)
                let itemWidth =
                    (innerWidth - spacing * (count - 1)) / count
                let step = itemWidth + spacing
                ZStack(alignment: .leading) {
                    lens(itemWidth: itemWidth, step: step,
                         totalWidth: innerWidth)
                    HStack(spacing: spacing) {
                        ForEach(Array(sections.enumerated()),
                                id: \.offset) { index, section in
                            item(section, index: index,
                                 width: itemWidth)
                        }
                    }
                }
                .padding(6)
                .contentShape(Capsule())
                .gesture(dragGesture(step: step,
                                     itemWidth: itemWidth))
                // 手势被系统取消时 onEnded 不触发，
                // GestureState 复位是唯一信号：此时
                // isDragging 还为 true 即判定取消，
                // 透镜回原选中项。正常松手 onEnded
                // 先把 isDragging 置 false，这里不
                // 误触发（吸附动画保留）。
                .onChange(of: gestureActive) { active in
                    guard !active, isDragging else { return }
                    resetDragAfterCancel()
                }
            }
            .frame(height: itemHeight + 12)
            // 栏体：液态玻璃 + 一道中性发丝描边 +
            // 轻投影，只表达「悬浮功能层」一件事；
            // 不再叠高光渐变描边与重 tint（装饰层
            // 越多，选中透镜越不突出）。
            .liquidGlassCapsule(interactive: true)
            .overlay {
                Capsule().strokeBorder(
                    Color.primary.opacity(0.08), lineWidth: 1)
            }
            .shadow(color: .black.opacity(0.08), radius: 8, y: 2)
            .animation(snapAnimation, value: selection)
        }

        /// 液态透镜：静止 = 一项宽；按下胀高；拖动按速度
        /// 横向拉长（最高约 1.65 项宽）且中心向前缘探出、
        /// 后缘拖尾；两端橡皮筋区压扁变高（边缘挤压）。
        /// 高度最高约 64，略超栏内高 52、探出栏体上下缘。
        /// iOS 26 真玻璃（LiquidGlass 封装），低版本材质 +
        /// 主题着色 + 顶部高光描边，形变逻辑同一套。
        private func lens(itemWidth: CGFloat,
                          step: CGFloat,
                          totalWidth: CGFloat) -> some View {
            let pos = effectivePosition
            let maxPosition = CGFloat(sections.count - 1)
            let overshoot = max(0, -pos) + max(0, pos - maxPosition)
            let squeeze = min(overshoot * 1.6, 0.22)
            let widthFactor = reduceMotion
                ? 1
                : (1 + 0.10 * (isPressing ? 1 : 0) + 0.55 * stretch)
                    * (1 - squeeze)
            // 高度钳制 1.23：52×1.23≈64 = 栏体高，
            // 按下+拉伸+边缘挤压叠满时旧公式达
            // 1.394（72.5pt）探出栏体上下缘溢出。
            let heightFactor = reduceMotion
                ? 1
                : min(1.23, 1 + 0.14 * (isPressing ? 1 : 0)
                    + 0.10 * stretch + squeeze * 0.7)
            let width = min(itemWidth * widthFactor, totalWidth)
            let height = itemHeight * heightFactor
            // 横向钳制：拉长后的透镜不溢出栏体两端
            // （此前首/末项拖动透镜探出屏幕边缘）。
            let rawCenterX = pos * step + itemWidth / 2
                + dragDirection * stretch * step * 0.16
            let centerX = min(max(rawCenterX, width / 2),
                              max(width / 2, totalWidth - width / 2))
            return Capsule()
                .fill(Color.clear)
                .frame(width: width, height: height)
                .liquidGlassCapsule(tint: OrbitTheme.accent,
                                    interactive: true,
                                    tintOpacity: isPressing ? 0.24 : 0.16)
                .overlay {
                    Capsule().strokeBorder(
                        OrbitTheme.accent.opacity(0.25),
                        lineWidth: 1)
                }
                .offset(x: centerX - width / 2,
                        y: (itemHeight - height) / 2)
                .allowsHitTesting(false)
        }

        private func item(_ section: Section, index: Int,
                          width: CGFloat) -> some View {
            // 折射强度：透镜中心正对为 1，半径放宽到
            // 1.25 项，邻项也被透镜边缘扫到轻微放大。
            let distance = abs(effectivePosition - CGFloat(index))
            let intensity = max(0, 1 - distance / 1.25)
            let focus = intensity * intensity
            let selected = selection == section
            return VStack(spacing: 2) {
                ZStack {
                    Image(systemName: section.inactiveSystemImage)
                        .foregroundStyle(Color.secondary)
                        .opacity(Double(1 - min(intensity * 1.4, 1)))
                    Image(systemName: section.systemImage)
                        .foregroundStyle(OrbitTheme.accent)
                        .opacity(Double(min(intensity * 1.4, 1)))
                }
                .font(.system(size: 20, weight: .semibold))
                .frame(height: 24)
                // 非均匀放大 = 折射扭曲感。
                .scaleEffect(x: reduceMotion ? 1 : 1 + 0.20 * focus,
                             y: reduceMotion ? 1 : 1 + 0.30 * focus)
                .overlay(alignment: .topTrailing) {
                    if section == .logs, failedCount > 0 {
                        Text("\(failedCount)")
                            .font(.system(size: 10, weight: .bold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 5)
                            .padding(.vertical, 1)
                            .background(Capsule()
                                .fill(OrbitTheme.danger))
                            .offset(x: 14, y: -6)
                    }
                }
                ZStack {
                    Text(section.title)
                        .font(.system(size: 10, weight: .regular))
                        .foregroundStyle(Color.secondary)
                        .opacity(Double(1 - min(intensity * 1.4, 1)))
                    Text(section.title)
                        .font(.system(size: 10, weight: .semibold))
                        .foregroundStyle(OrbitTheme.accent)
                        .opacity(Double(min(intensity * 1.4, 1)))
                }
                .lineLimit(1)
                .scaleEffect(reduceMotion ? 1 : 1 + 0.08 * focus)
            }
            .frame(width: width, height: itemHeight)
            .contentShape(Capsule())
            .accessibilityElement(children: .ignore)
            .accessibilityLabel(section.title)
            .accessibilityAddTraits(
                selected ? [.isButton, .isSelected] : [.isButton])
            .accessibilityAction {
                withAnimation(snapAnimation) {
                    selection = section
                }
            }
        }

        /// 手指 x → 透镜连续位置；两端橡皮筋阻尼。
        /// 手势挂在 padding(6) 之后，location 含
        /// 左侧 6pt 内边距，换算前先减 6 对齐
        /// 内宽坐标（旧实现透镜恒偏右 6pt）。
        private func position(forX x: CGFloat, step: CGFloat,
                              itemWidth: CGFloat) -> CGFloat {
            let raw = (x - 6 - itemWidth / 2) / step
            let maxPosition = CGFloat(sections.count - 1)
            if raw < 0 { return max(raw * 0.35, -0.14) }
            if raw > maxPosition {
                return min(maxPosition + (raw - maxPosition) * 0.35,
                           maxPosition + 0.14)
            }
            return raw
        }

        /// 取消复位（竖向滑出取消与系统取消共用）：
        /// 不切换、透镜弹性回原选中项，0.5 秒后清
        /// 拖动位置（快速连点时新拖动已开始则不
        /// 清新透镜，靠 session + isDragging 双判）。
        private func resetDragAfterCancel() {
            isDragging = false
            dragCancelled = false
            let session = dragSession
            withAnimation(snapAnimation) {
                dragPosition = CGFloat(selectedIndex)
                stretch = 0
                dragDirection = 0
                isPressing = false
            }
            DispatchQueue.main.asyncAfter(
                deadline: .now() + 0.5) {
                if dragSession == session,
                   !isDragging {
                    dragPosition = nil
                    lastHapticIndex = nil
                    lastSample = nil
                }
            }
        }

        private func dragGesture(step: CGFloat,
                                 itemWidth: CGFloat)
            -> some Gesture {
            DragGesture(minimumDistance: 0)
                .updating($gestureActive) { _, state, _ in
                    state = true
                }
                .onChanged { value in
                    let pos = position(forX: value.location.x,
                                       step: step,
                                       itemWidth: itemWidth)
                    let now = Date()
                    if !isDragging {
                        dragSession += 1
                        isDragging = true
                        dragCancelled = false
                        isPressing = true
                        lastHapticIndex = nearestIndex(pos)
                        lastSample = (pos, now)
                        UIImpactFeedbackGenerator(style: .light)
                            .impactOccurred(intensity: 0.55)
                        withAnimation(snapAnimation) {
                            dragPosition = pos
                        }
                    } else {
                        // 竖向拖取消：纵向位移明显超过
                        // 横向且越过阈值，视为滑出药丸
                        // 取消本次选择，透镜回原选中项。
                        if !dragCancelled,
                           abs(value.translation.height) > 44,
                           abs(value.translation.height)
                               > abs(value.translation.width)
                                   * 1.5 {
                            dragCancelled = true
                            withAnimation(snapAnimation) {
                                dragPosition =
                                    CGFloat(selectedIndex)
                                stretch = 0
                                dragDirection = 0
                            }
                        }
                        if dragCancelled { return }
                        if let last = lastSample {
                            let dt = max(now.timeIntervalSince(last.time),
                                         0.001)
                            let velocity = (pos - last.position)
                                / CGFloat(dt)
                            let target = min(abs(velocity) / 7, 1)
                            stretch = stretch * 0.55 + target * 0.45
                            if abs(velocity) > 0.4 {
                                dragDirection = velocity > 0 ? 1 : -1
                            }
                        }
                        lastSample = (pos, now)
                        dragPosition = pos
                        let nearest = nearestIndex(pos)
                        if nearest != lastHapticIndex {
                            lastHapticIndex = nearest
                            UISelectionFeedbackGenerator()
                                .selectionChanged()
                        }
                    }
                }
                .onEnded { value in
                    if dragCancelled {
                        resetDragAfterCancel()
                        return
                    }
                    isDragging = false
                    let current = dragPosition
                        ?? CGFloat(selectedIndex)
                    let predicted = position(
                        forX: value.predictedEndLocation.x,
                        step: step, itemWidth: itemWidth)
                    let limited = min(max(predicted,
                                          current - 1.25),
                                      current + 1.25)
                    let target = nearestIndex(limited)
                    let changed = sections[target] != selection
                    let session = dragSession
                    withAnimation(snapAnimation) {
                        dragPosition = CGFloat(target)
                        selection = sections[target]
                        stretch = 0
                        dragDirection = 0
                        isPressing = false
                    }
                    if changed {
                        UISelectionFeedbackGenerator()
                            .selectionChanged()
                    }
                    DispatchQueue.main.asyncAfter(
                        deadline: .now() + 0.5) {
                        // 快速连点：新拖动已开始时
                        // 旧定时器不许清新透镜位置。
                        if dragSession == session,
                           !isDragging {
                            dragPosition = nil
                            lastHapticIndex = nil
                            lastSample = nil
                        }
                    }
                }
        }

        private func nearestIndex(_ pos: CGFloat) -> Int {
            min(max(Int(pos.rounded()), 0), sections.count - 1)
        }
    }

    /// iPad 分栏：侧边栏选页（图标徽标 + 状态提示），
    /// 详情列复用各页自带 NavigationStack；底部常驻连接状态卡。
    private var splitView: some View {
        NavigationSplitView(columnVisibility: $columnVisibility) {
            List(Section.allCases, selection: $selection) { section in
                HStack(spacing: 10) {
                    OrbitIconBadge(systemImage: section.systemImage,
                                   tint: section.tint)
                    VStack(alignment: .leading, spacing: 1) {
                        Text(section.title)
                        Text(section.subtitle)
                            .font(.caption)
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                    }
                    Spacer()
                    if section == .home, vpn.isOn {
                        OrbitStatusDot(color: OrbitTheme.success,
                                       pulsing: vpn.status != .connected)
                    }
                    if section == .logs, failedCount > 0 {
                        Text("\(failedCount)")
                            .font(.caption2.monospacedDigit().weight(.bold))
                            .foregroundStyle(.white)
                            .padding(.horizontal, 6)
                            .padding(.vertical, 2)
                            .background(Capsule().fill(OrbitTheme.danger))
                    }
                }
                .padding(.vertical, 2)
                .frame(minHeight: OrbitButtonMetrics.iconHitSize)
                .tag(section)
            }
            .listStyle(.sidebar)
            .navigationTitle("Orbit")
            .safeAreaInset(edge: .bottom) {
                sidebarStatusCard
            }
        } detail: {
            page(for: selection ?? .home)
        }
    }

    /// 侧边栏底部连接状态卡（平涂信息卡，不上玻璃：
    /// 它不可点按，玻璃只留可交互的功能层）。
    private var sidebarStatusCard: some View {
        HStack(spacing: 10) {
            OrbitStatusDot(color: vpn.isOn ? OrbitTheme.success : .secondary,
                           pulsing: vpn.isOn && vpn.status != .connected)
            VStack(alignment: .leading, spacing: 2) {
                Text(vpn.statusText)
                    .font(.subheadline.weight(.semibold))
                Text(state.currentNodeName)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
            }
            Spacer()
            if vpn.isOn {
                LatencyPill(ms: state.currentLatency).equatable()
            }
        }
        .padding(12)
        .orbitCard(tint: vpn.isOn ? OrbitTheme.success.opacity(0.3) : nil)
        .padding(.horizontal, 12)
        .padding(.bottom, 10)
        .accessibilityElement(children: .combine)
        .accessibilityLabel("连接状态 \(vpn.statusText)，预计出口 \(state.currentNodeName)")
    }

    @ViewBuilder
    private func page(for section: Section) -> some View {
        switch section {
        case .home: HomeView()
        case .proxy: ProxyListView()
        case .logs: ToolsView()
        case .profile: ProfileView()
        case .settings: SettingsView()
        }
    }
}

extension Notification.Name {
    /// 首页当前节点卡点按：切到策略 Tab（iPhone TabView 与
    /// iPad 侧边栏共用 selection，一处处理两处生效）。
    static let orbitSelectProxyTab =
        Notification.Name("orbit.selectProxyTab")
    /// 首页快捷行「日志本」：切到工具 Tab。
    static let orbitSelectToolsTab =
        Notification.Name("orbit.selectToolsTab")
}
