import SwiftUI

// MARK: - iOS 26 Liquid Glass（液态玻璃）统一封装
//
// 设计原则：
// 1. 系统原生组件（TabView 标签栏、NavigationStack 导航栏、toolbar、
//    sheet、searchable、List/Form、Menu、Picker 等）不做任何自绘仿玻璃处理，
//    只要用 iOS 26 SDK（Xcode 26+）编译，系统会自动套用 Liquid Glass；
//    用旧 SDK 编译或运行在旧系统上时则保持原有原生外观。
// 2. 只有自定义的「功能层」元素才显式调用 iOS 26 的 glassEffect /
//    GlassEffectContainer / .buttonStyle(.glass)：电源钮、出站模式
//    分段、工具栏「+」/图标钮、整行主/次按钮。信息卡、磁贴、
//    延迟胶囊、空状态图标等不可点按或成排出现的一律平涂
//    （见 UIHelpers 的 orbitCard），不逐个上玻璃——每块玻璃都
//    是一次背景模糊合成，成排出现是滑动掉帧主因。全部新 API
//    收敛在本文件，调用处不散落 #available。
// 3. 低版本（iOS 16–25）回退到 ultraThinMaterial + 细描边，功能与布局不变。
//
// 编译开关（关键）：
// glassEffect 等符号只存在于 iOS 26 SDK，#available 只能做运行时兜底，
// 救不了旧 SDK 的编译期报错。因此本文件用编译条件隔离新 API：
//
//   #if !ORBIT_DISABLE_LIQUID_GLASS
//       && (ORBIT_LIQUID_GLASS || compiler(>=6.2))
//
// - compiler(>=6.2)：Xcode 26 起内置 Swift 6.2+ 编译器并自带 iOS 26 SDK，
//   所以在新 Xcode 上无需任何配置即自动启用真 Liquid Glass；
//   旧 Xcode（Swift < 6.2、无 iOS 26 SDK）则整段新 API 不参与编译，
//   默认构建必然可编译——这正是 CI 的 Xcode 版本未知时需要的安全默认。
// - ORBIT_LIQUID_GLASS：手动强制开启的编译标志（默认关）。
//   仅当确认使用 Xcode 26+（含 iOS 26 SDK）时才可开启，例如在
//   xcodebuild 命令后追加：
//     SWIFT_ACTIVE_COMPILATION_CONDITIONS='$(inherited) ORBIT_LIQUID_GLASS'
//   在旧 SDK 上开启它会导致 glassEffect 等符号找不到而编译失败。
// - ORBIT_DISABLE_LIQUID_GLASS：手动强制关闭（优先级最高），
//   即使在 Xcode 26+ 上也只编译材质回退实现，用于排查新 API 问题：
//     SWIFT_ACTIVE_COMPILATION_CONDITIONS='$(inherited) ORBIT_DISABLE_LIQUID_GLASS'
//
// deployment target 保持 iOS 16.0 不变：新 SDK 编译、旧系统运行时走
// #available(iOS 26, *) 的 else 分支（材质回退）。

#if !ORBIT_DISABLE_LIQUID_GLASS && (ORBIT_LIQUID_GLASS || compiler(>=6.2))
/// 组装 Glass 值：regular 变体 + 可选着色 + 可选交互形变。
/// 仅在含 iOS 26 SDK 的工具链下编译，且调用处已做 #available 检查。
@available(iOS 26, *)
private func liquidGlassValue(tint: Color?, interactive: Bool) -> Glass {
    var glass = Glass.regular
    if let tint {
        glass = glass.tint(tint)
    }
    if interactive {
        glass = glass.interactive()
    }
    return glass
}
#endif

extension View {

    /// 胶囊形液态玻璃（如模式分段控件）。低版本回退 ultraThinMaterial 胶囊。
    /// tintOpacity 只影响低版本回退的着色浓度（主按钮需浓到白字可读）。
    /// 应在 padding 等布局修饰之后调用，玻璃形状即为当前视图边界。
    @ViewBuilder
    func liquidGlassCapsule(tint: Color? = nil, interactive: Bool = false,
                            tintOpacity: Double = 0.14) -> some View {
        #if !ORBIT_DISABLE_LIQUID_GLASS && (ORBIT_LIQUID_GLASS || compiler(>=6.2))
        if #available(iOS 26, *) {
            glassEffect(liquidGlassValue(tint: tint, interactive: interactive), in: .capsule)
        } else {
            materialFallback(in: Capsule(), tint: tint, tintOpacity: tintOpacity)
        }
        #else
        materialFallback(in: Capsule(), tint: tint, tintOpacity: tintOpacity)
        #endif
    }

    /// 圆角矩形液态玻璃（如整行主/次按钮）。低版本回退 ultraThinMaterial。
    @ViewBuilder
    func liquidGlassRounded(cornerRadius: CGFloat = 20,
                            tint: Color? = nil,
                            interactive: Bool = false,
                            tintOpacity: Double = 0.10) -> some View {
        #if !ORBIT_DISABLE_LIQUID_GLASS && (ORBIT_LIQUID_GLASS || compiler(>=6.2))
        if #available(iOS 26, *) {
            glassEffect(liquidGlassValue(tint: tint, interactive: interactive),
                        in: .rect(cornerRadius: cornerRadius))
        } else {
            materialFallback(in: RoundedRectangle(cornerRadius: cornerRadius,
                                                     style: .continuous),
                             tint: tint, tintOpacity: tintOpacity)
        }
        #else
        materialFallback(in: RoundedRectangle(cornerRadius: cornerRadius,
                                               style: .continuous),
                         tint: tint, tintOpacity: tintOpacity)
        #endif
    }

    /// 圆形液态玻璃（如首页电源按钮）。
    /// 低版本回退为着色实心圆（tint 较浓，保证白色图标对比度）。
    @ViewBuilder
    func liquidGlassCircle(tint: Color? = nil, interactive: Bool = false) -> some View {
        #if !ORBIT_DISABLE_LIQUID_GLASS && (ORBIT_LIQUID_GLASS || compiler(>=6.2))
        if #available(iOS 26, *) {
            glassEffect(liquidGlassValue(tint: tint, interactive: interactive), in: .circle)
        } else {
            materialFallback(in: Circle(), tint: tint, tintOpacity: 0.85)
        }
        #else
        materialFallback(in: Circle(), tint: tint, tintOpacity: 0.85)
        #endif
    }

    /// 液态玻璃按钮样式：iOS 26 用 .glass / .glassProminent，
    /// 低版本回退 .bordered / .borderedProminent。只应套在 Button 上。
    @ViewBuilder
    func liquidGlassButtonStyle(prominent: Bool = false) -> some View {
        #if !ORBIT_DISABLE_LIQUID_GLASS && (ORBIT_LIQUID_GLASS || compiler(>=6.2))
        if #available(iOS 26, *) {
            if prominent {
                buttonStyle(.glassProminent)
            } else {
                buttonStyle(.glass)
            }
        } else if prominent {
            buttonStyle(.borderedProminent)
        } else {
            buttonStyle(.bordered)
        }
        #else
        if prominent {
            buttonStyle(.borderedProminent)
        } else {
            buttonStyle(.bordered)
        }
        #endif
    }

    /// 低版本材质回退：ultraThinMaterial 打底 + 可选着色层 + 细描边。
    /// 这是普通系统材质，不是仿玻璃贴图/渐变。
    private func materialFallback<S: Shape>(in shape: S,
                                            tint: Color?,
                                            tintOpacity: Double) -> some View {
        background {
            ZStack {
                shape.fill(.ultraThinMaterial)
                if let tint {
                    shape.fill(tint.opacity(tintOpacity))
                }
            }
        }
        .overlay {
            shape.stroke(Color.primary.opacity(0.10), lineWidth: 0.5)
        }
    }
}

/// 相邻多块玻璃的容器：iOS 26 用 GlassEffectContainer 让玻璃正确融合/形变，
/// 低版本直接渲染内容。spacing 为玻璃开始融合的间距阈值。
struct LiquidGlassContainer<Content: View>: View {
    let spacing: CGFloat?
    let content: Content

    init(spacing: CGFloat? = nil, @ViewBuilder content: () -> Content) {
        self.spacing = spacing
        self.content = content()
    }

    var body: some View {
        #if !ORBIT_DISABLE_LIQUID_GLASS && (ORBIT_LIQUID_GLASS || compiler(>=6.2))
        if #available(iOS 26, *) {
            GlassEffectContainer(spacing: spacing) {
                content
            }
        } else {
            content
        }
        #else
        content
        #endif
    }
}
