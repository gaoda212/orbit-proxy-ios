import SwiftUI

// MARK: - 外观个性化（学 AsteriskBOX 的种子色/玻璃表面思路，
// 只学设计组织，不搬代码/资产；落地为 Apple 语义色与材质）
//
// - 6 套种子色预设（蓝/紫/青/绿/橙/粉），存 App Group，
//   OrbitTheme.accent 读取当前预设，全 App accent 跟随；
//   根视图观察本 store，切换即时生效（带短过渡动画）。
// - 玻璃表面开关默认关：开启时信息卡改半透明材质、
//   页面背景改低对比渐变；关闭保持平涂克制风格。

enum OrbitAccentPreset: String, CaseIterable, Identifiable {
    case blue, purple, teal, green, orange, pink

    var id: String { rawValue }

    var title: String {
        switch self {
        case .blue: return "深空蓝"
        case .purple: return "紫"
        case .teal: return "青"
        case .green: return "绿"
        case .orange: return "橙"
        case .pink: return "粉"
        }
    }

    var color: Color {
        switch self {
        case .blue: return Color(red: 0.10, green: 0.32, blue: 0.92)
        case .purple: return Color(red: 0.45, green: 0.25, blue: 0.85)
        case .teal: return Color(red: 0.05, green: 0.60, blue: 0.62)
        case .green: return Color(red: 0.12, green: 0.62, blue: 0.32)
        case .orange: return Color(red: 0.92, green: 0.50, blue: 0.10)
        case .pink: return Color(red: 0.90, green: 0.32, blue: 0.55)
        }
    }
}

final class OrbitAppearanceStore: ObservableObject {
    static let shared = OrbitAppearanceStore()

    private static let presetKey = "orbit.appearance.accentPreset"
    private static let glassKey = "orbit.appearance.glassSurface"

    private var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConfig.appGroup)
    }

    @Published var preset: OrbitAccentPreset {
        didSet { defaults?.set(preset.rawValue, forKey: Self.presetKey) }
    }

    @Published var glassSurface: Bool {
        didSet { defaults?.set(glassSurface, forKey: Self.glassKey) }
    }

    private init() {
        let defaults = UserDefaults(suiteName: SharedConfig.appGroup)
        preset = OrbitAccentPreset(
            rawValue: defaults?.string(forKey: Self.presetKey) ?? "")
            ?? .blue
        glassSurface = defaults?.bool(forKey: Self.glassKey) ?? false
    }
}

/// 设置 > 外观与个性化：种子色预设 + 玻璃表面开关，
/// 保存即生效（store 发布变化，根视图重渲染）。
struct AppearanceSettingsView: View {
    @ObservedObject private var appearance = OrbitAppearanceStore.shared

    var body: some View {
        List {
            Section {
                LazyVGrid(
                    columns: [GridItem(.adaptive(minimum: 88),
                                        spacing: OrbitTheme.statGridSpacing)],
                    spacing: OrbitTheme.statGridSpacing) {
                    ForEach(OrbitAccentPreset.allCases) { preset in
                        Button {
                            withAnimation(.easeInOut(duration: 0.25)) {
                                appearance.preset = preset
                            }
                        } label: {
                            VStack(spacing: 8) {
                                Circle()
                                    .fill(preset.color)
                                    .frame(width: 36, height: 36)
                                    .overlay {
                                        if appearance.preset == preset {
                                            Image(systemName: "checkmark")
                                                .font(.subheadline
                                                    .weight(.bold))
                                                .foregroundStyle(.white)
                                        }
                                    }
                                Text(preset.title)
                                    .font(.subheadline)
                                    .foregroundStyle(.primary)
                            }
                            .frame(maxWidth: .infinity)
                            .padding(.vertical, 12)
                            .background {
                                RoundedRectangle(
                                    cornerRadius: OrbitTheme.innerRadius,
                                    style: .continuous)
                                    .fill(preset.color.opacity(
                                        appearance.preset == preset
                                            ? 0.14 : 0.06))
                            }
                            .overlay {
                                if appearance.preset == preset {
                                    RoundedRectangle(
                                        cornerRadius: OrbitTheme.innerRadius,
                                        style: .continuous)
                                        .strokeBorder(preset.color,
                                                      lineWidth: 1)
                                }
                            }
                            .contentShape(RoundedRectangle(
                                cornerRadius: OrbitTheme.innerRadius,
                                style: .continuous))
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel("主题色 \(preset.title)")
                        .accessibilityAddTraits(
                            appearance.preset == preset ? .isSelected : [])
                    }
                }
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            } header: {
                OrbitSectionHeader(title: "主题色",
                                   systemImage: "paintpalette.fill",
                                   tint: appearance.preset.color)
            } footer: {
                Text("全 App 主题色跟随所选种子色，切换立即生效。")
            }

            Section {
                Toggle(isOn: $appearance.glassSurface) {
                    OrbitIconLabel(title: "玻璃表面",
                                   systemImage: "square.stack.3d.up.fill",
                                   tint: appearance.preset.color)
                }
            } header: {
                OrbitSectionHeader(title: "表面",
                                   systemImage: "rectangle.on.rectangle",
                                   tint: appearance.preset.color)
            } footer: {
                Text("开启后信息卡改为半透明材质、页面背景带低对比渐变；关闭为平涂。默认关闭。")
            }

            Section {
                VStack(alignment: .leading, spacing: 6) {
                    Text("预览")
                        .font(.headline)
                    Text("主题色与表面效果会即时应用到全 App。")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                .frame(maxWidth: .infinity, alignment: .leading)
                .padding(OrbitTheme.cardPadding)
                .orbitCard(tint: appearance.preset.color)
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            }
        }
        .orbitListStyle()
        .navigationTitle("外观与个性化")
        .navigationBarTitleDisplayMode(.inline)
    }
}
