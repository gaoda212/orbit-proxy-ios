import SwiftUI

/// 添加配置的五种方式（配置页顶部大按钮 / 首页空状态
/// 共用同一入口）：订阅导入、扫码导入、URL 导入配置、
/// 从文件导入、新建配置。名称与目标页标题一致
/// （文件导入/新建配置为系统选择器/弹窗，无目标页）。
enum AddProfileAction {
    case subscription
    case qrScan
    case urlImport
    case fileImport
    case newProfile
}

/// 添加配置全屏页（学 AsteriskBOX 卡片流组织，只学布局
/// 层级、不搬 GPL 代码）：大标题 + 五张大圆角卡片纵向
/// 排列，图标徽标 + 标题 + 一句说明 + chevron，
/// 整卡可点、等高，不藏二级菜单。
struct AddProfileView: View {
    let onSelect: (AddProfileAction) -> Void
    @Environment(\.dismiss) private var dismiss

    private struct Option: Identifiable {
        let action: AddProfileAction
        let title: String
        let subtitle: String
        let systemImage: String
        let tint: Color
        var id: String { title }
    }

    private var options: [Option] {
        [
            Option(action: .subscription, title: "订阅导入",
                   subtitle: "粘贴订阅链接，拉取节点生成配置",
                   systemImage: "arrow.down.circle.fill", tint: .teal),
            Option(action: .qrScan, title: "扫码导入",
                   subtitle: "扫描二维码导入节点或订阅",
                   systemImage: "qrcode.viewfinder", tint: .purple),
            Option(action: .urlImport, title: "URL 导入配置",
                   subtitle: "拉取整份配置文本，覆盖当前配置",
                   systemImage: "link.circle.fill", tint: .indigo),
            Option(action: .fileImport, title: "从文件导入",
                   subtitle: "选择本地配置文件，覆盖当前配置",
                   systemImage: "folder.fill", tint: .blue),
            Option(action: .newProfile, title: "新建配置",
                   subtitle: "从空白开始，手动添加节点与规则",
                   systemImage: "doc.badge.plus", tint: OrbitTheme.accent),
        ]
    }

    var body: some View {
        NavigationStack {
            ScrollView {
                VStack(alignment: .leading,
                       spacing: OrbitTheme.pageSpacing) {
                    VStack(alignment: .leading, spacing: OrbitTheme.tightSpacing) {
                        Text("添加配置")
                            .font(.system(size: 28, weight: .bold))
                        Text("选一种方式把节点和规则带进来，之后在「策略」页切换节点。")
                            .font(.subheadline)
                            .foregroundStyle(.secondary)
                    }
                    ForEach(options) { option in
                        Button {
                            onSelect(option.action)
                            dismiss()
                        } label: {
                            HStack(spacing: 14) {
                                OrbitIconBadge(
                                    systemImage: option.systemImage,
                                    tint: option.tint, size: 48)
                                VStack(alignment: .leading, spacing: 3) {
                                    Text(option.title)
                                        .font(.headline)
                                        .foregroundStyle(.primary)
                                    Text(option.subtitle)
                                        .font(.subheadline)
                                        .foregroundStyle(.secondary)
                                        .multilineTextAlignment(.leading)
                                }
                                Spacer(minLength: 8)
                                Image(systemName: "chevron.right")
                                    .font(.system(size: 13,
                                                  weight: .semibold))
                                    .foregroundStyle(
                                        Color(uiColor: .tertiaryLabel))
                            }
                            .padding(OrbitTheme.pageMargin)
                            .frame(maxWidth: .infinity,
                                   minHeight: 76, alignment: .leading)
                            .contentShape(RoundedRectangle(
                                cornerRadius: OrbitTheme.heroRadius,
                                style: .continuous))
                            .orbitCard(radius: OrbitTheme.heroRadius)
                        }
                        .buttonStyle(.plain)
                        .accessibilityLabel(
                            "\(option.title)，\(option.subtitle)")
                    }
                    NavigationLink { TemplatePickerView() } label: {
                        HStack(spacing: 14) {
                            OrbitIconBadge(
                                systemImage: "doc.badge.plus",
                                tint: .teal, size: 48)
                            VStack(alignment: .leading, spacing: 3) {
                                Text("懒人模板").font(.headline)
                                    .foregroundStyle(.primary)
                                Text("一键生成可用配置：全直连抓包 / 规则分流 / 回内网")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 8)
                            Image(systemName: "chevron.right")
                                .foregroundStyle(.secondary)
                        }
                        .padding(OrbitTheme.pageMargin)
                        .frame(maxWidth: .infinity, minHeight: 76,
                               alignment: .leading)
                        .orbitCard(radius: OrbitTheme.heroRadius)
                    }
                    .buttonStyle(.plain)
                    NavigationLink { ImportValidateView() } label: {
                        HStack(spacing: 14) {
                            OrbitIconBadge(
                                systemImage: "doc.text.magnifyingglass",
                                tint: .indigo, size: 48)
                            VStack(alignment: .leading, spacing: 3) {
                                Text("导入前校验").font(.headline)
                                    .foregroundStyle(.primary)
                                Text("先查哪一行错，再导入")
                                    .font(.subheadline)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer(minLength: 8)
                            Image(systemName: "chevron.right")
                                .foregroundStyle(.secondary)
                        }
                        .padding(OrbitTheme.pageMargin)
                        .frame(maxWidth: .infinity, minHeight: 76,
                               alignment: .leading)
                        .orbitCard(radius: OrbitTheme.heroRadius)
                    }
                    .buttonStyle(.plain)
                }
                .padding(.horizontal, OrbitTheme.pageMargin)
                .padding(.top, 8)
                .padding(.bottom, 24)
                .frame(maxWidth: 640)
                .frame(maxWidth: .infinity)
            }
            .orbitPageBackground(accent: .blue)
            .navigationTitle("添加配置")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .topBarLeading) {
                    OrbitCloseButton { dismiss() }
                }
            }
        }
    }
}

/// 一级大按钮「添加配置」（配置页顶部 / 首页空状态共用）：
/// 主按钮档高 50、整行，入口名 = 目标页标题。
struct OrbitAddProfileButton: View {
    let action: () -> Void
    var body: some View {
        Button(action: action) {
            Label("添加配置", systemImage: "plus.circle.fill")
        }
        .orbitPrimaryButton()
        .accessibilityHint("打开订阅、扫码、URL、文件导入与新建配置")
    }
}
