import SwiftUI

/// 工具一级页（学 Surge 工具页）：只做观察与诊断的目录，
/// 每行一个入口、入口名 = 目标页标题，不在一级页堆数据。
/// 行语言与配置/设置一级目录一致：图标徽标 + 标题 + 一句
/// 副标题，整行命中高 44，行内不用玻璃。
struct ToolsView: View {
    var body: some View {
        NavigationStack {
            List {
                Section {
                    // 请求与日志同一页分段，目录只分一次。
                    NavigationLink { LogView(embedded: true) } label: {
                        toolLabel("请求与日志",
                                  subtitle: "请求记录与运行日志，页内切换",
                                  systemImage: "arrow.up.arrow.down.circle",
                                  tint: .orange)
                    }
                    NavigationLink { PacketCaptureView() } label: {
                        toolLabel("实时流量与抓包",
                                  subtitle: "TUN 逐包速率、逐流统计与 pcap 抓包导出",
                                  systemImage: "waveform.path.ecg",
                                  tint: .red)
                    }
                } header: {
                    OrbitSectionHeader(title: "观察", systemImage: "eye", tint: .orange)
                }
                Section {
                    NavigationLink { DiagnosticsView() } label: {
                        toolLabel("诊断",
                                  subtitle: "一键诊断、路由与规则工具",
                                  systemImage: "stethoscope",
                                  tint: .teal)
                    }
                } header: {
                    // 分区名不与行入口重名（旧版分区与行都叫
                    // 「诊断」，一级目录读起来像重复入口）。
                    OrbitSectionHeader(title: "排查", systemImage: "stethoscope", tint: .teal)
                }
            }
            .orbitListStyle(accent: .orange)
            .navigationTitle("工具")
        }
    }

    private func toolLabel(_ title: String, subtitle: String,
                           systemImage: String, tint: Color) -> some View {
        OrbitDirectoryRow(title: title, subtitle: subtitle,
                          systemImage: systemImage, tint: tint)
    }
}
