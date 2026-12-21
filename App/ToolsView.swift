import SwiftUI

/// 工具一级页（学 Surge 工具页）：只做观察与诊断的目录，
/// 每行一个入口、入口名 = 目标页标题，不在一级页堆数据。
struct ToolsView: View {
    var body: some View {
        NavigationStack {
            List {
                Section {
                    NavigationLink { LogView(embedded: true) } label: {
                        OrbitIconLabel(title: "请求记录",
                                       systemImage: "arrow.up.arrow.down.circle",
                                       tint: .orange)
                    }
                    NavigationLink { LogView(initialSegment: 1, embedded: true) } label: {
                        OrbitIconLabel(title: "运行日志",
                                       systemImage: "text.alignleft",
                                       tint: .gray)
                    }
                } header: {
                    OrbitSectionHeader(title: "观察", systemImage: "eye", tint: .orange)
                }
                Section {
                    NavigationLink { DiagnosticsView() } label: {
                        OrbitIconLabel(title: "诊断",
                                       systemImage: "stethoscope",
                                       tint: .teal)
                    }
                } header: {
                    OrbitSectionHeader(title: "诊断", systemImage: "stethoscope", tint: .teal)
                }
            }
            .orbitListStyle(accent: .orange)
            .navigationTitle("工具")
        }
    }
}
