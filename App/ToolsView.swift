import SwiftUI

/// 工具一级页（学 Surge Utilities 的分组逻辑，
/// 只学组织与层级，不搬代码/图标资产）：
/// 两组目录——「当前会话」放实时观察与诊断，
/// 「已保存数据」放落盘的会话/统计/日志/时间线。
/// 每行彩色圆角图标徽标（OrbitDirectoryRow 全 App
/// 唯一目录语言）+ 标题 + 一句副标题，入口名 =
/// 目标页标题，chevron 由 NavigationLink 系统提供，
/// 一级页不堆数据。
struct ToolsView: View {
    var body: some View {
        NavigationStack {
            List {
                Section {
                    NavigationLink { ZeroConfigToolboxView() } label: {
                        toolLabel("零配置工具箱",
                                  subtitle: "没连 VPN 也能诊断、测速、查 DNS",
                                  systemImage: "wrench.and.screwdriver.fill",
                                  tint: .orange)
                    }
                    NavigationLink { TroubleshootView() } label: {
                        toolLabel("故障排查",
                                  subtitle: "按症状查：连不上、某 App 不通…",
                                  systemImage: "cross.case.fill",
                                  tint: .red)
                    }
                    NavigationLink { RuleEvalStatsView() } label: {
                        toolLabel("规则评估统计",
                                  subtitle: "哪条规则命中最多、失败多少",
                                  systemImage: "chart.bar.doc.horizontal",
                                  tint: .indigo)
                    }
                    NavigationLink { MITMSafetyView() } label: {
                        toolLabel("MITM 安全",
                                  subtitle: "只解密白名单，敏感类默认排除",
                                  systemImage: "lock.shield.fill",
                                  tint: .purple)
                    }
                } header: {
                    OrbitSectionHeader(title: "先来这里",
                                       systemImage: "sparkles",
                                       tint: .orange)
                }
                Section {
                    NavigationLink {
                        LogView(initialSegment: 0,
                                embedded: true,
                                title: "最近请求")
                    } label: {
                        toolLabel("最近请求",
                                  subtitle: "刚访问了什么、走了哪个节点",
                                  systemImage: "list.bullet.rectangle.fill",
                                  tint: .orange)
                    }
                    NavigationLink { DNSCacheView() } label: {
                        toolLabel("DNS 缓存",
                                  subtitle: "缓存计数、清空与最近解析",
                                  systemImage: "tray.full.fill",
                                  tint: .teal)
                    }
                    NavigationLink {
                        PacketCaptureView()
                    } label: {
                        toolLabel("实时统计",
                                  subtitle: "实时流量和抓包",
                                  systemImage: "waveform.path.ecg",
                                  tint: .red)
                    }
                    NavigationLink {
                        DiagnosticsView()
                    } label: {
                        toolLabel("网络诊断",
                                  subtitle: "连不上时先来这里查原因",
                                  systemImage: "stethoscope",
                                  tint: .pink)
                    }
                    NavigationLink { EventsView() } label: {
                        toolLabel("事件",
                                  subtitle: "隧道事件与日志警告/错误",
                                  systemImage: "exclamationmark.bubble.fill",
                                  tint: .purple)
                    }
                    NavigationLink {
                        RealTimeSpeedView()
                    } label: {
                        toolLabel("实时速度",
                                  subtitle: "上下行大字速度与近 60 秒曲线",
                                  systemImage: "speedometer",
                                  tint: .pink)
                    }
                    NavigationLink {
                        TemporaryRulesEditorView()
                    } label: {
                        toolLabel("临时规则",
                                  subtitle: "1 分钟–24 小时，到期自动失效",
                                  systemImage: "pin.fill",
                                  tint: .purple)
                    }
                    NavigationLink { TerminalView() } label: {
                        toolLabel("终端",
                                  subtitle: "ping / dns / route 命令式诊断",
                                  systemImage: "terminal.fill",
                                  tint: .indigo)
                    }
                } header: {
                    OrbitSectionHeader(title: "当前会话",
                                       systemImage: "bolt.fill",
                                       tint: .orange)
                }
                Section {
                    NavigationLink {
                        HTTPCaptureSessionsView()
                    } label: {
                        toolLabel("HTTP 抓包会话",
                                  subtitle: "保存的请求记录快照",
                                  systemImage: "tray.and.arrow.down.fill",
                                  tint: .teal)
                    }
                    NavigationLink {
                        PacketCaptureSessionsView()
                    } label: {
                        toolLabel("数据包抓包会话",
                                  subtitle: "保存的 pcap 文件，可分享",
                                  systemImage: "archivebox.fill",
                                  tint: .purple)
                    }
                    NavigationLink {
                        TrafficStatisticsView()
                    } label: {
                        toolLabel("流量统计",
                                  subtitle: "累计流量与按策略/主机聚合",
                                  systemImage: "chart.bar.fill",
                                  tint: .orange)
                    }
                    NavigationLink {
                        LogView(initialSegment: 1,
                                embedded: true,
                                title: "日志本")
                    } label: {
                        toolLabel("日志本",
                                  subtitle: "出错时导出发给开发者",
                                  systemImage: "book.fill",
                                  tint: .blue)
                    }
                    NavigationLink {
                        WifiTimelineView()
                    } label: {
                        toolLabel("Wi-Fi 时间线",
                                  subtitle: "SSID 与网络类型变化记录",
                                  systemImage: "clock.arrow.circlepath",
                                  tint: .green)
                    }
                } header: {
                    OrbitSectionHeader(title: "已保存数据",
                                       systemImage: "tray.full.fill",
                                       tint: .blue)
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
