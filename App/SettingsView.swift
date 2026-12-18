import SwiftUI
import CryptoKit

/// 设置页（二级结构）：连接与测速、数据为本页直接操作；
/// MITM CA 证书、本地 API 与自动化、关于 Orbit 为 push 二级页，
/// 避免证书域名、限制说明等长内容把设置首页拉得过长。
/// 远程资源刷新不在此重复，规范入口为「配置 > 远程资源」。
struct SettingsView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @State private var latencyMode: LatencyMode = SharedConfig.latencyMode()
    @State private var geoIPStatus: String? = SharedConfig.geoIPStatus()
    @State private var outboundMode: String = SharedConfig.outboundMode()
    @State private var showClearTrafficConfirm = false
    @State private var showClearLatencyConfirm = false
    @State private var networkSnapshot = NetworkInfoProvider.shared.current()
    @State private var loglevel: String = "notify"
    @State private var showRejectErrorPage = true
    @State private var rpcMessage: String?

    private var appVersion: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        return "\(version ?? "0.1.0") (\(build ?? "1"))"
    }

    var body: some View {
        NavigationStack {
            List {
                connectionSection
                networkSection
                certificateAutomationSection
                dataSection
                aboutLinkSection
            }
            .orbitListStyle(accent: .gray)
            .navigationTitle("设置")
            .onAppear {
                latencyMode = SharedConfig.latencyMode()
                geoIPStatus = SharedConfig.geoIPStatus()
                outboundMode = SharedConfig.outboundMode()
                networkSnapshot = NetworkInfoProvider.shared.current()
                loglevel = state.profile.general["loglevel"]
                    ?? "notify"
                showRejectErrorPage = state.profile.general[
                    "show-error-page-for-reject"]?.lowercased()
                    != "false"
            }
            .confirmationDialog("清空请求日志与累计流量？",
                                isPresented: $showClearTrafficConfirm,
                                titleVisibility: .visible) {
                Button("清空", role: .destructive) { state.clearTraffic() }
                Button("取消", role: .cancel) {}
            }
            .confirmationDialog("清空延迟数据？",
                                isPresented: $showClearLatencyConfirm,
                                titleVisibility: .visible) {
                Button("清空", role: .destructive) { state.clearLatencies() }
                Button("取消", role: .cancel) {}
            }
        }
    }

    // MARK: - 连接与测速

    private var connectionSection: some View {
        Section {
            Toggle(isOn: Binding(
                get: { vpn.onDemandEnabled },
                set: { enabled in
                    Task { await vpn.setOnDemandEnabled(enabled) }
                })) {
                OrbitIconLabel(title: "按需连接（On Demand）",
                               systemImage: "bolt.horizontal.fill", tint: .orange)
            }
            Picker(selection: $latencyMode) {
                ForEach(LatencyMode.allCases, id: \.self) { mode in
                    Text(mode.displayName).tag(mode)
                }
            } label: {
                OrbitIconLabel(title: "测速模式", systemImage: "speedometer",
                               tint: .teal)
            }
            .onChange(of: latencyMode) { mode in
                SharedConfig.saveLatencyMode(mode)
                state.log("测速模式切换为\(mode.displayName)")
            }
            Picker(selection: $outboundMode) {
                Text("按规则").tag("rule")
                Text("全部直连").tag("direct")
                Text("全局代理").tag("global-proxy")
            } label: {
                OrbitIconLabel(title: "出站模式",
                               systemImage: "arrow.triangle.branch",
                               tint: OrbitTheme.accent)
            }
            .onChange(of: outboundMode) { mode in
                SharedConfig.saveOutboundMode(mode)
                state.log("出站模式切换为 \(mode)（运行中的隧道需重启连接生效）")
            }
            if let geoIPStatus {
                HStack(alignment: .top, spacing: 8) {
                    Image(systemName: "globe")
                        .foregroundStyle(OrbitTheme.warning)
                    Text(geoIPStatus)
                        .font(.footnote)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(10)
                .background(RoundedRectangle(cornerRadius: 12, style: .continuous)
                    .fill(OrbitTheme.warning.opacity(0.10)))
            }
        } header: {
            OrbitSectionHeader(title: "连接与测速",
                               systemImage: "bolt.horizontal.fill", tint: .orange)
        } footer: {
            Text("按需连接开启后，系统会在网络变化时按规则自动拉起隧道，"
                 + "手动断开后也可能被重新拉起，关闭开关即可停用。"
                 + "测速模式：TCP 握手快但测不出代理认证故障；"
                 + "经代理 HTTP 向策略组 url=（默认 generate_204）发请求测全程，"
                 + "url-test/fallback 与手动测速共用此选择，"
                 + "https 测试地址经代理无法测速请用 http 地址。")
        }
    }

    // MARK: - 当前网络与诊断

    private var networkSection: some View {
        Section {
            LabeledContent {
                Text(networkSnapshot.ssid ?? "未取得")
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "当前 SSID",
                               systemImage: "wifi", tint: .blue)
            }
            LabeledContent {
                Text(networkSnapshot.bssid ?? "未取得")
                    .foregroundStyle(.secondary).monospaced()
            } label: {
                OrbitIconLabel(title: "BSSID",
                               systemImage: "antenna.radiowaves.left.and.right",
                               tint: .blue)
            }
            LabeledContent {
                Text(networkSnapshot.networkType ?? "未知")
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "网络类型",
                               systemImage: "network", tint: .teal)
            }
            Button {
                NetworkInfoProvider.shared.refresh(force: true)
                DispatchQueue.main.asyncAfter(
                    deadline: .now() + 0.6) {
                    networkSnapshot = NetworkInfoProvider.shared
                        .current()
                }
            } label: {
                Label("刷新网络信息", systemImage: "arrow.clockwise")
            }
            Picker(selection: $loglevel) {
                Text("详细（verbose）").tag("verbose")
                Text("通知（notify）").tag("notify")
                Text("信息（info）").tag("info")
                Text("警告（warning）").tag("warning")
                Text("仅错误（error）").tag("error")
            } label: {
                OrbitIconLabel(title: "日志级别",
                               systemImage: "list.bullet.rectangle",
                               tint: .gray)
            }
            .onChange(of: loglevel) { value in
                if let error = state.setGeneralValue(
                    key: "loglevel", value: value) {
                    rpcMessage = error
                } else {
                    OrbitLog.applyLoglevel(
                        general: ["loglevel": value])
                    rpcMessage = "日志级别已设为 \(value)"
                        + "（运行中的隧道热重载后生效）"
                }
            }
            Toggle(isOn: $showRejectErrorPage) {
                OrbitIconLabel(title: "REJECT 显示错误页",
                               systemImage: "hand.raised.fill",
                               tint: .red)
            }
            .onChange(of: showRejectErrorPage) { value in
                if let error = state.setGeneralValue(
                    key: "show-error-page-for-reject",
                    value: value ? "true" : "false") {
                    rpcMessage = error
                }
            }
            Button {
                Task { rpcMessage = await state.flushTunnelDNS() }
            } label: {
                Label("刷新隧道 DNS 缓存",
                      systemImage: "arrow.triangle.2.circlepath")
            }
            Button {
                Task {
                    rpcMessage = await state.reloadTunnelProfile()
                }
            } label: {
                Label("重载配置到运行中的隧道",
                      systemImage: "arrow.down.doc")
            }
            if let rpcMessage {
                Text(rpcMessage)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            OrbitSectionHeader(title: "当前网络与诊断",
                               systemImage: "wifi", tint: .blue)
        } footer: {
            Text("SSID/BSSID 经 NEHotspotNetwork 获取，用于 subnet "
                 + "策略组、[SSID Setting] 与脚本 $network。"
                 + "取得条件：App 需 Access Wi-Fi Information "
                 + "entitlement（须在 Apple Developer 后台为 App ID "
                 + "开启并重新签发描述文件，仅改 entitlements "
                 + "文件会导致安装失败，故默认未内置），且满足"
                 + "精确位置授权 / 已配置当前 Wi-Fi / VPN 已安装"
                 + "任一。当前\(NetworkInfoProvider.locationAuthorizationDescription)。"
                 + "未取得时 SSID 条件不命中、其余功能不受影响。"
                 + "DNS 刷新/配置重载经 App Group 跨进程 RPC "
                 + "作用于运行中的隧道。")
        }
    }

    // MARK: - 数据

    private var dataSection: some View {
        Section {
            NavigationLink {
                DiagnosticsView()
            } label: {
                OrbitIconLabel(title: "诊断与实时视图",
                               systemImage: "waveform.path.ecg",
                               tint: .teal)
            }
            NavigationLink {
                BackupSettingsView()
            } label: {
                OrbitIconLabel(title: "备份与恢复",
                               systemImage: "externaldrive.fill.badge.timemachine",
                               tint: .indigo)
            }
            NavigationLink {
                QRImportView()
            } label: {
                OrbitIconLabel(title: "扫码导入",
                               systemImage: "qrcode.viewfinder",
                               tint: .purple)
            }
            LabeledContent {
                Text("\(state.trafficRecords.count) 条")
                    .foregroundStyle(.secondary).monospacedDigit()
            } label: {
                OrbitIconLabel(title: "请求记录",
                               systemImage: "arrow.up.arrow.down.circle",
                               tint: .orange)
            }
            LabeledContent {
                Text("↑ \(formatBytes(state.totals.upload)) · ↓ \(formatBytes(state.totals.download))")
                    .foregroundStyle(.secondary).monospacedDigit()
            } label: {
                OrbitIconLabel(title: "累计流量", systemImage: "chart.bar.fill",
                               tint: OrbitTheme.download)
            }
            Button(role: .destructive) {
                showClearTrafficConfirm = true
            } label: {
                Label("清空请求日志与累计流量", systemImage: "trash")
            }
            .disabled(state.trafficRecords.isEmpty
                      && state.totals.upload == 0 && state.totals.download == 0)

            if let at = state.lastLatencyTestAt {
                LabeledContent("上次测速",
                               value: at.formatted(date: .abbreviated, time: .standard))
            }
            Button(role: .destructive) {
                showClearLatencyConfirm = true
            } label: {
                Label("清空延迟数据", systemImage: "trash")
            }
            .disabled(state.latencies.isEmpty)
        } header: {
            OrbitSectionHeader(title: "数据", systemImage: "externaldrive.fill",
                               tint: .blue)
        }
    }

    // MARK: - 证书与自动化（二级页入口）

    private var certificateAutomationSection: some View {
        Section {
            NavigationLink {
                MITMSettingsView()
            } label: {
                HStack {
                    OrbitIconLabel(title: "MITM CA 证书",
                                   systemImage: "lock.shield",
                                   tint: OrbitTheme.accent)
                    Spacer()
                    Text(state.profile.mitm.enabled
                         ? "已启用 · \(state.profile.mitm.hostnames.count) 个域名"
                         : "未启用")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(state.profile.mitm.enabled
                                         ? OrbitTheme.success : .secondary)
                }
            }
            NavigationLink {
                AutomationSettingsView()
            } label: {
                HStack {
                    OrbitIconLabel(title: "本地 API 与自动化",
                                   systemImage: "terminal", tint: .indigo)
                    Spacer()
                    Text(state.profile.general["http-api"] == nil
                         ? "未配置" : "已配置")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(state.profile.general["http-api"] == nil
                                         ? .secondary : OrbitTheme.success)
                }
            }
        } header: {
            OrbitSectionHeader(title: "证书与自动化",
                               systemImage: "lock.shield",
                               tint: OrbitTheme.accent)
        }
    }

    private var aboutLinkSection: some View {
        Section {
            NavigationLink {
                AboutView(version: appVersion)
            } label: {
                HStack {
                    OrbitIconLabel(title: "关于 Orbit",
                                   systemImage: "info.circle.fill", tint: .gray)
                    Spacer()
                    Text(appVersion)
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
            }
        }
    }
}

/// MITM CA 证书二级页：状态、域名、指纹与导出（原设置页内嵌段落）。
struct MITMSettingsView: View {
    @EnvironmentObject var state: AppState
    /// Tunnel 已发布的 MITM CA 证书（DER）；nil 表示尚未生成。
    @State private var caDER: Data?

    var body: some View {
        List {
            mitmSection
            Section {
                NavigationLink {
                    MITMEditorView()
                } label: {
                    OrbitIconLabel(title: "编辑 MITM 开关与域名",
                                   systemImage: "pencil",
                                   tint: .purple)
                }
            }
        }
        .orbitListStyle(accent: OrbitTheme.accent)
        .navigationTitle("MITM CA 证书")
        .onAppear { caDER = SharedConfig.loadMITMCACertificateDER() }
    }

    // MARK: - MITM CA

    private var mitmSection: some View {
        Section {
            HStack {
                OrbitIconLabel(title: "MITM", systemImage: "lock.shield",
                               tint: OrbitTheme.accent)
                Spacer()
                Text(state.profile.mitm.enabled
                     ? "已启用 · \(state.profile.mitm.hostnames.count) 个域名"
                     : "未启用")
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(state.profile.mitm.enabled
                                     ? OrbitTheme.success : .secondary)
                    .padding(.horizontal, 8)
                    .padding(.vertical, 3)
                    .background(Capsule().fill(
                        (state.profile.mitm.enabled ? OrbitTheme.success
                                                    : Color.secondary)
                            .opacity(0.12)))
            }
            if state.profile.mitm.enabled, !state.profile.mitm.hostnames.isEmpty {
                ForEach(state.profile.mitm.hostnames, id: \.self) { hostname in
                    HStack(spacing: 8) {
                        Circle().fill(Color.secondary.opacity(0.5))
                            .frame(width: 5, height: 5)
                        Text(hostname)
                            .font(.footnote.monospaced())
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    }
                    .padding(.leading, 38)
                }
            }
            if state.profile.mitm.options["ca-p12"] != nil {
                LabeledContent("CA 来源", value: "配置导入（ca-p12）")
                Text("导入失败时自动回退本地自签 CA 并记日志；"
                     + "请确保设备已安装并信任导入的 CA。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            if let caDER {
                HStack {
                    Text("CA 状态")
                    Spacer()
                    Label("已生成", systemImage: "checkmark.circle.fill")
                        .font(.subheadline.weight(.medium))
                        .foregroundStyle(OrbitTheme.success)
                }
                Text("SHA-256 指纹：\(Self.fingerprint(caDER))")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineSpacing(2)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(cornerRadius: 10,
                                                 style: .continuous)
                        .fill(Color.secondary.opacity(0.08)))
                    .textSelection(.enabled)
                if let fileURL = Self.writeCAFile(caDER) {
                    ShareLink(item: fileURL) {
                        OrbitIconLabel(title: "导出 CA 证书（.cer）",
                                       systemImage: "square.and.arrow.up",
                                       tint: OrbitTheme.success)
                    }
                }
                Text("导出后在「文件」中点开证书安装描述文件（设置 > 通用 > VPN 与设备管理），"
                     + "再到「设置 > 通用 > 关于本机 > 证书信任设置」开启完全信任。"
                     + "未开启信任前 MITM 域名的 HTTPS 会被拒绝；证书固定的 App 仍会拒绝，属预期。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                HStack {
                    Text("CA 状态")
                    Spacer()
                    Text("尚未生成")
                        .font(.subheadline)
                        .foregroundStyle(.secondary)
                }
                Text("在配置中启用 [MITM] 并开启一次连接后，CA 证书会在这里出现，"
                     + "届时可导出安装。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Button {
                caDER = SharedConfig.loadMITMCACertificateDER()
            } label: {
                OrbitIconLabel(title: "刷新 CA 状态",
                               systemImage: "arrow.clockwise", tint: .blue)
            }
        } header: {
            OrbitSectionHeader(title: "MITM CA 证书",
                               systemImage: "lock.shield",
                               tint: OrbitTheme.accent)
        } footer: {
            Text("CA 私钥只保存在 Keychain 中，这里导出的是公开证书。")
        }
    }

    private static func fingerprint(_ der: Data) -> String {
        SHA256.hash(data: der)
            .map { String(format: "%02X", $0) }.joined(separator: ":")
    }

    /// 把 DER 写到临时目录供 ShareLink 导出（.cer 为 iOS 可识别的证书扩展名）。
    private static func writeCAFile(_ der: Data) -> URL? {
        let url = FileManager.default.temporaryDirectory
            .appendingPathComponent("Orbit-MITM-CA.cer")
        do {
            try der.write(to: url, options: .atomic)
            return url
        } catch {
            return nil
        }
    }
}

/// 关于二级页：版本、配置规模与已知限制。
struct AboutView: View {
    @EnvironmentObject var state: AppState
    let version: String

    var body: some View {
        List {
            aboutSection
            dataSourcesSection
            limitsSection
        }
        .orbitListStyle(accent: .gray)
        .navigationTitle("关于 Orbit")
    }

    // MARK: - 关于与限制

    private var aboutSection: some View {
        Section {
            HStack(spacing: 14) {
                OrbitIconBadge(systemImage: "globe",
                               tint: OrbitTheme.accent, size: 48)
                VStack(alignment: .leading, spacing: 3) {
                    Text("Orbit").font(.headline)
                    Text("版本 \(version)")
                        .font(.subheadline.monospacedDigit())
                        .foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.vertical, 4)
            .accessibilityElement(children: .combine)
            LabeledContent("节点 / 策略组 / 规则",
                           value: "\(state.profile.proxies.count) / \(state.profile.groups.count) / \(state.profile.rules.count)")
            Text("Orbit：Rust 核心 + Swift 薄壳的 iOS 代理，配置兼容 Surge 风格 profile。")
                .font(.footnote).foregroundStyle(.secondary)
        } header: {
            OrbitSectionHeader(title: "关于", systemImage: "info.circle.fill",
                               tint: .gray)
        }
    }

    /// 内置数据署名（CC BY 4.0 等许可证要求，见
    /// Resources/Data/LICENSES.md，随数据打包）。
    private var dataSourcesSection: some View {
        Section {
            LabeledContent("GeoIP / ASN 库",
                           value: BundledData.url(for: .geoIPCountry) != nil
                               ? "DB-IP Lite（内置）" : "未打包")
            Text("IP Geolocation by DB-IP (db-ip.com)，"
                 + "licensed under CC BY 4.0。")
                .font(.footnote).foregroundStyle(.secondary)
            Text("域名名单：v2fly/domain-list-community（MIT）、"
                 + "felixonmars/dnsmasq-china-list（WTFPL）。")
                .font(.footnote).foregroundStyle(.secondary)
        } header: {
            OrbitSectionHeader(title: "内置数据",
                               systemImage: "cylinder.split.1x2",
                               tint: .gray)
        }
    }

    private var limitsSection: some View {
        Section {
            Text("TCP 以系统 HTTP/HTTPS 代理路径为主，UDP 已做 TUN 包级中继；"
                 + "不经系统代理的 TCP 与原生 IPv6 仍绕过/被丢弃，完整转发需 tun2socks 类内核。")
                .font(.footnote).foregroundStyle(.secondary)
            Text("测速默认 TCP 握手延迟，可在「设置 > 连接与测速」切换为经代理 HTTP（generate_204）全程延迟。")
                .font(.footnote).foregroundStyle(.secondary)
            Text("MITM 目前仅对直连节点解密，代理节点命中时回退透传。")
                .font(.footnote).foregroundStyle(.secondary)
        } header: {
            OrbitSectionHeader(title: "已知限制",
                               systemImage: "exclamationmark.triangle.fill",
                               tint: OrbitTheme.warning)
        }
    }

}

/// 本地 API 与自动化二级页：Local API 状态（不展示 key）、
/// 小组件与快捷指令说明。API 服务由 Tunnel 在连接时按 [General] http-api 启动，
/// 本页只读展示配置状态，不直接启停服务。
struct AutomationSettingsView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager

    /// 解析 http-api 的 host:port 部分（key 永不展示）；nil 为未配置/无效。
    private var apiEndpoint: String? {
        guard let raw = state.profile.general["http-api"]?
            .trimmingCharacters(in: .whitespaces), !raw.isEmpty else {
            return nil
        }
        let hostPort = raw.split(separator: "@").last.map(String.init) ?? raw
        let parts = hostPort.split(separator: ":")
        guard parts.count == 2, UInt16(parts[1]) != nil else { return nil }
        return hostPort
    }

    private var apiConfigured: Bool {
        state.profile.general["http-api"] != nil
    }

    var body: some View {
        List {
            localAPISection
            widgetSection
            shortcutsSection
        }
        .orbitListStyle(accent: .indigo)
        .navigationTitle("本地 API 与自动化")
    }

    private var localAPISection: some View {
        Section {
            HStack {
                OrbitIconLabel(title: "本地 HTTP API",
                               systemImage: "terminal", tint: .indigo)
                Spacer()
                Text(apiEndpoint != nil ? "已配置" : (apiConfigured ? "格式无效" : "未配置"))
                    .font(.caption.weight(.semibold))
                    .foregroundStyle(apiEndpoint != nil
                                     ? OrbitTheme.success
                                     : (apiConfigured ? OrbitTheme.danger
                                                      : .secondary))
            }
            if let apiEndpoint {
                LabeledContent("监听地址", value: apiEndpoint)
                LabeledContent("运行状态",
                               value: vpn.isOn ? "隧道运行中（随连接启动）"
                                               : "未连接（连接后启动）")
                Text("请求需带 X-Key 头（配置了 key 时）；key 不在此展示，"
                     + "见「配置 > 配置内容 > 通用参数」中的掩码或配置原文。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                Text("在配置 [General] 段添加 http-api = <key>@127.0.0.1:<端口> 后启用，"
                     + "例如 http-api = mykey@127.0.0.1:6171。仅监听回环地址，"
                     + "隧道连接期间可用，断开后自动停止。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("可用端点")
                    .font(.subheadline.weight(.medium))
                ForEach(Self.endpoints, id: \.self) { endpoint in
                    Text(endpoint)
                        .font(.caption.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            .padding(.vertical, 2)
        } header: {
            OrbitSectionHeader(title: "本地 API（http-api）",
                               systemImage: "terminal", tint: .indigo)
        }
    }

    private static let endpoints = [
        "GET  /v1/profiles/current",
        "GET  /v1/policy_groups",
        "POST /v1/policy_groups/select",
        "GET/POST /v1/outbound",
        "GET  /v1/traffic",
        "GET  /v1/requests/recent",
        "POST /v1/dns/flush",
        "GET/POST /v1/modules",
    ]

    private var widgetSection: some View {
        Section {
            HStack(spacing: 10) {
                OrbitIconBadge(systemImage: "rectangle.3.group.fill",
                               tint: .pink, size: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text("Orbit 小组件")
                        .font(.subheadline.weight(.medium))
                    Text("显示连接状态与累计上行 / 下行流量（小 / 中尺寸）。")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.vertical, 2)
            Text("添加方式：长按主屏幕空白处 > 左上「+」> 搜索 Orbit > 选择尺寸添加。"
                 + "数据来自 App Group 共享存储，约每 15 分钟刷新一次，"
                 + "连接状态变化后可能有短暂延迟。")
                .font(.footnote).foregroundStyle(.secondary)
        } header: {
            OrbitSectionHeader(title: "小组件（Widget）",
                               systemImage: "rectangle.3.group.fill",
                               tint: .pink)
        }
    }

    private var shortcutsSection: some View {
        Section {
            HStack(spacing: 10) {
                OrbitIconBadge(systemImage: "bolt.fill",
                               tint: .orange, size: 30)
                VStack(alignment: .leading, spacing: 2) {
                    Text("快捷指令")
                        .font(.subheadline.weight(.medium))
                    Text("「开关 Orbit」连接 / 断开 VPN；「Orbit 状态」查询状态与流量。")
                        .font(.caption).foregroundStyle(.secondary)
                }
                Spacer()
            }
            .padding(.vertical, 2)
            Text("在「快捷指令」App 中搜索 Orbit 即可添加，也可对 Siri 说"
                 + "「开关 Orbit」「Orbit 状态」。首次使用前请先在 App 内连接一次，"
                 + "以创建 VPN 配置。")
                .font(.footnote).foregroundStyle(.secondary)
        } header: {
            OrbitSectionHeader(title: "快捷指令与 Siri",
                               systemImage: "bolt.fill", tint: .orange)
        }
    }
}
