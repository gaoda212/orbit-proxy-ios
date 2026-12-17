import SwiftUI
import CryptoKit

/// 设置页：MITM CA 导出（原有功能）、数据管理、远程资源、关于与限制说明。
struct SettingsView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @State private var latencyMode: LatencyMode = SharedConfig.latencyMode()
    @State private var geoIPStatus: String? = SharedConfig.geoIPStatus()
    @State private var outboundMode: String = SharedConfig.outboundMode()
    /// Tunnel 已发布的 MITM CA 证书（DER）；nil 表示尚未生成。
    @State private var caDER: Data?
    @State private var showClearTrafficConfirm = false
    @State private var showClearLatencyConfirm = false

    private var appVersion: String {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        return "\(version ?? "0.1.0") (\(build ?? "1"))"
    }

    var body: some View {
        NavigationStack {
            List {
                connectionSection
                mitmSection
                dataSection
                resourcesSection
                aboutSection
                limitsSection
            }
            .navigationTitle("设置")
            .onAppear {
                caDER = SharedConfig.loadMITMCACertificateDER()
                latencyMode = SharedConfig.latencyMode()
                geoIPStatus = SharedConfig.geoIPStatus()
                outboundMode = SharedConfig.outboundMode()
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
                Label("按需连接（On Demand）", systemImage: "bolt.horizontal")
            }
            Picker(selection: $latencyMode) {
                ForEach(LatencyMode.allCases, id: \.self) { mode in
                    Text(mode.displayName).tag(mode)
                }
            } label: {
                Label("测速模式", systemImage: "speedometer")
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
                Label("出站模式", systemImage: "arrow.triangle.branch")
            }
            .onChange(of: outboundMode) { mode in
                SharedConfig.saveOutboundMode(mode)
                state.log("出站模式切换为 \(mode)（运行中的隧道需重启连接生效）")
            }
            if let geoIPStatus {
                Label(geoIPStatus, systemImage: "globe")
                    .font(.footnote)
                    .foregroundStyle(.orange)
            }
        } header: {
            Text("连接与测速")
        } footer: {
            Text("按需连接开启后，系统会在网络变化时按规则自动拉起隧道，"
                 + "手动断开后也可能被重新拉起，关闭开关即可停用。"
                 + "测速模式：TCP 握手快但测不出代理认证故障；"
                 + "经代理 HTTP 向策略组 url=（默认 generate_204）发请求测全程，"
                 + "url-test/fallback 与手动测速共用此选择，"
                 + "https 测试地址经代理无法测速请用 http 地址。")
        }
    }

    // MARK: - MITM CA

    private var mitmSection: some View {
        Section {
            HStack {
                Label("MITM", systemImage: "lock.shield")
                Spacer()
                Text(state.profile.mitm.enabled
                     ? "已启用 · \(state.profile.mitm.hostnames.count) 个域名"
                     : "未启用")
                    .font(.subheadline)
                    .foregroundStyle(.secondary)
            }
            if state.profile.mitm.enabled, !state.profile.mitm.hostnames.isEmpty {
                ForEach(state.profile.mitm.hostnames, id: \.self) { hostname in
                    Text(hostname)
                        .font(.footnote.monospaced())
                        .foregroundStyle(.secondary)
                }
            }
            if state.profile.mitm.options["ca-p12"] != nil {
                LabeledContent("CA 来源", value: "配置导入（ca-p12）")
                Text("导入失败时自动回退本地自签 CA 并记日志；"
                     + "请确保设备已安装并信任导入的 CA。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            if let caDER {
                LabeledContent("CA 状态", value: "已生成")
                Text("SHA-256 指纹：\(Self.fingerprint(caDER))")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
                if let fileURL = Self.writeCAFile(caDER) {
                    ShareLink(item: fileURL) {
                        Label("导出 CA 证书（.cer）", systemImage: "square.and.arrow.up")
                    }
                }
                Text("导出后在「文件」中点开证书安装描述文件（设置 > 通用 > VPN 与设备管理），"
                     + "再到「设置 > 通用 > 关于本机 > 证书信任设置」开启完全信任。"
                     + "未开启信任前 MITM 域名的 HTTPS 会被拒绝；证书固定的 App 仍会拒绝，属预期。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                LabeledContent("CA 状态", value: "尚未生成")
                Text("在配置中启用 [MITM] 并开启一次连接后，CA 证书会在这里出现，"
                     + "届时可导出安装。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Button("刷新 CA 状态") { caDER = SharedConfig.loadMITMCACertificateDER() }
        } header: {
            Text("MITM CA 证书")
        } footer: {
            Text("CA 私钥只保存在 Keychain 中，这里导出的是公开证书。")
        }
    }

    // MARK: - 数据

    private var dataSection: some View {
        Section("数据") {
            LabeledContent("请求记录", value: "\(state.trafficRecords.count) 条")
            LabeledContent("累计流量",
                           value: "↑ \(formatBytes(state.totals.upload)) · ↓ \(formatBytes(state.totals.download))")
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
        }
    }

    // MARK: - 远程资源

    private var resourcesSection: some View {
        Section {
            ForEach(externalResources, id: \.self) { resource in
                Label(resource, systemImage: "link")
                    .font(.footnote)
                    .lineLimit(1)
            }
            Button {
                Task { await state.refreshResources() }
            } label: {
                HStack {
                    Label("刷新远程资源缓存", systemImage: "arrow.triangle.2.circlepath")
                    Spacer()
                    if state.isRefreshingResources { ProgressView() }
                }
            }
            .disabled(state.isRefreshingResources)
            if let at = state.lastResourceRefreshAt {
                LabeledContent("上次刷新",
                               value: at.formatted(date: .omitted, time: .standard))
                Text(state.resourceRefreshErrors.isEmpty
                     ? "全部成功"
                     : "\(state.resourceRefreshErrors.count) 个错误，详见「配置」页")
                    .font(.footnote)
                    .foregroundStyle(state.resourceRefreshErrors.isEmpty ? .green : .red)
            }
        } header: {
            Text("远程资源")
        } footer: {
            Text("规则集、域名集与策略订阅的手动刷新只更新缓存，运行中的隧道需重启连接后生效。")
        }
    }

    /// 外部资源清单（只显示主机与文件名，不展示完整链接防泄漏）。
    private var externalResources: [String] {
        var items: [String] = []
        for url in RemoteResources.remoteResourceURLs(profile: state.profile) {
            items.append(Self.resourceLabel(url))
        }
        for script in state.profile.scripts {
            if let path = script.scriptPath,
               path.hasPrefix("http://") || path.hasPrefix("https://") {
                items.append("脚本 \(script.name)：\(Self.resourceLabel(path))")
            }
        }
        if let geo = state.profile.general["geoip-db-url"] {
            items.append("GeoIP 库：\(Self.resourceLabel(geo))")
        }
        if let asn = state.profile.general["asn-db-url"] {
            items.append("ASN 库：\(Self.resourceLabel(asn))")
        }
        return items
    }

    private static func resourceLabel(_ urlString: String) -> String {
        guard let url = URL(string: urlString), let host = url.host else {
            return "本地文件"
        }
        let file = url.lastPathComponent
        return file.isEmpty ? host : "\(host)/…/\(file)"
    }

    // MARK: - 关于与限制

    private var aboutSection: some View {
        Section("关于") {
            LabeledContent("版本", value: appVersion)
            LabeledContent("节点 / 策略组 / 规则",
                           value: "\(state.profile.proxies.count) / \(state.profile.groups.count) / \(state.profile.rules.count)")
            Text("Orbit：Rust 核心 + Swift 薄壳的 iOS 代理，配置兼容 Surge 风格 profile。")
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    private var limitsSection: some View {
        Section("已知限制") {
            Text("TCP 以系统 HTTP/HTTPS 代理路径为主，UDP 已做 TUN 包级中继；"
                 + "不经系统代理的 TCP 与原生 IPv6 仍绕过/被丢弃，完整转发需 tun2socks 类内核。")
                .font(.footnote).foregroundStyle(.secondary)
            Text("测速默认 TCP 握手延迟，可在上方切换为经代理 HTTP（generate_204）全程延迟。")
                .font(.footnote).foregroundStyle(.secondary)
            Text("MITM 目前仅对直连节点解密，代理节点命中时回退透传。")
                .font(.footnote).foregroundStyle(.secondary)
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
