import SwiftUI
import CryptoKit

/// 设置页：MITM CA 导出（原有功能）、数据管理、远程资源、关于与限制说明。
struct SettingsView: View {
    @EnvironmentObject var state: AppState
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
                mitmSection
                dataSection
                resourcesSection
                aboutSection
                limitsSection
            }
            .navigationTitle("设置")
            .onAppear { caDER = SharedConfig.loadMITMCACertificateDER() }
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

    // MARK: - 关于与限制

    private var aboutSection: some View {
        Section("关于") {
            LabeledContent("版本", value: appVersion)
            LabeledContent("节点 / 策略组 / 规则",
                           value: "\(state.profile.proxies.count) / \(state.profile.groups.count) / \(state.profile.rules.count)")
            Text("参照 Surge 通用形态自研的开源式实现，未使用 Surge 的商标、图标或专有代码。")
                .font(.footnote).foregroundStyle(.secondary)
        }
    }

    private var limitsSection: some View {
        Section("已知限制") {
            Text("TCP 以系统 HTTP/HTTPS 代理路径为主，UDP 已做 TUN 包级中继；"
                 + "不经系统代理的 TCP 与原生 IPv6 仍绕过/被丢弃，完整转发需 tun2socks 类内核。")
                .font(.footnote).foregroundStyle(.secondary)
            Text("测速为到节点的 TCP 握手延迟，非经代理到测试地址的 HTTP 延迟。")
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
            .appendingPathComponent("SurgeClone-MITM-CA.cer")
        do {
            try der.write(to: url, options: .atomic)
            return url
        } catch {
            return nil
        }
    }
}
