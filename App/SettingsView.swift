import SwiftUI
import CryptoKit

/// 设置页只放系统项，顺序固定：连接偏好 > 证书与自动化 >
/// 数据 > 当前网络与维护 > 网络场景 > 关于。MITM CA 证书状态
/// 与导出直接摊在「证书与自动化」页内（不再多一层 push）；
/// 本地 API 与自动化、备份与恢复、关于 Orbit 为 push 二级页。
/// 请求记录/累计流量在「工具」；运行日志在顶部「常用」区直达
/// （反馈入口一级化），工具页「日志本」同页保留。
/// 诊断只有一个主入口（「工具 > 诊断」），远程资源刷新在
/// 「配置 > 远程资源」。扫码导入在「配置 > 导入导出」，MITM
/// 开关与域名编辑在「配置 > 内容编辑 > MITM」，此处不重复。
struct SettingsView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @State private var latencyMode: LatencyMode = SharedConfig.latencyMode()
    @State private var geoIPStatus: String? = SharedConfig.geoIPStatus()
    @State private var showClearLatencyConfirm = false
    @State private var networkSnapshot = NetworkInfoProvider.shared.current()
    @State private var loglevel: String = "notify"
    @State private var showRejectErrorPage = false
    @State private var rpcMessage: String?
    @State private var integritySummary = "未配置（只记录）"
    /// 出站模式（设置页一级直接切换，与首页同口径持久化）。
    @State private var outboundMode: OutboundMode =
        .normalized(SharedConfig.outboundMode())

    /// 版本号进程内不变，只查一次 Bundle。
    private static let cachedVersion: String = {
        let version = Bundle.main.object(forInfoDictionaryKey: "CFBundleShortVersionString") as? String
        let build = Bundle.main.object(forInfoDictionaryKey: "CFBundleVersion") as? String
        return "\(version ?? "1.0.10") (\(build ?? "11"))"
    }()

    private var appVersion: String { Self.cachedVersion }

    /// 行日期格式化缓存（.formatted() 每次 body 新建 FormatStyle）。
    private static let rowDateTimeFormatter: DateFormatter = {
        let f = DateFormatter()
        f.dateStyle = .medium
        f.timeStyle = .medium
        return f
    }()

    var body: some View {
        NavigationStack {
            List {
                // 一级页只做目录，顺序固定（与文件头口径一致）：
                // 连接与测速 > 证书与自动化 > 数据 >
                // 当前网络与维护 > 网络场景 > 关于。每行一个入口、
                // 入口名 = 目标页标题，行内不用玻璃。
                // 纯目录：六行同级、每行进一个二级页，
                // 不再混排分区标题与内嵌行（旧版连接/网络
                // 是目录行、证书/数据却直接摊开，分级不清）。
                Section {
                    VStack(alignment: .leading,
                           spacing: OrbitTheme.tightSpacing) {
                        Text("流量怎么走")
                            .font(.subheadline.weight(.semibold))
                        OutboundModeSegmented(
                            profile: state.profile,
                            mode: $outboundMode,
                            selections: state.selections,
                            explicitGroups:
                                state.explicitSelectionGroups)
                        Text("按规则分流、全部走代理，或全部直连。切换立即生效。")
                            .font(.caption)
                            .foregroundStyle(.secondary)
                    }
                    .padding(.vertical, OrbitTheme.tightSpacing)
                    hubLink("运行日志",
                            subtitle: "出错时导出发给我",
                            systemImage: "book.fill",
                            tint: .blue) {
                        LogView(initialSegment: 1,
                                embedded: true,
                                title: "运行日志")
                    }
                } header: {
                    OrbitSectionHeader(title: "常用",
                                       systemImage: "bolt.fill",
                                       tint: .orange)
                }
                Section {
                    hubLink("连接与测速", subtitle: "自动连接开关、测速方式",
                            systemImage: "bolt.horizontal.fill", tint: .orange) {
                        subpage("连接与测速") { connectionSection }
                    }
                    hubLink("外观与个性化",
                            subtitle: "换主题色、开关玻璃效果",
                            systemImage: "paintpalette.fill",
                            tint: OrbitTheme.accent) {
                        AppearanceSettingsView()
                    }
                    hubLink("证书与自动化",
                            subtitle: "解密证书、自动化接口",
                            systemImage: "lock.shield",
                            tint: OrbitTheme.accent,
                            status: state.profile.mitm.enabled
                                ? "MITM 已启用" : nil) {
                        subpage("证书与自动化") {
                            certificateAutomationSection
                        }
                    }
                    hubLink("数据", subtitle: "备份、恢复和清理数据",
                            systemImage: "externaldrive.fill", tint: .blue) {
                        subpage("数据") { dataSection }
                    }
                    hubLink("当前网络与维护",
                            subtitle: "当前 Wi-Fi、日志和连接维护",
                            systemImage: "wifi", tint: .blue) {
                        subpage("当前网络与维护") { networkSection }
                    }
                    hubLink("网络场景",
                            subtitle: "连不同 Wi-Fi 时自动换策略",
                            systemImage: "wifi.router", tint: .indigo,
                            status: networkSnapshot.ssid) {
                        NetworkScenarioView()
                    }
                    hubLink("关于 Orbit",
                            subtitle: "版本号和说明",
                            systemImage: "info.circle.fill", tint: .gray,
                            status: appVersion) {
                        AboutView(version: appVersion)
                    }
                }
            }
            .orbitListStyle(accent: .gray)
            .navigationTitle("设置")
            .onAppear {
                outboundMode = .normalized(SharedConfig.outboundMode())
                latencyMode = SharedConfig.latencyMode()
                geoIPStatus = SharedConfig.geoIPStatus()
                networkSnapshot = NetworkInfoProvider.shared.current()
                loglevel = state.profile.general["loglevel"]
                    ?? "notify"
                // 手册默认 false（运行时 LocalProxyServer
                // 同口径）：未配置显示关，显式 true 才开。
                showRejectErrorPage = state.profile.general[
                    "show-error-page-for-reject"]?.lowercased()
                    == "true"
                integritySummary = IntegrityGuard
                    .currentReport().verdict.summary
            }
            .onChange(of: outboundMode) { newMode in
                guard SharedConfig.outboundMode() != newMode.rawValue
                else { return }
                SharedConfig.saveOutboundMode(newMode.rawValue)
            }
            .confirmationDialog("清空延迟数据？",
                                isPresented: $showClearLatencyConfirm,
                                titleVisibility: .visible) {
                Button("清空", role: .destructive) { state.clearLatencies() }
                Button("取消", role: .cancel) {}
            }
        }
    }


    private func hubLink<Destination: View>(
        _ title: String, subtitle: String, systemImage: String,
        tint: Color, status: String? = nil,
        @ViewBuilder destination: () -> Destination
    ) -> some View {
        NavigationLink { destination() } label: {
            settingsEntryLabel(title, subtitle: subtitle,
                               systemImage: systemImage, tint: tint,
                               status: status)
        }
    }

    /// 一级目录行（与配置/工具同语言）：徽标 + 标题 +
    /// 副标题，整行命中高 44，状态值在右侧不挤压标题。
    private func settingsEntryLabel(_ title: String, subtitle: String,
                                    systemImage: String, tint: Color,
                                    status: String? = nil,
                                    statusTint: Color = .secondary) -> some View {
        OrbitDirectoryRow(title: title, subtitle: subtitle,
                          systemImage: systemImage, tint: tint,
                          status: status, statusTint: statusTint)
    }

    private func subpage<Content: View>(
        _ title: String, @ViewBuilder content: () -> Content
    ) -> some View {
        List { content() }
            .orbitListStyle(accent: .gray)
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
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
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            Picker(selection: $latencyMode) {
                ForEach(LatencyMode.allCases, id: \.self) { mode in
                    Text(mode.displayName).tag(mode)
                }
            } label: {
                OrbitIconLabel(title: "测速模式", systemImage: "speedometer",
                               tint: .teal)
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .onChange(of: latencyMode) { mode in
                // onAppear 同步已存值时不重复保存/记日志。
                guard SharedConfig.latencyMode() != mode else { return }
                SharedConfig.saveLatencyMode(mode)
                state.log("测速模式切换为\(mode.displayName)")
            }
            if let geoIPStatus {
                HStack(alignment: .top, spacing: OrbitTheme.inlineSpacing) {
                    Image(systemName: "globe")
                        .foregroundStyle(OrbitTheme.warning)
                    Text(geoIPStatus)
                        .font(.footnote)
                        .frame(maxWidth: .infinity, alignment: .leading)
                }
                .padding(10)
                .background(RoundedRectangle(cornerRadius: OrbitTheme.cardRadius, style: .continuous)
                    .fill(OrbitTheme.warning.opacity(0.10)))
            }
        } footer: {
            Text("按需连接开启后，系统会在网络变化时按规则自动拉起隧道，"
                 + "手动断开后也可能被重新拉起，关闭开关即可停用。"
                 + "只在指定 Wi-Fi/域名自动连接的细则"
                 + "（on-demand-ssid / on-demand-domain）"
                 + "在「设置 > 网络场景」编辑并应用。"
                 + "测速模式：TCP 握手快但测不出代理认证故障；"
                 + "经代理 HTTP 向策略组 url=（默认 generate_204）发请求测全程，"
                 + "url-test/fallback 与手动测速共用此选择，"
                 + "https 测试地址经代理无法测速请用 http 地址。")
        }
    }

    // MARK: - 当前网络与维护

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
                    .lineLimit(1)
                    .settingsActionRow()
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
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .onChange(of: loglevel) { value in
                // onAppear 把配置值同步进 @State 也会触发此处：
                // 与配置现值相同则跳过，避免每次进设置页都
                // 写一遍配置（解析 + 落盘 + 留快照）。
                guard state.profile.general["loglevel"]?.lowercased()
                        != value else { return }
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
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .onChange(of: showRejectErrorPage) { value in
                // 同上：onAppear 同步不回写配置。
                guard (state.profile.general[
                        "show-error-page-for-reject"]?.lowercased()
                        == "true") != value else { return }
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
                    .lineLimit(1)
                    .settingsActionRow()
            }
            Button {
                Task {
                    rpcMessage = await state.reloadTunnelProfile()
                }
            } label: {
                Label("重载配置到运行中的隧道",
                      systemImage: "arrow.down.doc")
                    .lineLimit(1)
                    .settingsActionRow()
            }
            if let rpcMessage {
                Text(rpcMessage)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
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
                CaptureSettingsView()
            } label: {
                settingsEntryLabel(
                    "请求捕获过滤",
                    subtitle: "capture 过滤与 always-capture",
                    systemImage: "line.3.horizontal.decrease.circle",
                    tint: .orange)
            }
            NavigationLink {
                BackupSettingsView()
            } label: {
                settingsEntryLabel(
                    "备份与恢复", subtitle: "导出与恢复配置备份",
                    systemImage: "externaldrive.fill.badge.timemachine",
                    tint: .indigo)
            }
            if let at = state.lastLatencyTestAt {
                LabeledContent("上次测速",
                               value: Self.rowDateTimeFormatter.string(from: at))
            }
            Button(role: .destructive) {
                showClearLatencyConfirm = true
            } label: {
                Label("清空延迟数据", systemImage: "trash")
                    .lineLimit(1)
                    .settingsActionRow()
            }
            .disabled(state.latencies.isEmpty)
        } footer: {
            Text("请求记录、运行日志与累计流量（含清空）在「工具」页；"
                 + "出站模式在首页切换；诊断在「工具 > 诊断」。")
        }
    }

    // MARK: - 证书与自动化（二级页内容）

    /// MITM CA 证书状态/指纹/导出直接摊在本页
    /// 首段，不再 push 第三层；本地 API 与防破解
    /// 仍为目录行（入口名 = 目标页标题）。
    @ViewBuilder
    private var certificateAutomationSection: some View {
        MITMCertificateSection()
        Section {
            NavigationLink {
                AutomationSettingsView()
            } label: {
                settingsEntryLabel(
                    "本地 API 与自动化",
                    subtitle: "本地 HTTP API、小组件、快捷指令",
                    systemImage: "terminal", tint: .indigo,
                    status: state.profile.general["http-api"] == nil
                        ? "未配置" : "已配置",
                    statusTint: state.profile.general["http-api"] == nil
                        ? .secondary : OrbitTheme.success)
            }
            NavigationLink {
                IntegritySettingsView()
            } label: {
                settingsEntryLabel(
                    "完整性与防破解", subtitle: "签名白名单与环境检测",
                    systemImage: "checkmark.shield",
                    tint: OrbitTheme.accent,
                    status: integritySummary,
                    statusTint: integritySummary.hasPrefix("不匹配")
                        || integritySummary.hasPrefix("白名单")
                        ? OrbitTheme.warning : .secondary)
            }
        }
    }
}

/// 请求捕获过滤设置：与 LocalAPI /v1/capture/filters
/// 同一组 App Group 键，隧道记录路径消费
/// （CaptureFilterSettings 语义）。规则参数
/// always-capture 命中的连接强制记录，不受此处
/// 过滤与 capture 总开关影响。
struct CaptureSettingsView: View {
    @Environment(\.dismiss) private var dismiss
    @State private var scope = "in-memory"
    @State private var type = "off"
    @State private var keywordsText = ""
    @State private var disabledText = ""
    @State private var pattern = ""
    @State private var message: String?
    @State private var loadedSnapshot = ""
    @State private var showDiscardConfirm = false

    private var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConstants.appGroup)
    }

    private var snapshot: String {
        [scope, type, keywordsText, disabledText, pattern]
            .joined(separator: "\u{1}")
    }
    private var isDirty: Bool {
        !loadedSnapshot.isEmpty && snapshot != loadedSnapshot
    }

    var body: some View {
        Form {
            Section {
                Picker("范围 scope", selection: $scope) {
                    Text("记录（in-memory）").tag("in-memory")
                    Text("不记录（off）").tag("off")
                }
                Picker("过滤类型 type", selection: $type) {
                    Text("全部记录（含 body）").tag("off")
                    Text("只记元数据（剥 body）")
                        .tag("metadata")
                    Text("关键词命中才记录").tag("keywords")
                    Text("正则命中才记录").tag("pattern")
                    Text("不记录").tag("none")
                }
            } header: {
                OrbitSectionHeader(
                    title: "捕获过滤",
                    systemImage:
                        "line.3.horizontal.decrease.circle",
                    tint: .orange)
            } footer: {
                Text("过滤作用于请求记录与累计流量；"
                     + "命中规则带 always-capture 参数的"
                     + "连接始终强制记录（含 body）。")
            }
            Section {
                TextField("关键词（逗号分隔）",
                          text: $keywordsText)
                    .autocorrectionDisabled()
                TextField("排除关键词（逗号分隔）",
                          text: $disabledText)
                    .autocorrectionDisabled()
                TextField("正则 pattern", text: $pattern)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.system(.footnote,
                                  design: .monospaced))
            } header: {
                OrbitSectionHeader(title: "匹配条件",
                                   systemImage: "text.magnifyingglass",
                                   tint: .teal)
            } footer: {
                Text("匹配对象为 主机 + 命中规则 + 策略，"
                     + "不分大小写；排除关键词优先于"
                     + "放行条件。")
            }
            Section {
                Button(isDirty ? "保存（有未保存修改）" : "保存") {
                    save()
                }.bold()
                if let message {
                    Text(message)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
        }
        .orbitListStyle(accent: .orange)
        .navigationTitle("请求捕获过滤")
        .navigationBarTitleDisplayMode(.inline)
        .navigationBarBackButtonHidden(isDirty)
        .toolbar {
            if isDirty {
                ToolbarItem(placement: .topBarLeading) {
                    Button {
                        showDiscardConfirm = true
                    } label: {
                        Label("数据", systemImage: "chevron.left")
                    }
                }
            }
        }
        .confirmationDialog(
            "放弃未保存修改？",
            isPresented: $showDiscardConfirm,
            titleVisibility: .visible) {
            Button("保存并返回") {
                save()
                if !isDirty { dismiss() }
            }
            Button("放弃修改", role: .destructive) { dismiss() }
            Button("继续编辑", role: .cancel) {}
        }
        .onAppear(perform: load)
    }

    private func load() {
        let settings = CaptureFilterSettings.load(
            defaults: defaults)
        scope = settings.scope == "off"
            || settings.scope == "none" ? "off" : "in-memory"
        type = ["off", "metadata", "keywords",
                "pattern", "none"].contains(
                    settings.type.lowercased())
            ? settings.type.lowercased() : "off"
        keywordsText = settings.keywords
            .joined(separator: ", ")
        disabledText = settings.disabledKeywords
            .joined(separator: ", ")
        pattern = settings.pattern
        loadedSnapshot = snapshot
    }

    private func save() {
        let trimmedPattern = pattern.trimmingCharacters(
            in: .whitespaces)
        if type == "pattern", !trimmedPattern.isEmpty,
           (try? NSRegularExpression(
               pattern: trimmedPattern)) == nil {
            message = "pattern 不是合法正则，未保存。"
            return
        }
        func list(_ text: String) -> [String] {
            Array(text.split(whereSeparator: {
                $0 == "," || $0 == "\n"
            }).map {
                $0.trimmingCharacters(in: .whitespaces)
            }.filter { !$0.isEmpty }.prefix(128))
        }
        defaults?.set(scope, forKey: "orbit.capture.scope")
        defaults?.set(type, forKey: "orbit.capture.type")
        defaults?.set(list(keywordsText),
                      forKey: "orbit.capture.keywords")
        defaults?.set(list(disabledText),
                      forKey:
                        "orbit.capture.disabledKeywords")
        defaults?.set(trimmedPattern,
                      forKey: "orbit.capture.pattern")
        loadedSnapshot = snapshot
        message = "已保存，运行中的隧道约 2 秒内生效。"
    }
}

/// 网络场景二级页：把按 Wi-Fi/网络类型生效的三件事
/// 收在一处——[SSID Setting]（suspend/DNS 覆盖）、
/// subnet 策略组（按条件选成员）、On Demand 细则
/// （on-demand-ssid / on-demand-domain）。此前三者
/// 分散在配置内容编辑、策略页与通用参数里，设置页
/// 只能看当前 SSID、改不了也看不到当前命中什么；
/// 且通用参数里改了 on-demand 细则不会重写系统
/// On Demand 规则，要等下次开关按需连接或手动连接
/// 才生效。本页保存细则后立即重应用系统规则。
/// 入口名 = 本页标题「网络场景」；页内跳转入口同样
/// 与目标页标题一致（「SSID 策略」「选节点」）。
struct NetworkScenarioView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @State private var snapshot = NetworkInfoProvider.shared.current()
    @State private var onDemandSSIDText = ""
    @State private var onDemandDomainText = ""
    @State private var message: String?
    @State private var saving = false

    private var subnetGroups: [ProxyGroup] {
        state.profile.groups.filter { $0.kind == .subnet }
    }

    /// 当前网络命中的 [SSID Setting] 参数（与隧道同
    /// 口径 Profile.ssidSettingParameters）；展示排序
    /// 固定，避免字典序每次刷新跳动。
    private var matchedParameters: [(key: String, value: String)] {
        state.profile.ssidSettingParameters(
            ssid: snapshot.ssid, bssid: snapshot.bssid,
            networkType: snapshot.networkType,
            router: snapshot.primaryRouter)
            .sorted { $0.key < $1.key }
            .map { (key: $0.key, value: $0.value) }
    }

    private var suspended: Bool {
        state.profile.isSuspended(
            ssid: snapshot.ssid, bssid: snapshot.bssid,
            networkType: snapshot.networkType,
            router: snapshot.primaryRouter)
    }

    /// subnet 组在当前网络下会选中的条件与成员，优先级
    /// 与 RuleEngine.resolve 的 subnet 分支一致：
    /// SSID > BSSID > TYPE > default > 第一个成员。
    /// 仅作预览展示，实际选路仍由隧道内 RuleEngine 做。
    static func subnetChoice(
        group: ProxyGroup, ssid: String?, bssid: String?,
        networkType: String?
    ) -> (condition: String, member: String) {
        if let ssid {
            for (condition, member) in group.conditions
            where condition.uppercased()
                == "SSID:" + ssid.uppercased() {
                return (condition, member)
            }
        }
        if let bssid {
            let normalized = RuleEngine.normalizeBSSID(bssid)
            for (condition, member) in group.conditions
            where condition.uppercased().hasPrefix("BSSID:")
                && RuleEngine.normalizeBSSID(
                    String(condition.dropFirst(6))) == normalized {
                return (condition, member)
            }
        }
        if let networkType {
            for (condition, member) in group.conditions
            where condition.uppercased()
                == "TYPE:" + networkType.uppercased() {
                return (condition, member)
            }
        }
        for (condition, member) in group.conditions
        where condition.lowercased() == "default" {
            return (condition, member)
        }
        return ("（无条件命中）", group.members.first ?? "REJECT")
    }

    /// on-demand-ssid / on-demand-domain 的逗号列表解析
    /// （与 VPNManager.applyOnDemandRules 同口径）。
    static func parseOnDemandList(_ text: String) -> [String] {
        OnDemandPlan.parseList(text)
    }

    /// 域名细则的基本校验：dnsSearchDomainMatch 要的是
    /// 裸域名，带 scheme/路径/空格的写法系统不会命中，
    /// 保存前拦下说明，而不是存进去静默不生效。
    static func isValidOnDemandDomain(_ domain: String) -> Bool {
        OnDemandPlan.isValidDomain(domain)
    }

    var body: some View {
        List {
            currentNetworkSection
            matchedSection
            editEntriesSection
            onDemandSection
        }
        .orbitListStyle(accent: .indigo)
        .navigationTitle("网络场景")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear {
            snapshot = NetworkInfoProvider.shared.current()
            onDemandSSIDText =
                state.profile.general["on-demand-ssid"] ?? ""
            onDemandDomainText =
                state.profile.general["on-demand-domain"] ?? ""
        }
    }

    private var currentNetworkSection: some View {
        Section {
            LabeledContent {
                Text(snapshot.ssid ?? "未取得")
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "当前 SSID",
                               systemImage: "wifi", tint: .blue)
            }
            LabeledContent {
                Text(snapshot.bssid ?? "未取得")
                    .foregroundStyle(.secondary).monospaced()
            } label: {
                OrbitIconLabel(
                    title: "BSSID",
                    systemImage: "antenna.radiowaves.left.and.right",
                    tint: .blue)
            }
            LabeledContent {
                Text(snapshot.networkType ?? "未知")
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "网络类型",
                               systemImage: "network", tint: .teal)
            }
            Button {
                NetworkInfoProvider.shared.refresh(force: true)
                DispatchQueue.main.asyncAfter(
                    deadline: .now() + 0.6) {
                    snapshot = NetworkInfoProvider.shared.current()
                }
            } label: {
                Label("刷新网络信息", systemImage: "arrow.clockwise")
                    .lineLimit(1)
                    .settingsActionRow()
            }
        } header: {
            OrbitSectionHeader(title: "当前网络",
                               systemImage: "wifi", tint: .blue)
        } footer: {
            Text("SSID/BSSID 取得条件见「设置 > 当前网络与维护」"
                 + "页脚说明。未取得时 SSID/BSSID 条件不命中，"
                 + "TYPE 与 default 条件仍可用。")
        }
    }

    private var matchedSection: some View {
        Section {
            if suspended {
                HStack(spacing: OrbitTheme.inlineSpacing) {
                    Image(systemName: "pause.circle.fill")
                        .foregroundStyle(OrbitTheme.warning)
                    Text("当前网络命中 suspend=true：整体直连，"
                         + "不经代理节点")
                        .font(.footnote)
                }
            }
            if matchedParameters.isEmpty {
                Text("当前网络未命中任何 [SSID Setting] 参数。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(Array(matchedParameters.enumerated()),
                        id: \.offset) { _, item in
                    LabeledContent(item.key, value: item.value)
                        .font(.footnote)
                }
            }
            if subnetGroups.isEmpty {
                Text("配置中没有 subnet 策略组。")
                    .font(.footnote).foregroundStyle(.secondary)
            } else {
                ForEach(subnetGroups) { group in
                    let choice = Self.subnetChoice(
                        group: group, ssid: snapshot.ssid,
                        bssid: snapshot.bssid,
                        networkType: snapshot.networkType)
                    LabeledContent {
                        Text("\(choice.condition) → \(choice.member)")
                            .foregroundStyle(.secondary)
                            .lineLimit(1)
                            .truncationMode(.middle)
                    } label: {
                        Text(group.name).lineLimit(1)
                    }
                    .font(.footnote)
                }
            }
        } header: {
            OrbitSectionHeader(title: "当前命中预览",
                               systemImage: "scope", tint: .indigo)
        } footer: {
            Text("subnet 预览优先级 SSID > BSSID > TYPE > "
                 + "default，与隧道选路一致。suspend 与 subnet "
                 + "按每次决策的当前网络实时生效；[SSID Setting] "
                 + "的 DNS 覆盖在隧道启动时应用，切网后需重启"
                 + "连接才换 DNS。同一网络多条 [SSID Setting] "
                 + "同时命中时参数合并顺序不确定，建议每网络"
                 + "只写一条。")
        }
    }

    private var editEntriesSection: some View {
        Section {
            NavigationLink {
                SectionEntriesView(
                    title: "SSID 策略", section: "SSID Setting",
                    systemImage: "wifi", tint: .blue,
                    example: "SSID:HomeWiFi cellular-fallback=wifi-assist",
                    footer: "按网络覆盖参数：SSID:<名> / BSSID:<地址> / TYPE:CELLULAR 后接 suspend=true、dns-server=… 等；cellular-fallback=wifi-assist 为该 SSID 下 Wi-Fi 不佳时蜂窝辅助、=hybrid 始终并用、=off 关闭（仅新建 TCP 与 DNS）。裸 SSID 名旧写法亦可。iOS 取 SSID 受限，见设置页说明。",
                    allowToggle: false, allowReorder: false)
            } label: {
                OrbitDirectoryRow(
                    title: "SSID 策略",
                    subtitle: "[SSID Setting] 按网络覆盖参数",
                    systemImage: "wifi", tint: .blue,
                    count: state.profile.ssidSettings.count)
            }
            NavigationLink {
                ProxyListView(embedded: true, title: "选节点")
            } label: {
                OrbitDirectoryRow(
                    title: "选节点",
                    subtitle: "编辑 subnet 策略组与节点",
                    systemImage: "arrow.triangle.branch",
                    tint: .indigo, count: subnetGroups.count)
            }
        } header: {
            OrbitSectionHeader(title: "编辑",
                               systemImage: "square.and.pencil",
                               tint: .indigo)
        }
    }

    private var onDemandSection: some View {
        Section {
            Toggle(isOn: Binding(
                get: { vpn.onDemandEnabled },
                set: { enabled in
                    Task { await vpn.setOnDemandEnabled(enabled) }
                })) {
                OrbitIconLabel(title: "按需连接（On Demand）",
                               systemImage: "bolt.horizontal.fill",
                               tint: .orange)
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            TextField("只在这些 Wi-Fi 自动连接（逗号分隔，可空）",
                      text: $onDemandSSIDText)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
            TextField("域名命中时自动连接（逗号分隔，可空）",
                      text: $onDemandDomainText)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .keyboardType(.URL)
            Button {
                saveOnDemandDetails()
            } label: {
                Label(saving ? "保存中…" : "保存细则并应用",
                      systemImage: "checkmark.circle")
                    .lineLimit(1)
                    .settingsActionRow()
            }
            .disabled(saving)
            if let message {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            OrbitSectionHeader(title: "按需连接细则",
                               systemImage: "bolt.horizontal.fill",
                               tint: .orange)
        } footer: {
            Text("细则存入 [General] 的 on-demand-ssid / "
                 + "on-demand-domain，按需连接已开启时保存后"
                 + "立即重写系统 "
                 + "On Demand 规则（在通用参数里改的细则，"
                 + "回本页保存一次或重开按需连接开关才应用）。"
                 + "配置了 SSID 时：命中 SSID 的 Wi-Fi 自动"
                 + "连接、其它 Wi-Fi 自动断开，蜂窝仅靠域名"
                 + "规则拉起；两者都空时任意接口自动连接。"
                 + "SSID 含逗号时无法用此列表表达。")
        }
    }

    private func saveOnDemandDetails() {
        let ssids = Self.parseOnDemandList(onDemandSSIDText)
        let domains = Self.parseOnDemandList(onDemandDomainText)
        if let invalid = domains.first(where: {
            !Self.isValidOnDemandDomain($0)
        }) {
            message = "域名细则「\(invalid)」无效：请填裸域名"
                + "（如 example.com），不要带 https:// 或路径。"
            return
        }
        // 先写配置（空 = 删除该键），再以当前开关状态
        // 重应用：setOnDemandEnabled 会重读 [General]
        // 细则并把规则保存到系统，不必先关再开。
        if let error = state.setGeneralValue(
            key: "on-demand-ssid",
            value: ssids.isEmpty
                ? nil : ssids.joined(separator: ",")) {
            message = error
            return
        }
        if let error = state.setGeneralValue(
            key: "on-demand-domain",
            value: domains.isEmpty
                ? nil : domains.joined(separator: ",")) {
            message = error
            return
        }
        // 已开启才重应用系统规则；未开启时不为存细则
        // 去安装 VPN 配置（可能弹系统授权），开启开关时
        // setOnDemandEnabled 会按最新细则写入规则。
        guard vpn.onDemandEnabled else {
            message = "细则已保存；开启按需连接后按此规则自动连接。"
            return
        }
        saving = true
        Task {
            await vpn.setOnDemandEnabled(true)
            message = "细则已保存并应用到系统 On Demand 规则。"
            saving = false
        }
    }
}

/// MITM CA 证书段：状态、域名、指纹与导出，
/// 直接摊在「设置 > 证书与自动化」页内首段
/// （原为再 push 一层的 MITMSettingsView，
/// 证书是高频查看/导出项，减少一层）。
struct MITMCertificateSection: View {
    @EnvironmentObject var state: AppState
    /// Tunnel 已发布的 MITM CA 证书（DER）；nil 表示尚未生成。
    @State private var caDER: Data?
    /// 指纹与导出文件在刷新时算一次：旧实现 body 内每次
    /// 求值都做 SHA-256 并把 .cer 写一遍临时文件，
    /// 主线程 IO 随每次发布重复执行。
    @State private var caFingerprint: String?
    @State private var caFileURL: URL?
    /// MITM 域名列表分页上限（域名可达数百）。
    @State private var hostnameRenderLimit = OrbitListPaging.nodePageSize

    private func refreshCA() {
        caDER = SharedConfig.loadMITMCACertificateDER()
        caFingerprint = caDER.map(Self.fingerprint)
        caFileURL = caDER.flatMap(Self.writeCAFile)
    }

    var body: some View {
        // onAppear 挂段内首行而非 Section 本身：
        // 给 Section 加 modifier 可能破坏 List
        // 对分段的识别。
        mitmSection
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
            .onAppear { refreshCA() }
            if state.profile.mitm.enabled, !state.profile.mitm.hostnames.isEmpty {
                ForEach(Array(state.profile.mitm.hostnames.prefix(
                    OrbitListPaging.visibleCount(
                        limit: hostnameRenderLimit,
                        total: state.profile.mitm.hostnames.count))),
                        id: \.self) { hostname in
                    HStack(spacing: OrbitTheme.inlineSpacing) {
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
                if hostnameRenderLimit
                    < state.profile.mitm.hostnames.count {
                    OrbitShowMoreButton(
                        shown: min(hostnameRenderLimit,
                                   state.profile.mitm.hostnames.count),
                        total: state.profile.mitm.hostnames.count) {
                        hostnameRenderLimit =
                            OrbitListPaging.expandedLimit(
                                current: hostnameRenderLimit,
                                total: state.profile.mitm.hostnames.count)
                    }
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
                Text("SHA-256 指纹：\(caFingerprint ?? "")")
                    .font(.caption2.monospaced())
                    .foregroundStyle(.secondary)
                    .lineSpacing(2)
                    .padding(10)
                    .frame(maxWidth: .infinity, alignment: .leading)
                    .background(RoundedRectangle(
                        cornerRadius: OrbitButtonMetrics.cornerRadius,
                        style: .continuous)
                        .fill(Color.secondary.opacity(0.08)))
                    .textSelection(.enabled)
                if let fileURL = caFileURL {
                    ShareLink(item: fileURL) {
                        OrbitIconLabel(title: "导出 CA 证书（.cer）",
                                       systemImage: "square.and.arrow.up",
                                       tint: OrbitTheme.success)
                            .settingsActionRow()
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
                refreshCA()
            } label: {
                OrbitIconLabel(title: "刷新 CA 状态",
                               systemImage: "arrow.clockwise", tint: .blue)
                    .settingsActionRow()
            }
        } header: {
            OrbitSectionHeader(title: "MITM CA 证书",
                               systemImage: "lock.shield",
                               tint: OrbitTheme.accent)
        } footer: {
            Text("CA 私钥只保存在 Keychain 中，这里导出的是公开证书。"
                 + "MITM 开关与域名在「配置 > 内容编辑 > MITM」"
                 + "编辑；此处只管证书。")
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
    /// 是否打包进程内不变，查一次缓存（body 不再查文件系统）。
    private static let geoIPBundled =
        BundledData.url(for: .geoIPCountry) != nil

    private var dataSourcesSection: some View {
        Section {
            LabeledContent("GeoIP / ASN 库",
                           value: Self.geoIPBundled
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
            Text("TCP 走系统 HTTP/HTTPS 代理与 Rust tun2socks TUN 内核"
                 + "（[General] tun2socks=false 可关，关后不经系统代理的 TCP 被丢弃）；"
                 + "UDP 做 TUN 包级中继。Snell v6 三 mode 与 ShadowQUIC JLS "
                 + "已与官方服务端实测互通；真机吞吐/耗电/内存仍待实测。")
                .font(.footnote).foregroundStyle(.secondary)
            Text("测速默认 TCP 握手延迟，可在「设置 > 连接与测速」切换为经代理 HTTP（generate_204）全程延迟。")
                .font(.footnote).foregroundStyle(.secondary)
            Text("MITM 对代理节点命中时会解密后经代理再加密上行（未真机验证）；QUIC/HTTP3 不解密，靠 block-quic 迫使回退 TCP。")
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
        // 与 Tunnel LocalAPIServer.parse 同口径：仅回环、
        // 端口 1...65535（0.0.0.0/端口 0 显示格式无效）。
        guard parts.count == 2,
              ["127.0.0.1", "localhost"]
                .contains(String(parts[0]).lowercased()),
              let port = UInt16(parts[1]), port > 0
        else { return nil }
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
                     + "见「配置 > 内容编辑 > 通用参数」中的掩码或配置原文。")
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
        "GET  /v1/profiles/current · /v1/profiles/sections",
        "GET  /v1/policies · /v1/policy_groups",
        "POST /v1/policy_groups/select · /v1/policies/test",
        "GET/POST /v1/outbound",
        "GET  /v1/traffic · /v1/traffic/speed",
        "GET  /v1/requests/recent · /v1/requests/active",
        "GET  /v1/dns · POST /v1/dns/flush",
        "GET/POST /v1/modules · /v1/features/<name>",
        "POST /v1/scripting/evaluate · /v1/mcp（需启用）",
        "GET  /v1/metrics · /v1/events · /v1/geoip",
    ]

    private var widgetSection: some View {
        Section {
            HStack(spacing: OrbitTheme.rowSpacing) {
                OrbitIconBadge(systemImage: "rectangle.3.group.fill",
                               tint: .pink)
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
            HStack(spacing: OrbitTheme.rowSpacing) {
                OrbitIconBadge(systemImage: "bolt.fill",
                               tint: .orange)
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

/// 完整性与防破解二级页：当前签名、白名单编辑
/// （Team ID / Bundle ID，逗号分隔多个）、环境检测、
/// 数据加密状态。白名单为空只记录不拦截；不匹配只
/// 限制订阅/节点/托管配置导入，本页永远可改可清空，
/// 是自签换证书/Bundle ID 后的恢复入口。
struct IntegritySettingsView: View {
    @State private var report = IntegrityGuard.currentReport()
    @State private var teamIDsText = ""
    @State private var bundleIDsText = ""
    @State private var denyAttach = false
    @State private var message: String?
    @State private var encryptionStatus = "检测中…"

    var body: some View {
        List {
            identitySection
            allowlistSection
            environmentSection
            encryptionSection
        }
        .orbitListStyle(accent: OrbitTheme.accent)
        .navigationTitle("完整性与防破解")
        .onAppear { reload() }
    }

    private func reload() {
        report = IntegrityGuard.currentReport()
        teamIDsText = report.allowlist.teamIDs
            .joined(separator: ", ")
        bundleIDsText = report.allowlist.bundleIDs
            .joined(separator: ", ")
        denyAttach = report.allowlist.denyDebuggerAttach
        encryptionStatus = OrbitSecureStore.statusDescription
    }

    private var identitySection: some View {
        Section {
            LabeledContent {
                Text(report.identity.teamID.map {
                    $0.isEmpty ? "无（未签名/模拟器）" : $0
                } ?? "未能读取")
                    .foregroundStyle(.secondary).monospaced()
            } label: {
                OrbitIconLabel(title: "当前 Team ID",
                               systemImage: "person.badge.key",
                               tint: OrbitTheme.accent)
            }
            LabeledContent {
                Text(report.identity.mainBundleID)
                    .foregroundStyle(.secondary).monospaced()
            } label: {
                OrbitIconLabel(title: "当前 Bundle ID",
                               systemImage: "app.badge",
                               tint: OrbitTheme.accent)
            }
            LabeledContent {
                Text(report.identity.signingIdentifier
                     ?? "未能读取")
                    .foregroundStyle(.secondary).monospaced()
            } label: {
                OrbitIconLabel(title: "签名标识",
                               systemImage: "seal",
                               tint: .gray)
            }
            LabeledContent {
                Text(report.identity.identitySource
                     + (report.identity.hasProvisioningProfile
                        ? " · 带描述文件" : " · 无描述文件"))
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "签名信息来源",
                               systemImage: "signature",
                               tint: .gray)
            }
            LabeledContent {
                Text(report.verdict.summary)
                    .foregroundStyle(
                        report.verdict
                            .restrictsSensitiveFeatures
                        ? OrbitTheme.warning : .secondary)
            } label: {
                OrbitIconLabel(title: "白名单状态",
                               systemImage: "checkmark.shield",
                               tint: OrbitTheme.accent)
            }
            ForEach(report.verdict.reasons, id: \.self) { reason in
                Text(reason)
                    .font(.footnote)
                    .foregroundStyle(OrbitTheme.warning)
            }
        } header: {
            OrbitSectionHeader(title: "当前签名",
                               systemImage: "checkmark.shield",
                               tint: OrbitTheme.accent)
        }
    }

    private var allowlistSection: some View {
        Section {
            TextField("Team ID（多个用逗号分隔）",
                      text: $teamIDsText)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.characters)
                .monospaced()
            TextField("Bundle ID（多个用逗号分隔）",
                      text: $bundleIDsText)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
                .monospaced()
            Button {
                if let team = report.identity.teamID,
                   !team.isEmpty {
                    teamIDsText = team
                }
                bundleIDsText = report.identity.mainBundleID
                message = "已填入当前签名，点「保存白名单」生效。"
            } label: {
                Label("用当前签名填充",
                      systemImage: "doc.on.doc")
                    .lineLimit(1)
                    .settingsActionRow()
            }
            Button {
                IntegrityGuard.saveAllowlist(
                    IntegrityGuard.Allowlist(
                        teamIDs: split(teamIDsText),
                        bundleIDs: split(bundleIDsText),
                        denyDebuggerAttach: denyAttach))
                reload()
                message = report.allowlist.isEmpty
                    ? "白名单已清空：只记录，不拦截任何功能。"
                    : "白名单已保存，当前状态："
                      + report.verdict.summary
            } label: {
                Label("保存白名单", systemImage: "lock.shield")
                    .lineLimit(1)
                    .settingsActionRow()
            }
            Button(role: .destructive) {
                IntegrityGuard.clearAllowlist()
                reload()
                message = "用户白名单已清空，恢复只记录不拦截"
                    + "（内置白名单如有则不受影响）。"
            } label: {
                Label("清空白名单", systemImage: "trash")
                    .lineLimit(1)
                    .settingsActionRow()
            }
            Toggle(isOn: $denyAttach) {
                OrbitIconLabel(
                    title: "反调试（PT_DENY_ATTACH）",
                    systemImage: "ant.slash", tint: .orange)
            }
            .frame(minHeight: OrbitButtonMetrics.iconHitSize)
            .onChange(of: denyAttach) { enabled in
                // reload() 回填已存值也会触发此处：与已存值
                // 相同则跳过，避免进页面就误报已开启。
                guard enabled
                        != report.allowlist.denyDebuggerAttach
                else { return }
                var list = report.allowlist
                list.denyDebuggerAttach = enabled
                IntegrityGuard.saveAllowlist(list)
                report = IntegrityGuard.currentReport()
                message = enabled
                    ? "已开启：重启 App 后 Xcode 无法附加调试"
                      + "本进程；关闭此开关并重启恢复。"
                    : "已关闭：重启 App 后恢复可调试。"
            }
            if let message {
                Text(message)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
        } header: {
            OrbitSectionHeader(title: "签名白名单",
                               systemImage: "list.bullet.rectangle",
                               tint: OrbitTheme.accent)
        } footer: {
            Text("防误伤设计：白名单为空时只记录日志、不拦截"
                 + "任何功能，换证书、换 Bundle ID、模拟器调试"
                 + "都不受影响。填了白名单后若签名不匹配，"
                 + "只限制订阅导入、节点导入与托管配置导入，"
                 + "不崩溃、不拦截 VPN 连接，本页随时可改或"
                 + "清空恢复。自签换证书/Bundle ID 前先更新"
                 + "或清空白名单；模拟器构建 Team ID 为空，"
                 + "模拟器内不执行限制。校验全在本机完成，"
                 + "结果只进运行日志，不联网上报。")
        }
    }

    private var environmentSection: some View {
        Section {
            LabeledContent {
                Text(report.debuggerAttached
                     ? "已附加" : "未检测到")
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "调试器",
                               systemImage: "ant", tint: .orange)
            }
            LabeledContent {
                Text(report.injectedLibraries.isEmpty
                     ? "未检测到"
                     : "\(report.injectedLibraries.count) 个")
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "注入库",
                               systemImage: "syringe",
                               tint: .orange)
            }
            ForEach(Array(report.injectedLibraries.prefix(20)),
                    id: \.self) { path in
                Text(path)
                    .font(.caption.monospaced())
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
            }
            if report.injectedLibraries.count > 20 {
                Text("其余 \(report.injectedLibraries.count - 20) 个注入库未显示。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            }
            LabeledContent {
                Text(report.jailbreakIndicators.isEmpty
                     ? "未检测到"
                     : report.jailbreakIndicators
                        .joined(separator: "、"))
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "越狱环境",
                               systemImage: "lock.open",
                               tint: .orange)
            }
            Button {
                report = IntegrityGuard.checkpoint(.settings)
                message = "已重新检测，结果已写入运行日志。"
            } label: {
                Label("重新检测", systemImage: "arrow.clockwise")
                    .lineLimit(1)
                    .settingsActionRow()
            }
        } header: {
            OrbitSectionHeader(title: "环境检测（只提示）",
                               systemImage: "eye",
                               tint: .orange)
        } footer: {
            Text("调试器、注入库与越狱迹象只提示和记日志，"
                 + "永不拦截功能：本人 Xcode 调试、越狱机"
                 + "自用都不受影响。")
        }
    }

    private var encryptionSection: some View {
        Section {
            LabeledContent {
                Text(encryptionStatus)
                    .foregroundStyle(.secondary)
            } label: {
                OrbitIconLabel(title: "配置与订阅加密",
                               systemImage: "lock.doc",
                               tint: OrbitTheme.accent)
            }
        } header: {
            OrbitSectionHeader(title: "数据保护",
                               systemImage: "lock.doc",
                               tint: OrbitTheme.accent)
        } footer: {
            Text("配置文本、配置库、模块、快照、待导入队列、"
                 + "覆盖层与 Tailscale 身份私钥以 AES-GCM "
                 + "加密存入 "
                 + "App Group，密钥只存共享 Keychain"
                 + "（仅本机、首次解锁后可用）；旧明文数据"
                 + "读取时自动迁移。共享 Keychain 组不可用"
                 + "（如重签改动 entitlement）时回退明文"
                 + "保功能并在日志中说明。")
        }
    }

    private func split(_ text: String) -> [String] {
        text.split(whereSeparator: {
            $0 == "," || $0 == "，" || $0 == "\n"
                || $0 == " "
        }).map(String.init)
    }
}


/// 设置类纯动作行统一命中区：整行高 44、左对齐，
/// 与目录行同高（旧版裸 Label 行高随字号、大小不一）。
private extension View {
    func settingsActionRow() -> some View {
        frame(maxWidth: .infinity,
              minHeight: OrbitButtonMetrics.iconHitSize,
              alignment: .leading)
            .contentShape(Rectangle())
    }
}
