import SwiftUI

/// Reka 逻辑补齐页面：零配置工具箱、故障排查、
/// 懒人模板、导入校验、MITM 安全默认。
/// UI 按 Orbit 自己思路（Apple 原生 + 液态玻璃），
/// 入口一级显眼、层级 ≤2。

// MARK: - 零配置工具箱

struct ZeroConfigToolboxView: View {
    var body: some View {
        List {
            Section {
                Text("不用连 VPN、没配置也能用，全部走系统网络。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
            Section {
                link("网络诊断", "一键体检：DNS、出口、延迟",
                     "stethoscope", .pink) { DiagnosticsView() }
                link("测速", "下载带宽（Cloudflare）",
                     "speedometer", .orange) { SpeedTestToolView() }
                link("Ping / Traceroute", "TCP 延迟与路径近似",
                     "point.3.connected.trianglepath.dotted",
                     .indigo) { PingToolView() }
                link("DNS 查询", "任意记录类型、任意解析器",
                     "magnifyingglass", .teal) { DNSQueryToolView() }
                link("端口扫描", "看目标主机开了哪些端口",
                     "door.left.hand.open", .blue) { PortScanToolView() }
                link("局域网扫描", "扫本机网段在线设备",
                     "wifi.router", .green) { LANScanToolView() }
                link("证书检查", "目标站 TLS 证书链与信任状态",
                     "lock.shield", .purple) { CertToolView() }
                link("泄漏检测", "DNS 出口与 NAT 类型",
                     "drop", .cyan) { DiagnosticsView() }
                link("WHOIS", "域名注册信息",
                     "person.text.rectangle", .brown) { WhoisToolView() }
            } header: {
                OrbitSectionHeader(title: "零配置工具",
                                   systemImage: "wrench.and.screwdriver.fill",
                                   tint: .orange)
            }
            Section {
                link("故障排查", "按症状查：连不上、某 App 不通、DNS 异常…",
                     "cross.case.fill", .red) { TroubleshootView() }
            }
        }
        .orbitListStyle(accent: .orange)
        .navigationTitle("零配置工具箱")
        .navigationBarTitleDisplayMode(.inline)
    }
    private func link<V: View>(_ title: String, _ subtitle: String,
                               _ icon: String, _ tint: Color,
                               @ViewBuilder dest: () -> V) -> some View {
        NavigationLink { dest() } label: {
            OrbitDirectoryRow(title: title, subtitle: subtitle,
                              systemImage: icon, tint: tint)
        }
    }
}

private struct ToolScaffold<Content: View>: View {
    let title: String
    @ViewBuilder var content: Content
    var body: some View {
        Form { content }
            .navigationTitle(title)
            .navigationBarTitleDisplayMode(.inline)
    }
}

struct SpeedTestToolView: View {
    @State private var result = ""
    @State private var running = false
    var body: some View {
        ToolScaffold(title: "测速") {
            Section {
                Button(running ? "测速中…" : "开始测速") {
                    running = true
                    Task {
                        if let r = await ZeroConfigProbe.downloadSpeed() {
                            result = String(
                                format: "%.1f Mbps（下载 %.1f MB，用时 %.1f 秒）",
                                r.megabitsPerSecond,
                                Double(r.bytes) / 1_000_000, r.seconds)
                        } else { result = "测速失败，检查网络后重试" }
                        running = false
                    }
                }.disabled(running)
                if !result.isEmpty { Text(result) }
            } footer: {
                Text("经 Cloudflare 下载 10MB 测算；连着 VPN 时测的是隧道出口速度。")
            }
        }
    }
}

struct PingToolView: View {
    @State private var host = "www.google.com"
    @State private var output = ""
    @State private var running = false
    var body: some View {
        ToolScaffold(title: "Ping / Traceroute") {
            Section {
                TextField("主机名或 IP", text: $host)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("Ping（TCP 443，4 次）") { run(trace: false) }
                    .disabled(running || host.isEmpty)
                Button("Traceroute") { run(trace: true) }
                    .disabled(running || host.isEmpty)
                if !output.isEmpty {
                    Text(output).font(.footnote.monospaced())
                        .textSelection(.enabled)
                }
            } footer: {
                Text("iOS 无 ICMP 权限，用 TCP 连接测延迟。")
            }
        }
    }
    private func run(trace: Bool) {
        running = true; output = "运行中…"
        Task {
            if trace {
                output = await ZeroConfigProbe.traceroute(
                    host: normalizedToolHost(host))
                    .joined(separator: "\n")
            } else {
                var lines: [String] = []
                for i in 1...4 {
                    let r = await ZeroConfigProbe.tcpPing(
                        host: normalizedToolHost(host))
                    lines.append(r.milliseconds.map {
                        "#\(i) \($0) ms" } ?? "#\(i) 超时")
                }
                output = lines.joined(separator: "\n")
            }
            running = false
        }
    }
}

struct DNSQueryToolView: View {
    @State private var domain = "www.google.com"
    @State private var server = "223.5.5.5"
    @State private var type = "A"
    @State private var output = ""
    @State private var running = false
    private let types: [(String, UInt16)] = [
        ("A", 1), ("AAAA", 28), ("CNAME", 5), ("MX", 15),
        ("TXT", 16), ("NS", 2), ("SOA", 6), ("HTTPS", 65)]
    var body: some View {
        ToolScaffold(title: "DNS 查询") {
            Section {
                TextField("域名", text: $domain)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Picker("记录类型", selection: $type) {
                    ForEach(types, id: \.0) { Text($0.0).tag($0.0) }
                }
                Picker("解析器", selection: $server) {
                    Text("223.5.5.5 阿里").tag("223.5.5.5")
                    Text("119.29.29.29 腾讯").tag("119.29.29.29")
                    Text("8.8.8.8 Google").tag("8.8.8.8")
                    Text("1.1.1.1 Cloudflare").tag("1.1.1.1")
                }
                Button("查询") {
                    running = true
                    Task {
                        let t = types.first { $0.0 == type }?.1 ?? 1
                        if let r = await ZeroConfigProbe.dnsQuery(
                            domain: normalizedToolHost(domain), type: t,
                            server: server) {
                            output = r.text + "\n（\(r.milliseconds) ms）"
                        } else { output = "查询失败或超时" }
                        running = false
                    }
                }.disabled(running || domain.isEmpty)
                if !output.isEmpty {
                    Text(output).font(.footnote.monospaced())
                        .textSelection(.enabled)
                }
            }
        }
    }
}

struct PortScanToolView: View {
    @State private var host = "192.168.1.1"
    @State private var output = ""
    @State private var running = false
    var body: some View {
        ToolScaffold(title: "端口扫描") {
            Section {
                TextField("主机名或 IP", text: $host)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("扫描常用端口") {
                    running = true; output = "扫描中…"
                    Task {
                        let ports: [UInt16] = [21, 22, 23, 53, 80,
                            443, 445, 3389, 5353, 8080, 8443, 9100]
                        let open = await ZeroConfigProbe.scanPorts(
                            host: normalizedToolHost(host), ports: ports)
                        output = open.isEmpty
                            ? "常用端口均未开放（或被防火墙拦截）"
                            : "开放端口：" + open.map(String.init)
                                .joined(separator: ", ")
                        running = false
                    }
                }.disabled(running || host.isEmpty)
                if !output.isEmpty { Text(output) }
            }
        }
    }
}

struct LANScanToolView: View {
    @State private var prefix = "192.168.1"
    @State private var output = ""
    @State private var running = false
    var body: some View {
        ToolScaffold(title: "局域网扫描") {
            Section {
                TextField("网段前缀（如 192.168.5）", text: $prefix)
                    .autocorrectionDisabled()
                    .keyboardType(.numbersAndPunctuation)
                Button("开始扫描") {
                    // 网段前缀格式先校验：填成完整 IP 或
                    // 带 /24 时直接说明，不扫半分钟无结果。
                    let cleaned = prefix.trimmingCharacters(
                        in: .whitespaces)
                    let octets = cleaned.split(separator: ".")
                    guard octets.count == 3,
                          octets.allSatisfy({
                              Int($0).map { (0...255).contains($0) }
                                  ?? false
                          }) else {
                        output = "网段前缀格式不对：填前三段，"
                            + "如 192.168.5（不要带最后一段和 /24）。"
                        return
                    }
                    running = true; output = "扫描中，约需半分钟…"
                    Task {
                        let found = await ZeroConfigProbe.scanLAN(
                            basePrefix: cleaned)
                        output = found.isEmpty
                            ? "没扫到设备，确认网段前缀和 Wi-Fi"
                            : found.joined(separator: "\n")
                        running = false
                    }
                }.disabled(running || prefix.isEmpty)
                if !output.isEmpty {
                    Text(output).font(.footnote.monospaced())
                        .textSelection(.enabled)
                }
            } footer: {
                Text("扫 /24 网段的 80/443/22/53 端口。")
            }
        }
    }
}

struct CertToolView: View {
    @State private var host = "www.google.com"
    @State private var output = ""
    @State private var running = false
    var body: some View {
        ToolScaffold(title: "证书检查") {
            Section {
                TextField("主机名", text: $host)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("检查证书") {
                    running = true
                    Task {
                        if let info = await ZeroConfigProbe
                            .checkCertificate(host: normalizedToolHost(host)) {
                            output = info.summary + "\n信任状态："
                                + (info.trusted ? "系统信任" : "不信任/异常")
                        } else { output = "连接失败，拿不到证书" }
                        running = false
                    }
                }.disabled(running || host.isEmpty)
                if !output.isEmpty { Text(output) }
            }
        }
    }
}

struct WhoisToolView: View {
    @State private var domain = "example.com"
    @State private var output = ""
    @State private var running = false
    var body: some View {
        ToolScaffold(title: "WHOIS") {
            Section {
                TextField("域名", text: $domain)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("查询") {
                    running = true; output = "查询中…"
                    Task {
                        output = await ZeroConfigProbe.whois(
                            domain: normalizedToolHost(domain)) ?? "查询失败"
                        running = false
                    }
                }.disabled(running || domain.isEmpty)
                if !output.isEmpty {
                    Text(output).font(.caption.monospaced())
                        .textSelection(.enabled)
                }
            }
        }
    }
}

// MARK: - 故障排查（动态结论 + 按症状）

/// 故障排查页：顶部先给结合当前状态的针对性结论
/// （VPN 开关/活动连接/最近失败/日志错误/内存，
/// TroubleshootDiagnoser 纯函数），下方症状目录
/// 按相关性排序（相关条目带徽标）。入口在工具页
/// 一级；结论采集失败如实标注未知，不编造。
struct TroubleshootView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @State private var findings: [TroubleshootFinding] = []
    @State private var snapshot: TroubleshootSnapshot?
    @State private var loading = true

    private var relevantIDs: [String] {
        TroubleshootDiagnoser.relevantEntryIDs(findings)
    }

    private var orderedEntries: [TroubleshootEntry] {
        let relevant = relevantIDs.compactMap {
            TroubleshootCatalog.entry(id: $0)
        }
        let rest = TroubleshootCatalog.all.filter {
            !relevantIDs.contains($0.id)
        }
        return relevant + rest
    }

    var body: some View {
        List {
            Section {
                if loading {
                    Label("正在结合当前状态诊断…",
                          systemImage: "hourglass")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(findings) { finding in
                        findingRow(finding)
                    }
                }
                if let snapshot {
                    LabeledContent("当前状态") {
                        Text(statusSummary(snapshot))
                            .font(.footnote)
                            .multilineTextAlignment(.trailing)
                    }
                }
                NavigationLink {
                    LogView(initialSegment: 1,
                            embedded: true, title: "日志本")
                } label: {
                    Label("导出运行日志",
                          systemImage: "book.fill")
                }
                NavigationLink {
                    ActiveConnectionsView()
                } label: {
                    Label("活动连接",
                          systemImage: "arrow.up.arrow.down.circle")
                }
            } header: {
                OrbitSectionHeader(
                    title: "当前状态结论",
                    systemImage: "stethoscope",
                    tint: .red)
            } footer: {
                Text("结论结合 VPN 开关、活动连接、"
                     + "最近 15 分钟请求失败、运行日志"
                     + "错误与内存实时生成；内存为 App "
                     + "进程口径（非隧道）。")
            }
            Section {
            ForEach(orderedEntries) { entry in
                NavigationLink {
                    List {
                        Section {
                            ForEach(entry.checks, id: \.self) { check in
                                Label(check, systemImage: "checkmark.circle")
                            }
                        } header: {
                            OrbitSectionHeader(title: "检查清单",
                                               systemImage: "list.bullet",
                                               tint: .red)
                        }
                        Section {
                            Text(entry.toolHint)
                                .foregroundStyle(.secondary)
                        } header: {
                            OrbitSectionHeader(title: "去哪查",
                                               systemImage: "wrench.and.screwdriver",
                                               tint: .orange)
                        }
                    }
                    .orbitListStyle(accent: .red)
                    .navigationTitle(entry.symptom)
                    .navigationBarTitleDisplayMode(.inline)
                } label: {
                    OrbitDirectoryRow(
                        title: entry.symptom,
                        subtitle: relevantIDs
                            .contains(entry.id)
                            ? "与当前状态相关 · "
                                + entry.toolHint
                            : entry.toolHint,
                        systemImage: "cross.case.fill",
                        tint: .red)
                }
            }
            } header: {
                OrbitSectionHeader(
                    title: "按症状查",
                    systemImage: "list.bullet",
                    tint: .orange)
            }
        }
        .orbitListStyle(accent: .red)
        .navigationTitle("故障排查")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    Task { await refresh() }
                } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "arrow.clockwise",
                        tint: .red)
                }
                .accessibilityLabel("重新诊断")
            }
        }
        .task { await refresh() }
    }

    private func findingRow(
        _ finding: TroubleshootFinding) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            Label(finding.title,
                  systemImage: severityIcon(
                    finding.severity))
                .font(.subheadline.weight(.semibold))
                .foregroundStyle(
                    severityColor(finding.severity))
            Text(finding.detail)
                .font(.footnote)
                .foregroundStyle(.secondary)
            Text(finding.actionHint)
                .font(.footnote.weight(.medium))
        }
        .padding(.vertical, 2)
    }

    private func severityIcon(
        _ severity: TroubleshootFinding.Severity)
        -> String {
        switch severity {
        case .ok: return "checkmark.circle.fill"
        case .info: return "info.circle.fill"
        case .warning: return "exclamationmark.triangle.fill"
        case .critical: return "xmark.octagon.fill"
        }
    }

    private func severityColor(
        _ severity: TroubleshootFinding.Severity)
        -> Color {
        switch severity {
        case .ok: return OrbitTheme.success
        case .info: return .blue
        case .warning: return .orange
        case .critical: return .red
        }
    }

    private func statusSummary(
        _ snapshot: TroubleshootSnapshot) -> String {
        let active = snapshot.activeConnections
            .map { "\($0) 条活动连接" } ?? "活动连接未知"
        return "VPN \(snapshot.vpnStatusText) · \(active)"
            + String(format: " · App 内存 %.0fMB",
                     snapshot.appMemoryMB)
    }

    /// 采集快照：记录/日志走后台读文件，活动连接
    /// 经 LocalAPI RPC 问隧道（失败 = 未知 nil）。
    @MainActor
    private func refresh() async {
        loading = findings.isEmpty
        let vpnOn = vpn.isOn
        let loaded = await Task.detached(
            priority: .utility) {
            let records = TrafficStore.loadRecords()
            let errors = OrbitLog.loadEntries(limit: 500)
                .filter {
                    $0.level == .error || $0.level == .warn
                }
                .prefix(10)
                .map(\.message)
            return (records, Array(errors))
        }.value
        var active: Int?
        if vpnOn {
            if let response = try? await LocalAPIRPC.call(
                method: "GET", path: "/v1/requests/active",
                timeout: 2),
               response.status == 200,
               let requests = response.json["requests"]
                   as? [Any] {
                active = requests.count
            }
        } else {
            active = 0
        }
        let snap = TroubleshootSnapshot(
            vpnOn: vpnOn,
            vpnStatusText: vpn.statusText,
            vpnLastError: vpn.lastError,
            activeConnections: active,
            recentRecords: loaded.0,
            recentLogErrors: loaded.1,
            appMemoryMB: MemoryGuard.footprintMB(),
            profileNodeCount: state.profile.proxies
                .filter {
                    $0.kind != .direct && $0.kind != .reject
                }.count,
            profileIssueCount: state.issues.count)
        snapshot = snap
        findings = TroubleshootDiagnoser.diagnose(snap)
        loading = false
    }
}

// MARK: - 懒人模板 + 导入校验

struct TemplatePickerView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    @State private var blockedMessage: String?
    var body: some View {
        List {
            ForEach(ProfileTemplates.all) { template in
                Button {
                    if let message = state.createProfile(
                        name: template.name,
                        text: template.text) {
                        blockedMessage = message
                    } else {
                        dismiss()
                    }
                } label: {
                    OrbitDirectoryRow(title: template.name,
                                      subtitle: template.subtitle,
                                      systemImage: "doc.badge.plus",
                                      tint: .teal)
                }
            }
            Section {
                Text("点选模板会生成一份新配置并切换为当前配置，之后在配置页改节点即可；原配置保留在配置库。导入整份配置前可用下方校验先查行号错误。")
                    .font(.footnote).foregroundStyle(.secondary)
            }
        }
        .orbitListStyle(accent: .teal)
        .alert("模板未生成", isPresented: Binding(
            get: { blockedMessage != nil },
            set: { if !$0 { blockedMessage = nil } })) {
            Button("好", role: .cancel) {
                blockedMessage = nil
            }
        } message: {
            Text(blockedMessage ?? "")
        }
        .navigationTitle("懒人模板")
        .navigationBarTitleDisplayMode(.inline)
    }
}

struct ImportValidateView: View {
    @State private var text = ""
    @State private var issues: [ImportIssue] = []
    @State private var checked = false
    var body: some View {
        Form {
            Section {
                TextEditor(text: $text)
                    .frame(minHeight: 180)
                    .font(.footnote.monospaced())
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("校验") {
                    issues = ImportValidator.validate(text: text)
                    checked = true
                }.disabled(text.trimmingCharacters(
                    in: .whitespacesAndNewlines).isEmpty)
            } header: {
                OrbitSectionHeader(title: "粘贴配置文本",
                                   systemImage: "doc.text.magnifyingglass",
                                   tint: .indigo)
            }
            if checked {
                Section {
                    if issues.isEmpty {
                        Label("没发现明显错误，可以导入",
                              systemImage: "checkmark.circle.fill")
                            .foregroundStyle(.green)
                    } else {
                        ForEach(issues) { issue in
                            Label(
                                (issue.line > 0
                                 ? "第 \(issue.line) 行：" : "")
                                    + issue.message,
                                systemImage: issue.severity == "error"
                                    ? "xmark.circle.fill"
                                    : "exclamationmark.triangle.fill")
                                .foregroundStyle(
                                    issue.severity == "error"
                                        ? .red : .orange)
                                .font(.subheadline)
                        }
                    }
                } header: {
                    OrbitSectionHeader(title: "校验结果",
                                       systemImage: "list.bullet.clipboard",
                                       tint: .indigo)
                }
            }
        }
        .onChange(of: text) { _ in
            // 改过文本后旧结论失效，不留「可以导入」
            // 误导用户导入已改坏的版本。
            checked = false
        }
        .navigationTitle("导入前校验")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - MITM 安全默认

struct MITMSafetyView: View {
    @EnvironmentObject var state: AppState
    @State private var whitelist = ""
    @State private var message = ""
    var body: some View {
        Form {
            Section {
                Text("默认只解密白名单主机，银行/支付/账号类自动排除，正文默认不录制。常驻捕获与一次性抓包在捕获设置里分开开关。")
                    .font(.footnote).foregroundStyle(.secondary)
                TextField("白名单主机（逗号分隔，如 *.example.com）",
                          text: $whitelist)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Button("写入安全默认到当前配置") {
                    let hosts = whitelist.split(separator: ",")
                        .map { $0.trimmingCharacters(in: .whitespaces) }
                        .filter { !$0.isEmpty }
                    // 空白名单（含全被敏感过滤）不写入：
                    // 否则会把已有 [MITM] hostname 抹成空。
                    let kept = hosts.filter {
                        !MITMSafety.isSensitive(host: $0)
                    }
                    guard !kept.isEmpty else {
                        message = hosts.isEmpty
                            ? "先填白名单主机再写入，未改动当前配置。"
                            : "填的主机全属敏感类已被排除，未改动当前配置。"
                        return
                    }
                    let merged = MITMSafety.applySafeDefaults(
                        to: state.profileText, whitelist: hosts)
                    let result = state.replaceProfileText(
                        merged,
                        snapshotLabel: "MITM 安全默认",
                        onlyNewErrors: true)
                    message = result.applied
                        ? "已写入安全默认（合并进现有 [MITM] 段、保留证书等其它键；敏感主机已排除、正文不录制）。重启隧道生效。"
                            + (result.message.map { "\n" + $0 } ?? "")
                        : (result.message ?? "写入被校验拦下。")
                }
                if !message.isEmpty {
                    Text(message).font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                OrbitSectionHeader(title: "MITM 安全默认",
                                   systemImage: "lock.shield.fill",
                                   tint: .purple)
            }
        }
        .navigationTitle("MITM 安全")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - 规则评估统计

struct RuleEvalStatsView: View {
    @EnvironmentObject var traffic: TrafficState
    var body: some View {
        let stats = RuleEvalStats.aggregate(records: traffic.records)
        List {
            if stats.isEmpty {
                Text("暂无请求记录，连上 VPN 用一会儿再来。")
                    .foregroundStyle(.secondary)
            }
            ForEach(stats) { stat in
                VStack(alignment: .leading, spacing: 3) {
                    Text(stat.rule).font(.footnote.monospaced())
                        .lineLimit(2)
                    Text("命中 \(stat.hits) 次 · 失败 \(stat.failures) 次")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
        }
        .orbitListStyle(accent: .indigo)
        .navigationTitle("规则评估统计")
        .navigationBarTitleDisplayMode(.inline)
    }
}

// MARK: - 活动连接

/// 活动连接列表：此前只有故障排查结论里一个计数，
/// 连上后看不到正在走的连接、也断不开卡住的连接。
/// 经 LocalAPI RPC 问隧道（/v1/requests/active），
/// 每 3 秒刷新；隧道未运行如实说明，不假装空列表。
/// 入口：首页「活动连接」整行（一级）与
/// 工具 > 故障排查 > 活动连接，两处同名直达本页。
struct ActiveConnectionsView: View {
    @EnvironmentObject var vpn: VPNManager
    @State private var rows: [Row] = []
    @State private var loaded = false
    @State private var loadFailed = false
    @State private var killingID: String?

    private struct Row: Identifiable {
        let id: String
        let host: String
        let port: Int
        let policy: String
        let startedAt: Date
    }

    var body: some View {
        List {
            if !vpn.isOn {
                Section {
                    Label("VPN 未连接，没有活动连接。回首页点电源连接后再来查看。",
                          systemImage: "power")
                        .foregroundStyle(.secondary)
                }
            } else if !loaded {
                Section {
                    HStack(spacing: OrbitTheme.inlineSpacing) {
                        ProgressView().controlSize(.small)
                        Text("正在读取活动连接…")
                            .foregroundStyle(.secondary)
                    }
                }
            } else if loadFailed {
                Section {
                    Label("读不到活动连接（隧道未响应）。连接可能刚建立或已断开，稍后再试；仍不行请导出运行日志反馈。",
                          systemImage: "exclamationmark.triangle.fill")
                        .foregroundStyle(OrbitTheme.warning)
                }
            } else if rows.isEmpty {
                Section {
                    Label("当前没有活动连接。打开任意 App 产生流量后，这里会列出正在走的连接。",
                          systemImage: "tray")
                        .foregroundStyle(.secondary)
                }
            } else {
                Section {
                    ForEach(rows) { row in
                        HStack(spacing: OrbitTheme.rowSpacing) {
                            VStack(alignment: .leading, spacing: 2) {
                                Text("\(row.host):\(String(row.port))")
                                    .font(.subheadline.weight(.medium))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text("策略 \(row.policy) · 已持续 "
                                     + formatDuration(
                                        Date().timeIntervalSince(
                                            row.startedAt)))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer(minLength: 8)
                            Button(role: .destructive) {
                                kill(row)
                            } label: {
                                if killingID == row.id {
                                    ProgressView()
                                        .controlSize(.small)
                                } else {
                                    Text("断开")
                                        .font(.caption.weight(.semibold))
                                }
                            }
                            .disabled(killingID != nil)
                            .accessibilityLabel(
                                "断开到 \(row.host) 的连接")
                        }
                        .frame(minHeight:
                            OrbitButtonMetrics.iconHitSize)
                    }
                } header: {
                    OrbitSectionHeader(
                        title: "活动连接",
                        systemImage: "arrow.up.arrow.down.circle",
                        count: rows.count, tint: .teal)
                } footer: {
                    Text("每 3 秒自动刷新。「断开」只结束这一条连接，不影响 VPN 本身；App 通常会自动重连。")
                }
            }
        }
        .orbitListStyle(accent: .teal)
        .navigationTitle("活动连接")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button {
                    Task { await refresh() }
                } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "arrow.clockwise",
                        tint: .teal)
                }
                .accessibilityLabel("刷新活动连接")
            }
        }
        .task {
            await refresh()
            while !Task.isCancelled {
                try? await Task.sleep(
                    nanoseconds: 3_000_000_000)
                if Task.isCancelled { break }
                await refresh()
            }
        }
    }

    @MainActor
    private func refresh() async {
        guard vpn.isOn else {
            rows = []
            loaded = true
            loadFailed = false
            return
        }
        guard let response = try? await LocalAPIRPC.call(
            method: "GET", path: "/v1/requests/active",
            timeout: 2),
            response.status == 200,
            let requests = response.json["requests"]
                as? [[String: Any]] else {
            // 首次读不到才报失败；已有列表时保留旧数据，
            // 不因一次 RPC 超时整页闪成错误。
            if !loaded { loadFailed = true }
            loaded = true
            return
        }
        rows = requests.compactMap { item in
            guard let id = item["id"] as? String,
                  let host = item["host"] as? String
            else { return nil }
            return Row(
                id: id, host: host,
                port: (item["port"] as? NSNumber)?.intValue ?? 0,
                policy: item["policy"] as? String ?? "—",
                startedAt: Date(timeIntervalSince1970:
                    (item["startedAt"] as? NSNumber)?
                        .doubleValue
                    ?? Date().timeIntervalSince1970))
        }.sorted { $0.startedAt > $1.startedAt }
        loaded = true
        loadFailed = false
    }

    private func kill(_ row: Row) {
        killingID = row.id
        Task {
            _ = try? await LocalAPIRPC.call(
                method: "POST", path: "/v1/requests/kill",
                body: ["id": row.id], timeout: 2)
            killingID = nil
            await refresh()
        }
    }
}

/// 工具输入归一：粘贴 https://host/path 或带空格时
/// 剥成纯主机名，避免工具直接报失败。
private func normalizedToolHost(_ raw: String) -> String {
    var value = raw.trimmingCharacters(
        in: .whitespacesAndNewlines)
    if let range = value.range(of: "://") {
        value = String(value[range.upperBound...])
    }
    if let slash = value.firstIndex(of: "/") {
        value = String(value[..<slash])
    }
    if let at = value.lastIndex(of: "@") {
        value = String(value[value.index(after: at)...])
    }
    // host:port 只取 host（IPv6 字面量含多个冒号不拆）。
    let parts = value.split(separator: ":",
                            omittingEmptySubsequences: false)
    if parts.count == 2, Int(parts[1]) != nil {
        value = String(parts[0])
    }
    return value
}
