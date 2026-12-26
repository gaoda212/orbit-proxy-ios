import SwiftUI
import Network

// MARK: - 工具页子页（学 Surge Utilities 分组，只学组织）
//
// 当前会话组：最近请求 / DNS 缓存 / 实时统计 / 网络诊断 /
// 事件 / 实时速度 / 临时规则 / 终端（最近请求、实时统计、
// 网络诊断、临时规则复用既有页，见 ToolsView 映射）。
// 已保存数据组：HTTP 抓包会话 / 数据包抓包会话 /
// 流量统计 / 日志本 / Wi-Fi 时间线。
// 数据一律接真实数据面；取不到如实显示，不冒充。

// MARK: - DNS 缓存

/// DNS 缓存页：隧道实时计数（LocalAPI /v1/dns 的
/// cache 字段）+ 条目明细（/v1/dns/cache：域名/
/// 记录/剩余 TTL/来源）+ 清空（/v1/dns/flush 真清
/// 隧道缓存）+ 最近解析记录（来源含 cache 命中）。
struct DNSCacheView: View {
    @EnvironmentObject var vpn: VPNManager
    @State private var stats: [String: Int]?
    @State private var entries: [DNSCacheEntryInfo] = []
    @State private var records: [DNSResolutionRecord] = []
    @State private var message: String?
    @State private var flushing = false

    var body: some View {
        List {
            Section {
                if let stats {
                    LabeledContent("缓存条目",
                                   value: "\(stats["entries"] ?? 0)")
                    LabeledContent("命中 / 未命中",
                                   value: "\(stats["hits"] ?? 0) / "
                                       + "\(stats["misses"] ?? 0)")
                    if let allocated = stats["fakeIPAllocated"] {
                        LabeledContent("Fake-IP 已分配",
                                       value: "\(allocated)")
                    }
                    if let upstream = stats["upstreamQueries"] {
                        LabeledContent("上游查询",
                                       value: "\(upstream)")
                    }
                } else {
                    Label(vpn.isOn
                          ? "隧道暂无响应，计数不可用"
                          : "隧道未连接，连接后显示缓存计数",
                          systemImage: "wifi.slash")
                        .foregroundStyle(.secondary)
                }
                Button(role: .destructive) {
                    flush()
                } label: {
                    Label(flushing ? "清空中…" : "清空 DNS 缓存",
                          systemImage: "trash")
                }
                .disabled(!vpn.isOn || flushing)
                if let message {
                    Text(message)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                OrbitSectionHeader(title: "缓存状态",
                                   systemImage: "tray.full.fill",
                                   tint: .teal)
            } footer: {
                Text("计数与条目来自运行中隧道；清空会同时清"
                     + "响应缓存与域名解析缓存，Fake-IP "
                     + "映射保留。条目按剩余 TTL 升序，"
                     + "最多显示 200 条。")
            }
            Section {
                if entries.isEmpty {
                    Text(vpn.isOn
                         ? "暂无缓存条目（解析后出现）"
                         : "隧道未连接，无条目")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(entries) { entry in
                        VStack(alignment: .leading,
                               spacing: 2) {
                            HStack(spacing: 6) {
                                Text(entry.domain)
                                    .font(.subheadline
                                        .weight(.medium))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text(entry.queryType)
                                    .font(.caption.bold())
                                    .foregroundStyle(.teal)
                                Spacer()
                                Text("TTL \(entry.remainingTTL)s")
                                    .font(.caption
                                        .monospacedDigit())
                                    .foregroundStyle(
                                        entry.remainingTTL < 30
                                            ? .orange
                                            : .secondary)
                            }
                            Text(entry.records.isEmpty
                                 ? "无答案记录（NODATA）"
                                 : entry.records
                                     .joined(separator: ", "))
                                .font(.caption.monospaced())
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                            Text("来源 \(entrySourceName(entry))"
                                 + (entry.upstream.map {
                                     " · \($0)" } ?? "")
                                 + " · 原 TTL "
                                 + "\(entry.originalTTL)s")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(1)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "缓存条目",
                    systemImage: "list.bullet.rectangle",
                    count: entries.isEmpty
                        ? nil : entries.count,
                    tint: .teal)
            }
            Section {
                if records.isEmpty {
                    Text("暂无解析记录")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(records.prefix(100)
                                .enumerated()),
                            id: \.offset) { _, record in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(record.domain)
                                    .font(.subheadline.weight(.medium))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Spacer()
                                Text(sourceName(record.source))
                                    .font(.caption.weight(.semibold))
                                    .foregroundStyle(
                                        record.source == .cache
                                            ? OrbitTheme.success
                                            : .secondary)
                            }
                            Text("\(record.queryType) · "
                                 + (record.answers.isEmpty
                                    ? "无答案"
                                    : record.answers
                                        .joined(separator: ", "))
                                 + " · \(record.elapsedMs) ms")
                                .font(.caption)
                                .foregroundStyle(.secondary)
                                .lineLimit(2)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                OrbitSectionHeader(title: "最近解析",
                                   systemImage: "list.bullet",
                                   count: records.isEmpty
                                       ? nil : records.count,
                                   tint: .blue)
            }
        }
        .orbitListStyle(accent: .teal)
        .navigationTitle("DNS 缓存")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { Task { await refresh() } } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "arrow.clockwise",
                        tint: .teal)
                }
                .accessibilityLabel("刷新 DNS 缓存")
            }
        }
        .task {
            while !Task.isCancelled {
                await refresh()
                try? await Task.sleep(
                    nanoseconds: 5_000_000_000)
            }
        }
    }

    private func sourceName(_ source: DNSResolutionSource)
        -> String {
        switch source {
        case .cache: return "缓存"
        case .hosts: return "本地映射"
        case .fakeIP: return "Fake-IP"
        case .upstreamPlain: return "上游"
        case .upstreamDoH: return "DoH"
        case .upstreamDoT: return "DoT"
        case .upstreamDoQ: return "DoQ"
        case .script: return "脚本"
        case .rejected: return "已拒绝"
        }
    }

    private func entrySourceName(
        _ entry: DNSCacheEntryInfo) -> String {
        guard let source = DNSResolutionSource(
            rawValue: entry.source) else {
            return entry.source
        }
        return sourceName(source)
    }

    @MainActor
    private func refresh() async {
        // 兜底模式先回拉隧道 DNS 记录再读。
        await vpn.fetchTunnelSnapshot()
        let loaded = await Task.detached(priority: .utility) {
            DNSResolutionLog.load()
        }.value
        if loaded != records { records = loaded }
        guard vpn.isOn else {
            stats = nil
            entries = []
            return
        }
        do {
            let response = try await LocalAPIRPC.call(
                method: "GET", path: "/v1/dns", timeout: 2)
            if response.status == 200,
               let cache = response.json["cache"]
                   as? [String: Any] {
                var parsed: [String: Int] = [:]
                for (key, value) in cache {
                    if let number = value as? NSNumber {
                        parsed[key] = number.intValue
                    }
                }
                stats = parsed.isEmpty ? nil : parsed
            } else {
                stats = nil
            }
        } catch LocalAPIRPC.RPCError.busy {
            return
        } catch {
            stats = nil
        }
        // 条目明细（独立拉取，计数失败不挡条目）。
        do {
            let response = try await LocalAPIRPC.call(
                method: "GET",
                path: "/v1/dns/cache?limit=200",
                timeout: 2)
            if response.status == 200,
               let raw = response.json["entries"]
                   as? [[String: Any]] {
                let parsed = raw.compactMap {
                    DNSCacheEntryInfo(json: $0)
                }
                if parsed != entries { entries = parsed }
            } else {
                entries = []
            }
        } catch LocalAPIRPC.RPCError.busy {
            return
        } catch {
            entries = []
        }
    }

    private func flush() {
        flushing = true
        message = nil
        Task {
            do {
                let response = try await LocalAPIRPC.call(
                    method: "POST", path: "/v1/dns/flush",
                    timeout: 3)
                message = response.status == 200
                    ? "已清空" : "清空失败（隧道返回 "
                        + "\(response.status)）"
            } catch {
                message = "清空失败：隧道无响应"
            }
            flushing = false
            await refresh()
        }
    }
}

// MARK: - 事件

/// 事件页：LocalAPI 事件（隧道进程内记录，经 RPC 取）
/// + 运行日志中的警告/错误。两路来源分别标注；
/// 隧道未运行时只显示日志事件，不冒充。
struct EventsView: View {
    @EnvironmentObject var vpn: VPNManager
    @State private var apiEvents: [APIEvent] = []
    @State private var logEvents: [OrbitLog.Entry] = []
    @State private var apiNote: String?

    private struct APIEvent: Identifiable, Equatable {
        var id = UUID()
        var time: Date
        var type: String
        var message: String
    }

    var body: some View {
        List {
            Section {
                if apiEvents.isEmpty {
                    Text(apiNote ?? "暂无事件")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(apiEvents) { event in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(event.type)
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(.purple)
                                Text(event.message)
                                    .font(.subheadline)
                                    .lineLimit(2)
                                Spacer()
                                Text(orbitTimeString(event.time))
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                OrbitSectionHeader(title: "隧道事件",
                                   systemImage: "bolt.fill",
                                   count: apiEvents.isEmpty
                                       ? nil : apiEvents.count,
                                   tint: .purple)
            } footer: {
                Text("策略切换、DNS 清空等经 LocalAPI 的动作"
                     + "记录在此（隧道进程内环形缓冲，重启清零）。")
            }
            Section {
                if logEvents.isEmpty {
                    Text("暂无警告或错误")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(logEvents) { entry in
                        VStack(alignment: .leading, spacing: 2) {
                            HStack(spacing: 6) {
                                Text(entry.level == .error
                                     ? "错误" : "警告")
                                    .font(.caption.weight(.bold))
                                    .foregroundStyle(
                                        entry.level == .error
                                            ? OrbitTheme.danger
                                            : OrbitTheme.warning)
                                Text(entry.category.rawValue)
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                Spacer()
                                Text(orbitTimeString(entry.time))
                                    .font(.caption.monospacedDigit())
                                    .foregroundStyle(.secondary)
                            }
                            Text(entry.message)
                                .font(.footnote)
                                .lineLimit(3)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "日志警告与错误",
                    systemImage: "exclamationmark.triangle.fill",
                    count: logEvents.isEmpty
                        ? nil : logEvents.count,
                    tint: OrbitTheme.warning)
            }
        }
        .orbitListStyle(accent: .purple)
        .navigationTitle("事件")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { Task { await refresh() } } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "arrow.clockwise",
                        tint: .purple)
                }
                .accessibilityLabel("刷新事件")
            }
        }
        .task {
            while !Task.isCancelled {
                await refresh()
                try? await Task.sleep(
                    nanoseconds: 5_000_000_000)
            }
        }
    }

    @MainActor
    private func refresh() async {
        let logs = await Task.detached(priority: .utility) {
            OrbitLog.loadEntries(limit: 500)
                .filter { $0.level == .warn
                    || $0.level == .error }
        }.value
        if logs != logEvents { logEvents = logs }
        guard vpn.isOn else {
            apiEvents = []
            apiNote = "隧道未连接，连接后显示隧道事件"
            return
        }
        do {
            let response = try await LocalAPIRPC.call(
                method: "GET", path: "/v1/events", timeout: 2)
            let raw = response.json["events"]
                as? [[String: Any]] ?? []
            let parsed = raw.compactMap { item -> APIEvent? in
                guard let time = (item["time"] as? NSNumber)?
                        .doubleValue,
                      let type = item["type"] as? String,
                      let message = item["message"] as? String
                else { return nil }
                return APIEvent(
                    time: Date(timeIntervalSince1970: time),
                    type: type, message: message)
            }.sorted { $0.time > $1.time }
            apiEvents = parsed
            apiNote = parsed.isEmpty ? "暂无事件" : nil
        } catch LocalAPIRPC.RPCError.busy {
            return
        } catch {
            apiEvents = []
            apiNote = "隧道暂无响应"
        }
    }
}

// MARK: - 实时速度

/// 实时速度大字页：下行/上行大数字 + 近 60 秒曲线。
/// 数据为累计流量差分速率（与首页同口径）；逐包速率
/// 在「实时统计」页，两者口径不同，页脚标注。
struct RealTimeSpeedView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var liveRate: LiveRateState
    @EnvironmentObject var vpn: VPNManager

    var body: some View {
        List {
            Section {
                speedBlock(title: "下行",
                           rate: liveRate.downloadRate,
                           color: OrbitTheme.download,
                           systemImage: "arrow.down")
                speedBlock(title: "上行",
                           rate: liveRate.uploadRate,
                           color: OrbitTheme.upload,
                           systemImage: "arrow.up")
                if !vpn.isOn {
                    Label("隧道未连接，连接后显示实时速度",
                          systemImage: "wifi.slash")
                        .foregroundStyle(.secondary)
                }
            } header: {
                OrbitSectionHeader(title: "当前速度",
                                   systemImage: "speedometer",
                                   tint: .pink)
            } footer: {
                Text("由累计流量差分计算（约 2 秒一刷），"
                     + "含全部经隧道连接；逐包速率见"
                     + "「实时统计」。")
            }
            Section {
                TrafficRateChartCard(
                    samples: liveRate.history)
                    .listRowInsets(EdgeInsets(
                        top: 6, leading: 16,
                        bottom: 6, trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
            } header: {
                OrbitSectionHeader(title: "近 60 秒",
                                   systemImage: "chart.xyaxis.line",
                                   tint: .blue)
            }
        }
        .orbitListStyle(accent: .pink)
        .navigationTitle("实时速度")
        .task {
            while !Task.isCancelled {
                state.refreshTraffic()
                try? await Task.sleep(
                    nanoseconds: 2_000_000_000)
            }
        }
    }

    private func speedBlock(title: String, rate: Double,
                            color: Color,
                            systemImage: String) -> some View {
        let parts = formatRateParts(rate)
        return HStack(alignment: .firstTextBaseline,
                      spacing: 8) {
            OrbitIconBadge(systemImage: systemImage,
                           tint: color)
            Text(title)
                .font(.headline)
            Spacer()
            Text(parts.value)
                .font(.system(size: 40, weight: .bold,
                              design: .rounded)
                    .monospacedDigit())
                .foregroundStyle(color)
                .contentTransition(.numericText())
            Text(parts.unit)
                .font(.headline)
                .foregroundStyle(.secondary)
        }
        .padding(.vertical, 6)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(title) \(formatRate(rate))")
    }
}

// MARK: - 终端

/// 诊断终端：本地命令式查询（非系统 shell，iOS 无
/// shell 可开）。命令：help / ping / dns / route /
/// geoip / network / policies / rules / clear。
/// ping 为 TCP 连接计时（非 ICMP，iOS 扩展外无
/// raw socket 权限，输出如实标注）。
struct TerminalView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var vpn: VPNManager
    @State private var input = ""
    @State private var lines: [TerminalLine] = [
        TerminalLine(text: "Orbit 诊断终端，输入 help 查看命令",
                     isCommand: false),
    ]
    @State private var running = false
    @FocusState private var inputFocused: Bool

    private struct TerminalLine: Identifiable, Equatable {
        var id = UUID()
        var text: String
        var isCommand: Bool
    }

    var body: some View {
        VStack(spacing: 0) {
            ScrollViewReader { proxy in
                ScrollView {
                    LazyVStack(alignment: .leading,
                               spacing: 4) {
                        ForEach(lines) { line in
                            Text(line.text)
                                .font(.system(
                                    .footnote,
                                    design: .monospaced))
                                .foregroundStyle(
                                    line.isCommand
                                        ? OrbitTheme.accent
                                        : .primary)
                                .textSelection(.enabled)
                                .frame(maxWidth: .infinity,
                                       alignment: .leading)
                                .id(line.id)
                        }
                    }
                    .padding(OrbitTheme.pageMargin)
                }
                .onChange(of: lines.count) { _ in
                    if let last = lines.last {
                        withAnimation {
                            proxy.scrollTo(last.id,
                                           anchor: .bottom)
                        }
                    }
                }
            }
            Divider()
            HStack(spacing: 8) {
                Text("$")
                    .font(.system(.body, design: .monospaced)
                        .weight(.bold))
                    .foregroundStyle(OrbitTheme.accent)
                TextField("ping example.com", text: $input)
                    .font(.system(.body, design: .monospaced))
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .submitLabel(.go)
                    .focused($inputFocused)
                    .onSubmit { run() }
                Button {
                    run()
                } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "arrow.up.circle.fill",
                        tint: OrbitTheme.accent)
                }
                .disabled(running
                          || input.trimmingCharacters(
                            in: .whitespaces).isEmpty)
                .accessibilityLabel("执行命令")
            }
            .padding(.horizontal, OrbitTheme.pageMargin)
            .padding(.vertical, 8)
        }
        .background(Color(uiColor: .systemGroupedBackground)
            .ignoresSafeArea())
        .navigationTitle("终端")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { inputFocused = true }
    }

    private func append(_ text: String,
                        isCommand: Bool = false) {
        for part in text.split(separator: "\n",
                               omittingEmptySubsequences: false) {
            lines.append(TerminalLine(
                text: String(part), isCommand: isCommand))
        }
        if lines.count > 500 {
            lines.removeFirst(lines.count - 500)
        }
    }

    private func run() {
        let command = input.trimmingCharacters(
            in: .whitespaces)
        guard !command.isEmpty, !running else { return }
        input = ""
        append("$ " + command, isCommand: true)
        let parts = command.split(separator: " ")
            .map(String.init)
        let verb = parts.first?.lowercased() ?? ""
        let arg = parts.dropFirst().first ?? ""
        switch verb {
        case "help":
            append("""
                help                显示本帮助
                ping <host> [port]  TCP 连接计时（默认 443）
                dns <host>          系统解析器解析
                route <host> [port] 解释路由（命中规则/出站）
                geoip <ip>          GeoIP 国家/ASN 查询
                network             当前网络快照
                policies            策略组与当前选择
                rules               规则条数与 FINAL
                clear               清屏
                """)
        case "clear":
            lines = []
        case "network":
            let snap = NetworkInfoProvider.shared.current()
            append("类型: \(snap.networkType ?? "未知")")
            append("SSID: \(snap.ssid ?? "未取得")")
            append("BSSID: \(snap.bssid ?? "未取得")")
            append("主地址: \(snap.primaryAddress ?? "未取得")"
                   + "（\(snap.primaryInterface ?? "-")）")
            append("网关: \(snap.primaryRouter ?? "未取得")")
            append("隧道: \(vpn.isOn ? "已连接" : "未连接")")
        case "policies":
            let profile = state.profile
            if profile.groups.isEmpty {
                append("无策略组")
            }
            for group in profile.groups {
                let selected = state.selections[group.name]
                    ?? group.members.first ?? "-"
                append("\(group.name) [\(group.kind.rawValue)]"
                       + " -> \(selected)"
                       + "（\(group.members.count) 个成员）")
            }
        case "rules":
            let profile = state.profile
            append("规则 \(profile.rules.count) 条，"
                   + "节点 \(profile.proxies.count) 个，"
                   + "策略组 \(profile.groups.count) 个")
            if let final = profile.rules.last(
                where: { $0.type == "FINAL" }) {
                append("FINAL -> \(final.policy)")
            }
        case "geoip":
            guard GeoIPDatabase.isIPAddress(arg) else {
                append("用法: geoip <ip>")
                return
            }
            let country = GeoIPStore.shared.current?
                .countryCode(forIP: arg)
            let asn = GeoIPStore.asnShared.current?
                .asnInfo(forIP: arg)
            append("\(arg): 国家 \(country ?? "未知")，"
                   + "ASN \(asn.map { "AS\($0.number) \($0.organization)" } ?? "未知")")
        case "ping":
            guard !arg.isEmpty else {
                append("用法: ping <host> [port]")
                return
            }
            let port = parts.count > 2
                ? (Int(parts[2]) ?? 443) : 443
            running = true
            Task {
                let result = await Self.tcpPing(
                    host: arg, port: port)
                append(result)
                running = false
            }
        case "dns":
            guard !arg.isEmpty else {
                append("用法: dns <host>")
                return
            }
            running = true
            Task {
                let result = await Task.detached(
                    priority: .utility) {
                    Self.systemResolve(host: arg)
                }.value
                append(result)
                running = false
            }
        case "route":
            guard !arg.isEmpty else {
                append("用法: route <host> [port]")
                return
            }
            let port = parts.count > 2
                ? (Int(parts[2]) ?? 443) : 443
            running = true
            let selections = state.selections
            let latencies = state.latencies
            Task {
                let explanation = await Task.detached(
                    priority: .utility) {
                    ExplainRouteRunner.explain(
                        host: arg, port: port,
                        transport: "TCP",
                        selections: selections,
                        latencies: latencies)
                }.value
                append("规则: \(explanation.matchedRuleRaw ?? "无命中")")
                append("策略链: "
                       + (explanation.policyPath.isEmpty
                          ? "-" : explanation.policyPath
                              .joined(separator: " -> ")))
                append("出站: \(explanation.outboundNode)"
                       + "（\(explanation.outboundKind)）")
                if explanation.needsDNSResolution {
                    append("注: IP 类规则需先解析域名，"
                           + "本次求值未解析")
                }
                running = false
            }
        default:
            append("未知命令: \(verb)（输入 help 查看）")
        }
    }

    /// TCP 连接计时（非 ICMP）：连上即断开，报耗时。
    private static func tcpPing(host: String, port: Int)
        async -> String {
        guard (1...65535).contains(port),
              let nwPort = NWEndpoint.Port(
                rawValue: UInt16(port)) else {
            return "端口无效: \(port)"
        }
        let start = Date()
        let connection = NWConnection(
            host: NWEndpoint.Host(host), port: nwPort,
            using: .tcp)
        let result: String = await withCheckedContinuation {
            continuation in
            var finished = false
            let lock = NSLock()
            func finish(_ text: String) {
                lock.lock()
                defer { lock.unlock() }
                guard !finished else { return }
                finished = true
                connection.cancel()
                continuation.resume(returning: text)
            }
            connection.stateUpdateHandler = { state in
                switch state {
                case .ready:
                    let ms = Int(Date()
                        .timeIntervalSince(start) * 1000)
                    finish("\(host):\(port) TCP 连接成功，"
                           + "\(ms) ms（非 ICMP）")
                case .failed(let error):
                    finish("\(host):\(port) 连接失败: "
                           + "\(error.localizedDescription)")
                case .waiting(let error):
                    finish("\(host):\(port) 等待/失败: "
                           + "\(error.localizedDescription)")
                default:
                    break
                }
            }
            connection.start(queue: .global(qos: .utility))
            DispatchQueue.global(qos: .utility)
                .asyncAfter(deadline: .now() + 5) {
                    finish("\(host):\(port) 超时（5 秒）")
                }
        }
        return result
    }

    /// 系统解析器解析（getaddrinfo，阻塞调用在后台）。
    private static func systemResolve(host: String)
        -> String {
        var hints = addrinfo()
        hints.ai_socktype = SOCK_STREAM
        var info: UnsafeMutablePointer<addrinfo>?
        let start = Date()
        guard getaddrinfo(host, nil, &hints, &info) == 0,
              let first = info else {
            return "\(host): 解析失败"
        }
        defer { freeaddrinfo(info) }
        var addresses: [String] = []
        var cursor: UnsafeMutablePointer<addrinfo>? = first
        while let current = cursor {
            if let addr = current.pointee.ai_addr {
                var buffer = [CChar](
                    repeating: 0, count: Int(NI_MAXHOST))
                if getnameinfo(
                    addr, current.pointee.ai_addrlen,
                    &buffer, socklen_t(buffer.count),
                    nil, 0, NI_NUMERICHOST) == 0 {
                    let text = String(cString: buffer)
                    if !addresses.contains(text) {
                        addresses.append(text)
                    }
                }
            }
            cursor = current.pointee.ai_next
        }
        let ms = Int(Date().timeIntervalSince(start) * 1000)
        return addresses.isEmpty
            ? "\(host): 无地址"
            : "\(host) -> "
                + addresses.joined(separator: ", ")
                + "（\(ms) ms，系统解析器）"
    }
}

// MARK: - HTTP 抓包会话

/// 已保存的 HTTP 抓包会话列表：保存当前请求记录
/// 快照、查看、删除。会话含 body 预览（与请求记录
/// 同口径），详情页可逐条看并导出 HAR（脱敏）。
struct HTTPCaptureSessionsView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState
    @State private var sessions: [HTTPCaptureSession] = []
    @State private var message: String?

    var body: some View {
        List {
            Section {
                Button {
                    saveCurrent()
                } label: {
                    Label("保存当前请求记录为会话",
                          systemImage: "square.and.arrow.down")
                }
                .disabled(traffic.records.isEmpty)
                if let message {
                    Text(message)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } footer: {
                Text("保存的是保存时刻的请求记录快照"
                     + "（最多 \(HTTPCaptureSessionStore.maxRecordsPerSession) 条），"
                     + "之后的新请求不影响已保存会话；"
                     + "最多保留 \(HTTPCaptureSessionStore.maxSessions) 个会话。")
            }
            Section {
                if sessions.isEmpty {
                    Text("暂无已保存会话")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(sessions) { session in
                        NavigationLink {
                            HTTPCaptureSessionDetailView(
                                session: session)
                        } label: {
                            VStack(alignment: .leading,
                                   spacing: 2) {
                                Text(session.name)
                                    .font(.subheadline
                                        .weight(.medium))
                                    .lineLimit(1)
                                Text("\(session.records.count) 条请求"
                                     + " · 失败 \(session.failedCount)"
                                     + " · \(formatBytes(session.totalBytes))")
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            .padding(.vertical, 2)
                        }
                    }
                    .onDelete { offsets in
                        for index in offsets {
                            HTTPCaptureSessionStore.delete(
                                id: sessions[index].id)
                        }
                        reload()
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "已保存会话",
                    systemImage: "tray.full.fill",
                    count: sessions.isEmpty
                        ? nil : sessions.count,
                    tint: .teal)
            }
        }
        .orbitListStyle(accent: .teal)
        .navigationTitle("HTTP 抓包会话")
        .onAppear {
            state.refreshTraffic()
            reload()
        }
    }

    private func reload() {
        sessions = HTTPCaptureSessionStore.load()
    }

    private func saveCurrent() {
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm"
        let name = "会话 "
            + formatter.string(from: Date())
        let session = HTTPCaptureSessionStore.save(
            name: name, records: traffic.records)
        message = "已保存「\(session.name)」"
            + "（\(session.records.count) 条）"
        reload()
    }
}

struct HTTPCaptureSessionDetailView: View {
    let session: HTTPCaptureSession
    @State private var detailRecord: TrafficRecord?
    @State private var harURL: URL?
    @State private var harMessage: String?

    var body: some View {
        List {
            Section {
                LabeledContent("保存时间",
                               value: session.createdAt
                                   .formatted(date: .abbreviated,
                                              time: .standard))
                LabeledContent("请求",
                               value: "\(session.records.count) 条"
                                   + " · 失败 \(session.failedCount)")
                LabeledContent("流量",
                               value: formatBytes(
                                   session.totalBytes))
            }
            Section {
                Button {
                    exportHAR()
                } label: {
                    Label("导出 HAR 文件",
                          systemImage:
                            "square.and.arrow.up.on.square")
                }
                .disabled(session.records.isEmpty)
                if let harURL {
                    ShareLink(item: harURL) {
                        Label("分享 HAR 文件",
                              systemImage:
                                "doc.badge.arrow.up")
                    }
                    LabeledContent("文件",
                                   value: harURL
                                       .lastPathComponent)
                        .font(.footnote)
                }
                if let harMessage {
                    Text(harMessage)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } header: {
                OrbitSectionHeader(title: "HAR 导出",
                                   systemImage:
                                     "doc.text.magnifyingglass",
                                   tint: .teal)
            } footer: {
                Text("HAR 1.2，Chrome DevTools / Charles "
                     + "可打开。Authorization、Cookie、"
                     + "API Key 等敏感头与 URL 凭据参数"
                     + "已脱敏；body 为 4KB 预览；"
                     + "CONNECT/隧道 TCP 连接无 HTTP "
                     + "请求行，条目为合成占位并已标注。")
            }
            Section {
                ForEach(session.records) { record in
                    Button {
                        detailRecord = record
                    } label: {
                        TrafficRecordRow(record: record)
                    }
                    .buttonStyle(.plain)
                }
            } header: {
                OrbitSectionHeader(title: "请求记录",
                                   systemImage: "list.bullet",
                                   tint: .orange)
            }
        }
        .orbitListStyle(accent: .teal)
        .navigationTitle(session.name)
        .navigationBarTitleDisplayMode(.inline)
        .fullScreenCover(item: $detailRecord) { record in
            TrafficRecordDetailView(record: record)
        }
    }

    private func exportHAR() {
        if let url = HARExporter.writeHARFile(
            session: session) {
            harURL = url
            harMessage = "已生成 \(session.records.count) 条"
                + "（敏感头已脱敏），点上方分享"
            OrbitLog.info(.system,
                          "HAR 导出：\(session.name) "
                          + "\(session.records.count) 条")
        } else {
            harURL = nil
            harMessage = "导出失败：文件写入失败，"
                + "见日志本"
        }
    }
}

// MARK: - 数据包抓包会话

/// 已保存的 pcap 会话列表：把当前导出的 pcap
/// 复制为会话保存、分享、删除。抓包开关与导出
/// 在「实时统计」页；此处只管已保存文件。
struct PacketCaptureSessionsView: View {
    @State private var sessions: [PacketCaptureSession] = []
    @State private var message: String?

    var body: some View {
        List {
            Section {
                Button {
                    saveCurrent()
                } label: {
                    Label("保存当前 pcap 为会话",
                          systemImage: "square.and.arrow.down")
                }
                if let message {
                    Text(message)
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
            } footer: {
                Text("保存的是「实时统计」页最近导出的 pcap"
                     + " 文件副本；还没有导出时先去该页开启"
                     + "抓包并导出。最多保留 "
                     + "\(PacketCaptureSessionStore.maxSessions) 个会话。")
            }
            Section {
                if sessions.isEmpty {
                    Text("暂无已保存会话")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(sessions) { session in
                        HStack(spacing: 10) {
                            VStack(alignment: .leading,
                                   spacing: 2) {
                                Text(session.name)
                                    .font(.subheadline
                                        .weight(.medium))
                                    .lineLimit(1)
                                Text("\(session.packets) 包 · "
                                     + formatBytes(session.bytes)
                                     + " · "
                                     + session.createdAt
                                         .formatted(
                                            date: .abbreviated,
                                            time: .shortened))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            if let url = PacketCaptureSessionStore
                                .fileURL(for: session) {
                                ShareLink(item: url) {
                                    Image(systemName:
                                        "square.and.arrow.up")
                                }
                                .accessibilityLabel(
                                    "分享 \(session.name)")
                            }
                        }
                        .padding(.vertical, 2)
                    }
                    .onDelete { offsets in
                        for index in offsets {
                            PacketCaptureSessionStore.delete(
                                id: sessions[index].id)
                        }
                        reload()
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "已保存会话",
                    systemImage: "tray.full.fill",
                    count: sessions.isEmpty
                        ? nil : sessions.count,
                    tint: .purple)
            }
        }
        .orbitListStyle(accent: .purple)
        .navigationTitle("数据包抓包会话")
        .onAppear { reload() }
    }

    private func reload() {
        sessions = PacketCaptureSessionStore.load()
    }

    private func saveCurrent() {
        guard let source = PacketCaptureStore.pcapURL,
              FileManager.default.fileExists(
                atPath: source.path) else {
            message = "还没有导出的 pcap：先在「实时统计」"
                + "页开启抓包并导出"
            return
        }
        let status = PacketCaptureStore.loadStatus()
        let formatter = DateFormatter()
        formatter.dateFormat = "MM-dd HH:mm"
        let name = "抓包 "
            + formatter.string(from: Date())
        if let session = PacketCaptureSessionStore.save(
            name: name,
            packets: status?.exportPackets ?? 0,
            sourceURL: source) {
            message = "已保存「\(session.name)」"
                + "（\(formatBytes(session.bytes))）"
        } else {
            message = "保存失败：pcap 文件不可读"
        }
        reload()
    }
}

// MARK: - 流量统计

/// 流量统计页：累计上下行、请求数/失败数、按策略
/// 与按主机聚合（数据为请求记录口径，最多 500 条；
/// 累计为隧道累计计数，清空记录时一并清零）。
struct TrafficStatisticsView: View {
    @EnvironmentObject var state: AppState
    @EnvironmentObject var traffic: TrafficState

    /// 聚合备忘：旧实现 policyStats/hostStats 是计算
    /// 属性，body 内各被求值两遍（isEmpty + ForEach），
    /// 每次 AppState/流量发布都对 500 条记录重复分组
    /// + 排序。按 recordsVersion 备忘，记录没变不重算。
    private final class StatsCache {
        var version = -1
        var policy: [ConnectionStats.PolicyStat] = []
        var host: [(host: String, count: Int,
                    bytes: Int64, failed: Int)] = []
    }

    @State private var statsCache = StatsCache()

    private var memoizedStats: StatsCache {
        if statsCache.version != traffic.recordsVersion {
            statsCache.version = traffic.recordsVersion
            statsCache.policy =
                ConnectionStats.make(records: traffic.records)
            statsCache.host = hostStats
        }
        return statsCache
    }

    private var hostStats: [(host: String, count: Int,
                             bytes: Int64, failed: Int)] {
        var byHost: [String: (count: Int, bytes: Int64,
                              failed: Int)] = [:]
        for record in traffic.records {
            var entry = byHost[record.host]
                ?? (0, 0, 0)
            entry.count += 1
            entry.bytes = TrafficStore.saturatingAdd(
                entry.bytes,
                TrafficStore.saturatingAdd(
                    record.upload, record.download))
            if record.failed { entry.failed += 1 }
            byHost[record.host] = entry
        }
        return byHost
            .map { (host: $0.key, count: $0.value.count,
                    bytes: $0.value.bytes,
                    failed: $0.value.failed) }
            .sorted { $0.bytes > $1.bytes }
    }

    var body: some View {
        let stats = memoizedStats
        return List {
            Section {
                LabeledContent("累计下行",
                               value: formatBytes(
                                   traffic.totals.download))
                LabeledContent("累计上行",
                               value: formatBytes(
                                   traffic.totals.upload))
                LabeledContent("请求记录",
                               value: "\(traffic.records.count) 条"
                                   + " · 失败 \(traffic.failedCount)")
            } header: {
                OrbitSectionHeader(title: "累计",
                                   systemImage: "chart.bar.fill",
                                   tint: .orange)
            } footer: {
                Text("累计为隧道计数；下方聚合只算最近"
                     + " \(traffic.records.count) 条请求记录"
                     + "（上限 500 条），口径不同。")
            }
            Section {
                if stats.policy.isEmpty {
                    Text("暂无数据")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(stats.policy) { stat in
                        HStack(spacing: 8) {
                            VStack(alignment: .leading,
                                   spacing: 2) {
                                Text(stat.policy)
                                    .font(.subheadline
                                        .weight(.medium))
                                    .lineLimit(1)
                                Text("\(stat.count) 条"
                                     + (stat.failed > 0
                                        ? " · 失败 \(stat.failed)"
                                        : ""))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(formatBytes(stat.totalBytes))
                                .font(.subheadline
                                    .monospacedDigit())
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                OrbitSectionHeader(title: "按策略",
                                   systemImage: "arrow.triangle.branch",
                                   tint: .blue)
            }
            Section {
                if stats.host.isEmpty {
                    Text("暂无数据")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(Array(stats.host.prefix(30)),
                            id: \.host) { stat in
                        HStack(spacing: 8) {
                            VStack(alignment: .leading,
                                   spacing: 2) {
                                Text(stat.host)
                                    .font(.subheadline
                                        .weight(.medium))
                                    .lineLimit(1)
                                    .truncationMode(.middle)
                                Text("\(stat.count) 条"
                                     + (stat.failed > 0
                                        ? " · 失败 \(stat.failed)"
                                        : ""))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                            Text(formatBytes(stat.bytes))
                                .font(.subheadline
                                    .monospacedDigit())
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                OrbitSectionHeader(title: "按主机（前 30）",
                                   systemImage: "globe",
                                   tint: .teal)
            }
        }
        .orbitListStyle(accent: .orange)
        .navigationTitle("流量统计")
        .onAppear { state.refreshTraffic() }
        .refreshable { state.refreshTraffic() }
    }
}

// MARK: - Wi-Fi 时间线

/// Wi-Fi 时间线：网络身份变化记录（SSID/BSSID/
/// 类型），由网络刷新时写入（只记变化）。SSID
/// 取不到时只记类型变化，页脚如实标注。
struct WifiTimelineView: View {
    @State private var entries: [WifiTimelineEntry] = []
    @State private var showClearConfirm = false

    var body: some View {
        List {
            Section {
                let snap = NetworkInfoProvider.shared.current()
                LabeledContent("当前 SSID",
                               value: snap.ssid ?? "未取得")
                LabeledContent("当前类型",
                               value: typeName(snap.networkType))
                LabeledContent("网关",
                               value: snap.primaryRouter
                                   ?? "未取得")
            } header: {
                OrbitSectionHeader(title: "当前网络",
                                   systemImage: "wifi",
                                   tint: .green)
            }
            Section {
                if entries.isEmpty {
                    Text("暂无记录：网络变化后自动记录")
                        .foregroundStyle(.secondary)
                } else {
                    ForEach(entries) { entry in
                        HStack(spacing: 10) {
                            OrbitIconBadge(
                                systemImage: entry.networkType
                                    == "CELLULAR"
                                    ? "antenna.radiowaves.left.and.right"
                                    : "wifi",
                                tint: entry.networkType
                                    == "CELLULAR"
                                    ? .orange : .green)
                            VStack(alignment: .leading,
                                   spacing: 2) {
                                Text(entry.ssid
                                     ?? typeName(entry.networkType))
                                    .font(.subheadline
                                        .weight(.medium))
                                    .lineLimit(1)
                                Text(detailText(entry))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                                    .lineLimit(1)
                            }
                            Spacer()
                            Text(orbitDateTimeString(entry.time))
                                .font(.caption.monospacedDigit())
                                .foregroundStyle(.secondary)
                        }
                        .padding(.vertical, 2)
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "时间线",
                    systemImage: "clock.arrow.circlepath",
                    count: entries.isEmpty
                        ? nil : entries.count,
                    tint: .green)
            } footer: {
                Text("只记录网络身份变化（SSID/BSSID/类型），"
                     + "最多 \(WifiTimelineStore.capacity) 条。"
                     + "SSID 需 wifi-info entitlement 与位置/"
                     + "VPN 条件，取不到时只记类型变化。")
            }
        }
        .orbitListStyle(accent: .green)
        .navigationTitle("Wi-Fi 时间线")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button(role: .destructive) {
                    showClearConfirm = true
                } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "trash", tint: .red)
                }
                .disabled(entries.isEmpty)
                .accessibilityLabel("清空 Wi-Fi 时间线")
            }
        }
        .confirmationDialog("清空 Wi-Fi 时间线？",
                            isPresented: $showClearConfirm,
                            titleVisibility: .visible) {
            Button("清空", role: .destructive) {
                WifiTimelineStore.clear()
                reload()
            }
            Button("取消", role: .cancel) {}
        }
        .onAppear {
            // 进页先记一次当前网络，保证时间线有起点。
            WifiTimelineStore.record(
                NetworkInfoProvider.shared.current())
            reload()
        }
        .refreshable { reload() }
    }

    private func reload() {
        entries = WifiTimelineStore.load()
    }

    private func typeName(_ type: String?) -> String {
        switch type {
        case "WIFI": return "Wi-Fi"
        case "CELLULAR": return "蜂窝"
        case "WIRED": return "有线"
        default: return "未知"
        }
    }

    private func detailText(_ entry: WifiTimelineEntry)
        -> String {
        var parts = [typeName(entry.networkType)]
        if let bssid = entry.bssid {
            parts.append(bssid)
        }
        if let router = entry.primaryRouter {
            parts.append("网关 \(router)")
        }
        return parts.joined(separator: " · ")
    }
}
