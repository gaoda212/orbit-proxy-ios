import SwiftUI
import UIKit

// MARK: - 解释路由 / 临时规则 / 命中计数 / DNS 来源 / 一键诊断
//
// 本文件把 Core 已有的诊断能力接到界面（project.yml 以目录
// 方式收录 App/，新文件自动入工程）：
// - ExplainRouteView：host/port/TCP-UDP 输入 →
//   RuleEngine.explain（命中规则/策略组展开/出站/DNS 需求），
//   引擎按生效配置（模块+覆盖层）+ 当前选择/延迟/出站模式/
//   临时规则/缓存规则集/GeoIP 现场构建，后台求值不卡 UI；
//   不发真实连接、不做 DNS 解析（needsDNSResolution 如实标注）。
// - TemporaryRulesEditorView：TemporaryRuleStore 时长预设
//   （1 分钟–24 小时）+ 断开清除标记 + 列表删除，新增走
//   TemporaryRuleStore.add 的解析校验与时长钳制。
// - RuleHitCountsView：RuleHitCountStore 计数展示 + 重置。
// - DNSSourceSummaryView：DNSResolutionLog 来源汇总 + 最近记录。
// - OneTapDiagnostics：把现有观测 + 主动探测结果
//   （Core/NetworkProbes 的 STUN / DNS 泄漏，诊断页
//   点「一键诊断」时跑）喂给 NetworkDiagnostics 生成
//   报告（无数据源/探测过期的项保持 unknown「未测」）。
//
// 视觉：主/次按钮走 orbitPrimaryButton / orbitSecondaryButton
// （液态玻璃，低版本材质回退），行内小按钮走 OrbitCapsuleButton
// 统一尺寸；长列表用系统 List 懒渲染 + 展示上限，行视图
// Equatable，避免轮询刷新时整表重绘。

// MARK: - 纯逻辑：Explain 输入解析

/// 解释路由 输入解析：容忍粘贴完整 URL / host:port /
/// [IPv6]:port，归一化为 (host, port)。纯函数，可单测。
enum ExplainRouteInput {
    struct Parsed: Equatable, Sendable {
        let host: String
        let port: Int
    }

    /// 解析成功返回归一化结果；host 为空/含空白、端口
    /// 非 1–65535 时返回 nil。端口框留空时用 host 内嵌
    /// 端口，再无则用 defaultPort。
    static func parse(host rawHost: String, port rawPort: String,
                      defaultPort: Int = 443) -> Parsed? {
        var text = rawHost.trimmingCharacters(
            in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }
        // 粘贴 URL：去掉 scheme 与路径/查询/片段/userinfo。
        // 无显式端口时按 scheme 取默认端口（http 80 /
        // https 443 / ws 80 / wss 443 / ftp 21），
        // 不再一律 443 把 http 目标解释错。
        var schemePort: Int?
        if let scheme = text.range(of: "://") {
            schemePort = Self.defaultPort(
                scheme: String(text[..<scheme.lowerBound]))
            text = String(text[scheme.upperBound...])
        }
        if let cut = text.firstIndex(where: {
            $0 == "/" || $0 == "?" || $0 == "#"
        }) {
            text = String(text[..<cut])
        }
        if let at = text.lastIndex(of: "@") {
            text = String(text[text.index(after: at)...])
        }
        var embeddedPort: Int?
        var host: String
        if text.hasPrefix("[") {
            // [IPv6] 或 [IPv6]:port
            guard let close = text.firstIndex(of: "]") else {
                return nil
            }
            let inner = text.index(after: text.startIndex)..<close
            host = String(text[inner])
            let rest = text[text.index(after: close)...]
            if rest.hasPrefix(":") {
                embeddedPort = Int(rest.dropFirst())
                guard embeddedPort != nil else { return nil }
            } else if !rest.isEmpty {
                return nil
            }
        } else if text.filter({ $0 == ":" }).count == 1,
                  let colon = text.firstIndex(of: ":") {
            // host:port（单冒号）；多冒号视为裸 IPv6 字面量。
            let suffix = text[text.index(after: colon)...]
            guard let parsed = Int(suffix) else { return nil }
            embeddedPort = parsed
            host = String(text[..<colon])
        } else {
            host = text
        }
        host = host.trimmingCharacters(in: .whitespaces)
            .lowercased()
        while host.hasSuffix(".") { host.removeLast() }
        guard !host.isEmpty,
              !host.contains(where: {
                  $0.isWhitespace || $0 == "," || $0 == "["
                      || $0 == "]"
              }) else { return nil }
        let portText = rawPort.trimmingCharacters(
            in: .whitespaces)
        let port: Int
        if portText.isEmpty {
            port = embeddedPort ?? schemePort ?? defaultPort
        } else if let parsed = Int(portText) {
            port = parsed
        } else {
            return nil
        }
        guard (1...65535).contains(port) else { return nil }
        return Parsed(host: host, port: port)
    }

    /// 输入不合法时的一句人话原因；合法返回 nil。
    static func validationMessage(host: String,
                                  port: String) -> String? {
        if parse(host: host, port: port) != nil { return nil }
        if host.trimmingCharacters(in: .whitespaces).isEmpty {
            return "请输入域名或 IP 地址。"
        }
        let portText = port.trimmingCharacters(in: .whitespaces)
        if !portText.isEmpty,
           Int(portText).map({ !(1...65535).contains($0) })
               ?? true {
            return "端口需为 1–65535 的整数。"
        }
        return "主机格式无法识别，请只填域名或 IP（可带端口）。"
    }

    static func defaultPort(scheme: String) -> Int? {
        switch scheme.trimmingCharacters(in: .whitespaces)
            .lowercased() {
        case "http", "ws": return 80
        case "https", "wss": return 443
        case "ftp": return 21
        default: return nil
        }
    }

    /// 从剪贴板文本提取第一个可解释目标（一键粘贴用）：
    /// 整段先试，失败再逐个空白分隔 token 试（分享文案
    /// 常把 URL 埋在句子里）；优先带 scheme 的 token，
    /// 裸 token 须像主机（含 . 或 : 或为 localhost），
    /// 避免把普通英文词误当域名。token 两端标点剥离。
    static func pasteCandidate(
        from clipboard: String?) -> Parsed? {
        guard let clipboard else { return nil }
        let trimmed = clipboard.trimmingCharacters(
            in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return nil }
        // 整段试解析前先过主机形态门槛，单个英文词
        // （parse 本身会当主机名）不能冒充域名。
        if trimmed.contains("://") || trimmed.contains(".")
            || trimmed.contains(":")
            || trimmed.lowercased() == "localhost",
           let whole = parse(host: trimmed, port: "") {
            return whole
        }
        let tokens = trimmed
            .split(whereSeparator: { $0.isWhitespace })
            .map { token in
                String(token).trimmingCharacters(
                    in: CharacterSet(
                        charactersIn: "<>\"''()[]{}，。；;、"))
            }
            .filter { !$0.isEmpty }
        // 先带 scheme 的，再裸主机 token。
        for token in tokens where token.contains("://") {
            if let parsed = parse(host: token, port: "") {
                return parsed
            }
        }
        for token in tokens
        where token.contains(".") || token.contains(":")
            || token.lowercased() == "localhost" {
            // 句末句号等尾标点：example.com. 已由 parse
            // 剥尾点；example.com, 先剥尾逗号分号。
            let cleaned = token.trimmingCharacters(
                in: CharacterSet(charactersIn: ",;"))
            if let parsed = parse(host: cleaned, port: "") {
                return parsed
            }
        }
        return nil
    }
}

/// RouteExplanation 的展示文案（纯函数，可单测）。
enum ExplainRoutePresentation {
    static func outboundModeLabel(_ mode: String) -> String {
        OutboundMode(parsing: mode)?.displayName ?? mode
    }

    /// DNS 一行结论：IP 字面量 / 缓存命中 / 需解析 / 失败。
    static func dnsSummary(_ result: RouteExplanation) -> String {
        if result.isIPLiteral {
            return "IP 字面量，无需 DNS 解析"
        }
        if result.dnsFailed {
            return "求值中 DNS 解析失败（dns-failed 语义）"
        }
        if result.dnsCacheHit {
            return "域名解析缓存命中"
                + (result.resolvedIP.map { "（\($0)）" } ?? "")
        }
        if result.needsDNSResolution {
            return "需要先解析域名：配置含无 no-resolve 的 IP 类"
                + "规则，真实连接解析后结果可能不同"
        }
        return "无需为规则求值做 DNS 解析"
    }
}

// MARK: - 纯逻辑：临时规则时长

/// 临时规则时长预设文案与剩余时间（纯函数，可单测）。
/// 预设值本身来自 TemporaryRuleStore.durationPresets
/// （1 分钟–24 小时），界面不另定一套。
enum TemporaryRuleDuration {
    static func label(seconds: TimeInterval) -> String {
        let total = Int(seconds.rounded())
        if total < 3600 {
            return "\(max(1, total / 60)) 分钟"
        }
        let hours = total / 3600
        let minutes = (total % 3600) / 60
        return minutes == 0 ? "\(hours) 小时"
            : "\(hours) 小时 \(minutes) 分"
    }

    static func remainingText(expiresAt: Date?,
                              now: Date = Date()) -> String {
        guard let expiresAt else { return "长期有效（手动删除）" }
        let remaining = expiresAt.timeIntervalSince(now)
        if remaining <= 0 { return "已到期" }
        if remaining < 60 { return "剩不到 1 分钟" }
        if remaining < 3600 {
            return "剩 \(Int(remaining / 60)) 分钟"
        }
        if remaining < 86_400 {
            let hours = Int(remaining / 3600)
            let minutes = Int(remaining.truncatingRemainder(
                dividingBy: 3600) / 60)
            return minutes == 0 ? "剩 \(hours) 小时"
                : "剩 \(hours) 小时 \(minutes) 分"
        }
        return "剩 \(Int(remaining / 86_400)) 天"
    }
}

// MARK: - 纯逻辑：规则命中计数汇总

struct RuleHitCountRow: Identifiable, Equatable, Sendable {
    let raw: String
    let count: Int
    /// 占全部命中的比例 0–1。
    let share: Double
    var id: String { raw }
}

enum RuleHitCountSummary {
    static func total(_ counts: [String: Int]) -> Int {
        counts.values.filter { $0 > 0 }.reduce(0, +)
    }

    /// 按次数降序（并列按原文升序保证稳定），可截断条数。
    static func rows(_ counts: [String: Int],
                     limit: Int? = nil) -> [RuleHitCountRow] {
        let total = total(counts)
        guard total > 0 else { return [] }
        let sorted = counts
            .filter { $0.value > 0 }
            .sorted {
                $0.value != $1.value ? $0.value > $1.value
                    : $0.key < $1.key
            }
        let limited = limit.map { Array(sorted.prefix($0)) }
            ?? sorted
        return limited.map {
            RuleHitCountRow(raw: $0.key, count: $0.value,
                            share: Double($0.value)
                                / Double(total))
        }
    }
}

// MARK: - 纯逻辑：DNS 来源汇总

struct DNSSourceSummaryRow: Identifiable, Equatable, Sendable {
    let source: DNSResolutionSource
    let count: Int
    let averageMs: Double
    let share: Double
    var id: String { source.rawValue }
}

enum DNSSourceSummary {
    static func rows(
        _ records: [DNSResolutionRecord]) -> [DNSSourceSummaryRow] {
        guard !records.isEmpty else { return [] }
        let total = Double(records.count)
        return DNSResolutionLog.summary(records).map {
            DNSSourceSummaryRow(source: $0.source,
                                count: $0.count,
                                averageMs: $0.averageMs,
                                share: Double($0.count) / total)
        }
    }

    static func title(for source: DNSResolutionSource) -> String {
        switch source {
        case .cache: return "本地缓存"
        case .hosts: return "Host 映射"
        case .fakeIP: return "Fake-IP"
        case .upstreamPlain: return "明文上游"
        case .upstreamDoH: return "DoH 上游"
        case .upstreamDoT: return "DoT 上游"
        case .upstreamDoQ: return "DoQ 上游"
        case .script: return "脚本"
        case .rejected: return "规则拒绝"
        }
    }

    static func systemImage(
        for source: DNSResolutionSource) -> String {
        switch source {
        case .cache: return "tray.full.fill"
        case .hosts: return "list.bullet.rectangle"
        case .fakeIP: return "theatermasks"
        case .upstreamPlain: return "server.rack"
        case .upstreamDoH, .upstreamDoT, .upstreamDoQ:
            return "lock.shield"
        case .script: return "curlybraces"
        case .rejected: return "hand.raised.fill"
        }
    }
}

// MARK: - 纯逻辑：一键诊断报告组装

/// 把界面现有观测组装成 NetworkDiagnostics 输入。
/// 主动探测（STUN/DNS 泄漏）结果新鲜时喂入 NAT/泄漏
/// 两项（含证据行）；失败/取消只喂证据行、状态保持
/// unknown。没有数据源的项（IPv6/强制门户）保持 nil，
/// 报告如实标「未测」，不冒充通过。DNS 只采信新鲜记录，
/// 过期记录不冒充当前解析状态。
enum OneTapDiagnostics {
    static let dnsFreshness: TimeInterval = 600
    /// 主动探测结果有效期：网络切换后旧结论会误导，
    /// 过期即回「未测」，需重新点一键诊断。
    static let probeFreshness: TimeInterval = 600

    static func report(vpnConnected: Bool,
                       outboundNode: String?,
                       nodeLatencyMs: Int?,
                       latestDNS: DNSResolutionRecord?,
                       stun: STUNProbeResult? = nil,
                       dnsLeak: DNSLeakProbeResult? = nil,
                       now: Date = Date())
        -> NetworkDiagnosticReport {
        var input = NetworkDiagnosticInput()
        input.vpnConnected = vpnConnected
        input.outboundNode = vpnConnected ? outboundNode : nil
        // 未连接时延迟是旧数据，不计入结论。
        input.nodeLatencyMs = vpnConnected ? nodeLatencyMs : nil
        if let latestDNS,
           now.timeIntervalSince(latestDNS.timestamp)
               <= dnsFreshness {
            input.dnsElapsedMs = latestDNS.elapsedMs
            input.dnsSource = latestDNS.source
        }
        if let stun,
           now.timeIntervalSince(stun.finishedAt)
               <= probeFreshness {
            // 全部服务器无响应时 natType=.blocked 且
            // status=.failed：分类是真观测，照常喂入，
            // 证据行列明试过的服务器供人判断。
            input.natType = stun.natType
            input.natDetail = stun.detailLine
        }
        if let dnsLeak,
           now.timeIntervalSince(dnsLeak.finishedAt)
               <= probeFreshness {
            input.dnsLeak = dnsLeak.assessment
            input.dnsLeakDetail = dnsLeak.detailLine
        }
        return NetworkDiagnostics.report(input)
    }
}

// MARK: - Explain 求值（后台执行）

/// 按生效配置现场构建引擎求值：与 Tunnel 同一配置来源
/// （模块+覆盖层）、同一选择/出站模式/临时规则，规则集与
/// GeoIP 只用本地缓存（不触发下载）。SCRIPT 规则注入脚本
/// 求值器（不预取远程脚本，缓存缺失时按不命中处理）。
/// 本函数较重（解析配置/读缓存），调用方放后台任务。
enum ExplainRouteRunner {
    static func explain(host: String, port: Int,
                        transport: String,
                        selections: [String: String],
                        latencies: [String: Int])
        -> RouteExplanation {
        let profile = SurgeParser.parse(
            SharedConfig.effectiveProfileText()).profile
        let engine = RuleEngine(profile: profile)
        var merged = SharedConfig.loadSelections()
        merged.merge(selections) { _, new in new }
        engine.selections.merge(merged) { _, new in new }
        engine.latencies = latencies
        engine.outboundMode = SharedConfig.outboundMode()
        engine.applyTemporaryRules(TemporaryRuleStore.load())
        if profile.scripts.contains(where: {
            $0.type.lowercased() == "rule"
        }) {
            let scriptEngine = ScriptEngine(profile: profile)
            scriptEngine.ruleEngine = engine
            engine.scriptEvaluator = { [scriptEngine] request in
                scriptEngine.evaluateRuleScriptSync(
                    name: request.scriptName, request: request)
            }
        }
        RemoteResources.applyCached(profile: profile,
                                    engine: engine)
        GeoIPStore.shared.applyCached(profile: profile,
                                      engine: engine)
        GeoIPStore.asnShared.applyCached(profile: profile,
                                         engine: engine)
        let context = RuleMatchContext(protocolName: transport)
            .withCurrentNetwork()
        return engine.explain(host: host, port: port,
                              transport: transport,
                              context: context)
    }
}

// MARK: - 共用行

/// 工具入口行（诊断页/规则页共用）：图标徽标 + 标题 +
/// 副标题，套 NavigationLink 使用。
struct OrbitToolLinkRow: View {
    let title: String
    let subtitle: String
    let systemImage: String
    var tint: Color = OrbitTheme.accent

    var body: some View {
        OrbitDirectoryRow(title: title, subtitle: subtitle,
                          systemImage: systemImage, tint: tint)
            .accessibilityElement(children: .combine)
            .accessibilityLabel("\(title)，\(subtitle)")
    }
}

/// 一键诊断单项检查行（通过/警告/异常/未测）。
struct DiagnosticCheckRowView: View, Equatable {
    let check: DiagnosticCheck

    private var icon: String {
        switch check.status {
        case .pass: return "checkmark.circle.fill"
        case .warn: return "exclamationmark.triangle.fill"
        case .fail: return "xmark.circle.fill"
        case .unknown: return "questionmark.circle"
        }
    }
    private var tint: Color {
        switch check.status {
        case .pass: return OrbitTheme.success
        case .warn: return OrbitTheme.warning
        case .fail: return OrbitTheme.danger
        case .unknown: return .secondary
        }
    }

    var body: some View {
        HStack(alignment: .top, spacing: 10) {
            Image(systemName: icon)
                .foregroundStyle(tint)
                .frame(width: 22)
            VStack(alignment: .leading, spacing: 2) {
                Text(check.name)
                    .font(.subheadline.weight(.medium))
                Text(check.detail)
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            Spacer()
            Text(statusLabel)
                .font(.caption2.weight(.semibold))
                .foregroundStyle(tint)
                .padding(.horizontal, 7)
                .padding(.vertical, 3)
                .background(Capsule().fill(tint.opacity(0.12)))
                .fixedSize()
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(check.name)，\(statusLabel)，\(check.detail)")
    }

    private var statusLabel: String {
        switch check.status {
        case .pass: return "通过"
        case .warn: return "警告"
        case .fail: return "异常"
        case .unknown: return "未测"
        }
    }
}

/// 命中计数行：规则原文 + 次数 + 占比条。
struct RuleHitCountRowView: View, Equatable {
    let row: RuleHitCountRow

    var body: some View {
        VStack(alignment: .leading, spacing: 5) {
            HStack(spacing: 8) {
                Text(row.raw)
                    .font(.system(.footnote, design: .monospaced))
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
                Spacer(minLength: 8)
                Text("\(row.count) 次")
                    .font(.subheadline.monospacedDigit()
                        .weight(.semibold))
                    .foregroundStyle(OrbitTheme.accent)
                    .fixedSize()
            }
            HStack(spacing: 8) {
                GeometryReader { geo in
                    ZStack(alignment: .leading) {
                        Capsule().fill(
                            Color.secondary.opacity(0.16))
                        Capsule()
                            .fill(OrbitTheme.accent.gradient)
                            .frame(width: max(
                                6, geo.size.width
                                    * CGFloat(row.share)))
                    }
                }
                .frame(height: 6)
                Text(String(format: "%.1f%%", row.share * 100))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .fixedSize()
            }
            .accessibilityHidden(true)
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(row.raw)，命中 \(row.count) 次，"
            + "占 \(String(format: "%.1f", row.share * 100))%")
    }
}

/// DNS 来源汇总行：来源 + 次数/占比 + 平均耗时。
struct DNSSourceSummaryRowView: View, Equatable {
    let row: DNSSourceSummaryRow

    var body: some View {
        HStack(spacing: 10) {
            OrbitIconBadge(
                systemImage: DNSSourceSummary.systemImage(
                    for: row.source),
                tint: .teal, size: 26)
            VStack(alignment: .leading, spacing: 2) {
                Text(DNSSourceSummary.title(for: row.source))
                    .font(.subheadline.weight(.medium))
                Text("\(row.count) 次 · "
                     + String(format: "%.1f%%", row.share * 100))
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            Spacer()
            Text("平均 \(Int(row.averageMs.rounded())) ms")
                .font(.caption.monospacedDigit().weight(.medium))
                .foregroundStyle(.secondary)
                .fixedSize()
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(DNSSourceSummary.title(for: row.source))，"
            + "\(row.count) 次，平均 "
            + "\(Int(row.averageMs.rounded())) 毫秒")
    }
}

// MARK: - 解释路由 页

/// 解释路由 输入界面：host/port/TCP-UDP →
/// 命中规则、策略组展开、实际出站与 DNS 需求。
struct ExplainRouteView: View {
    @EnvironmentObject var state: AppState
    @State private var host: String
    @State private var port: String
    @State private var transportIndex = 0  // TCP/UDP/STUN/QUIC
    @State private var result: RouteExplanation?
    @State private var isRunning = false
    @State private var pasteMessage: String?
    @State private var didAutoRun = false
    /// 诊断页「粘贴 URL 解释路由」带入目标时自动求值一次。
    private let autoRun: Bool

    init(initialHost: String = "", initialPort: Int? = nil,
         autoRun: Bool = false) {
        _host = State(initialValue: initialHost)
        _port = State(initialValue: initialPort.map(String.init)
                      ?? "443")
        self.autoRun = autoRun
    }

    private var transport: String {
        ["TCP", "UDP", "STUN", "QUIC"][min(max(transportIndex, 0), 3)]
    }
    private var parsed: ExplainRouteInput.Parsed? {
        ExplainRouteInput.parse(host: host, port: port)
    }

    var body: some View {
        List {
            Section {
                TextField("域名或 IP，如 example.com",
                          text: $host)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .keyboardType(.URL)
                    .font(.system(.body, design: .monospaced))
                    .submitLabel(.go)
                    .onSubmit { run() }
                HStack(spacing: 8) {
                    OrbitCapsuleButton(
                        title: "粘贴 URL 并解释",
                        systemImage: "doc.on.clipboard",
                        prominent: true) {
                        pasteFromClipboard()
                    }
                    if !host.isEmpty {
                        OrbitCapsuleButton(
                            title: "清除",
                            systemImage: "xmark.circle") {
                            host = ""
                            result = nil
                            pasteMessage = nil
                        }
                    }
                    Spacer()
                }
                if let pasteMessage {
                    Label(pasteMessage,
                          systemImage: "exclamationmark.circle")
                        .font(.footnote)
                        .foregroundStyle(OrbitTheme.warning)
                }
                HStack(spacing: 10) {
                    Text("端口")
                    TextField("443", text: $port)
                        .keyboardType(.numberPad)
                        .multilineTextAlignment(.trailing)
                        .font(.system(.body, design: .monospaced))
                        .frame(width: 90)
                }
                OrbitGlassSegmentedControl(
                    items: [
                        .init(title: "TCP",
                              systemImage: "arrow.left.arrow.right"),
                        .init(title: "UDP",
                              systemImage: "bolt.horizontal"),
                        .init(title: "STUN",
                              systemImage: "phone.connection"),
                        .init(title: "QUIC",
                              systemImage: "bolt.fill"),
                    ],
                    selection: $transportIndex,
                    tint: OrbitTheme.accent)
                    .listRowInsets(EdgeInsets(
                        top: 6, leading: 16, bottom: 6,
                        trailing: 16))
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                if let message = ExplainRouteInput
                    .validationMessage(host: host, port: port),
                   !host.trimmingCharacters(
                       in: .whitespaces).isEmpty {
                    Label(message,
                          systemImage: "exclamationmark.circle")
                        .font(.footnote)
                        .foregroundStyle(OrbitTheme.warning)
                }
                Button {
                    run()
                } label: {
                    if isRunning {
                        HStack(spacing: 8) {
                            ProgressView()
                            Text("求值中…")
                        }
                    } else {
                        Label("解释路由",
                              systemImage: "arrow.triangle.branch")
                    }
                }
                .orbitPrimaryButton()
                .disabled(parsed == nil || isRunning)
                .listRowInsets(EdgeInsets(
                    top: 6, leading: 16, bottom: 6, trailing: 16))
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            } header: {
                OrbitSectionHeader(title: "目标",
                                   systemImage: "scope",
                                   tint: OrbitTheme.accent)
            } footer: {
                Text("按当前生效配置（含模块、覆盖层、临时规则、"
                     + "策略选择与出站模式）求值，不发真实连接、"
                     + "不做 DNS 解析；可直接粘贴完整 URL 或 "
                     + "host:port。负载均衡/智能组的轮询状态会"
                     + "随求值推进一格，与真实决策一致。")
            }
            .disabled(isRunning)

            if let result {
                resultSections(result)
            }
        }
        .orbitListStyle(accent: OrbitTheme.accent)
        .navigationTitle("解释路由")
        .animation(.easeInOut(duration: 0.25), value: result)
        .onAppear {
            if autoRun, !didAutoRun {
                didAutoRun = true
                run()
            }
        }
    }

    /// 一键粘贴：读剪贴板 → 提取 URL/主机 → 填入
    /// host/port 并立即求值；提取不到如实提示，不清空
    /// 已有输入。剪贴板只在点按时读取（系统会弹粘贴
    /// 授权提示，属 iOS 正常行为）。
    private func pasteFromClipboard() {
        guard let parsed = ExplainRouteInput.pasteCandidate(
            from: UIPasteboard.general.string) else {
            pasteMessage = "剪贴板里没有可识别的 URL 或域名，"
                + "先复制一条链接再试。"
            return
        }
        pasteMessage = nil
        host = parsed.host
        port = String(parsed.port)
        run()
    }

    @ViewBuilder
    private func resultSections(
        _ result: RouteExplanation) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                HStack(spacing: 6) {
                    Text(result.matchedRuleRaw ?? "无命中规则")
                        .font(.system(.body, design: .monospaced)
                            .weight(.semibold))
                        .textSelection(.enabled)
                    Spacer(minLength: 8)
                    if result.viaTemporaryRule {
                        Text("临时规则")
                            .font(.caption2.weight(.semibold))
                            .foregroundStyle(.orange)
                            .padding(.horizontal, 7)
                            .padding(.vertical, 3)
                            .background(Capsule().fill(
                                Color.orange.opacity(0.14)))
                            .fixedSize()
                    }
                }
                HStack(spacing: 8) {
                    if let type = result.matchedRuleType {
                        Text(type)
                            .font(.caption2.weight(.bold))
                            .foregroundStyle(OrbitTheme.accent)
                    }
                    if let policy = result.matchedPolicy {
                        PolicyPill(policy: policy)
                    }
                    Text("\(result.host)"
                         + (result.port.map { ":\($0)" } ?? "")
                         + " · \(result.transport)")
                        .font(.caption.monospacedDigit())
                        .foregroundStyle(.secondary)
                        .lineLimit(1)
                        .truncationMode(.middle)
                }
            }
            .padding(.vertical, 2)
        } header: {
            OrbitSectionHeader(title: "命中规则",
                               systemImage: "list.bullet.rectangle",
                               tint: .blue)
        }

        Section {
            if result.policyPath.isEmpty {
                Text("无策略组展开（直连、拒绝或节点直达）。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
            } else {
                ForEach(Array(result.policyPath.enumerated()),
                        id: \.offset) { index, step in
                    HStack(spacing: 10) {
                        Text("\(index + 1)")
                            .font(.caption2.monospacedDigit()
                                .weight(.semibold))
                            .foregroundStyle(.secondary)
                            .frame(width: 26, height: 26)
                            .background(Circle().fill(
                                Color.secondary.opacity(0.10)))
                        Text(step)
                            .font(.subheadline)
                            .textSelection(.enabled)
                        Spacer()
                    }
                    .padding(.vertical, 1)
                }
            }
        } header: {
            OrbitSectionHeader(
                title: "策略组展开",
                systemImage: "arrow.triangle.branch",
                count: result.policyPath.isEmpty
                    ? nil : result.policyPath.count,
                tint: OrbitTheme.accent)
        }

        Section {
            explainRow(title: "实际出站",
                       systemImage: "paperplane.fill",
                       tint: OrbitTheme.success,
                       value: "\(result.outboundNode)"
                           + "（\(result.outboundKind)）")
            explainRow(title: "出站模式",
                       systemImage: "arrow.triangle.branch",
                       tint: OrbitTheme.accent,
                       value: ExplainRoutePresentation
                           .outboundModeLabel(result.outboundMode))
            explainRow(title: "DNS",
                       systemImage: "network",
                       tint: .teal,
                       value: ExplainRoutePresentation
                           .dnsSummary(result))
            if let resolvedIP = result.resolvedIP,
               !result.isIPLiteral {
                explainRow(title: "解析缓存 IP",
                           systemImage: "tray.full.fill",
                           tint: .teal, value: resolvedIP)
            }
        } header: {
            OrbitSectionHeader(title: "出站与 DNS",
                               systemImage: "paperplane",
                               tint: OrbitTheme.success)
        }
    }

    private func explainRow(title: String, systemImage: String,
                            tint: Color,
                            value: String) -> some View {
        HStack(alignment: .top, spacing: 10) {
            OrbitIconLabel(title: title, systemImage: systemImage,
                           tint: tint)
            Spacer()
            Text(value)
                .foregroundStyle(.secondary)
                .multilineTextAlignment(.trailing)
                .textSelection(.enabled)
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel("\(title)：\(value)")
    }

    private func run() {
        guard let parsed = ExplainRouteInput.parse(
            host: host, port: port), !isRunning else { return }
        isRunning = true
        let selections = state.selections
        let latencies = state.latencies
        let transport = transport
        Task {
            let explanation = await Task.detached(
                priority: .userInitiated) {
                ExplainRouteRunner.explain(
                    host: parsed.host, port: parsed.port,
                    transport: transport,
                    selections: selections,
                    latencies: latencies)
            }.value
            result = explanation
            isRunning = false
        }
    }
}

// MARK: - 临时规则页（时长预设）

/// 临时规则编辑：规则原文 + 时长预设（1 分钟–24 小时）+
/// 断开清除标记；列表左滑/长按删除，到期自动失效。
struct TemporaryRulesEditorView: View {
    @State private var rules: [TemporaryRule] = []
    @State private var draft = ""
    @State private var selectedDuration: TimeInterval = 3600
    @State private var clearOnDisconnect = false
    @State private var errorMessage: String?
    @State private var now = Date()
    /// 渲染分页：临时规则存储无条数上限，整表进 List
    /// 在极端条数下拖慢滑动；60/页展开（删除下标与
    /// 全表前缀一致，onDelete 仍作用于全表）。
    @State private var renderLimit = OrbitRenderCaps
        .temporaryRulesPage

    var body: some View {
        List {
            Section {
                TextField("DOMAIN-SUFFIX,example.com,DIRECT",
                          text: $draft)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.system(.body, design: .monospaced))
                VStack(alignment: .leading, spacing: 8) {
                    Text("有效时长")
                        .font(.subheadline.weight(.medium))
                    LazyVGrid(
                        columns: [GridItem(
                            .adaptive(minimum: 76), spacing: 8)],
                        spacing: 8) {
                        ForEach(
                            TemporaryRuleStore.durationPresets,
                            id: \.self) { preset in
                            OrbitCapsuleButton(
                                title: TemporaryRuleDuration
                                    .label(seconds: preset),
                                prominent:
                                    selectedDuration == preset,
                                tint: .orange) {
                                selectedDuration = preset
                            }
                            .accessibilityAddTraits(
                                selectedDuration == preset
                                    ? .isSelected : [])
                        }
                    }
                }
                .padding(.vertical, 2)
                Toggle("断开连接时清除", isOn: $clearOnDisconnect)
                if let errorMessage {
                    Label(errorMessage,
                          systemImage: "xmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(OrbitTheme.danger)
                }
                Button {
                    add()
                } label: {
                    Label("添加临时规则",
                          systemImage: "clock.badge.plus")
                }
                .orbitPrimaryButton()
                .disabled(draft.trimmingCharacters(
                    in: .whitespaces).isEmpty)
                .listRowInsets(EdgeInsets(
                    top: 6, leading: 16, bottom: 6, trailing: 16))
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
            } header: {
                OrbitSectionHeader(title: "新增临时规则",
                                   systemImage: "clock.badge",
                                   tint: .orange)
            } footer: {
                Text("临时规则优先于 [Rule] 匹配，不写入配置文本；"
                     + "时长 1 分钟–24 小时，到期自动失效。"
                     + "新增/删除对运行中的隧道需重启连接生效，"
                     + "解释路由 会立即按新规则求值。")
            }

            Section {
                if rules.isEmpty {
                    EmptyStateView(
                        systemImage: "clock.badge",
                        title: "暂无临时规则",
                        message: "在上方添加；到期自动失效，"
                            + "左滑可提前删除。",
                        tint: .orange)
                } else {
                    ForEach(rules.prefix(
                        OrbitListPaging.visibleCount(
                            limit: renderLimit,
                            total: rules.count))) { rule in
                        temporaryRuleRow(rule)
                    }
                    .onDelete(perform: delete)
                    if rules.count > renderLimit {
                        OrbitShowMoreButton(
                            shown: OrbitListPaging.visibleCount(
                                limit: renderLimit,
                                total: rules.count),
                            total: rules.count) {
                            renderLimit = OrbitListPaging
                                .expandedLimit(
                                    current: renderLimit,
                                    total: rules.count,
                                    pageSize: OrbitRenderCaps
                                        .temporaryRulesPage)
                        }
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "临时规则",
                    systemImage: "list.bullet",
                    count: rules.isEmpty ? nil : rules.count,
                    tint: .orange)
            }
        }
        .orbitListStyle(accent: .orange)
        .navigationTitle("临时规则")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { reload() } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "arrow.clockwise",
                        tint: .orange)
                }
                .accessibilityLabel("刷新临时规则")
            }
        }
        .onAppear { reload() }
        .task {
            // 剩余时间与到期清理：30 秒一刷，列表很小不卡。
            while !Task.isCancelled {
                try? await Task.sleep(
                    nanoseconds: 30_000_000_000)
                if Task.isCancelled { break }
                reload()
            }
        }
    }

    private func temporaryRuleRow(
        _ rule: TemporaryRule) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(rule.raw)
                .font(.system(.body, design: .monospaced))
                .textSelection(.enabled)
            HStack(spacing: 8) {
                Label(TemporaryRuleDuration.remainingText(
                        expiresAt: rule.expiresAt, now: now),
                      systemImage: "clock")
                if let expiresAt = rule.expiresAt {
                    Text("到期 \(expiresAt.formatted(date: .abbreviated, time: .shortened))")
                }
                if rule.clearOnDisconnect {
                    Text("断开清除")
                        .font(.caption2.weight(.semibold))
                        .foregroundStyle(.orange)
                        .padding(.horizontal, 7)
                        .padding(.vertical, 3)
                        .background(Capsule().fill(
                            Color.orange.opacity(0.14)))
                }
            }
            .font(.caption.monospacedDigit())
            .foregroundStyle(.secondary)
        }
        .padding(.vertical, 2)
        .contextMenu {
            Button(role: .destructive) {
                delete(id: rule.id)
            } label: {
                Label("删除临时规则", systemImage: "trash")
            }
        }
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(rule.raw)，\(TemporaryRuleDuration.remainingText(expiresAt: rule.expiresAt, now: now))"
            + (rule.clearOnDisconnect ? "，断开清除" : ""))
    }

    private func reload() {
        now = Date()
        let loaded = TemporaryRuleStore.load()
        if loaded != rules { rules = loaded }
    }

    private func add() {
        guard TemporaryRuleStore.add(
            raw: draft, duration: selectedDuration,
            clearOnDisconnect: clearOnDisconnect) != nil else {
            errorMessage = "规则格式无法解析，请按 "
                + "类型,值,策略 填写，如 "
                + "DOMAIN-SUFFIX,example.com,DIRECT。"
            return
        }
        errorMessage = nil
        draft = ""
        reload()
    }

    private func delete(at offsets: IndexSet) {
        rules.remove(atOffsets: offsets)
        TemporaryRuleStore.save(rules)
    }

    private func delete(id: String) {
        rules.removeAll { $0.id == id }
        TemporaryRuleStore.save(rules)
    }
}

// MARK: - 规则命中计数页

/// 全部规则命中计数（次数降序，List 懒渲染）+ 重置。
struct RuleHitCountsView: View {
    @State private var rows: [RuleHitCountRow] = []
    @State private var total = 0
    @State private var searchText = ""
    @State private var showResetConfirm = false
    /// 分页 60/页（规则可达数千条）。
    @State private var renderLimit = OrbitListPaging.nodePageSize

    private var filtered: [RuleHitCountRow] {
        guard !searchText.isEmpty else { return rows }
        return rows.filter {
            $0.raw.localizedCaseInsensitiveContains(searchText)
        }
    }

    var body: some View {
        let visible = filtered
        return List {
            Section {
                if rows.isEmpty {
                    EmptyStateView(
                        systemImage: "chart.bar",
                        title: "暂无命中计数",
                        message: "开启连接并产生流量后，"
                            + "每条规则的命中次数会出现在这里。",
                        tint: .blue)
                } else if visible.isEmpty {
                    EmptyStateView(
                        systemImage: "magnifyingglass",
                        title: "没有匹配的规则",
                        message: "换个关键词试试。",
                        tint: .blue)
                } else {
                    ForEach(visible.prefix(
                        OrbitListPaging.visibleCount(
                            limit: renderLimit,
                            total: visible.count))) { row in
                        RuleHitCountRowView(row: row)
                    }
                    if renderLimit < visible.count {
                        OrbitShowMoreButton(
                            shown: OrbitListPaging.visibleCount(
                                limit: renderLimit,
                                total: visible.count),
                            total: visible.count) {
                            renderLimit = OrbitListPaging
                                .expandedLimit(current: renderLimit,
                                               total: visible.count)
                        }
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "命中计数",
                    systemImage: "chart.bar.fill",
                    count: rows.isEmpty ? nil : rows.count,
                    tint: .blue)
            } footer: {
                Text("共命中 \(total) 次，\(rows.count) 条规则。"
                     + "计数由隧道真实流量累计并跨进程保存；"
                     + "解释路由 求值不计入。")
            }
        }
        .orbitListStyle(accent: .blue)
        .navigationTitle("规则命中计数")
        .searchable(text: $searchText, prompt: "搜索规则原文")
        .onChange(of: searchText) { _ in
            renderLimit = OrbitListPaging.nodePageSize
        }
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { reload() } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "arrow.clockwise",
                        tint: .blue)
                }
                .accessibilityLabel("刷新命中计数")
            }
            ToolbarItem(placement: .topBarTrailing) {
                Button(role: .destructive) {
                    showResetConfirm = true
                } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "trash",
                        tint: OrbitTheme.danger)
                }
                .disabled(rows.isEmpty)
                .accessibilityLabel("重置命中计数")
            }
        }
        .confirmationDialog(
            "重置全部命中计数？",
            isPresented: $showResetConfirm,
            titleVisibility: .visible) {
            Button("重置", role: .destructive) { reset() }
            Button("取消", role: .cancel) {}
        } message: {
            Text("已保存的计数立即清零；运行中的隧道内存计数"
                 + "可能在下次落盘时合并回来，重启连接后"
                 + "彻底清零。")
        }
        .onAppear { reload() }
    }

    private func reload() {
        Task {
            let loaded = await Task.detached(priority: .utility) {
                let counts = RuleHitCountStore.load()
                return (RuleHitCountSummary.rows(counts),
                        RuleHitCountSummary.total(counts))
            }.value
            if loaded.0 != rows { rows = loaded.0 }
            if loaded.1 != total { total = loaded.1 }
        }
    }

    private func reset() {
        RuleHitCountStore.save([:])
        rows = []
        total = 0
    }
}

// MARK: - DNS 来源汇总页

/// DNS 解析来源汇总（次数/占比/平均耗时）+ 最近记录。
struct DNSSourceSummaryView: View {
    @EnvironmentObject var vpn: VPNManager
    @State private var records: [DNSResolutionRecord] = []
    @State private var summaryRows: [DNSSourceSummaryRow] = []

    /// 最近记录展示上限（汇总基于全部已载记录）。
    private static let recentLimit = 100

    var body: some View {
        List {
            Section {
                if summaryRows.isEmpty {
                    EmptyStateView(
                        systemImage: "network",
                        title: "暂无 DNS 来源记录",
                        message: "开启连接并产生域名解析后，"
                            + "这里按来源（缓存/Host/Fake-IP/"
                            + "上游等）汇总次数与耗时。",
                        tint: .teal)
                } else {
                    ForEach(summaryRows) { row in
                        DNSSourceSummaryRowView(row: row)
                    }
                }
            } header: {
                OrbitSectionHeader(
                    title: "来源汇总",
                    systemImage: "chart.pie.fill",
                    count: records.isEmpty
                        ? nil : records.count,
                    tint: .teal)
            } footer: {
                Text("基于最近 \(records.count) 条解析记录"
                     + "（上限 \(DNSResolutionLog.capacity) 条）"
                     + "汇总；平均耗时为该来源全部记录均值。")
            }

            if !records.isEmpty {
                Section {
                    ForEach(Array(records.prefix(
                        Self.recentLimit).enumerated()),
                            id: \.offset) { _, record in
                        dnsRecordRow(record)
                    }
                } header: {
                    OrbitSectionHeader(
                        title: "最近解析",
                        systemImage: "list.bullet",
                        count: min(records.count,
                                   Self.recentLimit),
                        tint: .teal)
                } footer: {
                    if records.count > Self.recentLimit {
                        Text("仅显示最近 \(Self.recentLimit) 条。")
                    }
                }
            }
        }
        .orbitListStyle(accent: .teal)
        .navigationTitle("DNS 来源")
        .toolbar {
            ToolbarItem(placement: .topBarTrailing) {
                Button { reload() } label: {
                    OrbitToolbarIconLabel(
                        systemImage: "arrow.clockwise",
                        tint: .teal)
                }
                .accessibilityLabel("刷新 DNS 来源")
            }
        }
        .onAppear { reload() }
    }

    private func dnsRecordRow(
        _ record: DNSResolutionRecord) -> some View {
        VStack(alignment: .leading, spacing: 3) {
            HStack(spacing: 8) {
                Text(record.domain)
                    .font(.subheadline.weight(.medium))
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer(minLength: 8)
                Text("\(record.elapsedMs) ms")
                    .font(.caption.monospacedDigit())
                    .foregroundStyle(.secondary)
                    .fixedSize()
            }
            HStack(spacing: 6) {
                Text(record.queryType)
                    .font(.caption2.weight(.bold))
                    .foregroundStyle(.teal)
                Text(DNSSourceSummary.title(for: record.source)
                     + (record.upstream.map { " · \($0)" }
                        ?? ""))
                    .font(.caption)
                    .foregroundStyle(.secondary)
                    .lineLimit(1)
                    .truncationMode(.middle)
                Spacer()
                Text(orbitTimeString(record.timestamp))
                    .font(.caption2.monospacedDigit())
                    .foregroundStyle(.secondary)
            }
            if !record.answers.isEmpty {
                Text(record.answers.joined(separator: ", "))
                    .font(.system(.caption2, design: .monospaced))
                    .foregroundStyle(.secondary)
                    .lineLimit(2)
                    .truncationMode(.middle)
                    .textSelection(.enabled)
            }
        }
        .padding(.vertical, 2)
        .accessibilityElement(children: .combine)
        .accessibilityLabel(
            "\(record.domain) \(record.queryType)，来源"
            + "\(DNSSourceSummary.title(for: record.source))，"
            + "\(record.elapsedMs) 毫秒")
    }

    private func reload() {
        Task {
            // 兜底模式先回拉隧道 DNS 记录再读。
            await vpn.fetchTunnelSnapshot()
            let loaded = await Task.detached(priority: .utility) {
                let records = DNSResolutionLog.load()
                return (records, DNSSourceSummary.rows(records))
            }.value
            if loaded.0 != records { records = loaded.0 }
            if loaded.1 != summaryRows {
                summaryRows = loaded.1
            }
        }
    }
}
