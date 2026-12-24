import SwiftUI
import UIKit
import CryptoKit

// MARK: - Tailscale 官方加入方式 UI
//
// 官方三种加入方式（tailscale up 语义）：
// 1. 账号登录：交互登录生成授权链接，浏览器完成账号
//    登录批准后设备加入 tailnet（interactive-login）；
// 2. Auth Key：管理后台生成 auth key（可复用/一次性、
//    可带标签）粘贴加入（auth-key）；
// 3. Headscale：自建控制服务器（control-url）+ auth key
//    或交互登录。
// 本文件只负责表单状态与段条目生成；保存由 NodeEditorView
// 把条目写入 [Tailscale <段名>] 段。auth key 只进配置
// 文本（加密落盘），不记日志、不显示明文回填之外副本。

enum TailscaleJoinMethod: String, CaseIterable {
    case login = "账号登录"
    case authKey = "Auth Key"
    case headscale = "Headscale"
}

struct TailscaleJoinState {
    var method: TailscaleJoinMethod = .login
    var authKey = ""
    var controlURL = ""
    /// Headscale 下用交互登录代替 auth key。
    var headscaleInteractive = false
    var hostname = ""
    var acceptRoutes = true
    var acceptDNS = true
    /// ""=不用出口节点，auto=自动，其余为设备名/IP。
    var exitNode = ""
    var advertiseExitNode = false
    var advertiseRoutes = ""
    var tags = ""
    var ephemeral = false
    var allowPeerAccess = false
    var acceptIncoming = false
    var derpOnly = false
    var preferIPv6 = false
    var autoMagicDNSRule = false
    var dnsServer = ""
    var mtu = ""
    var listenPort = ""
    var idleTimeout = ""
    var peerPassthroughPorts = ""
    var magicDNSShortName = ""

    /// 从已解析节点（段合并后的 ts-* options）回填。
    static func load(from node: ProxyNode?) -> TailscaleJoinState {
        var state = TailscaleJoinState()
        state.hostname = Self.defaultHostname()
        guard let node else { return state }
        func opt(_ key: String) -> String {
            (node.option("ts-" + key) ?? "")
                .trimmingCharacters(in: .whitespaces)
        }
        func bool(_ key: String, default fallback: Bool) -> Bool {
            let raw = opt(key).lowercased()
            if raw.isEmpty { return fallback }
            return ["true", "1", "yes", "on"].contains(raw)
        }
        state.authKey = opt("auth-key")
        state.controlURL = opt("control-url")
        let interactive = bool("interactive-login", default: false)
        let official = state.controlURL.isEmpty
            || SharedConfig.normalizedTailscaleControlURL(
                state.controlURL)
                == "https://controlplane.tailscale.com"
        if !official {
            state.method = .headscale
            state.headscaleInteractive = interactive
                && state.authKey.isEmpty
        } else if interactive || state.authKey.isEmpty {
            state.method = .login
        } else {
            state.method = .authKey
        }
        let host = opt("hostname")
        if !host.isEmpty { state.hostname = host }
        state.acceptRoutes = bool("accept-routes", default: true)
        state.acceptDNS = bool("accept-dns", default: true)
        state.exitNode = opt("exit-node")
        state.advertiseExitNode = bool(
            "advertise-exit-node", default: false)
        state.advertiseRoutes = opt("advertise-routes")
        state.tags = opt("tags")
        state.ephemeral = bool("ephemeral", default: false)
        state.allowPeerAccess = bool(
            "allow-peer-access", default: false)
        state.acceptIncoming = bool(
            "accept-incoming", default: false)
        state.derpOnly = bool("derp-only", default: false)
        state.preferIPv6 = bool("prefer-ipv6", default: false)
        state.autoMagicDNSRule = bool(
            "auto-add-magic-dns-rule", default: false)
        state.dnsServer = opt("dns-server")
        state.mtu = opt("mtu")
        state.listenPort = opt("listen-port")
        // 旧名 idle-keepalive 回填到 idle-timeout，
        // 保存统一写新名。
        state.idleTimeout = opt("idle-timeout").isEmpty
            ? opt("idle-keepalive") : opt("idle-timeout")
        state.peerPassthroughPorts = opt(
            "peer-passthrough-ports")
        state.magicDNSShortName = opt("magic-dns-short-name")
        return state
    }

    /// 设备名预填：本机名净化为 DNS 标签，失败用 orbit-ios。
    static func defaultHostname() -> String {
        let raw = UIDevice.current.name.lowercased()
        let cleaned = raw.map {
            $0.isASCII && ($0.isLetter || $0.isNumber) ? $0 : "-"
        }
        var name = String(cleaned)
        while name.contains("--") {
            name = name.replacingOccurrences(of: "--", with: "-")
        }
        name = name.trimmingCharacters(
            in: CharacterSet(charactersIn: "-"))
        return name.isEmpty ? "orbit-ios" : String(name.prefix(63))
    }

    /// 保存前校验：返回大白话错误，nil 为通过。
    func validationError() -> String? {
        let key = authKey.trimmingCharacters(in: .whitespaces)
        switch method {
        case .login:
            break
        case .authKey:
            if key.isEmpty {
                return "还没填 Auth Key：在 Tailscale 管理后台 "
                    + "Settings → Keys 生成后粘贴。"
            }
            if !key.hasPrefix("tskey-auth-") {
                return "Auth Key 应以 tskey-auth- 开头，"
                    + "请确认复制的是 auth key 而不是 API 密钥。"
            }
        case .headscale:
            let url = controlURL
                .trimmingCharacters(in: .whitespaces)
            if url.isEmpty {
                return "还没填 Headscale 服务器地址，"
                    + "如 https://headscale.example.com。"
            }
            guard url.hasPrefix("https://")
                    || url.hasPrefix("http://"),
                  URL(string: url)?.host != nil else {
                return "Headscale 地址应为 https://域名 形式，"
                    + "不要带路径。"
            }
            if !headscaleInteractive, key.isEmpty {
                return "还没填 Headscale 的 auth key"
                    + "（服务器上 headscale preauthkeys create 生成），"
                    + "或打开下方交互登录。"
            }
        }
        let host = hostname.trimmingCharacters(in: .whitespaces)
        if !host.isEmpty,
           !host.allSatisfy({
               $0.isASCII
                   && ($0.isLetter || $0.isNumber || $0 == "-")
           }) {
            return "设备名只能用英文字母、数字和连字符。"
        }
        for tag in tags.split(separator: ",") {
            let trimmed = tag.trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty, !trimmed.hasPrefix("tag:") {
                return "标签应以 tag: 开头，如 tag:server。"
            }
        }
        if !mtu.trimmingCharacters(in: .whitespaces).isEmpty,
           Int(mtu.trimmingCharacters(in: .whitespaces))
               .map({ !(576...1420).contains($0) }) ?? true {
            return "MTU 应为 576-1420，或留空用默认。"
        }
        if !listenPort.trimmingCharacters(
                in: .whitespaces).isEmpty,
           Int(listenPort.trimmingCharacters(
                in: .whitespaces))
               .map({ !(0...65535).contains($0) }) ?? true {
            return "listen-port 应为 0-65535 的端口号，或留空。"
        }
        if !idleTimeout.trimmingCharacters(
                in: .whitespaces).isEmpty,
           Int(idleTimeout.trimmingCharacters(
                in: .whitespaces))
               .map({ $0 < -1 }) ?? true {
            return "idle-timeout 应为秒数，0 或 -1 表示不回收，或留空。"
        }
        for part in peerPassthroughPorts.split(separator: ",") {
            let text = part.trimmingCharacters(in: .whitespaces)
            if !text.isEmpty,
               Int(text).map({ !(1...65535).contains($0) })
                   ?? true {
                return "peer-passthrough-ports 应为逗号分隔的端口号，如 22,8080。"
            }
        }
        for route in advertiseRoutes.split(separator: ",") {
            let trimmed = route
                .trimmingCharacters(in: .whitespaces)
            if !trimmed.isEmpty, !trimmed.contains("/") {
                return "宣告子网应为 CIDR 形式，如 192.168.1.0/24。"
            }
        }
        return nil
    }

    /// 段条目（键 -> 值；空值表示删除该条目）。
    /// 开关写明确 true/false，不靠缺省猜。
    func sectionEntries() -> [(String, String)] {
        let key = authKey.trimmingCharacters(in: .whitespaces)
        let url = controlURL.trimmingCharacters(in: .whitespaces)
        let interactive: Bool
        let writeKey: String
        let writeURL: String
        switch method {
        case .login:
            interactive = true; writeKey = ""; writeURL = ""
        case .authKey:
            interactive = false; writeKey = key; writeURL = ""
        case .headscale:
            interactive = headscaleInteractive
            writeKey = headscaleInteractive ? "" : key
            writeURL = url
        }
        func boolText(_ value: Bool) -> String {
            value ? "true" : "false"
        }
        return [
            ("interactive-login", boolText(interactive)),
            ("auth-key", writeKey),
            ("control-url", writeURL),
            ("hostname", hostname
                .trimmingCharacters(in: .whitespaces)),
            ("accept-routes", boolText(acceptRoutes)),
            ("accept-dns", boolText(acceptDNS)),
            ("exit-node", exitNode
                .trimmingCharacters(in: .whitespaces)),
            ("advertise-exit-node", boolText(advertiseExitNode)),
            ("advertise-routes", advertiseRoutes
                .trimmingCharacters(in: .whitespaces)),
            ("tags", tags.trimmingCharacters(in: .whitespaces)),
            ("ephemeral", boolText(ephemeral)),
            ("allow-peer-access", boolText(allowPeerAccess)),
            ("accept-incoming", boolText(acceptIncoming)),
            ("derp-only", boolText(derpOnly)),
            ("prefer-ipv6", boolText(preferIPv6)),
            ("auto-add-magic-dns-rule",
             boolText(autoMagicDNSRule)),
            ("dns-server", dnsServer
                .trimmingCharacters(in: .whitespaces)),
            ("mtu", mtu.trimmingCharacters(in: .whitespaces)),
            ("listen-port", listenPort
                .trimmingCharacters(in: .whitespaces)),
            ("idle-timeout", idleTimeout
                .trimmingCharacters(in: .whitespaces)),
            ("idle-keepalive", ""),
            ("peer-passthrough-ports", peerPassthroughPorts
                .trimmingCharacters(in: .whitespaces)),
            ("magic-dns-short-name", magicDNSShortName
                .trimmingCharacters(in: .whitespaces)),
        ]
    }
}

/// Tailscale 加入区：三选一卡片 + 对应表单 + 状态 +
/// 官方选项开关。状态由隧道上报落 App Group，本页轮询。
struct TailscaleJoinSection: View {
    @Binding var join: TailscaleJoinState
    /// 节点名/段名（状态归属与登出作用域）。
    let nodeName: String
    let sectionName: String
    @Environment(\.openURL) private var openURL
    @State private var status: SharedConfig.TailscaleStatus?
    @State private var hasIdentity = false
    @State private var confirmLogout = false
    @State private var copied = false

    private var controlURLForScope: String {
        join.method == .headscale ? join.controlURL : ""
    }

    var body: some View {
        Group {
            Section {
                ForEach(TailscaleJoinMethod.allCases,
                        id: \.self) { method in
                    Button {
                        join.method = method
                    } label: {
                        HStack(spacing: 10) {
                            Image(systemName: join.method == method
                                  ? "largecircle.fill.circle"
                                  : "circle")
                                .foregroundStyle(
                                    join.method == method
                                        ? OrbitTheme.accent
                                        : .secondary)
                            VStack(alignment: .leading, spacing: 2) {
                                Text(method.rawValue)
                                    .foregroundStyle(.primary)
                                Text(subtitle(for: method))
                                    .font(.caption)
                                    .foregroundStyle(.secondary)
                            }
                            Spacer()
                        }
                        .contentShape(Rectangle())
                    }
                    .buttonStyle(.plain)
                }
                methodForm
            } header: {
                OrbitSectionHeader(
                    title: "加入 Tailscale",
                    systemImage:
                        "point.3.connected.trianglepath.dotted",
                    tint: .indigo)
            } footer: {
                Text("保存后开启连接，隧道会按所选方式注册本机；"
                     + "账号登录的授权链接会显示在下方状态区。")
            }
            statusSection
            optionsSection
        }
        .task { await pollStatus() }
        .confirmationDialog(
            "登出 Tailscale？",
            isPresented: $confirmLogout,
            titleVisibility: .visible) {
            Button("登出并删除本机身份", role: .destructive) {
                SharedConfig.deleteTailscaleIdentity(
                    nodeName: nodeName,
                    controlURL: controlURLForScope,
                    sectionName: sectionName)
                status = nil
                hasIdentity = false
            }
            Button("取消", role: .cancel) {}
        } message: {
            Text("删除后需重新登录或用新 auth key 加入；"
                 + "管理后台里的旧设备需手动删除。"
                 + "登出后请断开并重新连接隧道生效。")
        }
    }

    private func subtitle(for method: TailscaleJoinMethod) -> String {
        switch method {
        case .login: return "浏览器登录 Tailscale 账号批准本机"
        case .authKey: return "粘贴管理后台生成的 auth key"
        case .headscale: return "自建 Headscale 控制服务器"
        }
    }

    @ViewBuilder
    private var methodForm: some View {
        switch join.method {
        case .login:
            Label("保存并连接后，下方会出现授权链接，"
                  + "在浏览器登录你的 Tailscale 账号批准即可。",
                  systemImage: "person.crop.circle.badge.checkmark")
                .font(.footnote)
                .foregroundStyle(.secondary)
        case .authKey:
            VStack(alignment: .leading, spacing: 4) {
                Text("Auth Key *")
                    .font(.subheadline.weight(.medium))
                SecureField("tskey-auth-…", text: $join.authKey)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Text("在 Tailscale 管理后台 Settings → Keys → "
                     + "Generate auth key 生成；可复用/一次性、"
                     + "可带标签。密钥只存本机配置，不记日志。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
                Button {
                    openURL(URL(
                        string: "https://login.tailscale.com/admin/settings/keys")!)
                } label: {
                    OrbitIconLabel(title: "打开管理后台生成",
                                   systemImage: "safari",
                                   tint: .indigo)
                }
            }
        case .headscale:
            VStack(alignment: .leading, spacing: 4) {
                Text("Headscale 服务器地址 *")
                    .font(.subheadline.weight(.medium))
                TextField("https://headscale.example.com",
                          text: $join.controlURL)
                    .keyboardType(.URL)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Text("自建控制服务器地址，不要带路径。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            Toggle(isOn: $join.headscaleInteractive) {
                HStack(spacing: 6) {
                    Text("交互登录")
                    Text(join.headscaleInteractive ? "开" : "关")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(
                            join.headscaleInteractive
                                ? OrbitTheme.success : .secondary)
                }
            }
            if !join.headscaleInteractive {
                VStack(alignment: .leading, spacing: 4) {
                    Text("Auth Key *")
                        .font(.subheadline.weight(.medium))
                    SecureField("服务器生成的 preauth key",
                                text: $join.authKey)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Text("在 Headscale 服务器执行 "
                         + "headscale preauthkeys create 生成。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        }
    }

    @ViewBuilder
    private var statusSection: some View {
        Section {
            statusRow
            if let authURL = status?.authURL,
               status?.state == "waiting-auth",
               let url = URL(string: authURL) {
                Button {
                    openURL(url)
                } label: {
                    Text("在浏览器打开授权链接")
                }
                .orbitPrimaryButton()
                .listRowBackground(Color.clear)
                .listRowSeparator(.hidden)
                Button {
                    UIPasteboard.general.string = authURL
                    copied = true
                } label: {
                    OrbitIconLabel(
                        title: copied ? "已复制" : "复制授权链接",
                        systemImage: "doc.on.doc", tint: .indigo)
                }
            }
            if hasIdentity || status?.state == "joined" {
                Button(role: .destructive) {
                    confirmLogout = true
                } label: {
                    OrbitIconLabel(title: "登出 / 重新加入",
                                   systemImage:
                                       "person.crop.circle.badge.xmark",
                                   tint: OrbitTheme.danger)
                }
            }
        } header: {
            OrbitSectionHeader(title: "加入状态",
                               systemImage: "checkmark.seal",
                               tint: .indigo)
        } footer: {
            Text("状态由运行中的隧道上报；未连接时显示上次状态。"
                 + "等待授权时链接有效期有限，过期后重新连接生成。")
        }
    }

    @ViewBuilder
    private var statusRow: some View {
        switch status?.state {
        case "waiting-auth":
            Label("等待授权：打开下方链接登录批准",
                  systemImage: "hourglass")
                .foregroundStyle(OrbitTheme.warning)
        case "joined":
            VStack(alignment: .leading, spacing: 4) {
                Label("已加入"
                      + (status?.tailnet.map { " · \($0)" } ?? ""),
                      systemImage: "checkmark.circle.fill")
                    .foregroundStyle(OrbitTheme.success)
                if let addresses = status?.addresses,
                   !addresses.isEmpty {
                    Text("本机 IP：" + addresses.joined(separator: "、"))
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                if let online = status?.onlinePeerCount,
                   let total = status?.peerCount {
                    Text("对端在线 \(online) / 共 \(total)")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
        case "error":
            Label(status?.message ?? "加入失败，看运行日志",
                  systemImage: "xmark.circle.fill")
                .font(.footnote)
                .foregroundStyle(OrbitTheme.danger)
        default:
            Label(hasIdentity
                  ? "已有本机身份，连接后显示加入状态"
                  : "未加入：选好方式保存并连接",
                  systemImage: "circle.dashed")
                .foregroundStyle(.secondary)
        }
    }

    private var optionsSection: some View {
        Section {
            VStack(alignment: .leading, spacing: 4) {
                Text("设备名")
                    .font(.subheadline.weight(.medium))
                TextField("如 orbit-ios", text: $join.hostname)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Text("在 tailnet 里显示的名字，只能用字母、数字、连字符。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            toggleRow("接受子网路由 accept-routes",
                      hint: "默认开；访问对端通告的局域网网段需要。",
                      isOn: $join.acceptRoutes)
            toggleRow("接受 DNS accept-dns",
                      hint: "默认开；用 MagicDNS 按设备名访问对端。",
                      isOn: $join.acceptDNS)
            VStack(alignment: .leading, spacing: 4) {
                Text("出口节点 exit-node")
                    .font(.subheadline.weight(.medium))
                TextField("留空不用，auto 自动，或填设备名/IP",
                          text: $join.exitNode)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Text("选定后经本节点的流量从该设备出口；"
                     + "对方需先通告为出口节点并获批准。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            toggleRow("通告为出口节点 advertise-exit-node",
                      hint: "默认关；开后需管理员在后台批准。",
                      isOn: $join.advertiseExitNode)
            VStack(alignment: .leading, spacing: 4) {
                Text("宣告子网 advertise-routes")
                    .font(.subheadline.weight(.medium))
                TextField("如 192.168.1.0/24，多个逗号分隔",
                          text: $join.advertiseRoutes)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Text("把本机所在局域网网段通告给 tailnet，"
                     + "需管理员批准后对端才能访问。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            VStack(alignment: .leading, spacing: 4) {
                Text("标签 tags")
                    .font(.subheadline.weight(.medium))
                TextField("如 tag:server，多个逗号分隔",
                          text: $join.tags)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                Text("注册时请求的设备标签，需 ACL 允许。")
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
            toggleRow("临时节点 ephemeral",
                      hint: "默认关；开后离线即从 tailnet 自动移除。",
                      isOn: $join.ephemeral)
            toggleRow("允许对端访问本机 allow-peer-access",
                      hint: "默认关；开后对端可访问本机直通端口服务。",
                      isOn: $join.allowPeerAccess)
            toggleRow("接受入站 accept-incoming",
                      hint: "默认关；开后对端入站流量按规则处理。",
                      isOn: $join.acceptIncoming)
            toggleRow("仅 DERP 中继 derp-only",
                      hint: "默认关；开后不直连打洞，只走 DERP 中继。",
                      isOn: $join.derpOnly)
            toggleRow("优先 IPv6 prefer-ipv6",
                      hint: "默认关；开后对端地址优先选 IPv6。",
                      isOn: $join.preferIPv6)
            toggleRow("MagicDNS 自动规则 auto-add-magic-dns-rule",
                      hint: "默认关；开后自动加 MagicDNS 域名规则走本节点。",
                      isOn: $join.autoMagicDNSRule)
            textRow("DNS 服务器 dns-server",
                    placeholder: "如 100.100.100.100，可留空",
                    hint: "隧道内 DNS，多个逗号分隔；留空用 MagicDNS。",
                    text: $join.dnsServer)
            textRow("MTU mtu",
                    placeholder: "留空用默认（1280）",
                    hint: "576-1420；大包丢时可调小。",
                    text: $join.mtu)
            textRow("直连监听端口 listen-port",
                    placeholder: "留空随机，如 41641",
                    hint: "固定 UDP 监听端口便于防火墙放行。",
                    text: $join.listenPort)
            textRow("空闲超时 idle-timeout（秒）",
                    placeholder: "留空/0 不回收",
                    hint: "空闲多久回收连接，0 或 -1 不回收。",
                    text: $join.idleTimeout)
            textRow("直通端口 peer-passthrough-ports",
                    placeholder: "如 22,8080，可留空",
                    hint: "允许对端直达本机这些端口（需开 allow-peer-access）。",
                    text: $join.peerPassthroughPorts)
            textRow("MagicDNS 短名 magic-dns-short-name",
                    placeholder: "可留空",
                    hint: "MagicDNS 短名后缀，一般不用填。",
                    text: $join.magicDNSShortName)
        } header: {
            OrbitSectionHeader(title: "Tailscale 选项",
                               systemImage: "slider.horizontal.3",
                               tint: .indigo)
        }
    }

    private func textRow(_ label: String,
                         placeholder: String, hint: String,
                         text: Binding<String>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.subheadline.weight(.medium))
            TextField(placeholder, text: text)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
            Text(hint)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func toggleRow(_ label: String, hint: String,
                           isOn: Binding<Bool>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Toggle(isOn: isOn) {
                HStack(spacing: 6) {
                    Text(label)
                    Text(isOn.wrappedValue ? "开" : "关")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(isOn.wrappedValue
                                         ? OrbitTheme.success
                                         : .secondary)
                }
            }
            Text(hint)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    /// 轮询隧道上报状态（等待授权时链接出现即显示）。
    private func pollStatus() async {
        while !Task.isCancelled {
            status = SharedConfig.tailscaleStatus(
                nodeName: nodeName,
                controlURL: controlURLForScope,
                sectionName: sectionName)
            hasIdentity = SharedConfig.storedTailscaleIdentity(
                nodeName: nodeName,
                controlURL: controlURLForScope,
                sectionName: sectionName) != nil
            try? await Task.sleep(nanoseconds: 2_000_000_000)
        }
    }
}

// MARK: - WireGuard 官方密钥/Peer UI
//
// 官方 wg 语义：本机私钥（生成或导入）+ peer 公钥/
// 预共享密钥/AllowedIPs/Endpoint/PersistentKeepalive。
// 私钥只进配置段（加密落盘），不记日志。

struct WireGuardEditState {
    var privateKey = ""
    var selfIP = ""
    var selfIPv6 = ""
    var dnsServer = ""
    var mtu = ""
    var peerPublicKey = ""
    var peerPresharedKey = ""
    var peerAllowedIPs = "0.0.0.0/0, ::/0"
    var peerEndpoint = ""
    var peerKeepalive = "25"
    var allowPeerAccess = false
    var acceptIncoming = false
    var listenPort = ""
    var preferIPv6 = false
    var peerPassthroughPorts = ""
    var privateKeyKeystoreName = ""
    var peerClientID = ""

    static func load(from node: ProxyNode?) -> WireGuardEditState {
        var state = WireGuardEditState()
        guard let node else { return state }
        func opt(_ key: String) -> String {
            (node.option("wg-" + key) ?? "")
                .trimmingCharacters(in: .whitespaces)
        }
        state.privateKey = opt("private-key")
        state.selfIP = opt("self-ip")
        state.selfIPv6 = opt("self-ip-v6")
        state.dnsServer = opt("dns-server")
        state.mtu = opt("mtu")
        state.listenPort = opt("listen-port")
        state.allowPeerAccess = ["true", "1", "yes", "on"]
            .contains(opt("allow-peer-access").lowercased())
        state.acceptIncoming = ["true", "1", "yes", "on"]
            .contains(opt("accept-incoming").lowercased())
        state.preferIPv6 = ["true", "1", "yes", "on"]
            .contains(opt("prefer-ipv6").lowercased())
        state.peerPassthroughPorts = opt(
            "peer-passthrough-ports")
        state.privateKeyKeystoreName = opt(
            "private-key-keystore-name")
        if let json = node.option("wg-peers"),
           let data = json.data(using: .utf8),
           let peers = try? JSONSerialization.jsonObject(
               with: data) as? [[String: String]],
           let peer = peers.first {
            state.peerPublicKey = peer["public-key"] ?? ""
            state.peerPresharedKey = peer["preshared-key"] ?? ""
            if let allowed = peer["allowed-ips"], !allowed.isEmpty {
                state.peerAllowedIPs = allowed
            }
            state.peerEndpoint = peer["endpoint"] ?? ""
            if let keepalive = peer["keepalive"]
                ?? peer["persistent-keepalive"],
               !keepalive.isEmpty {
                state.peerKeepalive = keepalive
            }
            state.peerClientID = peer["client-id"] ?? ""
        }
        return state
    }

    /// 本机公钥（由私钥派生，给服务端登记用）。
    var publicKey: String? {
        guard let data = Data(base64Encoded: privateKey),
              data.count == 32,
              let key = try? Curve25519.KeyAgreement
                  .PrivateKey(rawRepresentation: data) else {
            return nil
        }
        return key.publicKey.rawRepresentation
            .base64EncodedString()
    }

    mutating func generateKeyPair() {
        let key = Curve25519.KeyAgreement.PrivateKey()
        privateKey = key.rawRepresentation.base64EncodedString()
    }

    func validationError() -> String? {
        func isKey(_ text: String) -> Bool {
            Data(base64Encoded: text)?.count == 32
        }
        if privateKey.isEmpty,
           privateKeyKeystoreName
               .trimmingCharacters(in: .whitespaces).isEmpty {
            return "还没填本机私钥：点「生成密钥对」、粘贴已有私钥，或填 Keystore 私钥条目名。"
        }
        if !privateKey.isEmpty, !isKey(privateKey) {
            return "本机私钥应为 32 字节的 base64（wg genkey 格式）。"
        }
        if peerPublicKey.isEmpty {
            return "还没填对端公钥（服务端的 PublicKey）。"
        }
        if !isKey(peerPublicKey) {
            return "对端公钥应为 32 字节的 base64。"
        }
        if !peerPresharedKey.isEmpty, !isKey(peerPresharedKey) {
            return "预共享密钥应为 32 字节的 base64，或留空不用。"
        }
        if peerEndpoint.isEmpty {
            return "还没填对端地址 Endpoint，如 vpn.example.com:51820。"
        }
        if !peerEndpoint.contains(":") {
            return "Endpoint 应为 域名或IP:端口 形式。"
        }
        if selfIP.isEmpty, selfIPv6.isEmpty {
            return "还没填本机隧道 IP（服务端分配的 Address）。"
        }
        if !mtu.isEmpty,
           Int(mtu).map({ !(576...1420).contains($0) }) ?? true {
            return "MTU 应为 576-1420，或留空用默认。"
        }
        if !listenPort.trimmingCharacters(
                in: .whitespaces).isEmpty,
           Int(listenPort.trimmingCharacters(
                in: .whitespaces))
               .map({ !(0...65535).contains($0) }) ?? true {
            return "listen-port 应为 0-65535 的端口号，或留空。"
        }
        for part in peerPassthroughPorts.split(separator: ",") {
            let text = part.trimmingCharacters(in: .whitespaces)
            if !text.isEmpty,
               Int(text).map({ !(1...65535).contains($0) })
                   ?? true {
                return "peer-passthrough-ports 应为逗号分隔的端口号，如 22,8080。"
            }
        }
        return nil
    }

    /// 段条目（peer 行单独处理，见 NodeEditorView 保存）。
    func sectionEntries() -> [(String, String)] {
        func boolText(_ value: Bool) -> String {
            value ? "true" : "false"
        }
        return [
            ("private-key", privateKey
                .trimmingCharacters(in: .whitespaces)),
            ("self-ip", selfIP
                .trimmingCharacters(in: .whitespaces)),
            ("self-ip-v6", selfIPv6
                .trimmingCharacters(in: .whitespaces)),
            ("dns-server", dnsServer
                .trimmingCharacters(in: .whitespaces)),
            ("mtu", mtu.trimmingCharacters(in: .whitespaces)),
            ("listen-port", listenPort
                .trimmingCharacters(in: .whitespaces)),
            ("allow-peer-access", boolText(allowPeerAccess)),
            ("accept-incoming", boolText(acceptIncoming)),
            ("prefer-ipv6", boolText(preferIPv6)),
            ("peer-passthrough-ports", peerPassthroughPorts
                .trimmingCharacters(in: .whitespaces)),
            ("private-key-keystore-name",
             privateKeyKeystoreName
                 .trimmingCharacters(in: .whitespaces)),
        ]
    }

    /// 第一个 peer 行（多 peer 其余行保存时保留不动）。
    func peerLine() -> String {
        var fields = [
            "public-key = \(peerPublicKey.trimmingCharacters(in: .whitespaces))",
            "allowed-ips = \"\(peerAllowedIPs.trimmingCharacters(in: .whitespaces))\"",
            "endpoint = \(peerEndpoint.trimmingCharacters(in: .whitespaces))",
        ]
        let psk = peerPresharedKey
            .trimmingCharacters(in: .whitespaces)
        if !psk.isEmpty {
            fields.append("preshared-key = \(psk)")
        }
        let keepalive = peerKeepalive
            .trimmingCharacters(in: .whitespaces)
        if !keepalive.isEmpty, keepalive != "0" {
            fields.append("keepalive = \(keepalive)")
        }
        let clientID = peerClientID
            .trimmingCharacters(in: .whitespaces)
        if !clientID.isEmpty {
            fields.append("client-id = \(clientID)")
        }
        return "peer = (\(fields.joined(separator: ", ")))"
    }
}

struct WireGuardEditSection: View {
    @Binding var wg: WireGuardEditState
    @State private var copiedPublic = false

    var body: some View {
        Group {
            Section {
                VStack(alignment: .leading, spacing: 4) {
                    Text("本机私钥 PrivateKey *")
                        .font(.subheadline.weight(.medium))
                    SecureField("base64 私钥，或点下方生成",
                                text: $wg.privateKey)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                    Text("官方 wg genkey 格式；只存本机配置，不记日志。")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
                Button {
                    wg.generateKeyPair()
                } label: {
                    OrbitIconLabel(title: "生成密钥对",
                                   systemImage: "key.fill",
                                   tint: .teal)
                }
                if let publicKey = wg.publicKey {
                    VStack(alignment: .leading, spacing: 4) {
                        Text("本机公钥 PublicKey（登记到服务端）")
                            .font(.subheadline.weight(.medium))
                        Text(publicKey)
                            .font(.caption.monospaced())
                            .textSelection(.enabled)
                        Button {
                            UIPasteboard.general.string = publicKey
                            copiedPublic = true
                        } label: {
                            OrbitIconLabel(
                                title: copiedPublic
                                    ? "已复制" : "复制公钥",
                                systemImage: "doc.on.doc",
                                tint: .teal)
                        }
                    }
                }
                field("本机隧道 IP Address *", "如 10.0.0.2/32",
                      "服务端分配给本机的隧道地址。",
                      text: $wg.selfIP)
                field("本机隧道 IPv6", "如 fd00::2/128，可留空",
                      "服务端分配了 IPv6 时填。",
                      text: $wg.selfIPv6)
                field("DNS", "如 10.0.0.1，可留空",
                      "隧道内 DNS 服务器。",
                      text: $wg.dnsServer)
                field("MTU", "留空用默认（1420）",
                      "连不上或大包丢时可调小，如 1280。",
                      text: $wg.mtu)
                field("Keystore 私钥条目名 private-key-keystore-name",
                      "可留空，与私钥二选一",
                      "填了优先用 [Keystore] 里的私钥，本机私钥可留空。",
                      text: $wg.privateKeyKeystoreName)
            } header: {
                OrbitSectionHeader(title: "WireGuard 本机",
                                   systemImage: "lock.shield",
                                   tint: .teal)
            }
            Section {
                field("对端公钥 PublicKey *", "服务端的公钥 base64",
                      "照抄服务端配置里的 PublicKey。",
                      text: $wg.peerPublicKey, secure: true)
                field("预共享密钥 PresharedKey", "可留空不用",
                      "服务端设了 preshared-key 时填同一个。",
                      text: $wg.peerPresharedKey, secure: true)
                field("对端地址 Endpoint *",
                      "如 vpn.example.com:51820",
                      "服务端域名或 IP 加端口，官方默认端口 51820。",
                      text: $wg.peerEndpoint)
                field("AllowedIPs", "0.0.0.0/0, ::/0",
                      "哪些流量走隧道：全走填默认，只走内网填内网网段。",
                      text: $wg.peerAllowedIPs)
                field("PersistentKeepalive（秒）", "25",
                      "NAT 后保持连接，默认 25；不需要填 0。",
                      text: $wg.peerKeepalive)
                field("Client ID client-id（WARP 等）",
                      "如 83/12/235，可留空",
                      "Cloudflare WARP WireGuard 的 reserved/client-id，普通服务端不用填。",
                      text: $wg.peerClientID)
            } header: {
                OrbitSectionHeader(title: "WireGuard 对端 Peer",
                                   systemImage: "server.rack",
                                   tint: .teal)
            } footer: {
                Text("多 peer 在下方「编辑段内容」里增删，"
                     + "此处编辑第一个 peer，其余保留不动。")
            }
            Section {
                toggleRow("允许对端访问本机 allow-peer-access",
                          hint: "默认关；开后对端可访问本机直通端口服务。",
                          isOn: $wg.allowPeerAccess)
                toggleRow("接受入站 accept-incoming",
                          hint: "默认关；开后对端入站流量按规则处理。",
                          isOn: $wg.acceptIncoming)
                toggleRow("优先 IPv6 prefer-ipv6",
                          hint: "默认关；开后 endpoint 优先选 IPv6。",
                          isOn: $wg.preferIPv6)
                field("监听端口 listen-port", "留空随机",
                      "服务端模式监听端口；作前置时填了 listen-port 的 WG 不能作前置。",
                      text: $wg.listenPort)
                field("直通端口 peer-passthrough-ports",
                      "如 22,8080，可留空",
                      "允许对端直达本机这些端口（需开 allow-peer-access）。",
                      text: $wg.peerPassthroughPorts)
            } header: {
                OrbitSectionHeader(title: "WireGuard 选项",
                                   systemImage: "slider.horizontal.3",
                                   tint: .indigo)
            }
        }
    }

    private func toggleRow(_ label: String, hint: String,
                           isOn: Binding<Bool>) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Toggle(isOn: isOn) {
                HStack(spacing: 6) {
                    Text(label)
                    Text(isOn.wrappedValue ? "开" : "关")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(isOn.wrappedValue
                                         ? OrbitTheme.success
                                         : .secondary)
                }
            }
            Text(hint)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }

    private func field(_ label: String, _ placeholder: String,
                       _ hint: String, text: Binding<String>,
                       secure: Bool = false) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            Text(label)
                .font(.subheadline.weight(.medium))
            if secure {
                SecureField(placeholder, text: text)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            } else {
                TextField(placeholder, text: text)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
            }
            Text(hint)
                .font(.caption)
                .foregroundStyle(.secondary)
        }
    }
}
