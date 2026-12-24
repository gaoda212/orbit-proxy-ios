import SwiftUI

/// 段落条目结构化表单（脚本/域名映射/本地响应/信息面板/
/// URL·Header·Body 重写/MTProto）：解析现有行 -> 字段，
/// 保存拼回一行，配置格式语义不变。字段带标签、必填 *、
/// 默认值显示（枚举 Picker 选中默认项、数值 placeholder
/// 写「默认 xxx」、开关显示开/关与默认状态）。
/// 无法识别的参数原样进「高级参数」文本框，保存拼回，
/// 不丢数据；整行无法解析（旧式脚本声明等）回退原始行
/// 编辑并注明。MTProto 是整段键值表单（port/secret 等
/// 多行），未知键行原样留在段里不动。
enum SectionEntryFormKind {
    case script, host, mapLocal, panel
    case urlRewrite, headerRewrite, bodyRewrite, mtproto

    init?(section: String) {
        switch section.lowercased() {
        case "script": self = .script
        case "host": self = .host
        case "map local": self = .mapLocal
        case "panel": self = .panel
        case "url rewrite": self = .urlRewrite
        case "header rewrite": self = .headerRewrite
        case "body rewrite": self = .bodyRewrite
        case "mtproto": self = .mtproto
        default: return nil
        }
    }

    var systemImage: String {
        switch self {
        case .script: return "curlybraces"
        case .host: return "network"
        case .mapLocal: return "doc.badge.gearshape"
        case .panel: return "rectangle.on.rectangle"
        case .urlRewrite: return "link"
        case .headerRewrite: return "text.badge.plus"
        case .bodyRewrite: return "doc.text.magnifyingglass"
        case .mtproto: return "paperplane.fill"
        }
    }

    var tint: Color {
        switch self {
        case .script: return .purple
        case .host: return .cyan
        case .mapLocal: return .orange
        case .panel: return .pink
        case .urlRewrite, .headerRewrite, .bodyRewrite:
            return .teal
        case .mtproto: return .indigo
        }
    }
}

/// 表单字段规格：options 非 nil 时渲染 Picker（枚举），
/// 否则文本/密文/多行输入。placeholder 显示默认值或示例。
private struct EntryFormField {
    let key: String
    let label: String
    var required = false
    var placeholder = ""
    var hint: String? = nil
    var secure = false
    var multiline = false
    var numberPad = false
    var options: [(value: String, label: String)]? = nil
}

private struct EntryFormToggle {
    let key: String
    let label: String
    /// 官方/引擎默认状态，行内小字明示。
    let defaultOn: Bool
    var hint: String? = nil
}

private struct BodyPair: Identifiable {
    let id = UUID()
    var find = ""
    var replace = ""
}

struct SectionEntryFormView: View {
    @EnvironmentObject var state: AppState
    @Environment(\.dismiss) private var dismiss
    let title: String
    let section: String
    let example: String
    let editing: ProfileTextEditor.Entry?
    /// MTProto 整段表单作为内容编辑直达页时为 true：
    /// 不自带 NavigationStack/取消钮，页内保存按钮保存，
    /// 标题由本页 navigationTitle 承担（入口名 = MTProto）。
    var embeddedPage = false

    private var kind: SectionEntryFormKind {
        SectionEntryFormKind(section: section) ?? .script
    }

    @State private var values: [String: String] = [:]
    @State private var toggles: [String: Bool] = [:]
    @State private var advanced = ""
    @State private var pairs: [BodyPair] = [BodyPair()]
    /// 整行无法解析为表单时回退原始行编辑。
    @State private var rawFallback = false
    @State private var rawDraft = ""
    @State private var missingKeys: Set<String> = []
    @State private var errorMessage: String?
    @State private var saved = false
    @State private var loaded = false

    var body: some View {
        if embeddedPage {
            form
                .navigationTitle(title)
                .navigationBarTitleDisplayMode(.inline)
                .onAppear(perform: load)
        } else {
            NavigationStack {
                form
                    .navigationTitle(editing == nil
                                     ? "新增\(title)"
                                     : "编辑\(title)")
                    .navigationBarTitleDisplayMode(.inline)
                    .toolbar {
                        ToolbarItem(placement: .topBarLeading) {
                            Button("取消") { dismiss() }
                        }
                        ToolbarItem(placement: .topBarTrailing) {
                            Button("保存") { save() }.bold()
                        }
                    }
                    .onAppear(perform: load)
            }
        }
    }

    private var form: some View {
        Form {
            Section {
                OrbitEditorHeader(
                    systemImage: kind.systemImage,
                    title: embeddedPage
                        ? title
                        : (editing == nil ? "新增\(title)"
                                          : "编辑\(title)"),
                    subtitle: "带 * 为必填；保存时校验整份配置，校验不过不写入",
                    tint: kind.tint)
            }
            if rawFallback {
                Section {
                    TextEditor(text: $rawDraft)
                        .font(.system(.footnote,
                                      design: .monospaced))
                        .frame(minHeight: 110)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                } header: {
                    OrbitSectionHeader(
                        title: "\(title)条目（原始行）",
                        systemImage: "square.and.pencil",
                        tint: kind.tint)
                } footer: {
                    Text("这一行无法解析为字段表单（如旧式声明），已保留原始行编辑，不丢数据。格式示例：\n\(example)")
                }
            } else {
                Section {
                    ForEach(fields, id: \.key) { field in
                        fieldRow(field)
                    }
                    ForEach(toggleSpecs, id: \.key) { spec in
                        toggleRow(spec)
                    }
                    if kind == .bodyRewrite,
                       !isJQPhase {
                        pairRows
                    }
                } header: {
                    OrbitSectionHeader(title: title,
                                       systemImage: kind.systemImage,
                                       tint: kind.tint)
                } footer: {
                    Text(footerText)
                }
                if showsAdvanced {
                    Section {
                        TextEditor(text: $advanced)
                            .font(.system(.footnote,
                                          design: .monospaced))
                            .frame(minHeight: 60)
                            .autocorrectionDisabled()
                            .textInputAutocapitalization(.never)
                    } header: {
                        OrbitSectionHeader(
                            title: "高级参数",
                            systemImage: "curlybraces",
                            tint: .gray)
                    } footer: {
                        Text("每行一个参数。表单未覆盖/无法识别的参数原样保留在这里，保存时拼回条目，不丢数据；一般不用改。")
                    }
                }
            }
            if embeddedPage {
                Section {
                    Button {
                        save()
                    } label: {
                        Text(saved ? "已保存" : "保存\(title)")
                    }
                    .orbitPrimaryButton()
                    .listRowBackground(Color.clear)
                    .listRowSeparator(.hidden)
                }
            }
            if let errorMessage {
                Section {
                    Label(errorMessage,
                          systemImage: "xmark.circle.fill")
                        .font(.footnote)
                        .foregroundStyle(OrbitTheme.danger)
                }
            }
        }
        .orbitListStyle(accent: kind.tint)
    }

    private var isJQPhase: Bool {
        (values["phase"] ?? "").hasSuffix("-jq")
    }

    private var showsAdvanced: Bool {
        // Host 整行只有 pattern/value 两字段；MTProto
        // 未知键行原样留在段里，均无高级参数框。
        kind != .host && kind != .mtproto
    }

    private var footerText: String {
        switch kind {
        case .script:
            return "type 缺省 generic；http 类 pattern 只跑首个命中脚本。engine 默认 auto（webview 在隧道扩展进程无 WebKit，回退 JavaScriptCore 并记日志）。留空的数值项用默认值，不写入配置。"
        case .host:
            return "pattern 支持 * 通配，也可用 DOMAIN-SET:<url> / RULE-SET:<url> 前缀。DNS 改动需重启连接生效。"
        case .mapLocal:
            return "命中后不发上游，直接以本地数据合成响应。data-type 默认 file；tiny-gif 不需要数据。留空的数值项用默认值。"
        case .panel:
            return "静态面板填标题/内容；动态面板填脚本名指向 type=generic 脚本。自动刷新间隔留空不自动刷新。"
        case .urlRewrite:
            return "动作缺省 header（透明重写）；reject 类可不填替换地址。替换地址支持 $1 捕获与 {{{GATEWAY_ADDRESS}}}。"
        case .headerRewrite:
            return "阶段缺省 http-request。header-del 不需要值；header-replace-regex 需查找正则与替换模板。"
        case .bodyRewrite:
            return "查找/替换可多组依次应用，替换支持 $1 捕获；jq 阶段填一个 jq 表达式。"
        case .mtproto:
            return "内置 MTProto 服务端：本机 Telegram 客户端连 127.0.0.1:端口。secret 为 32 位 hex（可 dd 前缀，或 ee 前缀 + hex 伪装域名 FakeTLS）。保存后热重载监听；关掉启用开关即停。段里其它未知键原样保留。"
        }
    }

    // MARK: - 字段规格（随类型/阶段/动作变化）

    private var fields: [EntryFormField] {
        switch kind {
        case .script: return scriptFields
        case .host: return hostFields
        case .mapLocal: return mapLocalFields
        case .panel: return panelFields
        case .urlRewrite: return urlRewriteFields
        case .headerRewrite: return headerRewriteFields
        case .bodyRewrite: return bodyRewriteFields
        case .mtproto: return mtprotoFields
        }
    }

    private var scriptFields: [EntryFormField] {
        let type = values["type"] ?? "generic"
        var list: [EntryFormField] = [
            EntryFormField(key: "name", label: "脚本名",
                           required: true,
                           placeholder: "如 AdBlock"),
            EntryFormField(
                key: "type", label: "类型", required: true,
                options: ["http-request", "http-response",
                          "cron", "generic", "rule", "dns",
                          "event"].map { ($0, $0) }),
        ]
        if type == "http-request" || type == "http-response" {
            list.append(EntryFormField(
                key: "pattern", label: "URL 正则 pattern",
                required: true,
                placeholder: "^https://ads\\.example\\.com"))
        }
        if type == "cron" {
            list.append(EntryFormField(
                key: "cronexp", label: "Cron 表达式 cronexp",
                required: true, placeholder: "0 8 * * *",
                hint: "五段 cron：分 时 日 月 周。"))
        }
        if type == "event" {
            list.append(EntryFormField(
                key: "event-name", label: "事件名 event-name",
                placeholder: "如 network-changed"))
        }
        list.append(EntryFormField(
            key: "script-path", label: "脚本地址 script-path",
            required: true,
            placeholder: "https://example.com/adblock.js",
            hint: "https:// 开头为远程脚本：自动下载缓存、按更新间隔刷新，缓存状态在「远程资源 > 远程脚本」查看。"))
        list.append(EntryFormField(
            key: "argument", label: "参数 argument",
            placeholder: "可选，传给脚本的字符串"))
        list.append(EntryFormField(
            key: "engine", label: "引擎 engine",
            options: [("", "默认（auto）"), ("auto", "auto"),
                      ("jsc", "jsc"), ("webview", "webview")]))
        list.append(EntryFormField(
            key: "timeout", label: "超时 timeout（秒）",
            placeholder: "默认 10", numberPad: true))
        list.append(EntryFormField(
            key: "update-interval",
            label: "脚本更新间隔 update-interval（秒）",
            placeholder: "默认 86400",
            hint: "远程脚本专用：-1 不自动更新（仅手动），0 用默认 86400。",
            numberPad: true))
        list.append(EntryFormField(
            key: "script-sha256",
            label: "内容校验 script-sha256",
            placeholder: "64 位 hex，可留空",
            hint: "远程脚本专用：下载内容 SHA256 不符则拒绝更新、保留旧缓存，防源被篡改。"))
        list.append(EntryFormField(
            key: "max-size", label: "Body 上限 max-size（字节）",
            placeholder: "默认 1048576", numberPad: true))
        return list
    }

    private var hostFields: [EntryFormField] {
        let valueType = values["value-type"] ?? "direct"
        let valuePlaceholder: String
        switch valueType {
        case "server":
            valuePlaceholder = "如 8.8.8.8 或 https://dns.example.com/dns-query"
        case "script":
            valuePlaceholder = "DNS 脚本名（type=dns）"
        default:
            valuePlaceholder = "如 1.2.3.4 或别名域名"
        }
        return [
            EntryFormField(key: "pattern", label: "域名 pattern",
                           required: true,
                           placeholder: "如 example.com 或 *.dev"),
            EntryFormField(
                key: "value-type", label: "映射类型",
                required: true,
                options: [("direct", "固定 IP / 别名域名"),
                          ("server", "指定 DNS 服务器 server:"),
                          ("script", "DNS 脚本 script:")]),
            EntryFormField(key: "value", label: "映射值",
                           required: true,
                           placeholder: valuePlaceholder),
        ]
    }

    private var mapLocalFields: [EntryFormField] {
        let dataType = values["data-type"] ?? "file"
        var list: [EntryFormField] = [
            EntryFormField(key: "pattern", label: "URL 正则",
                           required: true,
                           placeholder: "^http://example\\.com/json"),
            EntryFormField(
                key: "data-type", label: "数据类型 data-type",
                required: true,
                options: [("file", "file（文件/URL）"),
                          ("text", "text（文本）"),
                          ("tiny-gif", "tiny-gif（透明图）"),
                          ("base64", "base64")]),
        ]
        if dataType != "tiny-gif" {
            list.append(EntryFormField(
                key: "data", label: "数据 data", required: true,
                placeholder: dataType == "file"
                    ? "文件路径或 https://…"
                    : "响应内容",
                multiline: dataType == "text"
                    || dataType == "base64"))
        }
        list.append(EntryFormField(
            key: "status-code", label: "状态码 status-code",
            placeholder: "默认 200", numberPad: true))
        list.append(EntryFormField(
            key: "headers", label: "响应头 headers",
            placeholder: "如 Content-Type: application/json|X-A: 1",
            hint: "多个头用 | 分隔。"))
        list.append(EntryFormField(
            key: "update-interval",
            label: "远程文件更新间隔 update-interval（秒）",
            placeholder: "默认 86400", numberPad: true))
        return list
    }

    private var panelFields: [EntryFormField] {
        [
            EntryFormField(key: "name", label: "面板名",
                           required: true,
                           placeholder: "如 PanelA"),
            EntryFormField(key: "title", label: "标题 title",
                           placeholder: "静态标题（动态面板可留空）"),
            EntryFormField(key: "content", label: "内容 content",
                           placeholder: "静态内容（动态面板可留空）",
                           multiline: true),
            EntryFormField(
                key: "style", label: "样式 style",
                options: [("", "默认"), ("info", "info"),
                          ("alert", "alert"), ("error", "error"),
                          ("good", "good")]),
            EntryFormField(key: "script-name",
                           label: "脚本名 script-name",
                           placeholder: "type=generic 脚本名（动态面板）"),
            EntryFormField(key: "update-interval",
                           label: "自动刷新间隔 update-interval（秒）",
                           placeholder: "如 60，留空不自动刷新",
                           numberPad: true),
            EntryFormField(key: "icon", label: "图标 icon",
                           placeholder: "SF Symbol 名，可选"),
            EntryFormField(key: "icon-color",
                           label: "图标颜色 icon-color",
                           placeholder: "如 #FF9500，可选"),
        ]
    }

    private var urlRewriteFields: [EntryFormField] {
        let action = values["action"] ?? "header"
        let reject = action.hasPrefix("reject")
        return [
            EntryFormField(key: "pattern", label: "URL 正则",
                           required: true,
                           placeholder: "^https?://example\\.com/old"),
            EntryFormField(
                key: "action", label: "动作", required: true,
                options: [("header", "header（透明重写，默认）"),
                          ("302", "302"), ("307", "307"),
                          ("reject", "reject"),
                          ("reject-200", "reject-200"),
                          ("reject-img", "reject-img"),
                          ("reject-dict", "reject-dict"),
                          ("reject-tinygif", "reject-tinygif"),
                          ("reject-array", "reject-array")]),
            EntryFormField(key: "replacement",
                           label: "替换地址",
                           required: !reject,
                           placeholder: reject
                               ? "reject 类可留空"
                               : "https://example.com/new"),
        ]
    }

    private var headerRewriteFields: [EntryFormField] {
        let op = values["operation"] ?? "header-add"
        var list: [EntryFormField] = [
            EntryFormField(
                key: "phase", label: "阶段", required: true,
                options: [("http-request", "http-request（默认）"),
                          ("http-response", "http-response")]),
            EntryFormField(key: "pattern", label: "URL 正则",
                           required: true,
                           placeholder: "^https?://example\\.com"),
            EntryFormField(
                key: "operation", label: "操作", required: true,
                options: [("header-add", "header-add（添加）"),
                          ("header-del", "header-del（删除）"),
                          ("header-replace",
                           "header-replace（替换）"),
                          ("header-replace-regex",
                           "header-replace-regex（正则替换）")]),
            EntryFormField(key: "header-name", label: "头名",
                           required: true,
                           placeholder: "如 X-Test"),
        ]
        if op == "header-replace-regex" {
            list.append(EntryFormField(
                key: "value", label: "查找正则", required: true,
                placeholder: "如 a b"))
            list.append(EntryFormField(
                key: "template", label: "替换模板",
                required: true, placeholder: "如 c $1"))
        } else if op != "header-del" {
            list.append(EntryFormField(
                key: "value", label: "值", required: true,
                placeholder: "头的值，可含空格"))
        }
        return list
    }

    private var bodyRewriteFields: [EntryFormField] {
        var list: [EntryFormField] = [
            EntryFormField(
                key: "phase", label: "阶段", required: true,
                options: [("http-request", "http-request"),
                          ("http-response", "http-response"),
                          ("http-request-jq", "http-request-jq"),
                          ("http-response-jq",
                           "http-response-jq")]),
            EntryFormField(key: "pattern", label: "URL 正则",
                           required: true,
                           placeholder: "^https://example\\.com"),
        ]
        if isJQPhase {
            list.append(EntryFormField(
                key: "jq", label: "jq 表达式", required: true,
                placeholder: ".data.enabled = true",
                multiline: true))
        }
        return list
    }

    private var mtprotoFields: [EntryFormField] {
        let enabled = toggles["enabled"] ?? true
        return [
            EntryFormField(key: "port", label: "端口 port",
                           required: enabled,
                           placeholder: "如 8443",
                           numberPad: true),
            EntryFormField(key: "secret", label: "密钥 secret",
                           required: enabled,
                           placeholder: "32 位 hex，可 dd/ee 前缀",
                           secure: true),
            EntryFormField(key: "interface",
                           label: "监听地址 interface",
                           placeholder: "默认 127.0.0.1"),
            EntryFormField(
                key: "dc-config-url",
                label: "DC 配置地址 dc-config-url",
                placeholder: "默认官方 DC 配置，填 off 关闭"),
        ]
    }

    private var toggleSpecs: [EntryFormToggle] {
        switch kind {
        case .script:
            let type = values["type"] ?? "generic"
            var list: [EntryFormToggle] = []
            if type == "http-request"
                || type == "http-response" {
                list.append(EntryFormToggle(
                    key: "requires-body",
                    label: "需要 Body requires-body",
                    defaultOn: false,
                    hint: "默认关；开后脚本能读/改请求或响应 Body。"))
                list.append(EntryFormToggle(
                    key: "binary-body-mode",
                    label: "二进制 Body binary-body-mode",
                    defaultOn: false,
                    hint: "默认关；开后 Body 以 Uint8Array 注入。"))
                list.append(EntryFormToggle(
                    key: "full-header-mode",
                    label: "完整头 full-header-mode",
                    defaultOn: false))
            }
            if type == "cron" {
                list.append(EntryFormToggle(
                    key: "wake-system",
                    label: "唤醒系统 wake-system",
                    defaultOn: false,
                    hint: "默认关；开后排唤醒通知，App 启动/回前台补跑错过的触发。"))
            }
            list.append(EntryFormToggle(
                key: "debug", label: "调试 debug",
                defaultOn: false))
            return list
        case .mtproto:
            return [
                EntryFormToggle(
                    key: "enabled", label: "启用 enabled",
                    defaultOn: true,
                    hint: "默认开；关掉即停止监听。"),
                EntryFormToggle(
                    key: "ipv6", label: "IPv6 ipv6",
                    defaultOn: false,
                    hint: "默认关。"),
            ]
        default:
            return []
        }
    }

    // MARK: - 行渲染

    @ViewBuilder
    private func fieldRow(_ field: EntryFormField) -> some View {
        VStack(alignment: .leading, spacing: 4) {
            if let options = field.options {
                Picker(field.required
                       ? field.label + " *"
                       : field.label,
                       selection: valueBinding(field.key)) {
                    ForEach(optionsWithCurrent(field, options),
                            id: \.0) { option in
                        Text(option.label).tag(option.value)
                    }
                }
            } else {
                Text(field.required
                     ? field.label + " *"
                     : field.label)
                    .font(.subheadline.weight(.medium))
                if field.secure {
                    SecureField(field.placeholder,
                                text: valueBinding(field.key))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                } else if field.multiline {
                    TextEditor(text: valueBinding(field.key))
                        .font(.system(.footnote,
                                      design: .monospaced))
                        .frame(minHeight: 70)
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                } else {
                    TextField(field.placeholder,
                              text: valueBinding(field.key))
                        .autocorrectionDisabled()
                        .textInputAutocapitalization(.never)
                        .keyboardType(field.numberPad
                                      ? .numberPad : .default)
                }
            }
            if missingKeys.contains(field.key) {
                Text("必填，还没填")
                    .font(.caption)
                    .foregroundStyle(OrbitTheme.danger)
            } else if let hint = field.hint {
                Text(hint)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }

    /// Picker 选项补当前未知值（如导入的旧枚举值），
    /// 选中不改时原样保存，不被 Picker 静默改义。
    private func optionsWithCurrent(
        _ field: EntryFormField,
        _ options: [(value: String, label: String)]
    ) -> [(value: String, label: String)] {
        let current = values[field.key] ?? ""
        if options.contains(where: { $0.value == current }) {
            return options
        }
        return options + [(current, "当前值 \(current)")]
    }

    @ViewBuilder
    private func toggleRow(_ spec: EntryFormToggle) -> some View {
        let on = toggles[spec.key] ?? spec.defaultOn
        VStack(alignment: .leading, spacing: 4) {
            Toggle(isOn: toggleBinding(spec)) {
                HStack(spacing: 6) {
                    Text(spec.label)
                    Text(on ? "开" : "关")
                        .font(.caption.weight(.semibold))
                        .foregroundStyle(on
                                         ? OrbitTheme.success
                                         : .secondary)
                    Text(spec.defaultOn ? "默认开" : "默认关")
                        .font(.caption)
                        .foregroundStyle(.secondary)
                }
            }
            if let hint = spec.hint {
                Text(hint)
                    .font(.caption)
                    .foregroundStyle(.secondary)
            }
        }
        .padding(.vertical, 2)
    }

    @ViewBuilder
    private var pairRows: some View {
        ForEach($pairs) { $pair in
            VStack(alignment: .leading, spacing: 4) {
                Text("查找 / 替换 *")
                    .font(.subheadline.weight(.medium))
                TextField("查找正则", text: $pair.find)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.system(.body, design: .monospaced))
                TextField("替换文本（支持 $1）",
                          text: $pair.replace)
                    .autocorrectionDisabled()
                    .textInputAutocapitalization(.never)
                    .font(.system(.body, design: .monospaced))
            }
            .padding(.vertical, 2)
        }
        .onDelete { offsets in
            pairs.remove(atOffsets: offsets)
            if pairs.isEmpty { pairs = [BodyPair()] }
        }
        Button {
            pairs.append(BodyPair())
        } label: {
            OrbitIconLabel(title: "再加一组查找/替换",
                           systemImage: "plus",
                           tint: OrbitTheme.success)
        }
    }

    private func valueBinding(_ key: String) -> Binding<String> {
        Binding(get: { values[key] ?? "" },
                set: { values[key] = $0; saved = false })
    }

    private func toggleBinding(
        _ spec: EntryFormToggle) -> Binding<Bool> {
        Binding(get: { toggles[spec.key] ?? spec.defaultOn },
                set: { toggles[spec.key] = $0; saved = false })
    }

    // MARK: - 载入（行 -> 字段）

    private func load() {
        guard !loaded else { return }
        loaded = true
        if kind == .mtproto {
            loadMTProto()
            return
        }
        guard let entry = editing else {
            applyNewDefaults()
            return
        }
        if !parseLine(entry.content) {
            rawFallback = true
            rawDraft = entry.content
        }
    }

    /// 新建默认值预填：枚举选中官方/引擎默认项，
    /// 开关按默认状态，数值留空以 placeholder 显示默认。
    private func applyNewDefaults() {
        switch kind {
        case .script:
            values["type"] = "generic"
            values["engine"] = ""
        case .host:
            values["value-type"] = "direct"
        case .mapLocal:
            // 引擎缺省 data-type=file，Picker 预选默认项。
            values["data-type"] = "file"
        case .panel:
            values["style"] = ""
        case .urlRewrite:
            values["action"] = "header"
        case .headerRewrite:
            values["phase"] = "http-request"
            values["operation"] = "header-add"
        case .bodyRewrite:
            values["phase"] = "http-response"
        case .mtproto:
            toggles["enabled"] = true
            toggles["ipv6"] = false
        }
        for spec in toggleSpecs where toggles[spec.key] == nil {
            toggles[spec.key] = spec.defaultOn
        }
    }

    private func loadMTProto() {
        // 整段键值：逐行取已知键首现，未知键行不动。
        for entry in ProfileTextEditor.entries(
            in: section, text: state.profileText) {
            guard let eq = entry.content.firstIndex(of: "=")
            else { continue }
            let key = entry.content[..<eq]
                .trimmingCharacters(in: .whitespaces)
                .lowercased()
            let value = entry.content[entry.content
                .index(after: eq)...]
                .trimmingCharacters(in: .whitespaces)
            switch key {
            case "port", "secret", "interface",
                 "dc-config-url":
                if values[key] == nil { values[key] = value }
            case "enabled", "ipv6":
                if toggles[key] == nil {
                    toggles[key] = ["true", "1", "yes", "on"]
                        .contains(value.lowercased())
                }
            default:
                break
            }
        }
        if toggles["enabled"] == nil { toggles["enabled"] = true }
        if toggles["ipv6"] == nil { toggles["ipv6"] = false }
    }

    /// 解析一行进字段；false = 无法解析，走原始行回退。
    private func parseLine(_ line: String) -> Bool {
        switch kind {
        case .script:
            return parseCSVLine(
                line,
                knownKeys: ["type", "pattern", "script-path",
                            "cronexp", "event-name",
                            "argument", "engine", "timeout",
                            "update-interval", "max-size",
                            "script-sha256", "sha256",
                            "script-update-interval"],
                toggleKeys: ["requires-body",
                             "binary-body-mode",
                             "full-header-mode", "wake-system",
                             "debug"],
                commaProneKeys: ["pattern", "cronexp",
                                 "script-path", "argument"])
        case .panel:
            return parseCSVLine(
                line,
                knownKeys: ["title", "content", "style",
                            "script-name", "update-interval",
                            "icon", "icon-color"],
                toggleKeys: [],
                commaProneKeys: ["title", "content"])
        case .host:
            return parseHostLine(line)
        case .mapLocal:
            return parseMapLocalLine(line)
        case .urlRewrite:
            return parseURLRewriteLine(line)
        case .headerRewrite:
            return parseHeaderRewriteLine(line)
        case .bodyRewrite:
            return parseBodyRewriteLine(line)
        case .mtproto:
            return true
        }
    }

    /// name = k=v, k=v 形（Script/Panel）。未知参数片段
    /// 原文进高级参数；逗号易碎键后的非已知片段按引擎
    /// 口径并回该键（pattern 含未引号逗号）。
    private func parseCSVLine(
        _ line: String, knownKeys: Set<String>,
        toggleKeys: Set<String>,
        commaProneKeys: Set<String>) -> Bool {
        guard let eq = line.firstIndex(of: "=") else {
            return false
        }
        let name = line[..<eq]
            .trimmingCharacters(in: .whitespaces)
        // 旧式脚本声明（type 开头、无 name=）等名字含
        // 空格的行不进表单，回退原始行；Panel 名引擎
        // 允许空格，照常进表单。
        guard !name.isEmpty,
              kind == .panel || !name.contains(" "),
              !name.contains("\t") else { return false }
        values["name"] = name
        var advancedParts: [String] = []
        var lastKnownKey: String?
        let rest = String(line[line.index(after: eq)...])
        for fragment in Self.splitCSVRespectingQuotes(rest) {
            let part = fragment
                .trimmingCharacters(in: .whitespaces)
            if part.isEmpty { continue }
            if let e = part.firstIndex(of: "=") {
                let key = part[..<e]
                    .trimmingCharacters(in: .whitespaces)
                    .lowercased()
                if knownKeys.contains(key) {
                    var value = Self.unquote(
                        String(part[part.index(after: e)...]))
                    if kind == .panel, key == "content" {
                        value = value.replacingOccurrences(
                            of: "\\n", with: "\n")
                    }
                    values[key] = value
                    lastKnownKey = key
                } else if toggleKeys.contains(key) {
                    let raw = Self.unquote(
                        String(part[part.index(after: e)...]))
                    toggles[key] = ["true", "1", "yes", "on"]
                        .contains(raw.lowercased())
                    lastKnownKey = nil
                } else if let last = lastKnownKey,
                          commaProneKeys.contains(last) {
                    values[last] = (values[last] ?? "")
                        + "," + part
                } else {
                    advancedParts.append(part)
                    lastKnownKey = nil
                }
            } else if toggleKeys.contains(part.lowercased()) {
                toggles[part.lowercased()] = true
                lastKnownKey = nil
            } else if let last = lastKnownKey,
                      commaProneKeys.contains(last) {
                values[last] = (values[last] ?? "") + "," + part
            } else {
                advancedParts.append(part)
                lastKnownKey = nil
            }
        }
        advanced = advancedParts.joined(separator: "\n")
        if kind == .script {
            if values["type"] == nil { values["type"] = "generic" }
            if values["engine"] == nil { values["engine"] = "" }
            // 别名归位：sha256 -> script-sha256、
            // script-update-interval -> update-interval，
            // 保存统一写规范键，不写双键。
            if values["script-sha256"] == nil {
                values["script-sha256"] = values["sha256"]
            }
            values["sha256"] = nil
            if values["update-interval"] == nil {
                values["update-interval"] =
                    values["script-update-interval"]
            }
            values["script-update-interval"] = nil
            for spec in toggleSpecs
            where toggles[spec.key] == nil {
                toggles[spec.key] = spec.defaultOn
            }
        }
        if kind == .panel, values["style"] == nil {
            values["style"] = ""
        }
        return true
    }

    private func parseHostLine(_ line: String) -> Bool {
        let upper = line.uppercased()
        let separator: Range<String.Index>?
        if upper.hasPrefix("DOMAIN-SET:")
            || upper.hasPrefix("RULE-SET:") {
            separator = line.range(of: " = ")
                ?? line.firstIndex(of: "=").map { $0..<$0 }
        } else {
            separator = line.firstIndex(of: "=").map { $0..<$0 }
        }
        guard let separator else { return false }
        let pattern = Self.unquote(
            String(line[..<separator.lowerBound]))
        var value = Self.unquote(
            String(line[separator.upperBound...])
                .trimmingCharacters(
                    in: CharacterSet(charactersIn: " =")))
        guard !pattern.isEmpty, !value.isEmpty else {
            return false
        }
        values["pattern"] = pattern
        let lower = value.lowercased()
        if lower.hasPrefix("server:") {
            values["value-type"] = "server"
            value = String(value.dropFirst(7))
        } else if lower.hasPrefix("script:") {
            values["value-type"] = "script"
            value = String(value.dropFirst(7))
        } else {
            values["value-type"] = "direct"
        }
        values["value"] = value
        return true
    }

    private func parseMapLocalLine(_ line: String) -> Bool {
        let tokens = Self.splitTokens(line)
        guard let pattern = tokens.first else { return false }
        values["pattern"] = Self.unquote(pattern)
        values["data-type"] = "file"
        var advancedParts: [String] = []
        for token in tokens.dropFirst() {
            guard let eq = token.firstIndex(of: "=") else {
                advancedParts.append(token)
                continue
            }
            let key = token[..<eq].lowercased()
            let value = Self.unquote(
                String(token[token.index(after: eq)...]))
            switch key {
            case "data-type", "data", "status-code",
                 "update-interval":
                values[key] = value
            case "headers", "header":
                values["headers"] = value
            default:
                advancedParts.append(token)
            }
        }
        advanced = advancedParts.joined(separator: "\n")
        return true
    }

    private func parseURLRewriteLine(_ line: String) -> Bool {
        let tokens = Self.splitTokens(line)
            .map { Self.unquote($0) }
        guard tokens.count >= 2 else { return false }
        let rejectActions = ["reject", "reject-200",
                             "reject-img", "reject-dict",
                             "reject-tinygif", "reject-array"]
        values["pattern"] = tokens[0]
        if tokens.count == 2 {
            if rejectActions.contains(tokens[1].lowercased()) {
                values["action"] = tokens[1].lowercased()
                values["replacement"] = ""
            } else {
                values["action"] = "header"
                values["replacement"] = tokens[1]
            }
            return true
        }
        values["replacement"] = tokens[1]
        values["action"] = tokens[2].lowercased()
        if tokens.count > 3 {
            advanced = tokens.dropFirst(3)
                .joined(separator: "\n")
        }
        return true
    }

    private func parseHeaderRewriteLine(
        _ line: String) -> Bool {
        let tokens = Self.splitTokens(line)
        var phase = "http-request"
        var offset = 0
        if let first = tokens.first,
           ["http-request", "http-response"]
               .contains(first.lowercased()) {
            phase = first.lowercased()
            offset = 1
        }
        guard tokens.count >= offset + 3 else { return false }
        let op = tokens[offset + 1].lowercased()
        guard ["header-add", "header-del", "header-replace",
               "header-replace-regex"].contains(op) else {
            return false
        }
        values["phase"] = phase
        values["pattern"] = Self.unquote(tokens[offset])
        values["operation"] = op
        values["header-name"] = tokens[offset + 2]
        let rest = Array(tokens.dropFirst(offset + 3))
        if op == "header-replace-regex" {
            guard rest.count >= 2 else { return false }
            values["value"] = Self.unquote(rest[0])
            values["template"] = Self.unquote(
                rest.dropFirst().joined(separator: " "))
        } else if op != "header-del" {
            guard !rest.isEmpty else { return false }
            values["value"] = Self.unquote(
                rest.joined(separator: " "))
        }
        return true
    }

    private func parseBodyRewriteLine(_ line: String) -> Bool {
        let tokens = Self.splitTokens(line)
        guard tokens.count >= 3 else { return false }
        let phase = tokens[0].lowercased()
        guard ["http-request", "http-response",
               "http-request-jq", "http-response-jq"]
            .contains(phase) else { return false }
        values["phase"] = phase
        values["pattern"] = Self.unquote(tokens[1])
        if phase.hasSuffix("-jq") {
            values["jq"] = Self.unquote(
                tokens.dropFirst(2).joined(separator: " "))
            return true
        }
        let rest = Array(tokens.dropFirst(2))
        guard rest.count % 2 == 0 else { return false }
        pairs = stride(from: 0, to: rest.count, by: 2).map {
            BodyPair(find: Self.unquote(rest[$0]),
                     replace: Self.unquote(rest[$0 + 1]))
        }
        return true
    }

    // MARK: - 保存（字段 -> 行）

    private func save() {
        if kind == .mtproto {
            saveMTProto()
            return
        }
        let line: String
        if rawFallback {
            let trimmed = rawDraft.trimmingCharacters(
                in: .whitespacesAndNewlines)
            guard !trimmed.isEmpty else {
                errorMessage = "内容不能为空。"
                return
            }
            guard !trimmed.contains("\n") else {
                errorMessage = "一条条目只能写一行。"
                return
            }
            line = trimmed
        } else {
            guard let built = buildLine() else { return }
            line = built
        }
        let newText: String
        if let entry = editing {
            guard let replaced = ProfileTextEditor.replace(
                entry, with: line, text: state.profileText)
            else {
                errorMessage = "原条目已不存在，请返回刷新。"
                return
            }
            newText = replaced
        } else {
            newText = ProfileTextEditor.insert(
                line: line, into: section,
                text: state.profileText)
        }
        if let error = state.applyEditedText(
            newText,
            action: editing == nil ? "新增\(title)"
                                   : "编辑\(title)") {
            errorMessage = error
        } else {
            errorMessage = nil
            saved = true
            if !embeddedPage { dismiss() }
        }
    }

    private func saveMTProto() {
        if !validateRequired() { return }
        if let port = trimmedValue("port"), !port.isEmpty,
           Int(port).map({ !(1...65535).contains($0) }) ?? true {
            errorMessage = "端口 port 应为 1-65535。"
            missingKeys = ["port"]
            return
        }
        var newText = state.profileText
        func write(_ key: String, _ value: String) {
            if value.isEmpty {
                if let entry = ProfileTextEditor.entry(
                    named: key, in: section, text: newText),
                   let deleted = ProfileTextEditor.delete(
                       entry, text: newText) {
                    newText = deleted
                }
            } else {
                newText = ProfileTextEditor.upsertNamed(
                    section: section,
                    line: "\(key) = \(value)", text: newText)
            }
        }
        write("port", trimmedValue("port") ?? "")
        write("secret", trimmedValue("secret") ?? "")
        write("interface", trimmedValue("interface") ?? "")
        write("dc-config-url",
              trimmedValue("dc-config-url") ?? "")
        // 默认开的 enabled 只在关时写 false；默认关的
        // ipv6 只在开时写 true，段行保持干净。
        write("enabled",
              (toggles["enabled"] ?? true) ? "" : "false")
        write("ipv6", (toggles["ipv6"] ?? false) ? "true" : "")
        if let error = state.applyEditedText(
            newText, action: "MTProto") {
            errorMessage = error
        } else {
            errorMessage = nil
            saved = true
            if !embeddedPage { dismiss() }
        }
    }

    private func trimmedValue(_ key: String) -> String? {
        values[key]?.trimmingCharacters(in: .whitespaces)
    }

    /// 必填校验：缺失时报字段名并行内标红。
    private func validateRequired() -> Bool {
        var missing: [String] = []
        var labels: [String] = []
        for field in fields where field.required {
            if (trimmedValue(field.key) ?? "").isEmpty {
                missing.append(field.key)
                labels.append(field.label)
            }
        }
        if kind == .bodyRewrite, !isJQPhase {
            let usable = pairs.filter {
                !$0.find.trimmingCharacters(
                    in: .whitespaces).isEmpty
            }
            if usable.isEmpty {
                labels.append("查找 / 替换")
            }
        }
        missingKeys = Set(missing)
        if labels.isEmpty {
            errorMessage = nil
            return true
        }
        errorMessage = "还缺必填项："
            + labels.joined(separator: "、") + "。"
        return false
    }

    /// 数值字段校验（填了才查），报错带字段名。
    private func validateNumbers(
        _ specs: [(key: String, label: String,
                   range: ClosedRange<Int>)]) -> Bool {
        for spec in specs {
            guard let raw = trimmedValue(spec.key),
                  !raw.isEmpty else { continue }
            if Int(raw).map({ !spec.range.contains($0) })
                ?? true {
                errorMessage = "\(spec.label) 应为 "
                    + "\(spec.range.lowerBound)-"
                    + "\(spec.range.upperBound) 的整数。"
                missingKeys = [spec.key]
                return false
            }
        }
        return true
    }

    private func buildLine() -> String? {
        guard validateRequired() else { return nil }
        switch kind {
        case .script: return buildScriptLine()
        case .host: return buildHostLine()
        case .mapLocal: return buildMapLocalLine()
        case .panel: return buildPanelLine()
        case .urlRewrite: return buildURLRewriteLine()
        case .headerRewrite: return buildHeaderRewriteLine()
        case .bodyRewrite: return buildBodyRewriteLine()
        case .mtproto: return nil
        }
    }

    private func advancedParts() -> [String] {
        advanced.components(separatedBy: .newlines)
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty }
    }

    private func buildScriptLine() -> String? {
        if let raw = trimmedValue("timeout"), !raw.isEmpty,
           Double(raw).map({ $0 <= 0 || $0 > 120 }) ?? true {
            errorMessage = "超时 timeout 应为 0-120 的数字。"
            missingKeys = ["timeout"]
            return nil
        }
        guard validateNumbers([
            ("update-interval",
             "脚本更新间隔 update-interval", -1...31_536_000),
            ("max-size", "Body 上限 max-size", -1...67_108_864),
        ]) else { return nil }
        var parts: [String] = []
        let type = trimmedValue("type") ?? "generic"
        parts.append("type=\(type)")
        if let sha = trimmedValue("script-sha256"),
           !sha.isEmpty {
            let hex = sha.lowercased()
                .hasPrefix("sha256:")
                ? String(sha.dropFirst("sha256:".count))
                : sha
            if hex.count != 64
                || !hex.allSatisfy({ $0.isHexDigit }) {
                errorMessage = "script-sha256 应为 64 位 hex"
                    + "（可带 sha256: 前缀），或留空不校验。"
                missingKeys = ["script-sha256"]
                return nil
            }
        }
        for key in ["pattern", "cronexp", "event-name",
                    "script-path", "argument", "engine",
                    "timeout", "update-interval", "max-size",
                    "script-sha256"] {
            // 与当前类型无关的字段不写出（如切到 cron
            // 后残留的 pattern），避免死参数。
            if key == "pattern",
               type != "http-request",
               type != "http-response" { continue }
            if key == "cronexp", type != "cron" { continue }
            if key == "event-name", type != "event" { continue }
            guard let value = trimmedValue(key),
                  !value.isEmpty else { continue }
            parts.append("\(key)=\(Self.csvValue(value))")
        }
        for spec in toggleSpecs where toggles[spec.key] == true {
            parts.append("\(spec.key)=true")
        }
        parts.append(contentsOf: advancedParts())
        let name = trimmedValue("name") ?? ""
        return "\(name) = " + parts.joined(separator: ", ")
    }

    private func buildHostLine() -> String? {
        let pattern = trimmedValue("pattern") ?? ""
        var value = trimmedValue("value") ?? ""
        switch values["value-type"] ?? "direct" {
        case "server": value = "server:" + value
        case "script": value = "script:" + value
        default: break
        }
        return "\(pattern) = \(value)"
    }

    private func buildMapLocalLine() -> String? {
        guard validateNumbers([
            ("status-code", "状态码 status-code", 200...999),
            ("update-interval",
             "远程文件更新间隔 update-interval",
             -1...31_536_000),
        ]) else { return nil }
        var parts: [String] = [
            Self.tokenValue(trimmedValue("pattern") ?? ""),
            "data-type=\(trimmedValue("data-type") ?? "file")",
        ]
        if let data = values["data"]?
            .trimmingCharacters(in: .whitespacesAndNewlines),
           !data.isEmpty,
           (values["data-type"] ?? "file") != "tiny-gif" {
            parts.append("data=\(Self.tokenValue(data))")
        }
        for key in ["status-code", "headers",
                    "update-interval"] {
            guard let value = trimmedValue(key),
                  !value.isEmpty else { continue }
            parts.append("\(key)=\(Self.tokenValue(value))")
        }
        parts.append(contentsOf: advancedParts())
        return parts.joined(separator: " ")
    }

    private func buildPanelLine() -> String? {
        guard validateNumbers([
            ("update-interval",
             "自动刷新间隔 update-interval", 0...86_400),
        ]) else { return nil }
        var parts: [String] = []
        for key in ["title", "content", "style",
                    "script-name", "update-interval",
                    "icon", "icon-color"] {
            guard var value = values[key]?
                .trimmingCharacters(
                    in: .whitespacesAndNewlines),
                  !value.isEmpty else { continue }
            if key == "content" {
                value = value.replacingOccurrences(
                    of: "\n", with: "\\n")
            }
            parts.append("\(key)=\(Self.csvValue(value))")
        }
        parts.append(contentsOf: advancedParts())
        let name = trimmedValue("name") ?? ""
        return "\(name) = " + parts.joined(separator: ", ")
    }

    private func buildURLRewriteLine() -> String? {
        let pattern = Self.tokenValue(
            trimmedValue("pattern") ?? "")
        let action = trimmedValue("action") ?? "header"
        let replacement = trimmedValue("replacement") ?? ""
        var parts: [String]
        if action.hasPrefix("reject"),
           replacement.isEmpty || replacement == "-" {
            parts = [pattern, action]
        } else if action == "header" {
            parts = [pattern, Self.tokenValue(replacement)]
        } else {
            parts = [pattern, Self.tokenValue(replacement),
                     action]
        }
        parts.append(contentsOf: advancedParts())
        return parts.joined(separator: " ")
    }

    private func buildHeaderRewriteLine() -> String? {
        let op = trimmedValue("operation") ?? "header-add"
        var parts: [String] = [
            trimmedValue("phase") ?? "http-request",
            Self.tokenValue(trimmedValue("pattern") ?? ""),
            op,
            trimmedValue("header-name") ?? "",
        ]
        if op == "header-replace-regex" {
            parts.append(Self.tokenValue(
                trimmedValue("value") ?? ""))
            parts.append(Self.tokenValue(
                trimmedValue("template") ?? ""))
        } else if op != "header-del" {
            parts.append(Self.tokenValue(
                trimmedValue("value") ?? ""))
        }
        parts.append(contentsOf: advancedParts())
        return parts.joined(separator: " ")
    }

    private func buildBodyRewriteLine() -> String? {
        var parts: [String] = [
            trimmedValue("phase") ?? "http-response",
            Self.tokenValue(trimmedValue("pattern") ?? ""),
        ]
        if isJQPhase {
            let expression = (values["jq"] ?? "")
                .trimmingCharacters(
                    in: .whitespacesAndNewlines)
            parts.append(expression)
        } else {
            for pair in pairs {
                let find = pair.find.trimmingCharacters(
                    in: .whitespaces)
                if find.isEmpty { continue }
                parts.append(Self.tokenValue(find))
                parts.append(Self.tokenValue(
                    pair.replace.trimmingCharacters(
                        in: .whitespaces)))
            }
        }
        parts.append(contentsOf: advancedParts())
        return parts.joined(separator: " ")
    }

    // MARK: - 引号/切分（与 Core 解析口径一致）

    /// CSV 值：含逗号/引号/首尾空格时双引号包裹并
    /// 转义反斜杠与引号，Core unquote 可原样还原。
    static func csvValue(_ value: String) -> String {
        let needsQuote = value.contains(",")
            || value.contains("\"")
            || value.hasPrefix(" ") || value.hasSuffix(" ")
        guard needsQuote else { return value }
        let escaped = value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    /// 空白分隔 token：含空格/引号时双引号包裹。
    static func tokenValue(_ value: String) -> String {
        let needsQuote = value.contains(" ")
            || value.contains("\t")
            || value.contains("\"")
            || value.isEmpty
        guard needsQuote else { return value }
        let escaped = value
            .replacingOccurrences(of: "\\", with: "\\\\")
            .replacingOccurrences(of: "\"", with: "\\\"")
        return "\"\(escaped)\""
    }

    static func unquote(_ value: String) -> String {
        let trimmed = value.trimmingCharacters(in: .whitespaces)
        guard trimmed.count >= 2,
              (trimmed.hasPrefix("\"")
               && trimmed.hasSuffix("\""))
                || (trimmed.hasPrefix("'")
                    && trimmed.hasSuffix("'"))
        else { return trimmed }
        let inner = String(trimmed.dropFirst().dropLast())
        guard trimmed.hasPrefix("\"") else { return inner }
        var out = ""
        var index = inner.startIndex
        while index < inner.endIndex {
            let ch = inner[index]
            let next = inner.index(after: index)
            if ch == "\\", next < inner.endIndex,
               inner[next] == "\"" || inner[next] == "\\" {
                out.append(inner[next])
                index = inner.index(after: next)
            } else {
                out.append(ch)
                index = next
            }
        }
        return out
    }

    /// 按空白切分，引号内空白不切（引号保留）。
    static func splitTokens(_ line: String) -> [String] {
        var tokens: [String] = []
        var current = ""
        var quote: Character?
        var escaped = false
        for ch in line {
            if escaped {
                current.append(ch)
                escaped = false
                continue
            }
            if ch == "\\", quote != nil {
                current.append(ch)
                escaped = true
                continue
            }
            if let q = quote {
                current.append(ch)
                if ch == q { quote = nil }
                continue
            }
            if ch == "\"" || ch == "'" {
                quote = ch
                current.append(ch)
                continue
            }
            if ch == " " || ch == "\t" {
                if !current.isEmpty {
                    tokens.append(current)
                    current = ""
                }
                continue
            }
            current.append(ch)
        }
        if !current.isEmpty { tokens.append(current) }
        return tokens
    }

    /// 按逗号切分，引号内逗号不切（引号保留）；
    /// 引号只在值开头（= 之后/片段开头）进入引号态，
    /// 与 Core splitCSVRespectingQuotes 同口径。
    static func splitCSVRespectingQuotes(
        _ text: String) -> [String] {
        var parts: [String] = []
        var current = ""
        var quote: Character?
        var escaped = false
        var lastNonSpace: Character?
        for ch in text {
            if escaped {
                current.append(ch)
                escaped = false
                if ch != " " && ch != "\t" {
                    lastNonSpace = ch
                }
                continue
            }
            if ch == "\\", quote != nil {
                current.append(ch)
                escaped = true
                lastNonSpace = ch
                continue
            }
            if let q = quote {
                current.append(ch)
                if ch == q { quote = nil }
                if ch != " " && ch != "\t" {
                    lastNonSpace = ch
                }
                continue
            }
            if ch == "\"" || ch == "'" {
                if lastNonSpace == nil || lastNonSpace == "=" {
                    quote = ch
                }
                current.append(ch)
                lastNonSpace = ch
                continue
            }
            if ch == "," {
                parts.append(current.trimmingCharacters(
                    in: .whitespaces))
                current = ""
                lastNonSpace = nil
                continue
            }
            current.append(ch)
            if ch != " " && ch != "\t" {
                lastNonSpace = ch
            }
        }
        let tail = current.trimmingCharacters(in: .whitespaces)
        if !tail.isEmpty { parts.append(tail) }
        return parts
    }
}

/// MTProto 整段表单页：内容编辑直达（不再先钻条目列表），
/// 入口名 = 标题「MTProto」。
struct MTProtoSettingsView: View {
    var body: some View {
        SectionEntryFormView(
            title: "MTProto", section: "MTProto",
            example: "port = 8443\nsecret = dd<32位hex>",
            editing: nil, embeddedPage: true)
    }
}
