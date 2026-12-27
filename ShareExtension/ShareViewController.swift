import UIKit
import UniformTypeIdentifiers

/// Orbit 分享扩展：接收从其它 App 分享的订阅链接、
/// 节点分享链接、配置文件（文本/文件），分类后写入
/// App Group 待导入队列，并提示用户打开 Orbit 完成导入。
///
/// 设计约束：
/// - 扩展不编入 Core（牵连过多、内存预算小），队列格式
///   与 Core/SharedConfig.swift 的 PendingImport 是跨进程
///   契约：明文收件箱键 "orbit.pendingImports.shareInbox"、
///   JSON 数组、字段 id/kind/payload/createdAt（Unix 秒）
///   必须保持一致，改格式时两处同步修改。主队列键由
///   App 加密保存，扩展无解密层，绝不能写主队列键，
///   否则会覆盖未处理的加密队列。
/// - 扩展内不做网络拉取、不解析节点、不改配置：只分类
///   入队，真正的导入（审查/合并/报错）在主 App 前台
///   消费队列时完成，失败结果用户能在 App 内看到。
/// - 分享扩展无法可靠地直接拉起主 App（无公开 API），
///   故只提示打开 Orbit，不用 responder chain 私有技巧。

// MARK: - 队列镜像（与 Core PendingImport 字段一致）

private struct PendingImportMirror: Codable {
    var id: String
    var kind: String // subscriptionURL / nodeLinks / profileText
    // / moduleText / moduleURL / managedProfileURL
    var payload: String
    var createdAt: Double
    var fileName: String?
}

private enum ShareImportQueue {
    static let key = "orbit.pendingImports.shareInbox"
    // 与 SharedConfig.maxPendingImports /
    // maxPendingImportPayloadBytes 保持一致。
    static let maxItems = 10
    static let maxPayloadBytes = 2_000_000

    /// App Group 由本扩展 bundle id 推导：去掉 .share 后缀
    /// 得主 App id，再加 group. 前缀（与 Signing.xcconfig
    /// 的 ORBIT_APP_GROUP 默认推导一致）。
    static var appGroup: String {
        var id = Bundle.main.bundleIdentifier ?? "com.example.orbit.share"
        for suffix in [".share", ".tunnel", ".widget", ".tests"]
        where id.hasSuffix(suffix) {
            id = String(id.dropLast(suffix.count))
            break
        }
        return "group.\(id)"
    }

    enum EnqueueResult {
        case queued
        case duplicate
        case queueFull
        case tooLarge
        case unavailable
    }

    static func enqueue(kind: String, payload: String,
                        fileName: String? = nil) -> EnqueueResult {
        guard payload.utf8.count <= maxPayloadBytes else {
            return .tooLarge
        }
        // 无 App Group 时 UserDefaults(suiteName:) 仍
        // 返回对象、写入扩展自己的沙盒，主 App 永远
        // 读不到——旧版报「已加入队列」假成功。先验
        // 共享容器真可用（自签证书无共享组时明示）。
        guard FileManager.default
                .containerURL(
                    forSecurityApplicationGroupIdentifier:
                        appGroup) != nil,
              let defaults = UserDefaults(suiteName: appGroup)
        else {
            return .unavailable
        }
        var queue: [PendingImportMirror] = []
        if let data = defaults.data(forKey: key),
           let decoded = try? JSONDecoder().decode(
               [PendingImportMirror].self, from: data) {
            queue = decoded
        }
        if queue.contains(where: {
            $0.kind == kind && $0.payload == payload
        }) {
            return .duplicate
        }
        guard queue.count < maxItems else { return .queueFull }
        queue.append(PendingImportMirror(
            id: UUID().uuidString, kind: kind, payload: payload,
            createdAt: Date().timeIntervalSince1970,
            fileName: fileName))
        guard let data = try? JSONEncoder().encode(queue) else {
            return .unavailable
        }
        defaults.set(data, forKey: key)
        return .queued
    }
}

// MARK: - 内容分类

private enum ShareContentClassifier {
    /// 节点分享链接 scheme（与 Core/NodeURI 支持口径一致）。
    static let nodeSchemes: Set<String> = [
        "ss", "ssr", "trojan", "vless", "vmess", "hysteria",
        "hysteria2", "hy2", "tuic", "snell", "wireguard",
        "socks", "socks5", "http-proxy", "https-proxy",
    ]

    /// 返回 (kind, payload, fileName)；无法识别返回 nil。
    /// URL 项优先于文本项（Safari 分享常同时带两者）。
    /// 文件按扩展名分流：.sgmodule 装模块、.conf 整份
    /// 配置、.yaml/.json 交主 App 转换后按 .conf 存。
    static func classify(url: URL?, text: String?)
        -> (kind: String, payload: String, fileName: String?)? {
        if let url {
            if let scheme = url.scheme?.lowercased(),
               nodeSchemes.contains(scheme) {
                return ("nodeLinks", url.absoluteString, nil)
            }
            if url.isFileURL {
                // 先查大小再读：扩展内存预算小，整份
                // 读入大文件即被系统杀（队列上限 2MB，
                // 超限文件读了也入不了队）。
                if let size = try? url.resourceValues(
                    forKeys: [.fileSizeKey]).fileSize,
                   size > ShareImportQueue.maxPayloadBytes {
                    return nil
                }
                guard let fileText = try? String(
                    contentsOf: url, encoding: .utf8),
                      fileText.utf8.count
                        <= ShareImportQueue.maxPayloadBytes
                else {
                    return nil
                }
                let name = url.lastPathComponent
                let ext = url.pathExtension.lowercased()
                if ext == "sgmodule" {
                    return ("moduleText", fileText, name)
                }
                if ["conf", "txt", "yaml", "yml", "json"]
                    .contains(ext) {
                    return ("profileText", fileText, name)
                }
                if let classified = classifyText(fileText) {
                    return (classified.kind, classified.payload, name)
                }
                return nil
            }
            if url.scheme == "http" || url.scheme == "https" {
                let path = url.path.lowercased()
                if path.hasSuffix(".sgmodule") {
                    return ("moduleURL", url.absoluteString, nil)
                }
                if path.hasSuffix(".conf") {
                    return ("managedProfileURL",
                            url.absoluteString, nil)
                }
                return ("subscriptionURL", url.absoluteString, nil)
            }
            // orbit:// clash:// 等深链里嵌的订阅地址也接受。
            if let components = URLComponents(
                url: url, resolvingAgainstBaseURL: false),
               let target = components.queryItems?.first(where: {
                   ["url", "subscription", "profile", "module"]
                       .contains($0.name)
               })?.value,
               target.hasPrefix("http://")
                || target.hasPrefix("https://") {
                return ("subscriptionURL", target, nil)
            }
        }
        if let text, let classified = classifyText(text) {
            return (classified.kind, classified.payload, nil)
        }
        return nil
    }

    static func classifyText(_ raw: String)
        -> (kind: String, payload: String)? {
        let text = raw.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !text.isEmpty else { return nil }
        let lower = text.lowercased()
        // 完整配置文件：段落式配置或 Clash YAML。
        if lower.contains("[proxy]") || lower.contains("[general]")
            || lower.contains("[rule]") || lower.contains("[proxy group]")
            || lower.contains("\nproxies:") || lower.hasPrefix("proxies:") {
            return ("profileText", text)
        }
        // 单行 http(s) 链接视为订阅链接。
        if !text.contains(where: \.isWhitespace),
           text.hasPrefix("http://") || text.hasPrefix("https://") {
            return ("subscriptionURL", text)
        }
        // 含节点链接 / 整段 base64 订阅 / 节点行：交给主 App
        // 的 importNodes 解析，这里只做粗筛避免误收普通文本。
        let hasNodeLink = nodeSchemes.contains {
            lower.contains("\($0)://")
        }
        if hasNodeLink || isLikelyBase64Subscription(text) {
            return ("nodeLinks", text)
        }
        return nil
    }

    private static func isLikelyBase64Subscription(
        _ text: String) -> Bool {
        let compact = text.filter { !$0.isWhitespace }
        guard compact.count >= 40,
              compact.allSatisfy({
                  $0.isLetter || $0.isNumber
                      || $0 == "+" || $0 == "/" || $0 == "="
                      || $0 == "-" || $0 == "_"
              }),
              let data = Data(base64Encoded: compact),
              let decoded = String(data: data, encoding: .utf8)
        else { return false }
        let lower = decoded.lowercased()
        return nodeSchemes.contains { lower.contains("\($0)://") }
    }
}

// MARK: - 整份配置导入前校验（镜像）

/// 分享扩展不编入 Core，这里镜像
/// Core/RekaLogic.swift ImportValidator 的错误判定
/// （段落头缺 ]、节点/策略组行缺 = 或名称/类型、
/// 规则字段不足、FINAL 缺策略），在分享当下就带
/// 行号拦下明显写错的整份配置，不入队。主 App
/// 消费队列时还会用完整校验器再查一次
/// （AppState.replaceProfileText 导入闸口），
/// 两处判定改动时须同步。节点链接/订阅链接扩展内
/// 不解析，校验在主 App 导入时完成。
private enum ShareProfileValidator {
    /// 返回前 5 条错误（大白话带行号）；无错误为空。
    static func errors(in text: String) -> [String] {
        var errors: [String] = []
        var section = ""
        for (index, raw) in text.components(
            separatedBy: "\n").enumerated() {
            if errors.count >= 5 { break }
            let lineNo = index + 1
            var line = raw.trimmingCharacters(in: .whitespaces)
            while let first = line.unicodeScalars.first,
                  [0xFEFF, 0x200B, 0x200C, 0x200D, 0x2060]
                    .contains(first.value) {
                line.removeFirst()
            }
            if (line.hasPrefix("【") || line.hasPrefix("［"))
                && (line.hasSuffix("】") || line.hasSuffix("］")) {
                line = "[" + String(line.dropFirst().dropLast()) + "]"
            }
            // 全角结构符与主 App 校验器同口径归一。
            if ["proxy", "proxy group", "rule"].contains(section) {
                line = line.replacingOccurrences(of: "＝", with: "=")
                    .replacingOccurrences(of: "，", with: ",")
                    .replacingOccurrences(of: "、", with: ",")
            }
            if line.isEmpty || line.hasPrefix("#")
                || line.hasPrefix("//") || line.hasPrefix(";") {
                continue
            }
            if line.hasPrefix("[") {
                if line.hasSuffix("]") {
                    section = String(line.dropFirst().dropLast())
                        .trimmingCharacters(in: .whitespaces)
                        .lowercased()
                } else {
                    errors.append(
                        "第 \(lineNo) 行：段落头缺少右括号 ]")
                }
                continue
            }
            switch section {
            case "proxy", "proxy group":
                guard let eq = line.firstIndex(of: "=") else {
                    errors.append(section == "proxy"
                        ? "第 \(lineNo) 行：节点行缺少 =，格式应为 名称 = 类型, 地址, 端口"
                        : "第 \(lineNo) 行：策略组行缺少 =")
                    continue
                }
                let name = String(line[..<eq])
                    .trimmingCharacters(in: .whitespaces)
                if name.isEmpty {
                    errors.append(section == "proxy"
                        ? "第 \(lineNo) 行：节点行缺少名称"
                        : "第 \(lineNo) 行：策略组行缺少名称")
                }
                if section == "proxy" {
                    let rest = String(
                        line[line.index(after: eq)...])
                    let type = rest.split(separator: ",")
                        .first?.trimmingCharacters(
                            in: .whitespaces) ?? ""
                    if type.isEmpty {
                        errors.append(
                            "第 \(lineNo) 行：节点「\(name)」缺少协议类型")
                    }
                }
            case "rule":
                let parts = line.split(separator: ",")
                    .map { $0.trimmingCharacters(
                        in: .whitespaces) }
                guard let type = parts.first?.uppercased()
                else { continue }
                if type == "FINAL" || type == "MATCH" {
                    if parts.count < 2 {
                        errors.append(
                            "第 \(lineNo) 行：FINAL 缺少目标策略")
                    }
                } else if ["AND", "OR", "NOT"].contains(type) {
                    if parts.count < 2 {
                        errors.append(
                            "第 \(lineNo) 行：逻辑规则 \(type) 缺少子规则")
                    }
                } else if parts.count < 3 {
                    errors.append(
                        "第 \(lineNo) 行：规则字段不足，应为 类型,匹配值,策略")
                }
            default:
                break
            }
        }
        return errors
    }
}

// MARK: - 视图控制器（系统材质卡片，液态玻璃语义）

final class ShareViewController: UIViewController {
    private let titleLabel = UILabel()
    private let messageLabel = UILabel()
    private let doneButton = UIButton(type: .system)

    override func viewDidLoad() {
        super.viewDidLoad()
        buildUI()
        Task { await processSharedItems() }
    }

    private func buildUI() {
        view.backgroundColor = .clear
        let blur = UIVisualEffectView(
            effect: UIBlurEffect(style: .systemMaterial))
        blur.layer.cornerRadius = 24
        blur.layer.cornerCurve = .continuous
        blur.clipsToBounds = true
        blur.translatesAutoresizingMaskIntoConstraints = false
        view.addSubview(blur)

        let icon = UIImageView(image: UIImage(
            systemName: "shield.fill"))
        icon.tintColor = .systemIndigo
        icon.contentMode = .scaleAspectFit
        icon.translatesAutoresizingMaskIntoConstraints = false
        icon.widthAnchor.constraint(equalToConstant: 36).isActive = true
        icon.heightAnchor.constraint(equalToConstant: 36).isActive = true

        titleLabel.text = "导入到 Orbit"
        titleLabel.font = .preferredFont(forTextStyle: .headline)
        titleLabel.textAlignment = .center
        messageLabel.text = "正在处理分享内容…"
        messageLabel.font = .preferredFont(forTextStyle: .subheadline)
        messageLabel.textColor = .secondaryLabel
        messageLabel.textAlignment = .center
        messageLabel.numberOfLines = 0

        var config = UIButton.Configuration.filled()
        config.title = "完成"
        config.cornerStyle = .capsule
        doneButton.configuration = config
        doneButton.addTarget(self, action: #selector(finish),
                             for: .touchUpInside)

        let stack = UIStackView(arrangedSubviews: [
            icon, titleLabel, messageLabel, doneButton,
        ])
        stack.axis = .vertical
        stack.alignment = .center
        stack.spacing = 12
        stack.translatesAutoresizingMaskIntoConstraints = false
        blur.contentView.addSubview(stack)

        NSLayoutConstraint.activate([
            blur.centerXAnchor.constraint(
                equalTo: view.centerXAnchor),
            blur.centerYAnchor.constraint(
                equalTo: view.centerYAnchor),
            blur.leadingAnchor.constraint(
                greaterThanOrEqualTo: view.leadingAnchor,
                constant: 24),
            blur.trailingAnchor.constraint(
                lessThanOrEqualTo: view.trailingAnchor,
                constant: -24),
            blur.widthAnchor.constraint(
                lessThanOrEqualToConstant: 360),
            stack.topAnchor.constraint(
                equalTo: blur.contentView.topAnchor, constant: 24),
            stack.bottomAnchor.constraint(
                equalTo: blur.contentView.bottomAnchor, constant: -24),
            stack.leadingAnchor.constraint(
                equalTo: blur.contentView.leadingAnchor, constant: 24),
            stack.trailingAnchor.constraint(
                equalTo: blur.contentView.trailingAnchor, constant: -24),
            doneButton.widthAnchor.constraint(
                greaterThanOrEqualToConstant: 200),
            // 主按钮档高 50（与主 App 按钮规范一致）。
            doneButton.heightAnchor.constraint(
                equalToConstant: 50),
        ])
    }

    @objc private func finish() {
        extensionContext?.completeRequest(returningItems: nil)
    }

    private func show(_ message: String) {
        messageLabel.text = message
    }

    private func processSharedItems() async {
        let providers = (extensionContext?.inputItems
            as? [NSExtensionItem])?
            .flatMap { $0.attachments ?? [] } ?? []
        var sharedURL: URL?
        var sharedText: String?
        for provider in providers {
            if sharedURL == nil,
               provider.hasItemConformingToTypeIdentifier(
                   UTType.url.identifier),
               let item = try? await provider.loadItem(
                   forTypeIdentifier: UTType.url.identifier),
               let url = item as? URL {
                sharedURL = url
            } else if sharedText == nil,
                      provider.hasItemConformingToTypeIdentifier(
                          UTType.plainText.identifier),
                      let item = try? await provider.loadItem(
                          forTypeIdentifier: UTType.plainText.identifier) {
                if let text = item as? String {
                    sharedText = text
                } else if let data = item as? Data,
                          data.count
                            <= ShareImportQueue.maxPayloadBytes {
                    sharedText = String(data: data, encoding: .utf8)
                }
            } else if sharedText == nil,
                      provider.hasItemConformingToTypeIdentifier(
                          UTType.data.identifier),
                      let item = try? await provider.loadItem(
                          forTypeIdentifier: UTType.data.identifier),
                      let data = item as? Data,
                      data.count
                        <= ShareImportQueue.maxPayloadBytes {
                sharedText = String(data: data, encoding: .utf8)
            }
        }

        guard let classified = ShareContentClassifier.classify(
            url: sharedURL, text: sharedText) else {
            show("没有识别出可导入的内容。\n"
                 + "支持订阅链接、节点分享链接、.conf 配置文件"
                 + "与 .sgmodule 模块。")
            return
        }
        // 整份配置分享当下先校验：有错误带行号拦下
        // 不入队，用户改好再分享；警告不拦（主 App
        // 导入时会再提醒）。
        // YAML/JSON 转换文件不按段落文本校验（主 App
        // 转换后过导入闸口）。
        let convertibleFile = ["yaml", "yml", "json"].contains(
            classified.fileName.map {
                ($0 as NSString).pathExtension.lowercased()
            } ?? "")
        if classified.kind == "profileText", !convertibleFile {
            let errors = ShareProfileValidator.errors(
                in: classified.payload)
            if !errors.isEmpty {
                show("这份配置有错误，没有加入待导入队列。\n"
                     + errors.joined(separator: "\n")
                     + "\n改好后再分享，或在 Orbit 内导入查看校验报告。")
                return
            }
        }
        let kindTitle: String
        switch classified.kind {
        case "subscriptionURL": kindTitle = "订阅链接"
        case "profileText": kindTitle = "配置文件"
        case "moduleText", "moduleURL": kindTitle = "模块（.sgmodule）"
        case "managedProfileURL": kindTitle = "托管配置（.conf）"
        default: kindTitle = "节点链接"
        }
        switch ShareImportQueue.enqueue(
            kind: classified.kind, payload: classified.payload,
            fileName: classified.fileName) {
        case .queued:
            show("\(kindTitle)已加入待导入队列。\n"
                 + "打开 Orbit 后会自动完成导入。")
        case .duplicate:
            show("这条\(kindTitle)已在待导入队列中。\n"
                 + "打开 Orbit 后会自动完成导入。")
        case .queueFull:
            show("待导入队列已满。\n"
                 + "请先打开 Orbit 处理已有内容，再重新分享。")
        case .tooLarge:
            show("内容过大，无法通过分享导入。\n"
                 + "请在 Orbit 内通过文件或链接导入。")
        case .unavailable:
            show("无法写入共享存储（App Group 未配置，"
                 + "自签证书多半不含共享组）。\n"
                 + "请改在 Orbit 内通过文件或链接导入。")
        }
    }
}
