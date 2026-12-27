import Foundation
#if canImport(Security)
import Security
#endif

// MARK: - 备份包（配置 + 模块打包 JSON）
//
// 一份备份 = 多配置库（全部配置文本与激活项）+ 已安装模块
// （含开关/参数/订阅 URL）+ 策略组选择 + 出站/测速模式。
// 打包为单个 JSON 文件，可经 WebDAV / iCloud Drive / 本地文件
// 导出与恢复。备份内含节点密码等敏感信息，界面须提醒用户
// 只存放到可信位置（WebDAV 优先 https）。
//
// 本文件只依赖 Foundation/Security 与 Core 模型：Core 全量编入
// App 与 Tunnel 两 target 均可编译（Tunnel 不调用备份逻辑；
// 若介意扩展体积，可在 project.yml 的 Tunnel sources 中排除本文件）。

/// 备份/恢复相关错误，文案可直接展示给用户。
public enum BackupError: Error, LocalizedError, Equatable, Sendable {
    case invalidURL(String)
    case invalidPackage(String)
    case http(status: Int, message: String)
    case notFound(String)
    case iCloudUnavailable(String)
    case fileIO(String)

    public var errorDescription: String? {
        switch self {
        case .invalidURL(let detail):
            return "地址无效：\(detail)"
        case .invalidPackage(let detail):
            return "备份文件无效：\(detail)"
        case .http(let status, let message):
            if status == 401 || status == 403 {
                return "服务器拒绝访问（HTTP \(status)），请检查用户名与密码/应用专用密码。"
            }
            return message.isEmpty
                ? "服务器返回 HTTP \(status)。"
                : "服务器返回 HTTP \(status)：\(message)"
        case .notFound(let detail):
            return "未找到备份：\(detail)"
        case .iCloudUnavailable(let detail):
            return "iCloud Drive 不可用：\(detail)"
        case .fileIO(let detail):
            return "文件读写失败：\(detail)"
        }
    }
}

/// 一次恢复的结果汇总（界面展示用）。
public struct OrbitBackupRestoreReport: Equatable, Sendable {
    public var profileCount: Int
    public var activeProfileName: String?
    public var moduleCount: Int
    public var selectionCount: Int
    public var outboundMode: String
    /// 合并恢复的明细（覆盖恢复时为 nil）。
    public var mergeDetail: OrbitBackupMergeDetail? = nil

    public var summary: String {
        var parts = ["\(profileCount) 份配置"]
        if let activeProfileName { parts.append("激活「\(activeProfileName)」") }
        parts.append("\(moduleCount) 个模块")
        parts.append("\(selectionCount) 个策略组选择")
        if let detail = mergeDetail {
            // 合并明细进结果文案（界面直接展示，用户能
            // 看到哪些是新增/跳过/改名保留，而非只有总数）。
            func names(_ label: String, _ list: [String]) {
                if !list.isEmpty {
                    parts.append("\(label)：\(list.joined(separator: "、"))")
                }
            }
            names("新增配置", detail.addedProfiles)
            names("同名异文改名保留", detail.renamedProfiles)
            names("同名同文跳过", detail.skippedProfiles)
            names("新增模块", detail.addedModules)
            names("模块改名保留", detail.renamedModules)
            names("模块跳过", detail.skippedModules)
            if detail.addedSelections > 0 {
                parts.append("补入 \(detail.addedSelections) 个策略组选择")
            }
            if detail.addedProfiles.isEmpty,
               detail.renamedProfiles.isEmpty,
               detail.addedModules.isEmpty,
               detail.renamedModules.isEmpty,
               detail.addedSelections == 0 {
                parts.append("与当前内容无差异，未新增")
            }
        }
        return parts.joined(separator: "；")
    }
}

/// 恢复模式：replace 覆盖当前全部；merge 把备份并入
/// 当前（同名同内容跳过、同名异内容改名保留两份、
/// 当前激活配置与出站模式不变、策略组选择只补缺失）。
public enum OrbitBackupRestoreMode: String, Sendable {
    case replace
    case merge
}

/// 合并恢复明细（界面展示/测试断言）。
public struct OrbitBackupMergeDetail: Equatable, Sendable {
    public var addedProfiles: [String] = []
    public var skippedProfiles: [String] = []
    public var renamedProfiles: [String] = []
    public var addedModules: [String] = []
    public var skippedModules: [String] = []
    public var renamedModules: [String] = []
    public var addedSelections: Int = 0
    public init() {}
}

/// Orbit 备份包（JSON）。formatVersion 只增不改语义；
/// 旧版本 App 遇到更高版本备份时明确拒绝，不静默半恢复。
public struct OrbitBackupPackage: Codable, Equatable, Sendable {
    public static let currentFormatVersion = 1
    /// 备份文件大小上限（配置+模块文本远小于此，防误选大文件）。
    public static let maxBytes = 20 * 1024 * 1024

    public var formatVersion: Int
    public var app: String
    public var createdAt: Date
    /// 多配置库（旧单配置场景可为 nil，此时以 activeProfileText 为准）。
    public var profileLibrary: ProfileLibrary?
    /// 激活配置文本（与库内激活项冗余保存，库缺失时仍可恢复）。
    public var activeProfileText: String
    public var modules: [InstalledModule]
    public var selections: [String: String]
    public var outboundMode: String
    public var latencyMode: String?

    public init(createdAt: Date = Date(),
                profileLibrary: ProfileLibrary?,
                activeProfileText: String,
                modules: [InstalledModule],
                selections: [String: String],
                outboundMode: String,
                latencyMode: String? = nil) {
        self.formatVersion = Self.currentFormatVersion
        self.app = "Orbit"
        self.createdAt = createdAt
        self.profileLibrary = profileLibrary
        self.activeProfileText = activeProfileText
        self.modules = modules
        self.selections = selections
        self.outboundMode = outboundMode
        self.latencyMode = latencyMode
    }

    /// 从当前共享存储打包（App 侧调用）。
    public static func makeCurrent(createdAt: Date = Date())
        -> OrbitBackupPackage {
        let library = SharedConfig.loadProfileLibrary()
        let activeText = SharedConfig.loadProfileText()
            ?? library?.active?.text ?? ""
        return OrbitBackupPackage(
            createdAt: createdAt,
            profileLibrary: library,
            activeProfileText: activeText,
            modules: SharedConfig.loadModules(),
            selections: SharedConfig.loadSelections(),
            outboundMode: SharedConfig.outboundMode(),
            latencyMode: SharedConfig.latencyMode().rawValue)
    }

    public var profileCount: Int { profileLibrary?.profiles.count ?? 1 }

    public var summary: String {
        let name = profileLibrary?.active?.name
        var parts = ["\(profileCount) 份配置"]
        if let name { parts.append("激活「\(name)」") }
        parts.append("\(modules.count) 个模块")
        parts.append("备份于 \(createdAt.formatted(date: .abbreviated, time: .shortened))")
        return parts.joined(separator: "、")
    }

    // MARK: 编解码

    private static func encoder() -> JSONEncoder {
        let encoder = JSONEncoder()
        encoder.outputFormatting = [.prettyPrinted, .sortedKeys]
        encoder.dateEncodingStrategy = .iso8601
        return encoder
    }

    private static func decoder() -> JSONDecoder {
        let decoder = JSONDecoder()
        decoder.dateDecodingStrategy = .iso8601
        return decoder
    }

    public func encodedData() throws -> Data {
        do { return try Self.encoder().encode(self) } catch {
            throw BackupError.invalidPackage("打包失败：\(error.localizedDescription)")
        }
    }

    /// 解码并校验；任何不合规都抛错，绝不返回半成品。
    public static func decode(_ data: Data) throws -> OrbitBackupPackage {
        guard !data.isEmpty else {
            throw BackupError.invalidPackage("文件为空")
        }
        guard data.count <= maxBytes else {
            throw BackupError.invalidPackage(
                "文件超过 \(maxBytes / 1024 / 1024) MB 上限")
        }
        let package: OrbitBackupPackage
        do {
            package = try decoder().decode(OrbitBackupPackage.self, from: data)
        } catch {
            throw BackupError.invalidPackage(
                "不是 Orbit 备份 JSON（\(error.localizedDescription)）")
        }
        try package.validate()
        return package
    }

    public func validate() throws {
        guard app == "Orbit" else {
            throw BackupError.invalidPackage("app 字段不是 Orbit")
        }
        guard formatVersion >= 1 else {
            throw BackupError.invalidPackage("formatVersion 非法")
        }
        guard formatVersion <= Self.currentFormatVersion else {
            throw BackupError.invalidPackage(
                "备份格式版本 \(formatVersion) 高于当前 App 支持的 "
                + "\(Self.currentFormatVersion)，请先升级 Orbit")
        }
        let hasLibrary = !(profileLibrary?.profiles.isEmpty ?? true)
        guard hasLibrary
                || !activeProfileText
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .isEmpty else {
            throw BackupError.invalidPackage("备份里没有任何配置文本")
        }
        // 结构校验：旧实现只查版本与非空，重名/重 id/
        // 空名/非法模式的备份能一路恢复进共享存储，
        // 之后配置库 normalize 静默改名、选择悬空。
        let profiles = profileLibrary?.profiles ?? []
        guard profiles.count <= 256, modules.count <= 512 else {
            throw BackupError.invalidPackage("配置/模块数量超限")
        }
        var profileNames: Set<String> = []
        var profileIDs: Set<String> = []
        for profile in profiles {
            let name = profile.name
                .trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty,
                  profileNames.insert(name).inserted,
                  profileIDs.insert(profile.id).inserted else {
                throw BackupError.invalidPackage(
                    "配置名为空或重复：\(profile.name)")
            }
            if let source = profile.sourceURL,
               !(source.lowercased().hasPrefix("http://")
                 || source.lowercased().hasPrefix("https://")) {
                throw BackupError.invalidPackage(
                    "托管配置来源不是 http(s)：\(profile.name)")
            }
        }
        var moduleNames: Set<String> = []
        var moduleIDs: Set<String> = []
        for module in modules {
            let name = module.name
                .trimmingCharacters(in: .whitespaces)
            guard !name.isEmpty,
                  moduleNames.insert(name).inserted,
                  moduleIDs.insert(module.id).inserted else {
                throw BackupError.invalidPackage(
                    "模块名为空或重复：\(module.name)")
            }
            if let url = module.url, !url.isEmpty,
               !(url.lowercased().hasPrefix("http://")
                 || url.lowercased().hasPrefix("https://")) {
                throw BackupError.invalidPackage(
                    "模块订阅地址不是 http(s)：\(module.name)")
            }
        }
        guard ["rule", "direct", "global-proxy"]
                .contains(outboundMode) else {
            throw BackupError.invalidPackage(
                "outboundMode 非法：\(outboundMode)")
        }
        if let latencyMode,
           LatencyMode(rawValue: latencyMode) == nil {
            throw BackupError.invalidPackage(
                "latencyMode 非法：\(latencyMode)")
        }
        for (group, policy) in selections {
            guard !group.trimmingCharacters(in: .whitespaces)
                    .isEmpty,
                  !policy.trimmingCharacters(in: .whitespaces)
                    .isEmpty else {
                throw BackupError.invalidPackage(
                    "策略组选择含空名")
            }
        }
    }

    /// 导入校验（与其它导入入口同一校验器）：备份里
    /// 每份配置/模块文本的错误带行号列出（最多 5 条
    /// + 总数）。恢复是用户自有数据的回滚，不硬拦
    /// （备份里可能就是一份带错但能跑的配置），
    /// 由恢复确认弹窗把错误摆出来、用户确认后恢复。
    public func importValidationErrors() -> [String] {
        var errors: [String] = []
        var total = 0
        func collect(label: String, text: String) {
            for issue in ImportGate.check(text: text).errors {
                total += 1
                if errors.count < 5 {
                    errors.append(
                        "「\(label)」\(issue.plainText)")
                }
            }
        }
        if let profiles = profileLibrary?.profiles,
           !profiles.isEmpty {
            for profile in profiles {
                collect(label: profile.name, text: profile.text)
            }
        } else {
            collect(label: "恢复的配置",
                    text: activeProfileText)
        }
        for module in modules {
            collect(label: module.name, text: module.text)
        }
        if total > errors.count {
            errors.append("…共 \(total) 个错误")
        }
        return errors
    }

    /// 把本备份合并进 current，返回合并后整包与明细
    /// （纯函数，不碰存储，供 apply(mode:.merge) 与测试）。
    /// 规则：配置按名比对（同名同文跳过、同名异文改名
    /// 「名（备份）/（备份 2）…」新 id 追加）；模块按名
    /// 比对同理（同名同文跳过、异文改名新 id 追加，
    /// 启用状态保留备份值）；选择只补 current 缺失的组；
    /// 激活配置/出站/测速模式保留 current。
    public func merging(into current: OrbitBackupPackage)
        -> (package: OrbitBackupPackage,
            detail: OrbitBackupMergeDetail) {
        var detail = OrbitBackupMergeDetail()
        var result = current
        // 配置库合并（current 无库时以其激活文本建库）。
        var library = current.profileLibrary
            ?? ProfileLibrary(singleName: "当前配置",
                              text: current.activeProfileText)
        let incomingProfiles = profileLibrary?.profiles
            ?? [StoredProfile(name: "恢复的配置",
                              text: activeProfileText)]
        for incoming in incomingProfiles {
            if let existing = library.profiles.first(
                where: { $0.name == incoming.name }) {
                if existing.text == incoming.text {
                    detail.skippedProfiles.append(incoming.name)
                    continue
                }
                var renamed = incoming
                renamed.id = UUID().uuidString
                renamed.name = Self.uniqueName(
                    base: incoming.name + "（备份）",
                    taken: Set(library.profiles.map(\.name)))
                library.profiles.append(renamed)
                detail.renamedProfiles.append(renamed.name)
            } else {
                var added = incoming
                if library.profiles.contains(
                    where: { $0.id == added.id }) {
                    added.id = UUID().uuidString
                }
                library.profiles.append(added)
                detail.addedProfiles.append(added.name)
            }
        }
        library.normalize()
        // normalize 可能改 activeID 仅当其无效；合并保留
        // current 激活项（id 仍在库中则不变）。
        result.profileLibrary = library
        result.activeProfileText = library.active?.text
            ?? current.activeProfileText
        // 模块合并。
        var mergedModules = current.modules
        for incoming in modules {
            if let existing = mergedModules.first(
                where: { $0.name == incoming.name }) {
                // 同文但参数/开关/订阅 URL 不同也是差异：
                // 旧实现只比文本，合并时用户参数被吞。
                if existing.text == incoming.text,
                   existing.arguments == incoming.arguments,
                   existing.enabled == incoming.enabled,
                   existing.url == incoming.url {
                    detail.skippedModules.append(incoming.name)
                    continue
                }
                var renamed = incoming
                renamed.id = UUID().uuidString
                renamed.name = Self.uniqueName(
                    base: incoming.name + "（备份）",
                    taken: Set(mergedModules.map(\.name)))
                mergedModules.append(renamed)
                detail.renamedModules.append(renamed.name)
            } else {
                var added = incoming
                if mergedModules.contains(
                    where: { $0.id == added.id }) {
                    added.id = UUID().uuidString
                }
                mergedModules.append(added)
                detail.addedModules.append(added.name)
            }
        }
        result.modules = mergedModules
        // 选择只补缺失。
        for (group, policy) in selections
        where result.selections[group] == nil {
            result.selections[group] = policy
            detail.addedSelections += 1
        }
        return (result, detail)
    }

    private static func uniqueName(base: String,
                                   taken: Set<String>) -> String {
        if !taken.contains(base) { return base }
        var index = 2
        while taken.contains("\(base) \(index)") { index += 1 }
        return "\(base) \(index)"
    }

    /// 恢复到共享存储并通知运行中的 Tunnel 热重载。
    /// App 界面层恢复后调用 AppState.reloadFromSharedStorage()
    /// 刷新内存副本（无需重启 App 查看列表）。
    /// mode=.merge 时先与当前状态合并再整体落盘。
    @discardableResult
    public func apply(mode: OrbitBackupRestoreMode = .replace)
        throws -> OrbitBackupRestoreReport {
        try validate()
        if mode == .merge {
            let (merged, detail) = merging(into: .makeCurrent())
            var report = try merged.apply(mode: .replace)
            report.mergeDetail = detail
            return report
        }
        var activeName: String?
        var count = 1
        if var library = profileLibrary, !library.profiles.isEmpty {
            library.normalize()
            SharedConfig.saveProfileLibrary(library)
            SharedConfig.saveProfileText(
                library.active?.text ?? activeProfileText)
            activeName = library.active?.name
            count = library.profiles.count
        } else {
            // 无配置库的备份：以单配置形式恢复，并重建配置库，
            // 避免 App 下次启动时把旧库的激活文本覆盖回来。
            let library = ProfileLibrary(singleName: "恢复的配置",
                                         text: activeProfileText)
            SharedConfig.saveProfileLibrary(library)
            SharedConfig.saveProfileText(activeProfileText)
            activeName = library.active?.name
        }
        SharedConfig.saveModules(modules)
        SharedConfig.saveSelections(selections)
        let mode = ["rule", "direct", "global-proxy"].contains(outboundMode)
            ? outboundMode : "rule"
        SharedConfig.saveOutboundMode(mode)
        if let latencyMode,
           let parsed = LatencyMode(rawValue: latencyMode) {
            SharedConfig.saveLatencyMode(parsed)
        }
        SharedConfig.postProfileChangedNotification()
        return OrbitBackupRestoreReport(
            profileCount: count,
            activeProfileName: activeName,
            moduleCount: modules.count,
            selectionCount: selections.count,
            outboundMode: mode)
    }

    /// 带时间戳的备份文件名，如 orbit-backup-20261218-171200.json。
    public static func timestampedFileName(for date: Date = Date()) -> String {
        let formatter = DateFormatter()
        formatter.locale = Locale(identifier: "en_US_POSIX")
        formatter.dateFormat = "yyyyMMdd-HHmmss"
        return "orbit-backup-\(formatter.string(from: date)).json"
    }

    public static let defaultFileName = "orbit-backup.json"
}

// MARK: - 本地安全副本与上次备份记录

public enum BackupService {
    private static let lastBackupAtKey = "lastBackupAt"
    private static let lastBackupSourceKey = "lastBackupSource"

    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConfig.appGroup)
    }

    /// 恢复前把当前状态留一份本地安全副本（App Group 容器
    /// Backups/ 下；无容器时退到 caches），返回文件 URL。
    @discardableResult
    public static func saveLocalSafetyCopy(
        _ package: OrbitBackupPackage = .makeCurrent()
    ) throws -> URL {
        let base = SharedConfig.containerURL
            ?? FileManager.default.urls(for: .cachesDirectory,
                                        in: .userDomainMask).first
        guard let base else {
            throw BackupError.fileIO("找不到可写的本地目录")
        }
        let directory = base.appendingPathComponent("Backups",
                                                    isDirectory: true)
        // 同秒多次恢复不互相覆盖（UUID 后缀），且只
        // 保留最近 5 份（旧实现无限累积，含节点密码
        // 的副本越积越多）。
        let name = "pre-restore-"
            + OrbitBackupPackage.timestampedFileName(for: Date())
                .replacingOccurrences(of: "orbit-backup-", with: "")
                .replacingOccurrences(of: ".json", with: "")
            + "-" + String(UUID().uuidString.prefix(8)) + ".json"
        let url = directory.appendingPathComponent(name)
        let data = try package.encodedData()
        guard SharedFileCoordinator.write(data, to: url) else {
            throw BackupError.fileIO("安全副本写入失败")
        }
        pruneSafetyCopies(in: directory, keep: 5)
        return url
    }

    static func pruneSafetyCopies(in directory: URL,
                                  keep: Int) {
        let files = (try? FileManager.default
            .contentsOfDirectory(
                at: directory,
                includingPropertiesForKeys:
                    [.contentModificationDateKey])) ?? []
        let copies = files.filter {
            $0.lastPathComponent.hasPrefix("pre-restore-")
                && $0.pathExtension.lowercased() == "json"
        }.sorted {
            let a = (try? $0.resourceValues(
                forKeys: [.contentModificationDateKey]))?
                .contentModificationDate ?? .distantPast
            let b = (try? $1.resourceValues(
                forKeys: [.contentModificationDateKey]))?
                .contentModificationDate ?? .distantPast
            return a > b
        }
        for stale in copies.dropFirst(max(0, keep)) {
            try? FileManager.default.removeItem(at: stale)
        }
    }

    public static func recordLastBackup(source: String,
                                        at date: Date = Date()) {
        defaults?.set(date, forKey: lastBackupAtKey)
        defaults?.set(source, forKey: lastBackupSourceKey)
    }

    public static func lastBackup() -> (at: Date, source: String)? {
        guard let at = defaults?.object(forKey: lastBackupAtKey) as? Date
        else { return nil }
        return (at, defaults?.string(forKey: lastBackupSourceKey) ?? "")
    }
}

// MARK: - WebDAV 备份/恢复（PROPFIND / MKCOL / PUT / GET，Basic auth）

/// WebDAV 连接配置（不含密码；密码只存 Keychain）。
public struct WebDAVConfig: Codable, Equatable, Sendable {
    /// 服务器根地址，可带路径，如
    /// https://dav.example.com/remote.php/dav/files/user/
    public var baseURLString: String
    public var username: String
    /// 备份目录（相对根地址，可嵌套，如 Orbit/Backups）。
    public var directory: String
    public var fileName: String

    public init(baseURLString: String = "",
                username: String = "",
                directory: String = "Orbit",
                fileName: String = OrbitBackupPackage.defaultFileName) {
        self.baseURLString = baseURLString
        self.username = username
        self.directory = directory
        self.fileName = fileName
    }

    public var isComplete: Bool {
        !baseURLString.trimmingCharacters(in: .whitespaces).isEmpty
            && !username.trimmingCharacters(in: .whitespaces).isEmpty
    }

    /// 是否明文 http（局域网 NAS 常见；界面据此提示风险）。
    public var usesPlainHTTP: Bool {
        baseURLString.trimmingCharacters(in: .whitespaces)
            .lowercased().hasPrefix("http://")
    }

    /// Keychain 账户标识（用户名@主机），不含密码。
    public var credentialAccount: String {
        let url = URL(string: baseURLString)
        let host = url?.host ?? "webdav"
        // 非默认端口计入账户：同主机不同端口的两个
        // WebDAV 服务不共享同一份 Keychain 密码。
        if let port = url?.port,
           !((url?.scheme?.lowercased() == "https" && port == 443)
             || (url?.scheme?.lowercased() == "http"
                 && port == 80)) {
            return "\(username)@\(host):\(port)"
        }
        return "\(username)@\(host)"
    }

    /// 清洗后的目录分量（去空段与 ..，防路径穿越）。
    public var directoryComponents: [String] {
        directory.split(separator: "/")
            .map { $0.trimmingCharacters(in: .whitespaces) }
            .filter { !$0.isEmpty && $0 != "." && $0 != ".." }
    }

    /// 清洗后的文件名（只取最后一段；".." / "." 不是
    /// 合法文件名，旧实现原样返回可路径穿越）。
    public var sanitizedFileName: String {
        let name = (fileName as NSString).lastPathComponent
            .trimmingCharacters(in: .whitespaces)
        return (name.isEmpty || name == "." || name == "..")
            ? OrbitBackupPackage.defaultFileName : name
    }
}

/// WebDAV 配置持久化（App Group defaults，不含密码）。
public enum WebDAVConfigStore {
    private static let key = "webdavBackupConfig"

    public static func load() -> WebDAVConfig {
        guard let data = UserDefaults(suiteName: SharedConfig.appGroup)?
                .data(forKey: key),
              let config = try? JSONDecoder().decode(
                WebDAVConfig.self, from: data) else {
            return WebDAVConfig()
        }
        return config
    }

    public static func save(_ config: WebDAVConfig) {
        if let data = try? JSONEncoder().encode(config) {
            UserDefaults(suiteName: SharedConfig.appGroup)?
                .set(data, forKey: key)
        }
    }
}

/// WebDAV 密码的 Keychain 存储（仅本机、首次解锁后可用）。
public enum WebDAVCredentialStore {
    private static var service: String {
        SharedConstants.mainBundleID + ".webdav"
    }

    public static func save(password: String, account: String) {
        #if canImport(Security)
        guard !account.isEmpty else { return }
        if password.isEmpty { delete(account: account); return }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        let attributes: [String: Any] = [
            kSecValueData as String: Data(password.utf8),
            kSecAttrAccessible as String:
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        let status = SecItemUpdate(query as CFDictionary,
                                   attributes as CFDictionary)
        if status == errSecItemNotFound {
            var add = query
            add.merge(attributes) { _, new in new }
            SecItemAdd(add as CFDictionary, nil)
        }
        #endif
    }

    public static func load(account: String) -> String? {
        #if canImport(Security)
        guard !account.isEmpty else { return nil }
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        guard SecItemCopyMatching(query as CFDictionary, &item)
                == errSecSuccess,
              let data = item as? Data else { return nil }
        return String(data: data, encoding: .utf8)
        #else
        return nil
        #endif
    }

    public static func delete(account: String) {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: account,
        ]
        SecItemDelete(query as CFDictionary)
        #endif
    }
}

/// PROPFIND 返回的一条资源。
public struct WebDAVEntry: Equatable, Sendable, Identifiable {
    public var href: String
    public var displayName: String
    public var isCollection: Bool
    public var contentLength: Int64?
    public var lastModified: Date?

    public var id: String { href }

    public init(href: String, displayName: String, isCollection: Bool,
                contentLength: Int64? = nil, lastModified: Date? = nil) {
        self.href = href
        self.displayName = displayName
        self.isCollection = isCollection
        self.contentLength = contentLength
        self.lastModified = lastModified
    }
}

/// WebDAV 客户端。Basic auth 预先带 Authorization 头
/// （多数 NAS/网盘 WebDAV 不发 401 挑战或挑战后 PUT 重试不友好）。
public struct WebDAVClient: Sendable {
    public var config: WebDAVConfig
    public var password: String
    public var session: URLSession

    public init(config: WebDAVConfig, password: String,
                session: URLSession = .shared) {
        self.config = config
        self.password = password
        self.session = session
    }

    // MARK: URL 组装（纯函数，可单测）

    /// 根地址校验与规范化：仅 http/https、必须有主机；
    /// 去掉 URL 内嵌的 userinfo（凭据统一走 Basic 头，避免进日志）。
    public static func validatedBaseURL(_ string: String) throws -> URL {
        let trimmed = string.trimmingCharacters(in: .whitespacesAndNewlines)
        guard var components = URLComponents(string: trimmed),
              let scheme = components.scheme?.lowercased(),
              scheme == "http" || scheme == "https",
              let host = components.host, !host.isEmpty else {
            throw BackupError.invalidURL(
                "请填写完整的 http(s) 地址，如 https://dav.example.com/dav/")
        }
        components.scheme = scheme
        components.user = nil
        components.password = nil
        components.query = nil
        components.fragment = nil
        guard let url = components.url else {
            throw BackupError.invalidURL(trimmed)
        }
        return url
    }

    /// 根地址 + 目录分量 + 可选文件名，逐段百分号编码。
    public static func resolveURL(config: WebDAVConfig,
                                  fileName: String?) throws -> URL {
        var url = try validatedBaseURL(config.baseURLString)
        for component in config.directoryComponents {
            url = url.appendingPathComponent(component, isDirectory: true)
        }
        if let fileName {
            let name = (fileName as NSString).lastPathComponent
            guard !name.isEmpty, name != ".", name != ".." else {
                throw BackupError.invalidURL("文件名为空或非法")
            }
            url = url.appendingPathComponent(name, isDirectory: false)
        } else if !url.absoluteString.hasSuffix("/") {
            // 目录型请求带尾斜杠，避免服务器 301 后方法被改写。
            url = URL(string: url.absoluteString + "/") ?? url
        }
        return url
    }

    public static func authorizationHeader(username: String,
                                           password: String) -> String {
        "Basic " + Data("\(username):\(password)".utf8)
            .base64EncodedString()
    }

    /// 组装请求（纯函数，可单测）：方法/Basic 头/Depth/Content-Type。
    public func makeRequest(url: URL, method: String,
                            body: Data? = nil,
                            depth: String? = nil) -> URLRequest {
        var request = URLRequest(url: url)
        request.httpMethod = method
        request.timeoutInterval = method == "PUT" ? 60 : 30
        request.setValue(
            Self.authorizationHeader(username: config.username,
                                     password: password),
            forHTTPHeaderField: "Authorization")
        request.setValue("Orbit/1.0", forHTTPHeaderField: "User-Agent")
        if let depth {
            request.setValue(depth, forHTTPHeaderField: "Depth")
        }
        if let body {
            request.httpBody = body
            request.setValue("\(body.count)",
                             forHTTPHeaderField: "Content-Length")
            if method == "PUT" {
                request.setValue("application/json",
                                 forHTTPHeaderField: "Content-Type")
            } else {
                request.setValue("application/xml; charset=utf-8",
                                 forHTTPHeaderField: "Content-Type")
            }
        }
        return request
    }

    static let propfindBody = Data("""
    <?xml version="1.0" encoding="utf-8"?>
    <d:propfind xmlns:d="DAV:"><d:prop><d:displayname/>\
    <d:getcontentlength/><d:getlastmodified/><d:resourcetype/>\
    </d:prop></d:propfind>
    """.utf8)

    // MARK: 操作

    /// 测试连接：PROPFIND 备份目录（Depth: 1）。
    /// 目录不存在（404）时退到根地址验证服务器与凭据，
    /// 返回空列表表示「可连通、目录尚未创建」。
    public func testConnection() async throws -> [WebDAVEntry] {
        let directoryURL = try Self.resolveURL(config: config, fileName: nil)
        do {
            return try await propfind(url: directoryURL)
        } catch BackupError.notFound {
            let root = try Self.validatedBaseURL(config.baseURLString)
            _ = try await propfind(url: root)
            return []
        }
    }

    /// 列出备份目录下的 JSON 文件（新到旧）。
    public func listBackups() async throws -> [WebDAVEntry] {
        let directoryURL = try Self.resolveURL(config: config, fileName: nil)
        let entries = try await propfind(url: directoryURL)
        return entries
            .filter { !$0.isCollection
                && $0.displayName.lowercased().hasSuffix(".json") }
            .sorted {
                ($0.lastModified ?? .distantPast)
                    > ($1.lastModified ?? .distantPast)
            }
    }

    /// 上传备份：逐级 MKCOL 建目录（已存在返回 405，忽略），再 PUT。
    public func upload(data: Data, fileName: String? = nil) async throws {
        // 上传前校验是合法备份包，避免把坏数据覆盖
        // 服务器上唯一一份可用备份。
        _ = try OrbitBackupPackage.decode(data)
        try await ensureDirectory()
        let name = fileName ?? config.sanitizedFileName
        let url = try Self.resolveURL(config: config, fileName: name)
        let (_, response) = try await perform(
            makeRequest(url: url, method: "PUT", body: data))
        guard [200, 201, 204].contains(response.statusCode) else {
            throw BackupError.http(status: response.statusCode, message: "")
        }
    }

    /// 下载备份文件内容。
    public func download(fileName: String? = nil) async throws -> Data {
        let name = fileName ?? config.sanitizedFileName
        let url = try Self.resolveURL(config: config, fileName: name)
        let (data, response) = try await perform(
            makeRequest(url: url, method: "GET"),
            limit: OrbitBackupPackage.maxBytes)
        if response.statusCode == 404 {
            throw BackupError.notFound("WebDAV 上没有 \(name)")
        }
        guard response.statusCode == 200 else {
            throw BackupError.http(status: response.statusCode,
                                   message: Self.bodySnippet(data))
        }
        guard data.count <= OrbitBackupPackage.maxBytes else {
            throw BackupError.invalidPackage(
                "下载的备份超过 "
                + "\(OrbitBackupPackage.maxBytes / 1024 / 1024) MB 上限")
        }
        return data
    }

    // MARK: 内部

    private func ensureDirectory() async throws {
        guard !config.directoryComponents.isEmpty else { return }
        var partial = config
        var built: [String] = []
        for component in config.directoryComponents {
            built.append(component)
            partial.directory = built.joined(separator: "/")
            let url = try Self.resolveURL(config: partial, fileName: nil)
            let (_, response) = try await perform(
                makeRequest(url: url, method: "MKCOL"))
            // 201 新建；405 已存在；301/308 部分服务器对已存在目录重定向。
            guard [201, 405, 301, 308].contains(response.statusCode) else {
                throw BackupError.http(
                    status: response.statusCode,
                    message: "创建目录 \(partial.directory) 失败")
            }
        }
    }

    private func propfind(url: URL) async throws -> [WebDAVEntry] {
        let (data, response) = try await perform(makeRequest(
            url: url, method: "PROPFIND",
            body: Self.propfindBody, depth: "1"))
        if response.statusCode == 404 {
            throw BackupError.notFound(url.path)
        }
        guard response.statusCode == 207 || response.statusCode == 200 else {
            throw BackupError.http(status: response.statusCode,
                                   message: Self.bodySnippet(data))
        }
        return try Self.parsePROPFINDChecked(data)
    }

    /// 流式接收并封顶的任务 delegate：此前
    /// session.data 整载后才查大小，坏 WebDAV
    /// 服务端持续吐数据可把 App 内存打爆；现累计
    /// 超限立即取消（下载 20MB、其余响应 1MB）。
    private final class CappedDelegate: NSObject,
        URLSessionDataDelegate {
        private let limit: Int
        private var buffer = Data()
        private(set) var response: HTTPURLResponse?
        private var tooLarge = false
        private var redirectHops = 0
        private var redirectError: String?
        private var continuation:
            CheckedContinuation<Data, Error>?
        private var task: URLSessionDataTask?
        private var cancelRequested = false
        private let stateLock = NSLock()

        init(limit: Int) { self.limit = limit }

        func start(session: URLSession,
                   request: URLRequest,
                   continuation:
                       CheckedContinuation<Data, Error>) {
            stateLock.lock()
            self.continuation = continuation
            let task = session.dataTask(with: request)
            task.delegate = self
            self.task = task
            let cancelled = cancelRequested
            stateLock.unlock()
            if cancelled { task.cancel() } else { task.resume() }
        }

        func cancel() {
            stateLock.lock()
            cancelRequested = true
            let task = self.task
            stateLock.unlock()
            task?.cancel()
        }

        private func finish(
            with result: Result<Data, Error>) {
            stateLock.lock()
            let continuation = self.continuation
            self.continuation = nil
            stateLock.unlock()
            continuation?.resume(with: result)
        }

        func urlSession(
            _ session: URLSession, task: URLSessionTask,
            willPerformHTTPRedirection response: HTTPURLResponse,
            newRequest request: URLRequest,
            completionHandler: @escaping (URLRequest?) -> Void
        ) {
            // WebDAV 请求带 Basic Authorization：
            // https 不得降级 http（凭据明文泄漏），
            // 跨主机重定向剥掉 Authorization（不把
            // 凭据送给另一主机）；同主机 http->https
            // 升级与尾斜杠跳转照常跟随。
            redirectHops += 1
            let from = response.url ?? task.currentRequest?.url
            if let from, let to = request.url,
               let reason = ScriptStore.redirectRejection(
                   from: from, to: to, hop: redirectHops) {
                redirectError = reason
                completionHandler(nil)
                return
            }
            var request = request
            if request.url?.host != from?.host {
                request.setValue(
                    nil, forHTTPHeaderField: "Authorization")
            }
            completionHandler(request)
        }

        func urlSession(
            _ session: URLSession,
            dataTask: URLSessionDataTask,
            didReceive response: URLResponse,
            completionHandler: @escaping
                (URLSession.ResponseDisposition) -> Void) {
            self.response = response as? HTTPURLResponse
            if response.expectedContentLength
                > Int64(limit) {
                tooLarge = true
                completionHandler(.cancel)
                return
            }
            completionHandler(.allow)
        }

        func urlSession(_ session: URLSession,
                        dataTask: URLSessionDataTask,
                        didReceive data: Data) {
            buffer.append(data)
            if buffer.count > limit {
                tooLarge = true
                buffer = Data()
                dataTask.cancel()
            }
        }

        func urlSession(_ session: URLSession,
                        task: URLSessionTask,
                        didCompleteWithError error: Error?) {
            if let redirectError {
                finish(with: .failure(BackupError.http(
                    status: -1,
                    message: "重定向被拒绝（\(redirectError)），"
                        + "请改用 https 地址")))
            } else if tooLarge {
                finish(with: .failure(BackupError.http(
                    status: -1,
                    message: "服务器响应超过 "
                        + "\(limit / 1024 / 1024) MB 上限，"
                        + "已停止下载")))
            } else if let error {
                finish(with: .failure(error))
            } else {
                finish(with: .success(buffer))
            }
        }
    }

    private func perform(_ request: URLRequest,
                         limit: Int = 1024 * 1024) async throws
        -> (Data, HTTPURLResponse) {
        do {
            let delegate = CappedDelegate(limit: limit)
            let data = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation {
                    continuation in
                    delegate.start(session: session,
                                   request: request,
                                   continuation: continuation)
                }
            } onCancel: {
                delegate.cancel()
            }
            guard let http = delegate.response else {
                throw BackupError.http(status: -1, message: "非 HTTP 响应")
            }
            if http.statusCode == 401 || http.statusCode == 403 {
                throw BackupError.http(status: http.statusCode, message: "")
            }
            return (data, http)
        } catch let error as BackupError {
            throw error
        } catch {
            throw BackupError.http(
                status: -1,
                message: "网络错误：\(error.localizedDescription)")
        }
    }

    static func bodySnippet(_ data: Data) -> String {
        guard let text = String(data: data, encoding: .utf8) else {
            return ""
        }
        let cleaned = text
            .replacingOccurrences(of: "\n", with: " ")
            .trimmingCharacters(in: .whitespaces)
        return String(cleaned.prefix(160))
    }

    // MARK: PROPFIND XML 解析（纯函数，可单测）

    public static func parsePROPFIND(_ data: Data) -> [WebDAVEntry] {
        (try? parsePROPFINDChecked(data)) ?? []
    }

    /// 严格版：XML 畸形抛错。listBackups/testConnection
    /// 用它区分「目录为空」与「服务器回了非 XML」
    /// （旧实现两者都回空列表，误报无备份）。
    public static func parsePROPFINDChecked(
        _ data: Data) throws -> [WebDAVEntry] {
        let delegate = PROPFINDParserDelegate()
        let parser = XMLParser(data: data)
        parser.delegate = delegate
        parser.shouldProcessNamespaces = false
        parser.shouldResolveExternalEntities = false
        guard parser.parse() else {
            throw BackupError.http(
                status: -1,
                message: "WebDAV PROPFIND 响应不是合法 XML")
        }
        return delegate.entries
    }

    static func parseWebDAVDate(_ string: String) -> Date? {
        let trimmed = string.trimmingCharacters(in: .whitespaces)
        let rfc1123 = DateFormatter()
        rfc1123.locale = Locale(identifier: "en_US_POSIX")
        rfc1123.timeZone = TimeZone(secondsFromGMT: 0)
        rfc1123.dateFormat = "EEE, dd MMM yyyy HH:mm:ss zzz"
        if let date = rfc1123.date(from: trimmed) { return date }
        return ISO8601DateFormatter().date(from: trimmed)
    }
}

/// PROPFIND multistatus 解析：容忍任意命名空间前缀（d:/D:/无前缀）。
private final class PROPFINDParserDelegate: NSObject, XMLParserDelegate {
    private(set) var entries: [WebDAVEntry] = []
    private var href = ""
    private var displayName = ""
    private var contentLength: Int64?
    private var lastModified: Date?
    private var isCollection = false
    private var currentElement = ""
    private var text = ""

    private func localName(_ elementName: String) -> String {
        elementName.split(separator: ":").last
            .map { $0.lowercased() } ?? elementName.lowercased()
    }

    func parser(_ parser: XMLParser, didStartElement elementName: String,
                namespaceURI: String?, qualifiedName qName: String?,
                attributes attributeDict: [String: String]) {
        let name = localName(elementName)
        currentElement = name
        text = ""
        if name == "response" {
            href = ""; displayName = ""; contentLength = nil
            lastModified = nil; isCollection = false
        } else if name == "collection" {
            isCollection = true
        }
    }

    func parser(_ parser: XMLParser, foundCharacters string: String) {
        text += string
    }

    func parser(_ parser: XMLParser, didEndElement elementName: String,
                namespaceURI: String?, qualifiedName qName: String?) {
        let name = localName(elementName)
        let value = text.trimmingCharacters(in: .whitespacesAndNewlines)
        switch name {
        case "href": href = value
        case "displayname": displayName = value
        case "getcontentlength": contentLength = Int64(value)
        case "getlastmodified":
            lastModified = WebDAVClient.parseWebDAVDate(value)
        case "response":
            guard !href.isEmpty else { break }
            let decoded = href.removingPercentEncoding ?? href
            let fallback = (decoded as NSString).lastPathComponent
            entries.append(WebDAVEntry(
                href: decoded,
                displayName: displayName.isEmpty ? fallback : displayName,
                isCollection: isCollection,
                contentLength: contentLength,
                lastModified: lastModified))
        default: break
        }
        if name == currentElement { text = "" }
    }
}

// MARK: - iCloud Drive 备份（ubiquity 容器，优雅降级）
//
// 需要 entitlement（接线时加入 App.entitlements 并在开发者后台开启）：
//   com.apple.developer.icloud-container-identifiers = [iCloud.<bundle id>]
//   com.apple.developer.ubiquity-container-identifiers = [iCloud.<bundle id>]
//   com.apple.developer.icloud-services = [CloudDocuments]
// 未配置 entitlement / 未登录 iCloud / iCloud Drive 关闭时，
// 本类型一律抛 BackupError.iCloudUnavailable 并说明原因，
// 界面据此禁用按钮而不是崩溃或假装成功。
// 注意：url(forUbiquityContainerIdentifier:) 可能阻塞，
// 同步 API 只应在后台调用；界面用 *Async 版本。

public enum ICloudBackupStore {
    /// 容器内子目录（Documents/Orbit/，文件 App 中可见）。
    public static let folderName = "Orbit"

    /// 可用性检查（同步，可能阻塞——后台调用）。
    public static func availability() -> Result<URL, BackupError> {
        guard FileManager.default.ubiquityIdentityToken != nil else {
            return .failure(.iCloudUnavailable(
                "未登录 iCloud，或 iCloud Drive 未开启"
                + "（设置 > Apple 账户 > iCloud > iCloud Drive）。"))
        }
        guard let container = FileManager.default
                .url(forUbiquityContainerIdentifier: nil) else {
            return .failure(.iCloudUnavailable(
                "未获得 iCloud 容器：App 尚未配置 iCloud entitlement，"
                + "或容器未在开发者后台创建。"))
        }
        return .success(container)
    }

    /// Documents/Orbit 目录（不存在则创建，同步，后台调用）。
    public static func backupDirectory() throws -> URL {
        let container = try availability().get()
        let directory = container
            .appendingPathComponent("Documents", isDirectory: true)
            .appendingPathComponent(folderName, isDirectory: true)
        do {
            try FileManager.default.createDirectory(
                at: directory, withIntermediateDirectories: true)
        } catch {
            throw BackupError.fileIO(
                "创建 iCloud 目录失败：\(error.localizedDescription)")
        }
        return directory
    }

    /// 写入备份（NSFileCoordinator 协调写，同步，后台调用）。
    public static func save(data: Data,
                            fileName: String
                                = OrbitBackupPackage.defaultFileName) throws {
        let url = try backupDirectory()
            .appendingPathComponent(sanitized(fileName))
        var coordinatorError: NSError?
        var writeError: Error?
        NSFileCoordinator().coordinate(
            writingItemAt: url, options: .forReplacing,
            error: &coordinatorError) { actual in
            do { try data.write(to: actual, options: .atomic) } catch {
                writeError = error
            }
        }
        if let coordinatorError {
            throw BackupError.fileIO(coordinatorError.localizedDescription)
        }
        if let writeError {
            throw BackupError.fileIO(writeError.localizedDescription)
        }
    }

    /// 读取备份（同步，后台调用）。文件尚在云端未下载时
    /// 触发下载并抛错提示稍后重试，不返回空数据冒充。
    public static func load(fileName: String
                                = OrbitBackupPackage.defaultFileName)
        throws -> Data {
        let directory = try backupDirectory()
        let name = sanitized(fileName)
        let url = directory.appendingPathComponent(name)
        if !FileManager.default.fileExists(atPath: url.path) {
            let placeholder = directory
                .appendingPathComponent(".\(name).icloud")
            if FileManager.default.fileExists(atPath: placeholder.path) {
                try? FileManager.default
                    .startDownloadingUbiquitousItem(at: url)
                throw BackupError.iCloudUnavailable(
                    "备份正在从 iCloud 下载，请稍后重试恢复。")
            }
            throw BackupError.notFound("iCloud Drive 中没有 \(name)")
        }
        var coordinatorError: NSError?
        var result: Result<Data, Error>?
        NSFileCoordinator().coordinate(
            readingItemAt: url, options: .withoutChanges,
            error: &coordinatorError) { actual in
            result = Result { try Data(contentsOf: actual) }
        }
        if let coordinatorError {
            throw BackupError.fileIO(coordinatorError.localizedDescription)
        }
        switch result {
        case .success(let data): return data
        case .failure(let error):
            throw BackupError.fileIO(error.localizedDescription)
        case nil:
            throw BackupError.fileIO("读取 iCloud 备份失败")
        }
    }

    /// 列出 iCloud 备份目录中的 JSON（新到旧，同步，后台调用）。
    public static func listBackups() throws -> [WebDAVEntry] {
        let directory = try backupDirectory()
        let urls = (try? FileManager.default.contentsOfDirectory(
            at: directory,
            includingPropertiesForKeys: [.contentModificationDateKey,
                                         .fileSizeKey])) ?? []
        var entries: [WebDAVEntry] = []
        for url in urls {
            var name = url.lastPathComponent
            // 未下载占位文件：.orbit-backup.json.icloud
            if name.hasPrefix("."), name.hasSuffix(".icloud") {
                name = String(name.dropFirst().dropLast(".icloud".count))
            }
            guard name.lowercased().hasSuffix(".json") else { continue }
            let values = try? url.resourceValues(
                forKeys: [.contentModificationDateKey, .fileSizeKey])
            entries.append(WebDAVEntry(
                href: url.path, displayName: name, isCollection: false,
                contentLength: values?.fileSize.map(Int64.init),
                lastModified: values?.contentModificationDate))
        }
        return entries.sorted {
            ($0.lastModified ?? .distantPast)
                > ($1.lastModified ?? .distantPast)
        }
    }

    private static func sanitized(_ fileName: String) -> String {
        let name = (fileName as NSString).lastPathComponent
            .trimmingCharacters(in: .whitespaces)
        return (name.isEmpty || name == "." || name == "..")
            ? OrbitBackupPackage.defaultFileName : name
    }

    // MARK: Async 包装（界面调用，不阻塞主线程）

    public static func availabilityAsync()
        async -> Result<URL, BackupError> {
        await Task.detached(priority: .userInitiated) {
            availability()
        }.value
    }

    public static func saveAsync(data: Data, fileName: String) async throws {
        try await Task.detached(priority: .userInitiated) {
            try save(data: data, fileName: fileName)
        }.value
    }

    public static func loadAsync(fileName: String) async throws -> Data {
        try await Task.detached(priority: .userInitiated) {
            try load(fileName: fileName)
        }.value
    }

    public static func listBackupsAsync() async throws -> [WebDAVEntry] {
        try await Task.detached(priority: .userInitiated) {
            try listBackups()
        }.value
    }
}
