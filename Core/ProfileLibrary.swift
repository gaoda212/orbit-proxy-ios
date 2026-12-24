import Foundation

/// 配置文件格式口径（与 Surge 一致）：
/// - 原生配置 = 段落文本，文件名一律 `xxx.conf`；
/// - 模块 = `xxx.sgmodule`；
/// - Clash YAML（.yaml/.yml）与 sing-box JSON（.json）
///   只作导入转换，转换后按 .conf 命名/导出；
/// - 整库备份是多配置打包 JSON（orbit-backup*.json），
///   不是单份配置，不套 .conf。
/// 配置库内部存显示名（不带扩展名），凡展示/导出
/// 文件名处一律经这里派生，避免 .txt/.yaml 混入。
public enum ProfileFileFormat {
    public static let nativeExtension = "conf"
    public static let moduleExtension = "sgmodule"
    /// 导入时可接受、命名时剥掉的已知扩展名。
    public static let knownImportExtensions: Set<String> = [
        "conf", "txt", "yaml", "yml", "json", "sgmodule",
    ]
    /// 只作转换导入的扩展名（内容转段落文本后存 .conf）。
    public static let convertibleExtensions: Set<String> = [
        "yaml", "yml", "json",
    ]

    public static func fileExtension(of fileName: String) -> String {
        (fileName as NSString).pathExtension.lowercased()
    }

    public static func isModuleFile(_ fileName: String) -> Bool {
        fileExtension(of: fileName) == moduleExtension
    }

    public static func isConvertibleFile(_ fileName: String) -> Bool {
        convertibleExtensions.contains(fileExtension(of: fileName))
    }

    /// 文件名/显示名 -> 显示名：剥已知扩展名与路径，
    /// 如 "家里.conf" / "a/b.yaml" -> "家里" / "b"。
    public static func baseName(from raw: String) -> String {
        var name = (raw as NSString).lastPathComponent
            .trimmingCharacters(in: .whitespacesAndNewlines)
        let ext = fileExtension(of: name)
        if knownImportExtensions.contains(ext), name.count > ext.count + 1 {
            name = String(name.dropLast(ext.count + 1))
                .trimmingCharacters(in: .whitespacesAndNewlines)
        }
        return name
    }

    /// 显示名 -> 原生配置文件名 `xxx.conf`。
    public static func fileName(forProfileName name: String,
                                fallback: String = "未命名配置") -> String {
        sanitizedBase(name, fallback: fallback) + "." + nativeExtension
    }

    /// 显示名 -> 模块文件名 `xxx.sgmodule`。
    public static func moduleFileName(forModuleName name: String,
                                      fallback: String = "未命名模块") -> String {
        sanitizedBase(name, fallback: fallback) + "." + moduleExtension
    }

    private static func sanitizedBase(_ name: String,
                                      fallback: String) -> String {
        var base = baseName(from: name)
        // 文件系统不友好字符换连字符，首尾点/空白去掉
        // （避免隐藏文件与 "..conf" 之类怪名）。
        base = String(base.map { ch in
            "/\\:".contains(ch) ? "-" : ch
        }).trimmingCharacters(in: CharacterSet(charactersIn: ". \t\n"))
        if base.isEmpty { base = fallback }
        return String(base.prefix(80))
    }
}

/// 多配置库中的一份配置。
public struct StoredProfile: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var name: String
    public var text: String
    public var updatedAt: Date
    /// Managed Profile 远程托管 URL（nil 为本地配置）。
    public var sourceURL: String?
    /// 托管头 interval/strict（导入/更新时解析记录）。
    public var managedInterval: TimeInterval?
    public var managedStrict: Bool?
    /// 上次导入/更新的 SHA-256 指纹与用户锁定指纹
    /// （Surge 手册无签名规范，指纹锁定为替代完整性措施，
    /// 见 Core/ManagedProfile.swift）。
    public var lastFingerprint: String?
    public var pinnedFingerprint: String?
    /// 上次托管更新尝试时刻（成功或被拒绝都记）：
    /// 到期判定以它为基准，拒绝/失败后等下一个
    /// interval 再试，不在每次回前台时重复拉取。
    public var managedLastAttemptAt: Date?

    /// 导出/展示用的原生文件名 `xxx.conf`。
    public var fileName: String {
        ProfileFileFormat.fileName(forProfileName: name)
    }

    public init(id: String = UUID().uuidString, name: String,
                text: String, updatedAt: Date = Date(),
                sourceURL: String? = nil) {
        self.id = id
        self.name = name
        self.text = text
        self.updatedAt = updatedAt
        self.sourceURL = sourceURL
    }
}

/// 多配置切换的纯逻辑模型：配置列表 + 当前激活 id。
/// 激活配置文本同步到 SharedConfig.profileText 供 Tunnel 读取；
/// 本模型整体 JSON 存 App Group（见 SharedConfig.saveProfileLibrary）。
public struct ProfileLibrary: Codable, Equatable, Sendable {
    public var profiles: [StoredProfile]
    public var activeID: String

    public init(profiles: [StoredProfile], activeID: String) {
        self.profiles = profiles
        self.activeID = activeID
        normalize()
    }

    public init(singleName: String, text: String) {
        let profile = StoredProfile(name: singleName, text: text)
        self.profiles = [profile]
        self.activeID = profile.id
    }

    public var active: StoredProfile? {
        profiles.first { $0.id == activeID } ?? profiles.first
    }

    /// 保证至少一份配置且 activeID 有效；重名自动加后缀。
    /// 重复/空 id 一并修复：整库 JSON 解码成功时不走
    /// 逐份抢救路径，重复 id 会让列表渲染错乱、
    /// 切换/删除打到错误的一份。
    public mutating func normalize() {
        if profiles.isEmpty {
            let profile = StoredProfile(name: "默认配置",
                                        text: SampleProfile.starterText)
            profiles = [profile]
            activeID = profile.id
        }
        var seenIDs = Set<String>()
        for index in profiles.indices {
            if profiles[index].id.isEmpty
                || !seenIDs.insert(profiles[index].id).inserted {
                profiles[index].id = UUID().uuidString
                seenIDs.insert(profiles[index].id)
            }
        }
        if !profiles.contains(where: { $0.id == activeID }) {
            activeID = profiles[0].id
        }
        var seen = Set<String>()
        for index in profiles.indices {
            var name = profiles[index].name
                .trimmingCharacters(in: .whitespaces)
            if name.isEmpty { name = "未命名配置" }
            if seen.contains(name) {
                var suffix = 2
                while seen.contains("\(name) \(suffix)") { suffix += 1 }
                name = "\(name) \(suffix)"
            }
            profiles[index].name = name
            seen.insert(name)
        }
    }

    @discardableResult
    public mutating func add(name: String, text: String,
                             activate: Bool = true) -> StoredProfile {
        let profile = StoredProfile(name: name, text: text)
        profiles.append(profile)
        if activate { activeID = profile.id }
        normalize()
        return profiles.first { $0.id == profile.id } ?? profile
    }

    @discardableResult
    public mutating func duplicate(id: String) -> StoredProfile? {
        guard let source = profiles.first(where: { $0.id == id })
        else { return nil }
        return add(name: source.name + " 副本", text: source.text,
                   activate: false)
    }

    public mutating func rename(id: String, to name: String) {
        guard let index = profiles.firstIndex(where: { $0.id == id })
        else { return }
        profiles[index].name = name
        profiles[index].updatedAt = Date()
        normalize()
    }

    /// 删除配置；最后一份不删。删激活项时激活第一份。
    @discardableResult
    public mutating func delete(id: String) -> Bool {
        guard profiles.count > 1,
              profiles.contains(where: { $0.id == id }) else { return false }
        profiles.removeAll { $0.id == id }
        normalize()
        return true
    }

    @discardableResult
    public mutating func activate(id: String) -> StoredProfile? {
        guard profiles.contains(where: { $0.id == id }) else { return nil }
        activeID = id
        return active
    }

    public mutating func updateActiveText(_ text: String) {
        // activeID 失效时先归一再写：旧实现直接 return，
        // 编辑静默丢失、界面却显示已保存。
        normalize()
        guard let index = profiles.firstIndex(where: { $0.id == activeID })
        else { return }
        profiles[index].text = text
        profiles[index].updatedAt = Date()
    }
}

/// 配置版本快照（Pipe 式本地快照）：每次结构化编辑/文本保存前
/// 自动留一份，每份配置最多保留 30 个，可一键恢复。
public struct ProfileSnapshot: Codable, Identifiable, Equatable, Sendable {
    public var id: String
    public var profileID: String
    public var createdAt: Date
    public var label: String
    public var text: String

    public init(id: String = UUID().uuidString, profileID: String,
                createdAt: Date = Date(), label: String, text: String) {
        self.id = id
        self.profileID = profileID
        self.createdAt = createdAt
        self.label = label
        self.text = text
    }

    /// 插入新快照并裁剪到上限（同文本不重复留）。
    public static func inserting(_ snapshot: ProfileSnapshot,
                                 into list: [ProfileSnapshot],
                                 limit: Int = 30) -> [ProfileSnapshot] {
        if list.first?.text == snapshot.text { return list }
        var result = [snapshot] + list
        if result.count > limit {
            result.removeLast(result.count - limit)
        }
        return result
    }

    /// 把一份快照记入全部配置的快照表（纯函数）：
    /// 只动该 profileID 的一份列表，其它配置的快照
    /// 原样保留；同配置最新快照文本相同则整表不变
    /// （不重复留）；最后按全局上限裁剪（每配置
    /// 30/总 300/约 32MB，见 SharedConfig）。
    /// 托管配置更新等「覆盖的不是当前激活配置」的
    /// 路径也走这里，快照记在被覆盖配置名下，
    /// 切到那份配置时可在版本快照里恢复。
    public static func recording(
        _ snapshot: ProfileSnapshot,
        into all: [ProfileSnapshot]
    ) -> [ProfileSnapshot] {
        let existing = all
            .filter { $0.profileID == snapshot.profileID }
            .sorted { $0.createdAt > $1.createdAt }
        let updated = inserting(snapshot, into: existing)
        if updated == existing { return all }
        return SharedConfig.cappedSnapshots(
            all.filter { $0.profileID != snapshot.profileID }
                + updated)
    }
}

// MARK: - 宽容解码（升级/回滚不丢配置）
//
// 旧版本或手工修复过的 JSON 可能缺 id/updatedAt 等
// 非核心字段：合成解码会整份失败、抢救路径再逐份
// 丢弃，用户配置无声消失。核心字段 name/text 缺失
// 仍报错（无从恢复）；其余字段给默认值，id 缺失
// 现场生成（normalize 再兜底去重）。

extension StoredProfile {
    private enum CodingKeys: String, CodingKey {
        case id, name, text, updatedAt, sourceURL
        case managedInterval, managedStrict
        case lastFingerprint, pinnedFingerprint
        case managedLastAttemptAt
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(
            keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(
            String.self, forKey: .id) ?? UUID().uuidString
        name = try container.decode(String.self, forKey: .name)
        text = try container.decode(String.self, forKey: .text)
        updatedAt = try container.decodeIfPresent(
            Date.self, forKey: .updatedAt) ?? Date()
        sourceURL = try container.decodeIfPresent(
            String.self, forKey: .sourceURL)
        managedInterval = try container.decodeIfPresent(
            TimeInterval.self, forKey: .managedInterval)
        managedStrict = try container.decodeIfPresent(
            Bool.self, forKey: .managedStrict)
        lastFingerprint = try container.decodeIfPresent(
            String.self, forKey: .lastFingerprint)
        pinnedFingerprint = try container.decodeIfPresent(
            String.self, forKey: .pinnedFingerprint)
        managedLastAttemptAt = try container.decodeIfPresent(
            Date.self, forKey: .managedLastAttemptAt)
    }
}

extension ProfileLibrary {
    private enum CodingKeys: String, CodingKey {
        case profiles, activeID
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(
            keyedBy: CodingKeys.self)
        profiles = try container.decodeIfPresent(
            [StoredProfile].self, forKey: .profiles) ?? []
        activeID = try container.decodeIfPresent(
            String.self, forKey: .activeID) ?? ""
        // 解码不走 init(profiles:activeID:) 的归一：
        // 空库/activeID 失效/重名在此一并修复，
        // 调用方拿到的库恒可用。
        normalize()
    }
}

extension ProfileSnapshot {
    private enum CodingKeys: String, CodingKey {
        case id, profileID, createdAt, label, text
    }

    public init(from decoder: Decoder) throws {
        let container = try decoder.container(
            keyedBy: CodingKeys.self)
        id = try container.decodeIfPresent(
            String.self, forKey: .id) ?? UUID().uuidString
        profileID = try container.decode(
            String.self, forKey: .profileID)
        createdAt = try container.decodeIfPresent(
            Date.self, forKey: .createdAt) ?? Date()
        label = try container.decodeIfPresent(
            String.self, forKey: .label) ?? "快照"
        text = try container.decode(String.self, forKey: .text)
    }
}
