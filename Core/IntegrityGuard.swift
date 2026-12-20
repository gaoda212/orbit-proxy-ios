import Foundation
import CryptoKit
#if canImport(Security)
import Security
#endif
#if canImport(Darwin)
import Darwin
#endif
#if canImport(MachO)
import MachO
#endif

/// 防破解 / 盗版验证与敏感数据加密（App 与 Tunnel 共用）。
///
/// 设计原则（自签自用优先，防误伤高于防破解强度）：
/// - 白名单（Team ID / Bundle ID）未配置时只记录日志、不拦截
///   任何功能：换证书、换 Bundle ID、模拟器调试都不受影响。
/// - 配置白名单后签名不匹配：提示 + 限制敏感功能（订阅导入 /
///   节点导入 / 托管配置导入），不崩溃、不拦截 VPN 连接、
///   不锁设置页，用户随时可改/清空白名单恢复。
/// - 调试器 / 注入 / 越狱迹象只提示与记日志，永不拦截：
///   本人用 Xcode 调试、越狱机自用都不应被误伤。
/// - 全部校验在本机完成，结果只进 OrbitLog；不联网上报、
///   不收集任何隐私信息。
///
/// 签名信息来源：iOS 上 SecCode / SecStaticCode 不可用
/// （macOS 专有 API），故解析自身 Mach-O 的 LC_CODE_SIGNATURE
/// 代码签名目录（Team ID / 签名标识，App Store 构建同样有），
/// 并以 embedded.mobileprovision（开发 / Ad Hoc / TestFlight
/// 构建有，App Store 构建无）为辅证与 Keychain 组来源。
/// 解析失败一律按「未知」处理（只警告不限制），不按不匹配算。
public enum IntegrityGuard {

    /// 内置白名单（编译期）：自行构建分发副本前可在此填入
    /// 自己的 Team ID / Bundle ID，填了之后该构建即使在
    /// 新设备上（用户白名单为空）也会校验；留空则完全靠
    /// 设置页的用户白名单。清空用户白名单不会清掉内置项。
    public static let builtInAllowTeamIDs: [String] = []
    public static let builtInAllowBundleIDs: [String] = []

    // MARK: - 类型

    public struct SigningIdentity: Equatable {
        /// 当前进程 Bundle ID（Tunnel 为 <主 ID>.tunnel）。
        public var bundleID: String
        /// 主 App Bundle ID（去掉 .tunnel 等后缀）。
        public var mainBundleID: String
        /// Team ID；nil = 未能读取（未知，不限制），
        /// "" = 已确认无 Team（未签名 / ad-hoc / 模拟器）。
        public var teamID: String?
        /// 代码签名目录中的签名标识（通常等于 Bundle ID）。
        public var signingIdentifier: String?
        /// Team ID 来源说明（设置页展示）。
        public var identitySource: String
        /// 是否带 embedded.mobileprovision（App Store 构建无）。
        public var hasProvisioningProfile: Bool
        /// 描述文件中的 Team ID（辅证；与代码签名目录
        /// 不一致只提示不限制，见 Report.environmentWarnings）。
        public var provisioningTeamID: String?
    }

    /// 用户白名单（设置页编辑，存 App Group + HMAC 防篡改）。
    public struct Allowlist: Codable, Equatable {
        public var teamIDs: [String] = []
        public var bundleIDs: [String] = []
        /// PT_DENY_ATTACH 反调试开关（默认关：开启后 Xcode
        /// 无法附加调试本进程，关闭并重启 App 后恢复）。
        public var denyDebuggerAttach: Bool = false
        public var isEmpty: Bool {
            teamIDs.isEmpty && bundleIDs.isEmpty
        }
        public init(teamIDs: [String] = [],
                    bundleIDs: [String] = [],
                    denyDebuggerAttach: Bool = false) {
            self.teamIDs = teamIDs
            self.bundleIDs = bundleIDs
            self.denyDebuggerAttach = denyDebuggerAttach
        }

        // 旧版本 JSON 可能缺字段（如 denyDebuggerAttach
        // 引入前）：缺字段按默认值解码，不能误判为
        // 「数据损坏/被篡改」限制导入。
        private enum CodingKeys: String, CodingKey {
            case teamIDs, bundleIDs, denyDebuggerAttach
        }

        public init(from decoder: Decoder) throws {
            let container = try decoder.container(
                keyedBy: CodingKeys.self)
            teamIDs = try container.decodeIfPresent(
                [String].self, forKey: .teamIDs) ?? []
            bundleIDs = try container.decodeIfPresent(
                [String].self, forKey: .bundleIDs) ?? []
            denyDebuggerAttach = try container.decodeIfPresent(
                Bool.self, forKey: .denyDebuggerAttach) ?? false
        }
    }

    public enum Verdict: Equatable {
        /// 白名单未配置：只记录，不拦截。
        case unconfigured
        /// 已配置且匹配。
        case match
        /// 已配置但签名不匹配：限制敏感功能。
        case mismatch([String])
        /// 白名单数据被篡改（HMAC 校验失败）：限制敏感功能，
        /// 设置页重新保存/清空即可恢复。
        case allowlistTampered
        /// 已配置但身份未知/模拟器等无法确认：只警告不限制。
        case unverifiable([String])

        public var restrictsSensitiveFeatures: Bool {
            switch self {
            case .mismatch, .allowlistTampered: return true
            case .unconfigured, .match, .unverifiable: return false
            }
        }

        /// 设置页一行状态。
        public var summary: String {
            switch self {
            case .unconfigured: return "未配置（只记录）"
            case .match: return "已匹配"
            case .mismatch: return "不匹配（导入受限）"
            case .allowlistTampered: return "白名单被篡改（导入受限）"
            case .unverifiable: return "无法确认（不限制）"
            }
        }

        public var reasons: [String] {
            switch self {
            case .mismatch(let r), .unverifiable(let r): return r
            case .allowlistTampered:
                return ["白名单数据校验失败（可能被外部篡改）"]
            case .unconfigured, .match: return []
            }
        }
    }

    public struct Report {
        public var identity: SigningIdentity
        public var allowlist: Allowlist
        public var verdict: Verdict
        public var debuggerAttached: Bool
        /// 非系统注入库（完整路径；日志只记文件名）。
        public var injectedLibraries: [String]
        public var jailbreakIndicators: [String]

        /// 环境类警告（只提示不拦截）。
        public var environmentWarnings: [String] {
            var warnings: [String] = []
            // 签名标识通常等于 Bundle ID（Tunnel 为
            // <主 ID>.tunnel）；不一致可能是重打包换了
            // Bundle ID，也可能是个别自签工具改了标识，
            // 只提示不限制，避免误伤自签。
            if let identifier = identity.signingIdentifier,
               identifier != identity.bundleID,
               identifier != identity.mainBundleID {
                warnings.append(
                    "签名标识 \(identifier) 与 Bundle ID "
                    + "\(identity.mainBundleID) 不一致")
            }
            if let team = identity.teamID, !team.isEmpty,
               let provisionTeam = identity.provisioningTeamID,
               provisionTeam.uppercased() != team.uppercased() {
                warnings.append(
                    "描述文件 Team ID \(provisionTeam) 与代码"
                    + "签名 Team ID \(team) 不一致")
            }
            if debuggerAttached {
                warnings.append("检测到调试器附加（P_TRACED）")
            }
            if !injectedLibraries.isEmpty {
                warnings.append("检测到非系统注入库："
                    + injectedLibraries
                        .map { ($0 as NSString).lastPathComponent }
                        .joined(separator: "、"))
            }
            if !jailbreakIndicators.isEmpty {
                warnings.append("检测到越狱环境迹象："
                    + jailbreakIndicators.joined(separator: "、"))
            }
            return warnings
        }
    }

    /// 分散校验点：启动 / 连接前 / 导入时 / 设置页手动。
    public enum Checkpoint: String {
        case launch = "启动"
        case tunnelStart = "连接前"
        case importAction = "导入时"
        case settings = "设置页"
    }

    // MARK: - 校验入口

    /// 当前完整报告（不记日志；设置页展示用）。
    public static func currentReport() -> Report {
        let identity = signingIdentity()
        let (allowlist, tampered) = loadAllowlist()
        return Report(
            identity: identity,
            allowlist: allowlist,
            verdict: verdict(identity: identity,
                             allowlist: allowlist,
                             tampered: tampered),
            debuggerAttached: isDebuggerAttached(),
            injectedLibraries: injectedLibraries(),
            jailbreakIndicators: jailbreakIndicators())
    }

    /// 在校验点执行校验并记日志，返回报告。
    /// 永不崩溃、永不拦截连接；限制只经
    /// sensitiveBlockReason 作用于导入类敏感功能。
    @discardableResult
    public static func checkpoint(_ point: Checkpoint) -> Report {
        let report = currentReport()
        // PT_DENY_ATTACH 只在进程启动类校验点应用：
        // 已被调试器附加时中途应用行为不可靠，设置里
        // 开启后重启进程生效（与设置页说明一致）。
        if point == .launch || point == .tunnelStart {
            applyDenyDebuggerAttachIfEnabled(report.allowlist)
        }
        let id = report.identity
        let teamText = id.teamID.map { $0.isEmpty ? "（无）" : $0 }
            ?? "（未知）"
        let base = "完整性校验（\(point.rawValue)）："
            + "Team=\(teamText) Bundle=\(id.mainBundleID)"
        switch report.verdict {
        case .unconfigured:
            OrbitLog.info(.system,
                          base + "；白名单未配置，只记录不拦截")
        case .match:
            OrbitLog.info(.system, base + "；白名单匹配")
        case .mismatch(let reasons), .unverifiable(let reasons):
            let level: OrbitLog.Level =
                report.verdict.restrictsSensitiveFeatures
                ? .warn : .info
            OrbitLog.log(level, .system,
                         base + "；" + reasons.joined(separator: "；")
                         + (report.verdict.restrictsSensitiveFeatures
                            ? "；已限制订阅/节点/托管配置导入"
                            : "；无法确认，不限制功能"))
        case .allowlistTampered:
            OrbitLog.warn(.system,
                          base + "；白名单数据校验失败，"
                          + "已限制订阅/节点/托管配置导入，"
                          + "可在设置页重新保存或清空白名单")
        }
        for warning in report.environmentWarnings {
            OrbitLog.warn(.system,
                          "完整性校验（\(point.rawValue)）："
                          + warning + "（只提示不拦截）")
        }
        return report
    }

    /// 敏感功能（订阅导入 / 节点导入 / 托管配置导入）入口
    /// 调用：返回 nil 表示放行；返回字符串为给用户看的
    /// 拦截说明。仅白名单已配置且不匹配/被篡改时拦截。
    public static func sensitiveBlockReason(
        action: String
    ) -> String? {
        let report = checkpoint(.importAction)
        guard report.verdict.restrictsSensitiveFeatures else {
            return nil
        }
        return "完整性校验未通过（"
            + report.verdict.reasons.joined(separator: "；")
            + "），已限制\(action)。如为本人自签构建，"
            + "请在「设置 > 完整性与防破解」核对或更新 "
            + "Team ID / Bundle ID 白名单，或清空白名单恢复；"
            + "VPN 连接与其它功能不受影响。"
    }

    /// 纯判定逻辑（internal 供单测覆盖各分支）。
    static func verdict(identity: SigningIdentity,
                        allowlist: Allowlist,
                        tampered: Bool) -> Verdict {
        if tampered { return .allowlistTampered }
        let teams = Set((builtInAllowTeamIDs + allowlist.teamIDs)
            .map { $0.uppercased() })
        let bundles = Set((builtInAllowBundleIDs
                           + allowlist.bundleIDs)
            .map { $0.lowercased() })
        if teams.isEmpty && bundles.isEmpty {
            return .unconfigured
        }
        var mismatch: [String] = []
        var unknown: [String] = []
        if !teams.isEmpty {
            switch identity.teamID {
            case .none:
                unknown.append("未能读取当前签名 Team ID")
            case .some(let team) where team.isEmpty:
                mismatch.append(
                    "当前构建无 Team ID（未签名/ad-hoc/模拟器），"
                    + "不在白名单内")
            case .some(let team)
                where !teams.contains(team.uppercased()):
                mismatch.append(
                    "Team ID \(team) 不在白名单内")
            case .some:
                break
            }
        }
        if !bundles.isEmpty,
           !bundles.contains(identity.mainBundleID.lowercased()) {
            mismatch.append(
                "Bundle ID \(identity.mainBundleID) 不在白名单内")
        }
        if !mismatch.isEmpty {
            #if targetEnvironment(simulator)
            // 模拟器构建不可分发、Team 恒为空：只报告不限制，
            // 免得开发调试时导入功能被自己的白名单挡住。
            return .unverifiable(
                mismatch + ["模拟器环境不执行限制"])
            #else
            return .mismatch(mismatch)
            #endif
        }
        if !unknown.isEmpty { return .unverifiable(unknown) }
        return .match
    }

    // MARK: - 白名单存储（App Group + HMAC 防篡改）

    private static let allowlistKey = "orbit.integrity.allowlist"
    private static let allowlistHMACKey =
        "orbit.integrity.allowlistHMAC"
    private static let allowlistUnsignedKey =
        "orbit.integrity.allowlistUnsigned"

    private static var defaults: UserDefaults? {
        UserDefaults(suiteName: SharedConfig.appGroup)
    }

    /// 规范化：去空白、Team 大写、去重保序。
    public static func normalized(_ list: Allowlist) -> Allowlist {
        func clean(_ values: [String],
                   upper: Bool) -> [String] {
            var seen = Set<String>()
            var out: [String] = []
            for value in values {
                let trimmed = value.trimmingCharacters(
                    in: .whitespacesAndNewlines)
                guard !trimmed.isEmpty else { continue }
                let normalized = upper
                    ? trimmed.uppercased() : trimmed
                if seen.insert(normalized.lowercased()).inserted {
                    out.append(normalized)
                }
            }
            return out
        }
        return Allowlist(
            teamIDs: clean(list.teamIDs, upper: true),
            bundleIDs: clean(list.bundleIDs, upper: false),
            denyDebuggerAttach: list.denyDebuggerAttach)
    }

    /// 读取用户白名单。第二个返回值表示数据被篡改
    /// （HMAC 不符或格式损坏）；密钥暂不可用时无法验
    /// HMAC，按未篡改处理（不误伤）。
    public static func loadAllowlist() -> (Allowlist, Bool) {
        guard let data = defaults?.data(forKey: allowlistKey)
        else { return (Allowlist(), false) }
        guard let list = try? JSONDecoder().decode(
            Allowlist.self, from: data) else {
            return (Allowlist(), true)
        }
        if let mac = defaults?.data(forKey: allowlistHMACKey) {
            if let valid = OrbitSecureStore.verifyHMAC(
                data, mac: mac), !valid {
                return (list, true)
            }
            return (list, false)
        }
        if list.isEmpty && !list.denyDebuggerAttach {
            return (list, false)
        }
        // 无 HMAC 且白名单非空：保存时密钥不可用会留
        // unsigned 标记，但标记本身也可被外部伪造，
        // 故只在密钥仍不可用（无法验签）时按未篡改
        // 处理不误伤；密钥一旦可用，无 HMAC 即判定
        // 篡改、绝不自动补签（否则删 HMAC + 伪造
        // unsigned 标记即可绕过）。误伤场景仅限
        // 「密钥不可用时保存、后来 entitlement 修复」，
        // 设置页重新保存/清空即可恢复，只限制导入。
        return (list, OrbitSecureStore.hmac(data) != nil)
    }

    public static func saveAllowlist(_ list: Allowlist) {
        let normalizedList = normalized(list)
        guard let data = try? JSONEncoder().encode(
            normalizedList) else { return }
        defaults?.set(data, forKey: allowlistKey)
        if let mac = OrbitSecureStore.hmac(data) {
            defaults?.set(mac, forKey: allowlistHMACKey)
            defaults?.removeObject(forKey: allowlistUnsignedKey)
        } else {
            defaults?.removeObject(forKey: allowlistHMACKey)
            defaults?.set(true, forKey: allowlistUnsignedKey)
        }
        OrbitLog.info(.system,
                      "完整性白名单已保存：Team "
                      + "\(normalizedList.teamIDs.count) 个、"
                      + "Bundle \(normalizedList.bundleIDs.count) 个"
                      + (normalizedList.isEmpty
                         ? "（为空，只记录不拦截）" : ""))
    }

    /// 清空用户白名单恢复放行（内置白名单不受影响）。
    public static func clearAllowlist() {
        saveAllowlist(Allowlist(
            denyDebuggerAttach:
                loadAllowlist().0.denyDebuggerAttach))
    }

    // MARK: - 签名身份（代码签名目录 + 描述文件）

    private static let identityLock = NSLock()
    private static var cachedIdentity: SigningIdentity?
    // 描述文件单独一把锁：signingIdentity 持 identityLock
    // 时会调用 provisioningInfo，NSLock 不可重入。
    private static let provisionLock = NSLock()
    private static var cachedProvision: ProvisionInfo?
    private static var provisionChecked = false

    public static func signingIdentity() -> SigningIdentity {
        identityLock.lock()
        defer { identityLock.unlock() }
        if let cachedIdentity { return cachedIdentity }
        let provision = provisioningInfo()
        let codeDirectory = parseCodeDirectory()
        let teamID: String?
        let source: String
        if let team = codeDirectory.teamID {
            teamID = team
            source = "代码签名目录"
        } else if codeDirectory.parsed {
            // 签名目录存在但无 Team：ad-hoc/未签名/模拟器。
            teamID = ""
            source = "代码签名目录（无 Team）"
        } else if let team = provision?.teamID {
            teamID = team
            source = "描述文件"
        } else {
            teamID = nil
            source = "未能读取"
        }
        let identity = SigningIdentity(
            bundleID: Bundle.main.bundleIdentifier ?? "",
            mainBundleID: SharedConstants.mainBundleID,
            teamID: teamID,
            signingIdentifier: codeDirectory.identifier,
            identitySource: source,
            hasProvisioningProfile: provision != nil,
            provisioningTeamID: provision?.teamID)
        cachedIdentity = identity
        return identity
    }

    struct ProvisionInfo {
        var teamID: String?
        var applicationIdentifier: String?
        var keychainAccessGroups: [String] = []
    }

    /// embedded.mobileprovision 解析（CMS 包裹的 plist，
    /// 取其中 XML 段）。App Store 构建无此文件，返回 nil。
    /// Tunnel 扩展先查自身 bundle，再查主 App bundle。
    static func provisioningInfo() -> ProvisionInfo? {
        provisionLock.lock()
        let checked = provisionChecked
        let cached = cachedProvision
        provisionLock.unlock()
        if checked { return cached }
        var candidates = [Bundle.main.bundleURL]
        if Bundle.main.bundleURL.pathExtension == "appex" {
            candidates.append(Bundle.main.bundleURL
                .deletingLastPathComponent()
                .deletingLastPathComponent())
        }
        var result: ProvisionInfo?
        for base in candidates {
            let url = base.appendingPathComponent(
                "embedded.mobileprovision")
            guard let data = try? Data(contentsOf: url),
                  let plist = extractPlist(from: data)
            else { continue }
            var info = ProvisionInfo()
            if let teams = plist["TeamIdentifier"] as? [String] {
                info.teamID = teams.first
            }
            if let entitlements = plist["Entitlements"]
                as? [String: Any] {
                info.applicationIdentifier =
                    entitlements["application-identifier"]
                    as? String
                if info.teamID == nil {
                    info.teamID = entitlements[
                        "com.apple.developer.team-identifier"]
                        as? String
                }
                if info.teamID == nil,
                   let appID = info.applicationIdentifier,
                   let dot = appID.firstIndex(of: ".") {
                    info.teamID = String(appID[..<dot])
                }
                info.keychainAccessGroups =
                    entitlements["keychain-access-groups"]
                    as? [String] ?? []
            }
            result = info
            break
        }
        provisionLock.lock()
        cachedProvision = result
        provisionChecked = true
        provisionLock.unlock()
        return result
    }

    static func extractPlist(
        from data: Data
    ) -> [String: Any]? {
        guard let start = data.range(
                of: Data("<?xml".utf8))?.lowerBound,
              let end = data.range(
                of: Data("</plist>".utf8))?.upperBound,
              start < end else { return nil }
        let xml = data[start..<end]
        return (try? PropertyListSerialization.propertyList(
            from: xml, options: [], format: nil))
            as? [String: Any]
    }

    struct CodeDirectoryInfo {
        var parsed = false
        var teamID: String?
        var identifier: String?
    }

    private static func parseCodeDirectory()
        -> CodeDirectoryInfo {
        guard let executable = Bundle.main.executableURL,
              let data = try? Data(
                contentsOf: executable,
                options: .mappedIfSafe)
        else { return CodeDirectoryInfo() }
        return parseCodeDirectory(data: data)
    }

    /// 解析 Mach-O 的 LC_CODE_SIGNATURE：SuperBlob ->
    /// 主 CodeDirectory -> teamOffset / identOffset
    /// 字符串。全部偏移做边界检查，任何异常都返回
    /// parsed=false（未知），绝不崩溃。internal 供
    /// 单测以合成 Mach-O 覆盖正常/截断/伪造输入。
    static func parseCodeDirectory(data: Data)
        -> CodeDirectoryInfo {
        var info = CodeDirectoryInfo()
        func be32(_ offset: Int) -> UInt32? {
            guard offset >= 0, offset + 4 <= data.count
            else { return nil }
            return data.withUnsafeBytes {
                UInt32(bigEndian: $0.loadUnaligned(
                    fromByteOffset: offset, as: UInt32.self))
            }
        }
        func le32(_ offset: Int) -> UInt32? {
            guard offset >= 0, offset + 4 <= data.count
            else { return nil }
            return data.withUnsafeBytes {
                UInt32(littleEndian: $0.loadUnaligned(
                    fromByteOffset: offset, as: UInt32.self))
            }
        }
        func cString(at offset: Int, limit: Int) -> String? {
            guard offset >= 0, offset < limit,
                  limit <= data.count else { return nil }
            let slice = data[offset..<min(limit, offset + 256)]
            let bytes = slice.prefix { $0 != 0 }
            guard !bytes.isEmpty else { return nil }
            return String(bytes: bytes, encoding: .utf8)
        }
        // Fat binary 选 arm64 切片；已安装 App 通常已瘦身
        // 为单架构 thin Mach-O。
        var sliceOffset = 0
        if be32(0) == 0xCAFE_BABE {
            guard let count = be32(4), count > 0, count < 16
            else { return info }
            var chosen: Int?
            for index in 0..<Int(count) {
                let entry = 8 + index * 20
                guard let cpuType = be32(entry),
                      let offset = be32(entry + 8)
                else { return info }
                if cpuType == 0x0100_000C { // CPU_TYPE_ARM64
                    chosen = Int(offset)
                    break
                }
                if chosen == nil { chosen = Int(offset) }
            }
            guard let chosen else { return info }
            sliceOffset = chosen
        }
        guard le32(sliceOffset) == 0xFEED_FACF, // MH_MAGIC_64
              let commandCount = le32(sliceOffset + 16),
              commandCount > 0, commandCount < 512
        else { return info }
        var signatureOffset: Int?
        var commandOffset = sliceOffset + 32
        for _ in 0..<Int(commandCount) {
            guard let command = le32(commandOffset),
                  let commandSize = le32(commandOffset + 4),
                  commandSize >= 8 else { return info }
            if command == 0x1D { // LC_CODE_SIGNATURE
                guard let dataOffset = le32(commandOffset + 8)
                else { return info }
                signatureOffset = sliceOffset + Int(dataOffset)
                break
            }
            commandOffset += Int(commandSize)
        }
        guard let superBlob = signatureOffset,
              be32(superBlob) == 0xFADE_0CC0, // CSMAGIC_EMBEDDED_SIGNATURE
              let blobCount = be32(superBlob + 8),
              blobCount > 0, blobCount < 64 else { return info }
        var directoryOffset: Int?
        for index in 0..<Int(blobCount) {
            let entry = superBlob + 12 + index * 8
            guard let type = be32(entry),
                  let offset = be32(entry + 4) else { return info }
            if type == 0 { // CSSLOT_CODEDIRECTORY
                directoryOffset = superBlob + Int(offset)
                break
            }
        }
        guard let directory = directoryOffset,
              be32(directory) == 0xFADE_0C02, // CSMAGIC_CODEDIRECTORY
              let length = be32(directory + 4),
              length >= 52,
              directory + Int(length) <= data.count,
              let version = be32(directory + 8)
        else { return info }
        info.parsed = true
        let limit = directory + Int(length)
        if let identOffset = be32(directory + 20),
           identOffset > 0 {
            info.identifier = cString(
                at: directory + Int(identOffset), limit: limit)
        }
        // teamOffset 自 CodeDirectory version 0x20100 起存在。
        if version >= 0x2_0100,
           let teamOffset = be32(directory + 48),
           teamOffset > 0 {
            info.teamID = cString(
                at: directory + Int(teamOffset), limit: limit)
        }
        return info
    }

    // MARK: - 环境检测（只提示不拦截）

    /// sysctl KERN_PROC_PID 查 P_TRACED（0x800）。
    public static func isDebuggerAttached() -> Bool {
        #if canImport(Darwin)
        var mib: [Int32] = [CTL_KERN, KERN_PROC,
                            KERN_PROC_PID, getpid()]
        var info = kinfo_proc()
        var size = MemoryLayout<kinfo_proc>.stride
        let result = sysctl(&mib, 4, &info, &size, nil, 0)
        return result == 0 && (info.kp_proc.p_flag & 0x800) != 0
        #else
        return false
        #endif
    }

    private static var denyAttachApplied = false

    /// 可选 PT_DENY_ATTACH（白名单设置里默认关）。
    /// 经 dlsym 调用 ptrace（Swift 未直接暴露）；每进程
    /// 只应用一次，失败只记日志。开启后本进程无法被
    /// Xcode 附加调试，关闭设置并重启即恢复。
    private static func applyDenyDebuggerAttachIfEnabled(
        _ allowlist: Allowlist
    ) {
        guard allowlist.denyDebuggerAttach,
              !denyAttachApplied else { return }
        denyAttachApplied = true
        #if canImport(Darwin)
        typealias PtraceFunction = @convention(c) (
            Int32, pid_t, UnsafeMutableRawPointer?, Int32
        ) -> Int32
        // RTLD_DEFAULT == (void *)-2
        guard let handle = UnsafeMutableRawPointer(
                bitPattern: -2),
              let symbol = dlsym(handle, "ptrace") else {
            OrbitLog.warn(.system,
                          "PT_DENY_ATTACH 不可用（ptrace 未找到）")
            return
        }
        let ptrace = unsafeBitCast(
            symbol, to: PtraceFunction.self)
        _ = ptrace(31, 0, nil, 0) // PT_DENY_ATTACH
        OrbitLog.info(.system,
                      "已应用 PT_DENY_ATTACH（设置中可关闭，"
                      + "重启后恢复可调试）")
        #endif
    }

    /// 注入检测：DYLD_INSERT_LIBRARIES 环境变量 +
    /// 已加载的非系统 dylib。模拟器下 Xcode 会注入
    /// 检查库且镜像路径为宿主机路径，整体跳过免误报。
    public static func injectedLibraries() -> [String] {
        #if targetEnvironment(simulator)
        return []
        #else
        var found: [String] = []
        if let inserted = ProcessInfo.processInfo.environment[
            "DYLD_INSERT_LIBRARIES"], !inserted.isEmpty {
            found += inserted.split(separator: ":")
                .map(String.init)
        }
        #if canImport(MachO)
        var roots = [Bundle.main.bundleURL.path]
        if Bundle.main.bundleURL.pathExtension == "appex" {
            roots.append(Bundle.main.bundleURL
                .deletingLastPathComponent()
                .deletingLastPathComponent().path)
        }
        // /var 与 /private/var 为同一路径的两种写法。
        let rootVariants = roots.flatMap { root -> [String] in
            root.hasPrefix("/var/")
                ? [root, "/private" + root] : [root]
        }
        for index in 0..<_dyld_image_count() {
            guard let name = _dyld_get_image_name(index)
            else { continue }
            let path = String(cString: name)
            if path.hasPrefix("/System/")
                || path.hasPrefix("/usr/lib/")
                || path.hasPrefix("/Developer/")
                || rootVariants.contains(where: {
                    // 带目录边界，避免同前缀兄弟目录误认
                    // 为自身 bundle 内库。
                    path == $0 || path.hasPrefix($0 + "/")
                }) {
                continue
            }
            if !found.contains(path) { found.append(path) }
            if found.count >= 20 { break }
        }
        #endif
        return found
        #endif
    }

    /// 越狱环境迹象：常见工具路径 + 系统目录可写性。
    /// 只提示不拦截（越狱机自用合法）。模拟器跳过
    /// （宿主机路径会误报）。
    public static func jailbreakIndicators() -> [String] {
        #if targetEnvironment(simulator)
        return []
        #else
        let paths = [
            "/Applications/Cydia.app",
            "/Applications/Sileo.app",
            "/Applications/Zebra.app",
            "/Applications/Filza.app",
            "/Library/MobileSubstrate/MobileSubstrate.dylib",
            "/Library/MobileSubstrate/DynamicLibraries",
            "/usr/lib/libhooker.dylib",
            "/usr/lib/libsubstrate.dylib",
            "/usr/lib/substrate/SubstrateInserter.dylib",
            "/var/jb/Applications/Sileo.app",
            "/var/jb/usr/lib/libhooker.dylib",
            "/bin/bash",
            "/usr/sbin/sshd",
            "/etc/apt",
            "/private/var/lib/apt",
            "/var/jb",
        ]
        var found = paths.filter {
            FileManager.default.fileExists(atPath: $0)
        }
        if FileManager.default.isWritableFile(atPath: "/") {
            found.append("根目录可写")
        }
        return found
        #endif
    }
}

/// 敏感数据加密存储：AES-GCM 密文落 App Group，
/// 256 位随机密钥只存共享 Keychain 组
/// （kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly，
/// 不进备份、不跨设备）。App 加密、Tunnel 解密靠同一
/// 共享组密钥；共享组不可用（重签时 entitlement 被改等）
/// 时明确回退明文并记日志，绝不生成各进程独立的密钥
/// 把配置写成对方解不开的密文——保功能优先于加密。
/// 密钥暂不可用（设备重启后未首次解锁）时拒绝写入，
/// 保留原密文，不降级覆盖。
public enum OrbitSecureStore {

    public enum SealResult {
        case sealed(Data)
        /// 共享 Keychain 组永久不可用：调用方按旧明文格式存。
        case plaintextFallback
        /// 密钥暂不可用：调用方本次不要写入，保留原数据。
        case deferWrite
    }

    public enum OpenResult {
        case plain(Data)
        /// 不是本格式密文（旧明文数据）。
        case notSealed
        /// 是密文但解不开（密钥缺失/损坏/被篡改）。
        case failed
        /// 是密文但密钥暂不可用（设备未首次解锁）：
        /// 调用方按空处理但不要当损坏备份/覆盖原密文。
        case temporarilyUnavailable
    }

    private static let magic = Data("ORB1".utf8)

    public static func isSealed(_ data: Data) -> Bool {
        data.starts(with: magic)
    }

    public static func seal(_ plain: Data) -> SealResult {
        switch dataKey() {
        case .available(let key):
            guard let sealed = seal(plain, key: key) else {
                return .deferWrite
            }
            return .sealed(sealed)
        case .permanentlyUnavailable:
            return .plaintextFallback
        case .temporarilyUnavailable:
            return .deferWrite
        }
    }

    /// 纯加密（显式密钥，internal 供单测）。
    static func seal(_ plain: Data,
                     key: SymmetricKey) -> Data? {
        guard let combined = try? AES.GCM.seal(
            plain, using: key).combined else { return nil }
        return magic + combined
    }

    /// 纯解密（显式密钥）；非本格式或解不开返回 nil。
    static func openSealed(_ stored: Data,
                           key: SymmetricKey) -> Data? {
        guard isSealed(stored),
              let box = try? AES.GCM.SealedBox(
                combined: stored.dropFirst(magic.count))
        else { return nil }
        return try? AES.GCM.open(box, using: key)
    }

    public static func open(_ stored: Data) -> OpenResult {
        guard isSealed(stored) else { return .notSealed }
        switch dataKey() {
        case .available(let key):
            guard let plain = openSealed(stored, key: key)
            else { return .failed }
            return .plain(plain)
        case .temporarilyUnavailable:
            return .temporarilyUnavailable
        case .permanentlyUnavailable:
            return .failed
        }
    }

    /// 白名单 HMAC（与数据密钥同源、域分离前缀避免
    /// 与其它用途混淆）；密钥不可用返回 nil。
    static func hmac(_ data: Data) -> Data? {
        guard case .available(let key) = dataKey() else {
            return nil
        }
        return hmac(data, key: key)
    }

    static func hmac(_ data: Data,
                     key: SymmetricKey) -> Data {
        Data(HMAC<SHA256>.authenticationCode(
            for: hmacInput(data), using: key))
    }

    /// nil = 密钥不可用无法验证（调用方不按篡改处理）。
    /// 兼容域分离引入前的旧 HMAC（无前缀），下次保存
    /// 自动换新格式，不误判存量白名单被篡改。
    static func verifyHMAC(_ data: Data, mac: Data) -> Bool? {
        guard case .available(let key) = dataKey() else {
            return nil
        }
        return verifyHMAC(data, mac: mac, key: key)
    }

    static func verifyHMAC(_ data: Data, mac: Data,
                           key: SymmetricKey) -> Bool {
        if HMAC<SHA256>.isValidAuthenticationCode(
            mac, authenticating: hmacInput(data),
            using: key) {
            return true
        }
        return HMAC<SHA256>.isValidAuthenticationCode(
            mac, authenticating: data, using: key)
    }

    private static func hmacInput(_ data: Data) -> Data {
        Data("orbit.allowlist.v1:".utf8) + data
    }

    /// 设置页状态说明（会触发密钥解析/生成）。
    public static var statusDescription: String {
        switch dataKey() {
        case .available:
            return "已启用（AES-GCM，密钥存共享 Keychain）"
        case .permanentlyUnavailable(let reason):
            return "不可用（\(reason)），敏感数据按明文存储"
        case .temporarilyUnavailable(let reason):
            return "暂不可用（\(reason)），解锁设备后恢复"
        }
    }

    // MARK: - 密钥管理（共享 Keychain 组）

    private enum KeyState {
        case available(SymmetricKey)
        case permanentlyUnavailable(String)
        case temporarilyUnavailable(String)
    }

    private static let keyLock = NSLock()
    private static var cachedKey: SymmetricKey?
    private static var permanentFailure: String?
    private static var warnedUnavailable = false

    private static var keyService: String {
        SharedConstants.mainBundleID + ".datakey"
    }
    private static let keyAccount = "orbit-data-key-v1"

    private static func dataKey() -> KeyState {
        keyLock.lock()
        defer { keyLock.unlock() }
        if let cachedKey { return .available(cachedKey) }
        if let permanentFailure {
            return .permanentlyUnavailable(permanentFailure)
        }
        #if canImport(Security)
        let access = candidateAccessGroups()
        let groups = access.shared
        guard !groups.isEmpty else {
            // 首次解锁前探针被拒不等于 entitlement 缺失：
            // 按暂不可用处理，解锁后重试，不能把整个
            // 进程生命周期误判为永久明文回退。
            if access.probeTemporarilyUnavailable {
                return .temporarilyUnavailable(
                    "设备未首次解锁")
            }
            return markPermanent(
                "共享 Keychain 组不可用"
                + "（keychain-access-groups entitlement 缺失或被重签改动）")
        }
        // 先读已有密钥（任一候选组）。
        for group in groups {
            switch loadKey(accessGroup: group) {
            case .found(let key):
                cachedKey = key
                return .available(key)
            case .temporarilyUnavailable(let reason):
                return .temporarilyUnavailable(reason)
            case .notFound, .missingEntitlement:
                continue
            case .corrupt:
                return markPermanent("数据密钥损坏")
            }
        }
        // 旧版本可能把密钥写进描述文件声明的非共享组
        // （App 默认组等，Tunnel 读不到）：只读迁移到
        // 共享组后继续用同一把密钥，避免存量密文作废。
        for group in access.legacy {
            switch loadKey(accessGroup: group) {
            case .found(let key):
                let raw = key.withUnsafeBytes { Data($0) }
                var migrated = false
                for shared in groups {
                    let status = addKey(
                        raw, accessGroup: shared)
                    if status == errSecSuccess
                        || status == errSecDuplicateItem {
                        migrated = true
                        break
                    }
                }
                cachedKey = key
                OrbitLog.info(.system,
                              migrated
                              ? "数据密钥已从非共享 Keychain "
                                + "组迁移到共享组"
                              : "数据密钥位于非共享 Keychain "
                                + "组且迁移失败，本进程继续"
                                + "使用该密钥")
                return .available(key)
            case .temporarilyUnavailable(let reason):
                return .temporarilyUnavailable(reason)
            case .notFound, .missingEntitlement, .corrupt:
                continue
            }
        }
        // 不存在则生成并写入第一个可写的候选组；
        // App/Tunnel 并发首写时后到者读胜出者密钥。
        let newKey = SymmetricKey(size: .bits256)
        let raw = newKey.withUnsafeBytes { Data($0) }
        var sawMissingEntitlement = false
        for group in groups {
            let status = addKey(raw, accessGroup: group)
            switch status {
            case errSecSuccess:
                cachedKey = newKey
                OrbitLog.info(.system,
                              "敏感数据加密密钥已生成"
                              + "（共享 Keychain 组）")
                return .available(newKey)
            case errSecDuplicateItem:
                if case .found(let key) = loadKey(
                    accessGroup: group) {
                    cachedKey = key
                    return .available(key)
                }
            case errSecMissingEntitlement:
                sawMissingEntitlement = true
            case errSecInteractionNotAllowed:
                return .temporarilyUnavailable(
                    "设备未首次解锁")
            default:
                OrbitLog.warn(.system,
                              "数据密钥写入 Keychain 失败"
                              + "（OSStatus \(status)）")
            }
        }
        if sawMissingEntitlement {
            return markPermanent(
                "共享 Keychain 组不可用"
                + "（keychain-access-groups entitlement 缺失或被重签改动）")
        }
        return markPermanent("数据密钥无法写入 Keychain")
        #else
        return markPermanent("当前平台无 Keychain")
        #endif
    }

    private static func markPermanent(
        _ reason: String
    ) -> KeyState {
        permanentFailure = reason
        if !warnedUnavailable {
            warnedUnavailable = true
            OrbitLog.warn(.system,
                          "敏感数据加密不可用：\(reason)；"
                          + "配置/订阅将按明文存储，功能不受影响")
        }
        return .permanentlyUnavailable(reason)
    }

    private struct AccessGroups {
        /// 可写共享组（密钥只写这里，App/Tunnel 共读）。
        var shared: [String] = []
        /// 描述文件声明的非共享组：只读迁移旧密钥用，
        /// 绝不往里写新密钥（Tunnel 读不到会各存一把）。
        var legacy: [String] = []
        /// 探针因设备未首次解锁被拒（暂不可用）。
        var probeTemporarilyUnavailable = false
    }

    /// 候选组：共享组恒为 <前缀>.<App Group>。描述文件
    /// 声明的 keychain-access-groups 可能含默认组或
    /// <前缀>.* 通配，必须过滤到共享组才可写；无描述
    /// 文件（App Store 构建）时由默认组前缀推导。
    private static func candidateAccessGroups()
        -> AccessGroups {
        var access = AccessGroups()
        let sharedSuffix = "." + SharedConfig.appGroup
        if let provision = IntegrityGuard.provisioningInfo() {
            for group in provision.keychainAccessGroups
            where !group.contains("*") {
                if group.hasSuffix(sharedSuffix) {
                    if !access.shared.contains(group) {
                        access.shared.append(group)
                    }
                } else if !access.legacy.contains(group) {
                    access.legacy.append(group)
                }
            }
        }
        let probe = probeDefaultAccessGroup()
        access.probeTemporarilyUnavailable =
            probe.temporarilyUnavailable
        if let defaultGroup = probe.group {
            // 默认组形如 <前缀>.<Bundle ID> 或
            // <前缀>.group.<Bundle ID>（entitlement 首组
            // 即共享组时）。
            if let dot = defaultGroup.firstIndex(of: ".") {
                let prefix = String(defaultGroup[..<dot])
                let shared = prefix + sharedSuffix
                if !access.shared.contains(shared) {
                    access.shared.append(shared)
                }
            }
            if defaultGroup.hasSuffix(sharedSuffix),
               !access.shared.contains(defaultGroup) {
                access.shared.append(defaultGroup)
            }
        }
        return access
    }

    /// 探默认 Keychain 组：写一条临时项读其
    /// kSecAttrAccessGroup 后删除。设备未首次解锁时
    /// temporarilyUnavailable=true，与 entitlement
    /// 缺失的永久失败区分。
    private static func probeDefaultAccessGroup()
        -> (group: String?, temporarilyUnavailable: Bool) {
        #if canImport(Security)
        let service = SharedConstants.mainBundleID
            + ".keychain-probe"
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: service,
            kSecAttrAccount as String: "probe",
            kSecReturnAttributes as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        var status = SecItemCopyMatching(
            query as CFDictionary, &item)
        if status == errSecItemNotFound {
            var add = query
            add.removeValue(forKey: kSecReturnAttributes as String)
            add.removeValue(forKey: kSecMatchLimit as String)
            add[kSecValueData as String] = Data([0])
            add[kSecAttrAccessible as String] =
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly
            status = SecItemAdd(add as CFDictionary, nil)
            if status == errSecSuccess
                || status == errSecDuplicateItem {
                status = SecItemCopyMatching(
                    query as CFDictionary, &item)
            }
        }
        defer {
            SecItemDelete([
                kSecClass as String: kSecClassGenericPassword,
                kSecAttrService as String: service,
                kSecAttrAccount as String: "probe",
            ] as CFDictionary)
        }
        guard status == errSecSuccess,
              let attributes = item as? [String: Any]
        else {
            return (nil,
                    status == errSecInteractionNotAllowed)
        }
        return (attributes[kSecAttrAccessGroup as String]
                    as? String, false)
        #else
        return (nil, false)
        #endif
    }

    private enum LoadKeyResult {
        case found(SymmetricKey)
        case notFound
        case missingEntitlement
        case temporarilyUnavailable(String)
        case corrupt
    }

    private static func loadKey(
        accessGroup: String
    ) -> LoadKeyResult {
        #if canImport(Security)
        let query: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: keyAccount,
            kSecAttrAccessGroup as String: accessGroup,
            kSecReturnData as String: true,
            kSecMatchLimit as String: kSecMatchLimitOne,
        ]
        var item: CFTypeRef?
        let status = SecItemCopyMatching(
            query as CFDictionary, &item)
        switch status {
        case errSecSuccess:
            guard let data = item as? Data,
                  data.count == 32 else { return .corrupt }
            return .found(SymmetricKey(data: data))
        case errSecItemNotFound:
            return .notFound
        case errSecMissingEntitlement:
            return .missingEntitlement
        case errSecInteractionNotAllowed:
            return .temporarilyUnavailable("设备未首次解锁")
        default:
            OrbitLog.warn(.system,
                          "读取数据密钥失败（OSStatus \(status)）")
            return .notFound
        }
        #else
        return .notFound
        #endif
    }

    private static func addKey(
        _ raw: Data, accessGroup: String
    ) -> OSStatus {
        #if canImport(Security)
        let attributes: [String: Any] = [
            kSecClass as String: kSecClassGenericPassword,
            kSecAttrService as String: keyService,
            kSecAttrAccount as String: keyAccount,
            kSecAttrAccessGroup as String: accessGroup,
            kSecValueData as String: raw,
            kSecAttrAccessible as String:
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
        ]
        return SecItemAdd(attributes as CFDictionary, nil)
        #else
        return errSecUnimplemented
        #endif
    }
}
