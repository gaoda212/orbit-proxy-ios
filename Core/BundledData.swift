import Foundation

// MARK: - 内置数据资源（CI 构建时下载打包，见 Resources/Data/manifest.json）
//
// 数据文件不进 git 仓库：CI 在 xcodegen 之前运行
// scripts/fetch-bundled-data.sh，按 manifest.json 固定版本从官方源
// 下载、校验 sha256 后放进 Resources/Data/，再随主 App 打包
// （project.yml 中 Orbit target 的 resources folder reference）。
// 本地未跑脚本时文件不存在，全部入口返回 nil，上层回退到
// “无内置库”行为，不崩溃、不假装有数据。
//
// 只打包一份在主 App bundle：Tunnel 扩展通过 containing app
// bundle 路径只读访问（mmap），避免 App/Tunnel 各一份把 IPA
// 与安装体积翻倍。来源与许可证见 Resources/Data/LICENSES.md，
// 该文件随数据一同打包，App 内可查。
//
// 实际打包（manifest enabled 项）：Country 8.4MB +
// ASN 9.7MB（mmdb 原样 mmap）+ GeoSite/CN 域名表
// 文本 7.7MB 以 raw DEFLATE 入包约 1.4MB（构建脚本
// 压缩、运行时流式解压逐行解析，见 project.yml 与
// RemoteResources.DeflateLines），安装体积合计约
// 19.5MB。DB-IP City Lite（约 125MB）manifest 中
// enabled=false 未打包；cityInfo 入口保留，数据不在
// 时返回 nil。GEOIP 规则走 Country 库；City 若将来
// 启用只供 UI/诊断、mmap 懒加载，绝不整载。

/// 内置数据文件定位与署名信息。
public enum BundledData {
    /// 一份内置数据资源（文件名与 manifest.json 的 output 一致）。
    public enum Resource: String, CaseIterable {
        /// DB-IP Country Lite MMDB（CC BY 4.0），GEOIP 默认库。
        case geoIPCountry = "dbip-country-lite.mmdb"
        /// DB-IP City Lite MMDB（CC BY 4.0，约 125 MB），
        /// 城市级信息供 UI/诊断展示；mmap 懒加载，见
        /// BundledData.cityInfo(forIP:)。GEOIP 规则不走此库。
        case geoIPCity = "dbip-city-lite.mmdb"
        /// DB-IP ASN Lite MMDB（CC BY 4.0），IP-ASN 默认库。
        case asn = "dbip-asn-lite.mmdb"
        /// v2fly domain-list-community 纯文本导出（MIT），
        /// RULE-SET,GEOSITE-<名单名> 的数据来源。
        case geosite = "dlc.dat_plain.yml"
        /// dnsmasq-china-list 中国域名表（WTFPL），
        /// RULE-SET,CN-DOMAINS 的数据来源。
        case chinaDomains = "accelerated-domains.china.conf"

        public var fileName: String { rawValue }

        /// 是否为打包预期内资源（manifest enabled 项）。
        /// geoIPCity 约 125MB 未打包（enabled=false），
        /// 缺失是预期状态，启动自检不得报「内置数据
        /// 缺失」误导排查；其余四份缺失才真影响功能。
        public var isExpectedBundled: Bool {
            self != .geoIPCity
        }

        /// 文本类资源在 .app 内以 raw DEFLATE 存储的
        /// 文件名（构建脚本压缩，见 project.yml）；
        /// mmdb 需 mmap 随机访问，不压缩，返回 nil。
        /// 明文只存在于仓库/CI 下载目录与测试注入
        /// 目录（ORBIT_DATA_DIR），url(for:) 明文优先、
        /// .deflate 兜底，两种形态调用方按后缀区分。
        public var compressedFileName: String? {
            switch self {
            case .geosite, .chinaDomains:
                return rawValue + ".deflate"
            case .geoIPCountry, .geoIPCity, .asn:
                return nil
            }
        }

        /// 署名文本（设置页/关于页展示用，与 LICENSES.md 一致）。
        public var attribution: String {
            switch self {
            case .geoIPCountry, .geoIPCity, .asn:
                return "IP Geolocation by DB-IP (https://db-ip.com), "
                    + "licensed under CC BY 4.0"
            case .geosite:
                return "Domain lists by v2fly/domain-list-community, "
                    + "licensed under MIT"
            case .chinaDomains:
                return "China domain list by felixonmars/dnsmasq-china-list, "
                    + "licensed under WTFPL"
            }
        }
    }

    /// 全部内置数据的署名汇总（关于页一行展示）。
    public static var attributionSummary: String {
        "IP Geolocation by DB-IP (CC BY 4.0) · "
            + "v2fly domain-list-community (MIT) · "
            + "dnsmasq-china-list (WTFPL)"
    }

    /// 定位内置数据文件；未打包（本地未下载）返回 nil。
    ///
    /// 查找顺序：
    /// 1. 环境变量 ORBIT_DATA_DIR（测试/CI 注入）；
    /// 2. 当前 bundle 的 Data/ 子目录（主 App）；
    /// 3. containing app bundle 的 Data/ 子目录（Tunnel/Widget
    ///    扩展：<App>.app/PlugIns/<Ext>.appex → <App>.app）；
    /// 4. 当前 bundle 根目录（folder reference 退化为散文件时）。
    public static func url(for resource: Resource) -> URL? {
        let fm = FileManager.default
        // 明文优先（测试注入/本地未压缩），.deflate
        // 兜底（.app 内文本数据的实际形态）。
        let names = [resource.fileName,
                     resource.compressedFileName].compactMap { $0 }
        var candidates: [URL] = []
        if let dir = ProcessInfo.processInfo.environment["ORBIT_DATA_DIR"],
           !dir.isEmpty {
            for name in names {
                candidates.append(URL(fileURLWithPath: dir)
                    .appendingPathComponent(name))
            }
        }
        let bundleURL = Bundle.main.bundleURL
        for name in names {
            candidates.append(bundleURL.appendingPathComponent("Data")
                .appendingPathComponent(name))
        }
        if bundleURL.pathExtension == "appex" {
            let appURL = bundleURL
                .deletingLastPathComponent()   // PlugIns/
                .deletingLastPathComponent()   // <App>.app/
            for name in names {
                candidates.append(appURL.appendingPathComponent("Data")
                    .appendingPathComponent(name))
            }
        }
        for name in names {
            candidates.append(bundleURL.appendingPathComponent(name))
        }
        return candidates.first { fm.fileExists(atPath: $0.path) }
    }

    /// 内置数据是否已打包（任一资源存在即视为 CI 已下载）。
    public static var isBundled: Bool {
        Resource.allCases.contains { url(for: $0) != nil }
    }

    /// 打包预期内但实际缺失的资源（启动自检用）：
    /// 不含未打包的 geoIPCity（见 isExpectedBundled），
    /// 避免每次启动误报缺失、淹没真缺失信号。
    public static func missingExpectedResources() -> [Resource] {
        Resource.allCases.filter {
            $0.isExpectedBundled && url(for: $0) == nil
        }
    }

    /// manifest.json 的打包副本（与数据同目录），供设置页展示
    /// 数据版本/来源；未打包返回 nil。
    public static func manifestURL() -> URL? {
        let fm = FileManager.default
        var candidates: [URL] = []
        if let dir = ProcessInfo.processInfo.environment["ORBIT_DATA_DIR"],
           !dir.isEmpty {
            candidates.append(URL(fileURLWithPath: dir)
                .appendingPathComponent("manifest.json"))
        }
        let bundleURL = Bundle.main.bundleURL
        candidates.append(bundleURL.appendingPathComponent("Data")
            .appendingPathComponent("manifest.json"))
        if bundleURL.pathExtension == "appex" {
            candidates.append(bundleURL
                .deletingLastPathComponent()
                .deletingLastPathComponent()
                .appendingPathComponent("Data")
                .appendingPathComponent("manifest.json"))
        }
        return candidates.first { fm.fileExists(atPath: $0.path) }
    }

    // MARK: - 城市信息（DB-IP City Lite，UI/诊断展示）

    /// 一条城市级定位结果。字段均可缺（Lite 库覆盖有限），
    /// 全部缺失时查询返回 nil 而非空结构体。
    public struct CityInfo: Equatable, Sendable {
        public var countryCode: String?
        public var countryName: String?
        public var regionName: String?
        public var cityName: String?
        public var latitude: Double?
        public var longitude: Double?
        public var timeZone: String?
        public var postalCode: String?

        public init(countryCode: String? = nil, countryName: String? = nil,
                    regionName: String? = nil, cityName: String? = nil,
                    latitude: Double? = nil, longitude: Double? = nil,
                    timeZone: String? = nil, postalCode: String? = nil) {
            self.countryCode = countryCode
            self.countryName = countryName
            self.regionName = regionName
            self.cityName = cityName
            self.latitude = latitude
            self.longitude = longitude
            self.timeZone = timeZone
            self.postalCode = postalCode
        }

        /// 一行展示文本，如 "Shanghai, Shanghai, CN"；
        /// 无任何可展示字段时为 nil。
        public var displaySummary: String? {
            var parts: [String] = []
            for part in [cityName, regionName, countryName ?? countryCode] {
                if let part, !part.isEmpty, !parts.contains(part) {
                    parts.append(part)
                }
            }
            return parts.isEmpty ? nil : parts.joined(separator: ", ")
        }
    }

    /// City 库懒加载状态：首次显式查询才打开，之后复用同一
    /// mmap 映射；打开失败记住失败，不在每次查询时重试刷日志。
    private static let cityLock = NSLock()
    private static var cityDatabaseCache: GeoIPDatabase?
    private static var cityLoadAttempted = false

    /// 内置 City 库（严格 mmap，绝不整载）；未打包或打开失败
    /// 返回 nil。仅在调用时加载：App 启动与 Tunnel 规则路径
    /// 都不触碰这份约 125 MB 的库，查询只触及搜索树路径与
    /// 命中记录所在页，常驻内存远低于 Tunnel 约 50 MB 上限。
    public static func cityDatabase() -> GeoIPDatabase? {
        cityLock.lock()
        defer { cityLock.unlock() }
        if let cityDatabaseCache { return cityDatabaseCache }
        if cityLoadAttempted { return nil }
        cityLoadAttempted = true
        guard let url = self.url(for: .geoIPCity) else { return nil }
        do {
            let database = try GeoIPDatabase(contentsOf: url)
            cityDatabaseCache = database
            return database
        } catch {
            OrbitLog.warn(.system, "内置 City 库 mmap 打开失败，城市信息不可用：\(error)")
            return nil
        }
    }

    /// 查 IP 的城市信息（UI/诊断展示用）；未打包、无数据、
    /// IP 不合法均返回 nil。GEOIP 规则判定仍走 Country 库
    /// （GeoIPStore），不经此入口。
    public static func cityInfo(forIP ip: String) -> CityInfo? {
        guard let record = cityDatabase()?.lookup(ip: ip) else { return nil }
        return cityInfo(from: record)
    }

    /// 从一条 MMDB 记录解析城市信息。兼容 DB-IP / MaxMind
    /// 嵌套结构（city.names.en、subdivisions[0].names.en、
    /// country.iso_code/names.en、location.latitude/longitude/
    /// time_zone、postal.code）与扁平变体（city_name、
    /// region_name、country_name、latitude…）。
    static func cityInfo(from record: GeoIPValue) -> CityInfo? {
        func clean(_ value: String?) -> String? {
            guard let value else { return nil }
            let trimmed = value.trimmingCharacters(in: .whitespaces)
            return trimmed.isEmpty ? nil : trimmed
        }
        func localizedName(_ node: GeoIPValue?) -> String? {
            guard let node else { return nil }
            if let name = clean(node.stringValue) { return name }
            guard case .map(let names)? = node["names"] else { return nil }
            if let english = clean(names["en"]?.stringValue) {
                return english
            }
            // 无英文名时按语言码排序取第一个，保证结果确定。
            for key in names.keys.sorted() {
                if let name = clean(names[key]?.stringValue) { return name }
            }
            return nil
        }
        func number(_ value: GeoIPValue?) -> Double? {
            guard let value else { return nil }
            switch value {
            case .double(let v): return v
            case .float(let v): return Double(v)
            case .uint(let v): return Double(v)
            case .int(let v): return Double(v)
            case .string(let s):
                return Double(s.trimmingCharacters(in: .whitespaces))
            default: return nil
            }
        }
        func firstClean(_ values: [String?]) -> String? {
            values.compactMap { clean($0) }.first
        }

        var info = CityInfo()
        info.countryCode = GeoIPDatabase.countryCode(from: record)
        info.countryName = firstClean([
            localizedName(record["country"]),
            record["country_name"]?.stringValue,
        ])
        var subdivision: GeoIPValue?
        if case .array(let items)? = record["subdivisions"] {
            subdivision = items.first
        }
        info.regionName = firstClean([
            localizedName(subdivision),
            localizedName(record["region"]),
            record["region_name"]?.stringValue,
            record["state_province"]?.stringValue,
            record["stateProv"]?.stringValue,
        ])
        info.cityName = firstClean([
            localizedName(record["city"]),
            record["city_name"]?.stringValue,
        ])
        let location = record["location"]
        info.latitude = number(location?["latitude"])
            ?? number(record["latitude"])
        info.longitude = number(location?["longitude"])
            ?? number(record["longitude"])
        info.timeZone = firstClean([
            location?["time_zone"]?.stringValue,
            record["time_zone"]?.stringValue,
            record["timezone"]?.stringValue,
        ])
        info.postalCode = firstClean([
            record["postal"]?["code"]?.stringValue,
            record["postal_code"]?.stringValue,
            record["zip_code"]?.stringValue,
        ])
        let hasAnyField = info.countryCode != nil || info.countryName != nil
            || info.regionName != nil || info.cityName != nil
            || info.latitude != nil || info.longitude != nil
            || info.timeZone != nil || info.postalCode != nil
        return hasAnyField ? info : nil
    }

    /// 释放 City 库 mmap（内存压力/空闲回收时调用）：
    /// 触页随映射解除归还系统，下次显式查询按需
    /// 重开（cityLoadAttempted 一并复位）。未加载
    /// 时零开销。测试注入 ORBIT_DATA_DIR 后亦用
    /// 此重置懒加载状态。
    public static func releaseCityDatabase() {
        cityLock.lock()
        defer { cityLock.unlock() }
        cityDatabaseCache = nil
        cityLoadAttempted = false
    }

    static func resetCityDatabaseForTesting() {
        releaseCityDatabase()
    }
}
