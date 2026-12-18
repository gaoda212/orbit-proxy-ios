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

/// 内置数据文件定位与署名信息。
public enum BundledData {
    /// 一份内置数据资源（文件名与 manifest.json 的 output 一致）。
    public enum Resource: String, CaseIterable {
        /// DB-IP Country Lite MMDB（CC BY 4.0），GEOIP 默认库。
        case geoIPCountry = "dbip-country-lite.mmdb"
        /// DB-IP ASN Lite MMDB（CC BY 4.0），IP-ASN 默认库。
        case asn = "dbip-asn-lite.mmdb"
        /// v2fly domain-list-community 纯文本导出（MIT），
        /// RULE-SET,GEOSITE-<名单名> 的数据来源。
        case geosite = "dlc.dat_plain.yml"
        /// dnsmasq-china-list 中国域名表（WTFPL），
        /// RULE-SET,CN-DOMAINS 的数据来源。
        case chinaDomains = "accelerated-domains.china.conf"

        public var fileName: String { rawValue }

        /// 署名文本（设置页/关于页展示用，与 LICENSES.md 一致）。
        public var attribution: String {
            switch self {
            case .geoIPCountry, .asn:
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
        var candidates: [URL] = []
        if let dir = ProcessInfo.processInfo.environment["ORBIT_DATA_DIR"],
           !dir.isEmpty {
            candidates.append(URL(fileURLWithPath: dir)
                .appendingPathComponent(resource.fileName))
        }
        let bundleURL = Bundle.main.bundleURL
        candidates.append(bundleURL.appendingPathComponent("Data")
            .appendingPathComponent(resource.fileName))
        if bundleURL.pathExtension == "appex" {
            let appURL = bundleURL
                .deletingLastPathComponent()   // PlugIns/
                .deletingLastPathComponent()   // <App>.app/
            candidates.append(appURL.appendingPathComponent("Data")
                .appendingPathComponent(resource.fileName))
        }
        candidates.append(bundleURL.appendingPathComponent(resource.fileName))
        return candidates.first { fm.fileExists(atPath: $0.path) }
    }

    /// 内置数据是否已打包（任一资源存在即视为 CI 已下载）。
    public static var isBundled: Bool {
        Resource.allCases.contains { url(for: $0) != nil }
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
}
