import Foundation

/// 已安装模块（独立开关 + 订阅更新）。
/// 模块文本单独保存，不再一次性合并进配置文本：生效配置 =
/// 基础配置文本 + 启用模块依次合并（ModuleImporter）。
/// 关闭模块即恢复基础配置；有 URL 的模块可拉取更新。
public struct InstalledModule: Codable, Equatable, Sendable, Identifiable {
    public var id: String
    public var name: String
    public var url: String?
    public var text: String
    public var enabled: Bool
    public var arguments: [String: String]
    public var updatedAt: Date

    /// 导出/展示用的模块文件名 `xxx.sgmodule`。
    public var fileName: String {
        ProfileFileFormat.moduleFileName(forModuleName: name)
    }

    public init(id: String = UUID().uuidString, name: String,
                url: String? = nil, text: String, enabled: Bool = true,
                arguments: [String: String] = [:],
                updatedAt: Date = Date()) {
        self.id = id; self.name = name; self.url = url; self.text = text
        self.enabled = enabled; self.arguments = arguments
        self.updatedAt = updatedAt
    }
}

public enum ModuleStore {
    /// 生效配置文本：基础文本 + 启用模块依次合并。
    /// 返回合并文本与各模块警告（不静默）。
    public static func effectiveProfileText(
        base: String, modules: [InstalledModule]
    ) -> (text: String, warnings: [String]) {
        var text = base
        var warnings: [String] = []
        for module in modules where module.enabled {
            let result = ModuleImporter.importModule(
                module.text, into: text, arguments: module.arguments)
            text = result.profileText
            warnings += result.warnings.map { "[\(module.name)] \($0)" }
        }
        return (text, warnings)
    }

    /// 安装或按 URL/名称去重更新已有模块（保留开关状态）。
    public static func upsert(_ module: InstalledModule,
                              into modules: [InstalledModule])
        -> [InstalledModule] {
        var result = modules
        if let index = result.firstIndex(where: {
            ($0.url != nil && $0.url == module.url) || $0.name == module.name
        }) {
            var updated = module
            updated.id = result[index].id
            updated.enabled = result[index].enabled
            // 用户已填参数优先于新包默认值（旧实现仅在
            // 新参数为空时保留：更新带默认值时会把
            // 用户填的值冲回默认）。
            for (key, value) in result[index].arguments {
                updated.arguments[key] = value
            }
            result[index] = updated
        } else {
            result.append(module)
        }
        return result
    }
}
