import Foundation
import Combine

/// App 全局状态：配置文本、解析结果、策略组选择、日志。
@MainActor
final class AppState: ObservableObject {
    @Published var profileText: String {
        didSet { reparse(); SharedConfig.saveProfileText(profileText) }
    }
    @Published private(set) var profile = Profile()
    @Published private(set) var issues: [ProfileIssue] = []
    @Published var selections: [String: String] = [:] {
        didSet { SharedConfig.saveSelections(selections) }
    }
    @Published private(set) var logs: [String] = []

    init() {
        let saved = SharedConfig.loadProfileText()
        profileText = saved ?? SampleProfile.text
        selections = SharedConfig.loadSelections()
        reparse()
        if saved == nil { SharedConfig.saveProfileText(profileText) }
    }

    private func reparse() {
        let r = SurgeParser.parse(profileText)
        profile = r.profile
        issues = r.issues
        // 给没有记录的 select 组补默认选择
        for g in profile.groups where g.kind == .select && selections[g.name] == nil {
            selections[g.name] = g.selected ?? g.members.first
        }
    }

    func select(group: String, member: String) {
        selections[group] = member
        log("策略组 \(group) 切换到 \(member)")
    }

    func log(_ msg: String) {
        let f = DateFormatter(); f.dateFormat = "HH:mm:ss"
        logs.insert("[\(f.string(from: Date()))] \(msg)", at: 0)
        if logs.count > 200 { logs.removeLast(logs.count - 200) }
    }

    /// 当前主策略组（第一个 select 组）选中的节点名，首页展示用。
    var currentPolicyName: String {
        guard let g = profile.groups.first(where: { $0.kind == .select }) else { return "DIRECT" }
        return selections[g.name] ?? g.members.first ?? "DIRECT"
    }
}
