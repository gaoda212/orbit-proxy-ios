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
    /// 节点延迟（毫秒，节点名 -> 延迟），与 Tunnel 经 App Group 共享。
    @Published private(set) var latencies: [String: Int] = [:]
    /// 上次测速完成时间（共享存储时间戳），界面展示用。
    @Published private(set) var lastLatencyTestAt: Date?
    /// 正在测速的策略组名集合（界面据此禁用按钮、显示进度）。
    @Published private(set) var testingGroups: Set<String> = []
    /// 请求日志（最新在前，最多 500 条，Tunnel 写入）。
    @Published private(set) var trafficRecords: [TrafficRecord] = []
    /// 累计上行 / 下行字节数。
    @Published private(set) var totals: (upload: Int64, download: Int64) = (0, 0)
    /// cron / generic 脚本调度器（配置变化时同步）。
    let scriptScheduler = ScriptScheduler()

    init() {
        let saved = SharedConfig.loadProfileText()
        profileText = saved ?? SampleProfile.text
        selections = SharedConfig.loadSelections()
        reparse()
        if saved == nil { SharedConfig.saveProfileText(profileText) }
        refreshLatencies()
        refreshTraffic()
    }

    private func reparse() {
        let r = SurgeParser.parse(profileText)
        profile = r.profile
        issues = r.issues
        scriptScheduler.configure(profile: profile)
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

    // MARK: - 流量统计与请求日志

    /// 从共享存储重读请求日志与累计流量（Tunnel 持续写入，界面出现/下拉时调用）。
    func refreshTraffic() {
        trafficRecords = Array(TrafficStore.loadRecords().reversed())
        totals = TrafficStore.totals()
    }

    /// 清空请求日志与累计流量。
    func clearTraffic() {
        TrafficStore.clear()
        refreshTraffic()
        log("已清空请求日志与累计流量")
    }

    // MARK: - 节点测速

    /// 从共享存储重读延迟表（Tunnel 周期测速会更新它）。
    func refreshLatencies() {
        latencies = LatencyTester.loadLatencies()
        lastLatencyTestAt = LatencyTester.lastUpdatedAt()
    }

    /// 是否有任意组正在测速（全页测速按钮禁用判断）。
    var isTestingLatencies: Bool { !testingGroups.isEmpty }

    /// 测全部 url-test / fallback 组：跨组去重后只测一遍，结果合并保存到共享存储。
    func testAllGroups() async {
        let groups = profile.groups.filter { $0.kind == .urlTest || $0.kind == .fallback }
        guard !groups.isEmpty else { log("没有 url-test / fallback 组，无需测速"); return }
        guard testingGroups.isEmpty else { return }
        var seen = Set<String>()
        let nodes = groups.flatMap { LatencyTester.expandedNodes(of: $0, profile: profile) }
            .filter { seen.insert($0.name).inserted }
        // 多组超时不一致时取最大值，避免短超时误杀慢节点。
        let timeout = TimeInterval(groups.compactMap(\.timeout).max() ?? 5)
        testingGroups = Set(groups.map(\.name))
        await performTest(nodes: nodes, timeout: timeout, label: "全部自动组")
        testingGroups = []
    }

    /// 测单个 url-test / fallback 组。
    func testGroup(_ group: ProxyGroup) async {
        guard group.kind == .urlTest || group.kind == .fallback else { return }
        guard !testingGroups.contains(group.name) else { return }
        testingGroups.insert(group.name)
        let nodes = LatencyTester.expandedNodes(of: group, profile: profile)
        await performTest(nodes: nodes, timeout: TimeInterval(group.timeout ?? 5), label: group.name)
        testingGroups.remove(group.name)
    }

    /// 执行一轮测速并合并结果：成功写入新延迟，失败删除旧延迟（视为不可达）。
    private func performTest(nodes: [ProxyNode], timeout: TimeInterval, label: String) async {
        guard !nodes.isEmpty else { log("\(label)：没有可测节点"); return }
        let results = await LatencyTester.testNodes(nodes, timeout: timeout)
        let tested = Set(nodes.map(\.name))
        for name in tested where results[name] == nil { latencies.removeValue(forKey: name) }
        latencies.merge(results) { _, new in new }
        LatencyTester.updateLatencies(results, testedNames: tested)
        lastLatencyTestAt = Date()
        log("测速完成（\(label)）：\(results.count)/\(nodes.count) 个节点可达")
    }

    /// 当前主策略组（第一个 select 组）选中的节点名，首页展示用。
    var currentPolicyName: String {
        guard let g = profile.groups.first(where: { $0.kind == .select }) else { return "DIRECT" }
        return selections[g.name] ?? g.members.first ?? "DIRECT"
    }
}
