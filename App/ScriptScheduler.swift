import Foundation
import Combine
import BackgroundTasks
import Network

// MARK: - Cron 表达式

/// cron 表达式：五段（分 时 日 月 周）或六段（秒 分 时 日 月 周，
/// 手册 cronexp 两种都支持；五段时秒固定为 0）。
/// 每段支持：`*`、`*/n`、`a`、`a-b`、`a-b/n`、逗号列表（可混合，如 `1,15,30-45/5`）；
/// 月段支持 JAN-DEC、周段支持 SUN-SAT（大小写不敏感）；周 0 与 7 都表示周日。
/// 日/周语义与标准 cron 一致：两段都受限时取「或」，一段为 `*` 时以另一段为准。
public struct CronExpression: Equatable, Sendable {
    public let minutes: Set<Int>        // 0-59
    public let hours: Set<Int>          // 0-23
    public let daysOfMonth: Set<Int>     // 1-31
    public let months: Set<Int>          // 1-12
    public let daysOfWeek: Set<Int>      // 0-6，0=周日（7 已归一为 0）
    /// 日段是否为 `*`（含 `*/1`）；影响日/周「或」语义。
    public let dayOfMonthRestricted: Bool
    /// 周段是否为 `*`（含 `*/1`）。
    public let dayOfWeekRestricted: Bool
    public let raw: String

    public enum ParseError: Error, LocalizedError, Equatable {
        case wrongFieldCount(Int)
        case invalidField(String, reason: String)

        public var errorDescription: String? {
            switch self {
            case .wrongFieldCount(let n):
                return "cron 表达式应为五段（分 时 日 月 周）或六段（秒 分 时 日 月 周），实际 \(n) 段"
            case .invalidField(let field, let reason):
                return "cron 字段「\(field)」无效：\(reason)"
            }
        }
    }

    private static let monthNames = ["JAN": 1, "FEB": 2, "MAR": 3, "APR": 4,
                                     "MAY": 5, "JUN": 6, "JUL": 7, "AUG": 8,
                                     "SEP": 9, "OCT": 10, "NOV": 11, "DEC": 12]
    private static let weekdayNames = ["SUN": 0, "MON": 1, "TUE": 2, "WED": 3,
                                       "THU": 4, "FRI": 5, "SAT": 6]

    /// 秒字段（6 段 cronexp 时首段；5 段为 [0]）。
    public let seconds: Set<Int>
    public init(parsing expression: String) throws {
        var fields = expression.split(whereSeparator: { $0.isWhitespace })
            .map(String.init)
        // 手册：cronexp 5 段或 6 段（含秒）。
        if fields.count == 6 {
            seconds = try Self.parseField(fields[0],
                                          range: 0...59, names: [:])
            fields.removeFirst()
        } else {
            seconds = [0]
        }
        guard fields.count == 5 else {
            throw ParseError.wrongFieldCount(fields.count)
        }
        raw = expression
        minutes = try Self.parseField(fields[0], range: 0...59, names: [:])
        hours = try Self.parseField(fields[1], range: 0...23, names: [:])
        daysOfMonth = try Self.parseField(fields[2], range: 1...31, names: [:])
        months = try Self.parseField(fields[3], range: 1...12,
                                     names: Self.monthNames)
        // 周段允许 0-7，7 归一为 0（周日）。
        let weekdays = try Self.parseField(fields[4], range: 0...7,
                                           names: Self.weekdayNames)
        daysOfWeek = Set(weekdays.map { $0 == 7 ? 0 : $0 })
        dayOfMonthRestricted = !Self.isWildcard(fields[2])
        dayOfWeekRestricted = !Self.isWildcard(fields[4])
    }

    /// 便捷构造：解析失败返回 nil。
    public static func parse(_ expression: String) -> CronExpression? {
        try? CronExpression(parsing: expression)
    }

    private static func isWildcard(_ field: String) -> Bool {
        field == "*" || field == "*/1"
    }

    /// 解析一段：逗号列表，每项为 `*` / `*/n` / `a` / `a-b` / `a-b/n` / `a/n`
    /// （a/n 按 a-max/n 理解，与常见 cron 实现一致）。
    private static func parseField(_ field: String, range: ClosedRange<Int>,
                                   names: [String: Int]) throws -> Set<Int> {
        func value(of token: String) throws -> Int {
            if let named = names[token.uppercased()] { return named }
            guard let v = Int(token) else {
                throw ParseError.invalidField(field, reason: "无法识别「\(token)」")
            }
            guard range.contains(v) else {
                throw ParseError.invalidField(
                    field, reason: "\(v) 超出范围 \(range.lowerBound)-\(range.upperBound)")
            }
            return v
        }

        var result: Set<Int> = []
        for item in field.split(separator: ",", omittingEmptySubsequences: false) {
            let item = String(item)
            guard !item.isEmpty else {
                throw ParseError.invalidField(field, reason: "列表中有空项")
            }
            // 步长：base/n
            let slashParts = item.split(separator: "/", omittingEmptySubsequences: false)
            guard slashParts.count <= 2 else {
                throw ParseError.invalidField(field, reason: "「\(item)」格式错误")
            }
            var step = 1
            if slashParts.count == 2 {
                guard let s = Int(slashParts[1]), s > 0 else {
                    throw ParseError.invalidField(field, reason: "步长必须为正整数")
                }
                step = s
            }
            let base = String(slashParts[0])
            let low: Int
            let high: Int
            if base == "*" {
                low = range.lowerBound
                high = range.upperBound
            } else if let dash = base.firstIndex(of: "-"), dash != base.startIndex {
                low = try value(of: String(base[..<dash]))
                high = try value(of: String(base[base.index(after: dash)...]))
                guard low <= high else {
                    throw ParseError.invalidField(field, reason: "范围起止颠倒「\(base)」")
                }
            } else {
                low = try value(of: base)
                // 单值带步长（a/n）按 a-max/n；无步长就是单点。
                high = slashParts.count == 2 ? range.upperBound : low
            }
            var v = low
            while v <= high {
                result.insert(v)
                v += step
            }
        }
        guard !result.isEmpty else {
            throw ParseError.invalidField(field, reason: "没有有效取值")
        }
        return result
    }

    /// 某时刻是否命中（精确到秒：六段按秒字段，五段秒固定为 0，
    /// 与 nextDate 的触发时刻一致）。
    public func matches(date: Date, calendar: Calendar = .current) -> Bool {
        let c = calendar.dateComponents(
            [.second, .minute, .hour, .day, .month, .weekday], from: date)
        guard let second = c.second, let minute = c.minute, let hour = c.hour,
              let day = c.day, let month = c.month,
              let weekday = c.weekday else { return false }
        guard seconds.contains(second), minutes.contains(minute),
              hours.contains(hour), months.contains(month) else { return false }
        return dayMatches(dayOfMonth: day, dayOfWeek: weekday - 1)
    }

    private func dayMatches(dayOfMonth: Int, dayOfWeek: Int) -> Bool {
        let domHit = daysOfMonth.contains(dayOfMonth)
        let dowHit = daysOfWeek.contains(dayOfWeek)
        if dayOfMonthRestricted && dayOfWeekRestricted {
            return domHit || dowHit       // 标准 cron：两段都受限取或
        }
        if dayOfMonthRestricted { return domHit }
        if dayOfWeekRestricted { return dowHit }
        return true
    }

    /// after 之后（严格大于，按分钟对齐）的下一次触发时间。
    /// 逐日扫描、命中日再枚举时/分，最多找 5 年（覆盖 2 月 29 日）；
    /// 表达式永不触发（如 2 月 30 日）返回 nil。
    public func nextDate(after: Date, calendar: Calendar = .current) -> Date? {
        // 起点：after 所在分钟的下一分钟（秒清零）。
        guard let floored = calendar.date(
            bySettingHour: calendar.component(.hour, from: after),
            minute: calendar.component(.minute, from: after),
            second: 0, of: after),
              let start = calendar.date(byAdding: .minute, value: 1, to: floored)
        else { return nil }

        let sortedHours = hours.sorted()
        let sortedMinutes = minutes.sorted()
        var dayStart = calendar.startOfDay(for: start)
        for _ in 0..<(366 * 5) {
            let c = calendar.dateComponents([.day, .month, .weekday], from: dayStart)
            if let day = c.day, let month = c.month, let weekday = c.weekday,
               months.contains(month),
               dayMatches(dayOfMonth: day, dayOfWeek: weekday - 1) {
                for hour in sortedHours {
                    for minute in sortedMinutes {
                      for second in seconds.sorted() {
                        guard let candidate = calendar.date(
                            bySettingHour: hour, minute: minute,
                            second: second,
                            of: dayStart) else { continue }
                        // 夏令时跳变日 bySettingHour 可能落到相邻小时，
                        // 回读校验避免在错误时刻触发。
                        let check = calendar.dateComponents([.hour, .minute],
                                                            from: candidate)
                        guard check.hour == hour, check.minute == minute else {
                            continue
                        }
                        if candidate > after { return candidate }
                      }
                    }
                }
            }
            guard let next = calendar.date(byAdding: .day, value: 1, to: dayStart)
            else { return nil }
            dayStart = next
        }
        return nil
    }
}

// MARK: - Cron / generic 脚本调度（App 侧）

/// App 侧脚本调度：cron 定时 + generic 手动运行，执行复用 Core 的 ScriptEngine。
///
/// iOS 平台限制（与 Surge 的差距，无法绕过）：
/// - 前台：Timer 精确到分钟触发（App 在前台时可靠）。
/// - 后台：靠 BGAppRefreshTask，系统决定实际唤醒时机（通常 ≥15 分钟、
///   按使用习惯调度），不保证准点、不保证每次都跑；App 被用户划掉后
///   后台任务不再运行，直到用户重新打开 App。
/// - Tunnel 扩展不能注册 BGTask，也没有常驻定时器，故 cron 只能在 App 侧跑；
///   VPN 开着但 App 被杀时 cron 不执行。
/// - 错过的触发不逐个补跑：唤醒时每个脚本最多补跑一次（合并错过次数）。
/// - wake-system=true 的 cron 另由 Core WakeSystemScheduler
///   在下次触发时刻排静默本地通知（Tunnel 启动与 App
///   配置变化/补跑后都排，同 identifier + 签名租约去重）；
///   iOS 不保证通知唤醒挂起的 App，故 App 启动/回前台/
///   BG 唤醒时统一走 catchUpMissedCron 检查错过并补跑，
///   已投递的唤醒通知只作线索消费、不单独触发运行
///   （到期判定以 lastRun 为准，防双跑）。
///
/// 接线（协调者负责）：
/// 1. project.yml 的 App Info.plist 加
///    BGTaskSchedulerPermittedIdentifiers: [$(ORBIT_BUNDLE_ID).script-refresh]
///    与 UIBackgroundModes: [fetch]（改 Bundle ID 时同步改下面常量）；
/// 2. App 启动最早时机（App.init / application(_:didFinishLaunchingWithOptions:)）
///    调 `ScriptScheduler.registerBackgroundTask()`——必须在启动完成前注册，
///    否则 BGTaskScheduler 会抛异常；
/// 3. 配置变化时调 `configure(profile:)`（如 AppState.reparse 后），
///    界面手动运行 generic 调 `runGeneric(rule:)`。
@MainActor
final class ScriptScheduler: ObservableObject {

    /// BGAppRefreshTask 标识，须与 Info.plist 的
    /// BGTaskSchedulerPermittedIdentifiers 一致。
    static var backgroundTaskIdentifier: String { "\(SharedConstants.mainBundleID).script-refresh" }

    /// 各 cron 脚本下次触发时间（脚本名 -> 时间），界面展示用。
    @Published private(set) var nextFireDates: [String: Date] = [:]
    /// 各脚本最近一次运行结果摘要（脚本名 -> 文案）。
    @Published private(set) var lastResults: [String: String] = [:]
    /// 正在运行的脚本名集合。
    @Published private(set) var runningScripts: Set<String> = []
    /// Panel 上次运行时刻（update-interval 到期判定）。
    private var panelLastRun: [String: Date] = [:]

    /// Panel 动态结果缓存（面板名 -> 结果），界面展示用。
    @Published private(set) var panelResults: [String: ScriptRunResult] = [:]

    private var engine = ScriptEngine(profile: Profile())
    /// 最近一次 configure 的配置（补跑后重排 wake-system 用）。
    private var currentProfile = Profile()
    /// 补跑在途标记 + 最近一次补跑时刻：启动时 onAppear
    /// 与 scenePhase=.active 双触发、Timer 与回前台并发
    /// 时合并为一次（lastRun 到期判定是第二道防线）。
    private var catchUpInFlight = false
    private var lastCatchUpAt = Date.distantPast
    private var cronRules: [ScriptRule] = []
    private var genericRules: [ScriptRule] = []
    private var eventRules: [ScriptRule] = []
    private var pathMonitor: NWPathMonitor?
    private var lastPathSignature: String?
    private var timer: Timer?
    private let logHandler: (String) -> Void

    /// 上次运行时间存 App Group（后台唤醒时判断哪些脚本到期）。
    private static let lastRunKeyPrefix = "scriptLastRun."

    init(logHandler: @escaping (String) -> Void = { OrbitLog.info(.script, $0) }) {
        self.logHandler = logHandler
        engine.logHandler = logHandler
        // console.warn/error/debug 按级别进脚本日志，
        // 不被上面的 info 出口压平。
        engine.levelledLogHandler = { level, message in
            OrbitLog.log(level, .script, message)
        }
    }

    /// 配置更新：重建 cron/generic 列表、重置 Timer、提交后台刷新请求。
    func configure(profile: Profile) {
        // wake-system 相关字段是否变化（configure 随每次
        // 编辑 reparse 调用，无变化不重复排通知/算计划）。
        let wakeChanged = Self.wakeFingerprint(currentProfile)
            != Self.wakeFingerprint(profile)
        currentProfile = profile
        engine.update(profile: profile)
        cronRules = profile.scripts.filter { $0.type.lowercased() == "cron" }
        genericRules = profile.scripts.filter { $0.type.lowercased() == "generic" }
        eventRules = profile.scripts.filter {
            $0.type.lowercased() == "event"
        }
        startNetworkMonitor()
        fireEvent("engine-started")
        fireEvent("profile-reloaded")
        for rule in cronRules where rule.cronExpression.flatMap(CronExpression.parse) == nil {
            logHandler("脚本 \(rule.name) 的 cronexp 无效（\(rule.cronExpression ?? "缺失")），不会定时运行")
        }
        rescheduleTimer()
        Self.submitBackgroundRefresh(nextFire: nextFireDates.values.min())
        // App 侧同步排 wake-system 唤醒通知（与 Tunnel
        // 启动排程同 identifier + 签名租约去重，见 Core）；
        // 仅 wake 相关字段变化时排，避免编辑时反复 churn。
        if wakeChanged {
            WakeSystemScheduler.schedule(profile: profile)
        }
    }

    private static func wakeFingerprint(
        _ profile: Profile) -> [String] {
        profile.scripts
            .filter { $0.type.lowercased() == "cron" }
            .map { "\($0.name)|\($0.cronExpression ?? "")|"
                + "\(ScriptEngine.wantsWakeSystem($0))" }
    }

    /// 补跑错过的 cron：App 启动、回前台、Timer 到期、
    /// BG 唤醒统一入口。消费已投递唤醒通知（线索）->
    /// 跑全部到期脚本（每脚本至多一次）-> 重排 Timer /
    /// wake-system 通知 / BG 请求。5 秒内重复调用合并
    /// （启动双触发）；force 跳过合并（BG/Timer 用）。
    func catchUpMissedCron(reason: String,
                           force: Bool = false) async {
        let now = Date()
        guard !catchUpInFlight,
              force || now.timeIntervalSince(lastCatchUpAt) >= 5
        else { return }
        catchUpInFlight = true
        lastCatchUpAt = now
        defer { catchUpInFlight = false }
        let delivered = await withCheckedContinuation {
            (continuation: CheckedContinuation<[String], Never>) in
            WakeSystemScheduler.consumeDelivered {
                continuation.resume(returning: $0)
            }
        }
        if !delivered.isEmpty {
            logHandler("wake-system 唤醒通知已投递："
                + delivered.joined(separator: ", ")
                + "（\(reason) 时检查补跑）")
        }
        await runDueScripts(now: Date())
        rescheduleTimer()
        WakeSystemScheduler.schedule(profile: currentProfile)
        Self.submitBackgroundRefresh(
            nextFire: nextFireDates.values.min())
    }

    /// 全部 generic 脚本（界面列出供手动运行）。
    var genericScripts: [ScriptRule] { genericRules }
    /// 全部 cron 脚本。
    var cronScripts: [ScriptRule] { cronRules }

    // MARK: 手动运行

    /// 手动运行 generic 脚本（也接受 cron 脚本做「立即运行一次」）。
    @discardableResult
    func runGeneric(rule: ScriptRule) async -> ScriptRunResult {
        await run(rule: rule)
    }

    /// 该 Panel 是否已到 update-interval 自动刷新时刻。
    func panelUpdateDue(_ panel: PanelRule) -> Bool {
        ScriptEngine.panelUpdateDue(
            updateInterval: panel.updateInterval,
            lastRun: panelLastRun[panel.name])
    }

    /// 运行 Panel 动态脚本并缓存结果。
    @discardableResult
    func runPanel(panel: PanelRule, profile: Profile,
                  trigger: String = "button") async -> ScriptRunResult? {
        guard let scriptName = panel.scriptName,
              let rule = profile.scripts.first(where: {
                  $0.name == scriptName
                      && $0.type.lowercased() == "generic"
              }) else { return nil }
        runningScripts.insert(rule.name)
        defer { runningScripts.remove(rule.name) }
        panelLastRun[panel.name] = Date()
        let position = profile.panels
            .firstIndex { $0.name == panel.name } ?? 0
        let result = await engine.runPanel(rule: rule,
                                           panelName: panel.name,
                                           position: position,
                                           trigger: trigger)
        panelResults[panel.name] = result
        if let error = result.error {
            lastResults[rule.name] = "失败：\(error)"
        }
        return result
    }

    /// 按 event-name 触发 event 脚本（network-changed /
    /// engine-started / profile-reloaded / notification）。
    /// 无 event-name 的脚本永不自动运行（手册）。
    func fireEvent(_ name: String) {
        for rule in eventRules
        where rule.options["event-name"] == name {
            Task { await runEvent(rule: rule) }
        }
    }

    private func startNetworkMonitor() {
        guard pathMonitor == nil else { return }
        let monitor = NWPathMonitor()
        pathMonitor = monitor
        monitor.pathUpdateHandler = { [weak self] path in
            let signature = "\(path.status)-"
                + "\(path.usesInterfaceType(.wifi))-"
                + "\(path.usesInterfaceType(.cellular))"
            Task { @MainActor [weak self] in
                guard let self else { return }
                if let last = self.lastPathSignature,
                   last != signature {
                    self.fireEvent("network-changed")
                }
                self.lastPathSignature = signature
            }
        }
        monitor.start(queue: DispatchQueue(
            label: "orbit.script.network"))
    }

    /// 手动触发 event 脚本（界面入口）。
    @discardableResult
    func runEvent(rule: ScriptRule) async -> ScriptRunResult {
        runningScripts.insert(rule.name)
        defer { runningScripts.remove(rule.name) }
        return await engine.runStandalone(rule: rule, trigger: "event",
                                          input: nil)
    }

    private func run(rule: ScriptRule) async -> ScriptRunResult {
        runningScripts.insert(rule.name)
        defer { runningScripts.remove(rule.name) }
        let result = await engine.runStandalone(rule: rule)
        Self.recordLastRun(scriptName: rule.name, at: Date())
        if let error = result.error {
            lastResults[rule.name] = "失败：\(error)"
            logHandler("脚本 \(rule.name) 运行失败：\(error)")
        } else {
            lastResults[rule.name] = "成功"
            logHandler("脚本 \(rule.name) 运行成功")
        }
        return result
    }

    // MARK: 前台 Timer

    /// 把 Timer 对准最近一次 cron 触发；触发时跑全部到期脚本再重排。
    private func rescheduleTimer() {
        timer?.invalidate()
        timer = nil
        let now = Date()
        var next: [String: Date] = [:]
        for rule in cronRules {
            guard let expression = rule.cronExpression.flatMap(CronExpression.parse),
                  let date = expression.nextDate(after: now) else { continue }
            next[rule.name] = date
        }
        nextFireDates = next
        guard let earliest = next.values.min() else { return }
        // +1 秒余量，确保触发时已越过目标分钟、到期判定成立。
        let timer = Timer(fire: earliest.addingTimeInterval(1), interval: 0,
                          repeats: false) { [weak self] _ in
            guard let self else { return }
            Task { @MainActor in
                await self.catchUpMissedCron(
                    reason: "timer", force: true)
            }
        }
        // .common 模式：界面滚动等 runloop 模式切换时不丢触发。
        RunLoop.main.add(timer, forMode: .common)
        self.timer = timer
    }

    /// 跑全部到期 cron 脚本：上次运行（或从未运行则以一小时前为界，
    /// 避免首次配置就补跑很久以前的触发）之后存在触发点即跑一次。
    /// 与 Core WakeSystemScheduler.missedRuns 同口径
    /// （此处用 App 侧 CronExpression，支持 JAN/MON 名）。
    /// 运行前先把 lastRun 记为 now 占位：BG 唤醒的临时
    /// scheduler 与前台实例并发检查时，另一方看到的
    /// 下一触发点已在未来，不会双跑；代价是运行中途
    /// App 被杀时本次不补（脚本可能已部分执行，宁可
    /// 不重跑有副作用的脚本）。
    private func runDueScripts(now: Date) async {
        var seen: Set<String> = []
        for rule in cronRules {
            guard seen.insert(rule.name).inserted,
                  let expression = rule.cronExpression.flatMap(CronExpression.parse)
            else { continue }
            let lastRun = Self.lastRun(scriptName: rule.name)
                ?? now.addingTimeInterval(-3600)
            guard let due = expression.nextDate(after: lastRun), due <= now
            else { continue }
            Self.recordLastRun(scriptName: rule.name, at: now)
            let wake = ScriptEngine.wantsWakeSystem(rule)
                ? "（wake-system）" : ""
            logHandler("cron 脚本 \(rule.name)\(wake) 到期（应于 \(due) 触发），开始补跑/运行")
            await run(rule: rule)
        }
    }

    private static func lastRun(scriptName: String) -> Date? {
        let defaults = UserDefaults(suiteName: SharedConfig.appGroup)
        let stamp = defaults?.double(forKey: lastRunKeyPrefix + scriptName) ?? 0
        return stamp > 0 ? Date(timeIntervalSince1970: stamp) : nil
    }

    private static func recordLastRun(scriptName: String, at date: Date) {
        UserDefaults(suiteName: SharedConfig.appGroup)?
            .set(date.timeIntervalSince1970, forKey: lastRunKeyPrefix + scriptName)
    }

    // MARK: 后台任务（BGAppRefreshTask）

    /// 注册后台任务处理。必须在 App 启动完成前调用（App.init 里即可），
    /// 且 Info.plist 已声明该标识，否则系统抛异常。
    static func registerBackgroundTask() {
        // 注册前核对 Info.plist 清单：标识不在
        // BGTaskSchedulerPermittedIdentifiers 里时
        // register 直接抛 NSException（自签改
        // Bundle ID/剥 Info.plist 时标识对不上，
        // 首次启动黑屏闪退）。对不上就跳过注册，
        // cron 只靠前台 Timer + 回前台补跑。
        let permitted = Bundle.main.object(
            forInfoDictionaryKey:
                "BGTaskSchedulerPermittedIdentifiers")
            as? [String] ?? []
        guard permitted.contains(backgroundTaskIdentifier)
        else {
            OrbitLog.error(.script,
                "后台任务标识 \(backgroundTaskIdentifier) "
                + "不在 Info.plist 的 "
                + "BGTaskSchedulerPermittedIdentifiers "
                + "\(permitted) 中，跳过注册防启动崩溃；"
                + "cron 改靠前台运行与回前台补跑")
            return
        }
        BGTaskScheduler.shared.register(
            forTaskWithIdentifier: backgroundTaskIdentifier, using: nil
        ) { task in
            guard let refreshTask = task as? BGAppRefreshTask else {
                task.setTaskCompleted(success: false)
                return
            }
            handleBackgroundRefresh(refreshTask)
        }
    }

    /// 提交下一次后台刷新请求。earliestBeginDate 只是「不早于」，
    /// 实际唤醒由系统决定；无 cron 脚本时不提交。
    static func submitBackgroundRefresh(nextFire: Date?) {
        guard let nextFire else { return }
        // 未注册成功（标识不在 Info.plist）时 submit
        // 同样抛错，提前跳过不刷错误日志。
        let permitted = Bundle.main.object(
            forInfoDictionaryKey:
                "BGTaskSchedulerPermittedIdentifiers")
            as? [String] ?? []
        guard permitted.contains(backgroundTaskIdentifier)
        else { return }
        let request = BGAppRefreshTaskRequest(identifier: backgroundTaskIdentifier)
        request.earliestBeginDate = nextFire
        do {
            try BGTaskScheduler.shared.submit(request)
        } catch {
            // 模拟器/未声明 Info.plist 时 submit 抛错：记日志不中断，
            // 前台 Timer 仍可工作。
            OrbitLog.error(.script, "后台刷新请求提交失败：\(error.localizedDescription)"
                  + "（检查 Info.plist 的 BGTaskSchedulerPermittedIdentifiers 与 fetch 后台模式）")
        }
    }

    /// 后台唤醒处理：读共享配置、跑到期 cron、排下一次、报告完成。
    /// 系统给的时间窗有限（约 30 秒量级），脚本超时由引擎 timeout 控制；
    /// expirationHandler 触发时取消并报告失败。
    private static func handleBackgroundRefresh(_ task: BGAppRefreshTask) {
        // setTaskCompleted 只能调一次：正常完成与 expiration 竞争时用锁守卫。
        let lock = NSLock()
        var completed = false
        func complete(success: Bool) {
            lock.lock()
            let first = !completed
            completed = true
            lock.unlock()
            if first { task.setTaskCompleted(success: success) }
        }
        let work = Task { @MainActor in
            let profile = SharedConfig.loadProfileText()
                .map { SurgeParser.parse($0).profile } ?? Profile()
            let scheduler = ScriptScheduler()
            scheduler.configure(profile: profile)
            await scheduler.catchUpMissedCron(
                reason: "background-refresh", force: true)
            complete(success: !Task.isCancelled)
        }
        task.expirationHandler = {
            work.cancel()
            complete(success: false)
        }
    }
}
