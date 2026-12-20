import Foundation
#if canImport(UserNotifications)
import UserNotifications
#endif

/// Cron 表达式求值（5 段分 时 日 月 周，6 段首段为秒；
/// 支持 *、列表、范围、步长、周日 0/7）。Core 侧实现供
/// wake-system 计划与测试用；App 的 ScriptScheduler 有
/// 自己的调度器（本文件不替代它）。
public struct CronSchedule: Equatable, Sendable {
    public let seconds: Set<Int>
    public let minutes: Set<Int>
    public let hours: Set<Int>
    public let daysOfMonth: Set<Int>
    public let months: Set<Int>
    public let daysOfWeek: Set<Int>   // 0=周日 … 6=周六
    public let domRestricted: Bool
    public let dowRestricted: Bool

    public init?(expression: String) {
        let fields = expression
            .split(whereSeparator: { $0.isWhitespace })
            .map(String.init)
        let hasSeconds = fields.count == 6
        guard fields.count == 5 || hasSeconds else { return nil }
        let f = hasSeconds ? fields : ["0"] + fields
        guard let seconds = Self.parseField(f[0], range: 0...59),
              let minutes = Self.parseField(f[1], range: 0...59),
              let hours = Self.parseField(f[2], range: 0...23),
              let dom = Self.parseField(f[3], range: 1...31),
              let months = Self.parseField(f[4], range: 1...12),
              var dow = Self.parseField(f[5], range: 0...7)
        else { return nil }
        if dow.contains(7) { dow.insert(0); dow.remove(7) }
        self.seconds = seconds
        self.minutes = minutes
        self.hours = hours
        self.daysOfMonth = dom
        self.months = months
        self.daysOfWeek = dow
        self.domRestricted = f[3] != "*"
        self.dowRestricted = f[5] != "*"
    }

    private static func parseField(_ field: String,
                                   range: ClosedRange<Int>)
        -> Set<Int>? {
        var result: Set<Int> = []
        for part in field.split(separator: ",") {
            let stepParts = part.split(separator: "/")
            guard stepParts.count <= 2 else { return nil }
            let step = stepParts.count == 2
                ? Int(stepParts[1]) : 1
            guard let step, step > 0 else { return nil }
            let base = String(stepParts[0])
            let lo: Int
            let hi: Int
            if base == "*" {
                lo = range.lowerBound; hi = range.upperBound
            } else if let dash = base.firstIndex(of: "-") {
                guard let a = Int(base[..<dash]),
                      let b = Int(base[base.index(after: dash)...])
                else { return nil }
                lo = a; hi = b
            } else {
                guard let value = Int(base) else { return nil }
                lo = value
                hi = stepParts.count == 2 ? range.upperBound : value
            }
            guard lo >= range.lowerBound, hi <= range.upperBound,
                  lo <= hi else { return nil }
            var value = lo
            while value <= hi {
                result.insert(value)
                value += step
            }
        }
        return result.isEmpty ? nil : result
    }

    /// after 之后（严格大于）的下一次触发；逐分钟/秒
    /// 步进搜索上限 366 天，无结果 nil。日/周同时受限时
    /// 按 cron 传统 OR 语义。
    public func nextDate(after: Date,
                         calendar: Calendar = .current) -> Date? {
        let hasSecondField = seconds != [0]
        // 起点：after 之后第一个整秒（6 段）/整分钟（5 段）。
        var candidate = Date(
            timeIntervalSince1970:
                floor(after.timeIntervalSince1970) + 1)
        if !hasSecondField {
            let second = calendar.component(.second, from: candidate)
            if second != 0 {
                candidate = candidate.addingTimeInterval(
                    TimeInterval(60 - second))
            }
        }
        let step: TimeInterval = hasSecondField ? 1 : 60
        let deadline = after.addingTimeInterval(366 * 86_400)
        while candidate <= deadline {
            let c = calendar.dateComponents(
                [.month, .day, .weekday, .hour, .minute, .second],
                from: candidate)
            guard let month = c.month, let day = c.day,
                  let weekday = c.weekday, let hour = c.hour,
                  let minute = c.minute, let second = c.second
            else { return nil }
            let domHit = daysOfMonth.contains(day)
            let dowHit = daysOfWeek.contains(weekday - 1)
            let dayHit: Bool
            if domRestricted && dowRestricted {
                dayHit = domHit || dowHit
            } else if domRestricted {
                dayHit = domHit
            } else if dowRestricted {
                dayHit = dowHit
            } else {
                dayHit = true
            }
            if months.contains(month), dayHit,
               hours.contains(hour), minutes.contains(minute),
               seconds.contains(second) {
                return candidate
            }
            candidate = candidate.addingTimeInterval(step)
        }
        return nil
    }
}

/// wake-system（手册，iOS only）：cron 脚本写
/// wake-system=true 时，在下次触发时刻排一条静默本地
/// 通知，试图让系统唤醒 App 跑脚本。
///
/// 平台如实标注：iOS 本地通知不保证唤醒已挂起的 App
/// 执行代码（无 Notification Service Extension 时更
/// 只是到点投递）；本实现排通知 + 计划计算，App 侧
/// ScriptScheduler 在启动/回前台/后台唤醒时检查错过
/// 的 cron 并补跑（每脚本至多补跑一次，见
/// App/ScriptScheduler.catchUpMissedCron）。
/// Tunnel 启动与 App 配置变化/补跑后都调用
/// schedule(profile:) 排程：通知 identifier 按脚本名
/// 固定（orbit.wake-system.<name>），系统对同
/// identifier 的待投递通知只保留一条；再加 App Group
/// 内的排程签名租约，同一计划短时间内只由一个进程
/// 真正 remove/add，另一进程直接跳过——双保险去重，
/// 两进程并发竞态下最坏也只是同 identifier 互相替换。
public enum WakeSystemScheduler {

    public struct Plan: Equatable, Sendable {
        public let scriptName: String
        public let fireDate: Date
        public var identifier: String {
            WakeSystemScheduler.identifier(scriptName: scriptName)
        }
    }

    public static func identifier(scriptName: String) -> String {
        "orbit.wake-system.\(scriptName)"
    }

    /// 全部 wake-system cron 脚本的下次触发计划。
    /// 同名脚本只保留首条（identifier 相同，后排的会
    /// 替换先排的，计划层先去重避免无谓 churn）。
    public static func plans(profile: Profile,
                             after: Date = Date(),
                             calendar: Calendar = .current) -> [Plan] {
        var seen: Set<String> = []
        return profile.scripts.compactMap { rule in
            guard seen.insert(rule.name).inserted else {
                return nil
            }
            guard rule.type.lowercased() == "cron",
                  ScriptEngine.wantsWakeSystem(rule),
                  let expression = rule.cronExpression,
                  let schedule = CronSchedule(expression: expression),
                  let fire = schedule.nextDate(
                    after: after, calendar: calendar)
            else { return nil }
            return Plan(scriptName: rule.name, fireDate: fire)
        }
    }

    /// 一条错过的 cron 触发（补跑计划）。
    public struct MissedRun: Equatable, Sendable {
        public let scriptName: String
        /// 本应触发的时刻（lastRun 之后第一个触发点）。
        public let dueDate: Date
        /// 是否 wake-system 脚本（普通 cron 同样补跑，
        /// 只是没有唤醒通知；字段供日志区分）。
        public let wakeSystem: Bool
    }

    /// 错过触发的补跑计划（纯函数）：全部 cron 脚本中，
    /// 上次运行（无记录时以 now-1h 为界，避免首次配置
    /// 补跑远古触发）之后存在 <= now 的触发点者，
    /// 每脚本至多一条（多次错过合并为一次，与 App 侧
    /// runDueScripts 同口径）。同名只取首条。
    public static func missedRuns(
        profile: Profile,
        lastRun: (String) -> Date?,
        now: Date = Date(),
        calendar: Calendar = .current) -> [MissedRun] {
        var seen: Set<String> = []
        return profile.scripts.compactMap { rule in
            guard rule.type.lowercased() == "cron",
                  seen.insert(rule.name).inserted,
                  let expression = rule.cronExpression,
                  let schedule = CronSchedule(
                    expression: expression)
            else { return nil }
            let boundary = lastRun(rule.name)
                ?? now.addingTimeInterval(-3600)
            guard let due = schedule.nextDate(
                after: boundary, calendar: calendar),
                  due <= now else { return nil }
            return MissedRun(
                scriptName: rule.name, dueDate: due,
                wakeSystem: ScriptEngine.wantsWakeSystem(rule))
        }
    }

    /// 排程签名：计划集合（identifier + 触发时刻）的
    /// 稳定串，供 App/Tunnel 跨进程去重租约比对。
    public static func scheduleSignature(
        plans: [Plan]) -> String {
        plans.map {
            "\($0.identifier)@\(Int($0.fireDate.timeIntervalSince1970))"
        }.sorted().joined(separator: ";")
    }

    private static let signatureKey =
        "orbit.wake-system.scheduleSignature"
    private static let signatureAtKey =
        "orbit.wake-system.scheduleSignatureAt"
    /// 同一签名租约有效期：Tunnel 启动与 App 回前台
    /// 通常相隔数秒；超过则允许重排（同 identifier
    /// 替换，仍不重复），避免用户清掉通知后永不重排。
    public static let scheduleLeaseInterval: TimeInterval = 120

    /// 尝试领取排程租约：同签名且租约未过期返回
    /// false（另一进程刚排过，跳过）；否则记录签名
    /// 并返回 true。纯逻辑部分可测（注入 defaults）。
    public static func claimScheduleLease(
        signature: String, now: Date = Date(),
        defaults: UserDefaults? = UserDefaults(
            suiteName: SharedConfig.appGroup)) -> Bool {
        guard let defaults else { return true }
        let last = defaults.string(forKey: signatureKey)
        let at = defaults.double(forKey: signatureAtKey)
        if last == signature, at > 0,
           now.timeIntervalSince1970 - at
               < scheduleLeaseInterval {
            return false
        }
        defaults.set(signature, forKey: signatureKey)
        defaults.set(now.timeIntervalSince1970,
                     forKey: signatureAtKey)
        return true
    }

    /// 消费已投递的 wake-system 通知：移除之并回传
    /// 脚本名（App 启动/回前台时调用，作为「曾被唤醒
    /// 通知触达」的线索；是否补跑仍以 lastRun 到期
    /// 判定为准，避免通知与补跑双跑）。
    public static func consumeDelivered(
        completion: @escaping ([String]) -> Void) {
        #if canImport(UserNotifications)
        let center = UNUserNotificationCenter.current()
        center.getDeliveredNotifications { delivered in
            let wake = delivered.filter {
                $0.request.identifier.hasPrefix(
                    "orbit.wake-system.")
            }
            if !wake.isEmpty {
                center.removeDeliveredNotifications(
                    withIdentifiers: wake.map(
                        \.request.identifier))
            }
            completion(wake.compactMap {
                $0.request.content.userInfo[
                    "orbitWakeSystemScript"] as? String
            })
        }
        #else
        completion([])
        #endif
    }

    /// 排程：先清掉旧的 orbit.wake-system.* 待投递通知，
    /// 再按计划逐条排（静默：无声音/横幅文案最小化，
    /// userInfo 带脚本名供 App 补跑识别）。返回计划数。
    @discardableResult
    public static func schedule(profile: Profile,
                                after: Date = Date()) -> Int {
        let plans = plans(profile: profile, after: after)
        // 与 Tunnel/App 另一进程的排程去重：同签名租约
        // 内直接跳过（待投递通知已由对方排好）。
        guard claimScheduleLease(
            signature: scheduleSignature(plans: plans),
            now: after) else {
            OrbitLog.debug(.script,
                "wake-system 排程与另一进程相同，跳过去重")
            return plans.count
        }
        #if canImport(UserNotifications)
        let center = UNUserNotificationCenter.current()
        center.getPendingNotificationRequests { requests in
            let stale = requests
                .map(\.identifier)
                .filter { $0.hasPrefix("orbit.wake-system.") }
            if !stale.isEmpty {
                center.removePendingNotificationRequests(
                    withIdentifiers: stale)
            }
            for plan in plans {
                let content = UNMutableNotificationContent()
                content.title = "Orbit"
                content.body = "定时脚本 \(plan.scriptName)"
                content.sound = nil
                content.userInfo = [
                    "orbitWakeSystemScript": plan.scriptName,
                    "orbitWakeSystemFireAt":
                        plan.fireDate.timeIntervalSince1970,
                ]
                let interval = max(
                    1, plan.fireDate.timeIntervalSinceNow)
                let trigger = UNTimeIntervalNotificationTrigger(
                    timeInterval: interval, repeats: false)
                center.add(UNNotificationRequest(
                    identifier: plan.identifier,
                    content: content, trigger: trigger))
            }
        }
        #endif
        if !plans.isEmpty {
            OrbitLog.info(.script,
                "wake-system 已排 \(plans.count) 条唤醒通知："
                + plans.map(\.scriptName).joined(separator: ", "))
        }
        return plans.count
    }
}
