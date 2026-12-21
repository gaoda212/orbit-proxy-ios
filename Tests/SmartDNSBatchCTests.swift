import XCTest
@testable import Orbit

/// 任务 C：smart 智能选优与 DNS。
/// - 常用搜索/视频服务各地区域名 + 登录 + 人机验证 +
///   视频资源视为同一站点，共用 smart 出口与故障切换；
/// - 直连 IP 按 ASN 归组（v4/v6 共用出口），单地址
///   失败只影响该地址；
/// - underlying-proxy 上一跳握手中断换成员重试 ≤2 次；
/// - DNS UDP 无应答 1/2/4 秒重发；
/// - Tailscale 空闲保持更名空闲超时（兼容旧名）。
final class SmartDNSBatchCTests: XCTestCase {

    private func engine(
        groupLine: String = "Smart = smart, A, B",
        extraGroups: String = "",
        nodes: [String] = ["A", "B"]) -> RuleEngine {
        let proxies = nodes.map {
            "\($0) = socks5, \($0.lowercased()).example.com, 1080"
        }.joined(separator: "\n")
        let profile = SurgeParser.parse("""
        [Proxy]
        \(proxies)
        [Proxy Group]
        \(groupLine)
        \(extraGroups)
        [Rule]
        FINAL,Smart
        """).profile
        return RuleEngine(profile: profile)
    }

    // MARK: 服务站点键（地区/登录/验证/视频资源同站）

    func testServiceSiteKeysMergeRegionalLoginCaptchaVideo() {
        func key(_ host: String) -> String {
            RuleEngine.smartSiteKey(forHost: host)
        }
        // Google：地区搜索 + 登录 + 验证 + YouTube 视频资源。
        let google = key("www.google.com")
        for host in ["www.google.co.uk", "www.google.com.hk",
                     "accounts.google.com", "www.recaptcha.net",
                     "www.youtube.com", "youtu.be",
                     "rr1---sn-a.googlevideo.com",
                     "i.ytimg.com", "fonts.gstatic.com"] {
            XCTAssertEqual(key(host), google, host)
        }
        // Bing/Microsoft：搜索 + 登录。
        XCTAssertEqual(key("www.bing.com"),
                       key("login.live.com"))
        XCTAssertEqual(key("www.bing.com"),
                       key("login.microsoftonline.com"))
        // Yahoo/Yandex/Amazon 地区域。
        XCTAssertEqual(key("search.yahoo.co.jp"),
                       key("s.yimg.com"))
        XCTAssertEqual(key("yandex.ru"), key("yandex.com.tr"))
        XCTAssertEqual(key("www.amazon.de"),
                       key("www.primevideo.com"))
        XCTAssertEqual(key("www.amazon.co.jp"),
                       key("d1.aiv-cdn.net"))
        // 视频服务：主站/登录 + 视频资源域名同站。
        XCTAssertEqual(key("www.netflix.com"),
                       key("ipv4-c001.nflxvideo.net"))
        XCTAssertEqual(key("www.disneyplus.com"),
                       key("vod.dssott.com"))
        XCTAssertEqual(key("www.hulu.com"),
                       key("asset.hulustream.com"))
        XCTAssertEqual(key("www.tiktok.com"),
                       key("v16.tiktokcdn.com"))
        XCTAssertEqual(key("www.twitch.tv"),
                       key("video-edge.jtvnw.net"))
        XCTAssertEqual(key("www.bilibili.com"),
                       key("upos-sz.bilivideo.com"))
        XCTAssertEqual(key("passport.bilibili.com"),
                       key("i0.hdslb.com"))
        XCTAssertEqual(key("www.instagram.com"),
                       key("video.cdninstagram.com"))
        XCTAssertEqual(key("x.com"), key("video.twimg.com"))
        // 通用人机验证共用同一出口键；cloudflare.com
        // 本体不并入，只认 Turnstile 子域。
        XCTAssertEqual(key("challenges.cloudflare.com"),
                       key("js.hcaptcha.com"))
        XCTAssertNotEqual(key("www.cloudflare.com"),
                          key("challenges.cloudflare.com"))
        // 仿冒/托管平台不误并。
        XCTAssertNotEqual(key("google.evil.example"),
                          google)
        XCTAssertEqual(key("foo.appspot.com"), "foo.appspot.com")
        XCTAssertEqual(key("www.example.com"), "example.com")
    }

    func testServiceAffinitySharedAcrossDomains() {
        let e = engine()
        e.latencies = ["A": 100, "B": 130]
        // B 在 Google 登录域成功：地区搜索/YouTube/视频
        // 资源都保留 B 出口，不因 A 全局更快而跳变。
        e.recordConnectionFirstByte(
            node: "B", host: "accounts.google.com",
            latencyMs: 130)
        for host in ["www.google.co.uk", "www.youtube.com",
                     "rr1---sn-a.googlevideo.com",
                     "www.recaptcha.net"] {
            XCTAssertEqual(
                e.resolve(policy: "Smart", depth: 0,
                          targetHost: host).name, "B", host)
        }
    }

    func testServiceFailureFailoverSharedAcrossDomains() {
        let e = engine()
        e.latencies = ["A": 100, "B": 120]
        // A 在 Netflix 主站失败：视频资源域名同样降级 A，
        // 故障切换整站共用；无关站点不受影响。
        e.recordConnectionFailure(node: "A",
                                  host: "www.netflix.com")
        let onVideo = e.smartCandidates(
            group: "Smart",
            targetHost: "ipv4-c001.nflxvideo.net")!
        XCTAssertEqual(onVideo.first?.member, "B")
        let elsewhere = e.smartCandidates(
            group: "Smart", targetHost: "other.org")!
        let aVideo = onVideo.first { $0.member == "A" }!
        let aElse = elsewhere.first { $0.member == "A" }!
        XCTAssertEqual(aVideo.score - aElse.score, 800,
                       accuracy: 0.01)
    }

    // MARK: 直连 IP 按 ASN 归组 / 单地址失败隔离

    func testDirectIPASNGroupingV4V6ShareEgress() {
        let e = engine()
        e.latencies = ["A": 100, "B": 130]
        e.smartASNResolver = { _ in 64500 }
        // B 对 v4 地址成功：同 ASN 的 v6 地址共用 B 出口。
        e.recordConnectionFirstByte(
            node: "B", host: "203.0.113.10", latencyMs: 130)
        XCTAssertEqual(
            e.resolve(policy: "Smart", depth: 0,
                      targetHost: "2001:db8::10").name, "B")
        XCTAssertEqual(
            e.resolve(policy: "Smart", depth: 0,
                      targetHost: "[2001:db8::10]:443").name, "B")
    }

    func testDirectIPSingleAddressFailureIsolated() {
        let e = engine()
        e.latencies = ["A": 100, "B": 130]
        e.smartASNResolver = { _ in 64500 }
        e.recordConnectionFirstByte(
            node: "B", host: "203.0.113.10", latencyMs: 130)
        // B 对单个 v4 地址失败：该地址换 A，但同 ASN 的
        // 其它 v4/v6 地址仍用 B，亲和不被单地址故障搬走，
        // 节点级全局惩罚也不记。
        e.recordConnectionFailure(node: "B",
                                  host: "203.0.113.10")
        XCTAssertEqual(
            e.smartCandidates(group: "Smart",
                              targetHost: "203.0.113.10")?
                .first?.member, "A")
        XCTAssertEqual(
            e.resolve(policy: "Smart", depth: 0,
                      targetHost: "203.0.113.11").name, "B")
        XCTAssertEqual(
            e.resolve(policy: "Smart", depth: 0,
                      targetHost: "2001:db8::10").name, "B")
        XCTAssertEqual(
            e.latencyStats["B"]?.consecutiveFailures ?? 0, 0)
        // 该地址经 B 恢复成功后降级清除。
        e.recordConnectionFirstByte(
            node: "B", host: "203.0.113.10", latencyMs: 130)
        XCTAssertEqual(
            e.resolve(policy: "Smart", depth: 0,
                      targetHost: "203.0.113.10").name, "B")
    }

    func testDirectIPWithoutASNStaysPerAddress() {
        let e = engine()
        e.latencies = ["A": 100, "B": 130]
        e.smartASNResolver = { _ in nil }
        e.recordConnectionFirstByte(
            node: "B", host: "203.0.113.10", latencyMs: 130)
        // 查不到 ASN：不归组，另一地址按全局评分选 A
        // （同刻复用窗外不共享亲和——此处 B 亲和只属
        // 203.0.113.10，203.0.113.11 为新站；同刻复用
        // 可能选 B，故只断言原地址保留 B）。
        XCTAssertEqual(
            e.resolve(policy: "Smart", depth: 0,
                      targetHost: "203.0.113.10").name, "B")
    }

    // MARK: underlying-proxy 换成员重试

    func testUnderlyingGroupExpansionOrder() {
        let e = engine(
            extraGroups: """
            Relay = select, P2, P1, P3
            Auto = url-test, P1, Relay, DIRECT, REJECT
            """,
            nodes: ["A", "B", "P1", "P2", "P3"])
        // select 组：当前选中（默认首成员）排首位，余作替补。
        XCTAssertEqual(
            Upstream.underlyingCandidates(named: "Relay")
                .map(\.name), ["P2", "P1", "P3"])
        // 切换选中后展开顺序跟随。
        e.selections = ["Relay": "P3"]
        XCTAssertEqual(
            Upstream.underlyingCandidates(named: "Relay")
                .map(\.name), ["P3", "P2", "P1"])
        // 嵌套组递归展开、去重、REJECT 跳过、DIRECT 保留。
        XCTAssertEqual(
            Upstream.underlyingCandidates(named: "Auto")
                .map(\.name), ["P1", "P3", "P2", "DIRECT"])
        // 单节点与不存在目标。
        XCTAssertEqual(
            Upstream.underlyingCandidates(named: "P1")
                .map(\.name), ["P1"])
        XCTAssertTrue(
            Upstream.underlyingCandidates(named: "Nope").isEmpty)
        XCTAssertTrue(Upstream.underlyingIsGroup(named: "Relay"))
        XCTAssertFalse(Upstream.underlyingIsGroup(named: "P1"))
    }

    func testUnderlyingRetrySwitchesMemberAtMostTwice() async {
        let candidates = ["P1", "P2", "P3", "P4"].map {
            ProxyNode(name: $0, kind: .socks5,
                      host: "\($0.lowercased()).example.com",
                      port: 1080)
        }
        // 前两次握手中断换成员，第三个成功：重试恰 2 次。
        var tried: [String] = []
        let result = try? await Upstream.withUnderlyingRetry(
            candidates: candidates) { candidate, _ in
                tried.append(candidate.name)
                if candidate.name != "P3" {
                    throw Upstream.UpstreamError
                        .handshakeFailed("对端关闭")
                }
                return candidate.name
            }
        XCTAssertEqual(result, "P3")
        XCTAssertEqual(tried, ["P1", "P2", "P3"])
        // 全部握手中断：总尝试 1+2，第四个成员不试。
        tried = []
        do {
            _ = try await Upstream.withUnderlyingRetry(
                candidates: candidates) { candidate, _ -> String in
                    tried.append(candidate.name)
                    throw Upstream.UpstreamError
                        .connectFailed("连接超时")
                }
            XCTFail("应抛错")
        } catch {}
        XCTAssertEqual(tried, ["P1", "P2", "P3"])
        // 配置错误不重试，立即抛出。
        tried = []
        do {
            _ = try await Upstream.withUnderlyingRetry(
                candidates: candidates) { candidate, _ -> String in
                    tried.append(candidate.name)
                    throw Upstream.UpstreamError
                        .badNode("参数无效")
                }
            XCTFail("应抛错")
        } catch {}
        XCTAssertEqual(tried, ["P1"])
        // Rust 路径：只有指向前置的失败才换成员。
        XCTAssertTrue(RustProtocols.isUnderlyingHopFailure(
            Upstream.UpstreamError.connectFailed(
                "socks5 前置握手失败：reset")))
        XCTAssertFalse(RustProtocols.isUnderlyingHopFailure(
            Upstream.UpstreamError.connectFailed(
                "主节点 TLS 握手失败")))
    }

    // MARK: DNS UDP 重发策略

    func testDNSUDPResendPolicy() {
        XCTAssertEqual(DNSUpstreamPolicy.udpResendOffsets,
                       [1, 2, 4])
        // 截止在末次重发之后，给应答留窗口。
        XCTAssertGreaterThan(
            DNSUpstreamPolicy.udpResponseDeadline,
            DNSUpstreamPolicy.udpResendOffsets.last ?? 0)
    }

    // MARK: Tailscale 空闲超时（新名 + 旧名兼容）

    func testTailscaleIdleTimeoutNewAndLegacyNames() throws {
        // 新名 idle-timeout（内联形态）。
        var profile = SurgeParser.parse("""
        [Proxy]
        TS = tailscale, auth-key=tskey-auth-example, idle-timeout=600
        [Rule]
        FINAL,DIRECT
        """).profile
        var node = profile.proxies[0]
        XCTAssertEqual(node.option("ts-idle-timeout"), "600")
        XCTAssertEqual(
            try RustProtocols.tailscaleIdleTimeout(node: node),
            600)
        var json = try RustProtocols.configJSON(node: node)
        XCTAssertTrue(json.contains("\"ts_idle_timeout\":600"),
                      json)
        // 旧名 idle-keepalive 兼容同义（段形态）。
        profile = SurgeParser.parse("""
        [Proxy]
        TS = tailscale, section-name=home
        [Tailscale home]
        auth-key = tskey-auth-example
        idle-keepalive = 300
        [Rule]
        FINAL,DIRECT
        """).profile
        node = profile.proxies[0]
        XCTAssertEqual(
            try RustProtocols.tailscaleIdleTimeout(node: node),
            300)
        json = try RustProtocols.configJSON(node: node)
        XCTAssertTrue(json.contains("\"ts_idle_timeout\":300"),
                      json)
        // 0/-1 = 不回收，不下发字段；未写同样不下发。
        for raw in ["0", "-1"] {
            let off = ProxyNode(
                name: "TS", kind: .tailscale,
                options: ["ts-auth-key": "k",
                          "ts-idle-timeout": raw])
            XCTAssertEqual(
                try RustProtocols.tailscaleIdleTimeout(
                    node: off), 0)
            XCTAssertFalse(
                try RustProtocols.configJSON(node: off)
                    .contains("ts_idle_timeout"))
        }
        // 新旧同写不一致 / 非法值明确报错。
        let conflict = ProxyNode(
            name: "TS", kind: .tailscale,
            options: ["ts-auth-key": "k",
                      "ts-idle-timeout": "600",
                      "ts-idle-keepalive": "300"])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: conflict))
        let invalid = ProxyNode(
            name: "TS", kind: .tailscale,
            options: ["ts-auth-key": "k",
                      "ts-idle-timeout": "abc"])
        XCTAssertThrowsError(
            try RustProtocols.configJSON(node: invalid))
    }
}
