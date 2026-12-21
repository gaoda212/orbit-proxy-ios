import XCTest
@testable import Orbit

/// Reka 审计 A：中文导入不闪退、配置损坏恢复、
/// 内存上限。120Hz 为 project.yml Info.plist 键，
/// 无运行时代码可测（CADisableMinimumFrameDurationOnPhone）。
final class RekaAuditATests: XCTestCase {

// MARK: - 中文节点名 / URI percent

func testChineseFragmentPercentRawAndInvalid() {
let encoded = NodeURI.parse(
"trojan://pass@hk.example.com:443"
+ "#%E6%B8%AF%E5%8F%A3%2001")
XCTAssertEqual(encoded?.name, "港口 01")

let plus = NodeURI.parse(
"trojan://pass@hk.example.com:443#香港+02")
XCTAssertEqual(plus?.name, "香港 02")

// 非法 percent 保留字面，不整串回退、不闪退。
let invalid = NodeURI.parse(
"trojan://pass@hk.example.com:443#香港%ZZ")
XCTAssertEqual(invalid?.name, "香港%ZZ")

// 截断 UTF-8 percent：解出替换字符而非 %XX 原文。
let truncated = NodeURI.parse(
"trojan://pass@hk.example.com:443#%E6%B8")
XCTAssertNotNil(truncated)
XCTAssertFalse(truncated?.name.contains("%E6")?? true)

// 含逗号/等号的中文名净化为全角，引用不切段。
XCTAssertEqual(
NodeURI.parse(
"trojan://pass@hk.example.com:443#香港,01")?.name,
"香港，01")
XCTAssertEqual(
NodeURI.parse(
"trojan://pass@hk.example.com:443#香港=01")?.name,
"香港＝01")
}

func testFullwidthURI() {
let node = NodeURI.parse(
"trojan：／／pass@hk.example.com：443"
+ "？sni＝hk.example.com＆allowInsecure＝1＃香港节点")
XCTAssertEqual(node?.name, "香港节点")
XCTAssertEqual(node?.host, "hk.example.com")
XCTAssertEqual(node?.port, 443)
XCTAssertEqual(node?.options["sni"], "hk.example.com")
XCTAssertEqual(node?.options["skip-cert-verify"], "true")

let ss = NodeURI.parse(
"ss://aes-256-gcm:pass@example。com:８３８８#香港")
XCTAssertEqual(ss?.host, "example.com")
XCTAssertEqual(ss?.port, 8388)
XCTAssertEqual(ss?.name, "香港")
}

func testVMessChineseNameSanitized() throws {
let json: [String: Any] = [
"v": "2", "ps": "香港,01", "add": "hk.example.com",
"port": "443", "id": "11111111-2222-3333-4444-555555555555",
"aid": "0", "scy": "auto", "net": "tcp", "type": "none",
"host": "", "path": "", "tls": "", "sni": "",
]
let data = try JSONSerialization.data(withJSONObject: json)
let node = NodeURI.parse(
"vmess://" + data.base64EncodedString())
XCTAssertEqual(node?.name, "香港，01")
XCTAssertEqual(node?.host, "hk.example.com")
}

// MARK: - 订阅文本导入

func testSubscriptionInlineURIsAndFullwidthSurgeLine() {
let inline = NodeURI.parseSubscription(text:
"trojan://pass@a.example.com:443#香港，"
+ "trojan://pass@b.example.com:443#日本 "
+ "trojan://pass@c.example.com:443#新加坡")
XCTAssertEqual(inline.map(\.name),
["香港", "日本", "新加坡"])

let surgeLine = NodeURI.parseSubscription(text:
"香港 ＝ ss，hk.example.com，8388，"
+ "encrypt-method＝aes-256-gcm，password＝pass")
XCTAssertEqual(surgeLine.count, 1)
XCTAssertEqual(surgeLine.first?.name, "香港")
XCTAssertEqual(surgeLine.first?.port, 8388)

// 整段 base64 的全角填充符。
let encoded = Data(
"trojan://pass@a.example.com:443#香港".utf8)
.base64EncodedString()
.replacingOccurrences(of: "=", with: "＝")
XCTAssertEqual(
NodeURI.parseSubscription(text: encoded).count, 1)
}

func testMakeProfileTextChineseNamesRoundTrip() {
let nodes = NodeURI.parseSubscription(text: """
trojan://pass@hk.example.com:443#香港,01
trojan://pass@jp.example.com:443#日本=02
""")
XCTAssertEqual(nodes.map(\.name), ["香港，01", "日本＝02"])
let url = "https://example.com/sub?token=a,b&name=香港"
let text = SubscriptionImport.makeProfileText(
nodes: nodes, subscriptionURL: url)
let result = SurgeParser.parse(text)
XCTAssertFalse(result.hasErrors, "\(result.issues)")
XCTAssertEqual(
result.profile.group(named: "Subscription")?.members,
["香港，01", "日本＝02", "DIRECT"])
XCTAssertEqual(
result.profile.group(named: "Subscription")?.policyPath,
url)
XCTAssertEqual(result.profile.proxies.count, 2)
}

func testSurgeLinePasswordCommaQuoteRoundTrip() {
let node = ProxyNode(
name: "香港,01", kind:.ss, host: "hk.example.com",
port: 8388, username: "u,ser",
password: "p,a\"ss",
options: ["encrypt-method": "aes-256-gcm",
"note": "a,b"])
let line = SubscriptionImport.surgeLine(for: node)
let result = SurgeParser.parse(
"[Proxy]\n" + line + "\n[Rule]\nFINAL,DIRECT\n")
let parsed = result.profile.proxies.first
XCTAssertEqual(parsed?.name, "香港，01")
XCTAssertEqual(parsed?.username, "u,ser")
XCTAssertEqual(parsed?.password, "p,a\"ss")
XCTAssertEqual(parsed?.options["note"], "a,b")
}

// MARK: - 全角标点配置

func testFullwidthSurgeConfig() {
let text = """

香港 ＝ ss，hk.example.com，８３８８，encrypt-method＝aes-256-gcm，password＝pass
日本 = trojan, jp.example.com, 443, password=pass

Proxy ＝ select，香港，日本，DIRECT

DOMAIN-SUFFIX，google.com，Proxy
FINAL，Proxy
"""
let result = SurgeParser.parse(text)
XCTAssertFalse(result.hasErrors, "\(result.issues)")
XCTAssertEqual(result.profile.proxies.count, 2)
XCTAssertEqual(
result.profile.proxy(named: "香港")?.port, 8388)
XCTAssertEqual(
result.profile.group(named: "Proxy")?.members,
["香港", "日本", "DIRECT"])
XCTAssertEqual(result.profile.rules.first?.policy, "Proxy")
XCTAssertEqual(result.profile.rules.last?.policy, "Proxy")
}

func testMixedFullwidthStructuralCommas() {
let text = """
[Proxy]
香港 = ss，hk.example.com, 8388, encrypt-method=aes-256-gcm, password=pass
[Proxy Group]
Proxy = select, 香港, DIRECT
[Rule]
DOMAIN-SUFFIX,google.com，Proxy
FINAL,Proxy
"""
let result = SurgeParser.parse(text)
XCTAssertFalse(result.hasErrors, "\(result.issues)")
XCTAssertEqual(result.profile.proxies.count, 1)
XCTAssertEqual(result.profile.rules.first?.policy, "Proxy")
}

func testCommaEqualsNameConfigRepair() {
let text = """
[Proxy]
香港,01 = trojan, hk.example.com, 443, password=pass
日本＝02 = trojan, jp.example.com, 443, password=pass
[Proxy Group]
Proxy = select, 香港, 01, 日本=02, DIRECT
[Rule]
FINAL,香港,01
"""
let result = SurgeParser.parse(text)
XCTAssertFalse(result.hasErrors, "\(result.issues)")
XCTAssertNotNil(result.profile.proxy(named: "香港，01"))
XCTAssertNotNil(result.profile.proxy(named: "日本＝02"))
let members = result.profile.group(named: "Proxy")?.members
XCTAssertTrue(members?.contains("香港，01")?? false)
XCTAssertTrue(members?.contains("日本＝02")?? false)
XCTAssertTrue(members?.contains("DIRECT")?? false)
XCTAssertEqual(result.profile.rules.last?.policy, "香港，01")
}

// MARK: - 配置损坏抢救

func testSalvageDecodeArrayKeepsGoodElements() throws {
let module = InstalledModule(
name: "测试模块", text: "[General]\nloglevel = notify")
let valid = try JSONEncoder().encode([module])
var text = String(decoding: valid, as: UTF8.self)
text.removeLast() // 去掉]
text += ",{\"id\":123},\"junk\"]"
let salvaged = SharedConfig.salvageDecodeArray(
InstalledModule.self, from: Data(text.utf8))
XCTAssertEqual(salvaged.values.count, 1)
XCTAssertEqual(salvaged.values.first?.name, "测试模块")
XCTAssertEqual(salvaged.dropped, 2)
XCTAssertFalse(salvaged.topLevelCorrupt)

let corrupt = SharedConfig.salvageDecodeArray(
InstalledModule.self, from: Data("not json".utf8))
XCTAssertTrue(corrupt.topLevelCorrupt)
XCTAssertTrue(corrupt.values.isEmpty)
}

func testSalvageProfileLibraryKeepsGoodProfiles() throws {
let library = ProfileLibrary(
singleName: "我的配置", text: SampleProfile.text)
let encoded = try JSONEncoder().encode(library)
var dict = try XCTUnwrap(
JSONSerialization.jsonObject(with: encoded)
as? [String: Any])
var profiles = try XCTUnwrap(
dict["profiles"] as? [Any])
profiles.append(["id": 123, "name": "坏配置"])
dict["profiles"] = profiles
let data = try JSONSerialization.data(
withJSONObject: dict)
let salvaged = SharedConfig.decodeProfileLibrarySalvaging(
data: data)
XCTAssertFalse(salvaged.corrupt)
XCTAssertEqual(salvaged.dropped, 1)
XCTAssertEqual(salvaged.library?.profiles.count, 1)
XCTAssertEqual(
salvaged.library?.active?.name, "我的配置")

let corrupt = SharedConfig.decodeProfileLibrarySalvaging(
data: Data("{\"profiles\":".utf8))
XCTAssertTrue(corrupt.corrupt)
XCTAssertNil(corrupt.library)
}

func testUsableProfileText() {
XCTAssertTrue(
SharedConfig.isUsableProfileText(SampleProfile.text))
XCTAssertTrue(SharedConfig.isUsableProfileText(
"\n香港 = direct\n"))
XCTAssertFalse(SharedConfig.isUsableProfileText(""))
XCTAssertFalse(
SharedConfig.isUsableProfileText(" \n "))
XCTAssertFalse(
SharedConfig.isUsableProfileText("这不是配置"))
XCTAssertFalse(SharedConfig.isUsableProfileText(
String(repeating: "\u{FFFD}", count: 100)))
}

// MARK: - 内存上限

func testCappedSnapshots() {
let many = (0..<40).map { index in
ProfileSnapshot(
profileID: "p1",
createdAt: Date(timeIntervalSince1970:
Double(index)),
label: "s\(index)", text: SampleProfile.text)
}
XCTAssertEqual(
SharedConfig.cappedSnapshots(many).count, 30)

let acrossProfiles = (0..<400).map { index in
ProfileSnapshot(
profileID: "p\(index % 20)",
createdAt: Date(timeIntervalSince1970:
Double(index)),
label: "s\(index)", text: "[Rule]\nFINAL,DIRECT")
}
XCTAssertLessThanOrEqual(
SharedConfig.cappedSnapshots(acrossProfiles).count,
300)
}

func testDeduplicatedReservedNamesAndNodeCap() {
let nodes = [
ProxyNode(name: "DIRECT", kind:.direct),
ProxyNode(name: "direct", kind:.direct),
ProxyNode(name: "香港,01", kind:.direct),
]
let deduped = NodeURI.deduplicated(nodes)
XCTAssertFalse(deduped.contains { $0.name == "DIRECT"})
XCTAssertFalse(deduped.contains { $0.name == "direct"})
XCTAssertEqual(deduped.last?.name, "香港，01")

let huge = (0...10_000).map {
ProxyNode(name: "节点\($0)", kind:.direct)
}
XCTAssertEqual(NodeURI.deduplicated(huge).count, 10_000)
}

func testDeepGroupChainDoesNotCrash() {
var lines = ["[Proxy]", "HK = direct", "[Proxy Group]"]
for index in 0..<2_000 {
let next = index + 1 < 2_000
? "G\(index + 1)": "HK"
lines.append("G\(index) = select, \(next)")
}
lines += ["[Rule]", "FINAL,G0"]
let result = SurgeParser.parse(
lines.joined(separator: "\n"))
XCTAssertEqual(result.profile.groups.count, 2_000)
XCTAssertFalse(result.hasErrors, "\(result.issues)")
}

func testIssuesCapped() {
let text = (0..<600)
.map { "损坏行 \($0)"}
.joined(separator: "\n")
let result = SurgeParser.parse(text)
XCTAssertLessThanOrEqual(result.issues.count, 501)
XCTAssertTrue(result.issues.contains {
$0.message.contains("已省略")
})
}

// MARK: - AppState 辅助

@MainActor
func testAppStateNameURLAndTrafficCap() {
XCTAssertEqual(
AppState.sanitizedProfileName(" 我的\n配置\t01 "),
"我的 配置 01")
XCTAssertEqual(
AppState.sanitizedProfileName(" \n "),
"未命名配置")
XCTAssertEqual(
AppState.normalizedImportURLString(
"https：／／example.com/订阅？token＝a b＆x＝香港"),
"https://example.com/%E8%AE%A2%E9%98%85"
+ "?token=a%20b&x=%E9%A6%99%E6%B8%AF")

let traffic = TrafficState()
let records = (0..<600).map { index in
TrafficRecord(
host: "h\(index).example.com", port: 443,
rule: "FINAL,Proxy", policy: "DIRECT")
}
traffic.apply(records: records, totals: (0, 0))
XCTAssertEqual(traffic.records.count, 500)
}
}
