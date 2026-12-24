import XCTest
@testable import Orbit

/// 配置文件格式口径：原生 xxx.conf、模块 xxx.sgmodule、
/// Clash YAML / sing-box JSON 只作导入转换。
final class ProfileFileFormatTests: XCTestCase {

    func testNativeFileNaming() {
        XCTAssertEqual(
            ProfileFileFormat.fileName(forProfileName: "家里"),
            "家里.conf")
        // 显示名已带扩展名不重复叠加。
        XCTAssertEqual(
            ProfileFileFormat.fileName(forProfileName: "家里.conf"),
            "家里.conf")
        XCTAssertEqual(
            ProfileFileFormat.fileName(forProfileName: "a/b:c"),
            "a-b-c.conf")
        XCTAssertEqual(
            ProfileFileFormat.fileName(forProfileName: "  "),
            "未命名配置.conf")
        XCTAssertEqual(
            ProfileFileFormat.moduleFileName(forModuleName: "去广告"),
            "去广告.sgmodule")
        XCTAssertEqual(
            StoredProfile(name: "默认配置", text: "").fileName,
            "默认配置.conf")
    }

    func testBaseNameStripsKnownExtensions() {
        XCTAssertEqual(ProfileFileFormat.baseName(from: "x.conf"), "x")
        XCTAssertEqual(ProfileFileFormat.baseName(from: "x.yaml"), "x")
        XCTAssertEqual(ProfileFileFormat.baseName(from: "x.json"), "x")
        XCTAssertEqual(
            ProfileFileFormat.baseName(from: "x.sgmodule"), "x")
        // 未知扩展名保留（v1.2 不是格式后缀）。
        XCTAssertEqual(ProfileFileFormat.baseName(from: "v1.2"), "v1.2")
        XCTAssertEqual(AppState.sanitizedProfileName("家里.conf"), "家里")
    }

    func testClashYAMLConvertsToSectionText() {
        let yaml = """
        proxies:
          - name: HK-SS
            type: ss
            server: hk.example.com
            port: 8388
            cipher: aes-256-gcm
            password: secret
        """
        let native = AppState.nativeProfileText(
            fromImportedText: yaml, fileName: "clash.yaml")
        XCTAssertNotNil(native)
        XCTAssertTrue(native?.text.contains("[Proxy]") ?? false)
        XCTAssertTrue(native?.text.contains("HK-SS") ?? false)
        XCTAssertNotNil(native?.note)
        // 文件转换没有订阅链接，不写空 policy-path。
        XCTAssertFalse(native?.text.contains("policy-path=") ?? true)
    }

    func testSingBoxJSONConvertsToSectionText() {
        let json = """
        {"outbounds":[{"type":"trojan","tag":"T",
        "server":"a.example.com","server_port":443,
        "password":"secret","tls":{"enabled":true,
        "server_name":"a.example.com"}}]}
        """
        let native = AppState.nativeProfileText(
            fromImportedText: json, fileName: "sing-box.json")
        XCTAssertTrue(native?.text.contains("[Proxy]") ?? false)
        XCTAssertNotNil(native?.note)
    }

    func testSectionProfilePassesThroughUnchanged() {
        let conf = "[Proxy]\nHK = socks5, hk.example.com, 1080\n"
        let native = AppState.nativeProfileText(
            fromImportedText: conf, fileName: "家里.conf")
        XCTAssertEqual(native?.text, conf)
        XCTAssertNil(native?.note)
    }

    func testUnconvertibleForeignFileRejected() {
        XCTAssertNil(AppState.nativeProfileText(
            fromImportedText: "not: [valid", fileName: "x.yaml"))
        XCTAssertNil(AppState.nativeProfileText(
            fromImportedText: "{\"foo\":1}", fileName: "x.json"))
    }

    func testPendingImportDecodesLegacyQueue() throws {
        // 旧队列无 fileName 字段、新 kind 不影响旧条目解码。
        let legacy = """
        [{"id":"1","kind":"profileText","payload":"[Rule]",
          "createdAt":1}]
        """
        let items = try JSONDecoder().decode(
            [PendingImport].self, from: Data(legacy.utf8))
        XCTAssertEqual(items.first?.kind, .profileText)
        XCTAssertNil(items.first?.fileName)
    }
}
