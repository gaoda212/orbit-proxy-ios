import XCTest
@testable import SurgeClone

/// 多配置切换与 .sgmodule 模块导入。
final class ProfileModuleTests: XCTestCase {

    func testProfileLibraryLifecycle() {
        var library = ProfileLibrary(singleName: "A", text: "[Rule]\nFINAL,DIRECT")
        let b = library.add(name: "B", text: "[Rule]\nFINAL,REJECT")
        XCTAssertEqual(library.active?.name, "B")
        XCTAssertEqual(library.active?.id, b.id)
        let copy = library.duplicate(id: b.id)
        XCTAssertEqual(copy?.name, "B 副本")
        library.rename(id: b.id, to: "B2")
        XCTAssertEqual(library.active?.name, "B2")
        library.updateActiveText("[Rule]\nFINAL,DIRECT")
        XCTAssertEqual(library.active?.text, "[Rule]\nFINAL,DIRECT")
        XCTAssertTrue(library.delete(id: b.id))
        XCTAssertNotEqual(library.activeID, b.id)
        // 删到只剩一份后拒绝再删。
        while library.profiles.count > 1 {
            XCTAssertTrue(library.delete(id: library.profiles[0].id))
        }
        XCTAssertFalse(library.delete(id: library.profiles[0].id))
    }

    func testProfileLibraryDuplicateNames() {
        var library = ProfileLibrary(singleName: "A", text: "x")
        library.add(name: "A", text: "y", activate: false)
        XCTAssertEqual(library.profiles.map(\.name), ["A", "A 2"])
    }

    func testModuleImportMerge() {
        let profile = """
        [General]
        dns-server = 8.8.8.8
        always-real-ip = *.old.com

        [Proxy]
        HK = socks5, hk.example.com, 1080

        [Rule]
        FINAL,HK

        [MITM]
        enable = true
        hostname = *.example.com
        """
        let module = """
        #!name=Test Module
        #!desc=Demo
        #!arguments=host:ads.example.com,policy:REJECT

        [Rule]
        DOMAIN-SUFFIX,{{{host}}},{{{policy}}}

        [Map Local]
        ^https://{{{host}}}/ad data-type=tiny-gif

        [General]
        always-real-ip = %APPEND% *.new.com

        [MITM]
        hostname = %APPEND% {{{host}}}
        ca-p12 = should-not-apply

        [Proxy]
        Evil = socks5, evil.example.com, 1080
        """
        let result = ModuleImporter.importModule(module, into: profile)
        XCTAssertEqual(result.metadata.name, "Test Module")
        XCTAssertTrue(result.profileText.contains(
            "DOMAIN-SUFFIX,ads.example.com,REJECT"))
        // 模块规则插入 [Rule] 顶部，先于 FINAL。
        let ruleIndex = result.profileText.range(
            of: "DOMAIN-SUFFIX,ads.example.com")!.lowerBound
        let finalIndex = result.profileText.range(of: "FINAL,HK")!.lowerBound
        XCTAssertTrue(ruleIndex < finalIndex)
        XCTAssertTrue(result.profileText.contains("[Map Local]"))
        XCTAssertTrue(result.profileText.contains(
            "always-real-ip = *.old.com, *.new.com"))
        XCTAssertTrue(result.profileText.contains(
            "hostname = *.example.com, ads.example.com"))
        XCTAssertFalse(result.profileText.contains("should-not-apply"))
        XCTAssertFalse(result.profileText.contains("Evil"))
        XCTAssertTrue(result.warnings.contains { $0.contains("ca-p12") })
        XCTAssertTrue(result.warnings.contains { $0.contains("proxy") })
        // 合并后仍可解析。
        let parsed = SurgeParser.parse(result.profileText)
        XCTAssertEqual(parsed.profile.mapLocals.count, 1)
        XCTAssertTrue(parsed.profile.rules.contains {
            $0.type == "DOMAIN-SUFFIX" && $0.policy == "REJECT"
        })
    }

    func testModuleArgumentOverrideAndUndeclared() {
        let module = """
        #!name=M
        #!arguments=host:default.com
        [Rule]
        DOMAIN,{{{host}}},REJECT
        DOMAIN,{{{missing}}},REJECT
        """
        let result = ModuleImporter.importModule(
            module, into: "[Rule]\nFINAL,DIRECT",
            arguments: ["host": "custom.com"])
        XCTAssertTrue(result.profileText.contains("DOMAIN,custom.com,REJECT"))
        XCTAssertTrue(result.warnings.contains { $0.contains("未声明") })
    }
}
