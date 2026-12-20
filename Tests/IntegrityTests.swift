import XCTest
import CryptoKit
@testable import Orbit

/// 防破解 / 完整性校验测试：白名单判定、HMAC、
/// AES-GCM 落盘格式、代码签名目录解析。
/// 原则与实现一致：未配置不拦截、未知不限制、
/// 只有已配置且确认不匹配/被篡改才限制导入。
final class IntegrityVerdictTests: XCTestCase {

    private func identity(
        teamID: String? = "ABCDE12345",
        mainBundleID: String = "com.example.orbit",
        signingIdentifier: String? = "com.example.orbit",
        provisioningTeamID: String? = nil
    ) -> IntegrityGuard.SigningIdentity {
        IntegrityGuard.SigningIdentity(
            bundleID: mainBundleID,
            mainBundleID: mainBundleID,
            teamID: teamID,
            signingIdentifier: signingIdentifier,
            identitySource: "测试",
            hasProvisioningProfile: provisioningTeamID != nil,
            provisioningTeamID: provisioningTeamID)
    }

    func testUnconfiguredNeverRestricts() {
        let verdict = IntegrityGuard.verdict(
            identity: identity(),
            allowlist: IntegrityGuard.Allowlist(),
            tampered: false)
        XCTAssertEqual(verdict, .unconfigured)
        XCTAssertFalse(verdict.restrictsSensitiveFeatures)
    }

    func testMatchIsCaseInsensitive() {
        let verdict = IntegrityGuard.verdict(
            identity: identity(),
            allowlist: IntegrityGuard.Allowlist(
                teamIDs: ["abcde12345"],
                bundleIDs: ["COM.EXAMPLE.ORBIT"]),
            tampered: false)
        XCTAssertEqual(verdict, .match)
        XCTAssertFalse(verdict.restrictsSensitiveFeatures)
    }

    func testTeamMismatchRestrictsOnDevice() {
        let verdict = IntegrityGuard.verdict(
            identity: identity(teamID: "ZZZZZ99999"),
            allowlist: IntegrityGuard.Allowlist(
                teamIDs: ["ABCDE12345"]),
            tampered: false)
        #if targetEnvironment(simulator)
        // 模拟器不执行限制（开发调试不误伤）。
        XCTAssertFalse(verdict.restrictsSensitiveFeatures)
        #else
        XCTAssertTrue(verdict.restrictsSensitiveFeatures)
        #endif
        XCTAssertTrue(verdict.reasons.contains {
            $0.contains("ZZZZZ99999")
        })
    }

    func testBundleMismatchReported() {
        let verdict = IntegrityGuard.verdict(
            identity: identity(
                mainBundleID: "com.evil.orbit"),
            allowlist: IntegrityGuard.Allowlist(
                bundleIDs: ["com.example.orbit"]),
            tampered: false)
        XCTAssertTrue(verdict.reasons.contains {
            $0.contains("com.evil.orbit")
        })
    }

    func testUnknownTeamIsUnverifiableNotMismatch() {
        // 解析失败 = 未知，只警告不限制（防误伤自签）。
        let verdict = IntegrityGuard.verdict(
            identity: identity(teamID: nil),
            allowlist: IntegrityGuard.Allowlist(
                teamIDs: ["ABCDE12345"]),
            tampered: false)
        guard case .unverifiable = verdict else {
            return XCTFail("应为 unverifiable，实际 \(verdict)")
        }
        XCTAssertFalse(verdict.restrictsSensitiveFeatures)
    }

    func testUnsignedBuildAgainstAllowlistReported() {
        // 已确认无 Team（ad-hoc/未签名）与未知不同。
        let verdict = IntegrityGuard.verdict(
            identity: identity(teamID: ""),
            allowlist: IntegrityGuard.Allowlist(
                teamIDs: ["ABCDE12345"]),
            tampered: false)
        XCTAssertTrue(verdict.reasons.contains {
            $0.contains("无 Team ID")
        })
    }

    func testTamperedAllowlistRestricts() {
        let verdict = IntegrityGuard.verdict(
            identity: identity(),
            allowlist: IntegrityGuard.Allowlist(),
            tampered: true)
        XCTAssertEqual(verdict, .allowlistTampered)
        XCTAssertTrue(verdict.restrictsSensitiveFeatures)
    }

    func testNormalizedTrimsUppercasesDedupes() {
        let list = IntegrityGuard.normalized(
            IntegrityGuard.Allowlist(
                teamIDs: [" abcde12345 ", "ABCDE12345", ""],
                bundleIDs: ["com.example.orbit",
                            "COM.EXAMPLE.ORBIT"],
                denyDebuggerAttach: true))
        XCTAssertEqual(list.teamIDs, ["ABCDE12345"])
        XCTAssertEqual(list.bundleIDs, ["com.example.orbit"])
        XCTAssertTrue(list.denyDebuggerAttach)
    }

    func testAllowlistDecodesLegacyJSONMissingFields() throws {
        // denyDebuggerAttach 引入前的存量 JSON 不能
        // 解码失败被误判为篡改。
        let legacy = Data(
            #"{"teamIDs":["ABCDE12345"]}"#.utf8)
        let list = try JSONDecoder().decode(
            IntegrityGuard.Allowlist.self, from: legacy)
        XCTAssertEqual(list.teamIDs, ["ABCDE12345"])
        XCTAssertEqual(list.bundleIDs, [])
        XCTAssertFalse(list.denyDebuggerAttach)
    }

    func testEnvironmentWarningsOnlyWarn() {
        let report = IntegrityGuard.Report(
            identity: identity(
                signingIdentifier: "com.other.app",
                provisioningTeamID: "FFFFF00000"),
            allowlist: IntegrityGuard.Allowlist(),
            verdict: .unconfigured,
            debuggerAttached: true,
            injectedLibraries: ["/var/jb/libevil.dylib"],
            jailbreakIndicators: ["/var/jb"])
        let warnings = report.environmentWarnings
        XCTAssertEqual(warnings.count, 5)
        XCTAssertTrue(warnings.contains {
            $0.contains("签名标识")
        })
        XCTAssertTrue(warnings.contains {
            $0.contains("描述文件 Team ID")
        })
        // 环境警告永不限制功能。
        XCTAssertFalse(
            report.verdict.restrictsSensitiveFeatures)
    }
}

final class OrbitSecureStoreTests: XCTestCase {

    private let key = SymmetricKey(size: .bits256)

    func testSealOpenRoundTrip() {
        let plain = Data("password=hunter2".utf8)
        let sealed = OrbitSecureStore.seal(plain, key: key)
        XCTAssertNotNil(sealed)
        XCTAssertTrue(OrbitSecureStore.isSealed(sealed!))
        XCTAssertNotEqual(sealed, plain)
        XCTAssertEqual(
            OrbitSecureStore.openSealed(sealed!, key: key),
            plain)
    }

    func testTamperedCiphertextFailsToOpen() {
        var sealed = OrbitSecureStore.seal(
            Data("secret".utf8), key: key)!
        sealed[sealed.count - 1] ^= 0xFF
        XCTAssertNil(
            OrbitSecureStore.openSealed(sealed, key: key))
    }

    func testWrongKeyFailsToOpen() {
        let sealed = OrbitSecureStore.seal(
            Data("secret".utf8), key: key)!
        XCTAssertNil(OrbitSecureStore.openSealed(
            sealed, key: SymmetricKey(size: .bits256)))
    }

    func testPlaintextIsNotSealed() {
        XCTAssertFalse(OrbitSecureStore.isSealed(
            Data("{\"teamIDs\":[]}".utf8)))
        XCTAssertNil(OrbitSecureStore.openSealed(
            Data("plain".utf8), key: key))
    }

    func testAllowlistHMACDomainSeparatedAndLegacy() {
        let data = Data("allowlist-json".utf8)
        let mac = OrbitSecureStore.hmac(data, key: key)
        XCTAssertTrue(OrbitSecureStore.verifyHMAC(
            data, mac: mac, key: key))
        XCTAssertFalse(OrbitSecureStore.verifyHMAC(
            Data("forged".utf8), mac: mac, key: key))
        // 域分离引入前的旧 HMAC（无前缀）仍可验证，
        // 存量白名单不误判篡改。
        let legacyMac = Data(
            HMAC<SHA256>.authenticationCode(
                for: data, using: key))
        XCTAssertNotEqual(mac, legacyMac)
        XCTAssertTrue(OrbitSecureStore.verifyHMAC(
            data, mac: legacyMac, key: key))
    }
}

final class CodeDirectoryParseTests: XCTestCase {

    /// 合成 thin arm64 Mach-O：LC_CODE_SIGNATURE ->
    /// SuperBlob -> CodeDirectory（ident/team 字符串）。
    private func syntheticMachO(
        identifier: String = "com.example.orbit",
        team: String = "ABCDE12345"
    ) -> Data {
        let cdHeader = 88
        let identOffset = cdHeader
        let teamOffset = identOffset
            + identifier.utf8.count + 1
        let cdLength = teamOffset + team.utf8.count + 1
        let superBlobOffset = 48
        let cdOffset = superBlobOffset + 20
        var bytes = [UInt8](
            repeating: 0, count: cdOffset + cdLength)
        func putLE(_ value: UInt32, at offset: Int) {
            for i in 0..<4 {
                bytes[offset + i] = UInt8(
                    (value >> UInt32(i * 8)) & 0xFF)
            }
        }
        func putBE(_ value: UInt32, at offset: Int) {
            for i in 0..<4 {
                bytes[offset + i] = UInt8(
                    (value >> UInt32((3 - i) * 8)) & 0xFF)
            }
        }
        func putString(_ string: String, at offset: Int) {
            for (i, byte) in string.utf8.enumerated() {
                bytes[offset + i] = byte
            }
        }
        putLE(0xFEED_FACF, at: 0)          // MH_MAGIC_64
        putLE(0x0100_000C, at: 4)          // CPU_TYPE_ARM64
        putLE(1, at: 16)                   // ncmds
        putLE(16, at: 20)                  // sizeofcmds
        putLE(0x1D, at: 32)                // LC_CODE_SIGNATURE
        putLE(16, at: 36)                  // cmdsize
        putLE(UInt32(superBlobOffset), at: 40)
        putLE(UInt32(20 + cdLength), at: 44)
        putBE(0xFADE_0CC0, at: superBlobOffset)
        putBE(UInt32(20 + cdLength), at: superBlobOffset + 4)
        putBE(1, at: superBlobOffset + 8)  // blob count
        putBE(0, at: superBlobOffset + 12) // CSSLOT_CODEDIRECTORY
        putBE(20, at: superBlobOffset + 16)
        putBE(0xFADE_0C02, at: cdOffset)
        putBE(UInt32(cdLength), at: cdOffset + 4)
        putBE(0x2_0400, at: cdOffset + 8)  // version
        putBE(UInt32(identOffset), at: cdOffset + 20)
        putBE(UInt32(teamOffset), at: cdOffset + 48)
        putString(identifier, at: cdOffset + identOffset)
        putString(team, at: cdOffset + teamOffset)
        return Data(bytes)
    }

    func testParseTeamAndIdentifier() {
        let info = IntegrityGuard.parseCodeDirectory(
            data: syntheticMachO())
        XCTAssertTrue(info.parsed)
        XCTAssertEqual(info.teamID, "ABCDE12345")
        XCTAssertEqual(info.identifier, "com.example.orbit")
    }

    func testParseFatBinaryArm64Slice() {
        let thin = syntheticMachO()
        var fat = [UInt8](repeating: 0, count: 28)
        func putBE(_ value: UInt32, at offset: Int) {
            for i in 0..<4 {
                fat[offset + i] = UInt8(
                    (value >> UInt32((3 - i) * 8)) & 0xFF)
            }
        }
        putBE(0xCAFE_BABE, at: 0)
        putBE(1, at: 4)                   // arch count
        putBE(0x0100_000C, at: 8)         // CPU_TYPE_ARM64
        putBE(28, at: 16)                 // slice offset
        putBE(UInt32(thin.count), at: 20) // slice size
        let info = IntegrityGuard.parseCodeDirectory(
            data: Data(fat) + thin)
        XCTAssertTrue(info.parsed)
        XCTAssertEqual(info.teamID, "ABCDE12345")
    }

    func testGarbageAndTruncatedAreUnknownNotCrash() {
        XCTAssertFalse(IntegrityGuard.parseCodeDirectory(
            data: Data()).parsed)
        XCTAssertFalse(IntegrityGuard.parseCodeDirectory(
            data: Data(repeating: 0xFF, count: 256)).parsed)
        let truncated = syntheticMachO().prefix(60)
        XCTAssertFalse(IntegrityGuard.parseCodeDirectory(
            data: Data(truncated)).parsed)
    }

    func testExtractProvisioningPlist() {
        let xml = """
        <?xml version="1.0" encoding="UTF-8"?>
        <plist version="1.0"><dict>
        <key>TeamIdentifier</key>
        <array><string>ABCDE12345</string></array>
        </dict></plist>
        """
        let wrapped = Data("CMS-BLOB".utf8)
            + Data(xml.utf8) + Data("SIGNATURE".utf8)
        let plist = IntegrityGuard.extractPlist(from: wrapped)
        XCTAssertEqual(
            plist?["TeamIdentifier"] as? [String],
            ["ABCDE12345"])
        XCTAssertNil(IntegrityGuard.extractPlist(
            from: Data("no plist here".utf8)))
    }
}
