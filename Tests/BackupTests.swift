import XCTest
@testable import Orbit

/// 备份包打包/校验、WebDAV 纯函数（URL/请求/PROPFIND 解析）、
/// iCloud 优雅降级与二维码内容分类。
final class BackupTests: XCTestCase {

    // MARK: 备份包

    private func samplePackage() -> OrbitBackupPackage {
        var library = ProfileLibrary(
            singleName: "主配置",
            text: "[Proxy]\nHK = socks5, hk.example.com, 1080\n"
                + "[Rule]\nFINAL,HK")
        _ = library.add(name: "备用",
                        text: "[Rule]\nFINAL,DIRECT", activate: false)
        // ISO8601 编码截断小数秒，夹具时间取整秒以便等值比较。
        for index in library.profiles.indices {
            library.profiles[index].updatedAt =
                Date(timeIntervalSince1970: 1_767_000_000)
        }
        return OrbitBackupPackage(
            createdAt: Date(timeIntervalSince1970: 1_767_000_000),
            profileLibrary: library,
            activeProfileText: library.active?.text ?? "",
            modules: [InstalledModule(
                name: "去广告", url: "https://example.com/ad.sgmodule",
                text: "#!name=去广告\n[Rule]\nDOMAIN,ads.example.com,REJECT",
                enabled: true, arguments: ["policy": "REJECT"],
                updatedAt: Date(timeIntervalSince1970: 1_767_000_000))],
            selections: ["Proxy": "HK"],
            outboundMode: "global-proxy",
            latencyMode: "http")
    }

    func testBackupPackageRoundTrip() throws {
        let package = samplePackage()
        let decoded = try OrbitBackupPackage.decode(
            try package.encodedData())
        XCTAssertEqual(decoded, package)
        XCTAssertEqual(decoded.profileCount, 2)
        XCTAssertEqual(decoded.modules.first?.name, "去广告")
        XCTAssertEqual(decoded.selections["Proxy"], "HK")
        XCTAssertTrue(decoded.summary.contains("2 份配置"))
        XCTAssertTrue(decoded.summary.contains("1 个模块"))
    }

    func testBackupPackageRejectsInvalidData() {
        XCTAssertThrowsError(try OrbitBackupPackage.decode(Data()))
        XCTAssertThrowsError(try OrbitBackupPackage.decode(
            Data("not json".utf8)))
        XCTAssertThrowsError(try OrbitBackupPackage.decode(
            Data("{}".utf8)))
    }

    func testBackupPackageRejectsFutureVersion() throws {
        let data = try samplePackage().encodedData()
        let json = String(decoding: data, as: UTF8.self)
            .replacingOccurrences(of: "\"formatVersion\" : 1",
                                  with: "\"formatVersion\" : 99")
        XCTAssertThrowsError(
            try OrbitBackupPackage.decode(Data(json.utf8))) { error in
            XCTAssertTrue(error.localizedDescription.contains("99"))
        }
    }

    func testBackupPackageRejectsEmptyProfile() {
        let package = OrbitBackupPackage(
            profileLibrary: nil, activeProfileText: "  \n",
            modules: [], selections: [:], outboundMode: "rule")
        XCTAssertThrowsError(try package.validate())
    }

    func testTimestampedFileName() {
        let name = OrbitBackupPackage.timestampedFileName(
            for: Date(timeIntervalSince1970: 1_767_000_000))
        XCTAssertTrue(name.hasPrefix("orbit-backup-"))
        XCTAssertTrue(name.hasSuffix(".json"))
        XCTAssertEqual(name.count, "orbit-backup-20251229-000000.json".count)
    }

    // MARK: WebDAV URL / 请求组装

    func testWebDAVResolveURL() throws {
        let config = WebDAVConfig(
            baseURLString: "https://dav.example.com/remote.php/dav/files/user",
            username: "user", directory: "Orbit/Backups",
            fileName: "orbit-backup.json")
        let fileURL = try WebDAVClient.resolveURL(
            config: config, fileName: config.fileName)
        XCTAssertEqual(
            fileURL.absoluteString,
            "https://dav.example.com/remote.php/dav/files/user"
            + "/Orbit/Backups/orbit-backup.json")
        let directoryURL = try WebDAVClient.resolveURL(
            config: config, fileName: nil)
        XCTAssertTrue(directoryURL.absoluteString.hasSuffix("/"))
    }

    func testWebDAVResolveURLEncodesAndSanitizes() throws {
        let config = WebDAVConfig(
            baseURLString: "https://user:secret@dav.example.com/dav/",
            username: "user", directory: "../Orbit Backups/./",
            fileName: "../../evil.json")
        XCTAssertEqual(config.directoryComponents, ["Orbit Backups"])
        XCTAssertEqual(config.sanitizedFileName, "evil.json")
        let url = try WebDAVClient.resolveURL(
            config: config, fileName: config.sanitizedFileName)
        XCTAssertFalse(url.absoluteString.contains("secret"))
        XCTAssertTrue(url.absoluteString.contains("Orbit%20Backups"))
        XCTAssertTrue(url.absoluteString.hasSuffix("/evil.json"))
    }

    func testWebDAVRejectsInvalidBaseURL() {
        for bad in ["", "dav.example.com", "ftp://dav.example.com",
                    "https://"] {
            XCTAssertThrowsError(
                try WebDAVClient.validatedBaseURL(bad), bad)
        }
        XCTAssertNoThrow(try WebDAVClient.validatedBaseURL(
            "http://192.168.1.10:5005/dav/"))
    }

    func testWebDAVRequestHeaders() throws {
        let config = WebDAVConfig(
            baseURLString: "https://dav.example.com/dav/",
            username: "alice", directory: "Orbit")
        let client = WebDAVClient(config: config, password: "wonder")
        let url = try WebDAVClient.resolveURL(config: config,
                                              fileName: nil)
        let request = client.makeRequest(
            url: url, method: "PROPFIND",
            body: WebDAVClient.propfindBody, depth: "1")
        XCTAssertEqual(request.httpMethod, "PROPFIND")
        XCTAssertEqual(request.value(forHTTPHeaderField: "Depth"), "1")
        let auth = request.value(forHTTPHeaderField: "Authorization")
        XCTAssertEqual(
            auth,
            "Basic " + Data("alice:wonder".utf8).base64EncodedString())
        XCTAssertNotNil(request.httpBody)
    }

    func testWebDAVConfigPlainHTTPDetection() {
        XCTAssertTrue(WebDAVConfig(
            baseURLString: "http://nas.local/dav", username: "u")
            .usesPlainHTTP)
        XCTAssertFalse(WebDAVConfig(
            baseURLString: "https://dav.example.com", username: "u")
            .usesPlainHTTP)
    }

    // MARK: PROPFIND 解析

    func testParsePROPFIND() {
        let xml = """
        <?xml version="1.0" encoding="utf-8"?>
        <d:multistatus xmlns:d="DAV:">
          <d:response>
            <d:href>/dav/Orbit/</d:href>
            <d:propstat><d:prop>
              <d:displayname>Orbit</d:displayname>
              <d:resourcetype><d:collection/></d:resourcetype>
            </d:prop></d:propstat>
          </d:response>
          <d:response>
            <d:href>/dav/Orbit/orbit-backup-20261218-171200.json</d:href>
            <d:propstat><d:prop>
              <d:displayname>orbit-backup-20261218-171200.json</d:displayname>
              <d:getcontentlength>2048</d:getcontentlength>
              <d:getlastmodified>Fri, 18 Dec 2026 09:12:00 GMT</d:getlastmodified>
              <d:resourcetype/>
            </d:prop></d:propstat>
          </d:response>
          <d:response>
            <d:href>/dav/Orbit/%E5%A4%87%E4%BB%BD.json</d:href>
            <d:propstat><d:prop>
              <d:resourcetype/>
            </d:prop></d:propstat>
          </d:response>
        </d:multistatus>
        """
        let entries = WebDAVClient.parsePROPFIND(Data(xml.utf8))
        XCTAssertEqual(entries.count, 3)
        XCTAssertTrue(entries[0].isCollection)
        XCTAssertEqual(entries[1].displayName,
                       "orbit-backup-20261218-171200.json")
        XCTAssertFalse(entries[1].isCollection)
        XCTAssertEqual(entries[1].contentLength, 2048)
        XCTAssertNotNil(entries[1].lastModified)
        // displayname 缺失时由 href 解码兜底。
        XCTAssertEqual(entries[2].displayName, "备份.json")
    }

    func testParsePROPFINDGarbage() {
        XCTAssertTrue(WebDAVClient.parsePROPFIND(
            Data("not xml".utf8)).isEmpty)
    }

    // MARK: iCloud 优雅降级

    func testICloudAvailabilityDoesNotCrash() {
        // 测试环境通常无 iCloud 容器：应得到带原因的失败，
        // 而不是崩溃或假装可用；真机已配置时成功亦可。
        switch ICloudBackupStore.availability() {
        case .success(let url):
            XCTAssertTrue(url.isFileURL)
        case .failure(let error):
            guard case .iCloudUnavailable = error else {
                return XCTFail("应为 iCloudUnavailable，实际 \(error)")
            }
            XCTAssertFalse(error.localizedDescription.isEmpty)
        }
    }

    // MARK: 二维码内容分类

    func testQRClassifyNodeURI() {
        let payload = QRImportClassifier.classify(
            "ss://YWVzLTI1Ni1nY206cGFzc3dvcmQ=@hk.example.com:8388#HK")
        guard case .nodes(let nodes, _) = payload else {
            return XCTFail("应分类为节点，实际 \(payload)")
        }
        XCTAssertEqual(nodes.first?.name, "HK")
        XCTAssertEqual(nodes.first?.host, "hk.example.com")
    }

    func testQRClassifySubscriptionURLMasksToken() {
        let payload = QRImportClassifier.classify(
            "https://sub.example.com/link?token=secret-token-123")
        guard case .subscriptionURL = payload else {
            return XCTFail("应分类为订阅链接，实际 \(payload)")
        }
        XCTAssertFalse(payload.summary.contains("secret-token-123"))
        XCTAssertTrue(payload.summary.contains("sub.example.com"))
    }

    func testQRClassifyModuleAndManagedProfile() {
        guard case .moduleURL = QRImportClassifier.classify(
            "https://example.com/ad.sgmodule") else {
            return XCTFail("应分类为模块链接")
        }
        guard case .managedProfileURL = QRImportClassifier.classify(
            "https://example.com/orbit.conf") else {
            return XCTFail("应分类为托管配置链接")
        }
    }

    func testQRClassifyBase64Subscription() {
        let text = "trojan://password@jp.example.com:443"
            + "?sni=jp.example.com#JP"
        let encoded = Data(text.utf8).base64EncodedString()
        guard case .nodes(let nodes, _) =
                QRImportClassifier.classify(encoded) else {
            return XCTFail("base64 订阅应分类为节点")
        }
        XCTAssertEqual(nodes.first?.name, "JP")
    }

    func testQRClassifyUnknown() {
        guard case .unknown = QRImportClassifier.classify(
            "hello orbit") else {
            return XCTFail("应分类为无法识别")
        }
        guard case .unknown = QRImportClassifier.classify("   ") else {
            return XCTFail("空内容应分类为无法识别")
        }
    }
}
