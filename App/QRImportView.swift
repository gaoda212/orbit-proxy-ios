import SwiftUI
import AVFoundation
import VisionKit
import UIKit

// MARK: - 二维码扫描导入
//
// 扫到内容先分类再让用户确认，绝不扫完直接写入配置：
// - 节点分享链接（ss:// trojan:// vless:// 等）/ 整段订阅文本
//   -> NodeURI 解析 -> AppState.importNodes 合并进当前配置；
// - http(s) 订阅 URL -> AppState.importSubscription（合并/新配置）；
// - .sgmodule 链接 -> 模块安装；.conf 链接 -> 托管配置导入；
// - 无法识别 -> 展示脱敏预览，可尝试按节点文本导入或重新扫描。
// 扫描器优先 VisionKit DataScanner（iOS 16+ 且设备支持），
// 否则回退 AVFoundation 元数据扫描；无相机/权限被拒时
// 降级为粘贴文本导入。扫到的原文不进日志（可能含节点密码）。

/// 扫到/粘贴文本的分类结果。
enum QRImportPayload: Equatable {
    case nodes([ProxyNode], raw: String)
    case profileText(String)
    case subscriptionURL(String)
    case moduleURL(String)
    case managedProfileURL(String)
    case unknown(String)

    var title: String {
        switch self {
        case .nodes(let nodes, _):
            return nodes.count == 1 ? "节点分享链接" : "\(nodes.count) 个节点"
        case .profileText: return "整份配置文件"
        case .subscriptionURL: return "订阅链接"
        case .moduleURL: return "模块链接（.sgmodule）"
        case .managedProfileURL: return "托管配置链接（.conf）"
        case .unknown: return "无法识别的内容"
        }
    }

    /// 脱敏摘要：节点只显示名称/类型/主机，URL 不显示 query
    /// （订阅 token 常在 query 里），未知内容只截取开头。
    var summary: String {
        switch self {
        case .nodes(let nodes, _):
            return nodes.prefix(8).map { node in
                let host = node.host.map { " · \($0)" } ?? ""
                return "\(node.name)（\(node.kind.rawValue)\(host)）"
            }.joined(separator: "\n")
                + (nodes.count > 8 ? "\n…共 \(nodes.count) 个" : "")
        case .profileText(let text):
            // 只报行数不回显原文（里面有节点密码）。
            return "共 \(text.components(separatedBy: "\n").count) 行，导入将覆盖当前配置（导入前自动留快照）"
        case .subscriptionURL(let url),
             .moduleURL(let url),
             .managedProfileURL(let url):
            return Self.maskedURL(url)
        case .unknown(let text):
            return String(text.prefix(120))
                + (text.count > 120 ? "…" : "")
        }
    }

    static func maskedURL(_ string: String) -> String {
        guard var components = URLComponents(string: string) else {
            return String(string.prefix(80))
        }
        if components.query != nil { components.query = "…" }
        components.user = nil
        components.password = nil
        return components.string ?? String(string.prefix(80))
    }
}

enum QRImportClassifier {
    static func classify(_ payload: String) -> QRImportPayload {
        let trimmed = payload
            .trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmed.isEmpty else { return .unknown(trimmed) }

        // 单条分享链接。
        if let node = NodeURI.parse(trimmed) {
            return .nodes([node], raw: trimmed)
        }
        // 单行 http(s) URL：按后缀区分模块/托管配置/订阅。
        if !trimmed.contains(where: { $0.isWhitespace }),
           let url = URL(string: trimmed),
           let scheme = url.scheme?.lowercased(),
           scheme == "http" || scheme == "https",
           url.host != nil {
            let path = url.path.lowercased()
            if path.hasSuffix(".sgmodule") {
                return .moduleURL(trimmed)
            }
            if path.hasSuffix(".conf") {
                return .managedProfileURL(trimmed)
            }
            return .subscriptionURL(trimmed)
        }
        // 整份段落配置：走整份导入闸口，不按节点解析。
        let lower = trimmed.lowercased()
        if lower.contains("[proxy]") || lower.contains("[general]")
            || lower.contains("[rule]")
            || lower.contains("[proxy group]") {
            return .profileText(trimmed)
        }
        // 整段订阅文本（base64 / 多行 URI / Surge 节点行 / Clash YAML）。
        let nodes = NodeURI.parseSubscription(text: trimmed)
        if !nodes.isEmpty {
            return .nodes(nodes, raw: trimmed)
        }
        return .unknown(trimmed)
    }
}

// MARK: - 页面

struct QRImportView: View {
    @EnvironmentObject var state: AppState

    private enum CameraState: Equatable {
        case checking
        case authorized
        case denied
        case unavailable(String)
    }

    @State private var cameraState: CameraState = .checking
    @State private var payload: QRImportPayload?
    @State private var manualText = ""
    @State private var resultMessage: String?
    @State private var isWorking = false

    var body: some View {
        List {
            scannerSection
            if let payload {
                detectedSection(payload)
            }
            // 结果紧跟识别/导入动作展示，不沉到手动粘贴区下方。
            if let resultMessage {
                Section {
                    Text(resultMessage)
                        .font(.footnote)
                        .frame(maxWidth: .infinity, alignment: .leading)
                    Button {
                        payload = nil
                        self.resultMessage = nil
                        manualText = ""
                    } label: {
                        Label("清除并重新扫描", systemImage: "qrcode.viewfinder")
                            .lineLimit(1)
                    }
                } header: {
                    OrbitSectionHeader(title: "导入结果",
                                       systemImage: "checkmark.circle",
                                       tint: OrbitTheme.success)
                }
            }
            manualSection
        }
        .orbitListStyle(accent: OrbitTheme.accent)
        .navigationTitle("扫码导入")
        .navigationBarTitleDisplayMode(.inline)
        .onAppear { checkCamera() }
    }

    // MARK: 扫描区

    private var scannerSection: some View {
        Section {
            Group {
                if payload != nil {
                    VStack(spacing: 10) {
                        Image(systemName: "qrcode.viewfinder")
                            .font(.largeTitle)
                            .foregroundStyle(OrbitTheme.accent)
                        Text("已扫到内容，确认下方导入方式；或重新扫描。")
                            .font(.footnote)
                            .foregroundStyle(.secondary)
                            .multilineTextAlignment(.center)
                        Button("重新扫描") {
                            payload = nil
                            resultMessage = nil
                        }
                        .orbitSecondaryButton()
                    }
                    .frame(maxWidth: .infinity)
                    .padding(.vertical, 18)
                } else {
                    scannerContent
                }
            }
            .listRowInsets(EdgeInsets(top: 8, leading: 8,
                                      bottom: 8, trailing: 8))
            .listRowBackground(Color.clear)
        } header: {
            OrbitSectionHeader(title: "扫描二维码",
                               systemImage: "qrcode.viewfinder",
                               tint: OrbitTheme.accent)
        } footer: {
            Text("支持节点分享链接、订阅链接、.sgmodule 模块与 "
                 + ".conf 托管配置二维码。扫到后先预览确认，"
                 + "不会直接改动配置；原文不写入日志。")
        }
    }

    @ViewBuilder
    private var scannerContent: some View {
        switch cameraState {
        case .checking:
            ProgressView("正在检查相机…")
                .frame(maxWidth: .infinity, minHeight: 220)
        case .denied:
            VStack(spacing: 10) {
                Image(systemName: "camera.slash")
                    .font(.largeTitle)
                    .foregroundStyle(OrbitTheme.warning)
                Text("相机权限未开启，无法扫描。可以到系统设置开启，"
                     + "或在下方粘贴链接文本导入。")
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
                Button("打开系统设置") {
                    if let url = URL(
                        string: UIApplication.openSettingsURLString) {
                        UIApplication.shared.open(url)
                    }
                }
                .orbitSecondaryButton()
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 18)
        case .unavailable(let reason):
            VStack(spacing: 10) {
                Image(systemName: "camera.metering.unknown")
                    .font(.largeTitle)
                    .foregroundStyle(.secondary)
                Text(reason)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .multilineTextAlignment(.center)
            }
            .frame(maxWidth: .infinity)
            .padding(.vertical, 18)
        case .authorized:
            ZStack {
                scannerView
                RoundedRectangle(
                    cornerRadius: OrbitTheme.viewfinderRadius,
                    style: .continuous)
                    .stroke(Color.white.opacity(0.9), lineWidth: 2)
                    .frame(width: 210, height: 210)
                VStack {
                    Spacer()
                    Text("将二维码放入框内")
                        .font(.caption.weight(.semibold))
                        .padding(.horizontal, 12)
                        .padding(.vertical, 6)
                        .liquidGlassCapsule(interactive: false)
                        .padding(.bottom, 14)
                }
            }
            .frame(height: 320)
            .clipShape(RoundedRectangle(
                cornerRadius: OrbitTheme.cardRadius, style: .continuous))
            .overlay {
                RoundedRectangle(cornerRadius: OrbitTheme.cardRadius,
                                 style: .continuous)
                    .stroke(Color.primary.opacity(0.08), lineWidth: 0.5)
            }
        }
    }

    /// DataScanner 可用则用 VisionKit，否则 AVFoundation 回退。
    @ViewBuilder
    private var scannerView: some View {
        if DataScannerViewController.isSupported,
           DataScannerViewController.isAvailable {
            DataScannerRepresentable { handleScanned($0) }
        } else {
            AVFoundationScannerRepresentable { handleScanned($0) }
        }
    }

    private func checkCamera() {
        guard AVCaptureDevice.default(for: .video) != nil else {
            cameraState = .unavailable(
                "当前设备没有可用相机（如模拟器），请在下方粘贴链接文本导入。")
            return
        }
        switch AVCaptureDevice.authorizationStatus(for: .video) {
        case .authorized:
            cameraState = .authorized
        case .notDetermined:
            AVCaptureDevice.requestAccess(for: .video) { granted in
                DispatchQueue.main.async {
                    cameraState = granted ? .authorized : .denied
                }
            }
        default:
            cameraState = .denied
        }
    }

    private func handleScanned(_ text: String) {
        guard payload == nil else { return }
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        payload = QRImportClassifier.classify(text)
        resultMessage = nil
    }

    // MARK: 识别结果与导入动作

    private func detectedSection(_ payload: QRImportPayload) -> some View {
        Section {
            VStack(alignment: .leading, spacing: 6) {
                Text(payload.title).font(.headline)
                Text(payload.summary)
                    .font(.footnote)
                    .foregroundStyle(.secondary)
                    .textSelection(.enabled)
            }
            .padding(.vertical, 4)

            if case .profileText(let text) = payload {
                profileGateLabel(text: text)
            }

            switch payload {
            case .profileText(let text):
                Button {
                    let result = state.replaceProfileText(
                        text, snapshotLabel: "扫码导入前")
                    resultMessage = result.applied
                        ? "已导入整份配置（覆盖当前配置，导入前已留快照）。"
                            + (result.message.map { "\n" + $0 } ?? "")
                        : (result.message ?? "导入失败。")
                } label: {
                    Label("导入并覆盖当前配置",
                          systemImage: "square.and.arrow.down")
                }
                .orbitPrimaryButton()
                .disabled(ImportGate.check(text: text).isBlocked)
            case .nodes(_, let raw):
                Button {
                    resultMessage = state.importNodes(fromText: raw)
                } label: {
                    Label("导入到当前配置", systemImage: "square.and.arrow.down")
                }
                .orbitPrimaryButton()
            case .subscriptionURL(let url):
                Button {
                    run { await state.importSubscription(
                        urlString: url, merge: true) }
                } label: {
                    Label("合并订阅到当前配置",
                          systemImage: "arrow.triangle.merge")
                }
                .orbitPrimaryButton()
                Button {
                    run { await state.importSubscription(
                        urlString: url, merge: false) }
                } label: {
                    Label("生成新配置", systemImage: "doc.badge.plus")
                }
                .orbitSecondaryButton()
            case .moduleURL(let url):
                Button {
                    run { await state.importModule(urlString: url) }
                } label: {
                    Label("安装模块", systemImage: "puzzlepiece.extension")
                }
                .orbitPrimaryButton()
            case .managedProfileURL(let url):
                Button {
                    run { await state.importManagedProfile(urlString: url) }
                } label: {
                    Label("导入托管配置", systemImage: "doc.badge.plus")
                }
                .orbitPrimaryButton()
            case .unknown(let text):
                Button {
                    resultMessage = state.importNodes(fromText: text)
                } label: {
                    Label("尝试按节点文本导入",
                          systemImage: "square.and.arrow.down")
                }
                .orbitSecondaryButton()
            }
            if isWorking {
                HStack(spacing: 8) {
                    ProgressView()
                    Text("正在导入…").font(.footnote)
                        .foregroundStyle(.secondary)
                }
            }
        } header: {
            OrbitSectionHeader(title: "识别结果",
                               systemImage: "text.viewfinder",
                               tint: .teal)
        }
    }

    /// 整份配置先过导入闸口并把行号问题摆在导入
    /// 按钮上方：有错误直接禁用按钮，不等点了才
    /// 发现被拦（AppState 侧还会再校验一次）。
    @ViewBuilder
    private func profileGateLabel(text: String) -> some View {
        let gate = ImportGate.check(text: text)
        if gate.isBlocked {
            Label(gate.blockedMessage(action: "扫码导入"),
                  systemImage: "xmark.circle.fill")
                .font(.footnote)
                .foregroundStyle(OrbitTheme.danger)
        } else if let note = gate.warningNote {
            Label(note,
                  systemImage: "exclamationmark.triangle.fill")
                .font(.footnote)
                .foregroundStyle(OrbitTheme.warning)
        } else {
            Label("校验通过，没有发现明显错误",
                  systemImage: "checkmark.circle.fill")
                .font(.footnote)
                .foregroundStyle(OrbitTheme.success)
        }
    }

    private func run(_ operation: @escaping () async -> String) {
        guard !isWorking else { return }
        isWorking = true
        Task {
            resultMessage = await operation()
            isWorking = false
        }
    }

    // MARK: 手动粘贴（无相机/权限时的降级路径）

    private var manualSection: some View {
        Section {
            TextEditor(text: $manualText)
                .font(.system(.caption, design: .monospaced))
                .frame(minHeight: 84)
                .autocorrectionDisabled()
                .textInputAutocapitalization(.never)
            HStack(spacing: 10) {
                OrbitCapsuleButton(title: "从剪贴板粘贴",
                                   systemImage: "doc.on.clipboard") {
                    if let text = UIPasteboard.general.string {
                        manualText = text
                    }
                }
                Spacer()
                OrbitCapsuleButton(title: "解析文本",
                                   systemImage: "text.viewfinder",
                                   prominent: true) {
                    payload = QRImportClassifier.classify(manualText)
                    resultMessage = nil
                }
                .disabled(manualText
                    .trimmingCharacters(in: .whitespacesAndNewlines)
                    .isEmpty)
            }
        } header: {
            OrbitSectionHeader(title: "粘贴链接文本",
                               systemImage: "doc.on.clipboard",
                               tint: .orange)
        } footer: {
            Text("分享链接、订阅 URL 或整段订阅内容均可，"
                 + "解析后同样先预览再导入。")
        }
    }
}

// MARK: - VisionKit DataScanner 封装

private struct DataScannerRepresentable: UIViewControllerRepresentable {
    var onScan: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onScan: onScan) }

    func makeUIViewController(context: Context)
        -> DataScannerViewController {
        let scanner = DataScannerViewController(
            recognizedDataTypes: [.barcode(symbologies: [.qr])],
            qualityLevel: .balanced,
            recognizesMultipleItems: false,
            isHighFrameRateTrackingEnabled: false,
            isPinchToZoomEnabled: true,
            isGuidanceEnabled: true,
            isHighlightingEnabled: true)
        scanner.delegate = context.coordinator
        return scanner
    }

    func updateUIViewController(_ scanner: DataScannerViewController,
                                context: Context) {
        context.coordinator.onScan = onScan
        if !scanner.isScanning {
            try? scanner.startScanning()
        }
    }

    static func dismantleUIViewController(
        _ scanner: DataScannerViewController, coordinator: Coordinator) {
        scanner.stopScanning()
    }

    final class Coordinator: NSObject, DataScannerViewControllerDelegate {
        var onScan: (String) -> Void
        private var didScan = false

        init(onScan: @escaping (String) -> Void) { self.onScan = onScan }

        func dataScanner(_ dataScanner: DataScannerViewController,
                         didAdd addedItems: [RecognizedItem],
                         allItems: [RecognizedItem]) {
            guard !didScan else { return }
            for item in addedItems {
                if case .barcode(let barcode) = item,
                   let value = barcode.payloadStringValue,
                   !value.isEmpty {
                    didScan = true
                    dataScanner.stopScanning()
                    onScan(value)
                    return
                }
            }
        }
    }
}

// MARK: - AVFoundation 回退扫描封装

private struct AVFoundationScannerRepresentable: UIViewRepresentable {
    var onScan: (String) -> Void

    func makeCoordinator() -> Coordinator { Coordinator(onScan: onScan) }

    func makeUIView(context: Context) -> ScannerPreviewView {
        let view = ScannerPreviewView()
        context.coordinator.configure(previewView: view)
        return view
    }

    func updateUIView(_ view: ScannerPreviewView, context: Context) {
        context.coordinator.onScan = onScan
        context.coordinator.startIfNeeded()
    }

    static func dismantleUIView(_ view: ScannerPreviewView,
                                coordinator: Coordinator) {
        coordinator.stop()
    }

    final class Coordinator: NSObject,
        AVCaptureMetadataOutputObjectsDelegate {
        var onScan: (String) -> Void
        private let session = AVCaptureSession()
        private var configured = false
        private var didScan = false

        init(onScan: @escaping (String) -> Void) { self.onScan = onScan }

        func configure(previewView: ScannerPreviewView) {
            guard !configured,
                  let device = AVCaptureDevice.default(for: .video),
                  let input = try? AVCaptureDeviceInput(device: device),
                  session.canAddInput(input) else { return }
            session.beginConfiguration()
            session.addInput(input)
            let output = AVCaptureMetadataOutput()
            if session.canAddOutput(output) {
                session.addOutput(output)
                output.setMetadataObjectsDelegate(self, queue: .main)
                if output.availableMetadataObjectTypes.contains(.qr) {
                    output.metadataObjectTypes = [.qr]
                }
            }
            session.commitConfiguration()
            previewView.previewLayer.session = session
            previewView.previewLayer.videoGravity = .resizeAspectFill
            configured = true
            startIfNeeded()
        }

        func startIfNeeded() {
            guard configured, !session.isRunning else { return }
            DispatchQueue.global(qos: .userInitiated).async { [session] in
                session.startRunning()
            }
        }

        func stop() {
            guard session.isRunning else { return }
            DispatchQueue.global(qos: .userInitiated).async { [session] in
                session.stopRunning()
            }
        }

        func metadataOutput(_ output: AVCaptureMetadataOutput,
                            didOutput metadataObjects: [AVMetadataObject],
                            from connection: AVCaptureConnection) {
            guard !didScan else { return }
            for object in metadataObjects {
                if let code = object
                    as? AVMetadataMachineReadableCodeObject,
                   code.type == .qr,
                   let value = code.stringValue, !value.isEmpty {
                    didScan = true
                    stop()
                    onScan(value)
                    return
                }
            }
        }
    }
}

private final class ScannerPreviewView: UIView {
    override class var layerClass: AnyClass {
        AVCaptureVideoPreviewLayer.self
    }

    var previewLayer: AVCaptureVideoPreviewLayer {
        // layerClass 已保证类型。
        layer as! AVCaptureVideoPreviewLayer
    }
}
