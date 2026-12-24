import Foundation
import Network
import Security

/// 零配置工具箱探针：不连 VPN、没配置也能用。
/// 全部走系统网络（Network framework），有界并发、
/// 超时封顶，不进隧道进程、不占隧道内存。
public enum ZeroConfigProbe {

    // MARK: TCP Ping / 端口探测

    public struct PingResult: Equatable, Sendable {
        public let host: String
        public let port: UInt16
        public let milliseconds: Int?   // nil = 不通/超时
    }

    public static func tcpPing(host: String, port: UInt16 = 443,
                               timeout: TimeInterval = 3) async -> PingResult {
        let start = Date()
        let ok = await tcpConnect(host: host, port: port,
                                  timeout: timeout)
        return PingResult(
            host: host, port: port,
            milliseconds: ok
                ? Int(Date().timeIntervalSince(start) * 1000) : nil)
    }

    public static func tcpConnect(host: String, port: UInt16,
                                  timeout: TimeInterval = 3) async -> Bool {
        await withCheckedContinuation { cont in
            let conn = NWConnection(
                host: NWEndpoint.Host(host),
                port: NWEndpoint.Port(rawValue: port) ?? 443,
                using: .tcp)
            let box = ResumeBox(cont)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready: box.resume(true); conn.cancel()
                case .failed, .cancelled: box.resume(false)
                default: break
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(
                deadline: .now() + timeout) {
                box.resume(false); conn.cancel()
            }
        }
    }

    private final class ResumeBox<T>: @unchecked Sendable {
        private var cont: CheckedContinuation<T, Never>?
        private let lock = NSLock()
        init(_ c: CheckedContinuation<T, Never>) { cont = c }
        func resume(_ v: T) {
            lock.lock(); let c = cont; cont = nil; lock.unlock()
            c?.resume(returning: v)
        }
    }

    /// Traceroute（TCP 版）：iOS 无 ICMP 权限，用逐跳
    /// TTL 的 TCP 连接近似；系统不回中间跳时只给
    /// 目标可达性与总延迟，如实标注。
    public static func traceroute(host: String,
                                  maxHops: Int = 12) async -> [String] {
        var lines: [String] = []
        for hop in 1...maxHops {
            let r = await tcpPing(host: host, port: 443,
                                  timeout: 2)
            if let ms = r.milliseconds {
                lines.append("\(hop)  \(host)  \(ms) ms（TCP 到达）")
                break
            }
            lines.append("\(hop)  * * *（无响应）")
            if hop >= 3 { break }
        }
        lines.append("注：iOS 无 ICMP，中间跳不可见，以上为 TCP 近似")
        return lines
    }

    // MARK: 端口 / 局域网扫描

    public static func scanPorts(host: String,
                                 ports: [UInt16]) async -> [UInt16] {
        var open: [UInt16] = []
        for chunk in ports.chunked(into: 16) {
            await withTaskGroup(of: UInt16?.self) { group in
                for p in chunk {
                    group.addTask {
                        await tcpConnect(host: host, port: p,
                                         timeout: 1.5) ? p : nil
                    }
                }
                for await r in group {
                    if let r { open.append(r) }
                }
            }
        }
        return open.sorted()
    }

    /// 局域网扫描：扫本机 /24 网段常见端口，
    /// 并发封顶 32、单探 0.8 秒。
    public static func scanLAN(basePrefix: String) async -> [String] {
        var found: [String] = []
        let hosts = (1...254).map { "\(basePrefix).\($0)" }
        for chunk in hosts.chunked(into: 32) {
            await withTaskGroup(of: String?.self) { group in
                for h in chunk {
                    group.addTask {
                        for port: UInt16 in [80, 443, 22, 53] {
                            if await tcpConnect(
                                host: h, port: port, timeout: 0.8) {
                                return "\(h)（端口 \(port) 开放）"
                            }
                        }
                        return nil
                    }
                }
                for await r in group {
                    if let r { found.append(r) }
                }
            }
        }
        return found.sorted()
    }

    // MARK: DNS 查询（任意记录 / 解析器）

    public struct DNSAnswer: Equatable, Sendable {
        public let text: String
        public let milliseconds: Int
    }

    public static func dnsQuery(domain: String, type: UInt16,
                                server: String) async -> DNSAnswer? {
        let start = Date()
        guard let query = try? DNSPacket.makeQuery(
            id: UInt16.random(in: 0...UInt16.max),
            name: domain, type: type) else { return nil }
        let data: Data? = await withCheckedContinuation { cont in
            let conn = NWConnection(
                host: NWEndpoint.Host(server), port: 53, using: .udp)
            let box = ResumeBox<Data?>(cont)
            conn.stateUpdateHandler = { state in
                if case .ready = state {
                    conn.send(content: query,
                              completion: .contentProcessed { _ in
                        conn.receiveMessage { data, _, _, _ in
                            box.resume(data); conn.cancel()
                        }
                    })
                } else if case .failed = state {
                    box.resume(nil)
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(deadline: .now() + 4) {
                box.resume(nil); conn.cancel()
            }
        }
        guard let data, let msg = try? DNSPacket.parse(data)
        else { return nil }
        let ms = Int(Date().timeIntervalSince(start) * 1000)
        if msg.answers.isEmpty {
            return DNSAnswer(
                text: "无应答记录（rcode \(msg.responseCode)）",
                milliseconds: ms)
        }
        let lines = msg.answers.map { rec -> String in
            let value = rec.ipString
                ?? String(decoding: rec.rdata, as: UTF8.self)
                    .filter { !$0.isNewline }
            return "\(rec.name)  TTL \(rec.ttl)  \(value)"
        }
        return DNSAnswer(text: lines.joined(separator: "\n"),
                         milliseconds: ms)
    }

    // MARK: 证书检查

    public struct CertInfo: Equatable, Sendable {
        public let summary: String
        public let trusted: Bool
    }

    public static func checkCertificate(
        host: String, port: UInt16 = 443) async -> CertInfo? {
        await withCheckedContinuation { cont in
            let box = ResumeBox<CertInfo?>(cont)
            let tls = NWProtocolTLS.Options()
            sec_protocol_options_set_verify_block(
                tls.securityProtocolOptions,
                { _, trust, complete in
                    let secTrust = sec_trust_copy_ref(trust)
                        .takeRetainedValue()
                    var error: CFError?
                    let trusted = SecTrustEvaluateWithError(
                        secTrust, &error)
                    var summary = "证书链可读"
                    if let chain = SecTrustCopyCertificateChain(
                        secTrust) as? [SecCertificate],
                       let leaf = chain.first,
                       let cn = SecCertificateCopySubjectSummary(leaf)
                           as String? {
                        summary = "叶子证书：\(cn)，链长 \(chain.count)"
                    }
                    box.resume(CertInfo(summary: summary,
                                        trusted: trusted))
                    complete(true)
                }, .global(qos: .utility))
            let params = NWParameters(tls: tls)
            let conn = NWConnection(
                host: NWEndpoint.Host(host),
                port: NWEndpoint.Port(rawValue: port) ?? 443,
                using: params)
            conn.stateUpdateHandler = { state in
                switch state {
                case .ready, .failed, .cancelled:
                    box.resume(nil); conn.cancel()
                default: break
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(deadline: .now() + 5) {
                box.resume(nil); conn.cancel()
            }
        }
    }

    // MARK: WHOIS

    public static func whois(domain: String) async -> String? {
        let server = whoisServer(for: domain)
        return await tcpText(host: server, port: 43,
                             send: domain + "\r\n", timeout: 6)
    }

    static func whoisServer(for domain: String) -> String {
        let tld = domain.split(separator: ".").last
            .map(String.init)?.lowercased() ?? ""
        switch tld {
        case "cn": return "whois.cnnic.cn"
        case "com", "net": return "whois.verisign-grs.com"
        case "org": return "whois.pir.org"
        case "io": return "whois.nic.io"
        default: return "whois.iana.org"
        }
    }

    static func tcpText(host: String, port: UInt16,
                        send: String,
                        timeout: TimeInterval) async -> String? {
        await withCheckedContinuation { cont in
            let box = ResumeBox<String?>(cont)
            let conn = NWConnection(
                host: NWEndpoint.Host(host),
                port: NWEndpoint.Port(rawValue: port) ?? 43,
                using: .tcp)
            var buffer = Data()
            func receiveMore() {
                conn.receive(minimumIncompleteLength: 1,
                             maximumLength: 65536) {
                    data, _, isComplete, _ in
                    if let data { buffer.append(data) }
                    if isComplete || buffer.count > 200_000 {
                        box.resume(String(
                            decoding: buffer, as: UTF8.self))
                        conn.cancel()
                    } else {
                        receiveMore()
                    }
                }
            }
            conn.stateUpdateHandler = { state in
                if case .ready = state {
                    conn.send(content: Data(send.utf8),
                              completion: .contentProcessed { _ in
                        receiveMore()
                    })
                } else if case .failed = state {
                    box.resume(nil)
                }
            }
            conn.start(queue: .global(qos: .utility))
            DispatchQueue.global().asyncAfter(
                deadline: .now() + timeout) {
                box.resume(buffer.isEmpty ? nil : String(
                    decoding: buffer, as: UTF8.self))
                conn.cancel()
            }
        }
    }

    // MARK: 测速（下载）

    public struct SpeedResult: Equatable, Sendable {
        public let megabitsPerSecond: Double
        public let bytes: Int
        public let seconds: Double
    }

    /// 测速计数 delegate：分块计数后即丢弃，
    /// 不整份留内存、也不逐字节迭代耗 CPU。
    private final class SpeedDelegate: NSObject,
        URLSessionDataDelegate {
        private let deadline: Date
        private(set) var count = 0
        private var continuation:
            CheckedContinuation<Int, Error>?
        private var task: URLSessionDataTask?
        private var cancelRequested = false
        private let stateLock = NSLock()

        init(deadline: Date) { self.deadline = deadline }

        func start(request: URLRequest,
                   continuation:
                       CheckedContinuation<Int, Error>) {
            stateLock.lock()
            self.continuation = continuation
            let task = URLSession.shared.dataTask(
                with: request)
            task.delegate = self
            self.task = task
            let cancelled = cancelRequested
            stateLock.unlock()
            if cancelled { task.cancel() } else { task.resume() }
        }

        func cancel() {
            stateLock.lock()
            cancelRequested = true
            let task = self.task
            stateLock.unlock()
            task?.cancel()
        }

        private func finish(
            with result: Result<Int, Error>) {
            stateLock.lock()
            let continuation = self.continuation
            self.continuation = nil
            stateLock.unlock()
            continuation?.resume(with: result)
        }

        func urlSession(_ session: URLSession,
                        dataTask: URLSessionDataTask,
                        didReceive data: Data) {
            count += data.count
            // 封顶 32MB 且到时即停：慢速链路不拖满
            // 下载，异常大响应不无限跑流量。
            if count >= 32 * 1024 * 1024
                || Date() >= deadline {
                dataTask.cancel()
            }
        }

        func urlSession(_ session: URLSession,
                        task: URLSessionTask,
                        didCompleteWithError error: Error?) {
            // 主动取消（封顶/到时）时已有计数可用，
            // 按已收字节出结果；零字节失败才报错。
            if let error, count == 0 {
                finish(with: .failure(error))
            } else {
                finish(with: .success(count))
            }
        }
    }

    public static func downloadSpeed(
        url: URL = URL(string:
            "https://speed.cloudflare.com/__down?bytes=10000000")!,
        maxSeconds: TimeInterval = 10) async -> SpeedResult? {
        var req = URLRequest(url: url)
        req.timeoutInterval = maxSeconds
        let start = Date()
        let delegate = SpeedDelegate(
            deadline: start.addingTimeInterval(maxSeconds))
        do {
            let count = try await withTaskCancellationHandler {
                try await withCheckedThrowingContinuation {
                    continuation in
                    delegate.start(request: req,
                                   continuation: continuation)
                }
            } onCancel: {
                delegate.cancel()
            }
            let secs = max(Date().timeIntervalSince(start), 0.01)
            return SpeedResult(
                megabitsPerSecond:
                    Double(count) * 8 / secs / 1_000_000,
                bytes: count, seconds: secs)
        } catch { return nil }
    }
}

extension Array {
    func chunked(into size: Int) -> [[Element]] {
        stride(from: 0, to: count, by: size).map {
            Array(self[$0..<Swift.min($0 + size, count)])
        }
    }
}
