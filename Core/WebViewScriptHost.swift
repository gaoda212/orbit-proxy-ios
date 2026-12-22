import Foundation

/// engine=webview 的 App 侧宿主（Core 内实现，
/// App 与 Tunnel 共用同一份 Core 源码）。
///
/// 为什么动态加载 WKWebView 而不 import WebKit：
/// Core 同时编入主 App 与 Packet Tunnel 扩展，
/// WebKit 在应用扩展中不可用（扩展 API 限制），
/// 直接 import 会让 Tunnel 目标编译/链接失败。
/// 故运行时以 NSClassFromString 取 WKWebView 类，
/// 经 ObjC IMP 调用 loadHTMLString /
/// evaluateJavaScript；扩展进程（.appex）直接
/// 判定不可用，调用方回退 JavaScriptCore 并
/// 记日志，不冒充 WebView 已运行。
///
/// 桥接模型（无 WKScriptMessageHandler——动态
/// 类无法静态遵循其协议）：页面内 shim 把
/// $done / console / $notification /
/// $persistentStore 写 / $surge 动作收集到
/// window.__orbit，$httpClient/$httpAPI 请求入队；
/// 原生
/// 侧在主线程以 30ms 间隔轮询 __orbitPoll()
/// 取走增量，$httpClient 由原生 URLSession
/// 真发（绕开页面 CORS，响应上限 8 MiB 流式
/// 截断）后以 __orbitDeliver 回调页面；$httpAPI
/// 由调用方注入的 handler 分发（与 JSC 同一
/// LocalAPI dispatch/RPC 路径）后以
/// __orbitDeliverAPI 回调，回调形态与 JSC 一致
/// (error, {status}, data, {status, data, error})。
/// $persistentStore 以启动快照注入、结束写回
/// （调用方负责快照/写回与校验）。
///
/// 有界：源码 ≤2 MiB、轮询结果 ≤4 MiB、日志
/// ≤500 行、$httpClient 总请求 ≤32、单响应
/// ≤8 MiB、整体受脚本 timeout 约束；超时或
/// 完成即 stopLoading 并释放 WebView（至多
/// 3 个并行由 ScriptEngine 的 WebView 门约束）。
/// WebView 不挂窗口（Core 无 UIKit 依赖）：
/// DOM/定时器/Promise 可用，后台节流由系统
/// 决定，超时语义与 JSC 一致（放行）。
public enum WebViewScriptHost {

    public struct Result: Sendable {
        public var logs: [String] = []
        /// $done 参数的 JSON 文本（未调用为 nil）。
        public var doneJSON: String?
        public var error: String?
        public var timedOut = false
        /// $persistentStore 写回：key -> 值（nil=删除）。
        public var storeWrites: [String: String?] = [:]
        /// $notification.post 收集（title/subtitle/body/url）。
        public var notifications: [[String: String]] = []
        /// $surge 动作收集（type + 参数），调用方应用。
        public var surgeActions: [[String: String]] = []
    }

    public static let maxSourceBytes = 2 * 1024 * 1024
    public static let maxPollBytes = 4 * 1024 * 1024
    public static let maxHTTPRequests = 32
    public static let maxAPIRequests = 32

    /// $httpAPI 分发 handler：入参 body 为 JSON
    /// 对象文本（无 body 为 "{}"），返回 HTTP 状态
    /// 与响应 JSON 文本。由 ScriptEngine 注入，
    /// 与 JSC $httpAPI 共用同一 dispatch。
    public typealias HTTPAPIHandler = @Sendable (
        _ method: String, _ path: String,
        _ bodyJSON: String) async -> (status: Int,
                                      json: String)
    public static let maxHTTPResponseBytes = 8 * 1024 * 1024

    /// 当前进程是否可创建 WKWebView：主 App 且
    /// WebKit 类存在。扩展进程恒 false。
    public static var isAvailable: Bool {
        Bundle.main.bundleURL.pathExtension != "appex"
            && NSClassFromString("WKWebView") != nil
    }

    /// 运行一段脚本。bootstrap 为注入全局变量的
    /// JSON 对象文本（$argument/$script/$request
    /// 等，键为全局名）；storeSnapshot 为
    /// $persistentStore 启动快照；defaultStoreKey
    /// 为 read/write 省略 key 时的缺省 key。
    public static func run(
        source: String, timeout: TimeInterval,
        bootstrapJSON: String,
        storeSnapshot: [String: String],
        defaultStoreKey: String,
        httpAPIHandler: HTTPAPIHandler? = nil
    ) async -> Result {
        guard isAvailable else {
            return Result(
                error: "WebView 宿主在当前进程不可用")
        }
        guard source.utf8.count <= maxSourceBytes else {
            return Result(
                error: "脚本源码超过 WebView 宿主上限"
                    + "（\(maxSourceBytes / 1024) KiB）")
        }
        let html = makeHTML(
            source: source, bootstrapJSON: bootstrapJSON,
            storeSnapshot: storeSnapshot,
            defaultStoreKey: defaultStoreKey)
        return await Session(
            html: html, timeout: timeout,
            httpAPIHandler: httpAPIHandler).run()
    }

    // MARK: - 页面构造

    private static func makeHTML(
        source: String, bootstrapJSON: String,
        storeSnapshot: [String: String],
        defaultStoreKey: String
    ) -> String {
        let storeJSON = jsonText(storeSnapshot) ?? "{}"
        let defaultKeyJSON = jsonText(defaultStoreKey)
            ?? "\"\""
        // 源码中的 </script 会提前结束 script 块：
        // 转义为 <\/script（JS 字符串内等价，代码
        // 位出现该序列本身即非法 JS）。
        let safeSource = source.replacingOccurrences(
            of: "</script", with: "<\\/script",
            options: .caseInsensitive)
        let safeBootstrap = bootstrapJSON
            .replacingOccurrences(of: "</script",
                                  with: "<\\/script",
                                  options: .caseInsensitive)
        return """
        <!DOCTYPE html><html><head><meta charset="utf-8">
        </head><body><script>
        \(shimJS)
        window.__orbitStore = \(storeJSON);
        window.__orbitDefaultKey = \(defaultKeyJSON);
        (function(){var b = \(safeBootstrap);
          for (var k in b) { window[k] = b[k]; }})();
        try {
        \(safeSource)
        } catch (e) {
          window.__orbit.error =
            String((e && e.stack) || e);
        }
        </script></body></html>
        """
    }

    private static func jsonText(_ value: Any) -> String? {
        guard JSONSerialization.isValidJSONObject(value)
                || value is String,
              let data = try? JSONSerialization.data(
                  withJSONObject: value,
                  options: [.fragmentsAllowed])
        else { return nil }
        return String(data: data, encoding: .utf8)?
            .replacingOccurrences(of: "</script",
                                  with: "<\\/script",
                                  options: .caseInsensitive)
    }

    /// 页面 shim：收集式桥（见文件头）。日志/请求
    /// 队列均有界，超限丢弃并记一条截断日志。
    private static let shimJS = #"""
    window.__orbit = {logs: [], done: null, hasDone: false,
      error: null, storeWrites: {}, notifications: [],
      surgeActions: [], httpQueue: [], httpCallbacks: {},
      httpSeq: 0, apiQueue: [], apiCallbacks: {},
      apiSeq: 0, logTruncated: false};
    (function() {
      var O = window.__orbit;
      function formatArg(a) {
        if (typeof a === "string") { return a; }
        if (a instanceof Error) {
          return (a.name || "Error") + ": " + (a.message || "");
        }
        if (a === undefined) { return "undefined"; }
        if (typeof a === "function" || typeof a === "symbol"
            || typeof a === "bigint") { return String(a); }
        try {
          var seen = (typeof WeakSet !== "undefined")
            ? new WeakSet() : null;
          var text = JSON.stringify(a, function(k, val) {
            if (val instanceof Error) {
              return (val.name || "Error") + ": "
                + (val.message || "");
            }
            if (typeof val === "bigint") { return String(val); }
            if (val && typeof val === "object" && seen) {
              if (seen.has(val)) { return "[Circular]"; }
              seen.add(val);
            }
            return val;
          });
          return text === undefined ? String(a) : text;
        } catch (e) { return String(a); }
      }
      function logLine(args, level) {
        if (O.logs.length >= 500) {
          if (!O.logTruncated) {
            O.logTruncated = true;
            O.logs.push("(日志过多，后续已截断)");
          }
          return;
        }
        var parts = [];
        for (var i = 0; i < args.length; i++) {
          parts.push(formatArg(args[i]));
        }
        var prefix = (level === "warn" || level === "error"
                      || level === "debug")
          ? "[" + level + "] " : "";
        O.logs.push((prefix + parts.join(" ")).slice(0, 2048));
      }
      ["log", "info", "warn", "error", "debug"].forEach(
        function(level) {
          console[level] = function() {
            logLine(arguments, level);
          };
        });
      // 二进制 body 编码：ArrayBuffer/TypedArray/DataView
      // 只取视图范围（byteOffset..+byteLength），普通数字
      // 数组按字节；其余返回 null（走文本/JSON 路径）。
      function bytesBase64(v) {
        var view = null;
        if (typeof ArrayBuffer !== "undefined"
            && ArrayBuffer.isView && ArrayBuffer.isView(v)) {
          view = new Uint8Array(v.buffer, v.byteOffset,
                                v.byteLength);
        } else if (v instanceof ArrayBuffer) {
          view = new Uint8Array(v);
        } else if (Array.isArray(v)) {
          for (var i = 0; i < v.length; i++) {
            if (typeof v[i] !== "number" || !isFinite(v[i])) {
              return null;
            }
          }
          view = Uint8Array.from(v);
        } else {
          return null;
        }
        var binary = "";
        for (var j = 0; j < view.length; j += 8192) {
          binary += String.fromCharCode.apply(
            null, view.subarray(j, j + 8192));
        }
        return btoa(binary);
      }
      function encodeBodyField(obj, key) {
        if (!obj || typeof obj !== "object") { return obj; }
        var encoded = bytesBase64(obj[key]);
        if (encoded === null) { return obj; }
        var copy = {};
        for (var k in obj) { copy[k] = obj[k]; }
        copy[key] = {__orbitBytesBase64: encoded};
        return copy;
      }
      window.$done = function(value) {
        if (O.hasDone) {
          logLine(["重复 $done 已忽略（只认第一次）"]);
          return;
        }
        O.hasDone = true;
        try {
          var payload = value === undefined ? null : value;
          payload = encodeBodyField(payload, "body");
          if (payload && typeof payload === "object"
              && payload.response) {
            var withResponse = {};
            for (var k in payload) {
              withResponse[k] = payload[k];
            }
            withResponse.response = encodeBodyField(
              payload.response, "body");
            payload = withResponse;
          }
          O.done = JSON.stringify(payload);
        } catch (e) {
          O.error = "$done 参数不可序列化：" + e;
        }
      };
      window.$notification = {
        post: function(title, subtitle, body, options) {
          if (O.notifications.length >= 32) { return; }
          O.notifications.push({
            title: String(title || ""),
            subtitle: String(subtitle || ""),
            body: String(body || ""),
            url: options && options.url
              ? String(options.url) : ""});
        }
      };
      function storeKey(key) {
        if (key === undefined || key === null || key === "") {
          return window.__orbitDefaultKey;
        }
        return String(key);
      }
      window.$persistentStore = {
        read: function(key) {
          var k = storeKey(key);
          if (k in O.storeWrites) {
            return O.storeWrites[k];
          }
          var v = window.__orbitStore[k];
          return v === undefined ? null : v;
        },
        write: function(value, key) {
          // 显式 key 含 "/" 非法（缺省 key 本身是
          // script-path 可含 "/"，不在此列）：失败
          // 返回 false，不假装已写（原生写回亦拒绝）。
          if (key !== undefined && key !== null && key !== ""
              && String(key).indexOf("/") !== -1) {
            return false;
          }
          var k = storeKey(key);
          if (value === null || value === undefined) {
            O.storeWrites[k] = null;
            return true;
          }
          var text;
          if (typeof value === "string") {
            text = value;
          } else {
            // 非字符串一律 JSON 化；循环引用/BigInt
            // 抛错、函数/Symbol 结果 undefined：
            // 失败返回 false 且不改原值。
            try { text = JSON.stringify(value); }
            catch (e) { return false; }
            if (text === undefined) { return false; }
          }
          var byteLength = unescape(
            encodeURIComponent(text)).length;
          if (byteLength > 4 * 1024 * 1024) { return false; }
          O.storeWrites[k] = text;
          return true;
        },
        remove: function(key) {
          if (key !== undefined && key !== null && key !== ""
              && String(key).indexOf("/") !== -1) {
            return false;
          }
          O.storeWrites[storeKey(key)] = null;
          return true;
        }
      };
      window.$surge = {
        setSelectGroupPolicy: function(group, policy) {
          O.surgeActions.push({type: "setSelectGroupPolicy",
            group: String(group || ""),
            policy: String(policy || "")});
          return true;
        },
        setOutboundMode: function(mode) {
          O.surgeActions.push({type: "setOutboundMode",
            mode: String(mode || "")});
          return true;
        },
        setHTTPCaptureEnabled: function(enabled) {
          O.surgeActions.push({type: "setCapture",
            enabled: enabled ? "true" : "false"});
          return true;
        },
        setRewriteEnabled: function(enabled) {
          O.surgeActions.push({type: "setRewrite",
            enabled: enabled ? "true" : "false"});
          return true;
        },
        logbook: function(content) {
          logLine(["logbook: " + String(content || "")]);
          return true;
        },
        selectGroupDetails: function() {
          return window.__orbitSelectGroups
            || {groups: {}, decisions: {}};
        },
      };
      window.$utils = {
        geoip: function() { return null; },
        ipasn: function() { return null; },
        ipaso: function() { return null; },
        ungzip: function() { return null; }
      };
      window.$httpAPI = function(method, path, body,
                                 callback) {
        if (typeof callback !== "function") {
          logLine(["$httpAPI 缺少 callback，已忽略"]);
          return;
        }
        if (typeof method !== "string" || !method
            || typeof path !== "string" || !path) {
          callback("$httpAPI 参数无效：需 "
            + "(method, path, body, callback)",
            null, null);
          return;
        }
        if (O.apiSeq >= 32) {
          callback("$httpAPI 请求数超过上限 32",
                   null, null);
          return;
        }
        var bodyJSON = "{}";
        if (body !== undefined && body !== null) {
          try {
            bodyJSON = JSON.stringify(body) || "{}";
          } catch (e) {
            callback("$httpAPI body 不可序列化：" + e,
                     null, null);
            return;
          }
        }
        var id = ++O.apiSeq;
        O.apiCallbacks[id] = callback;
        O.apiQueue.push({id: id, method: method,
          path: path, body: bodyJSON});
      };
      window.__orbitDeliverAPI = function(id, error,
          status, jsonText) {
        var callback = O.apiCallbacks[id];
        delete O.apiCallbacks[id];
        if (!callback) { return; }
        var data = null;
        try {
          data = JSON.parse(jsonText || "null");
        } catch (e) { data = null; }
        callback(error, {status: status}, data,
          {status: status, data: data, error: error});
      };
      function http(method) {
        return function(options, callback) {
          if (typeof callback !== "function") {
            logLine(["$httpClient." + method.toLowerCase()
              + " 缺少 callback，已忽略"]);
            return;
          }
          if (O.httpSeq >= 32) {
            callback("$httpClient 请求数超过上限 32",
                     null, null);
            return;
          }
          var opts = typeof options === "string"
            ? {url: options} : (options || {});
          var id = ++O.httpSeq;
          O.httpCallbacks[id] = {
            callback: callback,
            binary: !!opts["binary-mode"]};
          var body = opts.body;
          var bodyText = null;
          var bodyBase64 = null;
          var bodyIsJSON = false;
          if (body !== undefined && body !== null) {
            bodyBase64 = bytesBase64(body);
            if (bodyBase64 === null) {
              if (typeof body === "string") {
                bodyText = body;
              } else {
                try {
                  bodyText = JSON.stringify(body);
                  bodyIsJSON = bodyText !== undefined;
                } catch (e) { bodyText = String(body); }
              }
            }
          }
          O.httpQueue.push({id: id, method: method,
            url: String(opts.url || opts.URL || ""),
            headers: opts.headers || {},
            body: bodyText,
            bodyBase64: bodyBase64,
            bodyIsJSON: bodyIsJSON,
            timeout: Number(opts.timeout) || 0,
            insecure: !!opts.insecure,
            autoRedirect: opts["auto-redirect"] !== false});
        };
      }
      window.$httpClient = {
        get: http("GET"), post: http("POST"),
        put: http("PUT"), delete: http("DELETE"),
        head: http("HEAD"), patch: http("PATCH"),
        options: http("OPTIONS")
      };
      window.__orbitDeliver = function(id, error, response,
                                       dataBase64) {
        var entry = O.httpCallbacks[id];
        delete O.httpCallbacks[id];
        if (!entry) { return; }
        var data = null;
        if (dataBase64 !== null && dataBase64 !== undefined) {
          var raw = atob(dataBase64);
          if (entry.binary) {
            data = new Uint8Array(raw.length);
            for (var i = 0; i < raw.length; i++) {
              data[i] = raw.charCodeAt(i);
            }
          } else {
            try {
              data = decodeURIComponent(escape(raw));
            } catch (e) { data = raw; }
          }
        }
        entry.callback(error, response, data);
      };
      window.__orbitPoll = function() {
        var payload = {
          logs: O.logs, hasDone: O.hasDone, done: O.done,
          error: O.error, storeWrites: O.storeWrites,
          notifications: O.notifications,
          surgeActions: O.surgeActions,
          httpQueue: O.httpQueue,
          apiQueue: O.apiQueue,
          pendingHTTP: Object.keys(O.httpCallbacks).length
            + Object.keys(O.apiCallbacks).length};
        O.logs = []; O.notifications = [];
        O.surgeActions = []; O.httpQueue = [];
        O.apiQueue = [];
        O.storeWrites = {};
        return JSON.stringify(payload);
      };
      window.addEventListener("error", function(event) {
        if (!O.error) {
          O.error = String(event.message || event.error || "");
        }
      });
    })();
    """#

    // MARK: - 会话（主线程）

    @MainActor
    private final class Session {
        private let html: String
        private let timeout: TimeInterval
        private var webView: NSObject?
        private var httpTaskCount = 0
        private var apiTaskCount = 0
        private let httpAPIHandler: HTTPAPIHandler?

        init(html: String, timeout: TimeInterval,
             httpAPIHandler: HTTPAPIHandler? = nil) {
            self.html = html
            self.timeout = min(max(timeout, 0.1), 120)
            self.httpAPIHandler = httpAPIHandler
        }

        func run() async -> Result {
            var result = Result()
            guard let cls = NSClassFromString("WKWebView")
                    as? NSObject.Type else {
                result.error = "WKWebView 类不可用"
                return result
            }
            let view = cls.init()
            webView = view
            defer {
                _ = view.perform(Selector("stopLoading"))
                webView = nil
            }
            loadHTML(view)
            let deadline = Date().addingTimeInterval(timeout)
            var idlePolls = 0
            while Date() < deadline {
                try? await Task.sleep(
                    nanoseconds: 30_000_000)
                guard let payload = await poll(view) else {
                    idlePolls += 1
                    // 页面尚未就绪/JS 长任务占住：
                    // 持续轮询至超时，不误判结束。
                    continue
                }
                idlePolls = 0
                result.logs += payload.logs
                if result.logs.count > 500 {
                    result.logs = Array(result.logs.prefix(500))
                }
                for (key, value) in payload.storeWrites {
                    result.storeWrites[key] = .some(value)
                }
                result.notifications += payload.notifications
                result.surgeActions += payload.surgeActions
                for request in payload.httpQueue {
                    httpTaskCount += 1
                    guard httpTaskCount
                            <= WebViewScriptHost
                                .maxHTTPRequests else {
                        await deliver(
                            view, id: request.id,
                            error: "$httpClient 请求数超过上限",
                            response: nil, data: nil)
                        continue
                    }
                    // 串行真发：脚本并行发出的请求逐个
                    // 完成回调，语义不丢；总时限由
                    // deadline 与单请求超时共同约束。
                    let remaining = deadline
                        .timeIntervalSinceNow
                    guard remaining > 0 else { break }
                    let outcome = await HTTPFetcher.fetch(
                        request,
                        timeout: min(
                            request.timeout > 0
                                ? request.timeout : 30,
                            remaining))
                    await deliver(
                        view, id: request.id,
                        error: outcome.error,
                        response: outcome.response,
                        data: outcome.data)
                }
                for request in payload.apiQueue {
                    apiTaskCount += 1
                    guard apiTaskCount
                            <= WebViewScriptHost
                                .maxAPIRequests else {
                        await deliverAPI(
                            view, id: request.id,
                            error: "$httpAPI 请求数超过上限",
                            status: 0, json: "{}")
                        continue
                    }
                    guard let httpAPIHandler else {
                        await deliverAPI(
                            view, id: request.id,
                            error: "$httpAPI 在 WebView "
                                + "宿主未桥接",
                            status: 0, json: "{}")
                        continue
                    }
                    // 与 $httpClient 同样串行分发，
                    // 总时限由 deadline 约束（handler
                    // 自带 RPC 超时，不无限等待）。
                    let outcome = await httpAPIHandler(
                        request.method, request.path,
                        request.body)
                    let error: String? =
                        outcome.status >= 400
                        ? Self.apiErrorText(
                            status: outcome.status,
                            json: outcome.json)
                        : nil
                    await deliverAPI(
                        view, id: request.id,
                        error: error,
                        status: outcome.status,
                        json: outcome.json)
                }
                if let error = payload.error, !error.isEmpty {
                    result.error = "JS 异常：\(error)"
                    return result
                }
                if payload.hasDone {
                    result.doneJSON = payload.done
                    return result
                }
                _ = idlePolls
            }
            // 超时前最后取一次增量日志/写回。
            if let payload = await poll(view) {
                result.logs += payload.logs
                for (key, value) in payload.storeWrites {
                    result.storeWrites[key] = .some(value)
                }
                result.notifications += payload.notifications
                result.surgeActions += payload.surgeActions
                if payload.hasDone {
                    result.doneJSON = payload.done
                    return result
                }
            }
            result.timedOut = true
            result.error = "脚本超时（\(timeout)s），已放行"
            return result
        }

        private struct PollPayload {
            var logs: [String] = []
            var hasDone = false
            var done: String?
            var error: String?
            var storeWrites: [String: String?] = [:]
            var notifications: [[String: String]] = []
            var surgeActions: [[String: String]] = []
            var httpQueue: [HTTPFetcher.Request] = []
            var apiQueue: [APIRequest] = []
        }

        private struct APIRequest {
            var id: Int
            var method: String
            var path: String
            var body: String
        }

        private func poll(_ view: NSObject) async
            -> PollPayload? {
            guard let value = await evaluate(
                    view, "window.__orbitPoll ? "
                        + "window.__orbitPoll() : null"),
                  let text = value as? String,
                  text.utf8.count
                    <= WebViewScriptHost.maxPollBytes,
                  let data = text.data(using: .utf8),
                  let object = try? JSONSerialization
                      .jsonObject(with: data)
                      as? [String: Any]
            else { return nil }
            var payload = PollPayload()
            payload.logs = (object["logs"] as? [Any])?
                .compactMap { $0 as? String } ?? []
            payload.hasDone = object["hasDone"] as? Bool
                ?? false
            payload.done = object["done"] as? String
            payload.error = object["error"] as? String
            if let writes = object["storeWrites"]
                as? [String: Any] {
                for (key, value) in writes {
                    payload.storeWrites[key] =
                        .some(value as? String)
                }
            }
            payload.notifications = Self.stringDicts(
                object["notifications"])
            payload.surgeActions = Self.stringDicts(
                object["surgeActions"])
            if let queue = object["httpQueue"] as? [[String: Any]] {
                payload.httpQueue = queue.compactMap {
                    HTTPFetcher.Request(json: $0)
                }
            }
            if let queue = object["apiQueue"] as? [[String: Any]] {
                payload.apiQueue = queue.compactMap { item in
                    guard let id = item["id"] as? Int,
                          let method = item["method"]
                              as? String,
                          let path = item["path"] as? String,
                          method.utf8.count <= 16,
                          path.utf8.count <= 2048
                    else { return nil }
                    let body = item["body"] as? String
                        ?? "{}"
                    guard body.utf8.count
                            <= 1024 * 1024 else {
                        return nil
                    }
                    return APIRequest(
                        id: id, method: method,
                        path: path, body: body)
                }
            }
            return payload
        }

        private static func stringDicts(_ value: Any?)
            -> [[String: String]] {
            guard let array = value as? [[String: Any]]
            else { return [] }
            return array.prefix(32).map { dict in
                dict.reduce(into: [String: String]()) {
                    if let text = $1.value as? String {
                        $0[$1.key] = String(text.prefix(2048))
                    }
                }
            }
        }

        private func deliver(_ view: NSObject, id: Int,
                             error: String?,
                             response: [String: Any]?,
                             data: Data?) async {
            let errorJSON = Self.jsonLiteral(error)
            let responseJSON = response.flatMap {
                Self.jsonText($0)
            } ?? "null"
            let dataJSON = Self.jsonLiteral(
                data?.base64EncodedString())
            _ = await evaluate(
                view,
                "window.__orbitDeliver(\(id), \(errorJSON), "
                    + "\(responseJSON), \(dataJSON))")
        }

        private func deliverAPI(
            _ view: NSObject, id: Int,
            error: String?, status: Int,
            json: String) async {
            let errorJSON = Self.jsonLiteral(error)
            // json 为 handler 返回的 JSON 文本，
            // 以字符串字面量传回页面再 JSON.parse，
            // 避免把不可信文本直接拼进脚本。
            let jsonJSON = Self.jsonLiteral(json)
            _ = await evaluate(
                view,
                "window.__orbitDeliverAPI(\(id), "
                    + "\(errorJSON), \(status), "
                    + "\(jsonJSON))")
        }

        private static func apiErrorText(
            status: Int, json: String) -> String {
            if let data = json.data(using: .utf8),
               let object = try? JSONSerialization
                   .jsonObject(with: data)
                   as? [String: Any],
               let message = object["error"] as? String,
               !message.isEmpty {
                return message
            }
            return "HTTP \(status)"
        }

        private static func jsonLiteral(_ value: String?)
            -> String {
            guard let value else { return "null" }
            return jsonText(value) ?? "null"
        }

        private static func jsonText(_ value: Any) -> String? {
            WebViewScriptHost.jsonText(value)
        }

        // MARK: 动态 WKWebView 调用

        private func loadHTML(_ view: NSObject) {
            let selector = Selector("loadHTMLString:baseURL:")
            guard view.responds(to: selector) else { return }
            typealias IMP = @convention(c) (
                AnyObject, Selector, NSString, NSURL?) -> Void
            let imp = view.method(for: selector)
            unsafeBitCast(imp, to: IMP.self)(
                view, selector, html as NSString, nil)
        }

        /// evaluateJavaScript 动态调用；JS 死循环时
        /// completion 永不回调，以 1 秒竞速放弃本次
        /// 轮询（continuation 由超时侧恢复，迟到
        /// 回调被 OnceBox 挡住）。
        private func evaluate(_ view: NSObject,
                              _ script: String) async -> Any? {
            let selector = Selector(
                "evaluateJavaScript:completionHandler:")
            guard view.responds(to: selector) else {
                return nil
            }
            return await withCheckedContinuation {
                continuation in
                let once = OnceBox(continuation)
                typealias Block = @convention(block)
                    (Any?, NSError?) -> Void
                typealias IMP = @convention(c) (
                    AnyObject, Selector, NSString, Block)
                    -> Void
                let block: Block = { value, _ in
                    once.resume(value)
                }
                let imp = view.method(for: selector)
                unsafeBitCast(imp, to: IMP.self)(
                    view, selector, script as NSString, block)
                DispatchQueue.main.asyncAfter(
                    deadline: .now() + 1) {
                    once.resume(nil)
                }
            }
        }

        private final class OnceBox: @unchecked Sendable {
            private let lock = NSLock()
            private var continuation:
                CheckedContinuation<Any?, Never>?
            init(_ continuation:
                    CheckedContinuation<Any?, Never>) {
                self.continuation = continuation
            }
            func resume(_ value: Any?) {
                lock.lock()
                let pending = continuation
                continuation = nil
                lock.unlock()
                pending?.resume(returning: value)
            }
        }
    }

    // MARK: - $httpClient 原生转发（流式限长）

    private enum HTTPFetcher {
        struct Request {
            var id: Int
            var method: String
            var url: String
            var headers: [String: String]
            var body: String?
            var bodyData: Data?
            var bodyIsJSON = false
            var timeout: TimeInterval
            var insecure: Bool
            var autoRedirect: Bool

            init?(json: [String: Any]) {
                guard let id = (json["id"] as? NSNumber)?
                        .intValue,
                      let method = json["method"] as? String,
                      let url = json["url"] as? String
                else { return nil }
                self.id = id
                self.method = method
                self.url = url
                self.headers = (json["headers"]
                    as? [String: Any])?.reduce(
                        into: [String: String]()) {
                    if let text = $1.value as? String {
                        $0[$1.key] = text
                    }
                } ?? [:]
                self.body = json["body"] as? String
                if let base64 = json["bodyBase64"] as? String {
                    self.bodyData = Data(base64Encoded: base64)
                }
                self.bodyIsJSON = json["bodyIsJSON"] as? Bool
                    ?? false
                self.timeout = (json["timeout"] as? NSNumber)?
                    .doubleValue ?? 0
                self.insecure = json["insecure"] as? Bool
                    ?? false
                self.autoRedirect = json["autoRedirect"]
                    as? Bool ?? true
            }
        }

        struct Outcome {
            var error: String?
            var response: [String: Any]?
            var data: Data?
        }

        static func fetch(_ request: Request,
                          timeout: TimeInterval) async
            -> Outcome {
            guard let url = URL(string: request.url),
                  let scheme = url.scheme?.lowercased(),
                  scheme == "http" || scheme == "https"
            else {
                return Outcome(error: "无效的 URL（仅支持 http/https）")
            }
            var urlRequest = URLRequest(
                url: url,
                timeoutInterval: max(timeout, 0.1))
            urlRequest.httpMethod = request.method
            for (key, value) in request.headers {
                urlRequest.setValue(
                    value, forHTTPHeaderField: key)
            }
            if request.method != "GET",
               request.method != "HEAD" {
                if let bodyData = request.bodyData {
                    urlRequest.httpBody = bodyData
                } else if let body = request.body {
                    urlRequest.httpBody = Data(body.utf8)
                    if request.bodyIsJSON,
                       !request.headers.keys.contains(where: {
                           $0.lowercased() == "content-type"
                       }) {
                        urlRequest.setValue(
                            "application/json",
                            forHTTPHeaderField: "Content-Type")
                    }
                }
            }
            let config = URLSessionConfiguration.ephemeral
            config.timeoutIntervalForRequest =
                max(timeout, 0.1)
            config.timeoutIntervalForResource =
                max(timeout, 0.1)
            config.connectionProxyDictionary = [:]
            return await withCheckedContinuation {
                continuation in
                let delegate = Delegate(
                    insecure: request.insecure,
                    autoRedirect: request.autoRedirect
                ) { outcome in
                    continuation.resume(returning: outcome)
                }
                let session = URLSession(
                    configuration: config, delegate: delegate,
                    delegateQueue: nil)
                delegate.session = session
                session.dataTask(with: urlRequest).resume()
            }
        }

        private final class Delegate: NSObject,
            URLSessionDataDelegate {
            private let insecure: Bool
            private let autoRedirect: Bool
            private let completion: (Outcome) -> Void
            private var buffer = Data()
            private var httpResponse: HTTPURLResponse?
            private var finished = false
            private let lock = NSLock()
            weak var session: URLSession?

            init(insecure: Bool, autoRedirect: Bool,
                 completion: @escaping (Outcome) -> Void) {
                self.insecure = insecure
                self.autoRedirect = autoRedirect
                self.completion = completion
            }

            private func finish(_ outcome: Outcome) {
                lock.lock()
                guard !finished else {
                    lock.unlock()
                    return
                }
                finished = true
                lock.unlock()
                session?.invalidateAndCancel()
                completion(outcome)
            }

            func urlSession(
                _ session: URLSession,
                task: URLSessionTask,
                willPerformHTTPRedirection
                    response: HTTPURLResponse,
                newRequest request: URLRequest,
                completionHandler: @escaping
                    (URLRequest?) -> Void) {
                completionHandler(autoRedirect ? request : nil)
            }

            func urlSession(
                _ session: URLSession,
                didReceive challenge:
                    URLAuthenticationChallenge,
                completionHandler: @escaping (
                    URLSession.AuthChallengeDisposition,
                    URLCredential?) -> Void) {
                if insecure,
                   challenge.protectionSpace
                       .authenticationMethod
                       == NSURLAuthenticationMethodServerTrust,
                   let trust = challenge.protectionSpace
                       .serverTrust {
                    completionHandler(
                        .useCredential,
                        URLCredential(trust: trust))
                } else {
                    completionHandler(
                        .performDefaultHandling, nil)
                }
            }

            func urlSession(
                _ session: URLSession,
                dataTask: URLSessionDataTask,
                didReceive response: URLResponse,
                completionHandler: @escaping (
                    URLSession.ResponseDisposition) -> Void) {
                httpResponse = response as? HTTPURLResponse
                completionHandler(.allow)
            }

            func urlSession(
                _ session: URLSession,
                dataTask: URLSessionDataTask,
                didReceive data: Data) {
                lock.lock()
                buffer += data
                let over = buffer.count
                    > WebViewScriptHost.maxHTTPResponseBytes
                lock.unlock()
                if over {
                    finish(Outcome(
                        error: "$httpClient 响应超过 "
                            + "\(WebViewScriptHost.maxHTTPResponseBytes / 1024 / 1024) MiB 上限"))
                }
            }

            func urlSession(
                _ session: URLSession, task: URLSessionTask,
                didCompleteWithError error: Error?) {
                if let error {
                    finish(Outcome(
                        error: error.localizedDescription))
                    return
                }
                var headers: [String: String] = [:]
                if let httpResponse {
                    for (key, value) in httpResponse
                        .allHeaderFields {
                        headers[String(describing: key)] =
                            String(describing: value)
                    }
                }
                let status = httpResponse?.statusCode ?? 0
                finish(Outcome(
                    response: [
                        "status": status,
                        "statusCode": status,
                        "headers": headers,
                    ],
                    data: buffer))
            }
        }
    }
}
