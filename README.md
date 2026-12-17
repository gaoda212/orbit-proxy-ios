# SurgeClone

参照 Surge 的通用形态自研的 iOS 代理 App：SwiftUI 界面（原生适配 iOS 26
Liquid Glass）+ Packet Tunnel 扩展 + Surge 风格配置解析与规则引擎 +
Rust tun2socks 内核（TCP TUN 转发）。未使用 Surge 的商标、图标或专有代码；
配置格式为通用形态的自研实现。仅供学习与自用研究。

## 当前状态（2026-12-17）

- **CI 状态**：此前运行 #15/#16 全绿（无签名编译 + 106 个单元测试 +
  Rust 内核集成）。2026-12-17 阶段一完善与手册差距补齐分批推送，
  每批以 GitHub Actions 结果为准，见提交历史。阶段二协议批次 A
  （SS2022/obfs、VMess AEAD、Trojan WS/gRPC、VLESS gRPC，含 31 个
  新单元测试）已推送，CI 结果以最新运行为准。
- **功能差距矩阵**：对照 Surge 公开手册的逐项核对见
  [docs/feature-matrix.md](docs/feature-matrix.md)
  （已实现 / 本次补齐 / 平台限制 / 暂缓）。
- **Rust 内核集成已验证**：手动触发 `enable_tun2socks=1` 的构建
  （运行 #16）成功，内核已编进 iOS 构建并链接、单元测试通过；
  内核仍默认关，是否默认启用待真机实测后决定。
- **未真机验证**：无签名 CI 产物不能装机。真机运行需要付费 Apple
  Developer 账号（99 美元/年）+ NetworkExtension entitlement 申请批准，
  以及一台 Mac（自己的、租的或借的）做签名与调试。免费 Apple ID
  侧载无法使用 Packet Tunnel。
- 开发优先级（已定）：**先完善未实现功能并对照 Surge 手册补齐，再补全协议**（含 Snell v5/v6、Tailscale、TrustTunnel、WireGuard，后续阶段）。

## 架构

```
SurgeClone/
  App/                  SwiftUI 五页：首页 / 策略 / 请求 / 配置 / 设置
                        （规则明细从配置页进入）
    HomeView.swift        电源开关、连接时长、当前策略/出口节点、流量与速率曲线
    ProxyViews.swift      策略组点选、延迟着色、搜索/排序、测速、节点详情
    LogViews.swift        请求日志（过滤/搜索/详情）、App 日志
    ProfileViews.swift    多配置切换、校验、编辑器、订阅/模块导入、Panel
    RuleViews.swift       规则 / 脚本 / 重写明细
    SettingsView.swift    On Demand/测速模式/出站模式、MITM CA、外部资源、关于
    LiquidGlass.swift     iOS 26 液态玻璃封装（旧 SDK/旧系统自动回退材质）
    VPNManager.swift      NETunnelProviderManager 安装与启停
    ScriptScheduler.swift cron 脚本调度（前台 Timer + BGAppRefresh）
  Core/                 App 与 Tunnel 共享
    Models.swift          ProxyNode / ProxyGroup / Rule / Profile
    SurgeParser.swift     配置解析 + 校验报告（错误/警告汇总）
    RuleEngine.swift      按序匹配、规则集展开、延迟选优（并发锁保护）
    RemoteResources.swift RULE-SET/DOMAIN-SET 与 policy-path 下载/缓存/刷新
    NodeURI.swift         ss:// trojan:// vless:// vmess:// URI 与订阅文本解析
    CryptoPrimitives.swift BLAKE3 / AES 单块 / XChaCha20-Poly1305 / CRC32
    Shadowsocks2022.swift SS2022（SIP022）TCP/UDP + simple-obfs plugin
    VMess.swift           VMess AEAD（alterId=0）
    GRPCStream.swift      HTTP/2 + HPACK + gRPC gun 传输
    LatencyTester.swift   节点 TCP / 经代理 HTTP 延迟测速
    TrafficLog.swift      连接流量记录与累计统计（App Group 共享）
    SharedConfig.swift    App Group 共享配置与策略组选择
    DNSPacket.swift       DNS 报文编解码
    IPPacket.swift        IP/UDP 包解析与回包封装
    GeoIP.swift           纯 Swift MaxMind DB 读取器
    Rewrite.swift         URL/Header/Body 重写、Map Local、正则安全检查
    HostMapping.swift     [Host] 本地 DNS 映射匹配
    ProfileLibrary.swift  多配置库模型
    ModuleImport.swift    .sgmodule 模块解析与合并
    ScriptEngine.swift    JavaScriptCore 脚本引擎
    ScriptStore.swift     远程脚本下载与缓存
  Tunnel/               Packet Tunnel Extension
    PacketTunnelProvider.swift  虚拟 IP / DNS / 路由 + NEProxySettings
    LocalProxyServer.swift      本地 HTTP 代理（CONNECT + 普通 HTTP）
    （协议实现已迁 Core/Upstream.swift、ProxyStream.swift、Shadowsocks.swift、
      TrojanVLESS.swift，App 测速与 Tunnel 共用；Tunnel 下同名旧文件已排除
      编译，待仓库手动删除）
    UDPRelay.swift              TUN UDP/DNS 包级中继
    DNSService.swift            DNS 转发 / DoH / Fake-IP
    MITM.swift                  本地 CA、叶子证书、TLS 终止（HTTP/1.1）
    ScriptHookAdapter.swift     脚本钩子接入代理路径
    Tun2SocksBridge.swift       Rust 内核 Swift 桥接（开关控制编译）
  rust/tun2socks/       Rust 内核 crate（smoltcp 用户态 TCP 栈，staticlib + C FFI）
  Tests/                单元测试（持续补充）
  docs/feature-matrix.md  对照 Surge 手册的功能差距矩阵
  project.yml           XcodeGen 工程描述（deployment target iOS 16）
  example.conf          示例配置（占位节点，无真实凭据）
  .github/workflows/ios-build.yml  GitHub Actions 编译检查
```

数据路径：

- HTTP/HTTPS：经 `NEProxySettings` 系统代理进入扩展内本地代理
  （127.0.0.1:6152），按规则决定 DIRECT / REJECT / HTTP(S) / SOCKS5 /
  Shadowsocks / Trojan / VLESS；重写、MITM、脚本只在这条路径生效。
- UDP/DNS：TUN 包级中继（Swift `UDPRelay` + `DNSService`），按规则分流。
- 其他 TCP：默认丢弃；启用 Rust 内核后由 tun2socks 透明终结，
  复用同一套规则引擎与上游转发（见「Rust 内核」）。

## 已实现

### 配置与规则

- Surge 风格配置：`[General]`、`[Proxy]`
  （direct/reject 系/http/https/socks5/ss/trojan/vless/vmess）、
  `[Proxy Group]`（select/url-test/fallback/load-balance/smart 近似/
  subnet，含 policy-path 订阅）、`[Rule]`（DOMAIN 系含 WILDCARD、
  IP-CIDR/6、GEOIP/GEOIP,UNKNOWN、IP-ASN、DEST/SRC/IN-PORT、SRC-IP、
  PROTOCOL、USER-AGENT、URL-REGEX、RULE-SET、DOMAIN-SET、SCRIPT、
  AND/OR/NOT 逻辑组合、FINAL；PROCESS-NAME/DEVICE-NAME/MAC-ADDRESS
  在 iOS 无 API，校验警告且永不命中）、`[Host]`、`[MITM]`、
  `[URL Rewrite]`、`[Header Rewrite]`、`[Body Rewrite]`、`[Map Local]`、
  `[Script]`、`[Panel]`。校验含重名（节点/组/脚本/面板）、组环引用、
  逻辑子规则、正则安全、端口/IP 表达式等，配置页可实时校验。
- 多配置切换（新建/复制/重命名/删除/切换，切换后运行中隧道需重启
  生效）；.sgmodule 模块导入（元数据/参数、段落合并、General/MITM
  覆盖与 %APPEND%/%INSERT%；独立开关与订阅更新未实现，导入为一次性
  合并进配置文本）。
- 订阅链接一键导入 UI（粘贴/剪贴板拉取、解析节点、生成新配置或
  合并进现有配置）；出站模式（按规则/全部直连/全局代理，设置页切换）。
- RULE-SET / DOMAIN-SET：远程下载、App Group 缓存、过期刷新、
  规则集文本解析（类型行/纯域名/纯 IP/CIDR/Clash payload 行），
  匹配时展开；下载或解析失败保留旧缓存。
- policy-path 策略订阅：Surge 节点行、ss:// trojan:// vless://
  vmess:// URI 列表与 base64 订阅，缓存/刷新/合并进策略组
  （同名冲突自动改名）。
- url-test / fallback / load-balance / smart 真实测速：TCP 握手或
  经代理 HTTP（generate_204 类，设置页可选模式）延迟，
  timeout/interval/tolerance 可配，测试 URL 解析顺序为组 url/test-url
  > proxy-test-url > internet-test-url；https 测试地址经代理无法测速
  会明确失败。Tunnel 周期测速 + App 手动测速，延迟显示在策略页。

### 协议与转发

- Shadowsocks AEAD（aes-128/192/256-gcm、chacha20-ietf-poly1305，
  EVP_BytesToKey + 手工 HKDF-SHA1 子密钥），含 UDP AEAD（SIP004）。
- Shadowsocks 2022（SIP022）：2022-blake3-aes-128-gcm /
  2022-blake3-aes-256-gcm / 2022-blake3-chacha20-poly1305，
  TCP + UDP 会话化中继；BLAKE3 自研（CryptoKit 无 BLAKE3，
  derive_key 子密钥、时间戳 ±30 秒与 salt 回显防重放、UDP
  滑动窗口防重放）。PSK 须为固定长度密钥的 base64；多用户
  iPSK（SIP023）未实现，明确报错。
- ss plugin：simple-obfs http/tls 模式（Surge 写法 obfs=/
  obfs-host= 与 SIP003 plugin=/plugin-opts= 均可）；v2ray-plugin
  等其余插件明确报错。obfs 仅 TCP，UDP 经 obfs 节点丢弃并日志。
  obfs tls 帧格式按 simple-obfs 公开行为实现，未与真实
  obfs-server 互通实测。
- Trojan（TLS + SNI + SHA224 握手，TCP / WebSocket / gRPC）；
  VLESS（TCP / TLS / WebSocket / gRPC）。
- VMess AEAD（alterId=0）：TCP / TLS / WebSocket / gRPC，
  aes-128-gcm / chacha20-poly1305 / none（none 无加密，
  配置校验警告，仅建议 TLS 内使用）；配置行与 vmess://
  （base64 JSON 及 authority 形态）解析、订阅合并。
  alterId != 0 旧 MD5 认证、header type 伪装明确报错。
- gRPC 传输（gun）：手写 HTTP/2 客户端 + HPACK（含 Huffman/
  动态表）+ Hunk 消息帧，流控窗口管理；serviceName 可配
  （默认 GunService），multiMode 与 gRPC 压缩未实现、明确报错。
  未与真实 Xray/V2Ray gRPC 服务端互通实测。
- HTTP(S) 上游 CONNECT、SOCKS5（含用户名密码、UDP ASSOCIATE）。
- 未知协议参数（未知 security/transport、ss 未知 plugin 等）
  连接时明确报错，不静默降级。
- Relay 支持半关闭；上游建连/握手统一 15 秒超时。
- UDP 转发：DIRECT / SOCKS5 UDP / SS UDP（含 2022 会话化）/ REJECT 分流，
  五元组会话复用与超时清理。
- DNS：多服务器转发、DoH（RFC 8484，多 DoH 逐个尝试）、
  `[Host]` 本地映射（固定 IP/别名/server: 指定上游/script: DNS 脚本，
  优先于规则与 Fake-IP）、always-real-ip、hijack-dns、block-quic、
  TC 截断时 TCP 重查上游、并发上限与背压丢弃（限频日志）；
  DOMAIN REJECT 返回 NXDOMAIN、Fake-IP 可开关（默认关）；
  显式上游全部无效时 SERVFAIL，不静默降级明文 DNS。
- GEOIP / IP-ASN：纯 Swift MMDB 读取（24/28/32-bit record、
  全数据类型），`geoip-db-url` / `asn-db-url` 下载缓存，换源失败
  保留旧库并记录状态（设置页可见）；ASN 库需自备（Surge 内置，
  本实现不内置）；仅未压缩 .mmdb 直链、仅 IP 字面量命中。

### MITM、重写、脚本

- MITM：本地 CA 自签（EC P-256、自写 DER/X.509、Keychain 存储）或
  `ca-p12`/`ca-passphrase` 导入 PKCS#12 作为 CA（失败明确日志并
  回退本地 CA，导入私钥只存内存）；按 host 签发叶子证书、CONNECT
  命中时 TLS 终止（HTTP/1.1）。设置页可导出 CA（.cer 分享 +
  SHA-256 指纹 + 安装/信任引导），本地私钥不出 Keychain。
- URL/Header/Body 重写与 Map Local：302/307/reject 系、
  header-add/del/replace、body 正则替换（$1 引用）与 jq 子集
  （赋值/del）、Map Local（text/tiny-gif/base64/file、状态码/头），
  在普通 HTTP 与 MITM 路径生效；正则有长度/输入上限与嵌套量词
  安全检查（非完备证明）。
- 脚本：JavaScriptCore 执行 http-request/http-response/cron/generic/
  rule/dns/event，`$request`/`$response`/`$done`/`$httpClient`
  （流式 8MB 上限）/`$notification`/`$persistentStore`/`console`/
  `$argument`/`$trigger`/`$input`/`$environment`/`$network`/
  `$utils`（geoip/ipasn/ipaso/ungzip）/`$surge`
  （setSelectGroupPolicy/setOutboundMode/logbook）/`setTimeout`，
  远程脚本下载缓存，cron 五段表达式调度，[Panel] 静态/动态面板
  在策略页与配置页展示；`$httpAPI` 未提供本地服务，调用明确报错；
  SSID/BSSID/路由器/运营商在 iOS 无公开 API，`$network` 对应字段
  为 null。看门狗从脚本实际执行开始计时（不含排队）。

### 界面

- 五页 SwiftUI：首页（电源开关、连接时长、当前策略/预计出口节点与延迟、
  累计流量与速率估算、速率曲线、最近请求）、策略页（点选切换、延迟着色、
  搜索/排序、单组与全部测速、节点详情不展示密码/uuid）、请求页
  （过滤/搜索/详情）、配置页（校验、导入/导出、恢复示例、远程资源刷新）、
  设置页（On Demand 开关、测速模式、出站模式、CA 导出、外部资源
  清单、数据管理、关于）。iPad 宽屏自动分栏（NavigationSplitView），
  iPhone 保持 TabView。速率由累计流量差估算，
  连接结束才入账，非逐包实时。
- iOS 26 Liquid Glass 原生适配：原生组件（TabView/NavigationStack/
  List/toolbar/sheet/searchable）用 iOS 26 SDK 编译时由系统自动套
  液态玻璃；电源按钮、流量卡（GlassEffectContainer）、延迟胶囊、
  测速按钮用原生 glassEffect/glass 按钮样式，封装在
  `App/LiquidGlass.swift`。编译条件隔离使旧 Xcode 不编译新 API，
  运行时 `#available(iOS 26)` 兜底，iOS 16–25 回退普通材质。

### Rust 内核（tun2socks，默认关）

`rust/tun2socks/` 基于 smoltcp 0.14（0BSD）用户态 TCP 栈，any_ip 模式
透明终结任意目的 IP 的 IPv4/IPv6 TCP（拦截 SYN 按目的端口动态建
listen socket），事件回调（新连接/数据/半关闭/背压/关闭）+ C FFI，
Swift 桥接复用 RuleEngine（含 Fake-IP 还原）+ Upstream + Relay；
UDP 不进内核。连接上限 256，keep-alive/半开回收，FFI 线程与内存
所有权约定见 `rust/tun2socks/include/tun2socks.h`。

验证：host `cargo test` 19 项全过（握手/双向数据/半关闭/RST/
乱序重组/背压/上限/畸形输入），三个 iOS target `cargo check` 通过，
CI 的 rust-kernel job（Ubuntu）通过。iOS 构建集成（`enable_tun2socks=1`，运行 #16）已验证通过；
真机内存/电量/弱网未实测。

启用：

- 本地 Mac：先 `rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios`，
  构建时传 `TUN2SOCKS_ENABLED=1`（project.yml 单开关同时控制 cargo
  构建静态库、Swift 条件与链接）。已编译进内核时可用
  `[General] tun2socks = false` 运行时关闭。
- GitHub Actions：手动触发 workflow 并勾选 `enable_tun2socks`。

## 未实现 / 限制（不要当成完整 Surge）

- **真机未验证**：以上均为 CI 编译 + 单元测试 + 内核 host 测试结论；
  隧道实际转发、MITM 信任链、扩展内存等需真机实测。
- **协议缺口**（后续阶段）：VLESS REALITY、flow/xtls-vision、
  ss 旧流加密与多用户 iPSK、v2ray-plugin 等非 obfs 插件、
  VMess alterId != 0、Hysteria、Clash YAML 订阅均未实现，
  配置中出现会明确报错或跳过，不静默降级。
- Trojan/VLESS/VMess/HTTP(S) 节点无 UDP（QUIC 丢弃后靠应用回退 TCP）；
  IP 分片不重组；ICMP 不转发。
- 原生 IPv6 默认绕过隧道（已知泄漏面）；`[General] ipv6 = true`
  启用 v6 默认路由防泄漏（v6 UDP/DNS 中继、v6 TCP 丢弃回退 IPv4，
  纯 v6 目标不可达），默认关。
- 测速可选 TCP 握手或经代理 HTTP；HTTP 模式 https 测试地址经代理
  无法测速（无公开 API 在代理流上叠 TLS），请用 http 地址。
- DNS 上游不经代理节点；Fake-IP 模式下 IP-CIDR 规则对被假 IP
  域名不生效；GEOIP 整库载入内存，City 级大库慎用。
- MITM 仅 DIRECT 节点解密（代理节点命中回退透传并日志）；
  仅 HTTP/1.1，h2/QUIC 不解密，证书固定 App 仍拒绝；
- ca-p12 导入未经真机验证，失败自动回退本地 CA 并记日志。
- 脚本：JS 死循环无法强制杀死（看门狗只放行调用方，且排队脚本会
  等待，来源需可信）；body 仅 UTF-8；`$httpClient` 直连不经规则；
  cron 后台不保证准点；普通 HTTP 路径脚本钩子未接线（仅 MITM）；
  smart 组为延迟加权近似、subnet 的 SSID 类条件在 iOS 不命中；
  Body Rewrite jq 为子集；模块独立开关/更新未实现。
- 桌面小组件（Widget）：评估结论暂缓——需新增 WidgetKit target 与
  App Group 数据共享，未真机验证前签名/entitlement 风险大，
  真机跑通后再做。
- 规则集/订阅手动刷新只更新缓存，运行中的 Tunnel 需重启或等
  启动时后台刷新才生效。
- 健壮性：跨进程共享文件已用 flock + NSFileCoordinator 协调；
  DNS TC 回退、UDP/DNS 背压上限、脚本看门狗不含排队、
  `$httpClient` 流式上限、GeoIP 换源失败保留旧库并报状态、
  正则安全检查、配置重名/组环校验均已补齐（见功能矩阵）。
  仍存：正则检查非完备（NSRegularExpression 无超时 API）；
  SCRIPT 规则同步求值会阻塞规则判定（上限约 6 秒）。

## 构建与 CI

GitHub Actions（`.github/workflows/ios-build.yml`）：

- `rust-kernel` job（Ubuntu）：`cargo test` 跑内核测试。
- `build` job（macos-15-intel）：XcodeGen 生成工程 → 无签名编译
  （`CODE_SIGNING_ALLOWED=NO`）→ iPhone 17 模拟器单元测试。
  手动触发可勾选 `enable_tun2socks` 把 Rust 内核编进构建。
- CI 只验证能编译、测试能过；产物无签名、无 entitlement，不能装机。

本地 Mac：

```bash
brew install xcodegen
cd SurgeClone
xcodegen generate
open SurgeClone.xcodeproj
```

真机运行前置：付费开发者账号；把占位 Bundle ID / App Group
（`com.example.surgeclone`、`.tunnel`、`group.com.example.surgeclone`）
换成自己的，四处保持一致（`project.yml`、`App/VPNManager.swift`、
`Core/SharedConfig.swift`，entitlements 由 XcodeGen 生成）；
开发者后台注册 App ID 与 App Group，Xcode 里选 Team 并勾选
Network Extensions（Packet Tunnel）与 App Groups；
packet-tunnel entitlement 需向 Apple 申请批准后才能真机签名运行。

没有 Mac 时：CI 做编译检查；真机调试可用云 Mac 租赁（注意 USB
直连/网络配对限制）或借朋友的 Mac + 自己的开发者账号
（用完退出并撤销证书，不要留密码）。

## 示例配置

见 `example.conf`（App 内默认配置与之一致，节点均为占位地址）：

```ini
[Proxy]
HK = socks5, hk.example.com, 1080, username=user, password=pass
JP = http, jp.example.com, 8080

[Proxy Group]
Proxy = select, HK, JP, DIRECT
Auto = url-test, HK, JP, url=http://www.gstatic.com/generate_204, interval=600

[Rule]
DOMAIN-SUFFIX,local,DIRECT
IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
DOMAIN-KEYWORD,ads,REJECT
DOMAIN-SUFFIX,google.com,Proxy
GEOIP,CN,DIRECT
FINAL,Proxy
```

不要把真实节点密码或订阅链接提交到仓库。

## 后续路线（按优先级）

1. 真机实测（内存/电量/弱网）→ Rust 内核默认启用评估。
2. 补全协议：Snell v5/v6、Tailscale、TrustTunnel、WireGuard、
   VLESS REALITY、Hysteria2。
3. MITM 代理节点解密、HTTP/2 解密；Widget 小组件。
4. 模块独立开关/订阅更新、smart 组算法、普通 HTTP 脚本钩子。

## 第三方依赖

零第三方依赖：BLAKE3、AES 单块、HChaCha20、HPACK/Huffman、
HTTP/2 均为按公开规范（BLAKE3 论文、FIPS 197、RFC 7540/7541、
SIP022、V2Fly VMess 文档）自研实现；AEAD/哈希用系统 CryptoKit。
Rust 内核用 smoltcp（0BSD，见「Rust 内核」）。

## 合规提醒

代理类 App 上架 App Store 需遵守 Apple 审核指南与所在地区法律法规；
本工程仅供学习与自用研究，请自行评估用途合规性。
