# SurgeClone

参照 Surge 的通用形态自研的 iOS 代理 App：SwiftUI 界面（原生适配 iOS 26
Liquid Glass）+ Packet Tunnel 扩展 + Surge 风格配置解析与规则引擎 +
Rust tun2socks 内核（TCP TUN 转发）。未使用 Surge 的商标、图标或专有代码；
配置格式为通用形态的自研实现。仅供学习与自用研究。

## 当前状态（2026-12-17）

- **CI 状态**：此前运行 #15/#16 全绿（无签名编译 + 106 个单元测试 +
  Rust 内核集成）。2026-12-17 阶段一完善与手册差距补齐分批推送，
  每批以 GitHub Actions 结果为准，见提交历史。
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
- 开发优先级（已定）：**先完善已有功能，再补新协议**。

## 架构

```
SurgeClone/
  App/                  SwiftUI 五页：首页 / 策略 / 请求 / 配置 / 设置
                        （规则明细从配置页进入）
    HomeView.swift        电源开关、连接时长、当前策略/出口节点、流量与速率曲线
    ProxyViews.swift      策略组点选、延迟着色、搜索/排序、测速、节点详情
    LogViews.swift        请求日志（过滤/搜索/详情）、App 日志
    ProfileViews.swift    配置校验、编辑器实时校验、导入/导出、远程资源刷新
    RuleViews.swift       规则 / 脚本 / 重写明细
    SettingsView.swift    MITM CA 导出、数据管理、关于
    LiquidGlass.swift     iOS 26 液态玻璃封装（旧 SDK/旧系统自动回退材质）
    VPNManager.swift      NETunnelProviderManager 安装与启停
    ScriptScheduler.swift cron 脚本调度（前台 Timer + BGAppRefresh）
  Core/                 App 与 Tunnel 共享
    Models.swift          ProxyNode / ProxyGroup / Rule / Profile
    SurgeParser.swift     配置解析 + 校验报告（错误/警告汇总）
    RuleEngine.swift      按序匹配、规则集展开、延迟选优（并发锁保护）
    RemoteResources.swift RULE-SET/DOMAIN-SET 与 policy-path 下载/缓存/刷新
    NodeURI.swift         ss:// trojan:// vless:// URI 与订阅文本解析
    LatencyTester.swift   节点 TCP 延迟测速
    TrafficLog.swift      连接流量记录与累计统计（App Group 共享）
    SharedConfig.swift    App Group 共享配置与策略组选择
    DNSPacket.swift       DNS 报文编解码
    IPPacket.swift        IP/UDP 包解析与回包封装
    GeoIP.swift           纯 Swift MaxMind DB 读取器
    Rewrite.swift         URL/Header 重写
    ScriptEngine.swift    JavaScriptCore 脚本引擎
    ScriptStore.swift     远程脚本下载与缓存
  Tunnel/               Packet Tunnel Extension
    PacketTunnelProvider.swift  虚拟 IP / DNS / 路由 + NEProxySettings
    LocalProxyServer.swift      本地 HTTP 代理（CONNECT + 普通 HTTP）
    Upstream.swift              直连 / HTTP(S) / SOCKS5 / 协议分派（15s 超时）
    ProxyStream.swift           ByteStream 流抽象、Relay（支持半关闭）
    Shadowsocks.swift           SS AEAD + UDP AEAD
    TrojanVLESS.swift           Trojan / VLESS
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
  （direct/reject/http/https/socks5/ss/trojan/vless）、
  `[Proxy Group]`（select/url-test/fallback，含 policy-path 订阅）、
  `[Rule]`（DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR /
  IP-CIDR6 / GEOIP / DEST-PORT / RULE-SET / DOMAIN-SET / FINAL；
  PROCESS-NAME / USER-AGENT / URL-REGEX 仍为占位）、
  `[MITM]`、`[URL Rewrite]`、`[Header Rewrite]`、`[Script]`。
  解析问题汇总为校验报告（错误/警告），配置页可实时校验。
- RULE-SET / DOMAIN-SET：远程下载、App Group 缓存、过期刷新、
  规则集文本解析（类型行/纯域名/纯 IP/CIDR/Clash payload 行），
  匹配时展开；下载或解析失败保留旧缓存。
- policy-path 策略订阅：Surge 节点行、ss:// trojan:// vless:// URI
  列表与 base64 订阅，缓存/刷新/合并进策略组（同名冲突自动改名）。
- url-test / fallback 真实测速：节点 TCP 连接延迟（timeout/interval/
  tolerance 可配），Tunnel 周期测速 + App 手动测速，延迟显示在策略页。

### 协议与转发

- Shadowsocks AEAD（aes-128/192/256-gcm、chacha20-ietf-poly1305，
  EVP_BytesToKey + 手工 HKDF-SHA1 子密钥），含 UDP AEAD（SIP004）。
- Trojan（TLS + SNI + SHA224 握手）；VLESS（TCP / TLS / WebSocket）。
- HTTP(S) 上游 CONNECT、SOCKS5（含用户名密码、UDP ASSOCIATE）。
- 未知协议参数（VLESS 未知 security/transport、Trojan over WS、
  ss plugin 等）连接时明确报错，不静默降级。
- Relay 支持半关闭；上游建连/握手统一 15 秒超时。
- UDP 转发：DIRECT / SOCKS5 UDP / SS UDP / REJECT 分流，
  五元组会话复用与超时清理。
- DNS：多服务器转发、DoH（RFC 8484）、DOMAIN REJECT 返回 NXDOMAIN、
  Fake-IP 可开关（默认关）；显式上游全部无效时 SERVFAIL，
  不静默降级明文 DNS。
- GEOIP：纯 Swift MMDB 读取（24/28/32-bit record、全数据类型），
  `geoip-db-url` 下载缓存；仅未压缩 .mmdb 直链、仅 IP 字面量命中。

### MITM、重写、脚本

- MITM：本地 CA 自签（EC P-256、自写 DER/X.509、Keychain 存储）、
  按 host 签发叶子证书、CONNECT 命中时 TLS 终止（HTTP/1.1）。
  设置页可导出 CA（.cer 分享 + SHA-256 指纹 + 安装/信任引导），
  私钥不出 Keychain。
- URL/Header 重写：302/307/reject 系、header-add/del/replace，
  在普通 HTTP 与 MITM 路径生效。
- 脚本：JavaScriptCore 执行 http-request/http-response/cron/generic，
  `$request`/`$response`/`$done`/`$httpClient`/`$notification`/
  `$persistentStore`/`console`/`$argument`/`setTimeout`，
  远程脚本下载缓存，cron 五段表达式调度。

### 界面

- 五页 SwiftUI：首页（电源开关、连接时长、当前策略/预计出口节点与延迟、
  累计流量与速率估算、速率曲线、最近请求）、策略页（点选切换、延迟着色、
  搜索/排序、单组与全部测速、节点详情不展示密码/uuid）、请求页
  （过滤/搜索/详情）、配置页（校验、导入/导出、恢复示例、远程资源刷新）、
  设置页（CA 导出、数据管理、关于）。速率由累计流量差估算，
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
- **协议缺口**（按「先完善功能」排期，暂缓）：VLESS REALITY、
  flow/xtls-vision、Trojan over WebSocket、ss 2022 与旧流加密、
  ss plugin、VMess、Hysteria、Clash YAML 订阅均未实现，
  配置中出现会明确报错或跳过，不静默降级。
- Trojan/VLESS/HTTP(S) 节点无 UDP（QUIC 丢弃后靠应用回退 TCP）；
  IP 分片不重组；ICMP 不转发。
- 原生 IPv6 默认绕过隧道（已知泄漏面）；`[General] ipv6 = true`
  启用 v6 默认路由防泄漏（v6 UDP/DNS 中继、v6 TCP 丢弃回退 IPv4，
  纯 v6 目标不可达），默认关。
- 测速为节点 TCP 握手延迟，非经代理的 HTTP 延迟；端口可达但
  代理认证失败时仍显示延迟。
- DNS 上游不经代理节点；Fake-IP 模式下 IP-CIDR 规则对被假 IP
  域名不生效；GEOIP 整库载入内存，City 级大库慎用。
- MITM 仅 DIRECT 节点解密（代理节点命中回退透传并日志）；
  仅 HTTP/1.1，h2/QUIC 不解密，证书固定 App 仍拒绝；
  PKCS#12 未加密 keyBag 能否被 iOS 接受未经真机验证，失败自动
  回退透传；ca-p12/ca-passphrase 导入未实现。
- 脚本：JS 死循环无法强制杀死（看门狗只放行调用方，脚本来源
  需可信）；body 仅 UTF-8；`$httpClient` 直连不经规则；
  cron 后台不保证准点；`[Script]` pattern 含逗号会被误切。
- 规则集/订阅手动刷新只更新缓存，运行中的 Tunnel 需重启或等
  启动时后台刷新才生效。
- 已知健壮性缺口（审查记录，待逐项修）：App/Tunnel 跨进程并发写
  共享文件无文件协调；DNS 无 TCP 回退（TC 截断）；UDP/DNS 无
  背压与并发上限；脚本队列看门狗含排队时间、`$httpClient` 大响应
  全量进内存；GeoIP 换源失败可能继续用旧库；重写正则无超时；
  配置重名/组环校验不全。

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

1. Rust 内核集成构建验证 → 默认启用评估 → 真机实测（内存/电量/弱网）。
2. 已有功能健壮性缺口逐项修（文件协调、DNS TCP 回退、背压等）。
3. 经代理的 HTTP 测速、按需连接（On Demand）、小组件、订阅一键导入。
4. 补协议：VLESS REALITY、Hysteria2、VMess（功能完善后再做）。
5. MITM 代理节点解密、HTTP/2 解密。

## 合规提醒

代理类 App 上架 App Store 需遵守 Apple 审核指南与所在地区法律法规；
本工程仅供学习与自用研究，请自行评估用途合规性。
