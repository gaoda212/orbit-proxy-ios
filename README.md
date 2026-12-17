# SurgeClone

参照 Surge 的通用形态自研的 iOS 代理 App 源码：SwiftUI 界面 + Packet Tunnel 扩展 +
扩展内本地 HTTP 代理 + Surge 风格配置解析与规则引擎。
未使用 Surge 的商标、图标或专有代码；配置格式为通用形态的自研实现。

> 当前是**源码工程**，在 Linux 环境编写、未在 Xcode 编译验证过。
> 请先按下面「没有 Mac 怎么办」用 GitHub Actions 做无签名编译检查。

## 架构

```
SurgeClone/                  App target（SwiftUI）
  App/                       首页 / 策略 / 请求 / 配置 / 设置（五页 TabView，规则从配置页进入）
                             HomeView/ProxyViews/RuleViews/LogViews/ProfileViews/SettingsView
                             LiquidGlass.swift：iOS 26 液态玻璃封装（旧 SDK/旧系统自动回退材质）
                             VPNManager：NETunnelProviderManager 安装与启停
  Core/                      App 与扩展共享
    Models.swift             ProxyNode / ProxyGroup / Rule / Profile
    SurgeParser.swift        [General] [Proxy] [Proxy Group] [Rule] 解析 + 校验报告
    RuleEngine.swift         按序匹配、规则集展开、延迟选优、IP-CIDR / IP-CIDR6
    RemoteResources.swift    RULE-SET/DOMAIN-SET 与 policy-path 下载/缓存/刷新/合并
    NodeURI.swift            ss:// trojan:// vless:// URI 与订阅文本解析
    LatencyTester.swift      节点 TCP 延迟测速与共享存储
    TrafficLog.swift         连接流量记录与累计统计（App Group 共享）
    SharedConfig.swift       App Group 共享配置文本与策略组选择
  Tunnel/                    Packet Tunnel Extension target
    PacketTunnelProvider.swift  虚拟 IP / DNS / 默认路由 + NEProxySettings
    LocalProxyServer.swift      NWListener 本地 HTTP 代理（CONNECT + 普通 HTTP）+ 流量记录
    Upstream.swift              直连 / HTTP(S) 上游 / SOCKS5 握手 / 协议分派
    ProxyStream.swift           ByteStream 流抽象与握手读工具
    Shadowsocks.swift           SS AEAD（aes-gcm / chacha20-ietf-poly1305）
    TrojanVLESS.swift           Trojan（TLS+SHA224）/ VLESS（TCP/TLS/WebSocket）
    Tun2SocksBridge.swift       Rust tun2socks 内核 Swift 桥接（默认不编译启用，见下）
  rust/tun2socks/           Rust 内核 crate（smoltcp 用户态 TCP 栈，staticlib + C FFI）
  Tests/CoreTests.swift      解析与规则匹配单元测试
  project.yml                XcodeGen 工程描述
  example.conf               示例配置（占位节点，无真实凭据）
  .github/workflows/ios-build.yml  GitHub Actions 无签名编译检查
```

数据路径：系统 HTTP/HTTPS 流量经 `NEProxySettings` 进入扩展内本地代理
（127.0.0.1:6152），本地代理按规则决定 DIRECT / REJECT / HTTP(S) / SOCKS5 /
Shadowsocks / Trojan / VLESS，HTTPS 走 CONNECT 隧道双向转发并记录流量。

## 已实现

- Surge 风格配置解析：`[General]`、`[Proxy]`
  （direct/reject/http/https/socks5/ss/trojan/vless）、
  `[Proxy Group]`（select/url-test/fallback，含 policy-path 订阅）、`[Rule]`
  （DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / IP-CIDR6 / GEOIP /
  DEST-PORT（单端口/范围）/ RULE-SET / DOMAIN-SET / FINAL；
  PROCESS-NAME / USER-AGENT / URL-REGEX 仍为占位）、
  `[MITM]`、`[URL Rewrite]`、`[Header Rewrite]`、`[Script]`。
  解析问题汇总报告（错误/警告）。
- RULE-SET / DOMAIN-SET：远程下载、App Group 缓存、按 update-interval 过期刷新、
  规则集文本解析（类型行/纯域名/纯 IP/CIDR/Clash payload 行），引擎匹配时展开；
  下载失败保留旧缓存，内容无法解析时不覆盖旧缓存。
- policy-path 策略订阅：拉取 Surge 格式节点行、ss:// trojan:// vless:// URI 列表
  与 base64 订阅，缓存/刷新/合并进策略组（同名冲突自动改名）。
- url-test / fallback 真实测速：节点 TCP 连接延迟（可配置 timeout/interval/tolerance），
  Tunnel 内周期测速、App 内手动测速，延迟显示在代理页；url-test 选最低延迟，
  fallback 选第一个探活成功的成员。
- 流量统计与请求日志：每条连接（时间/主机/规则/策略/上下行字节/成败）写入
  App Group，首页显示累计流量，日志页显示请求列表并可清空。
- 协议：Shadowsocks AEAD（aes-128/192/256-gcm、chacha20-ietf-poly1305，
  EVP_BytesToKey + HKDF-SHA1 子密钥、salt、分块加解密）；Trojan（TLS + SNI +
  SHA224 握手）；VLESS（TCP / TLS / WebSocket 传输，ws-path/ws-headers）；
  HTTP(S) 上游 CONNECT 与 SOCKS5（含用户名密码）保持原有实现。
- SwiftUI 界面（五页）：首页（电源开关、连接时长、当前策略/预计出口节点与延迟、
  上下行累计流量与速率估算、速率曲线、最近请求）、策略页（分组、点选切换、
  延迟着色胶囊、搜索/排序、单组与全部测速、节点详情不展示密码/uuid）、
  请求页（成功/失败过滤、搜索、详情、App 日志）、配置页（校验报告、编辑器实时校验、
  文件/剪贴板导入、导出、恢复示例、规则/脚本/重写/General 明细、远程资源刷新）、
  设置页（MITM CA 导出、数据管理、关于、已知限制）。速率由累计流量差估算，
  连接结束才入账，呈突发式非逐包实时。
- iOS 26 Liquid Glass 原生适配：TabView/NavigationStack/List/toolbar/sheet/searchable
  保持原生组件，用 iOS 26 SDK 编译时由系统自动套液态玻璃；电源按钮、流量卡
  （GlassEffectContainer）、延迟胶囊、测速按钮使用原生 glassEffect/glass 按钮样式，
  封装在 App/LiquidGlass.swift。编译条件隔离：Xcode 26（Swift 6.2+）自动启用，
  旧 Xcode 整段新 API 不参与编译（默认 CI 不会因 SDK 版本挂），运行时
  #available(iOS 26) 兜底，iOS 16–25 回退 ultraThinMaterial 等材质；
  deployment target 仍为 iOS 16。强制开/关可用编译条件
  SURGECLONE_LIQUID_GLASS / SURGECLONE_DISABLE_LIQUID_GLASS（见文件头注释）。
- Rust tun2socks 内核（默认关，见「TCP TUN 转发」）：rust/tun2socks 基于
  smoltcp 0.14（any_ip 透明终结 IPv4/IPv6 TCP），事件回调 + C FFI，
  Swift 桥接复用 RuleEngine/Upstream/Relay。host 上 cargo test 19 项全过，
  三个 iOS target cargo check 通过；未在 Xcode 链接、未真机验证。
- UDP 转发（第三期）：TUN 包 IPv4/IPv6 UDP 解析与回包封装，按规则分流——
  DIRECT 直连、SOCKS5 UDP ASSOCIATE、Shadowsocks UDP AEAD（SIP004）、
  REJECT/不支持协议丢弃；五元组会话复用与超时清理。
- DNS（第三期）：`dns-server` 多服务器转发、`encrypted-dns-server` DoH
  （RFC 8484）、DOMAIN 规则 REJECT 返回 NXDOMAIN；Fake-IP 可开关
  （`fake-ip = true`、`fake-ip-range`，默认关），域名↔假 IP 映射与还原。
- GEOIP（第三期）：纯 Swift MaxMind DB 读取器（24/28/32-bit record、
  全数据类型解码、IPv4/IPv6），`geoip-db-url` 下载缓存与过期刷新；
  无库时不命中并日志提示。只支持未压缩 .mmdb 直链。
- MITM（第四期）：本地 CA 自签（EC P-256、自写 DER/X.509、Keychain 存储）、
  按 host 签发叶子证书、CONNECT 命中 hostname 时 TLS 终止与重新加密转发
  （HTTP/1.1）；CA 需用户手动安装并开启完全信任。App「设置」页有
  CA 导出（.cer 分享 + SHA-256 指纹核对 + 安装引导）：Tunnel 启用
  MITM 时预生成 CA 并经 App Group 发布公开证书，私钥不出 Keychain。
- URL/Header 重写（第四期）：302/307/reject 系、header-add/del/replace，
  在普通 HTTP 与 MITM 路径生效。
- 脚本引擎（第四期）：JavaScriptCore 执行 http-request/http-response/cron/
  generic 脚本，$request/$response/$done/$httpClient/$notification/
  $persistentStore/console/$argument/setTimeout，远程脚本下载缓存，
  cron 五段表达式与 App 侧调度（前台 Timer + BGAppRefresh）。
- 单元测试覆盖解析、规则、规则集、订阅、URI、延迟选优、IP/UDP/DNS 包、
  Fake-IP、MMDB 构造与查询、重写、cron、JS 执行等。

## 未实现 / 限制（不要当成完整 Surge）

- **TCP TUN 转发默认关**：Rust 内核已写好但默认不编译启用（默认构建零 Rust
  依赖），默认仍靠系统 HTTP 代理、不经代理的 TCP 进 tun 被丢弃；
  启用方式与限制见下「TCP TUN 转发」。
  Trojan/VLESS/HTTP(S) 节点无 UDP（QUIC 丢弃后靠应用回退 TCP 代理）；
  IP 分片不重组；原生 IPv6 默认绕过隧道（已知泄漏面），配置
  `[General] ipv6 = true` 可启用 v6 默认路由防泄漏（v6 UDP/DNS 中继、
  v6 TCP 丢弃、应用回退 IPv4，纯 v6 目标不可达，默认关）。
- **VLESS REALITY 未实现**（配置/URI 中出现会明确报错，不会静默降级）；
  flow/xtls-vision、Trojan over WebSocket、ss 2022 版与旧流加密、
  ss plugin、VMess/Hysteria、Clash YAML 订阅未实现。
- 测速为节点 TCP 握手延迟，非经代理到 testURL 的 HTTP 延迟：
  端口可达但代理认证失败时仍会显示延迟。
- GEOIP 只对 IP 字面量命中（域名不解析）；整库载入内存，City 级大库慎用；
  不解压 .gz/.zip 数据库。DNS 上游不经代理节点；Fake-IP 模式下 IP-CIDR
  规则对被假 IP 域名不生效。
- MITM 仅 DIRECT 节点解密（代理节点上无法再套 TLS 客户端，命中时回退
  透传并日志）；仅 HTTP/1.1，h2/QUIC 不解密，证书固定 App 仍拒绝；
  PKCS#12 未加密 keyBag 能否被 iOS SecPKCS12Import 接受未经真机验证，
  失败时自动回退透传；ca-p12/ca-passphrase 导入未实现。
- 脚本：JS 死循环无法强制杀死（JavaScriptCore 无硬中断，看门狗只保证
  调用方按时放行，脚本来源需可信）；body 仅 UTF-8 文本；$httpClient
  直连不经代理规则；cron 后台不保证准点/必跑；[Script] pattern 含逗号
  会被误切（已知解析限制）。
- Relay 已支持半关闭（一端 EOF 只关对端写方向，另一方向发完剩余
  数据，30 秒宽限防悬挂）；MITM 的 WebSocket Upgrade 原始转发仍为
  任一端结束即拆两端（长连接无会话超时，防悬挂取舍）。
  上游建连/握手统一 15 秒超时（TCP 连接、HTTP CONNECT、SOCKS5、
  VLESS WebSocket 握手）。
- 规则集/订阅手动刷新只更新缓存，运行中的 Tunnel 需重启或等其启动时
  后台刷新才生效；合法但为空的规则集/订阅会被当下载失败保留旧缓存。
- 已知健壮性缺口（审查记录，未修）：App 与 Tunnel 跨进程并发写共享
  文件无文件协调（流量日志清空/测速/订阅缓存可能互相覆盖）；DNS 无
  TCP 回退（上游 TC 截断的大应答可能解析失败）；UDP 发包与 DNS 查询
  无背压/并发上限（洪泛时扩展内存承压）；脚本串行队列看门狗含排队
  时间、$httpClient 大响应先全量进内存；GeoIP 换源失败时可能继续用
  旧库；重写正则无执行超时；配置重名/组环引用等校验不全。

## 没有 Mac 怎么办

实事求是地说：**开发验证可以没 Mac，但真机装机运行绕不开付费开发者账号，
实际调试也基本需要一台 Mac（自己的、租的或借的）。** 没有捷径能绕过，
下面是三条现实路径：

1. **GitHub Actions 编译检查（免费，先做这个）**
   把本工程推到 GitHub 仓库，`.github/workflows/ios-build.yml` 会在 macOS runner 上
   用 XcodeGen 生成工程并做无签名编译（`CODE_SIGNING_ALLOWED=NO`）+ 模拟器单元测试。
   它只能验证**代码能编译、测试能过**；产物无签名、无 NetworkExtension entitlement，
   **不能安装到 iPhone 运行**。
2. **云 Mac 租赁**
   按小时/月租远程 Mac（如 MacStadium、AWS EC2 Mac、各类云 Mac 服务），
   在上面装 Xcode 做真机调试。注意部分云 Mac 不支持 USB 直连真机，
   需确认能否通过网络配对 iPhone 调试；成本与合规请自行评估。
3. **借朋友的 Mac**
   临时用朋友的 Mac + 你自己的付费开发者账号登录 Xcode 真机运行，
   是成本最低的真机验证方式；注意不要把开发者账号密码留在他人机器上，
   用完退出并撤销证书。

**关于免费 Apple ID 侧载**：免费账号只能侧载普通 App（7 天过期），
**无法使用 Packet Tunnel**——NetworkExtension 的 packet-tunnel entitlement
需要付费 Apple Developer Program 账号（99 美元/年），且该 entitlement
通常还要向 Apple 申请开通（见下）。所以只要目标是真机跑起代理，
付费开发者账号这一步绕不开，请先有这个预期再投入。

## 在 Mac 上生成工程并真机运行

前置：Mac + Xcode 15+、付费 Apple Developer 账号。

```bash
brew install xcodegen
cd SurgeClone
xcodegen generate
open SurgeClone.xcodeproj
```

1. **改 Bundle ID / App Group**（占位值必须换成你自己的，四处保持一致）：
   - `project.yml`：`com.example.surgeclone` / `.tunnel` / `group.com.example.surgeclone`
   - `App/VPNManager.swift`：`tunnelBundleID`
   - `Core/SharedConfig.swift`：`appGroup`
   - 两个 `.entitlements` 由 XcodeGen 按 `project.yml` 生成，改 yml 即可。
2. **Apple Developer 后台**：注册 App ID（App 与 Tunnel 两个）、创建 App Group 并绑定；
   在 Xcode 的 Signing & Capabilities 里选你的 Team，勾选 Network Extensions
   （Packet Tunnel）与 App Groups。
3. **申请 NetworkExtension entitlement**：packet-tunnel 属于受限 entitlement，
   付费账号也需在开发者后台提交申请说明用途，Apple 批准后才能真机签名运行；
   审核周期不定，请预留时间。未批准前只能做无签名编译/模拟器测试，
   隧道功能无法在真机启用。
4. 真机运行：iPhone 连 Mac，选真机为目标运行 App；首次开启开关会弹 VPN 配置授权，
   同意后状态变「已连接」。在「配置」页把示例节点换成你自己的 http/socks5 节点再测。
   （不要把真实节点密码提交到公开仓库。）
5. 跑测试：`⌘U`，或命令行见 workflow 里的 `xcodebuild test`。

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

## TCP TUN 转发（Rust 内核已实现，默认关）

现状：UDP/DNS 走 Swift `UDPRelay` 包级中继；HTTP/HTTPS 走
`NEProxySettings` 系统代理进 `LocalProxyServer`（重写/MITM/脚本只在这条路径）。
不经系统代理的 TCP（自带网络栈、非 HTTP 协议）默认仍被丢弃——
因为 Rust 内核**默认不编译启用**，先保证默认构建与 CI 不受影响。

内核实现（`rust/tun2socks/`，Rust + smoltcp 0.14，0BSD）：
any_ip 模式透明终结任意目的 IP 的 IPv4/IPv6 TCP 连接（拦截 SYN 按目的端口
动态建 listen socket，无需 NAT 表），以事件回调把新连接/数据/半关闭/背压/
关闭交给 Swift 桥接 `Tunnel/Tun2SocksBridge.swift`，桥接复用现有
`RuleEngine.decision`（含 Fake-IP 还原）+ `Upstream.connect` + `Relay`，
规则/节点/流量日志全部沿用；UDP 不进内核。连接上限 256、keep-alive 与
半开回收、TIME-WAIT 处理、FFI 线程/内存所有权约定见
`rust/tun2socks/include/tun2socks.h`。验证状态：host 上 `cargo test`
19 项全过（握手/双向数据/半关闭/RST/乱序重组/背压/上限/畸形输入等），
`cargo check` 三个 iOS target 通过，Swift 桥接在开关开/关两种模式下
typecheck 通过并做过 Swift+FFI+Rust 静态库端到端冒烟；**未在 Xcode
实际链接、未真机验证**，扩展内存/电量/静态库体积需实测。

启用方式：
1. 本地 Mac：构建时传 `TUN2SOCKS_ENABLED=1`（project.yml 单开关同时控制
   cargo 构建静态库、Swift 条件 `-DTUN2SOCKS_ENABLED` 与链接），
   需先 `rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios`。
   已编译进内核时可用配置 `[General] tun2socks = false` 运行时关闭。
2. GitHub Actions：需把更新版 workflow（仓库外 `files/ios-build.yml`，
   含 Ubuntu 上 `cargo test` 的 rust-kernel job 与手动触发开关
   `enable_tun2socks`）替换到仓库 `.github/workflows/ios-build.yml`
   （GitHub App 无 workflow 权限，须手动替换）。建议先等默认构建跑绿，
   再手动触发开启开关验证集成。

已知限制：ICMP 不转发（ping 不通）；IP 分片丢弃不重组；TCP Fast Open
不支持（回退普通握手）；smoltcp 无 SACK；发往虚拟 DNS 的 TCP/53 直接
RST 回退 UDP 拦截；启用后 HTTP(S) 仍走系统代理（保重写/MITM），
无「关系统代理全部走 TUN」模式；连接上限/缓冲为编译期常量。

## 后续路线（按优先级建议）

1. CI 开开关验证 Rust 内核集成 + 真机实测（内存/电量/弱网），再考虑默认启用。
2. VLESS REALITY、Hysteria2 等协议（通常随内核一起引入）。
3. MITM 代理节点解密（需内核提供 TLS-over-stream）、HTTP/2 解密。
4. 经代理的 HTTP 测速（generate_204）、按需连接（On Demand）、小组件。
5. ~~App 内 CA 证书导出/安装引导界面~~（已完成：设置页导出 .cer）。

## 合规提醒

代理类 App 上架 App Store 需遵守 Apple 审核指南与所在地区法律法规；
本工程仅供学习与自用研究，请自行评估用途合规性。
