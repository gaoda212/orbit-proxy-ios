# Orbit

Orbit 是一款 iOS 代理 App：原生液态玻璃界面、全协议出站、
规则分流、DNS/Fake-IP、MITM 重写与脚本。架构为
**Rust 核心 + Swift 薄壳**（见 [docs/architecture.md](docs/architecture.md)）：
协议、tun2socks 内核等可移植逻辑在单一 Rust workspace、单一
静态库 `liborbit_rust.a` 中；SwiftUI 液态玻璃 UI、
PacketTunnelProvider/NE、Keychain/证书、JavaScriptCore、通知
保留 Swift（平台必须）。配置语法兼容 Surge 风格 profile，
已有配置可直接迁移。仅供学习与自用研究。

## 当前状态（2026-12-20）

- **编译修复**：节点质量页 `ProxyQualityView` 的请求/失败
  聚合 for 循环移出 `body`（ViewBuilder 不允许控制流语句），
  改为计算属性；全仓已排查 body/@ViewBuilder 内同类
  for/while，无其它残留（其余均在普通函数或 .task 闭包）。
- **编译修复**：`DNSService.handle` 的可选入站端口传给
  非可选 `resolve` 时以 53 兜底解包；全仓已排查
  `inboundPort`/`sourcePort` 同类可选传参，无其它残留。
- **编译修复**：策略节点行延迟胶囊去掉重复 `.equatable()`
  （`EquatableView` 本身不再可 equatable）；段落编辑器筛选
  结果提为计算属性，列表展示与滑动删除共用同一口径，删除
  先快照防下标错位。全仓已排查同类重复 equatable 与筛选
  作用域问题，无其它残留。
- **编译修复**：补回 `TemporaryRuleStore.engineRules()`
  函数声明（临时规则解析为引擎 Rule 列表）；Rust batch_d
  测试对齐 Tailscale advertise 已接线语义。
- **界面重构（2026-12-19，学开源代理 App）**：对照 Hiddify /
  sing-box SFI / FlClash / Streisand / v2rayNG 的信息层级
  （见 [docs/design-reference.md](docs/design-reference.md)，只借鉴
  组织不搬 GPL 代码/资产）瘦身五 Tab。首页只做连接：状态 →
  大电源钮 → 当前节点卡（点按进策略切换）→ 规则/全局/直连 →
  速率波形，右上 + 导入/新增，无节点给订阅导入/新增节点，
  下方只留诊断一行；删六宫格/配置摘要/最近请求等与各 Tab
  重复的入口。策略组头只留组名+类型+全部测速，用最快/编辑/
  删除收进溢出菜单；节点行只留地区/名称/协议·地址/延迟胶囊；
  删操作提示条。出站模式只在首页，设置不再重复。按钮统一
  液态玻璃规范不变。
- **iOS 16 可用性修复**：`selectionDisabled` 为 iOS 17+ API，
  部署目标 iOS 16 下改为 `orbitSelectionDisabled` 兼容封装
  （iOS 17+ 走系统实现，iOS 16 回退不参与命中测试）；全仓
  已排查同类 iOS 17 API，无其它未守卫调用。
- **菜单逻辑优化（2026-12-19）**：逐页审计一/二级菜单并重构
  信息架构。五 Tab 职责清晰：首页（连接与快捷）、策略（组与
  节点唯一主入口）、请求（活动与日志）、配置（配置库/内容编辑/
  导入导出/远程资源）、设置（系统项）。每功能一个主入口、
  入口名与二级页标题一致（新增节点/导入节点/订阅导入/规则/
  编辑配置/全部测速/扫码导入等统一口径）；删重复入口（首页
  流量卡、配置编辑宫格与列表整段重复、导入三处重复、诊断与
  扫码导入双入口、设置里的活动统计）；扫码导入迁「配置 >
  导入导出」，诊断只在首页，MITM 编辑只在配置、证书只在设置；
  域名映射 [Host] 与本地响应 [Map Local] 彻底区分；未保存返回
  弹确认防丢改动；空状态补齐并给下一步操作。液态玻璃保持。
  按钮尺寸统一规范：主按钮高 50、次按钮高 44、胶囊高 32、
  图标按钮 36×36，全 App 同一套液态玻璃按钮组件；策略组头
  「用最快/编辑/全部测速」改一行等高胶囊、文字不换行，空间
  不足收进溢出菜单，不再挤成竖排。
- **CI #76 单测对齐**：368 测试中 12 处过期期望按手册语义更新（MITM hostname 首命中、v2ray-plugin/SS2022 iPSK/VMess alterId/Tailscale advertise/interface 已实现、Snell v6 报错文案、Keystore 裸条目默认 openssh-private-key），以最新运行结果为准。
- **CI #75 单测修复**：cron 六段含秒与 `$persistentStore` 缺省
  key（script-path 含 `/` 不再误拒）、DNS `system` 条目合法不报
  issue、gRPC `mode=multi` 合法且服务名剥 `/TunMulti`、公网
  IPv6 不再误判本地目的地、CIDR 严格校验与 zone/方括号归一、
  内置策略名大小写不敏感、LocalAPI 出站模式测试恢复共享状态
  防污染。以最新运行结果为准。

- **真机已装**：未签名 IPA（运行 #53 全绿、6.21 MB，含图标/
  Tunnel 扩展/Widget/entitlements）已交付，用户自签安装到真机
  并反馈看着不错。签名身份收敛在 `Config/Signing.xcconfig`
  一处，entitlements 与隐私清单齐全，CI 签名/TestFlight 模板
  已备好；完整步骤见 [docs/device-testing.md](docs/device-testing.md)。
- **CI 状态**：默认构建与双开关构建（enable_tun2socks +
  enable_rust_protocols，Rust 内核+协议库编进 iOS）均已全绿
  （运行 #47/#48）；后续轮次以最新运行为准。Rust 核心
  host 测试 `cargo test -p orbit-protocol` 71 项通过
  （含互通轮新增 XUDP 测试）。CI #66/#67/#69/#70/#71 报错已修复（节点编辑表单补齐 socks5-tls/h2-connect/anytls/ssh/masque/ssr/naive/shadowquic、ScriptScheduler 网络回调 MainActor 隔离、excludeAPNs/Cellular iOS 16.4 与 excludeDeviceCommunication iOS 17.4 守卫；WG 转发测试超时根因为 transport 明文填充使等值比较永不成立，改填充感知比较并新增内存通道确定性测试）
  （多行范围下标、DNSQuestion 重名、SSID Setting 解析、
  WG 转发测试确定性、LocalAPI query 鉴权解析等），
  以最新运行结果为准。
- **编辑功能（2026-12-18）**：参考 Surge/FlClash/Pipe 手册
  （[docs/reference-apps.md](docs/reference-apps.md)，仅借鉴
  设计、clean-room 实现，未搬 GPL 代码；仓库保持公开）。
  节点/策略组/规则/全部段落参数均有 UI 入口与编辑界面
  （[docs/parameter-coverage.md](docs/parameter-coverage.md)
  逐项核对）：节点表单按协议动态字段、分享链接导入先审查
  报告再写入、删除被引用节点选替代全量替换+Undo、组内
  Test All/Use Fastest/隐藏不可达、规则拖拽排序/搜索/筛选/
  快速预设、原始文本编辑器（行号+语法高亮+报错定位）、
  版本快照（≤30）恢复、保存校验不丢数据并热重载 Tunnel。
  原生配置为 Surge 风格段落文本，YAML 仅作 Clash 导入转换。
- **内存与日志**：Packet Tunnel 扩展约 50 MB 上限下加固——
  并发连接/UDP 会话/DNS 缓存/Fake-IP/叶子缓存/流量记录全设
  上限淘汰、内存压力主动释放、每 60 秒 phys_footprint 自检
  日志。运行日志全面化：分级+分类、App/Tunnel 双进程汇聚
  App Group 共享文件（环形限大小、error 立即落盘）、脱敏、
  UI 筛选/搜索/暂停/导出。
- **三模式/诊断/备份/二维码**：出站三模式（规则/全局/直连）
  切换卡；诊断页（流量图、订阅用量、DNS/Fake-IP、规则命中
  行号、连接/请求/DNS/日志实时视图）；备份与恢复（本地文件
  导出/导入校验、恢复前安全副本）；二维码扫描导入（节点/
  订阅/模块/托管配置分类确认后写入，无相机降级粘贴导入）。
- **内置数据与 h2 MITM 流式**：内置 DB-IP Lite/GeoSite/CN
  域名表定位（BundledData）；MITM 客户端侧 ALPN 提供 h2 与
  http/1.1，协商 h2 时走 HTTP/2 终止与流式转译：请求头
  完整即处理，DATA 经 128KiB 有界队列流式泵入上游
  HTTP/1.1 chunked、与响应并发（双向流边发边收），
  trailers 双向转发，背压停读 + WINDOW_UPDATE 补发；
  Body Rewrite/wantsBody 脚本仍收集（16MiB 上限）。
  限制：上游转译 HTTP/1.1，要求原生 h2 的 gRPC 服务端
  不适用；QUIC/HTTP3 不解密；未真机 h2 客户端实测。
- **液态玻璃 UI**：Apple 液态玻璃为主要设计元素贯穿全部
  界面（含编辑页），系统原生组件/材质，iOS 26 真玻璃、
  低版本回退，不自绘仿玻璃。App 图标为深蓝底发光轨道。
- **功能矩阵**：逐项状态见
  [docs/feature-matrix.md](docs/feature-matrix.md)。
- **真实服务端互通（2026-12-18，[docs/interop-testing.md](docs/interop-testing.md)）**：
  在 Linux 沙箱用官方服务端二进制对 Rust 核心做端到端验证
  （TCP 200KB 回显 + 半关闭）。已通过：VLESS+REALITY+Vision、
  REALITY 无 flow、REALITY+gRPC gun、REALITY+gRPC multi
  （Xray-core 26.11.9）；TrustTunnel HTTP/2 TCP+UDP
  （trusttunnel_endpoint 1.3.1）；Tailscale DERP 路径
  （Headscale 0.29.8 + tailscale 1.106.6 对端，注册/netmap/
  DERP/WG 握手全程）。Vision UDP 已实现 XUDP（Mux.Cool），
  被 Xray 接受并路由到 UDP 目标。互通轮修复 7 个 bug
  （NaCl box tag、skip_cert_verify 贯通、gRPC 响应头/流控
  死锁、REALITY 读写共锁、应用数据读超时、Vision UDP）。
- **功能补齐轮**：Keystore 段（p12/openssh/wireguard 私钥，
  client-cert mTLS、MITM ca-keystore-name/server-certificates）、
  SSID Setting 段 + subnet/ssid 条件（NEHotspotNetwork，
  需 Access Wi-Fi Information entitlement，未满足优雅降级）、
  LocalAPI RPC（$httpAPI 端点族 + App↔Tunnel Darwin RPC 共用
  dispatch）、自研 jq 引擎、DoH3（h3://，Rust h3/quinn）、
  reject 族（REJECT/TINYGIF/DICT/200/DROP/NO-DROP + 自动升级
  DROP）、Snell v6 unshaped/unsafe-raw 实验性实现
  （[docs/snell-v6.md](docs/snell-v6.md)）、gRPC multi/gzip、
  VMess alterId != 0 旧版认证、ss v2ray-plugin 与多用户
  iPSK、WireGuard listen-port 服务端模式、Tailscale
  advertise-routes/advertise-exit-node 与 allow-peer-access、TCP 型
  Rust 协议 underlying-proxy 链式（Rust chain）、REALITY
  HelloRetryRequest、h2 MITM 流式（见上）。
- **协议批次**：VLESS Vision/REALITY、Hysteria2/TUIC v5、
  Snell v5/v6、WireGuard、Tailscale 子集（Headscale 优先）、
  TrustTunnel 均在 Rust 核心，开关 `RUST_PROTOCOLS_ENABLED=1`
  编入（与 tun2socks 共用单一静态库 `liborbit_rust.a`）。
- **剩余限制（如实）**：2026-12-20 复测（ptrace 注入
  connect 绕沙箱 sendto 限制，协议字节不变）Hy2/TUIC/
  WireGuard 已与真实服务端端到端互通（TCP 200KB + UDP
  回显，见 docs/interop-testing.md）；TrustTunnel HTTP/3
  未测；SS/SS2022/Trojan/VMess 已迁 Rust 核心并与真实
  服务端端到端互通（2026-12-20，TCP 200KB + UDP 回显，
  Swift 实现保留作未编入 Rust/plugin 等路径回退）；Snell v6 mode=default 整形外层无公开
  可复现规范、连接明确报错不冒充，unshaped/unsafe-raw
  为语义推导未实测；Snell v5 无公开服务端二进制、仅回环
  假服务器；Tailscale UDP exit 与 allow-peer-access 本机
  UDP 交付已实现未真实 peer 实测、直连 UDP/STUN/disco
  未与真实对端实测；TrustTunnel client-random 仅解析
  校验、rustls 无注入 API 故线格式未生效；gRPC gzip 被
  Xray 关流、默认关。

## 架构

```
Orbit/
  App/                  SwiftUI 五页：首页 / 策略 / 请求 / 配置 / 设置
                        （规则明细从配置页进入）
    HomeView.swift        电源开关、连接时长、当前策略/出口节点、流量与速率曲线
    ProxyViews.swift      策略组点选、延迟着色、搜索/排序、测速、节点详情
    LogViews.swift        请求日志（过滤/搜索/详情）、App 日志
    ProfileViews.swift    多配置切换、校验、编辑器、订阅/模块导入、Panel
    NodeEditorViews.swift 节点/策略组结构化编辑、导入审查、Undo
    SectionEditorViews.swift 全部段落参数 UI 编辑（General/脚本/重写/Host 等）
    DiagnosticsViews.swift 诊断页、三模式切换卡、实时视图
    BackupViews.swift     备份导出/导入恢复
    QRImportView.swift    二维码扫描导入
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
    VMess.swift           VMess AEAD + alterId!=0 旧版 MD5 认证
    GRPCStream.swift      HTTP/2 + HPACK + gRPC gun 传输
    LatencyTester.swift   节点 TCP / 经代理 HTTP 延迟测速
    TrafficLog.swift      连接流量记录与累计统计（App Group 共享）
    SharedConfig.swift    App Group 共享配置与策略组选择
    DNSPacket.swift       DNS 报文编解码
    IPPacket.swift        IP/UDP 包解析与回包封装
    GeoIP.swift           纯 Swift MMDB 读取器（mmap 按需分页）
    BundledData.swift     内置数据定位（DB-IP Lite/geosite/CN 域名表）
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
    MITM.swift                  本地 CA、叶子证书、TLS 终止（HTTP/1.1 + h2 流式）
    ScriptHookAdapter.swift     脚本钩子接入代理路径
    Tun2SocksBridge.swift       Rust 内核 Swift 桥接（开关控制编译）
  Core/RustProtocols.swift  Vision/REALITY 校验 + Hy2/TUIC/Snell/WG/TS/TT 配置面
  Core/RustQUICBridge.swift Rust FFI 桥接（仅开关开启时编译）
  rust/                 Rust workspace（单一静态库，见 docs/architecture.md）
    tun2socks/          smoltcp TCP TUN 内核（rlib）
    protocol/           Vision/REALITY/Hy2/TUIC/Snell/WireGuard/Tailscale/TrustTunnel（rlib）
    ffi/                门面 crate，唯一 staticlib liborbit_rust.a
  Tests/                单元测试（持续补充）
  docs/feature-matrix.md  功能矩阵（已实现/平台限制/暂缓）
  docs/reference-apps.md  Surge/FlClash/Pipe 参考对照
  docs/parameter-coverage.md  可编辑参数 UI 覆盖清单
  docs/device-testing.md  真机验证清单
  docs/architecture.md    Rust 核心 + Swift 薄壳定版与迁移进度
  docs/interop-testing.md 真实服务端互通测试记录（Xray/TrustTunnel/Headscale 等）
  docs/snell-v6.md        Snell v6 证据链与实现状态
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
  （direct/reject 系/http/https/socks5/ss/trojan/vless/vmess/
  hysteria2/tuic/snell/wireguard/tailscale/trusttunnel
  + [WireGuard <name>] / [Tailscale <name>] 段）、
  `[Proxy Group]`（select/url-test/fallback/load-balance/smart 近似/
  subnet，含 policy-path 订阅）、`[Rule]`（DOMAIN 系含 WILDCARD、
  IP-CIDR/6、GEOIP/GEOIP,UNKNOWN、IP-ASN、DEST/SRC/IN-PORT、SRC-IP、
  PROTOCOL、USER-AGENT、URL-REGEX、RULE-SET、DOMAIN-SET、SCRIPT、
  AND/OR/NOT 逻辑组合、FINAL；PROCESS-NAME/DEVICE-NAME/MAC-ADDRESS
  在 iOS 无 API，校验警告且永不命中）、`[Host]`、`[MITM]`、
  `[URL Rewrite]`、`[Header Rewrite]`、`[Body Rewrite]`、`[Map Local]`、
  `[Script]`、`[Panel]`、`[Keystore]`（p12/openssh/wireguard
  私钥，节点 client-cert= / MITM ca-keystore-name 引用）、
  `[SSID Setting]`（命中 SSID 覆盖 DNS/suspend）。校验含重名
  （节点/组/脚本/面板）、组环引用、逻辑子规则、正则安全、
  端口/IP 表达式等，配置页可实时校验。
- 多配置切换（新建/复制/重命名/删除/切换，切换后运行中隧道需重启
  生效）；.sgmodule 模块独立存储（元数据/参数、段落合并、
  General/MITM 覆盖与 %APPEND%/%INSERT%，开关/URL 更新/删除）；
  #!include 配置段落展开；Managed Profile URL 导入/更新
  （无服务端签名校验，导入时提示）。
- 订阅链接一键导入 UI（粘贴/剪贴板拉取、解析节点、生成新配置或
  合并进现有配置）；出站模式（按规则/全部直连/全局代理，设置页切换）。
- RULE-SET / DOMAIN-SET：远程下载、App Group 缓存、过期刷新、
  规则集文本解析（类型行/纯域名/纯 IP/CIDR/Clash payload 行），
  匹配时展开；下载或解析失败保留旧缓存。内置集开箱可用：
  `RULE-SET,LAN`、`RULE-SET,CN-DOMAINS`（中国域名表）、
  `RULE-SET,GEOSITE-<名单名>`（v2fly domain-list-community，
  如 `GEOSITE-GEOLOCATION-CN`、`GEOSITE-GOOGLE`）。
- policy-path 策略订阅：Surge 节点行、ss:// trojan:// vless://
  vmess:// hysteria2:// hy2:// tuic:// snell:// wireguard://
  trusttunnel:// tt:// tailscale:// URI 列表、base64 订阅与
  Clash YAML proxies 子集，缓存/刷新/合并进策略组（同名冲突自动改名）。
- url-test / fallback / load-balance / smart 真实测速：TCP 握手或
  经代理 HTTP（generate_204 类，设置页可选模式）延迟，
  timeout/interval/tolerance 可配，测试 URL 解析顺序为组 url/test-url
  > proxy-test-url > internet-test-url；https 测试地址经代理无法测速
  会明确失败。Tunnel 周期测速 + App 手动测速，延迟显示在策略页。

### 协议与转发

- Shadowsocks AEAD（aes-128/192/256-gcm、chacha20-ietf-poly1305，
  EVP_BytesToKey + 手工 HKDF-SHA1 子密钥），含 UDP AEAD（SIP004）；
  旧流加密 aes-*-cfb/ctr、chacha20(-ietf)、salsa20、rc4-md5
  兼容（无完整性；UDP 仅 AEAD/2022）。Rust 实现已与真实
  shadowsocks-rust 1.25.0 互通（aes-256-gcm TCP+UDP）。
- Shadowsocks 2022（SIP022）：2022-blake3-aes-128-gcm /
  2022-blake3-aes-256-gcm / 2022-blake3-chacha20-poly1305，
  TCP + UDP 会话化中继；BLAKE3 自研（CryptoKit 无 BLAKE3，
  derive_key 子密钥、时间戳 ±30 秒与 salt 回显防重放、UDP
  滑动窗口防重放）。PSK 须为固定长度密钥的 base64；多用户
  iPSK（SIP023）TCP/UDP identity headers 已实现（ChaCha
  方法规范不支持、明确报错）；Rust 实现已与真实
  shadowsocks-rust 1.25.0 互通（2022-blake3-aes-256-gcm
  TCP+UDP）。
- ss plugin：simple-obfs http/tls 模式（Surge 写法 obfs=/
  obfs-host= 与 SIP003 plugin=/plugin-opts= 均可）与
  v2ray-plugin websocket（tls/host/path，mux 须 0，
  mode=quic 明确报错）；其余插件明确报错。SIP003 插件无
  UDP 线格式，UDP 使用明确报错。obfs tls 帧格式按
  simple-obfs 公开行为实现；未与真实 obfs/v2ray-plugin
  服务端互通实测。
- Trojan（TLS + SNI + SHA224 握手，TCP / WebSocket / gRPC +
  UDP ASSOCIATE，cmd=0x03 逐报地址头+长度）；Rust 实现
  已与真实 Xray-core 26.11.9 互通（TLS TCP+UDP）。VLESS（TCP / TLS / WebSocket /
  gRPC + UDP：无 flow 时 cmd=2 长度分帧，flow=xtls-rprx-vision
  时 UDP 走 XUDP/Mux.Cool；Vision padding 在 Rust 实现、
  需开关编入，见「Rust 核心」）。REALITY+Vision 与
  REALITY 无 flow 已与真实 Xray-core 26.11.9 互通
  （TCP 200KB + 半关闭；XUDP/cmd=2 被 Xray 接受并路由，
  转发回包被沙箱 UDP 限制挡住待复测）。
- VMess：TCP / TLS / WebSocket / gRPC，aes-128-gcm /
  chacha20-poly1305 / none（none 无加密，配置校验警告，
  仅建议 TLS 内使用）；AEAD（alterId=0）与旧版
  alterId != 0（HMAC-MD5 认证 + AES-CFB 指令段/响应头）
  均已实现；配置行与 vmess://（base64 JSON 及 authority
  形态）解析、订阅合并；UDP cmd=2。Rust 实现已与真实
  Xray-core 26.11.9 互通（AEAD aes-128-gcm/chacha20-
  poly1305 TCP、aes UDP）；AEAD KDF 为递归 HMAC（旧
  Swift/Rust 简单 HMAC 链已修正）。
- gRPC 传输（gun/multi）：手写 HTTP/2 客户端 + HPACK
  （含 Huffman/动态表）+ Hunk/MultiHunk 消息帧，流控
  窗口管理；serviceName 可配（默认 GunService），
  multiMode（TunMulti）与自定义 tun|tunmulti 路径、gzip
  压缩协商/解压已实现。REALITY+gRPC gun/multi 已与真实
  Xray-core 26.11.9 互通（TCP 200KB + 半关闭）；gzip 被
  Xray 直接关流（不接受 gzip 编码），`grpc_compression`
  默认关、仅对端明确支持时开启。
- HTTP(S) 上游 CONNECT、SOCKS5（含用户名密码、UDP ASSOCIATE）。
- Hysteria2（Rust QUIC，需开关编入）：HTTP/3 认证、TCP stream、
  UDP datagram（含分片/重组）、Salamander/Gecko obfs、端口跳跃、
  Brutal 固定速率拥塞（丢包补偿，cc=brutal 或 upload 带宽）、
  ECH GREASE/真 ECH（自研 HPKE）、pinSHA256、skip-cert-verify。
  配置行 `hysteria2`（别名 hy2）与
  hysteria2:// hy2:// URI、订阅合并。真实服务端互通未完成：
  对 apernet/hysteria v2.14.1 握手包已发出、回包被沙箱
  UDP 限制挡住（官方客户端同病），待允许 UDP 的环境复测。
- TUIC v5（Rust QUIC，需开关编入）：TLS exporter token 认证、
  TCP Connect、UDP Packet native（datagram）/quic（单向流）
  双模式（含分片/重组）、Dissociate、Heartbeat；reduce-rtt
  启用 0-RTT early data + 会话票据缓存（重放风险自担）。
  配置行 `tuic` 与 tuic:// URI、订阅合并。真实服务端互通
  未完成：tuic-server 1.0.0 日志确认收到连接尝试、回包
  被沙箱 UDP 限制挡住，待复测。
- Snell v5（Rust，需开关编入）：v4/v5 同线格式 clean-room
  互操作实现（依据 Surge 公开手册与社区公开协议分析）——
  每方向 16B salt、Argon2id(t=3,m=8KiB,p=1) 派生
  AES-128-GCM、小端计数器 nonce、7B 帧头 + padding swap、
  connect/connect-v2(reuse)/UDP-over-TCP 命令、tunnel/error
  回复；配置行 `snell,host,port,psk=,version=5`（obfs=http/
  obfs-host/obfs-uri/reuse/udp-port）与 snell:// URI、订阅
  合并。v5 QUIC Proxy Mode 未实现（QUIC 走 UDP-over-TCP
  数据报）；reuse 连接池（60s 空闲、每节点 8 条，干净半关闭
  回池）；官方服务端闭源无公开二进制，未与真实
  snell-server 互通实测（仅回环假服务器）。
- Snell v6（实验性，证据链见 [docs/snell-v6.md](docs/snell-v6.md)）：
  内层密码学/帧头与 v5 相同、无 obfs/QUIC Proxy Mode、
  mode=default/unshaped/unsafe-raw。`unshaped`（明文 salt +
  v5 内层 AEAD 帧、padLen=0、无 swap）与 `unsafe-raw`
  （内层明文裸流、无加密认证、不支持 reuse）按公开语义
  推导实现并有单元测试，未与真实 v6 服务端实测、线格式
  可能有差异。`default` 的 PSK 派生整形外层（salt 打散/
  XOR 掩码、header AAD 长度序列、padding/swap 派生）无
  公开可复现规范，连接明确报错且不产出字节，不冒充兼容。
  配置面含 PSK 长度（12–255B）/mode/obfs/reuse 互斥校验。
- WireGuard（Rust，需开关编入）：Noise IKpsk2 握手（含
  preshared-key、mac1/mac2、cookie reply）、ChaCha20-Poly1305
  数据面 + 2048 位重放窗口、allowed-ips 最长前缀选 peer 与
  入站源地址校验、persistent-keepalive、被动 keepalive、
  握手重试（5s+jitter）、rekey（120s/消息上限）、会话过期
  （180s）、client-id reserved 字节；配置行
  `wireguard, section-name=` + `[WireGuard <name>]` 段
  （private-key/self-ip/self-ip-v6/dns-server/mtu/peer=(...)，
  多 peer）与内联参数形态、wireguard:// URI、订阅合并
  （生成配置附带段落可回读）。TCP/UDP 经隧道走 smoltcp
  用户态客户端栈（与 tun2socks 同一 smoltcp/静态库，方向
  相反：self-ip 为源主动 connect）；域名目标优先经隧道内
  dns-server 解析（A/AAAA），未配置 dns-server 时本地解析
  （域名可能泄漏到本地 DNS）；allow-peer-access 入站 TCP
  转发本机同端口；listen-port 服务端模式（入站握手响应、
  endpoint 漫游、peer 间转发、回环测试）；私钥可经
  Keystore（private-key-keystore-name）；underlying-proxy、
  prefer-ipv6 明确报错（WG 需 UDP 中继面）；ICMP 不转发。
  真实 peer 互通未完成：sing-box 1.14.10 wireguard-go
  endpoint 已接受 initiation 并发出 response、response 被
  沙箱 UDP 限制挡住，待允许 UDP 的环境复测（另有假 peer
  状态机 + 双栈回环验证）。
- Tailscale 客户端子集（Rust，需开关编入；开源协议自研，
  优先兼容 Headscale，未复制商标素材）：控制面 ts2021
  （Noise IK + early payload + h2-over-Noise）、auth-key
  注册（machine/node/disco 密钥）、netmap 全量/增量
  （Peers/Removed/Changed/OnlineChange/Patch）与 DERPMap/
  DNSConfig 解析；数据面复用批次 C WireGuard（零 PSK）+
  smoltcp 栈；DERP 中继（帧编解码、ClientInfo NaCl box、
  NotePreferred、Ping/Pong、多 region 回退）；直连尝试：
  disco ping/pong/call-me-maybe + STUN 端点发现 +
  endpoint 学习（magicsock 子集）；MagicDNS 基础
  （100.64.0.0/10 与 fd7a:115c:a1e0::/48 寻址、*.ts.net
  全名/短名/ExtraRecords 解析、隧道内 DNS）；出口节点
  （none/auto 单候选/显式选择器）与子网路由
  （accept-routes）参数与选路。配置行
  `tailscale, section-name=` + `[Tailscale <name>]` 段
  （auth-key/control-url/hostname/accept-routes/exit-node/
  derp-only/dns-server/mtu/prefer-ipv6/listen-port 等）
  与内联形态、tailscale:// URI、订阅合并（附带段落可回读）。
  **互通**：已与真实 Headscale 0.29.8 + tailscale 1.106.6
  对端互通（DERP 路径，derp_only）：注册、netmap、DERP
  中继、WG 握手、TCP 200KB + 半关闭全程通过；UDP 包已达
  对端 tailscaled、其转发被沙箱挡。直连 UDP/STUN/disco
  未与真实对端实测。
  **限制**：身份密钥 App Group 持久化（未配置时自动生成并
  保存）；interactive-login 已接线（AuthURL 经日志/错误信息
  呈现、轮询注册）；allow-peer-access、advertise-routes/
  advertise-exit-node 已接线（Hostinfo RoutableIPs + 入站
  TCP 转发本机/真实目标），UDP exit 转发已实现（flow 上限/回环丢弃，未真实 peer 实测）；
  underlying-proxy 明确报错；magicsock 非完整（路径评分/
  候选排序/NAT 分类/birthday probing 已补强，无
  UPnP/NAT-PMP、peer relay）；无 Tailnet Lock、本地 ACL
  过滤、App Connector、Serve/Funnel、SSH、文件传输；
  非 MagicDNS 域名无隧道 resolver 时本地解析（可能泄漏）；
  control-url 用 http 时 /key 未认证（强烈建议 https，
  Headscale 请用 https）。
- TrustTunnel（Rust，需开关编入；AdGuard 开源协议
  Apache-2.0，按公开 PROTOCOL.md/DEEP_LINK.md 自研）：
  HTTP/2 over TLS 隧道优先（ALPN h2、初始流窗口
  131072），HTTP/3 over QUIC 可选（protocol=http3，
  复用 quinn/h3；无自动 H3→H2 回退，显式选择）；
  Basic 认证（proxy-authorization，407 明确报错并失效
  会话）、_check 健康/认证探测、每 TCP 连接一个 CONNECT
  流、UDP 经 _udp2 单流多路复用（合成源地址
  10.255.0.1/fd00::1 + 分配端口作四元组键；目标域名
  本地解析、可能泄漏本地 DNS）；ICMP echo 经 _icmp 流转发
  框架（TUN ICMP 入口接线待真机验证）。
  配置行 `trusttunnel,host,port,username=,password=,
  protocol=http2/http3`（别名 trust-tunnel，sni/
  skip-cert-verify/pinsha256/certificate/udp 等）、
  trusttunnel:// URI、官方 tt:// 深链（TLV v2，未知 tag
  按规范忽略）、订阅合并、多 endpoint 故障转移与
  subscription-url 拉取。anti-dpi 为随机长度填充头；
  client-random-prefix/mask 仅解析/互斥校验，rustls 无
  client_random 注入 API、**线格式未生效**（如实标注）；
  TLS 指纹模拟（tls-profile 非 boringssl）明确报错；
  certificate DER 链仅取链首做叶子 pin（完整链校验未
  实现）。**已与真实 trusttunnel_endpoint 1.3.1 互通**：
  HTTP/2 TCP 200KB + 半关闭、UDP 32/512/1200 回显通过；
  HTTP/3 未测（UDP 传输被沙箱挡，另有假 H3 endpoint 回环）。
- VLESS REALITY 完整握手：Rust 自研 TLS 1.3 客户端
  （rust/protocol/src/reality_tls.rs，需 RUST_PROTOCOLS_ENABLED=1）：
  X25519MLKEM768 + X25519 双 key_share、session_id 密封
  （authKey=HKDF(X25519(eph,pbk))）、Ed25519 临时证书
  HMAC-SHA512 校验 + CertificateVerify + Finished、三密码套件
  record 层、KeyUpdate、pbk/sid/spx/fp 接线（fp 为扩展集/顺序
  近似，非 uTLS 逐字节复刻；spx 认证失败时简化 spider 后报错）、
  与 VLESS（含 Vision/XUDP）TCP+UDP 对接；HelloRetryRequest
  已实现（被选组+cookie 重发 CH2、session 重密封）；
  REALITY+gRPC（gun/multi/gzip）组合已实现，xHTTP 明确报错。
  **已与真实 Xray-core 26.11.9 互通**：Vision / 无 flow /
  gRPC gun / gRPC multi 四种 TCP 均 200KB + 半关闭通过
  （gzip 被 Xray 关流、默认关）；另有回环假服务端验证
  （双组×三套件+认证失败）。
- 未知协议参数（未知 security/transport/flow、ss 未知 plugin、
  Hy2/TUIC 未知参数等）连接时明确报错，不静默降级。
- Relay 支持半关闭；上游建连/握手统一 15 秒超时。
- UDP 转发（全协议）：DIRECT / SOCKS5 UDP / SS UDP（含 2022
  会话化）/ Trojan UDP ASSOCIATE / VLESS cmd=2（含 REALITY）/
  VMess cmd=2 / Hysteria2 / TUIC / Snell UDP-over-TCP /
  WireGuard / Tailscale / TrustTunnel（Rust 协议需开关编入）/
  REJECT 分流，五元组会话复用与超时清理；udp-relay=false 明确拒绝。
- underlying-proxy 链式代理：Swift 协议（http/https/socks5/ss/
  trojan/vless/vmess）先经前置节点建连再做本协议握手；
  TCP 型 Rust 协议（snell/trusttunnel/REALITY）经 Rust chain
  （前置 socks5/http/snell/trusttunnel/REALITY，嵌套深度
  上限 4）；QUIC/WG/Tailscale 主节点或前置需 UDP 中继面、
  明确报错。REALITY/VLESS 前置已拆分读写半部，Snell/
  TrustTunnel 前置仍走 StreamAdapter、同类共锁死锁风险
  待拆分后复测。
- reject 族：REJECT/TINYGIF/DICT/200/DROP/NO-DROP 变体全程
  保留；明文 HTTP 错误页（可关）/1px GIF/{} JSON/200 空/
  静默断开，CONNECT 非 DROP 回 403，DNS 非 DROP NXDOMAIN、
  DROP 静默丢弃；REJECT/TINYGIF 同主机 30s 内 50 次自动
  升级 DROP，NO-DROP 永不升级。
- DNS：多服务器转发、DoH（RFC 8484）/DoH3（h3://，Rust
  h3/quinn 真 HTTP/3，未编入明确报错不降级）/DoT/DoQ
  （RFC 9250，Rust）、
  响应缓存（TTL 钳制、命中统计）、
  `[Host]` 本地映射（固定 IP/别名/server: 指定上游/script: DNS 脚本，
  优先于规则与 Fake-IP）、always-real-ip、hijack-dns、block-quic、
  TC 截断时 TCP 重查上游、并发上限与背压丢弃（限频日志）；
  DOMAIN REJECT 返回 NXDOMAIN、Fake-IP 可开关（默认关）；
  显式上游全部无效时 SERVFAIL，不静默降级明文 DNS。
- GEOIP / IP-ASN：纯 Swift MMDB 读取（24/28/32-bit record、
  全数据类型），文件型库 mmap 按需分页不整载内存。内置
  DB-IP Country/ASN Lite（CC BY 4.0，CI 构建时按
  `Resources/Data/manifest.json` 固定版本下载校验后打包，
  不进 git 仓库；来源/许可证见 `Resources/Data/LICENSES.md`），
  未配置即默认启用；`geoip-db-url` / `asn-db-url` 可覆盖为用户库
  并按间隔在线更新（落盘下载 + mmap，换源失败保留旧库/回退
  内置并记录状态，设置页可见），`=none` 关闭、`=bundled` 强制
  内置；仅未压缩 .mmdb 直链；IP 字面量与已解析域名缓存均可
  命中（no-resolve 跳过）。

### MITM、重写、脚本

- MITM：本地 CA 自签（EC P-256、自写 DER/X.509、Keychain 存储）或
  `ca-p12`/`ca-passphrase` 导入 PKCS#12 作为 CA（失败明确日志并
  回退本地 CA，导入私钥只存内存），或 Keystore
  `ca-keystore-name`（优先 ca-p12）/`server-certificates=
  host:名`/`client-cert` 上行 mTLS；https 及 trojan/vless/
  vmess TLS 节点 `client-cert=<名>` 亦接线（配置了却导入
  失败明确报错不静默；未真机 mTLS 实测）。按 host 签发叶子
  证书、CONNECT 命中时 TLS 终止：HTTP/1.1 与 h2 流式
  （128KiB 有界队列、双向并发、trailers 转发、背压；
  上游转译 HTTP/1.1，QUIC/HTTP3 不解密）；DIRECT 与代理
  节点均可解密（代理节点经 SecureTransport 自定义 IO
  再加密上行）。
  设置页可导出 CA（.cer 分享 +
  SHA-256 指纹 + 安装/信任引导），本地私钥不出 Keychain。
- URL/Header/Body 重写与 Map Local：302/307/reject 系
  （含 reject-tinygif/reject-array 别名）、header-add/del/
  replace、body 正则替换（$1 引用）与自研 jq 引擎（管道/
  逗号流/赋值与更新赋值/替代 //、数组对象构造与插值、
  if/try/as、map/select/with_entries/test/sub/gsub/sort_by/
  group_by/del/getpath/setpath/recurse/walk 等；不支持
  def/reduce/foreach/import/@format/input/日期函数、明确
  报错不生效；数字统一 Double）、Map Local（text/tiny-gif/
  base64/file、状态码/头），在普通 HTTP 与 MITM 路径生效；
  正则有长度/输入上限与嵌套量词安全检查（非完备证明）。
- 脚本：JavaScriptCore 执行 http-request/http-response/cron/generic/
  rule/dns/event，`$request`/`$response`/`$done`/`$httpClient`
  （流式 8MB 上限）/`$notification`/`$persistentStore`/`console`/
  `$argument`/`$trigger`/`$input`/`$environment`/`$network`/
  `$utils`（geoip/ipasn/ipaso/ungzip）/`$surge`
  （setSelectGroupPolicy/setOutboundMode/logbook）/`setTimeout`，
  远程脚本下载缓存，cron 五段表达式调度，[Panel] 静态/动态面板
  在策略页与配置页展示；`$httpAPI` LocalAPI 端点族
  （profiles/policies/policy_groups/outbound/traffic/
  requests/dns/modules/features/scripting/loglevel/mitm/ca/
  external_resources 等，Mac 专属与 dns_delay 501）与
  [General] http-api 回环 HTTP 服务（X-Key 鉴权）、
  App↔Tunnel RPC（App Group 邮箱 + Darwin 通知）共用同一
  dispatch 与实时上下文，App 脚本经 RPC 到运行中隧道执行、
  不通回退进程内（实时动作 503 如实报错）；
  binary-body-mode Uint8Array body；普通 HTTP 与 MITM 双路径钩子；
  `$network` wifi.ssid/bssid 经 NEHotspotNetwork 快照填入
  （需 Access Wi-Fi Information entitlement 等条件，未取得
  为 null），运营商/路由器无公开 API 给 null。看门狗从脚本
  实际执行开始计时（不含排队）。

### 界面

- 五页 SwiftUI（一级菜单 Tab：首页/策略/请求/配置/设置；二级菜单：
  规则/模块/脚本/重写从配置页进入，策略/请求详情与设置分组层级
  统一）：首页（玻璃电源按钮、连接时长、当前策略/预计出口与延迟
  胶囊、流量卡、速率曲线、最近请求）、策略页（点选切换、延迟
  胶囊、搜索/排序、测速、节点详情不展示密码/uuid）、请求页
  （过滤/搜索/详情）、配置页（多配置、模块开关/更新、校验、导入/
  导出、远程资源刷新）、设置页（On Demand、测速/出站模式、CA
  导出、外部资源、数据管理、关于）。统一 OrbitTheme 设计系统、
  深浅色适配、空状态与动画过渡；iPad 分栏、iPhone TabView。
  Widget 小组件（连接状态+流量）与 App Intents（快捷指令开关/
  状态）已接线。速率由累计流量差估算，连接结束才入账。
- iOS 26 Liquid Glass 原生适配：原生组件（TabView/NavigationStack/
  List/toolbar/sheet/searchable）用 iOS 26 SDK 编译时由系统自动套
  液态玻璃；电源按钮、流量卡（GlassEffectContainer）、延迟胶囊、
  测速按钮用原生 glassEffect/glass 按钮样式，封装在
  `App/LiquidGlass.swift`。编译条件隔离使旧 Xcode 不编译新 API，
  运行时 `#available(iOS 26)` 兜底，iOS 16–25 回退普通材质。

### Rust 核心（单一静态库，开关默认关）

架构定版与迁移进度见 [docs/architecture.md](docs/architecture.md)。
`rust/` 单一 workspace、一份 Cargo.lock，门面 crate `rust/ffi`
按 feature 组装唯一静态库 `liborbit_rust.a` 只链接进 Tunnel：

- `TUN2SOCKS_ENABLED=1`：smoltcp 0.14（0BSD）用户态 TCP 栈，
  any_ip 透明终结 IPv4/IPv6 TCP，事件回调 + C FFI，Swift 桥接
  复用 RuleEngine + Upstream + Relay；UDP 不进内核。连接上限
  256，FFI 约定见 `rust/tun2socks/include/tun2socks.h`。
  此前手动触发构建（运行 #16）已验证编入 iOS 构建并链接。
- `RUST_PROTOCOLS_ENABLED=1`：Vision padding、REALITY 完整握手、
  Hysteria2/TUIC QUIC 客户端（quinn + rustls 唯一 TLS/QUIC 栈，
  ring 后端；h3 做 Hy2 HTTP/3 认证）、Snell v5、WireGuard
  （smoltcp 客户端栈与 tun2socks 共用同一依赖）、Tailscale
  客户端子集（h2 做控制面 h2-over-Noise）、TrustTunnel
  （h2/h3 CONNECT 隧道）。统一 FFI 事件模型
  （conn_id + Connected/Data/UdpData/Closed/Error/Writable
  背压），单一 tokio runtime（2 worker 线程），QUIC 连接按
  节点缓存复用、空闲 120 秒回收。FFI 头
  `rust/ffi/include/orbit_rust.h`。
- 两开关都关时默认构建不依赖 Rust 工具链；相关节点连接时
  明确报错并说明启用方式。App 进程不链接 Rust 库，App 内
  经代理 HTTP 测速对 Hy2/TUIC 节点会明确失败（Tunnel 内正常）。
- 体积：release profile opt-level=s + fat LTO + 单 codegen-unit
  + strip；panic=unwind（FFI catch_unwind）。host 静态库
  archive 约 57–58 MB（含 std/依赖对象，≠ 链接后二进制增量，
  待 CI/真机链接后测），故开关式集成、默认关。
- 验证：host `cargo test -p orbit-protocol` 71 项全过
  （含 XUDP 帧往返；另有 tun2socks/编解码/Hy2/TUIC 回环
  假服务器、Noise/DERP/disco/STUN/netmap/MagicDNS、
  假控制面/DERP/TrustTunnel H2/H3 endpoint 等回环测试；
  沙箱禁止 UDP sendto，QUIC 回环用内存 UDP socket）。
  真实服务端互通见 [docs/interop-testing.md](docs/interop-testing.md)
  （REALITY/Vision/gRPC、TrustTunnel H2、Tailscale DERP
  已通过；Hy2/TUIC/WG/TT-H3 回包被沙箱挡待复测）；
  真机内存/电量未实测。

启用：

- 本地 Mac：先 `rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios`，
  构建时传 `TUN2SOCKS_ENABLED=1` 和/或 `RUST_PROTOCOLS_ENABLED=1`
  （project.yml 开关同时控制 cargo features、Swift 条件与链接）。
  已编译进内核时可用 `[General] tun2socks = false` 运行时关闭。
- GitHub Actions：手动触发 workflow 并勾选对应开关
  （workflow 侧支持以仓库现状为准）。

## 未实现 / 限制

- **真机未验证**：除下述沙箱真实服务端互通外，以上均为 CI
  编译 + 单元测试 + 内核 host 测试结论；隧道实际转发、
  MITM 信任链、扩展内存等需真机实测。
- **协议缺口**：Snell v6 mode=default 整形外层（无公开规范、
  明确报错不冒充；unshaped/unsafe-raw 实验性未实测）、
  Snell v5 QUIC Proxy Mode（无公开规范）、v2ray-plugin
  mode=quic/mux!=0 与其余 ss 插件、QUIC/WG/Tailscale 的
  underlying-proxy（需 UDP 中继面）、jq 的 import/include/
  input/inputs（单 body 无输入流）、WebView 脚本
  引擎（扩展进程平台限制、回退 JSC）、QUIC MITM 解密、
  TrustTunnel client-random
  线格式（rustls 无注入 API）均未实现/未生效，配置中出现
  会明确报错或如实标注，不静默降级。
- Vision/Hysteria2/TUIC/Snell/WireGuard/Tailscale/TrustTunnel 需
  `RUST_PROTOCOLS_ENABLED=1` 构建才可连接（默认关）。
  **互通状态**（[docs/interop-testing.md](docs/interop-testing.md)）：
  REALITY/Vision/gRPC gun/multi 已与真实 Xray 互通，
  TrustTunnel HTTP/2 已与真实 endpoint 互通（TCP+UDP），
  Tailscale DERP 已与真实 Headscale + tailscale 对端互通；
  Hy2/TUIC/WireGuard 已与真实服务端端到端互通（2026-12-20
  复测，TCP 200KB + UDP 回显）；TrustTunnel HTTP/3 未测；
  SS/SS2022/Trojan/VMess Rust 客户端已与真实服务端
  互通（TCP+UDP）；Snell 无公开服务端未测；
  gRPC gzip 被 Xray 关流、默认关。Tailscale 为客户端
  子集，限制见「已实现」对应条目。
- HTTP(S) 上游节点无 UDP；IP 分片不重组；ICMP 仅 TrustTunnel
  echo 框架，其余不转发。
- 原生 IPv6 默认绕过隧道（已知泄漏面）；`[General] ipv6 = true`
  启用 v6 默认路由防泄漏（v6 UDP/DNS 中继、v6 TCP 丢弃回退 IPv4，
  纯 v6 目标不可达），默认关。
- 测速可选 TCP 握手或经代理 HTTP；HTTP 模式 https 测试地址经代理
  无法测速（无公开 API 在代理流上叠 TLS），请用 http 地址。
- DNS 上游不经代理节点；Fake-IP 模式下 IP-CIDR 规则对被假 IP
  域名不生效；GEOIP 库 mmap 按需分页，City 级大库亦可安全使用。
- MITM 为 HTTP/1.1 + h2 流式（上游转译 HTTP/1.1，要求原生
  h2 的 gRPC 服务端不适用），QUIC/HTTP3 不解密，证书固定
  App 仍拒绝；代理节点再加密用已弃用的 SecureTransport，
  未真机验证；未真机 h2 客户端实测。
- ca-p12/Keystore 导入与 mTLS 未经真机验证，失败自动回退
  本地 CA 并记日志（节点 client-cert 导入失败明确报错）。
- 脚本：JS 死循环无法强制杀死（看门狗只放行调用方，且排队脚本会
  等待，来源需可信）；非 binary 模式 body 仅 UTF-8；
  `$httpClient` 直连不经规则；cron 后台不保证准点；普通 HTTP
  响应脚本缓冲时 keep-alive 受限；smart 组为延迟加权近似、
  subnet/SSID 类条件需 Access Wi-Fi Information entitlement
  与真机权限验证；Body Rewrite jq 不支持 import/include/
  input/inputs，数字统一 Double（大整数精度受限）。
- Widget/App Intents 已接线，签名与 App Group 配置需真机验证。
- 规则集/订阅手动刷新只更新缓存，运行中的 Tunnel 需重启或等
  启动时后台刷新才生效。
- 健壮性：跨进程共享文件已用 flock + NSFileCoordinator 协调；
  DNS TC 回退、UDP/DNS 背压上限、脚本看门狗不含排队、
  `$httpClient` 流式上限、GeoIP 换源失败保留旧库并报状态、
  正则安全检查、配置重名/组环校验均已补齐（见功能矩阵）。
  仍存：正则检查非完备（NSRegularExpression 无超时 API）；
  SCRIPT 规则同步求值会阻塞规则判定（上限约 6 秒）。

## 构建与 CI

GitHub Actions（`.github/workflows/ios-build.yml`，以仓库内
workflow 文件为准）：XcodeGen 生成工程 → 无签名编译
（`CODE_SIGNING_ALLOWED=NO`）→ 模拟器单元测试。默认构建两
Rust 开关都关，不依赖 Rust 工具链。CI 只验证能编译、测试能过；
产物无签名、无 entitlement，不能装机。

本地 Mac：

```bash
brew install xcodegen
cd Orbit
xcodegen generate
open Orbit.xcodeproj
```

真机运行前置：付费开发者账号；把占位 Bundle ID / App Group
（`com.example.orbit`、`.tunnel`、`group.com.example.orbit`）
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

1. 互通复测：在允许 UDP 的环境/真机用同一 harness 复测
   Hy2/TUIC/WireGuard/TrustTunnel HTTP/3 端到端与
   XUDP/cmd=2 UDP 回显；Snell 待公开服务端；DoT/DoQ/DoH3 公共
   解析器实测。CI 默认 + 双开关保持全绿。
2. 真机实测（内存/电量/弱网、h2 MITM、mTLS/Keystore、
   SSID 条件）→ Rust 内核默认启用评估。
3. Snell v6 default（待公开规范）、Tailscale UDP exit 与
   完整 magicsock、Snell/TrustTunnel underlying 拆分半部、
   smart 组算法；Swift 核心模块逐个迁 Rust
   （见 docs/architecture.md 迁移表）。

## 第三方依赖

Swift 侧零第三方依赖：BLAKE3、AES 单块、HChaCha20、HPACK/Huffman、
HTTP/2 均为按公开规范（BLAKE3 论文、FIPS 197、RFC 7540/7541、
SIP022、V2Fly VMess 文档）自研实现；AEAD/哈希用系统 CryptoKit。

Rust 侧（workspace 统一版本，见 rust/Cargo.toml）：

- smoltcp 0.14（0BSD）tun2socks 内核；
- quinn 0.11 + quinn-proto（MIT OR Apache-2.0）QUIC；
- rustls 0.23（Apache-2.0 OR ISC OR MIT）+ ring 0.17
  （Apache-2.0 AND ISC）TLS；
- h3 0.0.8 + h3-quinn 0.0.10（MIT OR Apache-2.0）HTTP/3；
- h2 0.4（MIT）HTTP/2 客户端（TrustTunnel 隧道、Tailscale
  控制面 h2-over-Noise）；tokio-rustls 0.26
  （MIT OR Apache-2.0）rustls 与 tokio 的桥接（非第二套 TLS）；
- xsalsa20poly1305 0.9 + salsa20 0.10（MIT OR Apache-2.0）
  DERP/disco NaCl box 原语；
- tokio 1（MIT）异步运行时；bytes/http/futures/serde/serde_json
  （MIT OR Apache-2.0）；
- blake2/sha2/hmac/hkdf/aes-gcm（MIT OR Apache-2.0）密码原语；
- argon2 0.5（MIT OR Apache-2.0）Snell KDF；
  chacha20poly1305 0.10（MIT OR Apache-2.0）WireGuard AEAD；
- x25519-dalek 2（BSD-3-Clause）REALITY/WireGuard X25519；
- ed25519-dalek 2（BSD-3-Clause）REALITY 证书/CertificateVerify；
- ml-kem 0.2 + kem 0.3.0-pre（MIT OR Apache-2.0）X25519MLKEM768
  混合 key_share；rand_core 0.6（MIT OR Apache-2.0）OsRng；
- getrandom 0.3（MIT OR Apache-2.0）系统随机；
- webpki-roots 0.26（MPL-2.0）Mozilla 根证书集；
- rcgen 0.13（MIT OR Apache-2.0）仅测试自签证书，不进静态库。

协议实现按公开规范自研（Hysteria2 官方协议文档、TUIC v5
SPEC、XTLS Vision/REALITY 公开资料、Surge 公开手册与社区
Snell 协议分析、WireGuard 公开协议文档/白皮书、Tailscale/
Headscale 开源协议行为、TrustTunnel 开源 PROTOCOL.md/
DEEP_LINK.md（Apache-2.0）），未复制 Surge、Tailscale、
AdGuard 或其他客户端专有代码与商标素材。

## 合规提醒

代理类 App 上架 App Store 需遵守 Apple 审核指南与所在地区法律法规；
本工程仅供学习与自用研究，请自行评估用途合规性。

## 手册审计（2026-12-18）

逐项对照 Surge / FlClash / Pipe 公开手册审计代码实现，
缺失补实现、行为不一致修正，逐项表见
[docs/manual-audit.md](docs/manual-audit.md)。本轮主要补齐：
行需求表达式、内联 [Ruleset] 与 SYSTEM/LAN 内置集、
anytls/ssh/masque/h2-connect/socks5-tls/naive 协议、
block-quic adaptive、[DNS Server]/[DNS Rule]、
HTTP API 形状对齐与 MCP、模块整段替换、
FlClash 覆盖层与 override script、Pipe 临时规则/
Which Rule/Proxy Quality/段落搜索、sing-box JSON 导入、
clash/flclash/pipe 深链。未完项（shadowquic、shadow-tls、
http-api-tls、Snell v6、AnyTLS reuse 等）在审计文档中
如实标注；全部修改待 GitHub Actions CI 编译验证后打包。
CI #65 两处编译错误已修复（MASQUE UDP 分派归位、
TrafficLog 自包含读 capture 开关），本地 cargo test 全过。
CI #66–#70 后续错误逐轮修复：多行下标语法、DNSQuestion
重名、LocalAPI 鉴权头取值改显式循环、WG 转发测试
key-confirmation 确认包、ManualAuditTests 数组形
RequirementExpression.applying 重载。

## UI 信息组织优化（2026-12-19）

参考常见代理客户端录屏的信息层级（只借鉴排布层级，
不抄素材、商标与代码），Orbit 自有视觉语言下调整：

- 首页大连接卡一卡整合：状态大标题（已连接/未连接）+
  随出站模式变化的副标题（按规则 · N 个策略组 / 全局代理
  目标 / 全部直连）+ 流量波形（复用速率采样曲线）+ 电源
  按钮 + 上/下行速率行（当前速率 + 累计）+ 当前组/节点
  点按编辑 + Tailnet 状态行（有 Tailscale 节点/段显示
  节点名与隧道状态，无则显示未配置入口；只报配置与隧道
  状态，不冒充 Tailnet 在线状态）+ 规则/全局/直连分段
  控件（与诊断页、设置页同一持久化口径）。快捷宫格与
  编辑入口保持一级可见。
- 策略组列表：节点行加地区标识（从节点名解析国旗 emoji/
  地区码/中文地区词，无则协议图标；选中以徽标小对勾标示）、
  延迟 ms + 同色分档延迟条（<200ms 绿 / <500ms 橙 /
  其余红，未测为空轨道）；组头「全部测试」改为醒目实心
  玻璃主按钮。
- 诊断页概览顶部新增「引擎状况」卡：内存占用与剩余
  （50MB 上限，进度条 >30MB 黄 / >40MB 红；优先取共享
  日志中 Tunnel 最近自检值，读不到时显示 App 进程
  phys_footprint 并如实标注来源）、连接记录数、DNS 缓存
  与解析器统计（经 LocalAPI 向运行中隧道取真实计数，
  未运行显示「—」）、预留地址 Fake-IP 配置网段（已分配
  数无数据源，不编造）、DNS 错误/警告（共享日志内计数）。
- 底部保持五项 Tab（首页/策略/请求/配置/设置）系统液态
  玻璃样式，大标题、卡片留白与状态色层级统一。

## 性能与补齐轮（2026-12-19 晚）

- UI 卡顿修复：拆分流量/速率状态对象、无变化不发布、主线程
  IO/解码移后台、列表行预计算+分页渲染、玻璃只留关键层、
  背景与常驻动画降载；请求/日志滚动冻结 live 刷新（借鉴 Reka
  设计组织），诊断四瓷砖 + 一键结论。
- 内核优化：tun2socks 定向扫描（每包 O(N)→O(1)）、包缓冲池、
  Bytes 零拷贝、批量写、Snell 原地编解码、发送队列与会话上限
  背压、进程级 DNS 缓存（TTL 60s）、热路径包 opt-level=3、
  内核计数 + 每分钟内存采样日志。Rust 测试 95 个全绿。
- 功能补齐：jq def/reduce/foreach/@format/日期函数、smart 组
  EWMA 评分、load-balance persistent 跨进程持久化、Core 日志
  全量分级、Explain Route、临时规则到期/断开清除、规则命中
  计数、DNS 来源记录与泄漏/NAT/一键诊断 Core 逻辑；Tailscale
  allow-peer-access/advertise 开关拦截移除、入站 TCP 转发接线。
- 仍如实保留：Snell v6 default 整形无公开规范、PROCESS-NAME
  等平台限制、Tailscale UDP exit、jq import/input、smart 非
  完整算法；Explain/计数/DNS 记录的 UI 与 Tunnel 接入待后续。

## 全部写完轮（2026-12-20）

- STUN 主动探测（RFC 5389，4 台公共服务器、映射/过滤
  判定喂 NAT 分类）与 DNS 泄漏主动探测（默认 bash.ws
  唯一子域名、可配置自有探测服务、保守判定不误报）
  接入一键诊断；只在用户点按时运行，失败/未测如实标。
- allow-peer-access 本机 UDP 交付：Tailscale 入站 UDP
  转回环同端口（任意端口）；WireGuard 同理（限
  passthrough 端口列表）；flow/队列/超时/payload 限额，
  出站回包不被截走。未真实 peer 实测。
- 互通复测：Hy2/TUIC/WireGuard 真实服务端 TCP+UDP
  端到端通过；SS/SS2022/Trojan/VMess 服务端+参考
  客户端通过，Orbit Swift 客户端仍未验证（如实）。
- 菜单/UI 流畅复查：玻璃叠玻璃消除、设置页 onChange
  同值守卫、日志导出/刷新/行 Equatable、校验报告分页、
  派生数据备忘、按钮尺寸残留统一；内核连接索引增量
  登记、闲置容量回收、入站积压水位 128KB→32KB/连接
  （256 连接全积压上限约 8MB）。
- Snell v6 default 整形仍无公开规范、明确报错保留。
