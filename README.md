# Orbit

Orbit 是一款 iOS 代理 App：原生液态玻璃界面、全协议出站、
规则分流、DNS/Fake-IP、MITM 重写与脚本。架构为
**Rust 核心 + Swift 薄壳**（见 [docs/architecture.md](docs/architecture.md)）：
协议、tun2socks 内核等可移植逻辑在单一 Rust workspace、单一
静态库 `liborbit_rust.a` 中；SwiftUI 液态玻璃 UI、
PacketTunnelProvider/NE、Keychain/证书、JavaScriptCore、通知
保留 Swift（平台必须）。配置语法兼容 Surge 风格 profile，
已有配置可直接迁移。仅供学习与自用研究。

## 当前状态（2026-12-18）

- **真机已装**：未签名 IPA（运行 #53 全绿、6.21 MB，含图标/
  Tunnel 扩展/Widget/entitlements）已交付，用户自签安装到真机
  并反馈看着不错。签名身份收敛在 `Config/Signing.xcconfig`
  一处，entitlements 与隐私清单齐全，CI 签名/TestFlight 模板
  已备好；完整步骤见 [docs/device-testing.md](docs/device-testing.md)。
- **CI 状态**：默认构建与双开关构建（enable_tun2socks +
  enable_rust_protocols，Rust 内核+协议库编进 iOS）均已全绿
  （运行 #47/#48，Rust 68 项测试通过）；编辑优化轮推送后
  以最新运行为准。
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
- **内置数据与 h2 MITM**：内置 DB-IP Lite/GeoSite/CN 域名表
  定位（BundledData）；MITM 客户端侧 ALPN 提供 h2 与
  http/1.1，协商 h2 时走 HTTP/2 终止与转译（gRPC 双向流等
  边发边收用法受收集上限约束，待真实 h2 客户端实测）。
- **液态玻璃 UI**：Apple 液态玻璃为主要设计元素贯穿全部
  界面（含编辑页），系统原生组件/材质，iOS 26 真玻璃、
  低版本回退，不自绘仿玻璃。App 图标为深蓝底发光轨道。
- **功能矩阵**：逐项状态见
  [docs/feature-matrix.md](docs/feature-matrix.md)。
- 2026-12-18 框架完成轮：REALITY 完整握手（自研 TLS 1.3，
  loopback 验证，未与真实 Xray 互通）、全协议 UDP、MITM
  代理节点解密、模块独立开关/更新、Widget、Snell reuse 池、
  Hy2 Brutal/Gecko/ECH、TUIC 0-RTT、TrustTunnel 多
  endpoint、Tailscale 身份持久化、DoT/DoQ、Clash YAML、
  #!include、Managed Profile、App Intents、LocalAPI。
  Snell v6 因公开规范不足未冒充实现，连接明确报错。
- **协议批次**：VLESS Vision/REALITY、Hysteria2/TUIC v5、
  Snell v5、WireGuard、Tailscale 子集（Headscale 优先）、
  TrustTunnel 均在 Rust 核心，开关 `RUST_PROTOCOLS_ENABLED=1`
  编入（与 tun2socks 共用单一静态库 `liborbit_rust.a`）；
  均未与真实服务器互通实测，待真机验证。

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
    VMess.swift           VMess AEAD（alterId=0）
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
    MITM.swift                  本地 CA、叶子证书、TLS 终止（HTTP/1.1）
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
  `[Script]`、`[Panel]`。校验含重名（节点/组/脚本/面板）、组环引用、
  逻辑子规则、正则安全、端口/IP 表达式等，配置页可实时校验。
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
- Trojan（TLS + SNI + SHA224 握手，TCP / WebSocket / gRPC +
  UDP ASSOCIATE）；VLESS（TCP / TLS / WebSocket / gRPC + UDP
  cmd=2 长度分帧，flow=xtls-rprx-vision padding 在 Rust 实现、
  需开关编入，见「Rust 核心」）。
- VMess AEAD（alterId=0）：TCP / TLS / WebSocket / gRPC，
  aes-128-gcm / chacha20-poly1305 / none（none 无加密，
  配置校验警告，仅建议 TLS 内使用）；配置行与 vmess://
  （base64 JSON 及 authority 形态）解析、订阅合并。
  alterId != 0 旧 MD5 认证、header type 伪装明确报错；UDP cmd=2。
- gRPC 传输（gun）：手写 HTTP/2 客户端 + HPACK（含 Huffman/
  动态表）+ Hunk 消息帧，流控窗口管理；serviceName 可配
  （默认 GunService），multiMode 与 gRPC 压缩未实现、明确报错。
  未与真实 Xray/V2Ray gRPC 服务端互通实测。
- HTTP(S) 上游 CONNECT、SOCKS5（含用户名密码、UDP ASSOCIATE）。
- Hysteria2（Rust QUIC，需开关编入）：HTTP/3 认证、TCP stream、
  UDP datagram（含分片/重组）、Salamander/Gecko obfs、端口跳跃、
  Brutal 固定速率拥塞（丢包补偿，cc=brutal 或 upload 带宽）、
  ECH GREASE/真 ECH（自研 HPKE）、pinSHA256、skip-cert-verify。
  配置行 `hysteria2`（别名 hy2）与
  hysteria2:// hy2:// URI、订阅合并。
- TUIC v5（Rust QUIC，需开关编入）：TLS exporter token 认证、
  TCP Connect、UDP Packet native（datagram）/quic（单向流）
  双模式（含分片/重组）、Dissociate、Heartbeat；reduce-rtt
  启用 0-RTT early data + 会话票据缓存（重放风险自担）。
  配置行 `tuic` 与 tuic:// URI、订阅合并。
- Snell v5（Rust，需开关编入）：v4/v5 同线格式 clean-room
  互操作实现（依据 Surge 公开手册与社区公开协议分析）——
  每方向 16B salt、Argon2id(t=3,m=8KiB,p=1) 派生
  AES-128-GCM、小端计数器 nonce、7B 帧头 + padding swap、
  connect/connect-v2(reuse)/UDP-over-TCP 命令、tunnel/error
  回复；配置行 `snell,host,port,psk=,version=5`（obfs=http/
  obfs-host/obfs-uri/reuse/udp-port）与 snell:// URI、订阅
  合并。v5 QUIC Proxy Mode 未实现（QUIC 走 UDP-over-TCP
  数据报）；reuse 连接池（60s 空闲、每节点 8 条，干净半关闭
  回池）；未与真实 snell-server 互通实测。
- Snell v6：已确认内层密码学/帧头与 v5 相同、无 obfs、
  mode=default/unshaped/unsafe-raw；PSK 派生整形外层
  （salt 打散、header AAD、padding/swap 派生）无公开可复现
  规范，**实验性未实现、连接明确报错**，不以 v5 线格式冒充
  v6。配置面（version=6/mode/obfs 校验）已实现。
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
  转发本机同端口，wg-listen-port 参数接线（服务端模式未完整）；
  underlying-proxy、prefer-ipv6、Keystore 私钥明确报错；
  ICMP 不转发。未与真实 WireGuard
  peer 互通实测（假 peer 状态机 + 双栈回环验证）。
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
  **限制**：身份密钥 App Group 持久化（未配置时自动生成并
  保存）；interactive-login 已接线（AuthURL 经日志/错误信息
  呈现、轮询注册）；allow-peer-access、advertise-routes/
  exit-node、underlying-proxy 未完整/明确报错；magicsock 不完整（无
  birthday probing、UPnP/NAT-PMP、peer relay、路径质量
  评分）；无 Tailnet Lock、本地 ACL 过滤、App Connector、
  Serve/Funnel、SSH、文件传输；非 MagicDNS 域名无隧道
  resolver 时本地解析（可能泄漏）；control-url 用 http
  时 /key 未认证（强烈建议 https，Headscale 请用 https）。
  未与真实 Tailscale/Headscale 服务端互通实测（假控制面
  + 假 DERP 中继 + 假 peer 引擎端到端回环验证）。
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
  subscription-url 拉取。anti-dpi/client-random 以填充头
  近似（非完整规范）；TLS 指纹模拟（tls-profile 非
  boringssl）明确报错；certificate DER 链仅取链首
  做叶子 pin（完整链校验未实现）。未与真实 TrustTunnel
  endpoint 互通实测（假 H2/H3 endpoint 回环验证）。
- VLESS REALITY 完整握手：Rust 自研 TLS 1.3 客户端
  （rust/protocol/src/reality_tls.rs，需 RUST_PROTOCOLS_ENABLED=1）：
  X25519MLKEM768 + X25519 双 key_share、session_id 密封
  （authKey=HKDF(X25519(eph,pbk))）、Ed25519 临时证书
  HMAC-SHA512 校验 + CertificateVerify + Finished、三密码套件
  record 层、KeyUpdate、pbk/sid/spx/fp 接线（fp 为扩展集/顺序
  近似，非 uTLS 逐字节复刻；spx 认证失败时简化 spider 后报错）、
  与 VLESS（含 Vision）TCP+UDP 对接。回环假 REALITY 服务端验证
  （双组×三套件+认证失败）；未与真实 Xray 服务端互通实测。
  不支持 HelloRetryRequest 与 REALITY+gRPC/xHTTP 组合（明确报错）。
- 未知协议参数（未知 security/transport/flow、ss 未知 plugin、
  Hy2/TUIC 未知参数等）连接时明确报错，不静默降级。
- Relay 支持半关闭；上游建连/握手统一 15 秒超时。
- UDP 转发（全协议）：DIRECT / SOCKS5 UDP / SS UDP（含 2022
  会话化）/ Trojan UDP ASSOCIATE / VLESS cmd=2（含 REALITY）/
  VMess cmd=2 / Hysteria2 / TUIC / Snell UDP-over-TCP /
  WireGuard / Tailscale / TrustTunnel（Rust 协议需开关编入）/
  REJECT 分流，五元组会话复用与超时清理；udp-relay=false 明确拒绝。
- underlying-proxy 链式代理：Swift 协议（http/https/socks5/ss/
  trojan/vless/vmess）先经前置节点建连再做本协议握手（深度
  上限防环）；Rust 协议 underlying 明确报错。
- DNS：多服务器转发、DoH（RFC 8484）/DoT/DoQ（RFC 9250，Rust）、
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
  回退本地 CA，导入私钥只存内存）；按 host 签发叶子证书、CONNECT
  命中时 TLS 终止（HTTP/1.1）；DIRECT 与代理节点均可解密
  （代理节点经 SecureTransport 自定义 IO 再加密上行）。
  设置页可导出 CA（.cer 分享 +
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
  在策略页与配置页展示；`$httpAPI` 进程内 LocalAPI 分派 +
  [General] http-api 回环 HTTP 服务（X-Key 鉴权）；
  binary-body-mode Uint8Array body；普通 HTTP 与 MITM 双路径钩子；
  SSID/BSSID/路由器/运营商在 iOS 无公开 API，`$network` 对应字段
  为 null。看门狗从脚本实际执行开始计时（不含排队）。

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
- 验证：host `cargo test --workspace --all-features` 全过
  （共 56：tun2socks 19 + protocol 编解码 10 + Hy2/TUIC
  回环假服务器 3 + 批次 C 15 + 批次 D 9：Noise/DERP/disco/
  STUN/netmap 增量/MagicDNS/出口选路、假控制面注册+map、
  假 DERP 中继引擎端到端 TCP echo、TrustTunnel 帧编解码、
  假 H2 endpoint TCP+UDP+407、假 H3 endpoint TCP；
  沙箱禁止 UDP sendto，QUIC 回环用内存 UDP socket）。
  真实服务端互通与真机内存/电量未实测。

启用：

- 本地 Mac：先 `rustup target add aarch64-apple-ios aarch64-apple-ios-sim x86_64-apple-ios`，
  构建时传 `TUN2SOCKS_ENABLED=1` 和/或 `RUST_PROTOCOLS_ENABLED=1`
  （project.yml 开关同时控制 cargo features、Swift 条件与链接）。
  已编译进内核时可用 `[General] tun2socks = false` 运行时关闭。
- GitHub Actions：手动触发 workflow 并勾选对应开关
  （workflow 侧支持以仓库现状为准）。

## 未实现 / 限制

- **真机未验证**：以上均为 CI 编译 + 单元测试 + 内核 host 测试结论；
  隧道实际转发、MITM 信任链、扩展内存等需真机实测。
- **协议缺口**：Snell v6 整形外层（未确认明确报错）、Snell v5
  QUIC Proxy Mode（无公开规范）、ss 多用户 iPSK、v2ray-plugin
  等非 obfs 插件、VMess alterId != 0、gRPC multiMode/压缩、
  Rust 协议 underlying-proxy、完整 jq、WebView 脚本引擎、
  h2/QUIC MITM 均未实现，配置中出现会明确报错，不静默降级。
- Vision/Hysteria2/TUIC/Snell/WireGuard/Tailscale/TrustTunnel 需
  `RUST_PROTOCOLS_ENABLED=1` 构建才可连接（默认关）；未与真实
  Xray/Hysteria2/TUIC/snell-server/WireGuard peer/
  Tailscale/Headscale/TrustTunnel endpoint 互通实测。
  Tailscale 为客户端子集，限制见「已实现」对应条目。
- HTTP(S) 上游节点无 UDP；IP 分片不重组；ICMP 仅 TrustTunnel
  echo 框架，其余不转发。
- 原生 IPv6 默认绕过隧道（已知泄漏面）；`[General] ipv6 = true`
  启用 v6 默认路由防泄漏（v6 UDP/DNS 中继、v6 TCP 丢弃回退 IPv4，
  纯 v6 目标不可达），默认关。
- 测速可选 TCP 握手或经代理 HTTP；HTTP 模式 https 测试地址经代理
  无法测速（无公开 API 在代理流上叠 TLS），请用 http 地址。
- DNS 上游不经代理节点；Fake-IP 模式下 IP-CIDR 规则对被假 IP
  域名不生效；GEOIP 库 mmap 按需分页，City 级大库亦可安全使用。
- MITM 仅 HTTP/1.1，h2/QUIC 不解密，证书固定 App 仍拒绝；
  代理节点再加密用已弃用的 SecureTransport，未真机验证；
- ca-p12 导入未经真机验证，失败自动回退本地 CA 并记日志。
- 脚本：JS 死循环无法强制杀死（看门狗只放行调用方，且排队脚本会
  等待，来源需可信）；非 binary 模式 body 仅 UTF-8；
  `$httpClient` 直连不经规则；cron 后台不保证准点；普通 HTTP
  响应脚本缓冲时 keep-alive 受限；smart 组为延迟加权近似、
  subnet 的 SSID 类条件需真机权限验证；Body Rewrite jq 为子集。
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

1. 系统测试：CI 默认 + 双开关修绿、真实服务端互通
   （Xray REALITY、snell-server、Hy2/TUIC、WireGuard peer、
   Headscale、TrustTunnel endpoint、DoT/DoQ 公共解析器）。
2. 真机实测（内存/电量/弱网）→ Rust 内核默认启用评估。
3. Snell v6（待公开规范）、HTTP/2 MITM、Tailscale 完整
   magicsock、smart 组算法；Swift 核心模块逐个迁 Rust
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
