# 架构定版：Rust 核心 + Swift 薄壳

更新：2026-12-17（批次 B 定版，批次 C Snell/WireGuard、批次 D Tailscale 子集/TrustTunnel 落地同步）。

## 划分

**Rust 核心**（单一 workspace `rust/`、最终只链接一个静态库
`liborbit_rust.a` 进 Tunnel Extension）：全部协议、tun2socks、
规则引擎、配置解析、DNS/Fake-IP、GEOIP、重写、流量统计等可移植
逻辑逐步迁入。统一 rustls + quinn 一套 TLS/QUIC 栈，统一 FFI
事件模型，控制扩展内存与体积。

**Swift 薄壳**：SwiftUI 液态玻璃 UI、PacketTunnelProvider /
NetworkExtension 入口、Keychain / 证书信任、JavaScriptCore、
通知 / Widget / On Demand。这部分无法全 Rust：NE 扩展入口类与
SwiftUI 必须 Swift/ObjC，Rust 经 C FFI 被 Swift 调用。

迁移分阶段、不要大爆炸重写：

1. 先 CI 修绿（当前 CI 基础设施故障，见 README）；
2. 新协议全 Rust（批次 B 已按此落地：Vision/Hysteria2/TUIC
   实现在 Rust，Swift 只做配置面与 ByteStream 包装）；
3. 逐个迁 Swift 核心模块：每迁一个，Rust 版与 Swift 版测试
   等价 + CI 全绿，旧实现保留到 Rust 版验证后才删除。
   批次 A 已验证的 Swift 协议（SS2022/VMess/Trojan/VLESS gRPC）
   不为全 Rust 立即重写，排入逐个迁移队列。

## Rust workspace 结构

```
rust/
  Cargo.toml          workspace：一份 Cargo.lock、统一依赖版本、
                      统一 release profile
  tun2socks/          smoltcp TCP TUN 内核（rlib，feature tun2socks）
  protocol/           新协议（rlib，feature protocols）：
                      Vision padding、REALITY 完整握手、
                      Hysteria2/TUIC QUIC、Snell v5、WireGuard、
                      Tailscale 子集、TrustTunnel、统一 FFI
  ffi/                门面 crate：唯一 staticlib liborbit_rust.a，
                      按 feature 组装上面两部分
    include/orbit_rust.h   FFI 头（Swift 以 @_silgen_name 声明）
```

冲突规避：

- **单静态库**：tun2socks 与 protocol 都是 rlib，由 ffi 门面
  按 feature 拉入同一 `.a`，不每协议一个 `.a`，避免体积叠加
  与符号冲突（各 crate 只导出带前缀的 FFI 符号：
  `tun2socks_*` / `sc_proto_*` / `sc_vision_*`）。
- **单 TLS/QUIC 栈**：rustls（ring 后端）+ quinn + h3；
  HTTP/2 用 h2 crate、tokio 桥接用 tokio-rustls（同一
  rustls，非第二套 TLS）。
  ring 选型理由是 iOS 交叉编译简单；代价是无 ML-KEM 后量子
  混合密钥交换（rustls 已标记 ring provider deprecated，
  后续评估 aws-lc-rs 的 iOS 构建可行性）。REALITY 自研
  TLS 1.3 客户端在 protocol crate（reality_tls.rs：双
  key_share 含 ML-KEM-768、密钥调度、record 层、Ed25519
  证书 HMAC 校验），与 rustls 并存但不共享状态；仅 REALITY
  连接走自研栈，其余 TLS 仍 rustls 一套。
- **单异步运行时**：protocol 的 Manager 持有一个 tokio
  runtime（2 个 worker 线程）。tun2socks 内核无运行时
  （同步事件回调模型），两者不叠加多套 runtime。2 线程取向：
  扩展内存上限下避免按核数开线程，QUIC 任务以 I/O 等待为主；
  每连接状态为流缓冲 + 队列（发送队列 64 块有界），
  QUIC 连接按节点缓存复用、空闲 120 秒回收。
- **统一 FFI 事件模型**：所有新协议共用 conn_id 注册 +
  单一事件回调（Connected/Data/UdpData/Closed/Error/
  Writable 背压），与 Tun2SocksBridge 的回调模式一致，
  不每协议一套回调签名。Vision 是同步变换，单独句柄
  encode/decode。所有 FFI 入口 catch_unwind。
- **体积/内存 profile**（workspace `Cargo.toml`）：
  `opt-level=s`、fat LTO、`codegen-units=1`、strip symbols。
  `panic=unwind` 保留（FFI catch_unwind 兜底；panic=abort
  会让任何 panic 杀死扩展进程，体积收益不抵风险）。
  host 实测静态库 archive 体积：protocols+tun2socks 约
  58 MB、仅 protocols 约 57 MB、仅 tun2socks 约 24 MB
  （archive 含 std 与全部依赖对象，≠ 最终链接二进制增量；
  链接时 dead-strip 后显著更小，真实增量待 CI/真机链接后测）。
  因此 Rust 协议库开关默认开（`RUST_PROTOCOLS_ENABLED=1`，
  默认构建即编入并链接 Tunnel）、tun2socks 内核开关默认关
  （`TUN2SOCKS_ENABLED=0`）；显式传 0 可关协议库。

## 模块归属与迁移进度

| 模块 | 当前归属 | 状态 |
| --- | --- | --- |
| tun2socks TCP TUN 内核 | Rust | 已 Rust（开关默认关） |
| XTLS Vision padding | Rust | 已 Rust（批次 B，协议开关默认开） |
| REALITY 完整握手 | Rust | 已 Rust（自研 TLS 1.3，协议开关默认开；回环假服务端验证） |
| Hysteria2 / TUIC v5 | Rust | 已 Rust（批次 B，协议开关默认开） |
| Snell v5（v4 同线格式） | Rust | 已 Rust（批次 C，协议开关默认开） |
| Snell v6 | Rust 配置面 | 外层整形未确认，连接明确报错（见 snell.rs） |
| WireGuard | Rust | 已 Rust（批次 C，协议开关默认开；smoltcp 客户端栈） |
| Tailscale 客户端子集 | Rust | 已 Rust 子集（批次 D，协议开关默认开；控制面/DERP/disco/STUN/MagicDNS，限制见 README） |
| TrustTunnel | Rust | 已 Rust（协议开关默认开；H2 优先/H3、TCP/UDP/ICMP echo 框架、多 endpoint/subscription） |
| DoQ（RFC 9250） | Rust | 已 Rust（doq.rs，FFI orbit_doq_query，协议开关默认开） |
| Trojan/VLESS/VMess UDP | Swift/Rust | Trojan UDP ASSOCIATE、VLESS cmd=2、VMess cmd=2 Swift；REALITY UDP Rust |
| MITM 代理节点再加密 | Swift | SecureTransport 自定义 IO（TLSClientStream） |
| LocalAPI / $httpAPI | Swift | 进程内分派 + 回环 HTTP 服务 |
| 模块开关/更新、Widget、App Intents | Swift | 平台保留 |
| SS2022 / VMess / Trojan / VLESS gRPC | Swift | 已验证保留，待逐个迁移 |
| SS AEAD / SOCKS5 / HTTP(S) 上游 | Swift | 待迁移 |
| 配置解析 SurgeParser / NodeURI | Swift | 待迁移（新协议配置面先行 Swift） |
| 规则引擎 RuleEngine | Swift | 待迁移 |
| DNS / Fake-IP / GEOIP | Swift | 待迁移 |
| 重写 / Map Local | Swift | 待迁移 |
| 流量统计 TrafficLog | Swift | 待迁移 |
| MITM（CA/叶子证书/TLS 终止） | Swift | 证书/Keychain 强耦合，保留 Swift 评估 |
| 脚本引擎 JavaScriptCore | Swift | 平台保留（JavaScriptCore 必须 Swift 调用） |
| SwiftUI 五页 / 液态玻璃 | Swift | 平台保留 |
| PacketTunnelProvider / NE / On Demand | Swift | 平台保留 |
| 通知 / Widget | Swift | 平台保留 |

## 批次 B 落地说明

- Vision：padding 编解码在 Rust（`vision.rs`，向量/分片/
  回环测试）；Swift VLESS 只做 addon 头与 ByteStream 包装
  （紧耦合取舍：VLESS 本体仍 Swift，Vision 变换不重复实现）。
- REALITY：参数校验 Swift + 完整握手 Rust 自研 TLS 1.3
  （reality_tls.rs），连接经统一 FFI 事件模型走 Rust。
- Hysteria2：HTTP/3 认证（h3 crate）、TCP stream、UDP
  datagram 分片/重组、Salamander/Gecko obfs（自定义
  AsyncUdpSocket 包裹 quinn）、端口跳跃、Brutal 固定速率
  拥塞（quinn Controller 自研，丢包补偿）、ECH GREASE/真 ECH
  （自研 HPKE RFC 9180）、pinSHA256。
- TUIC v5：exporter token 认证、Connect、Packet
  native（datagram）/quic（单向流）双模式、分片/重组、
  Dissociate、Heartbeat。reduce-rtt 启用 0-RTT early data
  + 会话票据缓存。
- 回环测试：沙箱禁止 UDP sendto，测试用内存 UDP socket 对
  跑完整 QUIC/TLS/协议握手（假服务器按公开规范脚本化）；
  真实服务端互通与真机均未验证。

## 批次 C 落地说明

- Snell v5：clean-room 互操作（Surge 公开手册 + 社区公开
  协议分析），Argon2id/AES-128-GCM 帧、padding swap、
  connect/connect-v2/UDP-over-TCP、obfs=http、reuse 连接池
  （60s 空闲/每节点 8 条）；Swift 只做配置行/URI/订阅薄壳。
  QUIC Proxy Mode 无公开规范未实现（README 注明）。v6 已确认内层不变与 mode 配置面，
  PSK 派生整形外层无公开可复现规范，连接明确报错。
- WireGuard：Noise IKpsk2/cookie/rekey/keepalive/
  allowed-ips 全 Rust；TCP/UDP 经 smoltcp 客户端栈（与
  tun2socks 内核同 smoltcp 版本、同一静态库，方向相反：
  内核 any_ip 终结入站，WG 栈 self-ip 主动 connect）。
  引擎单 tokio 任务（与 QUIC 共用 Manager 唯一 runtime），
  按节点配置缓存会话/栈。域名优先隧道内 dns-server 解析。
- 新增依赖 argon2、chacha20poly1305（MIT OR Apache-2.0），
  smoltcp 增加 socket-udp feature；仍单一 workspace/
  Cargo.lock/静态库，协议开关默认开。

## 批次 D 落地说明

- Tailscale 子集：控制面 ts2021（Noise IK、early payload、
  h2-over-Noise register/map 流）、netmap 增量、DERP 中继、
  disco/STUN 直连尝试、MagicDNS、出口节点/子网路由全 Rust
  （`tailscale.rs`）；数据面复用批次 C WireGuard PeerCrypto
  与 smoltcp WgStack，不重复实现。引擎单 tokio 任务（与
  QUIC 共用 Manager 唯一 runtime），按节点配置缓存。
  Swift 只做 [Tailscale] 段/内联/URI/订阅配置面。
  身份密钥 App Group 持久化、interactive-login AuthURL
  轮询注册已接线；allow-peer-access/advertise-*/完整
  magicsock 未完整并标注。
- TrustTunnel：按 AdGuard 开源 PROTOCOL.md/DEEP_LINK.md
  （Apache-2.0）自研（`trusttunnel.rs`）；H2 CONNECT 优先、
  H3 可选（复用 quinn/h3），会话按节点缓存复用、_check
  探测、_udp2 多路复用、_icmp echo 转发框架、多 endpoint
  故障转移与 subscription-url 拉取；tt:// TLV 深链解析在
  Swift 配置面。anti-dpi/client-random 以填充头近似，
  TLS 指纹模拟明确报错。
- 新增依赖 h2（MIT）、tokio-rustls（MIT OR Apache-2.0）、
  xsalsa20poly1305/salsa20（MIT OR Apache-2.0，DERP/disco
  NaCl box）；仍单一 workspace/Cargo.lock/静态库/运行时/
  FFI 事件模型，协议开关默认开。FFI ABI 无变化（config JSON
  protocol 字段扩值）。
- 回环测试：假控制面（ts2021+early payload+h2 register/
  map）+ 假 DERP 中继 + 假 peer 引擎端到端；TrustTunnel
  假 H2 endpoint（TCP/UDP/407）与假 H3 endpoint（内存
  UDP）。真实 Tailscale/Headscale/TrustTunnel 服务端互通
  与真机均未验证。
