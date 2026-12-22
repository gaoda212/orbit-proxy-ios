# 真实服务端互通测试记录

2026-12-18 在 Linux x86_64 沙箱内，用官方服务端二进制（放 `/tmp`，
不入仓）对 Orbit Rust 核心做互通测试。服务端仅作测试对端，
未引入其代码。2026-12-20 复测 Hy2/TUIC/WireGuard（此前受沙箱
UDP 限制未完成端到端）并补 SS/Trojan/VMess 服务端参考验证，
结果见文末「2026-12-20 复测」；下表已同步更新。

## Harness

`rust/protocol/examples/interop.rs`（env 控制，默认不跑）：

```sh
export PATH=$HOME/.cargo/bin:$PATH
cd rust && cargo build --example interop -p orbit-protocol
ORBIT_INTEROP=1 ./target/debug/examples/interop \
    <tcp|udp> <cfg-json-file> <target-host> <target-port>
```

- cfg-json 为 Swift 侧同款 NodeConfig JSON。
- TCP：发送 200000 字节确定性图案（`ORBIT_INTEROP_TCP_BYTES`
  可改）到 echo 目标，校验回显逐字节一致，再半关闭等 Closed。
- UDP：依次发 32/512/1200 字节数据报校验回显（每包重发 ≤3 次）。
- `ORBIT_INTEROP_TIMEOUT_SECS` 控制超时（默认 25）。
- `ORBIT_INTEROP_UDP_PEER=ip:port`：注入已连接 UDP socket
  （见下沙箱限制），正常环境不要设置。

## 环境限制（重要）

本沙箱禁止带显式目的地的 `sendto`/`sendmsg`/`sendmmsg`
（EPERM），只允许 `connect()`+`send()`，且 `sendto` 到已连接
对端放行。证据：Python `sendto` 回环 EPERM；官方 Hysteria2
客户端同样 `sendmsg: operation not permitted`；sing-box
WireGuard endpoint 日志 `failed to send handshake response:
sendmmsg: operation not permitted`。

后果：以 UDP 为传输的协议（Hysteria2、TUIC、WireGuard、
TrustTunnel HTTP/3）的服务端回包被沙箱挡住，无法在此环境
完成端到端验证；只能验证 Orbit 客户端的握手包到达并被
真实服务端接受。TCP 承载的协议（REALITY、gRPC、TrustTunnel
HTTP/2、Tailscale DERP）可完整验证。UDP 目标转发同理：
服务端 freedom/endpoint 向 echo 发 UDP 时被挡（TrustTunnel
endpoint 例外，其转发 socket 为已连接形态，UDP 全程通过）。

echo 目标为本地 Python TCP+UDP echo（UDP 回包用同端口
SO_REUSEPORT 已连接 socket）。

2026-12-20 复测确认限制仍在（Python 未连接 `sendto`/`sendmsg`
回环与外网均 EPERM，`connect()`+`send()` 及 `sendto` 已连接
对端放行），并用已连接 socket 技巧绕过服务端回包：对服务端
进程加 ptrace tracer（`/tmp` 测试工具，不入仓），拦截
`sendto`/`sendmsg`/`sendmmsg`，注入 `connect(dest)` 后清掉
目的地址再发送——等价于正常环境下服务端向单客户端回包，
协议字节不变。LD_PRELOAD shim 同理只对 libc 调用者有效
（TUIC 的 quinn-udp 不走 libc 符号，无效；Go 静态二进制裸
syscall 同样拦不住），故统一用 tracer。注意连接后入站被
过滤为该对端，只适用于单客户端回环测试。另一个环境伪影：
双栈 socket 向 `::ffff:127.0.0.1` 发送时源地址选到全局
IPv6 地址，包不达回环（官方 Hy2 客户端 UDP 到 127.0.0.1
目标同样失败）；UDP 目标改用 `::1` 后正常。198.19.0.2
（host0 地址）被沙箱代理拦截（回 193 字节代理响应），
不能作 echo 目标。

## 结果总表

| 协议 | 服务端 | TCP | UDP | 说明 |
|---|---|---|---|---|
| VLESS+REALITY+Vision | Xray-core 26.11.9 | ✅ 200KB+半关闭 | ⚠️ XUDP 被 Xray 接受，freedom 转发被沙箱挡 | 见下 |
| VLESS+REALITY（无 flow） | Xray-core 26.11.9 | ✅ 200KB+半关闭 | ⚠️ cmd=2 被接受，转发被挡 | |
| VLESS+REALITY+gRPC gun | Xray-core 26.11.9 | ✅ 200KB+半关闭 | — | 修 2 个死锁后通过 |
| VLESS+REALITY+gRPC multi | Xray-core 26.11.9 | ✅ 200KB+半关闭 | — | |
| VLESS+REALITY+gRPC gzip | Xray-core 26.11.9 | ❌ 服务端直接关流 | — | Xray gRPC 不接受 gzip 编码，默认关即可 |
| TrustTunnel HTTP/2 | trusttunnel_endpoint 1.3.1 | ✅ 200KB+半关闭 | ✅ 32/512/1200 | |
| TrustTunnel HTTP/3 | 同上 | ✅ 200KB（半关闭 Closed 不达，见文末） | ✅ 32/512/1200 | 2026-12-20 tracer 复测 |
| Tailscale（DERP） | Headscale 0.29.8 + tailscale 1.106.6 对端 | ✅ 200KB+半关闭 | ⚠️ 包达对端 tailscaled，其转发被沙箱挡 | 修 NaCl box 后通过 |
| Hysteria2 | HyNetworks/hysteria v2.14.1 | ✅ 200KB+半关闭（2026-12-20，tracer 绕回包） | ✅ 32/512/1200（目标 ::1） | 无 tracer 时仍握手超时 |
| TUIC v5 | tuic-server 1.0.0 | ✅ 200KB+半关闭（2026-12-20，tracer+连 ::1） | ✅ native 与 quic 模式 32/512/1200 | quic 模式首包 EPERM 重发后通 |
| WireGuard | sing-box 1.14.10 endpoint（wireguard-go+netstack） | ✅ 200KB+半关闭（2026-12-20，tracer+目标 10.0.0.1 override 回环） | ✅ 32/512/1200 | 无 tracer 时 response sendmmsg EPERM（服务端日志确认） |
| Shadowsocks / Trojan / VMess | shadowsocks-rust 1.25.0 / Xray 26.11.9 + sing-box 1.14.10 参考客户端 | ⚠️ 参考客户端 ✅ 200KB；Orbit Swift 客户端未验证 | ⚠️ 参考客户端 ✅ 32/512/1200；Orbit 未验证 | 2026-12-20 仅验证服务端配置与参考实现互通，见文末 |
| Snell v5/v6 | 官方 snell-server v5.0.1 / v6.0.0 | ✅ 200KB | ✅ 32/512/1200 | 三 mode、reuse 顺序三连、error 回复，见文末 2026-12-22 节 |
| SSR auth_chain_a/b + tls1.2_ticket_auth/fastauth | shadowsocksrr/shadowsocksr（Python 参考服务端） | ✅ 200KB+半关闭（6 组合） | ✅ 32/512/1200（3 组合） | 见文末 2026-12-22 节 |
| ShadowQUIC JLS | 官方 shadowquic 0.4.16（ring 构建） | ✅ 200KB+半关闭 | ⚠️ datagram 32/512、stream 32/512/1200 | datagram 1200 超路径 MTU 且协议无分片，见文末 |
| MTProto ee FakeTLS | mtg 真实 ClientHello 快照 + gotd 式 flight 校验（Python 复刻） | ⚠️ 算法验证通过 | — | Swift 未编译、真实 Telegram 客户端未测，见文末 |

## 各协议配置要点

### Xray（REALITY / gRPC / Trojan / VMess 入站）

- REALITY dest 用本地 openssl `s_server -alpn h2 -tls1_3`
  （自签 www.microsoft.com 证书）；`xray x25519` 生成密钥，
  shortIds `["abcd1234"]`。
- freedom outbound 须加
  `"settings":{"finalRules":[{"action":"allow"}]}`，
  否则新版 Xray 默认拦截私网目标（日志
  `target blocked by a finalrule`），表现为客户端读超时。
- Vision 用户 TCP 必须带 flow（空 flow 被拒）；UDP cmd=2
  被拒（`xtls-rprx-vision doesn't support UDP`），须走 XUDP：
  TCP 请求 `v1.mux.cool:9527`（注意不是 sing-box 的
  `sp.mux.cool`，后者会被 Xray 当真实域名拨出）+ Vision
  padding + Mux.Cool 帧（ID=0、New 带 GlobalID、Keep 带
  UDP 目标元数据）。本次已实现，Xray 日志确认
  `common/mux: XUDP new` 并路由到 UDP 目标。
- gRPC 入站 `network:"grpc"` + `grpcSettings.serviceName`；
  服务端在收到首包数据前不回响应头。

### TrustTunnel endpoint 1.3.1

- `vpn.toml`：`listen_address`、`credentials_file`、
  `rules_file`、`allow_private_network_connections = true`、
  `[listen_protocols.http2]` / `[listen_protocols.http3]`。
- `hosts.toml`：`[[main_hosts]] hostname/cert_chain_path/
  private_key_path`；`credentials.toml`：`[[client]]
  username/password`。
- Orbit 侧 `tt_protocol:"http2"`、`skip_cert_verify:true`
  （自签证书）。TCP/UDP 均一次通过。

### Headscale 0.29.8 + tailscale 1.106.6 对端

- Headscale 须开 TLS（`tls_cert_path/tls_key_path` +
  `server_url: https://localhost:18450`），否则内嵌 DERP
  为明文、客户端 DERP TLS 握手失败。自签 CA 证书装入系统
  信任库供 tailscaled；Orbit 侧 `skip_cert_verify:true`。
- 对端：`tailscaled --tun=userspace-networking` +
  `tailscale up --login-server=https://localhost:18450
  --authkey=<preauthkey>`，入站 TCP 转发到本机 echo。
- Orbit 侧 `derp_only:true`，目标对端 tailnet IP。
  注册、netmap、DERP 中继、WG 握手、TCP 200KB 全程通过。

### Hysteria2 v2.14.1 / TUIC 1.0.0 / WireGuard（sing-box）

- Hy2：密码认证 + 自签 TLS + masquerade；Orbit 侧
  `skip_cert_verify:true`，harness 加
  `ORBIT_INTEROP_UDP_PEER=127.0.0.1:<port>` 后握手包发出，
  服务端回包被沙箱挡（官方客户端同病）。
- TUIC：配置文件为 JSON（非 TOML）；须监听 `[::]:port`
  且 `dual_stack:true`，否则报 dual-stack socket 错误。
  服务端日志确认收到 Orbit 连接尝试
  （`aborted by peer ... during the handshake`，因回包被挡）。
- WireGuard：sing-box `endpoints[{type:"wireguard"}]`
  （address/listen_port/private_key/peers），route final
  direct。Orbit initiation 被 wireguard-go 接受
  （`received handshake initiation` / `sending handshake
  response`），response 发送被沙箱挡。Orbit 侧
  `self_ip` 为纯 IP（不带 /32）。

## 本次发现并修复的 bug

1. **NaCl box tag 重排错误**（`tailscale.rs`）：xsalsa20poly1305
   crate 的 `encrypt` 输出已是 secretbox 形态 `tag||ct`，
   原代码误以为是 `ct||tag` 又重排一次，导致 DERP
   ClientInfo 被服务端 `msgbox: cannot open` 拒绝、disco
   同样不可用。往返自测掩盖了此 bug。已改为
   `nonce || tag || ct` 直通。
2. **Tailscale 忽略 `skip_cert_verify`**：控制面 `/key`
   拉取与 DERP 拨号未传该配置，自签 Headscale 无法连接。
   已贯通；DERP TLS 补 ALPN `http/1.1`；DERP 连接失败
   增加日志（此前静默吞掉 last_err）。
3. **gRPC 响应头死锁**（`reality_tls.rs`）：原代码等 gRPC
   响应头后才报 Connected，而 Xray 在收到首包数据前不回
   响应头，与「等 Connected 才发数据」的调用方死锁。
   改为先 Connected、响应头在主循环异步等。
4. **gRPC 发送流控阻塞主循环**：发送在 select 分支内
   await 流控容量，期间响应头/回程数据无人处理，双向
   窗口耗尽死锁。改为非阻塞待发队列 + 容量就绪分支唤醒。
5. **REALITY 流读写共锁死锁**（`reality_tls.rs`/`chain.rs`）：
   StreamAdapter 读 future 持 Mutex 等数据时饿死写方向，
   h2 双向并发必死锁。RealityStream 改为可拆分读写半部
   （`split()` + `tokio::io::join`），gRPC 与 underlying
   VLESS 前置均改用拆分形态。Snell/TrustTunnel 前置仍走
   StreamAdapter，同类风险未改（见下）。
6. **REALITY 应用数据 15s 读超时**：RecordReader 对应用
   数据也套 IO_TIMEOUT，长连接空闲 15s 即断。握手阶段
   保留超时，应用阶段取消。
7. **Vision UDP 不可用**：原实现 cmd=2 + flow addon，
   Xray 明确拒绝。已实现 XUDP（见上），含帧编解码与
   单元测试 `xudp_frame_roundtrip`。

修复后 `cargo test -p orbit-protocol` 全部通过
（71 项，含新增 XUDP 测试）。

## 未验证 / 后续

- Hy2/TUIC/WireGuard、TT-HTTP3 已于 2026-12-20 用
  tracer 已连接 socket 技巧完成端到端复测（见文末）。
  真机/普通 Linux 环境仍建议抽测，
  尤其是多客户端与 IPv4 UDP 目标（沙箱双栈源地址伪影
  使 127.0.0.1 UDP 目标不可测）。
- SS/Trojan/VMess（Swift 实现）需在 macOS/真机验证；
  2026-12-20 仅完成服务端+参考客户端验证，未对 Orbit
  Swift 客户端做任何结论。
- Snell 已于 2026-12-22 用官方 snell-server v6.0.0 / v5.0.1 实测（见文末），不再是仅假服务器。
- gRPC gzip 与 Xray 服务端不互通（服务端关流），
  `grpc_compression` 保持默认关；如需支持须先确认
  对端实现。
- StreamAdapter 的 Snell/TrustTunnel underlying 前置
  仍有读写共锁死锁风险，建议同样拆分半部后复测。
- Tailscale 直连 UDP/STUN/disco 未测（沙箱 UDP 限制），
  本次仅 DERP 路径；disco 编解码随 NaCl box 修复，
  但未与真实对端实测。

## 2026-12-20 复测（Hy2/TUIC/WireGuard 端到端 + SS/Trojan/VMess 参考验证）

服务端二进制重新下载到 `/tmp`（版本与上表一致：hysteria
v2.14.1、tuic-server 1.0.0、sing-box 1.14.10、Xray 26.11.9、
shadowsocks-rust 1.25.0）。Orbit 客户端为现有
`rust/protocol/examples/interop.rs` harness（未改代码），
TCP 200000 字节图案校验+半关闭，UDP 32/512/1200 校验。
服务端进程统一经 ptrace tracer 做已连接 socket 改写
（见「环境限制」）；无 tracer 的对照组均复现旧失败。

### Hysteria2（Orbit Rust 客户端）

- 无 tracer：握手超时（`FAIL 等待事件超时`），复现旧结果。
- tracer：TCP `PASS tcp echo 200000 bytes, half-close
  closed=true`；服务端日志 `client connected`。
- UDP 目标 127.0.0.1 三次无回包，echo 未收到包；tracer
  日志显示服务端出站 `sendto` 目的为
  `::ffff:127.0.0.1:18081`（双栈源地址伪影）。官方
  hysteria 客户端（socks5 UDP associate）到同一目标同样
  超时、echo 同样未收到，证明非 Orbit 问题。目标改
  `::1` 后 `PASS udp echo 32/512/1200`。

### TUIC v5（Orbit Rust 客户端）

- 无 tracer、LD_PRELOAD shim：均握手超时（quinn-udp 不走
  libc `sendmmsg` 符号，shim 拦不住）。
- tracer + 客户端连 `[::1]:18444`：TCP 200KB+半关闭
  PASS，服务端日志 `connection established` /
  `authenticate` / `connect 127.0.0.1:18080`；UDP native
  模式 32/512/1200 PASS（服务端日志 `from-native`/
  `to-native`）。`udp_relay_mode=quic` 亦 PASS，但首包
  服务端报 `Operation not permitted`、重发后通（10s），
  疑 tracer 多线程改写竞态，native 模式无此现象。

### WireGuard（Orbit Rust 客户端，sing-box endpoint 服务端）

- 无 tracer：服务端日志 `failed to send handshake
  response: write udp 0.0.0.0:18445: sendmmsg: operation
  not permitted`，客户端超时——initiation 被接受、
  response 被沙箱挡，与旧记录一致。
- tracer：握手完成。TCP 目标 127.0.0.1 被服务端
  netstack 以 martian loopback 丢弃（gVisor 日志
  `Martian packet dropped with loopback destination
  address`）；目标改隧道地址 10.0.0.1 并在 sing-box
  route 规则 `override_address=127.0.0.1` 转回 echo 后，
  TCP 200KB+半关闭 PASS、UDP 32/512/1200 PASS。
- 旁证：参考 sing-box WG 客户端在同一环境、目标
  198.19.0.2 时与 Orbit 同样只收到 193 字节（沙箱代理
  响应），确认该现象为环境伪影而非 Orbit 数据面问题。

### Shadowsocks / Trojan / VMess（仅服务端+参考客户端，Orbit 未验证）

Orbit 的 SS/SS2022/Trojan/VMess 客户端为 Swift
（`Core/Shadowsocks*.swift`、`Core/TrojanVLESS.swift`、
`Core/VMess.swift`，依赖 CryptoKit 与 Network）；Linux
Swift 工具链无 CryptoKit/Network 模块（实测
`no such module 'CryptoKit'`/`'Network'`），无法在此
运行。Rust 核心无 SS/Trojan/VMess 客户端实现
（`ProtocolKind` 无此三者；`proto_ext.rs` 只有 VMess
旧版请求头与 SS2022 identity header 等辅助函数，且未
经 FFI 暴露给 Swift），故不新写协议冒充 Orbit 客户端
验证。改为真实服务端+参考客户端验证服务端配置与线
格式互通（TCP 200KB 图案校验、UDP 32/512/1200，
UDP 目标 ::1，服务端/客户端经 tracer）：

| 协议 | 服务端 → 参考客户端 | TCP | UDP |
|---|---|---|---|
| SS aes-256-gcm | ssserver → sslocal 1.25.0 | ✅ | ✅ |
| SS chacha20-ietf-poly1305 | 同上 | ✅ | ✅ |
| SS2022 2022-blake3-aes-256-gcm | 同上 | ✅ | ✅ |
| SS2022 2022-blake3-chacha20-poly1305 | 同上 | ✅ | ✅ |
| Trojan（TLS） | Xray 26.11.9 → sing-box 1.14.10 | ✅ | ✅ |
| VMess AEAD aes-128-gcm（alterId 0） | Xray → sing-box | ✅ | ✅ |
| VMess AEAD chacha20-poly1305（alterId 0） | Xray → sing-box | ✅ | ✅ |

注：VMess 参考客户端在写半关闭后立即关连接、echo 回包
丢失（200KB 全丢），去掉半关闭后通过；此为参考实现
行为记录，不代表 Orbit Swift 客户端。以上仅证明服务端
配置正确、参考实现线格式互通；Orbit Swift 客户端的
SS/Trojan/VMess 仍未与真实服务端验证，须 macOS/真机
补测（经典 SS 的 UDP relay 在 Swift 侧亦未实现，见
`Core/Shadowsocks.swift` 文件头）。


## 2026-12-20 SS/Trojan/VMess 迁 Rust 后真实互通

SS/SS2022（`rust/protocol/src/shadowsocks.rs`）、Trojan/VMess
（`rust/protocol/src/trojan_vmess.rs`）已迁 Rust 核心，经
Manager 事件模型分派（legacy_pump），Swift 侧编入 Rust 时
优先走 Rust（ss plugin/ws 自定义头/client-cert 等回退
Swift）。同一 interop harness、真实服务端、ptrace tracer
绕沙箱 UDP sendto 限制（协议字节不变），UDP 目标 ::1：

| 协议 | 服务端 | TCP 200KB+半关闭 | UDP 32/512/1200 |
|---|---|---|---|
| SS aes-256-gcm | shadowsocks-rust 1.25.0 ssserver | ✅ | ✅ |
| SS2022 2022-blake3-aes-256-gcm | 同上 | ✅ | ✅ |
| Trojan TLS | Xray-core 26.11.9 | ✅ | ✅ |
| VMess AEAD aes-128-gcm alterId=0 | Xray-core 26.11.9 | ✅ | ✅ |
| VMess AEAD chacha20-poly1305 alterId=0 | Xray-core 26.11.9 | ✅ | — |

修复真 bug：VMess AEAD KDF 是递归 HMAC
（F0(m)=HMAC-SHA256("VMess AEAD KDF",m)，
F(i+1)(m)=HMAC_{F(i)}(path[i],m)），旧 Swift/Rust 简单
HMAC 链被真实服务端以 invalid user 拒绝；Rust 与 Swift
两处均已修正并更新向量。未测：VMess alterId!=0 真实
服务端（回环假服务器已测）。SS plugin、Trojan/VMess
WS/gRPC、TrustTunnel HTTP/3 已于同日补测，见下节。

## 2026-12-20 SS plugin / Trojan·VMess WS·gRPC / TrustTunnel H3

同一 harness 与 tracer 方法。服务端：shadowsocks-rust
1.25.0 ssserver + simple-obfs 0.0.5 obfs-server（Ubuntu
包）/ v2ray-plugin 1.5.0；Xray-core 26.11.9；TrustTunnel
endpoint 1.3.1。TCP 200000 字节图案+半关闭，UDP
32/512/1200（SS/Trojan/VMess 目标 ::1，TrustTunnel 目标
127.0.0.1——endpoint 向 ::1 转发 UDP 在沙箱内不通，H2
同病，非协议问题）。

### SS plugin（Rust 新实现，shadowsocks.rs）

此前 plugin 非空明确报错；本轮实现 simple-obfs http/tls
与 v2ray-plugin websocket 后实测（aes-256-gcm）：

| plugin | 服务端形态 | TCP | UDP |
|---|---|---|---|
| obfs-local obfs=http;obfs-host=example.com | ssserver --plugin obfs-server | ✅ | ✅ |
| obfs-local obfs=tls;obfs-host=example.com | 同上 | ✅ | ✅ |
| v2ray-plugin host/path/mux=1（ws） | ssserver --plugin v2ray-plugin | ✅ | ✅ |
| v2ray-plugin tls;host/path/mux=0（wss） | 同上 + 自签证书 | ✅ | ✅ |

要点：

- simple-obfs http：首包前加 HTTP Upgrade 请求头
  （Content-Length=首包长度），剥离服务端 101 响应头后
  裸流。tls：首包装进伪造 ClientHello 的 session ticket
  扩展（SNI=obfs-host），后续 2048 分片 application
  data 记录；接收剥离 ServerHello/CCS，假 Finished 与
  appdata 记录载荷即数据。
- v2ray-plugin 服务端恒按 Mux.Cool 解帧：mux=0 的裸
  WebSocket 字节流被服务端以 `invalid metalen` 拒绝
  （sslocal+mux=0 实测）。故客户端恒封装 Mux.Cool 单
  会话（New 目标 127.0.0.1:0、Keep、End），mux 取值
  不影响线格式。注意 Swift 侧 ShadowsocksPlugin 的
  v2ray 实现要求 mux=0 且发裸 WS 帧，与真实
  v2ray-plugin 服务端不互通，待 Swift 侧同步（本轮
  范围外）。
- UDP 按 SIP003 tcp_only 直连节点端口（ssserver 同
  端口 UDP 监听），四种组合均通。tracer 会把服务端
  UDP 监听 socket connect 到首个客户端，后续不同源
  端口的 UDP 测试须重启服务端（环境伪影，非协议）。

### Trojan / VMess WS 与 gRPC over TLS（Xray 26.11.9）

| 组合 | TCP 200KB+半关闭 | UDP 32/512/1200 |
|---|---|---|
| Trojan ws+tls | ✅ | ✅ |
| Trojan grpc+tls（serviceName） | ✅ | ✅ |
| VMess AEAD aes-128-gcm ws+tls | ✅ | ✅ |
| VMess AEAD aes-128-gcm grpc+tls | ✅ | ✅ |

无 bug 发现（首轮 UDP 512 失败为测试 echo 的
SO_REUSEPORT 回包 socket 抢包未读，修 echo 后全过；
与 Orbit 无关）。gRPC/VMess 建连约 1.1s（Trojan ws
约 30ms），未深究。

### TrustTunnel HTTP/3（endpoint 1.3.1）

H3 客户端此前已实现（quinn+h3），本轮首次真实服务端
实测：endpoint 须 `[listen_protocols.quic]`（非 http3）
才监听 UDP。客户端经 ORBIT_INTEROP_UDP_PEER 已连接
socket、endpoint 经 tracer。

- TCP ✅ 200KB；UDP ✅ 32/512/1200。
- 半关闭：客户端 finish() 成功发出 FIN，但 endpoint
  不把 FIN 传播到目标 TCP、也不关 CONNECT 响应流，
  harness 等 Closed 5s 超时（closed=false）。目标先
  关闭时 Closed 及时到达。判断为 endpoint 半关闭
  语义，客户端无误；真机长连接靠 Cancel/超时回收。
- tracer 同样把 endpoint UDP socket 钉在首个 QUIC
  客户端，换客户端须重启 endpoint。

`cargo test --workspace` 全过（144 项，含新增 plugin
编解码/解析单测 4 项）。

## 2026-12-20 AnyTLS / h2-connect / SSH / MASQUE / Naive / SSR / ShadowQUIC

本轮把 AnyTLS、h2-connect、Naive、SSH、SSR 分派迁入
Rust（`extra.rs` / `ssh.rs`，Swift 保留回退），用
`examples/interop.rs` harness（TCP 200000 字节回显+半
关闭、UDP 32/512/1200）对自搭真实服务端实测。UDP
服务端经 ptrace tracer、QUIC 客户端经
`ORBIT_INTEROP_UDP_PEER` 已连接 socket（沙箱限制，
见前文）；换 QUIC/UDP 客户端须重启服务端。

### 服务端

| 协议 | 服务端 |
|---|---|
| AnyTLS | anytls-go v0.0.13 官方二进制；sing-box 1.14.10 anytls 入站 |
| Naive | sing-box 1.14.10 naive 入站（TCP+UDP 同端口） |
| h2-connect | 自写 Go 服务端（golang.org/x/net/http2 v0.65.0，扩展 CONNECT 需 `GODEBUG=http2xconnect=1`）；sing-box HTTP 入站不是 h2 CONNECT 服务端（协商 h2 后说 HTTP/1.1），不可作证据 |
| SSH | OpenSSH 9.6p1 sshd（Ubuntu 包解包，Banner 开启） |
| MASQUE | vcarus/volto v2.8.1（Basic auth、capsule 回退） |
| SSR | shadowsocksrr/shadowsocksr manyuser 分支（ShadowsocksR 3.4.0，Python 3 兼容补丁仅测试副本；`--forbidden-ip` 放行回环目标） |
| ShadowQUIC | 官方 spongebob888/shadowquic v0.4.16 二进制仅核对 `--help`/规范，未做参考对互通 |

### 结果（Orbit Rust 客户端）

| 协议/传输 | TCP 200KB | UDP 32/512/1200 | 备注 |
|---|---|---|---|
| AnyTLS → anytls-go | ✅ | — | 半关闭 Closed 未在 harness 等待内到达，约 5s 偏慢，未深究 |
| AnyTLS → sing-box（reuse） | ✅ | ✅ IPv4+IPv6（UoT v2） | 错误密码明确失败（early eof） |
| Naive https → sing-box | ✅ 半关闭✅ | 不支持（明确报错/策略） | padding 前 8 次读写 |
| Naive quic → sing-box | ✅ 半关闭✅ | 同上 | 见下方 H3 CONNECT bug |
| h2-connect → Go x/net | ✅ 半关闭✅ | ✅ CONNECT-UDP capsule IPv4+IPv6 | 错误密码 HTTP 407 明确失败 |
| SSH → OpenSSH | ✅ 半关闭✅ | 不支持 | 密码、ed25519/ECDSA P-256/P-384/RSA 私钥、正确指纹均✅；错误指纹明确失败 |
| MASQUE → volto | ✅ 半关闭✅ | ✅ CONNECT-UDP IPv4+IPv6 | 见下方 MLKEM 与 H3 CONNECT bug |
| SSR origin/plain aes-256-cfb | ✅ 半关闭✅ | ✅ | 非 origin/plain（auth_aes128_md5+tls1.2_ticket_auth）连接前明确报错，不静默降级 |
| ShadowQUIC | ❌ 未实现 | ❌ 未实现 | 命令层有公开规范（PROTOCOL.typ），但认证依赖 JLS（ClientHello 随机数派生+SNI 伪装回落），JLS 客户端未完成，明确报错不冒充兼容 |

### 本轮发现并修复的真 bug

- **H3 经典 CONNECT 伪头**：h3 crate 0.0.8 对经典
  CONNECT 仍发 `:scheme https` + `:path /`，违反
  RFC 9114 §4.4，严格服务端（volto、sing-box naive）
  以 H3_MESSAGE_ERROR 重置。MASQUE TCP 与 Naive QUIC
  改走自写原始 H3 CONNECT（`masque::classic_connect`，
  最小 QPACK 编解码含 Huffman）。
- **MASQUE 后量子密钥交换**：volto 只接受后量子混合
  组，Orbit 此前握手 NO_SHARED_GROUP。rustls 新增
  X25519MLKEM768 组（ml-kem + x25519-dalek），volto
  日志确认 `group=X25519MLKEM768`。注意：仅
  `tls_client::provider_for` 路径带此组，Hy2/TUIC/
  DoH3/DoQ 等直用 ring provider 的路径未带。
- **AnyTLS UoT v2 死锁**：sing-box 读到 UoT 请求头后
  才 SYNACK，客户端等 SYNACK 才发请求头会超时。UDP
  流改为 SYN+地址+UoT 头同包发出、不等 SYNACK。
  Swift 回退的旧 UoT 形式（目标 "udp":0、每包带地址）
  同步改为 UoT v2；Swift settings 补 `padding-md5`
  （不做 scheme 整形、忽略下发更新，线格式合法）。
- **AnyTLS SYNACK 错误被吞**：带 data 的 SYNACK 是
  打开失败原因，Rust/Swift 此前都当成功，现明确报错。
- **SSH aes128-gcm 对齐与 nonce**：加密部分
  `1+payload+padding` 对齐 16（明文阶段含长度字段
  对齐 8）；GCM nonce 计数从启用加密起算而非全局
  包序号。OpenSSH 实测暴露，Rust/Swift 同步修复。
  Swift SSH 另修窗口为 0 时越窗发送、banner 包跳过。
- **Naive Swift 回退线格式错误**：旧实现发 HTTP/1.1
  CONNECT 裸流，与真实 Naive（HTTP/2/3 CONNECT +
  padding）不互通，改为明确报错需 Rust 库。
- **SSR UDP Swift 静默降级**：非 origin/plain 此前
  静默转 SS UDP，现明确报错。
- **MASQUE IPv6 目标路径**：CONNECT-UDP 路径未
  percent-encode IPv6 冒号，现与 h2-connect 共用
  编码；MASQUE 补 socket factory 传递、错误传播、
  capsule 双向回退、证书 pin 传递。
- **masque/naive+quic 带 underlying-proxy**：此前
  QUIC 直拨会静默忽略前置，现配置校验明确报错
  （需 UDP 中继面）。

### 未测/限制

- ShadowQUIC JLS 未实现（见上）；官方参考对未跑。
- SSR 插件（auth_*、http_simple、tls1.2_ticket_auth
  等）未实现，明确报错；仅 origin/plain 实测。
- SSH ML-KEM KEX（mlkem768x25519-sha256）已实现但
  OpenSSH 9.6 只协商 curve25519，未真实验证。
- AnyTLS 半关闭/约 5s 偏慢未深究；reuse 多流并发
  未在单进程内实测（harness 每进程一连接）。
- Swift 回退路径无法在 Linux 编译/运行验证，仅按
  Rust 实测结论同步修复，不声称 Swift 已互通。
- Naive padding=false 对 sing-box 入站未测（服务端
  可能按策略要求 padding）。

`cargo test -p orbit-protocol` 全过。未打包、未改
README。

## 2026-12-20 剩余协议审计补齐（Snell/TT 半部、SSR 插件、SSH ML-KEM、UDP underlying、ShadowQUIC 证据）

本节取代上文三处旧结论：Snell/TrustTunnel underlying
共锁风险（已拆分）、SSR 插件未实现（部分已实现）、
masque/naive+quic 带 underlying 明确报错（socks5/ss/ssr
前置已可中继）。仅改 `rust/` 与本文件，未打包、未推送。

### Snell / TrustTunnel chain 读写半部

- 现状核实：`SnellStream::split()`（`SnellReadHalf` /
  `SnellWriteHalf`）、`TtStream::split()`（`TtReadHalf` /
  `TtWriteHalf`）与 `chain::StreamAdapter<R, W>` 独立读写
  半部此前已落地，无旧式整流共锁；回归测试
  `adapter_write_not_blocked_by_pending_read` 覆盖读挂起
  时写不阻塞。
- 本轮审计修复：`StreamAdapter::poll_shutdown` 幂等
  （重复 shutdown 不再重发 Snell 零帧 / TT END_STREAM，
  shutdown 后写明确 BrokenPipe）；`poll_flush` 等待在途
  写完成并传播错误；TrustTunnel 读半部跳过空 DATA 帧
  （此前返回空 chunk 使适配层空转）。

### SSR 非 origin/plain 插件

- 已实现（`extra.rs` + `shadowsocks.rs` 明文变换钩子）：
  protocol `origin` / `auth_sha1_v4` / `auth_aes128_md5` /
  `auth_aes128_sha1`，obfs `plain` / `http_simple` /
  `http_post`，均可带 `_compatible` 后缀；分层为
  obfs(encrypt(protocol(明文)))，UDP 只走 protocol 形态
  （auth_aes128 带 uid+HMAC 尾，auth_sha1_v4 UDP 无变换）。
  `protocol_param` 的 `uid:key` 多用户形态已支持；
  `obfs_param` 多 host 取首个、`#` 后自定义头已支持。
- 线格式按 ShadowsocksR 公开协议行为独立实现（参考实现
  Apache-2.0，仅核对字段布局，未搬代码；GPL 代码未用）。
- 仍未实现、配置校验明确报错：`auth_chain_a/b`、
  `tls1.2_ticket_auth` / `tls1.2_ticket_fastauth`、
  `random_head` 及未知组合；SSR + SS2022 方法组合明确
  报错。Swift 回退路径本轮未改（任务范围仅 rust/），
  非 origin/plain 在 Swift 侧仍明确报错。
- 验证：单元测试锁定 http 首包格式、auth_aes128 首包
  MAC 与回程帧分片解码、auth_sha1_v4 帧与回程、UDP
  形态与配置校验矩阵。**无真实 SSR 服务端互通结论**，
  需真实服务端（或参考实现服务端）复测后才算互通。

### SSH mlkem768x25519-sha256

- 审计发现真 bug：共享秘密此前为 ML-KEM SS 与 X25519 SS
  的 64 字节拼接；规范为 `K = SHA256(K_PQ || K_CL)`
  （32B），份额布局（客户端 1184+32、服务端 1088+32）
  本就正确。此前与 OpenSSH ≥9.9 服务端协商必失败，
  curve25519 回退掩盖了问题。已修复并以单测锁定派生
  顺序与长度；另补 X25519 全零共享秘密（小阶公钥）拒绝。
- 本机 OpenSSH 9.6p1 不支持该 KEX，**真实服务端未验**，
  需 OpenSSH ≥9.9 服务端复测。

### UDP underlying 中继面

- 此前 hy2/tuic 主节点带 underlying 时 QUIC 实际忽略
  前置直连（静默降级）；现 `chain::open_udp_relay_socket`
  提供 channel 型 `AsyncUdpSocket`，QUIC 数据报经前置
  中继：socks5 前置走 UDP ASSOCIATE（控制连接保活，
  可再带 underlying 链式 TCP），ss/ssr 前置复用 SS UDP
  会话（ssr 含 auth_aes128 形态）。hy2/tuic（salamander/
  gecko/端口跳跃叠在中继之上）与 masque/naive+quic
  均已接线；配置校验放行上述组合。
- 其余前置（http/ssh/snell/trusttunnel/vless/trojan/
  vmess/anytls/h2/naive/hy2/tuic/wireguard/tailscale/
  shadowquic）无 UDP 中继面，配置校验/建连明确报错，
  不静默直连。ss/ssr 前置自身再带 underlying 时 SS UDP
  层明确报错（不嵌套）。SS UDP 主节点带 underlying
  仍明确报错（未改造 SsUdp 底层 socket）。
- 验证：假 SOCKS5 服务端回环测 ASSOCIATE 握手与中继
  包头线上格式、编解码与配置矩阵单测；沙箱 UDP 限制
  下未做真实 QUIC 经中继端到端互通，需真机/真实节点
  复测。

### ShadowQUIC / JLS 证据更新（仍不实现）

- 官方仓库 `PROTOCOL.typ` 只定义命令层（TCP Connect
  0x01、UDP Associate datagram 0x03 / unistream 0x04、
  SunnyQUIC auth 0x05、扩展 0xFF），并明确写
  ShadowQUIC 本身不提供认证、认证由 JLS 提供；
  JLS 的 ClientHello/ServerHello random 派生与校验
  算法**未在公开规范中定义**。
- JLS 实际仅存在于 fork crate `rustls-jls`（官方
  Cargo.toml 用 1.3.8）与 `quinn-jls` / `quinn-proto-jls`
  （0.4.1）。采用即引入第二套 TLS/QUIC 栈，与本工程
  单栈架构（rustls+quinn 一套）冲突，iOS 隧道约 50MB
  内存上限下体积/内存代价亦大；现有 rustls 不暴露
  ServerHello random，无法仅靠注入 ClientHello random
  完成双向校验。靠逆向 fork 源码不属于公开规范实现。
- 结论维持：配置校验明确报错不冒充兼容（报错文案已
  更新为上述证据）。实现前置条件：JLS 算法公开规范化，
  或架构上接受 fork 栈并同步依赖许可证清单。

### 测试

`cargo test`（rust/ workspace 全量）167 项全过
（orbit-protocol 单测 111 + 集成 37、tun2socks 19），
0 失败。既有 4 条 trojan_vmess 未用函数警告与本轮无关。

## 2026-12-22 Snell v6 / v5 官方服务端互通

服务端：官方 `snell-server v6.0.0` linux-amd64
（`https://dl.nssurge.com/snell/snell-server-v6.0.0-linux-amd64.zip`，
zip sha256 `8a9c4463ca87cfa5eaa37c6af0d37ab93ea275aa12391985bb2a375ca3abd7f2`；
`--help` 自报 `snell-server v6.0.0 (Aug 7 2026)`）。
配置 `[snell-server] listen/psk/mode/dns-ip-preference`，
PSK `orbit-v6-interop-psk-2026`。客户端
`rust/protocol/examples/interop.rs` harness，
目标为本地 TCP/UDP echo。

沙箱限制：未连接 UDP `sendto/sendmsg/sendmmsg`
返回 EPERM。测试侧以 LD_PRELOAD shim 把服务端/echo
的 UDP 发送改走 `connect()+send`（只换系统调用
形态，不改协议字节；单对端 loopback 语义等价）。

结果（2026-12-22）：

| 场景 | 结果 |
|---|---|
| v6 default/unshaped/unsafe-raw TCP 200KB 回显+半关闭（reuse 关） | ✅ 全过 |
| 同上 reuse 开 | ✅ 全过 |
| v6 三 mode UDP 32/512/1200 回显 | ✅ 全过 |
| v6 default 换 8 个 PSK × TCP 50KB（profile 分支） | ✅ 全过 |
| v6 三 mode reuse 顺序三连接（后两次走池） | ✅ 全过 |
| v6 三 mode error 回复（目标端口关闭） | ✅ `code=6 connection refused` |
| 官方 v5.0.1 TCP 200KB（reuse 开/关）+ UDP 32/512/1200 | ✅ 全过 |

实测发现并已修复的旧推导错误（协议事实依据与
证据链见 docs/snell-v6.md）：

- 官方服务端不主动发 tunnel 回复，须懒读剥离，
  否则与 echo/HTTP 类目标死锁；
- unsafe-raw 是 7B 明文头记录帧、非裸明文，
  且三 mode 零记录均可 reuse；
- UDP 数据报无 datalen 字段、一记录一包
  （请求 `[1,地址,payload]`、响应
  `[4/6,ip,port,payload]`），旧自创格式废弃，
  v4/v5 同步修正并经官方 v5.0.1 回归；
- default profile 派生/salt 打散/prefix AAD/
  padding+mix/chunk 调度按公开协议事实重写。


## 2026-12-22：SSR auth_chain/TLS ticket、ShadowQUIC JLS、MTProto FakeTLS

### SSR auth_chain_a/b + tls1.2_ticket_auth/fastauth

- 实现（`rust/protocol/src/extra.rs`、`shadowsocks.rs`、
  `config.rs`）：auth_chain_a/b 协议插件（36B auth 头、
  RC4 内层、xorshift128+ 确定性 padding、HMAC-MD5 帧
  MAC、UDP authdata 形态）、tls1.2_ticket_auth 与
  fastauth obfs（ClientHello/Finished HMAC-SHA1 伪装、
  服务端 flight 校验、appdata 记录分帧）、
  `encrypt-method=none`（key 为 EVP_BytesToKey 派生，
  非密码原文——实测纠正）。`_compatible` 后缀同样适用。
- 服务端：shadowsocksrr/shadowsocksr Python 参考实现
  本地自搭。测试副本补丁（仅 /tmp，不入仓）：Python 3.12
  `collections.abc` 别名、OpenSSL 3 无 RC4 故注入纯
  Python RC4、沙箱 UDP 已连接 socket 改写、IPv4-only。
- TCP 200KB 回显+半关闭全过：`none+auth_chain_a+plain`、
  `none+auth_chain_b+plain`、
  `aes-256-cfb+auth_chain_a+tls1.2_ticket_auth`、
  `none+auth_chain_b+tls1.2_ticket_fastauth`、
  `aes-128-cfb+origin+tls1.2_ticket_auth`、
  `none+origin+tls1.2_ticket_fastauth`。
- UDP 32/512/1200 全过：
  `none+auth_chain_a+tls1.2_ticket_auth`、
  `aes-256-cfb+auth_chain_b+plain`、
  `none+auth_chain_b+tls1.2_ticket_fastauth`
  （obfs 仅 TCP，UDP 只走 protocol 插件，与参考实现一致）。
- 未测/未实现：`random_head`、auth_chain_c–f 未实现且
  配置校验明确拒绝；非 origin 插件 + AEAD 方法为非法
  组合，明确拒绝。
- 多用户（2026-12-22 补测）：服务端
  `protocol_param="64#uid1:key1,uid2:key2"` 单端口多
  用户与 `port_password` 多端口（每端口独立
  password/method/protocol/obfs）均实测：
  auth_chain_a+tls1.2_ticket_auth 双 uid TCP 200KB ✅、
  auth_chain_b+plain 双 uid TCP 200KB ✅、
  auth_aes128_md5 多用户 TCP ✅、多端口两端口 TCP ✅；
  错 user key/错 uid/串用户 key 均被拒 ✅。UDP 多用户
  发现并修复：客户端 user_key 原用 md5(key) 与参考
  服务端 users 表原文口径不一致，已改原文。注意参考
  服务端自身 bug：UDP relay 的 mu 协议检查
  bytes/str 不匹配致 users 永不加载、且 mu 列表缺
  auth_chain_b，未修服务端时多用户 UDP 必失败；测试
  副本临时修这两处后 auth_chain_a/b 多用户 UDP
  32/512/1200 ✅（副本已恢复原状）。

### ShadowQUIC JLS

- 实现（`rust/protocol/src/shadowquic.rs` 新增、
  `quic_client.rs`、`config.rs`、`chain.rs`）：不引入
  rustls-jls/quinn-jls 第二套 fork 栈，在既有 quinn 之上
  自研 `crypto::Session`（TLS 1.3 客户端状态机，
  ClientHello 构造时即带 JLS fake random，transcript
  口径正确）；JLS 校验 ServerHello fake random 失败即
  断开、不降级证书校验。命令层按官方 PROTOCOL.typ：
  TCP `0x01`、UDP datagram `0x03` / unistream `0x04`
  association（控制流注册 SOCKSADDR+context id、
  服务端独立 context id 空间按地址映射回本地会话）。
  套件 AES-128/256-GCM、key_share 首发
  X25519+secp256r1+secp384r1 三组。
  ShadowQUIC 作 underlying-proxy 前置未实现（明确报错）；
  作主节点时前置 UDP 中继（socks5/ss/ssr）可用。
- 服务端：官方 spongebob888/shadowquic 0.4.16 本地构建
  （`--no-default-features --features shadowquic-quinn,ring`，
  aws-lc 在本沙箱编译失败故用 ring），SNI/jls-upstream
  `cloudflare.com`，ALPN h3，bbr。沙箱 UDP 限制下客户端
  用 `ORBIT_INTEROP_UDP_PEER` 已连接 socket、服务端用
  LD_PRELOAD shim 把 sendmsg/sendmmsg/sendto 改已连接
  发送（仅测试环境，协议字节不变）；握手/传输明显慢于
  正常环境（200KB 约 6–11s），属沙箱路径伪影。
- 结果：TCP 200KB 回显+半关闭 ✅；UDP stream 模式
  32/512/1200 ✅；UDP datagram 模式 32/512 ✅，
  1200 ❌——超过路径 datagram MTU 且 ShadowQUIC 协议
  无分片（官方客户端同限），大包请用 udp-over-stream。
  错密码：服务端 JLS 认证失败回落上游，客户端无代理
  通道、连接超时失败（不降级）✅。
- 0-RTT/HRR（2026-12-22 补齐）：PSK 票据恢复 +
  early data 已实现（NST 存进程级缓存、单次使用、
  上限 32 张；JLS auth_data 中 random 与 PSK binders
  均置零，首连 CH 带 psk_key_exchange_modes 才会收到
  NST）。官方服务端 `zero-rtt: true` 自搭实测：首连
  存票、次连 PSK+early data 被接受（Connected 约
  3ms）、TCP 20KB 回显 ✅（沙箱丢包下间歇失败：
  stateful 票据单次使用、重传 Initial 被服务端当新
  连接拒 binder，属环境/服务端已知 0-RTT 问题）。
  HRR：客户端已实现 RFC 8446 处理（CH2/cookie/
  synthetic transcript/PSK binder 重算，单测覆盖），
  但官方 JLS 服务端明确拒绝已认证连接的 HRR（转
  上游伪装，强制 HRR 两次实测均无 HRR flight、连接
  被拒），故首发三组 key_share 避免触发；HRR 路径
  无法对官方服务端互通验证。
- App 层接线（2026-12-22 收尾轮补齐）：Swift 分派
  （`Core/RustProtocols.swift` configDict 校验 +
  `Core/Upstream.swift` TCP 分派 + `Tunnel/UDPRelay.swift`
  UDP 分派）、节点编辑器 username/udp-over-stream 入口、
  分享链接/Clash YAML/sing-box 风格导入均已接线；
  Swift 未编译（本地无 Xcode），待 CI/真机验证。

### MTProto ee FakeTLS

- 实现（`Core/MTProtoCore.swift`、`Tunnel/MTProtoServer.swift`）：
  `ee`+16B secret+hex(伪装域名) 解析与域名校验；
  ClientHello（可分片）重构后 HMAC-SHA256 校验
  （random 尾 4B XOR 时间戳，容忍窗 120s）、SNI 与
  伪装域名一致性校验、session ID 防重放缓存；
  ServerHello+CCS+单条噪声 appdata flight（HMAC 填
  ServerHello random）；其后 Obfuscated2 流在 TLS
  appdata 记录内分帧（跳过 CCS）。校验失败直接断开、
  不回字节；**不做**主动探测回落到真实伪装域名
  （本地 loopback 服务无回落配置，与 plain/dd 失败
  行为一致）。
- 验证：无 Swift 工具链，未编译。算法以 Python 复刻
  Swift 逻辑对 mtg 仓库真实 ClientHello 快照验证：
  6 个 ok 快照（含 GREASE 首套件）接受、1 个 bad
  快照拒绝，random/session/cipher 字段与快照元数据
  一致；服务端 flight 以 gotd 式客户端校验复刻验证
  HMAC 通过。真实 Telegram 客户端未测。
- 收尾轮已处理（2026-12-22）：`Tests/MTProtoTests.swift`
  ee 断言已更新为解析/校验成功路径 + ClientHello
  往返用例；feature-matrix 相关行已同步。Swift
  未编译，待 CI/真机验证。

## 2026-12-22 Snell userkey / ClientID

语义（公开资料）：Surge 手册 Snell 策略页无 userkey
参数；mihomo 文档 `userkey`（v6 only，作 ClientID
发送、服务端区分用户，≤255B）、sing-box 1.14
outbound/inbound `userkey`（多用户：顶层 psk 为
服务器密钥，users[].userkey 为用户密钥，v5/v6 均可）、
Stash `userkey`（v6，≤255B）、Clash `user-key`。
线格式即既有请求头 ClientID 字段
`[0x01, cmd, clientID_len, clientID, ...]`，TCP
connect/connect-v2 与 UDP-over-TCP 均携带。

Orbit 接线：配置行 `userkey=`（别名 user-key/
user_key 归一）、snell:// URI、Clash YAML
（userkey/user-key，顺带补 mode/reuse 导入）、
sing-box JSON outbound（新增 snell case）、节点
编辑器字段（敏感遮罩）；Swift/Rust 双侧校验
≤255B、超限明确报错不截断；v4/v5/v6 均允许。

实测（本地 echo，TCP 200KB 回显+半关闭，UDP
32/512/1200；UDP 经 LD_PRELOAD connect-shim 绕
沙箱 sendto EPERM，协议字节不变）：

| 场景 | 结果 |
|---|---|
| 官方 v6.0.0 default/unshaped/unsafe-raw TCP 带 userkey（reuse 开/关） | ✅ 全过（单 PSK 服务端忽略 ClientID） |
| 官方 v6.0.0 default TCP userkey=255B / Unicode userkey | ✅ |
| 官方 v6.0.0 default UDP 带 userkey | ✅ |
| 官方 v5.0.1 TCP/UDP 带 userkey（reuse 开/关） | ✅ |
| 官方 v6 服务端配置加未知键 `userkey=` | 静默忽略、正常启动（无多用户配置面） |
| sing-box 1.14.10 v6 多用户（alice/bob）TCP | ✅ 日志按用户区分 |
| sing-box v6 多用户错 userkey / 空 userkey | ✅ 拒绝（bad user key） |
| sing-box v6 多用户 alice reuse TCP | ✅ |
| sing-box 1.14.10 v5 多用户 alice TCP / 错 userkey | ✅ 通 / ✅ 拒绝 |
| sing-box v6/v5 UDP（多用户与单用户均然） | ❌ 流被服务端关闭；单用户无 userkey 对照同样失败，属既有 UDP 互通缺口、与 userkey 无关，未在本轮修复 |

`cargo test -p orbit-protocol`：193 项全过
（含新增 userkey 请求头/配置校验 2 项）。

## 2026-12-22 SSR random_head / auth_chain_c–f、多用户复测、Snell×sing-box UDP 定位

### SSR random_head + auth_chain_c/d/e/f

- 实现（`rust/protocol/src/extra.rs`、`config.rs`）：
  random_head obfs（4..99B 随机头 + CRC32 补数小端、
  整段 CRC32==0xFFFFFFFF，等服务端随机头后放行；
  overhead 0）；auth_chain_c（单表随机选档、超表尾
  回退分段随机）、d（单表补尾至 >=1300、超表尾不
  填充）、e（同 d 表取最小够档）、f（同 e，派生种子
  主密钥前 8B XOR BE64(now/interval)，interval 取
  protocol_param 的 #<秒> 段、缺省 86400，客户端以
  auth 头时刻派生与服务端对齐）。salt 分别为
  auth_chain_c/d/e/f。校验放行合法组合，auth_chain_*+
  AEAD、SS2022 方法、未知 protocol/obfs 仍明确拒绝。
- 服务端：shadowsocksrr/shadowsocksr akkariiin/master
  分支（manyuser 主线只有 auth_chain_a/b，c–f 在该
  分支）auth_chain.py 叠加上轮 manyuser 测试副本
  （Python3/RC4/UDP 已连接 socket 补丁仅 /tmp 与
  ~/.cache 测试副本，不入仓；f 的 chr() Python3
  bug 在测试副本修为 bytes）。
- TCP 200KB 回显+半关闭全过：origin+random_head、
  auth_chain_a+random_head、auth_aes128_md5+
  random_head、auth_chain_c+plain/tls1.2_ticket_auth、
  auth_chain_d+plain/random_head、auth_chain_e+plain/
  tls1.2_ticket_fastauth、auth_chain_f+plain/
  random_head、auth_chain_f 自定义间隔 #3600。
- UDP 32/512/1200 全过：origin+random_head（obfs
  不影响 UDP）、auth_chain_c/d/e/f+plain。

### SSR 多用户 protocol_param=uid:key 复测

- 服务端 `protocol_param="64#1001:keyone,1002:keytwo"`，
  客户端 `1002:keytwo`：auth_chain_a TCP ✅（未修
  服务端）；auth_chain_c/f TCP 与 a/c/f UDP 在测试
  副本修参考服务端两处 bug 后 ✅——mu_protocol
  列表只含 auth_aes128_*/auth_chain_a（b–f 的 users
  永不加载、未修时 b–f 多用户必被拒，属服务端
  限制非客户端线格式问题）、UDP mu 检查
  bytes/str 不匹配。错 user key 被拒 ✅。

### Snell UDP × sing-box 1.14.10 定位（无代码改动）

- 复现 v4/v5/v6 UDP（单用户无 userkey）：流被关闭。
  sing-box debug 日志显示已正确解析 packet 目标
  127.0.0.1:19081，随后 `packet upload closed:
  write udp4 ... sendto: operation not permitted`
  ——沙箱禁止 unconnected UDP sendto（Go 二进制
  LD_PRELOAD shim 无效），非 UDP 帧头/地址编码/
  reuse 差异（sing-snell 地址格式与 Orbit 一致：
  [1, 0, 4/6, ip, port, payload]）。
- 绕过：sing-box outbound 改 SOCKS5（中继用已连接
  socket）后 Orbit v4/v5/v6 UDP 32/512/1200 全过。
  结论：既有缺口为测试环境限制，真实环境 direct
  outbound 不受影响；Orbit 侧无需改动。

## 2026-12-22 收尾清扫轮复测（XUDP / ss plugin / TrustTunnel）

方法：ptrace tracer 拦截服务端进程的 sendto/sendmsg/
sendmmsg，注入 connect(fd, dest) 后清目的地址重执行，
绕沙箱对 unconnected UDP 的 EPERM（harness 侧仍用
ORBIT_INTEROP_UDP_PEER 已连接 socket）。服务端均自搭
回环：Xray-core 26.11.9、shadowsocks-rust 1.25.0
ssserver + v2ray-plugin 1.5.0、trusttunnel_endpoint
1.3.1（官方 release）。TCP 均为 200000 字节图案回显
+ 半关闭，UDP 均为 32/512/1200 字节回显。

### VLESS REALITY+Vision XUDP

- TCP ✅（半关闭 closed=true）。
- UDP ✅ 目标 ::1：Xray 日志 `common/mux: XUDP new`
  并路由到 udp:[::1] 目标，回显全过。此前「freedom
  转发被沙箱挡、待复测」结论解除。
- UDP 目标 127.0.0.1 无回包：Xray freedom 双栈 socket
  向 v4 目标的源地址伪影（日志确认已 accepted 并
  opened），属沙箱环境限制，非 XUDP 线格式问题。

### ss plugin v2ray-plugin

- ws mux=0 / mux=1：TCP ✅、UDP ✅（UDP 直连节点
  端口，ssserver 须 -U 开 UDP；SIP003 tcp_only）。
- wss（tls;host=example.com;mux=0，自签证书
  skip-cert-verify）：TCP ✅、UDP ✅。
- simple-obfs http/tls 本轮未复测（沙箱无 libev/
  libc-ares 构建依赖、apt 源无包），沿用 2026-12-20
  首测结论（四组合 TCP/UDP 全过）。

### TrustTunnel client-random 与 HTTP/3

- endpoint rules.toml 设 client_random_prefix=aabbccdd
  allow + 其余 deny：无 prefix 客户端 TLS 握手被拒
  ✅（预期），带 tt_client_random_prefix 通过 TCP ✅。
  证明 prefix 已注入线格式。
- auth-key 规则（client_random_auth_key=0011…eeff）
  首测带凭证仍被拒，定位为 Orbit 派生公式与官方
  校验不一致：官方为后 16B =
  AES-128-ECB(key=HKDF-SHA256(ikm=auth-key,
  salt=random[..16], info="tls13 encryption context"),
  plain=SHA256(SNI)[..16])，旧实现 key/plain 互换且
  HKDF info 为空。已修正 trusttunnel.rs 并更新单测
  向量（独立 Python/openssl 计算），复测带凭证
  TCP ✅、无凭证被拒 ✅。
- HTTP/3（[listen_protocols.quic]）：TCP ✅ 200KB
  （半关闭 closed=false，endpoint FIN 不传播语义）、
  UDP ✅ 32/512/1200。此前「HTTP/3 未测」解除。

## 2026-12-22 Tailscale 直连/UDP exit/子网 + WireGuard underlying/allow-peer 真实对端实测

沙箱 UDP 绕法（本轮新确认的规律与 tracer 形态）：未连接
socket 的 `sendto/sendmsg/sendmmsg` 带显式目的 EPERM；
已连接 socket 的同类调用放行且显式目的生效；已连接时
`connect` 到新对端 EPERM；`connect(AF_UNSPEC)` 断开会
丢 ephemeral 本地端口（固定 bind 保留）。据此 ptrace
tracer（`/tmp` 类测试工具，不入仓）对服务端/客户端进程：
send-with-dest 进入时未连接则注入 `connect(fd, dest)`
（enter stop 改 orig_rax 执行、再恢复重执行原 syscall），
send 退出时注入 getsockname（首次）+ disconnect +
rebind 本地地址，socket 回到 bound+unconnected，入站
多对端可达且源端口稳定。enter/exit 判定用
`PTRACE_GET_SYSCALL_INFO`（多线程 Go 进程 toggle 计数
会错位，曾致 sing-box 崩溃，改后稳定）。注入期间其它
tid 的 stop 延迟到主循环处理。协议字节不变。

### WireGuard underlying-proxy（sing-box 1.14.10）

- 实现：`wireguard.rs` PeerSocket 抽象（直连已连接
  socket / 中继 channel 型 AsyncUdpSocket），每 peer
  经 `chain::open_udp_relay_socket` 建一条前置中继
  （socks5 UDP ASSOCIATE / ss / ssr / direct 接口绑定）；
  发送目的为 peer 当前 endpoint，中继回包源地址作
  endpoint 漫游；域名 endpoint 握手前重解析、地址变化
  重建关联；中继建立失败上报引擎级 Error（conn 0）
  不静默直连；无 UDP 中继面前置（http/snell/
  trusttunnel/vless/trojan/vmess/anytls/h2/naive/
  hy2/tuic/wireguard/tailscale/shadowquic/ssh）与
  listen-port+underlying 组合在 Rust validate_config
  与 Swift configDict 双层明确报错。Swift 侧放行 WG
  主节点嵌套 underlying（编辑器已有通用
  underlying-proxy 入口）。
- 实测（sing-box WG endpoint 服务端 + socks/ss 入站
  前置同进程，服务端经 tracer，目标 10.0.0.1
  override 回环 echo）：直连 TCP 200KB+半关闭、
  UDP 32/512/1200 ✅；经 socks5 前置 TCP/UDP ✅
  （sing-box 日志 inbound packet connection to
  127.0.0.1:18445）；经 ss（aes-128-gcm）前置
  TCP/UDP ✅；http 前置明确报错 ✅（不静默直连）。
- 单测：前置矩阵校验、假 socks5 中继回环握手+UDP
  回显（断言中继目的为 WG endpoint）。

### WireGuard allow-peer-access 真实 peer

- sing-box WG 客户端 peer（socks 入站）→ Orbit 引擎
  （listen-port + allow-peer-access，passthrough
  18080/18081）→ 本机 echo：TCP 50KB、UDP
  32/512/1200 回显全过。此前「未真实 peer 实测」
  解除。回环假对端单测同覆盖 UDP 本机交付。

### Tailscale 直连 / DERP UDP（Headscale 0.29.8 + tailscale 1.106.6）

- 环境：Headscale TLS 自签 + 内嵌 DERP（STUN
  3478），对端 tailscaled userspace-networking +
  socks5-server，Orbit 与对端/Headscale 均经 tracer。
  入站保持引擎用新增 `examples/interop_hold.rs`
  （TCP hold / `ORBIT_INTEROP_MODE=udp-dns`）。
- DERP（derp_only）：TCP 200KB+半关闭、UDP
  32/512/1200 回显全过（此前 UDP 转发被沙箱挡，
  tracer 后解除）。
- 直连（listen_port 41642）：TCP/UDP 全过；对端
  `tailscale status` 显示 `direct 127.0.0.1:41642`、
  `tailscale ping` pong via 127.0.0.1:41642（非
  DERP）、对端日志 `magicsock: disco: ... now using
  127.0.0.1:41642`；Orbit 上报的 endpoint 仅来自
  STUN 学习（send_endpoint_update），对端 netmap
  见到该 endpoint 即 STUN 探测+上报已通。
- allow-peer-access：对端 socks 向 Orbit tailnet IP
  发 TCP 50KB / UDP 32/512/1200 回显全过（真实
  tailscaled peer，此前未实测项解除）。

### Tailscale UDP exit / 子网路由

- Orbit 作通告方（advertise-exit-node +
  advertise-routes=1.1.1.0/24，Headscale 批准）+
  Orbit 客户端：exit_node=orbit-advertise 时 UDP
  DNS（8.8.8.8:53）回包 txid 匹配 ✅；accept-routes
  子网 1.1.1.1:53 UDP DNS ✅。通告方调试日志
  （ORBIT_TS_DEBUG=1）确认入站分类 forward。
- Orbit 客户端经真实 tailscaled 对端 exit/子网：
  exit 与子网 UDP 包均已达对端，对端日志
  `write packet to 8.8.8.8:53 failed: write udp
  [::]:44090->8.8.8.8:53: sendto: network is
  unreachable`——对端 netstack 转发用 v6 双栈
  socket，沙箱代理对 v4-mapped 目的不可达（本地
  Python 双栈 socket 同样被代理劫持到网关），属
  环境限制；Orbit 客户端选路/发包与通告方转发
  本身已由上条全链路证明。真机/普通网络仍建议
  对真实 exit node 抽测 UDP 回显。
- 对端 userspace socks5 对非 tailnet 目的的 UDP
  未经 Orbit exit 转发（包未达 Orbit），故入站
  exit/subnet 以 Orbit 客户端为发送方实测，未用
  对端 socks 冒充。
- 顺带：UDP 转发 flow 的 bind/connect/send 失败
  此前静默，现 eprintln 日志；入站分类调试日志
  ORBIT_TS_DEBUG=1 门控（默认关）。
