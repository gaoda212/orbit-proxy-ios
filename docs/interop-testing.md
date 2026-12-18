# 真实服务端互通测试记录

2026-12-18 在 Linux x86_64 沙箱内，用官方服务端二进制（放 `/tmp`，
不入仓）对 Orbit Rust 核心做互通测试。服务端仅作测试对端，
未引入其代码。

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

## 结果总表

| 协议 | 服务端 | TCP | UDP | 说明 |
|---|---|---|---|---|
| VLESS+REALITY+Vision | Xray-core 26.11.9 | ✅ 200KB+半关闭 | ⚠️ XUDP 被 Xray 接受，freedom 转发被沙箱挡 | 见下 |
| VLESS+REALITY（无 flow） | Xray-core 26.11.9 | ✅ 200KB+半关闭 | ⚠️ cmd=2 被接受，转发被挡 | |
| VLESS+REALITY+gRPC gun | Xray-core 26.11.9 | ✅ 200KB+半关闭 | — | 修 2 个死锁后通过 |
| VLESS+REALITY+gRPC multi | Xray-core 26.11.9 | ✅ 200KB+半关闭 | — | |
| VLESS+REALITY+gRPC gzip | Xray-core 26.11.9 | ❌ 服务端直接关流 | — | Xray gRPC 不接受 gzip 编码，默认关即可 |
| TrustTunnel HTTP/2 | trusttunnel_endpoint 1.3.1 | ✅ 200KB+半关闭 | ✅ 32/512/1200 | |
| TrustTunnel HTTP/3 | 同上 | ⚠️ 未测 | ⚠️ 未测 | UDP 传输被沙箱挡 |
| Tailscale（DERP） | Headscale 0.29.8 + tailscale 1.106.6 对端 | ✅ 200KB+半关闭 | ⚠️ 包达对端 tailscaled，其转发被沙箱挡 | 修 NaCl box 后通过 |
| Hysteria2 | apernet/hysteria v2.14.1 | ⚠️ 握手超时（回包被挡） | ⚠️ 同左 | 官方客户端同样失败 |
| TUIC v5 | tuic-server 1.0.0 | ⚠️ 服务端收到连接尝试，回包被挡 | ⚠️ 同左 | 服务端日志确认 |
| WireGuard | sing-box 1.14.10 endpoint（wireguard-go+netstack） | ⚠️ initiation 被接受，response 被挡 | ⚠️ 同左 | 服务端日志确认 |
| Shadowsocks / Trojan / VMess | shadowsocks-rust 1.25.0 / Xray | 未测 | 未测 | 客户端为 Swift（CryptoKit/Network），本环境无 Swift/macOS，无法运行；服务端已下载/配置但未对 Orbit 客户端验证 |
| Snell v5 | — | 未测 | 未测 | 官方服务端闭源，无公开二进制 |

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

- Hy2/TUIC/WireGuard/TT-HTTP3 需在允许 UDP 的环境
  （真机或普通 Linux）用同一 harness 复测端到端；
  本次仅验证到握手包被真实服务端接受。
- SS/Trojan/VMess（Swift 实现）需在 macOS/真机验证；
  本次未对 Orbit 客户端做任何结论。
- Snell 无公开服务端，仍只有回环假服务器测试。
- gRPC gzip 与 Xray 服务端不互通（服务端关流），
  `grpc_compression` 保持默认关；如需支持须先确认
  对端实现。
- StreamAdapter 的 Snell/TrustTunnel underlying 前置
  仍有读写共锁死锁风险，建议同样拆分半部后复测。
- Tailscale 直连 UDP/STUN/disco 未测（沙箱 UDP 限制），
  本次仅 DERP 路径；disco 编解码随 NaCl box 修复，
  但未与真实对端实测。
