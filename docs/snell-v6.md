# Snell v6 证据链与实现状态

Snell 是闭源协议。本实现依据公开资料 clean-room 推导：
只取协议线格式事实（常数/公式/帧布局，互操作必需），
Rust 代码独立重写，未复制任何 GPL 或闭源实现代码。
2026-12-22 已与官方 `snell-server v6.0.0` 本地实测
互通（见文末与 docs/interop-testing.md）。

## 公开证据

1. Surge 官方手册（Snell 策略页）与博客
   《Introducing Snell v6》：
   - v6 无 obfs、无 QUIC Proxy Mode；PSK 派生
     deployment-level protocol profile（42 参数、13 类
     padding/shaping 策略），双端由 PSK 自动派生；
   - `mode=default|unshaped|unsafe-raw`，客户端与
     服务端必须一致，缺省 default；
   - 手册仍标注 beta、后续可能不兼容变更。
   - https://manual.nssurge.com/policies/snell.html
   - https://nssurge.com/blog/snell-v6
2. OpenSnell 公开文档（其 v6 实现闭源不发布）：
   - 内层请求/响应与密码学不变：Argon2id
     （t=3, m=8KiB, p=1，key 取前 16B）、AES-128-GCM、
     12B 小端计数器 nonce、7B 内层头、地址编码不变；
   - default 三类外层行为：salt 打散进 PSK 大小区域
     （派生置换 + XOR 掩码、无连续 salt）、每帧
     header-AAD 前缀长度为 PSK 派生确定性序列
     H(0),H(1),…、padding 补到 PSK 派生 write target
     且 padding↔密文按派生模式互换（block swap 或
     周期单字节 swap + keyed phase）；
   - b2 起线格式未变，b3 加 mode，b4/rc/rc2/6.0.0
     线格式相同；PSK 12–255B。
   - https://opensnell.com/docs/snell-v6
3. mihomo v1.19.34（PR #3410，2026-11-05 合入）：
   - 公开说明 v6 派生遵循 SagerNet/sing-snell 发布的
     协议说明；结构为 salt scattered inside padded
     block、per-record unencrypted prefix 作 header
     AAD、padding 与 payload 密文 interleave、record
     sizes shaped schedule；unshaped 去 profile 层、
     unsafe-raw 再去加密；
   - 已与官方 snell-server 6.0.0 三 mode 实测：
     HTTP over TCP（~86KB 多记录）、reuse 三连请求、
     UDP DNS 均通。sing-box 1.14 文档同口径
     （version 6、mode 三值、PSK 12–255B、userkey）。
   - https://github.com/MetaCubeX/mihomo/pull/3410
   - https://sing-box.sagernet.org/en/docs/configuration/outbound/snell/

## 逆向结论（线格式）

内层不变：请求头 `[0x01, cmd, clientID_len, clientID,
hostlen, host, port_be]`（ping=0/connect=1/
connect-v2=5/udp=6），响应 tunnel=0/pong=1/
error=2（后跟 `[code, len, msg]`）。记录头 7B
`[0x04,0,0,padLen_be,payloadLen_be]`，payload 上限
0xFFFF（v4/v5 为 0x3FFF）。

- **default**：profile secret =
  BLAKE2b-256(24B 协议种子 ‖ PSK)，再派生 7 个
  namespace（profile/prefix/motif/salt/mix/chunk/
  write），全部参数（padding 区间/计数/间隔、prefix
  区间、mix mode/rounds/stride/block、chunk
  policy/initial/first-cap/max/step/jitter/buckets、
  write policy/first/buckets/seq/jitter、padding
  generator 0–3 及参数、salt block 长度、握手 mix
  stride/rounds）由带 label/domain 的 SplitMix64
  PRF 确定性派生。每方向首记录前置 salt block
  （16B salt 经派生置换打散 + XOR 掩码，埋入
  `fill_padding(0xffffffff)` 整形块）；每记录 =
  明文 prefix（派生长度、内容 `fill_padding(seq)`，
  作 header seal 的 AAD）‖ seal(7B 头, AAD=prefix)
  ‖ padding（`fill_padding(seq)`，作 payload seal
  的 AAD）‖ seal(payload, AAD=padding)，seal 后
  padding 与密文按派生 mix 模式互换（自逆）。
  发送分片走派生 chunk 调度（首记录 cap、步进、
  空闲秒数重置）；padding 长度由基础整形 + write
  target 补齐 + 首记录最小 overhead 决定。
- **unshaped**：明文 16B salt + 7B 头 AEAD 帧、
  padLen 恒 0（非 0 报错）、保留字节须为 0。
- **unsafe-raw**：不是裸明文——7B 明文头
  （padLen 恒 0）+ 明文 payload；无加密、无 PSK
  认证。
- **零记录**：三 mode 均有，payloadLen=0 时只有
  header（default 另带 padding）无 payload seal，
  nonce 只进一格；故 reuse 三 mode 均可用（此前
  unsafe-raw 禁 reuse 的推导已推翻）。
- **TCP 回复懒读**：官方服务端不主动发 tunnel
  回复，回复字节随目标首批下行数据捎带；等回复
  才转发会与 echo/HTTP 类目标死锁。客户端须立即
  上报 Connected、首批下行剥离 tunnel/error 回复
  （error 在首次读时呈现）。2026-12-22 实测确认
  （MITM 抓包：服务端 CONNECT 成功后零字节下行，
  客户端先发数据后回复+回显同到）。
- **UDP 数据报**：一记录一包、无长度字段。请求
  `[1, 地址, payload]`（域名 `[hostlen,host,port]`、
  IPv4 `[0,4,ip,port]`、IPv6 `[0,6,ip,port]`）；
  响应 `[4,ipv4,port,payload]` /
  `[6,ipv6,port,payload]`，首个响应前有单独 tunnel
  回复记录。此前自创的 datalen 格式已废弃（v4/v5
  同步修正，官方 v5.0.1 复测通过）。UDP 发送须
  单记录整包（default 推进 chunk 调度但不切分），
  超限（v6 0xFFFF / v4-v5 0x3FFF）明确报错。

## 已实现

`rust/protocol/src/snell.rs`：profile 派生、salt
打散/提取、prefix/padding 生成（generator 0–3）、
padding 长度/write target、mix 三模式、chunk 调度、
三 mode 记录层编解码（增量喂入、逐字节分片）、
reuse 连接池（回复剥离状态随池重置）、UDP 单记录
整包与响应解析、PSK 长度/mode/obfs 校验。单测含
24 PSK 双向往返（覆盖多 generator/mix 分支）、
错 PSK 拒绝、salt 打散互逆、零记录 nonce 对齐、
回复剥离与 UDP 格式。

## 官方服务端实测（2026-12-22）

官方 `snell-server v6.0.0`（linux-amd64，dl.nssurge.com
下载，sha256 zip `8a9c4463…abd7f2`）本地自搭 +
echo 目标，Orbit interop harness：

- 三 mode × TCP 200KB 回显 + 半关闭：全过
  （reuse 开/关各一轮）；
- 三 mode × UDP 32/512/1200 回显：全过（沙箱
  sendto EPERM 以 LD_PRELOAD connect-shim 绕过
  服务端/echo 的 UDP 发送，协议字节不变）；
- default 另换 8 个 PSK × TCP 50KB：全过
  （profile 分支覆盖）；
- reuse 顺序三连接（2、3 次走连接池）三 mode
  全过；error 回复（目标端口关闭）三 mode 均
  正确呈现 `code=6 connection refused`；
- 官方 v5.0.1 回归：TCP 200KB（reuse 开/关）+
  UDP 32/512/1200 全过。
- `cargo test -p orbit-protocol`：183 项全过。

细节与复现方式见 docs/interop-testing.md。

## 剩余不确定点

- **userkey / ClientID**（2026-12-22 已接线）：
  Surge 手册无此客户端参数；mihomo（v6）、sing-box、
  Stash 的 `userkey`（Clash `user-key`）为多用户
  服务端用户密钥，作请求头 ClientID 原样发送
  （UTF-8，≤255B），psk 仍是传输共享密钥。Orbit
  配置行 `userkey=`（别名 user-key/user_key 归一）、
  snell:// URI、Clash YAML、sing-box JSON 导入与
  节点编辑器均已接；TCP connect/connect-v2 与
  UDP-over-TCP 请求头均携带，空值发送
  clientID_len=0。v4/v5/v6 均允许（请求头各版本
  均有 ClientID 字段，sing-box v5 多用户亦用；
  mihomo 限 v6 为其配置策略）。实测：官方
  snell-server v6.0.0/v5.0.1 单 PSK 服务端忽略
  ClientID（三 mode TCP/UDP 带 userkey 全通）；
  sing-box 1.14.10 多用户 inbound（v6/v5）正确
  区分用户、错/空 userkey 拒绝（bad user key）。
  细节见 docs/interop-testing.md 同日节。
- **Surge 客户端作对端**（Orbit 作服务端）：Orbit
  无 snell 入站，未测；mihomo inbound 同样未测
  Surge 客户端。
- **beta 线格式变更**：手册仍标 beta；已测
  6.0.0 正式版线格式，后续版本若改 profile 派生
  需跟进。
- **真机**：iOS 隧道内吞吐/耗电/内存未测；
  unsafe-raw 无加密认证，仅可信链路或外层加密时
  使用。
- QUIC Proxy Mode：v6 本身不支持（手册确认），
  QUIC 流量走 UDP-over-TCP。
