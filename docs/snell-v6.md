# Snell v6 证据链与实现状态

Snell 是闭源协议。本实现仅依据公开资料 clean-room 推导，
不参考、不复制任何 GPL 或闭源实现代码。

## 公开证据

1. Surge 官方手册（Snell 策略页）：
   - v6 无 obfs、无 QUIC Proxy Mode；
   - `mode=default|unshaped|unsafe-raw`，客户端与服务端必须一致；
   - PSK 派生整形（traffic shaping）；
   - 仍属 beta，后续可能不兼容变更。
   - https://manual.nssurge.com/policies/snell.html
2. OpenSnell 公开文档（搜索结果片段确认，闭源实现不发布）：
   - 内层请求/响应与密码学不变：Argon2id
     （t=3, m=8KiB, p=1）、AES-128-GCM、12B 小端计数器
     nonce、7B 内层头；
   - default 模式为 PSK 派生 salt 打散/XOR 掩码、header
     AAD 长度序列、padding/swap 整形；
   - 派生公式未公开，无可复现规范。
3. sing-box 官方文档：
   - v6 PSK 长度 12–255B、三种 mode；
   - unsafe-raw 不以 PSK 做密码学认证。
   - https://sing-box.sagernet.org/en/docs/configuration/outbound/snell/

## 已实现（实验性，未与真实 v6 服务端实测）

- `mode=unshaped`：按公开语义推导为明文 salt + 与 v5
  相同的内层 AEAD 帧、`padLen=0`、无 swap 整形。
  有往返/逐字节喂入单元测试。
- `mode=unsafe-raw`：按公开语义推导为内层请求/回复/数据
  明文裸流；半关闭靠 TCP FIN，因此不支持 reuse
  （配置 reuse 时明确报错）。有明文往返单元测试。
- 配置面：PSK 长度校验、mode 解析、v6 禁 obfs/QUIC、
  reuse 与 unsafe-raw 互斥校验。

## 未实现（不冒充）

- `mode=default`（默认）：PSK 派生的 salt 打散/XOR 掩码、
  header AAD 长度序列、padding/swap 整形均无公开可复现
  派生规范。连接时明确报错且不产出任何字节（有单元
  测试断言），不以猜测格式冒充兼容。
- 若未来公开规范出现，可在 `rust/protocol/src/snell.rs`
  的 `V6OuterLayer::Default` 处接入；在此之前请使用
  version=5 服务端，或在服务端可控时改用
  unshaped/unsafe-raw 并自行验证互通。

## 风险提示

unshaped/unsafe-raw 为语义推导实现，可能与真实 v6
服务端线格式存在差异；unsafe-raw 无加密认证，仅应在
可信链路或外层另有加密时使用。
