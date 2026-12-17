# Orbit 功能矩阵

更新：2026-12-17。参照 Surge 公开手册（manual.nssurge.com）的功能描述与
配置格式做互操作自研，未复制专有代码、图标或文案。

状态说明：

- **已实现**：此前已完成且有测试/CI 覆盖。
- **本次补齐**：2026-12-17 阶段一 + 手册差距补齐中新增。
- **平台限制**：iOS 无公开 API 或扩展模型不允许，注明原因，不假装。
- **暂缓**：iOS 可做但本阶段未做，注明原因与后续方向。

> 真机未验证是全局前提：以下「已实现/本次补齐」均指代码 + 单元测试 +
> CI 编译结论，隧道实际转发、MITM 信任链、扩展内存需真机实测。

## 配置格式与 Profile

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| INI 段落、# / ; / // 注释、引号值 | 本次补齐 | ; 整行注释与引号剥离补齐；行内注释仅空格+# |
| `#!include` 分离段落 | 暂缓 | 需多文件 Profile 存储模型，待多配置切换后评估 |
| Managed / Team Profile（远程托管配置） | 暂缓 | 无服务端与签名校验设计 |
| 多配置切换（新建/复制/重命名/删除/切换） | 本次补齐 | App Group JSON 库，激活文本同步 Tunnel |
| 模块 .sgmodule 导入解析 | 本次补齐 | 元数据/参数/段落合并；独立开关与订阅更新暂缓 |
| 配置校验报告（重名/环引用/引用缺失） | 本次补齐 | 跨类重名、保留名、组环、脚本/Panel/Host 引用校验 |

## [General]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| dns-server（多服务器、IP:port、IPv6） | 已实现 | system 项忽略并日志（扩展内无系统解析器入口） |
| encrypted-dns-server（DoH） | 本次补齐 | 多个 https DoH 逐个尝试；DoQ/DoT/DoH3 暂缓（QUIC 栈已入 Rust 协议库，DNS 接入待迁移阶段） |
| fake-ip / fake-ip-range | 已实现 | 默认关 |
| always-real-ip | 本次补齐 | Fake-IP 下命中域名真实解析 |
| hijack-dns | 本次补齐 | UDP/53 恒拦截，该键作显式声明 |
| ipv6 防泄漏开关 | 已实现 | 默认关 |
| block-quic | 本次补齐 | all / all-proxy / per-policy（近似非 DIRECT）丢弃 UDP/443 |
| proxy-test-url / internet-test-url / test-timeout | 本次补齐 | 测速 URL/超时解析顺序接入 |
| skip-proxy | 本次补齐 | NEProxySettings exceptionList |
| loglevel | 已实现 | 解析保留；日志分级过滤未做（NSLog 全量） |
| tun2socks 开关（本实现特有） | 已实现 | Rust 内核默认关 |
| RUST_PROTOCOLS_ENABLED 开关（本实现特有） | 本次补齐 | Vision/Hy2/TUIC/Snell/WireGuard/Tailscale/TrustTunnel Rust 协议默认关，与 tun2socks 共用单一静态库，见 architecture.md |
| geoip-db-url / asn-db-url（本实现特有） | 本次补齐 | Surge 内置库；本实现需用户提供 MMDB |
| SSID Setting 段 | 暂缓 | SSID 判定受平台限制，见 subnet |
| Ponte / Port Forwarding / DHCP / Snell Server / MTProto | 平台限制/暂缓 | iOS 扩展无法监听局域网服务/做 DHCP；服务端类功能不在代理客户端范围 |
| Keystore 段 | 暂缓 | 客户端证书统一管理未做 |

## [Proxy] 节点协议

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| direct / reject（含 reject-tinygif/dict/200 别名） | 本次补齐 | 别名解析为 REJECT；合成响应语义仅 HTTP 路径 |
| http / https / socks5（含 UDP ASSOCIATE） | 已实现 | |
| Shadowsocks AEAD + UDP | 已实现 | 旧流加密暂缓 |
| Shadowsocks 2022（SIP022）TCP+UDP | 本次补齐 | 三方法；自研 BLAKE3；多用户 iPSK 暂缓明确报错 |
| ss plugin（simple-obfs http/tls） | 本次补齐 | v2ray-plugin 等明确报错；obfs 仅 TCP；未与真实 obfs-server 实测 |
| Trojan（TLS / WS / gRPC） | 本次补齐 | WS/gRPC 本次新增 |
| VLESS（TCP/TLS/WS/gRPC） | 本次补齐 | gRPC 批次 A 新增 |
| VLESS flow=xtls-rprx-vision | 本次补齐 | padding 编解码 Rust 实现（批次 B），需 RUST_PROTOCOLS_ENABLED=1 编入（默认关）；仅 TCP+TLS；未与真实 Xray 实测 |
| VLESS REALITY | 本次补齐 | Rust 自研 TLS 1.3 完整握手（X25519MLKEM768+X25519 双份额、session_id 密封、Ed25519 证书 HMAC+CertificateVerify+Finished、三套件 record、pbk/sid/spx/fp、Vision 对接），需开关编入；fp 近似非 uTLS 复刻；无 HRR/gRPC 组合；回环假服务端验证，未与真实 Xray 实测 |
| Hysteria2 | 本次补齐 | Rust QUIC（批次 B，需开关编入）：HTTP/3 认证/TCP/UDP 分片重组/Salamander/端口跳跃/带宽广告+BBR 近似/pinSHA256；Brutal/Gecko/ECH 未实现明确报错；未与真实服务端实测 |
| TUIC v5 | 本次补齐 | Rust QUIC（批次 B，需开关编入）：exporter 认证/TCP/UDP native+quic 双模式/分片重组/Heartbeat；0-RTT 未启用明确标注 |
| VMess AEAD（alterId=0，TCP/TLS/WS/gRPC） | 本次补齐 | aes-128-gcm/chacha20-poly1305/none；alterId!=0 明确报错；UDP 未实现 |
| gRPC gun 传输 | 本次补齐 | 手写 HTTP/2+HPACK；multiMode/压缩明确报错；未与真实服务端实测 |
| Snell v5（v4 同线格式） | 本次补齐 | Rust（批次 C，需开关编入）：Argon2id+AES-128-GCM 帧/padding swap、connect/reuse/UDP-over-TCP、obfs=http；QUIC Proxy Mode 与 reuse 连接池未实现；未与真实 snell-server 实测 |
| Snell v6 | 暂缓 | 内层密码学/帧头已确认与 v5 相同、mode/obfs 配置面已实现；PSK 派生整形外层无公开可复现规范，连接明确报错不冒充兼容 |
| WireGuard | 本次补齐 | Rust（批次 C，需开关编入）：Noise IKpsk2/cookie/rekey/keepalive/allowed-ips、smoltcp 客户端栈 TCP+UDP、隧道内 DNS；underlying-proxy/allow-peer-access/listen-port/prefer-ipv6/Keystore 未实现明确报错；未与真实 peer 实测 |
| Tailscale（客户端子集） | 本次补齐 | Rust（批次 D，需开关编入）：auth-key 注册/netmap 增量/DERP 中继/disco+STUN 直连尝试/MagicDNS/出口节点/子网路由，优先兼容 Headscale；interactive-login/allow-peer-access/advertise-*/完整 magicsock/身份持久化（未配密钥时）未实现明确报错；未与真实 Tailscale/Headscale 实测 |
| TrustTunnel | 本次补齐 | Rust（批次 D，需开关编入）：H2 优先/H3、Basic 认证/_check/TCP/_udp2 UDP、tt:// 深链；ICMP 仅编解码未转发，anti-dpi/client-random/TLS 指纹/subscription 拉取未实现明确报错；未与真实 endpoint 实测 |
| 节点参数 test-url / underlying-proxy / interface 等 | 暂缓 | 参数原样保留不丢弃；underlying-proxy 链式代理未实现 |
| policy-path 订阅（节点行/URI/base64） | 已实现 | 含 snell/wireguard/trusttunnel/tt/tailscale URI 与 [WireGuard]/[Tailscale] 段；Clash YAML 暂缓 |
| 订阅链接一键导入 UI | 本次补齐 | 生成新配置或合并，链接不进日志 |

## [Proxy Group]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| select | 已实现 | |
| url-test（interval/tolerance/timeout） | 已实现 | TCP/经代理 HTTP 两种测速模式本次补齐 |
| fallback | 已实现 | |
| load-balance（persistent） | 本次补齐 | 可用成员轮询；persistent 同目标固定（进程内） |
| smart | 本次补齐 | 延迟加权近似，非 Surge Smart 完整算法，校验警告 |
| subnet / ssid | 本次补齐 | TYPE/default 可判定；SSID/BSSID/ROUTER/MCCMNC 平台限制不命中 |
| 组嵌套、环检测 | 本次补齐 | 配置期报错 + 运行时深度上限 |
| policy-regex-filter | 暂缓 | 参数保留未生效 |

## [Rule]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD | 已实现 | |
| DOMAIN-WILDCARD（* ? 字符类） | 本次补齐 | DP 匹配无回溯爆炸 |
| DOMAIN-SET / RULE-SET（远程） | 已实现 | 本地文件集暂缓；内置 LAN 集暂缓 |
| IP-CIDR / IP-CIDR6 / no-resolve | 已实现 | 域名不解析，天然 no-resolve 语义 |
| GEOIP（含 UNKNOWN） | 本次补齐 | 需 geoip-db-url；仅 IP 字面量 |
| IP-ASN（含 UNKNOWN） | 本次补齐 | 需 asn-db-url ASN MMDB |
| DEST-PORT（范围/比较表达式） | 本次补齐 | |
| SRC-PORT / IN-PORT / SRC-IP | 本次补齐 | HTTP/UDP/DNS/TUN 路径按可得上下文填充 |
| PROTOCOL（HTTP/HTTPS/TCP/UDP/DOH） | 本次补齐 | QUIC/STUN/DOQ 等无法判定不命中并警告 |
| USER-AGENT | 本次补齐 | 仅 HTTP 代理路径且客户端带 UA |
| URL-REGEX | 本次补齐 | 仅普通 HTTP 完整 URL |
| PROCESS-NAME / DEVICE-NAME / MAC-ADDRESS | 平台限制 | iOS 无公开 API，永不命中 + 校验警告 |
| SCRIPT（type=rule） | 本次补齐 | 同步求值上限 5 秒，失败不命中 |
| AND / OR / NOT 逻辑组合（嵌套/RULE-SET 子规则） | 本次补齐 | 深度上限 10 |
| FINAL | 已实现 | 非末尾警告 |
| pre-matching / notification 规则参数 | 暂缓 | 参数保留未生效 |

## [Host] 本地 DNS 映射

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 固定 IP、通配 pattern | 本次补齐 | 首个命中生效 |
| 别名域名 | 本次补齐 | 上游解析别名后换回问题段 |
| server: 指定上游（含 DoH） | 本次补齐 | |
| script: DNS 脚本 | 本次补齐 | addresses/servers 两种结果 |
| RULE-SET:/DOMAIN-SET: 前缀 | 暂缓 | |

## HTTP 处理

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| [URL Rewrite] 302/307/reject 系 | 已实现 | 正则安全防护本次补齐 |
| [Header Rewrite] add/del/replace | 已实现 | 普通 HTTP 请求阶段 + MITM 两阶段；普通 HTTP 响应阶段仅 Body Rewrite 缓冲路径附带 |
| [Body Rewrite] 正则替换 | 本次补齐 | 普通 HTTP + MITM，UTF-8、4 MiB 上限 |
| [Body Rewrite] jq | 本次补齐 | 子集：路径赋值/del/|=字面量；完整 jq 暂缓 |
| [Map Local] text/tiny-gif/base64/file | 本次补齐 | 普通 HTTP + MITM；file 上限 8 MiB |
| [IP Rewrite] | 暂缓 | |
| force-http-engine-hosts 等 Host List 参数 | 暂缓 | |

## [MITM]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 本地 CA 自签、叶子证书、TLS 终止 HTTP/1.1 | 已实现 | 仅 DIRECT 节点解密 |
| hostname 通配/排除 | 已实现 | |
| ca-p12 / ca-passphrase 导入 | 本次补齐 | 失败日志 + 回退本地 CA；私钥不落 Keychain |
| skip-server-cert-verify | 已实现 | |
| h2 MITM / QUIC 解密 | 暂缓 | 无 HTTP/2 终止栈 |
| 代理节点上 MITM 再加密 | 平台限制 | 字节流之上无公开 TLS 客户端 API，透传 + 日志 |
| CA 导出与安装引导 | 已实现 | |

## [Script] 与脚本 API

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| http-request / http-response | 已实现 | MITM 路径；普通 HTTP 路径暂缓 |
| cron / generic | 已实现 | 后台不保证准点（iOS 限制） |
| rule / dns | 本次补齐 | |
| event | 本次补齐 | $event 注入；系统事件触发源有限，手动/调度触发 |
| pattern 含逗号解析 | 本次补齐 | 引号或未引号合并 |
| $request/$response/$done/$argument/$script | 已实现 | |
| $trigger/$input/$cronexp/$event/$domain | 本次补齐 | |
| $environment / $network | 本次补齐 | SSID/BSSID/运营商平台限制给 null |
| $utils.geoip/ipasn/ipaso/ungzip | 本次补齐 | 需对应 MMDB；ungzip 输入 base64 |
| $surge.setSelectGroupPolicy/setOutboundMode/logbook | 本次补齐 | 出站模式 rule/direct/global-proxy |
| $httpClient（get/post/put/delete/head/patch/options） | 本次补齐 | insecure/auto-redirect/binary-mode；流式限长 |
| $notification / $persistentStore / console / setTimeout | 已实现 | |
| $httpAPI | 暂缓 | 无本地 HTTP API 服务，回调明确报错 |
| $intent（快捷指令） | 暂缓 | 恒 null |
| binary-body-mode / WebView 引擎 | 暂缓 | body 仅 UTF-8 |
| JS 死循环硬中断 | 平台限制 | JavaScriptCore 无公开中断 API，看门狗只放行调用方 |

## [Panel]、通知、Widget、按需连接

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| [Panel] 静态面板 | 本次补齐 | 策略页 + 配置页展示 |
| [Panel] 动态脚本面板 | 本次补齐 | 手动刷新 + update-interval 进入页面刷新 |
| 本地通知（脚本） | 已实现 | 需主 App 授权 |
| 规则命中通知 | 暂缓 | |
| On Demand 按需连接 | 本次补齐 | any-interface 规则；SSID/域名细则暂缓 |
| Widget 桌面小组件 | 暂缓 | 评估结论：需新增 WidgetKit target + App Group 共享 + 签名配置，未真机验证前风险大，先不硬做 |
| VPN 状态与流量统计 | 已实现 | 累计/速率估算/请求日志；逐包实时暂缓 |

## DNS / Fake-IP / 数据库

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 明文多上游、TC 截断 TCP 回退 | 本次补齐 | |
| DoH（RFC 8484） | 已实现 | 多服务器本次补齐 |
| Fake-IP + 域名还原 | 已实现 | |
| DNS REJECT NXDOMAIN | 已实现 | |
| GeoIP MMDB 读取/下载/换源失败保留旧库 | 本次补齐 | 状态持久化 + 设置页展示 |
| ASN MMDB | 本次补齐 | 需 asn-db-url |
| DNS 缓存/预取/分流统计 | 暂缓 | |

## 健壮性（阶段一）

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| App/Tunnel 共享文件协调 | 本次补齐 | flock + NSFileCoordinator + 原子写 |
| UDP/DNS 背压与并发上限 | 本次补齐 | 超限丢弃 + 日志限频 |
| 脚本看门狗不含排队时间 | 本次补齐 | 死循环占队列的取舍已注明 |
| $httpClient 大响应流式限长 | 本次补齐 | 8 MiB 上限即时取消 |
| 重写/脚本/URL-REGEX 正则防护 | 本次补齐 | 长度/嵌套量词/输入上限，非完备证明 |
| iPad 分栏 | 本次补齐 | regular size class NavigationSplitView |

## 外部资源与工具

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| RULE-SET/DOMAIN-SET/policy-path/脚本远程缓存刷新 | 已实现 | 手动刷新后运行中 Tunnel 需重启 |
| HTTP 捕获与请求查看器 | 已实现 | 请求日志列表/过滤/详情；完整抓包（body 查看）暂缓 |
| HTTP API / CLI | 平台限制/暂缓 | iOS 无 CLI；本地 HTTP API 未做 |
| 诊断/测速工具 | 已实现 | 节点测速、远程资源刷新、校验报告 |
