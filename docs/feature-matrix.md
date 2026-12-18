# Orbit 功能矩阵

更新：2026-12-18（全部框架完成轮：REALITY、全协议 UDP、功能补齐、UI 美化与菜单优化；系统测试与 CI 修绿排 2026-12-18 白天）。参照 Surge 公开手册（manual.nssurge.com）的功能描述与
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
| `#!include` 分离段落 | 本次补齐 | `#!include <配置名> [段落]` 从配置库展开，递归深度 4 + 环检测；缺失留注释占位 |
| Managed / Team Profile（远程托管配置） | 本次补齐 | URL 导入 + 手动更新（sourceURL 记录）；服务端签名校验未做，导入时明确提示 |
| 多配置切换（新建/复制/重命名/删除/切换） | 本次补齐 | App Group JSON 库，激活文本同步 Tunnel |
| 模块 .sgmodule 导入解析 | 本次补齐 | 独立存储 + 开关 + URL 更新 + 删除，启用模块按序合并到生效配置；参数 arguments 保留 |
| 配置校验报告（重名/环引用/引用缺失） | 本次补齐 | 跨类重名、保留名、组环、脚本/Panel/Host 引用校验 |

## [General]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| dns-server（多服务器、IP:port、IPv6） | 已实现 | system 项忽略并日志（扩展内无系统解析器入口） |
| encrypted-dns-server（DoH/DoT/DoQ） | 本次补齐 | https DoH 多个逐个尝试；tls:// DoT（ALPN dot）；quic:// DoQ（Rust RFC 9250，需开关编入）；加密配置后不降级明文；DoH3 暂缓 |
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
| geoip-db-url / asn-db-url | 本次补齐 | 内置 DB-IP Country/ASN Lite（CC BY 4.0，CI 下载打包，mmap）；用户 URL 可覆盖并按间隔更新，=none 关闭，=bundled 强制内置 |
| SSID Setting 段 | 本次补齐 | 解析保留 + subnet SSID 条件接线；当前 SSID 获取受平台限制（NEHotspotNetwork 需权限/真机），未取到时不命中 |
| Ponte / Port Forwarding / DHCP / Snell Server / MTProto | 平台限制/暂缓 | iOS 扩展无法监听局域网服务/做 DHCP；服务端类功能不在代理客户端范围 |
| Keystore 段 | 本次补齐 | 解析 + base64 PKCS#12 身份导入（SecPKCS12Import）；https 节点客户端证书接线见限制 |

## [Proxy] 节点协议

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| direct / reject（含 reject-tinygif/dict/200 别名） | 本次补齐 | 别名解析为 REJECT；合成响应语义仅 HTTP 路径 |
| http / https / socks5（含 UDP ASSOCIATE） | 已实现 | |
| Shadowsocks AEAD + UDP | 已实现 | 旧流加密本次补齐：aes-*-cfb/ctr、chacha20(-ietf)、salsa20、rc4-md5（无完整性，仅兼容）；UDP 仅 AEAD/2022 |
| Shadowsocks 2022（SIP022）TCP+UDP | 本次补齐 | 三方法；自研 BLAKE3；多用户 iPSK 暂缓明确报错 |
| ss plugin（simple-obfs http/tls） | 本次补齐 | v2ray-plugin 等明确报错；obfs 仅 TCP；未与真实 obfs-server 实测 |
| Trojan（TLS / WS / gRPC） | 本次补齐 | TCP + UDP ASSOCIATE（cmd=0x03，逐报地址头+长度）；udp-relay=false 明确拒绝 |
| VLESS（TCP/TLS/WS/gRPC） | 本次补齐 | TCP + UDP（cmd=2，2 字节长度分帧，非 XUDP/mux）；Vision UDP 不走 padding，udp443 变体本地策略 |
| VLESS flow=xtls-rprx-vision | 本次补齐 | padding 编解码 Rust 实现（批次 B），需 RUST_PROTOCOLS_ENABLED=1 编入（默认关）；仅 TCP+TLS；未与真实 Xray 实测 |
| VLESS REALITY | 本次补齐 | Rust 自研 TLS 1.3 完整握手（X25519MLKEM768+X25519 双份额、session_id 密封、Ed25519 证书 HMAC+CertificateVerify+Finished、三套件 record、pbk/sid/spx/fp、Vision 对接）+ UDP（cmd=2 同连接）；需开关编入；fp 近似非 uTLS 复刻；无 HRR/gRPC 组合；回环假服务端验证，未与真实 Xray 实测 |
| Hysteria2 | 本次补齐 | Rust QUIC（需开关编入）：HTTP/3 认证/TCP/UDP 分片重组/Salamander+Gecko obfs/端口跳跃/pinSHA256；Brutal 固定速率拥塞（丢包补偿，cc=brutal 或 upload 带宽）；ECH GREASE + ech-config-list 真 ECH（自研 HPKE）；未与真实服务端实测 |
| TUIC v5 | 本次补齐 | Rust QUIC（需开关编入）：exporter 认证/TCP/UDP native+quic 双模式/分片重组/Heartbeat；reduce-rtt 启用 0-RTT early data + 会话票据缓存（重放风险自担）；ECH 同 Hy2 |
| VMess AEAD（alterId=0，TCP/TLS/WS/gRPC） | 本次补齐 | aes-128-gcm/chacha20-poly1305/none；alterId!=0 明确报错；UDP cmd=2 本次补齐 |
| gRPC gun 传输 | 本次补齐 | 手写 HTTP/2+HPACK；multiMode/压缩明确报错；未与真实服务端实测 |
| Snell v5（v4 同线格式） | 本次补齐 | Rust（需开关编入）：Argon2id+AES-128-GCM 帧/padding swap、connect/reuse 连接池（60s 空闲、每节点 8 条）/UDP-over-TCP、obfs=http；QUIC Proxy Mode 无公开可复现规范未实现（QUIC 走 UDP-over-TCP）；未与真实 snell-server 实测 |
| Snell v6 | 暂缓 | 内层密码学/帧头已确认与 v5 相同、mode/obfs 配置面已实现；PSK 派生整形外层无公开可复现规范，连接明确报错不冒充兼容 |
| WireGuard | 本次补齐 | Rust（需开关编入）：Noise IKpsk2/cookie/rekey/keepalive/allowed-ips、smoltcp 客户端栈 TCP+UDP、隧道内 DNS；allow-peer-access 入站 TCP 转发本机同端口；wg-listen-port 参数接线（服务端模式未完整）；underlying-proxy/prefer-ipv6/Keystore 明确报错；未与真实 peer 实测 |
| Tailscale（客户端子集） | 本次补齐 | Rust（需开关编入）：auth-key 注册/netmap 增量/DERP 中继/disco+STUN 直连尝试/MagicDNS/出口节点/子网路由，优先兼容 Headscale；身份密钥 App Group 持久化；interactive-login（AuthURL 轮询注册，URL 经日志/错误信息呈现）；allow-peer-access/advertise-*/完整 magicsock 未完整；未与真实 Tailscale/Headscale 实测 |
| TrustTunnel | 本次补齐 | Rust（需开关编入）：H2 优先/H3、Basic 认证/_check/TCP/_udp2 UDP、tt:// 深链；多 endpoint 故障转移 + subscription-url 拉取；ICMP echo 转发框架（_icmp 流）；anti-dpi/client-random 以填充头近似（非完整规范）；TLS 指纹伪装明确报错；未与真实 endpoint 实测 |
| 节点参数 test-url / underlying-proxy / interface 等 | 本次补齐 | underlying-proxy 链式代理：Swift 协议（http/https/socks5/ss/trojan/vless/vmess）经前置节点建连再握手，深度上限防环；Rust 协议（QUIC/WG 等）underlying 明确报错；interface 平台限制保留 |
| policy-path 订阅（节点行/URI/base64/Clash YAML） | 本次补齐 | 含各协议 URI 与 [WireGuard]/[Tailscale] 段；Clash YAML proxies 子集解析（ss/trojan/vless/vmess/hy2/tuic/snell/wg/http/socks5） |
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
| policy-regex-filter | 本次补齐 | 组解析时按正则过滤成员，过滤为空保留原成员 |

## [Rule]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD | 已实现 | |
| DOMAIN-WILDCARD（* ? 字符类） | 本次补齐 | DP 匹配无回溯爆炸 |
| DOMAIN-SET / RULE-SET（远程/本地/LAN） | 本次补齐 | 远程下载缓存；本地文件集（App Group RuleSets/）；内置 LAN 集（私网/保留 CIDR + .local） |
| IP-CIDR / IP-CIDR6 / no-resolve | 本次补齐 | 域名经 DNS 解析缓存（A 记录回填）可命中 IP 类规则；no-resolve 跳过缓存匹配；缓存未命中不主动解析 |
| GEOIP（含 UNKNOWN） | 本次补齐 | 需 geoip-db-url；IP 字面量 + 已解析域名缓存 |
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
| pre-matching / notification 规则参数 | 本次补齐 | pre-matching 规则优先求值；notification=true 命中发本地通知（60s 节流） |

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
| [IP Rewrite] | 本次补齐 | 目标地址改写（from = to / from -> to），普通 HTTP 路径生效 |
| force-http-engine-hosts | 本次补齐 | 命中主机强制 MITM 路径（仍需 CA 信任） |

## [MITM]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 本地 CA 自签、叶子证书、TLS 终止 HTTP/1.1 | 本次补齐 | DIRECT 与代理节点均可解密：代理节点经 SecureTransport 自定义 IO 在字节流上再加密上行 |
| hostname 通配/排除 | 已实现 | |
| ca-p12 / ca-passphrase 导入 | 本次补齐 | 失败日志 + 回退本地 CA；私钥不落 Keychain |
| skip-server-cert-verify | 已实现 | |
| h2 MITM / QUIC 解密 | 暂缓 | 无 HTTP/2 终止栈；MITM ALPN 仅 http/1.1，h2 客户端回退或透传 |
| 代理节点上 MITM 再加密 | 本次补齐 | TLSClientStream（SecureTransport 已弃用但可用）+ 系统证书校验/skip 开关；未真机验证 |
| CA 导出与安装引导 | 已实现 | |

## [Script] 与脚本 API

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| http-request / http-response | 本次补齐 | MITM + 普通 HTTP 两路径；普通 HTTP 响应脚本需缓冲时 keep-alive 受限 |
| cron / generic | 已实现 | 后台不保证准点（iOS 限制） |
| rule / dns | 本次补齐 | |
| event | 本次补齐 | $event 注入；系统事件触发源有限，手动/调度触发 |
| pattern 含逗号解析 | 本次补齐 | 引号或未引号合并 |
| $request/$response/$done/$argument/$script | 已实现 | |
| $trigger/$input/$cronexp/$event/$domain | 本次补齐 | |
| $environment / $network | 本次补齐 | SSID/BSSID/运营商平台限制给 null |
| $utils.geoip/ipasn/ipaso/ungzip | 本次补齐 | 默认内置 DB-IP Lite 库；ungzip 输入 base64 |
| $surge.setSelectGroupPolicy/setOutboundMode/logbook | 本次补齐 | 出站模式 rule/direct/global-proxy |
| $httpClient（get/post/put/delete/head/patch/options） | 本次补齐 | insecure/auto-redirect/binary-mode；流式限长 |
| $notification / $persistentStore / console / setTimeout | 已实现 | |
| $httpAPI | 本次补齐 | 进程内 LocalAPI 分派（配置/策略组/出站/流量/请求/DNS flush/模块）；回调 (error,{status},json) |
| $intent（快捷指令） | 本次补齐 | App Intents（开关 VPN/状态查询 + App Shortcuts）；隧道脚本内无快捷指令上下文仍 null 并注明 |
| binary-body-mode | 本次补齐 | $request/$response.body 以 Uint8Array 注入，$done 可回 Uint8Array；WebView 引擎暂缓 |
| JS 死循环硬中断 | 平台限制 | JavaScriptCore 无公开中断 API，看门狗只放行调用方 |

## [Panel]、通知、Widget、按需连接

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| [Panel] 静态面板 | 本次补齐 | 策略页 + 配置页展示 |
| [Panel] 动态脚本面板 | 本次补齐 | 手动刷新 + update-interval 进入页面刷新 |
| 本地通知（脚本） | 已实现 | 需主 App 授权 |
| 规则命中通知 | 本次补齐 | notification=true 规则参数，60s 节流 |
| On Demand 按需连接 | 本次补齐 | any-interface + on-demand-ssid（WiFi SSID 匹配）+ on-demand-domain（DNS 搜索域匹配） |
| Widget 桌面小组件 | 本次补齐 | WidgetKit target（small/medium）：连接状态 + 流量累计，App Group 共享；签名/App Group 配置需真机验证 |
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
| DNS 缓存/统计 | 本次补齐 | 响应缓存（TTL 钳制 5–3600s、2048 条上限、命中/未命中计数）；预取暂缓 |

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
| HTTP 捕获与请求查看器 | 本次补齐 | 请求日志列表/过滤/详情 + body 预览字段（截断 4K，缓冲路径填充）；完整抓包暂缓 |
| HTTP API / CLI | 本次补齐 | [General] http-api = key@127.0.0.1:port 本地回环 API（X-Key 鉴权）；iOS 无 CLI |
| 诊断/测速工具 | 已实现 | 节点测速、远程资源刷新、校验报告 |

## UI 与菜单（2026-12-18）

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 原生液态玻璃 UI | 本次补齐 | 系统 glassEffect/材质，iOS 26 门控、低版本 ultraThinMaterial 回退；统一 OrbitTheme 设计系统、深浅色、动画、空状态 |
| 一级菜单 | 本次补齐 | Tab：首页/策略/请求/配置/设置；iPad 分栏侧栏同构 |
| 二级菜单 | 本次补齐 | 规则/模块/脚本/重写从配置页进入；策略详情、请求详情、设置分组层级统一，返回路径一致 |
