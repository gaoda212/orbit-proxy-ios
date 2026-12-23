# 参数编辑覆盖清单

更新：2026-12-22（收尾接线：ShadowQUIC 节点编辑补 username（JLS user_iv，认证区必填）与 udp-over-stream 开关，sni 改伪装域名口径（不支持 off、服务器为 IP 时必填），JLS 无 pin/预期证书名/skip-cert-verify 入口（填了校验明确拒绝）；DNS 热重载生效口径同步。此前同日：UI 编辑入口覆盖审计补缺口：具名段落 [WireGuard 名]/[Tailscale 名]/[Ruleset 名] 按段名动态入口 + 新建入口、节点编辑内直达段内容；[DNS Server]/[DNS Rule]/[Port Forwarding]/[Testing]/[Ponte]/[DHCP]/[Snell Server] 与未知段落由原始文本改为结构化条目编辑；节点通用参数 underlying-proxy/interface/block-quic/test-url/test-timeout/ip-version 表单化；select 组测速字段、规则未知类型与 REJECT-DICT/200/IMG 策略、[General] loglevel 与 GeoIP/ASN 更新间隔补入口。此前：出站模式热生效、节点编辑补齐 AnyTLS/SSR/SSH/MASQUE/Naive/ShadowQUIC/H2-CONNECT/SOCKS5-TLS 凭据入口、规则编辑补齐 DOMAIN-REGEX/HOSTNAME-TYPE/SUBNET/CELLULAR-*/PROCESS-NAME 等类型、REJECT 变体回写不丢、通用参数默认开与 iOS 不支持开关标注）。
菜单分级：一级五 Tab 首页｜策略｜配置｜工具｜设置；
配置 > 内容编辑 为可搜索目录，二级分组固定为
常用｜段落｜具名段落｜工具，
每入口名 = 目标页标题；三级为各段条目列表/表单，
单条编辑全屏呈现。原则：所有可编辑参数都有 UI 入口与编辑界面，
文本编辑器只是兜底；原生配置格式为 Surge 风格段落文本
（[General]/[Proxy]/[Rule]…），不用 YAML 存储/编辑，
Clash YAML 仅作导入转换入口。参考 Surge/FlClash/Pipe 的
功能组织（clean-room 实现，未复制 GPL 代码；仓库保持公开）。

## 覆盖核对

| 段落/参数 | UI 入口 | 增 | 删 | 改 | 开关/排序 |
| --- | --- | --- | --- | --- | --- |
| [General] 全部已知键（loglevel、dns-server、encrypted-dns-server、dot/doq、fake-ip(-range)、always-real-ip、hijack-dns、skip-proxy、proxy/internet-test-url、test-timeout、geoip/asn-db(-update-interval)、http-api、on-demand-ssid/domain、force-http-engine-hosts、ipv6、block-quic、tun2socks） | 配置 > 内容编辑 > 通用参数 | ✅ | ✅ 留空删 | ✅ | ✅ 开关项 |
| [General] 未知键 | 通用参数 > 全部参数（原始行） | ✅ | ✅ | ✅ | — |
| [Proxy] SS/SS2022（encrypt-method/obfs/plugin） | 策略 > + 新增节点 / 节点编辑 | ✅ | ✅ 替代预览+Undo | ✅ 动态字段 | 测速/复制 |
| [Proxy] Trojan（sni/ws/grpc） | 同上 | ✅ | ✅ | ✅ | 同上 |
| [Proxy] VLESS（uuid/flow/REALITY pbk/sid/spx/fp/ws/grpc） | 同上 | ✅ | ✅ | ✅ | 同上 |
| [Proxy] VMess（uuid/encrypt-method/alter-id/ws/grpc） | 同上 | ✅ | ✅ | ✅ | 同上 |
| [Proxy] Hysteria2（obfs/port-range/带宽/alpn/pin） | 同上 | ✅ | ✅ | ✅ | 同上 |
| [Proxy] TUIC（uuid/拥塞控制/alpn/心跳） | 同上 | ✅ | ✅ | ✅ | 同上 |
| [Proxy] Snell（psk/version/userkey/mode/obfs/obfs-host/obfs-uri/udp-port/reuse） | 同上 | ✅ | ✅ | ✅ userkey 敏感字段遮罩 | 同上 |
| [Proxy] ShadowQUIC（username/password JLS 凭据、sni 伪装域名、alpn、congestion-control cubic/bbr/reno、udp-over-stream 开关） | 同上（username/password 在认证区） | ✅ | ✅ | ✅ | udp-over-stream/udp-relay 开关 |
| [Proxy] WireGuard/Tailscale（section-name） | 策略 > 节点编辑 > 段内容 | ✅ | ✅ | ✅ | 同上 |
| [WireGuard 名]（private-key/self-ip/dns-server/mtu/peer/allow-peer-access/listen-port） | 配置 > 内容编辑 > 具名段落 > WireGuard 名（动态列出，含空段）；新建具名段落可新建 | ✅ 首条建段 | ✅ | ✅ 列表遮罩密钥 | — |
| [Tailscale 名]（auth-key/control-url/hostname/accept-routes/accept-dns/exit-node/advertise-*/tags/ephemeral 等） | 策略 > 节点编辑 > 加入 Tailscale（三选一卡片+状态+选项开关）；段内容页兜底 | ✅ 首条建段 | ✅ | ✅ 列表遮罩 auth-key，状态加密落盘 | — |
| [WireGuard 名]（private-key/self-ip/peer 等） | 策略 > 节点编辑 > WireGuard 本机/对端（生成密钥对/公钥复制/peer 表单）；段内容页多 peer | ✅ | ✅ | ✅ 私钥遮罩 | — |
| [Ruleset 名] 内联子规则 | 同上 Ruleset 名 | ✅ 首条建段 | ✅ | ✅ | ✅ 开关/排序 |
| 节点通用参数（underlying-proxy/interface/block-quic/test-url/test-timeout/ip-version） | 策略 > 节点编辑 > 通用参数 | ✅ | ✅ 留空删 | ✅ | — |
| [Proxy] TrustTunnel/SOCKS5/HTTP/HTTPS/DIRECT/REJECT | 同上 | ✅ | ✅ | ✅ | 同上 |
| 节点高级参数（表单未覆盖的 key=value） | 节点编辑 > 高级参数 | ✅ | ✅ | ✅ | — |
| 分享链接导入（ss/trojan/vless/vmess/hy2/tuic/snell/shadowquic…） | 策略 > + 导入分享链接（审查报告） | ✅ | — | — | — |
| [Proxy Group] select/url-test/fallback/load-balance/smart/subnet（成员增删排序、url/interval/timeout/tolerance/policy-path/update-interval/订阅转换 sub-protocols/sub-filter/sub-exclude-filter/sub-rename-pattern/sub-rename-template/高级参数/subnet 条件） | 策略 > 组头编辑 / + 新增策略组 | ✅ | ✅ 替代预览+Undo | ✅ 类型切换 | 用最快/测速 |
| [Rule] 全部类型（DOMAIN/IP/GEOIP/逻辑/RULE-SET 订阅等，未知类型编辑保留） | 配置 > 内容编辑 > 规则 | ✅ 表单+预设 | ✅ Undo | ✅ | ✅ 开关/拖拽排序/搜索/类型+策略筛选 |
| [Host] 本地映射 | 配置 > 内容编辑 > 本地映射 | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| [MITM] enable/hostname/高级参数 | 配置 > 内容编辑 > MITM；设置 > 证书与自动化 > MITM CA 证书 | ✅ | ✅ | ✅ | ✅ 总开关 |
| [URL Rewrite] / [Header Rewrite] / [Body Rewrite] | 配置 > 内容编辑 > 重写 | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| [Map Local] | 配置 > 内容编辑 > Map Local | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| [Script] | 配置 > 内容编辑 > 脚本 | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| [Panel] | 配置 > 内容编辑 > 信息面板 | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| [IP Rewrite] | 配置 > 内容编辑 > 段落 > IP Rewrite | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| [Keystore] | 配置 > 内容编辑 > 段落 > Keystore | ✅ | ✅ | ✅ | — |
| [SSID Setting] | 设置 > 网络场景 > SSID 策略 | ✅ | ✅ | ✅ | — |
| [MTProto]（port/secret/interface/ipv6/dc-config-url/enabled） | 配置 > 内容编辑（可搜索目录）> MTProto（列表遮罩 secret） | ✅ | ✅ | ✅ | enabled 键 |
| [DNS Server] 命名服务器 / [DNS Rule] 有序规则 | 配置 > 内容编辑 > 段落 > DNS Server / DNS Rule | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| [Port Forwarding] | 配置 > 内容编辑 > 段落 > Port Forwarding | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| [Testing] / [Ponte] / [DHCP]（iOS 不生效段保留原文并标注） | 配置 > 内容编辑 > 段落 | ✅ | ✅ | ✅ | — |
| [Snell Server]（iOS 未运行，保留原文） | 配置 > 内容编辑 > 段落 > Snell Server | ✅ | ✅ | ✅ 列表遮罩 psk | — |
| 未知段落（导入保留） | 配置 > 内容编辑 > 段落 > 段名（动态列出） | ✅ | ✅ | ✅ | ✅ 开关/排序 |
| 模块 .sgmodule（开关/更新/删除/文本编辑） | 配置 > 配置库（模块开关）/ 导入导出（导入） | ✅ 导入 | ✅ | ✅ 文本编辑 | ✅ 开关 |
| 多配置（新建/复制/重命名/删除/切换/托管导入更新） | 配置 > 配置库 | ✅ | ✅ | ✅ | ✅ 版本快照≤30 |
| 配置导入导出（文件/剪贴板/URL/订阅/分享/复制） | 配置 > 导入导出 | ✅ | — | — | 导入审查 |
| 原始文本（行号/高亮/诊断定位） | 配置 > 内容编辑 > 编辑配置（校验报告行点按直达出错行） | ✅ | ✅ | ✅ | 报错点行跳转 |

## 保存与生效

- 所有结构化编辑先校验整份配置，新增错误则拒绝保存并报错，
  原配置不丢；保存前自动留版本快照。
- 保存后经 Darwin 通知热重载 Tunnel（节点/组/规则/重写/脚本
  即时生效）；DNS 上游/Fake-IP/[Host]/[DNS Rule] 已支持热重载
  （快照整组替换 + 清缓存，不重启隧道）；MITM CA/网络设置
  仍需重启连接，UI 文案已注明。

## 内存与日志

- 扩展内存目标常驻远低于约 50MB：并发连接上限 256、UDP 会话
  512、DNS 并发 64/缓存 2048、Fake-IP LRU 8192、MITM 叶子
  缓存 128、流量记录 500、日志文件环形 2MB/内存环 1000 条；
  内存压力时主动释放 DNS 缓存；每 60 秒记录 phys_footprint。
- 日志分级/分类、App+Tunnel 双进程汇聚、脱敏、UI 筛选/搜索/
  暂停/清空/导出（工具 > 运行日志）。
