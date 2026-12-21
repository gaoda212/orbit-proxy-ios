# 手册功能代码审计（Surge / FlClash / Pipe）

审计日期：2026-12-18。方法：逐项对照三家公开手册
（manual.nssurge.com、getpipe.today/manual、
FlClash GitHub concord-net/FlClash，仅参考设计不搬 GPL 代码），
核对**代码实现**是否存在、行为是否与手册一致、UI 入口是否明显；
缺失的补实现，行为不一致的修正。本轮全部代码修改尚未经
GitHub Actions CI 编译验证（本地无 Swift/Rust 工具链），
新增单元测试 `Tests/ManualAuditTests.swift` 供 CI 跑。

状态图例：✅ 已实现且行为一致；🔧 本次修复/补实现；
⚠️ 部分实现（注明缺口）；⛔ 平台限制（iOS 不可行，如实标注不冒充）；
❌ 未实现（明确报错而非静默）。

## 一、配置格式与解析（Surge）

| 手册项 | 代码位置 | 状态 | 本次修复 |
|---|---|---|---|
| 全部段落 [General]…[Ruleset 名] | Core/SurgeParser.swift、Core/Models.swift | 🔧 | 新增 [Ruleset 名] 内联段、[Testing]、[Port Forwarding]、[Ponte]、[DHCP]、[Snell Server]、[MTProto]、[DNS Server]、[DNS Rule] 识别；未知段落原样保留不报错（手册要求） |
| 注释 # ; // 整行与行内（分隔符前空格） | SurgeParser.stripComment | 🔧 | 行内 ` #`/`;`/` //` 引号感知剥离（旧仅 ` #`） |
| 引号值转义 `\"` `\\` | SurgeParser.unquote | 🔧 | 补转义处理 |
| 行需求 `#!REQUIREMENT` 前/后置、`//!REQUIREMENT`、`#!IOS-ONLY` 等 | Core/Requirement.swift（新） | 🔧 | 完整表达式求值：CORE_VERSION（6.013.000 编码）、SYSTEM、SYSTEM_VERSION、DEVICE_MODEL、LANGUAGE、DEVICE_NAME；运算符 =/==/>=/=>/<=/=< />/</!=/<>/AND/&&/OR/\|\|/NOT/!/BEGINSWITH/CONTAINS/ENDSWITH/LIKE/MATCHES |
| #!include 配置库展开/通配命名段 | Core/ProfileInclude.swift | ✅ | 递归深度 4 + 环检测（审计前已有） |
| [General] 旧键归一（doh-server、geoip-maxmind-url、dns-server 内加密 URL） | SurgeParser.normalizeGeneral | 🔧 | 加密 URL 自动移入 encrypted-dns-server |
| [General] 全键 UI 表单 | App/SectionEditorViews.swift | 🔧 | 扩至手册键（dns-final/strategy、tun routes、ipv6-vif、proxy-test-udp、external-controller-access、wifi 端口/auth、compatibility-mode、udp-policy-not-supported-behaviour、always-raw-tcp-hosts、direct-region 等）；删非手册键 dot-server/doq-server/loglevel；block-quic 改枚举 Picker（per-policy/all-proxy/all/always-allow，旧 true/false 映射） |
| tun-included/excluded-routes | Tunnel/PacketTunnelProvider.swift | 🔧 | CIDR→NEIPv4Route 接线 |
| ipv6-vif disabled/auto/always（旧 off） | PacketTunnelProvider | 🔧 | always 启用、disabled/off 强制关 |
| exclude-simple-hostnames、compatibility-mode 0–5 | PacketTunnelProvider | 🔧 | 接线（2=仅 VIF 不设系统代理） |
| hide-vpn-icon | PacketTunnelProvider | ⛔ | iOS 无公开 API，记日志说明 |
| include-all-networks/local-networks/apns/cellular-services/device-communication | App/VPNManager.swift | 🔧 | 仅 include-all 时设 exclude*，避免默认副作用 |
| auto-suspend | VPNManager | 🔧 | → disconnectOnSleep |
| allow-wifi/hotspot-access、wifi-access-http-port 6152、wifi-access-http-auth | Tunnel/LocalProxyServer.swift | 🔧 | 全接口绑定/第二监听器、Basic 407、proxy-restricted-to-lan（默认 true）来源校验 |
| wifi-access-socks5-port 6153 | Tunnel/Socks5Server.swift（新） | 🔧 | SOCKS5 入站 CONNECT + UDP ASSOCIATE（专用中继端口、FRAG 丢弃、首包定策略） |
| http-api / external-controller-access 别名 | PacketTunnelProvider | 🔧 | 别名接线 |
| http-api-tls | Tunnel/LocalAPIServer.swift、PacketTunnelProvider | 🔧 | MITM CA 为 127.0.0.1 签叶子做 TLS 监听；签发失败不启动 API、不降级明文；客户端须信任 Orbit MITM CA，未真机验证 |
| show-error-page-for-reject 默认 false | LocalProxyServer | 🔧 | 旧默认 true 修正 |
| geoip 自动更新开关、udp-priority、force-http-engine-hosts | Core/GeoIP.swift、Tunnel/UDPRelay.swift、Tunnel/LocalProxyServer.swift | 🔧 | disable-geoip-db-auto-update 消费（自动刷新只用缓存/内置，手动 force 仍下载）；udp-priority 此前已接线；force-http-engine-hosts 改 Host List 语义（-排除首命中/:port/通配） |

## 二、协议与分享链接（Surge）

| 手册项 | 代码位置 | 状态 | 本次修复 |
|---|---|---|---|
| http/https、socks5、ss/ss2022、snell v1–5、vmess、trojan、tuic、hysteria2、vless（Vision/gRPC）、wireguard、tailscale、trust-tunnel | Core/Upstream.swift 等 | ✅ | 审计前已有，含 REALITY 完整握手 |
| socks5-tls | Upstream | 🔧 | TLS+SOCKS5 握手分派 |
| h2-connect | Core/ExtraProtocols.swift | 🔧 | HTTP/2 CONNECT + CONNECT-UDP（RFC 9298 扩展 CONNECT + RFC 9297 capsule、窗口补回、UDPRelay 接线，udp-relay=true 才启用）；未与真实服务端互通验证 |
| anytls v2 | ExtraProtocols、Tunnel/UDPRelay.swift | 🔧 | sha256 认证、帧协议、心跳、UDP over TCP；reuse=true 会话池多路复用（64 流/会话、空闲 60s 回收、死会话摘除重试）；未与真实服务端互通验证 |
| ssh | Core/SSHClient.swift（新） | 🔧 | curve25519-sha256 + aes128-gcm、密码/私钥（Keystore openssh ed25519/ecdsa/rsa）认证、主机签名与 server-fingerprint 校验、direct-tcpip、idle-timeout；mlkem768 未实现（协商 curve25519） |
| masque（RFC 9298/9297） | rust/protocol/src/masque.rs（新） | 🔧 | HTTP/3 CONNECT + CONNECT-UDP、Basic 认证、port-hopping 轮换；h3 crate API 为推测，CI 首查 |
| naive | ExtraProtocols | 🔧 | naive+https HTTPS CONNECT + Padding 头；naive+quic 明确报错 |
| ssr | Upstream | ⚠️ | origin/plain 复用 SS 核心；其余 protocol/obfs 明确报错 |
| shadowquic | Upstream | ❌ | 无公开稳定规范，明确报错不静默 |
| shadow-tls v2/v3、ech-config（Swift TLS） | Upstream、Core/RustProtocols.swift | ⛔/🔧 | 平台限制：系统 TLS 无 session_id/ECHConfigList 注入 API（shadow-tls v3 需自定 session_id 且 transcript 按改后报文，线缆改写破坏 Finished），Swift 路径明确报错不静默；ech-config 已映射 Hy2/TUIC Rust QUIC ECH（给了即启用、不可用失败不降级） |
| client-fingerprint | Upstream/NodeURIExtra | ⚠️ | 接受并映射（fp chrome→chromium-155 等），不伪装 ClientHello |
| sni=off、server-cert-verify-name、server-cert-fingerprint-sha256 | Upstream.tcpConnect | 🔧 | pin 校验、verify-name 策略校验、sni=off 处理 |
| 通用参数 interface/allow-other-interface/hybrid/tfo/tos/ecn/ip-version、SSID cellular-fallback/wifi-assist/all-hybrid | NetworkInterfacePolicy/Upstream.applyGenericParams/DNSService | 🔧 | wifi-assist=handover（Wi-Fi 不佳时辅助）、all-hybrid/hybrid=on=interactive（始终并用），节点 hybrid 与 SSID cellular-fallback 覆盖全局；仅新建 TCP 与 DNS 上游，本地/已建立不受影响；interface 必需、allow-other-interface=true 为偏好回退；ecn/ip-version 无 API 注释说明 |
| UDP Relay 默认值（socks5/ss/h2-connect 需 udp-relay=true） | Upstream.udpRelayEnabled | 🔧 | 旧缺省也中继，修正为手册默认 false |
| block-quic per-policy/all-proxy/all/always-allow、每策略 auto/on/off/adaptive | Core/BlockQUIC.swift（新）、UDPRelay | 🔧 | adaptive 状态机 LRU 200、tether.edge.apple/mask.icloud.com 恒阻断、noteTCP |
| udp-policy-not-supported-behaviour=DIRECT | UDPRelay | 🔧 | 不支持 UDP 时换 DIRECT 节点 |
| 分享链接 anytls/ssh/socks5+tls/http(s)/trojan-go/naive/shadowquic/ssr | Core/NodeURIExtra.swift（新） | 🔧 | http(s) 带 path 拒绝、ssh 内嵌私钥拒绝、hk 指纹、TLS 参数映射 sni/peer/insecure/alpn/pinSHA256/vcn、fp 未知值报错 |
| 复制 Proxy Line 长按菜单 | App/ | 🔧 | 五处统一（2026-12-20） |
| Snell v6 | docs/snell-v6.md | ⚠️ | 公开规范不足，实验性部分实现不冒充 |
| external 策略 | — | ⛔ | Mac only |

## 三、策略组与规则（Surge）

| 手册项 | 代码位置 | 状态 | 本次修复 |
|---|---|---|---|
| select/url-test/fallback/load-balance/smart/subnet | Core/RuleEngine.swift | 🔧 | smart 静默忽略嵌套组与内置；环引用临时 REJECT；无可用成员回退 DIRECT（include-all 空组 REJECT） |
| include-all-proxies/include-other-group/policy-path 装配顺序 | RuleEngine.assembledMembers | 🔧 | 显式 > include-other-group > include-all-proxies > policy-path，去重保序 |
| policy-regex-filter 仅作用纳入成员 | RuleEngine | 🔧 | 旧作用于显式成员，修正；新增 exclude-filter、policy-priority 排序 |
| external-policy-modifier/name-prefix、category、组 underlying-proxy | SurgeParser/RuleEngine | 🔧 | 解析 + 派生名 `Name (via Relay)` |
| 临时覆盖 override、临时避免 avoidance | RuleEngine | 🔧 | groupOverrides/avoidedPolicies 状态 + HTTP API |
| url-test timeout 过滤候选 | RuleEngine | 🔧 | latency ≤ timeout*1000 |
| 规则类型全表（含 HOSTNAME-TYPE/SUBNET/CELLULAR-RADIO/CELLULAR-CARRIER/DOMAIN-REGEX） | SurgeParser/RuleEngine/NetworkInfo | 🔧 | 新类型匹配；cellular carrier/radio 经 CoreTelephony 快照 |
| IP 类规则 DNS 暂停求值、no-resolve、dns-failed | RuleEngine | 🔧 | dnsResolver 同步解析、失败走 FINAL dns-failed 否则合成 REJECT |
| pre-matching 仅 REJECT 家族 | RuleEngine | 🔧 | 旧无条件优先，修正 |
| extended-matching 匹配 SNI/Host | RuleEngine | 🔧 | DOMAIN 系合并匹配，规则集整集传播 |
| notification-text/interval（默认 300s） | RuleEngine | 🔧 | 旧 notification=true+60s 修正（兼容旧键） |
| 内置 SYSTEM/LAN 规则集 | Core/BuiltinRulesets.swift（新） | 🔧 | SYSTEM 16 条 apple 域名 + PROCESS-NAME；LAN 补 0.0.0.0/8、192.0.0.0/24、192.0.2.0/24、224/4 |
| 内联 [Ruleset 名]、嵌套深度 8 + 环检测 | SurgeParser/RuleEngine/RemoteResources | 🔧 | 内置 > 内联 > 外部解析顺序 |
| GEOIP,REGION | RuleEngine | 🔧 | context.regionCode 或 general direct-region |
| CELLULAR/CELLULAR-ONLY 内置策略 | Core/Models.swift、NetworkInterfacePolicy | 🔧 | CELLULAR 优先蜂窝失败回退 Wi-Fi；CELLULAR-ONLY 仅蜂窝；均可作 underlying-proxy 上一跳（Swift 精确接口、Rust 源地址绑定近似） |
| [Host] 固定 IP/通配/别名/server:/script:/DOMAIN-SET:/RULE-SET: | Core/HostMapping.swift、Tunnel/DNSService.swift | 🔧 | 多地址固定 IP（v4/v6 混写按 qtype 过滤全给）；server:system/syslib/force-syslib 系统解析（getaddrinfo+5s 超时）；.local 默认系统解析；别名/脚本指定 server:system 同样生效 |
| [IP Rewrite] CIDR = reject/drop（reflect 无效果） | Models.IPRewriteRule、LocalProxyServer | 🔧 | 旧 from→to 改写语义错误，修正为手册语义（旧写法保留 .rewrite 兼容） |

## 四、MITM / 重写 / 脚本 / Panel / Keystore / SSID

| 手册项 | 代码位置 | 状态 | 本次修复 |
|---|---|---|---|
| [MITM] 无 enable 键、hostname 出现即启用 | SurgeParser.parseMITM | 🔧 | 旧要求 enable=true，修正 |
| hostname Host List 按序首命中、裸名仅 443、:port/:0、<ip-address>/<simple-hostname> | Core/BuiltinRulesets.swift HostList、Core/Rewrite.swift | 🔧 | 旧排除恒优先，修正为首命中 |
| hostname-disabled、client-source-address、auto-quic-block（默认 true） | SurgeParser/Rewrite/UDPRelay/LocalProxyServer | 🔧 | 解析 + 来源 CIDR 首命中 + MITM 目标 QUIC 恒阻断 |
| [URL Rewrite] header/302/307/reject 系、[Header/Body Rewrite]、[Map Local] | Core/Rewrite.swift、Core/MapLocalStore.swift | 🔧 | Map Local 远程 file（下载缓存、update-interval 默认 86400/0 同默认/负值禁用自动、同 URL 首行间隔、15MB 上限、扩展名 MIME、后台+手动刷新）；GATEWAY_ADDRESS 占位仍未核对 |
| [Panel] title/content/style/script-name/update-interval、$input/$trigger | Core/ScriptEngine.swift | ⚠️ | icon/icon-color UI 显示未核对 |
| [Keystore] type 缺省（有 password→p12、无→openssh-private-key） | Core/ProfileInclude.swift | 🔧 | 默认类型修正；wireguard-private-key 消费未核对 |
| [SSID Setting] SSID:/BSSID:/ROUTER:/TYPE: + 参数 | Models/SurgeParser | ✅ | 审计前已有 |
| [Script] 七类型、type 缺省 generic、旧式声明、未知 type 报错 | SurgeParser.parseScript | 🔧 | 旧 type 必填/未知仅警告，修正 |
| cronexp 5/6 段、event 触发（network-changed/notification/engine-started/profile-reloaded） | App/ScriptScheduler.swift | 🔧 | 6 段秒字段、NWPathMonitor network-changed、启动/重载事件 |
| 脚本 API $network cellular、$surge.selectGroupDetails/retestGroup/setHTTPCaptureEnabled/setRewriteEnabled | ScriptEngine | 🔧 | 新增四 API |
| $httpClient policy/policy-descriptor/auto-cookie/full-header-mode | ScriptEngine | 🔧 | 经本地代理 + 临时规则锁定目标、DIRECT 直连 |
| $persistentStore 缺省 key=script-path、key 无 /、4MB 上限、null 删除 | ScriptEngine | 🔧 | 校验补齐 |
| $notification.post options | ScriptEngine | 🔧 | action/text/sound/auto-dismiss 入 userInfo |
| wake-system、debug 重读、max-size、pattern 首个匹配、engine 并行上限 | Core/ScriptEngine.swift、Core/ScriptStore.swift、Core/CronSchedule.swift | 🔧 | max-size（默认 1MB、-1 硬上限 16MB、响应超限跳过透传/请求超限终止连接）；debug（本地直读重读、远程后台重拉、console.log 镜像 notes）；wake-system（Core cron 计划+静默通知排程，Tunnel 启动接线；App 补跑与 iOS 唤醒保证见平台标注）；script-update-interval=-1 禁用自动更新修正；pattern/engine 上限未逐项核对 |

## 五、HTTP API / MCP（Surge）

| 手册项 | 代码位置 | 状态 | 本次修复 |
|---|---|---|---|
| 鉴权 X-Key / ?x-key= / Bearer | Tunnel/LocalAPIServer.swift | 🔧 | 三种方式 |
| policies {proxies,policy-groups}+include_external、detail、avoided、test policy_names | Core/LocalAPI.swift | 🔧 | 形状对齐手册 |
| outbound mode "proxy"、outbound/global | LocalAPI | 🔧 | 双向映射 |
| profiles/current 文本+脱敏、sections/section revision 乐观锁 | LocalAPI/Core/LocalAPIExtra.swift（新） | 🔧 | Proxy masked、秘密 <masked>、409 冲突 |
| capture filters/sessions/data、requests active/kill、rules、events | LocalAPI/LocalAPIExtra | 🔧 | ActiveRequestRegistry kill 关 relay |
| traffic per-policy、traffic/speed 60s 历史 | LocalAPI | 🔧 | 补齐 |
| dns/flush、dns/test dns_delay 真测量 | LocalAPI/Core/MCPHandler.swift | 🔧 | 旧 501，改 UDP 查询真测量 |
| modules {enabled,available,modules}/detail/POST 映射形 | LocalAPI | 🔧 | 形状对齐 |
| log/level、diagnostic-settings、mitm/ca DER、geoip、metrics Prometheus | LocalAPI | 🔧 | 补齐 |
| external_resources {defines}+update | LocalAPI | 🔧 | key MD5/local/ready/updatedAt |
| http-api-web-dashboard 根路径 | LocalAPIServer | 🔧 | HTML 面板 |
| http-api-mcp /v1/mcp | Core/MCPHandler.swift（新） | 🔧 | JSON-RPC initialize/tools/list/tools/call，8 工具转 dispatch；未启用 403 |

## 六、模块与托管配置（Surge）

| 手册项 | 代码位置 | 状态 | 本次修复 |
|---|---|---|---|
| 模块不能改 [Proxy]/[Proxy Group]、规则插顶部、不能改 MITM CA | Core/ModuleImport.swift | ✅ | 审计前已有 |
| #!requirement 校验 | ModuleImport + Requirement | 🔧 | 不满足整模块不应用 |
| [Ruleset 名] 合并行、[WireGuard *]/[Tailscale *]/[MTProto]/[Snell Server]/[Ponte]/[DHCP] 整段替换 | ModuleImport | 🔧 | replaceSection 补齐 |
| 行段落 ip rewrite/ssid setting/dns server/dns rule | ModuleImport | 🔧 | 补齐 |
| 托管配置指纹锁定 | Core/ManagedProfile.swift | ✅ | SHA-256（无签名方案如实标注） |

## 七、Pipe

| 手册项 | 代码位置 | 状态 | 本次修复 |
|---|---|---|---|
| 默认 profile（include-all-proxies 空组拒绝、LAN/GEOIP REGION/FINAL dns-failed） | SampleProfile/RuleEngine | 🔧 | 空组 REJECT、REGION、dns-failed 已接线 |
| 连接决策顺序、Global 本地目的地直连、临时规则优先 | RuleEngine.decision | 🔧 | isLocalDestination + temporaryRules |
| 临时规则 UI（增删/过期） | App/ManualAuditViews.swift（新）TemporaryRulesView | 🔧 | 接入配置页「全部编辑入口」 |
| Which Rule Takes a Site | ManualAuditViews.WhichRuleView | 🔧 | 输入域名看命中规则+策略 |
| Proxy Quality 条 | ManualAuditViews.ProxyQualityView | 🔧 | 延迟+请求成功率 |
| 段落搜索（空段可开） | App/ProfileViews.swift ContentEditView | 🔧 | 已合并进配置 > 内容编辑单一可搜索目录（标题/段落名过滤同一 catalog），无专用编辑页段落标注已存在/空段落并进编辑配置；原 SectionSearchView 第二套导航已删 |
| 请求详情 Copy as cURL / Share HAR | ManualAuditViews.RequestDetailActions | 🔧 | 脱敏 HAR 1.2 导出（UI 挂载点待接诊断页） |
| [DNS Server]/[DNS Rule] 命名服务器/有序规则/动作/响应条件/dns-final/dns-strategy/限额 | Core/DNSRules.swift（新）、Tunnel/DNSService.swift | 🔧 | 求值器 + DNSService 接线（REJECT/PREDEFINED 直接答、ROUTE 指定服务器）；EVALUATE 真查询闭包未接 |
| sing-box JSON 导入 | Core/NodeURIExtra.swift SingBoxImport | 🔧 | outbounds 转节点（tls/reality/transport 映射） |
| 导入审查/快照 ≤30/Undo/Test All/用最快/隐藏不可达 | App/NodeEditorViews.swift 等 | ✅ | 审计前已有 |
| clash:// / flclash:// / pipe:// / orbit:// 深链 | App/OrbitApp.swift、project.yml | 🔧 | install-config?url=、add?subscription= 等 |
| Live Activity / Control Center 控件 / Share Extension | Widget/ ShareExtension/ | 🔧 | 已实现（2026-12-20） |
| 诊断单页、订阅用量 | App/DiagnosticsViews.swift | 🔧 | 删连接/请求/DNS/日志实时分段与请求/日志重复列表，只留一键结论/引擎/DNS 配置与来源汇总/泄漏探测/按策略聚合/命中计数 Top5；订阅用量已接线（subscription-userinfo 捕获存缓存、按组展示） |

## 八、FlClash

| 手册项 | 代码位置 | 状态 | 本次修复 |
|---|---|---|---|
| 覆盖层 custom rules/proxies/groups（订阅更新不丢） | Core/OverrideLayer.swift（新）、App/ManualAuditViews.swift OverrideLayerView | 🔧 | 独立存储，SharedConfig.effectiveProfileText 合并（规则插顶部、节点/组追加） |
| override scripts | OverrideStore.apply | 🔧 | JS 接收 profileText 返回变换文本，失败保留原文记日志 |
| 连接/请求/DNS/日志 Live views | 工具 > 请求记录/运行日志 | 🔧 | 诊断页重复 Live 分段已删，列表只保留工具页一处 |
| 备份 WebDAV/本地/iCloud | Core/BackupService.swift | 🔧 | 恢复合并模式 apply(mode:.merge)：配置/模块同名同文跳过、异文改名保留两份、选择只补缺失、激活/出站模式保留当前，明细报告；App 界面入口未接（App/ 不在本线范围） |
| 仪表盘卡片可编辑 | App/HomeView.swift | 🔧 | 显隐+排序持久化（2026-12-20） |
| QR 导入 | App | ✅ | 审计前已有 |

## 九、内置数据与体积

- `Resources/Data/manifest.json`：dbip-country-lite（8.4MB）、
  dbip-asn-lite（9.7MB）、v2fly dlc、dnsmasq-china-list 启用；
  **dbip-city-lite enabled:false**（125MB，默认不打包），
  符合「45MB 指功能完整度、不要硬塞数据」的纠正，未改动。
- 隧道扩展内存守约 50MB：新增结构均为有界（LRU 200、
  事件环形缓冲、快照 ≤30、DNS 规则限额 256/1024）。

## 十、未完项与风险（不如实标注即冒充）

功能差距轮（2026-12-20）已补：http-api-tls、h2-connect
CONNECT-UDP、anytls reuse、[Host] server:system/多地址、
Map Local 远程 file/update-interval/15MB、脚本
wake-system/debug/max-size、备份恢复合并、geoip 自动
更新开关消费、force-http-engine-hosts Host List 语义、
ech-config 映射 Hy2/TUIC。新增 Tests/FeatureGapTests.swift。
本地仅 swiftc -parse 验证，未编译/未跑测试/未真机验证。

1. 全部修改未编译验证（本地无 iOS SDK）。高风险点：
   Rust h3 API、Swift NWParameters(tls:tcp:)、SecTrust、
   SSH/AnyTLS/H2 流、Socks5Server、ScriptEngine 闭包、
   LocalAPI 大 switch、http-api-tls identity 监听、
   getaddrinfo 系统解析、UNUserNotificationCenter 排程。
2. 协议互通未验证：AnyTLS（含 reuse）、h2-connect
   CONNECT-UDP、SSH mlkem768、MASQUE、Naive padding、
   SSR 非 origin/plain、shadowquic、Snell v6。
   shadow-tls v2/v3 已 Rust 自研 TLS 1.3 实现（回环假
   服务端通过，未真实服务端测）；Swift TLS ech-config
   仍平台限制，ech-config 已映射 Rust QUIC ECH。
3. UI 未挂载：RequestDetailActions（cURL/HAR）、复制
   Proxy Line 长按菜单、仪表盘卡片编辑、Live Activity、
   Control Center、Share Extension、备份合并模式入口
   （Core 已有 apply(mode:.merge)，App 界面未接）、
   wake-system App 侧补跑已接（启动/前台合并补跑+
   双进程排程租约去重；iOS 通知不保证唤醒挂起 App）。
4. 未逐项核对：URL Rewrite GATEWAY_ADDRESS、Panel
   icon 显示、Keystore wireguard-private-key（feature-
   matrix 记已接线，未复核）、脚本 pattern 首个匹配/
   engine 并行上限。
5. Mac 专属（gateway/DHCP/process 规则/CLI/Dashboard/Ponte/
   Port Forwarding 局域网监听/Snell Server/MTProto/external）
   iOS 多不可行，解析保留、校验警告，不假装可用。


## 十一、2026-12-22 全盘检查修复

- 出站模式（首页/诊断/快捷指令/脚本/API）保存即发 Darwin
  通知，运行中隧道热生效，不再要求重启连接。
- 节点编辑补齐 AnyTLS/SSR/SSH/MASQUE/Naive/ShadowQUIC/
  H2-CONNECT/SOCKS5-TLS 的用户名/密码入口（此前 AnyTLS/SSR
  表单建不出来）；uuid/psk 旧位置载入归位。
- 规则编辑类型与解析器全表对齐（DOMAIN-REGEX、
  HOSTNAME-TYPE、SUBNET、CELLULAR-RADIO/CARRIER、
  PROCESS-NAME、DEVICE-NAME、MAC-ADDRESS），策略候选补
  REJECT 变体与 CELLULAR。
- 复制/回写节点行：REJECT 变体写成类型本身不丢变体；
  [Proxy] 行统一引号感知切分，ws-headers 等含逗号值回读
  不错位；wg-*/ts-* 段合并键不泄漏进节点行。
- 通用参数：exclude-simple-hostnames、proxy-restricted-to-lan
  按运行时默认开显示；icmp-forwarding、gateway-restricted-to-lan、
  hide-vpn-icon 标注 iOS 不支持并禁用，校验报告警告。
- 设置页 REJECT 错误页开关与运行时默认（关）对齐。
- CI push 构建默认编入 tun2socks 内核并要求内置数据齐全
  （此前 push 只在手动触发时编内核、数据缺失不报错）。
- 新增 Tests/FullAuditTests.swift。本地无 Swift/Rust
  工具链，未编译验证，待 CI。

## 十二、2026-12-22 HTTP API/MCP/模块/托管/DNS/OnDemand/Widget/通知/备份/诊断审计

- HTTP API：external_resources/update 真经隧道强制刷新
  （无隧道 503，不再假报 success）；modules 列表/详情回
  真实元数据/段落计数/更新时间；geoip 库日期回
  build_epoch；capture 分页负数钳制（旧 dropFirst 陷阱）、
  filters 校验、metrics label 转义且 DNS 条数取真实统计
  （无隧道不输出该指标）；policy_groups/select 只能选
  成员、policies/test 校验存在性；outbound/global
  持久化到 App Group（重启/热重载恢复）；events 有真实
  生产者（outbound/modules/dns flush/external）。
  LocalAPIServer：空 key 拒绝、[::1] 形式、恒定时间鉴权、
  chunked 411 / 超 1MB 413 / 坏 JSON 400、dashboard
  带 x-key 请求、完整状态短语。
- MCP：协议版本协商、通知回 202 空体、未知工具
  JSON-RPC 错误、dispatch 失败 isError=true、GET/DELETE
  405；新增 list_modules/set_module_enabled/dns_status/
  test_policy_group 工具。
- 模块：元数据只认头部（正文 #!name 不可伪造）；
  #!system 不含 iOS 不应用；[WireGuard 名]/[Ruleset 名]
  段名保大小写；参数单次扫描替换（值含占位不二次替换、
  未声明占位点名警告）；upsert 更新保用户参数优先于默认值。
- 托管配置：头解析认制表符、interval 钳制 60s–30d、
  strict 认 1/yes、带凭据 URL 拒绝；头 URL 等价比对
  （host 大小写/默认端口/尾斜杠）；interval 到期在
  启动/回前台自动更新（尝试时刻落盘防重试轰炸，
  strict 失败记日志保留旧配置）；同来源 URL 重复导入
  转更新不建副本。
- DNS/FakeIP：重复上游去重、DoH URL 凭据/fragment
  剥离并提示、fake-ip 值/range 非法进 issues；缓存键
  含 qclass/CD/DO 防串答；upstreamQueries 在实际发起
  处计数；缓存淘汰先清过期、统计只计未过期并含
  Fake-IP 已分配/容量（诊断页显示真实映射数）；
  FakeIPPool 域名规范化多尾点 + clear()。
- OnDemand：计划抽 Core/OnDemandPlan，顺序改 SSID 连接
  → 域名连接 → 其它 Wi-Fi 断开（旧顺序域名规则在 Wi-Fi
  上被断开规则遮蔽）；键名大小写不敏感、去重、无效
  域名过滤记日志；设置页校验与计划同口径。
- Widget/控件/Intent：按 tunnelBundleID 过滤系统 VPN
  配置（旧取 first/任一已连接，会误认其它 VPN）；
  策略组失效选择回退首成员；快照有界化。
- 通知：主 App 装 UNUserNotificationCenter 代理，
  前台展示 banner/sound/badge，点按打开 userInfo 的
  http/https url（$notification.post options.url 生效，
  任意 scheme 不放行）；授权只在未决定时请求。
- 备份：validate 查重复名/id、空名、非法模式、模块/
  托管 URL scheme、数量上限；合并时模块同文但参数/
  开关/URL 不同改名保留；文件名 ".." 路径穿越封堵
  （WebDAV/iCloud）；WebDAV 上传前校验备份包、下载
  限长、PROPFIND 畸形 XML 抛错不误报空目录、Keychain
  账户含非默认端口；恢复安全副本唯一命名且只留 5 份。
- 诊断：DNS 记录有界化（域名/答案/耗时钳制）、
  load(limit:) 负数不崩、来源汇总溢出安全且定序；
  NAT 矛盾观测回 unknown；泄漏判定去重/丢空 IP/
  短关键词不子串匹配；负延迟/负 DNS 耗时标数据无效
  不报通过。
- 新增 Tests/SurgeSurfaceAuditTests.swift。本地无
  Swift 工具链，未编译验证，待 CI。


## 十二、2026-12-22 MITM/重写/脚本/Panel/Keystore/SSID/MTProto 补缺

对照 Surge 手册（manual.nssurge.com）逐项复核后补齐：

- [URL Rewrite] `header` 透明重写（手册默认类型，含两段形
  `pattern replacement` 与 `pattern reject*`、引号包裹）：
  Core 决策 `.transparent`，普通 HTTP/MITM h1/h2 三路径改
  URL/host/port 并同步 Host 头后继续转发，改写结果非合法
  http/https/ws/wss 时丢弃该行；MITM 上游按改写后 scheme
  决定 TLS/明文。管线顺序对齐手册 Header -> URL ->
  Map Local -> Body -> Script。
- [Header Rewrite] 阶段可省略（=http-request）、新增
  `header-replace-regex`；`header-replace` 不存在时不做
  任何事（旧实现新增，修正）；Content-Length/
  Transfer-Encoding 改动拒绝执行（组帧保护）。
- [Map Local] `header=` base64 逐行头形；[Body Rewrite]
  响应体上限对齐手册 iOS 1 MB（请求仍 4 MiB 内存约束，
  手册 32 MB 未放宽）。
- [MITM] `hostname-disabled` 与 `hostname` 任一顺序生效。
- [IP Rewrite] VIF 入口接线（PacketFlowPump，规则 1 秒
  缓存）：reject 回 TCP RST/ICMP(V6) 不可达、drop 静默
  丢弃、reflect 跳过；普通代理路径不再执行 reject/drop
  （手册：代理服务器请求不受影响），旧 `from=to` 改写形保留。
- Script API：`$done({abort:true})` 请求/响应终止；
  `$script` 补 startTime/sessionID/binaryBodyMode；
  `$environment.system` 为 `iOS` 且 WebView 亦带
  device-model；`$argument/$trigger/$input/$intent` 仅
  对应场景存在（不再注入空串/null）；`$surge.logbook(content)`
  写日志（旧实现误作 getter）、`selectGroupDetails` 手册形
  `{groups:{},decisions:{}}` 且仅 select 组、`retestGroup`
  回调 `{availablePolicyNames}`、Mac 专属 setter 返回 false；
  `$utils.ungzip` Uint8Array 入出（16 MB 上限，兼容旧
  base64 文本形）；`$httpClient` 默认超时 5 秒、并发上限
  64、响应上限 32 MB、`policy-descriptor` 字符串形
  （无法映射已有策略明确报错）、无 trailer 时无
  `trailers` 键；`$notification` sound 布尔/media-base64/
  url 隐含 open-url/notification 事件防环；console 对象
  JSON 化+512 KB 截断；setTimeout 上限 24 小时/64 个。
- [Panel] `$input` 补 `position`；update-interval 按
  上次运行时刻判到期（旧实现每次进页全刷新）。
- [Keystore] 键序任意（password 可在 base64 前）、引号值
  含逗号、未知 type 拒绝、base64 空白剔除。
- [SSID Setting] SSID 大小写敏感+`*`/`?` 通配、BSSID 通配、
  `ROUTER:` 精确、裸值旧形（通配/SSID/BSSID/ROUTER）；
  多条命中按 key 排序确定性求值。注：subnet 组/SUBNET
  规则仍走 RuleEngine 旧匹配（本线未改 Core 规则区）；
  SSID Setting 的 ROUTER 已接 DNS 启动与设置页展示，
  suspend 决策路径（RuleEngine 上下文无 router）暂不命中。
- [MTProto] dc-config-url 默认手册源（`off` 关闭只用
  内置快照）、`ipv6=true` 只用 IPv6 endpoint（旧实现
  v4+v6 混用修正）、DC JSON 上限 256 KiB、缺 interface
  警告（手册必填，仍按 127.0.0.1 监听不硬失败）。
- 新增 Tests/SurgeManualGapTests.swift；本地无 Swift
  工具链，未编译/未跑测试，待 CI。未推送。

## 十二、2026-12-22 五段审计（[General]/[Proxy]/[Proxy Group]/[Rule]/[Host]）

对照 manual.nssurge.com 当前手册逐段复核，修复行为不一致
（新增 Tests/SurgeManualSectionsAuditTests.swift，未推送、
本地无 Swift 工具链未编译，待 CI）：

- [Proxy] 内置策略补 CELLULAR-ONLY/HYBRID/NO-HYBRID；
  重定义 DIRECT 静默忽略、重定义其它内置名报错跳过；
  hybrid=off 覆盖 all-hybrid/wifi-assist 全局。
- [Proxy Group] select 所选失效回退首成员；url-test
  tolerance 默认 100、timeout 严格小于；fallback 无可用
  时用首成员；subnet 条件按声明序首命中（conditionOrder）、
  cellular 旧参数优先、SSID/BSSID 通配、ROUTER/MCCMNC/
  裸值 legacy；include-other-group 递归展开；
  policy-priority 非正乘数报错；subnet 不支持参数警告。
- [Rule] FINAL 后规则永不求值、多 FINAL 最后一条生效
  （dns-failed 同）；HOSTNAME-TYPE 关键字大小写敏感且
  DOMAIN/SIMPLE 不重叠；CELLULAR-CARRIER MCC+MNC 精确、
  CELLULAR-RADIO 大小写敏感、二者仅非 Wi-Fi；
  GEOIP/IP-ASN UNKNOWN 仅查库无结果（未解析不命中）；
  USER-AGENT 大小写敏感；URL-REGEX extended-matching
  测 SNI/Host 替换变体；DEVICE-NAME/MAC-ADDRESS 上下文
  提供标识时命中；DOMAIN-SET 纯域名精确、前导点后缀。
- [General] ipv6-vif/udp-policy-not-supported-behaviour/
  compatibility-mode/wifi 端口/test-timeout/proxy-test-udp
  值域校验；Mac 专属键（http-listen 等）警告忽略。
- [Host] 嵌套 RULE-SET/DOMAIN-SET 递归匹配；别名尾点归一。
- 测速：默认 URL 改手册 http://bing.com/；HEAD 两轮
  （第二轮复用连接耗时）；组行 url= 无效果，测试 URL 按
  节点 test-url > proxy/internet-test-url，组 timeout
  仅作候选过滤、单测超时独立（直连默认 10 秒）。
- 蜂窝快照改存 MCC+MNC 与 radio 手册原值（此前运营商名
  与 2G/3G/5G 归一，CELLULAR-* 规则实际永不命中）；
  网关地址填充进规则上下文供 ROUTER 条件。

未改（属 App UI / Tunnel 区域，待对应线处理）：
compatibility-mode=2 手册为 Proxy Takeover Only（代码
注释/实现为仅 VIF）；auto-suspend 手册为检测到网关网络
时挂起且默认 true（代码映射 disconnectOnSleep 且默认
关）；exclude-simple-hostnames 手册默认 false（Tunnel
默认 true）；loglevel 等已移出 profile 的键仍在用；
always-capture 规则参数未实现；load-balance 非
persistent 手册为均匀随机（现轮询，分布等价）；
CELLULAR 优先蜂窝以「先 required cellular 尝试、
失败回退默认接口」实现（NWParameters 无偏好 API）；
Rust 协议路径以接口源地址绑定近似，iOS 路由不保证
仅凭源地址选出口。WireGuard/Tailscale accept-incoming
入站 TCP 按 [Rule] 处理，UDP 入站不按规则中继。
