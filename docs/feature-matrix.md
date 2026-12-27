# Orbit 功能矩阵

更新：2026-12-27（1.0.14 全盘检查轮：下载重定向 https 降级防护补齐订阅/规则集/GeoIP/Map Local/WebDAV（跨主机剥 Authorization）/MTProto DC 配置（此前仅脚本下载有，降级等于节点/分流/DC 列表明文注入）；入口准入名额锁内预留+stop 后关闭准入（本地代理/SOCKS5/LocalAPI/MTProto 并发洪泛超限与停隧道后迟到连接继续转发）；SOCKS5 UDP 关联客户端连接封顶 256 并跟踪、cancel 统一取消且取消后不再建会话（此前无上限不跟踪）；订阅合并索引化 O(n²)->O(n)（万级节点启动/热重载不再卡数十秒，改名/去重/成员语义不变）；正则嵌套量词防护补 jq/抓包 pattern/流量捕获 pattern；删死代码 testAllGroups/alpnList；Swift 待 CI、真机未验；此前 1.0.13 全盘检查轮：深链导入改先确认后抓取（任意 App/网页深链不再静默切换配置，重复 query 键不再崩溃）、文件导入有界读取（选大文件不再整份读入打爆主 App 内存）、分享扩展无 App Group 明示不可用不假成功且大文件先查大小、LocalAPI/SOCKS5 握手与总时限防慢速连接占满名额、LocalAPI/SOCKS5/本地代理 stop 取消握手阶段连接、Wi-Fi 代理认证精确头值恒定时间比较（旧小写子串匹配降熵可嵌串绕过）、隧道启动完成回调跨线程只回一次+异步阶段 25 秒看门狗（迟到回调不拉起包泵）、LocalAPI 测速延迟原子合并（旧整表读改写互覆+样本重复计数）、脚本求值结果加锁、日志脱敏补无 @ 整段 base64 分享链接（ss/ssr/vmess）；Swift 待 CI、真机未验；此前 2026-12-24 核心专轮（协议/规则/内核/内存）：规则匹配保序索引——DOMAIN/DOMAIN-SUFFIX 字典索引取最小命中下标、其余规则只求值下标更小者，命中与 SCRIPT/DNS 副作用求值集合与逐条扫描一致（Python 等价 fuzz 6 万组零不一致，新增 RuleMatchPerfTests 含 measure 待 CI）；Python 模拟口径十万级后缀集首/中/尾/未命中约 3.7-20.7ms→约 0.3-0.8µs、IP-CIDR 预解析线性约 12×、DNS 规则预解析约 7×，Swift 绝对值待 CI；GeoIP 结果缓存 512、DNS/HostList 预解析缓存；内核上传零拷贝借用喂包、Data 事件合并，沙箱 egress upload batch64 事件 -42%、per-packet +12~19%，SSR obfs BytesMut 零拷贝 -72%，cargo 269 过，bench 失效段已修加完整性断言；内存常态估算 15.17→14.83MiB、全开 46.24→41.70MiB（Relay 块 32→16KiB、caps 减半、懒释放、别名共享、geoIPCity 启动误报修），基线占位待真机校准；Swift 待 CI、真机未验；此前包体积/耗电/隧道路专轮：project.yml Release 优化与 strip 显式化——-O/wholemodule/dead-code-strip/deployment-postprocessing/strip-all/testability-off/Assets.car space，此前 CI build 后直接 zip .app、strip 靠默认值未必生效，LTO 因链接成本与 Rust 混链收益不确定不开；内置文本数据 geosite+CN 域名表 7.7MB 改 raw DEFLATE 入包约 1.4MB 省安装体积、运行时流式解压逐行解析不整载、解压失败整集作废记日志，mmdb 保持 mmap 原样；NWConnection 接收块 8→32KB、Rust 协议流队列多块合并交付至 32KB+receive 快路径，批量传输每块 continuation/Relay/send 跳转降约 3/4；耗电审计：PacketTap 空闲 3s/活跃 1s、UDP 清理 30s、tun2socks stats 60/300s、内存监控 15/60s 均已自适应带 leeway，进一步放宽会延迟抓包/统计生效故不动；Swift 待 CI、IPA 体积与真机吞吐/耗电未验；此前内存/性能/电量+真机前健壮性审计轮C：无界输入封顶——隧道 DoH 响应整载无上限改流式 64KiB 封顶、Tailscale map 帧 64→8MiB/控制面响应 16→4MiB/peers≤1024/单 peer 字段≤64/DERP 区≤128 节点≤64/CallMeMaybe 候选≤32、配置导入文本≤4MiB 解析前拦截大白话报错、Map Local 下载改流式封顶 15MiB 不再整份落盘后才查、WebDAV 响应流式封顶下载 20MiB/其余 1MiB、活动请求表≤512；h2 连接窗4MiB→1MiB/流窗 1MiB→256KiB 防多 h2 连接叠加，估算脚本补计 h2 窗聚合后全开 40.24MiB（旧口径 32.49、常态 14.80，硬指标常态≤20/峰值≤50，脚本常态按内部目标 15 判）；耗电：实时统计页隧道未连时停心跳 1s→5s 轮询、零配置测速改分块计数丢弃不留 10MB；平台限制项按用户新定划掉待办不做（QUIC MITM、PROCESS-NAME/DEVICE-NAME/MAC-ADDRESS、端口转发/DHCP、JS 硬中断、全设备抓包等），只保留配置里大白话不支持提示；Rust cargo test 相关用例过、Swift parse-check 过待 CI、真机未验；此前内存/性能/健壮性轮：QUIC窗口自适应+send_window封顶、TUIC/ShadowQUIC uni流封顶、MASQUE/WARP datagram封顶、全局连接128、UDP/DNS caps按档位，常态估算14.84→14.80/全开旧口径34.71→32.49MiB，补计漏项后全开138.96→35.24；首页轮询/重绘/日志/测速/热重载合并等性能耗电优化；新用户全流程断点修复：VPN启动取消语义/状态过滤/失败大白话、配置删除恢复确认+订阅导入快照、节点地址归一/重名拦截/高级参数报错、活动连接页、配置库宽容解码去重；Swift待CI、真机未验；此前真机前新用户自检轮：首次启动/新建/损坏恢复默认改无节点起始配置（此前塞 example.com 示例占位节点，首页/配置/策略空状态引导永不触发、假节点可点连接），旧版未改动示例配置同样进首页引导态且连接前自检拦截占位配置并报原因；引导页补「编辑配置」一级入口；订阅合并进占位配置改按新配置生成（FINAL 真指向订阅组）、导入/手动新增节点在无真实节点时自动选中首个新节点、手动新增节点自动加入第一个手动策略组（此前不进组选不到）；订阅页 Clash YAML 支持文案纠正；MITM 安全默认合并进现有 [MITM] 段保留证书键、清重复段四键、空白名单不写入防抹 hostname；新用户入口层级复核：添加/订阅/新增/编辑/连接/日志导出均一级或≤2层；Swift 待 CI、真机未验；此前内存管理轮：硬指标常态≤20MB/峰值≤50MB，新增 Core/MemoryBudget 全局预算——四入口（本地代理/SOCKS5/MTProto/TUN）合计连接封顶160并按 phys_footprint 分级降载（20/30/40MB：清缓存/关抓包+body收集收紧/拒新连接带原因），15秒采样监控+空闲回收；caps 全面收紧（内核连接192→128、队列2MiB→512KiB、QUIC连接窗2→1MiB/共享连接16→4、MITM收集4路2MiB→2路1MiB、脚本扩展$httpClient 8→1MiB/在途4→2、DNS/FakeIP/日志/请求记录缓存减半、LocalAPI连接封顶16）；启动去重复解析、geosite/CN mmap逐行流式、规则集逐集autoreleasepool；估算脚本重写四档同口径前后对比（常态17.4→16.3、启动26.5→17.9、连接153→30.8、全开253→43.5MiB，基线14MiB拆分占位未真机校准，旧口径漏计Relay块/入口叠加/QUIC窗/脚本并发）；Rust cargo test全过、Swift待CI；此前真机前自检+参数UI+性能轮：策略页空状态补订阅导入/添加配置/新增节点三入口、日志导出脱敏补漏（JSON引号/下划线键/Bearer/Cookie多对）+上下文完整性+预览截断防卡、内存峰值估算工具scripts/memory_peak_estimate.py与caps收紧（MITM body并发封顶4路、队列4→2MiB，常规满载估算36.2MiB/全开48.2MiB，基线占位待真机校准）、协议参数UI全覆盖再审计（WARP mtu、远程脚本sha256、TrustTunnel/Naive ech、SS obfs转SIP003、TS/WG段键补齐、Snell/REJECT通用参数过滤、别名回填协议守卫）、WG接收缓冲64KiB→2KiB栈缓冲与tick退避、config_key流式哈希、tun2socks逐批分配消除、矩阵一致性修复；边界：Swift未本地编译待CI、内存为估算非实测、WG大MTU对端未验；此前全盘审计补缺轮：shadowquic 作前置 TCP 链式+UDP 中继全接通（Swift/Rust 白名单同口径，共享会话/association 有界/深度防环）、远程脚本 URL 校验/条件请求/退避/状态接口+配置>远程资源>远程脚本详情 UI（立即更新失败原因如实、完整 URL 不展示）、jq 库合并语义对齐 jq 1.7（库内 include 不再导出、冲突/超限进校验报告）、h2 MITM gRPC 修正（头块 CONTINUATION 分片、DATA padding 补窗、trailers 校验/转发/Trailers-Only、gRPC 无 h2 上游明确 502）、pcap 包序定序器（登记序=环序、时间戳非递减、积压 4MiB 封顶）、Swift ss plugin 本地自搭服务端互通实测（obfs http/tls、v2ray ws mux 大小包全过）、UI 层级审计（唯一 sheet 改全屏、入口名=标题两处修正）；边界：shadowquic 前置无真实服务端 loopback、ss plugin 官方二进制未验、h2/gRPC Swift 本体待真机、jq 重复 def 前向引用超集一处差异已注明；此前前置全接通+HAR/DNS明细/排查动态化/SubStore异步+MITM br/zstd编码器轮：underlying-proxy 前置全接通（masque 通用 UDP/hy2/tuic/WireGuard/Tailscale 前置 TCP 链式与 UDP 中继，Swift 白名单与 Rust 同口径；shadowquic 前置、TS 前置自身 underlying、WG listen-port 前置明确拒绝且失败带「前置」）、HTTP 抓包会话 HAR 1.2 脱敏导出、DNS 缓存明细与应答解释、症状排查结合当前状态动态诊断、Sub-Store JS 异步/Promise/setTimeout、MITM br/zstd 纯 Rust 编码回写与有界/封顶性能审计；边界：TS 前置交互登录 AuthURL 无出口需 auth-key/已授权身份、前置引擎与主节点引擎相互独立各占内存（上限封顶）、HAR body 为 4KB 预览且无请求行条目为合成占位、Sub-Store JSC 无硬中断/堆上限；此前结构化表单+性能P0轮：Script/Host/Map Local/Panel/URL·Header·Body Rewrite/MTProto 段落字段表单（默认值预填、开关默认状态、必填标记、未知参数高级框保留、无法解析回退原始行）、通用参数与节点/策略组枚举 Picker+默认值、信息面板同页编辑与 MTProto 直达压层级、工具页高频前置；SCRIPT 规则锁外求值+5s/512条有界缓存、load-balance persistent 锁外批量节流写、命中计数5s节流、Tailscale tick 空闲退避50ms→1s；边界：Panel 拖拽排序移除、SSR开放值域自由文本、SCRIPT缓存最多滞后5s、粘性/计数进程被杀最多丢2s/5s；此前 Reka 逻辑版 + 请求记录隧道写入 + UI/性能自查轮：零配置工具箱、请求可解释性三字段隧道写入、订阅叠加层入册、QX/Loon 模块部分转换、MITM 安全默认运行时强制、懒人模板、导入前校验、症状排查、悬浮药丸底栏；此前 2026-12-22（收尾清扫轮：全仓 Swift 自查（区间括号/整数陷阱/force unwrap 收紧、iOS17+ API 无误用）、TrustTunnel client-random auth-key 公式修正并与官方 endpoint 规则实测、XUDP/ss plugin v2ray/TT HTTP3 真实服务端复测、Swift ss plugin Mux.Cool 同步、WebView $httpAPI 桥接、h2 MITM 上游 h2 客户端；此前未完项攻坚轮：Snell userkey 多用户实测、ShadowQUIC 0-RTT/HRR、SSR 多用户、MITM br/zstd 纯 Rust 解码、Sub-Store JS 转换、VMess alterId bug 修复、SS2022 iPSK/shadow-tls 实测、WG prefer-ipv6、LocalAPI profiles、smart MITM retry、双栈 IP 规则缓存；此前收尾接线轮：Snell v6 官方 6.0.0 三 mode + v5 官方 5.0.1 实测、ShadowQUIC JLS 官方 0.4.16 实测并接 Swift 分派/编辑器/导入、SSR auth_chain/tls1.2_ticket_auth 参考服务端实测、MTProto ee FakeTLS、capture/always-capture、DNS 热重载、MITM 压缩 body、请求记录精确字段、订阅转换、脚本隔离、tun2socks 内核分片+批量 FFI；此前同日功能全面修复轮：Tailscale block-quic/ip-version 参数、UDP/overlay 测速误判、未知策略/空组 REJECT、url-test tolerance、远程 RULE-SET 全类型、UDP 流会话不拆流、DNS system/PROTOCOL,DNS/缓存 TTL、热重载订阅合并、SOCKS5 粘包/UDP 会话、chunk 溢出、Snell 池串话/UDP 首帧、Tailscale ip-version 全路径/源校验、Hy2/TUIC packet_id、VLESS udp443、SSR 非法组合、SS xchacha、tun2socks TIME-WAIT 名额；此前 2026-12-20（全面审计轮：Proxy Line 长按、首页卡片排序、Panel icon 修复、GATEWAY_ADDRESS 合并、脚本全局并行门、DNS EVALUATE 真查询、jq math/pick 等、WebView 宿主、SSR 插件、UDP underlying 中继、SSH ML-KEM 修正；此前功能差距轮：http-api-tls、h2 CONNECT-UDP、AnyTLS reuse、Host 多地址/server:system、Map Local 远程/update-interval、脚本 wake-system/debug/max-size、备份合并、GeoIP 禁自动更新、force-http-engine-hosts Host List、ech-config 映射 QUIC；此前收尾轮：STUN/泄漏主动探测、allow-peer-access 本机 UDP、Hy2/TUIC/WG 真实服务端端到端复测、菜单/UI 流畅与内核内存复查；此前全部写完轮：Explain Route/临时规则/命中计数/DNS 来源界面与 Tunnel 记录、Tailscale UDP exit、chain 拆半部、菜单/滑动流畅、jq 解构；此前 2026-12-19 Core 功能补齐轮：jq def/reduce/foreach/@format/日期、smart 评分、load-balance persistent 跨进程、Explain Route/临时规则/命中计数/DNS 溯源/诊断 Core 逻辑；此前 2026-12-18 功能补齐轮 + 真实服务端互通轮：REALITY/Vision/gRPC、TrustTunnel、Tailscale 已与真实服务端互通，详见 [interop-testing.md](interop-testing.md)；Snell v6 证据链见 [snell-v6.md](snell-v6.md)）。参照 Surge 公开手册（manual.nssurge.com）的功能描述与
配置格式做互操作自研，未复制专有代码、图标或文案。

状态说明：

- **已实现**：此前已完成且有测试/CI 覆盖。
- **本次补齐**：2026-12-17 以来各轮新增（轮次见更新说明）。
- **平台限制（不做）**：iOS 无公开 API 或扩展模型不允许，用户已定不支持就不做、从待办划掉，不再投入；只保留配置里大白话不支持提示，不假装。
- **暂缓**：iOS 可做但本阶段未做，注明原因与后续方向。

> 真机未验证是全局前提：以下「已实现/本次补齐」均指代码 + 单元测试 +
> CI 编译结论，隧道实际转发、MITM 信任链、扩展内存需真机实测。
> 例外：标注「真实服务端互通」的条目已在 Linux 沙箱用官方/参考服务端
> 对 Rust 核心做端到端验证（TCP 200KB 回显 + 半关闭、UDP 32/512/1200
> 回显等）；沙箱禁止带显式目的地的 UDP sendto，相关复测以已连接
> socket / LD_PRELOAD shim / tracer 绕过服务端回包限制（协议字节
> 不变），细节与未测项见 interop-testing.md。

## 配置格式与 Profile

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| INI 段落、# / ; / // 注释、引号值 | 本次补齐 | ; 整行注释与引号剥离补齐；行内注释仅空格+# |
| `#!include` 分离段落 | 本次补齐 | `#!include <配置名> [段落]` 从配置库展开，递归深度 4 + 环检测；缺失留注释占位 |
| Managed / Team Profile（远程托管配置） | 本次补齐 | URL 导入 + 更新；解析 `#!MANAGED-CONFIG <url> interval= strict=` 头并校验头 URL 与来源一致（不一致/缺头拒绝托管更新）；Surge 公开手册未定义签名方案（无签名头/公钥格式/验签算法），不存在可互操作的签名校验，不冒充验签；替代完整性：SHA-256 指纹记录/变化报告/可选锁定（锁定不符拒绝更新）、非 HTTPS 警告；UI 可锁定/解除指纹 |
| 配置文件获取/导出（.conf 口径） | 本次补齐 | 配置页一级四入口：链接拉取配置（.conf 托管/整份/订阅/Clash YAML/sing-box JSON/.sgmodule 自动识别，托管保留来源）、本地导入配置（.conf 覆盖当前、.sgmodule 装模块、YAML/JSON 转换节点生成 .conf）、在线编辑配置（标题显示 xxx.conf）、导出配置文件（ShareLink 分享 xxx.conf 文件，配置库长按可导出任意一份、模块导出 xxx.sgmodule）；系统文件关联声明 .conf/.sgmodule（Alternate，open-in 新建不覆盖）；整库备份仍为 orbit-backup*.json（多配置打包，非单配置）；边界：YAML/JSON 转换只转节点不转规则/策略组，Swift 待 CI、真机未验 |
| 多配置切换（新建/复制/重命名/删除/切换） | 本次补齐 | App Group JSON 库，激活文本同步 Tunnel |
| 模块 .sgmodule 导入解析 | 本次补齐 | 独立存储 + 开关 + URL 更新 + 删除，启用模块按序合并到生效配置；参数 arguments 保留 |
| 配置校验报告（重名/环引用/引用缺失） | 本次补齐 | 跨类重名、保留名、组环、脚本/Panel/Host 引用校验 |

## [General]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| dns-server（多服务器、IP:port、IPv6） | 已实现 | system 项忽略并日志（扩展内无系统解析器入口）；明文 UDP 无应答 1/2/4 秒重发、6 秒截止换下一上游（DNSUpstreamPolicy） |
| encrypted-dns-server（DoH/DoH3/DoT/DoQ） | 本次补齐 | https DoH 多个逐个尝试；h3:// DoH3 经 Rust h3/quinn 真 HTTP/3（ALPN h3，POST application/dns-message，需 RUST_PROTOCOLS_ENABLED 编入，未编入明确报错不降级）；tls:// DoT；quic:// DoQ；tcp:// 明文 DNS-over-TCP；off 关闭加密（SSID Setting 覆盖常用）；加密配置后不降级未配置明文；Host server: 同样支持 https/h3/tls/quic/tcp |
| fake-ip / fake-ip-range | 已实现 | 默认关 |
| always-real-ip | 本次补齐 | Fake-IP 下命中域名真实解析 |
| hijack-dns | 本次补齐 | UDP/53 恒拦截，该键作显式声明 |
| ipv6 防泄漏开关 | 已实现 | 默认关 |
| block-quic | 本次补齐 | [General] per-policy/all-proxy/all/always-allow + 每策略 auto/on/off/adaptive（snell/tailscale 等全部节点可写，值校验）；只阻断判定为 QUIC 的 UDP/443，STUN/普通 UDP over 443 不误阻断 |
| proxy-test-url / internet-test-url / test-timeout | 本次补齐 | 测速 URL/超时解析顺序接入 |
| skip-proxy | 本次补齐 | NEProxySettings exceptionList |
| loglevel | 本次补齐 | verbose/trace→debug、notify/info→info、warning→warn、error→error；OrbitLog 全局分级过滤（内存环/NSLog/落盘，error 恒记录）；App/Tunnel 按配置应用，设置页可改，LocalAPI /v1/loglevel 可查/临时改；Core 内散落 NSLog 已全量迁移 OrbitLog 分级（warnOnce 限频热路径）；App/Tunnel 层 NSLog 已全量迁移 OrbitLog 分级（逐请求类 debug、失败限流） |
| tun2socks 开关（本实现特有） | 已实现 | Rust 内核默认关；内核 16 分片（连接按最少负载分片、喂包/send 只 poll 目标分片）+ 批量 FFI（input_packets 同分片合并 poll、批量回包回调，Swift 侧 64 包/256KB 分块）；基准为本机 x86_64 沙箱 egress_bench（非 iOS 真机数字，真机吞吐/耗电/内存未测） |
| RUST_PROTOCOLS_ENABLED 开关（本实现特有） | 本次补齐 | Rust 协议库默认编入（project.yml 默认 1），与 tun2socks 共用单一静态库只链接 Tunnel；主 App 经 bundled 标记校验不误报未编入，显式传 0 才关闭，见 architecture.md |
| geoip-db-url / asn-db-url | 本次补齐 | 内置 DB-IP Country/ASN Lite（CC BY 4.0，CI 下载打包，mmap）；用户 URL 可覆盖并按间隔更新，=none 关闭，=bundled 强制内置 |
| SSID Setting 段 | 本次补齐 | 手册形 `SSID:MyHome suspend=true` / `SSID:Office dns-server=…,encrypted-dns-server=off` + 旧形裸名；命中参数覆盖 [General]（DNS 启动时生效，切网重启隧道重应用），suspend=true 决策直连；SSID 经 NEHotspotNetwork 后台刷新 + App Group 共享给 Tunnel，未取得优雅降级（见 subnet 行 entitlement 说明） |
| Ponte | ✅ 经 Tailscale 实现 | DEVICE:<name> 策略经指定 peer 转发（对端需加入同一 tailnet 并通告子网路由/exit node）、<name>.sgponte 寻址设备；[Ponte] tailscale=/device-<别名>=；client/server-proxy-name 校验存在但 Tailscale DERP/disco 中继下不生效；非 Surge iCloud Ponte，双端 Surge 设备不可互通 |
| Port Forwarding / DHCP / Snell Server | 平台限制（不做） | iOS 扩展无法监听局域网服务/做 DHCP，不做、非待办 |
| [MTProto] 内置服务端 | 本次补齐 | Obfuscated2 握手（dd/裸 secret）+ ee FakeTLS（ee+16B secret+hex 伪装域名解析/域名校验、ClientHello 分片重构 HMAC-SHA256 校验（random 尾 4B XOR 时间戳、容忍窗 120s）、SNI 与伪装域名一致性、session ID 防重放缓存、ServerHello+CCS+噪声 appdata flight、其后 Obfuscated2 流在 TLS appdata 记录内分帧；校验失败直接断开不回字节、不做主动探测回落到真实伪装域名）、DC 选择/失败轮换、dc-config-url 缓存 30 天更新、规则决策转发（PROTOCOL,MTProto）、interface 通配 iOS 改绑 127.0.0.1；算法以 mtg 真实 ClientHello 快照 + gotd 式 flight 校验复刻验证（Python 复刻 Swift 逻辑），Swift 未编译、真实 Telegram 客户端未测 |
| Keystore 段 | 本次补齐 | `type=p12, base64=, password=` / 旧形裸 base64 / openssh-private-key / wireguard-private-key 解析；https 及 trojan/vless/vmess TLS 节点 `client-cert=<名>` 接线（NWConnection sec_identity + SecureTransport SSLSetCertificate，含 underlying-proxy 路径；配置了却导入失败明确报错不静默）；[MITM] `ca-keystore-name`（优先 ca-p12）、`server-certificates=host:名`、`client-cert` 上行 mTLS；WireGuard `private-key-keystore-name` 接线；identity 缓存防重复导入；节点编辑器有 client-cert 入口；未真机 mTLS 实测 |

## [Proxy] 节点协议

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| direct / reject 族（REJECT/TINYGIF/DICT/200/DROP/NO-DROP） | 本次补齐 | 变体全程保留（策略名/节点别名 reject-drop/reject-no-drop）；明文 HTTP：错误页（show-error-page-for-reject 可关，设置页开关）/1px GIF/{} JSON/200 空/静默断开；CONNECT 非 DROP 回 403、DROP 断开；DNS 非 DROP NXDOMAIN、DROP 静默丢弃；REJECT/TINYGIF 同主机 30s 内 50 次自动升级 DROP，NO-DROP 永不升级；URL Rewrite 增 reject-tinygif/reject-array 别名 |
| http / https / socks5（含 UDP ASSOCIATE） | 已实现 | |
| Shadowsocks AEAD + UDP | 已实现 | 旧流加密本次补齐：aes-*-cfb/ctr、chacha20(-ietf)、salsa20、rc4-md5（无完整性，仅兼容）；UDP 仅 AEAD/2022；Rust 实现已与真实 shadowsocks-rust 1.25.0 互通（aes-256-gcm TCP+UDP，2026-12-20）；Swift 回退路径保留 |
| Shadowsocks 2022（SIP022）TCP+UDP | 本次补齐 | 三方法；自研 BLAKE3；多用户 iPSK（SIP023）TCP/UDP identity headers 已实现（ChaCha 方法规范不支持明确报错）；Rust 实现已与真实 shadowsocks-rust 互通（2022-blake3-aes-256-gcm TCP+UDP）；iPSK 多用户已与 shadowsocks-rust 1.25.0 实测互通（TCP 200KB+半关闭、UDP 32/512/1200，2026-12-22） |
| ss plugin（simple-obfs http/tls、v2ray-plugin websocket） | 本次补齐 | Rust 路径**已与真实服务端实测**（2026-12-20 首测、2026-12-22 复测 v2ray 部分）：shadowsocks-rust 1.25.0 ssserver + simple-obfs 0.0.5 obfs-server（obfs http/tls）/ v2ray-plugin 1.5.0（ws mux=0/1、wss mux=0），TCP 200KB+半关闭与 UDP 32/512/1200 均通过（UDP 按 SIP003 tcp_only 直连节点端口，不经插件）；mux 0...256（mux>1 多连接共享池仅 Rust，Swift 回退每连接一条 WS）；Swift 回退路径已同步 Mux.Cool 单会话帧（真实 v2ray-plugin 服务端恒解 Mux.Cool，裸 WS 流不互通），Swift 回退路径已与本地自搭服务端互通实测（obfs http/tls、v2ray ws mux 大小包全过）、未真机验证、其 UDP 仍明确报错；mode=quic 明确报错 |
| Trojan（TLS / WS / gRPC） | 本次补齐 | TCP + UDP ASSOCIATE（cmd=0x03，逐报地址头+长度）；udp-relay=false 明确拒绝；Rust 实现已与真实 Xray 互通（TLS TCP+UDP） |
| VLESS（TCP/TLS/WS/gRPC） | 本次补齐 | TCP + UDP（无 flow 时 cmd=2、2 字节长度分帧）；Vision 的 UDP 走 XUDP（Mux.Cool，见下行）；udp443 变体本地策略 |
| VLESS flow=xtls-rprx-vision | 本次补齐 | padding 编解码 Rust 实现，默认构建编入 Rust 协议库；**已与真实 Xray-core 26.11.9 互通**（2026-12-22 ptrace 注入 connect 绕沙箱 sendto 限制复测）：REALITY+Vision TCP 200KB 回显 + 半关闭通过；UDP 经 XUDP（`v1.mux.cool:9527` + Vision padding + Mux.Cool 帧）回显 32/512/1200 通过（UDP 目标 ::1；127.0.0.1 目标因沙箱双栈源地址伪影无回包，Xray 日志确认已路由转发，属环境限制非协议问题） |
| VLESS REALITY | 本次补齐 | Rust 自研 TLS 1.3 完整握手（X25519MLKEM768+X25519 双份额、session_id 密封、Ed25519 证书 HMAC+CertificateVerify+Finished、三套件 record、pbk/sid/spx/fp、Vision 对接）+ UDP（cmd=2 同连接）；需开关编入；fp 画像近似改进（套件/组/sigalgs/GREASE/扩展乱序等，非 uTLS 复刻）；HelloRetryRequest 已实现（被选组+cookie 重发 CH2，session 重密封）；REALITY+gRPC 组合已实现（gun/multi/gzip）；**已与真实 Xray-core 26.11.9 互通**：Vision / 无 flow / gRPC gun / gRPC multi 四种 TCP 均 200KB 回显 + 半关闭通过；gRPC gzip 被 Xray 直接关流（不接受 gzip 编码），`grpc_compression` 默认关；无 flow UDP cmd=2 被接受、转发被沙箱挡 |
| Hysteria2 | 本次补齐 | Rust QUIC（需开关编入）：HTTP/3 认证/TCP/UDP 分片重组/Salamander+Gecko obfs/端口跳跃/pinSHA256；Brutal 固定速率拥塞（丢包补偿，cc=brutal 或 upload 带宽）；ECH GREASE + ech-config-list 真 ECH（自研 HPKE）；**已与真实 apernet/hysteria v2.14.1 端到端互通**（2026-12-20 复测，ptrace 注入 connect 绕沙箱 sendto 限制）：TCP 200KB + UDP 回显通过（UDP 目标 ::1；127.0.0.1 目标官方客户端同失败，环境伪影）；作 underlying-proxy 前置已接（共享 QUIC 连接 TCP 流+UDP 会话，自身 underlying 递归走 UDP 中继面） |
| TUIC v5 | 本次补齐 | Rust QUIC（需开关编入）：exporter 认证/TCP/UDP native+quic 双模式/分片重组/Heartbeat；reduce-rtt 启用 0-RTT early data + 会话票据缓存（重放风险自担）；ECH 同 Hy2；**已与真实 tuic-server 1.0.0 端到端互通**（2026-12-20 复测）：TCP 200KB + UDP native/quic 双模式回显通过；作 underlying-proxy 前置已接（共享 QUIC 连接 TCP 流+UDP 会话） |
| VMess（AEAD alterId=0 / 旧版 MD5 alterId!=0，TCP/TLS/WS/gRPC） | 本次补齐 | aes-128-gcm/chacha20-poly1305/none；alterId!=0 走 HMAC-MD5 认证+AES-CFB 指令段/响应头；UDP cmd=2；Rust 实现已与真实 Xray 互通（AEAD aes/chacha TCP、aes UDP）；AEAD KDF 递归 HMAC 已修正（旧简单链 invalid user） |
| gRPC gun/multiMode 传输 | 本次补齐 | 手写 HTTP/2+HPACK（Swift）与 Rust h2；multiMode（TunMulti/MultiHunk）、自定义 tun\|tunmulti 路径、gzip 压缩协商/解压；**gun/multi 已与真实 Xray-core 26.11.9 互通**（REALITY+gRPC，TCP 200KB + 半关闭）；gzip 被 Xray 关流、默认关，仅对端明确支持时开启 |
| Snell v5（v4 同线格式） | 本次补齐 | Rust（需开关编入）：Argon2id+AES-128-GCM 帧/padding swap、connect/reuse 连接池（60s 空闲、每节点 8 条）/UDP-over-TCP、obfs=http；QUIC Proxy Mode 无公开可复现规范未实现（QUIC 走 UDP-over-TCP）；**已与官方 snell-server v5.0.1 实测互通**（2026-12-22）：TCP 200KB（reuse 开/关）+ UDP 32/512/1200 全过 |
| Snell v6 | 已实现 | Rust（需开关编入）：default（PSK 派生 profile：salt 打散/prefix AAD/padding+mix/chunk 调度）/unshaped/unsafe-raw 三 mode、reuse 连接池、UDP 单记录整包；**已与官方 snell-server v6.0.0 实测互通**（2026-12-22）：三 mode × TCP 200KB+半关闭（reuse 开/关）、UDP 32/512/1200、reuse 顺序三连接、error 回复（code=6）、default 换 8 个 PSK × TCP 50KB 全过；userkey/ClientID 已接（userkey= 字段+编辑器、v4/v5/v6、超255B报错）：官方 v6/v5 带 userkey 实测、sing-box 1.14.10 多用户 inbound alice/bob 区分与错 key 拒绝实测；sing-box UDP 既有失败已定位为沙箱 unconnected sendto EPERM（sing-box 日志 packet upload closed: sendto operation not permitted，目标解析正确），经 SOCKS outbound 中继 v4/v5/v6 UDP 32/512/1200 全过、非协议差异；手册仍标 beta，后续线格式变更需跟进；证据链见 docs/snell-v6.md |
| WireGuard | 本次补齐 | Rust（需开关编入）：Noise IKpsk2/cookie/rekey/keepalive/allowed-ips、smoltcp 客户端栈 TCP+UDP、隧道内 DNS；allow-peer-access 入站 TCP+UDP 转发本机同端口（UDP 限 passthrough 端口列表、flow 限额同 TS；**已与真实 sing-box WG peer 实测** 2026-12-22：peer 经 socks 入站向 self-ip:passthrough 端口发 TCP 50KB/UDP 32/512/1200 回显全过）；listen-port 服务端模式（入站握手响应、endpoint 漫游、peer 间转发、回环测试）；prefer-ipv6 已接（段键与 ip-version=prefer-ipv6/v6-only，endpoint 解析优先 v6 回退 v4）；underlying-proxy 已接 UDP 中继面（每 peer 一条 socks5 UDP ASSOCIATE/ss/ssr/masque 通用与 WARP/hy2/tuic/shadowquic/WireGuard/Tailscale 中继关联、回包源作 endpoint 漫游、无中继面前置与 listen-port 组合明确报错不静默直连；WG 作前置已接（共享引擎内层栈 TCP+UDP，listen-port 服务端模式作前置明确拒绝）；**已与真实 sing-box WG endpoint + socks5/ss 前置实测** 2026-12-22：两前置 TCP 200KB+半关闭、UDP 32/512/1200 全过，http 前置明确报错）；private-key-keystore-name 已接线；**已与真实 sing-box 1.14.10 wireguard-go endpoint 端到端互通**（2026-12-20 复测）：握手 + TCP 200KB + UDP 回显通过 |
| Tailscale（客户端子集） | 本次补齐 | Rust（需开关编入）：auth-key 注册/netmap 增量/DERP 中继/disco+STUN 直连尝试/MagicDNS/出口节点/子网路由，优先兼容 Headscale；身份密钥 App Group 持久化；interactive-login（AuthURL 轮询注册，URL 经 Event::Notice 回报 App 节点页显示/打开/复制，不进日志）；节点编辑按官方三种加入方式做 UI（账号登录/Auth Key/Headscale 三选一卡片、加入状态 tailnet/IP/在线对端、登出删身份、accept-routes/accept-dns 默认开、exit-node/advertise-*/tags/ephemeral 开关带默认值）；accept-dns=false 不用 MagicDNS/控制面 resolver；allow-peer-access/advertise-routes/advertise-exit-node 已接线（Hostinfo RoutableIPs 通告 + any_ip 终结 + 入站 TCP 转发本机同端口/真实目的 + 本机 UDP 交付（任意端口转回环同端口，flow≤128/队列16/60s/payload≤2048B，出站回包先识别交栈不截走；**已与真实 tailscaled 对端实测** 2026-12-22：对端 socks 向本节点 tailnet IP 发 TCP 50KB/UDP 32/512/1200 回显全过），validate_config 拦截已移除）；UDP exit/子网转发已实现（flow≤128、队列 16、60s 回收、payload≤2048B、回环/广播/组播目的丢弃；**已实测** 2026-12-22：Orbit 客户端经 Orbit advertise-exit/subnet 节点 UDP DNS 全过、客户端 exit/subnet 包已达真实 tailscaled 对端且其日志确认尝试转发（对端 host 转发被沙箱 v6 socket 挡，见 interop-testing.md））；magicsock 路径评分/候选排序/NAT 分类/birthday probing 补强（非完整 magicsock）；**已与真实 Headscale 0.29.8 + tailscale 1.106.6 对端互通**（2026-12-22 ptrace tracer 绕沙箱 UDP 限制复测）：DERP 路径 TCP 200KB+半关闭、UDP 32/512/1200 回显全过；直连路径 TCP/UDP 全过且对端 status 显示 direct 127.0.0.1:41642、tailscale ping via 直连、disco 日志 now using 直连 endpoint、STUN 学到的 endpoint 已上报控制面；空闲超时 idle-timeout（秒，旧名 idle-keepalive 兼容，0/-1 不回收）引擎无活动自动停机回收、下次连接重建；作 underlying-proxy 前置已接（共享引擎内层栈 TCP+UDP，引擎上限/队列封顶；前置自身 underlying 明确拒绝，交互登录 AuthURL 无出口需 auth-key/已授权身份） |
| TrustTunnel | 本次补齐 | Rust（需开关编入）：H2 优先/H3、Basic 认证/_check/TCP/_udp2 UDP、tt:// 深链；多 endpoint 故障转移 + subscription-url 拉取；ICMP echo 转发框架（_icmp 流）；anti-dpi 随机长度填充头；client-random-prefix/mask 与 auth-key 已注入 TLS client_random 线格式（自定义 CryptoProvider secure_random，TCP 与 H3 QUIC 路径均生效），**已与官方 endpoint 1.3.1 规则实测**（2026-12-22：prefix/auth-key 规则下带凭证通过、无凭证被拒；auth-key 派生公式按官方校验修正为 AES(key=HKDF(info="tls13 encryption context"), plain=SHA256(SNI)[..16])）；TLS 指纹伪装明确报错；**已与真实 trusttunnel_endpoint 1.3.1 互通**：HTTP/2 TCP 200KB + 半关闭、UDP 32/512/1200 回显、HTTP/3 TCP 200KB 与 UDP 32/512/1200 回显均通过（H3 半关闭 FIN 不传播为 endpoint 语义，closed=false 如实记录） |
| SSR（ShadowsocksR） | 本次补齐 | Rust（需开关编入）：protocol origin/auth_sha1_v4/auth_aes128_md5/auth_aes128_sha1/auth_chain_a..f、obfs plain/http_simple/http_post/random_head/tls1.2_ticket_auth/tls1.2_ticket_fastauth、encrypt-method=none 与旧流加密/AEAD（非 origin 插件 + AEAD 为非法组合明确拒绝，SS2022 方法拒绝）；**已与 shadowsocksrr/shadowsocksr Python 参考服务端实测**（2026-12-22）：TCP 200KB+半关闭 6 组合、UDP 32/512/1200 3 组合全过；random_head/auth_chain_c–f 已实现并实测（2026-12-22：TCP 200KB+半关闭 12 组合、UDP 32/512/1200 5 组合全过，含 f 自定义换钥间隔）；多用户 protocol_param=uid:key 已实测（auth_chain_a/c/f TCP+UDP，参考服务端 mu 列表缺 b–f 且 UDP mu 检查 bytes/str bug，未修服务端时 b–f 多用户必失败，见 interop-testing.md） |
| ShadowQUIC（JLS） | 已实现 | Rust（需开关编入）：自研 JLS crypto session（TLS 1.3 ClientHello fake random、ServerHello 校验失败即断开不降级）、命令层 TCP/UDP datagram/UDP-over-stream、cc cubic/bbr/reno；Swift 分派/节点编辑器（username/password JLS 凭据、sni 伪装域名、udp-over-stream 开关）/分享链接/Clash YAML/sing-box 风格导入已接线，校验：username/password 必填、sni=off 与 IP 伪装域名拒绝、zero-rtt 已实现（PSK 票据单次使用、官方 0.4.16 zero-rtt 实测接受）、pin/预期证书名/指纹/ECH 不适用明确拒绝；underlying-proxy 前置 UDP 中继（socks5/ss/ssr/masque 通用与 WARP/hy2/tuic/shadowquic/WireGuard/Tailscale）可用，shadowquic 作前置已接通（TCP 链式+UDP 中继，共享会话、association 表 1024 上限、深度防环、失败带「前置」；无真实服务端 loopback 待真机）；**已与官方 shadowquic 0.4.16 实测互通**（2026-12-22）：TCP 200KB+半关闭、UDP stream 32/512/1200、UDP datagram 32/512 全过，datagram 1200 超路径 MTU 且协议无分片（官方客户端同限，大包请开 udp-over-stream）；0-RTT 已实测；HRR 客户端已实现但官方服务端明确拒绝 HRR（转伪装），首发三组 key_share 避免触发 |
| MASQUE（通用 CONNECT/CONNECT-UDP + WARP cf-connect-ip） | 本次补齐 | Rust（需开关编入）：通用模式 TCP 走 HTTP/3 classic CONNECT、UDP 走 CONNECT-UDP（RFC 9298，datagram 不可用回退 capsule），Basic 认证、port-hopping；mode=warp 为 Cloudflare WARP CONNECT-IP（rust/protocol/src/warp.rs）：QUIC/HTTP3 扩展 CONNECT（:protocol=cf-connect-ip、:authority=cloudflareaccess.com、SNI 缺省 consumer-masque.cloudflareclient.com），设备 ECDSA P-256 私钥（private-key，SEC1/PKCS8 DER base64 或 PEM）手写 DER 自签客户端证书 mTLS，服务端叶子 SPKI 与 endpoint-public-key（base64 SPKI DER）pin 比对不走 WebPKI 链（CertificateVerify 仍验签），IP 包走 QUIC DATAGRAM（quarter stream id+context 0，MTU 缺省 1280、超限丢弃计数），capsule 流排空处理 ADDRESS_ASSIGN 等控制 capsule（记录忽略，地址以 self-ip/self-ip-v6 为准），内层 TCP/UDP 复用 WireGuard smoltcp 栈；每节点共享一条连接懒连接/断线下次需求重连/空闲 120 秒关闭，probe_handshake 测速触发建连；通用 MASQUE 作前置已全接（TCP classic CONNECT + UDP CONNECT-UDP 共享 H3 会话多路复用，datagram 不可用回退 capsule），WARP 作前置 TCP/UDP 同样共享连接；目标域名本地解析（dns_cache，规则层通常已解析为 IP）；**未与真实 Cloudflare WARP endpoint 实测连通**（沙箱 UDP 出站被禁），本地内存 UDP 假服务端回环覆盖 mTLS/CONNECT 伪头/capsule/TCP·UDP 回显/错 pin 全等待者报错，待真机用真实注册参数验证 |
| 节点参数 test-url / underlying-proxy / interface 等 | 本次补齐 | underlying-proxy 链式代理全接通：Swift 协议经前置节点建连再握手；TCP 型 Rust 协议经 Rust chain（前置 socks5/http/snell/trusttunnel/ss/trojan/vmess/anytls/h2-connect/naive/ssh/ssr/VLESS-REALITY/masque 通用与 WARP/hy2/tuic/shadowquic/WireGuard/Tailscale，嵌套深度上限 4）；UDP 型主节点（hy2/tuic/masque/shadowquic/WireGuard/naive+quic/trusttunnel http3）数据报经前置 UDP 中继（socks5/ss/ssr/masque 通用 CONNECT-UDP 与 WARP 内层会话/hy2/tuic/shadowquic QUIC UDP 会话/WireGuard/Tailscale 引擎内层 UDP 会话）；hy2/tuic/shadowquic/WG/TS/masque 前置同配置共享一条连接/会话/引擎懒连接、空闲回收、引擎/会话/association（1024 上限）/队列/目的数全封顶（front.rs/quic_client.rs/masque.rs），与主节点引擎相互独立；明确拒绝且失败带「前置」（供组内换成员重试）：Tailscale 主节点及 TS 前置自身 underlying（控制面/DERP 只能直连，CELLULAR/CELLULAR-ONLY 上一跳可用）、WG listen-port 服务端模式作前置、无 UDP 中继面前置给 UDP 主节点；TS 前置交互登录 AuthURL 无 Swift 出口，需 auth-key 或已授权身份，冷启动未授权超时报错；Swift 白名单（Upstream.dial/RustProtocols configDict/underlyingDict/rejectUnknownOptions）与 Rust validate_config 同口径；underlying-proxy 可写组名，上一跳握手中断自动换下一成员重试最多 2 次（Swift dial 与 Rust TCP 路径，select 组当前选中排首）；interface 平台限制保留 |
| AnyTLS v2 / h2-connect（含 CONNECT-UDP） | 本次补齐 | AnyTLS reuse=true 会话池多路复用（64 流/会话、空闲 60s 回收）；h2-connect UDP 走 CONNECT-UDP（RFC 9298/9297 capsule，udp-relay=true 才启用）；AnyTLS/h2-connect 已真实服务端互通（见 interop-testing.md） |
| shadow-tls v2/v3 | 本次补齐 | Rust 自研 TLS 1.3（session_id HMAC/帧 HMAC 链/证书链校验），节点强制走 Rust、未编入明确报错，UDP 明确拒绝；已与 sing-box 1.14.10 shadowtls 入站实测：v3 TCP 200KB+半关闭、v2 TCP 200KB（半关闭后 RST 不干净，记录在案）；ech-config 已映射 Hy2/TUIC Rust QUIC ECH |
| policy-path 订阅（节点行/URI/base64/Clash YAML） | 本次补齐 | 含各协议 URI 与 [WireGuard]/[Tailscale] 段；Clash YAML proxies 子集解析（ss/trojan/vless/vmess/hy2/tuic/snell/wg/http/socks5/shadowquic） |
| 订阅链接一键导入 UI | 本次补齐 | 生成新配置或合并，链接不进日志 |
| 订阅用量/到期 | 本次补齐 | 下载时捕获 subscription-userinfo 响应头随远程资源缓存元数据保存（policy-path 刷新与订阅一键导入同一路径），诊断页按策略组展示用量/剩余/到期；服务未返回如实空状态，不编造 |

## [Proxy Group]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| select | 已实现 | |
| url-test（interval/tolerance/timeout） | 已实现 | TCP/经代理 HTTP 两种测速模式本次补齐 |
| fallback | 已实现 | |
| load-balance（persistent） | 本次补齐 | 可用成员轮询；persistent 同目标固定成员经 App Group 跨进程持久化（24h 过期、上限 4096 条淘汰最旧），重启/App 与 Tunnel 间保持 |
| smart | 本次补齐 | 时间加权评分（真实连接首字节/URL test 同评分、抖动、丢包 50ms/1%、policy-priority 乘数）、preferred 集+平滑加权、健康/失败 retry 顺序、失败/过慢标 failed 可恢复、UDP 响应/静默失败反馈、per-site（注册域）成功/失败记忆与亲和、首 MB 慢传输降级、固定 5 分钟复测；数据路径已接反馈与失败自动换候选（decisionCandidates 有序候选、select 穿透 smart、最多试 4 个/多候选单次超时 6 秒、失败逐个回报降分，HTTP CONNECT/普通 HTTP/SOCKS5/TUN TCP 路径接线；无握手确认协议首字节前死亡靠 Relay 回报降分、下一连接换候选，不重放已发数据；MITM 解密上行已接候选 retry（最多4个/6秒/不重放）；TUN UDP 会话已接候选 retry（decisionCandidates 有序候选、最多4个、单候选静默窗3秒、首响应前静默/显式失败换候选重发未确认数据报（缓冲8包/16KB）、首响应确认后永不重放、失败逐个回报降分与 TCP 一致；单向无响应 UDP 经多候选 smart 会逐候选重发，固有取舍；SOCKS5 UDP ASSOCIATE 路径未接 retry/反馈）；MTProto DC 轮换已接候选 retry 与失败回报），校验不再逐组警告；常用搜索/视频服务各地区域名+登录+人机验证+视频资源域名同站共用出口与故障切换，直连 IP 按 ASN 归组 v4/v6 共用出口、单地址失败/慢降级只影响该地址（不记节点级全局惩罚、不搬 ASN 亲和） |
| subnet / ssid | 本次补齐 | SSID/BSSID/TYPE/default 条件 + SUBNET 规则（SSID:/BSSID:/TYPE:）；SSID/BSSID 经 NEHotspotNetwork.fetchCurrent 后台刷新、App Group 共享、决策上下文与 $network 共用；平台条件：需 Access Wi-Fi Information entitlement（须 Apple Developer 后台开启 capability 并重签 profile，仅改 entitlements 会安装失败，故默认未内置，设置页有说明）+ 精确位置/VPN 已安装等任一；未满足时 nil 优雅降级不命中；ROUTER/MCCMNC 无公开 API 不命中（校验提示）；设置页展示当前 SSID/BSSID/类型与刷新 |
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
| PROTOCOL（HTTP/HTTPS/TCP/UDP/QUIC/STUN/MTProto/DOH/DOH3/DOQ/DOT/DNS） | 本次补齐 | UDP 载荷分类判定 STUN（RFC5389/3489）/QUIC（long header 验版、short header 仅 443 启发式）；TCP 伞形含 HTTP/HTTPS/MTProto/DOH/DOT/SOCKS5、UDP 伞形含 QUIC/STUN/DNS/DOQ/DOH3；SOCKS5 UDP 同分类 |
| USER-AGENT | 本次补齐 | 仅 HTTP 代理路径且客户端带 UA |
| URL-REGEX | 本次补齐 | 仅普通 HTTP 完整 URL |
| PROCESS-NAME / DEVICE-NAME / MAC-ADDRESS | 平台限制（不做） | iOS 无公开 API，永不命中 + 校验警告 |
| SCRIPT（type=rule） | 本次补齐 | 同步求值上限约6秒、失败不命中；锁外求值不阻塞并发决策，结果缓存TTL 5s/512条（依赖时间/网络的脚本最多滞后5s） |
| AND / OR / NOT 逻辑组合（嵌套/RULE-SET 子规则） | 本次补齐 | 深度上限 10 |
| FINAL | 已实现 | 非末尾警告 |
| pre-matching / notification 规则参数 | 本次补齐 | pre-matching 规则优先求值；notification=true 命中发本地通知（60s 节流） |

## [Host] 本地 DNS 映射

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 固定 IP、通配 pattern | 本次补齐 | 首个命中生效；多地址逗号列表（v4/v6 混写）按查询类型过滤全部应答 |
| 别名域名 | 本次补齐 | 上游解析别名后换回问题段 |
| server: 指定上游（含 DoH） | 本次补齐 | 多服务器逗号列表；server:system/syslib/force-syslib 交系统解析器（getaddrinfo，5s 超时），.local 默认系统解析，别名/脚本指定 system 同样生效 |
| script: DNS 脚本 | 本次补齐 | addresses/servers 两种结果 |
| RULE-SET:/DOMAIN-SET: 前缀（[Host]） | 本次补齐 | `DOMAIN-SET:<url> = server:…` / `RULE-SET:<url> = 10.0.0.10`；仅域名类条目参与（IP 类忽略）；与 [Rule] 同 URL 共享下载/缓存，Host-only 集合也纳入远程资源；顺序首命中；DNS 动态读引擎 ruleSets，刷新即时生效 |

## HTTP 处理

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| [URL Rewrite] 302/307/reject 系 | 已实现 | 正则安全防护本次补齐 |
| [Header Rewrite] add/del/replace | 已实现 | 普通 HTTP 请求 + 响应两阶段（响应规则命中走缓冲组帧路径）+ MITM 两阶段；Core 新增 hasRules(phase:url:) 供上层按 URL 判断是否缓冲（Tunnel 接入后可避免任意响应规则导致全部响应缓冲） |
| [Body Rewrite] 正则替换 | 本次补齐 | 普通 HTTP + MITM，UTF-8、4 MiB 上限 |
| [Body Rewrite] jq | 本次补齐 | 自研 jq 引擎（Core/JQEngine）：管道/逗号流/赋值与更新赋值/替代 //、数组对象构造与插值、if/try/as 绑定、常用内置函数（map/select/with_entries/test/sub/gsub/sort_by/group_by/del/getpath/setpath/recurse/walk 等）；无输出/出错保留原文；步数/输出上限防爆；def 自定义函数（$值参数/过滤器闭包/递归/按元数重载）、reduce/foreach、@format（text/json/html/uri/csv/tsv/sh/base64/base64d，含 @format 插值形）、日期函数（now/todate/fromdate/gmtime/localtime/mktime/strptime/strftime/strflocaltime）已补齐（语义对照 jq 1.7）；as 解构模式已补齐（[$a,[$b]]/{$a,k:[$c]}/字符串键/?// 备选，类型不符报错）；import/include 已补齐：无文件系统模块源，库源码来自配置内嵌段 [JQ Library <path>]（原文保留不剥注释），import "path" as $x; 后 $x::f 调用、include 并入当前文件命名空间、库内 include 仅库内可见不导出到主程序（库合并语义对齐 jq 1.7）、.json 数据导入绑值数组、库内嵌套 import/include、循环/缺库/库含主表达式明确报错（配置校验与引擎构建期即报）、库定义冲突/超限进校验报告；$x::f(args)、库内前向引用与重复 def 前向引用为超集于 jq 1.7（一处差异）；module 元数据接受忽略、modulemeta 已定义库返回 {}；input/inputs 按单输入流语义（input 抛 break、inputs 空流）；数字统一 Double（大整数精度受限） |
| MITM/明文 HTTP 压缩 body | 本次补齐 | Body Rewrite 与脚本处理前按 Content-Encoding 解码、改完按原编码回写（脚本改/删 CE 头则尊重脚本；回编码失败回退 identity 并剥头；body 被改移除 ETag/Content-MD5）：gzip/x-gzip、deflate（zlib 与 raw 两种）已实现，解码上限防 zip bomb；br/zstd 已接纯 Rust 编解码（brotli 7/ruzstd，窗口/字典/炸弹防护；未改原样回写、改后按原编码重压 br q4/lgwin21・zstd Fastest，输入上限 4MiB/输出膨胀超界回退 identity 剥头）；多重编码、zstd 窗口>8MiB/带字典、brotli large-window 透传+限频日志 |
| [Map Local] text/tiny-gif/base64/file | 本次补齐 | 普通 HTTP + MITM；file 上限 15 MB（手册值）；file 为 http(s) URL 时下载缓存 + update-interval（默认 86400、0 同默认、负值禁用自动更新、同 URL 首行间隔共享缓存、后台/手动刷新、热路径只读缓存）；file 按扩展名推断 MIME |
| [IP Rewrite] | 本次补齐 | 目标地址改写（from = to / from -> to），普通 HTTP 路径生效 |
| force-http-engine-hosts | 本次补齐 | 命中主机强制 MITM 路径（仍需 CA 信任）；Host List 语义（通配、-排除首命中、:port/:0、特殊标记） |

## [MITM]

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 本地 CA 自签、叶子证书、TLS 终止 HTTP/1.1 | 本次补齐 | DIRECT 与代理节点均可解密：代理节点经 SecureTransport 自定义 IO 在字节流上再加密上行 |
| hostname 通配/排除 | 已实现 | |
| ca-p12 / ca-passphrase 导入 | 本次补齐 | 失败日志 + 回退本地 CA；私钥不落 Keychain |
| skip-server-cert-verify | 已实现 | |
| h2 MITM 流式 / QUIC 解密 | 本次补齐 | 客户端 h2 终止（ALPN h2）：请求头完整即处理，DATA 经 128KiB 有界队列流式泵入上游，与响应并发（双向流边发边收），请求/响应 trailers 双向转发；背压：队列满停读 socket + WINDOW_UPDATE 消费后补发，16 stream/连接窗 512KiB 守 Tunnel 内存；Body Rewrite/wantsBody 脚本仍收集（上限见实现）；上游 TLS 协商 ALPN h2 时走原生 h2 上游客户端（每 stream 一连接单 stream、无上游连接复用，响应 1xx/流式/收集改写/脚本/trailer 均处理，队列 512KiB 背压），协商 http/1.1 或明文回退 HTTP/1.1 chunked 转译，gRPC 等要求原生 h2 的服务端可走 h2 上游；gRPC 修正：头块 CONTINUATION 分片、DATA padding 补窗、trailers 校验/转发/Trailers-Only、gRPC 无 h2 上游明确 502 不冒充；限制：h2c 明文不做 prior-knowledge；QUIC/HTTP3 解密平台限制不做（无 UDP 443 终止栈，block-quic 迫回退，非待办）；上游 h2 与客户端 h2 均未真机实测 |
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
| 远程脚本（script-path 为 http(s) URL） | 本次补齐 | URL 校验/条件请求/失败退避/状态接口，下载缓存按 script-update-interval 刷新（-1 不自动更新、0 用默认 86400），可选 SHA256 不符拒绝更新保留旧缓存；配置 > 远程资源 > 远程脚本详情 UI（立即更新失败原因如实、清单与详情不展示完整 URL）；手动刷新远程资源含远程脚本并热重载运行中隧道 |
| $request/$response/$done/$argument/$script | 已实现 | |
| $trigger/$input/$cronexp/$event/$domain | 本次补齐 | |
| $environment / $network | 本次补齐 | wifi.ssid/bssid 经 NEHotspotNetwork 快照填入（条件同 subnet 行，未取得为 null）；运营商/路由器无公开 API 给 null |
| $utils.geoip/ipasn/ipaso/ungzip | 本次补齐 | 默认内置 DB-IP Lite 库；ungzip 输入 base64 |
| $surge.setSelectGroupPolicy/setOutboundMode/logbook | 本次补齐 | 出站模式 rule/direct/global-proxy |
| $httpClient（get/post/put/delete/head/patch/options） | 本次补齐 | insecure/auto-redirect/binary-mode；流式限长 |
| $notification / $persistentStore / console / setTimeout | 已实现 | |
| $httpAPI | 本次补齐 | 隧道脚本进程内 dispatch（实时上下文：DNS flush 真清缓存/重载/测速/脚本求值）；App 脚本经 App Group+Darwin RPC 到运行中隧道执行，RPC 不通回退进程内（实时动作 503 如实报错）；端点族：profiles/current+reload、policies+test、policy_groups/select/test/test_results、outbound、traffic、requests/recent、dns+flush、modules（隧道内热重载）、features/mitm|capture|rewrite|scripting（共享开关即时门控）、scripting/evaluate+cron、loglevel、mitm/ca、external_resources；Mac 专属 501、dns_delay 501；回调 (error,{status},json,result) |
| $intent（快捷指令） | 本次补齐 | App Intents（开关 VPN/状态查询 + App Shortcuts）；隧道脚本内无快捷指令上下文仍 null 并注明 |
| max-size / debug / wake-system | 本次补齐 | max-size 默认 1MB、-1 硬上限 16MB、响应超限跳过透传/请求超限终止连接；debug 本地重读/远程后台重拉/console.log 镜像 notes；wake-system Core cron 计划+静默通知排程（Tunnel/App 双排程签名租约去重）+ App 启动/前台补跑错过 cron（每脚本至多一次合并）；iOS 不保证唤醒挂起 App；script-update-interval=-1 禁用自动更新 |
| binary-body-mode / 脚本引擎 | 本次补齐 | $request/$response.body 以 Uint8Array 注入，$done 可回 Uint8Array；engine=auto/jsc/webview 已解析：WKWebView 无法在 Packet Tunnel 扩展进程创建（WebKit 仅主 App 进程，扩展无 WebContent 服务），隧道脚本 engine=webview 明确日志回退 JavaScriptCore 不冒充；App 侧 WebView 宿主已实现收集式桥接（$done/$httpClient/$httpAPI/$persistentStore/$notification/$surge，$httpAPI 经轮询队列串行分发与 JSC 共用 dispatch、回调形态一致，selectGroupDetails 注入快照；$utils 同步 API 无法经轮询桥实现保持 null 如实标注），未真机验证 |
| 重脚本隔离 | 本次补齐 | 并行门（JSC ≤2、WebView ≤3）+ 超时看门狗 + 输入/输出/在途上限组合：扩展进程收紧（$httpClient 响应 8MB、max-size=-1 硬上限 8MB、单脚本在途 $httpClient ≤4、源码上限）、$done 结果隔离校验（body 超硬上限或头 >256 个/64KB 整份作废放行原文，Panel/地址列表截断有界）；JSC 公开 API 无堆内存上限/硬中断，无法进程级硬隔离（见下行） |
| JS 死循环硬中断 | 平台限制（不做） | JavaScriptCore 无公开中断 API，看门狗只放行调用方 |

## [Panel]、通知、Widget、按需连接

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| [Panel] 静态面板 | 本次补齐 | 策略页 + 配置页展示 |
| [Panel] 动态脚本面板 | 本次补齐 | 手动刷新 + update-interval 进入页面刷新 |
| 本地通知（脚本） | 已实现 | 需主 App 授权 |
| 规则命中通知 | 本次补齐 | notification=true 规则参数，60s 节流 |
| On Demand 按需连接 | 本次补齐 | any-interface + on-demand-ssid（WiFi SSID 匹配）+ on-demand-domain（DNS 搜索域匹配） |
| Widget 桌面小组件 | 本次补齐 | WidgetKit target（small/medium）：连接状态 + 流量累计，App Group 共享；签名/App Group 配置需真机验证 |
| VPN 状态与流量统计 | 已实现 | 累计/速率估算/请求日志；逐包实时/逐流统计见外部资源与工具「逐包实时流量统计」行（观察窗口或抓包开启时统计） |

## DNS / Fake-IP / 数据库

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 明文多上游、TC 截断 TCP 回退 | 本次补齐 | |
| DoH（RFC 8484） | 已实现 | 多服务器本次补齐 |
| Fake-IP + 域名还原 | 已实现 | |
| DNS REJECT NXDOMAIN | 已实现 | |
| GeoIP MMDB 读取/下载/换源失败保留旧库 | 本次补齐 | 状态持久化 + 设置页展示；disable-geoip-db-auto-update 消费（自动刷新只用缓存/内置，手动刷新仍下载） |
| ASN MMDB | 本次补齐 | 需 asn-db-url |
| DNS 热重载 | 本次补齐 | 配置热重载时上游/加密 DNS/Fake-IP/[Host]/[DNS Rule]/always-real-ip/Ponte 池/DNS 脚本引擎整组快照原子替换 + 响应缓存整表失效（generation 防在途旧答案回写），不重启隧道；Fake-IP 网段不变保留映射、变更/关闭换池（旧假 IP 重新查询恢复，日志明示）；NEDNSSettings 虚拟 DNS 指向变化仍需重启（日志明示）；Tunnel target 内无单测直测，靠代码审查与真机/CI 覆盖 |
| DNS 缓存/统计/预取 | 本次补齐 | 响应缓存（TTL 钳制 5–3600s、2048 条上限、命中/未命中/上游计数）；近过期预取刷新（剩余 TTL ≤ min(30s,20%) 且 TTL≥20s 时后台重查更新缓存，先应答旧值；并发上限 8、同 key 10s 限频、失败保留旧条目）；统计经 LocalAPI /v1/dns 暴露；缓存明细经 LocalAPI /v1/dns/cache 暴露（DNSCacheEntryInfo：域名/类型/剩余 TTL/答案摘要至多 8 条，工具页 DNS 缓存列表展示，快照口径不逐秒跳动）；DNS 应答解释 DNSExplain 从已拿到应答抽答案/rcode 给 dnsResult/failureReason（NXDOMAIN/SERVFAIL/REFUSED/FORMERR/NOTIMP/NODATA/无应答区分，REJECT 来源标注规则拦截不误报上游故障，不为记录额外解析） |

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
| RULE-SET/DOMAIN-SET/policy-path/脚本远程缓存刷新 | 本次补齐 | 手动刷新（含远程脚本/GeoIP/Map Local）后经 RPC 热重载运行中 Tunnel 重新应用缓存、不需重启；隧道未运行时下次启动应用；清单只显示主机与文件名不展示完整链接 |
| Capture 过滤 / always-capture | 本次补齐 | /v1/capture/filters 与设置页共用设置在记录路径消费：scope off/none 不记录，type all/metadata（剥 body 预览）/keywords/pattern（正则）/none，disabledKeywords 命中不记录（优先级高于 type 放行）；规则参数 always-capture 强制记录含 body，覆盖 capture 总开关与全部过滤；被过滤连接不计累计流量 |
| 请求记录精确字段 | 本次补齐 | 记录时落盘命中规则序号/总数、规则类型/值/指向策略、策略链（规则策略→…→实际出站，retry 换节点校正链尾）、实际出站类型、always-capture 标记，详情页优先用记录值不随后续配置漂移；旧记录无字段兼容解码、回退按当前配置还原 |
| HTTP 捕获与请求查看器 | 本次补齐 | 请求日志列表/过滤/详情 + body 预览（截断 4K，缓冲路径填充，详情页展示）+ 复制为 cURL / 分享脱敏 HAR（请求详情「导出」）；抓包会话 HAR 1.2 导出（HARExporter，Chrome DevTools/Charles/mitmproxy 可打开）：条目上限 500、敏感头与 URL userinfo/query 凭据强制脱敏不可关、规则/策略/失败原因/字节数放 _orbit 扩展字段；边界：body 为 4KB 预览非完整 body，CONNECT/TUN 无 HTTP 请求行条目为合成占位（method CONNECT/UNKNOWN、status 0、comment 明示）不冒充真实抓包；记录 HTTP 字段有界（方法/URL/状态码/头数≤64/头名≤128/头值≤1024 封顶，敏感值落盘前脱敏） |
| 逐包实时流量统计 | 本次补齐 | TUN 包泵逐包入账（上行读入/下行回写整批），逐流（五元组，流表上限 512、空闲 180 秒过期）字节/包数/速率（快照差分+EWMA），1 秒节流经 App Group 文件发布，工具「实时统计」页展示；仅观察窗口（页面心跳）或抓包开启时统计，关闭零成本；口径为 L3 整包含包头，只含 TUN 路径（系统 HTTP 代理路径不在内），与请求记录载荷累计不同 |
| L3 抓包 pcap | 本次补齐 | TUN 入口+回写经 PacketCaptureSequencer 定序（下行入队即登记、上行整批前先提交已登记下行、串行观察，环序=登记序、时间戳非递减、积压 4MiB 封顶丢弃计数）+ IP 包环形缓冲（默认 4MiB 可调 1/2/4/8、包数上限 20000、超限淘汰最旧并计数），导出经典 pcap（LINKTYPE_RAW）分享；开关/上限/状态/导出在工具「实时统计」页，停抓/停隧道自动导出；capture 总开关与过滤设置同样生效（按协议/地址摘要匹配，metadata 只存 96 字节包头），规则级 always-capture 无 L3 规则上下文不适用；不含系统 HTTP 代理路径与隧道上游连接（不经 TUN），非全设备抓包 |
| http-api-tls | 本次补齐 | MITM CA 为 127.0.0.1 签叶子做 TLS 回环监听；签发失败不启动、不降级明文；客户端须信任 Orbit MITM CA，未真机验证 |
| 订阅转换（Sub-Store 式子集） | 本次补齐 | policy-path 节点并入策略组前按组参数声明式过滤/重命名：sub-protocols 协议过滤、sub-filter/sub-exclude-filter 名称正则、sub-rename-pattern+sub-rename-template（$1..$9 与 {name}/{index}/{protocol} 占位、重名自动后缀），组编辑器有 UI 入口；非法正则该项不生效并由校验报告（不把整组过滤没）；JS 脚本转换已做（sub-script-b64 内嵌、JSC 沙箱、超时/上限、组编辑器入口+试运行，失败保留节点；异步已支持：transform/operator 可为 async 函数或返回 Promise、$result 可赋 Promise，微任务泵+setTimeout/clearTimeout 等待落定，reject/抛错/超时未落定保留转换前节点，失败结果缓存避免重载反复等超时；边界：无网络沙箱、源码/节点数/JSON/定时器数封顶，JSC 无硬中断/堆上限，死循环靠并行上限与超时放弃等待）；远程订阅合并去重已做（多 policy-path/一键导入合并按协议+地址+端口+凭据指纹去重、异名同身份只留首个、同名不同身份沿用 2/3 后缀改名、默认开、组参数 sub-dedupe=false 可关且组编辑器有开关；传输参数不同不算重复） |
| 备份恢复合并 | 本次补齐 | Core apply(mode:.merge)：配置/模块同名同文跳过、异文改名保留两份、选择只补缺失、激活/出站保留当前；App 界面入口已接（设置>备份与恢复，合并语义说明+明细报告+恢复后即时刷新） |
| HTTP API / CLI / 跨进程 RPC | 本次补齐 | [General] http-api 回环 API（X-Key）与 $httpAPI、App↔Tunnel RPC（App Group 邮箱文件 + Darwin 通知，单槽串行、UUID 匹配、去重、30s 过期丢弃）共用同一 dispatch 与实时上下文；设置页 DNS 刷新/配置重载走 RPC；隧道未运行时超时如实报错；iOS 无 CLI |
| 诊断/测速工具 | 已实现 | 节点测速、远程资源刷新、校验报告 |
| 工具页分组（学 Surge Utilities 组织） | 本次补齐 | 工具一级三组：先来这里（零配置工具箱/故障排查/规则评估统计/MITM 安全）、当前会话（最近请求/DNS 缓存/实时统计/网络诊断/事件/实时速度/临时规则/终端）、已保存数据（HTTP 抓包会话/数据包抓包会话/流量统计/日志本/Wi-Fi 时间线），入口名=标题、彩色圆角徽标统一走 OrbitDirectoryRow；DNS 缓存计数/清空走隧道 LocalAPI、事件为隧道事件+日志警告错误、终端为本地命令式诊断（ping 为 TCP 计时非 ICMP）、HTTP/pcap 会话保存快照可查看/分享/删除、Wi-Fi 时间线只记网络身份变化（SSID 取不到只记类型）；Swift 未本地编译待 CI、真机未测 |

## 诊断与规则工具（借鉴 Reka 功能形态，独立实现）

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| Explain Route | 本次补齐 | RuleEngine.explain(host/port/TCP·UDP)：命中规则、是否临时规则、策略组展开路径、实际出站、是否需 DNS/缓存命中/解析 IP，与 decision 同一求值路径、不计命中不发通知；App 输入界面已接入（host/port/TCP-UDP、URL 粘贴容忍、后台求值） |
| 临时规则（1 分钟–24 小时/断开清除） | 本次补齐 | 排在配置规则前、引擎求值时查到期（长驻 Tunnel 即时失效）；TemporaryRuleStore.add 钳制时长并校验原文，clearOnDisconnect 标记 + Store/Engine 清除 API；Tunnel 断开双清（存储+引擎）、热重载即时生效、App 时长预设界面已接入 |
| 规则命中计数持久化+重置 | 本次补齐 | decision 真实流量路径计数（预览传 countHit=false），App Group 持久化、跨进程取最大值合并、每16次递交快照、写盘至少间隔5s节流、flush/reset API；App 展示已接入（诊断 Top5/规则行徽标/全表搜索/重置确认） |
| DNS 结果来源与耗时记录 | 本次补齐 | DNSResolutionRecord/Log：来源 cache/hosts/FakeIP/明文/DoH/DoT/DoQ/脚本/REJECT + 上游 + 耗时，环形 500 条跨进程存储与按来源汇总；Tunnel DNSService 逐应答记录已接入（内存环 256、后台批量落盘、上游只记 host[:port]）；App 来源汇总/最近记录已接入 |
| 泄漏测试/NAT 类型/一键诊断 | 本次补齐（Core+界面） | NATClassifier（RFC 3489 观测分类）、DNSLeakChecker（观测解析器与预期/本地 ISP/国家比对判定）、NetworkDiagnostics 报告汇总（未测如实标 unknown）；一键诊断结论区已接入（只喂真实观测、无数据源如实标未测）；STUN 主动探测（RFC5389，4 台公共服务器、映射/过滤判定）与 DNS 泄漏主动探测（默认 bash.ws 唯一子域名、可配置自有服务、保守判定）已接入一键诊断，用户点按才跑、失败如实标 |

## UI 与菜单（2026-12-24）

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 原生液态玻璃 UI | 本次补齐 | 系统 glassEffect/材质，iOS 26 门控、低版本 ultraThinMaterial 回退；统一 OrbitTheme 设计系统、深浅色、动画、空状态 |
| 一级菜单 | 本次补齐 | Tab：首页/策略/配置/工具/设置，iPhone 自绘悬浮液态玻璃药丸底栏（隐藏系统 tab bar、拖动滑动、键盘弹出收起、按 iPhone 15 Pro Max 调尺寸）；iPad 分栏侧栏同构；请求记录/运行日志/诊断只在工具，诊断单页只留结论/引擎/DNS/泄漏探测/聚合（删连接/请求/DNS/日志实时分段与重复列表） |
| 二级菜单 | 本次补齐 | 规则/模块/脚本/重写从配置页进入；策略详情、请求详情、设置分组层级统一，返回路径一致；唯一 sheet 已改全屏页、入口名与页面标题一致 |
| 策略页/节点管理长列表分页 | 本次补齐 | 策略组默认折叠（摘要行：组名/类型/当前选中/成员数/当前与最快延迟，展开状态持久化、搜索自动展开、左上菜单展开/折叠全部），全部节点默认折叠；展开后组内成员/全部节点/管理节点先渲染 60 条、「显示更多」逐页展开（OrbitListPaging），选中/预计出口成员排在分页外时自动扩页不藏对勾行；折叠组不排序成员、不建成员行 |
| 首次启动空状态 | 本次补齐 | 默认无节点起始配置触发首页/配置/策略空状态引导（添加配置/订阅导入/手动新增/编辑配置/运行日志均一级可见）；未改动的示例占位配置同样进引导态、连接前拦截并报原因，示例只在明确恢复时写入 |
| [MTProto] 编辑入口 | 本次补齐 | 配置 > 内容编辑（单一可搜索目录，搜 MTProto/段落名直达）> 高级段落 > MTProto，port/secret/interface/ipv6/dc-config-url/enabled 逐条编辑；Keystore/MTProto 列表行遮罩敏感值，编辑/复制仍原文 |

## Reka 逻辑版（借功能逻辑，独立实现，2026-12-24）

| 功能 | 状态 | 说明 |
| --- | --- | --- |
| 零配置工具箱 | 本次补齐 | 不连 VPN 可用：网络诊断、Cloudflare 下载测速、TCP Ping/Traceroute（iOS 无 ICMP，路径为近似并已标注）、DNS 查询（任意记录/解析器）、端口扫描、局域网 /24 扫描、TLS 证书检查、泄漏检测、WHOIS；工具页「先来这里」一级入口 |
| 请求可解释性 | 本次补齐 | TrafficRecord 新增 dnsResult/failureReason/durationMs（旧记录 nil 兼容），请求详情「为什么走这里」展示命中规则/策略链/最终节点/DNS 结果/耗时/失败原因；规则评估统计按命中规则聚合。隧道侧已写入：HTTP/CONNECT/SOCKS5/TUN TCP/MTProto 经 DecisionDetail.makeRecord，DNS 为决策时缓存摘要（IP 目标/缓存地址/解析失败/未解析如实标注，不为记录额外解析），耗时为连接全程，失败原因含 REJECT/建连错误原文；合成响应（Rewrite/Map Local/脚本）只写耗时；UDP（TUN/SOCKS5，流结束落盘、去重有界）与 DNS（实际应答/rcode 摘要、实测耗时、不额外解析）已补齐三字段 |
| 订阅叠加层（Override） | 本次补齐 | 自定义规则（插 [Rule] 顶部）/节点/策略组独立存储、AES-GCM 加密落盘，订阅更新不丢失；JS override script 接收 profileText 返回变换文本，失败保留原文；生效顺序 基础配置+模块+叠加层。App 预览与隧道共用同一合并路径（include→模块→叠加层+订阅缓存），覆盖层页有生效预览 |
| QX/Loon 模块转换 | 本次补齐 | 自动探测并转 .sgmodule：rewrite 全类型、QX task_local/Loon Script 脚本行、MITM hostname %APPEND%、规则类型、Loon Argument→#!arguments；未知/整头块正则/远程引用注释保留不丢行 |
| MITM 安全默认 | 本次补齐 | 工具页生成白名单 [MITM] 段，银行/支付/账号类关键词主机生成时排除且运行时强制不解密（allow-sensitive = true 才放行）；capture-body = false 时不记录请求正文预览；写入合并进现有 [MITM] 段（保留 ca-p12 等其它键、重复段四键清理防覆盖），空白名单不写入防抹已有 hostname |
| 懒人模板 | 本次补齐 | 全直连抓包/规则分流/回内网（Tailscale）三模板，添加配置页一键生成 |
| 导入前校验 | 本次补齐 | 带行号定位：未知段落、节点缺类型、策略组引用不存在、FINAL 缺失、重名、规则字段不足；已接进全部导入入口（文件/剪贴板/URL/扫码/分享/订阅/节点/模块/托管/模板/LocalAPI/覆盖层）：错误带行号拦截、警告放行、合并型差分只拦新错误；快照/备份恢复确认后放行 |
| 症状排查目录 | 本次补齐 | 6 类症状（连不上/某 App 不通/DNS 异常/证书不信任/耗电发热/节点慢）检查清单 + 对应工具入口；已动态化：TroubleshootDiagnoser 纯函数结合当前状态快照给针对性结论（VPN 开关/状态/最近启动错误、活动连接数、最近 15 分钟请求失败率按策略/DNS/REJECT 聚合、运行日志错误、App 内存、配置节点/问题数），严重度 ok/info/warning/critical + 下一步入口并关联静态目录条目排序/徽标；边界：取不到的数据标未知不编造、App 内存不冒充隧道内存、快照输入封顶（记录≤200/日志≤20） |
