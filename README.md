# SurgeClone

参照 Surge 的通用形态自研的 iOS 代理 App 源码：SwiftUI 界面 + Packet Tunnel 扩展 +
扩展内本地 HTTP 代理 + Surge 风格配置解析与规则引擎。
未使用 Surge 的商标、图标或专有代码；配置格式为通用形态的自研实现。

> 当前是**源码工程**，在 Linux 环境编写、未在 Xcode 编译验证过。
> 请先按下面「没有 Mac 怎么办」用 GitHub Actions 做无签名编译检查。

## 架构

```
SurgeClone/                  App target（SwiftUI）
  App/                       首页 / 代理 / 配置 / 规则 / 日志 / 设置（TabView）
                             VPNManager：NETunnelProviderManager 安装与启停
  Core/                      App 与扩展共享
    Models.swift             ProxyNode / ProxyGroup / Rule / Profile
    SurgeParser.swift        [General] [Proxy] [Proxy Group] [Rule] 解析 + 校验报告
    RuleEngine.swift         按序匹配、规则集展开、延迟选优、IP-CIDR / IP-CIDR6
    RemoteResources.swift    RULE-SET/DOMAIN-SET 与 policy-path 下载/缓存/刷新/合并
    NodeURI.swift            ss:// trojan:// vless:// URI 与订阅文本解析
    LatencyTester.swift      节点 TCP 延迟测速与共享存储
    TrafficLog.swift         连接流量记录与累计统计（App Group 共享）
    SharedConfig.swift       App Group 共享配置文本与策略组选择
  Tunnel/                    Packet Tunnel Extension target
    PacketTunnelProvider.swift  虚拟 IP / DNS / 默认路由 + NEProxySettings
    LocalProxyServer.swift      NWListener 本地 HTTP 代理（CONNECT + 普通 HTTP）+ 流量记录
    Upstream.swift              直连 / HTTP(S) 上游 / SOCKS5 握手 / 协议分派
    ProxyStream.swift           ByteStream 流抽象与握手读工具
    Shadowsocks.swift           SS AEAD（aes-gcm / chacha20-ietf-poly1305）
    TrojanVLESS.swift           Trojan（TLS+SHA224）/ VLESS（TCP/TLS/WebSocket）
  Tests/CoreTests.swift      解析与规则匹配单元测试
  project.yml                XcodeGen 工程描述
  example.conf               示例配置（占位节点，无真实凭据）
  .github/workflows/ios-build.yml  GitHub Actions 无签名编译检查
```

数据路径：系统 HTTP/HTTPS 流量经 `NEProxySettings` 进入扩展内本地代理
（127.0.0.1:6152），本地代理按规则决定 DIRECT / REJECT / HTTP(S) / SOCKS5 /
Shadowsocks / Trojan / VLESS，HTTPS 走 CONNECT 隧道双向转发并记录流量。

## 已实现

- Surge 风格配置解析：`[General]`、`[Proxy]`
  （direct/reject/http/https/socks5/ss/trojan/vless）、
  `[Proxy Group]`（select/url-test/fallback，含 policy-path 订阅）、`[Rule]`
  （DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / IP-CIDR6 / GEOIP /
  RULE-SET / DOMAIN-SET / FINAL；PROCESS-NAME 等仍为占位）、
  `[MITM]`、`[URL Rewrite]`、`[Header Rewrite]`、`[Script]`。
  解析问题汇总报告（错误/警告）。
- RULE-SET / DOMAIN-SET：远程下载、App Group 缓存、按 update-interval 过期刷新、
  规则集文本解析（类型行/纯域名/纯 IP/CIDR/Clash payload 行），引擎匹配时展开；
  下载失败保留旧缓存，内容无法解析时不覆盖旧缓存。
- policy-path 策略订阅：拉取 Surge 格式节点行、ss:// trojan:// vless:// URI 列表
  与 base64 订阅，缓存/刷新/合并进策略组（同名冲突自动改名）。
- url-test / fallback 真实测速：节点 TCP 连接延迟（可配置 timeout/interval/tolerance），
  Tunnel 内周期测速、App 内手动测速，延迟显示在代理页；url-test 选最低延迟，
  fallback 选第一个探活成功的成员。
- 流量统计与请求日志：每条连接（时间/主机/规则/策略/上下行字节/成败）写入
  App Group，首页显示累计流量，日志页显示请求列表并可清空。
- 协议：Shadowsocks AEAD（aes-128/192/256-gcm、chacha20-ietf-poly1305，
  EVP_BytesToKey + HKDF-SHA1 子密钥、salt、分块加解密）；Trojan（TLS + SNI +
  SHA224 握手）；VLESS（TCP / TLS / WebSocket 传输，ws-path/ws-headers）；
  HTTP(S) 上游 CONNECT 与 SOCKS5（含用户名密码）保持原有实现。
- SwiftUI 界面：连接开关与状态、流量概览、策略组列表/切换/延迟/测速、
  配置导入/编辑与错误提示、规则列表、请求日志、设置。
- UDP 转发（第三期）：TUN 包 IPv4/IPv6 UDP 解析与回包封装，按规则分流——
  DIRECT 直连、SOCKS5 UDP ASSOCIATE、Shadowsocks UDP AEAD（SIP004）、
  REJECT/不支持协议丢弃；五元组会话复用与超时清理。
- DNS（第三期）：`dns-server` 多服务器转发、`encrypted-dns-server` DoH
  （RFC 8484）、DOMAIN 规则 REJECT 返回 NXDOMAIN；Fake-IP 可开关
  （`fake-ip = true`、`fake-ip-range`，默认关），域名↔假 IP 映射与还原。
- GEOIP（第三期）：纯 Swift MaxMind DB 读取器（24/28/32-bit record、
  全数据类型解码、IPv4/IPv6），`geoip-db-url` 下载缓存与过期刷新；
  无库时不命中并日志提示。只支持未压缩 .mmdb 直链。
- MITM（第四期）：本地 CA 自签（EC P-256、自写 DER/X.509、Keychain 存储）、
  按 host 签发叶子证书、CONNECT 命中 hostname 时 TLS 终止与重新加密转发
  （HTTP/1.1）；CA 需用户手动安装并开启完全信任。
- URL/Header 重写（第四期）：302/307/reject 系、header-add/del/replace，
  在普通 HTTP 与 MITM 路径生效。
- 脚本引擎（第四期）：JavaScriptCore 执行 http-request/http-response/cron/
  generic 脚本，$request/$response/$done/$httpClient/$notification/
  $persistentStore/console/$argument/setTimeout，远程脚本下载缓存，
  cron 五段表达式与 App 侧调度（前台 Timer + BGAppRefresh）。
- 单元测试覆盖解析、规则、规则集、订阅、URI、延迟选优、IP/UDP/DNS 包、
  Fake-IP、MMDB 构造与查询、重写、cron、JS 执行等。

## 未实现 / 限制（不要当成完整 Surge）

- **TCP TUN 包不转发**：UDP 已做包级中继，但不经系统 HTTP 代理的 TCP
  进入 tun 后仍被丢弃（计数+日志）；完整 TCP tun 转发需集成 tun2socks 类
  组件（如 sing-box、hev-socks5-tunnel 等，需自行评估许可证与体积）。
  Trojan/VLESS/HTTP(S) 节点无 UDP（QUIC 丢弃后靠应用回退 TCP 代理）；
  IP 分片不重组；原生 IPv6 未设 ipv6Settings、绕过隧道（已知泄漏面）。
- **VLESS REALITY 未实现**（配置/URI 中出现会明确报错，不会静默降级）；
  flow/xtls-vision、Trojan over WebSocket、ss 2022 版与旧流加密、
  ss plugin、VMess/Hysteria、Clash YAML 订阅未实现。
- 测速为节点 TCP 握手延迟，非经代理到 testURL 的 HTTP 延迟：
  端口可达但代理认证失败时仍会显示延迟。
- GEOIP 只对 IP 字面量命中（域名不解析）；整库载入内存，City 级大库慎用；
  不解压 .gz/.zip 数据库。DNS 上游不经代理节点；Fake-IP 模式下 IP-CIDR
  规则对被假 IP 域名不生效。
- MITM 仅 DIRECT 节点解密（代理节点上无法再套 TLS 客户端，命中时回退
  透传并日志）；仅 HTTP/1.1，h2/QUIC 不解密，证书固定 App 仍拒绝；
  PKCS#12 未加密 keyBag 能否被 iOS SecPKCS12Import 接受未经真机验证，
  失败时自动回退透传；ca-p12/ca-passphrase 导入未实现。
- 脚本：JS 死循环无法强制杀死（JavaScriptCore 无硬中断，看门狗只保证
  调用方按时放行，脚本来源需可信）；body 仅 UTF-8 文本；$httpClient
  直连不经代理规则；cron 后台不保证准点/必跑；[Script] pattern 含逗号
  会被误切（已知解析限制）。
- Relay 不支持半关闭（一端 EOF 拆两端）；上游建连暂无统一超时。
- 规则集/订阅手动刷新只更新缓存，运行中的 Tunnel 需重启或等其启动时
  后台刷新才生效；合法但为空的规则集/订阅会被当下载失败保留旧缓存。

## 没有 Mac 怎么办

实事求是地说：**开发验证可以没 Mac，但真机装机运行绕不开付费开发者账号，
实际调试也基本需要一台 Mac（自己的、租的或借的）。** 没有捷径能绕过，
下面是三条现实路径：

1. **GitHub Actions 编译检查（免费，先做这个）**
   把本工程推到 GitHub 仓库，`.github/workflows/ios-build.yml` 会在 macOS runner 上
   用 XcodeGen 生成工程并做无签名编译（`CODE_SIGNING_ALLOWED=NO`）+ 模拟器单元测试。
   它只能验证**代码能编译、测试能过**；产物无签名、无 NetworkExtension entitlement，
   **不能安装到 iPhone 运行**。
2. **云 Mac 租赁**
   按小时/月租远程 Mac（如 MacStadium、AWS EC2 Mac、各类云 Mac 服务），
   在上面装 Xcode 做真机调试。注意部分云 Mac 不支持 USB 直连真机，
   需确认能否通过网络配对 iPhone 调试；成本与合规请自行评估。
3. **借朋友的 Mac**
   临时用朋友的 Mac + 你自己的付费开发者账号登录 Xcode 真机运行，
   是成本最低的真机验证方式；注意不要把开发者账号密码留在他人机器上，
   用完退出并撤销证书。

**关于免费 Apple ID 侧载**：免费账号只能侧载普通 App（7 天过期），
**无法使用 Packet Tunnel**——NetworkExtension 的 packet-tunnel entitlement
需要付费 Apple Developer Program 账号（99 美元/年），且该 entitlement
通常还要向 Apple 申请开通（见下）。所以只要目标是真机跑起代理，
付费开发者账号这一步绕不开，请先有这个预期再投入。

## 在 Mac 上生成工程并真机运行

前置：Mac + Xcode 15+、付费 Apple Developer 账号。

```bash
brew install xcodegen
cd SurgeClone
xcodegen generate
open SurgeClone.xcodeproj
```

1. **改 Bundle ID / App Group**（占位值必须换成你自己的，四处保持一致）：
   - `project.yml`：`com.example.surgeclone` / `.tunnel` / `group.com.example.surgeclone`
   - `App/VPNManager.swift`：`tunnelBundleID`
   - `Core/SharedConfig.swift`：`appGroup`
   - 两个 `.entitlements` 由 XcodeGen 按 `project.yml` 生成，改 yml 即可。
2. **Apple Developer 后台**：注册 App ID（App 与 Tunnel 两个）、创建 App Group 并绑定；
   在 Xcode 的 Signing & Capabilities 里选你的 Team，勾选 Network Extensions
   （Packet Tunnel）与 App Groups。
3. **申请 NetworkExtension entitlement**：packet-tunnel 属于受限 entitlement，
   付费账号也需在开发者后台提交申请说明用途，Apple 批准后才能真机签名运行；
   审核周期不定，请预留时间。未批准前只能做无签名编译/模拟器测试，
   隧道功能无法在真机启用。
4. 真机运行：iPhone 连 Mac，选真机为目标运行 App；首次开启开关会弹 VPN 配置授权，
   同意后状态变「已连接」。在「配置」页把示例节点换成你自己的 http/socks5 节点再测。
   （不要把真实节点密码提交到公开仓库。）
5. 跑测试：`⌘U`，或命令行见 workflow 里的 `xcodebuild test`。

## 示例配置

见 `example.conf`（App 内默认配置与之一致，节点均为占位地址）：

```ini
[Proxy]
HK = socks5, hk.example.com, 1080, username=user, password=pass
JP = http, jp.example.com, 8080

[Proxy Group]
Proxy = select, HK, JP, DIRECT
Auto = url-test, HK, JP, url=http://www.gstatic.com/generate_204, interval=600

[Rule]
DOMAIN-SUFFIX,local,DIRECT
IP-CIDR,192.168.0.0/16,DIRECT,no-resolve
DOMAIN-KEYWORD,ads,REJECT
DOMAIN-SUFFIX,google.com,Proxy
GEOIP,CN,DIRECT
FINAL,Proxy
```

## 后续路线（按优先级建议）

1. 集成 tun2socks 类内核，实现完整 TCP tun 转发——可用性的分水岭。
2. VLESS REALITY、Hysteria2 等协议（通常随内核一起引入）。
3. MITM 代理节点解密（需内核提供 TLS-over-stream）、HTTP/2 解密。
4. 经代理的 HTTP 测速（generate_204）、按需连接（On Demand）、小组件。
5. App 内 CA 证书导出/安装引导界面。

## 合规提醒

代理类 App 上架 App Store 需遵守 Apple 审核指南与所在地区法律法规；
本工程仅供学习与自用研究，请自行评估用途合规性。
