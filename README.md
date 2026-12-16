# SurgeClone（MVP）

参照 Surge 的通用形态自研的 iOS 代理 App 源码：SwiftUI 界面 + Packet Tunnel 扩展 +
扩展内本地 HTTP 代理 + Surge 风格配置解析与规则引擎。
未使用 Surge 的商标、图标或专有代码；配置格式为通用形态的自研实现。

> 当前是 **MVP 源码工程**，在 Linux 环境编写、未在 Xcode 编译验证过。
> 请先按下面「没有 Mac 怎么办」用 GitHub Actions 做无签名编译检查。

## 架构

```
SurgeClone/                  App target（SwiftUI）
  App/                       首页 / 代理 / 配置 / 规则 / 日志 / 设置（TabView）
                             VPNManager：NETunnelProviderManager 安装与启停
  Core/                      App 与扩展共享
    Models.swift             ProxyNode / ProxyGroup / Rule / Profile
    SurgeParser.swift        [General] [Proxy] [Proxy Group] [Rule] 解析 + 校验报告
    RuleEngine.swift         按序匹配、策略组解析、IP-CIDR / IP-CIDR6
    SharedConfig.swift       App Group 共享配置文本与策略组选择
  Tunnel/                    Packet Tunnel Extension target
    PacketTunnelProvider.swift  虚拟 IP / DNS / 默认路由 + NEProxySettings
    LocalProxyServer.swift      NWListener 本地 HTTP 代理（CONNECT + 普通 HTTP）
    Upstream.swift              直连 / HTTP(S) 上游 / SOCKS5 握手（无认证、用户名密码）
  Tests/CoreTests.swift      解析与规则匹配单元测试
  project.yml                XcodeGen 工程描述
  example.conf               示例配置（占位节点，无真实凭据）
  .github/workflows/ios-build.yml  GitHub Actions 无签名编译检查
```

数据路径（MVP）：系统 HTTP/HTTPS 流量经 `NEProxySettings` 进入扩展内本地代理
（127.0.0.1:6152），本地代理按规则决定 DIRECT / 上游 HTTP(S) 代理 / SOCKS5 / REJECT，
HTTPS 走 CONNECT 隧道双向转发。

## 已实现

- Surge 风格配置解析：`[General]`、`[Proxy]`（direct/reject/http/https/socks5）、
  `[Proxy Group]`（select/url-test/fallback）、`[Rule]`
  （DOMAIN / DOMAIN-SUFFIX / DOMAIN-KEYWORD / IP-CIDR / IP-CIDR6 / FINAL；
  GEOIP、PROCESS-NAME 等为占位、永不命中）。解析问题汇总报告（错误/警告）。
- 规则引擎按序匹配，策略组递归解析到具体节点，select 组可手动切换并同步到扩展。
- SwiftUI 界面：连接开关与状态、当前策略、策略组列表与切换、配置导入/编辑与错误提示、
  规则列表、日志、设置。
- Tunnel 扩展：读 App Group 配置，设置虚拟 IP、DNS、默认路由与系统代理；
  本地 HTTP 代理处理 CONNECT 与普通 HTTP；SOCKS5 上游握手含用户名密码认证；
  HTTP 上游支持 Proxy-Authorization，HTTPS 上游为 TLS 到代理再 CONNECT。
- 单元测试覆盖解析、规则顺序、策略组切换、IP-CIDR6、占位规则等。

## 未实现 / 限制（不要当成完整 Surge）

- **UDP / QUIC 不转发**；不经系统 HTTP 代理的流量进入 tun 接口后 MVP 不做包转发。
  完整 tun 转发需集成 tun2socks 类组件（如 sing-box、hev-socks5-tunnel 等，
  需自行评估许可证与体积），这是做成可用代理 App 的关键一步。
- 协议仅 http/https/socks5。Shadowsocks / VLESS / Trojan / Hysteria 等需另行实现
  或集成相应内核。
- url-test / fallback 目前选第一个可用成员，未做真实测速/探活。
- GEOIP 无数据库（占位不命中）；无规则集订阅（RULE-SET）、无 MITM、无脚本、
  无流量统计回写（首页为占位）、Tunnel 日志未回写 App。
- DNS 为静态设置，未做 Fake-IP / DoH 分流。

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

1. 集成 tun2socks 类内核，实现完整 tun 转发（含 UDP/QUIC）——可用性的分水岭。
2. 增加协议：Shadowsocks / Trojan / VLESS（通常随内核一起引入）。
3. url-test 真测速、fallback 探活；节点延迟显示。
4. RULE-SET 远程规则集订阅与自动更新；GeoIP 数据库。
5. 流量统计与连接日志经 App Group / provider message 回写 App。
6. DNS 分流（Fake-IP、DoH）、按需连接（On Demand）、小组件。
7. MITM / 脚本（如确有需求，注意审核与合规风险）。

## 合规提醒

代理类 App 上架 App Store 需遵守 Apple 审核指南与所在地区法律法规；
本工程仅供学习与自用研究，请自行评估用途合规性。
