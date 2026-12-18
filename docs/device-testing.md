# Orbit 真机验证清单

当前状态：CI 默认构建与双开关（Rust tun2socks 内核 + Rust 协议库）
构建均全绿，但全部是无签名/模拟器验证。真机运行还差付费开发者
账号、NetworkExtension entitlement 批准与签名构建。本文是把这三步
走完的完整清单；签名身份已收敛到 `Config/Signing.xcconfig` 一处。

## 1. 付费 Apple Developer 账号

- 个人账号 $99/年（价格以 Apple 官网为准），在
  developer.apple.com 注册，需 Apple ID 双重认证与实名信息；
  审核通常 24–48 小时，中国大陆个人账号可能需额外核验。
- 免费 Apple ID 不能用：Packet Tunnel 扩展要求付费账号的
  NetworkExtension entitlement，免费签名装上去也起不来隧道。

## 2. NetworkExtension entitlement 申请（关键路径，最慢）

`packet-tunnel-provider` 是受限 entitlement，必须向 Apple 申请批准，
不能只在后台勾选：

1. 先在 Certificates, Identifiers & Profiles 注册三个 App ID
   （见第 3 节），并在主 App ID 上启用 Network Extensions capability。
2. 通过 Apple 的 NetworkExtension entitlement 申请表单提交
   （developer.apple.com/contact/request/network-extension/ ，
   入口位置可能调整，以官网为准）。
3. 申请话术要点（如实填写）：
   - App 名 Orbit，iOS 代理/VPN 客户端，用户自备节点与配置；
   - 使用 Packet Tunnel 做全设备流量规则分流（域名/IP/GeoIP 规则、
     DNS/Fake-IP、UDP 转发），不收集、不上传用户流量数据；
   - 说明为何不用普通 VPN 配置：需要自定义规则引擎与协议实现；
   - 附 App 功能说明/截图（如已有 TestFlight 或演示视频一并附上）。
4. 批准周期从数天到数周不等，是整条链路最不可控的一步，
   建议账号一开通就先提交申请，其余准备并行做。
5. 批准后 entitlement 才真正可用；批准前签名构建能过，
   但真机安装/启动隧道会被系统拒绝。

## 3. 标识符与签名配置

拿到 Team ID 后只改 `Config/Signing.xcconfig` 两行：

```
ORBIT_BUNDLE_ID = com.yourname.orbit
DEVELOPMENT_TEAM = ABCDE12345
```

其余全部自动推导，代码无需改：

| 对象 | 标识符 | 后台需注册 |
| --- | --- | --- |
| 主 App | `$(ORBIT_BUNDLE_ID)` | App ID + Network Extensions + App Groups |
| Tunnel 扩展 | `$(ORBIT_BUNDLE_ID).tunnel` | App ID + Network Extensions + App Groups |
| Widget 扩展 | `$(ORBIT_BUNDLE_ID).widget` | App ID + App Groups |
| App Group | `group.$(ORBIT_BUNDLE_ID)` | App Group 并关联到三个 App ID |
| Keychain 组 | `$(AppIdentifierPrefix)group.$(ORBIT_BUNDLE_ID)` | 随 entitlements 自动 |
| BGTask 标识 | `$(ORBIT_BUNDLE_ID).script-refresh` | 无需注册，Info.plist 已推导 |

注意：`ORBIT_APP_GROUP` 默认由 bundle id 推导，不要单独改成别的
值；代码侧 `SharedConstants.appGroup` 同样按
`group.<主 bundle id>` 推导，两边不一致会导致 App/Tunnel/Widget
跨进程共享（配置、流量统计）静默失效。

entitlements 文件已齐全并入库：`App/App.entitlements`、
`Tunnel/Tunnel.entitlements`（packet-tunnel + App Group + Keychain）、
`Widget/Widget.entitlements`（仅 App Group；Widget 不需要
NetworkExtension entitlement，带了反而增加 profile 审核面）。

证书与 Profile：

- 证书：Apple Distribution（TestFlight/App Store）一张即可，
  三个 target 共用。
- Profile：三个 App ID 各一份 App Store provisioning profile，
  必须包含已批准的 NetworkExtension entitlement 与 App Group。
- 本地调试（若有 Mac）：Automatic signing 选 Team 即可；
  CI 签名走 Manual + secrets，见第 5 节。

## 4. 没有 Mac 的构建选项对比

| 选项 | 成本量级（需核实，以官网为准） | 适合 |
| --- | --- | --- |
| GitHub Actions 签名构建 | 公开仓库 macOS runner 免费 | 首选：本仓库已备好模板，见第 5 节 |
| MacInCloud 等云 Mac 租赁 | 约 $20–60/月起（需核实） | 需要 Xcode 图形调试/真机连调时 |
| MacStadium 等专用云 Mac | 约 $100+/月起（需核实） | 长期 CI/团队，一般用不上 |
| 买 Mac mini | 一次性约 ¥4000+（需核实） | 长期开发最省心 |

真机调试（断点、Instruments 内存分析）没有 Mac 很难做；
纯验证功能可用 Actions 签名构建 + TestFlight 分发到自己手机。

## 5. CI 签名构建 / TestFlight（模板已备好）

模板在 `docs/ci/ios-signed-testflight.yml`，仅手动触发、
默认不跑、不影响现有无签名全绿 workflow。启用步骤：

1. 把模板复制到 `.github/workflows/ios-signed-testflight.yml`
   （GitHub App 无 workflows 权限，需网页端操作或有权限的账号提交）。
2. 在仓库 Settings → Secrets and variables → Actions 配置：
   `APPLE_TEAM_ID`、`ORBIT_BUNDLE_ID`、
   `BUILD_CERTIFICATE_BASE64`（.p12 的 base64）、`P12_PASSWORD`、
   `PROVISIONING_PROFILE_BASE64`、`TUNNEL_PROVISIONING_PROFILE_BASE64`、
   `WIDGET_PROVISIONING_PROFILE_BASE64`、
   `APP_STORE_CONNECT_API_KEY_ID`、`APP_STORE_CONNECT_API_ISSUER_ID`、
   `APP_STORE_CONNECT_API_PRIVATE_KEY`（.p8 全文）。
   App Store Connect API Key 在 App Store Connect → 用户和访问 →
   集成 → App Store Connect API 创建，角色至少 App Manager。
3. Actions 页手动 Run workflow，可选是否上传 TestFlight；
   IPA 同时作为 artifact 保存。
4. TestFlight 内部测试员（自己）免审核，构建处理完即可安装；
   外部测试需 Beta 审核，VPN 类 App 审核会问用途，如实说明。

版本号：`project.yml` 的 MARKETING_VERSION / CURRENT_PROJECT_VERSION，
每次上传 TestFlight 需递增 build 号（CURRENT_PROJECT_VERSION）。

## 6. 真机才会暴露的问题（已预检项）

- 扩展内存：Packet Tunnel 扩展内存上限约 50MB（系统版本相关，
  以真机实测为准），超限会被系统杀掉且无崩溃日志提示。
  Rust 静态库体积、规则集大小、Fake-IP 映射表、脚本引擎
  都要盯；真机用 Instruments 或扩展内 `os_proc_available_memory`
  打点观察。Widget 内存预算更小（约 30MB 量级），当前仅编入
  TrafficLog 单文件，保持克制。
- 后台与系统回收：Tunnel 被系统回收后 On Demand 能否拉起、
  网络切换（Wi-Fi↔蜂窝）reassert、睡眠唤醒后 DNS/Fake-IP
  映射是否仍有效、BGAppRefreshTask 实际唤醒频率。
- 权限弹窗：首次保存 VPN 配置弹系统授权；本地网络权限
  （NSLocalNetworkUsageDescription 已加）；通知权限在
  OrbitApp 启动时请求，真机确认文案与时机可接受。
  拒绝本地网络权限时局域网节点/Ponte 的失败表现要可理解。
- 隐私清单：App/Tunnel/Widget 三份 `PrivacyInfo.xcprivacy`
  已入库（不跟踪、不收集数据；UserDefaults CA92.1、
  文件时间戳 C617.1 两个 required-reason API 已声明）。
  上架/TestFlight 外部测试前再核对第三方 SDK 是否引入新的
  required-reason API。
- iOS 26 液态玻璃：CI 的 Xcode 版本不覆盖 iOS 26 SDK 分支，
  `glassEffect` 等新 API 只做了编译条件隔离，真机（或新版
  Xcode 模拟器）需逐页看实际效果与低版本回退。
- Keychain：MITM CA 私钥在 Keychain access group 内，
  真机验证 App/Tunnel 两进程都能读、重装后行为、证书信任
  安装流程（设置 → 通用 → VPN 与设备管理 → 证书信任设置）。

## 7. 真机测试用例清单

连接与协议（每项：连接成功、延迟、断开重连、切节点）：

- [ ] DIRECT / REJECT / HTTP(S) CONNECT / SOCKS5（含认证）
- [ ] Shadowsocks AEAD + SS2022（含 UDP）+ simple-obfs
- [ ] Trojan（TCP/WS/gRPC）+ UDP ASSOCIATE
- [ ] VLESS（TCP/TLS/WS/gRPC/Vision/REALITY）+ UDP
- [ ] VMess AEAD（TCP/TLS/WS/gRPC）+ UDP
- [ ] Hysteria2 / TUIC（TCP+UDP、弱网丢包下表现）
- [ ] Snell v5（TCP、UDP-over-TCP、obfs）
- [ ] WireGuard / Tailscale（Headscale）/ TrustTunnel
- [ ] underlying-proxy 链式、策略组 url-test/fallback/load-balance

功能：

- [ ] 规则分流（DOMAIN/IP-CIDR/GEOIP/RULE-SET/逻辑规则/SCRIPT）
- [ ] DNS 转发、DoH/DoT/DoQ、Fake-IP 开关、DOMAIN REJECT
- [ ] UDP 全协议（DNS、QUIC 应用如 YouTube/微信语音）
- [ ] MITM 解密（DIRECT 与代理节点）、URL/Header/Body Rewrite
- [ ] 脚本（http-request/response、cron、Panel、$httpClient）
- [ ] 多配置切换、模块开关/更新、订阅导入与刷新
- [ ] Widget 流量显示、App Intents 快捷指令、On Demand
- [ ] LocalAPI / $httpAPI 回环访问

稳定性与体验：

- [ ] 扩展内存峰值（大规则集 + 多连接 + 脚本同时跑）
- [ ] 电量（1 小时视频/待机耗电对比系统 VPN）
- [ ] 弱网（电梯/地铁、丢包、网络切换、飞行模式恢复）
- [ ] 长时间运行（24h 不掉线、日志/流量统计不膨胀）
- [ ] 液态玻璃五页 + 二级菜单在 iOS 26 与低版本各看一遍
- [ ] 深浅色、iPad 分栏、动态字体大字号不截断

## 8. 建议顺序

1. 注册付费账号 → 注册三个 App ID + App Group。
2. 立刻提交 NetworkExtension entitlement 申请（最慢）。
3. 等批准期间：配好 CI secrets、网页端放入签名 workflow 模板、
   先跑一次签名构建验证证书/Profile 链路（entitlement 未批时
   构建可过、真机装不上属预期）。
4. 批准后：TestFlight 内部测试 → 按第 7 节清单逐项过。
5. 全部通过后再决定 Rust 内核/协议是否默认开启
   （看内存/电量/弱网实测数据）。
