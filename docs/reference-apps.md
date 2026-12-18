# 参考应用对照清单（Surge / FlClash / Pipe）

更新：2026-12-18。目的：为 Orbit 编辑体验优化提供对照。资料来源为各家公开手册/开源仓库
README 与公开页面（见文末链接），仅借鉴功能组织与交互思路，未复制商标、图标、文案或专有代码。
FlClash 为 GPL-3.0 开源项目，本清单不引入其代码。

状态标注：✅ Orbit 已有（代码/测试层面，真机验证程度见 feature-matrix.md）；
🟡 部分有（能用但编辑体验/完整度不足）；❌ 缺失；💡 可借鉴点。

## 三家定位速览

| 应用 | 平台 | 配置模型 | 编辑体验要点 |
| --- | --- | --- | --- |
| Surge | iOS/macOS | INI 段落 profile（[General]/[Proxy]/[Proxy Group]/[Rule]…），profile 是事实源 | 大部分内容可在 UI 调整，高级/实验功能仍需手改文本；普通/托管/团队三类 profile；`#!include` 拆分段落且 UI 可回写被包含文件 |
| FlClash | Android/Windows/macOS/Linux（无 iOS） | Clash/mihomo YAML profile，订阅或文件导入 | 内置编辑器 + 覆盖脚本（override）+ 自定义规则/节点/策略组，订阅更新不丢本地修改；连接/请求/DNS/日志实时视图；WebDAV 备份 |
| Pipe | iOS 26.1+/iPad/Mac/Android | 自有 profile 格式（段落式，与 Surge 风格接近），Rust 引擎 | 结构化表单编辑 + 带行号的 .conf 文本编辑器（内联诊断、每 profile 最多 30 个本地版本快照）；导入时先审查报告再保存；四 Tab：Home/Activity/Profiles/Tailscale |

## 对照清单

### 1. 节点（Proxy）编辑

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| 表单新增/编辑节点（按协议动态字段） | ✅ 代理编辑器 | 🟡 自定义节点（覆盖层） | ✅ 结构化表单 | 🟡 协议全，但真机反馈多处只读，表单编辑补齐中 |
| 分享链接导入（ss:// trojan:// vless:// 等） | ✅ 编辑器内「从分享链接导入」，也接受整行 profile 文本 | 🟡 订阅/文件为主 | ✅ 粘贴/扫码/文件，协议链接最全（含 tt://、naive 等） | 🟡 policy-path/订阅解析支持 URI，单链接粘贴导入入口需补齐 |
| 复制节点为分享行/链接 | ✅ 长按复制 Proxy Line（含凭据） | ❌ | 🟡 | ❌ 💡 长按菜单复制节点行 |
| 批量多选删除 + 撤销 | 🟡 | 🟡 | ✅ Edit 多选删除带 Undo | ❌ 💡 |
| 删除被引用节点时选替代并全量替换 | ❌ | ❌ | ✅ Replace With + 预览受影响行 + Undo | ❌ 💡 引用完整性处理标杆 |
| 节点国家/地区识别、延迟条（Proxy Quality） | 🟡 延迟显示 | 🟡 延迟显示 | ✅ 首页组内延迟 + 质量条，可关 Network Lookups | 🟡 有测速，质量历史条缺失 |

### 2. 策略组

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| select/url-test/fallback/load-balance/smart/ssid(subnet) | ✅ | ✅（select/url-test/fallback/load-balance/relay） | ✅（含 smart） | ✅ 已实现（smart 为近似） |
| 首页直接切换 select 组成员 | ✅ | ✅ | ✅ 组卡片显示当前出口+延迟 | ✅ 策略页 |
| 组内一键测速 / Use Fastest / 隐藏不可达 / 地区筛选 | 🟡 | ✅ 延迟测试 | ✅ Test All、1-tap Use Fastest、地区 chips、Hide Unreachable，测速中行序稳定 | 🟡 有测速，筛选/隐藏/最快一键缺失 💡 |
| policy-regex-filter、include-all-proxies | ✅ | 🟡（Clash filter 字段） | ✅ include-all-proxies | ✅ regex-filter 已实现 |
| 组编辑表单（成员增删排序、类型切换） | ✅ UI 可调 | 🟡 自定义组（覆盖层） | ✅ 结构化表单 | 🟡 补齐中 |

### 3. 规则编辑

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| 规则类型覆盖（DOMAIN/IP/GEOIP/逻辑组合等） | ✅ 最全 | ✅ Clash 规则集 | ✅ 段落式规则 | ✅ 已实现大部（见 feature-matrix） |
| 表单增删改、拖拽排序、搜索筛选、开关 | 🟡 UI 可调大部 | 🟡 自定义/追加规则表单（类型选择+内容+目标） | ✅ 结构化编辑 | 🟡 补齐中 |
| 追加规则覆盖层（订阅更新不丢） | 🟡 模块机制 | ✅ Added rules 全局生效、快速预设（如 Block QUIC 一键） | 🟡 模块 | 🟡 模块独立存储，追加规则预设缺失 💡 |
| 临时规则（从请求日志一键生成、限时） | 🟡 | ❌ | ✅ Add Temporary Rule + 列表管理 | ❌ 💡 |
| 规则命中统计/诊断（哪条规则命中、行号定位） | ✅ 请求详情 | 🟡 连接视图 | ✅ Activity 规则命中、诊断带文件:行号 | 🟡 请求日志有，命中行号定位缺失 |

### 4. 配置（Profile）管理

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| 多配置新建/复制/重命名/删除/切换 | ✅ | ✅ | ✅（Use 切换，未用配置可先编辑检查） | ✅ 已实现 |
| 托管配置（远程更新、本地不可改、复制后可改） | ✅ 三类 profile | 🟡 订阅 profile | 🟡 订阅自动保持最新 | 🟡 Managed 导入+手动更新，签名校验未做 |
| 文本编辑器（行号/高亮/内联诊断） | 🟡 需手改文本的高级功能 | ✅ 内置编辑器（补全、片段、换行） | ✅ 行号 + 内联编译诊断 | 🟡 补齐中 💡 内联诊断定位到行 |
| 版本快照/撤销 | ❌ | 🟡 备份恢复 | ✅ 每 profile 最多 30 个本地快照、Undo | ❌ 💡 |
| 跨格式导入转换 + 导入审查报告 | ❌ | 🟡 clash:// 深链导入 | ✅ 转换 Surge/Clash/FlClash/mihomo/sing-box，保存前报告数量与丢弃项及原因；可选「用作配置/只加节点」 | 🟡 Clash YAML 子集+订阅导入，审查报告缺失 💡 |
| 备份/同步 | iCloud | ✅ WebDAV/本地文件 | ✅ 加密 Profile Sync（Pro） | ❌（可先做导出/导入文件） |
| 段落搜索（按段名/标题定位） | 🟡 | 🟡 | ✅ Profiles 内搜索段落，空段也可打开 | ❌ 💡 |

### 5. 订阅

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| 订阅 URL 导入、自动更新 | ✅ policy-path/托管 | ✅ 同步按钮、自动更新 | ✅ 隐藏 policy-path 组自动接入主组并保持最新 | 🟡 一键导入+更新，自动更新策略待补 |
| Subscription-Userinfo（用量/到期显示） | 🟡 | ✅ | ✅ 订阅旁显示用量与到期 | ❌ 💡 |
| 订阅与本地修改共存 | ✅ #!include 引用托管段落 | ✅ 覆盖层 | ✅ 订阅组与自有规则分离 | 🟡 模块分离，节点层覆盖待设计 |

### 6. 测速与模式

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| Rule/Global/Direct 三模式首页切换 | ✅ | ✅ | ✅（含控制中心/小组件/菜单栏） | 🟡 规则模式为主，全局/直连模式入口待补齐 💡 |
| proxy-test-url / 超时 / tolerance | ✅ | ✅ | ✅ | ✅ 已解析接入 |
| 网络切换后刷新 DNS/重测 | 🟡 | 🟡 | ✅ 换网清 DNS、重置空闲会话、标记组待测 | 🟡 |

### 7. 流量 / 请求日志 / 诊断

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| 实时连接/请求/DNS/日志视图 | ✅ | ✅ 四视图 | ✅ Activity（Pro）：实时请求、流量历史/地图、抓包 HAR 导出、DNS 缓存、Fake-IP、脚本日志、引擎健康、诊断、网络工具 | 🟡 请求/流量日志有，DNS 缓存/Fake-IP/脚本日志视图缺失 |
| 按节点/站点聚合下钻到过滤请求 | 🟡 | 🟡 | ✅ By Proxy / Top Sites 下钻 | ❌ 💡 |
| 请求重放/编辑重放、排除 MITM | 🟡 | ❌ | ✅ Repeat / Edit & Repeat / Exclude Host from MITM | ❌ 💡 |
| 首页流量速率与会话统计 | ✅ | ✅ 仪表盘卡片（可编辑网格） | ✅ | 🟡 |

### 8. 模块 / 脚本 / 重写

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| 模块（.sgmodule）导入/开关/更新 | ✅ | ❌（覆盖脚本替代） | ✅ 模块管理 | ✅ 独立存储+开关+URL 更新 |
| 脚本编辑与日志 | ✅ | ✅ 覆盖脚本统一管理 | ✅ 脚本+脚本日志（Activity） | 🟡 脚本引擎有，编辑入口/日志视图补齐中 |
| 重写/MITM 域名编辑 | ✅ | 🟡 | ✅ | 🟡 解析实现，编辑 UI 补齐中 |
| Panel | ✅ | ❌ | 🟡 | ✅ 已实现 |

### 9. UI 组织

| 能力 | Surge | FlClash | Pipe | Orbit |
| --- | --- | --- | --- | --- |
| 一级导航 | 首页/策略/请求等 | 仪表盘/代理/配置/工具（卡片网格可编辑） | Home/Activity/Profiles/Tailscale 四 Tab | 首页/策略/请求/配置/设置五 Tab（液态玻璃） |
| 空状态引导（无节点时点开关直达添加） | 🟡 | 🟡 | ✅ 新装点开关打开 Add，默认 profile 空组拒绝连接 | ❌ 💡 首次使用引导 |
| 小组件/控制中心/快捷指令 | ✅ | 🟡 快捷设置磁贴（Android） | ✅ 连接+策略组小组件、控制中心 | 🟡 Widget/App Intents 已有，策略组小组件待补 |
| iPad 分栏 | ✅ | —（无 iOS） | ✅ 分栏布局 | ✅ 已实现 |
| 长按菜单（复制节点、显示全名等） | ✅ | 🟡 | ✅ | 🟡 补齐中 |

## 借鉴优先级（给编辑优化轮）

1. **P0 编辑闭环**：节点/组/规则/模块脚本结构化表单增删改 + 滑动删除/长按菜单/多选删除带 Undo（Pipe 式）；保存校验报错定位到行、不丢数据。
2. **P0 导入体验**：粘贴分享链接/剪贴板/扫码入口；导入审查报告（数量、丢弃项与原因）；「用作配置 / 只加节点」二选一。
3. **P1 引用完整性**：删除被引用节点/组时选替代、全量替换、预览受影响行（Pipe 式）。
4. **P1 覆盖层思想**（FlClash）：追加规则/自定义节点组与订阅分离，订阅更新不丢本地修改；快速预设（如一键 Block QUIC）。
5. **P1 首页效率**：Rule/Global/Direct 三模式、组内 Test All + Use Fastest + 隐藏不可达 + 地区筛选、测速中行序稳定。
6. **P2 诊断视图**：DNS 缓存/Fake-IP/脚本日志、规则命中行号、按节点/站点聚合下钻、临时规则。
7. **P2 配置安全感**：文本编辑器内联诊断、本地版本快照（≤30）、段落搜索、订阅用量/到期显示、导出备份。

## 来源（公开资料，2026-12-18 查阅）

- Surge 手册：https://manual.nssurge.com/profile/format.html 、https://manual.nssurge.com/policies/overview.html 、https://manual.nssurge.com/book/understanding-surge/en/
- FlClash 仓库（GPL-3.0）：https://github.com/concord-net/FlClash （原 chen08209/FlClash）
- Pipe 手册：https://getpipe.today/manual/getting-started/ 、https://getpipe.today/manual/ios-app/ 、https://getpipe.today/manual/ 、https://getpipe.today/manual/proxies/ 、https://getpipe.today/ios/
