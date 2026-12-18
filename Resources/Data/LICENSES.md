# 内置数据来源与许可证

Orbit 打包的第三方数据不在 git 仓库内：CI 构建时按同目录
`manifest.json` 的固定版本从官方源下载并校验 sha256 后打包进
主 App（`Data/` 目录）。本文件随数据一同打包。

核实日期：2026-12-18（下载实测大小/哈希，并查阅各官方许可证页）。

## 已启用

### DB-IP Country Lite / ASN Lite（MMDB）

- 文件：`dbip-country-lite.mmdb`（8,412,283 字节）、
  `dbip-asn-lite.mmdb`（9,732,632 字节），2026-12 版。
- 来源：DB-IP 免费 Lite 数据库，https://db-ip.com/db/lite.php
  下载地址见 manifest.json（`download.db-ip.com/free/…`）。
- 许可证：Creative Commons Attribution 4.0 International
  （CC BY 4.0）。官方页原文要点：Lite 数据库以 CC BY 4.0
  分发，可用于自己的应用，须给 DB-IP.com 署名；网页应用须
  在展示/使用数据的页面加回链。
- 署名：**IP Geolocation by DB-IP**（https://db-ip.com）。
  App 内设置/关于页须展示该署名（`BundledData.attributionSummary`）。
- 更新方式：上游每月 1 日发布新 `YYYY-MM` 文件。更新时改
  manifest.json 的 URL/哈希/大小并同步本文件，随 App 发版更新；
  用户也可用 `[General] geoip-db-url` / `asn-db-url` 覆盖内置库，
  按 `geoip-db-update-interval` 在线更新（见 Core/GeoIP.swift）。
- 准确性说明：Lite 为商业版子集，覆盖与精度降低；GEOIP/IP-ASN
  规则以它为默认，用户可换自己的库。

### v2fly domain-list-community（dlc.dat_plain.yml）

- 文件：`dlc.dat_plain.yml`（3,803,317 字节，约 1,561 个名单、
  11.5 万条域名规则），release `20261217204955`。
- 来源：https://github.com/v2fly/domain-list-community
  （release 资产 `dlc.dat_plain.yml`，上游另附 `.sha256sum`，
  与 manifest 哈希一致）。
- 许可证：MIT（Copyright (c) 2018-2019 V2Ray，见仓库 LICENSE）。
- 用途：`RULE-SET,GEOSITE-<名单名>,<策略>`，如
  `RULE-SET,GEOSITE-GEOLOCATION-CN,DIRECT`。
- 更新方式：上游每日多次发版；更新时固定新的 release tag 并
  重算哈希，随 App 发版更新。

### dnsmasq-china-list（accelerated-domains.china.conf）

- 文件：`accelerated-domains.china.conf`（3,947,422 字节，
  107,845 行中国域名）。
- 来源：https://github.com/felixonmars/dnsmasq-china-list
  固定 commit `194d49c26c543fa77f420a084c9d8020312ab46e`。
- 许可证：WTFPL v2（Do What The Fuck You Want To Public
  License，见仓库 LICENSE，Copyright © 2013 Felix Yan）。
- 用途：`RULE-SET,CN-DOMAINS,<策略>`（DOMAIN-SUFFIX 语义）。
- 更新方式：固定新 commit 并重算哈希，随 App 发版更新。

## 未启用（manifest 中 enabled=false）

### DB-IP City Lite（MMDB）

- 2026-12 版：解压后 125,263,009 字节，gzip 59,488,534 字节。
- 许可证同上 CC BY 4.0，署名要求相同。
- 未启用原因：单文件在 IPA 内约占 59 MB，已超过约 45 MB 的
  IPA 体积目标，安装体积另增 125 MB；而规则引擎只用国家码，
  城市字段暂无功能承接。若将来做城市级展示：启用它、停用
  Country Lite（City 为超集），并接受 IPA 增至约 75–85 MB 量级。

## 明确排除（许可证不合规）

- **blackmatrix7/ios_rule_script**：GPL-2.0（不是 Apache-2.0），
  不打包。
- **Loyalsoldier/clash-rules、v2ray-rules-dat、surge-rules**：
  GPL-3.0，不打包。（Loyalsoldier/geoip 为 CC BY-SA 4.0，
  share-alike 亦不采用。）
- **MaxMind GeoLite2**：需账号与许可证密钥，EULA 限制再分发，
  不打包；用户自备库时可经 `geoip-db-url` 指向自己的直链。
- 聚合型 hosts/广告名单（如 StevenBlack/hosts）：仓库为 MIT，
  但聚合来源含 CC BY-SA 等 share-alike 数据，整体再分发许可
  不干净，不打包。

## 体积账（2026-12-18 实测）

| 文件 | 原始大小 | IPA 内约占（deflate 实测） |
| --- | ---: | ---: |
| dbip-country-lite.mmdb | 8.41 MB | 4.18 MB |
| dbip-asn-lite.mmdb | 9.73 MB | 5.29 MB |
| dlc.dat_plain.yml | 3.80 MB | 0.61 MB |
| accelerated-domains.china.conf | 3.95 MB | 0.48 MB |
| 合计（已启用） | 25.90 MB | 约 10.6 MB |
| dbip-city-lite.mmdb（未启用，替代 country） | 125.26 MB | 约 59.5 MB |

MMDB 以 mmap 方式按需分页读取（见 Core/GeoIP.swift），
原始大小不等于内存占用；Tunnel 扩展常驻内存只随实际查询
触及的页增长，远低于约 50 MB 上限。
