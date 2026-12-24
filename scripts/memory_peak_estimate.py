#!/usr/bin/env python3
"""Orbit 隧道扩展内存估算（用户硬指标：常态 ≤20MB、峰值 ≤50MB；脚本常态默认按更严的内部目标 15MB 判）。

四档场景，收紧前/后同口径对比：
- 常态：空闲 + 日常连接（24 TCP / 16 UDP / 1 条 QUIC
  共享连接 / 缓存半满），内部目标 ≤15MB（硬指标 20MB）；
- 启动峰值：配置解析 + 规则集展开瞬时量；
- 连接峰值：连接数打满全局预算时的连接相关缓冲；
- 全开峰值：全部 caps 同时打满（抓包+MITM+脚本+QUIC
  窗口+各队列），目标 ≤50MB。

「后」caps 从源码正则读出（读不到用默认值并标注）；
「前」为本轮开始时（5358587）caps 硬编码，同口径
对比。本轮审计补计此前漏计三项（标【补计】）：
QUIC send_window（此前未设、吃 quinn 默认
10MiB/连接，未确认数据保留量无封顶）、TUIC 单向
流读取（此前 64 流×read_to_end(1MiB) 无并发封顶）、
TUN 回写批（256KiB）、TrustTunnel H3 datagram
缓冲（此前未设、吃 quinn 默认收 1.25MB+发 1MiB
/会话×8 会话，后与 MASQUE/WARP 同封 64KiB×2
/会话）。故「前」补计后全开远高于
此前报的 34.71MiB（旧口径）；对比表同时给出旧
口径（不含补计项）与补计后同口径两组数字，
不拿补计后的「后」去比旧口径的「前」。

基线拆分（占位估计，未真机校准）：合计默认
13.4MiB = 系统框架/dyld 4.5 + Swift 运行时与代码页
2.5 + Rust 静态库代码页 3.0 + 配置与规则常驻 1.65
+ 堆碎片/杂项 1.75。本轮改动不声称压低基线
（常态改善来自队列/缓存 caps 与条目瘦身），
「前」「后」基线同为 13.4MiB。真机校准：看日志本
「内存」分类周期自检的空载 footprint，用
--baseline-mb 传入（指收紧后基线）重跑；常态档
对基线最敏感（基线每 +1MiB 常态同步 +1MiB），
基线若实测 ≥14.6MiB，常态 15MB 目标即不成立，
须再压基线或放宽目标，不能靠改估算口径。

用法：
  python3 scripts/memory_peak_estimate.py
  python3 scripts/memory_peak_estimate.py --baseline-mb 16 --strict

退出码：--strict 时常态 >15MB 或全开 >50MB 返回 1。
"""
import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MIB = 1024 * 1024
KIB = 1024

BASELINE_PARTS = [
    ("系统框架/dyld/Network 页", 4.5),
    ("Swift 运行时与代码页", 2.5),
    ("Rust 静态库代码页", 3.0),
    ("配置与规则常驻（典型规模，压实后）", 1.65),
    ("堆碎片/杂项（记录表不常驻后）", 1.75),
]
BASELINE_AFTER_MB = 13.4
BASELINE_DELTA_MB = 0.0  # 本轮基线不变（见 docstring）


def read(rel):
    p = ROOT / rel
    return p.read_text(encoding="utf-8", errors="ignore") \
        if p.exists() else ""


def grab(text, pattern, default, label, notes):
    m = re.search(pattern, text)
    if not m:
        notes.append(f"{label}: 源码未匹配，用默认值 {default}")
        return default
    expr = m.group(1).replace("_", "").replace(" ", "")
    try:
        return int(eval(expr, {"__builtins__": {}}, {}))
    except Exception:
        notes.append(f"{label}: 表达式 {expr!r} 无法求值，用默认值")
        return default


def after_caps(notes):
    kernel = read("rust/tun2socks/src/kernel.rs")
    bridge = read("Tunnel/Tun2SocksBridge.swift")
    udp = read("Tunnel/UDPRelay.swift")
    mitm = read("Tunnel/MITM.swift")
    dns = read("Tunnel/DNSService.swift")
    log = read("Core/OrbitLog.swift")
    capture = read("Core/PacketCapture.swift")
    quic = read("rust/protocol/src/quic_client.rs")
    tt = read("rust/protocol/src/trusttunnel.rs")
    budget = read("Core/MemoryBudget.swift")
    script = read("Core/ScriptEngine.swift")
    proxy_stream = read("Core/ProxyStream.swift")
    dns_packet = read("Core/DNSPacket.swift")
    traffic = read("Core/TrafficLog.swift")
    tls_client = read("rust/protocol/src/tls_client.rs")
    tailscale = read("rust/protocol/src/tailscale.rs")
    reka = read("Core/RekaLogic.swift")
    caps = dict(
        kernel_conns=grab(kernel, r"max_connections: ([\d_]+)",
                          128, "kernel conns", notes),
        rx=grab(kernel, r"rx_buffer_size: ([\d_ *]+),",
                16 * KIB, "kernel rx", notes),
        tx=grab(kernel, r"tx_buffer_size: ([\d_ *]+),",
                16 * KIB, "kernel tx", notes),
        spares=grab(kernel, r"MAX_LISTEN_SPARES: usize = ([\d_]+)",
                    8, "spares", notes),
        pool_n=grab(kernel, r"MAX_POOLED_BUFFERS: usize = ([\d_]+)",
                    48, "pool n", notes),
        pool_cap=grab(kernel,
                      r"MAX_POOLED_CAPACITY: usize = ([\d_]+)",
                      2048, "pool cap", notes),
        pause=grab(bridge, r"pauseThreshold = ([\d_ *]+)",
                   16 * KIB, "pause", notes),
        tun_pending=grab(bridge, r"maxPendingBytes = ([\d_ *]+)",
                         512 * KIB, "tun pending", notes),
        udp_pending=grab(udp, r"maxPendingBytes = ([\d_ *]+)",
                         512 * KIB, "udp pending", notes),
        capture_backlog=grab(udp, r"maxBacklogBytes = ([\d_ *]+)",
                             512 * KIB, "capture backlog", notes),
        capture_store=grab(capture, r"maxBytes: ([\d_ *]+)\)",
                           1 * MIB, "capture store", notes),
        req_cap=grab(mitm, r"requestBodyCap = ([\d_ *]+)",
                     1 * MIB, "mitm req", notes),
        resp_cap=grab(mitm, r"responseBodyCap = ([\d_ *]+)",
                      1 * MIB, "mitm resp", notes),
        collect_conc=grab(mitm,
                          r"maxConcurrentBodyCollects = ([\d_]+)",
                          2, "collect conc", notes),
        dns_entries=grab(
            budget,
            r"dnsCacheMaxEntries: Int \{\s+switch self \{"
            r"\s+case \.normal: return ([\d_]+)",
            384, "dns entries", notes),
        log_entries=grab(log, r"maxMemoryEntries = ([\d_]+)",
                         300, "log entries", notes),
        # 全局预算常态档总连接（四入口合计）。
        global_conns=grab(budget, r"case \.normal: return ([\d_]+)",
                          160, "global conns", notes),
        # 单连接常态窗（peers 1-2 档）与顺序建连
        # 4 条的聚合窗（512+512+384+256KiB）。
        quic_window=grab(
            quic, r"0 \| 1 \| 2 => ([\d_ *]+),",
            512 * KIB, "quic conn window", notes),
        quic_window_3=grab(
            quic, r"3 => ([\d_ *]+),",
            384 * KIB, "quic conn window x3", notes),
        quic_window_4=grab(
            quic, r"_ => ([\d_ *]+),",
            256 * KIB, "quic conn window x4", notes),
        quic_shared=grab(quic, r"MAX_SHARED_CONNS: usize = ([\d_]+)",
                         4, "quic shared", notes),
        script_http=grab(
            script,
            r"isExtensionProcess \? ([\d_ *]+)\n\s*: 32",
            1 * MIB, "script http cap", notes),
        script_inflight=grab(
            script, r"maxInFlightHTTPPerScript = ([\d_]+)",
            2, "script inflight", notes),
        recv_chunk=grab(proxy_stream,
                        r"maximumLength: ([\d_ *]+)",
                        16 * KIB, "recv chunk", notes),
        fakeip=grab(dns_packet,
                    r"capacity: Int = ([\d_]+)\)",
                    2048, "fakeip capacity", notes),
        traffic_pending=grab(
            traffic, r"pending\.count > ([\d_]+)",
            64, "traffic pending", notes),
        datagram=2 * grab(
            quic,
            r"QUIC_DATAGRAM_BUFFER: usize = ([\d_ *]+);",
            64 * KIB, "quic datagram", notes),
        # 【补计】send_window 与连接窗同值封顶，
        # 聚合口径同接收窗；TUIC uni 并发×单流上限；
        # TUN 回写批。
        send_window_aggregate=None,  # 见下方聚合计算
        tuic_uni=grab(quic, r"MAX_UNI_READERS: usize = ([\d_]+)",
                      8, "tuic uni readers", notes)
        * grab(quic, r"TUIC_UNI_MAX_BYTES: usize = ([\d_ *]+);",
               128 * KIB, "tuic uni bytes", notes),
        tun_write_batch=grab(
            udp, r"maxPendingWriteBytes = ([\d_ *]+)",
            128 * KIB, "tun write batch", notes),
        # 【补计】h2 连接窗：naive/anytls/h2-connect/
        # gRPC 各自建连，按 4 条聚合（前 4MiB/条、
        # 后 1MiB/条）；此前未计。
        h2_window=grab(
            tls_client,
            r"initial_connection_window_size\(([\d_ *]+)\)",
            1024 * KIB, "h2 conn window", notes),
        # 以下瞬时/单路封顶不叠加进全开（与连接峰值
        # 非同时打满），仅打印核对源码值。
        doh_cap=grab(dns, r"maxDoHResponseBytes = ([\d_ *]+)",
                     64 * KIB, "doh cap", notes),
        ts_map_cap=grab(
            tailscale,
            r"MAX_MAP_FRAME_BYTES: usize = ([\d_ *]+);",
            8 * MIB, "ts map cap", notes),
        import_cap=grab(
            reka, r"maxConfigBytes = ([\d_ *]+)",
            4 * MIB, "import cap", notes),
        dns_entry_bytes=576, fakeip_entry_bytes=96,
        queue_mean=96 * KIB,
        rule_cache_steady=160 * KIB,
        rule_cache_full=320 * KIB,
        traffic_cache_records=0, rule_bytes=120,
        config_mb=1.65,
        parse_copies=1, geosite_transient=0,
    )
    caps["quic_window_aggregate"] = (
        2 * caps["quic_window"] + caps["quic_window_3"]
        + caps["quic_window_4"])
    caps["send_window_aggregate"] = \
        caps["quic_window_aggregate"]
    # 【补计】TrustTunnel H3 datagram：会话缓存上限
    # ×收发缓冲。源码未设缓冲时按 quinn 默认
    # （收 1_250_000 + 发 1MiB/会话）计并标注，
    # 不假装已封顶。
    caps["tt_sessions"] = grab(
        tt, r"MAX_TT_SESSIONS: usize = ([\d_]+)",
        8, "tt sessions", notes)
    if ("datagram_receive_buffer_size" in tt
            and "datagram_send_buffer_size" in tt):
        caps["tt_datagram"] = \
            caps["tt_sessions"] * caps["datagram"]
    else:
        notes.append(
            "trusttunnel H3 未设 datagram 缓冲，"
            "按 quinn 默认计")
        caps["tt_datagram"] = caps["tt_sessions"] * (
            1_250_000 + MIB)
    return caps


# 本轮开始时（5358587）caps 硬编码。
BEFORE = dict(
    kernel_conns=128, rx=8 * KIB, tx=12 * KIB, spares=4,
    pool_n=32, pool_cap=2048, pause=8 * KIB,
    tun_pending=512 * KIB, udp_pending=512 * KIB,
    capture_backlog=512 * KIB, capture_store=1 * MIB,
    req_cap=1 * MIB, resp_cap=1 * MIB, collect_conc=2,
    dns_entries=512, log_entries=200, global_conns=160,
    quic_window=512 * KIB, quic_window_3=512 * KIB,
    quic_window_4=512 * KIB,
    quic_window_aggregate=4 * 512 * KIB, quic_shared=4,
    script_http=1 * MIB, script_inflight=2,
    recv_chunk=8 * KIB, fakeip=2048, traffic_pending=64,
    datagram=256 * KIB, dns_entry_bytes=640,
    fakeip_entry_bytes=96,
    # 【补计】send_window 默认 10MiB/连接×4；
    # TUIC uni 64 流×1MiB；TUN 回写批 256KiB。
    send_window_aggregate=4 * 10 * MIB,
    tuic_uni=64 * MIB, tun_write_batch=256 * KIB,
    # 【补计】TrustTunnel H3 datagram 前为 quinn
    # 默认（收 1_250_000 + 发 1MiB）×8 会话。
    tt_sessions=8, tt_datagram=8 * (1_250_000 + MIB),
    h2_window=4 * MIB, doh_cap=0, ts_map_cap=64 * MIB,
    import_cap=0,
    queue_mean=128 * KIB,
    rule_cache_steady=160 * KIB, rule_cache_full=320 * KIB,
    traffic_cache_records=0, rule_bytes=120,
    config_mb=1.65,
    parse_copies=1, geosite_transient=0,
)


def scenarios(c, baseline, profile_kb, ruleset_rules):
    """返回 {场景: [(名称, 字节), ...]}。"""
    b = int(baseline * MIB)
    daily_tcp, daily_udp = 24, 16
    steady = [
        ("进程基线", b),
        (f"内核连接缓冲 {daily_tcp}×(rx+tx)",
         daily_tcp * (c["rx"] + c["tx"])),
        ("listen 备用（约半数）",
         c["spares"] // 2 * (c["rx"] + c["tx"])),
        ("包缓冲池（约 1/3）", c["pool_n"] // 3 * 1500),
        ("TunConnection 入站积压（均 4KiB/连接）",
         daily_tcp * 4 * KIB),
        ("Relay 收发块（8 连接在泵×2 向）",
         8 * 2 * c["recv_chunk"]),
        ("TUN/UDP 队列均值（caps 减半后均值下调）",
         c["queue_mean"]),
        (f"UDP 会话 {daily_udp} 个状态", daily_udp * 4 * KIB),
        (f"DNS 缓存 256 条×~{c['dns_entry_bytes']}B",
         256 * c["dns_entry_bytes"]),
        (f"Fake-IP 映射 256 条×~{c['fakeip_entry_bytes']}B",
         256 * c["fakeip_entry_bytes"]),
        ("日志环 100 条×~256B", 100 * 256),
        ("规则匹配/正则/脚本缓存", c["rule_cache_steady"]),
        ("请求记录待写批（均 16 条×~2KiB；记录表"
         "常驻份计入基线堆碎片）", 16 * 2048),
        ("QUIC 1 共享连接窗口在用（1/4 窗）",
         c["quic_window"] // 4),
    ]
    startup = [
        ("进程基线（不含配置常驻份）",
         b - int(c["config_mb"] * MIB
                 * baseline / BASELINE_AFTER_MB)),
        (f"配置文本×{c['parse_copies']} 份"
         "（前：自检+建引擎各一份；后：复用）",
         profile_kb * KIB * c["parse_copies"]),
        ("解析树中间量（约文本 3 倍×份数）",
         profile_kb * KIB * 3 * c["parse_copies"]),
        ("geosite 全文整载+split 中间量"
         "（后：mmap 逐行流式，约 0）",
         c["geosite_transient"]),
        ("规则集文本中间量（逐集释放，计 1MiB）", 1 * MIB),
        (f"展开子规则 {ruleset_rules} 条"
         f"×~{c['rule_bytes']}B 常驻",
         ruleset_rules * c["rule_bytes"]),
        ("GeoIP/ASN mmap 触页（查询路径）", 512 * KIB),
        ("订阅节点合并中间量", 512 * KIB),
    ]
    conn_peak = [
        ("进程基线", b),
        (f"内核连接缓冲 {c['kernel_conns']}×(rx+tx)",
         c["kernel_conns"] * (c["rx"] + c["tx"])),
        ("listen 备用", c["spares"] * (c["rx"] + c["tx"])),
        ("包缓冲池打满", c["pool_n"] * c["pool_cap"]),
        (f"TunConnection 入站 {c['kernel_conns']}×pause",
         c["kernel_conns"] * c["pause"]),
        (f"Relay 收发块 {c['global_conns']} 连接×2 向×chunk",
         c["global_conns"] * 2 * c["recv_chunk"]),
        ("TUN 待处理队列", c["tun_pending"]),
        ("UDP 入+回队列", 2 * c["udp_pending"]),
        ("QUIC 接收窗聚合（并发自适应，顺序建连"
         " 512+512+384+256KiB；前为 4×512KiB）",
         c["quic_window_aggregate"]),
        (f"QUIC datagram 缓冲 {c['quic_shared']} 连接×收发",
         c["quic_shared"] * c["datagram"]),
        ("【补计】QUIC send_window 聚合（后与接收窗"
         "同值封顶；前为 quinn 默认 10MiB/连接）",
         c["send_window_aggregate"]),
        ("【补计】TUIC/ShadowQUIC uni 流读取积压"
         "（后 8 流×128KiB；前 64 流×1MiB）",
         c["tuic_uni"]),
        ("【补计】TUN 回写批", c["tun_write_batch"]),
        (f"【补计】TrustTunnel H3 datagram 缓冲 "
         f"{c['tt_sessions']} 会话×收发（后 64KiB×2"
         f"/会话；前 quinn 默认收 1.25MB+发 1MiB"
         f"/会话）", c["tt_datagram"]),
        ("【补计】h2 连接窗聚合 4 连接×窗"
         "（后 1MiB/条；前 4MiB/条）",
         4 * c["h2_window"]),
    ]
    full = conn_peak + [
        ("抓包积压+存储",
         c["capture_backlog"] + c["capture_store"]),
        (f"MITM body 收集 {c['collect_conc']} 路×max(请求,响应)",
         c["collect_conc"] * max(c["req_cap"], c["resp_cap"])),
        (f"脚本 2 会话×(body+{c['script_inflight']}×$httpClient)",
         2 * (c["script_http"]
              + c["script_inflight"] * c["script_http"])),
        (f"DNS 缓存 {c['dns_entries']} 条"
         f"×~{c['dns_entry_bytes']}B",
         c["dns_entries"] * c["dns_entry_bytes"]),
        (f"Fake-IP {c['fakeip']} 条"
         f"×~{c['fakeip_entry_bytes']}B",
         c["fakeip"] * c["fakeip_entry_bytes"]),
        (f"日志环 {c['log_entries']} 条+待写批",
         c["log_entries"] * 256 + 256 * 256),
        (f"请求记录待写 {c['traffic_pending']} 条×~4KiB"
         f"+常驻缓存 {c['traffic_cache_records']} 条",
         c["traffic_pending"] * 4096
         + c["traffic_cache_records"] * 4096),
        ("规则匹配/正则/脚本缓存打满",
         c["rule_cache_full"]),
    ]
    return {"常态（空闲+日常）": steady,
            "启动峰值": startup,
            "连接峰值": conn_peak,
            "全开峰值": full}


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline-mb", type=float,
                    default=BASELINE_AFTER_MB,
                    help="收紧后进程基线 MiB（真机空载校准）")
    ap.add_argument("--steady-limit-mb", type=float, default=15.0)
    ap.add_argument("--peak-limit-mb", type=float, default=50.0)
    ap.add_argument("--profile-kb", type=int, default=256)
    ap.add_argument("--ruleset-rules", type=int, default=20000)
    ap.add_argument("--strict", action="store_true",
                    help="常态/全开超限时退出码 1")
    args = ap.parse_args()

    notes = []
    after = after_caps(notes)
    print("基线拆分（收紧后，占位估计，未真机校准）：")
    scale = args.baseline_mb / BASELINE_AFTER_MB
    for name, mb in BASELINE_PARTS:
        print(f"  {mb * scale:5.2f} MiB  {name}")
    print(f"  {args.baseline_mb:5.2f} MiB  合计"
          "（--baseline-mb 可换真机空载实测）")

    totals = {}
    for label, caps, baseline in [
            ("收紧前", BEFORE,
             args.baseline_mb + BASELINE_DELTA_MB),
            ("收紧后", after, args.baseline_mb)]:
        sc = scenarios(caps, baseline,
                       args.profile_kb, args.ruleset_rules)
        totals[label] = {}
        print(f"\n===== {label} =====")
        for name, items in sc.items():
            total = sum(v for _, v in items)
            totals[label][name] = total
            limit = args.steady_limit_mb \
                if name.startswith("常态") else args.peak_limit_mb
            verdict = "超限" if total > limit * MIB else "在限内"
            print(f"\n-- {name}：{total / MIB:.2f} MiB"
                  f" / 上限 {limit:.0f} MiB → {verdict}"
                  f"（余量 {limit - total / MIB:.2f} MiB）")
            if label == "收紧后":
                for item, size in items:
                    print(f"  {size / MIB:6.2f} MiB  {item}")

    print("\n===== 前后对比（补计后同口径）=====")
    for name in totals["收紧后"]:
        before = totals["收紧前"][name] / MIB
        now = totals["收紧后"][name] / MIB
        print(f"  {name}：{before:.2f} → {now:.2f} MiB"
              f"（{now - before:+.2f}）")
    # 旧口径：剔除【补计】项，与此前报的
    # 14.84/34.71MiB 直接可比。
    print("\n===== 前后对比（旧口径，不含补计项）=====")
    for label, caps, baseline in [
            ("收紧前", BEFORE,
             args.baseline_mb + BASELINE_DELTA_MB),
            ("收紧后", after, args.baseline_mb)]:
        sc = scenarios(caps, baseline,
                       args.profile_kb, args.ruleset_rules)
        totals[label + "旧"] = {
            name: sum(v for item, v in items
                      if not item.startswith("【补计】"))
            for name, items in sc.items()}
    for name in totals["收紧后旧"]:
        before = totals["收紧前旧"][name] / MIB
        now = totals["收紧后旧"][name] / MIB
        print(f"  {name}：{before:.2f} → {now:.2f} MiB"
              f"（{now - before:+.2f}）")

    print("\n其它封顶（源码实读，瞬时/单路不叠加进全开）：")
    print(f"  DoH 单响应 ≤{after['doh_cap'] // KIB}KiB"
          "（此前整载无上限）")
    print(f"  Tailscale map 帧 ≤{after['ts_map_cap'] // MIB}MiB"
          "（此前 64MiB）、peers ≤1024")
    print(f"  配置导入文本 ≤{after['import_cap'] // MIB}MiB"
          "（此前无上限，解析前拦截）")
    print("  Map Local 下载流式封顶 15MiB（此前整份落盘"
          "后才查）、WebDAV 响应封顶 20/1MiB、"
          "活动请求表 ≤512 条")
    if notes:
        print("\n注（源码未匹配到 cap，用了默认值，请核对）：")
        for n in notes:
            print("  -", n)
    print("\n口径：全开为各 caps 同时打满的理论叠加"
          "（含补计的 send_window/TUIC uni 理论上限，"
          "实际还受对端窗口/拥塞窗/服务端行为约束），"
          "实际由 MemoryBudget 分级降载在 20/30/40MB"
          "（常态目标 15MB 与刹车点分开，真机基线"
          "校准后再议是否下压刹车）"
          " 提前刹车（清缓存/关抓包/拒新连接）；"
          "NWConnection 内核缓冲、TLS 每连接状态、"
          "JSC 堆不在 caps 内，未计。真机以日志本"
          "「内存」周期自检 footprint 校准基线后重跑。")
    if args.strict and (
            totals["收紧后"]["常态（空闲+日常）"]
            > args.steady_limit_mb * MIB
            or totals["收紧后"]["全开峰值"]
            > args.peak_limit_mb * MIB):
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
