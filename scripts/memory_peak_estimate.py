#!/usr/bin/env python3
"""Orbit 隧道扩展内存峰值估算（真机前自检，本地可跑）。

做法：从源码里正则读出各 caps 的当前值（读不到就用脚本内
默认值并标注），按「各队列/缓冲同时打满」叠加，量化 vs
Packet Tunnel 约 50MB 上限。不是实测：基线（进程/运行时/
Rust 静态库/配置与规则表常驻）无法本地量，用 --baseline-mb
传入真机「周期自检」日志里的空载 footprint 校准，默认 14
只是占位估计。

用法：
  python3 scripts/memory_peak_estimate.py
  python3 scripts/memory_peak_estimate.py --baseline-mb 16 --strict

退出码：常规满载场景超 50MB 时 --strict 返回 1，否则 0。
全开理论峰值（含抓包+MITM body 收集并发打满）只报告不判失败：
它靠内存压力释放与各队列丢弃兜底，真机以周期自检日志为准。
"""
import argparse
import pathlib
import re
import sys

ROOT = pathlib.Path(__file__).resolve().parent.parent
MIB = 1024 * 1024


def read(rel):
    p = ROOT / rel
    return p.read_text(encoding="utf-8", errors="ignore") if p.exists() else ""


def grab(text, pattern, default, label, notes):
    m = re.search(pattern, text)
    if not m:
        notes.append(f"{label}: 源码未匹配，用默认值 {default}")
        return default
    expr = m.group(1).replace("_", "").replace(" ", "")
    try:
        return int(eval(expr, {"__builtins__": {}}, {}))  # 仅数字与 * 表达式
    except Exception:
        notes.append(f"{label}: 表达式 {expr!r} 无法求值，用默认值 {default}")
        return default


def main():
    ap = argparse.ArgumentParser(description=__doc__)
    ap.add_argument("--baseline-mb", type=float, default=14.0,
                    help="进程基线估计 MiB（真机空载 footprint 校准）")
    ap.add_argument("--limit-mb", type=float, default=50.0)
    ap.add_argument("--strict", action="store_true",
                    help="常规满载超上限时退出码 1")
    args = ap.parse_args()

    notes = []
    kernel = read("rust/tun2socks/src/kernel.rs")
    bridge = read("Tunnel/Tun2SocksBridge.swift")
    udp = read("Tunnel/UDPRelay.swift")
    mitm = read("Tunnel/MITM.swift")
    dns = read("Tunnel/DNSService.swift")
    log = read("Core/OrbitLog.swift")
    capture = read("Core/PacketCapture.swift")

    max_conns = grab(kernel, r"max_connections: ([\d_]+)", 192,
                     "kernel max_connections", notes)
    rx = grab(kernel, r"rx_buffer_size: ([\d_ *]+),", 16 * 1024, "kernel rx", notes)
    tx = grab(kernel, r"tx_buffer_size: ([\d_ *]+),", 16 * 1024, "kernel tx", notes)
    spares = grab(kernel, r"MAX_LISTEN_SPARES: usize = ([\d_]+)", 16,
                  "listen spares", notes)
    pool_n = grab(kernel, r"MAX_POOLED_BUFFERS: usize = ([\d_]+)", 96,
                  "buffer pool count", notes)
    pool_cap = grab(kernel, r"MAX_POOLED_CAPACITY: usize = ([\d_]+)", 9216,
                    "buffer pool cap", notes)
    pause = grab(bridge, r"pauseThreshold = ([\d_ *]+)", 32 * 1024,
                 "TunConnection pause", notes)
    tun_pending = grab(bridge, r"maxPendingBytes = ([\d_ *]+)", 2 * MIB,
                       "TUN pending", notes)
    # UDPRelay 入/回各一份同名 cap：取第一处，场景里计两份。
    udp_pending = grab(udp, r"maxPendingBytes = ([\d_ *]+)", 2 * MIB,
                       "UDP pending", notes)
    capture_backlog = grab(udp, r"maxBacklogBytes = ([\d_ *]+)", 2 * MIB,
                           "capture backlog", notes)
    capture_store = grab(capture, r"maxBytes: ([\d_ *]+)\)", 2 * MIB,
                         "capture store", notes)
    req_cap = grab(mitm, r"requestBodyCap = ([\d_ *]+)", 2 * MIB,
                   "MITM request body cap", notes)
    resp_cap = grab(mitm, r"responseBodyCap = ([\d_ *]+)", 1 * MIB,
                    "MITM response body cap", notes)
    collect_conc = grab(mitm, r"maxConcurrentBodyCollects = ([\d_]+)", 4,
                        "MITM collect concurrency", notes)
    dns_entries = grab(dns, r"dnsCache\.count > ([\d_]+)", 2048,
                       "DNS cache entries", notes)
    log_entries = grab(log, r"maxMemoryEntries = ([\d_]+)", 500,
                       "log ring entries", notes)

    # 每项: (名称, 字节, 场景集合) 场景: normal=常规满载, full=全开理论
    items = [
        ("进程基线（估计，--baseline-mb 校准）",
         int(args.baseline_mb * MIB), {"normal", "full"}),
        (f"内核连接缓冲 {max_conns}×(rx{rx//1024}K+tx{tx//1024}K)",
         max_conns * (rx + tx), {"normal", "full"}),
        (f"listen 备用 socket {spares}×(rx+tx)", spares * (rx + tx),
         {"normal", "full"}),
        (f"包缓冲池 {pool_n}×{pool_cap}B", pool_n * pool_cap,
         {"normal", "full"}),
        (f"TunConnection 入站积压 {max_conns}×{pause//1024}K（软上限，"
         f"另有单块 32K 超冲未计）", max_conns * pause, {"normal", "full"}),
        ("TUN 待处理包队列", tun_pending, {"normal", "full"}),
        ("UDP 入包队列", udp_pending, {"normal", "full"}),
        ("UDP 回包队列", udp_pending, {"normal", "full"}),
        # DNS 条目按响应+query+键约 768B/条估；日志按 256B/条估。
        (f"DNS 缓存 {dns_entries} 条×~768B", dns_entries * 768,
         {"normal", "full"}),
        (f"日志内存环 {log_entries} 条×~256B + 待写批",
         log_entries * 256 + 256 * 1024, {"normal", "full"}),
        ("请求记录/规则缓存/流量统计（估计）", 1 * MIB, {"normal", "full"}),
        ("抓包积压队列（抓包开启时）", capture_backlog, {"full"}),
        ("抓包存储（抓包开启时）", capture_store, {"full"}),
        (f"MITM body 收集 {collect_conc} 并发×max(请求{req_cap//MIB}MiB,"
         f"响应{resp_cap//MIB}MiB)（另有解码副本未计）",
         collect_conc * max(req_cap, resp_cap), {"full"}),
    ]

    for scenario, title in [("normal", "常规满载（无抓包、无 MITM body 收集）"),
                            ("full", "全开理论峰值（抓包+MITM 同时打满）")]:
        total = 0
        print(f"\n== {title} ==")
        for name, size, scenes in items:
            if scenario not in scenes:
                continue
            total += size
            print(f"  {size / MIB:6.2f} MiB  {name}")
        verdict = "超限" if total > args.limit_mb * MIB else "在限内"
        print(f"  合计 {total / MIB:.2f} MiB / 上限 {args.limit_mb:.0f} MiB"
              f" → {verdict}（余量 {args.limit_mb - total / MIB:.2f} MiB）")
        if scenario == "normal":
            normal_total = total

    if notes:
        print("\n注（源码未匹配到 cap，用了默认值，请核对）:")
        for n in notes:
            print("  -", n)
    print("\n边界：基线与每条估算为估计值；NWConnection 接收块、"
          "TLS/QUIC 每连接状态、配置/规则表大小未逐项计入。"
          "真机以日志本「内存」分类的周期自检 footprint 校准基线后重跑。")
    if args.strict and normal_total > args.limit_mb * MIB:
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
