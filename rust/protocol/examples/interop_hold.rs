//! 真实对端互通测试辅助 harness（手动运行，默认不跑）：
//! 以给定 NodeConfig 建立一条 TCP 连接后保持引擎运行
//! 一段时间，供对端反向发起流量（allow-peer-access /
//! advertise-exit-node / advertise-routes 入站转发实测，
//! 见 docs/interop-testing.md）。
//!
//! 用法：
//!   ORBIT_INTEROP=1 cargo run --example interop_hold -- \
//!       <cfg-json-file> <target-host> <target-port> <hold-secs>
//!   ORBIT_INTEROP_MODE=udp-dns 时改为 UDP 会话：周期发送
//!   DNS 查询（example.com A，txid 0x1234）到目标，收到
//!   txid 匹配的响应打印 UDP-DNS-PASS（exit node / 子网
//!   路由 UDP 转发实测用，目标如 8.8.8.8:53）。
//!
//! 事件日志走 stderr；保持期满打印 HOLD-DONE 并以 0 退出。
//! 未设置 ORBIT_INTEROP=1 时直接退出 0。

use std::sync::mpsc;
use std::sync::Arc;
use std::time::Duration;

use orbit_protocol::quic_client::{Event, Manager};

fn main() {
    if std::env::var("ORBIT_INTEROP").as_deref() != Ok("1") {
        eprintln!("ORBIT_INTEROP!=1，跳过（见 docs/interop-testing.md）");
        return;
    }
    let args: Vec<String> = std::env::args().collect();
    if args.len() != 5 {
        eprintln!(
            "usage: interop_hold <cfg-json-file> <target-host> <target-port> <hold-secs>"
        );
        std::process::exit(2);
    }
    let cfg = std::fs::read_to_string(&args[1])
        .unwrap_or_else(|e| panic!("读 cfg {} 失败: {e}", args[1]));
    let host = &args[2];
    let port: u16 = args[3].parse().expect("target-port 应为 u16");
    let hold_secs: u64 =
        args[4].parse().expect("hold-secs 应为 u64");

    let (tx, rx) = mpsc::channel::<(u64, Event)>();
    let sink = Arc::new(move |id: u64, ev: Event| {
        let _ = tx.send((id, ev));
    });
    let mgr = Manager::new(sink).expect("Manager::new 失败");
    let udp_dns =
        std::env::var("ORBIT_INTEROP_MODE").as_deref() == Ok("udp-dns");
    if udp_dns {
        mgr.open_udp(1, &cfg, host, port)
            .expect("open_udp 失败");
    } else {
        mgr.connect_tcp(1, &cfg, host, port)
            .expect("connect_tcp 失败");
    }
    let deadline =
        std::time::Instant::now() + Duration::from_secs(hold_secs);
    loop {
        let remain = match deadline
            .checked_duration_since(std::time::Instant::now())
        {
            Some(r) => r,
            None => break,
        };
        match rx.recv_timeout(remain.min(Duration::from_secs(1))) {
            Ok((id, ev)) => {
                let desc = match &ev {
                    Event::Data(d) => {
                        format!("Data({} bytes)", d.len())
                    }
                    Event::UdpData(d) => {
                        format!("UdpData({} bytes)", d.len())
                    }
                    other => format!("{other:?}"),
                };
                eprintln!("[interop_hold] event conn={id} {desc}");
                if id == 1 {
                    match &ev {
                        Event::Connected => {
                            eprintln!("[interop_hold] READY");
                            if udp_dns {
                                let query: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
                                let _ = mgr
                                    .send_udp(1, query.to_vec());
                            }
                        }
                        Event::UdpData(d)
                            if d.len() >= 2
                                && d[0] == 0x12
                                && d[1] == 0x34 =>
                        {
                            println!(
                                "UDP-DNS-PASS {} bytes",
                                d.len()
                            );
                        }
                        _ => {}
                    }
                }
            }
            Err(mpsc::RecvTimeoutError::Timeout) => {
                if udp_dns {
                    let query: &[u8] = b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00\x07example\x03com\x00\x00\x01\x00\x01";
                    let _ = mgr.send_udp(1, query.to_vec());
                }
            }
            Err(_) => break,
        }
    }
    println!("HOLD-DONE");
}
