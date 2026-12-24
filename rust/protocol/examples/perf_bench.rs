//! protocol 热路径本地微基准（host 上跑，非 iOS 真机数字）：
//! - config_key：前置/池/会话共享键，每次链式建连计算一次；
//! - dns_cache 命中：节点主机名解析缓存命中路径；
//! - WG 接收缓冲形态对照：64KiB 清零分配 vs 栈缓冲+精确拷贝
//!   （PeerSocket::recv 的两种实现形态，载荷 1400B）；
//! - SSR obfs 读形态对照：32KiB 清零分配+truncate vs
//!   BytesMut reserve+填充（Http/TlsObfsReadHalf 新旧形态，
//!   载荷 4096B，不含 syscall）。
//!
//! 跑法：cargo run --release --offline -p orbit-protocol \
//!         --example perf_bench

use std::hint::black_box;
use std::time::Instant;

use orbit_protocol::config::NodeConfig;
use orbit_protocol::{dns_cache, front};

fn bench<F: FnMut()>(name: &str, iters: usize, mut f: F) {
    // 预热一轮，避开首次分配/页故障污染。
    for _ in 0..(iters / 10).max(1) {
        f();
    }
    let start = Instant::now();
    for _ in 0..iters {
        f();
    }
    let secs = start.elapsed().as_secs_f64();
    println!(
        "{name:<42} {:8.1} ns/op  ({} iters)",
        secs * 1e9 / iters as f64,
        iters
    );
}

fn main() {
    let cfg = NodeConfig::parse(
        r#"{"protocol":"ss","host":"example.com","port":8388,
            "ss_method":"aes-256-gcm",
            "password":"secret-pw","sni":"example.com",
            "underlying":{"protocol":"shadowquic","host":"front.example.com",
            "port":443,"username":"u","password":"x",
            "sni":"front.example.com"}}"#,
    )
    .unwrap();
    println!(
        "config debug bytes={}",
        format!("{cfg:?}").len()
    );
    bench("config_key (nested underlying)", 20_000, || {
        black_box(front::config_key(black_box(&cfg)));
    });

    // WG 接收缓冲对照：模拟 recv 收到 1400B 后的缓冲处理
    // （不含 syscall 本身，两形态 syscall 相同）。
    let payload = [0xABu8; 1400];
    bench("wg recv buf old vec![0;65535]+truncate", 20_000, || {
        let mut buf = vec![0u8; 65535];
        buf[..payload.len()].copy_from_slice(&payload);
        buf.truncate(payload.len());
        black_box(buf);
    });
    bench("wg recv buf stack[2048]+to_vec", 20_000, || {
        let mut buf = [0u8; 2048];
        buf[..payload.len()].copy_from_slice(&payload);
        black_box(buf[..payload.len()].to_vec());
    });

    let payload4k = [0xCDu8; 4096];
    bench("ssr obfs old vec![0;32KiB]+truncate", 20_000, || {
        let mut chunk = vec![0u8; 32 * 1024];
        chunk[..payload4k.len()].copy_from_slice(&payload4k);
        chunk.truncate(payload4k.len());
        black_box(bytes::Bytes::from(chunk));
    });
    bench("ssr obfs new BytesMut reserve+extend", 20_000, || {
        let mut buf = bytes::BytesMut::new();
        buf.reserve(32 * 1024);
        buf.extend_from_slice(&payload4k);
        black_box(buf.split().freeze());
    });

    // dns_cache 命中：localhost 预热后纯命中路径。
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .unwrap();
    runtime.block_on(async {
        let _ = dns_cache::lookup("localhost", 443).await.unwrap();
        let iters = 20_000usize;
        let start = Instant::now();
        for _ in 0..iters {
            black_box(
                dns_cache::lookup("localhost", 443).await.unwrap(),
            );
        }
        let secs = start.elapsed().as_secs_f64();
        println!(
            "{:<42} {:8.1} ns/op  ({} iters)",
            "dns_cache hit localhost:443",
            secs * 1e9 / iters as f64,
            iters
        );
    });
}
