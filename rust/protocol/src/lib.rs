//! Orbit 新协议 Rust 实现：Vision padding、REALITY 完整握手、Hysteria2 / TUIC v5 QUIC 客户端、Snell v5（v6 外层
//! 未确认明确报错）、WireGuard、Tailscale 客户端子集、
//! TrustTunnel、统一 C FFI。
//! 架构划分见 docs/architecture.md。

// ring 加密后端：iOS 交叉编译简单、无 aws-lc 的 C 构建链；
// 代价是无 ML-KEM 后量子混合密钥交换（rustls 已标记 ring
// provider deprecated，后续评估 aws-lc-rs 的 iOS 构建可行性）。
#![allow(deprecated)]

pub mod chain;
pub mod front;
pub mod dns_cache;
pub mod config;
pub mod proto_ext;
pub mod doh3;
pub mod extra;
pub mod ssh;
pub mod doq;
pub mod ffi;
pub mod legacy_pump;
pub mod quic_client;
pub mod reality;
pub mod reality_tls;
pub mod shadow_tls;
pub mod shadowquic;
pub mod shadowsocks;
pub mod snell;
pub mod trojan_vmess;
pub mod tailscale;
pub mod tls_client;
pub mod masque;
pub mod trusttunnel;
pub mod vision;
pub mod warp;
pub mod wireguard;

/// 系统 CSPRNG 随机字节（getrandom）。
pub fn random_bytes(n: usize) -> Vec<u8> {
    let mut buf = vec![0u8; n];
    getrandom::fill(&mut buf).expect("system CSPRNG unavailable");
    buf
}

pub fn random_u32() -> u32 {
    let b = random_bytes(4);
    u32::from_be_bytes([b[0], b[1], b[2], b[3]])
}
