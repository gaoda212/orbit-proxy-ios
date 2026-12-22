//! tun2socks 内核：基于 smoltcp any_ip 的用户态 TCP 终结。
//!
//! Rust API 见 [`kernel`]；C FFI 见 [`ffi`] 与 include/tun2socks.h。
//! 设计背景：Orbit 此前 TCP 靠 NEProxySettings 系统 HTTP 代理，
//! 绕过系统代理的 TCP 进 TUN 后被丢弃。本内核把 TUN 里的 TCP 连接
//! 终结成字节流事件，宿主（Swift）复用既有 RuleEngine + Upstream +
//! Relay 转发；UDP 不进内核，继续走 Swift UDPRelay。

pub mod ffi;
pub mod kernel;

pub use kernel::{BatchCounts, CloseReason, Event, InputResult, Kernel, KernelConfig};
