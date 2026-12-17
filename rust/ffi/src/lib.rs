//! Rust 门面 crate：唯一静态库 libsurgeclone_rust.a 的组装点。
//!
//! - feature `tun2socks`：smoltcp TCP TUN 内核，FFI 符号
//!   `tun2socks_*`（见 rust/tun2socks/include/tun2socks.h）。
//! - feature `protocols`：Vision/REALITY 原语 + Hy2/TUIC QUIC，
//!   FFI 符号 `sc_proto_*` / `sc_vision_*`
//!   （见 rust/ffi/include/surgeclone_rust.h）。
//! 两部分都是 rlib，由本 crate 按 feature 拉入同一静态库，
//! 共享依赖版本与一份 Cargo.lock，避免多 .a 体积/符号冲突。

#[cfg(feature = "tun2socks")]
pub use tun2socks::ffi as tun2socks_ffi;

#[cfg(feature = "protocols")]
pub use surgeclone_protocol::ffi as protocol_ffi;

/// 静态库 ABI 版本：bit0=tun2socks 编入，bit1=protocols 编入。
#[no_mangle]
pub extern "C" fn surgeclone_rust_features() -> u32 {
    let mut features = 0u32;
    #[cfg(feature = "tun2socks")]
    {
        features |= 1;
    }
    #[cfg(feature = "protocols")]
    {
        features |= 2;
    }
    features
}
