//! Rust 门面 crate：唯一静态库 liborbit_rust.a 的组装点。
//!
//! - feature `tun2socks`：smoltcp TCP TUN 内核，FFI 符号
//!   `tun2socks_*`（见 rust/tun2socks/include/tun2socks.h）。
//! - feature `protocols`：Vision/REALITY 原语 + Hy2/TUIC QUIC，
//!   FFI 符号 `sc_proto_*` / `sc_vision_*`
//!   （见 rust/ffi/include/orbit_rust.h）。
//! - content-coding：br/zstd 编解码，FFI 符号
//!   `orbit_coding_*`，无条件编入（任一开关开启、
//!   静态库被链接时 MITM 即可解 br/zstd）。
//! 各部分都是 rlib，由本 crate 拉入同一静态库，
//! 共享依赖版本与一份 Cargo.lock，避免多 .a 体积/符号冲突。

#[cfg(feature = "tun2socks")]
pub use tun2socks::ffi as tun2socks_ffi;

#[cfg(feature = "protocols")]
pub use orbit_protocol::ffi as protocol_ffi;

pub use orbit_content_coding::ffi as content_coding_ffi;

/// 静态库 ABI 版本：bit0=tun2socks 编入，bit1=protocols
/// 编入，bit2=content-coding 编入（恒为 1）。
#[no_mangle]
pub extern "C" fn orbit_rust_features() -> u32 {
    #[allow(unused_mut)]
    let mut features = 4u32;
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
