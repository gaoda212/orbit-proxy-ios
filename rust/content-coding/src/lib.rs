//! HTTP Content-Encoding 编解码：br（Brotli）与 zstd。
//!
//! 背景：iOS Compression / Foundation 无 Brotli、zstd
//! 公开 API，Swift 侧 Core/HTTPContentCoding.swift 此前
//! 对 br/zstd 只能透传+日志，Body Rewrite 与脚本看不到
//! 明文。本 crate 用纯 Rust 库补齐：
//! - br：解码 `brotli-decompressor`、编码同代
//!   `brotli` 7（dropbox/rust-brotli，BSD-3-Clause/
//!   MIT，纯 Rust、无 C 依赖、默认不开 ffi-api 避免
//!   符号冲突；编码器依赖的 brotli-decompressor ~4.0
//!   与解码侧同一版本，不引入第二份）；
//! - zstd：`ruzstd`（MIT，纯 Rust RFC 8878 编解码）。
//!   不用 `zstd` crate：它经 zstd-sys 绑 C 库，iOS 静态
//!   链接要 cc 交叉编译 C 源码（SDK/架构配置易碎、
//!   体积与符号面都更大），纯 Rust 直接进现有静态库。
//! 改写后按原 Content-Encoding 重新压缩（未改 body
//! 由 Swift 侧原样回写原始压缩字节、不耗 CPU；编码
//! 失败/超上限回退 identity 并剥 Content-Encoding、
//! 修正 Content-Length，均在 Swift 侧）。
//!
//! 内存/解压炸弹防护（隧道扩展约 50MB 上限）：
//! - 输出硬上限：调用方给 max_decoded（与收集 cap 同
//!   口径），本 crate 再钳到 64MiB 硬顶；流式读取
//!   take(max+1)，超限即放弃，不把明文全量分配出来。
//! - zstd 窗口预校验：ruzstd 会按帧头声明的窗口真
//!   分配环形缓冲（reserve(window) 且其 MAX_WINDOW
//!   约 2^41），小帧头可声明 GB 级窗口打爆内存。
//!   解码前先解析帧头，窗口 > 8MiB 直接拒绝——
//!   RFC 9659（HTTP zstd content coding）规定编码方
//!   窗口不得超过 8MiB，超限的帧按不支持透传。
//!   帧头声明的 content size 超预算也提前拒绝。
//! - br 窗口：标准 WBITS ≤ 24（环形缓冲 ≤ 16MiB，
//!   且末 metablock 小 body 时解码器会收缩）；
//!   large-window 扩展标记直接拒绝（非 RFC 7932
//!   标准流，HTTP br 不应出现，解码器默认也不开）。
//! - 尾随垃圾/截断/坏数据一律失败（调用方透传
//!   原始 body，行为同旧版），不做部分解码。
//! - zstd 多帧拼接与 skippable frame 按 RFC 8878
//!   流语义逐帧解码；带 dictionary ID 的帧无字典
//!   可用，拒绝（透传）。
//!
//! 编码内存/CPU（同为隧道约 50MB 预算）：
//! - 输入硬上限 MAX_ENCODE_INPUT（4MiB，与 MITM/
//!   明文 HTTP 收集 cap 同口径；脚本把 body 膨胀到
//!   超限时回退 identity，不为编码再堆一份大缓冲）。
//! - 输出上限由调用方给（Swift 侧为明文 +1/16 +
//!   4KiB：压缩后膨胀超过此界不如 identity 省流量，
//!   直接判失败回退），本 crate 再钳到输入 + 输入/8
//!   + 64KiB 硬顶；br 经有界 writer 边写边拦（编码器
//!   内部缓冲不随输出无界增长），zstd 输出由块结构
//!   保证 ≤ 输入 + 帧/块头（不可压缩块存 raw），
//!   产出后按上限校验。
//! - 参数取向省电优先于压缩率：br quality 4 /
//!   lgwin 21（2MiB 窗口，解码方环形缓冲亦小）；
//!   zstd ruzstd Fastest（约官方 level 1，窗口
//!   128KiB，远低于 RFC 9659 的 8MiB 上限）。

use std::io::{Read, Write};

/// 解码输出硬上限：调用方 cap 再大也不超过此值
/// （隧道内存约 50MB，64MiB 已是宽松兜底，实际
/// 调用方 cap 为 4–32MiB）。
pub const MAX_DECODED_HARD_CAP: usize = 64 * 1024 * 1024;

/// zstd 窗口上限（RFC 9659 HTTP zstd 上限 8MiB）。
pub const MAX_ZSTD_WINDOW: u64 = 8 * 1024 * 1024;

/// 编码输入硬上限：与 MITM/明文 HTTP body 收集 cap
/// （4MiB）同口径，超限不编码（调用方回退 identity）。
pub const MAX_ENCODE_INPUT: usize = 4 * 1024 * 1024;

/// br 编码参数：quality 4（省 CPU/电量，压缩率已
/// 接近中档）、lgwin 21（2MiB 窗口）。
const BROTLI_QUALITY: u32 = 4;
const BROTLI_LGWIN: u32 = 21;

fn effective_max(max_decoded: usize) -> Option<usize> {
    if max_decoded == 0 {
        return None;
    }
    Some(max_decoded.min(MAX_DECODED_HARD_CAP))
}

/// Brotli 解码：成功返回明文（可为空），失败/超限/
/// 尾随垃圾返回 None。
pub fn decode_brotli(input: &[u8], max_decoded: usize) -> Option<Vec<u8>> {
    let max = effective_max(max_decoded)?;
    if input.is_empty() {
        return None;
    }
    // WBITS 预校验：拒绝 large-window 标记与 >24 的
    // 窗口（后者标准流不可能出现，属防御性检查）。
    match brotli_window_bits(input) {
        Some(bits) if bits <= 24 => {}
        _ => return None,
    }
    let mut reader = brotli_decompressor::Decompressor::new(input, 8192);
    let mut out = Vec::new();
    reader
        .by_ref()
        .take(max as u64 + 1)
        .read_to_end(&mut out)
        .ok()?;
    if out.len() > max {
        return None;
    }
    // 必须恰好消费全部输入：多余字节（尾随垃圾或
    // 第二个 brotli 流）时再读应报错/EOF 之外，
    // 一律拒绝，避免把拼接流当单流误解。
    let mut extra = [0u8; 1];
    match reader.read(&mut extra) {
        Ok(0) => Some(out),
        _ => None,
    }
}

/// 解析 brotli WBITS（RFC 7932 §9.1，LSB-first
/// 位序；逻辑与 brotli-decompressor 的
/// DecodeWindowBits 一致）。large-window 标记或
/// 输入不足返回 None。
fn brotli_window_bits(input: &[u8]) -> Option<u32> {
    let mut bit_pos = 0usize;
    let mut take = |count: usize| -> Option<u32> {
        let mut value = 0u32;
        for i in 0..count {
            let byte = *input.get(bit_pos / 8)?;
            let bit = (byte >> (bit_pos % 8)) & 1;
            value |= (bit as u32) << i;
            bit_pos += 1;
        }
        Some(value)
    };
    if take(1)? == 0 {
        return Some(16);
    }
    let n = take(3)?;
    if n != 0 {
        return Some(17 + n);
    }
    let n = take(3)?;
    if n == 1 {
        // large-window 扩展标记：拒绝。
        return None;
    }
    if n != 0 {
        return Some(8 + n);
    }
    Some(17)
}

/// zstd 解码：逐帧解码（普通帧 + skippable frame），
/// 成功返回明文（可为空），失败/超限/尾随垃圾/
/// 窗口超限/带字典返回 None。
pub fn decode_zstd(input: &[u8], max_decoded: usize) -> Option<Vec<u8>> {
    let max = effective_max(max_decoded)?;
    if input.is_empty() {
        return None;
    }
    let mut rest = input;
    let mut out: Vec<u8> = Vec::new();
    while !rest.is_empty() {
        if let Some(skip_len) = skippable_frame_len(rest) {
            // skippable frame：8 字节头 + skip_len 字节
            // 内容，长度必须落在剩余输入内。
            let total = 8usize.checked_add(skip_len)?;
            if total > rest.len() {
                return None;
            }
            rest = &rest[total..];
            continue;
        }
        let budget = max - out.len();
        // 帧头预校验（窗口/content size/字典），
        // 在 ruzstd 按窗口分配缓冲之前拦下。
        let header = zstd_frame_header(rest)?;
        if header.window_size > MAX_ZSTD_WINDOW {
            return None;
        }
        if let Some(content_size) = header.content_size {
            if content_size > budget as u64 {
                return None;
            }
        }
        let mut source: &[u8] = rest;
        let mut decoder =
            ruzstd::decoding::StreamingDecoder::new(&mut source).ok()?;
        let before = out.len();
        decoder
            .by_ref()
            .take(budget as u64 + 1)
            .read_to_end(&mut out)
            .ok()?;
        if out.len() - before > budget {
            return None;
        }
        // 帧头声明了 content size 时实际解出长度必须
        // 一致（ruzstd 不校验此项；不一致说明帧损坏/
        // 拼接错位，拒绝而非交付部分明文）。
        if let Some(content_size) = header.content_size {
            if (out.len() - before) as u64 != content_size {
                return None;
            }
        }
        // StreamingDecoder 恰好消费一帧字节，source
        // 指向下一帧；无进展说明帧异常，拒绝防死循环。
        if source.len() >= rest.len() {
            return None;
        }
        rest = source;
    }
    Some(out)
}

/// skippable frame 的内容长度（magic
/// 0x184D2A50–0x184D2A5F，小端），非 skippable
/// 或头不完整返回 None。
fn skippable_frame_len(input: &[u8]) -> Option<usize> {
    if input.len() < 8 {
        return None;
    }
    let magic = u32::from_le_bytes(input[0..4].try_into().ok()?);
    if !(0x184D_2A50..=0x184D_2A5F).contains(&magic) {
        return None;
    }
    let len = u32::from_le_bytes(input[4..8].try_into().ok()?);
    Some(len as usize)
}

struct ZstdFrameHeader {
    window_size: u64,
    content_size: Option<u64>,
}

/// 解析 zstd 帧头（RFC 8878 §3.1.1）：只取窗口与
/// content size 做预校验，块数据仍由 ruzstd 解。
/// magic 不对/保留位非零/带 dictionary ID/头截断
/// 返回 None。
fn zstd_frame_header(input: &[u8]) -> Option<ZstdFrameHeader> {
    if input.len() < 5 {
        return None;
    }
    let magic = u32::from_le_bytes(input[0..4].try_into().ok()?);
    if magic != 0xFD2F_B528 {
        return None;
    }
    let descriptor = input[4];
    if descriptor & 0x08 != 0 {
        return None; // 保留位必须为 0
    }
    let fcs_flag = descriptor >> 6;
    let single_segment = descriptor & 0x20 != 0;
    let dict_id_flag = descriptor & 0x03;
    let mut offset = 5usize;
    let mut window_size: u64 = 0;
    if !single_segment {
        let window_descriptor = *input.get(offset)?;
        offset += 1;
        let exponent = (window_descriptor >> 3) as u32;
        let mantissa = (window_descriptor & 0x07) as u64;
        let window_log = 10 + exponent;
        let window_base = 1u64 << window_log;
        window_size = window_base + (window_base / 8) * mantissa;
    }
    let dict_id_size = [0usize, 1, 2, 4][dict_id_flag as usize];
    if dict_id_size > 0 {
        let dict_id = input.get(offset..offset + dict_id_size)?;
        if dict_id.iter().any(|&b| b != 0) {
            return None; // 需要字典，本实现无字典可用
        }
        offset += dict_id_size;
    }
    let fcs_size = match fcs_flag {
        0 => {
            if single_segment {
                1
            } else {
                0
            }
        }
        1 => 2,
        2 => 4,
        _ => 8,
    };
    let content_size = if fcs_size > 0 {
        let bytes = input.get(offset..offset + fcs_size)?;
        let mut value: u64 = 0;
        for (i, &b) in bytes.iter().enumerate() {
            value |= (b as u64) << (8 * i);
        }
        if fcs_size == 2 {
            value += 256;
        }
        Some(value)
    } else {
        None
    };
    if single_segment {
        // single segment 时窗口即 content size
        // （FCS 字段此时必存在）。
        window_size = content_size?;
    }
    Some(ZstdFrameHeader {
        window_size,
        content_size,
    })
}

/// 编码输出有效上限：调用方上限再钳到输入 + 输入/8
/// + 64KiB 硬顶（压缩膨胀超过此界不如 identity）。
/// max_encoded 为 0 或输入超 MAX_ENCODE_INPUT 返回 None。
fn effective_encode_max(input_len: usize, max_encoded: usize) -> Option<usize> {
    if max_encoded == 0 || input_len > MAX_ENCODE_INPUT {
        return None;
    }
    let hard = input_len + input_len / 8 + 64 * 1024;
    Some(max_encoded.min(hard))
}

/// 有界输出 writer：写入将超 cap 时置 overflow 并报错，
/// 编码器据此停下（br 的 into_inner 吞错误，靠
/// overflow 标记判定失败）。
struct CappedWriter {
    buf: Vec<u8>,
    cap: usize,
    overflow: bool,
}

impl Write for CappedWriter {
    fn write(&mut self, data: &[u8]) -> std::io::Result<usize> {
        if data.len() > self.cap.saturating_sub(self.buf.len()) {
            self.overflow = true;
            return Err(std::io::Error::new(
                std::io::ErrorKind::WriteZero,
                "encoded output exceeds cap",
            ));
        }
        self.buf.extend_from_slice(data);
        Ok(data.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

/// Brotli 编码：成功返回压缩字节（空输入返回空流
/// 标记），输入/输出超限或编码失败返回 None
/// （调用方回退 identity 并剥 Content-Encoding）。
pub fn encode_brotli(input: &[u8], max_encoded: usize) -> Option<Vec<u8>> {
    let cap = effective_encode_max(input.len(), max_encoded)?;
    let reserve = cap.min(input.len() / 2 + 1024);
    let writer = CappedWriter {
        buf: Vec::with_capacity(reserve),
        cap,
        overflow: false,
    };
    // buffer_size 为编码器输出缓冲（32KiB）；窗口
    // lgwin 21 的环形缓冲与哈希表由编码器内部分配，
    // 量级数 MiB 内，输入 cap 已封顶总占用。
    let mut encoder = brotli::CompressorWriter::new(
        writer,
        32 * 1024,
        BROTLI_QUALITY,
        BROTLI_LGWIN,
    );
    encoder.write_all(input).ok()?;
    let writer = encoder.into_inner();
    if writer.overflow || writer.buf.len() > cap {
        return None;
    }
    Some(writer.buf)
}

/// zstd 编码（ruzstd Fastest，窗口 128KiB）：成功
/// 返回单帧压缩字节，输入/输出超限返回 None。
/// ruzstd 的 compress 对写错误 unwrap，故不用有界
/// writer 拦（会 panic，虽被 FFI catch_unwind 兜住
/// 也不优雅）；其输出由块结构封顶（每 128KiB 块
/// 压缩后不小于 raw 时存 raw），总长 ≤ 输入 +
/// 帧/块头，产出后按 cap 校验即可，内存有界。
pub fn encode_zstd(input: &[u8], max_encoded: usize) -> Option<Vec<u8>> {
    let cap = effective_encode_max(input.len(), max_encoded)?;
    let out = ruzstd::encoding::compress_to_vec(
        input,
        ruzstd::encoding::CompressionLevel::Fastest,
    );
    if out.len() > cap {
        return None;
    }
    Some(out)
}

/// C FFI：Swift 侧 Core/HTTPContentCoding.swift 以
/// @_silgen_name 直接声明（与 sc_proto_* 同模式，
/// 不依赖 bridging header）。符号随静态库无条件
/// 编入（见 rust/ffi），Swift 侧以编译期标记
/// TUN2SOCKS_ENABLED/RUST_PROTOCOLS_ENABLED 任一
/// 开启才声明调用——主 App 不链接静态库，标记
/// 关闭时保持透传。
pub mod ffi {
    use std::panic::{catch_unwind, AssertUnwindSafe};

    /// coding 取值：1=br，2=zstd。
    pub const ORBIT_CODING_BROTLI: i32 = 1;
    pub const ORBIT_CODING_ZSTD: i32 = 2;

    #[repr(C)]
    pub struct OrbitCodingBuffer {
        pub ptr: *mut u8,
        pub len: usize,
        pub cap: usize,
    }

    impl OrbitCodingBuffer {
        fn empty() -> Self {
            OrbitCodingBuffer {
                ptr: std::ptr::null_mut(),
                len: 0,
                cap: 0,
            }
        }
        fn from_vec(mut v: Vec<u8>) -> Self {
            if v.is_empty() {
                return Self::empty();
            }
            let buf = OrbitCodingBuffer {
                ptr: v.as_mut_ptr(),
                len: v.len(),
                cap: v.capacity(),
            };
            std::mem::forget(v);
            buf
        }
    }

    /// 解码 br/zstd body。*ok=1 成功（返回明文，
    /// 可能为空）；*ok=0 失败/不支持/超限（返回
    /// 空 buffer，调用方透传原始 body）。成功返回
    /// 的 buffer 须用 orbit_coding_buffer_free 释放。
    /// max_decoded 为输出上限（内部再钳 64MiB）。
    #[no_mangle]
    pub extern "C" fn orbit_coding_decode(
        coding: i32,
        data: *const u8,
        len: usize,
        max_decoded: usize,
        ok: *mut i32,
    ) -> OrbitCodingBuffer {
        let result = catch_unwind(AssertUnwindSafe(|| {
            if ok.is_null() || data.is_null() || len == 0 {
                return None;
            }
            // SAFETY: 调用方（Swift）保证 data/len
            // 指向有效字节且调用期间不释放。
            let input = unsafe { std::slice::from_raw_parts(data, len) };
            match coding {
                ORBIT_CODING_BROTLI => {
                    super::decode_brotli(input, max_decoded)
                }
                ORBIT_CODING_ZSTD => {
                    super::decode_zstd(input, max_decoded)
                }
                _ => None,
            }
        }));
        let decoded = match result {
            Ok(v) => v,
            Err(_) => None,
        };
        if !ok.is_null() {
            // SAFETY: 调用方保证 ok 指向可写 i32。
            unsafe {
                *ok = if decoded.is_some() { 1 } else { 0 };
            }
        }
        match decoded {
            Some(v) => OrbitCodingBuffer::from_vec(v),
            None => OrbitCodingBuffer::empty(),
        }
    }

    /// 按原编码重新压缩改写后的 body。*ok=1 成功
    /// （返回压缩字节）；*ok=0 失败/输入超 4MiB/
    /// 输出超 max_encoded（返回空 buffer，调用方
    /// 回退 identity 并剥 Content-Encoding）。成功
    /// buffer 须用 orbit_coding_buffer_free 释放。
    /// 空输入（len=0，data 可为空）编码为空流。
    #[no_mangle]
    pub extern "C" fn orbit_coding_encode(
        coding: i32,
        data: *const u8,
        len: usize,
        max_encoded: usize,
        ok: *mut i32,
    ) -> OrbitCodingBuffer {
        let result = catch_unwind(AssertUnwindSafe(|| {
            if ok.is_null() || (data.is_null() && len > 0) {
                return None;
            }
            // SAFETY: 调用方（Swift）保证 data/len
            // 指向有效字节且调用期间不释放；len=0
            // 时不解引用 data。
            let input: &[u8] = if len == 0 {
                &[]
            } else {
                unsafe { std::slice::from_raw_parts(data, len) }
            };
            match coding {
                ORBIT_CODING_BROTLI => {
                    super::encode_brotli(input, max_encoded)
                }
                ORBIT_CODING_ZSTD => {
                    super::encode_zstd(input, max_encoded)
                }
                _ => None,
            }
        }));
        let encoded = match result {
            Ok(v) => v,
            Err(_) => None,
        };
        if !ok.is_null() {
            // SAFETY: 调用方保证 ok 指向可写 i32。
            unsafe {
                *ok = if encoded.is_some() { 1 } else { 0 };
            }
        }
        match encoded {
            Some(v) => OrbitCodingBuffer::from_vec(v),
            None => OrbitCodingBuffer::empty(),
        }
    }

    /// 释放 orbit_coding_decode/encode 返回的 buffer。
    #[no_mangle]
    pub extern "C" fn orbit_coding_buffer_free(buf: OrbitCodingBuffer) {
        let _ = catch_unwind(AssertUnwindSafe(|| {
            if !buf.ptr.is_null() && buf.cap > 0 {
                // SAFETY: ptr/len/cap 来自 from_vec 的
                // Vec::forget，恰好重建并 drop 一次。
                unsafe {
                    drop(Vec::from_raw_parts(buf.ptr, buf.len, buf.cap));
                }
            }
        }));
    }
}

#[cfg(test)]
mod tests {
    use super::ffi::*;
    use super::*;

    fn unhex(s: &str) -> Vec<u8> {
        (0..s.len())
            .step_by(2)
            .map(|i| u8::from_str_radix(&s[i..i + 2], 16).unwrap())
            .collect()
    }

    // 明文 "hello orbit content-coding " × 100（2700 字节）。
    // 向量由 Node zlib（brotli quality 11/lgwin 22、
    // zstd 带 checksum）与 zstd CLI 生成，见各常量注释。
    fn plain() -> Vec<u8> {
        "hello orbit content-coding ".repeat(100).into_bytes()
    }
    const BR: &str = "1b8b0af88d54b5bf1e7b93a3932d62693d8826ae1ca65500e69b73b093f58630f315010000";
    // Node zstd（single segment + checksum）。
    const ZST: &str = "28b52ffd648c091d0100d868656c6c6f206f7262697420636f6e74656e742d636f64696e67200100bbc9fd39062875a7f6";
    // zstd CLI stdin 流式（窗口描述符、无 FCS、带 checksum）。
    const ZST_STREAM: &str = "28b52ffd04581d0100d868656c6c6f206f7262697420636f6e74656e742d636f64696e67200100bbc9fd39062875a7f6";
    const BR_EMPTY: &str = "3b";
    const ZST_EMPTY: &str = "28b52ffd2000010000";
    // 4MiB 全零压缩（解压炸弹样本）。
    const BR_ZEROS_4M: &str = "9bffff3f002400e2b14072ef7f00";
    const ZST_ZEROS_4M: &str = "28b52ffd8058000040005400001000000100fbff39c00202001000020010000200100002001000020010000200100002001000020010000200100002001000020010000200100002001000020010000200100002001000020010000200100002001000020010000200100002001000020010000200100002001000020010000200100002001000020010000200100003001000";
    // "hello window test " × 100（1800 字节），lgwin 24。
    const BR_LGWIN24: &str =
        "1f0707f88dd44e77f3a7ea3234b6390dc2f646a75a71ad4288876413619d07";

    #[test]
    fn brotli_round_trip_vectors() {
        assert_eq!(decode_brotli(&unhex(BR), 1 << 20), Some(plain()));
        assert_eq!(decode_brotli(&unhex(BR_EMPTY), 16), Some(vec![]));
        let small = "hello window test ".repeat(100).into_bytes();
        assert_eq!(decode_brotli(&unhex(BR_LGWIN24), 1 << 20), Some(small));
        // 恰好等于上限可解；少一字节拒绝。
        assert_eq!(
            decode_brotli(&unhex(BR), plain().len()),
            Some(plain())
        );
        assert_eq!(decode_brotli(&unhex(BR), plain().len() - 1), None);
        // 调用方给 usize::MAX 也被硬顶钳住不溢出。
        assert_eq!(decode_brotli(&unhex(BR), usize::MAX), Some(plain()));
    }

    #[test]
    fn zstd_round_trip_vectors() {
        assert_eq!(decode_zstd(&unhex(ZST), 1 << 20), Some(plain()));
        assert_eq!(
            decode_zstd(&unhex(ZST_STREAM), 1 << 20),
            Some(plain())
        );
        assert_eq!(decode_zstd(&unhex(ZST_EMPTY), 16), Some(vec![]));
        assert_eq!(decode_zstd(&unhex(ZST), plain().len()), Some(plain()));
        assert_eq!(decode_zstd(&unhex(ZST), plain().len() - 1), None);
        assert_eq!(decode_zstd(&unhex(ZST), usize::MAX), Some(plain()));
    }

    #[test]
    fn zstd_multi_frame_and_skippable() {
        let frame = unhex(ZST);
        let mut two = frame.clone();
        two.extend_from_slice(&frame);
        let mut expected = plain();
        expected.extend_from_slice(&plain());
        assert_eq!(decode_zstd(&two, 1 << 20), Some(expected));
        // 多帧总输出同样受上限约束。
        assert_eq!(decode_zstd(&two, plain().len()), None);

        let mut with_skip = Vec::new();
        with_skip.extend_from_slice(&0x184D_2A50u32.to_le_bytes());
        with_skip.extend_from_slice(&4u32.to_le_bytes());
        with_skip.extend_from_slice(b"skip");
        with_skip.extend_from_slice(&frame);
        assert_eq!(decode_zstd(&with_skip, 1 << 20), Some(plain()));
        // 只有 skippable frame：明文为空。
        assert_eq!(decode_zstd(&with_skip[..12], 16), Some(vec![]));
        // skippable 长度越界拒绝。
        let mut bad_skip = with_skip[..12].to_vec();
        bad_skip[4] = 0xFF;
        assert_eq!(decode_zstd(&bad_skip, 16), None);
    }

    #[test]
    fn corrupt_truncated_trailing_rejected() {
        let br = unhex(BR);
        let zst = unhex(ZST);
        assert_eq!(decode_brotli(b"not brotli at all.....", 1 << 20), None);
        assert_eq!(decode_zstd(b"not zstd at all.......", 1 << 20), None);
        assert_eq!(decode_brotli(&br[..br.len() - 3], 1 << 20), None);
        assert_eq!(decode_zstd(&zst[..zst.len() - 3], 1 << 20), None);
        let mut br_tail = br.clone();
        br_tail.extend_from_slice(b"GARBAGE");
        assert_eq!(decode_brotli(&br_tail, 1 << 20), None);
        // brotli 拼接流不按单流误解。
        let mut br_two = br.clone();
        br_two.extend_from_slice(&br);
        assert_eq!(decode_brotli(&br_two, 1 << 20), None);
        let mut zst_tail = zst.clone();
        zst_tail.extend_from_slice(b"GARBAGE");
        assert_eq!(decode_zstd(&zst_tail, 1 << 20), None);
        assert_eq!(decode_brotli(&[], 16), None);
        assert_eq!(decode_zstd(&[], 16), None);
        assert_eq!(decode_brotli(&br, 0), None);
        assert_eq!(decode_zstd(&zst, 0), None);
        // 交叉喂错格式拒绝。
        assert_eq!(decode_brotli(&zst, 1 << 20), None);
        assert_eq!(decode_zstd(&br, 1 << 20), None);
    }

    #[test]
    fn decompression_bomb_capped() {
        let cap = 1 << 20;
        assert_eq!(decode_brotli(&unhex(BR_ZEROS_4M), cap), None);
        assert_eq!(decode_zstd(&unhex(ZST_ZEROS_4M), cap), None);
        // 上限足够时完整解出 4MiB 全零。
        let zeros_len = 4 * 1024 * 1024;
        for decoded in [
            decode_brotli(&unhex(BR_ZEROS_4M), zeros_len),
            decode_zstd(&unhex(ZST_ZEROS_4M), zeros_len),
        ] {
            let decoded = decoded.expect("上限足够应解出");
            assert_eq!(decoded.len(), zeros_len);
            assert!(decoded.iter().all(|&b| b == 0));
        }
    }

    #[test]
    fn zstd_window_limit_prechecked() {
        // 以流式帧为底改窗口描述符：去掉 checksum
        // 标志并截掉尾部 4 字节 checksum，块数据不变。
        let base = unhex(ZST_STREAM);
        let mut frame = base[..base.len() - 4].to_vec();
        frame[4] = 0x00; // descriptor：无 FCS/非 single/无 checksum
        // 窗口 8MiB（windowLog 23：exponent 13）可解。
        frame[5] = 13 << 3;
        assert_eq!(decode_zstd(&frame, 1 << 20), Some(plain()));
        // 窗口 16MiB（exponent 14）超 RFC 9659 上限拒绝，
        // 不等 ruzstd 按窗口分配。
        frame[5] = 14 << 3;
        assert_eq!(decode_zstd(&frame, 1 << 20), None);
        // 窗口描述符全 1（约 2^41）同样拒绝。
        frame[5] = 0xFF;
        assert_eq!(decode_zstd(&frame, 1 << 20), None);
    }

    #[test]
    fn zstd_dictionary_frame_rejected() {
        // single-segment 帧插入非零 dictionary ID。
        let zst = unhex(ZST);
        let mut frame = vec![];
        frame.extend_from_slice(&zst[..4]);
        frame.push(zst[4] | 0x01); // dict_id_flag = 1
        frame.push(0x07); // dictionary ID
        frame.extend_from_slice(&zst[5..]);
        assert_eq!(decode_zstd(&frame, 1 << 20), None);
    }

    #[test]
    fn zstd_content_size_mismatch_rejected() {
        // ZST 为 single segment，FCS（2 字节，值+256）
        // 在偏移 5：改小 1 字节后与实际解出不一致。
        let mut frame = unhex(ZST);
        frame[5] -= 1;
        assert_eq!(decode_zstd(&frame, 1 << 20), None);
    }

    #[test]
    fn brotli_large_window_rejected() {
        // WBITS large-window 标记（首字节 0x11 起）。
        assert_eq!(brotli_window_bits(&[0x11, 0x00]), None);
        assert_eq!(decode_brotli(&[0x11, 0x00, 0x00, 0x00], 1 << 20), None);
        // 常规向量 WBITS=22，lgwin24 向量为 24。
        assert_eq!(brotli_window_bits(&unhex(BR)), Some(22));
        assert_eq!(brotli_window_bits(&unhex(BR_LGWIN24)), Some(24));
    }

    #[test]
    fn ffi_decode_and_free() {
        for (coding, hex) in [(ORBIT_CODING_BROTLI, BR), (ORBIT_CODING_ZSTD, ZST)] {
            let input = unhex(hex);
            let mut ok: i32 = -1;
            let buf = orbit_coding_decode(
                coding,
                input.as_ptr(),
                input.len(),
                1 << 20,
                &mut ok,
            );
            assert_eq!(ok, 1);
            let out =
                unsafe { std::slice::from_raw_parts(buf.ptr, buf.len) };
            assert_eq!(out, plain().as_slice());
            orbit_coding_buffer_free(buf);
        }
        // 未知 coding / 空输入 / 超限：ok=0、空 buffer。
        let input = unhex(BR);
        for (coding, len, max) in [
            (99, input.len(), 1 << 20),
            (ORBIT_CODING_BROTLI, 0, 1 << 20),
            (ORBIT_CODING_BROTLI, input.len(), 16),
        ] {
            let mut ok: i32 = -1;
            let buf = orbit_coding_decode(
                coding,
                input.as_ptr(),
                len,
                max,
                &mut ok,
            );
            assert_eq!(ok, 0);
            assert!(buf.ptr.is_null() && buf.len == 0);
            orbit_coding_buffer_free(buf);
        }
        // 空明文成功：ok=1、len=0。
        let input = unhex(ZST_EMPTY);
        let mut ok: i32 = -1;
        let buf = orbit_coding_decode(
            ORBIT_CODING_ZSTD,
            input.as_ptr(),
            input.len(),
            16,
            &mut ok,
        );
        assert_eq!(ok, 1);
        assert_eq!(buf.len, 0);
        orbit_coding_buffer_free(buf);
    }
    fn pseudo_random(len: usize) -> Vec<u8> {
        // xorshift64：确定性不可压缩样本（无外部依赖）。
        let mut state: u64 = 0x9E37_79B9_7F4A_7C15;
        (0..len)
            .map(|_| {
                state ^= state << 13;
                state ^= state >> 7;
                state ^= state << 17;
                (state >> 32) as u8
            })
            .collect()
    }

    fn encode_cap(input: &[u8]) -> usize {
        // 与 Swift 侧同口径：明文 +1/16 +4KiB。
        input.len() + input.len() / 16 + 4096
    }

    #[test]
    fn encode_round_trip_both_codings() {
        let cases: Vec<Vec<u8>> = vec![
            vec![],
            vec![0xAB],
            b"hello orbit".to_vec(),
            plain(),
            // 跨 zstd 128KiB 块 / br metablock 的多块样本。
            "orbit mitm rewrite ".repeat(20_000).into_bytes(),
            vec![0u8; 300_000],
            pseudo_random(100_000),
        ];
        for input in &cases {
            let cap = encode_cap(input);
            let br = encode_brotli(input, cap)
                .expect("br 编码应成功");
            assert!(br.len() <= cap);
            assert_eq!(
                decode_brotli(&br, MAX_ENCODE_INPUT),
                Some(input.clone()),
                "br 往返不一致 len={}",
                input.len()
            );
            // lgwin 21：窗口位不超过 21（小输入编码器
            // 可能自动收缩窗口，只断言上限）。
            assert!(brotli_window_bits(&br).unwrap() <= 21);
            let zst = encode_zstd(input, cap)
                .expect("zstd 编码应成功");
            assert!(zst.len() <= cap);
            assert_eq!(
                decode_zstd(&zst, MAX_ENCODE_INPUT),
                Some(input.clone()),
                "zstd 往返不一致 len={}",
                input.len()
            );
            // 帧头窗口 ≤128KiB（Fastest 匹配器窗口），
            // 远低于 RFC 9659 上限。
            let header = zstd_frame_header(&zst).unwrap();
            assert!(header.window_size <= 128 * 1024);
        }
        // 可压缩样本确实压小（非 stored 冒充）。
        let text = plain();
        assert!(encode_brotli(&text, encode_cap(&text)).unwrap().len()
            < text.len() / 4);
        assert!(encode_zstd(&text, encode_cap(&text)).unwrap().len()
            < text.len() / 4);
    }

    #[test]
    fn encode_caps_and_fallback() {
        let input = pseudo_random(64 * 1024);
        // 输出 cap 过小（不可压缩数据压不进一半）：
        // 两编码都判失败，调用方回退 identity。
        assert_eq!(encode_brotli(&input, input.len() / 2), None);
        assert_eq!(encode_zstd(&input, input.len() / 2), None);
        // max_encoded=0 失败；调用方给 usize::MAX 也被
        // 硬顶钳住不溢出且能编码。
        assert_eq!(encode_brotli(&input, 0), None);
        assert_eq!(encode_zstd(&input, 0), None);
        assert!(encode_brotli(&input, usize::MAX).is_some());
        assert!(encode_zstd(&input, usize::MAX).is_some());
        // 输入超 4MiB 硬上限：不编码（回退 identity）。
        let big = vec![b'x'; MAX_ENCODE_INPUT + 1];
        assert_eq!(encode_brotli(&big, usize::MAX), None);
        assert_eq!(encode_zstd(&big, usize::MAX), None);
        // 恰好 4MiB 可压缩输入可编码并往返。
        let at_cap = vec![b'x'; MAX_ENCODE_INPUT];
        let cap = encode_cap(&at_cap);
        for encoded in [
            encode_brotli(&at_cap, cap),
            encode_zstd(&at_cap, cap),
        ] {
            let encoded = encoded.expect("4MiB 应可编码");
            assert!(encoded.len() < 64 * 1024);
        }
    }

    #[test]
    fn ffi_encode_and_free() {
        let input = plain();
        for coding in [ORBIT_CODING_BROTLI, ORBIT_CODING_ZSTD] {
            let mut ok: i32 = -1;
            let buf = orbit_coding_encode(
                coding,
                input.as_ptr(),
                input.len(),
                encode_cap(&input),
                &mut ok,
            );
            assert_eq!(ok, 1);
            let encoded =
                unsafe { std::slice::from_raw_parts(buf.ptr, buf.len) }
                    .to_vec();
            orbit_coding_buffer_free(buf);
            let decoded = if coding == ORBIT_CODING_BROTLI {
                decode_brotli(&encoded, 1 << 20)
            } else {
                decode_zstd(&encoded, 1 << 20)
            };
            assert_eq!(decoded, Some(input.clone()));
        }
        // 未知 coding / cap 过小：ok=0、空 buffer。
        for (coding, cap) in [(99, 1 << 20), (ORBIT_CODING_BROTLI, 8)] {
            let mut ok: i32 = -1;
            let buf = orbit_coding_encode(
                coding,
                input.as_ptr(),
                input.len(),
                cap,
                &mut ok,
            );
            assert_eq!(ok, 0);
            assert!(buf.ptr.is_null() && buf.len == 0);
            orbit_coding_buffer_free(buf);
        }
        // 空输入（data 为空指针）：编码为空流，解回空。
        let mut ok: i32 = -1;
        let buf = orbit_coding_encode(
            ORBIT_CODING_ZSTD,
            std::ptr::null(),
            0,
            4096,
            &mut ok,
        );
        assert_eq!(ok, 1);
        assert!(buf.len > 0);
        orbit_coding_buffer_free(buf);
    }

}
