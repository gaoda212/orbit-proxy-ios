//! C FFI 边界。接口契约见 include/tun2socks.h（线程模型、内存所有权、
//! 回调重入限制都在头文件注释里，Swift 桥接层按该契约实现）。
//!
//! 所有入口用 catch_unwind 兜底：panic 不穿越 C ABI，改为返回错误码
//! （-100）。收到 -100 后宿主应销毁并重建内核，状态可能已不一致。

use std::ffi::c_void;
use std::panic::{catch_unwind, AssertUnwindSafe};

use smoltcp::wire::IpAddress;

use crate::kernel::{CloseReason, Event, InputResult, Kernel, KernelConfig};

pub type OnPacketFn =
    Option<extern "C" fn(ctx: *mut c_void, packet: *const u8, len: usize, ip_version: i32)>;
pub type OnNewConnectionFn = Option<
    extern "C" fn(
        ctx: *mut c_void,
        id: u64,
        dst_addr: *const u8,
        dst_len: usize,
        dst_port: u16,
        src_addr: *const u8,
        src_len: usize,
        src_port: u16,
    ),
>;
pub type OnDataFn = Option<extern "C" fn(ctx: *mut c_void, id: u64, data: *const u8, len: usize)>;
pub type OnReadClosedFn = Option<extern "C" fn(ctx: *mut c_void, id: u64)>;
pub type OnWritableFn = Option<extern "C" fn(ctx: *mut c_void, id: u64)>;
pub type OnClosedFn = Option<extern "C" fn(ctx: *mut c_void, id: u64, reason: i32)>;

/// 批量回包中的一包（与头文件 tun2socks_packet_ref 布局一致）。
/// ptr 仅在回调期间有效，宿主需要保留时自行拷贝。
#[repr(C)]
pub struct Tun2SocksPacketRef {
    pub ptr: *const u8,
    pub len: usize,
    pub ip_version: i32,
    pub reserved: i32,
}

pub type OnPacketBatchFn = Option<
    extern "C" fn(ctx: *mut c_void, packets: *const Tun2SocksPacketRef, count: usize),
>;

const ERR_PANIC: i32 = -100;
const ERR_BAD_ARG: i32 = -1;

/// ctx 指针只在回调时原样传回，内核不解引用、不持有所有权；
/// 宿主须保证 ctx 指向的对象活到 tun2socks_destroy 之后。
struct CallbackCtx(*mut c_void);
// SAFETY: 内核本身只在宿主串行队列上使用，ctx 的线程安全性由宿主保证。
unsafe impl Send for CallbackCtx {}

fn addr_bytes(addr: IpAddress) -> ([u8; 16], usize) {
    let mut buf = [0u8; 16];
    match addr {
        IpAddress::Ipv4(a) => {
            buf[..4].copy_from_slice(&a.octets());
            (buf, 4)
        }
        IpAddress::Ipv6(a) => {
            buf.copy_from_slice(&a.octets());
            (buf, 16)
        }
    }
}

fn random_seed() -> u64 {
    use std::time::{SystemTime, UNIX_EPOCH};
    let nanos = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_nanos() as u64)
        .unwrap_or(0);
    // 混入 pid 与地址，避免同秒重启时 ISN 序列重复。
    nanos ^ ((std::process::id() as u64) << 32) ^ (random_seed as *const () as usize as u64)
}

/// 创建内核。on_packet / on_new_connection / on_data 不可为 NULL，
/// 其余回调可为 NULL。失败返回 NULL。mtu 须与 TUN 设置一致。
#[no_mangle]
pub extern "C" fn tun2socks_create(
    ctx: *mut c_void,
    mtu: u32,
    on_packet: OnPacketFn,
    on_new_connection: OnNewConnectionFn,
    on_data: OnDataFn,
    on_read_closed: OnReadClosedFn,
    on_writable: OnWritableFn,
    on_closed: OnClosedFn,
) -> *mut Kernel {
    let (Some(on_packet), Some(on_new_connection), Some(on_data)) =
        (on_packet, on_new_connection, on_data)
    else {
        return std::ptr::null_mut();
    };
    let result = catch_unwind(|| {
        let ctx_packet = CallbackCtx(ctx);
        let ctx_event = CallbackCtx(ctx);
        let config = KernelConfig {
            mtu: mtu as usize,
            random_seed: random_seed(),
            ..KernelConfig::default()
        };
        let kernel = Kernel::new(
            config,
            Box::new(move |event: Event| {
                let ctx = ctx_event.0;
                match event {
                    Event::NewConnection {
                        id,
                        dst_addr,
                        dst_port,
                        src_addr,
                        src_port,
                    } => {
                        let (dst, dst_len) = addr_bytes(dst_addr);
                        let (src, src_len) = addr_bytes(src_addr);
                        on_new_connection(
                            ctx,
                            id,
                            dst.as_ptr(),
                            dst_len,
                            dst_port,
                            src.as_ptr(),
                            src_len,
                            src_port,
                        );
                    }
                    Event::Data { id, data } => {
                        on_data(ctx, id, data.as_ptr(), data.len());
                    }
                    Event::ReadClosed { id } => {
                        if let Some(f) = on_read_closed {
                            f(ctx, id);
                        }
                    }
                    Event::Writable { id } => {
                        if let Some(f) = on_writable {
                            f(ctx, id);
                        }
                    }
                    Event::Closed { id, reason } => {
                        if let Some(f) = on_closed {
                            let code = match reason {
                                CloseReason::Normal => 0,
                                CloseReason::Reset => 1,
                                CloseReason::Aborted => 2,
                            };
                            f(ctx, id, code);
                        }
                    }
                }
            }),
            Box::new(move |packet: &[u8], ip_version: u8| {
                on_packet(
                    ctx_packet.0,
                    packet.as_ptr(),
                    packet.len(),
                    ip_version as i32,
                );
            }),
        );
        Box::into_raw(Box::new(kernel))
    });
    result.unwrap_or(std::ptr::null_mut())
}

/// 销毁内核。之后不得再调用任何函数；进行中的连接直接消失，
/// 不发 RST（宿主应在 stopTunnel 时先停包泵再销毁）。
#[no_mangle]
pub extern "C" fn tun2socks_destroy(kernel: *mut Kernel) {
    if kernel.is_null() {
        return;
    }
    let _ = catch_unwind(AssertUnwindSafe(|| unsafe {
        drop(Box::from_raw(kernel));
    }));
}

/// 喂入一个 TUN IP 包（仅 TCP）。
/// 返回 0=已接受，1=非 TCP，2=格式非法，3=连接数达上限丢弃，
/// -1=参数错误，-100=内部 panic（应销毁重建）。
#[no_mangle]
pub extern "C" fn tun2socks_input_packet(
    kernel: *mut Kernel,
    packet: *const u8,
    len: usize,
    now_ms: i64,
) -> i32 {
    if kernel.is_null() || (packet.is_null() && len > 0) {
        return ERR_BAD_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &mut *kernel };
        let packet = unsafe { std::slice::from_raw_parts(packet, len) };
        match kernel.input_packet(packet, now_ms) {
            InputResult::Accepted => 0,
            InputResult::NotTcp => 1,
            InputResult::Malformed => 2,
            InputResult::DroppedFull => 3,
        }
    }));
    result.unwrap_or(ERR_PANIC)
}

/// 批量喂入 TUN 包：buffer 为多包拼接、lens 为每包长度
/// （count 项）。同分片多包只驱动一次协议栈 poll，语义与
/// 逐包 tun2socks_input_packet 一致（见 Kernel::input_packets）。
/// out_counts（可为 NULL）依次写入 accepted / not_tcp /
/// malformed / dropped_full 计数。返回 0 成功，-1 参数错误
/// （count>256、总字节>1MiB、单包>65535 或指针为空），
/// -100 内部 panic。上限封顶串行队列占用与瞬时内存，
/// 宿主应按 64 包/256KB 分块调用。
#[no_mangle]
pub extern "C" fn tun2socks_input_packets(
    kernel: *mut Kernel,
    buffer: *const u8,
    lens: *const u32,
    count: usize,
    now_ms: i64,
    out_counts: *mut u32,
) -> i32 {
    if kernel.is_null() || count > 256 || (count > 0 && (buffer.is_null() || lens.is_null())) {
        return ERR_BAD_ARG;
    }
    if count == 0 {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let lens = unsafe { std::slice::from_raw_parts(lens, count) };
        let mut total = 0usize;
        for &len in lens {
            if len > 65535 {
                return ERR_BAD_ARG;
            }
            total += len as usize;
            if total > 1024 * 1024 {
                return ERR_BAD_ARG;
            }
        }
        let buffer = unsafe { std::slice::from_raw_parts(buffer, total) };
        // count 已钳在 256 内：栈数组装切片表，免每批
        // 一次 Vec 分配（批量喂包是 TUN 热路径入口）。
        let mut packets: [&[u8]; 256] = [&[]; 256];
        let mut offset = 0usize;
        for (slot, &len) in packets.iter_mut().zip(lens.iter()) {
            let len = len as usize;
            *slot = &buffer[offset..offset + len];
            offset += len;
        }
        let kernel = unsafe { &mut *kernel };
        let counts = kernel.input_packets(&packets[..count], now_ms);
        if !out_counts.is_null() {
            let out = unsafe { std::slice::from_raw_parts_mut(out_counts, 4) };
            out[0] = counts.accepted;
            out[1] = counts.not_tcp;
            out[2] = counts.malformed;
            out[3] = counts.dropped_full;
        }
        0
    }));
    result.unwrap_or(ERR_PANIC)
}

/// 设置批量回包回调：设置后一轮 pump 生成的全部回包经一次
/// 回调交付（packets 数组与其中 ptr 仅在回调期间有效），
/// create 时的 on_packet 不再触发；传 NULL 恢复逐包回调。
/// ctx 须与 create 时一致且活到 destroy 之后。返回 0 成功，
/// -1 参数错误，-100 内部 panic。
#[no_mangle]
pub extern "C" fn tun2socks_set_packet_batch_callback(
    kernel: *mut Kernel,
    ctx: *mut c_void,
    on_packet_batch: OnPacketBatchFn,
) -> i32 {
    if kernel.is_null() {
        return ERR_BAD_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &mut *kernel };
        match on_packet_batch {
            Some(callback) => {
                let ctx = CallbackCtx(ctx);
                // refs 容量随闭包跨轮 pump 复用：此前每轮
                // 回包 collect 一次新分配（下载稳态每批一次）。
                let mut refs: Vec<Tun2SocksPacketRef> = Vec::new();
                kernel.set_packet_batch_callback(Some(Box::new(
                    move |packets: &[(&[u8], u8)]| {
                        refs.clear();
                        refs.reserve(packets.len());
                        refs.extend(packets.iter().map(
                            |(packet, version)| Tun2SocksPacketRef {
                                ptr: packet.as_ptr(),
                                len: packet.len(),
                                ip_version: *version as i32,
                                reserved: 0,
                            },
                        ));
                        callback(ctx.0, refs.as_ptr(), refs.len());
                        // 突发大批后不常驻峰值容量
                        // （2048 项约 48KB，远超稳态批大小）。
                        if refs.capacity() > 2048 {
                            refs = Vec::new();
                        }
                    },
                )));
            }
            None => kernel.set_packet_batch_callback(None),
        }
        0
    }));
    result.unwrap_or(ERR_PANIC)
}

/// 驱动定时器。返回下一次 poll 的建议延迟毫秒数，
/// -1 表示无需定时器，-100 表示内部 panic。
#[no_mangle]
pub extern "C" fn tun2socks_poll(kernel: *mut Kernel, now_ms: i64) -> i64 {
    if kernel.is_null() {
        return ERR_BAD_ARG as i64;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &mut *kernel };
        kernel.poll(now_ms).unwrap_or(-1)
    }));
    result.unwrap_or(ERR_PANIC as i64)
}

/// 回送数据。返回被接受的字节数（>=0，可能小于 len，剩余等
/// on_writable 后重试）；-1=连接不存在/已不可写，-100=内部 panic。
#[no_mangle]
pub extern "C" fn tun2socks_send(
    kernel: *mut Kernel,
    id: u64,
    data: *const u8,
    len: usize,
    now_ms: i64,
) -> i64 {
    if kernel.is_null() || (data.is_null() && len > 0) {
        return ERR_BAD_ARG as i64;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &mut *kernel };
        let data = unsafe { std::slice::from_raw_parts(data, len) };
        kernel.send(id, data, now_ms).map(|n| n as i64).unwrap_or(-1)
    }));
    result.unwrap_or(ERR_PANIC as i64)
}

/// 半关闭写方向（数据发完后 FIN）。返回 0 成功，-1 连接不存在。
#[no_mangle]
pub extern "C" fn tun2socks_close_write(kernel: *mut Kernel, id: u64, now_ms: i64) -> i32 {
    if kernel.is_null() {
        return ERR_BAD_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &mut *kernel };
        if kernel.close_write(id, now_ms) {
            0
        } else {
            ERR_BAD_ARG
        }
    }));
    result.unwrap_or(ERR_PANIC)
}

/// 立即拆除连接并发 RST。返回 0 成功，-1 连接不存在。
#[no_mangle]
pub extern "C" fn tun2socks_abort(kernel: *mut Kernel, id: u64, now_ms: i64) -> i32 {
    if kernel.is_null() {
        return ERR_BAD_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &mut *kernel };
        if kernel.abort(id, now_ms) {
            0
        } else {
            ERR_BAD_ARG
        }
    }));
    result.unwrap_or(ERR_PANIC)
}

/// 背压开关：paused 非 0 时暂停交付该连接的 on_data。
#[no_mangle]
pub extern "C" fn tun2socks_set_read_paused(
    kernel: *mut Kernel,
    id: u64,
    paused: i32,
    now_ms: i64,
) -> i32 {
    if kernel.is_null() {
        return ERR_BAD_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &mut *kernel };
        if kernel.set_read_paused(id, paused != 0, now_ms) {
            0
        } else {
            ERR_BAD_ARG
        }
    }));
    result.unwrap_or(ERR_PANIC)
}

/// 当前活跃连接数（诊断用）。
#[no_mangle]
pub extern "C" fn tun2socks_connection_count(kernel: *const Kernel) -> usize {
    if kernel.is_null() {
        return 0;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &*kernel };
        kernel.connection_count()
    }));
    result.unwrap_or(0)
}

/// 内核运行计数（与头文件 tun2socks_stats 布局一致）。
/// 宿主每分钟采样一次，与 resident memory 一起记录定位内存问题；
/// 采样本身只拷贝 16 个 u64，不进热路径。
#[repr(C)]
#[derive(Default)]
pub struct Tun2SocksStats {
    pub packets_in: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub bytes_out: u64,
    pub data_bytes_to_host: u64,
    pub send_bytes_accepted: u64,
    pub connections_opened: u64,
    pub connections_closed: u64,
    pub peak_connections: u64,
    pub current_connections: u64,
    pub dropped_full: u64,
    pub dropped_malformed: u64,
    pub full_scans: u64,
    pub targeted_scans: u64,
    pub input_batch_calls: u64,
    pub packet_batch_callbacks: u64,
}

/// 读取运行计数快照。返回 0 成功，-1 参数错误，-100 panic。
#[no_mangle]
pub extern "C" fn tun2socks_stats(
    kernel: *const Kernel,
    out: *mut Tun2SocksStats,
) -> i32 {
    if kernel.is_null() || out.is_null() {
        return ERR_BAD_ARG;
    }
    let result = catch_unwind(AssertUnwindSafe(|| {
        let kernel = unsafe { &*kernel };
        let s = kernel.stats();
        let stats = Tun2SocksStats {
            packets_in: s.packets_in,
            bytes_in: s.bytes_in,
            packets_out: s.packets_out,
            bytes_out: s.bytes_out,
            data_bytes_to_host: s.data_bytes_to_host,
            send_bytes_accepted: s.send_bytes_accepted,
            connections_opened: s.connections_opened,
            connections_closed: s.connections_closed,
            peak_connections: s.peak_connections,
            current_connections: kernel.connection_count() as u64,
            dropped_full: s.dropped_full,
            dropped_malformed: s.dropped_malformed,
            full_scans: s.full_scans,
            targeted_scans: s.targeted_scans,
            input_batch_calls: s.input_batch_calls,
            packet_batch_callbacks: s.packet_batch_callbacks,
        };
        unsafe { *out = stats };
        0
    }));
    result.unwrap_or(ERR_PANIC)
}
