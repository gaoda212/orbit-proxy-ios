//! FFI 冒烟测试：经 C ABI 创建内核、喂 SYN、验证回调与销毁。
//! 与 include/tun2socks.h 的签名保持一致，防 Rust/Swift 两侧漂移。

use std::ffi::c_void;
use std::sync::atomic::{AtomicI32, AtomicU64, AtomicUsize, Ordering};

use tun2socks::ffi::*;

static PACKETS: AtomicUsize = AtomicUsize::new(0);
static NEW_CONN_ID: AtomicU64 = AtomicU64::new(0);
static NEW_CONN_DST_PORT: AtomicU64 = AtomicU64::new(0);
static CLOSED_REASON: AtomicI32 = AtomicI32::new(-99);

extern "C" fn on_packet(_ctx: *mut c_void, packet: *const u8, len: usize, version: i32) {
    assert!(!packet.is_null() && len > 0);
    assert_eq!(version, 4);
    PACKETS.fetch_add(1, Ordering::SeqCst);
}

extern "C" fn on_new_connection(
    _ctx: *mut c_void,
    id: u64,
    dst_addr: *const u8,
    dst_len: usize,
    dst_port: u16,
    _src_addr: *const u8,
    src_len: usize,
    _src_port: u16,
) {
    assert_eq!(dst_len, 4);
    assert_eq!(src_len, 4);
    let dst = unsafe { std::slice::from_raw_parts(dst_addr, dst_len) };
    assert_eq!(dst, [93, 184, 216, 34]);
    NEW_CONN_ID.store(id, Ordering::SeqCst);
    NEW_CONN_DST_PORT.store(dst_port as u64, Ordering::SeqCst);
}

extern "C" fn on_data(_ctx: *mut c_void, _id: u64, _data: *const u8, _len: usize) {}

extern "C" fn on_closed(_ctx: *mut c_void, _id: u64, reason: i32) {
    CLOSED_REASON.store(reason, Ordering::SeqCst);
}

fn checksum(data: &[u8]) -> u16 {
    let mut sum: u32 = 0;
    let mut chunks = data.chunks_exact(2);
    for c in &mut chunks {
        sum += u16::from_be_bytes([c[0], c[1]]) as u32;
    }
    if let [last] = chunks.remainder() {
        sum += (*last as u32) << 8;
    }
    while sum >> 16 != 0 {
        sum = (sum & 0xFFFF) + (sum >> 16);
    }
    !(sum as u16)
}

#[test]
fn ffi_create_syn_abort_destroy() {
    // NULL 必填回调 -> 创建失败
    let null_kernel = tun2socks_create(
        std::ptr::null_mut(),
        1500,
        None,
        Some(on_new_connection),
        Some(on_data),
        None,
        None,
        Some(on_closed),
    );
    assert!(null_kernel.is_null());

    let kernel = tun2socks_create(
        std::ptr::null_mut(),
        1500,
        Some(on_packet),
        Some(on_new_connection),
        Some(on_data),
        None,
        None,
        Some(on_closed),
    );
    assert!(!kernel.is_null());

    // 构造 IPv4 SYN：10.0.0.2:50000 -> 93.184.216.34:443
    let mut segment = Vec::new();
    segment.extend_from_slice(&50000u16.to_be_bytes());
    segment.extend_from_slice(&443u16.to_be_bytes());
    segment.extend_from_slice(&1000u32.to_be_bytes());
    segment.extend_from_slice(&0u32.to_be_bytes());
    segment.push(5 << 4);
    segment.push(0x02); // SYN
    segment.extend_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]);
    let mut pseudo = vec![10, 0, 0, 2, 93, 184, 216, 34, 0, 6];
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&segment);
    let csum = checksum(&pseudo);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    let mut packet = vec![0x45, 0];
    packet.extend_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
    packet.extend_from_slice(&[10, 0, 0, 2]);
    packet.extend_from_slice(&[93, 184, 216, 34]);
    let ip_csum = checksum(&packet);
    packet[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    packet.extend_from_slice(&segment);

    let rc = tun2socks_input_packet(kernel, packet.as_ptr(), packet.len(), 1_000);
    assert_eq!(rc, 0);
    assert_eq!(PACKETS.load(Ordering::SeqCst), 1, "应回 SYN-ACK");
    let id = NEW_CONN_ID.load(Ordering::SeqCst);
    assert!(id > 0);
    assert_eq!(NEW_CONN_DST_PORT.load(Ordering::SeqCst), 443);
    assert_eq!(tun2socks_connection_count(kernel), 1);
    assert!(tun2socks_poll(kernel, 1_000) >= 0);

    assert_eq!(tun2socks_abort(kernel, id, 1_100), 0);
    assert_eq!(CLOSED_REASON.load(Ordering::SeqCst), 2, "abort 原因码");
    assert_eq!(tun2socks_connection_count(kernel), 0);
    assert_eq!(tun2socks_abort(kernel, id, 1_200), -1);

    tun2socks_destroy(kernel);
    tun2socks_destroy(std::ptr::null_mut()); // NULL 销毁安全
}

static BATCH_CALLBACKS: AtomicUsize = AtomicUsize::new(0);
static BATCH_PACKETS: AtomicUsize = AtomicUsize::new(0);

extern "C" fn on_packet_batch(
    _ctx: *mut c_void,
    packets: *const Tun2SocksPacketRef,
    count: usize,
) {
    assert!(!packets.is_null() && count > 0);
    let refs = unsafe { std::slice::from_raw_parts(packets, count) };
    for r in refs {
        assert!(!r.ptr.is_null() && r.len > 0);
        assert_eq!(r.ip_version, 4);
    }
    BATCH_CALLBACKS.fetch_add(1, Ordering::SeqCst);
    BATCH_PACKETS.fetch_add(count, Ordering::SeqCst);
}

fn build_syn(src_port: u16) -> Vec<u8> {
    let mut segment = Vec::new();
    segment.extend_from_slice(&src_port.to_be_bytes());
    segment.extend_from_slice(&443u16.to_be_bytes());
    segment.extend_from_slice(&1000u32.to_be_bytes());
    segment.extend_from_slice(&0u32.to_be_bytes());
    segment.push(5 << 4);
    segment.push(0x02);
    segment.extend_from_slice(&65535u16.to_be_bytes());
    segment.extend_from_slice(&[0, 0, 0, 0]);
    let mut pseudo = vec![10, 0, 0, 2, 93, 184, 216, 34, 0, 6];
    pseudo.extend_from_slice(&(segment.len() as u16).to_be_bytes());
    pseudo.extend_from_slice(&segment);
    let csum = checksum(&pseudo);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());
    let mut packet = vec![0x45, 0];
    packet.extend_from_slice(&((20 + segment.len()) as u16).to_be_bytes());
    packet.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
    packet.extend_from_slice(&[10, 0, 0, 2]);
    packet.extend_from_slice(&[93, 184, 216, 34]);
    let ip_csum = checksum(&packet);
    packet[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    packet.extend_from_slice(&segment);
    packet
}

#[test]
fn ffi_batch_input_and_packet_batch_callback() {
    let kernel = tun2socks_create(
        std::ptr::null_mut(),
        1500,
        Some(on_packet),
        Some(on_new_connection),
        Some(on_data),
        None,
        None,
        Some(on_closed),
    );
    assert!(!kernel.is_null());
    assert_eq!(
        tun2socks_set_packet_batch_callback(
            kernel,
            std::ptr::null_mut(),
            Some(on_packet_batch)
        ),
        0
    );
    // 两条 SYN 拼接成一批喂入：accepted=2，两条连接。
    let syn1 = build_syn(51000);
    let syn2 = build_syn(51001);
    let mut buffer = syn1.clone();
    buffer.extend_from_slice(&syn2);
    let lens = [syn1.len() as u32, syn2.len() as u32];
    let mut counts = [0u32; 4];
    let rc = tun2socks_input_packets(
        kernel,
        buffer.as_ptr(),
        lens.as_ptr(),
        lens.len(),
        1_000,
        counts.as_mut_ptr(),
    );
    assert_eq!(rc, 0);
    assert_eq!(counts, [2, 0, 0, 0]);
    assert_eq!(tun2socks_connection_count(kernel), 2);
    // 回包经批量回调（每条 SYN 各一轮 pump，各一次回调）。
    assert_eq!(BATCH_PACKETS.load(Ordering::SeqCst), 2);
    assert!(BATCH_CALLBACKS.load(Ordering::SeqCst) >= 1);
    // 参数上限：count 超限拒绝。
    assert_eq!(
        tun2socks_input_packets(
            kernel,
            buffer.as_ptr(),
            lens.as_ptr(),
            257,
            1_000,
            std::ptr::null_mut()
        ),
        -1
    );
    let mut stats = Tun2SocksStats::default();
    assert_eq!(tun2socks_stats(kernel, &mut stats), 0);
    assert_eq!(stats.input_batch_calls, 1);
    assert!(stats.packet_batch_callbacks >= 1);
    tun2socks_destroy(kernel);
}
