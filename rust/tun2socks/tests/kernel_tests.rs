//! 内核单元测试：在 host 上构造真实 IPv4/IPv6 TCP 包喂给内核，
//! 验证握手、数据事件、回送、半关闭、RST、背压、重传与上限。
//! 这些测试不依赖 iOS；真机行为（packetFlow、扩展内存）仍需实机验证。

use std::cell::RefCell;
use std::rc::Rc;

use smoltcp::wire::IpAddress;
use tun2socks::{CloseReason, Event, InputResult, Kernel, KernelConfig};

// MARK: - 测试脚手架

#[derive(Default)]
struct Sink {
    events: Vec<Event>,
    packets: Vec<Vec<u8>>,
}

struct Harness {
    kernel: Kernel,
    sink: Rc<RefCell<Sink>>,
    now: i64,
}

impl Harness {
    fn new() -> Harness {
        Self::with_config(KernelConfig {
            random_seed: 0x1234_5678,
            ..KernelConfig::default()
        })
    }

    fn with_config(config: KernelConfig) -> Harness {
        let sink = Rc::new(RefCell::new(Sink::default()));
        let sink_event = sink.clone();
        let sink_packet = sink.clone();
        let kernel = Kernel::new(
            config,
            Box::new(move |event| sink_event.borrow_mut().events.push(event)),
            Box::new(move |packet, _version| {
                sink_packet.borrow_mut().packets.push(packet.to_vec())
            }),
        );
        Harness {
            kernel,
            sink,
            now: 1_000,
        }
    }

    fn input(&mut self, packet: &[u8]) -> InputResult {
        self.kernel.input_packet(packet, self.now)
    }

    fn take_events(&mut self) -> Vec<Event> {
        std::mem::take(&mut self.sink.borrow_mut().events)
    }

    fn take_packets(&mut self) -> Vec<Vec<u8>> {
        std::mem::take(&mut self.sink.borrow_mut().packets)
    }
}

// MARK: - 包构造/解析工具（校验和真实计算）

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

#[derive(Debug, Clone, Copy, PartialEq)]
enum Addr {
    V4([u8; 4]),
    V6([u8; 16]),
}

impl Addr {
    fn bytes(&self) -> Vec<u8> {
        match self {
            Addr::V4(b) => b.to_vec(),
            Addr::V6(b) => b.to_vec(),
        }
    }
    fn ip_address(&self) -> IpAddress {
        match self {
            Addr::V4(b) => IpAddress::Ipv4((*b).into()),
            Addr::V6(b) => IpAddress::Ipv6((*b).into()),
        }
    }
}

struct TcpSpec {
    src: Addr,
    dst: Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    syn: bool,
    ack_flag: bool,
    fin: bool,
    rst: bool,
    window: u16,
    payload: Vec<u8>,
}

impl TcpSpec {
    fn new(src: Addr, dst: Addr, src_port: u16, dst_port: u16) -> TcpSpec {
        TcpSpec {
            src,
            dst,
            src_port,
            dst_port,
            seq: 1000,
            ack: 0,
            syn: false,
            ack_flag: false,
            fin: false,
            rst: false,
            window: 65535,
            payload: Vec::new(),
        }
    }
}

fn build_packet(spec: &TcpSpec) -> Vec<u8> {
    let mut flags = 0u8;
    if spec.fin {
        flags |= 0x01;
    }
    if spec.syn {
        flags |= 0x02;
    }
    if spec.rst {
        flags |= 0x04;
    }
    if spec.ack_flag {
        flags |= 0x10;
    }
    // TCP 头：SYN 时带 MSS 选项（1460 / 1440）。
    let options: Vec<u8> = if spec.syn {
        let mss: u16 = match spec.src {
            Addr::V4(_) => 1460,
            Addr::V6(_) => 1440,
        };
        vec![2, 4, (mss >> 8) as u8, (mss & 0xFF) as u8]
    } else {
        Vec::new()
    };
    let tcp_len = 20 + options.len() + spec.payload.len();
    let mut segment = Vec::with_capacity(tcp_len);
    segment.extend_from_slice(&spec.src_port.to_be_bytes());
    segment.extend_from_slice(&spec.dst_port.to_be_bytes());
    segment.extend_from_slice(&spec.seq.to_be_bytes());
    segment.extend_from_slice(&spec.ack.to_be_bytes());
    segment.push((((20 + options.len()) / 4) as u8) << 4);
    segment.push(flags);
    segment.extend_from_slice(&spec.window.to_be_bytes());
    segment.extend_from_slice(&[0, 0]); // checksum 占位
    segment.extend_from_slice(&[0, 0]); // urgent
    segment.extend_from_slice(&options);
    segment.extend_from_slice(&spec.payload);

    // 伪首部 + TCP 校验和
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&spec.src.bytes());
    pseudo.extend_from_slice(&spec.dst.bytes());
    match spec.src {
        Addr::V4(_) => {
            pseudo.push(0);
            pseudo.push(6);
            pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
        }
        Addr::V6(_) => {
            pseudo.extend_from_slice(&(tcp_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
        }
    }
    pseudo.extend_from_slice(&segment);
    let csum = checksum(&pseudo);
    segment[16..18].copy_from_slice(&csum.to_be_bytes());

    match (spec.src, spec.dst) {
        (Addr::V4(src), Addr::V4(dst)) => {
            let total = 20 + tcp_len;
            let mut packet = Vec::with_capacity(total);
            packet.push(0x45);
            packet.push(0);
            packet.extend_from_slice(&(total as u16).to_be_bytes());
            packet.extend_from_slice(&[0, 1]); // id
            packet.extend_from_slice(&[0x40, 0]); // DF
            packet.push(64);
            packet.push(6);
            packet.extend_from_slice(&[0, 0]);
            packet.extend_from_slice(&src);
            packet.extend_from_slice(&dst);
            let ip_csum = checksum(&packet);
            packet[10..12].copy_from_slice(&ip_csum.to_be_bytes());
            packet.extend_from_slice(&segment);
            packet
        }
        (Addr::V6(src), Addr::V6(dst)) => {
            let mut packet = Vec::with_capacity(40 + tcp_len);
            packet.extend_from_slice(&[0x60, 0, 0, 0]);
            packet.extend_from_slice(&(tcp_len as u16).to_be_bytes());
            packet.push(6);
            packet.push(64);
            packet.extend_from_slice(&src);
            packet.extend_from_slice(&dst);
            packet.extend_from_slice(&segment);
            packet
        }
        _ => panic!("地址族不一致"),
    }
}

struct Parsed {
    src: Addr,
    dst: Addr,
    src_port: u16,
    dst_port: u16,
    seq: u32,
    ack: u32,
    syn: bool,
    ack_flag: bool,
    fin: bool,
    rst: bool,
    payload: Vec<u8>,
    checksum_ok: bool,
}

fn parse_packet(packet: &[u8]) -> Parsed {
    let (src, dst, seg_offset, seg_len) = match packet[0] >> 4 {
        4 => {
            let ihl = (packet[0] & 0x0F) as usize * 4;
            let total = u16::from_be_bytes([packet[2], packet[3]]) as usize;
            (
                Addr::V4(packet[12..16].try_into().unwrap()),
                Addr::V4(packet[16..20].try_into().unwrap()),
                ihl,
                total - ihl,
            )
        }
        6 => {
            let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
            (
                Addr::V6(packet[8..24].try_into().unwrap()),
                Addr::V6(packet[24..40].try_into().unwrap()),
                40,
                payload_len,
            )
        }
        v => panic!("未知 IP 版本 {v}"),
    };
    let seg = &packet[seg_offset..seg_offset + seg_len];
    let header_len = (seg[12] >> 4) as usize * 4;
    // 校验 TCP 校验和（含伪首部）应为 0。
    let mut pseudo = Vec::new();
    pseudo.extend_from_slice(&src.bytes());
    pseudo.extend_from_slice(&dst.bytes());
    match src {
        Addr::V4(_) => {
            pseudo.extend_from_slice(&[0, 6]);
            pseudo.extend_from_slice(&(seg_len as u16).to_be_bytes());
        }
        Addr::V6(_) => {
            pseudo.extend_from_slice(&(seg_len as u32).to_be_bytes());
            pseudo.extend_from_slice(&[0, 0, 0, 6]);
        }
    }
    pseudo.extend_from_slice(seg);
    Parsed {
        src,
        dst,
        src_port: u16::from_be_bytes([seg[0], seg[1]]),
        dst_port: u16::from_be_bytes([seg[2], seg[3]]),
        seq: u32::from_be_bytes(seg[4..8].try_into().unwrap()),
        ack: u32::from_be_bytes(seg[8..12].try_into().unwrap()),
        syn: seg[13] & 0x02 != 0,
        ack_flag: seg[13] & 0x10 != 0,
        fin: seg[13] & 0x01 != 0,
        rst: seg[13] & 0x04 != 0,
        payload: seg[header_len..].to_vec(),
        checksum_ok: checksum(&pseudo) == 0,
    }
}

const CLIENT4: Addr = Addr::V4([10, 0, 0, 2]);
const SERVER4: Addr = Addr::V4([93, 184, 216, 34]);

/// 完成一次 IPv4 握手，返回 (连接 id, 内核 ISN)。
/// 客户端 ISN 固定 1000，src_port 由调用方指定以便并发连接。
fn handshake4(h: &mut Harness, src_port: u16, dst: Addr, dst_port: u16) -> (u64, u32) {
    let mut syn = TcpSpec::new(CLIENT4, dst, src_port, dst_port);
    syn.syn = true;
    syn.seq = 1000;
    assert_eq!(h.input(&build_packet(&syn)), InputResult::Accepted);
    let packets = h.take_packets();
    assert_eq!(packets.len(), 1, "应恰好回一个 SYN-ACK");
    let syn_ack = parse_packet(&packets[0]);
    assert!(syn_ack.syn && syn_ack.ack_flag && !syn_ack.rst);
    assert_eq!(syn_ack.ack, 1001);
    assert_eq!(syn_ack.src, dst);
    assert_eq!(syn_ack.dst, CLIENT4);
    assert_eq!(syn_ack.src_port, dst_port);
    assert_eq!(syn_ack.dst_port, src_port);
    assert!(syn_ack.checksum_ok);
    let events = h.take_events();
    let id = match events.as_slice() {
        [Event::NewConnection {
            id,
            dst_addr,
            dst_port: dp,
            src_addr,
            src_port: sp,
        }] => {
            assert_eq!(*dst_addr, dst.ip_address());
            assert_eq!(*dp, dst_port);
            assert_eq!(*src_addr, CLIENT4.ip_address());
            assert_eq!(*sp, src_port);
            *id
        }
        other => panic!("期望单个 NewConnection，得到 {other:?}"),
    };
    let mut ack = TcpSpec::new(CLIENT4, dst, src_port, dst_port);
    ack.ack_flag = true;
    ack.seq = 1001;
    ack.ack = syn_ack.seq.wrapping_add(1);
    assert_eq!(h.input(&build_packet(&ack)), InputResult::Accepted);
    h.take_packets();
    h.take_events();
    (id, syn_ack.seq)
}

// MARK: - 测试用例

#[test]
fn handshake_and_bidirectional_data() {
    let mut h = Harness::new();
    let (id, isn) = handshake4(&mut h, 50000, SERVER4, 443);
    assert_eq!(h.kernel.connection_count(), 1);

    // 客户端 -> 内核 数据事件
    let mut data = TcpSpec::new(CLIENT4, SERVER4, 50000, 443);
    data.ack_flag = true;
    data.seq = 1001;
    data.ack = isn.wrapping_add(1);
    data.payload = b"hello upstream".to_vec();
    assert_eq!(h.input(&build_packet(&data)), InputResult::Accepted);
    assert_eq!(
        h.take_events(),
        vec![Event::Data {
            id,
            data: b"hello upstream".to_vec()
        }]
    );
    // 内核应回 ACK（ack_delay 关闭，即时确认）
    let acks = h.take_packets();
    assert!(acks.iter().any(|p| {
        let parsed = parse_packet(p);
        parsed.ack_flag && parsed.ack == 1001 + 14 && parsed.payload.is_empty()
    }));

    // 宿主回送 -> 客户端 包
    let accepted = h.kernel.send(id, b"hello client", h.now);
    assert_eq!(accepted, Some(12));
    let packets = h.take_packets();
    let payloads: Vec<Vec<u8>> = packets
        .iter()
        .map(|p| parse_packet(p).payload)
        .filter(|p| !p.is_empty())
        .collect();
    assert_eq!(payloads.concat(), b"hello client".to_vec());
    let first = parse_packet(&packets[0]);
    assert_eq!(first.seq, isn.wrapping_add(1));
    assert!(first.checksum_ok);
}

#[test]
fn client_fin_then_close_write_normal_close() {
    let mut h = Harness::new();
    let (id, isn) = handshake4(&mut h, 50001, SERVER4, 80);

    // 客户端发数据后 FIN
    let mut fin = TcpSpec::new(CLIENT4, SERVER4, 50001, 80);
    fin.ack_flag = true;
    fin.fin = true;
    fin.seq = 1001;
    fin.ack = isn.wrapping_add(1);
    fin.payload = b"bye".to_vec();
    h.input(&build_packet(&fin));
    assert_eq!(
        h.take_events(),
        vec![
            Event::Data {
                id,
                data: b"bye".to_vec()
            },
            Event::ReadClosed { id },
        ]
    );

    // 半关闭后仍可回送，close_write 后发 FIN
    assert_eq!(h.kernel.send(id, b"last words", h.now), Some(10));
    h.take_packets();
    assert!(h.kernel.close_write(id, h.now));
    let packets = h.take_packets();
    let fin_pkt = packets
        .iter()
        .map(|p| parse_packet(p))
        .find(|p| p.fin)
        .expect("应发出 FIN");
    assert_eq!(fin_pkt.seq, isn.wrapping_add(1 + 10));

    // 客户端 ACK 我们的 FIN -> Closed(Normal)
    let mut ack = TcpSpec::new(CLIENT4, SERVER4, 50001, 80);
    ack.ack_flag = true;
    ack.seq = 1001 + 3 + 1; // 数据 3 + FIN 1
    ack.ack = fin_pkt.seq.wrapping_add(1);
    h.input(&build_packet(&ack));
    assert_eq!(
        h.take_events(),
        vec![Event::Closed {
            id,
            reason: CloseReason::Normal
        }]
    );
    assert_eq!(h.kernel.connection_count(), 0);
}

#[test]
fn abort_sends_rst_and_closes() {
    let mut h = Harness::new();
    let (id, _isn) = handshake4(&mut h, 50002, SERVER4, 443);
    assert!(h.kernel.abort(id, h.now));
    let packets = h.take_packets();
    assert!(
        packets.iter().any(|p| parse_packet(p).rst),
        "abort 应发出 RST"
    );
    assert_eq!(
        h.take_events(),
        vec![Event::Closed {
            id,
            reason: CloseReason::Aborted
        }]
    );
    // 已关闭的 id 再操作返回失败
    assert_eq!(h.kernel.send(id, b"x", h.now), None);
    assert!(!h.kernel.abort(id, h.now));
}

#[test]
fn reject_at_syn_received() {
    // 规则 REJECT 场景：NewConnection 后立即 abort，客户端收到 RST。
    let mut h = Harness::new();
    let mut syn = TcpSpec::new(CLIENT4, SERVER4, 50003, 443);
    syn.syn = true;
    h.input(&build_packet(&syn));
    h.take_packets(); // SYN-ACK
    let id = match h.take_events().as_slice() {
        [Event::NewConnection { id, .. }] => *id,
        other => panic!("{other:?}"),
    };
    assert!(h.kernel.abort(id, h.now));
    assert!(h.take_packets().iter().any(|p| parse_packet(p).rst));
    assert_eq!(
        h.take_events(),
        vec![Event::Closed {
            id,
            reason: CloseReason::Aborted
        }]
    );
}

#[test]
fn client_rst_closes_with_reset_reason() {
    let mut h = Harness::new();
    let (id, isn) = handshake4(&mut h, 50004, SERVER4, 443);
    let mut rst = TcpSpec::new(CLIENT4, SERVER4, 50004, 443);
    rst.rst = true;
    rst.ack_flag = true;
    rst.seq = 1001;
    rst.ack = isn.wrapping_add(1);
    h.input(&build_packet(&rst));
    let events = h.take_events();
    assert!(
        events.contains(&Event::Closed {
            id,
            reason: CloseReason::Reset
        }),
        "事件: {events:?}"
    );
    assert_eq!(h.kernel.connection_count(), 0);
}

#[test]
fn ipv6_handshake_and_data() {
    let client6 = Addr::V6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2]);
    let server6 = Addr::V6([0x26, 0x06, 0x28, 0x00, 0x02, 0x20, 0x00, 0x01, 0x02, 0x48, 0x18, 0x93, 0x25, 0xc8, 0x19, 0x46]);
    let mut h = Harness::new();
    let mut syn = TcpSpec::new(client6, server6, 51000, 443);
    syn.syn = true;
    assert_eq!(h.input(&build_packet(&syn)), InputResult::Accepted);
    let packets = h.take_packets();
    assert_eq!(packets.len(), 1);
    assert_eq!(packets[0][0] >> 4, 6);
    let syn_ack = parse_packet(&packets[0]);
    assert!(syn_ack.syn && syn_ack.ack_flag && syn_ack.checksum_ok);
    assert_eq!(syn_ack.src, server6);
    let id = match h.take_events().as_slice() {
        [Event::NewConnection { id, dst_addr, .. }] => {
            assert_eq!(*dst_addr, server6.ip_address());
            *id
        }
        other => panic!("{other:?}"),
    };
    let mut ack = TcpSpec::new(client6, server6, 51000, 443);
    ack.ack_flag = true;
    ack.seq = 1001;
    ack.ack = syn_ack.seq.wrapping_add(1);
    h.input(&build_packet(&ack));
    let mut data = TcpSpec::new(client6, server6, 51000, 443);
    data.ack_flag = true;
    data.seq = 1001;
    data.ack = syn_ack.seq.wrapping_add(1);
    data.payload = b"v6 payload".to_vec();
    h.input(&build_packet(&data));
    assert!(h.take_events().contains(&Event::Data {
        id,
        data: b"v6 payload".to_vec()
    }));
}

#[test]
fn concurrent_connections_same_dst_port() {
    // 同一目的端口、不同目的 IP 与源端口：listen socket 动态增补。
    let mut h = Harness::new();
    let other = Addr::V4([1, 1, 1, 1]);
    let (id1, isn1) = handshake4(&mut h, 52000, SERVER4, 443);
    let (id2, isn2) = handshake4(&mut h, 52001, other, 443);
    assert_ne!(id1, id2);
    assert_eq!(h.kernel.connection_count(), 2);

    // 数据按连接正确分发
    for (src_port, dst, isn, payload) in [
        (52000, SERVER4, isn1, &b"for one"[..]),
        (52001, other, isn2, &b"for two"[..]),
    ] {
        let mut data = TcpSpec::new(CLIENT4, dst, src_port, 443);
        data.ack_flag = true;
        data.seq = 1001;
        data.ack = isn.wrapping_add(1);
        data.payload = payload.to_vec();
        h.input(&build_packet(&data));
    }
    let events = h.take_events();
    assert!(events.contains(&Event::Data {
        id: id1,
        data: b"for one".to_vec()
    }));
    assert!(events.contains(&Event::Data {
        id: id2,
        data: b"for two".to_vec()
    }));
}

#[test]
fn stray_ack_gets_rst_no_event() {
    let mut h = Harness::new();
    let mut ack = TcpSpec::new(CLIENT4, SERVER4, 53000, 443);
    ack.ack_flag = true;
    ack.seq = 5000;
    ack.ack = 9000;
    assert_eq!(h.input(&build_packet(&ack)), InputResult::Accepted);
    assert!(h.take_events().is_empty());
    assert!(
        h.take_packets().iter().any(|p| parse_packet(p).rst),
        "无连接的 ACK 应回 RST 让客户端快速失败"
    );
}

#[test]
fn malformed_and_non_tcp_inputs() {
    let mut h = Harness::new();
    assert_eq!(h.input(&[]), InputResult::Malformed);
    assert_eq!(h.input(&[0x45, 0, 0]), InputResult::Malformed);
    assert_eq!(h.input(&[0x60; 10]), InputResult::Malformed);
    // UDP 包：改协议号为 17
    let mut syn = TcpSpec::new(CLIENT4, SERVER4, 54000, 443);
    syn.syn = true;
    let mut udp = build_packet(&syn);
    udp[9] = 17;
    assert_eq!(h.input(&udp), InputResult::NotTcp);
    // 目的端口 0
    let mut bad = TcpSpec::new(CLIENT4, SERVER4, 54000, 0);
    bad.syn = true;
    assert_eq!(h.input(&build_packet(&bad)), InputResult::Malformed);
    assert!(h.take_events().is_empty());
    assert_eq!(h.kernel.connection_count(), 0);
}

#[test]
fn send_backpressure_and_writable() {
    let mut h = Harness::new();
    let (id, isn) = handshake4(&mut h, 55000, SERVER4, 443);
    // tx 缓冲 32KB：一次 send 64KB 只能接受一部分
    let big = vec![0xABu8; 64 * 1024];
    let accepted = h.kernel.send(id, &big, h.now).expect("send 应成功");
    assert!(accepted > 0 && accepted <= 32 * 1024, "accepted={accepted}");
    let packets = h.take_packets();
    let sent_bytes: usize = packets.iter().map(|p| parse_packet(p).payload.len()).sum();
    assert!(sent_bytes > 0);
    // 客户端确认全部已发数据 -> Writable 事件
    let mut ack = TcpSpec::new(CLIENT4, SERVER4, 55000, 443);
    ack.ack_flag = true;
    ack.seq = 1001;
    ack.ack = isn.wrapping_add(1 + sent_bytes as u32);
    h.input(&build_packet(&ack));
    assert!(
        h.take_events().contains(&Event::Writable { id }),
        "ACK 后应通知可写"
    );
    // 剩余数据可继续 send
    let rest = h
        .kernel
        .send(id, &big[accepted..], h.now)
        .expect("重试 send 应成功");
    assert!(rest > 0);
}

#[test]
fn read_pause_applies_backpressure() {
    let mut h = Harness::new();
    let (id, isn) = handshake4(&mut h, 56000, SERVER4, 443);
    assert!(h.kernel.set_read_paused(id, true, h.now));
    let mut data = TcpSpec::new(CLIENT4, SERVER4, 56000, 443);
    data.ack_flag = true;
    data.seq = 1001;
    data.ack = isn.wrapping_add(1);
    data.payload = b"paused data".to_vec();
    h.input(&build_packet(&data));
    assert!(
        h.take_events().is_empty(),
        "暂停期间不应交付 Data 事件"
    );
    assert!(h.kernel.set_read_paused(id, false, h.now));
    assert_eq!(
        h.take_events(),
        vec![Event::Data {
            id,
            data: b"paused data".to_vec()
        }]
    );
}

#[test]
fn syn_ack_retransmit_via_poll() {
    let mut h = Harness::new();
    let mut syn = TcpSpec::new(CLIENT4, SERVER4, 57000, 443);
    syn.syn = true;
    h.input(&build_packet(&syn));
    assert_eq!(h.take_packets().len(), 1);
    h.take_events();
    // poll 应给出重传定时器（SYN-ACK RTO 约 1s 量级）
    let delay = h.kernel.poll(h.now).expect("应有定时器");
    assert!(delay > 0 && delay <= 5000, "delay={delay}");
    // 推进时间到重传点：应再次发出 SYN-ACK
    h.now += delay + 10;
    h.kernel.poll(h.now);
    let packets = h.take_packets();
    assert!(
        packets.iter().any(|p| {
            let parsed = parse_packet(p);
            parsed.syn && parsed.ack_flag
        }),
        "超时应重传 SYN-ACK，实际包数 {}",
        packets.len()
    );
}

#[test]
fn syn_received_timeout_recycles() {
    let mut h = Harness::with_config(KernelConfig {
        random_seed: 7,
        syn_received_timeout_ms: 5_000,
        ..KernelConfig::default()
    });
    let mut syn = TcpSpec::new(CLIENT4, SERVER4, 58000, 443);
    syn.syn = true;
    h.input(&build_packet(&syn));
    h.take_packets();
    let id = match h.take_events().as_slice() {
        [Event::NewConnection { id, .. }] => *id,
        other => panic!("{other:?}"),
    };
    // 客户端永不 ACK：超过半开超时后内核回收并发 RST
    h.now += 6_000;
    h.kernel.poll(h.now);
    assert!(h.take_packets().iter().any(|p| parse_packet(p).rst));
    assert!(h.take_events().contains(&Event::Closed {
        id,
        reason: CloseReason::Aborted
    }));
    assert_eq!(h.kernel.connection_count(), 0);
}

#[test]
fn connection_limit_drops_new_syn() {
    let mut h = Harness::with_config(KernelConfig {
        random_seed: 9,
        max_connections: 2,
        ..KernelConfig::default()
    });
    let _ = handshake4(&mut h, 59000, SERVER4, 443);
    let _ = handshake4(&mut h, 59001, SERVER4, 443);
    let mut syn = TcpSpec::new(CLIENT4, SERVER4, 59002, 443);
    syn.syn = true;
    assert_eq!(h.input(&build_packet(&syn)), InputResult::DroppedFull);
    assert!(h.take_events().is_empty());
    assert_eq!(h.kernel.connection_count(), 2);
}

#[test]
fn send_before_handshake_completes_queues_via_writable() {
    // 上游比客户端握手更快返回数据：send 先返回 0，
    // Established 后收到 Writable 再重试成功。
    let mut h = Harness::new();
    let mut syn = TcpSpec::new(CLIENT4, SERVER4, 59500, 443);
    syn.syn = true;
    h.input(&build_packet(&syn));
    let syn_ack = parse_packet(&h.take_packets()[0]);
    let id = match h.take_events().as_slice() {
        [Event::NewConnection { id, .. }] => *id,
        other => panic!("{other:?}"),
    };
    assert_eq!(h.kernel.send(id, b"early", h.now), Some(0));
    let mut ack = TcpSpec::new(CLIENT4, SERVER4, 59500, 443);
    ack.ack_flag = true;
    ack.seq = 1001;
    ack.ack = syn_ack.seq.wrapping_add(1);
    h.input(&build_packet(&ack));
    assert!(h.take_events().contains(&Event::Writable { id }));
    assert_eq!(h.kernel.send(id, b"early", h.now), Some(5));
}

#[test]
fn out_of_order_and_retransmit_data_reassembled() {
    let mut h = Harness::new();
    let (id, isn) = handshake4(&mut h, 59600, SERVER4, 443);
    // 先到后半段（乱序），不应交付
    let mut second = TcpSpec::new(CLIENT4, SERVER4, 59600, 443);
    second.ack_flag = true;
    second.seq = 1001 + 5;
    second.ack = isn.wrapping_add(1);
    second.payload = b"world".to_vec();
    h.input(&build_packet(&second));
    assert!(h.take_events().is_empty());
    // 前半段到达后按序交付完整数据
    let mut first = TcpSpec::new(CLIENT4, SERVER4, 59600, 443);
    first.ack_flag = true;
    first.seq = 1001;
    first.ack = isn.wrapping_add(1);
    first.payload = b"hello".to_vec();
    h.input(&build_packet(&first));
    let events = h.take_events();
    let delivered: Vec<u8> = events
        .iter()
        .filter_map(|e| match e {
            Event::Data { id: eid, data } if *eid == id => Some(data.clone()),
            _ => None,
        })
        .collect::<Vec<_>>()
        .concat();
    assert_eq!(delivered, b"helloworld".to_vec());
    // 重传已交付数据不应重复交付
    h.input(&build_packet(&first));
    assert!(h
        .take_events()
        .iter()
        .all(|e| !matches!(e, Event::Data { .. })));
}

#[test]
fn server_first_close_timewait_expires() {
    // 上游先 EOF：close_write 发 FIN，客户端随后 FIN，
    // 连接进 TIME-WAIT 即报 Closed(Normal) 并释放名额，
    // socket 保留到 10 秒后 poll 回收且不重复报 Closed。
    let mut h = Harness::new();
    let (id, isn) = handshake4(&mut h, 59700, SERVER4, 443);
    assert!(h.kernel.close_write(id, h.now));
    let packets = h.take_packets();
    let fin_pkt = packets
        .iter()
        .map(|p| parse_packet(p))
        .find(|p| p.fin)
        .expect("应发出 FIN");
    assert_eq!(fin_pkt.seq, isn.wrapping_add(1));

    // 客户端 ACK + FIN
    let mut fin = TcpSpec::new(CLIENT4, SERVER4, 59700, 443);
    fin.ack_flag = true;
    fin.fin = true;
    fin.seq = 1001;
    fin.ack = fin_pkt.seq.wrapping_add(1);
    h.input(&build_packet(&fin));
    let events = h.take_events();
    assert!(events.contains(&Event::ReadClosed { id }), "{events:?}");
    // 进 TIME-WAIT 即发 Closed 并释放名额。
    assert!(
        events.contains(&Event::Closed {
            id,
            reason: CloseReason::Normal
        }),
        "进 TIME-WAIT 应报 Closed: {events:?}"
    );
    assert_eq!(h.kernel.connection_count(), 0);
    // Closed 后宿主不得再 send/close_write。
    assert_eq!(h.kernel.send(id, b"x", h.now), None);
    assert!(!h.kernel.close_write(id, h.now));

    // TIME-WAIT 到期（smoltcp CLOSE_DELAY 10s）后回收，
    // 不得重复报 Closed。
    h.now += 11_000;
    h.kernel.poll(h.now);
    assert!(
        !h.take_events()
            .iter()
            .any(|e| matches!(e, Event::Closed { .. })),
        "TIME-WAIT 到期不得重复报 Closed"
    );
    assert_eq!(h.kernel.connection_count(), 0);
}

#[test]
fn egress_segments_within_mtu() {
    let mut h = Harness::new();
    let (id, _isn) = handshake4(&mut h, 59800, SERVER4, 443);
    let data = vec![0x5Au8; 32 * 1024];
    let accepted = h.kernel.send(id, &data, h.now).expect("send 应成功");
    assert_eq!(accepted, 32 * 1024);
    let packets = h.take_packets();
    assert!(packets.len() > 1, "32KB 应分段发送");
    for packet in &packets {
        assert!(packet.len() <= 1500, "包长 {} 超 MTU", packet.len());
        assert!(parse_packet(packet).checksum_ok);
    }
    let total: usize = packets.iter().map(|p| parse_packet(p).payload.len()).sum();
    assert_eq!(total, 32 * 1024);
}
