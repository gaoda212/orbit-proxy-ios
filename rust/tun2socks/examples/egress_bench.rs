//! tun2socks 内核本地基准（host 上跑，非 iOS 真机数字）：
//! 量「N 条空闲已建立连接 + 1 条活跃连接」时单连接上/下行吞吐、
//! poll() 耗时与回调次数，验证 smoltcp egress/ingress
//! O(连接数) 扫描与逐包 FFI 的代价及优化效果。
//!
//! 跑法：cargo run --release --offline -p tun2socks --example egress_bench
//! 包预先构造好，计时段只含内核处理 + 回调计数（回调不拷贝数据，
//! 故吞吐是内核侧上限，Swift 侧 Data 拷贝另计）。

use std::cell::{Cell, RefCell};
use std::rc::Rc;
use std::time::Instant;

use tun2socks::{Event, Kernel, KernelConfig};

const CLIENT: [u8; 4] = [10, 0, 0, 2];
const SERVER: [u8; 4] = [93, 184, 216, 34];
const MSS: usize = 1460;
const ACTIVE_PORT: u16 = 50000;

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

/// 构造 IPv4 TCP 包（校验和真实计算）。
fn build(src_port: u16, seq: u32, ack: u32, flags: u8, payload: &[u8]) -> Vec<u8> {
    let options: &[u8] = if flags & 0x02 != 0 {
        &[2, 4, (MSS >> 8) as u8, (MSS & 0xFF) as u8]
    } else {
        &[]
    };
    let tcp_len = 20 + options.len() + payload.len();
    let mut seg = Vec::with_capacity(tcp_len);
    seg.extend_from_slice(&src_port.to_be_bytes());
    seg.extend_from_slice(&443u16.to_be_bytes());
    seg.extend_from_slice(&seq.to_be_bytes());
    seg.extend_from_slice(&ack.to_be_bytes());
    seg.push((((20 + options.len()) / 4) as u8) << 4);
    seg.push(flags);
    seg.extend_from_slice(&65535u16.to_be_bytes());
    seg.extend_from_slice(&[0, 0, 0, 0]);
    seg.extend_from_slice(options);
    seg.extend_from_slice(payload);
    let mut pseudo = Vec::with_capacity(12 + tcp_len);
    pseudo.extend_from_slice(&CLIENT);
    pseudo.extend_from_slice(&SERVER);
    pseudo.extend_from_slice(&[0, 6]);
    pseudo.extend_from_slice(&(tcp_len as u16).to_be_bytes());
    pseudo.extend_from_slice(&seg);
    let csum = checksum(&pseudo);
    seg[16..18].copy_from_slice(&csum.to_be_bytes());

    let total = 20 + tcp_len;
    let mut pkt = Vec::with_capacity(total);
    pkt.push(0x45);
    pkt.push(0);
    pkt.extend_from_slice(&(total as u16).to_be_bytes());
    pkt.extend_from_slice(&[0, 1, 0x40, 0, 64, 6, 0, 0]);
    pkt.extend_from_slice(&CLIENT);
    pkt.extend_from_slice(&SERVER);
    let ip_csum = checksum(&pkt);
    pkt[10..12].copy_from_slice(&ip_csum.to_be_bytes());
    pkt.extend_from_slice(&seg);
    pkt
}

#[derive(Default, Clone)]
struct Counters {
    packet_callbacks: Rc<Cell<u64>>,
    batch_packets: Rc<Cell<u64>>,
    data_events: Rc<Cell<u64>>,
    data_bytes: Rc<Cell<u64>>,
    last_new_id: Rc<Cell<u64>>,
    /// 握手期记录回包（读 ISN）；计时段关闭以免分配污染。
    record: Rc<Cell<bool>>,
    recorded: Rc<RefCell<Vec<Vec<u8>>>>,
}

struct Bench {
    kernel: Kernel,
    counters: Counters,
    now: i64,
    active_id: u64,
    active_isn: u32,
}

impl Bench {
    /// 建立 idle 条空闲连接 + 1 条活跃连接（活跃连接最后建，
    /// 其 socket 在集合中靠后，ingress accepts 扫描接近最坏）。
    fn new(idle: usize) -> Bench {
        let counters = Counters::default();
        counters.record.set(true);
        let c1 = counters.clone();
        let c2 = counters.clone();
        let kernel = Kernel::new(
            KernelConfig {
                random_seed: 0x1234_5678,
                // idle=127 + 1 活跃 = 128，正好顶到内核
                // max_connections 钳制上限（128，内存预算
                // 口径）；此前 bench 写 256/255 与钳制脱节，
                // idle=128 起 SYN 被 DroppedFull 直接 panic。
                max_connections: 128,
                ..KernelConfig::default()
            },
            Box::new(move |event| match event {
                Event::Data { data, .. } => {
                    c1.data_events.set(c1.data_events.get() + 1);
                    c1.data_bytes.set(c1.data_bytes.get() + data.len() as u64);
                }
                Event::NewConnection { id, .. } => c1.last_new_id.set(id),
                _ => {}
            }),
            Box::new(move |packet, _version| {
                c2.packet_callbacks.set(c2.packet_callbacks.get() + 1);
                if c2.record.get() {
                    c2.recorded.borrow_mut().push(packet.to_vec());
                }
            }),
        );
        let mut bench = Bench {
            kernel,
            counters,
            now: 1_000,
            active_id: 0,
            active_isn: 0,
        };
        for i in 0..idle {
            bench.handshake(40000 + i as u16);
        }
        let (id, isn) = bench.handshake(ACTIVE_PORT);
        bench.active_id = id;
        bench.active_isn = isn;
        // 握手后切批量回包回调：packet_callbacks 此后计
        // 批量回调次数，batch_packets 计其中包数。
        let c3 = bench.counters.clone();
        bench.kernel.set_packet_batch_callback(Some(Box::new(
            move |packets: &[(&[u8], u8)]| {
                c3.packet_callbacks.set(c3.packet_callbacks.get() + 1);
                c3.batch_packets
                    .set(c3.batch_packets.get() + packets.len() as u64);
            },
        )));
        bench.counters.record.set(false);
        bench.counters.recorded.borrow_mut().clear();
        bench.reset_counters();
        bench
    }

    fn handshake(&mut self, src_port: u16) -> (u64, u32) {
        self.counters.recorded.borrow_mut().clear();
        let syn = build(src_port, 1000, 0, 0x02, &[]);
        self.kernel.input_packet(&syn, self.now);
        let recorded = self.counters.recorded.borrow();
        assert_eq!(recorded.len(), 1, "SYN 应回一个 SYN-ACK");
        let syn_ack = &recorded[0];
        let isn = u32::from_be_bytes(syn_ack[24..28].try_into().unwrap());
        drop(recorded);
        let ack = build(src_port, 1001, isn.wrapping_add(1), 0x10, &[]);
        self.kernel.input_packet(&ack, self.now);
        (self.counters.last_new_id.get(), isn)
    }

    fn reset_counters(&self) {
        self.counters.packet_callbacks.set(0);
        self.counters.batch_packets.set(0);
        self.counters.data_events.set(0);
        self.counters.data_bytes.set(0);
    }
}

fn mbps(bytes: u64, secs: f64) -> f64 {
    bytes as f64 / secs / 1_000_000.0
}

fn main() {
    let payload = vec![0xABu8; MSS];
    for idle in [0usize, 32, 64, 127] {
        // ---- 上行：逐包 input_packet（现状路径）----
        let packets = 20_000usize;
        let mut bench = Bench::new(idle);
        let mut seq = 1001u32;
        let mut pkts = Vec::with_capacity(packets);
        for _ in 0..packets {
            pkts.push(build(
                ACTIVE_PORT,
                seq,
                bench.active_isn.wrapping_add(1),
                0x18,
                &payload,
            ));
            seq = seq.wrapping_add(MSS as u32);
        }
        let start = Instant::now();
        for pkt in &pkts {
            bench.kernel.input_packet(pkt, bench.now);
        }
        let secs = start.elapsed().as_secs_f64();
        let up_bytes = bench.counters.data_bytes.get();
        println!(
            "idle={idle:3} upload per-packet : {:7.1} MB/s  ({:.2} us/pkt, data_events={}, pkt_batch_callbacks={}, batch_packets={}, delivered={}B)",
            mbps(up_bytes, secs),
            secs * 1e6 / packets as f64,
            bench.counters.data_events.get(),
            bench.counters.packet_callbacks.get(),
            bench.counters.batch_packets.get(),
            up_bytes,
        );
        assert_eq!(up_bytes, (packets * MSS) as u64, "上行交付不完整，基准无效");
        drop(pkts);

        // ---- 上行：批量 input_packets（64 包/批）----
        let mut bench = Bench::new(idle);
        let mut seq = 1001u32;
        let mut pkts = Vec::with_capacity(packets);
        for _ in 0..packets {
            pkts.push(build(
                ACTIVE_PORT,
                seq,
                bench.active_isn.wrapping_add(1),
                0x18,
                &payload,
            ));
            seq = seq.wrapping_add(MSS as u32);
        }
        let refs: Vec<&[u8]> = pkts.iter().map(|p| p.as_slice()).collect();
        let start = Instant::now();
        for chunk in refs.chunks(64) {
            bench.kernel.input_packets(chunk, bench.now);
        }
        let secs = start.elapsed().as_secs_f64();
        let up_bytes = bench.counters.data_bytes.get();
        println!(
            "idle={idle:3} upload batch64    : {:7.1} MB/s  ({:.2} us/pkt, data_events={}, pkt_batch_callbacks={}, batch_packets={}, delivered={}B)",
            mbps(up_bytes, secs),
            secs * 1e6 / packets as f64,
            bench.counters.data_events.get(),
            bench.counters.packet_callbacks.get(),
            bench.counters.batch_packets.get(),
            up_bytes,
        );
        assert_eq!(up_bytes, (packets * MSS) as u64, "批量上行交付不完整，基准无效");
        drop(pkts);

        // ---- 上行：逐包 input + 每包 poll 刷新定时器 ----
        // （Swift 小批/交互流量的模式：每批后 scheduleTimerRefresh）
        let mut bench = Bench::new(idle);
        let mut seq = 1001u32;
        let mut pkts = Vec::with_capacity(packets);
        for _ in 0..packets {
            pkts.push(build(
                ACTIVE_PORT,
                seq,
                bench.active_isn.wrapping_add(1),
                0x18,
                &payload,
            ));
            seq = seq.wrapping_add(MSS as u32);
        }
        let start = Instant::now();
        for pkt in &pkts {
            bench.kernel.input_packet(pkt, bench.now);
            std::hint::black_box(bench.kernel.poll(bench.now));
        }
        let secs = start.elapsed().as_secs_f64();
        let up_bytes = bench.counters.data_bytes.get();
        println!(
            "idle={idle:3} upload pkt+poll   : {:7.1} MB/s  ({:.2} us/pkt, delivered={}B)",
            mbps(up_bytes, secs),
            secs * 1e6 / packets as f64,
            up_bytes,
        );
        assert_eq!(up_bytes, (packets * MSS) as u64, "pkt+poll 上行交付不完整，基准无效");
        drop(pkts);

        // ---- 下行：send 8KB + 逐包 ACK 回收窗口 ----
        // chunk 须小于 tx 缓冲（默认 12KB）：此前 16KB
        // 只被接受 12KB、ACK 又确认了未发送字节，首轮后
        // 再无进展，bench 实际只测了 1 轮还报 MB/s。
        let rounds = 4_000usize;
        let chunk = vec![0xCDu8; 8 * 1024];
        let mut bench = Bench::new(idle);
        let mut ack_seq = bench.active_isn.wrapping_add(1);
        let mut acks = Vec::with_capacity(rounds);
        for _ in 0..rounds {
            ack_seq = ack_seq.wrapping_add(chunk.len() as u32);
            acks.push(build(ACTIVE_PORT, 1001, ack_seq, 0x10, &[]));
        }
        let start = Instant::now();
        let mut sent = 0u64;
        for ack in &acks {
            let n = bench
                .kernel
                .send(bench.active_id, &chunk, bench.now)
                .unwrap_or(0);
            sent += n as u64;
            bench.kernel.input_packet(ack, bench.now);
        }
        let secs = start.elapsed().as_secs_f64();
        assert_eq!(
            sent,
            (rounds * chunk.len()) as u64,
            "下行发送不完整，基准无效"
        );
        println!(
            "idle={idle:3} download send+ack : {:7.1} MB/s  ({:.2} us/8KB, pkt_batch_callbacks={}, batch_packets={}, sent={}B)",
            mbps(sent, secs),
            secs * 1e6 / rounds as f64,
            bench.counters.packet_callbacks.get(),
            bench.counters.batch_packets.get(),
            sent,
        );

        // ---- poll() 耗时（Swift 每批后刷新定时器调用）----
        let mut bench = Bench::new(idle);
        let iters = 2_000usize;
        let start = Instant::now();
        for _ in 0..iters {
            std::hint::black_box(bench.kernel.poll(bench.now));
        }
        let secs = start.elapsed().as_secs_f64();
        println!(
            "idle={idle:3} poll() cached     : {:7.1} ns/call",
            secs * 1e9 / iters as f64,
        );
    }
}
