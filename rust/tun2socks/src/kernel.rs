//! tun2socks 内核：用 smoltcp（any_ip 模式）终结 TUN 进来的 TCP 连接。
//!
//! 工作方式：
//! - 宿主（Swift）把 TUN 读到的 IPv4/IPv6 TCP 包逐个喂给
//!   [`Kernel::input_packet`]；UDP 包不要喂进来（仍走 Swift UDPRelay）。
//! - 内核在喂包前先窥探 TCP 头：遇到 SYN（无 ACK）且该目的端口还没有
//!   listen socket 时，动态新建一个 listen socket。smoltcp 接口开启
//!   any_ip，因此任意目的 IP 的 SYN 都会被对应端口的 listen socket
//!   接受，连接的本地端点即客户端原本的目的地址——这正是 tun2socks
//!   需要的「透明拦截」语义，无需 NAT 表。
//! - 连接状态变化以 [`Event`] 回调宿主：新连接（目的 IP/端口）、收到
//!   数据、读半关闭（客户端 FIN）、可写（发送缓冲腾出空间）、连接结束。
//! - 宿主用 [`Kernel::send`] 回送上游数据、[`Kernel::close_write`]
//!   半关闭、[`Kernel::abort`] 发 RST 拆除；内核生成的 IP 包经
//!   on_packet 回调交回宿主写入 packetFlow。
//!
//! 线程模型：内核不是 Sync 的，所有方法必须在同一串行队列上调用
//! （Swift 侧用一条 DispatchQueue 驱动）。回调在调用方线程上同步触发，
//! 且回调内**不得**重入内核任何方法（会造成借用冲突/逻辑死锁）；
//! 宿主应在回调里只登记状态、把后续动作投递到队列异步执行。
//!
//! 时间：所有方法接收宿主提供的单调毫秒时钟（now_ms），内核不读系统
//! 时钟。[`Kernel::poll`] 返回下一次需要 poll 的延迟（重传/超时/
//! TIME-WAIT 到期），宿主据此设定时器；喂包与发送内部已即时 pump，
//! 定时器只负责无流量时的重传与清理。
//!
//! 热路径与内存（Tunnel Extension 约 50MB jetsam 上限）：
//! - 喂包/send 只扫描该包/该连接对应的一个 socket（定向扫描），
//!   不再每包全扫全部连接；其它连接的定时器状态变化（重传超时、
//!   TIME-WAIT 到期等）在 [`Kernel::poll`] 的全扫中交付，宿主须
//!   按 poll 返回延迟驱动定时器（契约不变）。
//! - id / 四元组 / listen 端口都走索引表 O(1) 定位，索引只在连接
//!   建立/关闭时重建，不在每包路径上维护。
//! - TUN 包缓冲走有界池复用（rx 喂入与 tx 生成共用），稳态每包
//!   零分配（Data 事件的 Vec 除外，其所有权交给宿主）。
//! - 事件/回包的临时 Vec 复用容量，不每轮 pump 新分配；
//!   突发后闲置的容器/缓冲池容量在 poll 时回收，不常驻
//!   峰值内存。announce 只增量登记索引，整表重建仅在
//!   连接删除（下标左移）时发生。

use std::cell::RefCell;
use std::collections::{HashMap, VecDeque};
use std::hash::{BuildHasherDefault, Hasher};
use std::rc::Rc;

use smoltcp::iface::{Config, Interface, PollResult, SocketHandle, SocketSet};
use smoltcp::phy::{Checksum, ChecksumCapabilities, Device, DeviceCapabilities, Medium, RxToken, TxToken};
use smoltcp::socket::tcp;
use smoltcp::time::{Duration, Instant};
use smoltcp::wire::{HardwareAddress, IpAddress, IpCidr, IpListenEndpoint, Ipv4Address, Ipv6Address};

/// 连接结束原因。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CloseReason {
    /// 正常四次挥手 / TIME-WAIT 到期。
    Normal,
    /// 客户端发来 RST，或握手/连接被对端重置。
    Reset,
    /// 宿主调用 abort，或 SYN-RECEIVED 超时被内核回收。
    Aborted,
}

/// 内核 → 宿主的连接事件。回调顺序保证：同一连接先 NewConnection，
/// 其后 Data / ReadClosed / Writable 任意交错，最后恰好一次 Closed。
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    /// 新连接（SYN 已接受、SYN-ACK 已发出，握手可能尚未完成）。
    /// dst 为客户端原本的目的地址（可能是 Fake-IP，宿主负责还原域名）。
    NewConnection {
        id: u64,
        dst_addr: IpAddress,
        dst_port: u16,
        src_addr: IpAddress,
        src_port: u16,
    },
    /// 客户端发来的数据（已按序重组）。宿主应尽快转发上游；转发慢时
    /// 用 set_read_paused 施加背压，否则数据会在宿主侧无界堆积。
    Data { id: u64, data: Vec<u8> },
    /// 客户端已半关闭（FIN 且数据已全部交付）：宿主应半关闭上游写方向，
    /// 但仍可继续 send 回送数据，直到 Closed。
    ReadClosed { id: u64 },
    /// 此前 send 未被完全接受（缓冲满或握手未完成），现在可以重试 send。
    Writable { id: u64 },
    /// 连接彻底结束，此 id 不会再有任何事件。进入
    /// TIME-WAIT 时即发（Normal）并释放连接名额，
    /// socket 本体保留到 TIME-WAIT 到期处理重传 FIN，
    /// 但宿主侧连接已结束、不得再 send。
    Closed { id: u64, reason: CloseReason },
}

/// input_packet 的处理结果。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InputResult {
    /// 已喂给协议栈（可能产生回包/事件）。
    Accepted,
    /// 不是 TCP 包（宿主不应把 UDP 等喂进来；内核直接忽略）。
    NotTcp,
    /// 包格式非法（截断、分片、端口为 0、源/目的为组播或未指定等），丢弃。
    Malformed,
    /// 连接数已达上限，新 SYN 被丢弃（客户端会重传，届时可能成功）。
    DroppedFull,
}

/// 内核配置。默认值按 iOS Packet Tunnel 扩展内存上限（约 50MB）取舍：
/// 每连接 rx+tx 缓冲 16KB+32KB，256 连接全满时缓冲约 12MB。
/// TUN 是本地链路、RTT 近乎为零，16KB 接收窗口足够跑满。
#[derive(Debug, Clone)]
pub struct KernelConfig {
    /// TUN MTU，须与 NEPacketTunnelNetworkSettings.mtu 一致（默认 1500）。
    pub mtu: usize,
    /// 每连接接收缓冲（决定通告窗口）。
    pub rx_buffer_size: usize,
    /// 每连接发送缓冲（宿主 send 的背压点）。
    pub tx_buffer_size: usize,
    /// 最大并发连接数（不含 listen 备用 socket）。
    pub max_connections: usize,
    /// SYN-RECEIVED 状态最长存活时间，超时回收（防半开连接堆积）。
    pub syn_received_timeout_ms: i64,
    /// ISN 等随机数种子，宿主应每次启动传不同值。
    pub random_seed: u64,
}

impl Default for KernelConfig {
    fn default() -> Self {
        KernelConfig {
            mtu: 1500,
            rx_buffer_size: 16 * 1024,
            tx_buffer_size: 32 * 1024,
            max_connections: 256,
            syn_received_timeout_ms: 30_000,
            random_seed: 0,
        }
    }
}

/// 内核运行计数（诊断/内存定位用，借鉴 Usage Timeline 的思路：
/// 宿主每分钟采样一次，与 resident memory、活跃连接数一起记录，
/// 即可定位内存增长与流量/连接数的相关性）。全部为单调计数，
/// 热路径只做 u64 自增，无锁无分配。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct KernelStats {
    pub packets_in: u64,
    pub bytes_in: u64,
    pub packets_out: u64,
    pub bytes_out: u64,
    /// 经 Data 事件交付宿主的字节数（客户端 → 上游方向）。
    pub data_bytes_to_host: u64,
    /// 宿主 send 被内核接受的字节数（上游 → 客户端方向）。
    pub send_bytes_accepted: u64,
    pub connections_opened: u64,
    pub connections_closed: u64,
    pub peak_connections: u64,
    pub dropped_full: u64,
    pub dropped_malformed: u64,
    /// 全扫次数（poll 定时器路径）与定向扫描次数（每包路径）。
    pub full_scans: u64,
    pub targeted_scans: u64,
}

/// listen 备用 socket 上限：每个曾用过的目的端口至多留一个备用，
/// 超限时回收最旧的备用（活跃连接不受影响）。每个备用预分配
/// rx+tx 缓冲（默认 48KB），16 个上限即约 768KB 空闲占用；
/// 常见目的端口远少于 16，超限回收不影响正确性。
const MAX_LISTEN_SPARES: usize = 16;
/// 单次 Data 事件最大字节数。
const DATA_CHUNK: usize = 32 * 1024;
/// pump 内部迭代上限，防病态情况下无限循环占住串行队列。
const MAX_PUMP_ITERS: usize = 32;
/// 包缓冲池上限：96 个 ≤9KB 缓冲最坏约 864KB，MTU 1500 时约
/// 144KB。池满时多余缓冲直接释放，不无界囤积。
const MAX_POOLED_BUFFERS: usize = 96;
const MAX_POOLED_CAPACITY: usize = 9216;

/// 简单乘法哈希：键是顺序递增的 id 与已编码的四元组，
/// 不需要 SipHash 的抗碰撞性，省每包哈希成本。
#[derive(Default)]
struct FastHasher(u64);
impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ b as u64).wrapping_mul(0x0100_0000_01b3);
        }
    }
    #[inline]
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0 ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
        self.0 ^= self.0 >> 29;
    }
    #[inline]
    fn write_u128(&mut self, n: u128) {
        self.write_u64(n as u64);
        self.write_u64((n >> 64) as u64);
    }
    #[inline]
    fn write_u16(&mut self, n: u16) {
        self.write_u64(n as u64);
    }
    #[inline]
    fn finish(&self) -> u64 {
        self.0
    }
}
type FastMap<K, V> = HashMap<K, V, BuildHasherDefault<FastHasher>>;

/// 四元组索引键：地址编码进 u128（IPv4 低 32 位 + 版本标记）。
type TupleKey = (bool, u128, u16, u128, u16);

fn addr_key(addr: IpAddress) -> (bool, u128) {
    match addr {
        IpAddress::Ipv4(a) => (false, u32::from_be_bytes(a.octets()) as u128),
        IpAddress::Ipv6(a) => (true, u128::from_be_bytes(a.octets())),
    }
}

fn tuple_key(src: IpAddress, src_port: u16, dst: IpAddress, dst_port: u16) -> TupleKey {
    let (v6, s) = addr_key(src);
    let (_, d) = addr_key(dst);
    (v6, s, src_port, d, dst_port)
}

/// TUN 包缓冲池（单线程 Rc，内核本就 confined 在串行队列）。
type BufPool = Rc<RefCell<Vec<Vec<u8>>>>;

fn pool_take(pool: &BufPool) -> Vec<u8> {
    pool.borrow_mut().pop().unwrap_or_default()
}

fn pool_put(pool: &BufPool, mut buf: Vec<u8>) {
    if buf.capacity() > MAX_POOLED_CAPACITY {
        return;
    }
    buf.clear();
    let mut guard = pool.borrow_mut();
    if guard.len() < MAX_POOLED_BUFFERS {
        guard.push(buf);
    }
}

/// TUN 设备抽象：rx 队列由宿主喂包填充，tx 队列收集内核生成的包，
/// pump 结束后统一回调宿主，避免在 smoltcp poll 内部触发回调。
struct TunDevice {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    pool: BufPool,
    mtu: usize,
}

struct TunRxToken {
    buf: Vec<u8>,
    pool: BufPool,
}
impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        let result = f(&self.buf);
        pool_put(&self.pool, self.buf);
        result
    }
}

struct TunTxToken<'a> {
    tx: &'a mut Vec<Vec<u8>>,
    pool: BufPool,
}
impl TxToken for TunTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = pool_take(&self.pool);
        buf.clear();
        buf.resize(len, 0);
        let result = f(&mut buf);
        self.tx.push(buf);
        result
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRxToken;
    type TxToken<'a> = TunTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((
            TunRxToken {
                buf: packet,
                pool: self.pool.clone(),
            },
            TunTxToken {
                tx: &mut self.tx,
                pool: self.pool.clone(),
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken {
            tx: &mut self.tx,
            pool: self.pool.clone(),
        })
    }

    fn capabilities(&self) -> DeviceCapabilities {
        let mut caps = DeviceCapabilities::default();
        caps.medium = Medium::Ip;
        caps.max_transmission_unit = self.mtu;
        caps.max_burst_size = Some(64);
        // 发送时计算校验和；接收不校验——TUN 包来自本机内核、校验和
        // 本就正确，不校验可避免个别栈的校验和怪癖导致整连接被丢。
        let mut checksum = ChecksumCapabilities::default();
        checksum.ipv4 = Checksum::Tx;
        checksum.tcp = Checksum::Tx;
        checksum.udp = Checksum::None;
        checksum.icmpv4 = Checksum::None;
        checksum.icmpv6 = Checksum::None;
        caps.checksum = checksum;
        caps
    }
}

/// 一条连接（或一个 listen 备用 socket）的宿主侧状态。
struct Conn {
    id: u64,
    handle: SocketHandle,
    listen_port: u16,
    /// 是否已向宿主发过 NewConnection。
    announced: bool,
    announced_ms: i64,
    /// listen 备用创建时间（闲置回收用）。
    created_ms: i64,
    eof_emitted: bool,
    /// Closed 事件已发（TIME-WAIT 提前发或 Closed 态发）：
    /// 名额已释放，socket 回收时不得重复发/重复计数。
    closed_emitted: bool,
    read_paused: bool,
    /// 宿主有未被接受的 send 数据，缓冲腾空时需发 Writable。
    want_writable: bool,
    aborted_by_us: bool,
    prev_state: tcp::State,
    /// 已知四元组（announce 后填），供 SYN 去重/上限判断。
    src: Option<(IpAddress, u16)>,
    dst: Option<(IpAddress, u16)>,
}

/// pump 的扫描范围。
enum ScanScope {
    /// 全扫（poll 定时器路径：回收超时/TIME-WAIT 等无包触发的变化）。
    Full,
    /// 只扫一个连接（喂包/send 路径：只有该连接可能因本次操作变化；
    /// 其它连接的定时器变化等下一次 poll 全扫交付）。
    One(Option<usize>),
}

pub struct Kernel {
    config: KernelConfig,
    iface: Interface,
    device: TunDevice,
    sockets: SocketSet<'static>,
    conns: Vec<Conn>,
    /// id → conns 下标；四元组 → 下标；listen 端口 → 备用下标。
    /// 结构变化（建/删/announce）后重建，热路径只读。
    id_index: FastMap<u64, usize>,
    tuple_index: FastMap<TupleKey, usize>,
    spare_index: FastMap<u16, usize>,
    announced_count: usize,
    stats: KernelStats,
    events_scratch: Vec<Event>,
    next_id: u64,
    on_event: Box<dyn FnMut(Event)>,
    /// (完整 IP 包, IP 版本 4/6)
    on_packet: Box<dyn FnMut(&[u8], u8)>,
}

impl Kernel {
    pub fn new(
        config: KernelConfig,
        on_event: Box<dyn FnMut(Event)>,
        on_packet: Box<dyn FnMut(&[u8], u8)>,
    ) -> Kernel {
        // 配置钳制：宿主误传极端值时守住内存上限
        // （256 连接 × (16+32)KB ≈ 12MB 的设计预算；
        // 钳制后最坏 512 × (64+128)KB 仍由 max_connections
        // 与缓冲乘积决定，默认值不变）。
        let mut config = config;
        config.mtu = config.mtu.clamp(576, 9000);
        config.rx_buffer_size =
            config.rx_buffer_size.clamp(4096, 64 * 1024);
        config.tx_buffer_size =
            config.tx_buffer_size.clamp(4096, 128 * 1024);
        config.max_connections = config.max_connections.clamp(1, 512);
        config.syn_received_timeout_ms =
            config.syn_received_timeout_ms.clamp(1_000, 120_000);
        let mut device = TunDevice {
            rx: VecDeque::new(),
            tx: Vec::new(),
            pool: Rc::new(RefCell::new(Vec::new())),
            mtu: config.mtu.clamp(576, 9000),
        };
        let mut iface_config = Config::new(HardwareAddress::Ip);
        iface_config.random_seed = config.random_seed;
        let mut iface = Interface::new(iface_config, &mut device, Instant::from_millis(0));
        // any_ip：接受任意目的 IP 的包（透明拦截的核心）。
        iface.set_any_ip(true);
        // 接口地址仅作 any_ip 的锚点与默认路由网关：egress 需要路由
        // 命中才肯发包（has_neighbor 检查），故加 0.0.0.0/0、::/0
        // 经自身地址的默认路由。地址与 Swift 侧隧道虚拟地址一致。
        iface.update_ip_addrs(|addrs| {
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv4(Ipv4Address::new(10, 0, 0, 2)),
                32,
            ));
            let _ = addrs.push(IpCidr::new(
                IpAddress::Ipv6(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2)),
                128,
            ));
        });
        let _ = iface
            .routes_mut()
            .add_default_ipv4_route(Ipv4Address::new(10, 0, 0, 2));
        let _ = iface
            .routes_mut()
            .add_default_ipv6_route(Ipv6Address::new(0xfd00, 0, 0, 0, 0, 0, 0, 2));
        Kernel {
            config,
            iface,
            device,
            sockets: SocketSet::new(Vec::new()),
            conns: Vec::new(),
            id_index: FastMap::default(),
            tuple_index: FastMap::default(),
            spare_index: FastMap::default(),
            announced_count: 0,
            stats: KernelStats::default(),
            events_scratch: Vec::new(),
            next_id: 1,
            on_event,
            on_packet,
        }
    }

    /// 当前活跃连接数（已 announce 且未发 Closed，
    /// TIME-WAIT 中已释放名额者不计，不含 listen 备用）。
    pub fn connection_count(&self) -> usize {
        self.announced_count
    }

    /// 运行计数快照（诊断采样用）。
    pub fn stats(&self) -> KernelStats {
        self.stats
    }

    fn conn_idx(&self, id: u64) -> Option<usize> {
        self.id_index
            .get(&id)
            .copied()
            .filter(|&i| {
                self.conns[i].announced
                    && !self.conns[i].closed_emitted
            })
    }

    /// 结构变化后重建索引（连接建立/关闭/announce 时调用，
    /// 不在每包路径上）。
    fn rebuild_indexes(&mut self) {
        self.id_index.clear();
        self.tuple_index.clear();
        self.spare_index.clear();
        for (i, conn) in self.conns.iter().enumerate() {
            self.id_index.insert(conn.id, i);
            if let (Some((src, sp)), Some((dst, dp))) = (conn.src, conn.dst) {
                self.tuple_index.insert(tuple_key(src, sp, dst, dp), i);
            } else if !conn.announced {
                self.spare_index.entry(conn.listen_port).or_insert(i);
            }
        }
    }

    /// 喂入一个 TUN 读到的 IP 包。仅 TCP 包应喂入；其余返回 NotTcp。
    pub fn input_packet(&mut self, packet: &[u8], now_ms: i64) -> InputResult {
        let peek = match peek_tcp(packet) {
            Peek::NotTcp => return InputResult::NotTcp,
            Peek::Malformed => {
                self.stats.dropped_malformed += 1;
                return InputResult::Malformed;
            }
            Peek::Tcp(p) => p,
        };
        if peek.syn && !peek.ack {
            match self.prepare_for_syn(&peek, now_ms) {
                Ok(()) => {}
                Err(result) => {
                    if result == InputResult::DroppedFull {
                        self.stats.dropped_full += 1;
                    }
                    return result;
                }
            }
        }
        self.stats.packets_in += 1;
        self.stats.bytes_in += packet.len() as u64;
        // 定向扫描目标：已有连接按四元组定位；新 SYN 定位到将
        // 接受它的 listen 备用；未知四元组（smoltcp 回 RST）无目标。
        let focus = self
            .tuple_index
            .get(&tuple_key(peek.src, peek.src_port, peek.dst, peek.dst_port))
            .copied()
            .or_else(|| {
                if peek.syn && !peek.ack {
                    self.spare_index.get(&peek.dst_port).copied()
                } else {
                    None
                }
            });
        let mut buf = pool_take(&self.device.pool);
        buf.clear();
        buf.extend_from_slice(packet);
        self.device.rx.push_back(buf);
        self.pump(now_ms, ScanScope::One(focus));
        InputResult::Accepted
    }

    /// 驱动定时器（重传、keep-alive、TIME-WAIT、半开回收），
    /// 返回下一次 poll 的建议延迟毫秒数；None 表示无需定时器。
    pub fn poll(&mut self, now_ms: i64) -> Option<i64> {
        self.pump(now_ms, ScanScope::Full);
        self.reclaim_idle_spares(now_ms);
        self.trim_idle_capacities();
        let now = Instant::from_millis(now_ms);
        let mut delay = self
            .iface
            .poll_delay(now, &self.sockets)
            .map(|d| d.total_millis() as i64);
        // 半开回收是内核自有定时器，smoltcp 的 poll_delay 不包含它。
        for conn in &self.conns {
            if conn.announced
                && self.sockets.get::<tcp::Socket>(conn.handle).state()
                    == tcp::State::SynReceived
            {
                let remain = conn.announced_ms + self.config.syn_received_timeout_ms - now_ms;
                let remain = remain.max(0);
                delay = Some(delay.map_or(remain, |d| d.min(remain)));
            }
        }
        delay
    }

    /// 回送上游数据给客户端。返回被接受的字节数（可能小于 data 长度，
    /// 剩余部分等 Writable 事件后重试）；连接不存在/已不可写返回 None。
    /// 握手未完成时返回 Some(0) 并在可写时发 Writable。
    pub fn send(&mut self, id: u64, data: &[u8], now_ms: i64) -> Option<usize> {
        let idx = self.conn_idx(id)?;
        if data.is_empty() {
            return Some(0);
        }
        let handle = self.conns[idx].handle;
        let sock = self.sockets.get_mut::<tcp::Socket>(handle);
        match sock.send_slice(data) {
            Ok(n) => {
                self.stats.send_bytes_accepted += n as u64;
                if n < data.len() {
                    self.conns[idx].want_writable = true;
                }
                self.pump(now_ms, ScanScope::One(Some(idx)));
                Some(n)
            }
            Err(_) => {
                // InvalidState：SYN-RECEIVED 时数据先由宿主排队，
                // Established 后经 Writable 通知重试；其余状态视为已关闭。
                if sock.state() == tcp::State::SynReceived {
                    self.conns[idx].want_writable = true;
                    Some(0)
                } else {
                    None
                }
            }
        }
    }

    /// 半关闭写方向：已排队数据发完后发 FIN，仍可继续接收。
    pub fn close_write(&mut self, id: u64, now_ms: i64) -> bool {
        let Some(idx) = self.conn_idx(id) else {
            return false;
        };
        let handle = self.conns[idx].handle;
        self.sockets.get_mut::<tcp::Socket>(handle).close();
        self.pump(now_ms, ScanScope::One(Some(idx)));
        true
    }

    /// 立即拆除连接并向客户端发 RST（如规则 REJECT、上游建连失败）。
    pub fn abort(&mut self, id: u64, now_ms: i64) -> bool {
        let Some(idx) = self.conn_idx(id) else {
            return false;
        };
        self.conns[idx].aborted_by_us = true;
        let handle = self.conns[idx].handle;
        self.sockets.get_mut::<tcp::Socket>(handle).abort();
        self.pump(now_ms, ScanScope::One(Some(idx)));
        true
    }

    /// 背压：暂停/恢复交付该连接的 Data 事件。暂停期间数据留在
    /// smoltcp 接收缓冲里，窗口随之关闭，客户端自然降速。
    pub fn set_read_paused(&mut self, id: u64, paused: bool, now_ms: i64) -> bool {
        let Some(idx) = self.conn_idx(id) else {
            return false;
        };
        if self.conns[idx].read_paused != paused {
            self.conns[idx].read_paused = paused;
            if !paused {
                self.pump(now_ms, ScanScope::One(Some(idx)));
            }
        }
        true
    }

    // MARK: - 内部

    /// SYN 到达前确保有可接受它的 listen socket，并做上限/去重判断。
    fn prepare_for_syn(
        &mut self,
        peek: &TcpPeek,
        now_ms: i64,
    ) -> Result<(), InputResult> {
        // 同四元组已有连接（SYN 重传或端口复用）：
        if let Some(&i) = self
            .tuple_index
            .get(&tuple_key(peek.src, peek.src_port, peek.dst, peek.dst_port))
        {
            let state = self.sockets.get::<tcp::Socket>(self.conns[i].handle).state();
            if state == tcp::State::TimeWait {
                // 旧连接 TIME-WAIT 期间同四元组新 SYN：静默移除旧
                // socket（不发 RST，免得误杀新连接），按新连接处理。
                // Closed 通常已在进入 TIME-WAIT 时发过并释放
                // 名额；若尚未扫描到（状态刚变），在此补发，
                // 保证恰好一次且在新连接 NewConnection 之前。
                let handle = self.conns[i].handle;
                self.sockets.remove(handle);
                let removed = self.conns.remove(i);
                if removed.announced && !removed.closed_emitted {
                    self.announced_count -= 1;
                    self.stats.connections_closed += 1;
                    self.events_scratch.push(Event::Closed {
                        id: removed.id,
                        reason: CloseReason::Normal,
                    });
                }
                self.rebuild_indexes();
            } else {
                // SYN 重传：直接喂包，smoltcp 会重发 SYN-ACK。
                return Ok(());
            }
        }
        if self.announced_count >= self.config.max_connections {
            // 上面可能刚补发 Closed 到 scratch，DroppedFull
            // 路径不进 pump，先 flush 免得事件滞留。
            self.flush_events();
            return Err(InputResult::DroppedFull);
        }
        // 该端口已有 listen 备用则直接用；否则新建。
        let has_spare = self.spare_index.get(&peek.dst_port).is_some_and(|&i| {
            self.sockets.get::<tcp::Socket>(self.conns[i].handle).state()
                == tcp::State::Listen
        });
        if !has_spare {
            self.evict_oldest_spare_if_needed();
            self.create_listen_socket(peek.dst_port, now_ms);
        }
        Ok(())
    }

    fn create_listen_socket(&mut self, port: u16, now_ms: i64) {
        let mut sock = tcp::Socket::new(
            tcp::SocketBuffer::new(vec![0u8; self.config.rx_buffer_size]),
            tcp::SocketBuffer::new(vec![0u8; self.config.tx_buffer_size]),
        );
        // 本地链路关 Nagle 与延迟 ACK，换取低延迟；keep-alive + timeout
        // 组合回收「客户端消失但无 RST」的死连接（探活 120s、无响应
        // 180s 拆除）。timeout 同时覆盖 tx 数据长期无人确认的情形。
        sock.set_nagle_enabled(false);
        sock.set_ack_delay(None);
        sock.set_keep_alive(Some(Duration::from_secs(120)));
        sock.set_timeout(Some(Duration::from_secs(180)));
        if sock
            .listen(IpListenEndpoint {
                addr: None,
                port,
            })
            .is_err()
        {
            return;
        }
        let handle = self.sockets.add(sock);
        let id = self.next_id;
        self.next_id += 1;
        let idx = self.conns.len();
        self.conns.push(Conn {
            id,
            handle,
            listen_port: port,
            announced: false,
            announced_ms: 0,
            created_ms: now_ms,
            eof_emitted: false,
            closed_emitted: false,
            read_paused: false,
            want_writable: false,
            aborted_by_us: false,
            prev_state: tcp::State::Listen,
            src: None,
            dst: None,
        });
        self.id_index.insert(id, idx);
        self.spare_index.entry(port).or_insert(idx);
    }

    fn evict_oldest_spare_if_needed(&mut self) {
        // 一趟扫描计数并记最旧备用下标，不分配临时 Vec。
        let mut count = 0usize;
        let mut oldest: Option<usize> = None;
        for (i, c) in self.conns.iter().enumerate() {
            if !c.announced
                && self.sockets.get::<tcp::Socket>(c.handle).state() == tcp::State::Listen
            {
                count += 1;
                if oldest.is_none() {
                    oldest = Some(i);
                }
            }
        }
        if count >= MAX_LISTEN_SPARES {
            if let Some(idx) = oldest {
                let handle = self.conns[idx].handle;
                self.sockets.remove(handle);
                self.conns.remove(idx);
                self.rebuild_indexes();
            }
        }
    }

    /// 驱动协议栈并把回包/事件回调宿主，直到无新进展。
    /// 回调不在 smoltcp poll 内部触发，且回调期间不持有 socket 借用。
    fn pump(&mut self, now_ms: i64, scope: ScanScope) {
        let now = Instant::from_millis(now_ms);
        let mut scope = scope;
        for _ in 0..MAX_PUMP_ITERS {
            // smoltcp poll 内部已循环处理全部 ingress/egress，
            // 一次调用即排空；无需外层重复 poll 到 None。
            let changed = matches!(
                self.iface.poll(now, &mut self.device, &mut self.sockets),
                PollResult::SocketStateChanged
            );
            // 先交回包（如 SYN-ACK），再发事件（如 NewConnection）。
            // 回包缓冲回调后回池复用，tx Vec 容量保留。
            let mut packets = std::mem::take(&mut self.device.tx);
            for packet in packets.drain(..) {
                self.stats.packets_out += 1;
                self.stats.bytes_out += packet.len() as u64;
                let version = if packet.first().map(|b| b >> 4) == Some(6) {
                    6
                } else {
                    4
                };
                (self.on_packet)(&packet, version);
                pool_put(&self.device.pool, packet);
            }
            self.device.tx = packets;
            // 定向扫描且协议栈保证无状态变化时跳过扫描；
            // 全扫（poll）永远执行，回收无包触发的定时器变化。
            // 例外：close/abort/恢复读等本地状态变化不经 poll
            // 报告，调用方以 One(Some(idx)) 传入时 changed 可能
            // 为 false 但仍须扫描——故 One(Some) 不跳过，只有
            // One(None)（未知四元组）且无变化时才跳过。
            let needs_repoll = match &scope {
                ScanScope::Full => {
                    self.stats.full_scans += 1;
                    self.scan_all(now_ms)
                }
                ScanScope::One(Some(idx)) => {
                    self.stats.targeted_scans += 1;
                    self.scan_one(*idx, now_ms)
                }
                ScanScope::One(None) => {
                    let _ = changed;
                    false
                }
            };
            if !needs_repoll {
                break;
            }
            // 排空接收缓冲/回收半开后需要再 poll 把 ACK/RST 发出；
            // 后续轮次仍只扫同一目标（全扫保持全扫）。
            scope = match scope {
                ScanScope::Full => ScanScope::Full,
                ScanScope::One(idx) => ScanScope::One(idx),
            };
        }
    }

    /// 回收闲置 listen 备用 socket：每个备用预分配
    /// rx+tx 缓冲（默认 48KB），端口 churn 后长期闲置
    /// 的备用纯占内存。闲置 >120s 的备用在 poll 时
    /// 释放（下条同端口 SYN 会重建，正确性不受影响）。
    fn reclaim_idle_spares(&mut self, now_ms: i64) {
        const SPARE_IDLE_MS: i64 = 120_000;
        let mut idx = 0;
        let mut removed = false;
        while idx < self.conns.len() {
            let conn = &self.conns[idx];
            if !conn.announced
                && now_ms - conn.created_ms > SPARE_IDLE_MS
                && self.sockets.get::<tcp::Socket>(conn.handle).state()
                    == tcp::State::Listen
            {
                let handle = conn.handle;
                self.sockets.remove(handle);
                self.conns.remove(idx);
                removed = true;
            } else {
                idx += 1;
            }
        }
        if removed {
            self.rebuild_indexes();
        }
    }

    /// 回收突发流量后闲置的容器容量：连接/事件/回包容器
    /// 与包缓冲池只涨不缩时，峰值内存会常驻到扩展被
    /// jetsam（上限约 50MB）；poll（定时器路径、非每包）
    /// 时把明显过剩的容量还给分配器。阈值留足余量，
    /// 稳态流量下不触发反复扩缩。
    fn trim_idle_capacities(&mut self) {
        if self.conns.capacity() > 64
            && self.conns.len() * 4 < self.conns.capacity()
        {
            self.conns.shrink_to_fit();
        }
        for map_len_cap in [
            (self.id_index.len(), self.id_index.capacity()),
            (self.tuple_index.len(), self.tuple_index.capacity()),
            (self.spare_index.len(), self.spare_index.capacity()),
        ] {
            let (len, cap) = map_len_cap;
            if cap > 64 && len * 4 < cap {
                // 三张表同口径判断，任一过剩则一并回收
                // （shrink 本身只在 poll 路径、且过剩才走）。
                self.id_index.shrink_to_fit();
                self.tuple_index.shrink_to_fit();
                self.spare_index.shrink_to_fit();
                break;
            }
        }
        if self.events_scratch.capacity() > 128 {
            self.events_scratch.shrink_to_fit();
        }
        if self.device.tx.capacity() > 128 {
            self.device.tx.shrink_to_fit();
        }
        // 包缓冲池：稳态保留 32 个足够复用，多余的释放
        // （池上限 96 个、最坏约 864KB，见 MAX_POOLED_*）。
        let mut pool = self.device.pool.borrow_mut();
        if pool.len() > 32 {
            pool.truncate(32);
        }
        if pool.capacity() > 64 {
            pool.shrink_to_fit();
        }
    }

    /// 全扫全部 socket，生成事件并回收已结束连接。
    /// 返回是否需要再 poll 一轮。
    fn scan_all(&mut self, now_ms: i64) -> bool {
        let mut needs_repoll = false;
        let mut idx = 0;
        while idx < self.conns.len() {
            let (repoll, removed) = self.scan_conn(idx, now_ms);
            needs_repoll |= repoll;
            if !removed {
                idx += 1;
            }
            // removed 时 conns 已左移，同一 idx 是下一条连接。
        }
        self.flush_events();
        needs_repoll
    }

    /// 定向扫描一个连接。返回是否需要再 poll 一轮。
    fn scan_one(&mut self, idx: usize, now_ms: i64) -> bool {
        if idx >= self.conns.len() {
            return false;
        }
        let (needs_repoll, _) = self.scan_conn(idx, now_ms);
        self.flush_events();
        needs_repoll
    }

    fn flush_events(&mut self) {
        let mut events = std::mem::take(&mut self.events_scratch);
        for event in events.drain(..) {
            (self.on_event)(event);
        }
        self.events_scratch = events;
    }

    /// 扫描一条连接：announce / 排空数据 / EOF / 可写 / 关闭回收。
    /// 事件写入 events_scratch（由调用方 flush）；返回
    /// (是否需要再 poll, 本连接是否已被移除)。
    fn scan_conn(&mut self, idx: usize, now_ms: i64) -> (bool, bool) {
        let handle = self.conns[idx].handle;
        let state = self.sockets.get::<tcp::Socket>(handle).state();
        let mut needs_repoll = false;
        let mut structure_changed = false;

        // 半开回收：SYN-RECEIVED 超时仍未完成握手。
        if self.conns[idx].announced
            && state == tcp::State::SynReceived
            && now_ms - self.conns[idx].announced_ms > self.config.syn_received_timeout_ms
        {
            self.conns[idx].aborted_by_us = true;
            self.sockets.get_mut::<tcp::Socket>(handle).abort();
            return (true, false);
        }

        // 新连接 announce（SYN 已被 listen socket 接受）。
        if !self.conns[idx].announced
            && !matches!(state, tcp::State::Listen | tcp::State::Closed)
        {
            let sock = self.sockets.get::<tcp::Socket>(handle);
            if let (Some(local), Some(remote)) = (sock.local_endpoint(), sock.remote_endpoint()) {
                let conn = &mut self.conns[idx];
                conn.announced = true;
                conn.announced_ms = now_ms;
                conn.dst = Some((local.addr, local.port));
                conn.src = Some((remote.addr, remote.port));
                self.announced_count += 1;
                self.stats.connections_opened += 1;
                self.stats.peak_connections = self
                    .stats
                    .peak_connections
                    .max(self.announced_count as u64);
                structure_changed = true;
                self.events_scratch.push(Event::NewConnection {
                    id: conn.id,
                    dst_addr: local.addr,
                    dst_port: local.port,
                    src_addr: remote.addr,
                    src_port: remote.port,
                });
            }
        }

        if self.conns[idx].announced {
            // 排空接收数据（背压暂停时跳过）。
            if !self.conns[idx].read_paused {
                loop {
                    let sock = self.sockets.get_mut::<tcp::Socket>(handle);
                    if !sock.can_recv() {
                        break;
                    }
                    // Data Vec 从包缓冲池取（容量复用；
                    // 所有权交宿主后不回池，池靠 tx/rx
                    // 回包持续补充）。
                    let pool = self.device.pool.clone();
                    match sock.recv(|buf| {
                        let n = buf.len().min(DATA_CHUNK);
                        let mut data = pool_take(&pool);
                        data.clear();
                        data.extend_from_slice(&buf[..n]);
                        (n, data)
                    }) {
                        Ok(data) if !data.is_empty() => {
                            self.stats.data_bytes_to_host += data.len() as u64;
                            self.events_scratch.push(Event::Data {
                                id: self.conns[idx].id,
                                data,
                            });
                            needs_repoll = true; // 窗口更新 ACK
                        }
                        _ => break,
                    }
                }
            }
            let sock = self.sockets.get::<tcp::Socket>(handle);
            // 读半关闭：数据已排空且对端不再发送（FIN 语义）。
            // Closed 状态不发 ReadClosed：abort/RST 只发 Closed，
            // 避免宿主误把重置当正常 EOF 继续等上游数据。
            if !self.conns[idx].eof_emitted
                && !sock.can_recv()
                && !sock.may_recv()
                && !matches!(
                    state,
                    tcp::State::Listen | tcp::State::SynReceived | tcp::State::Closed
                )
            {
                self.conns[idx].eof_emitted = true;
                self.events_scratch.push(Event::ReadClosed {
                    id: self.conns[idx].id,
                });
            }
            // 可写通知。
            if self.conns[idx].want_writable && sock.can_send() {
                self.conns[idx].want_writable = false;
                self.events_scratch.push(Event::Writable {
                    id: self.conns[idx].id,
                });
            }
        }

        // 进入 TIME-WAIT 即发 Closed 并释放名额：此前
        // Closed 要等 TIME-WAIT 到期（10s）才发，期间
        // 连接占 max_connections 名额、宿主上游资源不
        // 释放，连接 churn 时新 SYN 被 DroppedFull。
        // socket 保留处理重传 FIN，到期回收不重复发。
        if state == tcp::State::TimeWait
            && self.conns[idx].announced
            && !self.conns[idx].closed_emitted
        {
            self.conns[idx].closed_emitted = true;
            self.announced_count -= 1;
            self.stats.connections_closed += 1;
            self.events_scratch.push(Event::Closed {
                id: self.conns[idx].id,
                reason: CloseReason::Normal,
            });
        }

        if state == tcp::State::Closed {
            if self.conns[idx].announced
                && !self.conns[idx].closed_emitted
            {
                let reason = if self.conns[idx].aborted_by_us {
                    CloseReason::Aborted
                } else if matches!(
                    self.conns[idx].prev_state,
                    tcp::State::TimeWait | tcp::State::LastAck | tcp::State::Closing
                ) {
                    CloseReason::Normal
                } else {
                    CloseReason::Reset
                };
                self.events_scratch.push(Event::Closed {
                    id: self.conns[idx].id,
                    reason,
                });
                self.announced_count -= 1;
                self.stats.connections_closed += 1;
            }
            // Closed socket 的 RST（如有）已在本轮 pump 的 poll
            // egress 阶段发出，此时移除安全。
            self.sockets.remove(handle);
            self.conns.remove(idx);
            self.rebuild_indexes();
            return (needs_repoll, true);
        }
        self.conns[idx].prev_state = state;
        if structure_changed {
            // announce 不改变 conns 下标，只需增量登记四元组
            // 并摘掉该端口的备用登记（本 socket 已不是备用，
            // 下一条同端口 SYN 要能新建备用）。旧实现每条
            // 连接建立都整表重建三张索引（O(连接数) 哈希
            // 插入），连接 churn 高时白白烧串行队列；
            // 只有删除（下标左移）才需要 rebuild_indexes。
            let conn = &self.conns[idx];
            if let (Some((src, sp)), Some((dst, dp))) = (conn.src, conn.dst) {
                self.tuple_index
                    .insert(tuple_key(src, sp, dst, dp), idx);
            }
            if self.spare_index.get(&conn.listen_port) == Some(&idx) {
                self.spare_index.remove(&conn.listen_port);
            }
        }
        (needs_repoll, false)
    }
}

// MARK: - TCP 头窥探（SYN 拦截用，不做完整解析）

struct TcpPeek {
    src: IpAddress,
    dst: IpAddress,
    src_port: u16,
    dst_port: u16,
    syn: bool,
    ack: bool,
}

enum Peek {
    Tcp(TcpPeek),
    NotTcp,
    Malformed,
}

fn peek_tcp(packet: &[u8]) -> Peek {
    let Some(first) = packet.first() else {
        return Peek::Malformed;
    };
    match first >> 4 {
        4 => peek_tcp_ipv4(packet),
        6 => peek_tcp_ipv6(packet),
        _ => Peek::Malformed,
    }
}

fn peek_tcp_ipv4(packet: &[u8]) -> Peek {
    if packet.len() < 20 {
        return Peek::Malformed;
    }
    let ihl = (packet[0] & 0x0F) as usize * 4;
    if ihl < 20 || packet.len() < ihl {
        return Peek::Malformed;
    }
    if packet[9] != 6 {
        return Peek::NotTcp;
    }
    let total_len = u16::from_be_bytes([packet[2], packet[3]]) as usize;
    if total_len < ihl || total_len > packet.len() {
        return Peek::Malformed;
    }
    // 分片包不重组（smoltcp 未启用 fragmentation）：直接丢弃。
    let frag = u16::from_be_bytes([packet[6], packet[7]]);
    if frag & 0x2000 != 0 || frag & 0x1FFF != 0 {
        return Peek::Malformed;
    }
    let src = Ipv4Address::new(packet[12], packet[13], packet[14], packet[15]);
    let dst = Ipv4Address::new(packet[16], packet[17], packet[18], packet[19]);
    if src.is_unspecified() || src.is_multicast() || dst.is_unspecified() || dst.is_multicast()
        || dst.is_broadcast()
    {
        return Peek::Malformed;
    }
    peek_tcp_header(
        &packet[ihl..total_len],
        IpAddress::Ipv4(src),
        IpAddress::Ipv4(dst),
    )
}

fn peek_tcp_ipv6(packet: &[u8]) -> Peek {
    if packet.len() < 40 {
        return Peek::Malformed;
    }
    let payload_len = u16::from_be_bytes([packet[4], packet[5]]) as usize;
    if 40 + payload_len > packet.len() {
        return Peek::Malformed;
    }
    let end = 40 + payload_len;
    let mut src_bytes = [0u8; 16];
    let mut dst_bytes = [0u8; 16];
    src_bytes.copy_from_slice(&packet[8..24]);
    dst_bytes.copy_from_slice(&packet[24..40]);
    let src = Ipv6Address::from(src_bytes);
    let dst = Ipv6Address::from(dst_bytes);
    if src.is_unspecified() || src.is_multicast() || dst.is_unspecified() || dst.is_multicast() {
        return Peek::Malformed;
    }
    // 走扩展头链找到 TCP 头（与 Swift IPPacket 的判定保持一致，
    // 否则带扩展头的 SYN 会漏建 listen socket 而被协议栈丢弃）。
    let mut next_header = packet[6];
    let mut offset = 40usize;
    loop {
        match next_header {
            6 => {
                return peek_tcp_header(
                    &packet[offset..end],
                    IpAddress::Ipv6(src),
                    IpAddress::Ipv6(dst),
                )
            }
            // Hop-by-Hop / Routing / Destination Options：(len+1)*8
            0 | 43 | 60 => {
                if offset + 2 > end {
                    return Peek::Malformed;
                }
                let ext_len = (packet[offset + 1] as usize + 1) * 8;
                next_header = packet[offset];
                offset += ext_len;
                if offset > end {
                    return Peek::Malformed;
                }
            }
            // Fragment：固定 8 字节；真分片（offset/M 置位）丢弃。
            44 => {
                if offset + 8 > end {
                    return Peek::Malformed;
                }
                let frag_field =
                    u16::from_be_bytes([packet[offset + 2], packet[offset + 3]]);
                if frag_field & 0xFFF9 != 0 {
                    return Peek::Malformed;
                }
                next_header = packet[offset];
                offset += 8;
            }
            // AH：(len+2)*4
            51 => {
                if offset + 2 > end {
                    return Peek::Malformed;
                }
                let ext_len = (packet[offset + 1] as usize + 2) * 4;
                next_header = packet[offset];
                offset += ext_len;
                if offset > end {
                    return Peek::Malformed;
                }
            }
            _ => return Peek::NotTcp,
        }
    }
}

fn peek_tcp_header(segment: &[u8], src: IpAddress, dst: IpAddress) -> Peek {
    if segment.len() < 20 {
        return Peek::Malformed;
    }
    let src_port = u16::from_be_bytes([segment[0], segment[1]]);
    let dst_port = u16::from_be_bytes([segment[2], segment[3]]);
    if src_port == 0 || dst_port == 0 {
        return Peek::Malformed;
    }
    let flags = segment[13];
    Peek::Tcp(TcpPeek {
        src,
        dst,
        src_port,
        dst_port,
        syn: flags & 0x02 != 0,
        ack: flags & 0x10 != 0,
    })
}
