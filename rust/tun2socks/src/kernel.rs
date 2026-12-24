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
//! - 连接按最少负载分到 16 个分片（每分片一份 smoltcp
//!   Interface + SocketSet）：smoltcp 的 ingress accepts 扫描与
//!   egress dispatch 都是 O(分片内 socket 数)，喂包/send 只
//!   poll 目标连接所在分片，不再每包扫全部连接；宿主侧事件
//!   扫描同样只扫被触及的连接。其它连接的定时器状态变化
//!   （重传超时、TIME-WAIT 到期等）在 [`Kernel::poll`] 的
//!   全扫中交付，宿主须按 poll 返回延迟驱动定时器（契约不变）。
//! - [`Kernel::input_packets`] 批量喂包：同分片多包只 poll
//!   一次；回包可经批量回调一次交付多包（见
//!   [`Kernel::set_packet_batch_callback`]）。
//! - poll 截止时间缓存：未到期时 poll 直接返回剩余延迟、
//!   不做全扫（定向活动把截止保守拉近到 250ms 内，smoltcp
//!   最小 RTO 为 1s，不会错过重传/探活定时器）。
//! - id / 四元组 / listen 端口都走索引表 O(1) 定位，索引只在连接
//!   建立/关闭时增量维护（删除为 swap_remove + 修正被搬者），
//!   不在每包路径上维护、也无整表重建。
//! - rx 包以借用切片零拷贝喂入（pump 同步消费、不保存
//!   引用），tx 生成缓冲走有界池复用，稳态每包零分配
//!   （Data 事件的 Vec 除外，其所有权交给宿主；Data
//!   排空合并环形缓冲回绕分段，一轮至多一个事件/16KB）。
//! - 事件/回包的临时 Vec 复用容量，不每轮 pump 新分配；
//!   突发后闲置的容器/缓冲池容量在 poll 时回收，不常驻
//!   峰值内存。上传排空后仅当接收队列曾过半才 repoll 发
//!   窗口更新（否则搭下一包 ACK）；Writable 等发送缓冲
//!   腾出足够空间才通知，避免逐 ACK 乒乓小 send。

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};
use std::rc::Rc;

use smoltcp::iface::{Config, Interface, SocketHandle, SocketSet};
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

/// input_packets 一批的处理计数（与逐包 InputResult 一一对应汇总）。
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
pub struct BatchCounts {
    pub accepted: u32,
    pub not_tcp: u32,
    pub malformed: u32,
    pub dropped_full: u32,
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
/// 每连接 rx 8KB + tx 12KB，128 连接全满时缓冲约 2.5MB。
/// TUN 是本地链路、RTT 近乎为零，8KB 接收窗口足够跑满
/// 上传；tx 略大保下载突发不被宿主 send 背压频繁打断。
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
            rx_buffer_size: 8 * 1024,
            tx_buffer_size: 12 * 1024,
            max_connections: 128,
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
    /// 批量喂包调用次数与批量回包回调次数（验证批处理是否生效）。
    pub input_batch_calls: u64,
    pub packet_batch_callbacks: u64,
}

/// listen 备用 socket 上限：每个曾用过的目的端口至多留一个备用，
/// 超限时回收最旧的备用（活跃连接不受影响）。每个备用预分配
/// rx+tx 缓冲（默认 20KB），4 个上限即约 80KB 空闲占用；
/// 常见目的端口（443/80/53 等）远少于 4 个常驻备用，
/// 超限回收最旧备用、新 SYN 时按需重建，不影响正确性。
const MAX_LISTEN_SPARES: usize = 4;
/// 单次 Data 事件最大字节数。
const DATA_CHUNK: usize = 16 * 1024;
/// pump 内部迭代上限，防病态情况下无限循环占住串行队列。
const MAX_PUMP_ITERS: usize = 32;
/// 包缓冲池上限：96 个 ≤9KB 缓冲最坏约 864KB，MTU 1500 时约
/// 144KB。池满时多余缓冲直接释放，不无界囤积。
const MAX_POOLED_BUFFERS: usize = 32;
const MAX_POOLED_CAPACITY: usize = 2048;
/// 分片数：256 连接上限时每分片约 16 个 socket，smoltcp
/// ingress/egress 扫描从 O(256) 降到 O(16)。分片本身的
/// 固定开销是 16 份 Interface（地址/路由小表）+ SocketSet
/// 容量，合计远小于一条连接的 rx+tx 缓冲（32KB）；listen
/// 备用 socket 按 (分片, 端口) 建、总数仍受
/// MAX_LISTEN_SPARES 上限约束，不随分片数放大。
const SHARD_COUNT: usize = 16;
/// 定向活动（喂包/send 等）把下一次全扫截止保守拉近的
/// 上限：smoltcp 最小 RTO 1s（RTTE_MIN_RTO）、零窗口探活
/// 用 RTO、TIME-WAIT 10s、keep-alive/timeout 由本内核设
/// 120s/180s、半开回收下限 1s，均远大于 250ms；延迟 ACK
/// 已关闭。故未到期跳过全扫不会错过任何定时器，只是把
/// 精确截止的计算推迟到 250ms 后的那次全扫。
const FULL_POLL_PULL_IN_MS: i64 = 250;
/// 批量喂包单次 pump 的包数/字节上限：封顶 rx 队列拷贝与
/// 单轮回包（ACK）数量，控制串行队列占用与瞬时内存；
/// 超限的批次在内核内切分顺序处理，语义不变。
const MAX_BATCH_PACKETS: usize = 64;
const MAX_BATCH_BYTES: usize = 256 * 1024;

/// 简单乘法哈希：键是顺序递增的 id 与已编码的四元组，
/// 不需要 SipHash 的抗碰撞性，省每包哈希成本。每轮只做
/// xor+乘，雪崩混合集中到 finish 做一次 splitmix64
/// 收尾（hashbrown 取高位做控制字节，收尾保证高位质量；
/// 旧实现每轮都 xor-shift，四元组键要多付 6 次）。
#[derive(Default)]
struct FastHasher(u64);
impl Hasher for FastHasher {
    #[inline]
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.write_u64(b as u64);
        }
    }
    #[inline]
    fn write_u8(&mut self, n: u8) {
        self.write_u64(n as u64);
    }
    #[inline]
    fn write_u64(&mut self, n: u64) {
        self.0 = (self.0 ^ n).wrapping_mul(0x9e37_79b9_7f4a_7c15);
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
        let mut z = self.0;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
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

/// TUN 设备抽象：rx 直接借用宿主本次喂入的包切片（pump
/// 同步完成、切片在整个 pump 期间有效，内核不保存引用），
/// tx 队列收集内核生成的包，pump 后统一回调宿主，避免在
/// smoltcp poll 内部触发回调。此前每包先把整包拷进池缓冲
/// 再喂 smoltcp（上传路径多一次整包 memcpy + 两次 Rc
/// 克隆/包），借用后上传只剩 smoltcp 入环与 Data 交付
/// 两次必要拷贝；panic 展开时设备随栈帧销毁，不留悬垂引用。
struct TunDevice<'p> {
    rx: &'p [&'p [u8]],
    rx_pos: usize,
    tx: Vec<Vec<u8>>,
    pool: BufPool,
    mtu: usize,
}

struct TunRxToken<'p> {
    buf: &'p [u8],
}
impl RxToken for TunRxToken<'_> {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(self.buf)
    }
}

struct TunTxToken<'a> {
    tx: &'a mut Vec<Vec<u8>>,
    pool: &'a BufPool,
}
impl TxToken for TunTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = pool_take(&self.pool);
        buf.clear();
        if buf.capacity() < len {
            // clear 后 len=0，reserve_exact(len) 保证
            // capacity >= len。
            buf.reserve_exact(len);
        }
        // SAFETY: 不清零直接 set_len，省每包一次 memset
        // （MTU 1500 时约 1.5KB）。smoltcp 的 dispatch_ip
        // 按 ip 头 + payload 的精确总长调用 consume，
        // IpRepr/TcpRepr::emit 逐字段写满整个缓冲
        // （无 options 时头长固定、字段无空洞），f 返回
        // 后缓冲无未初始化字节。若 f panic，buf 在展开
        // 中被 drop，Vec<u8> drop 不读元素，安全。
        unsafe { buf.set_len(len) };
        let result = f(&mut buf);
        self.tx.push(buf);
        result
    }
}

impl<'p> Device for TunDevice<'p> {
    type RxToken<'a> = TunRxToken<'p>
    where
        Self: 'a;
    type TxToken<'a> = TunTxToken<'a>
    where
        Self: 'a;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = *self.rx.get(self.rx_pos)?;
        self.rx_pos += 1;
        Some((
            TunRxToken { buf: packet },
            TunTxToken {
                tx: &mut self.tx,
                pool: &self.pool,
            },
        ))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken {
            tx: &mut self.tx,
            pool: &self.pool,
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
    /// 所属分片（socket 在 socket_sets[shard] 里，handle 只在
    /// 该分片内有意义）；连接存活期不变。
    shard: usize,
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
    /// 宿主未被接受的 send 字节数（0 = 无待发）。发送
    /// 缓冲腾出足够空间（见 scan_conn 阈值）时发 Writable；
    /// 只记字节数不记数据本身，数据仍由宿主持有。
    want_writable_bytes: usize,
    aborted_by_us: bool,
    prev_state: tcp::State,
    /// 已知四元组（announce 后填），供 SYN 去重/上限判断。
    src: Option<(IpAddress, u16)>,
    dst: Option<(IpAddress, u16)>,
}

/// pump 的扫描范围。Many 借用调用方的 touched 表：
/// 此前每切片 clone 一份 Vec（batch64 按接收窗口切片
/// 约 5 片/组，即每批 5 次分配+拷贝），借用后零分配。
enum ScanScope<'a> {
    /// 全扫（poll 定时器路径：回收超时/TIME-WAIT 等无包触发的变化）。
    Full,
    /// 只扫一个连接（喂包/send 路径：只有该连接可能因本次操作变化；
    /// 其它连接的定时器变化等下一次 poll 全扫交付）。
    One(Option<usize>),
    /// 只扫批量喂包触及的连接（以 id 记：扫描中删除连接会
    /// swap_remove 搬动下标，id 定位不受影响）。
    Many(&'a [u64]),
}

/// 批量喂包按分片分组攒的包与被触及连接 id。
/// 包以在当前 chunk 内的下标记（而非借用切片），
/// 使分组表可作 Kernel scratch 跨批复用容量，
/// 免每批新建 groups/pending 与每组两个 Vec 分配。
struct BatchGroup {
    shard: usize,
    /// (包下标, 目标连接 id)：flush 时按连接字节数
    /// 切片，避免整批 ingress 超过单连接接收窗口
    /// 被丢弃。
    packets: Vec<(usize, Option<u64>)>,
    touched: Vec<u64>,
}

pub struct Kernel {
    config: KernelConfig,
    /// 每分片一份 Interface + SocketSet（配置完全一致）；
    /// tx 队列与包缓冲池全分片共享，rx 不再存队列——
    /// pump 时以借用切片临时组装 TunDevice（见 TunDevice）。
    ifaces: Vec<Interface>,
    tx_packets: Vec<Vec<u8>>,
    pool: BufPool,
    socket_sets: Vec<SocketSet<'static>>,
    /// 每分片的 conns 数（含 listen 备用），新 SYN 按最少
    /// 负载选分片；只在建/删连接时增减。
    shard_loads: [usize; SHARD_COUNT],
    conns: Vec<Conn>,
    /// id → conns 下标；四元组 → 下标；(分片, listen 端口)
    /// → 备用下标。结构变化（建/删/announce）时增量维护，
    /// 热路径只读。
    id_index: FastMap<u64, usize>,
    tuple_index: FastMap<TupleKey, usize>,
    spare_index: FastMap<(usize, u16), usize>,
    announced_count: usize,
    /// listen 备用 socket 数（未 announce 的 conns）。
    /// 维护计数使「新端口 SYN 是否需回收最旧备用」
    /// 免于每 SYN 全扫 conns；只在建/announce/删除时增减。
    spare_count: usize,
    /// 本轮全扫中 SYN-RECEIVED 连接的最早回收截止与
    /// listen 备用最早闲置回收截止（scan_all 开始时清零、
    /// scan_conn/scan_all 更新），poll 据此算定时器延迟，
    /// 免于再单独扫一趟 conns。
    syn_deadline_min: Option<i64>,
    spare_deadline_min: Option<i64>,
    /// 下一次必须全扫的截止时刻（poll 缓存）：全扫后按
    /// 精确 poll_delay 计算；定向活动只把它拉近到
    /// now+FULL_POLL_PULL_IN_MS 之内。None = 无任何定时器。
    next_full_poll_ms: Option<i64>,
    stats: KernelStats,
    events_scratch: Vec<Event>,
    /// 批量喂包分组 scratch（容量跨批复用；使用时
    /// take 出、批末放回，见 input_packets_chunk）。
    batch_groups_scratch: Vec<BatchGroup>,
    batch_pending_syns_scratch: Vec<(TupleKey, usize, u64)>,
    /// 已 flush 分组的内层 Vec 池（上限分片数）：
    /// 新组从池取容量，免每批每组两次分配。
    batch_group_vec_pool:
        Vec<(Vec<(usize, Option<u64>)>, Vec<u64>)>,
    next_id: u64,
    on_event: Box<dyn FnMut(Event)>,
    /// (完整 IP 包, IP 版本 4/6)
    on_packet: Box<dyn FnMut(&[u8], u8)>,
    /// 批量回包回调：设置后回包只经它交付（一轮 pump 的
    /// 全部回包一次回调），on_packet 不再触发。
    on_packet_batch: Option<Box<dyn FnMut(&[(&[u8], u8)])>>,
}

impl Kernel {
    pub fn new(
        config: KernelConfig,
        on_event: Box<dyn FnMut(Event)>,
        on_packet: Box<dyn FnMut(&[u8], u8)>,
    ) -> Kernel {
        // 配置钳制：宿主误传极端值时守住内存上限
        // （192 连接 × (16+16)KB ≈ 6MB 的设计预算；
        // 钳制后最坏 512 × (64+128)KB 仍由 max_connections
        // 与缓冲乘积决定，默认值不变）。
        let mut config = config;
        config.mtu = config.mtu.clamp(576, 9000);
        config.rx_buffer_size =
            config.rx_buffer_size.clamp(4096, 32 * 1024);
        config.tx_buffer_size =
            config.tx_buffer_size.clamp(4096, 32 * 1024);
        config.max_connections = config.max_connections.clamp(1, 128);
        config.syn_received_timeout_ms =
            config.syn_received_timeout_ms.clamp(1_000, 120_000);
        let pool: BufPool = Rc::new(RefCell::new(Vec::new()));
        // 仅供 Interface::new 读取 capabilities 的临时设备。
        let mut device = TunDevice {
            rx: &[],
            rx_pos: 0,
            tx: Vec::new(),
            pool: pool.clone(),
            mtu: config.mtu,
        };
        // 每分片一份同配置 Interface。random_seed 按分片
        // 派生，避免各分片 ISN 序列同源相关。
        let ifaces = (0..SHARD_COUNT)
            .map(|shard| {
                let mut iface_config = Config::new(HardwareAddress::Ip);
                iface_config.random_seed = config
                    .random_seed
                    .wrapping_add((shard as u64).wrapping_mul(0x9e37_79b9_7f4a_7c15));
                let mut iface =
                    Interface::new(iface_config, &mut device, Instant::from_millis(0));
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
                let _ = iface.routes_mut().add_default_ipv6_route(Ipv6Address::new(
                    0xfd00, 0, 0, 0, 0, 0, 0, 2,
                ));
                iface
            })
            .collect();
        Kernel {
            config,
            ifaces,
            tx_packets: Vec::new(),
            pool,
            socket_sets: (0..SHARD_COUNT)
                .map(|_| SocketSet::new(Vec::new()))
                .collect(),
            shard_loads: [0; SHARD_COUNT],
            conns: Vec::new(),
            id_index: FastMap::default(),
            tuple_index: FastMap::default(),
            spare_index: FastMap::default(),
            announced_count: 0,
            spare_count: 0,
            syn_deadline_min: None,
            spare_deadline_min: None,
            next_full_poll_ms: None,
            stats: KernelStats::default(),
            events_scratch: Vec::new(),
            batch_groups_scratch: Vec::new(),
            batch_pending_syns_scratch: Vec::new(),
            batch_group_vec_pool: Vec::new(),
            next_id: 1,
            on_event,
            on_packet,
            on_packet_batch: None,
        }
    }

    /// 设置批量回包回调：设置后一轮 pump 生成的全部回包
    /// 经一次回调交付（每项为 (完整 IP 包, IP 版本 4/6)，
    /// 指针仅在回调期间有效），逐包 on_packet 不再触发。
    /// 传 None 恢复逐包回调。
    pub fn set_packet_batch_callback(
        &mut self,
        callback: Option<Box<dyn FnMut(&[(&[u8], u8)])>>,
    ) {
        self.on_packet_batch = callback;
    }

    /// 取 conns[idx] 的 socket（只读）。
    fn sock(&self, idx: usize) -> &tcp::Socket<'static> {
        let conn = &self.conns[idx];
        self.socket_sets[conn.shard].get::<tcp::Socket>(conn.handle)
    }

    /// 取 conns[idx] 的 socket（可写）。
    fn sock_mut(&mut self, idx: usize) -> &mut tcp::Socket<'static> {
        let (shard, handle) = (self.conns[idx].shard, self.conns[idx].handle);
        self.socket_sets[shard].get_mut::<tcp::Socket>(handle)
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

    /// O(1) 删除一条连接：swap_remove 把末尾连接搬到
    /// idx，只修正被删者与被搬者的索引项。旧实现
    /// conns.remove（O(n) memmove）+ 三张索引整表重建
    /// （O(n) 哈希插入），每条连接关闭都付一遍，连接
    /// churn 高、并发多时是串行队列上的固定税。
    /// 调用方注意：idx 处换入的是原末尾连接（全扫时
    /// 它尚未被扫到，同一 idx 继续扫即可，不漏不重）。
    fn remove_conn(&mut self, idx: usize) -> Conn {
        let removed = self.conns.swap_remove(idx);
        self.socket_sets[removed.shard].remove(removed.handle);
        self.shard_loads[removed.shard] -= 1;
        self.id_index.remove(&removed.id);
        if let (Some((src, sp)), Some((dst, dp))) = (removed.src, removed.dst) {
            let key = tuple_key(src, sp, dst, dp);
            if self.tuple_index.get(&key) == Some(&idx) {
                self.tuple_index.remove(&key);
            }
        }
        if !removed.announced {
            self.spare_count -= 1;
            let spare_key = (removed.shard, removed.listen_port);
            if self.spare_index.get(&spare_key) == Some(&idx) {
                self.spare_index.remove(&spare_key);
                // 同分片同端口可能还有另一个未登记的备用
                // （旧备用非 Listen 时新建过）：补登记，免得
                // 下条 SYN 再建一个。此扫描仅在此罕见情形发生。
                if let Some(repl) = self.conns.iter().position(|c| {
                    !c.announced
                        && c.shard == removed.shard
                        && c.listen_port == removed.listen_port
                }) {
                    self.spare_index.insert(spare_key, repl);
                }
            }
        }
        // 被搬到 idx 的原末尾连接：修正其三张索引项。
        if idx < self.conns.len() {
            let moved = &self.conns[idx];
            self.id_index.insert(moved.id, idx);
            if let (Some((src, sp)), Some((dst, dp))) = (moved.src, moved.dst) {
                self.tuple_index
                    .insert(tuple_key(src, sp, dst, dp), idx);
            }
            let spare_key = (moved.shard, moved.listen_port);
            if !moved.announced
                && self.spare_index.get(&spare_key) == Some(&self.conns.len())
            {
                self.spare_index.insert(spare_key, idx);
            }
        }
        removed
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
        let syn_shard = if peek.syn && !peek.ack {
            match self.prepare_for_syn(&peek, now_ms) {
                Ok(shard) => Some(shard),
                Err(result) => {
                    if result == InputResult::DroppedFull {
                        self.stats.dropped_full += 1;
                    }
                    return result;
                }
            }
        } else {
            None
        };
        self.stats.packets_in += 1;
        self.stats.bytes_in += packet.len() as u64;
        // 定向目标：已有连接按四元组定位（分片随连接）；
        // 新 SYN 定位到将接受它的 listen 备用；未知四元组
        // （smoltcp 回 RST）无目标，固定走 0 号分片回 RST。
        let (shard, focus) = match self
            .tuple_index
            .get(&tuple_key(peek.src, peek.src_port, peek.dst, peek.dst_port))
            .copied()
        {
            Some(idx) => (self.conns[idx].shard, Some(idx)),
            None => match syn_shard {
                Some(shard) => (
                    shard,
                    self.spare_index.get(&(shard, peek.dst_port)).copied(),
                ),
                None => (0, None),
            },
        };
        self.pump(now_ms, Some(shard), ScanScope::One(focus), &[packet]);
        InputResult::Accepted
    }

    /// 批量喂入 TUN 包：同分片的包合并为一次 smoltcp poll
    /// （ingress/egress 扫描从每包一次降到每批每分片一次），
    /// 事件只扫被触及的连接。语义与逐包 input_packet 一致：
    /// - 每连接包序不变；跨连接事件顺序可能与逐包路径不同
    ///   （事件顺序契约只保证同一 id 内，见 Event 文档）；
    /// - SYN 先 flush 已攒的组再做上限/去重判断，FIN/RST
    ///   入组后立即 flush，保证同批内「关闭后同四元组新
    ///   SYN」等结构变化被后续包的判断看到；
    /// - 同批内新连接的后续包（ACK/数据）按待 announce
    ///   四元组路由到 SYN 所在分片，不会误回 RST。
    /// 批次在内核内按 MAX_BATCH_PACKETS/MAX_BATCH_BYTES
    /// 切分，调用方传多大都不会无界占用串行队列/内存。
    pub fn input_packets(&mut self, packets: &[&[u8]], now_ms: i64) -> BatchCounts {
        self.stats.input_batch_calls += 1;
        let mut counts = BatchCounts::default();
        let mut start = 0;
        while start < packets.len() {
            let mut end = start;
            let mut bytes = 0usize;
            while end < packets.len()
                && end - start < MAX_BATCH_PACKETS
                && (end == start || bytes + packets[end].len() <= MAX_BATCH_BYTES)
            {
                bytes += packets[end].len();
                end += 1;
            }
            self.input_packets_chunk(&packets[start..end], now_ms, &mut counts);
            start = end;
        }
        counts
    }

    fn input_packets_chunk(
        &mut self,
        packets: &[&[u8]],
        now_ms: i64,
        counts: &mut BatchCounts,
    ) {
        // 按分片分组攒包；pending_syns 记本组内已 prepare
        // 但尚未 announce（四元组未入索引）的新连接路由。
        // 分组表取自 scratch 复用容量（批末放回）。
        let mut groups = std::mem::take(
            &mut self.batch_groups_scratch);
        let mut pending_syns = std::mem::take(
            &mut self.batch_pending_syns_scratch);
        groups.clear();
        pending_syns.clear();
        for (packet_index, packet) in packets.iter().enumerate() {
            let packet = *packet;
            let peek = match peek_tcp(packet) {
                Peek::NotTcp => {
                    counts.not_tcp += 1;
                    continue;
                }
                Peek::Malformed => {
                    counts.malformed += 1;
                    self.stats.dropped_malformed += 1;
                    continue;
                }
                Peek::Tcp(p) => p,
            };
            let key = tuple_key(peek.src, peek.src_port, peek.dst, peek.dst_port);
            let is_syn = peek.syn && !peek.ack;
            let (shard, focus_id) = if is_syn {
                if let Some(&(_, shard, id)) =
                    pending_syns.iter().find(|(k, _, _)| *k == key)
                {
                    // 同批重复 SYN：与逐包路径一样喂给同一
                    // socket 重发 SYN-ACK，不新建连接。
                    (shard, Some(id))
                } else {
                    // 结构判断前先 flush：让此前包造成的
                    // 关闭/TIME-WAIT 等状态变化生效。
                    self.flush_groups(&mut groups, packets, now_ms);
                    pending_syns.clear();
                    match self.prepare_for_syn(&peek, now_ms) {
                        Ok(shard) => {
                            let focus = self
                                .tuple_index
                                .get(&key)
                                .copied()
                                .or_else(|| {
                                    self.spare_index
                                        .get(&(shard, peek.dst_port))
                                        .copied()
                                });
                            let focus_id = focus.map(|idx| self.conns[idx].id);
                            if let Some(id) = focus_id {
                                pending_syns.push((key, shard, id));
                            }
                            (shard, focus_id)
                        }
                        Err(result) => {
                            match result {
                                InputResult::DroppedFull => {
                                    counts.dropped_full += 1;
                                    self.stats.dropped_full += 1;
                                }
                                InputResult::Malformed => counts.malformed += 1,
                                InputResult::NotTcp => counts.not_tcp += 1,
                                InputResult::Accepted => {}
                            }
                            continue;
                        }
                    }
                }
            } else if let Some(&(_, shard, id)) =
                pending_syns.iter().find(|(k, _, _)| *k == key)
            {
                (shard, Some(id))
            } else if let Some(&idx) = self.tuple_index.get(&key) {
                (self.conns[idx].shard, Some(self.conns[idx].id))
            } else {
                (0, None)
            };
            counts.accepted += 1;
            self.stats.packets_in += 1;
            self.stats.bytes_in += packet.len() as u64;
            let group = match groups.iter_mut().find(|g| g.shard == shard) {
                Some(group) => group,
                None => {
                    let (packets, touched) = self
                        .batch_group_vec_pool
                        .pop()
                        .unwrap_or_default();
                    groups.push(BatchGroup {
                        shard,
                        packets,
                        touched,
                    });
                    groups.last_mut().unwrap()
                }
            };
            group.packets.push((packet_index, focus_id));
            if let Some(id) = focus_id {
                // 同连接包通常连续到达：先查表尾，命中免
                // 全表 contains 线性扫（每包路径）。
                if group.touched.last() != Some(&id)
                    && !group.touched.contains(&id)
                {
                    group.touched.push(id);
                }
            }
            if peek.fin || peek.rst {
                // 关闭类包入组后立即 flush，后续同四元组
                // 包的判断要看到关闭结果。
                self.flush_groups(&mut groups, packets, now_ms);
                pending_syns.clear();
            }
        }
        self.flush_groups(&mut groups, packets, now_ms);
        // scratch 放回供下一批复用（内层 Vec 已由
        // flush_groups 入池，外层与 pending 容量保留）。
        pending_syns.clear();
        self.batch_groups_scratch = groups;
        self.batch_pending_syns_scratch = pending_syns;
    }

    /// 把攒好的分片组逐组喂给协议栈（每组一次或多次 poll）。
    /// 切片约束：单连接在一片内的字节数不超过接收缓冲的
    /// 3/4——整批先 ingress 后排空会让超过窗口的数据被
    /// smoltcp 丢弃等重传（逐包路径每包排空、无此问题）；
    /// 切片后每片 pump+扫描排空一次，窗口及时重开。
    fn flush_groups(
        &mut self,
        groups: &mut Vec<BatchGroup>,
        packets: &[&[u8]],
        now_ms: i64,
    ) {
        let per_conn_cap = (self.config.rx_buffer_size * 3 / 4).max(4096);
        for group in groups.drain(..) {
            let mut slice_start = 0;
            while slice_start < group.packets.len() {
                let mut slice_end = slice_start;
                // 单切片至多 MAX_BATCH_PACKETS 包、不同
                // 连接数不超过包数：栈数组记账，免每切片
                // 一次 Vec 分配（此前切片数×分配/批）。
                let mut per_conn = [(0u64, 0usize); MAX_BATCH_PACKETS];
                let mut per_conn_len = 0usize;
                while slice_end < group.packets.len()
                    && slice_end - slice_start < MAX_BATCH_PACKETS
                {
                    let (packet_index, focus_id) =
                        group.packets[slice_end];
                    let packet = packets[packet_index];
                    if let Some(id) = focus_id {
                        // 单次线性查同时完成上限判断与记账
                        // （此前同一张表每包查两遍）。
                        match per_conn[..per_conn_len]
                            .iter_mut()
                            .find(|(cid, _)| *cid == id)
                        {
                            Some(entry) => {
                                if entry.1 + packet.len()
                                    > per_conn_cap
                                {
                                    break;
                                }
                                entry.1 += packet.len();
                            }
                            None => {
                                per_conn[per_conn_len] =
                                    (id, packet.len());
                                per_conn_len += 1;
                            }
                        }
                    }
                    slice_end += 1;
                }
                // 切片包切片表走栈数组，pump 内借用喂入，
                // 不再逐包拷进池缓冲。
                let slice = &group.packets[slice_start..slice_end];
                let mut refs: [&[u8]; MAX_BATCH_PACKETS] =
                    [&[]; MAX_BATCH_PACKETS];
                for (slot, (packet_index, _)) in
                    refs.iter_mut().zip(slice.iter())
                {
                    *slot = packets[*packet_index];
                }
                self.pump(
                    now_ms,
                    Some(group.shard),
                    ScanScope::Many(&group.touched),
                    &refs[..slice.len()],
                );
                slice_start = slice_end;
            }
            // 内层 Vec 清空入池复用（上限分片数，
            // 超限直接释放防常驻膨胀）。
            if self.batch_group_vec_pool.len() < SHARD_COUNT {
                let mut packets = group.packets;
                let mut touched = group.touched;
                packets.clear();
                touched.clear();
                self.batch_group_vec_pool
                    .push((packets, touched));
            }
        }
    }

    /// 驱动定时器（重传、keep-alive、TIME-WAIT、半开回收），
    /// 返回下一次 poll 的建议延迟毫秒数；None 表示无需定时器。
    /// 未到全扫截止时直接返回剩余延迟、不做全扫：宿主每批
    /// 包后刷新定时器都调 poll，旧实现每次都付 O(连接数)
    /// 的全扫 + poll_delay（128 空闲连接实测约 5.7us/次）。
    pub fn poll(&mut self, now_ms: i64) -> Option<i64> {
        if self.conns.is_empty() {
            // 无连接无定时器：清掉残留截止，免宿主
            // 为已消失的连接再空唤醒一次全扫。
            self.next_full_poll_ms = None;
            return None;
        }
        if let Some(deadline) = self.next_full_poll_ms {
            if now_ms < deadline {
                return Some(deadline - now_ms);
            }
        }
        // 全扫一趟同时完成：事件扫描、闲置备用回收、
        // SYN-RECEIVED/备用回收截止收集（见 scan_all）。
        self.pump(now_ms, None, ScanScope::Full, &[]);
        self.trim_idle_capacities();
        let now = Instant::from_millis(now_ms);
        let mut delay: Option<i64> = None;
        for shard in 0..SHARD_COUNT {
            if self.shard_loads[shard] == 0 {
                continue;
            }
            if let Some(d) = self.ifaces[shard]
                .poll_delay(now, &self.socket_sets[shard])
            {
                let d = d.total_millis() as i64;
                delay = Some(delay.map_or(d, |cur| cur.min(d)));
            }
        }
        // 半开/备用回收是内核自有定时器，poll_delay 不包含。
        for deadline in [self.syn_deadline_min, self.spare_deadline_min] {
            if let Some(deadline) = deadline {
                let remain = (deadline - now_ms).max(0);
                delay = Some(delay.map_or(remain, |d| d.min(remain)));
            }
        }
        // delay=0 来自 smoltcp PollAt::Now（窗口待更新/
        // 待发数据被窗口挡住等 ingress 驱动情形，egress
        // 本轮已尽力）；按 0 返回会让宿主 5ms 定时器忙循环
        // 全扫。真正的定时器下限是 RTO 1s（见
        // FULL_POLL_PULL_IN_MS），钳到 250ms 不错过重传。
        let delay = delay.map(|d| if d == 0 { FULL_POLL_PULL_IN_MS } else { d });
        self.next_full_poll_ms = delay.map(|d| now_ms + d);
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
        match self.sock_mut(idx).send_slice(data) {
            Ok(n) => {
                self.stats.send_bytes_accepted += n as u64;
                if n < data.len() {
                    self.conns[idx].want_writable_bytes = data.len() - n;
                }
                let shard = self.conns[idx].shard;
                self.pump(now_ms, Some(shard), ScanScope::One(Some(idx)), &[]);
                Some(n)
            }
            Err(_) => {
                // InvalidState：SYN-RECEIVED 时数据先由宿主排队，
                // Established 后经 Writable 通知重试；其余状态视为已关闭。
                if self.sock(idx).state() == tcp::State::SynReceived {
                    self.conns[idx].want_writable_bytes = data.len();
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
        self.sock_mut(idx).close();
        let shard = self.conns[idx].shard;
        self.pump(now_ms, Some(shard), ScanScope::One(Some(idx)), &[]);
        true
    }

    /// 立即拆除连接并向客户端发 RST（如规则 REJECT、上游建连失败）。
    pub fn abort(&mut self, id: u64, now_ms: i64) -> bool {
        let Some(idx) = self.conn_idx(id) else {
            return false;
        };
        self.conns[idx].aborted_by_us = true;
        self.sock_mut(idx).abort();
        let shard = self.conns[idx].shard;
        self.pump(now_ms, Some(shard), ScanScope::One(Some(idx)), &[]);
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
                let shard = self.conns[idx].shard;
                self.pump(now_ms, Some(shard), ScanScope::One(Some(idx)), &[]);
            }
        }
        true
    }

    // MARK: - 内部

    /// SYN 到达前确保有可接受它的 listen socket，并做上限/去重
    /// 判断；返回该连接所在分片（已有连接为其原分片，新连接
    /// 按最少负载选分片）。
    fn prepare_for_syn(
        &mut self,
        peek: &TcpPeek,
        now_ms: i64,
    ) -> Result<usize, InputResult> {
        // 同四元组已有连接（SYN 重传或端口复用）：
        if let Some(&i) = self
            .tuple_index
            .get(&tuple_key(peek.src, peek.src_port, peek.dst, peek.dst_port))
        {
            let state = self.sock(i).state();
            if state == tcp::State::TimeWait {
                // 旧连接 TIME-WAIT 期间同四元组新 SYN：静默移除旧
                // socket（不发 RST，免得误杀新连接），按新连接处理。
                // Closed 通常已在进入 TIME-WAIT 时发过并释放
                // 名额；若尚未扫描到（状态刚变），在此补发，
                // 保证恰好一次且在新连接 NewConnection 之前。
                let removed = self.remove_conn(i);
                if removed.announced && !removed.closed_emitted {
                    self.announced_count -= 1;
                    self.stats.connections_closed += 1;
                    self.events_scratch.push(Event::Closed {
                        id: removed.id,
                        reason: CloseReason::Normal,
                    });
                }
            } else {
                // SYN 重传：直接喂包，smoltcp 会重发 SYN-ACK。
                return Ok(self.conns[i].shard);
            }
        }
        if self.announced_count >= self.config.max_connections {
            // 上面可能刚补发 Closed 到 scratch，DroppedFull
            // 路径不进 pump，先 flush 免得事件滞留。
            self.flush_events();
            return Err(InputResult::DroppedFull);
        }
        // 新连接按最少负载选分片（并列取编号小者）；该分片
        // 该端口已有 listen 备用则直接用，否则新建。
        let shard = (0..SHARD_COUNT)
            .min_by_key(|&shard| self.shard_loads[shard])
            .unwrap_or(0);
        let has_spare = self
            .spare_index
            .get(&(shard, peek.dst_port))
            .is_some_and(|&i| self.sock(i).state() == tcp::State::Listen);
        if !has_spare {
            self.evict_oldest_spare_if_needed();
            self.create_listen_socket(shard, peek.dst_port, now_ms);
        }
        Ok(shard)
    }

    fn create_listen_socket(&mut self, shard: usize, port: u16, now_ms: i64) {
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
        let handle = self.socket_sets[shard].add(sock);
        let id = self.next_id;
        self.next_id += 1;
        let idx = self.conns.len();
        self.conns.push(Conn {
            id,
            handle,
            shard,
            listen_port: port,
            announced: false,
            announced_ms: 0,
            created_ms: now_ms,
            eof_emitted: false,
            closed_emitted: false,
            read_paused: false,
            want_writable_bytes: 0,
            aborted_by_us: false,
            prev_state: tcp::State::Listen,
            src: None,
            dst: None,
        });
        self.spare_count += 1;
        self.shard_loads[shard] += 1;
        self.id_index.insert(id, idx);
        // 覆盖登记：旧备用非 Listen 时新建的备用才是下条
        // SYN 的接受者，focus 扫描必须指向它。
        self.spare_index.insert((shard, port), idx);
    }

    fn evict_oldest_spare_if_needed(&mut self) {
        // 计数未达上限直接返回：旧实现每条新端口 SYN
        // 都全扫 conns 计数，并发多时白扫。达上限才扫
        // 一趟找最旧备用（conns 顺序即创建序的大致
        // 顺序，swap_remove 后不严格，但回收哪一个
        // 备用不影响正确性）。
        if self.spare_count < MAX_LISTEN_SPARES {
            return;
        }
        let oldest = (0..self.conns.len()).find(|&i| {
            !self.conns[i].announced && self.sock(i).state() == tcp::State::Listen
        });
        if let Some(idx) = oldest {
            self.remove_conn(idx);
        }
    }

    /// 驱动协议栈并把回包/事件回调宿主，直到无新进展。
    /// shard 为 Some 时只 poll 该分片（定向路径），None 时
    /// poll 全部非空分片（poll 定时器全扫）。回调不在
    /// smoltcp poll 内部触发，且回调期间不持有 socket 借用。
    fn pump(
        &mut self,
        now_ms: i64,
        shard: Option<usize>,
        scope: ScanScope<'_>,
        rx: &[&[u8]],
    ) {
        if shard.is_some() {
            // 定向活动可能新建定时器（重传/探活等，下限
            // RTO 1s）：把全扫截止保守拉近，poll 缓存据此
            // 保证不错过（见 FULL_POLL_PULL_IN_MS）。
            let pull_in = now_ms + FULL_POLL_PULL_IN_MS;
            self.next_full_poll_ms = Some(
                self.next_full_poll_ms
                    .map_or(pull_in, |d| d.min(pull_in)),
            );
        }
        let now = Instant::from_millis(now_ms);
        let scope = scope;
        // 临时设备借用本次 rx 切片；tx 队列从 Kernel
        // 借出、pump 结束归还（容量跨轮复用）。pool
        // 每 pump 克隆一次 Rc，不再每包克隆。
        let mut device = TunDevice {
            rx,
            rx_pos: 0,
            tx: std::mem::take(&mut self.tx_packets),
            pool: self.pool.clone(),
            mtu: self.config.mtu,
        };
        for _ in 0..MAX_PUMP_ITERS {
            // smoltcp poll 内部已循环处理全部 ingress/egress，
            // 一次调用即排空；无需外层重复 poll 到 None。
            // 分片内 socket 数约总连接数/SHARD_COUNT，ingress
            // accepts 与 egress dispatch 扫描随之缩小。
            match shard {
                Some(shard) => {
                    self.ifaces[shard].poll(
                        now,
                        &mut device,
                        &mut self.socket_sets[shard],
                    );
                }
                None => {
                    for shard in 0..SHARD_COUNT {
                        if self.shard_loads[shard] == 0 {
                            continue;
                        }
                        self.ifaces[shard].poll(
                            now,
                            &mut device,
                            &mut self.socket_sets[shard],
                        );
                    }
                }
            }
            self.tx_packets = std::mem::take(&mut device.tx);
            self.flush_tx_packets();
            device.tx = std::mem::take(&mut self.tx_packets);
            // 全扫（poll）永远执行，回收无包触发的定时器变化；
            // 定向扫描只扫被触及的连接。One(None)（未知四元组
            // 回 RST）无连接可扫。
            let needs_repoll = match &scope {
                ScanScope::Full => {
                    self.stats.full_scans += 1;
                    self.scan_all(now_ms)
                }
                ScanScope::One(Some(idx)) => {
                    self.stats.targeted_scans += 1;
                    self.scan_one(*idx, now_ms)
                }
                ScanScope::One(None) => false,
                ScanScope::Many(ids) => {
                    self.stats.targeted_scans += 1;
                    self.scan_many(ids, now_ms)
                }
            };
            if !needs_repoll {
                break;
            }
            // 排空接收缓冲/回收半开后需要再 poll 把 ACK/RST 发出；
            // 后续轮次仍只扫同一目标（全扫保持全扫，
            // rx 已在首轮 ingress 消费完，后续轮次为空）。
        }
        self.tx_packets = device.tx;
    }

    /// 把本轮生成的回包回调宿主：设置了批量回调时整轮一次
    /// 回调（指针数组指向池缓冲，零额外拷贝），否则逐包回调。
    /// 先交回包（如 SYN-ACK），再发事件（如 NewConnection）。
    /// 回包缓冲回调后回池复用，tx Vec 容量保留。
    fn flush_tx_packets(&mut self) {
        if self.tx_packets.is_empty() {
            return;
        }
        let mut packets = std::mem::take(&mut self.tx_packets);
        // 计数并入下方 refs 构建/逐包回调的同一遍，
        // 不再单独扫一趟 packets。
        self.stats.packets_out += packets.len() as u64;
        if let Some(callback) = &mut self.on_packet_batch {
            // refs 指针数组走栈：此前每轮 pump 一次 Vec
            // 分配（逐包模式即每包一次）。单轮回包超过
            // 栈容量（全扫多连接突发）才落堆，语义不变。
            let version_of = |packet: &Vec<u8>| {
                if packet.first().map(|b| b >> 4) == Some(6) {
                    6
                } else {
                    4
                }
            };
            self.stats.packet_batch_callbacks += 1;
            if packets.len() <= 64 {
                let mut refs: [(&[u8], u8); 64] =
                    [(&[], 4); 64];
                for (slot, packet) in
                    refs.iter_mut().zip(packets.iter())
                {
                    self.stats.bytes_out += packet.len() as u64;
                    *slot = (packet.as_slice(), version_of(packet));
                }
                callback(&refs[..packets.len()]);
            } else {
                let mut bytes_out = 0u64;
                let refs: Vec<(&[u8], u8)> = packets
                    .iter()
                    .map(|packet| {
                        bytes_out += packet.len() as u64;
                        (packet.as_slice(), version_of(packet))
                    })
                    .collect();
                self.stats.bytes_out += bytes_out;
                callback(&refs);
            }
        } else {
            for packet in &packets {
                self.stats.bytes_out += packet.len() as u64;
                let version = if packet.first().map(|b| b >> 4) == Some(6) {
                    6
                } else {
                    4
                };
                (self.on_packet)(packet, version);
            }
        }
        for packet in packets.drain(..) {
            pool_put(&self.pool, packet);
        }
        self.tx_packets = packets;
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
        if self.tx_packets.capacity() > 128 {
            self.tx_packets.shrink_to_fit();
        }
        // 包缓冲池：稳态保留 32 个足够复用，多余的释放
        // （池上限 96 个、最坏约 864KB，见 MAX_POOLED_*）。
        let mut pool = self.pool.borrow_mut();
        if pool.len() > 32 {
            pool.truncate(32);
        }
        if pool.capacity() > 64 {
            pool.shrink_to_fit();
        }
    }

    /// 全扫全部 socket，生成事件并回收已结束连接。
    /// 同一趟顺带回收闲置 listen 备用（每备用预分配
    /// rx+tx 缓冲、默认 32KB，闲置 >120s 释放，下条
    /// 同端口 SYN 重建）并收集 SYN-RECEIVED 回收截止。
    /// 返回是否需要再 poll 一轮。
    fn scan_all(&mut self, now_ms: i64) -> bool {
        const SPARE_IDLE_MS: i64 = 120_000;
        self.syn_deadline_min = None;
        self.spare_deadline_min = None;
        let mut needs_repoll = false;
        let mut idx = 0;
        while idx < self.conns.len() {
            let conn = &self.conns[idx];
            if !conn.announced && self.sock(idx).state() == tcp::State::Listen {
                if now_ms - conn.created_ms > SPARE_IDLE_MS {
                    self.remove_conn(idx);
                    continue;
                }
                let deadline = conn.created_ms + SPARE_IDLE_MS + 1;
                self.spare_deadline_min = Some(
                    self.spare_deadline_min
                        .map_or(deadline, |d| d.min(deadline)),
                );
            }
            let (repoll, removed) = self.scan_conn(idx, now_ms);
            needs_repoll |= repoll;
            if !removed {
                idx += 1;
            }
            // removed 时末尾连接换入同一 idx，继续扫它。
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

    /// 定向扫描批量喂包触及的连接（按 id 定位，删除搬动
    /// 下标不影响）。返回是否需要再 poll 一轮。
    fn scan_many(&mut self, ids: &[u64], now_ms: i64) -> bool {
        let mut needs_repoll = false;
        for &id in ids {
            if let Some(&idx) = self.id_index.get(&id) {
                let (repoll, _) = self.scan_conn(idx, now_ms);
                needs_repoll |= repoll;
            }
        }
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
        let state = self.sock(idx).state();
        let mut needs_repoll = false;
        let mut structure_changed = false;

        // 半开回收：SYN-RECEIVED 超时仍未完成握手。
        if self.conns[idx].announced
            && state == tcp::State::SynReceived
            && now_ms - self.conns[idx].announced_ms > self.config.syn_received_timeout_ms
        {
            self.conns[idx].aborted_by_us = true;
            self.sock_mut(idx).abort();
            return (true, false);
        }

        // 新连接 announce（SYN 已被 listen socket 接受）。
        if !self.conns[idx].announced
            && !matches!(state, tcp::State::Listen | tcp::State::Closed)
        {
            let sock = self.sock(idx);
            if let (Some(local), Some(remote)) = (sock.local_endpoint(), sock.remote_endpoint()) {
                self.spare_count -= 1;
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

        // 半开回收截止收集（poll 算定时器延迟用，
        // 免单独扫一趟；定向扫描时更新也无妨，poll
        // 只读全扫后的值）。
        if self.conns[idx].announced && state == tcp::State::SynReceived {
            let deadline =
                self.conns[idx].announced_ms + self.config.syn_received_timeout_ms;
            self.syn_deadline_min = Some(
                self.syn_deadline_min
                    .map_or(deadline, |d| d.min(deadline)),
            );
        }

        if self.conns[idx].announced {
            // 排空接收数据（背压暂停时跳过）。
            if !self.conns[idx].read_paused {
                // 排空前队列占用决定是否需要立即发窗口
                // 更新 ACK：占用不到缓冲一半时对端已知
                // 窗口仍大于一半、不会被窗口卡住，更新
                // 搭下一包的 ACK 即可。旧实现每排空一包
                // 数据就 repoll 一轮（iface.poll 全扫
                // 全部 socket）再发一个纯窗口更新 ACK，
                // 上传稳态每包付 2 次 poll + 2 个 ACK。
                // 占用过半（含暂停期间填满、恢复后排空）
                // 才立即 repoll 重开窗口。
                let (queue_before, capacity) = {
                    let sock = self.sock(idx);
                    (sock.recv_queue(), sock.recv_capacity())
                };
                let mut drained = 0usize;
                // 池句柄整轮克隆一次（sock_mut 借整个
                // self，顺序反了借用冲突）。
                let pool = self.pool.clone();
                loop {
                    let want = {
                        let sock = self.sock(idx);
                        if !sock.can_recv() {
                            break;
                        }
                        sock.recv_queue().min(DATA_CHUNK)
                    };
                    if want == 0 {
                        break;
                    }
                    // Data Vec：池中缓冲容量够大才复用；
                    // 池里多是 MTU 大小的包缓冲，拿来装
                    // 最大 16KB 的 Data 必然 realloc 且
                    // 白白耗掉一个包缓冲。容量不够时按
                    // 精确大小分配（所有权交宿主、不回池）。
                    let pooled = {
                        let mut guard = pool.borrow_mut();
                        match guard.last() {
                            Some(b) if b.capacity() >= want => {
                                guard.pop()
                            }
                            _ => None,
                        }
                    };
                    let mut data = pooled
                        .unwrap_or_else(|| Vec::with_capacity(want));
                    data.clear();
                    // 合并环形缓冲的回绕分段进同一 Data
                    // 事件：此前 recv 只给连续段，一包数据
                    // 跨回绕点就拆成两个事件（两次分配+
                    // 两次宿主回调/上游发送，egress_bench
                    // 逐包路径 20000 包出 23555 个事件）。
                    // 拷贝总量不变，事件数降到每排空一轮
                    // 至多 ceil(队列/DATA_CHUNK) 个。
                    while data.len() < DATA_CHUNK {
                        let room = DATA_CHUNK - data.len();
                        match self.sock_mut(idx).recv(|buf| {
                            let n = buf.len().min(room);
                            data.extend_from_slice(&buf[..n]);
                            (n, n)
                        }) {
                            Ok(n) if n > 0 => {}
                            _ => break,
                        }
                    }
                    if data.is_empty() {
                        break;
                    }
                    drained += data.len();
                    self.stats.data_bytes_to_host += data.len() as u64;
                    self.events_scratch.push(Event::Data {
                        id: self.conns[idx].id,
                        data,
                    });
                }
                if drained > 0 && queue_before * 2 >= capacity {
                    needs_repoll = true; // 窗口更新 ACK
                }
            }
            // 先把 socket 状态摘成值再改 conns/events
            // （sock() 借整个 self，不能与可变借用并存）。
            let (can_recv, may_recv, can_send, send_free, send_queue) = {
                let sock = self.sock(idx);
                (
                    sock.can_recv(),
                    sock.may_recv(),
                    sock.can_send(),
                    sock.send_capacity() - sock.send_queue(),
                    sock.send_queue(),
                )
            };
            // 读半关闭：数据已排空且对端不再发送（FIN 语义）。
            // Closed 状态不发 ReadClosed：abort/RST 只发 Closed，
            // 避免宿主误把重置当正常 EOF 继续等上游数据。
            if !self.conns[idx].eof_emitted
                && !can_recv
                && !may_recv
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
            // 可写通知：等发送缓冲腾出足够空间再通知，
            // 而不是一有空位就通知。旧实现每个 ACK 腾出
            // 一个 MSS 就发 Writable，宿主随即 send 一小
            // 块并触发一轮 pump（iface.poll 全扫全部
            // socket）只发出一个包，下载稳态形成
            // ACK→Writable→小 send→单包 的乒乓。阈值取
            // min(待发字节, 8KB, tx 缓冲一半)：保证
            // 缓冲排空时必然达到（不会死等），且一次
            // 通知至少能装下数个 MSS。窗口关闭等情形下
            // 空间暂不够只是延迟通知，队列继续被 ACK
            // 腾空后必然跨过阈值。
            let want = self.conns[idx].want_writable_bytes;
            if want > 0 && can_send {
                let free = send_free;
                let threshold = want
                    .min(8 * 1024)
                    .min(self.config.tx_buffer_size / 2)
                    .max(1);
                if free >= threshold || send_queue == 0 {
                    self.conns[idx].want_writable_bytes = 0;
                    self.events_scratch.push(Event::Writable {
                        id: self.conns[idx].id,
                    });
                }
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
            self.remove_conn(idx);
            return (needs_repoll, true);
        }
        self.conns[idx].prev_state = state;
        if structure_changed {
            // announce 不改变 conns 下标，只需增量登记四元组
            // 并摘掉该端口的备用登记（本 socket 已不是备用，
            // 下一条同端口 SYN 要能新建备用）。连接删除走
            // remove_conn 的 O(1) swap_remove + 增量修正，
            // 全程无整表重建。
            let conn = &self.conns[idx];
            if let (Some((src, sp)), Some((dst, dp))) = (conn.src, conn.dst) {
                self.tuple_index
                    .insert(tuple_key(src, sp, dst, dp), idx);
            }
            let spare_key = (conn.shard, conn.listen_port);
            if self.spare_index.get(&spare_key) == Some(&idx) {
                self.spare_index.remove(&spare_key);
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
    fin: bool,
    rst: bool,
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
        fin: flags & 0x01 != 0,
        rst: flags & 0x04 != 0,
    })
}
