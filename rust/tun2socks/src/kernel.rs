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

use std::collections::VecDeque;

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
    /// 连接彻底结束，此 id 不会再有任何事件。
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

/// listen 备用 socket 上限：每个曾用过的目的端口至多留一个备用，
/// 超限时回收最旧的备用（活跃连接不受影响）。
const MAX_LISTEN_SPARES: usize = 64;
/// 单次 Data 事件最大字节数。
const DATA_CHUNK: usize = 32 * 1024;
/// pump 内部迭代上限，防病态情况下无限循环占住串行队列。
const MAX_PUMP_ITERS: usize = 32;

/// TUN 设备抽象：rx 队列由宿主喂包填充，tx 队列收集内核生成的包，
/// pump 结束后统一回调宿主，避免在 smoltcp poll 内部触发回调。
struct TunDevice {
    rx: VecDeque<Vec<u8>>,
    tx: Vec<Vec<u8>>,
    mtu: usize,
}

struct TunRxToken(Vec<u8>);
impl RxToken for TunRxToken {
    fn consume<R, F>(self, f: F) -> R
    where
        F: FnOnce(&[u8]) -> R,
    {
        f(&self.0)
    }
}

struct TunTxToken<'a>(&'a mut Vec<Vec<u8>>);
impl TxToken for TunTxToken<'_> {
    fn consume<R, F>(self, len: usize, f: F) -> R
    where
        F: FnOnce(&mut [u8]) -> R,
    {
        let mut buf = vec![0u8; len];
        let result = f(&mut buf);
        self.0.push(buf);
        result
    }
}

impl Device for TunDevice {
    type RxToken<'a> = TunRxToken;
    type TxToken<'a> = TunTxToken<'a>;

    fn receive(&mut self, _timestamp: Instant) -> Option<(Self::RxToken<'_>, Self::TxToken<'_>)> {
        let packet = self.rx.pop_front()?;
        Some((TunRxToken(packet), TunTxToken(&mut self.tx)))
    }

    fn transmit(&mut self, _timestamp: Instant) -> Option<Self::TxToken<'_>> {
        Some(TunTxToken(&mut self.tx))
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
    eof_emitted: bool,
    read_paused: bool,
    /// 宿主有未被接受的 send 数据，缓冲腾空时需发 Writable。
    want_writable: bool,
    aborted_by_us: bool,
    prev_state: tcp::State,
    /// 已知四元组（announce 后填），供 SYN 去重/上限判断。
    src: Option<(IpAddress, u16)>,
    dst: Option<(IpAddress, u16)>,
}

pub struct Kernel {
    config: KernelConfig,
    iface: Interface,
    device: TunDevice,
    sockets: SocketSet<'static>,
    conns: Vec<Conn>,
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
        let mut device = TunDevice {
            rx: VecDeque::new(),
            tx: Vec::new(),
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
            next_id: 1,
            on_event,
            on_packet,
        }
    }

    /// 当前活跃连接数（已 announce 且未 Closed，不含 listen 备用）。
    pub fn connection_count(&self) -> usize {
        self.conns.iter().filter(|c| c.announced).count()
    }

    /// 喂入一个 TUN 读到的 IP 包。仅 TCP 包应喂入；其余返回 NotTcp。
    pub fn input_packet(&mut self, packet: &[u8], now_ms: i64) -> InputResult {
        let peek = match peek_tcp(packet) {
            Peek::NotTcp => return InputResult::NotTcp,
            Peek::Malformed => return InputResult::Malformed,
            Peek::Tcp(p) => p,
        };
        if peek.syn && !peek.ack {
            match self.prepare_for_syn(&peek) {
                Ok(()) => {}
                Err(result) => return result,
            }
        }
        self.device.rx.push_back(packet.to_vec());
        self.pump(now_ms);
        InputResult::Accepted
    }

    /// 驱动定时器（重传、keep-alive、TIME-WAIT、半开回收），
    /// 返回下一次 poll 的建议延迟毫秒数；None 表示无需定时器。
    pub fn poll(&mut self, now_ms: i64) -> Option<i64> {
        self.pump(now_ms);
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
        let idx = self.conns.iter().position(|c| c.id == id && c.announced)?;
        if data.is_empty() {
            return Some(0);
        }
        let handle = self.conns[idx].handle;
        let sock = self.sockets.get_mut::<tcp::Socket>(handle);
        match sock.send_slice(data) {
            Ok(n) => {
                if n < data.len() {
                    self.conns[idx].want_writable = true;
                }
                self.pump(now_ms);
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
        let Some(idx) = self.conns.iter().position(|c| c.id == id && c.announced) else {
            return false;
        };
        let handle = self.conns[idx].handle;
        self.sockets.get_mut::<tcp::Socket>(handle).close();
        self.pump(now_ms);
        true
    }

    /// 立即拆除连接并向客户端发 RST（如规则 REJECT、上游建连失败）。
    pub fn abort(&mut self, id: u64, now_ms: i64) -> bool {
        let Some(idx) = self.conns.iter().position(|c| c.id == id && c.announced) else {
            return false;
        };
        self.conns[idx].aborted_by_us = true;
        let handle = self.conns[idx].handle;
        self.sockets.get_mut::<tcp::Socket>(handle).abort();
        self.pump(now_ms);
        true
    }

    /// 背压：暂停/恢复交付该连接的 Data 事件。暂停期间数据留在
    /// smoltcp 接收缓冲里，窗口随之关闭，客户端自然降速。
    pub fn set_read_paused(&mut self, id: u64, paused: bool, now_ms: i64) -> bool {
        let Some(idx) = self.conns.iter().position(|c| c.id == id && c.announced) else {
            return false;
        };
        if self.conns[idx].read_paused != paused {
            self.conns[idx].read_paused = paused;
            if !paused {
                self.pump(now_ms);
            }
        }
        true
    }

    // MARK: - 内部

    /// SYN 到达前确保有可接受它的 listen socket，并做上限/去重判断。
    fn prepare_for_syn(&mut self, peek: &TcpPeek) -> Result<(), InputResult> {
        // 同四元组已有连接（SYN 重传或端口复用）：
        for i in 0..self.conns.len() {
            let conn = &self.conns[i];
            if conn.src == Some((peek.src, peek.src_port))
                && conn.dst == Some((peek.dst, peek.dst_port))
            {
                let state = self.sockets.get::<tcp::Socket>(conn.handle).state();
                if state == tcp::State::TimeWait {
                    // 旧连接 TIME-WAIT 期间同四元组新 SYN：静默移除旧
                    // socket（不发 RST，免得误杀新连接），按新连接处理。
                    let handle = conn.handle;
                    self.sockets.remove(handle);
                    self.conns.remove(i);
                    break;
                }
                // SYN 重传：直接喂包，smoltcp 会重发 SYN-ACK。
                return Ok(());
            }
        }
        if self.connection_count() >= self.config.max_connections {
            return Err(InputResult::DroppedFull);
        }
        // 该端口已有 listen 备用则直接用；否则新建。
        let has_spare = self.conns.iter().any(|c| {
            !c.announced
                && c.listen_port == peek.dst_port
                && self.sockets.get::<tcp::Socket>(c.handle).state() == tcp::State::Listen
        });
        if !has_spare {
            self.evict_oldest_spare_if_needed();
            self.create_listen_socket(peek.dst_port);
        }
        Ok(())
    }

    fn create_listen_socket(&mut self, port: u16) {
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
        self.conns.push(Conn {
            id,
            handle,
            listen_port: port,
            announced: false,
            announced_ms: 0,
            eof_emitted: false,
            read_paused: false,
            want_writable: false,
            aborted_by_us: false,
            prev_state: tcp::State::Listen,
            src: None,
            dst: None,
        });
    }

    fn evict_oldest_spare_if_needed(&mut self) {
        let spares: Vec<usize> = self
            .conns
            .iter()
            .enumerate()
            .filter(|(_, c)| {
                !c.announced
                    && self.sockets.get::<tcp::Socket>(c.handle).state() == tcp::State::Listen
            })
            .map(|(i, _)| i)
            .collect();
        if spares.len() >= MAX_LISTEN_SPARES {
            let idx = spares[0];
            let handle = self.conns[idx].handle;
            self.sockets.remove(handle);
            self.conns.remove(idx);
        }
    }

    /// 驱动协议栈并把回包/事件回调宿主，直到无新进展。
    /// 回调不在 smoltcp poll 内部触发，且回调期间不持有 socket 借用。
    fn pump(&mut self, now_ms: i64) {
        let now = Instant::from_millis(now_ms);
        for _ in 0..MAX_PUMP_ITERS {
            loop {
                match self.iface.poll(now, &mut self.device, &mut self.sockets) {
                    PollResult::None => break,
                    PollResult::SocketStateChanged => {}
                }
            }
            // 先交回包（如 SYN-ACK），再发事件（如 NewConnection）。
            let packets: Vec<Vec<u8>> = std::mem::take(&mut self.device.tx);
            for packet in &packets {
                let version = if packet.first().map(|b| b >> 4) == Some(6) {
                    6
                } else {
                    4
                };
                (self.on_packet)(packet, version);
            }
            let (events, needs_repoll) = self.scan_sockets(now_ms);
            for event in events {
                (self.on_event)(event);
            }
            if !needs_repoll {
                break;
            }
        }
    }

    /// 扫描全部 socket，生成事件并回收已结束连接。
    /// 返回 (事件列表, 是否需要再 poll 一轮)——排空接收缓冲会打开
    /// 窗口、回收半开连接要发 RST，都需要再 poll 才能把包发出去。
    fn scan_sockets(&mut self, now_ms: i64) -> (Vec<Event>, bool) {
        let mut events = Vec::new();
        let mut needs_repoll = false;
        let mut remove_indices: Vec<usize> = Vec::new();

        for idx in 0..self.conns.len() {
            let handle = self.conns[idx].handle;
            let state = self.sockets.get::<tcp::Socket>(handle).state();

            // 半开回收：SYN-RECEIVED 超时仍未完成握手。
            if self.conns[idx].announced
                && state == tcp::State::SynReceived
                && now_ms - self.conns[idx].announced_ms
                    > self.config.syn_received_timeout_ms
            {
                self.conns[idx].aborted_by_us = true;
                self.sockets.get_mut::<tcp::Socket>(handle).abort();
                needs_repoll = true;
                continue;
            }

            // 新连接 announce（SYN 已被 listen socket 接受）。
            if !self.conns[idx].announced
                && !matches!(state, tcp::State::Listen | tcp::State::Closed)
            {
                let sock = self.sockets.get::<tcp::Socket>(handle);
                if let (Some(local), Some(remote)) =
                    (sock.local_endpoint(), sock.remote_endpoint())
                {
                    let conn = &mut self.conns[idx];
                    conn.announced = true;
                    conn.announced_ms = now_ms;
                    conn.dst = Some((local.addr, local.port));
                    conn.src = Some((remote.addr, remote.port));
                    events.push(Event::NewConnection {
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
                        match sock.recv(|buf| {
                            let n = buf.len().min(DATA_CHUNK);
                            (n, buf[..n].to_vec())
                        }) {
                            Ok(data) if !data.is_empty() => {
                                events.push(Event::Data {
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
                    events.push(Event::ReadClosed {
                        id: self.conns[idx].id,
                    });
                }
                // 可写通知。
                if self.conns[idx].want_writable && sock.can_send() {
                    self.conns[idx].want_writable = false;
                    events.push(Event::Writable {
                        id: self.conns[idx].id,
                    });
                }
            }

            if state == tcp::State::Closed {
                if self.conns[idx].announced {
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
                    events.push(Event::Closed {
                        id: self.conns[idx].id,
                        reason,
                    });
                }
                remove_indices.push(idx);
            } else {
                self.conns[idx].prev_state = state;
            }
        }

        // 倒序移除，避免下标失效。Closed socket 的 RST（如有）已在
        // 本轮 pump 的 poll egress 阶段发出，此时移除安全。
        for idx in remove_indices.into_iter().rev() {
            let handle = self.conns[idx].handle;
            self.sockets.remove(handle);
            self.conns.remove(idx);
        }
        (events, needs_repoll)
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
