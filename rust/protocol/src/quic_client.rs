//! Hysteria2 / TUIC v5 QUIC 客户端（quinn + rustls，唯一 TLS/QUIC 栈）。
//!
//! 统一模型（与 tun2socks FFI 事件模型一致）：Manager 持有一个
//! tokio runtime（2 个 worker 线程，见 docs/architecture.md），
//! 所有协议连接以 conn_id 注册，事件经单一回调 sink 上报
//! （Connected/Data/UdpData/Closed/Error/Writable），发送经有界
//! 队列 + Writable 背压信号。QUIC 连接按节点配置缓存复用
//! （Hy2/TUIC 认证只做一次），空闲 120 秒回收。
//!
//! 0-RTT：未启用。TUIC 认证 token 依赖 TLS exporter（0-RTT 阶段
//! 不可用），Hy2 认证请求重放风险需服务端配合；如实标注，不假装。
//! 带宽：down 经 Hysteria-CC-RX 广告，cc 可选
//! cubic/bbr/reno/brutal（Brutal 固定速率+丢包补偿，
//! 窗口有界，见 Brutal）。Hy2 port_range 端口跳跃：
//! 建连随机选端口 + 连接中途按 interval 换目的端口
//! （PortHoppingSocket 在 UDP 层改写，QUIC 连接 ID
//! 不变、quinn 视角对端地址恒定）。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::config::{parse_uuid, NodeConfig, ProtocolKind};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_CONN_TTL: Duration = Duration::from_secs(120);
/// 每流发送队列块数上限（背压点）。Swift 单块最大 64KB，
/// 16 块即单流最坏约 1MB 排队；此前 64 块最坏约 4MB/流，
/// 多流并发时是 50MB 扩展内存的主要风险。队列满经
/// Event::Writable 恢复（各协议泵均已实现 Writable 通知）。
pub(crate) const SEND_QUEUE_CHUNKS: usize = 8;
/// Manager 同时承载的 TCP 流 / UDP 会话上限（jetsam 防护：
/// 超限明确报错而非继续分配）。TUN 内核自身上限 256 连接，
/// 本地代理另有连接，1024 留足余量。
const MAX_STREAMS: usize = 256;
const MAX_UDP_SESSIONS: usize = 256;
/// 节点级缓存上限：配置频繁变更/多节点轮换时旧连接与
/// 引擎不无界累积（每引擎含完整协议栈状态）。
const MAX_SHARED_CONNS: usize = 4;
const MAX_ENGINES: usize = 4;
/// 服务端单向流（TUIC Packet / ShadowQUIC stream
/// 回程）并发读取上限与单流字节上限：广告的 uni
/// 流上限为 64，此前每流 read_to_end(1MiB) 无并发
/// 封顶，异常/恶意服务端 64 流同灌理论积压
/// 64MiB。TUIC 单 Packet 载荷为一个 UDP 数据报
/// （≤65535B + 头），128KiB 留足余量；并发 8 流
/// 最坏积压 1MiB，超限丢弃新流（UDP 语义）。
const MAX_UNI_READERS: usize = 8;
const TUIC_UNI_MAX_BYTES: usize = 128 * 1024;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Connected,
    /// Bytes 而非 Vec：QUIC/TT/MASQUE 回程数据本就是 Bytes，
    /// 零拷贝直达 FFI 回调（Swift 在回调内拷贝一次）；
    /// Vec 来源用 Bytes::from(vec) 转换同样零拷贝。
    Data(Bytes),
    UdpData(Bytes),
    Closed,
    Error(String),
    /// 发送队列由满转空，Swift 侧可继续 send（背压）。
    Writable,
    /// accept-incoming 入站 TCP：目的非本机，交
    /// Swift 按 [Rule] 决策建连后双向中继（数据经
    /// Data 事件交付、发送经 send 通道回引擎）。
    Inbound { dst: String, port: u16 },
    /// 引擎级状态通知（conn_id=0）：UTF-8 JSON，如
    /// Tailscale 等待授权（AuthURL）/已加入摘要。
    /// 不含密钥；Swift 落 App Group 供 UI 读取。
    Notice(String),
}

pub type EventSink = Arc<dyn Fn(u64, Event) + Send + Sync>;

pub enum StreamCmd {
    Data(Vec<u8>),
    CloseWrite,
    Cancel,
}

struct UdpSession {
    shared: Arc<SharedConn>,
    /// Hy2 session id / TUIC assoc id（统一存 u32）。
    session_id: u32,
    /// 串行发送队列：每会话一个 worker 顺序发送，
    /// 此前每包 spawn 独立任务，TUIC quic 模式
    /// open_uni 与 Hy2 datagram 均可乱序、错误被吞。
    send_tx: mpsc::Sender<(u16, Vec<u8>)>,
    /// 下一个 packet_id（单调递增、u16 回绕；分片
    /// 共用同一 id）。此前非分片恒 0、分片随机，
    /// 接收端重组/排序无法依赖其单调性。
    next_packet_id: Mutex<u16>,
    worker: tokio::task::AbortHandle,
}

/// 分配 Hy2 session id / TUIC assoc id：单调递增并
/// 跳过已被占用的 id（TUIC u16 回绕后尤其会撞上
/// 存活会话，此前直接覆盖 udp_routes 串话）。
/// 全部占用返回 None。
fn alloc_udp_session_id(
    next: &mut u32,
    routes: &HashMap<u32, u64>,
    tuic: bool,
) -> Option<u32> {
    let attempts = if tuic {
        0xFFFF
    } else {
        routes.len() + 2
    };
    for _ in 0..attempts {
        *next = next.wrapping_add(1);
        if tuic {
            *next &= 0xFFFF;
        }
        if *next == 0 || routes.contains_key(next) {
            continue;
        }
        return Some(*next);
    }
    None
}

pub struct Manager {
    runtime: Option<tokio::runtime::Runtime>,
    inner: Arc<ManagerInner>,
}

/// 测试注入：内存 UDP socket 工厂（沙箱/CI 无 UDP 时跑回环）。
/// 生产路径恒为 None，走 OS UDP socket。
pub type SocketFactory =
    Arc<dyn Fn() -> Arc<dyn quinn::AsyncUdpSocket> + Send + Sync>;

enum GenericUdpSender {
    /// Snell/TrustTunnel UDP：数据报通道，drop 即取消。
    Channel(mpsc::Sender<Vec<u8>>),
    /// WireGuard：引擎命令通道。
    Wireguard(mpsc::Sender<crate::wireguard::WgCmd>),
    /// Tailscale：引擎命令通道。
    Tailscale(mpsc::Sender<crate::tailscale::TsCmd>),
}

struct ManagerInner {
    sink: EventSink,
    socket_factory: Mutex<Option<SocketFactory>>,
    conns: Mutex<HashMap<String, Arc<SharedConn>>>,
    streams: Mutex<HashMap<u64, mpsc::Sender<StreamCmd>>>,
    udp_sessions: Mutex<HashMap<u64, UdpSession>>,
    /// Snell/WireGuard UDP 会话发送端（与 QUIC udp_sessions 并行）。
    generic_udp: Mutex<HashMap<u64, GenericUdpSender>>,
    /// WireGuard 引擎按节点配置缓存（同节点共享会话/栈）。
    wg_engines:
        Mutex<HashMap<String, mpsc::Sender<crate::wireguard::WgCmd>>>,
    /// Tailscale 引擎按节点配置缓存（同节点共享控制面/netmap）。
    ts_engines:
        Mutex<HashMap<String, mpsc::Sender<crate::tailscale::TsCmd>>>,
    /// MASQUE WARP 引擎按节点配置缓存（同节点共享一条
    /// cf-connect-ip QUIC 连接，命令面复用 WgCmd）。
    warp_engines:
        Mutex<HashMap<String, mpsc::Sender<crate::wireguard::WgCmd>>>,
    /// TrustTunnel 会话缓存（同节点复用一条 H2/H3 会话）。
    tt_sessions: Arc<crate::trusttunnel::SessionCache>,
    /// accept-incoming 入站连接路由：conn_id -> 引擎
    /// 命令通道（Swift send/close_write/cancel 据此
    /// 回送引擎；入站 id 由引擎栈分配，>=2^40）。
    inbound_routes: Mutex<HashMap<u64, InboundRoute>>,
}

#[derive(Clone)]
enum InboundRoute {
    Wireguard(mpsc::Sender<crate::wireguard::WgCmd>),
    Tailscale(mpsc::Sender<crate::tailscale::TsCmd>),
}

struct SharedConn {
    cfg: NodeConfig,
    key: String,
    state: tokio::sync::Mutex<Option<Arc<ConnState>>>,
    last_used: Mutex<Instant>,
}

struct ConnState {
    conn: quinn::Connection,
    _endpoint: quinn::Endpoint,
    hy2_udp_supported: bool,
    /// UDP 会话路由：session/assoc id -> FFI conn_id。
    udp_routes: Mutex<HashMap<u32, u64>>,
    next_session: Mutex<u32>,
    /// Hy2 h3 driver 保活（drop 会关 HTTP/3 控制流，服务端可能断连）。
    _h3_keepalive: Option<tokio::task::JoinHandle<()>>,
    reassembly: Mutex<Reassembly>,
    /// ShadowQUIC UDP association（每连接一条控制流，
    /// 懒创建；见 SqAssoc）。
    sq_assoc: tokio::sync::Mutex<Option<Arc<SqAssoc>>>,
}


/// Ponte DEVICE: 选择器（空串视为无）。
fn ponte_via(cfg: &crate::config::NodeConfig) -> Option<String> {
    let v = cfg.ponte_device.trim();
    if v.is_empty() {
        None
    } else {
        Some(v.to_string())
    }
}

/// Tailscale 引擎缓存键：以身份（控制面+machine/node
/// 密钥）为准，剔除 ponte_device/accept_routes 等每连接
/// 或派生差异——同身份双开引擎会让控制面看到同一机器
/// 两条连接互相踢下线。身份密钥缺失（仅 auth-key 且
/// Swift 未生成身份的异常路径）回退整份 cfg_json。
fn ts_engine_key(cfg: &crate::config::NodeConfig, cfg_json: &str) -> String {
    if cfg.machine_key.is_empty() || cfg.node_key.is_empty() {
        return cfg_json.to_string();
    }
    format!(
        "ts:{}:{}:{}",
        cfg.control_url.trim().trim_end_matches('/'),
        cfg.machine_key,
        cfg.node_key
    )
}

/// WireGuard 引擎缓存键（规范化）：只含影响引擎
/// 行为的字段，peer/allowed-ips/dns/端口列表排序
/// 后拼接——配置热重载后 WG 段未变更（仅 JSON 键序/
/// peer 顺序/test-url 等元数据变化）时命中同一引擎，
/// 已建立会话与连接保持不断；任一实质字段变化则
/// 新引擎（旧引擎随连接结束自然退出）。
fn wg_engine_key(cfg: &crate::config::NodeConfig) -> String {
    let mut peers: Vec<String> = cfg.peers.iter().map(|peer| {
        let mut allowed = peer.allowed_ips.clone();
        allowed.sort();
        format!(
            "{}|{}|{}|{}|{}|{}",
            peer.public_key, peer.preshared_key,
            allowed.join(","), peer.endpoint,
            peer.keepalive, peer.client_id
        )
    }).collect();
    peers.sort();
    let mut dns = cfg.dns_servers.clone();
    dns.sort();
    let mut ports = cfg.wg_peer_ports.clone();
    ports.sort_unstable();
    format!(
        "wg:{}|{}|{}|{}|{}|{}|{}|{:?}|{}|{}|{}|{}|{}",
        cfg.private_key, cfg.self_ip, cfg.self_ip_v6,
        dns.join(","), cfg.mtu, peers.join(";"),
        cfg.wg_allow_peer_access, ports,
        cfg.wg_listen_port, cfg.wg_accept_incoming,
        cfg.bind_ip, cfg.bind_fallback, cfg.bind_required
    )
}

/// MASQUE WARP 引擎缓存键：影响引擎行为的字段全量
/// SHA-256（私钥/前置密码只进哈希，键本身不含明文、
/// 不进日志）。任一实质字段变化即新引擎。
fn warp_engine_key(cfg: &crate::config::NodeConfig) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    // 材料串流式喂哈希：含私钥/前置密码的整串不再
    // 落堆驻留，摘要字节与旧 format! 实现一致。
    let mut writer =
        crate::front::DigestWriter(sha2::Sha256::new());
    let _ = write!(
        writer,
        "warp:{}|{}|{}|{}|{}|{}|{}|{}|{}|",
        cfg.host,
        crate::warp::effective_port(cfg),
        cfg.sni,
        cfg.private_key,
        cfg.endpoint_pub_key,
        cfg.self_ip,
        cfg.self_ip_v6,
        cfg.mtu,
        cfg.prefer_ipv6,
    );
    if let Some(u) = &cfg.underlying {
        let _ = write!(
            writer,
            "{:?}|{}|{}|{}|{}|{}|{}|{}",
            u.protocol,
            u.host,
            u.port,
            u.username,
            u.password,
            u.ss_method,
            u.psk,
            u.uuid
        );
    }
    format!(
        "warp:{}",
        crate::front::hex_encode(&writer.0.finalize())
    )
}

impl Manager {
    pub fn new(sink: EventSink) -> std::io::Result<Self> {
        // 单一 runtime：2 worker 线程。扩展内存上限下避免默认
        // 按核数开线程；QUIC 任务以 I/O 等待为主，2 线程足够。
        let runtime = tokio::runtime::Builder::new_multi_thread()
            .worker_threads(2)
            .enable_all()
            .thread_name("sc-protocol")
            .build()?;
        Ok(Self {
            runtime: Some(runtime),
            inner: Arc::new(ManagerInner {
                sink,
                socket_factory: Mutex::new(None),
                conns: Mutex::new(HashMap::new()),
                streams: Mutex::new(HashMap::new()),
                udp_sessions: Mutex::new(HashMap::new()),
                generic_udp: Mutex::new(HashMap::new()),
                wg_engines: Mutex::new(HashMap::new()),
                ts_engines: Mutex::new(HashMap::new()),
                warp_engines: Mutex::new(HashMap::new()),
                tt_sessions: Arc::new(
                    crate::trusttunnel::SessionCache::new(),
                ),
                inbound_routes: Mutex::new(HashMap::new()),
            }),
        })
    }

    /// 测试专用：注入内存 UDP socket 工厂替代 OS UDP。
    #[doc(hidden)]
    pub fn set_socket_factory(&self, factory: SocketFactory) {
        self.inner
            .tt_sessions
            .set_socket_factory(factory.clone());
        *self.inner.socket_factory.lock().unwrap() = Some(factory);
    }

    fn shared_conn(&self, cfg: NodeConfig, key: String) -> Arc<SharedConn> {
        let mut conns = self.inner.conns.lock().unwrap();
        if !conns.contains_key(&key) && conns.len() >= MAX_SHARED_CONNS {
            // 先清已断开/未建连的，再按 last_used 淘汰最旧
            // （在用连接 Arc 由流持有，移出缓存不中断）。
            conns.retain(|_, shared| {
                shared
                    .state
                    .try_lock()
                    .map(|guard| {
                        guard.as_ref().is_some_and(|s| {
                            s.conn.close_reason().is_none()
                        })
                    })
                    .unwrap_or(true)
            });
            while conns.len() >= MAX_SHARED_CONNS {
                let oldest = conns
                    .iter()
                    .min_by_key(|(_, shared)| {
                        *shared.last_used.lock().unwrap()
                    })
                    .map(|(k, _)| k.clone());
                match oldest {
                    Some(oldest) => {
                        conns.remove(&oldest);
                    }
                    None => break,
                }
            }
        }
        conns
            .entry(key.clone())
            .or_insert_with(|| {
                Arc::new(SharedConn {
                    cfg,
                    key,
                    state: tokio::sync::Mutex::new(None),
                    last_used: Mutex::new(Instant::now()),
                })
            })
            .clone()
    }

    /// 引擎事件 sink 包装：Inbound 事件登记入站路由
    /// 后转发 Swift；Closed/Error 清理路由。
    fn inbound_sink(&self, route: InboundRoute) -> EventSink {
        let inner = self.inner.clone();
        Arc::new(move |conn_id: u64, event: Event| {
            match &event {
                Event::Inbound { .. } => {
                    inner.inbound_routes.lock().unwrap()
                        .insert(conn_id, route.clone());
                }
                Event::Closed | Event::Error(_) => {
                    inner.inbound_routes.lock().unwrap()
                        .remove(&conn_id);
                }
                _ => {}
            }
            (inner.sink)(conn_id, event);
        })
    }

    /// 取得（或创建）WireGuard 引擎命令通道。
    fn wg_engine(
        &self,
        cfg: NodeConfig,
        key: &str,
    ) -> Result<mpsc::Sender<crate::wireguard::WgCmd>, String> {
        if let Some(tx) =
            self.inner.wg_engines.lock().unwrap().get(key).cloned()
        {
            if !tx.is_closed() {
                return Ok(tx);
            }
            self.inner.wg_engines.lock().unwrap().remove(key);
        }
        {
            let mut engines = self.inner.wg_engines.lock().unwrap();
            engines.retain(|_, tx| !tx.is_closed());
            if engines.len() >= MAX_ENGINES {
                return Err("wireguard 引擎数达上限".into());
            }
        }
        let (tx, rx) = mpsc::channel::<crate::wireguard::WgCmd>(256);
        let sink = self.inbound_sink(InboundRoute::Wireguard(tx.clone()));
        let engine = crate::wireguard::WgEngine::new(cfg, sink)?;
        self.runtime.as_ref().unwrap().spawn(engine.run(rx));
        self.inner
            .wg_engines
            .lock()
            .unwrap()
            .insert(key.to_string(), tx.clone());
        Ok(tx)
    }

    /// 取得（或创建）Tailscale 引擎命令通道。
    fn ts_engine(
        &self,
        cfg: NodeConfig,
        key: &str,
    ) -> Result<mpsc::Sender<crate::tailscale::TsCmd>, String> {
        if let Some(tx) =
            self.inner.ts_engines.lock().unwrap().get(key).cloned()
        {
            if !tx.is_closed() {
                return Ok(tx);
            }
            self.inner.ts_engines.lock().unwrap().remove(key);
        }
        {
            let mut engines = self.inner.ts_engines.lock().unwrap();
            engines.retain(|_, tx| !tx.is_closed());
            if engines.len() >= MAX_ENGINES {
                return Err("tailscale 引擎数达上限".into());
            }
        }
        let (tx, rx) = mpsc::channel::<crate::tailscale::TsCmd>(256);
        let sink = self.inbound_sink(InboundRoute::Tailscale(tx.clone()));
        let engine = crate::tailscale::TsEngine::new(cfg, sink)?;
        self.runtime.as_ref().unwrap().spawn(engine.run(rx));
        self.inner
            .ts_engines
            .lock()
            .unwrap()
            .insert(key.to_string(), tx.clone());
        Ok(tx)
    }

    /// 取得（或创建）MASQUE WARP 引擎命令通道。
    fn warp_engine(
        &self,
        cfg: NodeConfig,
        key: &str,
    ) -> Result<mpsc::Sender<crate::wireguard::WgCmd>, String> {
        if let Some(tx) =
            self.inner.warp_engines.lock().unwrap().get(key).cloned()
        {
            if !tx.is_closed() {
                return Ok(tx);
            }
            self.inner.warp_engines.lock().unwrap().remove(key);
        }
        {
            let mut engines = self.inner.warp_engines.lock().unwrap();
            engines.retain(|_, tx| !tx.is_closed());
            if engines.len() >= MAX_ENGINES {
                return Err("WARP 引擎数达上限".into());
            }
        }
        let (tx, rx) = mpsc::channel::<crate::wireguard::WgCmd>(256);
        let factory =
            self.inner.socket_factory.lock().unwrap().clone();
        let engine = crate::warp::WarpEngine::new(
            cfg,
            self.inner.sink.clone(),
            factory,
        )?;
        self.runtime.as_ref().unwrap().spawn(engine.run(rx));
        self.inner
            .warp_engines
            .lock()
            .unwrap()
            .insert(key.to_string(), tx.clone());
        Ok(tx)
    }

    /// WgCmd 引擎（WireGuard / MASQUE WARP）TCP 接入：
    /// StreamCmd 转发为引擎命令 + ConnectTcp 下发。
    /// 调用方已登记 streams[conn_id] 的发送端。
    fn spawn_engine_tcp(
        &self,
        conn_id: u64,
        engine_tx: mpsc::Sender<crate::wireguard::WgCmd>,
        target_host: String,
        target_port: u16,
        mut rx: mpsc::Receiver<StreamCmd>,
        label: &'static str,
    ) {
        let fwd_tx = engine_tx.clone();
        self.runtime.as_ref().unwrap().spawn(async move {
            while let Some(cmd) = rx.recv().await {
                let wg_cmd = match cmd {
                    StreamCmd::Data(data) => {
                        crate::wireguard::WgCmd::TcpData {
                            conn_id,
                            data,
                        }
                    }
                    StreamCmd::CloseWrite => {
                        crate::wireguard::WgCmd::TcpCloseWrite {
                            conn_id,
                        }
                    }
                    StreamCmd::Cancel => {
                        crate::wireguard::WgCmd::TcpCancel { conn_id }
                    }
                };
                if fwd_tx.send(wg_cmd).await.is_err() {
                    break;
                }
            }
        });
        let sink = self.inner.sink.clone();
        self.runtime.as_ref().unwrap().spawn(async move {
            if engine_tx
                .send(crate::wireguard::WgCmd::ConnectTcp {
                    conn_id,
                    target_host,
                    target_port,
                })
                .await
                .is_err()
            {
                sink(
                    conn_id,
                    Event::Error(format!("{label} 引擎已退出")),
                );
            }
        });
    }

    /// 发起 TCP 连接（异步，事件上报 Connected/Error）。
    pub fn connect_tcp(
        &self,
        conn_id: u64,
        cfg_json: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<(), String> {
        let cfg = NodeConfig::parse(cfg_json)?;
        {
            let mut streams = self.inner.streams.lock().unwrap();
            // 非 QUIC 泵结束不主动移除条目（靠 Swift cancel）；
            // 接近上限时先清已关闭通道，避免条目无界累积。
            if streams.len() >= MAX_STREAMS / 2 {
                streams.retain(|_, tx| !tx.is_closed());
            }
            if streams.len() >= MAX_STREAMS {
                return Err("协议流数量达上限".into());
            }
        }
        let (tx, rx) = mpsc::channel::<StreamCmd>(SEND_QUEUE_CHUNKS);
        self.inner.streams.lock().unwrap().insert(conn_id, tx);
        let target_host_owned = target_host.to_string();
        match cfg.protocol {
            ProtocolKind::Snell => {
                let sink = self.inner.sink.clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::snell::run_tcp(
                        sink,
                        conn_id,
                        cfg,
                        target_host_owned,
                        target_port,
                        rx,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Wireguard => {
                let key = wg_engine_key(&cfg);
                let engine_tx = match self.wg_engine(cfg, &key) {
                    Ok(tx) => tx,
                    Err(e) => {
                        self.inner.streams.lock().unwrap().remove(&conn_id);
                        return Err(e);
                    }
                };
                self.spawn_engine_tcp(
                    conn_id,
                    engine_tx,
                    target_host_owned,
                    target_port,
                    rx,
                    "wireguard",
                );
                return Ok(());
            }
            ProtocolKind::Masque if cfg.is_warp() => {
                let key = warp_engine_key(&cfg);
                let engine_tx = match self.warp_engine(cfg, &key) {
                    Ok(tx) => tx,
                    Err(e) => {
                        self.inner.streams.lock().unwrap().remove(&conn_id);
                        return Err(e);
                    }
                };
                self.spawn_engine_tcp(
                    conn_id,
                    engine_tx,
                    target_host_owned,
                    target_port,
                    rx,
                    "WARP",
                );
                return Ok(());
            }
            ProtocolKind::Tailscale => {
                let via_device = ponte_via(&cfg);
                let engine_tx = match self.ts_engine(
                    cfg.clone(),
                    &ts_engine_key(&cfg, cfg_json),
                ) {
                    Ok(tx) => tx,
                    Err(e) => {
                        self.inner.streams.lock().unwrap().remove(&conn_id);
                        return Err(e);
                    }
                };
                let fwd_tx = engine_tx.clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    let mut rx = rx;
                    while let Some(cmd) = rx.recv().await {
                        let ts_cmd = match cmd {
                            StreamCmd::Data(data) => {
                                crate::tailscale::TsCmd::TcpData {
                                    conn_id,
                                    data,
                                }
                            }
                            StreamCmd::CloseWrite => {
                                crate::tailscale::TsCmd::TcpCloseWrite {
                                    conn_id,
                                }
                            }
                            StreamCmd::Cancel => {
                                crate::tailscale::TsCmd::TcpCancel {
                                    conn_id,
                                }
                            }
                        };
                        if fwd_tx.send(ts_cmd).await.is_err() {
                            break;
                        }
                    }
                });
                let sink = self.inner.sink.clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    if engine_tx
                        .send(crate::tailscale::TsCmd::ConnectTcp {
                            conn_id,
                            target_host: target_host_owned,
                            target_port,
                            via_device,
                        })
                        .await
                        .is_err()
                    {
                        sink(
                            conn_id,
                            Event::Error("tailscale 引擎已退出".into()),
                        );
                    }
                });
                return Ok(());
            }
            ProtocolKind::Trusttunnel => {
                let cache = self.inner.tt_sessions.clone();
                let sink = self.inner.sink.clone();
                let cfg_key = cfg_json.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::trusttunnel::run_tcp(
                        cache,
                        sink,
                        conn_id,
                        cfg,
                        cfg_key,
                        target_host_owned,
                        target_port,
                        rx,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Masque => {
                let sink = self.inner.sink.clone();
                let factory =
                    self.inner.socket_factory.lock().unwrap().clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::masque::run_tcp(
                        sink,
                        conn_id,
                        cfg,
                        target_host_owned,
                        target_port,
                        rx,
                        factory,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Vless
                if cfg.reality_pbk.trim().is_empty() =>
            {
                let sink = self.inner.sink.clone();
                let factory =
                    self.inner.socket_factory.lock().unwrap().clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::legacy_pump::run_tcp_with_factory(
                        sink,
                        conn_id,
                        cfg,
                        target_host_owned,
                        target_port,
                        rx,
                        factory,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Vless => {
                let sink = self.inner.sink.clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::reality_tls::run_tcp(
                        sink,
                        conn_id,
                        cfg,
                        target_host_owned,
                        target_port,
                        rx,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Ss
            | ProtocolKind::Trojan
            | ProtocolKind::Vmess
            | ProtocolKind::Anytls
            | ProtocolKind::H2connect
            | ProtocolKind::Naive
            | ProtocolKind::Ssh
            | ProtocolKind::Ssr => {
                let sink = self.inner.sink.clone();
                let factory =
                    self.inner.socket_factory.lock().unwrap().clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::legacy_pump::run_tcp_with_factory(
                        sink,
                        conn_id,
                        cfg,
                        target_host_owned,
                        target_port,
                        rx,
                        factory,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Socks5 | ProtocolKind::Http => {
                // https/socks5-tls 主节点（指纹路由）。
                let sink = self.inner.sink.clone();
                let factory =
                    self.inner.socket_factory.lock().unwrap().clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::legacy_pump::run_tcp_with_factory(
                        sink,
                        conn_id,
                        cfg,
                        target_host_owned,
                        target_port,
                        rx,
                        factory,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Direct => {
                return Err(
                    "direct 节点仅作 underlying-proxy 前置，不直接分派"
                        .into(),
                );
            }
            ProtocolKind::Hysteria2
            | ProtocolKind::Tuic
            | ProtocolKind::Shadowquic => {}
        }
        let shared = self.shared_conn(cfg, cfg_json.to_string());
        let inner = self.inner.clone();
        let target_host = target_host_owned;
        self.runtime.as_ref().unwrap().spawn(async move {
            let result = async {
                let state = get_or_dial(&inner, &shared).await?;
                open_tcp_stream(&state, &shared.cfg, &target_host, target_port).await
            }
            .await;
            match result {
                Ok((send_stream, recv_stream, initial)) => {
                    (inner.sink)(conn_id, Event::Connected);
                    if !initial.is_empty() {
                        (inner.sink)(conn_id, Event::Data(Bytes::from(initial)));
                    }
                    run_stream(inner.clone(), conn_id, send_stream, recv_stream, rx).await;
                }
                Err(e) => {
                    inner.streams.lock().unwrap().remove(&conn_id);
                    (inner.sink)(conn_id, Event::Error(e));
                }
            }
        });
        Ok(())
    }

    /// 打开 UDP 会话（异步建 QUIC 连接/认证，事件上报 Connected/Error，
    /// 之后 UdpData 事件交付回包 payload）。
    pub fn open_udp(
        &self,
        conn_id: u64,
        cfg_json: &str,
        target_host: &str,
        target_port: u16,
    ) -> Result<(), String> {
        let cfg = NodeConfig::parse(cfg_json)?;
        if cfg.shadow_tls_enabled() {
            // shadow-tls 是 TCP 包装层，UDP 无对应线格式：
            // 明确报错，不静默直连 UDP。
            return Err(
                "shadow-tls 节点不支持 UDP 中继（TCP 包装层），请改用 TCP 或去掉 shadow-tls-password"
                    .into(),
            );
        }
        {
            let mut generic = self.inner.generic_udp.lock().unwrap();
            if generic.len() >= MAX_UDP_SESSIONS / 2 {
                generic.retain(|_, sender| match sender {
                    GenericUdpSender::Channel(tx) => !tx.is_closed(),
                    GenericUdpSender::Wireguard(tx) => !tx.is_closed(),
                    GenericUdpSender::Tailscale(tx) => !tx.is_closed(),
                });
            }
            let total = generic.len()
                + self.inner.udp_sessions.lock().unwrap().len();
            if total >= MAX_UDP_SESSIONS {
                return Err("UDP 会话数量达上限".into());
            }
        }
        match cfg.protocol {
            ProtocolKind::Snell => {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Channel(tx),
                );
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::snell::run_udp(
                        sink,
                        conn_id,
                        cfg,
                        target_host,
                        target_port,
                        rx,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Wireguard => {
                let key = wg_engine_key(&cfg);
                let engine_tx = self.wg_engine(cfg, &key)?;
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Wireguard(engine_tx.clone()),
                );
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    if engine_tx
                        .send(crate::wireguard::WgCmd::OpenUdp {
                            conn_id,
                            target_host,
                            target_port,
                        })
                        .await
                        .is_err()
                    {
                        sink(
                            conn_id,
                            Event::Error("wireguard 引擎已退出".into()),
                        );
                    }
                });
                return Ok(());
            }
            ProtocolKind::Tailscale => {
                let via_device = ponte_via(&cfg);
                let engine_tx = self.ts_engine(
                    cfg.clone(),
                    &ts_engine_key(&cfg, cfg_json),
                )?;
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Tailscale(engine_tx.clone()),
                );
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    if engine_tx
                        .send(crate::tailscale::TsCmd::OpenUdp {
                            conn_id,
                            target_host,
                            target_port,
                            via_device,
                        })
                        .await
                        .is_err()
                    {
                        sink(
                            conn_id,
                            Event::Error("tailscale 引擎已退出".into()),
                        );
                    }
                });
                return Ok(());
            }
            ProtocolKind::Trusttunnel => {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Channel(tx),
                );
                let cache = self.inner.tt_sessions.clone();
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                let cfg_key = cfg_json.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::trusttunnel::run_udp(
                        cache,
                        sink,
                        conn_id,
                        cfg,
                        cfg_key,
                        target_host,
                        target_port,
                        rx,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Masque if cfg.is_warp() => {
                let key = warp_engine_key(&cfg);
                let engine_tx = self.warp_engine(cfg, &key)?;
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Wireguard(engine_tx.clone()),
                );
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    if engine_tx
                        .send(crate::wireguard::WgCmd::OpenUdp {
                            conn_id,
                            target_host,
                            target_port,
                        })
                        .await
                        .is_err()
                    {
                        sink(
                            conn_id,
                            Event::Error("WARP 引擎已退出".into()),
                        );
                    }
                });
                return Ok(());
            }
            ProtocolKind::Masque => {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Channel(tx),
                );
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                let factory =
                    self.inner.socket_factory.lock().unwrap().clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::masque::run_udp(
                        sink,
                        conn_id,
                        cfg,
                        target_host,
                        target_port,
                        rx,
                        factory,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Vless
                if cfg.reality_pbk.trim().is_empty() =>
            {
                // plain VLESS UDP（Chromium/none 指纹路由）：
                // legacy_pump cmd=2 长度前缀。
                let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Channel(tx),
                );
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::legacy_pump::run_udp(
                        sink,
                        conn_id,
                        cfg,
                        target_host,
                        target_port,
                        rx,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Vless => {
                // REALITY UDP：cmd=2 长度前缀数据报（Vision
                // 不走 padding），会话任务同 Snell UDP 模型。
                let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Channel(tx),
                );
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::reality_tls::run_udp(
                        sink,
                        conn_id,
                        cfg,
                        target_host,
                        target_port,
                        rx,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Ss
            | ProtocolKind::Trojan
            | ProtocolKind::Vmess
            | ProtocolKind::Anytls
            | ProtocolKind::H2connect
            | ProtocolKind::Naive
            | ProtocolKind::Ssh
            | ProtocolKind::Ssr => {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(32);
                self.inner.generic_udp.lock().unwrap().insert(
                    conn_id,
                    GenericUdpSender::Channel(tx),
                );
                let sink = self.inner.sink.clone();
                let target_host = target_host.to_string();
                self.runtime.as_ref().unwrap().spawn(async move {
                    crate::legacy_pump::run_udp(
                        sink,
                        conn_id,
                        cfg,
                        target_host,
                        target_port,
                        rx,
                    )
                    .await;
                });
                return Ok(());
            }
            ProtocolKind::Socks5 | ProtocolKind::Http
            | ProtocolKind::Direct => {
                return Err(
                    "socks5/http/direct 节点仅作 underlying-proxy 前置，不直接分派"
                        .into(),
                );
            }
            ProtocolKind::Hysteria2
            | ProtocolKind::Tuic
            | ProtocolKind::Shadowquic => {}
        }
        let shared = self.shared_conn(cfg, cfg_json.to_string());
        let inner = self.inner.clone();
        let target_host = target_host.to_string();
        self.runtime.as_ref().unwrap().spawn(async move {
            match get_or_dial(&inner, &shared).await {
                Ok(state) => {
                    if shared.cfg.protocol == ProtocolKind::Hysteria2
                        && !state.hy2_udp_supported
                    {
                        (inner.sink)(
                            conn_id,
                            Event::Error(
                                "hysteria2 服务端未启用 UDP relay（Hysteria-UDP=false）"
                                    .into(),
                            ),
                        );
                        return;
                    }
                    let session_id = {
                        let mut next =
                            state.next_session.lock().unwrap();
                        let mut routes =
                            state.udp_routes.lock().unwrap();
                        match alloc_udp_session_id(
                            &mut next,
                            &routes,
                            matches!(
                                shared.cfg.protocol,
                                ProtocolKind::Tuic
                                    | ProtocolKind::Shadowquic
                            ),
                        ) {
                            Some(id) => {
                                routes.insert(id, conn_id);
                                id
                            }
                            None => {
                                (inner.sink)(
                                    conn_id,
                                    Event::Error(
                                        "UDP session/assoc id 已耗尽"
                                            .into(),
                                    ),
                                );
                                return;
                            }
                        }
                    };
                    // 串行发送 worker：顺序取包发送；cancel
                    // 时 abort。单包发送失败/连接暂断只丢
                    // 该包（UDP 语义），绝不发 Event::Error：
                    // Swift 侧把 Error 当致命错误，会 markError
                    // 并移除整个 UDP 会话，一包失败杀全会话。
                    // 连接真死由接收侧/连接任务的 Error/Closed
                    // 上报拆除会话。
                    let (send_tx, mut send_rx) =
                        mpsc::channel::<(u16, Vec<u8>)>(32);
                    let worker_shared = shared.clone();
                    // 目标地址线格式会话内不变：预编码一次，
                    // 不再每包 format/解析 IP。连接状态本地
                    // 缓存，发送失败才回共享槽刷新（重拨后
                    // 新状态），免每包取 tokio Mutex+克隆 Arc。
                    let hy2_addr =
                        format_host_port(&target_host, target_port);
                    let tuic_addr =
                        if shared.cfg.protocol
                            == ProtocolKind::Shadowquic
                        {
                            crate::shadowquic::socks_addr_encode(
                                &target_host,
                                target_port,
                            )
                            .ok()
                        } else {
                            tuic_encode_address(
                                &target_host,
                                target_port,
                            )
                            .ok()
                        };
                    let worker = tokio::spawn(async move {
                        let mut cached: Option<Arc<ConnState>> = None;
                        while let Some((packet_id, payload)) =
                            send_rx.recv().await
                        {
                            if cached.is_none() {
                                cached = worker_shared
                                    .state
                                    .lock()
                                    .await
                                    .clone();
                            }
                            let Some(state) = cached.clone() else {
                                continue;
                            };
                            if send_udp_datagram(
                                &state,
                                &worker_shared.cfg,
                                session_id,
                                packet_id,
                                &hy2_addr,
                                tuic_addr.as_deref(),
                                &payload,
                            )
                            .await
                            .is_err()
                            {
                                cached = None;
                            }
                        }
                    });
                    let old = inner
                        .udp_sessions
                        .lock()
                        .unwrap()
                        .insert(
                            conn_id,
                            UdpSession {
                                shared: shared.clone(),
                                session_id,
                                send_tx,
                                next_packet_id: Mutex::new(0),
                                worker: worker.abort_handle(),
                            },
                        );
                    if let Some(old) = old {
                        // 重复 conn_id：旧 worker 停、旧路由摘。
                        old.worker.abort();
                        if let Some(old_state) =
                            old.shared.state.lock().await.clone()
                        {
                            old_state
                                .udp_routes
                                .lock()
                                .unwrap()
                                .remove(&old.session_id);
                        }
                    }
                    (inner.sink)(conn_id, Event::Connected);
                }
                Err(e) => (inner.sink)(conn_id, Event::Error(e)),
            }
        });
        Ok(())
    }

    /// 发送 TCP 数据。返回 Ok(true)=已入队；Ok(false)=队列满
    /// （背压，等待 Writable 事件后重试）；Err=会话不存在。
    pub fn send(&self, conn_id: u64, data: Vec<u8>) -> Result<bool, String> {
        // accept-incoming 入站连接：数据回送引擎栈。
        if let Some(route) = self.inner.inbound_routes
            .lock().unwrap().get(&conn_id).cloned()
        {
            // 两引擎命令类型不同，分别映射结果。
            let full = match route {
                InboundRoute::Wireguard(tx) => match tx.try_send(
                    crate::wireguard::WgCmd::TcpData {
                        conn_id, data,
                    }) {
                    Ok(()) => false,
                    Err(mpsc::error::TrySendError::Full(_)) => true,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Err("连接已关闭".into());
                    }
                },
                InboundRoute::Tailscale(tx) => match tx.try_send(
                    crate::tailscale::TsCmd::TcpData {
                        conn_id, data,
                    }) {
                    Ok(()) => false,
                    Err(mpsc::error::TrySendError::Full(_)) => true,
                    Err(mpsc::error::TrySendError::Closed(_)) => {
                        return Err("连接已关闭".into());
                    }
                },
            };
            return Ok(!full);
        }
        let tx = self
            .inner
            .streams
            .lock()
            .unwrap()
            .get(&conn_id)
            .cloned()
            .ok_or_else(|| "连接不存在或已关闭".to_string())?;
        match tx.try_send(StreamCmd::Data(data)) {
            Ok(()) => Ok(true),
            Err(mpsc::error::TrySendError::Full(_)) => Ok(false),
            Err(mpsc::error::TrySendError::Closed(_)) => {
                Err("连接已关闭".into())
            }
        }
    }

    pub fn close_write(&self, conn_id: u64) {
        if let Some(route) = self.inner.inbound_routes
            .lock().unwrap().get(&conn_id).cloned()
        {
            match route {
                InboundRoute::Wireguard(tx) => {
                    let _ = tx.try_send(
                        crate::wireguard::WgCmd::TcpCloseWrite {
                            conn_id,
                        });
                }
                InboundRoute::Tailscale(tx) => {
                    let _ = tx.try_send(
                        crate::tailscale::TsCmd::TcpCloseWrite {
                            conn_id,
                        });
                }
            }
            return;
        }
        if let Some(tx) = self.inner.streams.lock().unwrap().get(&conn_id) {
            let _ = tx.try_send(StreamCmd::CloseWrite);
        }
    }

    /// WireGuard / MASQUE WARP 握手探活：事件模型同
    /// TCP 连接（Connected=握手/隧道建立完成，
    /// Error=失败/超时）。测速路径经此触发 WARP 懒连接。
    pub fn probe_handshake(
        &self,
        conn_id: u64,
        cfg_json: &str,
    ) -> Result<(), String> {
        let cfg = NodeConfig::parse(cfg_json)?;
        let engine_tx = if cfg.protocol == ProtocolKind::Wireguard {
            let key = wg_engine_key(&cfg);
            self.wg_engine(cfg, &key)?
        } else if cfg.is_warp() {
            let key = warp_engine_key(&cfg);
            self.warp_engine(cfg, &key)?
        } else {
            return Err(
                "握手探活仅 WireGuard / MASQUE WARP 节点".into(),
            );
        };
        let (tx, rx) = mpsc::channel::<StreamCmd>(SEND_QUEUE_CHUNKS);
        self.inner.streams.lock().unwrap().insert(conn_id, tx);
        let fwd_tx = engine_tx.clone();
        self.runtime.as_ref().unwrap().spawn(async move {
            let mut rx = rx;
            while let Some(cmd) = rx.recv().await {
                if let StreamCmd::Cancel = cmd {
                    let _ = fwd_tx.send(
                        crate::wireguard::WgCmd::TcpCancel {
                            conn_id,
                        }).await;
                    break;
                }
            }
        });
        let sink = self.inner.sink.clone();
        self.runtime.as_ref().unwrap().spawn(async move {
            if engine_tx.send(
                crate::wireguard::WgCmd::ProbeHandshake { conn_id },
            ).await.is_err() {
                sink(conn_id, Event::Error(
                    "引擎已退出".into()));
            }
        });
        Ok(())
    }

    pub fn cancel(&self, conn_id: u64) {
        if let Some(route) = self.inner.inbound_routes
            .lock().unwrap().remove(&conn_id)
        {
            match route {
                InboundRoute::Wireguard(tx) => {
                    let _ = tx.try_send(
                        crate::wireguard::WgCmd::TcpCancel {
                            conn_id,
                        });
                }
                InboundRoute::Tailscale(tx) => {
                    let _ = tx.try_send(
                        crate::tailscale::TsCmd::TcpCancel {
                            conn_id,
                        });
                }
            }
        }
        if let Some(tx) = self.inner.streams.lock().unwrap().remove(&conn_id) {
            let _ = tx.try_send(StreamCmd::Cancel);
        }
        if let Some(sender) =
            self.inner.generic_udp.lock().unwrap().remove(&conn_id)
        {
            match sender {
                GenericUdpSender::Wireguard(tx) => {
                    let _ =
                        tx.try_send(crate::wireguard::WgCmd::UdpCancel {
                            conn_id,
                        });
                }
                GenericUdpSender::Tailscale(tx) => {
                    let _ =
                        tx.try_send(crate::tailscale::TsCmd::UdpCancel {
                            conn_id,
                        });
                }
                GenericUdpSender::Channel(_) => {}
            }
            // Channel drop 即结束 Snell/TrustTunnel UDP 任务。
        }
        if let Some(session) = self.inner.udp_sessions.lock().unwrap().remove(&conn_id) {
            session.worker.abort();
            let inner = self.inner.clone();
            self.runtime.as_ref().unwrap().spawn(async move {
                if let Some(state) = session.shared.state.lock().await.clone() {
                    state.udp_routes.lock().unwrap().remove(&session.session_id);
                    if session.shared.cfg.protocol == ProtocolKind::Tuic {
                        // TUIC Dissociate 通知服务端释放 assoc。
                        let msg = tuic_dissociate(session.session_id as u16);
                        let _ = send_tuic_packet(&state, &session.shared.cfg, msg).await;
                    }
                }
                let _ = inner;
            });
        }
    }

    /// 发送一个 UDP 数据报（fire-and-forget；会话未就绪返回 Err）。
    pub fn send_udp(&self, conn_id: u64, payload: Vec<u8>) -> Result<(), String> {
        {
            let generic = self.inner.generic_udp.lock().unwrap();
            if let Some(sender) = generic.get(&conn_id) {
                return match sender {
                    GenericUdpSender::Channel(tx) => tx
                        .try_send(payload)
                        .map_err(|_| "UDP 发送队列满或会话已关闭".to_string()),
                    GenericUdpSender::Wireguard(tx) => tx
                        .try_send(crate::wireguard::WgCmd::UdpData {
                            conn_id,
                            data: payload,
                        })
                        .map_err(|_| "UDP 发送队列满或会话已关闭".to_string()),
                    GenericUdpSender::Tailscale(tx) => tx
                        .try_send(crate::tailscale::TsCmd::UdpData {
                            conn_id,
                            data: payload,
                        })
                        .map_err(|_| "UDP 发送队列满或会话已关闭".to_string()),
                };
            }
        }
        // 持会话表锁完成 packet_id 分配 + 入队，保证
        // 并发 send_udp 的 id 单调且与队列顺序一致；
        // try_send 非阻塞，不会长时间持锁。队列满/已关
        // 以 Err 返回调用方，不再 spawn 后吞错。
        let sessions = self.inner.udp_sessions.lock().unwrap();
        let session = sessions
            .get(&conn_id)
            .ok_or_else(|| "UDP 会话不存在或未就绪".to_string())?;
        let packet_id = {
            let mut next = session.next_packet_id.lock().unwrap();
            let id = *next;
            *next = next.wrapping_add(1);
            id
        };
        session
            .send_tx
            .try_send((packet_id, payload))
            .map_err(|_| "UDP 发送队列满或会话已关闭".to_string())
    }
}

impl Drop for Manager {
    fn drop(&mut self) {
        // 关闭全部 QUIC 连接后 runtime 随 Manager 一起 drop
        // （shutdown_background，不阻塞 FFI 调用方）。
        for shared in self.inner.conns.lock().unwrap().values() {
            if let Ok(state) = shared.state.try_lock() {
                if let Some(state) = state.as_ref() {
                    state.conn.close(0u32.into(), b"manager drop");
                }
            }
        }
        // shutdown_background：不阻塞等待空闲回收等长任务，
        // 避免 FFI destroy 卡住调用方（扩展进程退出路径）。
        if let Some(runtime) = self.runtime.take() {
            runtime.shutdown_background();
        }
    }
}

// MARK: - 建连与认证

async fn get_or_dial(
    inner: &Arc<ManagerInner>,
    shared: &Arc<SharedConn>,
) -> Result<Arc<ConnState>, String> {
    *shared.last_used.lock().unwrap() = Instant::now();
    let mut guard = shared.state.lock().await;
    if let Some(state) = guard.as_ref() {
        if state.conn.close_reason().is_none() {
            return Ok(state.clone());
        }
        *guard = None; // 已断开，重拨
    }
    let state = dial(inner, shared).await?;
    *guard = Some(state.clone());
    // 空闲回收：120 秒无新流且无 UDP 路由则关闭并移出缓存。
    let inner2 = inner.clone();
    let shared2 = shared.clone();
    tokio::spawn(async move {
        loop {
            tokio::time::sleep(Duration::from_secs(30)).await;
            let idle = shared2.last_used.lock().unwrap().elapsed();
            let state = shared2.state.lock().await.clone();
            // 发送窗压力自适应（存量连接唯一可动态
            // 收缩的窗；接收窗已广告不可改）：按当前
            // 并发数与 footprint 重算，升压即收紧
            // 未确认数据保留量，降压自动恢复。
            if let Some(state) = state.as_ref() {
                if state.conn.close_reason().is_none() {
                    let peers = inner2
                        .conns
                        .lock()
                        .unwrap()
                        .len()
                        .max(1);
                    let w = quic_windows_for(
                        peers,
                        process_footprint_mb(),
                    );
                    state.conn.set_send_window(w.send);
                }
            }
            let has_udp = state
                .as_ref()
                .map(|s| !s.udp_routes.lock().unwrap().is_empty())
                .unwrap_or(false);
            if idle > IDLE_CONN_TTL && !has_udp {
                if let Some(state) = state {
                    state.conn.close(0u32.into(), b"idle");
                }
                *shared2.state.lock().await = None;
                inner2.conns.lock().unwrap().remove(&shared2.key);
                break;
            }
            if state.is_none()
                || state
                    .as_ref()
                    .map(|s| s.conn.close_reason().is_some())
                    .unwrap_or(false)
            {
                break;
            }
        }
    });
    Ok(state)
}

async fn dial(
    inner: &Arc<ManagerInner>,
    shared: &Arc<SharedConn>,
) -> Result<Arc<ConnState>, String> {
    let cfg = &shared.cfg;
    let port = cfg.connect_port();
    let addrs = crate::dns_cache::lookup(&cfg.host, port).await?;
    let mut last_err = String::new();
    for addr in addrs {
        match dial_addr(inner, cfg, addr).await {
            Ok(state) => return Ok(state),
            Err(e) => last_err = e,
        }
    }
    crate::dns_cache::invalidate(&cfg.host, port);
    Err(last_err)
}

async fn dial_addr(
    inner: &Arc<ManagerInner>,
    cfg: &NodeConfig,
    addr: SocketAddr,
) -> Result<Arc<ConnState>, String> {
    // 并发共享连接数（含本连接）决定窗口聚合预算；
    // 表中含未建连/已断条目时计数偏大、窗口偏小，
    // 方向保守（内存优先），空闲回收后新连接恢复。
    let peers = inner.conns.lock().unwrap().len().max(1);
    let client_config = build_client_config(cfg, peers)?;
    // 出口接口绑定（CELLULAR 上一跳/interface=）：
    // bind_ip 同族时以其为 UDP 源地址；必需语义且
    // 无可用接口地址时报错不直连。
    let bind_ip: Option<std::net::IpAddr> =
        cfg.bind_ip.parse().ok();
    if cfg.bind_required && bind_ip.is_none() {
        return Err(
            "必需出口接口不可用（无蜂窝接口地址），不回退直连"
                .into(),
        );
    }
    let bind: SocketAddr = match bind_ip {
        Some(ip) if ip.is_ipv6() == addr.is_ipv6() => {
            SocketAddr::new(ip, 0)
        }
        _ if addr.is_ipv6() => "[::]:0".parse().unwrap(),
        _ => "0.0.0.0:0".parse().unwrap(),
    };
    let factory = inner.socket_factory.lock().unwrap().clone();
    let hopping = port_hopping_range(cfg);
    let endpoint = if factory.is_some()
        || cfg.underlying.is_some()
        || hopping.is_some()
        || cfg.obfs.eq_ignore_ascii_case("salamander")
        || cfg.obfs.eq_ignore_ascii_case("gecko")
    {
        // underlying 前置优先于测试 factory：QUIC 数据报经
        // socks5/ss/ssr 前置 UDP 中继，不静默直连。
        let raw: Arc<dyn quinn::AsyncUdpSocket> =
            if let Some(underlying) = &cfg.underlying {
                crate::chain::open_udp_relay_socket(underlying, addr)
                    .await?
            } else {
                match &factory {
                    Some(factory) => factory(),
            None => {
                let std_sock = std::net::UdpSocket::bind(bind)
                    .map_err(|e| format!("UDP socket 绑定失败：{e}"))?;
                let runtime = quinn::default_runtime()
                    .ok_or_else(|| "quinn runtime 不可用".to_string())?;
                runtime
                        .wrap_udp_socket(std_sock)
                        .map_err(|e| {
                            format!("UDP socket 包装失败：{e}")
                        })?
                    }
                }
            };
        let socket: Arc<dyn quinn::AsyncUdpSocket> =
            if cfg.obfs.eq_ignore_ascii_case("gecko") {
                Arc::new(GeckoSocket::new(
                    Arc::new(SalamanderSocket::new(
                        raw,
                        cfg.obfs_password.as_bytes().to_vec(),
                    )),
                    cfg.gecko_min_effective() as usize,
                    cfg.gecko_max_effective() as usize,
                ))
            } else if cfg.obfs.eq_ignore_ascii_case("salamander") {
                Arc::new(SalamanderSocket::new(
                    raw,
                    cfg.obfs_password.as_bytes().to_vec(),
                ))
            } else {
                raw
            };
        // 端口跳跃最外层：只改写目的/源端口，不碰载荷，
        // 与 obfs 变换正交。
        let socket: Arc<dyn quinn::AsyncUdpSocket> = match hopping {
            Some((start, end)) => Arc::new(PortHoppingSocket::new(
                socket,
                start,
                end,
                hop_interval(cfg),
            )),
            None => socket,
        };
        let runtime = quinn::default_runtime()
            .ok_or_else(|| "quinn runtime 不可用".to_string())?;
        quinn::Endpoint::new_with_abstract_socket(
            quinn::EndpointConfig::default(),
            None,
            socket,
            runtime,
        )
        .map_err(|e| format!("QUIC endpoint 创建失败：{e}"))?
    } else {
        quinn::Endpoint::client(bind)
            .map_err(|e| format!("QUIC endpoint 创建失败：{e}"))?
    };
    let connecting = endpoint
        .connect_with(client_config, addr, cfg.tls_connect_name())
        .map_err(|e| format!("QUIC 连接发起失败：{e}"))?;
    // TUIC reduce-rtt：有会话票据时 0-RTT 先行（early data），
    // 无票据时 into_0rtt 失败回退普通握手。
    let conn = if cfg.zero_rtt {
        match connecting.into_0rtt() {
            Ok((conn, _accepted)) => conn,
            Err(connecting) => tokio::time::timeout(
                CONNECT_TIMEOUT, connecting,
            )
            .await
            .map_err(|_| {
                format!("QUIC 握手超时：{}:{}", cfg.host, addr.port())
            })?
            .map_err(|e| format!("QUIC 握手失败：{e}"))?,
        }
    } else {
        tokio::time::timeout(CONNECT_TIMEOUT, connecting)
            .await
            .map_err(|_| {
                format!("QUIC 握手超时：{}:{}", cfg.host, addr.port())
            })?
            .map_err(|e| format!("QUIC 握手失败：{e}"))?
    };

    // 协议认证。
    let mut hy2_udp_supported = false;
    let mut h3_keepalive = None;
    match cfg.protocol {
        ProtocolKind::Direct => {
            return Err("direct 节点不走 QUIC 分派".into());
        }
        ProtocolKind::Hysteria2 => {
            let (udp, keepalive) = hy2_authenticate(&conn, cfg).await?;
            hy2_udp_supported = udp;
            h3_keepalive = Some(keepalive);
        }
        ProtocolKind::Tuic => {
            tuic_authenticate(&conn, cfg).await?;
            if cfg.heartbeat_secs > 0 {
                let conn2 = conn.clone();
                let interval = cfg.heartbeat_secs;
                tokio::spawn(async move {
                    loop {
                        tokio::time::sleep(Duration::from_secs(interval)).await;
                        if conn2.close_reason().is_some() {
                            break;
                        }
                        if let Ok(mut send) = conn2.open_uni().await {
                            let _ = send.write_all(&[0x05, 0x04]).await;
                            let _ = send.finish();
                        }
                    }
                });
            }
        }
        ProtocolKind::Shadowquic => {
            // JLS 认证在 TLS 握手内完成，无握手后认证命令。
        }
        ProtocolKind::Snell
        | ProtocolKind::Wireguard
        | ProtocolKind::Tailscale
        | ProtocolKind::Trusttunnel
        | ProtocolKind::Masque
        | ProtocolKind::Socks5
        | ProtocolKind::Http
        | ProtocolKind::Vless
        | ProtocolKind::Ss
        | ProtocolKind::Trojan
        | ProtocolKind::Vmess
        | ProtocolKind::Anytls
        | ProtocolKind::H2connect
        | ProtocolKind::Naive
        | ProtocolKind::Ssh
        | ProtocolKind::Ssr => {
            unreachable!("非 QUIC 协议不走 QUIC dial")
        }
    }

    let state = Arc::new(ConnState {
        conn,
        _endpoint: endpoint,
        hy2_udp_supported,
        udp_routes: Mutex::new(HashMap::new()),
        next_session: Mutex::new(crate::random_u32()),
        _h3_keepalive: h3_keepalive,
        reassembly: Mutex::new(Reassembly::default()),
        sq_assoc: tokio::sync::Mutex::new(None),
    });

    // QUIC datagram 接收分派（Hy2 UDP / TUIC native UDP）。
    {
        let state2 = state.clone();
        let inner2 = inner.clone();
        let protocol = cfg.protocol;
        tokio::spawn(async move {
            loop {
                match state2.conn.read_datagram().await {
                    Ok(data) => dispatch_udp(&inner2, &state2, protocol, data),
                    Err(_) => break,
                }
            }
        });
    }
    // ShadowQUIC stream 模式回程单向流接收。
    if cfg.protocol == ProtocolKind::Shadowquic
        && cfg.udp_over_stream
    {
        let state2 = state.clone();
        let inner2 = inner.clone();
        tokio::spawn(async move {
            let readers = Arc::new(
                std::sync::atomic::AtomicUsize::new(0),
            );
            loop {
                match state2.conn.accept_uni().await {
                    Ok(recv) => {
                        use std::sync::atomic::Ordering;
                        if readers.fetch_add(1, Ordering::Relaxed)
                            >= MAX_UNI_READERS
                        {
                            readers
                                .fetch_sub(1, Ordering::Relaxed);
                            drop(recv);
                            continue;
                        }
                        let readers2 = readers.clone();
                        let inner3 = inner2.clone();
                        let state3 = state2.clone();
                        tokio::spawn(async move {
                            sq_handle_uni_stream(
                                inner3, state3, recv,
                            )
                            .await;
                            readers2
                                .fetch_sub(1, Ordering::Relaxed);
                        });
                    }
                    Err(_) => break,
                }
            }
        });
    }
    // TUIC 单向流 Packet 接收（udp-relay-mode=quic 时服务端走 uni 流；
    // native 模式下也接受，兼容服务端选择）。
    if cfg.protocol == ProtocolKind::Tuic {
        let state2 = state.clone();
        let inner2 = inner.clone();
        tokio::spawn(async move {
            let readers = Arc::new(
                std::sync::atomic::AtomicUsize::new(0),
            );
            loop {
                match state2.conn.accept_uni().await {
                    Ok(mut recv) => {
                        use std::sync::atomic::Ordering;
                        if readers.fetch_add(1, Ordering::Relaxed)
                            >= MAX_UNI_READERS
                        {
                            readers
                                .fetch_sub(1, Ordering::Relaxed);
                            drop(recv);
                            continue;
                        }
                        let state3 = state2.clone();
                        let inner3 = inner2.clone();
                        let readers2 = readers.clone();
                        tokio::spawn(async move {
                            if let Ok(data) = recv
                                .read_to_end(TUIC_UNI_MAX_BYTES)
                                .await
                            {
                                dispatch_udp(
                                    &inner3,
                                    &state3,
                                    ProtocolKind::Tuic,
                                    Bytes::from(data),
                                );
                            }
                            readers2.fetch_sub(
                                1,
                                std::sync::atomic::Ordering::Relaxed,
                            );
                        });
                    }
                    Err(_) => break,
                }
            }
        });
    }
    Ok(state)
}

/// 进程级共享的 TLS 会话恢复票据缓存（0-RTT 用）。
/// 64 张票据足够覆盖节点轮换（共享连接上限 4），
/// 此前 256 张的常驻无实际收益。
fn shared_resumption() -> rustls::client::Resumption {
    static RESUMPTION: std::sync::OnceLock<
        rustls::client::Resumption,
    > = std::sync::OnceLock::new();
    RESUMPTION
        .get_or_init(|| {
            rustls::client::Resumption::in_memory_sessions(64)
        })
        .clone()
}

/// QUIC datagram 收/发缓冲（Hy2/TUIC/MASQUE/WARP/
/// TrustTunnel H3 共用）。
/// 64KiB 约 42 个满 MTU 数据报；消费端为串行 UDP 中继，
/// 正常排空远快于灌入，超限由 quinn 丢弃最旧 datagram
/// （UDP 语义，QUIC/游戏流量自带重传或容忍丢包）。
/// 此前 128KiB；MASQUE 发送侧与 TrustTunnel H3 此前
/// 未设、吃 quinn 默认（收 1.25MB + 发 1MiB/连接），
/// 一并收进此常数。
pub(crate) const QUIC_DATAGRAM_BUFFER: usize = 64 * 1024;

/// 一条 QUIC 连接的窗口三元组（字节）。
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct QuicWindows {
    pub stream: u32,
    pub conn: u32,
    pub send: u64,
}

/// QUIC 窗口自适应（纯函数，单测覆盖）：按并发共享
/// 连接数与进程 footprint 双因子定窗，建连时写入
/// TransportConfig（接收窗是已广告信用，存量连接
/// 无法事后收缩；发送窗可在空闲回收周期对存量
/// 连接动态调整，见 get_or_dial 回收任务）。
///
/// - 并发因子：1–2 条连接 512KiB/连接（单连接吞吐
///   不打折，200ms RTT 下回程上限约 20Mbps、100ms
///   约 40Mbps）；3 条 384KiB、4 条及以上 256KiB，
///   顺序建连的聚合接收窗上限由 4×512KiB 降到
///   512+512+384+256=1664KiB。窗口为信用额度非
///   预分配，实际占用随消费速度差增长。
/// - 压力因子：footprint 阈值与 Swift MemoryBudget
///   分级一致（20/30/40MB），依次 ×3/4、×1/2、×1/4，
///   连接窗下限 64KiB（保活/小包流量不断流，大流量
///   在临界档本就该让路给保隧道）。footprint 未知
///   （非 Darwin/采样失败）按常态，不误伤吞吐。
/// - 发送窗与连接窗同值：quinn 默认 send_window
///   10MiB/连接（8×1.25MiB），应用写入的未确认数据
///   可在 quinn 内保留到该上限，慢上行+大对端窗口
///   时是未封顶的峰值项；同值封顶后上行吞吐上限
///   与回程同口径。
pub(crate) fn quic_windows_for(
    peers: usize,
    footprint_mb: Option<f64>,
) -> QuicWindows {
    let base: u32 = match peers {
        0 | 1 | 2 => 512 * 1024,
        3 => 384 * 1024,
        _ => 256 * 1024,
    };
    let (num, den): (u32, u32) = match footprint_mb {
        Some(mb) if mb >= 40.0 => (1, 4),
        Some(mb) if mb >= 30.0 => (1, 2),
        Some(mb) if mb >= 20.0 => (3, 4),
        _ => (1, 1),
    };
    let conn = (base * num / den).max(64 * 1024);
    QuicWindows {
        stream: (conn / 2).max(32 * 1024),
        conn,
        send: conn as u64,
    }
}

/// 进程 phys_footprint（MB），与 Swift MemoryGuard
/// 同口径（task_info TASK_VM_INFO）。Rust 侧自采样
/// 使 QUIC 窗口压力自适应不依赖 FFI 传档位；只在
/// 建连与 30 秒回收周期调用，非热路径。非 Darwin
/// 平台（本地单测）返回 None 按常态定窗。
pub(crate) fn process_footprint_mb() -> Option<f64> {
    #[cfg(any(target_os = "ios", target_os = "macos"))]
    {
        // task_vm_info 中 phys_footprint 偏移 0x90
        // （mach/task_info.h，REV1 布局 38 个 32 位
        // 字）；缓冲给足 512B，count 以 32 位字计。
        const TASK_VM_INFO: i32 = 22;
        extern "C" {
            fn task_info(
                task: u32,
                flavor: i32,
                info: *mut i32,
                count: *mut u32,
            ) -> i32;
            static mach_task_self_: u32;
        }
        let mut buf = [0u64; 64];
        let mut count: u32 = 128;
        let kr = unsafe {
            task_info(
                mach_task_self_,
                TASK_VM_INFO,
                buf.as_mut_ptr() as *mut i32,
                &mut count,
            )
        };
        if kr != 0 || count < 38 {
            return None;
        }
        let bytes = buf[18];
        // 合理性钳制：布局若与预期不符宁可按常态，
        // 不拿垃圾值把窗口压到下限或放无上限。
        if !(1024 * 1024..=512 * 1024 * 1024)
            .contains(&bytes)
        {
            return None;
        }
        Some(bytes as f64 / 1_048_576.0)
    }
    #[cfg(not(any(target_os = "ios", target_os = "macos")))]
    {
        None
    }
}

/// 把自适应窗口写入 TransportConfig。peers 为含
/// 本连接在内的并发共享连接数（MASQUE/WARP 单
/// 引擎连接传 1，压力因子仍生效）。
pub(crate) fn apply_quic_windows_with_peers(
    transport: &mut quinn::TransportConfig,
    peers: usize,
) {
    let w = quic_windows_for(peers, process_footprint_mb());
    transport.stream_receive_window(
        quinn::VarInt::from_u32(w.stream),
    );
    transport
        .receive_window(quinn::VarInt::from_u32(w.conn));
    transport.send_window(w.send);
}

/// 单引擎连接（MASQUE/WARP）入口：peers=1。
pub(crate) fn apply_quic_windows(
    transport: &mut quinn::TransportConfig,
) {
    apply_quic_windows_with_peers(transport, 1);
}

/// 节点 ECH 模式：ech_config_list 非空真 ECH，否则
/// ech=true 用 GREASE。MASQUE/TrustTunnel H3 共用。
pub(crate) fn ech_mode(
    cfg: &NodeConfig,
) -> Result<Option<rustls::client::EchMode>, String> {
    if !cfg.ech_config_list.is_empty() {
        let list = crate::snell::base64_decode(&cfg.ech_config_list)
            .ok_or("ech-config-list 不是合法 base64")?;
        let suites: Vec<&'static dyn rustls::crypto::hpke::Hpke> =
            vec![&ECH_HPKE_AES128, &ECH_HPKE_CHACHA];
        let config = rustls::client::EchConfig::new(
            rustls::pki_types::EchConfigListBytes::from(list.as_slice()),
            &suites,
        )
        .map_err(|e| format!("ECH 配置无效：{e}"))?;
        Ok(Some(rustls::client::EchMode::Enable(config)))
    } else if cfg.ech {
        Ok(Some(rustls::client::EchMode::Grease(
            rustls::client::EchGreaseConfig::new(
                &ECH_HPKE_AES128,
                rustls::crypto::hpke::HpkePublicKey(
                    crate::random_bytes(32),
                ),
            ),
        )))
    } else {
        Ok(None)
    }
}

fn build_client_config(
    cfg: &NodeConfig,
    peers: usize,
) -> Result<quinn::ClientConfig, String> {
    if cfg.protocol == ProtocolKind::Shadowquic {
        // JLS 自研 crypto session（shadowquic.rs）：ALPN
        // 缺省 h3（官方配置口径），拥塞控制 cubic 缺省
        // （quinn 默认）/bbr/reno 按 cc 映射。
        let alpn = if cfg.alpn.is_empty() {
            vec!["h3".to_string()]
        } else {
            cfg.alpn.clone()
        };
        let crypto = crate::shadowquic::JlsClientConfig::new(
            cfg.username.clone(),
            cfg.password.clone(),
            alpn,
            cfg.zero_rtt,
            format!("{}:{}", cfg.host, cfg.port),
        );
        let mut client =
            quinn::ClientConfig::new(Arc::new(crypto));
        let mut transport = quinn::TransportConfig::default();
        transport.max_idle_timeout(Some(
            quinn::IdleTimeout::try_from(Duration::from_secs(30))
                .unwrap(),
        ));
        transport.keep_alive_interval(Some(Duration::from_secs(10)));
        transport.datagram_receive_buffer_size(
            Some(QUIC_DATAGRAM_BUFFER),
        );
        transport
            .datagram_send_buffer_size(QUIC_DATAGRAM_BUFFER);
        apply_quic_windows_with_peers(&mut transport, peers);
        transport.max_concurrent_bidi_streams(64u32.into());
        transport.max_concurrent_uni_streams(64u32.into());
        match cfg.cc.trim().to_ascii_lowercase().as_str() {
            "bbr" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::BbrConfig::default(),
                ));
            }
            "reno" | "new_reno" => {
                transport.congestion_controller_factory(Arc::new(
                    quinn::congestion::NewRenoConfig::default(),
                ));
            }
            _ => {}
        }
        client.transport_config(Arc::new(transport));
        return Ok(client);
    }
    // 统一 TLS 选项：sni=off 不发 SNI、预期证书名分离
    // 校验、pin、ALPN（显式优先/缺省 h3）；QUIC 忽略
    // client-fingerprint（自建 ClientHello）。
    let opts = crate::tls_client::TlsOptions::from_node_quic(cfg);
    let mut tls = (*crate::tls_client::build_rustls_config_with_ech(
        &opts,
        ech_mode(cfg)?,
    )?)
    .clone();
    // TUIC reduce-rtt：early data + 会话恢复票据缓存
    // （进程级共享 store，clone 共享同一 Arc）。
    if cfg.zero_rtt {
        tls.enable_early_data = true;
        tls.resumption = shared_resumption();
    }
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| format!("TLS 配置失败：{e}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.datagram_receive_buffer_size(
            Some(QUIC_DATAGRAM_BUFFER),
        );
    transport
            .datagram_send_buffer_size(QUIC_DATAGRAM_BUFFER);
    apply_quic_windows_with_peers(&mut transport, peers);
    transport.max_concurrent_bidi_streams(64u32.into());
    transport.max_concurrent_uni_streams(64u32.into());
    // 拥塞控制：cc=brutal 或设置 upload 带宽 -> Brutal 固定速率
    // （丢包补偿）；cc=reno -> NewReno；cc=bbr/默认 -> BBR。
    let cc = cfg.cc.to_ascii_lowercase();
    if cc == "brutal" || (cc.is_empty() && cfg.up_bps > 0) {
        let rate = if cfg.up_bps > 0 {
            cfg.up_bps
        } else if cfg.down_bps > 0 {
            cfg.down_bps
        } else {
            10 * 1024 * 1024
        };
        transport.congestion_controller_factory(Arc::new(
            BrutalConfig { rate_bps: rate },
        ));
    } else if cc == "reno" {
        transport.congestion_controller_factory(Arc::new(
            quinn::congestion::NewRenoConfig::default(),
        ));
    } else if cc == "bbr" || cc.is_empty() {
        transport.congestion_controller_factory(Arc::new(
            quinn::congestion::BbrConfig::default(),
        ));
    }
    client.transport_config(Arc::new(transport));
    Ok(client)
}

// MARK: - Brutal 拥塞控制（固定速率 + 丢包补偿）

#[derive(Debug, Clone)]
struct BrutalConfig {
    rate_bps: u64,
}

#[derive(Debug, Clone)]
struct Brutal {
    rate_bps: u64,
    rtt: Duration,
    acked: u64,
    lost: u64,
    mtu: u16,
}

impl quinn::congestion::ControllerFactory for BrutalConfig {
    fn build(
        self: Arc<Self>,
        _now: std::time::Instant,
        current_mtu: u16,
    ) -> Box<dyn quinn::congestion::Controller> {
        Box::new(Brutal {
            rate_bps: self.rate_bps,
            rtt: Duration::from_millis(100),
            acked: 0,
            lost: 0,
            mtu: current_mtu,
        })
    }
}

/// Brutal 窗口上限：rate×RTT 在高带宽高 RTT 时可达
/// 上百 MB 在途数据，扩展内存下封顶 16MiB（pacing
/// 速率不变，窗口只限突发在途量）。
const BRUTAL_MAX_WINDOW: u64 = 4 * 1024 * 1024;

impl Brutal {
    /// acked/lost 衰减：累计值永不衰减时早期丢包会
    /// 永久抬高补偿率。总量超 16MiB 时双双减半，
    /// 等效滑动窗口统计。
    fn decay(&mut self) {
        if self.acked + self.lost > 16 * 1024 * 1024 {
            self.acked /= 2;
            self.lost /= 2;
        }
    }

    fn effective_rate(&self) -> u64 {
        let total = self.acked + self.lost;
        if total == 0 || self.lost == 0 {
            return self.rate_bps;
        }
        let loss = self.lost as f64 / total as f64;
        let compensated = self.rate_bps as f64 / (1.0 - loss.min(0.5));
        compensated as u64
    }
}

impl quinn::congestion::Controller for Brutal {
    fn on_ack(
        &mut self,
        _now: std::time::Instant,
        _sent: std::time::Instant,
        bytes: u64,
        _app_limited: bool,
        rtt: &quinn_proto::RttEstimator,
    ) {
        self.acked += bytes;
        self.rtt = rtt.get();
        self.decay();
    }
    fn on_congestion_event(
        &mut self,
        _now: std::time::Instant,
        _sent: std::time::Instant,
        _is_persistent_congestion: bool,
        lost_bytes: u64,
    ) {
        self.lost += lost_bytes;
        self.decay();
    }
    fn on_mtu_update(&mut self, new_mtu: u16) {
        self.mtu = new_mtu;
    }
    fn window(&self) -> u64 {
        let rtt_secs = self.rtt.as_secs_f64().max(0.01);
        let window = (self.effective_rate() as f64 * rtt_secs) as u64;
        window
            .clamp(self.mtu as u64 * 10, BRUTAL_MAX_WINDOW)
    }
    fn metrics(&self) -> quinn::congestion::ControllerMetrics {
        let mut metrics = quinn::congestion::ControllerMetrics::default();
        metrics.congestion_window = self.window();
        metrics.pacing_rate = Some(self.effective_rate() * 8);
        metrics
    }
    fn clone_box(&self) -> Box<dyn quinn::congestion::Controller> {
        Box::new(self.clone())
    }
    fn initial_window(&self) -> u64 {
        // 初始窗口不整窗突发：封顶 256KiB，pacing 随后
        // 按速率放行。
        self.window().min(256 * 1024)
    }
    fn into_any(self: Box<Self>) -> Box<dyn std::any::Any> {
        self
    }
}

// MARK: - TCP 流泵

async fn run_stream(
    inner: Arc<ManagerInner>,
    conn_id: u64,
    mut send_stream: quinn::SendStream,
    mut recv_stream: quinn::RecvStream,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    let mut write_open = true;
    let mut was_full = false;
    // 批量写复用容器：一次排空队列里已就绪的 Data 块，
    // write_all_chunks 零拷贝合并为更少的 QUIC 帧。
    let mut chunks: Vec<Bytes> = Vec::new();
    loop {
        tokio::select! {
            cmd = rx.recv(), if write_open => {
                match cmd {
                    Some(StreamCmd::Data(data)) => {
                        chunks.clear();
                        let mut total = data.len();
                        chunks.push(Bytes::from(data));
                        let mut deferred: Option<StreamCmd> = None;
                        while total < 256 * 1024 {
                            match rx.try_recv() {
                                Ok(StreamCmd::Data(extra)) => {
                                    total += extra.len();
                                    chunks.push(Bytes::from(extra));
                                }
                                Ok(other) => {
                                    deferred = Some(other);
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                        if send_stream
                            .write_all_chunks(&mut chunks)
                            .await
                            .is_err()
                        {
                            break;
                        }
                        if was_full && rx.len() < SEND_QUEUE_CHUNKS / 2 {
                            was_full = false;
                            (inner.sink)(conn_id, Event::Writable);
                        }
                        match deferred {
                            Some(StreamCmd::CloseWrite) => {
                                let _ = send_stream.finish();
                                write_open = false;
                            }
                            Some(StreamCmd::Cancel) => {
                                let _ = send_stream.reset(0u32.into());
                                let _ = recv_stream.stop(0u32.into());
                                break;
                            }
                            _ => {}
                        }
                    }
                    Some(StreamCmd::CloseWrite) => {
                        let _ = send_stream.finish();
                        write_open = false;
                    }
                    Some(StreamCmd::Cancel) | None => {
                        let _ = send_stream.reset(0u32.into());
                        let _ = recv_stream.stop(0u32.into());
                        break;
                    }
                }
            }
            // read_chunk 零拷贝交付 Bytes（原 read+to_vec 每块多一次拷贝）。
            read = recv_stream.read_chunk(32 * 1024, true) => {
                match read {
                    Ok(Some(chunk)) if !chunk.bytes.is_empty() => {
                        (inner.sink)(conn_id, Event::Data(chunk.bytes));
                    }
                    Ok(_) => break, // EOF
                    Err(_) => break,
                }
            }
        }
        if rx.len() >= SEND_QUEUE_CHUNKS {
            was_full = true;
        }
    }
    inner.streams.lock().unwrap().remove(&conn_id);
    (inner.sink)(conn_id, Event::Closed);
}

async fn open_tcp_stream(
    state: &Arc<ConnState>,
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(quinn::SendStream, quinn::RecvStream, Vec<u8>), String> {
    let (mut send, mut recv) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        state.conn.open_bi(),
    )
    .await
    .map_err(|_| "打开 QUIC 双向流超时".to_string())?
    .map_err(|e| format!("打开 QUIC 双向流失败：{e}"))?;
    match cfg.protocol {
        ProtocolKind::Direct => {
            return Err("direct 节点不走 QUIC 分派".into());
        }
        ProtocolKind::Hysteria2 => {
            let req = hy2_tcp_request(target_host, target_port);
            send.write_all(&req)
                .await
                .map_err(|e| format!("发送 TCPRequest 失败：{e}"))?;
            // 读 TCPResponse（容忍与首包 payload 同块到达，余量交付）。
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            let initial = loop {
                if let Some((status, message, consumed)) = parse_hy2_tcp_response(&buf)? {
                    if status != 0 {
                        return Err(format!(
                            "hysteria2 服务端拒绝 TCP 连接：{message}"
                        ));
                    }
                    break buf[consumed..].to_vec();
                }
                let n = tokio::time::timeout(CONNECT_TIMEOUT, recv.read(&mut chunk))
                    .await
                    .map_err(|_| "等待 TCPResponse 超时".to_string())?
                    .map_err(|e| format!("读取 TCPResponse 失败：{e}"))?
                    .ok_or_else(|| "服务端在 TCPResponse 前关闭流".to_string())?;
                buf.extend_from_slice(&chunk[..n]);
                if buf.len() > 64 * 1024 {
                    return Err("TCPResponse 过大".into());
                }
            };
            Ok((send, recv, initial))
        }
        ProtocolKind::Tuic => {
            let header = tuic_connect_header(target_host, target_port)?;
            send.write_all(&header)
                .await
                .map_err(|e| format!("发送 TUIC Connect 失败：{e}"))?;
            // TUIC 无服务端响应，立即开始转发（认证失败表现为流重置）。
            Ok((send, recv, Vec::new()))
        }
        ProtocolKind::Shadowquic => {
            let mut command =
                vec![crate::shadowquic::CMD_TCP_CONNECT];
            command.extend(crate::shadowquic::socks_addr_encode(
                target_host,
                target_port,
            )?);
            send.write_all(&command)
                .await
                .map_err(|e| {
                    format!("发送 shadowquic TCP Connect 失败：{e}")
                })?;
            // 无服务端响应头，立即开始转发。
            Ok((send, recv, Vec::new()))
        }
        ProtocolKind::Snell
        | ProtocolKind::Wireguard
        | ProtocolKind::Tailscale
        | ProtocolKind::Trusttunnel
        | ProtocolKind::Masque
        | ProtocolKind::Socks5
        | ProtocolKind::Http
        | ProtocolKind::Vless
        | ProtocolKind::Ss
        | ProtocolKind::Trojan
        | ProtocolKind::Vmess
        | ProtocolKind::Anytls
        | ProtocolKind::H2connect
        | ProtocolKind::Naive
        | ProtocolKind::Ssh
        | ProtocolKind::Ssr => {
            unreachable!("非 QUIC 协议不走 QUIC 流")
        }
    }
}

// MARK: - Hysteria2

/// HTTP/3 认证：POST /auth，Host=hysteria，Hysteria-Auth /
/// Hysteria-CC-RX / Hysteria-Padding；状态 233 为成功。
/// 返回 (服务端是否支持 UDP, h3 driver 保活任务)。
async fn hy2_authenticate(
    conn: &quinn::Connection,
    cfg: &NodeConfig,
) -> Result<(bool, tokio::task::JoinHandle<()>), String> {
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        h3::client::new(h3_conn),
    )
    .await
    .map_err(|_| "HTTP/3 初始化超时".to_string())?
    .map_err(|e| format!("HTTP/3 初始化失败：{e}"))?;

    let padding: String = crate::random_bytes(32)
        .iter()
        .map(|b| (b'a' + b % 26) as char)
        .collect();
    let request = http::Request::builder()
        .method("POST")
        .uri("https://hysteria/auth")
        .header("hysteria-auth", &cfg.password)
        .header("hysteria-cc-rx", cfg.down_bps.to_string())
        .header("hysteria-padding", padding)
        .body(())
        .map_err(|e| format!("构造认证请求失败：{e}"))?;

    // driver 需与请求并发推进。SendRequest 不能 drop（drop 会
    // 关闭整个 HTTP/3 连接），认证后移交保活任务与 driver 一起
    // 存活到 QUIC 连接结束。
    let (keepalive_tx, keepalive_rx) = tokio::sync::oneshot::channel();
    let driver_task = tokio::spawn(async move {
        let _send_request = keepalive_rx.await;
        let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let auth = async {
        let mut stream = send_request
            .send_request(request)
            .await
            .map_err(|e| format!("发送认证请求失败：{e}"))?;
        stream
            .finish()
            .await
            .map_err(|e| format!("结束认证请求失败：{e}"))?;
        let response = stream
            .recv_response()
            .await
            .map_err(|e| format!("读取认证响应失败：{e}"))?;
        Ok::<_, String>(response)
    };
    let response = match tokio::time::timeout(CONNECT_TIMEOUT, auth).await {
        Ok(Ok(r)) => r,
        Ok(Err(e)) => {
            driver_task.abort();
            return Err(e);
        }
        Err(_) => {
            driver_task.abort();
            return Err("hysteria2 认证超时".into());
        }
    };
    if response.status().as_u16() != 233 {
        driver_task.abort();
        return Err(format!(
            "hysteria2 认证失败（HTTP {}，密码错误或服务端非 Hysteria2）",
            response.status().as_u16()
        ));
    }
    let udp = response
        .headers()
        .get("hysteria-udp")
        .and_then(|v| v.to_str().ok())
        .map(|v| v.eq_ignore_ascii_case("true"))
        .unwrap_or(false);
    let _ = keepalive_tx.send(send_request);
    Ok((udp, driver_task))
}

/// QUIC varint 编码（RFC 9000 §16）。
pub fn encode_varint(mut value: u64, out: &mut Vec<u8>) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1 << 30 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        value |= 0xC000_0000_0000_0000;
        out.extend_from_slice(&value.to_be_bytes());
    }
}

/// QUIC varint 解码：返回 (值, 消费字节)；数据不足返回 None。
pub fn decode_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let len = 1usize << (first >> 6);
    if data.len() < len {
        return None;
    }
    let mut value = (first & 0x3F) as u64;
    for i in 1..len {
        value = (value << 8) | data[i] as u64;
    }
    Some((value, len))
}

fn format_host_port(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// TCPRequest：varint 0x401 + varint 地址长 + 地址 + varint padding 长 + padding。
pub fn hy2_tcp_request(host: &str, port: u16) -> Vec<u8> {
    let addr = format_host_port(host, port);
    let padding = crate::random_bytes(16);
    let mut out = Vec::new();
    encode_varint(0x401, &mut out);
    encode_varint(addr.len() as u64, &mut out);
    out.extend_from_slice(addr.as_bytes());
    encode_varint(padding.len() as u64, &mut out);
    out.extend_from_slice(&padding);
    out
}

/// 解析 TCPResponse：status u8 + varint msg 长 + msg +
/// varint padding 长 + padding。数据不足 Ok(None)；
/// 返回 (status, message, 消费字节)。
pub fn parse_hy2_tcp_response(
    data: &[u8],
) -> Result<Option<(u8, String, usize)>, String> {
    if data.is_empty() {
        return Ok(None);
    }
    let status = data[0];
    let mut offset = 1;
    let (msg_len, n) = match decode_varint(&data[offset..]) {
        Some(v) => v,
        None => return Ok(None),
    };
    offset += n;
    if data.len() < offset + msg_len as usize {
        return Ok(None);
    }
    let message =
        String::from_utf8_lossy(&data[offset..offset + msg_len as usize]).into_owned();
    offset += msg_len as usize;
    let (pad_len, n) = match decode_varint(&data[offset..]) {
        Some(v) => v,
        None => return Ok(None),
    };
    offset += n;
    if data.len() < offset + pad_len as usize {
        return Ok(None);
    }
    offset += pad_len as usize;
    Ok(Some((status, message, offset)))
}

/// UDPMessage 编码（单片或分片之一）。
pub fn hy2_udp_message(
    session_id: u32,
    packet_id: u16,
    frag_id: u8,
    frag_count: u8,
    addr: &str,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(8 + addr.len() + payload.len() + 2);
    out.extend_from_slice(&session_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_id);
    out.push(frag_count);
    encode_varint(addr.len() as u64, &mut out);
    out.extend_from_slice(addr.as_bytes());
    out.extend_from_slice(payload);
    out
}

pub struct Hy2UdpMessage {
    pub session_id: u32,
    pub packet_id: u16,
    pub frag_id: u8,
    pub frag_count: u8,
    pub addr: String,
    pub payload: Vec<u8>,
}

pub fn parse_hy2_udp_message(data: &[u8]) -> Option<Hy2UdpMessage> {
    if data.len() < 8 {
        return None;
    }
    let session_id = u32::from_be_bytes(data[0..4].try_into().ok()?);
    let packet_id = u16::from_be_bytes(data[4..6].try_into().ok()?);
    let frag_id = data[6];
    let frag_count = data[7];
    let (addr_len, n) = decode_varint(&data[8..])?;
    let start = 8 + n;
    let end = start + addr_len as usize;
    if data.len() < end {
        return None;
    }
    Some(Hy2UdpMessage {
        session_id,
        packet_id,
        frag_id,
        frag_count,
        addr: String::from_utf8_lossy(&data[start..end]).into_owned(),
        payload: data[end..].to_vec(),
    })
}

// MARK: - TUIC v5

/// 认证：单向流发送 0x05 0x00 + UUID + TOKEN，
/// TOKEN = TLS exporter(label=UUID 字节, context=密码, 32)。
async fn tuic_authenticate(
    conn: &quinn::Connection,
    cfg: &NodeConfig,
) -> Result<(), String> {
    let uuid = parse_uuid(&cfg.uuid).ok_or_else(|| "tuic uuid 无效".to_string())?;
    let mut token = [0u8; 32];
    conn.export_keying_material(&mut token, &uuid, cfg.password.as_bytes())
        .map_err(|_| "TLS exporter 派生 TUIC token 失败".to_string())?;
    let mut msg = Vec::with_capacity(50);
    msg.push(0x05);
    msg.push(0x00);
    msg.extend_from_slice(&uuid);
    msg.extend_from_slice(&token);
    let mut send = tokio::time::timeout(CONNECT_TIMEOUT, conn.open_uni())
        .await
        .map_err(|_| "打开 TUIC 认证流超时".to_string())?
        .map_err(|e| format!("打开 TUIC 认证流失败：{e}"))?;
    send.write_all(&msg)
        .await
        .map_err(|e| format!("发送 TUIC 认证失败：{e}"))?;
    send.finish()
        .map_err(|e| format!("结束 TUIC 认证流失败：{e}"))?;
    Ok(())
}

/// TUIC 地址编码：TYPE + ADDR + PORT BE。
/// 0x00 域名（1 字节长度）/ 0x01 IPv4 / 0x02 IPv6 / 0xFF None。
pub fn tuic_encode_address(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let bare = host.trim_start_matches('[').trim_end_matches(']');
    if let Ok(v4) = bare.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&v4.octets());
    } else if let Ok(v6) = bare.parse::<std::net::Ipv6Addr>() {
        out.push(0x02);
        out.extend_from_slice(&v6.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(format!("目标主机名无效：{host}"));
        }
        out.push(0x00);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// 解码 TUIC 地址：返回 ((host, port) 或 None 地址, 消费字节)。
pub fn tuic_decode_address(
    data: &[u8],
) -> Option<(Option<(String, u16)>, usize)> {
    let kind = *data.first()?;
    match kind {
        0xFF => Some((None, 1)),
        0x00 => {
            let len = *data.get(1)? as usize;
            if data.len() < 2 + len + 2 {
                return None;
            }
            let host = String::from_utf8_lossy(&data[2..2 + len]).into_owned();
            let port = u16::from_be_bytes([data[2 + len], data[3 + len]]);
            Some((Some((host, port)), 2 + len + 2))
        }
        0x01 => {
            if data.len() < 7 {
                return None;
            }
            let host = std::net::Ipv4Addr::new(data[1], data[2], data[3], data[4]);
            let port = u16::from_be_bytes([data[5], data[6]]);
            Some((Some((host.to_string(), port)), 7))
        }
        0x02 => {
            if data.len() < 19 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&data[1..17]);
            let host = std::net::Ipv6Addr::from(octets);
            let port = u16::from_be_bytes([data[17], data[18]]);
            Some((Some((host.to_string(), port)), 19))
        }
        _ => None,
    }
}

/// Connect 头：0x05 0x01 + 地址。
pub fn tuic_connect_header(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let mut out = vec![0x05, 0x01];
    out.extend_from_slice(&tuic_encode_address(host, port)?);
    Ok(out)
}

/// Packet 头 + payload：0x05 0x02 + ASSOC_ID + PKT_ID +
/// FRAG_TOTAL + FRAG_ID + SIZE + 地址（非首片为 None 0xFF）+ payload。
pub fn tuic_packet(
    assoc_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: Option<(&str, u16)>,
    payload: &[u8],
) -> Result<Vec<u8>, String> {
    let encoded = match addr {
        Some((host, port)) => Some(tuic_encode_address(host, port)?),
        None => None,
    };
    Ok(tuic_packet_encoded(
        assoc_id,
        packet_id,
        frag_total,
        frag_id,
        encoded.as_deref(),
        payload,
    ))
}

/// tuic_packet 的预编码地址版（UDP worker 每会话只编码
/// 一次地址，热路径不再解析 IP/分配地址缓冲）。
fn tuic_packet_encoded(
    assoc_id: u16,
    packet_id: u16,
    frag_total: u8,
    frag_id: u8,
    addr: Option<&[u8]>,
    payload: &[u8],
) -> Vec<u8> {
    let mut out = Vec::with_capacity(
        10 + addr.map_or(1, |a| a.len()) + payload.len(),
    );
    out.push(0x05);
    out.push(0x02);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    match addr {
        Some(encoded) => out.extend_from_slice(encoded),
        None => out.push(0xFF),
    }
    out.extend_from_slice(payload);
    out
}

pub struct TuicPacket {
    pub assoc_id: u16,
    pub packet_id: u16,
    pub frag_total: u8,
    pub frag_id: u8,
    pub addr: Option<(String, u16)>,
    pub payload: Vec<u8>,
}

pub fn parse_tuic_packet(data: &[u8]) -> Option<TuicPacket> {
    if data.len() < 10 || data[0] != 0x05 || data[1] != 0x02 {
        return None;
    }
    let assoc_id = u16::from_be_bytes([data[2], data[3]]);
    let packet_id = u16::from_be_bytes([data[4], data[5]]);
    let frag_total = data[6];
    let frag_id = data[7];
    let size = u16::from_be_bytes([data[8], data[9]]) as usize;
    let (addr, consumed) = tuic_decode_address(&data[10..])?;
    let start = 10 + consumed;
    if data.len() < start + size {
        return None;
    }
    Some(TuicPacket {
        assoc_id,
        packet_id,
        frag_total,
        frag_id,
        addr,
        payload: data[start..start + size].to_vec(),
    })
}

/// Dissociate：0x05 0x03 + ASSOC_ID。
pub fn tuic_dissociate(assoc_id: u16) -> Vec<u8> {
    let mut out = vec![0x05, 0x03];
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out
}

async fn send_tuic_packet(
    state: &Arc<ConnState>,
    cfg: &NodeConfig,
    msg: Vec<u8>,
) -> Result<(), String> {
    if cfg.udp_relay_mode.eq_ignore_ascii_case("quic") {
        let mut send = state
            .conn
            .open_uni()
            .await
            .map_err(|e| format!("打开 TUIC 单向流失败：{e}"))?;
        send.write_all(&msg)
            .await
            .map_err(|e| format!("发送 TUIC Packet 失败：{e}"))?;
        send.finish()
            .map_err(|e| format!("结束 TUIC Packet 流失败：{e}"))?;
        Ok(())
    } else {
        state
            .conn
            .send_datagram(Bytes::from(msg))
            .map_err(|e| format!("发送 TUIC datagram 失败：{e}"))
    }
}


// MARK: - ShadowQUIC UDP association
//
// 每条 QUIC 连接一条控制 bistream：首发命令
// 0x03（datagram）/0x04（unistream）+ 绑定 SOCKSADDR
// （127.0.0.1:0，服务端据此绑远程 socket）；之后每个
// 目标在控制流注册 SOCKSADDR + 客户端 context id
// （= 本地 UDP session id，u16），数据报只带
// context id + payload。服务端回程用独立 context id
// 空间：先在同一控制流发 SOCKSADDR + 服务端 context
// id，客户端按 SOCKSADDR 线格式字节映射回本地会话。
// 协议无注销命令：会话结束只摘本地路由，context
// 注册随连接关闭释放（官方实现同口径）。

/// association context 映射上限（client/server 两表
/// 各自）：单条约数十字节，1024 条远低于隧道内存
/// 预算，防目的轮换/服务端洪泛无界增长。
const SQ_MAX_CONTEXTS: usize = 256;

struct SqAssoc {
    control_send: tokio::sync::Mutex<quinn::SendStream>,
    /// 目标 SOCKSADDR 线格式 -> 客户端 context id。
    client_ctx: Mutex<HashMap<Vec<u8>, u16>>,
    /// 服务端 context id -> 目标 SOCKSADDR 线格式。
    server_ctx: Mutex<HashMap<u16, Vec<u8>>>,
    /// stream 模式每 context 复用的单向流（首包带
    /// context id，后续只带 LEN+payload）。
    uni_streams:
        tokio::sync::Mutex<HashMap<u16, quinn::SendStream>>,
}

/// 取或建 association（控制流懒创建 + 回程映射读任务）。
async fn sq_ensure_assoc(
    state: &Arc<ConnState>,
    cfg: &NodeConfig,
) -> Result<Arc<SqAssoc>, String> {
    let mut guard = state.sq_assoc.lock().await;
    if let Some(assoc) = guard.as_ref() {
        return Ok(assoc.clone());
    }
    let (mut send, mut recv) = tokio::time::timeout(
        CONNECT_TIMEOUT,
        state.conn.open_bi(),
    )
    .await
    .map_err(|_| "打开 shadowquic UDP 控制流超时".to_string())?
    .map_err(|e| format!("打开 shadowquic UDP 控制流失败：{e}"))?;
    let mut command = vec![if cfg.udp_over_stream {
        crate::shadowquic::CMD_UDP_STREAM
    } else {
        crate::shadowquic::CMD_UDP_DATAGRAM
    }];
    command.extend(crate::shadowquic::socks_addr_encode(
        "127.0.0.1", 0,
    )?);
    send.write_all(&command)
        .await
        .map_err(|e| format!("发送 shadowquic UDP Associate 失败：{e}"))?;
    let assoc = Arc::new(SqAssoc {
        control_send: tokio::sync::Mutex::new(send),
        client_ctx: Mutex::new(HashMap::new()),
        server_ctx: Mutex::new(HashMap::new()),
        uni_streams: tokio::sync::Mutex::new(HashMap::new()),
    });
    // 控制流回程映射读任务：SOCKSADDR + context id 串。
    {
        let assoc2 = assoc.clone();
        tokio::spawn(async move {
            let mut buffer: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            loop {
                match recv.read(&mut chunk).await {
                    Ok(Some(n)) => {
                        buffer.extend_from_slice(&chunk[..n]);
                        if buffer.len() > 64 * 1024 {
                            break;
                        }
                        loop {
                            match crate::shadowquic::socks_addr_len(
                                &buffer,
                            ) {
                                Ok(Some(addr_len))
                                    if buffer.len()
                                        >= addr_len + 2 =>
                                {
                                    let addr =
                                        buffer[..addr_len].to_vec();
                                    let ctx = u16::from_be_bytes([
                                        buffer[addr_len],
                                        buffer[addr_len + 1],
                                    ]);
                                    // 映射表有界：服务端
                                    // context 洪泛不无界
                                    // 增长，超限新映射丢弃
                                    // （其回程包按未知
                                    // context 丢弃）。
                                    let mut server_ctx = assoc2
                                        .server_ctx
                                        .lock()
                                        .unwrap();
                                    if server_ctx.len()
                                        < SQ_MAX_CONTEXTS
                                        || server_ctx
                                            .contains_key(&ctx)
                                    {
                                        server_ctx
                                            .insert(ctx, addr);
                                    }
                                    buffer.drain(..addr_len + 2);
                                }
                                Ok(_) => break,
                                Err(_) => return,
                            }
                        }
                    }
                    _ => break,
                }
            }
        });
    }
    *guard = Some(assoc.clone());
    Ok(assoc)
}

/// 注册目标 context（已注册同 id 直接返回；同目标被
/// 另一会话占用时改用既有 context 并同步本地路由键
/// 由调用方处理——此处以 session id 为准覆盖登记，
/// 服务端按最新注册转发）。
async fn sq_register(
    assoc: &SqAssoc,
    dest_addr: &[u8],
    session_id: u16,
) -> Result<(), String> {
    {
        let map = assoc.client_ctx.lock().unwrap();
        if map.get(dest_addr) == Some(&session_id) {
            return Ok(());
        }
        // context 表有界（隧道内存上限）：新目标超限
        // 明确报错，不无界增长；前置面目的会话另有
        // 更小上限并淘汰时 sq_forget 同步摘除。
        if !map.contains_key(dest_addr)
            && map.len() >= SQ_MAX_CONTEXTS
        {
            return Err(
                "shadowquic UDP context 数达上限（1024）".into(),
            );
        }
    }
    let mut message = dest_addr.to_vec();
    message.extend_from_slice(&session_id.to_be_bytes());
    assoc
        .control_send
        .lock()
        .await
        .write_all(&message)
        .await
        .map_err(|e| format!("shadowquic UDP context 注册失败：{e}"))?;
    assoc
        .client_ctx
        .lock()
        .unwrap()
        .insert(dest_addr.to_vec(), session_id);
    Ok(())
}

/// 服务端 context id -> 本地 session id（经目标地址
/// 映射）。映射未到（控制流与数据报竞态）返回 None，
/// 调用方短暂等待重试。
fn sq_local_session(
    state: &ConnState,
    server_ctx: u16,
) -> Option<u32> {
    let assoc = state
        .sq_assoc
        .try_lock()
        .ok()?
        .as_ref()?
        .clone();
    let dest = assoc
        .server_ctx
        .lock()
        .unwrap()
        .get(&server_ctx)
        .cloned()?;
    let session = assoc
        .client_ctx
        .lock()
        .unwrap()
        .get(&dest)
        .map(|id| *id as u32);
    session
}

/// 摘除一个目的的 association 本地映射（前置面目的
/// 会话淘汰/socket 关闭时调用；协议无注销命令，
/// 服务端注册随连接关闭释放）。仅当 client_ctx 仍
/// 指向本 session 时摘除，避免误删同目标新会话的
/// 注册；server_ctx 中指向该目标的条目一并摘除，
/// stream 模式的单向流关闭释放。
async fn sq_forget(
    state: &ConnState,
    dest: &SocketAddr,
    session_id: u16,
) {
    let assoc = {
        let guard = state.sq_assoc.lock().await;
        guard.as_ref().cloned()
    };
    let Some(assoc) = assoc else { return };
    let Ok(dest_addr) = crate::shadowquic::socks_addr_encode(
        &dest.ip().to_string(),
        dest.port(),
    ) else {
        return;
    };
    {
        let mut map = assoc.client_ctx.lock().unwrap();
        if map.get(&dest_addr) != Some(&session_id) {
            return;
        }
        map.remove(&dest_addr);
    }
    assoc
        .server_ctx
        .lock()
        .unwrap()
        .retain(|_, addr| addr != &dest_addr);
    let removed = assoc
        .uni_streams
        .lock()
        .await
        .remove(&session_id);
    if let Some(mut send) = removed {
        let _ = send.finish();
    }
}

/// stream 模式回程单向流处理：首 2 字节服务端
/// context id，之后 LEN+payload 串。
async fn sq_handle_uni_stream(
    inner: Arc<ManagerInner>,
    state: Arc<ConnState>,
    mut recv: quinn::RecvStream,
) {
    let mut buffer: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 16384];
    let mut server_ctx: Option<u16> = None;
    loop {
        // 先消费 buffer 里的完整帧。
        loop {
            if server_ctx.is_none() {
                if buffer.len() < 2 {
                    break;
                }
                server_ctx = Some(u16::from_be_bytes([
                    buffer[0], buffer[1],
                ]));
                buffer.drain(..2);
                continue;
            }
            if buffer.len() < 2 {
                break;
            }
            let len =
                u16::from_be_bytes([buffer[0], buffer[1]]) as usize;
            if buffer.len() < 2 + len {
                break;
            }
            let payload =
                Bytes::copy_from_slice(&buffer[2..2 + len]);
            buffer.drain(..2 + len);
            // 映射可能晚于数据到达：短暂等待后放弃该包。
            let mut session = None;
            for _ in 0..20 {
                session =
                    sq_local_session(&state, server_ctx.unwrap());
                if session.is_some() {
                    break;
                }
                tokio::time::sleep(Duration::from_millis(10)).await;
            }
            if let Some(session_id) = session {
                let conn_id = state
                    .udp_routes
                    .lock()
                    .unwrap()
                    .get(&session_id)
                    .copied();
                if let Some(conn_id) = conn_id {
                    (inner.sink)(conn_id, Event::UdpData(payload));
                }
            }
        }
        match recv.read(&mut chunk).await {
            Ok(Some(n)) => {
                buffer.extend_from_slice(&chunk[..n]);
                // 帧长 u16 上限 65535 + 一块 16KiB，
                // 缓冲超 128KiB 必为异常流，断开该流。
                if buffer.len() > 128 * 1024 {
                    return;
                }
            }
            _ => return,
        }
    }
}

// MARK: - UDP 发送 / 分片 / 重组 / 分派

async fn send_udp_datagram(
    state: &Arc<ConnState>,
    cfg: &NodeConfig,
    session_id: u32,
    packet_id: u16,
    hy2_addr: &str,
    tuic_addr: Option<&[u8]>,
    payload: &[u8],
) -> Result<(), String> {
    let max = state.conn.max_datagram_size().unwrap_or(1200);
    match cfg.protocol {
        ProtocolKind::Direct => {
            return Err("direct 节点不走 QUIC 分派".into());
        }
        ProtocolKind::Hysteria2 => {
            let addr = hy2_addr;
            let overhead = 8 + 2 + addr.len();
            if payload.len() + overhead <= max {
                let msg = hy2_udp_message(
                    session_id, packet_id, 0, 1, addr, payload,
                );
                state
                    .conn
                    .send_datagram(Bytes::from(msg))
                    .map_err(|e| format!("发送 Hy2 UDP datagram 失败：{e}"))?;
            } else {
                // 分片：同 packet_id，frag_count<=255。
                let chunk_size = max.saturating_sub(overhead).max(1);
                let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
                if chunks.len() > 255 {
                    return Err("UDP 数据报过大，无法分片".into());
                }
                for (i, chunk) in chunks.iter().enumerate() {
                    let msg = hy2_udp_message(
                        session_id,
                        packet_id,
                        i as u8,
                        chunks.len() as u8,
                        addr,
                        chunk,
                    );
                    state
                        .conn
                        .send_datagram(Bytes::from(msg))
                        .map_err(|e| format!("发送 Hy2 UDP 分片失败：{e}"))?;
                }
            }
            Ok(())
        }
        ProtocolKind::Tuic => {
            let assoc_id = session_id as u16;
            let addr = tuic_addr.ok_or_else(|| {
                "目标主机名无效（TUIC 地址编码失败）".to_string()
            })?;
            let overhead = 10 + addr.len();
            let use_stream = cfg.udp_relay_mode.eq_ignore_ascii_case("quic");
            if use_stream || payload.len() + overhead <= max {
                let msg = tuic_packet_encoded(
                    assoc_id,
                    packet_id,
                    1,
                    0,
                    Some(addr),
                    payload,
                );
                send_tuic_packet(state, cfg, msg).await
            } else {
                let chunk_size = max.saturating_sub(overhead).max(1);
                let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
                if chunks.len() > 255 {
                    return Err("UDP 数据报过大，无法分片".into());
                }
                for (i, chunk) in chunks.iter().enumerate() {
                    let frag_addr = if i == 0 {
                        Some(addr)
                    } else {
                        None
                    };
                    let msg = tuic_packet_encoded(
                        assoc_id,
                        packet_id,
                        chunks.len() as u8,
                        i as u8,
                        frag_addr,
                        chunk,
                    );
                    send_tuic_packet(state, cfg, msg).await?;
                }
                Ok(())
            }
        }
        ProtocolKind::Shadowquic => {
            // 目标 SOCKSADDR 由 open_udp worker 预编码
            // 后经 tuic_addr 槽位传入（见预编码分支）。
            let dest = tuic_addr.ok_or_else(|| {
                "shadowquic 目标地址编码失败".to_string()
            })?;
            let assoc = sq_ensure_assoc(state, cfg).await?;
            sq_register(&assoc, dest, session_id as u16).await?;
            if cfg.udp_over_stream {
                if payload.len() > u16::MAX as usize {
                    return Err(
                        "shadowquic UDP 数据报过大（stream 模式上限 65535）"
                            .into(),
                    );
                }
                let mut streams = assoc.uni_streams.lock().await;
                let ctx = session_id as u16;
                let mut frame = Vec::with_capacity(
                    payload.len() + 4,
                );
                if !streams.contains_key(&ctx) {
                    let send = state
                        .conn
                        .open_uni()
                        .await
                        .map_err(|e| {
                            format!(
                                "打开 shadowquic UDP 单向流失败：{e}"
                            )
                        })?;
                    streams.insert(ctx, send);
                    frame.extend_from_slice(&ctx.to_be_bytes());
                }
                frame.extend_from_slice(
                    &(payload.len() as u16).to_be_bytes(),
                );
                frame.extend_from_slice(payload);
                let send = streams.get_mut(&ctx).unwrap();
                if let Err(e) = send.write_all(&frame).await {
                    streams.remove(&ctx);
                    return Err(format!(
                        "发送 shadowquic UDP stream 失败：{e}"
                    ));
                }
                Ok(())
            } else {
                if payload.len() + 2 > max {
                    return Err(format!(
                        "shadowquic UDP 数据报 {} 字节超过 QUIC datagram 上限 {max}（无分片，请改 udp-over-stream）",
                        payload.len() + 2
                    ));
                }
                let mut message =
                    Vec::with_capacity(payload.len() + 2);
                message.extend_from_slice(
                    &(session_id as u16).to_be_bytes(),
                );
                message.extend_from_slice(payload);
                state
                    .conn
                    .send_datagram(Bytes::from(message))
                    .map_err(|e| {
                        format!(
                            "发送 shadowquic UDP datagram 失败：{e}"
                        )
                    })
            }
        }
        ProtocolKind::Snell
        | ProtocolKind::Wireguard
        | ProtocolKind::Tailscale
        | ProtocolKind::Trusttunnel
        | ProtocolKind::Masque
        | ProtocolKind::Socks5
        | ProtocolKind::Http
        | ProtocolKind::Vless
        | ProtocolKind::Ss
        | ProtocolKind::Trojan
        | ProtocolKind::Vmess
        | ProtocolKind::Anytls
        | ProtocolKind::H2connect
        | ProtocolKind::Naive
        | ProtocolKind::Ssh
        | ProtocolKind::Ssr => {
            unreachable!("非 QUIC 协议不走 QUIC datagram")
        }
    }
}

/// UDP 分片重组（Hy2/TUIC 共用）：key=(session, packet)。
/// 分片以 Bytes 切片保存（引用原始 datagram 缓冲），
/// 未分片包零拷贝直达 sink；仅分片齐全时才拼一次。
#[derive(Default)]
struct Reassembly {
    pending: HashMap<(u32, u16), FragState>,
}

struct FragState {
    total: u8,
    parts: HashMap<u8, Bytes>,
    bytes: usize,
    created: Instant,
}

/// 分片重组上限：单数据报至多 64 片 / 256KiB，pending
/// 至多 256 组。此前 frag_count 可声明 255、每片近
/// 64KiB，单组即可囤积十余 MB。
const MAX_FRAG_COUNT: u8 = 64;
const MAX_REASSEMBLED_BYTES: usize = 256 * 1024;
const MAX_PENDING_FRAGS: usize = 256;

impl Reassembly {
    /// 喂入一片；齐了返回完整 payload。frag_count<=1 直接返回。
    fn feed(
        &mut self,
        session: u32,
        packet: u16,
        frag_id: u8,
        frag_count: u8,
        payload: Bytes,
    ) -> Option<Bytes> {
        if frag_count <= 1 {
            return Some(payload);
        }
        if frag_count > MAX_FRAG_COUNT
            || payload.len() > MAX_REASSEMBLED_BYTES
        {
            return None;
        }
        // 顺带清理过期分片（>10 秒），防内存堆积。
        self.pending
            .retain(|_, s| s.created.elapsed() < Duration::from_secs(10));
        if self.pending.len() >= MAX_PENDING_FRAGS
            && !self.pending.contains_key(&(session, packet))
        {
            return None;
        }
        let entry = self
            .pending
            .entry((session, packet))
            .or_insert_with(|| FragState {
                total: frag_count,
                parts: HashMap::new(),
                bytes: 0,
                created: Instant::now(),
            });
        if entry.total != frag_count || frag_id >= frag_count {
            return None;
        }
        if !entry.parts.contains_key(&frag_id) {
            entry.bytes += payload.len();
            if entry.bytes > MAX_REASSEMBLED_BYTES {
                self.pending.remove(&(session, packet));
                return None;
            }
        }
        entry.parts.insert(frag_id, payload);
        if entry.parts.len() == frag_count as usize {
            let state = self.pending.remove(&(session, packet)).unwrap();
            let mut out = Vec::with_capacity(state.bytes);
            for i in 0..frag_count {
                out.extend_from_slice(state.parts.get(&i)?);
            }
            Some(Bytes::from(out))
        } else {
            None
        }
    }
}

/// 分派用轻量解析：只取路由/分片字段与 payload 切片，
/// 不构造地址 String、不拷贝 payload（公开 parse_* 保留
/// 完整字段语义供测试/外部用）。返回
/// (session_id, packet_id, frag_id, frag_count, payload)。
fn parse_udp_dispatch(
    protocol: ProtocolKind,
    data: &Bytes,
) -> Option<(u32, u16, u8, u8, Bytes)> {
    match protocol {
        ProtocolKind::Hysteria2 => {
            if data.len() < 8 {
                return None;
            }
            let session_id =
                u32::from_be_bytes(data[0..4].try_into().ok()?);
            let packet_id =
                u16::from_be_bytes(data[4..6].try_into().ok()?);
            let (addr_len, n) = decode_varint(&data[8..])?;
            // addr_len 为不可信 varint，先界内校验再相加，
            // 防溢出回绕绕过长度检查。
            if addr_len > (data.len() - 8 - n) as u64 {
                return None;
            }
            let start = 8 + n + addr_len as usize;
            Some((
                session_id,
                packet_id,
                data[6],
                data[7],
                data.slice(start..),
            ))
        }
        ProtocolKind::Tuic => {
            if data.len() < 10 || data[0] != 0x05 || data[1] != 0x02 {
                return None;
            }
            let assoc_id = u16::from_be_bytes([data[2], data[3]]);
            let packet_id = u16::from_be_bytes([data[4], data[5]]);
            let size =
                u16::from_be_bytes([data[8], data[9]]) as usize;
            // 地址段长度（与 tuic_decode_address 同口径，
            // 只量长度不解码主机名）。
            let addr_len = match *data.get(10)? {
                0xFF => 1,
                0x00 => 2 + *data.get(11)? as usize + 2,
                0x01 => 7,
                0x02 => 19,
                _ => return None,
            };
            let start = 10 + addr_len;
            if data.len() < start + size {
                return None;
            }
            Some((
                assoc_id as u32,
                packet_id,
                data[7],
                data[6],
                data.slice(start..start + size),
            ))
        }
        ProtocolKind::Shadowquic => {
            if data.len() < 2 {
                return None;
            }
            let ctx = u16::from_be_bytes([data[0], data[1]]);
            Some((ctx as u32, 0, 0, 1, data.slice(2..)))
        }
        _ => None,
    }
}

fn dispatch_udp(
    inner: &Arc<ManagerInner>,
    state: &Arc<ConnState>,
    protocol: ProtocolKind,
    data: Bytes,
) {
    let Some((session_id, packet_id, frag_id, frag_count, payload)) =
        parse_udp_dispatch(protocol, &data)
    else {
        return;
    };
    // 未分片（绝大多数）不进重组锁：此前每包都取
    // reassembly Mutex 串行化全连接 UDP 分派。
    let payload = if frag_count <= 1 {
        Some(payload)
    } else {
        state.reassembly.lock().unwrap().feed(
            session_id,
            packet_id,
            frag_id,
            frag_count,
            payload,
        )
    };
    if let Some(payload) = payload {
        // ShadowQUIC 回程 context id 是服务端空间，
        // 先经目标地址映射回本地 session id。
        let session_id = if protocol == ProtocolKind::Shadowquic {
            match sq_local_session(state, session_id as u16) {
                Some(id) => id,
                None => return,
            }
        } else {
            session_id
        };
        let conn_id = state
            .udp_routes
            .lock()
            .unwrap()
            .get(&session_id)
            .copied();
        if let Some(conn_id) = conn_id {
            (inner.sink)(conn_id, Event::UdpData(payload));
        }
    }
}

// MARK: - Hy2 端口跳跃（连接中途换目的端口）

/// Hy2 port_range 有效时返回 (start, end)（start<end
/// 才跳跃；单端口无意义）。
fn port_hopping_range(cfg: &NodeConfig) -> Option<(u16, u16)> {
    if cfg.protocol != ProtocolKind::Hysteria2 {
        return None;
    }
    match cfg.port_range {
        Some([start, end]) if start < end => Some((start, end)),
        _ => None,
    }
}

fn hop_interval(cfg: &NodeConfig) -> Duration {
    let secs = if cfg.port_hopping_interval == 0 {
        30
    } else {
        cfg.port_hopping_interval.clamp(1, 3600)
    };
    Duration::from_secs(secs)
}

/// 窗口序号 -> 端口（splitmix64 哈希 seed^window，
/// 范围内伪随机且相邻窗口大概率不同端口）。
fn hop_port(seed: u64, window: u64, start: u16, end: u16) -> u16 {
    let mut z = seed ^ window.wrapping_mul(0x9e37_79b9_7f4a_7c15);
    z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
    z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
    z ^= z >> 31;
    let span = (end - start) as u64 + 1;
    start + (z % span) as u16
}

/// UDP 层端口跳跃：发送时把目的端口改写为当前窗口
/// 端口，接收时把源端口（在跳跃范围内）改写回建连
/// 端口。服务端在整个范围内监听、按 QUIC 连接 ID
/// 识别连接；quinn 只看到恒定对端地址，不触发路径
/// 验证/迁移。无锁热路径：端口由单调时钟窗口纯函数
/// 决定，canonical 端口首包写入后只读。
#[derive(Debug)]
pub struct PortHoppingSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    start: u16,
    end: u16,
    interval: Duration,
    seed: u64,
    started: Instant,
    canonical: Mutex<Option<u16>>,
}

impl PortHoppingSocket {
    pub fn new(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        start: u16,
        end: u16,
        interval: Duration,
    ) -> Self {
        Self {
            inner,
            start,
            end,
            interval,
            seed: ((crate::random_u32() as u64) << 32)
                | crate::random_u32() as u64,
            started: Instant::now(),
            canonical: Mutex::new(None),
        }
    }

    fn current_port(&self) -> u16 {
        let window = (self.started.elapsed().as_millis()
            / self.interval.as_millis().max(1)) as u64;
        hop_port(self.seed, window, self.start, self.end)
    }
}

impl quinn::AsyncUdpSocket for PortHoppingSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(
        &self,
        transmit: &quinn::udp::Transmit,
    ) -> std::io::Result<()> {
        {
            let mut canonical = self.canonical.lock().unwrap();
            if canonical.is_none() {
                *canonical = Some(transmit.destination.port());
            }
        }
        let mut destination = transmit.destination;
        destination.set_port(self.current_port());
        let wrapped = quinn::udp::Transmit {
            destination,
            ecn: transmit.ecn,
            contents: transmit.contents,
            segment_size: transmit.segment_size,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            std::task::Poll::Ready(Ok(count)) => {
                if let Some(canonical) =
                    *self.canonical.lock().unwrap()
                {
                    for item in meta.iter_mut().take(count) {
                        let port = item.addr.port();
                        if (self.start..=self.end).contains(&port) {
                            item.addr.set_port(canonical);
                        }
                    }
                }
                std::task::Poll::Ready(Ok(count))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        self.inner.max_transmit_segments()
    }
}

// MARK: - Salamander obfs（QUIC 之下的 UDP 包变换）

/// BLAKE2b-256(psk + salt) 作 keystream 循环 XOR；包格式
/// [8 字节 salt][混淆 payload]。
pub fn salamander_transform(psk: &[u8], salt: &[u8; 8], payload: &mut [u8]) {
    use blake2::digest::{Update, VariableOutput};
    let mut hasher = blake2::Blake2bVar::new(32).expect("32-byte output");
    hasher.update(psk);
    hasher.update(salt);
    let mut key = [0u8; 32];
    hasher
        .finalize_variable(&mut key)
        .expect("output buffer sized");
    for (i, byte) in payload.iter_mut().enumerate() {
        *byte ^= key[i % 32];
    }
}

pub fn salamander_obfuscate(psk: &[u8], packet: &[u8]) -> Vec<u8> {
    let salt_vec = crate::random_bytes(8);
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&salt_vec);
    let mut out = Vec::with_capacity(8 + packet.len());
    out.extend_from_slice(&salt);
    let mut payload = packet.to_vec();
    salamander_transform(psk, &salt, &mut payload);
    out.extend_from_slice(&payload);
    out
}

pub fn salamander_deobfuscate(psk: &[u8], packet: &[u8]) -> Option<Vec<u8>> {
    if packet.len() <= 8 {
        return None;
    }
    let mut salt = [0u8; 8];
    salt.copy_from_slice(&packet[..8]);
    let mut payload = packet[8..].to_vec();
    salamander_transform(psk, &salt, &mut payload);
    Some(payload)
}

#[derive(Debug)]
pub struct SalamanderSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    psk: Vec<u8>,
}

impl SalamanderSocket {
    pub fn new(inner: Arc<dyn quinn::AsyncUdpSocket>, psk: Vec<u8>) -> Self {
        Self { inner, psk }
    }
}

impl quinn::AsyncUdpSocket for SalamanderSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let obfuscated = salamander_obfuscate(&self.psk, transmit.contents);
        let wrapped = quinn::udp::Transmit {
            destination: transmit.destination,
            ecn: transmit.ecn,
            contents: &obfuscated,
            segment_size: None,
            src_ip: transmit.src_ip,
        };
        self.inner.try_send(&wrapped)
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        match self.inner.poll_recv(cx, bufs, meta) {
            std::task::Poll::Ready(Ok(count)) => {
                let mut kept = 0;
                for i in 0..count {
                    let len = meta[i].len;
                    if len <= 8 {
                        continue; // 无效包丢弃
                    }
                    let mut salt = [0u8; 8];
                    salt.copy_from_slice(&bufs[i][..8]);
                    // payload 左移去掉 salt 后 XOR 还原。
                    bufs[i].copy_within(8..len, 0);
                    salamander_transform(&self.psk, &salt, &mut bufs[i][..len - 8]);
                    if kept != i {
                        // 把保留的包压到前面（meta 与 buf 同步移动）。
                        let (head, tail) = bufs.split_at_mut(i);
                        head[kept].copy_from_slice(&tail[0][..len - 8]);
                        meta[kept] = meta[i];
                    }
                    meta[kept].len = len - 8;
                    kept += 1;
                }
                if kept == 0 {
                    // 全部无效：唤醒自己重试，避免 quinn 收到 0 包误判。
                    cx.waker().wake_by_ref();
                    return std::task::Poll::Pending;
                }
                std::task::Poll::Ready(Ok(kept))
            }
            other => other,
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1 // 逐包混淆，不做 GSO 合并
    }
}

// MARK: - Gecko obfs（Salamander 之上分片长头包）

/// Gecko 帧（Salamander 加密前）：
/// [0x80][msgID][chunkIdx:4|totalChunks:4][padLen u16BE][padding][chunk]
/// 长头包分 2-8 片随机填充；短头包直通。min/max 为
/// 官方 minPacketSize/maxPacketSize（缺省 512/1200）：
/// 数据报（含 Salamander 8 字节 salt）目标落入
/// [min, max]。极小长头包也发满 total 片（尾片可为
/// 空 chunk），保证帧头 total 与实际帧数一致——此前
/// 小包提前 break 会让对端永远等不到缺失分片。
pub fn gecko_fragment(
    packet: &[u8],
    msg_id: u8,
    min_packet_size: usize,
    max_packet_size: usize,
) -> Vec<Vec<u8>> {
    if packet.is_empty() || packet[0] & 0x80 == 0 {
        return vec![packet.to_vec()];
    }
    let min_size = min_packet_size.max(64);
    let max_size = max_packet_size.max(min_size);
    // 分片数：随机 2-8，但须尽量使单片不超 max。
    let payload_budget = max_size.saturating_sub(13).max(1);
    let needed = (packet.len() + payload_budget - 1) / payload_budget;
    let chunks = (2 + (crate::random_bytes(1)[0] % 7) as usize)
        .max(needed.min(8))
        .min(8);
    let chunk_size = (packet.len() + chunks - 1) / chunks;
    let mut out = Vec::with_capacity(chunks);
    for index in 0..chunks {
        let start = (index * chunk_size).min(packet.len());
        let end = (start + chunk_size).min(packet.len());
        let chunk = &packet[start..end];
        // 填充使数据报（含 salt 8 + 帧头 5）落在
        // [min, max]；chunk 本身已超 max 时不填充。
        let base = 8 + 5 + chunk.len();
        let pad_len = if base < min_size {
            let span = max_size - min_size + 1;
            let target = min_size
                + (u16::from_be_bytes(
                    crate::random_bytes(2).try_into().unwrap(),
                ) as usize
                    % span);
            target.saturating_sub(base)
        } else if base < max_size {
            (crate::random_bytes(1)[0] as usize % 64)
                .min(max_size - base)
        } else {
            0
        };
        let mut frame = Vec::with_capacity(5 + pad_len + chunk.len());
        frame.push(0x80);
        frame.push(msg_id);
        frame.push(((index as u8) << 4) | (chunks as u8));
        frame.extend_from_slice(&(pad_len as u16).to_be_bytes());
        frame.extend_from_slice(&crate::random_bytes(pad_len));
        frame.extend_from_slice(chunk);
        out.push(frame);
    }
    out
}

#[derive(Debug)]
struct GeckoEntry {
    total: u8,
    parts: Vec<Option<Vec<u8>>>,
    created: std::time::Instant,
}

/// Gecko 重组：按 (源地址, msgID) 分键（端口跳跃时源
/// 端口会变，但同一握手飞行内源地址稳定；跨源同
/// msgID 不再串话），10 秒 TTL，冲突 total 时以新帧
/// 替换陈旧条目（msgID 回绕后不被旧残片永久堵死），
/// 条目数封顶防内存膨胀。
#[derive(Default, Debug)]
struct GeckoReassembly {
    chunks: HashMap<(SocketAddr, u8), GeckoEntry>,
}

impl GeckoReassembly {
    /// 返回 Some(完整包) / None(等待)。
    fn accept(
        &mut self,
        frame: &[u8],
        source: SocketAddr,
    ) -> Option<Vec<u8>> {
        if frame.len() < 5 || frame[0] != 0x80 {
            return None;
        }
        let msg_id = frame[1];
        let chunk_idx = (frame[2] >> 4) as usize;
        let total = (frame[2] & 0x0F) as usize;
        if !(2..=8).contains(&total) || chunk_idx >= total {
            return None;
        }
        let pad_len = u16::from_be_bytes([frame[3], frame[4]]) as usize;
        if frame.len() < 5 + pad_len {
            return None;
        }
        if frame.len() - 5 - pad_len > 2048 {
            return None;
        }
        let chunk = frame[5 + pad_len..].to_vec();
        let now = std::time::Instant::now();
        self.chunks.retain(|_, entry| {
            now.duration_since(entry.created)
                < Duration::from_secs(10)
        });
        let key = (source, msg_id);
        let stale = self
            .chunks
            .get(&key)
            .is_some_and(|entry| entry.total as usize != total);
        if stale {
            self.chunks.remove(&key);
        }
        if self.chunks.len() >= 64 && !self.chunks.contains_key(&key) {
            // 封顶：清掉最旧条目。
            if let Some(oldest) = self
                .chunks
                .iter()
                .min_by_key(|(_, entry)| entry.created)
                .map(|(k, _)| *k)
            {
                self.chunks.remove(&oldest);
            }
        }
        let entry = self.chunks.entry(key).or_insert_with(|| GeckoEntry {
            total: total as u8,
            parts: vec![None; total],
            created: now,
        });
        entry.parts[chunk_idx] = Some(chunk);
        if entry.parts.iter().all(|c| c.is_some()) {
            let entry = self.chunks.remove(&key).unwrap();
            let mut packet = Vec::new();
            for part in entry.parts {
                packet.extend_from_slice(&part.unwrap());
            }
            if packet.len() > 8 * 2048 {
                return None;
            }
            return Some(packet);
        }
        None
    }
}

#[derive(Debug)]
pub struct GeckoSocket {
    inner: Arc<dyn quinn::AsyncUdpSocket>,
    msg_id: std::sync::atomic::AtomicU8,
    queue: Mutex<std::collections::VecDeque<(Vec<u8>, quinn::udp::RecvMeta)>>,
    reassembly: Mutex<GeckoReassembly>,
    min_packet_size: usize,
    max_packet_size: usize,
}

impl GeckoSocket {
    pub fn new(
        inner: Arc<dyn quinn::AsyncUdpSocket>,
        min_packet_size: usize,
        max_packet_size: usize,
    ) -> Self {
        Self {
            inner,
            msg_id: std::sync::atomic::AtomicU8::new(0),
            queue: Mutex::new(Default::default()),
            reassembly: Mutex::new(Default::default()),
            min_packet_size,
            max_packet_size,
        }
    }
}

impl quinn::AsyncUdpSocket for GeckoSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        self.inner.clone().create_io_poller()
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        let msg_id = self
            .msg_id
            .fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        for frame in gecko_fragment(
            transmit.contents,
            msg_id,
            self.min_packet_size,
            self.max_packet_size,
        ) {
            let wrapped = quinn::udp::Transmit {
                destination: transmit.destination,
                ecn: transmit.ecn,
                contents: &frame,
                segment_size: None,
                src_ip: transmit.src_ip,
            };
            self.inner.try_send(&wrapped)?;
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        // 先交付已重组队列。
        {
            let mut queue = self.queue.lock().unwrap();
            if !queue.is_empty() {
                let mut count = 0;
                while count < bufs.len() {
                    let Some((packet, packet_meta)) = queue.pop_front()
                    else {
                        break;
                    };
                    let len = packet.len().min(bufs[count].len());
                    bufs[count][..len].copy_from_slice(&packet[..len]);
                    meta[count] = packet_meta;
                    meta[count].len = len;
                    count += 1;
                }
                return std::task::Poll::Ready(Ok(count));
            }
        }
        // 从内层读一批到暂存缓冲，处理分片。
        let mut scratch: Vec<Vec<u8>> =
            (0..8).map(|_| vec![0u8; 4096]).collect();
        let mut slices: Vec<std::io::IoSliceMut<'_>> = scratch
            .iter_mut()
            .map(|buf| std::io::IoSliceMut::new(buf))
            .collect();
        let mut metas = vec![quinn::udp::RecvMeta::default(); 8];
        match self.inner.poll_recv(cx, &mut slices, &mut metas) {
            std::task::Poll::Ready(Ok(count)) => {
                let mut queue = self.queue.lock().unwrap();
                let mut reassembly = self.reassembly.lock().unwrap();
                for i in 0..count {
                    let len = metas[i].len;
                    let packet = &scratch[i][..len];
                    if packet.is_empty() || packet[0] & 0x80 == 0 {
                        queue.push_back((packet.to_vec(), metas[i]));
                    } else if let Some(complete) =
                        reassembly.accept(packet, metas[i].addr)
                    {
                        queue.push_back((complete, metas[i]));
                    }
                }
                drop(reassembly);
                drop(queue);
                cx.waker().wake_by_ref();
                std::task::Poll::Pending
            }
            other => other.map(|result| result.map(|_| 0)),
        }
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        self.inner.local_addr()
    }

    fn max_transmit_segments(&self) -> usize {
        1
    }
}

// MARK: - HPKE（RFC 9180 base mode，ECH 用）
// DHKEM(X25519, HKDF-SHA256) + HKDF-SHA256 + AES-128-GCM /
// ChaCha20Poly1305。ring provider 不带 HPKE，自研互操作实现。

#[derive(Debug)]
struct EchHpke {
    chacha: bool,
}

static ECH_HPKE_AES128: EchHpke = EchHpke { chacha: false };
static ECH_HPKE_CHACHA: EchHpke = EchHpke { chacha: true };

fn hpke_labeled_extract(
    suite_id: &[u8],
    salt: &[u8],
    label: &[u8],
    ikm: &[u8],
) -> [u8; 32] {
    use hmac::{Hmac, Mac};
    let mut mac = <Hmac<sha2::Sha256> as Mac>::new_from_slice(
        if salt.is_empty() { &[0u8; 32] } else { salt },
    )
    .unwrap();
    mac.update(b"HPKE-v1");
    mac.update(suite_id);
    mac.update(label);
    mac.update(ikm);
    mac.finalize().into_bytes().into()
}

fn hpke_labeled_expand(
    suite_id: &[u8],
    prk: &[u8],
    label: &[u8],
    info: &[u8],
    length: usize,
) -> Vec<u8> {
    use hmac::{Hmac, Mac};
    let mut out = Vec::new();
    let mut previous = Vec::new();
    let mut counter = 1u8;
    while out.len() < length {
        let mut mac =
            <Hmac<sha2::Sha256> as Mac>::new_from_slice(prk).unwrap();
        mac.update(&previous);
        mac.update(&(length as u16).to_be_bytes());
        mac.update(b"HPKE-v1");
        mac.update(suite_id);
        mac.update(label);
        mac.update(info);
        mac.update(&[counter]);
        previous = mac.finalize().into_bytes().to_vec();
        out.extend_from_slice(&previous);
        counter += 1;
    }
    out.truncate(length);
    out
}

struct HpkeContext {
    key: Vec<u8>,
    base_nonce: [u8; 12],
    seq: u64,
    chacha: bool,
}

impl HpkeContext {
    fn nonce(&self) -> [u8; 12] {
        let mut nonce = self.base_nonce;
        let seq = self.seq.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= seq[i];
        }
        nonce
    }
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let nonce = self.nonce();
        self.seq += 1;
        if self.chacha {
            use chacha20poly1305::{aead::Aead, KeyInit};
            let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|_| rustls::Error::General("hpke key".into()))?;
            cipher
                .encrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    chacha20poly1305::aead::Payload { msg: plaintext, aad },
                )
                .map_err(|_| rustls::Error::General("hpke seal".into()))
        } else {
            use aes_gcm::{aead::Aead, KeyInit};
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|_| rustls::Error::General("hpke key".into()))?;
            cipher
                .encrypt(
                    aes_gcm::Nonce::from_slice(&nonce),
                    aes_gcm::aead::Payload { msg: plaintext, aad },
                )
                .map_err(|_| rustls::Error::General("hpke seal".into()))
        }
    }
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        let nonce = self.nonce();
        self.seq += 1;
        if self.chacha {
            use chacha20poly1305::{aead::Aead, KeyInit};
            let cipher = chacha20poly1305::ChaCha20Poly1305::new_from_slice(&self.key)
                .map_err(|_| rustls::Error::General("hpke key".into()))?;
            cipher
                .decrypt(
                    chacha20poly1305::Nonce::from_slice(&nonce),
                    chacha20poly1305::aead::Payload { msg: ciphertext, aad },
                )
                .map_err(|_| rustls::Error::General("hpke open".into()))
        } else {
            use aes_gcm::{aead::Aead, KeyInit};
            let cipher = aes_gcm::Aes128Gcm::new_from_slice(&self.key)
                .map_err(|_| rustls::Error::General("hpke key".into()))?;
            cipher
                .decrypt(
                    aes_gcm::Nonce::from_slice(&nonce),
                    aes_gcm::aead::Payload { msg: ciphertext, aad },
                )
                .map_err(|_| rustls::Error::General("hpke open".into()))
        }
    }
}

impl std::fmt::Debug for HpkeContext {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("HpkeContext")
    }
}

impl rustls::crypto::hpke::HpkeSealer for HpkeContext {
    fn seal(&mut self, aad: &[u8], plaintext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        HpkeContext::seal(self, aad, plaintext)
    }
}

impl rustls::crypto::hpke::HpkeOpener for HpkeContext {
    fn open(&mut self, aad: &[u8], ciphertext: &[u8]) -> Result<Vec<u8>, rustls::Error> {
        HpkeContext::open(self, aad, ciphertext)
    }
}

impl EchHpke {
    fn suite_id(&self) -> Vec<u8> {
        // "HPKE" || kem_id(0x0020) || kdf_id(0x0001) || aead_id
        let aead: u16 = if self.chacha { 0x0003 } else { 0x0001 };
        let mut id = b"HPKE".to_vec();
        id.extend_from_slice(&0x0020u16.to_be_bytes());
        id.extend_from_slice(&0x0001u16.to_be_bytes());
        id.extend_from_slice(&aead.to_be_bytes());
        id
    }
    fn key_schedule(
        &self,
        shared_secret: &[u8],
        info: &[u8],
    ) -> HpkeContext {
        let suite_id = self.suite_id();
        let psk_id_hash =
            hpke_labeled_extract(&suite_id, &[], b"psk_id_hash", &[]);
        let info_hash =
            hpke_labeled_extract(&suite_id, &[], b"info_hash", info);
        let mut context = vec![0u8]; // mode base
        context.extend_from_slice(&psk_id_hash);
        context.extend_from_slice(&info_hash);
        let secret =
            hpke_labeled_extract(&suite_id, shared_secret, b"secret", &[]);
        let key_len = if self.chacha { 32 } else { 16 };
        let key = hpke_labeled_expand(
            &suite_id, &secret, b"key", &context, key_len);
        let nonce = hpke_labeled_expand(
            &suite_id, &secret, b"base_nonce", &context, 12);
        let mut base_nonce = [0u8; 12];
        base_nonce.copy_from_slice(&nonce);
        HpkeContext { key, base_nonce, seq: 0, chacha: self.chacha }
    }
    fn dhkem_shared(
        &self,
        dh: &[u8],
        enc: &[u8],
        pk_r: &[u8],
    ) -> Vec<u8> {
        // DHKEM suite id: "KEM" || kem_id
        let mut kem_suite = b"KEM".to_vec();
        kem_suite.extend_from_slice(&0x0020u16.to_be_bytes());
        let mut kem_context = enc.to_vec();
        kem_context.extend_from_slice(pk_r);
        let eae_prk =
            hpke_labeled_extract(&kem_suite, &[], b"eae_prk", dh);
        hpke_labeled_expand(
            &kem_suite, &eae_prk, b"shared_secret", &kem_context, 32)
    }
}

impl rustls::crypto::hpke::Hpke for EchHpke {
    fn seal(
        &self,
        info: &[u8],
        aad: &[u8],
        plaintext: &[u8],
        pub_key: &rustls::crypto::hpke::HpkePublicKey,
    ) -> Result<
        (rustls::crypto::hpke::EncapsulatedSecret, Vec<u8>),
        rustls::Error,
    > {
        let (enc, mut sealer) = self.setup_sealer(info, pub_key)?;
        let ciphertext = sealer.seal(aad, plaintext)?;
        Ok((enc, ciphertext))
    }
    fn setup_sealer(
        &self,
        info: &[u8],
        pub_key: &rustls::crypto::hpke::HpkePublicKey,
    ) -> Result<
        (
            rustls::crypto::hpke::EncapsulatedSecret,
            Box<dyn rustls::crypto::hpke::HpkeSealer + 'static>,
        ),
        rustls::Error,
    > {
        if pub_key.0.len() != 32 {
            return Err(rustls::Error::General("hpke pubkey length".into()));
        }
        let ephemeral = x25519_dalek::StaticSecret::from(
            <[u8; 32]>::try_from(crate::random_bytes(32).as_slice())
                .unwrap(),
        );
        let enc = x25519_dalek::PublicKey::from(&ephemeral);
        let mut pk_r = [0u8; 32];
        pk_r.copy_from_slice(&pub_key.0);
        let dh = ephemeral
            .diffie_hellman(&x25519_dalek::PublicKey::from(pk_r));
        let shared = self.dhkem_shared(dh.as_bytes(), enc.as_bytes(), &pk_r);
        let context = self.key_schedule(&shared, info);
        Ok((
            rustls::crypto::hpke::EncapsulatedSecret(enc.as_bytes().to_vec()),
            Box::new(context),
        ))
    }
    fn open(
        &self,
        enc: &rustls::crypto::hpke::EncapsulatedSecret,
        info: &[u8],
        aad: &[u8],
        ciphertext: &[u8],
        secret_key: &rustls::crypto::hpke::HpkePrivateKey,
    ) -> Result<Vec<u8>, rustls::Error> {
        let mut opener = self.setup_opener(enc, info, secret_key)?;
        opener.open(aad, ciphertext)
    }
    fn setup_opener(
        &self,
        enc: &rustls::crypto::hpke::EncapsulatedSecret,
        info: &[u8],
        secret_key: &rustls::crypto::hpke::HpkePrivateKey,
    ) -> Result<Box<dyn rustls::crypto::hpke::HpkeOpener + 'static>, rustls::Error>
    {
        if enc.0.len() != 32 || secret_key.secret_bytes().len() != 32 {
            return Err(rustls::Error::General("hpke key length".into()));
        }
        let mut sk = [0u8; 32];
        sk.copy_from_slice(secret_key.secret_bytes());
        let secret = x25519_dalek::StaticSecret::from(sk);
        let pk_r = x25519_dalek::PublicKey::from(&secret);
        let mut enc_bytes = [0u8; 32];
        enc_bytes.copy_from_slice(&enc.0);
        let dh = secret
            .diffie_hellman(&x25519_dalek::PublicKey::from(enc_bytes));
        let shared =
            self.dhkem_shared(dh.as_bytes(), &enc_bytes, pk_r.as_bytes());
        Ok(Box::new(self.key_schedule(&shared, info)))
    }
    fn generate_key_pair(
        &self,
    ) -> Result<
        (
            rustls::crypto::hpke::HpkePublicKey,
            rustls::crypto::hpke::HpkePrivateKey,
        ),
        rustls::Error,
    > {
        let secret_bytes = crate::random_bytes(32);
        let mut sk = [0u8; 32];
        sk.copy_from_slice(&secret_bytes);
        let secret = x25519_dalek::StaticSecret::from(sk);
        let public = x25519_dalek::PublicKey::from(&secret);
        Ok((
            rustls::crypto::hpke::HpkePublicKey(public.as_bytes().to_vec()),
            rustls::crypto::hpke::HpkePrivateKey::from(secret_bytes),
        ))
    }
    fn suite(&self) -> rustls::crypto::hpke::HpkeSuite {
        // rustls 未公开 HpkeKem/HpkeSymmetricCipherSuite 构造路径；
        // 三者均为 repr(u16) 枚举/结构体，按线格式 ID 构造：
        // kem=0x0020 X25519, kdf=0x0001 SHA256, aead AES128=1/ChaCha=3。
        // enum_builder 枚举布局：[variant_index u16, Unknown payload u16]
        // HpkeKem: P256=0,P384=1,P521=2,X25519=3；HpkeKdf: SHA256=0；
        // HpkeAead: AES128=0, AES256=1, ChaCha=2。
        let aead_index: u16 = if self.chacha { 2 } else { 0 };
        let ids: [u16; 6] = [0, 0, aead_index, 0, 3, 0];
        unsafe { std::mem::transmute_copy(&ids) }
    }
}

#[cfg(test)]
mod gecko_hpke_tests {
    use super::*;
    use rustls::crypto::hpke::Hpke;

    #[test]
    fn gecko_fragment_reassemble() {
        let mut packet = vec![0xC0u8];
        packet.extend_from_slice(&crate::random_bytes(900));
        let frames = gecko_fragment(&packet, 7, 512, 1200);
        assert!(frames.len() >= 2);
        let mut reassembly = GeckoReassembly::default();
        let mut complete = None;
        for frame in frames.iter().rev() {
            complete = reassembly
                .accept(frame, "127.0.0.1:443".parse().unwrap())
                .or(complete);
        }
        assert_eq!(complete.unwrap(), packet);
        // 短头直通
        assert_eq!(gecko_fragment(&[0x40, 1, 2], 1, 512, 1200).len(), 1);
    }

    #[test]
    fn gecko_small_long_header_and_conflicts() {
        // 极小长头包：帧数须与帧头 total 一致且可重组。
        let packet = vec![0xC0u8, 1, 2];
        for _ in 0..32 {
            let frames = gecko_fragment(&packet, 9, 512, 1200);
            let total = (frames[0][2] & 0x0F) as usize;
            assert_eq!(frames.len(), total);
            assert!((2..=8).contains(&total));
            // 数据报（含 salt）落入 [512, 1200]。
            for frame in &frames {
                assert!((512..=1200).contains(&(frame.len() + 8)));
            }
            let mut reassembly = GeckoReassembly::default();
            let mut complete = None;
            for frame in &frames {
                complete = reassembly
                    .accept(frame, "127.0.0.1:443".parse().unwrap())
                    .or(complete);
            }
            assert_eq!(complete.unwrap(), packet);
        }
        // 自定义包长界。
        let frames = gecko_fragment(&packet, 3, 256, 512);
        for frame in &frames {
            assert!((256..=512).contains(&(frame.len() + 8)));
        }
        // 冲突 total 替换陈旧条目；不同源同 msgID 不串话。
        let big = {
            let mut v = vec![0xC0u8];
            v.extend_from_slice(&crate::random_bytes(800));
            v
        };
        let frames_a = gecko_fragment(&big, 5, 512, 1200);
        let frames_b = gecko_fragment(&packet, 5, 512, 1200);
        let src1: SocketAddr = "127.0.0.1:443".parse().unwrap();
        let src2: SocketAddr = "127.0.0.1:8443".parse().unwrap();
        let mut reassembly = GeckoReassembly::default();
        // 先喂 A 的一片（可能与 B total 相同或不同），
        // 再喂 B 全部：B 须完整重组（同 total 时 A 残片
        // 被 B 同 idx 覆盖；不同 total 时条目被替换）。
        let _ = reassembly.accept(&frames_a[0], src1);
        let mut complete = None;
        for frame in &frames_b {
            complete = reassembly.accept(frame, src1).or(complete);
        }
        assert_eq!(complete.unwrap(), packet);
        // 源隔离：src2 的分片不补 src1 的缺口。
        let mut reassembly = GeckoReassembly::default();
        let mut complete = None;
        for frame in &frames_a[..frames_a.len() - 1] {
            complete = reassembly.accept(frame, src1).or(complete);
        }
        assert!(complete.is_none());
        let last_other = reassembly
            .accept(frames_a.last().unwrap(), src2);
        assert!(last_other.is_none());
        let done = reassembly.accept(frames_a.last().unwrap(), src1);
        assert_eq!(done.unwrap(), big);
    }

    #[test]
    fn hpke_seal_open_roundtrip() {
        for hpke in [&ECH_HPKE_AES128, &ECH_HPKE_CHACHA] {
            let (public, private) = hpke.generate_key_pair().unwrap();
            let (enc, ciphertext) = hpke
                .seal(b"info", b"aad", b"hello ech", &public)
                .unwrap();
            let plaintext = hpke
                .open(&enc, b"info", b"aad", &ciphertext, &private)
                .unwrap();
            assert_eq!(plaintext, b"hello ech");
            let debug = format!("{:?}", hpke.suite());
            assert!(debug.contains("DHKEM_X25519_HKDF_SHA256"), "{debug}");
            assert!(debug.contains("HKDF_SHA256"), "{debug}");
        }
    }

    #[test]
    fn port_hopping_ports_in_range_and_rotate() {
        let ports: Vec<u16> = (0..64)
            .map(|w| hop_port(42, w, 20000, 20100))
            .collect();
        assert!(ports.iter().all(|p| (20000..=20100).contains(p)));
        let distinct: std::collections::HashSet<u16> =
            ports.into_iter().collect();
        assert!(distinct.len() > 32, "窗口间应轮换端口");
        // 配置门控：仅 Hy2 + 真范围。
        let mut cfg = NodeConfig::default();
        cfg.protocol = ProtocolKind::Hysteria2;
        cfg.port_range = Some([20000, 20100]);
        assert_eq!(port_hopping_range(&cfg), Some((20000, 20100)));
        cfg.port_range = Some([20000, 20000]);
        assert_eq!(port_hopping_range(&cfg), None);
        cfg.protocol = ProtocolKind::Tuic;
        cfg.port_range = Some([20000, 20100]);
        assert_eq!(port_hopping_range(&cfg), None);
        assert_eq!(hop_interval(&cfg), Duration::from_secs(30));
    }

    #[test]
    fn quic_windows_adapt_to_peers_and_pressure() {
        // 单/双连接常态不打折。
        let w = quic_windows_for(1, Some(14.0));
        assert_eq!(w.conn, 512 * 1024);
        assert_eq!(w.stream, 256 * 1024);
        assert_eq!(w.send, 512 * 1024);
        assert_eq!(quic_windows_for(2, None).conn, 512 * 1024);
        // 并发聚合封顶：顺序建连 512+512+384+256。
        assert_eq!(quic_windows_for(3, None).conn, 384 * 1024);
        assert_eq!(quic_windows_for(4, None).conn, 256 * 1024);
        assert_eq!(quic_windows_for(9, None).conn, 256 * 1024);
        let aggregate: u32 = (1..=4)
            .map(|peers| quic_windows_for(peers, None).conn)
            .sum();
        assert_eq!(aggregate, 1664 * 1024);
        // 压力分级与 MemoryBudget 阈值一致。
        assert_eq!(
            quic_windows_for(1, Some(20.0)).conn,
            384 * 1024
        );
        assert_eq!(
            quic_windows_for(1, Some(30.0)).conn,
            256 * 1024
        );
        assert_eq!(
            quic_windows_for(1, Some(40.0)).conn,
            128 * 1024
        );
        // 临界 + 多并发触下限，不断流。
        let w = quic_windows_for(4, Some(45.0));
        assert_eq!(w.conn, 64 * 1024);
        assert_eq!(w.stream, 32 * 1024);
        assert_eq!(w.send, 64 * 1024);
        // footprint 未知按常态。
        assert_eq!(quic_windows_for(1, None).conn, 512 * 1024);
    }

    #[test]
    fn brutal_window_scales_with_rate() {
        let brutal = Brutal {
            rate_bps: 10 * 1024 * 1024,
            rtt: Duration::from_millis(100),
            acked: 0,
            lost: 0,
            mtu: 1200,
        };
        use quinn::congestion::Controller;
        assert!(brutal.window() > 1_000_000);
        // 高带宽高 RTT 窗口封顶、初始窗口不整窗突发。
        let huge = Brutal {
            rate_bps: 1024 * 1024 * 1024,
            rtt: Duration::from_secs(1),
            acked: 0,
            lost: 0,
            mtu: 1200,
        };
        assert_eq!(huge.window(), BRUTAL_MAX_WINDOW);
        assert!(huge.initial_window() <= 256 * 1024);
        // 丢包补偿随衰减回落，不永久抬高。
        let mut lossy = Brutal {
            rate_bps: 10 * 1024 * 1024,
            rtt: Duration::from_millis(100),
            acked: 8 * 1024 * 1024,
            lost: 8 * 1024 * 1024,
            mtu: 1200,
        };
        let before = lossy.effective_rate();
        lossy.decay();
        assert!(lossy.acked + lossy.lost <= 16 * 1024 * 1024);
        assert_eq!(lossy.effective_rate(), before);
    }
    #[test]
    fn alloc_udp_session_id_skips_occupied_and_wraps() {
        // TUIC assoc id 跳过占用、回绕跳过 0。
        let mut routes: HashMap<u32, u64> =
            [(1, 10), (2, 11), (3, 12)].into_iter().collect();
        let mut next = 0;
        assert_eq!(
            alloc_udp_session_id(&mut next, &routes, true),
            Some(4)
        );
        routes.insert(4, 13);
        let mut next = 0xFFFE;
        assert_eq!(
            alloc_udp_session_id(&mut next, &routes, true),
            Some(0xFFFF)
        );
        routes.insert(0xFFFF, 14);
        // 回绕：0 跳过，1/2/3/4 占用，下一个空闲 5。
        assert_eq!(
            alloc_udp_session_id(&mut next, &routes, true),
            Some(5)
        );
        // Hy2 session id 同样跳过占用。
        let mut next = 1;
        assert_eq!(
            alloc_udp_session_id(&mut next, &routes, false),
            Some(5)
        );
    }

    #[test]
    fn udp_dispatch_parse_and_reassembly_bytes() {
        // Hy2 未分片：payload 为原 datagram 切片。
        let wire = Bytes::from(hy2_udp_message(
            7,
            9,
            0,
            1,
            "8.8.8.8:53",
            b"hello",
        ));
        let (session, packet, frag_id, frag_count, payload) =
            parse_udp_dispatch(ProtocolKind::Hysteria2, &wire)
                .unwrap();
        assert_eq!((session, packet, frag_id, frag_count), (7, 9, 0, 1));
        assert_eq!(&payload[..], b"hello");
        // TUIC 分片经 Reassembly 拼回（乱序到达）。
        let mut reassembly = Reassembly::default();
        let frag = |id: u8, data: &[u8]| {
            let wire = Bytes::from(
                tuic_packet(3, 5, 2, id, Some(("1.1.1.1", 53)), data)
                    .unwrap(),
            );
            parse_udp_dispatch(ProtocolKind::Tuic, &wire).unwrap()
        };
        let (s1, p1, f1, c1, d1) = frag(1, b"world");
        assert!(reassembly.feed(s1, p1, f1, c1, d1).is_none());
        let (s0, p0, f0, c0, d0) = frag(0, b"hello-");
        let joined =
            reassembly.feed(s0, p0, f0, c0, d0).unwrap();
        assert_eq!(&joined[..], b"hello-world");
        // 截断包拒绝。
        assert!(parse_udp_dispatch(
            ProtocolKind::Tuic,
            &Bytes::from_static(b"\x05\x02\x00")
        )
        .is_none());
    }
}

#[cfg(test)]
mod wg_engine_key_tests {
    use super::*;

    fn wg_json(peer_order: bool, listen: u16) -> String {
        let a = r#"{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["10.0.0.0/24","192.168.0.0/24"],"endpoint":"a.example.com:51820"}"#;
        let b = r#"{"public_key":"ERERERERERERERERERERERERERERERERERERERERERE=","allowed_ips":["0.0.0.0/0"],"endpoint":"b.example.com:51820"}"#;
        let peers = if peer_order {
            format!("{a},{b}")
        } else {
            // peer 顺序与 allowed-ips 顺序都不同。
            let a2 = r#"{"public_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","allowed_ips":["192.168.0.0/24","10.0.0.0/24"],"endpoint":"a.example.com:51820"}"#;
            format!("{b},{a2}")
        };
        format!(
            r#"{{"protocol":"wireguard","private_key":"IiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiIiI=","self_ip":"10.0.0.2","wg_listen_port":{listen},"peers":[{peers}]}}"#
        )
    }

    #[test]
    fn wg_key_ignores_order_but_not_substance() {
        // 热重载未变更（仅顺序差异）命中同一引擎保持连接；
        // listen-port 等实质变化生成新键。
        let k1 = wg_engine_key(&NodeConfig::parse(&wg_json(true, 0)).unwrap());
        let k2 = wg_engine_key(&NodeConfig::parse(&wg_json(false, 0)).unwrap());
        assert_eq!(k1, k2);
        let k3 = wg_engine_key(&NodeConfig::parse(&wg_json(true, 51820)).unwrap());
        assert_ne!(k1, k3);
    }
}

// MARK: - hy2/tuic/shadowquic 作 underlying-proxy 前置
//
// 与 WARP/引擎前置同模型：同配置共享一条 QUIC 连接
// （认证只做一次，get_or_dial 空闲 120 秒回收、断线
// 下次需求重拨），TCP 经 open_tcp_stream 开流、UDP 经
// datagram/uni 流会话中继（dispatch_udp 回程按
// session/assoc/context id 路由；shadowquic 走 UDP
// association context 注册，datagram/stream 两模式与
// 主节点同线格式）。与 Manager 主节点连接相互独立
// （独立 ManagerInner，事件不进 Swift conn_id 空间）。
// 内存有界：注册表上限、UDP 目的会话上限、relay 队列
// 有界（chain::relay_socket_pair），shadowquic
// association 的 context 映射随目的会话淘汰同步摘除
// （sq_forget）；失败原因带「前置 hy2/tuic/shadowquic」
// 供 Swift 换组内成员重试。前置自身 underlying 由
// dial_addr 的 UDP 中继面承接（深度上限在 chain
// 入口校验，配置面链长上限 4）。

const MAX_QUIC_FRONTS: usize = 4;
const QUIC_FRONT_IDLE: Duration = Duration::from_secs(180);

struct QuicFrontUdpRoute {
    dest: SocketAddr,
    tx: mpsc::Sender<(SocketAddr, Bytes)>,
}

struct QuicFront {
    label: &'static str,
    inner: Arc<ManagerInner>,
    shared: Arc<SharedConn>,
    udp_routes: Arc<Mutex<HashMap<u64, QuicFrontUdpRoute>>>,
    next_conn: std::sync::atomic::AtomicU64,
    last_used: Mutex<Instant>,
}

impl QuicFront {
    fn alloc_conn_id(&self) -> u64 {
        0x5155_4943_0000_0000
            | self
                .next_conn
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    }
    fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
    async fn state(&self) -> Result<Arc<ConnState>, String> {
        get_or_dial(&self.inner, &self.shared).await.map_err(|e| {
            format!(
                "underlying-proxy 前置 {} 建连失败：{e}",
                self.label
            )
        })
    }
}

fn quic_fronts() -> &'static Mutex<HashMap<String, Arc<QuicFront>>> {
    static FRONTS: std::sync::OnceLock<
        Mutex<HashMap<String, Arc<QuicFront>>>,
    > = std::sync::OnceLock::new();
    FRONTS.get_or_init(|| Mutex::new(HashMap::new()))
}

pub(crate) fn clear_front_registry() {
    quic_fronts().lock().unwrap().clear();
}

fn quic_front(cfg: &NodeConfig) -> Result<Arc<QuicFront>, String> {
    let label = match cfg.protocol {
        ProtocolKind::Hysteria2 => "hy2",
        ProtocolKind::Tuic => "tuic",
        ProtocolKind::Shadowquic => "shadowquic",
        other => {
            return Err(format!(
                "underlying-proxy 前置 {other:?} 不是 hy2/tuic/shadowquic 前置"
            ));
        }
    };
    let key = format!("{label}:{}", crate::front::config_key(cfg));
    let mut fronts = quic_fronts().lock().unwrap();
    // 顺带回收空闲且无 UDP 路由的条目（TCP 流持有
    // ConnState Arc，移出注册表不中断在用流）。
    fronts.retain(|_, front| {
        !(front.udp_routes.lock().unwrap().is_empty()
            && front.last_used.lock().unwrap().elapsed()
                > QUIC_FRONT_IDLE)
    });
    if let Some(front) = fronts.get(&key) {
        front.touch();
        return Ok(front.clone());
    }
    if fronts.len() >= MAX_QUIC_FRONTS {
        return Err(format!(
            "underlying-proxy 前置 {label} 连接数达上限 {MAX_QUIC_FRONTS}（不同前置配置过多）"
        ));
    }
    let udp_routes: Arc<Mutex<HashMap<u64, QuicFrontUdpRoute>>> =
        Arc::new(Mutex::new(HashMap::new()));
    // ManagerInner 的 sink 只承接 dispatch_udp 的
    // UdpData（TCP 流不经事件面）。
    let sink_routes = udp_routes.clone();
    let sink: EventSink = Arc::new(move |conn_id, event| {
        if let Event::UdpData(data) = event {
            let route = sink_routes
                .lock()
                .unwrap()
                .get(&conn_id)
                .map(|route| (route.dest, route.tx.clone()));
            if let Some((dest, tx)) = route {
                // UDP 语义：回程队列满丢弃单包。回包源
                // 地址以会话目的为准（hy2/tuic/shadowquic
                // 回程地址段不解码，同 WARP 中继口径）。
                let _ = tx.try_send((dest, data));
            }
        }
    });
    let inner = Arc::new(ManagerInner {
        sink,
        socket_factory: Mutex::new(crate::front::test_factory()),
        conns: Mutex::new(HashMap::new()),
        streams: Mutex::new(HashMap::new()),
        udp_sessions: Mutex::new(HashMap::new()),
        generic_udp: Mutex::new(HashMap::new()),
        wg_engines: Mutex::new(HashMap::new()),
        ts_engines: Mutex::new(HashMap::new()),
        warp_engines: Mutex::new(HashMap::new()),
        tt_sessions: Arc::new(
            crate::trusttunnel::SessionCache::new(),
        ),
        inbound_routes: Mutex::new(HashMap::new()),
    });
    let shared = Arc::new(SharedConn {
        cfg: cfg.clone(),
        key: key.clone(),
        state: tokio::sync::Mutex::new(None),
        last_used: Mutex::new(Instant::now()),
    });
    // get_or_dial 空闲回收按 inner.conns 摘除；登记
    // 使回收路径与主节点一致（front 注册表另行回收）。
    inner
        .conns
        .lock()
        .unwrap()
        .insert(key.clone(), shared.clone());
    let front = Arc::new(QuicFront {
        label,
        inner,
        shared,
        udp_routes,
        next_conn: std::sync::atomic::AtomicU64::new(1),
        last_used: Mutex::new(Instant::now()),
    });
    fronts.insert(key, front.clone());
    Ok(front)
}

/// 经 hy2/tuic/shadowquic 前置建 TCP 连接到 target。
/// hy2 等 TCPResponse 确认（服务端拒绝同步上报）；
/// tuic/shadowquic 无响应头，流打开即返回（认证/
/// 目标失败表现为流重置，读半部报错带「前置
/// tuic/shadowquic」）。
pub(crate) async fn connect_tcp_stream_front(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<crate::chain::BoxStream, String> {
    let front = quic_front(cfg)?;
    let label = front.label;
    let state = front.state().await?;
    let (send, recv, initial) =
        open_tcp_stream(&state, cfg, target_host, target_port)
            .await
            .map_err(|e| {
                format!(
                    "underlying-proxy 前置 {label} 建连失败：{e}"
                )
            })?;
    front.touch();
    struct ReadHalf {
        label: &'static str,
        recv: quinn::RecvStream,
        initial: std::collections::VecDeque<Bytes>,
        _state: Arc<ConnState>,
    }
    impl crate::chain::ChunkReadHalf for ReadHalf {
        fn read_chunk(
            &mut self,
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<
                        Output = Result<Option<Bytes>, String>,
                    > + Send
                    + '_,
            >,
        > {
            Box::pin(async move {
                if let Some(data) = self.initial.pop_front() {
                    return Ok(Some(data));
                }
                match self.recv.read_chunk(32 * 1024, true).await {
                    Ok(Some(chunk)) => Ok(Some(chunk.bytes)),
                    Ok(None) => Ok(None),
                    Err(e) => Err(format!(
                        "underlying-proxy 前置 {} 读取失败：{e}",
                        self.label
                    )),
                }
            })
        }
    }
    struct WriteHalf {
        label: &'static str,
        send: quinn::SendStream,
        closed: bool,
        _state: Arc<ConnState>,
    }
    impl crate::chain::ChunkWriteHalf for WriteHalf {
        fn write_all<'a>(
            &'a mut self,
            data: &'a [u8],
        ) -> std::pin::Pin<
            Box<
                dyn std::future::Future<Output = Result<(), String>>
                    + Send
                    + 'a,
            >,
        > {
            Box::pin(async move {
                if self.closed {
                    return Err(format!(
                        "underlying-proxy 前置 {} 写方向已关闭",
                        self.label
                    ));
                }
                for chunk in data.chunks(16 * 1024) {
                    self.send.write_all(chunk).await.map_err(|e| {
                        format!(
                            "underlying-proxy 前置 {} 发送失败：{e}",
                            self.label
                        )
                    })?;
                }
                Ok(())
            })
        }
        fn close_write(
            &mut self,
        ) -> std::pin::Pin<
            Box<dyn std::future::Future<Output = ()> + Send + '_>,
        > {
            Box::pin(async move {
                if !self.closed {
                    self.closed = true;
                    let _ = self.send.finish();
                }
            })
        }
    }
    let initial = if initial.is_empty() {
        std::collections::VecDeque::new()
    } else {
        std::collections::VecDeque::from([Bytes::from(initial)])
    };
    Ok(Box::pin(crate::chain::StreamAdapter::new(
        ReadHalf {
            label,
            recv,
            initial,
            _state: state.clone(),
        },
        WriteHalf {
            label,
            send,
            closed: false,
            _state: state,
        },
    )))
}

/// 经 hy2/tuic/shadowquic 前置打开 UDP 中继 socket。
/// 建立阶段同步完成 QUIC 握手+认证（hy2 另校验
/// 服务端 UDP 支持；shadowquic 的 JLS 认证在握手
/// 内），失败带「前置」上报；后续目的会话异步
/// 建立，单包失败只丢该包并触发下包重拨。
pub(crate) async fn open_udp_relay_socket_front(
    cfg: &NodeConfig,
    target: SocketAddr,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, String> {
    let front = quic_front(cfg)?;
    let label = front.label;
    let state = front.state().await?;
    if cfg.protocol == ProtocolKind::Hysteria2
        && !state.hy2_udp_supported
    {
        return Err(format!(
            "underlying-proxy 前置 {label} 服务端未启用 UDP relay（Hysteria-UDP=false）"
        ));
    }
    let (socket, mut out_rx, inbound_tx) =
        crate::chain::relay_socket_pair(target);
    // 发送泵：会话表（目的 -> (session_id, conn_id,
    // next_packet_id, 最近使用)）泵内独占；连接状态
    // 缓存，发送失败/断线后下包经 get_or_dial 重拨
    // 并重建会话（旧路由摘除防串话）。
    let pump_front = front.clone();
    let pump_cfg = cfg.clone();
    tokio::spawn(async move {
        let mut cached: Option<Arc<ConnState>> = Some(state);
        let mut sessions: HashMap<
            SocketAddr,
            (u32, u64, u16, Instant),
        > = HashMap::new();
        while let Some((dest, data)) = out_rx.recv().await {
            if data.len() > crate::front::MAX_RELAY_DATAGRAM {
                continue;
            }
            if cached
                .as_ref()
                .is_some_and(|s| s.conn.close_reason().is_some())
            {
                cached = None;
            }
            if cached.is_none() {
                // 重拨：旧会话路由全部摘除。
                for (_, (_, conn_id, _, _)) in sessions.drain() {
                    pump_front
                        .udp_routes
                        .lock()
                        .unwrap()
                        .remove(&conn_id);
                }
                match pump_front.state().await {
                    Ok(state) => cached = Some(state),
                    Err(_) => continue,
                }
            }
            let state = cached.clone().unwrap();
            if !sessions.contains_key(&dest) {
                if sessions.len()
                    >= crate::front::MAX_FRONT_UDP_DESTS
                {
                    if let Some((old_dest, (old_session, old_conn, _, _))) =
                        sessions
                            .iter()
                            .min_by_key(|(_, (_, _, _, at))| *at)
                            .map(|(d, v)| (*d, *v))
                    {
                        sessions.remove(&old_dest);
                        state
                            .udp_routes
                            .lock()
                            .unwrap()
                            .remove(&old_session);
                        pump_front
                            .udp_routes
                            .lock()
                            .unwrap()
                            .remove(&old_conn);
                        // shadowquic association 映射同步
                        // 摘除，防目的轮换时 context 表
                        // 无界增长（协议无注销命令，本地
                        // 摘除后回程包按未知 context 丢弃）。
                        if pump_cfg.protocol
                            == ProtocolKind::Shadowquic
                        {
                            sq_forget(
                                &state,
                                &old_dest,
                                old_session as u16,
                            )
                            .await;
                        }
                    }
                }
                let conn_id = pump_front.alloc_conn_id();
                let session_id = {
                    let mut next =
                        state.next_session.lock().unwrap();
                    let mut routes =
                        state.udp_routes.lock().unwrap();
                    match alloc_udp_session_id(
                        &mut next,
                        &routes,
                        matches!(
                            pump_cfg.protocol,
                            ProtocolKind::Tuic
                                | ProtocolKind::Shadowquic
                        ),
                    ) {
                        Some(id) => {
                            routes.insert(id, conn_id);
                            id
                        }
                        None => continue,
                    }
                };
                pump_front.udp_routes.lock().unwrap().insert(
                    conn_id,
                    QuicFrontUdpRoute {
                        dest,
                        tx: inbound_tx.clone(),
                    },
                );
                sessions.insert(
                    dest,
                    (session_id, conn_id, 0, Instant::now()),
                );
            }
            let (session_id, _, packet_id, last_used) =
                sessions.get_mut(&dest).unwrap();
            *packet_id = packet_id.wrapping_add(1);
            let packet_id = *packet_id;
            let session_id = *session_id;
            *last_used = Instant::now();
            let hy2_addr =
                format_host_port(&dest.ip().to_string(), dest.port());
            // 地址预编码槽位：tuic 用 TUIC 地址段，
            // shadowquic 用 SOCKSADDR（association
            // context 注册键），hy2 不用（走 hy2_addr）。
            let tuic_addr = match pump_cfg.protocol {
                ProtocolKind::Shadowquic => {
                    crate::shadowquic::socks_addr_encode(
                        &dest.ip().to_string(),
                        dest.port(),
                    )
                    .ok()
                }
                _ => tuic_encode_address(
                    &dest.ip().to_string(),
                    dest.port(),
                )
                .ok(),
            };
            if send_udp_datagram(
                &state,
                &pump_cfg,
                session_id,
                packet_id,
                &hy2_addr,
                tuic_addr.as_deref(),
                &data,
            )
            .await
            .is_err()
            {
                // 单包失败丢弃；连接可能已断，下包重拨
                // 判定（close_reason 检查在循环头）。
                if state.conn.close_reason().is_some() {
                    cached = None;
                }
            }
            pump_front.touch();
        }
        // socket drop：摘全部会话路由（state.udp_routes
        // 摘除后 get_or_dial 空闲回收才可关闭连接）。
        for (dest, (session_id, conn_id, _, _)) in sessions.drain() {
            if let Some(state) = &cached {
                state.udp_routes.lock().unwrap().remove(&session_id);
                if pump_cfg.protocol == ProtocolKind::Shadowquic {
                    sq_forget(state, &dest, session_id as u16).await;
                }
            }
            pump_front.udp_routes.lock().unwrap().remove(&conn_id);
        }
        pump_front.touch();
    });
    front.touch();
    Ok(socket)
}

#[cfg(test)]
mod shadowquic_front_tests {
    use super::*;

    fn sq_cfg(port: u16) -> NodeConfig {
        NodeConfig::parse(&format!(
            r#"{{"protocol":"shadowquic","host":"127.0.0.1",
            "port":{port},"username":"u","password":"x",
            "sni":"example.com"}}"#
        ))
        .unwrap()
    }

    /// shadowquic 前置注册表：同配置共享同一会话面
    /// （Arc 同一）、不同配置分开、非 QUIC 前置明确
    /// 报错。真实 JLS 服务端 loopback 尚无假服务端
    /// （服务端面未实现，见 shadowquic.rs 边界），
    /// 此处覆盖共享/分开与失败语义，线格式由主节点
    /// open_tcp_stream/send_udp_datagram 同代码路径
    /// 承接。
    #[test]
    fn shadowquic_front_registry_shares_session() {
        clear_front_registry();
        let a = quic_front(&sq_cfg(44321)).unwrap();
        assert_eq!(a.label, "shadowquic");
        let b = quic_front(&sq_cfg(44321)).unwrap();
        assert!(Arc::ptr_eq(&a, &b), "同配置应共享前置会话");
        let c = quic_front(&sq_cfg(44322)).unwrap();
        assert!(!Arc::ptr_eq(&a, &c), "不同配置应分开");
        let mut http = NodeConfig::default();
        http.protocol = ProtocolKind::Http;
        let err = quic_front(&http).err().expect("http 不是 QUIC 前置");
        assert!(err.contains("前置"), "{err}");
        clear_front_registry();
    }

    /// shadowquic 前置建连失败带「前置 shadowquic」；
    /// 超深链在拨号前拒绝（深度防环）。
    #[tokio::test]
    async fn shadowquic_front_failure_and_depth() {
        clear_front_registry();
        let mut cfg = sq_cfg(44323);
        // 必需接口绑定无地址：拨号立即失败（不直连）。
        cfg.bind_required = true;
        let err = connect_tcp_stream_front(&cfg, "example.com", 443)
            .await
            .err()
            .expect("bind 必需失败应报错");
        assert!(err.contains("前置 shadowquic"), "{err}");
        let err = crate::chain::connect_via(
            &sq_cfg(44323),
            "example.com",
            443,
            5,
        )
        .await
        .err()
        .expect("深度 5 应拒绝");
        assert!(err.contains("链过深"), "{err}");
        clear_front_registry();
    }
}
