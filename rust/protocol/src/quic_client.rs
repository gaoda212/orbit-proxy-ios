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
//! 带宽：down 经 Hysteria-CC-RX 广告，cc 可选 cubic/bbr；
//! Brutal 固定速率拥塞未实现（quinn 无此算法），up_bps 仅记录。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::config::{parse_pin_sha256, parse_uuid, NodeConfig, ProtocolKind};

pub const CONNECT_TIMEOUT: Duration = Duration::from_secs(15);
const IDLE_CONN_TTL: Duration = Duration::from_secs(120);
const SEND_QUEUE_CHUNKS: usize = 64;

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Event {
    Connected,
    Data(Vec<u8>),
    UdpData(Vec<u8>),
    Closed,
    Error(String),
    /// 发送队列由满转空，Swift 侧可继续 send（背压）。
    Writable,
}

pub type EventSink = Arc<dyn Fn(u64, Event) + Send + Sync>;

pub enum StreamCmd {
    Data(Vec<u8>),
    CloseWrite,
    Cancel,
}

struct UdpSession {
    shared: Arc<SharedConn>,
    target_host: String,
    target_port: u16,
    /// Hy2 session id / TUIC assoc id（统一存 u32）。
    session_id: u32,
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
    /// TrustTunnel 会话缓存（同节点复用一条 H2/H3 会话）。
    tt_sessions: Arc<crate::trusttunnel::SessionCache>,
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
                tt_sessions: Arc::new(
                    crate::trusttunnel::SessionCache::new(),
                ),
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
        let engine =
            crate::wireguard::WgEngine::new(cfg, self.inner.sink.clone())?;
        let (tx, rx) = mpsc::channel::<crate::wireguard::WgCmd>(256);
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
        let engine =
            crate::tailscale::TsEngine::new(cfg, self.inner.sink.clone())?;
        let (tx, rx) = mpsc::channel::<crate::tailscale::TsCmd>(256);
        self.runtime.as_ref().unwrap().spawn(engine.run(rx));
        self.inner
            .ts_engines
            .lock()
            .unwrap()
            .insert(key.to_string(), tx.clone());
        Ok(tx)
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
                let engine_tx = match self.wg_engine(cfg, cfg_json) {
                    Ok(tx) => tx,
                    Err(e) => {
                        self.inner.streams.lock().unwrap().remove(&conn_id);
                        return Err(e);
                    }
                };
                // StreamCmd 转发为引擎命令（背压由 streams 通道
                // 64 块上限承担，引擎侧 pending_send 再缓冲）。
                let fwd_tx = engine_tx.clone();
                self.runtime.as_ref().unwrap().spawn(async move {
                    let mut rx = rx;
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
                                crate::wireguard::WgCmd::TcpCancel {
                                    conn_id,
                                }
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
                            target_host: target_host_owned,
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
                let engine_tx = match self.ts_engine(cfg, cfg_json) {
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
            ProtocolKind::Hysteria2 | ProtocolKind::Tuic => {}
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
                        (inner.sink)(conn_id, Event::Data(initial));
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
        match cfg.protocol {
            ProtocolKind::Snell => {
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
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
                let engine_tx = self.wg_engine(cfg, cfg_json)?;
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
                let engine_tx = self.ts_engine(cfg, cfg_json)?;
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
                let (tx, rx) = mpsc::channel::<Vec<u8>>(64);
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
            ProtocolKind::Vless => {
                return Err(
                    "vless REALITY UDP 未实现（cmd=2 未接线）".into(),
                );
            }
            ProtocolKind::Hysteria2 | ProtocolKind::Tuic => {}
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
                        let mut next = state.next_session.lock().unwrap();
                        *next = next.wrapping_add(1).max(1);
                        // TUIC assoc id 为 u16。
                        if shared.cfg.protocol == ProtocolKind::Tuic {
                            *next &= 0xFFFF;
                            if *next == 0 {
                                *next = 1;
                            }
                        }
                        *next
                    };
                    state
                        .udp_routes
                        .lock()
                        .unwrap()
                        .insert(session_id, conn_id);
                    inner.udp_sessions.lock().unwrap().insert(
                        conn_id,
                        UdpSession {
                            shared: shared.clone(),
                            target_host,
                            target_port,
                            session_id,
                        },
                    );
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
        if let Some(tx) = self.inner.streams.lock().unwrap().get(&conn_id) {
            let _ = tx.try_send(StreamCmd::CloseWrite);
        }
    }

    pub fn cancel(&self, conn_id: u64) {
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
        let (shared, target_host, target_port, session_id) = {
            let sessions = self.inner.udp_sessions.lock().unwrap();
            let s = sessions
                .get(&conn_id)
                .ok_or_else(|| "UDP 会话不存在或未就绪".to_string())?;
            (
                s.shared.clone(),
                s.target_host.clone(),
                s.target_port,
                s.session_id,
            )
        };
        self.runtime.as_ref().unwrap().spawn(async move {
            let state = match shared.state.lock().await.clone() {
                Some(s) => s,
                None => return,
            };
            let _ = send_udp_datagram(
                &state,
                &shared.cfg,
                session_id,
                &target_host,
                target_port,
                &payload,
            )
            .await;
        });
        Ok(())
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
    let addrs: Vec<SocketAddr> = tokio::net::lookup_host((cfg.host.as_str(), port))
        .await
        .map_err(|e| format!("解析 {} 失败：{e}", cfg.host))?
        .collect();
    if addrs.is_empty() {
        return Err(format!("解析 {} 无结果", cfg.host));
    }
    let mut last_err = String::new();
    for addr in addrs {
        match dial_addr(inner, cfg, addr).await {
            Ok(state) => return Ok(state),
            Err(e) => last_err = e,
        }
    }
    Err(last_err)
}

async fn dial_addr(
    inner: &Arc<ManagerInner>,
    cfg: &NodeConfig,
    addr: SocketAddr,
) -> Result<Arc<ConnState>, String> {
    let client_config = build_client_config(cfg)?;
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let factory = inner.socket_factory.lock().unwrap().clone();
    let endpoint = if factory.is_some()
        || cfg.obfs.eq_ignore_ascii_case("salamander")
    {
        let raw: Arc<dyn quinn::AsyncUdpSocket> = match &factory {
            Some(factory) => factory(),
            None => {
                let std_sock = std::net::UdpSocket::bind(bind)
                    .map_err(|e| format!("UDP socket 绑定失败：{e}"))?;
                let runtime = quinn::default_runtime()
                    .ok_or_else(|| "quinn runtime 不可用".to_string())?;
                runtime
                    .wrap_udp_socket(std_sock)
                    .map_err(|e| format!("UDP socket 包装失败：{e}"))?
            }
        };
        let socket: Arc<dyn quinn::AsyncUdpSocket> =
            if cfg.obfs.eq_ignore_ascii_case("salamander") {
                Arc::new(SalamanderSocket::new(
                    raw,
                    cfg.obfs_password.as_bytes().to_vec(),
                ))
            } else {
                raw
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
        .connect_with(client_config, addr, cfg.server_name())
        .map_err(|e| format!("QUIC 连接发起失败：{e}"))?;
    let conn = tokio::time::timeout(CONNECT_TIMEOUT, connecting)
        .await
        .map_err(|_| format!("QUIC 握手超时：{}:{}", cfg.host, addr.port()))?
        .map_err(|e| format!("QUIC 握手失败：{e}"))?;

    // 协议认证。
    let mut hy2_udp_supported = false;
    let mut h3_keepalive = None;
    match cfg.protocol {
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
        ProtocolKind::Snell
        | ProtocolKind::Wireguard
        | ProtocolKind::Tailscale
        | ProtocolKind::Trusttunnel
        | ProtocolKind::Vless => {
            unreachable!("snell/wireguard/tailscale/trusttunnel 不走 QUIC dial")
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
    });

    // QUIC datagram 接收分派（Hy2 UDP / TUIC native UDP）。
    {
        let state2 = state.clone();
        let inner2 = inner.clone();
        let protocol = cfg.protocol;
        tokio::spawn(async move {
            loop {
                match state2.conn.read_datagram().await {
                    Ok(data) => dispatch_udp(&inner2, &state2, protocol, &data),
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
            loop {
                match state2.conn.accept_uni().await {
                    Ok(mut recv) => {
                        let state3 = state2.clone();
                        let inner3 = inner2.clone();
                        tokio::spawn(async move {
                            if let Ok(data) = recv.read_to_end(1 << 20).await {
                                dispatch_udp(
                                    &inner3,
                                    &state3,
                                    ProtocolKind::Tuic,
                                    &data,
                                );
                            }
                        });
                    }
                    Err(_) => break,
                }
            }
        });
    }
    Ok(state)
}

fn build_client_config(cfg: &NodeConfig) -> Result<quinn::ClientConfig, String> {
    let mut tls = if cfg.skip_cert_verify {
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerifier))
            .with_no_client_auth()
    } else if !cfg.pin_sha256.is_empty() {
        let pin = parse_pin_sha256(&cfg.pin_sha256)
            .ok_or_else(|| "pinSHA256 格式无效".to_string())?;
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier { pin }))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        rustls::ClientConfig::builder_with_provider(Arc::new(rustls::crypto::ring::default_provider()))
            .with_safe_default_protocol_versions()
            .expect("TLS versions")
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    tls.alpn_protocols = cfg.alpn_list();
    // QUIC 要求 TLS 1.3；rustls 默认即支持。0-RTT 未启用
    // （enable_early_data 保持 false，见文件头说明）。
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| format!("TLS 配置失败：{e}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(30)).unwrap(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(10)));
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.datagram_send_buffer_size(1 << 20);
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.max_concurrent_uni_streams(256u32.into());
    // 拥塞控制：显式 cc 或设置了带宽时用 BBR 近似（Brutal 未实现）。
    let use_bbr = cfg.cc.eq_ignore_ascii_case("bbr")
        || (cfg.cc.is_empty() && (cfg.up_bps > 0 || cfg.down_bps > 0));
    if use_bbr {
        transport.congestion_controller_factory(Arc::new(
            quinn::congestion::BbrConfig::default(),
        ));
    }
    client.transport_config(Arc::new(transport));
    Ok(client)
}

#[derive(Debug)]
struct SkipVerifier;
impl rustls::client::danger::ServerCertVerifier for SkipVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        Ok(rustls::client::danger::ServerCertVerified::assertion())
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

#[derive(Debug)]
struct PinVerifier {
    pin: [u8; 32],
}
impl rustls::client::danger::ServerCertVerifier for PinVerifier {
    fn verify_server_cert(
        &self,
        end_entity: &rustls::pki_types::CertificateDer<'_>,
        _intermediates: &[rustls::pki_types::CertificateDer<'_>],
        _server_name: &rustls::pki_types::ServerName<'_>,
        _ocsp: &[u8],
        _now: rustls::pki_types::UnixTime,
    ) -> Result<rustls::client::danger::ServerCertVerified, rustls::Error> {
        use sha2::Digest;
        let hash = sha2::Sha256::digest(end_entity.as_ref());
        if hash.as_slice() == self.pin.as_slice() {
            Ok(rustls::client::danger::ServerCertVerified::assertion())
        } else {
            Err(rustls::Error::General(
                "pinSHA256 与服务端证书不符".into(),
            ))
        }
    }
    fn verify_tls12_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls12_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn verify_tls13_signature(
        &self,
        message: &[u8],
        cert: &rustls::pki_types::CertificateDer<'_>,
        dss: &rustls::DigitallySignedStruct,
    ) -> Result<rustls::client::danger::HandshakeSignatureValid, rustls::Error> {
        rustls::crypto::verify_tls13_signature(
            message,
            cert,
            dss,
            &rustls::crypto::ring::default_provider().signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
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
    let mut buf = vec![0u8; 32 * 1024];
    let mut write_open = true;
    let mut was_full = false;
    loop {
        tokio::select! {
            cmd = rx.recv(), if write_open => {
                match cmd {
                    Some(StreamCmd::Data(data)) => {
                        if send_stream.write_all(&data).await.is_err() {
                            break;
                        }
                        if was_full && rx.len() < SEND_QUEUE_CHUNKS / 2 {
                            was_full = false;
                            (inner.sink)(conn_id, Event::Writable);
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
            read = recv_stream.read(&mut buf) => {
                match read {
                    Ok(Some(n)) if n > 0 => {
                        (inner.sink)(conn_id, Event::Data(buf[..n].to_vec()));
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
        ProtocolKind::Snell
        | ProtocolKind::Wireguard
        | ProtocolKind::Tailscale
        | ProtocolKind::Trusttunnel
        | ProtocolKind::Vless => {
            unreachable!("snell/wireguard/tailscale/trusttunnel 不走 QUIC 流")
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
    let mut out = Vec::with_capacity(16 + payload.len());
    out.push(0x05);
    out.push(0x02);
    out.extend_from_slice(&assoc_id.to_be_bytes());
    out.extend_from_slice(&packet_id.to_be_bytes());
    out.push(frag_total);
    out.push(frag_id);
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    match addr {
        Some((host, port)) => out.extend_from_slice(&tuic_encode_address(host, port)?),
        None => out.push(0xFF),
    }
    out.extend_from_slice(payload);
    Ok(out)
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

// MARK: - UDP 发送 / 分片 / 重组 / 分派

async fn send_udp_datagram(
    state: &Arc<ConnState>,
    cfg: &NodeConfig,
    session_id: u32,
    target_host: &str,
    target_port: u16,
    payload: &[u8],
) -> Result<(), String> {
    let max = state.conn.max_datagram_size().unwrap_or(1200);
    match cfg.protocol {
        ProtocolKind::Hysteria2 => {
            let addr = format_host_port(target_host, target_port);
            let overhead = 8 + 2 + addr.len();
            if payload.len() + overhead <= max {
                let msg = hy2_udp_message(session_id, 0, 0, 1, &addr, payload);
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
                let packet_id = (crate::random_u32() & 0xFFFF) as u16;
                for (i, chunk) in chunks.iter().enumerate() {
                    let msg = hy2_udp_message(
                        session_id,
                        packet_id,
                        i as u8,
                        chunks.len() as u8,
                        &addr,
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
            let overhead = 10 + 1 + 1 + target_host.len() + 2;
            let use_stream = cfg.udp_relay_mode.eq_ignore_ascii_case("quic");
            if use_stream || payload.len() + overhead <= max {
                let msg = tuic_packet(
                    assoc_id,
                    0,
                    1,
                    0,
                    Some((target_host, target_port)),
                    payload,
                )?;
                send_tuic_packet(state, cfg, msg).await
            } else {
                let chunk_size = max.saturating_sub(overhead).max(1);
                let chunks: Vec<&[u8]> = payload.chunks(chunk_size).collect();
                if chunks.len() > 255 {
                    return Err("UDP 数据报过大，无法分片".into());
                }
                let packet_id = (crate::random_u32() & 0xFFFF) as u16;
                for (i, chunk) in chunks.iter().enumerate() {
                    let addr = if i == 0 {
                        Some((target_host, target_port))
                    } else {
                        None
                    };
                    let msg = tuic_packet(
                        assoc_id,
                        packet_id,
                        chunks.len() as u8,
                        i as u8,
                        addr,
                        chunk,
                    )?;
                    send_tuic_packet(state, cfg, msg).await?;
                }
                Ok(())
            }
        }
        ProtocolKind::Snell
        | ProtocolKind::Wireguard
        | ProtocolKind::Tailscale
        | ProtocolKind::Trusttunnel
        | ProtocolKind::Vless => {
            unreachable!("snell/wireguard/tailscale/trusttunnel 不走 QUIC datagram")
        }
    }
}

/// UDP 分片重组（Hy2/TUIC 共用）：key=(session, packet)。
#[derive(Default)]
struct Reassembly {
    pending: HashMap<(u32, u16), FragState>,
}

struct FragState {
    total: u8,
    parts: HashMap<u8, Vec<u8>>,
    created: Instant,
}

impl Reassembly {
    /// 喂入一片；齐了返回完整 payload。frag_count<=1 直接返回。
    fn feed(
        &mut self,
        session: u32,
        packet: u16,
        frag_id: u8,
        frag_count: u8,
        payload: Vec<u8>,
    ) -> Option<Vec<u8>> {
        if frag_count <= 1 {
            return Some(payload);
        }
        // 顺带清理过期分片（>10 秒），防内存堆积。
        self.pending
            .retain(|_, s| s.created.elapsed() < Duration::from_secs(10));
        if self.pending.len() > 1024 {
            return None;
        }
        let entry = self
            .pending
            .entry((session, packet))
            .or_insert_with(|| FragState {
                total: frag_count,
                parts: HashMap::new(),
                created: Instant::now(),
            });
        if entry.total != frag_count || frag_id >= frag_count {
            return None;
        }
        entry.parts.insert(frag_id, payload);
        if entry.parts.len() == frag_count as usize {
            let state = self.pending.remove(&(session, packet)).unwrap();
            let mut out = Vec::new();
            for i in 0..frag_count {
                out.extend_from_slice(state.parts.get(&i)?);
            }
            Some(out)
        } else {
            None
        }
    }
}

fn dispatch_udp(
    inner: &Arc<ManagerInner>,
    state: &Arc<ConnState>,
    protocol: ProtocolKind,
    data: &[u8],
) {
    let (session_id, payload) = match protocol {
        ProtocolKind::Hysteria2 => {
            let Some(msg) = parse_hy2_udp_message(data) else {
                return;
            };
            let payload = state.reassembly.lock().unwrap().feed(
                msg.session_id,
                msg.packet_id,
                msg.frag_id,
                msg.frag_count,
                msg.payload,
            );
            (msg.session_id, payload)
        }
        ProtocolKind::Tuic => {
            let Some(pkt) = parse_tuic_packet(data) else {
                return;
            };
            let payload = state.reassembly.lock().unwrap().feed(
                pkt.assoc_id as u32,
                pkt.packet_id,
                pkt.frag_id,
                pkt.frag_total,
                pkt.payload,
            );
            (pkt.assoc_id as u32, payload)
        }
        ProtocolKind::Snell
        | ProtocolKind::Wireguard
        | ProtocolKind::Tailscale
        | ProtocolKind::Trusttunnel
        | ProtocolKind::Vless => return,
    };
    if let Some(payload) = payload {
        if let Some(conn_id) = state.udp_routes.lock().unwrap().get(&session_id) {
            (inner.sink)(*conn_id, Event::UdpData(payload));
        }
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
