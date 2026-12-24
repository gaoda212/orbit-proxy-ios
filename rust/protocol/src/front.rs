//! underlying-proxy 前置的共享引擎面（WireGuard /
//! Tailscale 作前置）：与 WARP 前置（warp.rs 链式节）
//! 同模型——同配置共享一条引擎（WG 会话/TS 控制面+
//! netmap），TCP 经引擎内层栈建连、UDP 经引擎内层
//! UDP 会话中继，不逐连接重建引擎（耗电/内存）。
//! 与 Manager 的主节点引擎相互独立：同一节点同时作
//! 主节点与前置时有两套引擎（各自空闲回收），换取
//! 事件路由互不耦合（同 WARP 前置取舍）。
//!
//! 内存有界（隧道扩展约 50MB）：注册表引擎数上限、
//! 每连接事件队列/写窗口、UDP 目的会话数与队列均
//! 封顶；慢消费者积压超限明确失败，不无界堆积、
//! 不静默截断。失败原因带「前置 <协议>」前缀，
//! Swift 侧据此判定上一跳失败并换组内下一成员重试。
//!
//! 边界：Tailscale 前置的交互登录 AuthURL（引擎
//! Notice 事件）无 Swift 出口，此处不转发——前置
//! 需 auth-key 或已授权身份，冷启动未授权时建连
//! 超时报错（引擎保留在注册表，授权后重试可通）。
//! WireGuard 前置拒绝 listen-port 服务端模式（无
//! 主动握手面）；其自身 underlying 由 WG 引擎的
//! UDP 中继面承接（chain::open_udp_relay_socket）。

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::{Duration, Instant};

use bytes::Bytes;
use tokio::sync::mpsc;

use crate::config::{NodeConfig, ProtocolKind};
use crate::quic_client::{Event, EventSink, SocketFactory};
use crate::tls_client::IO_TIMEOUT;

/// 共享引擎上限（不同配置数，WG/TS 合计）：超限
/// 明确报错，不无界新建引擎。空闲引擎在下次取用
/// 时顺带回收（无常驻定时器）。
const MAX_FRONT_ENGINES: usize = 4;
const FRONT_ENGINE_IDLE: Duration = Duration::from_secs(180);
/// 每条链式 TCP 连接的事件队列（块数）：单块至多
/// 32KiB（WgStack poll 上限），最坏驻留约 2MiB/连接，
/// 正常泵持续消费远低于此；超限判慢消费者失败。
const FRONT_EVENT_QUEUE: usize = 16;
/// UDP 中继回程队列（数据报数）：满时丢弃（UDP 语义）。
pub(crate) const FRONT_UDP_QUEUE: usize = 128;
/// 单个 UDP 中继 socket 的目的地址会话上限（QUIC
/// port-hopping 换端口会产生新目的）：超限淘汰最久
/// 未用会话。
pub(crate) const MAX_FRONT_UDP_DESTS: usize = 16;
/// 中继单数据报上限：QUIC/WG 主节点数据报受路径
/// MTU 约束（约 1.5KiB），16KiB 已留足余量；超限
/// 丢弃/报错，防单包撑爆有界队列的驻留内存。
pub(crate) const MAX_RELAY_DATAGRAM: usize = 16 * 1024;
/// 链式 TCP 写窗口：未被 Writable 确认的在途字节
/// 上限。WgStack pending_send 上限 512KiB 且超限
/// abort 连接，此处取其一半并等待 Writable，把背压
/// 传回上层泵，不让上层把数据无界灌进栈。
const FRONT_WRITE_WINDOW: usize = 128 * 1024;
const FRONT_WRITE_CHUNK: usize = 16 * 1024;
/// 引擎命令通道容量（与 Manager 引擎通道同口径）。
const FRONT_CMD_QUEUE: usize = 256;

/// 配置指纹键：完整配置（含嵌套 underlying 与全部
/// 字段）SHA-256。私钥/密码只进哈希，键本身不含
/// 明文、不进日志；任一实质差异都不串用引擎/会话。
/// 把 fmt 输出直接喂进 SHA-256 的 Write 适配器：配置
/// Debug 表示约 4.3KB（含嵌套 underlying 约 8.6KB），
/// 此前先 format! 成整串再哈希、hex 再逐字节 format!
/// （32 次小分配），每次链式建连/池取用都付一遍
/// （本地基准约 19.8us/op）。流式写入后零中间串，
/// 摘要字节与旧实现逐字节一致、键值不变。
pub(crate) struct DigestWriter(pub sha2::Sha256);

impl std::fmt::Write for DigestWriter {
    fn write_str(&mut self, text: &str) -> std::fmt::Result {
        use sha2::Digest as _;
        self.0.update(text.as_bytes());
        Ok(())
    }
}

/// 小写 hex 编码（查表逐字节 push，免逐字节 format!）。
pub(crate) fn hex_encode(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut out = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        out.push(HEX[(byte >> 4) as usize] as char);
        out.push(HEX[(byte & 0x0f) as usize] as char);
    }
    out
}

#[doc(hidden)]
pub fn config_key(cfg: &NodeConfig) -> String {
    use sha2::Digest as _;
    use std::fmt::Write as _;
    let mut writer =
        DigestWriter(sha2::Sha256::new());
    // Debug 格式化写入哈希器不会失败（write_str 恒 Ok）。
    let _ = write!(writer, "{cfg:?}");
    hex_encode(&writer.0.finalize())
}

/// underlying 链长（迭代计数，封顶返回）：配置树
/// 本身有限，但程序化构造可绕过 validate 的深度
/// 上限，建连/中继入口以此防深递归撑爆栈。
pub(crate) fn underlying_chain_len(cfg: &NodeConfig) -> usize {
    let mut len = 0usize;
    let mut current = cfg;
    while let Some(next) = &current.underlying {
        len += 1;
        if len > 8 {
            return len;
        }
        current = next;
    }
    len
}

/// 前置深度校验：depth 为本前置在链中的位置
/// （dial_tcp_depth 口径，首个前置为 1；UDP 中继
/// 入口无上层位置时传 1），加上其自身嵌套
/// underlying 链长不得超过上限 4（与 config
/// validate_depth 同口径）。
pub(crate) fn check_front_depth(
    via: &NodeConfig,
    depth: usize,
) -> Result<(), String> {
    if depth > 4 || depth + underlying_chain_len(via) > 4 {
        return Err(
            "underlying-proxy 链过深/成环（深度上限 4）".into(),
        );
    }
    Ok(())
}

/// 测试注入的内存 UDP socket 工厂（hy2/tuic/通用
/// masque 前置拨号用；生产恒为 None）。与 Manager
/// 的 set_socket_factory 同先例：doc(hidden) 公开，
/// 仅进程内调用；设置即清各前置注册表，避免旧
/// 引擎/会话（旧 hub）被复用串话。
static TEST_FACTORY: std::sync::Mutex<Option<SocketFactory>> =
    std::sync::Mutex::new(None);

#[doc(hidden)]
pub fn set_test_factory(factory: Option<SocketFactory>) {
    *TEST_FACTORY.lock().unwrap() = factory;
    front_engines().lock().unwrap().clear();
    crate::quic_client::clear_front_registry();
    crate::masque::clear_front_registry();
}

pub(crate) fn test_factory() -> Option<SocketFactory> {
    TEST_FACTORY.lock().unwrap().clone()
}

/// 引擎命令统一面（WG WgCmd / TS TsCmd 的交集）：
/// 翻译任务逐引擎一个，通道有界。
enum FrontCmd {
    ConnectTcp {
        conn_id: u64,
        target_host: String,
        target_port: u16,
    },
    OpenUdp {
        conn_id: u64,
        target_host: String,
        target_port: u16,
    },
    TcpData {
        conn_id: u64,
        data: Vec<u8>,
    },
    TcpCloseWrite {
        conn_id: u64,
    },
    TcpCancel {
        conn_id: u64,
    },
    UdpData {
        conn_id: u64,
        data: Vec<u8>,
    },
    UdpCancel {
        conn_id: u64,
    },
}

struct FrontWriteState {
    inflight: std::sync::atomic::AtomicUsize,
    notify: tokio::sync::Notify,
}

type UdpSessions =
    Arc<std::sync::Mutex<HashMap<SocketAddr, (u64, Instant)>>>;

struct FrontRoute {
    /// TCP 事件交付（UDP 路由为 None）。
    tcp_tx: Option<mpsc::Sender<Event>>,
    /// UDP 回程交付（目的地址, 载荷）。
    udp_tx: Option<mpsc::Sender<(SocketAddr, Bytes)>>,
    udp_dest: Option<SocketAddr>,
    /// UDP 会话表（socket 共享）：Error/Closed 时摘除
    /// 本会话，使下次发送重建而非粘住死会话。
    udp_sessions: Option<UdpSessions>,
    /// UDP 建立结果（仅首个目的等待，其余为 None）。
    udp_status: Option<
        Arc<
            std::sync::Mutex<
                Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
            >,
        >,
    >,
    overflow: Arc<std::sync::atomic::AtomicBool>,
    write_state: Option<Arc<FrontWriteState>>,
}

impl Clone for FrontRoute {
    fn clone(&self) -> Self {
        Self {
            tcp_tx: self.tcp_tx.clone(),
            udp_tx: self.udp_tx.clone(),
            udp_dest: self.udp_dest,
            udp_sessions: self.udp_sessions.clone(),
            udp_status: self.udp_status.clone(),
            overflow: self.overflow.clone(),
            write_state: self.write_state.clone(),
        }
    }
}

struct EngineFront {
    label: &'static str,
    tx: mpsc::Sender<FrontCmd>,
    routes: Arc<std::sync::Mutex<HashMap<u64, FrontRoute>>>,
    next_id: std::sync::atomic::AtomicU64,
    last_used: std::sync::Mutex<Instant>,
}

impl EngineFront {
    fn alloc_id(&self) -> u64 {
        // 高位命名空间与 Manager/Swift conn_id 区分
        // （本引擎内独立路由，仅为日志可辨）。
        0x4652_4f4e_0000_0000
            | self
                .next_id
                .fetch_add(1, std::sync::atomic::Ordering::SeqCst)
    }
    fn touch(&self) {
        *self.last_used.lock().unwrap() = Instant::now();
    }
}

fn front_engines(
) -> &'static std::sync::Mutex<HashMap<String, Arc<EngineFront>>> {
    static ENGINES: std::sync::OnceLock<
        std::sync::Mutex<HashMap<String, Arc<EngineFront>>>,
    > = std::sync::OnceLock::new();
    ENGINES.get_or_init(|| std::sync::Mutex::new(HashMap::new()))
}

fn front_label(protocol: ProtocolKind) -> Option<&'static str> {
    match protocol {
        ProtocolKind::Wireguard => Some("WireGuard"),
        ProtocolKind::Tailscale => Some("Tailscale"),
        _ => None,
    }
}

/// 取或建共享引擎。cfg 须为 WireGuard/Tailscale。
fn engine_front(cfg: &NodeConfig) -> Result<Arc<EngineFront>, String> {
    let label = front_label(cfg.protocol).ok_or_else(|| {
        format!(
            "underlying-proxy 前置 {:?} 不是引擎型前置",
            cfg.protocol
        )
    })?;
    if cfg.protocol == ProtocolKind::Wireguard
        && cfg.wg_listen_port != 0
    {
        return Err(
            "underlying-proxy 前置 WireGuard 为 listen-port 服务端模式，不能作前置（请去掉 listen-port 或改用客户端节点）"
                .into(),
        );
    }
    if cfg.protocol == ProtocolKind::Tailscale
        && cfg.underlying.is_some()
    {
        // 与 config validate 同口径：TS 自身 underlying
        // （控制面/DERP 经前置）未实现，不静默直连。
        return Err(
            "underlying-proxy 前置 Tailscale 自身带 underlying-proxy 链式未实现（控制面/DERP 只能直连）"
                .into(),
        );
    }
    let key = format!("{label}:{}", config_key(cfg));
    let mut engines = front_engines().lock().unwrap();
    // 顺带回收：引擎任务已退出或空闲且无路由的条目
    // （drop 命令通道使引擎任务结束，不常驻唤醒）。
    engines.retain(|_, engine| {
        !engine.tx.is_closed()
            && !(engine.routes.lock().unwrap().is_empty()
                && engine.last_used.lock().unwrap().elapsed()
                    > FRONT_ENGINE_IDLE)
    });
    if let Some(engine) = engines.get(&key) {
        engine.touch();
        return Ok(engine.clone());
    }
    if engines.len() >= MAX_FRONT_ENGINES {
        return Err(format!(
            "underlying-proxy 前置 {label} 引擎数达上限 {MAX_FRONT_ENGINES}（不同前置配置过多）"
        ));
    }
    let routes: Arc<std::sync::Mutex<HashMap<u64, FrontRoute>>> =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let sink_routes = routes.clone();
    let sink: EventSink = Arc::new(move |conn_id, event| {
        if conn_id == 0 {
            // 引擎级事件（TS AuthURL Notice/丢包计数）：
            // 前置路径无日志/UI 出口，连接级失败另行
            // 上报，此处忽略（见文件头边界）。
            return;
        }
        let route = {
            let guard = sink_routes.lock().unwrap();
            guard.get(&conn_id).cloned()
        };
        let Some(route) = route else { return };
        let terminal =
            matches!(event, Event::Closed | Event::Error(_));
        match event {
            Event::Writable => {
                if let Some(state) = &route.write_state {
                    state
                        .inflight
                        .store(0, std::sync::atomic::Ordering::SeqCst);
                    state.notify.notify_waiters();
                }
            }
            Event::UdpData(data) => {
                if let (Some(tx), Some(dest)) =
                    (&route.udp_tx, route.udp_dest)
                {
                    // UDP 语义：回程队列满丢弃单包。
                    let _ = tx.try_send((dest, data));
                }
            }
            Event::Connected if route.udp_tx.is_some() => {
                if let Some(status) = &route.udp_status {
                    if let Some(tx) = status.lock().unwrap().take() {
                        let _ = tx.send(Ok(()));
                    }
                }
            }
            Event::Error(reason) if route.udp_tx.is_some() => {
                if let Some(status) = &route.udp_status {
                    if let Some(tx) = status.lock().unwrap().take() {
                        let _ = tx.send(Err(reason));
                    }
                }
            }
            event => {
                if let Some(tx) = &route.tcp_tx {
                    if tx.try_send(event).is_err() {
                        // 慢消费者积压超限：标记溢出并摘
                        // 路由，读半部排空后以明确错误
                        // 结束（不静默截断冒充 EOF）。
                        route.overflow.store(
                            true,
                            std::sync::atomic::Ordering::SeqCst,
                        );
                        sink_routes.lock().unwrap().remove(&conn_id);
                        return;
                    }
                }
            }
        }
        if terminal {
            sink_routes.lock().unwrap().remove(&conn_id);
            if let (Some(sessions), Some(dest)) =
                (&route.udp_sessions, route.udp_dest)
            {
                let mut sessions = sessions.lock().unwrap();
                if sessions
                    .get(&dest)
                    .is_some_and(|(id, _)| *id == conn_id)
                {
                    sessions.remove(&dest);
                }
            }
        }
    });
    let (tx, rx) = mpsc::channel::<FrontCmd>(FRONT_CMD_QUEUE);
    spawn_engine(cfg.clone(), sink, rx).map_err(|e| {
        format!("underlying-proxy 前置 {label} 配置无效：{e}")
    })?;
    let shared = Arc::new(EngineFront {
        label,
        tx,
        routes,
        next_id: std::sync::atomic::AtomicU64::new(1),
        last_used: std::sync::Mutex::new(Instant::now()),
    });
    engines.insert(key, shared.clone());
    Ok(shared)
}

/// 启动引擎 + 命令翻译任务（FrontCmd -> WgCmd/TsCmd）。
fn spawn_engine(
    cfg: NodeConfig,
    sink: EventSink,
    mut rx: mpsc::Receiver<FrontCmd>,
) -> Result<(), String> {
    match cfg.protocol {
        ProtocolKind::Wireguard => {
            let engine =
                crate::wireguard::WgEngine::new(cfg, sink)?;
            let (cmd_tx, cmd_rx) =
                mpsc::channel::<crate::wireguard::WgCmd>(
                    FRONT_CMD_QUEUE,
                );
            tokio::spawn(engine.run(cmd_rx));
            tokio::spawn(async move {
                use crate::wireguard::WgCmd;
                while let Some(cmd) = rx.recv().await {
                    let cmd = match cmd {
                        FrontCmd::ConnectTcp {
                            conn_id,
                            target_host,
                            target_port,
                        } => WgCmd::ConnectTcp {
                            conn_id,
                            target_host,
                            target_port,
                        },
                        FrontCmd::OpenUdp {
                            conn_id,
                            target_host,
                            target_port,
                        } => WgCmd::OpenUdp {
                            conn_id,
                            target_host,
                            target_port,
                        },
                        FrontCmd::TcpData { conn_id, data } => {
                            WgCmd::TcpData { conn_id, data }
                        }
                        FrontCmd::TcpCloseWrite { conn_id } => {
                            WgCmd::TcpCloseWrite { conn_id }
                        }
                        FrontCmd::TcpCancel { conn_id } => {
                            WgCmd::TcpCancel { conn_id }
                        }
                        FrontCmd::UdpData { conn_id, data } => {
                            WgCmd::UdpData { conn_id, data }
                        }
                        FrontCmd::UdpCancel { conn_id } => {
                            WgCmd::UdpCancel { conn_id }
                        }
                    };
                    if cmd_tx.send(cmd).await.is_err() {
                        break;
                    }
                }
            });
            Ok(())
        }
        ProtocolKind::Tailscale => {
            // Ponte DEVICE: 选择器随前置配置生效
            // （每连接强制 peer，同主节点语义）。
            let via_device = {
                let value = cfg.ponte_device.trim();
                if value.is_empty() {
                    None
                } else {
                    Some(value.to_string())
                }
            };
            let engine =
                crate::tailscale::TsEngine::new(cfg, sink)?;
            let (cmd_tx, cmd_rx) =
                mpsc::channel::<crate::tailscale::TsCmd>(
                    FRONT_CMD_QUEUE,
                );
            tokio::spawn(engine.run(cmd_rx));
            tokio::spawn(async move {
                use crate::tailscale::TsCmd;
                while let Some(cmd) = rx.recv().await {
                    let cmd = match cmd {
                        FrontCmd::ConnectTcp {
                            conn_id,
                            target_host,
                            target_port,
                        } => TsCmd::ConnectTcp {
                            conn_id,
                            target_host,
                            target_port,
                            via_device: via_device.clone(),
                        },
                        FrontCmd::OpenUdp {
                            conn_id,
                            target_host,
                            target_port,
                        } => TsCmd::OpenUdp {
                            conn_id,
                            target_host,
                            target_port,
                            via_device: via_device.clone(),
                        },
                        FrontCmd::TcpData { conn_id, data } => {
                            TsCmd::TcpData { conn_id, data }
                        }
                        FrontCmd::TcpCloseWrite { conn_id } => {
                            TsCmd::TcpCloseWrite { conn_id }
                        }
                        FrontCmd::TcpCancel { conn_id } => {
                            TsCmd::TcpCancel { conn_id }
                        }
                        FrontCmd::UdpData { conn_id, data } => {
                            TsCmd::UdpData { conn_id, data }
                        }
                        FrontCmd::UdpCancel { conn_id } => {
                            TsCmd::UdpCancel { conn_id }
                        }
                    };
                    if cmd_tx.send(cmd).await.is_err() {
                        break;
                    }
                }
            });
            Ok(())
        }
        other => Err(format!("{other:?} 不是引擎型前置")),
    }
}

/// 链式 TCP 连接的共享状态：两半部都 drop 后摘路由
/// 并取消引擎内连接（半关闭只关写方向不走此处）。
struct FrontConnShared {
    engine: Arc<EngineFront>,
    conn_id: u64,
    write_state: Arc<FrontWriteState>,
}

impl Drop for FrontConnShared {
    fn drop(&mut self) {
        self.engine.routes.lock().unwrap().remove(&self.conn_id);
        let _ = self.engine.tx.try_send(FrontCmd::TcpCancel {
            conn_id: self.conn_id,
        });
        self.engine.touch();
    }
}

struct FrontReadHalf {
    label: &'static str,
    rx: mpsc::Receiver<Event>,
    initial: VecDeque<Bytes>,
    overflow: Arc<std::sync::atomic::AtomicBool>,
    finished: bool,
    _shared: Arc<FrontConnShared>,
}

impl crate::chain::ChunkReadHalf for FrontReadHalf {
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
            if self.finished {
                return Ok(None);
            }
            loop {
                match self.rx.recv().await {
                    Some(Event::Data(data)) => {
                        if !data.is_empty() {
                            return Ok(Some(data));
                        }
                    }
                    Some(Event::Closed) => {
                        self.finished = true;
                        return Ok(None);
                    }
                    Some(Event::Error(reason)) => {
                        self.finished = true;
                        return Err(format!(
                            "underlying-proxy 前置 {} 连接失败：{reason}",
                            self.label
                        ));
                    }
                    Some(_) => continue,
                    None => {
                        self.finished = true;
                        if self
                            .overflow
                            .load(std::sync::atomic::Ordering::SeqCst)
                        {
                            return Err(format!(
                                "underlying-proxy 前置 {} 接收队列满（上层消费过慢），连接已终止",
                                self.label
                            ));
                        }
                        return Ok(None);
                    }
                }
            }
        })
    }
}

struct FrontWriteHalf {
    label: &'static str,
    shared: Arc<FrontConnShared>,
    closed: bool,
}

impl crate::chain::ChunkWriteHalf for FrontWriteHalf {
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
            for chunk in data.chunks(FRONT_WRITE_CHUNK) {
                // 写窗口背压：等 Writable 清零在途计数。
                // 先登记 notified 再复查，避免错过唤醒。
                loop {
                    let inflight = self
                        .shared
                        .write_state
                        .inflight
                        .load(std::sync::atomic::Ordering::SeqCst);
                    if inflight < FRONT_WRITE_WINDOW {
                        break;
                    }
                    let notified =
                        self.shared.write_state.notify.notified();
                    tokio::pin!(notified);
                    let _ = notified.as_mut().enable();
                    if self
                        .shared
                        .write_state
                        .inflight
                        .load(std::sync::atomic::Ordering::SeqCst)
                        < FRONT_WRITE_WINDOW
                    {
                        break;
                    }
                    tokio::time::timeout(IO_TIMEOUT, notified)
                        .await
                        .map_err(|_| {
                            format!(
                                "underlying-proxy 前置 {} 发送超时（对端窗口长期关闭或隧道中断）",
                                self.label
                            )
                        })?;
                }
                self.shared
                    .write_state
                    .inflight
                    .fetch_add(
                        chunk.len(),
                        std::sync::atomic::Ordering::SeqCst,
                    );
                self.shared
                    .engine
                    .tx
                    .send(FrontCmd::TcpData {
                        conn_id: self.shared.conn_id,
                        data: chunk.to_vec(),
                    })
                    .await
                    .map_err(|_| {
                        format!(
                            "underlying-proxy 前置 {} 引擎已退出",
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
                let _ = self
                    .shared
                    .engine
                    .tx
                    .send(FrontCmd::TcpCloseWrite {
                        conn_id: self.shared.conn_id,
                    })
                    .await;
            }
        })
    }
}

/// 经 WG/TS 前置建 TCP 连接到 target（underlying-
/// proxy 链式落地）。失败原因带「前置 <协议>」，
/// Swift 侧据此换组内下一成员重试。等内层 TCP
/// Established 才返回（隧道拨号全程同步上报）。
pub(crate) async fn connect_tcp_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<crate::chain::BoxStream, String> {
    let engine = engine_front(cfg)?;
    let label = engine.label;
    let conn_id = engine.alloc_id();
    let (tx, mut rx) = mpsc::channel::<Event>(FRONT_EVENT_QUEUE);
    let overflow = Arc::new(std::sync::atomic::AtomicBool::new(false));
    let write_state = Arc::new(FrontWriteState {
        inflight: std::sync::atomic::AtomicUsize::new(0),
        notify: tokio::sync::Notify::new(),
    });
    engine.routes.lock().unwrap().insert(
        conn_id,
        FrontRoute {
            tcp_tx: Some(tx),
            udp_tx: None,
            udp_dest: None,
            udp_sessions: None,
            udp_status: None,
            overflow: overflow.clone(),
            write_state: Some(write_state.clone()),
        },
    );
    let shared = Arc::new(FrontConnShared {
        engine: engine.clone(),
        conn_id,
        write_state,
    });
    let cleanup = |shared: &Arc<FrontConnShared>| {
        shared.engine.routes.lock().unwrap().remove(&conn_id);
        let _ = shared
            .engine
            .tx
            .try_send(FrontCmd::TcpCancel { conn_id });
    };
    if engine
        .tx
        .send(FrontCmd::ConnectTcp {
            conn_id,
            target_host: target_host.to_string(),
            target_port,
        })
        .await
        .is_err()
    {
        cleanup(&shared);
        return Err(format!(
            "underlying-proxy 前置 {label} 引擎已退出"
        ));
    }
    let mut initial: VecDeque<Bytes> = VecDeque::new();
    let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
    loop {
        match tokio::time::timeout_at(deadline, rx.recv()).await {
            Ok(Some(Event::Connected)) => break,
            Ok(Some(Event::Data(data))) => initial.push_back(data),
            Ok(Some(Event::Error(reason))) => {
                cleanup(&shared);
                return Err(format!(
                    "underlying-proxy 前置 {label} 建连失败：{reason}"
                ));
            }
            Ok(Some(Event::Closed)) | Ok(None) => {
                cleanup(&shared);
                return Err(format!(
                    "underlying-proxy 前置 {label} 建连前连接关闭"
                ));
            }
            Ok(Some(_)) => continue,
            Err(_) => {
                cleanup(&shared);
                return Err(format!(
                    "underlying-proxy 前置 {label} 建连超时（检查前置节点与目标可达性）"
                ));
            }
        }
    }
    engine.touch();
    let read_half = FrontReadHalf {
        label,
        rx,
        initial,
        overflow,
        finished: false,
        _shared: shared.clone(),
    };
    let write_half = FrontWriteHalf {
        label,
        shared,
        closed: false,
    };
    Ok(Box::pin(crate::chain::StreamAdapter::new(
        read_half, write_half,
    )))
}

/// 为目的地址取或建 UDP 会话（登记路由 + OpenUdp）。
/// 返回 conn_id；status 仅首个目的传入。
fn udp_session_for(
    engine: &Arc<EngineFront>,
    sessions: &UdpSessions,
    inbound_tx: &mpsc::Sender<(SocketAddr, Bytes)>,
    dest: SocketAddr,
    status: Option<
        Arc<
            std::sync::Mutex<
                Option<tokio::sync::oneshot::Sender<Result<(), String>>>,
            >,
        >,
    >,
) -> Result<u64, String> {
    let mut sessions_guard = sessions.lock().unwrap();
    if let Some((conn_id, last_used)) = sessions_guard.get_mut(&dest) {
        *last_used = Instant::now();
        return Ok(*conn_id);
    }
    if sessions_guard.len() >= MAX_FRONT_UDP_DESTS {
        // 淘汰最久未用目的会话（port-hopping 旧端口）。
        if let Some((old_dest, (old_id, _))) = sessions_guard
            .iter()
            .min_by_key(|(_, (_, at))| *at)
            .map(|(dest, value)| (*dest, *value))
        {
            sessions_guard.remove(&old_dest);
            engine.routes.lock().unwrap().remove(&old_id);
            let _ = engine
                .tx
                .try_send(FrontCmd::UdpCancel { conn_id: old_id });
        }
    }
    let conn_id = engine.alloc_id();
    engine.routes.lock().unwrap().insert(
        conn_id,
        FrontRoute {
            tcp_tx: None,
            udp_tx: Some(inbound_tx.clone()),
            udp_dest: Some(dest),
            udp_sessions: Some(sessions.clone()),
            udp_status: status,
            overflow: Arc::new(
                std::sync::atomic::AtomicBool::new(false),
            ),
            write_state: None,
        },
    );
    if engine
        .tx
        .try_send(FrontCmd::OpenUdp {
            conn_id,
            target_host: dest.ip().to_string(),
            target_port: dest.port(),
        })
        .is_err()
    {
        engine.routes.lock().unwrap().remove(&conn_id);
        return Err(format!(
            "underlying-proxy 前置 {} 引擎已退出",
            engine.label
        ));
    }
    sessions_guard.insert(dest, (conn_id, Instant::now()));
    engine.touch();
    Ok(conn_id)
}

/// 经 WG/TS 前置打开 UDP 中继 socket（QUIC/WG 主
/// 节点数据报）。首个目的会话等隧道建立结果同步
/// 上报失败，后续新目的（port-hopping）异步建立。
pub(crate) async fn open_udp_relay_socket(
    cfg: &NodeConfig,
    target: SocketAddr,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, String> {
    let engine = engine_front(cfg)?;
    let label = engine.label;
    let (socket, mut out_rx, inbound_tx) =
        crate::chain::relay_socket_pair(target);
    let sessions: UdpSessions =
        Arc::new(std::sync::Mutex::new(HashMap::new()));
    let (status_tx, status_rx) =
        tokio::sync::oneshot::channel::<Result<(), String>>();
    let status = Arc::new(std::sync::Mutex::new(Some(status_tx)));
    udp_session_for(
        &engine,
        &sessions,
        &inbound_tx,
        target,
        Some(status),
    )
    .map_err(|e| {
        format!("underlying-proxy 前置 {label} UDP 中继失败：{e}")
    })?;
    match tokio::time::timeout(IO_TIMEOUT, status_rx).await {
        Ok(Ok(Ok(()))) => {}
        Ok(Ok(Err(reason))) => {
            return Err(format!(
                "underlying-proxy 前置 {label} UDP 中继建立失败：{reason}"
            ));
        }
        Ok(Err(_)) => {
            return Err(format!(
                "underlying-proxy 前置 {label} UDP 中继建立失败：引擎已退出"
            ));
        }
        Err(_) => {
            return Err(format!(
                "underlying-proxy 前置 {label} UDP 中继建立超时（检查前置节点）"
            ));
        }
    }
    // 发送泵：socket drop 后 out_rx 关闭，泵取消全部
    // 会话并摘路由后退出。单包失败只丢该包（UDP）。
    let pump_engine = engine.clone();
    let pump_sessions = sessions.clone();
    tokio::spawn(async move {
        while let Some((dest, data)) = out_rx.recv().await {
            if data.len() > MAX_RELAY_DATAGRAM {
                continue;
            }
            let conn_id = match udp_session_for(
                &pump_engine,
                &pump_sessions,
                &inbound_tx,
                dest,
                None,
            ) {
                Ok(id) => id,
                Err(_) => continue,
            };
            // 命令通道满丢弃单包，不阻塞泵（背压已在
            // relay socket 出站队列处以 WouldBlock 呈现）。
            let _ = pump_engine.tx.try_send(FrontCmd::UdpData {
                conn_id,
                data,
            });
        }
        let drained: Vec<(SocketAddr, (u64, Instant))> =
            pump_sessions.lock().unwrap().drain().collect();
        for (_, (conn_id, _)) in drained {
            pump_engine.routes.lock().unwrap().remove(&conn_id);
            let _ = pump_engine
                .tx
                .try_send(FrontCmd::UdpCancel { conn_id });
        }
        pump_engine.touch();
    });
    engine.touch();
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn depth_and_chain_len_bounded() {
        let mut cfg = NodeConfig::default();
        cfg.protocol = ProtocolKind::Hysteria2;
        assert_eq!(underlying_chain_len(&cfg), 0);
        assert!(check_front_depth(&cfg, 1).is_ok());
        // 嵌套 3 层：首前置 depth=1 合计 4 放行。
        let mut nested = cfg.clone();
        for _ in 0..3 {
            let mut outer = NodeConfig::default();
            outer.protocol = ProtocolKind::Hysteria2;
            outer.underlying = Some(Box::new(nested));
            nested = outer;
        }
        assert_eq!(underlying_chain_len(&nested), 3);
        assert!(check_front_depth(&nested, 1).is_ok());
        assert!(check_front_depth(&nested, 2).is_err());
        assert!(check_front_depth(&cfg, 5).is_err());
    }

    #[test]
    fn config_key_hides_secrets() {
        let mut cfg = NodeConfig::default();
        cfg.protocol = ProtocolKind::Wireguard;
        cfg.private_key = "test-private-key-material".into();
        let key = config_key(&cfg);
        assert_eq!(key.len(), 64);
        assert!(!key.contains("test-private"));
        let mut other = cfg.clone();
        other.private_key = "other-private-key-material".into();
        assert_ne!(key, config_key(&other));
        // 流式哈希键值与旧 format! 整串实现逐字节
        // 一致（共享引擎/池键不因优化而换键串话）。
        use sha2::Digest as _;
        let legacy = hex_encode(
            &sha2::Sha256::digest(format!("{cfg:?}").as_bytes()),
        );
        assert_eq!(key, legacy);
        assert_eq!(hex_encode(&[0x00, 0xab, 0xff]), "00abff");
    }
}
