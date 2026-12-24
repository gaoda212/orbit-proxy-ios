//! TrustTunnel 客户端（批次 D，Rust）。
//!
//! 依据 AdGuard 开源 TrustTunnel 协议规范 PROTOCOL.md v1.0
//! （Apache-2.0，https://github.com/TrustTunnel/TrustTunnel）
//! 自研互操作实现，未复制其代码：
//! - 传输：HTTP/2 over TLS（ALPN h2，初始流窗口 131072）优先，
//!   HTTP/3 over QUIC（ALPN h3，复用 quinn+h3 同一栈）可选；
//!   两者都是「一条会话连接、多条 CONNECT 流」模型，会话按
//!   节点配置缓存复用。
//! - TCP：每连接一条 CONNECT host:port 流，
//!   proxy-authorization: Basic base64(user:pass)，
//!   user-agent: <platform> <app>；200 后为双向字节流。
//! - UDP：单条 CONNECT _udp2 流多路复用全部数据报，帧格式
//!   见下方编解码（出站含 app name 字段，入站不含）。
//! - ICMP：CONNECT _icmp 转发已接入 UDP 会话 API
//!   （target_port=0 时 payload 为 ICMP echo 报文，见 run_udp）；
//!   TUN 路径 ICMP 包由 UDPRelay 识别后走此入口。
//! - 多 endpoint addresses 故障转移、subscription-url 拉取
//!   （JSON addresses/hostname）、anti-dpi 随机填充头、
//!   client-random-prefix/auth-key 已按线格式注入 TLS
//!   ClientHello random（H2/H3 均可，见 tls_client
//!   CraftedRandom；TLS 指纹伪装仍未实现）。
//! - 健康检查：会话建立后 CONNECT _check 探活（规范 §8），
//!   407 视为认证失败并丢弃会话。
//! - TLS 指纹伪装（Chrome mimicry）未实现：tls-profile 非
//!   boringssl/none 时 Swift 配置面明确报错。
//!
//! 已与真实 trusttunnel_endpoint 1.3.1 互通实测（H2/H3
//! TCP/UDP，见 docs/interop-testing.md）；回环假服务器
//! 测试覆盖 H2/H3 CONNECT、UDP 帧、407、_check。

use std::collections::HashMap;
use std::net::{IpAddr, Ipv4Addr, Ipv6Addr};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use bytes::{Buf, Bytes};
use tokio::sync::mpsc;

use crate::config::{parse_pin_sha256, NodeConfig};
use crate::quic_client::{Event, EventSink, StreamCmd};
use crate::tls_client::{TlsOptions, IO_TIMEOUT};

pub const UDP_AUTHORITY: &str = "_udp2";
pub const ICMP_AUTHORITY: &str = "_icmp";
pub const CHECK_AUTHORITY: &str = "_check";
const USER_AGENT: &str = "ios Orbit";
const UDP_USER_AGENT: &str = "ios _udp2";
#[allow(dead_code)] // ICMP 转发面未接入，见文件头
const ICMP_USER_AGENT: &str = "ios _icmp";
/// 规范 §3.1：HTTP/2 初始流窗口 131072（Chrome 默认）。
const H2_INITIAL_WINDOW: u32 = 131_072;
/// 会话缓存上限：同节点复用一条会话，超限 LRU 淘汰
/// （见 SessionCache::get）。H3 会话的 datagram/窗口
/// 内存估算按此数计（scripts/memory_peak_estimate.py）。
const MAX_TT_SESSIONS: usize = 8;
/// UDP 单包上限（出/入同口径）：与链式中继
/// front::MAX_RELAY_DATAGRAM 同为 16KiB。TUN MTU 与
/// QUIC 数据报都在 1.5KiB 量级，16KiB 留足余量；
/// 超限丢单包（UDP 语义），不杀会话。此前出站
/// payload 无上限（发送队列 32 包×任意大小）、入站
/// 只受帧长 65571 约束，队列驻留内存无封顶。
pub(crate) const MAX_TT_UDP_PAYLOAD: usize =
    crate::front::MAX_RELAY_DATAGRAM;

pub fn validate_config(cfg: &NodeConfig) -> Result<(), String> {
    if cfg.username.is_empty() {
        return Err("trusttunnel 节点缺少 username".into());
    }
    if cfg.password.is_empty() {
        return Err("trusttunnel 节点缺少 password".into());
    }
    match cfg.tt_protocol.to_ascii_lowercase().as_str() {
        "" | "http2" | "h2" | "http3" | "h3" => {}
        other => {
            return Err(format!(
                "trusttunnel protocol={other} 未知（支持 http2/http3）"
            ))
        }
    }
    if !cfg.pin_sha256.is_empty()
        && parse_pin_sha256(&cfg.pin_sha256).is_none()
    {
        return Err("trusttunnel pinSHA256 应为 32 字节证书哈希的 hex".into());
    }
    if !cfg.cert_der_b64.is_empty() {
        let der = crate::snell::base64_decode(&cfg.cert_der_b64)
            .ok_or("trusttunnel certificate 不是有效 base64 DER")?;
        if der.len() < 16 {
            return Err("trusttunnel certificate DER 过短".into());
        }
    }
    parse_client_random_prefix(&cfg.tt_client_random_prefix)?;
    if !cfg.tt_client_random_prefix.is_empty()
        && !cfg.tt_client_random_auth_key.is_empty()
    {
        return Err(
            "trusttunnel client-random-prefix 与 client-random-auth-key 不能同时设置"
                .into(),
        );
    }
    if !cfg.tt_client_random_auth_key.is_empty() {
        match parse_hex(&cfg.tt_client_random_auth_key) {
            Some(key) if key.len() >= 16 => {}
            Some(_) => {
                return Err(
                    "trusttunnel client-random-auth-key 至少 16 字节（32 hex）"
                        .into(),
                )
            }
            None => {
                return Err(
                    "trusttunnel client-random-auth-key 应为 hex 编码密钥"
                        .into(),
                )
            }
        }
        // 派生绑定 SNI：sni=off 时无 SNI 可绑，明确报错
        // 而非拿 "off"/校验名冒充派生输入。
        if cfg.sni_is_off() {
            return Err(
                "trusttunnel client-random-auth-key 与 sni=off 不能组合（派生绑定 SNI）"
                    .into(),
            );
        }
        if cfg.sni.is_empty()
            && cfg.host.parse::<std::net::IpAddr>().is_ok()
        {
            return Err(
                "trusttunnel client-random-auth-key 需要 SNI（host 为 IP 时请设 sni）"
                    .into(),
            );
        }
    }
    // ALPN 显式配置优先（Surge 口径），但必须含本传输
    // 必需值且协商结果须为该值，不静默改写。
    let expect = if is_http3(cfg) { "h3" } else { "h2" };
    if !cfg.alpn.is_empty()
        && !cfg.alpn.iter().any(|a| a.eq_ignore_ascii_case(expect))
    {
        return Err(format!(
            "trusttunnel alpn={} 不含 protocol 必需的 {expect}",
            cfg.alpn.join(",")
        ));
    }
    Ok(())
}

pub fn is_http3(cfg: &NodeConfig) -> bool {
    matches!(
        cfg.tt_protocol.to_ascii_lowercase().as_str(),
        "http3" | "h3"
    )
}

pub fn basic_auth_header(username: &str, password: &str) -> String {
    format!(
        "Basic {}",
        crate::snell::base64_encode(
            format!("{username}:{password}").as_bytes()
        )
    )
}

/// CONNECT authority：host:port（IPv6 加方括号）。
pub fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// MARK: - UDP / ICMP 帧编解码（规范 §6 / §7）

fn pad_ip(ip: IpAddr) -> [u8; 16] {
    let mut out = [0u8; 16];
    match ip {
        IpAddr::V4(v4) => out[12..].copy_from_slice(&v4.octets()),
        IpAddr::V6(v6) => out.copy_from_slice(&v6.octets()),
    }
    out
}

fn unpad_ip(bytes: &[u8], v6: bool) -> IpAddr {
    if v6 {
        let mut octets = [0u8; 16];
        octets.copy_from_slice(&bytes[..16]);
        IpAddr::V6(Ipv6Addr::from(octets))
    } else {
        IpAddr::V4(Ipv4Addr::new(
            bytes[12], bytes[13], bytes[14], bytes[15],
        ))
    }
}

/// 出站 UDP 帧（客户端 -> endpoint，含 app name）：
/// len u32BE（不含 len 本身）|| src 16B || src_port u16BE ||
/// dst 16B || dst_port u16BE || app_len u8 || app || payload。
/// IPv4 地址 12 字节零填充在前。
pub fn encode_udp_outgoing(
    src: IpAddr,
    src_port: u16,
    dst: IpAddr,
    dst_port: u16,
    app_name: &str,
    payload: &[u8],
) -> Vec<u8> {
    let app = app_name.as_bytes();
    let app_len = app.len().min(255);
    let body_len = 16 + 2 + 16 + 2 + 1 + app_len + payload.len();
    let mut out = Vec::with_capacity(4 + body_len);
    out.extend_from_slice(&(body_len as u32).to_be_bytes());
    out.extend_from_slice(&pad_ip(src));
    out.extend_from_slice(&src_port.to_be_bytes());
    out.extend_from_slice(&pad_ip(dst));
    out.extend_from_slice(&dst_port.to_be_bytes());
    out.push(app_len as u8);
    out.extend_from_slice(&app[..app_len]);
    out.extend_from_slice(payload);
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IncomingUdp {
    pub src: IpAddr,
    pub src_port: u16,
    pub dst: IpAddr,
    pub dst_port: u16,
    pub payload: Vec<u8>,
}

/// 入站 UDP 帧增量解码器（endpoint -> 客户端，无 app name）：
/// len u32BE || src 16B || src_port || dst 16B || dst_port ||
/// payload。v6 判定：地址前 12 字节不全零或路由期望 v6 时
/// 由调用方按 dst_port 路由后自行解释；此处以「前 12 字节
/// 全零且第 13 字节起为 IPv4」启发式区分，::ffff:a.b.c.d
/// 形态会按 v4 返回（与出站填充一致，转发语义等价）。
#[derive(Default)]
pub struct UdpFrameDecoder {
    buf: Vec<u8>,
}

impl UdpFrameDecoder {
    pub fn new() -> Self {
        Self::default()
    }


    pub fn push(
        &mut self,
        data: &[u8],
    ) -> Result<Vec<IncomingUdp>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.buf.len() < 4 {
                break;
            }
            let body_len = u32::from_be_bytes(
                self.buf[..4].try_into().unwrap(),
            ) as usize;
            if body_len < 36 || body_len > 65535 + 36 {
                return Err(format!(
                    "trusttunnel UDP 帧长度无效：{body_len}"
                ));
            }
            if self.buf.len() < 4 + body_len {
                break;
            }
            let frame: Vec<u8> = self.buf.drain(..4 + body_len).collect();
            // payload 超上限丢单帧、不杀整条 _udp2 复用
            // 流（其余路由不受影响）；等待该帧凑齐期间
            // buf 驻留 ≤ 4 + 65571（帧长校验封顶）。
            if body_len - 36 > MAX_TT_UDP_PAYLOAD {
                continue;
            }
            let body = &frame[4..];
            let src_v6 = body[..12].iter().any(|b| *b != 0);
            let dst_v6 = body[18..30].iter().any(|b| *b != 0);
            out.push(IncomingUdp {
                src: unpad_ip(&body[0..16], src_v6),
                src_port: u16::from_be_bytes(
                    body[16..18].try_into().unwrap(),
                ),
                dst: unpad_ip(&body[18..34], dst_v6),
                dst_port: u16::from_be_bytes(
                    body[34..36].try_into().unwrap(),
                ),
                payload: body[36..].to_vec(),
            });
        }
        // 大块排空后容量不常驻（与 masque/warp 缓冲
        // 同口径）：空闲时 buf 只留不完整帧尾巴。
        if self.buf.is_empty() && self.buf.capacity() > 32 * 1024 {
            self.buf.shrink_to_fit();
        }
        Ok(out)
    }
}

/// ICMP echo request 帧（客户端 -> endpoint，规范 §7.3）：
/// id u16BE || dst 16B || seq u16BE || ttl u8 || data_size u16BE
/// （data 本身不传输）。
pub fn encode_icmp_request(
    id: u16,
    dst: IpAddr,
    seq: u16,
    ttl: u8,
    data_size: u16,
) -> Vec<u8> {
    let mut out = Vec::with_capacity(23);
    out.extend_from_slice(&id.to_be_bytes());
    out.extend_from_slice(&pad_ip(dst));
    out.extend_from_slice(&seq.to_be_bytes());
    out.push(ttl);
    out.extend_from_slice(&data_size.to_be_bytes());
    out
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IcmpReply {
    pub id: u16,
    pub src: IpAddr,
    pub icmp_type: u8,
    pub code: u8,
    pub seq: u16,
}

/// ICMP echo reply 帧（endpoint -> 客户端，规范 §7.4，22B）。
pub fn decode_icmp_reply(data: &[u8]) -> Option<IcmpReply> {
    if data.len() < 22 {
        return None;
    }
    let v6 = data[2..14].iter().any(|b| *b != 0);
    Some(IcmpReply {
        id: u16::from_be_bytes(data[0..2].try_into().unwrap()),
        src: unpad_ip(&data[2..18], v6),
        icmp_type: data[18],
        code: data[19],
        seq: u16::from_be_bytes(data[20..22].try_into().unwrap()),
    })
}

// MARK: - 会话（一条 H2/H3 连接，多条 CONNECT 流）

pub(crate) enum SendHalf {
    H2(h2::SendStream<Bytes>),
    H3(h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>),
}

pub(crate) enum RecvHalf {
    H2(h2::RecvStream),
    H3(h3::client::RequestStream<h3_quinn::RecvStream, Bytes>),
}

impl SendHalf {
    async fn send_data(
        &mut self,
        data: Bytes,
        end: bool,
    ) -> Result<(), String> {
        match self {
            SendHalf::H2(send) => {
                // 流控：分块 reserve + 等容量，避免无界缓冲。
                let mut rest = data;
                loop {
                    if rest.is_empty() {
                        if end {
                            send.send_data(Bytes::new(), true)
                                .map_err(|e| {
                                    format!("trusttunnel H2 发送失败：{e}")
                                })?;
                        }
                        return Ok(());
                    }
                    let want = rest.len().min(64 * 1024);
                    send.reserve_capacity(want);
                    let capacity = futures::future::poll_fn(|cx| {
                        send.poll_capacity(cx)
                    })
                    .await
                    .ok_or("trusttunnel H2 流已关闭")?
                    .map_err(|e| {
                        format!("trusttunnel H2 流控失败：{e}")
                    })?;
                    let take = capacity.min(rest.len());
                    if take == 0 {
                        continue;
                    }
                    let chunk = rest.split_to(take);
                    let last = end && rest.is_empty();
                    send.send_data(chunk, last).map_err(|e| {
                        format!("trusttunnel H2 发送失败：{e}")
                    })?;
                    if last {
                        return Ok(());
                    }
                }
            }
            SendHalf::H3(send) => {
                if !data.is_empty() {
                    send.send_data(data).await.map_err(|e| {
                        format!("trusttunnel H3 发送失败：{e}")
                    })?;
                }
                if end {
                    send.finish().await.map_err(|e| {
                        format!("trusttunnel H3 结束流失败：{e}")
                    })?;
                }
                Ok(())
            }
        }
    }

    fn reset(&mut self) {
        match self {
            SendHalf::H2(send) => {
                send.send_reset(h2::Reason::CANCEL);
            }
            SendHalf::H3(send) => {
                send.stop_stream(h3::error::Code::H3_REQUEST_CANCELLED);
            }
        }
    }
}

impl RecvHalf {
    async fn recv_data(&mut self) -> Result<Option<Bytes>, String> {
        match self {
            RecvHalf::H2(recv) => match recv.data().await {
                Some(Ok(data)) => {
                    let len = data.len();
                    let _ = recv.flow_control().release_capacity(len);
                    Ok(Some(data))
                }
                Some(Err(e)) => {
                    Err(format!("trusttunnel H2 接收失败：{e}"))
                }
                None => Ok(None),
            },
            RecvHalf::H3(recv) => match recv.recv_data().await {
                Ok(Some(mut data)) => {
                    let bytes = data.copy_to_bytes(data.remaining());
                    Ok(Some(bytes))
                }
                Ok(None) => Ok(None),
                Err(e) => {
                    Err(format!("trusttunnel H3 接收失败：{e}"))
                }
            },
        }
    }

    fn stop(&mut self) {
        match self {
            RecvHalf::H2(recv) => {
                recv.flow_control()
                    .release_capacity(0)
                    .unwrap_or(());
            }
            RecvHalf::H3(recv) => {
                recv.stop_sending(h3::error::Code::H3_REQUEST_CANCELLED);
            }
        }
    }
}

struct UdpRoute {
    conn_id: u64,
    dst: IpAddr,
    dst_port: u16,
    sink: EventSink,
}

struct UdpMux {
    send: tokio::sync::Mutex<SendHalf>,
    routes: Mutex<HashMap<u16, UdpRoute>>,
    next_port: Mutex<u16>,
}

pub struct Session {
    cfg: NodeConfig,
    kind: SessionKind,
    closed: AtomicBool,
    udp_mux: tokio::sync::Mutex<Option<Arc<UdpMux>>>,
}

enum SessionKind {
    H2 {
        send_request: Mutex<h2::client::SendRequest<Bytes>>,
    },
    H3 {
        send_request: Mutex<
            h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
        >,
        // driver + QUIC 连接保活，drop 即断开会话。
        _driver: tokio::task::JoinHandle<()>,
        _conn: quinn::Connection,
        _endpoint: quinn::Endpoint,
    },
}

/// 会话缓存：同节点配置复用一条 H2/H3 会话（规范的 session
/// 模型），407/断开后自动失效重拨。
#[derive(Default)]
pub struct SessionCache {
    slots: Mutex<HashMap<String, Arc<tokio::sync::Mutex<Option<Arc<Session>>>>>>,
    /// LRU 顺序（旧->新），硬上限淘汰用。
    order: Mutex<std::collections::VecDeque<String>>,
    /// 测试注入：内存 UDP socket 工厂（H3 回环）。
    socket_factory:
        Mutex<Option<crate::quic_client::SocketFactory>>,
}

impl SessionCache {
    pub fn new() -> Self {
        Self::default()
    }

    #[doc(hidden)]
    pub fn set_socket_factory(
        &self,
        factory: crate::quic_client::SocketFactory,
    ) {
        *self.socket_factory.lock().unwrap() = Some(factory);
    }

    pub async fn get(
        &self,
        cfg: NodeConfig,
        key: &str,
    ) -> Result<Arc<Session>, String> {
        let slot = {
            let mut slots = self.slots.lock().unwrap();
            // 会话缓存上限（MAX_TT_SESSIONS）：节点配置
            // 频繁变更时旧会话不无界累积。硬上限：先清
            // 已关闭/空槽，仍满则按 LRU 淘汰
            // 最旧槽（在用会话 Arc 由使用者持有，移出缓存
            // 不中断其流；下次该节点建连重拨）。此前只清
            // 死槽，8 个活会话后再加新节点会无界累积。
            if !slots.contains_key(key) {
                if slots.len() >= MAX_TT_SESSIONS {
                    slots.retain(|_, slot| match slot.try_lock() {
                        Ok(guard) => guard.as_ref().is_some_and(|s| {
                            !s.closed.load(Ordering::SeqCst)
                        }),
                        Err(_) => true,
                    });
                }
                let mut order = self.order.lock().unwrap();
                order.retain(|k| slots.contains_key(k));
                while slots.len() >= MAX_TT_SESSIONS {
                    match order.pop_front() {
                        Some(oldest) => {
                            slots.remove(&oldest);
                        }
                        None => break,
                    }
                }
            }
            {
                let mut order = self.order.lock().unwrap();
                order.retain(|k| k != key);
                order.push_back(key.to_string());
            }
            slots
                .entry(key.to_string())
                .or_insert_with(|| {
                    Arc::new(tokio::sync::Mutex::new(None))
                })
                .clone()
        };
        let mut guard = slot.lock().await;
        if let Some(session) = guard.as_ref() {
            if !session.closed.load(Ordering::SeqCst) {
                return Ok(session.clone());
            }
            *guard = None;
        }
        let factory = self.socket_factory.lock().unwrap().clone();
        let session = Arc::new(dial_session(cfg, factory).await?);
        // 规范 §8 健康检查：顺带验证凭据（407 在此暴露）。
        if let Err(e) = session.health_check().await {
            session.closed.store(true, Ordering::SeqCst);
            return Err(e);
        }
        *guard = Some(session.clone());
        Ok(session)
    }
}

/// 取拼接 DER 链的首个证书（ASN.1 SEQUENCE 长度解析）。
pub fn first_der(chain: &[u8]) -> Option<&[u8]> {
    if chain.len() < 2 || chain[0] != 0x30 {
        return None;
    }
    let first = chain[1];
    let (len, header) = if first < 0x80 {
        (first as usize, 2)
    } else {
        let count = (first & 0x7F) as usize;
        if count == 0 || count > 4 || chain.len() < 2 + count {
            return None;
        }
        let mut len = 0usize;
        for i in 0..count {
            len = (len << 8) | chain[2 + i] as usize;
        }
        (len, 2 + count)
    };
    chain.get(..header + len)
}

fn tls_options(cfg: &NodeConfig) -> TlsOptions {
    // sni=off/预期证书名/pin 统一走 from_node；ALPN
    // 显式优先、缺省按传输 h2/h3。http2 为 TCP 类 TLS，
    // 按 client-fingerprint 塑形；http3 为 QUIC，忽略
    // 指纹（Surge 口径）。
    let expect = if is_http3(cfg) { "h3" } else { "h2" };
    let alpn = if cfg.alpn.is_empty() {
        vec![expect.as_bytes().to_vec()]
    } else {
        cfg.alpn.iter().map(|a| a.as_bytes().to_vec()).collect()
    };
    let mut opts = TlsOptions::from_node(cfg, alpn);
    if is_http3(cfg) {
        opts.apply_fingerprint = false;
    }
    // tt:// certificate 标签是拼接 DER 链；叶子 pin
    // 只取链首证书（完整链校验未实现，见文件头限制）。
    if !cfg.cert_der_b64.is_empty() {
        opts.cert_der = crate::snell::base64_decode(&cfg.cert_der_b64)
            .and_then(|der| first_der(&der).map(|d| d.to_vec()));
    }
    // 每次 dial 现算 crafted random（前半/未掩码位
    // 每连接随机）；validate_config 已保证可解析。
    opts.client_random = crafted_client_random(cfg).ok().flatten();
    opts
}

/// 按 client-random-prefix/auth-key 构造本连接的 TLS
/// client_random（32B）；两者皆空返回 None（真随机）。
/// auth-key 线格式（与官方 endpoint 1.3.1 规则
/// 校验实测对齐）：前 16B 随机，后 16B =
/// AES-128-ECB(
///   key=HKDF-SHA256(ikm=auth-key, salt=random[0:16],
///     info="tls13 encryption context", L=16),
///   plain=SHA256(SNI)[0:16])。
pub fn crafted_client_random(
    cfg: &NodeConfig,
) -> Result<Option<[u8; 32]>, String> {
    let mut random = [0u8; 32];
    random.copy_from_slice(&crate::random_bytes(32));
    if let Some((prefix, mask)) =
        parse_client_random_prefix(&cfg.tt_client_random_prefix)?
    {
        return Ok(Some(client_random_with_prefix(
            &prefix, &mask, random,
        )));
    }
    if cfg.tt_client_random_auth_key.is_empty() {
        return Ok(None);
    }
    let auth_key = parse_hex(&cfg.tt_client_random_auth_key)
        .ok_or("trusttunnel client-random-auth-key 应为 hex")?;
    Ok(Some(client_random_with_auth_key(
        &auth_key,
        cfg.sni_name().ok_or(
            "trusttunnel client-random-auth-key 与 sni=off 不能组合",
        )?,
        random,
    )?))
}

/// auth-key 派生（纯函数，random 前 16B 作 salt 保留）。
pub fn client_random_with_auth_key(
    auth_key: &[u8],
    sni: &str,
    mut random: [u8; 32],
) -> Result<[u8; 32], String> {
    use sha2::Digest;
    let hkdf = hkdf::Hkdf::<sha2::Sha256>::new(
        Some(&random[..16]),
        auth_key,
    );
    let mut okm = [0u8; 16];
    hkdf.expand(b"tls13 encryption context", &mut okm)
        .map_err(|_| "trusttunnel HKDF expand 失败".to_string())?;
    let sni_hash = sha2::Sha256::digest(sni.as_bytes());
    let plain: [u8; 16] = sni_hash[..16]
        .try_into()
        .map_err(|_| "trusttunnel SNI hash 截断失败".to_string())?;
    let sealed =
        crate::proto_ext::aes_encrypt_block(&okm, &plain)?;
    random[16..].copy_from_slice(&sealed);
    Ok(random)
}

async fn dial_session(
    mut cfg: NodeConfig,
    factory: Option<crate::quic_client::SocketFactory>,
) -> Result<Session, String> {
    if !cfg.tt_subscription_url.is_empty() {
        if let Ok(addresses) = fetch_subscription(&cfg).await {
            if !addresses.is_empty() {
                cfg.tt_addresses = addresses;
            }
        }
    }
    // 多 endpoint 故障转移：addresses 逐个尝试，首个成功即用。
    let mut candidates: Vec<(String, u16)> = Vec::new();
    for address in &cfg.tt_addresses {
        if let Some((host, port)) = parse_address(address, cfg.port) {
            candidates.push((host, port));
        }
    }
    if candidates.is_empty() {
        candidates.push((cfg.host.clone(), cfg.port));
    }
    let mut last_err = String::new();
    for (host, port) in candidates {
        let mut attempt = cfg.clone();
        attempt.host = host;
        attempt.port = port;
        let result = if is_http3(&attempt) {
            dial_h3(attempt, factory.clone()).await
        } else {
            dial_h2(attempt).await
        };
        match result {
            Ok(session) => return Ok(session),
            Err(e) => last_err = e,
        }
    }
    Err(format!("trusttunnel 全部 endpoint 失败：{last_err}"))
}

fn parse_address(address: &str, default_port: u16) -> Option<(String, u16)> {
    let address = address.trim();
    if address.is_empty() {
        return None;
    }
    if let Some(rest) = address.strip_prefix('[') {
        let (host, tail) = rest.split_once(']')?;
        let port = tail
            .strip_prefix(':')
            .and_then(|p| p.parse().ok())
            .unwrap_or(default_port);
        return Some((host.to_string(), port));
    }
    match address.rsplit_once(':') {
        Some((host, port)) if port.parse::<u16>().is_ok() => {
            Some((host.to_string(), port.parse().unwrap()))
        }
        _ => Some((address.to_string(), default_port)),
    }
}

/// subscription-url 拉取：HTTPS GET，JSON 中 addresses 数组
/// （字符串或 {host,port} 对象）/ hostname 字段。
async fn fetch_subscription(cfg: &NodeConfig) -> Result<Vec<String>, String> {
    let url = &cfg.tt_subscription_url;
    let rest = url
        .strip_prefix("https://")
        .ok_or("subscription-url 须为 https")?;
    let (authority, path) = match rest.split_once('/') {
        Some((a, p)) => (a, format!("/{p}")),
        None => (rest, "/".to_string()),
    };
    let (host, port) = parse_address(authority, 443)
        .ok_or("subscription-url authority 无效")?;
    let opts = TlsOptions {
        alpn: vec![b"http/1.1".to_vec()],
        ..Default::default()
    };
    let mut stream =
        crate::tls_client::tls_connect(&host, port, &host, &opts).await?;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let request = format!(
        "GET {path} HTTP/1.1\r\nHost: {authority}\r\nAccept: application/json\r\nConnection: close\r\n\r\n"
    );
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("subscription 请求失败：{e}"))?;
    // 有界读取：subscription JSON 上限 256KiB，防对端
    // 无限流耗尽扩展内存（此前 read_to_end 无界）。
    const MAX_SUBSCRIPTION_BYTES: usize = 256 * 1024;
    let mut raw = Vec::new();
    let mut chunk = [0u8; 8192];
    loop {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "subscription 读取超时".to_string())?
            .map_err(|e| format!("subscription 读取失败：{e}"))?;
        if n == 0 {
            break;
        }
        if raw.len() + n > MAX_SUBSCRIPTION_BYTES {
            return Err("subscription 响应过大".into());
        }
        raw.extend_from_slice(&chunk[..n]);
    }
    let text = String::from_utf8_lossy(&raw);
    let body = text
        .split_once("\r\n\r\n")
        .map(|(_, b)| b)
        .unwrap_or(&text);
    let json: serde_json::Value =
        serde_json::from_str(body).map_err(|e| format!("subscription JSON 无效：{e}"))?;
    let mut addresses = Vec::new();
    if let Some(list) = json.get("addresses").and_then(|v| v.as_array()) {
        for item in list {
            if let Some(text) = item.as_str() {
                addresses.push(text.to_string());
            } else if let Some(host) =
                item.get("host").and_then(|v| v.as_str())
            {
                let port = item
                    .get("port")
                    .and_then(|v| v.as_u64())
                    .unwrap_or(cfg.port as u64);
                addresses.push(format!("{host}:{port}"));
            }
        }
    }
    // endpoint 列表封顶，防超长列表逐个拨号拖死建连。
    addresses.truncate(64);
    if addresses.is_empty() {
        if let Some(hostname) = json.get("hostname").and_then(|v| v.as_str())
        {
            addresses.push(format!("{hostname}:{}", cfg.port));
        }
    }
    Ok(addresses)
}

async fn dial_h2(cfg: NodeConfig) -> Result<Session, String> {
    let opts = tls_options(&cfg);
    // underlying-proxy：经前置节点建 TCP 再 TLS（H3
    // 走 dial_h3 的 UDP 中继面）。
    let tcp = crate::chain::dial_tcp(&cfg, &cfg.host, cfg.port).await?;
    let stream =
        crate::tls_client::tls_wrap(tcp, cfg.tls_connect_name(), &opts).await?;
    if let Some(alpn) = stream.get_ref().1.alpn_protocol() {
        if alpn != b"h2" {
            return Err(format!(
                "trusttunnel 服务端 ALPN 不是 h2（{}）",
                String::from_utf8_lossy(alpn)
            ));
        }
    }
    let (send_request, connection) =
        tokio::time::timeout(IO_TIMEOUT, async {
            let mut builder = h2::client::Builder::new();
            builder.initial_window_size(H2_INITIAL_WINDOW);
            builder.handshake(stream).await
        })
        .await
        .map_err(|_| "trusttunnel HTTP/2 握手超时".to_string())?
        .map_err(|e| format!("trusttunnel HTTP/2 握手失败：{e}"))?;
    tokio::spawn(async move {
        // 连接驱动：GOAWAY/错误后结束；会话失效由流错误感知。
        let _ = connection.await;
    });
    Ok(Session {
        cfg,
        kind: SessionKind::H2 {
            send_request: Mutex::new(send_request),
        },
        closed: AtomicBool::new(false),
        udp_mux: tokio::sync::Mutex::new(None),
    })
}

async fn dial_h3(
    cfg: NodeConfig,
    factory: Option<crate::quic_client::SocketFactory>,
) -> Result<Session, String> {
    let addrs = crate::dns_cache::lookup(&cfg.host, cfg.port).await?;
    let addr = addrs[0];
    let opts = tls_options(&cfg);
    let tls = crate::tls_client::build_rustls_config_with_ech(
        &opts,
        crate::quic_client::ech_mode(&cfg)?,
    )?;
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(
        (*tls).clone(),
    )
    .map_err(|e| format!("trusttunnel TLS 配置失败：{e}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60)).unwrap(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    // datagram 收/发同封顶（与 MASQUE/WARP 同常数）：
    // 此前未设、吃 quinn 默认（收 1.25MB + 发 1MiB
    // /会话），会话缓存上限 8 条时理论驻留约
    // 17.5MiB 且未计入内存估算。TrustTunnel 的 UDP
    // 走 _udp2 流、不用 QUIC datagram，封顶不影响
    // 协议流量，只堵对端灌 datagram 的驻留量。
    transport.datagram_receive_buffer_size(Some(
        crate::quic_client::QUIC_DATAGRAM_BUFFER,
    ));
    transport.datagram_send_buffer_size(
        crate::quic_client::QUIC_DATAGRAM_BUFFER,
    );
    crate::quic_client::apply_quic_windows(&mut transport);
    client.transport_config(Arc::new(transport));
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    // underlying-proxy：QUIC 数据报经前置 UDP 中继面
    // （chain::open_udp_relay_socket），不静默直连；
    // 前置优先于测试 factory（同 quic_client dial）。
    let relay_socket = match &cfg.underlying {
        Some(underlying) => Some(
            crate::chain::open_udp_relay_socket(underlying, addr)
                .await?,
        ),
        None => None,
    };
    let endpoint = match (&relay_socket, &factory) {
        (Some(socket), _) => {
            let runtime = quinn::default_runtime()
                .ok_or_else(|| "quinn runtime 不可用".to_string())?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                socket.clone(),
                runtime,
            )
            .map_err(|e| {
                format!("trusttunnel QUIC endpoint 失败：{e}")
            })?
        }
        (None, Some(factory)) => {
            let runtime = quinn::default_runtime()
                .ok_or_else(|| "quinn runtime 不可用".to_string())?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                factory(),
                runtime,
            )
            .map_err(|e| {
                format!("trusttunnel QUIC endpoint 失败：{e}")
            })?
        }
        (None, None) => quinn::Endpoint::client(bind).map_err(|e| {
            format!("trusttunnel QUIC endpoint 失败：{e}")
        })?,
    };
    // crafted client_random：QUIC 握手全程持锁 armed
    // （ClientHello 在 driver 任务里生成，guard 须活到
    // 连接建立）。
    let _cr_guard = match opts.client_random {
        Some(random) => {
            Some(crate::tls_client::arm_client_random(random).await)
        }
        None => None,
    };
    let conn = tokio::time::timeout(
        IO_TIMEOUT,
        endpoint
            .connect_with(client, addr, cfg.tls_connect_name())
            .map_err(|e| format!("trusttunnel QUIC 连接发起失败：{e}"))?,
    )
    .await
    .map_err(|_| "trusttunnel QUIC 握手超时".to_string())?
    .map_err(|e| format!("trusttunnel QUIC 握手失败：{e}"))?;
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, send_request) =
        tokio::time::timeout(IO_TIMEOUT, h3::client::new(h3_conn))
            .await
            .map_err(|_| "trusttunnel HTTP/3 初始化超时".to_string())?
            .map_err(|e| format!("trusttunnel HTTP/3 初始化失败：{e}"))?;
    let driver_task = tokio::spawn(async move {
        let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });
    Ok(Session {
        cfg,
        kind: SessionKind::H3 {
            send_request: Mutex::new(send_request),
            _driver: driver_task,
            _conn: conn,
            _endpoint: endpoint,
        },
        closed: AtomicBool::new(false),
        udp_mux: tokio::sync::Mutex::new(None),
    })
}

impl Session {
    fn connect_request(
        &self,
        authority_value: &str,
        user_agent: &str,
    ) -> Result<http::Request<()>, String> {
        // HTTP/2 CONNECT：:method CONNECT + :authority，
        // 不带 :scheme/:path（RFC 9113 §8.5）。http crate 以
        // uri authority 表达，h2/h3 负责伪头编码。
        let mut builder = http::Request::builder()
            .method("CONNECT")
            .uri(format!("https://{authority_value}"))
            .header("user-agent", user_agent)
            .header(
                "proxy-authorization",
                basic_auth_header(&self.cfg.username, &self.cfg.password),
            );
        if self.cfg.tt_anti_dpi {
            // anti-DPI 随机填充头：长度 16-32 随机（与 Surge
            // headers=X-Padding:<random-string(16-32)> 同量级），
            // 内容随机字母数字，扰动 CONNECT 头指纹。
            let len = 16 + (crate::random_u32() % 17) as usize;
            let padding: String = crate::random_bytes(len)
                .iter()
                .map(|b| {
                    const TABLE: &[u8] =
                        b"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789";
                    TABLE[(*b as usize) % TABLE.len()] as char
                })
                .collect();
            builder = builder.header("x-padding", padding);
        }
        // client-random-prefix/auth-key 已在 TLS 握手层
        // 注入 ClientHello random（tls_options），CONNECT
        // 头不携带。
        builder.body(())
            .map_err(|e| format!("构造 CONNECT 请求失败：{e}"))
    }

    /// 打开一条 CONNECT 流并校验 200；407 标记会话失效。
    async fn open_connect(
        &self,
        authority_value: &str,
        user_agent: &str,
    ) -> Result<(SendHalf, RecvHalf), String> {
        let request = self.connect_request(authority_value, user_agent)?;
        let (status, send, recv) = match &self.kind {
            SessionKind::H2 { send_request } => {
                let sr = send_request.lock().unwrap().clone();
                let mut sr =
                    tokio::time::timeout(IO_TIMEOUT, sr.ready())
                        .await
                        .map_err(|_| {
                            "trusttunnel H2 会话就绪超时".to_string()
                        })?
                        .map_err(|e| {
                            self.closed.store(true, Ordering::SeqCst);
                            format!("trusttunnel H2 会话已断开：{e}")
                        })?;
                let (response, send) = sr
                    .send_request(request, false)
                    .map_err(|e| format!("trusttunnel 发送 CONNECT 失败：{e}"))?;
                let response = tokio::time::timeout(IO_TIMEOUT, response)
                    .await
                    .map_err(|_| "trusttunnel CONNECT 响应超时".to_string())?
                    .map_err(|e| {
                        format!("trusttunnel CONNECT 响应失败：{e}")
                    })?;
                let (parts, recv) = response.into_parts();
                (parts.status.as_u16(), SendHalf::H2(send), RecvHalf::H2(recv))
            }
            SessionKind::H3 { send_request, .. } => {
                let mut sr = send_request.lock().unwrap().clone();
                let mut stream = tokio::time::timeout(
                    IO_TIMEOUT,
                    sr.send_request(request),
                )
                .await
                .map_err(|_| "trusttunnel 发送 CONNECT 超时".to_string())?
                .map_err(|e| {
                    self.closed.store(true, Ordering::SeqCst);
                    format!("trusttunnel 发送 CONNECT 失败：{e}")
                })?;
                let response = tokio::time::timeout(
                    IO_TIMEOUT,
                    stream.recv_response(),
                )
                .await
                .map_err(|_| "trusttunnel CONNECT 响应超时".to_string())?
                .map_err(|e| {
                    format!("trusttunnel CONNECT 响应失败：{e}")
                })?;
                let status = response.status().as_u16();
                let (send, recv) = stream.split();
                (status, SendHalf::H3(send), RecvHalf::H3(recv))
            }
        };
        if status == 407 {
            // 规范 §9.2：407 必须关会话重新认证。
            self.closed.store(true, Ordering::SeqCst);
            return Err(
                "trusttunnel 认证失败（407，用户名/密码错误或凭据过期）"
                    .into(),
            );
        }
        if status != 200 {
            return Err(format!(
                "trusttunnel CONNECT {authority_value} 被拒（HTTP {status}）"
            ));
        }
        Ok((send, recv))
    }

    pub async fn health_check(&self) -> Result<(), String> {
        let (mut send, _recv) =
            self.open_connect(CHECK_AUTHORITY, USER_AGENT).await?;
        let _ = send.send_data(Bytes::new(), true).await;
        Ok(())
    }

    async fn udp_mux(
        self: &Arc<Self>,
    ) -> Result<Arc<UdpMux>, String> {
        let mut guard = self.udp_mux.lock().await;
        if let Some(mux) = guard.as_ref() {
            return Ok(mux.clone());
        }
        let (send, mut recv) = self
            .open_connect(UDP_AUTHORITY, UDP_USER_AGENT)
            .await?;
        let mux = Arc::new(UdpMux {
            send: tokio::sync::Mutex::new(send),
            routes: Mutex::new(HashMap::new()),
            next_port: Mutex::new(49152),
        });
        let mux2 = mux.clone();
        let session = self.clone();
        tokio::spawn(async move {
            let mut decoder = UdpFrameDecoder::new();
            loop {
                match recv.recv_data().await {
                    Ok(Some(data)) => match decoder.push(&data) {
                        Ok(frames) => {
                            for frame in frames {
                                let route = {
                                    let routes =
                                        mux2.routes.lock().unwrap();
                                    routes
                                        .get(&frame.dst_port)
                                        .map(|r| {
                                            (
                                                r.conn_id,
                                                r.dst,
                                                r.dst_port,
                                                r.sink.clone(),
                                            )
                                        })
                                };
                                if let Some((
                                    conn_id,
                                    dst,
                                    dst_port,
                                    sink,
                                )) = route
                                {
                                    if frame.src == dst
                                        && frame.src_port == dst_port
                                    {
                                        sink(
                                            conn_id,
                                            Event::UdpData(bytes::Bytes::from(frame.payload)),
                                        );
                                    }
                                }
                            }
                        }
                        Err(_) => break,
                    },
                    _ => break,
                }
            }
            // _udp2 流结束：通知全部路由并允许重建。
            let routes: Vec<UdpRoute> = mux2
                .routes
                .lock()
                .unwrap()
                .drain()
                .map(|(_, r)| r)
                .collect();
            for route in routes {
                (route.sink)(
                    route.conn_id,
                    Event::Error("trusttunnel UDP 流已断开".into()),
                );
            }
            *session.udp_mux.lock().await = None;
        });
        *guard = Some(mux.clone());
        Ok(mux)
    }

    /// 打开 ICMP 流（run_udp target_port=0 入口转发）。
    pub(crate) async fn open_icmp(
        &self,
    ) -> Result<(SendHalf, RecvHalf), String> {
        self.open_connect(ICMP_AUTHORITY, ICMP_USER_AGENT).await
    }
}

/// 解析 client-random-prefix `hex[/mask]`（Surge 手册：
/// 前缀最长 32B，mask 同长；mask 置位比特取前缀、其余随机）。
pub fn parse_client_random_prefix(
    raw: &str,
) -> Result<Option<(Vec<u8>, Vec<u8>)>, String> {
    let raw = raw.trim();
    if raw.is_empty() {
        return Ok(None);
    }
    let (prefix_hex, mask_hex) = match raw.split_once('/') {
        Some((p, m)) => (p, Some(m)),
        None => (raw, None),
    };
    let prefix = parse_hex(prefix_hex).ok_or_else(|| {
        "trusttunnel client-random-prefix 应为 hex[/mask]".to_string()
    })?;
    if prefix.is_empty() || prefix.len() > 32 {
        return Err(
            "trusttunnel client-random-prefix 长度须为 1-32 字节".into(),
        );
    }
    let mask = match mask_hex {
        Some(m) => {
            let mask = parse_hex(m).ok_or_else(|| {
                "trusttunnel client-random-prefix mask 应为 hex".to_string()
            })?;
            if mask.len() != prefix.len() {
                return Err(
                    "trusttunnel client-random-prefix mask 须与前缀同长"
                        .into(),
                );
            }
            mask
        }
        None => vec![0xFF; prefix.len()],
    };
    Ok(Some((prefix, mask)))
}

pub fn parse_hex(raw: &str) -> Option<Vec<u8>> {
    let raw = raw.trim();
    if raw.is_empty() || raw.len() % 2 != 0 {
        return None;
    }
    let mut out = Vec::with_capacity(raw.len() / 2);
    let bytes = raw.as_bytes();
    for i in (0..bytes.len()).step_by(2) {
        let hi = (bytes[i] as char).to_digit(16)?;
        let lo = (bytes[i + 1] as char).to_digit(16)?;
        out.push(((hi << 4) | lo) as u8);
    }
    Some(out)
}

/// 按 prefix/mask 构造 TLS client_random（32B）：mask 置位
/// 比特取前缀，其余保留随机。经 tls_client
/// CraftedRandom 注入 rustls ClientHello。
pub fn client_random_with_prefix(
    prefix: &[u8],
    mask: &[u8],
    mut random: [u8; 32],
) -> [u8; 32] {
    for i in 0..prefix.len().min(32) {
        let m = mask.get(i).copied().unwrap_or(0xFF);
        random[i] = (random[i] & !m) | (prefix[i] & m);
    }
    random
}

/// TrustTunnel 流读半部：只持有 RecvHalf + 会话保活引用。
/// 与写半部无共享锁/状态，underlying-proxy 链式建连时
/// 读阻塞不堵写（见 chain::StreamAdapter）。
pub struct TtReadHalf {
    recv: RecvHalf,
    _session: Arc<Session>,
}

/// TrustTunnel 流写半部：只持有 SendHalf + 会话保活引用。
pub struct TtWriteHalf {
    send: SendHalf,
    _session: Arc<Session>,
}

/// 经 TrustTunnel 节点建连到目标（underlying 前置用）。
pub struct TtStream {
    read: TtReadHalf,
    write: TtWriteHalf,
}

impl TtStream {
    pub fn split(self) -> (TtReadHalf, TtWriteHalf) {
        (self.read, self.write)
    }
}

impl crate::chain::ChunkReadHalf for TtReadHalf {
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
            // 空 DATA 帧（非 END_STREAM）直接跳过继续读：
            // 交给 StreamAdapter 只会 wake+Pending 空转。
            loop {
                match self.recv.recv_data().await? {
                    // Bytes 原样交付，零拷贝（此前 to_vec 拷贝一遍）。
                    Some(bytes) if !bytes.is_empty() => {
                        return Ok(Some(bytes))
                    }
                    Some(_) => continue,
                    None => return Ok(None),
                }
            }
        })
    }
}

impl crate::chain::ChunkWriteHalf for TtWriteHalf {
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
            self.send
                .send_data(Bytes::copy_from_slice(data), false)
                .await
        })
    }
    fn close_write(
        &mut self,
    ) -> std::pin::Pin<
        Box<dyn std::future::Future<Output = ()> + Send + '_>,
    > {
        Box::pin(async move {
            let _ = self.send.send_data(Bytes::new(), true).await;
        })
    }
}

pub async fn connect_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<TtStream, String> {
    let session = Arc::new(dial_session(cfg.clone(), None).await?);
    session.health_check().await?;
    let (send, recv) = session
        .open_connect(&authority(target_host, target_port), USER_AGENT)
        .await?;
    Ok(TtStream {
        read: TtReadHalf {
            recv,
            _session: session.clone(),
        },
        write: TtWriteHalf {
            send,
            _session: session,
        },
    })
}

// MARK: - Manager 入口（TCP / UDP）

pub async fn run_tcp(
    cache: Arc<SessionCache>,
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    cfg_key: String,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    let result = async {
        let session = cache.get(cfg, &cfg_key).await?;
        session
            .open_connect(
                &authority(&target_host, target_port),
                USER_AGENT,
            )
            .await
    }
    .await;
    let (mut send, mut recv) = match result {
        Ok(pair) => pair,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    let mut write_open = true;
    let mut was_full = false;
    loop {
        tokio::select! {
            cmd = rx.recv(), if write_open => {
                match cmd {
                    Some(StreamCmd::Data(data)) => {
                        // 批量排空已就绪块，减少 select 唤醒；
                        // 每块仍独立 h2/h3 DATA 帧（流控语义不变）。
                        let mut batch = vec![data];
                        let mut deferred: Option<StreamCmd> = None;
                        while batch.len() < crate::quic_client::SEND_QUEUE_CHUNKS {
                            match rx.try_recv() {
                                Ok(StreamCmd::Data(extra)) => batch.push(extra),
                                Ok(other) => {
                                    deferred = Some(other);
                                    break;
                                }
                                Err(_) => break,
                            }
                        }
                        let mut failed = false;
                        for chunk in batch {
                            if send
                                .send_data(Bytes::from(chunk), false)
                                .await
                                .is_err()
                            {
                                failed = true;
                                break;
                            }
                        }
                        if failed {
                            break;
                        }
                        if was_full
                            && rx.len()
                                < crate::quic_client::SEND_QUEUE_CHUNKS / 2
                        {
                            was_full = false;
                            sink(conn_id, Event::Writable);
                        }
                        match deferred {
                            Some(StreamCmd::CloseWrite) => {
                                let _ = send
                                    .send_data(Bytes::new(), true)
                                    .await;
                                write_open = false;
                            }
                            Some(StreamCmd::Cancel) => {
                                send.reset();
                                recv.stop();
                                break;
                            }
                            _ => {}
                        }
                    }
                    Some(StreamCmd::CloseWrite) => {
                        let _ = send.send_data(Bytes::new(), true).await;
                        write_open = false;
                    }
                    Some(StreamCmd::Cancel) | None => {
                        send.reset();
                        recv.stop();
                        break;
                    }
                }
            }
            data = recv.recv_data() => {
                match data {
                    Ok(Some(bytes)) if !bytes.is_empty() => {
                        sink(conn_id, Event::Data(bytes));
                    }
                    _ => break,
                }
            }
        }
        if rx.len() >= crate::quic_client::SEND_QUEUE_CHUNKS {
            was_full = true;
        }
    }
    sink(conn_id, Event::Closed);
}

/// UDP 会话：payload 经 _udp2 多路复用。目标域名在此本地
/// 解析为 IP（帧格式只有 IP 地址；域名会泄漏到本地 DNS，
/// README 注明——与 WireGuard 无 dns-server 时同类限制）。
pub async fn run_udp(
    cache: Arc<SessionCache>,
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    cfg_key: String,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    if target_port == 0 {
        // ICMP echo 转发入口：payload 为 ICMP 报文
        // （type/code/checksum/id/seq/data），经 _icmp 流转发，
        // 回复合成 echo reply 报文经 UdpData 返回。
        run_icmp(cache, sink, conn_id, cfg, cfg_key, target_host, rx).await;
        return;
    }
    if !cfg.tt_udp {
        sink(
            conn_id,
            Event::Error(
                "trusttunnel 节点 udp=false，UDP 转发已禁用".into(),
            ),
        );
        return;
    }
    let setup = async {
        let dst: IpAddr = match target_host.parse() {
            Ok(ip) => ip,
            Err(_) => crate::dns_cache::lookup(&target_host, target_port)
                .await
                .map_err(|e| format!("解析 UDP 目标 {target_host} 失败：{e}"))?[0]
                .ip(),
        };
        let session = cache.get(cfg, &cfg_key).await?;
        let mux = session.udp_mux().await?;
        // 路由表有界 + 端口分配不覆盖在用路由（此前
        // next_port 回绕后 insert 会静默覆盖旧会话路由）。
        const MAX_UDP_ROUTES: usize = 256;
        let src_port = {
            let routes = mux.routes.lock().unwrap();
            if routes.len() >= MAX_UDP_ROUTES {
                Err::<u16, String>(
                    "trusttunnel UDP 会话数达上限".into(),
                )?;
            }
            let mut next = mux.next_port.lock().unwrap();
            let mut port = *next;
            while routes.contains_key(&port) {
                port = if port >= 65535 { 49152 } else { port + 1 };
            }
            *next = if port >= 65535 { 49152 } else { port + 1 };
            port
        };
        // 合成源地址：FFI UDP 会话无原始源地址，用固定
        // 私有地址 + 分配端口作 4 元组键（endpoint 据此回程）。
        let src: IpAddr = if dst.is_ipv6() {
            IpAddr::V6("fd00::1".parse().unwrap())
        } else {
            IpAddr::V4(Ipv4Addr::new(10, 255, 0, 1))
        };
        mux.routes.lock().unwrap().insert(
            src_port,
            UdpRoute {
                conn_id,
                dst,
                dst_port: target_port,
                sink: sink.clone(),
            },
        );
        Ok::<_, String>((mux, src, src_port, dst))
    }
    .await;
    let (mux, src, src_port, dst) = match setup {
        Ok(v) => v,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    while let Some(payload) = rx.recv().await {
        // 单包超上限丢弃（UDP 语义），不杀会话；
        // 发送队列（32 包）驻留由此封顶 32×16KiB。
        if payload.len() > MAX_TT_UDP_PAYLOAD {
            continue;
        }
        let frame = encode_udp_outgoing(
            src,
            src_port,
            dst,
            target_port,
            "",
            &payload,
        );
        let mut send = mux.send.lock().await;
        if send.send_data(Bytes::from(frame), false).await.is_err() {
            sink(
                conn_id,
                Event::Error("trusttunnel UDP 发送失败（会话已断开）".into()),
            );
            break;
        }
    }
    mux.routes.lock().unwrap().remove(&src_port);
}

/// ICMP echo 会话：每请求一帧 _icmp，回复帧合成 ICMP echo reply。
async fn run_icmp(
    cache: Arc<SessionCache>,
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    cfg_key: String,
    target_host: String,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let setup = async {
        let dst: IpAddr = match target_host.parse() {
            Ok(ip) => ip,
            Err(_) => crate::dns_cache::lookup(&target_host, 0)
                .await
                .map_err(|e| format!("解析 ICMP 目标 {target_host} 失败：{e}"))?[0]
                .ip(),
        };
        let session = cache.get(cfg, &cfg_key).await?;
        let (send, recv) = session.open_icmp().await?;
        Ok::<_, String>((dst, send, recv))
    }
    .await;
    let (dst, mut send, mut recv) = match setup {
        Ok(v) => v,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    let sink2 = sink.clone();
    let reader = tokio::spawn(async move {
        loop {
            match recv.recv_data().await {
                Ok(Some(bytes)) if !bytes.is_empty() => {
                    if let Some(reply) = decode_icmp_reply(&bytes) {
                        // 合成 echo reply：type 0/129, code, checksum 0
                        // （调用方按需重算）, id, seq。
                        let icmp_type = if reply.src.is_ipv6() { 129 } else { 0 };
                        let mut packet = vec![icmp_type, reply.code, 0, 0];
                        packet.extend_from_slice(&reply.id.to_be_bytes());
                        packet.extend_from_slice(&reply.seq.to_be_bytes());
                        sink2(conn_id, Event::UdpData(bytes::Bytes::from(packet)));
                    }
                }
                _ => break,
            }
        }
    });
    while let Some(payload) = rx.recv().await {
        // 同 UDP 单包上限（data_size 为 u16，超限
        // 还会截断帧长字段）；超限丢单包。
        if payload.len() < 8 || payload.len() > MAX_TT_UDP_PAYLOAD {
            continue;
        }
        let id = u16::from_be_bytes([payload[4], payload[5]]);
        let seq = u16::from_be_bytes([payload[6], payload[7]]);
        let frame = encode_icmp_request(
            id, dst, seq, 64, (payload.len() - 8) as u16);
        if send.send_data(Bytes::from(frame), false).await.is_err() {
            sink(conn_id, Event::Error(
                "trusttunnel ICMP 发送失败".into()));
            break;
        }
    }
    reader.abort();
}

#[cfg(test)]
mod client_random_tests {
    use super::*;

    #[test]
    fn auth_key_derivation_vector() {
        // 独立计算（Python hmac/hashlib + openssl AES-128-ECB）：
        // auth=00..0f，SNI=example.com，random 前半 00..0f，
        // HKDF(info="tls13 encryption context") okm=fe0ca3a8…，
        // AES(key=okm, plain=SHA256(SNI)[..16]) 后半=2141dea2…。
        // 官方 endpoint 1.3.1 auth-key 规则实测对齐。
        let auth: Vec<u8> = (0..16).collect();
        let random: [u8; 32] = std::array::from_fn(|i| i as u8);
        let out =
            client_random_with_auth_key(&auth, "example.com", random)
                .unwrap();
        assert_eq!(&out[..16], &random[..16], "前半保留随机 salt");
        assert_eq!(
            out[16..],
            [
                0x21, 0x41, 0xde, 0xa2, 0x01, 0x1b, 0x71, 0x14, 0x7f,
                0x7f, 0x65, 0x65, 0x0d, 0x38, 0xc2, 0x65
            ]
        );
        // SNI 绑定：换 SNI 后半必变。
        let other =
            client_random_with_auth_key(&auth, "other.example", random)
                .unwrap();
        assert_ne!(out[16..], other[16..]);
    }

    #[test]
    fn crafted_prefix_and_validation() {
        let mut cfg = NodeConfig::default();
        cfg.host = "example.com".into();
        cfg.port = 443;
        cfg.username = "u".into();
        cfg.password = "p".into();
        cfg.tt_client_random_prefix = "a0b0/f0f0".into();
        let random = crafted_client_random(&cfg).unwrap().unwrap();
        assert_eq!(random[0] & 0xF0, 0xA0);
        assert_eq!(random[1] & 0xF0, 0xB0);
        // auth-key 短于 16B / IP host 无 SNI 明确报错。
        cfg.tt_client_random_prefix.clear();
        cfg.tt_client_random_auth_key = "00112233".into();
        assert!(validate_config(&cfg).is_err());
        cfg.tt_client_random_auth_key =
            "00112233445566778899aabbccddeeff".into();
        assert!(validate_config(&cfg).is_ok());
        cfg.host = "192.0.2.1".into();
        assert!(validate_config(&cfg).is_err());
        cfg.sni = "example.com".into();
        assert!(validate_config(&cfg).is_ok());
    }
}

#[cfg(test)]
mod udp_cap_tests {
    use super::*;

    /// 入站帧构造（无 app name，见 UdpFrameDecoder）。
    fn incoming_frame(payload: &[u8]) -> Vec<u8> {
        let body_len = 36 + payload.len();
        let mut out = Vec::with_capacity(4 + body_len);
        out.extend_from_slice(&(body_len as u32).to_be_bytes());
        let mut src = [0u8; 16];
        src[12..].copy_from_slice(&[8, 8, 8, 8]);
        out.extend_from_slice(&src);
        out.extend_from_slice(&53u16.to_be_bytes());
        let mut dst = [0u8; 16];
        dst[12..].copy_from_slice(&[10, 255, 0, 1]);
        out.extend_from_slice(&dst);
        out.extend_from_slice(&49152u16.to_be_bytes());
        out.extend_from_slice(payload);
        out
    }

    #[test]
    fn udp_payload_cap_matches_relay_cap() {
        // 与链式中继同口径，改一处须同步估算脚本。
        assert_eq!(
            MAX_TT_UDP_PAYLOAD,
            crate::front::MAX_RELAY_DATAGRAM
        );
        assert_eq!(MAX_TT_UDP_PAYLOAD, 16 * 1024);
        assert_eq!(MAX_TT_SESSIONS, 8);
    }

    #[test]
    fn decoder_drops_oversized_frame_keeps_mux() {
        let mut decoder = UdpFrameDecoder::new();
        // 超上限一字节：丢单帧、不报错（不杀复用流）。
        let oversized =
            incoming_frame(&vec![7u8; MAX_TT_UDP_PAYLOAD + 1]);
        assert!(decoder.push(&oversized).unwrap().is_empty());
        // 紧随其后的正常帧照常解出。
        let frames = decoder.push(&incoming_frame(b"dns")).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"dns");
        // 恰好上限放行。
        let exact =
            incoming_frame(&vec![9u8; MAX_TT_UDP_PAYLOAD]);
        let frames = decoder.push(&exact).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload.len(), MAX_TT_UDP_PAYLOAD);
    }

    #[test]
    fn decoder_oversized_frame_split_across_pushes() {
        // 超限帧分片到达：凑齐前不产出、凑齐后丢弃，
        // buf 不残留（驻留封顶帧长校验上限）。
        let mut decoder = UdpFrameDecoder::new();
        let oversized =
            incoming_frame(&vec![7u8; MAX_TT_UDP_PAYLOAD + 100]);
        let half = oversized.len() / 2;
        assert!(decoder.push(&oversized[..half]).unwrap().is_empty());
        assert!(decoder.push(&oversized[half..]).unwrap().is_empty());
        let frames = decoder.push(&incoming_frame(b"ok")).unwrap();
        assert_eq!(frames.len(), 1);
        assert_eq!(frames[0].payload, b"ok");
    }
}
