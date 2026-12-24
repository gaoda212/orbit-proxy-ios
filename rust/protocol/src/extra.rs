//! AnyTLS v2 / h2-connect（HTTP/2 CONNECT + CONNECT-UDP）/
//! Naive（naive+https HTTP/2、naive+quic HTTP/3）/ SSR
//! （origin/auth_sha1_v4/auth_aes128_*/auth_chain_a..f +
//! plain/http_simple/http_post/random_head/
//! tls1.2_ticket_auth/tls1.2_ticket_fastauth）的 Rust 客户端（自 Swift ExtraProtocols 迁移，
//! 与真实服务端互通验证见 docs/interop-testing.md）。
//!
//! 与旧 Swift 实现的差异（均为实测发现的真 bug 修复，Swift
//! 回退路径已同步）：
//! - Naive 是 HTTP/2（或 HTTP/3）CONNECT + padding 头 +
//!   前 8 次读写 PaddedData 填充帧，不是 HTTP/1.1 CONNECT
//!   裸流（旧实现与真实 Naive 服务端不互通）。
//! - AnyTLS UDP 是 sing-box UoT v2 connect 模式（目标
//!   sp.v2.udp-over-tcp.arpa + [1][socksaddr] 请求头 +
//!   uint16 长度帧），不是目标 "udp":0 的每包地址形。
//! - AnyTLS SYNACK 带 data 表示打开失败，必须报错；
//!   settings 带 padding-md5，cmdUpdatePaddingScheme
//!   下发的 scheme 存下供后续会话使用并按其整形首包。

use std::collections::{HashMap, VecDeque};
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, AtomicU32, Ordering};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use bytes::{Buf, Bytes, BytesMut};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::sync::mpsc;

use crate::chain::{BoxStream, ChunkReadHalf, ChunkWriteHalf, StreamAdapter};
use crate::config::{NodeConfig, ProtocolKind};
use crate::quic_client::SocketFactory;
use crate::tls_client::{TlsOptions, IO_TIMEOUT};

pub fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

/// SOCKS5 地址编码（ATYP + addr + port BE）。
pub fn socks_addr(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host
        .trim_start_matches('[')
        .trim_end_matches(']')
        .parse::<std::net::Ipv6Addr>()
    {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let name = host.as_bytes();
        if name.is_empty() || name.len() > 255 {
            return Err(format!("目标域名长度无效：{host}"));
        }
        out.push(0x03);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// 经 underlying 前置（若有）拨号到节点并叠 TLS。
/// required=Some("h2") 的协议（h2-connect/naive https）
/// ALPN 缺省只报 h2、显式 alpn 须含 h2 且协商结果须为
/// h2；AnyTLS required=None，按指纹缺省报
/// h2,http/1.1（none 时不发）。sni=off/预期证书名/
/// 指纹塑形统一走 TlsOptions::from_node。
async fn dial_tls(
    cfg: &NodeConfig,
    required: Option<&str>,
) -> Result<BoxStream, String> {
    let alpn = crate::tls_client::tcp_alpn(cfg, required, false)?;
    let base = crate::chain::dial_tcp(cfg, &cfg.host, cfg.port).await?;
    let opts = TlsOptions::from_node(cfg, alpn);
    let tls =
        crate::tls_client::tls_wrap(base, cfg.tls_connect_name(), &opts)
            .await?;
    // ALPN 协商结果校验：h2 协议若服务端没选 h2（如只回
    // http/1.1），继续发 h2 preface 只会得到晦涩失败。
    if let Some(want) = required {
        let (_, conn) = tls.get_ref();
        match conn.alpn_protocol() {
            Some(got) if got == want.as_bytes() => {}
            other => {
                return Err(format!(
                    "服务端未协商 ALPN {want}（得到 {}），节点可能不是该协议服务端",
                    other
                        .map(|p| String::from_utf8_lossy(p).into_owned())
                        .unwrap_or_else(|| "无".into())
                ));
            }
        }
    }
    Ok(Box::pin(tls))
}

fn auth_header(cfg: &NodeConfig) -> Option<String> {
    if cfg.username.is_empty() && cfg.password.is_empty() {
        None
    } else {
        Some(crate::trusttunnel::basic_auth_header(
            &cfg.username,
            &cfg.password,
        ))
    }
}

/// TCP 分派（legacy_pump 调用）。
pub async fn connect_stream(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
    socket_factory: Option<SocketFactory>,
) -> Result<BoxStream, String> {
    match cfg.protocol {
        ProtocolKind::Anytls => anytls_connect(cfg, host, port).await,
        ProtocolKind::H2connect => h2_connect(cfg, host, port).await,
        ProtocolKind::Naive => {
            naive_connect(cfg, host, port, socket_factory).await
        }
        ProtocolKind::Ssh => crate::ssh::connect_stream(cfg, host, port).await,
        ProtocolKind::Ssr => ssr_connect(cfg, host, port).await,
        other => Err(format!("extra 不分派 {other:?}")),
    }
}

/// UDP 会话统一形状（legacy_pump 调用）。
pub enum ExtraUdp {
    Anytls(AnytlsUdp),
    H2(H2Udp),
    Ssr(crate::shadowsocks::SsUdp),
}

impl ExtraUdp {
    pub async fn send_to(
        &self,
        host: &str,
        port: u16,
        data: &[u8],
    ) -> Result<(), String> {
        match self {
            ExtraUdp::Anytls(u) => u.send(data).await,
            ExtraUdp::H2(u) => u.send(data).await,
            ExtraUdp::Ssr(u) => u.send_to(host, port, data).await,
        }
    }
    pub async fn recv(&self) -> Result<(String, u16, Vec<u8>), String> {
        match self {
            ExtraUdp::Anytls(u) => {
                u.recv().await.map(|d| (String::new(), 0, d))
            }
            ExtraUdp::H2(u) => u.recv().await.map(|d| (String::new(), 0, d)),
            ExtraUdp::Ssr(u) => u.recv().await,
        }
    }
}

pub async fn open_udp(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
) -> Result<ExtraUdp, String> {
    match cfg.protocol {
        ProtocolKind::Anytls => {
            Ok(ExtraUdp::Anytls(anytls_open_udp(cfg, host, port).await?))
        }
        ProtocolKind::H2connect => {
            Ok(ExtraUdp::H2(h2_open_udp(cfg, host, port).await?))
        }
        ProtocolKind::Ssr => {
            Ok(ExtraUdp::Ssr(ssr_open_udp(cfg).await?))
        }
        ProtocolKind::Naive => Err(
            "naive UDP 未实现（NaiveProxy 无 UDP 中继线格式）".into(),
        ),
        ProtocolKind::Ssh => {
            Err("ssh 无 UDP 中继（手册一致）".into())
        }
        other => Err(format!("extra UDP 不分派 {other:?}")),
    }
}

// MARK: - HTTP/2 CONNECT / Naive padding / CONNECT-UDP

/// NaiveProxy PaddedData 读侧状态机：前 8 个填充单元
/// [size_hi][size_lo][padding_size][data][zeros]，之后裸流。
/// 单元可跨 DATA 帧拆分/合并，故按字节流解析。
#[derive(Default)]
struct PaddingReader {
    enabled: bool,
    remaining: usize,
    buf: VecDeque<u8>,
    queue: VecDeque<Vec<u8>>,
    /// 当前单元待读：(剩余数据, 剩余填充)；None=等 3 字节头。
    current: Option<(usize, usize)>,
    data: Vec<u8>,
}

impl PaddingReader {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            remaining: if enabled { 8 } else { 0 },
            ..Default::default()
        }
    }
    fn feed(&mut self, bytes: &[u8]) {
        if !self.enabled {
            self.push_bare(bytes);
            return;
        }
        self.buf.extend(bytes.iter().copied());
        loop {
            if self.remaining == 0 && self.current.is_none() {
                if !self.buf.is_empty() {
                    let rest: Vec<u8> = self.buf.drain(..).collect();
                    self.push_bare(&rest);
                }
                return;
            }
            match self.current {
                None => {
                    if self.buf.len() < 3 {
                        return;
                    }
                    let hi = self.buf.pop_front().unwrap() as usize;
                    let lo = self.buf.pop_front().unwrap() as usize;
                    let pad = self.buf.pop_front().unwrap() as usize;
                    self.current = Some(((hi << 8) | lo, pad));
                    self.data.clear();
                }
                Some((want, pad)) => {
                    let take = want.min(self.buf.len());
                    self.data.extend(self.buf.drain(..take));
                    let want = want - take;
                    if want > 0 {
                        self.current = Some((want, pad));
                        return;
                    }
                    let skip = pad.min(self.buf.len());
                    self.buf.drain(..skip);
                    let pad = pad - skip;
                    if pad > 0 {
                        self.current = Some((0, pad));
                        return;
                    }
                    self.current = None;
                    self.remaining -= 1;
                    if !self.data.is_empty() {
                        self.queue
                            .push_back(std::mem::take(&mut self.data));
                    }
                }
            }
        }
    }
    /// 裸流字节合并进队尾块，避免逐字节 DATA 帧产生
    /// 1 字节块向上交付（块边界无语义）。
    fn push_bare(&mut self, bytes: &[u8]) {
        if bytes.is_empty() {
            return;
        }
        match self.queue.back_mut() {
            Some(last) => last.extend_from_slice(bytes),
            None => self.queue.push_back(bytes.to_vec()),
        }
    }
    fn pop(&mut self) -> Option<Bytes> {
        self.queue.pop_front().map(Bytes::from)
    }
}

/// NaiveProxy PaddedData 写侧：前 8 次写填充，之后裸流。
struct PaddingWriter {
    enabled: bool,
    remaining: usize,
}

impl PaddingWriter {
    fn new(enabled: bool) -> Self {
        Self {
            enabled,
            remaining: if enabled { 8 } else { 0 },
        }
    }
    fn wrap(&mut self, data: &[u8]) -> Vec<Bytes> {
        if !self.enabled || self.remaining == 0 {
            return vec![Bytes::copy_from_slice(data)];
        }
        let mut out = Vec::new();
        for chunk in data.chunks(65535) {
            if self.remaining == 0 {
                out.push(Bytes::copy_from_slice(chunk));
                continue;
            }
            self.remaining -= 1;
            let pad = (crate::random_u32() % 256) as usize;
            let mut unit = Vec::with_capacity(3 + chunk.len() + pad);
            unit.push((chunk.len() >> 8) as u8);
            unit.push((chunk.len() & 0xFF) as u8);
            unit.push(pad as u8);
            unit.extend_from_slice(chunk);
            unit.resize(unit.len() + pad, 0);
            out.push(Bytes::from(unit));
        }
        out
    }
}

struct H2ReadHalf {
    recv: h2::RecvStream,
    padding: PaddingReader,
    eof: bool,
}

impl ChunkReadHalf for H2ReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, String>> + Send + '_>>
    {
        Box::pin(async move {
            loop {
                if let Some(chunk) = self.padding.pop() {
                    return Ok(Some(chunk));
                }
                if self.eof {
                    return Ok(None);
                }
                match self.recv.data().await {
                    Some(Ok(bytes)) => {
                        let len = bytes.len();
                        let _ = self.recv.flow_control().release_capacity(len);
                        self.padding.feed(&bytes);
                    }
                    Some(Err(e)) => {
                        return Err(format!("HTTP/2 接收失败：{e}"))
                    }
                    None => {
                        self.eof = true;
                    }
                }
            }
        })
    }
}

struct H2WriteHalf {
    send: h2::SendStream<Bytes>,
    padding: PaddingWriter,
    closed: bool,
}

impl H2WriteHalf {
    async fn send_bytes(&mut self, mut rest: Bytes) -> Result<(), String> {
        while !rest.is_empty() {
            self.send.reserve_capacity(rest.len());
            let capacity = futures::future::poll_fn(|cx| {
                self.send.poll_capacity(cx)
            })
            .await;
            match capacity {
                Some(Ok(0)) => tokio::task::yield_now().await,
                Some(Ok(cap)) => {
                    let part = rest.split_to(cap.min(rest.len()));
                    self.send
                        .send_data(part, false)
                        .map_err(|e| format!("HTTP/2 发送失败：{e}"))?;
                }
                Some(Err(e)) => {
                    return Err(format!("HTTP/2 流控失败：{e}"))
                }
                None => return Err("HTTP/2 流已关闭".into()),
            }
        }
        Ok(())
    }
}

impl ChunkWriteHalf for H2WriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.closed {
                return Err("HTTP/2 写方向已关闭".into());
            }
            for unit in self.padding.wrap(data) {
                self.send_bytes(unit).await?;
            }
            Ok(())
        })
    }
    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if !self.closed {
                self.closed = true;
                let _ = self.send.send_data(Bytes::new(), true);
            }
        })
    }
}

/// h2 CONNECT 建连（h2-connect 与 naive+https 共用）：
/// naive=true 时带 padding 头，响应也带 padding 头才启用
/// PaddedData 填充（协议 opt-in 语义）；响应无 padding 头
/// 说明对端是普通 h2 代理，按裸 CONNECT 互通不填充。
async fn h2_connect_inner(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
    naive: bool,
) -> Result<BoxStream, String> {
    let stream = dial_tls(cfg, Some("h2")).await?;
    let (mut send_request, connection) =
        tokio::time::timeout(
            IO_TIMEOUT,
            crate::tls_client::h2_client_builder().handshake(stream),
        )
            .await
            .map_err(|_| "HTTP/2 握手超时".to_string())?
            .map_err(|e| format!("HTTP/2 握手失败：{e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let target = authority(host, port);
    let mut builder = http::Request::builder()
        .method("CONNECT")
        .uri(target.clone());
    if let Some(auth) = auth_header(cfg) {
        builder = builder.header("proxy-authorization", auth);
    }
    let want_padding = naive && cfg.naive_padding;
    if want_padding {
        builder = builder.header("padding", naive_padding_header(16, 32));
    }
    let request = builder
        .body(())
        .map_err(|e| format!("构造 CONNECT 请求失败：{e}"))?;
    let (response, send_stream) = send_request
        .send_request(request, false)
        .map_err(|e| format!("发送 CONNECT 请求失败：{e}"))?;
    let response = tokio::time::timeout(IO_TIMEOUT, response)
        .await
        .map_err(|_| "CONNECT 响应超时".to_string())?
        .map_err(|e| format!("CONNECT 响应失败：{e}"))?;
    if response.status().as_u16() != 200 {
        return Err(format!(
            "CONNECT 被拒（HTTP {}，目标 {target}）",
            response.status().as_u16()
        ));
    }
    let padding_enabled =
        want_padding && response.headers().contains_key("padding");
    if naive && want_padding && !padding_enabled {
        // 对端未宣告 padding 能力：按协议 opt-in 裸流互通，
        // 不是静默降级（padding 只影响流量形态不影响语义）。
    }
    let read_half = H2ReadHalf {
        recv: response.into_body(),
        padding: PaddingReader::new(padding_enabled),
        eof: false,
    };
    let write_half = H2WriteHalf {
        send: send_stream,
        padding: PaddingWriter::new(padding_enabled),
        closed: false,
    };
    Ok(Box::pin(StreamAdapter::new(read_half, write_half)))
}

fn naive_padding_header(min: usize, max: usize) -> String {
    // 非 Huffman 编码符号序列，长度随机（请求 16-32）。
    const SYMBOLS: &[u8] = b"!#$%&*+,-./0123456789:;<=>?@ABC";
    let len = min + (crate::random_u32() as usize % (max - min + 1));
    (0..len)
        .map(|_| {
            SYMBOLS[crate::random_u32() as usize % SYMBOLS.len()] as char
        })
        .collect()
}

async fn h2_connect(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
) -> Result<BoxStream, String> {
    h2_connect_inner(cfg, host, port, false).await
}

async fn naive_connect(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
    socket_factory: Option<SocketFactory>,
) -> Result<BoxStream, String> {
    match cfg.transport.to_ascii_lowercase().as_str() {
        "" | "https" | "tcp" => h2_connect_inner(cfg, host, port, true).await,
        "quic" => naive_quic_connect(cfg, host, port, socket_factory).await,
        other => Err(format!(
            "naive transport={other} 未实现（支持 https/quic）"
        )),
    }
}

/// naive+quic：HTTP/3 classic CONNECT + padding 头 +
/// PaddedData。classic CONNECT 走 masque::classic_connect
/// 原生帧实现（h3 crate 伪头 bug，sing-box 实测）。
async fn naive_quic_connect(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
    socket_factory: Option<SocketFactory>,
) -> Result<BoxStream, String> {
    let mut headers = Vec::new();
    if let Some(auth) = auth_header(cfg) {
        headers.push(("proxy-authorization".to_string(), auth));
    }
    if cfg.naive_padding {
        headers.push((
            "padding".to_string(),
            naive_padding_header(16, 32),
        ));
    }
    let stream = crate::masque::classic_connect(
        cfg,
        socket_factory,
        &authority(host, port),
        &headers,
    )
    .await?;
    if stream.status != 200 {
        return Err(format!(
            "naive CONNECT 被拒（HTTP {}）",
            stream.status
        ));
    }
    let padding_enabled = cfg.naive_padding
        && stream
            .headers
            .iter()
            .any(|(name, _)| name.eq_ignore_ascii_case("padding"));
    let read_half = H3ReadHalf {
        recv: stream.recv,
        padding: PaddingReader::new(padding_enabled),
        eof: false,
        _keepalive: stream.keepalive,
    };
    let write_half = H3WriteHalf {
        send: stream.send,
        padding: PaddingWriter::new(padding_enabled),
        closed: false,
    };
    Ok(Box::pin(StreamAdapter::new(read_half, write_half)))
}

struct H3ReadHalf {
    recv: crate::masque::RawH3Recv,
    padding: PaddingReader,
    eof: bool,
    _keepalive: crate::masque::RawH3Keepalive,
}

impl ChunkReadHalf for H3ReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, String>> + Send + '_>>
    {
        Box::pin(async move {
            loop {
                if let Some(chunk) = self.padding.pop() {
                    return Ok(Some(chunk));
                }
                if self.eof {
                    return Ok(None);
                }
                match self.recv.next_data().await {
                    Ok(Some(bytes)) => {
                        self.padding.feed(&bytes);
                    }
                    Ok(None) => self.eof = true,
                    Err(e) => return Err(e),
                }
            }
        })
    }
}

struct H3WriteHalf {
    send: quinn::SendStream,
    padding: PaddingWriter,
    closed: bool,
}

impl ChunkWriteHalf for H3WriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.closed {
                return Err("HTTP/3 写方向已关闭".into());
            }
            for unit in self.padding.wrap(data) {
                self.send
                    .write_all(&crate::masque::h3_data_frame(&unit))
                    .await
                    .map_err(|e| format!("HTTP/3 发送失败：{e}"))?;
            }
            Ok(())
        })
    }
    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if !self.closed {
                self.closed = true;
                let _ = self.send.finish();
            }
        })
    }
}

// MARK: - h2 CONNECT-UDP（RFC 9298/9297 capsule）

pub fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1_073_741_824 {
        out.extend_from_slice(&((value as u32) | 0x8000_0000).to_be_bytes());
    } else {
        out.extend_from_slice(
            &(value | 0xC000_0000_0000_0000).to_be_bytes(),
        );
    }
}

pub fn decode_varint(data: &[u8]) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let length = 1usize << (first >> 6);
    if data.len() < length {
        return None;
    }
    let mut value = (first & 0x3F) as u64;
    for byte in &data[1..length] {
        value = (value << 8) | *byte as u64;
    }
    Some((value, length))
}

/// CONNECT-UDP 路径：目标主机 percent-encode（IPv6 的冒号
/// 必须编码，否则 URI 路径非法）。
pub fn connect_udp_path(host: &str, port: u16) -> String {
    let host = host.trim_start_matches('[').trim_end_matches(']');
    let mut encoded = String::new();
    for byte in host.bytes() {
        if byte.is_ascii_alphanumeric()
            || matches!(byte, b'-' | b'.' | b'_' | b'~')
        {
            encoded.push(byte as char);
        } else {
            encoded.push_str(&format!("%{byte:02X}"));
        }
    }
    format!("/.well-known/masque/udp/{encoded}/{port}/")
}

pub fn encode_datagram_capsule(payload: &[u8]) -> Vec<u8> {
    let mut body = Vec::with_capacity(payload.len() + 1);
    encode_varint(0, &mut body); // context ID 0
    body.extend_from_slice(payload);
    let mut out = Vec::with_capacity(body.len() + 4);
    encode_varint(0, &mut out); // capsule type DATAGRAM
    encode_varint(body.len() as u64, &mut out);
    out.extend_from_slice(&body);
    out
}

/// 从缓冲解析完整 capsule，返回 (context 0 数据报, 剩余字节)。
pub fn parse_capsules(buffer: &[u8]) -> (Vec<Vec<u8>>, usize) {
    let mut offset = 0;
    let mut datagrams = Vec::new();
    while let Some((ty, n1)) = decode_varint(&buffer[offset..]) {
        let Some((len, n2)) = decode_varint(&buffer[offset + n1..]) else {
            break;
        };
        let header = n1 + n2;
        let total = header + len as usize;
        if offset + total > buffer.len() {
            break;
        }
        let body = &buffer[offset + header..offset + total];
        if ty == 0 {
            if let Some((context, used)) = decode_varint(body) {
                if context == 0 && used <= body.len() {
                    datagrams.push(body[used..].to_vec());
                }
            }
        }
        offset += total;
    }
    (datagrams, offset)
}

pub struct H2Udp {
    send: tokio::sync::Mutex<h2::SendStream<Bytes>>,
    recv: tokio::sync::Mutex<H2UdpRecv>,
}

struct H2UdpRecv {
    recv: h2::RecvStream,
    buffer: Vec<u8>,
    queue: VecDeque<Vec<u8>>,
    eof: bool,
}

impl H2Udp {
    async fn send(&self, data: &[u8]) -> Result<(), String> {
        let capsule = Bytes::from(encode_datagram_capsule(data));
        let mut send = self.send.lock().await;
        let mut rest = capsule;
        while !rest.is_empty() {
            send.reserve_capacity(rest.len());
            let capacity =
                futures::future::poll_fn(|cx| send.poll_capacity(cx)).await;
            match capacity {
                Some(Ok(0)) => tokio::task::yield_now().await,
                Some(Ok(cap)) => {
                    let part = rest.split_to(cap.min(rest.len()));
                    send.send_data(part, false)
                        .map_err(|e| format!("CONNECT-UDP 发送失败：{e}"))?;
                }
                Some(Err(e)) => {
                    return Err(format!("CONNECT-UDP 流控失败：{e}"))
                }
                None => return Err("CONNECT-UDP 流已关闭".into()),
            }
        }
        Ok(())
    }
    async fn recv(&self) -> Result<Vec<u8>, String> {
        let mut state = self.recv.lock().await;
        loop {
            if let Some(d) = state.queue.pop_front() {
                return Ok(d);
            }
            if state.eof {
                return Err("CONNECT-UDP 会话已关闭".into());
            }
            match state.recv.data().await {
                Some(Ok(bytes)) => {
                    let len = bytes.len();
                    let _ = state.recv.flow_control().release_capacity(len);
                    state.buffer.extend_from_slice(&bytes);
                    if state.buffer.len() > 1024 * 1024 {
                        return Err("CONNECT-UDP capsule 缓冲溢出".into());
                    }
                    let (datagrams, used) = parse_capsules(&state.buffer);
                    state.buffer.drain(..used);
                    state.queue.extend(datagrams);
                }
                Some(Err(e)) => {
                    return Err(format!("CONNECT-UDP 接收失败：{e}"))
                }
                None => state.eof = true,
            }
        }
    }
}

async fn h2_open_udp(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
) -> Result<H2Udp, String> {
    let stream = dial_tls(cfg, Some("h2")).await?;
    let (mut send_request, connection) =
        tokio::time::timeout(
            IO_TIMEOUT,
            crate::tls_client::h2_client_builder().handshake(stream),
        )
            .await
            .map_err(|_| "HTTP/2 握手超时".to_string())?
            .map_err(|e| format!("HTTP/2 握手失败：{e}"))?;
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let uri = format!(
        "https://{}{}",
        authority(&cfg.host, cfg.port),
        connect_udp_path(host, port)
    );
    let mut builder = http::Request::builder()
        .method("CONNECT")
        .uri(uri)
        .header("capsule-protocol", "?1");
    if let Some(auth) = auth_header(cfg) {
        builder = builder.header("proxy-authorization", auth);
    }
    let mut request = builder
        .body(())
        .map_err(|e| format!("构造 CONNECT-UDP 请求失败：{e}"))?;
    request
        .extensions_mut()
        .insert(h2::ext::Protocol::from_static("connect-udp"));
    let (response, send_stream) = send_request
        .send_request(request, false)
        .map_err(|e| format!("发送 CONNECT-UDP 请求失败：{e}"))?;
    let response = tokio::time::timeout(IO_TIMEOUT, response)
        .await
        .map_err(|_| "CONNECT-UDP 响应超时".to_string())?
        .map_err(|e| format!("CONNECT-UDP 响应失败：{e}"))?;
    if !(200..300).contains(&response.status().as_u16()) {
        return Err(format!(
            "CONNECT-UDP 被拒（HTTP {}，服务端可能未启用扩展 CONNECT）",
            response.status().as_u16()
        ));
    }
    Ok(H2Udp {
        send: tokio::sync::Mutex::new(send_stream),
        recv: tokio::sync::Mutex::new(H2UdpRecv {
            recv: response.into_body(),
            buffer: Vec::new(),
            queue: VecDeque::new(),
            eof: false,
        }),
    })
}

// MARK: - AnyTLS v2

const ANYTLS_DEFAULT_SCHEME: &str = "stop=8\n0=30-30\n1=100-400\n2=400-500,c,500-1000,c,500-1000,c,500-1000,c,500-1000\n3=9-9,500-1000\n4=500-1000\n5=500-1000\n6=500-1000\n7=500-1000";
const ANYTLS_MAX_STREAMS: usize = 32;
/// 每流事件队列上限（块）：慢消费者时读泵 await 背压
/// 整个 session，不无界积压（隧道 ~50MB 预算）。
const ANYTLS_STREAM_QUEUE: usize = 16;
/// 全局 pooled session 总量上限（跨节点 key）；超限
/// 新建非 pooled session，连接语义不变、流结束即关。
const ANYTLS_MAX_POOLED: usize = 16;
/// 服务端 padding scheme 缓存 key 上限；满时清表
/// （后续会话回落默认 scheme 并重新学习）。
const ANYTLS_MAX_SCHEMES: usize = 16;

#[derive(Clone, Debug)]
enum SchemeSegment {
    Range(usize, usize),
    Check,
}

#[derive(Clone, Debug)]
struct PaddingScheme {
    text: String,
    stop: usize,
    rules: HashMap<usize, Vec<SchemeSegment>>,
}

impl PaddingScheme {
    fn parse(text: &str) -> Option<Self> {
        let mut stop = 0usize;
        let mut rules = HashMap::new();
        for line in text.lines() {
            let (key, value) = line.split_once('=')?;
            let key = key.trim();
            let value = value.trim();
            if key == "stop" {
                stop = value.parse().ok()?;
                continue;
            }
            let index: usize = key.parse().ok()?;
            let mut segments = Vec::new();
            for part in value.split(',') {
                let part = part.trim();
                if part == "c" {
                    segments.push(SchemeSegment::Check);
                } else if let Some((a, b)) = part.split_once('-') {
                    segments.push(SchemeSegment::Range(
                        a.trim().parse().ok()?,
                        b.trim().parse().ok()?,
                    ));
                } else {
                    return None;
                }
            }
            rules.insert(index, segments);
        }
        Some(Self {
            text: text.to_string(),
            stop,
            rules,
        })
    }
    fn default_scheme() -> Self {
        Self::parse(ANYTLS_DEFAULT_SCHEME).unwrap()
    }
    fn md5_hex(&self) -> String {
        md5_hex(self.text.as_bytes())
    }
    fn padding0_len(&self) -> usize {
        match self.rules.get(&0).and_then(|r| r.first()) {
            Some(SchemeSegment::Range(min, max)) => {
                rand_range(*min, *max)
            }
            _ => 0,
        }
    }
}

fn rand_range(min: usize, max: usize) -> usize {
    if max <= min {
        min
    } else {
        min + (crate::random_u32() as usize % (max - min + 1))
    }
}

/// MD5（仅 anytls padding-md5 用，RFC 1321）。
pub fn md5_hex(data: &[u8]) -> String {
    const S: [u32; 64] = [
        7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22, 7, 12, 17, 22,
        5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20, 5, 9, 14, 20,
        4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23, 4, 11, 16, 23,
        6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21, 6, 10, 15, 21,
    ];
    const K: [u32; 64] = [
        0xd76aa478, 0xe8c7b756, 0x242070db, 0xc1bdceee,
        0xf57c0faf, 0x4787c62a, 0xa8304613, 0xfd469501,
        0x698098d8, 0x8b44f7af, 0xffff5bb1, 0x895cd7be,
        0x6b901122, 0xfd987193, 0xa679438e, 0x49b40821,
        0xf61e2562, 0xc040b340, 0x265e5a51, 0xe9b6c7aa,
        0xd62f105d, 0x02441453, 0xd8a1e681, 0xe7d3fbc8,
        0x21e1cde6, 0xc33707d6, 0xf4d50d87, 0x455a14ed,
        0xa9e3e905, 0xfcefa3f8, 0x676f02d9, 0x8d2a4c8a,
        0xfffa3942, 0x8771f681, 0x6d9d6122, 0xfde5380c,
        0xa4beea44, 0x4bdecfa9, 0xf6bb4b60, 0xbebfbc70,
        0x289b7ec6, 0xeaa127fa, 0xd4ef3085, 0x04881d05,
        0xd9d4d039, 0xe6db99e5, 0x1fa27cf8, 0xc4ac5665,
        0xf4292244, 0x432aff97, 0xab9423a7, 0xfc93a039,
        0x655b59c3, 0x8f0ccc92, 0xffeff47d, 0x85845dd1,
        0x6fa87e4f, 0xfe2ce6e0, 0xa3014314, 0x4e0811a1,
        0xf7537e82, 0xbd3af235, 0x2ad7d2bb, 0xeb86d391,
    ];
    let mut msg = data.to_vec();
    let bit_len = (data.len() as u64) * 8;
    msg.push(0x80);
    while msg.len() % 64 != 56 {
        msg.push(0);
    }
    msg.extend_from_slice(&bit_len.to_le_bytes());
    let (mut a0, mut b0, mut c0, mut d0) =
        (0x67452301u32, 0xefcdab89u32, 0x98badcfeu32, 0x10325476u32);
    for chunk in msg.chunks(64) {
        let mut m = [0u32; 16];
        for i in 0..16 {
            m[i] = u32::from_le_bytes([
                chunk[i * 4],
                chunk[i * 4 + 1],
                chunk[i * 4 + 2],
                chunk[i * 4 + 3],
            ]);
        }
        let (mut a, mut b, mut c, mut d) = (a0, b0, c0, d0);
        for i in 0..64 {
            let (f, g) = match i / 16 {
                0 => ((b & c) | (!b & d), i),
                1 => ((d & b) | (!d & c), (5 * i + 1) % 16),
                2 => (b ^ c ^ d, (3 * i + 5) % 16),
                _ => (c ^ (b | !d), (7 * i) % 16),
            };
            let tmp = d;
            d = c;
            c = b;
            b = b.wrapping_add(
                a.wrapping_add(f)
                    .wrapping_add(K[i])
                    .wrapping_add(m[g])
                    .rotate_left(S[i]),
            );
            a = tmp;
        }
        a0 = a0.wrapping_add(a);
        b0 = b0.wrapping_add(b);
        c0 = c0.wrapping_add(c);
        d0 = d0.wrapping_add(d);
    }
    let mut out = String::new();
    for v in [a0, b0, c0, d0] {
        for byte in v.to_le_bytes() {
            out.push_str(&format!("{byte:02x}"));
        }
    }
    out
}

fn anytls_frame(cmd: u8, stream_id: u32, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(7 + payload.len());
    out.push(cmd);
    out.extend_from_slice(&stream_id.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

enum AnytlsMsg {
    Open,
    Data(Bytes),
    Eof,
    Error(String),
}

struct AnytlsWriter {
    write: tokio::io::WriteHalf<BoxStream>,
    scheme: PaddingScheme,
    packet_index: usize,
}

impl AnytlsWriter {
    /// 按 padding scheme 整形一次逻辑写（分包/填充）。
    /// packet 0（认证）由调用方构造 padding0 后直写，
    /// 此处从 packet 1 起整形。
    async fn write_shaped(&mut self, data: &[u8]) -> Result<(), String> {
        let index = self.packet_index;
        self.packet_index += 1;
        let Some(segments) = self
            .scheme
            .rules
            .get(&index)
            .filter(|_| index < self.scheme.stop)
            .cloned()
        else {
            return self.write_raw(data).await;
        };
        let mut offset = 0usize;
        for segment in &segments {
            match segment {
                SchemeSegment::Check => {
                    if offset >= data.len() {
                        return Ok(());
                    }
                }
                SchemeSegment::Range(min, max) => {
                    if offset >= data.len() {
                        // 数据已发完仍有填充段：发 cmdWaste
                        // 填充到段尺寸（c 检查点会在此之前返回）。
                        let target = rand_range(*min, *max);
                        if target > 7 {
                            let waste = anytls_frame(
                                0,
                                0,
                                &vec![0u8; target - 7],
                            );
                            self.write_raw(&waste).await?;
                        }
                        continue;
                    }
                    let target = rand_range(*min, *max).max(1);
                    let remaining = data.len() - offset;
                    if remaining <= target {
                        // 末段：数据不足目标尺寸时以 cmdWaste
                        // 补齐（仅当补齐帧放得下）。
                        let mut packet = data[offset..].to_vec();
                        if target > packet.len() + 7 {
                            let waste_len = target - packet.len() - 7;
                            packet.extend_from_slice(&anytls_frame(
                                0,
                                0,
                                &vec![0u8; waste_len],
                            ));
                        }
                        self.write_raw(&packet).await?;
                        offset = data.len();
                    } else {
                        self.write_raw(&data[offset..offset + target])
                            .await?;
                        offset += target;
                    }
                }
            }
        }
        if offset < data.len() {
            self.write_raw(&data[offset..]).await?;
        }
        Ok(())
    }
    async fn write_raw(&mut self, data: &[u8]) -> Result<(), String> {
        self.write
            .write_all(data)
            .await
            .map_err(|e| format!("anytls 发送失败：{e}"))?;
        self.write
            .flush()
            .await
            .map_err(|e| format!("anytls 发送失败：{e}"))
    }
}

struct AnytlsSession {
    writer: Arc<tokio::sync::Mutex<AnytlsWriter>>,
    streams: Mutex<HashMap<u32, mpsc::Sender<AnytlsMsg>>>,
    next_id: AtomicU32,
    closed: AtomicBool,
    last_used: Mutex<Instant>,
    key: String,
    pooled: bool,
    idle_timeout: Duration,
}

/// 服务端下发的 padding scheme（按节点 key 存，后续会话用）。
static ANYTLS_SCHEMES: Mutex<Option<HashMap<String, PaddingScheme>>> =
    Mutex::new(None);
/// reuse=true 的会话池（按节点 key）。
static ANYTLS_POOL: Mutex<Option<HashMap<String, Vec<Arc<AnytlsSession>>>>> =
    Mutex::new(None);

fn anytls_key(cfg: &NodeConfig) -> String {
    let digest = sha2::Sha256::digest(cfg.password.as_bytes());
    format!(
        "{}:{}:{}:{}:{}:{}:{:?}:{}:{}",
        cfg.host,
        cfg.port,
        cfg.sni,
        cfg.cert_verify_name,
        cfg.skip_cert_verify,
        cfg.pin_sha256,
        cfg.effective_client_fingerprint(),
        cfg.alpn.join(","),
        digest.iter().map(|b| format!("{b:02x}")).collect::<String>()
    )
}

fn anytls_scheme_for(key: &str) -> PaddingScheme {
    let guard = ANYTLS_SCHEMES.lock().unwrap();
    guard
        .as_ref()
        .and_then(|m| m.get(key).cloned())
        .unwrap_or_else(PaddingScheme::default_scheme)
}

impl AnytlsSession {
    fn is_closed(&self) -> bool {
        self.closed.load(Ordering::SeqCst)
    }
    fn stream_count(&self) -> usize {
        self.streams.lock().unwrap().len()
    }
    async fn send_frame(
        &self,
        cmd: u8,
        stream_id: u32,
        payload: &[u8],
    ) -> Result<(), String> {
        if self.is_closed() {
            return Err("anytls 会话已关闭".into());
        }
        let frame = anytls_frame(cmd, stream_id, payload);
        let mut writer = self.writer.lock().await;
        writer.write_shaped(&frame).await
    }
    fn unregister(self: &Arc<Self>, stream_id: u32) {
        self.streams.lock().unwrap().remove(&stream_id);
        *self.last_used.lock().unwrap() = Instant::now();
        if self.stream_count() == 0 {
            if self.pooled {
                self.schedule_idle_close();
            } else {
                self.close();
            }
        }
    }
    fn schedule_idle_close(self: &Arc<Self>) {
        let session = self.clone();
        tokio::spawn(async move {
            tokio::time::sleep(session.idle_timeout).await;
            if session.stream_count() == 0
                && session.last_used.lock().unwrap().elapsed()
                    >= session.idle_timeout
            {
                session.close();
                let mut guard = ANYTLS_POOL.lock().unwrap();
                if let Some(map) = guard.as_mut() {
                    if let Some(list) = map.get_mut(&session.key) {
                        list.retain(|s| !Arc::ptr_eq(s, &session));
                    }
                    anytls_pool_cleanup(map);
                }
            }
        });
    }
    fn close(&self) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shutdown_write();
        let streams: Vec<_> =
            self.streams.lock().unwrap().drain().map(|(_, tx)| tx).collect();
        for tx in streams {
            // 同步上下文 try_send：队列满时丢弃终局事件，
            // sender 已摘除，消费者排空后得通道关闭=EOF。
            let _ = tx.try_send(AnytlsMsg::Eof);
        }
    }
    fn shutdown_write(&self) {
        // 同步上下文关 socket：spawn 任务 shutdown 写半部，
        // 读泵随之 EOF 退出（否则空闲会话 socket 泄漏）。
        if let Ok(handle) = tokio::runtime::Handle::try_current() {
            let writer = self.writer.clone();
            handle.spawn(async move {
                let mut writer = writer.lock().await;
                let _ = writer.write.shutdown().await;
            });
        }
    }
    fn fail_all(&self, error: &str) {
        if self.closed.swap(true, Ordering::SeqCst) {
            return;
        }
        self.shutdown_write();
        let streams: Vec<_> =
            self.streams.lock().unwrap().drain().map(|(_, tx)| tx).collect();
        for tx in streams {
            let _ = tx.try_send(AnytlsMsg::Error(error.to_string()));
        }
    }
}

/// 新建 anytls 会话：TLS + 认证 + settings，起读泵。
async fn anytls_new_session(
    cfg: &NodeConfig,
    pooled: bool,
) -> Result<Arc<AnytlsSession>, String> {
    let key = anytls_key(cfg);
    let scheme = anytls_scheme_for(&key);
    let stream = dial_tls(cfg, None).await?;
    let (mut read, write) = tokio::io::split(stream);
    let idle_timeout = if cfg.anytls_idle_timeout == 0 {
        Duration::from_secs(60)
    } else {
        Duration::from_secs(cfg.anytls_idle_timeout)
    };
    let session = Arc::new(AnytlsSession {
        writer: Arc::new(tokio::sync::Mutex::new(AnytlsWriter {
            write,
            scheme: scheme.clone(),
            packet_index: 0,
        })),
        streams: Mutex::new(HashMap::new()),
        next_id: AtomicU32::new(1),
        closed: AtomicBool::new(false),
        last_used: Mutex::new(Instant::now()),
        key: key.clone(),
        pooled,
        idle_timeout,
    });
    // 认证包（packet 0）：sha256(password) + padding0。
    let mut auth = sha2::Sha256::digest(cfg.password.as_bytes()).to_vec();
    let padding0 = scheme.padding0_len();
    auth.extend_from_slice(&(padding0 as u16).to_be_bytes());
    auth.resize(auth.len() + padding0, 0);
    {
        let mut writer = session.writer.lock().await;
        writer.packet_index = 1;
        writer.write_raw(&auth).await?;
    }
    // settings 随首个流的 SYN/PSH 一起发（packet 1），
    // 由 open_stream 的首帧批次完成；此处只存待发标记
    // ——用 next_id==1 且 streams 为空判断首开。
    let reader_session = session.clone();
    tokio::spawn(async move {
        let mut head = [0u8; 7];
        loop {
            if reader_session.is_closed() {
                return;
            }
            match read.read_exact(&mut head).await {
                Ok(_) => {}
                Err(e) => {
                    if !reader_session.is_closed() {
                        reader_session
                            .fail_all(&format!("anytls 读取失败：{e}"));
                    }
                    return;
                }
            }
            let cmd = head[0];
            let sid = u32::from_be_bytes([head[1], head[2], head[3], head[4]]);
            let len = u16::from_be_bytes([head[5], head[6]]) as usize;
            let mut payload = vec![0u8; len];
            if len > 0 {
                if let Err(e) = read.read_exact(&mut payload).await {
                    reader_session
                        .fail_all(&format!("anytls 读取失败：{e}"));
                    return;
                }
            }
            let tx = reader_session
                .streams
                .lock()
                .unwrap()
                .get(&sid)
                .cloned();
            match cmd {
                7 => {
                    // SYNACK：带 data = 打开失败原因。
                    if payload.is_empty() {
                        if let Some(tx) = tx {
                            let _ = tx.send(AnytlsMsg::Open).await;
                        }
                    } else if let Some(tx) = tx {
                        let _ = tx
                            .send(AnytlsMsg::Error(format!(
                                "anytls 打开流失败：{}",
                                String::from_utf8_lossy(&payload)
                            )))
                            .await;
                    }
                }
                2 => {
                    if let Some(tx) = tx {
                        // 有界队列 await：慢消费者背压读泵
                        // （同 SS mux 头阻塞语义），不无界堆积。
                        let _ = tx.send(AnytlsMsg::Open).await;
                        if !payload.is_empty() {
                            let _ = tx
                                .send(AnytlsMsg::Data(Bytes::from(payload)))
                                .await;
                        }
                    }
                }
                3 => {
                    if let Some(tx) = tx {
                        let _ = tx.try_send(AnytlsMsg::Eof);
                    }
                    // unregister 摘 sender：Eof 被满队列丢弃
                    // 时消费者排空后仍得 EOF，不挂死。
                    reader_session.unregister(sid);
                }
                8 => {
                    // heartRequest -> heartResponse（同 sid/payload）。
                    let session = reader_session.clone();
                    tokio::spawn(async move {
                        let _ = session.send_frame(9, sid, &payload).await;
                    });
                }
                5 => {
                    reader_session.fail_all(&format!(
                        "anytls alert：{}",
                        String::from_utf8_lossy(&payload)
                    ));
                    return;
                }
                6 => {
                    // cmdUpdatePaddingScheme：存下供后续会话。
                    if let Ok(text) = String::from_utf8(payload) {
                        if let Some(scheme) = PaddingScheme::parse(&text) {
                            let mut guard = ANYTLS_SCHEMES.lock().unwrap();
                            let map =
                                guard.get_or_insert_with(HashMap::new);
                            if map.len() >= ANYTLS_MAX_SCHEMES
                                && !map.contains_key(&reader_session.key)
                            {
                                map.clear();
                            }
                            map.insert(reader_session.key.clone(), scheme);
                        }
                    }
                }
                _ => {} // waste / serverSettings / 未知：丢弃
            }
        }
    });
    Ok(session)
}

struct AnytlsStream {
    session: Arc<AnytlsSession>,
    stream_id: u32,
    rx: mpsc::Receiver<AnytlsMsg>,
    queue: VecDeque<Bytes>,
    opened: bool,
    finished: bool,
}

impl AnytlsStream {
    async fn open(
        session: Arc<AnytlsSession>,
        cfg: &NodeConfig,
        host: &str,
        port: u16,
    ) -> Result<Self, String> {
        Self::open_inner(session, cfg, host, port, None, true).await
    }

    /// initial 非空时作为首个 PSH 追加在地址帧之后；
    /// wait_open=false 时不等 SYNACK 立即返回（UoT：服务端
    /// 在读到 UoT 请求头前不回 SYNACK，等 SYNACK 再发头
    /// 会死锁——sing-box 实测；打开错误经后续 recv 报错）。
    async fn open_inner(
        session: Arc<AnytlsSession>,
        _cfg: &NodeConfig,
        host: &str,
        port: u16,
        initial: Option<&[u8]>,
        wait_open: bool,
    ) -> Result<Self, String> {
        if session.is_closed() {
            return Err("anytls 会话已关闭".into());
        }
        if session.stream_count() >= ANYTLS_MAX_STREAMS {
            return Err("anytls 会话流数达上限 64".into());
        }
        let stream_id = session.next_id.fetch_add(1, Ordering::SeqCst);
        let (tx, rx) = mpsc::channel(ANYTLS_STREAM_QUEUE);
        session.streams.lock().unwrap().insert(stream_id, tx);
        *session.last_used.lock().unwrap() = Instant::now();
        // 首个流带 settings（packet 1 整形批次）。
        let mut packet = Vec::new();
        if stream_id == 1 {
            let scheme = anytls_scheme_for(&session.key);
            let settings = format!(
                "v=2\nclient=Orbit\npadding-md5={}\n",
                scheme.md5_hex()
            );
            packet.extend_from_slice(&anytls_frame(
                4,
                0,
                settings.as_bytes(),
            ));
        }
        packet.extend_from_slice(&anytls_frame(1, stream_id, &[]));
        packet.extend_from_slice(&anytls_frame(
            2,
            stream_id,
            &socks_addr(host, port)?,
        ));
        if let Some(initial) = initial {
            packet.extend_from_slice(&anytls_frame(2, stream_id, initial));
        }
        let send_result = async {
            let mut writer = session.writer.lock().await;
            writer.write_shaped(&packet).await
        }
        .await;
        let mut stream = Self {
            session: session.clone(),
            stream_id,
            rx,
            queue: VecDeque::new(),
            opened: false,
            finished: false,
        };
        if let Err(e) = send_result {
            session.unregister(stream_id);
            return Err(e);
        }
        if !wait_open {
            stream.opened = true;
            return Ok(stream);
        }
        // 等 SYNACK（或首个 PSH）；SYNACK 带错误信息即失败。
        let deadline = tokio::time::Instant::now() + IO_TIMEOUT;
        loop {
            match tokio::time::timeout_at(deadline, stream.rx.recv()).await {
                Ok(Some(AnytlsMsg::Open)) => {
                    stream.opened = true;
                    return Ok(stream);
                }
                Ok(Some(AnytlsMsg::Data(data))) => {
                    stream.opened = true;
                    stream.queue.push_back(data);
                    return Ok(stream);
                }
                Ok(Some(AnytlsMsg::Error(e))) => {
                    session.unregister(stream_id);
                    return Err(e);
                }
                Ok(Some(AnytlsMsg::Eof)) | Ok(None) => {
                    session.unregister(stream_id);
                    return Err(
                        "anytls 服务端关闭流（认证或目标失败）".into()
                    );
                }
                Err(_) => {
                    session.unregister(stream_id);
                    return Err("anytls 打开流超时".into());
                }
            }
        }
    }
}

struct AnytlsReadHalf {
    stream: AnytlsStream,
}

impl ChunkReadHalf for AnytlsReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, String>> + Send + '_>>
    {
        Box::pin(async move {
            let stream = &mut self.stream;
            loop {
                if let Some(data) = stream.queue.pop_front() {
                    return Ok(Some(data));
                }
                if stream.finished {
                    return Ok(None);
                }
                match stream.rx.recv().await {
                    Some(AnytlsMsg::Data(data)) => {
                        if !data.is_empty() {
                            return Ok(Some(data));
                        }
                    }
                    Some(AnytlsMsg::Open) => continue,
                    Some(AnytlsMsg::Eof) | None => {
                        stream.finished = true;
                        stream.session.unregister(stream.stream_id);
                        return Ok(None);
                    }
                    Some(AnytlsMsg::Error(e)) => {
                        stream.finished = true;
                        stream.session.unregister(stream.stream_id);
                        return Err(e);
                    }
                }
            }
        })
    }
}

struct AnytlsWriteHalf {
    session: Arc<AnytlsSession>,
    stream_id: u32,
    closed: bool,
}

impl ChunkWriteHalf for AnytlsWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
        Box::pin(async move {
            if self.closed {
                return Err("anytls 写方向已关闭".into());
            }
            for chunk in data.chunks(16384) {
                self.session.send_frame(2, self.stream_id, chunk).await?;
            }
            Ok(())
        })
    }
    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            if !self.closed {
                self.closed = true;
                let _ = self.session.send_frame(3, self.stream_id, &[]).await;
            }
        })
    }
}

fn anytls_pool_cleanup(
    map: &mut HashMap<String, Vec<Arc<AnytlsSession>>>,
) {
    for list in map.values_mut() {
        list.retain(|s| !s.is_closed());
    }
    map.retain(|_, list| !list.is_empty());
}

fn anytls_pool_total(
    map: &HashMap<String, Vec<Arc<AnytlsSession>>>,
) -> usize {
    map.values().map(|list| list.len()).sum()
}

async fn anytls_acquire_session(
    cfg: &NodeConfig,
) -> Result<Arc<AnytlsSession>, String> {
    if cfg.reuse {
        let key = anytls_key(cfg);
        let pooled_room;
        {
            let mut guard = ANYTLS_POOL.lock().unwrap();
            let map = guard.get_or_insert_with(HashMap::new);
            anytls_pool_cleanup(map);
            if let Some(session) = map.get(&key).and_then(|list| {
                list.iter()
                    .find(|s| s.stream_count() < ANYTLS_MAX_STREAMS)
                    .cloned()
            }) {
                return Ok(session);
            }
            pooled_room = anytls_pool_total(map) < ANYTLS_MAX_POOLED;
        }
        // 池满：非 pooled 新建（流结束即关），不拒绝连接。
        let session = anytls_new_session(cfg, pooled_room).await?;
        if pooled_room {
            let mut guard = ANYTLS_POOL.lock().unwrap();
            let map = guard.get_or_insert_with(HashMap::new);
            anytls_pool_cleanup(map);
            if anytls_pool_total(map) < ANYTLS_MAX_POOLED {
                map.entry(key).or_default().push(session.clone());
            }
        }
        Ok(session)
    } else {
        anytls_new_session(cfg, false).await
    }
}

async fn anytls_connect(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
) -> Result<BoxStream, String> {
    let session = anytls_acquire_session(cfg).await?;
    let stream = match AnytlsStream::open(session.clone(), cfg, host, port)
        .await
    {
        Ok(stream) => stream,
        Err(e) => {
            // 池中会话可能已死：摘除后新建重试一次。
            if cfg.reuse && session.is_closed() {
                let fresh = anytls_new_session(cfg, true).await?;
                {
                    let mut guard = ANYTLS_POOL.lock().unwrap();
                    let map = guard.get_or_insert_with(HashMap::new);
                    if let Some(list) = map.get_mut(&anytls_key(cfg)) {
                        list.retain(|s| !Arc::ptr_eq(s, &session));
                    }
                    anytls_pool_cleanup(map);
                    if anytls_pool_total(map) < ANYTLS_MAX_POOLED {
                        map.entry(anytls_key(cfg))
                            .or_default()
                            .push(fresh.clone());
                    }
                }
                AnytlsStream::open(fresh, cfg, host, port).await?
            } else {
                return Err(e);
            }
        }
    };
    let write_half = AnytlsWriteHalf {
        session: stream.session.clone(),
        stream_id: stream.stream_id,
        closed: false,
    };
    Ok(Box::pin(StreamAdapter::new(
        AnytlsReadHalf { stream },
        write_half,
    )))
}

/// AnyTLS UDP：UoT v2 connect 模式。
pub struct AnytlsUdp {
    stream: tokio::sync::Mutex<AnytlsUdpInner>,
    write_session: Arc<AnytlsSession>,
    stream_id: u32,
}

struct AnytlsUdpInner {
    read: AnytlsStream,
    buffer: Vec<u8>,
    queue: VecDeque<Vec<u8>>,
}

impl AnytlsUdp {
    async fn send(&self, data: &[u8]) -> Result<(), String> {
        if data.len() > 65535 {
            return Err("anytls UDP 数据报超 65535 字节".into());
        }
        let mut packet = Vec::with_capacity(2 + data.len());
        packet.extend_from_slice(&(data.len() as u16).to_be_bytes());
        packet.extend_from_slice(data);
        // PSH 帧长上限 65535：分片发送（UoT 是字节流）。
        for chunk in packet.chunks(16384) {
            self.write_session
                .send_frame(2, self.stream_id, chunk)
                .await?;
        }
        Ok(())
    }
    async fn recv(&self) -> Result<Vec<u8>, String> {
        let mut inner = self.stream.lock().await;
        loop {
            if let Some(d) = inner.queue.pop_front() {
                return Ok(d);
            }
            // 解析 [len u16][payload] 帧。
            if inner.buffer.len() >= 2 {
                let len =
                    u16::from_be_bytes([inner.buffer[0], inner.buffer[1]])
                        as usize;
                if inner.buffer.len() >= 2 + len {
                    let payload = inner.buffer[2..2 + len].to_vec();
                    inner.buffer.drain(..2 + len);
                    return Ok(payload);
                }
            }
            match inner.read.rx.recv().await {
                Some(AnytlsMsg::Data(data)) => {
                    inner.buffer.extend_from_slice(&data);
                    if inner.buffer.len() > 256 * 1024 {
                        return Err("anytls UoT 缓冲溢出".into());
                    }
                }
                Some(AnytlsMsg::Open) => continue,
                Some(AnytlsMsg::Eof) | None => {
                    return Err("anytls UDP 会话已关闭".into())
                }
                Some(AnytlsMsg::Error(e)) => return Err(e),
            }
        }
    }
}

async fn anytls_open_udp(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
) -> Result<AnytlsUdp, String> {
    let session = anytls_acquire_session(cfg).await?;
    // UoT v2 请求头：[isConnect=1][socksaddr 目标]，随
    // SYN 同批发出且不等 SYNACK（见 open_inner 注释）。
    let mut header = vec![1u8];
    header.extend_from_slice(&socks_addr(host, port)?);
    let stream = AnytlsStream::open_inner(
        session.clone(),
        cfg,
        "sp.v2.udp-over-tcp.arpa",
        0,
        Some(&header),
        false,
    )
    .await?;
    let write_session = stream.session.clone();
    let stream_id = stream.stream_id;
    Ok(AnytlsUdp {
        write_session,
        stream_id,
        stream: tokio::sync::Mutex::new(AnytlsUdpInner {
            read: stream,
            buffer: Vec::new(),
            queue: VecDeque::new(),
        }),
    })
}

// MARK: - SSR protocol / obfs 插件
//
// 线格式按 ShadowsocksR 公开协议行为独立实现（参考实现
// Apache-2.0，仅核对字段布局，未搬代码）：
// - protocol（明文层，加密前/解密后）：origin /
//   auth_sha1_v4 / auth_aes128_md5 / auth_aes128_sha1 /
//   auth_chain_a..f。
// - obfs（传输层，加密后）：plain / http_simple / http_post
//   （首包头数据 %xx 编码进请求行，响应剥 HTTP 头）/
//   tls1.2_ticket_auth / tls1.2_ticket_fastauth（伪 TLS1.2
//   session-ticket 握手 + appdata 记录分帧）/ random_head
//   （随机头 + CRC32 补数握手，见 random_head_wrap）。
// 未知组合未实现，配置校验明确报错。

fn ssr_normalize(raw: &str, default: &str) -> String {
    let value = if raw.is_empty() { default } else { raw };
    value
        .to_ascii_lowercase()
        .trim_end_matches("_compatible")
        .to_string()
}

fn ssr_ss_cfg(cfg: &NodeConfig) -> crate::shadowsocks::SsConfig {
    crate::shadowsocks::SsConfig {
        method: cfg.ss_method.clone(),
        password: cfg.password.clone(),
        plugin: String::new(),
        plugin_opts: String::new(),
    }
}

/// SSR 非法组合防御（与 config.rs 同口径，防绕过配置
/// 校验直接构造 NodeConfig）：2022 方法一律拒绝，
/// auth_* protocol 仅可配旧流加密、不得配 AEAD。
fn ssr_validate_combo(cfg: &NodeConfig) -> Result<(), String> {
    let method = cfg.ss_method.trim().to_ascii_lowercase();
    if method.starts_with("2022-") {
        return Err(format!(
            "SSR 不支持 SS2022 方法 {}（SSR 线格式无 2022 头）",
            cfg.ss_method.trim()
        ));
    }
    let proto = ssr_normalize(&cfg.ssr_protocol, "origin");
    let is_aead = matches!(
        method.as_str(),
        "aes-128-gcm"
            | "aes-192-gcm"
            | "aes-256-gcm"
            | "chacha20-ietf-poly1305"
            | "chacha20-poly1305"
            | "xchacha20-ietf-poly1305"
            | "xchacha20-poly1305"
    );
    if proto != "origin" && is_aead {
        return Err(format!(
            "SSR protocol={proto} 与 AEAD 方法 {} 为非法组合（auth_* 仅可配旧流加密）",
            cfg.ss_method.trim()
        ));
    }
    Ok(())
}

fn ssr_transform(
    cfg: &NodeConfig,
) -> Result<Option<crate::shadowsocks::BoxPlainTransform>, String> {
    let proto = ssr_normalize(&cfg.ssr_protocol, "origin");
    match proto.as_str() {
        "origin" => Ok(None),
        "auth_sha1_v4" => Ok(Some(Box::new(AuthSha1V4::new()))),
        "auth_aes128_md5" => Ok(Some(Box::new(AuthAes128::new(
            true,
            cfg.ssr_protocol_param.clone(),
        )))),
        "auth_aes128_sha1" => Ok(Some(Box::new(AuthAes128::new(
            false,
            cfg.ssr_protocol_param.clone(),
        )))),
        "auth_chain_a" | "auth_chain_b" | "auth_chain_c"
        | "auth_chain_d" | "auth_chain_e" | "auth_chain_f" => {
            // overhead = protocol 4 + obfs（tls 类 5、其余 0，
            // random_head 继承 plain 为 0），与服务端
            // server_info.overhead 同口径；auth 头与
            // auth_chain_b..f 填充长度都依赖它。
            let obfs = ssr_normalize(&cfg.ssr_obfs, "plain");
            let obfs_overhead = if matches!(
                obfs.as_str(),
                "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth"
            ) {
                5
            } else {
                0
            };
            Ok(Some(Box::new(AuthChain::new(
                proto.as_bytes()[11],
                cfg.ssr_protocol_param.clone(),
                4 + obfs_overhead,
            ))))
        }
        other => Err(format!("SSR protocol={other} 未实现")),
    }
}

async fn ssr_connect(
    cfg: &NodeConfig,
    host: &str,
    port: u16,
) -> Result<BoxStream, String> {
    ssr_validate_combo(cfg)?;
    let obfs = ssr_normalize(&cfg.ssr_obfs, "plain");
    let raw = crate::chain::dial_tcp(cfg, &cfg.host, cfg.port).await?;
    let transport: BoxStream = match obfs.as_str() {
        "plain" => raw,
        "random_head" => random_head_wrap(raw).await?,
        "tls1.2_ticket_auth" | "tls1.2_ticket_fastauth" => {
            tls_ticket_wrap(
                raw,
                cfg,
                obfs == "tls1.2_ticket_fastauth",
            )
            .await?
        }
        "http_simple" | "http_post" => {
            let (read, write) = tokio::io::split(raw);
            let read_half = HttpObfsReadHalf {
                inner: Box::pin(read),
                header_done: false,
                buf: BytesMut::new(),
            };
            let write_half = HttpObfsWriteHalf::new(
                Box::pin(write),
                obfs == "http_post",
                cfg,
            );
            Box::pin(StreamAdapter::new(read_half, write_half))
        }
        other => return Err(format!("SSR obfs={other} 未实现")),
    };
    crate::shadowsocks::connect_stream_over(
        &ssr_ss_cfg(cfg),
        host,
        port,
        transport,
        ssr_transform(cfg)?,
    )
    .await
}

/// random_head obfs（传输层）：客户端先发 4..=99B 随机头 +
/// CRC32 补数（小端，使整段 CRC32 == 0xFFFF_FFFF），服务端
/// 校验后回一段同形态随机头（无 CRC），其后裸传。参考
/// 客户端把首个 recv 块整段丢弃并在此前缓冲待发数据；
/// 服务端在收到合法头前不发任何数据、且客户端数据未发
/// 前无下行，故等回复头到达再放行 SS 首包等价且不死锁。
/// 回复头无长度字段：单次 read 整段丢弃（与参考客户端
/// 同口径；分片到达的极端情况参考实现同样会错位）。
async fn random_head_wrap(
    mut raw: BoxStream,
) -> Result<BoxStream, String> {
    use tokio::io::{AsyncReadExt as _, AsyncWriteExt as _};
    let head_len = 4 + ssr_random_below(96);
    let mut head = crate::random_bytes(head_len);
    let crc = 0xFFFF_FFFFu32
        .wrapping_sub(crate::shadowsocks::crc32(&head));
    head.extend_from_slice(&crc.to_le_bytes());
    tokio::time::timeout(
        crate::tls_client::IO_TIMEOUT,
        raw.write_all(&head),
    )
    .await
    .map_err(|_| "SSR random_head 头发送超时".to_string())?
    .map_err(|e| format!("SSR random_head 头发送失败：{e}"))?;
    let mut reply = [0u8; 128];
    let n = tokio::time::timeout(
        crate::tls_client::IO_TIMEOUT,
        raw.read(&mut reply),
    )
    .await
    .map_err(|_| "SSR random_head 等服务端头超时".to_string())?
    .map_err(|e| format!("SSR random_head 读服务端头失败：{e}"))?;
    if n == 0 {
        return Err(
            "SSR random_head 服务端未回头即关闭（obfs 可能不正确）"
                .into(),
        );
    }
    Ok(raw)
}

pub(crate) async fn ssr_open_udp(
    cfg: &NodeConfig,
) -> Result<crate::shadowsocks::SsUdp, String> {
    if cfg.underlying.is_some() {
        // 同 ss UDP：自身带 underlying 时 UDP 层无嵌套
        // 中继面，明确报错不静默直连（作前置时亦然）。
        return Err(
            "ssr UDP 经 underlying-proxy 前置未实现（需 UDP 中继面）；请去掉 underlying-proxy 或改用 TCP"
                .into(),
        );
    }
    ssr_validate_combo(cfg)?;
    // obfs 只包装 TCP；UDP 只走 protocol 插件形态。
    crate::shadowsocks::open_udp_transform(
        cfg,
        &ssr_ss_cfg(cfg),
        ssr_transform(cfg)?,
    )
    .await
}

/// 地址头长度（auth 首包 datalen 计算用）；无法解析按 30。
fn ssr_head_size(buf: &[u8]) -> usize {
    match buf.first() {
        Some(1) => 7,
        Some(3) => buf
            .get(1)
            .map(|len| 2 + *len as usize + 2)
            .unwrap_or(30),
        Some(4) => 19,
        _ => 30,
    }
}

fn ssr_random_below(limit: usize) -> usize {
    if limit == 0 {
        return 0;
    }
    let bytes = crate::random_bytes(2);
    (u16::from_be_bytes([bytes[0], bytes[1]]) as usize) % limit
}

// MARK: SSR http_simple / http_post obfs

struct HttpObfsReadHalf {
    inner: Pin<Box<dyn tokio::io::AsyncRead + Send>>,
    header_done: bool,
    /// BytesMut + read_buf 直读空余容量、split().freeze()
    /// 零拷贝交付：此前每块 vec![0u8; 32KiB] 分配并清零
    /// 32KiB 再 truncate（Bytes 还拖着 32KiB 容量），
    /// 头阶段另有 8KiB 清零分配 + extend 拷贝。
    buf: BytesMut,
}

impl ChunkReadHalf for HttpObfsReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, String>> + Send + '_>>
    {
        Box::pin(async move {
            use tokio::io::AsyncReadExt as _;
            loop {
                if self.header_done {
                    if !self.buf.is_empty() {
                        return Ok(Some(
                            self.buf.split().freeze(),
                        ));
                    }
                    if self.buf.capacity() < 32 * 1024 {
                        self.buf
                            .reserve(32 * 1024 - self.buf.capacity());
                    }
                    let n = self
                        .inner
                        .read_buf(&mut self.buf)
                        .await
                        .map_err(|e| format!("SSR obfs 读取失败：{e}"))?;
                    if n == 0 {
                        return Ok(None);
                    }
                    return Ok(Some(self.buf.split().freeze()));
                }
                if let Some(pos) = self
                    .buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                {
                    self.header_done = true;
                    self.buf.advance(pos + 4);
                    continue;
                }
                if self.buf.len() > 64 * 1024 {
                    return Err("SSR http obfs 响应头过大".into());
                }
                if self.buf.capacity() - self.buf.len() < 8192 {
                    self.buf.reserve(8192);
                }
                let n = self
                    .inner
                    .read_buf(&mut self.buf)
                    .await
                    .map_err(|e| format!("SSR obfs 读取失败：{e}"))?;
                if n == 0 {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(
                        "SSR http obfs 响应头未完整即关闭".into()
                    );
                }
            }
        })
    }
}

struct HttpObfsWriteHalf {
    inner: Pin<Box<dyn tokio::io::AsyncWrite + Send>>,
    sent_header: bool,
    post: bool,
    host_header: String,
    custom_body: Option<String>,
}

impl HttpObfsWriteHalf {
    fn new(
        inner: Pin<Box<dyn tokio::io::AsyncWrite + Send>>,
        post: bool,
        cfg: &NodeConfig,
    ) -> Self {
        // obfs_param 形如 host1,host2[#自定义头行]；取首个
        // host（服务端校验 Host 在其 obfs_param 列表内）。
        let param = if cfg.ssr_obfs_param.is_empty() {
            cfg.host.clone()
        } else {
            cfg.ssr_obfs_param.clone()
        };
        let (hosts, custom_body) = match param.split_once('#') {
            Some((hosts, body)) => (
                hosts.to_string(),
                Some(
                    body.replace("\\n", "\r\n")
                        .replace('\n', "\r\n"),
                ),
            ),
            None => (param, None),
        };
        let host = hosts
            .split(',')
            .next()
            .unwrap_or_default()
            .trim()
            .to_string();
        let host_header = if cfg.port == 80 {
            host
        } else {
            format!("{host}:{}", cfg.port)
        };
        Self {
            inner,
            sent_header: false,
            post,
            host_header,
            custom_body,
        }
    }

    fn first_packet(&self, data: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        out.extend_from_slice(if self.post {
            b"POST /"
        } else {
            b"GET /"
        });
        for byte in data {
            out.extend_from_slice(format!("%{byte:02x}").as_bytes());
        }
        out.extend_from_slice(b" HTTP/1.1\r\nHost: ");
        out.extend_from_slice(self.host_header.as_bytes());
        out.extend_from_slice(b"\r\n");
        if let Some(body) = &self.custom_body {
            out.extend_from_slice(body.as_bytes());
            out.extend_from_slice(b"\r\n\r\n");
        } else {
            out.extend_from_slice(
                b"User-Agent: Mozilla/5.0 (Windows NT 6.3; WOW64; rv:40.0) Gecko/20100101 Firefox/40.0\r\n\
                  Accept: text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8\r\n\
                  Accept-Language: en-US,en;q=0.8\r\n\
                  Accept-Encoding: gzip, deflate\r\n",
            );
            if self.post {
                let boundary: String = crate::random_bytes(32)
                    .iter()
                    .map(|b| {
                        const CHARS: &[u8] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789";
                        CHARS[(*b as usize) % CHARS.len()] as char
                    })
                    .collect();
                out.extend_from_slice(
                    format!(
                        "Content-Type: multipart/form-data; boundary={boundary}\r\n"
                    )
                    .as_bytes(),
                );
            }
            out.extend_from_slice(
                b"DNT: 1\r\nConnection: keep-alive\r\n\r\n",
            );
        }
        out
    }
}

impl ChunkWriteHalf for HttpObfsWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>
    {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            if self.sent_header {
                self.inner
                    .write_all(data)
                    .await
                    .map_err(|e| format!("SSR obfs 发送失败：{e}"))
            } else {
                self.sent_header = true;
                let packet = self.first_packet(data);
                self.inner
                    .write_all(&packet)
                    .await
                    .map_err(|e| format!("SSR obfs 发送失败：{e}"))
            }
        })
    }
    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            let _ = self.inner.shutdown().await;
        })
    }
}

// MARK: SSR auth_sha1_v4

struct AuthSha1V4 {
    key: Vec<u8>,
    iv: Vec<u8>,
    sent_header: bool,
    recv_buf: Vec<u8>,
    client_id: [u8; 4],
    connection_id: u32,
}

impl AuthSha1V4 {
    fn new() -> Self {
        let mut client_id = [0u8; 4];
        client_id.copy_from_slice(&crate::random_bytes(4));
        let conn = crate::random_bytes(4);
        Self {
            key: Vec::new(),
            iv: Vec::new(),
            sent_header: false,
            recv_buf: Vec::new(),
            client_id,
            connection_id: u32::from_le_bytes([
                conn[0], conn[1], conn[2], conn[3],
            ]) & 0x00FF_FFFF,
        }
    }

    fn rnd_data(buf_size: usize) -> Vec<u8> {
        if buf_size > 1200 {
            return vec![1];
        }
        let len = if buf_size > 400 {
            ssr_random_below(256)
        } else {
            ssr_random_below(512)
        };
        let mut out = Vec::new();
        if len < 128 {
            out.push((len + 1) as u8);
        } else {
            out.push(255);
            out.extend_from_slice(&((len + 3) as u16).to_be_bytes());
        }
        out.extend(crate::random_bytes(len));
        out
    }

    fn pack_data(buf: &[u8]) -> Vec<u8> {
        let mut data = Self::rnd_data(buf.len());
        data.extend_from_slice(buf);
        let data_len = (data.len() + 8) as u16;
        let crc = crate::shadowsocks::crc32(&data_len.to_be_bytes())
            & 0xFFFF;
        let mut out = data_len.to_be_bytes().to_vec();
        out.extend_from_slice(&(crc as u16).to_le_bytes());
        out.extend_from_slice(&data);
        let adler = crate::shadowsocks::adler32(&out);
        out.extend_from_slice(&adler.to_le_bytes());
        out
    }

    fn pack_auth_data(&self, buf: &[u8]) -> Vec<u8> {
        let mut data = Self::rnd_data(buf.len());
        data.extend_from_slice(buf);
        let data_len = (data.len() + 16) as u16;
        let mut crc_input = data_len.to_be_bytes().to_vec();
        crc_input.extend_from_slice(b"auth_sha1_v4");
        crc_input.extend_from_slice(&self.key);
        let crc = crate::shadowsocks::crc32(&crc_input);
        let mut out = data_len.to_be_bytes().to_vec();
        out.extend_from_slice(&crc.to_le_bytes());
        out.extend_from_slice(&data);
        let mut mac_key = self.iv.clone();
        mac_key.extend_from_slice(&self.key);
        let mac = crate::shadowsocks::hmac_sha1(&mac_key, &out);
        out.extend_from_slice(&mac[..10]);
        out
    }
}

impl crate::shadowsocks::PlainTransform for AuthSha1V4 {
    fn set_key_iv(&mut self, key: &[u8], iv: &[u8]) {
        self.key = key.to_vec();
        self.iv = iv.to_vec();
    }
    fn max_input_chunk(&self) -> usize {
        8100
    }
    fn pre_encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut rest = data;
        if !self.sent_header {
            self.sent_header = true;
            let head = ssr_head_size(data);
            let take = data.len().min(head + ssr_random_below(32));
            let mut auth = Vec::new();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            auth.extend_from_slice(&now.to_le_bytes());
            auth.extend_from_slice(&self.client_id);
            auth.extend_from_slice(
                &self.connection_id.wrapping_add(1).to_le_bytes(),
            );
            auth.extend_from_slice(&data[..take]);
            out.extend(self.pack_auth_data(&auth));
            rest = &data[take..];
        }
        while rest.len() > 8100 {
            out.extend(Self::pack_data(&rest[..8100]));
            rest = &rest[8100..];
        }
        out.extend(Self::pack_data(rest));
        Ok(out)
    }
    fn post_decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.recv_buf.extend_from_slice(data);
        let mut out = Vec::new();
        while self.recv_buf.len() > 4 {
            let crc = (crate::shadowsocks::crc32(&self.recv_buf[..2])
                & 0xFFFF) as u16;
            if crc.to_le_bytes() != self.recv_buf[2..4] {
                return Err(
                    "SSR auth_sha1_v4 回程 CRC 不符（密码/协议可能不正确）"
                        .into(),
                );
            }
            let length =
                u16::from_be_bytes([self.recv_buf[0], self.recv_buf[1]])
                    as usize;
            if !(7..8192).contains(&length) {
                return Err("SSR auth_sha1_v4 回程长度非法".into());
            }
            if length > self.recv_buf.len() {
                break;
            }
            let adler =
                crate::shadowsocks::adler32(&self.recv_buf[..length - 4]);
            if adler.to_le_bytes() != self.recv_buf[length - 4..length] {
                return Err("SSR auth_sha1_v4 回程 Adler32 不符".into());
            }
            let pos_byte = self.recv_buf[4] as usize;
            let pos = if pos_byte < 255 {
                pos_byte + 4
            } else {
                u16::from_be_bytes([
                    self.recv_buf[5],
                    self.recv_buf[6],
                ]) as usize
                    + 4
            };
            if pos > length - 4 {
                return Err("SSR auth_sha1_v4 回程填充长度非法".into());
            }
            out.extend_from_slice(&self.recv_buf[pos..length - 4]);
            self.recv_buf.drain(..length);
        }
        Ok(out)
    }
}

// MARK: SSR auth_aes128_md5 / auth_aes128_sha1

struct AuthAes128 {
    md5: bool,
    protocol_param: String,
    key: Vec<u8>,
    iv: Vec<u8>,
    user_key: Option<Vec<u8>>,
    user_id: Option<[u8; 4]>,
    sent_header: bool,
    recv_buf: Vec<u8>,
    pack_id: u32,
    recv_id: u32,
    client_id: [u8; 4],
    connection_id: u32,
}

impl AuthAes128 {
    fn new(md5: bool, protocol_param: String) -> Self {
        let mut client_id = [0u8; 4];
        client_id.copy_from_slice(&crate::random_bytes(4));
        let conn = crate::random_bytes(4);
        Self {
            md5,
            protocol_param,
            key: Vec::new(),
            iv: Vec::new(),
            user_key: None,
            user_id: None,
            sent_header: false,
            recv_buf: Vec::new(),
            pack_id: 1,
            recv_id: 1,
            client_id,
            connection_id: u32::from_le_bytes([
                conn[0], conn[1], conn[2], conn[3],
            ]) & 0x00FF_FFFF,
        }
    }

    fn salt(&self) -> &'static [u8] {
        if self.md5 {
            b"auth_aes128_md5"
        } else {
            b"auth_aes128_sha1"
        }
    }

    fn hash(&self, data: &[u8]) -> Vec<u8> {
        if self.md5 {
            crate::shadowsocks::md5(data).to_vec()
        } else {
            crate::shadowsocks::sha1(data).to_vec()
        }
    }

    fn hmac(&self, key: &[u8], data: &[u8]) -> Vec<u8> {
        if self.md5 {
            crate::shadowsocks::hmac_md5(key, data).to_vec()
        } else {
            crate::shadowsocks::hmac_sha1(key, data).to_vec()
        }
    }

    /// 解析 protocol_param 的 uid:key（多用户）；无则随机 uid +
    /// 主密钥作 user_key。
    fn ensure_user(&mut self) {
        if self.user_key.is_some() {
            return;
        }
        if let Some((uid, key)) = self.protocol_param.split_once(':') {
            if let Ok(uid) = uid.trim().parse::<u32>() {
                self.user_key = Some(self.hash(key.as_bytes()));
                self.user_id = Some(uid.to_le_bytes());
                return;
            }
        }
        let mut uid = [0u8; 4];
        uid.copy_from_slice(&crate::random_bytes(4));
        self.user_id = Some(uid);
        self.user_key = Some(self.key.clone());
    }

    fn rnd_data(buf_size: usize) -> Vec<u8> {
        let len = if buf_size > 1200 {
            ssr_random_below(32)
        } else if buf_size > 400 {
            ssr_random_below(256)
        } else {
            ssr_random_below(512)
        };
        let mut out = Vec::new();
        if len < 128 {
            out.push((len + 1) as u8);
            out.extend(crate::random_bytes(len));
        } else {
            out.push(255);
            out.extend_from_slice(&((len + 1) as u16).to_le_bytes());
            out.extend(crate::random_bytes(len - 2));
        }
        out
    }

    fn pack_data(&mut self, buf: &[u8]) -> Vec<u8> {
        let mut data = Self::rnd_data(buf.len());
        data.extend_from_slice(buf);
        let data_len = (data.len() + 8) as u16;
        let mut mac_key = self.user_key.clone().unwrap_or_default();
        mac_key.extend_from_slice(&self.pack_id.to_le_bytes());
        let mac = self.hmac(&mac_key, &data_len.to_le_bytes());
        let mut out = data_len.to_le_bytes().to_vec();
        out.extend_from_slice(&mac[..2]);
        out.extend_from_slice(&data);
        let tail = self.hmac(&mac_key, &out);
        out.extend_from_slice(&tail[..4]);
        self.pack_id = self.pack_id.wrapping_add(1);
        out
    }

    fn pack_auth_data(&mut self, auth_data: &[u8], buf: &[u8]) -> Vec<u8> {
        self.ensure_user();
        let user_key = self.user_key.clone().unwrap_or_default();
        let uid = self.user_id.unwrap_or([0; 4]);
        let rnd_len = if buf.len() > 400 {
            ssr_random_below(512)
        } else {
            ssr_random_below(1024)
        };
        let data_len = 7 + 4 + 16 + 4 + buf.len() + rnd_len + 4;
        let mut head = auth_data.to_vec();
        head.extend_from_slice(&(data_len as u16).to_le_bytes());
        head.extend_from_slice(&(rnd_len as u16).to_le_bytes());
        // head 恰 16B：AES-128-CBC(iv=0) 单块加密，密钥为
        // EVP_BytesToKey(base64(user_key) || salt, 16)。
        let mut password =
            crate::shadowsocks::base64_encode(&user_key).into_bytes();
        password.extend_from_slice(self.salt());
        let aes_key =
            crate::shadowsocks::evp_bytes_to_key(&password, 16);
        let mut block = [0u8; 16];
        block.copy_from_slice(&head[..16]);
        let encrypted =
            crate::shadowsocks::aes_block_encrypt(&aes_key, &block);
        let mut data = uid.to_vec();
        data.extend_from_slice(&encrypted);
        let mut mac_key = self.iv.clone();
        mac_key.extend_from_slice(&self.key);
        let mac = self.hmac(&mac_key, &data);
        data.extend_from_slice(&mac[..4]);
        let check_head = crate::random_bytes(1);
        let check_mac = self.hmac(&mac_key, &check_head);
        let mut out = check_head;
        out.extend_from_slice(&check_mac[..6]);
        out.extend_from_slice(&data);
        out.extend(crate::random_bytes(rnd_len));
        out.extend_from_slice(buf);
        let tail = self.hmac(&user_key, &out);
        out.extend_from_slice(&tail[..4]);
        out
    }
}

impl crate::shadowsocks::PlainTransform for AuthAes128 {
    fn set_key_iv(&mut self, key: &[u8], iv: &[u8]) {
        self.key = key.to_vec();
        self.iv = iv.to_vec();
    }
    fn max_input_chunk(&self) -> usize {
        8100
    }
    fn pre_encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut rest = data;
        if !self.sent_header {
            self.sent_header = true;
            let head = ssr_head_size(data);
            let take = data.len().min(head + ssr_random_below(32));
            let mut auth = Vec::new();
            let now = std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .map(|d| d.as_secs() as u32)
                .unwrap_or(0);
            auth.extend_from_slice(&now.to_le_bytes());
            auth.extend_from_slice(&self.client_id);
            auth.extend_from_slice(
                &self.connection_id.wrapping_add(1).to_le_bytes(),
            );
            out.extend(self.pack_auth_data(&auth, &data[..take]));
            rest = &data[take..];
        }
        while rest.len() > 8100 {
            let chunk = rest[..8100].to_vec();
            out.extend(self.pack_data(&chunk));
            rest = &rest[8100..];
        }
        let tail = rest.to_vec();
        out.extend(self.pack_data(&tail));
        Ok(out)
    }
    fn post_decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.ensure_user();
        let user_key = self.user_key.clone().unwrap_or_default();
        self.recv_buf.extend_from_slice(data);
        let mut out = Vec::new();
        while self.recv_buf.len() > 4 {
            let mut mac_key = user_key.clone();
            mac_key.extend_from_slice(&self.recv_id.to_le_bytes());
            let mac = self.hmac(&mac_key, &self.recv_buf[..2]);
            if mac[..2] != self.recv_buf[2..4] {
                return Err(
                    "SSR auth_aes128 回程 MAC 不符（密码/协议可能不正确）"
                        .into(),
                );
            }
            let length = u16::from_le_bytes([
                self.recv_buf[0],
                self.recv_buf[1],
            ]) as usize;
            if !(7..8192).contains(&length) {
                return Err("SSR auth_aes128 回程长度非法".into());
            }
            if length > self.recv_buf.len() {
                break;
            }
            let tail = self.hmac(&mac_key, &self.recv_buf[..length - 4]);
            if tail[..4] != self.recv_buf[length - 4..length] {
                return Err("SSR auth_aes128 回程校验不符".into());
            }
            self.recv_id = self.recv_id.wrapping_add(1);
            let pos_byte = self.recv_buf[4] as usize;
            let pos = if pos_byte < 255 {
                pos_byte + 4
            } else {
                u16::from_le_bytes([
                    self.recv_buf[5],
                    self.recv_buf[6],
                ]) as usize
                    + 4
            };
            if pos > length - 4 {
                return Err("SSR auth_aes128 回程填充长度非法".into());
            }
            out.extend_from_slice(&self.recv_buf[pos..length - 4]);
            self.recv_buf.drain(..length);
        }
        Ok(out)
    }
    fn udp_pre_encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.ensure_user();
        let user_key = self.user_key.clone().unwrap_or_default();
        let mut out = data.to_vec();
        out.extend_from_slice(&self.user_id.unwrap_or([0; 4]));
        let mac = self.hmac(&user_key, &out);
        out.extend_from_slice(&mac[..4]);
        Ok(out)
    }
    fn udp_post_decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        if data.len() < 4 {
            return Err("SSR auth_aes128 UDP 回程过短".into());
        }
        let (body, mac) = data.split_at(data.len() - 4);
        // 服务端 UDP 回程以主密钥签（非 user_key）。
        if self.hmac(&self.key, body)[..4] != *mac {
            return Err("SSR auth_aes128 UDP 回程 MAC 不符".into());
        }
        Ok(body.to_vec())
    }
}

// MARK: SSR auth_chain_a..f
//
// 线格式（ShadowsocksR 公开协议行为，Apache-2.0 参考实现
// 仅核对字段布局，未搬代码）：
// - 首包 auth 头 36B：check_head(4 随机 +
//   HMAC-MD5(iv+key, check_head)[:8]) + uid^HMAC[8..12](4) +
//   AES-128-CBC(iv=0, key=EVP(base64(user_key)+salt,16))
//   加密的 [time LE | client_id | connection_id |
//   overhead u16 LE | 0 u16](16) +
//   HMAC-MD5(user_key, uid_enc+ct)[:4]。
//   user_key：protocol_param=uid:key 时为 key 原文
//   （TCP 形态），否则主密钥；salt 为插件名。
// - 数据帧：[len^u16LE(last_hash[14..16]) LE |
//   随机填充与 RC4 密文交错（填充长/插入点由
//   xorshift128+ 以 last_hash+明文长为种子确定性派生，
//   双端各自复算）| HMAC-MD5(user_key+pack_id LE,
//   帧头+帧体)[:2]]，该 HMAC 全文成为下一帧 last_hash
//   （链式认证，pack_id 自 1 递增）。RC4 密钥为
//   EVP(base64(user_key)+base64(首包 last_client_hash),16)，
//   收发两条独立 keystream（同密钥）。
// - 服务端首帧明文前置 tcp_mss u16 LE，客户端剥除。
// - auth_chain_b..f 与 a 的差异仅 salt 与填充长算法
//   （以主密钥派生的尺寸表对齐帧长）：b 双表随机选档、
//   c 单表随机选档（超表尾回退 a 式分段随机）、d 单表
//   随机选档且表尾补到 >=1300（超表尾不填充）、e 同 d
//   表但取最小够档、f 同 e 但派生种子为主密钥前 8B XOR
//   BE64(now/interval)（interval 取 protocol_param 的
//   #<秒> 段、缺省 86400；服务端以 auth 头 utc_time
//   派生，客户端以发 auth 头时刻派生，两端对齐）。
// - UDP 形态：RC4(明文)+随机填充+authdata(3)+
//   uid^HMAC[:4] + HMAC-MD5(user_key, 全包)[:1]，
//   回程 authdata 为 7 字节。多用户 user_key 与 TCP
//   同为 key 原文：参考服务端 users 表存原文并以此
//   验 MAC/派生 RC4（参考客户端 UDP 用 md5(key) 与
//   其服务端不一致，多用户 UDP 互通实测确认按服务端
//   口径，2026-12-22）。

/// xorshift128+（auth_chain 填充派生专用 PRNG，种子与
/// 步进与参考实现逐位一致，否则双端填充长对不上）。
struct XorShift128Plus {
    v0: u64,
    v1: u64,
}

impl XorShift128Plus {
    fn new() -> Self {
        Self { v0: 0, v1: 0 }
    }
    fn next(&mut self) -> u64 {
        let mut x = self.v0;
        let y = self.v1;
        self.v0 = y;
        x ^= (x & ((1u64 << 41) - 1)) << 23;
        x ^= y ^ (x >> 17) ^ (y >> 26);
        self.v1 = x;
        x.wrapping_add(y)
    }
    fn init_from_bin(&mut self, bin: &[u8]) {
        let mut seed = [0u8; 16];
        let take = bin.len().min(16);
        seed[..take].copy_from_slice(&bin[..take]);
        self.v0 = u64::from_le_bytes(seed[0..8].try_into().unwrap());
        self.v1 = u64::from_le_bytes(seed[8..16].try_into().unwrap());
    }
    fn init_from_bin_len(&mut self, bin: &[u8], length: usize) {
        let mut seed = [0u8; 16];
        let take = bin.len().min(16);
        seed[..take].copy_from_slice(&bin[..take]);
        seed[0..2].copy_from_slice(&(length as u16).to_le_bytes());
        self.v0 = u64::from_le_bytes(seed[0..8].try_into().unwrap());
        self.v1 = u64::from_le_bytes(seed[8..16].try_into().unwrap());
        for _ in 0..4 {
            self.next();
        }
    }
}

/// RC4 流（auth_chain 内层；收发各一份状态）。
struct Rc4Stream {
    state: [u8; 256],
    i: usize,
    j: usize,
}

impl Rc4Stream {
    fn new(key: &[u8]) -> Self {
        let mut state = [0u8; 256];
        for (i, slot) in state.iter_mut().enumerate() {
            *slot = i as u8;
        }
        let mut j = 0usize;
        for i in 0..256 {
            j = (j + state[i] as usize
                + key[i % key.len()] as usize)
                & 0xFF;
            state.swap(i, j);
        }
        Self { state, i: 0, j: 0 }
    }
    fn process(&mut self, data: &[u8]) -> Vec<u8> {
        let mut out = data.to_vec();
        for byte in out.iter_mut() {
            self.i = (self.i + 1) & 0xFF;
            self.j = (self.j + self.state[self.i] as usize) & 0xFF;
            self.state.swap(self.i, self.j);
            let sum = (self.state[self.i] as usize
                + self.state[self.j] as usize)
                & 0xFF;
            *byte ^= self.state[sum];
        }
        out
    }
}

struct AuthChain {
    /// 变体字母 b'a'..=b'f'（salt 与填充长算法区分）。
    variant: u8,
    protocol_param: String,
    overhead: u16,
    key: Vec<u8>,
    iv: Vec<u8>,
    user_key: Option<Vec<u8>>,
    user_id: Option<[u8; 4]>,
    sent_header: bool,
    recv_buf: Vec<u8>,
    pack_id: u32,
    recv_id: u32,
    last_client_hash: [u8; 16],
    last_server_hash: [u8; 16],
    rc4_enc: Option<Rc4Stream>,
    rc4_dec: Option<Rc4Stream>,
    client_id: [u8; 4],
    connection_id: u32,
    data_size_list: Vec<usize>,
    data_size_list2: Vec<usize>,
    /// auth_chain_c..f 单表（b 用上面双表）。
    data_size_list0: Vec<usize>,
}

impl AuthChain {
    fn new(
        variant: u8,
        protocol_param: String,
        overhead: u16,
    ) -> Self {
        let mut client_id = [0u8; 4];
        client_id.copy_from_slice(&crate::random_bytes(4));
        let conn = crate::random_bytes(4);
        Self {
            variant,
            protocol_param,
            overhead,
            key: Vec::new(),
            iv: Vec::new(),
            user_key: None,
            user_id: None,
            sent_header: false,
            recv_buf: Vec::new(),
            pack_id: 1,
            recv_id: 1,
            last_client_hash: [0; 16],
            last_server_hash: [0; 16],
            rc4_enc: None,
            rc4_dec: None,
            client_id,
            connection_id: u32::from_le_bytes([
                conn[0], conn[1], conn[2], conn[3],
            ]) & 0x00FF_FFFF,
            data_size_list: Vec::new(),
            data_size_list2: Vec::new(),
            data_size_list0: Vec::new(),
        }
    }

    fn salt(&self) -> &'static [u8] {
        match self.variant {
            b'b' => b"auth_chain_b",
            b'c' => b"auth_chain_c",
            b'd' => b"auth_chain_d",
            b'e' => b"auth_chain_e",
            b'f' => b"auth_chain_f",
            _ => b"auth_chain_a",
        }
    }

    /// auth_chain_f 换钥间隔（秒）：protocol_param 的
    /// #<秒> 段（参考实现 split('#')[1] 口径，如
    /// "#3600" 或 "uid:key#3600" 的尾段），缺失/非法/
    /// 非正回退 86400。
    fn key_change_interval(&self) -> u64 {
        self.protocol_param
            .split('#')
            .nth(1)
            .and_then(|seg| {
                seg.split('#').next().unwrap_or_default().parse::<i64>().ok()
            })
            .filter(|v| *v > 0)
            .map(|v| v as u64)
            .unwrap_or(60 * 60 * 24)
    }

    /// 尺寸表派生（b 双表 / c..f 单表）：以主密钥为
    /// xorshift128+ 种子（f 先 XOR 日期钥），双端一致。
    /// f 在 set_key_iv 时以当前时刻预派生、发 auth 头时
    /// 以 auth utc_time 重派生（跨间隔边界仍与服务端
    /// 对齐）；其余变体 now 参数不用。
    fn init_data_size(&mut self, now: u64) {
        let mut seed_key = self.key.clone();
        if self.variant == b'f' {
            let datetime_key =
                now / self.key_change_interval().max(1);
            for (i, byte) in
                datetime_key.to_be_bytes().iter().enumerate()
            {
                if i < seed_key.len() {
                    seed_key[i] ^= byte;
                }
            }
        }
        let mut random = XorShift128Plus::new();
        random.init_from_bin(&seed_key);
        let draw = |random: &mut XorShift128Plus| {
            (random.next() % 2340 % 2040 % 1440) as usize
        };
        match self.variant {
            b'b' => {
                let list_len = (random.next() % 8 + 4) as usize;
                self.data_size_list =
                    (0..list_len).map(|_| draw(&mut random)).collect();
                self.data_size_list.sort_unstable();
                let list_len2 = (random.next() % 16 + 8) as usize;
                self.data_size_list2 =
                    (0..list_len2).map(|_| draw(&mut random)).collect();
                self.data_size_list2.sort_unstable();
            }
            b'c' | b'd' | b'e' | b'f' => {
                let list_len = (random.next() % 24 + 12) as usize;
                self.data_size_list0 =
                    (0..list_len).map(|_| draw(&mut random)).collect();
                self.data_size_list0.sort_unstable();
                if self.variant != b'c' {
                    // d/e/f：表尾不足 1300 时续抽补齐（上限
                    // 64 项），补后重排。
                    let old_len = self.data_size_list0.len();
                    while *self.data_size_list0.last().unwrap_or(&0)
                        < 1300
                        && self.data_size_list0.len() < 64
                    {
                        let v = draw(&mut random);
                        self.data_size_list0.push(v);
                    }
                    if self.data_size_list0.len() != old_len {
                        self.data_size_list0.sort_unstable();
                    }
                }
            }
            _ => {}
        }
    }

    fn rnd_data_len(
        &self,
        buf_size: usize,
        last_hash: &[u8; 16],
        random: &mut XorShift128Plus,
    ) -> usize {
        // a 式分段随机（a 本体与 b/c 超表回退共用）；
        // 调用前 random 须已 init_from_bin_len。
        fn tiered(
            buf_size: usize,
            random: &mut XorShift128Plus,
        ) -> usize {
            if buf_size > 1300 {
                (random.next() % 31) as usize
            } else if buf_size > 900 {
                (random.next() % 127) as usize
            } else if buf_size > 400 {
                (random.next() % 521) as usize
            } else {
                (random.next() % 1021) as usize
            }
        }
        let other = buf_size + self.overhead as usize;
        match self.variant {
            b'b' => {
                if buf_size >= 1440 {
                    return 0;
                }
                random.init_from_bin_len(last_hash, buf_size);
                for list in
                    [&self.data_size_list, &self.data_size_list2]
                {
                    if list.is_empty() {
                        continue;
                    }
                    let pos =
                        list.partition_point(|v| *v < other);
                    let final_pos = pos
                        + (random.next() % list.len() as u64)
                            as usize;
                    if final_pos < list.len() {
                        return list[final_pos] - other;
                    }
                    if std::ptr::eq(list, &self.data_size_list2)
                        && final_pos < pos + list.len() - 1
                    {
                        return 0;
                    }
                }
                tiered(buf_size, random)
            }
            b'c' => {
                // 先 init 再判超表（参考实现 a6c1f69 修正：
                // 否则插入点 PRNG 与对端失步）；超表尾回退
                // 分段随机，分段阈值以 other 计。
                random.init_from_bin_len(last_hash, buf_size);
                let list = &self.data_size_list0;
                if list.is_empty() || other >= *list.last().unwrap()
                {
                    if other >= 1440 {
                        return 0;
                    }
                    return tiered(other, random);
                }
                let pos = list.partition_point(|v| *v < other);
                let final_pos = pos
                    + (random.next() % (list.len() - pos) as u64)
                        as usize;
                list[final_pos] - other
            }
            b'd' => {
                let list = &self.data_size_list0;
                if list.is_empty() || other >= *list.last().unwrap()
                {
                    return 0;
                }
                random.init_from_bin_len(last_hash, buf_size);
                let pos = list.partition_point(|v| *v < other);
                let final_pos = pos
                    + (random.next() % (list.len() - pos) as u64)
                        as usize;
                list[final_pos] - other
            }
            b'e' | b'f' => {
                // init 仍须执行：插入点由同一 PRNG 续算。
                random.init_from_bin_len(last_hash, buf_size);
                let list = &self.data_size_list0;
                if list.is_empty() || other >= *list.last().unwrap()
                {
                    return 0;
                }
                let pos = list.partition_point(|v| *v < other);
                list[pos] - other
            }
            _ => {
                if buf_size > 1440 {
                    return 0;
                }
                random.init_from_bin_len(last_hash, buf_size);
                tiered(buf_size, random)
            }
        }
    }

    fn udp_rnd_data_len(
        last_hash: &[u8; 16],
        random: &mut XorShift128Plus,
    ) -> usize {
        random.init_from_bin(last_hash);
        (random.next() % 127) as usize
    }

    /// 填充交错：随机填充中插入密文，插入点由同一 PRNG
    /// 状态续算（rnd_data_len 已消费若干步）。
    fn rnd_data(
        &self,
        buf: &[u8],
        last_hash: &[u8; 16],
        random: &mut XorShift128Plus,
    ) -> Vec<u8> {
        let rand_len = self.rnd_data_len(buf.len(), last_hash, random);
        if rand_len == 0 {
            return buf.to_vec();
        }
        let start = if buf.is_empty() {
            0
        } else {
            ((random.next() % 8_589_934_609) % rand_len as u64)
                as usize
        };
        let padding = crate::random_bytes(rand_len);
        let mut out = Vec::with_capacity(rand_len + buf.len());
        out.extend_from_slice(&padding[..start]);
        out.extend_from_slice(buf);
        out.extend_from_slice(&padding[start..]);
        out
    }

    /// 组一帧数据（client_dir=true 为客户端->服务端，
    /// 用 last_client_hash/pack_id/rc4_enc；false 仅单测
    /// 模拟服务端帧）。
    fn pack_data(&mut self, buf: &[u8], client_dir: bool) -> Vec<u8> {
        let user_key = self.user_key.clone().unwrap_or_default();
        let (last_hash, pack_id) = if client_dir {
            (self.last_client_hash, self.pack_id)
        } else {
            (self.last_server_hash, self.pack_id)
        };
        let encrypted = if client_dir {
            self.rc4_enc
                .as_mut()
                .expect("auth_chain rc4 未初始化")
                .process(buf)
        } else {
            self.rc4_dec
                .as_mut()
                .expect("auth_chain rc4 未初始化")
                .process(buf)
        };
        let mut random = XorShift128Plus::new();
        let data = self.rnd_data(&encrypted, &last_hash, &mut random);
        let length = (buf.len() as u16)
            ^ u16::from_le_bytes([last_hash[14], last_hash[15]]);
        let mut frame = length.to_le_bytes().to_vec();
        frame.extend_from_slice(&data);
        let mut mac_key = user_key;
        mac_key.extend_from_slice(&pack_id.to_le_bytes());
        let hash = crate::shadowsocks::hmac_md5(&mac_key, &frame);
        frame.extend_from_slice(&hash[..2]);
        if client_dir {
            self.last_client_hash = hash;
        } else {
            self.last_server_hash = hash;
        }
        self.pack_id = self.pack_id.wrapping_add(1);
        frame
    }

    fn pack_auth_data(&mut self, buf: &[u8]) -> Vec<u8> {
        // protocol_param=uid:key（多用户）：user_key 为 key
        // 原文；解析失败按单用户（随机 uid + 主密钥）。
        let mut uid = {
            let bytes = crate::random_bytes(4);
            [bytes[0], bytes[1], bytes[2], bytes[3]]
        };
        if let Some((uid_raw, key_raw)) =
            self.protocol_param.split_once(':')
        {
            if let Ok(parsed) = uid_raw.trim().parse::<u32>() {
                uid = parsed.to_le_bytes();
                // key 取冒号后首段（与参考实现 split 一致）。
                let key_part =
                    key_raw.split(':').next().unwrap_or_default();
                self.user_key = Some(key_part.as_bytes().to_vec());
            }
        }
        if self.user_key.is_none() {
            self.user_key = Some(self.key.clone());
        }
        let user_key = self.user_key.clone().unwrap_or_default();
        self.user_id = Some(uid);

        let check_head = crate::random_bytes(4);
        let mut mac_key = self.iv.clone();
        mac_key.extend_from_slice(&self.key);
        self.last_client_hash =
            crate::shadowsocks::hmac_md5(&mac_key, &check_head);
        let mut out = check_head;
        out.extend_from_slice(&self.last_client_hash[..8]);

        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        if self.variant == b'f' {
            // 服务端以 auth 头 utc_time 派生尺寸表，客户端
            // 同刻重派生（跨换钥边界与预派生可能不同）。
            self.init_data_size(now as u64);
        }
        let mut auth_plain = [0u8; 16];
        auth_plain[0..4].copy_from_slice(&now.to_le_bytes());
        auth_plain[4..8].copy_from_slice(&self.client_id);
        auth_plain[8..12].copy_from_slice(
            &self.connection_id.wrapping_add(1).to_le_bytes(),
        );
        auth_plain[12..14]
            .copy_from_slice(&self.overhead.to_le_bytes());
        let mut password =
            crate::shadowsocks::base64_encode(&user_key).into_bytes();
        password.extend_from_slice(self.salt());
        let aes_key =
            crate::shadowsocks::evp_bytes_to_key(&password, 16);
        let encrypted =
            crate::shadowsocks::aes_block_encrypt(&aes_key, &auth_plain);
        let uid_enc = (u32::from_le_bytes(uid)
            ^ u32::from_le_bytes(
                self.last_client_hash[8..12].try_into().unwrap(),
            ))
        .to_le_bytes();
        let mut data = uid_enc.to_vec();
        data.extend_from_slice(&encrypted);
        self.last_server_hash =
            crate::shadowsocks::hmac_md5(&user_key, &data);
        out.extend_from_slice(&data);
        out.extend_from_slice(&self.last_server_hash[..4]);

        let mut rc4_password =
            crate::shadowsocks::base64_encode(&user_key).into_bytes();
        rc4_password.extend_from_slice(
            crate::shadowsocks::base64_encode(&self.last_client_hash)
                .as_bytes(),
        );
        let rc4_key =
            crate::shadowsocks::evp_bytes_to_key(&rc4_password, 16);
        self.rc4_enc = Some(Rc4Stream::new(&rc4_key));
        self.rc4_dec = Some(Rc4Stream::new(&rc4_key));
        out.extend(self.pack_data(buf, true));
        out
    }

    /// UDP 多用户 user_key：key 原文（与 TCP 相同，
    /// 与参考服务端 users 表口径一致；见文件头注）。
    fn ensure_udp_user(&mut self) {
        if self.user_key.is_some() {
            return;
        }
        if let Some((uid_raw, key_raw)) =
            self.protocol_param.split_once(':')
        {
            if let Ok(parsed) = uid_raw.trim().parse::<u32>() {
                let key_part =
                    key_raw.split(':').next().unwrap_or_default();
                self.user_key =
                    Some(key_part.as_bytes().to_vec());
                self.user_id = Some(parsed.to_le_bytes());
                return;
            }
        }
        let bytes = crate::random_bytes(4);
        self.user_id = Some([bytes[0], bytes[1], bytes[2], bytes[3]]);
        self.user_key = Some(self.key.clone());
    }

    fn udp_rc4(&self, md5data: &[u8; 16]) -> Rc4Stream {
        let user_key = self.user_key.clone().unwrap_or_default();
        let mut password =
            crate::shadowsocks::base64_encode(&user_key).into_bytes();
        password.extend_from_slice(
            crate::shadowsocks::base64_encode(md5data).as_bytes(),
        );
        let key = crate::shadowsocks::evp_bytes_to_key(&password, 16);
        Rc4Stream::new(&key)
    }
}

impl crate::shadowsocks::PlainTransform for AuthChain {
    fn set_key_iv(&mut self, key: &[u8], iv: &[u8]) {
        self.key = key.to_vec();
        self.iv = iv.to_vec();
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        self.init_data_size(now);
    }
    fn max_input_chunk(&self) -> usize {
        2800
    }
    fn pre_encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let mut out = Vec::new();
        let mut rest = data;
        if !self.sent_header {
            self.sent_header = true;
            let head = ssr_head_size(data);
            let take = data.len().min(head + ssr_random_below(32));
            out.extend(self.pack_auth_data(&data[..take]));
            rest = &data[take..];
        }
        while rest.len() > 2800 {
            let chunk = rest[..2800].to_vec();
            out.extend(self.pack_data(&chunk, true));
            rest = &rest[2800..];
        }
        let tail = rest.to_vec();
        out.extend(self.pack_data(&tail, true));
        Ok(out)
    }
    fn post_decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        let user_key = self.user_key.clone().unwrap_or_default();
        self.recv_buf.extend_from_slice(data);
        let mut out = Vec::new();
        while self.recv_buf.len() > 4 {
            let data_len = (u16::from_le_bytes([
                self.recv_buf[0],
                self.recv_buf[1],
            ]) ^ u16::from_le_bytes([
                self.last_server_hash[14],
                self.last_server_hash[15],
            ])) as usize;
            let mut random = XorShift128Plus::new();
            let rand_len = self.rnd_data_len(
                data_len,
                &self.last_server_hash,
                &mut random,
            );
            let length = data_len + rand_len;
            if length >= 4096 {
                return Err(
                    "SSR auth_chain 回程长度非法（密码/协议可能不正确）"
                        .into(),
                );
            }
            if length + 4 > self.recv_buf.len() {
                break;
            }
            let mut mac_key = user_key.clone();
            mac_key.extend_from_slice(&self.recv_id.to_le_bytes());
            let hash = crate::shadowsocks::hmac_md5(
                &mac_key,
                &self.recv_buf[..length + 2],
            );
            if hash[..2] != self.recv_buf[length + 2..length + 4] {
                return Err(
                    "SSR auth_chain 回程 MAC 不符（密码/协议可能不正确）"
                        .into(),
                );
            }
            let pos = if data_len > 0 && rand_len > 0 {
                2 + ((random.next() % 8_589_934_609)
                    % rand_len as u64) as usize
            } else {
                2
            };
            if pos + data_len > length + 2 {
                return Err("SSR auth_chain 回程填充长度非法".into());
            }
            let encrypted =
                self.recv_buf[pos..pos + data_len].to_vec();
            let plain = self
                .rc4_dec
                .as_mut()
                .ok_or("SSR auth_chain 回程先于 auth 头")?
                .process(&encrypted);
            self.last_server_hash = hash;
            if self.recv_id == 1 {
                // 服务端首帧前置 tcp_mss u16 LE，剥除。
                if plain.len() < 2 {
                    return Err(
                        "SSR auth_chain 首帧缺少 tcp_mss".into(),
                    );
                }
                out.extend_from_slice(&plain[2..]);
            } else {
                out.extend_from_slice(&plain);
            }
            self.recv_id = self.recv_id.wrapping_add(1);
            self.recv_buf.drain(..length + 4);
        }
        Ok(out)
    }
    fn udp_pre_encrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.ensure_udp_user();
        let user_key = self.user_key.clone().unwrap_or_default();
        let authdata = crate::random_bytes(3);
        let md5data =
            crate::shadowsocks::hmac_md5(&self.key, &authdata);
        let uid = self.user_id.unwrap_or([0; 4]);
        let uid_enc = (u32::from_le_bytes(uid)
            ^ u32::from_le_bytes(md5data[0..4].try_into().unwrap()))
        .to_le_bytes();
        let mut random = XorShift128Plus::new();
        let rand_len = Self::udp_rnd_data_len(&md5data, &mut random);
        let mut out = self.udp_rc4(&md5data).process(data);
        out.extend(crate::random_bytes(rand_len));
        out.extend_from_slice(&authdata);
        out.extend_from_slice(&uid_enc);
        let mac = crate::shadowsocks::hmac_md5(&user_key, &out);
        out.push(mac[0]);
        Ok(out)
    }
    fn udp_post_decrypt(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        self.ensure_udp_user();
        let user_key = self.user_key.clone().unwrap_or_default();
        if data.len() <= 8 {
            return Err("SSR auth_chain UDP 回程过短".into());
        }
        let mac =
            crate::shadowsocks::hmac_md5(&user_key, &data[..data.len() - 1]);
        if mac[0] != data[data.len() - 1] {
            return Err("SSR auth_chain UDP 回程 MAC 不符".into());
        }
        let authdata = &data[data.len() - 8..data.len() - 1];
        let md5data =
            crate::shadowsocks::hmac_md5(&self.key, authdata);
        let mut random = XorShift128Plus::new();
        let rand_len = Self::udp_rnd_data_len(&md5data, &mut random);
        if data.len() < 8 + rand_len {
            return Err("SSR auth_chain UDP 回程填充长度非法".into());
        }
        Ok(self
            .udp_rc4(&md5data)
            .process(&data[..data.len() - 8 - rand_len]))
    }
}

// MARK: SSR tls1.2_ticket_auth / tls1.2_ticket_fastauth obfs
//
// 伪 TLS1.2 session-ticket 握手（传输层，加密后）：
// - ClientHello random = [time BE u32 | 18 随机 |
//   HMAC-SHA1(key+client_id, 前 22B)[:10]]，session id
//   即 32B client_id，扩展含 SNI（obfs_param 首选域名）
//   与随机 session ticket。key 为主密钥（见
//   shadowsocks::ssr_server_key）。
// - 服务端回 ServerHello（random 同法认证）+ 可选
//   NewSessionTicket + ChangeCipherSpec + Finished
//   （尾 10B 为 HMAC-SHA1(key+client_id, 此前全部)[:10]）。
// - 客户端回 CCS + Finished（同法尾 HMAC），此后双向
//   TLS appdata 记录（0x17 0303 len）分帧。
// - fastauth：ClientHello 与 CCS/Finished 同批发出、
//   不等服务端 flight（服务端仍回 flight，客户端照常
//   校验）；ticket_auth：等 flight 校验后再发 Finished。

struct TlsTicketAuth {
    key: Vec<u8>,
    client_id: [u8; 32],
}

impl TlsTicketAuth {
    fn new(key: Vec<u8>) -> Self {
        let mut client_id = [0u8; 32];
        client_id.copy_from_slice(&crate::random_bytes(32));
        Self { key, client_id }
    }

    fn hmac_key(&self) -> Vec<u8> {
        let mut key = self.key.clone();
        key.extend_from_slice(&self.client_id);
        key
    }

    fn auth_random(&self) -> [u8; 32] {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs() as u32)
            .unwrap_or(0);
        let mut data = Vec::with_capacity(32);
        data.extend_from_slice(&now.to_be_bytes());
        data.extend(crate::random_bytes(18));
        let mac =
            crate::shadowsocks::hmac_sha1(&self.hmac_key(), &data);
        data.extend_from_slice(&mac[..10]);
        data.try_into().unwrap()
    }

    fn client_hello(&self, cfg: &NodeConfig) -> Vec<u8> {
        // SNI 主机：obfs_param 优先、逗号列表随机取一；
        // 末字符为数字（IP 形态）时不发域名（空 SNI）。
        let param = if cfg.ssr_obfs_param.is_empty() {
            cfg.host.clone()
        } else {
            cfg.ssr_obfs_param.clone()
        };
        let hosts: Vec<&str> = param.split(',').collect();
        let mut host = hosts[ssr_random_below(hosts.len())].trim();
        if host.chars().last().is_some_and(|c| c.is_ascii_digit()) {
            host = "";
        }
        let mut body = Vec::new();
        body.extend_from_slice(&[0x03, 0x03]);
        body.extend_from_slice(&self.auth_random());
        body.push(0x20);
        body.extend_from_slice(&self.client_id);
        // cipher suites + compression（参考客户端固定集）。
        body.extend_from_slice(&[
            0x00, 0x1c, 0xc0, 0x2b, 0xc0, 0x2f, 0xcc, 0xa9, 0xcc,
            0xa8, 0xcc, 0x14, 0xcc, 0x13, 0xc0, 0x0a, 0xc0, 0x14,
            0xc0, 0x09, 0xc0, 0x13, 0x00, 0x9c, 0x00, 0x35, 0x00,
            0x2f, 0x00, 0x0a, 0x01, 0x00,
        ]);
        let mut ext = Vec::new();
        ext.extend_from_slice(&[0xff, 0x01, 0x00, 0x01, 0x00]);
        // SNI
        let name = host.as_bytes();
        let mut sni_data = vec![0u8];
        sni_data.extend_from_slice(&(name.len() as u16).to_be_bytes());
        sni_data.extend_from_slice(name);
        ext.extend_from_slice(&[0x00, 0x00]);
        ext.extend_from_slice(
            &((sni_data.len() + 2) as u16).to_be_bytes(),
        );
        ext.extend_from_slice(&(sni_data.len() as u16).to_be_bytes());
        ext.extend_from_slice(&sni_data);
        // extended master secret
        ext.extend_from_slice(&[0x00, 0x17, 0x00, 0x00]);
        // session ticket（随机长随机内容）
        let ticket_len = (ssr_random_below(17) + 8) * 16;
        ext.extend_from_slice(&[0x00, 0x23]);
        ext.extend_from_slice(&(ticket_len as u16).to_be_bytes());
        ext.extend(crate::random_bytes(ticket_len));
        // signature algorithms / status request / SCT /
        // channel id / ec point formats / supported groups
        ext.extend_from_slice(&[
            0x00, 0x0d, 0x00, 0x16, 0x00, 0x14, 0x06, 0x01, 0x06,
            0x03, 0x05, 0x01, 0x05, 0x03, 0x04, 0x01, 0x04, 0x03,
            0x03, 0x01, 0x03, 0x03, 0x02, 0x01, 0x02, 0x03,
        ]);
        ext.extend_from_slice(&[
            0x00, 0x05, 0x00, 0x05, 0x01, 0x00, 0x00, 0x00, 0x00,
        ]);
        ext.extend_from_slice(&[0x00, 0x12, 0x00, 0x00]);
        ext.extend_from_slice(&[0x75, 0x50, 0x00, 0x00]);
        ext.extend_from_slice(&[0x00, 0x0b, 0x00, 0x02, 0x01, 0x00]);
        ext.extend_from_slice(&[
            0x00, 0x0a, 0x00, 0x06, 0x00, 0x04, 0x00, 0x17, 0x00,
            0x18,
        ]);
        body.extend_from_slice(&(ext.len() as u16).to_be_bytes());
        body.extend_from_slice(&ext);
        let mut record = vec![0x16, 0x03, 0x01];
        record.extend_from_slice(
            &((body.len() + 4) as u16).to_be_bytes(),
        );
        record.push(0x01);
        record.extend_from_slice(&[0x00]);
        record.extend_from_slice(&(body.len() as u16).to_be_bytes());
        record.extend_from_slice(&body);
        record
    }

    fn finished(&self) -> Vec<u8> {
        let mut data = vec![0x14, 0x03, 0x03, 0x00, 0x01, 0x01];
        data.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x20]);
        data.extend(crate::random_bytes(22));
        let mac =
            crate::shadowsocks::hmac_sha1(&self.hmac_key(), &data);
        data.extend_from_slice(&mac[..10]);
        data
    }

    /// 校验服务端 flight（SH [+NST] + CCS + Finished 全文）。
    fn verify_server_flight(&self, flight: &[u8]) -> Result<(), String> {
        if flight.len() < 11 + 32 + 1 + 32 {
            return Err("SSR tls1.2_ticket_auth 服务端 flight 过短".into());
        }
        if flight[0] != 0x16 || flight[5] != 0x02 {
            return Err(
                "SSR tls1.2_ticket_auth 服务端首记录不是 ServerHello"
                    .into(),
            );
        }
        let mac = crate::shadowsocks::hmac_sha1(
            &self.hmac_key(),
            &flight[11..33],
        );
        if mac[..10] != flight[33..43] {
            return Err(
                "SSR tls1.2_ticket_auth ServerHello 认证不符\
                 （密码/obfs 可能不正确）"
                    .into(),
            );
        }
        let tail = crate::shadowsocks::hmac_sha1(
            &self.hmac_key(),
            &flight[..flight.len() - 10],
        );
        if tail[..10] != flight[flight.len() - 10..] {
            return Err(
                "SSR tls1.2_ticket_auth Finished 认证不符".into(),
            );
        }
        Ok(())
    }
}

/// 读服务端 flight 直到 Finished 记录完整；返回
/// (flight, 其后已读到的 appdata 余量)。
async fn read_tls_ticket_flight(
    stream: &mut BoxStream,
    auth: &TlsTicketAuth,
) -> Result<Vec<u8>, String> {
    use tokio::io::AsyncReadExt as _;
    let mut buf: Vec<u8> = Vec::new();
    let mut flight_len: Option<usize> = None;
    loop {
        if let Some(total) = flight_len {
            if buf.len() >= total {
                let rest = buf.split_off(total);
                auth.verify_server_flight(&buf)?;
                return Ok(rest);
            }
        } else {
            // 逐记录扫描：SH/NST/CCS 后跟 Finished(0x16)
            // 即 flight 结束。记录长有界防内存堆积。
            let mut offset = 0usize;
            let mut seen_ccs = false;
            while buf.len() >= offset + 5 {
                let record_len = u16::from_be_bytes([
                    buf[offset + 3],
                    buf[offset + 4],
                ]) as usize;
                if record_len > 18 * 1024 {
                    return Err(
                        "SSR tls1.2_ticket_auth 记录过长".into(),
                    );
                }
                if buf.len() < offset + 5 + record_len {
                    break;
                }
                let record_type = buf[offset];
                offset += 5 + record_len;
                if record_type == 0x14 {
                    seen_ccs = true;
                } else if record_type == 0x16 && seen_ccs {
                    flight_len = Some(offset);
                    break;
                } else if record_type == 0x17 {
                    return Err(
                        "SSR tls1.2_ticket_auth 握手未完先到 appdata"
                            .into(),
                    );
                }
            }
            if buf.len() > 64 * 1024 {
                return Err(
                    "SSR tls1.2_ticket_auth flight 过大".into(),
                );
            }
            if flight_len.is_some() {
                continue;
            }
        }
        let mut chunk = vec![0u8; 8192];
        let n = tokio::time::timeout(
            crate::tls_client::IO_TIMEOUT,
            stream.read(&mut chunk),
        )
        .await
        .map_err(|_| {
            "SSR tls1.2_ticket_auth 等待服务端 flight 超时".to_string()
        })?
        .map_err(|e| format!("SSR tls1.2_ticket_auth 读取失败：{e}"))?;
        if n == 0 {
            return Err(
                "SSR tls1.2_ticket_auth 服务端在握手中关闭".into(),
            );
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

struct TlsObfsReadHalf {
    inner: Pin<Box<dyn tokio::io::AsyncRead + Send>>,
    /// BytesMut + read_buf 直读、split_to 零拷贝切记录：
    /// 此前每读 vec![0u8; 32KiB] 清零分配 + extend 拷贝
    /// 进 buf，交付再 to_vec 拷贝 + drain memmove，
    /// 一条记录三拷贝一清零。
    buf: BytesMut,
    plain: BytesMut,
}

impl ChunkReadHalf for TlsObfsReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, String>> + Send + '_>>
    {
        Box::pin(async move {
            use tokio::io::AsyncReadExt as _;
            loop {
                if !self.plain.is_empty() {
                    return Ok(Some(
                        self.plain.split().freeze(),
                    ));
                }
                if self.buf.len() >= 5 {
                    if self.buf[0] != 0x17 {
                        return Err(format!(
                            "SSR tls obfs 回程记录类型 {:#04x} 不是 appdata",
                            self.buf[0]
                        ));
                    }
                    let size = u16::from_be_bytes([
                        self.buf[3],
                        self.buf[4],
                    ]) as usize;
                    if size > 18 * 1024 {
                        return Err(
                            "SSR tls obfs 回程记录过长".into(),
                        );
                    }
                    if self.buf.len() >= 5 + size {
                        self.buf.advance(5);
                        self.plain = self.buf.split_to(size);
                        continue;
                    }
                }
                if self.buf.capacity() - self.buf.len()
                    < 32 * 1024
                {
                    self.buf.reserve(32 * 1024);
                }
                let n = self
                    .inner
                    .read_buf(&mut self.buf)
                    .await
                    .map_err(|e| {
                        format!("SSR tls obfs 读取失败：{e}")
                    })?;
                if n == 0 {
                    if self.buf.is_empty() {
                        return Ok(None);
                    }
                    return Err(
                        "SSR tls obfs 记录未完整即关闭".into(),
                    );
                }
            }
        })
    }
}

struct TlsObfsWriteHalf {
    inner: Pin<Box<dyn tokio::io::AsyncWrite + Send>>,
}

impl ChunkWriteHalf for TlsObfsWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>
    {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            for chunk in data.chunks(4096) {
                let mut record =
                    Vec::with_capacity(chunk.len() + 5);
                record.extend_from_slice(&[0x17, 0x03, 0x03]);
                record.extend_from_slice(
                    &(chunk.len() as u16).to_be_bytes(),
                );
                record.extend_from_slice(chunk);
                self.inner
                    .write_all(&record)
                    .await
                    .map_err(|e| {
                        format!("SSR tls obfs 发送失败：{e}")
                    })?;
            }
            Ok(())
        })
    }
    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move {
            use tokio::io::AsyncWriteExt as _;
            let _ = self.inner.shutdown().await;
        })
    }
}

/// tls1.2_ticket_auth/fastauth 握手后把传输包成
/// appdata 记录流。握手在建连期完成（服务端 flight
/// 认证失败即建连失败，不把坏连接交给上层）。
async fn tls_ticket_wrap(
    mut raw: BoxStream,
    cfg: &NodeConfig,
    fast: bool,
) -> Result<BoxStream, String> {
    use tokio::io::AsyncWriteExt as _;
    let key = crate::shadowsocks::ssr_server_key(
        &cfg.ss_method,
        &cfg.password,
    )?;
    let auth = TlsTicketAuth::new(key);
    let hello = auth.client_hello(cfg);
    if fast {
        let mut flight = hello;
        flight.extend(auth.finished());
        tokio::time::timeout(
            crate::tls_client::IO_TIMEOUT,
            raw.write_all(&flight),
        )
        .await
        .map_err(|_| {
            "SSR tls1.2_ticket_fastauth ClientHello 发送超时"
                .to_string()
        })?
        .map_err(|e| {
            format!("SSR tls1.2_ticket_fastauth 发送失败：{e}")
        })?;
    } else {
        tokio::time::timeout(
            crate::tls_client::IO_TIMEOUT,
            raw.write_all(&hello),
        )
        .await
        .map_err(|_| {
            "SSR tls1.2_ticket_auth ClientHello 发送超时".to_string()
        })?
        .map_err(|e| {
            format!("SSR tls1.2_ticket_auth 发送失败：{e}")
        })?;
    }
    let rest = read_tls_ticket_flight(&mut raw, &auth).await?;
    if !fast {
        tokio::time::timeout(
            crate::tls_client::IO_TIMEOUT,
            raw.write_all(&auth.finished()),
        )
        .await
        .map_err(|_| {
            "SSR tls1.2_ticket_auth Finished 发送超时".to_string()
        })?
        .map_err(|e| {
            format!("SSR tls1.2_ticket_auth 发送失败：{e}")
        })?;
    }
    let (read, write) = tokio::io::split(raw);
    Ok(Box::pin(StreamAdapter::new(
        TlsObfsReadHalf {
            inner: Box::pin(read),
            buf: BytesMut::from(&rest[..]),
            plain: BytesMut::new(),
        },
        TlsObfsWriteHalf {
            inner: Box::pin(write),
        },
    )))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn md5_vectors() {
        assert_eq!(md5_hex(b""), "d41d8cd98f00b204e9800998ecf8427e");
        assert_eq!(md5_hex(b"abc"), "900150983cd24fb0d6963f7d28e17f72");
        assert_eq!(
            md5_hex(b"The quick brown fox jumps over the lazy dog"),
            "9e107d9d372bb6826bd81d3542a419d6"
        );
    }

    #[tokio::test]
    async fn ssr_http_obfs_read_half_header_then_payload() {
        use tokio::io::AsyncWriteExt as _;
        let (mut peer, client) = tokio::io::duplex(4096);
        let mut half = HttpObfsReadHalf {
            inner: Box::pin(client),
            header_done: false,
            buf: BytesMut::new(),
        };
        // 响应头与首段载荷同批、且头跨两次写到达。
        peer.write_all(b"HTTP/1.1 200 OK\r\n\r").await.unwrap();
        peer.write_all(b"\nhello").await.unwrap();
        assert_eq!(
            half.read_chunk().await.unwrap().unwrap().as_ref(),
            b"hello"
        );
        peer.write_all(b"world").await.unwrap();
        assert_eq!(
            half.read_chunk().await.unwrap().unwrap().as_ref(),
            b"world"
        );
        drop(peer);
        assert!(half.read_chunk().await.unwrap().is_none());
    }

    #[tokio::test]
    async fn ssr_tls_obfs_read_half_records_and_partial() {
        use tokio::io::AsyncWriteExt as _;
        let (mut peer, client) = tokio::io::duplex(4096);
        let mut half = TlsObfsReadHalf {
            inner: Box::pin(client),
            buf: BytesMut::new(),
            plain: BytesMut::new(),
        };
        // 两条记录同批到达，逐条交付不串话。
        peer.write_all(b"\x17\x03\x03\x00\x03abc\x17\x03\x03\x00\x02de")
            .await
            .unwrap();
        assert_eq!(
            half.read_chunk().await.unwrap().unwrap().as_ref(),
            b"abc"
        );
        assert_eq!(
            half.read_chunk().await.unwrap().unwrap().as_ref(),
            b"de"
        );
        // 记录跨两次写到达。
        peer.write_all(b"\x17\x03\x03\x00\x04fg").await.unwrap();
        peer.write_all(b"hi").await.unwrap();
        assert_eq!(
            half.read_chunk().await.unwrap().unwrap().as_ref(),
            b"fghi"
        );
        // 记录未完整即 EOF：报错而非静默截断。
        peer.write_all(b"\x17\x03\x03\x00\x04xy").await.unwrap();
        drop(peer);
        assert!(half.read_chunk().await.is_err());
    }

    #[test]
    fn padding_reader_writer_roundtrip() {
        let mut writer = PaddingWriter::new(true);
        let mut reader = PaddingReader::new(true);
        for i in 0..10 {
            let data = vec![i as u8; 100 + i * 37];
            for unit in writer.wrap(&data) {
                // 逐字节喂入验证跨帧解析。
                for byte in unit.iter() {
                    reader.feed(&[*byte]);
                }
            }
            assert_eq!(reader.pop().unwrap().as_ref(), data.as_slice());
        }
    }

    #[test]
    fn capsule_roundtrip() {
        let mut buf = encode_datagram_capsule(b"hello");
        buf.extend_from_slice(&encode_datagram_capsule(b"world!"));
        let (datagrams, used) = parse_capsules(&buf);
        assert_eq!(used, buf.len());
        assert_eq!(datagrams, vec![b"hello".to_vec(), b"world!".to_vec()]);
        assert_eq!(
            connect_udp_path("::1", 53),
            "/.well-known/masque/udp/%3A%3A1/53/"
        );
    }

    #[test]
    fn scheme_parse() {
        let scheme = PaddingScheme::default_scheme();
        assert_eq!(scheme.stop, 8);
        assert_eq!(scheme.padding0_len(), 30);
        assert_eq!(scheme.md5_hex().len(), 32);
    }
    #[test]
    fn ssr_http_obfs_first_packet_and_config() {
        let mut cfg = NodeConfig::default();
        cfg.host = "127.0.0.1".into();
        cfg.port = 8388;
        cfg.ssr_obfs_param = "example.com,other.example".into();
        let write = HttpObfsWriteHalf::new(
            Box::pin(tokio::io::sink()),
            false,
            &cfg,
        );
        let packet = write.first_packet(&[0x01, 0x7f, 0x00]);
        let text = String::from_utf8_lossy(&packet);
        assert!(text.starts_with("GET /%01%7f%00 HTTP/1.1\r\n"));
        assert!(text.contains("Host: example.com:8388\r\n"));
        assert!(text.ends_with("\r\n\r\n"));
        // 配置校验：已实现组合放行，未实现明确报错。
        let mut node = NodeConfig::default();
        node.protocol = ProtocolKind::Ssr;
        node.host = "127.0.0.1".into();
        node.port = 8388;
        node.ss_method = "aes-256-cfb".into();
        node.password = "pw".into();
        node.ssr_protocol = "auth_aes128_md5".into();
        node.ssr_obfs = "http_simple".into();
        assert!(node.validate().is_ok(), "{:?}", node.validate());
        node.ssr_protocol = "auth_chain_a".into();
        node.ssr_obfs = "tls1.2_ticket_auth".into();
        assert!(node.validate().is_ok(), "{:?}", node.validate());
        node.ssr_protocol = "auth_chain_b".into();
        node.ssr_obfs = "tls1.2_ticket_fastauth".into();
        assert!(node.validate().is_ok(), "{:?}", node.validate());
        for proto in [
            "auth_chain_c",
            "auth_chain_d",
            "auth_chain_e",
            "auth_chain_f",
            "auth_chain_f_compatible",
        ] {
            node.ssr_protocol = proto.into();
            node.ssr_obfs = "random_head".into();
            assert!(
                node.validate().is_ok(),
                "{proto}: {:?}",
                node.validate()
            );
        }
        // 非法组合仍明确拒绝：auth_chain_* + AEAD、未知值。
        node.ssr_protocol = "auth_chain_c".into();
        node.ss_method = "aes-256-gcm".into();
        assert!(node.validate().is_err());
        node.ss_method = "aes-256-cfb".into();
        node.ssr_protocol = "auth_chain_g".into();
        assert!(node.validate().unwrap_err().contains("未实现"));
        node.ssr_protocol = "origin".into();
        node.ssr_obfs = "random_head2".into();
        assert!(node.validate().unwrap_err().contains("未实现"));
    }

    #[test]
    fn ssr_auth_aes128_pack_and_post_decrypt() {
        use crate::shadowsocks::PlainTransform as _;
        let key = crate::shadowsocks::evp_bytes_to_key(b"pw", 32);
        let iv = vec![7u8; 16];
        let mut client = AuthAes128::new(true, String::new());
        client.set_key_iv(&key, &iv);
        // 首包：check_head(1)+mac(6)+uid(4)+aes头(16)+mac(4)+rnd+addr+tail(4)
        let addr = [1u8, 127, 0, 0, 1, 0, 80];
        let wire = client.pre_encrypt(&addr).unwrap();
        let mut mac_key = iv.clone();
        mac_key.extend_from_slice(&key);
        let check = crate::shadowsocks::hmac_md5(&mac_key, &wire[..1]);
        assert_eq!(&check[..6], &wire[1..7]);
        let auth_mac =
            crate::shadowsocks::hmac_md5(&mac_key, &wire[7..27]);
        assert_eq!(&auth_mac[..4], &wire[27..31]);
        // 服务端回程 pack_data（pack_id=1，user_key=主密钥）：
        // 手工构造后 client post_decrypt 应还原载荷（分片喂入）。
        let mut server = AuthAes128::new(true, String::new());
        server.set_key_iv(&key, &iv);
        server.ensure_user();
        server.user_key = Some(key.clone());
        let frame = server.pack_data(b"hello-ssr");
        let mut out = Vec::new();
        for byte in frame.iter() {
            out.extend(client.post_decrypt(&[*byte]).unwrap());
        }
        assert_eq!(out, b"hello-ssr");
        // UDP 形态：pre 带 uid+mac，post 以主密钥验。
        let udp = client.udp_pre_encrypt(b"payload").unwrap();
        assert_eq!(udp.len(), 7 + 4 + 4);
        let mut resp = b"reply".to_vec();
        let mac = crate::shadowsocks::hmac_md5(&key, &resp);
        resp.extend_from_slice(&mac[..4]);
        assert_eq!(client.udp_post_decrypt(&resp).unwrap(), b"reply");
    }

    #[test]
    fn ssr_auth_sha1_v4_pack_and_post_decrypt() {
        use crate::shadowsocks::PlainTransform as _;
        let key = crate::shadowsocks::evp_bytes_to_key(b"pw", 32);
        let mut client = AuthSha1V4::new();
        client.set_key_iv(&key, &[3u8; 16]);
        let wire = client
            .pre_encrypt(&[1, 127, 0, 0, 1, 0, 80])
            .unwrap();
        // 首帧长度字段覆盖 auth 帧，尾随空 pack_data 帧。
        let auth_len =
            u16::from_be_bytes([wire[0], wire[1]]) as usize;
        assert!(auth_len < wire.len());
        let frame = AuthSha1V4::pack_data(b"hello-v4");
        let mut out = Vec::new();
        for chunk in frame.chunks(3) {
            out.extend(client.post_decrypt(chunk).unwrap());
        }
        assert_eq!(out, b"hello-v4");
    }
    #[test]
    fn ssr_auth_chain_pack_and_post_decrypt() {
        use crate::shadowsocks::PlainTransform as _;
        for variant in [b'a', b'b', b'c', b'd', b'e', b'f'] {
            // method=none 形态：key=EVP(password,16)、iv 空。
            let key =
                crate::shadowsocks::evp_bytes_to_key(b"pw", 16);
            let mut client = AuthChain::new(
                variant,
                String::new(),
                9, // protocol 4 + tls obfs 5
            );
            client.set_key_iv(&key, &[]);
            let addr = [1u8, 127, 0, 0, 1, 0, 80];
            let wire = client.pre_encrypt(&addr).unwrap();
            // auth 头：check_head HMAC + auth HMAC 可复算。
            let check = crate::shadowsocks::hmac_md5(&key, &wire[..4]);
            assert_eq!(&check[..8], &wire[4..12], "variant={}", variant as char);
            let auth_mac =
                crate::shadowsocks::hmac_md5(&key, &wire[12..32]);
            assert_eq!(&auth_mac[..4], &wire[32..36], "variant={}", variant as char);
            // 服务端回程帧（pack_id=1、last_server_hash 与
            // 客户端一致、RC4 同密钥新流）：首帧前置 mss。
            let mut server = AuthChain::new(
                variant,
                String::new(),
                9,
            );
            server.set_key_iv(&key, &[]);
            server.user_key = Some(key.clone());
            server.last_server_hash = client.last_server_hash;
            let rc4_key = {
                let mut pw = crate::shadowsocks::base64_encode(&key)
                    .into_bytes();
                pw.extend_from_slice(
                    // RC4 密钥材料是首包 check_head 的 HMAC
                    // （初始 last_client_hash，数据帧后已推进）。
                    crate::shadowsocks::base64_encode(&check)
                    .as_bytes(),
                );
                crate::shadowsocks::evp_bytes_to_key(&pw, 16)
            };
            server.rc4_dec = Some(Rc4Stream::new(&rc4_key));
            let mut payload = 1460u16.to_le_bytes().to_vec();
            payload.extend_from_slice(b"hello-chain");
            let frame = server.pack_data(&payload, false);
            let frame2 = server.pack_data(b"second", false);
            let mut out = Vec::new();
            for byte in frame.iter().chain(frame2.iter()) {
                out.extend(client.post_decrypt(&[*byte]).unwrap());
            }
            assert_eq!(out, b"hello-chainsecond", "variant={}", variant as char);
            // UDP 形态往返（服务端回程 authdata 7B）。
            let udp = client.udp_pre_encrypt(b"payload").unwrap();
            assert!(udp.len() > 7 + 8);
            let mut resp_client = AuthChain::new(
                variant,
                String::new(),
                9,
            );
            resp_client.set_key_iv(&key, &[]);
            // 手工构造服务端 UDP 回程并校验解码。
            resp_client.ensure_udp_user();
            let user_key =
                resp_client.user_key.clone().unwrap();
            let authdata = crate::random_bytes(7);
            let md5data =
                crate::shadowsocks::hmac_md5(&key, &authdata);
            let mut random = XorShift128Plus::new();
            let rand_len =
                AuthChain::udp_rnd_data_len(&md5data, &mut random);
            let mut resp =
                resp_client.udp_rc4(&md5data).process(b"reply");
            resp.extend(crate::random_bytes(rand_len));
            resp.extend_from_slice(&authdata);
            let mac =
                crate::shadowsocks::hmac_md5(&user_key, &resp);
            resp.push(mac[0]);
            assert_eq!(
                resp_client.udp_post_decrypt(&resp).unwrap(),
                b"reply",
                "variant={}", variant as char
            );
        }
    }

    #[test]
    fn ssr_random_head_crc_property() {
        // 头 + CRC32 补数小端整段 CRC32 == 0xFFFF_FFFF
        // （服务端校验口径），长度 4..=99 + 4。
        for _ in 0..64 {
            let head_len = 4 + ssr_random_below(96);
            assert!((4..=99).contains(&head_len));
            let mut head = crate::random_bytes(head_len);
            let crc = 0xFFFF_FFFFu32
                .wrapping_sub(crate::shadowsocks::crc32(&head));
            head.extend_from_slice(&crc.to_le_bytes());
            assert_eq!(
                crate::shadowsocks::crc32(&head),
                0xFFFF_FFFF
            );
        }
        // f 换钥间隔解析：#<秒> 段、缺省与非法回退。
        let f = |param: &str| {
            AuthChain::new(b'f', param.into(), 4)
                .key_change_interval()
        };
        assert_eq!(f(""), 86_400);
        assert_eq!(f("#3600"), 3600);
        assert_eq!(f("64#7200"), 7200);
        assert_eq!(f("#0"), 86_400);
        assert_eq!(f("#abc"), 86_400);
    }

    #[test]
    fn ssr_tls_ticket_hello_and_flight_verify() {
        let mut cfg = NodeConfig::default();
        cfg.host = "127.0.0.1".into();
        cfg.port = 8388;
        cfg.ssr_obfs_param = "example.com".into();
        let auth = TlsTicketAuth::new(b"pw".to_vec());
        let hello = auth.client_hello(&cfg);
        assert_eq!(&hello[..3], &[0x16, 0x03, 0x01]);
        let record_len =
            u16::from_be_bytes([hello[3], hello[4]]) as usize;
        assert_eq!(record_len + 5, hello.len());
        assert_eq!(hello[5], 0x01);
        // random 认证字段可复算、session id = client_id。
        let mac = crate::shadowsocks::hmac_sha1(
            &auth.hmac_key(),
            &hello[11..33],
        );
        assert_eq!(&mac[..10], &hello[33..43]);
        assert_eq!(&hello[44..76], &auth.client_id);
        assert!(hello
            .windows(b"example.com".len())
            .any(|w| w == b"example.com"));
        // 构造服务端 flight 并校验；篡改后须失败。
        let mut flight = vec![0x16, 0x03, 0x03, 0x00, 0x51];
        flight.extend_from_slice(&[0x02, 0x00, 0x00, 0x4d, 0x03, 0x03]);
        flight.extend_from_slice(&auth.auth_random());
        flight.push(0x20);
        flight.extend_from_slice(&auth.client_id);
        flight.extend_from_slice(&[
            0xc0, 0x2f, 0x00, 0x00, 0x05, 0xff, 0x01, 0x00, 0x01,
            0x00,
        ]);
        assert_eq!(flight.len(), 5 + 0x51);
        flight.extend_from_slice(&[0x14, 0x03, 0x03, 0x00, 0x01, 0x01]);
        flight.extend_from_slice(&[0x16, 0x03, 0x03, 0x00, 0x20]);
        flight.extend(crate::random_bytes(22));
        let tail = crate::shadowsocks::hmac_sha1(
            &auth.hmac_key(),
            &flight,
        );
        flight.extend_from_slice(&tail[..10]);
        auth.verify_server_flight(&flight).unwrap();
        let mut bad = flight.clone();
        bad[20] ^= 1;
        assert!(auth.verify_server_flight(&bad).is_err());
        // Finished 尾 HMAC 可复算。
        let fin = auth.finished();
        let mac = crate::shadowsocks::hmac_sha1(
            &auth.hmac_key(),
            &fin[..fin.len() - 10],
        );
        assert_eq!(&mac[..10], &fin[fin.len() - 10..]);
    }

}
