//! Trojan 与 VMess 客户端（Rust 迁移线 B）：线格式与自家 Swift
//! 实现（Core/TrojanVLESS.swift、Core/VMess.swift）保持一致，
//! 均按公开协议文档实现。
//!
//! Trojan：hex(SHA224(password)) + CRLF + CMD + SOCKS 风格地址头
//! （ATYP 1=IPv4/3=域名/4=IPv6 + 地址 + 端口大端）+ CRLF。
//! CMD 0x01=CONNECT，之后裸字节流；CMD 0x03=UDP ASSOCIATE，
//! 之后每数据报一帧：地址头 + 长度(2 大端) + CRLF + payload，
//! 响应同格式（地址为回包源）。
//!
//! VMess：alterId=0 走 AEAD 认证（EAuID + AEAD 指令段头、
//! HMAC-SHA256 KDF 链、AES-128-GCM 响应头，见下方各函数注释）；
//! alterId!=0 走旧版 MD5 认证，复用 proto_ext 的
//! vmess_legacy_request_header / vmess_legacy_open_response_header
//! （随机选 alter UUID、HMAC-MD5 认证、指令段 AES-128-CFB、
//! 响应 key/IV=MD5(请求 bodyKey/bodyIV)）。数据段两种模式相同：
//! 标准分块（2 字节大端长度含 tag + 加密块，nonce=count||bodyIV
//! [2..12]，结束以空块标记）。security 支持 aes-128-gcm /
//! chacha20-poly1305 / none（auto 映射 aes-128-gcm）；
//! aes-128-cfb / zero 等旧 security 明确报错。
//!
//! 传输（Trojan / VMess 共用）：
//! - transport ""/"tcp"：裸 TCP，可选 TLS；
//! - "ws"/"websocket"：手写 WebSocket 客户端帧（掩码二进制帧、
//!   分片拼接、ping 自动 pong、close 回复、Sec-WebSocket-Accept
//!   校验），可选 TLS；Host 头取 ws_host，空则取 SNI/host；
//! - "grpc"/"gun"：HTTP/2 gRPC gun（mode/compression 取
//!   NodeConfig.grpc_mode / grpc_compression，multiMode 亦可），
//!   Hunk 编解码复用 proto_ext；可选 TLS（ALPN 默认 h2），
//!   明文时为 h2c prior-knowledge。:authority 取 ws_host，
//!   空则取 SNI/host；serviceName 取 TrojanVmessConfig，
//!   空则取 NodeConfig.grpc_service_name。
//! - security 字段为 TLS 层开关：""=按协议默认（Trojan 开、
//!   VMess 关）、"tls" 强制开、"none" 强制关；"reality" 及其余
//!   值明确报错（REALITY 在 reality_tls.rs，不在此降级）。
//!   TLS 经 tls_client::tls_wrap，SNI=NodeConfig.sni（空用 host），
//!   skip_cert_verify / alpn / pin_sha256 / cert_der_b64 从
//!   NodeConfig 取。建连经 chain::dial_tcp（underlying-proxy
//!   链式建连自动生效）。
//! - 协议请求头在建连时立即发出（WS/gRPC 即首帧/首消息，
//!   与 REALITY gRPC 发 VLESS 头同形）；仅 Trojan UDP 的请求头
//!   延迟到首个数据报并与其同一次发送（请求头地址填首个目标，
//!   与 Swift 会话语义一致）。
//!
//! UDP 语义：
//! - TrojanUdp：open 只建传输连接，首个 send_to 才发 ASSOCIATE
//!   请求头；后续每帧自带目标地址。个别服务端只认请求头地址、
//!   忽略帧地址，此时会话实际绑定首个目标（协议固有差异）。
//! - VmessUdp：VMess cmd=2 的目标固定在指令段、无每包地址，
//!   故 open 只校验配置，首个 send_to 才真正建连并固定目标；
//!   之后 send_to 不同目标明确报错。数据报与数据块一一对应，
//!   上限为单块上限（AEAD 16368 / none 16384 字节），零长
//!   数据报与结束块无法区分，发送时明确报错。recv 返回的
//!   源地址即固定目标。
//! - 两者 send_to/recv 均取 &self、读写半部分开加锁，可并发
//!   调用（泵的 select! 模型）；recv 在首个 send_to 之前调用
//!   会阻塞等待首发（与 UDP socket 语义一致），且 recv future
//!   被 select! 取消不丢数据（状态都在结构体字段里）。
//!   连接关闭/截断以 Err 返回（无 Option 语义）。
//!
//! 未实现（明确报错，不静默降级）：h2/http/quic/kcp/splithttp/
//! xhttp 等传输、VMess header-type 伪装、mux/XUDP、WS 自定义
//! 请求头（仅 Host）、early data。

use std::collections::VecDeque;
use std::future::Future;
use std::pin::Pin;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

use bytes::{Buf, Bytes, BytesMut};
use sha2::Digest;
use tokio::io::{AsyncReadExt, AsyncWriteExt, ReadHalf, WriteHalf};

use crate::chain::{BoxStream, ChunkReadHalf, ChunkWriteHalf, StreamAdapter};
use crate::config::NodeConfig;
use crate::tls_client::{tls_wrap, TlsOptions, IO_TIMEOUT};

/// Trojan / VMess 共用配置（由集成层从节点选项填充）。
#[derive(Debug, Clone, Default)]
pub struct TrojanVmessConfig {
    /// 传输："" / "tcp" / "ws" / "websocket" / "grpc" / "gun"。
    pub transport: String,
    /// WS 路径，空 = "/"（须以 / 开头，可带 query）。
    pub ws_path: String,
    /// WS Host 头 / gRPC :authority，空 = SNI 或节点 host。
    pub ws_host: String,
    /// gRPC serviceName，空 = NodeConfig.grpc_service_name，
    /// 仍空 = GunService（proto_ext::grpc_path 语义）。
    pub grpc_service_name: String,
    /// TLS 层开关：""（Trojan 默认开 / VMess 默认关）/ "tls" / "none"。
    pub security: String,
    /// VMess 数据段 security："" / "auto" / "aes-128-gcm" /
    /// "chacha20-poly1305" / "none"。
    pub vmess_security: String,
    /// VMess alterId：0=AEAD，>0=旧版 MD5 认证（上限 65535）。
    pub alter_id: u32,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Transport {
    Tcp,
    Ws,
    Grpc,
}

fn parse_transport(tv: &TrojanVmessConfig) -> Result<Transport, String> {
    match tv.transport.trim().to_ascii_lowercase().as_str() {
        "" | "tcp" => Ok(Transport::Tcp),
        "ws" | "websocket" => Ok(Transport::Ws),
        "grpc" | "gun" => Ok(Transport::Grpc),
        other => Err(format!(
            "transport={other} 未实现（支持 tcp/ws/grpc）"
        )),
    }
}

/// security 字段解析："" 用协议默认，tls/none 强制，其余报错。
fn use_tls(
    tv: &TrojanVmessConfig,
    default_tls: bool,
    proto: &str,
) -> Result<bool, String> {
    match tv.security.trim().to_ascii_lowercase().as_str() {
        "" => Ok(default_tls),
        "tls" => Ok(true),
        "none" => Ok(false),
        "reality" => Err(format!(
            "{proto} security=reality 未实现（REALITY 仅 VLESS，见 reality_tls）"
        )),
        "aes-128-gcm" | "chacha20-poly1305" | "chacha20-ietf-poly1305"
        | "auto" => Err(format!(
            "security={} 是 VMess 数据段加密而非 TLS 层开关，请填 vmess_security",
            tv.security.trim()
        )),
        other => Err(format!(
            "security={other} 未知（TLS 层开关仅 \"\"/tls/none）"
        )),
    }
}

fn validate_node(cfg: &NodeConfig) -> Result<(), String> {
    if cfg.host.is_empty() {
        return Err("节点缺少 host".into());
    }
    if cfg.port == 0 {
        return Err("节点缺少有效 port".into());
    }
    Ok(())
}

fn validate_ws(tv: &TrojanVmessConfig) -> Result<(), String> {
    let path = tv.ws_path.trim();
    if !path.is_empty()
        && (!path.starts_with('/')
            || path.chars().any(|c| c.is_whitespace() || c.is_control()))
    {
        return Err(format!(
            "ws-path 非法（须以 / 开头且不含空白/控制字符）：{}",
            tv.ws_path
        ));
    }
    let host = tv.ws_host.trim();
    if host.chars().any(|c| c.is_whitespace() || c.is_control()) {
        return Err(format!("ws host 非法：{}", tv.ws_host));
    }
    Ok(())
}

// MARK: - 地址编码

/// SOCKS 风格地址头：ATYP + 地址 + 端口大端（Trojan 用）。
fn socks_addr(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(format!("目标域名长度非法：{}", bytes.len()));
        }
        out.push(0x03);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// 解析 SOCKS 风格地址头，返回 (host, port, 消费字节)。
/// 调用方须保证缓冲完整（长度不足在此按截断报错）。
fn parse_socks_addr(buf: &[u8]) -> Result<(String, u16, usize), String> {
    let atyp = *buf.first().ok_or("地址头截断")?;
    let (host, addr_len) = match atyp {
        0x01 => {
            if buf.len() < 1 + 4 + 2 {
                return Err("IPv4 地址头截断".into());
            }
            (
                std::net::Ipv4Addr::new(buf[1], buf[2], buf[3], buf[4])
                    .to_string(),
                1 + 4,
            )
        }
        0x04 => {
            if buf.len() < 1 + 16 + 2 {
                return Err("IPv6 地址头截断".into());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&buf[1..17]);
            (std::net::Ipv6Addr::from(octets).to_string(), 1 + 16)
        }
        0x03 => {
            if buf.len() < 2 {
                return Err("域名地址头截断".into());
            }
            let len = buf[1] as usize;
            if len == 0 {
                return Err("域名地址长度为 0".into());
            }
            if buf.len() < 2 + len + 2 {
                return Err("域名地址头截断".into());
            }
            let host = std::str::from_utf8(&buf[2..2 + len])
                .map_err(|_| "域名地址非 UTF-8".to_string())?
                .to_string();
            (host, 2 + len)
        }
        other => return Err(format!("地址 ATYP 未知：{other}")),
    };
    let port = u16::from_be_bytes([buf[addr_len], buf[addr_len + 1]]);
    Ok((host, port, addr_len + 2))
}

/// VMess 指令段目标：端口大端在前，ATYP 1=IPv4/2=域名/3=IPv6
/// （与 VLESS 同形，无尾部端口）。
fn vmess_target(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    out.extend_from_slice(&port.to_be_bytes());
    if let Ok(ip) = host.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = host.parse::<std::net::Ipv6Addr>() {
        out.push(0x03);
        out.extend_from_slice(&ip.octets());
    } else {
        let bytes = host.as_bytes();
        if bytes.is_empty() || bytes.len() > 255 {
            return Err(format!("目标域名长度非法：{}", bytes.len()));
        }
        out.push(0x02);
        out.push(bytes.len() as u8);
        out.extend_from_slice(bytes);
    }
    Ok(out)
}

// MARK: - 传输层建连（TCP / TLS / WS / gRPC）

async fn connect_transport(
    cfg: &NodeConfig,
    tv: &TrojanVmessConfig,
    default_tls: bool,
    proto: &str,
) -> Result<BoxStream, String> {
    validate_node(cfg)?;
    validate_ws(tv)?;
    let transport = parse_transport(tv)?;
    let tls = use_tls(tv, default_tls, proto)?;
    if transport == Transport::Grpc
        && tls
        && !cfg.alpn.is_empty()
        && !cfg.alpn.iter().any(|a| a == "h2")
    {
        return Err("gRPC 传输要求 ALPN 包含 h2".into());
    }
    let raw = crate::chain::dial_tcp(cfg, &cfg.host, cfg.port).await?;
    let stream: BoxStream = if tls {
        // ALPN：显式优先；gRPC 必需 h2；WS 缺省
        // http/1.1；TCP 缺省按指纹 h2,http/1.1
        // （none 时不发）。sni=off/预期证书名/指纹
        // 塑形统一走 from_node。
        let alpn = crate::tls_client::tcp_alpn(
            cfg,
            if transport == Transport::Grpc {
                Some("h2")
            } else {
                None
            },
            transport == Transport::Ws,
        )?;
        let mut opts = TlsOptions::from_node(cfg, alpn);
        if !cfg.cert_der_b64.is_empty() {
            opts.cert_der = Some(
                crate::snell::base64_decode(&cfg.cert_der_b64)
                    .ok_or("certificate DER base64 无效")?,
            );
        }
        let tls_stream =
            tls_wrap(raw, cfg.tls_connect_name(), &opts).await?;
        if transport == Transport::Grpc {
            if let Some(negotiated) =
                tls_stream.get_ref().1.alpn_protocol()
            {
                if negotiated != b"h2" {
                    return Err(format!(
                        "gRPC 服务端 ALPN 不是 h2（{}）",
                        String::from_utf8_lossy(negotiated)
                    ));
                }
            }
        }
        Box::pin(tls_stream)
    } else {
        raw
    };
    match transport {
        Transport::Tcp => Ok(stream),
        Transport::Ws => {
            let host_header = if tv.ws_host.trim().is_empty() {
                cfg.host_header_name().to_string()
            } else {
                tv.ws_host.trim().to_string()
            };
            let path = if tv.ws_path.trim().is_empty() {
                "/".to_string()
            } else {
                tv.ws_path.trim().to_string()
            };
            ws_connect(stream, &host_header, &path).await
        }
        Transport::Grpc => {
            let authority = if tv.ws_host.trim().is_empty() {
                cfg.host_header_name().to_string()
            } else {
                tv.ws_host.trim().to_string()
            };
            let authority = if authority.contains(':')
                && !authority.starts_with('[')
                && authority.parse::<std::net::Ipv6Addr>().is_ok()
            {
                format!("[{authority}]")
            } else {
                authority
            };
            let service = if tv.grpc_service_name.trim().is_empty() {
                cfg.grpc_service_name.clone()
            } else {
                tv.grpc_service_name.clone()
            };
            grpc_connect(
                stream,
                &authority,
                &service,
                cfg,
                tls,
            )
            .await
        }
    }
}

async fn write_header(
    stream: &mut BoxStream,
    header: &[u8],
    proto: &str,
) -> Result<(), String> {
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(header))
        .await
        .map_err(|_| format!("{proto} 发送请求头超时"))?
        .map_err(|e| format!("{proto} 发送请求头失败：{e}"))
}

// MARK: - WebSocket 客户端（手写帧，RFC 6455）

/// 单帧载荷上限（防对端声明超大帧耗尽扩展内存）。
const WS_MAX_FRAME: usize = 1024 * 1024;
/// 发送分帧大小：大写拆成多帧，避免单帧过大被中间件拒绝。
const WS_SEND_CHUNK: usize = 32 * 1024;

/// 编码一帧客户端帧（FIN=1、必掩码，RFC 6455 §5.3）。
fn ws_encode_frame(opcode: u8, payload: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(payload.len() + 14);
    out.push(0x80 | opcode);
    if payload.len() < 126 {
        out.push(0x80 | payload.len() as u8);
    } else if payload.len() <= 0xFFFF {
        out.push(0x80 | 126);
        out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    } else {
        out.push(0x80 | 127);
        out.extend_from_slice(&(payload.len() as u64).to_be_bytes());
    }
    let mask = crate::random_bytes(4);
    out.extend_from_slice(&mask);
    for (i, byte) in payload.iter().enumerate() {
        out.push(byte ^ mask[i % 4]);
    }
    out
}

/// 尝试从缓冲解析一帧；数据不足返回 Ok(None)（不消费）。
/// 返回 (fin, opcode, payload, 消费字节)。服务端帧通常无掩码，
/// 带掩码也照单解开（容忍非标准服务端）。
fn ws_try_parse_frame(
    buf: &[u8],
) -> Result<Option<(bool, u8, Vec<u8>, usize)>, String> {
    if buf.len() < 2 {
        return Ok(None);
    }
    let (b0, b1) = (buf[0], buf[1]);
    if b0 & 0x70 != 0 {
        return Err("websocket RSV 位非零（不支持的扩展）".into());
    }
    let fin = b0 & 0x80 != 0;
    let opcode = b0 & 0x0F;
    let masked = b1 & 0x80 != 0;
    let mut len = (b1 & 0x7F) as usize;
    let mut pos = 2usize;
    if len == 126 {
        if buf.len() < pos + 2 {
            return Ok(None);
        }
        len = u16::from_be_bytes([buf[pos], buf[pos + 1]]) as usize;
        pos += 2;
    } else if len == 127 {
        if buf.len() < pos + 8 {
            return Ok(None);
        }
        let value =
            u64::from_be_bytes(buf[pos..pos + 8].try_into().unwrap());
        if value > WS_MAX_FRAME as u64 {
            return Err(format!("websocket 帧过大：{value}"));
        }
        len = value as usize;
        pos += 8;
    }
    if len > WS_MAX_FRAME {
        return Err(format!("websocket 帧过大：{len}"));
    }
    if opcode >= 0x8 && (!fin || len > 125) {
        return Err("websocket 控制帧非法（分片或载荷 >125）".into());
    }
    let mask = if masked {
        if buf.len() < pos + 4 {
            return Ok(None);
        }
        let m: [u8; 4] = buf[pos..pos + 4].try_into().unwrap();
        pos += 4;
        Some(m)
    } else {
        None
    };
    if buf.len() < pos + len {
        return Ok(None);
    }
    let mut payload = buf[pos..pos + len].to_vec();
    if let Some(mask) = mask {
        for (i, byte) in payload.iter_mut().enumerate() {
            *byte ^= mask[i % 4];
        }
    }
    Ok(Some((fin, opcode, payload, pos + len)))
}

type SharedWriteHalf = Arc<tokio::sync::Mutex<WriteHalf<BoxStream>>>;

struct WsReadHalf {
    reader: ReadHalf<BoxStream>,
    writer: SharedWriteHalf,
    close_sent: Arc<AtomicBool>,
    buf: Vec<u8>,
    buf_pos: usize,
    queue: VecDeque<Bytes>,
    fragmenting: bool,
    closed: bool,
}

impl WsReadHalf {
    /// 回 pong / close 帧；写方向已半关闭时跳过（对端 ping
    /// 不应让读方向报错）。
    async fn reply_frame(
        &mut self,
        opcode: u8,
        payload: &[u8],
    ) -> Result<(), String> {
        if self.close_sent.load(Ordering::SeqCst) {
            return Ok(());
        }
        let frame = ws_encode_frame(opcode, payload);
        let mut writer = self.writer.lock().await;
        writer
            .write_all(&frame)
            .await
            .map_err(|e| format!("websocket 回复帧发送失败：{e}"))
    }

    async fn read_chunk_inner(
        &mut self,
    ) -> Result<Option<Bytes>, String> {
        loop {
            if let Some(chunk) = self.queue.pop_front() {
                if !chunk.is_empty() {
                    return Ok(Some(chunk));
                }
                continue;
            }
            if self.closed {
                return Ok(None);
            }
            if let Some((fin, opcode, payload, consumed)) =
                ws_try_parse_frame(&self.buf[self.buf_pos..])?
            {
                self.buf_pos += consumed;
                if self.buf_pos == self.buf.len() {
                    self.buf.clear();
                    self.buf_pos = 0;
                } else if self.buf_pos > 64 * 1024 {
                    self.buf.drain(..self.buf_pos);
                    self.buf_pos = 0;
                }
                match opcode {
                    // text / binary / continuation：字节流语义下
                    // 分片按序拼接即原流，逐帧交付即可；仅校验
                    // 分片序列合法性（与 Swift 一致）。
                    0x1 | 0x2 => {
                        if self.fragmenting {
                            return Err(
                                "websocket 分片未结束又收到新消息"
                                    .into(),
                            );
                        }
                        self.fragmenting = !fin;
                        if !payload.is_empty() {
                            self.queue.push_back(Bytes::from(payload));
                        }
                    }
                    0x0 => {
                        if !self.fragmenting {
                            return Err(
                                "websocket 收到无起始帧的 continuation"
                                    .into(),
                            );
                        }
                        self.fragmenting = !fin;
                        if !payload.is_empty() {
                            self.queue.push_back(Bytes::from(payload));
                        }
                    }
                    0x9 => self.reply_frame(0xA, &payload).await?,
                    0xA => {}
                    0x8 => {
                        if !self
                            .close_sent
                            .swap(true, Ordering::SeqCst)
                        {
                            let frame =
                                ws_encode_frame(0x8, &payload);
                            let mut writer = self.writer.lock().await;
                            let _ = writer.write_all(&frame).await;
                        }
                        self.closed = true;
                    }
                    other => {
                        return Err(format!(
                            "websocket opcode 未知：{other}"
                        ))
                    }
                }
                continue;
            }
            let mut chunk = [0u8; 16 * 1024];
            let n = self
                .reader
                .read(&mut chunk)
                .await
                .map_err(|e| format!("websocket 读取失败：{e}"))?;
            if n == 0 {
                if self.buf_pos < self.buf.len() {
                    return Err(format!(
                        "websocket 帧被截断（残留 {} 字节）",
                        self.buf.len() - self.buf_pos
                    ));
                }
                if self.fragmenting {
                    return Err(
                        "websocket 分片消息被截断".into()
                    );
                }
                self.closed = true;
                return Ok(None);
            }
            self.buf.extend_from_slice(&chunk[..n]);
        }
    }
}

impl ChunkReadHalf for WsReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<Bytes>, String>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move { self.read_chunk_inner().await })
    }
}

struct WsWriteHalf {
    writer: SharedWriteHalf,
    close_sent: Arc<AtomicBool>,
}

impl WsWriteHalf {
    async fn write_all_inner(
        &mut self,
        data: &[u8],
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        // 整次写入持锁：与读半部的 pong/close 回复不交错。
        let mut writer = self.writer.lock().await;
        for chunk in data.chunks(WS_SEND_CHUNK) {
            let frame = ws_encode_frame(0x2, chunk);
            writer
                .write_all(&frame)
                .await
                .map_err(|e| format!("websocket 发送失败：{e}"))?;
        }
        Ok(())
    }

    async fn close_write_inner(&mut self) {
        // WS 无半关闭语义：发 close 帧告知发送结束，再半关闭
        // 底层写方向；接收侧等对端 close/EOF 自然结束。
        let mut writer = self.writer.lock().await;
        if !self.close_sent.swap(true, Ordering::SeqCst) {
            let frame = ws_encode_frame(0x8, &[]);
            let _ = writer.write_all(&frame).await;
        }
        let _ = writer.shutdown().await;
    }
}

impl ChunkWriteHalf for WsWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<
        Box<dyn Future<Output = Result<(), String>> + Send + 'a>,
    > {
        Box::pin(async move { self.write_all_inner(data).await })
    }

    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move { self.close_write_inner().await })
    }
}

/// WS 握手（101 + Sec-WebSocket-Accept 校验）后返回字节流；
/// 握手响应同包多读的字节保留为首批帧数据。
pub(crate) async fn ws_connect(
    mut stream: BoxStream,
    host_header: &str,
    path: &str,
) -> Result<BoxStream, String> {
    let key_b64 =
        crate::snell::base64_encode(&crate::random_bytes(16));
    let request = crate::proto_ext::ws_client_handshake(
        host_header,
        path,
        &key_b64,
    );
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&request))
        .await
        .map_err(|_| "websocket 握手发送超时".to_string())?
        .map_err(|e| format!("websocket 握手发送失败：{e}"))?;
    let (status, headers, rest) =
        crate::tls_client::read_http_head(&mut stream).await?;
    if status != 101 {
        return Err(format!(
            "websocket 握手被拒（HTTP {status}，路径/Host 可能不符）"
        ));
    }
    let accept = crate::tls_client::header(
        &headers,
        "sec-websocket-accept",
    )
    .ok_or("websocket 握手响应缺 Sec-WebSocket-Accept")?;
    let digest = ring::digest::digest(
        &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
        format!("{key_b64}258EAFA5-E914-47DA-95CA-C5AB0DC85B11")
            .as_bytes(),
    );
    let expected =
        crate::snell::base64_encode(digest.as_ref());
    if accept != expected {
        return Err(
            "websocket Sec-WebSocket-Accept 校验失败".into(),
        );
    }
    let (reader, writer) = tokio::io::split(stream);
    let writer: SharedWriteHalf =
        Arc::new(tokio::sync::Mutex::new(writer));
    let close_sent = Arc::new(AtomicBool::new(false));
    let read_half = WsReadHalf {
        reader,
        writer: writer.clone(),
        close_sent: close_sent.clone(),
        buf: rest,
        buf_pos: 0,
        queue: VecDeque::new(),
        fragmenting: false,
        closed: false,
    };
    let write_half = WsWriteHalf {
        writer,
        close_sent,
    };
    Ok(Box::pin(StreamAdapter::new(read_half, write_half)))
}

// MARK: - gRPC gun / multiMode（HTTP/2 单 stream，Hunk 复用 proto_ext）

/// 单条 gRPC 消息载荷上限：大写拆多条消息，兼顾流控窗口。
const GRPC_SEND_CHUNK: usize = 16 * 1024;

struct GrpcReadHalf {
    /// 响应头惰性等待：Xray gRPC 服务端在收到首包数据前不回
    /// 响应头，connect 阶段等待会与「等连接成功才发数据」的
    /// 调用方死锁（REALITY gRPC 互通实测同理）；状态非 200 /
    /// grpc-status 非 0 在首次读取时以 Err 暴露。
    response: Option<h2::client::ResponseFuture>,
    recv: Option<h2::RecvStream>,
    decoder: crate::proto_ext::GrpcMessageDecoder,
    queue: VecDeque<Bytes>,
    eof: bool,
}

impl GrpcReadHalf {
    async fn read_chunk_inner(
        &mut self,
    ) -> Result<Option<Bytes>, String> {
        loop {
            if let Some(chunk) = self.queue.pop_front() {
                if !chunk.is_empty() {
                    return Ok(Some(chunk));
                }
                continue;
            }
            if self.eof {
                return Ok(None);
            }
            if self.recv.is_none() {
                let response = self
                    .response
                    .take()
                    .ok_or("gRPC 响应通道已关闭")?;
                let response = response
                    .await
                    .map_err(|e| format!("gRPC 响应失败：{e}"))?;
                if response.status().as_u16() != 200 {
                    return Err(format!(
                        "gRPC HTTP 状态 {}（服务端可能不支持 gRPC 传输或 serviceName 错误）",
                        response.status()
                    ));
                }
                self.recv = Some(response.into_body());
                continue;
            }
            let recv = self.recv.as_mut().unwrap();
            match recv.data().await {
                Some(Ok(bytes)) => {
                    let len = bytes.len();
                    let _ =
                        recv.flow_control().release_capacity(len);
                    for chunk in self.decoder.feed(&bytes)? {
                        if !chunk.is_empty() {
                            self.queue.push_back(Bytes::from(chunk));
                        }
                    }
                }
                Some(Err(e)) => {
                    return Err(format!("gRPC 接收失败：{e}"))
                }
                None => {
                    if let Ok(Some(trailers)) =
                        recv.trailers().await
                    {
                        if let Some(status) =
                            trailers.get("grpc-status")
                        {
                            if status != "0" {
                                let message = trailers
                                    .get("grpc-message")
                                    .and_then(|v| v.to_str().ok())
                                    .unwrap_or("");
                                return Err(format!(
                                    "gRPC 状态 {} {message}",
                                    status
                                        .to_str()
                                        .unwrap_or("?")
                                ));
                            }
                        }
                    }
                    self.eof = true;
                }
            }
        }
    }
}

impl ChunkReadHalf for GrpcReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<Bytes>, String>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move { self.read_chunk_inner().await })
    }
}

struct GrpcWriteHalf {
    send: h2::SendStream<Bytes>,
    mode: crate::proto_ext::GrpcMode,
    compression: bool,
    closed: bool,
}

impl GrpcWriteHalf {
    async fn send_message(
        &mut self,
        message: Vec<u8>,
    ) -> Result<(), String> {
        let mut rest = Bytes::from(message);
        while !rest.is_empty() {
            // 按流控容量分片发送：send_data 超容量会无界缓冲，
            // 扩展内存受限下必须等窗口（REALITY gRPC 同策略）。
            self.send.reserve_capacity(rest.len());
            let capacity = futures::future::poll_fn(|cx| {
                self.send.poll_capacity(cx)
            })
            .await;
            match capacity {
                Some(Ok(0)) => {
                    tokio::task::yield_now().await;
                }
                Some(Ok(capacity)) => {
                    let take = capacity.min(rest.len());
                    let part = rest.split_to(take);
                    self.send
                        .send_data(part, false)
                        .map_err(|e| {
                            format!("gRPC 发送失败：{e}")
                        })?;
                }
                Some(Err(e)) => {
                    return Err(format!("gRPC 流控失败：{e}"))
                }
                None => return Err("gRPC 流已关闭".into()),
            }
        }
        Ok(())
    }

    async fn write_all_inner(
        &mut self,
        data: &[u8],
    ) -> Result<(), String> {
        if self.closed {
            return Err("gRPC 写方向已关闭".into());
        }
        for chunk in data.chunks(GRPC_SEND_CHUNK) {
            let message = crate::proto_ext::grpc_encode_message(
                &crate::proto_ext::grpc_encode_hunk(
                    self.mode,
                    &[chunk],
                ),
                self.compression,
            );
            self.send_message(message).await?;
        }
        Ok(())
    }

    async fn close_write_inner(&mut self) {
        if !self.closed {
            self.closed = true;
            let _ = self.send.send_data(Bytes::new(), true);
        }
    }
}

impl ChunkWriteHalf for GrpcWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<
        Box<dyn Future<Output = Result<(), String>> + Send + 'a>,
    > {
        Box::pin(async move { self.write_all_inner(data).await })
    }

    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move { self.close_write_inner().await })
    }
}

async fn grpc_connect(
    stream: BoxStream,
    authority: &str,
    service_name: &str,
    cfg: &NodeConfig,
    use_tls: bool,
) -> Result<BoxStream, String> {
    let mode = crate::proto_ext::GrpcMode::parse(&cfg.grpc_mode)?;
    let path =
        crate::proto_ext::grpc_path(service_name, mode)?;
    let (mut send_request, connection) = tokio::time::timeout(
        IO_TIMEOUT,
        crate::tls_client::h2_client_builder().handshake(stream),
    )
    .await
    .map_err(|_| "gRPC HTTP/2 握手超时".to_string())?
    .map_err(|e| format!("gRPC HTTP/2 握手失败：{e}"))?;
    // h2 连接驱动任务：随连接关闭自然结束。
    tokio::spawn(async move {
        let _ = connection.await;
    });
    let scheme = if use_tls { "https" } else { "http" };
    let mut builder = http::Request::builder()
        .method("POST")
        .uri(format!("{scheme}://{authority}{path}"))
        .header("content-type", "application/grpc")
        .header("te", "trailers")
        .header("user-agent", "grpc-go/1.64.0");
    if cfg.grpc_compression {
        builder = builder
            .header("grpc-encoding", "gzip")
            .header("grpc-accept-encoding", "gzip");
    } else {
        builder =
            builder.header("grpc-accept-encoding", "gzip, identity");
    }
    let request = builder
        .body(())
        .map_err(|e| format!("构造 gRPC 请求失败：{e}"))?;
    let (response, send_stream) = send_request
        .send_request(request, false)
        .map_err(|e| format!("发送 gRPC 请求失败：{e}"))?;
    let read_half = GrpcReadHalf {
        response: Some(response),
        recv: None,
        decoder: crate::proto_ext::GrpcMessageDecoder::new(),
        queue: VecDeque::new(),
        eof: false,
    };
    let write_half = GrpcWriteHalf {
        send: send_stream,
        mode,
        compression: cfg.grpc_compression,
        closed: false,
    };
    Ok(Box::pin(StreamAdapter::new(read_half, write_half)))
}

// MARK: - Trojan

/// hex(SHA224(password))：sha2 crate 的 Sha224（56 hex 字符）。
pub fn trojan_password_hash(password: &str) -> String {
    let digest = sha2::Sha224::digest(password.as_bytes());
    digest.iter().map(|b| format!("{b:02x}")).collect()
}

/// Trojan 请求头：hash + CRLF + CMD + 地址头 + CRLF。
/// CMD 0x01=CONNECT / 0x03=UDP ASSOCIATE。
fn trojan_header(
    password: &str,
    command: u8,
    host: &str,
    port: u16,
) -> Result<Vec<u8>, String> {
    let mut header = Vec::new();
    header.extend_from_slice(
        trojan_password_hash(password).as_bytes(),
    );
    header.extend_from_slice(b"\r\n");
    header.push(command);
    header.extend_from_slice(&socks_addr(host, port)?);
    header.extend_from_slice(b"\r\n");
    Ok(header)
}

fn validate_trojan(
    cfg: &NodeConfig,
    tv: &TrojanVmessConfig,
) -> Result<(), String> {
    validate_node(cfg)?;
    validate_ws(tv)?;
    parse_transport(tv)?;
    use_tls(tv, true, "trojan")?;
    if cfg.password.is_empty() {
        return Err("trojan 节点缺少 password".into());
    }
    Ok(())
}

/// Trojan TCP 连接到 host:port（默认 TLS，security=none 明文）。
pub async fn trojan_connect_stream(
    cfg: &NodeConfig,
    tv: &TrojanVmessConfig,
    host: &str,
    port: u16,
) -> Result<BoxStream, String> {
    validate_trojan(cfg, tv)?;
    let header = trojan_header(&cfg.password, 0x01, host, port)?;
    let mut stream =
        connect_transport(cfg, tv, true, "trojan").await?;
    write_header(&mut stream, &header, "trojan").await?;
    Ok(stream)
}

/// Trojan UDP ASSOCIATE 会话（基于 TCP 流逐报分帧）。
/// send_to/recv 取 &self 且读写分锁，可并发调用。
pub struct TrojanUdp {
    password: String,
    header_sent: AtomicBool,
    header_notify: tokio::sync::Notify,
    write: tokio::sync::Mutex<WriteHalf<BoxStream>>,
    read: tokio::sync::Mutex<TrojanUdpRead>,
}

struct TrojanUdpRead {
    reader: ReadHalf<BoxStream>,
    buf: Vec<u8>,
    queue: VecDeque<(String, u16, Vec<u8>)>,
    eof: bool,
}

/// 打开 Trojan UDP 会话：只建传输连接，ASSOCIATE 请求头延迟
/// 到首个 send_to（地址填首个目标，与首帧同一次发送）。
pub async fn trojan_open_udp(
    cfg: &NodeConfig,
    tv: &TrojanVmessConfig,
) -> Result<TrojanUdp, String> {
    validate_trojan(cfg, tv)?;
    let stream = connect_transport(cfg, tv, true, "trojan").await?;
    let (reader, writer) = tokio::io::split(stream);
    Ok(TrojanUdp {
        password: cfg.password.clone(),
        header_sent: AtomicBool::new(false),
        header_notify: tokio::sync::Notify::new(),
        write: tokio::sync::Mutex::new(writer),
        read: tokio::sync::Mutex::new(TrojanUdpRead {
            reader,
            buf: Vec::new(),
            queue: VecDeque::new(),
            eof: false,
        }),
    })
}

/// 编码一个 Trojan UDP 数据报帧。
fn trojan_udp_frame(
    host: &str,
    port: u16,
    data: &[u8],
) -> Result<Vec<u8>, String> {
    if data.len() > 0xFFFF {
        return Err(format!(
            "trojan UDP 数据报过长：{} 字节（上限 65535）",
            data.len()
        ));
    }
    let mut frame = socks_addr(host, port)?;
    frame.extend_from_slice(&(data.len() as u16).to_be_bytes());
    frame.extend_from_slice(b"\r\n");
    frame.extend_from_slice(data);
    Ok(frame)
}

/// 尝试从缓冲解析一个 Trojan UDP 帧；数据不足 Ok(None)。
fn try_parse_trojan_udp_frame(
    buf: &[u8],
) -> Result<Option<((String, u16, Vec<u8>), usize)>, String> {
    let Some(&atyp) = buf.first() else {
        return Ok(None);
    };
    let header_len = match atyp {
        0x01 => 1 + 4 + 2,
        0x04 => 1 + 16 + 2,
        0x03 => {
            if buf.len() < 2 {
                return Ok(None);
            }
            if buf[1] == 0 {
                return Err("trojan UDP 帧域名长度为 0".into());
            }
            2 + buf[1] as usize + 2
        }
        other => {
            return Err(format!(
                "trojan UDP 帧 ATYP 未知：{other}"
            ))
        }
    };
    if buf.len() < header_len + 4 {
        return Ok(None);
    }
    let length = u16::from_be_bytes([
        buf[header_len],
        buf[header_len + 1],
    ]) as usize;
    if buf[header_len + 2] != 0x0D || buf[header_len + 3] != 0x0A {
        return Err("trojan UDP 帧 CRLF 不符".into());
    }
    let total = header_len + 4 + length;
    if buf.len() < total {
        return Ok(None);
    }
    let (host, port, _) = parse_socks_addr(&buf[..header_len])?;
    let payload = buf[header_len + 4..total].to_vec();
    Ok(Some(((host, port, payload), total)))
}

impl TrojanUdp {
    pub async fn send_to(
        &self,
        host: &str,
        port: u16,
        data: &[u8],
    ) -> Result<(), String> {
        let frame = trojan_udp_frame(host, port, data)?;
        let mut writer = self.write.lock().await;
        let mut wire = Vec::new();
        if !self.header_sent.load(Ordering::SeqCst) {
            wire.extend_from_slice(&trojan_header(
                &self.password,
                0x03,
                host,
                port,
            )?);
        }
        wire.extend_from_slice(&frame);
        writer
            .write_all(&wire)
            .await
            .map_err(|e| format!("trojan UDP 发送失败：{e}"))?;
        if !self.header_sent.swap(true, Ordering::SeqCst) {
            self.header_notify.notify_waiters();
        }
        Ok(())
    }

    /// 接收一个数据报，返回 (源 host, 源 port, payload)。
    /// 首个 send_to 之前调用会阻塞等待首发。
    pub async fn recv(
        &self,
    ) -> Result<(String, u16, Vec<u8>), String> {
        // 等 ASSOCIATE 请求头发出（先 enable notified 再查
        // 标志，避免错过唤醒）。
        loop {
            let notified = self.header_notify.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if self.header_sent.load(Ordering::SeqCst) {
                break;
            }
            notified.await;
        }
        let mut read = self.read.lock().await;
        loop {
            if let Some(datagram) = read.queue.pop_front() {
                return Ok(datagram);
            }
            if let Some((datagram, consumed)) =
                try_parse_trojan_udp_frame(&read.buf)?
            {
                read.buf.drain(..consumed);
                return Ok(datagram);
            }
            if read.eof {
                return Err(if read.buf.is_empty() {
                    "trojan UDP 连接已关闭".into()
                } else {
                    format!(
                        "trojan UDP 帧被截断（残留 {} 字节）",
                        read.buf.len()
                    )
                });
            }
            let mut chunk = [0u8; 16 * 1024];
            let n = read
                .reader
                .read(&mut chunk)
                .await
                .map_err(|e| format!("trojan UDP 读取失败：{e}"))?;
            if n == 0 {
                read.eof = true;
            } else {
                read.buf.extend_from_slice(&chunk[..n]);
            }
        }
    }

    pub async fn close(&self) {
        let mut writer = self.write.lock().await;
        let _ = writer.shutdown().await;
    }
}

// MARK: - VMess

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum VmessSecurity {
    Aes128Gcm,
    Chacha20Poly1305,
    None,
}

impl VmessSecurity {
    fn parse(raw: &str) -> Result<Self, String> {
        match raw.trim().to_ascii_lowercase().as_str() {
            "" | "auto" | "aes-128-gcm" => Ok(Self::Aes128Gcm),
            "chacha20-poly1305" | "chacha20-ietf-poly1305" => {
                Ok(Self::Chacha20Poly1305)
            }
            "none" => Ok(Self::None),
            other => Err(format!(
                "vmess_security={other} 未实现（支持 aes-128-gcm/chacha20-poly1305/none/auto）"
            )),
        }
    }

    /// 指令段 security 字节。
    fn wire_byte(self) -> u8 {
        match self {
            Self::Aes128Gcm => 0x03,
            Self::Chacha20Poly1305 => 0x04,
            Self::None => 0x05,
        }
    }

    fn tag_len(self) -> usize {
        match self {
            Self::None => 0,
            _ => 16,
        }
    }

    /// 单块明文上限（块长上限 16384 含 tag）。
    fn max_plain_chunk(self) -> usize {
        16384 - self.tag_len()
    }
}

fn validate_vmess(
    cfg: &NodeConfig,
    tv: &TrojanVmessConfig,
) -> Result<([u8; 16], VmessSecurity), String> {
    validate_node(cfg)?;
    validate_ws(tv)?;
    parse_transport(tv)?;
    use_tls(tv, false, "vmess")?;
    if tv.alter_id > 0xFFFF {
        return Err(format!(
            "vmess alterId={} 非法（上限 65535）",
            tv.alter_id
        ));
    }
    let uuid = crate::config::parse_uuid(&cfg.uuid)
        .ok_or("vmess 节点缺少有效 uuid")?;
    let security = VmessSecurity::parse(&tv.vmess_security)?;
    Ok((uuid, security))
}

/// VMess AEAD KDF（递归 HMAC，真实服务端互通验证）：
/// F0(m) = HMAC-SHA256(key="VMess AEAD KDF", msg=m)；
/// F(i+1)(m) = HMAC_{F(i)}(key=path[i], msg=m)，其中
/// HMAC_F 是以 F 为哈希函数的 HMAC 构造（块长 64、输出
/// 32）；结果 = F_last(key)。注意不是简单的 HMAC 链——
/// 旧实现与真实 Xray/sing-box 不互通（invalid user）。
fn vmess_kdf(key: &[u8], path: &[&[u8]]) -> [u8; 32] {
    fn hmac_sha256(key: &[u8], msg: &[u8]) -> [u8; 32] {
        use hmac::{Hmac, Mac};
        let mut mac =
            <Hmac<sha2::Sha256> as Mac>::new_from_slice(key)
                .expect("HMAC key 任意长度");
        mac.update(msg);
        mac.finalize().into_bytes().into()
    }
    // 递归层：levels[i] 为第 i 层路径分量，F 以闭包链求值。
    fn eval(levels: &[&[u8]], msg: &[u8]) -> [u8; 32] {
        if levels.is_empty() {
            return hmac_sha256(b"VMess AEAD KDF", msg);
        }
        let (last, rest) = levels.split_last().unwrap();
        // HMAC_{F_rest}(key=last, msg)：key 超块长先 SHA256。
        let mut key_block = [0u8; 64];
        if last.len() > 64 {
            use sha2::Digest;
            let digest = sha2::Sha256::digest(last);
            key_block[..32].copy_from_slice(&digest);
        } else {
            key_block[..last.len()].copy_from_slice(last);
        }
        let mut inner = Vec::with_capacity(64 + msg.len());
        inner.extend(key_block.iter().map(|b| b ^ 0x36));
        inner.extend_from_slice(msg);
        let inner_hash = eval(rest, &inner);
        let mut outer = Vec::with_capacity(64 + 32);
        outer.extend(key_block.iter().map(|b| b ^ 0x5c));
        outer.extend_from_slice(&inner_hash);
        eval(rest, &outer)
    }
    eval(path, key)
}

fn fnv1a32(data: &[u8]) -> u32 {
    let mut hash: u32 = 2166136261;
    for &byte in data {
        hash ^= byte as u32;
        hash = hash.wrapping_mul(16777619);
    }
    hash
}

/// EAuID：AES-128-ECB(KDF(CmdKey,"AES Auth ID Encryption")[:16],
/// timestamp BE64 || random4 || CRC32(前 12 字节) BE32)。
fn vmess_auth_id(
    cmd_key: &[u8; 16],
    timestamp_secs: u64,
    random4: &[u8; 4],
) -> Result<[u8; 16], String> {
    let mut plain = [0u8; 16];
    plain[..8].copy_from_slice(&timestamp_secs.to_be_bytes());
    plain[8..12].copy_from_slice(random4);
    let crc = crate::proto_ext::crc32_ieee(&plain[..12]);
    plain[12..].copy_from_slice(&crc.to_be_bytes());
    let key = vmess_kdf(cmd_key, &[b"AES Auth ID Encryption"]);
    crate::proto_ext::aes_encrypt_block(&key[..16], &plain)
}

fn aes128_gcm_seal(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    plaintext: &[u8],
) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
        .map_err(|_| "AES-128-GCM key 长度非法".to_string())?;
    cipher
        .encrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload {
                msg: plaintext,
                aad,
            },
        )
        .map_err(|_| "AES-128-GCM 加密失败".to_string())
}

fn aes128_gcm_open(
    key: &[u8],
    nonce: &[u8],
    aad: &[u8],
    sealed: &[u8],
) -> Result<Vec<u8>, String> {
    use aes_gcm::aead::{Aead, KeyInit, Payload};
    let cipher = aes_gcm::Aes128Gcm::new_from_slice(key)
        .map_err(|_| "AES-128-GCM key 长度非法".to_string())?;
    cipher
        .decrypt(
            aes_gcm::Nonce::from_slice(nonce),
            Payload {
                msg: sealed,
                aad,
            },
        )
        .map_err(|_| {
            "vmess AEAD 解密校验失败（uuid 可能不正确）".to_string()
        })
}

/// 指令段明文：version=1 || bodyIV || bodyKey || 响应校验字节 ||
/// options(0x01 标准分块) || (padding<<4 | security) || reserved ||
/// cmd(1=TCP/2=UDP) || port BE || 地址 || padding || FNV1a32 BE。
#[allow(clippy::too_many_arguments)]
fn vmess_build_instruction(
    body_iv: &[u8; 16],
    body_key: &[u8; 16],
    response_auth: u8,
    security: VmessSecurity,
    command: u8,
    host: &str,
    port: u16,
    padding_len: usize,
) -> Result<Vec<u8>, String> {
    debug_assert!(padding_len <= 15);
    let mut out = Vec::new();
    out.push(1);
    out.extend_from_slice(body_iv);
    out.extend_from_slice(body_key);
    out.push(response_auth);
    out.push(0x01);
    out.push(((padding_len as u8) << 4) | security.wire_byte());
    out.push(0);
    out.push(command);
    out.extend_from_slice(&vmess_target(host, port)?);
    if padding_len > 0 {
        out.extend_from_slice(&crate::random_bytes(padding_len));
    }
    let checksum = fnv1a32(&out);
    out.extend_from_slice(&checksum.to_be_bytes());
    Ok(out)
}

/// 解析指令段（假服务器测试 / 互操作验证用，生产客户端不编入）。
#[cfg(test)]
struct ParsedInstruction {
    body_iv: [u8; 16],
    body_key: [u8; 16],
    response_auth: u8,
    security_byte: u8,
    command: u8,
    host: String,
    port: u16,
}

#[cfg(test)]
fn vmess_parse_instruction(
    instruction: &[u8],
) -> Result<ParsedInstruction, String> {
    // 定长部分 40 字节（至端口）+ ATYP 1 + 地址 + padding + FNV 4。
    if instruction.len() < 40 + 1 + 4 {
        return Err("vmess 指令段过短".into());
    }
    let (body, checksum_bytes) =
        instruction.split_at(instruction.len() - 4);
    let checksum =
        u32::from_be_bytes(checksum_bytes.try_into().unwrap());
    if fnv1a32(body) != checksum {
        return Err("vmess 指令段 FNV 校验失败".into());
    }
    if body[0] != 1 {
        return Err(format!("vmess 指令段 version 不符：{}", body[0]));
    }
    let mut body_iv = [0u8; 16];
    body_iv.copy_from_slice(&body[1..17]);
    let mut body_key = [0u8; 16];
    body_key.copy_from_slice(&body[17..33]);
    // 偏移：33=响应校验、34=options、35=padding|security、
    // 36=reserved、37=cmd、38..40=port、40=ATYP、41..=地址。
    let padding_len = (body[35] >> 4) as usize;
    let command = body[37];
    let port = u16::from_be_bytes([body[38], body[39]]);
    let (host, addr_len) = match body[40] {
        0x01 => {
            if body.len() < 41 + 4 {
                return Err("vmess 指令段 IPv4 截断".into());
            }
            (
                std::net::Ipv4Addr::new(
                    body[41], body[42], body[43], body[44],
                )
                .to_string(),
                1 + 4,
            )
        }
        0x03 => {
            if body.len() < 41 + 16 {
                return Err("vmess 指令段 IPv6 截断".into());
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&body[41..57]);
            (std::net::Ipv6Addr::from(octets).to_string(), 1 + 16)
        }
        0x02 => {
            if body.len() < 42 {
                return Err("vmess 指令段域名截断".into());
            }
            let len = body[41] as usize;
            if body.len() < 42 + len {
                return Err("vmess 指令段域名截断".into());
            }
            (
                String::from_utf8_lossy(&body[42..42 + len])
                    .into_owned(),
                2 + len,
            )
        }
        other => {
            return Err(format!(
                "vmess 指令段 ATYP 未知：{other}"
            ))
        }
    };
    if body.len() != 40 + addr_len + padding_len {
        return Err("vmess 指令段长度与 padding 不符".into());
    }
    Ok(ParsedInstruction {
        body_iv,
        body_key,
        response_auth: body[33],
        security_byte: body[35] & 0x0F,
        command,
        host,
        port,
    })
}

/// AEAD 请求头线格式：EAuID(16) || AEAD-GCM(指令段长度)(18) ||
/// connectionNonce(8) || AEAD-GCM(指令段)，密钥/nonce 由
/// KDF(CmdKey, 标签, EAuID, connectionNonce) 派生，AAD=EAuID。
fn vmess_seal_request_header(
    cmd_key: &[u8; 16],
    instruction: &[u8],
    timestamp_secs: u64,
    auth_random: &[u8; 4],
    connection_nonce: &[u8; 8],
) -> Result<Vec<u8>, String> {
    let eauid = vmess_auth_id(cmd_key, timestamp_secs, auth_random)?;
    let length_key = vmess_kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Key_Length",
            &eauid,
            connection_nonce,
        ],
    );
    let length_nonce = vmess_kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce_Length",
            &eauid,
            connection_nonce,
        ],
    );
    let header_key = vmess_kdf(
        cmd_key,
        &[b"VMess Header AEAD Key", &eauid, connection_nonce],
    );
    let header_nonce = vmess_kdf(
        cmd_key,
        &[b"VMess Header AEAD Nonce", &eauid, connection_nonce],
    );
    let length_plain =
        (instruction.len() as u16).to_be_bytes();
    let sealed_length = aes128_gcm_seal(
        &length_key[..16],
        &length_nonce[..12],
        &eauid,
        &length_plain,
    )?;
    let sealed_header = aes128_gcm_seal(
        &header_key[..16],
        &header_nonce[..12],
        &eauid,
        instruction,
    )?;
    let mut out = Vec::with_capacity(42 + sealed_header.len());
    out.extend_from_slice(&eauid);
    out.extend_from_slice(&sealed_length);
    out.extend_from_slice(connection_nonce);
    out.extend_from_slice(&sealed_header);
    Ok(out)
}

/// 解开 AEAD 请求头（服务端视角，假服务器测试用）；数据不足
/// Ok(None)，返回 (指令段, 消费字节)。
#[cfg(test)]
fn vmess_open_request_header(
    cmd_key: &[u8; 16],
    wire: &[u8],
) -> Result<Option<(Vec<u8>, usize)>, String> {
    if wire.len() < 42 {
        return Ok(None);
    }
    let eauid = &wire[..16];
    let connection_nonce = &wire[34..42];
    let length_key = vmess_kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Key_Length",
            eauid,
            connection_nonce,
        ],
    );
    let length_nonce = vmess_kdf(
        cmd_key,
        &[
            b"VMess Header AEAD Nonce_Length",
            eauid,
            connection_nonce,
        ],
    );
    let length_plain = aes128_gcm_open(
        &length_key[..16],
        &length_nonce[..12],
        eauid,
        &wire[16..34],
    )?;
    if length_plain.len() != 2 {
        return Err("vmess 头长度异常".into());
    }
    let length =
        u16::from_be_bytes([length_plain[0], length_plain[1]])
            as usize;
    if wire.len() < 42 + length + 16 {
        return Ok(None);
    }
    let header_key = vmess_kdf(
        cmd_key,
        &[b"VMess Header AEAD Key", eauid, connection_nonce],
    );
    let header_nonce = vmess_kdf(
        cmd_key,
        &[b"VMess Header AEAD Nonce", eauid, connection_nonce],
    );
    let instruction = aes128_gcm_open(
        &header_key[..16],
        &header_nonce[..12],
        eauid,
        &wire[42..42 + length + 16],
    )?;
    Ok(Some((instruction, 42 + length + 16)))
}

/// AEAD 响应 key/IV = SHA256(请求 bodyKey/bodyIV)[:16]。
fn vmess_response_key_iv(
    body_key: &[u8; 16],
    body_iv: &[u8; 16],
) -> ([u8; 16], [u8; 16]) {
    let key_hash = sha2::Sha256::digest(body_key);
    let iv_hash = sha2::Sha256::digest(body_iv);
    let mut key = [0u8; 16];
    let mut iv = [0u8; 16];
    key.copy_from_slice(&key_hash[..16]);
    iv.copy_from_slice(&iv_hash[..16]);
    (key, iv)
}

/// 响应头线格式：AEAD(长度)(18) || AEAD(内容)，内容 =
/// responseAuth || options || cmd || cmdLength || cmdData。
/// （客户端只解不开封；封函数供假服务器测试。）
#[cfg(test)]
fn vmess_seal_response_header(
    response_key: &[u8; 16],
    response_iv: &[u8; 16],
    content: &[u8],
) -> Result<Vec<u8>, String> {
    let length_key =
        vmess_kdf(response_key, &[b"AEAD Resp Header Len Key"]);
    let length_nonce =
        vmess_kdf(response_iv, &[b"AEAD Resp Header Len IV"]);
    let content_key =
        vmess_kdf(response_key, &[b"AEAD Resp Header Key"]);
    let content_nonce =
        vmess_kdf(response_iv, &[b"AEAD Resp Header IV"]);
    let length_plain = (content.len() as u16).to_be_bytes();
    let mut out = aes128_gcm_seal(
        &length_key[..16],
        &length_nonce[..12],
        &[],
        &length_plain,
    )?;
    out.extend_from_slice(&aes128_gcm_seal(
        &content_key[..16],
        &content_nonce[..12],
        &[],
        content,
    )?);
    Ok(out)
}

/// 解开响应头；数据不足 Ok(None)，返回 (内容, 消费字节)。
fn vmess_open_response_header(
    response_key: &[u8; 16],
    response_iv: &[u8; 16],
    wire: &[u8],
) -> Result<Option<(Vec<u8>, usize)>, String> {
    if wire.len() < 18 {
        return Ok(None);
    }
    let length_key =
        vmess_kdf(response_key, &[b"AEAD Resp Header Len Key"]);
    let length_nonce =
        vmess_kdf(response_iv, &[b"AEAD Resp Header Len IV"]);
    let length_plain = aes128_gcm_open(
        &length_key[..16],
        &length_nonce[..12],
        &[],
        &wire[..18],
    )?;
    if length_plain.len() != 2 {
        return Err("vmess 响应头长度异常".into());
    }
    let length =
        u16::from_be_bytes([length_plain[0], length_plain[1]])
            as usize;
    if length > 4096 {
        return Err(format!("vmess 响应头过大：{length}"));
    }
    if wire.len() < 18 + length + 16 {
        return Ok(None);
    }
    let content_key =
        vmess_kdf(response_key, &[b"AEAD Resp Header Key"]);
    let content_nonce =
        vmess_kdf(response_iv, &[b"AEAD Resp Header IV"]);
    let content = aes128_gcm_open(
        &content_key[..16],
        &content_nonce[..12],
        &[],
        &wire[18..18 + length + 16],
    )?;
    Ok(Some((content, 18 + length + 16)))
}

/// 数据段 AEAD 密钥：AES 直接用 bodyKey(16)；ChaCha 用
/// MD5(bodyKey) || MD5(MD5(bodyKey)) 扩展到 32 字节。
fn vmess_body_aead_key(
    security: VmessSecurity,
    body_key: &[u8; 16],
) -> Vec<u8> {
    match security {
        VmessSecurity::Chacha20Poly1305 => {
            let first = crate::proto_ext::md5(body_key);
            let second = crate::proto_ext::md5(&first);
            let mut key = Vec::with_capacity(32);
            key.extend_from_slice(&first);
            key.extend_from_slice(&second);
            key
        }
        _ => body_key.to_vec(),
    }
}

/// 分块 nonce：count(2 字节 BE) || bodyIV[2..12]。
fn vmess_chunk_nonce(count: u16, body_iv: &[u8; 16]) -> [u8; 12] {
    let mut nonce = [0u8; 12];
    nonce[..2].copy_from_slice(&count.to_be_bytes());
    nonce[2..].copy_from_slice(&body_iv[2..12]);
    nonce
}

/// 已展开密钥调度的 VMess 数据段 cipher：此前每块
/// new_from_slice 重做 AES 密钥扩展 + GHASH 预计算，
/// 且 seal/open 各分配 sealed/plain Vec 再拷贝一遍。
/// 收发状态构造时建一次，原地加解密。
enum VmessCipher {
    None,
    Aes128(aes_gcm::Aes128Gcm),
    ChaCha(chacha20poly1305::ChaCha20Poly1305),
}

impl VmessCipher {
    fn new(security: VmessSecurity, body_key: &[u8; 16]) -> Self {
        let key = vmess_body_aead_key(security, body_key);
        match security {
            VmessSecurity::None => Self::None,
            VmessSecurity::Aes128Gcm => {
                use aes_gcm::aead::KeyInit as _;
                Self::Aes128(
                    aes_gcm::Aes128Gcm::new_from_slice(&key)
                        .expect("vmess aes-128 key"),
                )
            }
            VmessSecurity::Chacha20Poly1305 => {
                use chacha20poly1305::aead::KeyInit as _;
                Self::ChaCha(
                    chacha20poly1305::ChaCha20Poly1305::new_from_slice(
                        &key,
                    )
                    .expect("vmess chacha key"),
                )
            }
        }
    }

    /// 原地 seal，返回 tag（none 时 None、无 tag）。
    fn seal_in_place(
        &self,
        nonce: &[u8; 12],
        buf: &mut [u8],
    ) -> Result<Option<[u8; 16]>, String> {
        use aes_gcm::aead::AeadInPlace as _;
        let tag = match self {
            Self::None => return Ok(None),
            Self::Aes128(c) => {
                c.encrypt_in_place_detached(nonce.into(), &[], buf)
            }
            Self::ChaCha(c) => c.encrypt_in_place_detached(
                chacha20poly1305::Nonce::from_slice(nonce),
                &[],
                buf,
            ),
        }
        .map_err(|_| "vmess 数据块加密失败".to_string())?;
        Ok(Some(
            tag.as_slice().try_into().expect("AEAD tag 16 字节"),
        ))
    }

    /// 原地 open：buf 为密文（不含 tag）。
    fn open_in_place(
        &self,
        nonce: &[u8; 12],
        buf: &mut [u8],
        tag: &[u8],
    ) -> Result<(), String> {
        use aes_gcm::aead::AeadInPlace as _;
        let result = match self {
            Self::None => return Ok(()),
            Self::Aes128(c) => c.decrypt_in_place_detached(
                nonce.into(),
                &[],
                buf,
                aes_gcm::aead::Tag::<aes_gcm::Aes128Gcm>::from_slice(tag),
            ),
            Self::ChaCha(c) => c.decrypt_in_place_detached(
                chacha20poly1305::Nonce::from_slice(nonce),
                &[],
                buf,
                aes_gcm::aead::Tag::<
                    chacha20poly1305::ChaCha20Poly1305,
                >::from_slice(tag),
            ),
        };
        result.map_err(|_| {
            "vmess 数据块解密校验失败".to_string()
        })
    }
}

/// VMess 发送侧状态：分块计数与结束块标记。
struct VmessSendState {
    security: VmessSecurity,
    cipher: VmessCipher,
    iv: [u8; 16],
    count: u16,
    terminated: bool,
}

impl VmessSendState {
    fn new(
        security: VmessSecurity,
        body_key: &[u8; 16],
        body_iv: [u8; 16],
    ) -> Self {
        Self {
            security,
            cipher: VmessCipher::new(security, body_key),
            iv: body_iv,
            count: 0,
            terminated: false,
        }
    }

    /// 编码一个数据块（含 2 字节长度前缀）。
    fn encode_chunk(
        &mut self,
        payload: &[u8],
    ) -> Result<Vec<u8>, String> {
        let nonce = vmess_chunk_nonce(self.count, &self.iv);
        if self.security != VmessSecurity::None {
            // count 16 位回绕为协议固有行为（与 Swift 一致）。
            self.count = self.count.wrapping_add(1);
        }
        // 明文直接进 out 尾部原地 seal：此前 sealed Vec
        // 分配 + 整块拷贝进 out。
        let mut out = Vec::with_capacity(
            2 + payload.len() + self.security.tag_len(),
        );
        out.extend_from_slice(&[0, 0]);
        out.extend_from_slice(payload);
        if let Some(tag) =
            self.cipher.seal_in_place(&nonce, &mut out[2..])?
        {
            out.extend_from_slice(&tag);
        }
        let sealed_len = (out.len() - 2) as u16;
        out[..2].copy_from_slice(&sealed_len.to_be_bytes());
        Ok(out)
    }

    /// TCP 字节流编码：按单块上限拆分。
    fn encode(&mut self, data: &[u8]) -> Result<Vec<u8>, String> {
        if self.terminated {
            return Err(
                "vmess 已发送结束块，不能再发送".into()
            );
        }
        let mut out = Vec::new();
        for chunk in data.chunks(self.security.max_plain_chunk())
        {
            out.extend_from_slice(&self.encode_chunk(chunk)?);
        }
        Ok(out)
    }

    /// UDP 数据报编码：恰好一个数据块，不拆分不合并。
    fn encode_datagram(
        &mut self,
        data: &[u8],
    ) -> Result<Vec<u8>, String> {
        if self.terminated {
            return Err(
                "vmess 已发送结束块，不能再发送".into()
            );
        }
        if data.is_empty() {
            return Err(
                "vmess UDP 不支持零长数据报（与结束块无法区分）"
                    .into(),
            );
        }
        let max = self.security.max_plain_chunk();
        if data.len() > max {
            return Err(format!(
                "vmess UDP 数据报过长：{} 字节（单块上限 {max}，不拆包）",
                data.len()
            ));
        }
        self.encode_chunk(data)
    }

    /// 结束块（空载荷：AEAD 时仅 tag，none 时长度 0）。
    fn encode_termination(&mut self) -> Vec<u8> {
        if self.terminated {
            return Vec::new();
        }
        self.terminated = true;
        self.encode_chunk(&[]).unwrap_or_default()
    }
}

/// VMess 接收侧状态：惰性剥离响应头（服务端通常等客户端先发
/// 数据才回响应头，connect 阶段不等待，避免死锁），之后逐块
/// 解密；queue 中每项恰为一个数据块明文（UDP 即数据报边界）。
struct VmessRecvState {
    security: VmessSecurity,
    cipher: VmessCipher,
    response_key: [u8; 16],
    response_iv: [u8; 16],
    request_body_key: [u8; 16],
    request_body_iv: [u8; 16],
    response_auth: u8,
    legacy: bool,
    header_stripped: bool,
    /// BytesMut：advance/split_to O(1) 推进，此前 Vec
    /// drain 每块把剩余密文整体 memmove + collect 出
    /// sealed 再分配明文。
    buf: BytesMut,
    queue: VecDeque<Bytes>,
    count: u16,
    terminated: bool,
}

impl VmessRecvState {
    #[allow(clippy::too_many_arguments)]
    fn new(
        security: VmessSecurity,
        response_key: [u8; 16],
        response_iv: [u8; 16],
        request_body_key: [u8; 16],
        request_body_iv: [u8; 16],
        response_auth: u8,
        legacy: bool,
    ) -> Self {
        Self {
            security,
            cipher: VmessCipher::new(security, &response_key),
            response_key,
            response_iv,
            request_body_key,
            request_body_iv,
            response_auth,
            legacy,
            header_stripped: false,
            buf: BytesMut::new(),
            queue: VecDeque::new(),
            count: 0,
            terminated: false,
        }
    }

    fn validate_response_content(
        &self,
        content: &[u8],
    ) -> Result<(), String> {
        if content.len() < 4 {
            return Err("vmess 响应头内容过短".into());
        }
        if content[0] != self.response_auth {
            return Err(
                "vmess 响应校验字节不符（uuid 可能不正确）"
                    .into(),
            );
        }
        // content[1]=options、[2]=cmd、[3]=cmd 长度；cmd=1 为
        // 动态端口指令，本实现不复用连接，忽略其内容。
        if content.len() < 4 + content[3] as usize {
            return Err("vmess 响应头指令截断".into());
        }
        Ok(())
    }

    /// 喂入传输层字节，推进响应头剥离与分块解密。
    fn feed(&mut self, data: &[u8]) -> Result<(), String> {
        if self.terminated {
            return Ok(());
        }
        self.buf.extend_from_slice(data);
        loop {
            if !self.header_stripped {
                let opened = if self.legacy {
                    crate::proto_ext::vmess_legacy_open_response_header(
                        &self.request_body_key,
                        &self.request_body_iv,
                        &self.buf,
                    )?
                } else {
                    vmess_open_response_header(
                        &self.response_key,
                        &self.response_iv,
                        &self.buf,
                    )?
                };
                let Some((content, consumed)) = opened else {
                    return Ok(());
                };
                self.validate_response_content(&content)?;
                self.buf.advance(consumed);
                self.header_stripped = true;
                continue;
            }
            if self.buf.len() < 2 {
                return Ok(());
            }
            let length = u16::from_be_bytes([
                self.buf[0],
                self.buf[1],
            ]) as usize;
            if length > 16384 {
                return Err(format!(
                    "vmess 数据块长度超限：{length}"
                ));
            }
            if self.buf.len() < 2 + length {
                return Ok(());
            }
            let tag_len = self.security.tag_len();
            if length < tag_len {
                return Err(format!(
                    "vmess 数据块长度非法：{length}"
                ));
            }
            self.buf.advance(2);
            let mut sealed = self.buf.split_to(length);
            let plain_len = length - tag_len;
            if length == tag_len {
                // 空块 = 结束标记（AEAD 时仍校验 tag）。
                if self.security != VmessSecurity::None {
                    self.decode_chunk(&mut sealed)?;
                }
                self.terminated = true;
                self.buf.clear();
                return Ok(());
            }
            self.decode_chunk(&mut sealed)?;
            sealed.truncate(plain_len);
            if !sealed.is_empty() {
                self.queue.push_back(sealed.freeze());
            }
        }
    }

    /// 原地解密 sealed（密文||tag）：明文留在
    /// sealed[..len-tag_len]，调用方截断后交付。
    fn decode_chunk(
        &mut self,
        sealed: &mut BytesMut,
    ) -> Result<(), String> {
        let nonce =
            vmess_chunk_nonce(self.count, &self.response_iv);
        if self.security != VmessSecurity::None {
            self.count = self.count.wrapping_add(1);
        }
        let tag_len = self.security.tag_len();
        if tag_len == 0 {
            return Ok(());
        }
        let mut tag = [0u8; 16];
        tag.copy_from_slice(&sealed[sealed.len() - tag_len..]);
        let plain_len = sealed.len() - tag_len;
        self.cipher.open_in_place(
            &nonce,
            &mut sealed[..plain_len],
            &tag,
        )
    }
}

struct VmessReadHalf {
    reader: ReadHalf<BoxStream>,
    state: VmessRecvState,
    eof: bool,
}

impl VmessReadHalf {
    async fn read_chunk_inner(
        &mut self,
    ) -> Result<Option<Bytes>, String> {
        loop {
            if let Some(plain) = self.state.queue.pop_front() {
                return Ok(Some(plain));
            }
            if self.state.terminated {
                return Ok(None);
            }
            if self.eof {
                // 响应头未剥离且无残留 = 服务端直接关闭；
                // 已剥离且停在块边界 = 正常关闭；其余截断。
                if self.state.buf.is_empty() {
                    return Ok(None);
                }
                return Err(format!(
                    "vmess 连接被截断（残留 {} 字节）",
                    self.state.buf.len()
                ));
            }
            let mut chunk = [0u8; 16 * 1024];
            let n = self
                .reader
                .read(&mut chunk)
                .await
                .map_err(|e| format!("vmess 读取失败：{e}"))?;
            if n == 0 {
                self.eof = true;
            } else {
                self.state.feed(&chunk[..n])?;
            }
        }
    }
}

impl ChunkReadHalf for VmessReadHalf {
    fn read_chunk(
        &mut self,
    ) -> Pin<
        Box<
            dyn Future<Output = Result<Option<Bytes>, String>>
                + Send
                + '_,
        >,
    > {
        Box::pin(async move { self.read_chunk_inner().await })
    }
}

struct VmessWriteHalf {
    writer: WriteHalf<BoxStream>,
    state: VmessSendState,
}

impl VmessWriteHalf {
    async fn write_all_inner(
        &mut self,
        data: &[u8],
    ) -> Result<(), String> {
        if data.is_empty() {
            return Ok(());
        }
        let wire = self.state.encode(data)?;
        self.writer
            .write_all(&wire)
            .await
            .map_err(|e| format!("vmess 发送失败：{e}"))
    }

    async fn close_write_inner(&mut self) {
        let termination = self.state.encode_termination();
        if !termination.is_empty() {
            let _ = self.writer.write_all(&termination).await;
        }
        let _ = self.writer.shutdown().await;
    }
}

impl ChunkWriteHalf for VmessWriteHalf {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<
        Box<dyn Future<Output = Result<(), String>> + Send + 'a>,
    > {
        Box::pin(async move { self.write_all_inner(data).await })
    }

    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
        Box::pin(async move { self.close_write_inner().await })
    }
}

fn now_secs() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

/// VMess 建连共用：构造指令段与请求头（AEAD / 旧版 MD5）、
/// 建传输、发请求头，返回 (流, 发送状态, 接收状态)。
async fn vmess_dial(
    cfg: &NodeConfig,
    tv: &TrojanVmessConfig,
    command: u8,
    host: &str,
    port: u16,
) -> Result<(BoxStream, VmessSendState, VmessRecvState), String>
{
    let (uuid, security) = validate_vmess(cfg, tv)?;
    let legacy = tv.alter_id > 0;
    let body_iv: [u8; 16] =
        crate::random_bytes(16).try_into().unwrap();
    let body_key: [u8; 16] =
        crate::random_bytes(16).try_into().unwrap();
    let response_auth = crate::random_bytes(1)[0];
    let padding_len = (crate::random_bytes(1)[0] % 16) as usize;
    let instruction = vmess_build_instruction(
        &body_iv,
        &body_key,
        response_auth,
        security,
        command,
        host,
        port,
        padding_len,
    )?;
    let cmd_key = crate::proto_ext::vmess_cmd_key(&uuid);
    let header = if legacy {
        // 旧版 MD5 认证（proto_ext）：随机选 alter UUID，
        // auth=HMAC-MD5(alterUUID, ts)，指令段 AES-128-CFB
        // （key=CmdKey(主 UUID)，见 proto_ext）。
        let alter_index =
            (crate::random_u32() % tv.alter_id) as usize;
        crate::proto_ext::vmess_legacy_request_header(
            &uuid,
            tv.alter_id as u16,
            alter_index,
            now_secs(),
            &instruction,
        )?
    } else {
        let auth_random: [u8; 4] =
            crate::random_bytes(4).try_into().unwrap();
        let connection_nonce: [u8; 8] =
            crate::random_bytes(8).try_into().unwrap();
        vmess_seal_request_header(
            &cmd_key,
            &instruction,
            now_secs(),
            &auth_random,
            &connection_nonce,
        )?
    };
    let mut stream =
        connect_transport(cfg, tv, false, "vmess").await?;
    write_header(&mut stream, &header, "vmess").await?;
    let (response_key, response_iv) = if legacy {
        crate::proto_ext::vmess_legacy_response_key_iv(
            &body_key,
            &body_iv,
        )
    } else {
        vmess_response_key_iv(&body_key, &body_iv)
    };
    let send_state =
        VmessSendState::new(security, &body_key, body_iv);
    let recv_state = VmessRecvState::new(
        security,
        response_key,
        response_iv,
        body_key,
        body_iv,
        response_auth,
        legacy,
    );
    Ok((stream, send_state, recv_state))
}

/// VMess TCP 连接到 host:port（uuid 取 NodeConfig.uuid；
/// 默认明文传输，security=tls 套 TLS）。
pub async fn vmess_connect_stream(
    cfg: &NodeConfig,
    tv: &TrojanVmessConfig,
    host: &str,
    port: u16,
) -> Result<BoxStream, String> {
    let (stream, send_state, recv_state) =
        vmess_dial(cfg, tv, 0x01, host, port).await?;
    let (reader, writer) = tokio::io::split(stream);
    let read_half = VmessReadHalf {
        reader,
        state: recv_state,
        eof: false,
    };
    let write_half = VmessWriteHalf {
        writer,
        state: send_state,
    };
    Ok(Box::pin(StreamAdapter::new(read_half, write_half)))
}

/// VMess UDP 会话（cmd=2，目标固定于指令段）。
/// send_to/recv 取 &self 且读写分锁，可并发调用。
pub struct VmessUdp {
    cfg: NodeConfig,
    tv: TrojanVmessConfig,
    inner: tokio::sync::Mutex<Option<Arc<VmessUdpInner>>>,
    ready: tokio::sync::Notify,
}

struct VmessUdpInner {
    target: (String, u16),
    write:
        tokio::sync::Mutex<(WriteHalf<BoxStream>, VmessSendState)>,
    read: tokio::sync::Mutex<VmessUdpRead>,
}

struct VmessUdpRead {
    reader: ReadHalf<BoxStream>,
    recv_state: VmessRecvState,
    eof: bool,
}

/// 打开 VMess UDP 会话：仅校验配置；目标由首个 send_to 固定
/// 并在此时真正建连（VMess 无每包地址，见文件头）。
pub async fn vmess_open_udp(
    cfg: &NodeConfig,
    tv: &TrojanVmessConfig,
) -> Result<VmessUdp, String> {
    validate_vmess(cfg, tv)?;
    Ok(VmessUdp {
        cfg: cfg.clone(),
        tv: tv.clone(),
        inner: tokio::sync::Mutex::new(None),
        ready: tokio::sync::Notify::new(),
    })
}

impl VmessUdp {
    pub async fn send_to(
        &self,
        host: &str,
        port: u16,
        data: &[u8],
    ) -> Result<(), String> {
        // 先校验数据报本身，避免空/超限首包白白建连。
        let (_, security) = validate_vmess(&self.cfg, &self.tv)?;
        if data.is_empty() {
            return Err(
                "vmess UDP 不支持零长数据报（与结束块无法区分）"
                    .into(),
            );
        }
        if data.len() > security.max_plain_chunk() {
            return Err(format!(
                "vmess UDP 数据报过长：{} 字节（单块上限 {}，不拆包）",
                data.len(),
                security.max_plain_chunk()
            ));
        }
        let inner = {
            let mut slot = self.inner.lock().await;
            if slot.is_none() {
                let (stream, send_state, recv_state) =
                    vmess_dial(
                        &self.cfg,
                        &self.tv,
                        0x02,
                        host,
                        port,
                    )
                    .await?;
                let (reader, writer) =
                    tokio::io::split(stream);
                *slot = Some(Arc::new(VmessUdpInner {
                    target: (host.to_string(), port),
                    write: tokio::sync::Mutex::new((
                        writer,
                        send_state,
                    )),
                    read: tokio::sync::Mutex::new(
                        VmessUdpRead {
                            reader,
                            recv_state,
                            eof: false,
                        },
                    ),
                }));
                self.ready.notify_waiters();
            }
            slot.as_ref().unwrap().clone()
        };
        if inner.target.0 != host || inner.target.1 != port {
            return Err(format!(
                "vmess UDP 目标已固定为 {}:{}，不能改发 {host}:{port}（VMess 无每包地址，请新开会话）",
                inner.target.0, inner.target.1
            ));
        }
        let mut write = inner.write.lock().await;
        let wire = write.1.encode_datagram(data)?;
        write
            .0
            .write_all(&wire)
            .await
            .map_err(|e| format!("vmess UDP 发送失败：{e}"))
    }

    /// 接收一个数据报，返回 (目标 host, 目标 port, payload)
    /// （源地址即固定目标，VMess 无每包源地址）。
    /// 首个 send_to 之前调用会阻塞等待首发建连。
    pub async fn recv(
        &self,
    ) -> Result<(String, u16, Vec<u8>), String> {
        let inner = loop {
            let notified = self.ready.notified();
            tokio::pin!(notified);
            notified.as_mut().enable();
            if let Some(inner) =
                self.inner.lock().await.as_ref().cloned()
            {
                break inner;
            }
            notified.await;
        };
        let (target_host, target_port) = inner.target.clone();
        let mut read = inner.read.lock().await;
        loop {
            if let Some(plain) =
                read.recv_state.queue.pop_front()
            {
                return Ok((
                    target_host,
                    target_port,
                    plain.to_vec(),
                ));
            }
            if read.recv_state.terminated {
                return Err(
                    "vmess UDP 连接已关闭（结束块）".into()
                );
            }
            if read.eof {
                return Err(
                    if read.recv_state.buf.is_empty() {
                        "vmess UDP 连接已关闭".into()
                    } else {
                        format!(
                            "vmess UDP 连接被截断（残留 {} 字节）",
                            read.recv_state.buf.len()
                        )
                    },
                );
            }
            let mut chunk = [0u8; 16 * 1024];
            let n = read
                .reader
                .read(&mut chunk)
                .await
                .map_err(|e| {
                    format!("vmess UDP 读取失败：{e}")
                })?;
            if n == 0 {
                read.eof = true;
            } else {
                read.recv_state.feed(&chunk[..n])?;
            }
        }
    }

    pub async fn close(&self) {
        let inner =
            self.inner.lock().await.as_ref().cloned();
        if let Some(inner) = inner {
            let mut write = inner.write.lock().await;
            let termination = write.1.encode_termination();
            if !termination.is_empty() {
                let _ = write.0.write_all(&termination).await;
            }
            let _ = write.0.shutdown().await;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;

    fn hex(bytes: &[u8]) -> String {
        bytes.iter().map(|b| format!("{b:02x}")).collect()
    }

    const TEST_UUID: &str =
        "00112233-4455-6677-8899-aabbccddeeff";

    fn trojan_cfg(port: u16) -> NodeConfig {
        let mut cfg = NodeConfig::default();
        cfg.host = "127.0.0.1".into();
        cfg.port = port;
        cfg.password = "password".into();
        cfg.sni = "localhost".into();
        cfg.skip_cert_verify = true;
        cfg
    }

    fn vmess_cfg(port: u16) -> NodeConfig {
        let mut cfg = NodeConfig::default();
        cfg.host = "127.0.0.1".into();
        cfg.port = port;
        cfg.uuid = TEST_UUID.into();
        cfg
    }

    #[test]
    fn sha224_and_trojan_header_vectors() {
        // FIPS 180-4 SHA-224 向量。
        assert_eq!(
            trojan_password_hash(""),
            "d14a028c2a3a2bc9476102bb288234c415a2b01f828ea62ac5b3e42f"
        );
        assert_eq!(
            trojan_password_hash("abc"),
            "23097d223405d8228642a477bda255b32aadbce4bda0b3f7e36c9da7"
        );
        assert_eq!(
            trojan_password_hash("password"),
            "d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01"
        );
        let header =
            trojan_header("password", 0x01, "example.com", 443)
                .unwrap();
        let mut expected = Vec::new();
        expected.extend_from_slice(
            b"d63dc919e201d7bc4c825630d2cf25fdc93d4b2f0d46706d29038d01\r\n",
        );
        expected.push(0x01);
        expected.push(0x03);
        expected.push(11);
        expected.extend_from_slice(b"example.com");
        expected.extend_from_slice(&443u16.to_be_bytes());
        expected.extend_from_slice(b"\r\n");
        assert_eq!(header, expected);
        // IPv4 / IPv6 地址头。
        assert_eq!(
            socks_addr("1.2.3.4", 53).unwrap(),
            vec![1, 1, 2, 3, 4, 0, 53]
        );
        let v6 = socks_addr("::1", 53).unwrap();
        assert_eq!(v6[0], 0x04);
        assert_eq!(v6.len(), 19);
        assert_eq!(
            parse_socks_addr(&v6).unwrap(),
            ("::1".to_string(), 53, 19)
        );
    }

    #[test]
    fn trojan_udp_frame_roundtrip() {
        let frame =
            trojan_udp_frame("8.8.8.8", 53, b"query").unwrap();
        // 增量喂入：未齐返回 None。
        for cut in 0..frame.len() {
            assert!(
                try_parse_trojan_udp_frame(&frame[..cut])
                    .unwrap()
                    .is_none(),
                "cut={cut}"
            );
        }
        let ((host, port, payload), consumed) =
            try_parse_trojan_udp_frame(&frame).unwrap().unwrap();
        assert_eq!(
            (host.as_str(), port, payload.as_slice()),
            ("8.8.8.8", 53, b"query".as_slice())
        );
        assert_eq!(consumed, frame.len());
        // 域名帧 + 粘包两帧。
        let mut two =
            trojan_udp_frame("example.com", 443, b"a").unwrap();
        two.extend_from_slice(
            &trojan_udp_frame("1.1.1.1", 53, b"bb").unwrap(),
        );
        let (first, used) =
            try_parse_trojan_udp_frame(&two).unwrap().unwrap();
        assert_eq!(first.0, "example.com");
        let (second, _) =
            try_parse_trojan_udp_frame(&two[used..])
                .unwrap()
                .unwrap();
        assert_eq!(second.2, b"bb");
        // CRLF 不符明确报错。
        let mut bad = frame.clone();
        bad[9] = b'X';
        assert!(try_parse_trojan_udp_frame(&bad).is_err());
        assert!(trojan_udp_frame(
            "8.8.8.8",
            53,
            &vec![0u8; 65536]
        )
        .is_err());
    }

    #[test]
    fn ws_frame_roundtrip() {
        for payload in
            [b"hi".to_vec(), vec![0xABu8; 200], vec![0xCDu8; 70_000]]
        {
            let frame = ws_encode_frame(0x2, &payload);
            assert_eq!(frame[0], 0x82);
            assert!(frame[1] & 0x80 != 0, "客户端帧须掩码");
            let (fin, opcode, decoded, consumed) =
                ws_try_parse_frame(&frame).unwrap().unwrap();
            assert!(fin);
            assert_eq!(opcode, 0x2);
            assert_eq!(decoded, payload);
            assert_eq!(consumed, frame.len());
            // 截断返回 None。
            assert!(ws_try_parse_frame(
                &frame[..frame.len() - 1]
            )
            .unwrap()
            .is_none());
        }
        // RSV 非零 / 控制帧过长报错。
        assert!(ws_try_parse_frame(&[0xC2, 0x00]).is_err());
        let mut ping = vec![0x89, 126, 0, 126];
        ping.extend_from_slice(&[0u8; 126]);
        assert!(ws_try_parse_frame(&ping).is_err());
    }

    #[test]
    fn vmess_kdf_and_cmd_key_vectors() {
        let uuid = crate::config::parse_uuid(TEST_UUID).unwrap();
        let cmd_key = crate::proto_ext::vmess_cmd_key(&uuid);
        // python hashlib/hmac 独立计算的向量。
        assert_eq!(
            hex(&cmd_key),
            "d34482dca079f1e8ad37ff8d08a382cf"
        );
        assert_eq!(
            hex(&vmess_kdf(&cmd_key, &[])),
            "58e79fbf915b34c31ff405cc6fd75b4df92a78693dd2d95e046b48bcfaaade86"
        );
        assert_eq!(
            hex(&vmess_kdf(
                &cmd_key,
                &[b"AES Auth ID Encryption"]
            )),
            "870e934a0d8e955ec8df4c2ee2390b5d4e44e24acacff61a7c9b53425d5a8974"
        );
        assert_eq!(fnv1a32(b"hello"), 0x4f9f2cab);
        assert_eq!(fnv1a32(b""), 2166136261);
    }

    #[test]
    fn vmess_instruction_and_header_roundtrip() {
        let body_iv = [0x11u8; 16];
        let body_key = [0x22u8; 16];
        for (host, port) in
            [("example.com", 443), ("1.2.3.4", 53), ("::1", 8080)]
        {
            let instruction = vmess_build_instruction(
                &body_iv,
                &body_key,
                0x42,
                VmessSecurity::Chacha20Poly1305,
                0x02,
                host,
                port,
                7,
            )
            .unwrap();
            let parsed =
                vmess_parse_instruction(&instruction).unwrap();
            assert_eq!(parsed.body_iv, body_iv);
            assert_eq!(parsed.body_key, body_key);
            assert_eq!(parsed.response_auth, 0x42);
            assert_eq!(parsed.security_byte, 0x04);
            assert_eq!(parsed.command, 0x02);
            assert_eq!(parsed.host, host);
            assert_eq!(parsed.port, port);
        }
        // AEAD 请求头封/开回环 + 篡改拒绝。
        let uuid = crate::config::parse_uuid(TEST_UUID).unwrap();
        let cmd_key = crate::proto_ext::vmess_cmd_key(&uuid);
        let instruction = vmess_build_instruction(
            &body_iv,
            &body_key,
            0x42,
            VmessSecurity::Aes128Gcm,
            0x01,
            "example.com",
            443,
            0,
        )
        .unwrap();
        let wire = vmess_seal_request_header(
            &cmd_key,
            &instruction,
            1_700_000_000,
            &[1, 2, 3, 4],
            &[5, 6, 7, 8, 9, 10, 11, 12],
        )
        .unwrap();
        assert_eq!(wire.len(), 42 + instruction.len() + 16);
        assert!(
            vmess_open_request_header(&cmd_key, &wire[..41])
                .unwrap()
                .is_none()
        );
        let (opened, consumed) =
            vmess_open_request_header(&cmd_key, &wire)
                .unwrap()
                .unwrap();
        assert_eq!(opened, instruction);
        assert_eq!(consumed, wire.len());
        let mut tampered = wire.clone();
        tampered[50] ^= 1;
        assert!(
            vmess_open_request_header(&cmd_key, &tampered)
                .is_err()
        );
        // 响应头封/开。
        let (resp_key, resp_iv) =
            vmess_response_key_iv(&body_key, &body_iv);
        let sealed = vmess_seal_response_header(
            &resp_key,
            &resp_iv,
            &[0x42, 0, 0, 0],
        )
        .unwrap();
        let (content, used) = vmess_open_response_header(
            &resp_key,
            &resp_iv,
            &sealed,
        )
        .unwrap()
        .unwrap();
        assert_eq!(content, vec![0x42, 0, 0, 0]);
        assert_eq!(used, sealed.len());
    }

    #[test]
    fn vmess_chunk_roundtrip_all_securities() {
        for security in [
            VmessSecurity::Aes128Gcm,
            VmessSecurity::Chacha20Poly1305,
            VmessSecurity::None,
        ] {
            let body_key = [0x33u8; 16];
            let body_iv = [0x44u8; 16];
            let mut send =
                VmessSendState::new(security, &body_key, body_iv);
            let mut wire = send.encode(b"hello ").unwrap();
            wire.extend_from_slice(
                &send.encode(&vec![0x55u8; 40_000]).unwrap(),
            );
            wire.extend_from_slice(&send.encode_termination());
            // 接收侧：响应头已剥离、key/iv 即发送侧 body key/iv。
            let mut recv = VmessRecvState::new(
                security,
                body_key,
                body_iv,
                body_key,
                body_iv,
                0,
                false,
            );
            recv.header_stripped = true;
            for byte in &wire {
                recv.feed(&[*byte]).unwrap();
            }
            assert!(recv.terminated);
            assert_eq!(
                recv.queue.pop_front().unwrap(),
                b"hello ".to_vec()
            );
            let mut rest = Vec::new();
            while let Some(chunk) = recv.queue.pop_front() {
                rest.extend_from_slice(&chunk);
            }
            assert_eq!(rest, vec![0x55u8; 40_000]);
            // 数据报边界与限制。
            let mut send =
                VmessSendState::new(security, &body_key, body_iv);
            assert!(send.encode_datagram(b"").is_err());
            assert!(send
                .encode_datagram(&vec![
                    0u8;
                    security.max_plain_chunk() + 1
                ])
                .is_err());
            assert!(send.encode_datagram(b"dns").is_ok());
        }
    }

    #[tokio::test]
    async fn config_validation_errors() {
        let tv = TrojanVmessConfig {
            transport: "xhttp".into(),
            ..Default::default()
        };
        let err = trojan_connect_stream(
            &trojan_cfg(1),
            &tv,
            "example.com",
            443,
        )
        .await
        .err().unwrap();
        assert!(err.contains("未实现"), "{err}");

        let tv = TrojanVmessConfig {
            security: "reality".into(),
            ..Default::default()
        };
        assert!(trojan_connect_stream(
            &trojan_cfg(1),
            &tv,
            "example.com",
            443
        )
        .await
        .err().unwrap()
        .contains("reality"));

        let mut cfg = trojan_cfg(1);
        cfg.password.clear();
        assert!(trojan_connect_stream(
            &cfg,
            &TrojanVmessConfig::default(),
            "example.com",
            443
        )
        .await
        .err().unwrap()
        .contains("password"));

        let tv = TrojanVmessConfig {
            vmess_security: "aes-128-cfb".into(),
            ..Default::default()
        };
        assert!(vmess_connect_stream(
            &vmess_cfg(1),
            &tv,
            "example.com",
            443
        )
        .await
        .err().unwrap()
        .contains("vmess_security"));

        let tv = TrojanVmessConfig {
            alter_id: 70_000,
            ..Default::default()
        };
        assert!(vmess_connect_stream(
            &vmess_cfg(1),
            &tv,
            "example.com",
            443
        )
        .await
        .err().unwrap()
        .contains("alterId"));

        let mut cfg = vmess_cfg(1);
        cfg.uuid = "not-a-uuid".into();
        assert!(vmess_connect_stream(
            &cfg,
            &TrojanVmessConfig::default(),
            "example.com",
            443
        )
        .await
        .err().unwrap()
        .contains("uuid"));
    }

    /// Trojan over TLS 回环假服务器：校验请求头后 echo。
    #[tokio::test]
    async fn trojan_tls_loopback_echo() {
        let cert = rcgen::generate_simple_self_signed(vec![
            "localhost".to_string(),
        ])
        .unwrap();
        let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
            cert.key_pair.serialize_der().into(),
        );
        let mut server_config =
            rustls::ServerConfig::builder_with_provider(Arc::new(
                rustls::crypto::ring::default_provider(),
            ))
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert.cert.der().clone()], key)
            .unwrap();
        server_config.alpn_protocols = vec![b"http/1.1".to_vec()];
        let acceptor = tokio_rustls::TlsAcceptor::from(Arc::new(
            server_config,
        ));
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut tls = acceptor.accept(tcp).await.unwrap();
            // 请求头：56 hash + CRLF + cmd + 域名地址 + CRLF。
            let mut header = vec![0u8; 56 + 2 + 1 + 15 + 2];
            tls.read_exact(&mut header).await.unwrap();
            assert_eq!(
                &header[..56],
                trojan_password_hash("password").as_bytes()
            );
            assert_eq!(&header[56..58], b"\r\n");
            assert_eq!(header[58], 0x01);
            assert_eq!(
                parse_socks_addr(&header[59..74]).unwrap(),
                ("example.com".to_string(), 443, 15)
            );
            assert_eq!(&header[74..], b"\r\n");
            let mut buf = [0u8; 64];
            loop {
                let n = tls.read(&mut buf).await.unwrap();
                if n == 0 {
                    break;
                }
                tls.write_all(&buf[..n]).await.unwrap();
            }
        });
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            trojan_connect_stream(
                &trojan_cfg(port),
                &TrojanVmessConfig::default(),
                "example.com",
                443,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, b"ping");
    }

    /// Trojan over WS（明文）回环：握手校验、首帧请求头、
    /// 服务端 ping 自动 pong。
    #[tokio::test]
    async fn trojan_ws_loopback_echo() {
        let port = spawn_ws_trojan_server().await;
        let tv = TrojanVmessConfig {
            transport: "ws".into(),
            security: "none".into(),
            ws_path: "/trojan-ws".into(),
            ws_host: "cdn.example.com".into(),
            ..Default::default()
        };
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            trojan_connect_stream(
                &trojan_cfg(port),
                &tv,
                "example.com",
                443,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, b"pong");
    }

    /// WS 假服务器：手工读请求头取 Sec-WebSocket-Key，
    /// 回 101 后校验首帧（请求头）与第二帧（ping 载荷），
    /// 先发 ping 帧再发 pong 数据， expect 客户端回 pong 帧。
    async fn spawn_ws_trojan_server() -> u16 {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                let n = tcp.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                {
                    break pos + 4;
                }
            };
            let head =
                String::from_utf8_lossy(&buf[..head_end])
                    .into_owned();
            assert!(
                head.starts_with("GET /trojan-ws HTTP/1.1"),
                "{head}"
            );
            assert!(head.contains("Host: cdn.example.com"));
            let key = head
                .lines()
                .find_map(|line| {
                    line.split_once(':').and_then(|(k, v)| {
                        if k.eq_ignore_ascii_case(
                            "sec-websocket-key",
                        ) {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    })
                })
                .unwrap();
            let digest = ring::digest::digest(
                &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
                format!(
                    "{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                )
                .as_bytes(),
            );
            let accept =
                crate::snell::base64_encode(digest.as_ref());
            tcp.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 读客户端帧直到拿到请求头帧 + 数据帧。
            let mut wire = buf[head_end..].to_vec();
            let mut payloads: Vec<Vec<u8>> = Vec::new();
            while payloads.len() < 2 {
                if let Some((_, opcode, payload, consumed)) =
                    ws_try_parse_frame(&wire).unwrap()
                {
                    wire.drain(..consumed);
                    assert_eq!(opcode, 0x2);
                    payloads.push(payload);
                    continue;
                }
                let n = tcp.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                wire.extend_from_slice(&chunk[..n]);
            }
            assert!(payloads[0].starts_with(
                trojan_password_hash("password").as_bytes()
            ));
            assert_eq!(payloads[1], b"ping");
            // 服务端帧无掩码：手拼 ping + binary(pong)。
            let mut frames = vec![0x89, 2];
            frames.extend_from_slice(b"hb");
            frames.extend_from_slice(&[0x82, 4]);
            frames.extend_from_slice(b"pong");
            tcp.write_all(&frames).await.unwrap();
            // 客户端应回 pong 帧（opcode 0xA，载荷 hb）。
            loop {
                if let Some((_, opcode, payload, _)) =
                    ws_try_parse_frame(&wire).unwrap()
                {
                    assert_eq!(opcode, 0xA);
                    assert_eq!(payload, b"hb");
                    break;
                }
                let n = tcp.read(&mut chunk).await.unwrap();
                assert!(n > 0, "未收到 pong 帧连接已关闭");
                wire.extend_from_slice(&chunk[..n]);
            }
        });
        port
    }

    /// Trojan over gRPC（明文 h2c）回环假服务器。
    #[tokio::test]
    async fn trojan_grpc_loopback_echo() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (tcp, _) = listener.accept().await.unwrap();
            let mut connection =
                h2::server::handshake(tcp).await.unwrap();
            let (request, mut respond) =
                connection.accept().await.unwrap().unwrap();
            assert_eq!(request.uri().path(), "/mygrpc/Tun");
            tokio::spawn(async move {
                // h2 server Connection 靠 accept() 驱动 IO。
                while let Some(request) =
                    connection.accept().await
                {
                    drop(request);
                }
            });
            let mut body = request.into_body();
            let mut decoder =
                crate::proto_ext::GrpcMessageDecoder::new();
            let mut payloads: Vec<Vec<u8>> = Vec::new();
            while payloads.len() < 2 {
                let data =
                    body.data().await.unwrap().unwrap();
                let len = data.len();
                let _ = body.flow_control().release_capacity(len);
                payloads.extend(decoder.feed(&data).unwrap());
            }
            assert!(payloads[0].starts_with(
                trojan_password_hash("password").as_bytes()
            ));
            assert_eq!(payloads[1], b"ping");
            let response = http::Response::builder()
                .status(200)
                .header("content-type", "application/grpc")
                .body(())
                .unwrap();
            let mut send =
                respond.send_response(response, false).unwrap();
            let message =
                crate::proto_ext::grpc_encode_message(
                    &crate::proto_ext::grpc_encode_hunk(
                        crate::proto_ext::GrpcMode::Gun,
                        &[b"pong"],
                    ),
                    false,
                );
            send.send_data(Bytes::from(message), false)
                .unwrap();
            let mut trailers = http::HeaderMap::new();
            trailers.insert(
                "grpc-status",
                http::HeaderValue::from_static("0"),
            );
            send.send_trailers(trailers).unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let tv = TrojanVmessConfig {
            transport: "grpc".into(),
            security: "none".into(),
            grpc_service_name: "mygrpc".into(),
            ..Default::default()
        };
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            trojan_connect_stream(
                &trojan_cfg(port),
                &tv,
                "example.com",
                443,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, b"pong");
    }

    /// Trojan UDP ASSOCIATE 回环（明文 TCP 传输）。
    #[tokio::test]
    async fn trojan_udp_loopback() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // 请求头 56+2+1+7+2=68，帧 7+2+2+5=16。
            while buf.len() < 68 + 16 {
                let n = tcp.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
            }
            assert_eq!(buf[58], 0x03);
            let ((host, dst_port, payload), _) =
                try_parse_trojan_udp_frame(&buf[68..])
                    .unwrap()
                    .unwrap();
            assert_eq!(
                (host.as_str(), dst_port, payload.as_slice()),
                ("8.8.8.8", 53, b"query".as_slice())
            );
            let reply =
                trojan_udp_frame("8.8.8.8", 53, b"answer")
                    .unwrap();
            tcp.write_all(&reply).await.unwrap();
            tokio::time::sleep(Duration::from_millis(200)).await;
        });
        let tv = TrojanVmessConfig {
            security: "none".into(),
            ..Default::default()
        };
        let udp = trojan_open_udp(&trojan_cfg(port), &tv)
            .await
            .unwrap();
        // 首发前 recv 阻塞等待（泵 select! 语义），不报错不丢包。
        assert!(tokio::time::timeout(
            Duration::from_millis(50),
            udp.recv()
        )
        .await
        .is_err());
        udp.send_to("8.8.8.8", 53, b"query").await.unwrap();
        let (host, dst_port, payload) = tokio::time::timeout(
            Duration::from_secs(5),
            udp.recv(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            (host.as_str(), dst_port, payload.as_slice()),
            ("8.8.8.8", 53, b"answer".as_slice())
        );
    }

    /// VMess 假服务器：解请求头（AEAD / 旧版 MD5）、校验
    /// 指令段、回响应头并逐块 echo。返回监听端口。
    async fn spawn_vmess_echo(
        security: VmessSecurity,
        legacy: bool,
        alter_id: u16,
        expected_cmd: u8,
        expected_host: &'static str,
        expected_port: u16,
    ) -> u16 {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            let uuid =
                crate::config::parse_uuid(TEST_UUID).unwrap();
            let cmd_key =
                crate::proto_ext::vmess_cmd_key(&uuid);
            let mut buf: Vec<u8> = Vec::new();
            let mut chunk = [0u8; 4096];
            let (instruction, consumed) = loop {
                let parsed = if legacy {
                    // 先解前 42 字节定指令段总长，再整段解。
                    if buf.len() >= 16 + 42 {
                        let head = crate::proto_ext::vmess_legacy_open_request_header(
                            &uuid,
                            alter_id,
                            now_secs(),
                            &buf,
                            42,
                        )
                        .unwrap();
                        let padding = (head[35] >> 4) as usize;
                        let addr_len = match head[40] {
                            0x01 => 5,
                            0x03 => 17,
                            0x02 => 2 + head[41] as usize,
                            other => panic!("atyp {other}"),
                        };
                        let total =
                            40 + addr_len + padding + 4;
                        if buf.len() >= 16 + total {
                            let instruction = crate::proto_ext::vmess_legacy_open_request_header(
                                &uuid,
                                alter_id,
                                now_secs(),
                                &buf,
                                total,
                            )
                            .unwrap();
                            Some((instruction, 16 + total))
                        } else {
                            None
                        }
                    } else {
                        None
                    }
                } else {
                    vmess_open_request_header(&cmd_key, &buf)
                        .unwrap()
                };
                if let Some(parsed) = parsed {
                    break parsed;
                }
                let n = tcp.read(&mut chunk).await.unwrap();
                assert!(n > 0, "请求头未齐连接已关闭");
                buf.extend_from_slice(&chunk[..n]);
            };
            let parsed =
                vmess_parse_instruction(&instruction).unwrap();
            assert_eq!(parsed.command, expected_cmd);
            assert_eq!(parsed.host, expected_host);
            assert_eq!(parsed.port, expected_port);
            assert_eq!(
                parsed.security_byte,
                security.wire_byte()
            );
            let leftover = buf[consumed..].to_vec();
            let mut recv_state = VmessRecvState::new(
                security,
                parsed.body_key,
                parsed.body_iv,
                parsed.body_key,
                parsed.body_iv,
                parsed.response_auth,
                false,
            );
            recv_state.header_stripped = true;
            recv_state.feed(&leftover).unwrap();
            let (resp_key, resp_iv) = if legacy {
                crate::proto_ext::vmess_legacy_response_key_iv(
                    &parsed.body_key,
                    &parsed.body_iv,
                )
            } else {
                vmess_response_key_iv(
                    &parsed.body_key,
                    &parsed.body_iv,
                )
            };
            let mut send_state = VmessSendState::new(
                security,
                &resp_key,
                resp_iv,
            );
            let response_content =
                [parsed.response_auth, 0, 0, 0];
            let response_header = if legacy {
                crate::proto_ext::vmess_legacy_seal_response_header(
                    &parsed.body_key,
                    &parsed.body_iv,
                    &response_content,
                )
                .unwrap()
            } else {
                vmess_seal_response_header(
                    &resp_key,
                    &resp_iv,
                    &response_content,
                )
                .unwrap()
            };
            tcp.write_all(&response_header).await.unwrap();
            loop {
                if let Some(plain) =
                    recv_state.queue.pop_front()
                {
                    let wire =
                        send_state.encode_chunk(&plain).unwrap();
                    tcp.write_all(&wire).await.unwrap();
                    continue;
                }
                if recv_state.terminated {
                    break;
                }
                let n = tcp.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                recv_state.feed(&chunk[..n]).unwrap();
            }
        });
        port
    }

    #[tokio::test]
    async fn vmess_aead_tcp_loopback_all_securities() {
        for (security, name) in [
            (VmessSecurity::Aes128Gcm, "aes-128-gcm"),
            (VmessSecurity::Chacha20Poly1305, "chacha20-poly1305"),
            (VmessSecurity::None, "none"),
        ] {
            let port = spawn_vmess_echo(
                security,
                false,
                0,
                0x01,
                "example.com",
                443,
            )
            .await;
            let tv = TrojanVmessConfig {
                vmess_security: name.into(),
                ..Default::default()
            };
            let mut stream = tokio::time::timeout(
                Duration::from_secs(5),
                vmess_connect_stream(
                    &vmess_cfg(port),
                    &tv,
                    "example.com",
                    443,
                ),
            )
            .await
            .unwrap()
            .unwrap();
            stream.write_all(b"ping").await.unwrap();
            let mut buf = [0u8; 4];
            tokio::time::timeout(
                Duration::from_secs(5),
                stream.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf, b"ping", "security={name}");
            stream.write_all(b"second").await.unwrap();
            let mut buf = [0u8; 6];
            tokio::time::timeout(
                Duration::from_secs(5),
                stream.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf, b"second", "security={name}");
            stream.shutdown().await.unwrap();
        }
    }

    #[tokio::test]
    async fn vmess_legacy_alter_id_loopback() {
        let port = spawn_vmess_echo(
            VmessSecurity::Aes128Gcm,
            true,
            4,
            0x01,
            "example.com",
            443,
        )
        .await;
        let tv = TrojanVmessConfig {
            alter_id: 4,
            ..Default::default()
        };
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            vmess_connect_stream(
                &vmess_cfg(port),
                &tv,
                "example.com",
                443,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"legacy").await.unwrap();
        let mut buf = [0u8; 6];
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, b"legacy");
    }

    #[tokio::test]
    async fn vmess_udp_loopback() {
        let port = spawn_vmess_echo(
            VmessSecurity::Aes128Gcm,
            false,
            0,
            0x02,
            "8.8.8.8",
            53,
        )
        .await;
        let udp = vmess_open_udp(
            &vmess_cfg(port),
            &TrojanVmessConfig::default(),
        )
        .await
        .unwrap();
        assert!(tokio::time::timeout(
            Duration::from_millis(50),
            udp.recv()
        )
        .await
        .is_err());
        assert!(udp.send_to("8.8.8.8", 53, b"").await.is_err());
        udp.send_to("8.8.8.8", 53, b"query").await.unwrap();
        let (host, dst_port, payload) = tokio::time::timeout(
            Duration::from_secs(5),
            udp.recv(),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(
            (host.as_str(), dst_port, payload.as_slice()),
            ("8.8.8.8", 53, b"query".as_slice())
        );
        // 目标固定：改发其他目标明确报错。
        assert!(udp
            .send_to("1.1.1.1", 53, b"query")
            .await
            .is_err());
        udp.close().await;
    }

    /// VMess over WS 回环：复用 WS 帧层，假服务器解帧后
    /// 按 VMess 线格式处理（与 spawn_vmess_echo 同逻辑的
    /// WS 版从简：只验请求头可解 + echo 一块）。
    #[tokio::test]
    async fn vmess_ws_loopback_echo() {
        let listener =
            tokio::net::TcpListener::bind("127.0.0.1:0")
                .await
                .unwrap();
        let port = listener.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut tcp, _) = listener.accept().await.unwrap();
            // 读 WS 握手请求头。
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            let head_end = loop {
                let n = tcp.read(&mut chunk).await.unwrap();
                assert!(n > 0);
                buf.extend_from_slice(&chunk[..n]);
                if let Some(pos) = buf
                    .windows(4)
                    .position(|w| w == b"\r\n\r\n")
                {
                    break pos + 4;
                }
            };
            let head =
                String::from_utf8_lossy(&buf[..head_end])
                    .into_owned();
            let key = head
                .lines()
                .find_map(|line| {
                    line.split_once(':').and_then(|(k, v)| {
                        if k.eq_ignore_ascii_case(
                            "sec-websocket-key",
                        ) {
                            Some(v.trim().to_string())
                        } else {
                            None
                        }
                    })
                })
                .unwrap();
            let digest = ring::digest::digest(
                &ring::digest::SHA1_FOR_LEGACY_USE_ONLY,
                format!(
                    "{key}258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
                )
                .as_bytes(),
            );
            let accept =
                crate::snell::base64_encode(digest.as_ref());
            tcp.write_all(
                format!(
                    "HTTP/1.1 101 Switching Protocols\r\n\
                     Upgrade: websocket\r\n\
                     Connection: Upgrade\r\n\
                     Sec-WebSocket-Accept: {accept}\r\n\r\n"
                )
                .as_bytes(),
            )
            .await
            .unwrap();
            // 帧载荷拼回 VMess 字节流。
            let mut wire = buf[head_end..].to_vec();
            let mut stream_bytes: Vec<u8> = Vec::new();
            let uuid =
                crate::config::parse_uuid(TEST_UUID).unwrap();
            let cmd_key =
                crate::proto_ext::vmess_cmd_key(&uuid);
            let (parsed, mut recv_state, mut send_state) = loop {
                if let Some((_, opcode, payload, consumed)) =
                    ws_try_parse_frame(&wire).unwrap()
                {
                    wire.drain(..consumed);
                    assert_eq!(opcode, 0x2);
                    stream_bytes.extend_from_slice(&payload);
                } else {
                    let n = tcp.read(&mut chunk).await.unwrap();
                    assert!(n > 0);
                    wire.extend_from_slice(&chunk[..n]);
                    continue;
                }
                if let Some((instruction, consumed)) =
                    vmess_open_request_header(
                        &cmd_key,
                        &stream_bytes,
                    )
                    .unwrap()
                {
                    let parsed =
                        vmess_parse_instruction(&instruction)
                            .unwrap();
                    assert_eq!(parsed.host, "example.com");
                    let leftover =
                        stream_bytes[consumed..].to_vec();
                    let mut recv_state = VmessRecvState::new(
                        VmessSecurity::Aes128Gcm,
                        parsed.body_key,
                        parsed.body_iv,
                        parsed.body_key,
                        parsed.body_iv,
                        parsed.response_auth,
                        false,
                    );
                    recv_state.header_stripped = true;
                    recv_state.feed(&leftover).unwrap();
                    let (resp_key, resp_iv) =
                        vmess_response_key_iv(
                            &parsed.body_key,
                            &parsed.body_iv,
                        );
                    let send_state = VmessSendState::new(
                        VmessSecurity::Aes128Gcm,
                        &resp_key,
                        resp_iv,
                    );
                    break (parsed, recv_state, send_state);
                }
            };
            let (resp_key, resp_iv) = vmess_response_key_iv(
                &parsed.body_key,
                &parsed.body_iv,
            );
            let response_header = vmess_seal_response_header(
                &resp_key,
                &resp_iv,
                &[parsed.response_auth, 0, 0, 0],
            )
            .unwrap();
            // 服务端 WS 帧无掩码手拼。
            let send_ws = |payload: &[u8]| -> Vec<u8> {
                let mut frame = vec![0x82];
                if payload.len() < 126 {
                    frame.push(payload.len() as u8);
                } else {
                    frame.push(126);
                    frame.extend_from_slice(
                        &(payload.len() as u16).to_be_bytes(),
                    );
                }
                frame.extend_from_slice(payload);
                frame
            };
            tcp.write_all(&send_ws(&response_header))
                .await
                .unwrap();
            loop {
                if let Some(plain) =
                    recv_state.queue.pop_front()
                {
                    let wire_chunk =
                        send_state.encode_chunk(&plain).unwrap();
                    tcp.write_all(&send_ws(&wire_chunk))
                        .await
                        .unwrap();
                    continue;
                }
                if recv_state.terminated {
                    break;
                }
                if let Some((_, opcode, payload, consumed)) =
                    ws_try_parse_frame(&wire).unwrap()
                {
                    wire.drain(..consumed);
                    if opcode == 0x8 {
                        break;
                    }
                    assert_eq!(opcode, 0x2);
                    recv_state.feed(&payload).unwrap();
                    continue;
                }
                let n = tcp.read(&mut chunk).await.unwrap();
                if n == 0 {
                    break;
                }
                wire.extend_from_slice(&chunk[..n]);
            }
        });
        let tv = TrojanVmessConfig {
            transport: "ws".into(),
            ws_path: "/vmess".into(),
            ..Default::default()
        };
        let mut stream = tokio::time::timeout(
            Duration::from_secs(5),
            vmess_connect_stream(
                &vmess_cfg(port),
                &tv,
                "example.com",
                443,
            ),
        )
        .await
        .unwrap()
        .unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        tokio::time::timeout(
            Duration::from_secs(5),
            stream.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, b"ping");
    }
}

// MARK: - VLESS 普通 TLS/WS/gRPC（Chromium/none 指纹路由）

/// 响应头剥离后剩余初始字节的前缀流。
struct PrefixedStream {
    prefix: std::collections::VecDeque<u8>,
    inner: BoxStream,
}

impl tokio::io::AsyncRead for PrefixedStream {
    fn poll_read(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &mut tokio::io::ReadBuf<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        if !self.prefix.is_empty() {
            let take = self.prefix.len().min(buf.remaining());
            let chunk: Vec<u8> = self.prefix.drain(..take).collect();
            buf.put_slice(&chunk);
            return std::task::Poll::Ready(Ok(()));
        }
        self.inner.as_mut().poll_read(cx, buf)
    }
}

impl tokio::io::AsyncWrite for PrefixedStream {
    fn poll_write(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
        buf: &[u8],
    ) -> std::task::Poll<std::io::Result<usize>> {
        self.inner.as_mut().poll_write(cx, buf)
    }
    fn poll_flush(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_flush(cx)
    }
    fn poll_shutdown(
        mut self: std::pin::Pin<&mut Self>,
        cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        self.inner.as_mut().poll_shutdown(cx)
    }
}

/// VLESS（非 REALITY）建连：TCP/WS/gRPC 传输 + 可选 TLS
/// （security=tls）。指纹/ALPN/SNI=off/预期证书名经
/// connect_transport 的统一 TLS 选项。Vision flow 在此
/// 路径未实现（config 校验已拦截）。
pub async fn connect_vless_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<BoxStream, String> {
    connect_vless_cmd(cfg, target_host, target_port, 1).await
}

async fn connect_vless_cmd(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
    cmd: u8,
) -> Result<BoxStream, String> {
    let uuid = crate::config::parse_uuid(&cfg.uuid)
        .ok_or("vless 节点缺少有效 uuid")?;
    let tv = TrojanVmessConfig {
        transport: cfg.transport.clone(),
        ws_path: cfg.ws_path.clone(),
        ws_host: cfg.ws_host.clone(),
        grpc_service_name: cfg.grpc_service_name.clone(),
        security: cfg.security.clone(),
        ..Default::default()
    };
    let mut stream = connect_transport(cfg, &tv, false, "vless").await?;
    // VLESS 请求头：version + uuid + addonLen(0) + cmd(1)
    // + port + ATYP（1=v4/2=域名/3=v6）。
    let mut header = vec![0u8];
    header.extend_from_slice(&uuid);
    header.push(0);
    header.push(cmd);
    let target = vmess_target(target_host, target_port)?;
    header.extend_from_slice(&target);
    tokio::time::timeout(IO_TIMEOUT, stream.write_all(&header))
        .await
        .map_err(|_| "vless 发送请求头超时".to_string())?
        .map_err(|e| format!("vless 发送请求头失败：{e}"))?;
    // 剥离响应头 version + addonLen + addon。
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if buf.len() >= 2 {
            let addon_len = buf[1] as usize;
            if buf.len() >= 2 + addon_len {
                if buf[0] != 0 {
                    return Err(format!(
                        "VLESS 响应 version 不符：{}",
                        buf[0]
                    ));
                }
                let rest = buf.split_off(2 + addon_len);
                return Ok(Box::pin(PrefixedStream {
                    prefix: rest.into(),
                    inner: stream,
                }));
            }
        }
        let n = tokio::time::timeout(
            IO_TIMEOUT,
            stream.read(&mut chunk),
        )
        .await
        .map_err(|_| "vless 读取响应头超时".to_string())?
        .map_err(|e| format!("vless 读取响应头失败：{e}"))?;
        if n == 0 {
            return Err("vless 服务端在响应头前关闭连接".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}


/// plain VLESS UDP 会话（cmd=2，长度前缀数据报）。
/// 目标在请求头固定，send_to 目标须与会话目标一致
/// （泵模型每会话单目标）。
pub struct VlessUdp {
    target_host: String,
    target_port: u16,
    write: tokio::sync::Mutex<WriteHalf<BoxStream>>,
    read: tokio::sync::Mutex<VlessUdpRead>,
}

struct VlessUdpRead {
    reader: ReadHalf<BoxStream>,
    buf: Vec<u8>,
}

pub async fn vless_open_udp(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<VlessUdp, String> {
    if !cfg.flow.trim().is_empty() {
        return Err(
            "plain VLESS UDP 不支持 flow（Vision 需 REALITY）"
                .into(),
        );
    }
    let stream =
        connect_vless_cmd(cfg, target_host, target_port, 2).await?;
    let (reader, writer) = tokio::io::split(stream);
    Ok(VlessUdp {
        target_host: target_host.to_string(),
        target_port,
        write: tokio::sync::Mutex::new(writer),
        read: tokio::sync::Mutex::new(VlessUdpRead {
            reader,
            buf: Vec::new(),
        }),
    })
}

impl VlessUdp {
    pub async fn send_to(
        &self,
        host: &str,
        port: u16,
        data: &[u8],
    ) -> Result<(), String> {
        if host != self.target_host || port != self.target_port {
            return Err(
                "vless UDP 会话目标已固定，不支持多目标".into(),
            );
        }
        if data.len() > 0xFFFF {
            return Err("vless UDP 数据报过长".into());
        }
        let mut frame =
            Vec::with_capacity(2 + data.len());
        frame.extend_from_slice(
            &(data.len() as u16).to_be_bytes(),
        );
        frame.extend_from_slice(data);
        let mut write = self.write.lock().await;
        write
            .write_all(&frame)
            .await
            .map_err(|e| format!("vless UDP 发送失败：{e}"))
    }

    pub async fn recv(
        &self,
    ) -> Result<(String, u16, Vec<u8>), String> {
        let mut read = self.read.lock().await;
        loop {
            if read.buf.len() >= 2 {
                let len = u16::from_be_bytes([
                    read.buf[0],
                    read.buf[1],
                ]) as usize;
                if read.buf.len() >= 2 + len {
                    let payload =
                        read.buf[2..2 + len].to_vec();
                    read.buf.drain(..2 + len);
                    return Ok((
                        self.target_host.clone(),
                        self.target_port,
                        payload,
                    ));
                }
            }
            let mut chunk = [0u8; 8192];
            let n = read
                .reader
                .read(&mut chunk)
                .await
                .map_err(|e| {
                    format!("vless UDP 读取失败：{e}")
                })?;
            if n == 0 {
                return Err("vless UDP 流被服务端关闭".into());
            }
            read.buf.extend_from_slice(&chunk[..n]);
            if read.buf.len() > 0xFFFF + 2 {
                return Err("vless UDP 帧过长".into());
            }
        }
    }
}
