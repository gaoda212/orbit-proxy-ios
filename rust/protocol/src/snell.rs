//! Snell v4/v5 客户端（clean-room 互操作实现）与 v6 现状说明。
//!
//! 依据（公开资料，未复制 Surge 专有代码、未复制社区实现代码）：
//! - Surge 公开手册 Snell 页：配置行 `snell,host,port,psk=,
//!   version=`、reuse、obfs（v4/v5 仅 http）、obfs-host、
//!   obfs-uri、udp-port、v6 mode 与「v6 无 QUIC Proxy Mode」。
//! - 社区公开协议分析（OpenSnell protocol reference、mihomo
//!   transport/snell 的公开 API 文档）：v4/v5 同线格式——每方向
//!   16B 明文 salt，key = Argon2id(psk_utf8, salt, t=3, m=8KiB,
//!   p=1, out=32)[:16]，AES-128-GCM，nonce 为 12B 小端计数器
//!   逐次 seal 递增；帧 = seal(7B 头 [0x04,0,0,padLen_be,
//!   payloadLen_be]) || padding || seal(payload)，padding 偶数
//!   下标字节与 payload 密文同下标字节互换（swap）；请求头
//!   [0x01, cmd, clientID_len, clientID, hostlen, host, port_be]，
//!   cmd: ping=0 / connect=1 / connect-v2(reuse)=5 / udp=6；
//!   响应首字节 tunnel=0 / pong=1 / error=2（后跟 1B 长度 +
//!   消息）；UDP-over-TCP 数据报请求 [0x01, hostlen, host,
//!   port_be, datalen_be, data]，响应 [hostlen, host, port_be,
//!   datalen_be, data]（无 cmd 字节）。
//! - 首帧 padding 取 0x100..0x1FF 随机长度（公开分析所述
//!   首包整形范围）；后续帧小随机 padding。动态记录大小是
//!   发送方策略而非线格式要求，本实现以 16KiB 上限分帧。
//!
//! 未与真实 snell-server 互通实测（无服务端/真机环境）；
//! 回环假服务器按上述公开线格式脚本化验证。
//!
//! Snell v6：公开资料可确认——内层请求/响应与密码学不变
//! （Argon2id 同参数、AES-128-GCM、7B 内层头、地址编码）、
//! 无 obfs、mode=default/unshaped/unsafe-raw、PSK 长度受限、
//! 无 QUIC Proxy Mode。未确认——default 模式 PSK 派生整形
//! （salt 打散置换/掩码、header AAD 长度序列、padding 目标
//! 与 swap 模式的精确派生算法）无公开可复现规范；unshaped /
//! unsafe-raw 的确切外层帧布局同样无公开规范。因此 v6
//! 连接一律明确报错（实验性/未确认），不以 v5 线格式冒充
//! v6 兼容。配置面（version=6/mode/obfs 校验）已实现，待
//! 公开规范或可验证向量出现后补外层。

use std::sync::Arc;

use aes_gcm::aead::{Aead, KeyInit, Payload};
use aes_gcm::{Aes128Gcm, Key, Nonce};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio::sync::mpsc;

use crate::config::NodeConfig;
use crate::quic_client::{Event, EventSink, StreamCmd};

pub const CMD_PING: u8 = 0;
pub const CMD_CONNECT: u8 = 1;
pub const CMD_CONNECT_V2: u8 = 5;
pub const CMD_UDP: u8 = 6;
pub const CMD_UDP_FORWARD: u8 = 1;
pub const REPLY_TUNNEL: u8 = 0;
pub const REPLY_PONG: u8 = 1;
pub const REPLY_ERROR: u8 = 2;

/// 单帧 payload 上限（公开分析的 payloadSizeMask 0x3FFF）。
pub const MAX_PAYLOAD: usize = 0x3FFF;
const SALT_LEN: usize = 16;
const TAG_LEN: usize = 16;
const HEADER_LEN: usize = 7;

/// Argon2id(psk, salt, t=3, m=8KiB, p=1)[:16]。
pub fn derive_key(psk: &[u8], salt: &[u8]) -> Result<[u8; 16], String> {
    let params = argon2::Params::new(8, 3, 1, Some(32))
        .map_err(|e| format!("argon2 参数无效：{e}"))?;
    let argon = argon2::Argon2::new(
        argon2::Algorithm::Argon2id,
        argon2::Version::V0x13,
        params,
    );
    let mut out = [0u8; 32];
    argon
        .hash_password_into(psk, salt, &mut out)
        .map_err(|e| format!("argon2 派生失败：{e}"))?;
    let mut key = [0u8; 16];
    key.copy_from_slice(&out[..16]);
    Ok(key)
}

fn nonce_bytes(counter: u64) -> [u8; 12] {
    let mut n = [0u8; 12];
    n[..8].copy_from_slice(&counter.to_le_bytes());
    n
}

/// padding 偶数下标与密文同下标互换（自逆）。
fn swap_padding(padding: &mut [u8], cipher: &mut [u8]) {
    let mut i = 0;
    while i < padding.len() {
        if i < cipher.len() {
            std::mem::swap(&mut padding[i], &mut cipher[i]);
        }
        i += 2;
    }
}

/// 一方向的帧编码器：首帧带 salt。
pub struct FrameEncoder {
    cipher: Aes128Gcm,
    salt: [u8; SALT_LEN],
    counter: u64,
    first: bool,
}

impl FrameEncoder {
    pub fn new(psk: &[u8]) -> Result<Self, String> {
        let salt_vec = crate::random_bytes(SALT_LEN);
        let mut salt = [0u8; SALT_LEN];
        salt.copy_from_slice(&salt_vec);
        Self::with_salt(psk, salt)
    }

    pub fn with_salt(psk: &[u8], salt: [u8; SALT_LEN]) -> Result<Self, String> {
        let key = derive_key(psk, &salt)?;
        Ok(Self {
            cipher: Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&key)),
            salt,
            counter: 0,
            first: true,
        })
    }

    fn seal(&mut self, plaintext: &[u8]) -> Vec<u8> {
        let nonce = nonce_bytes(self.counter);
        self.counter += 1;
        self.cipher
            .encrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: plaintext, aad: &[] },
            )
            .expect("AES-GCM seal")
    }

    /// 编码一个 payload（可为空 = 半关闭零帧；超上限自动分帧）。
    pub fn encode(&mut self, payload: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if self.first {
            out.extend_from_slice(&self.salt);
        }
        if payload.is_empty() {
            out.extend_from_slice(&self.encode_frame(&[]));
            self.first = false;
            return out;
        }
        for chunk in payload.chunks(MAX_PAYLOAD) {
            out.extend_from_slice(&self.encode_frame(chunk));
            self.first = false;
        }
        out
    }

    fn encode_frame(&mut self, payload: &[u8]) -> Vec<u8> {
        let pad_len = if self.first {
            0x100 + (crate::random_u32() % 0x100) as usize
        } else {
            (crate::random_u32() % 64) as usize
        };
        self.encode_frame_with_padding(payload, pad_len)
    }

    /// 固定 padding 长度编码（测试向量用）。
    pub fn encode_frame_with_padding(
        &mut self,
        payload: &[u8],
        pad_len: usize,
    ) -> Vec<u8> {
        let mut header = [0u8; HEADER_LEN];
        header[0] = 0x04;
        header[3..5].copy_from_slice(&(pad_len as u16).to_be_bytes());
        header[5..7].copy_from_slice(&(payload.len() as u16).to_be_bytes());
        let sealed_header = self.seal(&header);
        let mut sealed_payload = self.seal(payload);
        let mut padding = crate::random_bytes(pad_len);
        swap_padding(&mut padding, &mut sealed_payload);
        let mut out = Vec::with_capacity(
            sealed_header.len() + pad_len + sealed_payload.len(),
        );
        out.extend_from_slice(&sealed_header);
        out.extend_from_slice(&padding);
        out.extend_from_slice(&sealed_payload);
        out
    }
}

/// 一方向的帧解码器：喂任意分片，产出明文 payload 列表。
/// 空 payload 帧以空 Vec 产出（半关闭信号），调用方据此 EOF。
pub struct FrameDecoder {
    psk: Vec<u8>,
    cipher: Option<Aes128Gcm>,
    counter: u64,
    buf: Vec<u8>,
    /// 已解密的帧头 (pad_len, payload_len)，等待帧体到齐。
    pending: Option<(usize, usize)>,
}

impl FrameDecoder {
    pub fn new(psk: &[u8]) -> Self {
        Self {
            psk: psk.to_vec(),
            cipher: None,
            counter: 0,
            buf: Vec::new(),
            pending: None,
        }
    }

    fn open(&mut self, sealed: &[u8]) -> Result<Vec<u8>, String> {
        let nonce = nonce_bytes(self.counter);
        self.counter += 1;
        self.cipher
            .as_ref()
            .expect("cipher set")
            .decrypt(
                Nonce::from_slice(&nonce),
                Payload { msg: sealed, aad: &[] },
            )
            .map_err(|_| "snell AEAD 解密失败（psk 不符或线格式不符）".to_string())
    }

    pub fn feed(&mut self, data: &[u8]) -> Result<Vec<Vec<u8>>, String> {
        self.buf.extend_from_slice(data);
        let mut out = Vec::new();
        loop {
            if self.cipher.is_none() {
                if self.buf.len() < SALT_LEN {
                    break;
                }
                let salt: Vec<u8> = self.buf.drain(..SALT_LEN).collect();
                let key = derive_key(&self.psk, &salt)?;
                self.cipher =
                    Some(Aes128Gcm::new(Key::<Aes128Gcm>::from_slice(&key)));
                continue;
            }
            if self.pending.is_none() {
                let need = HEADER_LEN + TAG_LEN;
                if self.buf.len() < need {
                    break;
                }
                let sealed: Vec<u8> = self.buf.drain(..need).collect();
                let header = self.open(&sealed)?;
                if header.len() != HEADER_LEN || header[0] != 0x04 {
                    return Err(format!(
                        "snell 帧头不符：{:02x?}",
                        &header[..header.len().min(7)]
                    ));
                }
                let pad_len =
                    u16::from_be_bytes([header[3], header[4]]) as usize;
                let payload_len =
                    u16::from_be_bytes([header[5], header[6]]) as usize;
                if payload_len > MAX_PAYLOAD {
                    return Err(format!(
                        "snell payload 过大：{payload_len} > {MAX_PAYLOAD}"
                    ));
                }
                self.pending = Some((pad_len, payload_len));
                continue;
            }
            let (pad_len, payload_len) = self.pending.unwrap();
            let need = pad_len + payload_len + TAG_LEN;
            if self.buf.len() < need {
                break;
            }
            let mut body: Vec<u8> = self.buf.drain(..need).collect();
            let mut sealed_payload = body.split_off(pad_len);
            let mut padding = body;
            swap_padding(&mut padding, &mut sealed_payload);
            let payload = self.open(&sealed_payload)?;
            self.pending = None;
            out.push(payload);
        }
        Ok(out)
    }
}

/// 请求头：[0x01, cmd, clientID_len=0, (hostlen, host, port_be)?]
pub fn request_header(
    cmd: u8,
    host: Option<(&str, u16)>,
) -> Result<Vec<u8>, String> {
    let mut out = vec![0x01, cmd, 0];
    if let Some((host, port)) = host {
        let hb = host.as_bytes();
        if hb.is_empty() || hb.len() > 255 {
            return Err(format!("snell 目标主机名长度无效：{}", hb.len()));
        }
        out.push(hb.len() as u8);
        out.extend_from_slice(hb);
        out.extend_from_slice(&port.to_be_bytes());
    }
    Ok(out)
}

/// UDP 数据报请求帧明文。
pub fn udp_request(host: &str, port: u16, payload: &[u8]) -> Result<Vec<u8>, String> {
    let hb = host.as_bytes();
    if hb.is_empty() || hb.len() > 255 {
        return Err("snell UDP 目标主机名长度无效".into());
    }
    if payload.len() > u16::MAX as usize {
        return Err("snell UDP 数据报过大".into());
    }
    let mut out = Vec::with_capacity(1 + 1 + hb.len() + 2 + 2 + payload.len());
    out.push(CMD_UDP_FORWARD);
    out.push(hb.len() as u8);
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    Ok(out)
}

/// UDP 数据报响应帧明文（假服务器/测试用；客户端只解码）。
pub fn udp_response(host: &str, port: u16, payload: &[u8]) -> Vec<u8> {
    let hb = host.as_bytes();
    let mut out = Vec::with_capacity(1 + hb.len() + 2 + 2 + payload.len());
    out.push(hb.len() as u8);
    out.extend_from_slice(hb);
    out.extend_from_slice(&port.to_be_bytes());
    out.extend_from_slice(&(payload.len() as u16).to_be_bytes());
    out.extend_from_slice(payload);
    out
}

/// 从明文缓冲解析一个 UDP 响应数据报；不完整返回 Ok(None)。
/// 返回 (host, port, payload, 消耗字节数)。
pub fn parse_udp_response(
    buf: &[u8],
) -> Result<Option<(String, u16, Vec<u8>, usize)>, String> {
    if buf.is_empty() {
        return Ok(None);
    }
    let host_len = buf[0] as usize;
    if host_len == 0 {
        return Err("snell UDP 响应 hostlen=0".into());
    }
    let header_len = 1 + host_len + 2 + 2;
    if buf.len() < header_len {
        return Ok(None);
    }
    let host = String::from_utf8_lossy(&buf[1..1 + host_len]).into_owned();
    let port = u16::from_be_bytes([buf[1 + host_len], buf[2 + host_len]]);
    let data_len =
        u16::from_be_bytes([buf[3 + host_len], buf[4 + host_len]]) as usize;
    if buf.len() < header_len + data_len {
        return Ok(None);
    }
    let payload = buf[header_len..header_len + data_len].to_vec();
    Ok(Some((host, port, payload, header_len + data_len)))
}

fn v6_unconfirmed_error(cfg: &NodeConfig) -> String {
    let mode = if cfg.mode.is_empty() {
        "default"
    } else {
        cfg.mode.as_str()
    };
    format!(
        "snell v6（mode={mode}）实验性未实现：内层密码学/帧头已确认与 v5 相同，\
         但 PSK 派生整形外层（salt 打散、header AAD、padding/swap 派生）\
         无公开可复现规范，未确认前不冒充兼容；请改用 version=5 服务端，\
         或等待公开规范/可验证向量"
    )
}

fn ensure_connectable(cfg: &NodeConfig) -> Result<(), String> {
    if cfg.snell_version == 6 {
        return Err(v6_unconfirmed_error(cfg));
    }
    Ok(())
}

/// obfs=http 首包头（simple-obfs 公开行为，与 ss obfs 同形态）。
fn obfs_http_header(cfg: &NodeConfig, first_len: usize) -> Vec<u8> {
    let host = if cfg.obfs_host.is_empty() {
        "cloudfront.net".to_string()
    } else {
        cfg.obfs_host.clone()
    };
    let uri = if cfg.obfs_uri.is_empty() {
        "/".to_string()
    } else {
        cfg.obfs_uri.clone()
    };
    // Sec-WebSocket-Key：16 随机字节 base64（自备编码，避免新依赖）。
    let key = base64_encode(&crate::random_bytes(16));
    format!(
        "GET {uri} HTTP/1.1\r\nHost: {host}:{}\r\nUser-Agent: Mozilla/5.0\r\n\
         Upgrade: websocket\r\nConnection: Upgrade\r\n\
         Sec-WebSocket-Key: {key}\r\nSec-WebSocket-Version: 13\r\n\
         Content-Length: {first_len}\r\n\r\n",
        cfg.port
    )
    .into_bytes()
}

pub fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8] =
        b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::new();
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn base64_decode(raw: &str) -> Option<Vec<u8>> {
    let mut vals: Vec<u8> = Vec::new();
    for c in raw.trim().chars() {
        let v = match c {
            'A'..='Z' => c as u8 - b'A',
            'a'..='z' => c as u8 - b'a' + 26,
            '0'..='9' => c as u8 - b'0' + 52,
            '+' | '-' => 62,
            '/' | '_' => 63,
            '=' => break,
            c if c.is_whitespace() => continue,
            _ => return None,
        };
        vals.push(v);
    }
    let mut out = Vec::new();
    for chunk in vals.chunks(4) {
        if chunk.len() < 2 {
            return None;
        }
        let mut n: u32 = 0;
        for i in 0..4 {
            n = (n << 6) | (*chunk.get(i).unwrap_or(&0) as u32);
        }
        out.push((n >> 16) as u8);
        if chunk.len() > 2 {
            out.push((n >> 8) as u8);
        }
        if chunk.len() > 3 {
            out.push(n as u8);
        }
    }
    Some(out)
}

/// 已建立的 snell TCP 流（obfs 头已处理、请求头已发）。
struct SnellStream {
    read_half: tokio::net::tcp::OwnedReadHalf,
    write_half: tokio::net::tcp::OwnedWriteHalf,
    encoder: FrameEncoder,
    decoder: FrameDecoder,
    /// obfs=http 时等待剥离响应头。
    obfs_pending: bool,
    obfs_buf: Vec<u8>,
}

async fn dial(cfg: &NodeConfig, port: u16) -> Result<TcpStream, String> {
    let addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((cfg.host.as_str(), port))
            .await
            .map_err(|e| format!("解析 {} 失败：{e}", cfg.host))?
            .collect();
    let mut last_err = String::new();
    for addr in addrs {
        match tokio::time::timeout(
            crate::quic_client::CONNECT_TIMEOUT,
            TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = format!("snell 连接 {} 失败：{e}", addr),
            Err(_) => last_err = format!("snell 连接 {} 超时", addr),
        }
    }
    Err(if last_err.is_empty() {
        format!("解析 {} 无结果", cfg.host)
    } else {
        last_err
    })
}

async fn open_stream(
    cfg: &NodeConfig,
    port: u16,
    first_plaintext: &[u8],
) -> Result<SnellStream, String> {
    ensure_connectable(cfg)?;
    let stream = dial(cfg, port).await?;
    let (read_half, mut write_half) = stream.into_split();
    let mut encoder = FrameEncoder::new(cfg.psk.as_bytes())?;
    let first = encoder.encode(first_plaintext);
    let obfs = cfg.obfs.eq_ignore_ascii_case("http");
    let mut wire = Vec::new();
    if obfs {
        wire.extend_from_slice(&obfs_http_header(cfg, first.len()));
    }
    wire.extend_from_slice(&first);
    write_half
        .write_all(&wire)
        .await
        .map_err(|e| format!("snell 发送请求头失败：{e}"))?;
    Ok(SnellStream {
        read_half,
        write_half,
        encoder,
        decoder: FrameDecoder::new(cfg.psk.as_bytes()),
        obfs_pending: obfs,
        obfs_buf: Vec::new(),
    })
}

impl SnellStream {
    /// 读一块明文 payload 列表；Ok(None)=对端关闭。
    async fn read_payloads(&mut self) -> Result<Option<Vec<Vec<u8>>>, String> {
        let mut buf = [0u8; 32 * 1024];
        loop {
            let n = self
                .read_half
                .read(&mut buf)
                .await
                .map_err(|e| format!("snell 读取失败：{e}"))?;
            if n == 0 {
                return Ok(None);
            }
            let mut data = &buf[..n];
            if self.obfs_pending {
                self.obfs_buf.extend_from_slice(data);
                let Some(pos) = find_subslice(&self.obfs_buf, b"\r\n\r\n")
                else {
                    if self.obfs_buf.len() > 64 * 1024 {
                        return Err("snell obfs http 响应头过大".into());
                    }
                    continue;
                };
                let head = String::from_utf8_lossy(&self.obfs_buf[..pos])
                    .into_owned();
                if !head.starts_with("HTTP/") {
                    return Err(format!(
                        "snell obfs http 响应头不符：{}",
                        &head[..head.len().min(40)]
                    ));
                }
                let rest = self.obfs_buf.split_off(pos + 4);
                self.obfs_buf.clear();
                self.obfs_pending = false;
                if rest.is_empty() {
                    continue;
                }
                let payloads = self.decoder.feed(&rest)?;
                if !payloads.is_empty() {
                    return Ok(Some(payloads));
                }
                continue;
            }
            let payloads = self.decoder.feed(data)?;
            if !payloads.is_empty() {
                return Ok(Some(payloads));
            }
            data = &[];
            let _ = data;
        }
    }

    async fn write_payload(&mut self, payload: &[u8]) -> Result<(), String> {
        let wire = self.encoder.encode(payload);
        self.write_half
            .write_all(&wire)
            .await
            .map_err(|e| format!("snell 发送失败：{e}"))
    }
}

fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// reuse 连接池：connect-v2 干净关闭（双向零帧）后流回池，
/// 下次同节点连接直接在池内流上发新请求头（60s 空闲过期，
/// 每节点上限 8 条）。QUIC Proxy Mode 仍未实现（规范未公开
/// 可复现细节），QUIC 流量走 UDP-over-TCP。
fn reuse_pool() -> &'static std::sync::Mutex<
    std::collections::HashMap<String, Vec<(SnellStream, std::time::Instant)>>,
> {
    static POOL: std::sync::OnceLock<std::sync::Mutex<
        std::collections::HashMap<
            String, Vec<(SnellStream, std::time::Instant)>>,
    >> = std::sync::OnceLock::new();
    POOL.get_or_init(|| std::sync::Mutex::new(Default::default()))
}

fn pool_key(cfg: &NodeConfig) -> String {
    format!("{}:{}:{}", cfg.host, cfg.port, cfg.psk.len())
}

fn pool_take(cfg: &NodeConfig) -> Option<SnellStream> {
    let mut pool = reuse_pool().lock().ok()?;
    let entries = pool.get_mut(&pool_key(cfg))?;
    while let Some((stream, at)) = entries.pop() {
        if at.elapsed() < std::time::Duration::from_secs(60) {
            return Some(stream);
        }
    }
    None
}

fn pool_put(cfg: &NodeConfig, stream: SnellStream) {
    if let Ok(mut pool) = reuse_pool().lock() {
        let entries = pool.entry(pool_key(cfg)).or_default();
        if entries.len() < 8 {
            entries.push((stream, std::time::Instant::now()));
        }
    }
}

/// TCP 连接任务：请求头 -> 等 tunnel 回复 -> 双向转发。
/// reuse=true 用 connect-v2 命令、半关闭发零帧并入连接池。
pub async fn run_tcp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    let result = async {
        let cmd = if cfg.reuse { CMD_CONNECT_V2 } else { CMD_CONNECT };
        let header = request_header(cmd, Some((&target_host, target_port)))?;
        let mut stream = if cfg.reuse {
            match pool_take(&cfg) {
                Some(mut pooled) => {
                    match pooled.write_payload(&header).await {
                        Ok(()) => pooled,
                        Err(_) => open_stream(&cfg, cfg.port, &header).await?,
                    }
                }
                None => open_stream(&cfg, cfg.port, &header).await?,
            }
        } else {
            open_stream(&cfg, cfg.port, &header).await?
        };
        // 等回复：首明文字节 tunnel=0 / error=2+len+msg。
        let mut pending: Vec<u8> = Vec::new();
        let mut reply_done = false;
        let mut initial: Vec<Vec<u8>> = Vec::new();
        while !reply_done {
            match stream.read_payloads().await? {
                None => return Err("snell 服务端在回复前关闭连接".into()),
                Some(payloads) => {
                    for payload in payloads {
                        if reply_done {
                            initial.push(payload);
                            continue;
                        }
                        pending.extend_from_slice(&payload);
                        if pending.is_empty() {
                            continue;
                        }
                        match pending[0] {
                            REPLY_TUNNEL => {
                                let rest = pending.split_off(1);
                                if !rest.is_empty() {
                                    initial.push(rest);
                                }
                                reply_done = true;
                            }
                            REPLY_ERROR => {
                                if pending.len() < 2 {
                                    continue;
                                }
                                let msg_len = pending[1] as usize;
                                if pending.len() < 2 + msg_len {
                                    continue;
                                }
                                let msg = String::from_utf8_lossy(
                                    &pending[2..2 + msg_len],
                                )
                                .into_owned();
                                return Err(format!(
                                    "snell 服务端拒绝连接：{msg}"
                                ));
                            }
                            other => {
                                return Err(format!(
                                    "snell 回复码未知：{other}"
                                ))
                            }
                        }
                    }
                }
            }
        }
        sink(conn_id, Event::Connected);
        for payload in initial {
            if payload.is_empty() {
                sink(conn_id, Event::Closed);
                return Ok(());
            }
            sink(conn_id, Event::Data(payload));
        }
        let mut write_closed = false;
        loop {
            tokio::select! {
                cmd = rx.recv() => {
                    match cmd {
                        Some(StreamCmd::Data(data)) => {
                            if !write_closed {
                                stream.write_payload(&data).await?;
                            }
                        }
                        Some(StreamCmd::CloseWrite) => {
                            if !write_closed {
                                write_closed = true;
                                if cfg.reuse {
                                    let _ = stream.write_payload(&[]).await;
                                } else {
                                    let _ = stream.write_half.shutdown().await;
                                }
                            }
                        }
                        Some(StreamCmd::Cancel) | None => return Ok(()),
                    }
                }
                payloads = stream.read_payloads() => {
                    match payloads? {
                        None => {
                            sink(conn_id, Event::Closed);
                            return Ok(());
                        }
                        Some(list) => {
                            for payload in list {
                                if payload.is_empty() {
                                    // 零帧 = 对端半关闭（reuse 语义）；
                                    // 本端也已半关闭时流干净回池。
                                    sink(conn_id, Event::Closed);
                                    if cfg.reuse && write_closed {
                                        pool_put(&cfg, stream);
                                    }
                                    return Ok(());
                                }
                                sink(conn_id, Event::Data(payload));
                            }
                        }
                    }
                }
            }
        }
    }
    .await;
    if let Err(e) = result {
        sink(conn_id, Event::Error(e));
    }
}

/// UDP-over-TCP 会话任务：cmd=6 建流，数据报逐个帧明文。
/// v5 QUIC Proxy Mode 未实现：QUIC 流量同样走 UDP-over-TCP
/// 数据报（功能可达，性能/形态与 Surge 原生不同，见 README）。
pub async fn run_udp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
) {
    let result = async {
        let header = request_header(CMD_UDP, None)?;
        let port = if cfg.udp_port != 0 { cfg.udp_port } else { cfg.port };
        let mut stream = open_stream(&cfg, port, &header).await?;
        sink(conn_id, Event::Connected);
        let mut plain_buf: Vec<u8> = Vec::new();
        let mut first_chunk = true;
        loop {
            tokio::select! {
                payload = rx.recv() => {
                    match payload {
                        Some(data) => {
                            let packet =
                                udp_request(&target_host, target_port, &data)?;
                            stream.write_payload(&packet).await?;
                        }
                        None => return Ok(()),
                    }
                }
                payloads = stream.read_payloads() => {
                    match payloads? {
                        None => {
                            sink(conn_id, Event::Error(
                                "snell UDP 流被服务端关闭".into()));
                            return Ok(());
                        }
                        Some(list) => {
                            for payload in list {
                                if payload.is_empty() {
                                    continue;
                                }
                                // 容忍服务端先发 1B tunnel 回复。
                                if first_chunk && payload == [REPLY_TUNNEL] {
                                    first_chunk = false;
                                    continue;
                                }
                                first_chunk = false;
                                plain_buf.extend_from_slice(&payload);
                                loop {
                                    match parse_udp_response(&plain_buf)? {
                                        Some((_h, _p, data, used)) => {
                                            plain_buf.drain(..used);
                                            sink(conn_id, Event::UdpData(data));
                                        }
                                        None => break,
                                    }
                                }
                            }
                        }
                    }
                }
            }
        }
    }
    .await;
    if let Err(e) = result {
        sink(conn_id, Event::Error(e));
    }
}

pub type SharedSink = Arc<dyn Fn(u64, Event) + Send + Sync>;
