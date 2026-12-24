//! MASQUE 客户端（Surge 手册 masque 策略）：
//! - TCP：HTTP/3 CONNECT（RFC 9114）。
//! - UDP：CONNECT-UDP（RFC 9298）扩展 CONNECT，
//!   亦作 underlying-proxy UDP 前置（共享 H3 会话
//!   多路 CONNECT-UDP，见文件末前置节）；
//!   :protocol=connect-udp，路径
//!   /.well-known/masque/udp/{host}/{port}/，
//!   HTTP Datagram（RFC 9297）context ID 0 承载载荷。
//! - 认证：username/password Basic（proxy-authorization）。
//! - port-hopping：端口列表按 port-hopping-interval
//!   （默认 30 秒）轮换目标端口建连（新连接选当前窗口端口）。
//! 与真实 MASQUE 服务端互通验证见 docs/interop-testing.md。

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use tokio::sync::mpsc;

use crate::config::NodeConfig;
use crate::quic_client::{Event, EventSink, SocketFactory, StreamCmd};
use crate::tls_client::IO_TIMEOUT;

pub fn validate_config(cfg: &NodeConfig) -> Result<(), String> {
    if cfg.host.is_empty() {
        return Err("masque 节点缺少 host".into());
    }
    match cfg.masque_mode.trim().to_ascii_lowercase().as_str() {
        "" => {
            if !cfg.endpoint_pub_key.trim().is_empty() {
                return Err(
                    "endpoint-public-key 仅 mode=warp 时可用（通用 masque 请去掉，或补 mode=warp）"
                        .into(),
                );
            }
        }
        "warp" => return crate::warp::validate_config(cfg),
        other => {
            return Err(format!(
                "masque mode={other} 未知（留空=通用 CONNECT/CONNECT-UDP，warp=Cloudflare WARP）"
            ));
        }
    }
    if !cfg.pin_sha256.is_empty()
        && crate::config::parse_pin_sha256(&cfg.pin_sha256).is_none()
    {
        return Err(
            "masque server-cert-fingerprint-sha256 应为 32 字节证书哈希 hex"
                .into(),
        );
    }
    for port in &cfg.port_hopping {
        if *port == 0 {
            return Err("masque port-hopping 含无效端口 0".into());
        }
    }
    // HTTP Basic 认证：username 含冒号无法编码
    // （RFC 7617 user-id 不得含冒号），配置面拒绝而非
    // 发出歧义凭据。
    if cfg.username.contains(':') {
        return Err(
            "masque username 不得含冒号（HTTP Basic 认证限制）".into(),
        );
    }
    if cfg
        .username
        .chars()
        .chain(cfg.password.chars())
        .any(|c| c.is_control())
    {
        return Err("masque username/password 含控制符".into());
    }
    Ok(())
}

/// port-hopping 当前窗口端口：ports 为分号列表（Swift 侧
/// 归一进 cfg.port_hopping），按 interval 秒轮换。
fn current_port(cfg: &NodeConfig) -> u16 {
    if cfg.port_hopping.is_empty() {
        return cfg.port;
    }
    let interval = if cfg.port_hopping_interval == 0 {
        30
    } else {
        cfg.port_hopping_interval
    };
    let now = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let index = ((now / interval) as usize) % cfg.port_hopping.len();
    cfg.port_hopping[index]
}

pub struct H3Session {
    pub send_request:
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    pub conn: quinn::Connection,
    driver: Arc<tokio::task::JoinHandle<()>>,
    endpoint: Arc<quinn::Endpoint>,
}

/// 保活句柄：driver/endpoint 随流半部存活。
#[derive(Clone)]
pub struct H3Keepalive {
    _driver: Arc<tokio::task::JoinHandle<()>>,
    _endpoint: Arc<quinn::Endpoint>,
    _conn: quinn::Connection,
}

impl H3Session {
    pub fn keepalive(&self) -> H3Keepalive {
        H3Keepalive {
            _driver: self.driver.clone(),
            _endpoint: self.endpoint.clone(),
            _conn: self.conn.clone(),
        }
    }
}

pub async fn dial_quic(
    cfg: &NodeConfig,
    socket_factory: Option<SocketFactory>,
) -> Result<(quinn::Connection, Arc<quinn::Endpoint>), String> {
    let port = current_port(cfg);
    let addrs = crate::dns_cache::lookup(&cfg.host, port).await?;
    let addr = *addrs
        .first()
        .ok_or_else(|| format!("masque host 解析无结果：{}", cfg.host))?;
    // 统一 QUIC TLS 选项：节点 alpn 显式优先（缺省
    // h3）、sni=off 不发 SNI 且按预期证书名/服务器
    // 地址校验、server-cert-verify-name 分离校验、
    // ECH、pin。client-fingerprint 对 QUIC 不生效
    // （Surge 口径）。
    let opts = crate::tls_client::TlsOptions::from_node_quic(cfg);
    let tls = crate::tls_client::build_rustls_config_with_ech(
        &opts,
        crate::quic_client::ech_mode(cfg)?,
    )?;
    let quic_tls =
        quinn::crypto::rustls::QuicClientConfig::try_from(
            (*tls).clone(),
        )
        .map_err(|e| format!("masque TLS 配置失败：{e}"))?;
    let mut client = quinn::ClientConfig::new(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_idle_timeout(Some(
        quinn::IdleTimeout::try_from(Duration::from_secs(60))
            .unwrap(),
    ));
    transport.keep_alive_interval(Some(Duration::from_secs(15)));
    // datagram 收/发同封顶（发送此前未设、吃 quinn
    // 默认 1MiB）；窗口含压力自适应（单引擎 peers=1）。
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
    // underlying 前置：QUIC 数据报经 socks5/ss/ssr UDP 中继。
    let relay_socket = match &cfg.underlying {
        Some(underlying) => Some(
            crate::chain::open_udp_relay_socket(underlying, addr)
                .await?,
        ),
        None => None,
    };
    let endpoint = match (&relay_socket, &socket_factory) {
        (Some(socket), _) => {
            let runtime = quinn::default_runtime()
                .ok_or_else(|| "quinn runtime 不可用".to_string())?;
            quinn::Endpoint::new_with_abstract_socket(
                quinn::EndpointConfig::default(),
                None,
                socket.clone(),
                runtime,
            )
            .map_err(|e| format!("masque QUIC endpoint 失败：{e}"))?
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
            .map_err(|e| format!("masque QUIC endpoint 失败：{e}"))?
        }
        (None, None) => quinn::Endpoint::client(bind)
            .map_err(|e| format!("masque QUIC endpoint 失败：{e}"))?,
    };
    let conn = tokio::time::timeout(
        IO_TIMEOUT,
        endpoint
            .connect_with(client, addr, cfg.tls_connect_name())
            .map_err(|e| format!("masque QUIC 连接发起失败：{e}"))?,
    )
    .await
    .map_err(|_| "masque QUIC 握手超时".to_string())?
    .map_err(|e| format!("masque QUIC 握手失败：{e}"))?;
    Ok((conn, Arc::new(endpoint)))
}

pub async fn dial_h3(
    cfg: &NodeConfig,
    socket_factory: Option<SocketFactory>,
) -> Result<H3Session, String> {
    let (conn, endpoint) = dial_quic(cfg, socket_factory).await?;
    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, send_request) =
        tokio::time::timeout(IO_TIMEOUT, async {
            let mut builder = h3::client::builder();
            builder.enable_extended_connect(true);
            builder.build(h3_conn).await
        })
        .await
        .map_err(|_| "masque HTTP/3 初始化超时".to_string())?
        .map_err(|e| format!("masque HTTP/3 初始化失败：{e}"))?;
    let driver_task = tokio::spawn(async move {
        let _ =
            futures::future::poll_fn(|cx| driver.poll_close(cx))
                .await;
    });
    Ok(H3Session {
        send_request,
        conn,
        driver: Arc::new(driver_task),
        endpoint,
    })
}

fn auth_header(cfg: &NodeConfig) -> Option<String> {
    if cfg.username.is_empty() && cfg.password.is_empty() {
        return None;
    }
    Some(crate::trusttunnel::basic_auth_header(
        &cfg.username,
        &cfg.password,
    ))
}

fn authority(host: &str, port: u16) -> String {
    if host.contains(':') && !host.starts_with('[') {
        format!("[{host}]:{port}")
    } else {
        format!("{host}:{port}")
    }
}

// MARK: - 原生 H3 classic CONNECT（绕 h3 crate 伪头 bug）
//
// h3 0.0.8 的 Pseudo::request 无条件带 :scheme https 与
// :path /，classic CONNECT（RFC 9114 §4.4）禁止这两者，
// 严格服务端（volto、sing-box naive）以 H3_MESSAGE_ERROR
// 重置流（实测）。此处直接在 QUIC 双向流上写 H3 帧 +
// 最小 QPACK（无动态表、RIC=0）：控制流 SETTINGS、
// QPACK 编/解码流（空）、HEADERS 帧只带 :method CONNECT
// + :authority + 自定义头；响应 HEADERS 做最小 QPACK
// 解码（静态表子集 + literal，Huffman 串明确报错）。
// 数据走 DATA 帧。CONNECT-UDP（扩展 CONNECT）仍走
// h3 crate（其伪头形态正确，volto 实测通过）。

#[derive(Clone)]
pub struct RawH3Keepalive {
    _endpoint: Arc<quinn::Endpoint>,
    _conn: quinn::Connection,
    _control: Arc<tokio::sync::Mutex<Vec<quinn::SendStream>>>,
}

pub struct RawH3Stream {
    pub send: quinn::SendStream,
    pub recv: RawH3Recv,
    pub status: u16,
    pub headers: Vec<(String, String)>,
    pub keepalive: RawH3Keepalive,
}

/// 带帧解析缓冲的接收半部：先读响应头帧，之后 DATA 帧
/// 载荷逐块交付（未知帧跳过，HEADERS trailer 跳过）。
pub struct RawH3Recv {
    recv: quinn::RecvStream,
    buffer: Vec<u8>,
    data_left: usize,
    finished: bool,
}

impl RawH3Recv {
    pub(crate) fn new(recv: quinn::RecvStream) -> Self {
        Self {
            recv,
            buffer: Vec::new(),
            data_left: 0,
            finished: false,
        }
    }

    async fn fill(&mut self, need: usize) -> Result<bool, String> {
        while self.buffer.len() < need {
            let mut chunk = [0u8; 16384];
            match self.recv.read(&mut chunk).await {
                Ok(Some(n)) => {
                    self.buffer.extend_from_slice(&chunk[..n]);
                }
                Ok(None) => return Ok(false),
                Err(e) => {
                    return Err(format!("HTTP/3 流接收失败：{e}"))
                }
            }
        }
        Ok(true)
    }
    async fn read_varint(&mut self) -> Result<Option<u64>, String> {
        if !self.fill(1).await? {
            return Ok(None);
        }
        let len = 1usize << (self.buffer[0] >> 6);
        if !self.fill(len).await? {
            return Err("HTTP/3 帧头截断".into());
        }
        let (value, used) = decode_varint(&self.buffer)
            .ok_or("HTTP/3 varint 解析失败")?;
        self.buffer.drain(..used);
        Ok(Some(value))
    }
    /// 下一块 DATA 载荷；None = 流结束。
    pub async fn next_data(&mut self) -> Result<Option<Bytes>, String> {
        loop {
            if self.data_left > 0 {
                if self.buffer.is_empty() && !self.fill(1).await? {
                    self.data_left = 0;
                    return Ok(None);
                }
                let take = self.data_left.min(self.buffer.len());
                let data =
                    Bytes::copy_from_slice(&self.buffer[..take]);
                self.buffer.drain(..take);
                self.data_left -= take;
                // 大帧排空后容量不常驻（见响应头处）。
                if self.buffer.is_empty()
                    && self.buffer.capacity() > 32 * 1024
                {
                    self.buffer.shrink_to_fit();
                }
                return Ok(Some(data));
            }
            if self.finished {
                return Ok(None);
            }
            let Some(frame_type) = self.read_varint().await? else {
                self.finished = true;
                return Ok(None);
            };
            let Some(length) = self.read_varint().await? else {
                return Err("HTTP/3 帧头截断".into());
            };
            let length = length as usize;
            if length > 16 * 1024 * 1024 {
                return Err("HTTP/3 帧过大".into());
            }
            if frame_type == 0x00 {
                // DATA
                self.data_left = length;
                if length == 0 {
                    continue;
                }
            } else {
                // HEADERS trailer / 未知帧：跳过载荷。
                let mut left = length;
                while left > 0 {
                    if self.buffer.is_empty() && !self.fill(1).await? {
                        self.finished = true;
                        return Ok(None);
                    }
                    let take = left.min(self.buffer.len());
                    self.buffer.drain(..take);
                    left -= take;
                }
            }
        }
    }
    /// 读响应 HEADERS 帧并 QPACK 解码。
    pub(crate) async fn read_response_headers(
        &mut self,
    ) -> Result<Vec<(String, String)>, String> {
        loop {
            let frame_type = self
                .read_varint()
                .await?
                .ok_or("HTTP/3 流在响应头前结束")?;
            let length = self
                .read_varint()
                .await?
                .ok_or("HTTP/3 帧头截断")? as usize;
            if length > 64 * 1024 {
                return Err("HTTP/3 响应头过大".into());
            }
            if !self.fill(length).await? {
                return Err("HTTP/3 响应头截断".into());
            }
            let payload: Vec<u8> =
                self.buffer.drain(..length).collect();
            // 响应头可达 64KiB，缓冲容量随之扩容后
            // 在整条流生命周期内常驻；排空后收缩，
            // 后续 DATA 帧按 16KiB 块重新生长。
            if self.buffer.is_empty()
                && self.buffer.capacity() > 32 * 1024
            {
                self.buffer.shrink_to_fit();
            }
            if frame_type == 0x01 {
                return qpack_decode(&payload);
            }
            // 其它帧（DATA 先于头等）跳过继续等 HEADERS。
        }
    }
}

fn qpack_encode_prefixed_int(
    out: &mut Vec<u8>,
    prefix_bits: u8,
    first_byte: u8,
    mut value: usize,
) {
    let max = (1usize << prefix_bits) - 1;
    if value < max {
        out.push(first_byte | value as u8);
        return;
    }
    out.push(first_byte | max as u8);
    value -= max;
    while value >= 128 {
        out.push((value % 128) as u8 | 0x80);
        value /= 128;
    }
    out.push(value as u8);
}

fn qpack_encode_string(out: &mut Vec<u8>, data: &[u8]) {
    // H=0，7 位前缀长度。
    qpack_encode_prefixed_int(out, 7, 0x00, data.len());
    out.extend_from_slice(data);
}

fn qpack_encode_connect(
    authority: &str,
    headers: &[(String, String)],
) -> Vec<u8> {
    let mut out = vec![0x00, 0x00]; // RIC=0, delta base=0
    out.push(0xC0 | 15); // indexed static :method CONNECT
    // literal with name ref, static :authority (index 0)
    qpack_encode_prefixed_int(&mut out, 4, 0x50, 0);
    qpack_encode_string(&mut out, authority.as_bytes());
    for (name, value) in headers {
        // literal without name ref: 001 N H name-len(3+)
        qpack_encode_prefixed_int(&mut out, 3, 0x20, name.len());
        out.extend_from_slice(name.as_bytes());
        qpack_encode_string(&mut out, value.as_bytes());
    }
    out
}

/// 通用 QPACK 头块编码（RIC=0、无动态表，全部 literal
/// without name ref）：WARP 扩展 CONNECT 的
/// :protocol=cf-connect-ip 等伪头 h3 crate 不支持，
/// 走此手写编码（伪头须排在普通头之前由调用方保证）。
pub(crate) fn qpack_encode_headers(
    headers: &[(&str, &str)],
) -> Vec<u8> {
    let mut out = vec![0x00, 0x00]; // RIC=0, delta base=0
    for (name, value) in headers {
        qpack_encode_prefixed_int(&mut out, 3, 0x20, name.len());
        out.extend_from_slice(name.as_bytes());
        qpack_encode_string(&mut out, value.as_bytes());
    }
    out
}

struct QpackReader<'a> {
    data: &'a [u8],
    offset: usize,
}

impl<'a> QpackReader<'a> {
    fn byte(&mut self) -> Result<u8, String> {
        let b = *self
            .data
            .get(self.offset)
            .ok_or("QPACK 数据截断")?;
        self.offset += 1;
        Ok(b)
    }
    fn prefixed_int(
        &mut self,
        first: u8,
        prefix_bits: u8,
    ) -> Result<usize, String> {
        let max = (1usize << prefix_bits) - 1;
        let mut value = (first as usize) & max;
        if value < max {
            return Ok(value);
        }
        let mut shift = 0;
        loop {
            let b = self.byte()?;
            value += ((b & 0x7F) as usize) << shift;
            shift += 7;
            if b & 0x80 == 0 {
                return Ok(value);
            }
            if shift > 28 {
                return Err("QPACK 整数过大".into());
            }
        }
    }
    fn string(&mut self) -> Result<String, String> {
        let first = self.byte()?;
        let huffman = first & 0x80 != 0;
        let len = self.prefixed_int(first, 7)?;
        if self.offset + len > self.data.len() {
            return Err("QPACK 字符串截断".into());
        }
        let raw = &self.data[self.offset..self.offset + len];
        let text = if huffman {
            qpack_huffman_decode(raw)?
        } else {
            String::from_utf8_lossy(raw).into_owned()
        };
        self.offset += len;
        Ok(text)
    }
}

fn qpack_static(index: usize) -> Option<(&'static str, &'static str)> {
    Some(match index {
        0 => (":authority", ""),
        1 => (":path", "/"),
        2 => ("age", "0"),
        3 => ("content-disposition", ""),
        4 => ("content-length", "0"),
        5 => ("cookie", ""),
        6 => ("date", ""),
        7 => ("etag", ""),
        8 => ("if-modified-since", ""),
        9 => ("if-none-match", ""),
        10 => ("last-modified", ""),
        11 => ("link", ""),
        12 => ("location", ""),
        13 => ("referer", ""),
        14 => ("set-cookie", ""),
        15 => (":method", "CONNECT"),
        16 => (":method", "DELETE"),
        17 => (":method", "GET"),
        18 => (":method", "HEAD"),
        19 => (":method", "OPTIONS"),
        20 => (":method", "POST"),
        21 => (":method", "PUT"),
        22 => (":scheme", "http"),
        23 => (":scheme", "https"),
        24 => (":status", "103"),
        25 => (":status", "200"),
        26 => (":status", "304"),
        27 => (":status", "404"),
        28 => (":status", "503"),
        29 => ("accept", "*/*"),
        30 => ("accept", "application/dns-message"),
        31 => ("accept-encoding", "gzip, deflate, br"),
        32 => ("accept-ranges", "bytes"),
        33 => ("access-control-allow-headers", "cache-control"),
        34 => ("access-control-allow-headers", "content-type"),
        35 => ("access-control-allow-origin", "*"),
        36 => ("cache-control", "max-age=0"),
        37 => ("cache-control", "max-age=2592000"),
        38 => ("cache-control", "max-age=604800"),
        39 => ("cache-control", "no-cache"),
        40 => ("cache-control", "no-store"),
        41 => ("cache-control", "public, max-age=31536000"),
        42 => ("content-encoding", "br"),
        43 => ("content-encoding", "gzip"),
        44 => ("content-type", "application/dns-message"),
        45 => ("content-type", "application/javascript"),
        46 => ("content-type", "application/json"),
        47 => ("content-type", "application/x-www-form-urlencoded"),
        48 => ("content-type", "image/gif"),
        49 => ("content-type", "image/jpeg"),
        50 => ("content-type", "image/png"),
        51 => ("content-type", "text/css"),
        52 => ("content-type", "text/html; charset=utf-8"),
        53 => ("content-type", "text/plain"),
        54 => ("content-type", "text/plain;charset=utf-8"),
        55 => ("range", "bytes=0-"),
        56 => ("strict-transport-security", "max-age=31536000"),
        57 => ("strict-transport-security", "max-age=31536000; includesubdomains"),
        59 => ("vary", "accept-encoding"),
        60 => ("vary", "origin"),
        61 => ("x-content-type-options", "nosniff"),
        62 => ("x-xss-protection", "1; mode=block"),
        63 => (":status", "100"),
        64 => (":status", "204"),
        65 => (":status", "206"),
        66 => (":status", "302"),
        67 => (":status", "400"),
        68 => (":status", "403"),
        69 => (":status", "421"),
        70 => (":status", "425"),
        71 => (":status", "500"),
        72 => ("accept-language", ""),
        73 => ("access-control-allow-credentials", "FALSE"),
        74 => ("access-control-allow-credentials", "TRUE"),
        75 => ("access-control-allow-headers", "*"),
        76 => ("access-control-allow-methods", "get"),
        77 => ("access-control-allow-methods", "get, post, options"),
        78 => ("access-control-allow-methods", "options"),
        79 => ("access-control-expose-headers", "content-length"),
        80 => ("access-control-request-headers", "content-type"),
        81 => ("access-control-request-method", "get"),
        82 => ("access-control-request-method", "post"),
        83 => ("alt-svc", "clear"),
        84 => ("authorization", ""),
        86 => ("early-data", "1"),
        87 => ("expect-ct", ""),
        88 => ("forwarded", ""),
        89 => ("if-range", ""),
        90 => ("origin", ""),
        91 => ("purpose", "prefetch"),
        92 => ("server", ""),
        93 => ("timing-allow-origin", "*"),
        94 => ("upgrade-insecure-requests", "1"),
        95 => ("user-agent", ""),
        96 => ("x-forwarded-for", ""),
        97 => ("x-frame-options", "deny"),
        98 => ("x-frame-options", "sameorigin"),
        _ => return None,
    })
}

/// HPACK/QPACK Huffman 码表（RFC 7541 附录 B）：
/// (code, bit_len)，符号 0..=255。
static QPACK_HUFFMAN: [(u32, u8); 256] = [
    (0x1ff8,13),(0x7fffd8,23),(0xfffffe2,28),(0xfffffe3,28),(0xfffffe4,28),(0xfffffe5,28),(0xfffffe6,28),(0xfffffe7,28),
    (0xfffffe8,28),(0xffffea,24),(0x3ffffffc,30),(0xfffffe9,28),(0xfffffea,28),(0x3ffffffd,30),(0xfffffeb,28),(0xfffffec,28),
    (0xfffffed,28),(0xfffffee,28),(0xfffffef,28),(0xffffff0,28),(0xffffff1,28),(0xffffff2,28),(0x3ffffffe,30),(0xffffff3,28),
    (0xffffff4,28),(0xffffff5,28),(0xffffff6,28),(0xffffff7,28),(0xffffff8,28),(0xffffff9,28),(0xffffffa,28),(0xffffffb,28),
    (0x14,6),(0x3f8,10),(0x3f9,10),(0xffa,12),(0x1ff9,13),(0x15,6),(0xf8,8),(0x7fa,11),
    (0x3fa,10),(0x3fb,10),(0xf9,8),(0x7fb,11),(0xfa,8),(0x16,6),(0x17,6),(0x18,6),
    (0x0,5),(0x1,5),(0x2,5),(0x19,6),(0x1a,6),(0x1b,6),(0x1c,6),(0x1d,6),
    (0x1e,6),(0x1f,6),(0x5c,7),(0xfb,8),(0x7ffc,15),(0x20,6),(0xffb,12),(0x3fc,10),
    (0x1ffa,13),(0x21,6),(0x5d,7),(0x5e,7),(0x5f,7),(0x60,7),(0x61,7),(0x62,7),
    (0x63,7),(0x64,7),(0x65,7),(0x66,7),(0x67,7),(0x68,7),(0x69,7),(0x6a,7),
    (0x6b,7),(0x6c,7),(0x6d,7),(0x6e,7),(0x6f,7),(0x70,7),(0x71,7),(0x72,7),
    (0xfc,8),(0x73,7),(0xfd,8),(0x1ffb,13),(0x7fff0,19),(0x1ffc,13),(0x3ffc,14),(0x22,6),
    (0x7ffd,15),(0x3,5),(0x23,6),(0x4,5),(0x24,6),(0x5,5),(0x25,6),(0x26,6),
    (0x27,6),(0x6,5),(0x74,7),(0x75,7),(0x28,6),(0x29,6),(0x2a,6),(0x7,5),
    (0x2b,6),(0x76,7),(0x2c,6),(0x8,5),(0x9,5),(0x2d,6),(0x77,7),(0x78,7),
    (0x79,7),(0x7a,7),(0x7b,7),(0x7ffe,15),(0x7fc,11),(0x3ffd,14),(0x1ffd,13),(0xffffffc,28),
    (0xfffe6,20),(0x3fffd2,22),(0xfffe7,20),(0xfffe8,20),(0x3fffd3,22),(0x3fffd4,22),(0x3fffd5,22),(0x7fffd9,23),
    (0x3fffd6,22),(0x7fffda,23),(0x7fffdb,23),(0x7fffdc,23),(0x7fffdd,23),(0x7fffde,23),(0xffffeb,24),(0x7fffdf,23),
    (0xffffec,24),(0xffffed,24),(0x3fffd7,22),(0x7fffe0,23),(0xffffee,24),(0x7fffe1,23),(0x7fffe2,23),(0x7fffe3,23),
    (0x7fffe4,23),(0x1fffdc,21),(0x3fffd8,22),(0x7fffe5,23),(0x3fffd9,22),(0x7fffe6,23),(0x7fffe7,23),(0xffffef,24),
    (0x3fffda,22),(0x1fffdd,21),(0xfffe9,20),(0x3fffdb,22),(0x3fffdc,22),(0x7fffe8,23),(0x7fffe9,23),(0x1fffde,21),
    (0x7fffea,23),(0x3fffdd,22),(0x3fffde,22),(0xfffff0,24),(0x1fffdf,21),(0x3fffdf,22),(0x7fffeb,23),(0x7fffec,23),
    (0x1fffe0,21),(0x1fffe1,21),(0x3fffe0,22),(0x1fffe2,21),(0x7fffed,23),(0x3fffe1,22),(0x7fffee,23),(0x7fffef,23),
    (0xfffea,20),(0x3fffe2,22),(0x3fffe3,22),(0x3fffe4,22),(0x7ffff0,23),(0x3fffe5,22),(0x3fffe6,22),(0x7ffff1,23),
    (0x3ffffe0,26),(0x3ffffe1,26),(0xfffeb,20),(0x7fff1,19),(0x3fffe7,22),(0x7ffff2,23),(0x3fffe8,22),(0x1ffffec,25),
    (0x3ffffe2,26),(0x3ffffe3,26),(0x3ffffe4,26),(0x7ffffde,27),(0x7ffffdf,27),(0x3ffffe5,26),(0xfffff1,24),(0x1ffffed,25),
    (0x7fff2,19),(0x1fffe3,21),(0x3ffffe6,26),(0x7ffffe0,27),(0x7ffffe1,27),(0x3ffffe7,26),(0x7ffffe2,27),(0xfffff2,24),
    (0x1fffe4,21),(0x1fffe5,21),(0x3ffffe8,26),(0x3ffffe9,26),(0xffffffd,28),(0x7ffffe3,27),(0x7ffffe4,27),(0x7ffffe5,27),
    (0xfffec,20),(0xfffff3,24),(0xfffed,20),(0x1fffe6,21),(0x3fffe9,22),(0x1fffe7,21),(0x1fffe8,21),(0x7ffff3,23),
    (0x3fffea,22),(0x3fffeb,22),(0x1ffffee,25),(0x1ffffef,25),(0xfffff4,24),(0xfffff5,24),(0x3ffffea,26),(0x7ffff4,23),
    (0x3ffffeb,26),(0x7ffffe6,27),(0x3ffffec,26),(0x3ffffed,26),(0x7ffffe7,27),(0x7ffffe8,27),(0x7ffffe9,27),(0x7ffffea,27),
    (0x7ffffeb,27),(0xffffffe,28),(0x7ffffec,27),(0x7ffffed,27),(0x7ffffee,27),(0x7ffffef,27),(0x7fffff0,27),(0x3ffffee,26),
];

fn qpack_huffman_decode(data: &[u8]) -> Result<String, String> {
    let mut out: Vec<u8> = Vec::new();
    let mut code: u32 = 0;
    let mut len: u8 = 0;
    for byte in data {
        for shift in (0..8).rev() {
            code = (code << 1) | ((byte >> shift) & 1) as u32;
            len += 1;
            if len > 30 {
                return Err("QPACK Huffman 码过长".into());
            }
            if let Some(symbol) = QPACK_HUFFMAN
                .iter()
                .position(|(c, l)| *l == len && *c == code)
            {
                out.push(symbol as u8);
                code = 0;
                len = 0;
            }
        }
    }
    // 尾部填充须为全 1（EOS 前缀）且短于 8 位。
    if len >= 8 || (len > 0 && code != (1u32 << len) - 1) {
        return Err("QPACK Huffman 填充无效".into());
    }
    Ok(String::from_utf8_lossy(&out).into_owned())
}

pub(crate) fn qpack_decode(data: &[u8]) -> Result<Vec<(String, String)>, String> {
    let mut reader = QpackReader { data, offset: 0 };
    // 前缀：Required Insert Count（8 位前缀）、
    // Sign+Delta Base（7 位前缀）。
    let first = reader.byte()?;
    let ric = reader.prefixed_int(first, 8)?;
    if ric != 0 {
        return Err("QPACK 动态表响应头未支持（RIC 非 0）".into());
    }
    let first = reader.byte()?;
    reader.prefixed_int(first, 7)?;
    let mut headers = Vec::new();
    while reader.offset < data.len() {
        let first = reader.byte()?;
        if first & 0x80 != 0 {
            // indexed: 1 T index(6)
            let index = reader.prefixed_int(first, 6)?;
            if first & 0x40 == 0 {
                return Err("QPACK 动态表索引未支持".into());
            }
            let (name, value) = qpack_static(index).ok_or_else(|| {
                format!("QPACK 静态表索引 {index} 未支持")
            })?;
            headers.push((name.to_string(), value.to_string()));
        } else if first & 0x40 != 0 {
            // literal with name ref: 01 N T index(4)
            let index = reader.prefixed_int(first, 4)?;
            if first & 0x10 == 0 {
                return Err("QPACK 动态表名引用未支持".into());
            }
            let (name, _) = qpack_static(index).ok_or_else(|| {
                format!("QPACK 静态表索引 {index} 未支持")
            })?;
            let value = reader.string()?;
            headers.push((name.to_string(), value));
        } else if first & 0x20 != 0 {
            // literal without name ref: 001 N H name-len(3+)
            let name_huffman = first & 0x08 != 0;
            let name_len = reader.prefixed_int(first, 3)?;
            if reader.offset + name_len > data.len() {
                return Err("QPACK 头名截断".into());
            }
            let raw_name = &reader.data
                [reader.offset..reader.offset + name_len];
            let name = if name_huffman {
                qpack_huffman_decode(raw_name)?
            } else {
                String::from_utf8_lossy(raw_name).into_owned()
            };
            reader.offset += name_len;
            let value = reader.string()?;
            headers.push((name, value));
        } else {
            return Err("QPACK post-base 引用未支持".into());
        }
    }
    Ok(headers)
}

/// 原生 H3 classic CONNECT：返回状态码与响应头，
/// 数据经 send（DATA 帧由调用方封装见 h3_data_frame）
/// 与 recv.next_data() 传输。
pub async fn classic_connect(
    cfg: &NodeConfig,
    socket_factory: Option<SocketFactory>,
    authority: &str,
    headers: &[(String, String)],
) -> Result<RawH3Stream, String> {
    let (conn, endpoint) = dial_quic(cfg, socket_factory).await?;
    // 控制流 + SETTINGS（enable-connect-protocol=1、
    // h3-datagram=1、max-field-section-size=64K）。
    let mut control = conn
        .open_uni()
        .await
        .map_err(|e| format!("HTTP/3 控制流打开失败：{e}"))?;
    let mut settings_payload = Vec::new();
    for (id, value) in [(0x08u64, 1u64), (0x33, 1), (0x06, 65536)] {
        encode_varint(id, &mut settings_payload);
        encode_varint(value, &mut settings_payload);
    }
    let mut control_data = vec![0x00]; // stream type control
    encode_varint(0x04, &mut control_data); // SETTINGS frame
    encode_varint(settings_payload.len() as u64, &mut control_data);
    control_data.extend_from_slice(&settings_payload);
    control
        .write_all(&control_data)
        .await
        .map_err(|e| format!("HTTP/3 SETTINGS 发送失败：{e}"))?;
    // QPACK encoder/decoder 流（空，不用动态表）。
    let mut qpack_enc = conn
        .open_uni()
        .await
        .map_err(|e| format!("QPACK encoder 流打开失败：{e}"))?;
    qpack_enc
        .write_all(&[0x02])
        .await
        .map_err(|e| format!("QPACK encoder 流发送失败：{e}"))?;
    let mut qpack_dec = conn
        .open_uni()
        .await
        .map_err(|e| format!("QPACK decoder 流打开失败：{e}"))?;
    qpack_dec
        .write_all(&[0x03])
        .await
        .map_err(|e| format!("QPACK decoder 流发送失败：{e}"))?;
    // 服务端单向流（控制/QPACK）后台读弃，避免流控堵死。
    {
        let conn2 = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut stream) = conn2.accept_uni().await {
                tokio::spawn(async move {
                    let mut buf = [0u8; 4096];
                    loop {
                        match stream.read(&mut buf).await {
                            Ok(Some(_)) => continue,
                            _ => break,
                        }
                    }
                });
            }
        });
    }
    let (mut send, recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("HTTP/3 请求流打开失败：{e}"))?;
    let header_block = qpack_encode_connect(authority, headers);
    let mut frame = Vec::new();
    encode_varint(0x01, &mut frame); // HEADERS
    encode_varint(header_block.len() as u64, &mut frame);
    frame.extend_from_slice(&header_block);
    send.write_all(&frame)
        .await
        .map_err(|e| format!("HTTP/3 CONNECT 发送失败：{e}"))?;
    let mut recv = RawH3Recv {
        recv,
        buffer: Vec::new(),
        data_left: 0,
        finished: false,
    };
    let response_headers = tokio::time::timeout(
        IO_TIMEOUT,
        recv.read_response_headers(),
    )
    .await
    .map_err(|_| "HTTP/3 CONNECT 响应超时".to_string())??;
    let status = response_headers
        .iter()
        .find(|(name, _)| name == ":status")
        .and_then(|(_, value)| value.parse::<u16>().ok())
        .ok_or("HTTP/3 CONNECT 响应缺 :status")?;
    Ok(RawH3Stream {
        send,
        recv,
        status,
        headers: response_headers,
        keepalive: RawH3Keepalive {
            _endpoint: endpoint,
            _conn: conn,
            _control: Arc::new(tokio::sync::Mutex::new(vec![
                control, qpack_enc, qpack_dec,
            ])),
        },
    })
}

/// DATA 帧封装（classic CONNECT 数据发送）。
pub fn h3_data_frame(data: &[u8]) -> Vec<u8> {
    let mut frame = Vec::with_capacity(data.len() + 8);
    encode_varint(0x00, &mut frame);
    encode_varint(data.len() as u64, &mut frame);
    frame.extend_from_slice(data);
    frame
}


/// 通用 MASQUE 作 underlying-proxy 前置：classic
/// CONNECT 到目标，返回字节流（与 WARP 前置同为
/// masque 节点，线格式不同：通用走 CONNECT 隧道，
/// WARP 走 CONNECT-IP 内层栈）。auth 头同 run_tcp。
pub async fn connect_stream(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<crate::chain::BoxStream, String> {
    let mut headers = Vec::new();
    if let Some(auth) = auth_header(cfg) {
        headers.push(("proxy-authorization".to_string(), auth));
    }
    let stream = classic_connect(
        cfg,
        crate::front::test_factory(),
        &authority(target_host, target_port),
        &headers,
    )
    .await
    .map_err(|e| format!("underlying-proxy 前置 masque 建连失败：{e}"))?;
    if stream.status != 200 {
        return Err(format!(
            "underlying-proxy 前置 masque CONNECT 被拒（HTTP {}）",
            stream.status
        ));
    }
    struct ReadHalf {
        recv: RawH3Recv,
        _keepalive: RawH3Keepalive,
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
            Box::pin(async move { self.recv.next_data().await })
        }
    }
    struct WriteHalf {
        send: quinn::SendStream,
        closed: bool,
        _keepalive: RawH3Keepalive,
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
                    return Err(
                        "underlying-proxy 前置 masque 写方向已关闭"
                            .into(),
                    );
                }
                for chunk in data.chunks(16 * 1024) {
                    self.send
                        .write_all(&h3_data_frame(chunk))
                        .await
                        .map_err(|e| {
                            format!(
                                "underlying-proxy 前置 masque 发送失败：{e}"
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
    let RawH3Stream {
        send,
        recv,
        keepalive,
        ..
    } = stream;
    Ok(Box::pin(crate::chain::StreamAdapter::new(
        ReadHalf {
            recv,
            _keepalive: keepalive.clone(),
        },
        WriteHalf {
            send,
            closed: false,
            _keepalive: keepalive,
        },
    )))
}

pub async fn run_tcp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<StreamCmd>,
    socket_factory: Option<SocketFactory>,
) {
    // classic CONNECT 走原生帧实现（h3 crate 伪头 bug
    // 见 classic_connect 注释，volto 实测）。
    let mut headers = Vec::new();
    if let Some(auth) = auth_header(&cfg) {
        headers.push(("proxy-authorization".to_string(), auth));
    }
    let stream = match classic_connect(
        &cfg,
        socket_factory,
        &authority(&target_host, target_port),
        &headers,
    )
    .await
    {
        Ok(stream) if stream.status == 200 => stream,
        Ok(stream) => {
            sink(
                conn_id,
                Event::Error(format!(
                    "masque CONNECT 被拒（HTTP {}）",
                    stream.status
                )),
            );
            return;
        }
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    let RawH3Stream {
        mut send,
        mut recv,
        keepalive: _keepalive,
        ..
    } = stream;
    sink(conn_id, Event::Connected);
    let mut write_open = true;
    let mut failure: Option<String> = None;
    loop {
        tokio::select! {
            cmd = rx.recv(), if write_open => {
                match cmd {
                    Some(StreamCmd::Data(data)) => {
                        if let Err(e) = send
                            .write_all(&h3_data_frame(&data))
                            .await
                        {
                            failure =
                                Some(format!("masque 数据发送失败：{e}"));
                            break;
                        }
                        if rx.is_empty() {
                            sink(conn_id, Event::Writable);
                        }
                    }
                    Some(StreamCmd::CloseWrite) => {
                        let _ = send.finish();
                        write_open = false;
                    }
                    Some(StreamCmd::Cancel) | None => {
                        break;
                    }
                }
            }
            data = recv.next_data() => {
                match data {
                    Ok(Some(bytes)) => {
                        sink(conn_id, Event::Data(bytes));
                    }
                    Ok(None) => break,
                    Err(e) => {
                        failure =
                            Some(format!("masque 数据接收失败：{e}"));
                        break;
                    }
                }
            }
        }
    }
    if let Some(error) = failure {
        sink(conn_id, Event::Error(error));
    }
    sink(conn_id, Event::Closed);
}

/// QUIC varint 编码（RFC 9000 §16）。
pub(crate) fn encode_varint(value: u64, out: &mut Vec<u8>) {
    if value < 64 {
        out.push(value as u8);
    } else if value < 16384 {
        out.extend_from_slice(&((value as u16) | 0x4000).to_be_bytes());
    } else if value < 1_073_741_824 {
        out.extend_from_slice(
            &((value as u32) | 0x8000_0000).to_be_bytes(),
        );
    } else {
        out.extend_from_slice(
            &(value | 0xC000_0000_0000_0000).to_be_bytes(),
        );
    }
}

pub(crate) fn decode_varint(data: &[u8]) -> Option<(u64, usize)> {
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

pub async fn run_udp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<Vec<u8>>,
    socket_factory: Option<SocketFactory>,
) {
    let result = async {
        let mut session = dial_h3(&cfg, socket_factory).await?;
        // 目标主机 percent-encode（IPv6 冒号不编码 URI 非法，
        // 旧实现直接拼路径，IPv6 目标必失败）。
        let path = crate::extra::connect_udp_path(&target_host, target_port);
        let mut builder = http::Request::builder()
            .method("CONNECT")
            .uri(format!(
                "https://{}{}",
                authority(&cfg.host, current_port(&cfg)),
                path
            ))
            .header("capsule-protocol", "?1");
        if let Some(auth) = auth_header(&cfg) {
            builder = builder.header("proxy-authorization", auth);
        }
        let mut request = builder
            .body(())
            .map_err(|e| format!("masque 构造 CONNECT-UDP 失败：{e}"))?;
        request
            .extensions_mut()
            .insert(h3::ext::Protocol::CONNECT_UDP);
        let mut stream = tokio::time::timeout(
            IO_TIMEOUT,
            session.send_request.send_request(request),
        )
        .await
        .map_err(|_| "masque 发送 CONNECT-UDP 超时".to_string())?
        .map_err(|e| format!("masque 发送 CONNECT-UDP 失败：{e}"))?;
        let response = tokio::time::timeout(
            IO_TIMEOUT,
            stream.recv_response(),
        )
        .await
        .map_err(|_| "masque CONNECT-UDP 响应超时".to_string())?
        .map_err(|e| format!("masque CONNECT-UDP 响应失败：{e}"))?;
        if response.status().as_u16() != 200 {
            return Err(format!(
                "masque CONNECT-UDP 被拒（HTTP {}）",
                response.status().as_u16()
            ));
        }
        let quarter_stream_id = stream.id().into_inner() / 4;
        Ok::<_, String>((session, stream, quarter_stream_id))
    }
    .await;
    let (session, stream, quarter_stream_id) = match result {
        Ok(triple) => triple,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    let conn = session.conn.clone();
    let (mut send, mut recv) = stream.split();
    let mut capsule_buf: Vec<u8> = Vec::new();
    let mut failure: Option<String> = None;
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { break };
                let mut datagram = Vec::with_capacity(payload.len() + 16);
                encode_varint(quarter_stream_id, &mut datagram);
                encode_varint(0, &mut datagram); // context ID 0
                datagram.extend_from_slice(&payload);
                if conn.send_datagram(Bytes::from(datagram)).is_err() {
                    // datagram 不可用（对端未启用）时回退 capsule
                    // 模式（RFC 9297），而不是直接报错断开。
                    let mut capsule = Vec::with_capacity(payload.len() + 8);
                    encode_varint(0, &mut capsule); // DATAGRAM capsule
                    encode_varint((payload.len() + 1) as u64, &mut capsule);
                    encode_varint(0, &mut capsule); // context ID 0
                    capsule.extend_from_slice(&payload);
                    if let Err(e) =
                        send.send_data(Bytes::from(capsule)).await
                    {
                        failure = Some(format!(
                            "masque UDP 发送失败（datagram 与 capsule）：{e}"
                        ));
                        break;
                    }
                }
            }
            datagram = conn.read_datagram() => {
                match datagram {
                    Ok(data) => {
                        let Some((quarter, used)) =
                            decode_varint(&data) else { continue };
                        if quarter != quarter_stream_id { continue }
                        let Some((context, used2)) =
                            decode_varint(&data[used..]) else { continue };
                        if context != 0 { continue }
                        sink(conn_id, Event::UdpData(
                            data.slice(used + used2..)));
                    }
                    Err(e) => {
                        failure = Some(format!(
                            "masque UDP datagram 接收失败：{e}"));
                        break;
                    }
                }
            }
            // capsule 回程（服务端用 capsule 而非 datagram 时）。
            data = recv.recv_data() => {
                match data {
                    Ok(Some(mut bytes)) => {
                        capsule_buf.extend_from_slice(
                            &bytes.copy_to_bytes(bytes.remaining()));
                        if capsule_buf.len() > 1024 * 1024 {
                            failure = Some(
                                "masque capsule 缓冲超限".into());
                            break;
                        }
                        loop {
                            let Some((kind, used)) =
                                decode_varint(&capsule_buf) else { break };
                            let Some((length, used2)) =
                                decode_varint(&capsule_buf[used..])
                            else { break };
                            let total = used + used2 + length as usize;
                            if capsule_buf.len() < total { break }
                            let body: Vec<u8> = capsule_buf
                                .drain(..total)
                                .skip(used + used2)
                                .collect();
                            if kind == 0 {
                                if let Some((context, used3)) =
                                    decode_varint(&body)
                                {
                                    if context == 0 {
                                        sink(conn_id, Event::UdpData(
                                            Bytes::copy_from_slice(
                                                &body[used3..])));
                                    }
                                }
                            }
                        }
                    }
                    Ok(None) => break,
                    Err(e) => {
                        failure = Some(format!(
                            "masque CONNECT-UDP 流接收失败：{e}"));
                        break;
                    }
                }
            }
        }
    }
    if let Some(error) = failure {
        sink(conn_id, Event::Error(error));
    }
    sink(conn_id, Event::Closed);
}


// MARK: - 通用 MASQUE 作 underlying-proxy UDP 前置
//
// 与 WARP 前置同模型：同配置共享一条 H3 会话（懒
// 连接、断线下次需求重拨、空闲回收），每目的地址
// 一条 CONNECT-UDP 流（RFC 9298），HTTP Datagram
// 按 quarter stream id 分派回程，datagram 不可用
// 回退 capsule（RFC 9297，同 run_udp）。TCP 前置
// 仍走 connect_stream 的 classic CONNECT（逐连接
// 拨号，既有实现）。内存有界：会话注册表上限、
// 目的会话上限、relay/capsule 队列有界；失败原因
// 带「前置 masque」供 Swift 换组内成员重试。前置
// 自身 underlying 由 dial_quic 的 UDP 中继面承接
// （深度上限在 chain 入口校验）。

const MAX_MASQUE_FRONTS: usize = 4;
const MASQUE_FRONT_IDLE: std::time::Duration =
    std::time::Duration::from_secs(180);

type MasqueSendHalf =
    h3::client::RequestStream<h3_quinn::SendStream<Bytes>, Bytes>;
type MasqueRecvHalf =
    h3::client::RequestStream<h3_quinn::RecvStream, Bytes>;

struct MasqueFrontSession {
    send_request: tokio::sync::Mutex<
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    >,
    conn: quinn::Connection,
    _keepalive: H3Keepalive,
    /// quarter stream id -> (目的, 回程发送端)。
    routes: Arc<
        std::sync::Mutex<
            std::collections::HashMap<
                u64,
                (
                    std::net::SocketAddr,
                    mpsc::Sender<(std::net::SocketAddr, Bytes)>,
                ),
            >,
        >,
    >,
    last_used: std::sync::Mutex<std::time::Instant>,
}

impl MasqueFrontSession {
    fn touch(&self) {
        *self.last_used.lock().unwrap() = std::time::Instant::now();
    }
    fn alive(&self) -> bool {
        self.conn.close_reason().is_none()
    }
}

type MasqueFrontSlot =
    Arc<tokio::sync::Mutex<Option<Arc<MasqueFrontSession>>>>;

fn masque_fronts() -> &'static std::sync::Mutex<
    std::collections::HashMap<String, MasqueFrontSlot>,
> {
    static FRONTS: std::sync::OnceLock<
        std::sync::Mutex<
            std::collections::HashMap<String, MasqueFrontSlot>,
        >,
    > = std::sync::OnceLock::new();
    FRONTS.get_or_init(|| std::sync::Mutex::new(Default::default()))
}

pub(crate) fn clear_front_registry() {
    masque_fronts().lock().unwrap().clear();
}

/// 取或建共享 H3 会话（同配置一条，拨号串行化在
/// slot 锁内，多等待者共享结果）。
async fn masque_front_session(
    cfg: &NodeConfig,
) -> Result<Arc<MasqueFrontSession>, String> {
    let key = crate::front::config_key(cfg);
    let slot = {
        let mut fronts = masque_fronts().lock().unwrap();
        // 顺带回收：空槽/已断开/空闲且无路由的条目。
        fronts.retain(|_, slot| match slot.try_lock() {
            Ok(guard) => guard.as_ref().is_some_and(|session| {
                session.alive()
                    && !(session.routes.lock().unwrap().is_empty()
                        && session
                            .last_used
                            .lock()
                            .unwrap()
                            .elapsed()
                            > MASQUE_FRONT_IDLE)
            }),
            Err(_) => true,
        });
        if !fronts.contains_key(&key)
            && fronts.len() >= MAX_MASQUE_FRONTS
        {
            return Err(format!(
                "underlying-proxy 前置 masque 会话数达上限 {MAX_MASQUE_FRONTS}（不同前置配置过多）"
            ));
        }
        fronts
            .entry(key)
            .or_insert_with(|| {
                Arc::new(tokio::sync::Mutex::new(None))
            })
            .clone()
    };
    let mut guard = slot.lock().await;
    if let Some(session) = guard.as_ref() {
        if session.alive() {
            session.touch();
            return Ok(session.clone());
        }
        *guard = None;
    }
    let h3 = dial_h3(cfg, crate::front::test_factory())
        .await
        .map_err(|e| {
            format!("underlying-proxy 前置 masque 建连失败：{e}")
        })?;
    let routes: Arc<
        std::sync::Mutex<
            std::collections::HashMap<
                u64,
                (
                    std::net::SocketAddr,
                    mpsc::Sender<(std::net::SocketAddr, Bytes)>,
                ),
            >,
        >,
    > = Arc::new(std::sync::Mutex::new(Default::default()));
    // Datagram 回程分派：quarter stream id 路由，
    // context ID 只认 0（同 run_udp）。
    {
        let conn = h3.conn.clone();
        let routes = routes.clone();
        tokio::spawn(async move {
            while let Ok(data) = conn.read_datagram().await {
                let Some((quarter, used)) = decode_varint(&data)
                else {
                    continue;
                };
                let Some((context, used2)) =
                    decode_varint(&data[used..])
                else {
                    continue;
                };
                if context != 0 {
                    continue;
                }
                let route = routes
                    .lock()
                    .unwrap()
                    .get(&quarter)
                    .map(|(dest, tx)| (*dest, tx.clone()));
                if let Some((dest, tx)) = route {
                    // UDP 语义：回程队列满丢弃单包。
                    let _ =
                        tx.try_send((dest, data.slice(used + used2..)));
                }
            }
        });
    }
    let keepalive = h3.keepalive();
    let session = Arc::new(MasqueFrontSession {
        send_request: tokio::sync::Mutex::new(h3.send_request),
        conn: h3.conn.clone(),
        _keepalive: keepalive,
        routes,
        last_used: std::sync::Mutex::new(std::time::Instant::now()),
    });
    *guard = Some(session.clone());
    Ok(session)
}

/// 在共享会话上开一条 CONNECT-UDP 流到 dest。
/// send_request 锁只持到响应头（新目的建立串行化，
/// 超时有界）；数据面不持锁。
async fn masque_connect_udp(
    session: &Arc<MasqueFrontSession>,
    cfg: &NodeConfig,
    dest: std::net::SocketAddr,
) -> Result<(u64, MasqueSendHalf, MasqueRecvHalf), String> {
    let path =
        crate::extra::connect_udp_path(&dest.ip().to_string(), dest.port());
    let mut builder = http::Request::builder()
        .method("CONNECT")
        .uri(format!(
            "https://{}{}",
            authority(&cfg.host, current_port(cfg)),
            path
        ))
        .header("capsule-protocol", "?1");
    if let Some(auth) = auth_header(cfg) {
        builder = builder.header("proxy-authorization", auth);
    }
    let mut request = builder.body(()).map_err(|e| {
        format!("underlying-proxy 前置 masque 构造 CONNECT-UDP 失败：{e}")
    })?;
    request
        .extensions_mut()
        .insert(h3::ext::Protocol::CONNECT_UDP);
    let mut send_request = session.send_request.lock().await;
    let mut stream = tokio::time::timeout(
        IO_TIMEOUT,
        send_request.send_request(request),
    )
    .await
    .map_err(|_| {
        "underlying-proxy 前置 masque 发送 CONNECT-UDP 超时".to_string()
    })?
    .map_err(|e| {
        format!("underlying-proxy 前置 masque 发送 CONNECT-UDP 失败：{e}")
    })?;
    let response =
        tokio::time::timeout(IO_TIMEOUT, stream.recv_response())
            .await
            .map_err(|_| {
                "underlying-proxy 前置 masque CONNECT-UDP 响应超时"
                    .to_string()
            })?
            .map_err(|e| {
                format!(
                    "underlying-proxy 前置 masque CONNECT-UDP 响应失败：{e}"
                )
            })?;
    if response.status().as_u16() != 200 {
        return Err(format!(
            "underlying-proxy 前置 masque CONNECT-UDP 被拒（HTTP {}）",
            response.status().as_u16()
        ));
    }
    let quarter_stream_id = stream.id().into_inner() / 4;
    let (send, recv) = stream.split();
    Ok((quarter_stream_id, send, recv))
}

/// capsule 回程任务（服务端用 capsule 而非 datagram
/// 时）：解析有界缓冲，context 0 载荷交回程队列；
/// cancelled 置位（会话淘汰/socket drop）后退出，
/// 不留无界滞留任务。结束时摘路由。
fn spawn_masque_capsule_recv(
    session: Arc<MasqueFrontSession>,
    quarter: u64,
    dest: std::net::SocketAddr,
    mut recv: MasqueRecvHalf,
    inbound_tx: mpsc::Sender<(std::net::SocketAddr, Bytes)>,
    cancelled: Arc<std::sync::atomic::AtomicBool>,
) {
    tokio::spawn(async move {
        let mut capsule_buf: Vec<u8> = Vec::new();
        loop {
            if cancelled.load(std::sync::atomic::Ordering::SeqCst) {
                break;
            }
            let data = tokio::time::timeout(
                std::time::Duration::from_secs(5),
                recv.recv_data(),
            )
            .await;
            let mut bytes = match data {
                Err(_) => continue,
                Ok(Ok(Some(bytes))) => bytes,
                _ => break,
            };
            capsule_buf.extend_from_slice(
                &bytes.copy_to_bytes(bytes.remaining()),
            );
            if capsule_buf.len() > 1024 * 1024 {
                break;
            }
            loop {
                let Some((kind, used)) = decode_varint(&capsule_buf)
                else {
                    break;
                };
                let Some((length, used2)) =
                    decode_varint(&capsule_buf[used..])
                else {
                    break;
                };
                // length 为不可信 varint，先界内校验。
                if length > (1024 * 1024) as u64 {
                    capsule_buf.clear();
                    break;
                }
                let total = used + used2 + length as usize;
                if capsule_buf.len() < total {
                    break;
                }
                let body: Vec<u8> = capsule_buf
                    .drain(..total)
                    .skip(used + used2)
                    .collect();
                if kind == 0 {
                    if let Some((context, used3)) =
                        decode_varint(&body)
                    {
                        if context == 0 {
                            let _ = inbound_tx.try_send((
                                dest,
                                Bytes::copy_from_slice(&body[used3..]),
                            ));
                        }
                    }
                }
            }
        }
        session.routes.lock().unwrap().remove(&quarter);
    });
}

/// 经通用 masque 前置打开 UDP 中继 socket。首个
/// 目的 CONNECT-UDP 同步建立并上报失败，后续新
/// 目的（port-hopping）由发送泵异步建立。
pub(crate) async fn open_udp_relay_socket_front(
    cfg: &NodeConfig,
    target: std::net::SocketAddr,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, String> {
    if cfg.is_warp() {
        return Err(
            "underlying-proxy 前置 masque WARP 模式不走通用 CONNECT-UDP 中继"
                .into(),
        );
    }
    let session = masque_front_session(cfg).await?;
    let (socket, mut out_rx, inbound_tx) =
        crate::chain::relay_socket_pair(target);
    // 首个目的同步建立（失败带「前置 masque」上报）。
    let (quarter, send, recv) =
        masque_connect_udp(&session, cfg, target).await?;
    session.routes.lock().unwrap().insert(
        quarter,
        (target, inbound_tx.clone()),
    );
    let cancelled =
        Arc::new(std::sync::atomic::AtomicBool::new(false));
    spawn_masque_capsule_recv(
        session.clone(),
        quarter,
        target,
        recv,
        inbound_tx.clone(),
        cancelled.clone(),
    );
    // 发送泵：会话表泵内独占（目的 -> (quarter,
    // send 半部, cancelled, 最近使用)）。
    let pump_session = session.clone();
    let pump_cfg = cfg.clone();
    tokio::spawn(async move {
        let mut sessions: std::collections::HashMap<
            std::net::SocketAddr,
            (
                u64,
                MasqueSendHalf,
                Arc<std::sync::atomic::AtomicBool>,
                std::time::Instant,
            ),
        > = Default::default();
        sessions.insert(
            target,
            (quarter, send, cancelled, std::time::Instant::now()),
        );
        while let Some((dest, data)) = out_rx.recv().await {
            if data.len() > crate::front::MAX_RELAY_DATAGRAM {
                continue;
            }
            if !sessions.contains_key(&dest) {
                if sessions.len()
                    >= crate::front::MAX_FRONT_UDP_DESTS
                {
                    if let Some(old_dest) = sessions
                        .iter()
                        .min_by_key(|(_, (_, _, _, at))| *at)
                        .map(|(dest, _)| *dest)
                    {
                        if let Some((old_quarter, _, old_cancel, _)) =
                            sessions.remove(&old_dest)
                        {
                            old_cancel.store(
                                true,
                                std::sync::atomic::Ordering::SeqCst,
                            );
                            pump_session
                                .routes
                                .lock()
                                .unwrap()
                                .remove(&old_quarter);
                        }
                    }
                }
                match masque_connect_udp(&pump_session, &pump_cfg, dest)
                    .await
                {
                    Ok((quarter, send, recv)) => {
                        pump_session.routes.lock().unwrap().insert(
                            quarter,
                            (dest, inbound_tx.clone()),
                        );
                        let cancelled = Arc::new(
                            std::sync::atomic::AtomicBool::new(false),
                        );
                        spawn_masque_capsule_recv(
                            pump_session.clone(),
                            quarter,
                            dest,
                            recv,
                            inbound_tx.clone(),
                            cancelled.clone(),
                        );
                        sessions.insert(
                            dest,
                            (
                                quarter,
                                send,
                                cancelled,
                                std::time::Instant::now(),
                            ),
                        );
                    }
                    Err(_) => continue,
                }
            }
            let (quarter, send, _, last_used) =
                sessions.get_mut(&dest).unwrap();
            *last_used = std::time::Instant::now();
            let quarter = *quarter;
            let mut datagram = Vec::with_capacity(data.len() + 16);
            encode_varint(quarter, &mut datagram);
            encode_varint(0, &mut datagram); // context ID 0
            datagram.extend_from_slice(&data);
            if pump_session
                .conn
                .send_datagram(Bytes::from(datagram))
                .is_err()
            {
                // datagram 不可用回退 capsule（同 run_udp）。
                let mut capsule = Vec::with_capacity(data.len() + 8);
                encode_varint(0, &mut capsule);
                encode_varint((data.len() + 1) as u64, &mut capsule);
                encode_varint(0, &mut capsule);
                capsule.extend_from_slice(&data);
                if send.send_data(Bytes::from(capsule)).await.is_err() {
                    // 流已死：摘会话，下包重建。
                    if let Some((quarter, _, cancel, _)) =
                        sessions.remove(&dest)
                    {
                        cancel.store(
                            true,
                            std::sync::atomic::Ordering::SeqCst,
                        );
                        pump_session
                            .routes
                            .lock()
                            .unwrap()
                            .remove(&quarter);
                    }
                }
            }
            pump_session.touch();
        }
        for (_, (quarter, _, cancel, _)) in sessions.drain() {
            cancel.store(true, std::sync::atomic::Ordering::SeqCst);
            pump_session.routes.lock().unwrap().remove(&quarter);
        }
        pump_session.touch();
    });
    session.touch();
    Ok(socket)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn varint_roundtrip() {
        for value in [0u64, 1, 63, 64, 16383, 16384, 1_000_000] {
            let mut encoded = Vec::new();
            encode_varint(value, &mut encoded);
            let (decoded, used) = decode_varint(&encoded).unwrap();
            assert_eq!(decoded, value);
            assert_eq!(used, encoded.len());
        }
    }
}
