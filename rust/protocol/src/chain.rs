//! underlying-proxy 链式建连（Rust 协议侧）+ shadow-tls
//! 传输包装（dial 到节点服务器时按配置先做 shadow-tls
//! v2/v3 握手，见 shadow_tls.rs）：
//! TCP 类协议（Snell / VLESS REALITY / TrustTunnel H2）
//! 建连时先经前置节点连到目标 host:port，再在该字节流上
//! 做自身握手。前置支持 socks5 / http CONNECT / snell /
//! vless-reality / trusttunnel / masque（通用 CONNECT 与
//! WARP CONNECT-IP 内层 TCP）/ hy2 / tuic / shadowquic
//! （QUIC 流，quic_client 前置面）/
//! WireGuard / Tailscale（引擎内层栈，front.rs），
//! 嵌套深度上限 4 防环。
//! QUIC/WG 主节点带 underlying 时 UDP 数据报经前置中继
//! （open_udp_relay_socket：socks5/ss/ssr/WARP/通用
//! masque CONNECT-UDP/hy2/tuic/shadowquic/WireGuard/
//! Tailscale）；其余前置（http/snell/trusttunnel/vless/
//! trojan/vmess/anytls/h2/naive/ssh）配置校验/建连明确
//! 报错，不静默直连。

use std::future::Future;
use std::sync::Arc;
use std::pin::Pin;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use bytes::Bytes;

use crate::config::{NodeConfig, ProtocolKind};
use crate::tls_client::{tcp_connect_opts, IO_TIMEOUT};

pub type BoxStream =
    Pin<Box<dyn AsyncReadWrite + Send>>;
pub trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

const MAX_DEPTH: usize = 4;

/// 连接到 target_host:target_port：无 underlying 时直连，
/// 有则经前置节点链式建连。目标为节点服务器本身且配置
/// 启用 shadow-tls 时，在所得流上先做 shadow-tls 握手
/// 再交付（内层协议无感知）；前置节点自身的 shadow-tls
/// 在其 connect_stream/dial 递归中同样生效。
pub async fn dial_tcp(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<BoxStream, String> {
    let stream = dial_tcp_depth(cfg, target_host, target_port, 0).await?;
    if cfg.shadow_tls_enabled()
        && target_host == cfg.host
        && target_port == cfg.port
    {
        return crate::shadow_tls::wrap_stream(stream, cfg).await;
    }
    Ok(stream)
}

fn dial_tcp_depth<'a>(
    cfg: &'a NodeConfig,
    target_host: &'a str,
    target_port: u16,
    depth: usize,
) -> Pin<Box<dyn Future<Output = Result<BoxStream, String>> + Send + 'a>> {
    Box::pin(async move {
        if depth > MAX_DEPTH {
            return Err("underlying-proxy 链过深/成环（深度上限 4）".into());
        }
        let Some(underlying) = &cfg.underlying else {
            // 节点自身 interface=（bind_ip）同样生效：
            // CELLULAR 偏好回退、CELLULAR-ONLY 必需。
            if cfg.bind_required || !cfg.bind_ip.is_empty() {
                let stream = crate::tls_client::tcp_connect_bind(
                    target_host, target_port, &cfg.bind_ip,
                    cfg.bind_fallback, cfg.bind_required,
                    &cfg.ip_version,
                ).await?;
                return Ok(Box::pin(stream) as BoxStream);
            }
            let stream = tcp_connect_opts(
                target_host, target_port, cfg.tfo, &cfg.ip_version,
            ).await?;
            return Ok(Box::pin(stream) as BoxStream);
        };
        connect_via(underlying, target_host, target_port, depth + 1).await
    })
}

/// 经前置节点 `via` 连接到目标。
pub(crate) async fn connect_via(
    via: &NodeConfig,
    target_host: &str,
    target_port: u16,
    depth: usize,
) -> Result<BoxStream, String> {
    if depth > MAX_DEPTH {
        return Err(
            "underlying-proxy 链过深/成环（深度上限 4）".into(),
        );
    }
    match via.protocol {
        ProtocolKind::Direct => {
            // CELLULAR/CELLULAR-ONLY/HYBRID/NO-HYBRID/
            // DIRECT 作上一跳：直连目标，接口语义由
            // bind_ip/bind_fallback 决定（Swift 填入；
            // HYBRID 的 Multipath 仅 Swift TCP 路径，
            // Rust 路径为普通直连）。
            if via.underlying.is_some() {
                return dial_tcp_depth(
                    via, target_host, target_port, depth,
                ).await;
            }
            let stream = crate::tls_client::tcp_connect_bind(
                target_host, target_port, &via.bind_ip,
                via.bind_fallback, via.bind_required,
                &via.ip_version,
            ).await?;
            Ok(Box::pin(stream) as BoxStream)
        }
        ProtocolKind::Socks5 => {
            let mut stream =
                dial_tcp_depth(via, &via.host, via.port, depth).await?;
            if via.tls {
                // socks5-tls：TLS 层指纹/ALPN/SNI 语义同
                // TCP 类 TLS（缺省 h2,http/1.1）。
                let alpn =
                    crate::tls_client::tcp_alpn(via, None, false)?;
                let opts =
                    crate::tls_client::TlsOptions::from_node(via, alpn);
                stream = Box::pin(
                    crate::tls_client::tls_wrap(
                        stream,
                        via.tls_connect_name(),
                        &opts,
                    )
                    .await?,
                );
            }
            socks5_connect(&mut stream, via, target_host, target_port).await?;
            Ok(stream)
        }
        ProtocolKind::Http => {
            let mut stream =
                dial_tcp_depth(via, &via.host, via.port, depth).await?;
            if via.tls {
                // https 代理：ALPN 缺省只报 http/1.1。
                let alpn =
                    crate::tls_client::tcp_alpn(via, None, true)?;
                let opts =
                    crate::tls_client::TlsOptions::from_node(via, alpn);
                stream = Box::pin(
                    crate::tls_client::tls_wrap(
                        stream,
                        via.tls_connect_name(),
                        &opts,
                    )
                    .await?,
                );
            }
            http_connect(&mut stream, via, target_host, target_port).await?;
            Ok(stream)
        }
        ProtocolKind::Snell => {
            let stream =
                crate::snell::connect_stream(via, target_host, target_port)
                    .await?;
            let (read, write) = stream.split();
            Ok(Box::pin(StreamAdapter::new(read, write)))
        }
        ProtocolKind::Vless => {
            if via.reality_pbk.trim().is_empty() {
                return crate::trojan_vmess::connect_vless_stream(
                    via,
                    target_host,
                    target_port,
                )
                .await;
            }
            let stream = crate::reality_tls::connect_vless_stream(
                via,
                target_host,
                target_port,
            )
            .await?;
            let (read_half, write_half) = stream.split();
            Ok(Box::pin(tokio::io::join(read_half, write_half)))
        }
        ProtocolKind::Trusttunnel => {
            let stream = crate::trusttunnel::connect_stream(
                via,
                target_host,
                target_port,
            )
            .await?;
            let (read, write) = stream.split();
            Ok(Box::pin(StreamAdapter::new(read, write)))
        }
        ProtocolKind::Ss
        | ProtocolKind::Trojan
        | ProtocolKind::Vmess
        | ProtocolKind::Anytls
        | ProtocolKind::H2connect
        | ProtocolKind::Naive
        | ProtocolKind::Ssh
        | ProtocolKind::Ssr => {
            crate::legacy_pump::connect(via, target_host, target_port)
                .await
        }
        ProtocolKind::Masque => {
            crate::front::check_front_depth(via, depth)?;
            // WARP：CONNECT-IP 内层 TCP 会话（共享引擎）；
            // 通用：classic CONNECT 隧道。两者失败原因
            // 均带「前置」供 Swift 换组内下一成员重试。
            if via.is_warp() {
                crate::warp::connect_tcp_stream(
                    via,
                    target_host,
                    target_port,
                )
                .await
            } else {
                crate::masque::connect_stream(
                    via,
                    target_host,
                    target_port,
                )
                .await
            }
        }
        ProtocolKind::Hysteria2
        | ProtocolKind::Tuic
        | ProtocolKind::Shadowquic => {
            crate::front::check_front_depth(via, depth)?;
            crate::quic_client::connect_tcp_stream_front(
                via,
                target_host,
                target_port,
            )
            .await
        }
        ProtocolKind::Wireguard | ProtocolKind::Tailscale => {
            crate::front::check_front_depth(via, depth)?;
            crate::front::connect_tcp_stream(
                via,
                target_host,
                target_port,
            )
            .await
        }
    }
}

async fn socks5_connect(
    stream: &mut BoxStream,
    via: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    socks5_auth(stream, via).await?;
    socks5_request(stream, 0x01, target_host, target_port).await?;
    Ok(())
}

async fn socks5_auth(
    stream: &mut BoxStream,
    via: &NodeConfig,
) -> Result<(), String> {
    let has_auth = !via.username.is_empty();
    let greeting: &[u8] = if has_auth {
        &[0x05, 0x02, 0x00, 0x02]
    } else {
        &[0x05, 0x01, 0x00]
    };
    stream
        .write_all(greeting)
        .await
        .map_err(|e| format!("socks5 前置发送失败：{e}"))?;
    let mut resp = [0u8; 2];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut resp))
        .await
        .map_err(|_| "socks5 前置握手超时".to_string())?
        .map_err(|e| format!("socks5 前置握手失败：{e}"))?;
    if resp[0] != 0x05 || resp[1] == 0xFF {
        return Err("socks5 前置拒绝认证方式".into());
    }
    if resp[1] == 0x02 {
        let user = via.username.as_bytes();
        let pass = via.password.as_bytes();
        if user.len() > 255 || pass.len() > 255 {
            return Err("socks5 前置用户名/密码过长".into());
        }
        let mut auth = vec![0x01, user.len() as u8];
        auth.extend_from_slice(user);
        auth.push(pass.len() as u8);
        auth.extend_from_slice(pass);
        stream
            .write_all(&auth)
            .await
            .map_err(|e| format!("socks5 前置认证发送失败：{e}"))?;
        let mut auth_resp = [0u8; 2];
        stream
            .read_exact(&mut auth_resp)
            .await
            .map_err(|e| format!("socks5 前置认证失败：{e}"))?;
        if auth_resp[1] != 0x00 {
            return Err("socks5 前置认证被拒（用户名/密码错误）".into());
        }
    }
    Ok(())
}

/// SOCKS5 请求（cmd 0x01 CONNECT / 0x03 UDP ASSOCIATE），
/// 返回 BND 地址（host, port）。
async fn socks5_request(
    stream: &mut BoxStream,
    cmd: u8,
    target_host: &str,
    target_port: u16,
) -> Result<(String, u16), String> {
    let mut request = vec![0x05, cmd, 0x00];
    if let Ok(ip) = target_host.parse::<std::net::Ipv4Addr>() {
        request.push(0x01);
        request.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = target_host.parse::<std::net::Ipv6Addr>() {
        request.push(0x04);
        request.extend_from_slice(&ip.octets());
    } else {
        let host = target_host.as_bytes();
        if host.len() > 255 {
            return Err("socks5 目标主机名过长".into());
        }
        request.push(0x03);
        request.push(host.len() as u8);
        request.extend_from_slice(host);
    }
    request.extend_from_slice(&target_port.to_be_bytes());
    stream
        .write_all(&request)
        .await
        .map_err(|e| format!("socks5 前置 CONNECT 发送失败：{e}"))?;
    let mut head = [0u8; 4];
    tokio::time::timeout(IO_TIMEOUT, stream.read_exact(&mut head))
        .await
        .map_err(|_| "socks5 前置 CONNECT 超时".to_string())?
        .map_err(|e| format!("socks5 前置 CONNECT 失败：{e}"))?;
    if head[1] != 0x00 {
        return Err(format!(
            "socks5 前置请求被拒（cmd={cmd:#x} REP={}）",
            head[1]
        ));
    }
    let addr_len = match head[3] {
        0x01 => 4,
        0x04 => 16,
        0x03 => {
            let mut len = [0u8; 1];
            stream
                .read_exact(&mut len)
                .await
                .map_err(|e| format!("socks5 前置响应截断：{e}"))?;
            len[0] as usize
        }
        other => return Err(format!("socks5 前置响应 ATYP 未知：{other}")),
    };
    let mut rest = vec![0u8; addr_len + 2];
    stream
        .read_exact(&mut rest)
        .await
        .map_err(|e| format!("socks5 前置响应截断：{e}"))?;
    let (addr_bytes, port_bytes) = rest.split_at(addr_len);
    let host = match head[3] {
        0x01 => std::net::Ipv4Addr::new(
            addr_bytes[0], addr_bytes[1], addr_bytes[2], addr_bytes[3],
        )
        .to_string(),
        0x04 => {
            let mut octets = [0u8; 16];
            octets.copy_from_slice(addr_bytes);
            std::net::Ipv6Addr::from(octets).to_string()
        }
        _ => String::from_utf8_lossy(addr_bytes).to_string(),
    };
    Ok((host, u16::from_be_bytes([port_bytes[0], port_bytes[1]])))
}

async fn http_connect(
    stream: &mut BoxStream,
    via: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<(), String> {
    let authority = if target_host.contains(':')
        && !target_host.starts_with('[')
    {
        format!("[{target_host}]:{target_port}")
    } else {
        format!("{target_host}:{target_port}")
    };
    let mut request = format!(
        "CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\
         Proxy-Connection: keep-alive\r\n"
    );
    if !via.username.is_empty() {
        request.push_str(&format!(
            "Proxy-Authorization: {}\r\n",
            crate::trusttunnel::basic_auth_header(
                &via.username,
                &via.password
            )
        ));
    }
    request.push_str("\r\n");
    stream
        .write_all(request.as_bytes())
        .await
        .map_err(|e| format!("http 前置 CONNECT 发送失败：{e}"))?;
    // 读响应头到 \r\n\r\n（上限 64KiB）；头后字节为隧道数据，
    // 本实现要求服务端不在 200 头后同包附带数据（CONNECT
    // 语义下目标数据须等客户端先发，实际成立）。
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "http 前置 CONNECT 超时".to_string())?
            .map_err(|e| format!("http 前置 CONNECT 读取失败：{e}"))?;
        if n == 0 {
            return Err("http 前置在 CONNECT 响应前关闭".into());
        }
        buf.extend_from_slice(&chunk[..n]);
        if let Some(pos) = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let head = String::from_utf8_lossy(&buf[..pos]).into_owned();
            let status = head.lines().next().unwrap_or("");
            if !status.contains(" 200") {
                return Err(format!(
                    "http 前置 CONNECT 被拒：{}",
                    &status[..status.len().min(60)]
                ));
            }
            if pos + 4 < buf.len() {
                return Err(
                    "http 前置 CONNECT 200 头后附带数据（不支持）".into(),
                );
            }
            return Ok(());
        }
        if buf.len() > 64 * 1024 {
            return Err("http 前置 CONNECT 响应头过大".into());
        }
    }
}

// MARK: - 异步流适配器（Snell/TrustTunnel 流 -> AsyncRead/Write）

/// 块式字节流接口（read_chunk/write_all/close_write）。
/// 保留给尚未拆半部的流（REALITY 已有原生 AsyncRead/Write
/// 半部，不经此适配）；新接入的 underlying 前置应实现
/// 下面的拆分半部，避免读写共锁。
pub trait ChunkStream: Send + 'static {
    fn read_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Vec<u8>>, String>> + Send + '_>>;
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

/// 拆分后的读半部：只持有解密/接收侧状态（Snell decoder、
/// TrustTunnel RecvHalf）。read_chunk 返回 Bytes，半部内部
/// 已有 Bytes 时零拷贝交付（TrustTunnel h2/h3 DATA）。
pub trait ChunkReadHalf: Send + 'static {
    fn read_chunk(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, String>> + Send + '_>>;
}

/// 拆分后的写半部：只持有加密/发送侧状态（Snell encoder、
/// TrustTunnel SendHalf），与读半部无共享锁、无共享可变状态。
pub trait ChunkWriteHalf: Send + 'static {
    fn write_all<'a>(
        &'a mut self,
        data: &'a [u8],
    ) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>>;
    fn close_write(
        &mut self,
    ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>;
}

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// 单次 poll_write 拷贝上限：poll_write 的 buf 是借用，写入
/// future 必须 owned，故拷贝不可避免；分片到 64KiB 把单次
/// 拷贝/驻留内存封顶，也让大写与读方向更细粒度交错。
const WRITE_CHUNK: usize = 64 * 1024;

/// 把拆分读写半部适配为 AsyncRead+AsyncWrite。
///
/// 此前实现是 Arc<Mutex<整流>>：poll_read 的 future 持锁
/// 等待对端数据期间，poll_write 拿不到锁——上层协议
/// （TLS/h2 握手、双向转发）先等写完成才继续读时即死锁，
/// 至少也是写方向被读方向无限期堵住。现在读写半部各自
/// 独立所有：future 运行时把对应半部移入 future、完成时
/// 归还（Option 取放），全程无锁，读阻塞不影响写、
/// 写阻塞不影响读。
pub struct StreamAdapter<R: ChunkReadHalf, W: ChunkWriteHalf> {
    read_half: Option<R>,
    write_half: Option<W>,
    read_buf: Bytes,
    read_pos: usize,
    read_fut: Option<BoxFuture<(R, Result<Option<Bytes>, String>)>>,
    write_fut: Option<BoxFuture<(W, Result<(), String>)>>,
    write_len: usize,
    shutdown_fut: Option<BoxFuture<(W, ())>>,
    shutdown_done: bool,
    eof: bool,
}

// 半部只经 Option 取放移入/移出 future，从不做 pin 投影，
// 故 adapter 可安全 Unpin（与半部自身是否 Unpin 无关）。
impl<R: ChunkReadHalf, W: ChunkWriteHalf> Unpin
    for StreamAdapter<R, W>
{
}

impl<R: ChunkReadHalf, W: ChunkWriteHalf> StreamAdapter<R, W> {
    pub fn new(read_half: R, write_half: W) -> Self {
        Self {
            read_half: Some(read_half),
            write_half: Some(write_half),
            read_buf: Bytes::new(),
            read_pos: 0,
            read_fut: None,
            write_fut: None,
            write_len: 0,
            shutdown_fut: None,
            shutdown_done: false,
            eof: false,
        }
    }
}

impl<R: ChunkReadHalf, W: ChunkWriteHalf> AsyncRead
    for StreamAdapter<R, W>
{
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_pos)
                .min(buf.remaining());
            buf.put_slice(
                &self.read_buf[self.read_pos..self.read_pos + n],
            );
            self.read_pos += n;
            if self.read_pos == self.read_buf.len() {
                // 释放已消费块的引用，Bytes 底层缓冲及时回收。
                self.read_buf = Bytes::new();
                self.read_pos = 0;
            }
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        if self.read_fut.is_none() {
            let Some(mut half) = self.read_half.take() else {
                // 半部只可能在 read_fut 内，此处不可达；防御性 EOF。
                self.eof = true;
                return Poll::Ready(Ok(()));
            };
            self.read_fut = Some(Box::pin(async move {
                let result = half.read_chunk().await;
                (half, result)
            }));
        }
        let fut = self.read_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((half, result)) => {
                self.read_fut = None;
                self.read_half = Some(half);
                match result {
                    Ok(Some(data)) => {
                        if data.is_empty() {
                            cx.waker().wake_by_ref();
                            return Poll::Pending;
                        }
                        self.read_buf = data;
                        self.read_pos = 0;
                        self.poll_read(cx, buf)
                    }
                    Ok(None) => {
                        self.eof = true;
                        Poll::Ready(Ok(()))
                    }
                    Err(e) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        e,
                    ))),
                }
            }
        }
    }
}

impl<R: ChunkReadHalf, W: ChunkWriteHalf> AsyncWrite
    for StreamAdapter<R, W>
{
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.shutdown_fut.is_some() || self.shutdown_done {
            return Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::BrokenPipe,
                "stream adapter 已半关闭写方向",
            )));
        }
        if self.write_fut.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let Some(mut half) = self.write_half.take() else {
                return Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::BrokenPipe,
                    "stream adapter 写半部不可用",
                )));
            };
            let take = buf.len().min(WRITE_CHUNK);
            let data = buf[..take].to_vec();
            self.write_len = take;
            self.write_fut = Some(Box::pin(async move {
                let result = half.write_all(&data).await;
                (half, result)
            }));
        }
        let fut = self.write_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((half, result)) => {
                self.write_fut = None;
                self.write_half = Some(half);
                match result {
                    Ok(()) => Poll::Ready(Ok(self.write_len)),
                    Err(e) => Poll::Ready(Err(std::io::Error::new(
                        std::io::ErrorKind::Other,
                        e,
                    ))),
                }
            }
        }
    }

    fn poll_flush(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        // 在途写未完成时 flush 不能报成功（AsyncWrite 契约：
        // flush 完成意味着此前接受的数据已交付写半部）。
        if let Some(fut) = self.write_fut.as_mut() {
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((half, result)) => {
                    self.write_fut = None;
                    self.write_half = Some(half);
                    if let Err(e) = result {
                        return Poll::Ready(Err(std::io::Error::new(
                            std::io::ErrorKind::Other,
                            e,
                        )));
                    }
                }
            }
        }
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.shutdown_done {
            // 幂等：重复 shutdown 不得再次 close_write
            // （Snell 零帧 / TT END_STREAM 重复发送会被对端
            // 当协议错误或新流数据）。
            return Poll::Ready(Ok(()));
        }
        // 先排空在途写，再半关闭（写半部同一所有者串行）。
        if self.write_fut.is_some() {
            let fut = self.write_fut.as_mut().unwrap();
            match fut.as_mut().poll(cx) {
                Poll::Pending => return Poll::Pending,
                Poll::Ready((half, _)) => {
                    self.write_fut = None;
                    self.write_half = Some(half);
                }
            }
        }
        if self.shutdown_fut.is_none() {
            let Some(mut half) = self.write_half.take() else {
                return Poll::Ready(Ok(()));
            };
            self.shutdown_fut = Some(Box::pin(async move {
                half.close_write().await;
                (half, ())
            }));
        }
        let fut = self.shutdown_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready((half, ())) => {
                self.shutdown_fut = None;
                self.write_half = Some(half);
                self.shutdown_done = true;
                Poll::Ready(Ok(()))
            }
        }
    }
}

// MARK: - UDP underlying 中继面
//
// QUIC/WG 主节点带 underlying-proxy 时，UDP 数据报经
// 前置节点中继，而不是静默直连。已实现前置：
// - socks5：UDP ASSOCIATE（RFC 1928），控制连接保活；
// - ss / ssr：复用 SS UDP 会话（ssr 含 auth_aes128 形态）；
// - masque WARP：CONNECT-IP 内层 UDP 会话（warp.rs）；
// - masque 通用：CONNECT-UDP 会话（masque.rs）；
// - hy2 / tuic / shadowquic：QUIC UDP 会话
//   （quic_client.rs，shadowquic 经 UDP association
//   context 注册中继，datagram/stream 两模式同主节点）；
// - WireGuard / Tailscale：引擎内层 UDP 会话（front.rs）。
// 其余前置（http/ssh/snell/trusttunnel/vless/trojan/vmess/
// anytls/h2/naive）明确报错。socks5 前置可再
// 带 underlying（TCP 控制连接经 dial_tcp 链式）；ss/ssr
// 前置自身带 underlying 时 SS UDP 层明确报错（不嵌套
// 静默直连）；hy2/tuic/shadowquic/masque/WG 前置自身
// underlying
// 递归走本中继面，深度上限防环（front::check_front_depth）。

/// channel 型 AsyncUdpSocket：quinn 侧 try_send/poll_recv，
/// 后台泵任务与真实中继（socks5 UDP / SS UDP）对接。
struct RelayUdpSocket {
    local: std::net::SocketAddr,
    outbound: tokio::sync::mpsc::Sender<(std::net::SocketAddr, Vec<u8>)>,
    inbound: std::sync::Mutex<
        tokio::sync::mpsc::Receiver<(std::net::SocketAddr, Bytes)>,
    >,
}

impl std::fmt::Debug for RelayUdpSocket {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("RelayUdpSocket")
            .field("local", &self.local)
            .finish()
    }
}

#[derive(Debug)]
struct RelayPoller;
impl quinn::UdpPoller for RelayPoller {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for RelayUdpSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(RelayPoller)
    }
    fn try_send(
        &self,
        transmit: &quinn::udp::Transmit,
    ) -> std::io::Result<()> {
        let segment = transmit.segment_size.unwrap_or(transmit.contents.len());
        for chunk in transmit.contents.chunks(segment.max(1)) {
            if chunk.len() > crate::front::MAX_RELAY_DATAGRAM {
                return Err(std::io::Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "UDP 中继单数据报超上限",
                ));
            }
            self.outbound
                .try_send((transmit.destination, chunk.to_vec()))
                .map_err(|_| {
                    std::io::Error::new(
                        std::io::ErrorKind::WouldBlock,
                        "UDP 中继队列满/已关闭",
                    )
                })?;
        }
        Ok(())
    }
    fn poll_recv(
        &self,
        cx: &mut Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> Poll<std::io::Result<usize>> {
        let mut rx = self.inbound.lock().unwrap();
        match rx.poll_recv(cx) {
            Poll::Ready(Some((addr, data))) => {
                let n = data.len().min(bufs[0].len());
                bufs[0][..n].copy_from_slice(&data[..n]);
                meta[0] = quinn::udp::RecvMeta {
                    addr,
                    len: n,
                    stride: n,
                    ecn: None,
                    dst_ip: None,
                };
                Poll::Ready(Ok(1))
            }
            Poll::Ready(None) => Poll::Ready(Err(std::io::Error::new(
                std::io::ErrorKind::ConnectionReset,
                "UDP 中继已关闭",
            ))),
            Poll::Pending => Poll::Pending,
        }
    }
    fn local_addr(&self) -> std::io::Result<std::net::SocketAddr> {
        Ok(self.local)
    }
}

/// channel 型中继 socket 三件套：socket 本体（quinn
/// 侧 try_send/poll_recv）、出站泵接收端、回程发送端。
/// hy2/tuic/通用 masque/WG/TS 前置共用（front.rs）。
pub(crate) fn relay_socket_pair(
    target: std::net::SocketAddr,
) -> (
    Arc<dyn quinn::AsyncUdpSocket>,
    tokio::sync::mpsc::Receiver<(std::net::SocketAddr, Vec<u8>)>,
    tokio::sync::mpsc::Sender<(std::net::SocketAddr, Bytes)>,
) {
    let (out_tx, out_rx) = tokio::sync::mpsc::channel::<(
        std::net::SocketAddr,
        Vec<u8>,
    )>(crate::front::FRONT_UDP_QUEUE);
    let (in_tx, in_rx) = tokio::sync::mpsc::channel::<(
        std::net::SocketAddr,
        Bytes,
    )>(crate::front::FRONT_UDP_QUEUE);
    (
        Arc::new(RelayUdpSocket {
            local: relay_local_addr(target),
            outbound: out_tx,
            inbound: std::sync::Mutex::new(in_rx),
        }),
        out_rx,
        in_tx,
    )
}

fn relay_local_addr(target: std::net::SocketAddr) -> std::net::SocketAddr {
    if target.is_ipv6() {
        "[::1]:49152".parse().unwrap()
    } else {
        "127.0.0.1:49152".parse().unwrap()
    }
}

/// SOCKS5 UDP 头编码（RSV+FRAG=0+ATYP/ADDR/PORT）。
fn socks5_udp_encode(
    dest: std::net::SocketAddr,
    data: &[u8],
) -> Vec<u8> {
    let mut out = vec![0, 0, 0];
    match dest.ip() {
        std::net::IpAddr::V4(ip) => {
            out.push(0x01);
            out.extend_from_slice(&ip.octets());
        }
        std::net::IpAddr::V6(ip) => {
            out.push(0x04);
            out.extend_from_slice(&ip.octets());
        }
    }
    out.extend_from_slice(&dest.port().to_be_bytes());
    out.extend_from_slice(data);
    out
}

/// SOCKS5 UDP 头解码，返回（源地址，载荷）。
fn socks5_udp_decode(
    packet: &[u8],
) -> Option<(std::net::SocketAddr, &[u8])> {
    if packet.len() < 4 || packet[2] != 0 {
        return None;
    }
    let (ip, used) = match packet[3] {
        0x01 => {
            if packet.len() < 10 {
                return None;
            }
            (
                std::net::IpAddr::V4(std::net::Ipv4Addr::new(
                    packet[4], packet[5], packet[6], packet[7],
                )),
                8,
            )
        }
        0x04 => {
            if packet.len() < 22 {
                return None;
            }
            let mut octets = [0u8; 16];
            octets.copy_from_slice(&packet[4..20]);
            (std::net::IpAddr::V6(octets.into()), 20)
        }
        _ => return None,
    };
    let port = u16::from_be_bytes([packet[used], packet[used + 1]]);
    Some((
        std::net::SocketAddr::new(ip, port),
        &packet[used + 2..],
    ))
}

/// 经前置节点打开 UDP 中继 socket（目标为 QUIC 服务器地址，
/// 仅用于占位 local_addr 与 ss/ssr 泵的默认源地址）。
/// Box::pin 断递归：前置自身 underlying 递归走本函数
/// （masque/hy2/tuic/WG 前置拨号 -> 本中继面 -> 下一
/// 前置），不装箱 async future 无限大。
pub fn open_udp_relay_socket<'a>(
    via: &'a NodeConfig,
    target: std::net::SocketAddr,
) -> Pin<
    Box<
        dyn Future<
                Output = Result<Arc<dyn quinn::AsyncUdpSocket>, String>,
            > + Send
            + 'a,
    >,
> {
    Box::pin(open_udp_relay_socket_inner(via, target))
}

async fn open_udp_relay_socket_inner(
    via: &NodeConfig,
    target: std::net::SocketAddr,
) -> Result<Arc<dyn quinn::AsyncUdpSocket>, String> {
    crate::front::check_front_depth(via, 1)?;
    // WARP 前置：CONNECT-IP 内层 UDP 会话中继（共享
    // 引擎）；通用 masque：CONNECT-UDP 会话中继
    // （共享 H3 会话，masque.rs）。
    if via.protocol == ProtocolKind::Masque {
        if via.is_warp() {
            return crate::warp::open_udp_relay_socket(via, target)
                .await;
        }
        return crate::masque::open_udp_relay_socket_front(
            via, target,
        )
        .await;
    }
    if matches!(
        via.protocol,
        ProtocolKind::Hysteria2
            | ProtocolKind::Tuic
            | ProtocolKind::Shadowquic
    ) {
        return crate::quic_client::open_udp_relay_socket_front(
            via, target,
        )
        .await;
    }
    if matches!(
        via.protocol,
        ProtocolKind::Wireguard | ProtocolKind::Tailscale
    ) {
        return crate::front::open_udp_relay_socket(via, target)
            .await;
    }
    let (out_tx, mut out_rx) =
        tokio::sync::mpsc::channel::<(std::net::SocketAddr, Vec<u8>)>(256);
    let (in_tx, in_rx) =
        tokio::sync::mpsc::channel::<(std::net::SocketAddr, Bytes)>(256);
    match via.protocol {
        ProtocolKind::Direct => {
            // CELLULAR/CELLULAR-ONLY 作 QUIC 上一跳：
            // 真实 UDP socket 绑接口源地址（偏好失败
            // 回退默认、必需失败报错）。
            let bind_ip: Option<std::net::IpAddr> =
                via.bind_ip.parse().ok();
            if via.bind_required && bind_ip.is_none() {
                return Err(
                    "必需出口接口不可用（无蜂窝接口地址），不回退直连"
                        .into(),
                );
            }
            let bind: std::net::SocketAddr = match bind_ip {
                Some(ip) if ip.is_ipv6() == target.is_ipv6() => {
                    std::net::SocketAddr::new(ip, 0)
                }
                _ if target.is_ipv6() => "[::]:0".parse().unwrap(),
                _ => "0.0.0.0:0".parse().unwrap(),
            };
            let std_sock = match std::net::UdpSocket::bind(bind) {
                Ok(sock) => sock,
                Err(e) if via.bind_fallback => {
                    let fallback: std::net::SocketAddr =
                        if target.is_ipv6() {
                            "[::]:0".parse().unwrap()
                        } else {
                            "0.0.0.0:0".parse().unwrap()
                        };
                    std::net::UdpSocket::bind(fallback)
                        .map_err(|e2| format!(
                            "UDP socket 绑定失败：{e2}（接口绑定亦失败：{e}）"))?
                }
                Err(e) => {
                    return Err(format!(
                        "UDP socket 绑定失败：{e}"));
                }
            };
            let runtime = quinn::default_runtime()
                .ok_or_else(|| "quinn runtime 不可用".to_string())?;
            return runtime
                .wrap_udp_socket(std_sock)
                .map_err(|e| format!("UDP socket 包装失败：{e}"));
        }
        ProtocolKind::Socks5 => {
            let mut control = dial_tcp(via, &via.host, via.port).await?;
            socks5_auth(&mut control, via).await?;
            let (bnd_host, bnd_port) =
                socks5_request(&mut control, 0x03, "0.0.0.0", 0).await?;
            let relay_host = if bnd_host == "0.0.0.0" || bnd_host == "::" {
                via.host.clone()
            } else {
                bnd_host
            };
            let relay_addr = crate::dns_cache::lookup(&relay_host, bnd_port)
                .await?
                .into_iter()
                .next()
                .ok_or_else(|| {
                    format!("socks5 UDP 中继地址解析无结果：{relay_host}")
                })?;
            let bind: std::net::SocketAddr = if relay_addr.is_ipv6() {
                "[::]:0".parse().unwrap()
            } else {
                "0.0.0.0:0".parse().unwrap()
            };
            let socket = tokio::net::UdpSocket::bind(bind)
                .await
                .map_err(|e| format!("UDP 中继本地 socket 失败：{e}"))?;
            socket
                .connect(relay_addr)
                .await
                .map_err(|e| format!("UDP 中继 connect 失败：{e}"))?;
            let socket = Arc::new(socket);
            let send_socket = socket.clone();
            tokio::spawn(async move {
                // 控制连接保活：drop 即终止 UDP 关联。
                let _control = control;
                while let Some((dest, data)) = out_rx.recv().await {
                    let packet = socks5_udp_encode(dest, &data);
                    if send_socket.send(&packet).await.is_err() {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                let mut buf = vec![0u8; 65536];
                loop {
                    match socket.recv(&mut buf).await {
                        Ok(n) => {
                            if let Some((src, payload)) =
                                socks5_udp_decode(&buf[..n])
                            {
                                if in_tx
                                    .send((
                                        src,
                                        Bytes::copy_from_slice(payload),
                                    ))
                                    .await
                                    .is_err()
                                {
                                    break;
                                }
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
        ProtocolKind::Ss | ProtocolKind::Ssr => {
            let udp = if via.protocol == ProtocolKind::Ssr {
                crate::extra::ssr_open_udp(via).await?
            } else {
                let ss = crate::shadowsocks::SsConfig {
                    method: via.ss_method.clone(),
                    password: via.password.clone(),
                    plugin: via.ss_plugin.clone(),
                    plugin_opts: via.ss_plugin_opts.clone(),
                };
                crate::shadowsocks::open_udp(via, &ss).await?
            };
            let udp = Arc::new(udp);
            let send_udp = udp.clone();
            tokio::spawn(async move {
                while let Some((dest, data)) = out_rx.recv().await {
                    if send_udp
                        .send_to(&dest.ip().to_string(), dest.port(), &data)
                        .await
                        .is_err()
                    {
                        break;
                    }
                }
            });
            tokio::spawn(async move {
                loop {
                    match udp.recv().await {
                        Ok((host, port, data)) => {
                            let src = host
                                .parse::<std::net::IpAddr>()
                                .map(|ip| {
                                    std::net::SocketAddr::new(ip, port)
                                })
                                .unwrap_or(target);
                            if in_tx
                                .send((src, Bytes::from(data)))
                                .await
                                .is_err()
                            {
                                break;
                            }
                        }
                        Err(_) => break,
                    }
                }
            });
        }
        other => {
            return Err(format!(
                "underlying-proxy 前置 {other:?} 的 UDP 中继未实现（已实现 socks5/ss/ssr/masque 通用与 WARP/hy2/tuic/shadowquic/WireGuard/Tailscale 前置；不静默直连）"
            ));
        }
    }
    Ok(Arc::new(RelayUdpSocket {
        local: relay_local_addr(target),
        outbound: out_tx,
        inbound: std::sync::Mutex::new(in_rx),
    }))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::SocketAddr;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    fn socks_cfg(port: u16) -> NodeConfig {
        let mut cfg = NodeConfig::default();
        cfg.protocol = ProtocolKind::Socks5;
        cfg.host = "127.0.0.1".into();
        cfg.port = port;
        cfg
    }

    #[tokio::test]
    async fn socks5_underlying_loopback() {
        // 目标 echo 服务。
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
        });
        // SOCKS5 前置服务（无认证，IPv4 CONNECT）。
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut greet = [0u8; 3];
            stream.read_exact(&mut greet).await.unwrap();
            assert_eq!(greet, [5, 1, 0]);
            stream.write_all(&[5, 0]).await.unwrap();
            let mut req = [0u8; 10];
            stream.read_exact(&mut req).await.unwrap();
            assert_eq!(&req[..4], &[5, 1, 0, 1]);
            let target = SocketAddr::from((
                [req[4], req[5], req[6], req[7]],
                u16::from_be_bytes([req[8], req[9]]),
            ));
            let mut upstream =
                tokio::net::TcpStream::connect(target).await.unwrap();
            stream
                .write_all(&[5, 0, 0, 1, 127, 0, 0, 1, 0, 0])
                .await
                .unwrap();
            tokio::io::copy_bidirectional(&mut stream, &mut upstream)
                .await
                .unwrap();
        });
        let mut cfg = NodeConfig::default();
        cfg.underlying = Some(Box::new(socks_cfg(proxy_port)));
        let mut stream =
            dial_tcp(&cfg, "127.0.0.1", echo_port).await.unwrap();
        stream.write_all(b"ping").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"ping");
    }

    #[tokio::test]
    async fn http_connect_underlying_loopback() {
        let echo = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let echo_port = echo.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = echo.accept().await.unwrap();
            let mut buf = [0u8; 64];
            let n = stream.read(&mut buf).await.unwrap();
            stream.write_all(&buf[..n]).await.unwrap();
        });
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut buf = Vec::new();
            let mut chunk = [0u8; 1024];
            loop {
                let n = stream.read(&mut chunk).await.unwrap();
                buf.extend_from_slice(&chunk[..n]);
                if buf.windows(4).any(|w| w == b"\r\n\r\n") {
                    break;
                }
            }
            let text = String::from_utf8_lossy(&buf);
            assert!(text.starts_with("CONNECT 127.0.0.1:"));
            let mut upstream = tokio::net::TcpStream::connect(
                format!("127.0.0.1:{echo_port}"),
            )
            .await
            .unwrap();
            stream
                .write_all(b"HTTP/1.1 200 OK\r\n\r\n")
                .await
                .unwrap();
            tokio::io::copy_bidirectional(&mut stream, &mut upstream)
                .await
                .unwrap();
        });
        let mut under = socks_cfg(proxy_port);
        under.protocol = ProtocolKind::Http;
        let mut cfg = NodeConfig::default();
        cfg.underlying = Some(Box::new(under));
        let mut stream =
            dial_tcp(&cfg, "127.0.0.1", echo_port).await.unwrap();
        stream.write_all(b"pong").await.unwrap();
        let mut buf = [0u8; 4];
        stream.read_exact(&mut buf).await.unwrap();
        assert_eq!(&buf, b"pong");
    }

    /// 回归：读半部阻塞等待对端数据时，写方向必须能独立
    /// 完成。旧 Arc<Mutex<整流>> 实现下读 future 持锁，
    /// 写会一直等到读返回（上层等写才发数据时即死锁）。
    #[tokio::test]
    async fn adapter_write_not_blocked_by_pending_read() {
        use std::sync::atomic::{AtomicBool, Ordering};
        struct BlockingRead {
            released: std::sync::Arc<AtomicBool>,
        }
        impl ChunkReadHalf for BlockingRead {
            fn read_chunk(
                &mut self,
            ) -> Pin<
                Box<
                    dyn Future<
                            Output = Result<Option<Bytes>, String>,
                        > + Send
                        + '_,
                >,
            > {
                let released = self.released.clone();
                Box::pin(async move {
                    while !released.load(Ordering::SeqCst) {
                        tokio::time::sleep(
                            std::time::Duration::from_millis(1),
                        )
                        .await;
                    }
                    Ok(Some(Bytes::from_static(b"reply")))
                })
            }
        }
        struct FlagWrite {
            released: std::sync::Arc<AtomicBool>,
            written: std::sync::Arc<std::sync::Mutex<Vec<u8>>>,
        }
        impl ChunkWriteHalf for FlagWrite {
            fn write_all<'a>(
                &'a mut self,
                data: &'a [u8],
            ) -> Pin<
                Box<
                    dyn Future<Output = Result<(), String>>
                        + Send
                        + 'a,
                >,
            > {
                let released = self.released.clone();
                let written = self.written.clone();
                let data = data.to_vec();
                Box::pin(async move {
                    written.lock().unwrap().extend_from_slice(&data);
                    released.store(true, Ordering::SeqCst);
                    Ok(())
                })
            }
            fn close_write(
                &mut self,
            ) -> Pin<Box<dyn Future<Output = ()> + Send + '_>>
            {
                Box::pin(async {})
            }
        }
        let released = std::sync::Arc::new(AtomicBool::new(false));
        let written =
            std::sync::Arc::new(std::sync::Mutex::new(Vec::new()));
        let adapter = StreamAdapter::new(
            BlockingRead {
                released: released.clone(),
            },
            FlagWrite {
                released,
                written: written.clone(),
            },
        );
        let (mut read_half, mut write_half) = tokio::io::split(adapter);
        let reader = tokio::spawn(async move {
            let mut buf = [0u8; 5];
            read_half.read_exact(&mut buf).await.unwrap();
            buf
        });
        // 让读 future 先进入阻塞等待，再写：写必须不被堵。
        tokio::time::sleep(std::time::Duration::from_millis(20)).await;
        tokio::time::timeout(
            std::time::Duration::from_secs(2),
            write_half.write_all(b"request"),
        )
        .await
        .expect("写被 pending 读堵住（共锁死锁回归）")
        .unwrap();
        let buf = tokio::time::timeout(
            std::time::Duration::from_secs(2),
            reader,
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, b"reply");
        assert_eq!(&*written.lock().unwrap(), b"request");
    }
    #[tokio::test]
    async fn adapter_shutdown_is_idempotent() {
        use std::sync::atomic::{AtomicUsize, Ordering};
        struct EofRead;
        impl ChunkReadHalf for EofRead {
            fn read_chunk(&mut self) -> Pin<Box<dyn Future<Output = Result<Option<Bytes>, String>> + Send + '_>> {
                Box::pin(async { Ok(None) })
            }
        }
        struct CountWrite(std::sync::Arc<AtomicUsize>);
        impl ChunkWriteHalf for CountWrite {
            fn write_all<'a>(&'a mut self, _data: &'a [u8]) -> Pin<Box<dyn Future<Output = Result<(), String>> + Send + 'a>> {
                Box::pin(async { Ok(()) })
            }
            fn close_write(&mut self) -> Pin<Box<dyn Future<Output = ()> + Send + '_>> {
                self.0.fetch_add(1, Ordering::SeqCst);
                Box::pin(async {})
            }
        }
        let count = std::sync::Arc::new(AtomicUsize::new(0));
        let mut adapter = StreamAdapter::new(EofRead, CountWrite(count.clone()));
        adapter.shutdown().await.unwrap();
        adapter.shutdown().await.unwrap();
        assert_eq!(count.load(Ordering::SeqCst), 1, "重复 shutdown 不得重复 close_write");
        assert!(adapter.write_all(b"x").await.is_err());
    }
    #[test]
    fn socks5_udp_codec_and_quic_underlying_config() {
        let dest: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let packet = socks5_udp_encode(dest, b"quic-bytes");
        let (src, payload) = socks5_udp_decode(&packet).unwrap();
        assert_eq!(src, dest);
        assert_eq!(payload, b"quic-bytes");
        assert!(socks5_udp_decode(&[0, 0, 1, 1, 1, 2, 3, 4, 0, 53])
            .is_none());
        // hy2 + socks5 前置放行；hy2 + http 前置明确拒绝；
        // masque + ss 前置放行。
        let mut hy2 = NodeConfig::default();
        hy2.protocol = ProtocolKind::Hysteria2;
        hy2.host = "example.com".into();
        hy2.port = 443;
        hy2.password = "pw".into();
        hy2.underlying = Some(Box::new(socks_cfg(1080)));
        assert!(hy2.validate().is_ok(), "{:?}", hy2.validate());
        let mut http = socks_cfg(8080);
        http.protocol = ProtocolKind::Http;
        hy2.underlying = Some(Box::new(http));
        assert!(hy2
            .validate()
            .unwrap_err()
            .contains("UDP 中继未实现"));
        let mut masque = NodeConfig::default();
        masque.protocol = ProtocolKind::Masque;
        masque.host = "example.com".into();
        masque.port = 443;
        masque.underlying = Some(Box::new(socks_cfg(1080)));
        assert!(masque.validate().is_ok(), "{:?}", masque.validate());
    }

    #[tokio::test]
    async fn socks5_udp_relay_associate_loopback() {
        // UDP 中继端点（假 SOCKS5 服务端 UDP 侧）。
        let relay = tokio::net::UdpSocket::bind("127.0.0.1:0")
            .await
            .unwrap();
        let relay_port = relay.local_addr().unwrap().port();
        // TCP 控制面：无认证 + UDP ASSOCIATE。
        let proxy = tokio::net::TcpListener::bind("127.0.0.1:0")
            .await
            .unwrap();
        let proxy_port = proxy.local_addr().unwrap().port();
        tokio::spawn(async move {
            let (mut stream, _) = proxy.accept().await.unwrap();
            let mut greeting = [0u8; 3];
            stream.read_exact(&mut greeting).await.unwrap();
            stream.write_all(&[0x05, 0x00]).await.unwrap();
            let mut request = [0u8; 10];
            stream.read_exact(&mut request).await.unwrap();
            assert_eq!(request[1], 0x03, "应为 UDP ASSOCIATE");
            let mut reply = vec![0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1];
            reply.extend_from_slice(&relay_port.to_be_bytes());
            stream.write_all(&reply).await.unwrap();
            // 保活控制连接直到测试结束。
            tokio::time::sleep(std::time::Duration::from_secs(5)).await;
        });
        let via = socks_cfg(proxy_port);
        let target: SocketAddr = "203.0.113.7:443".parse().unwrap();
        let socket = open_udp_relay_socket(&via, target).await.unwrap();
        socket
            .try_send(&quinn::udp::Transmit {
                destination: target,
                ecn: None,
                contents: b"hello-quic",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let mut buf = [0u8; 2048];
        let (n, _) = tokio::time::timeout(
            std::time::Duration::from_secs(5),
            relay.recv_from(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        let (src, payload) = socks5_udp_decode(&buf[..n]).unwrap();
        assert_eq!(src, target);
        assert_eq!(payload, b"hello-quic");
    }
    /// 前置矩阵配置校验：hy2/tuic/shadowquic/WG/TS/
    /// 通用 masque 作前置放行（TCP 主节点 + QUIC/WG
    /// 主节点 UDP 中继）；无 UDP 中继面前置/WG
    /// listen-port 前置/TS 自身 underlying/超深链拒绝。
    #[test]
    fn front_matrix_config_validation() {
        let wg = r#"{"protocol":"wireguard","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","self_ip":"10.0.0.2","peers":[{"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"],"endpoint":"example.com:51820"}]}"#;
        let ts = r#"{"protocol":"tailscale","auth_key":"tskey-auth-test"}"#;
        let hy2 = r#"{"protocol":"hysteria2","host":"example.com","port":443,"password":"x"}"#;
        let tuic = r#"{"protocol":"tuic","host":"example.com","port":443,"uuid":"00000000-0000-4000-8000-000000000001","password":"x"}"#;
        let masque =
            r#"{"protocol":"masque","host":"example.com","port":443}"#;
        let sq = r#"{"protocol":"shadowquic","host":"example.com","port":443,"username":"u","password":"x","sni":"example.com"}"#;
        // TCP 主节点 + 各新前置。
        for front in [wg, ts, hy2, tuic, masque, sq] {
            NodeConfig::parse(&format!(
                r#"{{"protocol":"ss","host":"example.com","port":8388,"password":"x","ss_method":"aes-128-gcm","underlying":{front}}}"#
            ))
            .unwrap();
            // QUIC 主节点 + 各新前置（UDP 中继面）。
            NodeConfig::parse(&format!(
                r#"{{"protocol":"hysteria2","host":"example.com","port":443,"password":"x","underlying":{front}}}"#
            ))
            .unwrap();
        }
        // shadowquic 主节点 + shadowquic 前置（自身
        // underlying 经前置 UDP 中继拨号）与嵌套链
        // ss -> shadowquic -> hy2 放行。
        NodeConfig::parse(&format!(
            r#"{{"protocol":"shadowquic","host":"example.com","port":443,"username":"u","password":"x","sni":"example.com","underlying":{sq}}}"#
        ))
        .unwrap();
        NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"example.com","port":8388,"password":"x","ss_method":"aes-128-gcm","underlying":{{"protocol":"shadowquic","host":"example.com","port":443,"username":"u","password":"x","sni":"example.com","underlying":{hy2}}}}}"#
        ))
        .unwrap();
        // WG 主节点 + hy2 前置（UDP 中继面）。
        NodeConfig::parse(&format!(
            r#"{{"protocol":"wireguard","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","self_ip":"10.0.0.2","peers":[{{"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"],"endpoint":"example.com:51820"}}],"underlying":{hy2}}}"#
        ))
        .unwrap();
        // 嵌套链：ss -> hy2 -> wg（深度 2）放行。
        NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"example.com","port":8388,"password":"x","ss_method":"aes-128-gcm","underlying":{{"protocol":"hysteria2","host":"example.com","port":443,"password":"x","underlying":{wg}}}}}"#
        ))
        .unwrap();
        // QUIC 主节点 + 无 UDP 中继面前置：拒绝。
        for front in [
            r#"{"protocol":"http","host":"example.com","port":8080}"#,
            r#"{"protocol":"ssh","host":"example.com","port":22,"username":"u","password":"x"}"#,
        ] {
            let err = NodeConfig::parse(&format!(
                r#"{{"protocol":"hysteria2","host":"example.com","port":443,"password":"x","underlying":{front}}}"#
            ))
            .unwrap_err();
            assert!(err.contains("UDP 中继未实现"), "{err}");
        }
        // WG listen-port 作前置：拒绝。
        let err = NodeConfig::parse(
            r#"{"protocol":"ss","host":"example.com","port":8388,"password":"x","ss_method":"aes-128-gcm","underlying":{"protocol":"wireguard","private_key":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=","self_ip":"10.0.0.2","wg_listen_port":51821,"peers":[{"public_key":"AQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQEBAQE=","allowed_ips":["0.0.0.0/0"]}]}}"#,
        )
        .unwrap_err();
        assert!(err.contains("listen-port"), "{err}");
        // TS 前置自身带 underlying：拒绝（控制面直连）。
        let err = NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"example.com","port":8388,"password":"x","ss_method":"aes-128-gcm","underlying":{{"protocol":"tailscale","auth_key":"k","underlying":{hy2}}}}}"#
        ))
        .unwrap_err();
        assert!(err.contains("tailscale"), "{err}");
        // 超深链（5 层前置）：拒绝。
        let mut nested = hy2.to_string();
        for _ in 0..5 {
            nested = format!(
                r#"{{"protocol":"hysteria2","host":"example.com","port":443,"password":"x","underlying":{nested}}}"#
            );
        }
        let err = NodeConfig::parse(&nested).unwrap_err();
        assert!(err.contains("链过深"), "{err}");
    }

}
