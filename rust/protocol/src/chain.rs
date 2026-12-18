//! underlying-proxy 链式建连（Rust 协议侧）：
//! TCP 类协议（Snell / VLESS REALITY / TrustTunnel H2）
//! 建连时先经前置节点连到目标 host:port，再在该字节流上
//! 做自身握手。前置支持 socks5 / http CONNECT / snell /
//! vless-reality / trusttunnel，嵌套深度上限 4 防环。
//! QUIC/WG/Tailscale 前置需 UDP 中继面，配置校验明确报错
//! （见 config.rs），不静默直连。

use std::future::Future;
use std::pin::Pin;
use std::sync::Arc;
use std::task::{Context, Poll};

use tokio::io::{AsyncRead, AsyncReadExt, AsyncWrite, AsyncWriteExt, ReadBuf};
use tokio::sync::Mutex;

use crate::config::{NodeConfig, ProtocolKind};
use crate::tls_client::{tcp_connect, IO_TIMEOUT};

pub type BoxStream =
    Pin<Box<dyn AsyncReadWrite + Send>>;
pub trait AsyncReadWrite: AsyncRead + AsyncWrite {}
impl<T: AsyncRead + AsyncWrite> AsyncReadWrite for T {}

const MAX_DEPTH: usize = 4;

/// 连接到 target_host:target_port：无 underlying 时直连，
/// 有则经前置节点链式建连。
pub async fn dial_tcp(
    cfg: &NodeConfig,
    target_host: &str,
    target_port: u16,
) -> Result<BoxStream, String> {
    dial_tcp_depth(cfg, target_host, target_port, 0).await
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
            let stream = tcp_connect(target_host, target_port).await?;
            return Ok(Box::pin(stream) as BoxStream);
        };
        connect_via(underlying, target_host, target_port, depth + 1).await
    })
}

/// 经前置节点 `via` 连接到目标。
async fn connect_via(
    via: &NodeConfig,
    target_host: &str,
    target_port: u16,
    depth: usize,
) -> Result<BoxStream, String> {
    match via.protocol {
        ProtocolKind::Socks5 => {
            let mut stream =
                dial_tcp_depth(via, &via.host, via.port, depth).await?;
            socks5_connect(&mut stream, via, target_host, target_port).await?;
            Ok(stream)
        }
        ProtocolKind::Http => {
            let mut stream =
                dial_tcp_depth(via, &via.host, via.port, depth).await?;
            http_connect(&mut stream, via, target_host, target_port).await?;
            Ok(stream)
        }
        ProtocolKind::Snell => {
            let stream =
                crate::snell::connect_stream(via, target_host, target_port)
                    .await?;
            Ok(Box::pin(StreamAdapter::new(stream)))
        }
        ProtocolKind::Vless => {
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
            Ok(Box::pin(StreamAdapter::new(stream)))
        }
        ProtocolKind::Hysteria2
        | ProtocolKind::Tuic
        | ProtocolKind::Masque
        | ProtocolKind::Wireguard
        | ProtocolKind::Tailscale => Err(
            "underlying-proxy 前置为 QUIC/WireGuard/Tailscale 协议时链式 TCP 未实现"
                .into(),
        ),
    }
}

async fn socks5_connect(
    stream: &mut BoxStream,
    via: &NodeConfig,
    target_host: &str,
    target_port: u16,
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
    let mut request = vec![0x05, 0x01, 0x00];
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
            "socks5 前置 CONNECT 被拒（REP={}）",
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
    Ok(())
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

// MARK: - 异步流适配器（Snell/Reality/TrustTunnel 流 -> AsyncRead/Write）

/// 块式字节流接口（read_chunk/write_all/close_write）。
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

type BoxFuture<T> = Pin<Box<dyn Future<Output = T> + Send>>;

/// 把 ChunkStream 适配为 AsyncRead+AsyncWrite（h2 客户端、
/// TLS 握手、链式建连共用）。内部 Arc<Mutex> + owned
/// future，避免自引用借用。
pub struct StreamAdapter<T: ChunkStream> {
    inner: Arc<Mutex<T>>,
    read_buf: Vec<u8>,
    read_pos: usize,
    read_fut: Option<BoxFuture<Result<Option<Vec<u8>>, String>>>,
    write_fut: Option<BoxFuture<Result<(), String>>>,
    write_len: usize,
    shutdown_fut: Option<BoxFuture<()>>,
    eof: bool,
}

impl<T: ChunkStream> StreamAdapter<T> {
    pub fn new(inner: T) -> Self {
        Self {
            inner: Arc::new(Mutex::new(inner)),
            read_buf: Vec::new(),
            read_pos: 0,
            read_fut: None,
            write_fut: None,
            write_len: 0,
            shutdown_fut: None,
            eof: false,
        }
    }
}

impl<T: ChunkStream> AsyncRead for StreamAdapter<T> {
    fn poll_read(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &mut ReadBuf<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.read_pos < self.read_buf.len() {
            let n = (self.read_buf.len() - self.read_pos).min(buf.remaining());
            buf.put_slice(&self.read_buf[self.read_pos..self.read_pos + n]);
            self.read_pos += n;
            return Poll::Ready(Ok(()));
        }
        if self.eof {
            return Poll::Ready(Ok(()));
        }
        if self.read_fut.is_none() {
            let inner = self.inner.clone();
            self.read_fut = Some(Box::pin(async move {
                let mut guard = inner.lock().await;
                guard.read_chunk().await
            }));
        }
        let fut = self.read_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(Some(data))) => {
                self.read_fut = None;
                if data.is_empty() {
                    cx.waker().wake_by_ref();
                    return Poll::Pending;
                }
                self.read_buf = data;
                self.read_pos = 0;
                self.poll_read(cx, buf)
            }
            Poll::Ready(Ok(None)) => {
                self.read_fut = None;
                self.eof = true;
                Poll::Ready(Ok(()))
            }
            Poll::Ready(Err(e)) => {
                self.read_fut = None;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e,
                )))
            }
        }
    }
}

impl<T: ChunkStream> AsyncWrite for StreamAdapter<T> {
    fn poll_write(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
        buf: &[u8],
    ) -> Poll<std::io::Result<usize>> {
        if self.write_fut.is_none() {
            if buf.is_empty() {
                return Poll::Ready(Ok(0));
            }
            let inner = self.inner.clone();
            let data = buf.to_vec();
            self.write_len = data.len();
            self.write_fut = Some(Box::pin(async move {
                let mut guard = inner.lock().await;
                guard.write_all(&data).await
            }));
        }
        let fut = self.write_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(Ok(())) => {
                self.write_fut = None;
                Poll::Ready(Ok(self.write_len))
            }
            Poll::Ready(Err(e)) => {
                self.write_fut = None;
                Poll::Ready(Err(std::io::Error::new(
                    std::io::ErrorKind::Other,
                    e,
                )))
            }
        }
    }

    fn poll_flush(
        self: Pin<&mut Self>,
        _cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        Poll::Ready(Ok(()))
    }

    fn poll_shutdown(
        mut self: Pin<&mut Self>,
        cx: &mut Context<'_>,
    ) -> Poll<std::io::Result<()>> {
        if self.shutdown_fut.is_none() {
            let inner = self.inner.clone();
            self.shutdown_fut = Some(Box::pin(async move {
                let mut guard = inner.lock().await;
                guard.close_write().await
            }));
        }
        let fut = self.shutdown_fut.as_mut().unwrap();
        match fut.as_mut().poll(cx) {
            Poll::Pending => Poll::Pending,
            Poll::Ready(()) => {
                self.shutdown_fut = None;
                Poll::Ready(Ok(()))
            }
        }
    }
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
}
