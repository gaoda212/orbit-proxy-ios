//! 批次 D 共享 TLS 客户端辅助：仍只用 rustls（ring 后端）一套
//! 栈，tokio-rustls 仅把 rustls 接到 tokio TCP，不引入第二套
//! TLS 实现。TrustTunnel（H2 over TLS）、Tailscale 控制面
//! （/key 与 ts2021 upgrade）、DERP（TLS upgrade）共用。
//!
//! 证书校验模式：
//! - 默认 webpki-roots 公共根 + SNI 校验；
//! - skip_cert_verify：跳过链校验（签名仍校验）；
//! - pin_sha256：叶子证书 SHA-256 pin；
//! - cert_der：叶子证书 DER 与给定 DER 完全一致
//!   （TrustTunnel tt:// certificate 标签语义）。

use std::sync::Arc;
use std::time::Duration;

use tokio::io::{AsyncReadExt, AsyncWriteExt};

pub const IO_TIMEOUT: Duration = Duration::from_secs(15);

#[derive(Debug, Default, Clone)]
pub struct TlsOptions {
    pub skip_cert_verify: bool,
    pub pin_sha256: Option<[u8; 32]>,
    pub cert_der: Option<Vec<u8>>,
    pub alpn: Vec<Vec<u8>>,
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
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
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
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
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
    pin_sha256: Option<[u8; 32]>,
    cert_der: Option<Vec<u8>>,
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
        if let Some(der) = &self.cert_der {
            if end_entity.as_ref() != der.as_slice() {
                return Err(rustls::Error::General(
                    "服务端叶子证书与配置 certificate DER 不符".into(),
                ));
            }
        }
        if let Some(pin) = &self.pin_sha256 {
            use sha2::Digest;
            let hash = sha2::Sha256::digest(end_entity.as_ref());
            if hash.as_slice() != pin.as_slice() {
                return Err(rustls::Error::General(
                    "pinSHA256 与服务端证书不符".into(),
                ));
            }
        }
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
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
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
            &rustls::crypto::ring::default_provider()
                .signature_verification_algorithms,
        )
    }
    fn supported_verify_schemes(&self) -> Vec<rustls::SignatureScheme> {
        rustls::crypto::ring::default_provider()
            .signature_verification_algorithms
            .supported_schemes()
    }
}

pub fn build_rustls_config(opts: &TlsOptions) -> Arc<rustls::ClientConfig> {
    let builder = rustls::ClientConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .expect("TLS versions");
    let mut config = if opts.skip_cert_verify {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(SkipVerifier))
            .with_no_client_auth()
    } else if opts.pin_sha256.is_some() || opts.cert_der.is_some() {
        builder
            .dangerous()
            .with_custom_certificate_verifier(Arc::new(PinVerifier {
                pin_sha256: opts.pin_sha256,
                cert_der: opts.cert_der.clone(),
            }))
            .with_no_client_auth()
    } else {
        let roots = rustls::RootCertStore {
            roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
        };
        builder
            .with_root_certificates(roots)
            .with_no_client_auth()
    };
    config.alpn_protocols = opts.alpn.clone();
    Arc::new(config)
}

/// TCP 连接到 host:port（逐个尝试解析结果）。
pub async fn tcp_connect(
    host: &str,
    port: u16,
) -> Result<tokio::net::TcpStream, String> {
    let addrs: Vec<std::net::SocketAddr> =
        tokio::net::lookup_host((host, port))
            .await
            .map_err(|e| format!("解析 {host} 失败：{e}"))?
            .collect();
    if addrs.is_empty() {
        return Err(format!("解析 {host} 无结果"));
    }
    let mut last_err = String::new();
    for addr in addrs {
        match tokio::time::timeout(
            IO_TIMEOUT,
            tokio::net::TcpStream::connect(addr),
        )
        .await
        {
            Ok(Ok(stream)) => {
                let _ = stream.set_nodelay(true);
                return Ok(stream);
            }
            Ok(Err(e)) => last_err = format!("连接 {addr} 失败：{e}"),
            Err(_) => last_err = format!("连接 {addr} 超时"),
        }
    }
    Err(last_err)
}

pub type TlsStream<S = tokio::net::TcpStream> =
    tokio_rustls::client::TlsStream<S>;

/// TLS 连接：dial_host:port 建 TCP，server_name 做 SNI/校验
/// （IP 字面量时 rustls 不发 SNI，按 IP SAN 校验）。
pub async fn tls_connect(
    dial_host: &str,
    port: u16,
    server_name: &str,
    opts: &TlsOptions,
) -> Result<TlsStream, String> {
    let tcp = tcp_connect(dial_host, port).await?;
    tls_wrap(tcp, server_name, opts).await
}

pub async fn tls_wrap<S>(
    tcp: S,
    server_name: &str,
    opts: &TlsOptions,
) -> Result<TlsStream<S>, String>
where
    S: tokio::io::AsyncRead + tokio::io::AsyncWrite + Unpin,
{
    let connector =
        tokio_rustls::TlsConnector::from(build_rustls_config(opts));
    let name = rustls::pki_types::ServerName::try_from(server_name)
        .map_err(|_| format!("TLS server name 无效：{server_name}"))?
        .to_owned();
    tokio::time::timeout(IO_TIMEOUT, connector.connect(name, tcp))
        .await
        .map_err(|_| format!("TLS 握手超时：{server_name}"))?
        .map_err(|e| format!("TLS 握手失败（{server_name}）：{e}"))
}

/// HTTP/1.1 请求头读取：读到 \r\n\r\n 为止，返回 (状态码,
/// 头文本小写键 map, 头后多读的字节)。upgrade 场景服务端可能
/// 把后续协议字节与 101 头同包发出，多读字节必须交还调用方。
pub async fn read_http_head<S>(
    stream: &mut S,
) -> Result<(u16, Vec<(String, String)>, Vec<u8>), String>
where
    S: tokio::io::AsyncRead + Unpin,
{
    let mut buf: Vec<u8> = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = find_subslice(&buf, b"\r\n\r\n") {
            let head = String::from_utf8_lossy(&buf[..pos]).to_string();
            let rest = buf[pos + 4..].to_vec();
            return parse_http_head(&head).map(|(s, h)| (s, h, rest));
        }
        if buf.len() > 64 * 1024 {
            return Err("HTTP 响应头过大".into());
        }
        let n = tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
            .map_err(|_| "读取 HTTP 响应头超时".to_string())?
            .map_err(|e| format!("读取 HTTP 响应头失败：{e}"))?;
        if n == 0 {
            return Err("服务端在 HTTP 响应头前关闭连接".into());
        }
        buf.extend_from_slice(&chunk[..n]);
    }
}

pub fn parse_http_head(
    head: &str,
) -> Result<(u16, Vec<(String, String)>), String> {
    let mut lines = head.lines();
    let status_line = lines.next().ok_or("HTTP 响应为空")?;
    let status: u16 = status_line
        .split_whitespace()
        .nth(1)
        .and_then(|s| s.parse().ok())
        .ok_or_else(|| format!("HTTP 状态行无效：{status_line}"))?;
    let mut headers = Vec::new();
    for line in lines {
        if let Some((k, v)) = line.split_once(':') {
            headers.push((
                k.trim().to_ascii_lowercase(),
                v.trim().to_string(),
            ));
        }
    }
    Ok((status, headers))
}

pub fn header<'a>(
    headers: &'a [(String, String)],
    name: &str,
) -> Option<&'a str> {
    headers
        .iter()
        .find(|(k, _)| k == name)
        .map(|(_, v)| v.as_str())
}

pub fn find_subslice(haystack: &[u8], needle: &[u8]) -> Option<usize> {
    haystack
        .windows(needle.len())
        .position(|w| w == needle)
}

/// 简单 HTTP/1.1 GET（Connection: close，读到 EOF 或
/// Content-Length 满足），返回 (状态码, body)。仅用于
/// Tailscale 控制面 /key 这类小响应；不支持 chunked 之外
/// 的复杂形态时明确报错（chunked 做基础解码）。
pub async fn http1_get<S>(
    stream: &mut S,
    host_header: &str,
    path: &str,
) -> Result<(u16, Vec<u8>), String>
where
    S: tokio::io::AsyncRead + AsyncWriteExt + Unpin,
{
    let req = format!(
        "GET {path} HTTP/1.1\r\nHost: {host_header}\r\n\
         User-Agent: Orbit/0.1\r\nAccept: application/json\r\n\
         Connection: close\r\n\r\n"
    );
    stream
        .write_all(req.as_bytes())
        .await
        .map_err(|e| format!("发送 HTTP 请求失败：{e}"))?;
    let (status, headers, mut body) = read_http_head(stream).await?;
    let chunked = header(&headers, "transfer-encoding")
        .map(|v| v.to_ascii_lowercase().contains("chunked"))
        .unwrap_or(false);
    let content_length: Option<usize> =
        header(&headers, "content-length").and_then(|v| v.parse().ok());
    let mut chunk = [0u8; 8192];
    loop {
        if let Some(len) = content_length {
            if body.len() >= len {
                body.truncate(len);
                break;
            }
        }
        if chunked {
            if let Some(decoded) = try_decode_chunked(&body) {
                return Ok((status, decoded));
            }
        }
        if body.len() > 4 * 1024 * 1024 {
            return Err("HTTP 响应过大".into());
        }
        match tokio::time::timeout(IO_TIMEOUT, stream.read(&mut chunk))
            .await
        {
            Ok(Ok(0)) => break,
            Ok(Ok(n)) => body.extend_from_slice(&chunk[..n]),
            Ok(Err(e)) => {
                return Err(format!("读取 HTTP 响应失败：{e}"))
            }
            Err(_) => return Err("读取 HTTP 响应超时".into()),
        }
    }
    if chunked {
        let decoded = try_decode_chunked(&body)
            .ok_or_else(|| "chunked 响应不完整".to_string())?;
        return Ok((status, decoded));
    }
    Ok((status, body))
}

/// chunked 解码：完整（含 0 块）才返回 Some。
pub fn try_decode_chunked(data: &[u8]) -> Option<Vec<u8>> {
    let mut out = Vec::new();
    let mut pos = 0usize;
    loop {
        let line_end = find_subslice(&data[pos..], b"\r\n")? + pos;
        let size_str =
            std::str::from_utf8(&data[pos..line_end]).ok()?.trim();
        let size =
            usize::from_str_radix(size_str.split(';').next()?, 16).ok()?;
        pos = line_end + 2;
        if size == 0 {
            return Some(out);
        }
        if data.len() < pos + size + 2 {
            return None;
        }
        out.extend_from_slice(&data[pos..pos + size]);
        pos += size + 2; // 跳过块尾 CRLF
    }
}
