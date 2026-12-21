//! DNS-over-QUIC（RFC 9250）客户端：quinn + rustls，ALPN "doq"，
//! 双向流 + 2 字节长度前缀。同步 FFI 入口 orbit_doq_query
//! （Swift 侧在后台队列调用）。证书默认 webpki-roots 校验。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

async fn query_async(host: &str, port: u16, query: &[u8]) -> Result<Vec<u8>, String> {
    let addr: SocketAddr = if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        crate::dns_cache::lookup(host, port)
            .await
            .map_err(|e| format!("DoQ {e}"))?[0]
    };
    // TLS 配置进程级缓存：此前每查询克隆整表
    // webpki-roots 并新建会话恢复缓存。clone 共享
    // 票据 store，同服务器重复查询可走会话恢复。
    static TLS: std::sync::OnceLock<
        Result<rustls::ClientConfig, String>,
    > = std::sync::OnceLock::new();
    let tls = TLS
        .get_or_init(|| {
            let roots = rustls::RootCertStore {
                roots: webpki_roots::TLS_SERVER_ROOTS.to_vec(),
            };
            let mut tls = rustls::ClientConfig::builder_with_provider(
                Arc::new(
                    rustls::crypto::ring::default_provider(),
                ),
            )
            .with_safe_default_protocol_versions()
            .map_err(|e| format!("TLS 版本：{e}"))?
            .with_root_certificates(roots)
            .with_no_client_auth();
            tls.alpn_protocols = vec![b"doq".to_vec()];
            Ok(tls)
        })
        .clone()?;
    let quic_tls = quinn::crypto::rustls::QuicClientConfig::try_from(tls)
        .map_err(|e| format!("TLS 配置失败：{e}"))?;
    let client = quinn::ClientConfig::new(Arc::new(quic_tls));
    let bind: SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let endpoint = quinn::Endpoint::client(bind)
        .map_err(|e| format!("QUIC endpoint 创建失败：{e}"))?;
    let server_name = if host.parse::<IpAddr>().is_ok() {
        // IP 字面量无 SNI 校验名；DoQ 服务通常需域名，此处用 host 本身
        // 让 rustls 按 IP SAN 校验。
        host
    } else {
        host
    };
    let connecting = endpoint
        .connect_with(client, addr, server_name)
        .map_err(|e| format!("DoQ 连接发起失败：{e}"))?;
    let conn = tokio::time::timeout(Duration::from_secs(10), connecting)
        .await
        .map_err(|_| "DoQ 握手超时".to_string())?
        .map_err(|e| format!("DoQ 握手失败：{e}"))?;
    let (mut send, mut recv) = conn
        .open_bi()
        .await
        .map_err(|e| format!("DoQ 开流失败：{e}"))?;
    let mut framed = Vec::with_capacity(query.len() + 2);
    framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
    framed.extend_from_slice(query);
    send.write_all(&framed)
        .await
        .map_err(|e| format!("DoQ 发送失败：{e}"))?;
    let _ = send.finish();
    let mut len_buf = [0u8; 2];
    recv.read_exact(&mut len_buf)
        .await
        .map_err(|e| format!("DoQ 读长度失败：{e}"))?;
    let len = u16::from_be_bytes(len_buf) as usize;
    let mut response = vec![0u8; len];
    recv.read_exact(&mut response)
        .await
        .map_err(|e| format!("DoQ 读响应失败：{e}"))?;
    conn.close(0u32.into(), b"done");
    Ok(response)
}

/// 同步查询（自建 tokio runtime，10s 超时）。FFI 包装见 ffi.rs。
pub fn query(host: &str, port: u16, query: &[u8]) -> Result<Vec<u8>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime 创建失败：{e}"))?;
    runtime.block_on(async {
        tokio::time::timeout(Duration::from_secs(15), query_async(host, port, query))
            .await
            .map_err(|_| "DoQ 查询超时".to_string())?
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn framing_length_prefix() {
        let query = [0u8, 1, 2, 3];
        let mut framed = Vec::new();
        framed.extend_from_slice(&(query.len() as u16).to_be_bytes());
        framed.extend_from_slice(&query);
        assert_eq!(framed, vec![0, 4, 0, 1, 2, 3]);
    }
}
