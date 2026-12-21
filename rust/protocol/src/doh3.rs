//! DNS-over-HTTP/3（DoH3，RFC 8484 over HTTP/3）客户端：
//! quinn + h3，ALPN "h3"，POST application/dns-message。
//! 同步 FFI 入口 orbit_doh3_query（Swift 侧在后台队列调用）。
//! 证书默认 webpki-roots 校验；不降级到 DoH/明文——
//! 服务端不支持 HTTP/3 时明确报错。

use std::net::{IpAddr, SocketAddr};
use std::sync::Arc;
use std::time::Duration;

use bytes::{Buf, Bytes};

const MAX_RESPONSE_BYTES: usize = 64 * 1024;

async fn query_async(
    host: &str,
    port: u16,
    path: &str,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let addr: SocketAddr = if let Ok(ip) = host.parse::<IpAddr>() {
        SocketAddr::new(ip, port)
    } else {
        crate::dns_cache::lookup(host, port)
            .await
            .map_err(|e| format!("DoH3 {e}"))?[0]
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
            tls.alpn_protocols = vec![b"h3".to_vec()];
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
    let conn = tokio::time::timeout(
        Duration::from_secs(10),
        endpoint
            .connect_with(client, addr, host)
            .map_err(|e| format!("DoH3 连接发起失败：{e}"))?,
    )
    .await
    .map_err(|_| "DoH3 握手超时".to_string())?
    .map_err(|e| format!("DoH3 握手失败：{e}"))?;

    let h3_conn = h3_quinn::Connection::new(conn.clone());
    let (mut driver, mut send_request) =
        h3::client::new(h3_conn)
            .await
            .map_err(|e| format!("DoH3 HTTP/3 初始化失败：{e}"))?;
    let driver_task = tokio::spawn(async move {
        let _ = futures::future::poll_fn(|cx| driver.poll_close(cx)).await;
    });

    let authority = if port == 443 {
        host.to_string()
    } else {
        format!("{host}:{port}")
    };
    let path = if path.is_empty() { "/dns-query" } else { path };
    let request = http::Request::builder()
        .method("POST")
        .uri(format!("https://{authority}{path}"))
        .header("content-type", "application/dns-message")
        .header("accept", "application/dns-message")
        .body(())
        .map_err(|e| format!("DoH3 请求构造失败：{e}"))?;
    let mut stream = send_request
        .send_request(request)
        .await
        .map_err(|e| format!("DoH3 发送请求头失败：{e}"))?;
    stream
        .send_data(Bytes::copy_from_slice(query))
        .await
        .map_err(|e| format!("DoH3 发送查询失败：{e}"))?;
    stream
        .finish()
        .await
        .map_err(|e| format!("DoH3 结束请求流失败：{e}"))?;
    let response = stream
        .recv_response()
        .await
        .map_err(|e| format!("DoH3 接收响应头失败：{e}"))?;
    if response.status() != http::StatusCode::OK {
        return Err(format!(
            "DoH3 服务端返回 HTTP {}",
            response.status().as_u16()
        ));
    }
    let mut body = Vec::new();
    while let Some(mut chunk) = stream
        .recv_data()
        .await
        .map_err(|e| format!("DoH3 接收响应体失败：{e}"))?
    {
        if body.len() + chunk.remaining() > MAX_RESPONSE_BYTES {
            return Err("DoH3 响应超过 64KiB 上限".to_string());
        }
        body.extend_from_slice(&chunk.copy_to_bytes(chunk.remaining()));
    }
    conn.close(0u32.into(), b"done");
    driver_task.abort();
    Ok(body)
}

/// 同步查询（自建 tokio runtime，15s 超时）。FFI 包装见 ffi.rs。
pub fn query(
    host: &str,
    port: u16,
    path: &str,
    query: &[u8],
) -> Result<Vec<u8>, String> {
    let runtime = tokio::runtime::Builder::new_current_thread()
        .enable_all()
        .build()
        .map_err(|e| format!("runtime 创建失败：{e}"))?;
    runtime.block_on(async {
        tokio::time::timeout(
            Duration::from_secs(15),
            query_async(host, port, path, query),
        )
        .await
        .map_err(|_| "DoH3 查询超时".to_string())?
    })
}

#[cfg(test)]
mod tests {
    #[test]
    fn response_cap_constant() {
        assert_eq!(super::MAX_RESPONSE_BYTES, 65536);
    }
}
