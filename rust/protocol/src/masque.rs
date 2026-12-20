//! MASQUE 客户端（Surge 手册 masque 策略）：
//! - TCP：HTTP/3 CONNECT（RFC 9114）。
//! - UDP：CONNECT-UDP（RFC 9298）扩展 CONNECT，
//!   :protocol=connect-udp，路径
//!   /.well-known/masque/udp/{host}/{port}/，
//!   HTTP Datagram（RFC 9297）context ID 0 承载载荷。
//! - 认证：username/password Basic（proxy-authorization）。
//! - port-hopping：端口列表按 port-hopping-interval
//!   （默认 30 秒）轮换目标端口建连（新连接选当前窗口端口）。
//! 未与真实 MASQUE 服务端互通验证，见 docs/manual-audit.md。

use std::sync::Arc;
use std::time::{Duration, SystemTime, UNIX_EPOCH};

use bytes::{Buf, Bytes};
use tokio::sync::mpsc;

use crate::config::NodeConfig;
use crate::quic_client::{Event, EventSink, StreamCmd};
use crate::tls_client::IO_TIMEOUT;

pub fn validate_config(cfg: &NodeConfig) -> Result<(), String> {
    if cfg.host.is_empty() {
        return Err("masque 节点缺少 host".into());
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

struct Session {
    send_request:
        h3::client::SendRequest<h3_quinn::OpenStreams, Bytes>,
    conn: quinn::Connection,
    _driver: tokio::task::JoinHandle<()>,
    _endpoint: quinn::Endpoint,
}

async fn dial(cfg: &NodeConfig) -> Result<Session, String> {
    let port = current_port(cfg);
    let addrs = crate::dns_cache::lookup(&cfg.host, port).await?;
    let addr = addrs[0];
    let opts = crate::tls_client::TlsOptions {
        skip_cert_verify: cfg.skip_cert_verify,
        pin_sha256: crate::config::parse_pin_sha256(
            &cfg.pin_sha256),
        cert_der: None,
        alpn: vec![b"h3".to_vec()],
        client_random: None,
    };
    let tls = crate::tls_client::build_rustls_config(&opts);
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
    transport.datagram_receive_buffer_size(Some(1024 * 1024));
    client.transport_config(Arc::new(transport));
    let bind: std::net::SocketAddr = if addr.is_ipv6() {
        "[::]:0".parse().unwrap()
    } else {
        "0.0.0.0:0".parse().unwrap()
    };
    let endpoint = quinn::Endpoint::client(bind)
        .map_err(|e| format!("masque QUIC endpoint 失败：{e}"))?;
    let conn = tokio::time::timeout(
        IO_TIMEOUT,
        endpoint
            .connect_with(client, addr, cfg.server_name())
            .map_err(|e| format!("masque QUIC 连接发起失败：{e}"))?,
    )
    .await
    .map_err(|_| "masque QUIC 握手超时".to_string())?
    .map_err(|e| format!("masque QUIC 握手失败：{e}"))?;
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
    Ok(Session {
        send_request,
        conn,
        _driver: driver_task,
        _endpoint: endpoint,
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

pub async fn run_tcp(
    sink: EventSink,
    conn_id: u64,
    cfg: NodeConfig,
    target_host: String,
    target_port: u16,
    mut rx: mpsc::Receiver<StreamCmd>,
) {
    let result = async {
        let mut session = dial(&cfg).await?;
        let mut builder = http::Request::builder()
            .method("CONNECT")
            .uri(format!(
                "https://{}",
                authority(&target_host, target_port)
            ));
        if let Some(auth) = auth_header(&cfg) {
            builder = builder.header("proxy-authorization", auth);
        }
        let request = builder
            .body(())
            .map_err(|e| format!("masque 构造 CONNECT 失败：{e}"))?;
        let mut stream = tokio::time::timeout(
            IO_TIMEOUT,
            session.send_request.send_request(request),
        )
        .await
        .map_err(|_| "masque 发送 CONNECT 超时".to_string())?
        .map_err(|e| format!("masque 发送 CONNECT 失败：{e}"))?;
        let response = tokio::time::timeout(
            IO_TIMEOUT,
            stream.recv_response(),
        )
        .await
        .map_err(|_| "masque CONNECT 响应超时".to_string())?
        .map_err(|e| format!("masque CONNECT 响应失败：{e}"))?;
        if response.status().as_u16() != 200 {
            return Err(format!(
                "masque CONNECT 被拒（HTTP {}）",
                response.status().as_u16()
            ));
        }
        Ok::<_, String>((session, stream))
    }
    .await;
    let (_session, stream) = match result {
        Ok(pair) => pair,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    let (mut send, mut recv) = stream.split();
    sink(conn_id, Event::Connected);
    let mut write_open = true;
    loop {
        tokio::select! {
            cmd = rx.recv(), if write_open => {
                match cmd {
                    Some(StreamCmd::Data(data)) => {
                        if send.send_data(Bytes::from(data)).await.is_err() {
                            break;
                        }
                        // 背压恢复信号（此前缺失，队列满时 Swift
                        // 侧会一直等 Writable）。
                        if rx.is_empty() {
                            sink(conn_id, Event::Writable);
                        }
                    }
                    Some(StreamCmd::CloseWrite) => {
                        let _ = send.finish().await;
                        write_open = false;
                    }
                    Some(StreamCmd::Cancel) | None => {
                        break;
                    }
                }
            }
            data = recv.recv_data() => {
                match data {
                    Ok(Some(mut bytes)) if bytes.has_remaining() => {
                        let data = bytes
                            .copy_to_bytes(bytes.remaining());
                        sink(conn_id, Event::Data(data));
                    }
                    _ => break,
                }
            }
        }
    }
    sink(conn_id, Event::Closed);
}

/// QUIC varint 编码（RFC 9000 §16）。
fn encode_varint(value: u64, out: &mut Vec<u8>) {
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

fn decode_varint(data: &[u8]) -> Option<(u64, usize)> {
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
) {
    let result = async {
        let mut session = dial(&cfg).await?;
        let path = format!(
            "/.well-known/masque/udp/{}/{}/",
            target_host, target_port
        );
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
    let (session, _stream, quarter_stream_id) = match result {
        Ok(triple) => triple,
        Err(e) => {
            sink(conn_id, Event::Error(e));
            return;
        }
    };
    sink(conn_id, Event::Connected);
    let conn = session.conn.clone();
    loop {
        tokio::select! {
            payload = rx.recv() => {
                let Some(payload) = payload else { break };
                let mut datagram = Vec::with_capacity(payload.len() + 16);
                encode_varint(quarter_stream_id, &mut datagram);
                encode_varint(0, &mut datagram); // context ID 0
                datagram.extend_from_slice(&payload);
                if conn.send_datagram(Bytes::from(datagram)).is_err() {
                    sink(conn_id, Event::Error(
                        "masque UDP datagram 发送失败".into()));
                    break;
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
                    Err(_) => break,
                }
            }
        }
    }
    sink(conn_id, Event::Closed);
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
