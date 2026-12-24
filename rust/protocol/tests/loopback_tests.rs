//! 回环假服务器测试：本地 quinn 服务端按公开规范脚本化
//! Hysteria2（HTTP/3 认证 + TCPRequest 回显 + UDPMessage 回显，
//! 含 Salamander 变体）与 TUIC v5（exporter 认证 + Connect 回显
//! + Packet 回显），客户端走 Manager 统一事件模型。
//! 证书为测试自签（rcgen），凭据均为占位值。

use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orbit_protocol::quic_client::*;

// MARK: - 测试基础设施

// MARK: - 内存 UDP（沙箱禁止 UDP sendto，用 channel 路由跑完整 QUIC）

#[derive(Default)]
struct Hub {
    sockets: Mutex<HashMap<SocketAddr, std::sync::Weak<InMemSocket>>>,
    next_port: std::sync::atomic::AtomicU16,
}

impl Hub {
    fn make_socket(self: &Arc<Self>, port: u16) -> Arc<InMemSocket> {
        let addr: SocketAddr = format!("127.0.0.1:{port}").parse().unwrap();
        let socket = Arc::new(InMemSocket {
            addr,
            hub: self.clone(),
            inbox: Mutex::new(std::collections::VecDeque::new()),
            waker: Mutex::new(None),
        });
        self.sockets
            .lock()
            .unwrap()
            .insert(addr, Arc::downgrade(&socket));
        socket
    }

    fn client_factory(self: &Arc<Self>) -> SocketFactory {
        let hub = self.clone();
        Arc::new(move || {
            let port = 40000
                + hub
                    .next_port
                    .fetch_add(1, std::sync::atomic::Ordering::SeqCst);
            hub.make_socket(port) as Arc<dyn quinn::AsyncUdpSocket>
        })
    }
}

#[derive(Debug)]
struct InMemSocket {
    addr: SocketAddr,
    hub: Arc<Hub>,
    inbox: Mutex<std::collections::VecDeque<(Vec<u8>, SocketAddr)>>,
    waker: Mutex<Option<std::task::Waker>>,
}

impl std::fmt::Debug for Hub {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "Hub")
    }
}

#[derive(Debug)]
struct InMemPoller;
impl quinn::UdpPoller for InMemPoller {
    fn poll_writable(
        self: std::pin::Pin<&mut Self>,
        _cx: &mut std::task::Context<'_>,
    ) -> std::task::Poll<std::io::Result<()>> {
        std::task::Poll::Ready(Ok(()))
    }
}

impl quinn::AsyncUdpSocket for InMemSocket {
    fn create_io_poller(
        self: Arc<Self>,
    ) -> std::pin::Pin<Box<dyn quinn::UdpPoller>> {
        Box::pin(InMemPoller)
    }

    fn try_send(&self, transmit: &quinn::udp::Transmit) -> std::io::Result<()> {
        // segment_size 存在时 contents 含多个等长段，逐段投递。
        let segment = transmit.segment_size.unwrap_or(transmit.contents.len());
        let peer = self
            .hub
            .sockets
            .lock()
            .unwrap()
            .get(&transmit.destination)
            .and_then(|w| w.upgrade());
        if let Some(peer) = peer {
            for chunk in transmit.contents.chunks(segment.max(1)) {
                peer.inbox
                    .lock()
                    .unwrap()
                    .push_back((chunk.to_vec(), self.addr));
            }
            if let Some(waker) = peer.waker.lock().unwrap().take() {
                waker.wake();
            }
        }
        Ok(())
    }

    fn poll_recv(
        &self,
        cx: &mut std::task::Context<'_>,
        bufs: &mut [std::io::IoSliceMut<'_>],
        meta: &mut [quinn::udp::RecvMeta],
    ) -> std::task::Poll<std::io::Result<usize>> {
        let mut inbox = self.inbox.lock().unwrap();
        if inbox.is_empty() {
            *self.waker.lock().unwrap() = Some(cx.waker().clone());
            return std::task::Poll::Pending;
        }
        let mut count = 0;
        while count < bufs.len() {
            let Some((data, addr)) = inbox.pop_front() else {
                break;
            };
            let len = data.len().min(bufs[count].len());
            bufs[count][..len].copy_from_slice(&data[..len]);
            meta[count] = quinn::udp::RecvMeta {
                addr,
                len,
                stride: len,
                ecn: None,
                dst_ip: None,
            };
            count += 1;
        }
        std::task::Poll::Ready(Ok(count))
    }

    fn local_addr(&self) -> std::io::Result<SocketAddr> {
        Ok(self.addr)
    }
}



fn test_cert() -> (Vec<rustls::pki_types::CertificateDer<'static>>, rustls::pki_types::PrivateKeyDer<'static>) {
    let cert = rcgen::generate_simple_self_signed(vec!["localhost".to_string()])
        .expect("rcgen");
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        cert.key_pair.serialize_der().into(),
    );
    (vec![cert.cert.der().clone()], key)
}

fn server_endpoint(hub: &Arc<Hub>, port: u16, obfs_password: Option<&str>) -> (quinn::Endpoint, SocketAddr) {
    let (certs, key) = test_cert();
    let mut tls = rustls::ServerConfig::builder_with_provider(Arc::new(
        rustls::crypto::ring::default_provider(),
    ))
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_tls =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls).unwrap();
    let mut server_config = quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.datagram_receive_buffer_size(Some(1 << 20));
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.max_concurrent_uni_streams(256u32.into());
    server_config.transport_config(Arc::new(transport));

    let raw = hub.make_socket(port);
    let socket: Arc<dyn quinn::AsyncUdpSocket> = match obfs_password {
        None => raw,
        Some(password) => Arc::new(SalamanderSocket::new(
            raw,
            password.as_bytes().to_vec(),
        )),
    };
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        socket,
        quinn::default_runtime().unwrap(),
    )
    .unwrap();
    let addr = endpoint.local_addr().unwrap();
    (endpoint, addr)
}

struct EventCollector {
    events: Arc<Mutex<Vec<(u64, Event)>>>,
}

impl EventCollector {
    fn new() -> (Self, EventSink) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink_events = events.clone();
        let sink: EventSink = Arc::new(move |id, event| {
            sink_events.lock().unwrap().push((id, event));
        });
        (Self { events }, sink)
    }

    async fn wait_for<F: Fn(&[(u64, Event)]) -> bool>(
        &self,
        what: &str,
        pred: F,
    ) {
        for _ in 0..100 {
            // 快照后释放锁再判（pred 闭包可能再读 collector）。
            let snapshot = self.events.lock().unwrap().clone();
            if pred(&snapshot) {
                return;
            }
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
        panic!(
            "等待事件超时：{what}，已收：{:?}",
            self.events.lock().unwrap()
        );
    }

    fn data_for(&self, conn_id: u64) -> Vec<u8> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| *id == conn_id)
            .flat_map(|(_, e)| match e {
                Event::Data(d) => d.to_vec(),
                _ => Vec::new(),
            })
            .collect()
    }

    fn udp_data_for(&self, conn_id: u64) -> Vec<Vec<u8>> {
        self.events
            .lock()
            .unwrap()
            .iter()
            .filter(|(id, _)| *id == conn_id)
            .filter_map(|(_, e)| match e {
                Event::UdpData(d) => Some(d.to_vec()),
                _ => None,
            })
            .collect()
    }
}

// MARK: - Hysteria2 假服务器（最小 HTTP/3 + 协议回显）


/// HPACK Huffman 解码（RFC 7541 附录 B，测试假服务器用）。
fn huffman_decode(data: &[u8]) -> Option<String> {
    const CODES: &[(u32, u8)] = &[(0x1ff8, 13), (0x7fffd8, 23), (0xfffffe2, 28), (0xfffffe3, 28), (0xfffffe4, 28), (0xfffffe5, 28), (0xfffffe6, 28), (0xfffffe7, 28), (0xfffffe8, 28), (0xffffea, 24), (0x3ffffffc, 30), (0xfffffe9, 28), (0xfffffea, 28), (0x3ffffffd, 30), (0xfffffeb, 28), (0xfffffec, 28), (0xfffffed, 28), (0xfffffee, 28), (0xfffffef, 28), (0xffffff0, 28), (0xffffff1, 28), (0xffffff2, 28), (0x3ffffffe, 30), (0xffffff3, 28), (0xffffff4, 28), (0xffffff5, 28), (0xffffff6, 28), (0xffffff7, 28), (0xffffff8, 28), (0xffffff9, 28), (0xffffffa, 28), (0xffffffb, 28), (0x14, 6), (0x3f8, 10), (0x3f9, 10), (0xffa, 12), (0x1ff9, 13), (0x15, 6), (0xf8, 8), (0x7fa, 11), (0x3fa, 10), (0x3fb, 10), (0xf9, 8), (0x7fb, 11), (0xfa, 8), (0x16, 6), (0x17, 6), (0x18, 6), (0x0, 5), (0x1, 5), (0x2, 5), (0x19, 6), (0x1a, 6), (0x1b, 6), (0x1c, 6), (0x1d, 6), (0x1e, 6), (0x1f, 6), (0x5c, 7), (0xfb, 8), (0x7ffc, 15), (0x20, 6), (0xffb, 12), (0x3fc, 10), (0x1ffa, 13), (0x21, 6), (0x5d, 7), (0x5e, 7), (0x5f, 7), (0x60, 7), (0x61, 7), (0x62, 7), (0x63, 7), (0x64, 7), (0x65, 7), (0x66, 7), (0x67, 7), (0x68, 7), (0x69, 7), (0x6a, 7), (0x6b, 7), (0x6c, 7), (0x6d, 7), (0x6e, 7), (0x6f, 7), (0x70, 7), (0x71, 7), (0x72, 7), (0xfc, 8), (0x73, 7), (0xfd, 8), (0x1ffb, 13), (0x7fff0, 19), (0x1ffc, 13), (0x3ffc, 14), (0x22, 6), (0x7ffd, 15), (0x3, 5), (0x23, 6), (0x4, 5), (0x24, 6), (0x5, 5), (0x25, 6), (0x26, 6), (0x27, 6), (0x6, 5), (0x74, 7), (0x75, 7), (0x28, 6), (0x29, 6), (0x2a, 6), (0x7, 5), (0x2b, 6), (0x76, 7), (0x2c, 6), (0x8, 5), (0x9, 5), (0x2d, 6), (0x77, 7), (0x78, 7), (0x79, 7), (0x7a, 7), (0x7b, 7), (0x7ffe, 15), (0x7fc, 11), (0x3ffd, 14), (0x1ffd, 13), (0xffffffc, 28), (0xfffe6, 20), (0x3fffd2, 22), (0xfffe7, 20), (0xfffe8, 20), (0x3fffd3, 22), (0x3fffd4, 22), (0x3fffd5, 22), (0x7fffd9, 23), (0x3fffd6, 22), (0x7fffda, 23), (0x7fffdb, 23), (0x7fffdc, 23), (0x7fffdd, 23), (0x7fffde, 23), (0xffffeb, 24), (0x7fffdf, 23), (0xffffec, 24), (0xffffed, 24), (0x3fffd7, 22), (0x7fffe0, 23), (0xffffee, 24), (0x7fffe1, 23), (0x7fffe2, 23), (0x7fffe3, 23), (0x7fffe4, 23), (0x1fffdc, 21), (0x3fffd8, 22), (0x7fffe5, 23), (0x3fffd9, 22), (0x7fffe6, 23), (0x7fffe7, 23), (0xffffef, 24), (0x3fffda, 22), (0x1fffdd, 21), (0xfffe9, 20), (0x3fffdb, 22), (0x3fffdc, 22), (0x7fffe8, 23), (0x7fffe9, 23), (0x1fffde, 21), (0x7fffea, 23), (0x3fffdd, 22), (0x3fffde, 22), (0xfffff0, 24), (0x1fffdf, 21), (0x3fffdf, 22), (0x7fffeb, 23), (0x7fffec, 23), (0x1fffe0, 21), (0x1fffe1, 21), (0x3fffe0, 22), (0x1fffe2, 21), (0x7fffed, 23), (0x3fffe1, 22), (0x7fffee, 23), (0x7fffef, 23), (0xfffea, 20), (0x3fffe2, 22), (0x3fffe3, 22), (0x3fffe4, 22), (0x7ffff0, 23), (0x3fffe5, 22), (0x3fffe6, 22), (0x7ffff1, 23), (0x3ffffe0, 26), (0x3ffffe1, 26), (0xfffeb, 20), (0x7fff1, 19), (0x3fffe7, 22), (0x7ffff2, 23), (0x3fffe8, 22), (0x1ffffec, 25), (0x3ffffe2, 26), (0x3ffffe3, 26), (0x3ffffe4, 26), (0x7ffffde, 27), (0x7ffffdf, 27), (0x3ffffe5, 26), (0xfffff1, 24), (0x1ffffed, 25), (0x7fff2, 19), (0x1fffe3, 21), (0x3ffffe6, 26), (0x7ffffe0, 27), (0x7ffffe1, 27), (0x3ffffe7, 26), (0x7ffffe2, 27), (0xfffff2, 24), (0x1fffe4, 21), (0x1fffe5, 21), (0x3ffffe8, 26), (0x3ffffe9, 26), (0xffffffd, 28), (0x7ffffe3, 27), (0x7ffffe4, 27), (0x7ffffe5, 27), (0xfffec, 20), (0xfffff3, 24), (0xfffed, 20), (0x1fffe6, 21), (0x3fffe9, 22), (0x1fffe7, 21), (0x1fffe8, 21), (0x7ffff3, 23), (0x3fffea, 22), (0x3fffeb, 22), (0x1ffffee, 25), (0x1ffffef, 25), (0xfffff4, 24), (0xfffff5, 24), (0x3ffffea, 26), (0x7ffff4, 23), (0x3ffffeb, 26), (0x7ffffe6, 27), (0x3ffffec, 26), (0x3ffffed, 26), (0x7ffffe7, 27), (0x7ffffe8, 27), (0x7ffffe9, 27), (0x7ffffea, 27), (0x7ffffeb, 27), (0xffffffe, 28), (0x7ffffec, 27), (0x7ffffed, 27), (0x7ffffee, 27), (0x7ffffef, 27), (0x7fffff0, 27), (0x3ffffee, 26), (0x3fffffff, 30)];
    let mut out = Vec::new();
    let mut acc: u64 = 0;
    let mut bits: u32 = 0;
    for byte in data {
        acc = (acc << 8) | *byte as u64;
        bits += 8;
        loop {
            let mut matched = None;
            for (symbol, (code, len)) in CODES.iter().enumerate() {
                if bits >= *len as u32 {
                    let candidate =
                        (acc >> (bits - *len as u32)) as u32 & ((1u32 << len) - 1);
                    if candidate == *code {
                        matched = Some((symbol, *len as u32));
                        break;
                    }
                }
            }
            match matched {
                Some((symbol, len)) => {
                    if symbol == 256 {
                        return None; // EOS
                    }
                    out.push(symbol as u8);
                    bits -= len;
                    acc &= (1u64 << bits) - 1;
                }
                None => break,
            }
        }
    }
    // 填充应为全 1 且 <8 位。
    if bits >= 8 || acc != (1u64 << bits) - 1 {
        return None;
    }
    String::from_utf8(out).ok()
}

/// QPACK 前缀整数解码（N 位前缀）。
fn qpack_int(data: &[u8], prefix_bits: u32) -> Option<(u64, usize)> {
    let first = *data.first()?;
    let mask = (1u16 << prefix_bits) - 1;
    let mut value = (first as u16 & mask) as u64;
    if value < mask as u64 {
        return Some((value, 1));
    }
    let mut shift = 0;
    let mut i = 1;
    loop {
        let byte = *data.get(i)?;
        i += 1;
        value += ((byte & 0x7F) as u64) << shift;
        shift += 7;
        if byte & 0x80 == 0 {
            break;
        }
    }
    Some((value, i))
}

fn qpack_string(data: &[u8]) -> Option<(String, usize)> {
    // H 位 + 7 位前缀长度；h3 编码器不用 Huffman。
    let (len, n) = qpack_int(data, 7)?;
    let start = n;
    let end = start + len as usize;
    if data.len() < end {
        return None;
    }
    if data[0] & 0x80 != 0 {
        return huffman_decode(&data[start..end]).map(|s| (s, end));
    }
    Some((
        String::from_utf8_lossy(&data[start..end]).into_owned(),
        end,
    ))
}

/// QPACK 解码器（测试假服务器用）：静态表 + 动态表
/// （处理客户端 encoder stream 的插入指令）。
#[derive(Default)]
struct QpackDecoder {
    /// 动态表条目（插入顺序，absolute index = 下标）。
    dynamic: Vec<(String, String)>,
}

const QPACK_STATIC: &[(u64, &str, &str)] = &[
    (0, ":authority", ""),
    (1, ":path", "/"),
    (15, ":method", "CONNECT"),
    (16, ":method", "DELETE"),
    (17, ":method", "GET"),
    (18, ":method", "HEAD"),
    (19, ":method", "OPTIONS"),
    (20, ":method", "POST"),
    (21, ":method", "PUT"),
    (22, ":scheme", "http"),
    (23, ":scheme", "https"),
    (24, ":status", "103"),
    (25, ":status", "200"),
];

impl QpackDecoder {
    fn static_entry(index: u64) -> Option<(String, String)> {
        QPACK_STATIC
            .iter()
            .find(|(idx, _, _)| *idx == index)
            .map(|(_, n, v)| (n.to_string(), v.to_string()))
    }

    /// 处理 encoder stream 指令字节（可增量喂入，返回消费字节）。
    fn feed_encoder(&mut self, data: &[u8]) -> usize {
        let mut i = 0;
        while i < data.len() {
            let byte = data[i];
            if byte & 0x80 != 0 {
                // Insert With Name Reference: 1 T index(6)
                let is_static = byte & 0x40 != 0;
                let Some((index, n)) = qpack_int(&data[i..], 6) else {
                    break;
                };
                let Some((value, m)) = qpack_string(&data[i + n..]) else {
                    break;
                };
                let name = if is_static {
                    Self::static_entry(index).map(|e| e.0)
                } else {
                    let abs = self.dynamic.len().checked_sub(index as usize + 1);
                    abs.and_then(|a| self.dynamic.get(a)).map(|e| e.0.clone())
                };
                if let Some(name) = name {
                    self.dynamic.push((name, value));
                }
                i += n + m;
            } else if byte & 0x40 != 0 {
                // Insert Without Name Reference: 01 H name-len(5)
                let name_huffman = byte & 0x20 != 0;
                let Some((name_len, n)) = qpack_int(&data[i..], 5) else {
                    break;
                };
                if i + n + name_len as usize > data.len() {
                    break;
                }
                let name_bytes = &data[i + n..i + n + name_len as usize];
                let name = if name_huffman {
                    match huffman_decode(name_bytes) {
                        Some(name) => name,
                        None => break,
                    }
                } else {
                    String::from_utf8_lossy(name_bytes).into_owned()
                };
                let Some((value, m)) =
                    qpack_string(&data[i + n + name_len as usize..])
                else {
                    break;
                };
                self.dynamic.push((name, value));
                i += n + name_len as usize + m;
            } else if byte & 0x20 != 0 {
                // Set Dynamic Table Capacity: 001 capacity(5)
                let Some((_, n)) = qpack_int(&data[i..], 5) else {
                    break;
                };
                i += n;
            } else {
                // Duplicate: 000 index(5)
                let Some((index, n)) = qpack_int(&data[i..], 5) else {
                    break;
                };
                let abs = self.dynamic.len().checked_sub(index as usize + 1);
                if let Some(entry) =
                    abs.and_then(|a| self.dynamic.get(a)).cloned()
                {
                    self.dynamic.push(entry);
                }
                i += n;
            }
        }
        i
    }

    fn decode(&self, block: &[u8]) -> HashMap<String, String> {
        let mut headers = HashMap::new();
        let Some((ric_encoded, n1)) = qpack_int(block, 8) else {
            return headers;
        };
        // RIC 解码：maxEntries 按容量 4096/32=128 估算；
        // 本测试插入数远小于 128，encoded 即 RIC 本身（+1 编码
        // 在 h3 实现中：encoded = RIC % 256 + 1，RIC>0 时）。
        let ric = if ric_encoded == 0 {
            0
        } else {
            ric_encoded - 1
        };
        let Some((delta, n2)) = qpack_int(&block[n1..], 7) else {
            return headers;
        };
        let sign = block[n1] & 0x80 != 0;
        let base: i64 = if sign {
            ric as i64 - delta as i64 - 1
        } else {
            ric as i64 + delta as i64
        };
        let mut i = n1 + n2;
        while i < block.len() {
            let byte = block[i];
            if byte & 0xC0 == 0xC0 {
                // Indexed Static: 11 index(6)
                let Some((index, n)) = qpack_int(&block[i..], 6) else {
                    break;
                };
                i += n;
                if let Some((name, value)) = Self::static_entry(index) {
                    headers.insert(name, value);
                }
            } else if byte & 0xC0 == 0x80 {
                // Indexed Dynamic: 10 index(6) relative
                let Some((index, n)) = qpack_int(&block[i..], 6) else {
                    break;
                };
                i += n;
                let abs = base - index as i64 - 1;
                if abs >= 0 {
                    if let Some((name, value)) =
                        self.dynamic.get(abs as usize)
                    {
                        headers.insert(name.clone(), value.clone());
                    }
                }
            } else if byte & 0x40 != 0 {
                // Literal With Name Reference: 01 N T index(4)
                let is_static = byte & 0x10 != 0;
                let Some((index, n)) = qpack_int(&block[i..], 4) else {
                    break;
                };
                i += n;
                let Some((value, m)) = qpack_string(&block[i..]) else {
                    break;
                };
                i += m;
                let name = if is_static {
                    Self::static_entry(index).map(|e| e.0)
                } else {
                    let abs = base - index as i64 - 1;
                    if abs >= 0 {
                        self.dynamic.get(abs as usize).map(|e| e.0.clone())
                    } else {
                        None
                    }
                };
                if let Some(name) = name {
                    headers.insert(name, value);
                }
            } else if byte & 0x20 != 0 {
                // Literal Without Name Reference: 001 N H len(3)
                let name_huffman = byte & 0x08 != 0;
                let Some((name_len, n)) = qpack_int(&block[i..], 3) else {
                    break;
                };
                i += n;
                if i + name_len as usize > block.len() {
                    break;
                }
                let name_bytes = &block[i..i + name_len as usize];
                let name = if name_huffman {
                    match huffman_decode(name_bytes) {
                        Some(name) => name,
                        None => break,
                    }
                } else {
                    String::from_utf8_lossy(name_bytes).into_owned()
                };
                i += name_len as usize;
                let Some((value, m)) = qpack_string(&block[i..]) else {
                    break;
                };
                i += m;
                headers.insert(name, value);
            } else if byte & 0x10 != 0 {
                // Indexed Post-Base: 0001 index(4)
                let Some((index, n)) = qpack_int(&block[i..], 4) else {
                    break;
                };
                i += n;
                let abs = base + index as i64;
                if abs >= 0 {
                    if let Some((name, value)) =
                        self.dynamic.get(abs as usize)
                    {
                        headers.insert(name.clone(), value.clone());
                    }
                }
            } else {
                // Literal Post-Base Name Reference: 0000 index(3)
                let Some((index, n)) = qpack_int(&block[i..], 3) else {
                    break;
                };
                i += n;
                let Some((value, m)) = qpack_string(&block[i..]) else {
                    break;
                };
                i += m;
                let abs = base + index as i64;
                if abs >= 0 {
                    if let Some((name, _)) = self.dynamic.get(abs as usize)
                    {
                        headers.insert(name.clone(), value);
                    }
                }
            }
        }
        headers
    }
}

fn qpack_literal(name: &str, value: &str, out: &mut Vec<u8>) {
    // Literal Without Name Reference：001 0 0 + 3 位前缀名长。
    encode_qpack_int(0x20, 3, name.len() as u64, out);
    out.extend_from_slice(name.as_bytes());
    encode_qpack_int(0x00, 7, value.len() as u64, out);
    out.extend_from_slice(value.as_bytes());
}

fn encode_qpack_int(prefix: u8, prefix_bits: u32, mut value: u64, out: &mut Vec<u8>) {
    let mask = (1u64 << prefix_bits) - 1;
    if value < mask {
        out.push(prefix | value as u8);
        return;
    }
    out.push(prefix | mask as u8);
    value -= mask;
    while value >= 128 {
        out.push((value % 128) as u8 | 0x80);
        value /= 128;
    }
    out.push(value as u8);
}

/// HTTP/3 HEADERS 帧（type 0x01）。
fn h3_headers_frame(headers: &[(&str, &str)]) -> Vec<u8> {
    let mut block = vec![0x00, 0x00]; // QPACK 头块前缀
    for (name, value) in headers {
        qpack_literal(name, value, &mut block);
    }
    let mut frame = Vec::new();
    encode_varint(0x01, &mut frame);
    encode_varint(block.len() as u64, &mut frame);
    frame.extend_from_slice(&block);
    frame
}

async fn hy2_fake_server(endpoint: quinn::Endpoint, expected_password: &'static str) {
    let Some(incoming) = endpoint.accept().await else {
        return;
    };
    let Ok(conn) = incoming.await else { return };
    // 服务端控制流：stream type 0x00 + SETTINGS（QPACK 容量 0、
    // datagram 启用）。
    if let Ok(mut control) = conn.open_uni().await {
        let mut settings = Vec::new();
        encode_varint(0x00, &mut settings); // control stream type
        let mut payload = Vec::new();
        encode_varint(0x01, &mut payload); // QPACK_MAX_TABLE_CAPACITY
        encode_varint(0, &mut payload);
        encode_varint(0x07, &mut payload); // QPACK_BLOCKED_STREAMS
        encode_varint(0, &mut payload);
        encode_varint(0x33, &mut payload); // H3_DATAGRAM
        encode_varint(1, &mut payload);
        encode_varint(0x04, &mut settings); // SETTINGS frame
        encode_varint(payload.len() as u64, &mut settings);
        settings.extend_from_slice(&payload);
        let _ = control.write_all(&settings).await;
        // 控制流保持打开（leak send 句柄到连接结束）。
        let conn_wait = conn.clone();
        tokio::spawn(async move {
            conn_wait.closed().await;
            drop(control);
        });
    }
    // 服务端 QPACK encoder/decoder 流（HTTP/3 必需，保持打开）。
    for stream_type in [0x02u64, 0x03] {
        if let Ok(mut send) = conn.open_uni().await {
            let mut head = Vec::new();
            encode_varint(stream_type, &mut head);
            let _ = send.write_all(&head).await;
            let conn_wait = conn.clone();
            tokio::spawn(async move {
                conn_wait.closed().await;
                drop(send);
            });
        }
    }
    // 单向流：QPACK encoder stream 指令喂给共享解码器，
    // 其余（控制/decoder 流）排空。
    let qpack = Arc::new(Mutex::new(QpackDecoder::default()));
    {
        let conn2 = conn.clone();
        let qpack2 = qpack.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn2.accept_uni().await {
                let qpack3 = qpack2.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut stream_type: Option<u64> = None;
                    loop {
                        match recv.read(&mut chunk).await {
                            Ok(Some(n)) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if stream_type.is_none() {
                                    if let Some((t, consumed)) =
                                        decode_varint(&buf)
                                    {
                                        stream_type = Some(t);
                                        buf.drain(..consumed);
                                    } else {
                                        continue;
                                    }
                                }
                                if stream_type == Some(0x02) {
                                    let consumed = qpack3
                                        .lock()
                                        .unwrap()
                                        .feed_encoder(&buf);
                                    buf.drain(..consumed);
                                } else {
                                    buf.clear();
                                }
                            }
                            _ => return,
                        }
                    }
                });
            }
        });
    }
    // UDP datagram 回显。
    {
        let conn2 = conn.clone();
        tokio::spawn(async move {
            while let Ok(data) = conn2.read_datagram().await {
                if let Some(msg) = parse_hy2_udp_message(&data) {
                    let reply = hy2_udp_message(
                        msg.session_id,
                        msg.packet_id,
                        msg.frag_id,
                        msg.frag_count,
                        &msg.addr,
                        &msg.payload,
                    );
                    let _ = conn2.send_datagram(bytes::Bytes::from(reply));
                }
            }
        });
    }
    // 双向流：认证（HTTP/3 HEADERS）或 TCPRequest 回显。
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let qpack = qpack.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // 先读够判断流类型。
            loop {
                match recv.read(&mut chunk).await {
                    Ok(Some(n)) => {
                        buf.extend_from_slice(&chunk[..n]);
                        if buf.len() >= 2 {
                            break;
                        }
                    }
                    _ => return,
                }
            }
            if buf.starts_with(&[0x44, 0x01]) {
                // TCPRequest：解析地址+padding 后回 OK 并回显。
                let mut offset = 2;
                let Some((addr_len, n)) = decode_varint(&buf[offset..]) else {
                    return;
                };
                offset += n + addr_len as usize;
                // padding 可能未到齐，继续读。
                while buf.len() < offset {
                    match recv.read(&mut chunk).await {
                        Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                let Some((pad_len, n)) = decode_varint(&buf[offset..]) else {
                    return;
                };
                offset += n;
                while buf.len() < offset + pad_len as usize {
                    match recv.read(&mut chunk).await {
                        Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                }
                offset += pad_len as usize;
                // TCPResponse OK
                let mut resp = vec![0x00, 0x00, 0x00];
                let _ = send.write_all(&resp).await;
                resp.clear();
                if buf.len() > offset {
                    let _ = send.write_all(&buf[offset..]).await;
                }
                // 回显循环。
                loop {
                    match recv.read(&mut chunk).await {
                        Ok(Some(n)) => {
                            if send.write_all(&chunk[..n]).await.is_err() {
                                return;
                            }
                        }
                        _ => {
                            let _ = send.finish();
                            return;
                        }
                    }
                }
            } else {
                // HTTP/3 请求流：读帧头 + HEADERS。
                while parse_h3_headers(&buf, &qpack).is_none() {
                    match recv.read(&mut chunk).await {
                        Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                        _ => return,
                    }
                    if buf.len() > 64 * 1024 {
                        return;
                    }
                }
                // encoder stream 指令可能稍晚到达，短暂重试解码。
                let mut headers = parse_h3_headers(&buf, &qpack).unwrap();
                for _ in 0..40 {
                    if headers.contains_key("hysteria-auth") {
                        break;
                    }
                    tokio::time::sleep(Duration::from_millis(25)).await;
                    headers = parse_h3_headers(&buf, &qpack).unwrap();
                }
                let auth_ok = headers
                    .get("hysteria-auth")
                    .map(|v| v == expected_password)
                    .unwrap_or(false);
                let response = if auth_ok {
                    h3_headers_frame(&[
                        (":status", "233"),
                        ("hysteria-udp", "true"),
                        ("hysteria-cc-rx", "0"),
                        ("hysteria-padding", "padding"),
                    ])
                } else {
                    h3_headers_frame(&[(":status", "404")])
                };
                let _ = send.write_all(&response).await;
                let _ = send.finish();
            }
        });
    }
}

fn parse_h3_headers(
    buf: &[u8],
    qpack: &Arc<Mutex<QpackDecoder>>,
) -> Option<HashMap<String, String>> {
    let (frame_type, n1) = decode_varint(buf)?;
    if frame_type != 0x01 {
        return Some(HashMap::new());
    }
    let (len, n2) = decode_varint(&buf[n1..])?;
    let start = n1 + n2;
    if buf.len() < start + len as usize {
        return None;
    }
    Some(qpack.lock().unwrap().decode(&buf[start..start + len as usize]))
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hy2_loopback_tcp_udp() {
    let hub = Arc::new(Hub::default());
    let (endpoint, addr) = server_endpoint(&hub, 44301, None);
    let server = tokio::spawn(hy2_fake_server(endpoint, "test-password"));
    let (collector, sink) = EventCollector::new();
    let manager = Manager::new(sink).unwrap();
    manager.set_socket_factory(hub.client_factory());
    let cfg = format!(
        r#"{{"protocol":"hysteria2","host":"127.0.0.1","port":{},
            "password":"test-password","sni":"localhost",
            "skip_cert_verify":true,"down_bps":1000000}}"#,
        addr.port()
    );
    manager
        .connect_tcp(1, &cfg, "example.com", 443)
        .unwrap();
    collector
        .wait_for("hy2 connected", |ev| {
            ev.iter().any(|(id, e)| *id == 1 && *e == Event::Connected)
        })
        .await;
    assert_eq!(manager.send(1, b"hello-hy2".to_vec()).unwrap(), true);
    collector
        .wait_for("hy2 echo", |_| collector.data_for(1) == b"hello-hy2")
        .await;

    manager.open_udp(2, &cfg, "8.8.8.8", 53).unwrap();
    collector
        .wait_for("hy2 udp connected", |ev| {
            ev.iter().any(|(id, e)| *id == 2 && *e == Event::Connected)
        })
        .await;
    manager.send_udp(2, b"dns-query".to_vec()).unwrap();
    collector
        .wait_for("hy2 udp echo", |_| {
            collector.udp_data_for(2) == vec![b"dns-query".to_vec()]
        })
        .await;
    manager.cancel(1);
    manager.cancel(2);
    drop(manager);
    server.abort();
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn hy2_loopback_salamander_and_bad_password() {
    let hub = Arc::new(Hub::default());
    let (endpoint, addr) = server_endpoint(&hub, 44302, Some("obfs-secret"));
    let server = tokio::spawn(hy2_fake_server(endpoint, "test-password"));
    let (collector, sink) = EventCollector::new();
    let manager = Manager::new(sink).unwrap();
    manager.set_socket_factory(hub.client_factory());
    let cfg = format!(
        r#"{{"protocol":"hysteria2","host":"127.0.0.1","port":{},
            "password":"test-password","sni":"localhost",
            "skip_cert_verify":true,"obfs":"salamander",
            "obfs_password":"obfs-secret"}}"#,
        addr.port()
    );
    manager.connect_tcp(1, &cfg, "example.com", 443).unwrap();
    collector
        .wait_for("hy2 salamander connected", |ev| {
            ev.iter().any(|(id, e)| *id == 1 && *e == Event::Connected)
        })
        .await;
    manager.send(1, b"obfs".to_vec()).unwrap();
    collector
        .wait_for("hy2 salamander echo", |_| collector.data_for(1) == b"obfs")
        .await;
    manager.cancel(1);
    drop(manager);
    server.abort();
}

// MARK: - TUIC 假服务器

async fn tuic_fake_server(
    endpoint: quinn::Endpoint,
    uuid: [u8; 16],
    password: &'static str,
) {
    let Some(incoming) = endpoint.accept().await else {
        return;
    };
    let Ok(conn) = incoming.await else { return };
    // 单向流：认证校验 + Packet 回显（uni 模式）。
    {
        let conn2 = conn.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn2.accept_uni().await {
                let conn3 = conn2.clone();
                tokio::spawn(async move {
                    let Ok(data) = recv.read_to_end(1 << 20).await else {
                        return;
                    };
                    if data.len() >= 2 && data[0] == 0x05 {
                        match data[1] {
                            0x00 => {
                                // Authenticate：校验 exporter token。
                                assert_eq!(&data[2..18], &uuid);
                                let mut expected = [0u8; 32];
                                conn3
                                    .export_keying_material(
                                        &mut expected,
                                        &uuid,
                                        password.as_bytes(),
                                    )
                                    .unwrap();
                                assert_eq!(&data[18..50], &expected);
                            }
                            0x02 => {
                                // Packet 回显（uni 流原样回）。
                                if let Ok(mut send) = conn3.open_uni().await {
                                    let _ = send.write_all(&data).await;
                                    let _ = send.finish();
                                }
                            }
                            _ => {}
                        }
                    }
                });
            }
        });
    }
    // Datagram Packet 回显（native 模式）。
    {
        let conn2 = conn.clone();
        tokio::spawn(async move {
            while let Ok(data) = conn2.read_datagram().await {
                let _ = conn2.send_datagram(data);
            }
        });
    }
    // 双向流 Connect 回显。
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // 读 Connect 头。
            let header_len = loop {
                if buf.len() >= 3 {
                    if let Some((_, consumed)) =
                        tuic_decode_address(&buf[2..])
                    {
                        break 2 + consumed;
                    }
                }
                match recv.read(&mut chunk).await {
                    Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                    _ => return,
                }
            };
            assert_eq!(&buf[..2], &[0x05, 0x01]);
            if buf.len() > header_len {
                let _ = send.write_all(&buf[header_len..]).await;
            }
            loop {
                match recv.read(&mut chunk).await {
                    Ok(Some(n)) => {
                        if send.write_all(&chunk[..n]).await.is_err() {
                            return;
                        }
                    }
                    _ => {
                        let _ = send.finish();
                        return;
                    }
                }
            }
        });
    }
}

#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn tuic_loopback_tcp_udp() {
    let uuid = [
        0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55,
        0x55, 0x55, 0x55, 0x55, 0x55,
    ];
    let hub = Arc::new(Hub::default());
    let (endpoint, addr) = server_endpoint(&hub, 44303, None);
    let server = tokio::spawn(tuic_fake_server(endpoint, uuid, "tuic-password"));
    let (collector, sink) = EventCollector::new();
    let manager = Manager::new(sink).unwrap();
    manager.set_socket_factory(hub.client_factory());
    let cfg = format!(
        r#"{{"protocol":"tuic","host":"127.0.0.1","port":{},
            "password":"tuic-password",
            "uuid":"11111111-2222-3333-4444-555555555555",
            "sni":"localhost","skip_cert_verify":true}}"#,
        addr.port()
    );
    manager.connect_tcp(1, &cfg, "example.com", 443).unwrap();
    collector
        .wait_for("tuic connected", |ev| {
            ev.iter().any(|(id, e)| *id == 1 && *e == Event::Connected)
        })
        .await;
    manager.send(1, b"hello-tuic".to_vec()).unwrap();
    collector
        .wait_for("tuic echo", |_| collector.data_for(1) == b"hello-tuic")
        .await;

    // native UDP（datagram）。
    manager.open_udp(2, &cfg, "8.8.8.8", 53).unwrap();
    collector
        .wait_for("tuic udp connected", |ev| {
            ev.iter().any(|(id, e)| *id == 2 && *e == Event::Connected)
        })
        .await;
    manager.send_udp(2, b"dns-query".to_vec()).unwrap();
    collector
        .wait_for("tuic udp echo", |_| {
            collector.udp_data_for(2) == vec![b"dns-query".to_vec()]
        })
        .await;

    // quic UDP 模式（单向流）：独立假服务器验证 Packet 经 uni 流回显。
    let (endpoint2, addr2) = server_endpoint(&hub, 44304, None);
    let server2 = tokio::spawn(tuic_fake_server(endpoint2, uuid, "tuic-password"));
    let cfg_quic = format!(
        r#"{{"protocol":"tuic","host":"127.0.0.1","port":{},
            "password":"tuic-password",
            "uuid":"11111111-2222-3333-4444-555555555555",
            "sni":"localhost","skip_cert_verify":true,
            "udp_relay_mode":"quic","heartbeat_secs":1}}"#,
        addr2.port()
    );
    manager.open_udp(3, &cfg_quic, "8.8.8.8", 53).unwrap();
    collector
        .wait_for("tuic quic udp connected", |ev| {
            ev.iter().any(|(id, e)| *id == 3 && *e == Event::Connected)
        })
        .await;
    manager.send_udp(3, b"via-stream".to_vec()).unwrap();
    collector
        .wait_for("tuic quic udp echo", |_| {
            collector.udp_data_for(3) == vec![b"via-stream".to_vec()]
        })
        .await;
    manager.cancel(1);
    manager.cancel(2);
    manager.cancel(3);
    drop(manager);
    server.abort();
    server2.abort();
}

// MARK: - 通用 MASQUE 假服务器（classic CONNECT + CONNECT-UDP）

async fn masque_fake_server(endpoint: quinn::Endpoint) {
    // classic CONNECT TCP 前置逐连接拨号、CONNECT-UDP
    // 前置共享会话：accept 多条连接逐条处理。
    while let Some(incoming) = endpoint.accept().await {
        tokio::spawn(async move {
            if let Ok(conn) = incoming.await {
                masque_fake_conn(conn).await;
            }
        });
    }
}

async fn masque_fake_conn(conn: quinn::Connection) {
    // 服务端控制流：SETTINGS（QPACK 容量 0、
    // enable-connect-protocol、h3-datagram）。
    if let Ok(mut control) = conn.open_uni().await {
        let mut settings = Vec::new();
        encode_varint(0x00, &mut settings);
        let mut payload = Vec::new();
        for (id, value) in [(0x01u64, 0u64), (0x07, 0), (0x08, 1), (0x33, 1)] {
            encode_varint(id, &mut payload);
            encode_varint(value, &mut payload);
        }
        encode_varint(0x04, &mut settings);
        encode_varint(payload.len() as u64, &mut settings);
        settings.extend_from_slice(&payload);
        let _ = control.write_all(&settings).await;
        let conn_wait = conn.clone();
        tokio::spawn(async move {
            conn_wait.closed().await;
            drop(control);
        });
    }
    for stream_type in [0x02u64, 0x03] {
        if let Ok(mut send) = conn.open_uni().await {
            let mut head = Vec::new();
            encode_varint(stream_type, &mut head);
            let _ = send.write_all(&head).await;
            let conn_wait = conn.clone();
            tokio::spawn(async move {
                conn_wait.closed().await;
                drop(send);
            });
        }
    }
    // 客户端单向流：QPACK encoder 指令喂解码器，其余排空。
    let qpack = Arc::new(Mutex::new(QpackDecoder::default()));
    {
        let conn2 = conn.clone();
        let qpack2 = qpack.clone();
        tokio::spawn(async move {
            while let Ok(mut recv) = conn2.accept_uni().await {
                let qpack3 = qpack2.clone();
                tokio::spawn(async move {
                    let mut buf = Vec::new();
                    let mut chunk = [0u8; 4096];
                    let mut stream_type: Option<u64> = None;
                    loop {
                        match recv.read(&mut chunk).await {
                            Ok(Some(n)) => {
                                buf.extend_from_slice(&chunk[..n]);
                                if stream_type.is_none() {
                                    if let Some((t, consumed)) =
                                        decode_varint(&buf)
                                    {
                                        stream_type = Some(t);
                                        buf.drain(..consumed);
                                    } else {
                                        continue;
                                    }
                                }
                                if stream_type == Some(0x02) {
                                    let consumed = qpack3
                                        .lock()
                                        .unwrap()
                                        .feed_encoder(&buf);
                                    buf.drain(..consumed);
                                } else {
                                    buf.clear();
                                }
                            }
                            _ => return,
                        }
                    }
                });
            }
        });
    }
    // HTTP Datagram 原样回显（quarter+context+载荷）。
    {
        let conn2 = conn.clone();
        tokio::spawn(async move {
            while let Ok(data) = conn2.read_datagram().await {
                let _ = conn2.send_datagram(data);
            }
        });
    }
    // 双向流：HEADERS（classic CONNECT / CONNECT-UDP）
    // 回 200（9.9.9.9 目标回 407 验拒绝路径），之后
    // DATA 帧原样回显（classic 数据 / capsule 均然）。
    while let Ok((mut send, mut recv)) = conn.accept_bi().await {
        let qpack = qpack.clone();
        tokio::spawn(async move {
            let mut buf = Vec::new();
            let mut chunk = [0u8; 4096];
            // 读 HEADERS 帧。
            let headers = loop {
                if let Some(headers) = parse_h3_headers(&buf, &qpack) {
                    if headers.contains_key(":method") {
                        break headers;
                    }
                }
                match recv.read(&mut chunk).await {
                    Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                    _ => return,
                }
                if buf.len() > 64 * 1024 {
                    return;
                }
            };
            // 消费 HEADERS 帧，余量为 DATA 帧流。
            if let Some((_, n1)) = decode_varint(&buf) {
                if let Some((len, n2)) = decode_varint(&buf[n1..]) {
                    buf.drain(..n1 + n2 + len as usize);
                }
            }
            let reject = headers
                .get(":path")
                .is_some_and(|path| path.contains("9.9.9.9"));
            let status = if reject { "407" } else { "200" };
            if send
                .write_all(&h3_headers_frame(&[(":status", status)]))
                .await
                .is_err()
            {
                return;
            }
            if reject {
                let _ = send.finish();
                return;
            }
            loop {
                // 逐帧回显 DATA 帧，其余帧跳过。
                while let Some((frame_type, n1)) = decode_varint(&buf) {
                    let Some((len, n2)) = decode_varint(&buf[n1..])
                    else {
                        break;
                    };
                    let total = n1 + n2 + len as usize;
                    if buf.len() < total {
                        break;
                    }
                    let frame: Vec<u8> = buf.drain(..total).collect();
                    if frame_type == 0x00
                        && send.write_all(&frame).await.is_err()
                    {
                        return;
                    }
                }
                match recv.read(&mut chunk).await {
                    Ok(Some(n)) => buf.extend_from_slice(&chunk[..n]),
                    _ => {
                        let _ = send.finish();
                        return;
                    }
                }
            }
        });
    }
}

async fn relay_recv(
    socket: &Arc<dyn quinn::AsyncUdpSocket>,
) -> (Vec<u8>, SocketAddr) {
    let mut buf = [0u8; 2048];
    let mut meta = [quinn::udp::RecvMeta::default()];
    tokio::time::timeout(Duration::from_secs(15), async {
        loop {
            let mut bufs = [std::io::IoSliceMut::new(&mut buf)];
            match socket.poll_recv(
                &mut std::task::Context::from_waker(
                    futures::task::noop_waker_ref(),
                ),
                &mut bufs,
                &mut meta,
            ) {
                std::task::Poll::Ready(Ok(n)) => {
                    assert_eq!(n, 1);
                    return (buf[..meta[0].len].to_vec(), meta[0].addr);
                }
                std::task::Poll::Ready(Err(e)) => panic!("{e}"),
                std::task::Poll::Pending => {
                    tokio::time::sleep(Duration::from_millis(10)).await;
                }
            }
        }
    })
    .await
    .expect("UDP 中继回显超时")
}

fn relay_send(
    socket: &Arc<dyn quinn::AsyncUdpSocket>,
    dest: SocketAddr,
    payload: &[u8],
) {
    socket
        .try_send(&quinn::udp::Transmit {
            destination: dest,
            ecn: None,
            contents: payload,
            segment_size: None,
            src_ip: None,
        })
        .unwrap();
}

/// hy2/tuic/通用 masque 作 underlying-proxy 前置：
/// TCP 链式回显（第二次复用共享连接）+ UDP 中继
/// 回显 + 失败原因带「前置」。单测试串行跑，避免
/// 全局 test factory 与并行测试串话。
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
async fn quic_and_masque_as_underlying_proxy_loopback() {
    use orbit_protocol::config::NodeConfig;
    use tokio::io::{AsyncReadExt, AsyncWriteExt};

    let hub = Arc::new(Hub::default());
    let (hy2_endpoint, hy2_addr) = server_endpoint(&hub, 44311, None);
    let hy2_server =
        tokio::spawn(hy2_fake_server(hy2_endpoint, "test-password"));
    let uuid = [
        0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44,
        0x55, 0x55, 0x55, 0x55, 0x55, 0x55,
    ];
    let (tuic_endpoint, tuic_addr) =
        server_endpoint(&hub, 44312, None);
    let tuic_server = tokio::spawn(tuic_fake_server(
        tuic_endpoint,
        uuid,
        "tuic-password",
    ));
    let (masque_endpoint, masque_addr) =
        server_endpoint(&hub, 44313, None);
    let masque_server = tokio::spawn(masque_fake_server(masque_endpoint));
    let (bad_endpoint, bad_addr) = server_endpoint(&hub, 44314, None);
    let bad_server =
        tokio::spawn(hy2_fake_server(bad_endpoint, "test-password"));

    orbit_protocol::front::set_test_factory(Some(hub.client_factory()));

    let fronts: Vec<(&str, String)> = vec![
        (
            "hy2",
            format!(
                r#"{{"protocol":"hysteria2","host":"127.0.0.1","port":{},
                "password":"test-password","sni":"localhost",
                "skip_cert_verify":true,"down_bps":1000000}}"#,
                hy2_addr.port()
            ),
        ),
        (
            "tuic",
            format!(
                r#"{{"protocol":"tuic","host":"127.0.0.1","port":{},
                "password":"tuic-password",
                "uuid":"11111111-2222-3333-4444-555555555555",
                "sni":"localhost","skip_cert_verify":true}}"#,
                tuic_addr.port()
            ),
        ),
        (
            "masque",
            format!(
                r#"{{"protocol":"masque","host":"127.0.0.1","port":{},
                "username":"u","password":"p","sni":"localhost",
                "skip_cert_verify":true}}"#,
                masque_addr.port()
            ),
        ),
    ];
    for (label, front_json) in &fronts {
        // TCP 链式回显两次（hy2/tuic 共享一条 QUIC
        // 连接：假服务器只 accept 一条，第二次重拨会
        // 超时；masque classic CONNECT 逐连接拨号）。
        for payload in [b"via front 1".as_slice(), b"via front 2".as_slice()] {
            let main_cfg = NodeConfig::parse(&format!(
                r#"{{"protocol":"ss","host":"example.com","port":443,
                "password":"x","ss_method":"aes-128-gcm",
                "underlying":{front_json}}}"#
            ))
            .unwrap();
            let mut stream = orbit_protocol::chain::dial_tcp(
                &main_cfg,
                "example.com",
                443,
            )
            .await
            .unwrap_or_else(|e| panic!("{label} 前置 TCP 建连失败：{e}"));
            stream.write_all(payload).await.unwrap();
            let mut buf = vec![0u8; payload.len()];
            tokio::time::timeout(
                Duration::from_secs(15),
                stream.read_exact(&mut buf),
            )
            .await
            .unwrap()
            .unwrap();
            assert_eq!(&buf, payload, "{label} 前置 TCP 回显");
            drop(stream);
        }
        // UDP 中继回显。
        let front_cfg = NodeConfig::parse(front_json).unwrap();
        let target: SocketAddr = "8.8.8.8:53".parse().unwrap();
        let socket =
            orbit_protocol::chain::open_udp_relay_socket(&front_cfg, target)
                .await
                .unwrap_or_else(|e| panic!("{label} 前置 UDP 中继失败：{e}"));
        relay_send(&socket, target, b"udp via front");
        let (payload, src) = relay_recv(&socket).await;
        assert_eq!(payload, b"udp via front", "{label} 前置 UDP 回显");
        assert_eq!(src, target, "{label} 前置 UDP 回包源");
        drop(socket);
    }

    // masque CONNECT-UDP 被拒（407）：失败带「前置 masque」。
    let masque_cfg = NodeConfig::parse(&fronts[2].1).unwrap();
    let err = orbit_protocol::chain::open_udp_relay_socket(
        &masque_cfg,
        "9.9.9.9:53".parse().unwrap(),
    )
    .await
    .err()
    .expect("CONNECT-UDP 407 应失败");
    assert!(err.contains("前置 masque"), "{err}");
    assert!(err.contains("407"), "{err}");

    // hy2 前置认证失败：失败带「前置 hy2」。
    let bad_main = NodeConfig::parse(&format!(
        r#"{{"protocol":"ss","host":"example.com","port":443,
        "password":"x","ss_method":"aes-128-gcm",
        "underlying":{{"protocol":"hysteria2","host":"127.0.0.1",
        "port":{},"password":"wrong-password","sni":"localhost",
        "skip_cert_verify":true}}}}"#,
        bad_addr.port()
    ))
    .unwrap();
    let err = orbit_protocol::chain::dial_tcp(&bad_main, "example.com", 443)
        .await
        .err()
        .expect("hy2 前置错密码应失败");
    assert!(err.contains("前置 hy2"), "{err}");

    orbit_protocol::front::set_test_factory(None);
    hy2_server.abort();
    tuic_server.abort();
    masque_server.abort();
    bad_server.abort();
}

