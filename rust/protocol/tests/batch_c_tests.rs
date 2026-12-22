//! 批次 C 测试：Snell v5 线格式/假服务器、v6 未确认报错、
//! WireGuard 握手/数据面/假 peer/allowed-ips/栈回环。
//! 假数据均为占位值，无真实凭据。

use std::net::{IpAddr, Ipv4Addr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use orbit_protocol::config::NodeConfig;
use orbit_protocol::quic_client::{Event, Manager};
use orbit_protocol::snell::*;
use orbit_protocol::wireguard::*;

// MARK: - Snell 编解码

#[test]
fn snell_frame_roundtrip_fragmented() {
    let psk = b"test-psk-placeholder";
    let mut enc = FrameEncoder::with_salt(psk, [7u8; 16]).unwrap();
    let mut dec = FrameDecoder::new(psk);
    let header =
        request_header(CMD_CONNECT, b"", Some(("example.com", 443))).unwrap();
    assert_eq!(header[0], 0x01);
    assert_eq!(header[1], CMD_CONNECT);
    assert_eq!(header[2], 0);
    let mut wire = enc.encode(&header);
    wire.extend_from_slice(&enc.encode(b"hello snell"));
    wire.extend_from_slice(&enc.encode(&vec![0x5Au8; 40_000]));
    wire.extend_from_slice(&enc.encode(&[]));
    // 逐字节喂入（任意分片）。
    let mut payloads = Vec::new();
    for byte in &wire {
        payloads.extend(dec.feed(&[*byte]).unwrap());
    }
    assert_eq!(payloads[0], header);
    assert_eq!(payloads[1], b"hello snell");
    let big: Vec<u8> = payloads[2..payloads.len() - 1].concat();
    assert_eq!(big, vec![0x5Au8; 40_000]);
    assert!(payloads.last().unwrap().is_empty(), "零帧半关闭");
}

#[test]
fn snell_wrong_psk_fails() {
    let mut enc = FrameEncoder::new(b"right-psk").unwrap();
    let wire = enc.encode(b"secret");
    let mut dec = FrameDecoder::new(b"wrong-psk");
    assert!(dec.feed(&wire).is_err());
}

#[test]
fn snell_udp_packet_formats() {
    let req = udp_request("8.8.8.8", 53, b"dns-query").unwrap();
    assert_eq!(req[0], CMD_UDP_FORWARD);
    // IP 字面量地址 [0,4,ip,port]，无 datalen。
    assert_eq!(&req[1..9], &[0, 4, 8, 8, 8, 8, 0, 53]);
    let resp = udp_response("8.8.8.8", 53, b"dns-answer");
    let (host, port, payload, used) =
        parse_udp_response(&resp).unwrap().unwrap();
    assert_eq!(host, "8.8.8.8");
    assert_eq!(port, 53);
    assert_eq!(payload, b"dns-answer");
    assert_eq!(used, resp.len());
    // 不完整返回 None。
    assert!(parse_udp_response(&resp[..5]).unwrap().is_none());
}

#[test]
fn snell_config_validation() {
    let ok = NodeConfig::parse(
        r#"{"protocol":"snell","host":"s.example.com","port":8443,
            "psk":"placeholder","snell_version":5,"obfs":"http",
            "obfs_host":"cdn.example.com"}"#,
    )
    .unwrap();
    assert_eq!(ok.snell_version, 5);
    // v5 obfs=tls 明确报错。
    assert!(NodeConfig::parse(
        r#"{"protocol":"snell","host":"s.example.com","port":8443,
            "psk":"placeholder","snell_version":5,"obfs":"tls"}"#
    )
    .is_err());
    // 缺 version 明确报错（不默认 v1 静默）。
    assert!(NodeConfig::parse(
        r#"{"protocol":"snell","host":"s.example.com","port":8443,
            "psk":"placeholder"}"#
    )
    .is_err());
    // v6 配置面可解析（mode/obfs 校验），连接时报错见下。
    assert!(NodeConfig::parse(
        r#"{"protocol":"snell","host":"s.example.com","port":8443,
            "psk":"placeholder-psk-16","snell_version":6,
            "mode":"unshaped"}"#
    )
    .is_ok());
    assert!(NodeConfig::parse(
        r#"{"protocol":"snell","host":"s.example.com","port":8443,
            "psk":"placeholder-psk-16","snell_version":6,
            "obfs":"http"}"#
    )
    .is_err());
    assert!(NodeConfig::parse(
        r#"{"protocol":"snell","host":"s.example.com","port":8443,
            "psk":"placeholder","snell_version":5,"mode":"default"}"#
    )
    .is_err());
}

// MARK: - Snell 回环假服务器（TCP loopback）

fn collect_events() -> (
    Arc<Mutex<Vec<(u64, Event)>>>,
    Arc<dyn Fn(u64, Event) + Send + Sync>,
) {
    let events = Arc::new(Mutex::new(Vec::new()));
    let sink_events = events.clone();
    let sink: Arc<dyn Fn(u64, Event) + Send + Sync> =
        Arc::new(move |id, event| {
            sink_events.lock().unwrap().push((id, event));
        });
    (events, sink)
}

async fn wait_event<F: Fn(&Event) -> bool>(
    events: &Arc<Mutex<Vec<(u64, Event)>>>,
    conn_id: u64,
    pred: F,
) -> Event {
    for _ in 0..200 {
        {
            let locked = events.lock().unwrap();
            if let Some((_, e)) = locked
                .iter()
                .find(|(id, e)| *id == conn_id && pred(e))
            {
                return e.clone();
            }
        }
        tokio::time::sleep(Duration::from_millis(25)).await;
    }
    panic!("等待事件超时 conn_id={conn_id}");
}

/// 假 snell 服务器：解请求头、回 tunnel、echo 数据；UDP 模式
/// 回 UDP 响应包。按公开线格式脚本化（FrameEncoder/Decoder）。
async fn fake_snell_server(
    listener: tokio::net::TcpListener,
    psk: &'static [u8],
    udp_mode: bool,
) {
    use tokio::io::{AsyncReadExt, AsyncWriteExt};
    let (mut stream, _) = listener.accept().await.unwrap();
    let mut dec = FrameDecoder::new(psk);
    let mut enc = FrameEncoder::new(psk).unwrap();
    let mut buf = [0u8; 8192];
    let mut header_seen = false;
    loop {
        let n = stream.read(&mut buf).await.unwrap();
        if n == 0 {
            return;
        }
        for payload in dec.feed(&buf[..n]).unwrap() {
            if !header_seen {
                header_seen = true;
                assert_eq!(payload[0], 0x01);
                if udp_mode {
                    assert_eq!(payload[1], CMD_UDP);
                } else {
                    assert_eq!(payload[1], CMD_CONNECT);
                    // tunnel 回复。
                    let wire = enc.encode(&[REPLY_TUNNEL]);
                    stream.write_all(&wire).await.unwrap();
                }
                continue;
            }
            if udp_mode {
                // 请求 [1, 0, 4, ip, port, data] -> 响应
                // [4, ip, port, data]（echo），先发 tunnel 回复。
                assert_eq!(payload[0], CMD_UDP_FORWARD);
                let wire = enc.encode(&[REPLY_TUNNEL]);
                stream.write_all(&wire).await.unwrap();
                let resp = payload[2..].to_vec();
                let wire = enc.encode(&resp);
                stream.write_all(&wire).await.unwrap();
            } else if !payload.is_empty() {
                let wire = enc.encode(&payload);
                stream.write_all(&wire).await.unwrap();
            }
        }
    }
}

#[tokio::test]
async fn snell_tcp_loopback_fake_server() {
    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(fake_snell_server(listener, b"placeholder-psk", false));

    let (events, sink) = collect_events();
    let manager = Manager::new(sink).unwrap();
    let cfg = format!(
        r#"{{"protocol":"snell","host":"127.0.0.1","port":{port},
            "psk":"placeholder-psk","snell_version":5}}"#
    );
    manager
        .connect_tcp(1, &cfg, "example.com", 443)
        .unwrap();
    wait_event(&events, 1, |e| matches!(e, Event::Connected)).await;
    manager.send(1, b"ping-payload".to_vec()).unwrap();
    let data = wait_event(&events, 1, |e| matches!(e, Event::Data(_))).await;
    assert_eq!(data, Event::Data(bytes::Bytes::from_static(b"ping-payload")));
    manager.cancel(1);
}

#[tokio::test]
async fn snell_udp_loopback_fake_server() {
    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    tokio::spawn(fake_snell_server(listener, b"placeholder-psk", true));

    let (events, sink) = collect_events();
    let manager = Manager::new(sink).unwrap();
    let cfg = format!(
        r#"{{"protocol":"snell","host":"127.0.0.1","port":{port},
            "psk":"placeholder-psk","snell_version":5}}"#
    );
    manager.open_udp(2, &cfg, "8.8.8.8", 53).unwrap();
    wait_event(&events, 2, |e| matches!(e, Event::Connected)).await;
    manager.send_udp(2, b"dns-query".to_vec()).unwrap();
    let data =
        wait_event(&events, 2, |e| matches!(e, Event::UdpData(_))).await;
    assert_eq!(data, Event::UdpData(bytes::Bytes::from_static(b"dns-query")));
    manager.cancel(2);
}

#[tokio::test]
async fn snell_v6_default_attempts_connect() {
    let (events, sink) = collect_events();
    let manager = Manager::new(sink).unwrap();
    let cfg = r#"{"protocol":"snell","host":"127.0.0.1","port":8443,
        "psk":"placeholder-psk-16","snell_version":6,"mode":"default"}"#;
    manager
        .connect_tcp(3, cfg, "example.com", 443)
        .unwrap();
    let err = wait_event(&events, 3, |e| matches!(e, Event::Error(_))).await;
    match err {
        Event::Error(msg) => {
            // default 不再预先拒绝：真实拨号失败（无服务端）。
            assert!(!msg.contains("未确认"), "{msg}");
            assert!(!msg.contains("未实现"), "{msg}");
        }
        _ => unreachable!(),
    }
}

// MARK: - WireGuard 向量与假 peer

#[test]
fn wireguard_primitive_vectors() {
    // BLAKE2s-256("abc") RFC 7693 附录向量。
    let h = hash(b"abc");
    let hex: String = h.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(
        hex,
        "508c5e8c327c14e2e1a72ba34eeb452f37458b209ed63a294d999b4c86675982"
    );
    // X25519 RFC 7748 向量：Alice 私钥 -> 公钥。
    let alice_private: [u8; 32] = [
        0x77, 0x07, 0x6d, 0x0a, 0x73, 0x18, 0xa5, 0x7d, 0x3c, 0x16, 0xc1,
        0x72, 0x51, 0xb2, 0x66, 0x45, 0xdf, 0x4c, 0x2f, 0x87, 0xeb, 0xc0,
        0x99, 0x2a, 0xb1, 0x77, 0xfb, 0xa5, 0x1d, 0xb9, 0x2c, 0x2a,
    ];
    let alice_public: [u8; 32] = [
        0x85, 0x20, 0xf0, 0x09, 0x89, 0x30, 0xa7, 0x54, 0x74, 0x8b, 0x7d,
        0xdc, 0xb4, 0x3e, 0xf7, 0x5a, 0x0d, 0xbf, 0x3a, 0x0d, 0x26, 0x38,
        0x1a, 0xf4, 0xeb, 0xa4, 0xa9, 0x8e, 0xaa, 0x9b, 0x4e, 0x6a,
    ];
    assert_eq!(public_from_private(&alice_private), alice_public);
    // TAI64N：unix 0 -> 2^62+10。
    let ts = tai64n(0, 0);
    assert_eq!(
        u64::from_be_bytes(ts[..8].try_into().unwrap()),
        (1u64 << 62) + 10
    );
    // 密钥解析 base64/hex 等价。
    let key = [9u8; 32];
    let b64 = orbit_protocol::snell::base64_encode(&key);
    assert_eq!(parse_key(&b64), Some(key));
    let hexkey: String = key.iter().map(|b| format!("{b:02x}")).collect();
    assert_eq!(parse_key(&hexkey), Some(key));
    assert_eq!(parse_key("not-a-key"), None);
}

fn wg_pair(
    preshared: [u8; 32],
) -> (PeerCrypto, PeerCrypto, [u8; 32], [u8; 32]) {
    let client_private = [0x11u8; 32];
    let server_private = [0x22u8; 32];
    let client_public = public_from_private(&client_private);
    let server_public = public_from_private(&server_private);
    let client = PeerCrypto::new(
        client_private,
        server_public,
        preshared,
        None,
    );
    let server = PeerCrypto::new(
        server_private,
        client_public,
        preshared,
        None,
    );
    (client, server, client_public, server_public)
}

fn ipv4_packet(src: [u8; 4], dst: [u8; 4], payload: &[u8]) -> Vec<u8> {
    let total = 20 + payload.len();
    let mut p = vec![0u8; total];
    p[0] = 0x45;
    p[2..4].copy_from_slice(&(total as u16).to_be_bytes());
    p[8] = 64;
    p[9] = 17;
    p[12..16].copy_from_slice(&src);
    p[16..20].copy_from_slice(&dst);
    p[20..].copy_from_slice(payload);
    p
}

#[test]
fn wireguard_handshake_and_transport() {
    let (mut client, mut server, _, _) = wg_pair([0x33u8; 32]);
    let initiation = client.create_initiation();
    assert_eq!(initiation.len(), 148);
    assert_eq!(initiation[0], MSG_INITIATION);
    let response = server.handle_initiation(&initiation).unwrap();
    assert_eq!(response.len(), 92);
    assert_eq!(response[0], MSG_RESPONSE);
    client.handle_response(&response).unwrap();
    assert!(client.has_session());

    // client -> server 数据（key confirmation + 载荷）。
    let packet = ipv4_packet([10, 0, 0, 2], [10, 0, 0, 1], b"hello-wg");
    let wire = client.encrypt_transport(&packet).unwrap();
    assert_eq!(wire[0], MSG_TRANSPORT);
    // 填充到 16 倍数：内层 28 -> 32，线长 16+32+16。
    assert_eq!(wire.len(), 16 + 32 + 16);
    let plain = server.decrypt_transport(&wire).unwrap();
    assert_eq!(plain, packet);
    // 重放同一包必须拒绝。
    assert!(server.decrypt_transport(&wire).is_err());

    // server -> client（确认后可发送）。
    let reply = ipv4_packet([10, 0, 0, 1], [10, 0, 0, 2], b"reply");
    let wire = server.encrypt_transport(&reply).unwrap();
    assert_eq!(client.decrypt_transport(&wire).unwrap(), reply);

    // keepalive 空包。
    let wire = client.encrypt_transport(&[]).unwrap();
    assert_eq!(wire.len(), 32);
    assert!(server.decrypt_transport(&wire).unwrap().is_empty());
}

#[test]
fn wireguard_wrong_psk_or_key_fails() {
    // preshared 不一致：response 空载荷解密失败。
    let (mut client, mut server, _, _) = wg_pair([0u8; 32]);
    let mut server_bad = PeerCrypto::new(
        [0x22u8; 32],
        public_from_private(&[0x11u8; 32]),
        [0x99u8; 32],
        None,
    );
    let initiation = client.create_initiation();
    let response = server_bad.handle_initiation(&initiation).unwrap();
    assert!(client.handle_response(&response).is_err());
    let _ = &mut server;

    // initiation 时间戳重放拒绝。
    let (mut client2, mut server2, _, _) = wg_pair([0u8; 32]);
    let initiation = client2.create_initiation_with_ephemeral(
        [0x44u8; 32],
        tai64n(1_700_000_000, 0),
    );
    server2.handle_initiation(&initiation).unwrap();
    assert!(server2.handle_initiation(&initiation).is_err());
}

#[test]
fn wireguard_cookie_mac2_flow() {
    let (mut client, mut server, _, _) = wg_pair([0u8; 32]);
    let initiation = client.create_initiation();
    // 服务器负载时回 cookie（mac1 取 initiation 116..132）。
    let mut mac1 = [0u8; 16];
    mac1.copy_from_slice(&initiation[116..132]);
    let receiver_index =
        u32::from_le_bytes(initiation[4..8].try_into().unwrap());
    let cookie_reply =
        server.make_cookie_reply(receiver_index, &mac1, [0x55u8; 16]);
    assert_eq!(cookie_reply.len(), 64);
    client.handle_cookie(&cookie_reply).unwrap();
    // 下一次 initiation 带非零 mac2，且仍可完成握手。
    let initiation2 = client.create_initiation();
    assert_ne!(&initiation2[132..148], &[0u8; 16]);
    let response = server.handle_initiation(&initiation2).unwrap();
    client.handle_response(&response).unwrap();
    assert!(client.has_session());
}

#[test]
fn wireguard_allowed_ips_longest_prefix() {
    let peers = vec![
        vec![IpNet::parse("0.0.0.0/0").unwrap()],
        vec![
            IpNet::parse("10.0.0.0/8").unwrap(),
            IpNet::parse("fd00::/8").unwrap(),
        ],
    ];
    assert_eq!(
        route_peer(&peers, IpAddr::V4(Ipv4Addr::new(10, 1, 2, 3))),
        Some(1)
    );
    assert_eq!(
        route_peer(&peers, IpAddr::V4(Ipv4Addr::new(8, 8, 8, 8))),
        Some(0)
    );
    assert_eq!(
        route_peer(&peers, "fd00::1".parse().unwrap()),
        Some(1)
    );
    assert_eq!(route_peer(&peers, "2001:db8::1".parse().unwrap()), None);
    assert!(IpNet::parse("10.0.0.0/33").is_none());
    assert!(IpNet::parse("bad").is_none());
}

#[test]
fn wireguard_config_validation() {
    let private = orbit_protocol::snell::base64_encode(&[0x11u8; 32]);
    let public = orbit_protocol::snell::base64_encode(
        &public_from_private(&[0x22u8; 32]),
    );
    let ok = format!(
        r#"{{"protocol":"wireguard","private_key":"{private}",
            "self_ip":"10.0.0.2","dns_servers":["10.0.0.1"],"mtu":1280,
            "peers":[{{"public_key":"{public}",
                "allowed_ips":["0.0.0.0/0"],
                "endpoint":"vpn.example.com:51820","keepalive":25}}]}}"#
    );
    NodeConfig::parse(&ok).unwrap();
    // 缺 endpoint / allowed-ips / self-ip 明确报错。
    for bad in [
        format!(
            r#"{{"protocol":"wireguard","private_key":"{private}",
                "self_ip":"10.0.0.2","peers":[{{"public_key":"{public}",
                "allowed_ips":["0.0.0.0/0"]}}]}}"#
        ),
        format!(
            r#"{{"protocol":"wireguard","private_key":"{private}",
                "peers":[{{"public_key":"{public}",
                "allowed_ips":["0.0.0.0/0"],
                "endpoint":"vpn.example.com:51820"}}]}}"#
        ),
        format!(
            r#"{{"protocol":"wireguard","private_key":"{private}",
                "self_ip":"10.0.0.2","mtu":9000,
                "peers":[{{"public_key":"{public}",
                "allowed_ips":["0.0.0.0/0"],
                "endpoint":"vpn.example.com:51820"}}]}}"#
        ),
    ] {
        assert!(NodeConfig::parse(&bad).is_err(), "{bad}");
    }
    assert_eq!(
        parse_endpoint("[2001:db8::1]:51820").unwrap(),
        ("2001:db8::1".to_string(), 51820)
    );
    assert!(parse_endpoint("2001:db8::1:51820").is_err());
}

// MARK: - WG 栈回环（两个 smoltcp 栈互喂 IP 包）

#[test]
fn wg_stack_tcp_udp_loopback() {
    // client 栈 10.0.0.2 主动连 10.0.0.1；双栈互喂 IP 包
    // 验证 UDP 包结构与 TCP 全双工（listen accept）。
    let mut client =
        WgStack::new(Some(Ipv4Addr::new(10, 0, 0, 2)), None, 1280);
    let mut server =
        WgStack::new(Some(Ipv4Addr::new(10, 0, 0, 1)), None, 1280);
    client
        .open_udp(1, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 53)
        .unwrap();
    server
        .open_udp(9, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 2)), 49152)
        .unwrap();
    // server UDP socket 绑定的是随机本地端口而非 53，
    // 因此这里只验证 client 发出的 IP/UDP 包结构正确。
    client.send_udp(1, b"dns").unwrap();
    let (packets, _) = client.poll();
    assert_eq!(packets.len(), 1);
    let packet = &packets[0];
    assert_eq!(packet[0] >> 4, 4);
    assert_eq!(&packet[16..20], &[10, 0, 0, 1]);
    assert_eq!(packet[9], 17); // UDP
    // TCP 全双工：server listen 80，client connect，互喂包
    // 直到双方 Connected，再双向发数据。
    server.listen_tcp(80).unwrap();
    client
        .connect_tcp(2, IpAddr::V4(Ipv4Addr::new(10, 0, 0, 1)), 80)
        .unwrap();
    let mut client_events = Vec::new();
    let mut server_events = Vec::new();
    for _ in 0..50 {
        let (packets, events) = client.poll();
        client_events.extend(events);
        for packet in packets {
            server.input_packet(packet);
        }
        let (packets, events) = server.poll();
        server_events.extend(events);
        for packet in packets {
            client.input_packet(packet);
        }
        if client_events
            .iter()
            .any(|e| matches!(e, StackEvent::TcpConnected { id: 2 }))
            && server_events
                .iter()
                .any(|e| matches!(e, StackEvent::TcpConnected { .. }))
        {
            break;
        }
    }
    assert!(
        client_events
            .iter()
            .any(|e| matches!(e, StackEvent::TcpConnected { id: 2 })),
        "client 未连接：{client_events:?}"
    );
    let server_id = server_events
        .iter()
        .find_map(|e| match e {
            StackEvent::TcpConnected { id } => Some(*id),
            _ => None,
        })
        .expect("server 未 accept");
    client.send_tcp(2, b"GET / HTTP/1.0\r\n\r\n");
    server.send_tcp(server_id, b"HTTP/1.0 200 OK\r\n\r\n");
    let mut client_data = Vec::new();
    let mut server_data = Vec::new();
    for _ in 0..50 {
        let (packets, events) = client.poll();
        for e in events {
            if let StackEvent::TcpData { data, .. } = e {
                client_data.extend_from_slice(&data);
            }
        }
        for packet in packets {
            server.input_packet(packet);
        }
        let (packets, events) = server.poll();
        for e in events {
            if let StackEvent::TcpData { data, .. } = e {
                server_data.extend_from_slice(&data);
            }
        }
        for packet in packets {
            client.input_packet(packet);
        }
        if !client_data.is_empty() && !server_data.is_empty() {
            break;
        }
    }
    assert_eq!(server_data, b"GET / HTTP/1.0\r\n\r\n");
    assert_eq!(client_data, b"HTTP/1.0 200 OK\r\n\r\n");
}

#[test]
fn dns_query_response_roundtrip() {
    let query = build_dns_query(0x1234, "example.com", 1);
    assert_eq!(&query[..2], &[0x12, 0x34]);
    // 构造应答：头 + 问题 + A 记录（指针压缩）。
    let mut resp = Vec::new();
    resp.extend_from_slice(&0x1234u16.to_be_bytes());
    resp.extend_from_slice(&[0x81, 0x80]);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&[0, 0, 0, 0]);
    resp.extend_from_slice(&query[12..]);
    resp.extend_from_slice(&[0xC0, 0x0C]);
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&1u16.to_be_bytes());
    resp.extend_from_slice(&60u32.to_be_bytes());
    resp.extend_from_slice(&4u16.to_be_bytes());
    resp.extend_from_slice(&[93, 184, 216, 34]);
    assert_eq!(
        parse_dns_response(&resp, 0x1234),
        Some(IpAddr::V4(Ipv4Addr::new(93, 184, 216, 34)))
    );
    assert_eq!(parse_dns_response(&resp, 0x9999), None);
}
