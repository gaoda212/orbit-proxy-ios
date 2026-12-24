//! 批次 D 测试：Tailscale 客户端子集 + TrustTunnel。
//! 编解码向量、netmap 增量、MagicDNS/出口节点/子网路由、
//! 假控制面（ts2021 Noise + h2 register/map）、假 DERP
//! 中继 + 假 peer 的引擎端到端（DERP-only）、TrustTunnel
//! 假 endpoint（H2 over TLS 与 H3 over QUIC 内存 UDP）。
//! 无真实 Tailscale/Headscale/TrustTunnel 服务端互通。

use std::collections::HashMap;
use std::net::{IpAddr, SocketAddr};
use std::sync::{Arc, Mutex};
use std::time::Duration;

use serde_json::{json, Value};
use orbit_protocol::config::NodeConfig;
use orbit_protocol::quic_client::{Event, Manager};
use orbit_protocol::tailscale::*;
use orbit_protocol::trusttunnel::*;
use orbit_protocol::wireguard::{
    public_from_private, PeerCrypto, StackEvent, WgStack,
};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

fn key(seed: u8) -> [u8; 32] {
    [seed; 32]
}

#[test]
fn noise_handshake_and_records() {
    let machine = key(1);
    let server = key(2);
    let server_public = public_from_private(&server);
    let (handshake, initiation) = NoiseClientHandshake::with_ephemeral(
        CAPVER,
        machine,
        server_public,
        key(3),
    );
    assert_eq!(initiation.len(), 101);
    assert_eq!(
        u16::from_be_bytes(initiation[0..2].try_into().unwrap()),
        CAPVER as u16
    );
    assert_eq!(initiation[2], 0x01);
    let server_side =
        NoiseServerHandshake::accept(CAPVER, server, &initiation)
            .unwrap();
    assert_eq!(
        server_side.client_machine_public,
        public_from_private(&machine)
    );
    let (response, mut server_transport) = server_side.respond();
    assert_eq!(response.len(), 51);
    let mut client_transport = handshake.complete(&response).unwrap();

    // 大消息分 record（>4077）往返。
    let plain = vec![0xABu8; 10000];
    let records = client_transport.encrypt_records(&plain);
    let mut decoded = Vec::new();
    let mut rest = records.as_slice();
    while !rest.is_empty() {
        let (chunk, consumed) =
            server_transport.decrypt_record(rest).unwrap().unwrap();
        decoded.extend(chunk);
        rest = &rest[consumed..];
    }
    assert_eq!(decoded, plain);

    // 反向 + 篡改检测。
    let records = server_transport.encrypt_records(b"hello");
    let (chunk, _) = client_transport
        .decrypt_record(&records)
        .unwrap()
        .unwrap();
    assert_eq!(chunk, b"hello");
    let mut tampered =
        server_transport.encrypt_records(b"hello");
    let last = tampered.len() - 1;
    tampered[last] ^= 1;
    assert!(client_transport.decrypt_record(&tampered).is_err());
}

#[test]
fn key_text_roundtrip() {
    let k = key(0xAB);
    let text = format_key("nodekey", &k);
    assert!(text.starts_with("nodekey:abab"));
    assert_eq!(parse_key_text(&text), Some(k));
    assert_eq!(parse_private_key(&format!("privkey:{}", &text[8..])), Some(k));
    assert!(parse_key_text("nodekey:xyz").is_none());
}

fn peer_json(
    id: i64,
    name: &str,
    node_key: [u8; 32],
    addresses: &[&str],
    allowed: &[&str],
) -> Value {
    json!({
        "ID": id,
        "StableID": format!("stable-{id}"),
        "Name": name,
        "Key": format_key("nodekey", &node_key),
        "DiscoKey": format_key("discokey", &key(9)),
        "Addresses": addresses,
        "AllowedIPs": allowed,
        "Endpoints": ["203.0.113.7:41641"],
        "HomeDERP": 1,
        "Online": true,
    })
}

#[test]
fn netmap_delta_magicdns_routes_exit() {
    let self_key = key(10);
    let peer_key = key(11);
    let exit_key = key(12);
    let mut netmap = Netmap::default();
    netmap.apply_map_response(&json!({
        "Node": peer_json(1, "self.example.ts.net", self_key,
            &["100.64.0.1/32", "fd7a:115c:a1e0::1/128"],
            &["100.64.0.1/32"]),
        "Peers": [
            peer_json(2, "nas.example.ts.net", peer_key,
                &["100.64.0.2/32"], &["100.64.0.2/32", "192.168.1.0/24"]),
            peer_json(3, "exit.example.ts.net", exit_key,
                &["100.64.0.3/32"], &["100.64.0.3/32", "0.0.0.0/0", "::/0"]),
        ],
        "DERPMap": {"Regions": {"1": {
            "RegionID": 1, "RegionCode": "test",
            "Nodes": [{"Name": "1a", "HostName": "derp.example.com",
                       "DERPPort": 443, "STUNPort": 3478}]
        }}},
        "DNSConfig": {
            "Domains": ["example.ts.net"],
            "Resolvers": [{"Addr": "100.64.0.53"}],
            "ExtraRecords": [{"Name": "svc.example.ts.net",
                              "Type": "A", "Value": "100.64.0.9"}],
        },
        "Domain": "example.ts.net",
    }));
    assert_eq!(netmap.peers.len(), 2);
    assert_eq!(
        netmap.resolve_magic("nas.example.ts.net", false),
        Some("100.64.0.2".parse::<IpAddr>().unwrap())
    );
    assert_eq!(
        netmap.resolve_magic("nas", false),
        Some("100.64.0.2".parse::<IpAddr>().unwrap())
    );
    assert_eq!(
        netmap.resolve_magic("svc.example.ts.net", false),
        Some("100.64.0.9".parse::<IpAddr>().unwrap())
    );
    assert!(netmap.is_magic_name("unknown.example.ts.net"));
    assert!(is_tailnet_ip("100.100.1.2".parse().unwrap()));
    assert!(!is_tailnet_ip("192.168.1.1".parse().unwrap()));

    // 增量：OnlineChange + PeersChangedPatch + PeersRemoved。
    netmap.apply_map_response(&json!({
        "OnlineChange": {"2": false},
        "PeersChangedPatch": [{
            "NodeID": 3,
            "Endpoints": ["198.51.100.9:41641"],
            "DERPRegion": 2,
        }],
    }));
    assert_eq!(netmap.peers[0].online, Some(false));
    assert_eq!(netmap.peers[1].endpoints[0], "198.51.100.9:41641");
    assert_eq!(netmap.peers[1].home_derp, 2);
    netmap.apply_map_response(&json!({ "PeersRemoved": [2] }));
    assert_eq!(netmap.peers.len(), 1);

    // 出口节点：auto 单候选、显式名、none。
    assert_eq!(select_exit_node(&netmap, "auto"), Some(exit_key));
    assert_eq!(select_exit_node(&netmap, "exit"), Some(exit_key));
    assert_eq!(select_exit_node(&netmap, "none"), None);
    assert_eq!(select_exit_node(&netmap, "missing"), None);

    // 路由：accept-routes 关时子网不纳入，默认路由仅出口。
    let mut cfg = NodeConfig::parse(
        r#"{"protocol":"tailscale","auth_key":"tskey-auth-test"}"#,
    )
    .unwrap();
    cfg.exit_node = "auto".into();
    let routes = build_routes(&netmap, &cfg);
    assert_eq!(
        route_to_peer(&routes, "8.8.8.8".parse().unwrap()),
        Some(exit_key)
    );
    assert_eq!(
        route_to_peer(&routes, "100.64.0.3".parse().unwrap()),
        Some(exit_key)
    );
    cfg.exit_node = "none".into();
    let routes = build_routes(&netmap, &cfg);
    assert_eq!(route_to_peer(&routes, "8.8.8.8".parse().unwrap()), None);
}

#[test]
fn derp_disco_stun_nacl_codecs() {
    // NaCl box 往返。
    let alice = key(21);
    let bob = key(22);
    let boxed = nacl_box_seal(
        &alice,
        &public_from_private(&bob),
        b"secret-payload",
    );
    let opened = nacl_box_open(
        &bob,
        &public_from_private(&alice),
        &boxed,
    )
    .unwrap();
    assert_eq!(opened, b"secret-payload");

    // DERP 帧增量解码（分片喂入）。
    let frame = derp_encode_frame(
        DERP_FRAME_SEND_PACKET,
        &[key(1).as_slice(), b"wg"].concat(),
    );
    let mut decoder = DerpDecoder::new();
    assert!(decoder.push(&frame[..3]).unwrap().is_empty());
    let frames = decoder.push(&frame[3..]).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].0, DERP_FRAME_SEND_PACKET);
    assert_eq!(&frames[0].1[32..], b"wg");

    // ClientInfo 可被服务端解开。
    let node = key(23);
    let derp_server = key(24);
    let info = derp_client_info(
        &node,
        &public_from_private(&derp_server),
    );
    assert_eq!(&info[..32], public_from_private(&node).as_slice());
    let plain = nacl_box_open(
        &derp_server,
        &public_from_private(&node),
        &info[32..],
    )
    .unwrap();
    let value: Value = serde_json::from_slice(&plain).unwrap();
    assert_eq!(value["version"], 2);

    // disco ping/pong/call-me-maybe。
    let disco_a = key(25);
    let disco_b = key(26);
    let ping = disco_encode(
        &disco_a,
        &public_from_private(&disco_b),
        &DiscoMessage::Ping {
            txid: [7u8; 12],
            node_key: key(27),
        },
    );
    assert!(is_disco_packet(&ping));
    let (sender, message) = disco_decode(&disco_b, &ping).unwrap();
    assert_eq!(sender, public_from_private(&disco_a));
    assert_eq!(
        message,
        DiscoMessage::Ping {
            txid: [7u8; 12],
            node_key: key(27)
        }
    );
    let pong = disco_encode(
        &disco_b,
        &public_from_private(&disco_a),
        &DiscoMessage::Pong {
            txid: [7u8; 12],
            addr: "203.0.113.7:41641".parse().unwrap(),
        },
    );
    let (_, message) = disco_decode(&disco_a, &pong).unwrap();
    assert_eq!(
        message,
        DiscoMessage::Pong {
            txid: [7u8; 12],
            addr: "203.0.113.7:41641".parse().unwrap()
        }
    );

    // STUN 请求格式 + XOR-MAPPED 响应解析。
    let txid = [3u8; 12];
    let request = stun_binding_request(&txid);
    assert_eq!(request.len(), 40);
    assert!(is_stun_packet(&request));
    // 构造响应：XOR-MAPPED-ADDRESS 203.0.113.7:41641。
    let cookie: u32 = 0x2112_A442;
    let mut response = Vec::new();
    response.extend_from_slice(&0x0101u16.to_be_bytes());
    response.extend_from_slice(&12u16.to_be_bytes());
    response.extend_from_slice(&cookie.to_be_bytes());
    response.extend_from_slice(&txid);
    response.extend_from_slice(&0x0020u16.to_be_bytes());
    response.extend_from_slice(&8u16.to_be_bytes());
    response.push(0);
    response.push(0x01);
    response.extend_from_slice(
        &(41641u16 ^ (cookie >> 16) as u16).to_be_bytes(),
    );
    let ip = [203u8, 0, 113, 7];
    let cookie_bytes = cookie.to_be_bytes();
    for i in 0..4 {
        response.push(ip[i] ^ cookie_bytes[i]);
    }
    assert_eq!(
        stun_parse_response(&response, &txid),
        Some("203.0.113.7:41641".parse::<SocketAddr>().unwrap())
    );
}

#[test]
fn trusttunnel_frame_codecs() {
    // UDP 出站帧布局（规范 §6.3）。
    let frame = encode_udp_outgoing(
        "10.255.0.1".parse().unwrap(),
        49152,
        "8.8.8.8".parse().unwrap(),
        53,
        "",
        b"dns",
    );
    let body_len =
        u32::from_be_bytes(frame[0..4].try_into().unwrap()) as usize;
    assert_eq!(body_len, frame.len() - 4);
    assert_eq!(&frame[4..16], &[0u8; 12]); // IPv4 零填充
    assert_eq!(&frame[16..20], &[10, 255, 0, 1]);
    assert_eq!(
        u16::from_be_bytes(frame[20..22].try_into().unwrap()),
        49152
    );

    // 入站帧增量解码。
    let mut incoming = Vec::new();
    let body_len = 36 + 3;
    incoming.extend_from_slice(&(body_len as u32).to_be_bytes());
    let mut src = [0u8; 16];
    src[12..].copy_from_slice(&[8, 8, 8, 8]);
    incoming.extend_from_slice(&src);
    incoming.extend_from_slice(&53u16.to_be_bytes());
    let mut dst = [0u8; 16];
    dst[12..].copy_from_slice(&[10, 255, 0, 1]);
    incoming.extend_from_slice(&dst);
    incoming.extend_from_slice(&49152u16.to_be_bytes());
    incoming.extend_from_slice(b"dns");
    let mut decoder = UdpFrameDecoder::new();
    assert!(decoder.push(&incoming[..10]).unwrap().is_empty());
    let frames = decoder.push(&incoming[10..]).unwrap();
    assert_eq!(frames.len(), 1);
    assert_eq!(frames[0].src, "8.8.8.8".parse::<IpAddr>().unwrap());
    assert_eq!(frames[0].dst_port, 49152);
    assert_eq!(frames[0].payload, b"dns");

    // ICMP 编解码。
    let request = encode_icmp_request(
        0x1234,
        "100.64.0.2".parse().unwrap(),
        7,
        64,
        56,
    );
    assert_eq!(request.len(), 23);
    let mut reply = Vec::new();
    reply.extend_from_slice(&0x1234u16.to_be_bytes());
    let mut src = [0u8; 16];
    src[12..].copy_from_slice(&[100, 64, 0, 2]);
    reply.extend_from_slice(&src);
    reply.push(0);
    reply.push(0);
    reply.extend_from_slice(&7u16.to_be_bytes());
    let decoded = decode_icmp_reply(&reply).unwrap();
    assert_eq!(decoded.id, 0x1234);
    assert_eq!(decoded.src, "100.64.0.2".parse::<IpAddr>().unwrap());
    assert_eq!(decoded.seq, 7);

    assert_eq!(
        basic_auth_header("user", "pass"),
        "Basic dXNlcjpwYXNz"
    );
    assert_eq!(authority("example.com", 443), "example.com:443");
    assert_eq!(authority("2001:db8::1", 443), "[2001:db8::1]:443");
    // DER 链取首证书。
    let chain = [0x30, 0x03, 1, 2, 3, 0x30, 0x01, 9];
    assert_eq!(first_der(&chain), Some(&chain[..5]));
    assert_eq!(first_der(&[1, 2]), None);
}

#[test]
fn config_validation_errors() {
    // Tailscale：无 auth key 且无身份报错；advertise 已接线可解析。
    assert!(NodeConfig::parse(r#"{"protocol":"tailscale"}"#).is_err());
    assert!(NodeConfig::parse(
        r#"{"protocol":"tailscale","auth_key":"k","advertise_exit_node":true}"#
    )
    .is_ok());
    assert!(NodeConfig::parse(
        r#"{"protocol":"tailscale","auth_key":"k","control_url":"ftp://x"}"#
    )
    .is_err());
    assert!(NodeConfig::parse(
        r#"{"protocol":"tailscale","auth_key":"k","control_url":"https://headscale.example.com","exit_node":"auto","accept_routes":true}"#
    )
    .is_ok());
    // TrustTunnel：缺凭据、未知 protocol、alpn 不符。
    assert!(NodeConfig::parse(
        r#"{"protocol":"trusttunnel","host":"vpn.example.com","port":443}"#
    )
    .is_err());
    assert!(NodeConfig::parse(
        r#"{"protocol":"trusttunnel","host":"vpn.example.com","port":443,"username":"u","password":"p","tt_protocol":"http1"}"#
    )
    .is_err());
    assert!(NodeConfig::parse(
        r#"{"protocol":"trusttunnel","host":"vpn.example.com","port":443,"username":"u","password":"p","tt_protocol":"http3","alpn":["h2"]}"#
    )
    .is_err());
    assert!(NodeConfig::parse(
        r#"{"protocol":"trusttunnel","host":"vpn.example.com","port":443,"username":"u","password":"p"}"#
    )
    .is_ok());
    // 未知字段严格报错。
    assert!(NodeConfig::parse(
        r#"{"protocol":"tailscale","auth_key":"k","bogus":1}"#
    )
    .is_err());
}

// MARK: - 回环假服务器

struct Collector {
    events: Arc<Mutex<Vec<(u64, Event)>>>,
}

impl Collector {
    fn new() -> (Self, orbit_protocol::quic_client::EventSink) {
        let events = Arc::new(Mutex::new(Vec::new()));
        let sink_events = events.clone();
        let sink = Arc::new(move |id, event| {
            sink_events.lock().unwrap().push((id, event));
        });
        (Self { events }, sink)
    }

    async fn wait_for<F: Fn(&[(u64, Event)]) -> bool>(
        &self,
        what: &str,
        pred: F,
    ) {
        for _ in 0..400 {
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
}

async fn read_head(
    stream: &mut tokio::net::TcpStream,
) -> (String, Vec<u8>) {
    let mut buf = Vec::new();
    let mut chunk = [0u8; 4096];
    loop {
        if let Some(pos) = buf
            .windows(4)
            .position(|w| w == b"\r\n\r\n")
        {
            let head =
                String::from_utf8_lossy(&buf[..pos]).to_string();
            return (head, buf[pos + 4..].to_vec());
        }
        let n = stream.read(&mut chunk).await.unwrap();
        assert!(n > 0, "假服务器读到 EOF");
        buf.extend_from_slice(&chunk[..n]);
    }
}

fn b64_decode(input: &str) -> Vec<u8> {
    let mut table = [255u8; 256];
    for (i, c) in b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/"
        .iter()
        .enumerate()
    {
        table[*c as usize] = i as u8;
    }
    let mut out = Vec::new();
    let mut acc = 0u32;
    let mut bits = 0;
    for &c in input.as_bytes() {
        if c == b'=' {
            break;
        }
        let v = table[c as usize];
        assert!(v != 255, "base64 字符无效");
        acc = (acc << 6) | v as u32;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
        }
    }
    out
}

/// 假 DERP 中继：多连接按 node key 路由 SendPacket→RecvPacket。
async fn spawn_fake_derp() -> u16 {
    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let server_private = key(50);
    let routes: Arc<Mutex<HashMap<[u8; 32], tokio::sync::mpsc::Sender<Vec<u8>>>>> =
        Arc::new(Mutex::new(HashMap::new()));
    tokio::spawn(async move {
        loop {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let routes = routes.clone();
            tokio::spawn(async move {
                let (head, leftover) = read_head(&mut stream).await;
                assert!(head.contains("Upgrade: DERP"), "{head}");
                let mut hello =
                    b"HTTP/1.1 101 Switching Protocols\r\n\r\n"
                        .to_vec();
                let mut server_key_payload = DERP_MAGIC.to_vec();
                server_key_payload.extend_from_slice(
                    &public_from_private(&server_private),
                );
                hello.extend(derp_encode_frame(
                    DERP_FRAME_SERVER_KEY,
                    &server_key_payload,
                ));
                stream.write_all(&hello).await.unwrap();
                let (mut read_half, mut write_half) =
                    stream.into_split();
                let (tx, mut rx) =
                    tokio::sync::mpsc::channel::<Vec<u8>>(64);
                tokio::spawn(async move {
                    while let Some(frame) = rx.recv().await {
                        if write_half.write_all(&frame).await.is_err() {
                            return;
                        }
                    }
                });
                let mut decoder = DerpDecoder::new();
                let mut pending = decoder.push(&leftover).unwrap();
                let mut node_public: Option<[u8; 32]> = None;
                let mut chunk = [0u8; 8192];
                loop {
                    while !pending.is_empty() {
                        let (frame_type, payload) =
                            pending.remove(0);
                        match frame_type {
                            DERP_FRAME_CLIENT_INFO => {
                                let node: [u8; 32] = payload[..32]
                                    .try_into()
                                    .unwrap();
                                let plain = nacl_box_open(
                                    &server_private,
                                    &node,
                                    &payload[32..],
                                )
                                .expect("ClientInfo box");
                                let value: Value =
                                    serde_json::from_slice(&plain)
                                        .unwrap();
                                assert_eq!(value["version"], 2);
                                node_public = Some(node);
                                routes
                                    .lock()
                                    .unwrap()
                                    .insert(node, tx.clone());
                                let info = nacl_box_seal(
                                    &server_private,
                                    &node,
                                    br#"{"version":2}"#,
                                );
                                let _ = tx
                                    .send(derp_encode_frame(
                                        DERP_FRAME_SERVER_INFO,
                                        &info,
                                    ))
                                    .await;
                            }
                            DERP_FRAME_SEND_PACKET => {
                                let dst: [u8; 32] = payload[..32]
                                    .try_into()
                                    .unwrap();
                                let route = routes
                                    .lock()
                                    .unwrap()
                                    .get(&dst)
                                    .cloned();
                                if let Some(route) = route {
                                    let mut relay = node_public
                                        .unwrap()
                                        .to_vec();
                                    relay
                                        .extend_from_slice(&payload[32..]);
                                    let _ = route
                                        .send(derp_encode_frame(
                                            DERP_FRAME_RECV_PACKET,
                                            &relay,
                                        ))
                                        .await;
                                }
                            }
                            DERP_FRAME_PING => {
                                let _ = tx
                                    .send(derp_encode_frame(
                                        DERP_FRAME_PONG,
                                        &payload,
                                    ))
                                    .await;
                            }
                            _ => {}
                        }
                    }
                    match read_half.read(&mut chunk).await {
                        Ok(0) | Err(_) => return,
                        Ok(n) => {
                            pending = decoder
                                .push(&chunk[..n])
                                .unwrap();
                        }
                    }
                }
            });
        }
    });
    port
}

/// 假控制面：/key + /ts2021 Noise + early payload + h2
/// register/map。返回 (端口, 收到的 register 请求记录)。
async fn spawn_fake_control(
    derp_port: u16,
    engine_node_public: [u8; 32],
    peer_node_public: [u8; 32],
    peer_disco_public: [u8; 32],
) -> (u16, Arc<Mutex<Vec<Value>>>) {
    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let registers = Arc::new(Mutex::new(Vec::new()));
    let server_private = key(51);
    tokio::spawn({
        let registers = registers.clone();
        async move {
            loop {
                let Ok((mut stream, _)) = listener.accept().await
                else {
                    return;
                };
                let registers = registers.clone();
                tokio::spawn(async move {
                    let (head, leftover) =
                        read_head(&mut stream).await;
                    if head.starts_with("GET /key") {
                        let body = json!({
                            "publicKey": format_key(
                                "mkey",
                                &public_from_private(&server_private),
                            )
                        })
                        .to_string();
                        let response = format!(
                            "HTTP/1.1 200 OK\r\ncontent-length: {}\r\n\r\n{}",
                            body.len(),
                            body
                        );
                        stream
                            .write_all(response.as_bytes())
                            .await
                            .unwrap();
                        return;
                    }
                    assert!(
                        head.starts_with("POST /ts2021"),
                        "{head}"
                    );
                    let handshake_b64 = head
                        .lines()
                        .find_map(|line| {
                            let (name, value) =
                                line.split_once(':')?;
                            if name.trim().eq_ignore_ascii_case(
                                "x-tailscale-handshake",
                            ) {
                                Some(value.trim().to_string())
                            } else {
                                None
                            }
                        })
                        .expect("handshake header");
                    let initiation =
                        b64_decode(&handshake_b64);
                    let server_side = NoiseServerHandshake::accept(
                        CAPVER,
                        server_private,
                        &initiation,
                    )
                    .unwrap();
                    let (response, mut transport) =
                        server_side.respond();
                    let early_json = br#"{"nodeKeyChallenge":"test"}"#;
                    let mut early = EARLY_PAYLOAD_MAGIC.to_vec();
                    early.extend_from_slice(
                        &(early_json.len() as u32).to_be_bytes(),
                    );
                    early.extend_from_slice(early_json);
                    let mut hello =
                        b"HTTP/1.1 101 Switching Protocols\r\nUpgrade: tailscale-control-protocol\r\nConnection: upgrade\r\n\r\n"
                            .to_vec();
                    hello.extend_from_slice(&response);
                    hello.extend(
                        transport.encrypt_records(&early),
                    );
                    stream.write_all(&hello).await.unwrap();
                    let noise_stream = NoiseStream::new(
                        stream,
                        transport,
                        leftover,
                    );
                    let mut h2conn =
                        h2::server::handshake(noise_stream)
                            .await
                            .unwrap();
                    while let Some(request) = h2conn.accept().await {
                        let Ok((req, mut respond)) = request else {
                            return;
                        };
                        let path =
                            req.uri().path().to_string();
                        let registers = registers.clone();
                        tokio::spawn(async move {
                            let mut body = Vec::new();
                            let mut recv = req.into_body();
                            while let Some(chunk) =
                                recv.data().await
                            {
                                let chunk = chunk.unwrap();
                                let _ = recv.flow_control()
                                    .release_capacity(chunk.len());
                                body.extend_from_slice(&chunk);
                            }
                            let value: Value =
                                serde_json::from_slice(&body)
                                    .unwrap_or(json!(null));
                            if path == "/machine/register" {
                                registers
                                    .lock()
                                    .unwrap()
                                    .push(value);
                                let response =
                                    http::Response::builder()
                                        .status(200)
                                        .body(())
                                        .unwrap();
                                let mut send = respond
                                    .send_response(response, false)
                                    .unwrap();
                                send.send_data(
                                    bytes::Bytes::from_static(
                                        br#"{"MachineAuthorized":true}"#,
                                    ),
                                    true,
                                )
                                .unwrap();
                            } else if path == "/machine/map" {
                                let response =
                                    http::Response::builder()
                                        .status(200)
                                        .body(())
                                        .unwrap();
                                let mut send = respond
                                    .send_response(response, false)
                                    .unwrap();
                                let stream_mode =
                                    value["Stream"].as_bool()
                                        == Some(true);
                                let netmap = json!({
                                    "Node": {
                                        "ID": 1,
                                        "StableID": "self",
                                        "Name": "self.example.ts.net",
                                        "Key": format_key("nodekey", &engine_node_public),
                                        "Addresses": ["100.64.0.1/32"],
                                        "AllowedIPs": ["100.64.0.1/32"],
                                        "HomeDERP": 1,
                                        "Online": true,
                                    },
                                    "Peers": [{
                                        "ID": 2,
                                        "StableID": "peer",
                                        "Name": "peer.example.ts.net",
                                        "Key": format_key("nodekey", &peer_node_public),
                                        "DiscoKey": format_key("discokey", &peer_disco_public),
                                        "Addresses": ["100.64.0.2/32"],
                                        "AllowedIPs": ["100.64.0.2/32"],
                                        "Endpoints": [],
                                        "HomeDERP": 1,
                                        "Online": true,
                                    }],
                                    "DERPMap": {"Regions": {"1": {
                                        "RegionID": 1,
                                        "RegionCode": "test",
                                        "Nodes": [{
                                            "Name": "1a",
                                            "HostName": "127.0.0.1",
                                            "DERPPort": derp_port,
                                            "STUNPort": -1,
                                            "ForceHTTP": true,
                                            "InsecureForTests": true,
                                        }]
                                    }}},
                                    "DNSConfig": {
                                        "Domains": ["example.ts.net"],
                                    },
                                    "Domain": "example.ts.net",
                                });
                                let frame =
                                    encode_map_frame(&netmap);
                                let _ = send.send_data(
                                    bytes::Bytes::from(frame),
                                    !stream_mode,
                                );
                                if stream_mode {
                                    // 保持流打开。
                                    tokio::time::sleep(
                                        Duration::from_secs(120),
                                    )
                                    .await;
                                }
                            }
                        });
                    }
                });
            }
        }
    });
    (port, registers)
}

fn hex_key(seed: u8) -> String {
    key(seed).iter().map(|b| format!("{b:02x}")).collect()
}

/// 引擎端到端：假控制面注册+netmap、DERP 中继、假 peer
/// WireGuard responder + 内层 TCP echo，MagicDNS 名称寻址。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tailscale_engine_loopback_derp_only() {
    let derp_port = spawn_fake_derp().await;
    let engine_node_private = key(42);
    let peer_node_private = key(44);
    let peer_disco_private = key(45);
    let (control_port, registers) = spawn_fake_control(
        derp_port,
        public_from_private(&engine_node_private),
        public_from_private(&peer_node_private),
        public_from_private(&peer_disco_private),
    )
    .await;

    // 假 peer：DERP 客户端 + WG responder + TCP echo 栈。
    let peer_identity = Identity {
        machine_private: key(46),
        node_private: peer_node_private,
        disco_private: peer_disco_private,
    };
    let derp_node = DerpNodeInfo {
        name: "1a".into(),
        host_name: "127.0.0.1".into(),
        cert_name: String::new(),
        ipv4: String::new(),
        ipv6: String::new(),
        stun_port: 0,
        stun_only: false,
        derp_port,
        insecure_for_tests: true,
        force_http: true,
    };
    let (peer_derp_tx, mut peer_derp_rx) =
        connect_derp(&derp_node, &peer_identity, true, false)
            .await
            .unwrap();
    let engine_node_public =
        public_from_private(&engine_node_private);
    tokio::spawn(async move {
        let mut crypto = PeerCrypto::new(
            peer_node_private,
            engine_node_public,
            [0u8; 32],
            None,
        );
        let mut stack = WgStack::new(
            Some("100.64.0.2".parse().unwrap()),
            None,
            1280,
        );
        stack.listen_tcp(80).unwrap();
        loop {
            let event = tokio::time::timeout(
                Duration::from_millis(50),
                peer_derp_rx.recv(),
            )
            .await;
            if let Ok(Some(DerpEvent::Packet { src_key: src, packet })) =
                event
            {
                if is_disco_packet(&packet) {
                    // disco ping：回 pong（DERP 路径约定地址）。
                    if let Ok((sender, DiscoMessage::Ping { txid, .. })) =
                        disco_decode(&peer_disco_private, &packet)
                    {
                        let pong = disco_encode(
                            &peer_disco_private,
                            &sender,
                            &DiscoMessage::Pong {
                                txid,
                                addr: "127.3.3.40:1".parse().unwrap(),
                            },
                        );
                        let _ = peer_derp_tx
                            .send(DerpSend { dst_key: src, packet: pong })
                            .await;
                    }
                } else if packet.first() == Some(&1) {
                    if let Ok(response) =
                        crypto.handle_initiation(&packet)
                    {
                        let _ = peer_derp_tx
                            .send(DerpSend { dst_key: src, packet: response })
                            .await;
                    }
                } else if packet.first() == Some(&4) {
                    if let Ok(inner) =
                        crypto.decrypt_transport(&packet)
                    {
                        if !inner.is_empty() {
                            stack.input_packet(inner);
                        }
                    }
                }
            }
            let (packets, events) = stack.poll();
            for event in events {
                if let StackEvent::TcpData { id, data } = event {
                    stack.send_tcp(id, &data);
                }
            }
            let (packets2, _) = stack.poll();
            for inner in packets.into_iter().chain(packets2) {
                if let Ok(sealed) =
                    crypto.encrypt_transport(&inner)
                {
                    let _ = peer_derp_tx
                        .send(DerpSend { dst_key: engine_node_public, packet: sealed })
                        .await;
                }
            }
        }
    });

    let (collector, sink) = Collector::new();
    let manager = Manager::new(sink).unwrap();
    let cfg = json!({
        "protocol": "tailscale",
        "auth_key": "tskey-auth-test-placeholder",
        "control_url": format!("http://127.0.0.1:{control_port}"),
        "hostname": "test-node",
        "derp_only": true,
        "machine_key": hex_key(41),
        "node_key": hex_key(42),
        "disco_key": hex_key(43),
    })
    .to_string();
    manager
        .connect_tcp(1, &cfg, "peer.example.ts.net", 80)
        .unwrap();
    collector
        .wait_for("tailscale connected", |events| {
            events.iter().any(|(id, e)| {
                *id == 1 && *e == Event::Connected
            })
        })
        .await;
    manager
        .send(1, b"hello-tailnet".to_vec())
        .unwrap();
    collector
        .wait_for("tailscale echo", |events| {
            events.iter().any(|(id, e)| {
                *id == 1
                    && matches!(e, Event::Data(d) if &d[..] == b"hello-tailnet")
            })
        })
        .await;
    // 注册请求确实带 auth key 与 node key。
    let registers = registers.lock().unwrap();
    assert!(!registers.is_empty());
    assert_eq!(
        registers[0]["Auth"]["AuthKey"],
        "tskey-auth-test-placeholder"
    );
    assert_eq!(
        registers[0]["NodeKey"],
        format_key(
            "nodekey",
            &public_from_private(&engine_node_private)
        )
    );
}


/// Tailscale 作 underlying-proxy 前置：TCP 链式经
/// 共享引擎（假控制面+DERP+假 peer，MagicDNS 寻址）
/// 回显两次 + UDP 中继回显 + 配置无效失败带「前置」。
#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn tailscale_as_underlying_proxy_loopback() {
    let derp_port = spawn_fake_derp().await;
    let engine_node_private = key(62);
    let peer_node_private = key(64);
    let peer_disco_private = key(65);
    let (control_port, _registers) = spawn_fake_control(
        derp_port,
        public_from_private(&engine_node_private),
        public_from_private(&peer_node_private),
        public_from_private(&peer_disco_private),
    )
    .await;
    let peer_identity = Identity {
        machine_private: key(66),
        node_private: peer_node_private,
        disco_private: peer_disco_private,
    };
    let derp_node = DerpNodeInfo {
        name: "1a".into(),
        host_name: "127.0.0.1".into(),
        cert_name: String::new(),
        ipv4: String::new(),
        ipv6: String::new(),
        stun_port: 0,
        stun_only: false,
        derp_port,
        insecure_for_tests: true,
        force_http: true,
    };
    let (peer_derp_tx, mut peer_derp_rx) =
        connect_derp(&derp_node, &peer_identity, true, false)
            .await
            .unwrap();
    let engine_node_public =
        public_from_private(&engine_node_private);
    tokio::spawn(async move {
        let mut crypto = PeerCrypto::new(
            peer_node_private,
            engine_node_public,
            [0u8; 32],
            None,
        );
        let mut stack = WgStack::new(
            Some("100.64.0.2".parse().unwrap()),
            None,
            1280,
        );
        stack.listen_tcp(80).unwrap();
        loop {
            let event = tokio::time::timeout(
                Duration::from_millis(50),
                peer_derp_rx.recv(),
            )
            .await;
            if let Ok(Some(DerpEvent::Packet { src_key: src, packet })) =
                event
            {
                if is_disco_packet(&packet) {
                    if let Ok((sender, DiscoMessage::Ping { txid, .. })) =
                        disco_decode(&peer_disco_private, &packet)
                    {
                        let pong = disco_encode(
                            &peer_disco_private,
                            &sender,
                            &DiscoMessage::Pong {
                                txid,
                                addr: "127.3.3.40:1".parse().unwrap(),
                            },
                        );
                        let _ = peer_derp_tx
                            .send(DerpSend { dst_key: src, packet: pong })
                            .await;
                    }
                } else if packet.first() == Some(&1) {
                    if let Ok(response) =
                        crypto.handle_initiation(&packet)
                    {
                        let _ = peer_derp_tx
                            .send(DerpSend { dst_key: src, packet: response })
                            .await;
                    }
                } else if packet.first() == Some(&4) {
                    if let Ok(mut inner) =
                        crypto.decrypt_transport(&packet)
                    {
                        // 内层 UDP：src/dst 地址与端口互换
                        // 原样回显（校验和因交换不变）。
                        let is_udp = inner.len() >= 28
                            && inner[0] >> 4 == 4
                            && inner[9] == 17;
                        if is_udp {
                            let ihl = (inner[0] & 0x0f) as usize * 4;
                            if inner.len() >= ihl + 8 {
                                inner.swap(12, 16);
                                inner.swap(13, 17);
                                inner.swap(14, 18);
                                inner.swap(15, 19);
                                inner.swap(ihl, ihl + 2);
                                inner.swap(ihl + 1, ihl + 3);
                                if let Ok(sealed) =
                                    crypto.encrypt_transport(&inner)
                                {
                                    let _ = peer_derp_tx
                                        .send(DerpSend {
                                            dst_key: engine_node_public,
                                            packet: sealed,
                                        })
                                        .await;
                                }
                                continue;
                            }
                        }
                        if !inner.is_empty() {
                            stack.input_packet(inner);
                        }
                    }
                }
            }
            let (packets, events) = stack.poll();
            for event in events {
                if let StackEvent::TcpData { id, data } = event {
                    stack.send_tcp(id, &data);
                }
            }
            let (packets2, _) = stack.poll();
            for inner in packets.into_iter().chain(packets2) {
                if let Ok(sealed) =
                    crypto.encrypt_transport(&inner)
                {
                    let _ = peer_derp_tx
                        .send(DerpSend { dst_key: engine_node_public, packet: sealed })
                        .await;
                }
            }
        }
    });

    let ts_json = json!({
        "protocol": "tailscale",
        "auth_key": "tskey-auth-test-placeholder",
        "control_url": format!("http://127.0.0.1:{control_port}"),
        "hostname": "front-node",
        "derp_only": true,
        "machine_key": hex_key(61),
        "node_key": hex_key(62),
        "disco_key": hex_key(63),
    })
    .to_string();
    // TCP 链式回显两次（共享引擎：第二次不重新注册）。
    for payload in [b"via ts 1".as_slice(), b"via ts 2".as_slice()] {
        let main_cfg = NodeConfig::parse(&format!(
            r#"{{"protocol":"ss","host":"peer.example.ts.net","port":80,
            "password":"x","ss_method":"aes-128-gcm",
            "underlying":{ts_json}}}"#
        ))
        .unwrap();
        let mut stream = orbit_protocol::chain::dial_tcp(
            &main_cfg,
            "peer.example.ts.net",
            80,
        )
        .await
        .unwrap();
        stream.write_all(payload).await.unwrap();
        let mut buf = vec![0u8; payload.len()];
        tokio::time::timeout(
            Duration::from_secs(15),
            stream.read_exact(&mut buf),
        )
        .await
        .unwrap()
        .unwrap();
        assert_eq!(&buf, payload);
        drop(stream);
    }
    // UDP 中继回显（重发保活防首包排队过期）。
    let ts_cfg = NodeConfig::parse(&ts_json).unwrap();
    let target: SocketAddr = "100.64.0.2:5353".parse().unwrap();
    let socket =
        orbit_protocol::chain::open_udp_relay_socket(&ts_cfg, target)
            .await
            .unwrap();
    let deadline = std::time::Instant::now() + Duration::from_secs(15);
    let mut buf = [0u8; 2048];
    loop {
        assert!(
            std::time::Instant::now() < deadline,
            "TS 前置 UDP 回显超时"
        );
        socket
            .try_send(&quinn::udp::Transmit {
                destination: target,
                ecn: None,
                contents: b"udp via ts",
                segment_size: None,
                src_ip: None,
            })
            .unwrap();
        let mut meta = [quinn::udp::RecvMeta::default()];
        let received = tokio::time::timeout(
            Duration::from_millis(500),
            async {
                loop {
                    let mut bufs =
                        [std::io::IoSliceMut::new(&mut buf)];
                    match socket.poll_recv(
                        &mut std::task::Context::from_waker(
                            futures::task::noop_waker_ref(),
                        ),
                        &mut bufs,
                        &mut meta,
                    ) {
                        std::task::Poll::Ready(Ok(n)) => {
                            return (n, meta[0]);
                        }
                        std::task::Poll::Ready(Err(e)) => panic!("{e}"),
                        std::task::Poll::Pending => {
                            tokio::time::sleep(
                                Duration::from_millis(10),
                            )
                            .await;
                        }
                    }
                }
            },
        )
        .await;
        if let Ok((n, meta)) = received {
            assert_eq!(n, 1);
            assert_eq!(meta.addr, target);
            assert_eq!(&buf[..meta.len], b"udp via ts");
            break;
        }
    }
    drop(socket);

    // 配置无效（control_url 非法）：失败带「前置 Tailscale」。
    let mut bad_ts = ts_cfg.clone();
    bad_ts.control_url = "ftp://x".into();
    let mut main_cfg = NodeConfig::parse(
        r#"{"protocol":"ss","host":"peer.example.ts.net","port":80,
        "password":"x","ss_method":"aes-128-gcm"}"#,
    )
    .unwrap();
    main_cfg.underlying = Some(Box::new(bad_ts));
    let err = orbit_protocol::chain::dial_tcp(
        &main_cfg,
        "peer.example.ts.net",
        80,
    )
    .await
    .err()
    .expect("control_url 非法应失败");
    assert!(err.contains("前置 Tailscale"), "{err}");
}

// MARK: - TrustTunnel 假 endpoint

fn test_cert() -> (
    Vec<rustls::pki_types::CertificateDer<'static>>,
    rustls::pki_types::PrivateKeyDer<'static>,
) {
    let cert = rcgen::generate_simple_self_signed(vec![
        "localhost".to_string(),
    ])
    .expect("rcgen");
    let key = rustls::pki_types::PrivateKeyDer::Pkcs8(
        cert.key_pair.serialize_der().into(),
    );
    (vec![cert.cert.der().clone()], key)
}

/// 假 TrustTunnel H2 endpoint：校验 Basic 认证，_check 200、
/// TCP echo、_udp2 帧 echo（交换源/目的）。
#[allow(deprecated)]
async fn spawn_fake_tt_h2() -> u16 {
    let listener =
        tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let (certs, key) = test_cert();
    let mut tls = rustls::ServerConfig::builder_with_provider(
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    tls.alpn_protocols = vec![b"h2".to_vec()];
    let acceptor =
        tokio_rustls::TlsAcceptor::from(Arc::new(tls));
    tokio::spawn(async move {
        loop {
            let Ok((stream, _)) = listener.accept().await else {
                return;
            };
            let acceptor = acceptor.clone();
            tokio::spawn(async move {
                let Ok(tls_stream) = acceptor.accept(stream).await
                else {
                    return;
                };
                let Ok(mut h2conn) =
                    h2::server::handshake(tls_stream).await
                else {
                    return;
                };
                while let Some(request) = h2conn.accept().await {
                    let Ok((req, mut respond)) = request else {
                        return;
                    };
                    tokio::spawn(async move {
                        let authority = req
                            .uri()
                            .authority()
                            .map(|a| a.to_string())
                            .unwrap_or_default();
                        let auth = req
                            .headers()
                            .get("proxy-authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        if auth
                            != basic_auth_header("user", "pass")
                        {
                            let response =
                                http::Response::builder()
                                    .status(407)
                                    .body(())
                                    .unwrap();
                            let _ = respond
                                .send_response(response, true);
                            return;
                        }
                        let response = http::Response::builder()
                            .status(200)
                            .body(())
                            .unwrap();
                        let Ok(mut send) =
                            respond.send_response(response, false)
                        else {
                            return;
                        };
                        let mut recv = req.into_body();
                        if authority == "_check" {
                            let _ = send.send_data(
                                bytes::Bytes::new(),
                                true,
                            );
                            return;
                        }
                        if authority == "_udp2" {
                            // 读出站帧，交换源/目的回入站帧。
                            let mut buf = Vec::new();
                            while let Some(chunk) =
                                recv.data().await
                            {
                                let Ok(chunk) = chunk else {
                                    return;
                                };
                                let _ = recv.flow_control()
                                    .release_capacity(chunk.len());
                                buf.extend_from_slice(&chunk);
                                while buf.len() >= 4 {
                                    let body_len =
                                        u32::from_be_bytes(
                                            buf[0..4]
                                                .try_into()
                                                .unwrap(),
                                        ) as usize;
                                    if buf.len() < 4 + body_len {
                                        break;
                                    }
                                    let frame: Vec<u8> = buf
                                        .drain(..4 + body_len)
                                        .collect();
                                    // 出站: src16 srcport dst16
                                    // dstport app_len app payload
                                    let app_len =
                                        frame[40] as usize;
                                    let payload =
                                        &frame[41 + app_len..];
                                    let mut reply = Vec::new();
                                    reply.extend_from_slice(
                                        &((36 + payload.len())
                                            as u32)
                                            .to_be_bytes(),
                                    );
                                    reply.extend_from_slice(
                                        &frame[22..38],
                                    ); // dst -> src
                                    reply.extend_from_slice(
                                        &frame[38..40],
                                    );
                                    reply.extend_from_slice(
                                        &frame[4..20],
                                    ); // src -> dst
                                    reply.extend_from_slice(
                                        &frame[20..22],
                                    );
                                    reply
                                        .extend_from_slice(payload);
                                    if send
                                        .send_data(
                                            bytes::Bytes::from(
                                                reply,
                                            ),
                                            false,
                                        )
                                        .is_err()
                                    {
                                        return;
                                    }
                                }
                            }
                            return;
                        }
                        // TCP echo。
                        while let Some(chunk) = recv.data().await {
                            let Ok(chunk) = chunk else {
                                return;
                            };
                            let _ = recv
                                .flow_control()
                                .release_capacity(chunk.len());
                            if send
                                .send_data(chunk, false)
                                .is_err()
                            {
                                return;
                            }
                        }
                        let _ = send.send_data(
                            bytes::Bytes::new(),
                            true,
                        );
                    });
                }
            });
        }
    });
    port
}

fn tt_cfg(port: u16, password: &str, protocol: &str) -> String {
    json!({
        "protocol": "trusttunnel",
        "host": "127.0.0.1",
        "port": port,
        "username": "user",
        "password": password,
        "tt_protocol": protocol,
        "skip_cert_verify": true,
        "sni": "localhost",
    })
    .to_string()
}

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
async fn trusttunnel_h2_loopback_tcp_udp_auth() {
    let port = spawn_fake_tt_h2().await;
    let (collector, sink) = Collector::new();
    let manager = Manager::new(sink).unwrap();
    let cfg = tt_cfg(port, "pass", "http2");
    manager
        .connect_tcp(1, &cfg, "example.com", 80)
        .unwrap();
    collector
        .wait_for("tt h2 connected", |events| {
            events.iter().any(|(id, e)| {
                *id == 1 && *e == Event::Connected
            })
        })
        .await;
    manager.send(1, b"hello-tt".to_vec()).unwrap();
    collector
        .wait_for("tt h2 echo", |events| {
            events.iter().any(|(id, e)| {
                *id == 1
                    && matches!(e, Event::Data(d) if &d[..] == b"hello-tt")
            })
        })
        .await;

    manager.open_udp(2, &cfg, "8.8.8.8", 53).unwrap();
    collector
        .wait_for("tt udp connected", |events| {
            events.iter().any(|(id, e)| {
                *id == 2 && *e == Event::Connected
            })
        })
        .await;
    manager.send_udp(2, b"dns-query".to_vec()).unwrap();
    collector
        .wait_for("tt udp echo", |events| {
            events.iter().any(|(id, e)| {
                *id == 2
                    && matches!(e, Event::UdpData(d) if &d[..] == b"dns-query")
            })
        })
        .await;

    // 错误密码：407 明确报错。
    let bad = tt_cfg(port, "wrong", "http2");
    manager
        .connect_tcp(3, &bad, "example.com", 80)
        .unwrap();
    collector
        .wait_for("tt 407", |events| {
            events.iter().any(|(id, e)| {
                *id == 3
                    && matches!(e, Event::Error(m) if m.contains("407"))
            })
        })
        .await;
}

// 内存 UDP（沙箱禁止 UDP sendto，H3 回环用 channel 路由）。
#[derive(Default)]
struct Hub {
    sockets: Mutex<
        HashMap<SocketAddr, std::sync::Weak<InMemSocket>>,
    >,
    next_port: std::sync::atomic::AtomicU16,
}

impl Hub {
    fn make_socket(
        self: &Arc<Self>,
        port: u16,
    ) -> Arc<InMemSocket> {
        let addr: SocketAddr =
            format!("127.0.0.1:{port}").parse().unwrap();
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

    fn client_factory(
        self: &Arc<Self>,
    ) -> orbit_protocol::quic_client::SocketFactory {
        let hub = self.clone();
        Arc::new(move || {
            let port = 41000
                + hub.next_port.fetch_add(
                    1,
                    std::sync::atomic::Ordering::SeqCst,
                );
            hub.make_socket(port)
                as Arc<dyn quinn::AsyncUdpSocket>
        })
    }
}

#[derive(Debug)]
struct InMemSocket {
    addr: SocketAddr,
    hub: Arc<Hub>,
    inbox:
        Mutex<std::collections::VecDeque<(Vec<u8>, SocketAddr)>>,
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

    fn try_send(
        &self,
        transmit: &quinn::udp::Transmit,
    ) -> std::io::Result<()> {
        let segment =
            transmit.segment_size.unwrap_or(transmit.contents.len());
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

#[tokio::test(flavor = "multi_thread", worker_threads = 4)]
#[allow(deprecated)]
async fn trusttunnel_h3_loopback_tcp() {
    let hub = Arc::new(Hub::default());
    let (certs, key) = test_cert();
    let mut tls = rustls::ServerConfig::builder_with_provider(
        Arc::new(rustls::crypto::ring::default_provider()),
    )
    .with_safe_default_protocol_versions()
    .unwrap()
    .with_no_client_auth()
    .with_single_cert(certs, key)
    .unwrap();
    tls.alpn_protocols = vec![b"h3".to_vec()];
    let quic_tls =
        quinn::crypto::rustls::QuicServerConfig::try_from(tls)
            .unwrap();
    let mut server_config =
        quinn::ServerConfig::with_crypto(Arc::new(quic_tls));
    let mut transport = quinn::TransportConfig::default();
    transport.max_concurrent_bidi_streams(256u32.into());
    transport.max_concurrent_uni_streams(256u32.into());
    server_config.transport_config(Arc::new(transport));
    let endpoint = quinn::Endpoint::new_with_abstract_socket(
        quinn::EndpointConfig::default(),
        Some(server_config),
        hub.make_socket(4433),
        quinn::default_runtime().unwrap(),
    )
    .unwrap();
    tokio::spawn(async move {
        while let Some(incoming) = endpoint.accept().await {
            tokio::spawn(async move {
                let Ok(conn) = incoming.await else { return };
                let Ok(mut h3conn) = h3::server::Connection::new(
                    h3_quinn::Connection::new(conn),
                )
                .await
                else {
                    return;
                };
                loop {
                    let Ok(Some(resolver)) =
                        h3conn.accept().await
                    else {
                        return;
                    };
                    tokio::spawn(async move {
                        let Ok((req, mut stream)) =
                            resolver.resolve_request().await
                        else {
                            return;
                        };
                        let authority = req
                            .uri()
                            .authority()
                            .map(|a| a.to_string())
                            .unwrap_or_default();
                        let auth = req
                            .headers()
                            .get("proxy-authorization")
                            .and_then(|v| v.to_str().ok())
                            .unwrap_or("")
                            .to_string();
                        let status = if auth
                            == basic_auth_header("user", "pass")
                        {
                            200
                        } else {
                            407
                        };
                        let response = http::Response::builder()
                            .status(status)
                            .body(())
                            .unwrap();
                        if stream
                            .send_response(response)
                            .await
                            .is_err()
                        {
                            return;
                        }
                        if authority == "_check" {
                            let _ = stream.finish().await;
                            return;
                        }
                        use bytes::Buf;
                        while let Ok(Some(mut data)) =
                            stream.recv_data().await
                        {
                            let chunk = data
                                .copy_to_bytes(data.remaining());
                            if stream.send_data(chunk).await.is_err()
                            {
                                return;
                            }
                        }
                        let _ = stream.finish().await;
                    });
                }
            });
        }
    });

    let (collector, sink) = Collector::new();
    let manager = Manager::new(sink).unwrap();
    manager.set_socket_factory(hub.client_factory());
    let cfg = tt_cfg(4433, "pass", "http3");
    manager
        .connect_tcp(1, &cfg, "example.com", 80)
        .unwrap();
    collector
        .wait_for("tt h3 connected", |events| {
            events.iter().any(|(id, e)| {
                *id == 1 && *e == Event::Connected
            })
        })
        .await;
    manager.send(1, b"hello-h3".to_vec()).unwrap();
    collector
        .wait_for("tt h3 echo", |events| {
            events.iter().any(|(id, e)| {
                *id == 1
                    && matches!(e, Event::Data(d) if &d[..] == b"hello-h3")
            })
        })
        .await;
}
