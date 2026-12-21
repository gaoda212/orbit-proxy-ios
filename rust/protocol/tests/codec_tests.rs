//! 编解码/向量测试：Vision padding、REALITY 原语、Hy2/TUIC
//! 消息格式、Salamander、配置校验。假数据均为占位值。

use orbit_protocol::config::NodeConfig;
use orbit_protocol::quic_client::*;
use orbit_protocol::reality;
use orbit_protocol::vision::*;

const UUID: [u8; 16] = [
    0x11, 0x11, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x55, 0x55,
    0x55, 0x55, 0x55, 0x55,
];

#[test]
fn vision_addon_protobuf() {
    let addon = encode_addon("xtls-rprx-vision");
    assert_eq!(addon[0], 0x0A);
    assert_eq!(addon[1], 16);
    assert_eq!(&addon[2..], b"xtls-rprx-vision");
    assert_eq!(decode_addon_flow(&addon).as_deref(), Some("xtls-rprx-vision"));
    assert!(encode_addon("").is_empty());
    assert_eq!(decode_addon_flow(&[]), None);
}

#[test]
fn vision_roundtrip_fragmented() {
    let mut enc = VisionEncoder::new(UUID);
    let mut dec = VisionDecoder::new(UUID);
    let mut wire = Vec::new();
    // 10 次写：前 8 次 padding（含 end），之后裸流。
    let mut expected = Vec::new();
    for i in 0..10 {
        let payload = format!("chunk-{i}-").repeat(i + 1).into_bytes();
        expected.extend_from_slice(&payload);
        wire.extend_from_slice(&enc.encode(&payload));
    }
    assert!(enc.is_finished());
    // 首帧以 UUID 开头。
    assert_eq!(&wire[..16], &UUID);
    // 逐字节喂入解码器（任意分片）。
    let mut out = Vec::new();
    for byte in &wire {
        out.extend_from_slice(&dec.feed(&[*byte]).unwrap());
    }
    assert_eq!(out, expected);
    assert!(dec.is_raw());
    dec.finish_eof().unwrap();
}

#[test]
fn vision_large_write_reshape_and_finish() {
    let mut enc = VisionEncoder::new(UUID);
    let mut dec = VisionDecoder::new(UUID);
    let payload = vec![0xABu8; 50_000];
    let wire = enc.encode(&payload);
    let out = dec.feed(&wire).unwrap();
    assert_eq!(out, payload);
    // 半关闭收尾 end 帧后解码器转裸流。
    let tail = enc.finish();
    assert!(!tail.is_empty());
    assert!(dec.feed(&tail).unwrap().is_empty());
    assert!(dec.is_raw());
    assert_eq!(dec.feed(b"raw").unwrap(), b"raw");
}

#[test]
fn vision_rejects_wrong_uuid_and_bad_cmd() {
    let mut enc = VisionEncoder::new(UUID);
    let wire = enc.encode(b"hello");
    let mut dec = VisionDecoder::new([0xFF; 16]);
    assert_eq!(dec.feed(&wire), Err(VisionError::UuidMismatch));

    let mut bad = Vec::new();
    bad.extend_from_slice(&UUID);
    bad.extend_from_slice(&[0x09, 0, 0, 0, 0]); // cmd=9
    let mut dec2 = VisionDecoder::new(UUID);
    assert_eq!(dec2.feed(&bad), Err(VisionError::BadCommand(9)));
}

#[test]
fn vision_direct_command_ends_padding() {
    // 手工帧：UUID + cmd=2 + content "hi" + padding 3。
    let mut wire = Vec::new();
    wire.extend_from_slice(&UUID);
    wire.extend_from_slice(&[CMD_DIRECT, 0, 2, 0, 3]);
    wire.extend_from_slice(b"hi");
    wire.extend_from_slice(&[1, 2, 3]);
    wire.extend_from_slice(b"after");
    let mut dec = VisionDecoder::new(UUID);
    assert_eq!(dec.feed(&wire).unwrap(), b"hiafter");
    assert!(dec.is_raw());
}

#[test]
fn reality_parse_and_seal_roundtrip() {
    // pbk：32 字节 0x07 的 base64url。
    let pbk_bytes = [7u8; 32];
    // 手工 base64url 编码校验 parse（用已知向量：全零 -> 43 个 'A'）。
    assert_eq!(reality::parse_public_key(&"A".repeat(43)).unwrap(), [0u8; 32]);
    assert!(reality::parse_public_key("short").is_err());
    assert!(reality::parse_public_key(&"!".repeat(43)).is_err());
    let _ = pbk_bytes;

    assert_eq!(reality::parse_short_id("").unwrap(), [0u8; 8]);
    assert_eq!(
        reality::parse_short_id("a1b2").unwrap(),
        [0xa1, 0xb2, 0, 0, 0, 0, 0, 0]
    );
    assert!(reality::parse_short_id("abc").is_err()); // 奇数长度
    assert!(reality::parse_short_id(&"ab".repeat(9)).is_err()); // >16

    // 客户端临时私钥 + 服务端静态密钥对（占位私钥派生公钥）。
    let server_secret = [9u8; 32];
    let server_public = {
        // 用 client_auth_key 的公钥输出当服务端公钥：
        // 以 server_secret 为临时私钥、任意对端公钥，取其公钥。
        let (public, _) =
            reality::client_auth_key(server_secret, &[3u8; 32], &[0u8; 32]);
        public
    };
    let client_random = [5u8; 32];
    let (_eph_public, auth_key) =
        reality::client_auth_key([4u8; 32], &server_public, &client_random);
    // 服务端侧以同一共享秘密派生（对称性由 X25519 保证，这里
    // 直接用 auth_key 验证密封/开启与 HMAC）。
    let short_id = reality::parse_short_id("0123abcd").unwrap();
    let plain = reality::session_plaintext(1_700_000_000, &short_id);
    assert_eq!(&plain[8..], &short_id);
    let hello_zeroed = b"fake-client-hello-with-zeroed-session-id";
    let sealed =
        reality::seal_session_id(&auth_key, &client_random, &plain, hello_zeroed)
            .unwrap();
    assert_eq!(sealed.len(), 32);
    let opened =
        reality::open_session_id(&auth_key, &client_random, &sealed, hello_zeroed)
            .unwrap();
    assert_eq!(opened, plain);
    // AAD 篡改应开启失败。
    assert!(
        reality::open_session_id(&auth_key, &client_random, &sealed, b"tampered")
            .is_err()
    );

    let cert_pub = [8u8; 32];
    let sig = reality::cert_hmac(&auth_key, &cert_pub);
    assert!(reality::verify_cert_hmac(&auth_key, &cert_pub, &sig));
    assert!(!reality::verify_cert_hmac(&auth_key, &[1u8; 32], &sig));
}

#[test]
fn hy2_message_codecs() {
    // varint 向量（RFC 9000 附录 A）。
    let mut out = Vec::new();
    encode_varint(0x401, &mut out);
    assert_eq!(out, vec![0x44, 0x01]);
    assert_eq!(decode_varint(&out), Some((0x401, 2)));
    let mut out = Vec::new();
    encode_varint(151288809941952652, &mut out);
    assert_eq!(
        out,
        vec![0xc2, 0x19, 0x7c, 0x5e, 0xff, 0x14, 0xe8, 0x8c]
    );
    assert_eq!(decode_varint(&out), Some((151288809941952652, 8)));
    assert_eq!(decode_varint(&[0x44]), None);

    let req = hy2_tcp_request("example.com", 443);
    assert_eq!(&req[..2], &[0x44, 0x01]);
    let (addr_len, n) = decode_varint(&req[2..]).unwrap();
    assert_eq!(&req[2 + n..2 + n + addr_len as usize], b"example.com:443");

    // TCPResponse 解析（含同块余量）。
    let mut resp = vec![0x00, 0x02];
    resp.extend_from_slice(b"ok");
    resp.push(0x03);
    resp.extend_from_slice(&[9, 9, 9]);
    resp.extend_from_slice(b"payload");
    let (status, message, consumed) =
        parse_hy2_tcp_response(&resp).unwrap().unwrap();
    assert_eq!(status, 0);
    assert_eq!(message, "ok");
    assert_eq!(&resp[consumed..], b"payload");
    assert!(parse_hy2_tcp_response(&resp[..3]).unwrap().is_none());

    let msg = hy2_udp_message(42, 7, 0, 1, "8.8.8.8:53", b"dns");
    let parsed = parse_hy2_udp_message(&msg).unwrap();
    assert_eq!(parsed.session_id, 42);
    assert_eq!(parsed.addr, "8.8.8.8:53");
    assert_eq!(parsed.payload, b"dns");
}

#[test]
fn tuic_message_codecs() {
    let header = tuic_connect_header("example.com", 443).unwrap();
    assert_eq!(&header[..2], &[0x05, 0x01]);
    let (addr, consumed) = tuic_decode_address(&header[2..]).unwrap();
    assert_eq!(addr, Some(("example.com".to_string(), 443)));
    assert_eq!(consumed, header.len() - 2);

    let header = tuic_connect_header("1.2.3.4", 53).unwrap();
    assert_eq!(header[2], 0x01);
    let (addr, _) = tuic_decode_address(&header[2..]).unwrap();
    assert_eq!(addr, Some(("1.2.3.4".to_string(), 53)));

    let pkt = tuic_packet(9, 3, 2, 0, Some(("example.com", 53)), b"abc").unwrap();
    let parsed = parse_tuic_packet(&pkt).unwrap();
    assert_eq!(parsed.assoc_id, 9);
    assert_eq!(parsed.frag_total, 2);
    assert_eq!(parsed.payload, b"abc");
    // 非首片地址为 None。
    let pkt2 = tuic_packet(9, 3, 2, 1, None, b"def").unwrap();
    let parsed2 = parse_tuic_packet(&pkt2).unwrap();
    assert_eq!(parsed2.addr, None);
    assert_eq!(parsed2.payload, b"def");

    assert_eq!(tuic_dissociate(9), vec![0x05, 0x03, 0, 9]);
}

#[test]
fn salamander_roundtrip() {
    let psk = b"test-obfs-password";
    let packet = b"\xc0\x00\x00\x01fake-quic-initial-packet";
    let obfuscated = salamander_obfuscate(psk, packet);
    assert_eq!(obfuscated.len(), packet.len() + 8);
    assert_ne!(&obfuscated[8..], packet);
    let restored = salamander_deobfuscate(psk, &obfuscated).unwrap();
    assert_eq!(restored, packet);
    assert!(salamander_deobfuscate(psk, &[1, 2, 3]).is_none());
}

#[test]
fn config_validation() {
    let ok = NodeConfig::parse(
        r#"{"protocol":"hysteria2","host":"h.example.com","port":443,
            "password":"x","obfs":"salamander","obfs_password":"abcd"}"#,
    )
    .unwrap();
    assert_eq!(ok.server_name(), "h.example.com");

    // 未知字段明确报错。
    assert!(NodeConfig::parse(
        r#"{"protocol":"hysteria2","host":"h","port":443,"password":"x","bogus":1}"#
    )
    .is_err());
    // gecko obfs 与 brutal cc 已支持；未知 obfs 明确报错。
    assert!(NodeConfig::parse(
        r#"{"protocol":"hysteria2","host":"h","port":443,"password":"x","obfs":"gecko","obfs_password":"abcd","cc":"brutal","up_bps":1000000}"#
    )
    .is_ok());
    assert!(NodeConfig::parse(
        r#"{"protocol":"hysteria2","host":"h","port":443,"password":"x","obfs":"bogus","obfs_password":"abcd"}"#
    )
    .is_err());
    // tuic 缺 uuid 报错；未知 udp 模式报错。
    assert!(NodeConfig::parse(
        r#"{"protocol":"tuic","host":"h","port":443,"password":"x"}"#
    )
    .is_err());
    assert!(NodeConfig::parse(
        r#"{"protocol":"tuic","host":"h","port":443,"password":"x",
            "uuid":"11111111-2222-3333-4444-555555555555",
            "udp_relay_mode":"weird"}"#
    )
    .is_err());
    // 端口范围。
    let ranged = NodeConfig::parse(
        r#"{"protocol":"hysteria2","host":"h","port":0,"port_range":[20000,20010],"password":"x"}"#,
    )
    .unwrap();
    for _ in 0..20 {
        let p = ranged.connect_port();
        assert!((20000..=20010).contains(&p));
    }
    // VLESS flow=xtls-rprx-vision-udp443 配置放行
    // （线格式规范化在 reality_tls），未知 flow 拒绝。
    let vless = |flow: &str| {
        NodeConfig::parse(&format!(
            r#"{{"protocol":"vless","host":"h","port":443,
                "uuid":"11111111-2222-3333-4444-555555555555",
                "sni":"example.com",
                "reality_pbk":"AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
                "flow":"{flow}"}}"#
        ))
    };
    assert!(vless("xtls-rprx-vision-udp443").is_ok());
    assert!(vless("xtls-rprx-vision").is_ok());
    assert!(vless("xtls-rprx-direct").is_err());
    // SSR 非法组合：2022 一律拒绝、auth+AEAD 拒绝，
    // origin+AEAD 与 auth+旧流加密放行。
    let ssr = |method: &str, proto: &str| {
        NodeConfig::parse(&format!(
            r#"{{"protocol":"ssr","host":"h","port":8388,
                "ss_method":"{method}","password":"pw",
                "ssr_protocol":"{proto}","ssr_obfs":"plain"}}"#
        ))
    };
    assert!(ssr("2022-blake3-aes-256-gcm", "origin").is_err());
    assert!(ssr("aes-256-gcm", "auth_aes128_md5").is_err());
    assert!(ssr("xchacha20-ietf-poly1305", "auth_sha1_v4").is_err());
    assert!(ssr("aes-256-gcm", "origin").is_ok());
    assert!(ssr("aes-256-cfb", "auth_aes128_md5").is_ok());
}
