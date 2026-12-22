//! ShadowQUIC 客户端：JLS 认证 + 命令层（官方 PROTOCOL.typ）。
//!
//! 认证不走证书链：JLS 把 ClientHello/ServerHello 的
//! random 字段换成 fake random——
//! key = SHA256(password || auth_data)，
//! nonce = SHA256(username || auth_data)（32 字节），
//! fake_random = AES-256-GCM(key, nonce, 16 字节真随机)
//! （16 密文 + 16 tag）；auth_data 是 random 置零的完整
//! handshake 消息（本客户端不发 PSK，无 binder 问题）。
//! 服务端校验 ClientHello fake random 通过才按代理处理，
//! 否则回落到 SNI 伪装域名上游；客户端校验 ServerHello
//! fake random 通过才确认对端持有凭据，失败即断开，
//! 绝不降级为普通 TLS 证书校验后继续代理。
//!
//! 实现方式：在既有 quinn 之上自研 crypto::Session
//! （TLS 1.3 客户端握手状态机，ClientHello 从构造起就带
//! fake random，transcript 口径正确），不引入
//! rustls-jls/quinn-jls 第二套 fork 栈。套件只提供
//! AES-128-GCM-SHA256 / AES-256-GCM-SHA384（header
//! protection 复用 shadowsocks 的 AES 单块实现），
//! 密钥交换只提供 X25519；不做 0-RTT/PSK 恢复、
//! HelloRetryRequest 明确失败（JLS 认证路径不允许
//! HRR，服务端选了未提供 key_share 的组即报错）。
//! EncryptedExtensions/Certificate/CertificateVerify
//! 只解析跳过（JLS 成功替代证书链信任），Finished
//! 必须校验通过。

use std::any::Any;
use std::io;
use std::sync::Arc;

use aes_gcm::aead::{AeadInPlace, KeyInit};
use aes_gcm::AesGcm;
use bytes::BytesMut;
use quinn_proto::crypto::{
    ClientConfig, CryptoError, ExportKeyingMaterialError, HeaderKey,
    KeyPair, Keys, PacketKey, Session,
};
use quinn_proto::transport_parameters::TransportParameters;
use quinn_proto::{
    ConnectError, ConnectionId, Side, TransportError,
    TransportErrorCode,
};

fn protocol_violation(reason: String) -> TransportError {
    TransportError {
        code: TransportErrorCode::PROTOCOL_VIOLATION,
        frame: None,
        reason,
    }
}
use sha2::{Digest, Sha256};

use crate::reality_tls::Cipher;

// MARK: - JLS fake random

/// 构造 fake random：auth_data 为 random 置零的
/// handshake 消息全文，random16 为 16 字节真随机。
pub fn jls_build_fake_random(
    username: &str,
    password: &str,
    random16: &[u8; 16],
    auth_data: &[u8],
) -> [u8; 32] {
    let (key, nonce) = jls_key_nonce(username, password, auth_data);
    let cipher =
        AesGcm::<aes_gcm::aes::Aes256, aes_gcm::aead::consts::U32>::new(
            (&key).into(),
        );
    let mut buffer = random16.to_vec();
    cipher
        .encrypt_in_place((&nonce).into(), b"", &mut buffer)
        .expect("AES-256-GCM 加密 16 字节不会失败");
    buffer.try_into().expect("16 密文 + 16 tag")
}

/// 校验 fake random（AES-GCM 解密成功即认证通过）。
pub fn jls_check_fake_random(
    username: &str,
    password: &str,
    fake_random: &[u8; 32],
    auth_data: &[u8],
) -> bool {
    let (key, nonce) = jls_key_nonce(username, password, auth_data);
    let cipher =
        AesGcm::<aes_gcm::aes::Aes256, aes_gcm::aead::consts::U32>::new(
            (&key).into(),
        );
    let mut buffer = fake_random.to_vec();
    cipher
        .decrypt_in_place((&nonce).into(), b"", &mut buffer)
        .is_ok()
}

fn jls_key_nonce(
    username: &str,
    password: &str,
    auth_data: &[u8],
) -> ([u8; 32], [u8; 32]) {
    let mut pwd = Sha256::new();
    pwd.update(password.as_bytes());
    pwd.update(auth_data);
    let mut iv = Sha256::new();
    iv.update(username.as_bytes());
    iv.update(auth_data);
    (pwd.finalize().into(), iv.finalize().into())
}

/// ServerHello random 不得撞上降级哨兵/HRR 后缀
/// （客户端会误判）；本客户端构造 ClientHello 时同样
/// 避开，撞上就换真随机重算。
fn is_illegal_fake_random(random: &[u8; 32]) -> bool {
    const SUFFIXES: [[u8; 8]; 3] = [
        [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x01],
        [0x44, 0x4F, 0x57, 0x4E, 0x47, 0x52, 0x44, 0x00],
        [0x07, 0x9E, 0x09, 0xE2, 0xC8, 0xA8, 0x33, 0x9C],
    ];
    SUFFIXES.iter().any(|s| &random[24..] == s)
}

// MARK: - 命令层 codec（PROTOCOL.typ）

pub const CMD_TCP_CONNECT: u8 = 0x01;
pub const CMD_UDP_DATAGRAM: u8 = 0x03;
pub const CMD_UDP_STREAM: u8 = 0x04;

/// SOCKSADDR 编码：ATYP(1/3/4) + 地址 + 端口（大端）。
/// 域名形态原样保留（服务端回程须同形态）。
pub fn socks_addr_encode(host: &str, port: u16) -> Result<Vec<u8>, String> {
    let mut out = Vec::new();
    let bare = host
        .strip_prefix('[')
        .and_then(|h| h.strip_suffix(']'))
        .unwrap_or(host);
    if let Ok(ip) = bare.parse::<std::net::Ipv4Addr>() {
        out.push(0x01);
        out.extend_from_slice(&ip.octets());
    } else if let Ok(ip) = bare.parse::<std::net::Ipv6Addr>() {
        out.push(0x04);
        out.extend_from_slice(&ip.octets());
    } else {
        let name = bare.as_bytes();
        if name.is_empty() || name.len() > 255 {
            return Err(format!("shadowquic 目标主机名无效：{host}"));
        }
        out.push(0x03);
        out.push(name.len() as u8);
        out.extend_from_slice(name);
    }
    out.extend_from_slice(&port.to_be_bytes());
    Ok(out)
}

/// SOCKSADDR 解码：返回 (线格式字节, 消费长度)；数据
/// 不足返回 None，形态非法返回 Err。只量长度不解析
/// 主机名（回程映射按线格式字节匹配）。
pub fn socks_addr_len(data: &[u8]) -> Result<Option<usize>, String> {
    let Some(&atyp) = data.first() else {
        return Ok(None);
    };
    let total = match atyp {
        0x01 => 1 + 4 + 2,
        0x04 => 1 + 16 + 2,
        0x03 => match data.get(1) {
            Some(&len) if len > 0 => 1 + 1 + len as usize + 2,
            Some(_) => {
                return Err("shadowquic SOCKSADDR 域名为空".into())
            }
            None => return Ok(None),
        },
        other => {
            return Err(format!(
                "shadowquic SOCKSADDR ATYP {other:#04x} 不符"
            ))
        }
    };
    if data.len() < total {
        return Ok(None);
    }
    Ok(Some(total))
}

// MARK: - QUIC packet / header protection（RFC 9001）

/// AES-GCM packet key：nonce = iv XOR packet number。
struct AesPacketKey {
    cipher: Cipher,
    key: Vec<u8>,
    iv: [u8; 12],
}

impl AesPacketKey {
    fn nonce(&self, packet: u64) -> [u8; 12] {
        let mut nonce = self.iv;
        let pn = packet.to_be_bytes();
        for i in 0..8 {
            nonce[4 + i] ^= pn[i];
        }
        nonce
    }
}

impl PacketKey for AesPacketKey {
    fn encrypt(&self, packet: u64, buf: &mut [u8], header_len: usize) {
        // quinn 约定：buf = header || 明文 || tag 预留区。
        let (header, payload_tag) = buf.split_at_mut(header_len);
        let (payload, tag_storage) = payload_tag
            .split_at_mut(payload_tag.len() - self.tag_len());
        let tag = self
            .cipher
            .aead_encrypt_in_place(
                &self.key,
                &self.nonce(packet),
                payload,
                header,
            )
            .expect("QUIC packet AEAD 加密不会失败");
        tag_storage.copy_from_slice(&tag);
    }

    fn decrypt(
        &self,
        packet: u64,
        header: &[u8],
        payload: &mut BytesMut,
    ) -> Result<(), CryptoError> {
        let plain = self
            .cipher
            .aead_decrypt(
                &self.key,
                &self.nonce(packet),
                payload,
                header,
            )
            .map_err(|_| CryptoError)?;
        payload.clear();
        payload.extend_from_slice(&plain);
        Ok(())
    }

    fn tag_len(&self) -> usize {
        16
    }

    fn confidentiality_limit(&self) -> u64 {
        // AES-GCM QUIC 上限（RFC 9001 §6.6 保守值）。
        1 << 23
    }

    fn integrity_limit(&self) -> u64 {
        1 << 52
    }
}

/// AES header protection：mask = AES-ECB(hp_key, sample)。
struct AesHeaderKey {
    key: Vec<u8>,
}

impl AesHeaderKey {
    fn mask(&self, sample: &[u8]) -> [u8; 5] {
        let block: [u8; 16] = sample[..16]
            .try_into()
            .expect("sample 16 字节");
        let encrypted =
            crate::shadowsocks::aes_block_encrypt(&self.key, &block);
        encrypted[..5].try_into().expect("mask 5 字节")
    }

    fn apply(&self, pn_offset: usize, packet: &mut [u8]) {
        let sample_start = pn_offset + 4;
        let mask = self.mask(&packet[sample_start..sample_start + 16]);
        let first = packet[0];
        if first & 0x80 != 0 {
            packet[0] ^= mask[0] & 0x0F;
        } else {
            packet[0] ^= mask[0] & 0x1F;
        }
        let pn_len = (packet[0] & 0x03) as usize + 1;
        for i in 0..pn_len {
            packet[pn_offset + i] ^= mask[1 + i];
        }
    }
}

impl HeaderKey for AesHeaderKey {
    fn decrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet);
    }

    fn encrypt(&self, pn_offset: usize, packet: &mut [u8]) {
        self.apply(pn_offset, packet);
    }

    fn sample_size(&self) -> usize {
        16
    }
}

/// 由 traffic secret 派生一方向的 packet+header keys
/// （label 前缀 "quic "，QUIC v1）。
fn directional_keys(
    cipher: Cipher,
    secret: &[u8],
) -> (Box<dyn HeaderKey>, Box<dyn PacketKey>) {
    let key = cipher.expand_label(
        secret,
        "quic key",
        &[],
        cipher.key_len(),
    );
    let iv_vec = cipher.expand_label(secret, "quic iv", &[], 12);
    let hp = cipher.expand_label(
        secret,
        "quic hp",
        &[],
        cipher.key_len(),
    );
    let mut iv = [0u8; 12];
    iv.copy_from_slice(&iv_vec);
    (
        Box::new(AesHeaderKey { key: hp }),
        Box::new(AesPacketKey { cipher, key, iv }),
    )
}

fn keys_from_secrets(
    cipher: Cipher,
    client_secret: &[u8],
    server_secret: &[u8],
) -> Keys {
    let (local_header, local_packet) =
        directional_keys(cipher, client_secret);
    let (remote_header, remote_packet) =
        directional_keys(cipher, server_secret);
    Keys {
        header: KeyPair {
            local: local_header,
            remote: remote_header,
        },
        packet: KeyPair {
            local: local_packet,
            remote: remote_packet,
        },
    }
}

/// QUIC v1 initial keys（RFC 9001 §5.2，AES-128-GCM）。
fn initial_keys(dst_cid: &ConnectionId) -> Keys {
    const SALT: [u8; 20] = [
        0x38, 0x76, 0x2c, 0xf7, 0xf5, 0x59, 0x34, 0xb3, 0x4d,
        0x17, 0x9a, 0xe6, 0xa4, 0xc8, 0x0c, 0xad, 0xcc, 0xbb,
        0x7f, 0x0a,
    ];
    let cipher = Cipher::Aes128Sha256;
    let initial_secret = cipher.hkdf_extract(&SALT, dst_cid);
    let client_secret =
        cipher.derive_secret(&initial_secret, "client in", &[]);
    let server_secret =
        cipher.derive_secret(&initial_secret, "server in", &[]);
    keys_from_secrets(cipher, &client_secret, &server_secret)
}

// MARK: - TLS 1.3 客户端握手（QUIC crypto session）

/// JLS 客户端配置（quinn ClientConfig 的 crypto 面）。
pub struct JlsClientConfig {
    username: String,
    password: String,
    alpn: Vec<Vec<u8>>,
}

impl JlsClientConfig {
    pub fn new(username: String, password: String, alpn: Vec<String>) -> Self {
        Self {
            username,
            password,
            alpn: alpn.into_iter().map(|s| s.into_bytes()).collect(),
        }
    }
}

impl ClientConfig for JlsClientConfig {
    fn start_session(
        self: Arc<Self>,
        version: u32,
        server_name: &str,
        params: &TransportParameters,
    ) -> Result<Box<dyn Session>, ConnectError> {
        if version != 0x0000_0001 {
            return Err(ConnectError::UnsupportedVersion);
        }
        let session = JlsSession::new(
            self.username.clone(),
            self.password.clone(),
            server_name.to_string(),
            self.alpn.clone(),
            params,
        )
        .map_err(|_| ConnectError::InvalidServerName(
            server_name.to_string(),
        ))?;
        Ok(Box::new(session))
    }
}

#[derive(PartialEq)]
enum Stage {
    /// ClientHello 已构造待 write_handshake 发出。
    Start,
    WaitServerHello,
    WaitEncryptedFlight,
    Done,
    Failed,
}

struct JlsSession {
    username: String,
    password: String,
    stage: Stage,
    /// 待发 handshake 字节（ClientHello / Finished）。
    outbox: Vec<u8>,
    /// 待交付 quinn 的下一阶段 keys。
    pending_keys: Option<Keys>,
    /// 已收未拼完的 handshake 字节。
    inbox: Vec<u8>,
    /// transcript 全文（CH..当前），hash 按套件现算；
    /// 握手消息总量有界（证书链封顶见 read 路径）。
    transcript: Vec<u8>,
    ephemeral: x25519_dalek::StaticSecret,
    cipher: Option<Cipher>,
    client_hs_secret: Vec<u8>,
    server_hs_secret: Vec<u8>,
    client_app_secret: Vec<u8>,
    server_app_secret: Vec<u8>,
    master_secret: Vec<u8>,
    peer_params: Option<TransportParameters>,
    alpn_negotiated: Option<Vec<u8>>,
    handshake_data_ready: bool,
    /// key update 用的当前 1-RTT secrets。
    next_client_secret: Vec<u8>,
    next_server_secret: Vec<u8>,
}

const MAX_HANDSHAKE_BYTES: usize = 256 * 1024;

impl JlsSession {
    fn new(
        username: String,
        password: String,
        server_name: String,
        alpn: Vec<Vec<u8>>,
        params: &TransportParameters,
    ) -> Result<Self, String> {
        if server_name.is_empty()
            || server_name.parse::<std::net::IpAddr>().is_ok()
        {
            return Err("shadowquic SNI 须为伪装域名".into());
        }
        let ephemeral = x25519_dalek::StaticSecret::from(
            <[u8; 32]>::try_from(crate::random_bytes(32).as_slice())
                .expect("32 字节"),
        );
        let public = x25519_dalek::PublicKey::from(&ephemeral);
        let mut tp = Vec::new();
        params.write(&mut tp);
        let hello = build_client_hello(
            &username,
            &password,
            &server_name,
            &alpn,
            public.as_bytes(),
            &tp,
        );
        Ok(Self {
            username,
            password,
            stage: Stage::Start,
            transcript: hello.clone(),
            outbox: hello,
            pending_keys: None,
            inbox: Vec::new(),
            ephemeral,
            cipher: None,
            client_hs_secret: Vec::new(),
            server_hs_secret: Vec::new(),
            client_app_secret: Vec::new(),
            server_app_secret: Vec::new(),
            master_secret: Vec::new(),
            peer_params: None,
            alpn_negotiated: None,
            handshake_data_ready: false,
            next_client_secret: Vec::new(),
            next_server_secret: Vec::new(),
        })
    }

    fn fail<T>(&mut self, message: String) -> Result<T, TransportError> {
        self.stage = Stage::Failed;
        Err(protocol_violation(message))
    }

    /// 从 inbox 取一条完整 handshake 消息；不足返回 None。
    fn next_message(&mut self) -> Option<Vec<u8>> {
        if self.inbox.len() < 4 {
            return None;
        }
        let len = 4 + ((self.inbox[1] as usize) << 16
            | (self.inbox[2] as usize) << 8
            | self.inbox[3] as usize);
        if self.inbox.len() < len {
            return None;
        }
        Some(self.inbox.drain(..len).collect())
    }

    fn process_server_hello(
        &mut self,
        message: &[u8],
    ) -> Result<(), TransportError> {
        // JLS 校验：random 置零的整条消息为 auth_data。
        if message.len() < 4 + 2 + 32 {
            return self.fail("shadowquic ServerHello 过短".into());
        }
        let fake_random: [u8; 32] = message[6..38]
            .try_into()
            .expect("32 字节");
        if is_illegal_fake_random(&fake_random) {
            return self.fail(
                "shadowquic 服务端要求 HelloRetryRequest/降级，JLS 不支持"
                    .into(),
            );
        }
        let mut auth_data = message.to_vec();
        auth_data[6..38].fill(0);
        if !jls_check_fake_random(
            &self.username,
            &self.password,
            &fake_random,
            &auth_data,
        ) {
            return self.fail(
                "shadowquic JLS 认证失败（username/password/SNI 不符或对端非 ShadowQUIC）"
                    .into(),
            );
        }
        let parsed = parse_server_hello(message)
            .map_err(|e| protocol_violation(e))?;
        let cipher = Cipher::from_id(parsed.cipher_suite)
            .filter(|c| *c != Cipher::ChaChaSha256)
            .ok_or_else(|| {
                protocol_violation(
                    "shadowquic 服务端选了未提供的 cipher suite"
                        .into(),
                )
            })?;
        if parsed.key_share_group != 0x001D {
            return self.fail(
                "shadowquic 服务端选了未提供的 key share 组".into(),
            );
        }
        let peer_public: [u8; 32] = parsed
            .key_share
            .as_slice()
            .try_into()
            .map_err(|_| {
                protocol_violation(
                    "shadowquic X25519 key share 长度不符".into(),
                )
            })?;
        let shared = self.ephemeral.diffie_hellman(
            &x25519_dalek::PublicKey::from(peer_public),
        );
        if shared.as_bytes().iter().all(|b| *b == 0) {
            return self.fail(
                "shadowquic X25519 共享密钥为零".into(),
            );
        }
        self.cipher = Some(cipher);
        self.transcript.extend_from_slice(message);
        let transcript_hash = cipher.hash(&self.transcript);
        let zeros = vec![0u8; cipher.hash_len()];
        let early_secret = cipher.hkdf_extract(&zeros, &zeros);
        let derived = cipher.derive_secret(
            &early_secret,
            "derived",
            &cipher.empty_hash(),
        );
        let handshake_secret =
            cipher.hkdf_extract(&derived, shared.as_bytes());
        self.client_hs_secret = cipher.derive_secret(
            &handshake_secret,
            "c hs traffic",
            &transcript_hash,
        );
        self.server_hs_secret = cipher.derive_secret(
            &handshake_secret,
            "s hs traffic",
            &transcript_hash,
        );
        // master secret 先派生，app secrets 等 Finished
        // 前 transcript 齐了再算。
        let derived2 = cipher.derive_secret(
            &handshake_secret,
            "derived",
            &cipher.empty_hash(),
        );
        self.master_secret = cipher.hkdf_extract(&derived2, &zeros);
        self.pending_keys = Some(keys_from_secrets(
            cipher,
            &self.client_hs_secret.clone(),
            &self.server_hs_secret.clone(),
        ));
        self.stage = Stage::WaitEncryptedFlight;
        Ok(())
    }

    fn process_encrypted_message(
        &mut self,
        message: &[u8],
    ) -> Result<bool, TransportError> {
        let cipher = self.cipher.expect("ServerHello 后必有套件");
        match message[0] {
            // EncryptedExtensions：取 QUIC transport
            // parameters（0x39）与 ALPN（0x10）。
            0x08 => {
                let extensions = parse_extensions(&message[4..])
                    .map_err(protocol_violation)?;
                for (ext_type, data) in extensions {
                    match ext_type {
                        0x0039 => {
                            self.peer_params = Some(
                                TransportParameters::read(
                                    Side::Client,
                                    &mut io::Cursor::new(data),
                                )
                                .map_err(|e| {
                                    protocol_violation(
                                        format!(
                                            "shadowquic transport parameters 无效：{e}"
                                        ),
                                    )
                                })?,
                            );
                        }
                        0x0010 => {
                            self.alpn_negotiated =
                                parse_alpn_selection(data);
                        }
                        _ => {}
                    }
                }
                self.transcript.extend_from_slice(message);
                Ok(false)
            }
            // Certificate / CertificateVerify：JLS 已替代
            // 证书链信任，只入 transcript 不校验链。
            0x0B | 0x0F => {
                self.transcript.extend_from_slice(message);
                Ok(false)
            }
            // Finished：校验 verify_data，派生 app
            // secrets，排队 client Finished + 1-RTT keys。
            0x14 => {
                let expected = cipher.finished_verify_data(
                    &self.server_hs_secret,
                    &cipher.hash(&self.transcript),
                );
                if message[4..] != expected[..] {
                    return self.fail(
                        "shadowquic 服务端 Finished 校验失败"
                            .into(),
                    );
                }
                self.transcript.extend_from_slice(message);
                let transcript_hash =
                    cipher.hash(&self.transcript);
                self.client_app_secret = cipher.derive_secret(
                    &self.master_secret,
                    "c ap traffic",
                    &transcript_hash,
                );
                self.server_app_secret = cipher.derive_secret(
                    &self.master_secret,
                    "s ap traffic",
                    &transcript_hash,
                );
                self.next_client_secret =
                    self.client_app_secret.clone();
                self.next_server_secret =
                    self.server_app_secret.clone();
                let verify = cipher.finished_verify_data(
                    &self.client_hs_secret,
                    &transcript_hash,
                );
                let mut finished = vec![0x14];
                finished.extend_from_slice(
                    &(verify.len() as u32).to_be_bytes()[1..],
                );
                finished.extend_from_slice(&verify);
                self.outbox.extend_from_slice(&finished);
                self.pending_keys = Some(keys_from_secrets(
                    cipher,
                    &self.client_app_secret.clone(),
                    &self.server_app_secret.clone(),
                ));
                self.stage = Stage::Done;
                self.handshake_data_ready = true;
                Ok(true)
            }
            other => self.fail(format!(
                "shadowquic 握手消息类型 {other:#04x} 不符"
            )),
        }
    }
}

impl Session for JlsSession {
    fn initial_keys(&self, dst_cid: &ConnectionId, _side: Side) -> Keys {
        initial_keys(dst_cid)
    }

    fn handshake_data(&self) -> Option<Box<dyn Any>> {
        if !self.handshake_data_ready {
            return None;
        }
        Some(Box::new(
            quinn_proto::crypto::rustls::HandshakeData {
                protocol: self.alpn_negotiated.clone(),
                server_name: None,
            },
        ))
    }

    fn peer_identity(&self) -> Option<Box<dyn Any>> {
        None
    }

    fn early_crypto(
        &self,
    ) -> Option<(Box<dyn HeaderKey>, Box<dyn PacketKey>)> {
        None
    }

    fn early_data_accepted(&self) -> Option<bool> {
        Some(false)
    }

    fn is_handshaking(&self) -> bool {
        self.stage != Stage::Done
    }

    fn read_handshake(
        &mut self,
        buf: &[u8],
    ) -> Result<bool, TransportError> {
        if self.stage == Stage::Failed {
            return self.fail("shadowquic 握手已失败".into());
        }
        if self.inbox.len() + buf.len() > MAX_HANDSHAKE_BYTES {
            return self.fail("shadowquic 握手消息过大".into());
        }
        self.inbox.extend_from_slice(buf);
        let mut ready = false;
        while let Some(message) = self.next_message() {
            match self.stage {
                Stage::Start | Stage::WaitServerHello => {
                    if message[0] != 0x02 {
                        return self.fail(
                            "shadowquic 首条握手消息不是 ServerHello"
                                .into(),
                        );
                    }
                    self.process_server_hello(&message)?;
                }
                Stage::WaitEncryptedFlight => {
                    if self.process_encrypted_message(&message)? {
                        ready = true;
                    }
                }
                Stage::Done => {
                    // NewSessionTicket 等：忽略（不做 0-RTT
                    // 恢复，票据无用）。
                }
                Stage::Failed => {
                    return self
                        .fail("shadowquic 握手已失败".into());
                }
            }
        }
        Ok(ready)
    }

    fn transport_parameters(
        &self,
    ) -> Result<Option<TransportParameters>, TransportError> {
        Ok(self.peer_params.clone())
    }

    fn write_handshake(&mut self, buf: &mut Vec<u8>) -> Option<Keys> {
        if !self.outbox.is_empty() {
            buf.extend_from_slice(&self.outbox);
            self.outbox.clear();
            if self.stage == Stage::Start {
                self.stage = Stage::WaitServerHello;
            }
        }
        self.pending_keys.take()
    }

    fn next_1rtt_keys(
        &mut self,
    ) -> Option<KeyPair<Box<dyn PacketKey>>> {
        let cipher = self.cipher?;
        if self.next_client_secret.is_empty() {
            return None;
        }
        self.next_client_secret = cipher.expand_label(
            &self.next_client_secret,
            "quic ku",
            &[],
            cipher.hash_len(),
        );
        self.next_server_secret = cipher.expand_label(
            &self.next_server_secret,
            "quic ku",
            &[],
            cipher.hash_len(),
        );
        let (_, local) =
            directional_keys(cipher, &self.next_client_secret);
        let (_, remote) =
            directional_keys(cipher, &self.next_server_secret);
        Some(KeyPair { local, remote })
    }

    fn is_valid_retry(
        &self,
        orig_dst_cid: &ConnectionId,
        header: &[u8],
        payload: &[u8],
    ) -> bool {
        // RFC 9001 §5.8 Retry integrity tag（AES-128-GCM）。
        const KEY: [u8; 16] = [
            0xbe, 0x0c, 0x69, 0x0b, 0x9f, 0x66, 0x57, 0x5a,
            0x1d, 0x76, 0x6b, 0x54, 0xe3, 0x68, 0xc8, 0x4e,
        ];
        const NONCE: [u8; 12] = [
            0x46, 0x15, 0x99, 0xd3, 0x5d, 0x63, 0x2b, 0xf2,
            0x23, 0x98, 0x25, 0xbb,
        ];
        if payload.len() < 16 {
            return false;
        }
        let mut pseudo = Vec::with_capacity(
            1 + orig_dst_cid.len() + header.len() + payload.len(),
        );
        pseudo.push(orig_dst_cid.len() as u8);
        pseudo.extend_from_slice(orig_dst_cid);
        pseudo.extend_from_slice(header);
        pseudo.extend_from_slice(payload);
        let (aad, tag) = pseudo.split_at(pseudo.len() - 16);
        Cipher::Aes128Sha256
            .aead_decrypt(&KEY, &NONCE, tag, aad)
            .is_ok()
    }

    fn export_keying_material(
        &self,
        output: &mut [u8],
        label: &[u8],
        context: &[u8],
    ) -> Result<(), ExportKeyingMaterialError> {
        let cipher = self.cipher.ok_or(ExportKeyingMaterialError)?;
        if self.master_secret.is_empty() {
            return Err(ExportKeyingMaterialError);
        }
        let exporter = cipher.derive_secret(
            &self.master_secret,
            "exp master",
            &cipher.hash(&self.transcript),
        );
        let secret = cipher.derive_secret(
            &exporter,
            std::str::from_utf8(label)
                .map_err(|_| ExportKeyingMaterialError)?,
            &cipher.hash(context),
        );
        let material = cipher.expand_label(
            &secret,
            "exporter",
            &[],
            output.len(),
        );
        output.copy_from_slice(&material);
        Ok(())
    }
}

// MARK: - ClientHello 构造 / ServerHello 解析

fn push_u16(out: &mut Vec<u8>, value: usize) {
    out.extend_from_slice(&(value as u16).to_be_bytes());
}

fn push_extension(out: &mut Vec<u8>, ext_type: u16, data: &[u8]) {
    out.extend_from_slice(&ext_type.to_be_bytes());
    push_u16(out, data.len());
    out.extend_from_slice(data);
}

/// 构造带 JLS fake random 的 ClientHello handshake 消息。
/// 扩展集与 rustls 客户端同形（SNI/ALPN/supported
/// versions/groups/key_share/sigalgs/QUIC transport
/// parameters），不发 PSK（无 binder、无 0-RTT）。
fn build_client_hello(
    username: &str,
    password: &str,
    server_name: &str,
    alpn: &[Vec<u8>],
    key_share: &[u8; 32],
    transport_params: &[u8],
) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&[0x03, 0x03]);
    body.extend_from_slice(&[0u8; 32]); // random 占位
    let session_id = crate::random_bytes(32);
    body.push(32);
    body.extend_from_slice(&session_id);
    // cipher suites: AES-128-GCM, AES-256-GCM
    body.extend_from_slice(&[0x00, 0x04, 0x13, 0x01, 0x13, 0x02]);
    body.extend_from_slice(&[0x01, 0x00]); // compression null
    let mut extensions = Vec::new();
    // server_name
    let name = server_name.as_bytes();
    let mut sni = Vec::new();
    push_u16(&mut sni, name.len() + 3);
    sni.push(0);
    push_u16(&mut sni, name.len());
    sni.extend_from_slice(name);
    push_extension(&mut extensions, 0x0000, &sni);
    // supported_versions: TLS 1.3
    push_extension(&mut extensions, 0x002B, &[0x02, 0x03, 0x04]);
    // supported_groups: x25519, secp256r1, secp384r1
    push_extension(
        &mut extensions,
        0x000A,
        &[0x00, 0x06, 0x00, 0x1D, 0x00, 0x17, 0x00, 0x18],
    );
    // key_share: x25519
    let mut share = Vec::new();
    push_u16(&mut share, 2 + 2 + 32);
    share.extend_from_slice(&[0x00, 0x1D]);
    push_u16(&mut share, 32);
    share.extend_from_slice(key_share);
    push_extension(&mut extensions, 0x0033, &share);
    // signature_algorithms
    push_extension(
        &mut extensions,
        0x000D,
        &[
            0x00, 0x12, 0x04, 0x03, 0x08, 0x04, 0x04, 0x01,
            0x05, 0x03, 0x08, 0x05, 0x05, 0x01, 0x08, 0x06,
            0x06, 0x01, 0x02, 0x01,
        ],
    );
    // ALPN
    if !alpn.is_empty() {
        let mut list = Vec::new();
        for protocol in alpn {
            list.push(protocol.len() as u8);
            list.extend_from_slice(protocol);
        }
        let mut data = Vec::new();
        push_u16(&mut data, list.len());
        data.extend_from_slice(&list);
        push_extension(&mut extensions, 0x0010, &data);
    }
    // QUIC transport parameters
    push_extension(&mut extensions, 0x0039, transport_params);
    push_u16(&mut body, extensions.len());
    body.extend_from_slice(&extensions);
    let mut message = vec![0x01];
    message.extend_from_slice(&(body.len() as u32).to_be_bytes()[1..]);
    message.extend_from_slice(&body);
    // fake random（撞非法后缀换真随机重算）
    loop {
        let random16: [u8; 16] =
            crate::random_bytes(16).try_into().expect("16 字节");
        let fake = jls_build_fake_random(
            username, password, &random16, &message,
        );
        if !is_illegal_fake_random(&fake) {
            message[6..38].copy_from_slice(&fake);
            return message;
        }
    }
}

struct ParsedServerHello {
    cipher_suite: u16,
    key_share_group: u16,
    key_share: Vec<u8>,
}

fn parse_server_hello(
    message: &[u8],
) -> Result<ParsedServerHello, String> {
    let body = &message[4..];
    let mut cursor = 0usize;
    let mut take = |count: usize| -> Result<&[u8], String> {
        if cursor + count > body.len() {
            return Err("shadowquic ServerHello 截断".into());
        }
        let out = &body[cursor..cursor + count];
        cursor += count;
        Ok(out)
    };
    if take(2)? != [0x03, 0x03] {
        return Err("shadowquic ServerHello 版本不符".into());
    }
    take(32)?; // random（已 JLS 校验）
    let session_len = take(1)?[0] as usize;
    take(session_len)?;
    let suite_bytes = take(2)?;
    let cipher_suite =
        u16::from_be_bytes([suite_bytes[0], suite_bytes[1]]);
    take(1)?; // compression
    let extensions = parse_extensions(&body[cursor..])?;
    let mut supported_version = false;
    let mut key_share_group = 0u16;
    let mut key_share = Vec::new();
    for (ext_type, data) in extensions {
        match ext_type {
            0x002B => {
                supported_version = data == [0x03, 0x04];
            }
            0x0033 => {
                if data.len() < 4 {
                    return Err(
                        "shadowquic key_share 截断".into()
                    );
                }
                key_share_group =
                    u16::from_be_bytes([data[0], data[1]]);
                let len =
                    u16::from_be_bytes([data[2], data[3]])
                        as usize;
                if data.len() != 4 + len {
                    return Err(
                        "shadowquic key_share 长度不符".into()
                    );
                }
                key_share = data[4..].to_vec();
            }
            _ => {}
        }
    }
    if !supported_version {
        return Err(
            "shadowquic 服务端未选 TLS 1.3".into()
        );
    }
    Ok(ParsedServerHello {
        cipher_suite,
        key_share_group,
        key_share,
    })
}

/// 解析 extensions 向量（u16 总长 + 条目）。
fn parse_extensions(
    data: &[u8],
) -> Result<Vec<(u16, &[u8])>, String> {
    if data.len() < 2 {
        return Err("shadowquic extensions 截断".into());
    }
    let total = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() != 2 + total {
        return Err("shadowquic extensions 长度不符".into());
    }
    let mut out = Vec::new();
    let mut cursor = 2usize;
    while cursor < data.len() {
        if cursor + 4 > data.len() {
            return Err("shadowquic extension 头截断".into());
        }
        let ext_type =
            u16::from_be_bytes([data[cursor], data[cursor + 1]]);
        let len = u16::from_be_bytes([
            data[cursor + 2],
            data[cursor + 3],
        ]) as usize;
        cursor += 4;
        if cursor + len > data.len() {
            return Err("shadowquic extension 截断".into());
        }
        out.push((ext_type, &data[cursor..cursor + len]));
        cursor += len;
    }
    Ok(out)
}

fn parse_alpn_selection(data: &[u8]) -> Option<Vec<u8>> {
    if data.len() < 3 {
        return None;
    }
    let list_len = u16::from_be_bytes([data[0], data[1]]) as usize;
    if data.len() != 2 + list_len {
        return None;
    }
    let proto_len = data[2] as usize;
    if data.len() != 3 + proto_len {
        return None;
    }
    Some(data[3..].to_vec())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn jls_fake_random_roundtrip() {
        let auth = b"fake handshake message bytes";
        let fake = jls_build_fake_random(
            "user", "pass", &[7u8; 16], auth,
        );
        assert!(jls_check_fake_random("user", "pass", &fake, auth));
        assert!(!jls_check_fake_random("user", "wrong", &fake, auth));
        assert!(!jls_check_fake_random("wrong", "pass", &fake, auth));
        assert!(!jls_check_fake_random(
            "user", "pass", &fake, b"other"
        ));
    }

    #[test]
    fn socks_addr_codec() {
        let v4 = socks_addr_encode("127.0.0.1", 18080).unwrap();
        assert_eq!(v4[0], 0x01);
        assert_eq!(socks_addr_len(&v4).unwrap(), Some(v4.len()));
        let domain =
            socks_addr_encode("example.com", 443).unwrap();
        assert_eq!(domain[0], 0x03);
        assert_eq!(
            socks_addr_len(&domain).unwrap(),
            Some(domain.len())
        );
        let v6 = socks_addr_encode("::1", 53).unwrap();
        assert_eq!(v6[0], 0x04);
        assert_eq!(socks_addr_len(&v6).unwrap(), Some(v6.len()));
        assert_eq!(socks_addr_len(&v4[..3]).unwrap(), None);
        assert!(socks_addr_len(&[0x02, 1, 2]).is_err());
        assert!(socks_addr_encode("", 80).is_err());
    }

    #[test]
    fn client_hello_jls_and_shape() {
        let hello = build_client_hello(
            "admin",
            "secret",
            "cloudflare.com",
            &[b"h3".to_vec()],
            &[9u8; 32],
            &[0x01, 0x02, 0x03],
        );
        assert_eq!(hello[0], 0x01);
        let body_len = ((hello[1] as usize) << 16)
            | ((hello[2] as usize) << 8)
            | hello[3] as usize;
        assert_eq!(body_len, hello.len() - 4);
        let fake: [u8; 32] = hello[6..38].try_into().unwrap();
        let mut auth = hello.clone();
        auth[6..38].fill(0);
        assert!(jls_check_fake_random(
            "admin", "secret", &fake, &auth
        ));
        assert!(!jls_check_fake_random(
            "admin", "wrong", &fake, &auth
        ));
    }
}
